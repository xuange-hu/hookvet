"""Find hook surfaces and parse them into entries.

Four shapes, one model:

* **hook scripts** (``.git/hooks/*``, ``.husky/*``, ``.githooks/*``) -- scanned
  line by line, byte offsets exact;
* **pre-commit config** (``.pre-commit-config.yaml``) -- repo/rev/hook records
  with the group each field belongs to;
* **lefthook config** (``lefthook.yml``) -- commands and their ``run`` lines;
* **.git/config** -- ini sections, because ``core.hooksPath`` and
  ``url.*.insteadOf`` are hook attacks without a hook file.

Only the fields rules need are extracted; everything else stays raw text.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from .model import (
    CONFIG_NAMES,
    GIT_CONFIG,
    HOOK_DIRS,
    LEFTHOOK,
    PRE_COMMIT,
    SCRIPT,
    Entry,
    Target,
)

_FIELD_RE = re.compile(r"^(\s*)(?:-\s+)?([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$")
_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_HOOK_FILENAMES = {
    "pre-commit", "prepare-commit-msg", "commit-msg", "pre-push", "pre-rebase",
    "post-checkout", "post-merge", "pre-receive", "update", "post-receive",
    "post-update", "pre-applypatch", "post-applypatch", "pre-merge-commit",
    "sendemail-validate", "fsmonitor-watchman", "p4-changelist", "p4-prepare-changelist",
    "p4-post-changelist", "p4-pre-submit", "post-index-change",
}


class ScanError(ValueError):
    """The file could not be read as the shape it claims to be."""


def looks_like_hook(data: bytes) -> bool:
    """Cheap sniff: a hook script is text with a shebang or shell keywords."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    head = text.lstrip()[:256]
    return head.startswith("#!") or bool(re.search(r"\bgit\b|\beval\b|\bcurl\b|^\s*#!", text[:4096], re.MULTILINE))


def discover(path: Path) -> list[tuple[Path, str]]:
    """``(file, kind)`` for every hook surface under ``path`` (or ``path`` itself)."""
    if path.is_file():
        name = path.name.lower()
        if name in CONFIG_NAMES:
            return [(path, CONFIG_NAMES[name])]
        if path.name == "config" and ".git" in path.parts:
            return [(path, GIT_CONFIG)]
        return [(path, SCRIPT)]

    # Pointing the scanner straight at a hook directory is the obvious thing
    # to do (``hookvet scan .git/hooks``). The relative paths then no longer
    # carry a ``.git/hooks/`` prefix, so without this every script is skipped.
    root_is_hook_dir = path.name in HOOK_DIRS or path.as_posix().rstrip("/").endswith("/.git/hooks")

    found: list[tuple[Path, str]] = []
    for candidate in sorted(path.rglob("*")):
        if not candidate.is_file():
            continue
        relative = candidate.relative_to(path).as_posix()
        name = candidate.name
        if name.endswith(".sample") or name.endswith(".disabled"):
            continue
        if name in CONFIG_NAMES:
            found.append((candidate, CONFIG_NAMES[name]))
            continue
        if relative == ".git/config":
            found.append((candidate, GIT_CONFIG))
            continue
        in_hook_dir = (
            root_is_hook_dir
            or any(relative == d or relative.startswith(d + "/") for d in HOOK_DIRS)
            or relative.startswith(".git/hooks/")
        )
        if in_hook_dir and not name.startswith("."):
            found.append((candidate, SCRIPT))
    return found


def parse_file(path: Path, kind: str | None = None) -> Target:
    data = path.read_bytes()
    text = data.decode("utf-8", "replace")
    if kind is None:
        found = discover(path)
        kind = found[0][1] if found else SCRIPT
    if kind == PRE_COMMIT:
        return parse_precommit(text, source=str(path))
    if kind == LEFTHOOK:
        return parse_lefthook(text, source=str(path))
    if kind == GIT_CONFIG:
        return parse_gitconfig(text, source=str(path))
    target = parse_script(text, source=str(path))
    try:
        target.executable = os.access(path, os.X_OK)
    except OSError:  # pragma: no cover
        target.executable = None
    return target


def parse_script(text: str, source: str = "<script>") -> Target:
    """Line-by-line with byte offsets.  Empty lines are kept out of the model
    but still occupy offsets in the file."""
    entries: list[Entry] = []
    offset = 0
    for number, raw in enumerate(text.splitlines(keepends=True), start=1):
        body = raw.rstrip("\r\n")
        if body.strip():
            entries.append(Entry(raw=body, line=number, offset=offset))
        offset += len(raw.encode("utf-8"))
    return Target(
        source=source,
        kind=SCRIPT,
        entries=entries,
        has_shebang=text.startswith("#!"),
    )


def _strip_value(value: str) -> str:
    value = value.strip()
    if " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return value.strip()


def parse_precommit(text: str, source: str = "<pre-commit-config>") -> Target:
    """repo/rev/hook records; each field entry carries its repo group."""
    entries: list[Entry] = []
    offset = 0
    repo_index = -1
    for number, raw in enumerate(text.splitlines(keepends=True), start=1):
        body = raw.rstrip("\r\n")
        match = _FIELD_RE.match(body)
        if match:
            key, value = match.group(2), _strip_value(match.group(3))
            if key in ("repo", "rev", "id", "entry", "language", "args"):
                if key == "repo":
                    repo_index += 1
                entries.append(
                    Entry(raw=value, line=number, offset=offset, key=key, group=f"repo{repo_index}")
                )
        offset += len(raw.encode("utf-8"))
    return Target(source=source, kind=PRE_COMMIT, entries=entries)


def parse_lefthook(text: str, source: str = "<lefthook>") -> Target:
    """Command runs (``run:`` / ``script:``) grouped by command name."""
    entries: list[Entry] = []
    offset = 0
    group = ""
    for number, raw in enumerate(text.splitlines(keepends=True), start=1):
        body = raw.rstrip("\r\n")
        match = _FIELD_RE.match(body)
        if match:
            indent, key, value = len(match.group(1)), match.group(2), _strip_value(match.group(3))
            if key in ("run", "script") and value:
                entries.append(Entry(raw=value, line=number, offset=offset, key=key, group=group))
            elif indent == 2 and value == "":
                group = key
        offset += len(raw.encode("utf-8"))
    return Target(source=source, kind=LEFTHOOK, entries=entries)


def parse_gitconfig(text: str, source: str = "<git-config>") -> Target:
    """Ini-style; keys of interest are hooksPath, insteadOf, fsmonitor."""
    entries: list[Entry] = []
    offset = 0
    section = ""
    for number, raw in enumerate(text.splitlines(keepends=True), start=1):
        body = raw.rstrip("\r\n")
        stripped = body.strip()
        if stripped and not stripped.startswith(("#", ";")):
            section_match = _SECTION_RE.match(body)
            if section_match:
                section = section_match.group(1).strip()
            elif "=" in body:
                key, _, value = body.partition("=")
                key, value = key.strip(), _strip_value(value)
                entries.append(Entry(raw=value, line=number, offset=offset, key=key, group=section))
        offset += len(raw.encode("utf-8"))
    return Target(source=source, kind=GIT_CONFIG, entries=entries)
