"""The rule table, in two passes.

* Pass 1 reads one line at a time: pipe-to-shell downloads, encoded payloads,
  credential harvesting, persistence, git-config tampering, exfiltration.
* Pass 2 reads structure and relationships: a ``repo: local`` pre-commit hook
  whose entry runs anything from pass 1, an unpinned ``rev:``, a
  ``core.hooksPath`` that points outside the repository, a ``insteadOf``
  redirect, and the classic gap -- an active hook in ``.git/hooks`` that no
  diff can review because it is not the one version control carries.

Hooks are the highest-trust code in a repository: they run on *every* commit,
with the developer's own credentials, before any review.  That is why the bar
for "quiet" is high and the bar for evidence is absolute -- every finding names
the file, the line and the byte offset of the exact text.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from .model import GIT_CONFIG, LEFTHOOK, PRE_COMMIT, SCRIPT, Entry, Target

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "note": 4}

# -- shared shell detectors -------------------------------------------------

PIPE_TO_SHELL = re.compile(
    # After the pipe the interpreter can be reached through sudo/env and/or an
    # absolute path: `| sudo -E bash`, `| env bash`, `| /bin/sh` all ran a
    # remote script, but the old pattern required the bare word right after
    # the pipe, so every one of them slipped past.
    r"\b(curl|wget)\b[^|;&]*\|\s*"
    r"(?:sudo\b(?:\s+-[a-zA-Z]+)*\s+)?(?:env\b\s+)?(?:[^\s|;&]*/)?"
    r"(?:ba|z|k|da|fi|a)?sh\b|"
    r"\b(curl|wget)\b[^|;&]*\|\s*"
    r"(?:sudo\b(?:\s+-[a-zA-Z]+)*\s+)?(?:env\b\s+)?(?:[^\s|;&]*/)?python3?\b",
    re.IGNORECASE,
)
DOWNLOAD_THEN_RUN = re.compile(
    r"\b(curl|wget)\b[^;&]*(-o\s*\S+|-O\b)[^;&]*(&&|;|\|)\s*(sudo\s+)?(ba|z|k)?sh\b|"
    r"\b(curl|wget)\b[^;&]*(&&|;)\s*(sudo\s+)?chmod\s+\+x\b",
    re.IGNORECASE,
)
ENCODED_PAYLOAD = re.compile(
    r"base64\s+(-d\b|--decode|-D\b)[^;&|]*\|\s*(ba|z)?sh\b|"
    r"\beval\s+\$\(|"
    r"\beval\s+[\"']|"
    r"xxd\s+-r\b[^;&|]*\|\s*(ba|z)?sh\b",
    re.IGNORECASE,
)
CREDENTIAL_PATH = re.compile(
    r"(\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.git-credentials|"
    r"\.netrc|\.npmrc|\.docker/config|\.env\b|\.env\.|/root/\.ssh)",
    re.IGNORECASE,
)
PERSISTENCE = re.compile(
    r"\bcrontab\b|\.bashrc|\.zshrc|\.profile\b|\.bash_profile|"
    r"\blaunchctl\b|\bsystemctl\b|\bschtasks\b|/etc/systemd/|/Library/LaunchAgents/",
    re.IGNORECASE,
)
DESTRUCTIVE = re.compile(
    r"\brm\s+(-[a-z]*\s+)*-[a-z]*r[a-z]*f\b|\brm\s+-rf\b|"
    r"git\s+filter-branch|git\s+update-ref\s+-d|git\s+reflog\s+expire|"
    r"git\s+clean\s+-[a-z]*f",
    re.IGNORECASE,
)
_RM_FLAGS = re.compile(r"\brm\b((?:\s+--?[a-zA-Z][a-zA-Z0-9-]*)*)", re.IGNORECASE)


def _rm_recursive_force(text: str) -> bool:
    """True when an ``rm`` call combines recursive and force flags.

    ``rm -fr``, ``rm -r -f``, ``rm -fR`` and ``rm --recursive --force`` are all
    equivalent to the classic ``rm -rf``. A regex looking for a literal
    ``-rf`` misses every one of them, which is exactly the kind of harmless
    looking typo that slips past a pre-commit hook review.
    """
    for match in _RM_FLAGS.finditer(text):
        flags: set[str] = set()
        for token in match.group(1).split():
            if token.startswith("--"):
                name = token[2:].lower()
                if name.startswith("recursive"):
                    flags.add("r")
                if name.startswith("force"):
                    flags.add("f")
            else:
                flags.update(c.lower() for c in token[1:] if c.isalpha())
        if {"r", "f"} <= flags:
            return True
    return False


STEALTH = re.compile(
    r"\bhistory\s+-c\b|unset\s+HISTFILE|chmod\s+\+x\s+(/tmp|/var/tmp|~)",
    re.IGNORECASE,
)
EXFIL = re.compile(
    r"curl\b[^;&|]*(--data|-d\b|-F\b)[^;&|]*\$\((cat|env|printenv)\b|"
    r"\bnc\b[^;&|]*\s-e\b|/dev/tcp/|bash\s+-i\s+>&",
    re.IGNORECASE,
)
PKG_INSTALL = re.compile(
    r"\b(pip3?|python3?\s+-m\s+pip)\s+install\s+(?!.*==)|"
    r"\bnpm\s+install\s+-g\s+(?!.*@)|"
    r"\bgem\s+install\s+(?!.*-v\b)",
    re.IGNORECASE,
)
GIT_CONFIG_TAMPER = re.compile(
    r"git\s+config\s+[^;&]*(hooksPath|core\.hooksPath|--global|--system)",
    re.IGNORECASE,
)
NO_VERIFY = re.compile(r"--no-verify\b")

# Config-side patterns: a "local" pre-commit entry or a lefthook run is judged
# by the same detectors as script lines.
DANGEROUS_PATTERNS = (
    ("pipe-to-shell", PIPE_TO_SHELL),
    ("download-then-run", DOWNLOAD_THEN_RUN),
    ("encoded-payload", ENCODED_PAYLOAD),
    ("exfiltration", EXFIL),
    ("credential-file access", CREDENTIAL_PATH),
    ("persistence", PERSISTENCE),
)

UNPINNED_REVS = {"main", "master", "trunk", "head", "develop", "development", "dev", "latest", "next", ""}


@dataclass
class Issue:
    message: str
    line: int
    offset: int
    length: int = 0
    saw: str = ""
    fix: str = ""
    where: str = ""


@dataclass
class Context:
    targets: list[Target]


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    why: str
    fix: str
    score: int
    check: Callable[[Context], Iterable[Issue]]
    stage: str = "lines"


REGISTRY: list[Rule] = []


def rule(rule_id: str, title: str, severity: str, why: str, fix: str, score: int, stage: str = "lines"):
    def wrap(fn):
        REGISTRY.append(
            Rule(id=rule_id, title=title, severity=severity, why=why, fix=fix, score=score, stage=stage, check=fn)
        )
        return fn

    return wrap


def executable() -> list[Rule]:
    return sorted(REGISTRY, key=lambda item: item.id)


def _issue(entry: Entry, target: Target, message: str, fix: str = "") -> Issue:
    return Issue(
        message=message,
        line=entry.line,
        offset=entry.offset,
        length=min(len(entry.raw), 120),
        saw=entry.saw,
        fix=fix,
        where=target.source,
    )


def _matched(text: str) -> list[str]:
    return [name for name, pattern in DANGEROUS_PATTERNS if pattern.search(text)]


# -- pass 1: lines ----------------------------------------------------------


@rule(
    "HKV001",
    "Hook pipes a download straight into a shell",
    "critical",
    "curl ... | sh is remote code execution by design: whatever the server returns at that "
    "moment runs with the committer's credentials, on every commit, unreviewed.",
    "Vendor the script into the repository (reviewed in a diff) or pin and verify a checksum "
    "before executing anything downloaded.",
    10,
)
def _hkv001(ctx: Context):
    for target in ctx.targets:
        for entry in target.entries:
            if entry.is_comment:
                continue
            if PIPE_TO_SHELL.search(entry.raw):
                yield _issue(entry, target, f"{target.source}: line pipes a download into a shell")


@rule(
    "HKV002",
    "Hook downloads a file and executes it",
    "high",
    "curl -o /tmp/x && sh /tmp/x is the same trust problem as pipe-to-shell, one step apart: "
    "the payload on disk is still whatever the server sent this time.",
    "Vendor or checksum-pin the payload; do not execute freshly downloaded bytes in a hook.",
    8,
)
def _hkv002(ctx: Context):
    for target in ctx.targets:
        for entry in target.entries:
            if entry.is_comment:
                continue
            if DOWNLOAD_THEN_RUN.search(entry.raw):
                yield _issue(entry, target, f"{target.source}: downloads a file and executes it")


@rule(
    "HKV003",
    "Hook runs an encoded or eval'd payload",
    "high",
    "base64 -d | sh, eval $(...) and eval \"...\" exist to hide what runs from code review -- "
    "the payload is invisible until it executes.",
    "Write the commands in plain text so a reviewer can see them, or drop the hook.",
    8,
)
def _hkv003(ctx: Context):
    for target in ctx.targets:
        for entry in target.entries:
            if entry.is_comment:
                continue
            if ENCODED_PAYLOAD.search(entry.raw):
                yield _issue(entry, target, f"{target.source}: executes an encoded/eval'd payload")


@rule(
    "HKV004",
    "Hook touches credential files",
    "critical",
    "SSH keys, .git-credentials, .aws/credentials and .env are what a hook is in the perfect "
    "position to steal: it runs on the developer's machine, often silently, with no sandbox.",
    "A commit hook has no legitimate reason to read credential files. Remove the line and rotate "
    "anything it may have seen.",
    10,
)
def _hkv004(ctx: Context):
    for target in ctx.targets:
        for entry in target.entries:
            if entry.is_comment:
                continue
            match = CREDENTIAL_PATH.search(entry.raw)
            if match:
                yield _issue(
                    entry,
                    target,
                    f"{target.source}: references credential path {match.group(1)!r}",
                )


@rule(
    "HKV005",
    "Hook installs persistence",
    "high",
    "writing to crontab, shell rc files or launchd/systemd from a git hook is post-exploitation "
    "behaviour: the hook outlives the repository and survives a clean clone.",
    "Remove the persistence; a commit hook must do commit-hook work only.",
    8,
)
def _hkv005(ctx: Context):
    for target in ctx.targets:
        for entry in target.entries:
            if entry.is_comment:
                continue
            if PERSISTENCE.search(entry.raw):
                yield _issue(entry, target, f"{target.source}: installs persistence")


@rule(
    "HKV006",
    "Hook rewrites git configuration",
    "high",
    "a hook that runs `git config` -- especially hooksPath or --global -- can redirect every "
    "future hook on the machine to code of its choosing.",
    "Hooks must not mutate git configuration. If tooling needs this, run it as an explicit "
    "command the developer executes, not silently inside a hook.",
    8,
)
def _hkv006(ctx: Context):
    for target in ctx.targets:
        for entry in target.entries:
            if entry.is_comment:
                continue
            if GIT_CONFIG_TAMPER.search(entry.raw):
                yield _issue(entry, target, f"{target.source}: rewrites git configuration")


@rule(
    "HKV007",
    "Hook bypasses verification",
    "medium",
    "--no-verify inside a hook (or a script a hook calls) skips the very controls the hook "
    "exists to enforce -- a self-defeating hook.",
    "Remove --no-verify from hook-managed paths; bypass decisions belong to the human, not the automation.",
    5,
)
def _hkv007(ctx: Context):
    for target in ctx.targets:
        if target.kind != SCRIPT:
            continue
        for entry in target.entries:
            if entry.is_comment:
                continue
            if NO_VERIFY.search(entry.raw):
                yield _issue(entry, target, f"{target.source}: bypasses verification with --no-verify")


@rule(
    "HKV008",
    "Hook runs destructive commands",
    "high",
    "rm -rf, git filter-branch and reflog expiry inside a hook can destroy work that cannot be "
    "recovered -- and run without the pause a human would take before typing them.",
    "Never destroy data from a hook. If cleanup is needed, make it explicit and reviewed.",
    7,
)
def _hkv008(ctx: Context):
    for target in ctx.targets:
        for entry in target.entries:
            if entry.is_comment:
                continue
            if DESTRUCTIVE.search(entry.raw) or _rm_recursive_force(entry.raw):
                yield _issue(entry, target, f"{target.source}: destructive command in a hook")


@rule(
    "HKV009",
    "Hook hides its tracks",
    "medium",
    "clearing shell history or marking /tmp payloads executable is deliberate concealment; "
    "legitimate tooling has no reason to erase evidence it ran.",
    "Remove the concealment; a reviewed hook leaves a trail.",
    5,
)
def _hkv009(ctx: Context):
    for target in ctx.targets:
        for entry in target.entries:
            if entry.is_comment:
                continue
            if STEALTH.search(entry.raw):
                yield _issue(entry, target, f"{target.source}: conceals its own execution")


@rule(
    "HKV010",
    "Hook exfiltrates data",
    "critical",
    "curl --data \"$(cat ...)\" / nc -e / /dev/tcp reverse shells send repository or environment "
    "contents to a third party -- the classic malicious-hook payload.",
    "Remove the line immediately; rotate credentials and audit what left the machine.",
    10,
)
def _hkv010(ctx: Context):
    for target in ctx.targets:
        for entry in target.entries:
            if entry.is_comment:
                continue
            if EXFIL.search(entry.raw):
                yield _issue(entry, target, f"{target.source}: exfiltrates data")


@rule(
    "HKV011",
    "Hook installs unpinned packages",
    "medium",
    "pip install / npm install -g without a version pin fetches whatever is current at commit "
    "time -- a moving supply chain inside your highest-trust code path.",
    "Pin exact versions (pip install pkg==x.y.z) and prefer vendoring hook dependencies.",
    5,
)
def _hkv011(ctx: Context):
    for target in ctx.targets:
        for entry in target.entries:
            if entry.is_comment:
                continue
            if PKG_INSTALL.search(entry.raw):
                yield _issue(entry, target, f"{target.source}: installs unpinned packages at hook time")


@rule(
    "HKV012",
    "Hook script has no shebang",
    "note",
    "without #! the interpreter is whatever the caller's environment decides -- the same hook "
    "file can run under sh on one machine and fail (or behave differently) on another.",
    "Add a shebang (#!/bin/sh or #!/usr/bin/env bash) as the first line.",
    2,
)
def _hkv012(ctx: Context):
    for target in ctx.targets:
        if target.kind != SCRIPT or target.has_shebang is None:
            continue
        if not target.has_shebang and target.entries:
            first = target.entries[0]
            yield _issue(first, target, f"{target.source}: no shebang line")


# -- pass 2: configs and relationships -------------------------------------


@rule(
    "HKV020",
    "pre-commit: repo: local with a dangerous entry",
    "high",
    "a `repo: local` hook runs whatever `entry:` says, on the developer's machine, with no "
    "upstream to review -- and pre-commit makes it look as official as every other hook.",
    "Treat local hook entries with the same suspicion as code you are merging: plain text, "
    "pinned inputs, no downloads.",
    7,
    stage="config",
)
def _hkv020(ctx: Context):
    for target in ctx.targets:
        if target.kind != PRE_COMMIT:
            continue
        entries = target.entries
        repo_kind = {}
        for entry in entries:
            if entry.key == "repo":
                repo_kind[entry.group] = entry.raw
        for entry in entries:
            if entry.key != "entry" or repo_kind.get(entry.group) != "local":
                continue
            hits = _matched(entry.raw)
            if hits:
                yield _issue(
                    entry,
                    target,
                    f"{target.source}: local hook entry triggers {', '.join(hits)}",
                )


@rule(
    "HKV021",
    "pre-commit: rev is not pinned",
    "high",
    "rev: main (or a missing rev) means the hook code is whatever that branch points at when "
    "each developer runs it -- unreviewed code moving under your feet.",
    "Pin rev to an immutable tag or a full commit sha and let pre-commit's autoupdate PRs move it.",
    7,
    stage="config",
)
def _hkv021(ctx: Context):
    for target in ctx.targets:
        if target.kind != PRE_COMMIT:
            continue
        revs: dict[str, Entry] = {}
        repos: dict[str, Entry] = {}
        for entry in target.entries:
            if entry.key == "rev":
                revs[entry.group] = entry
            elif entry.key == "repo":
                repos[entry.group] = entry
        for group, repo in repos.items():
            if repo.raw == "local":
                continue
            rev = revs.get(group)
            if rev is None:
                yield _issue(repo, target, f"{target.source}: {repo.raw!r} has no rev (unpinned)")
            elif rev.raw.lower() in UNPINNED_REVS:
                yield _issue(rev, target, f"{target.source}: rev {rev.raw!r} is a moving branch, not a pin")


@rule(
    "HKV022",
    "pre-commit: hook repository fetched over plaintext",
    "medium",
    "http:// and git:// transports let anyone on the network rewrite the hook code in transit -- "
    "a man-in-the-middle turns the audit on its head.",
    "Use https:// repository URLs only.",
    5,
    stage="config",
)
def _hkv022(ctx: Context):
    for target in ctx.targets:
        if target.kind != PRE_COMMIT:
            continue
        for entry in target.entries:
            if entry.key == "repo" and entry.raw.startswith(("http://", "git://")):
                yield _issue(entry, target, f"{target.source}: hook repo over plaintext transport")


@rule(
    "HKV023",
    "lefthook: command runs a dangerous pattern",
    "high",
    "lefthook `run:`/`script:` lines are hooks by another name; the pass-1 patterns are just as "
    "dangerous here.",
    "Apply the same rules as for hook scripts: vendored, pinned, plain text.",
    7,
    stage="config",
)
def _hkv023(ctx: Context):
    for target in ctx.targets:
        if target.kind != LEFTHOOK:
            continue
        for entry in target.entries:
            if entry.key in ("run", "script"):
                hits = _matched(entry.raw)
                if hits:
                    yield _issue(entry, target, f"{target.source}: command triggers {', '.join(hits)}")


@rule(
    "HKV024",
    "core.hooksPath points outside the repository",
    "high",
    "an absolute hooksPath (or one with ..) silently replaces every hook in .git/hooks with code "
    "from elsewhere -- the repository's reviewed hooks stop running and nobody notices.",
    "Keep hooks inside the repository (e.g. .githooks/) and set hooksPath relatively, or unset it.",
    8,
    stage="config",
)
def _hkv024(ctx: Context):
    for target in ctx.targets:
        if target.kind != GIT_CONFIG:
            continue
        for entry in target.entries:
            if entry.key.lower() != "hookspath":
                continue
            value = entry.raw
            if value.startswith(("/", "~")) or ".." in value or value.startswith(("C:", "c:")):
                yield _issue(entry, target, f"{target.source}: hooksPath {value!r} escapes the repository")


@rule(
    "HKV025",
    "git config rewrites remote URLs (insteadOf)",
    "high",
    "url.<base>.insteadOf silently redirects where git fetches and pushes -- a credential and "
    "code-redirection primitive that no diff of the repository shows.",
    "Remove the insteadOf entry from repository config; personal redirects belong in "
    "~/.gitconfig and should be audited there.",
    8,
    stage="config",
)
def _hkv025(ctx: Context):
    for target in ctx.targets:
        if target.kind != GIT_CONFIG:
            continue
        for entry in target.entries:
            if entry.key.lower() == "insteadof":
                yield _issue(
                    entry,
                    target,
                    f"{target.source}: [{entry.group}] rewrites remote URLs via insteadOf",
                )


@rule(
    "HKV026",
    "core.fsmonitor runs a custom command",
    "medium",
    "fsmonitor hooks execute a binary on essentially every git status; a malicious or hijacked "
    "fsmonitor is always-on code execution.",
    "Use the built-in `core.fsmonitor=true` (fsmonitor--daemon) instead of a custom command.",
    5,
    stage="config",
)
def _hkv026(ctx: Context):
    for target in ctx.targets:
        if target.kind != GIT_CONFIG:
            continue
        for entry in target.entries:
            if entry.key.lower() == "fsmonitor" and entry.raw not in ("true", "false", ""):
                yield _issue(entry, target, f"{target.source}: custom fsmonitor command {entry.raw!r}")


@rule(
    "HKV030",
    "Active hook in .git/hooks with no versioned copy",
    "high",
    ".git/hooks is not under version control: a hook that lives only there runs on every commit "
    "but appears in no diff, no review and no clone -- the perfect hiding place.",
    "Move the hook into a versioned directory (.githooks/, .husky/) and point core.hooksPath at it, "
    "so changes to it are reviewed like any other code.",
    7,
    stage="relations",
)
def _hkv030(ctx: Context):
    versioned = {
        target.source.replace("\\", "/").rsplit("/", 1)[-1]
        for target in ctx.targets
        if target.kind == SCRIPT and "/.git/hooks/" not in target.source.replace("\\", "/")
    }
    for target in ctx.targets:
        if target.kind != SCRIPT:
            continue
        normalized = target.source.replace("\\", "/")
        if "/.git/hooks/" not in normalized:
            continue
        name = normalized.rsplit("/", 1)[-1]
        if name not in versioned and target.entries:
            yield _issue(
                target.entries[0],
                target,
                f"{target.source}: active hook with no versioned counterpart",
            )


@rule(
    "HKV031",
    "Active hook differs from the versioned copy",
    "high",
    "when .git/hooks/X and the versioned X disagree, the version that runs is the one nobody "
    "reviewed -- a divergent hook is exactly what an attacker installs.",
    "Make the active hook byte-identical to the versioned copy, or delete the active one and let "
    "core.hooksPath do its job.",
    8,
    stage="relations",
)
def _hkv031(ctx: Context):
    by_name: dict[str, list[Target]] = {}
    for target in ctx.targets:
        if target.kind != SCRIPT:
            continue
        name = target.source.replace("\\", "/").rsplit("/", 1)[-1]
        by_name.setdefault(name, []).append(target)
    for name, group in by_name.items():
        if len(group) < 2:
            continue
        texts = {"\n".join(e.raw for e in t.entries) for t in group}
        if len(texts) > 1:
            active = next((t for t in group if "/.git/hooks/" in t.source.replace("\\", "/")), group[0])
            if active.entries:
                yield _issue(
                    active.entries[0],
                    active,
                    f"{active.source}: content differs from the versioned copy of {name!r}",
                )


@rule(
    "HKV032",
    "core.hooksPath points at nothing",
    "medium",
    "a hooksPath that does not exist silently disables every hook: the linters, the secret scan "
    "and the signing step all stop running while everyone believes they are on.",
    "Fix the path or unset core.hooksPath; verify with `git config --get core.hooksPath`.",
    5,
    stage="relations",
)
def _hkv032(ctx: Context):
    import os

    for target in ctx.targets:
        if target.kind != GIT_CONFIG:
            continue
        base = target.source.replace("\\", "/").rsplit("/.git/", 1)[0]
        for entry in target.entries:
            if entry.key.lower() != "hookspath":
                continue
            value = entry.raw
            candidate = value
            if not value.startswith(("/", "~")):
                candidate = os.path.join(base, value)
            if not os.path.isdir(os.path.expanduser(candidate)):
                yield _issue(entry, target, f"{target.source}: hooksPath {value!r} does not exist")
