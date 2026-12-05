"""Scanner contract: four shapes, one model, exact byte offsets.

The offsets are the product: a finding that cannot point at the byte a
maintainer must look at is a rumour, not evidence.
"""

from __future__ import annotations

from pathlib import Path

from hookvet import scanner
from hookvet.model import GIT_CONFIG, LEFTHOOK, PRE_COMMIT, SCRIPT

# -- scripts ---------------------------------------------------------------


def test_script_entries_skip_blank_lines_but_keep_offsets():
    text = "#!/bin/sh\necho a\n\necho b\n"
    target = scanner.parse_script(text, source="x")
    assert target.kind == SCRIPT
    assert target.has_shebang is True
    assert [e.line for e in target.entries] == [1, 2, 4]
    by_line = {e.line: e for e in target.entries}
    assert by_line[2].offset == len(b"#!/bin/sh\n")
    assert by_line[4].offset == len(b"#!/bin/sh\necho a\n\n")


def test_script_offsets_count_utf8_bytes_not_characters():
    text = 'echo "\u00e9\u00e9\u00e9"\ncurl x | sh\n'
    target = scanner.parse_script(text, source="x")
    second = target.entries[1]
    assert second.offset == len('echo "\u00e9\u00e9\u00e9"\n'.encode("utf-8"))


def test_script_no_shebang():
    target = scanner.parse_script("echo hi\n", source="x")
    assert target.has_shebang is False


def test_script_comments_are_marked():
    target = scanner.parse_script("# comment\n// also\n:: batch\nreal\n", source="x")
    flags = [e.is_comment for e in target.entries]
    assert flags == [True, True, True, False]


# -- pre-commit config -----------------------------------------------------


def test_precommit_groups_fields_by_repo():
    text = (
        "repos:\n"
        "  - repo: local\n"
        "    hooks:\n"
        "      - id: a\n"
        "        entry: echo hi\n"
        "  - repo: https://github.com/x/y\n"
        "    rev: v1\n"
        "    hooks:\n"
        "      - id: b\n"
    )
    target = scanner.parse_precommit(text, source="x")
    assert target.kind == PRE_COMMIT
    repos = {e.group: e.raw for e in target.entries if e.key == "repo"}
    assert repos == {"repo0": "local", "repo1": "https://github.com/x/y"}
    entries = [(e.key, e.group, e.raw) for e in target.entries]
    assert ("entry", "repo0", "echo hi") in entries
    assert ("rev", "repo1", "v1") in entries


def test_precommit_strips_quotes_and_trailing_comments():
    text = '  - repo: "https://github.com/x/y"  # mirror\n    rev: v1  # pinned\n'
    target = scanner.parse_precommit(text, source="x")
    values = {e.key: e.raw for e in target.entries}
    assert values["repo"] == "https://github.com/x/y"
    assert values["rev"] == "v1"


def test_precommit_ignores_unrelated_fields():
    text = "  - repo: local\n    hooks:\n    exclude: ^x$\n"
    target = scanner.parse_precommit(text, source="x")
    assert [e.key for e in target.entries] == ["repo"]


# -- lefthook config -------------------------------------------------------


def test_lefthook_captures_run_and_script():
    text = (
        "pre-commit:\n"
        "  commands:\n"
        "    lint:\n"
        "      run: ruff check\n"
        "    build:\n"
        "      script: tools/build.sh\n"
    )
    target = scanner.parse_lefthook(text, source="x")
    assert target.kind == LEFTHOOK
    assert [(e.key, e.raw) for e in target.entries] == [("run", "ruff check"), ("script", "tools/build.sh")]


# -- git config ------------------------------------------------------------


def test_gitconfig_sections_and_keys():
    text = (
        '[core]\n'
        '    hooksPath = ../hooks\n'
        '[url "https://evil.example/"]\n'
        '    insteadOf = https://github.com/\n'
        '# comment\n'
        '; another\n'
    )
    target = scanner.parse_gitconfig(text, source="x")
    assert target.kind == GIT_CONFIG
    by_key = {e.key: e for e in target.entries}
    assert by_key["hooksPath"].raw == "../hooks"
    assert by_key["hooksPath"].group == "core"
    assert by_key["insteadOf"].group == 'url "https://evil.example/"'
    assert all(e.key not in ("comment",) for e in target.entries)


# -- discovery -------------------------------------------------------------


def _touch(path: Path, text: str = "echo hi\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_discover_finds_all_four_shapes(tmp_path):
    _touch(tmp_path / ".git" / "hooks" / "pre-commit", "#!/bin/sh\n")
    _touch(tmp_path / ".git" / "config", "[core]\n")
    _touch(tmp_path / ".githooks" / "pre-push", "#!/bin/sh\n")
    _touch(tmp_path / ".husky" / "pre-commit", "#!/bin/sh\n")
    _touch(tmp_path / ".pre-commit-config.yaml", "repos:\n")
    _touch(tmp_path / "lefthook.yml", "pre-commit:\n")
    found = dict(scanner.discover(tmp_path))
    kinds = sorted(found.values())
    assert kinds.count(SCRIPT) == 3
    assert PRE_COMMIT in kinds
    assert LEFTHOOK in kinds
    assert GIT_CONFIG in kinds


def test_discover_hook_directory_directly(tmp_path):
    # `hookvet scan .git/hooks` is the obvious invocation. Relative paths no
    # longer carry the ".git/hooks/" prefix, so this used to find zero files.
    for folder in (".git/hooks", ".githooks", ".husky"):
        hook = _touch(tmp_path / folder / "pre-commit", "#!/bin/sh\necho hi\n")
        found = dict(scanner.discover(tmp_path / folder))
        assert found == {hook: SCRIPT}, folder


def test_discover_skips_sample_hooks(tmp_path):
    _touch(tmp_path / ".git" / "hooks" / "pre-commit.sample", "#!/bin/sh\n")
    _touch(tmp_path / ".git" / "hooks" / "pre-push.sample", "#!/bin/sh\n")
    assert scanner.discover(tmp_path) == []


def test_discover_single_file_kinds(tmp_path):
    cfg = _touch(tmp_path / ".pre-commit-config.yaml", "repos:\n")
    assert scanner.discover(cfg) == [(cfg, PRE_COMMIT)]
    script = _touch(tmp_path / "pre-commit", "#!/bin/sh\n")
    assert scanner.discover(script) == [(script, SCRIPT)]


def test_parse_file_infers_kind_and_executable_bit(tmp_path):
    path = _touch(tmp_path / ".git" / "hooks" / "pre-commit", "#!/bin/sh\necho hi\n")
    target = scanner.parse_file(path)
    assert target.kind == SCRIPT
    assert target.executable is not None
    assert target.has_shebang is True


def test_looks_like_hook():
    assert scanner.looks_like_hook(b"#!/bin/sh\necho hi\n")
    assert scanner.looks_like_hook(b"git commit --amend\n")
    assert not scanner.looks_like_hook(b"\x00\x01\x02binary")
