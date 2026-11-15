"""Object model: a scanned file, its entries, and the report.

A hook file is scanned as a list of *entries*: one per non-empty line for
scripts, one per meaningful field for config formats (pre-commit hook entries,
lefthook commands, git config keys).  Every entry keeps its line, byte offset
and raw text, because the only useful hook finding is the one that points at
the exact line a maintainer must look at.
"""

from __future__ import annotations

from dataclasses import dataclass, field

SCRIPT = "script"
PRE_COMMIT = "pre-commit-config"
LEFTHOOK = "lefthook-config"
GIT_CONFIG = "git-config"

# Config files and directories that carry hooks, wherever they live.
CONFIG_NAMES = {
    ".pre-commit-config.yaml": PRE_COMMIT,
    ".pre-commit-config.yml": PRE_COMMIT,
    "lefthook.yml": LEFTHOOK,
    "lefthook-local.yml": LEFTHOOK,
}
HOOK_DIRS = (".git/hooks", ".githooks", ".husky", "hooks", "githooks")


@dataclass
class Entry:
    """One scannable line/field of a hook file."""

    raw: str
    line: int
    offset: int
    key: str = ""  # config field name (entry:, run:, hooksPath ...) when structured
    group: str = ""  # enclosing record (repo block, command name, ini section)

    @property
    def saw(self) -> str:
        return " ".join(self.raw.split())[:160]

    @property
    def is_comment(self) -> bool:
        stripped = self.raw.lstrip()
        return stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("::")


@dataclass
class Target:
    """One scanned file: hook script, hook framework config or .git/config."""

    source: str
    kind: str
    entries: list[Entry] = field(default_factory=list)
    executable: bool | None = None  # local filesystem bit, when known
    has_shebang: bool | None = None
    fields: dict[str, str] = field(default_factory=dict)  # structured extras

    def lines_with(self, *keys: str) -> list[Entry]:
        return [e for e in self.entries if e.key in keys]

    @property
    def text(self) -> str:
        return "\n".join(entry.raw for entry in self.entries)


@dataclass
class Finding:
    """One rule conclusion, with the evidence that produced it."""

    rule: str
    severity: str
    message: str
    line: int
    offset: int
    length: int
    saw: str
    fix: str
    where: str
    score: int = 0

    def sort_key(self) -> tuple[int, str, int]:
        from .rules import SEVERITY_ORDER

        return (SEVERITY_ORDER.get(self.severity, 9), self.rule, self.offset)

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "where": self.where,
            "line": self.line,
            "offset": self.offset,
            "offset_hex": f"0x{self.offset:x}",
            "length": self.length,
            "saw": self.saw,
            "fix": self.fix,
        }


@dataclass
class Report:
    source: str
    targets: list[Target] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    rules_run: int = 0
    rule_ids: list[str] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        from .rules import SEVERITY_ORDER

        out = {name: 0 for name in SEVERITY_ORDER}
        for finding in self.findings:
            out[finding.severity] = out.get(finding.severity, 0) + 1
        return out

    def should_fail(self, threshold: str) -> bool:
        from .rules import SEVERITY_ORDER

        if threshold == "none":
            return False
        limit = SEVERITY_ORDER[threshold]
        return any(SEVERITY_ORDER.get(f.severity, 9) <= limit for f in self.findings)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "findings": [f.to_dict() for f in self.findings],
            "counts": self.counts,
            "rules_run": self.rules_run,
        }
