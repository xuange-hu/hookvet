"""MCP facade: six tools over the same engine the CLI runs.

Every tool is a thin wrapper over a function that already exists in this
package, so what an agent sees and what a human runs cannot drift apart.  The
imports of the optional ``mcp`` extra stay inside this module so the core
package keeps its zero-dependency promise.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import demo, render, scanner
from .engine import run
from .model import Report
from .rules import REGISTRY

_SEVERITIES = ("note", "low", "medium", "high", "critical")


def _fail_threshold(name: str) -> int:
    return _SEVERITIES.index(name) if name in _SEVERITIES else -1


def _failed(report: Report, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = _fail_threshold(fail_on)
    return any(_fail_threshold(f.severity) >= threshold for f in report.findings)


def hookvet_scan(path: str, fail_on: str = "high") -> str:
    """Audit a repository's git hooks and hook configs.

    Scans hook scripts (.git/hooks, .githooks, .husky), pre-commit and
    lefthook configs and .git/config in one run, so cross-file findings (an
    active hook with no reviewed copy, a hooksPath that points nowhere) are
    visible.  Returns the text report: severity, rule id, file, line, byte
    offset and the exact line that caused it.  Set fail_on to none, note, low,
    medium, high or critical to decide what a nonzero exit would mean.
    """
    target = Path(path)
    if not target.exists():
        return f"hookvet: no such file or directory: {path}"
    found = scanner.discover(target)
    if not found:
        return f"hookvet: no hook surfaces under {path}"
    targets = [scanner.parse_file(file_path, kind) for file_path, kind in found]
    report = run(targets, target=str(target))
    verdict = "FAIL" if _failed(report, fail_on) else "PASS"
    return f"{verdict} at fail_on={fail_on}\n\n" + render.text(report, color=False)


def hookvet_text(text: str, source: str = "<text>", fail_on: str = "high") -> str:
    """Audit hook script text passed in directly, without touching the filesystem.

    Useful when the hook comes from a conversation, a pull request or a
    generator.  The same rules run as on a file.
    """
    target = scanner.parse_script(text, source=source)
    report = run([target], target=source)
    verdict = "FAIL" if _failed(report, fail_on) else "PASS"
    return f"{verdict} at fail_on={fail_on}\n\n" + render.text(report, color=False)


def hookvet_rules(stage: str | None = None, severity: str | None = None) -> str:
    """List the rule table, filterable by pass (lines, config or relations) or
    by severity, as id, severity, pass and title."""
    rows = []
    for item in sorted(REGISTRY, key=lambda rule: rule.id):
        if stage is not None and item.stage != stage:
            continue
        if severity is not None and item.severity != severity:
            continue
        rows.append(f"{item.id}  {item.severity:<8s} {item.stage:<9s} {item.title}")
    if not rows:
        return "hookvet: no rules match that filter"
    return "\n".join(rows) + f"\n\n{len(rows)} rules"


def hookvet_explain(rule: str) -> str:
    """Explain one rule: what it detects, why it matters, and the fix."""
    wanted = rule.strip().upper()
    for item in REGISTRY:
        if item.id == wanted:
            return (
                f"{item.id}  {item.title}\n"
                f"severity: {item.severity} (score {item.score})   pass: {item.stage}\n\n"
                f"why it matters\n{item.why}\n\n"
                f"fix\n{item.fix}"
            )
    known = ", ".join(item.id for item in sorted(REGISTRY, key=lambda rule: rule.id))
    return f"hookvet: no rule {wanted}. Known ids: {known}"


def hookvet_sarif(path: str) -> str:
    """Audit a repository and return SARIF 2.1.0, ready for a GitHub
    code-scanning upload."""
    target = Path(path)
    if not target.exists():
        return f"hookvet: no such file or directory: {path}"
    found = scanner.discover(target)
    if not found:
        return f"hookvet: no hook surfaces under {path}"
    targets = [scanner.parse_file(file_path, kind) for file_path, kind in found]
    return render.to_sarif(run(targets, target=str(target)))


def hookvet_demo() -> str:
    """Audit a built-in miniature repository that triggers every rule.

    One call proves the parsers, the three passes and the whole table work end
    to end, with no files of your own needed.
    """
    report = demo.report()
    lines = [render.brief(report), ""]
    fired, total = demo.coverage()
    lines.append(f"rules fired: {len(fired)}/{total}")
    missing = sorted(item.id for item in REGISTRY if item.id not in fired)
    if missing:
        lines.append("NOT fired: " + " ".join(missing))
    else:
        lines.append("every rule in the table has a sample that triggers it")
    return "\n".join(lines)


def tool_manifest() -> list[dict[str, str]]:
    """Names and descriptions, for a CLI self-check and for tests."""
    tools = [
        hookvet_scan,
        hookvet_text,
        hookvet_rules,
        hookvet_explain,
        hookvet_sarif,
        hookvet_demo,
    ]
    return [{"name": tool.__name__, "description": tool.__doc__ or ""} for tool in tools]


def build_server() -> Any:
    """Build the MCP server, importing the optional extra lazily."""
    from mcp.server.fastmcp import FastMCP

    server = FastMCP("hookvet")
    server.tool()(hookvet_scan)
    server.tool()(hookvet_text)
    server.tool()(hookvet_rules)
    server.tool()(hookvet_explain)
    server.tool()(hookvet_sarif)
    server.tool()(hookvet_demo)
    return server


def main() -> None:
    build_server().run()


if __name__ == "__main__":  # pragma: no cover
    main()
