"""Run every rule over the parsed hook surface.

Rules run in id order, which keeps a report stable between runs -- two runs
over one repository must produce byte-identical output or a CI diff of that
output means nothing.
"""

from __future__ import annotations

from .model import Finding, Report, Target
from .rules import Context, executable


def run(targets: list[Target], target: str | None = None) -> Report:
    """Evaluate every rule against ``targets`` and return the sorted report."""
    ctx = Context(targets=targets)
    table = executable()
    findings: list[Finding] = []
    for item in table:
        for issue in item.check(ctx) or ():
            findings.append(
                Finding(
                    rule=item.id,
                    severity=item.severity,
                    message=issue.message,
                    line=issue.line,
                    offset=issue.offset,
                    length=issue.length,
                    saw=issue.saw,
                    fix=issue.fix or item.fix,
                    where=issue.where,
                    score=item.score,
                )
            )
    findings.sort(key=lambda finding: finding.sort_key())
    return Report(
        source=target or (targets[0].source if targets else "<empty>"),
        targets=targets,
        findings=findings,
        rules_run=len(table),
        rule_ids=[item.id for item in table],
    )


__all__ = ["run"]
