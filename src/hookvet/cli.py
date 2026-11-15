"""The command line.

Exit codes follow the usual convention so it can gate a CI job: 0 when nothing
at or above ``--fail-on`` was found, 1 when something was, 2 when the input
could not be read at all.

Unlike a per-file linter, ``scan`` parses every hook surface under a path and
runs the table once over the whole set -- the relations pass (HKV030-032) only
works when the active hooks, the versioned copies and the git config are in the
same run.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import demo, render, scanner
from .__about__ import __version__
from .engine import run
from .model import Report
from .rules import REGISTRY

_SEVERITIES = ("note", "low", "medium", "high", "critical")


def _configure_output() -> None:
    """Windows defaults to cp1252; the report carries offsets and box-drawing."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            with contextlib.suppress(ValueError, OSError):  # pragma: no cover
                reconfigure(encoding="utf-8", errors="replace")


def _threshold(name: str) -> int:
    return _SEVERITIES.index(name)


def _failed(report: Report, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = _threshold(fail_on)
    return any(_threshold(f.severity) >= threshold for f in report.findings)


def _scan_one(path: Path) -> Report | str:
    """One report per path argument; an error string when nothing was found."""
    if not path.exists():
        return f"no such file or directory: {path}"
    found = scanner.discover(path)
    if not found:
        return f"no hook surfaces under {path}"
    targets = []
    for file_path, kind in found:
        try:
            targets.append(scanner.parse_file(file_path, kind))
        except scanner.ScanError as exc:
            return f"{file_path}: {exc}"
    return run(targets, target=str(path))


def _emit(report: Report, args: argparse.Namespace) -> int:
    if args.json:
        print(render.to_json(report))
    elif args.sarif:
        print(render.to_sarif(report))
    elif not getattr(args, "quiet", False):
        color = not getattr(args, "no_color", False) and sys.stdout.isatty()
        print(render.text(report, color=color, explain=args.explain))
    return 1 if _failed(report, args.fail_on) else 0


def _cmd_scan(args: argparse.Namespace) -> int:
    exit_code = 0
    seen = False
    for raw in args.paths:
        result = _scan_one(Path(raw))
        if isinstance(result, str):
            print(f"hookvet: {result}", file=sys.stderr)
            exit_code = max(exit_code, 2)
            continue
        seen = True
        exit_code = max(exit_code, _emit(result, args))
    if not seen and exit_code == 0:
        print("hookvet: no hook surfaces found", file=sys.stderr)
        return 2
    return exit_code


def _cmd_text(args: argparse.Namespace) -> int:
    text = args.text.read() if hasattr(args.text, "read") else args.text
    target = scanner.parse_script(text, source=args.source)
    return _emit(run([target], target=args.source), args)


def _cmd_demo(args: argparse.Namespace) -> int:
    report = demo.report()
    if not args.quiet:
        color = not args.no_color and sys.stdout.isatty()
        print(render.text(report, color=color))
    fired, total = demo.coverage()
    missing = sorted(rule.id for rule in REGISTRY if rule.id not in fired)
    print(f"corpus: 1 miniature repository ({len(report.targets)} files), findings: {len(report.findings)}")
    print(f"rules fired: {len(fired)}/{total}")
    if missing:
        print(f"NOT fired: {' '.join(missing)}")
        return 1
    print("every rule in the table has a sample that triggers it")
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    table = sorted(REGISTRY, key=lambda item: item.id)
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "id": item.id,
                        "title": item.title,
                        "severity": item.severity,
                        "score": item.score,
                        "stage": item.stage,
                        "why": item.why,
                        "fix": item.fix,
                    }
                    for item in table
                ],
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if args.markdown:
        from . import rulebook

        sys.stdout.write(rulebook.full_markdown())
        return 0
    for item in table:
        print(f"{item.id}  {item.severity:<8s} stage {item.stage:<9s} {item.title}")
    print(f"\n{len(table)} rules")
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    wanted = args.rule.upper()
    for item in REGISTRY:
        if item.id == wanted:
            print(f"{item.id}  {item.title}")
            print(f"severity: {item.severity} (score {item.score})   stage: {item.stage}")
            print(f"\nwhy it matters\n{item.why}")
            print(f"\nfix\n{item.fix}")
            return 0
    print(f"hookvet: no rule {wanted}", file=sys.stderr)
    return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hookvet",
        description="Audit git hooks and hook configs: pipe-to-shell, encoded payloads, "
        "credential harvesting, persistence, unpinned pre-commit revs, hooksPath escapes.",
    )
    parser.add_argument("--version", action="version", version=f"hookvet {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="audit a repository (or a single hook file)")
    scan.add_argument("paths", nargs="+", help="repository root, hooks directory or file")
    scan.add_argument("--json", action="store_true", help="JSON report")
    scan.add_argument("--sarif", action="store_true", help="SARIF 2.1.0 report")
    scan.add_argument("--no-color", action="store_true")
    scan.add_argument("--quiet", action="store_true", help="no report, exit code only")
    scan.add_argument("--explain", action="store_true", help="print the reasoning behind each finding")
    scan.add_argument(
        "--fail-on",
        choices=["none", *_SEVERITIES],
        default="high",
        help="exit 1 at or above this severity (default: high)",
    )
    scan.set_defaults(func=_cmd_scan)

    text = sub.add_parser("text", help="audit hook script text passed on stdin or as an argument")
    text.add_argument("text", nargs="?", default=None, help="script text (reads stdin when omitted)")
    text.add_argument("--source", default="<text>", help="source label for the report")
    text.add_argument("--json", action="store_true")
    text.add_argument("--sarif", action="store_true")
    text.add_argument("--explain", action="store_true")
    text.add_argument(
        "--fail-on",
        choices=["none", *_SEVERITIES],
        default="high",
        help="exit 1 at or above this severity (default: high)",
    )
    text.set_defaults(func=_cmd_text)

    show = sub.add_parser("demo", help="audit a built-in corpus that fires every rule")
    show.add_argument("--no-color", action="store_true")
    show.add_argument("--quiet", action="store_true")
    show.set_defaults(func=_cmd_demo)

    rules = sub.add_parser("rules", help="list the rule table")
    rules.add_argument("--json", action="store_true")
    rules.add_argument("--markdown", action="store_true", help="print docs/rules.md")
    rules.set_defaults(func=_cmd_rules)

    explain = sub.add_parser("explain", help="one rule: what it detects and how to fix it")
    explain.add_argument("rule", help="rule id, e.g. HKV001")
    explain.set_defaults(func=_cmd_explain)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _configure_output()
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.func is _cmd_text and (args.text is None or args.text == "-"):
        args.text = sys.stdin.read()
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
