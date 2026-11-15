"""Demo corpus contract: every rule in the table fires, every run."""

from __future__ import annotations

from hookvet import demo
from hookvet.rules import REGISTRY


def test_corpus_covers_every_rule():
    fired, total = demo.coverage()
    missing = sorted(rule.id for rule in REGISTRY if rule.id not in fired)
    assert total == len(REGISTRY)
    assert not missing, f"rules without a trigger sample: {missing}"


def test_reports_are_reproducible():
    first = [(name, [f.to_dict() for f in report.findings]) for name, report in demo.reports()]
    second = [(name, [f.to_dict() for f in report.findings]) for name, report in demo.reports()]
    assert first == second


def test_corpus_is_not_empty():
    assert len(demo.CORPUS) >= 4
    for name, kind, text in demo.CORPUS:
        assert text.strip(), name
        assert kind in ("script", "pre-commit-config", "lefthook-config", "git-config"), (name, kind)


def test_corpus_covers_every_target_kind():
    kinds = {kind for _, kind, _ in demo.CORPUS}
    assert kinds == {"script", "pre-commit-config", "lefthook-config", "git-config"}


def test_relations_rules_need_the_whole_corpus():
    # HKV030/031/032 read the gaps between files: run alone, the active-hook
    # rules must not see the versioned copies and git config.
    from hookvet import engine
    from hookvet.scanner import parse_script

    solo = engine.run([parse_script("echo hi\n", source="demo-repo/.git/hooks/pre-push")])
    assert "HKV031" not in {f.rule for f in solo.findings}
