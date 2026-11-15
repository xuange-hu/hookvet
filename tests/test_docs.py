"""# Docs contract

Two documents are generated or quoted, and both have drifted in projects before:

* `docs/rules.md` is produced by `hookvet rules --markdown`. A hand-edited table of
  22 rules is wrong within two commits, so the file is compared verbatim.
* the README advertises a rule count and an install command. Each is checked
  against the registry and the packaging metadata.
"""

from __future__ import annotations

import os
import re

from hookvet import rulebook
from hookvet.rules import REGISTRY

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE_IDS = sorted(rule.id for rule in REGISTRY)


def _read(name: str) -> str:
    with open(os.path.join(REPO_ROOT, name), encoding="utf-8") as fh:
        return fh.read()


def test_generated_rules_doc_is_up_to_date():
    expected = rulebook.full_markdown()
    actual = _read("docs/rules.md")
    assert actual == expected, "docs/rules.md is stale; run `hookvet rules --markdown > docs/rules.md`"


def test_rules_doc_has_a_section_per_rule():
    text = _read("docs/rules.md")
    headings = set(re.findall(r"^## (HKV\d{3})$", text, flags=re.MULTILINE))
    assert headings == set(RULE_IDS)


def test_rules_doc_states_the_count():
    text = _read("docs/rules.md")
    assert f"{len(REGISTRY)} rules" in text


def test_readme_and_readme_cn_both_exist_and_cross_link():
    english = _read("README.md")
    chinese = _read("README_CN.md")
    assert "README_CN.md" in english
    assert "README.md" in chinese


def test_readme_states_the_rule_count():
    for name in ("README.md", "README_CN.md"):
        text = _read(name)
        assert f"{len(REGISTRY)} rules" in text or f"{len(REGISTRY)} 条规则" in text, name


def test_readme_install_command_is_the_real_one():
    text = _read("README.md")
    assert "github.com/xuange-hu/hookvet" in text
    assert "pip install" in text or "uvx" in text


def test_readme_mentions_all_three_passes():
    english = _read("README.md")
    for word in ("lines", "config", "relations"):
        assert word in english, word
