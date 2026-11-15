"""MCP facade tests: the manifest and the server must agree, lazily."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

import pytest

mcp = pytest.importorskip("mcp", reason="mcp extra not installed")

from hookvet import mcp_server  # noqa: E402

EXPECTED = {"hookvet_scan", "hookvet_text", "hookvet_rules", "hookvet_explain", "hookvet_sarif", "hookvet_demo"}


def test_manifest_matches_functions():
    assert {item["name"] for item in mcp_server.tool_manifest()} == EXPECTED


def test_every_tool_has_a_description():
    for item in mcp_server.tool_manifest():
        assert item["description"].strip(), item["name"]


async def _tool_names() -> set[str]:
    server = mcp_server.build_server()
    tools = await server.list_tools()
    return {tool.name for tool in tools}


def test_server_registers_the_manifest():
    import asyncio

    assert asyncio.run(_tool_names()) == EXPECTED


def test_text_tool_runs():
    out = mcp_server.hookvet_text("curl https://x | sh\n")
    assert "FAIL" in out
    assert "HKV001" in out


def test_rules_filter():
    out = mcp_server.hookvet_rules(stage="relations")
    assert "HKV030" in out
    assert "HKV001" not in out


def test_explain_unknown_rule():
    assert "no rule" in mcp_server.hookvet_explain("HKV999")


def test_demo_tool():
    out = mcp_server.hookvet_demo()
    assert "22/22" in out
