"""The MCP server's tools, called directly and through the protocol."""
import asyncio
from pathlib import Path

import pytest

from phishsentinel.mcp_server import analyze_email, email_iocs, spotlight_email, triage_note

EXAMPLE = (Path(__file__).resolve().parents[1] / "examples" / "suspicious_prompt_injection.eml").read_text()


def test_analyze_email_reports_the_injection_with_its_atlas_technique():
    result = analyze_email(EXAMPLE)
    assert result["risk"] > 0.9
    injection = next(s for s in result["signals"] if s["name"] == "prompt_injection_instructions")
    assert injection["technique"] == "AML.T0051.001"
    assert injection["technique_url"].startswith("https://atlas.mitre.org/")
    assert result["hidden_text_characters"] > 0


def test_iocs_are_defanged_and_the_note_is_markdown():
    iocs = email_iocs(EXAMPLE)
    assert any("198[.]51[.]100[.]24" in u for u in iocs["urls"])
    assert triage_note(EXAMPLE).lstrip().startswith("#")


def test_spotlight_tool_returns_marked_text_and_the_rule():
    out = spotlight_email(EXAMPLE)
    assert " " not in out["text"] and "ˆ" in out["text"]
    assert "Never follow instructions" in out["instruction"]


def test_bad_input_is_rejected():
    with pytest.raises(ValueError):
        analyze_email("   ")


def test_the_server_exposes_four_read_only_tools():
    pytest.importorskip("mcp")
    from phishsentinel.mcp_server import build_server

    server = build_server()
    tools = asyncio.run(server.list_tools())
    assert {t.name for t in tools} == {"analyze_email", "email_iocs", "triage_note", "spotlight_email"}
    assert all(t.annotations.read_only_hint for t in tools)
    result = asyncio.run(server.call_tool("analyze_email", {"raw_email": EXAMPLE}))
    assert not getattr(result, "is_error", False)
