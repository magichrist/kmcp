"""Regression tests for the agent context-budget controls.

Covers: tool-surface tiers, output capping with artifact references,
on-demand tool resources, and compact parallel results.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from kmcp.models import ExecutionResult, utc_now_iso
from kmcp.tools import ALL_TOOLS, CORE_TOOL_NAMES, EXTRA_TOOL_NAMES, select_tools


def test_tool_surface_tiers_are_strictly_nested():
    core = select_tools("core")
    standard = select_tools("standard")
    all_tools = select_tools("all")

    assert len(core) < len(standard) < len(all_tools)
    assert len(all_tools) == len(ALL_TOOLS)
    core_names = {t.name for t in core}
    standard_names = {t.name for t in standard}
    assert core_names == CORE_TOOL_NAMES
    assert core_names < standard_names
    assert not (core_names & EXTRA_TOOL_NAMES)
    assert "nmap" in core_names
    assert "generic_command" in core_names


def test_unknown_surface_fails_closed_to_core():
    assert {t.name for t in select_tools("bogus")} == CORE_TOOL_NAMES


def test_cap_output_truncates_and_writes_artifact(tmp_path, monkeypatch):
    from kmcp import execution

    monkeypatch.setattr(
        execution,
        "config",
        SimpleNamespace(artifact_dir=tmp_path, output_artifacts=True, max_output_bytes=1024),
    )
    monkeypatch.setattr(execution, "MAX_OUTPUT", 1024)

    capped_out, capped_err, out_trunc, err_trunc, artifact = execution._cap_output(
        "req1", "nmap", "nmap -sV 127.0.0.1", "a" * 2000, "b" * 50
    )
    assert len(capped_out) == 1024
    assert len(capped_err) == 50
    assert out_trunc is True
    assert err_trunc is False
    assert artifact is not None
    full = json.loads(open(artifact, encoding="utf-8").read())
    assert len(full["stdout"]) == 2000
    assert full["stderr"] == "b" * 50


def test_cap_output_unlimited_mode(tmp_path, monkeypatch):
    from kmcp import execution

    monkeypatch.setattr(execution, "MAX_OUTPUT", 0)
    out, err, o, e, artifact = execution._cap_output("r", "t", "c", "x" * 5000, "")
    assert len(out) == 5000
    assert (o, e, artifact) == (False, False, None)


def test_execution_result_metadata_omitted_when_not_truncated():
    ts = utc_now_iso()
    result = ExecutionResult(
        tool="t", command="c", stdout="ok", stderr="", exit_code=0,
        success=True, timed_out=False, duration=0.1, start_time=ts, end_time=ts,
    )
    assert "artifact_path" not in result.to_dict()

    result.stdout_truncated = True
    result.artifact_path = "artifacts/outputs/r_t.json"
    d = result.to_dict()
    assert d["stdout_truncated"] is True
    assert d["artifact_path"] == "artifacts/outputs/r_t.json"


def test_tools_resource_is_an_index_with_uris():
    from kmcp import resources

    data = json.loads(resources._tools_resource())
    assert data["count"] == len(ALL_TOOLS)
    first = data["tools"][0]
    assert set(first) == {"name", "description", "uri"}
    assert first["uri"].startswith("kali://tool/")
    for entry in data["tools"]:
        assert len(entry["description"]) <= 141


def test_tool_resource_returns_full_schema_on_demand():
    from kmcp import resources

    data = json.loads(resources._tool_resource("nmap"))
    assert data["name"] == "nmap"
    assert data["schema"]["type"] == "object"
    assert json.loads(resources._tool_resource("does-not-exist"))["error"]


def test_short_description_truncates_at_word_boundary():
    from kmcp.server import _short_description

    text = "word " * 60
    short = _short_description(text, limit=40)
    assert len(short) <= 41
    assert short.endswith("…")


@pytest.mark.asyncio
async def test_parallel_execute_is_compact_by_default(monkeypatch):
    from kmcp.tools.parallel_execute import ParallelExecuteTool

    result = await ParallelExecuteTool().safe_execute(
        {"target": "127.0.0.1", "tools": [{"tool": "generic_command", "args": {"command": "echo hi"}}]}
    )
    payload = json.loads(json.loads(result["content"][0]["text"])["stdout"])
    assert len(payload["results"]) == 1
    entry = payload["results"][0]
    assert set(entry) == {"tool", "success", "summary"}
    assert len(entry["summary"]) <= 200
