"""Runs the real Strands agent loop against a scripted model: tool calls execute, the report comes back typed."""

from __future__ import annotations

from typing import Any

from incident_agent.config import Settings
from incident_agent.incidents import IncidentStore
from incident_agent.investigator import Investigator, system_prompt
from incident_agent.report import RcaReport

from .conftest import PAYFLOW_AT, SAMPLE_REPORT, ScriptedModel, payflow_runtime


def opened(settings: Settings) -> tuple[Any, Any]:
    runtime = payflow_runtime(settings)
    signals = runtime.checks.run_all()
    incident = IncidentStore(settings.state_dir).open(runtime.target.name, signals, PAYFLOW_AT)
    return runtime, incident


def test_agent_calls_tools_then_returns_the_report(settings: Settings) -> None:
    model = ScriptedModel(
        [
            [("text", "Looking at errors first."), ("tool", "error_summary", {"minutes": 20})],
            [("tool", "search_logs", {"query": "OutOfMemoryError", "service": "ledger-service", "minutes": 20})],
            [("tool", "RcaReport", SAMPLE_REPORT)],
        ]
    )
    runtime, incident = opened(settings)
    result = Investigator(settings, model_factory=lambda _: model, verbose=False).investigate(
        incident, runtime.evidence
    )

    assert isinstance(result.report, RcaReport)
    assert result.report.proposed_actions[1].title == "Release the frozen 50000 on acc003"
    assert result.model_id == "claude-opus-5-5"
    # The second request carries the first tool's real output.
    tool_results = [
        block["toolResult"]
        for message in model.requests[1]["messages"]
        for block in message["content"]
        if "toolResult" in block
    ]
    assert "OutOfMemoryError" in tool_results[0]["content"][0]["text"]
    assert {"error_summary", "search_logs", "http_get", "read_file"} <= set(model.requests[0]["tools"])
    first_prompt = model.requests[0]["messages"][0]["content"][0]["text"]
    assert "saga compensation needs a person" in first_prompt
    assert "Current time: 2026-11-28T02:15:00+00:00" in first_prompt


def test_refusal_is_retried_once_on_the_fallback_model(settings: Settings) -> None:
    refusing = ScriptedModel([[("text", "")]], stop_reasons=["refusal"])
    answering = ScriptedModel([[("tool", "RcaReport", SAMPLE_REPORT)]])
    models = {"claude-opus-5-5": refusing, "claude-opus-5": answering}
    runtime, incident = opened(settings)
    result = Investigator(settings, model_factory=models.__getitem__, verbose=False).investigate(
        incident, runtime.evidence
    )
    assert result.report is not None
    assert result.model_id == "claude-opus-5"
    assert result.notes[0].startswith("refusal")


def test_system_prompt_carries_the_targets_rules(settings: Settings) -> None:
    runtime = payflow_runtime(settings)
    prompt = system_prompt(runtime.target)
    assert "a failure after a transfer is never" in prompt
    assert "nothing (http_get is disabled for this target)" in prompt
