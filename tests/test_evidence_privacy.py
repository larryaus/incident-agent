from __future__ import annotations

import ast
import json
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest

from incident_agent.config import HttpCheck, Settings
from incident_agent.incidents import IncidentStore
from incident_agent.investigator import PROMPT_FIELD_CHARS, Investigator
from incident_agent.logs import LogSourceError, fingerprint, redact
from incident_agent.models import LogRecord
from incident_agent.repo import Repo
from incident_agent.tools import build_tools

from .conftest import PAYFLOW_AT, SAMPLE_REPORT, ScriptedModel, payflow_runtime


def test_redacts_quoted_fields_and_preserves_adjacent_evidence() -> None:
    fields = {
        "apiKey": 'fixture "value", with spaces',
        "refresh_token": "fixture's value",
        "CLIENT_SECRET": "fixture\\value",
        "AWS_SECRET_ACCESS_KEY": "fixture access value",
        "status": "DOWN",
    }
    expected = {key: "<redacted>" for key in fields} | {"status": "DOWN"}
    assert json.loads(redact(json.dumps(fields))) == expected
    assert ast.literal_eval(redact(repr(fields))) == expected
    assert "fixture-auth-value" not in redact("token=Bearer fixture-auth-value")


def test_failed_check_summary_is_safe_to_store(settings: Settings) -> None:
    response = {"status": "DOWN", "password": "fixture summary value"}
    client = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(503, json=response)))
    runtime = payflow_runtime(settings, http=client)
    runtime.target.checks = [HttpCheck(type="http", name="health", url="https://example.test", expect_json=True)]
    (signal,) = runtime.checks.run_all()
    assert not signal.ok
    assert "DOWN" in signal.summary
    assert "<redacted>" in signal.summary
    assert "fixture summary value" not in signal.summary


def test_redacts_before_individual_evidence_previews_are_cut(settings: Settings) -> None:
    # The last eight characters of this synthetic AWS-shaped identifier fall outside the check's body preview.
    identifier = "AKIA" + "Q" * 16
    payload = {"message": "x" * 164, "id": identifier}
    client = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(503, json=payload)))
    runtime = payflow_runtime(settings, http=client)
    runtime.target.checks = [HttpCheck(type="http", name="health", url="https://example.test", expect_json=True)]
    (signal,) = runtime.checks.run_all()
    assert "AKIA" not in signal.summary
    assert "AKIA" not in fingerprint("x" * 187 + " " + identifier)
    record = LogRecord(time=PAYFLOW_AT, service="svc", level="ERROR", message=identifier)
    assert "AKIA" not in record.render(50)


def test_model_receives_bounded_redacted_prompt_and_target_context(settings: Settings) -> None:
    runtime = payflow_runtime(settings)
    ctx = runtime.evidence
    ctx.max_chars = 600
    runtime.target.description = "Accounting token=fixture-description"
    runtime.target.context = "Keep ledger entries immutable. password=fixture-context " + "X" * 1500 + "context-tail"
    runtime.target.http_allow = ["https://example.test/health?api_key=fixture-allow"]
    # Simulate state saved before summaries and details were scrubbed.
    signal = runtime.checks.run_all()[0].model_copy(
        update={"ok": False, "summary": "API stalled token=fixture-summary", "details": ["secret=fixture-detail"]}
    )
    incident = IncidentStore(settings.state_dir).open(runtime.target.name, [signal], PAYFLOW_AT)
    incident.question = "Timeout after login? token=fixture-question"
    signal = incident.signals[0]
    signal.details.extend(["X" * 1500 + "detail-tail"])
    model = ScriptedModel([[("tool", "RcaReport", SAMPLE_REPORT)]])
    Investigator(settings, model_factory=lambda _: model, verbose=False).investigate(incident, ctx)
    request = model.requests[0]
    prompt = request["messages"][0]["content"][0]["text"]
    system = request["system"]
    assert "Timeout after login?" in prompt and "API stalled" in prompt
    assert "Keep ledger entries immutable" in system
    assert "You cannot change anything in the system" in system
    assert "fixture-" not in prompt + system
    # Each stored field is cut on its own; the prompt as a whole is not tied to the tool output limit.
    assert "detail-tail" not in prompt and "X" * PROMPT_FIELD_CHARS + "…[truncated]" in prompt
    assert prompt.endswith("Investigate and return the root cause analysis.")
    # Target-specific operating rules can occur at the end of the trusted configuration.
    assert "context-tail" in system


def test_prompt_keeps_every_signal_and_the_closing_instruction(settings: Settings) -> None:
    runtime = payflow_runtime(settings)
    template = runtime.checks.run_all()[0]
    signals = [
        template.model_copy(
            update={
                "ok": False,
                "check": f"check {n}",
                "service": f"service-{n}",
                "summary": f"failing {n}",
                "details": [f"detail {n}.{k} " + "x" * 400 for k in range(5)],
            }
        )
        for n in range(8)
    ]
    incident = IncidentStore(settings.state_dir).open(runtime.target.name, signals, PAYFLOW_AT)
    model = ScriptedModel([[("tool", "RcaReport", SAMPLE_REPORT)]])
    Investigator(settings, model_factory=lambda _: model, verbose=False).investigate(incident, runtime.evidence)
    prompt = model.requests[0]["messages"][0]["content"][0]["text"]

    assert len(prompt) > settings.max_tool_output_chars
    assert all(f"check {n} on service-{n}" in prompt and f"detail {n}.4" in prompt for n in range(8))
    assert prompt.endswith("Investigate and return the root cause analysis.")
    assert "narrow the query" not in prompt


def test_tool_lists_errors_and_denied_urls_are_redacted_and_bounded(
    settings: Settings, git_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = payflow_runtime(settings)
    ctx = runtime.evidence
    ctx.max_chars = 120
    ctx.repo = Repo(git_repo)
    directory = tmp_path / "runbooks"
    directory.mkdir()
    runtime.target.runbooks = str(directory)
    text = "password=fixture-value " + "X" * 400
    (directory / "health.md").write_text("# " + text)

    def unavailable(*args: Any) -> None:
        raise LogSourceError(text)

    monkeypatch.setattr(ctx, "records", unavailable)
    tools = {t.tool_name: t for t in build_tools(ctx)}
    results = [
        tools["list_runbooks"](),
        tools["read_runbook"](name=text),
        tools["error_summary"](),
        tools["search_logs"](),
        tools["show_commit"](ref=text),
        tools["read_file"](path=text),
        tools["http_get"](url="https://reader:fixture-value@example.test/" + "X" * 400),
    ]
    for result in results:
        assert "fixture-value" not in result
        assert "<redacted>" in result
        assert len(result) <= ctx.max_chars


def test_sdk_tool_errors_are_safe_in_model_history(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    runtime = payflow_runtime(settings)
    ctx = runtime.evidence
    ctx.max_chars = 100
    incident = IncidentStore(settings.state_dir).open(runtime.target.name, [], PAYFLOW_AT)

    def unavailable(*args: Any) -> None:
        raise OSError("source failed password=fixture-error " + "X" * 400)

    monkeypatch.setattr(ctx, "records", unavailable)
    model = ScriptedModel([[("tool", "search_logs", {})], [("tool", "RcaReport", SAMPLE_REPORT)]])
    Investigator(settings, model_factory=lambda _: model, verbose=False).investigate(incident, ctx)
    (result,) = [
        block["toolResult"]
        for message in model.requests[1]["messages"]
        for block in message["content"]
        if "toolResult" in block
    ]
    assert result["status"] == "error"
    text = result["content"][0]["text"]
    assert "source failed" in text and "fixture-error" not in text
    assert len(text) <= ctx.max_chars


def test_http_tool_redacts_before_cutting_response_text(settings: Settings) -> None:
    body = "X" * 75 + " " + "AKIA" + "Q" * 16
    client = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, text=body)))
    runtime = payflow_runtime(settings, http=client)
    runtime.target.http_allow = ["https://example.test/health"]
    runtime.evidence.max_chars = 91
    tools = {t.tool_name: t for t in build_tools(runtime.evidence)}
    result = tools["http_get"](url="https://example.test/health")
    assert "AKIA" not in result
    assert len(result) <= runtime.evidence.max_chars


def test_commit_patch_excludes_protected_additions_deletions_and_renames(git_repo: Path) -> None:
    directory = git_repo / "nested"
    directory.mkdir()
    (directory / "credentials.json").write_text("fixture private contents without a key\n")
    (directory / ".env.local").write_text("fixture protected environment\n")

    def commit(message: str) -> None:
        subprocess.run(["git", "add", "-A"], cwd=git_repo, check=True, capture_output=True)
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-qm", message],
            cwd=git_repo,
            check=True,
            capture_output=True,
        )

    commit("Configure health checks")
    repo = Repo(git_repo)
    assert "fixture private" not in repo.show_commit("HEAD")
    assert "fixture protected" not in repo.show_commit("HEAD")
    (directory / "credentials.json").rename(directory / "previous.txt")
    (directory / ".env.local").unlink()
    (git_repo / "README.md").write_text("Public recovery instructions\n")
    commit("Move configuration and update the runbook")
    patch = repo.show_commit("HEAD")
    assert "+Public recovery instructions" in patch
    assert "fixture private" not in patch and "fixture protected" not in patch
