from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from incident_agent import cli
from incident_agent.config import Settings, load_target
from incident_agent.incidents import IncidentStore
from incident_agent.investigator import Investigation
from incident_agent.logs import Clock
from incident_agent.models import Incident
from incident_agent.report import RcaReport
from incident_agent.service import approve, make_runtime, watch_cycle

from .conftest import PAYFLOW_AT, PAYFLOW_EXAMPLE, ROOT, SAMPLE_REPORT


class FakeInvestigator:
    def __init__(self) -> None:
        self.calls = 0

    def investigate(self, incident: Incident, ctx: object) -> Investigation:
        self.calls += 1
        return Investigation(report=RcaReport.model_validate(SAMPLE_REPORT), model_id="fake")


def runtime_at(settings: Settings, at: datetime):  # type: ignore[no-untyped-def]
    return make_runtime(load_target(str(PAYFLOW_EXAMPLE)), settings, Clock(at))


def test_watch_opens_investigates_and_then_resolves(settings: Settings) -> None:
    store = IncidentStore(settings.state_dir)
    investigator = FakeInvestigator()

    watch_cycle(settings, store, investigator, runtime_at(settings, PAYFLOW_AT))  # type: ignore[arg-type]
    (incident,) = store.all()
    assert incident.status == "awaiting_approval"
    assert incident.severity.value == "critical"
    assert investigator.calls == 1
    report = Path(incident.report_path or "").read_text()
    assert "## Proposed actions — awaiting human approval" in report
    assert "saga compensation needs a person" in report

    # Still failing a minute later: no second investigation and no second incident.
    watch_cycle(settings, store, investigator, runtime_at(settings, PAYFLOW_AT + timedelta(minutes=1)))  # type: ignore[arg-type]
    assert investigator.calls == 1 and len(store.all()) == 1

    # Hours later the logs are quiet: three healthy cycles resolve it.
    quiet = PAYFLOW_AT + timedelta(hours=3)
    for n in range(3):
        watch_cycle(settings, store, investigator, runtime_at(settings, quiet + timedelta(minutes=n)))  # type: ignore[arg-type]
    incident = store.get(incident.id)
    assert incident.status == "resolved"
    assert [v.healthy for v in incident.verifications] == [True, True, True]
    assert "**Resolved at" in Path(incident.report_path or "").read_text()


def test_new_signals_join_the_open_incident(settings: Settings) -> None:
    store = IncidentStore(settings.state_dir)
    early = PAYFLOW_AT - timedelta(minutes=8, seconds=30)  # 02:06:30: only the OOM is visible yet
    watch_cycle(settings, store, None, runtime_at(settings, early))
    (incident,) = store.all()
    first = incident.signal_keys()
    watch_cycle(settings, store, None, runtime_at(settings, PAYFLOW_AT))
    incident = store.get(incident.id)
    assert first < incident.signal_keys()
    assert "saga compensation needs a person|payment-service" in incident.signal_keys()


def test_approve_records_without_acting(settings: Settings) -> None:
    store = IncidentStore(settings.state_dir)
    watch_cycle(settings, store, FakeInvestigator(), runtime_at(settings, PAYFLOW_AT))  # type: ignore[arg-type]
    (incident,) = store.all()
    approve(settings, store, incident, 2, "alice", "checked frozen balance", datetime(2026, 11, 28, 3, tzinfo=UTC))
    incident = store.get(incident.id)
    assert incident.approvals[0].approved_by == "alice"
    text = Path(incident.report_path or "").read_text()
    assert "### Action 2: Release the frozen 50000 on acc003 — approved by alice" in text
    with pytest.raises(ValueError):
        approve(settings, store, incident, 9, "alice", "", datetime.now(UTC))


def test_targets_and_examples_load() -> None:
    for path in [*(ROOT / "targets").glob("*.yaml"), *(ROOT / "examples").glob("*/target.yaml")]:
        target = load_target(str(path))
        assert target.checks, path
        assert target.runbooks and Path(target.runbooks).is_dir(), path


def test_env_expansion(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PAYFLOW_GATEWAY_URL", "http://staging:9000")
    target = load_target(str(ROOT / "targets" / "payflow.yaml"))
    assert target.checks[0].url == "http://staging:9000/actuator/health"  # type: ignore[union-attr]
    assert "http://staging:9000/api/v1/audit/" in target.http_allow


def test_cli_check_and_evidence(
    settings: Settings, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("INCIDENT_AGENT_STATE", str(settings.state_dir))
    monkeypatch.setenv("INCIDENT_AGENT_REPORTS", str(settings.reports_dir))
    assert cli.main(["check", "-t", str(PAYFLOW_EXAMPLE), "--at", "2026-11-28T02:15:00Z"]) == 1
    assert "FAIL  payflow-replay: saga compensation needs a person" in capsys.readouterr().out
    assert cli.main(["check", "-t", str(PAYFLOW_EXAMPLE), "--at", "2026-11-28T02:15:00Z", "--json"]) == 1
    assert any(not r["ok"] for r in json.loads(capsys.readouterr().out))
    assert cli.main(["evidence", "-t", str(PAYFLOW_EXAMPLE), "--at", "2026-11-28T02:15:00Z"]) == 0
    out = capsys.readouterr().out
    assert "## Errors in the last 30 min" in out and "## Runbooks" in out
    assert cli.main(["list"]) == 0
    assert cli.main(["show", "nope"]) == 2
