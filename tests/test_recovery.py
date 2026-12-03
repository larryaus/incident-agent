from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import httpx
import pytest

from incident_agent import cli
from incident_agent.config import HttpCheck, LogErrorsCheck, LogMatchCheck, Settings, TargetConfig
from incident_agent.incidents import IncidentStore
from incident_agent.logs import Clock, FileLogSource
from incident_agent.service import make_runtime, report_paths, resolve_by_hand, verify, watch_cycle

from .conftest import PAYFLOW_AT


def test_skipped_log_check_interrupts_watch_recovery(settings: Settings, tmp_path: Path) -> None:
    target = TargetConfig(
        name="ledger",
        checks=[LogMatchCheck(type="log_match", name="ledger errors", pattern="ledger down", window_minutes=1)],
    )
    source = FileLogSource(tmp_path)
    (tmp_path / "ledger.log").write_text(f"{PAYFLOW_AT.isoformat()} ledger down\n")
    store = IncidentStore(settings.state_dir)

    def cycle(minute: int, logs: FileLogSource | None) -> None:
        runtime = make_runtime(target, settings, Clock(PAYFLOW_AT + timedelta(minutes=minute)), logs=logs)
        watch_cycle(settings, store, None, runtime, resolve_after=2)

    cycle(-1, None)
    assert store.all() == []
    cycle(0, source)
    (incident,) = store.all()
    cycle(2, source)
    assert store.healthy_streak(store.get(incident.id)) == 1
    cycle(3, None)
    interrupted = store.get(incident.id)
    assert interrupted.status == "open"
    assert store.healthy_streak(interrupted) == 0
    cycle(4, source)
    assert store.get(incident.id).status == "open"
    cycle(5, source)
    assert store.get(incident.id).status == "resolved"


def test_unreadable_logs_record_one_inconclusive_round_not_one_per_cycle(settings: Settings, tmp_path: Path) -> None:
    target = TargetConfig(
        name="ledger",
        checks=[LogMatchCheck(type="log_match", name="ledger errors", pattern="ledger down", window_minutes=1)],
    )
    source = FileLogSource(tmp_path)
    (tmp_path / "ledger.log").write_text(f"{PAYFLOW_AT.isoformat()} ledger down\n")
    store = IncidentStore(settings.state_dir)

    def cycle(minute: int, logs: FileLogSource | None) -> list[bool]:
        runtime = make_runtime(target, settings, Clock(PAYFLOW_AT + timedelta(minutes=minute)), logs=logs)
        watch_cycle(settings, store, None, runtime, resolve_after=3)
        (incident,) = store.all()
        return [v.healthy for v in incident.verifications]

    cycle(0, source)
    assert [cycle(minute, None) for minute in (1, 2, 3)] == [[], [], []]
    assert cycle(4, source) == [True]
    assert [cycle(minute, None) for minute in (5, 6, 7)] == [[True, False]] * 3
    (incident,) = store.all()
    assert incident.status == "open" and "inconclusive" in incident.verifications[-1].description


def test_a_person_can_resolve_an_incident_the_checks_cannot_verify(settings: Settings) -> None:
    check = HttpCheck(type="http", name="ledger health", url="http://ledger/health")
    target = TargetConfig(name="ledger", checks=[check])
    store = IncidentStore(settings.state_dir)
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503))) as http:
        watch_cycle(settings, store, None, make_runtime(target, settings, Clock(PAYFLOW_AT), http=http))
    (incident,) = store.all()
    target.checks = [check.model_copy(update={"name": "gateway health"})]
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200))) as http:
        runtime = make_runtime(target, settings, Clock(PAYFLOW_AT), http=http)
        for _ in range(4):
            watch_cycle(settings, store, None, runtime, resolve_after=3)
    assert store.get(incident.id).status == "open"

    later = PAYFLOW_AT + timedelta(minutes=10)
    resolve_by_hand(settings, store, incident.id, "alice", "check renamed to gateway health", later)
    resolved = store.get(incident.id)
    assert resolved.status == "resolved" and resolved.resolved_at == later
    assert "Resolved by alice without a verified recovery: check renamed" in resolved.activity[-1].text
    assert "check renamed to gateway health" in report_paths(settings, resolved)[0].read_text()
    with pytest.raises(ValueError, match="already resolved"):
        resolve_by_hand(settings, store, incident.id, "bob", "", later)


def test_resolve_command_requires_a_name(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("INCIDENT_AGENT_STATE", str(settings.state_dir))
    monkeypatch.setenv("INCIDENT_AGENT_REPORTS", str(settings.reports_dir))
    incident = IncidentStore(settings.state_dir).open("ledger", [], PAYFLOW_AT, question="Is the ledger healthy?")
    with pytest.raises(SystemExit):
        cli.main(["resolve", incident.id])
    assert cli.main(["resolve", incident.id, "--by", "alice", "--note", "false alarm"]) == 0
    assert IncidentStore(settings.state_dir).get(incident.id).status == "resolved"
    assert cli.main(["resolve", incident.id, "--by", "alice"]) == 2


@pytest.mark.parametrize(("http_status", "outcome"), [(200, "inconclusive"), (503, "still failing")])
def test_verify_reports_skipped_and_observed_checks(settings: Settings, http_status: int, outcome: str) -> None:
    target = TargetConfig(
        name="ledger",
        checks=[
            HttpCheck(type="http", name="readiness", service="ledger", url="http://ledger/health"),
            LogMatchCheck(type="log_match", name="ledger errors", pattern="ERROR"),
        ],
    )
    store = IncidentStore(settings.state_dir)
    incident = store.open(target.name, [], PAYFLOW_AT, question="Is the ledger healthy?")
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(http_status))) as http:
        runtime = make_runtime(target, settings, Clock(PAYFLOW_AT), http=http)
        assert not verify(settings, store, runtime, incident)

    (round_,) = store.get(incident.id).verifications
    assert len(round_.skipped) == 1
    assert "ledger errors" in round_.skipped[0] and "no log source" in round_.skipped[0]
    report = report_paths(settings, incident)[0].read_text()
    assert outcome in report and "ledger errors" in report and "no log source" in report
    if http_status == 503:
        assert len(round_.failing) == 1
        assert "readiness (ledger)" in round_.failing[0] and "HTTP 503" in report
    else:
        assert round_.failing == []


def test_no_check_results_cannot_verify_or_resolve(settings: Settings) -> None:
    target = TargetConfig(name="ledger")
    runtime = make_runtime(target, settings, Clock(PAYFLOW_AT))
    store = IncidentStore(settings.state_dir)
    incident = store.open(target.name, [], PAYFLOW_AT, question="Is the ledger healthy?")

    assert not verify(settings, store, runtime, incident)
    assert "no check results" in report_paths(settings, incident)[0].read_text()
    watch_cycle(settings, store, None, runtime, resolve_after=1)
    assert store.get(incident.id).status == "open"


def test_quiet_log_file_can_verify_its_service_but_a_missing_file_cannot(settings: Settings, tmp_path: Path) -> None:
    directory = tmp_path / "logs"
    target = TargetConfig(name="ledger", checks=[LogErrorsCheck(type="log_errors", threshold=1)])
    store = IncidentStore(settings.state_dir)
    runtime = make_runtime(target, settings, Clock(PAYFLOW_AT), logs=FileLogSource(directory))
    assert runtime.checks.run_all()[0].skipped
    directory.mkdir()
    log = directory / "ledger.log"
    log.write_text(f"{PAYFLOW_AT.isoformat()} ERROR: unavailable\n")
    watch_cycle(settings, store, None, runtime)
    (incident,) = store.all()
    log.write_text("")
    assert verify(settings, store, runtime, incident)
    log.unlink()
    (directory / "other.log").write_text("")
    assert not verify(settings, store, runtime, incident)


def test_unrelated_pass_cannot_verify_a_removed_trigger(settings: Settings) -> None:
    check = HttpCheck(type="http", name="ledger health", url="http://ledger/health")
    target = TargetConfig(name="ledger", checks=[check])
    store = IncidentStore(settings.state_dir)
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503))) as http:
        watch_cycle(settings, store, None, make_runtime(target, settings, Clock(PAYFLOW_AT), http=http))
    (incident,) = store.all()
    target.checks = [check.model_copy(update={"name": "gateway health"})]
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200))) as http:
        assert not verify(settings, store, make_runtime(target, settings, Clock(PAYFLOW_AT), http=http), incident)
    assert "ledger health" in incident.verifications[-1].description


def test_narrowed_log_check_must_still_cover_the_service_that_failed(settings: Settings, tmp_path: Path) -> None:
    check = LogMatchCheck(type="log_match", name="errors", pattern="unavailable")
    target = TargetConfig(name="payflow", checks=[check])
    for name in ("api", "risk"):
        (tmp_path / f"{name}.log").write_text("")
    (tmp_path / "ledger.log").write_text(f"{PAYFLOW_AT.isoformat()} unavailable\n")
    store = IncidentStore(settings.state_dir)
    runtime = make_runtime(target, settings, Clock(PAYFLOW_AT), logs=FileLogSource(tmp_path))
    watch_cycle(settings, store, None, runtime)
    (incident,) = store.all()
    check.services = ["api", "risk"]
    assert not verify(settings, store, runtime, incident)
    assert "ledger" in incident.verifications[-1].description


def test_recovery_history_saved_before_skipped_field_still_loads(settings: Settings) -> None:
    store = IncidentStore(settings.state_dir)
    incident = store.open("ledger", [], PAYFLOW_AT)
    (saved,) = json.loads(store.path.read_text())
    saved["verifications"] = [
        {"at": PAYFLOW_AT.isoformat(), "healthy": False, "failing": ["readiness (ledger): HTTP 503"]},
        {"at": PAYFLOW_AT.isoformat(), "healthy": True, "failing": []},
    ]
    store.path.write_text(json.dumps([saved]))

    loaded = store.get(incident.id)
    failed, healthy = loaded.verifications
    assert failed.skipped == [] and "HTTP 503" in failed.description
    assert healthy.skipped == [] and healthy.description == "healthy"
    assert store.healthy_streak(loaded) == 1
