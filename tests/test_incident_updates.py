from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier, Event
from unittest.mock import create_autospec

import pytest

from incident_agent import cli, service
from incident_agent.config import Settings
from incident_agent.incidents import IncidentStore
from incident_agent.investigator import Investigation, Investigator
from incident_agent.report import RcaReport

from .conftest import PAYFLOW_AT, SAMPLE_REPORT, payflow_runtime


def investigator_with(report: RcaReport) -> Investigator:
    investigator = create_autospec(Investigator, instance=True)
    investigator.investigate.return_value = Investigation(report=report, model_id="fixture")
    return investigator


def test_approval_stays_with_the_reviewed_report_and_action(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = IncidentStore(settings.state_dir)
    runtime = payflow_runtime(settings)
    incident = store.open(runtime.target.name, [], PAYFLOW_AT)
    first = RcaReport.model_validate(SAMPLE_REPORT)
    path = service.investigate(settings, store, investigator_with(first), runtime, incident)
    service.approve(settings, store, incident, 1, "alice", "", PAYFLOW_AT)
    original = path.read_text()
    assert "Restart ledger-service — approved by alice" in original
    revised = first.model_copy(deep=True)
    revised.proposed_actions.reverse()
    service.investigate(settings, store, investigator_with(revised), runtime, incident)
    text = path.read_text()
    assert "Release the frozen 50000 on acc003 — approved" not in text
    assert "Restart ledger-service" in text.split("## Approvals")[1]
    assert store.get(incident.id).approvals[0].proposal == first.proposed_actions[0]

    version = re.search(r"--report-version ([0-9a-f]+)", original)
    assert version is not None
    with pytest.raises(ValueError, match="report"):
        service.approve(settings, store, incident, 1, "bob", "", PAYFLOW_AT, report_version=version[1])
    with pytest.raises(ValueError, match="report"):
        service.approve(settings, store, incident, 1, "bob", "", PAYFLOW_AT)
    assert len(store.get(incident.id).approvals) == 1
    monkeypatch.setenv("INCIDENT_AGENT_STATE", str(settings.state_dir))
    monkeypatch.setenv("INCIDENT_AGENT_REPORTS", str(settings.reports_dir))
    assert cli.main(["approve", incident.id, "--action", "1", "--by", "bob", "--report-version", revised.version]) == 0
    assert "Release the frozen 50000 on acc003 — approved by bob" in path.read_text()


def test_legacy_approval_is_auditable_without_approving_the_current_action(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    store = IncidentStore(settings.state_dir)
    runtime = payflow_runtime(settings)
    incident = store.open(runtime.target.name, [], PAYFLOW_AT)
    path = service.investigate(
        settings, store, investigator_with(RcaReport.model_validate(SAMPLE_REPORT)), runtime, incident
    )
    records = json.loads(store.path.read_text())
    records[0]["approvals"] = [{"action": 1, "approved_by": "legacy", "approved_at": PAYFLOW_AT.isoformat()}]
    store.path.write_text(json.dumps(records))
    # Previous versions persisted badges that were matched solely by the action's position.
    path.write_text(
        path.read_text().replace(
            "### Action 1: Restart ledger-service", "### Action 1: Restart ledger-service — approved by legacy"
        )
    )
    monkeypatch.setenv("INCIDENT_AGENT_STATE", str(settings.state_dir))
    assert cli.main(["show", incident.id]) == 0
    displayed = capsys.readouterr().out
    assert "Restart ledger-service — approved by legacy" not in displayed
    assert "legacy" in displayed.split("## Approvals")[1]
    service.verify(settings, store, runtime, store.get(incident.id))
    text = path.read_text()
    assert "Restart ledger-service — approved by legacy" not in text
    assert "legacy" in text.split("## Approvals")[1]


def test_stale_verify_preserves_an_interleaved_approval(settings: Settings) -> None:
    watcher, operator = IncidentStore(settings.state_dir), IncidentStore(settings.state_dir)
    runtime = payflow_runtime(settings)
    incident = watcher.open(runtime.target.name, [], PAYFLOW_AT)
    path = service.investigate(
        settings, watcher, investigator_with(RcaReport.model_validate(SAMPLE_REPORT)), runtime, incident
    )
    before_approval = watcher.get(incident.id)
    service.approve(settings, operator, operator.get(incident.id), 1, "alice", "", PAYFLOW_AT)
    service.verify(settings, watcher, runtime, before_approval)
    saved = watcher.get(incident.id)
    assert [a.approved_by for a in saved.approvals] == ["alice"]
    assert len(saved.verifications) == 1
    assert "Restart ledger-service — approved by alice" in path.read_text()


def test_investigation_finishing_after_recovery_preserves_resolution(settings: Settings) -> None:
    store = IncidentStore(settings.state_dir)
    runtime = payflow_runtime(settings)
    incident = store.open(runtime.target.name, [], PAYFLOW_AT)
    investigator = create_autospec(Investigator, instance=True)

    completed = Event()

    def resolve() -> None:
        other = IncidentStore(settings.state_dir)
        current = other.get(incident.id)
        other.note(current, PAYFLOW_AT, "operator verified recovery")
        other.resolve(current, PAYFLOW_AT)
        completed.set()

    with ThreadPoolExecutor(max_workers=1) as pool:

        def resolved_during_model_call(*args: object) -> Investigation:
            pool.submit(resolve)
            if not completed.wait(timeout=3):
                raise TimeoutError("investigation held the incident lock during the model call")
            return Investigation(RcaReport.model_validate(SAMPLE_REPORT), "fixture")

        investigator.investigate.side_effect = resolved_during_model_call
        path = service.investigate(settings, store, investigator, runtime, incident)
    saved = store.get(incident.id)
    assert saved.status == "resolved" and saved.resolved_at == PAYFLOW_AT
    assert saved.activity[-1].text in path.read_text()
    assert service.load_report(settings, saved) is not None


def test_concurrent_incident_creation_retains_every_target(settings: Settings) -> None:
    barrier = Barrier(4)

    def open_target(number: int) -> str:
        store = IncidentStore(settings.state_dir)
        barrier.wait(timeout=5)
        return store.open(f"target-{number}", [], PAYFLOW_AT).id

    with ThreadPoolExecutor(max_workers=4) as pool:
        ids = set(pool.map(open_target, range(4)))
    assert {incident.id for incident in IncidentStore(settings.state_dir).all()} == ids


def test_simultaneous_watchers_share_one_investigation_slot(settings: Settings) -> None:
    settings = replace(settings, max_investigations_per_day=1)
    barrier = Barrier(2)

    def watch(name: str) -> None:
        store = IncidentStore(settings.state_dir)
        runtime = payflow_runtime(settings)
        runtime.target.name = name
        investigator = investigator_with(RcaReport.model_validate(SAMPLE_REPORT))
        barrier.wait(timeout=5)
        service.watch_cycle(settings, store, investigator, runtime)

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(watch, ["first", "second"]))
    saved = IncidentStore(settings.state_dir).all()
    assert len(saved) == 2
    assert sum(len(incident.investigated_at) for incident in saved) == 1


def test_verify_requires_at_least_one_round() -> None:
    with pytest.raises(SystemExit) as error:
        cli.parser().parse_args(["verify", "an-incident", "--rounds", "0"])
    assert error.value.code == 2
