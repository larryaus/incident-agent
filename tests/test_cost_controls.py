"""The cooldown and the daily limit keep a flapping service from paying for an investigation every few minutes."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from incident_agent.config import Settings, TargetConfig
from incident_agent.incidents import IncidentStore
from incident_agent.investigator import Investigation
from incident_agent.logs import Clock
from incident_agent.models import CheckResult, Incident, Severity
from incident_agent.report import RcaReport
from incident_agent.service import Runtime, investigate, watch_cycle

from .conftest import SAMPLE_REPORT

T0 = datetime(2026, 11, 28, 2, 0, tzinfo=UTC)


class FakeInvestigator:
    def __init__(self) -> None:
        self.calls = 0

    def investigate(self, incident: Incident, ctx: object) -> Investigation:
        self.calls += 1
        return Investigation(report=RcaReport.model_validate(SAMPLE_REPORT), model_id="fake")


class FixedChecks:
    def __init__(self, target: str, at: datetime, failing: bool) -> None:
        self.target, self.at, self.failing = target, at, failing

    def run_all(self) -> list[CheckResult]:
        return [
            CheckResult(
                target=self.target,
                check="ledger-service health",
                service="ledger-service",
                ok=not self.failing,
                severity=Severity.CRITICAL,
                summary="connection refused" if self.failing else "HTTP 200",
                observed_at=self.at,
            )
        ]


class Watcher:
    """Drives watch_cycle minute by minute with a chosen health state."""

    def __init__(self, settings: Settings, target: str = "payflow") -> None:
        self.settings = settings
        self.store = IncidentStore(settings.state_dir)
        self.investigator = FakeInvestigator()
        self.target = target

    def cycle(self, at: datetime, failing: bool) -> None:
        runtime = Runtime(
            target=TargetConfig(name=self.target),
            clock=Clock(at),
            checks=FixedChecks(self.target, at, failing),  # type: ignore[arg-type]
            evidence=None,  # type: ignore[arg-type]
        )
        watch_cycle(self.settings, self.store, self.investigator, runtime)  # type: ignore[arg-type]

    def outage(self, start: datetime, minutes_down: int = 2) -> datetime:
        """Fail for a while, then recover for three cycles (which resolves). Returns the next free minute."""
        for m in range(minutes_down):
            self.cycle(start + timedelta(minutes=m), failing=True)
        for m in range(minutes_down, minutes_down + 3):
            self.cycle(start + timedelta(minutes=m), failing=False)
        return start + timedelta(minutes=minutes_down + 3)


def test_flapping_within_the_cooldown_reopens_instead_of_reinvestigating(settings: Settings) -> None:
    watcher = Watcher(settings)
    t = watcher.outage(T0)
    (incident,) = watcher.store.all()
    assert incident.status == "resolved" and watcher.investigator.calls == 1

    # It flaps four more times inside the hour: still one incident and one investigation.
    for _ in range(4):
        t = watcher.outage(t + timedelta(minutes=5))
    (incident,) = watcher.store.all()
    assert watcher.investigator.calls == 1
    assert incident.status == "resolved"
    reopens = [a for a in incident.activity if a.text.startswith("Reopened")]
    assert len(reopens) == 4
    assert "within the 60-minute cooldown" in reopens[0].text
    report = Path(incident.report_path or "").read_text()
    assert "## Activity" in report and "Reopened: failing again" in report


def test_reopened_incident_needs_a_fresh_healthy_streak(settings: Settings) -> None:
    watcher = Watcher(settings)
    t = watcher.outage(T0)
    watcher.cycle(t + timedelta(minutes=1), failing=True)
    (incident,) = watcher.store.all()
    assert incident.status == "awaiting_approval"  # it already has a report
    assert incident.resolved_at is None
    watcher.cycle(t + timedelta(minutes=2), failing=False)
    watcher.cycle(t + timedelta(minutes=3), failing=False)
    assert watcher.store.get(incident.id).status == "awaiting_approval"
    watcher.cycle(t + timedelta(minutes=4), failing=False)
    assert watcher.store.get(incident.id).status == "resolved"


def test_after_the_cooldown_a_new_incident_is_investigated(settings: Settings) -> None:
    watcher = Watcher(settings)
    t = watcher.outage(T0)
    watcher.outage(t + timedelta(minutes=61))
    assert len(watcher.store.all()) == 2
    assert watcher.investigator.calls == 2


def test_cooldown_zero_turns_it_off(settings: Settings) -> None:
    watcher = Watcher(replace(settings, cooldown_minutes=0))
    t = watcher.outage(T0)
    watcher.outage(t + timedelta(minutes=1))
    assert len(watcher.store.all()) == 2 and watcher.investigator.calls == 2


def test_daily_limit_opens_but_does_not_investigate(settings: Settings) -> None:
    watcher = Watcher(replace(settings, cooldown_minutes=0, max_investigations_per_day=2))
    t = T0
    for _ in range(3):
        t = watcher.outage(t)
    assert watcher.investigator.calls == 2
    third = watcher.store.all()[0]  # newest first
    assert third.investigated_at == []
    assert "reached the limit of 2" in third.activity[0].text
    assert f"incident-agent investigate --incident {third.id}" in third.activity[0].text
    assert "Not investigated automatically" in Path(third.report_path or "").read_text()

    # The window rolls: a day after the first investigation there is room again.
    watcher.outage(T0 + timedelta(hours=24, minutes=1))
    assert watcher.investigator.calls == 3


def test_limit_is_shared_across_targets(settings: Settings) -> None:
    limited = replace(settings, max_investigations_per_day=1)
    payflow, rag = Watcher(limited, "payflow"), Watcher(limited, "agentic-rag")
    rag.investigator = payflow.investigator
    payflow.cycle(T0, failing=True)
    rag.cycle(T0, failing=True)
    assert payflow.investigator.calls == 1
    assert {i.target: bool(i.investigated_at) for i in payflow.store.all()} == {"payflow": True, "agentic-rag": False}


def test_zero_turns_automatic_investigation_off(settings: Settings) -> None:
    watcher = Watcher(replace(settings, max_investigations_per_day=0))
    watcher.cycle(T0, failing=True)
    (incident,) = watcher.store.all()
    assert watcher.investigator.calls == 0
    assert "automatic investigation is off" in incident.activity[0].text


def test_manual_investigations_count_but_are_not_blocked(settings: Settings) -> None:
    limited = replace(settings, max_investigations_per_day=1, cooldown_minutes=0)
    watcher = Watcher(limited)
    incident = watcher.store.open("payflow", FixedChecks("payflow", T0, True).run_all(), T0)
    runtime = Runtime(TargetConfig(name="payflow"), Clock(T0), FixedChecks("payflow", T0, True), None)  # type: ignore[arg-type]
    for _ in range(2):  # by hand, over the limit: both run
        investigate(limited, watcher.store, watcher.investigator, runtime, watcher.store.get(incident.id))  # type: ignore[arg-type]
    assert watcher.investigator.calls == 2
    assert len(watcher.store.get(incident.id).investigated_at) == 2
    # ...and they used up the automatic allowance.
    watcher.store.resolve(watcher.store.get(incident.id), T0)
    watcher.cycle(T0 + timedelta(minutes=1), failing=True)
    assert watcher.investigator.calls == 2


def test_settings_defaults_and_validation() -> None:
    defaults = Settings.from_env({})
    assert (defaults.cooldown_minutes, defaults.max_investigations_per_day) == (60, 5)
    custom = Settings.from_env({"INVESTIGATION_COOLDOWN_MINUTES": "15", "MAX_INVESTIGATIONS_PER_DAY": "0"})
    assert (custom.cooldown_minutes, custom.max_investigations_per_day) == (15, 0)
    with pytest.raises(ValueError, match="0 or more"):
        Settings.from_env({"MAX_INVESTIGATIONS_PER_DAY": "-1"})
    with pytest.raises(ValueError, match="whole number"):
        Settings.from_env({"INVESTIGATION_COOLDOWN_MINUTES": "an hour"})


def test_old_state_files_still_load(settings: Settings) -> None:
    """Incidents saved before these fields existed load with empty histories."""
    store = IncidentStore(settings.state_dir)
    store.path.parent.mkdir(parents=True)
    store.path.write_text(
        '[{"id": "payflow-1", "target": "payflow", "severity": "high", "opened_at": "2026-11-28T01:00:00Z",'
        ' "updated_at": "2026-11-28T01:00:00Z", "title": "t"}]'
    )
    (incident,) = store.all()
    assert incident.investigated_at == [] and incident.activity == []
