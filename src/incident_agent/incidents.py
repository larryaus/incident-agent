"""Incident lifecycle and the JSON file that remembers it between runs.

One open incident per target: in a system of a few services, a second failure that starts while the first is open
is almost always part of it, so its signals are added to the open incident rather than paging again.
"""

from __future__ import annotations

import json
import os
from collections.abc import Sequence
from datetime import datetime, timedelta
from pathlib import Path

from .models import Activity, CheckResult, Incident, Severity, Verification

OPEN_STATUSES = ("open", "investigating", "awaiting_approval")


class IncidentStore:
    def __init__(self, state_dir: Path) -> None:
        self.path = state_dir / "incidents.json"

    def _load(self) -> list[Incident]:
        if not self.path.is_file():
            return []
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        return [Incident.model_validate(item) for item in raw]

    def _write(self, incidents: Sequence[Incident]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps([i.model_dump(mode="json") for i in incidents], indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def all(self) -> list[Incident]:
        return sorted(self._load(), key=lambda i: i.opened_at, reverse=True)

    def get(self, incident_id: str) -> Incident:
        for incident in self._load():
            if incident.id == incident_id:
                return incident
        raise KeyError(f"no incident {incident_id}")

    def open_for(self, target: str) -> Incident | None:
        for incident in self.all():
            if incident.target == target and incident.status in OPEN_STATUSES:
                return incident
        return None

    def save(self, incident: Incident) -> Incident:
        incidents = [i for i in self._load() if i.id != incident.id]
        incidents.append(incident)
        self._write(incidents)
        return incident

    def open(self, target: str, signals: Sequence[CheckResult], now: datetime, question: str | None = None) -> Incident:
        failing = [s for s in signals if not s.ok]
        severity = max((s.severity for s in failing), key=lambda s: s.rank, default=Severity.MEDIUM)
        base = f"{target}-{now.strftime('%Y%m%d-%H%M%S')}"
        existing = {i.id for i in self._load()}
        incident_id, n = base, 1
        while incident_id in existing:
            n += 1
            incident_id = f"{base}-{n}"
        return self.save(
            Incident(
                id=incident_id,
                target=target,
                severity=severity,
                opened_at=now,
                updated_at=now,
                title=_title(target, failing, question),
                signals=list(failing),
                question=question,
            )
        )

    def add_signals(self, incident: Incident, signals: Sequence[CheckResult], now: datetime) -> list[CheckResult]:
        """Attach signals the incident has not seen yet; returns the new ones."""
        known = incident.signal_keys()
        new = [s for s in signals if not s.ok and s.key not in known]
        if new:
            incident.signals.extend(new)
            top = max((s.severity for s in incident.signals), key=lambda s: s.rank)
            incident.severity = top
            incident.updated_at = now
            self.save(incident)
        return new

    def record_verification(self, incident: Incident, results: Sequence[CheckResult], now: datetime) -> Verification:
        failing = [f"{r.check}{f' ({r.service})' if r.service else ''}: {r.summary}" for r in results if not r.ok]
        verification = Verification(at=now, healthy=not failing, failing=failing)
        incident.verifications.append(verification)
        incident.updated_at = now
        self.save(incident)
        return verification

    def healthy_streak(self, incident: Incident) -> int:
        streak = 0
        for verification in reversed(incident.verifications):
            if not verification.healthy:
                break
            streak += 1
        return streak

    def recently_resolved(self, target: str, now: datetime, minutes: int) -> Incident | None:
        """The target's incident resolved within the last `minutes`, if any (the latest one)."""
        if minutes <= 0:
            return None
        cutoff = now - timedelta(minutes=minutes)
        resolved = [
            i
            for i in self._load()
            if i.target == target and i.status == "resolved" and i.resolved_at is not None and i.resolved_at >= cutoff
        ]
        return max(resolved, key=lambda i: i.resolved_at or now, default=None)

    def reopen(self, incident: Incident, status: str, now: datetime) -> None:
        incident.status = status
        incident.resolved_at = None
        incident.updated_at = now
        self.save(incident)

    def note(self, incident: Incident, now: datetime, text: str) -> None:
        incident.activity.append(Activity(at=now, text=text))
        incident.updated_at = now
        self.save(incident)

    def investigations_since(self, since: datetime) -> int:
        return sum(1 for i in self._load() for at in i.investigated_at if at >= since)

    def resolve(self, incident: Incident, now: datetime) -> None:
        incident.status = "resolved"
        incident.resolved_at = now
        incident.updated_at = now
        self.save(incident)


def _title(target: str, failing: Sequence[CheckResult], question: str | None) -> str:
    if question:
        return question if len(question) <= 100 else question[:97] + "…"
    if not failing:
        return f"{target}: manual investigation"
    worst = max(failing, key=lambda s: s.severity.rank)
    where = f" on {worst.service}" if worst.service else ""
    if len(failing) > 1:
        return f"{target}: {worst.check}{where} (+{len(failing) - 1} more signals)"
    return f"{target}: {worst.check}{where}: {worst.summary}"
