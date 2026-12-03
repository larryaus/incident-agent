"""Incident lifecycle and the JSON file that remembers it between runs.

One open incident per target: in a system of a few services, a second failure that starts while the first is open
is almost always part of it, so its signals are added to the open incident rather than paging again.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import NamedTemporaryFile

from filelock import FileLock

from .models import Activity, CheckResult, Incident, Severity, Verification

OPEN_STATUSES = ("open", "investigating", "awaiting_approval")


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf-8", delete=False)
    try:
        with temp:
            temp.write(text)
        Path(temp.name).replace(path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


class IncidentStore:
    def __init__(self, state_dir: Path) -> None:
        self.path = state_dir / "incidents.json"
        self._lock = FileLock(state_dir / "incidents.lock")

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Serialize local state decisions and report publication across watch and CLI processes."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            yield

    @contextmanager
    def edit(self, incident: Incident) -> Iterator[Incident]:
        """Apply a mutation to the current record, refreshing the caller's snapshot after saving."""
        with self.transaction():
            records = self._load()
            index = next((n for n, item in enumerate(records) if item.id == incident.id), None)
            if index is None:
                raise KeyError(f"no incident {incident.id}")
            stored = records[index]
            current = stored.model_copy(deep=True)
            yield current
            if current != stored:
                current.revision = stored.revision + 1
                records[index] = current
                self._write(records)
            for name in Incident.model_fields:
                setattr(incident, name, getattr(current, name))

    def _load(self) -> list[Incident]:
        if not self.path.is_file():
            return []
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        return [Incident.model_validate(item) for item in raw]

    def _write(self, incidents: Sequence[Incident]) -> None:
        atomic_write_text(self.path, json.dumps([i.model_dump(mode="json") for i in incidents], indent=2))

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
        with self.transaction():
            incidents = self._load()
            previous = next((i for i in incidents if i.id == incident.id), None)
            if previous is not None and previous.revision != incident.revision:
                raise ValueError(f"{incident.id} was updated concurrently; reload it before saving")
            updated = incident.model_copy(update={"revision": incident.revision + 1})
            self._write([i for i in incidents if i.id != incident.id] + [updated])
            incident.revision = updated.revision
        return incident

    def open(self, target: str, signals: Sequence[CheckResult], now: datetime, question: str | None = None) -> Incident:
        failing = [s for s in signals if not s.ok]
        severity = max((s.severity for s in failing), key=lambda s: s.rank, default=Severity.MEDIUM)
        base = f"{target}-{now.strftime('%Y%m%d-%H%M%S')}"
        with self.transaction():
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
        if not signals:
            return []
        with self.edit(incident) as current:
            known = current.signal_keys()
            new = [s for s in signals if not s.ok and s.key not in known]
            if new:
                current.signals.extend(new)
                current.severity = max((s.severity for s in current.signals), key=lambda s: s.rank)
                current.updated_at = now
            return new

    def record_verification(self, incident: Incident, results: Sequence[CheckResult], now: datetime) -> Verification:
        with self.edit(incident) as current:
            verification = Verification.from_results(results, now, current.signals)
            current.verifications.append(verification)
            current.updated_at = now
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
        with self.edit(incident) as current:
            current.status = status
            current.resolved_at = None
            current.updated_at = now

    def note(self, incident: Incident, now: datetime, text: str) -> None:
        with self.edit(incident) as current:
            current.activity.append(Activity(at=now, text=text))
            current.updated_at = now

    def investigations_since(self, since: datetime) -> int:
        return sum(1 for i in self._load() for at in i.investigated_at if at >= since)

    def resolve(self, incident: Incident, now: datetime) -> None:
        with self.edit(incident) as current:
            current.status = "resolved"
            current.resolved_at = now
            current.updated_at = now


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
