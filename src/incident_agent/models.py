"""The records every part of the agent shares: log lines, check results and incidents."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field

from .redaction import redact


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL].index(self)


@dataclass(frozen=True)
class LogRecord:
    """One parsed log entry. A Java stack trace stays attached to the line that printed it."""

    time: datetime
    service: str
    level: str  # ERROR / WARN / INFO / DEBUG, normalised to upper case
    message: str
    trace_id: str | None = None
    logger: str | None = None
    fields: dict[str, Any] = field(default_factory=dict)

    def render(self, max_chars: int = 2000) -> str:
        trace = f" [traceId={self.trace_id}]" if self.trace_id else ""
        logger = f" {self.logger}" if self.logger else ""
        extra = {k: v for k, v in self.fields.items() if k not in ("level", "msg", "message") and v != self.trace_id}
        suffix = f" {json.dumps(extra, ensure_ascii=False, default=str)}" if extra else ""
        line = redact(f"{self.time.isoformat()} {self.service} {self.level}{trace}{logger} - {self.message}{suffix}")
        return line if len(line) <= max_chars else line[:max_chars] + " …[truncated]"


class CheckResult(BaseModel):
    """The outcome of one check. A failing result is a signal that something is wrong."""

    target: str
    check: str
    ok: bool
    # True when the check could not run (e.g. the log source is unreachable); it then counts as ok.
    skipped: bool = False
    severity: Severity = Severity.HIGH
    service: str | None = None
    # The scope of a check that reports one result across several services.
    checked_services: list[str] = Field(default_factory=list)
    summary: str
    details: list[str] = Field(default_factory=list)
    observed_at: datetime

    @property
    def key(self) -> str:
        return f"{self.check}|{self.service or '-'}"


class ProposedAction(BaseModel):
    title: str
    kind: Literal["rollback", "code_change", "config_change", "operational", "data_repair", "monitoring"]
    description: str = Field(description="Exactly what a person would do, including commands or the diff.")
    risk: Literal["low", "medium", "high"]
    rollback: str = Field(description="How to undo this action if it makes things worse.")
    files: list[str] = Field(description="Repository paths it changes; empty if none.")


class Approval(BaseModel):
    action: int
    approved_by: str
    approved_at: datetime
    note: str = ""
    # Old approvals recorded only an ordinal. Retain them in history without binding them to a later report.
    report_version: str | None = None
    proposal: ProposedAction | None = None


class Verification(BaseModel):
    at: datetime
    healthy: bool
    failing: list[str] = Field(default_factory=list)
    skipped: list[str] = Field(default_factory=list)

    @classmethod
    def from_results(
        cls, results: Sequence[CheckResult], now: datetime, signals: Sequence[CheckResult] = ()
    ) -> Verification:
        """Only a nonempty round of completed, passing checks verifies recovery."""
        failing: list[str] = []
        skipped: list[str] = []
        observed: dict[str, set[str | None]] = {}
        for result in results:
            observed.setdefault(result.check, set()).update(result.checked_services or [result.service])
            where = f" ({result.service})" if result.service else ""
            name = f"{result.check}{where}"
            if result.skipped:
                skipped.append(f"{name}: {result.summary.removeprefix('skipped: ')}")
            elif not result.ok:
                failing.append(f"{name}: {result.summary}")
        for signal in signals:
            services = observed.get(signal.check, set())
            # A service-less result is a check-wide observation (e.g. no matches across all queried services).
            expected = {signal.service} if signal.service else set(signal.checked_services)
            if not services or (None not in services and not expected.issubset(services)):
                where = f" ({signal.service})" if signal.service else ""
                skipped.append(f"{signal.check}{where}: no result for the incident's check")
        return cls(at=now, healthy=bool(results) and not failing and not skipped, failing=failing, skipped=skipped)

    @property
    def description(self) -> str:
        if self.healthy:
            return "healthy"
        if not self.failing and not self.skipped:
            return "inconclusive — no check results"
        state = "still failing — " + " | ".join(self.failing) if self.failing else "inconclusive"
        if self.skipped:
            state += ". Skipped checks — " + " | ".join(self.skipped)
        return state


class Activity(BaseModel):
    """Something that happened to an incident outside the checks: a reopen, a skipped investigation."""

    at: datetime
    text: str


class Incident(BaseModel):
    id: str
    revision: int = 0
    target: str
    status: str = "open"  # open → investigating → awaiting_approval → resolved
    severity: Severity
    opened_at: datetime
    updated_at: datetime
    resolved_at: datetime | None = None
    title: str
    signals: list[CheckResult] = Field(default_factory=list)
    report_path: str | None = None
    approvals: list[Approval] = Field(default_factory=list)
    verifications: list[Verification] = Field(default_factory=list)
    question: str | None = None  # set when a person opened the incident by hand
    # Every investigation started, automatic or by hand; the daily limit counts these.
    investigated_at: list[datetime] = Field(default_factory=list)
    activity: list[Activity] = Field(default_factory=list)

    def signal_keys(self) -> set[str]:
        return {signal.key for signal in self.signals}
