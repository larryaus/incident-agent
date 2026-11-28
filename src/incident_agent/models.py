"""The records every part of the agent shares: log lines, check results and incidents."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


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
        line = f"{self.time.isoformat()} {self.service} {self.level}{trace}{logger} - {self.message}{suffix}"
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
    summary: str
    details: list[str] = Field(default_factory=list)
    observed_at: datetime

    @property
    def key(self) -> str:
        return f"{self.check}|{self.service or '-'}"


class Approval(BaseModel):
    action: int
    approved_by: str
    approved_at: datetime
    note: str = ""


class Verification(BaseModel):
    at: datetime
    healthy: bool
    failing: list[str] = Field(default_factory=list)


class Activity(BaseModel):
    """Something that happened to an incident outside the checks: a reopen, a skipped investigation."""

    at: datetime
    text: str


class Incident(BaseModel):
    id: str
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
