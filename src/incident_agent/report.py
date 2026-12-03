"""The root cause analysis the agent returns, and the Markdown a person reads.

The schema uses only lists, strings, booleans and enums so the model can be held to it with native structured
output (no free-form dicts).
"""

from __future__ import annotations

from hashlib import sha256
from typing import Literal

from pydantic import BaseModel, Field

from .models import Incident, ProposedAction


class Evidence(BaseModel):
    source: str = Field(
        description="Where it came from, e.g. 'logs:payment-service', 'check:ledger balance', "
        "'git:1a2b3c4', 'code:payment-service/src/.../PaymentService.java:148', 'http:/actuator/health'."
    )
    detail: str = Field(description="What it shows, quoting the log line, value or code that matters.")


class Hypothesis(BaseModel):
    statement: str
    confidence: Literal["high", "medium", "low"]
    verified: bool = Field(description="True only if evidence you gathered confirms it, not just fits it.")
    supporting_evidence: list[Evidence]
    contradicting_evidence: list[Evidence]


class TimelineEvent(BaseModel):
    time: str = Field(description="ISO 8601 UTC timestamp from the evidence.")
    event: str


class RcaReport(BaseModel):
    title: str
    severity: Literal["SEV1", "SEV2", "SEV3", "SEV4"] = Field(
        description="SEV1: money moved incorrectly, or the whole service is down. SEV2: a core flow fails for "
        "many users. SEV3: partial or degraded. SEV4: no user impact yet."
    )
    status: Literal["root_cause_identified", "probable_cause", "inconclusive"]
    summary: str = Field(description="Three sentences at most: what broke, why, and what to do first.")
    impact: str = Field(description="Who and what is affected, with counts from the evidence where you have them.")
    affected_services: list[str]
    timeline: list[TimelineEvent]
    root_cause: str
    hypotheses: list[Hypothesis]
    proposed_actions: list[ProposedAction] = Field(description="In the order a person should consider them.")
    verification_plan: list[str] = Field(
        description="Observable conditions that show recovery, each one a check, query or log pattern."
    )
    open_questions: list[str]

    @property
    def version(self) -> str:
        return sha256(self.model_dump_json().encode("utf-8")).hexdigest()


def render_markdown(incident: Incident, report: RcaReport | None, *, model: str, notes: list[str]) -> str:
    lines: list[str] = []
    title = report.title if report else incident.title
    lines += [f"# {title}", ""]
    lines += [
        f"- **Incident:** `{incident.id}`",
        f"- **Target:** {incident.target}",
        f"- **Opened:** {incident.opened_at.isoformat()}",
        f"- **Severity:** {report.severity if report else incident.severity.value}",
        f"- **Status:** {incident.status}",
        f"- **Investigated by:** {model} (read-only; no action has been taken)",
        "",
    ]
    if report:
        lines += ["## Summary", "", report.summary, "", "## Impact", "", report.impact, ""]
        if report.affected_services:
            lines += ["Affected services: " + ", ".join(f"`{s}`" for s in report.affected_services), ""]
        lines += [f"## Root cause ({report.status.replace('_', ' ')})", "", report.root_cause, ""]
        if report.timeline:
            lines += ["## Timeline", "", "| Time (UTC) | Event |", "|---|---|"]
            lines += [f"| {e.time} | {_cell(e.event)} |" for e in report.timeline]
            lines.append("")
        if report.hypotheses:
            lines += ["## Hypotheses", ""]
            for n, h in enumerate(report.hypotheses, 1):
                mark = "verified" if h.verified else "not verified"
                lines += [f"### {n}. {h.statement}", "", f"Confidence: **{h.confidence}**, {mark}.", ""]
                lines += [f"- ✅ `{e.source}`: {e.detail}" for e in h.supporting_evidence]
                lines += [f"- ❌ `{e.source}`: {e.detail}" for e in h.contradicting_evidence]
                lines.append("")
        if report.proposed_actions:
            version = report.version
            lines += [
                "## Proposed actions — awaiting human approval",
                "",
                "Nothing below has been done. Approve one with "
                f"`incident-agent approve {incident.id} --action N --by <name> --report-version {version}`, "
                "apply it yourself, then run "
                f"`incident-agent verify {incident.id}`.",
                "",
            ]
            for n, a in enumerate(report.proposed_actions, 1):
                approved = [
                    x for x in incident.approvals if x.report_version == version and x.action == n and x.proposal == a
                ]
                badge = f" — approved by {approved[-1].approved_by}" if approved else ""
                lines += [f"### Action {n}: {a.title}{badge}", "", f"*{a.kind}, risk {a.risk}*", "", a.description, ""]
                if a.files:
                    lines += ["Files: " + ", ".join(f"`{f}`" for f in a.files), ""]
                lines += [f"**Rollback:** {a.rollback}", ""]
        if report.verification_plan:
            lines += ["## How to verify recovery", ""]
            lines += [f"- [ ] {step}" for step in report.verification_plan]
            lines.append("")
        if report.open_questions:
            lines += ["## Open questions", ""]
            lines += [f"- {q}" for q in report.open_questions]
            lines.append("")
    lines += ["## Signals that opened the incident", ""]
    for s in incident.signals:
        where = f" ({s.service})" if s.service else ""
        lines.append(f"- **{s.check}**{where} [{s.severity.value}] at {s.observed_at.isoformat()}: {s.summary}")
        lines += [f"  - `{_inline(d)}`" for d in s.details[:5]]
    lines.append("")
    if incident.approvals:
        lines += ["## Approvals", ""]
        for approval in incident.approvals:
            original = (
                f"{approval.proposal.title} (report `{approval.report_version}`)"
                if approval.proposal and approval.report_version
                else "original proposal unrecorded"
            )
            lines.append(
                f"- Action {approval.action} — {original}, approved by {approval.approved_by} "
                f"at {approval.approved_at.isoformat()}" + (f": {approval.note}" if approval.note else "")
            )
        lines.append("")
    if incident.verifications:
        lines += ["## Recovery verification", ""]
        for v in incident.verifications:
            lines.append(f"- {v.at.isoformat()}: {v.description}")
        if incident.resolved_at:
            lines.append(f"- **Resolved at {incident.resolved_at.isoformat()}**")
        lines.append("")
    if incident.activity:
        lines += ["## Activity", ""]
        lines += [f"- {a.at.isoformat()}: {a.text}" for a in incident.activity]
        lines.append("")
    if notes:
        lines += ["## Investigation notes", ""]
        lines += [f"- {n}" for n in notes]
        lines.append("")
    return "\n".join(lines)


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _inline(text: str) -> str:
    first = text.replace("`", "'").split("\n", 1)[0]
    return first if len(first) <= 300 else first[:300] + "…"
