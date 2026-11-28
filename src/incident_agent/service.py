"""Ties checks, incidents, the investigator and reports together: one watch cycle, one investigation, one
verification. The CLI and the tests both drive these functions.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import httpx

from .checks import CheckRunner
from .config import Settings, TargetConfig
from .incidents import IncidentStore
from .investigator import Investigation, Investigator
from .logs import Clock, LogSource, build_log_source
from .models import Approval, CheckResult, Incident
from .notify import notify
from .repo import Repo, RepoError
from .report import RcaReport, render_markdown
from .tools import EvidenceContext


@dataclass
class Runtime:
    target: TargetConfig
    clock: Clock
    checks: CheckRunner
    evidence: EvidenceContext


def make_runtime(
    target: TargetConfig,
    settings: Settings,
    clock: Clock,
    *,
    http: httpx.Client | None = None,
    logs: LogSource | None = None,
) -> Runtime:
    http = http or httpx.Client(timeout=5.0, follow_redirects=False)
    logs = logs if logs is not None else build_log_source(target.logs, target.log_timezone)
    repo: Repo | None = None
    if target.repo:
        try:
            repo = Repo(Path(target.repo))
        except RepoError:
            repo = None
    checks = CheckRunner(target, clock=clock, logs=logs, http=http)
    evidence = EvidenceContext(
        target=target,
        clock=clock,
        checks=checks,
        logs=logs,
        repo=repo,
        http=http,
        max_chars=settings.max_tool_output_chars,
    )
    return Runtime(target=target, clock=clock, checks=checks, evidence=evidence)


# ---------------------------------------------------------------- reports on disk


def report_paths(settings: Settings, incident: Incident) -> tuple[Path, Path]:
    base = settings.reports_dir / incident.id
    return base.with_suffix(".md"), base.with_suffix(".json")


def write_report(settings: Settings, incident: Incident, investigation: Investigation | None) -> Path:
    """Write the Markdown and JSON reports. Without a new investigation, re-render from the saved JSON."""
    md_path, json_path = report_paths(settings, incident)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    if investigation is None and json_path.is_file():
        saved = json.loads(json_path.read_text(encoding="utf-8"))
        report = RcaReport.model_validate(saved["report"]) if saved.get("report") else None
        model, notes = saved.get("model", "unknown"), saved.get("notes", [])
    elif investigation is not None:
        report, model, notes = investigation.report, investigation.model_id, investigation.notes
        json_path.write_text(
            json.dumps(
                {
                    "incident": incident.id,
                    "model": model,
                    "report": report.model_dump(mode="json") if report else None,
                    "notes": notes,
                    "usage": investigation.usage,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    else:
        report, model, notes = None, "none", ["not investigated yet"]
    md_path.write_text(render_markdown(incident, report, model=model, notes=notes), encoding="utf-8")
    return md_path


def load_report(settings: Settings, incident: Incident) -> RcaReport | None:
    _, json_path = report_paths(settings, incident)
    if not json_path.is_file():
        return None
    saved = json.loads(json_path.read_text(encoding="utf-8"))
    return RcaReport.model_validate(saved["report"]) if saved.get("report") else None


# ---------------------------------------------------------------- the workflow


def investigate(
    settings: Settings,
    store: IncidentStore,
    investigator: Investigator,
    runtime: Runtime,
    incident: Incident,
) -> Path:
    incident.status = "investigating"
    store.save(incident)
    try:
        investigation = investigator.investigate(incident, runtime.evidence)
    except Exception as error:  # noqa: BLE001 - a failed investigation still leaves a report and an open incident
        investigation = Investigation(
            report=None, model_id=settings.model_id, notes=[f"investigation failed: {type(error).__name__}: {error}"]
        )
    incident.status = "awaiting_approval" if investigation.report else "open"
    incident.updated_at = runtime.clock.now()
    path = write_report(settings, incident, investigation)
    incident.report_path = str(path)
    store.save(incident)
    return path


def watch_cycle(
    settings: Settings,
    store: IncidentStore,
    investigator: Investigator | None,
    runtime: Runtime,
    *,
    resolve_after: int = 3,
) -> list[CheckResult]:
    """Run the checks once and move the target's incident along: open, add signals, or verify recovery."""
    now = runtime.clock.now()
    results = runtime.checks.run_all()
    failing = [r for r in results if not r.ok]
    incident = store.open_for(runtime.target.name)

    if incident is None:
        if failing:
            incident = store.open(runtime.target.name, failing, now)
            notify(settings.webhook_url, f"🚨 {incident.id} opened [{incident.severity.value}]: {incident.title}")
            if investigator is not None:
                path = investigate(settings, store, investigator, runtime, incident)
                summary = _summary_line(settings, incident)
                notify(settings.webhook_url, f"🔎 {incident.id} investigated: {summary}\nReport: {path}")
            else:
                write_report(settings, incident, None)
        return results

    new = store.add_signals(incident, failing, now)
    if new:
        notify(
            settings.webhook_url,
            f"➕ {incident.id}: new signals: " + "; ".join(f"{s.check}: {s.summary}" for s in new),
        )
    last = incident.verifications[-1] if incident.verifications else None
    # Record every healthy cycle (they make the streak), but a failing one only when the state flips, so a
    # long outage does not fill the report with identical lines.
    if not failing or (last is not None and last.healthy):
        store.record_verification(incident, results, now)
    if not failing and store.healthy_streak(incident) >= resolve_after:
        store.resolve(incident, now)
        notify(settings.webhook_url, f"✅ {incident.id} resolved: {resolve_after} healthy checks in a row")
    if incident.report_path:
        write_report(settings, incident, None)
    return results


def approve(
    settings: Settings, store: IncidentStore, incident: Incident, action: int, by: str, note: str, now: datetime
) -> None:
    report = load_report(settings, incident)
    if report is None:
        raise ValueError(f"{incident.id} has no report with proposed actions")
    if not 1 <= action <= len(report.proposed_actions):
        raise ValueError(f"action must be between 1 and {len(report.proposed_actions)}")
    incident.approvals.append(Approval(action=action, approved_by=by, approved_at=now, note=note))
    incident.updated_at = now
    store.save(incident)
    write_report(settings, incident, None)


def verify(settings: Settings, store: IncidentStore, runtime: Runtime, incident: Incident) -> bool:
    """Run the checks once against an incident; True if all of them pass."""
    results = runtime.checks.run_all()
    verification = store.record_verification(incident, results, runtime.clock.now())
    write_report(settings, incident, None)
    return verification.healthy


def _summary_line(settings: Settings, incident: Incident) -> str:
    report = load_report(settings, incident)
    if report is None:
        return "no structured report; see the notes in the report"
    return f"[{report.severity}] {report.summary}"
