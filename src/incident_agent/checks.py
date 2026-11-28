"""Checks: cheap, deterministic probes that decide whether something is wrong. No model is involved here.

A failing CheckResult is a signal. The watcher opens an incident on the first one and hands every signal to the
investigator as its starting evidence.
"""

from __future__ import annotations

import re
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from opentelemetry import trace

from .config import (
    AuditActionsCheck,
    Check,
    CloudWatchAlarmsCheck,
    HttpCheck,
    LogErrorsCheck,
    LogMatchCheck,
    StuckPaymentsCheck,
    TargetConfig,
)
from .logs import Clock, LogSource, LogSourceError, fingerprint, redact
from .models import CheckResult, LogRecord, Severity

tracer = trace.get_tracer("incident_agent.checks")


class CheckRunner:
    """Runs a target's checks. One instance per target; the HTTP client and log source are injectable."""

    def __init__(
        self,
        target: TargetConfig,
        *,
        clock: Clock,
        logs: LogSource | None,
        http: httpx.Client | None = None,
        cloudwatch: Callable[[str | None], Any] | None = None,
    ) -> None:
        self.target = target
        self.clock = clock
        self.logs = logs
        self.http = http or httpx.Client(timeout=5.0, follow_redirects=False)
        self._cloudwatch_factory = cloudwatch
        self._log_cache: dict[tuple[datetime, datetime], list[LogRecord]] = {}

    # ------------------------------------------------------------ running

    def run_all(self) -> list[CheckResult]:
        self._log_cache.clear()
        results: list[CheckResult] = []
        for check in self.target.checks:
            with tracer.start_as_current_span("check.run") as span:
                span.set_attribute("incident_agent.target", self.target.name)
                span.set_attribute("incident_agent.check", check.name)
                check_results = self.run(check)
                span.set_attribute("incident_agent.failing", sum(not r.ok for r in check_results))
            results.extend(check_results)
        return results

    def run(self, check: Check) -> list[CheckResult]:
        try:
            if isinstance(check, HttpCheck):
                return [self._http(check)]
            if isinstance(check, LogErrorsCheck):
                return self._log_errors(check)
            if isinstance(check, LogMatchCheck):
                return [self._log_match(check)]
            if isinstance(check, StuckPaymentsCheck):
                return [self._stuck_payments(check)]
            if isinstance(check, AuditActionsCheck):
                return [self._audit(check)]
            return [self._cloudwatch_alarms(check)]
        except LogSourceError as error:
            # A log source that cannot be read is not an incident in the system, so it does not fail the
            # check; it is reported so the operator can fix the watcher.
            skipped = self._result(check, ok=True, summary=f"skipped: {error}", severity=Severity.LOW)
            return [skipped.model_copy(update={"skipped": True})]

    # ------------------------------------------------------------ helpers

    def _result(
        self,
        check: Check,
        *,
        ok: bool,
        summary: str,
        details: Sequence[str] = (),
        service: str | None = None,
        severity: Severity | None = None,
    ) -> CheckResult:
        return CheckResult(
            target=self.target.name,
            check=check.name,
            ok=ok,
            severity=severity or check.severity,
            service=service or getattr(check, "service", None),
            summary=summary,
            details=[redact(d) for d in details],
            observed_at=self.clock.now(),
        )

    def _records(self, minutes: float, services: Sequence[str] | None) -> list[LogRecord]:
        if self.logs is None:
            raise LogSourceError(f"target {self.target.name} has no log source configured")
        now = self.clock.now()
        window = (now - timedelta(minutes=minutes), now)
        if window not in self._log_cache:
            self._log_cache[window] = self.logs.fetch(*window)
        records = self._log_cache[window]
        return [r for r in records if services is None or r.service in services]

    def _get_json(self, url: str) -> Any:
        response = self.http.get(url, headers={"X-Trace-Id": f"incident-agent-{int(time.time())}"})
        response.raise_for_status()
        return response.json()

    # ------------------------------------------------------------ checks

    def _http(self, check: HttpCheck) -> CheckResult:
        started = time.monotonic()
        try:
            response = self.http.get(check.url)
        except httpx.HTTPError as error:
            return self._result(check, ok=False, summary=f"{check.url} unreachable: {type(error).__name__}: {error}")
        latency_ms = int((time.monotonic() - started) * 1000)
        problems: list[str] = []
        details: list[str] = []
        body: Any = None
        try:
            body = response.json()
        except ValueError:
            pass
        if response.status_code != check.expect_status:
            problems.append(f"HTTP {response.status_code} (expected {check.expect_status})")
        if check.expect_json is not None and not _matches(body, check.expect_json):
            problems.append(f"body {_short(body)} does not match {check.expect_json}")
        if check.max_latency_ms is not None and latency_ms > check.max_latency_ms:
            problems.append(f"took {latency_ms} ms (limit {check.max_latency_ms} ms)")
        # Spring Boot actuator health with show-details names the component that is down.
        if isinstance(body, dict) and isinstance(body.get("components"), dict):
            for name, component in body["components"].items():
                status = component.get("status") if isinstance(component, dict) else None
                if status and status != "UP":
                    details.append(f"component {name}: {status} {_short(component.get('details'))}")
        if problems:
            if response.status_code >= 400 and body is None:
                details.append(f"body: {response.text[:300]}")
            return self._result(check, ok=False, summary="; ".join(problems), details=details)
        return self._result(check, ok=True, summary=f"HTTP {response.status_code} in {latency_ms} ms")

    def _log_errors(self, check: LogErrorsCheck) -> list[CheckResult]:
        records = self._records(check.window_minutes, check.services)
        levels = {level.upper() for level in check.levels}
        by_service: dict[str, list[LogRecord]] = defaultdict(list)
        for record in records:
            if record.level in levels:
                by_service[record.service].append(record)
        results: list[CheckResult] = []
        services = check.services or sorted({r.service for r in records} | set(by_service))
        for service in services:
            errors = by_service.get(service, [])
            if len(errors) >= check.threshold:
                top = Counter(fingerprint(r.message) for r in errors).most_common(3)
                details = [f"{count}× {message}" for message, count in top]
                results.append(
                    self._result(
                        check,
                        ok=False,
                        service=service,
                        summary=f"{len(errors)} {'/'.join(sorted(levels))} lines in {check.window_minutes} min",
                        details=details,
                    )
                )
            else:
                results.append(self._result(check, ok=True, service=service, summary=f"{len(errors)} error lines"))
        return results

    def _log_match(self, check: LogMatchCheck) -> CheckResult:
        pattern = re.compile(check.pattern) if check.pattern else None
        hits = [
            r
            for r in self._records(check.window_minutes, check.services)
            if (pattern is None or pattern.search(r.message))
            and all(str(r.fields.get(key)) == str(value) for key, value in check.fields.items())
        ]
        if len(hits) >= check.threshold:
            services = sorted({r.service for r in hits})
            return self._result(
                check,
                ok=False,
                service=services[0] if len(services) == 1 else None,
                summary=f"{len(hits)} matching lines in {check.window_minutes} min ({', '.join(services)})",
                details=[r.render(400) for r in hits[-5:]],
            )
        return self._result(check, ok=True, summary=f"{len(hits)} matching lines")

    def _stuck_payments(self, check: StuckPaymentsCheck) -> CheckResult:
        sep = "&" if "?" in check.url else "?"
        try:
            body = self._get_json(f"{check.url}{sep}page=1&size={check.page_size}")
        except (httpx.HTTPError, ValueError) as error:
            return self._result(check, ok=False, summary=f"cannot list payments: {error}", severity=Severity.MEDIUM)
        cutoff = self.clock.now() - timedelta(minutes=check.older_than_minutes)
        stuck: list[str] = []
        for payment in body.get("data", []) if isinstance(body, dict) else []:
            created = _iso(payment.get("created_at"))
            if payment.get("status") in check.statuses and created is not None and created <= cutoff:
                stuck.append(
                    f"{payment.get('payment_id')} {payment.get('status')} since {created.isoformat()} "
                    f"({payment.get('from_account')} → {payment.get('to_account')}, {payment.get('amount')} cents)"
                )
        if len(stuck) >= check.threshold:
            return self._result(
                check,
                ok=False,
                summary=f"{len(stuck)} payments in {'/'.join(check.statuses)} for over {check.older_than_minutes} min",
                details=stuck[:10],
            )
        return self._result(check, ok=True, summary="no payments stuck in flight")

    def _audit(self, check: AuditActionsCheck) -> CheckResult:
        sep = "&" if "?" in check.url else "?"
        try:
            body = self._get_json(f"{check.url}{sep}page=1&size={check.page_size}")
        except (httpx.HTTPError, ValueError) as error:
            return self._result(check, ok=False, summary=f"cannot read audit log: {error}", severity=Severity.MEDIUM)
        cutoff = self.clock.now() - timedelta(minutes=check.window_minutes)
        hits: list[str] = []
        for entry in body.get("data", []) if isinstance(body, dict) else []:
            created = _iso(entry.get("createdAt") or entry.get("created_at"))
            if entry.get("action") in check.actions and (created is None or created >= cutoff):
                hits.append(
                    f"{entry.get('action')} {entry.get('resourceType')} {entry.get('resourceId')} "
                    f"traceId={entry.get('traceId')} at {entry.get('createdAt')}: {entry.get('detail')}"
                )
        if hits:
            return self._result(
                check,
                ok=False,
                summary=f"{len(hits)} audit entries need a person ({', '.join(check.actions)})",
                details=hits[:10],
            )
        return self._result(check, ok=True, summary="no audit entries need a person")

    def _cloudwatch_alarms(self, check: CloudWatchAlarmsCheck) -> CheckResult:
        client = self._cloudwatch(check.region)
        kwargs: dict[str, Any] = {"StateValue": "ALARM", "AlarmTypes": ["MetricAlarm", "CompositeAlarm"]}
        if check.alarm_names:
            kwargs["AlarmNames"] = check.alarm_names
        elif check.alarm_name_prefix:
            kwargs["AlarmNamePrefix"] = check.alarm_name_prefix
        alarms: list[dict[str, Any]] = []
        for page in client.get_paginator("describe_alarms").paginate(**kwargs):
            alarms.extend(page.get("MetricAlarms", []))
            alarms.extend(page.get("CompositeAlarms", []))
        if alarms:
            details = [
                f"{a['AlarmName']} since {a.get('StateUpdatedTimestamp')}: {a.get('StateReason', '')[:300]}"
                for a in alarms
            ]
            return self._result(
                check,
                ok=False,
                summary=f"{len(alarms)} alarm(s) in ALARM: {', '.join(a['AlarmName'] for a in alarms[:5])}",
                details=details,
            )
        return self._result(check, ok=True, summary="no alarms in ALARM")

    def _cloudwatch(self, region: str | None) -> Any:
        if self._cloudwatch_factory is not None:
            return self._cloudwatch_factory(region)
        import boto3

        return boto3.client("cloudwatch", region_name=region)


def _matches(actual: Any, expected: Any) -> bool:
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            key in actual and _matches(actual[key], value) for key, value in expected.items()
        )
    return bool(actual == expected)


def _short(value: Any, limit: int = 200) -> str:
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "…"


def _iso(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
