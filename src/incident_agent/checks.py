"""Checks: cheap, deterministic probes that decide whether something is wrong. No model is involved here.

A failing CheckResult is a signal. The watcher opens an incident on the first one and hands every signal to the
investigator as its starting evidence.
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Sequence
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


class _ScanLimitError(Exception):
    """A PayFlow list is longer than the check may read in one cycle."""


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
        self._log_cache: dict[tuple[datetime, datetime, tuple[str, ...]], list[LogRecord]] = {}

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
            return [self._skipped(check, str(error))]

    # ------------------------------------------------------------ helpers

    def _skipped(self, check: Check, reason: str) -> CheckResult:
        skipped = self._result(check, ok=True, summary=f"skipped: {reason}", severity=Severity.LOW)
        return skipped.model_copy(update={"skipped": True})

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
            summary=redact(summary),
            details=[redact(d) for d in details],
            observed_at=self.clock.now(),
        )

    def _records(self, minutes: float, services: Sequence[str] | None) -> list[LogRecord]:
        if self.logs is None:
            raise LogSourceError(f"target {self.target.name} has no log source configured")
        now = self.clock.now()
        key = (now - timedelta(minutes=minutes), now, tuple(services or ()))
        if key not in self._log_cache:
            self._log_cache[key] = self.logs.fetch(key[0], now, services)
        return self._log_cache[key]

    def _payflow_rows(self, url: str, page_size: int, max_pages: int, id_field: str) -> Iterator[dict[str, Any]]:
        """Yield every row of a paginated PayFlow list once, reading at most `max_pages` pages.

        PayFlow lists newest first, so rows created during the scan push older rows onto later pages. Reading on to
        the end of the list as it stands on each page, and skipping rows already seen, covers every row once.
        """
        if page_size <= 0:
            raise ValueError("page size must be positive")
        endpoint = httpx.URL(url)
        headers = {"X-Trace-Id": f"incident-agent-{int(self.clock.now().timestamp())}"}
        seen: set[str] = set()
        total = 0
        for page in range(1, max_pages + 1):
            response = self.http.get(endpoint.copy_merge_params({"page": page, "size": page_size}), headers=headers)
            response.raise_for_status()
            body = response.json()
            if not isinstance(body, dict) or not isinstance(rows := body.get("data"), list):
                raise ValueError(f"missing data list on page {page}")
            listed = body.get("total")
            if type(listed) is not int or listed < 0:
                raise ValueError(f"invalid total on page {page}")
            total = listed
            for row in rows:
                if not isinstance(row, dict):
                    raise ValueError(f"invalid record on page {page}")
                key = row.get(id_field)
                key = json.dumps(row, sort_keys=True, default=str) if key is None else str(key)
                if key not in seen:
                    seen.add(key)
                    yield row
            offset = (page - 1) * page_size
            if len(rows) != min(page_size, max(0, total - offset)):
                raise ValueError(f"incomplete or inconsistent data on page {page}")
            if offset + len(rows) >= total:
                return
        raise _ScanLimitError(f"{total} entries are more than max_pages={max_pages} pages of {page_size} hold")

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
                details.append(f"body: {_short(response.text, 300)}")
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
        services = check.services or (self.logs.services() if self.logs else [])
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
            result = self._result(
                check,
                ok=False,
                service=services[0] if len(services) == 1 else None,
                summary=f"{len(hits)} matching lines in {check.window_minutes} min ({', '.join(services)})",
                details=[r.render(400) for r in hits[-5:]],
            )
        else:
            result = self._result(check, ok=True, summary=f"{len(hits)} matching lines")
        result.checked_services = list(check.services or (self.logs.services() if self.logs else []))
        return result

    def _stuck_payments(self, check: StuckPaymentsCheck) -> CheckResult:
        cutoff = self.clock.now() - timedelta(minutes=check.older_than_minutes)
        count = 0
        details: list[str] = []
        incomplete = ""
        try:
            for payment in self._payflow_rows(check.url, check.page_size, check.max_pages, "payment_id"):
                status = payment.get("status")
                if not isinstance(status, str):
                    raise ValueError("payment is missing its status")
                if status not in check.statuses:
                    continue
                created = _iso(payment.get("created_at"))
                if created is None:
                    raise ValueError("payment has an invalid created_at")
                if created <= cutoff:
                    count += 1
                    if len(details) < 10:
                        details.append(
                            _short(
                                f"{payment.get('payment_id')} {status} since {created.isoformat()} "
                                f"({payment.get('from_account')} → {payment.get('to_account')}, "
                                f"{payment.get('amount')} cents)",
                                400,
                            )
                        )
        except _ScanLimitError as error:
            # Not a fault in PayFlow, but the payments not read may be stuck: the check cannot pass.
            if count < check.threshold:
                return self._skipped(check, f"cannot read every payment: {error}")
            incomplete = f" (incomplete scan: {error})"
        except (httpx.HTTPError, ValueError) as error:
            if count < check.threshold:
                return self._result(check, ok=False, summary=f"cannot list payments: {error}", severity=Severity.MEDIUM)
            incomplete = f" (incomplete scan: {error})"
        if count >= check.threshold:
            return self._result(
                check,
                ok=False,
                summary=f"{count} payments in {'/'.join(check.statuses)} for over {check.older_than_minutes} min{incomplete}",
                details=details,
            )
        return self._result(check, ok=True, summary="no payments stuck in flight")

    def _audit(self, check: AuditActionsCheck) -> CheckResult:
        cutoff = self.clock.now() - timedelta(minutes=check.window_minutes)
        count = 0
        details: list[str] = []
        incomplete = ""
        try:
            for entry in self._payflow_rows(check.url, check.page_size, check.max_pages, "id"):
                at = entry.get("createdAt") or entry.get("created_at")
                created = _iso(at)
                if created is not None and created < cutoff:
                    break  # PayFlow orders audit entries newest first.
                action = entry.get("action")
                if not isinstance(action, str):
                    raise ValueError("audit entry is missing its action")
                if action in check.actions:
                    count += 1
                    if len(details) < 10:
                        details.append(
                            _short(
                                f"{action} {entry.get('resourceType')} {entry.get('resourceId')} "
                                f"traceId={entry.get('traceId')} at {at}: {entry.get('detail')}",
                                400,
                            )
                        )
        except _ScanLimitError as error:
            if not count:
                return self._skipped(check, f"cannot read the whole window: {error}")
            incomplete = f" (incomplete scan: {error})"
        except (httpx.HTTPError, ValueError) as error:
            if not count:
                return self._result(
                    check, ok=False, summary=f"cannot read audit log: {error}", severity=Severity.MEDIUM
                )
            incomplete = f" (incomplete scan: {error})"
        if count:
            return self._result(
                check,
                ok=False,
                summary=f"{count} audit entries need a person ({', '.join(check.actions)}){incomplete}",
                details=details,
            )
        return self._result(check, ok=True, summary="no audit entries need a person")

    def _cloudwatch_alarms(self, check: CloudWatchAlarmsCheck) -> CheckResult:
        from botocore.exceptions import BotoCoreError, ClientError

        kwargs: dict[str, Any] = {"StateValue": "ALARM", "AlarmTypes": ["MetricAlarm", "CompositeAlarm"]}
        if check.alarm_names:
            kwargs["AlarmNames"] = check.alarm_names
        elif check.alarm_name_prefix:
            kwargs["AlarmNamePrefix"] = check.alarm_name_prefix
        alarms: list[dict[str, Any]] = []
        incomplete = ""
        try:
            client = self._cloudwatch(check.region)
            for page in client.get_paginator("describe_alarms").paginate(**kwargs):
                alarms.extend(page.get("MetricAlarms", []))
                alarms.extend(page.get("CompositeAlarms", []))
        except (BotoCoreError, ClientError) as error:
            if not alarms:
                return self._skipped(check, f"cannot read CloudWatch alarms: {error}")
            incomplete = f" (incomplete scan: {error})"
        if alarms:
            details = [
                f"{a['AlarmName']} since {a.get('StateUpdatedTimestamp')}: {_short(a.get('StateReason', ''), 300)}"
                for a in alarms
            ]
            return self._result(
                check,
                ok=False,
                summary=f"{len(alarms)} alarm(s) in ALARM: {', '.join(a['AlarmName'] for a in alarms[:5])}{incomplete}",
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
    text = redact(str(value))
    return text if len(text) <= limit else text[:limit] + "…"


def _iso(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
