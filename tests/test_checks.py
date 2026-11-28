from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import boto3
import httpx
from moto import mock_aws

from incident_agent.checks import CheckRunner
from incident_agent.config import (
    AuditActionsCheck,
    CloudWatchAlarmsCheck,
    HttpCheck,
    Settings,
    StuckPaymentsCheck,
    TargetConfig,
    load_target,
)
from incident_agent.logs import Clock

from .conftest import PAYFLOW_AT, RAG_AT, RAG_EXAMPLE, payflow_runtime

NOW = datetime(2026, 11, 28, 2, 15, tzinfo=UTC)


def runner(checks: list[Any], handler: Callable[[httpx.Request], httpx.Response], **kwargs: Any) -> CheckRunner:
    target = TargetConfig(name="payflow", checks=checks)
    http = httpx.Client(transport=httpx.MockTransport(handler))
    return CheckRunner(target, clock=Clock(NOW), logs=None, http=http, **kwargs)


def test_http_check_reports_the_component_that_is_down() -> None:
    body = {"status": "DOWN", "components": {"db": {"status": "DOWN", "details": {"error": "Connection refused"}}}}
    check = HttpCheck(
        type="http",
        name="payment health",
        service="payment-service",
        url="http://p/actuator/health",
        expect_json={"status": "UP"},
    )
    (result,) = runner([check], lambda r: httpx.Response(503, json=body)).run_all()
    assert not result.ok
    assert "HTTP 503" in result.summary
    assert any("component db: DOWN" in d for d in result.details)


def test_http_check_expects_a_bare_json_value() -> None:
    check = HttpCheck(type="http", name="ledger balanced", url="http://l/verify", expect_json=True)
    assert runner([check], lambda r: httpx.Response(200, json=True)).run_all()[0].ok
    assert not runner([check], lambda r: httpx.Response(200, json=False)).run_all()[0].ok


def test_http_check_unreachable() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    check = HttpCheck(type="http", name="risk health", url="http://r/health")
    (result,) = runner([check], refuse).run_all()
    assert not result.ok and "unreachable" in result.summary


def test_stuck_payments() -> None:
    payments = {
        "data": [
            {
                "payment_id": "p-old",
                "status": "PROCESSING",
                "created_at": "2026-11-28T02:01:00Z",
                "from_account": "acc1",
                "to_account": "acc2",
                "amount": 500,
            },
            {"payment_id": "p-new", "status": "PENDING", "created_at": "2026-11-28T02:14:00Z"},
            {"payment_id": "p-done", "status": "COMPLETED", "created_at": "2026-11-28T01:00:00Z"},
        ],
        "total": 3,
    }
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json=payments)

    check = StuckPaymentsCheck(type="payflow_stuck_payments", url="http://g/api/v1/payments")
    (result,) = runner([check], handler).run_all()
    assert not result.ok
    assert result.details == ["p-old PROCESSING since 2026-11-28T02:01:00+00:00 (acc1 → acc2, 500 cents)"]
    assert seen == ["http://g/api/v1/payments?page=1&size=100"]


def test_audit_check_finds_reconcile_required_in_the_window() -> None:
    entries = {
        "data": [
            {
                "action": "RECONCILE_REQUIRED",
                "resourceType": "PAYMENT",
                "resourceId": "p1",
                "traceId": "t1",
                "createdAt": "2026-11-28T02:10:00Z",
                "detail": "transfer succeeded but state save failed",
            },
            {"action": "RECONCILE_REQUIRED", "resourceId": "p0", "createdAt": "2026-11-27T20:00:00Z"},
            {"action": "PAYMENT_FAILED", "resourceId": "p2", "createdAt": "2026-11-28T02:11:00Z"},
        ],
        "total": 3,
    }
    check = AuditActionsCheck(type="payflow_audit", url="http://g/api/v1/audit/logs")
    (result,) = runner([check], lambda r: httpx.Response(200, json=entries)).run_all()
    assert not result.ok
    assert len(result.details) == 1 and "p1" in result.details[0] and "traceId=t1" in result.details[0]


@mock_aws
def test_cloudwatch_alarms_in_alarm() -> None:
    cloudwatch = boto3.client("cloudwatch", region_name="ap-southeast-2")
    for name in ("KbApiStack-ChatFailedTurnsAlarm-1", "KbApiStack-ChatErrorsAlarm-2", "Other-Alarm"):
        cloudwatch.put_metric_alarm(
            AlarmName=name,
            MetricName="turns",
            Namespace="KbAssistant",
            Statistic="Sum",
            Period=300,
            EvaluationPeriods=1,
            Threshold=1,
            ComparisonOperator="GreaterThanOrEqualToThreshold",
        )
    for name in ("KbApiStack-ChatFailedTurnsAlarm-1", "Other-Alarm"):
        cloudwatch.set_alarm_state(AlarmName=name, StateValue="ALARM", StateReason="1 datapoint >= 1")
    check = CloudWatchAlarmsCheck(type="cloudwatch_alarms", alarm_name_prefix="KbApiStack")
    (result,) = runner(
        [check], lambda r: httpx.Response(200), cloudwatch=lambda region: boto3.client("cloudwatch", "ap-southeast-2")
    ).run_all()
    assert not result.ok
    assert "KbApiStack-ChatFailedTurnsAlarm-1" in result.summary
    assert "Other-Alarm" not in result.summary


def test_payflow_replay_signals(settings: Settings) -> None:
    results = {(r.check, r.service): r for r in payflow_runtime(settings).checks.run_all()}
    assert not results[("saga compensation needs a person", "payment-service")].ok
    assert not results[("circuit breaker open", "payment-service")].ok
    assert not results[("JVM out of memory", "ledger-service")].ok
    assert not results[("error log volume", "payment-service")].ok
    # Go's "[payment.failed] received message" lines are not errors.
    assert results[("error log volume", "notification-service")].ok


def test_payflow_replay_is_quiet_before_the_outage(settings: Settings) -> None:
    from incident_agent.service import make_runtime

    target = load_target(str(RAG_EXAMPLE.parent.parent / "payflow-ledger-outage" / "target.yaml"))
    runtime = make_runtime(target, settings, Clock(datetime(2026, 11, 28, 2, 4, tzinfo=UTC)))
    assert all(r.ok for r in runtime.checks.run_all())
    assert PAYFLOW_AT > datetime(2026, 11, 28, 2, 4, tzinfo=UTC)


def test_agentic_rag_failed_turns_match_json_fields(settings: Settings) -> None:
    from incident_agent.service import make_runtime

    runtime = make_runtime(load_target(str(RAG_EXAMPLE)), settings, Clock(RAG_AT))
    results = {r.check: r for r in runtime.checks.run_all()}
    failed = results["failed chat turns"]
    assert not failed.ok
    assert failed.summary.startswith("8 matching lines")
    assert all(json.loads(d.split(" - chat turn completed ", 1)[1])["stopReason"] == "error" for d in failed.details)
