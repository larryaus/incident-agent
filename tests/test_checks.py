from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import boto3
import httpx
import pytest
from botocore.exceptions import NoCredentialsError
from botocore.stub import Stubber
from moto import mock_aws

from incident_agent.checks import CheckRunner
from incident_agent.config import (
    AuditActionsCheck,
    CloudWatchAlarmsCheck,
    CloudWatchLogs,
    HttpCheck,
    LogMatchCheck,
    Settings,
    StuckPaymentsCheck,
    TargetConfig,
    load_target,
)
from incident_agent.incidents import IncidentStore
from incident_agent.logs import Clock
from incident_agent.service import make_runtime, watch_cycle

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


def test_stuck_payments_counts_older_pages_and_limits_examples() -> None:
    rows = [{"payment_id": f"p{n}", "status": "PROCESSING", "created_at": "2026-11-28T02:14:00Z"} for n in range(6)] + [
        {"payment_id": f"stuck{n}", "status": "PENDING", "created_at": "2026-11-28T01:00:00Z"} for n in range(12)
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET" and set(request.url.params) == {"page", "size"}
        assert request.url.params["size"] == "6"
        start = (int(request.url.params["page"]) - 1) * 6
        assert start < len(rows)
        return httpx.Response(200, json={"data": rows[start : start + 6], "total": len(rows)})

    check = StuckPaymentsCheck(type="payflow_stuck_payments", url="http://g/payments", page_size=6, threshold=12)
    (result,) = runner([check], handler).run_all()
    assert not result.ok and "12 payments" in result.summary
    assert len(result.details) == 10 and all("stuck" in detail for detail in result.details)


def test_audit_paginates_through_cutoff_and_skips_older_pages() -> None:
    pages = {
        "1": [("PAYMENT_CREATED", "2026-11-28T02:14:00Z"), ("PAYMENT_CREATED", "2026-11-28T02:13:00Z")],
        "2": [("RECONCILE_REQUIRED", "2026-11-28T01:15:00Z"), ("RECONCILE_REQUIRED", "2026-11-28T01:14:59Z")],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        entries = [{"action": action, "createdAt": at} for action, at in pages[request.url.params["page"]]]
        return httpx.Response(200, json={"data": entries, "total": 20})

    check = AuditActionsCheck(type="payflow_audit", url="http://g/audit/logs", page_size=2)
    (result,) = runner([check], handler).run_all()
    assert not result.ok
    assert len(result.details) == 1 and "2026-11-28T01:15:00Z" in result.details[0]


@pytest.mark.parametrize(
    ("check", "first_row"),
    [
        (
            StuckPaymentsCheck(type="payflow_stuck_payments", url="http://g/payments", page_size=1),
            {"payment_id": "p1", "status": "COMPLETED", "created_at": "2026-11-28T02:12:00Z"},
        ),
        (
            AuditActionsCheck(type="payflow_audit", url="http://g/audit/logs", page_size=1),
            {"action": "PAYMENT_CREATED", "createdAt": "2026-11-28T02:12:00Z"},
        ),
    ],
)
@pytest.mark.parametrize(
    "later_page",
    [
        httpx.Response(503),
        httpx.Response(200, json={"total": 2}),
        httpx.Response(200, json={"data": [None], "total": 2}),
        httpx.Response(200, json={"data": [], "total": 2}),
    ],
    ids=["unavailable", "missing-data", "invalid-row", "premature-empty-page"],
)
def test_incomplete_payflow_scan_cannot_pass(
    check: StuckPaymentsCheck | AuditActionsCheck, first_row: dict[str, str], later_page: httpx.Response
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.params["page"] == "1":
            return httpx.Response(200, json={"data": [first_row], "total": 2})
        assert request.url.params["page"] == "2"
        return later_page

    (result,) = runner([check], handler).run_all()
    assert not result.ok and "cannot" in result.summary


def test_audit_preserves_a_known_signal_when_a_later_page_fails() -> None:
    check = AuditActionsCheck(type="payflow_audit", url="http://g/audit/logs", page_size=1)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.params["page"] == "1":
            entry = {"action": "RECONCILE_REQUIRED", "resourceId": "p1", "createdAt": "2026-11-28T02:10:00Z"}
            return httpx.Response(200, json={"data": [entry], "total": 2})
        return httpx.Response(503)

    (result,) = runner([check], handler).run_all()
    assert not result.ok and result.severity == check.severity
    assert "503" in result.summary and any("p1" in d for d in result.details)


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


@pytest.mark.parametrize("unavailable", ["logs", "cloudwatch"])
@mock_aws
def test_cloudwatch_failure_skips_one_check_and_opens_incident_for_the_other(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, unavailable: str
) -> None:
    region = "ap-southeast-2"
    clients = {name: boto3.client(name, region_name=region) for name in ("logs", "cloudwatch")}
    monkeypatch.setattr(boto3, "client", lambda name, region_name: clients[name])
    config = CloudWatchLogs(type="cloudwatch", region=region, log_groups={"chat": "/test/chat"})
    alarms = CloudWatchAlarmsCheck(type="cloudwatch_alarms", region=region)
    turns = LogMatchCheck(type="log_match", name="failed turns", pattern="failed turn", services=["chat"])
    target = TargetConfig(name="test", logs=config, checks=[alarms, turns])
    store = IncidentStore(settings.state_dir)

    with Stubber(clients["cloudwatch"]) as cw, Stubber(clients["logs"]) as logs:
        if unavailable == "logs":
            cw.add_response("describe_alarms", {"MetricAlarms": [{"AlarmName": "chat-errors"}]})
            logs.add_client_error("filter_log_events", service_error_code="ThrottlingException")
            failing, skipped = alarms.name, turns.name
        else:
            cw.add_client_error("describe_alarms", service_error_code="AccessDenied")
            logs.add_response("filter_log_events", {"events": [], "nextToken": "page-two"})
            event = {"message": "failed turn", "timestamp": int(NOW.timestamp() * 1000)}
            logs.add_response("filter_log_events", {"events": [event]})
            failing, skipped = turns.name, alarms.name
        results = {r.check: r for r in watch_cycle(settings, store, None, make_runtime(target, settings, Clock(NOW)))}
        cw.assert_no_pending_responses()
        logs.assert_no_pending_responses()

    assert results[skipped].ok and results[skipped].skipped
    assert not results[failing].ok
    (incident,) = store.all()
    assert [signal.check for signal in incident.signals] == [failing]


def test_unavailable_aws_credentials_leave_other_checks_running(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_credentials(*args: Any, **kwargs: Any) -> Any:
        raise NoCredentialsError()

    monkeypatch.setattr(boto3, "client", no_credentials)
    logs = CloudWatchLogs(type="cloudwatch", region="ap-southeast-2", log_groups={"chat": "/test/chat"})
    alarms = CloudWatchAlarmsCheck(type="cloudwatch_alarms")
    turns = LogMatchCheck(type="log_match", name="failed turns", services=["chat"])
    health = HttpCheck(type="http", name="app health", url="http://app/health")
    target = TargetConfig(name="test", logs=logs, checks=[alarms, turns, health])
    http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503)))

    results = make_runtime(target, settings, Clock(NOW), http=http).checks.run_all()
    assert [r.skipped for r in results] == [True, True, False]
    assert not results[-1].ok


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
