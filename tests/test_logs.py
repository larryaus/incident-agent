from datetime import UTC, datetime

from incident_agent.logs import FileLogSource, fingerprint, parse_lines, redact


def test_logback_line_with_stack_trace_is_one_record() -> None:
    lines = [
        "2026-11-28 02:05:52.120 [http-nio-8083-exec-9] [traceId=abc123] ERROR o.a.c.c.C.[.[.[/].[dispatcherServlet]"
        " - Servlet.service() threw exception",
        "java.lang.OutOfMemoryError: Java heap space",
        "\tat java.base/java.util.Arrays.copyOf(Arrays.java:3540)",
        "Caused by: java.lang.IllegalStateException: boom",
        "2026-11-28 02:05:53.000 [main] [traceId=] INFO  c.p.ledger.App - next",
    ]
    records = parse_lines(lines, "ledger-service")
    assert len(records) == 2
    first, second = records
    assert first.level == "ERROR"
    assert first.trace_id == "abc123"
    assert first.time == datetime(2026, 11, 28, 2, 5, 52, 120000, tzinfo=UTC)
    assert "OutOfMemoryError" in first.message and "Caused by" in first.message
    assert second.trace_id is None


def test_spring_default_gateway_line() -> None:
    line = (
        "2026-11-28T02:00:07.060Z  INFO 1 --- [gateway-service] [ctor-http-nio-3] c.p.g.filter.RequestLoggingFilter"
        "        : [t-1] POST /api/v1/payments -> 201 CREATED (58ms) from 172.18.0.1"
    )
    (record,) = parse_lines([line, line], "gateway-service")[:1]
    assert record.level == "INFO"
    assert record.logger == "c.p.g.filter.RequestLoggingFilter"
    assert record.message.startswith("[t-1] POST")
    assert len(parse_lines([line, line], "gateway-service")) == 2


def test_docker_prefix_wins_and_json_lines_use_request_id() -> None:
    line = '2026-11-28T09:00:41.123456789Z {"level": "error", "msg": "chat request failed", "requestId": "r-1"}'
    (record,) = parse_lines([line], "app")
    assert record.time == datetime(2026, 11, 28, 9, 0, 41, 123456, tzinfo=UTC)
    assert record.level == "ERROR"
    assert record.trace_id == "r-1"
    assert record.fields["msg"] == "chat request failed"


def test_python_and_uvicorn_lines() -> None:
    records = parse_lines(
        [
            "2026-11-28 02:00:07 [traceId=t9] INFO risk-service - Risk check: from=acc1 to=acc2 amount=5",
            'INFO:     172.18.0.7:41234 - "POST /api/v1/risk/check HTTP/1.1" 200 OK',
        ],
        "risk-service",
    )
    assert [r.trace_id for r in records] == ["t9", None]
    assert records[1].level == "INFO"
    assert records[1].time == records[0].time  # no timestamp: inherits the previous record's


def test_go_lines_infer_level_without_reading_the_topic_tag() -> None:
    records = parse_lines(
        [
            "2026/11/28 02:07:01 [payment.failed] [traceId=t2] received message: partition=0 offset=13 key=p",
            "2026/11/28 02:07:02 [payment.completed] read error: EOF, retrying in 5s",
        ],
        "notification-service",
    )
    assert [r.level for r in records] == ["INFO", "ERROR"]
    assert records[0].trace_id == "t2"


def test_timezone_for_zoneless_app_timestamps() -> None:
    (record,) = parse_lines(["2026-11-28 10:00:00.000 [main] [traceId=-] INFO  x.Y - hi"], "svc", zone="Asia/Shanghai")
    assert record.time == datetime(2026, 11, 28, 2, 0, tzinfo=UTC)


def test_fingerprint_groups_ids_and_numbers() -> None:
    a = fingerprint("Payment 14d76c71-88ae-5bc7-b8e3-f7ffc9b72ec2 failed: amount=1200")
    b = fingerprint("Payment f3d57842-e91e-5542-808d-7285725c35e2 failed: amount=99")
    assert a == b == "Payment <id> failed: amount=<n>"


def test_redact_credentials() -> None:
    text = redact(
        "Authorization: Bearer abcdefghijklmnop password=hunter2 key AKIAABCDEFGHIJKLMNOP "
        "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig_nature_x"
    )
    assert "abcdefghijklmnop" not in text
    assert "hunter2" not in text
    assert "AKIAABCDEFGHIJKLMNOP" not in text
    assert "eyJhbGci" not in text


def test_file_source_windows_by_time(tmp_path) -> None:  # type: ignore[no-untyped-def]
    (tmp_path / "svc.log").write_text(
        "2026-11-28 01:00:00.000 [m] [traceId=] ERROR a.B - old\n2026-11-28 02:00:00.000 [m] [traceId=] ERROR a.B - new\n"
    )
    source = FileLogSource(tmp_path)
    assert source.services() == ["svc"]
    records = source.fetch(datetime(2026, 11, 28, 1, 30, tzinfo=UTC), datetime(2026, 11, 28, 2, 30, tzinfo=UTC))
    assert [r.message for r in records] == ["new"]
