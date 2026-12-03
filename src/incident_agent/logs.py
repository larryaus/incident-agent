"""Reading and parsing the two systems' logs.

PayFlow's Java services log with logback (`%d [%thread] [traceId=%X{traceId}] %-5level %logger - %msg`), the
gateway with Spring Boot's default pattern, risk-service with Python logging plus uvicorn's access log, and
notification-service with Go's `log.Printf`. agentic-rag logs one JSON object per line with no timestamp of
its own. `docker compose logs --timestamps` prefixes every line with the time Docker received it, which is the
only timestamp the JSON lines have and the only one that carries a zone, so it wins when present.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol
from zoneinfo import ZoneInfo

from .config import CloudWatchLogs, DockerComposeLogs, FileLogs, LogSourceConfig
from .models import LogRecord
from .redaction import redact as redact


class Clock:
    """The time investigations are anchored to: now, or a fixed moment when replaying an incident."""

    def __init__(self, at: datetime | None = None) -> None:
        self.at = at.astimezone(UTC) if at else None

    def now(self) -> datetime:
        return self.at or datetime.now(UTC)


class LogSourceError(RuntimeError):
    pass


# ---------------------------------------------------------------- parsing

_DOCKER_PREFIX = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s(.*)$")
_LOGBACK = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?) \[(?P<thread>[^\]]*)\] "
    r"\[traceId=(?P<trace>[^\]]*)\] (?P<level>[A-Z]+)\s+(?P<logger>\S+) - (?P<msg>.*)$"
)
_PYTHON = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?) \[traceId=(?P<trace>[^\]]*)\] "
    r"(?P<level>[A-Z]+) (?P<logger>\S+) - (?P<msg>.*)$"
)
_SPRING_DEFAULT = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<level>[A-Z]+)\s+"
    r"\d+\s+---\s+(?:\[[^\]]*\]\s+)*(?P<logger>\S+)\s+:\s(?P<msg>.*)$"
)
_UVICORN = re.compile(r"^(?P<level>INFO|WARNING|ERROR|CRITICAL|DEBUG):\s+(?P<msg>.*)$")
_GO = re.compile(r"^(?P<time>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?) (?P<msg>.*)$")
_TRACE_IN_MESSAGE = re.compile(r"\[traceId=([^\]\s]+)\]")
_ERROR_WORDS = re.compile(r"\b(panic|fatal|error|failed|failure|exception)\b", re.IGNORECASE)
_WARN_WORDS = re.compile(r"\b(warn|warning|retrying|timeout|timed out)\b", re.IGNORECASE)
_EMPTY_TRACE = {"", "-", "None", "null"}

_LEVELS = {"WARNING": "WARN", "CRITICAL": "ERROR", "FATAL": "ERROR", "ERR": "ERROR"}


def _level(raw: str) -> str:
    upper = raw.strip().upper()
    return _LEVELS.get(upper, upper)


_LEADING_TAGS = re.compile(r"^(?:\[[^\]]*\]\s*)+")


def _inferred_level(message: str) -> str:
    """A level for lines that carry none (Go's log.Printf). Leading tags such as the Kafka topic in
    "[payment.failed] received message" name the subject, not the outcome, so they are not read."""
    message = _LEADING_TAGS.sub("", message)
    if _ERROR_WORDS.search(message):
        return "ERROR"
    if _WARN_WORDS.search(message):
        return "WARN"
    return "INFO"


def _trace(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return None if text in _EMPTY_TRACE else text


def _parse_time(text: str, zone: ZoneInfo) -> datetime | None:
    text = text.replace(",", ".").replace("/", "-")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=zone)
    return parsed.astimezone(UTC)


def _is_continuation(line: str) -> bool:
    """A stack trace or wrapped message line, which belongs to the record before it."""
    return bool(line) and (
        line[0] in " \t"
        or line.startswith(("at ", "Caused by:", "Suppressed:", "... "))
        or re.match(r"^[a-zA-Z_$][\w$]*(\.[a-zA-Z_$][\w$]*)+(Exception|Error|Throwable)\b", line) is not None
    )


def parse_lines(
    lines: Iterable[str],
    service: str,
    *,
    zone: str = "UTC",
    default_time: datetime | None = None,
) -> list[LogRecord]:
    """Parse one service's log lines into records, folding stack traces into the record that printed them."""
    tz = ZoneInfo(zone)
    records: list[dict[str, Any]] = []
    last_time = default_time or datetime.now(UTC)
    for raw in lines:
        line = raw.rstrip("\n")
        if not line.strip():
            continue
        docker_time: datetime | None = None
        # Spring Boot's default pattern also starts with an ISO timestamp; only a second one is Docker's.
        if not _SPRING_DEFAULT.match(line) and (match := _DOCKER_PREFIX.match(line)):
            docker_time = _parse_time(match.group(1), tz)
            line = match.group(2)
        record = _parse_line(line, service, tz)
        if record is None:
            if records and _is_continuation(line):
                records[-1]["message"] += "\n" + line
                continue
            record = {"level": _inferred_level(line), "message": line, "time": None}
        record["time"] = docker_time or record["time"] or last_time
        last_time = record["time"]
        records.append(record)
    return [LogRecord(service=service, **record) for record in records]


def _parse_line(line: str, service: str, tz: ZoneInfo) -> dict[str, Any] | None:
    if line.startswith("{"):
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            message = str(data.get("msg") or data.get("message") or "")
            raw_level = data.get("level") or data.get("levelname")
            time_value = data.get("time") or data.get("timestamp")
            return {
                "level": _level(str(raw_level)) if raw_level else _inferred_level(message),
                "message": message,
                "time": _parse_time(str(time_value), tz) if isinstance(time_value, str) else None,
                "trace_id": _trace(data.get("traceId") or data.get("trace_id") or data.get("requestId")),
                "fields": data,
            }
    for pattern in (_LOGBACK, _PYTHON):
        if match := pattern.match(line):
            return {
                "time": _parse_time(match["time"], tz),
                "level": _level(match["level"]),
                "trace_id": _trace(match["trace"]),
                "logger": match["logger"],
                "message": match["msg"],
            }
    if match := _SPRING_DEFAULT.match(line):
        return {
            "time": _parse_time(match["time"], tz),
            "level": _level(match["level"]),
            "logger": match["logger"],
            "message": match["msg"],
            "trace_id": _trace_from(match["msg"]),
        }
    if match := _GO.match(line):
        message = match["msg"]
        return {
            "time": _parse_time(match["time"], tz),
            "level": _inferred_level(message),
            "message": message,
            "trace_id": _trace_from(message),
        }
    if match := _UVICORN.match(line):
        return {"time": None, "level": _level(match["level"]), "message": match["msg"].strip()}
    return None


def _trace_from(message: str) -> str | None:
    match = _TRACE_IN_MESSAGE.search(message)
    return _trace(match.group(1)) if match else None


# ---------------------------------------------------------------- shaping for people and models

_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_HEX = re.compile(r"\b[0-9a-f]{12,}\b", re.IGNORECASE)
_NUMBER = re.compile(r"\b\d+\b")


def fingerprint(message: str) -> str:
    """The message with its ids and numbers replaced, so repeats of one error group together."""
    first_line = redact(message).split("\n", 1)[0]
    text = _UUID.sub("<id>", first_line)
    text = _HEX.sub("<id>", text)
    text = _NUMBER.sub("<n>", text)
    return text[:200]


# ---------------------------------------------------------------- sources


class LogSource(Protocol):
    def services(self) -> list[str]: ...

    def fetch(self, since: datetime, until: datetime, services: Sequence[str] | None = None) -> list[LogRecord]:
        """Records from `since` to `until`, oldest first."""
        ...


def _window(records: Iterable[LogRecord], since: datetime, until: datetime) -> list[LogRecord]:
    return sorted((r for r in records if since <= r.time <= until), key=lambda r: r.time)


class FileLogSource:
    def __init__(self, directory: Path, zone: str = "UTC") -> None:
        self.directory = directory
        self.zone = zone

    def services(self) -> list[str]:
        try:
            return sorted(path.stem for path in self.directory.iterdir() if path.suffix == ".log" and path.is_file())
        except OSError as error:
            raise LogSourceError(f"cannot list logs in {self.directory}: {error}") from error

    def fetch(self, since: datetime, until: datetime, services: Sequence[str] | None = None) -> list[LogRecord]:
        records: list[LogRecord] = []
        available = self.services()
        if not available:
            raise LogSourceError(f"no service log files in {self.directory}")
        for service in services or available:
            if service not in available:
                raise LogSourceError(f"no log file for service {service}")
            path = self.directory / f"{service}.log"
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError as error:
                raise LogSourceError(f"cannot read {path}: {error}") from error
            records.extend(parse_lines(lines, service, zone=self.zone, default_time=since))
        return _window(records, since, until)


class DockerComposeLogSource:
    def __init__(self, config: DockerComposeLogs, zone: str = "UTC", timeout: float = 30.0) -> None:
        self.config = config
        self.zone = zone
        self.timeout = timeout

    def services(self) -> list[str]:
        return list(self.config.services)

    def fetch(self, since: datetime, until: datetime, services: Sequence[str] | None = None) -> list[LogRecord]:
        records: list[LogRecord] = []
        compose = ["docker", "compose", *[arg for f in self.config.compose_files for arg in ("-f", f)]]
        for service in services or self.config.services:
            command = [
                *compose,
                "logs",
                "--no-color",
                "--no-log-prefix",
                "--timestamps",
                "--since",
                since.isoformat(),
                "--until",
                until.isoformat(),
                service,
            ]
            try:
                done = subprocess.run(
                    command,
                    cwd=self.config.project_dir,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    check=True,
                )
            except FileNotFoundError as error:
                raise LogSourceError("docker is not installed or not on PATH") from error
            except subprocess.CalledProcessError as error:
                # Compose prints warnings (e.g. an obsolete `version:` key) before the error; the last line is it.
                reason = (error.stderr or "").strip().splitlines()[-1:] or [f"exit {error.returncode}"]
                raise LogSourceError(f"docker compose logs {service} failed: {reason[0][:300]}") from error
            except subprocess.TimeoutExpired as error:
                raise LogSourceError(f"docker compose logs {service} timed out") from error
            records.extend(parse_lines(done.stdout.splitlines(), service, zone=self.zone, default_time=since))
        return _window(records, since, until)


class CloudWatchLogSource:
    """Reads Lambda and container logs from CloudWatch Logs; needs the `aws` extra and read-only IAM."""

    def __init__(self, config: CloudWatchLogs, client: Any | None = None, max_events: int = 5000) -> None:
        self.config = config
        self.max_events = max_events
        self.client = client

    def services(self) -> list[str]:
        return list(self.config.log_groups)

    def fetch(self, since: datetime, until: datetime, services: Sequence[str] | None = None) -> list[LogRecord]:
        from botocore.exceptions import BotoCoreError, ClientError

        try:
            if self.client is None:
                import boto3

                self.client = boto3.client("logs", region_name=self.config.region)
            return self._fetch(self.client, since, until, services or self.services())
        except (BotoCoreError, ClientError) as error:
            raise LogSourceError(f"cannot read CloudWatch logs: {error}") from error

    def _fetch(self, client: Any, since: datetime, until: datetime, services: Sequence[str]) -> list[LogRecord]:
        records: list[LogRecord] = []
        if not services:
            raise LogSourceError("no CloudWatch log groups configured")
        for service in services:
            group = self.config.log_groups.get(service)
            if not group:
                raise LogSourceError(f"no CloudWatch log group configured for {service}")
            kwargs: dict[str, Any] = {
                "logGroupName": group,
                "startTime": int(since.timestamp() * 1000),
                "endTime": int(until.timestamp() * 1000),
            }
            fetched = 0
            tokens: set[str] = set()
            while fetched < self.max_events:
                page = client.filter_log_events(**kwargs)
                for event in page.get("events", []):
                    at = datetime.fromtimestamp(event["timestamp"] / 1000, UTC)
                    records.extend(parse_lines([event["message"]], service, default_time=at))
                    fetched += 1
                token = page.get("nextToken")
                if not token:
                    break
                if token in tokens:
                    raise LogSourceError(f"CloudWatch repeated a pagination token for {service}")
                tokens.add(token)
                kwargs["nextToken"] = token
        return _window(records, since, until)


def build_log_source(config: LogSourceConfig | None, zone: str = "UTC") -> LogSource | None:
    if config is None:
        return None
    if isinstance(config, FileLogs):
        return FileLogSource(Path(config.path), zone)
    if isinstance(config, DockerComposeLogs):
        return DockerComposeLogSource(config, zone)
    return CloudWatchLogSource(config)


def since_minutes(clock: Clock, minutes: float) -> tuple[datetime, datetime]:
    now = clock.now()
    return now - timedelta(minutes=minutes), now
