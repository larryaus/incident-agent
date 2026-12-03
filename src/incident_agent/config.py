"""Target definitions (YAML, one file per monitored system) and process settings (environment)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, Field

from .models import Severity

# ---------------------------------------------------------------- checks


class HttpCheck(BaseModel):
    """GET a URL and compare the status, the JSON body and the latency with what is expected."""

    type: Literal["http"]
    name: str
    service: str | None = None
    url: str
    expect_status: int = 200
    # A mapping is matched as a subset of the body ({"status": "UP"}); anything else must equal it.
    expect_json: Any = None
    max_latency_ms: int | None = None
    severity: Severity = Severity.HIGH


class LogErrorsCheck(BaseModel):
    """Too many error lines from one service in the window."""

    type: Literal["log_errors"]
    name: str = "error log volume"
    services: list[str] | None = None
    levels: list[str] = Field(default_factory=lambda: ["ERROR"])
    window_minutes: int = 5
    threshold: int = 5
    severity: Severity = Severity.MEDIUM


class LogMatchCheck(BaseModel):
    """Any line matching a pattern (and, for JSON logs, a set of field values) is a signal."""

    type: Literal["log_match"]
    name: str
    pattern: str | None = None
    fields: dict[str, Any] = Field(default_factory=dict)
    services: list[str] | None = None
    window_minutes: int = 15
    threshold: int = 1
    severity: Severity = Severity.HIGH


class StuckPaymentsCheck(BaseModel):
    """PayFlow payments still PENDING or PROCESSING long after they were accepted."""

    type: Literal["payflow_stuck_payments"]
    name: str = "payments stuck in flight"
    service: str = "payment-service"
    url: str
    statuses: list[str] = Field(default_factory=lambda: ["PENDING", "PROCESSING"])
    older_than_minutes: int = 5
    threshold: int = 1
    page_size: int = 100
    # The list has no status filter, so a long payment history is cut off here rather than read every cycle.
    max_pages: int = Field(default=20, ge=1)
    severity: Severity = Severity.HIGH


class AuditActionsCheck(BaseModel):
    """PayFlow audit entries that always need a person, such as RECONCILE_REQUIRED."""

    type: Literal["payflow_audit"]
    name: str = "audit entries needing a person"
    service: str = "payment-service"
    url: str
    actions: list[str] = Field(default_factory=lambda: ["RECONCILE_REQUIRED"])
    window_minutes: int = 60
    page_size: int = 100
    max_pages: int = Field(default=20, ge=1)
    severity: Severity = Severity.CRITICAL


class CloudWatchAlarmsCheck(BaseModel):
    """CloudWatch alarms currently in the ALARM state."""

    type: Literal["cloudwatch_alarms"]
    name: str = "CloudWatch alarms"
    region: str | None = None
    alarm_name_prefix: str | None = None
    alarm_names: list[str] = Field(default_factory=list)
    severity: Severity = Severity.HIGH


Check = Annotated[
    HttpCheck | LogErrorsCheck | LogMatchCheck | StuckPaymentsCheck | AuditActionsCheck | CloudWatchAlarmsCheck,
    Field(discriminator="type"),
]

# ---------------------------------------------------------------- log sources


class FileLogs(BaseModel):
    """One file per service, named <service>.log, in a directory. Used for replays and tests."""

    type: Literal["file"]
    path: str


class DockerComposeLogs(BaseModel):
    """`docker compose logs` for a Compose project, read from its directory."""

    type: Literal["docker_compose"]
    project_dir: str | None = None  # defaults to the target's repo
    services: list[str]
    compose_files: list[str] = Field(default_factory=list)


class CloudWatchLogs(BaseModel):
    """CloudWatch log groups, one per service."""

    type: Literal["cloudwatch"]
    region: str | None = None
    log_groups: dict[str, str]


LogSourceConfig = Annotated[FileLogs | DockerComposeLogs | CloudWatchLogs, Field(discriminator="type")]


class TargetConfig(BaseModel):
    name: str
    description: str = ""
    # What a responder knows about the system and the agent should too: its architecture, invariants,
    # and the things that must never be done during an incident.
    context: str = ""
    repo: str | None = None
    runbooks: str | None = None
    logs: LogSourceConfig | None = None
    checks: list[Check] = Field(default_factory=list)
    # URL prefixes the agent's http_get tool may read. GET only; nothing outside these prefixes.
    http_allow: list[str] = Field(default_factory=list)
    # Endpoints that return what the system recorded for one request; "{trace_id}" is replaced.
    trace_urls: list[str] = Field(default_factory=list)
    # App timestamps without a zone (logback's %d, Python's asctime) are read in this zone.
    log_timezone: str = "UTC"

    def services(self) -> list[str]:
        names: list[str] = []
        if isinstance(self.logs, DockerComposeLogs):
            names.extend(self.logs.services)
        elif isinstance(self.logs, CloudWatchLogs):
            names.extend(self.logs.log_groups)
        for check in self.checks:
            service = getattr(check, "service", None)
            if service and service not in names:
                names.append(service)
        return names


_ENV_PATTERN = re.compile(r"\$\{([A-Z0-9_]+)(?::-([^}]*))?\}")


def _expand_env(value: Any) -> Any:
    """Expand ${VAR} and ${VAR:-default} in every string, so URLs can differ per machine."""
    if isinstance(value, str):
        return _ENV_PATTERN.sub(lambda m: os.environ.get(m.group(1), m.group(2) or ""), value)
    if isinstance(value, list):
        return [_expand_env(item) for item in value]
    if isinstance(value, dict):
        return {key: _expand_env(item) for key, item in value.items()}
    return value


def _resolve(base: Path, path: str | None) -> str | None:
    if path is None:
        return None
    candidate = Path(path).expanduser()
    return str(candidate if candidate.is_absolute() else (base / candidate).resolve())


def load_target(name_or_path: str, targets_dir: Path | None = None) -> TargetConfig:
    """Load a target by name (targets/<name>.yaml) or by path. Relative paths resolve from the file."""
    path = Path(name_or_path)
    if not path.suffix:
        path = (targets_dir or default_targets_dir()) / f"{name_or_path}.yaml"
    if not path.is_file():
        raise FileNotFoundError(f"no target config at {path}")
    raw = _expand_env(yaml.safe_load(path.read_text(encoding="utf-8")))
    target = TargetConfig.model_validate(raw)
    base = path.parent
    target.repo = _resolve(base, target.repo)
    target.runbooks = _resolve(base, target.runbooks)
    if isinstance(target.logs, FileLogs):
        target.logs.path = _resolve(base, target.logs.path) or target.logs.path
    if isinstance(target.logs, DockerComposeLogs):
        target.logs.project_dir = _resolve(base, target.logs.project_dir) or target.repo
    return target


def default_targets_dir() -> Path:
    return Path(os.environ.get("INCIDENT_AGENT_TARGETS", "targets"))


# ---------------------------------------------------------------- process settings

Provider = Literal["anthropic", "bedrock", "openai"]

_DEFAULT_MODEL: dict[str, str] = {
    "anthropic": "claude-opus-5-5",
    "bedrock": "anthropic.claude-opus-5-5",
}
_DEFAULT_FALLBACK_MODEL: dict[str, str] = {
    "anthropic": "claude-opus-5",
    "bedrock": "anthropic.claude-opus-5",
}


@dataclass(frozen=True)
class Settings:
    provider: Provider
    model_id: str
    # Used once if the main model declines the investigation (stop reason "refusal").
    fallback_model_id: str | None
    effort: str
    max_tokens: int
    aws_region: str | None
    llm_base_url: str | None
    llm_api_key: str | None
    state_dir: Path
    reports_dir: Path
    webhook_url: str | None
    max_tool_output_chars: int
    # A target failing again this soon after its incident was resolved reopens that incident instead of
    # opening (and paying to investigate) a new one. 0 turns it off.
    cooldown_minutes: int
    # Automatic investigations allowed in any 24 hours, across all targets. Investigations run by hand count
    # towards it but are never blocked. 0 turns automatic investigation off.
    max_investigations_per_day: int

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Settings:
        env = dict(os.environ if env is None else env)
        provider = env.get("MODEL_PROVIDER", "anthropic")
        if provider not in ("anthropic", "bedrock", "openai"):
            raise ValueError(f"MODEL_PROVIDER must be anthropic, bedrock or openai, not {provider!r}")
        model_id = env.get("MODEL_ID") or _DEFAULT_MODEL.get(provider)
        if not model_id:
            raise ValueError("MODEL_ID is required with MODEL_PROVIDER=openai")
        fallback = env.get("MODEL_FALLBACK_ID", _DEFAULT_FALLBACK_MODEL.get(provider, ""))
        return cls(
            provider=provider,  # type: ignore[arg-type]
            model_id=model_id,
            fallback_model_id=fallback or None,
            effort=env.get("MODEL_EFFORT", "high"),
            max_tokens=int(env.get("MODEL_MAX_TOKENS", "64000")),
            aws_region=env.get("AWS_REGION") or env.get("AWS_DEFAULT_REGION"),
            llm_base_url=env.get("LLM_BASE_URL"),
            llm_api_key=env.get("LLM_API_KEY"),
            state_dir=Path(env.get("INCIDENT_AGENT_STATE", ".incident-agent")),
            reports_dir=Path(env.get("INCIDENT_AGENT_REPORTS", "reports")),
            webhook_url=env.get("NOTIFY_WEBHOOK_URL") or None,
            max_tool_output_chars=int(env.get("MAX_TOOL_OUTPUT_CHARS", "12000")),
            cooldown_minutes=_non_negative(env, "INVESTIGATION_COOLDOWN_MINUTES", 60),
            max_investigations_per_day=_non_negative(env, "MAX_INVESTIGATIONS_PER_DAY", 5),
        )


def _non_negative(env: dict[str, str], name: str, default: int) -> int:
    raw = env.get(name, "").strip()
    try:
        value = int(raw) if raw else default
    except ValueError as error:
        raise ValueError(f"{name} must be a whole number, not {raw!r}") from error
    if value < 0:
        raise ValueError(f"{name} must be 0 or more, not {value}")
    return value
