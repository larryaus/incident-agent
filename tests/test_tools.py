from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from incident_agent.config import Settings
from incident_agent.repo import Repo, RepoError
from incident_agent.tools import build_tools

from .conftest import payflow_runtime


def tools(settings: Settings, **kwargs: Any) -> dict[str, Any]:
    runtime = payflow_runtime(settings, **kwargs)
    return {t.tool_name: t for t in build_tools(runtime.evidence)}


def test_every_tool_is_read_only_by_name(settings: Settings) -> None:
    names = set(tools(settings))
    assert names == {
        "run_checks",
        "error_summary",
        "search_logs",
        "get_trace",
        "http_get",
        "recent_changes",
        "show_commit",
        "search_code",
        "read_file",
        "list_runbooks",
        "read_runbook",
    }


def test_error_summary_and_search(settings: Settings) -> None:
    t = tools(settings)
    summary = t["error_summary"](minutes=20)
    assert "ledger-service: ERROR=5" in summary
    assert "OutOfMemoryError" in summary
    hits = t["search_logs"](query="unfreeze failed", service="payment-service", minutes=20)
    assert hits.startswith("1 matching lines")
    assert "acc003" in hits
    assert t["search_logs"](query="(unclosed", minutes=20) == "no matching log lines"  # bad regex → substring


def test_get_trace_follows_a_request_across_services(settings: Settings) -> None:
    trace = "a1a507ad858a5752ad4d253ad88b3dfc"
    out = tools(settings)["get_trace"](trace_id=trace)
    for service in ("gateway-service", "payment-service", "account-service", "risk-service", "notification-service"):
        assert service in out


def test_http_get_only_reads_allowed_prefixes(settings: Settings) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, json={"status": "UP"})

    runtime = payflow_runtime(settings, http=httpx.Client(transport=httpx.MockTransport(handler)))
    runtime.target.http_allow = ["http://localhost:8081/actuator/"]
    t = {tool.tool_name: tool for tool in build_tools(runtime.evidence)}
    assert "HTTP 200" in t["http_get"](url="http://localhost:8081/actuator/health")
    for url in (
        "http://localhost:8081/actuator/../api/v1/accounts/transfer",
        "http://localhost:8082/actuator/health",
        "http://user:pw@localhost:8081/actuator/health",
        "file:///etc/passwd",
    ):
        assert t["http_get"](url=url).startswith("not allowed")
    assert calls == ["http://localhost:8081/actuator/health"]


def test_runbooks(settings: Settings) -> None:
    t = tools(settings)
    listing = t["list_runbooks"]()
    assert "reconcile-required" in listing and "downstream-unavailable" in listing
    assert "Never run Saga compensation" in t["read_runbook"](name="reconcile-required")
    assert t["read_runbook"](name="../../README").startswith("no runbook")


def test_repo_is_read_only_and_confined(git_repo: Path) -> None:
    repo = Repo(git_repo)
    assert "svc/Ledger.java:3" in repo.search("Ledger service unavailable")
    assert "LLM_API_KEY" not in repo.search("LLM_API_KEY")
    assert "    3      log.error" in repo.read("svc/Ledger.java", 1, 5)
    with pytest.raises(RepoError):
        repo.read("../../etc/passwd")
    with pytest.raises(RepoError):
        repo.read(".env")
    with pytest.raises(RepoError):
        repo.read(".git/config")
    with pytest.raises(RepoError):
        repo.show_commit("--output=/tmp/x")
    assert "Add ledger" in repo.show_commit("HEAD")


def test_recent_changes_uses_the_investigation_clock(settings: Settings, git_repo: Path) -> None:
    runtime = payflow_runtime(settings)
    runtime.evidence.repo = Repo(git_repo)
    t = {tool.tool_name: tool for tool in build_tools(runtime.evidence)}
    assert "Add ledger" in t["recent_changes"](hours=2)  # the commit is at 01:00, the clock at 02:15
    assert "no commits in that window" in t["recent_changes"](hours=1)


def test_output_is_clipped_and_redacted(settings: Settings) -> None:
    runtime = payflow_runtime(settings)
    runtime.evidence.max_chars = 200
    assert "…[truncated" in runtime.evidence.clip("x" * 500)
    assert "hunter2" not in runtime.evidence.clip("password=hunter2")
