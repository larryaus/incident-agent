"""The investigator's tools. Every one of them only reads: logs, checks, allow-listed GET endpoints, git and
runbooks. Nothing here can restart, roll back or write to the systems under investigation; a person does that
after approving a proposed action.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from functools import wraps
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from strands import tool

from .checks import CheckRunner
from .config import TargetConfig
from .logs import Clock, LogSource, LogSourceError, fingerprint, redact
from .models import LogRecord
from .repo import Repo, RepoError

MAX_WINDOW_MINUTES = 24 * 60


@dataclass
class EvidenceContext:
    target: TargetConfig
    clock: Clock
    checks: CheckRunner
    logs: LogSource | None
    repo: Repo | None
    http: httpx.Client
    max_chars: int = 12000

    def clip(self, text: str) -> str:
        text = redact(text)
        limit = max(0, self.max_chars)
        if len(text) <= limit:
            return text
        marker = "\n…[truncated; narrow the query]"[:limit]
        return text[: limit - len(marker)] + marker

    def records(self, minutes: int, service: str = "") -> list[LogRecord]:
        if self.logs is None:
            raise LogSourceError("this target has no log source configured")
        minutes = max(1, min(minutes, MAX_WINDOW_MINUTES))
        now = self.clock.now()
        services = [service] if service else None
        return self.logs.fetch(now - timedelta(minutes=minutes), now, services)


def build_tools(ctx: EvidenceContext) -> list[Any]:
    """The tools for one investigation, bound to its target and clock."""

    def evidence_tool[**P](function: Callable[P, str]) -> Any:
        @wraps(function)
        def run(*args: P.args, **kwargs: P.kwargs) -> str:
            return ctx.clip(function(*args, **kwargs))

        return tool(run)

    @evidence_tool
    def run_checks() -> str:
        """Run every health check configured for this system now and report which pass and which fail.

        Use it first to see the current state, and again after forming a hypothesis to see whether the
        failure is still happening.
        """
        lines = []
        for r in ctx.checks.run_all():
            where = f" [{r.service}]" if r.service else ""
            mark = "SKIP" if r.skipped else "PASS" if r.ok else "FAIL"
            lines.append(f"{mark} {r.check}{where}: {r.summary}")
            lines += [f"    {d}" for d in r.details[:5]]
        return "\n".join(lines) or "no checks configured"

    @evidence_tool
    def error_summary(minutes: int = 30) -> str:
        """Count log lines per service and level, and group the errors and warnings by message.

        Args:
            minutes: How far back to look from the current time.
        """
        try:
            records = ctx.records(minutes)
        except LogSourceError as error:
            return f"logs unavailable: {error}"
        counts: dict[str, Counter[str]] = defaultdict(Counter)
        groups: dict[tuple[str, str, str], list[LogRecord]] = defaultdict(list)
        for r in records:
            counts[r.service][r.level] += 1
            if r.level in ("ERROR", "WARN"):
                groups[(r.service, r.level, fingerprint(r.message))].append(r)
        if not records:
            return f"no log lines in the last {minutes} minutes"
        out = [f"Log lines in the last {minutes} min (to {ctx.clock.now().isoformat()}):"]
        for service, levels in sorted(counts.items()):
            out.append(f"  {service}: " + ", ".join(f"{level}={n}" for level, n in levels.most_common()))
        out.append("\nError and warning groups, most frequent first:")
        for (service, level, message), hits in sorted(groups.items(), key=lambda kv: -len(kv[1]))[:25]:
            traces = sorted({h.trace_id for h in hits if h.trace_id})[:3]
            out.append(
                f"- {len(hits)}× {service} {level}: {message}\n"
                f"    first {hits[0].time.isoformat()}, last {hits[-1].time.isoformat()}"
                + (f", traceIds {', '.join(traces)}" if traces else "")
            )
        return "\n".join(out)

    @evidence_tool
    def search_logs(query: str = "", service: str = "", level: str = "", minutes: int = 30, limit: int = 40) -> str:
        """Search the system's logs. Returns matching lines oldest first, with stack traces attached.

        Args:
            query: Case-insensitive regular expression matched against the message; empty matches everything.
            service: Only this service, e.g. "payment-service"; empty for all services.
            level: Only this level: ERROR, WARN, INFO or DEBUG; empty for all levels.
            minutes: How far back to look from the current time.
            limit: Maximum number of lines to return (the most recent ones are kept).
        """
        try:
            records = ctx.records(minutes, service)
        except LogSourceError as error:
            return f"logs unavailable: {error}"
        try:
            matcher: Callable[[str], bool] = re.compile(query, re.IGNORECASE).search  # type: ignore[assignment]
        except re.error:
            matcher = lambda text: query.lower() in text.lower()  # noqa: E731
        hits = [
            r
            for r in records
            if (not level or r.level == level.upper()) and (not query or matcher(r.message) or matcher(r.render()))
        ]
        if not hits:
            return "no matching log lines"
        shown = hits[-max(1, min(limit, 200)) :]
        header = f"{len(hits)} matching lines" + (f", showing the last {len(shown)}" if len(shown) < len(hits) else "")
        return header + "\n" + "\n".join(r.render(1500) for r in shown)

    @evidence_tool
    def get_trace(trace_id: str, minutes: int = 360) -> str:
        """Follow one request across every service by its trace ID (X-Trace-Id, or agentic-rag's requestId),
        and fetch the audit trail recorded for it where the system has one.

        Args:
            trace_id: The trace ID as it appears in the logs.
            minutes: How far back to look from the current time.
        """
        out: list[str] = []
        try:
            hits = [r for r in ctx.records(minutes) if r.trace_id == trace_id or trace_id in r.message]
            out.append(f"{len(hits)} log lines with this trace ID:")
            out += [r.render(1500) for r in hits[:150]]
        except LogSourceError as error:
            out.append(f"logs unavailable: {error}")
        for template in ctx.target.trace_urls:
            url = template.replace("{trace_id}", trace_id)
            out.append(f"\nGET {url}")
            out.append(_get(ctx, url))
        return "\n".join(out)

    @evidence_tool
    def http_get(url: str) -> str:
        """Read a JSON or text endpoint of the system, e.g. a health, metrics, payment or audit endpoint.

        Only GET, and only URLs under the prefixes this target allows (listed in the system context).

        Args:
            url: The full URL to read.
        """
        if not _allowed(url, ctx.target.http_allow):
            allowed = ", ".join(ctx.target.http_allow) or "none"
            return f"not allowed: {url}. Allowed prefixes: {allowed}"
        return _get(ctx, url)

    @evidence_tool
    def recent_changes(hours: int = 72) -> str:
        """List the commits in the system's repository in the last few hours, with the files each one changed.

        A deployment or config change shortly before the first error is often the cause.

        Args:
            hours: How far back to look from the current time.
        """
        if ctx.repo is None:
            return "no repository configured for this target"
        now = ctx.clock.now()
        try:
            return f"HEAD: {ctx.repo.head()}\n\n" + ctx.repo.recent_changes(now - timedelta(hours=hours), now)
        except RepoError as error:
            return f"git failed: {error}"

    @evidence_tool
    def show_commit(ref: str) -> str:
        """Show one commit's message and diff.

        Args:
            ref: A commit hash or reference such as HEAD~1.
        """
        if ctx.repo is None:
            return "no repository configured for this target"
        try:
            return ctx.repo.show_commit(ref)
        except RepoError as error:
            return f"git failed: {error}"

    @evidence_tool
    def search_code(pattern: str, path_glob: str = "") -> str:
        """Search the system's source code with an extended regular expression (git grep).

        Use it to find where a log message, error code or endpoint comes from.

        Args:
            pattern: Extended regular expression, e.g. "manual reconciliation required".
            path_glob: Optional pathspec to narrow the search, e.g. "payment-service/**/*.java".
        """
        if ctx.repo is None:
            return "no repository configured for this target"
        try:
            return ctx.repo.search(pattern, path_glob or None)
        except RepoError as error:
            return f"search failed: {error}"

    @evidence_tool
    def read_file(path: str, start_line: int = 1, end_line: int = 0) -> str:
        """Read part of a file in the system's repository, with line numbers.

        Args:
            path: Path relative to the repository root.
            start_line: First line to read.
            end_line: Last line to read; 0 reads up to 400 lines from start_line.
        """
        if ctx.repo is None:
            return "no repository configured for this target"
        try:
            return ctx.repo.read(path, start_line, end_line or None)
        except OSError as error:
            return f"cannot read {path!r}: {error.strerror or type(error).__name__}"
        except RepoError as error:
            return f"cannot read: {error}"

    @evidence_tool
    def list_runbooks() -> str:
        """List the runbooks written for this system: known failure modes and how responders handle them."""
        names = _runbooks(ctx)
        if not names:
            return "no runbooks for this target"
        out = []
        for name, path in names.items():
            first = next((line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()), "")
            out.append(f"- {name}: {first.lstrip('# ').strip()}")
        return "\n".join(out)

    @evidence_tool
    def read_runbook(name: str) -> str:
        """Read one runbook by the name list_runbooks gives.

        Args:
            name: The runbook name.
        """
        path = _runbooks(ctx).get(name)
        if path is None:
            return f"no runbook named {name!r}; call list_runbooks"
        return path.read_text(encoding="utf-8")

    return [
        run_checks,
        error_summary,
        search_logs,
        get_trace,
        http_get,
        recent_changes,
        show_commit,
        search_code,
        read_file,
        list_runbooks,
        read_runbook,
    ]


def _runbooks(ctx: EvidenceContext) -> dict[str, Path]:
    if not ctx.target.runbooks:
        return {}
    directory = Path(ctx.target.runbooks)
    return {p.stem: p for p in sorted(directory.glob("*.md"))} if directory.is_dir() else {}


def _allowed(url: str, prefixes: list[str]) -> bool:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or parts.username or parts.password:
        return False
    # Compare normalised URLs so "http://host:8081/api/../admin" cannot escape a prefix.
    if ".." in parts.path.split("/"):
        return False
    return any(url.startswith(prefix) for prefix in prefixes)


def _get(ctx: EvidenceContext, url: str) -> str:
    try:
        response = ctx.http.get(url)
    except httpx.HTTPError as error:
        return f"request failed: {type(error).__name__}: {error}"
    return f"HTTP {response.status_code}\n{response.text}"
