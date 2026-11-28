from __future__ import annotations

import json
import os
import subprocess
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from strands.models import Model

from incident_agent.config import Settings, load_target
from incident_agent.logs import Clock
from incident_agent.service import Runtime, make_runtime

ROOT = Path(__file__).resolve().parent.parent
PAYFLOW_EXAMPLE = ROOT / "examples" / "payflow-ledger-outage" / "target.yaml"
RAG_EXAMPLE = ROOT / "examples" / "agentic-rag-model-errors" / "target.yaml"
PAYFLOW_AT = datetime(2026, 11, 28, 2, 15, tzinfo=UTC)
RAG_AT = datetime(2026, 11, 28, 9, 17, tzinfo=UTC)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings.from_env(
        {
            "INCIDENT_AGENT_STATE": str(tmp_path / "state"),
            "INCIDENT_AGENT_REPORTS": str(tmp_path / "reports"),
            "ANTHROPIC_API_KEY": "unused",
        }
    )


@pytest.fixture
def git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "svc").mkdir(parents=True)
    (repo / "svc" / "Ledger.java").write_text(
        'class Ledger {\n  void f() {\n    log.error("Ledger service unavailable on createEntry");\n  }\n}\n'
    )
    (repo / ".env").write_text("LLM_API_KEY=sk-secret\n")
    (repo / "README.md").write_text("hello\n")

    def git(*args: str) -> None:
        dates = {"GIT_AUTHOR_DATE": "2026-11-28T01:00:00Z", "GIT_COMMITTER_DATE": "2026-11-28T01:00:00Z"}
        subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, env={**os.environ, **dates})

    git("init", "-q")
    git("add", "-A")
    git(
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.com",
        "commit",
        "-qm",
        "Add ledger",
    )
    return repo


def payflow_runtime(settings: Settings, **kwargs: Any) -> Runtime:
    target = load_target(str(PAYFLOW_EXAMPLE))
    return make_runtime(target, settings, Clock(PAYFLOW_AT), **kwargs)


SAMPLE_REPORT: dict[str, Any] = {
    "title": "ledger-service out of heap; payments fail and compensate",
    "severity": "SEV2",
    "status": "probable_cause",
    "summary": "ledger-service ran out of heap at 02:05.",
    "impact": "14 payments failed; one payer's 50000 cents stay frozen.",
    "affected_services": ["ledger-service", "payment-service"],
    "timeline": [{"time": "2026-11-28T02:05:52Z", "event": "first OutOfMemoryError in ledger-service"}],
    "root_cause": "The ledger-service JVM exhausted its heap.",
    "hypotheses": [
        {
            "statement": "ledger-service heap exhaustion",
            "confidence": "high",
            "verified": True,
            "supporting_evidence": [{"source": "logs:ledger-service", "detail": "java.lang.OutOfMemoryError"}],
            "contradicting_evidence": [],
        }
    ],
    "proposed_actions": [
        {
            "title": "Restart ledger-service",
            "kind": "operational",
            "description": "docker compose restart ledger-service",
            "risk": "low",
            "rollback": "none needed",
            "files": [],
        },
        {
            "title": "Release the frozen 50000 on acc003",
            "kind": "data_repair",
            "description": "A person unfreezes after checking the frozen balance.",
            "risk": "medium",
            "rollback": "freeze again",
            "files": [],
        },
    ],
    "verification_plan": ["error log volume on payment-service passes"],
    "open_questions": ["What allocated the heap?"],
}


class ScriptedModel(Model):
    """A Strands model that replays scripted turns: each turn is a list of ("text", str) or ("tool", name, input)."""

    def __init__(self, turns: list[list[tuple[Any, ...]]], stop_reasons: list[str] | None = None) -> None:
        self.turns = list(turns)
        self.stop_reasons = list(stop_reasons or [])
        self.requests: list[dict[str, Any]] = []

    def update_config(self, **model_config: Any) -> None:
        pass

    def get_config(self) -> Any:
        return {}

    async def structured_output(self, output_model: Any, prompt: Any, system_prompt: Any = None, **kwargs: Any) -> Any:
        raise NotImplementedError
        yield  # pragma: no cover

    async def stream(  # type: ignore[override]
        self, messages: Any, tool_specs: Any = None, system_prompt: Any = None, **kwargs: Any
    ) -> AsyncGenerator[dict[str, Any], None]:
        self.requests.append(
            {"messages": messages, "tools": [t["name"] for t in tool_specs or []], "system": system_prompt}
        )
        turn = self.turns.pop(0)
        yield {"messageStart": {"role": "assistant"}}
        used_tool = False
        for n, item in enumerate(turn):
            if item[0] == "text":
                yield {"contentBlockStart": {"start": {}}}
                yield {"contentBlockDelta": {"delta": {"text": item[1]}}}
            else:
                used_tool = True
                yield {
                    "contentBlockStart": {
                        "start": {"toolUse": {"name": item[1], "toolUseId": f"t{len(self.requests)}-{n}"}}
                    }
                }
                yield {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(item[2])}}}}
            yield {"contentBlockStop": {}}
        stop = self.stop_reasons.pop(0) if self.stop_reasons else ("tool_use" if used_tool else "end_turn")
        yield {"messageStop": {"stopReason": stop}}
        yield {
            "metadata": {
                "usage": {"inputTokens": 100, "outputTokens": 20, "totalTokens": 120},
                "metrics": {"latencyMs": 1},
            }
        }
