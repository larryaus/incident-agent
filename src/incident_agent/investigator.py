"""The incident investigation agent: a Strands agent loop on Claude with read-only tools."""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from opentelemetry import trace
from strands import Agent
from strands.hooks import AfterToolCallEvent
from strands.models import CacheConfig, Model
from strands.types.agent import Limits
from strands.types.exceptions import StructuredOutputException

from .config import Settings, TargetConfig
from .models import Incident
from .redaction import redact
from .report import RcaReport
from .tools import EvidenceContext, build_tools

tracer = trace.get_tracer("incident_agent.investigator")

# Enough for a thorough investigation (each turn is one model call and its tool calls); the agent is asked
# for its report from what it has if it runs out.
MAX_TURNS = 40

# The incident prompt is bounded per field, not as a whole, so every signal and the closing instruction reach the
# model. Signals are unique per check and service, so their number is bounded by the target's configuration.
PROMPT_FIELD_CHARS = 500
PROMPT_QUESTION_CHARS = 2000

SYSTEM_PROMPT = """\
You are the on-call incident investigator for {name}. {description}

{context}

Your job is to work out what is broken and why, using the read-only tools, and to hand a person a root cause
analysis they can act on. You cannot change anything in the system. A person reviews your proposed actions,
approves one, and applies it; never write as if an action has been taken.

How to investigate:
- Start from the signals that opened the incident, then gather evidence before concluding: the error summary,
  the logs around the first error, the trace of one failing request across services, recent commits, the code
  that printed the error, and the runbook for the failure mode if there is one.
- Hold each explanation as a hypothesis until evidence confirms it. Mark a hypothesis verified only when
  evidence you gathered shows it, and record evidence against it as well as for it. Distinguish the root cause
  from its symptoms: a downstream service failing because an upstream one is down is a symptom.
- Quote the evidence that matters: the log line, the check output, the commit, the file and line.
- Each proposed action says how to roll it back, and none may break the system rules above. Prefer the smallest
  reversible step that restores service, then the lasting fix, then monitoring that would catch this earlier.
- The verification plan lists observable conditions that will show recovery, such as checks that pass again or
  a log pattern that stops.
- Times are UTC. If the evidence runs out, say what is still unknown in open_questions rather than guess.

The http_get tool may read URLs under: {http_allow}.
"""

FINAL_REPORT_PROMPT = (
    "Your investigation budget is spent. Write the root cause analysis now from the evidence you already have, "
    "marking unverified hypotheses as such and listing what you could not check in open_questions."
)


@dataclass
class Investigation:
    report: RcaReport | None
    model_id: str
    notes: list[str] = field(default_factory=list)
    usage: dict[str, int] = field(default_factory=dict)


def build_model(settings: Settings, model_id: str | None = None) -> Model:
    """The Strands model for the configured provider. Claude is reached through the Anthropic SDK."""
    model_id = model_id or settings.model_id
    if settings.provider in ("anthropic", "bedrock"):
        import anthropic
        from strands.models.anthropic import AnthropicModel

        # Claude Opus 5.5 always thinks; effort is the depth control and defaults to medium there, so set it.
        params: dict[str, Any] = {"output_config": {"effort": settings.effort}}
        common: dict[str, Any] = {
            "model_id": model_id,
            "max_tokens": settings.max_tokens,
            "params": params,
            # The system prompt and tools are identical across turns; cache them and the growing transcript.
            "cache_config": CacheConfig(strategy="anthropic"),
        }
        if settings.provider == "bedrock":
            client = anthropic.AsyncAnthropicBedrockMantle(aws_region=settings.aws_region)
            return AnthropicModel(client=client, **common)
        return AnthropicModel(client_args={"max_retries": 4}, **common)

    from strands.models.openai import OpenAIModel

    return OpenAIModel(
        client_args={"base_url": settings.llm_base_url, "api_key": settings.llm_api_key or "unused"},
        model_id=model_id,
        params={"max_tokens": min(settings.max_tokens, 32000)},
    )


def system_prompt(target: TargetConfig) -> str:
    return redact(
        SYSTEM_PROMPT.format(
            name=target.name,
            description=target.description.strip(),
            context=target.context.strip(),
            http_allow=", ".join(target.http_allow) or "nothing (http_get is disabled for this target)",
        )
    )


def _field(text: str, limit: int = PROMPT_FIELD_CHARS) -> str:
    """Redact, then cut, one piece of stored evidence for the incident prompt."""
    text = redact(text)
    return text if len(text) <= limit else text[:limit] + "…[truncated]"


def incident_prompt(incident: Incident, now: str) -> str:
    lines = [f"Incident {incident.id} on {incident.target}, opened at {incident.opened_at.isoformat()}."]
    lines.append(f"Current time: {now}.")
    if incident.question:
        lines.append(f"\nThe responder asks: {_field(incident.question, PROMPT_QUESTION_CHARS)}")
    if incident.signals:
        lines.append("\nSignals:")
        for s in incident.signals:
            where = f" on {s.service}" if s.service else ""
            lines.append(f"- [{s.severity.value}] {s.check}{where} at {s.observed_at.isoformat()}: {_field(s.summary)}")
            lines += [f"    {_field(d)}" for d in s.details[:5]]
    else:
        lines.append("\nNo check is failing right now; investigate what the responder describes.")
    lines.append("\nInvestigate and return the root cause analysis.")
    return "\n".join(lines)


def _progress(stream: Any = sys.stderr) -> Callable[..., None]:
    """Print each tool call as it starts, so a person watching the terminal can follow along."""
    seen: set[str] = set()

    def handler(**kwargs: Any) -> None:
        tool_use = kwargs.get("current_tool_use")
        if isinstance(tool_use, dict) and tool_use.get("toolUseId") and tool_use["toolUseId"] not in seen:
            seen.add(tool_use["toolUseId"])
            print(f"  → {tool_use.get('name')}", file=stream, flush=True)

    return handler


class Investigator:
    def __init__(
        self,
        settings: Settings,
        *,
        model_factory: Callable[[str], Model] | None = None,
        verbose: bool = True,
    ) -> None:
        self.settings = settings
        self.model_factory = model_factory or (lambda model_id: build_model(settings, model_id))
        self.verbose = verbose

    def investigate(self, incident: Incident, ctx: EvidenceContext) -> Investigation:
        with tracer.start_as_current_span("incident.investigate") as span:
            span.set_attribute("incident_agent.incident_id", incident.id)
            span.set_attribute("incident_agent.target", incident.target)
            result = self._run(incident, ctx, self.settings.model_id)
            if result.report is None and result.notes and result.notes[-1].startswith("refusal"):
                fallback = self.settings.fallback_model_id
                if fallback and fallback != self.settings.model_id:
                    retry = self._run(incident, ctx, fallback)
                    retry.notes = [*result.notes, f"re-ran the investigation on {fallback}", *retry.notes]
                    result = retry
            span.set_attribute("incident_agent.report", result.report is not None)
            return result

    def _run(self, incident: Incident, ctx: EvidenceContext, model_id: str) -> Investigation:
        agent = Agent(
            model=self.model_factory(model_id),
            tools=build_tools(ctx),
            system_prompt=system_prompt(ctx.target),
            callback_handler=_progress() if self.verbose else None,
            name="incident-investigator",
            trace_attributes={"incident.id": incident.id, "incident.target": incident.target},
        )
        investigation = Investigation(report=None, model_id=model_id)

        def scrub_error(event: AfterToolCallEvent[Agent]) -> None:
            # SDK-generated errors bypass the tool's normal return path.
            if event.result["status"] == "error":
                for block in event.result["content"]:
                    if "text" in block:
                        block["text"] = ctx.clip(block["text"])

        agent.hooks.add_callback(AfterToolCallEvent, scrub_error)
        prompt = redact(incident_prompt(incident, ctx.clock.now().isoformat()))
        try:
            result = agent(prompt, structured_output_model=RcaReport, limits=Limits(turns=MAX_TURNS))
            if result.stop_reason == "limit_turns":
                investigation.notes.append(f"the investigation used all {MAX_TURNS} turns; report written from there")
                result = agent(FINAL_REPORT_PROMPT, structured_output_model=RcaReport, limits=Limits(turns=3))
        except StructuredOutputException as error:
            investigation.notes.append(f"the model did not return a structured report: {error}")
            investigation.notes.append(_last_text(agent))
            return investigation
        investigation.usage = dict(result.metrics.accumulated_usage)  # type: ignore[arg-type]
        stop_reason = str(result.stop_reason)
        if stop_reason == "refusal":
            investigation.notes.append(f"refusal: {model_id} declined the investigation")
            return investigation
        if isinstance(result.structured_output, RcaReport):
            investigation.report = result.structured_output
        else:
            investigation.notes.append(f"no structured report (stop reason {stop_reason})")
            investigation.notes.append(_last_text(agent))
        return investigation


def _last_text(agent: Agent) -> str:
    for message in reversed(agent.messages):
        if message["role"] != "assistant":
            continue
        text = "".join(block.get("text", "") for block in message["content"])
        if text.strip():
            return "last model output: " + text.strip()[:4000]
    return "no model output"
