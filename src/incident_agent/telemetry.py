"""OpenTelemetry for the agent itself.

Strands records a span for each agent run, model call and tool call; the checks and the investigation add their own
spans around them. Nothing is exported unless OTEL_EXPORTER_OTLP_ENDPOINT is set (any OTLP/HTTP collector:
Jaeger, Grafana Tempo, an ADOT collector in front of X-Ray) or --trace-console is passed.

Strands puts prompts and tool output, which includes log lines, on its spans. Send them only to a collector you
run, the same place the logs themselves are allowed to go.
"""

from __future__ import annotations

import os


def setup(console: bool = False) -> bool:
    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT") or os.environ.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
    if not endpoint and not console:
        return False
    os.environ.setdefault("OTEL_SERVICE_NAME", "incident-agent")
    from strands.telemetry import StrandsTelemetry

    telemetry = StrandsTelemetry()
    if endpoint:
        telemetry.setup_otlp_exporter()
    if console:
        telemetry.setup_console_exporter()
    return True
