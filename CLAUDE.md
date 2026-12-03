# incident-agent — AI Assistant Guide

Watches payflow-engine and agentic-rag, opens incidents from deterministic checks, and investigates them with a
read-only Strands agent on Claude. See README.md for usage.

## Layout

- `src/incident_agent/` — `config.py` (target YAML + env settings), `logs.py` (sources, parsers, redaction),
  `checks.py`, `incidents.py` (state file), `tools.py` (agent tools), `investigator.py` (Strands agent, providers,
  refusal fallback), `report.py` (RCA schema + Markdown), `service.py` (watch / investigate / approve / verify / resolve),
  `cli.py`.
- `targets/*.yaml` — one per monitored system. `context` is the system knowledge and the rules proposed actions
  must follow; keep it in sync with the target repo's own CLAUDE.md.
- `runbooks/<system>/*.md` — failure modes the agent reads during investigations.
- `examples/*/` — replayable incidents (`target.yaml` + `logs/<service>.log`) used by the tests and the README.

## Rules

- **Tools only read.** Never add a tool that writes, restarts, deploys or calls a non-GET endpoint. `http_get` is
  limited to each target's `http_allow` prefixes; never add PayFlow's freeze / unfreeze / transfer / ledger-entry
  endpoints there. Proposed actions are applied by a person after `incident-agent approve`.
- **Redact before the model sees it.** Every tool returns through `EvidenceContext.clip`, which redacts and caps
  output. New tools must too. `Repo.read` refuses credential files; keep it that way.
- **Checks stay deterministic.** No model calls in `checks.py`; a log source that cannot be read gives a `skipped`
  result, not a failure.
- **Report schema stays native-structured-output friendly**: lists, strings, booleans and Literals only, no
  free-form dicts (Strands falls back to a weaker mechanism otherwise).
- **Model defaults:** `claude-opus-5-5`, effort `high`, fallback `claude-opus-5` on refusal. Claude is reached only
  through the Anthropic SDK (`AnthropicModel`, with `AsyncAnthropicBedrockMantle` for Bedrock). Opus 5.5 rejects
  forced `tool_choice` and disabled thinking; do not set either.
- **Cost controls:** `watch` starts an investigation only through `service.investigation_blocked` (daily limit)
  and reopens instead of investigating within the cooldown (`IncidentStore.recently_resolved`). Any new automatic
  path to `investigate()` must respect both; `investigate()` records each start in `Incident.investigated_at`.
- **Time:** all times are UTC; investigations use `Clock`, which `--at` pins for replays. Never call
  `datetime.now()` in code the agent's tools use.
- When a log format changes in payflow-engine or agentic-rag, update `logs.py`, regenerate or extend the matching
  example, and add a parser test.

## Releases

The version lives only in `src/incident_agent/__init__.py` (`pyproject.toml` reads it). A `vX.Y.Z` tag on `main`
triggers `.github/workflows/release.yml`, which reruns CI (`ci.yml` is reusable via `workflow_call`), publishes a
GitHub release, then uploads that release's files to PyPI with trusted publishing (environment `pypi`, no token).
The tag must match `__version__` as a PEP 440 version. Running the workflow by hand with a `tag` input only does the
PyPI step, for a release that is already out. Never add a PyPI token secret; keep trusted publishing.

## Commands

```bash
python3.12 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/ruff check src tests && .venv/bin/ruff format --check src tests
.venv/bin/mypy          # strict
.venv/bin/pytest -q     # no model, Docker or AWS needed
```
