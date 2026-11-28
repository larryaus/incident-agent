# Chat turns fail (stopReason=error)

## Signals
- `chat turn completed` records with `"stopReason": "error"` (HTTP is still 200; the browser shows a generic failure).
- `chat request failed after stream commit` with an `errorType`.
- On AWS: `ChatFailedTurnsAlarm` in ALARM while `ChatErrorsAlarm` stays OK.

## Likely causes, by errorType
- `AuthenticationError` / `PermissionDeniedError` (401/403): LLM_API_KEY wrong or revoked; on AWS, Bedrock model access
  or the Anthropic use-case form / Marketplace subscription missing, or the account suspended.
- `NotFoundError` (404): LLM_MODEL names a model the endpoint does not serve (Ollama: not pulled, or the `num_ctx`
  variant not created); on AWS a profile that is listed but not invocable.
- `APIConnectionError` / timeouts: the model server is down or unreachable (Ollama.app not running; on a Mac the app
  must use `host.docker.internal`).
- `ContextWindowOverflowException` or truncated answers: the model's context is smaller than LLM_MAX_CONTEXT_CHARS
  assumes.
- `RateLimitError` / throttling: provider limits; on AWS also the function's reserved concurrency.

## How to confirm
1. `error_summary` on `app`, then `search_logs` for `chat request failed` and `chat turn completed` with stopReason
   error; note the first failing time and the `model` field.
2. `get_trace` with a failing turn's `requestId` to see the whole request.
3. `recent_changes`: a change to the model adapter or settings. `.env` is not in git, so a changed LLM_MODEL or key
   will not appear; say so in open questions.

## Safe actions
- Fix the model configuration in `.env` and `docker compose up -d app`.
- Pull the model / create the context variant in Ollama.
- On AWS: request model access; switch `chatModelId` in CDK context to a profile that answers, deployed through CI.

## Never
- Never propose disabling the guardrail or answer masking to make failures stop.
