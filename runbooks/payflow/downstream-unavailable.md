# A downstream service is unavailable (SERVICE_UNAVAILABLE, circuit breaker open)

## Signals
- A `* health` check fails (HTTP error, connection refused, or actuator `status: DOWN` with a component such as `db`).
- payment-service ERROR from a fallback factory:
  `Ledger service unavailable on createEntry ...`, `Account service unavailable on freezeAmount ...`,
  `Risk service unavailable, rejecting payment as fail-safe ...`.
- `CallNotPermittedException` once the Resilience4j circuit opens (10-call window, 50% failures, open for 30 s).
- Payments ending FAILED (async path) or REJECTED (risk down: the risk fallback rejects every payment by design).

## How the flow degrades
- Risk down: synchronous creation returns errors/REJECTED; nothing moves.
- Account down before freeze: the order goes FAILED, nothing to compensate.
- Ledger down after freeze: compensation runs `unfreezeAmount`; if account-service is also struggling the unfreeze can
  fail too and logs `compensation: unfreeze failed — manual intervention required` (money stays frozen).
- A 4xx from a downstream is a business error (e.g. insufficient balance) and is NOT an outage; FallbackPolicy
  rethrows it unchanged.

## How to confirm
1. `run_checks`, then `error_summary`: which service failed first? The earliest error is usually the cause; the
   payment-service fallbacks are symptoms.
2. `search_logs` the failing service itself for its own startup or connection errors (HikariPool, `Connection refused`,
   `OutOfMemoryError`, Redis/Kafka connection errors).
3. `http_get` its `/actuator/health` for the component that is DOWN.
4. `recent_changes`: a change to that service, its `application.yml`, `docker-compose.yml` or `sql/` just before.

## Safe actions
- Restore the dependency (restart the container, fix the config, roll back the commit).
- After recovery, search for `compensation: .* failed` lines: each one is a payment whose frozen amount or ledger
  entry needs a person.
- Payments that FAILED cleanly can be retried by the client with a new Idempotency-Key.

## Never
- Never make the risk fallback fail open.
- Never retry money-moving calls by hand against account-service or ledger-service.
