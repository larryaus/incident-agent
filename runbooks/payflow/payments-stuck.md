# Payments stuck in PENDING or PROCESSING

## Signals
- `payments stuck in flight` check: orders older than a few minutes still PENDING or PROCESSING.
- No `Received payment.created event` lines in payment-service for recent payments.
- `Failed to process payment.created message, will retry` repeating.

## Likely causes
- PENDING: the `payment.created` consumer is not consuming: Kafka down or unreachable, consumer group
  `payment-processor` stuck rebalancing, or the listener throwing on every message (poison message retried forever).
- PENDING → FAILED quickly instead: the Redisson lock on the payer account could not be taken in 5 s (hot account).
- PROCESSING: the flow died between steps (container killed mid-flow) or a Feign call hangs. Check whether a freeze or
  ledger entry exists for the payment before anything else.

## How to confirm
1. `search_logs` payment-service for `payment.created` and the payment id; `get_trace` with its traceId.
2. `run_checks` / container logs of Kafka (if collected) and `search_logs` for `org.apache.kafka` warnings.
3. For PROCESSING: `get_trace` and the audit trail show the last step that succeeded.

## Safe actions
- Restore Kafka or the consumer; the redelivery dedupe (`status != PENDING → skip`) makes reprocessing PENDING orders
  safe.
- A PROCESSING order needs a person: compare its audit trail with ledger entries and balances before deciding between
  compensation (transfer did not happen) and reconciliation (it did).

## Never
- Never move a PROCESSING order back to PENDING to have it reprocessed: if the transfer happened, it would move money
  twice.
