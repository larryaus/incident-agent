# RECONCILE_REQUIRED: a transfer succeeded but the order was not finalized

## Signals
- Audit entry `RECONCILE_REQUIRED` (resource PAYMENT, result FAILED, detail "transfer succeeded but state save failed: ...").
- payment-service ERROR: `Payment <id> post-transfer state update failed — manual reconciliation required`.
- Possibly `Payment <id> stuck in <status> after successful transfer — manual intervention required` or
  `Payment <id> finalize attempt failed`.

## What it means
`processPaymentAsync` reached `transferred = true`, so money moved between accounts, and then saving the order as
COMPLETED or publishing `payment.completed` failed. The code deliberately does not compensate: reversing the ledger
or unfreezing would double-count. It audits RECONCILE_REQUIRED and calls `tryFinalizeCompleted`, which re-reads the
order and tries once more.

## How to confirm
1. `get_trace` with the audit entry's traceId: expect FREEZE_AMOUNT, CREATE_LEDGER_ENTRY and TRANSFER as SUCCESS,
   then RECONCILE_REQUIRED.
2. `http_get` the payment (`/api/v1/payments/{id}`): is it COMPLETED (finalize worked) or still PROCESSING?
3. `search_logs` payment-service around that time for the underlying error: an `ObjectOptimisticLockingFailureException`
   (stale `@Version`, e.g. a save of an instance that was not reassigned from `repository.save`), a database outage, or
   a Kafka producer timeout.
4. Read the ledger entries for the payment (`/api/v1/ledger/entries?payment_id=`); there should be exactly one.

## Safe actions
- If the order is already COMPLETED and the ledger balances: no money action; fix the cause of the failed save.
- If it is still PROCESSING: a person reconciles it against the ledger entries (`/api/v1/ledger/entries?payment_id=`)
  and the two account balances, then finalizes it through the state machine (PROCESSING → COMPLETED).
- Fix the cause: e.g. reassign `order = repository.save(order)` everywhere in the async path; add a retry around the
  final save; alert on RECONCILE_REQUIRED.

## Never
- Never run Saga compensation, `reverseEntry` or `unfreeze` for this payment, and never replay its `payment.created`.
- Never set the status column by hand outside a reviewed reconciliation.
