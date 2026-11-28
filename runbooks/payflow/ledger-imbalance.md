# Ledger does not balance (GET /api/v1/ledger/verify returns false)

> Known issue: today `verify` always returns false, because `LedgerEntryRepository` sums `entryType = 'DEBIT'` and
> `'CREDIT'` while entries are written as `PAYMENT` or `REVERSAL`. Until that is fixed, check balances with the
> per-payment entries instead, and treat a false here as the known bug unless the code has changed.

## What it means
The sum of all debits differs from the sum of all credits. Every movement writes a balanced pair, so an imbalance means
a half-written entry, a reversal that ran without its original (or twice), or a manual database change.

## How to confirm
1. `http_get /api/v1/ledger/verify` again to rule out a transient read.
2. `search_logs` ledger-service and payment-service for `reverseEntry`, `compensation`, and ledger errors in the window
   since the last time verify was true.
3. `search_logs` payment-service for `RECONCILE_REQUIRED` and `manual intervention required`.
4. `recent_changes` for edits to `LedgerService`, `sql/`, or the Saga code in `PaymentService` / `RefundService`.

## Safe actions
- Freeze further changes to the affected accounts only if a person decides to; the agent does not.
- A person finds the unbalanced reference ids with a read-only query grouping `ledger_entry` by reference id, and
  repairs them with a reviewed, balanced correcting entry.

## Never
- Never delete ledger rows. Corrections are new, balanced entries.
