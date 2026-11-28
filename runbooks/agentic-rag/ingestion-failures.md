# Documents stuck INGESTING or ending FAILED

## Signals
- `ingestion sweep failed` in the app log (local worker), or IngestErrorsAlarm / ReconcilerErrorsAlarm on AWS.
- Documents not reaching READY.

## Likely causes
- Local: the embedding endpoint failing (wrong EMBEDDING_MODEL / EMBEDDING_DIMENSION, model not pulled), Postgres
  unavailable, or an unparseable file. Leases make a retried sweep safe; generations stop stale workers from
  overwriting newer work.
- AWS: `IngestKnowledgeBaseDocuments` also needs `bedrock:StartIngestionJob`; S3 Vectors rejects more than 2 KB of
  filterable metadata per vector (documents end FAILED with no reason); the reconciler retries three times after
  ten-minute recovery intervals before marking FAILED.

## How to confirm
1. `search_logs` for `ingest` and the document id; `error_summary` for the error types.
2. `recent_changes` for `adapters/local/worker.py`, `adapters/aws/ingest_event.py`, `adapters/aws/reconciler.py` and
   `infra/lib/knowledge-base-stack.ts`.

## Safe actions
- Fix the embedding configuration and let the worker retry; failed uploads can be cleared and re-uploaded.
- On AWS, fix IAM or index settings in CDK and deploy through CI.
