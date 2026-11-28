# The app or its database does not start

## Signals
- `app health` failing with connection refused; the container restarting.
- app: `vector index was built with a different embedding model`.
- postgres: `database files are incompatible with server`.
- `Missing required environment variable: LLM_API_KEY`.

## Causes and fixes
| Log line | Cause | Fix |
|---|---|---|
| `vector index was built with a different embedding model` | EMBEDDING_MODEL changed since the index was built | `docker compose stop app && docker compose run --rm app python -m kb_assistant.adapters.local.reindex && docker compose up -d app` |
| `database files are incompatible with server` | an old Postgres 16 volume under the Postgres 17 image | set `COMPOSE_PROJECT_NAME` in `.env` to give the stack new volumes; keep the old volume, it is the user's data |
| `Missing required environment variable: LLM_API_KEY` | LLM_BASE_URL is not a local host, so a key is required | set the key, or use `host.docker.internal` for a local Ollama |
| Keycloak unhealthy / sign-in fails | Keycloak still importing the realm, or port 8080 taken (the PayFlow gateway also uses 8080) | wait for the health check; free or remap the port |

## Never
- Never propose `docker compose down -v` or deleting the pgdata volume.
