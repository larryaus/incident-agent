"""Optional webhook notifications. The payload's `text` field is what Slack and most chat webhooks display."""

from __future__ import annotations

import sys

import httpx


def notify(webhook_url: str | None, text: str, *, http: httpx.Client | None = None) -> None:
    print(text, file=sys.stderr, flush=True)
    if not webhook_url:
        return
    client = http or httpx.Client(timeout=10.0)
    try:
        client.post(webhook_url, json={"text": text}).raise_for_status()
    except httpx.HTTPError as error:
        # A failed notification must not stop the watcher; the report is on disk either way.
        print(f"webhook failed: {error}", file=sys.stderr, flush=True)
