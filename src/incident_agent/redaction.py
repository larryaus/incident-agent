"""Scrub evidence before rendering, truncating, or sending it to the model."""

from __future__ import annotations

import re

_FIELDS = re.compile(
    r"""(?ix)
    (?<![\w-])
    (?P<field>(?P<key_quote>["']?)(?:[\w-]+[_-])?
      (?:password|passwd|secret|api[_-]?key|(?:access|refresh|auth)?[_-]?token|client[_-]?secret|secret[_-]?access[_-]?key)
      (?P=key_quote)\s*[=:]\s*)
    (?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&"'\]}]+)
    """
)
_TOKENS = (
    (re.compile(r"(?i)(https?://)[^/\s?#@]+@"), r"\1<redacted>@"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 <redacted>"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"), "<jwt>"),
    (re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), "<aws-key>"),
)


def _hide_field(match: re.Match[str]) -> str:
    value = match["value"]
    quote = value[0] if value[0] in "\"'" else ""
    return f"{match['field']}{quote}<redacted>{quote}"


def redact(text: str) -> str:
    for pattern, replacement in _TOKENS:
        text = pattern.sub(replacement, text)
    return _FIELDS.sub(_hide_field, text)
