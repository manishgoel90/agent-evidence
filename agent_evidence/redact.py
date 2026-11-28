"""Strip secrets from anything before it reaches the ledger. Evidence must not become a second leak."""

from __future__ import annotations

import hashlib
import re
from typing import Any

MAX_TEXT = 600  # keep logs readable; the sha256 of the full value is stored alongside

SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S), "[REDACTED:private-key]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED:aws-key]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}"), "[REDACTED:github-token]"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"), "[REDACTED:anthropic-key]"),
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}"), "[REDACTED:api-key]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), "[REDACTED:slack-token]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED:google-key]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "[REDACTED:jwt]"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)[^\s'\"]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b((?:[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIALS?)[A-Z0-9_]*)\s*[=:]\s*)(['\"]?)[^\s'\"]{4,}\2"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s@/]+(@)"), r"\1[REDACTED]\2"),  # user:pass@ in URLs
]


def scrub(text: str) -> str:
    for rx, repl in SECRET_PATTERNS:
        text = rx.sub(repl, text)
    return text


def fingerprint(value: Any) -> str:
    raw = value if isinstance(value, str) else repr(value)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def clip(text: str, limit: int = MAX_TEXT) -> str:
    text = scrub(text)
    return text if len(text) <= limit else text[:limit] + f"… [{len(text) - limit} more chars]"


def redact(value: Any, depth: int = 0) -> Any:
    """Recursively scrub and clip a JSON-like value."""
    if depth > 6:
        return "[…]"
    if isinstance(value, str):
        return clip(value)
    if isinstance(value, dict):
        return {str(k): redact(v, depth + 1) for k, v in list(value.items())[:50]}
    if isinstance(value, (list, tuple)):
        items = [redact(v, depth + 1) for v in list(value)[:50]]
        if len(value) > 50:
            items.append(f"[… {len(value) - 50} more items]")
        return items
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return clip(repr(value))
