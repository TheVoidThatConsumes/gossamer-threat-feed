"""JCS (RFC 8785) canonicalization for the threat-feed snapshot."""
from __future__ import annotations

import json
from typing import Any

CANONICAL_FORM = "jcs-rfc8785"


def _key_sort_key(key: str) -> bytes:
    return key.encode("utf-16-le")


def _canonical_value(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, list):
        return "[" + ",".join(_canonical_value(v) for v in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: _key_sort_key(str(kv[0])))
        return "{" + ",".join(
            json.dumps(str(k), ensure_ascii=False, separators=(",", ":")) + ":" + _canonical_value(v)
            for k, v in items
        ) + "}"
    raise TypeError(f"non-canonicalizable type: {type(value).__name__}")


def canonical_bytes(obj: Any) -> bytes:
    return _canonical_value(obj).encode("utf-8")


def canonical_text(obj: Any) -> str:
    return _canonical_value(obj)