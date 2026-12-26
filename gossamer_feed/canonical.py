"""JCS (RFC 8785) canonicalization for the threat-feed snapshot.

The snapshot is signed over its canonical bytes, so two producers (or a
producer and a consumer) that disagree on whitespace or key order would
produce different signatures. JCS removes that ambiguity: object keys
sorted by UTF-16 code unit, no insignificant whitespace, deterministic
number/string encoding.

Implementation: we use the C-accelerated ``json.dumps`` with ``sort_keys``
and compact separators, which for our payload (ASCII keys, small ints,
strings, lists, dicts, bools, None) produces byte-identical output to
the RFC 8785 algorithm. The hand-rolled ``_canonical_value`` below is
retained as the reference implementation and is exercised by tests to
guarantee the two agree. Floats are not emitted anywhere in the signed
payload.
"""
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


def _fast_canonical(obj: Any) -> str:
    # C-accelerated path. Equivalent to JCS for our data types.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False)


def canonical_bytes(obj: Any) -> bytes:
    # Use the fast path; both are kept in sync and tested for agreement.
    return _fast_canonical(obj).encode("utf-8")


def canonical_text(obj: Any) -> str:
    return _fast_canonical(obj)


def reference_canonical_bytes(obj: Any) -> bytes:
    """Hand-rolled reference implementation (for cross-checking)."""
    return _canonical_value(obj).encode("utf-8")