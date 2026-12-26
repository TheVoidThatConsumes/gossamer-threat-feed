"""Producer-side snapshot schema validation (mirrors vsac/digest.py rules)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from . import constants as C


class SnapshotError(Exception):
    pass


def validate_snapshot(doc: Any, *, now=None) -> dict:
    if not isinstance(doc, dict):
        raise SnapshotError("snapshot is not an object")
    version = doc.get("format_version")
    if isinstance(version, bool) or not isinstance(version, int):
        raise SnapshotError("missing integer format_version")
    if version != C.SNAPSHOT_FORMAT_VERSION:
        raise SnapshotError(f"unsupported format_version {version}")
    sv = doc.get("snapshot_version")
    if isinstance(sv, bool) or not isinstance(sv, int) or sv < 1:
        raise SnapshotError("snapshot_version must be a positive integer")
    ga = doc.get("generated_at")
    if not isinstance(ga, str):
        raise SnapshotError("generated_at must be a string")
    text = ga.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    import re
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise SnapshotError(f"generated_at not ISO 8601: {ga!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    if now is None:
        now = datetime.now(timezone.utc)
    age = now - parsed
    if age < -timedelta(days=C.FUTURE_SKEW_DAYS):
        raise SnapshotError("generated_at is in the future")
    if age > timedelta(days=C.MAX_AGE_DAYS):
        raise SnapshotError(f"snapshot is {age.days} days old (max {C.MAX_AGE_DAYS})")
    entries = doc.get("entries")
    if not isinstance(entries, list):
        raise SnapshotError("entries must be an array")
    if len(entries) > C.MAX_ENTRIES:
        raise SnapshotError(f"too many entries: {len(entries)}")
    required = ("ecosystem", "name", "version", "severity", "id", "summary", "source", "digest")
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            raise SnapshotError(f"entries[{i}] is not an object")
        for f in required:
            if f not in e:
                raise SnapshotError(f"entries[{i}] missing {f}")
            if not isinstance(e[f], str) or not e[f].strip():
                raise SnapshotError(f"entries[{i}].{f} must be a non-empty string")
        # digest canonicalization check
        d = e["digest"].strip().lower()
        if d.startswith("sha256:"):
            d = d[7:]
        if len(d) != 64 or any(c not in "0123456789abcdef" for c in d):
            raise SnapshotError(f"entries[{i}].digest is not sha256 hex")
        if e["severity"].strip().lower() not in C.VALID_SEVERITIES:
            raise SnapshotError(f"entries[{i}].severity unknown")
        cat = e.get("category", "known-vulnerability")
        if cat not in C.VALID_CATEGORIES:
            raise SnapshotError(f"entries[{i}].category unknown")
    return doc