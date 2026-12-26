"""Build stage: serialize canonical JSON, sort deterministically, enforce caps."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from . import canonical
from . import constants as C

# Fields that are internal and must not leak into the published snapshot.
_INTERNAL_FIELDS = {"_version", "_name_norm"}


def _clean_entry(entry: dict) -> dict:
    out = {}
    for k, v in entry.items():
        if k in _INTERNAL_FIELDS:
            continue
        out[k] = v
    # Drop None quote? keep as null (explicit absence).
    return out


def _sort_key(entry: dict) -> tuple:
    pkg = entry.get("package") or {}
    return (
        str(pkg.get("ecosystem", "")),
        str(pkg.get("name", "")),
        str(entry.get("affected", {}).get("versions", [""])[0] if entry.get("affected", {}).get("versions") else ""),
        str((entry.get("ids") or {}).get("primary", "")),
    )


def build_snapshot(entries: list[dict], *, sources: list[dict], snapshot_version: int,
                   generated_at: Optional[str] = None,
                   allowed_packages: Optional[set] = None) -> dict:
    if generated_at is None:
        generated_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    # Company-scoped filtering: only keep advisories for packages in the set.
    if allowed_packages:
        filtered = []
        for e in entries:
            pkg = e.get("package") or {}
            eco = (pkg.get("ecosystem") or e.get("ecosystem") or "").strip()
            name = (pkg.get("name") or e.get("name") or "").strip()
            key = (eco.lower(), name.lower())
            if key in allowed_packages or (eco, name) in allowed_packages or name.lower() in allowed_packages:
                filtered.append(e)
        entries = filtered

    cleaned = [_clean_entry(e) for e in entries]
    # Assign entry_id deterministically by sorted order. Hash the entry
    # WITHOUT entry_id so the id is a content digest, not self-referential.
    cleaned.sort(key=_sort_key)
    for i, e in enumerate(cleaned, start=1):
        payload = {k: v for k, v in e.items() if k != "entry_id"}
        e["entry_id"] = "sha256:" + hashlib.sha256(canonical.canonical_bytes(payload)).hexdigest()

    # Enforce caps.
    if len(cleaned) > C.MAX_ENTRIES:
        raise ValueError(f"too many entries: {len(cleaned)} > {C.MAX_ENTRIES}")

    # Validate string lengths.
    for e in cleaned:
        for k, v in _walk_strings(e):
            if len(v) > C.MAX_STRING_LEN:
                raise ValueError(f"string field exceeds {C.MAX_STRING_LEN}: {k}")

    doc = {
        "format_version": C.SNAPSHOT_FORMAT_VERSION,
        "snapshot_version": snapshot_version,
        "generated_at": generated_at,
        "canonical_form": canonical.CANONICAL_FORM,
        "sources": sources,
        "entries": cleaned,
        "counts": {
            "entries": len(cleaned),
            "sources": len(sources),
        },
    }
    return doc


def _walk_strings(obj, prefix=""):
    if isinstance(obj, str):
        yield prefix, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_strings(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk_strings(v, f"{prefix}[{i}]")


def canonical_bytes(doc: dict) -> bytes:
    return canonical.canonical_bytes(doc)


def digest(doc: dict) -> str:
    return hashlib.sha256(canonical.canonical_bytes(doc)).hexdigest()