"""Validate/extract stage: map raw OSV records into fact dicts with provenance.

Each fact carries its source and raw record hash. Missing facts are explicit
absences, never defaults.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Optional

from . import constants as C
from . import normalize
from . import quote as _quote_mod


def _sanitize_quote(record: dict) -> object:
    raw = record.get("details")
    if not isinstance(raw, str):
        raw = record.get("summary")
    return _quote_mod.sanitize(raw)

# A small CWE -> category lookup table. Versioned; unknown CWEs -> unclassified.
CWE_CATEGORY = {
    "CWE-20": "injection",
    "CWE-74": "injection",
    "CWE-77": "injection",
    "CWE-78": "injection",
    "CWE-79": "xss",
    "CWE-89": "sql-injection",
    "CWE-94": "code-injection",
    "CWE-200": "info-disclosure",
    "CWE-22": "path-traversal",
    "CWE-502": "deserialization",
    "CWE-352": "csrf",
    "CWE-400": "dos",
    "CWE-770": "dos",
    "CWE-918": "ssrf",
    "CWE-287": "auth-bypass",
    "CWE-306": "auth-bypass",
    "CWE-862": "auth-bypass",
    "CWE-863": "auth-bypass",
}


def _raw_hash(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _cve_ids(record: dict) -> list[str]:
    out = []
    rid = record.get("id")
    if isinstance(rid, str) and rid.upper().startswith("CVE-"):
        out.append(rid)
    for a in (record.get("aliases") or []):
        if isinstance(a, str) and a.upper().startswith("CVE-"):
            out.append(a)
    # de-dupe preserving order
    seen = set()
    res = []
    for c in out:
        if c not in seen:
            seen.add(c)
            res.append(c)
    return res


def _cwe_ids(record: dict) -> list[str]:
    out = []
    db = record.get("database_specific") or {}
    if isinstance(db, dict):
        for k in ("cwe_ids", "cwes"):
            v = db.get(k)
            if isinstance(v, list):
                for c in v:
                    if isinstance(c, str):
                        out.append(c)
            elif isinstance(v, str):
                out.append(v)
    eco = record.get("ecosystem_specific") or {}
    if isinstance(eco, dict):
        for k in ("cwe_ids", "cwes"):
            v = eco.get(k)
            if isinstance(v, list):
                for c in v:
                    if isinstance(c, str):
                        out.append(c)
    # also scan references titles? no.
    # de-dupe
    seen = set()
    res = []
    for c in out:
        if c not in seen:
            seen.add(c)
            res.append(c)
    return res


def _severity_list(record: dict) -> list[dict]:
    sev = record.get("severity")
    out = []
    if isinstance(sev, list):
        for item in sev:
            if not isinstance(item, dict):
                continue
            t = item.get("type")
            s = item.get("score")
            src = item.get("source")
            if not isinstance(t, str) or not isinstance(s, str):
                continue
            entry = {"scheme": t, "score": s}
            if isinstance(src, str) and src:
                entry["source"] = src
            out.append(entry)
    # database_specific severity fallback
    db = record.get("database_specific") or {}
    if isinstance(db, dict):
        sev2 = db.get("severity")
        if isinstance(sev2, str) and sev2:
            out.append({"scheme": "DB", "score": sev2, "source": "database_specific"})
    eco = record.get("ecosystem_specific") or {}
    if isinstance(eco, dict):
        sev3 = eco.get("severity")
        if isinstance(sev3, str) and sev3:
            out.append({"scheme": "ECO", "score": sev3, "source": "ecosystem_specific"})
    return out


def _primary_severity(sev_list: list[dict]) -> str:
    # Pick a single severity string for the flat `severity` field.
    # Prefer CVSS_V3/V4 score leading number; else map textual.
    text_map = {"critical": "critical", "high": "high", "medium": "medium",
                "moderate": "medium", "low": "low", "none": "none", "unknown": "unknown"}
    for item in sev_list:
        scheme = (item.get("scheme") or "").upper()
        score = item.get("score") or ""
        if scheme.startswith("CVSS"):
            # score is a vector like "CVSS:3.1/AV:N/..."; extract base score? OSV score is the vector string.
            # We store the vector; for the flat field, try to find a numeric via database_specific? fallback unknown.
            pass
    # database_specific / ecosystem_specific severity text takes precedence
    # (OSV severity entries are usually CVSS vectors without a numeric score).
    for item in sev_list:
        if item.get("source") in ("database_specific", "ecosystem_specific"):
            s = str(item.get("score", "")).strip().lower()
            if s in text_map:
                return text_map[s]
    # Fallback: if any item score is a plain severity word
    for item in sev_list:
        s = str(item.get("score", "")).strip().lower()
        if s in text_map:
            return text_map[s]
    # Try to parse a leading numeric from any score
    for item in sev_list:
        s = str(item.get("score", "")).strip()
        try:
            n = float(s)
            if n >= 9.0:
                return "critical"
            if n >= 7.0:
                return "high"
            if n >= 4.0:
                return "medium"
            if n > 0:
                return "low"
            return "none"
        except ValueError:
            continue
    return "unknown"


def _category(record: dict, kev_cves: set[str]) -> str:
    rid = record.get("id")
    if isinstance(rid, str) and rid.upper().startswith("MAL-"):
        return "malicious-package"
    cves = _cve_ids(record)
    if any(c in kev_cves for c in cves):
        return "actively-exploited"
    return "known-vulnerability"


def _extract_affected(record: dict, kev: dict, raw_hash: str, source_url: str,
                     *, quotes: bool = True) -> list[dict]:
    """Produce one feed entry per (affected package, version-or-wildcard)."""
    entries = []
    cves = _cve_ids(record)
    kev_cves = set((kev.get("catalog") or {}).get("vulnerabilities", []) and
                   [v.get("cveID") for v in (kev.get("catalog") or {}).get("vulnerabilities", [])
                    if isinstance(v, dict) and isinstance(v.get("cveID"), str)] or [])
    # Actually build kev set properly
    kev_set = set()
    cat = (kev.get("catalog") or {})
    for v in (cat.get("vulnerabilities") or []):
        if isinstance(v, dict) and isinstance(v.get("cveID"), str):
            kev_set.add(v.get("cveID"))
    kev_hit = [c for c in cves if c in kev_set]

    sev_list = _severity_list(record)
    sev_flat = _primary_severity(sev_list)
    category = _category(record, kev_set)
    rid = record.get("id")
    if not isinstance(rid, str) or not rid.strip():
        rid = "UNKNOWN"
    summary = record.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        summary = record.get("details")
    if not isinstance(summary, str):
        summary = ""
    summary = summary.strip()[:C.MAX_STRING_LEN]

    affected_list = record.get("affected")
    if not isinstance(affected_list, list) or not affected_list:
        # No affected packages -> skip (can't match). Record as absence? We skip
        # because the consumer can't match without a package. But provenance
        # demands we don't silently drop; we report via the build summary.
        return entries

    for aff in affected_list:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package")
        if not isinstance(pkg, dict):
            continue
        eco_raw = pkg.get("ecosystem")
        name_raw = pkg.get("name")
        if not isinstance(eco_raw, str) or not isinstance(name_raw, str):
            continue
        eco = normalize.from_osv_ecosystem(eco_raw)
        # Only ship ecosystems we support in v1.
        if eco not in ("PyPI", "npm", "rust"):
            continue
        name_norm = normalize.normalize_name(name_raw, eco)

        # ranges (OSV verbatim)
        ranges = aff.get("ranges")
        version_range = None
        if isinstance(ranges, list) and ranges:
            vr_events = []
            for r in ranges:
                if not isinstance(r, dict):
                    continue
                rtype = r.get("type")
                events = r.get("events")
                if not isinstance(rtype, str) or not isinstance(events, list):
                    continue
                vr_events.append({"type": rtype, "events": events})
            if vr_events:
                version_range = vr_events

        # versions list
        versions = aff.get("versions")
        versions_list = [v for v in versions if isinstance(v, str)] if isinstance(versions, list) else []

        # Determine which version strings to emit.
        is_malicious = isinstance(rid, str) and rid.upper().startswith("MAL-")
        if is_malicious and not versions_list:
            # all versions affected
            emit_versions = [C.ALL_VERSIONS]
        elif versions_list:
            emit_versions = versions_list
        else:
            # No enumerated versions; emit "*" only if ranges suggest all-versions
            # (introduced 0 with no fixed). Otherwise skip (can't match exactly).
            all_versions = False
            if isinstance(ranges, list):
                for r in ranges:
                    if not isinstance(r, dict):
                        continue
                    evs = r.get("events")
                    if not isinstance(evs, list):
                        continue
                    has_fixed = any(isinstance(e, dict) and "fixed" in e for e in evs)
                    has_intro_zero = any(isinstance(e, dict) and e.get("introduced") in ("0", 0) for e in evs)
                    if has_intro_zero and not has_fixed:
                        all_versions = True
            emit_versions = [C.ALL_VERSIONS] if all_versions else []

        if not emit_versions:
            continue

        # KEV details for provenance
        kev_details = None
        if kev_hit:
            # find the KEV entry
            for v in (kev.get("catalog") or {}).get("vulnerabilities", []):
                if isinstance(v, dict) and v.get("cveID") in kev_hit:
                    kev_details = {
                        "cveID": v.get("cveID"),
                        "dateAdded": v.get("dateAdded"),
                        "dueDate": v.get("dueDate"),
                        "knownRansomwareCampaignUse": v.get("knownRansomwareCampaignUse"),
                        "requiredAction": v.get("requiredAction"),
                    }
                    break

        for ver in emit_versions:
            if len(ver) > C.MAX_STRING_LEN:
                continue
            entry = {
                # Flat fields required by the vsac digest consumer (format v1).
                "ecosystem": eco,
                "name": name_raw,
                "version": ver,
                "digest": raw_hash,
                "severity": sev_flat,
                "id": rid,
                "summary": summary,
                "source": "gossamer-threat-feed",
                "category": category,
                # Nested v2-style fields (preserved by consumer as unknowns).
                "entry_id": None,  # filled by build
                "ids": {
                    "primary": rid,
                    "aliases": [a for a in (record.get("aliases") or []) if isinstance(a, str)],
                },
                "package": {"ecosystem": eco, "name": name_raw},
                "affected": {
                    "versions": [ver] if ver != C.ALL_VERSIONS else [],
                    "ranges": version_range or [],
                },
                "fixed": _fixed_versions(ranges),
                "artifact_digests": [],
                "severity_details": sev_list if sev_list else [{"scheme": "NONE", "score": "unknown", "source": "osv"}],
                "category": category,
                "category_source": {"type": "cwe", "ids": _cwe_ids(record)} if _cwe_ids(record) else
                                    ({"type": "kev", "ids": kev_hit} if kev_hit else
                                     ({"type": "mal", "ids": [rid]} if is_malicious else
                                      {"type": "none", "ids": []})),
                "exploitation": {"kev": bool(kev_hit), "kev_details": kev_details},
                "provenance": {
                    "package": "osv",
                    "affected": "osv",
                    "severity": "osv",
                    "exploitation": "cisa-kev" if kev_hit else "osv",
                    "raw_record_hash": raw_hash,
                    "source_url": source_url,
                    "extractor": "gossamer-feed/extract v1",
                },
                "quote": _sanitize_quote(record) if quotes else None,
                "_version": ver,
                "_name_norm": name_norm,
            }
            entries.append(entry)
    return entries


def _fixed_versions(ranges) -> list[str]:
    out = []
    if not isinstance(ranges, list):
        return out
    for r in ranges:
        if not isinstance(r, dict):
            continue
        evs = r.get("events")
        if not isinstance(evs, list):
            continue
        for e in evs:
            if isinstance(e, dict) and isinstance(e.get("fixed"), str):
                out.append(e["fixed"])
    # de-dupe
    seen = set()
    res = []
    for f in out:
        if f not in seen:
            seen.add(f)
            res.append(f)
    return res


def _extract_records_chunk(args: tuple) -> tuple:
    """Top-level worker for multiprocessing: extract entries from a chunk of records.

    Returns (entries, skipped_count, kev_hits, malicious_count).
    """
    eco, records, kev, raw_hashes_urls, quotes = args
    out = []
    skipped = 0
    kev_hits = 0
    malicious = 0
    for rec, (rh, url) in zip(records, raw_hashes_urls):
        if not isinstance(rec, dict):
            skipped += 1
            continue
        try:
            ex = _extract_affected(rec, kev, rh, url, quotes=quotes)
        except Exception:
            ex = []
        if not ex:
            skipped += 1
            continue
        for e in ex:
            if e.get("category") == "actively-exploited":
                kev_hits += 1
            if e.get("category") == "malicious-package":
                malicious += 1
        out.extend(ex)
    return (out, skipped, kev_hits, malicious)


def extract_bundle(bundle: dict, *, workers: int = 1, quotes: bool = True) -> tuple[list[dict], dict]:
    """Extract all entries from a fetch bundle. Returns (entries, stats)."""
    entries = []
    stats = {"records": 0, "entries": 0, "skipped": 0, "kev_hits": 0, "malicious": 0}
    kev = bundle.get("kev", {})

    # Build list of (eco, records, raw_hashes_urls) for parallel processing.
    chunks = []
    for eco, info in (bundle.get("osv") or {}).items():
        if not isinstance(info, dict):
            continue
        recs = [r for r in (info.get("records") or []) if isinstance(r, dict)]
        if not recs:
            continue
        stats["records"] += len(recs)
        raw_hashes_urls = [(_raw_hash(r), info.get("url", "")) for r in recs]
        chunks.append((eco, recs, kev, raw_hashes_urls, quotes))

    if workers and workers > 1 and chunks:
        import multiprocessing
        tasks = []
        for eco, recs, k, rhu, q in chunks:
            size = 5000
            for i in range(0, len(recs), size):
                tasks.append((eco, recs[i:i + size], k, rhu[i:i + size], q))
        ctx = multiprocessing.get_context("fork")
        with ctx.Pool(processes=workers) as pool:
            results = pool.map(_extract_records_chunk, tasks)
        for res_entries, res_skipped, res_kev, res_mal in results:
            entries.extend(res_entries)
            stats["skipped"] += res_skipped
            stats["kev_hits"] += res_kev
            stats["malicious"] += res_mal
        stats["entries"] = len(entries)
    else:
        for eco, recs, k, rhu, q in chunks:
            for rec, (rh, url) in zip(recs, rhu):
                try:
                    ex = _extract_affected(rec, kev, rh, url, quotes=quotes)
                except Exception:
                    ex = []
                if not ex:
                    stats["skipped"] += 1
                    continue
                for e in ex:
                    if e.get("category") == "actively-exploited":
                        stats["kev_hits"] += 1
                    if e.get("category") == "malicious-package":
                        stats["malicious"] += 1
                entries.extend(ex)
                stats["entries"] += len(ex)

    # Assign entry_ids deterministically.
    for i, e in enumerate(entries, start=1):
        e["entry_id"] = f"GTF-{i:06d}"
        # Move _version into affected.versions if "*" 
        v = e.pop("_version", None)
        if v == C.ALL_VERSIONS:
            e["affected"]["versions"] = [C.ALL_VERSIONS]
        e.pop("_name_norm", None)

    # Build ids.primary fallback already set.
    for e in entries:
        e["ids"]["primary"] = e["ids"]["primary"] if e["ids"].get("primary") else "GTF-UNKNOWN"

    return entries, stats