"""Correlate stage: overlay KEV by CVE/alias; fixed precedence.

KEV and vendor advisories take precedence over aggregate feeds. Where
precedence does not resolve a conflict, both values are retained.
KEV-only CVEs stay in the exploitation map and never become package
findings without a package mapping.
"""
from __future__ import annotations

from typing import Any


def correlate(entries: list[dict], kev_catalog: dict) -> list[dict]:
    """Annotate entries with KEV exploitation facts (already done in extract).

    This module exists as a distinct stage for clarity and future extension
    (additional attested sources). For v1 it returns entries unchanged since
    KEV overlay already happened in extract; it is the seam where new
    sources (OSSF is already in OSV export) would be merged with precedence.
    """
    return entries


def kev_cves(kev_catalog: dict) -> set[str]:
    out = set()
    cat = kev_catalog or {}
    for v in (cat.get("vulnerabilities") or []):
        if isinstance(v, dict) and isinstance(v.get("cveID"), str):
            out.add(v.get("cweID") if False else v.get("cveID"))
    return out