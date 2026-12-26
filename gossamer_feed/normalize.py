"""Per-ecosystem normalization rules (versioned code, not heuristics)."""
from __future__ import annotations

import re


def normalize_name(name: str, ecosystem: str) -> str:
    eco = ecosystem.strip().lower()
    if eco in ("pypi", "python", "py"):
        # PEP 503: lowercase, runs of [-_.] collapsed to a single '-'.
        return re.sub(r"[-_.]+", "-", name).lower()
    if eco in ("npm", "node", "nodejs"):
        return name.lower()
    if eco in ("rust", "cargo", "crates.io", "crates"):
        return name.lower()
    return name.strip().lower()


def canonical_ecosystem(value: str) -> str:
    v = (value or "").strip().lower()
    mapping = {
        "pypi": "PyPI", "python": "PyPI", "py": "PyPI",
        "npm": "npm", "node": "npm", "nodejs": "npm",
        "rust": "rust", "cargo": "rust", "crates.io": "rust", "crates": "rust",
    }
    return mapping.get(v, value.strip() if value else value)


# OSV ecosystem string -> our canonical label.
OSV_ECOSYSTEM_MAP = {
    "PyPI": "PyPI",
    "npm": "npm",
    "crates.io": "rust",
}


def from_osv_ecosystem(osv_eco: str) -> str:
    return OSV_ECOSYSTEM_MAP.get(osv_eco, osv_eco)