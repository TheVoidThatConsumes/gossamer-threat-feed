"""Bounds and constants for the threat-feed snapshot."""
from __future__ import annotations

# Snapshot schema version understood by this producer and by vsac's consumer.
SNAPSHOT_FORMAT_VERSION = 1

# Snapshot version (monotonic, per feed series) for rollback protection.
# Starts at 1; incremented on every published snapshot.
INITIAL_SNAPSHOT_VERSION = 1

# Bounds (mirror vsac/digest.py so producer and consumer agree).
MAX_ENTRIES = 1_000_000
MAX_STRING_LEN = 4096
MAX_SNAPSHOT_BYTES = 1 * 1024 * 1024 * 1024
MAX_AGE_DAYS = 30

# OpenSSH detached-signature settings.
SIGNATURE_NAMESPACE = "file"
SIGNATURE_TIMEOUT_SECONDS = 30

# Freshness / expiry.
FUTURE_SKEW_DAYS = 1

# Network fetch settings.
FETCH_TIMEOUT_SECONDS = 30
FETCH_RETRIES = 3
MAX_RESPONSE_BYTES = 512 * 1024 * 1024  # 512 MiB cap on a single fetched artifact

# Allowlisted origins.
OSV_EXPORT_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Ecosystems we ship in v1.
ECOSYSTEMS = ("PyPI", "npm", "crates.io")

# Valid severities (OSV-ish, stored as published, lowercased by consumer).
VALID_SEVERITIES = {"critical", "high", "medium", "low", "info", "unknown", "none"}

# Categories owned by this feed.
VALID_CATEGORIES = {"known-vulnerability", "malicious-package", "actively-exploited"}

# The "all versions" sentinel for malicious packages.
ALL_VERSIONS = "*"