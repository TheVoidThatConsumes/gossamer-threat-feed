"""Network-only fetch stage.

This is the only module that touches the network. It downloads public,
verifiable inputs (OSV export, CISA KEV, OSSF malicious packages which are
already aggregated into the OSV export) and stores them content-addressed
under a cache directory. It never reads internal repos, secrets, or model
endpoints.

Allowlisted origins only; no cross-host redirects; TLS validation on;
timeouts and size caps enforced.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import requests

from . import constants as C

ALLOWED_HOSTS = {"osv-vulnerabilities.storage.googleapis.com", "www.cisa.gov"}


def _check_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"refusing non-https URL: {url}")
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError(f"host not allowlisted: {parsed.hostname}")
    # No cross-host redirects: we validate the final URL too.
    if parsed.username or parsed.password:
        raise ValueError(f"credentials in URL not allowed: {url}")


def _fetch(url: str, *, timeout: int = C.FETCH_TIMEOUT_SECONDS,
           max_bytes: int = C.MAX_RESPONSE_BYTES) -> bytes:
    _check_url(url)
    last_exc: Optional[Exception] = None
    for attempt in range(C.FETCH_RETRIES):
        try:
            resp = requests.get(url, timeout=timeout, allow_redirects=False,
                                stream=True, verify=True)
            if resp.status_code in (301, 302, 303, 307, 308):
                raise ValueError(f"redirect not allowed: {url} -> {resp.headers.get('Location')}")
            if resp.status_code == 429 or resp.status_code >= 500:
                resp.close()
                last_exc = RuntimeError(f"HTTP {resp.status_code}")
                import time
                time.sleep(0.5 * (attempt + 1))
                continue
            if resp.status_code != 200:
                resp.close()
                raise RuntimeError(f"HTTP {resp.status_code} for {url}")
            # Read with a hard cap.
            chunks = []
            total = 0
            for chunk in resp.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    resp.close()
                    raise RuntimeError(f"response exceeded {max_bytes} bytes: {url}")
                chunks.append(chunk)
            resp.close()
            data = b"".join(chunks)
            if len(data) > max_bytes:
                raise RuntimeError(f"response exceeded {max_bytes} bytes: {url}")
            return data
        except (requests.RequestException, ValueError, RuntimeError) as exc:
            last_exc = exc
            if isinstance(exc, (ValueError, RuntimeError)) and "redirect" in str(exc):
                raise
            import time
            time.sleep(0.5 * (attempt + 1))
    raise RuntimeError(f"fetch failed after {C.FETCH_RETRIES} attempts: {url}: {last_exc}")


def _content_addressed_path(cache_dir: Path, data: bytes, suffix: str = "") -> Path:
    digest = hashlib.sha256(data).hexdigest()
    out = cache_dir / "raw" / (digest + suffix)
    out.parent.mkdir(parents=True, exist_ok=True)
    if not out.exists():
        out.write_bytes(data)
    return out


def fetch_osv_ecosystem(ecosystem: str, cache_dir: Path) -> dict:
    """Fetch the OSV export zip for one ecosystem; extract JSON records.

    Returns a dict: {ecosystem, records: [dict], raw_hash, fetched_at, url}.
    """
    url = f"{C.OSV_EXPORT_BASE}/{ecosystem}/all.zip"
    data = _fetch(url)
    raw_hash = hashlib.sha256(data).hexdigest()
    fetched_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    records = []
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            if not info.filename.endswith(".json"):
                continue
            try:
                raw = zf.read(info)
            except Exception:
                continue
            try:
                obj = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            if isinstance(obj, dict):
                records.append(obj)

    # Content-addressed store of the raw zip.
    _content_addressed_path(cache_dir, data, ".zip")

    return {
        "ecosystem": ecosystem,
        "records": records,
        "raw_hash": raw_hash,
        "fetched_at": fetched_at,
        "url": url,
        "count": len(records),
    }


def fetch_kev(cache_dir: Path) -> dict:
    url = C.KEV_URL
    data = _fetch(url)
    raw_hash = hashlib.sha256(data).hexdigest()
    fetched_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    _content_addressed_path(cache_dir, data, ".json")
    try:
        obj = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise RuntimeError(f"KEV response is not JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise RuntimeError("KEV response is not an object")
    return {
        "url": url,
        "raw_hash": raw_hash,
        "fetched_at": fetched_at,
        "catalog": obj,
    }


def fetch_modified_id(ecosystem: str, cache_dir: Path) -> list[tuple[str, str]]:
    """Fetch the incremental modified_id.csv for one ecosystem.

    Returns list of (modified_date, id) tuples. Best-effort: returns [] on
    failure so a broken incremental feed never blocks a full build.
    """
    url = f"{C.OSV_EXPORT_BASE}/{ecosystem}/modified_id.csv"
    try:
        data = _fetch(url)
    except Exception:
        return []
    out = []
    for line in data.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(",", 1)
        if len(parts) != 2:
            continue
        out.append((parts[0].strip(), parts[1].strip()))
    return out


def fetch_all(ecosystems: tuple[str, ...], cache_dir: Path,
             *, incremental_since: Optional[str] = None) -> dict:
    """Fetch every configured source. Returns a bundle dict."""
    cache_dir = Path(cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / "raw").mkdir(parents=True, exist_ok=True)

    osv = {}
    for eco in ecosystems:
        info = fetch_osv_ecosystem(eco, cache_dir)
        if incremental_since:
            filtered = []
            for rec in info.get("records", []):
                mod = rec.get("modified") if isinstance(rec, dict) else None
                if isinstance(mod, str) and mod >= incremental_since:
                    filtered.append(rec)
                elif not isinstance(mod, str):
                    # keep records without a modified date (can't prove staleness)
                    filtered.append(rec)
            info["records"] = filtered
            info["count"] = len(filtered)
            info["incremental_since"] = incremental_since
        osv[eco] = info

    kev = fetch_kev(cache_dir)

    modified = {}
    for eco in ecosystems:
        modified[eco] = fetch_modified_id(eco, cache_dir)

    return {
        "fetched_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "ecosystems": list(ecosystems),
        "osv": osv,
        "kev": kev,
        "modified_id": modified,
        "incremental_since": incremental_since,
    }