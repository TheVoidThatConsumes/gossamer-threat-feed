"""Network-only fetch stage."""
from __future__ import annotations

import hashlib
import io
import json
import os
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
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
            if isinstance(exc, ValueError) and "redirect" in str(exc):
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
    url = f"{C.OSV_EXPORT_BASE}/{ecosystem}/all.zip"
    data = _fetch(url)
    raw_hash = hashlib.sha256(data).hexdigest()
    fetched_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    records = []
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.endswith(".json"):
                continue
            try:
                obj = json.loads(zf.read(info).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            if isinstance(obj, dict):
                records.append(obj)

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
    return {"url": url, "raw_hash": raw_hash, "fetched_at": fetched_at, "catalog": obj}


def fetch_modified_id(ecosystem: str, cache_dir: Path) -> list:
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


def fetch_all(ecosystems, cache_dir, *, incremental_since=None):
    cache_dir = Path(cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / "raw").mkdir(parents=True, exist_ok=True)

    osv = {}
    kev = None

    def _fetch_one_eco(eco):
        info = fetch_osv_ecosystem(eco, cache_dir)
        if incremental_since:
            filtered = []
            for rec in info.get("records", []):
                mod = rec.get("modified") if isinstance(rec, dict) else None
                if isinstance(mod, str) and mod >= incremental_since:
                    filtered.append(rec)
                elif not isinstance(mod, str):
                    filtered.append(rec)
            info["records"] = filtered
            info["count"] = len(filtered)
            info["incremental_since"] = incremental_since
        return ("eco", eco, info)

    def _fetch_kev():
        return ("kev", None, fetch_kev(cache_dir))

    with ThreadPoolExecutor(max_workers=min(len(ecosystems) + 1, 8)) as pool:
        futures = [pool.submit(_fetch_one_eco, eco) for eco in ecosystems]
        futures.append(pool.submit(_fetch_kev))
        for fut in as_completed(futures):
            kind, eco, payload = fut.result()
            if kind == "eco":
                osv[eco] = payload
            else:
                kev = payload

    if kev is None:
        kev = fetch_kev(cache_dir)

    modified = {eco: fetch_modified_id(eco, cache_dir) for eco in ecosystems}

    return {
        "fetched_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "ecosystems": list(ecosystems),
        "osv": osv,
        "kev": kev,
        "modified_id": modified,
        "incremental_since": incremental_since,
    }