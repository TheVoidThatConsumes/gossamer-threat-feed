"""Publish stage: atomic write by digest, retain previous snapshots."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Optional


def _stream_write(doc: dict, target: Path) -> None:
    """Stream the canonical JSON to target (JCS sorted keys)."""
    entries = doc.get("entries", [])
    sources = doc.get("sources", [])
    counts = doc.get("counts", {"entries": len(entries), "sources": len(sources)})
    with target.open("w", encoding="utf-8") as f:
        f.write('{"canonical_form":')
        f.write(json.dumps(doc.get("canonical_form", "jcs-rfc8785"), ensure_ascii=False, separators=(",", ":")))
        f.write(',"counts":')
        f.write(json.dumps(counts, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
        f.write(',"entries":[')
        first = True
        for e in entries:
            if not first:
                f.write(",")
            first = False
            f.write(json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False))
        f.write("]")
        f.write(',"format_version":')
        f.write(str(doc.get("format_version", 1)))
        f.write(',"generated_at":')
        f.write(json.dumps(doc.get("generated_at", ""), ensure_ascii=False, separators=(",", ":")))
        f.write(',"snapshot_version":')
        f.write(str(doc.get("snapshot_version", 1)))
        f.write(',"sources":')
        f.write(json.dumps(sources, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
        f.write("}")
        f.flush()
        os.fsync(f.fileno())


def file_digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def publish(snapshot: dict, out_dir: Path, *, snapshot_version: int,
            sign_key: Optional[Path] = None, allowed_signers: Optional[Path] = None,
            allowed_packages: Optional[set] = None) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    fd, tmp = tempfile.mkstemp(prefix="snapshot-", suffix=".json", dir=str(out_dir))
    os.close(fd)
    tmp_path = Path(tmp)
    try:
        _stream_write(snapshot, tmp_path)
        target = out_dir / f"snapshot-v{snapshot_version}.json"
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink()
        except FileNotFoundError:
            pass
        raise

    if sign_key is not None:
        from . import sign as _sign
        _sign.sign(target, sign_key)

    latest = out_dir / "snapshot.json"
    shutil.copyfile(target, latest)
    sig_target = Path(str(target) + ".sig")
    if sig_target.is_file():
        shutil.copyfile(sig_target, Path(str(latest) + ".sig"))

    return target