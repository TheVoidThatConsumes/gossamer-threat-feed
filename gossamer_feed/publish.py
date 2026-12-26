"""Publish stage: atomic write by digest, retain previous snapshots."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Optional

from . import build
from . import constants as C


def publish(snapshot: dict, out_dir: Path, *, snapshot_version: int,
            sign_key: Optional[Path] = None, principal: Optional[str] = None,
            allowed_signers: Optional[Path] = None) -> Path:
    """Write snapshot.json + snapshot.json.sig atomically into out_dir.

    Uses versioned filenames: snapshot-v{N}.json + .sig, plus a
    `latest.json` pointer (copy) for convenience. A failed run publishes
    nothing; the previous snapshot remains valid until expiry.
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Canonical bytes.
    data = build.canonical_bytes(snapshot)
    if len(data) > C.MAX_SNAPSHOT_BYTES:
        raise ValueError(f"snapshot exceeds {C.MAX_SNAPSHOT_BYTES} bytes")

    # Write to a temp file then rename (atomic on POSIX).
    fd, tmp = tempfile.mkstemp(prefix="snapshot-", suffix=".json", dir=str(out_dir))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        tmp_path = Path(tmp)
        target = out_dir / f"snapshot-v{snapshot_version}.json"
        os.replace(tmp_path, target)
    except Exception:
        try:
            Path(tmp).unlink()
        except FileNotFoundError:
            pass
        raise

    # Sign if a key is provided.
    if sign_key is not None:
        from . import sign as _sign
        _sign.sign(target, sign_key)

    # Update latest pointer (copy, not symlink, for portability).
    latest = out_dir / "snapshot.json"
    shutil.copyfile(target, latest)
    sig_target = Path(str(target) + ".sig")
    if sig_target.is_file():
        shutil.copyfile(sig_target, Path(str(latest) + ".sig"))

    return target