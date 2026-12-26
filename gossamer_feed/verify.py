"""Client-side verification of a snapshot (signature + schema + freshness)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from . import schema as _schema
from . import sign
from . import constants as C


class VerifyError(Exception):
    pass


def verify_snapshot(snapshot_path: Path, *, allowed_signers: Optional[Path] = None,
                    allow_unsigned: bool = False, identity: Optional[str] = None,
                    now=None) -> dict:
    snapshot_path = Path(snapshot_path)
    if not snapshot_path.is_file():
        raise VerifyError(f"snapshot not found: {snapshot_path}")
    raw = snapshot_path.read_bytes()
    if len(raw) > C.MAX_SNAPSHOT_BYTES:
        raise VerifyError(f"snapshot too large: {len(raw)} bytes")

    # Signature first (before JSON parse).
    if allowed_signers is not None:
        ident = identity
        if ident is None:
            # first principal
            try:
                for line in allowed_signers.read_text().splitlines():
                    s = line.strip()
                    if s and not s.startswith("#"):
                        ident = s.split()[0].split(",")[0]
                        break
            except OSError:
                ident = None
        ident = ident or "gossamer-feed"
        try:
            sign.verify(snapshot_path, allowed_signers, identity=ident)
        except Exception as exc:
            raise VerifyError(str(exc)) from exc
    elif not allow_unsigned:
        raise VerifyError("signature not checked: pass --allowed-signers or --allow-unsigned")

    # Parse + validate.
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise VerifyError(f"invalid JSON: {exc}") from exc
    try:
        _schema.validate_snapshot(doc, now=now)
    except _schema.SnapshotError as exc:
        raise VerifyError(str(exc)) from exc
    return doc