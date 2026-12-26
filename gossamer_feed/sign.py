"""Sign stage: detach-sign the canonical snapshot bytes with OpenSSH."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Optional

from . import constants as C


def sign(snapshot_path: Path, key_path: Path, *, namespace: str = C.SIGNATURE_NAMESPACE,
         timeout: int = C.SIGNATURE_TIMEOUT_SECONDS) -> Path:
    """Sign snapshot_path in place, producing snapshot_path.sig.

    Uses `ssh-keygen -Y sign -f key -n namespace snapshot`. Returns the .sig path.
    """
    ssh_keygen = shutil.which("ssh-keygen")
    if ssh_keygen is None:
        raise RuntimeError("ssh-keygen not found; cannot sign")
    if not key_path.is_file():
        raise RuntimeError(f"signing key not found: {key_path}")
    if not snapshot_path.is_file():
        raise RuntimeError(f"snapshot not found: {snapshot_path}")

    sig_path = Path(str(snapshot_path) + ".sig")
    # Remove any stale signature first.
    try:
        sig_path.unlink()
    except FileNotFoundError:
        pass

    argv = [ssh_keygen, "-Y", "sign", "-f", str(key_path), "-n", namespace, str(snapshot_path)]
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"signing timed out after {timeout}s") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"signing could not run: {exc}") from exc
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"signing failed: {stderr}")
    if not sig_path.is_file():
        raise RuntimeError("signing completed but .sig was not produced")
    return sig_path


def verify(snapshot_path: Path, allowed_signers: Path, *, identity: str,
          namespace: str = C.SIGNATURE_NAMESPACE,
          timeout: int = C.SIGNATURE_TIMEOUT_SECONDS) -> None:
    """Verify a detached signature. Raises RuntimeError on any failure."""
    import shutil as _shutil
    ssh_keygen = _shutil.which("ssh-keygen")
    if ssh_keygen is None:
        raise RuntimeError("ssh-keygen not found; cannot verify")
    sig_path = Path(str(snapshot_path) + ".sig")
    if not sig_path.is_file():
        raise RuntimeError(f"no detached signature at {sig_path}")
    if not allowed_signers.is_file():
        raise RuntimeError(f"allowed_signers not found: {allowed_signers}")
    data = snapshot_path.read_bytes()
    argv = [ssh_keygen, "-Y", "verify", "-f", str(allowed_signers),
            "-I", identity, "-n", namespace, "-s", str(sig_path)]
    try:
        proc = subprocess.run(argv, input=data, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"verification timed out after {timeout}s") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"verification could not run: {exc}") from exc
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"signature verification failed: {stderr}")