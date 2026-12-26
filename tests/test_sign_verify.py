import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from gossamer_feed import build, constants as C, sign, verify, schema

requires_ssh = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="no ssh-keygen")


def _make_key(tmp_path):
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                   check=True, capture_output=True)
    return key


def _doc(tmp_path):
    entry = {
        "ecosystem": "npm",
        "name": "lodash",
        "version": "4.17.20",
        "digest": "a" * 64,
        "severity": "high",
        "id": "GTF-1",
        "summary": "test",
        "source": "gossamer-threat-feed",
        "category": "known-vulnerability",
        "ids": {"primary": "GTF-1", "aliases": []},
        "package": {"ecosystem": "npm", "name": "lodash"},
        "affected": {"versions": ["4.17.20"], "ranges": []},
        "fixed": [],
        "artifact_digests": [],
        "severity_details": [{"scheme": "CVSS_V3", "score": "7.0", "source": "osv"}],
        "category_source": {"type": "none", "ids": []},
        "exploitation": {"kev": False},
        "provenance": {"package": "osv", "raw_record_hash": "abc"},
        "quote": None,
    }
    doc = build.build_snapshot([entry], sources=[], snapshot_version=1)
    # fix generated_at to now-ish (already)
    return doc


@requires_ssh
def test_sign_verify_roundtrip(tmp_path):
    key = _make_key(tmp_path)
    doc = _doc(tmp_path)
    snap = tmp_path / "snapshot.json"
    snap.write_bytes(build.canonical_bytes(doc))
    sign.sign(snap, key)
    assert (Path(str(snap) + ".sig")).is_file()

    # allowed_signers
    signers = tmp_path / "allowed_signers"
    signers.write_text(f'test namespaces="file" {(tmp_path / "key.pub").read_text().strip()}\n')

    verify.verify_snapshot(snap, allowed_signers=signers, identity="test")
    # schema still valid
    schema.validate_snapshot(json.loads(snap.read_text()))


@requires_ssh
def test_tampered_snapshot_fails(tmp_path):
    key = _make_key(tmp_path)
    doc = _doc(tmp_path)
    snap = tmp_path / "snapshot.json"
    snap.write_bytes(build.canonical_bytes(doc))
    sign.sign(snap, key)
    signers = tmp_path / "allowed_signers"
    signers.write_text(f'test namespaces="file" {(tmp_path / "key.pub").read_text().strip()}\n')

    # tamper
    data = json.loads(snap.read_text())
    data["entries"][0]["id"] = "tampered"
    snap.write_text(json.dumps(data))

    with pytest.raises(verify.VerifyError):
        verify.verify_snapshot(snap, allowed_signers=signers, identity="test")


@requires_ssh
def test_missing_signature_fails(tmp_path):
    doc = _doc(tmp_path)
    snap = tmp_path / "snapshot.json"
    snap.write_bytes(build.canonical_bytes(doc))
    signers = tmp_path / "allowed_signers"
    signers.write_text("test namespaces=\"file\" ssh-ed25519 AAAA nope\n")
    with pytest.raises(verify.VerifyError):
        verify.verify_snapshot(snap, allowed_signers=signers, identity="test")


def test_unsigned_requires_allow_unsigned(tmp_path):
    doc = _doc(tmp_path)
    snap = tmp_path / "snapshot.json"
    snap.write_bytes(build.canonical_bytes(doc))
    with pytest.raises(verify.VerifyError):
        verify.verify_snapshot(snap, allow_unsigned=False)
    # allow_unsigned passes schema check (but schema needs generated_at etc - ok)
    verify.verify_snapshot(snap, allow_unsigned=True)