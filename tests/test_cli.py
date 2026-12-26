import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from gossamer_feed import build, constants as C

requires_ssh = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="no ssh-keygen")


def _make_bundle(cache_dir):
    rec = {
        "id": "GHSA-test",
        "aliases": ["CVE-2024-0001"],
        "summary": "test advisory",
        "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                      "versions": ["4.17.20"]}],
    }
    bundle = {
        "fetched_at": "2026-12-26T00:00:00Z",
        "ecosystems": ["npm"],
        "osv": {"npm": {"records": [rec], "url": "u", "raw_hash": "h",
                        "fetched_at": "t", "count": 1}},
        "kev": {"url": "k", "raw_hash": "kh", "fetched_at": "t",
                "catalog": {"vulnerabilities": []}},
        "modified_id": {},
    }
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / "bundle.json").write_text(json.dumps(bundle))


def test_build_verify_info_cli(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    _make_bundle(cache_dir)
    out_dir = tmp_path / "out"

    # point default signing key location to a generated key
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                   check=True, capture_output=True)
    # monkeypatch default key path by env? cli checks /mnt path; instead pass --sign-key
    # generate allowed_signers
    signers = tmp_path / "allowed_signers"
    signers.write_text(f'test namespaces="file" {(tmp_path / "key.pub").read_text().strip()}\n')

    import gossamer_feed.cli as cli
    # build
    rc = cli.main(["build", "--cache-dir", str(cache_dir), "--out-dir", str(out_dir),
                   "--sign-key", str(key), "--allowed-signers", str(signers)])
    assert rc == 0
    snaps = list(out_dir.glob("snapshot-v*.json"))
    assert snaps
    snap = snaps[0]

    # verify
    rc = cli.main(["verify", str(snap), "--allowed-signers", str(signers)])
    assert rc == 0

    # info
    rc = cli.main(["info", str(snap)])
    assert rc == 0


def test_verify_unsigned_roundtrip(tmp_path):
    cache_dir = tmp_path / "cache"
    _make_bundle(cache_dir)
    out_dir = tmp_path / "out2"
    import gossamer_feed.cli as cli
    rc = cli.main(["build", "--cache-dir", str(cache_dir), "--out-dir", str(out_dir)])
    assert rc == 0
    snap = list(out_dir.glob("snapshot-v*.json"))[0]
    rc = cli.main(["verify", str(snap), "--allow-unsigned"])
    assert rc == 0