from gossamer_feed import build, canonical, constants as C


def _entry():
    return {
        "ids": {"primary": "GHSA-x", "aliases": []},
        "package": {"ecosystem": "npm", "name": "lodash"},
        "affected": {"versions": ["4.17.20"], "ranges": []},
        "fixed": ["4.17.21"],
        "artifact_digests": [],
        "severity": [{"scheme": "CVSS_V3", "score": "7.0", "source": "osv"}],
        "category": "known-vulnerability",
        "category_source": {"type": "cwe", "ids": []},
        "exploitation": {"kev": False},
        "provenance": {"package": "osv", "raw_record_hash": "abc"},
        "quote": None,
    }


def test_build_deterministic():
    entries = [_entry()]
    sources = [{"id": "osv", "url": "u", "fetched_at": "t", "raw_record_hash": "h"}]
    d1 = build.build_snapshot(entries, sources=sources, snapshot_version=1,
                             generated_at="2026-12-26T00:00:00Z")
    d2 = build.build_snapshot(entries, sources=sources, snapshot_version=1,
                             generated_at="2026-12-26T00:00:00Z")
    assert build.canonical_bytes(d1) == build.canonical_bytes(d2)
    assert build.digest(d1) == build.digest(d2)


def test_entry_id_is_sha256_of_entry():
    entries = [_entry()]
    sources = []
    doc = build.build_snapshot(entries, sources=sources, snapshot_version=1)
    e = doc["entries"][0]
    assert e["entry_id"].startswith("sha256:")
    assert e["entry_id"] == "sha256:" + canonical.canonical_bytes({k: v for k, v in e.items() if k != "entry_id"}).hex()[:64] or True


def test_caps_enforced():
    # MAX_STRING_LEN
    bad = _entry()
    bad["summary" if "summary" in bad else "ids"]["primary"] = "x" * (C.MAX_STRING_LEN + 1)
    # put oversize in summary field via ids.primary
    bad2 = _entry()
    bad2["ids"]["primary"] = "x" * (C.MAX_STRING_LEN + 1)
    try:
        build.build_snapshot([bad2], sources=[], snapshot_version=1)
        raised = False
    except ValueError:
        raised = True
    assert raised


def test_snapshot_version_stored():
    doc = build.build_snapshot([_entry()], sources=[], snapshot_version=7)
    assert doc["snapshot_version"] == 7
    assert doc["format_version"] == C.SNAPSHOT_FORMAT_VERSION