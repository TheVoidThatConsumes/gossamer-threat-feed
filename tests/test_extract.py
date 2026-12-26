import hashlib
import json
from gossamer_feed import extract, constants as C


OSV_RECORD = {
    "id": "GHSA-xxxx-yyyy",
    "aliases": ["CVE-2021-23337"],
    "summary": "Prototype pollution in lodash",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "source": "NVD"}],
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
            "versions": ["4.17.20"],
        }
    ],
    "database_specific": {"cwe_ids": ["CWE-1321"]},
}


def test_extract_basic():
    bundle = {
        "osv": {"npm": {"records": [OSV_RECORD], "url": "u", "raw_hash": "h", "fetched_at": "t", "count": 1}},
        "kev": {"catalog": {"vulnerabilities": []}},
    }
    entries, stats = extract.extract_bundle(bundle)
    assert stats["records"] == 1
    assert len(entries) == 1
    e = entries[0]
    assert e["package"]["ecosystem"] == "npm"
    assert e["package"]["name"] == "lodash"
    assert e["affected"]["versions"] == ["4.17.20"]
    assert e["category"] == "known-vulnerability"
    assert e["provenance"]["raw_record_hash"] == hashlib.sha256(
        json.dumps(OSV_RECORD, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def test_malicious_all_versions():
    rec = {
        "id": "MAL-2024-0001",
        "summary": "Malicious package",
        "affected": [{"package": {"ecosystem": "npm", "name": "evil-pkg"}}],
    }
    bundle = {"osv": {"npm": {"records": [rec], "url": "u", "raw_hash": "h", "fetched_at": "t", "count": 1}},
              "kev": {"catalog": {"vulnerabilities": []}}}
    entries, stats = extract.extract_bundle(bundle)
    assert len(entries) == 1
    assert entries[0]["affected"]["versions"] == [C.ALL_VERSIONS]
    assert entries[0]["category"] == "malicious-package"
    assert stats["malicious"] == 1


def test_kev_overlay():
    rec = dict(OSV_RECORD)
    rec["aliases"] = ["CVE-2021-99999"]
    bundle = {
        "osv": {"npm": {"records": [rec], "url": "u", "raw_hash": "h", "fetched_at": "t", "count": 1}},
        "kev": {"catalog": {"vulnerabilities": [{"cveID": "CVE-2021-99999", "dateAdded": "2024-01-01"}]}},
    }
    entries, stats = extract.extract_bundle(bundle)
    assert entries[0]["category"] == "actively-exploited"
    assert entries[0]["exploitation"]["kev"] is True
    assert stats["kev_hits"] == 1


def test_kev_only_not_a_finding():
    # A KEV CVE with no package mapping must not produce an entry.
    bundle = {
        "osv": {"npm": {"records": [], "url": "u", "raw_hash": "h", "fetched_at": "t", "count": 0}},
        "kev": {"catalog": {"vulnerabilities": [{"cveID": "CVE-2024-0001"}]}},
    }
    entries, stats = extract.extract_bundle(bundle)
    assert entries == []