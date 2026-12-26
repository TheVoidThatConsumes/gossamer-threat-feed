"""CLI for gossamer-feed."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Optional

from ._version import __version__
from . import build, constants as C, fetch, schema, verify
from . import publish


def _cache_dir(args) -> Path:
    return Path(args.cache_dir) if getattr(args, "cache_dir", None) else Path(".gossamer-feed-cache")


def cmd_fetch(args) -> int:
    cache_dir = _cache_dir(args)
    ecosystems = tuple(args.ecosystems) if args.ecosystems else C.ECOSYSTEMS
    try:
        bundle = fetch.fetch_all(ecosystems, cache_dir, incremental_since=args.since)
    except Exception as exc:
        print(f"error: fetch failed: {exc}", file=sys.stderr)
        return 1
    # Persist bundle metadata for build.
    meta_path = cache_dir / "bundle.json"
    # Don't store raw records in bundle.json (too large); store summary + paths.
    # Instead, store the full bundle (records included) for build stage.
    meta_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    print(f"fetched: {sum(b.get('count', 0) for b in bundle['osv'].values())} OSV records "
          f"across {len(ecosystems)} ecosystems; KEV catalog fetched")
    return 0


def cmd_build(args) -> int:
    cache_dir = _cache_dir(args)
    bundle_path = cache_dir / "bundle.json"
    if not bundle_path.is_file():
        print(f"error: no bundle found at {bundle_path}; run `gossamer-feed fetch` first",
              file=sys.stderr)
        return 2
    try:
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        print(f"error: cannot read bundle: {exc}", file=sys.stderr)
        return 2

    from . import extract, correlate, normalize

    allowed_packages = None
    if getattr(args, "packages_file", None):
        allowed_packages = set()
        for line in Path(args.packages_file).read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            allowed_packages.add(line.lower())

    entries, stats = extract.extract_bundle(bundle, workers=getattr(args, "workers", 1),
                                          quotes=not getattr(args, "no_quotes", False))
    entries = correlate.correlate(entries, bundle.get("kev", {}).get("catalog", {}))

    # Determine snapshot_version: monotonic from existing out_dir.
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    existing = sorted(out_dir.glob("snapshot-v*.json"))
    if existing:
        # parse max version
        import re
        nums = []
        for p in existing:
            m = re.search(r"snapshot-v(\d+)\.json", p.name)
            if m:
                nums.append(int(m.group(1)))
        snapshot_version = (max(nums) if nums else 0) + 1
    else:
        snapshot_version = C.INITIAL_SNAPSHOT_VERSION

    sources = []
    for eco, info in (bundle.get("osv") or {}).items():
        if isinstance(info, dict):
            sources.append({
                "id": f"osv-export-{eco}",
                "url": info.get("url"),
                "fetched_at": info.get("fetched_at"),
                "raw_record_hash": info.get("raw_hash"),
                "count": info.get("count", 0),
            })
    kev = bundle.get("kev") or {}
    sources.append({
        "id": "cisa-kev",
        "url": kev.get("url"),
        "fetched_at": kev.get("fetched_at"),
        "raw_record_hash": kev.get("raw_hash"),
    })

    doc = build.build_snapshot(entries, sources=sources, snapshot_version=snapshot_version,
                              allowed_packages=allowed_packages)

    # Self-validate.
    try:
        schema.validate_snapshot(doc)
    except schema.SnapshotError as exc:
        print(f"error: produced snapshot failed self-validation: {exc}", file=sys.stderr)
        return 1

    # Sign key.
    sign_key = Path(args.sign_key) if args.sign_key else None
    if sign_key is None:
        default_key = Path("/mnt/signing-keys/suite-secrets/gossamer-threat-feed-release-ed25519")
        if default_key.is_file():
            sign_key = default_key
    allowed_signers = Path(args.allowed_signers) if args.allowed_signers else None

    target = publish.publish(doc, out_dir, snapshot_version=snapshot_version,
                            sign_key=sign_key, allowed_signers=allowed_signers)
    print(f"built: {target}")
    from . import publish as _publish
    print(f"  entries: {len(entries)}  (records: {stats['records']}, skipped: {stats['skipped']}, "
          f"kev-hits: {stats['kev_hits']}, malicious: {stats['malicious']})")
    print(f"  snapshot_version: {snapshot_version}")
    print(f"  digest: {_publish.file_digest(target)}")
    return 0


def cmd_verify(args) -> int:
    snapshot_path = Path(args.snapshot)
    allowed = Path(args.allowed_signers) if args.allowed_signers else None
    try:
        doc = verify.verify_snapshot(snapshot_path, allowed_signers=allowed,
                                    allow_unsigned=args.allow_unsigned)
    except verify.VerifyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"valid: {snapshot_path}")
    print(f"  format_version: {doc['format_version']}")
    print(f"  snapshot_version: {doc.get('snapshot_version')}")
    print(f"  generated_at: {doc['generated_at']}")
    print(f"  entries: {len(doc['entries'])}")
    print(f"  sources: {len(doc.get('sources', []))}")
    return 0


def cmd_info(args) -> int:
    snapshot_path = Path(args.snapshot)
    try:
        doc = json.loads(snapshot_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"snapshot: {snapshot_path}")
    print(f"  format_version: {doc.get('format_version')}")
    print(f"  snapshot_version: {doc.get('snapshot_version')}")
    print(f"  generated_at: {doc.get('generated_at')}")
    print(f"  canonical_form: {doc.get('canonical_form')}")
    print(f"  entries: {len(doc.get('entries', []))}")
    print(f"  sources: {len(doc.get('sources', []))}")
    counts = {}
    for e in doc.get("entries", []):
        cat = e.get("category", "unknown")
        counts[cat] = counts.get(cat, 0) + 1
    for cat, n in sorted(counts.items()):
        print(f"    {cat}: {n}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gossamer-feed",
                                    description="Gossamer threat-feed: signed, deterministic vulnerability snapshots")
    parser.add_argument("--version", action="version", version=f"gossamer-feed {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_fetch = sub.add_parser("fetch", help="Fetch public inputs (OSV export, KEV, OSSF) into a cache")
    p_fetch.add_argument("--ecosystems", nargs="+", default=None,
                         help="Ecosystems to fetch (default: PyPI npm crates.io)")
    p_fetch.add_argument("--cache-dir", default=".gossamer-feed-cache")
    p_fetch.add_argument("--since", default=None, help="Incremental: only records modified after this ISO date")
    p_fetch.set_defaults(func=cmd_fetch)

    p_build = sub.add_parser("build", help="Build and sign a snapshot from the cache")
    p_build.add_argument("--cache-dir", default=".gossamer-feed-cache")
    p_build.add_argument("--out-dir", default="./out")
    p_build.add_argument("--sign-key", default=None, help="Path to ed25519 signing key")
    p_build.add_argument("--allowed-signers", default=None)
    p_build.add_argument("--packages-file", default=None,
                         help="Only include advisories for packages listed in this file "
                              "(one name per line; '#' comments). Company-scoped builds.")
    p_build.add_argument("--workers", type=int, default=1,
                         help="Number of worker processes for extraction (default 1).")
    p_build.add_argument("--no-quotes", action="store_true",
                         help="Skip quote sanitization for a faster facts-only build.")
    p_build.set_defaults(func=cmd_build)

    p_verify = sub.add_parser("verify", help="Verify a snapshot (signature + schema + freshness)")
    p_verify.add_argument("snapshot")
    p_verify.add_argument("--allowed-signers", default=None)
    p_verify.add_argument("--allow-unsigned", action="store_true")
    p_verify.set_defaults(func=cmd_verify)

    p_info = sub.add_parser("info", help="Print snapshot counts and metadata")
    p_info.add_argument("snapshot")
    p_info.set_defaults(func=cmd_info)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())