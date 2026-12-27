# gossamer-threat-feed

Signed, deterministic threat-feed snapshots for the Gossamer supply-chain security suite (VSAC). Offline by default; online only to fetch public, verifiable inputs.

## Install

```bash
pip install gossamer-threat-feed
```

## Usage

```bash
gossamer-feed fetch --cache-dir .cache
gossamer-feed build --cache-dir .cache --out-dir ./out
gossamer-feed verify ./out/snapshot-v1.json --allowed-signers .github/allowed_signers
gossamer-feed info ./out/snapshot-v1.json
```

## Consume (offline)

```bash
vsac scan . --digest snapshot.json --allowed-signers allowed_signers
```

## Trust

- OpenSSH detached signatures (`ssh-keygen -Y sign -n file`).
- JCS (RFC 8785) canonical JSON for deterministic digests.
- 30-day expiry; versioned snapshots for rollback protection.

## License

Apache-2.0
