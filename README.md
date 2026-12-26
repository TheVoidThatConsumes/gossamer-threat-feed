# gossamer-threat-feed

Signed, deterministic threat-feed snapshots for the Gossamer supply-chain
security suite. Offline by default; online only to fetch public, verifiable
inputs; nothing internal leaves; nothing unverified is published; every
failure fails closed.

The feed is not a news stream. It is a signed, deterministic dataset of
facts about public vulnerabilities (OSV + CISA KEV + OSSF malicious
packages), which an offline consumer matches against its own code and
turns into fact cards.

## Install

```
pip install gossamer-threat-feed
```

## Usage

```
gossamer-feed fetch --cache-dir .cache
gossamer-feed build --cache-dir .cache --out-dir ./out
gossamer-feed verify ./out/snapshot-v1.json --allowed-signers .github/allowed_signers
gossamer-feed info ./out/snapshot-v1.json
```

## Consume (offline)

```
vsac scan . --digest snapshot.json --allowed-signers allowed_signers
```

## Trust

- OpenSSH detached signatures (`ssh-keygen -Y sign -n file`).
- JCS (RFC 8785) canonical JSON for deterministic digests.
- 30-day expiry; versioned snapshots for rollback protection.
- Principal: `lyricalluxor@gmail.com`, namespace `file`.

## License

Apache-2.0