# Crono Campo

**English** | [Português](README.pt-BR.md)

**Crono Campo** is an **offline-first field evidence notebook** — built to prove later that a set of files (photos, meeting minutes, PDFs, audio recordings, inspection reports) **existed in that exact form** and **was not tampered with**.

It serves as a practical bridge inside the ScorpionCodeBr ecosystem between **`forensic-email`**, **`cronohash`**, and **`resilientmesh-protocol`**, with **zero external runtime dependencies** (Python 3.10+ standard library only).

## How it works in practice
1. **Offline (in the field):** run `seal` over the collected files.
2. It computes the **SHA-256 hash** of each regular file (refusing symlinks for safety).
3. It builds a **domain-separated SHA-256 Merkle tree** (`0x00` for leaves, `0x01` for internal nodes), generating an **individual inclusion proof** for every file.
4. It **signs the canonical JSON payload with your local Ed25519 key**, emitting a single lightweight `bundle.json` carrying a top-level `sha256` digest — ready to be **verified offline** (`crono-campo verify` or `cypherverify`) and **anchored later** once connectivity is available.

## Everyday use cases
- **Field inspections and forensics** (engineering, insurance, construction sites, property reports)
- **Meeting minutes, contracts, and field records**
- **Independent journalism, NGOs, or whistleblowing** where preserving integrity and authorship without relying on a cloud server matters
- **Offline / contingency workflows:** bundles can move locally or over resilient networks (such as **`resilientmesh-protocol`**) before external anchoring

## Usage
```bash
# Seal files in the field (writes signed bundle.json + merkle_root)
python3 -m crono_campo.cli seal --seed-hex <64-hex> --title "Inspection 01" --note "Offline record" --out bundle.json photo.jpg report.pdf

# Verify Ed25519 signature, internal SHA-256, and every Merkle inclusion proof
python3 -m crono_campo.cli verify bundle.json
```

> **Security note:** never commit your private key (`*.key` is already in `.gitignore`).

## Honest limitation
A bundle proves **integrity** (nothing changed) and **authorship** (who signed with the corresponding Ed25519 key). However, **the local clock alone does not prove the timestamp to third parties**. For strong temporal proof, the `merkle_root` must be anchored later in an independent public source (such as the Bitcoin blockchain or an external timestamping service).

## License
MIT — includes the pure-Python RFC 8032 Ed25519 implementation from `cypherlibrary` (MIT).

## Anchoring & Contingency Mesh Interoperability (`v0.2`)

Connects sealed bundles offline to anchoring tools (`cronohash`,
`forensic-email`, OpenTimestamps) and store-and-forward contingency transport
(`resilientmesh-protocol`):

```bash
# Export compact Merkle-root anchoring request (crono-campo-anchor-request-v1)
python -m crono_campo.cli anchor-request bundle.json --out anchor.json

# Split bundle into hashed base64 chunks calibrated from a partition_sim report
python -m crono_campo.cli mesh-split bundle.json --out-dir ./mesh \
  --from-partition-report partition_sim.json

# Reassemble and cryptographically verify chunks
python -m crono_campo.cli mesh-join ./mesh/manifest.json --out joined.json
```

Chunk size is deterministically reduced when `delivery_rate` drops or
`latency_p95_s` rises in a verified `partition_sim` report.

## Cross-verification by cypherverify

A bundle sealed by this CLI is also verified end to end by
**`cypherverify`**, the ecosystem's independent verifier (signature,
bundle digest, every Merkle proof and a full root recomputation).
`tests/test_cross_verify_cypherverify.py` seals a real bundle with this
CLI and checks it under cypherverify plus an independent in-test oracle;
a tampered bundle is rejected by cypherverify. The tests skip cleanly
when the sibling cypherverify checkout is absent.

## Web / PWA surface — a different, lighter tool

The PWA in `web/` (mirrored in `docs/`) is a quick text-note notebook:
it chains SHA-256 hashes of typed notes (`crono-campo-pwa-v1`) in the
browser. It is **not** a sealed bundle — it does not hash files, build
a Merkle tree or sign with Ed25519, and neither the CLI nor
cypherverify verifies its export. For verifiable evidence, seal files
with the CLI; use the PWA only for fast field notes.
