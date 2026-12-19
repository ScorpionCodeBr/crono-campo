# Crono Campo

**English** | [Português](README.pt-BR.md)

Offline-first field evidence notebook bridging **`forensic-email`**, **`cronohash`**, and **`resilientmesh-protocol`** (**zero external runtime dependencies**, Python 3.10+).

- Immediate **SHA-256** hashing of local files (refuses symlinks).
- Domain-separated **SHA-256 Merkle tree** (`0x00` leaves, `0x01` internal nodes) with inclusion proofs for every entry.
- **Ed25519 signature** over canonical JSON producing an anchor-ready bundle carrying a top-level `sha256` digest (also verifiable offline by **`cypherverify`**).

## Usage
```bash
python3 -m crono_campo.cli seal --seed-hex <64-hex> --title "Inspection 01" --out bundle.json photo.jpg report.pdf
python3 -m crono_campo.cli verify bundle.json
```

## License
MIT — includes the pure-Python RFC 8032 Ed25519 implementation from `cypherlibrary` (MIT).
