"""Offline field evidence notebook with SHA-256 Merkle proofs and Ed25519 signing.

Uses domain-separated leaf (``0x00``) and internal node (``0x01``) hashing
to prevent second-preimage attacks on Merkle trees.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from . import _ed25519

SCHEMA = "crono-campo-bundle-v1"
DOMAIN_PREFIX = b"crono-campo-bundle-v1\n"
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


class EvidenceError(ValueError):
    """Raised on invalid evidence files, proofs, or signatures."""


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_file(path: Path) -> tuple[str, int]:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise EvidenceError(f"não foi possível acessar {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise EvidenceError(f"symlink recusado por segurança: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise EvidenceError(f"caminho não é um arquivo regular: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest(), st.st_size


def leaf_hash(entry_sha256_hex: str) -> bytes:
    """Domain-separated SHA-256 leaf digest."""
    return hashlib.sha256(LEAF_PREFIX + bytes.fromhex(entry_sha256_hex)).digest()


def _pair_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def build_merkle_tree(leaf_digests: list[bytes]) -> list[list[bytes]]:
    """Build SHA-256 Merkle levels from bottom (leaves) to top (root)."""
    if not leaf_digests:
        raise EvidenceError("não é possível construir árvore Merkle vazia")
    levels = [list(leaf_digests)]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        nxt: list[bytes] = []
        for i in range(0, len(cur), 2):
            left = cur[i]
            right = cur[i + 1] if i + 1 < len(cur) else left
            nxt.append(_pair_hash(left, right))
        levels.append(nxt)
    return levels


def merkle_proof(levels: list[list[bytes]], index: int) -> list[dict[str, str]]:
    """Return inclusion proof steps for leaf at ``index``."""
    if not 0 <= index < len(levels[0]):
        raise EvidenceError("índice de folha fora dos limites")
    steps: list[dict[str, str]] = []
    idx = index
    for level in levels[:-1]:
        if idx % 2 == 0:
            sibling = level[idx + 1] if idx + 1 < len(level) else level[idx]
            side = "right"
        else:
            sibling = level[idx - 1]
            side = "left"
        steps.append({"side": side, "hash": sibling.hex()})
        idx //= 2
    return steps


def verify_merkle_proof(entry_sha256_hex: str, proof: list[dict[str, str]], root_hex: str) -> bool:
    """Verify a domain-separated SHA-256 Merkle inclusion proof."""
    cur = leaf_hash(entry_sha256_hex)
    for step in proof:
        sib = bytes.fromhex(step["hash"])
        if step["side"] == "right":
            cur = _pair_hash(cur, sib)
        elif step["side"] == "left":
            cur = _pair_hash(sib, cur)
        else:
            return False
    return cur.hex() == root_hex.lower()


def seal_bundle(
    seed: bytes,
    files: list[str | Path],
    *,
    title: str,
    note: str = "",
    captured_at: str | None = None,
) -> dict[str, Any]:
    """Hash files, build a Merkle tree, and sign an anchor-ready bundle."""
    if len(seed) != 32:
        raise EvidenceError("seed Ed25519 deve ter 32 bytes")
    if not files:
        raise EvidenceError("informe ao menos um arquivo de evidência")

    timestamp = captured_at or _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    entries: list[dict[str, Any]] = []
    for raw_path in files:
        p = Path(raw_path)
        digest, size = _sha256_file(p)
        entries.append({"name": p.name, "sha256": digest, "bytes": size})

    leaves = [leaf_hash(e["sha256"]) for e in entries]
    levels = build_merkle_tree(leaves)
    root_hex = levels[-1][0].hex()
    for idx, entry in enumerate(entries):
        entry["proof"] = merkle_proof(levels, idx)

    pubkey_hex = _ed25519.public_key(seed).hex()
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "title": title.strip(),
        "note": note.strip(),
        "captured_at": timestamp,
        "author": pubkey_hex,
        "merkle_root": root_hex,
        "entries": entries,
    }
    signature = _ed25519.sign(seed, DOMAIN_PREFIX + _canonical_bytes(payload)).hex()
    bundle_core = {"payload": payload, "signature": signature}
    bundle_hash = hashlib.sha256(_canonical_bytes(bundle_core)).hexdigest()
    return {**bundle_core, "sha256": bundle_hash}


def verify_bundle(bundle: dict[str, Any]) -> bool:
    """Verify Ed25519 signature, bundle hash, and every Merkle inclusion proof."""
    payload = bundle.get("payload")
    sig_hex = bundle.get("signature")
    if not isinstance(payload, dict) or not isinstance(sig_hex, str):
        return False
    if payload.get("schema") != SCHEMA:
        return False
    try:
        pub = bytes.fromhex(payload["author"])
        sig = bytes.fromhex(sig_hex)
    except (KeyError, ValueError, TypeError):
        return False

    if not _ed25519.verify(pub, DOMAIN_PREFIX + _canonical_bytes(payload), sig):
        return False

    declared_sha = bundle.get("sha256")
    if isinstance(declared_sha, str):
        core = {k: v for k, v in bundle.items() if k != "sha256"}
        if hashlib.sha256(_canonical_bytes(core)).hexdigest() != declared_sha.lower():
            return False

    root = payload.get("merkle_root")
    entries = payload.get("entries")
    if not isinstance(root, str) or not isinstance(entries, list) or not entries:
        return False

    for entry in entries:
        if not verify_merkle_proof(entry["sha256"], entry["proof"], root):
            return False
    return True
