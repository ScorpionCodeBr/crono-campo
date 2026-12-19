"""Interoperability helpers connecting Crono Campo to CronoHash and ResilientMesh.

Produces self-hashed canonical JSON envelopes verifiable by ``cypherverify``:

- ``crono-campo-anchor-request-v1``: compact anchoring request containing only
  the Merkle root, bundle SHA-256, author public key and capture timestamp
  (ready for ``cronohash``, ``forensic-email`` or OpenTimestamps without
  exposing the raw evidence files).
- ``crono-campo-mesh-manifest-v1``: manifest + chunk files splitting a sealed
  bundle for store-and-forward contingency transport (e.g.
  ``resilientmesh-protocol``). Chunk size can be deterministically calibrated
  from a verified ``partition_sim`` report (``delivery_rate`` / ``latency_p95_s``).

Everything is offline, deterministic and zero-dependency.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from .notebook import EvidenceError, _canonical_bytes, verify_bundle

ANCHOR_SCHEMA = "crono-campo-anchor-request-v1"
MESH_MANIFEST_SCHEMA = "crono-campo-mesh-manifest-v1"

DEFAULT_CHUNK_BYTES = 1024
MIN_CHUNK_BYTES = 128
MAX_CHUNK_BYTES = 65_536
MAX_JSON_BYTES = 10 * 1024 * 1024


def _sha256_core(core: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_bytes(core)).hexdigest()


def _with_hash(core: dict[str, Any]) -> dict[str, Any]:
    return {**core, "sha256": _sha256_core(core)}


def _read_json_regular(path: Path, *, max_bytes: int = MAX_JSON_BYTES) -> dict[str, Any]:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise EvidenceError(f"não foi possível acessar {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise EvidenceError(f"caminho inválido ou symlink recusado: {path}")
    if st.st_size > max_bytes:
        raise EvidenceError(f"arquivo excede limite de {max_bytes} bytes: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"JSON inválido em {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise EvidenceError(f"JSON raiz deve ser um objeto: {path}")
    return data


def _verify_self_hash(data: dict[str, Any], label: str) -> None:
    declared = data.get("sha256")
    if not isinstance(declared, str) or len(declared) != 64:
        raise EvidenceError(f"{label}: campo sha256 ausente ou inválido")
    core = {k: v for k, v in data.items() if k != "sha256"}
    if _sha256_core(core) != declared.lower():
        raise EvidenceError(f"{label}: sha256 DIVERGENTE")


def build_anchor_request(bundle: dict[str, Any]) -> dict[str, Any]:
    """Build a ``crono-campo-anchor-request-v1`` envelope from a valid bundle."""
    if not verify_bundle(bundle):
        raise EvidenceError("bundle inválido: assinatura, sha256 ou prova Merkle falhou")
    payload = bundle["payload"]
    bundle_sha = bundle.get("sha256")
    if not isinstance(bundle_sha, str):
        core = {k: v for k, v in bundle.items() if k != "sha256"}
        bundle_sha = _sha256_core(core)
    request_core: dict[str, Any] = {
        "schema": ANCHOR_SCHEMA,
        "source_schema": payload["schema"],
        "merkle_root": payload["merkle_root"],
        "bundle_sha256": bundle_sha,
        "author": payload["author"],
        "captured_at": payload["captured_at"],
        "entry_count": len(payload["entries"]),
        "title": payload.get("title", ""),
        "targets": ["cronohash", "forensic-email", "opentimestamps"],
    }
    return _with_hash(request_core)


def recommend_chunk_size(partition_report: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Deterministically pick a mesh chunk size from a ``partition_sim`` report.

    The report must carry a valid top-level canonical ``sha256``.
    """
    _verify_self_hash(partition_report, "partition_sim")
    if partition_report.get("schema_version") != 1:
        raise EvidenceError("partition_sim: schema_version esperado 1")
    try:
        delivery_rate = float(partition_report["delivery_rate"])
        latency_p95_s = float(partition_report["latency_p95_s"])
    except (KeyError, TypeError, ValueError) as exc:
        raise EvidenceError(f"partition_sim: métricas inválidas ({exc})") from exc

    if delivery_rate < 0.60 or latency_p95_s > 30.0:
        size = 256
        reason = "rede severamente degradada (delivery_rate < 0.60 ou latency_p95_s > 30s)"
    elif delivery_rate < 0.85 or latency_p95_s > 10.0:
        size = 512
        reason = "rede instável (delivery_rate < 0.85 ou latency_p95_s > 10s)"
    elif delivery_rate < 0.95 or latency_p95_s > 3.0:
        size = 1024
        reason = "rede moderada"
    else:
        size = 2048
        reason = "rede saudável (delivery_rate >= 0.95 e latency_p95_s <= 3s)"

    info = {
        "source_sha256": partition_report["sha256"],
        "delivery_rate": delivery_rate,
        "latency_p95_s": latency_p95_s,
        "recommended_chunk_bytes": size,
        "reason": reason,
    }
    return size, info


def split_bundle_for_mesh(
    bundle: dict[str, Any],
    *,
    max_chunk_bytes: int = DEFAULT_CHUNK_BYTES,
    partition_report: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Split a verified bundle into hashed base64 chunks + a self-hashed manifest."""
    if not verify_bundle(bundle):
        raise EvidenceError("bundle inválido: não pode ser fragmentado para transporte")

    calibration: dict[str, Any] | None = None
    if partition_report is not None:
        max_chunk_bytes, calibration = recommend_chunk_size(partition_report)

    if isinstance(max_chunk_bytes, bool) or not (MIN_CHUNK_BYTES <= max_chunk_bytes <= MAX_CHUNK_BYTES):
        raise EvidenceError(
            f"max_chunk_bytes deve estar entre {MIN_CHUNK_BYTES} e {MAX_CHUNK_BYTES}"
        )

    raw = _canonical_bytes(bundle)
    total_bytes = len(raw)
    bundle_sha = bundle.get("sha256")
    if not isinstance(bundle_sha, str):
        core = {k: v for k, v in bundle.items() if k != "sha256"}
        bundle_sha = _sha256_core(core)

    parts = [raw[i : i + max_chunk_bytes] for i in range(0, total_bytes, max_chunk_bytes)]
    chunks: list[dict[str, Any]] = []
    index_entries: list[dict[str, Any]] = []
    for idx, part in enumerate(parts):
        part_sha = hashlib.sha256(part).hexdigest()
        filename = f"chunk_{idx:04d}.json"
        chunk_doc = _with_hash({
            "schema": "crono-campo-mesh-chunk-v1",
            "bundle_sha256": bundle_sha,
            "index": idx,
            "total_chunks": len(parts),
            "bytes": len(part),
            "data_b64": base64.b64encode(part).decode("ascii"),
            "data_sha256": part_sha,
        })
        chunks.append({"filename": filename, "document": chunk_doc})
        index_entries.append({
            "index": idx,
            "filename": filename,
            "bytes": len(part),
            "data_sha256": part_sha,
            "chunk_sha256": chunk_doc["sha256"],
        })

    manifest_core: dict[str, Any] = {
        "schema": MESH_MANIFEST_SCHEMA,
        "bundle_sha256": bundle_sha,
        "merkle_root": bundle["payload"]["merkle_root"],
        "total_bytes": total_bytes,
        "max_chunk_bytes": max_chunk_bytes,
        "total_chunks": len(parts),
        "chunks": index_entries,
    }
    if calibration is not None:
        manifest_core["mesh_calibration"] = calibration
    return _with_hash(manifest_core), chunks


def join_mesh_chunks(manifest_path: str | Path, chunks_dir: str | Path) -> dict[str, Any]:
    """Reassemble chunks listed in ``manifest_path`` and verify the resulting bundle."""
    mpath = Path(manifest_path)
    cdir = Path(chunks_dir)
    manifest = _read_json_regular(mpath)
    _verify_self_hash(manifest, "mesh-manifest")
    if manifest.get("schema") != MESH_MANIFEST_SCHEMA:
        raise EvidenceError("schema do manifesto mesh inválido")

    entries = manifest.get("chunks")
    if not isinstance(entries, list) or not entries:
        raise EvidenceError("manifesto mesh sem lista de chunks")
    if len(entries) != manifest.get("total_chunks"):
        raise EvidenceError("total_chunks diverge da lista de chunks")

    ordered = sorted(entries, key=lambda e: int(e["index"]))
    if [int(e["index"]) for e in ordered] != list(range(len(ordered))):
        raise EvidenceError("índices de chunks incompletos ou fora de sequência")

    buf = bytearray()
    for entry in ordered:
        fname = str(entry["filename"])
        if "/" in fname or "\\" in fname or fname in ("", ".", ".."):
            raise EvidenceError(f"nome de chunk inválido: {fname}")
        chunk_doc = _read_json_regular(cdir / fname)
        _verify_self_hash(chunk_doc, fname)
        if chunk_doc["sha256"] != entry["chunk_sha256"]:
            raise EvidenceError(f"chunk {fname}: hash diverge do manifesto")
        if chunk_doc.get("bundle_sha256") != manifest["bundle_sha256"]:
            raise EvidenceError(f"chunk {fname}: pertence a outro bundle")
        part = base64.b64decode(chunk_doc["data_b64"].encode("ascii"), validate=True)
        if hashlib.sha256(part).hexdigest() != entry["data_sha256"]:
            raise EvidenceError(f"chunk {fname}: data_sha256 DIVERGENTE")
        buf.extend(part)

    if len(buf) != manifest.get("total_bytes"):
        raise EvidenceError("tamanho total reassemblado diverge do manifesto")

    try:
        bundle = json.loads(buf.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"bundle reassemblado inválido: {exc}") from exc

    if not verify_bundle(bundle):
        raise EvidenceError("bundle reassemblado falhou na verificação criptográfica")
    if bundle.get("sha256") != manifest["bundle_sha256"]:
        raise EvidenceError("bundle reassemblado possui sha256 diferente do manifesto")
    return bundle
