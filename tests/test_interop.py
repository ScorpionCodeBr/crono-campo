"""Tests for anchor-request and ResilientMesh split/join interop."""

from __future__ import annotations

import hashlib
import json

import pytest

from crono_campo.cli import main
from crono_campo.interop import (
    ANCHOR_SCHEMA,
    MESH_MANIFEST_SCHEMA,
    build_anchor_request,
    join_mesh_chunks,
    recommend_chunk_size,
    split_bundle_for_mesh,
)
from crono_campo.notebook import EvidenceError, _canonical_bytes, seal_bundle

SEED = bytes(range(32))


def _hashed(core: dict) -> dict:
    return {**core, "sha256": hashlib.sha256(_canonical_bytes(core)).hexdigest()}


def _make_bundle(tmp_path):
    f1 = tmp_path / "ev1.txt"
    f2 = tmp_path / "ev2.txt"
    f1.write_text("relatorio de campo 1", encoding="utf-8")
    f2.write_text("relatorio de campo 2", encoding="utf-8")
    return seal_bundle(SEED, [f1, f2], title="Vistoria", note="offline", captured_at="2026-01-01T00:00:00Z")


def test_anchor_request_and_tamper(tmp_path):
    bundle = _make_bundle(tmp_path)
    req = build_anchor_request(bundle)
    assert req["schema"] == ANCHOR_SCHEMA
    assert req["merkle_root"] == bundle["payload"]["merkle_root"]
    assert req["bundle_sha256"] == bundle["sha256"]
    assert req["entry_count"] == 2
    core = {k: v for k, v in req.items() if k != "sha256"}
    assert hashlib.sha256(_canonical_bytes(core)).hexdigest() == req["sha256"]

    bundle["payload"]["title"] = "adulterado"
    with pytest.raises(EvidenceError):
        build_anchor_request(bundle)


def test_recommend_chunk_size_from_partition_sim():
    bad_net = _hashed({"schema_version": 1, "total_messages": 100, "delivery_rate": 0.45, "latency_p95_s": 40})
    size, info = recommend_chunk_size(bad_net)
    assert size == 256 and "severamente" in info["reason"]

    good_net = _hashed({"schema_version": 1, "total_messages": 100, "delivery_rate": 0.99, "latency_p95_s": 1.2})
    size2, _ = recommend_chunk_size(good_net)
    assert size2 == 2048

    bad_net["delivery_rate"] = 0.99
    with pytest.raises(EvidenceError, match="DIVERGENTE"):
        recommend_chunk_size(bad_net)


def test_mesh_split_join_roundtrip_and_tamper(tmp_path):
    bundle = _make_bundle(tmp_path)
    part_report = _hashed({"schema_version": 1, "total_messages": 50, "delivery_rate": 0.5, "latency_p95_s": 15})
    manifest, chunks = split_bundle_for_mesh(bundle, partition_report=part_report)
    assert manifest["schema"] == MESH_MANIFEST_SCHEMA
    assert manifest["max_chunk_bytes"] == 256
    assert len(chunks) >= 2

    out_dir = tmp_path / "mesh"
    out_dir.mkdir()
    for ch in chunks:
        (out_dir / ch["filename"]).write_text(json.dumps(ch["document"]), encoding="utf-8")
    mpath = out_dir / "manifest.json"
    mpath.write_text(json.dumps(manifest), encoding="utf-8")

    restored = join_mesh_chunks(mpath, out_dir)
    assert restored == bundle

    # Tamper one chunk and ensure rejection
    first = out_dir / chunks[0]["filename"]
    data = json.loads(first.read_text(encoding="utf-8"))
    data["bytes"] += 1
    first.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(EvidenceError, match="DIVERGENTE"):
        join_mesh_chunks(mpath, out_dir)


def test_cli_interop_flow(tmp_path):
    f1 = tmp_path / "a.txt"
    f1.write_text("evidencia cli", encoding="utf-8")
    bundle_path = tmp_path / "bundle.json"
    anchor_path = tmp_path / "anchor.json"
    mesh_dir = tmp_path / "chunks"
    joined_path = tmp_path / "joined.json"
    part_path = tmp_path / "partition.json"
    part_path.write_text(
        json.dumps(_hashed({"schema_version": 1, "total_messages": 20, "delivery_rate": 0.8, "latency_p95_s": 12})),
        encoding="utf-8",
    )

    assert main(["seal", "--seed-hex", SEED.hex(), "--title", "CLI", "--out", str(bundle_path), str(f1)]) == 0
    assert main(["anchor-request", str(bundle_path), "--out", str(anchor_path)]) == 0
    assert main(["mesh-split", str(bundle_path), "--out-dir", str(mesh_dir),
                 "--from-partition-report", str(part_path)]) == 0
    assert main(["mesh-join", str(mesh_dir / "manifest.json"), "--out", str(joined_path)]) == 0
    assert json.loads(bundle_path.read_text()) == json.loads(joined_path.read_text())
