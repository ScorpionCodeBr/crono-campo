"""Unit tests for Crono Campo."""

from __future__ import annotations

import json
import os

import pytest

from crono_campo.cli import main
from crono_campo.notebook import (
    EvidenceError,
    seal_bundle,
    verify_bundle,
    verify_merkle_proof,
)


def test_seal_and_verify_bundle_with_odd_leaves(tmp_path):
    files = []
    for name, content in [("ata.txt", b"ata-1"), ("foto.jpg", b"jpeg-2"), ("audio.ogg", b"ogg-3")]:
        p = tmp_path / name
        p.write_bytes(content)
        files.append(p)

    bundle = seal_bundle(
        b"\x55" * 32,
        files,
        title="Vistoria 01",
        note="Registro offline",
        captured_at="2026-12-19T12:00:00Z",
    )
    assert verify_bundle(bundle)
    root = bundle["payload"]["merkle_root"]
    for entry in bundle["payload"]["entries"]:
        assert verify_merkle_proof(entry["sha256"], entry["proof"], root)

    out = tmp_path / "bundle.json"
    out.write_text(json.dumps(bundle), encoding="utf-8")
    assert main(["verify", str(out)]) == 0


def test_tampered_merkle_or_signature_fails(tmp_path):
    f1 = tmp_path / "doc.txt"
    f1.write_bytes(b"evidencia")
    bundle = seal_bundle(b"\x66" * 32, [f1], title="Caso A", captured_at="2026-12-19T12:00:00Z")

    bad_sig = json.loads(json.dumps(bundle))
    bad_sig["payload"]["title"] = "Alterado"
    assert not verify_bundle(bad_sig)

    bad_proof = json.loads(json.dumps(bundle))
    bad_proof["payload"]["entries"][0]["sha256"] = "0" * 64
    assert not verify_bundle(bad_proof)


def test_symlink_is_refused(tmp_path):
    real = tmp_path / "real.txt"
    real.write_bytes(b"ok")
    link = tmp_path / "link.txt"
    os.symlink(real, link)
    with pytest.raises(EvidenceError):
        seal_bundle(b"\x77" * 32, [link], title="Teste symlink")


def test_seal_empty_files_raises_error():
    with pytest.raises(EvidenceError, match="informe ao menos um arquivo de evidência"):
        seal_bundle(b"\x88" * 32, [], title="Vazia")


def test_verify_bundle_malformed_structures(tmp_path):
    f1 = tmp_path / "doc.txt"
    f1.write_bytes(b"content")
    bundle = seal_bundle(b"\x99" * 32, [f1], title="Test")

    # Not a dict payload
    bad1 = dict(bundle)
    bad1["payload"] = "not-a-dict"
    assert not verify_bundle(bad1)

    # Wrong schema
    bad2 = json.loads(json.dumps(bundle))
    bad2["payload"]["schema"] = "wrong-schema"
    assert not verify_bundle(bad2)

    # Invalid hex author/signature
    bad3 = json.loads(json.dumps(bundle))
    bad3["payload"]["author"] = "not-hex"
    assert not verify_bundle(bad3)

    bad4 = json.loads(json.dumps(bundle))
    bad4["signature"] = "not-hex"
    assert not verify_bundle(bad4)

    # Missing or empty entries list / root
    bad5 = json.loads(json.dumps(bundle))
    bad5["payload"]["entries"] = []
    assert not verify_bundle(bad5)

    bad6 = json.loads(json.dumps(bundle))
    bad6["payload"]["merkle_root"] = 12345
    assert not verify_bundle(bad6)


def test_seal_non_existent_file_raises_error(tmp_path):
    missing = tmp_path / "does_not_exist.txt"
    with pytest.raises(EvidenceError):
        seal_bundle(b"\xaa" * 32, [missing], title="Missing")
