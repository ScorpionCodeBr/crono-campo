"""Static checks for the web/PWA surface against the CLI's behaviour.

The PWA (web/index.html, mirrored in docs/index.html for GitHub Pages)
is a lightweight text-note hash chain (schema ``crono-campo-pwa-v1``):
it is NOT a sealed ``crono-campo-bundle-v1`` bundle — it has no file
hashing, no Merkle tree and no Ed25519 signature, and neither the CLI
nor cypherverify verifies its export. These tests pin that documented
distinction and the integrity of the published surface so the two
surfaces cannot silently drift apart or be confused with each other.
"""

from __future__ import annotations

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
WEB = REPO_ROOT / "web"
DOCS = REPO_ROOT / "docs"


def test_pages_copies_are_identical() -> None:
    assert (WEB / "index.html").read_bytes() == (DOCS / "index.html").read_bytes()
    assert (WEB / "manifest.webmanifest").read_bytes() == (DOCS / "manifest.webmanifest").read_bytes()


def test_manifest_is_valid_and_installable() -> None:
    manifest = json.loads((WEB / "manifest.webmanifest").read_text(encoding="utf-8"))
    assert manifest["name"]
    assert manifest["start_url"] == "./index.html"
    assert manifest["display"] == "standalone"


def test_pwa_schema_is_its_own_and_not_a_bundle() -> None:
    html = (WEB / "index.html").read_text(encoding="utf-8")
    assert "crono-campo-pwa-v1" in html
    # The PWA must never claim to emit the CLI's sealed-bundle schema.
    assert "crono-campo-bundle-v1" not in html
