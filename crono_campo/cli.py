"""Command-line interface for Crono Campo."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .notebook import EvidenceError, seal_bundle, verify_bundle


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crono-campo",
        description="Caderno de evidências offline com SHA-256, árvore Merkle e assinatura Ed25519.",
    )
    parser.add_argument("--version", action="version", version=f"crono-campo {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_seal = sub.add_parser("seal", help="Gera um pacote assinado com provas Merkle para ancoragem posterior")
    p_seal.add_argument("--seed-hex", required=True, help="Seed privada Ed25519 (64 hex chars)")
    p_seal.add_argument("--title", required=True, help="Título do registro de campo")
    p_seal.add_argument("--note", default="", help="Observação opcional")
    p_seal.add_argument("--out", required=True, help="Arquivo JSON de saída")
    p_seal.add_argument("files", nargs="+", help="Arquivos de evidência")

    p_ver = sub.add_parser("verify", help="Verifica assinatura Ed25519, SHA-256 e provas Merkle")
    p_ver.add_argument("bundle", help="Arquivo JSON do pacote selado")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "seal":
            seed = bytes.fromhex(args.seed_hex.strip())
            bundle = seal_bundle(seed, args.files, title=args.title, note=args.note)
            Path(args.out).write_text(
                json.dumps(bundle, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                encoding="utf-8",
            )
            print(f"Pacote selado gravado em {args.out} | merkle_root={bundle['payload']['merkle_root']}")
            return 0
        if args.command == "verify":
            data = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
            ok = verify_bundle(data)
            print("[OK] Pacote, assinatura e provas Merkle válidos." if ok else "[FALHOU] Pacote inválido.")
            return 0 if ok else 1
    except (EvidenceError, ValueError, OSError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
