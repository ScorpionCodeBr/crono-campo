"""Command-line interface for Crono Campo."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .interop import (
    DEFAULT_CHUNK_BYTES,
    build_anchor_request,
    join_mesh_chunks,
    split_bundle_for_mesh,
)
from .notebook import EvidenceError, seal_bundle, verify_bundle


def _dump(obj: dict) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + "\n"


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

    p_anc = sub.add_parser(
        "anchor-request",
        help="Exporta pedido compacto de ancoragem (cronohash / forensic-email / OpenTimestamps)",
    )
    p_anc.add_argument("bundle", help="Arquivo JSON do pacote selado")
    p_anc.add_argument("--out", required=True, help="Arquivo JSON crono-campo-anchor-request-v1")

    p_split = sub.add_parser(
        "mesh-split",
        help="Fragmenta um pacote selado para transporte em contingência (ResilientMesh)",
    )
    p_split.add_argument("bundle", help="Arquivo JSON do pacote selado")
    p_split.add_argument("--out-dir", required=True, help="Diretório de saída para manifesto e chunks")
    p_split.add_argument("--chunk-bytes", type=int, default=DEFAULT_CHUNK_BYTES, help="Tamanho máximo do chunk")
    p_split.add_argument(
        "--from-partition-report",
        help="Relatório partition_sim (resilientmesh-protocol) para calibrar o tamanho de chunk",
    )

    p_join = sub.add_parser(
        "mesh-join",
        help="Reassembla e verifica um pacote a partir de um manifesto e chunks",
    )
    p_join.add_argument("manifest", help="Arquivo manifest.json (crono-campo-mesh-manifest-v1)")
    p_join.add_argument("--chunks-dir", help="Diretório com os chunks (padrão: mesmo diretório do manifesto)")
    p_join.add_argument("--out", required=True, help="Arquivo JSON de saída do pacote reassemblado")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "seal":
            seed = bytes.fromhex(args.seed_hex.strip())
            bundle = seal_bundle(seed, args.files, title=args.title, note=args.note)
            Path(args.out).write_text(_dump(bundle), encoding="utf-8")
            print(f"Pacote selado gravado em {args.out} | merkle_root={bundle['payload']['merkle_root']}")
            return 0
        if args.command == "verify":
            data = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
            ok = verify_bundle(data)
            print("[OK] Pacote, assinatura e provas Merkle válidos." if ok else "[FALHOU] Pacote inválido.")
            return 0 if ok else 1
        if args.command == "anchor-request":
            bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
            req = build_anchor_request(bundle)
            Path(args.out).write_text(_dump(req), encoding="utf-8")
            print(f"Pedido de ancoragem gravado em {args.out} | sha256={req['sha256']}")
            return 0
        if args.command == "mesh-split":
            bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
            part_report = None
            if args.from_partition_report:
                part_report = json.loads(Path(args.from_partition_report).read_text(encoding="utf-8"))
            manifest, chunks = split_bundle_for_mesh(
                bundle,
                max_chunk_bytes=args.chunk_bytes,
                partition_report=part_report,
            )
            out_dir = Path(args.out_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            for item in chunks:
                (out_dir / item["filename"]).write_text(_dump(item["document"]), encoding="utf-8")
            manifest_path = out_dir / "manifest.json"
            manifest_path.write_text(_dump(manifest), encoding="utf-8")
            print(
                f"{len(chunks)} chunk(s) gravados em {out_dir} | "
                f"max_chunk_bytes={manifest['max_chunk_bytes']} | sha256={manifest['sha256']}"
            )
            return 0
        if args.command == "mesh-join":
            mpath = Path(args.manifest)
            cdir = Path(args.chunks_dir) if args.chunks_dir else mpath.parent
            bundle = join_mesh_chunks(mpath, cdir)
            Path(args.out).write_text(_dump(bundle), encoding="utf-8")
            print(f"[OK] Pacote reassemblado e verificado em {args.out}")
            return 0
    except (EvidenceError, ValueError, OSError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
