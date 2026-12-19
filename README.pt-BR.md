# Crono Campo

[English](README.md) | **Português**

Caderno de evidências de campo **offline-first** que conecta **`forensic-email`**, **`cronohash`** e **`resilientmesh-protocol`** (**zero dependências externas**, Python 3.10+).

- Hash **SHA-256** imediato de arquivos locais (recusa symlinks por segurança).
- **Árvore Merkle SHA-256** com separação de domínio (`0x00` para folhas, `0x01` para nós internos) e prova de inclusão para cada item.
- **Assinatura Ed25519** sobre JSON canônico gerando pacote pronto para ancoragem temporal posterior e verificável offline (inclusive pelo **`cypherverify`**).

## Uso
```bash
python3 -m crono_campo.cli seal --seed-hex <64-hex> --title "Vistoria 01" --out bundle.json foto.jpg ata.pdf
python3 -m crono_campo.cli verify bundle.json
```

## Licença
MIT — inclui a implementação Ed25519 RFC 8032 em Python puro do `cypherlibrary` (MIT).
