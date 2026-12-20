# Security Policy / Política de Segurança

## Scope & Honest Status / Escopo e Estado Real

**Crono Campo** is an offline field-evidence sealer using SHA-256 Merkle proofs
(domain-separated `0x00` leaves / `0x01` internal nodes) and pure-Python
Ed25519 signing.

- **Important cryptographic caveat:** `_ed25519.py` uses pure-Python big-integer
  arithmetic for zero-dependency portability and is **not constant-time**; do
  not expose signing operations to untrusted local co-tenants or timing oracles.
- Sealing an evidence bundle locally proves integrity from the moment of
  signing; public timestamp proof still requires anchoring the exported
  `crono-campo-anchor-request-v1` root in an external time anchor (`cronohash`,
  `forensic-email`, or OpenTimestamps).

O **Crono Campo** sela evidências de campo offline com árvores Merkle SHA-256
(`0x00`/`0x01`) e assinatura Ed25519 em Python puro (não tempo-constante;
mantenha a chave privada em dispositivo isolado). Para prova pública de
anterioridade, ancore o `merkle_root` exportado por `anchor-request`.

## Reporting a Vulnerability / Como Reportar Falhas

Use GitHub **Private Vulnerability Reporting** ("Report a vulnerability" in the
**Security** tab) with a minimal reproduction input.
