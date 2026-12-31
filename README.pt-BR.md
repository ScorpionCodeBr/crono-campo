# Crono Campo

[English](README.md) | **Português**

O **Crono Campo** é um **caderno digital de evidências offline-first** — feito para provar depois que um conjunto de arquivos (fotos, atas, PDFs, áudios, laudos) **já existia exatamente daquele jeito** e **não foi alterado**.

Ele atua como uma ponte prática no ecossistema ScorpionCodeBr entre **`forensic-email`**, **`cronohash`** e **`resilientmesh-protocol`**, com **zero dependências externas** (apenas biblioteca padrão do Python 3.10+).

## Na prática, como funciona
1. **Sem internet (em campo):** você executa `seal` sobre os arquivos coletados.
2. O programa calcula o **hash SHA-256** de cada arquivo (recusando symlinks por segurança).
3. Organiza todos os hashes em uma **árvore Merkle SHA-256** com separação de domínio (`0x00` para folhas e `0x01` para nós internos), gerando uma **prova de inclusão individual** para cada arquivo.
4. **Assina o pacote com sua chave local Ed25519** sobre JSON canônico, gerando um único arquivo `bundle.json` leve, com `sha256` interno, pronto para ser **verificado offline** (`crono-campo verify` ou `cypherverify`) e **ancorado depois** quando houver conexão.

## Para que serve no dia a dia
- **Vistorias e perícias** (engenharia, seguros, obras, condomínios)
- **Atas, contratos e documentos de campo**
- **Jornalismo independente, ONGs ou denúncias** onde se quer preservar integridade e autoria sem depender de nuvem ou servidor central
- **Operação offline / contingência:** o pacote pode circular localmente ou via redes resilientes (como **`resilientmesh-protocol`**) antes de ser ancorado

## Uso
```bash
# Selar arquivos em campo (gera bundle.json assinado + merkle_root)
python3 -m crono_campo.cli seal --seed-hex <64-hex> --title "Vistoria 01" --note "Registro offline" --out bundle.json foto.jpg ata.pdf

# Verificar assinatura Ed25519, SHA-256 interno e todas as provas Merkle
python3 -m crono_campo.cli verify bundle.json
```

> **Dica de segurança:** nunca versione sua chave privada (`*.key` já está no `.gitignore`).

## Limite honesto
O pacote gerado prova **integridade** (nenhum arquivo foi alterado) e **autoria** (quem assinou com a chave Ed25519 correspondente). Porém, **o relógio local sozinho não prova a data perante terceiros**. Para prova temporal forte, a raiz Merkle (`merkle_root`) deve ser ancorada posteriormente em uma fonte pública e independente (como blockchain Bitcoin ou serviço externo de carimbo de tempo).

## Licença
MIT — inclui a implementação Ed25519 RFC 8032 em Python puro do `cypherlibrary` (MIT).

## Interoperabilidade com Ancoragem e Mesh (`v0.2`)

Conecta pacotes selados offline às ferramentas de ancoragem (`cronohash`,
`forensic-email`, OpenTimestamps) e ao transporte em contingência
(`resilientmesh-protocol`):

```bash
# Exporta pedido compacto de ancoragem (crono-campo-anchor-request-v1)
python -m crono_campo.cli anchor-request bundle.json --out anchor.json

# Fragmenta o pacote em chunks base64 com sha256 calibrados por partition_sim
python -m crono_campo.cli mesh-split bundle.json --out-dir ./mesh \
  --from-partition-report partition_sim.json

# Reassembla e verifica criptograficamente todos os chunks e o bundle
python -m crono_campo.cli mesh-join ./mesh/manifest.json --out joined.json
```

O tamanho máximo de chunk é reduzido deterministicamente quando
`delivery_rate` cai ou `latency_p95_s` sobe em um relatório `partition_sim`
verificado por `sha256`.

## Verificação cruzada pelo cypherverify

Um pacote selado por esta CLI também é verificado de ponta a ponta pelo
**`cypherverify`**, o verificador independente do ecossistema
(assinatura, sha256 do pacote, todas as provas Merkle e recomputação
completa da raiz). O arquivo `tests/test_cross_verify_cypherverify.py`
sela um pacote real com esta CLI e o confere no cypherverify e num
oráculo independente dentro do teste; um pacote adulterado é rejeitado
pelo cypherverify. Os testes pulam limpo quando o checkout irmão do
cypherverify não está presente.

## Superfície web / PWA — uma ferramenta diferente e mais leve

A PWA em `web/` (espelhada em `docs/`) é um caderno rápido de notas de
texto: encadeia hashes SHA-256 das notas digitadas (`crono-campo-pwa-v1`)
no navegador. Ela **não** é um pacote selado — não calcula hash de
arquivos, não monta árvore Merkle nem assina com Ed25519, e nem a CLI
nem o cypherverify verificam o que ela exporta. Para evidência
verificável, sele os arquivos com a CLI; use a PWA só para notas
rápidas de campo.
