# NEXV CLI

> 🌐 **Idiomas**: [English](../../README.md) | [Bahasa Indonesia](README.id.md) | [简体中文](README.zh-CN.md) | [Español](README.es.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | **Português (BR)** | [हिन्दी](README.hi.md) | [العربية](README.ar.md)

Gerenciador de segredos em binário único e firewall de credenciais para agentes de código com IA, escrito em Rust. O NEXV elimina arquivos `.env` em texto puro usando injeção em memória no runtime, custódia no chaveiro nativo do sistema operacional, memória RAM bloqueada (`mlock` / `VirtualLock` + `zeroize`), mascaramento em streaming, auditoria local à prova de adulteração e sincronização zero-knowledge.

---

## Arquitetura de Segurança

```mermaid
flowchart LR
    Keyring["OS Keyring / Argon2id Headless"] -->|Seed 32B -> HKDF| Identity["Ed25519+X25519 & ML-DSA-65+ML-KEM-768"]
    Identity -->|v2-pq-hybrid / v1| DEK["DEK de Ambiente 256-bit"]
    Vault["Cofre SQLite (WAL, 0600)"] -->|AES-256-GCM + AAD| DEK
    DEK -->|LockedBuffer| Runner["Supervisor nexv run"]
    Audit["BLAKE3 + Ed25519 + Checkpoints ML-DSA-65"] -->|Commit Obrigatório Antes| Runner
    Runner -->|stdout/stderr Mascarados| Terminal["Desenvolvedor / Agente IA"]
    Identity -->|Deltas Assinatura Dupla + JWT| Relay["Relay Zero-Knowledge nexv serve"]
```

## Garantias de Segurança

- **Zero `.env` em texto puro no repositório**: O diretório do projeto guarda apenas `nexv.toml` (identificador do projeto e lista de nomes obrigatórios). Cofres e auditorias ficam isolados fora do repositório em pasta `0700` (`NEXV_HOME`).
- **Envelope Híbrido Pós-Quântico & Cripto-Agilidade (`v2-pq-hybrid`)**: Novos ambientes usam por padrão `X25519 + ML-KEM-768` (NIST FIPS 203) via `HKDF-SHA256` vinculado ao transcript completo (`alg_suite`), mantendo total retrocompatibilidade com cofres `v1`. Apenas a seed de 32 bytes fica no chaveiro do SO (bem abaixo do limite de 2.560 bytes no Windows), expandindo chaves PQC em `LockedBuffer` antes de zerar com `zeroize`. Migre cofres antigos no local com `nexv vault upgrade --pq`.
- **Memória protegida (`LockedBuffer`)**: Chaves e segredos são alocados em páginas bloqueadas contra swap (`mlock` / `VirtualLock`) e zerados via `zeroize` antes do desmapeamento. Core dumps são desativados (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0` no Linux e `PT_DENY_ATTACH` em builds release no macOS).
- **Firewall de Agentes de IA**: Inspeção de processos pai e variáveis de ambiente detecta Claude Code, Codex CLI, Cursor, Windsurf, Antigravity e runners MCP, bloqueando `nexv get` / `recovery` / `revoke` e permitindo via `nexv run` apenas comandos aprovados por `nexv agent allow -- <cmd>`.
- **Mascaramento em streaming entre chunks**: Um DFA `aho-corasick` (`prefilter(false)`) com janela deslizante substitui segredos (`>= 6` bytes) em forma bruta, Base64 (padrão/URL-safe, com/sem padding) e codificação percentual URL por `<redacted:NOME_CHAVE>`, mesmo divididos em fronteiras de 1 byte.
- **Auditoria local verificável + Checkpoints PQ**: Todo acesso grava antes da descriptografia uma entrada `BLAKE3` + `Ed25519` em `audit-<fingerprint>.sqlite`, além de âncoras híbridas `Ed25519 + ML-DSA-65` (NIST FIPS 204) a cada 100 eventos ou sob demanda via `nexv audit checkpoint`.
- **Sync Zero-Knowledge e OIDC Policy Gate**: O relay `nexv serve` nunca recebe DEKs nem segredos em claro, valida commits/convites com dupla assinatura e valida JWTs OIDC (`RS256`/`RS384`/`RS512`/`ES256`/`ES384` via `aws-lc-rs`) contra `iss`, `sub` e `aud`.

## Desempenho Medido (`--release`, Apple Silicon `v1.1.0`)

- **Vazão do redator (stream de 32 MiB / 20 segredos)**: `1388,82 MB/s` (SLA `>= 500 MB/s`).
- **Sobrecarga média local do `nexv run` (20 execuções)**: `5,40 ms` (SLA `< 10 ms`).

---

## Instalação & Início Rápido

```sh
# Homebrew (macOS & Linux)
brew install rfaturriza/tap/nexv
```
```powershell
# Scoop / WinGet (Windows)
scoop bucket add rfaturriza https://github.com/rfaturriza/scoop-bucket && scoop install nexv
winget install rfaturriza.nexv
```

```sh
nexv init                        # Inicializa chaveiro do SO e nexv.toml
nexv import .env --shred         # Importa .env, sobrescreve com zeros e remove arquivo
nexv set API_KEY                 # Grava segredo sem histórico do shell (--stdin disponível)
nexv run -- cargo test           # Injeta em memória e censura stdout/stderr em tempo real
nexv agent guard --install       # Instala hooks para Claude, Codex, Cursor e Antigravity
nexv agent allow -- cargo test   # Aprova comando exato para execução restrita por agente
nexv audit verify                # Verifica a cadeia e checkpoints híbridos PQ
nexv audit checkpoint            # Registra âncora Ed25519 + ML-DSA-65
nexv vault status                # Exibe alg_suite (v1 / v2-pq-hybrid) e membros
nexv vault upgrade --pq          # Migra cofre v1 para v2-pq-hybrid sem recifrar itens
```

| Grupo | Comandos Principais |
| --- | --- |
| Inicialização, PQ & Dispositivos | `nexv init`, `nexv doctor`, `nexv device show`, `nexv device pair`, `nexv vault status`, `nexv vault upgrade --pq [--rotate-dek]`, `nexv vault compact`, `nexv recovery generate/restore` |
| Segredos | `nexv set`, `nexv get`, `nexv list`, `nexv rm`, `nexv import --shred` |
| Execução & Agentes | `nexv run -- <cmd>`, `nexv agent guard --install`, `nexv agent allow/deny` |
| Auditoria & Equipe | `nexv audit verify/checkpoint/log`, `nexv relay <status\|set\|clear>`, `nexv sync`, `nexv grant`, `nexv revoke`, `nexv members`, `nexv machine issue` |
| Relay & Linux Headless | `nexv serve --data <dir>`, `nexv unlock --ttl <seg>` / `nexv lock` |

## Relay Cloud Gratuito & Auto-Hospedagem (`v1.2.0`)

O modo offline local continua sendo o padrão. Para sincronizar dispositivos sem subir servidor próprio, habilite de forma opt-in o relay zero-knowledge gratuito em Cloudflare Workers + Durable Objects (SQLite) com WAF na borda via `nexv relay set --free` ou `--url https://relay.rfaturriza.my.id` (`120 req/min/IP`, pacote máximo de `4 MiB`, `250` commits/ambiente compactáveis via `nexv vault compact`, `5 MiB`/ambiente, `64` convites/ambiente e `100k req/dia`). Auto-hospedagem disponível via [`cloud/cf-relay/`](../../cloud/cf-relay/README.md) (`npx cf deploy`) ou `nexv serve`.

## Observações & Documentação Completa (Inglês)

- Segredos menores que `6` bytes não são censurados (aviso emitido no `stderr` durante `set`/`import`).
- Snapshots Copy-on-Write (APFS/ZFS/Btrfs) e SSDs podem reter blocos antigos após `--shred`.
- Referências técnicas completas: [`CLI-REFERENCE.md`](../CLI-REFERENCE.md) · [`DEPLOYMENT-AND-CICD.md`](../DEPLOYMENT-AND-CICD.md) · [`PRO-TIER-ARCHITECTURE.md`](../PRO-TIER-ARCHITECTURE.md) · [`SECURITY-WHITEPAPER.md`](../SECURITY-WHITEPAPER.md) · [`SECURITY.md`](../../SECURITY.md)

## Licença

Licença dupla [`MIT`](../../LICENSE-MIT) ou [`Apache-2.0`](../../LICENSE-APACHE).
