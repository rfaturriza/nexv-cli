# NEXV CLI

> 🌐 **Idiomas**: [English](../../README.md) | [Bahasa Indonesia](README.id.md) | [简体中文](README.zh-CN.md) | [Español](README.es.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | **Português (BR)** | [हिन्दी](README.hi.md) | [العربية](README.ar.md)

Gerenciador de segredos em binário único e firewall de credenciais para agentes de código com IA, escrito em Rust. O NEXV elimina arquivos `.env` em texto puro usando injeção em memória no runtime, custódia no chaveiro nativo do sistema operacional, memória RAM bloqueada (`mlock` / `VirtualLock` + `zeroize`), mascaramento em streaming, auditoria local à prova de adulteração e sincronização zero-knowledge.

---

## Arquitetura de Segurança

```mermaid
flowchart LR
    Keyring["OS Keyring / Argon2id Headless"] -->|Seed 32B| Identity["Identidade Ed25519 + X25519"]
    Identity -->|HPKE Unwrap| DEK["DEK de Ambiente 256-bit"]
    Vault["Cofre SQLite (WAL, 0600)"] -->|AES-256-GCM + AAD| DEK
    DEK -->|LockedBuffer| Runner["Supervisor nexv run"]
    Audit["Log BLAKE3 + Ed25519 (Write-Ahead)"] -->|Commit Obrigatório Antes| Runner
    Runner -->|stdout/stderr Mascarados| Terminal["Desenvolvedor / Agente IA"]
    Identity -->|Deltas Cifrados + JWT OIDC| Relay["Relay Zero-Knowledge nexv serve"]
```

## Garantias de Segurança

- **Zero `.env` em texto puro no repositório**: O diretório do projeto guarda apenas `nexv.toml` (identificador do projeto e lista de nomes obrigatórios). Cofres e auditorias ficam isolados fora do repositório em pasta `0700` (`NEXV_HOME`).
- **Memória protegida (`LockedBuffer`)**: Chaves e segredos são alocados em páginas bloqueadas contra swap (`mlock` / `VirtualLock`) e zerados via `zeroize` antes do desmapeamento. Core dumps são desativados (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0` no Linux e `PT_DENY_ATTACH` em builds release no macOS).
- **Firewall de Agentes de IA**: Inspeção de processos pai e variáveis de ambiente detecta Claude Code, Codex CLI, Cursor, Windsurf, Antigravity e runners MCP, bloqueando `nexv get` / `recovery` / `revoke` e permitindo via `nexv run` apenas comandos aprovados por `nexv agent allow -- <cmd>`.
- **Mascaramento em streaming entre chunks**: Um DFA `aho-corasick` (`prefilter(false)`) com janela deslizante substitui segredos (`>= 6` bytes) em forma bruta, Base64 (padrão/URL-safe, com/sem padding) e codificação percentual URL por `<redacted:NOME_CHAVE>`, mesmo divididos em fronteiras de 1 byte.
- **Auditoria local verificável**: Todo acesso grava antes da descriptografia uma entrada encadeada com `BLAKE3` e assinada com `Ed25519` em `audit-<fingerprint>.sqlite`.
- **Sync Zero-Knowledge e OIDC Policy Gate**: O relay `nexv serve` nunca recebe DEKs nem segredos em claro e valida JWTs OIDC (`RS256`/`RS384`/`RS512`/`ES256`/`ES384` via `aws-lc-rs`) contra `iss`, `sub` e `aud`.

## Desempenho Medido (`--release`)

- **Binário estático único**: ~6,5 MiB (`6.810.272` bytes no build release macOS).
- **Vazão do redator (stream de 32 MiB / 20 segredos)**: `651,43–1.181,39 MB/s` (SLA `>= 500 MB/s`).
- **Sobrecarga média local do `nexv run` (20 execuções)**: `4,28–4,70 ms` (SLA `< 10 ms`).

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
nexv audit verify                # Verifica integridade completa da cadeia BLAKE3 + Ed25519
```

| Grupo | Comandos Principais |
| --- | --- |
| Inicialização & Dispositivos | `nexv init`, `nexv device show`, `nexv device pair`, `nexv recovery generate/restore` |
| Segredos | `nexv set`, `nexv get`, `nexv list`, `nexv rm`, `nexv import --shred` |
| Execução & Agentes | `nexv run -- <cmd>`, `nexv agent guard --install`, `nexv agent allow/deny` |
| Auditoria & Equipe | `nexv audit verify/log`, `nexv sync`, `nexv grant`, `nexv revoke`, `nexv members`, `nexv machine issue` |
| Relay & Linux Headless | `nexv serve --data <dir>`, `nexv unlock --ttl <seg>` / `nexv lock` |

## Observações & Documentação Completa (Inglês)

- Segredos menores que `6` bytes não são censurados (aviso emitido no `stderr` durante `set`/`import`).
- Snapshots Copy-on-Write (APFS/ZFS/Btrfs) e SSDs podem reter blocos antigos após `--shred`.
- Referências técnicas completas: [`CLI-REFERENCE.md`](../CLI-REFERENCE.md) · [`DEPLOYMENT-AND-CICD.md`](../DEPLOYMENT-AND-CICD.md) · [`SECURITY-WHITEPAPER.md`](../SECURITY-WHITEPAPER.md) · [`SECURITY.md`](../../SECURITY.md)

## Licença

Licença dupla [`MIT`](../../LICENSE-MIT) ou [`Apache-2.0`](../../LICENSE-APACHE).
