# NEXV CLI

> 🌐 **Idiomas**: [English](../../README.md) | [Bahasa Indonesia](README.id.md) | [简体中文](README.zh-CN.md) | **Español** | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Português (BR)](README.pt-BR.md) | [हिन्दी](README.hi.md) | [العربية](README.ar.md)

Gestor de secretos en un único binario y cortafuegos de credenciales para agentes de programación con IA, escrito en Rust. NEXV sustituye los archivos `.env` en texto plano por inyección en memoria en tiempo de ejecución, custodia en el llavero del sistema operativo, páginas de memoria bloqueadas (`mlock` / `VirtualLock` + `zeroize`), redacción en streaming, auditoría local a prueba de manipulaciones y sincronización zero-knowledge.

---

## Arquitectura de Seguridad

```mermaid
flowchart LR
    Keyring["OS Keyring / Argon2id Headless"] -->|Semilla 32B -> HKDF| Identity["Ed25519+X25519 y ML-DSA-65+ML-KEM-768"]
    Identity -->|v2-pq-hybrid / v1| DEK["DEK de Entorno 256-bit"]
    Vault["Bóveda SQLite (WAL, 0600)"] -->|AES-256-GCM + AAD| DEK
    DEK -->|LockedBuffer| Runner["Supervisor nexv run"]
    Audit["BLAKE3 + Ed25519 + Checkpoints ML-DSA-65"] -->|Commit Obligatorio Previo| Runner
    Runner -->|stdout/stderr Redactado| Terminal["Desarrollador / Agente IA"]
    Identity -->|Delta Firma Doble + JWT OIDC| Relay["Relay Zero-Knowledge nexv serve"]
```

## Garantías de Seguridad

- **Cero `.env` en texto plano en el repositorio**: Solo `nexv.toml` (identificador del proyecto y esquema de nombres requeridos) permanece en el proyecto. Las bóvedas y auditorías residen fuera en un directorio `0700` (`NEXV_HOME` o datos locales del SO).
- **Envoltura Híbrida Post-Cuántica y Cripto-Agilidad (`v2-pq-hybrid`)**: Los entornos nuevos usan por defecto `X25519 + ML-KEM-768` (NIST FIPS 203) combinados con `HKDF-SHA256` sobre el resumen completo del transcript, manteniendo compatibilidad total con bóvedas `v1`. La semilla de 32 bytes se expande solo en memoria bloqueada (por debajo del límite de 2.560 B en Windows) y puedes migrar in-place con `nexv vault upgrade --pq`.
- **Memoria protegida (`LockedBuffer`)**: Claves y secretos viven en páginas anónimas bloqueadas contra intercambio a disco (`mlock` / `VirtualLock`) y se sobrescriben con ceros (`zeroize`) al salir de ámbito. Se desactivan los volcados de memoria (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0` en Linux y `PT_DENY_ATTACH` en binarios release de macOS).
- **Cortafuegos para Agentes de IA**: La inspección del árbol de procesos y marcadores detecta sesiones de Claude Code, Codex CLI, Cursor, Windsurf, Antigravity y ejecutores MCP, bloqueando comandos de lectura directa (`nexv get`, `nexv recovery`, `nexv revoke`) y restringiendo `nexv run` a comandos aprobados explícitamente con `nexv agent allow -- <cmd>`.
- **Redacción en streaming entre fronteras de chunk**: Un autómata DFA `aho-corasick` (`prefilter(false)`) con ventana deslizante censura secretos (`>= 6` bytes) en formato original, Base64 estándar/URL-safe (con y sin relleno) y codificación porcentual URL como `<redacted:NOMBRE_CLAVE>`, incluso divididos en lecturas de 1 byte.
- **Auditoría local verificable + Checkpoints PQ**: Cada acceso registra antes de descifrar una entrada `BLAKE3` + `Ed25519` en `audit-<fingerprint>.sqlite`, y ancla checkpoints híbridos `Ed25519 + ML-DSA-65` (NIST FIPS 204) cada 100 eventos o manualmente con `nexv audit checkpoint`.
- **Sincronización Zero-Knowledge y OIDC Policy Gate**: El relay `nexv serve` nunca ve DEKs ni secretos, valida commits e invitaciones con doble firma y verifica firmas JWT JWKS (`RS256`/`RS384`/`RS512`/`ES256`/`ES384` mediante `aws-lc-rs`) contra las políticas `iss`, `sub` y `aud`.

## Rendimiento Medido (`--release`, Apple Silicon `v1.1.0`)

- **Rendimiento del redactor (20 secretos en stream de 32 MiB)**: `1388,82 MB/s` (SLA `>= 500 MB/s`).
- **Latencia media local de `nexv run` (20 ejecuciones)**: `5,40 ms` (SLA `< 10 ms`).

---

## Instalación

### Homebrew (macOS & Linux)
```sh
brew install rfaturriza/tap/nexv
```

### Scoop y WinGet (Windows)
```powershell
scoop bucket add rfaturriza https://github.com/rfaturriza/scoop-bucket
scoop install nexv
# o
winget install rfaturriza.nexv
```

### Debian / Ubuntu y RHEL / Fedora
Descarga los paquetes `.deb` o `.rpm` en [GitHub Releases](https://github.com/rfaturriza/nexv-cli/releases).

### GitHub Actions y Compilación desde Fuente
```yaml
- uses: rfaturriza/nexv-cli/actions/setup-nexv@v1
```
```sh
cargo install --path crates/nexv-cli --locked
```

---

## Inicio Rápido y Comandos Principales

```sh
nexv init                        # Inicializa identidad en llavero del SO y nexv.toml
nexv import .env --shred         # Importa .env atómicamente, sobrescribe con ceros y borra origen
nexv set API_KEY                 # Guarda un secreto sin historial de shell (o --stdin)
nexv run -- cargo test           # Inyecta en memoria y redacta stdout/stderr
nexv agent guard --install       # Instala hooks para Claude, Codex, Cursor y Antigravity
nexv agent allow -- cargo test   # Aprueba un comando exacto para ejecución restringida
nexv audit verify                # Verifica toda la cadena y checkpoints PQ
nexv audit checkpoint            # Crea un anclaje híbrido Ed25519 + ML-DSA-65
nexv audit log --format jsonl    # Exporta en text, jsonl o sarif
nexv vault status                # Muestra alg_suite (v1 / v2-pq-hybrid) y miembros
nexv vault upgrade --pq          # Migra la bóveda v1 a v2-pq-hybrid sin recifrar ítems
```

| Grupo | Comandos |
| --- | --- |
| Identidad, Bóveda y PQ | `nexv init`, `nexv doctor`, `nexv device show`, `nexv device pair`, `nexv vault status`, `nexv vault upgrade --pq [--rotate-dek]`, `nexv vault compact`, `nexv recovery generate/restore` |
| Secretos | `nexv set`, `nexv get`, `nexv list`, `nexv rm`, `nexv import --shred` |
| Ejecución y Agentes | `nexv run -- <cmd>`, `nexv agent guard --install`, `nexv agent allow/deny` |
| Equipo y Sincronización | `nexv relay <status\|set\|clear>`, `nexv sync [--accept-remote]`, `nexv grant`, `nexv revoke`, `nexv members`, `nexv machine issue` |
| Relay y Servidor Linux | `nexv serve --data <dir>`, Linux `nexv unlock --ttl <seg>` / `nexv lock` |

## Relay Cloud Gratuito y CI/CD con OIDC Zero-Knowledge

> **Relay Zero-Knowledge Gratuito (`https://relay.rfaturriza.my.id`)**: El modo offline local sigue siendo el predeterminado. Activa la sincronización en Cloudflare Workers + Durable Objects SQLite (con WAF en el borde) ejecutando `nexv relay set --free` o pasando `--url https://relay.rfaturriza.my.id` (cuotas Free Tier: `120 req/min/IP`, paquetes `<= 4 MiB`, `250` commits/entorno compactables con `nexv vault compact`, `5 MiB`/entorno, `64` invitaciones/entorno y `100k req/día`).

```sh
nexv --env prod --url https://relay.rfaturriza.my.id machine issue gh-prod \
  --ttl 3600 \
  --oidc-issuer https://token.actions.githubusercontent.com \
  --oidc-subject "repo:rfaturriza/nexv-cli:environment:prod" \
  --oidc-audience "https://relay.rfaturriza.my.id" | gh secret set NEXV_MACHINE --env prod
```

También compatible con HashiCorp Vault (`NEXV_OIDC_VAULT_URL`), GitLab CI / Kubernetes (`NEXV_OIDC_TOKEN` / `NEXV_OIDC_TOKEN_FILE`), autohospedaje serverless en [`cloud/cf-relay/`](../../cloud/cf-relay/README.md) (`npx cf deploy`), [`Dockerfile`](../../Dockerfile), [`deploy/nexv-relay.service`](../../deploy/nexv-relay.service) y [`deploy/Caddyfile.example`](../../deploy/Caddyfile.example).

## Notas y Documentación Técnica

- Los secretos menores de `6` bytes no se redactan para evitar falsos positivos (se emite aviso por `stderr` al guardarlos).
- En sistemas Copy-on-Write (APFS/ZFS/Btrfs) o SSD, los bloques anteriores al `--shred` pueden persistir en instantáneas.
- Documentación completa en inglés: [`CLI-REFERENCE.md`](../CLI-REFERENCE.md), [`DEPLOYMENT-AND-CICD.md`](../DEPLOYMENT-AND-CICD.md), [`PRO-TIER-ARCHITECTURE.md`](../PRO-TIER-ARCHITECTURE.md), [`SECURITY-WHITEPAPER.md`](../SECURITY-WHITEPAPER.md) y [`SECURITY.md`](../../SECURITY.md).

## Licencia

Doble licencia [`MIT`](../../LICENSE-MIT) o [`Apache-2.0`](../../LICENSE-APACHE).
