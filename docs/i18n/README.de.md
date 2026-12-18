# NEXV CLI

> 🌐 **Sprachen**: [English](../../README.md) | [Bahasa Indonesia](README.id.md) | [简体中文](README.zh-CN.md) | [Español](README.es.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | **Deutsch** | [Português (BR)](README.pt-BR.md) | [हिन्दी](README.hi.md) | [العربية](README.ar.md)

Einzelbinär-Secret-Manager und Credential-Firewall für KI-Coding-Agenten in Rust. NEXV ersetzt unverschlüsselte `.env`-Dateien durch Laufzeit-Speicherinjektion, Betriebssystem-Keyring-Verwahrung, gesperrten RAM (`mlock` / `VirtualLock` + `zeroize`), Echtzeit-Stream-Maskierung, manipulationssicheres lokales Audit-Log und Zero-Knowledge-Relay-Synchronisation.

---

## Sicherheitsarchitektur

```mermaid
flowchart LR
    Keyring["OS-Keyring / Argon2id Headless"] -->|32B Seed -> HKDF| Identity["Ed25519+X25519 & ML-DSA-65+ML-KEM-768"]
    Identity -->|v2-pq-hybrid / v1| DEK["256-Bit Umgebungs-DEK"]
    Vault["SQLite-Vault (WAL, 0600)"] -->|AES-256-GCM + AAD| DEK
    DEK -->|LockedBuffer| Runner["nexv run Supervisor"]
    Audit["BLAKE3 + Ed25519 + ML-DSA-65 Checkpoints"] -->|Vorab-Commit Pflicht| Runner
    Runner -->|Maskiertes stdout/stderr| Terminal["Entwickler / KI-Agent"]
    Identity -->|Doppelt signierte Deltas + JWT| Relay["Zero-Knowledge-Relay nexv serve"]
```

## Sicherheitsgarantien

- **Keine Klartext-`.env` im Repository**: Im Projektordner liegt nur `nexv.toml` (Projekt-ID und erforderliche Variablennamen). Verschlüsselte Vaults und Audit-Datenbanken liegen außerhalb im `0700`-Verzeichnis (`NEXV_HOME`).
- **Post-Quanten-Hybridverschlüsselung & Krypto-Agilität (`v2-pq-hybrid`)**: Neue Umgebungen nutzen standardmäßig `X25519 + ML-KEM-768` (NIST FIPS 203) über `HKDF-SHA256` mit vollständiger Transkript-Bindung und bleiben vollständig abwärtskompatibel zu klassischen `v1`-Vaults. Der OS-Keyring speichert nur den 32-Byte-Seed (weit unter Windows' 2.560-Byte-Limit) und expandiert PQC-Schlüssel erst im gesperrten RAM (`LockedBuffer`) mit sofortigem `zeroize`. Migration vor Ort per `nexv vault upgrade --pq`.
- **Gehärteter Speicher (`LockedBuffer`)**: Schlüssel und Secrets liegen in seitengebundenem, nicht auslagerbarem Speicher (`mlock` / `VirtualLock`) und werden vor der Freigabe per `zeroize` überschrieben. Core-Dumps sind deaktiviert (`RLIMIT_CORE = 0`, Linux `PR_SET_DUMPABLE = 0`, macOS Release-Builds `PT_DENY_ATTACH`).
- **KI-Agenten-Firewall**: Prozessbaum- und Umgebungsprüfung erkennt Claude Code, Codex CLI, Cursor, Windsurf, Antigravity und MCP-Runner. Eingeschränkte Sitzungen blockieren `nexv get` / `recovery` / `revoke` und erlauben bei `nexv run` ausschließlich per `nexv agent allow -- <cmd>` freigegebene Befehle.
- **Chunk-übergreifende Stream-Redaktion**: Ein dichter `aho-corasick`-DFA (`prefilter(false)`) mit Sliding-Holdback-Fenster ersetzt Klartext-, Base64- (Standard/URL-safe, mit/ohne Padding) und URL-kodierte Secrets (`>= 6` Bytes) durch `<redacted:KEY_NAME>`.
- **Manipulationssicheres lokales Audit + PQ-Checkpoints**: Jeder Zugriff schreibt vor der Entschlüsselung einen `BLAKE3` + `Ed25519`-Eintrag in `audit-<fingerprint>.sqlite` und verankert alle 100 Ereignisse oder per `nexv audit checkpoint` doppelt signierte `Ed25519 + ML-DSA-65`-Checkpoints (NIST FIPS 204).
- **Zero-Knowledge-Sync & OIDC Policy Gate**: Das Relay (`nexv serve`) kennt weder DEKs noch Klartexte, prüft doppelt signierte Commits/Einladungen sowie JWKS-Signaturen (`RS256`/`RS384`/`RS512`/`ES256`/`ES384` über `aws-lc-rs`) gegen gebundene `iss`/`sub`/`aud`-Claims.

## Gemessene Release-Performance (`--release`, Apple Silicon `v1.1.0`)

- **Redactor-Durchsatz (32 MiB Stream / 20 Secrets)**: `1388,82 MB/s` (SLA `>= 500 MB/s`).
- **Lokaler `nexv run`-Overhead (Mittelwert über 20 Läufe)**: `5,40 ms` (SLA `< 10 ms`).

---

## Installation & Schnellstart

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
nexv init                        # OS-Keyring & nexv.toml initialisieren
nexv import .env --shred         # .env importieren, mit Nullen überschreiben & löschen
nexv set API_KEY                 # Secret ohne Shell-Verlauf speichern (--stdin möglich)
nexv run -- cargo test           # Speicherinjektion & Live-Redaktion von stdout/stderr
nexv agent guard --install       # Hooks für Claude, Codex, Cursor & Antigravity installieren
nexv agent allow -- cargo test   # Sicheren Befehl für Agenten freigeben
nexv audit verify                # Audit-Kette und PQ-Checkpoints verifizieren
nexv audit checkpoint            # Hybriden Ed25519 + ML-DSA-65-Checkpoint schreiben
nexv vault status                # alg_suite (v1 / v2-pq-hybrid) & Mitglieder prüfen
nexv vault upgrade --pq          # Bestehenden v1-Vault ohne Neucodierung auf v2-pq-hybrid heben
```

| Bereich | Wichtige Befehle |
| --- | --- |
| Initialisierung, PQ & Geräte | `nexv init`, `nexv doctor`, `nexv device show`, `nexv device pair`, `nexv vault status`, `nexv vault upgrade --pq [--rotate-dek]`, `nexv vault compact`, `nexv recovery generate/restore` |
| Secrets | `nexv set`, `nexv get`, `nexv list`, `nexv rm`, `nexv import --shred` |
| Ausführung & Agenten | `nexv run -- <cmd>`, `nexv agent guard --install`, `nexv agent allow/deny` |
| Audit & Team | `nexv audit verify/checkpoint/log`, `nexv relay <status\|set\|clear>`, `nexv sync`, `nexv grant`, `nexv revoke`, `nexv members`, `nexv machine issue` |
| Relay & Linux | `nexv serve --data <dir>`, `nexv unlock --ttl <sek>` / `nexv lock` |

## Kostenloses Cloud-Relay & Self-Hosting (`v1.2.0`)

Der lokale Offline-Modus bleibt Standard. Optional synchronisiert `nexv relay set --free` (bzw. `--url https://relay.rfaturriza.my.id`) über das gehostete Zero-Knowledge-Relay auf Cloudflare Workers + Durable Objects (SQLite) samt Edge-WAF (`120 Req/Min/IP`, `4 MiB` Paketlimit, `250` Commits/Env — per `nexv vault compact` auf 1 Checkpoint komprimierbar, `5 MiB`/Env, `64` Einladungen/Env, `100k Req/Tag`). Self-Hosting via [`cloud/cf-relay/`](../../cloud/cf-relay/README.md) (`npx cf deploy`) oder `nexv serve`.

## Hinweise & Weiterführende Dokumentation (Englisch)

- Werte unter `6` Bytes werden zur Vermeidung von Fehlalarmen nicht maskiert (`stderr`-Warnung bei `set`/`import`).
- Copy-on-Write-Dateisysteme (APFS/ZFS/Btrfs) und SSDs können alte Blöcke trotz `--shred` in Snapshots behalten.
- Vollständige Referenzen: [`CLI-REFERENCE.md`](../CLI-REFERENCE.md) · [`DEPLOYMENT-AND-CICD.md`](../DEPLOYMENT-AND-CICD.md) · [`PRO-TIER-ARCHITECTURE.md`](../PRO-TIER-ARCHITECTURE.md) · [`SECURITY-WHITEPAPER.md`](../SECURITY-WHITEPAPER.md) · [`SECURITY.md`](../../SECURITY.md)

## Lizenz

Doppellizenz [`MIT`](../../LICENSE-MIT) oder [`Apache-2.0`](../../LICENSE-APACHE).
