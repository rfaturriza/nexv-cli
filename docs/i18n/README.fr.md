# NEXV CLI

> 🌐 **Langues** : [English](../../README.md) | [Bahasa Indonesia](README.id.md) | [简体中文](README.zh-CN.md) | [Español](README.es.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | **Français** | [Deutsch](README.de.md) | [Português (BR)](README.pt-BR.md) | [हिन्दी](README.hi.md) | [العربية](README.ar.md)

Gestionnaire de secrets en binaire unique et pare-feu de justificatifs pour agents de code IA, écrit en Rust. NEXV remplace les fichiers `.env` en clair par l'injection mémoire à l'exécution, la garde dans le trousseau du système d'exploitation, des pages mémoire verrouillées (`mlock` / `VirtualLock` + `zeroize`), le masquage en continu des sorties terminal, un journal d'audit local infalsifiable et une synchronisation zero-knowledge.

---

## Architecture de Sécurité

```mermaid
flowchart LR
    Keyring["Trousseau OS / Argon2id Headless"] -->|Graine 32 o| Identity["Identité Ed25519 + X25519"]
    Identity -->|Déchiffrement HPKE| DEK["DEK d'Environnement 256 bits"]
    Vault["Coffre SQLite (WAL, 0600)"] -->|AES-256-GCM + AAD| DEK
    DEK -->|LockedBuffer| Runner["Superviseur nexv run"]
    Audit["Journal BLAKE3 + Ed25519 (Write-Ahead)"] -->|Validation préalable requise| Runner
    Runner -->|stdout/stderr masqués| Terminal["Développeur / Agent IA"]
    Identity -->|Deltas chiffrés + JWT OIDC| Relay["Relais Zero-Knowledge nexv serve"]
```

## Garanties de Sécurité

- **Zéro `.env` en clair dans le dépôt** : Seul `nexv.toml` (identifiant de projet et schéma des noms requis) réside dans le projet. Les coffres chiffrés et journaux restent isolés dans un répertoire `0700` (`NEXV_HOME`).
- **Mémoire durcie (`LockedBuffer`)** : Les clés et secrets résident dans des pages anonymes verrouillées (`mlock` / `VirtualLock`) et effacées par `zeroize` avant libération. Les core dumps sont désactivés (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0` sous Linux, `PT_DENY_ATTACH` en release macOS).
- **Pare-feu Agent IA** : L'inspection de l'arbre des processus et des variables d'environnement détecte Claude Code, Codex CLI, Cursor, Windsurf, Antigravity et les runners MCP. Les sessions restreintes bloquent `nexv get` / `recovery` / `revoke` et n'autorisent via `nexv run` que les commandes explicitement approuvées par `nexv agent allow -- <cmd>`.
- **Masquage en streaming multi-tronçons** : Un automate DFA `aho-corasick` (`prefilter(false)`) à fenêtre glissante remplace les secrets (`>= 6` octets) bruts, Base64 (standard/URL-safe, avec/sans padding) et encodés en pourcentage par `<redacted:NOM_CLE>`, même coupés à 1 octet près.
- **Audit local inviolable** : Chaque opération inscrit au préalable une entrée chaînée `BLAKE3` + signée `Ed25519` dans `audit-<fingerprint>.sqlite`.
- **Synchronisation Zero-Knowledge & OIDC Policy Gate** : Le relais `nexv serve` ne détient jamais de DEK ni de texte en clair et vérifie les JWT OIDC (`RS256`/`RS384`/`RS512`/`ES256`/`ES384` via `aws-lc-rs`) face aux politiques `iss`, `sub` et `aud`.

## Performances Mesurées (`--release`)

- **Binaire statique unique** : ~6,5 Mio (`6 810 272` octets, build release macOS).
- **Débit du moteur de masquage (32 Mio / 20 secrets)** : `651,43–1 181,39 Mo/s` (objectif SLA `>= 500 Mo/s`).
- **Surcoût moyen local `nexv run` (20 exécutions)** : `4,28–4,70 ms` (objectif SLA `< 10 ms`).

---

## Installation & Démarrage Rapide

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
nexv init                        # Initialise le trousseau OS et nexv.toml
nexv import .env --shred         # Importe .env, écrase à zéro puis supprime la source
nexv set API_KEY                 # Enregistre un secret sans historique shell (--stdin possible)
nexv run -- cargo test           # Injecte en mémoire et masque stdout/stderr
nexv agent guard --install       # Installe les hooks Claude, Codex, Cursor et Antigravity
nexv agent allow -- cargo test   # Approuve une commande exacte pour exécution par agent
nexv audit verify                # Vérifie l'intégrité complète de la chaîne BLAKE3 + Ed25519
```

| Catégorie | Commandes clés |
| --- | --- |
| Initialisation & Appareils | `nexv init`, `nexv device show`, `nexv device pair`, `nexv recovery generate/restore` |
| Secrets | `nexv set`, `nexv get`, `nexv list`, `nexv rm`, `nexv import --shred` |
| Exécution & Agents | `nexv run -- <cmd>`, `nexv agent guard --install`, `nexv agent allow/deny` |
| Audit & Équipe | `nexv audit verify/log`, `nexv sync`, `nexv grant`, `nexv revoke`, `nexv members`, `nexv machine issue` |
| Relais & Linux Headless | `nexv serve --data <dir>`, `nexv unlock --ttl <sec>` / `nexv lock` |

## Précautions & Références Complètes (en anglais)

- Les valeurs de moins de `6` octets ne sont pas masquées (avertissement sur `stderr` lors du `set`/`import`).
- Les instantanés Copy-on-Write (APFS/ZFS/Btrfs) et les SSD peuvent conserver d'anciens blocs après `--shred`.
- Documentation complète : [`CLI-REFERENCE.md`](../CLI-REFERENCE.md) · [`DEPLOYMENT-AND-CICD.md`](../DEPLOYMENT-AND-CICD.md) · [`SECURITY-WHITEPAPER.md`](../SECURITY-WHITEPAPER.md) · [`SECURITY.md`](../../SECURITY.md)

## Licence

Double licence [`MIT`](../../LICENSE-MIT) ou [`Apache-2.0`](../../LICENSE-APACHE).
