# NEXV CLI

> 🌐 **Bahasa**: [English](../../README.md) | **Bahasa Indonesia** | [简体中文](README.zh-CN.md) | [Español](README.es.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Português (BR)](README.pt-BR.md) | [हिन्दी](README.hi.md) | [العربية](README.ar.md)

Manajer secret single-binary dan firewall kredensial untuk AI coding agent yang ditulis dalam Rust. NEXV menghilangkan file `.env` plaintext dengan injeksi memori saat runtime, penyimpanan kunci di OS Keyring bawaan, memori RAM terkunci (`mlock` / `VirtualLock` + `zeroize`), penyensoran output stream real-time, audit log lokal anti-manipulasi (tamper-evident), serta sinkronisasi relay berarsitektur zero-knowledge.

---

## Arsitektur Keamanan

```mermaid
flowchart LR
    Keyring["OS Keyring / Argon2id Headless"] -->|Seed 32B -> HKDF| Identity["Ed25519+X25519 & ML-DSA-65+ML-KEM-768"]
    Identity -->|Unwrap v2-pq-hybrid / v1| DEK["DEK Environment 256-bit"]
    Vault["Vault SQLite (WAL, 0600)"] -->|AES-256-GCM + AAD| DEK
    DEK -->|LockedBuffer| Runner["Supervisor nexv run"]
    Audit["Log Audit BLAKE3 + Ed25519 + ML-DSA-65"] -->|Wajib Commit Dulu| Runner
    Runner -->|stdout/stderr Tersensor| Terminal["Developer / AI Agent"]
    Identity -->|Delta Tanda Tangan Ganda + JWT| Relay["Relay Zero-Knowledge nexv serve"]
```

## Jaminan Keamanan Utama

- **Nol file `.env` plaintext di repositori**: Folder proyek hanya berisi `nexv.toml` (identitas proyek dan skema nama variabel). Data terenkripsi disimpan terpisah di direktori privat `0700` (`NEXV_HOME` atau direktori data lokal OS).
- **Enkripsi Hybrid Post-Quantum & Crypto-Agility (`v2-pq-hybrid`)**: Environment baru secara default membungkus DEK memakai kombinasi `X25519 + ML-KEM-768` (NIST FIPS 203) via `HKDF-SHA256` dengan pengikatan transkrip penuh (`alg_suite`), sambil tetap kompatibel penuh dengan vault klasik `v1`. Seed 32-byte di OS Keyring diekspansi deterministik di memori terkunci (`LockedBuffer`) sehingga tetap jauh di bawah batas 2.560 byte Windows Credential Manager. Vault lama dapat ditingkatkan di tempat via `nexv vault upgrade --pq`.
- **Hardening Memori (`LockedBuffer`)**: Seluruh seed, DEK, kunci privat PQC, dan nilai secret dibungkus dalam halaman memori page-aligned (`mlock` di Unix, `VirtualLock` di Windows) serta ditimpa `0x00` dengan `zeroize` sebelum dilepas. Core dump dimatikan (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0` di Linux, dan `PT_DENY_ATTACH` pada rilis macOS).
- **Firewall & Hook AI Coding Agent**: Inspeksi parent PID dan variabel lingkungan mendeteksi Claude Code, Codex CLI, Cursor, Windsurf, Antigravity, serta MCP runner. Sesi agen dibatasi hanya ke `nexv list`, `nexv audit`, `nexv vault status`, `nexv device show`, dan `nexv run` untuk perintah yang diizinkan eksplisit via `nexv agent allow -- <perintah>`.
- **Penyensoran Streaming Lintas Batas Chunk**: Mesin DFA `aho-corasick` (`prefilter(false)`) dengan sliding holdback window mengganti secret (`>= 6` byte) dalam bentuk mentah, Base64 standar/URL-safe (padded & unpadded), maupun URL-encoded menjadi `<redacted:NAMA_KEY>`, bahkan bila terpotong di batas 1 byte.
- **Audit Log Anti-Manipulasi + Checkpoint Hybrid**: Setiap operasi menulis entri berantai `BLAKE3` + tanda tangan `Ed25519` ke `audit-<fingerprint>.sqlite` sebelum dekripsi berjalan, ditambah blok jangkar bertanda tangan ganda `Ed25519 + ML-DSA-65` (NIST FIPS 204) secara otomatis tiap 100 entri atau manual via `nexv audit checkpoint`.
- **Zero-Knowledge Cloud Sync & OIDC Policy Gate**: Server relay (`nexv serve`) tidak pernah menerima DEK atau plaintext, memverifikasi commit & undangan pairing bertanda tangan ganda (`Ed25519 + ML-DSA-65`), serta mengunci identitas CI ke klaim `iss`, `sub`, dan `aud` OIDC (JWKS `RS256`/`RS384`/`RS512`/`ES256`/`ES384` via `aws-lc-rs`).

## Performa Terukur (`--release`, `v1.1.0`)

Diukur pada Apple Silicon (macOS):

- **Throughput redactor streaming (20 secret × 32 byte di stream 32 MiB)**: `1.388,82 MB/detik` (melampaui SLA `>= 500 MB/detik`).
- **Overhead eksekusi lokal `nexv run` (rata-rata 20 eksekusi)**: `5,40 ms` (di bawah SLA `< 10 ms`).

---

## Instalasi

### Homebrew (macOS & Linux)
```sh
brew install rfaturriza/tap/nexv
```

### Scoop & WinGet (Windows)
```powershell
scoop bucket add rfaturriza https://github.com/rfaturriza/scoop-bucket
scoop install nexv
# atau
winget install rfaturriza.nexv
```

### Debian / Ubuntu & RHEL / Fedora
Unduh paket `.deb` atau `.rpm` dari [GitHub Releases](https://github.com/rfaturriza/nexv-cli/releases).

### GitHub Actions
```yaml
- uses: rfaturriza/nexv-cli/actions/setup-nexv@v1
```

### Kompilasi dari Sumber
```sh
cargo install --path crates/nexv-cli --locked
```

---

## Panduan Cepat (Quickstart)

```sh
# 1. Inisialisasi identitas perangkat di OS Keyring & buat nexv.toml
nexv init

# 2. Impor .env lama, kunci skema, lalu timpa & hapus file plaintext
nexv import .env --shred

# 3. Simpan secret secara interaktif (tanpa masuk shell history) atau via --stdin
nexv set API_KEY

# 4. Jalankan perintah dengan injeksi memori & redaksi output real-time
nexv run -- cargo test

# 5. Pasang hook penjaga AI agent dan izinkan perintah aman tertentu
nexv agent guard --install
nexv agent allow -- cargo test

# 6. Verifikasi integritas rantai audit, buat checkpoint PQ, & ekspor log
nexv audit verify
nexv audit checkpoint
nexv audit log --format jsonl

# 7. Cek status kriptografi vault atau tingkatkan vault v1 ke v2-pq-hybrid
nexv vault status
nexv vault upgrade --pq
```

## Ringkasan Perintah CLI

| Perintah | Fungsi |
| --- | --- |
| `nexv init` | Membuat identitas perangkat & environment terenkripsi lokal (`--env`, `--headless`) |
| `nexv set <NAMA> [--stdin]` | Menyimpan secret via prompt tersembunyi atau satu baris stdin |
| `nexv get <NAMA>` | Membaca nilai secret (khusus manusia `Admin`/`Viewer`, ditolak untuk agen AI) |
| `nexv list` / `nexv rm <NAMA>` | Melihat daftar nama/versi secret atau menghapus variabel |
| `nexv import [FILE] --shred` | Mengimpor `.env` secara atomik lalu menimpa & menghapus file sumber |
| `nexv run -- <CMD...>` | Menyuntikkan secret ke memori child process & menyensor `stdout`/`stderr` |
| `nexv agent guard --install` | Memasang hook fail-closed untuk Claude Code, Codex, Cursor, & Antigravity |
| `nexv agent allow/deny -- <CMD>` | Mengelola whitelist digest `argv` perintah yang boleh dijalankan agen AI |
| `nexv audit verify` / `checkpoint` / `log` | Memverifikasi rantai BLAKE3+Ed25519+ML-DSA-65, membuat checkpoint hybrid PQ, & mengekspor log |
| `nexv doctor` | Memeriksa keyring, rantai audit, hook AI agent, status vault PQ, & kesehatan relay |
| `nexv relay <status\|set\|clear>` | Mengatur `sync_url` opt-in di `nexv.toml` (`--free` untuk `relay.rfaturriza.my.id`) |
| `nexv vault status` / `upgrade --pq` / `compact` | Cek `alg_suite`, upgrade DEK ke `v2-pq-hybrid`, & padatkan riwayat relay ke 1 checkpoint |
| `nexv recovery generate/restore` | Membuat atau memulihkan backup offline terenkripsi Argon2id |
| `nexv device show` / `pair` | Menampilkan fingerprint hybrid perangkat atau pairing hybrid X25519+ML-KEM-768 via kode 10 menit |
| `nexv grant` / `revoke` / `members` | Mengelola anggota tim (`admin`/`viewer`/`injector`) & merotasi DEK saat revoke |
| `nexv sync [--accept-remote]` | Sinkronisasi delta terenkripsi & bertanda tangan dengan relay |
| `nexv machine issue <NAMA>` | Menerbitkan seed mesin CI bertimestamp (`--ttl`) dengan opsional OIDC policy |
| `nexv serve --data <DIR>` | Menjalankan relay sinkronisasi multi-thread dengan `/healthz` & rate limiting |
| `nexv unlock` / `lock` *(Linux)* | Cache sesi `linux-keyutils` berbatas TTL (`1..=3600` detik) untuk server headless |

## Sinkronisasi Tim, Cloud Free Tier, CI/CD OIDC & Relay Mandiri

> **Relay Zero-Knowledge Gratis (`https://relay.rfaturriza.my.id`)**: Mode offline lokal tetap menjadi default. Jika ingin sinkronisasi multi-perangkat tanpa menyiapkan server, aktifkan secara opt-in via `nexv relay set --free` atau `--url https://relay.rfaturriza.my.id` (berjalan di Cloudflare Workers + Durable Objects SQLite dengan WAF edge; batas Free Tier: `120 req/menit/IP`, paket maks `4 MiB`, `250` commit/env via `nexv vault compact`, `5 MiB`/env, `64` undangan/env, `100k req/hari`).

```sh
# Terbitkan mesin CI yang terkunci ke klaim OIDC GitHub Actions
nexv --env prod --url https://relay.rfaturriza.my.id machine issue gh-prod \
  --ttl 3600 \
  --oidc-issuer https://token.actions.githubusercontent.com \
  --oidc-subject "repo:rfaturriza/nexv-cli:environment:prod" \
  --oidc-audience "https://relay.rfaturriza.my.id" | gh secret set NEXV_MACHINE --env prod
```

```yaml
permissions:
  contents: read
  id-token: write
steps:
  - uses: actions/checkout@v4
  - uses: rfaturriza/nexv-cli/actions/setup-nexv@v1
  - run: nexv --env prod run -- ./deploy.sh
    env:
      NEXV_MACHINE: ${{ secrets.NEXV_MACHINE }}
      NEXV_SYNC_URL: https://relay.rfaturriza.my.id
      NEXV_OIDC_AUDIENCE: https://relay.rfaturriza.my.id
```

Mendukung juga autentikasi JWT HashiCorp Vault (`NEXV_OIDC_VAULT_URL`, `NEXV_OIDC_ROLE`, `NEXV_OIDC_PATH`), GitLab CI / Kubernetes (`NEXV_OIDC_TOKEN` / `NEXV_OIDC_TOKEN_FILE`), serta self-hosting relay via [`cloud/cf-relay/`](../../cloud/cf-relay/README.md) (`npx cf deploy`), [`Dockerfile`](../../Dockerfile), [`deploy/nexv-relay.service`](../../deploy/nexv-relay.service), dan [`deploy/Caddyfile.example`](../../deploy/Caddyfile.example).

## Catatan Operasional & Referensi Lanjutan

- **Secret `< 6` byte**: Demi menghindari false positive pada nilai pendek seperti `true` atau nomor port, `Redactor` tidak menyensor nilai di bawah 6 byte (peringatan dicetak ke `stderr` saat `set`/`import`).
- **Filesystem Copy-on-Write / SSD**: `nexv import --shred` menimpa blok file dengan nol sebelum menghapus, namun snapshot APFS/ZFS/Btrfs atau wear-leveling SSD dapat menyimpan salinan lama.
- **Dokumentasi Lengkap (Bahasa Inggris)**:
  - [Referensi Lengkap CLI & Env (`CLI-REFERENCE.md`)](../CLI-REFERENCE.md)
  - [Panduan Deployment & CI/CD (`DEPLOYMENT-AND-CICD.md`)](../DEPLOYMENT-AND-CICD.md)
  - [Arsitektur Pro Tier Zero-Knowledge (`PRO-TIER-ARCHITECTURE.md`)](../PRO-TIER-ARCHITECTURE.md)
  - [Whitepaper Kriptografi & Arsitektur (`SECURITY-WHITEPAPER.md`)](../SECURITY-WHITEPAPER.md)
  - [Kebijakan Keamanan (`SECURITY.md`)](../../SECURITY.md)

## Lisensi

Lisensi ganda [`MIT`](../../LICENSE-MIT) atau [`Apache-2.0`](../../LICENSE-APACHE).
