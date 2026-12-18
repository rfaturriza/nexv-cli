# NEXV CLI

> 🌐 **言語**: [English](../../README.md) | [Bahasa Indonesia](README.id.md) | [简体中文](README.zh-CN.md) | [Español](README.es.md) | **日本語** | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Português (BR)](README.pt-BR.md) | [हिन्दी](README.hi.md) | [العربية](README.ar.md)

Rust 製のシングルバイナリ・ゼロナレッジシークレットマネージャー兼 AI コーディングエージェント向け認証情報ファイアウォールです。平文の `.env` ファイルを廃止し、実行時メモリ注入、OS キーリング保管、ロック済み物理メモリ（`mlock` / `VirtualLock` + `zeroize`）、リアルタイム出力リダクション、改ざん検知可能なローカル監査ログ、ゼロナレッジクラウド同期を提供します。

---

## セキュリティアーキテクチャ

```mermaid
flowchart LR
    Keyring["OS キーリング / Argon2id Headless"] -->|32B シード -> HKDF| Identity["Ed25519+X25519 & ML-DSA-65+ML-KEM-768"]
    Identity -->|v2-pq-hybrid / v1 復号| DEK["256-bit 環境別 DEK"]
    Vault["SQLite Vault (WAL, 0600)"] -->|AES-256-GCM + AAD| DEK
    DEK -->|LockedBuffer| Runner["nexv run スーパーバイザ"]
    Audit["BLAKE3 + Ed25519 + ML-DSA-65 チェックポイント"] -->|先にコミット必須| Runner
    Runner -->|マスク済み stdout/stderr| Terminal["開発者 / AI エージェント"]
    Identity -->|二重署名差分 + OIDC JWT| Relay["ゼロナレッジ中継サーバー nexv serve"]
```

## セキュリティ保証

- **リポジトリ内に平文 `.env` を残さない**: プロジェクトには `nexv.toml`（プロジェクトIDと必須変数名スキーマのみ）を配置し、暗号化データはプロジェクト外の `0700` 専用ディレクトリ（`NEXV_HOME` 等）に保存されます。
- **耐量子ハイブリッド暗号 & Crypto-Agility (`v2-pq-hybrid`)**: 新規環境では `X25519 + ML-KEM-768`（NIST FIPS 203）と `HKDF-SHA256` によるハイブリッド DEK ラッピングがデフォルトとなり、従来の `v1` Vault も後方互換性を維持したままシームレスに読み取れます。OS キーリングには 32 バイトのシードのみを保存し（Windows 資格情報マネージャーの上限 2,560 バイト未満）、秘密鍵は `LockedBuffer` 内で展開・使用後に即時 `zeroize` されます。`nexv vault upgrade --pq` で既存 Vault をインプレースアップグレード可能です。
- **メモリ保護 (`LockedBuffer`)**: 秘密情報と鍵はページ境界の匿名メモリに `mlock` / `VirtualLock` でロックされ、解放前に `zeroize` でゼロ消去されます。コアダンプも無効化されます（`RLIMIT_CORE = 0`、Linux `PR_SET_DUMPABLE = 0`、macOS Release ビルドで `PT_DENY_ATTACH`）。
- **AI エージェントファイアウォール**: 親プロセスツリーと環境変数を検査し、Claude Code、Codex CLI、Cursor、Windsurf、Antigravity、MCP ランナーを検出すると `nexv get` / `recovery` / `revoke` を自動拒否し、`nexv agent allow -- <cmd>` で許可したコマンドのみ `nexv run` で実行できます。
- **チャンク境界を跨ぐストリーミングマスク**: リテラルプリフィルタ無効の `aho-corasick` 高密度 DFA とスライディングホールドバックウィンドウにより、生値・Base64（標準/URLセーフ、パディング有無）・URL エンコード表現（`6` バイト以上）を `<redacted:KEY_NAME>` へ置換します。
- **改ざん検知ローカル監査 + ハイブリッド PQ チェックポイント**: 操作前の `BLAKE3` + `Ed25519` 先行記録に加え、100 イベントごとおよび `nexv audit checkpoint` で `Ed25519 + ML-DSA-65`（NIST FIPS 204）二重署名チェックポイントを記録します。
- **ゼロナレッジ同期 & OIDC ポリシーゲート**: 中継サーバー（`nexv serve`）は DEK や平文を一切保持せず、二重署名 Commit/ペアリング招待および `aws-lc-rs` による JWKS 署名（`RS256`/`RS384`/`RS512`/`ES256`/`ES384`）と `iss` / `sub` / `aud` クレームを検証します。

## 実測パフォーマンス (`--release`, Apple Silicon `v1.1.0`)

- **ストリームリダクション速度 (32 MiB / 20 シークレット)**: `1388.82 MB/s`（SLA `>= 500 MB/s` 達成）
- **ローカル `nexv run` 平均オーバーヘッド (20 回平均)**: `5.40 ms`（SLA `< 10 ms` 達成）

---

## インストール

```sh
# Homebrew (macOS & Linux)
brew install rfaturriza/tap/nexv
```
```powershell
# Scoop / WinGet (Windows)
scoop bucket add rfaturriza https://github.com/rfaturriza/scoop-bucket && scoop install nexv
winget install rfaturriza.nexv
```
Debian / Ubuntu (`.deb`) や RHEL / Fedora (`.rpm`) は [GitHub Releases](https://github.com/rfaturriza/nexv-cli/releases) から取得できます。GitHub Actions では `rfaturriza/nexv-cli/actions/setup-nexv@v1` を利用できます。

---

## クイックスタート & 主要コマンド

```sh
nexv init                        # OS キーリング初期化 & nexv.toml 作成
nexv import .env --shred         # .env を安全に取り込みゼロ上書き後に削除
nexv set API_KEY                 # シェル履歴に残さずシークレットを登録 (--stdin 対応)
nexv run -- cargo test           # 子プロセスへメモリ注入し出力をリアルタイムマスク
nexv agent guard --install       # Claude/Codex/Cursor/Antigravity 用フックを導入
nexv agent allow -- cargo test   # エージェント実行可能なコマンドを許可登録
nexv audit verify                # 監査チェーンとハイブリッド PQ チェックポイントを検証
nexv audit checkpoint            # Ed25519 + ML-DSA-65 チェックポイントを明示追加
nexv vault status                # alg_suite (v1 / v2-pq-hybrid) とメンバー鍵状態を確認
nexv vault upgrade --pq          # 既存 v1 Vault をアイテム再暗号化なしで v2-pq-hybrid へ移行
```

| カテゴリ | 主なコマンド |
| --- | --- |
| 初期化・移行・復旧 | `nexv init`, `nexv doctor`, `nexv device show`, `nexv device pair`, `nexv vault status`, `nexv vault upgrade --pq [--rotate-dek]`, `nexv vault compact`, `nexv recovery generate/restore` |
| シークレット管理 | `nexv set`, `nexv get`, `nexv list`, `nexv rm`, `nexv import --shred` |
| 実行・エージェント制御 | `nexv run -- <cmd>`, `nexv agent guard --install`, `nexv agent allow/deny` |
| 監査ログ | `nexv audit verify`, `nexv audit checkpoint`, `nexv audit log --format <text\|jsonl\|sarif>` |
| チーム同期・CI/CD | `nexv relay <status\|set\|clear>`, `nexv sync`, `nexv grant`, `nexv revoke`, `nexv members`, `nexv machine issue` |
| 中継サーバー・Linux | `nexv serve --data <dir>`, `nexv unlock --ttl <秒>` / `nexv lock` |

## 無料クラウド中継 & セルフホスト (`v1.2.0`)

既定では完全にローカルオフラインで動作します。クラウド同期を使いたい場合は `nexv relay set --free`（または `--url https://relay.rfaturriza.my.id` / `NEXV_SYNC_URL`）で Cloudflare Workers + Durable Objects (SQLite) 製ゼロ知識リレーを任意で有効化できます（Edge WAF 保護付き Free 枠：`120 req/分/IP`、最大パケット `4 MiB`、環境あたり `250` コミット=`nexv vault compact` で 1 チェックポイントへ圧縮可能、`5 MiB`/環境、`64` 招待/環境、`100k req/日`）。セルフホストは [`cloud/cf-relay/`](../../cloud/cf-relay/README.md) (`npx cf deploy`) または `nexv serve` を利用できます。

## 運用上の注意点と英語詳細ドキュメント

- `6` バイト未満の値は誤検知を防ぐためリダクション対象外となり、`set`/`import` 時に `stderr` に警告が出ます。
- APFS/ZFS/Btrfs のスナップショットや SSD ウェアレベリングにより、`--shred` 前のブロックがストレージ上に残る場合があります。
- 詳細リファレンス: [`CLI-REFERENCE.md`](../CLI-REFERENCE.md) / [`DEPLOYMENT-AND-CICD.md`](../DEPLOYMENT-AND-CICD.md) / [`PRO-TIER-ARCHITECTURE.md`](../PRO-TIER-ARCHITECTURE.md) / [`SECURITY-WHITEPAPER.md`](../SECURITY-WHITEPAPER.md) / [`SECURITY.md`](../../SECURITY.md)

## ライセンス

[`MIT`](../../LICENSE-MIT) または [`Apache-2.0`](../../LICENSE-APACHE) デュアルライセンス。
