# NEXV CLI

> 🌐 **语言**: [English](../../README.md) | [Bahasa Indonesia](README.id.md) | **简体中文** | [Español](README.es.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Português (BR)](README.pt-BR.md) | [हिन्दी](README.hi.md) | [العربية](README.ar.md)

基于 Rust 编写的单二进制零知识密钥管理器与 AI 编程代理凭证防火墙。NEXV 使用运行时内存注入取代明文 `.env` 文件，结合操作系统原生钥匙串托管、锁页内存（`mlock` / `VirtualLock` + `zeroize`）、实时流式输出脱敏、防篡改本地审计日志以及零知识云端中继同步。

---

## 安全架构

```mermaid
flowchart LR
    Keyring["OS 钥匙串 / Argon2id 无头设备"] -->|32B Seed -> HKDF| Identity["Ed25519+X25519 & ML-DSA-65+ML-KEM-768"]
    Identity -->|v2-pq-hybrid / v1 解包| DEK["256位 环境 DEK"]
    Vault["SQLite 密钥库 (WAL, 0600)"] -->|AES-256-GCM + AAD| DEK
    DEK -->|LockedBuffer| Runner["nexv run 进程监控器"]
    Audit["BLAKE3 + Ed25519 + ML-DSA-65 检查点"] -->|必须先提交| Runner
    Runner -->|脱敏后的 stdout/stderr| Terminal["开发者 / AI 代理"]
    Identity -->|双签名增量 + OIDC JWT| Relay["零知识同步中继 nexv serve"]
```

## 核心安全保障

- **仓库中零明文 `.env`**：项目目录仅保存 `nexv.toml`（项目标识与环境变量名称契约）。所有加密数据存储在项目外部权限为 `0700` 的私有目录（`NEXV_HOME` 或系统本地应用数据目录）。
- **后量子混合信封与加密敏捷性（`v2-pq-hybrid`）**：新环境默认使用 `X25519 + ML-KEM-768`（NIST FIPS 203）结合 `HKDF-SHA256` 封装 DEK 并绑定完整上下文摘要，同时完全向后兼容经典 `v1` 仓库。钥匙串仅存储 32 字节主种子（远低于 Windows 凭据管理器 2,560 字节上限），并在锁定内存中按需扩展并即时 `zeroize`。可通过 `nexv vault upgrade --pq` 原地升级现有 `v1` 仓库。
- **强隔离内存（`LockedBuffer`）**：所有种子、密钥和明文值均分配在页对齐匿名映射中（Unix `mlock` / Windows `VirtualLock`），释放前使用 `zeroize` 擦除，并禁用核心转储（`RLIMIT_CORE = 0`、Linux `PR_SET_DUMPABLE = 0`、macOS Release 构建启用 `PT_DENY_ATTACH`）。
- **AI 编程代理防火墙**：通过检查父进程树与环境标记自动识别 Claude Code、Codex CLI、Cursor、Windsurf、Antigravity 及 MCP Runner。受限会话仅允许 `nexv list`、`nexv audit`、`nexv vault status`、`nexv device show` 以及经 `nexv agent allow -- <cmd>` 明确授权的 `nexv run` 命令。
- **跨分块边界流式脱敏**：基于禁用字面量预过滤的 `aho-corasick` 稠密 DFA 与滑动保留窗口，将输出中的原始密钥、标准/URL 安全 Base64（含与不含填充）以及 URL 百分号编码变体（`>= 6` 字节）实时替换为 `<redacted:KEY_NAME>`，即使密钥跨越 1 字节读取边界也绝不泄露。
- **防篡改本地审计链 + 混合 PQ 检查点**：强制执行预写审计策略，写入 `BLAKE3` 哈希链和 `Ed25519` 签名事件到 `audit-<fingerprint>.sqlite`，并每 100 条事件自动或通过 `nexv audit checkpoint` 手动写入 `Ed25519 + ML-DSA-65`（NIST FIPS 204）双签名检查点。
- **零知识同步与 OIDC 策略门控**：中继服务器（`nexv serve`）不接触任何 DEK 或明文，校验双签名提交与配对邀请，并将 CI 身份绑定到由 `aws-lc-rs` 验证的 JWKS 签名（`RS256`/`RS384`/`RS512`/`ES256`/`ES384`）。

## 实测 Release 性能指标（Apple Silicon，`v1.1.0`）

- **流式脱敏吞吐量（32 MiB 数据流内含 20 个 32 字节密钥）**：`1,388.82 MB/s`（显著高于 `>= 500 MB/s` SLA）。
- **本地 `nexv run` 平均启动开销（20 次均值）**：`5.40 ms`（优于 `< 10 ms` SLA）。

---

## 安装方式

### Homebrew (macOS & Linux)
```sh
brew install rfaturriza/tap/nexv
```

### Scoop 与 WinGet (Windows)
```powershell
scoop bucket add rfaturriza https://github.com/rfaturriza/scoop-bucket
scoop install nexv
# 或
winget install rfaturriza.nexv
```

### Debian / Ubuntu 与 RHEL / Fedora
从 [GitHub Releases](https://github.com/rfaturriza/nexv-cli/releases) 下载 `.deb` 或 `.rpm` 安装包。

### GitHub Actions
```yaml
- uses: rfaturriza/nexv-cli/actions/setup-nexv@v1
```

### 从源码构建
```sh
cargo install --path crates/nexv-cli --locked
```

---

## 快速入门

```sh
# 1. 在系统钥匙串初始化设备身份并创建 nexv.toml
nexv init

# 2. 导入现有 .env 并安全覆写删除明文文件
nexv import .env --shred

# 3. 隐藏终端回显写入密钥（或使用 --stdin）
nexv set API_KEY

# 4. 运行命令：仅注入子进程内存并实时脱敏终端输出
nexv run -- cargo test

# 5. 安装 AI 代理防护钩子并授权安全命令
nexv agent guard --install
nexv agent allow -- cargo test

# 6. 验证本地审计链、生成混合 PQ 检查点并导出日志
nexv audit verify
nexv audit checkpoint
nexv audit log --format sarif

# 7. 查看算法套件状态并将旧版 v1 仓库原地升级至 v2-pq-hybrid
nexv vault status
nexv vault upgrade --pq
```

## 常用 CLI 命令概览

| 命令 | 说明 |
| --- | --- |
| `nexv init` | 初始化设备密钥库与本地加密环境（支持 `--env`、`--headless`） |
| `nexv set <NAME> [--stdin]` | 安全设置密钥（不进入 Shell 历史记录） |
| `nexv get <NAME>` | 读取明文密钥（仅限人工 `Admin`/`Viewer`，AI 代理会话默认拒绝） |
| `nexv list` / `nexv rm <NAME>` | 列出环境变量名与版本，或删除变量 |
| `nexv import [FILE] --shred` | 原子解析 `.env` 导入后覆写零字节并删除源文件 |
| `nexv run -- <CMD...>` | 无 Shell 启动子进程，注入锁定内存密钥并脱敏输出流 |
| `nexv agent guard --install` | 自动写入 Claude Code、Codex、Cursor、Antigravity 拒绝规则与钩子 |
| `nexv agent allow/deny -- <CMD>` | 添加或撤销已签名允许列表中的精确命令 `argv` 摘要 |
| `nexv audit verify` / `checkpoint` / `log` | 校验完整审计链与 ML-DSA-65 检查点，并支持导出 |
| `nexv doctor` | 一键体检密钥环、审计链、AI 钩子、PQ 套件状态及中继健康度 |
| `nexv relay <status\|set\|clear>` | 在 `nexv.toml` 中管理可选 `sync_url`（`--free` 使用 `relay.rfaturriza.my.id`） |
| `nexv vault status` / `upgrade --pq` / `compact` | 查看套件、原地升级至 `v2-pq-hybrid`，并将远程历史压缩为 1 个签名检查点 |
| `nexv recovery generate/restore` | 生成或恢复 Argon2id 加密的离线恢复包 |
| `nexv device show` / `pair` | 显示混合设备指纹或通过 10 分钟一次性配对码绑定混合 PQ 设备 |
| `nexv grant` / `revoke` / `members` | 团队角色管理（`admin`/`viewer`/`injector`）；撤销成员自动轮换 DEK |
| `nexv sync [--accept-remote]` | 与中继交换并校验签名加密提交 |
| `nexv machine issue <NAME>` | 签发带 TTL（`1..=86400` 秒）与可选 OIDC 策略的 CI 机器身份 |
| `nexv serve --data <DIR>` | 启动多线程零知识同步中继（内置 `/healthz` 与按 IP 限流） |
| `nexv unlock` / `lock` *(仅 Linux)* | 通过内核 `linux-keyutils` 会话密钥环缓存无头设备解锁状态（最长 3600 秒） |

## CI/CD 零知识 OIDC 门控与托管免费云中继

> **托管免费零知识中继（`https://relay.rfaturriza.my.id`）**：本地离线模式仍为默认设置。如需跨设备同步且不想自建服务器，可运行 `nexv relay set --free`（或使用 `--url` / `NEXV_SYNC_URL`）按需启用基于 Cloudflare Workers + Durable Objects (SQLite) 与边缘 WAF 的中继（免费额度：`120 req/min/IP`、单包上限 `4 MiB`、每环境 `250` 次提交且支持 `nexv vault compact` 原地压缩、`5 MiB` 存储、`64` 个配对邀请、`100k req/day` 平台配额）。

```sh
# 签发绑定到特定 GitHub Actions 仓库与环境的机器身份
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

同时支持 HashiCorp Vault JWT 认证（`NEXV_OIDC_VAULT_URL`、`NEXV_OIDC_ROLE`、`NEXV_OIDC_PATH`）及 GitLab CI / Kubernetes 令牌文件（`NEXV_OIDC_TOKEN` / `NEXV_OIDC_TOKEN_FILE`）。自托管中继可部署 [`cloud/cf-relay/`](../../cloud/cf-relay/README.md)（`npx cf deploy`）或参考 [`Dockerfile`](../../Dockerfile)、[`deploy/nexv-relay.service`](../../deploy/nexv-relay.service) 与 [`deploy/Caddyfile.example`](../../deploy/Caddyfile.example)。

## 安全注意事项与完整参考

- **短密钥（`< 6` 字节）**：为避免误伤 `true` 或端口号等常见字符串，小于 6 字节的值不会被流式脱敏（设置或导入时会在 `stderr` 给出提示）。
- **写时复制文件系统与 SSD**：`nexv import --shred` 会先覆写零并刷盘后删除文件，但 APFS/ZFS/Btrfs 快照与 SSD 磨损均衡仍可能保留旧磁盘块。
- **完整英文技术文档**：
  - [CLI 与环境变量完整手册 (`CLI-REFERENCE.md`)](../CLI-REFERENCE.md)
  - [中继部署与 CI/CD 集成指南 (`DEPLOYMENT-AND-CICD.md`)](../DEPLOYMENT-AND-CICD.md)
  - [Pro 级零知识配额架构 (`PRO-TIER-ARCHITECTURE.md`)](../PRO-TIER-ARCHITECTURE.md)
  - [密码学与安全白皮书 (`SECURITY-WHITEPAPER.md`)](../SECURITY-WHITEPAPER.md)
  - [安全响应政策 (`SECURITY.md`)](../../SECURITY.md)

## 开源协议

采用 [`MIT`](../../LICENSE-MIT) 或 [`Apache-2.0`](../../LICENSE-APACHE) 双重许可。
