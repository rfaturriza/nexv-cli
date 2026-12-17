# NEXV CLI

> 🌐 **언어**: [English](../../README.md) | [Bahasa Indonesia](README.id.md) | [简体中文](README.zh-CN.md) | [Español](README.es.md) | [日本語](README.ja.md) | **한국어** | [Français](README.fr.md) | [Deutsch](README.de.md) | [Português (BR)](README.pt-BR.md) | [हिन्दी](README.hi.md) | [العربية](README.ar.md)

Rust로 작성된 단일 바이너리 제로 지식(Zero-Knowledge) 시크릿 관리자 및 AI 코딩 에이전트 자격 증명 방화벽입니다. 평문 `.env` 파일을 없애고 런타임 메모리 주입, OS 키링 보관, 잠긴 물리 메모리(`mlock` / `VirtualLock` + `zeroize`), 실시간 스트림 마스킹, 위변조 방지 로컬 감사 로그 및 제로 지식 클라우드 동기화를 제공합니다.

---

## 보안 아키텍처

```mermaid
flowchart LR
    Keyring["OS 키링 / Argon2id Headless"] -->|32바이트 시드| Identity["Ed25519 + X25519 디바이스 ID"]
    Identity -->|HPKE 언래핑| DEK["256비트 환경 DEK"]
    Vault["SQLite 볼트 (WAL, 0600)"] -->|AES-256-GCM + AAD| DEK
    DEK -->|LockedBuffer| Runner["nexv run 슈퍼바이저"]
    Audit["BLAKE3 + Ed25519 선행 감사 로그"] -->|먼저 커밋 필수| Runner
    Runner -->|마스킹된 stdout/stderr| Terminal["개발자 / AI 에이전트"]
    Identity -->|서명된 암호화 델타 + OIDC JWT| Relay["제로 지식 릴레이 nexv serve"]
```

## 핵심 보안 보장

- **저장소 내 평문 `.env` 제거**: 프로젝트 폴더에는 `nexv.toml`(프로젝트 ID 및 필수 변수 이름 스키마)만 저장되며 암호화된 볼트와 감사 DB는 `0700` 권한의 외부 디렉터리(`NEXV_HOME`)에 격리됩니다.
- **강화된 메모리 보호 (`LockedBuffer`)**: 모든 키와 시크릿은 페이지 정렬 익명 메모리(`mlock` / `VirtualLock`)에 잠기며 해제 전 `zeroize`로 덮어쓰기됩니다. 코어 덤프가 비활성화됩니다(`RLIMIT_CORE = 0`, Linux `PR_SET_DUMPABLE = 0`, macOS 릴리스 빌드 `PT_DENY_ATTACH`).
- **AI 에이전트 방화벽**: 부모 프로세스 트리와 환경 변수를 검사하여 Claude Code, Codex CLI, Cursor, Windsurf, Antigravity, MCP 러너를 감지하면 `nexv get` / `recovery` / `revoke`를 자동 차단하고 `nexv agent allow -- <cmd>`로 승인된 명령만 실행을 허용합니다.
- **청크 경계 무누출 스트림 마스킹**: 리터럴 프리필터를 끈 `aho-corasick` DFA와 슬라이딩 홀드백 버퍼로 원문, 표준/URL-safe Base64(패딩 포함/제외), URL 퍼센트 인코딩(`>= 6`바이트)을 `<redacted:KEY_NAME>`으로 즉시 치환합니다.
- **위변조 탐지 로컬 감사**: 복호화 및 프로세스 실행 전 `BLAKE3` 해시 체인 + `Ed25519` 서명 레코드를 `audit-<fingerprint>.sqlite`에 선행 기록합니다.
- **제로 지식 동기화 & OIDC 정책 게이트**: 릴레이 서버(`nexv serve`)는 DEK나 평문을 알 수 없으며 `aws-lc-rs`로 `RS256`/`RS384`/`RS512`/`ES256`/`ES384` JWKS 서명과 `iss`, `sub`, `aud` 클레임을 검증합니다.

## 실측 성능 (`--release`)

- **단일 정적 바이너리**: 약 `6.5 MiB` (`6,810,272` 바이트, macOS 릴리스 기준)
- **스트림 마스킹 처리량 (32 MiB / 20 시크릿)**: `651.43–1,181.39 MB/s` (`>= 500 MB/s` SLA 충족)
- **로컬 `nexv run` 평균 오버헤드 (20회 평균)**: `4.28–4.70 ms` (`< 10 ms` SLA 충족)

---

## 설치 및 빠른 시작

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
nexv init                        # OS 키링 디바이스 초기화 & nexv.toml 생성
nexv import .env --shred         # .env 원자적 가져오기 후 0 덮어쓰기 및 삭제
nexv set API_KEY                 # 셸 기록 없이 안전하게 시크릿 저장 (--stdin 지원)
nexv run -- cargo test           # 자식 프로세스 메모리 주입 및 실시간 출력 마스킹
nexv agent guard --install       # Claude/Codex/Cursor/Antigravity 가드 훅 설치
nexv agent allow -- cargo test   # AI 에이전트가 실행할 안전 명령 승인
nexv audit verify                # BLAKE3 + Ed25519 감사 로그 무결성 검증
```

| 분류 | 주요 명령 |
| --- | --- |
| 초기화 · 복구 | `nexv init`, `nexv device show`, `nexv device pair`, `nexv recovery generate/restore` |
| 시크릿 관리 | `nexv set`, `nexv get`, `nexv list`, `nexv rm`, `nexv import --shred` |
| 실행 · 가드 | `nexv run -- <cmd>`, `nexv agent guard --install`, `nexv agent allow/deny` |
| 감사 | `nexv audit verify`, `nexv audit log --format <text\|jsonl\|sarif>` |
| 팀 동기화 · CI/CD | `nexv sync`, `nexv grant`, `nexv revoke`, `nexv members`, `nexv machine issue` |
| 릴레이 · Linux | `nexv serve --data <dir>`, `nexv unlock --ttl <초>` / `nexv lock` |

## 운영 유의사항 및 영문 상세 문서

- 오탐 방지를 위해 `6`바이트 미만 시크릿은 마스킹되지 않으며 `set`/`import` 시 `stderr`로 경고를 출력합니다.
- APFS/ZFS/Btrfs 스냅샷 및 SSD 웨어 레벨링으로 인해 `--shred` 이전 데이터가 블록 수준에 남아 있을 수 있습니다.
- 상세 문서: [`CLI-REFERENCE.md`](../CLI-REFERENCE.md) · [`DEPLOYMENT-AND-CICD.md`](../DEPLOYMENT-AND-CICD.md) · [`SECURITY-WHITEPAPER.md`](../SECURITY-WHITEPAPER.md) · [`SECURITY.md`](../../SECURITY.md)

## 라이선스

[`MIT`](../../LICENSE-MIT) 또는 [`Apache-2.0`](../../LICENSE-APACHE) 듀얼 라이선스.
