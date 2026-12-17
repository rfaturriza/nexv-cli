# NEXV CLI

> 🌐 **اللغات**: [English](../../README.md) | [Bahasa Indonesia](README.id.md) | [简体中文](README.zh-CN.md) | [Español](README.es.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Português (BR)](README.pt-BR.md) | [हिन्दी](README.hi.md) | **العربية**

مدير أسرار ثنائيّ مفرد وجدار حماية لاعتمادات وكلاء البرمجة بالذكاء الاصطناعي، مكتوب بلغة Rust. يستبدل NEXV ملفات `.env` النصية بحقن الذاكرة وقت التشغيل، وحفظ المفاتيح في سلسلة مفاتيح نظام التشغيل، والذاكرة المؤمّنة (`mlock` / `VirtualLock` + `zeroize`)، وتنقيح المخرجات الفوري، وسجل تدقيق محلي مقاوم للتلاعب، ومزامنة سحابية عديمة المعرفة (Zero-Knowledge).

---

## البنية الأمنية

```mermaid
flowchart LR
    Keyring["سلسلة مفاتيح النظام / Argon2id"] -->|بذرة 32B| Identity["هوية Ed25519 + X25519"]
    Identity -->|فك تغليف HPKE| DEK["مفتاح بيئة DEK 256-bit"]
    Vault["خزنة SQLite (WAL, 0600)"] -->|AES-256-GCM + AAD| DEK
    DEK -->|LockedBuffer| Runner["مشرف nexv run"]
    Audit["سجل BLAKE3 + Ed25519 المسبق"] -->|الالتزام المسبق إجباري| Runner
    Runner -->|stdout/stderr منقّحة| Terminal["المطور / وكيل الذكاء الاصطناعي"]
    Identity -->|تغييرات مشفرة + OIDC JWT| Relay["مُرحّل Zero-Knowledge nexv serve"]
```

## الضمانات الأمنية

- **انعدام ملفات `.env` النصية في المستودع**: يحتوي مجلد المشروع على `nexv.toml` فقط (معرف المشروع وأسماء المتغيرات المطلوبة)، بينما تُخزّن الخزائن المشفرة وسجلات التدقيق خارجه في مجلد خاص بصلاحيات `0700` (`NEXV_HOME`).
- **حماية الذاكرة (`LockedBuffer`)**: تُحجز المفاتيح والأسرار في صفحات ذاكرة محمية من الترحيل للقرص (`mlock` / `VirtualLock`) وتُمسح بأصفار عبر `zeroize` قبل تحريرها، مع تعطيل تفريغ الذاكرة (`RLIMIT_CORE = 0`، و`PR_SET_DUMPABLE = 0` على لينكس، و`PT_DENY_ATTACH` في إصدارات macOS).
- **جدار حماية وكلاء الذكاء الاصطناعي**: يكتشف فحص شجرة العمليات ومتغيرات البيئة وكلاء Claude Code وCodex CLI وCursor وWindsurf وAntigravity ومشغلات MCP، فيمنع `nexv get` و`recovery` و`revoke` ويقصر `nexv run` على الأوامر المعتمدة صراحةً عبر `nexv agent allow -- <cmd>`.
- **تنقيح البث عبر حدود الحزم**: محرك `aho-corasick` DFA (`prefilter(false)`) بنافذة انزلاقية يستبدل القيم السرية (`>= 6` بايت) بصيغتها الخام أو Base64 أو المرمّزة بنسبة مئوية بـ `<redacted:KEY_NAME>` حتى لو انقسمت على حد بايت واحد.
- **سجل تدقيق محلي مقاوم للتلاعب**: يسجّل كل وصول مسبقاً في `audit-<fingerprint>.sqlite` بسلسلة `BLAKE3` وتوقيع `Ed25519` قبل أي فك تشفير.
- **مزامنة Zero-Knowledge وبوابة OIDC**: لا يطّلع `nexv serve` على مفاتيح DEK أو النصوص المكشوفة مطلقاً، ويتحقق من تواقيع JWT عبر `aws-lc-rs` (`RS256`/`RS384`/`RS512`/`ES256`/`ES384`) ومطالبات `iss` و`sub` و`aud`.

## الأداء المقاس (`--release`)

- **حجم الملف التنفيذي الوحيد**: ~6.5 MiB (`6,810,272` بايت في إصدار macOS).
- **سرعة التنقيح (32 MiB / 20 سرّاً)**: `651.43–1,181.39 MB/s` (يتجاوز هدف `>= 500 MB/s`).
- **متوسط التأخير المحلي لـ `nexv run` (20 تشغيلاً)**: `4.28–4.70 ms` (أقل من هدف `< 10 ms`).

---

## التثبيت والبدء السريع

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
nexv init                        # تهيئة سلسلة مفاتيح النظام و nexv.toml
nexv import .env --shred         # استيراد .env ثم الكتابة فوقه بالأصفار وحذفه
nexv set API_KEY                 # حفظ سر دون سجل الشيل (يدعم --stdin)
nexv run -- cargo test           # حقن الذاكرة وتنقيح المخرجات فورياً
nexv agent guard --install       # تثبيت خطافات الحماية لـ Claude وCodex وCursor وAntigravity
nexv agent allow -- cargo test   # اعتماد أمر محدد للتشغيل عبر الوكيل
nexv audit verify                # التحقق من سلامة سلسلة BLAKE3 + Ed25519 كاملة
```

| الفئة | الأوامر الرئيسية |
| --- | --- |
| التهيئة والأجهزة | `nexv init`, `nexv device show`, `nexv device pair`, `nexv recovery generate/restore` |
| الأسرار | `nexv set`, `nexv get`, `nexv list`, `nexv rm`, `nexv import --shred` |
| التشغيل والوكلاء | `nexv run -- <cmd>`, `nexv agent guard --install`, `nexv agent allow/deny` |
| التدقيق والفريق | `nexv audit verify/log`, `nexv sync`, `nexv grant`, `nexv revoke`, `nexv members`, `nexv machine issue` |
| المُرحّل ولينكس | `nexv serve --data <dir>`, `nexv unlock --ttl <sec>` / `nexv lock` |

## ملاحظات تشغيلية والمراجع الكاملة (بالإنجليزية)

- القيم الأقصر من `6` بايت لا تُنقّح لتجنب الإيجابيات الكاذبة (يُطبع تنبيه على `stderr` عند `set`/`import`).
- أنظمة الملفات Copy-on-Write (APFS/ZFS/Btrfs) وأقراص SSD قد تحتفظ بكتل قديمة في اللقطات بعد `--shred`.
- التوثيق الإنجليزي الكامل: [`CLI-REFERENCE.md`](../CLI-REFERENCE.md) · [`DEPLOYMENT-AND-CICD.md`](../DEPLOYMENT-AND-CICD.md) · [`SECURITY-WHITEPAPER.md`](../SECURITY-WHITEPAPER.md) · [`SECURITY.md`](../../SECURITY.md)

## الترخيص

ترخيص مزدوج بموجب [`MIT`](../../LICENSE-MIT) أو [`Apache-2.0`](../../LICENSE-APACHE).
