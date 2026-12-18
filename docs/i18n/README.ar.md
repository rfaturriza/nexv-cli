# NEXV CLI

> 🌐 **اللغات**: [English](../../README.md) | [Bahasa Indonesia](README.id.md) | [简体中文](README.zh-CN.md) | [Español](README.es.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Português (BR)](README.pt-BR.md) | [हिन्दी](README.hi.md) | **العربية**

مدير أسرار ثنائيّ مفرد وجدار حماية لاعتمادات وكلاء البرمجة بالذكاء الاصطناعي، مكتوب بلغة Rust. يستبدل NEXV ملفات `.env` النصية بحقن الذاكرة وقت التشغيل، وحفظ المفاتيح في سلسلة مفاتيح نظام التشغيل، والذاكرة المؤمّنة (`mlock` / `VirtualLock` + `zeroize`)، وتنقيح المخرجات الفوري، وسجل تدقيق محلي مقاوم للتلاعب، ومزامنة سحابية عديمة المعرفة (Zero-Knowledge).

---

## البنية الأمنية

```mermaid
flowchart LR
    Keyring["سلسلة مفاتيح النظام / Argon2id"] -->|بذرة 32B -> HKDF| Identity["Ed25519+X25519 و ML-DSA-65+ML-KEM-768"]
    Identity -->|v2-pq-hybrid / v1| DEK["مفتاح بيئة DEK 256-bit"]
    Vault["خزنة SQLite (WAL, 0600)"] -->|AES-256-GCM + AAD| DEK
    DEK -->|LockedBuffer| Runner["مشرف nexv run"]
    Audit["سجل BLAKE3 + Ed25519 + نقاط ML-DSA-65"] -->|الالتزام المسبق إجباري| Runner
    Runner -->|stdout/stderr منقّحة| Terminal["المطور / وكيل الذكاء الاصطناعي"]
    Identity -->|تغييرات مزدوجة التوقيع + JWT| Relay["مُرحّل Zero-Knowledge nexv serve"]
```

## الضمانات الأمنية

- **انعدام ملفات `.env` النصية في المستودع**: يحتوي مجلد المشروع على `nexv.toml` فقط (معرف المشروع وأسماء المتغيرات المطلوبة)، بينما تُخزّن الخزائن المشفرة وسجلات التدقيق خارجه في مجلد خاص بصلاحيات `0700` (`NEXV_HOME`).
- **تغليف ما بعد الكم الهجين والرشاقة التشفيرية (`v2-pq-hybrid`)**: تعتمد البيئات الجديدة افتراضياً على `X25519 + ML-KEM-768` (NIST FIPS 203) عبر `HKDF-SHA256` مع ربط نص التفاوض الكامل، مع توافق رجعي تام مع خزائن `v1`. تُحفظ بذرة 32 بايت فقط في سلسلة مفاتيح النظام (أقل بكثير من حد 2,560 بايت في Windows) وتُوسّع داخل `LockedBuffer` مع `zeroize` فورياً، مع ترقية فورية عبر `nexv vault upgrade --pq`.
- **حماية الذاكرة (`LockedBuffer`)**: تُحجز المفاتيح والأسرار في صفحات ذاكرة محمية من الترحيل للقرص (`mlock` / `VirtualLock`) وتُمسح بأصفار عبر `zeroize` قبل تحريرها، مع تعطيل تفريغ الذاكرة (`RLIMIT_CORE = 0`، و`PR_SET_DUMPABLE = 0` على لينكس، و`PT_DENY_ATTACH` في إصدارات macOS).
- **جدار حماية وكلاء الذكاء الاصطناعي**: يكتشف فحص شجرة العمليات ومتغيرات البيئة وكلاء Claude Code وCodex CLI وCursor وWindsurf وAntigravity ومشغلات MCP، فيمنع `nexv get` و`recovery` و`revoke` ويقصر `nexv run` على الأوامر المعتمدة صراحةً عبر `nexv agent allow -- <cmd>`.
- **تنقيح البث عبر حدود الحزم**: محرك `aho-corasick` DFA (`prefilter(false)`) بنافذة انزلاقية يستبدل القيم السرية (`>= 6` بايت) بصيغتها الخام أو Base64 أو المرمّزة بنسبة مئوية بـ `<redacted:KEY_NAME>` حتى لو انقسمت على حد بايت واحد.
- **سجل تدقيق محلي مقاوم للتلاعب + نقاط تحقّق PQ**: يسجّل كل وصول مسبقاً سلسلة `BLAKE3` وتوقيع `Ed25519` في `audit-<fingerprint>.sqlite`، ويثبت نقاط تحقّق هجينة `Ed25519 + ML-DSA-65` (NIST FIPS 204) تلقائياً كل 100 حدث أو يدوياً عبر `nexv audit checkpoint`.
- **مزامنة Zero-Knowledge وبوابة OIDC**: لا يطّلع `nexv serve` على مفاتيح DEK أو النصوص المكشوفة مطلقاً، ويتحقق من الإيداعات ودعوات الإقران مزدوجة التوقيع وتواقيع JWT عبر `aws-lc-rs` (`RS256`/`RS384`/`RS512`/`ES256`/`ES384`) ومطالبات `iss` و`sub` و`aud`.

## الأداء المقاس (`--release`, Apple Silicon `v1.1.0`)

- **سرعة التنقيح (32 MiB / 20 سرّاً)**: `1388.82 MB/s` (يتجاوز هدف `>= 500 MB/s`).
- **متوسط التأخير المحلي لـ `nexv run` (20 تشغيلاً)**: `5.40 ms` (أقل من هدف `< 10 ms`).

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
nexv audit verify                # التحقق من السلسلة ونقاط تحقّق PQ الهجينة
nexv audit checkpoint            # تسجيل نقطة تحقّق Ed25519 + ML-DSA-65 يدوياً
nexv vault status                # عرض alg_suite (v1 / v2-pq-hybrid) وحالة الأعضاء
nexv vault upgrade --pq          # ترقية خزنة v1 إلى v2-pq-hybrid دون إعادة تشفير العناصر
```

| الفئة | الأوامر الرئيسية |
| --- | --- |
| التهيئة والترقية والأجهزة | `nexv init`, `nexv doctor`, `nexv device show`, `nexv device pair`, `nexv vault status`, `nexv vault upgrade --pq [--rotate-dek]`, `nexv vault compact`, `nexv recovery generate/restore` |
| الأسرار | `nexv set`, `nexv get`, `nexv list`, `nexv rm`, `nexv import --shred` |
| التشغيل والوكلاء | `nexv run -- <cmd>`, `nexv agent guard --install`, `nexv agent allow/deny` |
| التدقيق والفريق | `nexv audit verify/checkpoint/log`, `nexv relay <status\|set\|clear>`, `nexv sync`, `nexv grant`, `nexv revoke`, `nexv members`, `nexv machine issue` |
| المُرحّل ولينكس | `nexv serve --data <dir>`, `nexv unlock --ttl <sec>` / `nexv lock` |

## المُرحّل السحابي المجاني والاستضافة الذاتية (`v1.2.0`)

يبقى الوضع المحلي دون اتصال هو الإعداد الافتراضي. وللمزامنة المشفّرة بين الأجهزة اختيارياً دون إعداد خادم، نفّذ `nexv relay set --free` أو استخدم `--url https://relay.rfaturriza.my.id` عبر Cloudflare Workers + Durable Objects (SQLite) المحمي بجدار WAF (`120 طلب/دقيقة/IP`، حد الحزمة `4 MiB`، و`250` التزاماً لكل بيئة قابلة للضغط عبر `nexv vault compact`، و`5 MiB`/بيئة، و`64` دعوة/بيئة، و`100k طلب/يوم`). كما تتوفر الاستضافة الذاتية عبر [`cloud/cf-relay/`](../../cloud/cf-relay/README.md) (`npx cf deploy`) أو `nexv serve`.

## ملاحظات تشغيلية والمراجع الكاملة (بالإنجليزية)

- القيم الأقصر من `6` بايت لا تُنقّح لتجنب الإيجابيات الكاذبة (يُطبع تنبيه على `stderr` عند `set`/`import`).
- أنظمة الملفات Copy-on-Write (APFS/ZFS/Btrfs) وأقراص SSD قد تحتفظ بكتل قديمة في اللقطات بعد `--shred`.
- التوثيق الإنجليزي الكامل: [`CLI-REFERENCE.md`](../CLI-REFERENCE.md) · [`DEPLOYMENT-AND-CICD.md`](../DEPLOYMENT-AND-CICD.md) · [`PRO-TIER-ARCHITECTURE.md`](../PRO-TIER-ARCHITECTURE.md) · [`SECURITY-WHITEPAPER.md`](../SECURITY-WHITEPAPER.md) · [`SECURITY.md`](../../SECURITY.md)

## الترخيص

ترخيص مزدوج بموجب [`MIT`](../../LICENSE-MIT) أو [`Apache-2.0`](../../LICENSE-APACHE).
