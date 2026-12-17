# NEXV CLI

> 🌐 **भाषाएँ**: [English](../../README.md) | [Bahasa Indonesia](README.id.md) | [简体中文](README.zh-CN.md) | [Español](README.es.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Português (BR)](README.pt-BR.md) | **हिन्दी** | [العربية](README.ar.md)

Rust में लिखा गया सिंगल-बाइनरी ज़ीरो-नॉलेज सीक्रेट मैनेजर और AI कोडिंग एजेंट क्रेडेंशियल फ़ायरवॉल। NEXV प्लेनटेक्स्ट `.env` फ़ाइलों को रनटाइम मेमोरी इंजेक्शन, OS कीरिंग कस्टडी, लॉक्ड मेमोरी (`mlock` / `VirtualLock` + `zeroize`), रियल-टाइम स्ट्रीम रेडैक्शन, टैम्पर-एविडेंट लोकल ऑडिट लॉग और ज़ीरो-नॉलेज क्लाउड सिंक से बदलता है।

---

## सुरक्षा आर्किटेक्चर

```mermaid
flowchart LR
    Keyring["OS Keyring / Argon2id Headless"] -->|32B सीड| Identity["Ed25519 + X25519 डिवाइस पहचान"]
    Identity -->|HPKE अनरैप| DEK["256-बिट एनवायरनमेंट DEK"]
    Vault["SQLite वॉल्ट (WAL, 0600)"] -->|AES-256-GCM + AAD| DEK
    DEK -->|LockedBuffer| Runner["nexv run सुपरवाइज़र"]
    Audit["BLAKE3 + Ed25519 राइट-अहेड ऑडिट"] -->|पहले कमिट अनिवार्य| Runner
    Runner -->|मास्क्ड stdout/stderr| Terminal["डेवलपर / AI एजेंट"]
    Identity -->|साइन किए गए डेल्टा + OIDC JWT| Relay["ज़ीरो-नॉलेज रिले nexv serve"]
```

## मुख्य सुरक्षा गारंटियाँ

- **रिपॉजिटरी में शून्य प्लेनटेक्स्ट `.env`**: प्रोजेक्ट फ़ोल्डर में केवल `nexv.toml` (प्रोजेक्ट ID और आवश्यक वेरिएबल नामों का स्कीमा) रहता है। एन्क्रिप्टेड वॉल्ट और ऑडिट डेटा बाहर `0700` अनुमति वाले निजी निर्देशिका (`NEXV_HOME`) में रहते हैं।
- **सख्त मेमोरी सुरक्षा (`LockedBuffer`)**: सभी कुंजियाँ और सीक्रेट्स पेज-लॉक्ड मेमोरी (`mlock` / `VirtualLock`) में रखे जाते हैं और रिलीज़ से पहले `zeroize` से साफ़ किए जाते हैं। कोर डंप अक्षम होते हैं (`RLIMIT_CORE = 0`, Linux `PR_SET_DUMPABLE = 0`, macOS रिलीज़ में `PT_DENY_ATTACH`)।
- **AI एजेंट फ़ायरवॉल**: पैरेंट प्रोसेस और एनवायरनमेंट जाँच Claude Code, Codex CLI, Cursor, Windsurf, Antigravity और MCP रनर को पहचानती है। प्रतिबंधित सत्र `nexv get` / `recovery` / `revoke` को अस्वीकार करते हैं और केवल `nexv agent allow -- <cmd>` द्वारा अनुमोदित कमांड ही `nexv run` के तहत चलते हैं।
- **स्ट्रीमिंग रेडैक्शन**: लिटरल प्रीफ़िल्टर-मुक्त `aho-corasick` DFA (`>= 6` बाइट्स) कच्चे, Base64 और URL-एन्कोडेड सीक्रेट्स को 1-बाइट चंक सीमा पर भी `<redacted:KEY_NAME>` में बदल देता है।
- **टैम्पर-एविडेंट लोकल ऑडिट**: हर डिक्रिप्शन से पहले `audit-<fingerprint>.sqlite` में `BLAKE3` हैश-चेन व `Ed25519` हस्ताक्षरित प्रविष्टि दर्ज होती है।
- **ज़ीरो-नॉलेज सिंक व OIDC पॉलिसी गेट**: `nexv serve` के पास कोई DEK या प्लेनटेक्स्ट नहीं होता और यह `aws-lc-rs` द्वारा `RS256`/`RS384`/`RS512`/`ES256`/`ES384` JWT हस्ताक्षर और `iss`/`sub`/`aud` सत्यापित करता है।

## मापा गया रिलीज़ प्रदर्शन (`--release`)

- **सिंगल स्टैटिक बाइनरी**: ~6.5 MiB (`6,810,272` बाइट्स, macOS रिलीज़ बिल्ड)।
- **रेडैक्टर थ्रूपुट (32 MiB / 20 सीक्रेट्स)**: `651.43–1,181.39 MB/s` (`>= 500 MB/s` SLA)।
- **लोकल `nexv run` औसत ओवरहेड (20 रन)**: `4.28–4.70 ms` (`< 10 ms` SLA)।

---

## इंस्टॉलेशन और त्वरित शुरुआत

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
nexv init                        # OS कीरिंग और nexv.toml इनिशियलाइज़ करें
nexv import .env --shred         # .env इम्पोर्ट करें, शून्य से ओवरराइट कर हटाएँ
nexv set API_KEY                 # शेल हिस्ट्री के बिना सीक्रेट सेव करें (--stdin समर्थित)
nexv run -- cargo test           # मेमोरी इंजेक्शन व लाइव आउटपुट रेडैक्शन के साथ चलाएँ
nexv agent guard --install       # Claude/Codex/Cursor/Antigravity हुक्स इंस्टॉल करें
nexv agent allow -- cargo test   # एजेंट के लिए सुरक्षित कमांड स्वीकृत करें
nexv audit verify                # पूरी BLAKE3 + Ed25519 ऑडिट चेन सत्यापित करें
```

| श्रेणी | मुख्य कमांड |
| --- | --- |
| इनिशियलाइज़ेशन व डिवाइस | `nexv init`, `nexv device show`, `nexv device pair`, `nexv recovery generate/restore` |
| सीक्रेट्स | `nexv set`, `nexv get`, `nexv list`, `nexv rm`, `nexv import --shred` |
| निष्पादन व एजेंट | `nexv run -- <cmd>`, `nexv agent guard --install`, `nexv agent allow/deny` |
| ऑडिट व टीम सिंक | `nexv audit verify/log`, `nexv sync`, `nexv grant`, `nexv revoke`, `nexv members`, `nexv machine issue` |
| रिले व Linux | `nexv serve --data <dir>`, `nexv unlock --ttl <sec>` / `nexv lock` |

## महत्वपूर्ण नोट्स व विस्तृत अंग्रेज़ी दस्तावेज़

- गलत पहचान से बचने के लिए `6` बाइट से छोटे मान मास्क नहीं होते (`set`/`import` पर `stderr` चेतावनी दिखती है)।
- APFS/ZFS/Btrfs स्नैपशॉट व SSD वेयर-लेवलिंग में `--shred` से पहले के ब्लॉक बचे रह सकते हैं।
- पूर्ण संदर्भ: [`CLI-REFERENCE.md`](../CLI-REFERENCE.md) · [`DEPLOYMENT-AND-CICD.md`](../DEPLOYMENT-AND-CICD.md) · [`SECURITY-WHITEPAPER.md`](../SECURITY-WHITEPAPER.md) · [`SECURITY.md`](../../SECURITY.md)

## लाइसेंस

[`MIT`](../../LICENSE-MIT) या [`Apache-2.0`](../../LICENSE-APACHE) दोहरा लाइसेंस।
