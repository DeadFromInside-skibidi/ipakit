<div align="center">

# 📱 IPAKit

### Cross-Platform iOS `.ipa`, `.mobileprovision` CMS Linter & Mach-O `LC_CODE_SIGNATURE` Tool

*Inspect CMS/PKCS#7 `.mobileprovision` profiles & entitlements, lint `.ipa` bundles, verify Apple `CS_SuperBlob` 4 KiB page SHA-256 hashes, and apply valid ad-hoc `LC_CODE_SIGNATURE` signatures on Linux or Windows — without Xcode*

[![CI](https://github.com/DeadFromInside-skibidi/ipakit/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/ipakit/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![iOS Internals](https://img.shields.io/badge/Domain-iOS%20IPA%20%2F%20Mach--O-000000?logo=apple&logoColor=white)](#)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Plain-English Guide](#-plain-english-guide) · [Why IPAKit?](#-why-ipakit) · [Architecture](#-architecture-explained) · [Core Logic](#-core-logic-explained) · [How to Use](#-how-to-use) · [CLI Reference](#-cli-reference) · [CI Recipe](#-github-actions-ci-recipe) · [FAQ](#-troubleshooting--faq)

</div>

---

## 🌍 Plain-English Guide

Mobile devs working on Flutter, React Native, Unity, or cross-platform CI frequently spend their whole day on Windows or Linux — until an iOS `.ipa` refuses to install on an iPhone with a cryptic error because its provisioning profile expired or its bundle identifier didn't match its entitlements. Normally, you have to jump onto a Mac running Xcode or `codesign` even to inspect what's inside `.mobileprovision` or check why a Mach-O signature failed.

**IPAKit** reads those Apple structures directly on Windows or Linux in pure Python. Think of it as an airport scanner for iOS packages: it opens the `.mobileprovision` security wrapper to verify expiration dates and App ID wildcards, checks every 4 KiB code page SHA-256 hash inside `LC_CODE_SIGNATURE`, and can attach clean ad-hoc `CS_SuperBlob` code signatures to 64-bit Mach-O executables.

---

## 💡 Why IPAKit?

| macOS-Only Xcode / `codesign` | IPAKit |
|---|---|
| `security cms -D` and `codesign -dvvv` only run on macOS | Runs natively on Linux, Windows, and macOS in pure Python stdlib |
| Expired `.mobileprovision` or mismatched App ID caught only when uploading/installing | `ipakit provision` & `inspect-ipa` catch expiration and `application-identifier` mismatches early |
| Testing whether Mach-O `LC_CODE_SIGNATURE` page slots were invalidated requires a Mac | Parses `CS_SuperBlob` + verifies every 4 KiB SHA-256 slot & special slot offline |

---

## 🏗️ Architecture Explained

```mermaid
flowchart LR
    IPA["MyApp.ipa / embedded.mobileprovision"] -->|provision / inspect-ipa| PROV["ipakit.provision<br/>CMS Plist Extractor +<br/>Expiry &amp; Bundle ID Linter"]
    MACHO["64-bit LE Mach-O"] -->|adhoc-sign| SIGN["ipakit.codesig<br/>Write LC_CODE_SIGNATURE +<br/>__LINKEDIT BEFORE Hashing"]
    SIGN --> VER["ipakit.codesig<br/>Verify CS_SuperBlob +<br/>4 KiB SHA-256 Page Slots"]
```

| Module | Responsibility |
|---|---|
| `ipakit/provision.py` | Extracts XML plists from DER CMS `.mobileprovision` files and validates expiry dates & App ID patterns |
| `ipakit/codesig.py` | Parses & builds big-endian `CS_SuperBlob` (`0xFADE0CC0`), `CS_CodeDirectory` (`0xFADE0C02`, SHA-256), `CS_Entitlements` (`0xFADE7171`), and `LC_CODE_SIGNATURE` commands |
| `ipakit/__main__.py` | CLI entrypoint (`provision`, `adhoc-sign`, `verify-macho`, `inspect-ipa`) |

---

## ⚙️ Core Logic Explained

1. **CMS `.mobileprovision` Linter (`ipakit.provision`)**: Locates the embedded `<plist>...</plist>` slice inside the binary DER SignedData envelope, parses `ExpirationDate`, `ApplicationIdentifierPrefix`, and `Entitlements["application-identifier"]`, and checks prefix-stripped glob matching (`fnmatchcase`) against your app's `CFBundleIdentifier`.
2. **Atomic Mach-O `LC_CODE_SIGNATURE` Ordering (`ipakit.codesig`)**: Since `LC_CODE_SIGNATURE` resides inside page `0` of the Mach-O header, hashing code pages *before* writing `LC_CODE_SIGNATURE` would immediately invalidate slot 0! `adhoc_sign_macho64()` calculates exact `CS_SuperBlob` length first, commits `LC_CODE_SIGNATURE` and updated `__LINKEDIT` filesize into the Mach-O header, **and then** hashes every 4096-byte page plus special slots (`Requirements`, `Entitlements`, `Info.plist`) and appends the SuperBlob.

> [!IMPORTANT]
> **Signing Scope:** `adhoc_sign_macho64()` generates valid ad-hoc signatures (`flags = 0x2`) for local verification & cross-OS inspection; distributing signed builds to App Store or non-jailbroken iOS devices still requires an Apple Developer CMS signature generated with your authorized Apple certificate.

---

## 🚀 How to Use

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/ipakit

# 1. Inspect & lint a .mobileprovision profile against a bundle ID
ipakit provision embedded.mobileprovision --bundle-id com.example.app

# 2. Ad-hoc sign & verify a 64-bit little-endian Mach-O executable
ipakit adhoc-sign MyApp --id com.example.app -o MyApp.signed
ipakit verify-macho MyApp.signed

# 3. Inspect a packaged .ipa (Info.plist + profile + binary signature)
ipakit inspect-ipa MyApp.ipa
```

<details>
<summary>📋 Sample Output (<code>ipakit verify-macho</code>)</summary>

```text
Ad-hoc signed Mach-O -> app.signed
Mach-O Signature OK: {'identifier': 'com.example.smoke', 'cdhash': '41b4a0cbacc33e9e38f76bc701d7ac8b3c2270ff4d9f9fb72bf49f06dca23dd5', 'adhoc': True, 'code_slots_verified': 2, 'entitlements': None}
```

</details>

---

## 📖 CLI Reference

| Command | Options | Purpose |
|---|---|---|
| `ipakit provision <profile>` | `--bundle-id <id>` | Extract profile XML, check expiration & verify `application-identifier` match |
| `ipakit adhoc-sign <macho>` | `--id <bundle-id>` *(req)*, `-o <out>` | Attach/replace ad-hoc `LC_CODE_SIGNATURE` SuperBlob on 64-bit LE Mach-O |
| `ipakit verify-macho <macho>` | — | Verify `CS_SuperBlob` magic, CodeDirectory `cdhash`, and all 4 KiB SHA-256 slots |
| `ipakit inspect-ipa <ipa>` | — | Inspect `Payload/*.app/Info.plist`, embedded profile, and executable code signature |

---

## 🤖 GitHub Actions CI Recipe

```yaml
- name: Lint iOS .ipa profile & verify Mach-O code slots on Linux
  run: |
    pip install git+https://github.com/DeadFromInside-skibidi/ipakit
    ipakit provision path/to/embedded.mobileprovision --bundle-id com.example.app
    ipakit inspect-ipa dist/MyApp.ipa
```

---

## 🧪 Development & Testing

```powershell
git clone https://github.com/DeadFromInside-skibidi/ipakit
cd ipakit
pip install -e .
python -m unittest discover -s tests -v
```

## 📄 License

[MIT](LICENSE)
