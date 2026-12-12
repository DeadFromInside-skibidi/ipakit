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
| `ipakit/codesig.py` | Parses & builds big-endian `CS_SuperBlob` (`0xFADE0CC0`), `CS_CodeDirectory` (`0xFADE0C02`, SHA-1/SHA-256, thin and fat Mach-O), `CS_Entitlements` (`0xFADE7171`), and `LC_CODE_SIGNATURE` commands |
| `ipakit/inspector.py` | Shared IPA/profile/Mach-O inspection & verification (nested code items, CRC, path traversal) |
| `ipakit/__main__.py` | CLI entrypoint (`provision`, `adhoc-sign`, `verify-macho`, `inspect-ipa`, `inspect`, `verify`, `gui`) |
| `ipakit/gui.py` | Tkinter desktop multitool (IPA, Profile, Mach-O tabs) |

---

## ⚙️ Core Logic Explained

1. **CMS `.mobileprovision` Linter (`ipakit.provision`)**: Locates the embedded `<plist>...</plist>` slice inside the binary DER SignedData envelope, parses `ExpirationDate`, `ApplicationIdentifierPrefix`, and `Entitlements["application-identifier"]`, and checks prefix-stripped glob matching (`fnmatchcase`) against your app's `CFBundleIdentifier`.
2. **Atomic Mach-O `LC_CODE_SIGNATURE` Ordering (`ipakit.codesig`)**: Since `LC_CODE_SIGNATURE` resides inside page `0` of the Mach-O header, hashing code pages *before* writing `LC_CODE_SIGNATURE` would immediately invalidate slot 0! `adhoc_sign_macho64()` calculates the exact `CS_SuperBlob` length first, commits `LC_CODE_SIGNATURE` and the updated `__LINKEDIT` filesize into the Mach-O header, **and then** hashes every 4096-byte page plus special slots (`Requirements`, `Entitlements`, `Info.plist`) and appends the SuperBlob. The CodeDirectory uses version `0x20100` with its real 48-byte header (including `scatterOffset`), so `codesign`-style parsers read `identOffset` correctly.
3. **Read-back verification**: every signer run re-verifies the produced file before it writes it, and `verify` re-hashes code slots **and** special slots, checks `nCodeSlots == ceil(codeLimit/pageSize)`, the SuperBlob bounds and the `cdhash`. Universal (fat) binaries are verified per architecture.

> [!IMPORTANT]
> **Signing Scope:** `adhoc_sign_macho64()` generates valid ad-hoc signatures (`flags = 0x2`) for local verification & cross-OS inspection; distributing signed builds to App Store or non-jailbroken iOS devices still requires an Apple Developer CMS signature generated with your authorized Apple certificate. IPAKit checks **file hashes**, not the CMS signature or the certificate chain.

> [!TIP]
> **Header pad:** a Mach-O only has space for `LC_CODE_SIGNATURE` if it was linked with `-Wl,-headerpad,0x1000` (or `-headerpad_max_install_names`). IPAKit refuses to sign when the load commands reach the first segment, and tells you to relink instead of corrupting the binary.

---

## 🚀 How to Use

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/ipakit

# 1. Inspect & lint a .mobileprovision profile against a bundle ID
ipakit provision embedded.mobileprovision --bundle-id com.example.app

# 2. Ad-hoc sign & verify a 64-bit little-endian Mach-O executable
ipakit adhoc-sign MyApp --id com.example.app --entitlements MyApp.entitlements -o MyApp.signed
ipakit verify-macho MyApp.signed

# 3. Inspect a packaged .ipa (Info.plist + profile + nested signatures)
ipakit inspect-ipa MyApp.ipa

# 4. One-shot inspection/verification of any target, machine-readable with --json
ipakit inspect MyApp.ipa --json
ipakit verify dist/*.ipa dist/*.mobileprovision

# 5. Desktop GUI
ipakit gui        # or: ipakit-gui
```

<details>
<summary>📋 Sample Output (<code>ipakit verify-macho</code>)</summary>

```text
Ad-hoc signed app.signed (8,192 B, cdhash 41b4a0cbacc33e9e38f76bc701d7ac8b3c2270f)
Mach-O Signature OK: com.example.smoke | SHA256 | cdhash 41b4a0cbacc33e9e38f76bc701d7ac8b3c2270f | ad-hoc True | 2 code slots, 2 special slots verified
App: Smoke (com.demo.smoke)
Signature: com.demo.smoke | SHA256 | cdhash 6a316e3cdb68b52f8916c1f4a00342987645b7b8 | ad-hoc True | 2 code slots
Profile: Smoke App | app ID ABC1234567.com.demo.* | expires 2027-12-12T10:54:18+00:00 (364 days) | devices 1
```

</details>

---

## 📖 CLI Reference

| Command | Options | Purpose |
|---|---|---|
| `ipakit provision <profile>` | `--bundle-id <id>`, `--warn-days`, `--json` | Extract profile XML, check expiration, App ID/team match, devices, certificates & entitlements |
| `ipakit adhoc-sign <macho>` | `--id <bundle-id>` *(req)*, `--entitlements <plist>`, `--info-plist <plist>`, `-o <out>`, `--json` | Attach/replace an ad-hoc `LC_CODE_SIGNATURE` SuperBlob (writes `<file>.bak` when signing in place) |
| `ipakit verify-macho <macho>` | `--json` | Verify SuperBlob bounds, code slots, special slots and `cdhash` (thin or fat) |
| `ipakit inspect-ipa <ipa>` | `--no-crc`, `--fail-on-issues`, `--warn-days`, `--json` | Inspect the app, profile, main binary and every framework/extension/Watch app/App Clip |
| `ipakit inspect <target>` | `--json` | Auto-detect `.ipa`, `.mobileprovision` or Mach-O |
| `ipakit verify <targets...>` | `--json` | Verify one or more targets; exits `1` on any failure |
| `ipakit gui` | — | Launch the Tkinter desktop GUI |

---

## 🖥️ Desktop GUI

`ipakit gui` (or `ipakit-gui`) opens a three-tab Tkinter window:

- **IPA** — bundle ID, version, profile expiry/devices, signature cdhash, and a per-item list of nested frameworks/extensions with their signature state, plus every issue and warning.
- **Profile** — name, App ID, team, UUID, expiry, device count, entitlements and lint results.
- **Mach-O** — verify a signature (thin or fat), show JSON, and ad-hoc sign with an identifier plus an optional entitlements plist.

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
