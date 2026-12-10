<div align="center">

# 📱 IPAKit

### Cross-Platform iOS `.ipa`, `.mobileprovision` & Mach-O `LC_CODE_SIGNATURE` Toolkit

*Inspect CMS `.mobileprovision` profiles/entitlements, verify Apple `CS_SuperBlob` page SHA-256 hashes, and ad-hoc sign 64-bit Mach-O binaries from Linux or Windows — without Xcode*

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Dependencies: Pure Stdlib](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## ⚡ Quick Start

```powershell
pip install -e .
ipakit provision embedded.mobileprovision --bundle-id com.example.app
ipakit adhoc-sign MyApp --id com.example.app -o MyApp.signed
ipakit verify-macho MyApp.signed
ipakit inspect-ipa MyApp.ipa
```

## 🧪 Testing & Scope

```powershell
python -m unittest discover -s tests -v
```

*(Note: Supports pure-Python `.mobileprovision` XML/CMS linting, 64-bit Mach-O ad-hoc `CS_SuperBlob` signing, and SHA-256 page verification; App Store / device trust signing still requires an Apple Developer certificate and CMS signature payload.)*
