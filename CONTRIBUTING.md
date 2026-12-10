# Contributing to IPAKit

Thanks for helping improve **IPAKit**! Contributions should keep `.mobileprovision` inspection and `LC_CODE_SIGNATURE` verification purely stdlib across Windows, Linux, and macOS.

## Setup

```powershell
git clone https://github.com/DeadFromInside-skibidi/ipakit
cd ipakit
pip install -e .
python -m unittest discover -s tests -v
```

## Codebase Map

| Module | Role |
|---|---|
| `ipakit/provision.py` | DER CMS XML plist extractor & expiry/bundle-ID linter |
| `ipakit/codesig.py` | 64-bit Mach-O `CS_SuperBlob` / `CS_CodeDirectory` verifier & ad-hoc signer |
| `ipakit/__main__.py` | `ipakit` CLI entrypoint |
