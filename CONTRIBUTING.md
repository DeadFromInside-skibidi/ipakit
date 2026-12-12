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
| `ipakit/provision.py` | DER CMS XML plist extractor, expiry/App ID/team linter & profile summary |
| `ipakit/codesig.py` | 64-bit Mach-O `CS_SuperBlob` / `CS_CodeDirectory` verifier (SHA-1 & SHA-256, thin & fat) & ad-hoc signer |
| `ipakit/inspector.py` | IPA/profile/Mach-O inspection & verification (nested code items, CRC, path traversal) |
| `ipakit/__main__.py` | `ipakit` CLI entrypoint |
| `ipakit/gui.py` | Tkinter desktop GUI |

## Ground Rules

- **Never hash page 0 before the load commands are final.** `LC_CODE_SIGNATURE` and the `__LINKEDIT` filesize must be written first.
- **Keep the CodeDirectory layout honest.** Version `0x20100` means a 48-byte header with `scatterOffset`; `identOffset`, `hashOffset` and `nSpecialSlots` must agree with the bytes you write.
- **Check special slots and `nCodeSlots`**, not only the code pages; otherwise a modified entitlements blob passes.
- **Refuse instead of corrupting.** No header pad, no `__LINKEDIT`, fat binary, 32-bit binary or NUL identifier must raise `ValueError` before anything is written.
- **Read back what you write** (signing verifies its own output), and back up a file before an in-place change.
- **Do not claim more than you check**: file hashes are verified; the CMS signature and certificate chain are not.
- Bounds-check every offset read from a file; raise `ValueError` with context, never `struct.error`.
