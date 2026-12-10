# Changelog

## 0.1.0

Initial public release.

### Added
- `.mobileprovision` CMS plist extractor & expiry/wildcard App ID linter (`ipakit.provision`).
- Pure-Python 64-bit LE Mach-O `LC_CODE_SIGNATURE` (`CS_SuperBlob` + 4 KiB page SHA-256 `CS_CodeDirectory` + `CS_Entitlements`) verifier and ad-hoc signer (`ipakit.codesig`).
- CLI (`ipakit`) supporting `.ipa`, `.mobileprovision`, and raw Mach-O binaries (`tests/test_ipakit.py`).
