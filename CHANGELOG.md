# Changelog

## 0.2.0

Correctness and usability pass. The ad-hoc writer now emits a structurally
correct CodeDirectory, IPA inspection checks every nested code item, and all
commands gained JSON output plus a GUI.

### Added
- `ipakit inspect` (auto-detects `.ipa`, `.mobileprovision`, Mach-O) and
  `ipakit verify` (multi-target, exits `1` on failure), both with `--json`.
- `ipakit.inspector`: IPA inspection covers the main app, every
  `Frameworks/*.framework`, `PlugIns/*.appex`, Watch app and App Clip —
  presence, signature validity, signed identifier vs `CFBundleIdentifier`,
  `_CodeSignature/CodeResources`, ZIP CRC errors and path-traversal names.
- `ipakit gui` / `ipakit-gui`: 3-tab Tkinter window (IPA, Profile, Mach-O),
  including ad-hoc signing with an entitlements plist.
- `adhoc-sign --entitlements FILE`, `--info-plist FILE` and `--json`;
  in-place signing writes `<file>.bak` first and verifies the result before writing.
- `provision --warn-days`, `inspect-ipa --no-crc`, `--fail-on-issues`, `--json`.
- SHA-1 CodeDirectory support (older App Store builds) in addition to SHA-256.
- Universal ("fat") Mach-O verification with per-architecture results.
- `inspect_macho()` for describing thinned and fat binaries.

### Changed
- CodeDirectory v0x20100 now gets its real 48-byte header (with
  `scatterOffset`) and the writer sets `identOffset` to match, so Apple tools
  read the identifier correctly.
- Signing refuses a binary whose header pad cannot hold `LC_CODE_SIGNATURE`
  and tells you to relink with `-Wl,-headerpad,0x1000`; it also refuses fat
  binaries (use `lipo`), 32-bit binaries, NUL in identifiers and a missing
  `__LINKEDIT`.
- `cdhash` is now the Apple-style 20-byte truncated hash (40 hex chars).
- Mach-O parsing validates `ncmds`/`sizeofcmds`, every command size and the
  SuperBlob bounds instead of raising `struct.error`.
- Verification also checks special slots (Requirements, Entitlements) and the
  `nCodeSlots == ceil(codeLimit/pageSize)` invariant.
- Profile linter reports missing `Entitlements`/`application-identifier`,
  team/prefix mismatch, expiry, and warnings for expiring soon, missing UUID,
  no developer certificates and `get-task-allow` without devices.
- `wrap_synthetic_mobileprovision()` writes correct DER lengths for its test
  envelope; profile parsing rejects empty/binary/truncated files with clear errors.
- CLI output is human-readable (profile/IPA/Mach-O summaries) instead of raw
  `repr(dict)` dumps.

### Fixed
- A CodeDirectory declaring version `0x20100` wrote a 44-byte header, so
  `identOffset` pointed 4 bytes into where other parsers read `scatterOffset`.
- Cross-checking `LC_CODE_SIGNATURE` now happens before truncation, so a stale
  `dataoff` can no longer cut a live binary or leave the old signature behind.
- Special slots were never re-hashed, so a modified `CS_Entitlements` blob
  passed verification.
- A missing `__LINKEDIT` segment, a missing header pad, a fat binary, a 32-bit
  binary or a NUL in the identifier produced a corrupt output file; each now
  raises a clear error before anything is written.
- `parse_mobileprovision` could raise `plistlib`/`IndexError` details for
  malformed input; every bad file now gives one actionable `ValueError`.
- `inspect-ipa` printed a raw `repr(dict)` and ignored frameworks, extensions,
  CRC errors and identifier mismatches.

## 0.1.0

Initial public release.

### Added
- `.mobileprovision` CMS plist extractor & expiry/wildcard App ID linter (`ipakit.provision`).
- Pure-Python 64-bit LE Mach-O `LC_CODE_SIGNATURE` (`CS_SuperBlob` + 4 KiB page SHA-256 `CS_CodeDirectory` + `CS_Entitlements`) verifier and ad-hoc signer (`ipakit.codesig`).
- CLI (`ipakit`) supporting `.ipa`, `.mobileprovision`, and raw Mach-O binaries.
