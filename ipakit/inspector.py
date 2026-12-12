"""
ipakit.inspector — Unified IPA / Profile / Mach-O Inspection & Verification
==========================================================================
Shared between ``ipakit inspect`` / ``ipakit verify`` and ``ipakit gui``.

Checks that iOS releases fail on, without a Mac:

* the main executable, every framework, app extension, Watch app and App Clip
  must be present and carry a valid ``LC_CODE_SIGNATURE``;
* nested bundles must be signed with the same bundle identifier as their
  ``Info.plist``;
* ``embedded.mobileprovision`` must not be expired and its app ID must match
  the bundle ID;
* the ZIP itself must not have CRC errors or path-traversal entry names.
"""

from __future__ import annotations

import hashlib
import io
import plistlib
import zipfile
from typing import Any, Dict, List, Optional

from .codesig import FAT_MAGIC, FAT_MAGIC_64, MH_MAGIC, MH_MAGIC_64, inspect_macho, verify_macho64_signature
from .provision import (
    lint_mobileprovision,
    lint_warnings,
    parse_mobileprovision,
    profile_summary,
)

_FAT_BYTES = (FAT_MAGIC, FAT_MAGIC_64)
JAVA_CLASS_MAGIC = 0xCAFEBABE


def _is_macho(raw: bytes) -> bool:
    if len(raw) < 4:
        return False
    le = int.from_bytes(raw[:4], "little")
    be = int.from_bytes(raw[:4], "big")
    if be in _FAT_BYTES:
        # 0xCAFEBABE is shared with Java class files; the arch table tells them apart.
        try:
            count = int.from_bytes(raw[4:8], "big")
        except Exception:  # noqa: BLE001
            return False
        return 1 <= count <= 64
    return le in (MH_MAGIC_64, MH_MAGIC)


def _read_plist(zf: zipfile.ZipFile, name: str) -> Dict[str, Any]:
    try:
        info = plistlib.loads(zf.read(name))
    except (plistlib.InvalidFileException, ValueError, KeyError) as exc:
        raise ValueError(f"{name} is not a readable Info.plist: {exc}") from None
    if not isinstance(info, dict):
        raise ValueError(f"{name} does not contain a plist dictionary")
    return info


def _code_item(
    zf: zipfile.ZipFile,
    names: List[str],
    prefix: str,
    kind: str,
) -> Dict[str, Any]:
    """Inspect one code item (app, framework, extension, watch app, app clip)."""
    item: Dict[str, Any] = {
        "kind": kind,
        "path": prefix,
        "bundle_id": None,
        "executable": None,
        "signed": None,
        "signature": None,
        "issues": [],
    }
    plist_name = prefix + "Info.plist"
    if plist_name not in names:
        item["issues"].append(f"{kind} {prefix} has no Info.plist")
        return item
    try:
        info = _read_plist(zf, plist_name)
    except ValueError as exc:
        item["issues"].append(str(exc))
        return item
    item["bundle_id"] = info.get("CFBundleIdentifier")
    item["executable"] = info.get("CFBundleExecutable")
    item["version"] = info.get("CFBundleShortVersionString")
    if not item["executable"]:
        item["issues"].append(f"{kind} {prefix} Info.plist has no CFBundleExecutable")
        return item
    exe_name = prefix + str(item["executable"])
    if exe_name not in names:
        item["issues"].append(f"{kind} {prefix} executable {item['executable']!r} is missing")
        return item
    raw = zf.read(exe_name)
    try:
        signature = verify_macho64_signature(raw)
    except ValueError as exc:
        item["signed"] = False
        item["issues"].append(f"{kind} {prefix} signature is invalid: {exc}")
        return item
    item["signed"] = True
    item["signature"] = signature
    signed_id = signature.get("identifier")
    if signed_id and item["bundle_id"] and signed_id != item["bundle_id"]:
        item["issues"].append(
            f"{kind} {prefix} signed identifier {signed_id!r} does not match "
            f"CFBundleIdentifier {item['bundle_id']!r}"
        )
    if not signature.get("adhoc"):
        item.setdefault("notes", []).append(
            f"{kind} {prefix} uses a certificate signature; file hashes were verified, "
            "but the CMS signature/certificate chain is not checked"
        )
    if prefix + "_CodeSignature/CodeResources" not in names:
        item["issues"].append(f"{kind} {prefix} has no _CodeSignature/CodeResources")
    return item


def inspect_ipa(
    path: str,
    raw: Optional[bytes] = None,
    check_crc: bool = True,
    warn_days: int = 30,
) -> Dict[str, Any]:
    """Inspect an ``.ipa``: bundle metadata, profile, main signature and nested code items."""
    if raw is None:
        with open(path, "rb") as fh:
            raw = fh.read()
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw), "r")
    except zipfile.BadZipFile as exc:
        raise ValueError(f"{path} is not a valid ZIP/IPA: {exc}") from None

    with zf:
        names = zf.namelist()
        if not any(n.startswith("Payload/") for n in names):
            raise ValueError("IPA has no Payload/ directory (not an iOS app archive)")
        app_plists = [
            n for n in names
            if n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2
        ]
        if not app_plists:
            raise ValueError("IPA has no Payload/*.app/Info.plist")
        app_plist = app_plists[0]
        app_dir = app_plist[: -len("Info.plist")]
        info = _read_plist(zf, app_plist)
        bundle_id = info.get("CFBundleIdentifier")

        issues: List[str] = []
        warnings: List[str] = []

        traversal = [n for n in names if n.startswith("/") or ".." in n.split("/")]
        if traversal:
            issues.append(f"IPA contains path-traversal entry names (e.g. {traversal[0]!r})")
        if check_crc:
            bad = zf.testzip()
            if bad:
                issues.append(f"ZIP CRC check failed for {bad!r}")

        main = _code_item(zf, names, app_dir, "app")
        if main["bundle_id"] and bundle_id and main["bundle_id"] != bundle_id:
            issues.append(
                f"main executable bundle ID {main['bundle_id']!r} does not match "
                f"Info.plist {bundle_id!r}"
            )

        issues.extend(main["issues"])

        profile_info: Optional[Dict[str, Any]] = None
        profile_path = app_dir + "embedded.mobileprovision"
        if profile_path in names:
            try:
                profile = parse_mobileprovision(zf.read(profile_path))
                profile_info = profile_summary(profile, warn_days=warn_days)
                issues.extend(lint_mobileprovision(profile, bundle_id=bundle_id))
                warnings.extend(lint_warnings(profile, warn_days=warn_days))
            except ValueError as exc:
                issues.append(f"embedded.mobileprovision cannot be parsed: {exc}")
        else:
            issues.append("app has no embedded.mobileprovision (cannot be installed on a device)")

        nested: List[Dict[str, Any]] = []
        for suffix, kind in (
            (".framework/Info.plist", "framework"),
            (".appex/Info.plist", "app extension"),
        ):
            for name in sorted(names):
                if not name.startswith(app_dir) or not name.endswith(suffix):
                    continue
                prefix = name[: -len("Info.plist")]
                nested.append(_code_item(zf, names, prefix, kind))
        for container, kind in (("Watch/", "watch app"), ("AppClips/", "app clip")):
            for name in sorted(names):
                marker = app_dir + container
                if name.startswith(marker) and name.endswith(".app/Info.plist") and "/" not in name[len(marker):-len(".app/Info.plist")]:
                    nested.append(_code_item(zf, names, name[: -len("Info.plist")], kind))

        for item in nested:
            issues.extend(item["issues"])

        return {
            "kind": "ipa",
            "path": path,
            "size": len(raw),
            "app_path": app_dir,
            "app_name": app_dir.split("/")[1][: -len(".app")],
            "bundle_id": bundle_id,
            "version": info.get("CFBundleShortVersionString"),
            "build": info.get("CFBundleVersion"),
            "minimum_os": info.get("MinimumOSVersion"),
            "executable": main["executable"],
            "file_count": len(names),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "signature": main["signature"],
            "signature_error": None if main["signed"] else next(
                (i for i in main["issues"] if "signature" in i), None
            ),
            "profile": profile_info,
            "nested": nested,
            "has_swift_support": any(n.startswith("SwiftSupport/") for n in names),
            "has_itunes_metadata": "iTunesMetadata.plist" in names,
            "issues": issues,
            "warnings": warnings,
        }


def inspect_profile(
    path: str,
    raw: Optional[bytes] = None,
    warn_days: int = 30,
) -> Dict[str, Any]:
    """Inspect a ``.mobileprovision`` file and return its summary plus lint results."""
    if raw is None:
        with open(path, "rb") as fh:
            raw = fh.read()
    profile = parse_mobileprovision(raw)
    summary = profile_summary(profile, warn_days=warn_days)
    return {
        "kind": "profile",
        "path": path,
        "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        **summary,
        "issues": summary["errors"],
    }


def inspect_target(path: str, warn_days: int = 30) -> Dict[str, Any]:
    """Auto-detect ``.ipa``, ``.mobileprovision`` or Mach-O and inspect it."""
    with open(path, "rb") as fh:
        raw = fh.read()
    if raw[:4] == b"PK\x03\x04" or raw[:4] == b"PK\x05\x06":
        return inspect_ipa(path, raw, warn_days=warn_days)
    if _is_macho(raw):
        info = inspect_macho(raw)
        info.update({"path": path, "sha256": hashlib.sha256(raw).hexdigest()})
        return info
    if raw.startswith(b"bplist00") or b"<?xml" in raw[:4096] or raw.lstrip()[:7] == b"<plist>":
        return inspect_profile(path, raw, warn_days=warn_days)
    raise ValueError(
        f"Unrecognised file: {path} (expected .ipa/.zip, .mobileprovision or a 64-bit Mach-O)"
    )


def verify_target(path: str, warn_days: int = 30) -> Dict[str, Any]:
    """Verify a target and return ``{ok, problems, ...}`` for CI use."""
    info = inspect_target(path, warn_days=warn_days)
    problems: List[str] = list(info.get("issues") or [])
    kind = info["kind"]
    if kind == "ipa":
        if info.get("signature") is None and info.get("signature_error") is None:
            problems.append("main executable is not signed")
    elif kind == "macho":
        signature = info.get("signature")
        if info.get("fat"):
            for item in info.get("slices", []):
                if item.get("error"):
                    problems.append(f"{item.get('cpu')}: {item['error']}")
        elif signature is None:
            problems.append(info.get("signature_error") or "Mach-O is not signed")
    info["problems"] = problems
    info["ok"] = not problems
    return info
