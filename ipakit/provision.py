"""
ipakit.provision — Apple .mobileprovision CMS/Plist Inspector & Linter
======================================================================
Extracts the embedded XML plist from DER CMS/PKCS#7 ``.mobileprovision``
files, validates App ID prefixes against bundle identifiers, checks profile
expiration, and reports devices, certificates and entitlements.
"""

from __future__ import annotations

import datetime
import fnmatch
import plistlib
from typing import Any, Dict, List, Optional


def parse_mobileprovision(data: bytes) -> Dict[str, Any]:
    """Extract and decode the XML plist embedded in a ``.mobileprovision`` file."""
    if not data:
        raise ValueError("Mobileprovision file is empty")
    if data.startswith(b"bplist00"):
        raise ValueError("Binary plist profiles are not supported; expected CMS-wrapped XML")
    start = data.find(b"<?xml")
    if start == -1:
        start = data.find(b"<plist")
    if start == -1:
        raise ValueError(
            "Invalid .mobileprovision: no embedded XML plist found "
            "(is the file the raw plist or a .cer certificate?)"
        )
    end = data.find(b"</plist>", start)
    if end == -1:
        raise ValueError("Invalid .mobileprovision: embedded plist has no closing </plist>")
    try:
        info = plistlib.loads(data[start: end + len(b"</plist>")])
    except plistlib.InvalidFileException as exc:
        raise ValueError(f"Embedded profile plist is not valid XML: {exc}") from None
    if not isinstance(info, dict):
        raise ValueError("Mobileprovision payload is not a plist dictionary")
    return info


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def wrap_synthetic_mobileprovision(profile_dict: Dict[str, Any]) -> bytes:
    """Wrap a profile plist in a valid DER ``SignedData``-shaped envelope (for offline tests)."""
    xml = plistlib.dumps(profile_dict, fmt=plistlib.FMT_XML)
    oid = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"  # 1.2.840.113549.1.7.2
    content = b"\x04" + _der_len(len(xml)) + xml              # OCTET STRING
    body = oid + b"\xa0" + _der_len(len(content)) + content   # [0] EXPLICIT
    return b"\x30" + _der_len(len(body)) + body


def _as_utc(value: Any) -> Optional[datetime.datetime]:
    if not isinstance(value, datetime.datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=datetime.timezone.utc)
    return value.astimezone(datetime.timezone.utc)


def _profile_pattern(profile: Dict[str, Any]) -> str:
    entitlements = profile.get("Entitlements") or {}
    if not isinstance(entitlements, dict):
        return ""
    return str(entitlements.get("application-identifier") or "")


def _strip_team_prefix(pattern: str, prefixes: Any) -> str:
    if isinstance(prefixes, (list, tuple)):
        for prefix in prefixes:
            marker = f"{prefix}."
            if pattern.startswith(marker):
                return pattern[len(marker):]
    return pattern


def lint_mobileprovision(
    profile: Dict[str, Any],
    *,
    bundle_id: Optional[str] = None,
    warn_days: int = 30,
    now_utc: Optional[datetime.datetime] = None,
) -> List[str]:
    """Return blocking errors for a profile (expiry, App ID mismatch, missing fields)."""
    errors: List[str] = []
    now = now_utc or datetime.datetime.now(datetime.timezone.utc)
    expires = _as_utc(profile.get("ExpirationDate"))
    if expires is None:
        errors.append("Profile has no readable ExpirationDate")
    elif expires < now:
        errors.append(f"Provisioning profile expired on {expires.isoformat()}")

    entitlements = profile.get("Entitlements")
    if not isinstance(entitlements, dict):
        errors.append("Profile has no Entitlements dictionary")
        return errors

    pattern = _profile_pattern(profile)
    if not pattern:
        errors.append("Entitlements has no application-identifier")
    elif bundle_id:
        app_pattern = _strip_team_prefix(pattern, profile.get("ApplicationIdentifierPrefix"))
        if not fnmatch.fnmatchcase(bundle_id, app_pattern):
            errors.append(
                f"Bundle ID {bundle_id!r} does not match profile app ID {app_pattern!r}"
            )

    prefixes = profile.get("ApplicationIdentifierPrefix") or []
    teams = profile.get("TeamIdentifier") or []
    if isinstance(prefixes, (list, tuple)) and isinstance(teams, (list, tuple)) and teams:
        if prefixes and not set(teams) & set(prefixes):
            errors.append(
                f"TeamIdentifier {list(teams)} does not match ApplicationIdentifierPrefix "
                f"{list(prefixes)}"
            )
    return errors


def lint_warnings(
    profile: Dict[str, Any],
    *,
    warn_days: int = 30,
    now_utc: Optional[datetime.datetime] = None,
) -> List[str]:
    """Return non-blocking warnings (expiry soon, missing UUID, no certificates, ...)."""
    warnings: List[str] = []
    now = now_utc or datetime.datetime.now(datetime.timezone.utc)
    expires = _as_utc(profile.get("ExpirationDate"))
    if expires is not None and expires >= now and (expires - now).days < warn_days:
        warnings.append(
            f"Profile expires in {(expires - now).days} day(s) on {expires.date().isoformat()}"
        )
    if not profile.get("UUID"):
        warnings.append("Profile has no UUID")
    certs = profile.get("DeveloperCertificates")
    if not isinstance(certs, (list, tuple)) or not certs:
        warnings.append("Profile embeds no DeveloperCertificates")
    entitlements = profile.get("Entitlements") or {}
    if isinstance(entitlements, dict) and entitlements.get("get-task-allow") and not profile.get(
        "ProvisionedDevices"
    ) and not profile.get("ProvisionsAllDevices"):
        warnings.append(
            "get-task-allow is true but the profile registers no devices "
            "(development profile with an empty device list?)"
        )
    return warnings


def profile_summary(
    profile: Dict[str, Any],
    *,
    warn_days: int = 30,
    now_utc: Optional[datetime.datetime] = None,
) -> Dict[str, Any]:
    """Human/JSON-friendly summary of a provisioning profile."""
    now = now_utc or datetime.datetime.now(datetime.timezone.utc)
    expires = _as_utc(profile.get("ExpirationDate"))
    entitlements = profile.get("Entitlements") or {}
    devices = profile.get("ProvisionedDevices") or []
    return {
        "name": profile.get("Name") or profile.get("AppIDName"),
        "app_id_name": profile.get("AppIDName"),
        "team_identifiers": profile.get("TeamIdentifier") or [],
        "application_identifier": entitlements.get("application-identifier")
        if isinstance(entitlements, dict) else None,
        "uuid": profile.get("UUID"),
        "expires": expires.isoformat() if expires else None,
        "expired": bool(expires and expires < now),
        "days_remaining": (expires - now).days if expires else None,
        "device_count": len(devices) if isinstance(devices, (list, tuple)) else 0,
        "provisions_all_devices": bool(profile.get("ProvisionsAllDevices")),
        "get_task_allow": bool(entitlements.get("get-task-allow"))
        if isinstance(entitlements, dict) else None,
        "entitlements": sorted(entitlements.keys()) if isinstance(entitlements, dict) else [],
        "developer_certificates": len(profile.get("DeveloperCertificates") or []),
        "errors": lint_mobileprovision(profile, warn_days=warn_days, now_utc=now),
        "warnings": lint_warnings(profile, warn_days=warn_days, now_utc=now),
    }
