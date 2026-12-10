"""
ipakit.provision — Apple .mobileprovision CMS/Plist Inspector & Linter
======================================================================
Extracts the embedded XML plist from DER CMS/PKCS#7 ``.mobileprovision``
files, validates App ID prefixes against bundle identifiers, checks profile
expiration, and inspects UDIDs & entitlements.
"""

from __future__ import annotations

import datetime
import fnmatch
import plistlib
from typing import Any, Dict, List


def parse_mobileprovision(data: bytes) -> Dict[str, Any]:
    start = data.find(b"<?xml")
    if start == -1:
        start = data.find(b"<plist")
    end = data.find(b"</plist>", start)
    if start == -1 or end == -1:
        raise ValueError("Invalid .mobileprovision: embedded XML plist not found")
    plist_bytes = data[start: end + len(b"</plist>")]
    info = plistlib.loads(plist_bytes)
    if not isinstance(info, dict):
        raise ValueError("Mobileprovision payload is not a plist dictionary")
    return info


def wrap_synthetic_mobileprovision(profile_dict: Dict[str, Any]) -> bytes:
    """Wrap a profile plist dict inside a minimal CMS-like DER envelope (for offline tests)."""
    xml = plistlib.dumps(profile_dict, fmt=plistlib.FMT_XML)
    return b"\x30\x82\x04\x00\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02" + xml + b"\x00\x00"


def lint_mobileprovision(
    profile: Dict[str, Any],
    *,
    bundle_id: str | None = None,
    now_utc: datetime.datetime | None = None,
) -> List[str]:
    issues: List[str] = []
    now = now_utc or datetime.datetime.now(datetime.timezone.utc)
    exp = profile.get("ExpirationDate")
    if isinstance(exp, datetime.datetime):
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=datetime.timezone.utc)
        if exp < now:
            issues.append(f"Provisioning profile expired on {exp.isoformat()}")

    ent = profile.get("Entitlements", {})
    app_id = ent.get("application-identifier", "")
    team_prefixes = profile.get("ApplicationIdentifierPrefix", [])
    if bundle_id and app_id:
        pattern = app_id
        for pfx in team_prefixes:
            if pattern.startswith(f"{pfx}."):
                pattern = pattern[len(pfx) + 1:]
                break
        if not fnmatch.fnmatchcase(bundle_id, pattern):
            issues.append(f"Bundle ID {bundle_id!r} does not match profile pattern {app_id!r}")
    return issues
