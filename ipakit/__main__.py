"""
ipakit.__main__ — Command-Line Interface
========================================
    ipakit provision foo.mobileprovision [--bundle-id com.example.app]
    ipakit adhoc-sign MyApp --id com.example.app [-o MyApp.signed]
    ipakit verify-macho MyApp
    ipakit inspect-ipa MyApp.ipa
    ipakit inspect thing.ipa|profile.mobileprovision|MyApp [--json]
    ipakit verify dist/*.ipa [--json]
    ipakit gui
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import shutil
import sys
import zipfile
from typing import Any, Dict, List

from . import __version__
from .codesig import adhoc_sign_macho64, verify_macho64_signature
from .inspector import inspect_ipa, inspect_target, inspect_profile, verify_target
from .provision import parse_mobileprovision


def _dump(obj: Any) -> str:
    def default(value: Any) -> Any:
        if isinstance(value, (bytes, bytearray)):
            return value.hex()
        return str(value)

    return json.dumps(obj, indent=2, default=default)


def _read(path: str, what: str) -> bytes:
    if not os.path.isfile(path):
        raise FileNotFoundError(f"{what} not found: {path}")
    with open(path, "rb") as fh:
        return fh.read()


def _ipa_lines(info: Dict[str, Any]) -> List[str]:
    lines = [
        f"App: {info.get('app_name')} ({info.get('bundle_id')})",
        f"Version: {info.get('version')} ({info.get('build')}), min iOS {info.get('minimum_os')}",
        f"Files: {info.get('file_count')}, size {info.get('size'):,} B",
        f"Executable: {info.get('executable')}",
    ]
    signature = info.get("signature")
    if signature:
        lines.append(
            f"Signature: {signature.get('identifier')} | {signature.get('hash')} | "
            f"cdhash {signature.get('cdhash')} | ad-hoc {signature.get('adhoc')} | "
            f"{signature.get('code_slots_verified')} code slots"
        )
        ents = signature.get("entitlements")
        if isinstance(ents, dict):
            lines.append(f"Entitlements: {', '.join(sorted(ents))}")
    elif info.get("signature_error"):
        lines.append(f"Signature: INVALID ({info['signature_error']})")
    profile = info.get("profile")
    if profile:
        lines.append(
            f"Profile: {profile.get('name')} | app ID {profile.get('application_identifier')} | "
            f"expires {profile.get('expires')} ({profile.get('days_remaining')} days) | "
            f"devices {profile.get('device_count')}"
        )
    nested = info.get("nested") or []
    if nested:
        lines.append(f"Nested code items ({len(nested)}):")
        for item in nested:
            state = "signed" if item.get("signed") else "NOT SIGNED"
            lines.append(f"  [{state}] {item.get('kind')} {item.get('path')}")
    for issue in info.get("issues") or []:
        lines.append(f"ERROR: {issue}")
    for warning in info.get("warnings") or []:
        lines.append(f"warning: {warning}")
    return lines


def _profile_lines(info: Dict[str, Any]) -> List[str]:
    lines = [
        f"Name: {info.get('name')}",
        f"App ID: {info.get('application_identifier')}",
        f"Team: {', '.join(info.get('team_identifiers') or [])}",
        f"UUID: {info.get('uuid')}",
        f"Expires: {info.get('expires')} "
        f"({info.get('days_remaining')} days){' [EXPIRED]' if info.get('expired') else ''}",
        f"Devices: {info.get('device_count')} "
        f"(all devices: {info.get('provisions_all_devices')})",
        f"get-task-allow: {info.get('get_task_allow')}",
        f"Entitlements ({len(info.get('entitlements') or [])}): "
        f"{', '.join(info.get('entitlements') or [])}",
    ]
    for issue in info.get("issues") or []:
        lines.append(f"ERROR: {issue}")
    for warning in info.get("warnings") or []:
        lines.append(f"warning: {warning}")
    return lines


def _sig_line(sig: Dict[str, Any]) -> str:
    return (
        f"{sig.get('identifier')} | {sig.get('hash')} | cdhash {sig.get('cdhash')} | "
        f"ad-hoc {sig.get('adhoc')} | {sig.get('code_slots_verified')} code slots, "
        f"{sig.get('special_slots_verified')} special slots verified"
    )


def _macho_lines(info: Dict[str, Any]) -> List[str]:
    if info.get("fat"):
        slices = info.get("slices") or []
        lines = [f"Universal (fat) Mach-O, {len(slices)} slices"]
        for item in slices:
            state = (
                _sig_line(item) if item.get("identifier")
                else (item.get("signature_error") or item.get("error") or "unsigned")
            )
            lines.append(f"  {item.get('cpu')}: {state}")
        return lines
    size = info.get("size")
    head = f"Mach-O {info.get('cpu')}"
    if isinstance(size, int):
        head += f", {size:,} B"
    if info.get("commands"):
        head += f", {info['commands']} commands"
    lines = [head]
    sig = info.get("signature")
    if sig:
        lines.append(f"Signature: {_sig_line(sig)}")
        ents = sig.get("entitlements")
        if isinstance(ents, dict):
            lines.append(f"Entitlements: {', '.join(sorted(ents))}")
    else:
        lines.append(f"Signature: {info.get('signature_error') or 'not signed'}")
    return lines


def main(argv: List[str] | None = None) -> None:
    p = argparse.ArgumentParser(
        prog="ipakit",
        description="Cross-platform iOS .ipa / .mobileprovision / Mach-O signature tool",
    )
    p.add_argument("--version", action="version", version=f"ipakit {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pp = sub.add_parser("provision", help="inspect & lint a .mobileprovision file")
    pp.add_argument("profile")
    pp.add_argument("--bundle-id")
    pp.add_argument("--warn-days", type=int, default=30, help="warn when the profile expires sooner")
    pp.add_argument("--json", action="store_true")

    ps = sub.add_parser("adhoc-sign", help="attach ad-hoc LC_CODE_SIGNATURE to a 64-bit Mach-O")
    ps.add_argument("macho")
    ps.add_argument("--id", required=True, help="signing identifier (usually the bundle ID)")
    ps.add_argument("--entitlements", help="entitlements plist to embed")
    ps.add_argument("--info-plist", help="Info.plist whose hash fills special slot 1")
    ps.add_argument("-o", "--output")
    ps.add_argument("--json", action="store_true")

    pv = sub.add_parser("verify-macho", help="verify Mach-O LC_CODE_SIGNATURE page hashes")
    pv.add_argument("macho")
    pv.add_argument("--json", action="store_true")

    pi = sub.add_parser("inspect-ipa", help="inspect an .ipa Payload, profile & signatures")
    pi.add_argument("ipa")
    pi.add_argument("--no-crc", action="store_true", help="skip the ZIP CRC scan")
    pi.add_argument("--warn-days", type=int, default=30)
    pi.add_argument("--fail-on-issues", action="store_true", help="exit 1 when issues are found")
    pi.add_argument("--json", action="store_true")

    pin = sub.add_parser("inspect", help="auto-detect and inspect an .ipa, profile or Mach-O")
    pin.add_argument("target")
    pin.add_argument("--warn-days", type=int, default=30)
    pin.add_argument("--json", action="store_true")

    pvf = sub.add_parser("verify", help="verify .ipa / .mobileprovision / Mach-O targets (exit 1 on failure)")
    pvf.add_argument("targets", nargs="+")
    pvf.add_argument("--warn-days", type=int, default=30)
    pvf.add_argument("--json", action="store_true")

    sub.add_parser("gui", help="launch the desktop Tkinter GUI multitool")

    args = p.parse_args(argv)
    try:
        if args.cmd == "provision":
            info = inspect_profile(args.profile, warn_days=args.warn_days)
            raw_issues = info.get("issues") or []
            if args.bundle_id:
                profile = parse_mobileprovision(_read(args.profile, "Profile"))
                from .provision import lint_mobileprovision

                raw_issues = lint_mobileprovision(profile, bundle_id=args.bundle_id)
                info["issues"] = raw_issues
            if args.json:
                print(_dump(info))
            else:
                print("\n".join(_profile_lines(info)))
            if raw_issues:
                sys.exit(1)
        elif args.cmd == "adhoc-sign":
            raw = _read(args.macho, "Mach-O")
            entitlements = None
            if args.entitlements:
                entitlements = plistlib.loads(_read(args.entitlements, "Entitlements plist"))
                if not isinstance(entitlements, dict):
                    raise ValueError("Entitlements plist must contain a dictionary")
            info_plist = _read(args.info_plist, "Info.plist") if args.info_plist else None
            signed = adhoc_sign_macho64(
                raw, identifier=args.id, info_plist=info_plist, entitlements=entitlements
            )
            signature = verify_macho64_signature(signed)  # read-back check before writing
            out = args.output or args.macho
            if not args.output:
                shutil.copyfile(args.macho, f"{args.macho}.bak")
            with open(out, "wb") as fh:
                fh.write(signed)
            if args.json:
                print(_dump({"path": out, "signature": signature,
                             "backup": None if args.output else f"{args.macho}.bak"}))
            else:
                print(f"Ad-hoc signed {out} ({len(signed):,} B, cdhash {signature['cdhash']})")
                if not args.output:
                    print(f"Backup saved to {args.macho}.bak", file=sys.stderr)
        elif args.cmd == "verify-macho":
            info = verify_macho64_signature(_read(args.macho, "Mach-O"))
            if args.json:
                print(_dump(info))
            elif info["fat"]:
                print("\n".join(_macho_lines({"fat": True, "slices": info["slices"]})))
            else:
                print(f"Mach-O Signature OK: {_sig_line(info)}")
        elif args.cmd == "inspect-ipa":
            info = inspect_ipa(args.ipa, check_crc=not args.no_crc, warn_days=args.warn_days)
            if args.json:
                print(_dump(info))
            else:
                print("\n".join(_ipa_lines(info)))
            if args.fail_on_issues and info["issues"]:
                sys.exit(1)
        elif args.cmd == "inspect":
            info = inspect_target(args.target, warn_days=args.warn_days)
            if args.json:
                print(_dump(info))
            elif info["kind"] == "ipa":
                print("\n".join(_ipa_lines(info)))
            elif info["kind"] == "profile":
                print("\n".join(_profile_lines(info)))
            else:
                print("\n".join(_macho_lines(info)))
        elif args.cmd == "verify":
            results = [verify_target(t, warn_days=args.warn_days) for t in args.targets]
            failed = [r for r in results if not r["ok"]]
            if args.json:
                print(_dump({"ok": not failed, "results": results}))
            else:
                for info in results:
                    if info["ok"]:
                        print(f"{info['path']}: OK")
                        for warning in info.get("warnings") or []:
                            print(f"  warning: {warning}")
                    else:
                        print(f"{info['path']}: FAILED", file=sys.stderr)
                        for problem in info["problems"]:
                            print(f"  ERROR: {problem}", file=sys.stderr)
            if failed:
                sys.exit(1)
        elif args.cmd == "gui":
            from .gui import launch_gui

            launch_gui()
    except (OSError, ValueError, plistlib.InvalidFileException, zipfile.BadZipFile) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
