"""
ipakit.__main__ — Command-Line Interface
========================================
    ipakit provision foo.mobileprovision [--bundle-id com.example.app]
    ipakit adhoc-sign MyApp --id com.example.app [-o MyApp.signed]
    ipakit verify-macho MyApp
    ipakit inspect-ipa MyApp.ipa
"""

from __future__ import annotations

import argparse
import io
import plistlib
import sys
import zipfile
from typing import List

from . import __version__
from .codesig import adhoc_sign_macho64, verify_macho64_signature
from .provision import lint_mobileprovision, parse_mobileprovision


def main(argv: List[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="ipakit", description="Cross-platform iOS .ipa/.mobileprovision & Mach-O signature tool")
    p.add_argument("--version", action="version", version=f"ipakit {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pp = sub.add_parser("provision", help="inspect & lint a .mobileprovision file")
    pp.add_argument("profile")
    pp.add_argument("--bundle-id")

    ps = sub.add_parser("adhoc-sign", help="attach ad-hoc LC_CODE_SIGNATURE to a 64-bit Mach-O")
    ps.add_argument("macho")
    ps.add_argument("--id", required=True)
    ps.add_argument("-o", "--output")

    pv = sub.add_parser("verify-macho", help="verify Mach-O LC_CODE_SIGNATURE page SHA-256 hashes")
    pv.add_argument("macho")

    pi = sub.add_parser("inspect-ipa", help="inspect an .ipa Payload Info.plist, profile & executable signature")
    pi.add_argument("ipa")

    args = p.parse_args(argv)
    try:
        if args.cmd == "provision":
            with open(args.profile, "rb") as fh:
                prof = parse_mobileprovision(fh.read())
            issues = lint_mobileprovision(prof, bundle_id=args.bundle_id)
            print(f"Profile={prof.get('AppIDName')} Team={prof.get('TeamIdentifier')} Entitlements={list(prof.get('Entitlements', {}).keys())}")
            if issues:
                for iss in issues:
                    print(f"ERROR: {iss}", file=sys.stderr)
                sys.exit(1)
        elif args.cmd == "adhoc-sign":
            with open(args.macho, "rb") as fh:
                signed = adhoc_sign_macho64(fh.read(), identifier=args.id)
            out = args.output or args.macho
            with open(out, "wb") as fh:
                fh.write(signed)
            print(f"Ad-hoc signed Mach-O -> {out}")
        elif args.cmd == "verify-macho":
            with open(args.macho, "rb") as fh:
                info = verify_macho64_signature(fh.read())
            print(f"Mach-O Signature OK: {info}")
        elif args.cmd == "inspect-ipa":
            with zipfile.ZipFile(args.ipa, "r") as zf:
                names = zf.namelist()
                plist_path = next((n for n in names if n.startswith("Payload/") and n.endswith(".app/Info.plist")), None)
                if not plist_path:
                    raise ValueError("IPA missing Payload/*.app/Info.plist")
                info = plistlib.loads(zf.read(plist_path))
                app_dir = plist_path[:-len("Info.plist")]
                bid = info.get("CFBundleIdentifier")
                exe = info.get("CFBundleExecutable")
                print(f"IPA App={bid} Exec={exe}")
                mp_path = app_dir + "embedded.mobileprovision"
                if mp_path in names:
                    prof = parse_mobileprovision(zf.read(mp_path))
                    issues = lint_mobileprovision(prof, bundle_id=bid)
                    print(f"Provision={prof.get('AppIDName')} Issues={issues}")
                exe_path = app_dir + str(exe)
                if exe and exe_path in names:
                    print(f"CodeSig={verify_macho64_signature(zf.read(exe_path))}")
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
