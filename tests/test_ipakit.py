"""Offline tests for ipakit (.mobileprovision, Mach-O LC_CODE_SIGNATURE, .ipa)."""

from __future__ import annotations

import datetime
import io
import plistlib
import struct
import unittest
import zipfile

from ipakit.codesig import adhoc_sign_macho64, verify_macho64_signature
from ipakit.provision import lint_mobileprovision, parse_mobileprovision, wrap_synthetic_mobileprovision


def _synthetic_macho64() -> bytes:
    buf = bytearray(8192)
    struct.pack_into("<IIIIIII", buf, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 1, 72, 0)
    struct.pack_into("<II16sQQQQ", buf, 32, 0x19, 72, b"__LINKEDIT\x00".ljust(16, b"\x00"), 0x1000, 0x1000, 0x1000, 0x1000)
    return bytes(buf)


class TestIpkit(unittest.TestCase):
    def test_mobileprovision_parsing_and_lint(self):
        future = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30)
        past = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
        prof = {
            "AppIDName": "Demo App",
            "ApplicationIdentifierPrefix": ["ABC1234567"],
            "TeamIdentifier": ["ABC1234567"],
            "ExpirationDate": future,
            "Entitlements": {"application-identifier": "ABC1234567.com.example.*"},
        }
        raw = wrap_synthetic_mobileprovision(prof)
        parsed = parse_mobileprovision(raw)
        self.assertEqual(lint_mobileprovision(parsed, bundle_id="com.example.demo"), [])
        bad_id = lint_mobileprovision(parsed, bundle_id="org.other.app")
        self.assertTrue(bad_id)

        prof_exp = dict(prof, ExpirationDate=past)
        self.assertTrue(lint_mobileprovision(prof_exp, bundle_id="com.example.demo"))

    def test_macho64_adhoc_codesig_and_tamper_check(self):
        macho = _synthetic_macho64()
        info_plist = plistlib.dumps({"CFBundleIdentifier": "com.example.app", "CFBundleExecutable": "App"})
        ents = {"application-identifier": "ABC1234567.com.example.app", "get-task-allow": True}
        signed = adhoc_sign_macho64(macho, identifier="com.example.app", info_plist=info_plist, entitlements=ents)
        res = verify_macho64_signature(signed)
        self.assertTrue(res["adhoc"])
        self.assertEqual(res["identifier"], "com.example.app")
        self.assertEqual(res["entitlements"]["get-task-allow"], True)

        tampered = bytearray(signed)
        tampered[5000] ^= 0xFF
        with self.assertRaises(ValueError):
            verify_macho64_signature(bytes(tampered))


if __name__ == "__main__":
    unittest.main()
