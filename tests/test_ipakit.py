"""Offline tests for ipakit (.mobileprovision, Mach-O LC_CODE_SIGNATURE, .ipa)."""

from __future__ import annotations

import contextlib
import datetime
import io
import json
import os
import plistlib
import shutil
import struct
import tempfile
import unittest
import zipfile

from ipakit.__main__ import main
from ipakit.codesig import (
    adhoc_sign_macho64,
    inspect_macho,
    verify_macho64_signature,
)
from ipakit.inspector import inspect_ipa, inspect_target, verify_target
from ipakit.provision import (
    lint_mobileprovision,
    lint_warnings,
    parse_mobileprovision,
    profile_summary,
    wrap_synthetic_mobileprovision,
)


def _synthetic_macho64(linkedit_off: int = 4096) -> bytes:
    """Minimal 64-bit Mach-O: __TEXT (fileoff 0) + __LINKEDIT at ``linkedit_off``."""
    buf = bytearray(linkedit_off + 4096)
    struct.pack_into("<IIIIIII", buf, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 2, 144, 0)
    struct.pack_into(
        "<II16sQQQQ", buf, 32, 0x19, 72, b"__TEXT\x00".ljust(16, b"\x00"), 0, 0x1000, 0, 0x1000
    )
    struct.pack_into(
        "<II16sQQQQ",
        buf,
        104,
        0x19,
        72,
        b"__LINKEDIT\x00".ljust(16, b"\x00"),
        0x1000,
        0x1000,
        linkedit_off,
        0x400,
    )
    return bytes(buf)


def _read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def _der_length(data: bytes) -> int:
    first = data[1]
    if first & 0x80 == 0:
        return first
    size = first & 0x7F
    return int.from_bytes(data[2: 2 + size], "big")


def _future(days: int = 30) -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)


def _profile(**overrides):
    prof = {
        "AppIDName": "Demo App",
        "ApplicationIdentifierPrefix": ["ABC1234567"],
        "TeamIdentifier": ["ABC1234567"],
        "UUID": "11111111-2222-3333-4444-555555555555",
        "ExpirationDate": _future(),
        "ProvisionedDevices": ["00008030-000A1B2C3D4E5F60"],
        "DeveloperCertificates": [b"FAKE-CERT"],
        "Entitlements": {
            "application-identifier": "ABC1234567.com.example.*",
            "get-task-allow": True,
        },
    }
    prof.update(overrides)
    return prof


def _make_ipa(entries) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


class TestIpakit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ipakit_test_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _path(self, name: str, data: bytes) -> str:
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    # ------------------------------------------------------- profiles
    def test_profile_parse_and_lint(self):
        raw = wrap_synthetic_mobileprovision(_profile())
        profile = parse_mobileprovision(raw)
        self.assertEqual(lint_mobileprovision(profile, bundle_id="com.example.demo"), [])
        self.assertTrue(lint_mobileprovision(profile, bundle_id="org.other.app"))

        expired = dict(profile, ExpirationDate=_future(-1))
        self.assertTrue(any("expired" in e for e in lint_mobileprovision(expired)))

    def test_profile_warnings_summary_and_cms_envelope(self):
        soon = wrap_synthetic_mobileprovision(_profile(ExpirationDate=_future(5)))
        profile = parse_mobileprovision(soon)
        warnings = lint_warnings(profile)
        self.assertTrue(any("expires in" in w for w in warnings))

        missing_certs = parse_mobileprovision(
            wrap_synthetic_mobileprovision(_profile(DeveloperCertificates=[], UUID=""))
        )
        self.assertTrue(any("DeveloperCertificates" in w for w in lint_warnings(missing_certs)))

        summary = profile_summary(parse_mobileprovision(soon))
        self.assertEqual(summary["application_identifier"], "ABC1234567.com.example.*")
        self.assertEqual(summary["device_count"], 1)
        self.assertFalse(summary["expired"])

        # The synthetic envelope has correct DER lengths (SEQUENCE + OCTET STRING).
        self.assertEqual(soon[0], 0x30)
        length = _der_length(soon)
        header = 2 if soon[1] & 0x80 == 0 else 2 + (soon[1] & 0x7F)
        self.assertEqual(header + length, len(soon))
        self.assertGreater(soon.find(b"</plist>"), 0)

    def test_profile_errors(self):
        self.assertTrue(any("ExpirationDate" in e for e in lint_mobileprovision({})))
        self.assertTrue(
            any("no Entitlements" in e for e in lint_mobileprovision({"ExpirationDate": _future()}))
        )
        self.assertTrue(
            any(
                "TeamIdentifier" in e
                for e in lint_mobileprovision(
                    _profile(TeamIdentifier=["ZZZ9999999"]), bundle_id="com.example.demo"
                )
            )
        )
        for bad in (b"", b"bplist00" + b"\x00" * 16, b"\x30\x03abc", b"<?xml version='1.0'?>"):
            with self.assertRaises(ValueError):
                parse_mobileprovision(bad)

    # ------------------------------------------------------- Mach-O
    def test_adhoc_sign_verify_and_entitlements(self):
        macho = _synthetic_macho64()
        ents = {"application-identifier": "ABC1234567.com.example.app", "get-task-allow": True}
        info_plist = plistlib.dumps({"CFBundleIdentifier": "com.example.app"})
        signed = adhoc_sign_macho64(
            macho, identifier="com.example.app", info_plist=info_plist, entitlements=ents
        )
        info = verify_macho64_signature(signed)
        self.assertTrue(info["adhoc"])
        self.assertEqual(info["identifier"], "com.example.app")
        self.assertEqual(info["entitlements"], ents)
        self.assertEqual(info["hash"], "SHA256")
        self.assertEqual(info["special_slots_verified"], 2)  # requirements + entitlements
        self.assertGreaterEqual(info["code_slots_verified"], 2)
        self.assertEqual(len(info["cdhash"]), 40)
        # CodeDirectory version 0x20100 has a 48-byte header incl. scatterOffset.
        self.assertEqual(info["page_size"], 4096)

    def test_sign_is_replaceable_and_tamper_detected(self):
        macho = _synthetic_macho64()
        ents = {"get-task-allow": True}
        once = adhoc_sign_macho64(macho, identifier="com.example.app", entitlements=ents)
        twice = adhoc_sign_macho64(once, identifier="com.example.app", entitlements=ents)
        self.assertEqual(verify_macho64_signature(twice)["identifier"], "com.example.app")
        self.assertEqual(len(twice), len(once))  # no growth on re-sign

        tampered = bytearray(twice)
        tampered[100] ^= 0xFF  # inside page 0, i.e. the load commands
        with self.assertRaisesRegex(ValueError, "code slot 0"):
            verify_macho64_signature(bytes(tampered))

        ent_tampered = bytearray(twice)
        marker = ent_tampered.find(b"get-task-allow")
        self.assertGreater(marker, 0)
        ent_tampered[marker] ^= 0x01
        with self.assertRaisesRegex(ValueError, "special slot 5"):
            verify_macho64_signature(bytes(ent_tampered))

    def test_sign_requires_header_pad_and_64bit(self):
        # Load commands end at byte 176; __LINKEDIT starts there too, so there is no pad.
        with self.assertRaisesRegex(ValueError, "header pad"):
            adhoc_sign_macho64(_synthetic_macho64(linkedit_off=176), identifier="x")
        with self.assertRaisesRegex(ValueError, "32-bit"):
            adhoc_sign_macho64(struct.pack("<I", 0xFEEDFACE) + b"\x00" * 64, identifier="x")
        with self.assertRaisesRegex(ValueError, "NUL"):
            adhoc_sign_macho64(_synthetic_macho64(), identifier="a\x00b")

    def test_fat_binary_verification_and_inspection(self):
        thin = adhoc_sign_macho64(_synthetic_macho64(), identifier="com.example.fat")
        offset = 0x1000
        align = 12
        header = struct.pack(">II", 0xCAFEBABE, 1)
        arch = struct.pack(">IIIII", 0x0100000C, 0, offset, len(thin), align)
        fat = header + arch + b"\x00" * (offset - len(header) - len(arch)) + thin
        info = verify_macho64_signature(fat)
        self.assertTrue(info["fat"])
        self.assertEqual(info["slices"][0]["cpu"], "arm64")
        self.assertEqual(info["identifier"], "com.example.fat")

        described = inspect_macho(fat)
        self.assertTrue(described["fat"])
        self.assertTrue(described["slices"][0]["signed"])

        with self.assertRaisesRegex(ValueError, "lipo"):
            adhoc_sign_macho64(fat, identifier="com.example.fat")

        with self.assertRaisesRegex(ValueError, "invalid offset/size"):
            verify_macho64_signature(fat[: len(header) + len(arch)] + b"\x00" * 4)

    def test_unsigned_macho_rejected(self):
        with self.assertRaisesRegex(ValueError, "LC_CODE_SIGNATURE"):
            verify_macho64_signature(_synthetic_macho64())
        self.assertFalse(inspect_macho(_synthetic_macho64())["signed"])

    # ------------------------------------------------------- IPA
    def _build_ipa(self, bundle_id: str = "com.example.app", profile: bytes | None = None) -> bytes:
        app_dir = "Payload/Demo.app/"
        exe = adhoc_sign_macho64(_synthetic_macho64(), identifier=bundle_id)
        framework_exe = adhoc_sign_macho64(_synthetic_macho64(), identifier=f"{bundle_id}.kit")
        entries = [
            (app_dir + "Info.plist", plistlib.dumps({
                "CFBundleIdentifier": bundle_id,
                "CFBundleExecutable": "Demo",
                "CFBundleShortVersionString": "1.2.3",
                "CFBundleVersion": "45",
                "MinimumOSVersion": "15.0",
            })),
            (app_dir + "Demo", exe),
            (app_dir + "_CodeSignature/CodeResources", b"<plist/>"),
            (app_dir + "Frameworks/Kit.framework/Info.plist", plistlib.dumps({
                "CFBundleIdentifier": f"{bundle_id}.kit", "CFBundleExecutable": "Kit",
            })),
            (app_dir + "Frameworks/Kit.framework/Kit", framework_exe),
            (app_dir + "Frameworks/Kit.framework/_CodeSignature/CodeResources", b"<plist/>"),
            (app_dir + "embedded.mobileprovision", profile or wrap_synthetic_mobileprovision(_profile())),
        ]
        return _make_ipa(entries)

    def test_ipa_inspection(self):
        path = self._path("Demo.ipa", self._build_ipa())
        info = inspect_ipa(path)
        self.assertEqual(info["kind"], "ipa")
        self.assertEqual(info["app_name"], "Demo")
        self.assertEqual(info["bundle_id"], "com.example.app")
        self.assertEqual(info["version"], "1.2.3")
        self.assertTrue(info["signature"]["adhoc"])
        self.assertEqual(info["profile"]["application_identifier"], "ABC1234567.com.example.*")
        self.assertEqual(len(info["nested"]), 1)
        self.assertTrue(info["nested"][0]["signed"])
        self.assertEqual(info["issues"], [])

    def test_ipa_detects_broken_signature_and_expired_profile(self):
        broken = _make_ipa([
            ("Payload/Bad.app/Info.plist", plistlib.dumps({
                "CFBundleIdentifier": "com.example.bad", "CFBundleExecutable": "Bad",
            })),
            ("Payload/Bad.app/Bad", _synthetic_macho64()),  # unsigned
            ("Payload/Bad.app/embedded.mobileprovision",
             wrap_synthetic_mobileprovision(_profile(ExpirationDate=_future(-5)))),
        ])
        info = inspect_ipa(self._path("Bad.ipa", broken))
        self.assertTrue(any("expired" in i for i in info["issues"]))
        self.assertTrue(any("signature" in i for i in info["issues"]))
        self.assertFalse(verify_target(self._path("Bad.ipa", broken))["ok"])

        with self.assertRaisesRegex(ValueError, "Payload"):
            inspect_ipa(self._path("NotApp.ipa", _make_ipa([("hello.txt", b"hi")])))

    def test_ipa_identifier_mismatch_is_reported(self):
        app_dir = "Payload/Mismatch.app/"
        ipa = _make_ipa([
            (app_dir + "Info.plist", plistlib.dumps({
                "CFBundleIdentifier": "com.example.mismatch", "CFBundleExecutable": "M",
            })),
            (app_dir + "M", adhoc_sign_macho64(_synthetic_macho64(), identifier="com.example.other")),
            (app_dir + "_CodeSignature/CodeResources", b"<plist/>"),
            (app_dir + "embedded.mobileprovision", wrap_synthetic_mobileprovision(_profile())),
        ])
        info = inspect_ipa(self._path("Mismatch.ipa", ipa))
        self.assertTrue(any("signed identifier" in i for i in info["issues"]))

    def test_inspect_target_kinds(self):
        ipa = self._path("Demo.ipa", self._build_ipa())
        self.assertEqual(inspect_target(ipa)["kind"], "ipa")
        profile = self._path("demo.mobileprovision", wrap_synthetic_mobileprovision(_profile()))
        self.assertEqual(inspect_target(profile)["kind"], "profile")
        macho = self._path("Demo", adhoc_sign_macho64(_synthetic_macho64(), identifier="com.example.m"))
        self.assertEqual(inspect_target(macho)["kind"], "macho")
        with self.assertRaisesRegex(ValueError, "Unrecognised"):
            inspect_target(self._path("random.bin", b"\x00\x01\x02\x03" * 10))

    # ------------------------------------------------------- CLI
    def test_cli_provision_and_adhoc_sign_json(self):
        profile_p = self._path("demo.mobileprovision", wrap_synthetic_mobileprovision(_profile()))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["provision", profile_p, "--bundle-id", "com.example.demo", "--json"])
        info = json.loads(out.getvalue())
        self.assertEqual(info["issues"], [])

        bad_out = io.StringIO()
        with contextlib.redirect_stdout(bad_out), self.assertRaises(SystemExit) as ctx:
            main(["provision", profile_p, "--bundle-id", "org.nope.app", "--json"])
        self.assertEqual(ctx.exception.code, 1)

        macho_p = self._path("Demo", _synthetic_macho64())
        sign_out = io.StringIO()
        with contextlib.redirect_stdout(sign_out), contextlib.redirect_stderr(io.StringIO()):
            main(["adhoc-sign", macho_p, "--id", "com.example.cli", "--json"])
        self.assertTrue(os.path.isfile(macho_p + ".bak"))
        self.assertEqual(verify_macho64_signature(_read(macho_p))["identifier"], "com.example.cli")

    def test_cli_verify_macho_and_ipa(self):
        ipa_p = self._path("Demo.ipa", self._build_ipa())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["verify", ipa_p, "--json"])
        self.assertTrue(json.loads(out.getvalue())["ok"])

        macho_p = self._path("Demo", _synthetic_macho64())
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            main(["verify", macho_p])
        self.assertEqual(ctx.exception.code, 1)

        signed_p = self._path("Signed", adhoc_sign_macho64(_synthetic_macho64(), identifier="com.example.ok"))
        with contextlib.redirect_stdout(io.StringIO()):
            main(["verify-macho", signed_p])
            main(["inspect", ipa_p, "--json"])


if __name__ == "__main__":
    unittest.main()
