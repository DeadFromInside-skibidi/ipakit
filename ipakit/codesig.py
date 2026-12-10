"""
ipakit.codesig — Apple Mach-O LC_CODE_SIGNATURE SuperBlob Parser & Ad-Hoc Signer
================================================================================
Parses and writes ``CS_SuperBlob`` (``0xFADE0CC0``), ``CS_CodeDirectory``
(``0xFADE0C02``, SHA-256 4 KiB code slot hashes & special slots), and
``CS_Entitlements`` (``0xFADE7171``) on 64-bit Mach-O executables without macOS.
"""

from __future__ import annotations

import hashlib
import plistlib
import struct
from typing import Dict, List, Optional, Tuple

MH_MAGIC_64 = 0xFEEDFACF  # little-endian 0xCF 0xFA 0xED 0xFE
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D

CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171

CSSLOT_CODEDIRECTORY = 0
CSSLOT_INFOSLOT = 1
CSSLOT_REQUIREMENTS = 2
CSSLOT_ENTITLEMENTS = 5


def _parse_macho_cmds(data: bytes) -> Tuple[int, int, List[Tuple[int, int, int]]]:
    """Return ``(ncmds, sizeofcmds, [(cmd, offset, cmdsize), ...])`` for 64-bit LE Mach-O."""
    if len(data) < 32:
        raise ValueError("Too small to be 64-bit Mach-O")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != MH_MAGIC_64:
        raise ValueError(f"Expected 64-bit LE Mach-O (0xFEEDFACF), got 0x{magic:08X}")
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    pos = 32
    cmds: List[Tuple[int, int, int]] = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        cmds.append((cmd, pos, cmdsize))
        pos += cmdsize
    return ncmds, sizeofcmds, cmds


def adhoc_sign_macho64(
    macho: bytes,
    *,
    identifier: str,
    info_plist: Optional[bytes] = None,
    entitlements: Optional[Dict[str, object]] = None,
) -> bytes:
    """Attach/replace an ad-hoc ``LC_CODE_SIGNATURE`` SuperBlob on a 64-bit LE Mach-O."""
    ncmds, sizeofcmds, cmds = _parse_macho_cmds(macho)
    buf = bytearray(macho)

    # Strip trailing old LC_CODE_SIGNATURE payload if already signed
    code_limit = len(buf)
    existing_sig_cmd: Optional[Tuple[int, int]] = None
    linkedit_cmd_off: Optional[int] = None
    for cmd, off, sz in cmds:
        if cmd == LC_CODE_SIGNATURE:
            doff, dsz = struct.unpack_from("<II", buf, off + 8)
            code_limit = min(code_limit, doff)
            existing_sig_cmd = (off, sz)
        elif cmd == LC_SEGMENT_64:
            segname = buf[off + 8: off + 24].split(b"\x00", 1)[0]
            if segname == b"__LINKEDIT":
                linkedit_cmd_off = off

    buf = buf[:code_limit]
    # Ensure space for LC_CODE_SIGNATURE (16 bytes) after existing commands if absent
    if existing_sig_cmd is None:
        hdr_end = 32 + sizeofcmds
        cmd_off = hdr_end
        if hdr_end + 16 > len(buf):
            buf.extend(b"\x00" * (hdr_end + 16 - len(buf)))
            code_limit = len(buf)
        struct.pack_into("<II", buf, 16, ncmds + 1, sizeofcmds + 16)
    else:
        cmd_off = existing_sig_cmd[0]

    # Align code_limit to 16 bytes
    if len(buf) % 16:
        buf.extend(b"\x00" * (16 - len(buf) % 16))
    sig_offset = len(buf)
    code_limit = sig_offset

    # Optional blobs (Requirements empty minimal + Entitlements)
    blobs: List[Tuple[int, bytes]] = []
    req_blob = struct.pack(">III", CSMAGIC_REQUIREMENTS, 12, 0)
    blobs.append((CSSLOT_REQUIREMENTS, req_blob))

    ent_blob = b""
    if entitlements is not None:
        exml = plistlib.dumps(entitlements, fmt=plistlib.FMT_XML)
        ent_blob = struct.pack(">II", CSMAGIC_EMBEDDED_ENTITLEMENTS, 8 + len(exml)) + exml
        blobs.append((CSSLOT_ENTITLEMENTS, ent_blob))

    id_b = identifier.encode("utf-8") + b"\x00"
    cd_hdr_sz = 44  # base CodeDirectory v0x20100 header size (11 x u32 = 44B before hash slots + id)
    page_sz = 4096
    n_code_slots = (code_limit + page_sz - 1) // page_sz
    n_special = 5 if entitlements is not None else 2
    ident_off = cd_hdr_sz
    hash_off = ident_off + len(id_b) + n_special * 32
    cd_len = hash_off + n_code_slots * 32

    sb_hdr_sz = 12 + (1 + len(blobs)) * 8
    superblob_len = sb_hdr_sz + cd_len + sum(len(bdata) for _, bdata in blobs)

    # Commit LC_CODE_SIGNATURE and __LINKEDIT filesize BEFORE hashing page 0
    struct.pack_into("<IIII", buf, cmd_off, LC_CODE_SIGNATURE, 16, sig_offset, superblob_len)
    if linkedit_cmd_off is not None:
        _c, _cs, _sn, _va, _vs, foff, _fs = struct.unpack_from("<II16sQQQQ", buf, linkedit_cmd_off)
        new_fs = sig_offset + superblob_len - foff
        struct.pack_into("<Q", buf, linkedit_cmd_off + 48, new_fs)

    # Build CodeDirectory v0x20100 (SHA-256) now that load commands in page 0 are finalized
    special_slots: List[bytes] = []
    for s in range(n_special, 0, -1):
        if s == 5 and ent_blob:
            special_slots.append(hashlib.sha256(ent_blob).digest())
        elif s == 2:
            special_slots.append(hashlib.sha256(req_blob).digest())
        elif s == 1 and info_plist is not None:
            special_slots.append(hashlib.sha256(info_plist).digest())
        else:
            special_slots.append(b"\x00" * 32)

    code_hashes = [
        hashlib.sha256(bytes(buf[i * page_sz: min(code_limit, (i + 1) * page_sz)])).digest()
        for i in range(n_code_slots)
    ]

    cd_hdr = struct.pack(
        ">IIIIIIIIIBBBBI",
        CSMAGIC_CODEDIRECTORY, cd_len, 0x20100, 0x2,  # flags=0x2 adhoc
        hash_off, ident_off, n_special, n_code_slots, code_limit,
        32, 2, 0, 12, 0,  # hashSize=32, hashType=2 (SHA-256), pageSize=2^12=4096
    )
    cd_blob = cd_hdr + id_b + b"".join(special_slots) + b"".join(code_hashes)
    assert len(cd_blob) == cd_len

    all_blobs = [(CSSLOT_CODEDIRECTORY, cd_blob)] + blobs
    cur_off = sb_hdr_sz
    idx_bytes = bytearray()
    payload_bytes = bytearray()
    for btype, bdata in all_blobs:
        idx_bytes.extend(struct.pack(">II", btype, cur_off))
        payload_bytes.extend(bdata)
        cur_off += len(bdata)
    superblob = struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, cur_off, len(all_blobs)) + bytes(idx_bytes) + bytes(payload_bytes)
    assert len(superblob) == superblob_len
    buf.extend(superblob)

    return bytes(buf)


def verify_macho64_signature(macho: bytes) -> Dict[str, object]:
    _nc, _sc, cmds = _parse_macho_cmds(macho)
    sig_cmd = [(off, sz) for cmd, off, sz in cmds if cmd == LC_CODE_SIGNATURE]
    if not sig_cmd:
        raise ValueError("Mach-O has no LC_CODE_SIGNATURE load command")
    sig_off, sig_sz = struct.unpack_from("<II", macho, sig_cmd[0][0] + 8)
    sb = macho[sig_off: sig_off + sig_sz]
    if len(sb) < 12 or struct.unpack_from(">I", sb, 0)[0] != CSMAGIC_EMBEDDED_SIGNATURE:
        raise ValueError("Invalid CS_SuperBlob magic")
    _mag, _slen, cnt = struct.unpack_from(">III", sb, 0)
    slots: Dict[int, bytes] = {}
    for i in range(cnt):
        btype, boff = struct.unpack_from(">II", sb, 12 + i * 8)
        _bm, blen = struct.unpack_from(">II", sb, boff)
        slots[btype] = sb[boff: boff + blen]
    if CSSLOT_CODEDIRECTORY not in slots:
        raise ValueError("SuperBlob missing CodeDirectory")

    cd = slots[CSSLOT_CODEDIRECTORY]
    _cm, _clen, ver, flags, h_off, id_off, nspec, ncode, code_lim, hsz, htype, _plat, pg_log, _sp = struct.unpack_from(
        ">IIIIIIIIIBBBBI", cd, 0
    )
    if htype != 2 or hsz != 32:
        raise ValueError(f"Unsupported CodeDirectory hashType={htype}")
    ident = cd[id_off: cd.find(b"\x00", id_off)].decode("utf-8", "replace")
    page_sz = 1 << pg_log
    for slot_i in range(ncode):
        expected = cd[h_off + slot_i * 32: h_off + (slot_i + 1) * 32]
        chunk = macho[slot_i * page_sz: min(code_lim, (slot_i + 1) * page_sz)]
        actual = hashlib.sha256(chunk).digest()
        if actual != expected:
            raise ValueError(f"Mach-O code slot {slot_i} SHA-256 mismatch")

    ent_dict = None
    if CSSLOT_ENTITLEMENTS in slots:
        eb = slots[CSSLOT_ENTITLEMENTS]
        ent_dict = plistlib.loads(eb[8:])

    return {
        "identifier": ident,
        "cdhash": hashlib.sha256(cd).hexdigest(),
        "adhoc": bool(flags & 0x2),
        "code_slots_verified": ncode,
        "entitlements": ent_dict,
    }
