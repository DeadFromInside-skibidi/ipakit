"""
ipakit.codesig — Apple Mach-O LC_CODE_SIGNATURE SuperBlob Parser & Ad-Hoc Signer
================================================================================
Parses and writes ``CS_SuperBlob`` (``0xFADE0CC0``), ``CS_CodeDirectory``
(``0xFADE0C02``, SHA-256 4 KiB code slot hashes & special slots), and
``CS_Entitlements`` (``0xFADE7171``) on 64-bit Mach-O executables without macOS.

Field offsets are copied from Apple's ``cs_blobs.h`` / ``loader.h``:

* ``mach_header_64``: magic 0, cputype 4, cpusubtype 8, filetype 12,
  ncmds 16, sizeofcmds 20, flags 24, reserved 28, commands at 32.
* ``segment_command_64``: cmd 0, cmdsize 4, segname 8, vmaddr 24, vmsize 32,
  fileoff 40, filesize 48.
* ``linkedit_data_command`` (LC_CODE_SIGNATURE): cmd 0, cmdsize 4,
  dataoff 8, datasize 12.
* ``CS_CodeDirectory`` (big-endian): magic 0, length 4, version 8, flags 12,
  hashOffset 16, identOffset 20, nSpecialSlots 24, nCodeSlots 28,
  codeLimit 32, hashSize 36, hashType 37, platform 38, pageSize 39, spare2 40;
  version 0x20100 adds scatterOffset at 44 (header size 48).
"""

from __future__ import annotations

import hashlib
import plistlib
import struct
from typing import Any, Dict, List, Optional, Tuple

MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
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

CD_VERSION = 0x20100
CD_FLAG_ADHOC = 0x2
PAGE_SIZE_LOG2 = 12
PAGE_SIZE = 1 << PAGE_SIZE_LOG2
HASH_SIZE = 32
HASH_TYPE_SHA1 = 1
HASH_TYPE_SHA256 = 2
SUPPORTED_HASHES = {(20, HASH_TYPE_SHA1): "sha1", (32, HASH_TYPE_SHA256): "sha256"}

CPU_NAMES = {
    0x01000007: "x86_64",
    0x0100000C: "arm64",
    0x01000012: "arm64e",
    0x00000007: "i386",
    0x0000000C: "arm",
}

_BASE_CD_HEADER = 44   # version < 0x20100
_SCATTER_CD_HEADER = 48  # version >= 0x20100


def _cpu_name(cputype: int) -> str:
    return CPU_NAMES.get(cputype, f"cpu-0x{cputype:08X}")


def _fat_slices(data: bytes) -> List[Dict[str, Any]]:
    """Parse a Universal ("fat") Mach-O header into its architecture slices."""
    if len(data) < 8:
        raise ValueError("Truncated fat Mach-O header")
    magic = struct.unpack_from(">I", data, 0)[0]
    is64 = magic == FAT_MAGIC_64
    count = struct.unpack_from(">I", data, 4)[0]
    entry_size = 32 if is64 else 20
    if count == 0 or count > 64:
        raise ValueError(f"Fat Mach-O declares an impossible architecture count ({count})")
    if 8 + count * entry_size > len(data):
        raise ValueError("Fat Mach-O architecture table runs past the end of the file")
    slices: List[Dict[str, Any]] = []
    for index in range(count):
        off = 8 + index * entry_size
        cputype, cpusubtype, offset, size = struct.unpack_from(">IIII", data, off)
        if size == 0 or offset + size > len(data) or offset < 8 + count * entry_size:
            raise ValueError(
                f"Fat Mach-O slice {index} ({_cpu_name(cputype)}) has an invalid offset/size "
                f"(0x{offset:X}+0x{size:X})"
            )
        slices.append(
            {"cputype": cputype, "cpu": _cpu_name(cputype), "offset": offset, "size": size}
        )
    return slices


def _thin_header(data: bytes) -> Dict[str, Any]:
    """Validate and parse a thin 64-bit little-endian Mach-O header + load commands."""
    if len(data) < 32:
        raise ValueError("Too small to be a 64-bit Mach-O")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == MH_MAGIC:
        raise ValueError("32-bit Mach-O is not supported (only 64-bit LE Mach-O)")
    if magic != MH_MAGIC_64:
        raise ValueError(f"Expected 64-bit LE Mach-O (0xFEEDFACF), got 0x{magic:08X}")
    cputype, _cpusub, _ftype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from("<IIIIIII", data, 4)
    if sizeofcmds < ncmds * 8 or 32 + sizeofcmds > len(data):
        raise ValueError(
            f"Mach-O load commands (ncmds={ncmds}, sizeofcmds={sizeofcmds}) run past the file"
        )
    cmds: List[Dict[str, int]] = []
    pos = 32
    for index in range(ncmds):
        if pos + 8 > 32 + sizeofcmds:
            raise ValueError(f"Mach-O command {index} starts past sizeofcmds")
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > 32 + sizeofcmds:
            raise ValueError(f"Mach-O command {index} has an invalid size ({cmdsize})")
        cmds.append({"cmd": cmd, "off": pos, "size": cmdsize})
        pos += cmdsize
    return {
        "cputype": cputype,
        "cpu": _cpu_name(cputype),
        "ncmds": ncmds,
        "sizeofcmds": sizeofcmds,
        "cmds": cmds,
    }


def _sig_command(data: bytes, header: Dict[str, Any]) -> Optional[Tuple[int, int]]:
    found: List[Tuple[int, int]] = []
    for entry in header["cmds"]:
        if entry["cmd"] != LC_CODE_SIGNATURE:
            continue
        if entry["size"] < 16:
            raise ValueError("LC_CODE_SIGNATURE load command is shorter than 16 bytes")
        dataoff, datasize = struct.unpack_from("<II", data, entry["off"] + 8)
        found.append((dataoff, datasize))
    if not found:
        return None
    return min(found)


def _linkedit_offsets(data: bytes, header: Dict[str, Any]) -> Tuple[Optional[int], int]:
    """Return ``(fileoff, filesize)`` of ``__LINKEDIT`` and the lowest non-zero segment fileoff."""
    linkedit: Optional[int] = None
    min_fileoff = len(data)
    for entry in header["cmds"]:
        if entry["cmd"] != LC_SEGMENT_64:
            continue
        if entry["size"] < 72:
            raise ValueError("LC_SEGMENT_64 command is shorter than 72 bytes")
        segname = data[entry["off"] + 8: entry["off"] + 24].split(b"\x00", 1)[0]
        fileoff, filesize = struct.unpack_from("<QQ", data, entry["off"] + 40)
        if segname == b"__LINKEDIT":
            linkedit = entry["off"]
        if fileoff > 0:
            min_fileoff = min(min_fileoff, fileoff)
    return linkedit, min_fileoff


def adhoc_sign_macho64(
    macho: bytes,
    *,
    identifier: str,
    info_plist: Optional[bytes] = None,
    entitlements: Optional[Dict[str, Any]] = None,
) -> bytes:
    """Attach/replace an ad-hoc ``LC_CODE_SIGNATURE`` SuperBlob on a 64-bit LE Mach-O.

    Raises ``ValueError`` for fat/32-bit binaries, a missing ``__LINKEDIT`` segment,
    or when the header pad has no room for the extra load command.
    """
    if not identifier:
        raise ValueError("A signing identifier (bundle ID) is required")
    if b"\x00" in identifier.encode("utf-8"):
        raise ValueError("The signing identifier must not contain NUL bytes")
    if len(macho) >= 8 and struct.unpack_from(">I", macho, 0)[0] in (FAT_MAGIC, FAT_MAGIC_64):
        raise ValueError("Fat (Universal) Mach-O must be thinned with `lipo` before ad-hoc signing")

    header = _thin_header(macho)
    buf = bytearray(macho)
    existing = _sig_command(macho, header)
    linkedit_off, min_fileoff = _linkedit_offsets(macho, header)
    if linkedit_off is None:
        raise ValueError("Mach-O has no __LINKEDIT segment; cannot append a code signature")

    code_limit = len(buf)
    if existing is not None and 0 < existing[0] <= len(buf):
        code_limit = existing[0]
    buf = buf[:code_limit]

    hdr_end = 32 + header["sizeofcmds"]
    if existing is None:
        if hdr_end + 16 > min_fileoff:
            raise ValueError(
                "No header pad for LC_CODE_SIGNATURE: the first segment starts at "
                f"0x{min_fileoff:X}, load commands end at 0x{hdr_end:X}. "
                "Relink with `-Wl,-headerpad,0x1000` (or `-headerpad_max_install_names`)."
            )
        cmd_off = hdr_end
        buf.extend(b"\x00" * (cmd_off + 16 - len(buf)))
        struct.pack_into("<II", buf, 16, header["ncmds"] + 1, header["sizeofcmds"] + 16)
    else:
        cmd_off = next(
            entry["off"] for entry in header["cmds"] if entry["cmd"] == LC_CODE_SIGNATURE
        )

    if len(buf) % 16:
        buf.extend(b"\x00" * (16 - len(buf) % 16))
    sig_offset = len(buf)
    code_limit = sig_offset

    # Blobs in the SuperBlob. Requirements is always present so special slot 2 is defined.
    requirements = struct.pack(">III", CSMAGIC_REQUIREMENTS, 12, 0)
    blobs: List[Tuple[int, bytes]] = [(CSSLOT_REQUIREMENTS, requirements)]
    entitlements_blob = b""
    if entitlements is not None:
        if not isinstance(entitlements, dict):
            raise ValueError("entitlements must be a dict")
        exml = plistlib.dumps(entitlements, fmt=plistlib.FMT_XML)
        entitlements_blob = struct.pack(">II", CSMAGIC_EMBEDDED_ENTITLEMENTS, 8 + len(exml)) + exml
        blobs.append((CSSLOT_ENTITLEMENTS, entitlements_blob))

    special_hashes: Dict[int, bytes] = {CSSLOT_REQUIREMENTS: hashlib.sha256(requirements).digest()}
    if entitlements_blob:
        special_hashes[CSSLOT_ENTITLEMENTS] = hashlib.sha256(entitlements_blob).digest()
    if info_plist is not None:
        special_hashes[CSSLOT_INFOSLOT] = hashlib.sha256(info_plist).digest()
    n_special = max(special_hashes)

    identifier_bytes = identifier.encode("utf-8") + b"\x00"
    ident_off = _SCATTER_CD_HEADER
    hash_off = ident_off + len(identifier_bytes) + n_special * HASH_SIZE
    n_code_slots = (code_limit + PAGE_SIZE - 1) // PAGE_SIZE
    cd_len = hash_off + n_code_slots * HASH_SIZE

    superblob_header = 12 + (1 + len(blobs)) * 8
    superblob_len = superblob_header + cd_len + sum(len(blob) for _t, blob in blobs)

    # Commit LC_CODE_SIGNATURE + __LINKEDIT filesize BEFORE hashing page 0.
    struct.pack_into("<IIII", buf, cmd_off, LC_CODE_SIGNATURE, 16, sig_offset, superblob_len)
    _cmd, _sz, _name, _va, _vs, linkedit_fileoff, _fs = struct.unpack_from(
        "<II16sQQQQ", buf, linkedit_off
    )
    struct.pack_into("<Q", buf, linkedit_off + 48, sig_offset + superblob_len - linkedit_fileoff)

    special_slots = b""
    for slot in range(n_special, 0, -1):
        special_slots += special_hashes.get(slot, b"\x00" * HASH_SIZE)

    code_hashes = [
        hashlib.sha256(bytes(buf[i * PAGE_SIZE: min(code_limit, (i + 1) * PAGE_SIZE)])).digest()
        for i in range(n_code_slots)
    ]

    cd_header = struct.pack(
        ">IIIIIIIIIBBBBII",
        CSMAGIC_CODEDIRECTORY, cd_len, CD_VERSION, CD_FLAG_ADHOC,
        hash_off, ident_off, n_special, n_code_slots, code_limit,
        HASH_SIZE, HASH_TYPE_SHA256, 0, PAGE_SIZE_LOG2,
        0,  # spare2
        0,  # scatterOffset (present because version >= 0x20100)
    )
    code_directory = cd_header + identifier_bytes + special_slots + b"".join(code_hashes)
    if len(code_directory) != cd_len:
        raise AssertionError(f"CodeDirectory size mismatch: {len(code_directory)} != {cd_len}")

    all_blobs = [(CSSLOT_CODEDIRECTORY, code_directory)] + blobs
    index_bytes = bytearray()
    payload_bytes = bytearray()
    cursor = superblob_header
    for blob_type, blob in all_blobs:
        index_bytes.extend(struct.pack(">II", blob_type, cursor))
        payload_bytes.extend(blob)
        cursor += len(blob)
    superblob = (
        struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, cursor, len(all_blobs))
        + bytes(index_bytes)
        + bytes(payload_bytes)
    )
    if len(superblob) != superblob_len:
        raise AssertionError(f"SuperBlob size mismatch: {len(superblob)} != {superblob_len}")
    buf.extend(superblob)
    return bytes(buf)


def _parse_code_directory(cd: bytes) -> Dict[str, Any]:
    if len(cd) < _BASE_CD_HEADER:
        raise ValueError("CodeDirectory is shorter than 44 bytes")
    (
        magic, length, version, flags, hash_off, ident_off, n_special, n_code, code_limit,
        hash_size, hash_type, _platform, page_log2, _spare2,
    ) = struct.unpack_from(">IIIIIIIIIBBBBI", cd, 0)
    if magic != CSMAGIC_CODEDIRECTORY:
        raise ValueError(f"CodeDirectory magic is not 0xFADE0C02 (got 0x{magic:08X})")
    header_size = _BASE_CD_HEADER
    if version >= CD_VERSION:
        if len(cd) < _SCATTER_CD_HEADER:
            raise ValueError("CodeDirectory claims version 0x20100 but is shorter than 48 bytes")
        scatter = struct.unpack_from(">I", cd, 44)[0]
        if scatter:
            raise ValueError("Scatter CodeDirectories are not supported")
        header_size = _SCATTER_CD_HEADER
    if length > len(cd) or length < header_size:
        raise ValueError(f"CodeDirectory length ({length}) is inconsistent with its data")
    hash_name = SUPPORTED_HASHES.get((hash_size, hash_type))
    if hash_name is None:
        raise ValueError(
            f"Unsupported CodeDirectory hash (size={hash_size}, type={hash_type}); "
            "only SHA-1 and SHA-256 CodeDirectories are supported"
        )
    if page_log2 > 16:
        raise ValueError(f"CodeDirectory page size 2^{page_log2} is implausible")
    if ident_off < header_size or ident_off >= length:
        raise ValueError("CodeDirectory identOffset is outside the blob")
    if n_code and hash_off + n_code * hash_size > length:
        raise ValueError("CodeDirectory code slots run past the blob")
    if n_special * hash_size > hash_off - header_size:
        raise ValueError("CodeDirectory special slots overlap the header")
    end = cd.find(b"\x00", ident_off, length)
    identifier = cd[ident_off: end if end != -1 else length].decode("utf-8", "replace")
    return {
        "version": version,
        "flags": flags,
        "hash_offset": hash_off,
        "identifier": identifier,
        "n_special": n_special,
        "n_code": n_code,
        "code_limit": code_limit,
        "hash_size": hash_size,
        "hash_type": hash_type,
        "hash_name": hash_name,
        "page_size": 1 << page_log2,
        "header_size": header_size,
        "blob": cd[:length],
    }


def _parse_superblob(superblob: bytes) -> Dict[int, bytes]:
    if len(superblob) < 12:
        raise ValueError("CS_SuperBlob is shorter than 12 bytes")
    magic, length, count = struct.unpack_from(">III", superblob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise ValueError(f"Invalid CS_SuperBlob magic (0x{magic:08X})")
    if length > len(superblob):
        raise ValueError("CS_SuperBlob length runs past LC_CODE_SIGNATURE datasize")
    if 12 + count * 8 > length:
        raise ValueError("CS_SuperBlob index runs past the blob")
    slots: Dict[int, bytes] = {}
    for index in range(count):
        blob_type, blob_off = struct.unpack_from(">II", superblob, 12 + index * 8)
        if blob_off + 8 > length:
            raise ValueError(f"SuperBlob entry {index} points past the blob")
        blob_magic, blob_len = struct.unpack_from(">II", superblob, blob_off)
        if blob_len < 8 or blob_off + blob_len > length:
            raise ValueError(f"SuperBlob entry {index} (type {blob_type}) has an invalid length")
        slots.setdefault(blob_type, superblob[blob_off: blob_off + blob_len])
    return slots


def _verify_thin(macho: bytes) -> Dict[str, Any]:
    header = _thin_header(macho)
    sig = _sig_command(macho, header)
    if sig is None:
        raise ValueError("Mach-O has no LC_CODE_SIGNATURE load command")
    sig_off, sig_sz = sig
    if sig_sz < 12 or sig_off + sig_sz > len(macho):
        raise ValueError(
            f"LC_CODE_SIGNATURE range 0x{sig_off:X}+0x{sig_sz:X} is outside the file "
            f"(0x{len(macho):X})"
        )
    slots = _parse_superblob(macho[sig_off: sig_off + sig_sz])
    if CSSLOT_CODEDIRECTORY not in slots:
        raise ValueError("CS_SuperBlob has no CodeDirectory (slot 0)")
    cd = _parse_code_directory(slots[CSSLOT_CODEDIRECTORY])
    if cd["code_limit"] > len(macho):
        raise ValueError(
            f"CodeDirectory codeLimit 0x{cd['code_limit']:X} is past the end of the file "
            f"(0x{len(macho):X})"
        )
    page = cd["page_size"]
    expected_slots = (cd["code_limit"] + page - 1) // page
    if expected_slots != cd["n_code"]:
        raise ValueError(
            f"CodeDirectory nCodeSlots={cd['n_code']} does not match codeLimit/pageSize "
            f"({expected_slots})"
        )
    hash_name = cd["hash_name"]
    hash_size = cd["hash_size"]

    def _hash(data: bytes) -> bytes:
        return hashlib.new(hash_name, data).digest()

    for slot in range(cd["n_code"]):
        start = slot * page
        chunk = macho[start: min(cd["code_limit"], start + page)]
        expected = cd["blob"][cd["hash_offset"] + slot * hash_size:
                              cd["hash_offset"] + (slot + 1) * hash_size]
        if _hash(chunk) != expected:
            raise ValueError(
                f"Mach-O code slot {slot} {hash_name.upper()} mismatch (binary was modified)"
            )

    special_verified = 0
    for slot in range(1, cd["n_special"] + 1):
        start = cd["hash_offset"] - slot * hash_size
        stored = cd["blob"][start: start + hash_size]
        blob = slots.get(slot)
        if blob is not None and _hash(blob) != stored:
            raise ValueError(
                f"Mach-O special slot {slot} {hash_name.upper()} mismatch (blob was modified)"
            )
        if blob is not None:
            special_verified += 1

    entitlements = None
    if CSSLOT_ENTITLEMENTS in slots:
        payload = slots[CSSLOT_ENTITLEMENTS][8:]
        try:
            entitlements = plistlib.loads(payload)
        except Exception as exc:  # noqa: BLE001 - report the reason to the caller
            raise ValueError(f"CS_Entitlements is not a readable plist: {exc}") from None

    return {
        "cpu": header["cpu"],
        "identifier": cd["identifier"],
        "team_identifier": None,
        "cdhash": _hash(cd["blob"])[:20].hex(),
        "hash": hash_name.upper(),
        "adhoc": bool(cd["flags"] & CD_FLAG_ADHOC),
        "code_slots_verified": cd["n_code"],
        "special_slots_verified": special_verified,
        "code_limit": cd["code_limit"],
        "page_size": page,
        "entitlements": entitlements,
    }


def verify_macho64_signature(macho: bytes) -> Dict[str, Any]:
    """Verify ``LC_CODE_SIGNATURE`` hashes. Handles thin and Universal ("fat") binaries.

    Raises ``ValueError`` on a structural problem or on the first hash mismatch.
    """
    if len(macho) >= 4 and struct.unpack_from(">I", macho, 0)[0] in (FAT_MAGIC, FAT_MAGIC_64):
        slices = _fat_slices(macho)
        results = []
        for entry in slices:
            try:
                info = _verify_thin(macho[entry["offset"]: entry["offset"] + entry["size"]])
            except ValueError as exc:
                raise ValueError(f"{entry['cpu']} slice: {exc}") from None
            info["cpu"] = entry["cpu"]
            results.append(info)
        return {"fat": True, "slices": results, "identifier": results[0]["identifier"]}
    return {"fat": False, **_verify_thin(macho)}


def inspect_macho(macho: bytes) -> Dict[str, Any]:
    """Describe a Mach-O binary (fat slices, LC_CODE_SIGNATURE presence, signature state)."""
    if len(macho) >= 4 and struct.unpack_from(">I", macho, 0)[0] in (FAT_MAGIC, FAT_MAGIC_64):
        slices = _fat_slices(macho)
        out = {"kind": "macho", "fat": True, "size": len(macho), "slices": []}
        for entry in slices:
            thin = macho[entry["offset"]: entry["offset"] + entry["size"]]
            item: Dict[str, Any] = {"cpu": entry["cpu"], "offset": entry["offset"], "size": entry["size"]}
            try:
                header = _thin_header(thin)
                item["cmds"] = header["ncmds"]
                item["signed"] = _sig_command(thin, header) is not None
                if item["signed"]:
                    item["signature"] = _verify_thin(thin)
            except ValueError as exc:
                item["error"] = str(exc)
            out["slices"].append(item)
        return out
    header = _thin_header(macho)
    signed = _sig_command(macho, header) is not None
    out = {
        "kind": "macho",
        "fat": False,
        "size": len(macho),
        "cpu": header["cpu"],
        "commands": header["ncmds"],
        "signed": signed,
    }
    if signed:
        try:
            out["signature"] = _verify_thin(macho)
        except ValueError as exc:
            out["signature_error"] = str(exc)
    return out
