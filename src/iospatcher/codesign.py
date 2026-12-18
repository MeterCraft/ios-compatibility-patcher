"""Embedded Mach-O code-signature reader and self-consistency checker.

This module parses Apple's embedded signature SuperBlob (CodeDirectory, XML
entitlements, CMS wrapper) and verifies hashes that can be checked offline:

* every code page digest against the CodeDirectory;
* the Info.plist, CodeResources and entitlements special-slot digests;
* basic sealed-resource hashes in ``_CodeSignature/CodeResources``.

It does **not** establish whether a CMS signature chains to Apple, whether a
provisioning profile is valid for a specific device, or whether iOS will accept
the signature.  Those questions require Apple's trust infrastructure or the
external signing tool (see ``docs/signing.md``).
"""

from __future__ import annotations

import hashlib
import math
import plistlib
import struct
from typing import Any

from .errors import MachOError
from .macho import MachOSlice

# SuperBlob and blob magic numbers (big-endian on disk)
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE7172
CSMAGIC_BLOBWRAPPER = 0xFADE0B01

SLOT_CODEDIRECTORY = 0
SLOT_INFOSLOT = 1
SLOT_REQUIREMENTS = 2
SLOT_RESOURCEDIR = 3
SLOT_APPLICATION = 4
SLOT_ENTITLEMENTS = 5
SLOT_REP_SPECIFIC = 6
SLOT_DER_ENTITLEMENTS = 7
SLOT_ALTERNATE_CODEDIRECTORIES = 0x1000
SLOT_SIGNATURESLOT = 0x10000

CS_ADHOC = 0x00000002

HASH_TYPES: dict[int, tuple[str, int]] = {
    1: ("sha1", 20),
    2: ("sha256", 32),
    3: ("sha256", 20),  # sha256 truncated
    4: ("sha384", 48),
    5: ("sha512", 64),
}

_CD_HEADER = struct.Struct(">9I4BI")


def _digest(hash_type: int, data: bytes) -> bytes:
    info = HASH_TYPES.get(hash_type)
    if info is None:
        raise MachOError(f"unsupported code-signature hash type {hash_type}")
    name, size = info
    return hashlib.new(name, data).digest()[:size]


def _digest_name(hash_type: int) -> str:
    name, _ = HASH_TYPES.get(hash_type, (f"unknown({hash_type})", 0))
    return "sha256-truncated" if hash_type == 3 else name


def _parse_superblob(sig: bytes) -> list[tuple[int, bytes]]:
    """Return ``[(slot_type, blob_bytes), ...]`` preserving order."""
    if len(sig) < 12:
        raise MachOError("embedded signature is too small for a SuperBlob header")
    magic, length, count = struct.unpack_from(">III", sig, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise MachOError(f"embedded signature has unexpected magic 0x{magic:08x}")
    if count > 64:
        raise MachOError(f"unreasonable SuperBlob slot count: {count}")
    if length < 12 + count * 8 or length > len(sig):
        raise MachOError("SuperBlob length is inconsistent with its header/slot table")
    blobs: list[tuple[int, bytes]] = []
    for i in range(count):
        slot, offset = struct.unpack_from(">II", sig, 12 + i * 8)
        if offset < 12 + count * 8 or offset + 8 > length:
            raise MachOError(f"SuperBlob slot 0x{slot:x} has invalid offset {offset}")
        blob_magic, blob_length = struct.unpack_from(">II", sig, offset)
        if blob_length < 8 or offset + blob_length > length:
            raise MachOError(f"SuperBlob slot 0x{slot:x} has invalid blob length {blob_length}")
        blobs.append((slot, sig[offset : offset + blob_length]))
    return blobs


def _parse_code_directory(blob: bytes) -> dict[str, Any]:
    if len(blob) < _CD_HEADER.size:
        raise MachOError("CodeDirectory blob is truncated")
    (
        magic,
        length,
        version,
        flags,
        hash_offset,
        ident_offset,
        n_special,
        n_code,
        code_limit,
        hash_size,
        hash_type,
        platform,
        page_size_log2,
        _spare2,
    ) = _CD_HEADER.unpack_from(blob, 0)
    if magic != CSMAGIC_CODEDIRECTORY:
        raise MachOError(f"CodeDirectory has unexpected magic 0x{magic:08x}")
    if length != len(blob):
        raise MachOError("CodeDirectory length field disagrees with blob size")
    if hash_type not in HASH_TYPES:
        raise MachOError(f"unsupported CodeDirectory hash type {hash_type}")
    if hash_size != HASH_TYPES[hash_type][1] and not (hash_type == 3 and hash_size == 20):
        raise MachOError(
            f"CodeDirectory hashSize {hash_size} does not match hashType {hash_type} "
            f"(expected {HASH_TYPES[hash_type][1]})"
        )
    if n_code > 10_000_000 or n_special > 64:
        raise MachOError("unreasonable CodeDirectory slot counts")
    slots_start = hash_offset - n_special * hash_size
    slots_end = hash_offset + n_code * hash_size
    if hash_offset < _CD_HEADER.size or slots_start < _CD_HEADER.size or slots_end > length:
        raise MachOError("CodeDirectory hash slots lie outside the blob")
    if ident_offset >= length:
        raise MachOError("CodeDirectory identifier offset is outside the blob")

    def cstring_at(offset: int) -> str:
        if offset <= 0 or offset >= length:
            return ""
        end = blob.find(b"\x00", offset)
        if end < 0:
            raise MachOError("unterminated string in CodeDirectory")
        return blob[offset:end].decode("utf-8", "replace")

    identifier = cstring_at(ident_offset)
    team_offset = 0
    scatter_offset = 0
    code_limit64 = 0
    exec_seg_base = exec_seg_limit = exec_seg_flags = None
    if version >= 0x20100 and len(blob) >= 48:
        scatter_offset = struct.unpack_from(">I", blob, 44)[0]
    if version >= 0x20200 and len(blob) >= 52:
        team_offset = struct.unpack_from(">I", blob, 48)[0]
    if version >= 0x20300 and len(blob) >= 64:
        code_limit64 = struct.unpack_from(">Q", blob, 56)[0]
    if version >= 0x20400 and len(blob) >= 88:
        exec_seg_base, exec_seg_limit, exec_seg_flags = struct.unpack_from(">QQQ", blob, 64)
    team_id = cstring_at(team_offset) if team_offset else ""
    effective_limit = code_limit64 if (version >= 0x20300 and code_limit64) else code_limit

    special: dict[int, bytes] = {}
    for slot in range(1, n_special + 1):
        off = hash_offset - slot * hash_size
        special[slot] = blob[off : off + hash_size]
    code_slots: list[bytes] = []
    for i in range(n_code):
        off = hash_offset + i * hash_size
        code_slots.append(blob[off : off + hash_size])

    return {
        "version": version,
        "version_hex": f"0x{version:x}",
        "flags": flags,
        "adhoc_flag": bool(flags & CS_ADHOC),
        "hash_offset": hash_offset,
        "ident_offset": ident_offset,
        "identifier": identifier,
        "team_id": team_id or None,
        "n_special_slots": n_special,
        "n_code_slots": n_code,
        "code_limit": effective_limit,
        "code_limit32_field": code_limit,
        "hash_size": hash_size,
        "hash_type": hash_type,
        "hash_name": _digest_name(hash_type),
        "page_size_log2": page_size_log2,
        "platform": platform,
        "scatter_offset": scatter_offset or None,
        "exec_seg_base": exec_seg_base,
        "exec_seg_limit": exec_seg_limit,
        "exec_seg_flags": exec_seg_flags,
        "special_slot_hashes": {str(k): v.hex() for k, v in special.items()},
        "_special": special,
        "_code_slots": code_slots,
    }


def _parse_entitlements(blob: bytes) -> tuple[dict[str, Any] | None, str | None]:
    if len(blob) < 8:
        return None, "entitlements blob is truncated"
    try:
        obj = plistlib.loads(blob[8:])
    except Exception as exc:
        return None, f"failed to parse entitlements plist: {exc}"
    if not isinstance(obj, dict):
        return None, "entitlements plist root is not a dictionary"
    return obj, None


def _verify_code_pages(slice_bytes: bytes, cd: dict[str, Any]) -> dict[str, Any]:
    """Check code page hashes. Returns details including mismatch indexes."""
    limit = cd["code_limit"]
    n_code = cd["n_code_slots"]
    hash_type = cd["hash_type"]
    page_size = 1 << cd["page_size_log2"] if cd["page_size_log2"] else 0
    if limit > len(slice_bytes):
        return {
            "valid": False,
            "error": f"CodeDirectory codeLimit {limit} exceeds binary size {len(slice_bytes)}",
            "mismatches": [],
            "pages_checked": 0,
        }
    if page_size <= 0:
        page_size = max(limit, 1)
    expected_slots = math.ceil(limit / page_size) if limit else 0
    mismatches: list[int] = []
    checked = min(n_code, expected_slots)
    for i in range(checked):
        page = slice_bytes[i * page_size : min((i + 1) * page_size, limit)]
        if _digest(hash_type, page) != cd["_code_slots"][i]:
            mismatches.append(i)
    valid = (not mismatches) and (n_code == expected_slots)
    detail: dict[str, Any] = {
        "valid": valid,
        "mismatches": mismatches[:16],
        "mismatch_count": len(mismatches),
        "pages_checked": checked,
        "expected_slots": expected_slots,
        "actual_slots": n_code,
        "page_size": page_size,
    }
    if n_code != expected_slots:
        detail["error"] = (
            f"CodeDirectory has {n_code} code slots but codeLimit/pageSize implies {expected_slots}"
        )
    return detail


def parse_embedded_signature(slice_bytes: bytes, sl: MachOSlice) -> dict[str, Any]:
    """Parse the embedded signature of one thin Mach-O slice.

    The returned dict is JSON-friendly except for internal keys removed at the
    end.  Never raises for malformed signatures; instead returns
    ``structure_valid: False`` and an ``error`` string.
    """
    if sl.code_signature is None:
        return {"present": False}
    dataoff, datasize = sl.code_signature
    sig = slice_bytes[dataoff : dataoff + datasize]
    result: dict[str, Any] = {"present": True, "structure_valid": False, "cms_present": False}
    try:
        blobs = _parse_superblob(sig)
        result["slots"] = [
            {"slot": s, "slot_name": _slot_name(s), "magic": f"0x{struct.unpack_from('>I', b, 0)[0]:08x}", "length": len(b)}
            for s, b in blobs
        ]
        cd_entry = next((b for s, b in blobs if s == SLOT_CODEDIRECTORY), None)
        if cd_entry is None:
            raise MachOError("no primary CodeDirectory slot (0) in embedded signature")
        cd_internal = _parse_code_directory(cd_entry)
        cd_public = {k: v for k, v in cd_internal.items() if not k.startswith("_")}
        cd_public["cdhash"] = _digest(cd_internal["hash_type"], cd_entry).hex()
        result["code_directory"] = cd_public

        # Entitlements
        ent_internal = next((b for s, b in blobs if s == SLOT_ENTITLEMENTS), None)
        ent_public: dict[str, Any] | None = None
        if ent_internal is not None:
            ent_obj, ent_err = _parse_entitlements(ent_internal)
            if ent_err:
                result.setdefault("errors", []).append(ent_err)
            ent_public = ent_obj
        result["entitlements"] = ent_public
        result["_entitlements_blob"] = ent_internal

        # Requirements + resource special-slot source blobs
        result["_requirements_blob"] = next((b for s, b in blobs if s == SLOT_REQUIREMENTS), None)

        # CMS / ad-hoc detection
        cms_blob = next((b for s, b in blobs if s == SLOT_SIGNATURESLOT), None)
        cms_payload = b""
        if cms_blob is not None:
            if len(cms_blob) < 8 or struct.unpack_from(">I", cms_blob, 0)[0] != CSMAGIC_BLOBWRAPPER:
                result.setdefault("errors", []).append("CMS slot does not contain a BlobWrapper")
            else:
                cms_payload = cms_blob[8:]
        result["cms_present"] = len(cms_payload) > 0
        result["cms_length"] = len(cms_payload)
        result["adhoc"] = (not result["cms_present"]) or cd_internal["adhoc_flag"]
        result["_cms_payload"] = cms_payload

        # Code page hashes
        pages = _verify_code_pages(slice_bytes, cd_internal)
        result["code_pages"] = pages
        result["structure_valid"] = True
    except MachOError as exc:
        result["error"] = str(exc)
    return result


def _slot_name(slot: int) -> str:
    names = {
        SLOT_CODEDIRECTORY: "CodeDirectory",
        SLOT_REQUIREMENTS: "Requirements",
        SLOT_ENTITLEMENTS: "Entitlements",
        SLOT_DER_ENTITLEMENTS: "DER Entitlements",
        SLOT_SIGNATURESLOT: "CMS Signature",
    }
    if SLOT_ALTERNATE_CODEDIRECTORIES <= slot < SLOT_ALTERNATE_CODEDIRECTORIES + 5:
        return f"AlternateCodeDirectory({slot - SLOT_ALTERNATE_CODEDIRECTORIES})"
    return names.get(slot, f"Slot(0x{slot:x})")


def verify_embedded_signature(
    slice_bytes: bytes,
    sl: MachOSlice,
    *,
    info_plist: bytes | None = None,
    code_resources: bytes | None = None,
) -> dict[str, Any]:
    """Parse and verify everything that can be checked without Apple trust.

    Returns a JSON-friendly summary (internal keys stripped).
    """
    parsed = parse_embedded_signature(slice_bytes, sl)
    if not parsed.get("present"):
        return {"present": False, "valid": False, "summary": "not signed"}
    if not parsed.get("structure_valid"):
        parsed.pop("_entitlements_blob", None)
        parsed.pop("_requirements_blob", None)
        parsed.pop("_cms_payload", None)
        parsed["valid"] = False
        parsed["summary"] = "malformed embedded signature"
        return parsed

    cd = parsed["code_directory"]
    hash_type = cd["hash_type"]
    hash_size = cd["hash_size"]
    special = parsed.get("_special_cache")
    # Recompute the special slot mapping from the hashes dict.
    special_hashes = {int(k): bytes.fromhex(v) for k, v in cd["special_slot_hashes"].items()}

    checks: dict[str, Any] = {}

    def check_slot(slot: int, blob: bytes | None, label: str) -> None:
        if blob is None:
            return
        expected = special_hashes.get(slot)
        actual = _digest(hash_type, blob)
        checks[label] = {
            "slot": slot,
            "expected": expected.hex() if expected else None,
            "actual": actual.hex(),
            "matches": expected is not None and expected == actual,
        }

    ents_blob = parsed.pop("_entitlements_blob", None)
    req_blob = parsed.pop("_requirements_blob", None)
    parsed.pop("_cms_payload", None)
    check_slot(SLOT_ENTITLEMENTS, ents_blob, "entitlements")
    check_slot(SLOT_REQUIREMENTS, req_blob, "requirements")
    if info_plist is not None:
        actual = _digest(hash_type, info_plist)
        expected = special_hashes.get(SLOT_INFOSLOT)
        checks["info_plist"] = {
            "slot": SLOT_INFOSLOT,
            "expected": expected.hex() if expected else None,
            "actual": actual.hex(),
            "matches": expected is not None and expected == actual,
        }
    if code_resources is not None:
        actual = _digest(hash_type, code_resources)
        expected = special_hashes.get(SLOT_RESOURCEDIR)
        checks["code_resources"] = {
            "slot": SLOT_RESOURCEDIR,
            "expected": expected.hex() if expected else None,
            "actual": actual.hex(),
            "matches": expected is not None and expected == actual,
        }
    parsed["checks"] = checks
    pages_ok = parsed["code_pages"]["valid"]
    checks_ok = all(c["matches"] for c in checks.values())
    parsed["valid"] = bool(pages_ok and checks_ok)
    if parsed["adhoc"]:
        parsed["summary"] = "ad-hoc signed (not installable on stock iOS)"
    elif parsed["valid"]:
        parsed["summary"] = "CMS signature present; hashes self-consistent (trust not verified)"
    else:
        parsed["summary"] = "signature present but hashes are stale/invalid"
    return parsed


def verify_code_resources(
    code_resources_plist: dict[str, Any], root_path: str, relative_paths: list[str]
) -> dict[str, Any]:
    """Check a few bundle-relative files against ``_CodeSignature/CodeResources``.

    Only direct file hashes are checked.  Nested code entries (``cdhash``) and
    rule-based omissions are reported as not hash-checked.  This is not a full
    reimplementation of Apple's resource sealing rules.
    """
    import os

    files = code_resources_plist.get("files") if isinstance(code_resources_plist.get("files"), dict) else {}
    files2 = code_resources_plist.get("files2") if isinstance(code_resources_plist.get("files2"), dict) else {}
    results: list[dict[str, Any]] = []
    for rel in relative_paths:
        full = os.path.join(root_path, rel)
        entry: dict[str, Any] = {"path": rel, "status": "not_sealed"}
        if not os.path.isfile(full):
            entry["status"] = "missing_file"
            results.append(entry)
            continue
        with open(full, "rb") as fh:
            content = fh.read()
        sha1 = hashlib.sha1(content).digest()
        sha256 = hashlib.sha256(content).digest()
        legacy = files.get(rel)
        modern = files2.get(rel)
        if legacy is None and modern is None:
            results.append(entry)
            continue
        checks: list[tuple[str, bool]] = []
        sha1_ok = False
        if isinstance(legacy, bytes):
            if legacy == sha1:
                sha1_ok = True
                checks.append(("sha1", True))
            elif isinstance(modern, dict) and isinstance(modern.get("hash2"), bytes):
                # rcodesign writes a code-directory hash into the legacy
                # "files" entry for nested code; the authoritative content
                # hash is the SHA-256 in files2, checked below.
                pass
            else:
                checks.append(("sha1", False))
        elif isinstance(legacy, dict):
            if isinstance(legacy.get("hash"), bytes):
                ok = legacy["hash"] == sha1
                sha1_ok = sha1_ok or ok
                checks.append(("sha1", ok))
            if isinstance(legacy.get("hash2"), bytes):
                checks.append(("sha256", legacy["hash2"] == sha256))
        if isinstance(modern, dict):
            if isinstance(modern.get("hash"), bytes):
                ok = modern["hash"] == sha1
                sha1_ok = sha1_ok or ok
                checks.append(("sha1", ok))
            if isinstance(modern.get("hash2"), bytes):
                checks.append(("sha256", modern["hash2"] == sha256))
            if not checks and ("cdhash" in modern or "requirement" in modern or "symlink" in modern):
                entry["status"] = "not_hash_checked"
                entry["detail"] = "nested code or symlink entry"
                results.append(entry)
                continue
        if not checks:
            entry["status"] = "unrecognised_entry"
            entry["detail"] = f"unsupported CodeResources entry type for {rel}"
        else:
            entry["checks"] = [{"algorithm": name, "matches": ok} for name, ok in checks]
            entry["status"] = "match" if all(ok for _, ok in checks) else "mismatch"
        results.append(entry)
    return {
        "checked": results,
        "mismatches": [r["path"] for r in results if r["status"] in ("mismatch", "missing_file", "unrecognised_entry")],
        "all_match": not any(r["status"] in ("mismatch", "missing_file", "unrecognised_entry") for r in results),
    }
