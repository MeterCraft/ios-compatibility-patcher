"""Opt-in camera device-model fallback for Project Indigo/Bonsai.

Project Indigo/Bonsai (v1.2.1) aborts in
``nextcam::findEmbeddedCameraCharacteristicsOrDie`` when the embedded
camera-characteristics table has no record for the current device model.  The
iPhone XR (and the iPhone 11 family) have no record in that table.

``nextcam::apple::deviceModel()`` maps ``uname().machine`` to the protobuf
``DeviceModel`` enum used by the camera pipeline.  This module applies one
narrowly scoped, fail-closed rewrite when
``patches.cameraDeviceModelFallback`` is enabled:

* locate the exact C++ symbol ``__ZN7nextcam5apple11deviceModelEv`` in each
  arm64/arm64e ``MH_EXECUTE`` slice via ``LC_SYMTAB``;
* verify that the 124-byte function (main path plus exception landing pads)
  matches the exact known Bonsai v1.2.1 implementation, or already carries the
  exact patched entry followed by the untouched remainder;
* verify that no branch outside the function targets its interior; and
* replace the 8-byte entry with ``mov w0, #101; ret`` (enum 101 is
  ``DEVICE_MODEL_IPHONE_12_PRO``, the oldest embedded model with full
  characteristics records).

Only those 8 bytes change.  This is deliberately narrower than a runtime
``uname``/``sysctl`` spoof: the rest of the app still sees the real device model
and hardware.  It does not provide iPhone XR calibration data or camera/GPU
hardware support, and the embedded table has no plain iPhone 11/XR/12/13 record.
"""

from __future__ import annotations

import re
import struct
from typing import Any

from .errors import MachOError, UnsupportedBinaryError
from .macho import LC_SYMTAB, MH_EXECUTE, MachOSlice, parse_macho

CAMERA_DEVICE_MODEL_FALLBACK_RULE = "indigo-nextcam-device-model-fallback"

# nextcam::apple::deviceModel() - Itanium C++ ABI mangled symbol.
TARGET_SYMBOL = "__ZN7nextcam5apple11deviceModelEv"

FALLBACK_MODEL_ENUM = 101
FALLBACK_MODEL_NAME = "DEVICE_MODEL_IPHONE_12_PRO"

# Exact original arm64 function at 0x1023da650..0x1023da6cc in Bonsai v1.2.1
# (31 instructions, including the two exception landing pads); the following
# function nextcam::deviceName() starts at 0x1023da6cc.
ORIGINAL_WORDS: tuple[int, ...] = (
    0xD10103FF,  # sub sp, sp, #0x40
    0xA9024FF4,  # stp x20, x19, [sp, #32]
    0xA9037BFD,  # stp x29, x30, [sp, #48]
    0x9100C3FD,  # add x29, sp, #0x30
    0x910023F3,  # add x19, sp, #0x8
    0x910023E8,  # add x8, sp, #0x8
    0x94000019,  # bl nextcam::deviceName()
    0x39407FE8,  # ldrb w8, [sp, #31]
    0x13001D09,  # sxtb w9, w8
    0xA940AFEA,  # ldp x10, x11, [sp, #8]
    0x7100013F,  # cmp w9, #0
    0x9A93B140,  # csel x0, x10, x19, lt
    0x9A88B161,  # csel x1, x11, x8, lt
    0x9400563E,  # bl nextcam::deviceModelFromDeviceModelName()
    0xAA0003F3,  # mov x19, x0
    0x39C07FE8,  # ldrsb w8, [sp, #31]
    0x36F80068,  # tbz w8, #31, ...
    0xF94007E0,  # ldr x0, [sp, #8]
    0x9404669C,  # bl operator delete / dealloc
    0xAA1303E0,  # mov x0, x19
    0xA9437BFD,  # ldp x29, x30, [sp, #48]
    0xA9424FF4,  # ldp x20, x19, [sp, #32]
    0x910103FF,  # add sp, sp, #0x40
    0xD65F03C0,  # ret
    0xAA0003F3,  # exception landing pad: mov x19, x0
    0x39C07FE8,  # ldrsb w8, [sp, #31]
    0x36F80068,  # tbz w8, #31, ...
    0xF94007E0,  # ldr x0, [sp, #8]
    0x94046692,  # bl operator delete / dealloc
    0xAA1303E0,  # mov x0, x19
    0x94046018,  # bl _Unwind_Resume
)

PATCHED_WORDS: tuple[int, ...] = (
    0x52800CA0,  # mov w0, #101 (DEVICE_MODEL_IPHONE_12_PRO)
    0xD65F03C0,  # ret
)

ORIGINAL_BYTES = struct.pack(f"<{len(ORIGINAL_WORDS)}I", *ORIGINAL_WORDS)
PATCHED_BYTES = struct.pack(f"<{len(PATCHED_WORDS)}I", *PATCHED_WORDS)
ALREADY_PATCHED_BYTES = PATCHED_BYTES + ORIGINAL_BYTES[len(PATCHED_BYTES) :]


def _sext(value: int, bits: int) -> int:
    if value & (1 << (bits - 1)):
        return value - (1 << bits)
    return value


def _find_symbol_address(slice_bytes: bytes, sl: MachOSlice) -> int:
    symtab_commands = [c for c in sl.commands if c.cmd == LC_SYMTAB]
    if not symtab_commands:
        raise UnsupportedBinaryError(
            "target symbol name is present but the binary has no LC_SYMTAB; "
            "cannot verify the function address"
        )
    if len(symtab_commands) != 1:
        raise UnsupportedBinaryError(
            f"binary has {len(symtab_commands)} LC_SYMTAB commands; expected exactly one"
        )
    raw = symtab_commands[0].raw
    if len(raw) < 24:
        raise MachOError("LC_SYMTAB command is too small")
    symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", raw, 8)
    if symoff + nsyms * 16 > len(slice_bytes):
        raise MachOError("LC_SYMTAB symbol table lies outside the slice")
    if stroff + strsize > len(slice_bytes):
        raise MachOError("LC_SYMTAB string table lies outside the slice")
    strtab = slice_bytes[stroff : stroff + strsize]
    symbol_bytes = TARGET_SYMBOL.encode("utf-8")

    matching_entries = 0
    defined_addresses: set[int] = set()
    for index in range(nsyms):
        strx, n_type, n_sect, _n_desc, n_value = struct.unpack_from(
            "<IBBHQ", slice_bytes, symoff + index * 16
        )
        if strx >= strsize:
            raise MachOError(
                f"LC_SYMTAB symbol {index} string offset {strx} lies outside the string table"
            )
        end = strtab.find(b"\x00", strx)
        if end < 0:
            raise MachOError(
                f"LC_SYMTAB symbol {index} name is not NUL-terminated inside the string table"
            )
        if strtab[strx:end] != symbol_bytes:
            continue
        matching_entries += 1
        # N_TYPE == N_SECT (0x0e) with a non-zero section index: a symbol
        # defined in a section, as opposed to an undefined import.
        if (n_type & 0x0E) == 0x0E and n_sect != 0 and n_value != 0:
            defined_addresses.add(n_value)

    if matching_entries == 0:
        raise UnsupportedBinaryError(
            "target symbol name appears in the binary but has no LC_SYMTAB entry"
        )
    if not defined_addresses:
        raise UnsupportedBinaryError(
            "target symbol has LC_SYMTAB entries but no defined N_SECT address"
        )
    if len(defined_addresses) != 1:
        raise UnsupportedBinaryError(
            "target symbol has multiple defined addresses: "
            + ", ".join(f"0x{addr:x}" for addr in sorted(defined_addresses))
        )
    return next(iter(defined_addresses))


def _locate_executable_offset(slice_bytes: bytes, sl: MachOSlice, addr: int) -> int:
    if addr % 4 != 0:
        raise UnsupportedBinaryError(f"target function address 0x{addr:x} is not 4-byte aligned")
    sections = [sec for seg in sl.segments for sec in seg.sections]
    matches = [sec for sec in sections if sec.addr <= addr < sec.addr + sec.size]
    if len(matches) != 1:
        raise UnsupportedBinaryError(
            f"target function address 0x{addr:x} does not belong to exactly one section"
        )
    sec = matches[0]
    if not (sec.flags & 0x80000000):
        raise UnsupportedBinaryError(
            f"target function address 0x{addr:x} is not inside an executable section"
        )
    if sec.offset + sec.size > len(slice_bytes):
        raise MachOError(f"executable section {sec.sectname} lies outside the slice")
    if addr + len(ORIGINAL_BYTES) > sec.addr + sec.size:
        raise UnsupportedBinaryError(
            f"target function at 0x{addr:x} extends past the end of section {sec.sectname}"
        )
    offset = sec.offset + (addr - sec.addr)
    if offset + len(ORIGINAL_BYTES) > len(slice_bytes):
        raise MachOError("target function bytes lie outside the Mach-O slice")
    return offset


# Top-byte prefilter for arm64 branch instructions (little-endian: the
# opcode's high byte is the fourth byte of the 4-byte instruction).
_UNCOND_BRANCH_TOP_BYTES = re.compile(b"[\x14-\x17\x94-\x97]")  # B / BL
_COND_BRANCH_TOP_BYTES = re.compile(
    b"[\x54\x34-\x37\xb4-\xb7]"
)  # B.cond, CBZ/CBNZ, TBZ/TBNZ
# B.cond and CBZ/CBNZ have a signed 19-bit word offset (+/- 1 MiB).  The
# prefilter window is rounded out generously; TBZ/TBNZ (+/- 32 KiB) fit too.
_COND_BRANCH_WINDOW = 0x110000


def _has_external_branch_into_interior(
    slice_bytes: bytes, sl: MachOSlice, func_start: int, func_end: int
) -> bool:
    """True if a branch outside ``[func_start, func_end)`` enters its interior."""
    for seg in sl.segments:
        for sec in seg.sections:
            if not (sec.flags & 0x80000000) or sec.size == 0:
                continue
            if sec.offset + sec.size > len(slice_bytes):
                raise MachOError(
                    f"executable section {sec.sectname} lies outside the slice"
                )
            raw = slice_bytes[sec.offset : sec.offset + sec.size]
            limit = len(raw) - (len(raw) % 4)
            if limit <= 0:
                continue

            # 1. Unconditional B / BL anywhere in this executable section.
            for match in _UNCOND_BRANCH_TOP_BYTES.finditer(raw[3:limit:4]):
                offset = match.start() * 4
                pc = sec.addr + offset
                word = struct.unpack_from("<I", raw, offset)[0]
                if (word & 0x7C000000) != 0x14000000:
                    continue
                target = pc + _sext(word & 0x3FFFFFF, 26) * 4
                if func_start < target < func_end and not (func_start <= pc < func_end):
                    return True

            # 2. Conditional branches only reach ~1 MiB; scan only the
            # overlapping window instead of the whole section.
            lo = max(0, ((func_start - _COND_BRANCH_WINDOW - sec.addr) // 4) * 4)
            hi = min(limit, ((func_end + _COND_BRANCH_WINDOW - sec.addr) // 4) * 4)
            if lo >= hi:
                continue
            for match in _COND_BRANCH_TOP_BYTES.finditer(raw[lo + 3 : hi : 4]):
                offset = lo + match.start() * 4
                pc = sec.addr + offset
                word = struct.unpack_from("<I", raw, offset)[0]
                if (word & 0xFF000010) == 0x54000000:  # B.cond
                    target = pc + _sext((word >> 5) & 0x7FFFF, 19) * 4
                elif (word & 0x7E000000) == 0x34000000:  # CBZ / CBNZ
                    target = pc + _sext((word >> 5) & 0x7FFFF, 19) * 4
                elif (word & 0x7E000000) == 0x36000000:  # TBZ / TBNZ
                    target = pc + _sext((word >> 5) & 0x3FFF, 14) * 4
                else:
                    continue
                if func_start < target < func_end and not (func_start <= pc < func_end):
                    return True
    return False


def _fallback_slice(slice_bytes: bytes, sl: MachOSlice) -> tuple[bytes, dict[str, Any] | None]:
    # Fast path: most binaries are unrelated and do not even contain the
    # mangled symbol name.
    if TARGET_SYMBOL.encode("utf-8") not in slice_bytes:
        return slice_bytes, None
    if sl.filetype != MH_EXECUTE:
        raise UnsupportedBinaryError(
            f"cannot apply camera device model fallback to filetype {sl.filetype_name}; "
            "only MH_EXECUTE is supported"
        )

    addr = _find_symbol_address(slice_bytes, sl)
    offset = _locate_executable_offset(slice_bytes, sl, addr)
    body = slice_bytes[offset : offset + len(ORIGINAL_BYTES)]
    if body == ORIGINAL_BYTES:
        status = "patched"
        new_slice = bytearray(slice_bytes)
        new_slice[offset : offset + len(PATCHED_BYTES)] = PATCHED_BYTES
        result = bytes(new_slice)
    elif body == ALREADY_PATCHED_BYTES:
        status = "already-patched"
        result = slice_bytes
    else:
        raise UnsupportedBinaryError(
            f"target function at 0x{addr:x} does not match the verified "
            f"{len(ORIGINAL_BYTES)}-byte original implementation or the exact "
            "already-patched form; refusing to patch"
        )

    func_end = addr + len(ORIGINAL_BYTES)
    if _has_external_branch_into_interior(slice_bytes, sl, addr, func_end):
        raise UnsupportedBinaryError(
            f"another function branches into the interior of target function 0x{addr:x}; "
            "refusing to patch"
        )

    detail = {
        "arch": sl.arch,
        "changed": status == "patched",
        "rules": [
            {
                "rule": CAMERA_DEVICE_MODEL_FALLBACK_RULE,
                "address": f"0x{addr:x}",
                "symbol": TARGET_SYMBOL,
                "status": status,
                "model_enum": FALLBACK_MODEL_ENUM,
                "model_name": FALLBACK_MODEL_NAME,
                "original_bytes": ORIGINAL_BYTES[: len(PATCHED_BYTES)].hex(),
                "patched_bytes": PATCHED_BYTES.hex(),
            }
        ],
    }
    return result, detail


def apply_camera_device_model_fallback(data: bytes) -> tuple[bytes, dict[str, Any]]:
    """Apply the known ``nextcam::apple::deviceModel`` fallback.

    Returns ``(new_bytes, details)``.  ``details`` is JSON-friendly.  Unrelated
    binaries (without the target mangled symbol name) are returned unchanged.
    Any binary that contains the symbol name but cannot be verified as the exact
    known implementation raises :class:`UnsupportedBinaryError` (or
    :class:`MachOError`) and never returns partially patched bytes.
    """
    macho = parse_macho(data)
    buf = bytearray(data)
    changed = False
    rules_applied: set[str] = set()
    slices_report: list[dict[str, Any]] = []

    for sl in macho.slices:
        slice_bytes = bytes(buf[sl.file_offset : sl.file_offset + sl.size])
        needle_present = TARGET_SYMBOL.encode("utf-8") in slice_bytes
        if not sl.is_64 or sl.arch not in ("arm64", "arm64e"):
            if needle_present:
                raise UnsupportedBinaryError(
                    f"{sl.arch}: target symbol is present in an unsupported slice type"
                )
            continue
        try:
            new_slice, detail = _fallback_slice(slice_bytes, sl)
        except UnsupportedBinaryError as exc:
            raise UnsupportedBinaryError(f"{sl.arch}: {exc}") from exc
        except MachOError as exc:
            raise MachOError(f"{sl.arch}: {exc}") from exc
        if detail is None:
            continue
        if detail["changed"]:
            if len(new_slice) != sl.size:
                raise MachOError("internal error: camera fallback changed the Mach-O slice size")
            buf[sl.file_offset : sl.file_offset + sl.size] = new_slice
            changed = True
            for rule in detail["rules"]:
                rules_applied.add(rule["rule"])
        slices_report.append(detail)

    new_data = bytes(buf)
    if changed:
        parse_macho(new_data)
    return new_data, {
        "changed": changed,
        "rules_applied": sorted(rules_applied),
        "slices": slices_report,
    }
