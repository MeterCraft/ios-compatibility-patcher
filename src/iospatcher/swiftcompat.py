"""Opt-in Swift ABI compatibility rewrites for arm64 Mach-O binaries.

Some apps built with a newer iOS SDK import Swift framework ABI symbols that
do not exist on older iOS versions.  Metadata fixes (``MinimumOSVersion``)
cannot repair a dyld import failure.  This module implements a small, strict
set of *known* ABI rewrites.  Every rewrite is opt-in via
``patches.swiftABICompatibility`` and fails closed: if a call site cannot be
analysed with certainty, no modified bytes are returned.

The implementation is standard-library only.  It understands enough of the
arm64 instruction encoding to:

* parse ``LC_DYLD_CHAINED_FIXUPS`` imports and symbol names,
* walk 64-bit / arm64e chained pointer chains to find the bind slots for an
  imported function,
* locate the ``__stubs`` entry that loads that bind slot,
* find direct ``BL``/``B`` call sites to the stub and check the argument
  setup around each call site, and
* overwrite an import name in place only when the replacement name is no
  longer than the original name (so no offsets or chained fixup structures
  move).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

from .errors import MachOError, UnsupportedBinaryError
from .macho import LC_DYLD_CHAINED_FIXUPS, MH_EXECUTE, MachOSlice, parse_macho

# ---------------------------------------------------------------------------
# Known rules
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SwiftABIRule:
    """A narrowly-scoped ABI rewrite rule for one pair of Swift symbols."""

    name: str
    library_name: str
    new_function: str
    old_function: str
    new_descriptor: str
    old_descriptor: str
    optional_nil_raw: int
    old_default_raw: int


TIPKIT_POPOVER_RULE = SwiftABIRule(
    name="tipkit-popover-tip-optional-edge",
    library_name="TipKit",
    # iOS 18.4+ overload with `arrowEdge: Edge? = nil`.
    new_function=(
        "_$s7SwiftUI4ViewP6TipKitE07popoverD0_9arrowEdge6action"
        "QrAD0D0_pSg_AA0H0OSgyAD4TipsO6ActionVctF"
    ),
    # iOS 18.0-18.3 overload with non-optional `arrowEdge: Edge = .top`.
    old_function=(
        "_$s7SwiftUI4ViewP6TipKitE07popoverD0_9arrowEdge6action"
        "QrAD0D0_pSg_AA0H0OyAD4TipsO6ActionVctF"
    ),
    new_descriptor=(
        "_$s7SwiftUI4ViewP6TipKitE07popoverD0_9arrowEdge6action"
        "QrAD0D0_pSg_AA0H0OSgyAD4TipsO6ActionVctFQOMQ"
    ),
    old_descriptor=(
        "_$s7SwiftUI4ViewP6TipKitE07popoverD0_9arrowEdge6action"
        "QrAD0D0_pSg_AA0H0OyAD4TipsO6ActionVctFQOMQ"
    ),
    optional_nil_raw=4,
    old_default_raw=0,  # SwiftUICore.Edge.top
)

KNOWN_RULES: tuple[SwiftABIRule, ...] = (TIPKIT_POPOVER_RULE,)

_RULE_BY_NEW_FUNCTION = {r.new_function: r for r in KNOWN_RULES}
_RULE_BY_NEW_DESCRIPTOR = {r.new_descriptor: r for r in KNOWN_RULES}

# ---------------------------------------------------------------------------
# Chained fixups parsing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _ChainedImport:
    index: int
    lib_ordinal: int
    weak: bool
    name_offset: int
    name_file_offset: int
    name: str
    addend: int


@dataclass(frozen=True)
class _ChainedFixups:
    dataoff: int
    datasize: int
    starts_offset: int
    imports_offset: int
    symbols_offset: int
    imports_count: int
    imports_format: int
    symbols_format: int
    imports: tuple[_ChainedImport, ...]


def _parse_chained_fixups(slice_bytes: bytes, sl: MachOSlice) -> _ChainedFixups | None:
    command = next((c for c in sl.commands if c.cmd == LC_DYLD_CHAINED_FIXUPS), None)
    if command is None:
        return None
    if len(command.raw) < 16:
        raise MachOError("LC_DYLD_CHAINED_FIXUPS command is too small")
    dataoff, datasize = struct.unpack_from("<II", command.raw, 8)
    if dataoff + datasize > len(slice_bytes):
        raise MachOError("LC_DYLD_CHAINED_FIXUPS payload lies outside the slice")
    if datasize < 28:
        raise MachOError("LC_DYLD_CHAINED_FIXUPS payload is too small for its header")
    (
        fixups_version,
        starts_offset,
        imports_offset,
        symbols_offset,
        imports_count,
        imports_format,
        symbols_format,
    ) = struct.unpack_from("<IIIIIII", slice_bytes, dataoff)
    if fixups_version != 0:
        raise MachOError(f"unsupported chained fixups version {fixups_version}")
    if symbols_format != 0:
        raise UnsupportedBinaryError(
            "chained fixups use compressed symbol strings (symbols_format="
            f"{symbols_format}); only uncompressed symbols are supported"
        )
    if starts_offset >= datasize or imports_offset > datasize or symbols_offset > datasize:
        raise MachOError("LC_DYLD_CHAINED_FIXUPS offsets leave the payload")
    entry_sizes = {1: 4, 2: 8, 3: 16}
    if imports_format not in entry_sizes:
        raise UnsupportedBinaryError(
            f"unsupported chained fixups imports_format {imports_format} (supported: 1, 2, 3)"
        )
    entry_size = entry_sizes[imports_format]
    if imports_offset + imports_count * entry_size > datasize:
        raise MachOError("chained fixups imports table exceeds the payload")

    imports: list[_ChainedImport] = []
    for index in range(imports_count):
        pos = dataoff + imports_offset + index * entry_size
        if imports_format == 3:
            raw, addend = struct.unpack_from("<Qq", slice_bytes, pos)
            lib = raw & 0xFFFF
            if lib >= 0xFFF1:
                lib -= 0x10000
            weak = bool((raw >> 16) & 1)
            name_offset = (raw >> 32) & 0xFFFFFFFF
        else:
            raw, = struct.unpack_from("<I", slice_bytes, pos)
            lib = raw & 0xFF
            if lib >= 0xF1:
                lib -= 0x100
            weak = bool((raw >> 8) & 1)
            name_offset = (raw >> 9) & 0x7FFFFF
            if imports_format == 2:
                addend = struct.unpack_from("<i", slice_bytes, pos + 4)[0]
            else:
                addend = 0
        name_pos = dataoff + symbols_offset + name_offset
        if name_pos < dataoff or name_pos >= dataoff + datasize:
            raise MachOError(f"import {index} symbol name offset is outside the fixups payload")
        end = slice_bytes.find(b"\x00", name_pos, dataoff + datasize)
        if end < 0:
            raise MachOError(f"import {index} symbol name is not NUL-terminated")
        try:
            name = slice_bytes[name_pos:end].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MachOError(f"import {index} symbol name is not valid UTF-8") from exc
        imports.append(
            _ChainedImport(
                index=index,
                lib_ordinal=lib,
                weak=weak,
                name_offset=name_offset,
                name_file_offset=name_pos,
                name=name,
                addend=addend,
            )
        )
    return _ChainedFixups(
        dataoff=dataoff,
        datasize=datasize,
        starts_offset=starts_offset,
        imports_offset=imports_offset,
        symbols_offset=symbols_offset,
        imports_count=imports_count,
        imports_format=imports_format,
        symbols_format=symbols_format,
        imports=tuple(imports),
    )


def _collect_bind_slots(
    slice_bytes: bytes, sl: MachOSlice, fx: _ChainedFixups, wanted: set[int]
) -> dict[int, list[int]]:
    """Walk chained pointer chains and return VM addresses of bind slots."""
    if not wanted:
        return {}
    chain_base = fx.dataoff
    starts_pos = chain_base + fx.starts_offset
    if starts_pos + 4 > chain_base + fx.datasize:
        raise MachOError("chained fixups starts table lies outside the payload")
    seg_count = struct.unpack_from("<I", slice_bytes, starts_pos)[0]
    if seg_count > 4096 or starts_pos + 4 + 4 * seg_count > chain_base + fx.datasize:
        raise MachOError("invalid chained fixups segment count")
    seg_offsets = struct.unpack_from(f"<{seg_count}I", slice_bytes, starts_pos + 4)
    result: dict[int, list[int]] = {i: [] for i in wanted}

    for seg_index, seg_info_offset in enumerate(seg_offsets):
        if seg_info_offset == 0:
            continue
        if seg_index >= len(sl.segments):
            raise MachOError(f"chained fixups reference segment {seg_index}, which does not exist")
        seg = sl.segments[seg_index]
        seg_pos = chain_base + fx.starts_offset + seg_info_offset
        if seg_pos + 22 > chain_base + fx.datasize:
            raise MachOError(f"segment {seg_index} chained starts header lies outside the payload")
        size, page_size, pointer_format, _seg_offset, _max_valid, page_count = struct.unpack_from(
            "<IHHQIH", slice_bytes, seg_pos
        )
        if page_size == 0 or page_size & (page_size - 1):
            raise MachOError(f"segment {seg_index} has invalid chained page size {page_size}")
        table_end = seg_pos + 22 + 2 * page_count
        if size < 22 + 2 * page_count or table_end > chain_base + fx.datasize:
            raise MachOError(f"segment {seg_index} chained starts table is truncated")
        page_starts = struct.unpack_from(f"<{page_count}H", slice_bytes, seg_pos + 22)
        chain_starts_pos = seg_pos + 22 + 2 * page_count

        if pointer_format in (2, 6):
            bind_bit = 63
            next_shift, next_mask, stride = 51, 0xFFF, 4
            ordinal_mask = 0xFFFFFF
        elif pointer_format in (1, 9):
            bind_bit = 62
            next_shift, next_mask, stride = 51, 0x7FF, 8
            ordinal_mask = 0xFFFF
        elif pointer_format == 12:
            bind_bit = 62
            next_shift, next_mask, stride = 51, 0x7FF, 8
            ordinal_mask = 0xFFFFFF
        else:
            raise UnsupportedBinaryError(
                f"segment {seg_index} uses unsupported chained pointer format {pointer_format}; "
                "refusing to guess bind slot locations"
            )

        for page_index, page_start in enumerate(page_starts):
            if page_start == 0xFFFF:
                continue
            if page_start & 0x8000:
                # Multiple chains start on this page; indices point into the
                # uint16 chain_starts array that follows page_start[].
                idx = page_start & 0x7FFF
                starts: list[int] = []
                while True:
                    entry_pos = chain_starts_pos + 2 * idx
                    if entry_pos + 2 > chain_base + fx.datasize:
                        raise MachOError("chained multi-start table is truncated")
                    value = struct.unpack_from("<H", slice_bytes, entry_pos)[0]
                    idx += 1
                    starts.append(value & 0x7FFF)
                    if value & 0x8000:
                        break
                    if len(starts) > page_size:
                        raise MachOError("runaway chained multi-start list")
            else:
                starts = [page_start]

            for chain_start in starts:
                off_in_seg = page_index * page_size + chain_start
                for _step in range(1_000_000):
                    if off_in_seg < 0 or off_in_seg + 8 > seg.filesize:
                        raise MachOError(
                            f"chained fixup in segment {seg_index} lies outside the segment"
                        )
                    file_pos = seg.fileoff + off_in_seg
                    if file_pos + 8 > len(slice_bytes):
                        raise MachOError("chained fixup lies outside the Mach-O slice")
                    value = struct.unpack_from("<Q", slice_bytes, file_pos)[0]
                    is_bind = bool((value >> bind_bit) & 1)
                    next_delta = (value >> next_shift) & next_mask
                    if is_bind:
                        ordinal = value & ordinal_mask
                        if ordinal in wanted:
                            slot_vm = seg.vmaddr + off_in_seg
                            result[ordinal].append(slot_vm)
                    if next_delta == 0:
                        break
                    off_in_seg += next_delta * stride
                else:  # pragma: no cover - defensive against malformed loops
                    raise MachOError("chained fixup chain exceeds the safety limit")
    return result


# ---------------------------------------------------------------------------
# arm64 instruction decoding helpers
# ---------------------------------------------------------------------------


def _sext(value: int, bits: int) -> int:
    if value & (1 << (bits - 1)):
        return value - (1 << bits)
    return value


def _adrp_target(pc: int, word: int) -> int:
    immlo = (word >> 29) & 3
    immhi = (word >> 5) & 0x7FFFF
    imm = _sext((immhi << 2) | immlo, 21)
    return (pc & ~0xFFF) + (imm << 12)


def _is_branch_or_terminator(word: int) -> bool:
    # B / BL
    if (word & 0x7C000000) == 0x14000000:
        return True
    # B.cond
    if (word & 0xFF000010) == 0x54000000:
        return True
    # CBZ / CBNZ
    if (word & 0x7E000000) == 0x34000000:
        return True
    # TBZ / TBNZ
    if (word & 0x7E000000) == 0x36000000:
        return True
    # BR / BLR / RET and other unconditional branch (register) instructions
    if (word & 0xFE000000) == 0xD6000000:
        return True
    # SVC / BRK / HLT (never expected in the middle of an argument setup)
    if (word & 0xFF000000) == 0xD4000000:
        return True
    return False


def _looks_like_movz_xn(word: int) -> bool:
    # 64-bit MOVZ Xd, #imm16 (including hw=0 aliases for mov Xd, #imm)
    return (word & 0x7F800000) == 0x52800000


def _looks_like_orr_mov_reg(word: int) -> bool:
    # 64-bit ORR Xd, XZR, Xm (mov Xd, Xm), imm6/shift = 0, no flags.
    return (word & 0xFFE0FFE0) == 0xAA0003E0


def _looks_like_add_sub_imm(word: int) -> bool:
    # ADD/SUB (immediate), 64-bit, S=0.  Allows optional LSL #12.
    return (word & 0xFF800000) in (0x91000000, 0xD1000000)


def _looks_like_ldr_imm(word: int) -> bool:
    # 64-bit LDR (unsigned offset) and LDUR (unscaled immediate).
    if (word & 0xFFC00000) == 0xF9400000:  # LDR Xt, [Xn, #uimm12*8]
        return True
    if (word & 0xFFE00C00) == 0xF8400000:  # LDUR Xt, [Xn, #simm9]
        return True
    return False


def _register_fields(word: int) -> set[int]:
    """Best-effort GPR fields for the instructions accepted between setup/call."""
    # For the whitelisted instruction forms below, register fields live at
    # bits 4:0 (Rd/Rt), 9:5 (Rn) and 20:16 (Rm for register mov).
    regs = {word & 0x1F, (word >> 5) & 0x1F}
    if _looks_like_orr_mov_reg(word):
        regs.add((word >> 16) & 0x1F)
    return regs


def _safe_setup_instruction(word: int) -> bool:
    """True if ``word`` is a recognised setup instruction not touching w1/x1."""
    if word == 0xD503201F:  # NOP
        return True
    if not (
        _looks_like_movz_xn(word)
        or _looks_like_orr_mov_reg(word)
        or _looks_like_add_sub_imm(word)
        or _looks_like_ldr_imm(word)
    ):
        return False
    return 1 not in _register_fields(word)


def _collect_branch_targets(slice_bytes: bytes, sl: MachOSlice) -> set[int]:
    targets: set[int] = set()
    for seg in sl.segments:
        for sec in seg.sections:
            if not (sec.flags & 0x80000000) or sec.size == 0:
                continue
            start = sec.offset
            end = start + sec.size
            if end > len(slice_bytes):
                raise MachOError(f"executable section {sec.sectname} lies outside the slice")
            for i in range(0, sec.size - (sec.size % 4), 4):
                pos = start + i
                word = struct.unpack_from("<I", slice_bytes, pos)[0]
                pc = sec.addr + i
                if (word & 0x7C000000) == 0x14000000:  # B / BL
                    targets.add(pc + _sext(word & 0x3FFFFFF, 26) * 4)
                elif (word & 0xFF000010) == 0x54000000:  # B.cond
                    targets.add(pc + _sext((word >> 5) & 0x7FFFF, 19) * 4)
                elif (word & 0x7E000000) == 0x34000000:  # CBZ / CBNZ
                    targets.add(pc + _sext((word >> 5) & 0x7FFFF, 19) * 4)
                elif (word & 0x7E000000) == 0x36000000:  # TBZ / TBNZ
                    targets.add(pc + _sext((word >> 5) & 0x3FFF, 14) * 4)
    return targets


def _decode_mov_w1_imm(word: int) -> int | None:
    # MOVZ W1, #imm16 with hw == 0 (i.e. `mov w1, #imm` for small constants).
    if (word & 0xFF80001F) != 0x52800001:
        return None
    hw = (word >> 21) & 3
    if hw != 0:
        return None
    return (word >> 5) & 0xFFFF


def _mov_w1_imm_word(raw_value: int) -> int:
    if not (0 <= raw_value <= 0xFFFF):
        raise ValueError("immediate out of range")
    return 0x52800000 | (raw_value << 5) | 1


def _find_stub_for_slot(slice_bytes: bytes, sl: MachOSlice, slot_vm: int) -> list[int]:
    stubs: list[int] = []
    for seg in sl.segments:
        for sec in seg.sections:
            if sec.sectname != "__stubs" or sec.size == 0:
                continue
            start = sec.offset
            end = start + sec.size
            if end > len(slice_bytes):
                raise MachOError("__stubs section lies outside the slice")
            word_count = sec.size // 4
            words = struct.unpack_from(f"<{word_count}I", slice_bytes, start)
            for i in range(word_count - 2):
                pc = sec.addr + i * 4
                w0, w1, w2 = words[i], words[i + 1], words[i + 2]
                if (w0 & 0x9F000000) != 0x90000000:  # ADRP
                    continue
                reg = w0 & 0x1F
                if reg not in (16, 17):
                    continue
                page = _adrp_target(pc, w0)
                # LDR Xt, [Xn, #uimm12*8] with Rt == Rn == reg
                if (w1 & 0xFFC00000) != 0xF9400000:
                    continue
                if (w1 & 0x1F) != reg or ((w1 >> 5) & 0x1F) != reg:
                    continue
                target = page + ((w1 >> 10) & 0xFFF) * 8
                if target != slot_vm:
                    continue
                # BR Xt
                if w2 == (0xD61F0000 | (reg << 5)):
                    stubs.append(pc)
    return stubs


def _find_direct_call_sites(
    slice_bytes: bytes, sl: MachOSlice, stub_addrs: set[int]
) -> list[tuple[int, str]]:
    calls: list[tuple[int, str]] = []
    for seg in sl.segments:
        for sec in seg.sections:
            if not (sec.flags & 0x80000000) or sec.size == 0:
                continue
            if sec.sectname in ("__stubs", "__stub_helper"):
                continue
            start = sec.offset
            end = start + sec.size
            if end > len(slice_bytes):
                raise MachOError(f"executable section {sec.sectname} lies outside the slice")
            for i in range(0, sec.size - (sec.size % 4), 4):
                pos = start + i
                word = struct.unpack_from("<I", slice_bytes, pos)[0]
                if (word & 0xFC000000) == 0x94000000:
                    kind = "BL"
                elif (word & 0xFC000000) == 0x14000000:
                    kind = "B"
                else:
                    continue
                pc = sec.addr + i
                target = pc + _sext(word & 0x3FFFFFF, 26) * 4
                if target in stub_addrs:
                    calls.append((pc, kind))
    calls.sort()
    return calls


def _section_for_addr(sl: MachOSlice, addr: int):
    for seg in sl.segments:
        for sec in seg.sections:
            if sec.addr <= addr < sec.addr + sec.size:
                return sec
    return None


def _analyse_call_site(
    slice_bytes: bytes,
    sl: MachOSlice,
    call_addr: int,
    kind: str,
    branch_targets: set[int],
    rule: SwiftABIRule,
) -> tuple[str, int | None, list[str]]:
    """Return (action, old_raw, notes); raises if setup is not provably constant."""
    sec = _section_for_addr(sl, call_addr)
    if sec is None:
        raise UnsupportedBinaryError(f"call site 0x{call_addr:x} is not inside any section")
    file_pos = sec.offset + (call_addr - sec.addr)
    # Walk backwards through straight-line argument setup, bounded tightly.
    for back in range(1, 13):
        addr = call_addr - back * 4
        if addr < sec.addr:
            break
        pos = file_pos - back * 4
        if addr in branch_targets:
            raise UnsupportedBinaryError(
                f"call site 0x{call_addr:x}: another branch targets 0x{addr:x} inside its argument setup"
            )
        word = struct.unpack_from("<I", slice_bytes, pos)[0]
        if _is_branch_or_terminator(word):
            break
        imm = _decode_mov_w1_imm(word)
        if imm is not None:
            if imm == rule.optional_nil_raw:
                return ("edge-nil-to-top", imm, [f"0x{addr:x}: mov w1, #{imm} -> #{rule.old_default_raw}"])
            if 0 <= imm <= 3:
                return ("explicit-edge", imm, [f"0x{addr:x}: mov w1, #{imm} (unchanged)"])
            raise UnsupportedBinaryError(
                f"call site 0x{call_addr:x}: w1 setup uses unsupported Edge raw value {imm}"
            )
        # Any instruction touching w1/x1 or unknown to our safe whitelist makes
        # the call site ambiguous; refuse rather than guess.
        if not _safe_setup_instruction(word):
            raise UnsupportedBinaryError(
                f"call site 0x{call_addr:x}: unrecognised instruction 0x{word:08x} "
                f"before {kind}; cannot prove arrowEdge conversion is safe"
            )
    raise UnsupportedBinaryError(
        f"call site 0x{call_addr:x}: no constant `mov w1, #edge` setup found before {kind}"
    )


def _resolve_library(sl: MachOSlice, lib_ordinal: int) -> str | None:
    if lib_ordinal <= 0 or lib_ordinal > len(sl.dylibs):
        return None
    return sl.dylibs[lib_ordinal - 1].path


def _rewrite_slice(slice_bytes: bytes, sl: MachOSlice) -> tuple[bytes, dict[str, Any]]:
    # Fast path: only pay for chained-fixup parsing if a known new symbol string
    # appears somewhere in this slice.
    needles = [r.new_function.encode() for r in KNOWN_RULES] + [
        r.new_descriptor.encode() for r in KNOWN_RULES
    ]
    if not any(n in slice_bytes for n in needles):
        return slice_bytes, {"changed": False, "arch": sl.arch, "rules": []}
    if sl.filetype != MH_EXECUTE:
        raise UnsupportedBinaryError(
            f"cannot rewrite filetype {sl.filetype_name}; only MH_EXECUTE is supported"
        )

    fx = _parse_chained_fixups(slice_bytes, sl)
    if fx is None:
        raise UnsupportedBinaryError(
            "binary contains a known new Swift symbol but has no LC_DYLD_CHAINED_FIXUPS; "
            "legacy dyld binding formats are not supported by this rewrite"
        )

    buf = bytearray(slice_bytes)
    rule_reports: list[dict[str, Any]] = []
    expected_names = {imp.index: imp.name for imp in fx.imports}
    changed = False

    # Group imports by their known target rule.
    for rule in KNOWN_RULES:
        fn_imports = [imp for imp in fx.imports if imp.name == rule.new_function]
        od_imports = [imp for imp in fx.imports if imp.name == rule.new_descriptor]
        if not fn_imports and not od_imports:
            continue
        if not fn_imports or not od_imports:
            raise UnsupportedBinaryError(
                f"binary imports only one half of {rule.name} (function={bool(fn_imports)}, "
                f"descriptor={bool(od_imports)}); refusing a partial rewrite"
            )
        for imp in fn_imports + od_imports:
            lib_path = _resolve_library(sl, imp.lib_ordinal)
            if lib_path is None or not (
                lib_path.endswith("/" + rule.library_name)
                or lib_path.endswith(f"/{rule.library_name}.framework/{rule.library_name}")
            ):
                raise UnsupportedBinaryError(
                    f"symbol {imp.name!r} is imported from {lib_path!r}, not {rule.library_name}; "
                    "refusing an unexpected binding"
                )

        rename_records: list[dict[str, Any]] = []
        for imp, old_name in [(i, rule.old_function) for i in fn_imports] + [
            (i, rule.old_descriptor) for i in od_imports
        ]:
            old_bytes = old_name.encode("utf-8") + b"\x00"
            new_bytes = imp.name.encode("utf-8") + b"\x00"
            if len(old_bytes) > len(new_bytes):
                raise UnsupportedBinaryError(
                    f"{rule.name}: replacement symbol {old_name!r} is longer than the existing "
                    f"symbol {imp.name!r}; in-place rewrite would require shifting the symbol pool"
                )
            pos = imp.name_file_offset
            end = pos + len(new_bytes)
            if end > len(buf) or buf[pos:end] != new_bytes:
                raise MachOError("import symbol string does not match the parsed symbol name")
            for other in fx.imports:
                if other.name_file_offset != pos and pos < other.name_file_offset < end:
                    raise UnsupportedBinaryError(
                        f"{rule.name}: import {other.index} symbol starts inside import {imp.index}'s "
                        "symbol string; refusing an overlapping in-place rewrite"
                    )
            buf[pos : pos + len(old_bytes)] = old_bytes
            expected_names[imp.index] = old_name
            rename_records.append(
                {
                    "index": imp.index,
                    "library": _resolve_library(sl, imp.lib_ordinal),
                    "from": imp.name,
                    "to": old_name,
                }
            )
            changed = True

        # Locate the GOT bind slots and stubs for the function import.
        wanted = {i.index for i in fn_imports}
        bind_slots = _collect_bind_slots(slice_bytes, sl, fx, wanted)
        all_slots: list[int] = []
        missing_slots: list[int] = []
        for idx in sorted(wanted):
            slots = bind_slots.get(idx) or []
            if not slots:
                missing_slots.append(idx)
            all_slots.extend(slots)
        if missing_slots:
            raise UnsupportedBinaryError(
                f"{rule.name}: no chained bind slot found for function import(s) {missing_slots}"
            )
        # A raw pointer placed in code/data would be an additional unhandled
        # reference to the imported symbol.
        for addr in sorted(set(all_slots)):
            raw = struct.pack("<Q", addr)
            if raw in slice_bytes:
                raise UnsupportedBinaryError(
                    f"{rule.name}: raw pointer to bind slot 0x{addr:x} found; refusing rewrite"
                )
        stub_addrs: dict[int, int] = {}
        for slot in sorted(set(all_slots)):
            for stub in _find_stub_for_slot(slice_bytes, sl, slot):
                stub_addrs[stub] = slot
        if not stub_addrs:
            raise UnsupportedBinaryError(
                f"{rule.name}: no standard arm64 __stubs entry found for bind slot(s) "
                f"{[hex(x) for x in sorted(set(all_slots))]}"
            )
        for stub in stub_addrs:
            if struct.pack("<Q", stub) in slice_bytes:
                raise UnsupportedBinaryError(
                    f"{rule.name}: raw pointer to stub 0x{stub:x} found; refusing rewrite"
                )

        calls = _find_direct_call_sites(slice_bytes, sl, set(stub_addrs))
        if not calls:
            raise UnsupportedBinaryError(
                f"{rule.name}: function symbol is imported but no direct arm64 BL/B call site "
                "to its stub was found; refusing an incomplete rewrite"
            )
        branch_targets = _collect_branch_targets(slice_bytes, sl)
        call_records: list[dict[str, Any]] = []
        for call_addr, kind in calls:
            action, old_raw, notes = _analyse_call_site(
                slice_bytes, sl, call_addr, kind, branch_targets, rule
            )
            record: dict[str, Any] = {
                "address": f"0x{call_addr:x}",
                "instruction": kind,
                "action": action,
                "notes": notes,
            }
            if action == "edge-nil-to-top":
                sec = _section_for_addr(sl, call_addr)
                assert sec is not None
                pos = sec.offset + (call_addr - sec.addr)
                # Find the mov w1,#4 in the scanned setup window and patch it.
                patched = False
                for back in range(1, 13):
                    p = pos - back * 4
                    if p < sec.offset:
                        break
                    w = struct.unpack_from("<I", buf, p)[0]
                    if _decode_mov_w1_imm(w) == rule.optional_nil_raw:
                        struct.pack_into("<I", buf, p, _mov_w1_imm_word(rule.old_default_raw))
                        patched = True
                        break
                if not patched:  # pragma: no cover - guarded by _analyse_call_site
                    raise MachOError(f"internal error: could not locate mov w1 setup for 0x{call_addr:x}")
                record["old_immediate"] = rule.optional_nil_raw
                record["new_immediate"] = rule.old_default_raw
                changed = True
            elif old_raw is not None:
                record["edge_raw_value"] = old_raw
            call_records.append(record)

        rule_reports.append(
            {
                "rule": rule.name,
                "renamed_imports": rename_records,
                "call_sites": call_records,
            }
        )

    if not changed:
        return slice_bytes, {"changed": False, "arch": sl.arch, "rules": []}
    new_slice = bytes(buf)
    # Re-parse the fixups table from the modified bytes to catch any in-place
    # corruption before returning.
    re_fx = _parse_chained_fixups(new_slice, sl)
    if re_fx is None or len(re_fx.imports) != fx.imports_count:
        raise MachOError("internal error: chained fixups table changed shape after rewrite")
    for old_imp, new_imp in zip(fx.imports, re_fx.imports):
        if (
            new_imp.index != old_imp.index
            or new_imp.lib_ordinal != old_imp.lib_ordinal
            or new_imp.weak != old_imp.weak
            or new_imp.name_offset != old_imp.name_offset
            or new_imp.addend != old_imp.addend
        ):
            raise MachOError(f"internal error: chained fixups import {old_imp.index} metadata changed")
        if new_imp.name != expected_names[old_imp.index]:
            raise MachOError(
                f"internal error: import {old_imp.index} name was not rewritten correctly"
            )
    return new_slice, {"changed": True, "arch": sl.arch, "rules": rule_reports}


def apply_swift_compat_rewrites(data: bytes) -> tuple[bytes, dict[str, Any]]:
    """Apply all known Swift ABI compatibility rewrites to one Mach-O file.

    Returns ``(new_bytes, details)``.  ``details`` is JSON-friendly and
    contains per-slice rule/call-site information.  Raises
    :class:`UnsupportedBinaryError` (or :class:`MachOError`) when a matching
    symbol is present but the call sites cannot be rewritten safely.
    """
    macho = parse_macho(data)
    buf = bytearray(data)
    slices_report: list[dict[str, Any]] = []
    changed = False
    rules_applied: set[str] = set()
    for sl in macho.slices:
        if not sl.is_64 or sl.arch not in ("arm64", "arm64e"):
            continue
        sl_bytes = bytes(buf[sl.file_offset : sl.file_offset + sl.size])
        try:
            new_slice, detail = _rewrite_slice(sl_bytes, sl)
        except UnsupportedBinaryError as exc:
            raise UnsupportedBinaryError(f"{sl.arch}: {exc}") from exc
        except MachOError as exc:
            raise MachOError(f"{sl.arch}: {exc}") from exc
        if detail.get("changed"):
            if len(new_slice) != sl.size:
                raise MachOError("internal error: rewrite changed the Mach-O slice size")
            buf[sl.file_offset : sl.file_offset + sl.size] = new_slice
            changed = True
            slices_report.append(detail)
            for r in detail["rules"]:
                rules_applied.add(r["rule"])
    new_data = bytes(buf)
    if changed:
        # Ensure the whole container still parses after modification.
        parse_macho(new_data)
    return new_data, {
        "changed": changed,
        "rules_applied": sorted(rules_applied),
        "slices": slices_report,
    }
