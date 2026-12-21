"""Opt-in small-screen camera UI layout fix for Project Indigo/Bonsai.

Project Indigo/Bonsai (v1.2.1) lays out its camera controls from a set of
``isIpad`` branches.  On compact iPhones the phone branch reserves only ~83 pt
for the bottom panel at 375x667 pt (iPhone SE), splits it into two ~41.5 pt
rows and leaves the mode row overlapping the capture row while the shutter
ring is clipped by the screen edge.

This module applies one narrowly scoped, fail-closed rewrite when
``patches.cameraUILayoutFix`` is enabled:

* select the iPad geometry branch in ``CameraView.body`` (3:4 viewfinder
  centered with side margins, 140 pt bottom panel instead of the phone's
  full-width viewfinder and remaining-space panel);
* select the iPad row-height branches in ``CameraUIView.bottomPane``
  (mode row ``min(0.45 * panel, 144)``, capture rows
  ``min(0.55 * panel, 120)`` instead of two equal ``0.5 * panel`` rows).

The other ``isIpad`` checks are intentionally left on the phone branch: the
HUD keeps its ``MacroModeView`` and ``BNSAncillaryToolsView`` keeps its
phone-only Zebra button.  No camera capture or photo-development code is
touched.

Each of the four arm64 instruction sites is located by a unique 40-byte
context fingerprint.  A slice is patched only when all four sites match their
exact known original context (or all four already carry the exact patched
context).  Mixed, partial, duplicated or missing contexts fail closed with
:class:`UnsupportedBinaryError`; unrelated binaries are returned unchanged.
Only four instructions change, each to ``nop``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

from .errors import MachOError, UnsupportedBinaryError
from .macho import MH_EXECUTE, MachOSlice, parse_macho

CAMERA_UI_LAYOUT_RULE = "indigo-camera-small-screen-layout"
ARM64_NOP = 0xD503201F


@dataclass(frozen=True)
class LayoutSite:
    """One instruction site verified by a surrounding context fingerprint."""

    site: str
    context_vm: int
    site_offset: int
    original_word: int
    patched_word: int
    original_context: bytes
    patched_context: bytes


def _make_site(
    site: str,
    context_vm: int,
    site_offset: int,
    original_word: int,
    original_context_hex: str,
) -> LayoutSite:
    original_context = bytes.fromhex(original_context_hex)
    if len(original_context) != 40:
        raise ValueError(f"layout site {site} context must be 40 bytes")
    found = struct.unpack_from("<I", original_context, site_offset)[0]
    if found != original_word:
        raise ValueError(
            f"layout site {site} context word 0x{found:08x} does not match "
            f"expected 0x{original_word:08x}"
        )
    patched = bytearray(original_context)
    struct.pack_into("<I", patched, site_offset, ARM64_NOP)
    return LayoutSite(
        site=site,
        context_vm=context_vm,
        site_offset=site_offset,
        original_word=original_word,
        patched_word=ARM64_NOP,
        original_context=original_context,
        patched_context=bytes(patched),
    )


# Bonsai v1.2.1 arm64 main executable sites:
#   CameraView.body geometry closure     @ 0x10001d9c8  b.ne +0x38 -> nop
#   CameraUIView.bottomPane row 1 height @ 0x100092200  fcsel ... -> nop
#   CameraUIView.bottomPane row 2 height @ 0x1000922c8  fcsel ... -> nop
#   CameraUIView.bottomPane inner row    @ 0x100093e04  fcsel ... -> nop
LAYOUT_SITES: tuple[LayoutSite, ...] = (
    _make_site(
        "camera-view-geometry",
        0x10001D9B8,
        16,
        0x540001C1,
        "081c80b9e86a68f808e143391f050071c1010054"
        "0800d0d2280cf8f20101679e0028611e0820601e",
    ),
    _make_site(
        "camera-bottom-row-1",
        0x1000921EC,
        20,
        0x1E611C00,
        "480ce8f20201679e0020621e40cc601edf020071"
        "001c611e1600669e057c9194e40300aae50301aa",
    ),
    _make_site(
        "camera-bottom-row-2",
        0x1000922B4,
        20,
        0x1E611C00,
        "c80be8d20201679e0020621e409c601edf020071"
        "001c611e1600669ed37b9194e40300aae50301aa",
    ),
    _make_site(
        "camera-bottom-inner-row",
        0x100093DF0,
        20,
        0x1E611C00,
        "c80be8d20201679e0020621e409c601e3f030071"
        "001c611e1900669e04759194e40300aae50301aa",
    ),
)


def _find_matches(
    slice_bytes: bytes, sl: MachOSlice, needle: bytes
) -> list[tuple[int, int]]:
    """Return ``(file_offset, vm_address)`` for matches inside executable sections."""
    matches: list[tuple[int, int]] = []
    for seg in sl.segments:
        for sec in seg.sections:
            if not (sec.flags & 0x80000000) or sec.size == 0:
                continue
            if sec.offset + sec.size > len(slice_bytes):
                raise MachOError(f"executable section {sec.sectname} lies outside the slice")
            raw = slice_bytes[sec.offset : sec.offset + sec.size]
            start = 0
            while True:
                index = raw.find(needle, start)
                if index < 0:
                    break
                matches.append((sec.offset + index, sec.addr + index))
                start = index + 1
    return matches


def _slice_has_any_pattern(slice_bytes: bytes) -> bool:
    return any(
        site.original_context in slice_bytes or site.patched_context in slice_bytes
        for site in LAYOUT_SITES
    )


def _layout_slice(
    slice_bytes: bytes, sl: MachOSlice
) -> tuple[bytes, dict[str, Any] | None]:
    site_matches: list[tuple[LayoutSite, list[tuple[int, int]], list[tuple[int, int]]]] = []
    total = 0
    for site in LAYOUT_SITES:
        original = _find_matches(slice_bytes, sl, site.original_context)
        patched = _find_matches(slice_bytes, sl, site.patched_context)
        total += len(original) + len(patched)
        site_matches.append((site, original, patched))

    if total == 0:
        return slice_bytes, None

    if sl.filetype != MH_EXECUTE:
        raise UnsupportedBinaryError(
            f"cannot apply camera UI layout fix to filetype {sl.filetype_name}; "
            "only MH_EXECUTE is supported"
        )

    states: list[str] = []
    for site, original, patched in site_matches:
        if len(original) == 1 and not patched:
            states.append("original")
        elif len(patched) == 1 and not original:
            states.append("patched")
        else:
            raise UnsupportedBinaryError(
                f"camera UI layout site {site.site} matched {len(original)} original "
                f"and {len(patched)} patched context(s); refusing to patch"
            )

    if all(state == "original" for state in states):
        status = "patched"
    elif all(state == "patched" for state in states):
        status = "already-patched"
    else:
        raise UnsupportedBinaryError(
            "camera UI layout sites are partially patched ("
            + ", ".join(
                f"{site.site}={state}"
                for (site, _orig, _pat), state in zip(site_matches, states)
            )
            + "); refusing to patch"
        )

    new_slice = bytearray(slice_bytes)
    rules: list[dict[str, Any]] = []
    for (site, original, patched), state in zip(site_matches, states):
        matches = original if state == "original" else patched
        file_offset, context_address = matches[0]
        word_offset = file_offset + site.site_offset
        if state == "original":
            struct.pack_into("<I", new_slice, word_offset, site.patched_word)
        rules.append(
            {
                "rule": CAMERA_UI_LAYOUT_RULE,
                "site": site.site,
                "address": f"0x{context_address + site.site_offset:x}",
                "status": status,
                "original_bytes": struct.pack("<I", site.original_word).hex(),
                "patched_bytes": struct.pack("<I", site.patched_word).hex(),
            }
        )

    detail = {
        "arch": sl.arch,
        "changed": status == "patched",
        "rules": rules,
    }
    result = bytes(new_slice) if status == "patched" else slice_bytes
    return result, detail


def apply_camera_ui_layout_fix(data: bytes) -> tuple[bytes, dict[str, Any]]:
    """Apply the known Indigo/Bonsai compact-screen camera UI layout fix.

    Returns ``(new_bytes, details)``.  ``details`` is JSON-friendly.  Unrelated
    binaries (without any of the four known 40-byte context fingerprints) are
    returned unchanged.  Any binary that contains some but not all of the
    exact original (or exact patched) sites raises
    :class:`UnsupportedBinaryError` (or :class:`MachOError`) and never returns
    partially patched bytes.
    """
    macho = parse_macho(data)
    buf = bytearray(data)
    changed = False
    rules_applied: set[str] = set()
    slices_report: list[dict[str, Any]] = []

    for sl in macho.slices:
        slice_bytes = bytes(buf[sl.file_offset : sl.file_offset + sl.size])
        if not sl.is_64 or sl.arch not in ("arm64", "arm64e"):
            if _slice_has_any_pattern(slice_bytes):
                raise UnsupportedBinaryError(
                    f"{sl.arch}: camera UI layout target context is present in an "
                    "unsupported slice type"
                )
            continue
        try:
            new_slice, detail = _layout_slice(slice_bytes, sl)
        except UnsupportedBinaryError as exc:
            raise UnsupportedBinaryError(f"{sl.arch}: {exc}") from exc
        except MachOError as exc:
            raise MachOError(f"{sl.arch}: {exc}") from exc
        if detail is None:
            continue
        if detail["changed"]:
            if len(new_slice) != sl.size:
                raise MachOError("internal error: camera UI layout fix changed the Mach-O slice size")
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
