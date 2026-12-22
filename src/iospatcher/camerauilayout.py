"""Opt-in small-screen camera UI layout fix for Project Indigo/Bonsai.

Project Indigo/Bonsai (v1.2.1) lays out its camera controls from a set of
``isIpad`` branches.  On compact iPhones the phone branch reserves only ~83 pt
for the bottom panel at 375x667 pt (iPhone SE), splits it into two ~41.5 pt
rows and leaves the mode row overlapping the capture row while the shutter
ring is clipped by the screen edge.

This module applies one narrowly scoped, fail-closed rewrite when
``patches.cameraUILayoutFix`` is enabled:

* keep the phone geometry branch in ``CameraView.body`` (full-width 3:4
  viewfinder), which yields a 375x500 pt viewfinder on the SE;
* change ``CameraUIView.bottomPanelHeight``'s ``-64.0`` reserve to ``-7.0``
  so the bottom panel stays 140 pt instead of shrinking to 83 pt;
* select the iPad row-height branches in ``CameraUIView.bottomPane``
  (mode row ``min(0.45 * panel, 144)``, capture rows
  ``min(0.55 * panel, 120)`` instead of two equal ``0.5 * panel`` rows).

The result on a 375x667 pt phone is a full-width 375x500 pt preview at
y=84..584 with a 140 pt bottom panel at y=527..667.  The bottom pane overlays
the lower 57 pt of the preview, leaving a visible full-width 375x443 pt image
without the 21.4 pt side borders of the iPad geometry branch.  The HUD and
controls keep the same 140 pt panel geometry as the previous candidate.

The other ``isIpad`` checks are intentionally left on the phone branch: the
HUD keeps its ``MacroModeView`` and ``BNSAncillaryToolsView`` keeps its
phone-only Zebra button.  No camera capture or photo-development code is
touched.

Each arm64 instruction site is located by a unique 40-byte context
fingerprint.  The phone-geometry branch is a guard: it must remain byte-exact
original, so a binary that already carries the earlier iPad-geometry layout is
rejected instead of being patched into a mixed state.  A slice is patched only
when all four rewrite sites match their exact known original context (or all
four already carry the exact patched context).  Mixed, partial, duplicated or
missing contexts fail closed with :class:`UnsupportedBinaryError`; unrelated
binaries are returned unchanged.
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
    patched_word: int = ARM64_NOP,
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
    struct.pack_into("<I", patched, site_offset, patched_word)
    return LayoutSite(
        site=site,
        context_vm=context_vm,
        site_offset=site_offset,
        original_word=original_word,
        patched_word=patched_word,
        original_context=original_context,
        patched_context=bytes(patched),
    )


# Bonsai v1.2.1 arm64 main executable sites:
#   CameraView.body geometry closure     @ 0x10001d9c8  b.ne +0x38
#     (guard only: must stay on the phone branch; never rewritten)
#   CameraUIView.bottomPanelHeight       @ 0x10008eea4  -64.0 -> -7.0
#   CameraUIView.bottomPane row 1 height @ 0x100092200  fcsel ... -> nop
#   CameraUIView.bottomPane row 2 height @ 0x1000922c8  fcsel ... -> nop
#   CameraUIView.bottomPane inner row    @ 0x100093e04  fcsel ... -> nop
LAYOUT_GUARD_SITES: tuple[LayoutSite, ...] = (
    _make_site(
        "camera-view-phone-geometry",
        0x10001D9B8,
        16,
        0x540001C1,
        "081c80b9e86a68f808e143391f050071c1010054"
        "0800d0d2280cf8f20101679e0028611e0820601e",
    ),
)

LAYOUT_SITES: tuple[LayoutSite, ...] = (
    _make_site(
        "camera-bottom-panel-height",
        0x10008EE94,
        16,
        0xD2F80A08,
        "e86002f0087940f9c86a68fcd69a9194080af8d2"
        "0001679e0829601ee00313aae10315aa8c400094",
        patched_word=0xD2F80388,  # mov x8, #0xc01c000000000000 (-7.0)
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
        for site in (*LAYOUT_GUARD_SITES, *LAYOUT_SITES)
    )


def _layout_slice(
    slice_bytes: bytes, sl: MachOSlice
) -> tuple[bytes, dict[str, Any] | None]:
    guard_matches: list[
        tuple[LayoutSite, list[tuple[int, int]], list[tuple[int, int]]]
    ] = []
    for site in LAYOUT_GUARD_SITES:
        original = _find_matches(slice_bytes, sl, site.original_context)
        patched = _find_matches(slice_bytes, sl, site.patched_context)
        guard_matches.append((site, original, patched))

    site_matches: list[tuple[LayoutSite, list[tuple[int, int]], list[tuple[int, int]]]] = []
    total = 0
    for site in LAYOUT_SITES:
        original = _find_matches(slice_bytes, sl, site.original_context)
        patched = _find_matches(slice_bytes, sl, site.patched_context)
        total += len(original) + len(patched)
        site_matches.append((site, original, patched))

    guard_present = any(
        original or patched for _site, original, patched in guard_matches
    )
    if total == 0 and not guard_present:
        return slice_bytes, None

    if not guard_present:
        raise UnsupportedBinaryError(
            "camera UI layout phone geometry guard is missing; refusing to patch"
        )

    for site, original, patched in guard_matches:
        if len(original) == 1 and not patched:
            continue
        if len(patched) == 1 and not original:
            raise UnsupportedBinaryError(
                f"camera UI layout guard {site.site} is already patched to the "
                "iPad geometry branch; rebuild from the original binary to use "
                "the full-width preview layout"
            )
        raise UnsupportedBinaryError(
            f"camera UI layout guard {site.site} matched {len(original)} original "
            f"and {len(patched)} patched context(s); refusing to patch"
        )

    if total == 0:
        raise UnsupportedBinaryError(
            "camera UI layout guard is present but no rewrite sites were found; "
            "refusing to patch"
        )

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
    binaries (without any of the known 40-byte context fingerprints) are
    returned unchanged.  A binary that already carries the previous
    iPad-geometry layout, or that contains some but not all of the exact
    original (or exact patched) rewrite sites, raises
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
