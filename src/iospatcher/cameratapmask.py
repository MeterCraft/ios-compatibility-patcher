"""Opt-in fix for the Indigo/Bonsai GPU AE tap-weight-mask crash.

Project Indigo/Bonsai (v1.2.1) crashes with ``EXC_CRASH``/``SIGABRT`` (Metal
texture-descriptor validation failure) roughly one second after launch when
the GPU auto-exposure path creates the ``tap_weight_mask`` texture.  The
tap-weight-mask dimensions are computed in
``nextcam::AeGpuBackend::updateTapWeightMask`` as::

    width  = ae_zsl_frame.width  / 4
    height = ae_zsl_frame.height / 4
    recreateTexture2dIfStale(..., width, height, MTLPixelFormatR8Unorm,
                             1, MTLStorageModePrivate,
                             ShaderRead | ShaderWrite)

where the divisor is the integer ``AeConfig`` field (always ``4``).  On the
first AE cycle after launch the ZSL frame extents are clamped to 1x1 (a
degenerate/empty raw frame), so ``1 / 4`` truncates to ``0`` and Metal aborts
on the zero-sized descriptor inside ``newTextureWithDescriptor:``.

This module applies one narrowly scoped, fail-closed rewrite of the four
dimension-computation instructions when ``patches.cameraTapMaskDimensionFix``
is enabled.  The original sequence is::

    sdiv w8, w21, w23         ; width / divisor (4)
    sxtw x4, w8               ; width argument
    sdiv w8, w22, w24         ; height / divisor (4)
    sxtw x5, w8               ; height argument

and is replaced with::

    add x8, x21, #4          ; width + 4
    lsr x4, x8, #2           ; >= 1, floor(width / 4) + 1
    add x8, x22, #4          ; height + 4
    lsr x5, x8, #2           ; >= 1, floor(height / 4) + 1

The resulting mask dimensions are at least 1x1 (each is one pixel larger than
a plain floor division), so the Metal descriptor is always valid.  Normal
full-resolution frames have a mask one pixel larger in each dimension;
degenerate startup frames get a harmless 1x1 mask instead of an abort.  No
camera capture, photo development or non-tap AE code is touched.

The site is located by a unique 40-byte context fingerprint.  A slice is
patched only when all 40 bytes match the exact original context (or already
carry the exact patched context).  Mixed, partial, duplicated or missing
contexts fail closed with :class:`UnsupportedBinaryError`; unrelated binaries
are returned unchanged.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

from .errors import MachOError, UnsupportedBinaryError
from .macho import MH_EXECUTE, MachOSlice, parse_macho

CAMERA_TAP_MASK_RULE = "indigo-camera-tap-mask-min-dimensions"


@dataclass(frozen=True)
class TapMaskSite:
    """One contiguous instruction rewrite verified by a 40-byte fingerprint."""

    site: str
    context_vm: int
    site_offset: int
    site_length: int
    original_context: bytes
    patched_context: bytes


def _make_site(
    site: str,
    context_vm: int,
    site_offset: int,
    site_length: int,
    original_context_hex: str,
    patched_bytes_hex: str,
) -> TapMaskSite:
    original_context = bytes.fromhex(original_context_hex)
    if len(original_context) != 40:
        raise ValueError(f"tap mask site {site} context must be 40 bytes")
    patched_bytes = bytes.fromhex(patched_bytes_hex)
    if len(patched_bytes) != site_length:
        raise ValueError(f"tap mask site {site} patch must be {site_length} bytes")
    if site_offset + site_length > len(original_context):
        raise ValueError(f"tap mask site {site} lies outside its context")
    patched_context = bytearray(original_context)
    patched_context[site_offset : site_offset + site_length] = patched_bytes
    if patched_context == original_context:
        raise ValueError(f"tap mask site {site} patch does not change the context")
    return TapMaskSite(
        site=site,
        context_vm=context_vm,
        site_offset=site_offset,
        site_length=site_length,
        original_context=original_context,
        patched_context=bytes(patched_context),
    )


# Bonsai v1.2.1 arm64 main executable:
#   AeGpuBackend::updateTapWeightMask @ 0x1004b4040
#   width/height source loads + division context @ 0x1004b4110
#   rewrite window @ 0x1004b411c..0x1004b412b:
#     original: sdiv w8,w21,w23 / sxtw x4,w8 / sdiv w8,w22,w24 / sxtw x5,w8
#     patched:  add x8,x21,#4   / lsr x4,x8,#2 / add x8,x22,#4  / lsr x5,x8,#2
TAP_MASK_SITES: tuple[TapMaskSite, ...] = (
    _make_site(
        "gpu-ae-tap-weight-mask-dimensions",
        0x1004B4110,
        12,
        16,
        "ac0d819493038194f40300aaa80ed71a047d4093c80ed81a057d4093"
        "6800805249008052e92300a9",
        "a812009104fd42d3c812009105fd42d3",
    ),
)

# Unchanged 12-byte prefix of the fingerprint, used to notice a site whose
# rewrite window was partially or unexpectedly modified (fail closed).
_TAP_MASK_PROBE = TAP_MASK_SITES[0].original_context[:12]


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


def _slice_has_probe(slice_bytes: bytes) -> bool:
    return _TAP_MASK_PROBE in slice_bytes


def _tap_mask_slice(
    slice_bytes: bytes, sl: MachOSlice
) -> tuple[bytes, dict[str, Any] | None]:
    site = TAP_MASK_SITES[0]
    original = _find_matches(slice_bytes, sl, site.original_context)
    patched = _find_matches(slice_bytes, sl, site.patched_context)
    probe_present = _slice_has_probe(slice_bytes)

    if not original and not patched:
        if probe_present:
            raise UnsupportedBinaryError(
                f"camera tap-mask site {site.site} context is present but "
                "matches neither the exact original nor the exact patched "
                "40-byte fingerprint; refusing to patch"
            )
        return slice_bytes, None

    if len(original) == 1 and not patched:
        state = "original"
        matches = original
        status = "patched"
    elif not original and len(patched) == 1:
        state = "patched"
        matches = patched
        status = "already-patched"
    else:
        raise UnsupportedBinaryError(
            f"camera tap-mask site {site.site} matched {len(original)} original "
            f"and {len(patched)} patched context(s); refusing to patch"
        )

    if sl.filetype != MH_EXECUTE:
        raise UnsupportedBinaryError(
            f"cannot apply camera tap-mask fix to filetype {sl.filetype_name}; "
            "only MH_EXECUTE is supported"
        )

    file_offset, context_address = matches[0]
    word_offset = file_offset + site.site_offset
    new_slice = bytearray(slice_bytes)
    changed = False
    if state == "original":
        new_slice[word_offset : word_offset + site.site_length] = (
            site.patched_context[site.site_offset : site.site_offset + site.site_length]
        )
        changed = True
    rules = [
        {
            "rule": CAMERA_TAP_MASK_RULE,
            "site": site.site,
            "address": f"0x{context_address + site.site_offset:x}",
            "status": status,
            "original_bytes": site.original_context[
                site.site_offset : site.site_offset + site.site_length
            ].hex(),
            "patched_bytes": site.patched_context[
                site.site_offset : site.site_offset + site.site_length
            ].hex(),
        }
    ]
    detail = {
        "arch": sl.arch,
        "changed": changed,
        "rules": rules,
    }
    return bytes(new_slice) if changed else slice_bytes, detail


def apply_camera_tap_mask_dimension_fix(data: bytes) -> tuple[bytes, dict[str, Any]]:
    """Apply the known Indigo/Bonsai GPU AE tap-mask minimum-dimension fix.

    Returns ``(new_bytes, details)``.  ``details`` is JSON-friendly.  Unrelated
    binaries (without the known 40-byte context fingerprint or its invariant
    prefix) are returned unchanged.  A binary where the fingerprint prefix is
    present but the full context matches neither the exact original nor the
    exact patched bytes, or where the context matches more than once, raises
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
            if _slice_has_probe(slice_bytes) or any(
                site.original_context in slice_bytes or site.patched_context in slice_bytes
                for site in TAP_MASK_SITES
            ):
                raise UnsupportedBinaryError(
                    f"{sl.arch}: camera tap-mask target context is present in an "
                    "unsupported slice type"
                )
            continue
        try:
            new_slice, detail = _tap_mask_slice(slice_bytes, sl)
        except UnsupportedBinaryError as exc:
            raise UnsupportedBinaryError(f"{sl.arch}: {exc}") from exc
        except MachOError as exc:
            raise MachOError(f"{sl.arch}: {exc}") from exc
        if detail is None:
            continue
        if detail["changed"]:
            if len(new_slice) != sl.size:
                raise MachOError("internal error: camera tap-mask fix changed the Mach-O slice size")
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
