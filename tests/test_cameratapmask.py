"""Tests for the opt-in Indigo/Bonsai GPU AE tap-mask dimension fix."""

from __future__ import annotations

import json
import struct

import pytest

from helpers import (
    default_profile_dict,
    fixture_bytes,
    make_basic_ipa,
    make_camera_tap_mask_macho,
    make_fat,
    zip_entries,
)
from iospatcher.cameratapmask import (
    CAMERA_TAP_MASK_RULE,
    TAP_MASK_SITES,
    apply_camera_tap_mask_dimension_fix,
)
from iospatcher.config import validate_profile_dict
from iospatcher.errors import MachOError, UnsupportedBinaryError
from iospatcher.macho import parse_macho
from iospatcher.patcher import patch_ipa

FIXTURE = "Payload/Fixture.app/Fixture"


def _make_profile(patches: dict | None = None):
    raw = default_profile_dict()
    if patches:
        raw["patches"].update(patches)
    profile, errors, _warnings = validate_profile_dict(raw)
    assert errors == [], errors
    return profile


def test_camera_tap_mask_constants_and_patch_bytes():
    assert [site.site for site in TAP_MASK_SITES] == [
        "gpu-ae-tap-weight-mask-dimensions",
    ]
    site = TAP_MASK_SITES[0]
    assert site.context_vm + site.site_offset == 0x1004B411C
    assert site.site_length == 16
    assert site.original_context[site.site_offset : site.site_offset + 16] == (
        bytes.fromhex("a80ed71a047d4093c80ed81a057d4093")
    )
    assert site.patched_context[site.site_offset : site.site_offset + 16] == (
        bytes.fromhex("a812009104fd42d3c812009105fd42d3")
    )
    assert site.original_context[: site.site_offset] == site.patched_context[: site.site_offset]
    assert (
        site.original_context[site.site_offset + site.site_length :]
        == site.patched_context[site.site_offset + site.site_length :]
    )


def test_camera_tap_mask_patches_exactly_site_and_is_idempotent():
    original, layout = make_camera_tap_mask_macho()
    snapshot = bytes(original)
    patched, details = apply_camera_tap_mask_dimension_fix(original)

    assert original == snapshot
    assert len(patched) == len(original)
    assert details["changed"] is True
    assert details["rules_applied"] == [CAMERA_TAP_MASK_RULE]
    assert len(details["slices"]) == 1
    slice_detail = details["slices"][0]
    assert slice_detail["arch"] == "arm64"
    assert slice_detail["changed"] is True
    assert len(slice_detail["rules"]) == 1

    rule = slice_detail["rules"][0]
    site_info = layout["sites"][0]
    assert rule["rule"] == CAMERA_TAP_MASK_RULE
    assert rule["site"] == site_info["site"]
    assert rule["address"] == f"0x{site_info['instruction_vm']:x}"
    assert rule["status"] == "patched"
    assert rule["original_bytes"] == "a80ed71a047d4093c80ed81a057d4093"
    assert rule["patched_bytes"] == "a812009104fd42d3c812009105fd42d3"
    assert patched[
        site_info["instruction_offset"] : site_info["instruction_offset"] + 16
    ] == bytes.fromhex("a812009104fd42d3c812009105fd42d3")

    differences = {i for i, (a, b) in enumerate(zip(original, patched)) if a != b}
    assert differences <= {
        site_info["instruction_offset"] + i for i in range(16)
    }
    assert parse_macho(patched).archs == ["arm64"]

    again, details2 = apply_camera_tap_mask_dimension_fix(patched)
    assert again == patched
    assert details2["changed"] is False
    assert details2["rules_applied"] == []
    assert len(details2["slices"]) == 1
    slice2 = details2["slices"][0]
    assert slice2["changed"] is False
    assert [r["status"] for r in slice2["rules"]] == ["already-patched"]


def test_camera_tap_mask_patches_arm64e_and_fat_slices():
    arm64, _layout = make_camera_tap_mask_macho(arch="arm64")
    arm64e, _layout_e = make_camera_tap_mask_macho(arch="arm64e")
    fat = make_fat([(0x0100000C, 0, arm64), (0x0100000C, 2, arm64e)])
    parsed_before = parse_macho(fat)
    assert parsed_before.archs == ["arm64", "arm64e"]

    patched, details = apply_camera_tap_mask_dimension_fix(fat)
    assert details["changed"] is True
    assert details["rules_applied"] == [CAMERA_TAP_MASK_RULE]
    assert [s["arch"] for s in details["slices"]] == ["arm64", "arm64e"]
    assert all(s["changed"] is True for s in details["slices"])

    expected = bytes.fromhex("a812009104fd42d3c812009105fd42d3")
    parsed_after = parse_macho(patched)
    for sl in parsed_after.slices:
        site = next(
            sec
            for seg in sl.segments
            for sec in seg.sections
            if sec.sectname == "__text"
        )
        slice_bytes = patched[sl.file_offset : sl.file_offset + sl.size]
        assert expected in slice_bytes[site.offset : site.offset + site.size]


def test_camera_tap_mask_noop_for_unrelated_binary():
    original = fixture_bytes("FixtureApp")
    patched, details = apply_camera_tap_mask_dimension_fix(original)
    assert patched == original
    assert details == {"changed": False, "rules_applied": [], "slices": []}


@pytest.mark.parametrize(
    "kwargs, match",
    [
        ({"body_variant": "partial"}, "matches neither the exact original"),
        ({"body_variant": "corrupt"}, "matches neither the exact original"),
        ({"body_variant": "corrupt_rewrite"}, "matches neither the exact original"),
        ({"duplicate_context": True}, "matched 2 original and 0 patched"),
        ({"filetype": 6}, "only MH_EXECUTE is supported"),
    ],
)
def test_camera_tap_mask_fails_closed(kwargs, match):
    binary, _layout = make_camera_tap_mask_macho(**kwargs)
    snapshot = bytes(binary)
    with pytest.raises(UnsupportedBinaryError, match=match):
        apply_camera_tap_mask_dimension_fix(binary)
    assert binary == snapshot


def test_camera_tap_mask_handles_malformed_macho():
    binary, _layout = make_camera_tap_mask_macho()
    with pytest.raises(MachOError):
        apply_camera_tap_mask_dimension_fix(binary[:16])


def test_patch_ipa_camera_tap_mask_is_opt_in_and_deterministic(tmp_path):
    binary, layout = make_camera_tap_mask_macho()
    ipa = make_basic_ipa(tmp_path, "camera-tapmask.ipa", exe_bytes=binary)
    input_before = ipa.read_bytes()
    out = tmp_path / "patched.ipa"
    out2 = tmp_path / "patched2.ipa"
    report_path = tmp_path / "report.json"
    profile = _make_profile({"cameraTapMaskDimensionFix": True})

    report = patch_ipa(ipa, out, profile, report_path=report_path)
    assert report["ok"] is True
    assert ipa.read_bytes() == input_before
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    tap_report = report["camera_tap_mask_dimension_fix"]
    assert saved["camera_tap_mask_dimension_fix"] == tap_report
    assert tap_report["enabled"] is True
    assert tap_report["changed"] is True
    assert tap_report["rules_applied"] == [CAMERA_TAP_MASK_RULE]
    assert FIXTURE in report["changes"]["files_modified"]

    exe = zip_entries(out)[FIXTURE]
    site = layout["sites"][0]
    off = site["instruction_offset"]
    assert exe[off : off + 16] == site["patched_context"][
        site["site_offset"] : site["site_offset"] + 16
    ]

    report2 = patch_ipa(ipa, out2, profile)
    assert report2["camera_tap_mask_dimension_fix"]["rules_applied"] == [
        CAMERA_TAP_MASK_RULE
    ]
    assert out2.read_bytes() == out.read_bytes()


def test_patch_ipa_camera_tap_mask_disabled_by_default(tmp_path):
    binary, layout = make_camera_tap_mask_macho()
    ipa = make_basic_ipa(tmp_path, "camera-tapmask-default.ipa", exe_bytes=binary)
    out = tmp_path / "patched.ipa"

    report = patch_ipa(ipa, out, _make_profile())
    assert report["camera_tap_mask_dimension_fix"] == {
        "enabled": False,
        "changed": False,
        "rules_applied": [],
        "slices": [],
    }
    exe = zip_entries(out)[FIXTURE]
    site = layout["sites"][0]
    off = site["instruction_offset"]
    assert exe[off : off + 16] == site["original_context"][
        site["site_offset"] : site["site_offset"] + 16
    ]


def test_patch_ipa_camera_tap_mask_noop_for_unrelated_binary(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic-tapmask.ipa")
    out = tmp_path / "out.ipa"
    profile = _make_profile(
        {
            "minimumOSVersion": False,
            "injectCompatibilityLayer": False,
            "spoofDeviceInformation": False,
            "spoofSystemVersion": False,
            "cameraTapMaskDimensionFix": True,
        }
    )
    report = patch_ipa(ipa, out, profile)
    assert report["camera_tap_mask_dimension_fix"] == {
        "enabled": True,
        "changed": False,
        "rules_applied": [],
        "slices": [],
    }
    assert report["changes"]["files_added"] == []
    assert report["changes"]["files_modified"] == []
    assert zip_entries(out)[FIXTURE] == fixture_bytes("FixtureApp")


def test_patch_ipa_already_patched_camera_tap_mask_reports_unchanged(tmp_path):
    binary, _layout = make_camera_tap_mask_macho(body_variant="already_patched")
    ipa = make_basic_ipa(tmp_path, "camera-tapmask-already.ipa", exe_bytes=binary)
    out = tmp_path / "out.ipa"
    profile = _make_profile(
        {
            "minimumOSVersion": False,
            "injectCompatibilityLayer": False,
            "spoofDeviceInformation": False,
            "spoofSystemVersion": False,
            "cameraTapMaskDimensionFix": True,
        }
    )
    report = patch_ipa(ipa, out, profile)
    tap_report = report["camera_tap_mask_dimension_fix"]
    assert tap_report["enabled"] is True
    assert tap_report["changed"] is False
    assert tap_report["rules_applied"] == []
    assert [r["status"] for r in tap_report["slices"][0]["rules"]] == [
        "already-patched"
    ]
    assert report["changes"]["files_added"] == []
    assert report["changes"]["files_modified"] == []
    assert zip_entries(out)[FIXTURE] == binary


def test_patch_ipa_refuses_unsafe_camera_tap_mask_atomically(tmp_path):
    binary, _layout = make_camera_tap_mask_macho(body_variant="partial")
    ipa = make_basic_ipa(tmp_path, "unsafe-tapmask.ipa", exe_bytes=binary)
    input_before = ipa.read_bytes()
    out = tmp_path / "existing.ipa"
    out.write_bytes(b"previous-output")
    profile = _make_profile({"cameraTapMaskDimensionFix": True})

    with pytest.raises(UnsupportedBinaryError, match="camera tap-mask dimension fix refused"):
        patch_ipa(ipa, out, profile, force=True)
    assert ipa.read_bytes() == input_before
    assert out.read_bytes() == b"previous-output"
    assert list(tmp_path.glob(".iospatcher-work-*")) == []
    assert list(tmp_path.glob(".iospatcher-*")) == []
