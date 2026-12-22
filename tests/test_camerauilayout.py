"""Tests for the opt-in Indigo/Bonsai small-screen camera UI layout fix."""

from __future__ import annotations

import json
import struct

import pytest

from helpers import (
    default_profile_dict,
    fixture_bytes,
    make_basic_ipa,
    make_camera_ui_layout_macho,
    make_fat,
    zip_entries,
)
from iospatcher.camerauilayout import (
    ARM64_NOP,
    CAMERA_UI_LAYOUT_RULE,
    LAYOUT_GUARD_SITES,
    LAYOUT_SITES,
    apply_camera_ui_layout_fix,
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


def test_camera_ui_layout_constants_and_patch_bytes():
    assert [site.site for site in LAYOUT_GUARD_SITES] == [
        "camera-view-phone-geometry",
    ]
    assert [
        site.context_vm + site.site_offset for site in LAYOUT_GUARD_SITES
    ] == [0x10001D9C8]
    assert [site.original_word for site in LAYOUT_GUARD_SITES] == [0x540001C1]
    assert all(site.patched_word == ARM64_NOP for site in LAYOUT_GUARD_SITES)

    assert [site.site for site in LAYOUT_SITES] == [
        "camera-bottom-panel-height",
        "camera-bottom-row-1",
        "camera-bottom-row-2",
        "camera-bottom-inner-row",
    ]
    assert [site.context_vm + site.site_offset for site in LAYOUT_SITES] == [
        0x10008EEA4,
        0x100092200,
        0x1000922C8,
        0x100093E04,
    ]
    assert [site.original_word for site in LAYOUT_SITES] == [
        0xD2F80A08,
        0x1E611C00,
        0x1E611C00,
        0x1E611C00,
    ]
    assert [site.patched_word for site in LAYOUT_SITES] == [
        0xD2F80388,
        ARM64_NOP,
        ARM64_NOP,
        ARM64_NOP,
    ]
    for site in LAYOUT_SITES:
        assert len(site.original_context) == len(site.patched_context) == 40
        differences = {
            index
            for index, (a, b) in enumerate(
                zip(site.original_context, site.patched_context)
            )
            if a != b
        }
        assert differences
        assert differences <= set(range(site.site_offset, site.site_offset + 4))
        assert (
            struct.unpack_from("<I", site.patched_context, site.site_offset)[0]
            == site.patched_word
        )


def test_camera_ui_layout_patches_exactly_four_words_and_is_idempotent():
    original, layout = make_camera_ui_layout_macho()
    snapshot = bytes(original)
    patched, details = apply_camera_ui_layout_fix(original)

    assert original == snapshot
    assert len(patched) == len(original)
    assert details["changed"] is True
    assert details["rules_applied"] == [CAMERA_UI_LAYOUT_RULE]
    assert len(details["slices"]) == 1
    slice_detail = details["slices"][0]
    assert slice_detail["arch"] == "arm64"
    assert slice_detail["changed"] is True
    assert len(slice_detail["rules"]) == 4

    differences = {i for i, (a, b) in enumerate(zip(original, patched)) if a != b}
    expected_differences: set[int] = set()
    for site, rule in zip(layout["sites"], slice_detail["rules"]):
        assert rule["rule"] == CAMERA_UI_LAYOUT_RULE
        assert rule["site"] == site["site"]
        assert rule["address"] == f"0x{site['instruction_vm']:x}"
        assert rule["status"] == "patched"
        assert rule["original_bytes"] == site["original_context"][
            site["site_offset"] : site["site_offset"] + 4
        ].hex()
        assert rule["patched_bytes"] == struct.pack("<I", site["patched_word"]).hex()
        for index, (a, b) in enumerate(
            zip(site["original_context"], site["patched_context"])
        ):
            if a != b:
                expected_differences.add(site["file_offset"] + index)
        assert (
            patched[
                site["instruction_offset"] : site["instruction_offset"] + 4
            ]
            == struct.pack("<I", site["patched_word"])
        )
    assert differences == expected_differences
    assert parse_macho(patched).archs == ["arm64"]

    again, details2 = apply_camera_ui_layout_fix(patched)
    assert again == patched
    assert details2["changed"] is False
    assert details2["rules_applied"] == []
    assert len(details2["slices"]) == 1
    slice2 = details2["slices"][0]
    assert slice2["changed"] is False
    assert all(rule["status"] == "already-patched" for rule in slice2["rules"])


def test_camera_ui_layout_patches_arm64e_and_fat_slices():
    arm64, layout = make_camera_ui_layout_macho(arch="arm64")
    arm64e, _layout_e = make_camera_ui_layout_macho(arch="arm64e")
    fat = make_fat([(0x0100000C, 0, arm64), (0x0100000C, 2, arm64e)])
    parsed_before = parse_macho(fat)
    assert parsed_before.archs == ["arm64", "arm64e"]

    patched, details = apply_camera_ui_layout_fix(fat)
    assert details["changed"] is True
    assert details["rules_applied"] == [CAMERA_UI_LAYOUT_RULE]
    assert [s["arch"] for s in details["slices"]] == ["arm64", "arm64e"]
    assert all(s["changed"] is True for s in details["slices"])
    assert all(len(s["rules"]) == 4 for s in details["slices"])

    parsed_after = parse_macho(patched)
    for sl in parsed_after.slices:
        for site in layout["sites"]:
            off = sl.file_offset + site["instruction_offset"]
            assert patched[off : off + 4] == struct.pack("<I", site["patched_word"])


def test_camera_ui_layout_noop_for_unrelated_binary():
    original = fixture_bytes("FixtureApp")
    patched, details = apply_camera_ui_layout_fix(original)
    assert patched == original
    assert details == {"changed": False, "rules_applied": [], "slices": []}


@pytest.mark.parametrize(
    "kwargs, match",
    [
        ({"body_variant": "corrupt"}, "matched 0 original and 0 patched"),
        ({"body_variant": "partial"}, "partially patched"),
        ({"duplicate_context": True}, "matched 2 original and 0 patched"),
        ({"filetype": 6}, "only MH_EXECUTE is supported"),
    ],
)
def test_camera_ui_layout_fails_closed(kwargs, match):
    binary, _layout = make_camera_ui_layout_macho(**kwargs)
    snapshot = bytes(binary)
    with pytest.raises(UnsupportedBinaryError, match=match):
        apply_camera_ui_layout_fix(binary)
    assert binary == snapshot


@pytest.mark.parametrize(
    "variant, match",
    [
        ("ipad_geometry", "already patched to the iPad geometry branch"),
        ("missing_guard", "phone geometry guard is missing"),
    ],
)
def test_camera_ui_layout_refuses_unsafe_geometry_state(variant, match):
    binary, _layout = make_camera_ui_layout_macho(body_variant=variant)
    snapshot = bytes(binary)
    with pytest.raises(UnsupportedBinaryError, match=match):
        apply_camera_ui_layout_fix(binary)
    assert binary == snapshot


def test_camera_ui_layout_handles_malformed_macho():
    binary, _layout = make_camera_ui_layout_macho()
    with pytest.raises(MachOError):
        apply_camera_ui_layout_fix(binary[:16])


def test_patch_ipa_camera_ui_layout_is_opt_in_and_deterministic(tmp_path):
    binary, layout = make_camera_ui_layout_macho()
    ipa = make_basic_ipa(tmp_path, "camera-layout.ipa", exe_bytes=binary)
    input_before = ipa.read_bytes()
    out = tmp_path / "patched.ipa"
    out2 = tmp_path / "patched2.ipa"
    report_path = tmp_path / "report.json"
    profile = _make_profile({"cameraUILayoutFix": True})

    report = patch_ipa(ipa, out, profile, report_path=report_path)
    assert report["ok"] is True
    assert ipa.read_bytes() == input_before
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    layout_report = report["camera_ui_layout_fix"]
    assert saved["camera_ui_layout_fix"] == layout_report
    assert layout_report["enabled"] is True
    assert layout_report["changed"] is True
    assert layout_report["rules_applied"] == [CAMERA_UI_LAYOUT_RULE]
    assert FIXTURE in report["changes"]["files_modified"]

    exe = zip_entries(out)[FIXTURE]
    for site in layout["sites"]:
        off = site["instruction_offset"]
        assert exe[off : off + 4] == struct.pack("<I", site["patched_word"])

    report2 = patch_ipa(ipa, out2, profile)
    assert report2["camera_ui_layout_fix"]["rules_applied"] == [
        CAMERA_UI_LAYOUT_RULE
    ]
    assert out2.read_bytes() == out.read_bytes()


def test_patch_ipa_camera_ui_layout_disabled_by_default(tmp_path):
    binary, layout = make_camera_ui_layout_macho()
    ipa = make_basic_ipa(tmp_path, "camera-layout-default.ipa", exe_bytes=binary)
    out = tmp_path / "patched.ipa"

    report = patch_ipa(ipa, out, _make_profile())
    assert report["camera_ui_layout_fix"] == {
        "enabled": False,
        "changed": False,
        "rules_applied": [],
        "slices": [],
    }
    exe = zip_entries(out)[FIXTURE]
    for site in layout["sites"]:
        off = site["instruction_offset"]
        assert (
            exe[off : off + 4]
            == site["original_context"][site["site_offset"] : site["site_offset"] + 4]
        )


def test_patch_ipa_camera_ui_layout_noop_for_unrelated_binary(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic-layout.ipa")
    out = tmp_path / "out.ipa"
    profile = _make_profile(
        {
            "minimumOSVersion": False,
            "injectCompatibilityLayer": False,
            "spoofDeviceInformation": False,
            "spoofSystemVersion": False,
            "cameraUILayoutFix": True,
        }
    )
    report = patch_ipa(ipa, out, profile)
    layout_report = report["camera_ui_layout_fix"]
    assert layout_report == {
        "enabled": True,
        "changed": False,
        "rules_applied": [],
        "slices": [],
    }
    assert report["changes"]["files_added"] == []
    assert report["changes"]["files_modified"] == []
    assert zip_entries(out)[FIXTURE] == fixture_bytes("FixtureApp")


def test_patch_ipa_already_patched_camera_ui_layout_reports_unchanged(tmp_path):
    binary, _layout = make_camera_ui_layout_macho(body_variant="already_patched")
    ipa = make_basic_ipa(tmp_path, "camera-layout-already.ipa", exe_bytes=binary)
    out = tmp_path / "out.ipa"
    profile = _make_profile(
        {
            "minimumOSVersion": False,
            "injectCompatibilityLayer": False,
            "spoofDeviceInformation": False,
            "spoofSystemVersion": False,
            "cameraUILayoutFix": True,
        }
    )
    report = patch_ipa(ipa, out, profile)
    layout_report = report["camera_ui_layout_fix"]
    assert layout_report["enabled"] is True
    assert layout_report["changed"] is False
    assert layout_report["rules_applied"] == []
    assert [r["status"] for r in layout_report["slices"][0]["rules"]] == [
        "already-patched"
    ] * 4
    assert report["changes"]["files_added"] == []
    assert report["changes"]["files_modified"] == []
    assert zip_entries(out)[FIXTURE] == binary


def test_patch_ipa_refuses_unsafe_camera_ui_layout_atomically(tmp_path):
    binary, _layout = make_camera_ui_layout_macho(body_variant="corrupt")
    ipa = make_basic_ipa(tmp_path, "unsafe-layout.ipa", exe_bytes=binary)
    input_before = ipa.read_bytes()
    out = tmp_path / "existing.ipa"
    out.write_bytes(b"previous-output")
    profile = _make_profile({"cameraUILayoutFix": True})

    with pytest.raises(UnsupportedBinaryError, match="camera UI layout fix refused"):
        patch_ipa(ipa, out, profile, force=True)
    assert ipa.read_bytes() == input_before
    assert out.read_bytes() == b"previous-output"
    assert list(tmp_path.glob(".iospatcher-work-*")) == []
    assert list(tmp_path.glob(".iospatcher-*")) == []
