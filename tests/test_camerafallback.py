"""Tests for the opt-in Indigo/Bonsai camera device-model fallback."""

from __future__ import annotations

import json
import struct

import pytest

from helpers import (
    default_profile_dict,
    fixture_bytes,
    make_basic_ipa,
    make_camera_fallback_macho,
    make_fat,
    zip_entries,
)
from iospatcher.camerafallback import (
    CAMERA_DEVICE_MODEL_FALLBACK_RULE,
    FALLBACK_MODEL_ENUM,
    FALLBACK_MODEL_NAME,
    ORIGINAL_BYTES,
    PATCHED_BYTES,
    TARGET_SYMBOL,
    apply_camera_device_model_fallback,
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


def test_camera_fallback_constants_and_patch_bytes():
    assert len(ORIGINAL_BYTES) == 124
    assert PATCHED_BYTES.hex() == "a00c8052c0035fd6"
    assert FALLBACK_MODEL_ENUM == 101
    assert FALLBACK_MODEL_NAME == "DEVICE_MODEL_IPHONE_12_PRO"
    assert TARGET_SYMBOL == "__ZN7nextcam5apple11deviceModelEv"


def test_camera_fallback_patches_exactly_the_entry_and_is_idempotent():
    original, layout = make_camera_fallback_macho()
    snapshot = bytes(original)
    patched, details = apply_camera_device_model_fallback(original)

    assert original == snapshot
    assert len(patched) == len(original)
    assert details["changed"] is True
    assert details["rules_applied"] == [CAMERA_DEVICE_MODEL_FALLBACK_RULE]
    assert len(details["slices"]) == 1
    slice_detail = details["slices"][0]
    assert slice_detail["arch"] == "arm64"
    assert slice_detail["changed"] is True
    assert len(slice_detail["rules"]) == 1
    rule = slice_detail["rules"][0]
    assert rule["rule"] == CAMERA_DEVICE_MODEL_FALLBACK_RULE
    assert rule["address"] == f"0x{layout['func_vm']:x}"
    assert rule["symbol"] == TARGET_SYMBOL
    assert rule["status"] == "patched"
    assert rule["model_enum"] == 101
    assert rule["model_name"] == "DEVICE_MODEL_IPHONE_12_PRO"
    assert rule["original_bytes"] == ORIGINAL_BYTES[: len(PATCHED_BYTES)].hex()
    assert rule["patched_bytes"] == PATCHED_BYTES.hex()

    start = layout["func_offset"]
    differences = {i for i, (a, b) in enumerate(zip(original, patched)) if a != b}
    assert differences
    assert differences <= set(range(start, start + len(PATCHED_BYTES)))
    assert patched[start : start + len(PATCHED_BYTES)] == PATCHED_BYTES
    assert patched[start + len(PATCHED_BYTES) : start + len(ORIGINAL_BYTES)] == (
        ORIGINAL_BYTES[len(PATCHED_BYTES) :]
    )
    assert parse_macho(patched).archs == ["arm64"]

    again, details2 = apply_camera_device_model_fallback(patched)
    assert again == patched
    assert details2["changed"] is False
    assert details2["rules_applied"] == []
    assert len(details2["slices"]) == 1
    slide2 = details2["slices"][0]
    assert slide2["changed"] is False
    assert slide2["rules"][0]["status"] == "already-patched"


def test_camera_fallback_patches_arm64e_and_fat_slices():
    arm64, layout = make_camera_fallback_macho(arch="arm64")
    arm64e, _layout_e = make_camera_fallback_macho(arch="arm64e")
    fat = make_fat([(0x0100000C, 0, arm64), (0x0100000C, 2, arm64e)])
    parsed_before = parse_macho(fat)
    assert parsed_before.archs == ["arm64", "arm64e"]

    patched, details = apply_camera_device_model_fallback(fat)
    assert details["changed"] is True
    assert details["rules_applied"] == [CAMERA_DEVICE_MODEL_FALLBACK_RULE]
    assert [s["arch"] for s in details["slices"]] == ["arm64", "arm64e"]
    assert all(s["rules"][0]["status"] == "patched" for s in details["slices"])

    parsed_after = parse_macho(patched)
    for sl in parsed_after.slices:
        off = sl.file_offset + layout["func_offset"]
        assert patched[off : off + len(PATCHED_BYTES)] == PATCHED_BYTES
        off_rest = off + len(PATCHED_BYTES)
        assert patched[off_rest : off_rest + len(ORIGINAL_BYTES) - len(PATCHED_BYTES)] == (
            ORIGINAL_BYTES[len(PATCHED_BYTES) :]
        )


def test_camera_fallback_noop_for_unrelated_binary():
    original = fixture_bytes("FixtureApp")
    patched, details = apply_camera_device_model_fallback(original)
    assert patched == original
    assert details == {"changed": False, "rules_applied": [], "slices": []}


@pytest.mark.parametrize(
    "kwargs, match",
    [
        ({"body_variant": "corrupt"}, "does not match the verified"),
        ({"body_variant": "partial"}, "does not match the verified"),
        ({"include_symtab": False}, "has no LC_SYMTAB"),
        ({"symtab_variant": "undefined"}, "no defined N_SECT address"),
        ({"symtab_variant": "two_addresses"}, "multiple defined addresses"),
        ({"symtab_variant": "not_in_section"}, "does not belong to exactly one section"),
        ({"executable_section": False}, "not inside an executable section"),
        ({"external_branch_into_body": True}, "branches into the interior"),
        ({"filetype": 6}, "only MH_EXECUTE is supported"),
    ],
)
def test_camera_fallback_fails_closed(kwargs, match):
    binary, _layout = make_camera_fallback_macho(**kwargs)
    snapshot = bytes(binary)
    with pytest.raises(UnsupportedBinaryError, match=match):
        apply_camera_device_model_fallback(binary)
    assert binary == snapshot


def test_patch_ipa_camera_fallback_is_opt_in_and_deterministic(tmp_path):
    binary, layout = make_camera_fallback_macho()
    ipa = make_basic_ipa(tmp_path, "camera.ipa", exe_bytes=binary)
    input_before = ipa.read_bytes()
    out = tmp_path / "patched.ipa"
    out2 = tmp_path / "patched2.ipa"
    report_path = tmp_path / "report.json"
    profile = _make_profile({"cameraDeviceModelFallback": True})

    report = patch_ipa(ipa, out, profile, report_path=report_path)
    assert report["ok"] is True
    assert ipa.read_bytes() == input_before
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    camera = report["camera_device_model_fallback"]
    assert saved["camera_device_model_fallback"] == camera
    assert camera["enabled"] is True
    assert camera["changed"] is True
    assert camera["rules_applied"] == [CAMERA_DEVICE_MODEL_FALLBACK_RULE]
    assert camera["slices"][0]["rules"][0]["address"] == f"0x{layout['func_vm']:x}"
    assert FIXTURE in report["changes"]["files_modified"]

    exe = zip_entries(out)[FIXTURE]
    start = layout["func_offset"]
    assert exe[start : start + len(PATCHED_BYTES)] == PATCHED_BYTES
    assert exe[start + len(PATCHED_BYTES) : start + len(ORIGINAL_BYTES)] == (
        ORIGINAL_BYTES[len(PATCHED_BYTES) :]
    )

    report2 = patch_ipa(ipa, out2, profile)
    assert report2["camera_device_model_fallback"]["rules_applied"] == [
        CAMERA_DEVICE_MODEL_FALLBACK_RULE
    ]
    assert out2.read_bytes() == out.read_bytes()


def test_patch_ipa_camera_fallback_disabled_by_default(tmp_path):
    binary, layout = make_camera_fallback_macho()
    ipa = make_basic_ipa(tmp_path, "camera-default.ipa", exe_bytes=binary)
    out = tmp_path / "patched.ipa"

    report = patch_ipa(ipa, out, _make_profile())
    assert report["camera_device_model_fallback"] == {
        "enabled": False,
        "changed": False,
        "rules_applied": [],
        "slices": [],
    }
    exe = zip_entries(out)[FIXTURE]
    start = layout["func_offset"]
    assert exe[start : start + len(ORIGINAL_BYTES)] == ORIGINAL_BYTES


def test_patch_ipa_camera_fallback_noop_for_unrelated_binary(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    out = tmp_path / "out.ipa"
    profile = _make_profile(
        {
            "minimumOSVersion": False,
            "injectCompatibilityLayer": False,
            "spoofDeviceInformation": False,
            "spoofSystemVersion": False,
            "cameraDeviceModelFallback": True,
        }
    )
    report = patch_ipa(ipa, out, profile)
    camera = report["camera_device_model_fallback"]
    assert camera == {
        "enabled": True,
        "changed": False,
        "rules_applied": [],
        "slices": [],
    }
    assert report["changes"]["files_added"] == []
    assert report["changes"]["files_modified"] == []
    assert zip_entries(out)[FIXTURE] == fixture_bytes("FixtureApp")


def test_patch_ipa_already_patched_camera_fallback_reports_unchanged(tmp_path):
    binary, _layout = make_camera_fallback_macho(body_variant="already_patched")
    ipa = make_basic_ipa(tmp_path, "camera-already.ipa", exe_bytes=binary)
    out = tmp_path / "out.ipa"
    profile = _make_profile(
        {
            "minimumOSVersion": False,
            "injectCompatibilityLayer": False,
            "spoofDeviceInformation": False,
            "spoofSystemVersion": False,
            "cameraDeviceModelFallback": True,
        }
    )
    report = patch_ipa(ipa, out, profile)
    camera = report["camera_device_model_fallback"]
    assert camera["enabled"] is True
    assert camera["changed"] is False
    assert camera["rules_applied"] == []
    assert camera["slices"][0]["rules"][0]["status"] == "already-patched"
    assert report["changes"]["files_added"] == []
    assert report["changes"]["files_modified"] == []
    assert zip_entries(out)[FIXTURE] == binary


def test_patch_ipa_refuses_unsafe_camera_fallback_atomically(tmp_path):
    binary, _layout = make_camera_fallback_macho(body_variant="corrupt")
    ipa = make_basic_ipa(tmp_path, "unsafe-camera.ipa", exe_bytes=binary)
    input_before = ipa.read_bytes()
    out = tmp_path / "existing.ipa"
    out.write_bytes(b"previous-output")
    profile = _make_profile({"cameraDeviceModelFallback": True})

    with pytest.raises(UnsupportedBinaryError, match="camera device-model fallback refused"):
        patch_ipa(ipa, out, profile, force=True)
    assert ipa.read_bytes() == input_before
    assert out.read_bytes() == b"previous-output"
    assert list(tmp_path.glob(".iospatcher-work-*")) == []
    assert list(tmp_path.glob(".iospatcher-*")) == []


def _symtab_command_offset(binary: bytes) -> int:
    ncmds = struct.unpack_from("<I", binary, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", binary, off)
        if cmd == 0x02:  # LC_SYMTAB
            return off
        off += cmdsize
    raise AssertionError("fixture has no LC_SYMTAB")


def test_camera_fallback_handles_malformed_macho():
    binary, layout = make_camera_fallback_macho()
    buf = bytearray(binary)
    symcmd = _symtab_command_offset(bytes(buf))
    # Point LC_SYMTAB symbol table outside the slice.
    struct.pack_into("<I", buf, symcmd + 8, len(buf) + 0x100)
    with pytest.raises((MachOError, UnsupportedBinaryError)):
        apply_camera_device_model_fallback(bytes(buf))
