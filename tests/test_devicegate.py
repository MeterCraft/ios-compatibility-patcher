"""Tests for the opt-in Indigo/Bonsai device-support gate bypass."""

from __future__ import annotations

import json
import struct

import pytest

from helpers import (
    default_profile_dict,
    fixture_bytes,
    make_basic_ipa,
    make_device_gate_macho,
    make_fat,
    zip_entries,
)
from iospatcher.config import validate_profile_dict
from iospatcher.devicegate import (
    DEVICE_SUPPORT_GATE_RULE,
    ORIGINAL_BYTES,
    PATCHED_BYTES,
    TARGET_SYMBOL,
    apply_device_support_gate_bypass,
)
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


def test_device_gate_bypass_patches_exactly_the_prologue_and_is_idempotent():
    original, layout = make_device_gate_macho()
    snapshot = bytes(original)
    patched, details = apply_device_support_gate_bypass(original)

    assert original == snapshot
    assert len(patched) == len(original)
    assert details["changed"] is True
    assert details["rules_applied"] == [DEVICE_SUPPORT_GATE_RULE]
    assert len(details["slices"]) == 1
    slice_detail = details["slices"][0]
    assert slice_detail["arch"] == "arm64"
    assert slice_detail["changed"] is True
    assert len(slice_detail["rules"]) == 1
    rule = slice_detail["rules"][0]
    assert rule["rule"] == DEVICE_SUPPORT_GATE_RULE
    assert rule["address"] == f"0x{layout['func_vm']:x}"
    assert rule["symbol"] == TARGET_SYMBOL
    assert rule["status"] == "patched"
    assert rule["original_bytes"] == ORIGINAL_BYTES[: len(PATCHED_BYTES)].hex()
    assert rule["patched_bytes"] == PATCHED_BYTES.hex()

    # Only the 8-byte prologue changes.
    start = layout["func_offset"]
    differences = {i for i, (a, b) in enumerate(zip(original, patched)) if a != b}
    assert differences
    assert differences <= set(range(start, start + len(PATCHED_BYTES)))
    assert patched[start : start + len(PATCHED_BYTES)] == PATCHED_BYTES
    assert patched[start + len(PATCHED_BYTES) : start + len(ORIGINAL_BYTES)] == (
        ORIGINAL_BYTES[len(PATCHED_BYTES) :]
    )
    assert parse_macho(patched).archs == ["arm64"]

    again, details2 = apply_device_support_gate_bypass(patched)
    assert again == patched
    assert details2["changed"] is False
    assert details2["rules_applied"] == []
    assert len(details2["slices"]) == 1
    slide2 = details2["slices"][0]
    assert slide2["changed"] is False
    assert slide2["rules"][0]["status"] == "already-patched"


def test_device_gate_bypass_patches_arm64e_and_fat_slices():
    arm64, layout = make_device_gate_macho(arch="arm64")
    arm64e, _layout_e = make_device_gate_macho(arch="arm64e")
    fat = make_fat([(0x0100000C, 0, arm64), (0x0100000C, 2, arm64e)])
    parsed_before = parse_macho(fat)
    assert parsed_before.archs == ["arm64", "arm64e"]

    patched, details = apply_device_support_gate_bypass(fat)
    assert details["changed"] is True
    assert details["rules_applied"] == [DEVICE_SUPPORT_GATE_RULE]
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


def test_device_gate_bypass_noop_for_unrelated_binary():
    original = fixture_bytes("FixtureApp")
    patched, details = apply_device_support_gate_bypass(original)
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
def test_device_gate_bypass_fails_closed(kwargs, match):
    binary, _layout = make_device_gate_macho(**kwargs)
    snapshot = bytes(binary)
    with pytest.raises(UnsupportedBinaryError, match=match):
        apply_device_support_gate_bypass(binary)
    assert binary == snapshot


def test_patch_ipa_device_gate_bypass_is_opt_in_and_deterministic(tmp_path):
    binary, layout = make_device_gate_macho()
    ipa = make_basic_ipa(tmp_path, "gate.ipa", exe_bytes=binary)
    input_before = ipa.read_bytes()
    out = tmp_path / "patched.ipa"
    out2 = tmp_path / "patched2.ipa"
    report_path = tmp_path / "report.json"
    profile = _make_profile({"bypassDeviceSupportGate": True})

    report = patch_ipa(ipa, out, profile, report_path=report_path)
    assert report["ok"] is True
    assert ipa.read_bytes() == input_before
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    gate = report["device_support_gate_bypass"]
    assert saved["device_support_gate_bypass"] == gate
    assert gate["enabled"] is True
    assert gate["changed"] is True
    assert gate["rules_applied"] == [DEVICE_SUPPORT_GATE_RULE]
    assert gate["slices"][0]["rules"][0]["address"] == f"0x{layout['func_vm']:x}"
    assert FIXTURE in report["changes"]["files_modified"]

    exe = zip_entries(out)[FIXTURE]
    start = layout["func_offset"]
    assert exe[start : start + len(PATCHED_BYTES)] == PATCHED_BYTES
    assert exe[start + len(PATCHED_BYTES) : start + len(ORIGINAL_BYTES)] == (
        ORIGINAL_BYTES[len(PATCHED_BYTES) :]
    )

    report2 = patch_ipa(ipa, out2, profile)
    assert report2["device_support_gate_bypass"]["rules_applied"] == [DEVICE_SUPPORT_GATE_RULE]
    assert out2.read_bytes() == out.read_bytes()


def test_patch_ipa_device_gate_bypass_disabled_by_default(tmp_path):
    binary, layout = make_device_gate_macho()
    ipa = make_basic_ipa(tmp_path, "gate-default.ipa", exe_bytes=binary)
    out = tmp_path / "patched.ipa"

    report = patch_ipa(ipa, out, _make_profile())
    assert report["device_support_gate_bypass"] == {
        "enabled": False,
        "changed": False,
        "rules_applied": [],
        "slices": [],
    }
    exe = zip_entries(out)[FIXTURE]
    start = layout["func_offset"]
    assert exe[start : start + len(ORIGINAL_BYTES)] == ORIGINAL_BYTES


def test_patch_ipa_device_gate_bypass_noop_for_unrelated_binary(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    out = tmp_path / "out.ipa"
    profile = _make_profile(
        {
            "minimumOSVersion": False,
            "injectCompatibilityLayer": False,
            "spoofDeviceInformation": False,
            "spoofSystemVersion": False,
            "bypassDeviceSupportGate": True,
        }
    )
    report = patch_ipa(ipa, out, profile)
    gate = report["device_support_gate_bypass"]
    assert gate == {
        "enabled": True,
        "changed": False,
        "rules_applied": [],
        "slices": [],
    }
    assert report["changes"]["files_added"] == []
    assert report["changes"]["files_modified"] == []
    assert zip_entries(out)[FIXTURE] == fixture_bytes("FixtureApp")


def test_patch_ipa_already_patched_device_gate_reports_unchanged(tmp_path):
    binary, _layout = make_device_gate_macho(body_variant="already_patched")
    ipa = make_basic_ipa(tmp_path, "gate-already.ipa", exe_bytes=binary)
    out = tmp_path / "out.ipa"
    profile = _make_profile(
        {
            "minimumOSVersion": False,
            "injectCompatibilityLayer": False,
            "spoofDeviceInformation": False,
            "spoofSystemVersion": False,
            "bypassDeviceSupportGate": True,
        }
    )
    report = patch_ipa(ipa, out, profile)
    gate = report["device_support_gate_bypass"]
    assert gate["enabled"] is True
    assert gate["changed"] is False
    assert gate["rules_applied"] == []
    assert gate["slices"][0]["rules"][0]["status"] == "already-patched"
    assert report["changes"]["files_added"] == []
    assert report["changes"]["files_modified"] == []
    assert zip_entries(out)[FIXTURE] == binary


def test_patch_ipa_refuses_unsafe_device_gate_bypass_atomically(tmp_path):
    binary, _layout = make_device_gate_macho(body_variant="corrupt")
    ipa = make_basic_ipa(tmp_path, "unsafe.ipa", exe_bytes=binary)
    input_before = ipa.read_bytes()
    out = tmp_path / "existing.ipa"
    out.write_bytes(b"previous-output")
    profile = _make_profile({"bypassDeviceSupportGate": True})

    with pytest.raises(UnsupportedBinaryError, match="device support gate bypass refused"):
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


def test_device_gate_bypass_refuses_truncated_symbol_table():
    binary, _layout = make_device_gate_macho()
    buf = bytearray(binary)
    cmd_off = _symtab_command_offset(binary)
    struct.pack_into("<I", buf, cmd_off + 12, len(buf))  # nsyms far too large
    with pytest.raises(MachOError, match="symbol table lies outside the slice"):
        apply_device_support_gate_bypass(bytes(buf))


def test_device_gate_bypass_refuses_truncated_string_table():
    binary, _layout = make_device_gate_macho()
    buf = bytearray(binary)
    cmd_off = _symtab_command_offset(binary)
    struct.pack_into("<I", buf, cmd_off + 20, len(buf))  # strsize far too large
    with pytest.raises(MachOError, match="string table lies outside the slice"):
        apply_device_support_gate_bypass(bytes(buf))


def test_device_gate_bypass_refuses_symbol_in_non_arm64_slice():
    binary, _layout = make_device_gate_macho()
    buf = bytearray(binary)
    struct.pack_into("<I", buf, 4, 0x01000007)  # CPU_TYPE_X86_64
    assert "x86_64" in parse_macho(bytes(buf)).archs
    with pytest.raises(UnsupportedBinaryError, match="unsupported slice type"):
        apply_device_support_gate_bypass(bytes(buf))

