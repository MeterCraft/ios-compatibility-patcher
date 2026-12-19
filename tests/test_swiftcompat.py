"""Tests for opt-in Swift ABI compatibility rewrites."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from helpers import (
    default_profile_dict,
    fixture_bytes,
    make_basic_ipa,
    make_swift_abi_macho,
    zip_entries,
)
from iospatcher.config import validate_profile_dict
from iospatcher.errors import UnsupportedBinaryError
from iospatcher.macho import parse_macho
from iospatcher.patcher import patch_ipa
from iospatcher.swiftcompat import TIPKIT_POPOVER_RULE, apply_swift_compat_rewrites

FIXTURE = "Payload/Fixture.app/Fixture"


def _make_profile(patches: dict | None = None):
    raw = default_profile_dict()
    if patches:
        raw["patches"].update(patches)
    profile, errors, _warnings = validate_profile_dict(raw)
    assert errors == [], errors
    return profile


def _mov_offset(layout: dict, site: dict) -> int:
    return layout["text_offset"] + (site["mov_pc"] - layout["text_vm"])


def test_swift_abi_rewrite_rewrites_only_expected_bytes_and_is_idempotent():
    original, layout = make_swift_abi_macho()
    snapshot = bytes(original)
    rewritten, details = apply_swift_compat_rewrites(original)

    assert original == snapshot
    assert len(rewritten) == len(original)
    assert details["changed"] is True
    assert details["rules_applied"] == [TIPKIT_POPOVER_RULE.name]
    assert len(details["slices"]) == 1
    slice_detail = details["slices"][0]
    assert slice_detail["changed"] is True
    assert slice_detail["arch"] == "arm64"
    assert len(slice_detail["rules"]) == 1
    rule_detail = slice_detail["rules"][0]
    assert rule_detail["rule"] == TIPKIT_POPOVER_RULE.name

    renamed = rule_detail["renamed_imports"]
    assert [r["index"] for r in renamed] == [0, 1]
    assert [r["from"] for r in renamed] == [
        TIPKIT_POPOVER_RULE.new_function,
        TIPKIT_POPOVER_RULE.new_descriptor,
    ]
    assert [r["to"] for r in renamed] == [
        TIPKIT_POPOVER_RULE.old_function,
        TIPKIT_POPOVER_RULE.old_descriptor,
    ]
    assert all(r["library"] == "/System/Library/Frameworks/TipKit.framework/TipKit" for r in renamed)

    call_sites = rule_detail["call_sites"]
    assert [(c["address"], c["instruction"], c["action"]) for c in call_sites] == [
        ("0x100004010", "BL", "edge-nil-to-top"),
        ("0x100004018", "BL", "explicit-edge"),
        ("0x100004024", "BL", "edge-nil-to-top"),
    ]
    assert call_sites[0]["old_immediate"] == 4 and call_sites[0]["new_immediate"] == 0
    assert call_sites[1]["edge_raw_value"] == 2
    assert "old_immediate" not in call_sites[1]
    assert call_sites[2]["old_immediate"] == 4 and call_sites[2]["new_immediate"] == 0

    # Both imported symbols were renamed in place, without changing table shape.
    assert TIPKIT_POPOVER_RULE.old_function.encode() + b"\x00" in rewritten
    assert TIPKIT_POPOVER_RULE.new_function.encode() not in rewritten
    assert TIPKIT_POPOVER_RULE.old_descriptor.encode() + b"\x00" in rewritten
    assert TIPKIT_POPOVER_RULE.new_descriptor.encode() not in rewritten
    parsed = parse_macho(rewritten)
    assert parsed.archs == ["arm64"]
    assert parsed.slices[0].has_chained_fixups is True

    # Only the two nil call-site immediates and the in-place symbol strings differ.
    allowed_offsets: set[int] = set()
    for imp in layout["imports"]:
        start = imp["name_file_offset"]
        allowed_offsets.update(range(start, start + len(imp["name"].encode()) + 1))
    for site in layout["call_sites"]:
        if site["action"] == "edge-nil-to-top":
            off = _mov_offset(layout, site)
            allowed_offsets.update(range(off, off + 4))
    differences = {i for i, (a, b) in enumerate(zip(original, rewritten)) if a != b}
    assert differences
    assert differences <= allowed_offsets

    for site in layout["call_sites"]:
        off = _mov_offset(layout, site)
        word = struct.unpack_from("<I", rewritten, off)[0]
        expected = 0x52800081 if site["action"] == "edge-nil-to-top" else 0x52800041
        if site["action"] == "edge-nil-to-top":
            expected = 0x52800001  # mov w1, #0 (.top)
        assert word == expected, hex(site["mov_pc"])

    # Already-rewritten binaries contain no new symbols and stay untouched.
    again, details2 = apply_swift_compat_rewrites(rewritten)
    assert again == rewritten
    assert details2["changed"] is False
    assert details2["rules_applied"] == []
    assert details2["slices"] == []


@pytest.mark.parametrize(
    "kwargs, match",
    [
        ({"include_descriptor": False}, "only one half"),
        ({"include_function": False}, "only one half"),
        ({"call_variant": "missing_mov"}, "no constant `mov w1"),
        ({"call_variant": "unknown_instruction"}, "unrecognised instruction"),
        ({"call_variant": "branch_into_setup"}, "another branch targets"),
        ({"library_path": "/usr/lib/libSystem.B.dylib"}, "not TipKit"),
    ],
)
def test_swift_abi_rewrite_fails_closed(kwargs, match):
    binary, _layout = make_swift_abi_macho(**kwargs)
    snapshot = bytes(binary)
    with pytest.raises(UnsupportedBinaryError, match=match):
        apply_swift_compat_rewrites(binary)
    assert binary == snapshot


def test_swift_abi_rewrite_refuses_missing_chained_fixups():
    binary, layout = make_swift_abi_macho()
    mutated = bytearray(binary)
    # Turn LC_DYLD_CHAINED_FIXUPS into an unrecognised command while keeping
    # the payload bytes (including the new symbol names) in the file.
    struct.pack_into("<I", mutated, layout["fixups_command_offset"], 0x8000003E)
    with pytest.raises(UnsupportedBinaryError, match="has no LC_DYLD_CHAINED_FIXUPS"):
        apply_swift_compat_rewrites(bytes(mutated))


def test_patch_ipa_swift_rewrite_is_opt_in_and_deterministic(tmp_path):
    binary, layout = make_swift_abi_macho()
    ipa = make_basic_ipa(tmp_path, "swift.ipa", exe_bytes=binary)
    input_before = ipa.read_bytes()
    out = tmp_path / "patched.ipa"
    out2 = tmp_path / "patched2.ipa"
    report_path = tmp_path / "report.json"
    profile = _make_profile({"swiftABICompatibility": True})

    report = patch_ipa(ipa, out, profile, report_path=report_path)
    assert report["ok"] is True
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    assert saved["ok"] is True
    assert saved["swift_abi_compatibility"]["rules_applied"] == [TIPKIT_POPOVER_RULE.name]
    assert ipa.read_bytes() == input_before
    swift = report["swift_abi_compatibility"]
    assert swift["enabled"] is True
    assert swift["changed"] is True
    assert swift["rules_applied"] == [TIPKIT_POPOVER_RULE.name]
    assert FIXTURE in report["changes"]["files_modified"]

    exe = zip_entries(out)[FIXTURE]
    assert TIPKIT_POPOVER_RULE.old_function.encode() + b"\x00" in exe
    assert TIPKIT_POPOVER_RULE.new_function.encode() not in exe
    assert TIPKIT_POPOVER_RULE.old_descriptor.encode() + b"\x00" in exe
    assert TIPKIT_POPOVER_RULE.new_descriptor.encode() not in exe
    for site in layout["call_sites"]:
        off = _mov_offset(layout, site)
        word = struct.unpack_from("<I", exe, off)[0]
        assert word == (0x52800001 if site["action"] == "edge-nil-to-top" else 0x52800041)

    validation = report["validation"]
    assert validation["structure_valid"] is True
    assert validation["signature"]["state"] == "unsigned"

    report2 = patch_ipa(ipa, out2, profile)
    assert report2["swift_abi_compatibility"]["rules_applied"] == [TIPKIT_POPOVER_RULE.name]
    assert out2.read_bytes() == out.read_bytes()


def test_patch_ipa_swift_rewrite_disabled_by_default(tmp_path):
    binary, layout = make_swift_abi_macho()
    ipa = make_basic_ipa(tmp_path, "swift-default.ipa", exe_bytes=binary)
    out = tmp_path / "patched.ipa"

    report = patch_ipa(ipa, out, _make_profile())
    assert report["swift_abi_compatibility"] == {
        "enabled": False,
        "changed": False,
        "rules_applied": [],
        "slices": [],
    }
    exe = zip_entries(out)[FIXTURE]
    assert TIPKIT_POPOVER_RULE.new_function.encode() + b"\x00" in exe
    assert TIPKIT_POPOVER_RULE.old_function.encode() not in exe
    for site in layout["call_sites"]:
        off = _mov_offset(layout, site)
        word = struct.unpack_from("<I", exe, off)[0]
        expected = 0x52800081 if site["edge"] == 4 else 0x52800041
        assert word == expected


def test_patch_ipa_swift_rewrite_noop_for_unrelated_binary(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    out = tmp_path / "out.ipa"
    profile = _make_profile(
        {
            "minimumOSVersion": False,
            "injectCompatibilityLayer": False,
            "spoofDeviceInformation": False,
            "spoofSystemVersion": False,
            "swiftABICompatibility": True,
        }
    )
    report = patch_ipa(ipa, out, profile)
    swift = report["swift_abi_compatibility"]
    assert swift["enabled"] is True
    assert swift["changed"] is False
    assert swift["rules_applied"] == []
    assert report["changes"]["files_added"] == []
    assert report["changes"]["files_modified"] == []
    assert zip_entries(out)[FIXTURE] == fixture_bytes("FixtureApp")


def test_patch_ipa_refuses_unsafe_swift_rewrite_atomically(tmp_path):
    binary, _layout = make_swift_abi_macho(call_variant="missing_mov")
    ipa = make_basic_ipa(tmp_path, "unsafe.ipa", exe_bytes=binary)
    input_before = ipa.read_bytes()
    out = tmp_path / "existing.ipa"
    out.write_bytes(b"previous-output")
    profile = _make_profile({"swiftABICompatibility": True})

    with pytest.raises(UnsupportedBinaryError, match="Swift ABI compatibility rewrite refused"):
        patch_ipa(ipa, out, profile, force=True)
    assert ipa.read_bytes() == input_before
    assert out.read_bytes() == b"previous-output"
    assert list(tmp_path.glob(".iospatcher-work-*")) == []
    assert list(tmp_path.glob(".iospatcher-*")) == []
