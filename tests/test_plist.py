"""Tests for property-list patching helpers."""

from __future__ import annotations

import plistlib

import pytest

from helpers import bundle_plist, plist_bytes
from iospatcher.config import IosProfile, PatchOptions
from iospatcher.errors import PlistError
from iospatcher.plistutil import (
    bundle_platform,
    detect_plist_format,
    dump_plist,
    load_plist,
    patch_info_plist,
    validate_version_key,
)

IOS = IosProfile(version="17.0", minimum_version="15.0")


def _info(**overrides):
    info = bundle_plist()
    info.update(overrides)
    return info


@pytest.mark.parametrize("fmt", ["binary", "xml"])
def test_patch_minimum_os_version_preserves_format_and_unrelated_keys(fmt):
    info = _info(MinimumOSVersion="17.0")
    original = plist_bytes(info, fmt)
    new_bytes, new_info, changes, old_info = patch_info_plist(
        original, PatchOptions(minimum_os_version=True), IOS
    )
    assert detect_plist_format(new_bytes) == fmt
    assert new_info["MinimumOSVersion"] == "15.0"
    assert old_info["MinimumOSVersion"] == "17.0"
    assert changes == [
        {"key": "MinimumOSVersion", "action": "set", "before": "17.0", "after": "15.0"}
    ]
    expected = dict(info)
    expected["MinimumOSVersion"] = "15.0"
    assert new_info == expected
    assert new_info["UnrelatedCustomKey"] == {"keep": ["me", 1, True], "nested": "unchanged"}
    # reparseable as the same format
    assert load_plist(new_bytes)[1] == fmt


def test_patch_no_changes_returns_original_bytes():
    original = plist_bytes(_info(MinimumOSVersion="15.0"))
    new_bytes, new_info, changes, _ = patch_info_plist(
        original, PatchOptions(minimum_os_version=True), IOS
    )
    assert new_bytes is original
    assert changes == []
    assert new_info["MinimumOSVersion"] == "15.0"


def test_patch_minimum_added_when_missing():
    info = _info()
    del info["MinimumOSVersion"]
    new_bytes, new_info, changes, _ = patch_info_plist(
        plist_bytes(info), PatchOptions(minimum_os_version=True), IOS
    )
    assert new_info["MinimumOSVersion"] == "15.0"
    assert changes == [
        {"key": "MinimumOSVersion", "action": "set", "before": None, "after": "15.0"}
    ]


def test_optional_metadata_removal_patches():
    info = _info()
    options = PatchOptions(
        minimum_os_version=True,
        relax_required_device_capabilities=True,
        remove_supported_devices=True,
    )
    new_bytes, new_info, changes, _ = patch_info_plist(plist_bytes(info), options, IOS)
    assert "UIRequiredDeviceCapabilities" not in new_info
    assert "UISupportedDevices" not in new_info
    assert new_info["MinimumOSVersion"] == "15.0"
    by_key = {c["key"]: c for c in changes}
    assert by_key["UIRequiredDeviceCapabilities"]["action"] == "remove"
    assert by_key["UIRequiredDeviceCapabilities"]["before"] == ["arm64", "gps"]
    assert by_key["UISupportedDevices"]["action"] == "remove"
    assert by_key["UISupportedDevices"]["before"] == ["iPhone15,2", "iPhone15,3"]
    assert "UnrelatedCustomKey" in new_info


def test_optional_metadata_only_without_minimum_patch():
    info = _info()
    options = PatchOptions(
        minimum_os_version=False,
        inject_compatibility_layer=False,
        spoof_device_information=False,
        spoof_system_version=False,
        relax_required_device_capabilities=True,
    )
    _, new_info, changes, _ = patch_info_plist(plist_bytes(info), options, IOS)
    assert new_info["MinimumOSVersion"] == "17.0"
    assert [c["key"] for c in changes] == ["UIRequiredDeviceCapabilities"]

    # Absent optional key => no change and original bytes returned.
    minimal = {"CFBundleIdentifier": "x", "MinimumOSVersion": "17.0"}
    raw = plist_bytes(minimal)
    out, _, changes, _ = patch_info_plist(raw, options, IOS)
    assert out is raw and changes == []


def test_all_disabled_returns_original_bytes():
    raw = plist_bytes(_info())
    options = PatchOptions(
        minimum_os_version=False,
        inject_compatibility_layer=False,
        spoof_device_information=False,
        spoof_system_version=False,
    )
    out, info, changes, _ = patch_info_plist(raw, options, IOS)
    assert out is raw and changes == []
    assert info["MinimumOSVersion"] == "17.0"


def test_patch_deterministic_binary_output():
    raw = plist_bytes(_info())
    out1, _, _, _ = patch_info_plist(raw, PatchOptions(minimum_os_version=True), IOS)
    out2, _, _, _ = patch_info_plist(raw, PatchOptions(minimum_os_version=True), IOS)
    assert out1 == out2


def test_malformed_plists_raise_plist_error():
    with pytest.raises(PlistError):
        load_plist(b"not a plist at all")
    with pytest.raises(PlistError):
        load_plist(b"bplist00garbage")
    with pytest.raises(PlistError):
        detect_plist_format(b"")
    with pytest.raises(PlistError):
        patch_info_plist(b"bplist00bad", PatchOptions(minimum_os_version=True), IOS)
    # XML plist whose root is an array cannot be patched as an Info.plist
    array_plist = plistlib.dumps([1, 2, 3], fmt=plistlib.FMT_XML)
    with pytest.raises(PlistError, match="dictionary"):
        patch_info_plist(array_plist, PatchOptions(minimum_os_version=True), IOS)


def test_load_plist_preserves_types():
    info = _info(Flag=True, Count=3, Data=b"\x00\x01", Real=1.5)
    obj, fmt = load_plist(plist_bytes(info, "xml"))
    assert fmt == "xml"
    assert obj["Flag"] is True and obj["Count"] == 3
    assert obj["Data"] == b"\x00\x01" and obj["Real"] == 1.5


@pytest.mark.parametrize(
    "info,expected",
    [
        ({"CFBundleSupportedPlatforms": ["iPhoneOS"]}, "iOS"),
        ({"CFBundleSupportedPlatforms": ["WatchOS"]}, "watchOS"),
        ({"CFBundleSupportedPlatforms": ["AppleTVOS"]}, "tvOS"),
        ({"CFBundleSupportedPlatforms": ["XROS"]}, "visionOS"),
        ({"DTPlatformName": "iphoneos"}, "iOS"),
        ({"DTPlatformName": "watchos"}, "watchOS"),
        ({}, "unknown"),
        ({"CFBundleSupportedPlatforms": "iPhoneOS"}, "unknown"),
    ],
)
def test_bundle_platform(info, expected):
    assert bundle_platform(info) == expected


def test_validate_version_key():
    assert validate_version_key({"MinimumOSVersion": "15.0"}) == []
    assert validate_version_key({"MinimumOSVersion": "15"}) == []
    assert validate_version_key({}) == ["MinimumOSVersion is missing"]
    assert "not a string" in validate_version_key({"MinimumOSVersion": 15.0})[0]
    assert any("invalid version" in p for p in validate_version_key({"MinimumOSVersion": "abc"}))


def test_dump_plist_roundtrip_and_errors():
    data = {"b": 2, "a": 1}
    for fmt in ("binary", "xml"):
        obj, fmt2 = load_plist(dump_plist(data, fmt))
        assert obj == data and fmt2 == fmt
    with pytest.raises(PlistError):
        dump_plist(data, "json")
