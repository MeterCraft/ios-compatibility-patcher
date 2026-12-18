"""Tests for the bundled runtime dylib, resources and configuration helpers."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from helpers import default_profile_dict, plist_bytes
from iospatcher.config import validate_profile_dict
from iospatcher.errors import PatcherError
from iospatcher.macho import LC_CODE_SIGNATURE, parse_macho
from iospatcher.runtime import (
    CONFIG_PLIST_NAME,
    DYLIB_NAME,
    MAIN_DYLIB_LOAD_PATH,
    build_runtime_config,
    build_runtime_config_plist,
    dylib_load_path_for,
    prebuilt_dylib_bytes,
    validate_runtime_config,
)
from iospatcher.plistutil import detect_plist_format, load_plist

ROOT = Path(__file__).resolve().parent.parent
BUNDLED = ROOT / "src" / "iospatcher" / "resources" / "libIOSCompat.dylib"


def test_bundled_dylib_is_present_and_matches_package_resource():
    data, origin = prebuilt_dylib_bytes()
    assert origin == "iospatcher/resources/" + DYLIB_NAME
    assert BUNDLED.is_file()
    assert data == BUNDLED.read_bytes()
    assert len(data) > 10_000
    assert hashlib.sha256(data).hexdigest() == hashlib.sha256(BUNDLED.read_bytes()).hexdigest()


def test_bundled_dylib_is_valid_arm64_ios_dylib_with_interpose():
    data, _ = prebuilt_dylib_bytes()
    macho = parse_macho(data)
    assert macho.is_fat is False
    assert macho.archs == ["arm64"]
    sl = macho.slices[0]
    assert sl.is_64 and sl.filetype_name == "MH_DYLIB"
    assert sl.is_encrypted is False
    assert sl.id_dylib == "@rpath/libIOSCompat.dylib"
    assert sl.build_version is not None
    bv = sl.build_version.to_dict()
    assert bv["source"] == "LC_BUILD_VERSION"
    assert bv["platform"] == "iOS"
    assert bv["minos"] == "12.0"
    # System frameworks only; no third-party or private-framework dependencies.
    deps = sl.dylib_paths()
    assert "/usr/lib/libSystem.B.dylib" in deps
    assert "/usr/lib/libobjc.A.dylib" in deps
    assert all(d.startswith("/usr/lib/") or d.startswith("/System/Library/") for d in deps)

    sections = {s.sectname: s for seg in sl.segments for s in seg.sections}
    assert "__interpose" in sections
    assert sections["__interpose"].segname == "__DATA"
    # 4 interposed C functions x 2 pointers (replacee, replacement) x 8 bytes.
    assert sections["__interpose"].size == 64
    assert "__mod_init_func" in sections
    assert sections["__mod_init_func"].size == 8

    # Plenty of header padding so the injector can add LC_LOAD_DYLIB to apps.
    assert sl.header_padding() > 1000
    # The shipped dylib is itself unsigned (rcodesign signs it during app signing).
    assert sl.code_signature is None
    assert not any(c.cmd == LC_CODE_SIGNATURE for c in sl.commands)


def test_bundled_dylib_uses_direct_syscalls_not_dlsym():
    # dyld applies __DATA,__interpose to dlsym() results, so resolving the
    # original sysctl/uname functions via dlsym returned the wrappers themselves
    # and recursed on device. The dylib must not import dlsym.
    data, _ = prebuilt_dylib_bytes()
    assert b"_dlsym" not in data
    source = (ROOT / "runtime" / "src" / "ioscompat.c").read_text(encoding="utf-8")
    assert "svc #0x80" in source
    assert "IC_SYS_sysctl 202" in source


def test_dylib_override_and_missing_dylib(tmp_path):
    custom = tmp_path / "custom.dylib"
    custom.write_bytes(b"custom bytes")
    data, origin = prebuilt_dylib_bytes(custom)
    assert data == b"custom bytes" and origin == str(custom)
    with pytest.raises(PatcherError, match="cannot read compatibility dylib override"):
        prebuilt_dylib_bytes(tmp_path / "missing.dylib")


def test_runtime_config_constants():
    assert DYLIB_NAME == "libIOSCompat.dylib"
    assert CONFIG_PLIST_NAME == "IOSCompatConfig.plist"
    assert MAIN_DYLIB_LOAD_PATH == "@executable_path/Frameworks/libIOSCompat.dylib"


def test_build_runtime_config_and_plist_roundtrip():
    raw = default_profile_dict()
    raw["ios"]["build"] = "21A329"
    raw["ios"]["kernelVersion"] = "23.0.0"
    profile, errors, _ = validate_profile_dict(raw)
    assert errors == []
    cfg = build_runtime_config(profile)
    assert cfg == {
        "Enabled": True,
        "SpoofDeviceInformation": True,
        "SpoofSystemVersion": True,
        "DeviceModel": "iPhone15,2",
        "DeviceMachine": "D73AP",
        "DeviceName": "iPhone 14 Pro",
        "IOSVersion": "17.0",
        "IOSBuild": "21A329",
        "IOSKernelVersion": "23.0.0",
        "Logging": False,
    }
    assert validate_runtime_config(cfg) == []

    cfg_log = build_runtime_config(profile, logging=True)
    assert cfg_log["Logging"] is True
    data = build_runtime_config_plist(profile, logging=True)
    assert detect_plist_format(data) == "binary"
    loaded, fmt = load_plist(data)
    assert fmt == "binary" and loaded == cfg_log

    raw2 = default_profile_dict()
    raw2["patches"]["spoofDeviceInformation"] = False
    raw2["patches"]["spoofSystemVersion"] = False
    profile2, errors, _ = validate_profile_dict(raw2)
    assert errors == []
    cfg2 = build_runtime_config(profile2)
    assert cfg2["SpoofDeviceInformation"] is False and cfg2["SpoofSystemVersion"] is False
    # Values still present, but validation does not require them when spoofing is off.
    assert validate_runtime_config({"Enabled": True, "SpoofDeviceInformation": False, "SpoofSystemVersion": False}) == []


def test_runtime_config_validation_rejects_bad_types_and_values():
    assert validate_runtime_config([]) == ["IOSCompatConfig.plist root is not a dictionary"]
    problems = validate_runtime_config(
        {
            "Enabled": "true",
            "Logging": 1,
            "DeviceModel": 5,
            "SpoofDeviceInformation": True,
            "SpoofSystemVersion": True,
            "IOSVersion": "17.x",
            "IOSBuild": "bad build!",
            "IOSKernelVersion": "23",
        }
    )
    joined = "\n".join(problems)
    for needle in ("Enabled must be a boolean", "Logging must be a boolean", "DeviceModel must be a string",
                   "DeviceMachine is empty", "DeviceName is empty",
                   "IOSVersion is missing or invalid", "IOSBuild is invalid", "IOSKernelVersion is invalid"):
        assert needle in joined
    # Missing optional fields are fine when spoof flags are off.
    assert validate_runtime_config({"Enabled": True}) == []
    # A valid full config passes.
    ok = {
        "Enabled": True,
        "SpoofDeviceInformation": True,
        "SpoofSystemVersion": True,
        "DeviceModel": "iPad13,4",
        "DeviceMachine": "D321AP",
        "DeviceName": "Test iPad",
        "IOSVersion": "16.6.1",
        "IOSBuild": "20G75",
        "IOSKernelVersion": "22.6.0",
        "Logging": True,
    }
    assert validate_runtime_config(ok) == []
    # Build strings may have a lowercase suffix letter.
    assert validate_runtime_config({**ok, "IOSBuild": "19H12a"}) == []


def test_dylib_load_path_for_bundles():
    from pathlib import Path

    app = Path("/work/Payload/Fixture.app")
    assert dylib_load_path_for(app / "Fixture", app) == MAIN_DYLIB_LOAD_PATH
    assert (
        dylib_load_path_for(app / "PlugIns/Widget.appex/Widget", app)
        == "@loader_path/../../Frameworks/libIOSCompat.dylib"
    )
    assert (
        dylib_load_path_for(app / "AppClips/Clip.app/Clip", app)
        == "@loader_path/../../Frameworks/libIOSCompat.dylib"
    )
    # Deeper nesting resolves with the correct number of parent segments.
    assert (
        dylib_load_path_for(app / "Watch/WatchApp.app/PlugIns/W.appex/W", app)
        == "@loader_path/../../../../Frameworks/libIOSCompat.dylib"
    )


def test_runtime_config_plist_helpers_accept_validator():
    """Guard against drift between generated plists and the validator."""
    raw = default_profile_dict()
    profile, errors, _ = validate_profile_dict(raw)
    assert errors == []
    data = build_runtime_config_plist(profile)
    obj, _ = load_plist(data)
    assert validate_runtime_config(obj) == []
    # Also ensure the plist module rejects non-plist data cleanly.
    with pytest.raises(Exception):
        load_plist(plist_bytes({})[:4])
