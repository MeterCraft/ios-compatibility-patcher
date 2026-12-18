"""End-to-end tests for patch_ipa(), validation and inspection."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import zipfile
from pathlib import Path

import pytest

from helpers import (
    bundle_plist,
    default_profile_dict,
    fixture_bytes,
    make_basic_ipa,
    make_fat,
    make_featured_ipa,
    plist_bytes,
    read_plist,
    run_cli,
    set_cryptid,
    thin_macho_bytes,
    write_ipa,
    zip_entries,
)
from iospatcher.config import validate_profile_dict
from iospatcher.errors import (
    EncryptedBinaryError,
    IpaFormatError,
    PatcherError,
    UnsupportedBinaryError,
)
from iospatcher.inspector import inspect_ipa
from iospatcher.macho import CPU_TYPE_ARM64, CPU_TYPE_X86_64, parse_macho
from iospatcher.patcher import patch_ipa
from iospatcher.runtime import (
    CONFIG_PLIST_NAME,
    DYLIB_NAME,
    MAIN_DYLIB_LOAD_PATH,
    build_runtime_config,
    dylib_load_path_for,
    prebuilt_dylib_bytes,
    validate_runtime_config,
)
from iospatcher.validation import validate_ipa

MAIN = "Payload/Fixture.app"
FIXTURE = f"{MAIN}/Fixture"
EXT = f"{MAIN}/PlugIns/Widget.appex"
CLIP = f"{MAIN}/AppClips/Clip.app"
WATCH = f"{MAIN}/Watch/WatchApp.app"
WATCH_EXT = f"{WATCH}/PlugIns/WatchExt.appex"


def make_profile(*, patches=None, ios=None, device=None, signing=None):
    raw = default_profile_dict()
    if patches:
        raw["patches"].update(patches)
    if ios:
        raw["ios"].update(ios)
    if device:
        raw["device"].update(device)
    if signing is not None:
        raw["signing"] = signing
    profile, errors, _warnings = validate_profile_dict(raw)
    assert errors == [], errors
    return profile


@pytest.fixture
def bundled_dylib():
    data, _origin = prebuilt_dylib_bytes()
    return data


def test_patch_basic_default_profile(tmp_path, bundled_dylib):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    out = tmp_path / "out" / "patched.ipa"
    report_path = tmp_path / "report.json"
    input_before = ipa.read_bytes()
    profile = make_profile()

    report = patch_ipa(ipa, out, profile, report_path=report_path)

    assert ipa.read_bytes() == input_before
    assert out.is_file()
    report_json = json.loads(report_path.read_text(encoding="utf-8"))
    assert report_json["operation"] == "patch"
    assert report["ok"] is True
    assert report["operation"] == "patch"
    assert report["tool"]["name"] == "iospatcher"
    assert report["input"]["sha256"] == hashlib.sha256(input_before).hexdigest()
    assert report["input"]["size"] == len(input_before)
    assert report["output"]["sha256"] == hashlib.sha256(out.read_bytes()).hexdigest()
    assert report["output"]["unsigned"] is True
    assert report["output"]["signing"] is None
    assert report["output"]["installable_on_stock_device"] is None
    assert report["effective_profile"]["device"]["model"] == "iPhone15,2"
    assert "password" not in report["effective_profile"]["signing"] or report["effective_profile"]["signing"].get("password") in (None, "***")

    rt = report["runtime"]
    assert rt["injection_enabled"] is True
    assert rt["main_load_path"] == MAIN_DYLIB_LOAD_PATH
    assert rt["dylib_sha256"] == hashlib.sha256(bundled_dylib).hexdigest()
    assert rt["dylib_archs"] == ["arm64"]
    assert rt["injected_executables"] == [FIXTURE]

    changes = report["changes"]
    assert sorted(changes["files_added"]) == sorted(
        [f"{MAIN}/Frameworks/{DYLIB_NAME}", f"{MAIN}/{CONFIG_PLIST_NAME}"]
    )
    assert sorted(changes["files_modified"]) == sorted([FIXTURE, f"{MAIN}/Info.plist"])
    assert len(changes["bundles"]) == 1
    main_b = changes["bundles"][0]
    assert main_b["kind"] == "main"
    assert main_b["info_plist"]["changed"] is True
    assert main_b["info_plist"]["changes"] == [
        {"key": "MinimumOSVersion", "action": "set", "before": "17.0", "after": "15.0"}
    ]
    assert main_b["runtime_config_installed"] is True
    assert main_b["loaded_into_executable"]["changed"] is True
    assert main_b["loaded_into_executable"]["slices"][0]["status"] == "added"
    assert main_b["loaded_into_executable"]["load_path"] == MAIN_DYLIB_LOAD_PATH

    val = report["validation"]
    assert val["valid"] is True
    assert val["structure_valid"] is True
    assert val["signature"]["state"] == "unsigned"
    assert val["installable_on_stock_device"] is None

    entries = zip_entries(out)
    info = read_plist(entries[f"{MAIN}/Info.plist"])
    assert info["MinimumOSVersion"] == "15.0"
    assert info["UnrelatedCustomKey"] == {"keep": ["me", 1, True], "nested": "unchanged"}
    assert info["UIRequiredDeviceCapabilities"] == ["arm64", "gps"]
    assert info["UISupportedDevices"] == ["iPhone15,2", "iPhone15,3"]
    assert entries[f"{MAIN}/Frameworks/{DYLIB_NAME}"] == bundled_dylib
    cfg = read_plist(entries[f"{MAIN}/{CONFIG_PLIST_NAME}"])
    assert cfg == {
        "Enabled": True,
        "SpoofDeviceInformation": True,
        "SpoofSystemVersion": True,
        "DeviceModel": "iPhone15,2",
        "DeviceMachine": "D73AP",
        "DeviceName": "iPhone 14 Pro",
        "IOSVersion": "17.0",
        "IOSBuild": "",
        "IOSKernelVersion": "",
        "Logging": False,
    }
    exe = entries[FIXTURE]
    sl = parse_macho(exe).slices[0]
    assert MAIN_DYLIB_LOAD_PATH in sl.dylib_paths()
    assert stat.S_IMODE((tmp_path / "out" / "patched.ipa").stat().st_mode) == 0o644

    # New entries have deterministic timestamps; no leftover work directories.
    with zipfile.ZipFile(out) as zf:
        for name in (f"{MAIN}/Frameworks/{DYLIB_NAME}", f"{MAIN}/{CONFIG_PLIST_NAME}"):
            assert zf.getinfo(name).date_time == (1980, 1, 1, 0, 0, 0)
    assert list((tmp_path / "out").iterdir()) == [out]

    # A second run from the same input yields byte-identical output.
    out2 = tmp_path / "out" / "patched2.ipa"
    patch_ipa(ipa, out2, profile)
    assert out2.read_bytes() == out.read_bytes()


def test_patch_featured_extensions_and_optional_metadata(tmp_path, bundled_dylib):
    ipa = make_featured_ipa(tmp_path, "featured.ipa")
    out = tmp_path / "patched.ipa"
    profile = make_profile(
        patches={
            "injectIntoExtensions": True,
            "relaxRequiredDeviceCapabilities": True,
            "removeSupportedDevices": True,
        },
        ios={"build": "21A329", "kernelVersion": "23.0.0"},
    )
    report = patch_ipa(ipa, out, profile, runtime_logging=True)
    entries = zip_entries(out)

    # iOS bundles patched; watchOS bundles untouched.
    for bundle in (MAIN, EXT, CLIP):
        info = read_plist(entries[f"{bundle}/Info.plist"])
        assert info["MinimumOSVersion"] == "15.0"
        assert f"{bundle}/{CONFIG_PLIST_NAME}" in entries
        cfg = read_plist(entries[f"{bundle}/{CONFIG_PLIST_NAME}"])
        assert cfg["Logging"] is True
        assert cfg["IOSBuild"] == "21A329"
        assert cfg["IOSKernelVersion"] == "23.0.0"
        assert validate_runtime_config(cfg) == []
    main_info = read_plist(entries[f"{MAIN}/Info.plist"])
    assert "UIRequiredDeviceCapabilities" not in main_info
    assert "UISupportedDevices" not in main_info
    assert main_info["UnrelatedCustomKey"]["keep"] == ["me", 1, True]

    watch_info = read_plist(entries[f"{WATCH}/Info.plist"])
    assert watch_info["MinimumOSVersion"] == "9.0"
    assert f"{WATCH}/{CONFIG_PLIST_NAME}" not in entries
    watch_ext_info = read_plist(entries[f"{WATCH_EXT}/Info.plist"])
    assert watch_ext_info["MinimumOSVersion"] == "9.0"
    assert entries[f"{WATCH}/WatchApp"] == fixture_bytes("FixtureExt")
    assert entries[f"{WATCH_EXT}/WatchExt"] == fixture_bytes("FixtureExt")
    assert entries[f"{MAIN}/Frameworks/Some.framework/Some"] == fixture_bytes("FixtureExt")

    load_main = MAIN_DYLIB_LOAD_PATH
    load_nested = "@loader_path/../../Frameworks/libIOSCompat.dylib"
    expected_loads = {FIXTURE: load_main, f"{EXT}/Widget": load_nested, f"{CLIP}/Clip": load_nested}
    for rel, load in expected_loads.items():
        sl = parse_macho(entries[rel]).slices[0]
        assert load in sl.dylib_paths(), rel

    rt = report["runtime"]
    assert sorted(rt["injected_executables"]) == sorted(expected_loads)

    bmap = {b["bundle"]: b for b in report["changes"]["bundles"]}
    assert bmap[WATCH]["loaded_into_executable"] is None
    assert bmap[WATCH_EXT]["loaded_into_executable"] is None
    assert bmap[WATCH]["info_plist"]["changed"] is False
    assert bmap[EXT]["loaded_into_executable"]["load_path"] == load_nested
    assert bmap[CLIP]["loaded_into_executable"]["load_path"] == load_nested
    assert sorted(report["changes"]["files_added"]) == sorted(
        [
            f"{MAIN}/Frameworks/{DYLIB_NAME}",
            f"{MAIN}/{CONFIG_PLIST_NAME}",
            f"{EXT}/{CONFIG_PLIST_NAME}",
            f"{CLIP}/{CONFIG_PLIST_NAME}",
        ]
    )
    assert WATCH not in "\n".join(report["warnings"])

    # Validation and inspection agree the wiring is complete.
    val = validate_ipa(out)
    assert val["valid"] is True and val["structure_valid"] is True
    info = inspect_ipa(out)
    compat = info["compatibility_layer"]
    assert compat["dylib_present"] is True
    assert sorted(compat["injected_bundles"]) == sorted([MAIN, EXT, CLIP])
    for bundle in (MAIN, EXT, CLIP):
        assert compat["configs"][bundle]["valid"] is True
        assert compat["configs"][bundle]["executable_links_dylib"] is True
    # Watch bundles keep platform watchOS.
    walks = {b["path"]: b for b in info["bundles"]}
    assert walks[WATCH]["platform"] == "watchOS"


def test_default_profile_does_not_inject_extensions(tmp_path):
    ipa = make_featured_ipa(tmp_path, "featured.ipa")
    out = tmp_path / "patched.ipa"
    report = patch_ipa(ipa, out, make_profile())
    entries = zip_entries(out)
    assert any("were NOT injected" in w and "injectIntoExtensions=true" in w for w in report["warnings"])
    assert report["runtime"]["injected_executables"] == [FIXTURE]
    for exe in (f"{EXT}/Widget", f"{CLIP}/Clip"):
        assert entries[exe] == fixture_bytes("FixtureExt")
        assert DYLIB_NAME not in "\n".join(parse_macho(entries[exe]).slices[0].dylib_paths())
    for bundle in (EXT, CLIP):
        assert f"{bundle}/{CONFIG_PLIST_NAME}" not in entries
        assert read_plist(entries[f"{bundle}/Info.plist"])["MinimumOSVersion"] == "15.0"
    assert entries[f"{WATCH}/WatchApp"] == fixture_bytes("FixtureExt")
    assert validate_ipa(out)["valid"] is True


def test_repatching_patched_ipa_is_idempotent(tmp_path):
    ipa = make_featured_ipa(tmp_path, "featured.ipa")
    profile = make_profile()
    first = tmp_path / "first.ipa"
    second = tmp_path / "second.ipa"
    patch_ipa(ipa, first, profile)
    report = patch_ipa(first, second, profile)
    assert first.read_bytes() == second.read_bytes()
    assert report["changes"]["files_added"] == []
    assert report["changes"]["files_modified"] == []
    assert report["runtime"]["injected_executables"] == []
    main_b = next(b for b in report["changes"]["bundles"] if b["kind"] == "main")
    assert main_b["info_plist"]["changed"] is False
    assert main_b["loaded_into_executable"]["changed"] is False
    assert main_b["loaded_into_executable"]["slices"][0]["status"] == "already_present"


def test_disable_injection_variants(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")

    # Spoof flags off, injection on -> skipped with warning.
    out = tmp_path / "no-spoof.ipa"
    profile = make_profile(patches={"spoofDeviceInformation": False, "spoofSystemVersion": False})
    report = patch_ipa(ipa, out, profile)
    assert report["runtime"]["injection_enabled"] is False
    assert any("skipping compatibility-layer injection" in w for w in report["warnings"])
    entries = zip_entries(out)
    assert f"{MAIN}/Frameworks/{DYLIB_NAME}" not in entries
    assert entries[FIXTURE] == fixture_bytes("FixtureApp")
    assert DYLIB_NAME not in "\n".join(parse_macho(entries[FIXTURE]).slices[0].dylib_paths())
    assert read_plist(entries[f"{MAIN}/Info.plist"])["MinimumOSVersion"] == "15.0"
    assert report["changes"]["files_added"] == []

    # Injection flag off, spoof flags on -> no runtime, warning.
    out2 = tmp_path / "no-inject.ipa"
    profile = make_profile(patches={"injectCompatibilityLayer": False})
    report = patch_ipa(ipa, out2, profile)
    assert report["runtime"]["injection_enabled"] is False
    assert any("no runtime spoofing will be installed" in w for w in report["warnings"])
    assert read_plist(zip_entries(out2)[f"{MAIN}/Info.plist"])["MinimumOSVersion"] == "15.0"

    # All patch flags off -> nothing changes.
    out3 = tmp_path / "noop.ipa"
    profile = make_profile(
        patches={
            "minimumOSVersion": False,
            "injectCompatibilityLayer": False,
            "spoofDeviceInformation": False,
            "spoofSystemVersion": False,
        }
    )
    report = patch_ipa(ipa, out3, profile)
    assert report["changes"]["files_added"] == []
    assert report["changes"]["files_modified"] == []
    assert report["runtime"]["injection_enabled"] is False
    entries3 = zip_entries(out3)
    assert entries3[f"{MAIN}/Info.plist"] == zip_entries(ipa)[f"{MAIN}/Info.plist"]
    assert entries3[FIXTURE] == fixture_bytes("FixtureApp")


def test_minimum_version_only_false_keeps_plist_but_injects(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    out = tmp_path / "patched.ipa"
    profile = make_profile(patches={"minimumOSVersion": False})
    report = patch_ipa(ipa, out, profile)
    entries = zip_entries(out)
    assert entries[f"{MAIN}/Info.plist"] == zip_entries(ipa)[f"{MAIN}/Info.plist"]
    assert report["changes"]["bundles"][0]["info_plist"]["changed"] is False
    assert MAIN_DYLIB_LOAD_PATH in parse_macho(entries[FIXTURE]).slices[0].dylib_paths()
    assert report["changes"]["files_modified"] == [FIXTURE]


def test_encrypted_main_binary_is_rejected(tmp_path):
    enc = set_cryptid(fixture_bytes("FixtureApp"), 1)
    ipa = make_basic_ipa(tmp_path, "encrypted.ipa", exe_bytes=enc)
    out = tmp_path / "out.ipa"
    with pytest.raises(EncryptedBinaryError, match="FairPlay-encrypted"):
        patch_ipa(ipa, out, make_profile())
    assert not out.exists()
    assert list(tmp_path.glob(".iospatcher-work-*")) == []


def test_unsupported_arch_behaviour(tmp_path):
    x86 = thin_macho_bytes(CPU_TYPE_X86_64, 3, size=8192)
    ipa = make_basic_ipa(tmp_path, "x86.ipa", exe_bytes=x86)
    out = tmp_path / "out.ipa"
    with pytest.raises(UnsupportedBinaryError, match="no supported slice"):
        patch_ipa(ipa, out, make_profile())
    assert not out.exists()

    profile = make_profile(
        patches={
            "injectCompatibilityLayer": False,
            "spoofDeviceInformation": False,
            "spoofSystemVersion": False,
        }
    )
    report = patch_ipa(ipa, out, profile)
    assert any("no arm64/arm64e slice" in w for w in report["warnings"])
    assert read_plist(zip_entries(out)[f"{MAIN}/Info.plist"])["MinimumOSVersion"] == "15.0"


def test_fat_binary_patches_supported_slice_with_warning(tmp_path):
    arm = fixture_bytes("FixtureApp")
    x86 = thin_macho_bytes(CPU_TYPE_X86_64, 3, size=8192)
    fat = make_fat([(CPU_TYPE_ARM64, 0, arm), (CPU_TYPE_X86_64, 3, x86)])
    ipa = make_basic_ipa(tmp_path, "fat.ipa", exe_bytes=fat)
    out = tmp_path / "out.ipa"
    report = patch_ipa(ipa, out, make_profile())
    assert any("x86_64 slice was left unpatched" in w for w in report["warnings"])
    exe = zip_entries(out)[FIXTURE]
    macho = parse_macho(exe)
    assert macho.archs == ["arm64", "x86_64"]
    assert MAIN_DYLIB_LOAD_PATH in macho.slices[0].dylib_paths()
    assert macho.slices[1].dylib_paths() == []
    assert len(exe) == len(fat)
    assert validate_ipa(out)["structure_valid"] is True


def test_minos_newer_binary_warning(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    out = tmp_path / "out.ipa"
    profile = make_profile(ios={"minimumVersion": "12.0"})
    report = patch_ipa(ipa, out, profile)
    assert any("Mach-O minimum OS (15.0) is newer than the patched MinimumOSVersion (12.0)" in w for w in report["warnings"])
    # No warning when the target equals the binary minos.
    report2 = patch_ipa(ipa, tmp_path / "out2.ipa", make_profile(ios={"minimumVersion": "15.0"}))
    assert not any("Mach-O minimum OS" in w for w in report2["warnings"])


def test_output_guards_and_atomicity(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    before = ipa.read_bytes()
    profile = make_profile()

    with pytest.raises(PatcherError, match="refusing to overwrite the input IPA"):
        patch_ipa(ipa, ipa, profile)
    assert ipa.read_bytes() == before

    # Symlink or differently spelled path that resolves to the input is also refused.
    alias = tmp_path / "alias.ipa"
    alias.symlink_to(ipa)
    with pytest.raises(PatcherError, match="refusing to overwrite the input IPA"):
        patch_ipa(ipa, alias, profile)

    out = tmp_path / "out.ipa"
    out.write_bytes(b"previous output")
    with pytest.raises(PatcherError, match="already exists"):
        patch_ipa(ipa, out, profile)
    assert out.read_bytes() == b"previous output"

    patch_ipa(ipa, out, profile, force=True)
    assert out.read_bytes() != b"previous output"
    assert validate_ipa(out)["valid"] is True

    with pytest.raises(PatcherError, match="output path is a directory"):
        patch_ipa(ipa, tmp_path, profile)
    with pytest.raises(IpaFormatError, match="input IPA not found"):
        patch_ipa(tmp_path / "missing.ipa", tmp_path / "x.ipa", profile)
    assert ipa.read_bytes() == before
    assert list(tmp_path.glob(".iospatcher-*")) == []


def test_existing_different_dylib_refused(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    first = tmp_path / "first.ipa"
    patch_ipa(ipa, first, make_profile())
    entries = zip_entries(first)
    entries[f"{MAIN}/Frameworks/{DYLIB_NAME}"] = b"different dylib content"
    tampered = tmp_path / "tampered.ipa"
    write_ipa(tampered, list(entries.items()))
    out = tmp_path / "out.ipa"
    with pytest.raises(PatcherError, match="already exists with different content"):
        patch_ipa(tampered, out, make_profile())
    assert not out.exists()


def test_invalid_ipas_are_rejected(tmp_path):
    out = tmp_path / "out.ipa"
    profile = make_profile()

    # malformed Info.plist in main bundle
    good_ipa = make_basic_ipa(tmp_path, "good.ipa")
    bad_entries = zip_entries(good_ipa)
    bad_entries[f"{MAIN}/Info.plist"] = b"bplist00garbage"
    bad_plist = tmp_path / "badplist.ipa"
    write_ipa(bad_plist, list(bad_entries.items()))
    with pytest.raises(IpaFormatError, match="main app bundle is incomplete"):
        patch_ipa(bad_plist, out, profile)

    # missing Payload directory
    nopayload = tmp_path / "nopayload.ipa"
    write_ipa(nopayload, [("Other/file.txt", b"x")])
    with pytest.raises(IpaFormatError, match="Payload"):
        patch_ipa(nopayload, out, profile)

    # watchOS main app is unsupported
    watch_ipa = make_basic_ipa(
        tmp_path,
        "watch.ipa",
        info_overrides={"CFBundleSupportedPlatforms": ["WatchOS"], "DTPlatformName": "watchos"},
    )
    with pytest.raises(UnsupportedBinaryError, match="not an iOS app"):
        patch_ipa(watch_ipa, out, profile)

    # main executable missing
    noexe = make_basic_ipa(tmp_path, "noexe.ipa", include_executable=False)
    with pytest.raises(IpaFormatError, match="main app bundle is incomplete"):
        patch_ipa(noexe, out, profile)
    assert not out.exists()


def test_validate_detects_tampering_and_wiring_errors(tmp_path):
    ipa = make_featured_ipa(tmp_path, "featured.ipa")
    patched = tmp_path / "patched.ipa"
    patch_ipa(ipa, patched, make_profile(patches={"injectIntoExtensions": True}))
    entries = zip_entries(patched)

    # Config present but executable does not link the dylib.
    broken = dict(entries)
    bad_exe = bytearray(fixture_bytes("FixtureExt"))
    broken[f"{EXT}/Widget"] = bytes(bad_exe)
    broken_ipa = tmp_path / "broken-wiring.ipa"
    write_ipa(broken_ipa, list(broken.items()))
    val = validate_ipa(broken_ipa)
    assert val["valid"] is False
    assert val["structure_valid"] is False
    assert any("no LC_LOAD_DYLIB" in e for e in val["errors"])

    # Dylib missing although configs exist.
    nodl = dict(entries)
    del nodl[f"{MAIN}/Frameworks/{DYLIB_NAME}"]
    nodl_ipa = tmp_path / "no-dylib.ipa"
    write_ipa(nodl_ipa, list(nodl.items()))
    val2 = validate_ipa(nodl_ipa)
    assert val2["valid"] is False
    assert any("is missing" in e for e in val2["errors"])

    # Invalid runtime config plist.
    badcfg = dict(entries)
    cfg = read_plist(badcfg[f"{MAIN}/{CONFIG_PLIST_NAME}"])
    cfg["IOSVersion"] = "not-a-version"
    badcfg[f"{MAIN}/{CONFIG_PLIST_NAME}"] = plist_bytes(cfg, "xml")
    badcfg_ipa = tmp_path / "bad-cfg.ipa"
    write_ipa(badcfg_ipa, list(badcfg.items()))
    val3 = validate_ipa(badcfg_ipa)
    assert val3["valid"] is False
    assert any("IOSVersion" in e for e in val3["errors"])

    # Encrypted main binary is a blocking validation error.
    enc = make_basic_ipa(tmp_path, "enc.ipa", exe_bytes=set_cryptid(fixture_bytes("FixtureApp")))
    val4 = validate_ipa(enc)
    assert val4["valid"] is False
    assert val4["structure_valid"] is False
    assert any("FairPlay-encrypted" in e for e in val4["errors"])

    # Not an IPA at all.
    notzip = tmp_path / "junk.ipa"
    notzip.write_bytes(b"junk")
    val5 = validate_ipa(notzip)
    assert val5["valid"] is False and val5["errors"]


def test_runtime_config_and_load_paths():
    profile = make_profile(ios={"build": "21A329", "kernelVersion": "23.0.0"})
    cfg = build_runtime_config(profile, logging=False)
    assert cfg["DeviceModel"] == "iPhone15,2"
    assert validate_runtime_config(cfg) == []
    assert "IOSCompatConfig.plist" == CONFIG_PLIST_NAME

    assert validate_runtime_config({"Enabled": True, "SpoofDeviceInformation": True}) != []
    assert any("DeviceModel" in p for p in validate_runtime_config({"SpoofDeviceInformation": True, "DeviceMachine": "D73AP", "DeviceName": "x"}))
    assert any("DeviceName" in p for p in validate_runtime_config({"SpoofDeviceInformation": True, "DeviceModel": "iPhone15,2", "DeviceMachine": "D73AP"}))
    assert any("Enabled" in p for p in validate_runtime_config({"Enabled": "yes"}))
    assert any("Logging" in p for p in validate_runtime_config({"Logging": 1}))
    assert any("DeviceModel" in p for p in validate_runtime_config({"DeviceModel": 5}))
    assert any("IOSVersion" in p for p in validate_runtime_config({"SpoofSystemVersion": True}))
    assert validate_runtime_config({"SpoofSystemVersion": True, "IOSVersion": "16.6.1"}) == []
    assert any("IOSBuild" in p for p in validate_runtime_config({"SpoofSystemVersion": True, "IOSVersion": "16.6.1", "IOSBuild": "bad"}))
    assert any("IOSKernelVersion" in p for p in validate_runtime_config({"SpoofSystemVersion": True, "IOSVersion": "16.6.1", "IOSKernelVersion": "23"}))
    assert validate_runtime_config({"SpoofSystemVersion": True, "IOSVersion": "16.6.1", "IOSBuild": "20G75", "IOSKernelVersion": "22.6.0"}) == []
    assert validate_runtime_config([]) == ["IOSCompatConfig.plist root is not a dictionary"]
    # Spoof flags off: values are not required.
    assert validate_runtime_config({"Enabled": True, "SpoofDeviceInformation": False, "SpoofSystemVersion": False}) == []

    main_app = Path("/tmp/App/Fixture.app")
    assert dylib_load_path_for(main_app / "Fixture", main_app) == MAIN_DYLIB_LOAD_PATH
    assert (
        dylib_load_path_for(main_app / "PlugIns/Widget.appex/Widget", main_app)
        == "@loader_path/../../Frameworks/libIOSCompat.dylib"
    )
    assert (
        dylib_load_path_for(main_app / "AppClips/Clip.app/Clip", main_app)
        == "@loader_path/../../Frameworks/libIOSCompat.dylib"
    )


def test_patch_cli_json_and_report(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    out = tmp_path / "patched.ipa"
    profile = tmp_path / "profile.json"
    profile.write_text(json.dumps(default_profile_dict()), encoding="utf-8")
    report_path = tmp_path / "report.json"
    res = run_cli(
        "patch", str(ipa), "--output", str(out), "--config", str(profile),
        "--report", str(report_path), "--json", "-v",
    )
    assert res.returncode == 0, res.stderr
    payload = json.loads(res.stdout)
    assert payload["ok"] is True
    assert payload["output"]["path"] == str(out)
    assert out.is_file()
    assert json.loads(report_path.read_text(encoding="utf-8"))["output"]["sha256"] == payload["output"]["sha256"]
    assert res.stderr == ""  # --json implies quiet; stdout stays pure JSON
    assert not res.stdout.startswith(" ")

    # Warnings still go to stderr in --json mode while stdout remains pure JSON.
    featured = make_featured_ipa(tmp_path, "featured.ipa")
    out_w = tmp_path / "patched-warn.ipa"
    res_w = run_cli(
        "patch", str(featured), "--output", str(out_w), "--config", str(profile), "--json",
    )
    assert res_w.returncode == 0, res_w.stderr
    payload_w = json.loads(res_w.stdout)
    assert payload_w["ok"] is True
    assert "were NOT injected" in res_w.stderr
    assert payload_w["warnings"]

    # Human mode prints a summary.
    out2 = tmp_path / "patched2.ipa"
    res2 = run_cli("patch", str(ipa), "-o", str(out2), "-c", str(profile))
    assert res2.returncode == 0, res2.stderr
    assert "Patched IPA:" in res2.stdout
    assert "Installed on a stock iPhone? NO" in res2.stdout
    assert "Signing: NOT SIGNED" in res2.stdout
