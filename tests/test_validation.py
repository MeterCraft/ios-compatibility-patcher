"""Tests for IPA validation and inspection."""

from __future__ import annotations

import json
import os
import plistlib
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from helpers import (
    bundle_plist,
    default_profile_dict,
    fixture_bytes,
    make_basic_ipa,
    make_featured_ipa,
    plist_bytes,
    read_plist,
    run_cli,
    set_cryptid,
    write_ipa,
    zip_entries,
)
from iospatcher.config import validate_profile_dict
from iospatcher.errors import IpaFormatError
from iospatcher.inspector import format_inspection, inspect_ipa, inspect_workspace
from iospatcher.patcher import patch_ipa
from iospatcher.validation import format_validation, validate_ipa

MAIN = "Payload/Fixture.app"
FIXTURE = f"{MAIN}/Fixture"
DYLIB = f"{MAIN}/Frameworks/libIOSCompat.dylib"
CFG = f"{MAIN}/IOSCompatConfig.plist"


def find_rcodesign() -> str | None:
    cand = os.environ.get("IOSPATCHER_RCODESIGN") or shutil.which("rcodesign")
    if cand and Path(cand).is_file() and os.access(cand, os.X_OK):
        return cand
    return None


requires_rcodesign = pytest.mark.skipif(find_rcodesign() is None, reason="rcodesign not available")


def make_profile(**signing):
    raw = default_profile_dict()
    if signing:
        raw["signing"] = signing
    profile, errors, _ = validate_profile_dict(raw)
    assert errors == [], errors
    return profile


def rewrite_ipa(src: Path, dst: Path, transform) -> Path:
    entries = zip_entries(src)
    transform(entries)
    return write_ipa(dst, list(entries.items()))


# ---------------------------------------------------------------------------
# inspect
# ---------------------------------------------------------------------------


def test_inspect_unpatched_ipa(tmp_path):
    ipa = make_featured_ipa(tmp_path, "featured.ipa")
    info = inspect_ipa(ipa)
    assert info["ipa"]["path"] == str(ipa)
    assert info["ipa"]["entries"] == len(zip_entries(ipa))
    app = info["app"]
    assert app["path"] == MAIN
    assert app["bundle_identifier"] == "com.example.fixture"
    assert app["version"] == "1.2.3" and app["build"] == "42"
    assert app["platform"] == "iOS"
    assert app["minimum_os_version"] == "17.0"
    assert app["required_device_capabilities"] == ["arm64", "gps"]
    assert app["supported_devices"] == ["iPhone15,2", "iPhone15,3"]

    roles = {b["path"]: b for b in info["binaries"]}
    assert roles[FIXTURE]["role"] == "main"
    assert roles[FIXTURE]["macho"]["archs"] == ["arm64"]
    assert roles[FIXTURE]["signatures"][0]["present"] is False
    assert roles[f"{MAIN}/PlugIns/Widget.appex/Widget"]["role"] == "extension"
    assert roles[f"{MAIN}/AppClips/Clip.app/Clip"]["role"] == "appclip"
    assert roles[f"{MAIN}/Frameworks/Some.framework/Some"]["role"] == "framework"

    compat = info["compatibility_layer"]
    assert compat["dylib_present"] is False
    assert compat["injected_bundles"] == [] and compat["configs"] == {}
    assert info["signature"]["state"] == "unsigned"
    assert info["errors"] == []
    assert info["provisioning_profile"] is None

    text = format_inspection(info)
    assert "App bundle: Payload/Fixture.app" in text
    assert "Info.plist MinimumOSVersion: 17.0" in text
    assert "Code signature: unsigned" in text
    assert "Compatibility layer:" in text
    assert "Provisioning profile: none embedded" in text


def test_inspect_patched_ipa_reports_compatibility_layer(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    patched = tmp_path / "patched.ipa"
    patch_ipa(ipa, patched, make_profile())
    info = inspect_ipa(patched)
    compat = info["compatibility_layer"]
    assert compat["dylib_present"] is True
    assert compat["dylib_path"] == DYLIB
    assert compat["injected_bundles"] == [MAIN]
    cfg = compat["configs"][MAIN]
    assert cfg["valid"] is True and cfg["problems"] == []
    assert cfg["executable_links_dylib"] is True
    assert cfg["config"]["DeviceModel"] == "iPhone15,2"
    assert cfg["config"]["IOSVersion"] == "17.0"
    assert info["app"]["minimum_os_version"] == "15.0"
    assert FIXTURE in [b["path"] for b in info["binaries"]]
    assert info["errors"] == []
    text = format_inspection(info)
    assert "spoof device=yes (iPhone15,2/D73AP)" in text
    assert "links dylib=yes" in text


def test_inspect_warnings_for_extension_problems_and_platform(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    # Add an extension with broken/missing pieces and an encrypted framework.
    entries = zip_entries(ipa)
    entries[f"{MAIN}/PlugIns/NoPlist.appex/NoPlist"] = fixture_bytes("FixtureExt")
    entries[f"{MAIN}/PlugIns/BadPlist.appex/Info.plist"] = b"not a plist"
    entries[f"{MAIN}/PlugIns/BadPlist.appex/BadPlist"] = fixture_bytes("FixtureExt")
    broken = tmp_path / "broken.ipa"
    write_ipa(broken, list(entries.items()))
    info = inspect_ipa(broken)
    assert info["errors"] == []
    joined = "\n".join(info["warnings"])
    assert "NoPlist.appex" in joined and "missing Info.plist" in joined
    assert "BadPlist.appex" in joined and "cannot parse Info.plist" in joined


def test_inspect_main_platform_not_ios_is_error(tmp_path):
    ipa = make_basic_ipa(
        tmp_path,
        "watch.ipa",
        info_overrides={"CFBundleSupportedPlatforms": ["WatchOS"], "DTPlatformName": "watchos"},
    )
    info = inspect_ipa(ipa)
    assert info["app"]["platform"] == "watchOS"
    assert any("only supports iPhoneOS" in e for e in info["errors"])
    assert validate_ipa(ipa)["valid"] is False


def test_inspect_main_executable_parse_error(tmp_path):
    ipa = make_basic_ipa(tmp_path, "junkexe.ipa", exe_bytes=b"not a mach-o binary at all" * 4)
    info = inspect_ipa(ipa)
    main_entry = next(b for b in info["binaries"] if b["role"] == "main")
    assert "error" in main_entry
    assert any(FIXTURE in e for e in info["errors"])
    val = validate_ipa(ipa)
    assert val["valid"] is False and val["structure_valid"] is False
    assert "Validation: FAILED" in format_validation(val)


def test_inspect_minos_newer_and_uid_family_warnings(tmp_path):
    ipa = make_basic_ipa(
        tmp_path,
        "warn.ipa",
        info_overrides={"MinimumOSVersion": "12.0", "UIDeviceFamily": [2]},
    )
    info = inspect_ipa(ipa)
    joined = "\n".join(info["warnings"])
    assert "Mach-O minos 15.0 is newer than Info.plist MinimumOSVersion 12.0" in joined
    assert "does not include iPhone (1)" in joined
    assert info["errors"] == []


def test_inspect_encrypted_and_missing_minimum_version(tmp_path):
    enc = make_basic_ipa(
        tmp_path,
        "enc.ipa",
        exe_bytes=set_cryptid(fixture_bytes("FixtureApp")),
        info={
            **bundle_plist(),
        },
    )
    info = inspect_ipa(enc)
    joined = "\n".join(info["warnings"])
    assert "FairPlay-encrypted binary" in joined
    assert info["binaries"][0]["encrypted"] is True

    # Remove MinimumOSVersion from the plist -> warning, not a hard error.
    entries = zip_entries(enc)
    pl = read_plist(entries[f"{MAIN}/Info.plist"])
    del pl["MinimumOSVersion"]
    entries[f"{MAIN}/Info.plist"] = plist_bytes(pl)
    no_min = tmp_path / "nomin.ipa"
    write_ipa(no_min, list(entries.items()))
    info2 = inspect_ipa(no_min)
    assert any("MinimumOSVersion is missing" in w for w in info2["warnings"])


def test_inspect_bad_info_plist_version_is_error(tmp_path):
    ipa = make_basic_ipa(tmp_path, "badver.ipa", info_overrides={"MinimumOSVersion": "not-a-version"})
    info = inspect_ipa(ipa)
    assert any("MinimumOSVersion" in e for e in info["errors"])


def test_inspect_compatibility_config_errors(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    patched = tmp_path / "patched.ipa"
    patch_ipa(ipa, patched, make_profile())

    # Config present, executable does not link the dylib (and no dylib present).
    def break_it(entries):
        entries[CFG] = plist_bytes({"Enabled": True, "SpoofDeviceInformation": True, "SpoofSystemVersion": True, "DeviceModel": "iPhone15,2", "DeviceMachine": "D73AP", "DeviceName": "X", "IOSVersion": "17.0", "IOSBuild": "", "IOSKernelVersion": "", "Logging": False}, "xml")
        entries[FIXTURE] = fixture_bytes("FixtureApp")
        del entries[DYLIB]

    broken = rewrite_ipa(patched, tmp_path / "broken.ipa", break_it)
    val = validate_ipa(broken)
    assert val["valid"] is False and val["structure_valid"] is False
    joined = "\n".join(val["errors"])
    assert "no LC_LOAD_DYLIB for libIOSCompat.dylib" in joined
    assert "compatibility config present but" in joined and "is missing" in joined

    # Dylib present without any config -> inspect warning, validation still valid structurally.
    def only_dylib(entries):
        del entries[CFG]

    lonely = rewrite_ipa(patched, tmp_path / "lonely.ipa", only_dylib)
    info = inspect_ipa(lonely)
    assert any("was found in the main app" in w for w in info["warnings"])
    assert validate_ipa(lonely)["structure_valid"] is True


def test_inspect_unreadable_config_plist(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    patched = tmp_path / "patched.ipa"
    patch_ipa(ipa, patched, make_profile())

    def corrupt(entries):
        entries[CFG] = b"not a plist"

    broken = rewrite_ipa(patched, tmp_path / "corrupt.ipa", corrupt)
    info = inspect_ipa(broken)
    assert info["compatibility_layer"]["configs"][MAIN]["valid"] is False
    assert any("IOSCompatConfig.plist" in e for e in info["errors"])


def test_inspect_missing_file_raises(tmp_path):
    with pytest.raises(IpaFormatError, match="not found"):
        inspect_ipa(tmp_path / "missing.ipa")
    # validate_ipa reports I/O and archive problems as errors instead of raising.
    val = validate_ipa(tmp_path / "missing.ipa")
    assert val["valid"] is False and val["structure_valid"] is False
    assert any("cannot read file" in e for e in val["errors"])


# ---------------------------------------------------------------------------
# validate
# ---------------------------------------------------------------------------


def test_validate_unsigned_ipa_is_structurally_valid_but_warns(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    val = validate_ipa(ipa)
    assert val["valid"] is True
    assert val["structure_valid"] is True
    assert val["signature_errors"] == []
    assert val["signature"]["state"] == "unsigned"
    assert val["signature_status"] == "unsigned"
    assert val["installable_on_stock_device"] is None
    assert "Not determined" in val["installable_note"]
    assert any("not signed" in w and "NOT installable" in w for w in val["warnings"])
    assert val["sha256"] and val["size"] == ipa.stat().st_size
    assert "Provisioning profile" not in "\n".join(val["errors"])

    text = format_validation(val)
    assert "Validation: PASSED" in text
    assert "Installable on stock device: NOT DETERMINED" in text
    assert "not signed" in text


def test_validate_encrypted_binary_is_blocking(tmp_path):
    ipa = make_basic_ipa(
        tmp_path, "enc.ipa", exe_bytes=set_cryptid(fixture_bytes("FixtureApp"))
    )
    val = validate_ipa(ipa)
    assert val["valid"] is False
    assert val["structure_valid"] is False
    assert any("FairPlay-encrypted" in e for e in val["errors"])
    assert val["signature_errors"] == []


def test_validate_corrupt_archive_and_crc(tmp_path):
    junk = tmp_path / "junk.ipa"
    junk.write_bytes(b"junk")
    val = validate_ipa(junk)
    assert val["valid"] is False and val["errors"]
    assert "Validation: FAILED" in format_validation(val)

    # CRC corruption is caught when verify_crc is on.
    stored = make_basic_ipa(tmp_path, "stored.ipa", compress=0)  # ZIP_STORED
    data = bytearray(stored.read_bytes())
    pos = data.find(b"bplist00")
    assert pos > 0
    data[pos + 12] ^= 0xFF
    corrupt = tmp_path / "corrupt-crc.ipa"
    corrupt.write_bytes(bytes(data))
    val2 = validate_ipa(corrupt, verify_crc=True)
    assert val2["valid"] is False
    assert any("CRC" in e or "integrity" in e or "failed" in e for e in val2["errors"])


def test_validate_missing_main_info_plist(tmp_path):
    ipa = make_basic_ipa(tmp_path, "noinfo.ipa", include_info=False)
    val = validate_ipa(ipa)
    assert val["valid"] is False and val["structure_valid"] is False
    assert any("Info.plist" in e for e in val["errors"])


# ---------------------------------------------------------------------------
# signed artefacts (rcodesign)
# ---------------------------------------------------------------------------


@requires_rcodesign
def test_validate_adhoc_signed_patch_passes(tmp_path):
    rc = find_rcodesign()
    assert rc is not None
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    patched = tmp_path / "patched.ipa"
    profile = make_profile(tool="rcodesign", binary=rc)
    patch_ipa(ipa, patched, profile)
    val = validate_ipa(patched)
    assert val["valid"] is True, val["errors"]
    assert val["structure_valid"] is True
    assert val["signature"]["state"] == "ad-hoc"
    assert val["signature_status"] == "ad-hoc"
    assert val["signature_errors"] == []
    assert val["resource_seal"]["all_match"] is True
    assert any("ad-hoc signed" in w and "NOT installable" in w for w in val["warnings"])
    assert all(sig["valid"] for b in val["binaries"] if b["role"] == "main" for sig in b["signatures"])
    text = format_validation(val)
    assert "Validation: PASSED" in text
    assert "Code signature: ad-hoc" in text
    assert "NOT DETERMINED" in text


@requires_rcodesign
def test_validate_detects_stale_signature_after_plist_change(tmp_path):
    rc = find_rcodesign()
    assert rc is not None
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    signed = tmp_path / "signed.ipa"
    patch_ipa(ipa, signed, make_profile(tool="rcodesign", binary=rc))

    def tamper(entries):
        pl = read_plist(entries[f"{MAIN}/Info.plist"])
        pl["CFBundleDisplayName"] = "Tampered"
        entries[f"{MAIN}/Info.plist"] = plist_bytes(pl)

    stale = rewrite_ipa(signed, tmp_path / "stale.ipa", tamper)
    val = validate_ipa(stale)
    assert val["valid"] is False
    assert val["structure_valid"] is True
    assert val["signature_pending"] is True
    assert val["signature_status"] == "invalid"
    assert val["signature_errors"]
    joined = "\n".join(val["signature_errors"])
    assert "stale or invalid" in joined or "does not match" in joined
    assert val["signature_hint"]
    assert val["installable_on_stock_device"] is None

    text = format_validation(val)
    assert "Validation: SIGNATURE PENDING" in text
    assert "re-sign before installing" in text


@requires_rcodesign
def test_validate_detects_tampered_dylib_and_binary(tmp_path):
    rc = find_rcodesign()
    assert rc is not None
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    signed = tmp_path / "signed.ipa"
    patch_ipa(ipa, signed, make_profile(tool="rcodesign", binary=rc))

    def tamper_dylib(entries):
        data = bytearray(entries[DYLIB])
        data[-1] ^= 0xFF
        entries[DYLIB] = bytes(data)

    bad_dylib = rewrite_ipa(signed, tmp_path / "bad-dylib.ipa", tamper_dylib)
    val = validate_ipa(bad_dylib)
    assert val["valid"] is False and val["structure_valid"] is True
    assert any("Frameworks/libIOSCompat.dylib" in e and "sealed resource hash" in e for e in val["signature_errors"])

    def tamper_exe(entries):
        data = bytearray(entries[FIXTURE])
        data[0x1800] ^= 0xFF
        entries[FIXTURE] = bytes(data)

    bad_exe = rewrite_ipa(signed, tmp_path / "bad-exe.ipa", tamper_exe)
    val2 = validate_ipa(bad_exe)
    assert val2["valid"] is False and val2["structure_valid"] is True
    assert any("code-signature hashes are stale or invalid" in e for e in val2["signature_errors"])


@requires_rcodesign
def test_validate_signed_bundle_missing_resources_seal(tmp_path):
    rc = find_rcodesign()
    assert rc is not None
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    signed = tmp_path / "signed.ipa"
    patch_ipa(ipa, signed, make_profile(tool="rcodesign", binary=rc))

    def drop_seal(entries):
        for name in list(entries):
            if "_CodeSignature/" in name:
                del entries[name]

    unsealed = rewrite_ipa(signed, tmp_path / "unsealed.ipa", drop_seal)
    val = validate_ipa(unsealed)
    assert val["valid"] is False and val["structure_valid"] is True
    assert any("no readable _CodeSignature/CodeResources" in e for e in val["signature_errors"])


@requires_rcodesign
def test_validate_multiple_binaries_and_extension_signing(tmp_path):
    rc = find_rcodesign()
    assert rc is not None
    ipa = make_featured_ipa(tmp_path, "featured.ipa")
    signed = tmp_path / "signed.ipa"
    raw = default_profile_dict()
    raw["patches"]["injectIntoExtensions"] = True
    raw["signing"] = {"tool": "rcodesign", "binary": rc}
    profile, errors, _ = validate_profile_dict(raw)
    assert errors == []
    patch_ipa(ipa, signed, profile)
    val = validate_ipa(signed)
    assert val["valid"] is True, val["errors"]
    roles = {b["role"] for b in val["binaries"]}
    assert {"main", "extension", "appclip", "framework", "watch-app", "watch-extension"} <= roles


def test_profile_consistency_warnings_unit():
    from iospatcher.validation import _profile_consistency_warnings

    main = {"signatures": [{"present": True, "valid": True, "code_directory": {"team_id": "ABCDE12345"}}]}
    ok = {
        "application_identifier": "ABCDE12345.com.example.fixture",
        "team_identifier": ["ABCDE12345"],
        "expired": False,
    }
    assert _profile_consistency_warnings(ok, "com.example.fixture", main) == []
    assert _profile_consistency_warnings({**ok, "application_identifier": "ABCDE12345.com.example.*"}, "com.example.fixture", main) == []
    assert _profile_consistency_warnings({**ok, "team_identifier": "ABCDE12345"}, "com.example.fixture", main) == []
    assert _profile_consistency_warnings({"parse_error": "broken"}, "com.example.fixture", main) == []
    assert _profile_consistency_warnings(None, "com.example.fixture", main) == []
    assert _profile_consistency_warnings(ok, None, None) == []

    mismatch = _profile_consistency_warnings({**ok, "application_identifier": "ABCDE12345.com.other.app"}, "com.example.fixture", main)
    assert any("does not match the app bundle identifier" in w for w in mismatch)
    expired = _profile_consistency_warnings({**ok, "expired": True, "expires": "2020-01-01T00:00:00+00:00"}, "com.example.fixture", main)
    assert any("provisioning profile is expired" in w for w in expired)
    team = _profile_consistency_warnings({**ok, "team_identifier": ["ZZZZZ99999"]}, "com.example.fixture", main)
    assert any("team identifier" in w for w in team)
    # Ad-hoc signatures have no team id and must not trigger a team warning.
    adhoc_main = {"signatures": [{"present": True, "valid": True, "code_directory": {"team_id": None}}]}
    assert _profile_consistency_warnings({**ok, "team_identifier": ["ZZZZZ99999"]}, "com.example.fixture", adhoc_main) == []


@requires_rcodesign
def test_validate_warns_about_provisioning_profile_mismatch(tmp_path):
    rc = find_rcodesign()
    assert rc is not None
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    signed = tmp_path / "signed.ipa"
    patch_ipa(ipa, signed, make_profile(tool="rcodesign", binary=rc))
    entries = zip_entries(signed)
    prof = {
        "Name": "Test Profile",
        "TeamIdentifier": ["ABCDE12345"],
        "ExpirationDate": datetime(2030, 1, 1, tzinfo=timezone.utc),
        "Entitlements": {"application-identifier": "ABCDE12345.com.other.app", "get-task-allow": False},
    }
    entries[f"{MAIN}/embedded.mobileprovision"] = plistlib.dumps(prof)
    with_profile = write_ipa(tmp_path / "with-profile.ipa", list(entries.items()))
    val = validate_ipa(with_profile)
    assert val["valid"] is True, val["errors"]
    assert val["provisioning_profile"]["application_identifier"] == "ABCDE12345.com.other.app"
    assert any("does not match the app bundle identifier" in w for w in val["warnings"])

    prof["Entitlements"]["application-identifier"] = "ABCDE12345.com.example.fixture"
    entries[f"{MAIN}/embedded.mobileprovision"] = plistlib.dumps(prof)
    matching = write_ipa(tmp_path / "matching-profile.ipa", list(entries.items()))
    val2 = validate_ipa(matching)
    assert val2["valid"] is True, val2["errors"]
    assert not any("does not match the app bundle identifier" in w for w in val2["warnings"])


def test_format_validation_variants():
    base = {"path": "x.ipa", "sha256": "ab" * 32, "app": {}}
    assert "Validation: FAILED" in format_validation(base)
    pending = {**base, "structure_valid": True, "signature_pending": True, "signature_hint": "hint", "errors": ["e"], "signature": {"state": "stale-or-invalid"}}
    text = format_validation(pending)
    assert "SIGNATURE PENDING" in text and "hint" in text and "  - e" in text
    passed = {
        **base,
        "valid": True,
        "structure_valid": True,
        "signature": {"state": "cms-self-consistent"},
        "installable_on_stock_device": None,
        "installable_note": "note",
        "app": {"bundle_identifier": "com.x", "version": "1.0", "build": "1", "minimum_os_version": "15.0"},
        "warnings": ["w"],
        "notes": ["n"],
    }
    text2 = format_validation(passed)
    assert "Validation: PASSED" in text2 and "App: com.x 1.0 (1), MinimumOSVersion=15.0" in text2
    assert "Warnings:" in text2 and "Notes:" in text2 and "Note: note" in text2


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_inspect_and_validate_json_and_exit_codes(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    res = run_cli("inspect", str(ipa), "--json")
    assert res.returncode == 0, res.stderr
    payload = json.loads(res.stdout)
    assert payload["app"]["bundle_identifier"] == "com.example.fixture"
    assert payload["errors"] == []

    res = run_cli("validate", str(ipa), "--json")
    assert res.returncode == 0, res.stderr
    payload = json.loads(res.stdout)
    assert payload["valid"] is True
    assert payload["installable_on_stock_device"] is None

    res = run_cli("inspect", str(ipa))
    assert res.returncode == 0
    assert "IPA:" in res.stdout and "Code signature: unsigned" in res.stdout

    res = run_cli("validate", str(ipa))
    assert res.returncode == 0
    assert "Validation: PASSED" in res.stdout
    assert "NOT DETERMINED" in res.stdout

    res = run_cli("inspect", str(tmp_path / "missing.ipa"))
    assert res.returncode == 1
    assert "error:" in res.stderr
    assert res.stdout == ""

    bad = tmp_path / "bad.ipa"
    bad.write_bytes(b"junk")
    res = run_cli("validate", str(bad), "--json")
    assert res.returncode == 1
    payload = json.loads(res.stdout)
    assert payload["valid"] is False and payload["errors"]

    res = run_cli("validate", str(bad))
    assert res.returncode == 1
    assert "Validation: FAILED" in res.stdout


@requires_rcodesign
def test_cli_validate_stale_signature_exit_code(tmp_path):
    rc = find_rcodesign()
    assert rc is not None
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    signed = tmp_path / "signed.ipa"
    patch_ipa(ipa, signed, make_profile(tool="rcodesign", binary=rc))

    def tamper(entries):
        data = bytearray(entries[FIXTURE])
        data[0x1800] ^= 0xFF
        entries[FIXTURE] = bytes(data)

    stale = rewrite_ipa(signed, tmp_path / "stale.ipa", tamper)
    res = run_cli("validate", str(stale), "--json")
    assert res.returncode == 1
    payload = json.loads(res.stdout)
    assert payload["valid"] is False and payload["structure_valid"] is True
    assert payload["signature_pending"] is True
    res2 = run_cli("validate", str(stale))
    assert res2.returncode == 1
    assert "SIGNATURE PENDING" in res2.stdout
