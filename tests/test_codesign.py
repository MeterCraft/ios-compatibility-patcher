"""Tests for embedded code-signature parsing/verification and resource seals."""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import plistlib
import shutil
import subprocess
from pathlib import Path

import pytest

from helpers import bundle_plist, fixture_bytes, plist_bytes
from iospatcher.codesign import (
    CSMAGIC_EMBEDDED_SIGNATURE,
    verify_code_resources,
    verify_embedded_signature,
)
from iospatcher.inspector import parse_provisioning_profile
from iospatcher.macho import LC_CODE_SIGNATURE, parse_macho


def find_rcodesign() -> str | None:
    cand = os.environ.get("IOSPATCHER_RCODESIGN") or shutil.which("rcodesign")
    if cand and Path(cand).is_file() and os.access(cand, os.X_OK):
        return cand
    return None


requires_rcodesign = pytest.mark.skipif(find_rcodesign() is None, reason="rcodesign not available")


def _rcodesign_sign_binary(tmp_path: Path, src: bytes) -> bytes:
    rc = find_rcodesign()
    assert rc is not None
    inp = tmp_path / "in.bin"
    out = tmp_path / "out.bin"
    inp.write_bytes(src)
    res = subprocess.run([rc, "sign", str(inp), str(out)], capture_output=True, text=True, timeout=120)
    assert res.returncode == 0, res.stderr
    return out.read_bytes()


def _signature_region(data: bytes) -> tuple[int, int]:
    sl = parse_macho(data).slices[0]
    assert sl.code_signature is not None
    return sl.code_signature


def test_unsigned_binary_reports_not_present():
    data = fixture_bytes("FixtureApp")
    sl = parse_macho(data).slices[0]
    assert sl.code_signature is None
    sig = verify_embedded_signature(data, sl)
    assert sig["present"] is False
    assert sig["valid"] is False
    assert sig["summary"] == "not signed"


@requires_rcodesign
def test_rcodesign_signed_binary_verifies_and_tamper_detected(tmp_path):
    original = fixture_bytes("FixtureApp")
    signed = _rcodesign_sign_binary(tmp_path, original)
    assert signed != original
    sl = parse_macho(signed).slices[0]
    assert sl.code_signature is not None
    sig = verify_embedded_signature(signed, sl)
    assert sig["present"] is True and sig["structure_valid"] is True
    assert sig["valid"] is True, sig
    assert sig["adhoc"] is True and sig["cms_present"] is False
    assert sig["code_pages"]["valid"] is True
    cd = sig["code_directory"]
    assert cd["hash_name"] in ("sha256", "sha1")
    assert cd["identifier"] == "FixtureApp" or isinstance(cd["identifier"], str)
    assert "code_directory" in sig
    # The signature covers only the code up to codeLimit (the signature region is excluded).
    dataoff, datasize = sl.code_signature
    assert dataoff + datasize <= len(signed)
    assert cd["code_limit"] <= dataoff

    # Modify a code byte -> page hash mismatch.
    tampered = bytearray(signed)
    tampered[0x1800] ^= 0xFF
    sl2 = parse_macho(bytes(tampered)).slices[0]
    sig2 = verify_embedded_signature(bytes(tampered), sl2)
    assert sig2["present"] and sig2["structure_valid"]
    assert sig2["code_pages"]["valid"] is False
    assert sig2["valid"] is False
    assert sig2["summary"] == "ad-hoc signed (not installable on stock iOS)"


@requires_rcodesign
def test_malformed_signature_is_reported_not_raised(tmp_path):
    signed = bytearray(_rcodesign_sign_binary(tmp_path, fixture_bytes("FixtureApp")))
    dataoff, datasize = _signature_region(bytes(signed))
    signed[dataoff : dataoff + 4] = b"\xde\xad\xbe\xef"
    sl = parse_macho(bytes(signed)).slices[0]
    sig = verify_embedded_signature(bytes(signed), sl)
    assert sig["present"] is True
    assert sig["structure_valid"] is False
    assert sig["valid"] is False
    assert "superblob" in sig["error"].lower() or "magic" in sig["error"].lower()


@requires_rcodesign
def test_rcodesign_bundle_signing_seals_resources(tmp_path):
    rc = find_rcodesign()
    assert rc is not None
    app = tmp_path / "Test.app"
    app.mkdir()
    (app / "Test").write_bytes(fixture_bytes("FixtureApp"))
    (app / "Test").chmod(0o755)
    info_bytes = plist_bytes(bundle_plist(CFBundleExecutable="Test", CFBundleIdentifier="com.example.test"))
    (app / "Info.plist").write_bytes(info_bytes)
    (app / "Assets.car").write_bytes(b"fake assets")
    out = tmp_path / "signed"
    res = subprocess.run([rc, "sign", str(app), str(out)], capture_output=True, text=True, timeout=120)
    assert res.returncode == 0, res.stderr
    signed_app = out
    exe = (signed_app / "Test").read_bytes()
    info = (signed_app / "Info.plist").read_bytes()
    cr_path = signed_app / "_CodeSignature" / "CodeResources"
    assert cr_path.is_file()
    cr_bytes = cr_path.read_bytes()

    sl = parse_macho(exe).slices[0]
    sig = verify_embedded_signature(exe, sl, info_plist=info, code_resources=cr_bytes)
    assert sig["present"] and sig["structure_valid"] and sig["valid"], sig
    assert sig["checks"]["info_plist"]["matches"] is True
    assert sig["checks"]["code_resources"]["matches"] is True

    cr = plistlib.loads(cr_bytes)
    seal = verify_code_resources(cr, str(signed_app), ["Info.plist", "Assets.car"])
    assert seal["all_match"] is True, seal
    assert {r["path"]: r["status"] for r in seal["checked"]} == {"Info.plist": "match", "Assets.car": "match"}

    # Tampering with Info.plist breaks both the embedded Info.plist slot and the resource seal.
    tampered_info = plist_bytes({**bundle_plist(CFBundleExecutable="Test"), "CFBundleDisplayName": "Evil"})
    assert verify_embedded_signature(exe, sl, info_plist=tampered_info, code_resources=cr_bytes)["valid"] is False
    (signed_app / "Info.plist").write_bytes(tampered_info)
    seal2 = verify_code_resources(cr, str(signed_app), ["Info.plist", "Assets.car"])
    assert seal2["all_match"] is False
    assert {r["path"]: r["status"] for r in seal2["checked"]}["Info.plist"] == "mismatch"

    # Tampering with Assets.car is caught by the seal too.
    (signed_app / "Info.plist").write_bytes(info)
    (signed_app / "Assets.car").write_bytes(b"tampered assets")
    seal3 = verify_code_resources(cr, str(signed_app), ["Info.plist", "Assets.car"])
    assert {r["path"]: r["status"] for r in seal3["checked"]} == {"Info.plist": "match", "Assets.car": "mismatch"}


def test_verify_code_resources_synthetic(tmp_path):
    root = tmp_path / "bundle"
    (root / "sub").mkdir(parents=True)
    a = b"alpha content"
    b = b"beta content"
    (root / "a.txt").write_bytes(a)
    (root / "sub/b.bin").write_bytes(b)
    cr = {
        "files": {
            "a.txt": hashlib.sha1(a).digest(),
            "legacy-hash2.txt": {"hash2": hashlib.sha256(a).digest()},
            "nested.framework/nested": hashlib.sha1(b"some code directory").digest(),
        },
        "files2": {
            "a.txt": {"hash2": hashlib.sha256(a).digest()},
            "sub/b.bin": {"hash": hashlib.sha1(b).digest(), "hash2": hashlib.sha256(b).digest()},
            "nested.framework/nested": {"hash2": hashlib.sha256(b).digest()},
            "weird.bin": {"something": "unknown"},
        },
    }
    (root / "nested.framework").mkdir()
    (root / "nested.framework/nested").write_bytes(b)
    (root / "weird.bin").write_bytes(b"w")
    (root / "s.bin").write_bytes(b)
    (root / "legacy-hash2.txt").write_bytes(a)

    seal = verify_code_resources(
        cr,
        str(root),
        ["a.txt", "sub/b.bin", "nested.framework/nested", "legacy-hash2.txt", "weird.bin", "s.bin", "missing.txt"],
    )
    statuses = {r["path"]: r["status"] for r in seal["checked"]}
    assert statuses["a.txt"] == "match"
    assert statuses["sub/b.bin"] == "match"
    # Legacy entry holds a code-directory hash; SHA-256 in files2 is authoritative.
    assert statuses["nested.framework/nested"] == "match"
    assert statuses["legacy-hash2.txt"] == "match"
    assert statuses["weird.bin"] == "unrecognised_entry"
    assert statuses["s.bin"] == "not_sealed"
    assert statuses["missing.txt"] == "missing_file"
    assert seal["all_match"] is False
    assert "weird.bin" in seal["mismatches"] and "s.bin" not in seal["mismatches"]

    # A real content mismatch in files2 hash2 is caught.
    seal_bad = verify_code_resources({"files2": {"a.txt": {"hash2": b"\x00" * 32}}}, str(root), ["a.txt"])
    assert seal_bad["all_match"] is False
    assert seal_bad["checked"][0]["status"] == "mismatch"


def test_superblob_magic_constant():
    assert CSMAGIC_EMBEDDED_SIGNATURE == 0xFADE0CC0


def test_provisioning_profile_parsing():
    profile_plist = {
        "Name": "Fixture Development Profile",
        "UUID": "11111111-2222-3333-4444-555555555555",
        "TeamName": "Fixture Team",
        "TeamIdentifier": ["ABCDE12345"],
        "ProvisionedDevices": ["00008110-0000000000000001", "00008110-0000000000000002"],
        "ExpirationDate": dt.datetime(2099, 1, 2, 3, 4, 5),
        "Entitlements": {
            "application-identifier": "ABCDE12345.com.example.fixture",
            "get-task-allow": True,
            "com.apple.developer.team-identifier": "ABCDE12345",
        },
    }
    payload = plistlib.dumps(profile_plist, fmt=plistlib.FMT_XML)
    data = b"\x30\x82\x01\x00fake-cms-prefix" + payload
    parsed = parse_provisioning_profile(data)
    assert parsed["cms_wrapped"] is True
    assert parsed["name"] == "Fixture Development Profile"
    assert parsed["team_identifier"] == ["ABCDE12345"]
    assert parsed["provisioned_device_count"] == 2
    assert parsed["application_identifier"] == "ABCDE12345.com.example.fixture"
    assert parsed["get_task_allow"] is True
    assert parsed["expired"] is False
    assert parsed["expires"].startswith("2099-01-02T03:04:05")

    profile_plist["ExpirationDate"] = dt.datetime(2000, 1, 1, 0, 0, 0)
    expired = parse_provisioning_profile(plistlib.dumps(profile_plist))
    assert expired["expired"] is True and expired["cms_wrapped"] is False

    bad = parse_provisioning_profile(b"no plist here")
    assert "parse_error" in bad
    assert "Entitlements" not in bad
