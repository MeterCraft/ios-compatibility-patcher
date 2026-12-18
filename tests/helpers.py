"""Shared helpers for building IPA fixtures and running the CLI in tests."""

from __future__ import annotations

import os
import plistlib
import stat
import struct
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
TESTS = Path(__file__).resolve().parent
FIXTURES = TESTS / "fixtures"
BIN = FIXTURES / "bin"

BUNDLE_ID = "com.example.fixture"

FIXED_DATE = (2024, 1, 2, 3, 4, 6)


def fixture_bytes(name: str) -> bytes:
    return (BIN / name).read_bytes()


def bundle_plist(**overrides: Any) -> dict[str, Any]:
    """A minimal, realistic iOS bundle Info.plist dictionary."""
    info: dict[str, Any] = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleDisplayName": "Fixture",
        "CFBundleExecutable": "Fixture",
        "CFBundleIdentifier": BUNDLE_ID,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "Fixture",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": "1.2.3",
        "CFBundleSupportedPlatforms": ["iPhoneOS"],
        "CFBundleVersion": "42",
        "DTPlatformName": "iphoneos",
        "DTSDKName": "iphoneos17.0",
        "MinimumOSVersion": "17.0",
        "UIDeviceFamily": [1],
        "UIRequiredDeviceCapabilities": ["arm64", "gps"],
        "UISupportedDevices": ["iPhone15,2", "iPhone15,3"],
        "UnrelatedCustomKey": {"keep": ["me", 1, True], "nested": "unchanged"},
    }
    info.update(overrides)
    return info


def plist_bytes(info: dict[str, Any], fmt: str = "binary") -> bytes:
    if fmt == "binary":
        return plistlib.dumps(info, fmt=plistlib.FMT_BINARY)
    if fmt == "xml":
        return plistlib.dumps(info, fmt=plistlib.FMT_XML)
    raise ValueError(fmt)


def write_ipa(
    path: str | os.PathLike[str],
    entries: list[tuple[str, bytes, int]] | list[tuple[str, bytes]] | dict[str, tuple[bytes, int]],
    *,
    comment: bytes = b"",
    compress: int = zipfile.ZIP_DEFLATED,
) -> Path:
    """Write an IPA-shaped ZIP with explicit modes and deterministic metadata."""
    path = Path(path)
    if isinstance(entries, dict):
        items = [(k, v[0], v[1]) for k, v in entries.items()]
    else:
        items = [(e[0], e[1], e[2] if len(e) > 2 else 0o644) for e in entries]
    with zipfile.ZipFile(path, "w", compression=compress) as zf:
        zf.comment = comment
        for name, data, mode in items:
            zi = zipfile.ZipInfo(name, date_time=FIXED_DATE)
            zi.compress_type = compress
            zi.create_system = 3
            zi.external_attr = ((stat.S_IFREG | mode) & 0xFFFFFFFF) << 16
            zf.writestr(zi, data)
    return path


def make_basic_ipa(
    tmp_path: Path,
    filename: str = "basic.ipa",
    *,
    info: dict[str, Any] | None = None,
    info_overrides: dict[str, Any] | None = None,
    info_format: str = "binary",
    exe_bytes: bytes | None = None,
    exe_name: str = "Fixture",
    app_name: str = "Fixture.app",
    bundle_id: str = BUNDLE_ID,
    extra_entries: list[tuple[str, bytes, int]] | None = None,
    comment: bytes = b"fixture-comment",
    compress: int = zipfile.ZIP_DEFLATED,
    include_info: bool = True,
    include_executable: bool = True,
) -> Path:
    """Build a single-app IPA from the real arm64 Mach-O fixture binary."""
    if info is None:
        info = bundle_plist(
            CFBundleExecutable=exe_name,
            CFBundleIdentifier=bundle_id,
            CFBundleName=app_name.removesuffix(".app"),
        )
        if info_overrides:
            info.update(info_overrides)
    entries: list[tuple[str, bytes, int]] = [
        (f"Payload/{app_name}/", b"", 0o755),
    ]
    if include_executable:
        entries.append((f"Payload/{app_name}/{exe_name}", exe_bytes if exe_bytes is not None else fixture_bytes("FixtureApp"), 0o755))
    if include_info:
        entries.append((f"Payload/{app_name}/Info.plist", plist_bytes(info, info_format), 0o644))
    if extra_entries:
        entries.extend(extra_entries)
    return write_ipa(tmp_path / filename, entries, comment=comment, compress=compress)


def _ext_info(name: str, bundle_id: str, *, platform: str = "iPhoneOS", min_os: str = "17.0", extra: dict[str, Any] | None = None) -> dict[str, Any]:
    info: dict[str, Any] = {
        "CFBundleExecutable": name,
        "CFBundleIdentifier": bundle_id,
        "CFBundleName": name,
        "CFBundlePackageType": "XPC!",
        "CFBundleShortVersionString": "1.2.3",
        "CFBundleVersion": "42",
        "CFBundleSupportedPlatforms": [platform],
        "DTPlatformName": "iphoneos" if platform == "iPhoneOS" else "watchos",
        "MinimumOSVersion": min_os,
        "NSExtension": {"NSExtensionPointIdentifier": "com.apple.widgetkit-extension"},
    }
    if extra:
        info.update(extra)
    return info


def make_featured_ipa(
    tmp_path: Path,
    filename: str = "featured.ipa",
    *,
    include_extension: bool = True,
    include_appclip: bool = True,
    include_watch: bool = True,
    include_framework: bool = True,
    include_resources: bool = True,
    ext_info_format: str = "xml",
    ext_bytes: bytes | None = None,
    compress: int = zipfile.ZIP_DEFLATED,
) -> Path:
    """IPA with main app, app extension, app clip, watch app and a framework."""
    ext_bin = ext_bytes if ext_bytes is not None else fixture_bytes("FixtureExt")
    app = "Payload/Fixture.app"
    entries: list[tuple[str, bytes, int]] = [
        (f"{app}/Fixture", fixture_bytes("FixtureApp"), 0o755),
        (f"{app}/Info.plist", plist_bytes(bundle_plist()), 0o644),
    ]
    if include_resources:
        entries += [
            (f"{app}/Assets.car", b"FAKE-ASSET-CAR\x00\x01\x02", 0o644),
            (f"{app}/Base.lproj/Main.storyboardc/Info.plist", plist_bytes({"UIStoryboardDesignatedEntryPointIdentifier": "abc"}), 0o644),
            (f"{app}/en.lproj/Localizable.strings", b'"hello" = "Hello";\n', 0o644),
        ]
    if include_extension:
        ext = f"{app}/PlugIns/Widget.appex"
        entries += [
            (f"{ext}/Widget", ext_bin, 0o755),
            (f"{ext}/Info.plist", plist_bytes(_ext_info("Widget", BUNDLE_ID + ".widget"), ext_info_format), 0o644),
        ]
    if include_appclip:
        clip = f"{app}/AppClips/Clip.app"
        clip_info = _ext_info("Clip", BUNDLE_ID + ".clip", extra={"CFBundlePackageType": "APPL"})
        clip_info.pop("NSExtension", None)
        entries += [
            (f"{clip}/Clip", ext_bin, 0o755),
            (f"{clip}/Info.plist", plist_bytes(clip_info), 0o644),
        ]
    if include_watch:
        wapp = f"{app}/Watch/WatchApp.app"
        wext = f"{wapp}/PlugIns/WatchExt.appex"
        entries += [
            (f"{wapp}/WatchApp", ext_bin, 0o755),
            (f"{wapp}/Info.plist", plist_bytes(_ext_info("WatchApp", BUNDLE_ID + ".watchkitapp", platform="WatchOS", min_os="9.0", extra={"CFBundlePackageType": "APPL"})), 0o644),
            (f"{wext}/WatchExt", ext_bin, 0o755),
            (f"{wext}/Info.plist", plist_bytes(_ext_info("WatchExt", BUNDLE_ID + ".watchkitapp.watchkitextension", platform="WatchOS", min_os="9.0")), 0o644),
        ]
    if include_framework:
        fw = f"{app}/Frameworks/Some.framework"
        entries += [
            (f"{fw}/Some", fixture_bytes("FixtureExt"), 0o755),
            (f"{fw}/Info.plist", plist_bytes({"CFBundleExecutable": "Some", "CFBundleIdentifier": "com.example.some", "CFBundlePackageType": "FMWK", "CFBundleSupportedPlatforms": ["iPhoneOS"], "MinimumOSVersion": "15.0"}), 0o644),
        ]
    return write_ipa(tmp_path / filename, entries, comment=b"featured-comment", compress=compress)


def zip_entries(path: str | os.PathLike[str]) -> dict[str, bytes]:
    with zipfile.ZipFile(path, "r") as zf:
        return {info.filename: zf.read(info) for info in zf.infolist() if not info.is_dir()}


def read_plist(data: bytes) -> dict[str, Any]:
    obj = plistlib.loads(data)
    assert isinstance(obj, dict)
    return obj


def default_profile_dict() -> dict[str, Any]:
    return {
        "device": {"model": "iPhone15,2", "machine": "D73AP", "name": "iPhone 14 Pro"},
        "ios": {"version": "17.0", "minimumVersion": "15.0"},
        "patches": {
            "minimumOSVersion": True,
            "injectCompatibilityLayer": True,
            "spoofDeviceInformation": True,
            "spoofSystemVersion": True,
        },
    }


# --- synthetic Mach-O helpers ------------------------------------------------


def thin_macho_bytes(cputype: int, cpusubtype: int, *, is_64: bool = True, filetype: int = 2, size: int = 8192) -> bytes:
    """A minimal header-only Mach-O slice (valid to our parser, no content)."""
    magic = 0xFEEDFACF if is_64 else 0xFEEDFACE
    header = struct.pack("<IiiIIII", magic, cputype, cpusubtype, filetype, 0, 0, 0)
    if is_64:
        header += struct.pack("<I", 0)
    return header + b"\x00" * (size - len(header))


def make_fat(slices: list[tuple[int, int, bytes]], *, align: int = 14) -> bytes:
    """Build a big-endian fat Mach-O from (cputype, cpusubtype, thin_bytes)."""
    n = len(slices)
    header = struct.pack(">II", 0xCAFEBABE, n)
    offset = 8 + n * 20
    entries = []
    payload = b""
    for cputype, subtype, data in slices:
        aligned = (offset + (1 << align) - 1) // (1 << align) * (1 << align)
        pad = aligned - offset
        payload += b"\x00" * pad + data
        entries.append(struct.pack(">iiIII", cputype, subtype, aligned, len(data), align))
        offset = aligned + len(data)
    return header + b"".join(entries) + payload


def set_cryptid(data: bytes, cryptid: int = 1) -> bytes:
    """Return a copy of a thin arm64 Mach-O fixture with LC_ENCRYPTION_INFO_64 cryptid set."""
    buf = bytearray(data)
    ncmds = struct.unpack_from("<I", buf, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmd == 0x2C:  # LC_ENCRYPTION_INFO_64
            struct.pack_into("<I", buf, off + 16, cryptid)
            return bytes(buf)
        off += cmdsize
    raise AssertionError("fixture binary has no LC_ENCRYPTION_INFO_64")


# --- CLI runner ---------------------------------------------------------------


def run_cli(*args: str, env: dict[str, str] | None = None, cwd: str | os.PathLike[str] | None = None) -> subprocess.CompletedProcess[str]:
    full_env = dict(os.environ)
    full_env["PYTHONPATH"] = str(SRC) + (os.pathsep + full_env["PYTHONPATH"] if full_env.get("PYTHONPATH") else "")
    full_env.setdefault("PYTHONIOENCODING", "utf-8")
    if env:
        full_env.update(env)
    return subprocess.run(
        [sys.executable, "-m", "iospatcher", *args],
        capture_output=True,
        text=True,
        env=full_env,
        cwd=str(cwd) if cwd else None,
        timeout=300,
    )
