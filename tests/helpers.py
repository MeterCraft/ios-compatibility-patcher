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


# --- synthetic Swift ABI fixture --------------------------------------------

SWIFT_ABI_LIBRARY_PATH = "/System/Library/Frameworks/TipKit.framework/TipKit"


def _align_up(value: int, align: int) -> int:
    return (value + align - 1) // align * align


def _segment64_command(
    name: bytes,
    vmaddr: int,
    vmsize: int,
    fileoff: int,
    filesize: int,
    maxprot: int,
    initprot: int,
    sections: list[tuple[bytes, int, int, int, int]] | None = None,
) -> bytes:
    sections = sections or []
    segname = name.ljust(16, b"\x00")[:16]
    header = struct.pack(
        "<II16sQQQQiiII",
        0x19,
        72 + 80 * len(sections),
        segname,
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        len(sections),
        0,
    )
    body = bytearray()
    for sectname_raw, addr, size, offset, flags in sections:
        sectname = sectname_raw.ljust(16, b"\x00")[:16]
        body += struct.pack(
            "<16s16sQQIIIIIIII",
            sectname,
            segname,
            addr,
            size,
            offset,
            2,
            0,
            0,
            flags,
            0,
            0,
            0,
        )
    return header + bytes(body)


def _arm64_adrp(pc: int, target_page: int, rd: int) -> int:
    imm = (target_page - (pc & ~0xFFF)) >> 12
    if not -(1 << 20) <= imm < (1 << 20):
        raise ValueError("adrp out of range")
    immlo = imm & 3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | rd


def _arm64_bl(pc: int, target: int) -> int:
    delta = target - pc
    if delta % 4 != 0 or not -(1 << 27) <= delta < (1 << 27):
        raise ValueError("bl out of range")
    return 0x94000000 | ((delta >> 2) & 0x3FFFFFF)


def _arm64_b(pc: int, target: int) -> int:
    delta = target - pc
    if delta % 4 != 0 or not -(1 << 27) <= delta < (1 << 27):
        raise ValueError("b out of range")
    return 0x14000000 | ((delta >> 2) & 0x3FFFFFF)


def make_swift_abi_macho(
    *,
    include_function: bool = True,
    include_descriptor: bool = True,
    library_path: str = SWIFT_ABI_LIBRARY_PATH,
    call_variant: str = "valid",
) -> tuple[bytes, dict[str, Any]]:
    """Build a small arm64 MH_EXECUTE that imports the iOS 18.4+ TipKit overload.

    Returns ``(binary_bytes, layout)``.  The binary has standard Mach-O chained
    fixups (format 3), an arm64 ``__stubs`` entry, and a few direct ``BL`` call
    sites.  ``call_variant`` can build refusal cases (``missing_mov``,
    ``unknown_instruction``, ``branch_into_setup``).
    """
    from iospatcher.macho import build_load_dylib_command
    from iospatcher.swiftcompat import TIPKIT_POPOVER_RULE

    if not include_function and not include_descriptor:
        raise ValueError("need at least one import")
    if call_variant not in ("valid", "missing_mov", "unknown_instruction", "branch_into_setup"):
        raise ValueError(f"unknown call_variant: {call_variant}")

    names: list[tuple[str, str]] = []
    if include_function:
        names.append(("function", TIPKIT_POPOVER_RULE.new_function))
    if include_descriptor:
        names.append(("descriptor", TIPKIT_POPOVER_RULE.new_descriptor))

    symbol_blob = bytearray()
    name_offsets: list[int] = []
    for _kind, name in names:
        name_offsets.append(len(symbol_blob))
        symbol_blob += name.encode("utf-8") + b"\x00"

    # Chained fixups payload (format 3 = DYLD_CHAINED_IMPORT_ADDEND64).
    starts_offset = 32
    seg_count = 4  # __PAGEZERO, __TEXT, __DATA_CONST, __LINKEDIT
    starts = bytearray()
    starts += struct.pack("<I", seg_count)
    starts += struct.pack("<4I", 0, 0, 32, 0)  # only __DATA_CONST has fixups
    starts += b"\x00" * (32 - len(starts))
    # Put the bind slots at offset 0x100 inside __DATA_CONST (not at the
    # segment start) so no load-command vmaddr equals a bind slot address.
    seg_info = struct.pack("<IHHQIH", 24, 0x4000, 6, 0x8000, 0, 1) + struct.pack("<H", 0x110)
    starts += seg_info
    imports_offset = _align_up(starts_offset + len(starts), 8)
    symbols_offset = imports_offset + 16 * len(names)
    payload = bytearray(symbols_offset)
    struct.pack_into(
        "<IIIIIII",
        payload,
        0,
        0,  # fixups_version
        starts_offset,
        imports_offset,
        symbols_offset,
        len(names),
        3,  # DYLD_CHAINED_IMPORT_ADDEND64
        0,  # uncompressed symbols
    )
    payload[starts_offset : starts_offset + len(starts)] = starts
    for index, name_offset in enumerate(name_offsets):
        raw = 1 | ((name_offset & 0xFFFFFFFF) << 32)  # lib ordinal 1, weak=0
        struct.pack_into("<Qq", payload, imports_offset + 16 * index, raw, 0)
    payload += symbol_blob

    # __TEXT code: 0x100004000.
    text_vm = 0x100004000
    text_off = 0x4000
    stubs_vm = 0x100004080
    stubs_off = 0x4080
    got_slot0_vm = 0x100008110
    stub_word0 = _arm64_adrp(stubs_vm, got_slot0_vm & ~0xFFF, 16)
    stub_word1 = 0xF9400000 | (((got_slot0_vm & 0xFFF) // 8) << 10) | (16 << 5) | 16
    stub_word2 = 0xD61F0000 | (16 << 5)  # br x16

    words = [
        0xD503201F,  # nop
        0xAA1403E0,  # mov x0, x20
        0x52800081,  # mov w1, #4 (nil for Optional<Edge>)
        0xAA0303E2,  # mov x2, x3
        _arm64_bl(text_vm + 0x10, stubs_vm),
        0x52800041,  # mov w1, #2 (explicit .bottom)
        _arm64_bl(text_vm + 0x18, stubs_vm),
        0xD503201F,  # nop
        0x52800081,  # mov w1, #4
        _arm64_bl(text_vm + 0x24, stubs_vm),
    ]
    call_sites = [
        {"mov_pc": text_vm + 0x08, "call_pc": text_vm + 0x10, "edge": 4, "action": "edge-nil-to-top"},
        {"mov_pc": text_vm + 0x14, "call_pc": text_vm + 0x18, "edge": 2, "action": "explicit-edge"},
        {"mov_pc": text_vm + 0x20, "call_pc": text_vm + 0x24, "edge": 4, "action": "edge-nil-to-top"},
    ]
    if call_variant == "missing_mov":
        words[2] = 0xD503201F
    elif call_variant == "unknown_instruction":
        words[3] = 0x11000421  # add w1, w1, #1 (not in the safe setup whitelist)
    elif call_variant == "branch_into_setup":
        words.append(_arm64_b(text_vm + 4 * len(words), text_vm + 0x08))
    text_size = 0x80
    text = b"".join(struct.pack("<I", w) for w in words)
    assert len(text) <= text_size
    text = text.ljust(text_size, b"\x00")
    stubs = struct.pack("<III", stub_word0, stub_word1, stub_word2)

    # __DATA_CONST __got chain bind slots: ordinals 0 and 1 at 0x8000/0x8008.
    got_entries = []
    for index in range(len(names)):
        next_delta = 2 if index == 0 and len(names) > 1 else 0
        got_entries.append((1 << 63) | (next_delta << 51) | index)

    load_commands = bytearray()
    load_commands += _segment64_command(b"__PAGEZERO", 0, 0x100000000, 0, 0, 0, 0)
    load_commands += _segment64_command(
        b"__TEXT",
        0x100000000,
        0x8000,
        0,
        0x8000,
        5,
        5,
        [
            (b"__text", text_vm, text_size, text_off, 0x80000400),
            # Section starts before the stub so no section-address field
            # happens to equal the stub address consumed from BL targets.
            (b"__stubs", 0x100004070, 0x20, 0x4070, 0x80000408),
        ],
    )
    load_commands += _segment64_command(
        b"__DATA_CONST",
        0x100008000,
        0x4000,
        0x8000,
        0x4000,
        3,
        3,
        [(b"__got", 0x100008100, 32, 0x8100, 0x6)],
    )
    load_commands += _segment64_command(b"__LINKEDIT", 0x10000C000, 0x4000, 0xC000, 0x1000, 1, 1)
    load_commands += build_load_dylib_command(library_path)
    load_commands += struct.pack(
        "<IIIIII",
        0x32,  # LC_BUILD_VERSION
        24,
        2,  # iOS
        (18 << 16) | (5 << 8),
        (18 << 16) | (5 << 8),
        0,
    )
    fixups_cmd_off = 32 + len(load_commands)
    load_commands += struct.pack("<IIII", 0x80000034, 16, 0xC000, len(payload))
    if len(load_commands) > 0x3F00:
        raise ValueError("fixture load commands exceed header padding")

    # ncmds is 7: 4 segments + dylib + build version + chained fixups.
    header = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,
        0x0100000C,
        0,
        2,
        7,
        len(load_commands),
        0x00200085,
        0,
    )
    data = bytearray(0xD000)
    data[0 : len(header)] = header
    data[32 : 32 + len(load_commands)] = load_commands
    data[text_off : text_off + len(text)] = text
    data[stubs_off : stubs_off + len(stubs)] = stubs
    for index, entry in enumerate(got_entries):
        struct.pack_into("<Q", data, 0x8110 + 8 * index, entry)
    data[0xC000 : 0xC000 + len(payload)] = payload

    layout: dict[str, Any] = {
        "text_vm": text_vm,
        "text_offset": text_off,
        "stubs_vm": stubs_vm,
        "got_offset": 0x8110,
        "fixups_command_offset": fixups_cmd_off,
        "call_sites": call_sites,
        "imports": [],
    }
    for index, ((kind, name), name_offset) in enumerate(zip(names, name_offsets)):
        layout["imports"].append(
            {
                "index": index,
                "kind": kind,
                "name": name,
                "old_name": (
                    TIPKIT_POPOVER_RULE.old_function
                    if kind == "function"
                    else TIPKIT_POPOVER_RULE.old_descriptor
                ),
                "name_offset": name_offset,
                "name_file_offset": 0xC000 + symbols_offset + name_offset,
            }
        )
    return bytes(data), layout
