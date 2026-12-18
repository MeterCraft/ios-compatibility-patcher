"""Tests for the Mach-O parser and LC_LOAD_DYLIB injector."""

from __future__ import annotations

import struct

import pytest

from helpers import (
    fixture_bytes,
    make_fat,
    set_cryptid,
    thin_macho_bytes,
)
from iospatcher.errors import EncryptedBinaryError, MachOError, UnsupportedBinaryError
from iospatcher.macho import (
    CPU_TYPE_ARM,
    CPU_TYPE_ARM64,
    CPU_TYPE_X86_64,
    LC_LOAD_DYLIB,
    LC_SEGMENT_64,
    add_load_dylib,
    build_load_dylib_command,
    ensure_not_encrypted,
    parse_macho,
)

CPU_TYPE_X86_64 = CPU_TYPE_X86_64
LOAD_PATH = "@executable_path/Frameworks/libIOSCompat.dylib"


def _find_section_field_offset(data: bytes, sl, field: str) -> int:
    """Locate a section header field of the first section in the raw binary."""
    for cmd in sl.commands:
        if cmd.cmd == LC_SEGMENT_64:
            raw = cmd.raw
            nsects = struct.unpack_from("<I", raw, 64)[0]
            if nsects < 1:
                continue
            base = cmd.offset + 72  # segment_command_64 header length
            # section_64: sectname[16], segname[16], addr(8), size(8), offset(4) ...
            return base + 48 if field == "offset" else base
    raise AssertionError("no LC_SEGMENT_64")


def test_parse_fixture_executable():
    data = fixture_bytes("FixtureApp")
    macho = parse_macho(data)
    assert macho.is_fat is False
    assert macho.archs == ["arm64"]
    sl = macho.slices[0]
    assert sl.is_64 and sl.filetype_name == "MH_EXECUTE"
    assert sl.is_encrypted is False
    assert sl.build_version is not None
    bv = sl.build_version.to_dict()
    assert bv["source"] == "LC_BUILD_VERSION"
    assert bv["platform"] == "iOS"
    assert bv["minos"] == "15.0"
    assert bv["sdk"] == "17.0"
    assert sl.code_signature is None
    assert sl.id_dylib is None
    assert sl.encryption is not None and sl.encryption[2] == 0
    assert sl.header_padding() > 200
    assert isinstance(sl.to_dict()["ncmds"], int)


def test_parse_errors():
    with pytest.raises(MachOError, match="too small"):
        parse_macho(b"tiny")
    with pytest.raises(MachOError, match="not a Mach-O"):
        parse_macho(b"not a Mach-O binary" + b"\x00" * 64)
    with pytest.raises(MachOError):
        parse_macho(b"\xcf\xfa\xed\xfe" + b"\x00" * 10)
    # big-endian 64-bit magic explicitly rejected
    with pytest.raises(MachOError, match="big-endian"):
        parse_macho(b"\xfe\xed\xfa\xcf" + b"\x00" * 60)
    data = bytearray(fixture_bytes("FixtureApp"))
    struct.pack_into("<I", data, 16, 100000)  # absurd ncmds
    with pytest.raises(MachOError):
        parse_macho(bytes(data))


def test_build_load_dylib_command():
    cmd = build_load_dylib_command(LOAD_PATH)
    cmd_field, cmdsize, name_off, ts, cur, compat = struct.unpack_from("<IIIIII", cmd, 0)
    assert cmd_field == LC_LOAD_DYLIB
    assert cmdsize == len(cmd) and cmdsize % 8 == 0
    assert name_off == 24
    assert cmd[name_off:].split(b"\x00", 1)[0].decode() == LOAD_PATH
    assert cmd.endswith(b"\x00")
    with pytest.raises(MachOError):
        build_load_dylib_command("")
    with pytest.raises(MachOError):
        build_load_dylib_command("bad\x00path")


def test_add_load_dylib_success():
    original = fixture_bytes("FixtureApp")
    before = parse_macho(original).slices[0]
    new_data, results = add_load_dylib(original, LOAD_PATH)
    assert results == [{"arch": "arm64", "status": "added", "path": LOAD_PATH, "command_size": len(build_load_dylib_command(LOAD_PATH))}]
    after_file = parse_macho(new_data)
    after = after_file.slices[0]
    assert after.ncmds == before.ncmds + 1
    assert after.sizeofcmds == before.sizeofcmds + len(build_load_dylib_command(LOAD_PATH))
    assert LOAD_PATH in after.dylib_paths()
    assert after.header_padding() == before.header_padding() - len(build_load_dylib_command(LOAD_PATH))
    # Everything outside the load-command area and header counts is untouched.
    load_end_after = after.header_size + after.sizeofcmds
    assert new_data[load_end_after:] == original[load_end_after:]
    assert new_data[:16] == original[:16]
    assert new_data[24:32] == original[24:32]
    # last command is our new LC_LOAD_DYLIB
    assert after.commands[-1].cmd == LC_LOAD_DYLIB
    assert after.commands[-1].raw.rstrip(b"\x00").endswith(LOAD_PATH.encode())
    # Original bytes untouched.
    assert original == fixture_bytes("FixtureApp")


def test_add_load_dylib_is_idempotent_and_keeps_existing_path():
    original = fixture_bytes("FixtureApp")
    once, results = add_load_dylib(original, LOAD_PATH)
    assert results[0]["status"] == "added"
    twice, results2 = add_load_dylib(once, LOAD_PATH)
    assert twice == once
    assert results2 == [
        {"arch": "arm64", "status": "already_present", "existing_path": LOAD_PATH, "expected_path": LOAD_PATH}
    ]
    # Same dylib basename from a different path is still considered present.
    other, results3 = add_load_dylib(once, "@loader_path/elsewhere/libIOSCompat.dylib")
    assert other == once
    assert results3[0]["status"] == "already_present"
    assert results3[0]["existing_path"] == LOAD_PATH


def test_add_load_dylib_refuses_nonzero_padding():
    original = fixture_bytes("FixtureApp")
    sl = parse_macho(original).slices[0]
    load_end = sl.header_size + sl.sizeofcmds
    data = bytearray(original)
    data[load_end + 4] = 0xAA
    with pytest.raises(UnsupportedBinaryError, match="not zero-filled"):
        add_load_dylib(bytes(data), LOAD_PATH)


def test_add_load_dylib_refuses_insufficient_padding():
    original = fixture_bytes("FixtureApp")
    sl = parse_macho(original).slices[0]
    load_end = sl.header_size + sl.sizeofcmds
    data = bytearray(original)
    off = _find_section_field_offset(original, sl, "offset")
    struct.pack_into("<I", data, off, load_end + 8)  # only 8 bytes of padding left
    sl2 = parse_macho(bytes(data)).slices[0]
    assert sl2.header_padding() == 8
    with pytest.raises(UnsupportedBinaryError, match="header padding"):
        add_load_dylib(bytes(data), LOAD_PATH)


def test_unsupported_arch_only():
    x86 = thin_macho_bytes(CPU_TYPE_X86_64, 3)
    with pytest.raises(UnsupportedBinaryError, match="no supported architecture slice"):
        add_load_dylib(x86, LOAD_PATH)
    armv7 = thin_macho_bytes(CPU_TYPE_ARM, 9, is_64=False)
    with pytest.raises(UnsupportedBinaryError, match="no supported architecture slice"):
        add_load_dylib(armv7, LOAD_PATH)


def test_fat_binary_injects_only_supported_slices():
    arm = fixture_bytes("FixtureApp")
    x86 = thin_macho_bytes(CPU_TYPE_X86_64, 3, size=8192)
    fat = make_fat([(CPU_TYPE_ARM64, 0, arm), (CPU_TYPE_X86_64, 3, x86)])
    parsed = parse_macho(fat)
    assert parsed.is_fat and parsed.archs == ["arm64", "x86_64"]

    new_fat, results = add_load_dylib(fat, LOAD_PATH)
    by_arch = {r["arch"]: r for r in results}
    assert by_arch["arm64"]["status"] == "added"
    assert by_arch["x86_64"] == {"arch": "x86_64", "status": "unsupported"}

    reparsed = parse_macho(new_fat)
    assert reparsed.archs == ["arm64", "x86_64"]
    arm_slice, x86_slice = reparsed.slices
    assert LOAD_PATH in arm_slice.dylib_paths()
    assert x86_slice.dylib_paths() == []
    assert len(new_fat) == len(fat)
    # The unsupported slice bytes are unchanged.
    x86_off = struct.unpack_from(">I", fat, 8 + 20 + 8)[0]
    assert new_fat[x86_off : x86_off + len(x86)] == x86


def test_fat_binary_without_supported_arch_is_refused():
    fat = make_fat([(CPU_TYPE_X86_64, 3, thin_macho_bytes(CPU_TYPE_X86_64, 3, size=8192))])
    with pytest.raises(UnsupportedBinaryError):
        add_load_dylib(fat, LOAD_PATH)


def test_arm64e_is_supported():
    exe = bytearray(fixture_bytes("FixtureApp"))
    # CPU subtype 2 = arm64e (and capability bits ignored by arch_name).
    struct.pack_into("<I", exe, 8, 2 | 0x80000000)
    new_data, results = add_load_dylib(bytes(exe), LOAD_PATH)
    assert results[0]["arch"] == "arm64e" and results[0]["status"] == "added"
    assert LOAD_PATH in parse_macho(new_data).slices[0].dylib_paths()


def test_ensure_not_encrypted():
    exe = fixture_bytes("FixtureApp")
    ensure_not_encrypted(parse_macho(exe), "test")
    enc = set_cryptid(exe, 1)
    macho = parse_macho(enc)
    assert macho.is_encrypted is True
    with pytest.raises(EncryptedBinaryError, match="FairPlay-encrypted") as excinfo:
        ensure_not_encrypted(macho, "main executable Payload/X.app/X")
    assert "main executable Payload/X.app/X" in str(excinfo.value)
    assert "does not decrypt" in str(excinfo.value)
