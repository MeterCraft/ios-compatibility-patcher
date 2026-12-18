"""Dependency-free Mach-O reader and safe load-command injector.

Only the parts needed for compatibility patching are implemented:

* thin 32/64-bit and fat (universal) containers;
* load-command parsing (segments, sections, dylib commands, build version,
  code signature, encryption info, rpaths, UUID);
* adding an ``LC_LOAD_DYLIB`` command inside existing, zero-filled header
  padding (no segment shifting, no offset rewriting).

Anything this module does not understand is rejected with an explicit error
instead of being patched speculatively.
"""

from __future__ import annotations

import struct
import uuid as _uuid
from dataclasses import dataclass, field
from typing import Any

from .errors import EncryptedBinaryError, MachOError, UnsupportedBinaryError
from .util import version_from_packed, version_to_str

# ---------------------------------------------------------------------------
# Constants (from <mach-o/loader.h>, <mach/machine.h>)
# ---------------------------------------------------------------------------

MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM = 0xCEFAEDFE
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

CPU_ARCH_ABI64 = 0x01000000
CPU_ARCH_ABI64_32 = 0x02000000
CPU_TYPE_X86 = 7
CPU_TYPE_X86_64 = CPU_TYPE_X86 | CPU_ARCH_ABI64
CPU_TYPE_ARM = 12
CPU_TYPE_ARM64 = CPU_TYPE_ARM | CPU_ARCH_ABI64
CPU_TYPE_ARM64_32 = CPU_TYPE_ARM | CPU_ARCH_ABI64_32
CPU_SUBTYPE_MASK = 0x00FFFFFF
CPU_SUBTYPE_ARM64E = 2

MH_EXECUTE = 2
MH_DYLIB = 6
MH_BUNDLE = 8

LC_REQ_DYLD = 0x80000000
LC_SEGMENT = 0x01
LC_SYMTAB = 0x02
LC_LOAD_DYLIB = 0x0C
LC_ID_DYLIB = 0x0D
LC_LOAD_WEAK_DYLIB = 0x18 | LC_REQ_DYLD
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_RPATH = 0x1C | LC_REQ_DYLD
LC_CODE_SIGNATURE = 0x1D
LC_REEXPORT_DYLIB = 0x1F | LC_REQ_DYLD
LC_LAZY_LOAD_DYLIB = 0x20
LC_ENCRYPTION_INFO = 0x21
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x22 | LC_REQ_DYLD
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_VERSION_MIN_TVOS = 0x2F
LC_VERSION_MIN_WATCHOS = 0x30
LC_BUILD_VERSION = 0x32
LC_LOAD_UPWARD_DYLIB = 0x23 | LC_REQ_DYLD
LC_MAIN = 0x28 | LC_REQ_DYLD
LC_ENCRYPTION_INFO_64 = 0x2C
LC_DYLD_EXPORTS_TRIE = 0x33 | LC_REQ_DYLD
LC_DYLD_CHAINED_FIXUPS = 0x34 | LC_REQ_DYLD

DYLIB_LOAD_COMMANDS = {
    LC_LOAD_DYLIB: "load",
    LC_LOAD_WEAK_DYLIB: "weak",
    LC_REEXPORT_DYLIB: "reexport",
    LC_LAZY_LOAD_DYLIB: "lazy",
    LC_LOAD_UPWARD_DYLIB: "upward",
}

PLATFORMS = {
    1: "macOS",
    2: "iOS",
    3: "tvOS",
    4: "watchOS",
    5: "bridgeOS",
    6: "macCatalyst",
    7: "iOSSimulator",
    8: "tvOSSimulator",
    9: "watchOSSimulator",
    10: "DriverKit",
    11: "visionOS",
    12: "visionOSSimulator",
}

FILETYPES = {
    1: "MH_OBJECT",
    2: "MH_EXECUTE",
    3: "MH_FVMLIB",
    4: "MH_CORE",
    5: "MH_PRELOAD",
    6: "MH_DYLIB",
    7: "MH_DYLINKER",
    8: "MH_BUNDLE",
    9: "MH_DYLIB_STUB",
    10: "MH_DSYM",
    11: "MH_KEXT_BUNDLE",
    12: "MH_FILESET",
}

SUPPORTED_INJECTION_ARCHS = ("arm64", "arm64e")
MIN_HEADER_PADDING = 8  # never consume the very last bytes of padding


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class SectionInfo:
    sectname: str
    segname: str
    addr: int
    size: int
    offset: int
    align: int
    flags: int


@dataclass
class SegmentInfo:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    maxprot: int
    initprot: int
    sections: list[SectionInfo] = field(default_factory=list)


@dataclass
class RawCommand:
    cmd: int
    cmdsize: int
    offset: int  # relative to the start of the slice
    raw: bytes


@dataclass
class DylibRef:
    cmd: int
    kind: str
    path: str
    command_index: int


@dataclass
class BuildVersion:
    source: str
    platform: str | None
    platform_id: int | None
    minos: tuple[int, int, int]
    sdk: tuple[int, int, int] | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "platform": self.platform,
            "minos": version_to_str(self.minos),
            "sdk": version_to_str(self.sdk) if self.sdk else None,
        }


@dataclass
class MachOSlice:
    index: int
    file_offset: int  # absolute offset of this slice inside the file/container
    size: int
    is_64: bool
    cputype: int
    cpusubtype: int
    filetype: int
    ncmds: int
    sizeofcmds: int
    flags: int
    header_size: int
    commands: list[RawCommand]
    segments: list[SegmentInfo]
    dylibs: list[DylibRef]
    rpaths: list[str]
    build_version: BuildVersion | None
    code_signature: tuple[int, int] | None  # (dataoff, datasize) relative to slice
    encryption: tuple[int, int, int] | None  # (cryptoff, cryptsize, cryptid)
    id_dylib: str | None
    main_entryoff: int | None
    has_chained_fixups: bool
    uuid: str | None
    has_dyld_info: bool

    @property
    def arch(self) -> str:
        return arch_name(self.cputype, self.cpusubtype)

    @property
    def is_encrypted(self) -> bool:
        return self.encryption is not None and self.encryption[2] != 0

    @property
    def filetype_name(self) -> str:
        return FILETYPES.get(self.filetype, f"filetype({self.filetype})")

    def first_content_offset(self) -> int:
        """Lowest file offset (slice-relative) that holds real content."""
        candidates: list[int] = []
        for seg in self.segments:
            for sec in seg.sections:
                if sec.size > 0 and sec.offset > 0:
                    candidates.append(sec.offset)
            if seg.name != "__TEXT" and seg.filesize > 0 and seg.fileoff > 0:
                candidates.append(seg.fileoff)
        if not candidates:
            return self.size
        return min(candidates)

    def header_padding(self) -> int:
        """Bytes of unused space between the load commands and first content."""
        load_end = self.header_size + self.sizeofcmds
        first = self.first_content_offset()
        return max(0, first - load_end)

    def dylib_paths(self) -> list[str]:
        return [d.path for d in self.dylibs]

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "arch": self.arch,
            "cputype": self.cputype,
            "cpusubtype": self.cpusubtype,
            "filetype": self.filetype_name,
            "is_64": self.is_64,
            "minos": self.build_version.to_dict() if self.build_version else None,
            "encrypted": self.is_encrypted,
            "encryption": list(self.encryption) if self.encryption else None,
            "code_signature": (
                {"dataoff": self.code_signature[0], "datasize": self.code_signature[1]}
                if self.code_signature
                else None
            ),
            "dylibs": [{"path": d.path, "kind": d.kind} for d in self.dylibs],
            "rpaths": list(self.rpaths),
            "id_dylib": self.id_dylib,
            "has_chained_fixups": self.has_chained_fixups,
            "has_dyld_info": self.has_dyld_info,
            "uuid": self.uuid,
            "header_padding": self.header_padding(),
            "ncmds": self.ncmds,
            "sizeofcmds": self.sizeofcmds,
        }


@dataclass
class MachOFile:
    is_fat: bool
    slices: list[MachOSlice]

    @property
    def archs(self) -> list[str]:
        return [s.arch for s in self.slices]

    @property
    def is_encrypted(self) -> bool:
        return any(s.is_encrypted for s in self.slices)

    def slice_for_arch(self, arch: str) -> MachOSlice | None:
        for sl in self.slices:
            if sl.arch == arch:
                return sl
        return None

    def to_dict(self) -> dict[str, Any]:
        return {"is_fat": self.is_fat, "archs": self.archs, "slices": [s.to_dict() for s in self.slices]}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def arch_name(cputype: int, cpusubtype: int) -> str:
    cputype &= 0xFFFFFFFF
    sub = cpusubtype & CPU_SUBTYPE_MASK
    if cputype == CPU_TYPE_ARM64:
        return "arm64e" if sub == CPU_SUBTYPE_ARM64E else "arm64"
    if cputype == CPU_TYPE_ARM64_32:
        return "arm64_32"
    if cputype == CPU_TYPE_ARM:
        return {6: "armv6", 9: "armv7", 10: "armv7f", 11: "armv7s", 12: "armv7k"}.get(sub, f"arm(subtype {sub})")
    if cputype == CPU_TYPE_X86_64:
        return "x86_64"
    if cputype == CPU_TYPE_X86:
        return "i386"
    return f"cputype(0x{cputype:x},subtype {sub})"


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def _cstr(raw: bytes, start: int, limit: int, what: str) -> str:
    if start < 0 or start >= limit:
        raise MachOError(f"{what}: string offset {start} outside command (size {limit})")
    end = raw.find(b"\x00", start, limit)
    if end < 0:
        raise MachOError(f"{what}: string is not NUL-terminated inside its load command")
    try:
        return raw[start:end].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MachOError(f"{what}: string is not valid UTF-8") from exc


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def _parse_thin(data: bytes, base: int, size: int, index: int) -> MachOSlice:
    if size < 28:
        raise MachOError("slice too small to contain a Mach-O header")
    magic_le = struct.unpack_from("<I", data, base)[0]
    if magic_le == MH_MAGIC_64:
        is_64, header_size = True, 32
    elif magic_le == MH_MAGIC:
        is_64, header_size = False, 28
    elif magic_le in (MH_CIGAM, MH_CIGAM_64) or struct.unpack_from(">I", data, base)[0] in (MH_MAGIC, MH_MAGIC_64):
        raise MachOError("big-endian Mach-O binaries are not supported")
    else:
        raise MachOError(f"not a Mach-O binary (magic 0x{magic_le:08x})")
    if size < header_size:
        raise MachOError("Mach-O header is truncated")

    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from("<iiIIII", data, base + 4)
    cputype &= 0xFFFFFFFF
    cpusubtype &= 0xFFFFFFFF
    if ncmds > 10000:
        raise MachOError(f"unreasonable load command count: {ncmds}")
    if header_size + sizeofcmds > size:
        raise MachOError(
            f"load commands ({sizeofcmds} bytes) extend past end of slice ({size} bytes)"
        )
    if header_size + sizeofcmds > len(data) - base:
        raise MachOError("load commands extend past end of file")

    commands: list[RawCommand] = []
    segments: list[SegmentInfo] = []
    dylibs: list[DylibRef] = []
    rpaths: list[str] = []
    build_version: BuildVersion | None = None
    code_signature: tuple[int, int] | None = None
    encryption: tuple[int, int, int] | None = None
    id_dylib: str | None = None
    main_entryoff: int | None = None
    has_chained_fixups = False
    has_dyld_info = False
    uuid_str: str | None = None

    cursor = header_size
    end_of_commands = header_size + sizeofcmds
    alignment = 8 if is_64 else 4
    for cmd_index in range(ncmds):
        if cursor + 8 > end_of_commands:
            raise MachOError(f"load command {cmd_index} header extends past sizeofcmds")
        cmd, cmdsize = struct.unpack_from("<II", data, base + cursor)
        if cmdsize < 8:
            raise MachOError(f"load command {cmd_index} (0x{cmd:x}) has invalid cmdsize {cmdsize}")
        if cmdsize % alignment != 0:
            raise MachOError(
                f"load command {cmd_index} (0x{cmd:x}) cmdsize {cmdsize} is not {alignment}-byte aligned"
            )
        if cursor + cmdsize > end_of_commands:
            raise MachOError(f"load command {cmd_index} (0x{cmd:x}) extends past sizeofcmds")
        raw = data[base + cursor : base + cursor + cmdsize]
        commands.append(RawCommand(cmd=cmd, cmdsize=cmdsize, offset=cursor, raw=raw))

        try:
            if cmd in (LC_SEGMENT, LC_SEGMENT_64):
                if is_64 and cmd != LC_SEGMENT_64:
                    raise MachOError("LC_SEGMENT in a 64-bit binary")
                if not is_64 and cmd != LC_SEGMENT:
                    raise MachOError("LC_SEGMENT_64 in a 32-bit binary")
                if cmd == LC_SEGMENT_64:
                    if cmdsize < 72:
                        raise MachOError("LC_SEGMENT_64 command too small")
                    (segname_b, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _sflags) = (
                        struct.unpack_from("<16sQQQQiiII", raw, 8)
                    )
                    sec_off = 72
                    sec_size = 80
                else:
                    if cmdsize < 56:
                        raise MachOError("LC_SEGMENT command too small")
                    (segname_b, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _sflags) = (
                        struct.unpack_from("<16sIIIIiiII", raw, 8)
                    )
                    sec_off = 56
                    sec_size = 68
                if sec_off + nsects * sec_size > cmdsize:
                    raise MachOError(f"segment declares {nsects} sections but command is only {cmdsize} bytes")
                sections: list[SectionInfo] = []
                for i in range(nsects):
                    off = sec_off + i * sec_size
                    if cmd == LC_SEGMENT_64:
                        sectname_b, sg_b, addr, secsize, offset, align, _reloff, _nreloc, sflags, _r1, _r2, _r3 = (
                            struct.unpack_from("<16s16sQQIIIIIIII", raw, off)
                        )
                    else:
                        sectname_b, sg_b, addr, secsize, offset, align, _reloff, _nreloc, sflags, _r1, _r2 = (
                            struct.unpack_from("<16s16sIIIIIIIII", raw, off)
                        )
                    sections.append(
                        SectionInfo(
                            sectname=sectname_b.split(b"\x00", 1)[0].decode("utf-8", "replace"),
                            segname=sg_b.split(b"\x00", 1)[0].decode("utf-8", "replace"),
                            addr=addr,
                            size=secsize,
                            offset=offset,
                            align=align,
                            flags=sflags,
                        )
                    )
                segments.append(
                    SegmentInfo(
                        name=segname_b.split(b"\x00", 1)[0].decode("utf-8", "replace"),
                        vmaddr=vmaddr,
                        vmsize=vmsize,
                        fileoff=fileoff,
                        filesize=filesize,
                        maxprot=maxprot,
                        initprot=initprot,
                        sections=sections,
                    )
                )
            elif cmd in DYLIB_LOAD_COMMANDS or cmd == LC_ID_DYLIB:
                if cmdsize < 24:
                    raise MachOError(f"dylib command 0x{cmd:x} too small ({cmdsize} bytes)")
                name_off = struct.unpack_from("<I", raw, 8)[0]
                name = _cstr(raw, name_off, cmdsize, f"dylib command 0x{cmd:x}")
                if cmd == LC_ID_DYLIB:
                    id_dylib = name
                else:
                    dylibs.append(DylibRef(cmd=cmd, kind=DYLIB_LOAD_COMMANDS[cmd], path=name, command_index=cmd_index))
            elif cmd == LC_BUILD_VERSION:
                if cmdsize < 24:
                    raise MachOError("LC_BUILD_VERSION command too small")
                platform_id, minos_raw, sdk_raw, ntools = struct.unpack_from("<IIII", raw, 8)
                if 24 + ntools * 8 > cmdsize:
                    raise MachOError("LC_BUILD_VERSION tool list exceeds command size")
                build_version = BuildVersion(
                    source="LC_BUILD_VERSION",
                    platform=PLATFORMS.get(platform_id, f"platform({platform_id})"),
                    platform_id=platform_id,
                    minos=version_from_packed(minos_raw),
                    sdk=version_from_packed(sdk_raw),
                )
            elif cmd in (
                LC_VERSION_MIN_MACOSX,
                LC_VERSION_MIN_IPHONEOS,
                LC_VERSION_MIN_TVOS,
                LC_VERSION_MIN_WATCHOS,
            ):
                if cmdsize < 16:
                    raise MachOError("LC_VERSION_MIN command too small")
                version_raw, sdk_raw = struct.unpack_from("<II", raw, 8)
                platform_id = {
                    LC_VERSION_MIN_MACOSX: 1,
                    LC_VERSION_MIN_IPHONEOS: 2,
                    LC_VERSION_MIN_TVOS: 3,
                    LC_VERSION_MIN_WATCHOS: 4,
                }[cmd]
                build_version = BuildVersion(
                    source="LC_VERSION_MIN",
                    platform=PLATFORMS[platform_id],
                    platform_id=platform_id,
                    minos=version_from_packed(version_raw),
                    sdk=version_from_packed(sdk_raw),
                )
            elif cmd == LC_CODE_SIGNATURE:
                if cmdsize < 16:
                    raise MachOError("LC_CODE_SIGNATURE command too small")
                dataoff, datasize = struct.unpack_from("<II", raw, 8)
                if dataoff + datasize > size:
                    raise MachOError("LC_CODE_SIGNATURE points outside the binary")
                code_signature = (dataoff, datasize)
            elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
                if cmdsize < 20:
                    raise MachOError("LC_ENCRYPTION_INFO command too small")
                cryptoff, cryptsize, cryptid = struct.unpack_from("<III", raw, 8)
                encryption = (cryptoff, cryptsize, cryptid)
            elif cmd == LC_RPATH:
                if cmdsize < 12:
                    raise MachOError("LC_RPATH command too small")
                path_off = struct.unpack_from("<I", raw, 8)[0]
                rpaths.append(_cstr(raw, path_off, cmdsize, "LC_RPATH"))
            elif cmd == LC_UUID:
                if cmdsize < 24:
                    raise MachOError("LC_UUID command too small")
                uuid_str = str(_uuid.UUID(bytes=raw[8:24]))
            elif cmd == LC_MAIN:
                if cmdsize < 24:
                    raise MachOError("LC_MAIN command too small")
                main_entryoff = struct.unpack_from("<Q", raw, 8)[0]
            elif cmd in (LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE):
                has_chained_fixups = True
            elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
                has_dyld_info = True
        except struct.error as exc:
            raise MachOError(f"truncated load command {cmd_index} (0x{cmd:x}): {exc}") from exc

        cursor += cmdsize

    if cursor != end_of_commands:
        raise MachOError(
            f"load commands end at offset {cursor}, but header declares sizeofcmds={sizeofcmds}"
        )

    return MachOSlice(
        index=index,
        file_offset=base,
        size=size,
        is_64=is_64,
        cputype=cputype,
        cpusubtype=cpusubtype,
        filetype=filetype,
        ncmds=ncmds,
        sizeofcmds=sizeofcmds,
        flags=flags,
        header_size=header_size,
        commands=commands,
        segments=segments,
        dylibs=dylibs,
        rpaths=rpaths,
        build_version=build_version,
        code_signature=code_signature,
        encryption=encryption,
        id_dylib=id_dylib,
        main_entryoff=main_entryoff,
        has_chained_fixups=has_chained_fixups,
        uuid=uuid_str,
        has_dyld_info=has_dyld_info,
    )


def parse_macho(data: bytes) -> MachOFile:
    """Parse a thin or fat Mach-O container.

    Raises :class:`MachOError` when the data is malformed or uses an
    unsupported variant.  Never guesses.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise MachOError("Mach-O input must be bytes")
    data = bytes(data)
    if len(data) < 4:
        raise MachOError("file too small to be a Mach-O binary")
    be_magic = struct.unpack_from(">I", data, 0)[0]
    slices: list[MachOSlice] = []
    if be_magic in (FAT_MAGIC, FAT_MAGIC_64):
        is_fat64 = be_magic == FAT_MAGIC_64
        if len(data) < 8:
            raise MachOError("fat header is truncated")
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat == 0 or nfat > 64:
            raise MachOError(f"unreasonable number of fat slices: {nfat}")
        entry_size = 32 if is_fat64 else 20
        header_end = 8 + nfat * entry_size
        if header_end > len(data):
            raise MachOError("fat header is truncated")
        ranges: list[tuple[int, int]] = []
        for i in range(nfat):
            off = 8 + i * entry_size
            if is_fat64:
                cputype, cpusubtype, slice_off, slice_size, align, _res = struct.unpack_from(">iiQQII", data, off)
            else:
                cputype, cpusubtype, slice_off, slice_size, align = struct.unpack_from(">iiIII", data, off)
            cputype &= 0xFFFFFFFF
            cpusubtype &= 0xFFFFFFFF
            if slice_size < 28:
                raise MachOError(f"fat slice {i} is too small ({slice_size} bytes)")
            if slice_off < header_end or slice_off + slice_size > len(data):
                raise MachOError(f"fat slice {i} lies outside the file")
            if align > 31 or (align > 0 and slice_off % (1 << align) != 0):
                raise MachOError(f"fat slice {i} has invalid alignment 2^{align} for offset 0x{slice_off:x}")
            for prev_start, prev_end in ranges:
                if slice_off < prev_end and slice_off + slice_size > prev_start:
                    raise MachOError(f"fat slice {i} overlaps another slice")
            ranges.append((slice_off, slice_off + slice_size))
            sl = _parse_thin(data, slice_off, slice_size, i)
            if sl.cputype != cputype or (sl.cpusubtype & CPU_SUBTYPE_MASK) != (cpusubtype & CPU_SUBTYPE_MASK):
                raise MachOError(
                    f"fat slice {i} header ({arch_name(cputype, cpusubtype)}) disagrees with "
                    f"Mach-O header ({sl.arch})"
                )
            slices.append(sl)
    elif be_magic in (FAT_CIGAM, FAT_CIGAM_64):
        raise MachOError("little-endian fat headers (FAT_CIGAM) are not supported")
    else:
        slices.append(_parse_thin(data, 0, len(data), 0))

    return MachOFile(is_fat=len(slices) > 0 and be_magic in (FAT_MAGIC, FAT_MAGIC_64), slices=slices)


# ---------------------------------------------------------------------------
# Load-command injection
# ---------------------------------------------------------------------------


def build_load_dylib_command(path: str, *, command: int = LC_LOAD_DYLIB) -> bytes:
    """Build an LC_LOAD_DYLIB command (24-byte header + NUL-terminated path)."""
    if not path or "\x00" in path:
        raise MachOError("dylib path must be a non-empty string without NUL bytes")
    encoded = path.encode("utf-8")
    cmdsize = _align(24 + len(encoded) + 1, 8)
    header = struct.pack("<IIIIII", command, cmdsize, 24, 2, 0x00010000, 0x00010000)
    return header + encoded + b"\x00" * (cmdsize - 24 - len(encoded))


def add_load_dylib(
    data: bytes,
    path: str,
    *,
    allowed_archs: tuple[str, ...] = SUPPORTED_INJECTION_ARCHS,
) -> tuple[bytes, list[dict[str, Any]]]:
    """Inject ``LC_LOAD_DYLIB`` into every supported slice of a Mach-O file.

    Returns ``(new_bytes, results)`` where each result describes one slice:
    ``{"arch", "status": "added"|"already_present"|"unsupported", ...}``.

    Raises :class:`UnsupportedBinaryError` if no supported slice exists or if
    a supported slice cannot be patched safely (insufficient header padding,
    non-zero padding, unexpected file type, ...).  No modification is ever
    returned in that case.
    """
    macho = parse_macho(data)
    basename = path.rsplit("/", 1)[-1]
    command = build_load_dylib_command(path)
    buf = bytearray(data)
    results: list[dict[str, Any]] = []
    added_indices: set[int] = set()
    supported_seen = False

    for sl in macho.slices:
        arch = sl.arch
        if arch not in allowed_archs:
            results.append({"arch": arch, "status": "unsupported"})
            continue
        if not sl.is_64:
            results.append({"arch": arch, "status": "unsupported"})
            continue
        supported_seen = True
        if sl.filetype not in (MH_EXECUTE, MH_BUNDLE, MH_DYLIB):
            raise UnsupportedBinaryError(
                f"{arch} slice has unsupported Mach-O file type {sl.filetype_name}; refusing to inject"
            )
        # Already injected? accept an exact path match or the same library file name.
        existing = None
        for dep in sl.dylibs:
            if dep.path == path or dep.path.rsplit("/", 1)[-1] == basename:
                existing = dep
                break
        if existing is not None:
            results.append(
                {"arch": arch, "status": "already_present", "existing_path": existing.path, "expected_path": path}
            )
            continue

        load_end = sl.header_size + sl.sizeofcmds
        first_content = sl.first_content_offset()
        available = first_content - load_end
        required = len(command) + MIN_HEADER_PADDING
        if available < required:
            raise UnsupportedBinaryError(
                f"{arch} slice has only {max(0, available)} bytes of header padding before the first "
                f"section, but {required} bytes are required for LC_LOAD_DYLIB plus safety margin. "
                "This tool does not shift segments/offsets; refusing to produce a possibly broken binary."
            )
        abs_start = sl.file_offset + load_end
        region = buf[abs_start : abs_start + len(command)]
        if any(region):
            raise UnsupportedBinaryError(
                f"{arch} slice header padding is not zero-filled at offset 0x{load_end:x}; "
                "refusing to overwrite unknown data"
            )
        buf[abs_start : abs_start + len(command)] = command
        # ncmds at header+16, sizeofcmds at header+20 (32- and 64-bit alike)
        struct.pack_into("<II", buf, sl.file_offset + 16, sl.ncmds + 1, sl.sizeofcmds + len(command))
        added_indices.add(sl.index)
        results.append({"arch": arch, "status": "added", "path": path, "command_size": len(command)})

    if not supported_seen:
        archs = ", ".join(sl.arch for sl in macho.slices) or "none"
        raise UnsupportedBinaryError(
            f"no supported architecture slice found (found: {archs}); supported: {', '.join(allowed_archs)}"
        )
    added_or_present = [r for r in results if r["status"] in ("added", "already_present")]
    if not added_or_present:
        archs = ", ".join(sl.arch for sl in macho.slices) or "none"
        raise UnsupportedBinaryError(f"no injectable slice found (found: {archs})")

    new_data = bytes(buf)
    if added_indices:
        # Verify our own work before handing the bytes back to the caller.
        reparsed = parse_macho(new_data)
        for sl in reparsed.slices:
            if sl.index in added_indices:
                if path not in [d.path for d in sl.dylibs]:
                    raise MachOError(f"internal error: injected LC_LOAD_DYLIB missing after re-parse ({sl.arch})")
    return new_data, results


def ensure_not_encrypted(macho: MachOFile, label: str = "binary") -> None:
    """Raise :class:`EncryptedBinaryError` if any slice is FairPlay-encrypted."""
    if macho.is_encrypted:
        encrypted = ", ".join(sl.arch for sl in macho.slices if sl.is_encrypted)
        raise EncryptedBinaryError(
            f"{label} is FairPlay-encrypted (cryptid != 0 on: {encrypted}). "
            "Encrypted App Store binaries cannot be usefully patched or re-signed for a "
            "non-jailbroken device; obtain a decrypted IPA first. This tool does not decrypt."
        )


def describe_macho(data: bytes) -> dict[str, Any]:
    """Parse and return a JSON-friendly description (raises MachOError)."""
    return parse_macho(data).to_dict()
