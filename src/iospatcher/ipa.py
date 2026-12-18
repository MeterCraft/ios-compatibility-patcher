"""IPA archive handling: safe extraction, bundle discovery and deterministic repacking.

An IPA is a ZIP archive whose top level is ``Payload/<Name>.app``.  This
module never trusts archive paths, never overwrites the input archive and
always rebuilds the output ZIP from the extracted workspace with explicit,
deterministic metadata.
"""

from __future__ import annotations

import datetime as _dt
import os
import posixpath
import shutil
import stat
import struct
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterator

from .errors import IpaFormatError, UnsafeArchiveError
from .macho import FAT_CIGAM, FAT_CIGAM_64, FAT_MAGIC, FAT_MAGIC_64, MH_CIGAM, MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64
from .plistutil import bundle_platform, load_plist

MAX_ENTRIES = 250_000
MAX_TOTAL_UNCOMPRESSED = 32 * 1024**3  # 32 GiB hard safety limit
MAX_NAME_LENGTH = 4096
_MACHO_MAGICS_LE = {MH_MAGIC, MH_MAGIC_64, MH_CIGAM, MH_CIGAM_64}
_MACHO_MAGICS_BE = {FAT_MAGIC, FAT_MAGIC_64, FAT_CIGAM, FAT_CIGAM_64}


# ---------------------------------------------------------------------------
# Archive helpers
# ---------------------------------------------------------------------------


def validate_entry_name(name: str) -> None:
    """Reject absolute paths, traversal, NUL bytes and Windows-style paths."""
    if not isinstance(name, str) or not name:
        raise UnsafeArchiveError("archive contains an empty entry name")
    if len(name) > MAX_NAME_LENGTH:
        raise UnsafeArchiveError(f"archive entry name is too long ({len(name)} chars)")
    if "\x00" in name:
        raise UnsafeArchiveError(f"archive entry contains a NUL byte: {name!r}")
    if "\\" in name:
        raise UnsafeArchiveError(f"archive entry contains a backslash: {name!r}")
    if name.startswith("/"):
        raise UnsafeArchiveError(f"archive entry uses an absolute path: {name!r}")
    stripped = name.rstrip("/")
    if not stripped:
        raise UnsafeArchiveError(f"archive entry has an invalid name: {name!r}")
    if len(stripped) >= 2 and stripped[1] == ":" and stripped[0].isalpha():
        raise UnsafeArchiveError(f"archive entry uses a drive-letter path: {name!r}")
    for part in stripped.split("/"):
        if part in ("", ".", ".."):
            raise UnsafeArchiveError(f"archive entry contains an unsafe path component: {name!r}")


def _unix_mode(info: zipfile.ZipInfo) -> int:
    return (info.external_attr >> 16) & 0xFFFF


def _entry_kind(info: zipfile.ZipInfo) -> str:
    """Classify a ZIP entry as file/dir/symlink/other."""
    if info.is_dir() or info.filename.endswith("/"):
        return "dir"
    mode = _unix_mode(info)
    fmt = stat.S_IFMT(mode)
    if fmt == stat.S_IFLNK:
        return "symlink"
    if fmt in (stat.S_IFCHR, stat.S_IFBLK, stat.S_IFIFO, stat.S_IFSOCK):
        return "special"
    return "file"


class IpaArchive:
    """A read-only IPA archive with strict validation."""

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)
        if not self.path.exists():
            raise IpaFormatError(f"input file not found: {self.path}")
        if not self.path.is_file():
            raise IpaFormatError(f"input path is not a regular file: {self.path}")
        try:
            self._zf = zipfile.ZipFile(self.path, "r")
        except zipfile.BadZipFile as exc:
            raise IpaFormatError(f"not a valid ZIP/IPA archive: {self.path}: {exc}") from exc
        except OSError as exc:
            raise IpaFormatError(f"cannot open {self.path}: {exc}") from exc
        self._infolist: list[zipfile.ZipInfo] = self._zf.infolist()
        self.comment = self._zf.comment
        self._validate_entries()

    def close(self) -> None:
        self._zf.close()

    def __enter__(self) -> "IpaArchive":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @property
    def infolist(self) -> list[zipfile.ZipInfo]:
        return list(self._infolist)

    @property
    def names(self) -> list[str]:
        return [i.filename for i in self._infolist]

    def _validate_entries(self) -> None:
        if not self._infolist:
            raise IpaFormatError("archive is empty")
        if len(self._infolist) > MAX_ENTRIES:
            raise UnsafeArchiveError(
                f"archive contains too many entries ({len(self._infolist)} > {MAX_ENTRIES})"
            )
        seen: set[str] = set()
        total = 0
        for info in self._infolist:
            validate_entry_name(info.filename)
            if info.filename in seen:
                raise UnsafeArchiveError(f"archive contains duplicate entry name: {info.filename!r}")
            seen.add(info.filename)
            if info.flag_bits & 0x1:
                raise UnsafeArchiveError(f"archive entry is ZIP-encrypted (unsupported): {info.filename!r}")
            kind = _entry_kind(info)
            if kind == "symlink":
                raise UnsafeArchiveError(f"archive contains a symbolic link (unsupported): {info.filename!r}")
            if kind == "special":
                raise UnsafeArchiveError(f"archive contains a special device entry: {info.filename!r}")
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise UnsafeArchiveError(
                    f"archive entry uses unsupported compression method {info.compress_type}: "
                    f"{info.filename!r}"
                )
            total += info.file_size
            if total > MAX_TOTAL_UNCOMPRESSED:
                raise UnsafeArchiveError(
                    f"archive expands to more than {MAX_TOTAL_UNCOMPRESSED // (1024**3)} GiB; refusing"
                )

    def verify_integrity(self) -> None:
        """Verify every entry's CRC by reading the whole archive."""
        try:
            bad = self._zf.testzip()
        except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
            raise IpaFormatError(f"archive integrity check failed: {exc}") from exc
        if bad is not None:
            raise IpaFormatError(f"archive entry failed CRC check: {bad!r}")

    def summary(self) -> dict[str, Any]:
        files = [i for i in self._infolist if not i.is_dir() and not i.filename.endswith("/")]
        return {
            "entries": len(self._infolist),
            "file_entries": len(files),
            "uncompressed_size": sum(i.file_size for i in files),
        }

    def extract_to(self, destination: str | os.PathLike[str]) -> Path:
        """Extract all entries into ``destination`` without following symlinks."""
        root = Path(destination)
        root.mkdir(parents=True, exist_ok=True)
        root = root.resolve()
        for info in self._infolist:
            validate_entry_name(info.filename)
            kind = _entry_kind(info)
            rel = PurePosixPath(info.filename.rstrip("/"))
            target = root.joinpath(*rel.parts)
            # The entry name is validated, but double-check containment anyway.
            try:
                target.relative_to(root)
            except ValueError as exc:  # pragma: no cover - defense in depth
                raise UnsafeArchiveError(f"entry escapes extraction root: {info.filename!r}") from exc
            if kind == "dir":
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                with self._zf.open(info, "r") as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)
            except (zipfile.BadZipFile, RuntimeError, OSError, EOFError) as exc:
                raise IpaFormatError(f"failed to extract {info.filename!r}: {exc}") from exc
            mode = _unix_mode(info) & 0o777
            if mode == 0:
                mode = 0o644
            # Keep the workspace files writable so patchers/signers can edit
            # them even if the archive stored read-only permissions.
            os.chmod(target, mode | 0o600)
            try:
                ts = _dt.datetime(*info.date_time).timestamp()
                os.utime(target, (ts, ts))
            except (ValueError, OverflowError, OSError):
                pass
        return root


# ---------------------------------------------------------------------------
# Bundle discovery
# ---------------------------------------------------------------------------


@dataclass
class BundleInfo:
    path: Path
    rel_path: str
    kind: str  # main | extension | appclip | watch | watch-extension | nested-app
    platform: str
    info: dict[str, Any]
    info_format: str
    executable: str | None
    executable_path: Path | None
    bundle_id: str | None
    problems: list[str] = field(default_factory=list)

    @property
    def plist_path(self) -> Path:
        return self.path / "Info.plist"

    def to_dict(self, root: Path) -> dict[str, Any]:
        def rel(p: Path | None) -> str | None:
            if p is None:
                return None
            try:
                return p.relative_to(root).as_posix()
            except ValueError:
                return p.as_posix()

        return {
            "path": self.rel_path,
            "kind": self.kind,
            "platform": self.platform,
            "bundle_identifier": self.bundle_id,
            "executable": rel(self.executable_path),
            "minimum_os_version": self.info.get("MinimumOSVersion"),
            "info_plist_format": self.info_format,
            "problems": list(self.problems),
        }


def rel_to_root(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def find_main_app(root: Path) -> Path:
    payload = root / "Payload"
    if not payload.is_dir():
        raise IpaFormatError("not a valid IPA: missing top-level 'Payload/' directory")
    apps = sorted(p for p in payload.iterdir() if p.is_dir() and p.name.endswith(".app"))
    if not apps:
        raise IpaFormatError("not a valid IPA: 'Payload/' does not contain an .app bundle")
    if len(apps) > 1:
        names = ", ".join(p.name for p in apps)
        raise IpaFormatError(f"ambiguous IPA: 'Payload/' contains multiple .app bundles ({names})")
    return apps[0]


def discover_bundles(root: Path) -> list[BundleInfo]:
    """Find the main app, extensions, app clips and watch bundles.

    The main app is always the first element.  Bundles with missing or
    unparseable Info.plist files are reported with ``problems`` instead of
    being silently ignored when they are nested .app/.appex directories.
    """
    main_app = find_main_app(root)
    candidates: list[Path] = [main_app]
    for dirpath, dirnames, _filenames in os.walk(main_app):
        # Do not descend into bundle directories while walking; they are added
        # as candidates and walked separately when os.walk reaches them anyway.
        for d in list(dirnames):
            full = Path(dirpath) / d
            if d.endswith((".app", ".appex")) and full != main_app:
                candidates.append(full)
    candidates = sorted(set(candidates), key=lambda p: (p != main_app, p.as_posix()))

    bundles: list[BundleInfo] = []
    for bundle_dir in candidates:
        is_main = bundle_dir == main_app
        rel = rel_to_root(root, bundle_dir)
        problems: list[str] = []
        info: dict[str, Any] = {}
        fmt = "unknown"
        platform = "unknown"
        plist_path = bundle_dir / "Info.plist"
        if not plist_path.is_file():
            problems.append("missing Info.plist")
        else:
            try:
                obj, fmt = load_plist(plist_path.read_bytes())
                if isinstance(obj, dict):
                    info = obj
                    platform = bundle_platform(info)
                else:
                    problems.append("Info.plist root is not a dictionary")
            except Exception as exc:  # noqa: BLE001 - report, never crash inspection
                problems.append(f"cannot parse Info.plist: {exc}")

        nested_parts = PurePosixPath(rel).parts[1:]  # parts below the main .app
        suffix = bundle_dir.suffix
        if is_main:
            kind = "main"
        elif suffix == ".appex":
            if platform == "watchOS" or "Watch" in nested_parts[:-1]:
                kind = "watch-extension"
            else:
                kind = "extension"
        elif suffix == ".app":
            if platform == "watchOS" or "Watch" in nested_parts[:-1]:
                kind = "watch"
            elif nested_parts and nested_parts[0] == "AppClips":
                kind = "appclip"
            elif platform == "iOS":
                kind = "appclip"  # other nested iOS app (unusual); treated like a separate process
            else:
                kind = "nested-app"
        else:  # pragma: no cover
            kind = "nested-app"

        executable = info.get("CFBundleExecutable") if isinstance(info.get("CFBundleExecutable"), str) else None
        executable_path: Path | None = None
        if not executable:
            if is_main or kind in ("extension", "appclip", "watch", "watch-extension"):
                problems.append("CFBundleExecutable is missing or not a string")
        else:
            candidate = bundle_dir / executable
            if candidate.is_file():
                executable_path = candidate
            else:
                problems.append(f"executable not found: {executable}")
        bundle_id = info.get("CFBundleIdentifier") if isinstance(info.get("CFBundleIdentifier"), str) else None
        bundles.append(
            BundleInfo(
                path=bundle_dir,
                rel_path=rel,
                kind=kind,
                platform=platform,
                info=info,
                info_format=fmt,
                executable=executable,
                executable_path=executable_path,
                bundle_id=bundle_id,
                problems=problems,
            )
        )
    return bundles


def looks_like_macho(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return False
    if len(head) < 4:
        return False
    le = struct.unpack("<I", head)[0]
    be = struct.unpack(">I", head)[0]
    return le in _MACHO_MAGICS_LE or be in _MACHO_MAGICS_BE


def discover_frameworks(main_app: Path, root: Path) -> dict[str, list[str]]:
    """List embedded frameworks/dylibs under ``Frameworks/`` and their binaries."""
    frameworks_dir = main_app / "Frameworks"
    framework_dirs: list[str] = []
    macho_files: list[str] = []
    if frameworks_dir.is_dir():
        for dirpath, dirnames, filenames in os.walk(frameworks_dir):
            dirnames.sort()
            for d in dirnames:
                if d.endswith(".framework"):
                    framework_dirs.append(rel_to_root(root, Path(dirpath) / d))
            for f in sorted(filenames):
                p = Path(dirpath) / f
                if p.is_file() and not p.is_symlink() and looks_like_macho(p):
                    macho_files.append(rel_to_root(root, p))
    return {"framework_dirs": framework_dirs, "macho_files": macho_files}


# ---------------------------------------------------------------------------
# Deterministic repacking
# ---------------------------------------------------------------------------


def _reproducible_timestamp() -> _dt.datetime:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        try:
            ts = int(epoch)
            dt = _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc).replace(tzinfo=None)
            if dt.year < 1980:
                dt = _dt.datetime(1980, 1, 1)
            elif dt.year > 2107:
                dt = _dt.datetime(2107, 12, 31, 23, 59, 58)
            return dt
        except (ValueError, OverflowError, OSError):
            pass
    return _dt.datetime(1980, 1, 1)


def _copy_metadata_as_zipinfo(name: str, original: zipfile.ZipInfo) -> zipfile.ZipInfo:
    # Start from a fresh ZipInfo: reusing an input ZipInfo can carry stale
    # extra fields (for example old Zip64 sizes) into the output archive.
    zi = zipfile.ZipInfo(filename=name, date_time=original.date_time)
    zi.compress_type = original.compress_type
    zi.external_attr = original.external_attr
    zi.internal_attr = original.internal_attr
    zi.create_system = original.create_system
    return zi


def _new_zipinfo(name: str, source: Path, fixed_dt: _dt.datetime) -> zipfile.ZipInfo:
    st = source.stat()
    mode = stat.S_IMODE(st.st_mode)
    zi = zipfile.ZipInfo(
        filename=name,
        date_time=(fixed_dt.year, fixed_dt.month, fixed_dt.day, fixed_dt.hour, fixed_dt.minute, fixed_dt.second),
    )
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3  # Unix, so permission bits are honoured
    zi.external_attr = ((stat.S_IFREG | mode) & 0xFFFFFFFF) << 16
    return zi


def repack_ipa(
    root: str | os.PathLike[str],
    original_ipa: str | os.PathLike[str],
    output_ipa: str | os.PathLike[str],
    *,
    remove_paths: set[str] | None = None,
) -> dict[str, Any]:
    """Rebuild an IPA from the extracted workspace.

    Entry order, compression method and ZIP metadata of original entries are
    preserved; content is taken from ``root``.  Files added to the workspace
    are appended in sorted order with deterministic timestamps and modes.
    The archive comment is preserved.  The output is written atomically next
    to ``output_ipa``.
    """
    root_path = Path(root)
    original_path = Path(original_ipa)
    output_path = Path(output_ipa)
    remove_paths = remove_paths or set()

    with zipfile.ZipFile(original_path, "r") as zin:
        original_infos = zin.infolist()
        archive_comment = zin.comment

    original_file_names: set[str] = set()
    for info in original_infos:
        if not info.filename.endswith("/") and not info.is_dir():
            original_file_names.add(info.filename)

    # All regular files currently present in the workspace.
    workspace_files: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames.sort()
        for fname in filenames:
            full = Path(dirpath) / fname
            if full.is_symlink() or not full.is_file():
                raise IpaFormatError(f"workspace contains a non-regular file: {full}")
            rel = full.relative_to(root_path).as_posix()
            validate_entry_name(rel)
            workspace_files[rel] = full

    added = sorted(name for name in workspace_files if name not in original_file_names)
    missing = sorted(
        name
        for name in original_file_names
        if name not in workspace_files and name not in remove_paths
    )
    if missing:
        raise IpaFormatError(
            "workspace is missing original archive entries: " + ", ".join(missing[:10])
        )

    fixed_dt = _reproducible_timestamp()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".iospatcher-repack-", suffix=".ipa", dir=str(output_path.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with zipfile.ZipFile(tmp_path, "w", allowZip64=True) as zout:
            zout.comment = archive_comment
            for info in original_infos:
                name = info.filename
                if info.is_dir() or name.endswith("/"):
                    zi = _copy_metadata_as_zipinfo(name, info)
                    zi.compress_type = zipfile.ZIP_STORED
                    zout.writestr(zi, b"")
                    continue
                if name in remove_paths:
                    continue
                source = workspace_files.get(name)
                if source is None:  # pragma: no cover - guarded by `missing` above
                    continue
                zi = _copy_metadata_as_zipinfo(name, info)
                with open(source, "rb") as srcf, zout.open(zi, "w") as dstf:
                    shutil.copyfileobj(srcf, dstf, length=1024 * 1024)
            for name in added:
                if name in remove_paths:
                    continue
                zi = _new_zipinfo(name, workspace_files[name], fixed_dt)
                with open(workspace_files[name], "rb") as srcf, zout.open(zi, "w") as dstf:
                    shutil.copyfileobj(srcf, dstf, length=1024 * 1024)
        # Verify the produced archive before publishing it.
        with zipfile.ZipFile(tmp_path, "r") as check:
            bad = check.testzip()
            if bad is not None:
                raise IpaFormatError(f"repacked archive failed CRC check at {bad!r}")
        try:
            os.chmod(tmp_path, 0o644)
        except OSError:
            pass
        os.replace(tmp_path, output_path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return {
        "added_entries": added,
        "removed_entries": sorted(remove_paths & original_file_names),
        "original_entry_count": len(original_infos),
    }


def iter_macho_paths(bundles: list[BundleInfo], main_app: Path, root: Path) -> Iterator[tuple[str, str, Path]]:
    """Yield ``(kind, rel_path, absolute_path)`` for executables and bundled frameworks."""
    for b in bundles:
        if b.executable_path is not None and b.kind in ("main", "extension", "appclip", "watch", "watch-extension"):
            yield (b.kind, rel_to_root(root, b.executable_path), b.executable_path)
    fw = discover_frameworks(main_app, root)
    for rel in fw["macho_files"]:
        yield ("framework", rel, root / rel)
