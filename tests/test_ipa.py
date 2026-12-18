"""Tests for IPA archive validation, bundle discovery and deterministic repacking."""

from __future__ import annotations

import os
import stat
import zipfile
from pathlib import Path

import pytest

from helpers import (
    FIXED_DATE,
    bundle_plist,
    fixture_bytes,
    make_basic_ipa,
    make_featured_ipa,
    plist_bytes,
    read_plist,
    write_ipa,
    zip_entries,
)
from iospatcher.errors import IpaFormatError, UnsafeArchiveError
from iospatcher.ipa import (
    IpaArchive,
    discover_bundles,
    discover_frameworks,
    find_main_app,
    looks_like_macho,
    repack_ipa,
    validate_entry_name,
)


@pytest.mark.parametrize(
    "name",
    ["Payload/X.app/Info.plist", "Payload/X.app/", "a/b/c.txt", "Payload/X.app/Base.lproj/Main.storyboardc/Info.plist"],
)
def test_validate_entry_name_accepts(name):
    validate_entry_name(name)


@pytest.mark.parametrize(
    "name",
    ["", "/", "/etc/passwd", "../evil", "Payload/../evil", "Payload/./x", "Payload//x", "a\\b", "C:/x", "bad\x00name", "x" * 5000],
)
def test_validate_entry_name_rejects(name):
    with pytest.raises(UnsafeArchiveError):
        validate_entry_name(name)


def test_archive_rejects_unsafe_entries(tmp_path):
    evil = tmp_path / "evil.ipa"
    write_ipa(evil, [("Payload/Fixture.app/Info.plist", b"x"), ("../escape.txt", b"boom")])
    with pytest.raises(UnsafeArchiveError, match="unsafe path component"):
        IpaArchive(evil)

    # symlink entry
    link = tmp_path / "link.ipa"
    with zipfile.ZipFile(link, "w") as zf:
        zi = zipfile.ZipInfo("Payload/Fixture.app/link")
        zi.create_system = 3
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(UnsafeArchiveError, match="symbolic link"):
        IpaArchive(link)

    # unsupported compression method
    bzip = tmp_path / "bzip.ipa"
    with zipfile.ZipFile(bzip, "w", compression=zipfile.ZIP_BZIP2) as zf:
        zf.writestr("Payload/Fixture.app/Info.plist", b"x")
    with pytest.raises(UnsafeArchiveError, match="compression"):
        IpaArchive(bzip)


def test_archive_errors(tmp_path):
    with pytest.raises(IpaFormatError, match="not found"):
        IpaArchive(tmp_path / "missing.ipa")
    notzip = tmp_path / "notzip.ipa"
    notzip.write_bytes(b"this is not a zip")
    with pytest.raises(IpaFormatError, match="not a valid ZIP"):
        IpaArchive(notzip)
    empty = tmp_path / "empty.ipa"
    with zipfile.ZipFile(empty, "w"):
        pass
    with pytest.raises(IpaFormatError, match="empty"):
        IpaArchive(empty)


def test_archive_summary_verify_integrity_and_extract(tmp_path):
    ipa = make_featured_ipa(tmp_path, "featured.ipa")
    with IpaArchive(ipa) as archive:
        archive.verify_integrity()
        summary = archive.summary()
        assert summary["file_entries"] >= 10
        assert summary["entries"] == summary["file_entries"]
        assert archive.comment == b"featured-comment"
        root = archive.extract_to(tmp_path / "x")
    exe = root / "Payload/Fixture.app/Fixture"
    assert exe.is_file()
    assert exe.read_bytes() == fixture_bytes("FixtureApp")
    assert stat.S_IMODE(exe.stat().st_mode) & 0o111  # executable bit kept
    assert (root / "Payload/Fixture.app/Info.plist").is_file()


def test_corrupted_crc_detected(tmp_path):
    ipa = make_basic_ipa(tmp_path, "good.ipa", compress=zipfile.ZIP_STORED)
    data = bytearray(ipa.read_bytes())
    # Flip a byte inside the stored Info.plist payload (after local header + name).
    marker = b"bplist00"
    pos = data.find(marker)
    assert pos > 0
    data[pos + 10] ^= 0xFF
    ipa.write_bytes(bytes(data))
    with IpaArchive(ipa) as archive:
        with pytest.raises(IpaFormatError, match="CRC|integrity|failed"):
            archive.verify_integrity()


def test_find_main_app_errors(tmp_path):
    bare = tmp_path / "bare"
    bare.mkdir()
    with pytest.raises(IpaFormatError, match="missing top-level 'Payload/'"):
        find_main_app(bare)
    payload = bare / "Payload"
    payload.mkdir()
    with pytest.raises(IpaFormatError, match="does not contain an .app"):
        find_main_app(bare)
    (payload / "A.app").mkdir()
    (payload / "B.app").mkdir()
    with pytest.raises(IpaFormatError, match="multiple .app bundles"):
        find_main_app(bare)


def test_discover_bundles_featured(tmp_path):
    ipa = make_featured_ipa(tmp_path, "featured.ipa")
    with IpaArchive(ipa) as archive:
        root = archive.extract_to(tmp_path / "x")
    bundles = discover_bundles(root)
    by_kind = {}
    for b in bundles:
        by_kind.setdefault(b.kind, []).append(b)
    assert bundles[0].kind == "main" and bundles[0].platform == "iOS"
    assert bundles[0].bundle_id == "com.example.fixture"
    assert bundles[0].info_format == "binary"
    assert bundles[0].problems == []
    assert [b.rel_path for b in by_kind["extension"]] == ["Payload/Fixture.app/PlugIns/Widget.appex"]
    assert by_kind["extension"][0].info_format == "xml"
    assert [b.rel_path for b in by_kind["appclip"]] == ["Payload/Fixture.app/AppClips/Clip.app"]
    assert [b.rel_path for b in by_kind["watch"]] == ["Payload/Fixture.app/Watch/WatchApp.app"]
    assert [b.rel_path for b in by_kind["watch-extension"]] == [
        "Payload/Fixture.app/Watch/WatchApp.app/PlugIns/WatchExt.appex"
    ]
    for b in bundles:
        if b.kind.startswith("watch"):
            assert b.platform == "watchOS"
        assert b.to_dict(root)["executable"] is not None

    fw = discover_frameworks(bundles[0].path, root)
    assert fw["framework_dirs"] == ["Payload/Fixture.app/Frameworks/Some.framework"]
    assert fw["macho_files"] == ["Payload/Fixture.app/Frameworks/Some.framework/Some"]


def test_discover_bundles_reports_missing_and_malformed(tmp_path):
    ipa = make_basic_ipa(tmp_path, "broken.ipa")
    with zipfile.ZipFile(ipa, "a") as zf:
        zf.writestr("Payload/Fixture.app/PlugIns/NoPlist.appex/NoPlist", fixture_bytes("FixtureExt"))
        zf.writestr("Payload/Fixture.app/PlugIns/BadPlist.appex/Info.plist", b"not a plist")
        zf.writestr("Payload/Fixture.app/PlugIns/BadPlist.appex/BadPlist", fixture_bytes("FixtureExt"))
        zf.writestr("Payload/Fixture.app/PlugIns/NoExe.appex/Info.plist", plist_bytes(bundle_plist(CFBundleExecutable="Ghost")))
    with IpaArchive(ipa) as archive:
        root = archive.extract_to(tmp_path / "x")
    bundles = {b.rel_path.rsplit("/", 1)[-1]: b for b in discover_bundles(root)}
    assert "missing Info.plist" in bundles["NoPlist.appex"].problems
    assert "executable not found: Ghost" in bundles["NoExe.appex"].problems
    assert any("cannot parse Info.plist" in p for p in bundles["BadPlist.appex"].problems)
    assert bundles["BadPlist.appex"].kind == "extension"


def test_looks_like_macho(tmp_path):
    good = tmp_path / "f"
    good.write_bytes(fixture_bytes("FixtureApp"))
    assert looks_like_macho(good) is True
    good.write_bytes(b"plain text")
    assert looks_like_macho(good) is False
    good.write_bytes(b"\xca\xfe\xba\xbe")
    assert looks_like_macho(good) is True
    assert looks_like_macho(tmp_path / "missing") is False


def test_repack_preserves_metadata_and_is_deterministic(tmp_path, monkeypatch):
    ipa = make_featured_ipa(tmp_path, "featured.ipa")
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    with IpaArchive(ipa) as archive:
        root = archive.extract_to(tmp_path / "work")
    # Add a new file and modify an existing one.
    new_file = root / "Payload/Fixture.app/Frameworks/extra.txt"
    new_file.write_text("hello new file\n", encoding="utf-8")
    new_file.chmod(0o640)
    (root / "Payload/Fixture.app/Extra.plist").write_bytes(b"extra")
    (root / "Payload/Fixture.app/Extra.plist").chmod(0o600)

    out1 = tmp_path / "out1.ipa"
    out2 = tmp_path / "out2.ipa"
    info1 = repack_ipa(root, ipa, out1)
    info2 = repack_ipa(root, ipa, out2)
    assert out1.read_bytes() == out2.read_bytes()
    assert info1["added_entries"] == [
        "Payload/Fixture.app/Extra.plist",
        "Payload/Fixture.app/Frameworks/extra.txt",
    ]
    assert info1["removed_entries"] == []
    assert info2["added_entries"] == info1["added_entries"]

    with zipfile.ZipFile(ipa) as zin, zipfile.ZipFile(out1) as zout:
        zin_infos = zin.infolist()
        zout_infos = zout.infolist()
        assert zout.comment == zin.comment == b"featured-comment"
        # Original entries stay in original order first.
        assert [i.filename for i in zout_infos[: len(zin_infos)]] == [i.filename for i in zin_infos]
        for a, b in zip(zin_infos, zout_infos):
            assert a.date_time == b.date_time == FIXED_DATE
            assert a.compress_type == b.compress_type
            assert a.external_attr == b.external_attr
            assert a.create_system == b.create_system
        added = {i.filename: i for i in zout_infos[len(zin_infos) :]}
        assert set(added) == set(info1["added_entries"])
        for name, zi in added.items():
            assert zi.date_time == (1980, 1, 1, 0, 0, 0)
            assert zi.compress_type == zipfile.ZIP_DEFLATED
            assert zi.create_system == 3
            mode = (zi.external_attr >> 16) & 0o777
            expected_mode = 0o640 if name.endswith("extra.txt") else 0o600
            assert mode == expected_mode
        assert zip_entries(out1)["Payload/Fixture.app/Frameworks/extra.txt"] == b"hello new file\n"


def test_repack_source_date_epoch(tmp_path, monkeypatch):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    with IpaArchive(ipa) as archive:
        root = archive.extract_to(tmp_path / "work")
    (root / "Payload/Fixture.app/added.txt").write_text("x", encoding="utf-8")
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    out = tmp_path / "out.ipa"
    repack_ipa(root, ipa, out)
    with zipfile.ZipFile(out) as zf:
        zi = zf.getinfo("Payload/Fixture.app/added.txt")
        import datetime as dt

        expected = dt.datetime.fromtimestamp(1700000000, tz=dt.timezone.utc)
        assert zi.date_time == (expected.year, expected.month, expected.day, expected.hour, expected.minute, expected.second)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "not-a-number")
    out2 = tmp_path / "out2.ipa"
    repack_ipa(root, ipa, out2)
    with zipfile.ZipFile(out2) as zf:
        assert zf.getinfo("Payload/Fixture.app/added.txt").date_time == (1980, 1, 1, 0, 0, 0)


def test_repack_remove_paths_and_errors(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    with IpaArchive(ipa) as archive:
        root = archive.extract_to(tmp_path / "work")
    out = tmp_path / "removed.ipa"
    info = repack_ipa(root, ipa, out, remove_paths={"Payload/Fixture.app/Info.plist"})
    assert info["removed_entries"] == ["Payload/Fixture.app/Info.plist"]
    assert "Payload/Fixture.app/Info.plist" not in zip_entries(out)

    # Missing original file in workspace is refused.
    (root / "Payload/Fixture.app/Fixture").unlink()
    with pytest.raises(IpaFormatError, match="missing original archive entries"):
        repack_ipa(root, ipa, tmp_path / "missing.ipa")
    assert not (tmp_path / "missing.ipa").exists()


def test_repack_rejects_symlink_in_workspace(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    with IpaArchive(ipa) as archive:
        root = archive.extract_to(tmp_path / "work")
    os.symlink("/etc/passwd", root / "Payload/Fixture.app/link")
    with pytest.raises(IpaFormatError, match="non-regular file"):
        repack_ipa(root, ipa, tmp_path / "out.ipa")
    assert not (tmp_path / "out.ipa").exists()


def test_repack_preserves_plist_format_after_patch(tmp_path):
    ipa = make_featured_ipa(tmp_path, "featured.ipa")
    with IpaArchive(ipa) as archive:
        root = archive.extract_to(tmp_path / "work")
    info_path = root / "Payload/Fixture.app/PlugIns/Widget.appex/Info.plist"
    info_path.write_bytes(plist_bytes(bundle_plist(CFBundleExecutable="Widget", CFBundleIdentifier="x.widget", MinimumOSVersion="15.0"), "xml"))
    out = tmp_path / "out.ipa"
    repack_ipa(root, ipa, out)
    ext_info = read_plist(zip_entries(out)["Payload/Fixture.app/PlugIns/Widget.appex/Info.plist"])
    assert ext_info["MinimumOSVersion"] == "15.0"
