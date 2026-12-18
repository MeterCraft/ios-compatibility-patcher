"""Tests for small shared helpers in iospatcher.util."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

from helpers import ROOT

sys.path.insert(0, str(ROOT))

from iospatcher.util import human_size, parse_version, sha256_bytes, sha256_file, version_from_packed, version_to_str  # noqa: E402


@pytest.mark.parametrize(
    "text,expected",
    [
        ("15", (15, 0, 0)),
        ("15.0", (15, 0, 0)),
        ("15.2.1", (15, 2, 1)),
        ("17.0.0", (17, 0, 0)),
        ("9.3.5", (9, 3, 5)),
        ("0.0.1", (0, 0, 1)),
    ],
)
def test_parse_version(text, expected):
    assert parse_version(text) == expected


@pytest.mark.parametrize(
    "bad",
    ["", "x", "15.", ".15", "15..1", "15.0.0.0", "15 beta", "15.0-rc1", " 15.0", "15.0 ", "15,0", "١٥.٠", 15.0, None],
)
def test_parse_version_rejects(bad):
    with pytest.raises(ValueError, match="invalid version string"):
        parse_version(bad)  # type: ignore[arg-type]


def test_packed_version_roundtrip():
    # 15.2.1 packed as xxxx.yy.zz
    packed = (15 << 16) | (2 << 8) | 1
    assert version_from_packed(packed) == (15, 2, 1)
    assert version_to_str(version_from_packed(packed)) == "15.2.1"
    assert version_from_packed(0) == (0, 0, 0)
    assert version_from_packed((26 << 16) | (0 << 8) | 0) == (26, 0, 0)
    assert version_to_str((15, 0, 0)) == "15.0"
    assert version_to_str((15, 2, 0)) == "15.2"
    assert version_to_str((15, 2, 3)) == "15.2.3"


def test_hash_helpers(tmp_path):
    data = b"hello runtime\n" * 1000
    path = tmp_path / "blob.bin"
    path.write_bytes(data)
    expected = hashlib.sha256(data).hexdigest()
    assert sha256_bytes(data) == expected
    assert sha256_file(path) == expected
    # Small chunk size exercises the streaming loop.
    assert sha256_file(path, chunk_size=7) == expected


@pytest.mark.parametrize(
    "num,text",
    [
        (0, "0 B"),
        (512, "512 B"),
        (1023, "1023 B"),
        (1024, "1.0 KiB"),
        (1536, "1.5 KiB"),
        (1024 * 1024, "1.0 MiB"),
        (3 * 1024**3, "3.0 GiB"),
        (5 * 1024**3, "5.0 GiB"),
        (2 * 1024**4, "2.0 TiB"),
    ],
)
def test_human_size(num, text):
    assert human_size(num) == text
