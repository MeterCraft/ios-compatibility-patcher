"""Shared pytest configuration and fixture builders for iospatcher tests."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
TESTS = Path(__file__).resolve().parent
for p in (str(SRC), str(TESTS)):
    if p not in sys.path:
        sys.path.insert(0, p)

import pytest  # noqa: E402

from helpers import (  # noqa: E402
    fixture_bytes,
    make_basic_ipa,
    make_featured_ipa,
    write_ipa,
)


@pytest.fixture
def basic_ipa(tmp_path):
    return make_basic_ipa(tmp_path, "basic.ipa")


@pytest.fixture
def featured_ipa(tmp_path):
    return make_featured_ipa(tmp_path, "featured.ipa")


@pytest.fixture
def exe_bytes():
    return fixture_bytes("FixtureApp")


@pytest.fixture
def ext_bytes():
    return fixture_bytes("FixtureExt")


@pytest.fixture
def write_profile(tmp_path):
    import json

    def _write(data: dict, name: str = "profile.json") -> Path:
        p = tmp_path / name
        p.write_text(json.dumps(data), encoding="utf-8")
        return p

    return _write


__all__ = [
    "ROOT",
    "SRC",
    "TESTS",
    "fixture_bytes",
    "make_basic_ipa",
    "make_featured_ipa",
    "write_ipa",
]
