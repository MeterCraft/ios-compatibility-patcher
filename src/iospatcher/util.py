"""Small shared helpers (version handling, hashing, size formatting)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

_VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){0,2}$")


def parse_version(value: str) -> tuple[int, int, int]:
    """Parse an Apple-style version string of 1-3 numeric components.

    ``"15"`` -> ``(15, 0, 0)``, ``"15.2.1"`` -> ``(15, 2, 1)``.
    Raises ``ValueError`` on malformed input.
    """
    if not isinstance(value, str) or not _VERSION_RE.match(value):
        raise ValueError(f"invalid version string: {value!r} (expected e.g. '15.0' or '17.0.1')")
    parts = [int(p) for p in value.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def version_from_packed(value: int) -> tuple[int, int, int]:
    """Decode a Mach-O packed version (xxxx.yy.zz nibbles)."""
    return ((value >> 16) & 0xFFFF, (value >> 8) & 0xFF, value & 0xFF)


def version_to_str(parts: tuple[int, int, int]) -> str:
    major, minor, patch = parts
    return f"{major}.{minor}.{patch}" if patch else f"{major}.{minor}"


def sha256_file(path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def human_size(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"  # pragma: no cover
