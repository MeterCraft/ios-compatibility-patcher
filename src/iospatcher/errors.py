"""Exception hierarchy used across iospatcher."""

from __future__ import annotations


class PatcherError(Exception):
    """Base class for all expected, user-facing errors."""


class ConfigError(PatcherError):
    """The configuration profile is missing, malformed or inconsistent."""


class IpaFormatError(PatcherError):
    """The input is not a structurally valid IPA."""


class PlistError(IpaFormatError):
    """A property list could not be parsed, patched or verified."""


class UnsafeArchiveError(IpaFormatError):
    """The archive contains a path or entry that is unsafe to extract."""


class MachOError(PatcherError):
    """A Mach-O binary could not be parsed or modified safely."""


class UnsupportedBinaryError(MachOError):
    """The binary uses an architecture/format this tool cannot patch safely."""


class EncryptedBinaryError(MachOError):
    """The binary is FairPlay-encrypted (cryptid != 0) and cannot be patched."""


class SigningError(PatcherError):
    """An external signing workflow failed or is not configured."""


class ValidationError(PatcherError):
    """A validation step failed."""
