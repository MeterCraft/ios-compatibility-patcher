"""Property-list parsing, verification and compatibility patching."""

from __future__ import annotations

import copy
import datetime as _dt
import plistlib
from typing import Any

from .config import IosProfile, PatchOptions
from .errors import PlistError

_PATCHABLE_KEYS = ("MinimumOSVersion", "UIRequiredDeviceCapabilities", "UISupportedDevices")

_PLATFORM_MAP = {
    "iphoneos": "iOS",
    "ios": "iOS",
    "watchos": "watchOS",
    "appletvos": "tvOS",
    "tvos": "tvOS",
    "macosx": "macOS",
    "xros": "visionOS",
    "xrOS".lower(): "visionOS",
}


def detect_plist_format(data: bytes) -> str:
    """Return ``'binary'`` or ``'xml'`` based on the plist header."""
    if data.startswith(b"bplist"):
        return "binary"
    stripped = data.lstrip()
    if stripped.startswith((b"<?xml", b"<!DOCTYPE plist", b"<plist")):
        return "xml"
    raise PlistError("unrecognised property list format (expected binary plist or XML plist)")


def load_plist(data: bytes) -> tuple[Any, str]:
    fmt = detect_plist_format(data)
    try:
        obj = plistlib.loads(data)
    except Exception as exc:  # plistlib raises several unrelated exception types
        raise PlistError(f"failed to parse property list: {exc}") from exc
    return obj, fmt


def load_plist_file(path: str) -> tuple[Any, str]:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise PlistError(f"cannot read property list {path}: {exc}") from exc
    return load_plist(data)


def dump_plist(obj: Any, fmt: str) -> bytes:
    """Serialise deterministically (sorted keys) in the requested format."""
    if fmt == "binary":
        return plistlib.dumps(obj, fmt=plistlib.FMT_BINARY, sort_keys=True)
    if fmt == "xml":
        return plistlib.dumps(obj, fmt=plistlib.FMT_XML, sort_keys=True)
    raise PlistError(f"unsupported plist format: {fmt!r}")


def jsonable(value: Any) -> Any:
    """Convert plist values into JSON-serialisable representations."""
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return {"$data_hex": bytes(value).hex()}
    if isinstance(value, _dt.datetime):
        return {"$date": value.isoformat()}
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return repr(value)


def bundle_platform(info: dict[str, Any]) -> str:
    """Best-effort platform classification of an app bundle from its Info.plist.

    Returns one of ``iOS``, ``watchOS``, ``tvOS``, ``macOS``, ``visionOS`` or
    ``unknown``.  iPhoneOS in ``CFBundleSupportedPlatforms`` is authoritative.
    """
    supported = info.get("CFBundleSupportedPlatforms")
    if isinstance(supported, list):
        names = {str(x).lower() for x in supported}
        for raw, friendly in _PLATFORM_MAP.items():
            if raw in names:
                return friendly
    dt_platform = info.get("DTPlatformName")
    if isinstance(dt_platform, str):
        friendly = _PLATFORM_MAP.get(dt_platform.lower())
        if friendly:
            return friendly
    return "unknown"


def patch_info_plist(
    data: bytes, options: PatchOptions, ios: IosProfile
) -> tuple[bytes, dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    """Apply compatibility metadata patches to an Info.plist.

    Returns ``(new_bytes, new_info, changes, info_before)``.  When nothing
    changes the original bytes are returned untouched.  The function verifies
    its own output and only ever touches the keys listed in ``_PATCHABLE_KEYS``.
    """
    old, fmt = load_plist(data)
    if not isinstance(old, dict):
        raise PlistError("Info.plist root object is not a dictionary")
    new = copy.deepcopy(old)
    changes: list[dict[str, Any]] = []

    if options.minimum_os_version:
        target = ios.minimum_version
        if new.get("MinimumOSVersion") != target:
            before = new.get("MinimumOSVersion")
            new["MinimumOSVersion"] = target
            changes.append(
                {
                    "key": "MinimumOSVersion",
                    "action": "set",
                    "before": jsonable(before),
                    "after": target,
                }
            )

    if options.relax_required_device_capabilities and "UIRequiredDeviceCapabilities" in new:
        before = new.pop("UIRequiredDeviceCapabilities")
        changes.append(
            {
                "key": "UIRequiredDeviceCapabilities",
                "action": "remove",
                "before": jsonable(before),
                "after": None,
            }
        )

    if options.remove_supported_devices and "UISupportedDevices" in new:
        before = new.pop("UISupportedDevices")
        changes.append({"key": "UISupportedDevices", "action": "remove", "before": jsonable(before), "after": None})

    if not changes:
        return data, old, [], old

    new_bytes = dump_plist(new, fmt)
    # Parse the result again and verify only allowed keys differ.
    reloaded, fmt2 = load_plist(new_bytes)
    if fmt2 != fmt:
        raise PlistError("internal error: plist format changed while patching")
    if reloaded != new:
        raise PlistError("internal error: re-parsed Info.plist differs from patched object")
    old_keys, new_keys = set(old), set(reloaded)
    added = new_keys - old_keys
    removed = old_keys - new_keys
    if not added <= set(_PATCHABLE_KEYS) or not removed <= set(_PATCHABLE_KEYS):
        raise PlistError("internal error: patch modified unexpected Info.plist keys")
    for key in new_keys & old_keys:
        if reloaded[key] != old[key] and key not in _PATCHABLE_KEYS:
            raise PlistError(f"internal error: patch modified unrelated key {key!r}")
    return new_bytes, reloaded, changes, old


def validate_version_key(info: dict[str, Any], key: str = "MinimumOSVersion") -> list[str]:
    """Return a list of problems with a version string key (empty if fine)."""
    problems: list[str] = []
    value = info.get(key)
    if value is None:
        problems.append(f"{key} is missing")
    elif not isinstance(value, str):
        problems.append(f"{key} is not a string (got {type(value).__name__})")
    else:
        from .util import parse_version

        try:
            parse_version(value)
        except ValueError as exc:
            problems.append(f"{key}: {exc}")
    return problems
