"""Runtime compatibility layer resources and configuration helpers."""

from __future__ import annotations

import importlib.resources
import os
from pathlib import Path
from typing import Any

from .config import Profile
from .errors import PatcherError
from .plistutil import dump_plist

DYLIB_NAME = "libIOSCompat.dylib"
CONFIG_PLIST_NAME = "IOSCompatConfig.plist"
MAIN_DYLIB_LOAD_PATH = f"@executable_path/Frameworks/{DYLIB_NAME}"


def prebuilt_dylib_bytes(override: str | os.PathLike[str] | None = None) -> tuple[bytes, str]:
    """Return the compatibility dylib bytes and a description of their origin."""
    if override is not None:
        path = Path(override).expanduser()
        try:
            return path.read_bytes(), str(path)
        except OSError as exc:
            raise PatcherError(f"cannot read compatibility dylib override {path}: {exc}") from exc
    try:
        resource = importlib.resources.files("iospatcher").joinpath("resources", DYLIB_NAME)
        return resource.read_bytes(), "iospatcher/resources/" + DYLIB_NAME
    except (FileNotFoundError, ModuleNotFoundError, OSError) as exc:
        raise PatcherError(
            "bundled compatibility dylib is missing from the installation; rebuild it with "
            f"scripts/build_runtime.sh or pass --dylib PATH ({exc})"
        ) from exc


def build_runtime_config(profile: Profile, *, logging: bool = False) -> dict[str, Any]:
    """Build the plist dictionary read by libIOSCompat at process start."""
    return {
        "Enabled": True,
        "SpoofDeviceInformation": bool(profile.patches.spoof_device_information),
        "SpoofSystemVersion": bool(profile.patches.spoof_system_version),
        "DeviceModel": profile.device.model,
        "DeviceMachine": profile.device.machine,
        "DeviceName": profile.device.name,
        "IOSVersion": profile.ios.version,
        "IOSBuild": profile.ios.build or "",
        "IOSKernelVersion": profile.ios.kernel_version or "",
        "Logging": bool(logging),
    }


def build_runtime_config_plist(profile: Profile, *, logging: bool = False) -> bytes:
    return dump_plist(build_runtime_config(profile, logging=logging), "binary")


def validate_runtime_config(obj: Any) -> list[str]:
    """Validate an IOSCompatConfig.plist dictionary; returns problems."""
    import re

    problems: list[str] = []
    if not isinstance(obj, dict):
        return ["IOSCompatConfig.plist root is not a dictionary"]
    for key in ("Enabled", "SpoofDeviceInformation", "SpoofSystemVersion", "Logging"):
        if key in obj and type(obj[key]) is not bool:
            problems.append(f"{key} must be a boolean")
    for key in ("DeviceModel", "DeviceMachine", "DeviceName", "IOSVersion", "IOSBuild", "IOSKernelVersion"):
        if key in obj and not isinstance(obj[key], str):
            problems.append(f"{key} must be a string")
    if obj.get("SpoofDeviceInformation"):
        if not obj.get("DeviceModel"):
            problems.append("SpoofDeviceInformation is true but DeviceModel is empty")
        if not obj.get("DeviceMachine"):
            problems.append("SpoofDeviceInformation is true but DeviceMachine is empty")
        if not obj.get("DeviceName"):
            problems.append("SpoofDeviceInformation is true but DeviceName is empty")
    if obj.get("SpoofSystemVersion"):
        version = obj.get("IOSVersion")
        if not isinstance(version, str) or not re.match(r"^[0-9]+(\.[0-9]+){0,2}$", version):
            problems.append("SpoofSystemVersion is true but IOSVersion is missing or invalid")
        build = obj.get("IOSBuild")
        if build and not re.match(r"^[0-9]{1,2}[A-Z][0-9]{1,5}[a-z]?$", build):
            problems.append(f"IOSBuild is invalid: {build!r}")
        kernel = obj.get("IOSKernelVersion")
        if kernel and not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+$", kernel):
            problems.append(f"IOSKernelVersion is invalid: {kernel!r}")
    return problems


def dylib_load_path_for(executable_path: Path, main_app: Path) -> str:
    """Compute the LC_LOAD_DYLIB path for the main app or an embedded bundle.

    Main executable: ``@executable_path/Frameworks/libIOSCompat.dylib``.
    Extension/app-clip executable: a ``@loader_path``-relative path to the
    single shared dylib inside the main app's ``Frameworks`` directory.
    """
    main_exec_dir = main_app
    if executable_path.parent == main_exec_dir:
        return MAIN_DYLIB_LOAD_PATH
    frameworks_dir = main_app / "Frameworks"
    rel = os.path.relpath(frameworks_dir, executable_path.parent)
    rel = rel.replace(os.sep, "/")
    return f"@loader_path/{rel}/{DYLIB_NAME}"
