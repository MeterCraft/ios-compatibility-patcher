"""Global JSON configuration profile for iospatcher.

The profile is a single JSON document that applies to every IPA processed by
the tool.  It is validated strictly (unknown keys, wrong types, impossible
versions) so that mistakes never silently fall back to defaults.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import TOOL_NAME
from .errors import ConfigError
from .util import parse_version

# ---------------------------------------------------------------------------
# Schema constants
# ---------------------------------------------------------------------------

_ALLOWED_TOP = {"device", "ios", "patches", "signing"}
_ALLOWED_DEVICE = {"model", "machine", "name"}
_ALLOWED_IOS = {"version", "minimumVersion", "build", "kernelVersion"}
_ALLOWED_PATCHES = {
    "minimumOSVersion",
    "injectCompatibilityLayer",
    "spoofDeviceInformation",
    "spoofSystemVersion",
    "injectIntoExtensions",
    "relaxRequiredDeviceCapabilities",
    "removeSupportedDevices",
    "swiftABICompatibility",
    "bypassDeviceSupportGate",
    "cameraDeviceModelFallback",
    "cameraUILayoutFix",
    "cameraTapMaskDimensionFix",
}
_REQUIRED_PATCHES = {
    "minimumOSVersion",
    "injectCompatibilityLayer",
    "spoofDeviceInformation",
    "spoofSystemVersion",
}
_ALLOWED_SIGNING = {
    "tool",
    "binary",
    "p12",
    "password",
    "passwordEnv",
    "provisioningProfile",
    "entitlements",
    "teamName",
    "timestampUrl",
    "command",
}

_MODEL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*[0-9]+,[0-9]+$")
_MACHINE_RE = re.compile(r"^[A-Za-z0-9]+[Aa][Pp]$")
_BUILD_RE = re.compile(r"^[0-9]{1,2}[A-Z][0-9]{1,5}[a-z]?$")
_KERNEL_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")

DEFAULT_PROFILE: dict[str, Any] = {
    "device": {
        "model": "iPhone15,2",
        "machine": "D73AP",
        "name": "iPhone 14 Pro",
    },
    "ios": {
        "version": "17.0",
        "minimumVersion": "15.0",
    },
    "patches": {
        "minimumOSVersion": True,
        "injectCompatibilityLayer": True,
        "spoofDeviceInformation": True,
        "spoofSystemVersion": True,
    },
}


def default_config_path() -> Path:
    """Return the per-user global profile path (XDG aware)."""
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / TOOL_NAME / "profile.json"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DeviceProfile:
    model: str
    machine: str
    name: str


@dataclass(frozen=True)
class IosProfile:
    version: str
    minimum_version: str
    build: str | None = None
    kernel_version: str | None = None


@dataclass(frozen=True)
class PatchOptions:
    minimum_os_version: bool = True
    inject_compatibility_layer: bool = True
    spoof_device_information: bool = True
    spoof_system_version: bool = True
    inject_into_extensions: bool = False
    relax_required_device_capabilities: bool = False
    remove_supported_devices: bool = False
    swift_abi_compatibility: bool = False
    bypass_device_support_gate: bool = False
    camera_device_model_fallback: bool = False
    camera_ui_layout_fix: bool = False
    camera_tap_mask_dimension_fix: bool = False

    @property
    def runtime_active(self) -> bool:
        return self.spoof_device_information or self.spoof_system_version


@dataclass(frozen=True)
class SigningProfile:
    tool: str = "none"
    binary: str | None = None
    p12: str | None = None
    password: str | None = None
    password_env: str | None = None
    provisioning_profile: str | None = None
    entitlements: str | None = None
    team_name: str | None = None
    timestamp_url: str | None = None
    command: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class Profile:
    device: DeviceProfile
    ios: IosProfile
    patches: PatchOptions
    signing: SigningProfile = field(default_factory=SigningProfile)

    def to_dict(self, *, mask_secrets: bool = True) -> dict[str, Any]:
        signing: dict[str, Any] = {
            "tool": self.signing.tool,
            "binary": self.signing.binary,
            "p12": self.signing.p12,
            "passwordEnv": self.signing.password_env,
            "provisioningProfile": self.signing.provisioning_profile,
            "entitlements": self.signing.entitlements,
            "teamName": self.signing.team_name,
            "timestampUrl": self.signing.timestamp_url,
            "command": list(self.signing.command),
        }
        if self.signing.password is not None:
            signing["password"] = "***" if mask_secrets else self.signing.password
        return {
            "device": {
                "model": self.device.model,
                "machine": self.device.machine,
                "name": self.device.name,
            },
            "ios": {
                "version": self.ios.version,
                "minimumVersion": self.ios.minimum_version,
                "build": self.ios.build,
                "kernelVersion": self.ios.kernel_version,
            },
            "patches": {
                "minimumOSVersion": self.patches.minimum_os_version,
                "injectCompatibilityLayer": self.patches.inject_compatibility_layer,
                "spoofDeviceInformation": self.patches.spoof_device_information,
                "spoofSystemVersion": self.patches.spoof_system_version,
                "injectIntoExtensions": self.patches.inject_into_extensions,
                "relaxRequiredDeviceCapabilities": self.patches.relax_required_device_capabilities,
                "removeSupportedDevices": self.patches.remove_supported_devices,
                "swiftABICompatibility": self.patches.swift_abi_compatibility,
                "bypassDeviceSupportGate": self.patches.bypass_device_support_gate,
                "cameraDeviceModelFallback": self.patches.camera_device_model_fallback,
                "cameraUILayoutFix": self.patches.camera_ui_layout_fix,
                "cameraTapMaskDimensionFix": self.patches.camera_tap_mask_dimension_fix,
            },
            "signing": signing,
        }


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_dict(obj: dict[str, Any], key: str, errors: list[str], where: str) -> dict[str, Any]:
    if key not in obj:
        errors.append(f"{where}: missing required section '{key}'")
        return {}
    value = obj[key]
    if not isinstance(value, dict):
        errors.append(f"{where}.{key}: must be an object")
        return {}
    return value


def _check_unknown(obj: dict[str, Any], allowed: set[str], errors: list[str], where: str) -> None:
    for key in obj:
        if key not in allowed:
            errors.append(f"{where}: unknown key '{key}' (allowed: {', '.join(sorted(allowed))})")


def _require_str(obj: dict[str, Any], key: str, errors: list[str], where: str) -> str | None:
    if key not in obj:
        errors.append(f"{where}: missing required key '{key}'")
        return None
    value = obj[key]
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{where}.{key}: must be a non-empty string")
        return None
    return value


def _optional_str(obj: dict[str, Any], key: str, errors: list[str], where: str) -> str | None:
    value = obj.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{where}.{key}: must be a non-empty string or null")
        return None
    return value


def validate_profile_dict(raw: Any) -> tuple[Profile | None, list[str], list[str]]:
    """Validate a decoded JSON profile.

    Returns ``(profile, errors, warnings)``.  ``profile`` is ``None`` when
    errors were found.
    """
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(raw, dict):
        return None, ["profile root: must be a JSON object"], warnings
    _check_unknown(raw, _ALLOWED_TOP, errors, "profile")

    # --- device -----------------------------------------------------------
    dev_raw = _require_dict(raw, "device", errors, "profile")
    _check_unknown(dev_raw, _ALLOWED_DEVICE, errors, "device")
    model = _require_str(dev_raw, "model", errors, "device") or ""
    machine = _require_str(dev_raw, "machine", errors, "device") or ""
    name = _require_str(dev_raw, "name", errors, "device") or ""
    if model and not _MODEL_RE.match(model):
        errors.append(
            f"device.model: invalid device model identifier {model!r} (expected e.g. 'iPhone15,2')"
        )
    if machine and not _MACHINE_RE.match(machine):
        errors.append(
            f"device.machine: invalid board/machine identifier {machine!r} (expected e.g. 'D73AP')"
        )
    if name and (len(name) > 64 or any(ord(c) < 32 for c in name)):
        errors.append("device.name: must be at most 64 printable characters")

    # --- ios --------------------------------------------------------------
    ios_raw = _require_dict(raw, "ios", errors, "profile")
    _check_unknown(ios_raw, _ALLOWED_IOS, errors, "ios")
    version = _require_str(ios_raw, "version", errors, "ios") or ""
    minimum = _require_str(ios_raw, "minimumVersion", errors, "ios") or ""
    build = _optional_str(ios_raw, "build", errors, "ios")
    kernel = _optional_str(ios_raw, "kernelVersion", errors, "ios")
    for label, value in (("ios.version", version), ("ios.minimumVersion", minimum)):
        if value:
            try:
                parse_version(value)
            except ValueError as exc:
                errors.append(f"{label}: {exc}")
    if version and minimum:
        try:
            if parse_version(minimum) > parse_version(version):
                warnings.append(
                    f"ios.minimumVersion ({minimum}) is newer than the spoofed ios.version ({version}); "
                    "the app will claim to require a newer OS than the device reports"
                )
        except ValueError:
            pass
    if build and not _BUILD_RE.match(build):
        errors.append(f"ios.build: invalid iOS build number {build!r} (expected e.g. '21A329')")
    if kernel and not _KERNEL_RE.match(kernel):
        errors.append(f"ios.kernelVersion: invalid kernel version {kernel!r} (expected e.g. '23.0.0')")

    # --- patches ----------------------------------------------------------
    patches_raw = _require_dict(raw, "patches", errors, "profile")
    _check_unknown(patches_raw, _ALLOWED_PATCHES, errors, "patches")
    for key in sorted(_REQUIRED_PATCHES):
        if key not in patches_raw:
            errors.append(f"patches: missing required key '{key}'")
    patch_values: dict[str, bool] = {}
    for key in sorted(_ALLOWED_PATCHES):
        if key in patches_raw:
            value = patches_raw[key]
            if type(value) is not bool:
                errors.append(f"patches.{key}: must be true or false")
            else:
                patch_values[key] = value
        else:
            patch_values[key] = False

    # --- signing ----------------------------------------------------------
    signing_raw = raw.get("signing", {})
    if not isinstance(signing_raw, dict):
        errors.append("signing: must be an object")
        signing_raw = {}
    _check_unknown(signing_raw, _ALLOWED_SIGNING, errors, "signing")
    tool = signing_raw.get("tool", "none")
    if not isinstance(tool, str) or tool not in {"none", "rcodesign", "zsign", "command"}:
        errors.append("signing.tool: must be one of 'none', 'rcodesign', 'zsign', 'command'")
        tool = "none"
    binary = _optional_str(signing_raw, "binary", errors, "signing")
    p12 = _optional_str(signing_raw, "p12", errors, "signing")
    password = signing_raw.get("password")
    if password is not None and not isinstance(password, str):
        errors.append("signing.password: must be a string or null")
        password = None
    password_env = _optional_str(signing_raw, "passwordEnv", errors, "signing")
    provisioning = _optional_str(signing_raw, "provisioningProfile", errors, "signing")
    entitlements = _optional_str(signing_raw, "entitlements", errors, "signing")
    team_name = _optional_str(signing_raw, "teamName", errors, "signing")
    timestamp_url = _optional_str(signing_raw, "timestampUrl", errors, "signing")
    command_raw = signing_raw.get("command", [])
    command: tuple[str, ...] = ()
    if not isinstance(command_raw, list) or not all(isinstance(x, str) and x for x in command_raw):
        errors.append("signing.command: must be a list of non-empty strings")
    else:
        command = tuple(command_raw)
    if tool == "command":
        if not command:
            errors.append("signing.command: required when signing.tool is 'command'")
        else:
            joined = " ".join(command)
            if "{input}" not in joined or "{output}" not in joined:
                errors.append("signing.command: must contain '{input}' and '{output}' placeholders")
    if tool == "zsign":
        if not p12:
            errors.append("signing.p12: required when signing.tool is 'zsign'")
        if not provisioning:
            errors.append("signing.provisioningProfile: required when signing.tool is 'zsign'")
    if tool == "rcodesign" and not p12:
        warnings.append(
            "signing.tool is 'rcodesign' without signing.p12: output will be ad-hoc signed only "
            "and is NOT installable on a stock device"
        )
    if password is not None and password_env is None:
        warnings.append(
            "signing.password is stored in plain text in the profile; prefer signing.passwordEnv"
        )

    if errors:
        return None, errors, warnings

    profile = Profile(
        device=DeviceProfile(model=model, machine=machine, name=name),
        ios=IosProfile(version=version, minimum_version=minimum, build=build, kernel_version=kernel),
        patches=PatchOptions(
            minimum_os_version=patch_values["minimumOSVersion"],
            inject_compatibility_layer=patch_values["injectCompatibilityLayer"],
            spoof_device_information=patch_values["spoofDeviceInformation"],
            spoof_system_version=patch_values["spoofSystemVersion"],
            inject_into_extensions=patch_values["injectIntoExtensions"],
            relax_required_device_capabilities=patch_values["relaxRequiredDeviceCapabilities"],
            remove_supported_devices=patch_values["removeSupportedDevices"],
            swift_abi_compatibility=patch_values["swiftABICompatibility"],
            bypass_device_support_gate=patch_values["bypassDeviceSupportGate"],
            camera_device_model_fallback=patch_values["cameraDeviceModelFallback"],
            camera_ui_layout_fix=patch_values["cameraUILayoutFix"],
            camera_tap_mask_dimension_fix=patch_values["cameraTapMaskDimensionFix"],
        ),
        signing=SigningProfile(
            tool=tool,
            binary=binary,
            p12=p12,
            password=password,
            password_env=password_env,
            provisioning_profile=provisioning,
            entitlements=entitlements,
            team_name=team_name,
            timestamp_url=timestamp_url,
            command=command,
        ),
    )
    if profile.patches.spoof_device_information or profile.patches.spoof_system_version:
        if not profile.patches.inject_compatibility_layer:
            warnings.append(
                "spoofDeviceInformation/spoofSystemVersion are enabled but injectCompatibilityLayer is "
                "false; no runtime spoofing will happen"
            )
    if profile.patches.inject_compatibility_layer and not profile.patches.runtime_active:
        warnings.append(
            "injectCompatibilityLayer is enabled but both spoof flags are false; the dylib will not "
            "be injected"
        )
    return profile, errors, warnings


# ---------------------------------------------------------------------------
# Loading / saving / editing
# ---------------------------------------------------------------------------


def load_profile(path: str | os.PathLike[str] | None = None) -> tuple[Profile, dict[str, Any]]:
    """Load and validate a profile.

    ``path`` may be ``None`` (use the default location), in which case built-in
    defaults are used when the file does not exist yet.  An explicitly given
    path must exist.
    """
    if path is None:
        config_path = default_config_path()
        explicit = False
    else:
        config_path = Path(path).expanduser()
        explicit = True

    meta: dict[str, Any] = {"path": str(config_path), "exists": config_path.exists()}
    if not config_path.exists():
        if explicit:
            raise ConfigError(f"configuration file not found: {config_path}")
        raw = copy.deepcopy(DEFAULT_PROFILE)
        meta["source"] = "built-in defaults"
    else:
        try:
            raw = json.loads(config_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ConfigError(f"{config_path}: invalid JSON: {exc}") from exc
        except OSError as exc:
            raise ConfigError(f"cannot read {config_path}: {exc}") from exc
        meta["source"] = str(config_path)

    profile, errors, warnings = validate_profile_dict(raw)
    meta["warnings"] = warnings
    if profile is None:
        joined = "\n  - ".join(errors)
        raise ConfigError(f"invalid configuration profile ({config_path}):\n  - {joined}")
    return profile, meta


def profile_to_json(profile: Profile, *, mask_secrets: bool = True, include_defaults: bool = False) -> str:
    """Serialise an effective profile as pretty JSON.

    ``include_defaults`` is accepted for backwards compatibility; the returned
    document always contains every effective value (defaults included).
    """
    del include_defaults
    return json.dumps(profile.to_dict(mask_secrets=mask_secrets), indent=2) + "\n"


def init_profile(path: str | os.PathLike[str] | None = None, *, force: bool = False) -> Path:
    """Write the documented example profile (with extended options)."""
    target = Path(path).expanduser() if path else default_config_path()
    if target.exists() and not force:
        raise ConfigError(f"configuration file already exists: {target} (use --force to overwrite)")
    target.parent.mkdir(parents=True, exist_ok=True)
    # Round-trip the example through validation so the shipped file is valid.
    example = _example_profile_dict()
    _, errors, _ = validate_profile_dict(example)
    if errors:  # pragma: no cover - programming error guard
        raise ConfigError("internal error: example profile is invalid: " + "; ".join(errors))
    target.write_text(json.dumps(example, indent=2) + "\n", encoding="utf-8")
    return target


def _example_profile_dict() -> dict[str, Any]:
    return {
        "device": {"model": "iPhone15,2", "machine": "D73AP", "name": "iPhone 14 Pro"},
        "ios": {"version": "17.0", "minimumVersion": "15.0", "build": "21A329"},
        "patches": {
            "minimumOSVersion": True,
            "injectCompatibilityLayer": True,
            "spoofDeviceInformation": True,
            "spoofSystemVersion": True,
            "injectIntoExtensions": False,
            "relaxRequiredDeviceCapabilities": False,
            "removeSupportedDevices": False,
            "swiftABICompatibility": False,
            "bypassDeviceSupportGate": False,
            "cameraDeviceModelFallback": False,
            "cameraUILayoutFix": False,
            "cameraTapMaskDimensionFix": False,
        },
        "signing": {
            "tool": "none",
            "binary": None,
            "p12": None,
            "passwordEnv": "IOSPATCHER_P12_PASSWORD",
            "provisioningProfile": None,
            "entitlements": None,
            "teamName": None,
            "timestampUrl": None,
            "command": [],
        },
    }


def edit_profile(path: str | os.PathLike[str] | None = None) -> Path:
    """Open the profile in $VISUAL/$EDITOR, creating it from the example first."""
    target = Path(path).expanduser() if path else default_config_path()
    if not target.exists():
        init_profile(target)
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR")
    if not editor:
        raise ConfigError(
            f"no editor configured; set $VISUAL or $EDITOR, or edit {target} manually"
        )
    cmd = shlex_split_command(editor) + [str(target)]
    try:
        result = subprocess.run(cmd, check=False)
    except OSError as exc:
        raise ConfigError(f"failed to launch editor {cmd[0]!r}: {exc}") from exc
    if result.returncode != 0:
        raise ConfigError(f"editor exited with status {result.returncode}")
    return target


def shlex_split_command(command: str) -> list[str]:
    import shlex

    return shlex.split(command)


def resolve_signing_password(signing: SigningProfile) -> str | None:
    """Resolve the p12 password from the environment or the profile."""
    if signing.password_env:
        env_value = os.environ.get(signing.password_env)
        if env_value is not None:
            return env_value
        if signing.password is None:
            raise ConfigError(
                f"environment variable {signing.password_env!r} is not set and signing.password is null"
            )
    return signing.password


def find_tool(name: str, configured: str | None = None) -> str | None:
    """Locate an external tool via an explicit path or PATH lookup."""
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        found = shutil.which(configured)
        return found
    return shutil.which(name)


def tool_available(name: str, configured: str | None = None) -> tuple[bool, str | None]:
    path = find_tool(name, configured)
    return (path is not None, path)


__all__ = [
    "DEFAULT_PROFILE",
    "DeviceProfile",
    "IosProfile",
    "PatchOptions",
    "Profile",
    "SigningProfile",
    "default_config_path",
    "edit_profile",
    "find_tool",
    "init_profile",
    "load_profile",
    "profile_to_json",
    "resolve_signing_password",
    "tool_available",
    "validate_profile_dict",
]
