"""Tests for profile loading, strict validation and config CLI commands."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from helpers import ROOT, default_profile_dict, run_cli
from iospatcher.config import (
    DEFAULT_PROFILE,
    default_config_path,
    edit_profile,
    init_profile,
    load_profile,
    profile_to_json,
    resolve_signing_password,
    validate_profile_dict,
)
from iospatcher.errors import ConfigError


def test_example_profile_files_are_valid():
    for rel in ("config/profile.example.json",):
        raw = json.loads((ROOT / rel).read_text(encoding="utf-8"))
        profile, errors, _warnings = validate_profile_dict(raw)
        assert errors == []
        assert profile is not None
        assert profile.device.model == "iPhone15,2"
        assert profile.patches.minimum_os_version is True
        assert profile.signing.tool == "none"


def test_default_profile_dict_is_valid():
    profile, errors, warnings = validate_profile_dict(default_profile_dict())
    assert errors == [] and warnings == []
    assert profile is not None
    assert profile.ios.minimum_version == "15.0"
    assert profile.patches.inject_into_extensions is False
    assert profile.patches.relax_required_device_capabilities is False
    assert profile.patches.remove_supported_devices is False
    assert profile.patches.swift_abi_compatibility is False
    assert profile.patches.bypass_device_support_gate is False
    assert profile.signing.tool == "none"


def test_optional_patch_keys_default_false():
    raw = default_profile_dict()
    profile, errors, _ = validate_profile_dict(raw)
    assert errors == []
    assert profile.patches.inject_into_extensions is False
    assert profile.patches.swift_abi_compatibility is False
    assert profile.patches.bypass_device_support_gate is False
    assert profile.patches.camera_device_model_fallback is False
    assert profile.patches.camera_ui_layout_fix is False
    assert profile.patches.camera_tap_mask_dimension_fix is False
    # Explicit true is honoured.
    raw["patches"]["injectIntoExtensions"] = True
    raw["patches"]["relaxRequiredDeviceCapabilities"] = True
    raw["patches"]["removeSupportedDevices"] = True
    raw["patches"]["swiftABICompatibility"] = True
    raw["patches"]["bypassDeviceSupportGate"] = True
    raw["patches"]["cameraDeviceModelFallback"] = True
    raw["patches"]["cameraUILayoutFix"] = True
    raw["patches"]["cameraTapMaskDimensionFix"] = True
    profile, errors, _ = validate_profile_dict(raw)
    assert errors == []
    assert profile.patches.inject_into_extensions is True
    assert profile.patches.relax_required_device_capabilities is True
    assert profile.patches.remove_supported_devices is True
    assert profile.patches.swift_abi_compatibility is True
    assert profile.patches.bypass_device_support_gate is True
    assert profile.patches.camera_device_model_fallback is True
    assert profile.patches.camera_ui_layout_fix is True
    assert profile.patches.camera_tap_mask_dimension_fix is True


@pytest.mark.parametrize("raw", [[], "x", 5, None])
def test_root_must_be_object(raw):
    profile, errors, _ = validate_profile_dict(raw)
    assert profile is None
    assert any("root" in e for e in errors)


def test_unknown_keys_are_rejected():
    raw = default_profile_dict()
    raw["extra"] = 1
    raw["device"]["colour"] = "purple"
    raw["ios"]["codename"] = "x"
    raw["patches"]["magic"] = True
    raw["signing"] = {"tool": "none", "mystery": 1}
    profile, errors, _ = validate_profile_dict(raw)
    assert profile is None
    text = "\n".join(errors)
    assert "unknown key 'extra'" in text
    assert "unknown key 'colour'" in text
    assert "unknown key 'codename'" in text
    assert "unknown key 'magic'" in text
    assert "unknown key 'mystery'" in text


def test_missing_sections_and_required_patch_keys():
    raw = default_profile_dict()
    del raw["device"]
    _, errors, _ = validate_profile_dict(raw)
    assert any("missing required section 'device'" in e for e in errors)

    raw = default_profile_dict()
    del raw["patches"]["injectCompatibilityLayer"]
    _, errors, _ = validate_profile_dict(raw)
    assert any("missing required key 'injectCompatibilityLayer'" in e for e in errors)

    raw = {"device": {}, "ios": {}, "patches": {}}
    _, errors, _ = validate_profile_dict(raw)
    joined = "\n".join(errors)
    for key in ("model", "machine", "name", "version", "minimumVersion"):
        assert f"'{key}'" in joined
    for key in ("minimumOSVersion", "injectCompatibilityLayer", "spoofDeviceInformation", "spoofSystemVersion"):
        assert f"'{key}'" in joined


@pytest.mark.parametrize("value", ["iPhone", "iPhone15", "15,2", "iPhone15,2,3", "", 12, None])
def test_invalid_device_model(value):
    raw = default_profile_dict()
    raw["device"]["model"] = value
    profile, errors, _ = validate_profile_dict(raw)
    assert profile is None
    assert any("device.model" in e for e in errors)


@pytest.mark.parametrize("value", ["D73", "D73A", "d73apx", "", None])
def test_invalid_device_machine(value):
    raw = default_profile_dict()
    raw["device"]["machine"] = value
    profile, errors, _ = validate_profile_dict(raw)
    assert profile is None
    assert any("device.machine" in e for e in errors)


def test_valid_aliases_and_ipad_model():
    raw = default_profile_dict()
    raw["device"] = {"model": "iPad13,4", "machine": "D321AP", "name": "Test iPad"}
    profile, errors, _ = validate_profile_dict(raw)
    assert errors == [] and profile.device.model == "iPad13,4"


def test_invalid_device_name():
    raw = default_profile_dict()
    raw["device"]["name"] = "bad\nname"
    _, errors, _ = validate_profile_dict(raw)
    assert any("device.name" in e for e in errors)
    raw["device"]["name"] = "x" * 65
    _, errors, _ = validate_profile_dict(raw)
    assert any("device.name" in e for e in errors)


@pytest.mark.parametrize(
    "field,value",
    [
        ("version", "17."),
        ("version", "17.0.0.1"),
        ("version", "17.0 beta"),
        ("minimumVersion", "15.x"),
        ("minimumVersion", ""),
        ("build", "A329"),
        ("build", "21a329"),
        ("build", "21A"),
        ("kernelVersion", "23.0"),
        ("kernelVersion", "abc"),
    ],
)
def test_invalid_ios_fields(field, value):
    raw = default_profile_dict()
    raw["ios"][field] = value
    profile, errors, _ = validate_profile_dict(raw)
    assert profile is None
    assert any(field in e for e in errors)


def test_valid_optional_ios_fields():
    raw = default_profile_dict()
    raw["ios"]["build"] = "21A329"
    raw["ios"]["kernelVersion"] = "23.0.0"
    profile, errors, warnings = validate_profile_dict(raw)
    assert errors == [] and warnings == []
    assert profile.ios.build == "21A329"
    assert profile.ios.kernel_version == "23.0.0"


def test_minimum_newer_than_version_warns():
    raw = default_profile_dict()
    raw["ios"]["version"] = "15.0"
    raw["ios"]["minimumVersion"] = "16.0"
    profile, errors, warnings = validate_profile_dict(raw)
    assert errors == [] and profile is not None
    assert any("newer than the spoofed ios.version" in w for w in warnings)


@pytest.mark.parametrize(
    "key,value",
    [
        ("minimumOSVersion", 1),
        ("injectCompatibilityLayer", "true"),
        ("spoofDeviceInformation", None),
        ("injectIntoExtensions", 0),
        ("swiftABICompatibility", "yes"),
        ("bypassDeviceSupportGate", "yes"),
        ("cameraDeviceModelFallback", "yes"),
        ("cameraUILayoutFix", "yes"),
        ("cameraTapMaskDimensionFix", "yes"),
    ],
)
def test_patch_flags_must_be_booleans(key, value):
    raw = default_profile_dict()
    raw["patches"][key] = value
    profile, errors, _ = validate_profile_dict(raw)
    assert profile is None
    assert any(f"patches.{key}" in e for e in errors)


def test_spoof_flags_without_injection_warns():
    raw = default_profile_dict()
    raw["patches"]["injectCompatibilityLayer"] = False
    profile, errors, warnings = validate_profile_dict(raw)
    assert errors == [] and profile is not None
    assert any("no runtime spoofing" in w for w in warnings)

    raw = default_profile_dict()
    raw["patches"]["spoofDeviceInformation"] = False
    raw["patches"]["spoofSystemVersion"] = False
    profile, errors, warnings = validate_profile_dict(raw)
    assert errors == [] and profile is not None
    assert any("will not be injected" in w or "the dylib will not be injected" in w for w in warnings)


def test_signing_validation():
    raw = default_profile_dict()
    raw["signing"] = {"tool": "bogus"}
    _, errors, _ = validate_profile_dict(raw)
    assert any("signing.tool" in e for e in errors)

    raw = default_profile_dict()
    raw["signing"] = {"tool": "zsign"}
    _, errors, _ = validate_profile_dict(raw)
    joined = "\n".join(errors)
    assert "signing.p12" in joined and "signing.provisioningProfile" in joined

    raw = default_profile_dict()
    raw["signing"] = {"tool": "command"}
    _, errors, _ = validate_profile_dict(raw)
    assert any("signing.command: required" in e for e in errors)

    raw = default_profile_dict()
    raw["signing"] = {"tool": "command", "command": ["mytool", "{input}"]}
    _, errors, _ = validate_profile_dict(raw)
    assert any("must contain '{input}' and '{output}'" in e for e in errors)

    raw = default_profile_dict()
    raw["signing"] = {"tool": "command", "command": ["mytool", "{input}", "{output}"], "extra": 1}
    _, errors, _ = validate_profile_dict(raw)
    assert any("unknown key 'extra'" in e for e in errors)

    raw = default_profile_dict()
    raw["signing"] = {"tool": "rcodesign"}
    profile, errors, warnings = validate_profile_dict(raw)
    assert errors == [] and profile is not None
    assert any("ad-hoc signed only" in w for w in warnings)


def test_signing_password_warning_and_resolution(monkeypatch):
    raw = default_profile_dict()
    raw["signing"] = {"tool": "rcodesign", "password": "secret"}
    profile, errors, warnings = validate_profile_dict(raw)
    assert errors == [] and profile is not None
    assert any("plain text" in w for w in warnings)
    assert profile.signing.password == "secret"

    raw["signing"] = {"tool": "rcodesign", "password": "fallback", "passwordEnv": "IOP_TEST_PW"}
    profile, errors, _ = validate_profile_dict(raw)
    assert errors == [] and profile is not None
    monkeypatch.delenv("IOP_TEST_PW", raising=False)
    assert resolve_signing_password(profile.signing) == "fallback"
    monkeypatch.setenv("IOP_TEST_PW", "from-env")
    assert resolve_signing_password(profile.signing) == "from-env"

    raw["signing"] = {"tool": "rcodesign", "passwordEnv": "IOP_TEST_PW_MISSING"}
    profile, errors, _ = validate_profile_dict(raw)
    assert errors == []
    monkeypatch.delenv("IOP_TEST_PW_MISSING", raising=False)
    with pytest.raises(ConfigError, match="not set"):
        resolve_signing_password(profile.signing)


def test_profile_serialisation_masks_password():
    raw = default_profile_dict()
    raw["signing"] = {"tool": "rcodesign", "password": "topsecret"}
    profile, errors, _ = validate_profile_dict(raw)
    assert errors == []
    masked = json.loads(profile_to_json(profile, mask_secrets=True))
    assert masked["signing"]["password"] == "***"
    assert "topsecret" not in profile_to_json(profile)
    clear = profile.to_dict(mask_secrets=False)
    assert clear["signing"]["password"] == "topsecret"
    assert profile.to_dict()["device"]["model"] == "iPhone15,2"


def test_default_config_path_xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    assert default_config_path() == tmp_path / "cfg" / "iospatcher" / "profile.json"
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    assert default_config_path() == Path.home() / ".config" / "iospatcher" / "profile.json"


def test_load_profile_defaults_when_missing(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "empty"))
    profile, meta = load_profile(None)
    assert meta["source"] == "built-in defaults"
    assert meta["exists"] is False
    assert profile.device.model == DEFAULT_PROFILE["device"]["model"]

    with pytest.raises(ConfigError, match="not found"):
        load_profile(tmp_path / "does-not-exist.json")


def test_load_profile_errors_and_success(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid JSON"):
        load_profile(bad)
    bad.write_text(json.dumps({"device": {}}), encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid configuration profile"):
        load_profile(bad)
    good = tmp_path / "good.json"
    good.write_text(json.dumps(default_profile_dict()), encoding="utf-8")
    profile, meta = load_profile(good)
    assert meta["source"] == str(good)
    assert profile.ios.minimum_version == "15.0"


def test_init_profile_and_force(tmp_path):
    target = tmp_path / "nested" / "profile.json"
    path = init_profile(target)
    assert path == target
    data = json.loads(target.read_text(encoding="utf-8"))
    profile, errors, _ = validate_profile_dict(data)
    assert errors == [] and profile is not None
    assert data["ios"]["build"] == "21A329"
    target.write_text("broken", encoding="utf-8")
    with pytest.raises(ConfigError, match="already exists"):
        init_profile(target)
    init_profile(target, force=True)
    assert json.loads(target.read_text(encoding="utf-8"))["device"]["model"] == "iPhone15,2"


def test_edit_profile_launches_editor(tmp_path, monkeypatch):
    target = tmp_path / "profile.json"
    editor = tmp_path / "fake-editor.sh"
    editor.write_text('#!/bin/sh\nfor a in "$@"; do target="$a"; done\necho "# edited" >> "$target"\n', encoding="utf-8")
    editor.chmod(0o755)
    monkeypatch.setenv("VISUAL", "")
    monkeypatch.setenv("EDITOR", f"{editor} --flag")
    out = edit_profile(target)
    assert out == target
    assert "# edited" in target.read_text(encoding="utf-8")

    monkeypatch.setenv("EDITOR", "false")
    with pytest.raises(ConfigError, match="exited with status"):
        edit_profile(target)

    monkeypatch.setenv("VISUAL", "")
    monkeypatch.delenv("EDITOR", raising=False)
    with pytest.raises(ConfigError, match="no editor configured"):
        edit_profile(target)


# ---------------------------------------------------------------------------
# CLI config commands
# ---------------------------------------------------------------------------


def test_cli_config_show_builtin_defaults(tmp_path):
    env = {"XDG_CONFIG_HOME": str(tmp_path / "config-home")}
    res = run_cli("config", "show", env=env)
    assert res.returncode == 0
    data = json.loads(res.stdout)
    assert data["device"]["model"] == "iPhone15,2"
    assert data["signing"]["tool"] == "none"

    res = run_cli("config", "show", "--json", env=env)
    assert res.returncode == 0
    payload = json.loads(res.stdout)
    assert payload["source"] == "built-in defaults"
    assert payload["exists"] is False
    assert payload["profile"]["ios"]["minimumVersion"] == "15.0"


def test_cli_config_init_and_show_masks_password(tmp_path):
    cfg = tmp_path / "profile.json"
    res = run_cli("config", "init", "--config", str(cfg))
    assert res.returncode == 0, res.stderr
    assert cfg.is_file()
    res = run_cli("config", "init", "--config", str(cfg))
    assert res.returncode == 1
    assert "already exists" in res.stderr
    res = run_cli("config", "init", "--config", str(cfg), "--force")
    assert res.returncode == 0

    data = json.loads(cfg.read_text(encoding="utf-8"))
    data["signing"] = {"tool": "rcodesign", "password": "hunter2"}
    cfg.write_text(json.dumps(data), encoding="utf-8")
    res = run_cli("config", "show", "--config", str(cfg))
    assert res.returncode == 0
    assert "hunter2" not in res.stdout
    assert json.loads(res.stdout)["signing"]["password"] == "***"
    res = run_cli("config", "show", "--json", "--config", str(cfg))
    payload = json.loads(res.stdout)
    assert payload["profile"]["signing"]["password"] == "***"
    assert payload["source"] == str(cfg)


def test_cli_config_validate(tmp_path):
    good = tmp_path / "good.json"
    good.write_text(json.dumps(default_profile_dict()), encoding="utf-8")
    res = run_cli("config", "validate", "--config", str(good))
    assert res.returncode == 0
    assert "valid" in res.stdout.lower()
    res = run_cli("config", "validate", "--config", str(good), "--json")
    assert res.returncode == 0
    payload = json.loads(res.stdout)
    assert payload["valid"] is True and payload["errors"] == []

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"patches": {}}), encoding="utf-8")
    res = run_cli("config", "validate", "--config", str(bad), "--json")
    assert res.returncode == 1
    payload = json.loads(res.stdout)
    assert payload["valid"] is False and payload["errors"]
    assert payload["profile"] is None
    res = run_cli("config", "validate", "--config", str(bad))
    assert res.returncode == 1
    assert "INVALID" in res.stderr

    res = run_cli("config", "validate", "--config", str(tmp_path / "missing.json"), "--json")
    assert res.returncode == 1
    assert json.loads(res.stdout)["valid"] is False

    res = run_cli("config", "validate", "--json", env={"XDG_CONFIG_HOME": str(tmp_path / "none")})
    assert res.returncode == 0
    payload = json.loads(res.stdout)
    assert payload["valid"] is True and payload["source"] == "built-in defaults"


def test_copy_of_default_not_shared():
    raw = default_profile_dict()
    raw2 = copy.deepcopy(raw)
    raw2["device"]["model"] = "iPhone14,5"
    assert raw["device"]["model"] == "iPhone15,2"
