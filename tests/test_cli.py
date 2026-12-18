"""CLI-level tests: subcommands, exit codes, JSON purity and error handling."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from helpers import (
    default_profile_dict,
    make_basic_ipa,
    make_featured_ipa,
    read_plist,
    run_cli,
    write_ipa,
    zip_entries,
)

MAIN = "Payload/Fixture.app"


def write_profile(path: Path, mutate=None) -> Path:
    raw = default_profile_dict()
    if mutate is not None:
        mutate(raw)
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


def test_version_command():
    res = run_cli("version")
    assert res.returncode == 0
    assert res.stdout.strip() == "iospatcher 0.1.0"
    res = run_cli("version", "--json")
    assert res.returncode == 0
    assert json.loads(res.stdout) == {"name": "iospatcher", "version": "0.1.0"}
    res = run_cli("--version")
    assert res.returncode == 0 and "iospatcher 0.1.0" in res.stdout


def test_no_command_and_unknown_command():
    res = run_cli()
    assert res.returncode == 2
    assert res.stdout == ""
    assert "usage: iospatcher" in res.stderr
    res = run_cli("definitely-not-a-command")
    assert res.returncode == 2
    assert res.stdout == ""
    assert "invalid choice" in res.stderr
    res = run_cli("patch")
    assert res.returncode == 2
    assert "usage: iospatcher patch" in res.stderr


def test_doctor_json_and_human(tmp_path):
    env = {"XDG_CONFIG_HOME": str(tmp_path / "cfg-home")}
    res = run_cli("doctor", "--json", env=env)
    assert res.returncode == 0, res.stderr
    info = json.loads(res.stdout)
    assert info["ok"] is True and info["issues"] == []
    assert info["tool"] == {"name": "iospatcher", "version": "0.1.0"}
    assert info["python"]["ok"] is True
    assert info["config"]["exists"] is False and info["config"]["valid"] is True
    assert info["config"]["source"] == "built-in defaults"
    assert info["runtime_dylib"]["present"] is True
    assert info["runtime_dylib"]["archs"] == ["arm64"]
    assert info["runtime_dylib"]["minos"]["minos"] == "12.0"
    assert info["runtime_dylib"]["id_dylib"] == "@rpath/libIOSCompat.dylib"
    assert set(info["signers"]) == {"rcodesign", "zsign"}

    res = run_cli("doctor", env=env)
    assert res.returncode == 0
    assert "All local checks passed." in res.stdout
    assert "Runtime dylib:" in res.stdout
    assert "not created, valid" in res.stdout
    assert "not found in PATH (optional)" in res.stdout or "rcodesign" in res.stdout


def test_doctor_reports_invalid_default_config(tmp_path):
    cfg_home = tmp_path / "cfg-home"
    (cfg_home / "iospatcher").mkdir(parents=True)
    (cfg_home / "iospatcher" / "profile.json").write_text("{broken", encoding="utf-8")
    env = {"XDG_CONFIG_HOME": str(cfg_home)}
    res = run_cli("doctor", "--json", env=env)
    assert res.returncode == 1
    info = json.loads(res.stdout)
    assert info["ok"] is False
    assert info["config"]["valid"] is False
    assert any("default profile is invalid" in i for i in info["issues"])
    res2 = run_cli("doctor", env=env)
    assert res2.returncode == 1
    assert "Issues:" in res2.stdout


def test_patch_errors_are_clean_and_leave_no_output(tmp_path):
    prof = write_profile(tmp_path / "profile.json")
    out = tmp_path / "out.ipa"

    res = run_cli("patch", str(tmp_path / "missing.ipa"), "-o", str(out), "-c", str(prof))
    assert res.returncode == 1
    assert res.stdout == ""
    assert "error: input IPA not found" in res.stderr
    assert not out.exists()

    # -vv adds a traceback for debugging.
    res = run_cli("patch", str(tmp_path / "missing.ipa"), "-o", str(out), "-c", str(prof), "-vv")
    assert res.returncode == 1
    assert "Traceback (most recent call last)" in res.stderr

    # Explicit missing config is an error, not silently replaced by defaults.
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    res = run_cli("patch", str(ipa), "-o", str(out), "-c", str(tmp_path / "nope.json"))
    assert res.returncode == 1
    assert "not found" in res.stderr and not out.exists()

    # Broken --dylib override.
    res = run_cli("patch", str(ipa), "-o", str(out), "-c", str(prof), "--dylib", str(tmp_path / "nope.dylib"))
    assert res.returncode == 1
    assert "compatibility dylib override" in res.stderr and not out.exists()


def test_patch_force_existing_output_and_json_purity(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    prof = write_profile(tmp_path / "profile.json")
    out = tmp_path / "out.ipa"
    out.write_bytes(b"old output")

    res = run_cli("patch", str(ipa), "-o", str(out), "-c", str(prof))
    assert res.returncode == 1
    assert "already exists" in res.stderr and "--force" in res.stderr
    assert out.read_bytes() == b"old output"

    res = run_cli("patch", str(ipa), "-o", str(out), "-c", str(prof), "--force", "--json")
    assert res.returncode == 0, res.stderr
    assert out.read_bytes() != b"old output"
    payload = json.loads(res.stdout)
    assert payload["ok"] is True
    assert res.stderr == ""


def test_patch_sign_flag_semantics(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    out = tmp_path / "out.ipa"
    prof = write_profile(tmp_path / "profile.json")  # signing.tool == none

    res = run_cli("patch", str(ipa), "-o", str(out), "-c", str(prof), "--sign")
    assert res.returncode == 1
    assert "signing.tool is 'none'" in res.stderr
    assert not out.exists()

    # --no-sign skips even a configured but unavailable signer.
    prof2 = write_profile(tmp_path / "rc.json", lambda raw: raw.__setitem__("signing", {"tool": "rcodesign", "binary": "/nonexistent/rcodesign"}))
    res = run_cli("patch", str(ipa), "-o", str(out), "-c", str(prof2), "--no-sign")
    assert res.returncode == 0, res.stderr
    assert "Signing: NOT SIGNED" in res.stdout
    assert out.is_file()

    # Without --no-sign the missing signer is a hard error before patching.
    out2 = tmp_path / "out2.ipa"
    res = run_cli("patch", str(ipa), "-o", str(out2), "-c", str(prof2))
    assert res.returncode == 1
    assert "not found" in res.stderr
    assert not out2.exists()


def test_patch_runtime_logging_and_quiet(tmp_path):
    ipa = make_featured_ipa(tmp_path, "featured.ipa")
    out = tmp_path / "out.ipa"
    prof = tmp_path / "profile.json"
    profile_text = json.dumps(default_profile_dict())
    prof.write_text(profile_text, encoding="utf-8")

    res = run_cli("patch", str(ipa), "-o", str(out), "-c", str(prof), "--runtime-logging", "-q")
    assert res.returncode == 0, res.stderr
    # -q hides progress info on stderr but warnings are still shown.
    assert "were NOT injected" in res.stderr
    assert "Profile:" not in res.stderr
    assert "Patched IPA:" in res.stdout
    entries = zip_entries(out)
    cfg = read_plist(entries[f"{MAIN}/IOSCompatConfig.plist"])
    assert cfg["Logging"] is True

    # Human summary contents.
    assert "Signing: NOT SIGNED" in res.stdout
    assert "Installed on a stock iPhone? NO" in res.stdout
    assert "Runtime layer:" in res.stdout
    assert "Warnings:" in res.stdout


def test_patch_verbose_logs_go_to_stderr(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    out = tmp_path / "out.ipa"
    prof = write_profile(tmp_path / "profile.json")
    res = run_cli("patch", str(ipa), "-o", str(out), "-c", str(prof), "-v")
    assert res.returncode == 0, res.stderr
    assert "Profile:" in res.stderr
    assert "Runtime dylib:" in res.stderr
    # stdout is only the final summary, not log lines.
    assert "Profile:" not in res.stdout
    assert res.stdout.startswith("\nPatched IPA:")


def test_patch_keep_unsigned_on_failing_command_signer(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    fail_script = tmp_path / "fail-sign.sh"
    fail_script.write_text('#!/bin/sh\necho "signer refused" >&2\nexit 5\n', encoding="utf-8")
    fail_script.chmod(0o755)
    prof = write_profile(
        tmp_path / "profile.json",
        lambda raw: raw.__setitem__("signing", {"tool": "command", "command": [str(fail_script), "{input}", "{output}"]}),
    )
    out = tmp_path / "out.ipa"
    res = run_cli("patch", str(ipa), "-o", str(out), "-c", str(prof), "--keep-unsigned")
    assert res.returncode == 1
    assert "preserved at" in res.stderr
    assert "status 5" in res.stderr
    assert not out.exists()
    backup = tmp_path / "out.unsigned.ipa"
    assert backup.is_file()
    assert f"{MAIN}/IOSCompatConfig.plist" in zip_entries(backup)


def test_config_edit_cli(tmp_path):
    cfg = tmp_path / "profile.json"
    res = run_cli("config", "init", "--config", str(cfg))
    assert res.returncode == 0 and "Configuration written to" in res.stdout
    editor = tmp_path / "editor.sh"
    editor.write_text('#!/bin/sh\nfor a in "$@"; do target="$a"; done\necho "edited" >> "$target"\n', encoding="utf-8")
    editor.chmod(0o755)
    res = run_cli("config", "edit", "--config", str(cfg), env={"VISUAL": "", "EDITOR": str(editor)})
    assert res.returncode == 0, res.stderr
    assert f"Edited {cfg}" in res.stdout
    assert cfg.read_text(encoding="utf-8").endswith("edited\n")

    res = run_cli("config", "edit", "--config", str(cfg), env={"VISUAL": "", "EDITOR": ""})
    assert res.returncode == 1
    assert "no editor configured" in res.stderr


def test_config_show_with_bad_default_is_error(tmp_path):
    env = {"XDG_CONFIG_HOME": str(tmp_path / "cfg")}
    (tmp_path / "cfg" / "iospatcher").mkdir(parents=True)
    (tmp_path / "cfg" / "iospatcher" / "profile.json").write_text("{}", encoding="utf-8")
    res = run_cli("config", "show", env=env)
    assert res.returncode == 1
    assert res.stdout == ""
    assert "invalid configuration profile" in res.stderr


def test_default_config_path_is_used_by_patch(tmp_path):
    env = {"XDG_CONFIG_HOME": str(tmp_path / "cfg")}
    (tmp_path / "cfg" / "iospatcher").mkdir(parents=True)
    raw = default_profile_dict()
    raw["ios"]["minimumVersion"] = "14.0"
    (tmp_path / "cfg" / "iospatcher" / "profile.json").write_text(json.dumps(raw), encoding="utf-8")
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    out = tmp_path / "out.ipa"
    res = run_cli("patch", str(ipa), "-o", str(out), "--json", env=env)
    assert res.returncode == 0, res.stderr
    payload = json.loads(res.stdout)
    assert payload["config"]["source"].endswith("iospatcher/profile.json")
    assert payload["effective_profile"]["ios"]["minimumVersion"] == "14.0"
    assert read_plist(zip_entries(out)[f"{MAIN}/Info.plist"])["MinimumOSVersion"] == "14.0"
