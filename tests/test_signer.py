"""Tests for the external signing workflow (adapters, preflight, orchestration steps)."""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import shutil
import stat
import subprocess
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from helpers import (
    default_profile_dict,
    make_basic_ipa,
    run_cli,
    write_ipa,
    zip_entries,
)
from iospatcher.config import validate_profile_dict
from iospatcher.errors import ConfigError, PatcherError, SigningError, ValidationError
from iospatcher.patcher import patch_ipa, sign_existing_ipa
from iospatcher.signer import (
    preflight_signing,
    sign_ipa_command,
    sign_ipa_zsign,
    signing_requested,
)
from iospatcher.validation import validate_ipa

MAIN = "Payload/Fixture.app"
FIXTURE = f"{MAIN}/Fixture"


def find_rcodesign() -> str | None:
    cand = os.environ.get("IOSPATCHER_RCODESIGN") or shutil.which("rcodesign")
    if cand and Path(cand).is_file() and os.access(cand, os.X_OK):
        return cand
    return None


requires_rcodesign = pytest.mark.skipif(find_rcodesign() is None, reason="rcodesign not available")


def find_zsign() -> str | None:
    cand = os.environ.get("IOSPATCHER_ZSIGN") or shutil.which("zsign")
    if cand and Path(cand).is_file() and os.access(cand, os.X_OK):
        return cand
    return None


requires_zsign = pytest.mark.skipif(
    find_zsign() is None or shutil.which("openssl") is None,
    reason="zsign or openssl not available",
)


def make_self_signed_p12_and_profile(
    tmp_path: Path,
    *,
    bundle_id: str = "com.example.fixture",
    app_id_bundle: str | None = None,
    team: str = "TEAM123456",
    password: str = "testpass",
) -> tuple[Path, Path, str]:
    """Generate a throwaway CA/leaf p12 and CMS-wrapped provisioning profile.

    The certificate is self-signed by a test root, so it is only useful for exercising
    zsign's signing mechanics and our offline validation; it can never be trusted by iOS.
    """
    def openssl(*args: str) -> None:
        subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=60)

    ca_key, ca = tmp_path / "test-ca.key", tmp_path / "test-ca.pem"
    leaf_key, leaf_csr, leaf = tmp_path / "test-leaf.key", tmp_path / "test-leaf.csr", tmp_path / "test-leaf.pem"
    ext = tmp_path / "test-leaf.ext"
    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(ca_key), "-out", str(ca),
        "-days", "3650", "-subj", "/CN=IOSPatcher Test Root CA/O=Test Org/C=US",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )
    openssl(
        "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(leaf_key), "-out", str(leaf_csr),
        "-subj", f"/UID={team}/CN=iPhone Distribution: Test Signer/OU={team}/O=Test Org/C=US",
    )
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=codeSigning\n",
        encoding="utf-8",
    )
    openssl(
        "x509", "-req", "-in", str(leaf_csr), "-CA", str(ca), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(leaf), "-days", "3650", "-extfile", str(ext),
    )
    p12 = tmp_path / "test-cert.p12"
    openssl(
        "pkcs12", "-export", "-out", str(p12), "-inkey", str(leaf_key), "-in", str(leaf),
        "-certfile", str(ca), "-passout", f"pass:{password}",
    )
    prof_plist = {
        "Name": "IOSPatcher Test Profile",
        "UUID": "11111111-2222-3333-4444-555555555555",
        "TeamIdentifier": [team],
        "TeamName": "Test Org",
        "ExpirationDate": datetime(2035, 1, 1, tzinfo=timezone.utc),
        "Entitlements": {
            "application-identifier": f"{team}.{app_id_bundle or bundle_id}",
            "com.apple.developer.team-identifier": team,
            "get-task-allow": False,
        },
    }
    profile_plist = tmp_path / "test-profile.plist"
    profile_plist.write_bytes(plistlib.dumps(prof_plist))
    mobileprovision = tmp_path / "test.mobileprovision"
    openssl(
        "cms", "-sign", "-in", str(profile_plist), "-signer", str(leaf), "-inkey", str(leaf_key),
        "-certfile", str(ca), "-outform", "DER", "-nodetach", "-binary", "-out", str(mobileprovision),
    )
    return p12, mobileprovision, password


def make_profile(**overrides):
    raw = default_profile_dict()
    raw.update(overrides)
    profile, errors, _ = validate_profile_dict(raw)
    assert errors == [], errors
    return profile


def make_sign_profile(tool, **signing):
    raw = default_profile_dict()
    raw["signing"] = {"tool": tool, **signing}
    profile, errors, _ = validate_profile_dict(raw)
    assert errors == [], errors
    return profile


def write_script(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def signer_copy_script(path: Path, *, log: Path | None = None, extra: str = "") -> Path:
    """Fake signer for the zsign adapter: parses ``-o OUT`` and copies INPUT -> OUT."""
    log_cmd = f'printf "%s\\n" "$@" > "{log}"\n' if log else ""
    return write_script(
        path,
        log_cmd
        + extra
        + 'out=""\nprev=""\nlast=""\nfor a in "$@"; do\n'
        '  if [ "$prev" = "-o" ]; then out="$a"; fi\n'
        '  prev="$a"\n  last="$a"\ndone\n'
        'if [ -z "$out" ]; then out="$2"; fi\n'
        'if [ "$last" = "$out" ]; then last="$1"; fi\n'
        'cp "$last" "$out"\n',
    )


def copy_command_script(path: Path, *, log: Path | None = None) -> Path:
    """Fake signer for the ``command`` adapter: argv is SCRIPT INPUT OUTPUT."""
    log_cmd = f'printf "%s\\n" "$@" > "{log}"\n' if log else ""
    return write_script(path, log_cmd + 'cp "$1" "$2"\n')


# ---------------------------------------------------------------------------
# sign decision & preflight
# ---------------------------------------------------------------------------


def test_signing_requested_matrix():
    none_profile = make_profile()
    assert signing_requested(none_profile, None) is False
    assert signing_requested(none_profile, False) is False
    with pytest.raises(SigningError, match="signing.tool is 'none'"):
        signing_requested(none_profile, True)

    rc = make_profile(signing={"tool": "rcodesign"})
    assert signing_requested(rc, None) is True
    assert signing_requested(rc, True) is True
    assert signing_requested(rc, False) is False


def test_preflight_rcodesign_missing_and_configured(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
    profile = make_sign_profile("rcodesign")
    with pytest.raises(SigningError, match="'rcodesign' not found in PATH"):
        preflight_signing(profile)

    fake = write_script(tmp_path / "rcodesign", "exit 0\n")
    profile = make_sign_profile("rcodesign", binary=str(fake))
    preflight_signing(profile)  # passes

    # Missing p12 file is caught before any patching work.
    profile = make_sign_profile("rcodesign", binary=str(fake), p12=str(tmp_path / "nope.p12"))
    with pytest.raises(SigningError, match="signing.p12 file not found"):
        preflight_signing(profile)

    p12 = tmp_path / "cert.p12"
    p12.write_bytes(b"fake")
    monkeypatch.setenv("IOP_PW_ENV", "")
    monkeypatch.delenv("IOP_PW_ENV", raising=False)
    profile = make_sign_profile(
        "rcodesign", binary=str(fake), p12=str(p12), passwordEnv="IOP_PW_ENV"
    )
    with pytest.raises(ConfigError, match="not set"):
        preflight_signing(profile)
    monkeypatch.setenv("IOP_PW_ENV", "secret")
    preflight_signing(profile)

    # Optional files are existence-checked.
    profile = make_sign_profile(
        "rcodesign",
        binary=str(fake),
        provisioningProfile=str(tmp_path / "missing.mobileprovision"),
    )
    with pytest.raises(SigningError, match="provisioningProfile file not found"):
        preflight_signing(profile)
    profile = make_sign_profile(
        "rcodesign", binary=str(fake), entitlements=str(tmp_path / "missing.plist")
    )
    with pytest.raises(SigningError, match="entitlements file not found"):
        preflight_signing(profile)


def test_preflight_zsign_requirements(tmp_path):
    from dataclasses import replace

    fake = write_script(tmp_path / "zsign", "exit 0\n")
    p12 = tmp_path / "cert.p12"
    p12.write_bytes(b"x")
    prof = tmp_path / "app.mobileprovision"
    prof.write_bytes(b"x")
    # Schema validation already requires p12 + profile for zsign; preflight
    # repeats the check as defence in depth for callers that build profiles
    # programmatically.
    full = make_sign_profile("zsign", binary=str(fake), p12=str(p12), provisioningProfile=str(prof))
    preflight_signing(full)

    no_p12 = replace(full, signing=replace(full.signing, p12=None))
    with pytest.raises(SigningError, match="signing.p12 is required"):
        preflight_signing(no_p12)

    no_prof = replace(full, signing=replace(full.signing, provisioning_profile=None))
    with pytest.raises(SigningError, match="provisioningProfile is required"):
        preflight_signing(no_prof)

    with pytest.raises(SigningError, match="'zsign' not found"):
        preflight_signing(make_sign_profile("zsign", binary=str(tmp_path / "absent"), p12=str(p12), provisioningProfile=str(prof)))


def test_preflight_command_tool_uses_command_executable(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
    profile = make_sign_profile("command", command=[str(tmp_path / "no-such-tool"), "{input}", "{output}"])
    with pytest.raises(SigningError, match="not found"):
        preflight_signing(profile)

    fake = write_script(tmp_path / "my-signer", "exit 0\n")
    profile = make_sign_profile("command", command=[str(fake), "{input}", "{output}"])
    preflight_signing(profile)

    # A bare name is looked up in PATH.
    profile = make_sign_profile("command", command=["my-signer", "{input}", "{output}"])
    with pytest.raises(SigningError, match="not found in PATH"):
        preflight_signing(profile)
    monkeypatch.setenv("PATH", str(tmp_path))
    preflight_signing(profile)

    # Placeholders in argv[0] are substituted at run time and not checked.
    profile = make_sign_profile("command", command=["{input}", "{output}"])
    preflight_signing(profile)

    # Missing placeholder is caught by preflight as well (schema validation
    # already rejects it; construct the invalid profile directly).
    from dataclasses import replace

    good = make_sign_profile("command", command=[str(fake), "{input}", "{output}"])
    broken = replace(good, signing=replace(good.signing, command=(str(fake), "{input}")))
    with pytest.raises(SigningError, match="must contain {input} and {output}"):
        preflight_signing(broken)
    empty = replace(good, signing=replace(good.signing, command=()))
    with pytest.raises(SigningError, match="signing.command is empty"):
        preflight_signing(empty)


# ---------------------------------------------------------------------------
# zsign and custom command adapters
# ---------------------------------------------------------------------------


def test_zsign_adapter_command_line_and_password_redaction(tmp_path, monkeypatch):
    ipa = make_basic_ipa(tmp_path, "in.ipa")
    p12 = tmp_path / "cert.p12"
    p12.write_bytes(b"p12")
    prov = tmp_path / "profile.mobileprovision"
    prov.write_bytes(b"prov")
    ent = tmp_path / "entitlements.plist"
    ent.write_bytes(b"<plist/>")
    log = tmp_path / "args.txt"
    zsign = signer_copy_script(tmp_path / "zsign", log=log)
    monkeypatch.setenv("IOP_PW", "s3cr3t-pw")

    profile = make_sign_profile(
        "zsign",
        binary=str(zsign),
        p12=str(p12),
        provisioningProfile=str(prov),
        entitlements=str(ent),
        passwordEnv="IOP_PW",
    )
    out = tmp_path / "out.ipa"
    outcome = sign_ipa_zsign(profile, ipa, out, tmp_path / "work")
    assert outcome.tool == "zsign" and outcome.applied and outcome.adhoc is False
    assert outcome.details["p12"] is True and outcome.details["entitlements_file"] is True
    assert out.is_file() and out.read_bytes() == ipa.read_bytes()
    args = log.read_text(encoding="utf-8").splitlines()
    assert args == [
        "-f", "-k", str(p12), "-m", str(prov), "-o", str(out), "-p", "s3cr3t-pw", "-e", str(ent), str(ipa)
    ]

    # Without a password there is no -p argument.
    log2 = tmp_path / "args2.txt"
    zsign2 = signer_copy_script(tmp_path / "zsign2", log=log2)
    profile2 = make_sign_profile("zsign", binary=str(zsign2), p12=str(p12), provisioningProfile=str(prov))
    sign_ipa_zsign(profile2, ipa, tmp_path / "out2.ipa", tmp_path / "work")
    assert "-p" not in log2.read_text(encoding="utf-8").splitlines()


def test_zsign_adapter_failure_and_missing_output(tmp_path):
    ipa = make_basic_ipa(tmp_path, "in.ipa")
    p12 = tmp_path / "cert.p12"
    p12.write_bytes(b"p12")
    prof = tmp_path / "app.mobileprovision"
    prof.write_bytes(b"prov")

    failing = write_script(tmp_path / "zsign-fail", 'echo "bad certificate password" >&2\nexit 4\n')
    profile = make_sign_profile("zsign", binary=str(failing), p12=str(p12), provisioningProfile=str(prof))
    with pytest.raises(SigningError, match="status 4"):
        sign_ipa_zsign(profile, ipa, tmp_path / "out.ipa", tmp_path / "work")
    assert not (tmp_path / "out.ipa").exists()

    silent = write_script(tmp_path / "zsign-silent", "exit 0\n")
    profile = make_sign_profile("zsign", binary=str(silent), p12=str(p12), provisioningProfile=str(prof))
    with pytest.raises(SigningError, match="produced no signed IPA"):
        sign_ipa_zsign(profile, ipa, tmp_path / "out.ipa", tmp_path / "work")


def test_command_adapter_placeholders_and_errors(tmp_path):
    ipa = make_basic_ipa(tmp_path, "in.ipa")
    log = tmp_path / "args.txt"
    script = write_script(
        tmp_path / "fake-sign",
        'printf "%s\\n" "$@" > "' + str(log) + '"\n'
        'in=""\nout=""\nfor a in "$@"; do\n'
        '  case "$a" in --in=*) in="${a#--in=}";; --out=*) out="${a#--out=}";; esac\n'
        'done\ncp "$in" "$out"\n',
    )
    p12 = tmp_path / "c.p12"
    p12.write_bytes(b"x")
    prov = tmp_path / "p.mobileprovision"
    prov.write_bytes(b"x")
    ent = tmp_path / "e.plist"
    ent.write_bytes(b"x")
    profile = make_sign_profile(
        "command",
        command=[
            str(script),
            "--in={input}",
            "--out={output}",
            "{p12}",
            "{provisioningProfile}",
            "{entitlements}",
        ],
        p12=str(p12),
        provisioningProfile=str(prov),
        entitlements=str(ent),
    )
    out = tmp_path / "signed.ipa"
    outcome = sign_ipa_command(profile, ipa, out, tmp_path / "work")
    assert outcome.tool == "command" and outcome.applied
    assert outcome.details["argv0"] == "fake-sign"
    assert out.read_bytes() == ipa.read_bytes()
    args = log.read_text(encoding="utf-8").splitlines()
    assert args == [
        f"--in={ipa}",
        f"--out={out}",
        str(p12),
        str(prov),
        str(ent),
    ]

    # Placeholder without the matching config value is refused before running.
    profile = make_sign_profile("command", command=[str(script), "{input}", "{output}", "{p12}"])
    with pytest.raises(SigningError, match="uses \\{p12\\} but the matching config value is unset"):
        sign_ipa_command(profile, ipa, tmp_path / "x.ipa", tmp_path / "work")

    # Command failure is reported with exit status and tail of output.
    bad = write_script(tmp_path / "bad-sign", 'echo "signing exploded" >&2\nexit 7\n')
    profile = make_sign_profile("command", command=[str(bad), "{input}", "{output}"])
    with pytest.raises(SigningError, match="status 7") as excinfo:
        sign_ipa_command(profile, ipa, tmp_path / "x.ipa", tmp_path / "work")
    assert "signing exploded" in str(excinfo.value)

    # Success without producing output is an error.
    profile = make_sign_profile("command", command=[str(write_script(tmp_path / "noop", "exit 0\n")), "{input}", "{output}"])
    with pytest.raises(SigningError, match="produced no output IPA"):
        sign_ipa_command(profile, ipa, tmp_path / "x.ipa", tmp_path / "work")


# ---------------------------------------------------------------------------
# End-to-end patch with external signers
# ---------------------------------------------------------------------------


def test_patch_with_fake_zsign_and_redacted_password(tmp_path, monkeypatch):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    p12 = tmp_path / "cert.p12"
    p12.write_bytes(b"p12")
    prof = tmp_path / "app.mobileprovision"
    prof.write_bytes(b"prov")
    zsign = signer_copy_script(tmp_path / "zsign")
    monkeypatch.setenv("IOP_TEST_PASSWORD", "hunter2-secret")
    profile = make_profile(
        signing={
            "tool": "zsign",
            "binary": str(zsign),
            "p12": str(p12),
            "provisioningProfile": str(prof),
            "passwordEnv": "IOP_TEST_PASSWORD",
        }
    )
    out = tmp_path / "patched.ipa"
    report_path = tmp_path / "report.json"
    report = patch_ipa(ipa, out, profile, report_path=report_path)
    assert report["ok"] is True
    assert report["output"]["unsigned"] is False
    assert report["signing"]["tool"] == "zsign" and report["signing"]["applied"] is True
    assert report["signing"]["adhoc"] is False
    assert report["output"]["installable_on_stock_device"] is None
    # Password never lands in reports, logs or stdout.
    raw_report = report_path.read_text(encoding="utf-8")
    assert "hunter2-secret" not in raw_report
    assert all("hunter2-secret" not in line for line in report["log"])
    assert validate_ipa(out)["valid"] is True
    # The fake signer receives the patched IPA, so the patch is in the output.
    entries = zip_entries(out)
    assert f"{MAIN}/Frameworks/libIOSCompat.dylib" in entries


def test_patch_signing_failure_leaves_no_output_and_keep_unsigned(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    failing = write_script(tmp_path / "zsign-fail", 'echo "nope" >&2\nexit 9\n')
    p12 = tmp_path / "cert.p12"
    p12.write_bytes(b"p12")
    prof = tmp_path / "app.mobileprovision"
    prof.write_bytes(b"prov")
    profile = make_profile(
        signing={"tool": "zsign", "binary": str(failing), "p12": str(p12), "provisioningProfile": str(prof)}
    )
    out = tmp_path / "patched.ipa"
    with pytest.raises(SigningError, match="status 9"):
        patch_ipa(ipa, out, profile)
    assert not out.exists()
    assert list(tmp_path.glob(".iospatcher-*")) == []

    with pytest.raises(SigningError, match="preserved at") as excinfo:
        patch_ipa(ipa, out, profile, keep_unsigned=True)
    backup = tmp_path / "patched.unsigned.ipa"
    assert backup.is_file()
    assert not out.exists()
    assert str(backup) in str(excinfo.value)
    assert "NOT installable" in str(excinfo.value)
    assert validate_ipa(backup)["structure_valid"] is True
    entries = zip_entries(backup)
    assert f"{MAIN}/Frameworks/libIOSCompat.dylib" in entries


def test_patch_with_signer_producing_invalid_output_is_removed(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    # Signer exits 0 and writes a valid ZIP, but without Payload/.
    bad_zip = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("hello.txt", "not an ipa")
    writer = write_script(tmp_path / "junk-sign", f'cp "{bad_zip}" "$2"\n')
    profile = make_profile(signing={"tool": "command", "command": [str(writer), "{input}", "{output}"]})
    out = tmp_path / "patched.ipa"
    with pytest.raises(SigningError, match="not an IPA|no Payload"):
        patch_ipa(ipa, out, profile)
    assert not out.exists()

    # Signer output is an IPA but breaks the runtime wiring -> validation error removes it.
    breaker = write_script(
        tmp_path / "break-sign",
        '''
python_bin=$(command -v python3)
"$python_bin" - "$1" "$2" <<'PY'
import sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
    for item in zin.infolist():
        data = zin.read(item.filename)
        if item.filename.endswith("Frameworks/libIOSCompat.dylib"):
            continue
        zout.writestr(item.filename, data)
PY
''',
    )
    profile = make_profile(signing={"tool": "command", "command": [str(breaker), "{input}", "{output}"]})
    with pytest.raises(ValidationError, match="failed post-patch validation"):
        patch_ipa(ipa, out, profile)
    assert not out.exists()


def test_patch_failure_with_non_zip_signer_output(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    writer = write_script(tmp_path / "garbage-sign", 'echo "not a zip" > "$2"\n')
    profile = make_profile(signing={"tool": "command", "command": [str(writer), "{input}", "{output}"]})
    with pytest.raises(SigningError, match="not a valid ZIP"):
        patch_ipa(ipa, tmp_path / "out.ipa", profile)
    assert not (tmp_path / "out.ipa").exists()


def test_patch_no_sign_with_configured_signer(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    # rcodesign is not installed in the test PATH / profile binary missing: --no-sign must skip it.
    profile = make_profile(signing={"tool": "rcodesign", "binary": str(tmp_path / "does-not-exist")})
    out = tmp_path / "patched.ipa"
    report = patch_ipa(ipa, out, profile, sign_flag=False)
    assert report["output"]["unsigned"] is True
    assert any("disabled for this run" in line for line in report["log"])
    assert validate_ipa(out)["structure_valid"] is True


@requires_rcodesign
def test_patch_with_rcodesign_adhoc(tmp_path):
    rc = find_rcodesign()
    assert rc is not None
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    profile = make_profile(signing={"tool": "rcodesign", "binary": rc})
    out = tmp_path / "patched.ipa"
    report_path = tmp_path / "report.json"
    report = patch_ipa(ipa, out, profile, report_path=report_path)
    assert report["ok"] is True
    assert report["signing"]["tool"] == "rcodesign"
    assert report["signing"]["adhoc"] is True
    assert report["output"]["unsigned"] is False
    assert any("ad-hoc" in w and "NOT installable" in w for w in report["warnings"])
    val = report["validation"]
    assert val["valid"] is True, val.get("errors")
    assert val["signature"]["state"] == "ad-hoc"
    assert val["signature"]["valid"] is True
    # The signed bundle was re-zipped with _CodeSignature sealed.
    entries = zip_entries(out)
    assert f"{MAIN}/_CodeSignature/CodeResources" in entries
    assert f"{MAIN}/Frameworks/libIOSCompat.dylib" in entries
    # Signature is valid after re-extraction as well.
    out_val = validate_ipa(out)
    assert out_val["valid"] is True and out_val["structure_valid"] is True
    assert json.loads(report_path.read_text(encoding="utf-8"))["output"]["signing"]["tool"] == "rcodesign"


@requires_rcodesign
def test_patch_rcodesign_failure_removes_output_and_keep_unsigned(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    failing = write_script(tmp_path / "rcodesign", 'echo "rcodesign exploded" >&2\nexit 2\n')
    profile = make_profile(signing={"tool": "rcodesign", "binary": str(failing)})
    out = tmp_path / "patched.ipa"
    with pytest.raises(SigningError, match="status 2"):
        patch_ipa(ipa, out, profile)
    assert not out.exists()
    assert list(tmp_path.glob(".iospatcher-*")) == []

    with pytest.raises(SigningError, match="preserved at"):
        patch_ipa(ipa, out, profile, keep_unsigned=True)
    assert not out.exists()
    assert (tmp_path / "patched.unsigned.ipa").is_file()


@requires_rcodesign
def test_sign_existing_ipa_with_rcodesign(tmp_path):
    rc = find_rcodesign()
    assert rc is not None
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    patched = tmp_path / "patched.ipa"
    patch_ipa(ipa, patched, make_profile())
    signed = tmp_path / "signed.ipa"
    profile = make_profile(signing={"tool": "rcodesign", "binary": rc})
    report = sign_existing_ipa(patched, signed, profile, report_path=tmp_path / "r.json")
    assert report["operation"] == "sign" and report["ok"] is True
    assert report["signing"]["adhoc"] is True
    assert report["output"]["signature_state"] == "ad-hoc"
    assert validate_ipa(signed)["valid"] is True
    # The runtime layer survived signing and repacking.
    entries = zip_entries(signed)
    assert f"{MAIN}/Frameworks/libIOSCompat.dylib" in entries


def test_sign_existing_ipa_with_command_and_validation_cleanup(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    patched = tmp_path / "patched.ipa"
    patch_ipa(ipa, patched, make_profile())
    log = tmp_path / "args.txt"
    script = copy_command_script(tmp_path / "fake-sign", log=log)
    profile = make_profile(signing={"tool": "command", "command": [str(script), "{input}", "{output}"]})
    signed = tmp_path / "signed.ipa"
    report = sign_existing_ipa(patched, signed, profile)
    assert report["ok"] is True and report["output"]["unsigned"] is False
    assert report["signing"]["tool"] == "command"
    assert validate_ipa(signed)["valid"] is True
    args = log.read_text(encoding="utf-8").splitlines()
    # The signer receives a private copy of the input and writes to a private
    # temporary output; the published file is swapped in only after checks.
    assert args[0] != str(patched) and args[1] != str(signed)
    sign_work = Path(args[0]).parent
    assert sign_work.name.startswith(".iospatcher-sign-") and sign_work.parent == tmp_path
    assert Path(args[0]).name == "input.ipa"
    assert Path(args[1]).parent == tmp_path and Path(args[1]).name.startswith(".iospatcher-signed-")
    assert not list(tmp_path.glob(".iospatcher-sign-*"))
    assert not list(tmp_path.glob(".iospatcher-signed-*"))

    # Tool 'none' refuses.
    with pytest.raises(SigningError, match="signing.tool is 'none'"):
        sign_existing_ipa(patched, tmp_path / "x.ipa", make_profile())

    # Output that breaks validation is removed.
    breaker = write_script(
        tmp_path / "break-sign",
        '''
python_bin=$(command -v python3)
"$python_bin" - "$1" "$2" <<'PY'
import sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(src) as zin:
    entries = [(i, zin.read(i.filename)) for i in zin.infolist()]
with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
    for item, data in entries:
        if item.filename.endswith("Frameworks/libIOSCompat.dylib"):
            continue
        zout.writestr(item.filename, data)
PY
''',
    )
    profile = make_profile(signing={"tool": "command", "command": [str(breaker), "{input}", "{output}"]})
    bad_out = tmp_path / "bad-signed.ipa"
    with pytest.raises(ValidationError, match="failed post-signing validation"):
        sign_existing_ipa(patched, bad_out, profile)
    assert not bad_out.exists()


def test_cli_sign_command_with_fake_command_signer(tmp_path):
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    prof_cfg = tmp_path / "profile.json"
    prof_cfg.write_text(json.dumps(default_profile_dict()), encoding="utf-8")
    patched = tmp_path / "patched.ipa"
    res = run_cli("patch", str(ipa), "-o", str(patched), "-c", str(prof_cfg), "--json")
    assert res.returncode == 0, res.stderr

    script = copy_command_script(tmp_path / "fake-sign")
    raw = default_profile_dict()
    raw["signing"] = {"tool": "command", "command": [str(script), "{input}", "{output}"]}
    prof_cfg.write_text(json.dumps(raw), encoding="utf-8")
    signed = tmp_path / "signed.ipa"
    res = run_cli("sign", str(patched), "-o", str(signed), "-c", str(prof_cfg), "--json")
    assert res.returncode == 0, res.stderr
    payload = json.loads(res.stdout)
    assert payload["ok"] is True and payload["signing"]["tool"] == "command"
    assert signed.is_file()
    assert validate_ipa(signed)["valid"] is True

    # Human mode prints the honest not-verified message.
    signed2 = tmp_path / "signed2.ipa"
    res2 = run_cli("sign", str(patched), "-o", str(signed2), "-c", str(prof_cfg))
    assert res2.returncode == 0, res2.stderr
    assert "NOT VERIFIED" in res2.stdout
    assert signed2.is_file()

    # Signing tool 'none' is an error.
    prof_cfg.write_text(json.dumps(default_profile_dict()), encoding="utf-8")
    res3 = run_cli("sign", str(patched), "-o", str(tmp_path / "nope.ipa"), "-c", str(prof_cfg))
    assert res3.returncode == 1
    assert "signing.tool is 'none'" in res3.stderr
    assert not (tmp_path / "nope.ipa").exists()


# ---------------------------------------------------------------------------
# Real zsign integration (skipped unless a zsign binary and openssl are available)
# ---------------------------------------------------------------------------


@requires_zsign
def test_real_zsign_patch_integration(tmp_path, monkeypatch):
    zsign = find_zsign()
    assert zsign is not None
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    sign_dir = tmp_path / "cert"
    sign_dir.mkdir()
    p12, mobileprovision, password = make_self_signed_p12_and_profile(sign_dir)
    monkeypatch.setenv("IOP_TEST_ZSIGN_PASSWORD", password)
    profile = make_profile(
        signing={
            "tool": "zsign",
            "binary": str(zsign),
            "p12": str(p12),
            "provisioningProfile": str(mobileprovision),
            "passwordEnv": "IOP_TEST_ZSIGN_PASSWORD",
        }
    )
    out = tmp_path / "patched.ipa"
    report_path = tmp_path / "report.json"
    report = patch_ipa(ipa, out, profile, report_path=report_path)
    assert report["ok"] is True
    assert report["signing"]["tool"] == "zsign" and report["signing"]["applied"] is True
    assert report["signing"]["adhoc"] is False
    assert report["output"]["unsigned"] is False
    assert report["output"]["signature_state"] == "cms-self-consistent"
    assert report["output"]["installable_on_stock_device"] is None
    raw_report = report_path.read_text(encoding="utf-8")
    assert password not in raw_report
    assert all(password not in line for line in report["log"])

    entries = zip_entries(out)
    assert f"{MAIN}/Frameworks/libIOSCompat.dylib" in entries
    assert f"{MAIN}/embedded.mobileprovision" in entries
    val = validate_ipa(out)
    assert val["valid"] is True, val["errors"]
    assert val["signature_state"] == "cms-self-consistent"
    assert val["provisioning_profile"]["application_identifier"] == "TEAM123456.com.example.fixture"
    assert val["signature"]["entitlements"]["application-identifier"] == "TEAM123456.com.example.fixture"
    assert not any("does not match the app bundle identifier" in w for w in val["warnings"])


@requires_zsign
def test_real_zsign_sign_existing_and_profile_mismatch_warning(tmp_path, monkeypatch):
    zsign = find_zsign()
    assert zsign is not None
    ipa = make_basic_ipa(tmp_path, "basic.ipa")
    patched = tmp_path / "patched.ipa"
    patch_ipa(ipa, patched, make_profile())
    sign_dir = tmp_path / "cert"
    sign_dir.mkdir()
    p12, mobileprovision, password = make_self_signed_p12_and_profile(
        sign_dir, app_id_bundle="com.other.app"
    )
    monkeypatch.setenv("IOP_TEST_ZSIGN_PASSWORD", password)
    profile = make_profile(
        signing={
            "tool": "zsign",
            "binary": str(zsign),
            "p12": str(p12),
            "provisioningProfile": str(mobileprovision),
            "passwordEnv": "IOP_TEST_ZSIGN_PASSWORD",
        }
    )
    signed = tmp_path / "signed.ipa"
    report = sign_existing_ipa(patched, signed, profile)
    assert report["operation"] == "sign" and report["ok"] is True
    assert report["output"]["signature_state"] == "cms-self-consistent"
    entries = zip_entries(signed)
    assert f"{MAIN}/Frameworks/libIOSCompat.dylib" in entries
    assert f"{MAIN}/embedded.mobileprovision" in entries
    val = validate_ipa(signed)
    assert val["valid"] is True, val["errors"]
    assert val["signature_state"] == "cms-self-consistent"
    assert any(
        "does not match the app bundle identifier 'com.example.fixture'" in w
        for w in val["warnings"]
    )
