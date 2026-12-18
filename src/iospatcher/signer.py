"""External signing workflow adapters.

This tool does not implement Apple code signing.  It prepares an unsigned
patched IPA and, when configured, invokes an external signer:

* ``rcodesign`` (apple-codesign, Rust) signs the extracted app bundle in
  place; the patcher then repacks the signed bundle into the final IPA.
* ``zsign`` signs an IPA directly using a .p12 and provisioning profile.
* ``command`` runs a user-supplied template with ``{input}``/``{output}``.

No signer guarantees installability: that depends on the certificate,
provisioning profile, device UDID and Apple's trust evaluation.  See
``docs/signing.md``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import Profile, find_tool, resolve_signing_password
from .errors import SigningError

SIGN_TIMEOUT_SECONDS = 1800


@dataclass
class SignatureOutcome:
    tool: str
    applied: bool
    adhoc: bool = False
    messages: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


def signing_requested(profile: Profile, sign_flag: bool | None) -> bool:
    """Decide whether to sign: explicit --sign/--no-sign wins, else profile."""
    if sign_flag is True:
        if profile.signing.tool == "none":
            raise SigningError(
                "signing was requested (--sign) but signing.tool is 'none' in the profile; "
                "configure signing.tool (rcodesign, zsign or command)"
            )
        return True
    if sign_flag is False:
        return False
    return profile.signing.tool != "none"


def preflight_signing(profile: Profile) -> None:
    """Validate local prerequisites before doing any patching work."""
    s = profile.signing
    if s.tool == "none":
        raise SigningError("signing.tool is 'none'")
    if s.tool in ("rcodesign", "zsign"):
        binary = find_tool(s.tool, s.binary)
        if binary is None:
            hint = f" (configured binary: {s.binary})" if s.binary else ""
            raise SigningError(f"signing tool {s.tool!r} not found in PATH{hint}")
    if s.tool in ("rcodesign", "zsign") and s.p12:
        if not Path(s.p12).expanduser().is_file():
            raise SigningError(f"signing.p12 file not found: {s.p12}")
        # Resolve the password now so a missing environment variable fails early.
        resolve_signing_password(s)
    if s.tool == "zsign":
        if not s.p12:
            raise SigningError("signing.p12 is required for zsign")
        if not s.provisioning_profile:
            raise SigningError("signing.provisioningProfile is required for zsign")
    if s.provisioning_profile and not Path(s.provisioning_profile).expanduser().is_file():
        raise SigningError(f"signing.provisioningProfile file not found: {s.provisioning_profile}")
    if s.entitlements and not Path(s.entitlements).expanduser().is_file():
        raise SigningError(f"signing.entitlements file not found: {s.entitlements}")
    if s.tool == "command":
        if not s.command:
            raise SigningError("signing.command is empty")
        joined = " ".join(s.command)
        if "{input}" not in joined or "{output}" not in joined:
            raise SigningError("signing.command must contain {input} and {output}")
        # The executable is signing.command[0] itself (it may be a path or a
        # name looked up in PATH, or a placeholder substituted at run time).
        argv0 = s.command[0]
        if not ("{" in argv0 and "}" in argv0):
            resolved = find_tool(argv0)
            if resolved is None:
                raise SigningError(
                    f"signing.command executable {argv0!r} not found"
                    + ("" if "/" in argv0 else " in PATH")
                )


def _run(cmd: list[str], *, env: dict[str, str] | None = None, timeout: int = SIGN_TIMEOUT_SECONDS) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise SigningError(f"signer executable not found: {cmd[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise SigningError(f"signer timed out after {timeout}s: {cmd[0]}") from exc
    except OSError as exc:
        raise SigningError(f"failed to run signer {cmd[0]}: {exc}") from exc


def _describe_failure(cmd: list[str], result: subprocess.CompletedProcess[str]) -> str:
    stderr = (result.stderr or "").strip()
    stdout = (result.stdout or "").strip()
    tail = "\n".join((stderr or stdout).splitlines()[-12:])
    return f"signer exited with status {result.returncode}: {Path(cmd[0]).name}\n{tail}"


def sign_bundle_rcodesign(
    profile: Profile, app_dir: Path, work_root: Path, reporter: Any = None
) -> SignatureOutcome:
    """Sign an extracted .app bundle in place with rcodesign.

    The bundle is signed into a sibling directory and then swapped into place
    so a failed signing run never leaves a half-written bundle behind.
    """
    s = profile.signing
    binary = find_tool("rcodesign", s.binary)
    if binary is None:
        raise SigningError("rcodesign not found in PATH")
    cmd: list[str] = [binary, "sign"]
    password_file: Path | None = None
    try:
        if s.p12:
            p12 = str(Path(s.p12).expanduser())
            password = resolve_signing_password(s)
            cmd += ["--p12-file", p12]
            if password is not None:
                fd, pw_name = tempfile.mkstemp(prefix="iospatcher-pw-", dir=str(work_root))
                os.close(fd)
                password_file = Path(pw_name)
                os.chmod(password_file, 0o600)
                password_file.write_text(password, encoding="utf-8")
                cmd += ["--p12-password-file", str(password_file)]
        else:
            # No p12 configured: rcodesign produces an ad-hoc signature.
            pass
        if s.team_name:
            cmd += ["--team-name", s.team_name]
        if s.timestamp_url:
            cmd += ["--timestamp-url", s.timestamp_url]
        if s.entitlements:
            cmd += ["--entitlements-xml-file", str(Path(s.entitlements).expanduser())]
        if s.provisioning_profile:
            profile_target = app_dir / "embedded.mobileprovision"
            shutil.copyfile(Path(s.provisioning_profile).expanduser(), profile_target)
            os.chmod(profile_target, 0o644)
        signed_dir = work_root / "rcodesign-signed.app"
        if signed_dir.exists():
            shutil.rmtree(signed_dir)
        cmd += [str(app_dir), str(signed_dir)]
        if reporter is not None:
            reporter.info("Running rcodesign on the extracted app bundle")
        result = _run(cmd)
        if reporter is not None and result.stdout.strip():
            reporter.detail(result.stdout.strip())
        if result.returncode != 0:
            raise SigningError(_describe_failure(cmd, result))
        if not signed_dir.is_dir():
            raise SigningError("rcodesign reported success but produced no output bundle")
        backup = app_dir.with_name(app_dir.name + ".unsigned")
        if backup.exists():
            shutil.rmtree(backup)
        os.replace(app_dir, backup)
        try:
            os.replace(signed_dir, app_dir)
        except BaseException:
            os.replace(backup, app_dir)
            raise
        finally:
            if backup.exists():
                shutil.rmtree(backup, ignore_errors=True)
        return SignatureOutcome(
            tool="rcodesign",
            applied=True,
            adhoc=not bool(s.p12),
            messages=["Signed with rcodesign" + (" (ad-hoc, no p12 configured)" if not s.p12 else "")],
            details={
                "mode": "bundle-then-repack",
                "p12": bool(s.p12),
                "provisioning_profile_embedded": bool(s.provisioning_profile),
                "entitlements_file": bool(s.entitlements),
            },
        )
    finally:
        if password_file is not None:
            try:
                password_file.unlink()
            except OSError:
                pass


def sign_ipa_zsign(
    profile: Profile, unsigned_ipa: Path, signed_ipa: Path, work_root: Path, reporter: Any = None
) -> SignatureOutcome:
    s = profile.signing
    binary = find_tool("zsign", s.binary)
    if binary is None:
        raise SigningError("zsign not found in PATH")
    if not s.p12 or not s.provisioning_profile:
        raise SigningError("zsign requires signing.p12 and signing.provisioningProfile")
    password = resolve_signing_password(s)
    cmd: list[str] = [
        binary,
        "-f",
        "-k",
        str(Path(s.p12).expanduser()),
        "-m",
        str(Path(s.provisioning_profile).expanduser()),
        "-o",
        str(signed_ipa),
    ]
    if password is not None:
        # zsign only accepts the password on the command line.  The password
        # is redacted before any command line is logged or included in errors.
        cmd += ["-p", password]
    if s.entitlements:
        cmd += ["-e", str(Path(s.entitlements).expanduser())]
    cmd.append(str(unsigned_ipa))
    if reporter is not None:
        reporter.info("Running zsign on the unsigned patched IPA")
    result = _run(cmd)
    if reporter is not None and result.stdout.strip():
        reporter.detail(result.stdout.strip())
    if result.returncode != 0:
        safe_cmd = [c if c != password else "***" for c in cmd]
        raise SigningError(_describe_failure(safe_cmd, result))
    if not signed_ipa.is_file() or signed_ipa.stat().st_size == 0:
        raise SigningError("zsign reported success but produced no signed IPA")
    return SignatureOutcome(
        tool="zsign",
        applied=True,
        adhoc=False,
        messages=["Signed with zsign"],
        details={
            "mode": "ipa",
            "p12": True,
            "provisioning_profile_embedded": True,
            "entitlements_file": bool(s.entitlements),
        },
    )


def sign_ipa_command(
    profile: Profile, unsigned_ipa: Path, signed_ipa: Path, work_root: Path, reporter: Any = None
) -> SignatureOutcome:
    s = profile.signing
    if not s.command:
        raise SigningError("signing.command is empty")
    mapping = {
        "{input}": str(unsigned_ipa),
        "{output}": str(signed_ipa),
        "{p12}": str(Path(s.p12).expanduser()) if s.p12 else "",
        "{provisioningProfile}": str(Path(s.provisioning_profile).expanduser()) if s.provisioning_profile else "",
        "{entitlements}": str(Path(s.entitlements).expanduser()) if s.entitlements else "",
    }
    cmd: list[str] = []
    for arg in s.command:
        value = arg
        for placeholder, replacement in mapping.items():
            if placeholder in value:
                if placeholder in ("{p12}", "{provisioningProfile}", "{entitlements}") and not replacement:
                    raise SigningError(f"signing.command uses {placeholder} but the matching config value is unset")
                value = value.replace(placeholder, replacement)
        cmd.append(value)
    if reporter is not None:
        reporter.info("Running custom signing command")
    result = _run(cmd)
    if reporter is not None and result.stdout.strip():
        reporter.detail(result.stdout.strip())
    if result.returncode != 0:
        raise SigningError(_describe_failure(cmd, result))
    if not signed_ipa.is_file() or signed_ipa.stat().st_size == 0:
        raise SigningError("custom signing command reported success but produced no output IPA")
    return SignatureOutcome(
        tool="command",
        applied=True,
        messages=["Signed with custom command"],
        details={"mode": "ipa", "argv0": Path(cmd[0]).name},
    )
