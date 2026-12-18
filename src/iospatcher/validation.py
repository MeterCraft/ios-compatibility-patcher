"""Validation of patched or third-party IPA files.

Structural validity (archive, plists, Mach-O, compatibility layer wiring) is
checked strictly.  Code-signature hashes are verified offline; Apple trust and
provisioning-profile/device matching are explicitly *not* verified and are
reported as undetermined.

Errors are split into structural errors and signature errors.  A fresh
unsigned patch legitimately has stale/absent embedded signatures; callers can
use ``structure_valid`` to distinguish "archive is internally consistent" from
"ready to install after signing".
"""

from __future__ import annotations

import os
import tempfile
from typing import Any

from .errors import IpaFormatError
from .ipa import IpaArchive
from .inspector import inspect_workspace
from .util import sha256_file

_SIGNED_KINDS = ("main", "extension", "appclip")


def _profile_consistency_warnings(
    profile: dict[str, Any] | None,
    bundle_id: str | None,
    main_entry: dict[str, Any] | None,
) -> list[str]:
    """Non-blocking warnings about obvious profile/bundle/team mismatches.

    Offline inspection cannot prove that iOS will accept a profile; these checks only catch
    clear mismatches between the embedded profile metadata, the app's bundle identifier and
    the main executable's code-signature team identifier.
    """
    warnings: list[str] = []
    if not isinstance(profile, dict) or profile.get("parse_error"):
        return warnings
    if profile.get("expired") is True:
        expires = profile.get("expires")
        warnings.append(
            "embedded provisioning profile is expired"
            + (f" (expired at {expires})" if expires else "")
            + "; stock iOS will reject it — obtain a current profile from your developer account"
        )
    app_id = profile.get("application_identifier")
    if isinstance(app_id, str) and bundle_id and "." in app_id:
        # App IDs have the form "<TeamID>.<bundle-id>", where the bundle id may end in "*".
        pattern = app_id.split(".", 1)[1]
        matches = bundle_id.startswith(pattern[:-1]) if pattern.endswith("*") else bundle_id == pattern
        if not matches:
            warnings.append(
                f"embedded provisioning profile application-identifier {app_id!r} does not match "
                f"the app bundle identifier {bundle_id!r}; stock iOS will reject the app unless the "
                "profile, bundle identifier and entitlements match"
            )
    teams = profile.get("team_identifier")
    if isinstance(teams, str):
        teams = [teams]
    if isinstance(teams, list) and teams and main_entry:
        for sig in main_entry.get("signatures", []):
            team_id = (sig.get("code_directory") or {}).get("team_id")
            if sig.get("present") and sig.get("valid") and team_id and team_id not in teams:
                warnings.append(
                    f"code-signature team identifier {team_id!r} does not match the embedded "
                    f"provisioning profile team identifier(s) {teams!r}"
                )
                break
    return warnings


def validate_ipa(path: str | os.PathLike[str], *, verify_crc: bool = True) -> dict[str, Any]:
    """Validate an IPA and return a JSON-friendly report."""
    errors: list[str] = []
    signature_errors: list[str] = []
    warnings: list[str] = []
    notes: list[str] = []
    result: dict[str, Any] = {
        "path": str(path),
        "valid": False,
        "structure_valid": False,
        "errors": errors,
        "signature_errors": signature_errors,
        "warnings": warnings,
        "notes": notes,
        "signature": {"state": "unknown"},
        "installable_on_stock_device": None,
    }

    def sig_problem(message: str) -> None:
        errors.append(message)
        signature_errors.append(message)

    try:
        digest = sha256_file(path)
        size = os.path.getsize(path)
    except OSError as exc:
        errors.append(f"cannot read file: {exc}")
        return result
    result["sha256"] = digest
    result["size"] = size

    try:
        with IpaArchive(path) as archive:
            if verify_crc:
                archive.verify_integrity()
            result["zip"] = archive.summary()
            with tempfile.TemporaryDirectory(prefix="iospatcher-validate-") as tmp:
                root = archive.extract_to(tmp)
                info = inspect_workspace(root)
    except IpaFormatError as exc:
        errors.append(str(exc))
        return result

    errors.extend(info["errors"])
    warnings.extend(info["warnings"])
    result["app"] = info["app"]
    result["bundles"] = info["bundles"]
    result["compatibility_layer"] = info["compatibility_layer"]
    result["provisioning_profile"] = info["provisioning_profile"]
    result["binaries"] = [
        {
            "path": b["path"],
            "role": b["role"],
            "archs": b.get("macho", {}).get("archs"),
            "encrypted": b.get("encrypted"),
            "signatures": [
                {
                    "arch": s.get("arch"),
                    "present": s.get("present"),
                    "structure_valid": s.get("structure_valid"),
                    "valid": s.get("valid"),
                    "adhoc": s.get("adhoc"),
                    "cms_present": s.get("cms_present"),
                    "summary": s.get("summary"),
                    "identifier": (s.get("code_directory") or {}).get("identifier"),
                    "team_id": (s.get("code_directory") or {}).get("team_id"),
                    "checks": {
                        name: bool(check.get("matches")) for name, check in (s.get("checks") or {}).items()
                    },
                }
                for s in b.get("signatures", [])
            ],
            **({"error": b["error"]} if "error" in b else {}),
        }
        for b in info["binaries"]
    ]

    # --- encryption is blocking for our non-jailbroken workflow ------------
    for entry in info["binaries"]:
        if entry.get("encrypted") and entry["role"] in _SIGNED_KINDS:
            errors.append(
                f"{entry['path']}: FairPlay-encrypted (cryptid != 0); cannot be re-signed or installed "
                "from a modified IPA on a stock device"
            )

    # --- signatures --------------------------------------------------------
    main_entry = next((b for b in info["binaries"] if b["role"] == "main"), None)
    main_state = info["signature"].get("state", "unknown")
    result["signature"] = info["signature"]

    main_signed_valid = False
    main_has_signature = False
    if main_entry and "signatures" in main_entry:
        for sig in main_entry["signatures"]:
            arch = sig.get("arch")
            if not sig.get("present"):
                warnings.append(
                    f"main executable ({arch}) is not signed: the IPA is NOT installable on a stock, "
                    "non-jailbroken device until it is signed (see docs/signing.md)"
                )
            elif not sig.get("structure_valid"):
                main_has_signature = True
                sig_problem(f"main executable ({arch}): malformed embedded signature: {sig.get('error')}")
            elif not sig.get("valid"):
                main_has_signature = True
                sig_problem(
                    f"main executable ({arch}): code-signature hashes are stale or invalid "
                    "(binary/Info.plist/resources changed after signing); re-signing is required"
                )
            else:
                main_signed_valid = True
                main_has_signature = True
                if sig.get("adhoc"):
                    warnings.append(
                        f"main executable ({arch}) is ad-hoc signed: valid as a local hash seal, but NOT "
                        "installable on a stock device (needs an Apple-issued certificate/provisioning profile)"
                    )
                elif sig.get("cms_present"):
                    notes.append(
                        f"main executable ({arch}): CMS signature present and hashes are self-consistent; "
                        "certificate trust and provisioning/device matching were NOT verified by this tool"
                    )

    # Other bundle executables (extensions, app clips, frameworks).
    for entry in info["binaries"]:
        if entry is main_entry or "signatures" not in entry:
            continue
        for sig in entry["signatures"]:
            arch = sig.get("arch")
            if not sig.get("present"):
                if entry["role"] in ("extension", "appclip") and main_signed_valid:
                    sig_problem(
                        f"{entry['path']} ({arch}, {entry['role']}): nested executable is not signed"
                    )
                elif entry["role"] in ("extension", "appclip"):
                    warnings.append(
                        f"{entry['path']} ({arch}, {entry['role']}) is not signed; it must be signed together "
                        "with the app before installation"
                    )
                continue
            if not sig.get("structure_valid"):
                sig_problem(f"{entry['path']} ({arch}): malformed embedded signature: {sig.get('error')}")
            elif not sig.get("valid"):
                sig_problem(
                    f"{entry['path']} ({arch}): code-signature hashes are stale or invalid; re-signing is required"
                )

    # If the main binary is signed, sealed resources must match.
    seal_info = info.get("resource_seal") or {"available": False}
    if main_entry and main_signed_valid:
        main_bundle = next((b for b in info["bundles"] if b["kind"] == "main"), None)
        if main_bundle is not None:
            if not seal_info.get("available"):
                sig_problem(
                    f"{main_bundle['path']}: signed executable has no readable _CodeSignature/CodeResources"
                )
            else:
                result["resource_seal"] = seal_info
                for item in seal_info.get("checked", []):
                    if item["status"] == "mismatch":
                        sig_problem(
                            f"{main_bundle['path']}/{item['path']}: sealed resource hash does not match "
                            "_CodeSignature/CodeResources"
                        )
                    elif item["status"] == "unrecognised_entry":
                        warnings.append(
                            f"{main_bundle['path']}/{item['path']}: "
                            f"{item.get('detail', 'unsupported CodeResources entry')}"
                        )
                if main_state == "cms-self-consistent" and info.get("provisioning_profile") is None:
                    warnings.append(
                        "signed bundle has no embedded.mobileprovision; stock iOS installation "
                        "normally requires a provisioning profile matching the certificate"
                    )

    profile_info = info.get("provisioning_profile")
    if isinstance(profile_info, dict):
        warnings.extend(
            _profile_consistency_warnings(
                profile_info, (info.get("app") or {}).get("bundle_identifier"), main_entry
            )
        )

    if main_has_signature and not main_signed_valid and not signature_errors:
        # Defensive: a stale signature should always have produced an error above.
        sig_problem("main executable signature is not valid; re-signing is required")

    if info["signature"].get("state") == "stale-or-invalid" and not main_has_signature:
        main_has_signature = True  # pragma: no cover - defensive

    structural_errors = [e for e in errors if e not in signature_errors]

    # --- final verdict -----------------------------------------------------
    result["valid"] = not errors
    result["structure_valid"] = not structural_errors
    result["signature_pending"] = bool(signature_errors)
    main_sig_status = {
        "unsigned": "unsigned",
        "ad-hoc": "ad-hoc",
        "cms-self-consistent": "cms-self-consistent",
        "stale-or-invalid": "invalid",
        "malformed": "invalid",
        "unknown": "unknown",
    }.get(main_state, main_state)
    if main_state == "ad-hoc" and info["signature"].get("valid") is False:
        main_sig_status = "invalid"
    result["signature_state"] = main_state
    result["signature_status"] = main_sig_status
    if signature_errors:
        result["signature_hint"] = (
            "The archive structure is consistent, but the embedded code signature is absent, stale or "
            "invalid. An unsigned or re-packaged IPA is NOT installable on a stock iPhone; run a signing "
            "workflow (see docs/signing.md) before installing."
        )
    result["installable_on_stock_device"] = None
    result["installable_note"] = (
        "Not determined. A stock, non-jailbroken iPhone installs an IPA only when it is signed with an "
        "Apple-trusted certificate and a provisioning profile valid for that device (or installed via a "
        "sideloading service). This tool verifies archive structure and offline signature hashes only."
    )
    return result


def format_validation(report: dict[str, Any]) -> str:
    lines: list[str] = []
    if report.get("valid"):
        lines.append("Validation: PASSED (structure and offline signature hashes are consistent)")
    elif report.get("structure_valid") and report.get("signature_pending"):
        lines.append(
            "Validation: SIGNATURE PENDING — structure is valid, but the code signature is missing, "
            "stale or invalid (re-sign before installing)"
        )
    else:
        lines.append("Validation: FAILED")
    lines.append(f"  Path: {report.get('path')}")
    if "sha256" in report:
        lines.append(f"  SHA-256: {report['sha256']}")
    app = report.get("app") or {}
    if app:
        lines.append(
            f"  App: {app.get('bundle_identifier')} {app.get('version')} ({app.get('build')}), "
            f"MinimumOSVersion={app.get('minimum_os_version')}"
        )
    lines.append(f"  Structure: {'valid' if report.get('structure_valid') else 'INVALID'}")
    sig = report.get("signature") or {}
    lines.append(f"  Code signature: {sig.get('state')}")
    if report.get("signature_hint"):
        lines.append(f"  Note: {report['signature_hint']}")
    if report.get("installable_on_stock_device") is None:
        lines.append("  Installable on stock device: NOT DETERMINED (see note)")
    for title, key in (("Warnings", "warnings"), ("Notes", "notes"), ("Errors", "errors")):
        items = report.get(key) or []
        if items:
            lines.append(f"{title}:")
            for item in items:
                lines.append(f"  - {item}")
    if report.get("installable_note"):
        lines.append(f"Note: {report['installable_note']}")
    return "\n".join(lines) + "\n"
