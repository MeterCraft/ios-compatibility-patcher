"""IPA inspection: produce a JSON-friendly report and human-readable summary."""

from __future__ import annotations

import datetime as _dt
import os
import plistlib
import tempfile
from pathlib import Path
from typing import Any

from .codesign import verify_code_resources, verify_embedded_signature
from .ipa import BundleInfo, IpaArchive, discover_bundles, discover_frameworks, rel_to_root
from .macho import MachOError, parse_macho
from .plistutil import bundle_platform, jsonable, load_plist, validate_version_key
from .runtime import CONFIG_PLIST_NAME, DYLIB_NAME, validate_runtime_config
from .util import human_size, parse_version, sha256_file

_ROLE_BY_KIND = {
    "main": "main",
    "extension": "extension",
    "appclip": "appclip",
    "watch": "watch-app",
    "watch-extension": "watch-extension",
}


def parse_provisioning_profile(data: bytes) -> dict[str, Any]:
    """Extract the plist payload from an embedded.mobileprovision (CMS-wrapped)."""
    start = data.find(b"<?xml")
    end = data.rfind(b"</plist>")
    result: dict[str, Any] = {"cms_wrapped": start > 0}
    if start < 0 or end < 0 or end < start:
        return {**result, "parse_error": "no XML plist payload found in provisioning profile"}
    try:
        obj = plistlib.loads(data[start : end + len(b"</plist>")])
    except Exception as exc:  # noqa: BLE001
        return {**result, "parse_error": f"cannot parse provisioning profile plist: {exc}"}
    if not isinstance(obj, dict):
        return {**result, "parse_error": "provisioning profile plist root is not a dictionary"}
    ent = obj.get("Entitlements") if isinstance(obj.get("Entitlements"), dict) else {}
    expires = obj.get("ExpirationDate")
    expired: bool | None = None
    expires_iso: str | None = None
    if isinstance(expires, _dt.datetime):
        exp_utc = expires if expires.tzinfo else expires.replace(tzinfo=_dt.timezone.utc)
        expires_iso = exp_utc.astimezone(_dt.timezone.utc).isoformat()
        expired = exp_utc < _dt.datetime.now(_dt.timezone.utc)
    devices = obj.get("ProvisionedDevices")
    teams = obj.get("TeamIdentifier")
    result.update(
        {
            "name": obj.get("Name"),
            "uuid": obj.get("UUID"),
            "team_name": obj.get("TeamName"),
            "team_identifier": list(teams) if isinstance(teams, list) else teams,
            "application_identifier": ent.get("application-identifier"),
            "get_task_allow": ent.get("get-task-allow"),
            "provisions_all_devices": bool(obj.get("ProvisionsAllDevices")),
            "provisioned_device_count": len(devices) if isinstance(devices, list) else 0,
            "expires": expires_iso,
            "expired": expired,
            "entitlements": jsonable(ent),
        }
    )
    return result


def _signature_brief(sig: dict[str, Any]) -> str:
    if not sig.get("present"):
        return "not signed"
    if not sig.get("structure_valid", False):
        return f"malformed signature ({sig.get('error', 'unknown error')})"
    cd = sig.get("code_directory", {})
    flags = []
    if sig.get("adhoc"):
        flags.append("ad-hoc")
    if sig.get("cms_present"):
        flags.append("CMS")
    if sig.get("code_pages", {}).get("valid"):
        flags.append("pages-ok")
    else:
        flags.append("pages-INVALID")
    bad_checks = [name for name, c in sig.get("checks", {}).items() if not c.get("matches")]
    if bad_checks:
        flags.append("stale:" + ",".join(bad_checks))
    ident = cd.get("identifier") or "?"
    return f"{ident} [{', '.join(flags)}]"


def _inspect_binary(
    root: Path,
    path: Path,
    role: str,
    *,
    bundle: BundleInfo | None = None,
    info_plist_bytes: bytes | None = None,
    code_resources_bytes: bytes | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "path": rel_to_root(root, path),
        "role": role,
        "bundle": bundle.rel_path if bundle else None,
    }
    try:
        data = path.read_bytes()
    except OSError as exc:
        entry["error"] = f"cannot read binary: {exc}"
        return entry
    try:
        macho = parse_macho(data)
    except MachOError as exc:
        entry["error"] = str(exc)
        return entry
    entry["macho"] = macho.to_dict()
    entry["encrypted"] = macho.is_encrypted
    signatures: list[dict[str, Any]] = []
    for sl in macho.slices:
        slice_bytes = data[sl.file_offset : sl.file_offset + sl.size]
        sig = verify_embedded_signature(
            slice_bytes,
            sl,
            info_plist=info_plist_bytes,
            code_resources=code_resources_bytes,
        )
        sig["arch"] = sl.arch
        signatures.append(sig)
    entry["signatures"] = signatures
    return entry


def inspect_workspace(root: Path) -> dict[str, Any]:
    """Inspect an extracted IPA workspace (does not modify anything)."""
    warnings: list[str] = []
    errors: list[str] = []
    bundles = discover_bundles(root)
    main = bundles[0]
    main_app = main.path
    main_info = main.info

    bundles_out: list[dict[str, Any]] = []
    for b in bundles:
        d = b.to_dict(root)
        bundles_out.append(d)
        if b is main:
            for problem in b.problems:
                errors.append(f"{b.rel_path}: {problem}")
        elif b.kind in ("extension", "appclip"):
            for problem in b.problems:
                warnings.append(f"{b.rel_path}: {problem}")
        else:
            for problem in b.problems:
                warnings.append(f"{b.rel_path}: {problem}")

    binaries: list[dict[str, Any]] = []
    # Executables of all discovered bundles that have one.
    for b in bundles:
        if b.executable_path is None:
            continue
        info_bytes = b.plist_path.read_bytes() if b.plist_path.is_file() else None
        cr_path = b.path / "_CodeSignature" / "CodeResources"
        cr_bytes = cr_path.read_bytes() if cr_path.is_file() else None
        role = _ROLE_BY_KIND.get(b.kind, b.kind)
        binaries.append(
            _inspect_binary(
                root,
                b.executable_path,
                role,
                bundle=b,
                info_plist_bytes=info_bytes,
                code_resources_bytes=cr_bytes,
            )
        )

    frameworks = discover_frameworks(main_app, root)
    for rel in frameworks["macho_files"]:
        binaries.append(_inspect_binary(root, root / rel, "framework"))

    # --- semantic checks ---------------------------------------------------
    if main.platform != "iOS":
        errors.append(
            f"main bundle platform is '{main.platform}'; this tool only supports iPhoneOS (iOS) apps"
        )
    version_problems = validate_version_key(main_info, "MinimumOSVersion")
    for problem in version_problems:
        if "missing" in problem:
            warnings.append(f"main Info.plist: {problem} (install compatibility may depend on it)")
        else:
            errors.append(f"main Info.plist: {problem}")

    family = main_info.get("UIDeviceFamily")
    if isinstance(family, list) and 1 not in family:
        warnings.append(
            f"main Info.plist UIDeviceFamily={family} does not include iPhone (1); the app may be iPad-only"
        )

    info_min_str = main_info.get("MinimumOSVersion")
    info_min: tuple[int, int, int] | None = None
    if isinstance(info_min_str, str):
        try:
            info_min = parse_version(info_min_str)
        except ValueError:
            info_min = None

    for b in bundles:
        if b.kind in ("watch", "watch-extension", "nested-app"):
            continue
        if b.platform not in ("iOS", "unknown"):
            warnings.append(f"{b.rel_path}: platform is {b.platform}; only iPhoneOS bundles are patched")

    for entry in binaries:
        role = entry["role"]
        if "error" in entry:
            if role in ("main",):
                errors.append(f"{entry['path']}: {entry.get('error')}")
            else:
                warnings.append(f"{entry['path']}: {entry.get('error')}")
            continue
        if entry["encrypted"]:
            msg = (
                f"{entry['path']}: FairPlay-encrypted binary (cryptid != 0); "
                "it cannot be usefully patched and re-signed for a stock device"
            )
            if role == "main":
                warnings.append(msg)
            elif role in ("extension", "appclip", "framework"):
                warnings.append(msg)
        if role in ("main", "extension", "appclip"):
            for sig in entry["signatures"]:
                if sig.get("present") and sig.get("structure_valid") and not sig.get("valid"):
                    warnings.append(
                        f"{entry['path']} ({sig.get('arch')}): embedded signature is stale or invalid; "
                        "re-signing is required"
                    )
            if role != "framework":
                # Compare Mach-O minos with Info.plist MinimumOSVersion.
                if info_min is not None:
                    for sl in entry["macho"]["slices"]:
                        bv = sl.get("minos")
                        if bv and bv.get("platform") in ("iOS", None):
                            try:
                                minos_t = parse_version(bv["minos"])
                            except ValueError:
                                continue
                            if minos_t > info_min:
                                warnings.append(
                                    f"{entry['path']} ({sl['arch']}): Mach-O minos {bv['minos']} is newer than "
                                    f"Info.plist MinimumOSVersion {info_min_str}; dyld does not reject this, but the "
                                    "app may crash if it uses APIs or symbols missing on the older OS"
                                )
                                break

    # --- compatibility layer artifacts ------------------------------------
    dylib_path = main_app / "Frameworks" / DYLIB_NAME
    compat: dict[str, Any] = {
        "dylib_present": dylib_path.is_file(),
        "dylib_path": rel_to_root(root, dylib_path) if dylib_path.exists() else None,
        "injected_bundles": [],
        "configs": {},
    }
    for b in bundles:
        cfg_path = b.path / CONFIG_PLIST_NAME
        if not cfg_path.is_file():
            continue
        b_key = b.rel_path
        cfg_entry: dict[str, Any] = {"valid": True, "problems": []}
        try:
            cfg, _fmt = load_plist(cfg_path.read_bytes())
            cfg_entry["config"] = jsonable(cfg)
            problems = validate_runtime_config(cfg)
            cfg_entry["problems"] = problems
            cfg_entry["valid"] = not problems
            if problems:
                for p in problems:
                    errors.append(f"{b_key}/{CONFIG_PLIST_NAME}: {p}")
        except Exception as exc:  # noqa: BLE001
            cfg_entry["valid"] = False
            cfg_entry["problems"] = [str(exc)]
            cfg_entry["config"] = None
            errors.append(f"{b_key}/{CONFIG_PLIST_NAME}: {exc}")
        # Check that the bundle executable links against the shared dylib.
        linked = False
        if b.executable_path is not None:
            exe_entry = next((e for e in binaries if e.get("bundle") == b.rel_path and e.get("role") != "framework"), None)
            if exe_entry and "macho" in exe_entry:
                linked = any(
                    d["path"].rsplit("/", 1)[-1] == DYLIB_NAME
                    for sl in exe_entry["macho"]["slices"]
                    for d in sl.get("dylibs", [])
                )
        cfg_entry["executable_links_dylib"] = linked
        if not linked:
            errors.append(
                f"{b_key}: {CONFIG_PLIST_NAME} present but {b.executable or 'executable'} has no LC_LOAD_DYLIB for {DYLIB_NAME}"
            )
        if not dylib_path.is_file():
            errors.append(f"{b_key}: compatibility config present but {compat['dylib_path'] or 'Frameworks/' + DYLIB_NAME} is missing")
        compat["configs"][b_key] = cfg_entry
        compat["injected_bundles"].append(b_key)

    if compat["dylib_present"] and not compat["configs"] and not (main_app / CONFIG_PLIST_NAME).is_file():
        warnings.append(f"{DYLIB_NAME} is embedded but no {CONFIG_PLIST_NAME} was found in the main app")

    # --- resource seal (main bundle) --------------------------------------
    resource_seal: dict[str, Any] = {"available": False}
    main_cr_path = main_app / "_CodeSignature" / "CodeResources"
    if main_cr_path.is_file():
        try:
            cr_plist = plistlib.loads(main_cr_path.read_bytes())
            seal_candidates = ["Info.plist"]
            if (main_app / CONFIG_PLIST_NAME).is_file():
                seal_candidates.append(CONFIG_PLIST_NAME)
            if (main_app / "Frameworks" / DYLIB_NAME).is_file():
                seal_candidates.append(f"Frameworks/{DYLIB_NAME}")
            seal = verify_code_resources(cr_plist, str(main_app), seal_candidates)
            resource_seal = {"available": True, **seal}
        except Exception as exc:  # noqa: BLE001
            resource_seal = {"available": False, "error": f"cannot parse _CodeSignature/CodeResources: {exc}"}
            warnings.append(f"main bundle: {resource_seal['error']}")

    # --- provisioning profile ---------------------------------------------
    profile_info: dict[str, Any] | None = None
    profile_path = main_app / "embedded.mobileprovision"
    if profile_path.is_file():
        profile_info = parse_provisioning_profile(profile_path.read_bytes())
        if profile_info.get("parse_error"):
            warnings.append(f"embedded.mobileprovision: {profile_info['parse_error']}")
        elif profile_info.get("expired"):
            warnings.append(
                f"embedded.mobileprovision expired on {profile_info.get('expires')}; installation will fail"
            )

    # --- aggregate signature summary --------------------------------------
    main_bin = next((e for e in binaries if e["role"] == "main"), None)
    entitlement_source = None
    sig_summary: dict[str, Any] = {"state": "unknown"}
    if main_bin and "signatures" in main_bin:
        ent = next((s.get("entitlements") for s in main_bin["signatures"] if s.get("entitlements")), None)
        entitlement_source = ent
        prim = main_bin["signatures"][0]
        if not prim.get("present"):
            sig_summary = {"state": "unsigned"}
        elif not prim.get("structure_valid"):
            sig_summary = {"state": "malformed", "error": prim.get("error")}
        elif prim.get("adhoc"):
            sig_summary = {"state": "ad-hoc", "valid": bool(prim.get("valid"))}
        elif prim.get("valid"):
            sig_summary = {"state": "cms-self-consistent", "valid": True}
        else:
            sig_summary = {"state": "stale-or-invalid", "valid": False}
        sig_summary["entitlements"] = entitlement_source

    app_section = {
        "path": main.rel_path,
        "name": main_info.get("CFBundleDisplayName") or main_info.get("CFBundleName"),
        "bundle_identifier": main.bundle_id,
        "version": main_info.get("CFBundleShortVersionString"),
        "build": main_info.get("CFBundleVersion"),
        "platform": main.platform,
        "minimum_os_version": main_info.get("MinimumOSVersion"),
        "device_family": main_info.get("UIDeviceFamily"),
        "required_device_capabilities": main_info.get("UIRequiredDeviceCapabilities"),
        "supported_devices": main_info.get("UISupportedDevices"),
    }

    return {
        "app": app_section,
        "bundles": bundles_out,
        "binaries": binaries,
        "frameworks": frameworks,
        "compatibility_layer": compat,
        "signature": sig_summary,
        "resource_seal": resource_seal,
        "provisioning_profile": profile_info,
        "warnings": warnings,
        "errors": errors,
    }


def inspect_ipa(path: str | os.PathLike[str], *, verify_crc: bool = True) -> dict[str, Any]:
    """Inspect an IPA file. Extracts into a temporary directory that is removed."""
    with IpaArchive(path) as archive:
        if verify_crc:
            archive.verify_integrity()
        archive_summary = archive.summary()
        archive_size = os.path.getsize(path)
        digest = sha256_file(path)
        with tempfile.TemporaryDirectory(prefix="iospatcher-inspect-") as tmp:
            root = archive.extract_to(tmp)
            result = inspect_workspace(root)
    return {
        "ipa": {
            "path": str(path),
            "size": archive_size,
            "sha256": digest,
            **archive_summary,
        },
        **result,
    }


# ---------------------------------------------------------------------------
# Human-readable rendering
# ---------------------------------------------------------------------------


def _yn(value: Any) -> str:
    return "yes" if value else "no"


def format_inspection(info: dict[str, Any]) -> str:
    lines: list[str] = []
    ipa = info.get("ipa", {})
    lines.append(f"IPA: {ipa.get('path')} ({human_size(ipa.get('size', 0))}, sha256 {ipa.get('sha256', '?')[:16]}…)")
    lines.append(
        f"  ZIP entries: {ipa.get('entries')} ({ipa.get('file_entries')} files), "
        f"uncompressed: {human_size(ipa.get('uncompressed_size', 0))}"
    )
    app = info.get("app", {})
    lines.append("")
    lines.append(f"App bundle: {app.get('path')}")
    lines.append(f"  Name / bundle id: {app.get('name') or '?'} / {app.get('bundle_identifier') or '?'}")
    lines.append(f"  Version / build: {app.get('version') or '?'} ({app.get('build') or '?'})")
    lines.append(f"  Platform: {app.get('platform')}   UIDeviceFamily: {app.get('device_family')}")
    lines.append(f"  Info.plist MinimumOSVersion: {app.get('minimum_os_version')}")
    lines.append(f"  UIRequiredDeviceCapabilities: {app.get('required_device_capabilities')}")
    lines.append(f"  UISupportedDevices: {app.get('supported_devices')}")

    lines.append("")
    lines.append("Executables and embedded code:")
    for entry in info.get("binaries", []):
        label = f"{entry['path']} [{entry['role']}]"
        lines.append(f"  {label}")
        if "error" in entry:
            lines.append(f"    error: {entry['error']}")
            continue
        for sl, sig in zip(entry["macho"]["slices"], entry.get("signatures", [])):
            bv = sl.get("minos")
            target = f"{bv.get('source')} {bv.get('platform')} minos {bv.get('minos')} sdk {bv.get('sdk')}" if bv else "no build-version command"
            pad = sl.get("header_padding", 0)
            lines.append(
                f"    {sl['arch']}: {sl['filetype']}, {target}, encrypted: {_yn(sl['encrypted'])}, "
                f"header padding: {pad} B"
            )
            lines.append(f"      signature: {_signature_brief(sig)}")
            if sig.get("entitlements"):
                lines.append(f"      entitlements: {sorted(sig['entitlements'].keys())}")
        deps = [d["path"] for d in entry["macho"]["slices"][0].get("dylibs", [])]
        if len(deps) > 6:
            lines.append(f"    dylibs: {', '.join(deps[:6])}, … ({len(deps)} total)")
        elif deps:
            lines.append(f"    dylibs: {', '.join(deps)}")

    nested = [b for b in info.get("bundles", []) if b["kind"] != "main"]
    if nested:
        lines.append("")
        lines.append("Embedded bundles:")
        for b in nested:
            lines.append(
                f"  {b['path']} [{b['kind']}, {b['platform']}] id={b['bundle_identifier']} "
                f"MinimumOSVersion={b['minimum_os_version']}"
            )
            for p in b.get("problems", []):
                lines.append(f"    problem: {p}")

    fw = info.get("frameworks", {})
    if fw.get("framework_dirs") or fw.get("macho_files"):
        lines.append("")
        lines.append(f"Frameworks: {len(fw.get('framework_dirs', []))} framework bundle(s), {len(fw.get('macho_files', []))} Mach-O file(s)")

    compat = info.get("compatibility_layer", {})
    lines.append("")
    lines.append("Compatibility layer:")
    lines.append(f"  dylib embedded: {_yn(compat.get('dylib_present'))} ({compat.get('dylib_path') or 'n/a'})")
    lines.append(f"  injected bundles: {', '.join(compat.get('injected_bundles', [])) or 'none'}")
    for bkey, cfg in compat.get("configs", {}).items():
        c = cfg.get("config") or {}
        lines.append(
            f"  {bkey}: spoof device={_yn(c.get('SpoofDeviceInformation'))} ({c.get('DeviceModel')}/{c.get('DeviceMachine')}), "
            f"spoof system={_yn(c.get('SpoofSystemVersion'))} (iOS {c.get('IOSVersion')}), "
            f"links dylib={_yn(cfg.get('executable_links_dylib'))}"
        )

    sig = info.get("signature", {})
    lines.append("")
    lines.append(f"Code signature: {sig.get('state')}")
    prof = info.get("provisioning_profile")
    if prof:
        if prof.get("parse_error"):
            lines.append(f"Provisioning profile: unreadable ({prof['parse_error']})")
        else:
            lines.append(
                f"Provisioning profile: {prof.get('name')} team={prof.get('team_identifier')} "
                f"app-id={prof.get('application_identifier')} devices={prof.get('provisioned_device_count')} "
                f"expires={prof.get('expires')} expired={prof.get('expired')}"
            )
    else:
        lines.append("Provisioning profile: none embedded")

    for title, key in (("Warnings", "warnings"), ("Errors", "errors")):
        items = info.get(key) or []
        if items:
            lines.append("")
            lines.append(f"{title}:")
            for item in items:
                lines.append(f"  - {item}")
    return "\n".join(lines) + "\n"
