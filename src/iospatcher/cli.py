"""Command-line interface for iospatcher."""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import traceback
from pathlib import Path
from typing import Any, Sequence

from . import TOOL_NAME, __version__
from .config import (
    default_config_path,
    edit_profile,
    init_profile,
    load_profile,
    profile_to_json,
    validate_profile_dict,
)
from .errors import ConfigError, PatcherError
from .inspector import format_inspection, inspect_ipa
from .patcher import format_patch_summary, patch_ipa, sign_existing_ipa
from .reporter import Reporter
from .runtime import prebuilt_dylib_bytes
from .util import human_size, sha256_bytes
from .validation import format_validation, validate_ipa


def _add_common_output_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="print a machine-readable JSON document to stdout")
    parser.add_argument("-v", "--verbose", action="count", default=0, help="increase log verbosity (repeatable)")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress progress messages (warnings still shown)")


# ---------------------------------------------------------------------------
# patch
# ---------------------------------------------------------------------------


def _cmd_patch(args: argparse.Namespace) -> int:
    rep = Reporter(verbose=args.verbose, quiet=args.quiet or args.json, stream=sys.stderr)
    profile, meta = load_profile(args.config)
    if meta.get("source") == "built-in defaults":
        rep.detail(f"No profile found at {meta['path']}; using built-in defaults (run `iospatcher config init`)")
    else:
        rep.detail(f"Profile: {meta['path']}")
    report = patch_ipa(
        args.input,
        args.output,
        profile,
        config_meta=meta,
        sign_flag=args.sign,
        force=args.force,
        dylib_override=args.dylib,
        report_path=args.report,
        keep_unsigned=args.keep_unsigned,
        runtime_logging=args.runtime_logging,
        reporter=rep,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_patch_summary(report))
    return 0


# ---------------------------------------------------------------------------
# sign
# ---------------------------------------------------------------------------


def _cmd_sign(args: argparse.Namespace) -> int:
    rep = Reporter(verbose=args.verbose, quiet=args.quiet or args.json, stream=sys.stderr)
    profile, meta = load_profile(args.config)
    if meta.get("source") == "built-in defaults":
        rep.detail(f"No profile found at {meta['path']}; using built-in defaults")
    report = sign_existing_ipa(
        args.input,
        args.output,
        profile,
        force=args.force,
        report_path=args.report,
        reporter=rep,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        out = report["output"]
        sig = report["signing"]
        print(f"Signed IPA: {out['path']}")
        print(f"  SHA-256: {out['sha256']} ({human_size(out['size'])})")
        print(f"  Signer: {sig['tool']}{' (ad-hoc; NOT installable on a stock device)' if sig.get('adhoc') else ''}")
        print(f"  Signature state: {out.get('signature_state')}")
        print("  Installed on a stock iPhone? NOT VERIFIED — confirm certificate, profile and device match externally.")
        for w in report.get("warnings", []):
            print(f"Warning: {w}")
    return 0


# ---------------------------------------------------------------------------
# inspect / validate
# ---------------------------------------------------------------------------


def _cmd_inspect(args: argparse.Namespace) -> int:
    report = inspect_ipa(args.ipa, verify_crc=not args.no_crc)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        sys.stdout.write(format_inspection(report))
    return 1 if report.get("errors") else 0


def _cmd_validate(args: argparse.Namespace) -> int:
    report = validate_ipa(args.ipa, verify_crc=not args.no_crc)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        sys.stdout.write(format_validation(report))
    return 0 if report.get("valid") else 1


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------


def _cmd_config_show(args: argparse.Namespace) -> int:
    profile, meta = load_profile(args.config)
    if args.json:
        payload = {
            "profile": profile.to_dict(mask_secrets=True),
            "source": meta.get("source"),
            "path": meta.get("path"),
            "exists": meta.get("exists"),
            "warnings": meta.get("warnings", []),
        }
        print(json.dumps(payload, indent=2))
    else:
        sys.stdout.write(profile_to_json(profile, mask_secrets=True))
    for w in meta.get("warnings", []):
        print(f"warning: {w}", file=sys.stderr)
    return 0


def _cmd_config_init(args: argparse.Namespace) -> int:
    path = init_profile(args.config, force=args.force)
    print(f"Configuration written to {path}")
    return 0


def _cmd_config_edit(args: argparse.Namespace) -> int:
    path = edit_profile(args.config)
    print(f"Edited {path}")
    return 0


def _cmd_config_validate(args: argparse.Namespace) -> int:
    explicit = args.config is not None
    path = Path(args.config).expanduser() if explicit else default_config_path()
    errors: list[str] = []
    warnings: list[str] = []
    source = str(path)
    raw: Any = None
    if not path.exists():
        if explicit:
            errors.append(f"configuration file not found: {path}")
        else:
            from .config import DEFAULT_PROFILE
            import copy

            raw = copy.deepcopy(DEFAULT_PROFILE)
            source = "built-in defaults"
    else:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{path}: invalid JSON: {exc}")
        except OSError as exc:
            errors.append(f"cannot read {path}: {exc}")
    profile = None
    profile_errors: list[str] = []
    if not errors and raw is not None:
        profile, profile_errors, warnings = validate_profile_dict(raw)
    else:
        profile_errors = list(errors)
    errors = profile_errors or errors
    valid = bool(profile is not None and not errors)
    if args.json:
        print(
            json.dumps(
                {
                    "valid": valid,
                    "path": str(path),
                    "source": source,
                    "errors": errors,
                    "warnings": warnings,
                    "profile": profile.to_dict(mask_secrets=True) if profile else None,
                },
                indent=2,
            )
        )
        return 0 if valid else 1
    if valid:
        print(f"Configuration valid: {path} (source: {source})")
        for w in warnings:
            print(f"warning: {w}", file=sys.stderr)
        return 0
    print(f"Configuration INVALID: {path}", file=sys.stderr)
    for e in errors:
        print(f"  - {e}", file=sys.stderr)
    return 1


# ---------------------------------------------------------------------------
# doctor / version
# ---------------------------------------------------------------------------


def _cmd_doctor(args: argparse.Namespace) -> int:
    import shutil

    issues: list[str] = []
    info: dict[str, Any] = {
        "tool": {"name": TOOL_NAME, "version": __version__},
        "python": {"version": platform.python_version(), "executable": sys.executable, "ok": sys.version_info >= (3, 12)},
        "platform": platform.platform(),
        "config": {},
        "runtime_dylib": {},
        "signers": {},
    }
    if sys.version_info < (3, 12):
        issues.append("Python 3.12 or newer is required")

    cfg_path = default_config_path()
    try:
        profile, meta = load_profile(None)
        info["config"] = {
            "default_path": str(cfg_path),
            "exists": cfg_path.exists(),
            "valid": True,
            "source": meta.get("source"),
            "warnings": meta.get("warnings", []),
        }
    except PatcherError as exc:
        info["config"] = {"default_path": str(cfg_path), "exists": cfg_path.exists(), "valid": False, "error": str(exc)}
        issues.append(f"default profile is invalid: {exc}")

    try:
        data, origin = prebuilt_dylib_bytes()
        from .macho import parse_macho

        macho = parse_macho(data)
        info["runtime_dylib"] = {
            "present": True,
            "origin": origin,
            "size": len(data),
            "sha256": sha256_bytes(data),
            "archs": macho.archs,
            "id_dylib": macho.slices[0].id_dylib,
            "minos": macho.slices[0].build_version.to_dict() if macho.slices[0].build_version else None,
        }
    except Exception as exc:  # noqa: BLE001
        info["runtime_dylib"] = {"present": False, "error": str(exc)}
        issues.append(f"runtime dylib problem: {exc}")

    for tool in ("rcodesign", "zsign"):
        path = shutil.which(tool)
        info["signers"][tool] = {"available": path is not None, "path": path}
    info["issues"] = issues
    info["ok"] = not issues

    if args.json:
        print(json.dumps(info, indent=2))
    else:
        print(f"{TOOL_NAME} {__version__} on Python {info['python']['version']} ({info['platform']})")
        cfg = info["config"]
        status = "valid" if cfg.get("valid") else "INVALID"
        print(f"Config: {cfg.get('default_path')} ({'exists' if cfg.get('exists') else 'not created'}, {status})")
        for w in cfg.get("warnings", []):
            print(f"  warning: {w}")
        if cfg.get("error"):
            print(f"  error: {cfg['error']}")
        rt = info["runtime_dylib"]
        if rt.get("present"):
            minos = (rt.get("minos") or {}).get("minos", "?")
            print(
                f"Runtime dylib: {rt['origin']} ({rt['size']} bytes, {', '.join(rt['archs'])}, "
                f"minos {minos}, install-name {rt.get('id_dylib')})"
            )
        else:
            print(f"Runtime dylib: MISSING ({rt.get('error')})")
        for tool, state in info["signers"].items():
            print(f"External signer {tool}: {state['path'] if state['available'] else 'not found in PATH (optional)'}")
        if issues:
            print("Issues:")
            for issue in issues:
                print(f"  - {issue}")
        else:
            print("All local checks passed.")
    return 0 if info["ok"] else 1


def _cmd_version(args: argparse.Namespace) -> int:
    if args.json:
        print(json.dumps({"name": TOOL_NAME, "version": __version__}))
    else:
        print(f"{TOOL_NAME} {__version__}")
    return 0


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "Patch iOS IPA archives for older iOS versions/devices: lower MinimumOSVersion, optionally "
            "inject a runtime compatibility layer, and run an external signing workflow."
        ),
        epilog=(
            "An unsigned or ad-hoc-signed patched IPA is NOT installable on a stock iPhone. "
            "See docs/signing.md. The input IPA is never modified."
        ),
    )
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    # patch
    p_patch = sub.add_parser(
        "patch",
        help="patch an IPA and write a new IPA",
        description="Patch an IPA according to the global profile and write a new IPA. Never modifies the input.",
    )
    p_patch.add_argument("input", help="input .ipa file")
    p_patch.add_argument("-o", "--output", required=True, help="output .ipa file (must differ from input)")
    p_patch.add_argument("-c", "--config", help="profile JSON path (default: $XDG_CONFIG_HOME/iospatcher/profile.json)")
    p_patch.add_argument("--sign", action=argparse.BooleanOptionalAction, default=None,
                         help="force (or with --no-sign, disable) the configured external signing step")
    p_patch.add_argument("-f", "--force", action="store_true", help="overwrite the output file if it exists")
    p_patch.add_argument("--dylib", help="override the bundled libIOSCompat.dylib with this file")
    p_patch.add_argument("--report", help="write a detailed JSON report to this path")
    p_patch.add_argument("--keep-unsigned", action="store_true",
                         help="if external signing fails, keep the unsigned patched IPA as <output>.unsigned.ipa")
    p_patch.add_argument("--runtime-logging", action="store_true",
                         help="enable diagnostic logging in the injected compatibility layer")
    _add_common_output_args(p_patch)
    p_patch.set_defaults(func=_cmd_patch)

    # sign
    p_sign = sub.add_parser(
        "sign",
        help="sign an existing IPA with the configured external signer",
        description="Run the configured external signing workflow on an existing (e.g. patched) IPA.",
    )
    p_sign.add_argument("input", help="input .ipa file")
    p_sign.add_argument("-o", "--output", required=True, help="output signed .ipa file")
    p_sign.add_argument("-c", "--config", help="profile JSON path")
    p_sign.add_argument("-f", "--force", action="store_true", help="overwrite the output file if it exists")
    p_sign.add_argument("--report", help="write a detailed JSON report to this path")
    _add_common_output_args(p_sign)
    p_sign.set_defaults(func=_cmd_sign)

    # inspect
    p_inspect = sub.add_parser(
        "inspect",
        help="report app, Mach-O, code-signature and compatibility-layer details of an IPA",
    )
    p_inspect.add_argument("ipa", help="IPA file to inspect")
    p_inspect.add_argument("--no-crc", action="store_true", help="skip the full-archive CRC verification")
    _add_common_output_args(p_inspect)
    p_inspect.set_defaults(func=_cmd_inspect)

    # validate
    p_validate = sub.add_parser(
        "validate",
        help="validate archive structure, compatibility wiring and offline signature hashes",
        description=(
            "Validate an IPA. Exits 0 only when structure and offline signature hashes are consistent. "
            "Apple trust / installability on a specific device is never claimed."
        ),
    )
    p_validate.add_argument("ipa", help="IPA file to validate")
    p_validate.add_argument("--no-crc", action="store_true", help="skip the full-archive CRC verification")
    _add_common_output_args(p_validate)
    p_validate.set_defaults(func=_cmd_validate)

    # config
    p_config = sub.add_parser("config", help="show, create, edit or validate the global profile")
    cfg_sub = p_config.add_subparsers(dest="config_command", metavar="ACTION", required=True)

    p_show = cfg_sub.add_parser("show", help="print the effective profile (secrets masked)")
    p_show.add_argument("-c", "--config", help="profile JSON path")
    p_show.add_argument("--json", action="store_true", help="print JSON including source/path/warnings")
    p_show.set_defaults(func=_cmd_config_show)

    p_init = cfg_sub.add_parser("init", help="create the example profile at the default (or given) path")
    p_init.add_argument("-c", "--config", help="profile JSON path")
    p_init.add_argument("-f", "--force", action="store_true", help="overwrite an existing profile")
    p_init.set_defaults(func=_cmd_config_init)

    p_edit = cfg_sub.add_parser("edit", help="edit the profile with $VISUAL/$EDITOR")
    p_edit.add_argument("-c", "--config", help="profile JSON path")
    p_edit.set_defaults(func=_cmd_config_edit)

    p_cval = cfg_sub.add_parser("validate", help="validate a profile file (or the built-in defaults)")
    p_cval.add_argument("-c", "--config", help="profile JSON path")
    p_cval.add_argument("--json", action="store_true", help="print a JSON validation result")
    p_cval.set_defaults(func=_cmd_config_validate)

    # doctor
    p_doctor = sub.add_parser("doctor", help="check the local installation, runtime dylib and optional signers")
    p_doctor.add_argument("--json", action="store_true", help="print a JSON report")
    p_doctor.set_defaults(func=_cmd_doctor)

    # version
    p_version = sub.add_parser("version", help="print the tool version")
    p_version.add_argument("--json", action="store_true", help="print JSON")
    p_version.set_defaults(func=_cmd_version)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help(sys.stderr)
        return 2
    verbose = getattr(args, "verbose", 0) or 0
    try:
        return int(args.func(args))
    except PatcherError as exc:
        print(f"error: {exc}", file=sys.stderr)
        if verbose >= 2:
            traceback.print_exc()
        return 1
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130
    except BrokenPipeError:
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"error: unexpected failure: {type(exc).__name__}: {exc}", file=sys.stderr)
        if verbose >= 1 or os.environ.get("IOSPATCHER_DEBUG"):
            traceback.print_exc()
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
