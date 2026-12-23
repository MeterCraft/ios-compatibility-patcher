"""High-level patch orchestration.

Flow of a patch run::

    validate paths & profile
      -> verify optional signer prerequisites
      -> verify ZIP / extract to private workspace
      -> discover bundles, refuse encrypted main binary
      -> patch Info.plist keys (main + iOS extensions/app clips)
      -> optional known Swift ABI compatibility rewrites (main executable)
      -> install libIOSCompat + config + LC_LOAD_DYLIB (main, optionally extensions)
      -> optional external signing (rcodesign bundle-then-repack / zsign / command)
      -> deterministic repack, post-validate, write JSON report

The input IPA is only ever read.  The final output is published atomically
(temporary file + ``os.replace``); on any error no partial output is left
behind, and an existing output file is left untouched.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import shutil
import stat
import tempfile
import uuid
import zipfile
from pathlib import Path
from typing import Any

from . import TOOL_NAME, __version__
from .config import Profile
from .errors import (
    IpaFormatError,
    MachOError,
    PatcherError,
    SigningError,
    UnsupportedBinaryError,
    ValidationError,
)
from .ipa import IpaArchive, discover_bundles, rel_to_root, repack_ipa
from .macho import (
    MH_DYLIB,
    SUPPORTED_INJECTION_ARCHS,
    add_load_dylib,
    ensure_not_encrypted,
    parse_macho,
)
from .plistutil import patch_info_plist
from .reporter import Reporter
from .runtime import (
    CONFIG_PLIST_NAME,
    DYLIB_NAME,
    MAIN_DYLIB_LOAD_PATH,
    build_runtime_config_plist,
    dylib_load_path_for,
    prebuilt_dylib_bytes,
)
from .signer import (
    preflight_signing,
    sign_bundle_rcodesign,
    sign_ipa_command,
    sign_ipa_zsign,
    signing_requested,
)
from .camerafallback import apply_camera_device_model_fallback
from .cameratapmask import apply_camera_tap_mask_dimension_fix
from .camerauilayout import apply_camera_ui_layout_fix
from .devicegate import apply_device_support_gate_bypass
from .swiftcompat import apply_swift_compat_rewrites
from .util import parse_version, sha256_file
from .validation import validate_ipa

_PLIST_TARGET_KINDS = ("main", "extension", "appclip")


def _atomic_write(path: Path, data: bytes, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".iospatcher-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _write_if_changed(path: Path, data: bytes, mode: int) -> bool:
    """Atomically write ``data`` unless the file already has identical bytes."""
    try:
        if path.is_file() and path.read_bytes() == data:
            return False
    except OSError:
        pass
    _atomic_write(path, data, mode)
    return True


def _unlink_quiet(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _check_paths(input_path: str | os.PathLike[str], output_path: str | os.PathLike[str], force: bool) -> tuple[Path, Path]:
    inp = Path(input_path).expanduser()
    out = Path(output_path).expanduser()
    if not inp.exists():
        raise IpaFormatError(f"input IPA not found: {inp}")
    if not inp.is_file():
        raise IpaFormatError(f"input path is not a regular file: {inp}")
    if out.exists() and out.is_dir():
        raise PatcherError(f"output path is a directory: {out}")
    same = False
    try:
        if out.exists() and os.path.samefile(inp, out):
            same = True
    except OSError:
        pass
    if not same:
        try:
            same = out.resolve() == inp.resolve()
        except OSError:
            same = os.path.abspath(out) == os.path.abspath(inp)
    if same:
        raise PatcherError(
            f"refusing to overwrite the input IPA: output {out} resolves to the same file as input {inp}"
        )
    if out.exists() and not force:
        raise PatcherError(f"output file already exists: {out} (use --force to overwrite)")
    return inp, out


def _load_dylib_payload(dylib_override: str | os.PathLike[str] | None) -> tuple[bytes, str, dict[str, Any]]:
    data, origin = prebuilt_dylib_bytes(dylib_override)
    try:
        macho = parse_macho(data)
    except MachOError as exc:
        raise PatcherError(f"compatibility dylib ({origin}) is not a valid Mach-O binary: {exc}") from exc
    if macho.is_encrypted:
        raise PatcherError(f"compatibility dylib ({origin}) is unexpectedly marked encrypted")
    good = [
        sl
        for sl in macho.slices
        if sl.arch in ("arm64", "arm64e") and sl.is_64 and sl.filetype == MH_DYLIB and not sl.is_encrypted
    ]
    if not good:
        raise PatcherError(
            f"compatibility dylib ({origin}) has no usable arm64 MH_DYLIB slice "
            f"(found: {', '.join(macho.archs) or 'none'})"
        )
    info = macho.to_dict()
    return data, origin, info


def _snapshot_file_info(path: Path, original_mode: int) -> None:
    os.chmod(path, original_mode | 0o600)


def _inject_into_binary(
    exe_path: Path,
    load_path: str,
    label: str,
    warnings: list[str],
) -> dict[str, Any]:
    """Add LC_LOAD_DYLIB to one Mach-O executable and write it back."""
    original = exe_path.read_bytes()
    mode = stat.S_IMODE(exe_path.stat().st_mode)
    macho = parse_macho(original)
    ensure_not_encrypted(macho, label)
    new_data, slice_results = add_load_dylib(original, load_path)
    changed = new_data != original
    if changed:
        _atomic_write(exe_path, new_data, mode)
    for r in slice_results:
        if r["status"] == "unsupported":
            warnings.append(
                f"{label}: {r['arch']} slice was left unpatched (only {', '.join(SUPPORTED_INJECTION_ARCHS)} "
                "slices support runtime injection)"
            )
        elif r["status"] == "already_present" and r.get("existing_path") not in (None, load_path):
            warnings.append(
                f"{label}: {r['arch']} slice already loads the compatibility dylib from "
                f"{r['existing_path']!r} instead of {load_path!r}; keeping the existing reference"
            )
    return {"changed": changed, "load_path": load_path, "slices": slice_results}


def _compare_cputype_warnings(
    warnings: list[str], bundle_label: str, exe_label: str, exe_info: dict[str, Any], min_str: str | None
) -> None:
    if not isinstance(min_str, str):
        return
    try:
        info_min = parse_version(min_str)
    except ValueError:
        return
    for sl in exe_info.get("slices", []):
        bv = sl.get("minos")
        if not bv or bv.get("platform") not in ("iOS", None):
            continue
        try:
            minos = parse_version(bv["minos"])
        except ValueError:
            continue
        if minos > info_min:
            warnings.append(
                f"{exe_label} ({sl['arch']}): Mach-O minimum OS ({bv['minos']}) is newer than the patched "
                f"MinimumOSVersion ({min_str}) in {bundle_label}; dyld does not reject the binary because of "
                "this, but the app may call APIs that do not exist on older iOS versions"
            )
            break


def patch_ipa(
    input_path: str | os.PathLike[str],
    output_path: str | os.PathLike[str],
    profile: Profile,
    *,
    config_meta: dict[str, Any] | None = None,
    sign_flag: bool | None = None,
    force: bool = False,
    dylib_override: str | os.PathLike[str] | None = None,
    report_path: str | os.PathLike[str] | None = None,
    keep_unsigned: bool = False,
    runtime_logging: bool = False,
    reporter: Reporter | None = None,
) -> dict[str, Any]:
    """Patch an IPA according to ``profile`` and return a JSON-friendly report.

    Raises :class:`PatcherError` subclasses on any expected failure; in that
    case no final output is written by this call.
    """
    rep = reporter or Reporter(quiet=True)
    warnings: list[str] = []
    config_meta = dict(config_meta or {})
    for w in config_meta.get("warnings", []) or []:
        warnings.append(f"profile: {w}")

    def warn(message: str) -> None:
        warnings.append(message)
        rep.warn(message)

    inp, out = _check_paths(input_path, output_path, force)

    # Decide about signing early so --sign with tool 'none' fails before any work.
    do_sign = signing_requested(profile, sign_flag)
    if do_sign:
        rep.step("Signing: checking external signer prerequisites")
        preflight_signing(profile)
    elif profile.signing.tool != "none":
        rep.info("Signing: configured signer disabled for this run (--no-sign); output will be unsigned")

    # Load and validate the runtime payload before touching the archive.
    dylib_data: bytes | None = None
    dylib_origin: str | None = None
    dylib_info: dict[str, Any] | None = None
    injection_enabled = bool(profile.patches.inject_compatibility_layer and profile.patches.runtime_active)
    if profile.patches.inject_compatibility_layer and not profile.patches.runtime_active:
        warn(
            "injectCompatibilityLayer is enabled but spoofDeviceInformation and spoofSystemVersion are both "
            "false; skipping compatibility-layer injection"
        )
    if profile.patches.runtime_active and not profile.patches.inject_compatibility_layer:
        warn(
            "spoofDeviceInformation/spoofSystemVersion are enabled but injectCompatibilityLayer is false; "
            "no runtime spoofing will be installed"
        )
    if injection_enabled:
        dylib_data, dylib_origin, dylib_info = _load_dylib_payload(dylib_override)
        rep.detail(f"Runtime dylib: {dylib_origin} ({len(dylib_data)} bytes, archs {', '.join(dylib_info['archs'])})")

    in_sha_before = sha256_file(inp)
    in_size = inp.stat().st_size
    rep.step(f"Inspecting {inp.name} ({in_size} bytes)")

    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        workdir = Path(tempfile.mkdtemp(prefix=".iospatcher-work-", dir=str(out.parent)))
    except OSError as exc:
        raise PatcherError(f"cannot create working directory next to output {out}: {exc}") from exc
    report: dict[str, Any] = {}
    final_written = False
    try:
        with IpaArchive(inp) as archive:
            rep.detail("Verifying ZIP integrity (CRC)…")
            archive.verify_integrity()
            root = archive.extract_to(workdir / "root")
            archive_info = {**archive.summary(), "sha256": in_sha_before, "size": in_size}

        rep.step("Analyzing app bundles")
        bundles = discover_bundles(root)
        main = bundles[0]
        main_app = main.path
        if main.problems:
            raise IpaFormatError(
                "main app bundle is incomplete: " + "; ".join(f"{main.rel_path}: {p}" for p in main.problems)
            )
        if main.platform != "iOS":
            raise UnsupportedBinaryError(
                f"main bundle {main.rel_path} is not an iOS app (platform detected: {main.platform}); "
                "only iPhoneOS/iOS IPAs are supported"
            )
        if main.executable_path is None:  # pragma: no cover - guarded by main.problems
            raise IpaFormatError("main app bundle has no executable")
        main_exe_rel = rel_to_root(root, main.executable_path)

        # Refuse encrypted main binaries before any modifications.
        try:
            main_macho = parse_macho(main.executable_path.read_bytes())
        except MachOError as exc:
            raise PatcherError(f"main executable {main_exe_rel} cannot be parsed: {exc}") from exc
        ensure_not_encrypted(main_macho, f"main executable {main_exe_rel}")
        if not any(sl.arch in SUPPORTED_INJECTION_ARCHS for sl in main_macho.slices):
            if injection_enabled:
                raise UnsupportedBinaryError(
                    f"main executable {main_exe_rel} has no supported slice (found: "
                    f"{', '.join(main_macho.archs)}); runtime injection supports "
                    f"{', '.join(SUPPORTED_INJECTION_ARCHS)}"
                )
            warn(
                f"main executable {main_exe_rel} has no arm64/arm64e slice (found: "
                f"{', '.join(main_macho.archs)}); it will not run on a physical iPhone"
            )

        bundle_reports: dict[str, dict[str, Any]] = {}
        for b in bundles:
            bundle_reports[b.rel_path] = {
                "bundle": b.rel_path,
                "kind": b.kind,
                "platform": b.platform,
                "info_plist": {"changed": False, "changes": []},
                "runtime_config_installed": False,
                "loaded_into_executable": None,
            }

        # -------------------------------------------------------------- plists
        rep.step("Patching Info.plist metadata")
        plist_patches_active = bool(
            profile.patches.minimum_os_version
            or profile.patches.relax_required_device_capabilities
            or profile.patches.remove_supported_devices
        )
        files_modified_plists: list[str] = []
        if not plist_patches_active:
            rep.detail("No Info.plist patch options are enabled; leaving all plists untouched")
        for b in bundles:
            if b.kind not in _PLIST_TARGET_KINDS:
                continue
            if b.platform not in ("iOS", "unknown"):
                rep.detail(f"Skipping {b.rel_path}: platform is {b.platform} (not iOS)")
                continue
            if b.platform == "unknown":
                warn(f"{b.rel_path}: platform could not be determined from Info.plist; treating it as iOS")
            if not b.plist_path.is_file():
                warn(f"{b.rel_path}: Info.plist is missing; cannot patch its metadata")
                continue
            if not plist_patches_active:
                continue
            original_bytes = b.plist_path.read_bytes()
            mode = stat.S_IMODE(b.plist_path.stat().st_mode)
            new_bytes, new_info, changes, _old = patch_info_plist(original_bytes, profile.patches, profile.ios)
            b.info = new_info
            brep = bundle_reports[b.rel_path]
            if changes and new_bytes != original_bytes:
                _atomic_write(b.plist_path, new_bytes, mode)
                files_modified_plists.append(b.plist_path.relative_to(root).as_posix())
                brep["info_plist"] = {"changed": True, "changes": changes}
                for ch in changes:
                    if ch["action"] == "set":
                        rep.info(f"{b.rel_path}/Info.plist: {ch['key']} {ch['before']!r} -> {ch['after']!r}")
                    else:
                        rep.info(f"{b.rel_path}/Info.plist: removed {ch['key']} (was {ch['before']!r})")
            else:
                rep.detail(f"{b.rel_path}/Info.plist: no changes needed")

        injected_paths: list[str] = []
        files_added: list[str] = []
        files_modified: list[str] = list(files_modified_plists)

        # ----------------------------------------------- Swift ABI rewrites
        swift_compat_report: dict[str, Any] = {
            "enabled": False,
            "changed": False,
            "rules_applied": [],
            "slices": [],
        }
        if profile.patches.swift_abi_compatibility:
            rep.step("Applying opt-in Swift ABI compatibility rewrites")
            original_main_exe = main.executable_path.read_bytes()
            try:
                rewritten_exe, swift_details = apply_swift_compat_rewrites(original_main_exe)
            except (UnsupportedBinaryError, MachOError) as exc:
                raise UnsupportedBinaryError(
                    f"main executable {main_exe_rel}: Swift ABI compatibility rewrite refused: {exc}"
                ) from exc
            swift_compat_report = {"enabled": True, **swift_details}
            if rewritten_exe != original_main_exe:
                _atomic_write(
                    main.executable_path,
                    rewritten_exe,
                    stat.S_IMODE(main.executable_path.stat().st_mode),
                )
                files_modified.append(main_exe_rel)
                for sl_detail in swift_details.get("slices", []):
                    for rule_detail in sl_detail.get("rules", []):
                        nil_calls = sum(
                            1 for c in rule_detail["call_sites"] if c["action"] == "edge-nil-to-top"
                        )
                        explicit = sum(
                            1 for c in rule_detail["call_sites"] if c["action"] == "explicit-edge"
                        )
                        rep.info(
                            f"{main_exe_rel} ({sl_detail['arch']}): applied Swift ABI rule "
                            f"{rule_detail['rule']} ({len(rule_detail['renamed_imports'])} import name(s), "
                            f"{nil_calls} nil/default call site(s), {explicit} explicit-edge call site(s) unchanged)"
                        )
            else:
                rep.info(f"{main_exe_rel}: no known Swift ABI compatibility symbols matched; binary unchanged")

        # ---------------------------------------- device support gate bypass
        device_gate_report: dict[str, Any] = {
            "enabled": False,
            "changed": False,
            "rules_applied": [],
            "slices": [],
        }
        if profile.patches.bypass_device_support_gate:
            rep.step("Applying opt-in device support gate bypass")
            original_main_exe = main.executable_path.read_bytes()
            try:
                gate_patched_exe, gate_details = apply_device_support_gate_bypass(original_main_exe)
            except (UnsupportedBinaryError, MachOError) as exc:
                raise UnsupportedBinaryError(
                    f"main executable {main_exe_rel}: device support gate bypass refused: {exc}"
                ) from exc
            device_gate_report = {"enabled": True, **gate_details}
            if gate_patched_exe != original_main_exe:
                _atomic_write(
                    main.executable_path,
                    gate_patched_exe,
                    stat.S_IMODE(main.executable_path.stat().st_mode),
                )
                files_modified.append(main_exe_rel)
                for sl_detail in gate_details.get("slices", []):
                    for rule_detail in sl_detail.get("rules", []):
                        rep.info(
                            f"{main_exe_rel} ({sl_detail['arch']}): applied device support gate "
                            f"bypass {rule_detail['rule']} at {rule_detail['address']} "
                            f"({rule_detail['status']})"
                        )
            elif gate_details.get("slices"):
                for sl_detail in gate_details.get("slices", []):
                    for rule_detail in sl_detail.get("rules", []):
                        rep.info(
                            f"{main_exe_rel} ({sl_detail['arch']}): device support gate bypass "
                            f"{rule_detail['rule']} at {rule_detail['address']} is already applied; "
                            "binary unchanged"
                        )
            else:
                rep.info(
                    f"{main_exe_rel}: no known device support gate symbol matched; binary unchanged"
                )

        # ----------------------------------- camera device-model fallback
        camera_fallback_report: dict[str, Any] = {
            "enabled": False,
            "changed": False,
            "rules_applied": [],
            "slices": [],
        }
        if profile.patches.camera_device_model_fallback:
            rep.step("Applying opt-in camera device-model fallback")
            original_main_exe = main.executable_path.read_bytes()
            try:
                camera_patched_exe, camera_details = apply_camera_device_model_fallback(
                    original_main_exe
                )
            except (UnsupportedBinaryError, MachOError) as exc:
                raise UnsupportedBinaryError(
                    f"main executable {main_exe_rel}: camera device-model fallback refused: {exc}"
                ) from exc
            camera_fallback_report = {"enabled": True, **camera_details}
            if camera_patched_exe != original_main_exe:
                _atomic_write(
                    main.executable_path,
                    camera_patched_exe,
                    stat.S_IMODE(main.executable_path.stat().st_mode),
                )
                files_modified.append(main_exe_rel)
                for sl_detail in camera_details.get("slices", []):
                    for rule_detail in sl_detail.get("rules", []):
                        rep.info(
                            f"{main_exe_rel} ({sl_detail['arch']}): applied camera device-model "
                            f"fallback {rule_detail['rule']} at {rule_detail['address']} "
                            f"(enum {rule_detail['model_enum']} {rule_detail['model_name']}, "
                            f"{rule_detail['status']})"
                        )
            elif camera_details.get("slices"):
                for sl_detail in camera_details.get("slices", []):
                    for rule_detail in sl_detail.get("rules", []):
                        rep.info(
                            f"{main_exe_rel} ({sl_detail['arch']}): camera device-model fallback "
                            f"{rule_detail['rule']} at {rule_detail['address']} is already applied; "
                            "binary unchanged"
                        )
            else:
                rep.info(
                    f"{main_exe_rel}: no known camera device-model symbol matched; binary unchanged"
                )

        # --------------------------------------- camera UI layout fix
        camera_ui_layout_report: dict[str, Any] = {
            "enabled": False,
            "changed": False,
            "rules_applied": [],
            "slices": [],
        }
        if profile.patches.camera_ui_layout_fix:
            rep.step("Applying opt-in camera UI layout fix")
            original_main_exe = main.executable_path.read_bytes()
            try:
                layout_patched_exe, layout_details = apply_camera_ui_layout_fix(
                    original_main_exe
                )
            except (UnsupportedBinaryError, MachOError) as exc:
                raise UnsupportedBinaryError(
                    f"main executable {main_exe_rel}: camera UI layout fix refused: {exc}"
                ) from exc
            camera_ui_layout_report = {"enabled": True, **layout_details}
            if layout_patched_exe != original_main_exe:
                _atomic_write(
                    main.executable_path,
                    layout_patched_exe,
                    stat.S_IMODE(main.executable_path.stat().st_mode),
                )
                files_modified.append(main_exe_rel)
                for sl_detail in layout_details.get("slices", []):
                    for rule_detail in sl_detail.get("rules", []):
                        rep.info(
                            f"{main_exe_rel} ({sl_detail['arch']}): applied camera UI layout "
                            f"fix {rule_detail['rule']} {rule_detail['site']} at "
                            f"{rule_detail['address']} ({rule_detail['status']})"
                        )
            elif layout_details.get("slices"):
                for sl_detail in layout_details.get("slices", []):
                    for rule_detail in sl_detail.get("rules", []):
                        rep.info(
                            f"{main_exe_rel} ({sl_detail['arch']}): camera UI layout fix "
                            f"{rule_detail['rule']} {rule_detail['site']} at "
                            f"{rule_detail['address']} is already applied; binary unchanged"
                        )
            else:
                rep.info(
                    f"{main_exe_rel}: no known camera UI layout sites matched; binary unchanged"
                )

        # ----------------------------------- camera tap-mask dimensions fix
        camera_tap_mask_report: dict[str, Any] = {
            "enabled": False,
            "changed": False,
            "rules_applied": [],
            "slices": [],
        }
        if profile.patches.camera_tap_mask_dimension_fix:
            rep.step("Applying opt-in camera tap-mask dimension fix")
            original_main_exe = main.executable_path.read_bytes()
            try:
                tap_patched_exe, tap_details = apply_camera_tap_mask_dimension_fix(
                    original_main_exe
                )
            except (UnsupportedBinaryError, MachOError) as exc:
                raise UnsupportedBinaryError(
                    f"main executable {main_exe_rel}: camera tap-mask dimension fix refused: {exc}"
                ) from exc
            camera_tap_mask_report = {"enabled": True, **tap_details}
            if tap_patched_exe != original_main_exe:
                _atomic_write(
                    main.executable_path,
                    tap_patched_exe,
                    stat.S_IMODE(main.executable_path.stat().st_mode),
                )
                files_modified.append(main_exe_rel)
                for sl_detail in tap_details.get("slices", []):
                    for rule_detail in sl_detail.get("rules", []):
                        rep.info(
                            f"{main_exe_rel} ({sl_detail['arch']}): applied camera tap-mask "
                            f"dimension fix {rule_detail['rule']} {rule_detail['site']} at "
                            f"{rule_detail['address']} ({rule_detail['status']})"
                        )
            elif tap_details.get("slices"):
                for sl_detail in tap_details.get("slices", []):
                    for rule_detail in sl_detail.get("rules", []):
                        rep.info(
                            f"{main_exe_rel} ({sl_detail['arch']}): camera tap-mask dimension "
                            f"fix {rule_detail['rule']} {rule_detail['site']} at "
                            f"{rule_detail['address']} is already applied; binary unchanged"
                        )
            else:
                rep.info(
                    f"{main_exe_rel}: no known camera tap-mask dimension site matched; "
                    "binary unchanged"
                )

        # ----------------------------------------------------------- injection
        # Compare Mach-O minimum OS with the (possibly patched) MinimumOSVersion.
        if plist_patches_active and profile.patches.minimum_os_version:
            for b in bundles:
                if b.kind not in _PLIST_TARGET_KINDS or b.executable_path is None:
                    continue
                if b.platform not in ("iOS", "unknown"):
                    continue
                try:
                    exe_macho = parse_macho(b.executable_path.read_bytes()).to_dict()
                except MachOError:
                    continue
                _compare_cputype_warnings(
                    warnings,
                    b.rel_path,
                    rel_to_root(root, b.executable_path),
                    exe_macho,
                    b.info.get("MinimumOSVersion"),
                )

        if injection_enabled:
            rep.step("Installing runtime compatibility layer")
            assert dylib_data is not None
            main_exe_bytes = main.executable_path.read_bytes()
            frameworks_dir = main_app / "Frameworks"
            dylib_target = frameworks_dir / DYLIB_NAME
            if dylib_target.exists():
                if dylib_target.is_file() and dylib_target.read_bytes() == dylib_data:
                    rep.detail(f"Frameworks/{DYLIB_NAME} already present with identical content; keeping it")
                else:
                    raise PatcherError(
                        f"{rel_to_root(root, dylib_target)} already exists with different content; refusing "
                        "to overwrite it. Patch an unpatched IPA or remove that file from the bundle."
                    )
            else:
                _atomic_write(dylib_target, dylib_data, 0o755)
                files_added.append(rel_to_root(root, dylib_target))
                rep.info(f"Added {rel_to_root(root, dylib_target)}")

            config_bytes = build_runtime_config_plist(profile, logging=runtime_logging)
            config_target = main_app / CONFIG_PLIST_NAME
            existing_cfg = config_target.read_bytes() if config_target.is_file() else None
            if _write_if_changed(config_target, config_bytes, 0o644):
                if existing_cfg is None:
                    files_added.append(rel_to_root(root, config_target))
                else:
                    files_modified.append(rel_to_root(root, config_target))
                rep.info(f"Wrote {rel_to_root(root, config_target)}")
            bundle_reports[main.rel_path]["runtime_config_installed"] = True

            main_inj = _inject_into_binary(main.executable_path, MAIN_DYLIB_LOAD_PATH, main_exe_rel, warnings)
            bundle_reports[main.rel_path]["loaded_into_executable"] = main_inj
            if main_inj["changed"]:
                files_modified.append(main_exe_rel)
                rep.info(f"{main_exe_rel}: added LC_LOAD_DYLIB {MAIN_DYLIB_LOAD_PATH}")
                injected_paths.append(main_exe_rel)
            else:
                statuses = ", ".join(f"{r['arch']}={r['status']}" for r in main_inj["slices"])
                rep.info(f"{main_exe_rel}: LC_LOAD_DYLIB already present ({statuses})")

            nested_targets = [
                b
                for b in bundles
                if b.kind in ("extension", "appclip") and b.platform in ("iOS", "unknown")
            ]
            if profile.patches.inject_into_extensions:
                for b in nested_targets:
                    if b.executable_path is None:
                        warn(f"{b.rel_path}: no executable available; skipping runtime injection")
                        continue
                    if b.platform == "unknown":
                        warn(f"{b.rel_path}: platform unknown; injecting runtime anyway because it is nested in an iOS app")
                    exe_rel = rel_to_root(root, b.executable_path)
                    try:
                        nested_macho = parse_macho(b.executable_path.read_bytes())
                    except MachOError as exc:
                        raise UnsupportedBinaryError(f"{exe_rel}: cannot parse nested executable: {exc}") from exc
                    ensure_not_encrypted(nested_macho, f"nested executable {exe_rel}")
                    load_path = dylib_load_path_for(b.executable_path, main_app)
                    inj = _inject_into_binary(b.executable_path, load_path, exe_rel, warnings)
                    bundle_reports[b.rel_path]["loaded_into_executable"] = inj
                    if inj["changed"]:
                        files_modified.append(exe_rel)
                        rep.info(f"{exe_rel}: added LC_LOAD_DYLIB {load_path}")
                        injected_paths.append(exe_rel)
                    else:
                        rep.info(f"{exe_rel}: LC_LOAD_DYLIB already present ({load_path})")
                    cfg_target = b.path / CONFIG_PLIST_NAME
                    existed = cfg_target.is_file()
                    if _write_if_changed(cfg_target, config_bytes, 0o644):
                        (files_modified if existed else files_added).append(rel_to_root(root, cfg_target))
                        rep.info(f"Wrote {rel_to_root(root, cfg_target)}")
                    bundle_reports[b.rel_path]["runtime_config_installed"] = True
            elif nested_targets:
                names = ", ".join(b.rel_path for b in nested_targets)
                warn(
                    f"extensions/app clips run in separate processes and were NOT injected ({names}); "
                    "they will not see the spoofed device/OS values. Set patches.injectIntoExtensions=true "
                    "to inject into them as well."
                )

        # ------------------------------------------------------------ signing
        outcome_dict: dict[str, Any] | None = None
        unsigned_backup: Path | None = None
        if do_sign:
            tool = profile.signing.tool
            rep.step(f"Signing output with {tool}")
            # Repack the unsigned patched IPA first.  This copy is what gets
            # signed by zsign/command signers, and it is also what
            # --keep-unsigned can preserve if any signer fails.
            unsigned_ipa = workdir / "unsigned.ipa"
            repack_ipa(root, inp, unsigned_ipa)
            tmp_signed = out.parent / f".iospatcher-signed-{uuid.uuid4().hex}.ipa"
            try:
                if tool == "rcodesign":
                    outcome = sign_bundle_rcodesign(profile, main_app, workdir, rep)
                    repack_info = repack_ipa(root, inp, out)
                elif tool == "zsign":
                    outcome = sign_ipa_zsign(profile, unsigned_ipa, tmp_signed, workdir, rep)
                elif tool == "command":
                    outcome = sign_ipa_command(profile, unsigned_ipa, tmp_signed, workdir, rep)
                else:  # pragma: no cover - guarded by signing_requested
                    raise SigningError(f"unsupported signing.tool {tool!r}")
                if tool != "rcodesign":
                    # The signer may have written somewhere else or produced junk.
                    if not tmp_signed.is_file() or tmp_signed.stat().st_size == 0:
                        raise SigningError("signer reported success but produced no output IPA")
                    try:
                        with zipfile.ZipFile(tmp_signed, "r") as zf:
                            bad = zf.testzip()
                            if bad is not None:
                                raise SigningError(f"signed output failed ZIP CRC check at {bad!r}")
                            if not any(n.startswith("Payload/") for n in zf.namelist()):
                                raise SigningError("signed output is not an IPA (no Payload/ directory)")
                    except zipfile.BadZipFile as exc:
                        raise SigningError(f"signer output is not a valid ZIP/IPA: {exc}") from exc
                    os.replace(tmp_signed, out)
                    repack_info = {"added_entries": [], "removed_entries": [], "signed_after_repack": True}
                final_written = True
            except SigningError as exc:
                _unlink_quiet(tmp_signed)
                if keep_unsigned and unsigned_ipa.is_file():
                    backup = out.with_name(out.stem + ".unsigned.ipa")
                    try:
                        same_as_input = backup.exists() and os.path.samefile(backup, inp)
                    except OSError:
                        same_as_input = False
                    if backup.resolve() == inp.resolve() or same_as_input or backup.resolve() == out.resolve():
                        raise SigningError(
                            f"{exc}\n(unsigned IPA was NOT preserved because {backup} would overwrite the "
                            "input/output file)"
                        ) from exc
                    shutil.copy2(unsigned_ipa, backup)
                    unsigned_backup = backup
                    raise SigningError(
                        f"{exc}\nThe unsigned patched IPA was preserved at: {backup} (NOT signed, NOT "
                        "installable on a stock device)"
                    ) from exc
                raise
            outcome_dict = {
                "tool": outcome.tool,
                "applied": outcome.applied,
                "adhoc": outcome.adhoc,
                "messages": outcome.messages,
                "details": outcome.details,
            }
            if outcome.adhoc:
                warn(
                    "signing with rcodesign without signing.p12 produces an ad-hoc signature only; "
                    "the output is NOT installable on a stock, non-jailbroken iPhone"
                )
        else:
            rep.step("Writing patched IPA (unsigned)")
            repack_info = repack_ipa(root, inp, out)
            final_written = True

        rep.step("Validating output")
        validation = validate_ipa(out)
        out_sha = validation.get("sha256")
        out_size = validation.get("size", out.stat().st_size)

        if do_sign:
            if not validation["valid"]:
                _unlink_quiet(out)
                final_written = False
                details = "; ".join(validation["errors"][:5])
                raise ValidationError(
                    "the signed output failed post-patch validation and was removed: " + details
                )
            val_warnings = validation["warnings"]
            if val_warnings:
                rep.detail("Post-signing validation warnings: " + " | ".join(val_warnings))
        else:
            struct_errors = [e for e in validation["errors"] if e not in validation["signature_errors"]]
            if struct_errors:
                _unlink_quiet(out)
                final_written = False
                raise ValidationError(
                    "the patched output failed structural validation and was removed: " + "; ".join(struct_errors[:5])
                )
            if validation["signature_errors"]:
                warn(
                    "the unsigned output carries a stale or absent code signature; it is NOT installable "
                    "on a stock iPhone until it is signed (configure signing.tool or run `iospatcher sign` "
                    "after patching)"
                )
            # Signature staleness is expected here, not a patch failure.

        # Confirm the input was never modified.
        in_sha_after = sha256_file(inp)
        if in_sha_after != in_sha_before:
            _unlink_quiet(out)
            final_written = False
            raise PatcherError(
                f"internal safety check failed: input IPA changed during patching "
                f"({in_sha_before} -> {in_sha_after}); output removed"
            )

        report = {
            "tool": {"name": TOOL_NAME, "version": __version__},
            "operation": "patch",
            "timestamp": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "input": {"path": str(inp), "size": in_size, "sha256": in_sha_before, **archive_info},
            "output": {
                "path": str(out),
                "size": out_size,
                "sha256": out_sha,
                "unsigned": not do_sign,
                "signing": outcome_dict,
                "signature_state": validation.get("signature", {}).get("state"),
                "installable_on_stock_device": None,
            },
            "config": {
                "path": config_meta.get("path"),
                "source": config_meta.get("source"),
                "exists": config_meta.get("exists"),
                "warnings": list(config_meta.get("warnings", []) or []),
            },
            "effective_profile": profile.to_dict(mask_secrets=True),
            "runtime": {
                "injection_enabled": injection_enabled,
                "dylib_origin": dylib_origin,
                "dylib_sha256": hashlib.sha256(dylib_data).hexdigest() if dylib_data else None,
                "dylib_archs": dylib_info["archs"] if dylib_info else None,
                "main_load_path": MAIN_DYLIB_LOAD_PATH if injection_enabled else None,
                "config_plist_name": CONFIG_PLIST_NAME if injection_enabled else None,
                "injected_executables": injected_paths,
            },
            "changes": {
                "bundles": [bundle_reports[b.rel_path] for b in bundles],
                "files_added": sorted(set(files_added)),
                "files_modified": sorted(set(files_modified)),
                "repack": repack_info,
            },
            "swift_abi_compatibility": swift_compat_report,
            "device_support_gate_bypass": device_gate_report,
            "camera_device_model_fallback": camera_fallback_report,
            "camera_ui_layout_fix": camera_ui_layout_report,
            "camera_tap_mask_dimension_fix": camera_tap_mask_report,
            "signing": outcome_dict,
            "unsigned_backup": str(unsigned_backup) if unsigned_backup else None,
            "validation": validation,
            "warnings": warnings,
            "errors": [],
            "log": rep.lines,
            "ok": True,
        }
        if report_path is not None:
            rp = Path(report_path).expanduser()
            _atomic_write(rp, (json.dumps(report, indent=2) + "\n").encode("utf-8"), 0o644)
            rep.detail(f"Report written to {rp}")
        return report
    except BaseException:
        # If we published something and then raised before returning, remove it
        # so a failed run never leaves an output that looks successful.
        if final_written:
            _unlink_quiet(out)
        raise
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def sign_existing_ipa(
    input_path: str | os.PathLike[str],
    output_path: str | os.PathLike[str],
    profile: Profile,
    *,
    force: bool = False,
    report_path: str | os.PathLike[str] | None = None,
    reporter: Reporter | None = None,
) -> dict[str, Any]:
    """Sign an already-patched IPA with the configured external signer.

    ``rcodesign`` is run on the extracted app bundle before repacking; ``zsign``
    and custom commands operate on a private copy of the IPA.  The output is
    post-validated and published atomically.
    """
    rep = reporter or Reporter(quiet=True)
    warnings: list[str] = []
    if profile.signing.tool == "none":
        raise SigningError(
            "signing.tool is 'none' in the profile; configure rcodesign, zsign or command first"
        )
    preflight_signing(profile)
    inp, out = _check_paths(input_path, output_path, force)
    in_sha = sha256_file(inp)
    in_size = inp.stat().st_size
    rep.step(f"Signing {inp.name} with {profile.signing.tool}")
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        workdir = Path(tempfile.mkdtemp(prefix=".iospatcher-sign-", dir=str(out.parent)))
    except OSError as exc:
        raise PatcherError(f"cannot create working directory next to output {out}: {exc}") from exc
    final_written = False
    try:
        with IpaArchive(inp) as archive:
            archive.verify_integrity()
        if profile.signing.tool == "rcodesign":
            with tempfile.TemporaryDirectory(prefix="iospatcher-sign-src-", dir=str(workdir)) as src_tmp:
                with IpaArchive(inp) as archive:
                    root = archive.extract_to(src_tmp)
                bundles = discover_bundles(root)
                main = bundles[0]
                if main.problems:
                    raise IpaFormatError(
                        "main app bundle is incomplete: "
                        + "; ".join(f"{main.rel_path}: {p}" for p in main.problems)
                    )
                if main.platform != "iOS":
                    raise UnsupportedBinaryError(
                        f"main bundle is not an iOS app (platform detected: {main.platform})"
                    )
                outcome = sign_bundle_rcodesign(profile, main.path, workdir, rep)
                repack_ipa(root, inp, out)
                final_written = True
        else:
            work_input = workdir / "input.ipa"
            shutil.copyfile(inp, work_input)
            tmp_signed = out.parent / f".iospatcher-signed-{uuid.uuid4().hex}.ipa"
            try:
                if profile.signing.tool == "zsign":
                    outcome = sign_ipa_zsign(profile, work_input, tmp_signed, workdir, rep)
                else:
                    outcome = sign_ipa_command(profile, work_input, tmp_signed, workdir, rep)
                if not tmp_signed.is_file() or tmp_signed.stat().st_size == 0:
                    raise SigningError("signer reported success but produced no output IPA")
                try:
                    with zipfile.ZipFile(tmp_signed, "r") as zf:
                        bad = zf.testzip()
                        if bad is not None:
                            raise SigningError(f"signed output failed ZIP CRC check at {bad!r}")
                        if not any(n.startswith("Payload/") for n in zf.namelist()):
                            raise SigningError("signed output is not an IPA (no Payload/ directory)")
                except zipfile.BadZipFile as exc:
                    raise SigningError(f"signer output is not a valid ZIP/IPA: {exc}") from exc
                os.replace(tmp_signed, out)
                final_written = True
            except BaseException:
                _unlink_quiet(tmp_signed)
                raise
        rep.step("Validating signed output")
        validation = validate_ipa(out)
        if not validation["valid"]:
            _unlink_quiet(out)
            final_written = False
            raise ValidationError(
                "the signed output failed post-signing validation and was removed: "
                + "; ".join(validation["errors"][:5])
            )
        if outcome.adhoc:
            warnings.append(
                "signing with rcodesign without signing.p12 produces an ad-hoc signature only; "
                "the output is NOT installable on a stock, non-jailbroken iPhone"
            )
        if sha256_file(inp) != in_sha:
            _unlink_quiet(out)
            final_written = False
            raise PatcherError("internal safety check failed: input IPA changed during signing")
        outcome_dict = {
            "tool": outcome.tool,
            "applied": outcome.applied,
            "adhoc": outcome.adhoc,
            "messages": outcome.messages,
            "details": outcome.details,
        }
        report: dict[str, Any] = {
            "tool": {"name": TOOL_NAME, "version": __version__},
            "operation": "sign",
            "timestamp": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "input": {"path": str(inp), "size": in_size, "sha256": in_sha},
            "output": {
                "path": str(out),
                "size": validation.get("size", out.stat().st_size),
                "sha256": validation.get("sha256"),
                "unsigned": False,
                "signing": outcome_dict,
                "signature_state": validation.get("signature", {}).get("state"),
                "installable_on_stock_device": None,
            },
            "signing": outcome_dict,
            "validation": validation,
            "warnings": warnings,
            "errors": [],
            "log": rep.lines,
            "ok": True,
        }
        if report_path is not None:
            rp = Path(report_path).expanduser()
            _atomic_write(rp, (json.dumps(report, indent=2) + "\n").encode("utf-8"), 0o644)
        return report
    except BaseException:
        if final_written:
            _unlink_quiet(out)
        raise
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def format_patch_summary(report: dict[str, Any]) -> str:
    """Human-readable summary of a patch report."""
    lines: list[str] = []
    out = report["output"]
    lines.append("")
    lines.append(f"Patched IPA: {out['path']}")
    lines.append(f"  SHA-256: {out['sha256']} ({out['size']} bytes)")
    lines.append(f"  Original IPA untouched: {report['input']['path']} (sha256 {report['input']['sha256'][:16]}…)")
    app = report.get("validation", {}).get("app", {})
    lines.append(
        f"  MinimumOSVersion: {app.get('minimum_os_version')}   "
        f"bundle id: {app.get('bundle_identifier')}"
    )
    rt = report["runtime"]
    if rt["injection_enabled"]:
        lines.append(
            f"  Runtime layer: {rt['dylib_origin']} -> Frameworks/{DYLIB_NAME}, injected into: "
            f"{', '.join(rt['injected_executables']) or 'none (already loaded or skipped)'}"
        )
        lines.append(f"  Spoof profile: device {report['effective_profile']['device']['model']}, "
                     f"iOS {report['effective_profile']['ios']['version']}")
    else:
        lines.append("  Runtime layer: not injected")
    swift_abi = report.get("swift_abi_compatibility") or {}
    if swift_abi.get("enabled"):
        applied = ", ".join(swift_abi.get("rules_applied") or []) or "none (no matching imports)"
        lines.append(f"  Swift ABI compatibility rewrites: {applied}")
    gate = report.get("device_support_gate_bypass") or {}
    if gate.get("enabled"):
        applied = ", ".join(gate.get("rules_applied") or [])
        if applied:
            lines.append(f"  Device support gate bypass: {applied}")
        elif gate.get("slices"):
            lines.append("  Device support gate bypass: already applied (unchanged)")
        else:
            lines.append("  Device support gate bypass: no matching target (unchanged)")
    camera = report.get("camera_device_model_fallback") or {}
    if camera.get("enabled"):
        applied = ", ".join(camera.get("rules_applied") or [])
        if applied:
            lines.append(f"  Camera device-model fallback: {applied}")
        elif camera.get("slices"):
            lines.append("  Camera device-model fallback: already applied (unchanged)")
        else:
            lines.append("  Camera device-model fallback: no matching target (unchanged)")
    layout = report.get("camera_ui_layout_fix") or {}
    if layout.get("enabled"):
        applied = ", ".join(layout.get("rules_applied") or [])
        if applied:
            lines.append(f"  Camera UI layout fix: {applied}")
        elif layout.get("slices"):
            lines.append("  Camera UI layout fix: already applied (unchanged)")
        else:
            lines.append("  Camera UI layout fix: no matching target (unchanged)")
    tap_mask = report.get("camera_tap_mask_dimension_fix") or {}
    if tap_mask.get("enabled"):
        applied = ", ".join(tap_mask.get("rules_applied") or [])
        if applied:
            lines.append(f"  Camera tap-mask dimension fix: {applied}")
        elif tap_mask.get("slices"):
            lines.append("  Camera tap-mask dimension fix: already applied (unchanged)")
        else:
            lines.append("  Camera tap-mask dimension fix: no matching target (unchanged)")
    changes = report["changes"]
    total_plist_changes = sum(len(b["info_plist"]["changes"]) for b in changes["bundles"])
    lines.append(
        f"  Changes: {total_plist_changes} Info.plist key change(s), {len(changes['files_added'])} file(s) added, "
        f"{len(changes['files_modified'])} file(s) modified"
    )
    sig = report.get("signing")
    if sig and sig.get("applied"):
        mode = " (ad-hoc; NOT installable on a stock device)" if sig.get("adhoc") else ""
        lines.append(f"  Signing: {sig['tool']}{mode}")
    else:
        lines.append("  Signing: NOT SIGNED")
    if out.get("unsigned"):
        lines.append("  Installed on a stock iPhone? NO — the output is unsigned. Sign it with an Apple-issued")
        lines.append("  certificate and a matching provisioning profile before installing (see docs/signing.md).")
    else:
        lines.append("  Installed on a stock iPhone? NOT VERIFIED — certificate trust, profile validity and")
        lines.append("  device matching must be confirmed with Apple/signing tooling on the target device.")
    lines.append(f"  Validation: {'passed' if report['validation'].get('valid') else ('structure OK; signature pending' if report['validation'].get('structure_valid') else 'FAILED')}")
    if report["warnings"]:
        lines.append("Warnings:")
        for w in report["warnings"]:
            lines.append(f"  - {w}")
    return "\n".join(lines) + "\n"
