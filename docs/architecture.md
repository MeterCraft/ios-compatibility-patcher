# Architecture

`iospatcher` is a single Python package (`src/iospatcher`) with no runtime third-party
dependencies, plus a small C runtime layer (`runtime/`) shipped as a prebuilt arm64 dylib.
The design goals are: never corrupt or silently modify input, produce no output on failure,
keep every dangerous transformation explicit and validated, and make offline verification
distinguishable from real installability.

## Module map

| Module | Responsibility |
| --- | --- |
| `src/iospatcher/__init__.py` | Package name/version constants. |
| `src/iospatcher/__main__.py` | `python -m iospatcher` entry point. |
| `src/iospatcher/cli.py` | `argparse` CLI (`patch`, `sign`, `inspect`, `validate`, `config`, `doctor`, `version`), output routing, exit codes, error formatting. |
| `src/iospatcher/config.py` | Strict JSON profile schema, defaults, loading (XDG default with built-in fallback, explicit paths must exist), validation, `init`/`edit`, password resolution, tool lookup. |
| `src/iospatcher/errors.py` | `PatcherError` hierarchy (`ConfigError`, `IpaFormatError`, `PlistError`, `UnsafeArchiveError`, `MachOError`, `UnsupportedBinaryError`, `EncryptedBinaryError`, `SigningError`, `ValidationError`). |
| `src/iospatcher/util.py` | Version parsing/formatting, packed-version decoding, SHA-256 helpers, human-readable sizes. |
| `src/iospatcher/plistutil.py` | Format-preserving plist load/patch (`MinimumOSVersion`, optional capability/device keys), re-parse and change reporting. |
| `src/iospatcher/ipa.py` | Safe ZIP wrapper (`IpaArchive`): entry-name validation, duplicate/encryption/symlink/device rejection, CRC check, safe extraction. Bundle discovery (main, extension, app clip, watch, frameworks). Deterministic repack preserving entry order/metadata. |
| `src/iospatcher/macho.py` | Mach-O/fat parser (`parse_macho`, slices, load commands, segments/sections, dylib refs, build versions, encryption, header padding), `add_load_dylib` injection into padding, `ensure_not_encrypted`. |
| `src/iospatcher/codesign.py` | Offline embedded-signature parser: `SuperBlob`, `CodeDirectory`, page-hash verification, entitlements extraction, CMS presence summary, `CodeResources` seal verification. |
| `src/iospatcher/inspector.py` | Workspace inspection (`inspect_workspace`) and IPA inspection (`inspect_ipa`): bundles, binaries, signatures, resource seal, compatibility wiring, provisioning profile summary, warnings/errors, human formatting. |
| `src/iospatcher/validation.py` | `validate_ipa`: structural vs signature error separation, signature state/status, installability note, human formatting. |
| `src/iospatcher/runtime.py` | Runtime config keys, `build_runtime_config`, `build_runtime_config_plist`, `validate_runtime_config`, dylib load paths (`dylib_load_path_for`), bundled/override dylib loading (`prebuilt_dylib_bytes`). |
| `src/iospatcher/signer.py` | External signing adapters: decision logic, preflight, `rcodesign` (bundle then repack), `zsign`, custom `command`; secret redaction. |
| `src/iospatcher/swiftcompat.py` | Opt-in, narrowly scoped Swift ABI compatibility rewrites for arm64/arm64e `MH_EXECUTE` binaries with `LC_DYLD_CHAINED_FIXUPS` (currently the TipKit `popoverTip` optional-`arrowEdge` overload): chained-fixups import rename, `__stubs`/bind-slot lookup, direct call-site analysis and `w1` setup patching; fails closed on unsupported/ambiguous inputs. |
| `src/iospatcher/devicegate.py` | Opt-in, narrowly scoped bypass for Project Indigo/Bonsai's app-level `LensSpecObjc.isDeviceSupported` gate: resolves the exact Swift symbol via `LC_SYMTAB`, verifies the exact 68-byte arm64/arm64e `MH_EXECUTE` function body and absence of external branches into its interior, then replaces the 8-byte entry with `mov w0,#1; ret`; fails closed on mismatches and leaves unrelated binaries unchanged. |
| `src/iospatcher/camerafallback.py` | Opt-in, narrowly scoped Indigo/Bonsai camera device-model fallback: verifies the exact 124-byte `nextcam::apple::deviceModel()` body via `LC_SYMTAB`, then replaces the entry with `mov w0,#101; ret`; fails closed on mismatch and leaves unrelated binaries unchanged. |
| `src/iospatcher/camerauilayout.py` | Opt-in, narrowly scoped Indigo/Bonsai compact-screen camera UI layout fix: locates a phone-geometry guard plus four exact arm64 instruction sites by unique 40-byte context fingerprints in a main arm64/arm64e `MH_EXECUTE` slice; requires the guard untouched and all four rewrite sites original (or all already patched), changes `bottomPanelHeight` from `-64.0` to `-7.0` and three row-height selections to `nop` to keep the full-width phone viewfinder with 140 pt panel and 63/77 pt rows; fails closed on partial, mismatched or earlier iPad-geometry contexts and leaves unrelated binaries unchanged. |
| `src/iospatcher/cameratapmask.py` | Opt-in, narrowly scoped Indigo/Bonsai GPU AE tap-mask dimension fix: locates the four arm64 dimension-computation instructions in `AeGpuBackend::updateTapWeightMask` by a unique 40-byte context fingerprint in a main arm64/arm64e `MH_EXECUTE` slice, rewrites `width / 4` and `height / 4` to `(width + 4) >> 2` and `(height + 4) >> 2` so degenerate 1x1 ZSL frames produce a valid 1x1 Metal descriptor instead of a 0x0 abort, verifies idempotence, and fails closed on partial, mismatched or duplicate contexts. |
| `src/iospatcher/patcher.py` | End-to-end orchestration for `patch` and `sign`: path checks, archive extraction, plist patching, optional Swift ABI rewrites, optional device-support gate bypass, optional camera fallbacks/layout fix, injection, signing, repack, post-validation, safety checks, reports. |
| `src/iospatcher/reporter.py` | Progress/verbose/info/warn output to a stream (stderr in the CLI), collected log lines for reports. |

Other directories:

- `config/profile.example.json` — documented example profile.
- `runtime/src/`, `runtime/stubs/`, `runtime/tests/` — C runtime sources, link-time TAPI stubs,
  host unit tests.
- `scripts/build_runtime.sh` — cross-build recipe (zig + ld64.lld).
- `src/iospatcher/resources/libIOSCompat.dylib` — prebuilt arm64 payload, included as package
  data via `pyproject.toml`.
- `tests/` — pytest suite and arm64 Mach-O fixture binaries (`tests/fixtures/bin/`).
- `docs/` — these documents.

## Patch pipeline

```
patch_ipa(input, output, profile, flags)
 ├─ _check_paths: input exists/regular; output != input (samefile + resolved);
 │                refuse existing output without --force
 ├─ signing_requested + preflight_signing (if signing will run)
 ├─ load runtime dylib payload (if injection active): bundled or --dylib override,
 │   must contain an arm64/arm64e 64-bit MH_DYLIB slice and not be encrypted
 ├─ hash input; create private workdir next to output
 ├─ IpaArchive: verify structure, ZIP CRC; extract safely into workdir/root
 ├─ discover_bundles: main app (required, iOS only), extensions, app clips, watch
 │   bundles, frameworks; refuse missing main executable/Info.plist problems
 ├─ parse main executable; refuse FairPlay-encrypted main binary
 │   (injection requires at least one arm64/arm64e slice; otherwise error/warn)
 ├─ Info.plist patching for main + iOS extensions/app clips (not watch):
 │   MinimumOSVersion set; optional key removals; reparse + verify; record changes
 ├─ optional Swift ABI compatibility rewrites (if swiftABICompatibility):
 │   main executable only; known rules; in-place import rename + call-site setup,
 │   fail closed on ambiguous/unsupported binaries, leave unrelated binaries unchanged
 ├─ optional device support gate bypass (if bypassDeviceSupportGate):
 │   main executable only; exact known Indigo/Bonsai Swift symbol via LC_SYMTAB;
 │   verify exact original 68-byte arm64/arm64e function body and branch targets;
 │   replace 8-byte prologue with mov w0,#1; ret; fail closed on mismatch;
 │   leave unrelated binaries byte-identical
 ├─ optional camera device-model fallback (if cameraDeviceModelFallback):
 │   main executable only; exact known nextcam::apple::deviceModel symbol via
 │   LC_SYMTAB; verify exact 124-byte body; replace entry with mov w0,#101; ret
 │   (DEVICE_MODEL_IPHONE_12_PRO); fail closed on mismatch; unrelated binaries unchanged
 ├─ optional camera UI layout fix (if cameraUILayoutFix):
 │   main executable arm64/arm64e MH_EXECUTE only; phone-geometry guard in
 │   CameraView.body must be exact original and is left untouched; locate four
 │   rewrite sites by unique 40-byte context fingerprints; require all four
 │   original or all four already-patched contexts; change bottomPanelHeight
 │   reserve -64.0 -> -7.0 and replace three row-height instructions with nop
 │   (full-width phone viewfinder, 140 pt panel, 63/77 pt rows); refuse partial,
 │   mismatched or earlier iPad-geometry layout; fail closed on mismatch;
 │   unrelated binaries unchanged; HUD and phone tool branches untouched
 ├─ optional camera tap-mask dimension fix (if cameraTapMaskDimensionFix):
 │   main executable arm64/arm64e MH_EXECUTE only; locate the four
 │   updateTapWeightMask dimension-computation instructions by a unique 40-byte
 │   context fingerprint; require the exact original or exact already-patched
 │   context; change width/4 and height/4 to (width+4)>>2 and (height+4)>>2 so
 │   degenerate 1x1 startup ZSL frames yield a valid 1x1 Metal mask descriptor;
 │   refuse partial, mismatched or duplicate contexts; fail closed on mismatch;
 │   unrelated binaries unchanged
 ├─ injection (if injectCompatibilityLayer && (spoofDevice || spoofSystem)):
 │   write Frameworks/libIOSCompat.dylib (refuse different existing file)
 │   write IOSCompatConfig.plist (binary plist) in main and injected nested bundles
 │   add LC_LOAD_DYLIB to main executable and optionally extensions/app clips
 ├─ signing (if requested):
 │   repack unsigned IPA in workdir
 │   rcodesign: sign extracted main app bundle in place, repack to output
 │   zsign/command: sign private unsigned IPA copy, validate temp output, publish
 │   on failure: clean temp; optionally preserve <stem>.unsigned.ipa
 ├─ unsigned: repack to output
 ├─ validate_ipa(output)
 │   signed: any error → remove output, raise ValidationError
 │   unsigned: structural errors → remove output, raise ValidationError;
 │             stale-signature errors → warning only
 ├─ re-hash input; mismatch → remove output, raise PatcherError
 ├─ optionally atomically write JSON report
 └─ always remove workdir; on any exception after publishing, remove output
```

`sign_existing_ipa` follows the same pattern without plist/injection steps: verify archive,
sign via `rcodesign` (extract, sign bundle, repack) or via `zsign`/`command` (copy input to
workdir, sign, validate ZIP, publish), post-validate, check input hash, and remove the output
on failure.

## Safety design

### Input integrity

- The input IPA is opened read-only and never modified. Its SHA-256 is recorded before work
  starts and re-computed before success is reported in both `patch` and `sign`.
- Output must not resolve to the input file (checked with `os.path.samefile` and resolved
  paths). Output paths that are directories are rejected.
- Existing output files are left untouched unless `--force` is given. With `--force`,
  replacement still happens atomically only at the end.

### Archive handling

`IpaArchive` rejects:

- unreadable/truncated/non-ZIP input,
- empty archives and archives without a usable `Payload/<one>.app` layout,
- entries with absolute paths, drive letters, backslashes, NUL bytes, empty or over-long
  names, `.`/`..` components,
- duplicate entry names, encrypted ZIP entries, symbolic links and special device entries,
- entries whose resolved extraction path would escape the workspace,
- CRC failures during integrity verification and extraction.

Extraction creates private directories under a `mkdtemp` directory next to the output (same
filesystem so `os.replace` is atomic and destination permissions are predictable). The
workspace is always removed. Directories are recreated for entries.

### Atomic publication

Every file write to disk during patching uses a temporary file in the destination directory,
`fsync`, optional `chmod`, then `os.replace` (`_atomic_write` in `patcher.py`; repacked IPAs
use the same pattern in `ipa.py`). On failure the temp file is unlinked. If a later step fails
after a final output was published (post-validation error, input hash mismatch), the output is
removed. `--force` does not allow a broken result to overwrite a good previous output.

### Plist patching

`patch_info_plist` edits only the selected keys in the parsed dictionary, detects whether the
source was binary or XML, writes with the same format, re-parses the output, and returns the
list of changes (`set`/`remove` with before/after values). It refuses absurd inputs (non-dict
root, invalid existing values where relevant). All other keys are preserved in value, though
note that plist re-serialisation by `plistlib` does not guarantee byte-identical ordering of
dictionary keys; semantic content is verified after re-parsing.

### Mach-O injection

- Only 64-bit slices with architecture `arm64` or `arm64e` are modified. Other slices in a
  fat binary are left untouched and reported with a warning; if no supported slice exists,
  injection fails. (Slices that already contain the load command are reported as
  `already_present`.)
- The new `LC_LOAD_DYLIB` command (24-byte header + NUL-terminated path, padded to 8 bytes) is
  written into existing zero-filled space between the end of the load commands and the first
  section/segment content. If the padding is too small or contains non-zero bytes, injection
  is refused (`MachOError`). Section and segment offsets are never shifted.
- `LC_LOAD_DYLIB` paths already referencing `libIOSCompat.dylib` are not duplicated. If an
  existing reference uses a different path, it is kept and a warning is emitted.
- FairPlay-encrypted binaries (`LC_ENCRYPTION_INFO`/`_64` with `cryptid != 0`) are refused
  (main executable up front; nested targets before injection). Non-main encrypted binaries are
  reported as warnings in `inspect` and as structural errors in `validate` for the main app,
  extensions and app clips.
- `LC_BUILD_VERSION` / `LC_VERSION_MIN_*` commands are never modified. When a binary's minos
  is newer than the patched `MinimumOSVersion`, a warning explains the risk (dyld failure mode
  is missing symbols/APIs, not a simple minos rejection — see [research.md](research.md)).

### Reproducible repacking

`repack_ipa`:

- walks original entries in their original order, recreates directories with the original
  metadata (`ZIP_STORED`), and writes files with the original `date_time`, `compress_type`,
  `external_attr`, `internal_attr` and `create_system` on fresh `ZipInfo` objects (avoiding
  stale extra fields such as old Zip64 records),
- preserves the archive comment,
- appends new files sorted by name with a fixed timestamp from `SOURCE_DATE_EPOCH` (or
  1980-01-01 00:00:00) and mode-derived `external_attr` with `create_system = 3` (Unix),
- verifies the resulting archive's CRC before atomically publishing it,
- refuses if the workspace is missing an original entry other than explicitly removed paths
  or contains non-regular files.

For a fixed input IPA, profile, dylib bytes, Python version/zlib and signer output, patching
is deterministic; the JSON report's timestamp is metadata and does not affect the IPA. Output
from external signers (`rcodesign`/`zsign`) may embed timestamps or randomized signature
material, which is outside this tool's control.

## Validation model

`validate_ipa` builds an inspection of the IPA and classifies problems:

- **Structural**: archive/read errors, missing or broken main bundle pieces, non-iOS main
  bundle, invalid `MinimumOSVersion`, unparseable main executable, encrypted binaries in
  main/extension/app-clip roles, invalid or mismatched compatibility config, missing
  dylib/load command where config requires it, binary wiring errors.
- **Signature**: missing resources seal for signed bundles, signature staleness, bad code
  pages, CodeResources hash mismatches, malformed nested signatures.

Results:

- `valid` = no errors at all (used for exit code and post-sign validation).
- `structure_valid` = no structural errors (unsigned patched output of a signed IPA is
  structurally valid; `signature_pending` is true when the old signature is stale/missing).
- `signature.state` ∈ `unsigned`, `ad-hoc`, `cms-self-consistent`, `stale-or-invalid`,
  `malformed`; `signature_status` maps to `unsigned`, `ad-hoc`, `cms-self-consistent`,
  `invalid`, `unknown`. `cms-self-consistent` only records that a non-empty CMS blob is
  present and the offline hash checks pass; the CMS signature itself is not verified.
- `installable_on_stock_device` is always `None` with an explanatory note; Apple trust,
  certificate chains, provisioning profile validity/device match and actual installation are
  outside offline verification.

`inspect` gives the raw report: bundles, binaries (per-slice Mach-O details), signatures per
binary, signature summary, resource seal, provisioning profile summary, compatibility layer
details, warnings and errors. `format_inspection` renders a human summary.

## CLI and reporting contract

- Progress/detail/warnings/errors go to **stderr**; machine output and final summaries go to
  **stdout**.
- `--json` on `patch`, `sign`, `inspect`, `validate`, `config show/validate`, `doctor`,
  `version` prints a single JSON document to stdout. `--json` implies quiet progress on
  `patch`/`sign`; warnings and expected errors still go to stderr. `inspect`/`validate --json`
  include errors in the JSON document and print nothing to stdout besides it.
- Exit codes: 0 success; 1 expected/validation/doctor/inspection errors; 2 usage errors; 130
  interrupted. Unexpected exceptions print `error: unexpected failure: ...` (traceback with
  `-v`/`IOSPATCHER_DEBUG`).
- Reports never include the p12 password. `--report` writes the same JSON atomically.

## Testing strategy

- `tests/test_config.py` — schema, defaults, loading/init/edit, password resolution.
- `tests/test_plist.py` — plist format preservation and key patching.
- `tests/test_macho.py` — Mach-O parsing, fat binaries, injection and refusal rules.
- `tests/test_ipa.py` — ZIP safety, bundle discovery, deterministic repack, error cases.
- `tests/test_patch_e2e.py` — end-to-end patching: metadata, injection variants, idempotence,
  warnings for unsupported/encrypted/fat binaries, output guards, runtime config checks.
- `tests/test_validation.py` — inspect/validate behaviour, signed stale/tamper detection, CLI
  validate/inspect JSON and exit codes.
- `tests/test_codesign.py` — offline signature parsing/verification, `rcodesign` integration
  and synthetic `CodeResources` edge cases.
- `tests/test_signer.py` — signer decision matrix, preflight, rcodesign/zsign/command adapters
  (fake scripts), failures/cleanup, `sign` command, optional real-`zsign` integration tests
  (generated self-signed CA/leaf p12 + CMS-wrapped profile, skipped without `zsign`/`openssl`).
- `tests/test_runtime.py` — bundled dylib structure and arm64 iOS properties, config
  generation/validation, load paths.
- `tests/test_cli.py` — CLI commands, exit codes, JSON purity, config edit/init, error paths.
- `tests/test_util.py` — version parsing, hashing, size formatting.
- `runtime/tests/test_compat_logic.c` — host C unit tests (121 checks).
- Fixture binaries `tests/fixtures/bin/FixtureApp` and `FixtureExt` are real minimal arm64
  Mach-O iOS executables used to exercise parsing, injection and signing.

`rcodesign` integration tests are skipped when no `rcodesign` binary is available. Real
`zsign` integration tests are skipped unless `zsign` (or `IOSPATCHER_ZSIGN`) and `openssl` are
available; they generate a throwaway self-signed CA/leaf p12 and CMS-wrapped profile at test
time. Other `zsign` and custom-command tests use fake executables because those tools are not
bundled. The runtime dylib is cross-compiled and statically inspected; one manual load on a
jailbroken iPhone XR (iOS 18.3, unsigned install) exposed a `dlsym` interposition recursion bug
that was fixed with direct `sysctl` syscalls. Broad physical-device execution, especially on
stock iOS, remains untested (see [limitations.md](limitations.md)).
