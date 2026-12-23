# Usage guide

This guide covers installation on Fedora, profile configuration, every CLI command, JSON output,
validation states, signing workflows and troubleshooting. For a short overview see the
[README](../README.md).

> **Read this first:** an unsigned or ad-hoc signed IPA produced by this tool is **not
> installable on a stock, non-jailbroken iPhone**. Installing requires signing with your own
> Apple-issued certificate and a provisioning profile that matches the app and target device(s),
> and even then this tool cannot verify Apple's trust evaluation or guarantee that the app works
> on an older iOS version. See [signing.md](signing.md) and [limitations.md](limitations.md).

## 1. Installation on Fedora

### Runtime requirements

- Fedora Linux (other modern Linux distributions work too)
- Python **3.12 or newer** with `venv` and `pip`
- Git (only to clone the repository)
- No third-party Python packages are needed at runtime

```bash
sudo dnf install python3 python3-pip git

git clone https://github.com/MeterCraft/ios-compatibility-patcher.git
cd ios-compatibility-patcher

python3 -m venv .venv
.venv/bin/pip install -e .

# Verify the installation
.venv/bin/iospatcher doctor
```

If you prefer not to activate the virtual environment, either call `.venv/bin/iospatcher`
explicitly or install a wrapper/symlink in a directory on your `PATH`.

### Development / test requirements

```bash
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest
```

The optional `rcodesign` integration tests run only when `IOSPATCHER_RCODESIGN` points at an
`rcodesign` binary or `rcodesign` is in `PATH`:

```bash
IOSPATCHER_RCODESIGN=/path/to/rcodesign .venv/bin/python -m pytest
```

The optional real-`zsign` integration tests run when `zsign` is in `PATH` or
`IOSPATCHER_ZSIGN` points at a `zsign` binary, and `openssl` is installed (they generate a
throwaway self-signed CA/leaf p12 and CMS-wrapped test profile; no real credentials needed):

```bash
IOSPATCHER_ZSIGN=/path/to/zsign .venv/bin/python -m pytest
```

Installing `zsign` 1.1.3 on Linux x86-64 (pinned release, checksum verified):

```bash
curl -fL -o /tmp/zsign.tar.gz \
  https://github.com/zhlynn/zsign/releases/download/v1.1.3/zsign-linux-x86_64.tar.gz
echo "e384af9432a86d72262436f6df32c39d4193a31fcde5349f1ac6c3c293c8b8b2  /tmp/zsign.tar.gz" | sha256sum -c -
mkdir -p ~/.local/bin && tar -xzf /tmp/zsign.tar.gz -C ~/.local/bin && chmod +x ~/.local/bin/zsign
~/.local/bin/zsign -v
```

If `~/.local/bin` is not on `PATH`, set `signing.binary` to the full path or ensure your
`PATH` includes it (`iospatcher doctor` prints the path it finds).

### Rebuilding the runtime dylib (optional)

The prebuilt `src/iospatcher/resources/libIOSCompat.dylib` is included in the repository and
installed as package data. To rebuild it on Fedora without an Apple SDK you need `zig` (used as
the cross-compiling clang frontend) and `ld64.lld` from LLVM's `lld` package:

```bash
sudo dnf install gcc lld
python3 -m pip install --user ziglang

# Locate the zig executable shipped by the Python package
ZIG="$(python3 -c 'import ziglang, pathlib; print(pathlib.Path(ziglang.__file__).parent / "zig")')"

# Fedora's lld package provides ld64.lld somewhere under /usr/lib64/llvm*/bin
LD64_LLD="$(command -v ld64.lld || find /usr -name 'ld64.lld' -type f 2>/dev/null | head -n1)"
echo "$LD64_LLD"

ZIG="$ZIG" LD64_LLD="$LD64_LLD" bash scripts/build_runtime.sh
```

If `ld64.lld` cannot find its shared libraries, pass
`LD64_LIBDIR=/usr/lib64/llvm<version>/lib` (or wherever `libLLVM*.so` lives). Other environment
variables understood by `scripts/build_runtime.sh` are `OUT` (output path), `MIN_OS` (default
`12.0`) and `SDK_VERSION` (default `17.0`). Object files are compiled into a temporary build
directory; rebuilding with a different linker version can change the embedded `LC_UUID` and
object-path metadata, so always record the SHA-256 of a redistributed dylib.

Host-side unit tests for the runtime's portable C logic need only `gcc`:

```bash
gcc -std=c99 -Wall -Wextra -Werror -I runtime/src \
    runtime/tests/test_compat_logic.c runtime/src/compat_logic.c \
    -o /tmp/test_compat_logic
/tmp/test_compat_logic
```

## 2. Configuration profile

`iospatcher` uses one global JSON profile. The default path is:

- `$XDG_CONFIG_HOME/iospatcher/profile.json`, or
- `~/.config/iospatcher/profile.json` when `XDG_CONFIG_HOME` is unset.

If the file does not exist at the default path, **built-in defaults** are used (equivalent to
the minimal profile below). If you pass `--config PATH` explicitly, that file must exist.
Invalid profiles are rejected with a list of errors; nothing silently falls back to defaults.

### Commands

```bash
iospatcher config init                 # create the example profile at the default path
iospatcher config init --force         # overwrite an existing profile
iospatcher config edit                 # create if missing, then open in $VISUAL / $EDITOR
iospatcher config show                 # effective profile (secrets masked)
iospatcher config show --json          # includes source, path, exists, warnings
iospatcher config validate             # validate default profile (or built-in defaults)
iospatcher config validate -c my.json  # validate an explicit file
```

`config init` writes the same structure as `config/profile.example.json`:

```json
{
  "device": {
    "model": "iPhone15,2",
    "machine": "D73AP",
    "name": "iPhone 14 Pro"
  },
  "ios": {
    "version": "17.0",
    "minimumVersion": "15.0",
    "build": "21A329"
  },
  "patches": {
    "minimumOSVersion": true,
    "injectCompatibilityLayer": true,
    "spoofDeviceInformation": true,
    "spoofSystemVersion": true,
    "injectIntoExtensions": false,
    "relaxRequiredDeviceCapabilities": false,
    "removeSupportedDevices": false,
    "swiftABICompatibility": false,
    "bypassDeviceSupportGate": false,
    "cameraDeviceModelFallback": false,
    "cameraUILayoutFix": false,
    "cameraTapMaskDimensionFix": false
  },
  "signing": {
    "tool": "none",
    "binary": null,
    "p12": null,
    "passwordEnv": "IOSPATCHER_P12_PASSWORD",
    "provisioningProfile": null,
    "entitlements": null,
    "teamName": null,
    "timestampUrl": null,
    "command": []
  }
}
```

### Schema reference

| Key | Required | Meaning / constraints |
| --- | --- | --- |
| `device.model` | yes | Product identifier reported to apps, e.g. `iPhone15,2`, `iPad13,4`. Pattern: letters/digits, digits, `,`, digits. |
| `device.machine` | yes | Board/target identifier, e.g. `D73AP`. Pattern: alphanumeric ending in `AP`/`ap`. |
| `device.name` | yes | Device name returned by `-[UIDevice name]`; non-empty, max 64 printable characters. |
| `ios.version` | yes | iOS version the runtime layer reports, e.g. `17.0`. 1–3 numeric components. |
| `ios.minimumVersion` | yes | Value written to `MinimumOSVersion`, e.g. `15.0`. 1–3 numeric components. |
| `ios.build` | no | Optional build number, e.g. `21A329`. Pattern `[0-9]{1,2}[A-Z][0-9]{1,5}[a-z]?`. |
| `ios.kernelVersion` | no | Optional kernel release, e.g. `23.0.0`. Pattern `digits.digits.digits`. |
| `patches.minimumOSVersion` | yes | Patch `MinimumOSVersion` in the main app, iOS extensions and app clips. |
| `patches.injectCompatibilityLayer` | yes | Install `Frameworks/libIOSCompat.dylib`, config plist and `LC_LOAD_DYLIB`. |
| `patches.spoofDeviceInformation` | yes | Enable runtime device model/name hooks. |
| `patches.spoofSystemVersion` | yes | Enable runtime OS version hooks. |
| `patches.injectIntoExtensions` | no (default `false`) | Also inject the runtime into iOS app extensions and app clips. |
| `patches.relaxRequiredDeviceCapabilities` | no (default `false`) | Remove `UIRequiredDeviceCapabilities` from patched iOS `Info.plist` files. |
| `patches.removeSupportedDevices` | no (default `false`) | Remove `UISupportedDevices`. |
| `patches.swiftABICompatibility` | no (default `false`) | Apply built-in, narrowly scoped Swift ABI compatibility rewrites to the main executable (currently the TipKit `popoverTip` optional-`arrowEdge` overload; arm64/arm64e `MH_EXECUTE` with chained fixups only; fails closed). |
| `patches.bypassDeviceSupportGate` | no (default `false`) | Bypass the known Project Indigo/Bonsai app-level device-support gate (`LensSpecObjc.isDeviceSupported`) in the main executable by replacing the exact verified 68-byte arm64/arm64e function prologue with `mov w0,#1; ret`; fails closed on symbol/body mismatch and leaves unrelated binaries unchanged. Does not add hardware support. |
| `patches.cameraDeviceModelFallback` | no (default `false`) | Replace `nextcam::apple::deviceModel()` entry in the main executable with `mov w0,#101; ret` (`DEVICE_MODEL_IPHONE_12_PRO`) after verifying the exact known 124-byte body, leaving the rest of the app's view of the device unchanged. Fails closed on mismatch. Does not add XR calibration data or hardware support. |
| `patches.cameraUILayoutFix` | no (default `false`) | Keep Project Indigo/Bonsai's phone-branch full-width viewfinder geometry in `CameraView.body` (verified as an exact guard, left unchanged); change `CameraUIView.bottomPanelHeight`'s `-64.0` reserve to `-7.0` so the bottom panel stays 140 pt; and change three verified arm64 row-height instruction sites in `CameraUIView.bottomPane` to `nop`, selecting the 63/77 pt row heights instead of equal 41.5 pt rows. On a 375x667 pt SE the 140 pt panel overlays the lower 57 pt of the 375x500 pt preview, leaving a full-width 375x443 pt visible image. Requires the phone-geometry guard and all four rewrite-site 40-byte context fingerprints to match exactly (original, or all four already patched with the guard original) in a main arm64/arm64e `MH_EXECUTE` slice; refuses the earlier iPad-geometry layout, partial/mismatched contexts and leaves unrelated binaries unchanged. HUD/phone tool buttons and camera capture/development code are untouched. |
| `patches.cameraTapMaskDimensionFix` | no (default `false`) | Fix Project Indigo/Bonsai's GPU AE tap-weight-mask crash: in `AeGpuBackend::updateTapWeightMask` the four arm64 instructions computing `tap_weight_mask` dimensions as `ae_zsl_frame.width / 4` and `height / 4` are rewritten to `(width + 4) >> 2` and `(height + 4) >> 2`, so a degenerate 1x1 startup frame yields a valid 1x1 Metal texture descriptor instead of a 0x0 abort. Located by a unique 40-byte context fingerprint in a main arm64/arm64e `MH_EXECUTE` slice; fails closed on partial, mismatched or duplicate contexts and leaves unrelated binaries unchanged. Normal frames keep essentially the same mask; camera capture, photo development and non-tap AE code are untouched. On-device verified on an iPhone SE (3rd generation) on stock iOS 26.7.1: tap-to-focus works, nothing crashes anymore, and capture/development still work. |
| `signing.tool` | no (default `none`) | `none`, `rcodesign`, `zsign` or `command`. |
| `signing.binary` | no | Explicit path or name for `rcodesign` / `zsign`; otherwise `PATH` is searched. |
| `signing.p12` | for `zsign` | PKCS#12 certificate file. Optional for `rcodesign` (omit for ad-hoc signing). |
| `signing.password` | no | Plain-text password. Prefer `passwordEnv`; using this prints a warning. |
| `signing.passwordEnv` | no | Name of an environment variable holding the p12 password. |
| `signing.provisioningProfile` | for `zsign` | `.mobileprovision` file. For `rcodesign` it is copied into the app as `embedded.mobileprovision`. |
| `signing.entitlements` | no | Entitlements XML plist passed to `rcodesign`/`zsign`/`{entitlements}`. |
| `signing.teamName` | no | Passed to `rcodesign` as `--team-name`. |
| `signing.timestampUrl` | no | Passed to `rcodesign` as `--timestamp-url`. |
| `signing.command` | for `command` | Non-empty argv list; must contain `{input}` and `{output}`. |

Profile notes:

- `patches` requires the four core keys; optional patch keys default to `false`.
- `signing` is optional and defaults to `tool: "none"`. Unknown keys anywhere are errors.
- Validation warnings (not errors) are emitted when, for example, `minimumVersion` is newer
  than the spoofed `ios.version`, `password` is used without `passwordEnv`, both spoof flags
  are false while injection is enabled, or spoofing is enabled without injection.
- The password is read from `passwordEnv` first, falling back to `password` only if the
  environment variable is unset and `password` is non-null. If neither is available when a
  signer needs it, the run fails before modifying anything.
- `config show` masks the password (`"***"`) and JSON reports never include it.
- `rcodesign` without `signing.p12` performs **ad-hoc** signing, which is not installable on a
  stock device.

## 3. Inspecting an IPA

```bash
iospatcher inspect game.ipa
iospatcher inspect game.ipa --json
iospatcher inspect game.ipa --no-crc
```

`inspect` verifies the ZIP archive (unless `--no-crc`), reads all app/extension/app-clip/watch
bundles, parses Mach-O binaries, and reports:

- app metadata (`CFBundleIdentifier`, version, build, platform, `MinimumOSVersion`,
  `UIRequiredDeviceCapabilities`, `UISupportedDevices`, `UIDeviceFamily`),
- binaries with role (`main`, `extension`, `appclip`, `framework`, `watch-app`,
  `watch-extension`, ...), architecture slices, platform/minos/sdk, encryption flag, header
  padding, loaded dylibs,
- offline code-signature summary per binary (presence, CodeDirectory identifiers, hash types,
  page-hash verification, entitlements, CMS presence) and resource-seal (`CodeResources`)
  status,
- compatibility layer wiring: dylib present, config plists found, whether each executable
  links the dylib and whether the config parses and validates,
- embedded provisioning profile summary (names, UUID, team ID, application identifier,
  expiration, `ProvisionedDevices` count, `ProvisionsAllDevices`), or a warning if it cannot
  be parsed,
- warnings and errors.

Exit code is `1` only when inspection itself reports errors (for example unreadable archive,
missing main bundle pieces, non-iOS main bundle, unparseable main executable or an invalid
compatibility config), otherwise `0`.

## 4. Patching an IPA

```bash
iospatcher patch input.ipa --output patched.ipa
iospatcher patch input.ipa -o patched.ipa --config my-profile.json
iospatcher patch input.ipa -o patched.ipa --json --report report.json
iospatcher patch input.ipa -o patched.ipa --sign
iospatcher patch input.ipa -o patched.ipa --no-sign
iospatcher patch input.ipa -o patched.ipa --runtime-logging
iospatcher patch input.ipa -o patched.ipa --dylib ./custom-libIOSCompat.dylib
iospatcher patch input.ipa -o patched.ipa --force
```

| Option | Description |
| --- | --- |
| `-o, --output PATH` | Required output. Must not be the same file as the input (checked by path and inode). Existing outputs are refused unless `--force`. |
| `-c, --config PATH` | Profile path (default: XDG path; built-in defaults if the default path does not exist). |
| `--sign` / `--no-sign` | Override whether the configured signer runs. `--sign` with `signing.tool: "none"` is an error. |
| `-f, --force` | Atomically replace an existing output file. |
| `--dylib PATH` | Replace the bundled runtime dylib with a custom one. It must contain an arm64/arm64e 64-bit `MH_DYLIB` slice. |
| `--report PATH` | Also write the full JSON report atomically to this path. |
| `--keep-unsigned` | If the external signer fails, preserve the unsigned patched IPA as `<output-stem>.unsigned.ipa` (for `out.ipa` → `out.unsigned.ipa`). |
| `--runtime-logging` | Sets `Logging = true` in `IOSCompatConfig.plist`. The dylib then writes `[IOSCompat]` lines to stderr on the device (visible via Console/devicectl). |
| `--json` | Print a JSON report to stdout. Implies quiet progress; warnings/errors still go to stderr. |
| `-v` / `-vv` | More detail on stderr (`-vv` also prints a traceback for expected errors). |
| `-q` | Suppress progress messages (warnings still printed to stderr). |

### What the patch does

1. **Path and signer checks** happen first, before any archive work. The output must not be the
   input, and if signing is enabled the signer and its files are validated up front.
2. **Archive verification and safe extraction** into a private temporary directory next to the
   output. The ZIP must be readable, non-empty, free of duplicate names, path traversal, absolute
   paths, backslashes, symlinks, device entries and encrypted ZIP entries. CRC integrity is
   verified.
3. **Bundle discovery** requires `Payload/` with exactly one top-level `.app`. The main bundle
   must be iOS (`iPhoneOS`/`iOS` platform) and must have a parseable, unencrypted main executable.
   FairPlay-encrypted binaries (`cryptid != 0`) are rejected with an error. WatchOS bundles are
   discovered and inspected but never patched.
4. **Info.plist patching** applies only to the main app and (iOS) extensions/app clips:
   - `MinimumOSVersion` is set to `ios.minimumVersion`.
   - `UIRequiredDeviceCapabilities` is removed if `relaxRequiredDeviceCapabilities` is true.
   - `UISupportedDevices` is removed if `removeSupportedDevices` is true.
   The plist format (binary or XML) is preserved, all unrelated keys are left byte-for-byte
   semantically intact, and the result is re-parsed and compared after patching. Mach-O
   `LC_BUILD_VERSION` minos is deliberately **not** modified; if a binary's minos is newer than
   the new `MinimumOSVersion`, a warning explains the risk.
5. **Optional Swift ABI compatibility rewrites** (only when `swiftABICompatibility` is true):
   the main executable is scanned for the built-in known-rule symbols. For the TipKit
   `popoverTip` rule, both chained-fixups import names are shortened in place to the
   iOS 18.0–18.3 non-optional `arrowEdge` overload, and each direct call site whose `w1`
   argument is the optional-`nil` raw value `4` is rewritten to `0` (`.top`); explicit edge
   values are left unchanged. The rewrite is all-or-nothing per binary: ambiguous call sites,
   missing stubs/bind slots, a partial function/descriptor pair, an unexpected library or a
   binary without `LC_DYLD_CHAINED_FIXUPS` cause the patch to fail instead of guessing. The
   input is never modified, and a binary that imports none of the known new symbols is left
   byte-identical. It mixes no metadata-only magic: a missing API on the target OS still
   fails unless a known rule covers it.
6. **Optional device support gate bypass** (only when `bypassDeviceSupportGate` is true):
   the main executable is scanned for the known Project Indigo/Bonsai Swift symbol
   `LensSpecObjc.isDeviceSupported`. In each arm64/arm64e `MH_EXECUTE` slice that contains the
   symbol, `LC_SYMTAB` must resolve it to one unambiguous executable address, no branch outside
   the function may enter its interior, and the 68-byte function body must exactly match the
   verified original (or already have the exact 8-byte patched prefix followed by the untouched
   remainder). The first 8 bytes are replaced with `mov w0,#1; ret`; no other bytes change.
   Both callers found in Bonsai (the launch flow and `CameraAppView.body`) then take the
   supported-device path. A binary without the symbol name is left byte-identical; a binary
   containing the symbol name but with missing/mismatched symbol-table data or function bytes is
   refused (no partial patch). This only bypasses an app-level eligibility check: it does not
   spoof a supported device model, add embedded camera/lens specifications, or make unsupported
   camera hardware work. Re-patching an already-bypassed binary is reported as
   `already-patched` with no byte changes.
7. **Optional camera device-model fallback** (only when `cameraDeviceModelFallback` is true):
   the main executable's `nextcam::apple::deviceModel()` function must resolve via `LC_SYMTAB`
   and match the exact verified 124-byte body (or already carry the exact patched entry plus
   untouched remainder); its first 8 bytes are replaced with `mov w0,#101; ret`. Unrelated
   binaries are left unchanged and mismatches are refused.
8. **Optional camera UI layout fix** (only when `cameraUILayoutFix` is true): each arm64/arm64e
   `MH_EXECUTE` slice containing the known Project Indigo/Bonsai camera layout code must match
   the phone-geometry guard and all four unique 40-byte rewrite contexts (all original, or all
   four already patched with the guard original). The `bottomPanelHeight` reserve is changed
   from `-64.0` to `-7.0` and the three row-height selections are replaced in place with `nop`,
   while the phone viewfinder geometry stays untouched. Partial, duplicated, missing or earlier
   iPad-geometry contexts fail closed; unrelated binaries are left unchanged.
9. **Optional camera tap-mask dimension fix** (only when `cameraTapMaskDimensionFix` is true):
   each arm64/arm64e `MH_EXECUTE` slice containing the known `updateTapWeightMask` context must
   match the exact unique 40-byte fingerprint (all original, or already carrying the exact patched
   context). The four instructions computing the `tap_weight_mask` width and height from the ZSL
   frame extents are changed to `add x8, x21, #4; lsr x4, x8, #2` and
   `add x8, x22, #4; lsr x5, x8, #2`, clamping the derived mask dimensions to at least 1. Partial,
   mismatched or duplicate contexts fail closed; unrelated binaries are left unchanged.
10. **Runtime injection** (when `injectCompatibilityLayer` and at least one spoof flag are true):
   - `Payload/<App>.app/Frameworks/libIOSCompat.dylib` is added (executable mode `0755`).
   - `Payload/<App>.app/IOSCompatConfig.plist` is written (binary plist, mode `0644`).
   - An `LC_LOAD_DYLIB` is added to the main executable with load path
     `@executable_path/Frameworks/libIOSCompat.dylib`.
   - If `injectIntoExtensions` is true, iOS extensions and app clips get their own
     `IOSCompatConfig.plist` and `LC_LOAD_DYLIB` using a `@loader_path`-relative path to the
     main app's `Frameworks/libIOSCompat.dylib`; otherwise a warning lists the bundles that were
     not injected.
   - Existing `Frameworks/libIOSCompat.dylib` with different bytes is refused rather than
     overwritten. Injection is idempotent: re-patching an already-patched IPA keeps the
     existing load command and identical config/dylib.
11. **Optional external signing** (see [signing.md](signing.md)). If signing is not requested,
    the output is written unsigned.
12. **Deterministic repacking** preserves original ZIP entry order and metadata (timestamps,
    compression method, attributes, creator system) for existing entries; new entries get a
    fixed timestamp (`SOURCE_DATE_EPOCH` if set, otherwise 1980-01-01 00:00:00) and fixed
    permissions; the archive comment is preserved. Existing entries are written in their
    original order with their original metadata (the compressed bytes are regenerated by the
    same deterministic zlib writer, so two runs with the same Python/zlib version produce
    identical IPAs).
13. **Post-patch validation** runs the same checks as `iospatcher validate`. For unsigned
    output, structural errors fail the run and are removed; stale signatures from previously
    signed inputs are reported as warnings. For signed output, any validation error removes the
    output.
14. **Input immutability check**: the input SHA-256 is computed before and after; a mismatch
    fails the run and removes the output. The final output is published atomically
    (`temp file` in the destination directory + `os.replace`), so failures never leave a partial
    output file.

### JSON report structure (`patch`)

Top-level keys:

- `tool`: `{name, version}`
- `operation`: `"patch"`
- `timestamp`: UTC ISO timestamp of report creation (the output IPA itself is deterministic)
- `input`: `{path, size, sha256, entries, ...}` (archive summary)
- `output`: `{path, size, sha256, unsigned, signing, signature_state, installable_on_stock_device}`
  — `installable_on_stock_device` is always `null`.
- `config`: `{path, source, exists, warnings}`
- `effective_profile`: full effective profile with secrets masked
- `runtime`: `{injection_enabled, dylib_origin, dylib_sha256, dylib_archs, main_load_path,
  config_plist_name, injected_executables}`
- `swift_abi_compatibility`: `{enabled, changed, rules_applied, slices}`. When disabled this
  is `{enabled: false, changed: false, rules_applied: [], slices: []}`. When enabled each
  changed slice lists the matched rule, renamed imports and call-site actions
  (`edge-nil-to-top` or `explicit-edge`); an enabled no-op reports `changed: false`
- `device_support_gate_bypass`: `{enabled, changed, rules_applied, slices}`. When disabled
  this is `{enabled: false, changed: false, rules_applied: [], slices: []}`. When enabled each
  matching slice reports the rule, symbol, resolved address and status (`patched` or
  `already-patched`); an enabled no-op (symbol absent) reports `changed: false` and empty
  `slices`
- `camera_device_model_fallback`: `{enabled, changed, rules_applied, slices}` with the
  matched rule, symbol, address, model enum/name and status per slice (`enabled: false` when
  disabled; no-op `changed: false` and empty `slices` when the symbol is absent)
- `camera_ui_layout_fix`: `{enabled, changed, rules_applied, slices}` with the four rewrite
  layout sites (`site`, `address`, `status`, original/patched instruction bytes) per slice
  (`enabled: false` when disabled; no-op `changed: false` and empty `slices` when no known
  context fingerprint is present)
- `camera_tap_mask_dimension_fix`: `{enabled, changed, rules_applied, slices}` with the matched
  rule, site, address and status per slice (`enabled: false` when disabled; no-op `changed: false`
  and empty `slices` when no known context fingerprint is present)
- `changes`: `{bundles: [...], files_added: [...], files_modified: [...], repack: {...}}`
  where each bundle entry records kind, platform, Info.plist changes,
  `runtime_config_installed` and `loaded_into_executable` slice results. A main executable
  changed by a Swift ABI rewrite or the device-support gate bypass is also listed in
  `files_modified`
- `signing`: `null` or `{tool, applied, adhoc, messages, details}`
- `unsigned_backup`: path of preserved unsigned IPA or `null`
- `validation`: full validation report (see below)
- `warnings`, `errors` (empty on success), `log` (the collected log lines), `ok: true`

### Failure behaviour

- Any expected failure (`PatcherError` subclasses) prints `error: ...` to stderr and exits `1`.
- If an output had already been published when a later step fails, it is deleted.
- If external signing fails and `--keep-unsigned` was given, the unsigned patched IPA is
  preserved at `<output-stem>.unsigned.ipa` (refused if that would overwrite the input or
  output) and the error message says so.
- An incomplete or unsafe archive, an unsupported architecture, an encrypted binary, a
  malformed plist, insufficient Mach-O header padding, or an incompatible existing dylib are all
  reported as errors rather than producing a broken IPA.

## 5. Validating an IPA

```bash
iospatcher validate game-patched.ipa
iospatcher validate game-patched.ipa --json
iospatcher validate game-patched.ipa --no-crc
```

Validation deliberately separates two concepts:

- **Structural validity** (`structure_valid`): archive integrity, IPA layout, bundle and
  `Info.plist` sanity, parseable Mach-Os, no FairPlay encryption in patched roles, valid
  compatibility-layer wiring (config parses, executable links the dylib, injected dylib
  present when a config is present), valid runtime config values.
- **Signature validity** (offline): embedded `LC_CODE_SIGNATURE` parsing, CodeDirectory
  constants/identifiers, code-page hash verification, entitlements plist extraction (XML
  plist blob), CMS blob presence, and `CodeResources` sealing of files (including
  nested-code cdhash legacy entries and `files2` SHA-256 hashes). The CMS signature bytes
  themselves are **not** parsed or cryptographically verified; a non-empty CMS blob only
  changes the reported state from `ad-hoc` to `cms-self-consistent` when all offline hash
  checks pass.

Output fields include:

| Field | Meaning |
| --- | --- |
| `valid` | True only if there are no errors of any kind. Exit code is 0 only when true. |
| `structure_valid` | True if there are no structural errors (signature staleness is ignored). |
| `errors` | All errors (structural + signature). |
| `signature_errors` | Signature-specific errors (subset of `errors`). |
| `signature_pending` | True for a structurally valid IPA whose existing signature is stale/invalid or missing resources seal — the typical state of an unsigned patched copy of a previously signed IPA. |
| `signature` | Summary object `{state, valid, entitlements}` where `state` is one of `unsigned`, `ad-hoc`, `cms-self-consistent`, `stale-or-invalid`, `malformed`. |
| `signature_status` | String form: `unsigned`, `ad-hoc`, `cms-self-consistent`, `invalid`, `unknown`. |
| `resource_seal` | Status of `_CodeSignature/CodeResources` checks for the main bundle. |
| `provisioning_profile` | Parsed `embedded.mobileprovision` summary or `null`. |
| `installable_on_stock_device` | Always `null` ("not determined"). |
| `installable_note` | Explanation that installability depends on Apple trust evaluation, certificate, provisioning profile and device. |
| `sha256`, `size` | Hash and size of the validated file. |
| `binaries`, `bundles`, `warnings`, `notes` | Supporting details. |

Human-readable `format_validation` prints one of:

- `Validation: PASSED`
- `Validation: SIGNATURE PENDING` (structure OK, re-sign before installing)
- `Validation: FAILED`

Important caveats:

- Offline verification cannot check Apple's signature trust, certificate chain/expiry/revocation,
  provisioning-profile/device matching, App Store server checks or installation results.
  `cms-self-consistent` only means a non-empty CMS blob is present and the offline
  CodeDirectory/CodeResources hash checks passed. The CMS signature, certificate chain and
  provisioning profile signature are **not** validated — it does **not** mean Apple or iOS
  will accept the signature. A revoked or expired certificate still validates as
  `cms-self-consistent`.
- Profile consistency checks are warning-only: an expired embedded profile, an
  `application-identifier` that does not match the app bundle identifier (wildcard `*` suffixes
  are handled), or a team-ID mismatch between profile and main code signature add warnings but
  do not fail validation. Profile signature, certificate-to-profile binding, entitlements and
  UDID/device eligibility are not verified.
- `ad-hoc` is explicitly flagged as NOT installable on a stock device.
- An **unsigned input IPA** (never signed) is structurally valid and its signature state is
  `unsigned`; that is not an error, but a warning says it is not installable until signed.
- If a previously signed IPA is patched without re-signing, the structure is still valid but
  the old signature no longer matches; validation reports `SIGNATURE PENDING` with
  signature errors.

## 6. Signing an existing IPA

```bash
iospatcher sign game-patched.ipa --output game-signed.ipa
iospatcher sign game-patched.ipa -o game-signed.ipa --config sign-profile.json
iospatcher sign game-patched.ipa -o game-signed.ipa --force --json
```

`sign` requires `signing.tool` to be configured (`rcodesign`, `zsign` or `command`), extracts
or copies the input to a private workspace, invokes the external signer, post-validates the
result, and publishes atomically. If post-validation fails, the output is removed. The input
is never modified (hash checked before and after). See [signing.md](signing.md) for tool-specific
configuration, flags and security notes.

## 7. `doctor` and `version`

```bash
iospatcher version
iospatcher version --json          # {"name": "iospatcher", "version": "0.1.0"}
iospatcher doctor
iospatcher doctor --json
```

`doctor` checks:

- Python version (`>= 3.12`)
- the default profile (exists/valid, or built-in defaults if absent)
- the bundled runtime dylib: present, parseable, architectures, install name, minos, SHA-256
- availability of optional external signers `rcodesign` and `zsign` in `PATH`

It exits `1` if any local check fails. External signers missing from `PATH` are informational,
not failures.

## 8. Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (`patch`, `sign`, `inspect` with no errors, `validate` with `valid: true`, `config` success, `doctor` OK, `version`). |
| `1` | Expected error (`PatcherError`), validation failed / signature pending, `inspect` found errors, invalid configuration, `doctor` found issues, or unexpected internal error. |
| `2` | Usage / argparse error (unknown command, missing required argument, no command). |
| `130` | Interrupted (Ctrl-C). |

`--json` modes keep **stdout pure JSON**. Progress, warnings and errors go to stderr (except
that `validate --json` and `inspect --json` include errors in the JSON document itself and
print nothing to stderr). `patch --json` and `sign --json` print warnings to stderr; progress
is suppressed unless you ask for verbosity.

## 9. Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `error: signing tool 'rcodesign' not found in PATH` | Install `rcodesign` and put it on `PATH`, or set `signing.binary` to its absolute path. |
| `error: environment variable 'IOSPATCHER_P12_PASSWORD' is not set` | Export the variable named by `signing.passwordEnv` or put the password in the environment for the run. |
| `error: input IPA ... is FairPlay-encrypted` | The binary has `cryptid != 0` (App Store DRM). Decryption is out of scope; this tool refuses to modify it. |
| `error: main executable ... has no supported slice` | Injection supports arm64/arm64e. Use a build containing an arm64 slice, or disable runtime injection (metadata patch only). |
| `error: insufficient zero-filled header padding` | The Mach-O has no room for another load command; the tool refuses to shift sections. |
| `error: ... already exists with different content` | The IPA already carries a different `Frameworks/libIOSCompat.dylib`. Patch an unpatched copy or remove that file yourself. |
| `warning: ... Mach-O minimum OS ... is newer than the patched MinimumOSVersion` | Expected for newer apps: the binary still targets a newer OS. Lowering the plist key does not backport APIs; test thoroughly on the target device. |
| `error: ... failed post-patch validation and was removed` | Output was invalid (often a signer produced a broken IPA or a corrupted input archive). Check the reported errors; use `--keep-unsigned` to retain the unsigned patched IPA for inspection. |
| `Validation: SIGNATURE PENDING` | The file's structure is fine but its signature is stale/missing (e.g. unsigned patch of a signed IPA). Re-sign with `iospatcher sign` or configure signing. |
| `config show` shows `"password": "***"` | Intentional masking; the real value is not printed. |

For deeper diagnostics, run `patch -vv` or inspect the JSON report (`--report report.json`),
which records the config source, effective profile, changes and validation result.
