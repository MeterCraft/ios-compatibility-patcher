# iOS Compatibility Patcher (`iospatcher`)

An open-source Linux command-line tool that adapts iOS IPA archives for older iOS versions
and different iPhone/iPad models by:

1. lowering `MinimumOSVersion` in `Info.plist` files (main app, iOS app extensions, app clips),
2. optionally removing device restriction keys (`UIRequiredDeviceCapabilities`,
   `UISupportedDevices`) when explicitly enabled,
3. optionally embedding and injecting a small runtime compatibility dylib (`libIOSCompat.dylib`)
   that makes selected documented system queries report a spoofed device model and iOS version,
4. optionally applying narrowly scoped, opt-in Swift ABI compatibility rewrites for known
   symbols missing from older iOS versions (`patches.swiftABICompatibility`, default `false`),
5. optionally bypassing the known Project Indigo/Bonsai app-level device-support gate
   (`patches.bypassDeviceSupportGate`, default `false`) without claiming the device has the
   required camera hardware,
6. optionally applying known Project Indigo/Bonsai camera-device patches
   (`patches.cameraDeviceModelFallback`, `patches.cameraUILayoutFix`,
   `patches.cameraTapMaskDimensionFix`; default `false`),
7. driving an **external** signing workflow (`rcodesign`, `zsign` or a user-supplied command),
8. validating the result and producing detailed human-readable or JSON reports.

> **Status: alpha, research / sideloading tool.** The Python patcher, archive handling, Mach-O
> editing, signature inspection, external-signer adapters and validation are covered by an
> automated test suite on Linux. The runtime dylib is cross-compiled for iOS arm64 and its logic
> is unit-tested on the host. It was loaded on one physical iPhone XR (iOS 18.3, jailbroken) as
> an unsigned install, which exposed and led to a fix for an interposition recursion bug;
> broad on-device verification on stock iOS is still pending (see
> [Verified vs. untested](#verified-vs-untested) and [docs/limitations.md](docs/limitations.md)).
>
> **Project Indigo/Bonsai case study:** the full iPhone XR investigation (what the opt-in
> Indigo/Bonsai patches change, live-syslog GPU/Metal findings, and why the camera still
> cannot work on that hardware) is in
> [MeterCraft/indigo-bonsai-xr-report](https://github.com/MeterCraft/indigo-bonsai-xr-report).

## What this tool is and is not

**Important:** an unsigned or ad-hoc signed IPA is **not installable on a stock, non-jailbroken
iPhone**. This tool never claims otherwise and reports `installable_on_stock_device: null`
("not determined") everywhere. Installing the result on a stock device requires your own
Apple-issued signing identity (for example an Apple Developer certificate and a provisioning
profile that includes the target device, or whatever your chosen signing/sideloading method
requires).

The tool does **not** and will not:

- bypass Apple code-signing trust, provisioning checks, Activation Lock, DRM/FairPlay, anti-cheat,
  anti-tamper or anti-piracy protections,
- decrypt App Store FairPlay-encrypted binaries (`cryptid != 0` is rejected with a clear error),
- patch jailbroken-device-only paths (it only adds a standard embedded dylib and
  `LC_LOAD_DYLIB` load command that dyld loads in a normal, non-jailbroken app process),
- modify the input IPA (it is opened read-only; its SHA-256 is verified before and after),
- guarantee that an app will work when run on an older iOS version. Lowering `MinimumOSVersion`
  passes one installation gate; if an app calls APIs or links symbols that do not exist on the
  older OS, it can still crash.

## Verified vs. untested

| Area | State |
| --- | --- |
| Config validation, plist patching, IPA safety checks, deterministic repacking | Implemented, automated tests |
| Mach-O parsing, `LC_LOAD_DYLIB` injection, fat-binary handling, encryption refusal | Implemented, tested against real arm64 Mach-O fixtures |
| `inspect`, `validate`, offline code-signature and `CodeResources` verification | Implemented, tested with fixtures signed by `rcodesign` 0.29.0 |
| `rcodesign` signing adapter, `zsign`/`command` adapters, `sign` command | Implemented. Automated tests: `rcodesign` ad-hoc integration with real `rcodesign` 0.29.0, real `zsign` 1.1.3 integration when a `zsign` binary and `openssl` are available (self-signed test CA/profile), and fake-executable tests for `zsign`/`command`. Manual check: `zsign` 1.1.3 signed a patched fixture with a real p12/profile and validated as `cms-self-consistent`; that certificate was revoked, and no trusted/installable signature has been verified |
| Swift ABI compatibility rewrites (`patches.swiftABICompatibility`) | Implemented for one known rule: the iOS 18.4+ TipKit `popoverTip` optional-`arrowEdge` overload is rewritten to the iOS 18.0–18.3 overload (in-place chained-fixups import rename plus call-site `w1` setup) in a main arm64/arm64e `MH_EXECUTE` binary. Covered by synthetic Mach-O tests and reproduces the expected candidate bytes for Project Indigo/Bonsai's main binary (`com.adobelabs.bonsai_v1.2.1`). Manually verified on one jailbroken iPhone XR (iOS 18.3, unsigned/TrollStore Lite install): the rewritten IPA launched without the dyld missing-symbol crash and completed setup, then reached an app-level unsupported-device screen. Not a general Swift ABI backporter |
| Device support gate bypass (`patches.bypassDeviceSupportGate`) | Implemented for one known app-level check: Project Indigo/Bonsai's `LensSpecObjc.isDeviceSupported` Swift function in the main executable is verified byte-for-byte (exact 68-byte arm64 body) and its entry is replaced with `mov w0,#1; ret` (8 bytes). Both verified callers (launch flow and `CameraAppView.body`) then pass the eligibility check. Covered by synthetic Mach-O tests; the original Bonsai candidate was verified byte-exact. On-device with runtime spoofing (iPhone13,3), the app opened its UI and passed setup but the camera preview was blank/black with occasional app crashes. This does not add camera hardware, calibration or embedded specifications for unsupported models such as iPhone XR |
| Camera device-model fallback (`patches.cameraDeviceModelFallback`) | Implemented for Project Indigo/Bonsai's `nextcam::apple::deviceModel()` C++ function: the exact 124-byte body is verified and the entry is replaced with `mov w0,#101; ret` (`DEVICE_MODEL_IPHONE_12_PRO`) in a main arm64/arm64e `MH_EXECUTE` only. Covered by synthetic Mach-O tests and verified byte-exact against the original Bonsai binary. A camera-only alternative to runtime device spoofing; tested on an iPhone XR where the camera daemon captures/delivers a raw still but Indigo's Metal command buffers abort after a GPU restart and the device reboots; it does not add iPhone XR calibration data or make the camera work on mismatched hardware |
| Camera UI layout fix (`patches.cameraUILayoutFix`) | Implemented for Project Indigo/Bonsai's compact-screen camera layout: the phone viewfinder geometry in `CameraView.body` is kept (full-width 375x500 pt on an SE) and verified as an exact guard; `CameraUIView.bottomPanelHeight`'s `-64.0` reserve is changed to `-7.0` so the bottom panel stays 140 pt, and the three row-height selections in `CameraUIView.bottomPane` are changed in place to `nop` to select the 63/77 pt iPad rows instead of two equal 41.5 pt rows. The bottom panel overlays the lower 57 pt of the preview, leaving a full-width 375x443 pt visible image without the 21.4 pt side borders of the iPad geometry branch. The HUD `MacroModeView` and phone tool buttons stay on the phone branch; camera capture and photo development code are untouched. Covered by synthetic Mach-O tests and verified byte-exact against the original Bonsai binary. On-device verification on iPhone SE (3rd generation): the earlier iPad-geometry candidate fixed row overlap and shutter clipping; the full-width preview candidate was confirmed by the user to show a nice, large preview and to capture photos that develop and look good (the tap-to-focus crash is addressed separately by `patches.cameraTapMaskDimensionFix`) |
| Camera tap-mask dimension fix (`patches.cameraTapMaskDimensionFix`) | Implemented for Project Indigo/Bonsai's GPU auto-exposure tap-weight-mask crash (Metal `newTextureWithDescriptor:` abort on a zero-sized descriptor). In `nextcam::AeGpuBackend::updateTapWeightMask`, the four arm64 instructions computing `tap_weight_mask` width/height as `ae_zsl_frame.width / 4` and `height / 4` are changed to `(width + 4) >> 2` and `(height + 4) >> 2`, so degenerate 1x1 startup ZSL frames produce a harmless 1x1 mask instead of 0x0; the divisor is the integer `AeConfig` field `4`. Normal frames keep essentially the same mask. Located by a unique 40-byte context fingerprint in a main arm64/arm64e `MH_EXECUTE` slice; fails closed on partial, mismatched or duplicated contexts and leaves unrelated binaries unchanged. Camera capture, photo development and non-tap AE code are untouched. Covered by synthetic Mach-O tests and verified byte-exact against the original Bonsai binary. On-device verified on iPhone SE (3rd generation, stock iOS 26.7.1): the owner confirmed tap-to-focus works, nothing crashes anymore, and photo capture/development still work and look good; not tested on other devices |
| Runtime dylib (`libIOSCompat.dylib`) | Cross-compiled for arm64 iOS (min iOS 12.0); C logic unit-tested on host (121 checks); section layout (`__interpose`, `__mod_init_func`) verified. Loaded once on a physical iPhone XR (iOS 18.3, jailbroken, unsigned install), where a `dlsym` interposition recursion crash in `uname()` was found and replaced with direct `sysctl` syscalls. **Not verified on stock iOS or across device/OS versions** |
| Actual installation / execution on older iOS hardware | **Not generally tested / not claimed** — only manual observations on one jailbroken iPhone XR (iOS 18.3) with unsigned TrollStore Lite installs, as noted above; unsupported camera hardware is not made compatible |

## Repository layout

```
src/iospatcher/            Python package (stdlib only at runtime; Python >= 3.12)
  cli.py                   argparse CLI (patch, sign, inspect, validate, config, doctor, version)
  config.py                strict JSON profile schema, defaults, init/edit
  ipa.py                   safe ZIP handling, bundle discovery, deterministic repacking
  plistutil.py             plist parsing/format-preserving patching
  macho.py                 Mach-O parser and LC_LOAD_DYLIB injector
  codesign.py              best-effort CodeDirectory / SuperBlob / CodeResources verifier
  inspector.py             inspection reports + human formatting
  validation.py            structural vs. signature validation split
  patcher.py               patch/sign orchestration, report generation
  swiftcompat.py           opt-in known Swift ABI compatibility rewrites (arm64 chained fixups)
  devicegate.py            opt-in known Indigo/Bonsai device-support gate bypass (exact symbol/body)
  camerafallback.py        opt-in known Indigo/Bonsai camera device-model fallback
  camerauilayout.py        opt-in known Indigo/Bonsai compact-screen camera UI layout fix
  cameratapmask.py         opt-in known Indigo/Bonsai GPU AE tap-mask dimension fix
  signer.py                rcodesign / zsign / command adapters
  runtime.py               runtime config plist + load-path helpers
  resources/libIOSCompat.dylib   prebuilt arm64 iOS runtime dylib
runtime/src/               C sources for libIOSCompat.dylib (no Apple SDK required)
runtime/stubs/             TAPI .tbd stubs (libSystem, libobjc) used only for linking
runtime/tests/             host C unit tests for compat_logic.c
scripts/build_runtime.sh   reproducible-ish cross-build recipe (zig + ld64.lld)
config/profile.example.json
tests/                     pytest suite and Mach-O fixture binaries
docs/                      usage, research, architecture, runtime hooks, signing, limitations, roadmap
.github/workflows/ci.yml   CI: Python tests, rcodesign/zsign integration, runtime rebuild, Fedora smoke
```

## Fedora installation

Requirements: Python 3.12 or newer (with `venv` and `pip`), Git. Runtime Python dependencies:
none (standard library only).

```bash
sudo dnf install python3 python3-pip git

git clone https://github.com/MeterCraft/ios-compatibility-patcher.git
cd ios-compatibility-patcher

python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/iospatcher doctor
```

`iospatcher doctor` checks the Python version, the default profile (if present), the bundled
runtime dylib and optional external signers in `PATH`.

Optional, for running the tests:

```bash
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest
```

### Optional: install an external signer

- **rcodesign** (from the `apple-codesign` project, single binary): download a release from
  <https://github.com/indygreg/apple-platform-rs/releases>, put `rcodesign` in `PATH` (or set
  `signing.binary`). It can also ad-hoc sign without a certificate (useful for testing; the
  result is **not** installable on a stock device).
- **zsign**: see <https://github.com/zhlynn/zsign>; put `zsign` in `PATH` (or set
  `signing.binary`). zsign needs a `.p12` and a `.mobileprovision`. Tested with release 1.1.3;
  a pinned Linux x86-64 download is:

  ```bash
  curl -fL -o /tmp/zsign.tar.gz \
    https://github.com/zhlynn/zsign/releases/download/v1.1.3/zsign-linux-x86_64.tar.gz
  echo "e384af9432a86d72262436f6df32c39d4193a31fcde5349f1ac6c3c293c8b8b2  /tmp/zsign.tar.gz" | sha256sum -c -
  mkdir -p ~/.local/bin && tar -xzf /tmp/zsign.tar.gz -C ~/.local/bin && chmod +x ~/.local/bin/zsign
  ~/.local/bin/zsign -v
  ```

  Make sure the directory containing `zsign` is on `PATH` (or reference the binary via
  `signing.binary`). `iospatcher doctor` reports whichever `zsign` it finds.
- **Custom command**: any executable that accepts `{input}` and `{output}` placeholders.

### Optional: rebuild the runtime dylib from source

The prebuilt `src/iospatcher/resources/libIOSCompat.dylib` is checked in. To rebuild it on
Fedora you need a cross-compiler and Mach-O linker — no Apple SDK is required:

```bash
sudo dnf install gcc lld
python3 -m pip install --user ziglang     # or install zig from https://ziglang.org/download/

# The ziglang wheel ships the zig binary inside the package directory:
ZIG="$(python3 -c 'import ziglang, pathlib; print(pathlib.Path(ziglang.__file__).parent / "zig")')"

# Fedora's lld package usually provides ld64.lld on PATH; if not, locate it:
command -v ld64.lld || find /usr -name 'ld64.lld*' 2>/dev/null

ZIG="$ZIG" LD64_LLD="ld64.lld" bash scripts/build_runtime.sh
# If ld64.lld needs its shared libraries from a non-standard directory:
#   LD64_LIBDIR=/usr/lib64/llvm bash scripts/build_runtime.sh
```

A rebuild consists of compiling `runtime/src/*.c` for `aarch64-ios.12.0` and linking against
the TAPI stubs in `runtime/stubs/` to produce `@rpath/libIOSCompat.dylib`. Linker versions can
produce a different binary (for example another `LC_UUID`); the patcher output is deterministic
for a given dylib file, so if you redistribute a rebuilt dylib, record its SHA-256.

Host-side C logic tests (no cross toolchain needed):

```bash
gcc -std=c99 -Wall -Wextra -Werror -I runtime/src \
    runtime/tests/test_compat_logic.c runtime/src/compat_logic.c -o test_compat_logic
./test_compat_logic
```

## Quick start

```bash
# 1. Create a profile (or copy config/profile.example.json)
.venv/bin/iospatcher config init
.venv/bin/iospatcher config edit          # uses $VISUAL / $EDITOR

# 2. Inspect the original IPA
.venv/bin/iospatcher inspect game.ipa

# 3. Patch it (unsigned output; input is never modified)
.venv/bin/iospatcher patch game.ipa --output game-patched.ipa

# 4. Validate structure and offline signatures
.venv/bin/iospatcher validate game-patched.ipa

# 5. Sign with an external signer (configure signing.tool first), or use --sign during patch
.venv/bin/iospatcher sign game-patched.ipa --output game-signed.ipa
```

A typical profile (`config/profile.example.json`):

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
    "p12": null,
    "passwordEnv": "IOSPATCHER_P12_PASSWORD",
    "provisioningProfile": null,
    "entitlements": null,
    "timestampUrl": null,
    "binary": null,
    "command": []
  }
}
```

The default profile path is `$XDG_CONFIG_HOME/iospatcher/profile.json` (or
`~/.config/iospatcher/profile.json`). If no file exists at the default path, built-in defaults
are used; an explicitly passed `--config` path that does not exist is an error.

Configuration is strict: unknown keys, wrong types and invalid values are rejected with a list
of problems. Profile format notes:

- `device.model` must look like `iPhone15,2` / `iPad13,4` (letters then digits, comma, digits).
- `device.machine` is the board identifier (e.g. `D73AP`).
- `ios.version` is the version reported by the runtime layer; `ios.minimumVersion` is written to
  `MinimumOSVersion`. Optional `ios.build` (e.g. `21A329`) and `ios.kernelVersion`
  (e.g. `23.0.0`) enable additional kernel/version strings.
- `patches` requires `minimumOSVersion`, `injectCompatibilityLayer`, `spoofDeviceInformation` and
  `spoofSystemVersion`; the remaining keys (`injectIntoExtensions`,
  `relaxRequiredDeviceCapabilities`, `removeSupportedDevices`, `swiftABICompatibility`,
  `bypassDeviceSupportGate`, `cameraDeviceModelFallback`, `cameraUILayoutFix`,
  `cameraTapMaskDimensionFix`) default to `false`.
- `signing.tool` is one of `none`, `rcodesign`, `zsign`, `command`. Prefer `passwordEnv` over a
  plain-text `password`. Passwords are masked in `config show` and never written to reports.

## CLI reference

```
iospatcher patch INPUT.ipa --output OUTPUT.ipa [options]
iospatcher sign  INPUT.ipa --output OUTPUT.ipa [options]
iospatcher inspect IPA [--json] [--no-crc]
iospatcher validate IPA [--json] [--no-crc]
iospatcher config show|init|edit|validate ...
iospatcher doctor [--json]
iospatcher version [--json]
```

### `patch`

| Option | Meaning |
| --- | --- |
| `-o, --output PATH` | Output IPA. Must differ from the input; existing files require `--force`. |
| `-c, --config PATH` | Profile JSON path (default: XDG path described above). |
| `--sign` / `--no-sign` | Force or disable the configured external signing step for this run. |
| `--force` | Atomically replace an existing output file. |
| `--report PATH` | Write the full JSON report atomically to a file in addition to the normal output. |
| `--runtime-logging` | Set `Logging` in `IOSCompatConfig.plist` (dylib writes `[IOSCompat]` lines to stderr). |
| `--keep-unsigned` | If external signing fails, preserve the unsigned patched IPA as `<output-stem>.unsigned.ipa`. |
| `--dylib PATH` | Use a custom `libIOSCompat.dylib` instead of the bundled one (must be an arm64/arm64e dylib). |
| `--json`, `-v`, `-q` | JSON result on stdout; logs/details on stderr; `-q` suppresses progress (warnings stay). |

The input is never modified. Output is written atomically via a temporary file and
`os.replace`. On failure no partial output is left behind, and the input's SHA-256 is checked
again before success is reported.

### `sign`

Signs an existing (for example already patched) IPA with the configured external tool. Output is
post-validated. With `rcodesign`, the app bundle is extracted, signed and repacked; with `zsign`
or `command`, a private copy of the IPA is passed to the signer and its output is validated
before publishing.

### `inspect` and `validate`

`inspect` reports app metadata, bundles, Mach-O slices (architecture, platform/minos/sdk,
encryption, header padding, dylibs), offline signature state, resource seal status, embedded
provisioning profile summary and the compatibility-layer wiring.

`validate` separates **structural errors** from **signature errors**:

- `valid` is true only when there are no errors at all.
- `structure_valid` ignores signature staleness/malformation.
- A freshly patched **unsigned** IPA is structurally valid; its signature state is `unsigned`
  and warnings say it is not installable on a stock device until signed.
- A previously signed IPA whose bytes were changed after signing (a patch without re-signing, or
  tampering) reports `structure_valid: true`, `signature_pending: true` and signature errors.
- `installable_on_stock_device` is always `null` with an explanatory note. This tool cannot
  verify Apple's trust evaluation, certificate chains, provisioning-profile/device matching or
  actual installation.

`validate` exits 0 only when `valid` is true. `inspect` exits 1 only when inspection itself
reported errors (e.g. unreadable archive or non-iOS main bundle).

### `doctor` and `version`

`doctor` checks Python version, default config validity, bundled runtime dylib parseability and
presence of optional signers. Exits 1 if issues are found.

## Configuration profiles: patches explained

- `minimumOSVersion` — rewrites `MinimumOSVersion` in the main app's `Info.plist` and in iOS
  extensions / app clips. watchOS bundles are skipped and left untouched. Only this key (plus
  optional keys below) is changed; the plist format (binary/XML) and all unrelated keys are
  preserved. Mach-O `LC_BUILD_VERSION` minos values are **not** modified; when a binary's minos
  is newer than the new `MinimumOSVersion`, a warning is emitted.
- `relaxRequiredDeviceCapabilities` (default `false`) — removes `UIRequiredDeviceCapabilities`
  from patched iOS `Info.plist` files. Use only if you know the app does not actually need the
  declared capabilities (e.g. `gps`, `metal`, `arm64`).
- `removeSupportedDevices` (default `false`) — removes `UISupportedDevices`.
- `swiftABICompatibility` (default `false`) — applies the built-in, narrowly scoped Swift ABI
  rewrites to the main executable only. Currently this handles one known rule: imports of the
  iOS 18.4+ TipKit `popoverTip(_:arrowEdge:action:)` overload with `arrowEdge: Edge?` are
  rewritten in place to the iOS 18.0–18.3 overload with non-optional `arrowEdge: Edge`, and
  call sites that passed `nil` (raw value 4) are changed to `.top` (raw value 0). Explicit
  edge call sites are left unchanged. It supports arm64/arm64e `MH_EXECUTE` slices with
  `LC_DYLD_CHAINED_FIXUPS` only, refuses ambiguous call sites, missing stub/bind entries,
  partial symbol pairs and unexpected libraries, and is a no-op when no known new symbol is
  imported. It does **not** convert arbitrary Swift ABI, add missing symbols in general, or
  alter `minos`; see [docs/limitations.md](docs/limitations.md) and
  [docs/research.md](docs/research.md).
- `bypassDeviceSupportGate` (default `false`) — applies one built-in, fail-closed bypass for
  Project Indigo/Bonsai's known `LensSpecObjc.isDeviceSupported` Swift function in the main
  executable. Each arm64/arm64e `MH_EXECUTE` slice must contain the exact mangled symbol and
  the verified 68-byte original function body; the first 8 bytes are replaced with
  `mov w0, #1; ret`, with no other bytes changed. If the symbol is absent the binary is left
  untouched; if it is present but the body or symbol table differs, patching is refused.
  This only skips the app-level eligibility screen — it does **not** make unsupported camera
  hardware work or add lens/calibration data, and camera behaviour after the gate is
  unverified.
- `cameraDeviceModelFallback` (default `false`) — applies one built-in, fail-closed rewrite to
  Project Indigo/Bonsai's `nextcam::apple::deviceModel()` C++ function in the main executable.
  Each arm64/arm64e `MH_EXECUTE` slice must contain the exact mangled symbol and the verified
  124-byte original body; the first 8 bytes are replaced with `mov w0, #101; ret`
  (`DEVICE_MODEL_IPHONE_12_PRO`), with no other bytes changed. If the symbol is absent the
  binary is left untouched; if it is present but the body, symbol table, section or branch
  targets differ, patching is refused. This only supplies a model enum that has embedded
  camera-characteristics records to `nextcam`; the rest of the app still sees the real device.
  It does **not** provide iPhone XR calibration data or make unsupported camera/GPU hardware
  work.
- `cameraUILayoutFix` (default `false`) — applies a built-in, fail-closed compact-screen layout
  fix for Project Indigo/Bonsai's camera UI. The phone geometry branch in `CameraView.body`
  is verified byte-exact as a guard and left unchanged so the viewfinder stays full-width
  (375x500 pt on an SE). Four exact arm64 instruction sites are located by unique 40-byte
  context fingerprints: `CameraUIView.bottomPanelHeight`'s `-64.0` reserve is changed to
  `-7.0` (keeping the 140 pt bottom panel at y=527..667 instead of shrinking it to 83 pt),
  and the three row-height selections in `CameraUIView.bottomPane` are changed in place to
  `nop`, selecting the 63 pt/77 pt row heights instead of the phone's two equal 41.5 pt rows.
  The bottom pane overlaps the lower 57 pt of the preview, leaving a full-width 375x443 pt
  visible image instead of the earlier iPad-geometry candidate's 332.25x443 pt preview with
  21.4 pt side borders. The HUD `MacroModeView` and the phone-only tool buttons (including
  Zebra) are deliberately left on the phone branch; camera capture and photo development are
  untouched. A slice is patched only when the phone geometry guard and all four rewrite sites
  match their exact original contexts (or all four rewrite sites already carry the exact
  patched contexts with the guard untouched); the earlier iPad-geometry layout, partial,
  duplicated or missing contexts are refused. Unrelated binaries are left byte-identical.
- `cameraTapMaskDimensionFix` (default `false`) — applies a built-in, fail-closed fix for
  Project Indigo/Bonsai's GPU auto-exposure tap-weight-mask crash. `AeGpuBackend::updateTapWeightMask`
  normally computes the `tap_weight_mask` texture dimensions as `ae_zsl_frame.width / 4` and
  `height / 4`; on a degenerate 1x1 startup frame the floor division yields 0, and Metal aborts
  when validating the resulting 0x0 texture descriptor. The four arm64 dimension-computation
  instructions at `0x1004b411c..0x1004b412b` are changed to `add x8, x21, #4; lsr x4, x8, #2`
  and `add x8, x22, #4; lsr x5, x8, #2`, so the mask dimensions are always at least 1. The
  rule is located by a unique 40-byte context fingerprint; a slice is patched only when all
  40 bytes match the exact original context (or already carry the exact patched context),
  and partial, mismatched or duplicate contexts are refused. Unrelated binaries are left
  byte-identical, and camera capture, photo development and non-tap AE code are untouched.
  Verified on an iPhone SE (3rd generation) on stock iOS 26.7.1: with this fix the
  tap-to-focus crash is gone, tapping to focus works, nothing crashes anymore, and camera
  capture and photo development still work.
- `injectCompatibilityLayer` — installs `Frameworks/libIOSCompat.dylib`,
  `IOSCompatConfig.plist` and adds an `LC_LOAD_DYLIB` entry to the main executable. It is also
  required for the runtime spoofing flags to have any effect; if both spoof flags are false,
  injection is skipped with a warning.
- `injectIntoExtensions` (default `false`) — also injects into iOS app extensions and app clips
  (each extension/app clip runs in its own process, so they do not inherit the main app's
  hooks). When false, a warning lists the extensions/app clips that were not injected.
- `spoofDeviceInformation`, `spoofSystemVersion` — choose which parts the runtime dylib
  intercepts (see [docs/runtime-hooks.md](docs/runtime-hooks.md)).

See [docs/runtime-hooks.md](docs/runtime-hooks.md) for exactly which APIs are intercepted and
which are not.

## External signing

The patcher does not implement Apple code signing. Configure `signing.tool`:

- `rcodesign`: signs the extracted `.app` bundle (ad-hoc if no `signing.p12`, or with
  `signing.p12` + `signing.passwordEnv`/`password`, optional `teamName`, `entitlements`,
  `provisioningProfile`, `timestampUrl`) and repacks it.
- `zsign`: passes the unsigned IPA to `zsign -f -k P12 -m PROFILE -o OUT [-p PASSWORD] [-e ENT] IN`.
- `command`: runs your argv template with `{input}`, `{output}`, `{p12}`,
  `{provisioningProfile}`, `{entitlements}` substitutions.

An ad-hoc signature is only a local hash seal and is **not** installable on stock iOS. Even a
real certificate does not guarantee installation: certificate validity/revocation, provisioning
profile expiry, app ID / team / device UDID / entitlement matching and Apple's trust evaluation
must be correct. Post-signing validation here checks archive structure, Mach-O wiring and
offline hash consistency, and warns about obvious profile problems (expired profile, profile
app ID not matching the bundle identifier, team ID mismatch); it does not validate
certificates or profiles cryptographically and never declares an IPA installable.

Details, templates and caveats: [docs/signing.md](docs/signing.md).

## Testing

```bash
.venv/bin/python -m pytest                    # full Python suite (rcodesign tests skip if absent)
IOSPATCHER_RCODESIGN=/path/to/rcodesign .venv/bin/python -m pytest   # include rcodesign integration
gcc -std=c99 -Wall -Wextra -Werror -I runtime/src \
    runtime/tests/test_compat_logic.c runtime/src/compat_logic.c -o test_compat_logic && ./test_compat_logic
```

The Python tests exercise real arm64 Mach-O fixture binaries (`tests/fixtures/bin/`) and build
IPAs on the fly; they cover config validation, plist patching, Mach-O injection, archive safety,
deterministic repacking, end-to-end patch runs, inspection/validation, signature verification,
CLI exit codes/JSON purity and the rcodesign/zsign/command signing adapters. `rcodesign`
integration tests run only when `IOSPATCHER_RCODESIGN` (or `rcodesign` in `PATH`) is available.
`zsign` is exercised in the automated suite through fake executables, and — when `zsign` is
found on `PATH` or `IOSPATCHER_ZSIGN` is set and `openssl` is installed — through real `zsign`
integration tests that generate a throwaway self-signed CA/leaf p12 and CMS-wrapped profile.
The suite has been run locally with `zsign` 1.1.3; it was also run manually against a real
(revoked) p12 and provisioning profile, producing a structurally valid, `cms-self-consistent`
IPA. No trusted certificate was available, so a real installable signature remains untested.

## Documentation

- [docs/usage.md](docs/usage.md) — detailed Fedora installation, every command and option,
  profile schema, JSON report fields, exit codes and troubleshooting.
- [docs/research.md](docs/research.md) — why lowering `MinimumOSVersion` passes the install gate,
  what dyld and the kernel actually check, code-signing layout, sysctl/`__interpose` research and
  source references.
- [docs/architecture.md](docs/architecture.md) — modules, patching pipeline, safety and
  reproducibility design.
- [docs/runtime-hooks.md](docs/runtime-hooks.md) — runtime dylib configuration, exact
  interception table and known gaps.
- [docs/signing.md](docs/signing.md) — external signing workflows and post-sign validation.
- [docs/limitations.md](docs/limitations.md) — what is untested, unsupported or out of scope.
- [docs/roadmap.md](docs/roadmap.md) — planned work.

## License

MIT — see [LICENSE](LICENSE).

This project is not affiliated with Apple Inc. "iPhone", "iOS", "App Store" and related marks
are trademarks of Apple Inc. Only patch apps you are legally entitled to modify and install.
