# Known limitations

This project is an alpha research/sideloading tool. The list below is deliberately blunt so
users do not mistake "patched and structurally valid" for "works on a stock iPhone".

## Verification gaps

- **The runtime dylib has only minimal on-device testing.** It is cross-compiled for arm64 iOS
  (min iOS 12.0), its structure is verified by tests, and its portable logic passes host C
  unit tests (121 checks). It was loaded on one physical iPhone XR running iOS 18.3
  (jailbroken, installed unsigned with AppSync) with one real app; the first build crashed in
  `ic_uname` because `dlsym()` returned the interposed replacement and recursed, which was
  fixed by calling the XNU `sysctl` syscall directly. The fixed build has not been broadly
  verified on stock/non-jailbroken iOS, other apps, or other device/OS versions, and spoofed
  values returned to apps have not been verified by an automated on-device test.
- **No installability is verified.** `installable_on_stock_device` is always `null` / "not
  determined". Offline validation cannot check Apple trust evaluation, certificate chains,
  certificate expiry/revocation, provisioning profile signature/validity, App ID/team/device
  matching, entitlements acceptance, App Store server checks, or the device installation
  result.
- **No guaranteed success on older iOS versions.** Lowering `MinimumOSVersion` changes an
  install-gate metadata key. It does not backport APIs, symbols, frameworks, Swift runtime
  features, GPU/Metal features, hardware capabilities or behaviour. Apps that use newer APIs,
  weak-link symbols that are `NULL`, or check the OS version can crash, misbehave or refuse
  to run. Apps that genuinely require newer hardware cannot be made compatible by metadata.
- **Swift ABI compatibility is limited to one known rule and is not a general backporter.**
  `patches.swiftABICompatibility` (default `false`) rewrites the iOS 18.4+ TipKit
  `popoverTip(_:arrowEdge:action:)` overload with `arrowEdge: Edge?` to the iOS 18.0–18.3
  overload with non-optional `arrowEdge: Edge` in a main arm64/arm64e `MH_EXECUTE` binary
  using `LC_DYLD_CHAINED_FIXUPS`, and changes direct call sites that passed `nil` to `.top`.
  It fails closed on ambiguous call sites, missing stubs/bind slots, partial symbol pairs,
  unexpected libraries or unsupported formats. It is not a symbol shim framework, not
  Objective-C/Swift ABI conversion for arbitrary symbols, and applies to the main executable
  only (not extensions/frameworks). The rule's symbol names and ABI were verified against
  Swift 6.1 and the iOS 18.3/18.5 SDK `TipKit.swiftinterface`. A rewritten Bonsai candidate
  was manually installed unsigned (TrollStore Lite) on one jailbroken iPhone XR (iOS 18.3):
  it launched without the dyld missing-symbol crash and completed setup, then stopped at an
  app-level unsupported-device screen. Other apps, OS versions and further missing-symbol
  failures remain unverified.
- **Device support gate bypass is limited to one known app-level check and does not make
  unsupported hardware work.** `patches.bypassDeviceSupportGate` (default `false`) locates the
  exact `LensSpecObjc.isDeviceSupported` Swift symbol in a main arm64/arm64e `MH_EXECUTE`
  executable, verifies the exact 68-byte arm64 function body and that no outside branch enters
  its interior, and replaces the 8-byte entry with `mov w0, #1; ret`. It fails closed if the
  symbol name is present but the symbol table, function body, section or slice does not match
  the known original. This only skips an app-level eligibility screen (used by Bonsai's launch
  flow and `CameraAppView.body`); it does not add camera hardware, calibration or embedded
  camera specifications for unsupported models. In the tested Bonsai build the iPhone XR
  (iPhone11,8) model is absent from the device-model table and embedded camera-characteristics
  records, so the camera UI may still fail or misbehave after the gate. On-device behaviour
  after the bypass is unverified.
- **Camera device-model fallback is limited to one known app function and does not add XR
  calibration or hardware support.** `patches.cameraDeviceModelFallback` (default `false`)
  locates the exact `nextcam::apple::deviceModel()` mangled symbol
  (`__ZN7nextcam5apple11deviceModelEv`) in a main arm64/arm64e `MH_EXECUTE` executable,
  verifies the exact 124-byte original function body and that no outside branch enters its
  interior, and replaces the 8-byte entry with `mov w0, #101; ret`
  (`DEVICE_MODEL_IPHONE_12_PRO`, enum 101, the oldest embedded model with camera
  characteristics records). It fails closed if the symbol name is present but the symbol
  table, function body, section or slice does not match. Runtime spoofing (`iPhone13,3`) was
  verified on one jailbroken iPhone XR: the app opened its UI and passed setup, but the
  camera preview was blank/black and the app sometimes crashed; the device produced GPU
  event reports (`BIF0 page fault`) rather than an Indigo CPU crash report for those attempts.
  On-device testing with a clean syslog capture: the camera daemon streams and
  captures a raw still successfully (`err:0`), but Indigo's Metal command buffers
  abort (`kIOGPUCommandBufferCallbackErrorSubmissionsIgnored`) after a
  `GPURestartReport`, and the XR freezes/reboots. The fallback does not supply
  iPhone XR calibration data or an A12-compatible GPU pipeline.
- **Camera UI layout fix is limited to one known app build's four rewrite instructions plus a
  geometry guard and only changes layout geometry.** `patches.cameraUILayoutFix` (default
  `false`) locates a unique 40-byte phone-geometry guard context and four unique 40-byte
  rewrite contexts in a main arm64/arm64e `MH_EXECUTE` slice. The phone geometry branch in
  `CameraView.body` is left byte-exact original; `CameraUIView.bottomPanelHeight`'s `-64.0`
  reserve becomes `-7.0`, and the three row-height instructions in `CameraUIView.bottomPane`
  are replaced with `nop`. If any known context is present, the slice must match all four exact
  original rewrite contexts with the original guard (or all four exact already-patched rewrite
  contexts with the original guard); the earlier iPad-geometry layout, partial, duplicated or
  altered contexts cause an error and no output is written. It does not alter the HUD or phone
  tool-button branches, camera capture, photo development, the photo pipeline, or hardware
  support.
- **Camera tap-mask dimension fix is limited to one known app build's four instruction
  rewrite, and only replaces floor division with a `>= 1` clamp.** `patches.cameraTapMaskDimensionFix`
  (default `false`) locates one unique 40-byte context fingerprint around
  `AeGpuBackend::updateTapWeightMask` in a main arm64/arm64e `MH_EXECUTE` slice and rewrites
  the four instructions computing `tap_weight_mask` dimensions from `width / 4` and
  `height / 4` to `(width + 4) >> 2` and `(height + 4) >> 2`. It prevents the Metal
  descriptor-validation abort on degenerate 1x1 startup frames but does not fix any other
  AE/Metal error, does not alter camera capture, photo development or non-tap AE code, and
  fails closed on partial, mismatched or duplicate contexts. On-device verified on one
  iPhone SE (3rd generation) on stock iOS 26.7.1: tapping to focus works, nothing crashes
  anymore, and capture/photo development still work. Other devices, app builds and OS
  versions are untested.
- **No other binary compatibility work.** Mach-O `LC_BUILD_VERSION` / `LC_VERSION_MIN_*`
  values are not lowered or rewritten. No arbitrary code injection/patching of app logic,
  no symbol shims, no general Objective-C/Swift ABI conversion, no architecture conversion
  (e.g. adding arm64 to an old app or x86_64 simulator support), no app thinning changes.
- **No test on real signed App Store apps.** Fixtures are minimal arm64 Mach-O test binaries;
  they are not representative of large real-world apps (Swift runtime, many frameworks,
  extensions, app clips, on-demand resources, asset catalogs, etc.).

## Runtime layer coverage and reliability

- The runtime only intercepts the interfaces listed in
  [runtime-hooks.md](runtime-hooks.md): a handful of `UIDevice`/`NSProcessInfo` selectors and
  four C functions (`sysctlbyname`, `sysctlnametomib`, `sysctl`, `uname`) for specific keys.
  Everything else reports real values: MobileGestalt, IOKit, direct syscalls, most `sysctl`
  keys, other `NSProcessInfo` properties, device attestation, StoreKit/App Store receipts,
  locale/region, hardware capabilities, etc.
- **dyld interposition can be blocked by AMFI.** dyld's `Loader::interpose` checks
  `state.config.security.allowInterposing`, which comes from the AMFI flags for the process
  (`AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING`). If policy denies it for the app, the
  `__DATA,__interpose` entries for sysctl/uname are ignored even though the section exists.
  Whether this happens on a stock device with a developer-signed app has not been tested; the
  Objective-C hooks might still apply, but C-level spoofing may not.
- **Objective-C hooks are process-local and limited.** They replace methods on `UIDevice` and
  `NSProcessInfo` in the app process only. System daemons, SpringBoard, other processes and
  system services still see the real device. Hooks are installed at load time; code that
  caches values before the dylib loads (unlikely for an `LC_LOAD_DYLIB` dependency), reads C
  APIs directly, or uses private frameworks out of scope sees real values.
- Extensions and app clips run in separate processes. They only get the runtime if
  `patches.injectIntoExtensions` is enabled; otherwise warnings list them. WatchOS bundles are
  never patched or injected. Frameworks embedded in the app are not injected as hook targets
  (though the main executable's injected dylib is loaded into the app process and hooks
  classes there).
- The runtime changes reported identity only. It does not bypass anti-cheat, anti-tamper,
  jailbreak detection, integrity checks, attestation, DRM or license checks, and should not be
  used to do so. Some apps may detect the modification through code signing changes or
  integrity checks and refuse to run.
- Runtime config is fixed at build/patch time in `IOSCompatConfig.plist`; there is no runtime
  UI or dynamic API to change values. If both spoof flags are false, no dylib is injected.

## Archive, Mach-O and metadata limits

- **FairPlay-encrypted binaries are rejected** (`cryptid != 0`), including App Store-encrypted
  executables. Decryption/DRM removal is out of scope and not implemented.
- **Injection supports arm64 and arm64e slices only** (the injected dylib itself is arm64,
  which dyld loads in arm64e processes). Other slices in a universal/fat binary (e.g. x86_64
  simulator) are left untouched with a warning. If a main executable has no arm64/arm64e slice
  and injection is enabled, patching fails. If injection is disabled, the metadata can be
  patched but a non-arm64 binary will not run on a physical iPhone.
- **Header padding requirement.** Adding `LC_LOAD_DYLIB` requires free zero-filled space
  between the end of the load commands and the first section/segment content (and room for
  the path string). The tool never shifts sections or overwrites non-zero bytes; a binary
  without enough padding is rejected with an error instead of being modified unsafely.
- **Existing different dylib file.** If `Frameworks/libIOSCompat.dylib` already exists with
  different bytes, patching is refused (no silent overwrite). Re-patching an IPA patched with
  the same dylib is idempotent; existing `LC_LOAD_DYLIB` entries are not duplicated (if an
  entry points to a different path, it is kept with a warning).
- **Only metadata keys listed in the docs are patched** (`MinimumOSVersion`, optionally
  `UIRequiredDeviceCapabilities` and `UISupportedDevices`). Other install/device gates (e.g.
  `UIDeviceFamily`, `CFBundleSupportedPlatforms`, SDK/entitlement constraints, App Store
  server-side checks, on-demand resources, device-specific assets) are not changed. In
  particular, an iPhone-only app with a mismatched `UIDeviceFamily` only gets a warning, not a
  rewrite.
- **ZIP/plist constraints.** Inputs with unsafe paths, duplicate names, symlinks, special
  files, encrypted ZIP entries, or non-dictionary Info.plist are rejected. Plists are
  re-serialised by `plistlib` (keys sorted); values are preserved but the original byte layout
  of a modified plist is not. watchOS/TVOS/macOS/visionOS bundles are not patched.
- **Reproducibility scope.** Repacking is deterministic given the same input, profile, dylib
  bytes and Python/zlib runtime. External signers may add timestamps, random signature
  material or their own archive choices, so signed output is not guaranteed byte-identical
  across signer runs or versions. Rebuilding the runtime dylib with a different linker version
  can change its `LC_UUID`/metadata.
- **No incremental patch/diff format.** Every patch rewrites the full IPA, which is
  CPU/disk-heavy for large apps.

## Signing limits

- **No built-in code signing.** `iospatcher` depends on `rcodesign`, `zsign` or a user-provided
  command. It never has an Apple-issued certificate and cannot create or modify provisioning
  profiles or certificates. Unsigned and ad-hoc signed outputs are not installable on stock
  devices.
- **`rcodesign` certificate path not integration-tested with a real p12.** Ad-hoc signing
  with real `rcodesign` 0.29.0 is tested end-to-end (fixtures), and p12 command construction is
  covered with a fake executable, but no real developer certificate was available in this
  environment to test a trusted signing run. Timestamp server network behaviour was not
  tested.
- **`zsign` certificate behavior is tested with self-signed throwaway certificates, not valid
  Apple credentials.** Real `zsign` 1.1.3 signs patched fixture IPAs in the optional
  integration tests (using a generated self-signed CA/leaf chain and synthetic CMS-wrapped
  profile) and passed offline validation; it was also run manually with a real but revoked p12
  and in-house profile (`cms-self-consistent`, CodeResources seal, profile embedded), but that
  certificate is revoked (confirmed by Apple OCSP), so that output is not installable, and no
  test exists with a valid certificate or on-device installation. Other `zsign` versions are
  unverified. `zsign` requires the password on its command line (redacted in errors/logs by
  this tool, but visible in the process list while `zsign` runs); use `rcodesign`'s password
  file or a wrapper with care if process-list exposure matters.
- **`zsign` does not match bundle IDs.** Unlike `rcodesign`/`xcodebuild`, our `zsign` invocation
  signs the app as-is and does not rewrite its bundle identifier to match the provisioning
  profile. A fixture signed with a profile for a different app ID therefore still validates
  structurally (with a profile/bundle mismatch warning), but stock iOS will reject the
  mismatched profile/app ID combination.
- **Custom `command` runs without a shell**, directly as argv, with a 1800 s timeout. It must
  produce a ZIP IPA with `Payload/`. Placeholders not supported in a given integration must be
  wrapped in your own script.
- **Provisioning profile handling is informational only.** `rcodesign` mode copies
  `signing.provisioningProfile` to `embedded.mobileprovision`; `zsign` receives the profile on
  its command line. The tool does not verify that the profile matches the certificate,
  entitlements or target device, and does not generate or modify profiles or entitlements. It
  only warns when the embedded profile is expired, its application identifier does not match
  the app bundle identifier (wildcard `*` suffixes are recognised), or its team identifier
  differs from the main executable's code-signature team ID. These warnings do not make
  `valid` false.
- **Offline signature verification is not trust verification.** See [usage.md](usage.md) and
  [research.md](research.md): the CMS blob is not parsed/cryptographically verified, certificate
  revocation/expiry is not checked (a revoked or expired certificate still yields
  `cms-self-consistent`), and certificate/profile trust is never checked. Tamper detection covers code pages, Info.plist
  special slot, resource seal and CodeResources file hashes for checked files; it is not a
  complete reimplementation of Apple's resource envelope rules (some entries, nested code
  cdhash checks and rule-based exclusions are reported as not hash-checked/unrecognised
  rather than fully validated).

## Platform and environment limits

- Linux-focused (Fedora primary). Paths, permissions and subprocess conventions assume a
  POSIX environment; Windows is not supported.
- Relies on Python's standard library `plistlib` and `zipfile`; outputs may vary slightly
  between Python/zlib versions.
- No GUI, no on-device agent, no jailbreak integration, no App Store download/decryption, no
  automatic device detection/UDID handling, no automatic installation.
- Only modify and install apps you have the legal right to modify and install, and respect
  applicable laws, terms and licenses.
