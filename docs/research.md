# Research notes

These notes summarise the platform behaviour the tool relies on and the primary sources that
were consulted. Where behaviour was read from Apple's open-source code rather than measured on
a device, that is stated explicitly. Line numbers below refer to the copies of the Apple
open-source files inspected while building this project (December 2026); upstream code changes
over time, so treat them as pointers rather than permanent citations.

> This document is technical research, not legal advice. Only modify apps you are legally
> entitled to modify and install.

## 1. `MinimumOSVersion` and the installation gate

Apple's Information Property List documentation describes `MinimumOSVersion` as *the minimum
version of the operating system required for the app to run* and notes that the App Store uses
the key to indicate which OS releases an app can run on. Xcode normally generates it from the
deployment target.

- Every bundle has its own `Info.plist`: the main app (`Payload/App.app/Info.plist`), each app
  extension (`PlugIns/*.appex/Info.plist`) and each app clip
  (`AppClips/*.app/Info.plist`). An extension or app clip can carry a higher
  `MinimumOSVersion` than the main app, so the patcher updates all iOS bundles, not just the
  main one. watchOS bundles (`Watch/...`) are deliberately skipped.
- On-device installation is handled by iOS installation services, which validate the
  bundle's `Info.plist` (including `MinimumOSVersion`, platform keys such as
  `CFBundleSupportedPlatforms`/`DTPlatformName`, and code signing). Lowering
  `MinimumOSVersion` is the documented key relevant to the OS-version gate; it does not alter
  the app binary or its entitlements.
- Related device-restriction keys:
  - `UIRequiredDeviceCapabilities`: declares capabilities/features the app requires
    (e.g. `arm64`, `gps`, `metal`). iOS checks these during installation/launch. The patcher
    only removes the key when `patches.relaxRequiredDeviceCapabilities` is explicitly enabled,
    because removing it can let the app install on hardware it genuinely cannot use.
  - `UISupportedDevices`: an explicit product-identifier allow-list. It is only removed when
    `patches.removeSupportedDevices` is explicitly enabled; doing so is again a compatibility
    risk, not a fix.
- The key is a string like `"15.0"` (1–3 numeric components). `plistlib` reads/writes it as a
  string; the patcher preserves the plist's binary/XML format.
- **Critical distinction:** `MinimumOSVersion` in `Info.plist` is independent of the
  `LC_BUILD_VERSION` `minos` field inside each Mach-O binary. Lowering the former does not
  lower the latter. Some installers/tools inspect the binary's minos too, and dyld/OS behaviour
  can still depend on it (see below). The patcher deliberately leaves Mach-O version load
  commands untouched and warns when a binary's minos is newer than the patched plist value.

Sources:

- Apple Developer Documentation, *Information Property List* → `MinimumOSVersion`:
  <https://developer.apple.com/documentation/bundleresources/information-property-list/minimumosversion>
- Apple Developer Documentation, *Information Property List* → `UIRequiredDeviceCapabilities`:
  <https://developer.apple.com/documentation/bundleresources/information-property-list/uirequireddevicecapabilities>
- Apple Developer Documentation, *Information Property List* → `UISupportedDevices`:
  <https://developer.apple.com/documentation/bundleresources/information-property-list/uisupporteddevices>

## 2. Mach-O load commands and dyld

### `LC_BUILD_VERSION` / `LC_VERSION_MIN_IPHONEOS`

- Modern arm64 iOS binaries carry `LC_BUILD_VERSION` with `platform` (`iOS`, `macOS`, ...),
  `minos`, `sdk` and `ntools`. Older binaries may carry `LC_VERSION_MIN_IPHONEOS` instead.
- The patcher parses these fields for inspection (`minos`, `sdk`, platform) but never rewrites
  them. Rewriting `minos` would not make missing APIs exist and could confuse tools; leaving
  it intact keeps the binary's declared linkage honest and makes new checks explicit.
- Injection of `LC_LOAD_DYLIB`: Mach-O headers are followed by load commands, then (usually)
  zero-filled padding up to the first section's file offset. The patcher appends a new
  `LC_LOAD_DYLIB` command in that padding and updates `ncmds`/`sizeofcmds` in each supported
  slice. It refuses to shift section contents or write into non-zero padding, because either
  would invalidate file offsets or overwrite data. A dylib path string also has to fit; the
  parser accounts for the full command size.

### dyld and `minos`

Apple's open-source `dyld` source gives a concrete picture of what `minos` is used for:

- `Platform::canLoad(Platform other)` in `dyld/src/Platform.cpp` checks platform
  compatibility (same platform, plus macOS/Mac Catalyst handling for zippered binaries). It
  does not compare OS versions.
- `Loader::tooNewErrorAddendum` in `dyld/src/Loader.cpp` adds the diagnostic
  `(built for <platform> <minos> which is newer than running OS)` when a symbol lookup fails
  and the image's minos is newer than dyld's own. It is an explanation attached to a failure,
  not a blanket refusal to load based on minos.
- Practical failures on older iOS therefore come from missing symbols/imports in the OS
  (dyld reports `Symbol not found` and may add the too-new note), Objective-C classes or
  selectors that do not exist, weak-linked symbols that resolve to `NULL`, Swift runtime/ABI
  differences, OS-version-gated code paths, or direct `dlopen`/framework access to newer
  frameworks. Those are not repaired by lowering `MinimumOSVersion`.

### `__DATA,__interpose`

- dyld supports function interposition through a section named `__interpose` in a loaded
  dylib, containing pairs of pointers `{replacement, replacee}` (documented for macOS and
  present in dyld's source). The runtime dylib uses a static const array in
  `__DATA,__interpose` for `sysctlbyname`, `sysctlnametomib`, `sysctl` and `uname`.
- `Loader::interpose` (`dyld/src/Loader.cpp`) replaces resolved addresses with the
  replacement function. **Important caveat:** the same function checks
  `state.config.security.allowInterposing`, and `DyldProcessConfig.cpp` initialises that flag
  from the AMFI flags returned for the process
  (`AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING`). If AMFI policy disallows interposing for an
  app, dyld skips the interposition table even though the section is present. Because AMFI
  policy on stock devices cannot be tested in this environment, the C-level sysctl/uname
  interception must be treated as **experimental** until verified on a real device. See
  [runtime-hooks.md](runtime-hooks.md) and [limitations.md](limitations.md).
- Objective-C method hooks do not depend on the `__interpose` section: they use the public
  Objective-C runtime API to replace method implementations on existing classes in the app
  process. They are limited to the selectors the dylib explicitly replaces.

Sources:

- Apple open source, *dyld*: <https://github.com/apple-oss-distributions/dyld>
  (`src/Loader.cpp`, `src/JustInTimeLoader.cpp`, `src/MachOFile.cpp`, `src/Platform.cpp`,
  `src/DyldProcessConfig.cpp`)

## 3. Code signing and why unsigned/adhoc output is not installable

A stock iPhone only installs and runs apps whose code signature and provisioning satisfy
Apple's trust policy. On Linux the relevant format pieces are:

- **Mach-O `LC_CODE_SIGNATURE`** points to a `SuperBlob` in `__LINKEDIT` containing typed
  blobs. The important ones:
  - `CodeDirectory` (type 0): version, flags (e.g. ad-hoc, linker-signed), hash type
    (SHA-1/SHA-256/SHA-256-truncated), identifiers (executable name, team ID, CDHash),
    special slots (Info.plist, entitlements, resources, requirements, ...), code-limit,
    code-page size and per-page hashes, plus optional multi-hash code slots for alternate
    hash types.
  - `Requirements` (type 2): designated requirement expression (opaque to this tool; it is
    parsed only structurally by external signers).
  - `Entitlements` (type 5, XML plist) and optionally `DER Entitlements` (type 7).
  - `CMS Signature` (type 0x10000): DER PKCS#7/CMS blob over the CodeDirectory and
    requirements. For ad-hoc signatures this blob is absent.
- **Resource envelope** (`_CodeSignature/CodeResources`): an XML or binary plist mapping
  bundle resources to hashes (`files`), nested code to cdhashes (`files2` with `cdhash`/
  `requirement`), optional rules/rules2 and an `files2` section with `hash`/`hash2`/`optional`.
  The Main executable, Info.plist, embedded frameworks, extensions and other nested code have
  their own signatures/envelopes.
- **Provisioning profile** (`embedded.mobileprovision`): CMS-signed plist containing `AppIDName`,
  `ApplicationIdentifierPrefix`, `TeamIdentifier`, `Entitlements` (including
  `application-identifier` and `get-task-allow`), `ExpirationDate`, `Name`, `UUID`,
  `ProvisionedDevices` and/or `ProvisionsAllDevices`. It must match the certificate,
  entitlements and target device for a stock device to accept the app.
- **Ad-hoc** (`codesign -s -`, or `rcodesign` without a p12) produces hash consistency but
  no Apple-trusted certificate chain and typically no matching provisioning profile. iOS
  refuses such apps on stock devices (except specific development/debug paths not replicated
  here). The patcher therefore labels ad-hoc output as **not installable** everywhere.

Validation implemented by the patcher (`codesign.py`) is an offline consistency check, not an
implementation of Apple's trust policy:

- parse `LC_CODE_SIGNATURE`/`SuperBlob`/`CodeDirectory`,
- verify code-page hashes in the binary against the CodeDirectory,
- compare `Info.plist` / resource hashes with `CodeResources` (including nested code where
  `files2` has `hash2`, and legacy nested-code `files` entries that rcodesign writes as
  20-byte code-directory cdhashes),
- report `ad-hoc` vs `cms-self-consistent` vs `stale-or-invalid` vs `unsigned`/`malformed`.

It cannot verify certificate chains, certificate revocation, Apple provisioning profile
signature validity, team/device matching, the CMS signature itself (the CMS blob is only
checked for presence as a non-empty `BlobWrapper`), or what iOS will decide at install time.
`cms-self-consistent` therefore means "a CMS blob is present and the offline hashes are
consistent", not "the signature is trusted".

Sources:

- Apple open source, *Security* / codesign formats and `codesign_allocate` documentation:
  CodeDirectory and embedded signature structures are described in Apple's code-signing
  documentation and the `Security` framework headers (`CS_CodeDirectory`, `CS_SuperBlob`);
  `rcodesign` (apple-platform-rs) emits and parses the same structures.
- `apple-codesign` / `rcodesign`: <https://github.com/indygreg/apple-platform-rs>
- `zsign`: <https://github.com/zhlynn/zsign>

## 4. XNU sysctl and uname research (runtime layer)

The runtime dylib doesn't link against private kernel APIs; it interposes user-space libc
wrappers and reads configuration from a plist. Its portable logic is unit-tested on the host.

### Sysctl names, MIBs and integers

In XNU's `bsd/sys/sysctl.h`:

- `CTL_KERN` = 1, `CTL_HW` = 6 (top-level MIB numbers).
- `KERN_OSRELEASE` = 2 (kernel release string, e.g. `23.0.0`), `KERN_OSVERSION` = 65 (build
  number, e.g. `21A329`).
- `HW_MACHINE` = 1, `HW_MODEL` = 2, `HW_TARGET` = 26, `HW_PRODUCT` = 27.
- `kern.osproductversion` (the user-visible iOS version) is registered as a sysctl string
  backed by `osproductversion`; `sysctlbyname()` accepts names such as `hw.machine`,
  `hw.model`, `hw.target`, `hw.product`, `kern.osversion`, `kern.osrelease`,
  `kern.osproductversion`.

`bsd/kern/kern_mib.c` shows how the hardware fields are produced on iOS:
`HW_TARGET` → `PEGetTargetName`, `HW_PRODUCT` → `PEGetProductName`,
`HW_MACHINE` → `PEGetMachineName`, `HW_MODEL` → `PEGetModelName`. The machine/product naming
has shifted over iOS releases and between platforms (with a compatibility hack on macOS
returning a product-style string for `hw.machine`); the patcher's mapping is a deliberate
best-effort choice documented in [runtime-hooks.md](runtime-hooks.md) and can be adjusted in
`runtime/src/compat_logic.c` if device testing shows a mismatch:

- `hw.machine`, `hw.product`, `uname().machine` → configured `device.model` (e.g. `iPhone15,2`)
- `hw.model`, `hw.target` → configured `device.machine` (e.g. `D73AP`)
- `kern.osproductversion` → `ios.version`
- `kern.osversion` → `ios.build` (only when configured)
- `kern.osrelease`, `uname().release` → `ios.kernelVersion` (only when configured)

### `sysctl_old_user` sizing semantics

`bsd/kern/kern_newsysctl.c` implements the common string-output path:

```c
if (req->oldptr) {
    if (req->oldlen - req->oldidx < l) {
        return ENOMEM;
    }
    ...
    copyout(...);
}
req->oldidx += l;
...
```

The user-visible behaviour (see also `sysctl(3)`'s "size query" idiom):

1. `oldp == NULL`: the kernel writes the required length (including the NUL terminator) to
   `*oldlenp` and returns 0.
2. Non-NULL buffer smaller than required: returns `-1` with `errno = ENOMEM` without
   partially copying the string; the outer syscall reports a zero output cursor (`*oldlenp`
   becomes 0). XNU does not return the needed size in this failure case (the `sysctl(3)`
   man page warns to call with `oldp = NULL` first).
3. Buffer large enough: copies the string plus terminating NUL, sets `*oldlenp` to the number
   of bytes written (`len + 1`), leaves remaining buffer bytes untouched.

The runtime mirrors this in `ic_sysctl_string_out()`, and the host C tests cover size query,
too-small (`ENOMEM`, untouched buffer, zeroed length) and exact/larger-buffer cases.

### `sysctlnametomib()` and MIB round-trips

`sysctlnametomib("hw.machine", mib, &size)` returns a MIB that callers may pass to
`sysctl(mib, ...)`. If the runtime returned a fake MIB but the real kernel did not understand
it, the follow-up call would fail or leak the real value. The runtime instead:

- returns a synthetic two-element MIB `{0x4943, field}` for spoofed names, and
- recognises both the real XNU MIBs listed above (when a caller constructs them directly or
  from a cached MIB) and the synthetic MIB in `sysctl()`.

Calls that are not actively spoofed do not call `dlsym()`: dyld applies interposing to
`dlsym()` results too, so `dlsym(RTLD_DEFAULT, "uname")` returns the replacement itself (this
caused an unbounded recursion on a device running iOS 18.3). Instead the wrappers issue the
XNU `sysctl` syscall directly and replicate libSystem's user-space `sysctl()`/`uname()` logic.
A manual load on one physical iPhone XR (iOS 18.3, jailbroken, unsigned install) reproduced
the recursion with the dlsym-based build and exposed the `ic_uname` → `ic_uname` stack
overflow in the crash report; the fixed binary imports no `dlsym` symbol and contains the
direct `svc #0x80` syscall bridge. Broad device testing remains pending.

### `uname()`

`uname()` fills `struct utsname` with fixed 256-byte fields (`sysname`, `nodename`, `release`,
`version`, `machine` on Darwin, each `_SYS_NAMELEN` = 256). The runtime calls the original
`uname()` and then overwrites `machine` with `device.model` when device spoofing is enabled,
and `release` with `ios.kernelVersion` when system spoofing is enabled and a kernel version
is configured. Other fields are untouched.

### Interposition caveats

- `__DATA,__interpose` on libSystem functions is subject to dyld's AMFI-controlled
  `allowInterposing` check (see section 2). If disabled for a given app/device configuration,
  only the Objective-C hooks apply.
- Direct syscalls (`syscall(SYS_sysctl, ...)` or `__sysctl`), calls already bound in a way
  that bypasses interposition, reads from `/proc`-like sources, or device management APIs
  (e.g. MobileGestalt / `MG` queries, `NSProcessInfo` thermal/processor APIs, `sysctl`
  through a framework that resolved the address earlier in a different way) are not covered.
- The runtime's fake values are process-local: they affect the app (and injected extensions)
  only, not other processes, the SpringBoard, or system services.
- The runtime does not attempt to hide or modify the real device identity for security
  purposes; it only answers specific documented queries.

### Runtime configuration loading

At load time the constructor (`__attribute__((constructor))`) uses `NSBundle`'s
`+mainBundle` and `-pathForResource:ofType:` to read `IOSCompatConfig.plist` from the main
app bundle, then interprets the dictionary with Objective-C message sends through
`objc_msgSend` and the public runtime API. If Foundation/UIKit classes are absent (wrong
process, missing config) the dylib is a no-op and passes calls through. Because the main app
and injected extensions each read their own `IOSCompatConfig.plist` from their own bundle, the
patcher writes a config plist into every injected bundle root. Extensions not injected never
load the dylib and see the real device.

## 5. Known missing-symbol rule: TipKit `popoverTip` (iOS 18.3 vs 18.5 SDK)

Project Indigo/Bonsai (`com.adobelabs.bonsai_v1.2.1`) built against the iOS 18.5 SDK
imported a TipKit Swift overload that is not present on iOS 18.3, causing a dyld missing
symbol failure at launch even after `MinimumOSVersion` was lowered. The relevant findings:

- The iOS 18.5 SDK `TipKit.swiftinterface` declares the newer overload with optional
  `arrowEdge: SwiftUICore.Edge? = nil`, while iOS 18.3's `TipKit.swiftinterface` has only the
  older public overload with non-optional `arrowEdge: SwiftUICore.Edge = .top`. The newer
  interface marks the old overload `@_disfavoredOverload @_documentation(visibility: private)`
  but it remains exported. Compiling test code with Swift 6.1 confirmed the demangled/mangled
  names differ by an extra `Sg` in the optional-return/argument encoding.
- For arm64, the Swift calling convention for `popoverTip` places `Self` in `x20`, `Self`
  metadata in `x4`, the `Self: View` witness table in `x5`, the `Tip?` existential in `x0`,
  the `Optional<Edge>` value in `w1`, the action closure context in `x3`, the action function
  in `x2`, and the indirect `some View` result in `x8`. `Edge` raw values are
  `top=0, leading=1, bottom=2, trailing=3`; optional `nil` is encoded as raw byte `4` in
  `w1`. A direct call site passing `.bottom` compiles to `mov w1, #2`, while `nil`/default
  compiles to `mov w1, #4`. Rewriting `nil` to `.top` changes only that immediate from `#4`
  to `#0`; explicit edges must be left alone.
- The known rule in `src/iospatcher/swiftcompat.py` finds the two chained-fixups imports
  (`...Sgy...` function and opaque descriptor) from TipKit, verifies the `__stubs` entry and
  arm64 bind slots, finds direct `BL`/`B` call sites, verifies the `w1` setup, renames both
  import strings in place (the old names are shorter, so no table offsets move), and patches
  only `mov w1, #4` setups for the new function to `mov w1, #0`. It refuses ambiguous setup
  instructions, branches into setup, raw pointers to bind slots/stubs, missing stubs, partial
  symbol pairs, non-TipKit bindings, binaries without chained fixups and non-executable
  targets.
- **Caveat about `.tbd` files:** public SDK `.tbd` stub lists omit Swift symbols (including
  the TipKit Swift symbols even in the 18.5 SDK), so absence from a `.tbd` is not evidence
  that a Swift symbol is missing. The `.swiftinterface` files and compiled mangled symbols are
  the appropriate evidence here. Other runtime missing symbols cannot be enumerated from
  `.tbd` lists alone.
- The rewrite was checked against the actual original Bonsai main executable: the resulting
  bytes matched a separately produced candidate (`sha256
  606b575612ad1e92a37799f6b12e3b2fdea50b2b7cc1e1d067879f34eb4f92d1`, 52 bytes changed:
  the two shortened import names and six `mov w1,#0` call-site instructions; the one explicit
  `.bottom` call site stayed unchanged).
- On-device check: the rewritten candidate IPA (only `MinimumOSVersion` and
  `swiftABICompatibility`; no runtime spoofing or dylib) was installed unsigned via TrollStore
  Lite on a jailbroken iPhone XR (iOS 18.3, `iPhone11,8`). The dyld missing-symbol launch
  crash was gone, the app completed its initial setup, and it then displayed an app-level
  "Indigo is not yet supported on this device" screen. That screen is a separate
  `isDeviceSupported` gate and is not a TipKit/Swift ABI failure.

## 6. Known app-level gate: Indigo/Bonsai `isDeviceSupported`

The unsupported-device screen observed on the iPhone XR is produced by an app-level check, not
a missing iOS API:

- The gate is the Swift function
  `_$s50helios_experimental_bonsai_camera_app_device_specs12LensSpecObjcC17isDeviceSupportedSbyFZ`
  at `0x100474858` in the Bonsai v1.2.1 main executable. Its exact 68-byte arm64 body
  (`0xa9bf7bfd 0x910003fd 0xf00242a8 0xf9443d08 0xb100051f 0x540000c1 0x90026228 0xf9436100
  0x9482124a 0xa8c17bfd 0xd65f03c0 0xf00242a0 0x9121e000 0x90000001 0x9120c021 0x9482043b
  0x17fffff6`) lazily resolves the Objective-C `isDeviceSupported` method and returns its
  boolean. `LC_SYMTAB` contains two same-address entries (regular and debug-style), so the
  lookup deduplicates addresses.
- Two direct `BL` callers were found and verified:
  - `CameraAppView.body` (`0x100018a8`) calls it at `0x100018a58` and branches on the result
    (`0x100018a5c: tbz w0,#0,0x100019010`); the false path builds the unsupported-device UI,
    while the true path checks onboarding/permissions and constructs `CameraView`.
  - `AppDelegate.application(_:didFinishLaunchingWithOptions:)` (`0x10001ac9c`) loads
    `LensSpecObjc.shared` at `0x10001aea0`, calls `isDeviceSupported` at `0x10001aea8`, and
    branches on the result at `0x10001aeb0`. The branch target `0x10001b244` is ordinary
    SwiftUI construction code, not the unsupported-device screen.
- No external branch into the function interior and no raw code pointer to the function were
  found. Only internal branch targets are `0x10047486c → 0x100474884` and `0x100474898 →
  0x100474870`.
- `patches.bypassDeviceSupportGate` uses a dedicated fail-closed module
  (`src/iospatcher/devicegate.py`): fast-path no-op when the mangled symbol name is absent;
  otherwise require an arm64/arm64e 64-bit `MH_EXECUTE` slice, resolve exactly one defined
  `N_SECT` address via `LC_SYMTAB`, require it to lie in one executable section, verify the
  exact original 68-byte body (or exact 8-byte patched prefix plus untouched remainder for
  idempotence), verify no branch outside the function enters its interior, and replace only
  the first 8 bytes with `mov w0,#1; ret` (`0x52800020 0xd65f03c0`). Any mismatch raises an
  error and no partial patch is written.
- **Hardware caveat:** Bonsai's `strToDeviceModel` table (31 entries) and its embedded
  camera-characteristics JSON (96 records, 27 models, including iPhone 17/18 families) do not
  include iPhone11,8. The bypass only changes the eligibility result; camera/lens
  initialization for iPhone XR remains unverified and may fail because the app and the
  hardware lack the newer camera capabilities. Runtime device-model spoofing may be needed to
  distinguish those downstream failures, but this is not claimed to provide working camera
  hardware.

## 6.1 Camera device-model fallback: `nextcam::apple::deviceModel`

- Runtime spoofing of `uname().machine` to `iPhone13,3` (v7) made the app open its UI and
  complete setup, but the camera preview was blank/black and the app sometimes crashed.
  New device reports contained six `gpuEvent-Indigo-2026-12-20-*.ips` entries (`bug_type`
  284, `"restart_reason_desc":"BIF0 page fault"`) and no new `Indigo-*.ips` CPU crash report.
  That points to the camera/GPU pipeline faulting on the A12 rather than only an app-level
  model lookup.
- `patches.cameraDeviceModelFallback` (default `false`) is a narrower static alternative in
  `src/iospatcher/camerafallback.py`: it resolves the exact Mach-O C++ symbol
  `__ZN7nextcam5apple11deviceModelEv` via `LC_SYMTAB`, verifies that the function at
  `0x1023da650` matches the exact 124-byte arm64 body (including its two exception landing
  pads) and that no external branch targets its interior, then replaces only the entry with
  `mov w0, #101; ret` (`0x52800ca0 0xd65f03c0`). The rest of the app still sees the real XR.
- Enum 101 is `DEVICE_MODEL_IPHONE_12_PRO`, the oldest embedded model with complete
  camera-characteristics records (enum 100, plain `IPHONE_12`, has no record).
- Tested on one jailbroken iPhone XR: the app opens its UI and completes setup,
  the camera daemon starts streaming and delivers a raw still (`err:0`), but
  Indigo's Metal command buffers abort (`kIOGPUCommandBufferCallbackErrorSubmissionsIgnored`)
  immediately after a `GPURestartReport`; the UI/preview stays black and the
  device freezes/reboots. This is not just missing calibration: it is an A12
  GPU/Metal hard fault on real camera-frame rendering/processing. Memory
  pressure/Jetsam also occurs on the 3 GB device but is secondary.
- **Official support (web search, 2026-12-20):** Adobe's Project Indigo announcement
  (`https://research.adobe.com/articles/indigo/indigo.html`) states the app "runs on all Pro
  and Pro Max iPhones starting from series 12, and on all non-Pro iPhones starting from
  series 14" and warns it does heavy computing with a better experience on newer iPhones.
  DPReview's 2025 Gear of the Year article quotes that the app "uses profiles specifically
  calibrated for each phone and camera module" and notes heavy processing/heat on older
  hardware. The iPhone XR (`iPhone11,8`) is well outside this range, so it has neither a
  calibrated profile nor the newer GPU/ISP/thermal envelope.
- Web search also confirms `BIF0 page fault` (`bug_type` 284 GPU event reports) is a generic
  Apple GPU/AGX fault/lockup signature also seen in other GPU-heavy apps and games, not an
  app-level exception stack. Live syslog of the v8 test confirms the GPU fault directly:
  `ReportCrash` logged `GPURestartReport`, Indigo(Metal) logged
  `kIOGPUCommandBufferCallbackErrorSubmissionsIgnored` on multiple command buffers right
  after real camera frames began streaming, and the device then rebooted. Thus the failure
  arises from the camera/Metal/GPU pipeline on the A12, not from device spoofing.
- Full case study, sanitized patch summary and checksums:
  <https://github.com/MeterCraft/indigo-bonsai-xr-report>.

## 6.2 iPhone SE (3rd generation) on iOS 26.7.1: camera works, compact-screen UI overlap

- A second test device, an iPhone SE (3rd generation, `iPhone14,6`, board `D49AP`,
  A15 Bionic, 4 GB RAM) on stock iOS 26.7.1, was patched with a narrower profile: only
  `bypassDeviceSupportGate` and `cameraDeviceModelFallback` are enabled;
  `minimumOSVersion` and `swiftABICompatibility` are disabled because iOS 26.7.1 already
  provides the TipKit symbol and satisfies the app's iOS 18.5 minimum. As with the XR, the
  SE 3 is absent from Bonsai's device-model table and embedded camera-characteristics data,
  so the fallback uses `DEVICE_MODEL_IPHONE_12_PRO` (enum 101); there is no SE 3 calibration.
- After external signing and installation, the app launches, takes photos and develops them
  successfully (`IDG_20261220_141347_373.jpg`, 3024x4032). This confirms the camera/develop
  pipeline works on the SE 3 with the narrow patches.
- The remaining issue is a UI layout overlap at the SE's 375x667 pt screen:
  - `CameraView.body` phone geometry uses height `min(max(0, H-64), W/0.75) = 500` and
    full width `375` (H = 647 pt geometry height, W = 375 pt). `bottomPanelHeight`
    (`0x10008ee08`) is `max(0, (647 - 64) - 500) = 83 pt`.
  - `CameraUIView.bottomPane` splits the 83 pt panel with the phone row heights
    `0.5*panel = 41.5 pt` each. The mode row and capture row overlap, and the approximately
    67.5 pt shutter ring is clipped by the screen bottom.
  - Decoded `CameraView.body` geometry closure `0x10001d900`: branch at `0x10001d9c8`
    (`b.ne 0x10001da00`) selects the phone branch; the iPad branch uses
    `min(max(0, (H-64) - 140), W/0.75)` height and `width = height*0.75`, yielding a
    332.25x443 pt preview and 140 pt panel on the SE.
  - Decoded row-height sites in the `bottomPane` getter/closure (`0x10009195c`,
    `0x100091fb0`, `0x100093cbc`): `0x100092200` and `0x1000922c8` select
    `isIpad ? min(0.45*panel, 144) : 0.5*panel` and
    `isIpad ? min(0.55*panel, 120) : 0.5*panel`; `0x100093e04` selects the same
    `min(0.55*panel, 120)` value for the inner row. On the SE the iPad branches give rows
    of 63 pt and 77 pt, so the 67.5 pt shutter fits.
  - Other `isIpad` uses were kept on the phone branch: the HUD check at `0x10009141c`
    hides `MacroModeView` on iPad, and `CameraUIView.body` at `0x10009d360` calls
    `BNSAncillaryToolsView.createInitialButtons(isIpad:)` (which omits the Zebra button on
    iPad). The `isIpad ? 30 : 0` value at `0x100091aa8` is passed through closure
    `0x100091fb0` into `0x100092494`, but is overwritten by `EdgeInsets.all(10)` before
    being read, so it is dead and was left unchanged.
- The first on-device candidate (iPad geometry + the three iPad row-height branches,
  `0x10001d9c8` and the three row sites changed to `nop`) fixed the row overlap and shutter
  clipping on the SE 3, and capture/develop still worked. Its screenshot showed a
  ~332.25x443 pt centered preview with ~21.4 pt side borders, which the user found too
  narrow. The follow-up candidate therefore keeps the phone geometry branch
  (full-width 375x500 pt preview at y=84..584) and makes `CameraUIView.bottomPanelHeight`
  (`0x10008ee08`) compute `647 - 7 - 500 = 140 pt` instead of `83 pt` by changing the
  `mov x8,#0xc050000000000000` (`-64.0`) at `0x10008eea4` to `mov x8,#0xc01c000000000000`
  (`-7.0`, `0xd2f80a08` -> `0xd2f80388`). The 140 pt bottom panel overlays the preview's lower
  57 pt, leaving a full-width 375x443 pt visible preview with the same HUD/control layout as
  the tested iPad-row candidate. The phone geometry site is kept as an exact-original guard;
  the four rewrite sites are `0x10008eea4`, `0x100092200`, `0x1000922c8` and `0x100093e04`.
- `patches.cameraUILayoutFix` (default `false`) in `src/iospatcher/camerauilayout.py`
  locates the 40-byte phone-geometry guard context plus the four 40-byte rewrite contexts,
  requires the guard to be exact original, patches the `-64.0` -> `-7.0` immediate and the
  three row-height branches to `nop`, and fails closed on partial, mismatched or earlier
  iPad-geometry layouts. The user confirmed on device that this full-width preview candidate
  shows a nice, large preview and that photo capture and development still work and look good.
- The user also reported that tapping the preview to focus still crashes the app. The SE 3
  crash report `Indigo-2026-12-22-110229.ips` showed `EXC_CRASH`/`SIGABRT` on an AE timer
  thread inside `nextcam::AeGpuBackend::updateTapWeightMask` -> `recreateTexture2dIfStale` ->
  `MTLTextureDescriptorInternal validateWithDevice:` -> `abort`. The `tap_weight_mask`
  texture dimensions are computed as `ae_zsl_frame.width / 4` and `height / 4` (the divisor
  is the integer `AeConfig` field `4`). On a degenerate startup ZSL frame, `rgbFromRawExtents`
  min-clamps the frame to 1x1, so `1 / 4` truncates to 0 and Metal aborts validating the 0x0
  descriptor in `newTextureWithDescriptor:`. No assertion string is present in the `.ips`;
  the zero dimensions are inferred from the Metal validation stack and the dimension math.
- `patches.cameraTapMaskDimensionFix` (default `false`) in `src/iospatcher/cameratapmask.py`
  rewrites the four arm64 dimension-computation instructions at
  `0x1004b411c..0x1004b412b` from `sdiv w8, w21, w23; sxtw x4, w8; sdiv w8, w22, w24;
  sxtw x5, w8` (instruction words `0x1ad70ea8 0x93407d04 0x1ad80ec8 0x93407d05`) to
  `add x8, x21, #4; lsr x4, x8, #2; add x8, x22, #4; lsr x5, x8, #2` (words
  `0x910012a8 0xd342fd04 0x910012c8 0xd342fd05`) so the mask dimensions are at least 1. The
  rule is located by a unique 40-byte context fingerprint at
  `context_vm=0x1004b4110` (site offset 12, length 16; original window
  `a80ed71a047d4093c80ed81a057d4093`, patched `a812009104fd42d3c812009105fd42d3`) and
  fails closed on partial, mismatched or duplicate contexts. Tap focus still runs; degenerate
  frames get a harmless 1x1 mask instead of aborting. A known minor trade-off is that the
  tap-parameter cache can leave that tap with a 1x1 mask until the user taps again. Camera
  capture, photo development and non-tap AE code are untouched. On-device verification on
  the iPhone SE 3 (stock iOS 26.7.1) with the rebuilt full-width + tapfix candidate: the
  owner confirmed that tapping the preview to focus works, nothing crashes anymore, and
  photo capture and development still work and look good.

## 7. Verification status

- The parser, Mach-O injector, ZIP handling, validation, CLI and signing adapters are covered
  by automated Python tests on Linux using real arm64 Mach-O fixtures, `rcodesign` 0.29.0,
  fake `zsign`/`command` scripts and optional real-`zsign` integration tests with generated
  self-signed test credentials. The `zsign` adapter was additionally run manually with real
  `zsign` 1.1.3 and a real (revoked) p12 + in-house provisioning profile; offline validation
  passed and the profile/bundle mismatch was reported as a warning.
- `compat_logic.c` is compiled for the host with `-Wall -Wextra -Werror` and exercised by
  `runtime/tests/test_compat_logic.c` (121 checks).
- `libIOSCompat.dylib` is cross-compiled for `arm64` iOS with `zig` + `ld64.lld`; its structure
  (dylib type, install name, iOS platform, minos 12.0, system-only dependencies,
  `__interpose` size 64 bytes, `__mod_init_func` 8 bytes, header padding) is parsed and
  asserted by `tests/test_runtime.py`.
- `src/iospatcher/swiftcompat.py` is covered by synthetic arm64 Mach-O tests (rewrite bytes,
  idempotence, opt-in behaviour, validation, and fail-closed refusal cases), reproduced the
  expected Bonsai candidate bytes, and was manually launched on a physical iPhone XR (see
  section 5).
- `src/iospatcher/camerafallback.py` is covered by synthetic arm64/arm64e and fat Mach-O
  tests (exact 8-byte rewrite, idempotence, unrelated-binary no-op, config opt-in, atomic
  failure and report fields); the exact original 124-byte body and byte diff were verified
  against the real Bonsai main executable at `0x1023da650`. On-device testing of the
  camera-only fallback is still pending.
- `src/iospatcher/camerauilayout.py` is covered by synthetic arm64/arm64e and fat Mach-O
  tests (guard validation, all four rewrite sites patched, idempotence, unrelated-binary
  no-op, config opt-in, atomic failure, refusal of the earlier iPad-geometry layout and
  report fields); the 40-byte context fingerprints and byte diff were verified against the
  real Bonsai main executable at `0x10001d9c8` (guard), `0x10008eea4`, `0x100092200`,
  `0x1000922c8` and `0x100093e04`. The earlier iPad-geometry candidate was verified on an
  iPhone SE (3rd generation) on stock iOS 26.7.1: row overlap and shutter clipping were
  fixed and capture/develop still worked; the user then confirmed the full-width preview
  candidate shows a large preview with capture/develop still working. The reported
  tap-to-focus crash was diagnosed to the GPU AE tap-weight mask;
- `src/iospatcher/cameratapmask.py` is covered by synthetic arm64/arm64e and fat Mach-O tests
  (40-byte context fingerprint, patch bytes, idempotence, unrelated-binary no-op, config
  opt-in, fail-closed refusal of partial/corrupt/duplicate contexts and report fields); the
  12 changed bytes in 4 ranges were verified against the real untouched Bonsai main executable
  at `0x1004b411c..0x1004b412b` and the encodings were checked with `aarch64-linux-gnu-as`/
  `objdump`. On-device verified on an iPhone SE (3rd generation) on stock iOS 26.7.1: the
  tap-to-focus crash is gone, tapping to focus works, nothing crashes anymore, and capture
  and photo development still work.
- `src/iospatcher/devicegate.py` is covered by synthetic arm64/arm64e and fat Mach-O tests
  (exact 8-byte rewrite, idempotence, unrelated-binary no-op, config opt-in, atomic failure
  and report fields); the exact original body and byte diff were verified against the real
  Bonsai main executable. On-device, the gate bypass let the app reach its UI and setup, but
  the camera preview remained blank/black and the app sometimes crashed; GPU event reports
  (`BIF0 page fault`) were produced rather than a new Indigo CPU crash report. The gate still
  does not add camera hardware or calibration data.
- **It has only minimal physical-device exposure.** One manual load on a physical iPhone XR
  (iOS 18.3, jailbroken, unsigned install) with one app exposed a `dlsym` interposition
  recursion bug in `ic_uname`, which was fixed by switching pass-through calls to direct
  `sysctl` syscalls. Broad runtime behaviour, spoofed values, AMFI/dyld interposition policy
  on stock signed apps, and other OS versions still need device testing before the runtime can
  be considered stable. See [limitations.md](limitations.md).
