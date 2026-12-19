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
  `.bottom` call site stayed unchanged). The candidate IPA has **not been installed/launched
  on the iPhone XR yet** because the device was disconnected, so on-device success remains
  unverified.

## 6. Verification status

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
  idempotence, opt-in behaviour, validation, and fail-closed refusal cases) and reproduced the
  expected Bonsai candidate bytes; physical launch verification is pending as noted above.
- **It has only minimal physical-device exposure.** One manual load on a physical iPhone XR
  (iOS 18.3, jailbroken, unsigned install) with one app exposed a `dlsym` interposition
  recursion bug in `ic_uname`, which was fixed by switching pass-through calls to direct
  `sysctl` syscalls. Broad runtime behaviour, spoofed values, AMFI/dyld interposition policy
  on stock signed apps, and other OS versions still need device testing before the runtime can
  be considered stable. See [limitations.md](limitations.md).
