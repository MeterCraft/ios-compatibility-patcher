# Runtime compatibility layer (`libIOSCompat.dylib`)

The optional runtime layer is a small arm64 iOS dynamic library written in C without the Apple
SDK. When injected into an app it reads `IOSCompatConfig.plist` from the app bundle and makes
a limited, documented set of system queries report the configured device/OS values instead of
the real ones.

It runs inside the normal, non-jailbroken app process: the patcher adds
`Frameworks/libIOSCompat.dylib`, writes `IOSCompatConfig.plist`, and adds an `LC_LOAD_DYLIB`
load command so dyld loads the dylib at launch. Nothing is installed system-wide and no
jailbreak is required or supported.

> **Status:** cross-compiled and structurally verified on Linux; logic unit-tested on the host.
> One manual load on a physical iPhone XR (iOS 18.3, jailbroken/unsigned install) exposed and
> led to a fix for a `dlsym` interposition recursion bug (now replaced by direct `sysctl`
> syscalls); broad device testing, spoofed-value verification and the stock-iOS AMFI
> `allowInterposing` behaviour remain unverified. Treat runtime spoofing as experimental. See
> [limitations.md](limitations.md).

## Files added to the IPA

| Path | Purpose |
| --- | --- |
| `Payload/<App>.app/Frameworks/libIOSCompat.dylib` | The runtime library (arm64, min iOS 12.0, install name `@rpath/libIOSCompat.dylib`). |
| `Payload/<App>.app/IOSCompatConfig.plist` | Binary plist with the spoof configuration (written even if the main executable already linked the dylib). |
| `Payload/<App>.app/PlugIns/*.appex/IOSCompatConfig.plist` | Only with `patches.injectIntoExtensions: true`; read by the extension's own copy of the process-level dylib. |
| `Payload/<App>.app/AppClips/*.app/IOSCompatConfig.plist` | Same, for app clips. |

Load commands added:

- Main executable: `@executable_path/Frameworks/libIOSCompat.dylib`
- Extensions / app clips (only when `injectIntoExtensions` is true): a `@loader_path` path to
  the main app's `Frameworks/libIOSCompat.dylib`, e.g.
  `@loader_path/../../Frameworks/libIOSCompat.dylib` for
  `Payload/App.app/PlugIns/Widget.appex/Widget`. The number of `..` segments is computed from
  the executable's directory relative to the main app.

Extensions and app clips run in separate processes, so they do **not** inherit the main app's
hooks. When they exist and `injectIntoExtensions` is false, the patcher prints a warning
listing the bundles that were not injected.

Injection is skipped with a warning if both `spoofDeviceInformation` and
`spoofSystemVersion` are false (nothing for the dylib to do), and no runtime is installed if
`injectCompatibilityLayer` is false.

## Configuration plist

The dylib reads `IOSCompatConfig.plist` from the main bundle of the process it is loaded into
(`[[NSBundle mainBundle] pathForResource:@"IOSCompatConfig" ofType:@"plist"]`) using
`dictionaryWithContentsOfFile:`. Keys:

| Key | Type | Default if missing | Meaning |
| --- | --- | --- | --- |
| `Enabled` | boolean | `true` | Master switch. If false or invalid, the dylib does nothing and passes all calls through. |
| `SpoofDeviceInformation` | boolean | `false` | Enables device-related hooks (UIDevice model/name, `hw.machine`/`hw.product`/`hw.model`/`hw.target`, `uname().machine`). |
| `SpoofSystemVersion` | boolean | `false` | Enables OS-version hooks (UIDevice systemVersion, NSProcessInfo, `kern.osproductversion`, optional build/kernel strings). |
| `DeviceModel` | string | `""` | Product model, e.g. `iPhone15,2` / `iPad13,4`. Required when device spoofing is enabled. Max 31 bytes stored. |
| `DeviceMachine` | string | `""` | Board/target identifier, e.g. `D73AP`. Required when device spoofing is enabled. Max 31 bytes stored. |
| `DeviceName` | string | `""` | User-visible device name. Required when device spoofing is enabled. Max 127 bytes stored. |
| `IOSVersion` | string | `""` | iOS version, 1–3 numeric components (e.g. `17.0` or `16.6.1`). Required when system spoofing is enabled. |
| `IOSBuild` | string | `""` | Optional build number (`21A329` style). Empty means pass through the real value. |
| `IOSKernelVersion` | string | `""` | Optional kernel release (`23.0.0` style). Empty means pass through the real value. |
| `Logging` | boolean | `false` | Writes `[IOSCompat] ...` lines to stderr (fd 2). Set via `iospatcher patch --runtime-logging`. |

Validation rules implemented in C (`ic_config_finalize`) and mirrored in Python
(`iospatcher.runtime.validate_runtime_config`):

- At least one of the two spoof flags must be true when `Enabled` is true, otherwise the
  layer is inactive.
- With `SpoofDeviceInformation`: model, machine and name must be non-empty printable strings.
- With `SpoofSystemVersion`: `IOSVersion` must parse as 1–3 dot-separated numeric components
  (each ≤ 9999, no trailing dot); `IOSBuild`, if set, must match `[0-9]{1,2}[A-Z][0-9]{1,5}[a-z]?`;
  `IOSKernelVersion`, if set, must match `digits.digits.digits`.
- If config is missing, unreadable, disabled or invalid, all hooks stay inactive and calls are
  passed through unchanged. With `Logging` on, a message explains whether the layer is active.

The C implementation uses fixed-size buffers and safe truncation (`ic_strlcpy`); the values
written by the patcher come from the strictly validated profile, so normal values fit easily.
The Python validator also checks type errors and reports all problems at once for `inspect`
and `validate`.

## Intercepted interfaces

Only the following are intercepted. Everything else passes through to the original
implementation.

### Objective-C methods (public runtime API)

Installed from the dylib constructor only when the layer is active, via `objc_getClass`,
`class_getInstanceMethod`, `method_setImplementation`. No method swizzling beyond these exact
selectors is done.

| Class / selector | Gated by | Result |
| --- | --- | --- |
| `-[UIDevice systemVersion]` | `SpoofSystemVersion` | `NSString` with `IOSVersion` formatted short (`17.0`, or `17.0.1` when the patch component is non-zero). |
| `-[UIDevice model]` | `SpoofDeviceInformation` | `iPhone`, `iPad` or `iPod`, chosen from the prefix of `DeviceModel`. |
| `-[UIDevice localizedModel]` | `SpoofDeviceInformation` | Same family string as `-model`. |
| `-[UIDevice name]` | `SpoofDeviceInformation` | `DeviceName`. |
| `-[NSProcessInfo operatingSystemVersion]` | `SpoofSystemVersion` | `NSOperatingSystemVersion` struct `{major, minor, patch}` from `IOSVersion`. |
| `-[NSProcessInfo operatingSystemVersionString]` | `SpoofSystemVersion` | `Version <short version> (Build <IOSBuild>)` if build is set, else `Version <short version>`. |
| `-[NSProcessInfo isOperatingSystemAtLeastVersion:]` | `SpoofSystemVersion` | Compares the configured version against the requested struct; returns `NO` if the requested version has negative components. |

Gating behaviour:

- `SpoofDeviceInformation` false → no `UIDevice` model/localizedModel/name hooks and no device
  sysctl spoofing.
- `SpoofSystemVersion` false → no `UIDevice systemVersion`, no `NSProcessInfo` hooks and no OS
  sysctl/uname-release spoofing.

Hook installation is best-effort: if `UIDevice` or `NSProcessInfo` is not present in the
process, that hook group is skipped (logged when logging is enabled). Original IMPs are not
chained because these methods return configured constants.

### C functions via dyld `__DATA,__interpose`

The dylib has a 4-entry interposition table (64 bytes in `__DATA,__interpose`): replacements
`ic_sysctlbyname`, `ic_sysctlnametomib`, `ic_sysctl`, `ic_uname` paired with the libSystem
symbols `sysctlbyname`, `sysctlnametomib`, `sysctl`, `uname`.

When a spoofed field is not active or the name is not covered, the wrappers do **not** look up
the original libSystem functions through `dlsym()`. dyld applies `__DATA,__interpose` to
`dlsym()` lookups as well, so the first version of this dylib resolved `uname` (and likewise
`sysctl`/`sysctlbyname`) back to its own replacement and recursed until the stack overflowed on
a real device. Instead, `runtime/src/ioscompat.c` issues the XNU `sysctl` syscall directly
(arm64 `svc #0x80`, syscall number 202) through a small raw-syscall bridge and replicates the
user-space behaviour of libSystem's `sysctl()` (`CTL_USER`, `KERN_EXEC`),
`sysctlbyname()`/`sysctlnametomib()` (name-to-OID lookup) and `uname()` (five sysctl queries
plus `version` newline cleanup). No `dlsym` import is needed.

Consequence: pass-through calls bypass other `__DATA,__interpose` replacements (including
jailbreak tweaks) and libc-level wrappers for `sysctl`/`uname`; they still reach the same
kernel interfaces with libSystem-compatible argument and error semantics.

| Interface / key | Gated by | Spoofed value |
| --- | --- | --- |
| `sysctlbyname("hw.machine")`, `sysctlbyname("hw.product")` | `SpoofDeviceInformation` | `DeviceModel` |
| `sysctlbyname("hw.model")`, `sysctlbyname("hw.target")` | `SpoofDeviceInformation` | `DeviceMachine` |
| `sysctlbyname("kern.osproductversion")` | `SpoofSystemVersion` | `IOSVersion` |
| `sysctlbyname("kern.osversion")` | `SpoofSystemVersion` and non-empty `IOSBuild` | `IOSBuild` (otherwise real value) |
| `sysctlbyname("kern.osrelease")` | `SpoofSystemVersion` and non-empty `IOSKernelVersion` | `IOSKernelVersion` (otherwise real value) |
| `sysctl({CTL_HW=6, HW_MACHINE=1})`, `sysctl({6, HW_PRODUCT=27})` | `SpoofDeviceInformation` | `DeviceModel` |
| `sysctl({6, HW_MODEL=2})`, `sysctl({6, HW_TARGET=26})` | `SpoofDeviceInformation` | `DeviceMachine` |
| `sysctl({CTL_KERN=1, KERN_OSVERSION=65})` | `SpoofSystemVersion` and non-empty `IOSBuild` | `IOSBuild` |
| `sysctl({1, KERN_OSRELEASE=2})` | `SpoofSystemVersion` and non-empty `IOSKernelVersion` | `IOSKernelVersion` |
| `sysctl({0x4943, field})` (synthetic MIB) | corresponding flag/value | matching spoofed value |
| `sysctlnametomib(name, ...)` for spoofed names | corresponding flag/value | returns synthetic MIB `{0x4943, field}` and size 2 |
| `uname(&buf)` → `machine` | `SpoofDeviceInformation` | `DeviceModel` |
| `uname(&buf)` → `release` | `SpoofSystemVersion` and non-empty `IOSKernelVersion` | `IOSKernelVersion` |

Details:

- `kern.osproductversion` is not reachable through a numeric MIB entry in the paths covered
  here; it is handled by name (`sysctlbyname`/`sysctlnametomib`) and via the synthetic MIB.
- `sysctl()` with real MIBs does not cover `kern.osproductversion`; the runtime only returns
  `IOSVersion` for it by name (or synthetic MIB). Other MIB numbers pass through.
- Output semantics for spoofed sysctl strings mirror XNU's `sysctl_old_user`:
  - `oldp == NULL`: `*oldlenp` is set to required bytes (`strlen + 1`), returns 0.
  - Buffer too small: returns `-1` with `errno = ENOMEM`, does not touch the buffer, and sets
    `*oldlenp = 0`.
  - Buffer large enough: copies the string and NUL, sets `*oldlenp` to bytes written, leaves
    the rest of the buffer untouched.
  - Writing a spoofed field (`newp != NULL` or `newlen != 0`) fails with `EPERM`.
  - Invalid arguments for a spoofed sysctl (null pointers): `EFAULT`/`EINVAL` as appropriate.
- `sysctlnametomib` with a spoofed name requires a non-NULL `mibp`/`sizep` (`EFAULT`), at least
  two slots (`ENOMEM` otherwise), writes two ints and returns 0.
- `sysctl()` pass-through replicates libSystem's user-space handling of `CTL_USER` (POSIX
  limits) and `KERN_EXEC` (`"/"`), then calls the kernel `sysctl` syscall directly. Other
  `sysctl` MIBs are forwarded unchanged to the kernel.
- `sysctlbyname()` pass-through performs the same two-step name-to-OID kernel lookup as
  libSystem (`{CTL_UNSPEC=0, 3}`), then issues the kernel `sysctl` syscall for the resulting
  OID.
- `sysctlnametomib()` pass-through performs the same name-to-OID kernel lookup and preserves
  libSystem's `sizep` unit conversion between ints and bytes.
- `uname()` fills the struct with the same five kernel `sysctl` queries libSystem uses
  (`KERN_OSTYPE`, `KERN_HOSTNAME`, `KERN_OSRELEASE`, `KERN_VERSION`, `HW_MACHINE`) and performs
  the same newline/tab cleanup in `version`. A failure from any of those queries is returned
  unchanged (with `errno` from the kernel). On success it overwrites only `machine` and/or
  `release` (fixed 256-byte fields, safely truncated).

### Not intercepted (examples)

- Any `sysctl` key other than those listed above (`hw.ncpu`, `hw.memsize`, `kern.hostname`,
  `kern.boottime`, `hw.machine_arch`, ...), and any Objective-C/Swift/C APIs not listed here:
  UIKit `UIDevice` other properties (`identifierForVendor`, `batteryLevel`, ...),
  `NSProcessInfo` other properties (`processorCount`, `physicalMemory`, `thermalState`,
  `processInfo` environment, ...), MobileGestalt, `IOService`/IOKit, `NSLocale`, screenshots,
  Screen size/scale, Game Center, StoreKit, device check/attestation APIs, App Store receipts,
  network interfaces, etc. These return the real device's values.
- Direct system calls (`syscall(2)`), sysctls performed inside system daemons or other
  processes, kernel-side checks, and Apple services that validate device/OS metadata
  server-side.
- Security/anti-tamper/anti-cheat/DRM/attestation logic. This tool is not a bypass tool and
  makes no attempt to defeat such checks; apps that verify device integrity or signatures may
  refuse to run or detect the modifications.
- dyld's `__DATA,__interpose` table is subject to AMFI's `allowInterposing` policy (see
  [research.md](research.md)). If that policy denies interposition in the process, the
  sysctl/uname hooks are skipped by dyld and only the Objective-C hooks take effect. Verify on
  target hardware before relying on C-level interception.
- The runtime does not change `LC_BUILD_VERSION minos`, OS feature availability, available
  symbols/frameworks, or the behaviour of APIs introduced after the real iOS version.

## Loading sequence

1. dyld loads the app executable and its dependencies, including `libIOSCompat.dylib`.
2. dyld applies `__DATA,__interpose` entries (subject to `allowInterposing`) through
   `Loader::interpose` as symbols are bound.
3. The dylib's constructor (`__attribute__((constructor))`, stored in `__mod_init_func`) runs:
   - creates an `NSAutoreleasePool` if `NSAutoreleasePool` exists,
   - loads and validates `IOSCompatConfig.plist` from the main bundle,
   - if active, installs the Objective-C method hooks,
   - drains the pool.
4. Later app code sees the intercepted values.
5. At process exit, no cleanup is performed (the replaced IMPs live for the process lifetime,
   which is normal for injected hook libraries).

## Inspecting and validating the wiring

`iospatcher inspect` and `iospatcher validate` check:

- `Frameworks/libIOSCompat.dylib` exists in the main app,
- each injected bundle root has an `IOSCompatConfig.plist` that parses and passes
  `validate_runtime_config`,
- the executable has an `LC_LOAD_DYLIB` for `libIOSCompat.dylib`,
- warnings appear for a present dylib without a config, for a config present in the main app
  without the dylib or without the load command, and for malformed configs.

These checks verify static wiring and config validity only; they cannot verify that a real iOS
process loads or honours the hooks.

## Building the dylib

The checked-in `src/iospatcher/resources/libIOSCompat.dylib` is built from:

- `runtime/src/compat_logic.{h,c}` — portable, platform-header-free logic (string/version
  validation, sysctl MIB mapping, XNU-compatible output sizing, uname field updates).
- `runtime/src/ioscompat.c` — platform glue: Objective-C runtime calls via `objc_msgSend`,
  direct arm64 syscall bridge for `sysctl`/`sysctlbyname`/`sysctlnametomib`/`uname`
  pass-through (no `dlsym`), interposition table, constructor.
- `runtime/stubs/libSystem.tbd`, `runtime/stubs/libobjc.tbd` — minimal TAPI stubs describing
  only the imported symbols; these are link-time declarations, not Apple code.

Build recipe: `scripts/build_runtime.sh` (see [usage.md](usage.md#rebuilding-the-runtime-dylib-optional)
for Fedora prerequisites). It compiles for `aarch64-ios.12.0` with `-O2 -fno-stack-protector
-fno-sanitize=all -fvisibility=hidden` and links with `ld64.lld` as a dylib with install name
`@rpath/libIOSCompat.dylib`, current/compatibility version 1.0.0, header padding 0x100. The
shipped file has `LC_BUILD_VERSION` platform iOS, minos 12.0, sdk 17.0, only libSystem/libobjc
dependencies, and no code signature (the external signer signs it as part of the app bundle).
Its SHA-256 is recorded by `iospatcher doctor` and in test reports.

Host C tests:

```bash
gcc -std=c99 -Wall -Wextra -Werror -I runtime/src \
    runtime/tests/test_compat_logic.c runtime/src/compat_logic.c -o test_compat_logic
./test_compat_logic
```

The test binary exercises 121 checks covering version parsing/formatting, config validation,
name/MIB mapping, XNU sysctl output semantics/errno values, uname updates and boundary cases.
