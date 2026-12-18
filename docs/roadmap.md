# Roadmap

This roadmap separates what exists today from what still needs verification or implementation.
Priorities can change based on on-device test results.

## Current state (0.1.0)

Implemented and covered by local automated tests:

- Strict JSON global profile (XDG default path, explicit paths, validation warnings/errors,
  `config show|init|edit|validate`).
- Safe IPA handling: ZIP validation (traversal, duplicates, symlinks, device entries, encrypted
  entries), CRC checks, bundle discovery, deterministic repacking preserving entry metadata and
  order, atomic output, input hash verification.
- Info.plist patching (`MinimumOSVersion`, optional removal of
  `UIRequiredDeviceCapabilities`/`UISupportedDevices`) for main app, iOS extensions and app
  clips; watchOS bundles skipped; format preserved; post-patch re-parse verification.
- Mach-O parser and `LC_LOAD_DYLIB` injection into header padding for arm64/arm64e slices;
  fat binary handling with warnings for unsupported slices; refusal of encrypted binaries,
  insufficient/non-zero padding, and conflicting existing dylib files; injection idempotence.
- Optional runtime layer (`libIOSCompat.dylib`): `IOSCompatConfig.plist` generation, UIDevice
  and NSProcessInfo method hooks, `__DATA,__interpose` for `sysctlbyname`,
  `sysctlnametomib`, `sysctl`, `uname`, logging switch, C logic host tests (121 checks),
  cross-compile script with zig + ld64.lld.
- External signing adapters: `rcodesign` (bundle-then-repack; ad-hoc tested with rcodesign
  0.29.0), `zsign` (fake-script tests, optional real `zsign` 1.1.3 integration tests with
  generated self-signed test credentials, manually exercised with real `zsign` 1.1.3 and a
  revoked p12/profile), custom `command` (tested); preflight, cleanup, post-sign validation,
  `--keep-unsigned`, `sign` command.
- Inspection and validation: bundle/binary/Mach-O overview, offline signature parse and
  code-page hash checks, CodeResources seal checks, provisioning-profile summary, profile
  consistency warnings (expired, app-ID/bundle mismatch, team mismatch), structural vs.
  signature error split, `SIGNATURE PENDING` state, consistent "not determined"
  installability reporting.
- CLI with human/JSON outputs, exit codes, `doctor`, `version`.
- Pytest suite with real arm64 Mach-O fixtures; README, configuration example and docs.

Not yet done or verified:

- **No physical-device execution on stock/non-jailbroken iOS.** One manual load on a
  jailbroken iPhone XR (iOS 18.3, unsigned install) exposed a `dlsym` interposition recursion
  bug in `ic_uname`, now fixed with direct `sysctl` syscalls; the fixed build still needs
  verification on stock signed apps and across device/OS versions.
- **No trusted-signing integration test** (no valid Apple certificate available in the dev
  environment). `zsign` 1.1.3 was manually tested with a real but revoked p12/profile, and
  `rcodesign` certificate mode is still only covered with fake executables.
- The CI workflow (`.github/workflows/ci.yml`) covers Python tests, pinned `rcodesign`
  integration, pinned `zsign` 1.1.3 integration, host C tests, runtime cross-rebuild
  validation and a Fedora container smoke test; it has not yet been executed on GitHub Actions
  from this workspace.

## High priority: on-device verification

1. **Physical iPhone test matrix** (jailbreak-free stock device, using a developer-signed
   build with a proper provisioning profile):
   - Confirm the injected dylib loads and the app launches (Console/`devicectl` logs with
     `--runtime-logging`).
   - Verify `UIDevice` hooks (`systemVersion`, `model`, `localizedModel`, `name`) and
     `NSProcessInfo` hooks (`operatingSystemVersion`, `operatingSystemVersionString`,
     `isOperatingSystemAtLeastVersion:`) inside the app.
   - Check whether AMFI/dyld permits the `__DATA,__interpose` table for a third-party signed
     app on stock iOS. If not, decide whether runtime C-level spoofing is still worth
     offering (clearly marked as non-functional under current policy) or document the
     condition prominently.
   - Measure behaviour of `sysctlbyname("hw.machine")`, `hw.product`, `hw.model`, `hw.target`,
     `kern.osproductversion`, `kern.osversion`, `uname()` on several real device/OS versions
     to validate the MIB/name mapping.
2. **Real app tests**: simple Swift/ObjC test app, app with extension and app clip, app with
   Swift runtime and embedded frameworks, app using common third-party SDKs. Record which
   apps work on which older iOS versions and why others fail.
3. **Real certificate signing test** with `rcodesign` and a test p12/provisioning profile
   (self-signed or developer-issued, kept out of the repo) to exercise `--p12-file`,
   `--p12-password-file`, `embedded.mobileprovision` embedding, entitlements and timestamping,
   then install on a registered test device via standard tooling.
4. **Trusted `zsign` test** against a pinned release with a valid (non-revoked) certificate and
   device, including failure modes and password redaction, then install on a registered test
   device. (A revoked-certificate run with 1.1.3 already exercised the signing mechanics.)
5. Document all results in a compatibility/testing matrix.

## Runtime layer improvements (guided by device tests)

- Extend `XCTest`-style or standalone on-device test harness for the runtime hooks.
- Validate and, if needed, refine hardware identifier mapping (`hw.machine` vs `hw.product`,
  `hw.model` vs `hw.target`) per iOS version, ideally making the mapping configurable.
- Evaluate safe additional documented queries only when there is clear demand and no
  anti-tamper/security-bypass implications (for example `NSProcessInfo` properties that are
  purely informational, `UIDevice` other informational selectors, `kern.ostype`). Do not add
  anything intended to defeat attestation, anti-cheat, DRM, license or integrity checks.
- Improve `sysctlnametomib` compatibility: consider returning real MIBs where safe and mapping
  more `sysctl` names, keeping synthetic MIB handling for spoof-only keys.
- Evaluate per-bundle overrides in `IOSCompatConfig.plist` (e.g. extension-specific values)
  and a richer runtime config schema with versioning.
- Handle runtime configuration re-read/override for debugging only if there is a safe,
  documented need.
- Add an on-device diagnostics test target/sample app to the repository (source only, built
  by users with Xcode).

## Validation and inspection improvements

- More complete `CodeResources` verification: nested-code cdhash checks, rule-based
  exclusions, `files2` optional entries, nested bundle seals (extensions/app clips/frameworks).
- Optional CMS structural parsing (ASN.1 length validation, certificate summary extraction,
  signer info presence) while keeping the explicit disclaimer that Apple trust is never
  verified. Never label output "installable".
- Include validation of `embedded.mobileprovision` basic fields against `Info.plist`
  bundle ID and entitlements (informational warnings, not trust).
- Expand compatibility-layer checks (e.g. detect duplicate `LC_LOAD_DYLIB` paths, config
  drift between main app and injected nested bundles, minimum dylib version checks).
- Versioned JSON report schemas and documented schema files; add JSON output tests for every
  command.
- Better human summaries for fat binaries, watch bundles and multi-bundle apps.

## Patcher and archive robustness

- Optional support for lowering `LC_BUILD_VERSION` `minos`? Only if research and device tests
  show it is useful and safe; the default would stay non-destructive with explicit opt-in and
  warnings. Currently deliberately unsupported.
- Investigate header-padding exhaustion for real-world binaries (e.g. large Swift apps):
  document typical results; if shifting is ever considered, it must be a well-tested opt-in
  with full Mach-O offset relocation, not a default.
- Investigate support for `arm64e`-specific dylib builds/signing nuances (the current dylib
  target is arm64, which dyld should load in arm64e processes).
- Optional dry-run mode (`--dry-run`) reporting planned changes without writing an output.
- Additional archive hygiene checks (e.g. Zip64 edge cases, unusual extra fields) based on
  real-world failure reports.
- Performance work for large IPAs (streaming extraction/repack where safe).

## Signing

- Add optional `--entitlements`/profile validation warnings.
- Provide documented sample wrapper scripts for custom `command` signers.
- Test and document `rcodesign` version compatibility range; pin/recommend tested versions.
- Support explicit `timestampUrl` behaviour notes per signer (default vs `"none"`).
- Never include signing private keys or certificates in the repo or test fixtures that could
  be mistaken for Apple-issued credentials; if a self-signed p12 is used in tests, generate it
  at test time.

## CLI, packaging and documentation

- Shell completion generation (bash/zsh/fish) and a man page.
- Optional config override flags (e.g. `--minimum-version`, `--device-model`) for one-off
  runs, keeping the profile as the source of truth.
- Publish sdist/wheel (package data already includes the dylib); verify installation from a
  wheel in a clean Fedora environment.
- Expand the CI workflow: Python 3.12/3.13/3.14 matrix, Fedora container, host C tests with
  sanitizers, optional rcodesign integration job, runtime rebuild reproducibility check
  (documentable hash drift from linker UUID/temp paths, or make the build fully deterministic
  with linker flags).
- More usage examples: real-world workflows, troubleshooting guide, FAQ, an on-device testing
  guide, migration notes for profile schema changes.
- Create releases with changelogs and record the SHA-256 of the bundled dylib.

## Explicit non-goals

- Bypassing Apple code-signing trust, provisioning, Activation Lock, App Store purchase/DRM,
  FairPlay decryption, anti-cheat, anti-tamper, attestation or jailbreak detection.
- Providing or distributing signed IPAs, certificates, provisioning profiles or decrypted
  apps.
- Jailbreak-only installation methods or system-wide modification.
- Guaranteeing installability or runtime compatibility; the tool reports what it verified and
  what remains unknown.
