# External signing

`iospatcher` does **not** implement Apple code signing. It prepares an unsigned patched IPA and,
when configured, runs an external signer on a private workspace copy, validates the result and
publishes it atomically.

Signing is what turns a patched IPA into something that can even be considered for installation
on a stock iPhone. An unsigned IPA, and an ad-hoc signed IPA, are **not installable on a stock,
non-jailbroken iPhone**. Even with a real Apple-issued certificate and matching provisioning
profile, this tool cannot verify Apple's trust evaluation, certificate validity/revocation,
profile/device matching or App Store checks. `installable_on_stock_device` is always reported
as `null` ("not determined").

## When signing runs

| `signing.tool` | no flag | `--sign` | `--no-sign` |
| --- | --- | --- | --- |
| `none` | patch unsigned | error: signing requested but tool is `none` | patch unsigned |
| `rcodesign` / `zsign` / `command` | sign during `patch` | sign during `patch` | patch unsigned; signer is not checked or run |

`iospatcher sign INPUT -o OUTPUT` requires a configured tool (`rcodesign`, `zsign` or `command`);
with `none` it fails immediately.

When signing is requested, prerequisites are checked **before** any patching work:

- `rcodesign`/`zsign`: the tool must be found in `PATH` or at `signing.binary`.
- `signing.p12`: file must exist; if `passwordEnv`/`password` is needed, the password is
  resolved now so a missing environment variable fails early.
- `signing.provisioningProfile` and `signing.entitlements`: if set, files must exist.
- `zsign`: `signing.p12` and `signing.provisioningProfile` are required (also enforced by the
  profile schema).
- `command`: non-empty argv containing `{input}` and `{output}`; `command[0]` must resolve via
  `PATH` or be an existing executable path (or be a placeholder). The command is executed
  directly as an argv list — **no shell** is involved.

## `rcodesign` (apple-codesign)

Configure:

```json
{
  "signing": {
    "tool": "rcodesign",
    "binary": null,
    "p12": null,
    "passwordEnv": "IOSPATCHER_P12_PASSWORD",
    "provisioningProfile": null,
    "entitlements": null,
    "teamName": null,
    "timestampUrl": null
  }
}
```

How it works in `patch`:

1. The unsigned patched IPA is repacked in the private workspace (also used as the
   `--keep-unsigned` backup).
2. If `signing.provisioningProfile` is set, it is copied to
   `Payload/<App>.app/embedded.mobileprovision` (mode `0644`) inside the extracted workspace
   before signing.
3. `rcodesign sign` is invoked on the extracted main app bundle:
   - `--p12-file <p12>` when `signing.p12` is configured,
   - `--p12-password-file <temp file>` when a password is set (a mode-0600 temporary file
     inside the private workspace; deleted in a `finally` block — unlike `zsign`, the password
     is not put on the command line),
   - `--team-name`, `--timestamp-url`, `--entitlements-xml-file` when configured,
   - `<app_dir> <signed_dir>`: rcodesign writes the signed bundle to a sibling directory,
4. On success the signed bundle replaces the extracted bundle (with rollback on swap failure),
   and the patched root is repacked into the final output using the deterministic repacker.

Without `signing.p12`, `rcodesign sign` performs **ad-hoc** signing. The tool records
`adhoc: true`, warns that the output is not installable on a stock device, and the validation
report's signature state is `ad-hoc`.

Notes and caveats:

- `rcodesign` 0.29.0 is the version used for integration tests. Ad-hoc `patch` and `sign` runs
  against real arm64 fixture IPAs are tested; the resulting signatures verify offline
  (CodeDirectory page hashes, CodeResources seal) and tampering is detected.
- Certificate (`p12`) signing via `rcodesign` is implemented and its command line/preflight
  are covered by tests with a fake executable, but a real p12 certificate run was not
  exercised in this environment (no developer certificate available). Validate the output of a
  first real run carefully.
- By default `rcodesign` may contact Apple's timestamp server when signing with a certificate.
  Set `timestampUrl` to `"none"` to disable timestamping or to another URL if your workflow
  requires it.
- `rcodesign` signs not only the main executable but also nested bundles it finds; the whole
  signed bundle is then repacked by `iospatcher`. The repacker preserves the bundle's entries
  and metadata; new files (if any) get deterministic metadata.
- `provisioningProfile` is copied as-is to `embedded.mobileprovision`. Ensure it matches the
  app's bundle identifier, entitlements, team and target device; `iospatcher` does not
  generate or modify provisioning profiles.

## `zsign`

Configure:

```json
{
  "signing": {
    "tool": "zsign",
    "binary": null,
    "p12": "/path/to/cert.p12",
    "passwordEnv": "IOSPATCHER_P12_PASSWORD",
    "provisioningProfile": "/path/to/profile.mobileprovision",
    "entitlements": null
  }
}
```

`signing.p12` and `signing.provisioningProfile` are mandatory for this tool. The command is:

```text
zsign -f -k <p12> -m <provisioningProfile> -o <temp-output-ipa> [-p <password>] [-e <entitlements>] <input-ipa>
```

- `-f` forces signing; `-k` is the p12; `-m` the provisioning profile; `-o` the output;
  optional `-p` password and `-e` entitlements.
- `zsign` only accepts the password on its command line. The command is never logged with the
  real password: the failure formatter replaces the password argument with `***` before
  producing an error message.
- The input is a private copy of the unsigned patched IPA in the workspace.
- Automated tests exercise the adapter against fake executables that mimic the command line and
  failure modes, plus real-`zsign` integration tests (skipped unless `zsign` is in `PATH` or
  `IOSPATCHER_ZSIGN` is set and `openssl` is available) that generate a throwaway self-signed
  CA/leaf p12 and CMS-wrapped profile at test time. In addition, `zsign` 1.1.3 was run manually
  on patched fixture IPAs with a real (revoked) p12 certificate and an in-house provisioning
  profile: both `patch` and `sign` produced IPAs that passed offline validation
  (`cms-self-consistent`, CodeResources seal matching, profile embedded). That certificate is
  revoked (Apple OCSP reports `revoked`), so the result was **not installable**; no valid
  Apple-issued certificate has been tested.
- `zsign` does not check that the app's bundle identifier matches the provisioning profile's
  application identifier unless you also pass its `-b` option. `iospatcher` does not pass `-b`
  and does not rewrite bundle identifiers; instead, validation emits a warning when the
  embedded profile's application identifier does not match the app bundle ID (an unsigned
  patched fixture signed with a profile for a different bundle ID triggers this warning).
  Make the app's bundle ID/entitlements match your profile, or wrap `zsign` with an appropriate
  command, before expecting a device to accept it.
- Verify compatibility with the `zsign` version you install; only 1.1.3 has been tried.

## Custom `command`

Configure an argv list with placeholders:

```json
{
  "signing": {
    "tool": "command",
    "p12": "/path/to/cert.p12",
    "provisioningProfile": "/path/to/profile.mobileprovision",
    "entitlements": "/path/to/entitlements.plist",
    "command": ["/usr/local/bin/my-signer", "--in", "{input}", "--out", "{output}", "--p12", "{p12}", "--profile", "{provisioningProfile}", "--entitlements", "{entitlements}"]
  }
}
```

Substitutions are literal within each argument:

| Placeholder | Value |
| --- | --- |
| `{input}` | Private copy of the unsigned patched IPA. |
| `{output}` | Temporary output path the command must create. |
| `{p12}` | `signing.p12` path (error if unset and placeholder used). |
| `{provisioningProfile}` | `signing.provisioningProfile` path (error if unset and placeholder used). |
| `{entitlements}` | `signing.entitlements` path (error if unset and placeholder used). |

The command is run directly (no shell), so a shell wrapper is needed if you want pipelines or
shell features. It must return exit status 0 and produce a non-empty output file that is a
valid ZIP containing `Payload/`. Timeout is 1800 seconds.

## Failure handling

- If the signer fails (non-zero exit, timeout, missing executable, missing/empty/non-ZIP output
  without `Payload/`), or post-sign validation fails, the temporary output is deleted and no
  final output is written. If a previous output existed and `--force` was used, it is left
  untouched until the very end.
- With `--keep-unsigned`, a signer failure preserves the unsigned patched IPA at
  `<output-stem>.unsigned.ipa` (e.g. `game-patched.ipa` → `game-patched.unsigned.ipa`) and
  mentions the path in the error. The backup is refused if it would resolve to the input or
  output file. The preserved file is **not signed and not installable**.
- After signing, `validate_ipa` is run on the published-form IPA. If `valid` is false, the
  output is removed and `ValidationError` is raised (even if the signer exited 0).
- When `--sign` is not used and the output is unsigned, stale signatures from a previously
  signed input are tolerated with a warning; structural errors still fail the run and remove
  the output.
- The final output is published atomically. The input's SHA-256 is checked again before
  success is reported; a mismatch removes the output and fails the run.

## `iospatcher sign` details

- For `rcodesign`, the input IPA is extracted to a temporary workspace, the main app bundle is
  signed and then repacked into the output (same pattern as `patch`, without metadata/runtime
  changes).
- For `zsign`/`command`, the input is copied into the workspace and the signer writes a
  temporary output that is validated (ZIP CRC and `Payload/` presence), moved into place,
  post-validated and reported.
- The input must be a structurally readable IPA (`IpaArchive.verify_integrity` runs first).
  Signing does not validate whether the input was patched by `iospatcher`; it can sign any IPA
  your signer accepts.
- Reports (`--json`/`--report`) include `signing` details, `validation`, output hash/size and
  warnings; secrets are never included.

## What real installation on a stock device also requires

Beyond this tool's scope and outside its guarantees:

- a valid Apple Developer signing certificate (or another signing identity accepted by the
  target device's trust configuration),
- a provisioning profile whose App ID/bundle identifier, entitlements, team ID and
  certificate match the app,
- for development/ad-hoc distribution profiles, the target device's UDID included in the
  profile (or a distribution/enterprise profile where applicable),
- compatible entitlements (extensions/app clips, app groups, keychain groups, push, etc. must
  be covered by the profile and certificate),
- an installation path that accepts the signed IPA (e.g. Xcode devices window, Apple
  Configurator, or another tool that works with your developer account),
- an app that does not depend on DRM/decryption, anti-tamper/attestation or APIs missing from
  the older iOS version.

If any of those are wrong, installation or launch can still fail or the app can crash. Check
the target device logs (Console/`devicectl`) when testing.
