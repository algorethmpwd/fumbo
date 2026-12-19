# Releasing Fumbo: unsigned artifacts plus checksums

Fumbo is free and stays free. Code signing is not free:

- macOS notarization needs the Apple Developer Program (paid yearly).
- Windows Authenticode certificates cost money yearly, and EV
  certificates cost more.
- Self-signed certificates do not remove Gatekeeper or SmartScreen
  warnings for other people. Claiming otherwise would be fake trust.

So Fumbo releases are **unsigned binaries with SHA-256 checksums**,
built from public source. That is the honest free route.

## Build a release

Linux or macOS:

```sh
scripts/release/make-release.sh
```

Windows (PowerShell):

```powershell
scripts\release\make-release.ps1
```

Both produce `dist/fumbo-<version>-<os>-<arch>` and `dist/SHA256SUMS`.
CI (`.github/workflows/ci.yml`) builds and tests on Linux, macOS and
Windows and uploads binaries as workflow artifacts.

## Verify a download

```sh
fumbo update verify fumbo-0.6.0-linux-x86_64 --sha256 <hash from SHA256SUMS>
# or without fumbo:
sha256sum -c SHA256SUMS
```

`fumbo update check` is opt-in only: it asks GitHub releases when you
run it, never in the background, and never installs anything. You
download, verify the checksum, and replace the binary yourself.

## First-run warnings (expected)

- Windows SmartScreen: "Windows protected your PC" for unsigned apps.
  Check the checksum matches SHA256SUMS from the release, then
  "More info" then "Run anyway".
- macOS Gatekeeper: right-click the binary, Open, then confirm. Or
  build from source with `cargo build --release`, which avoids the
  quarantine flag entirely.
- Linux: no warning. `chmod +x` the binary and run it.

## If signing ever becomes free

If algorethmpwd later gets signing certificates, sign in the release scripts
and keep publishing checksums. Until then, no fake signing claims.
