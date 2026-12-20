# Installing Fumbo with Homebrew or apt

Free routes, no paid accounts. Both install the same release binaries as
the direct downloads, and Fumbo still silent-updates itself in app.

## Homebrew (macOS / Linux)

```bash
brew install algorethmpwd/fumbo/fumbo
```

That taps `algorethmpwd/homebrew-fumbo` automatically. The formula is
binary-only: macOS Apple silicon zip and Linux x86_64 tarball from the
GitHub release, SHA-256 pinned. Source of truth for the formula is
`packaging/homebrew/Formula/fumbo.rb` in this repo; the tap repo carries
a copy plus a scheduled bump workflow that reads asset digests from the
GitHub release API (`scripts/update-homebrew-formula.py`).

Not in homebrew-core: core needs notability (stars/forks/watchers) and a
source build. A personal tap is the free route today; core can be tried
later once the repo grows.

## apt (Debian / Ubuntu)

Signed repository hosted on GitHub Pages from `docs/apt/`:

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://algorethmpwd.github.io/fumbo/apt/fumbo-archive-keyring.gpg | sudo tee /etc/apt/keyrings/fumbo.gpg >/dev/null
echo "deb [signed-by=/etc/apt/keyrings/fumbo.gpg] https://algorethmpwd.github.io/fumbo/apt stable main" | sudo tee /etc/apt/sources.list.d/fumbo.list
sudo apt update && sudo apt install fumbo
```

Signing key fingerprint:
`6438 3711 59B3 BB0B B68B A864 A493 4623 D3E4 CF94`
(algorethmpwd, ed25519, sign-only). Public keyring is in `docs/apt/`;
the private key never lives in the repo - CI reads it from the
`FUMBO_APT_GPG_PRIVATE_KEY` Actions secret.

Rebuild/refresh the repo for a new deb:

```bash
FUMBO_APT_GPG_KEY=/path/to/private-key.asc \
  scripts/build-apt-repo.sh fumbo_X.Y.Z_amd64.deb
```

That rewrites `docs/apt/` (pool keeps only the newest deb, Packages,
Release, InRelease, Release.gpg, public keyring). The workflow in
`packaging/workflows/apt-repo.yml` does the same on every published
release once copied to `.github/workflows/apt-repo.yml` and the secret
is added.

Not in Debian/Ubuntu official archives: that needs a Debian maintainer
upload and review. A signed personal repo is the free route today.
