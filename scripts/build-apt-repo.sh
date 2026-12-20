#!/usr/bin/env bash
# Build/refresh the signed Fumbo apt repository under docs/apt/.
# Served by GitHub Pages at https://algorethmpwd.github.io/fumbo/apt
#
# Usage: scripts/build-apt-repo.sh path/to/fumbo_X.Y.Z_amd64.deb
# Signing key: $FUMBO_APT_GPG_KEY (armored private key file) or an
# already-imported key in $GNUPGHOME. Private key never lives in the repo;
# in CI it comes from the FUMBO_APT_GPG_PRIVATE_KEY secret.
set -euo pipefail
cd "$(dirname "$0")/.."

DEB="${1:?usage: build-apt-repo.sh path/to/fumbo_VERSION_amd64.deb}"
REPO=docs/apt
POOL="$REPO/pool/main/f/fumbo"
DIST="$REPO/dists/stable"
KEY_ID="${FUMBO_APT_KEY_ID:-6438371159B3BB0BB68BA864A4934623D3E4CF94}"

mkdir -p "$POOL" "$DIST/main/binary-amd64"
# Keep only the newest deb in the pool so the repo does not grow per release.
rm -f "$POOL"/*.deb
cp "$DEB" "$POOL/"

# Packages index (paths relative to repo root).
(cd "$REPO" && dpkg-scanpackages --arch amd64 pool /dev/null > dists/stable/main/binary-amd64/Packages)
gzip -9kf "$DIST/main/binary-amd64/Packages"

# Release file with hashes of the indexes.
cat > /tmp/fumbo-apt-release.conf <<'EOF'
APT::FTPArchive::Release::Origin "algorethmpwd";
APT::FTPArchive::Release::Label "Fumbo";
APT::FTPArchive::Release::Suite "stable";
APT::FTPArchive::Release::Codename "stable";
APT::FTPArchive::Release::Architectures "amd64";
APT::FTPArchive::Release::Components "main";
APT::FTPArchive::Release::Description "Fumbo - free intercepting proxy and web security toolkit";
EOF
rm -f "$DIST/Release" "$DIST/InRelease" "$DIST/Release.gpg"
(cd "$DIST" && apt-ftparchive -c /tmp/fumbo-apt-release.conf release . > /tmp/fumbo-apt-Release)
mv /tmp/fumbo-apt-Release "$DIST/Release"

# Sign: InRelease (inline) + Release.gpg (detached).
if [ -n "${FUMBO_APT_GPG_KEY:-}" ]; then
  GNUPGHOME="$(mktemp -d)"
  export GNUPGHOME
  chmod 700 "$GNUPGHOME"
  gpg --batch --import "$FUMBO_APT_GPG_KEY"
  trap 'rm -rf "$GNUPGHOME"' EXIT
fi
gpg --batch --yes --pinentry-mode loopback --passphrase '' \
  --default-key "$KEY_ID" --clearsign -o "$DIST/InRelease" "$DIST/Release"
gpg --batch --yes --pinentry-mode loopback --passphrase '' \
  --default-key "$KEY_ID" -abs -o "$DIST/Release.gpg" "$DIST/Release"

# Public keyring users install (dearmored + armored).
gpg --batch --export "$KEY_ID" > "$REPO/fumbo-archive-keyring.gpg"
gpg --batch --armor --export "$KEY_ID" > "$REPO/fumbo-archive-keyring.asc"

echo "apt repo built in $REPO for $(basename "$DEB")"
