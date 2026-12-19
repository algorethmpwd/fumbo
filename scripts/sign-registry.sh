#!/bin/sh
# Sign plugins/registry.json with the maintainer ed25519 key.
# The private key NEVER goes in the repo. Generate your own:
#   openssl genpkey -algorithm ed25519 -out fumbo-registry-key.pem
#   openssl pkey -in fumbo-registry-key.pem -pubout -outform DER | tail -c 32 | od -An -tx1
# Put that public hex in REGISTRY_PUBKEY_HEX (crates/fumbo/src/v07.rs),
# rebuild, then sign:
#   ./scripts/sign-registry.sh /path/to/fumbo-registry-key.pem
set -eu
KEY="${1:?usage: sign-registry.sh /path/to/private-key.pem}"
cd "$(dirname "$0")/.."
openssl pkeyutl -sign -inkey "$KEY" -rawin -in plugins/registry.json -out /tmp/fumbo-reg.sig
base64 -w0 /tmp/fumbo-reg.sig > plugins/registry.json.sig
echo >> plugins/registry.json.sig
echo "signed plugins/registry.json -> plugins/registry.json.sig"
