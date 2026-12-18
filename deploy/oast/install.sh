#!/bin/sh
# Fumbo OAST one-click self-host on a Debian/Ubuntu VPS you own.
# You still need: a VPS and a domain. Fumbo runs no public infra.
set -eu
DOMAIN="${1:-oast.example.com}"
if [ -z "${FUMBO_OAST_AUTH_TOKEN:-}" ]; then
  echo "Set FUMBO_OAST_AUTH_TOKEN first (long random value)."; exit 1
fi
sudo install -m 755 ./fumbo /usr/local/bin/fumbo
sudo mkdir -p /var/lib/fumbo
echo "FUMBO_OAST_AUTH_TOKEN=$FUMBO_OAST_AUTH_TOKEN" | sudo tee /etc/fumbo-oast.env >/dev/null
sudo chmod 600 /etc/fumbo-oast.env
sudo cp fumbo-oast.service /etc/systemd/system/fumbo-oast.service
sudo systemctl daemon-reload
sudo systemctl enable --now fumbo-oast
echo "OAST up for $DOMAIN. Delegate DNS as README.md describes."
