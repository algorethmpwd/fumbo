# Self-hosted Fumbo OAST (Collaborator equivalent)

Fumbo runs no public Collaborator infrastructure. This bundle
puts the OAST server on a VPS and domain **you** own. That is
the honest deal: free software, your small server.

## DNS you must set at your registrar

- `A` record: `oast.example.com` -> your VPS IP (HTTP callbacks, port 80)
- `NS` delegation: `ns.oast.example.com` -> your VPS, and delegate
  `oast.example.com` to `ns.oast.example.com` so DNS callbacks (UDP 53) reach Fumbo
- `MX` record: `oast.example.com` -> `oast.example.com` (SMTP callbacks, port 25)

## Firewall

Open 80/tcp, 53/udp and 25/tcp. Nothing else.

## Auth

Set `FUMBO_OAST_AUTH_TOKEN` (long random). Management
endpoints require it: `POST /__fumbo/token` mints a callback
token, `GET /__fumbo/interactions` lists callbacks. Send it as
`Authorization: Bearer <redacted>`. Callback URLs themselves stay
open, because targets must reach them; only known token shapes
are recorded.

## Run

Docker: `docker compose up -d` in this folder (builds
from the repo). Or systemd: build fumbo, copy the binary next
to install.sh, set the token env var, run `./install.sh oast.example.com`.

## HTTPS

Callbacks are plain HTTP/DNS/SMTP by design (that is how
blind SSRF/XXE probes call back). Put a reverse proxy with a
free certificate in front only if you also want HTTPS callbacks;
the management endpoints should stay token-protected either way.
