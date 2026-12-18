#!/bin/sh
# Fumbo launcher for Debian/Linux. Double-click in a file manager
# (mark executable first) or run from a terminal.
cd "$(dirname "$0")"
FUMBO_SCOPE="${FUMBO_SCOPE:-127.0.0.1}"
BIN="./fumbo"
command -v fumbo >/dev/null 2>&1 && BIN="fumbo"
"$BIN" serve --scope "$FUMBO_SCOPE" &
sleep 2
xdg-open http://127.0.0.1:8090 2>/dev/null || echo "Open http://127.0.0.1:8090"
wait
