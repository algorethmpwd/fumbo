#!/bin/sh
# Fumbo double-click launcher for macOS.
cd "$(dirname "$0")"
FUMBO_SCOPE="${FUMBO_SCOPE:-127.0.0.1}"
BIN="./fumbo"
command -v fumbo >/dev/null 2>&1 && BIN="fumbo"
"$BIN" serve --scope "$FUMBO_SCOPE" &
sleep 2
open http://127.0.0.1:8090
wait
