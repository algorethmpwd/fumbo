#!/bin/sh
# Fumbo launcher for Debian/Linux: no terminal window. Starts the
# desktop app hidden, logs to ~/.fumbo/fumbo.log.
cd "$(dirname "$0")"
BIN="./fumbo-desktop"
command -v fumbo-desktop >/dev/null 2>&1 && BIN="fumbo-desktop"
mkdir -p "$HOME/.fumbo"
nohup "$BIN" >>"$HOME/.fumbo/fumbo.log" 2>&1 &
