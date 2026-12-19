#!/bin/sh
# Fumbo launcher for macOS: no terminal window kept open.
cd "$(dirname "$0")"
BIN="./fumbo-desktop"
command -v fumbo-desktop >/dev/null 2>&1 && BIN="fumbo-desktop"
mkdir -p "$HOME/.fumbo"
nohup "$BIN" >>"$HOME/.fumbo/fumbo.log" 2>&1 &
