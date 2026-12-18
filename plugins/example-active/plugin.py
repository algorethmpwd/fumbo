#!/usr/bin/env python3
"""Example Fumbo active + match-replace plugin.

Active: propose a payload and a match regex. Fumbo sends the
baseline, control and probe under scope and budget; the plugin
itself never touches the network.
Match-replace: transform one text and return it.
"""
import json
import sys

data = json.load(sys.stdin)
hook = data.get("hook")
if hook == "active":
    print(json.dumps({
        "payload": "${731*719}",
        "match_regex": "525589",
        "title": "Expression language injection (plugin)",
        "severity": "high",
        "cwe": "CWE-917",
        "remediation": "Never evaluate user input as an expression.",
    }))
elif hook == "match-replace":
    text = data.get("text", "").replace("debug=false", "debug=true")
    print(json.dumps({"text": text}))
else:
    print(json.dumps({}))
