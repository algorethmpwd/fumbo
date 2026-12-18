#!/usr/bin/env python3
"""Example Fumbo passive plugin: security header checks."""
import json
import re
import sys

data = json.load(sys.stdin)
findings = []
if data.get("hook") == "passive":
    entry = data.get("entry", {})
    head = entry.get("resp_head", "")
    lower = head.lower()
    for header, title in [
        ("content-security-policy", "Missing Content-Security-Policy"),
        ("x-content-type-options", "Missing X-Content-Type-Options"),
        ("referrer-policy", "Missing Referrer-Policy"),
    ]:
        if header not in lower:
            findings.append({
                "check_id": "missing-" + header,
                "title": title,
                "severity": "low",
                "confidence": "firm",
                "evidence": header + " not present in response headers",
                "cwe": "CWE-693",
                "remediation": "Add the " + header + " response header.",
            })
    if re.search(r"(?im)^(server|x-powered-by):.*\d+\.\d+", head):
        findings.append({
            "check_id": "version-disclosure",
            "title": "Server version disclosed",
            "severity": "info",
            "confidence": "firm",
            "evidence": "Server or X-Powered-By header carries a version number",
            "cwe": "CWE-200",
            "remediation": "Remove version numbers from response headers.",
        })
print(json.dumps({"findings": findings}))
