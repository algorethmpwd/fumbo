#!/usr/bin/env python3
"""Example Fumbo passive plugin. Reads one JSON object on stdin,
writes one JSON object on stdout. Any language works."""
import json
import re
import sys

data = json.load(sys.stdin)
findings = []
if data.get("hook") == "passive":
    entry = data.get("entry", {})
    body = entry.get("resp_body", "")
    if re.search(r"\b(internal|intranet|corp)\.[a-z0-9.-]+", body, re.I):
        findings.append({
            "check_id": "internal-hostname",
            "title": "Internal hostname disclosed in response",
            "severity": "low",
            "confidence": "firm",
            "evidence": "response body mentions an internal hostname",
            "cwe": "CWE-200",
            "remediation": "Do not expose internal hostnames to clients.",
        })
    if "X-Debug" in entry.get("resp_head", ""):
        findings.append({
            "check_id": "debug-header",
            "title": "Debug header in response",
            "severity": "info",
            "confidence": "certain",
            "evidence": "X-Debug response header present",
            "cwe": "CWE-215",
            "remediation": "Remove debug headers in production.",
        })
print(json.dumps({"findings": findings}))
