#!/usr/bin/env python3
import json,sys
d=json.load(sys.stdin); out=[]
if d.get("hook")=="passive":
    h=d.get("entry",{}).get("resp_head","")
    if "access-control-allow-origin: *" in h.lower() and "access-control-allow-credentials: true" in h.lower():
        out.append({"check_id":"cors-wildcard-credentials","title":"Wildcard CORS with credentials","severity":"high","confidence":"firm","evidence":"ACAO * with ACAC true","cwe":"CWE-942","remediation":"Reflect only trusted origins when credentials are allowed."})
print(json.dumps({"findings":out}))
