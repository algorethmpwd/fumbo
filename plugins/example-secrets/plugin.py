#!/usr/bin/env python3
import json,re,sys
d=json.load(sys.stdin); out=[]
if d.get("hook")=="passive":
    body=d.get("entry",{}).get("resp_body","")
    if re.search(r"(sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,})",body):
        out.append({"check_id":"leaked-api-key","title":"API key shape leaked in response","severity":"high","confidence":"firm","evidence":"key-shaped string present (value redacted)","cwe":"CWE-798","remediation":"Rotate the key and remove it from responses."})
print(json.dumps({"findings":out}))
