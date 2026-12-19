#!/usr/bin/env python3
"""Generate latest.json update feed from release artifacts + SHA256SUMS.
Usage: make-latest-json.py <version> <artifacts-dir> <repo> [notes-file]
Feed shape matches GitHub releases JSON so the in-app updater parses
both. Uploaded as a release asset; the app default feed is
https://github.com/<repo>/releases/latest/download/latest.json
"""
import hashlib, json, pathlib, sys

version, artifacts, repo = sys.argv[1].lstrip("v"), pathlib.Path(sys.argv[2]), sys.argv[3]
notes = pathlib.Path(sys.argv[4]).read_text() if len(sys.argv) > 4 else f"Fumbo {version}"
assets = []
for f in sorted(artifacts.iterdir()):
    if f.is_file() and f.name not in ("SHA256SUMS", "latest.json"):
        digest = hashlib.sha256(f.read_bytes()).hexdigest()
        assets.append({
            "name": f.name,
            "browser_download_url": f"https://github.com/{repo}/releases/download/v{version}/{f.name}",
            "digest": f"sha256:{digest}",
        })
assets.append({"name": "SHA256SUMS",
               "browser_download_url": f"https://github.com/{repo}/releases/download/v{version}/SHA256SUMS"})
feed = {"tag_name": f"v{version}", "name": f"Fumbo {version}", "body": notes,
        "html_url": f"https://github.com/{repo}/releases/tag/v{version}", "assets": assets}
out = artifacts / "latest.json"
out.write_text(json.dumps(feed, indent=2))
print(out, len(assets), "assets")
