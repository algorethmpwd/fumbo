#!/usr/bin/env python3
"""Bump the Homebrew formula to a Fumbo release.

Reads asset SHA-256 digests from the GitHub release API (the macOS zip is
not in SHA256SUMS, but GitHub publishes a digest per asset) and rewrites
version + sha256 lines in the formula. Stdlib only, no token needed for
the public repo (set GITHUB_TOKEN to raise the rate limit).

Usage:
  scripts/update-homebrew-formula.py [VERSION] [FORMULA_PATH]
  VERSION defaults to the latest release tag.
"""
import json
import os
import re
import sys
import urllib.request

REPO = "algorethmpwd/fumbo"
ASSETS = {
    "macos": "fumbo-{v}-macos.zip",
    "linux": "fumbo-{v}-linux-x86_64.tar.gz",
}


def fetch(url):
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req) as resp:
        return json.load(resp)


def main():
    version = sys.argv[1].lstrip("v") if len(sys.argv) > 1 else None
    formula_path = sys.argv[2] if len(sys.argv) > 2 else "packaging/homebrew/Formula/fumbo.rb"

    if version:
        release = fetch(f"https://api.github.com/repos/{REPO}/releases/tags/v{version}")
    else:
        release = fetch(f"https://api.github.com/repos/{REPO}/releases/latest")
        version = release["tag_name"].lstrip("v")

    digests = {}
    for asset in release["assets"]:
        digest = asset.get("digest") or ""
        if digest.startswith("sha256:"):
            digests[asset["name"]] = digest.split(":", 1)[1]

    shas = {}
    for key, pattern in ASSETS.items():
        name = pattern.format(v=version)
        if name not in digests:
            sys.exit(f"asset {name} not on release v{version} yet - wait for release CI/backfill")
        shas[key] = digests[name]

    with open(formula_path) as fh:
        text = fh.read()
    text = re.sub(r'version "[^"]+"', f'version "{version}"', text, count=1)
    # macOS sha256 is the first sha256 line, Linux the second (formula order).
    lines = text.splitlines(keepends=True)
    order = [shas["macos"], shas["linux"]]
    seen = 0
    for i, line in enumerate(lines):
        if re.search(r'sha256 "[0-9a-f]{64}"', line):
            lines[i] = re.sub(r'sha256 "[0-9a-f]{64}"', f'sha256 "{order[seen]}"', line)
            seen += 1
    if seen != 2:
        sys.exit(f"expected 2 sha256 lines in {formula_path}, found {seen}")
    with open(formula_path, "w") as fh:
        fh.write("".join(lines))
    print(f"formula bumped to {version}: macos {shas['macos']} linux {shas['linux']}")


if __name__ == "__main__":
    main()
