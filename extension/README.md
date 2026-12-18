# Fumbo DOM Reporter extension

Manifest V3, plain JS, no build step. Load unpacked in Chrome or Edge
(developer mode) or as a temporary add-on in Firefox.

It hooks DOM sinks (innerHTML, outerHTML, document.write,
insertAdjacentHTML) in the page world and reports to the local Fumbo
API at http://127.0.0.1:8090/api/dom-report, which only accepts
in-scope hosts. Flows where location.hash, location.search or
document.referrer data reaches a sink become high severity findings.

Honest limits: hooks cover the sinks above only, taint tracking is
substring based, and it has not been tested in a real browser by the
build pipeline. The same code is available as an injectable snippet:
fumbo dom snippet
