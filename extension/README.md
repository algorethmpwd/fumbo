# Fumbo DOM Reporter extension

Manifest V3, plain JS, no build step. Load unpacked in Chrome or Edge
(developer mode) or as a temporary add-on in Firefox.

It hooks DOM sinks in the page world: innerHTML, outerHTML,
document.write/writeln, insertAdjacentHTML, eval, Function, string
setTimeout/setInterval, location.assign/replace, jQuery.html, and
postMessage listeners whose handler never checks event.origin. Sources
tracked: location.hash, location.search, document.referrer,
document.URL, window.name and postMessage data. Reports go to the local
Fumbo API at http://127.0.0.1:8090/api/dom-report, which only accepts
in-scope hosts. Tainted flows become high severity findings.

Honest limits: taint tracking is substring based. The same code as an
injectable snippet (`fumbo dom snippet`) is proven live in headless
Chrome, hash and postMessage flows included. Loading this MV3 extension
itself is not yet proven in a real browser, because the headless shell
used in the sandbox ignores extensions.
