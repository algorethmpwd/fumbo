// Fumbo DOM sink/source reporter. Paste into devtools on a page you are
// authorized to test, or load via the Fumbo browser extension. It hooks
// common sinks and reports when tainted-looking data reaches them, to
// the local Fumbo API. Nothing leaves your machine except to 127.0.0.1.
(function () {
  var API = "http://127.0.0.1:8090/api/dom-report";
  function report(sink, value) {
    var sources = [];
    if (location.hash && String(value).indexOf(decodeURIComponent(location.hash.slice(1))) >= 0) sources.push("location.hash");
    if (location.search && String(value).indexOf(location.search.slice(1)) >= 0) sources.push("location.search");
    if (document.referrer && String(value).indexOf(document.referrer) >= 0) sources.push("document.referrer");
    try {
      fetch(API, { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ page_url: location.href, sink: sink,
          source: sources.join(",") || "unknown",
          detail: String(value).slice(0, 300) }) });
    } catch (e) { /* Fumbo not running */ }
    console.warn("[fumbo] DOM sink", sink, "sources", sources, String(value).slice(0, 120));
  }
  ["innerHTML", "outerHTML"].forEach(function (prop) {
    var desc = Object.getOwnPropertyDescriptor(Element.prototype, prop);
    if (!desc || !desc.set) return;
    Object.defineProperty(Element.prototype, prop, {
      get: desc.get,
      set: function (v) { report(prop, v); return desc.set.call(this, v); }
    });
  });
  var origWrite = document.write.bind(document);
  document.write = function (v) { report("document.write", v); return origWrite(v); };
  var origInsert = Element.prototype.insertAdjacentHTML;
  Element.prototype.insertAdjacentHTML = function (pos, v) {
    report("insertAdjacentHTML", v); return origInsert.call(this, pos, v);
  };
  console.log("[fumbo] DOM reporter installed. Sinks hooked: innerHTML, outerHTML, document.write, insertAdjacentHTML");
})();
