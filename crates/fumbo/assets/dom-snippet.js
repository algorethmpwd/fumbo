// Fumbo DOM sink/source reporter. Paste into devtools on a page you are
// authorized to test, or load via the Fumbo browser extension. It hooks
// common sinks and reports when tainted-looking data reaches them, to
// the local Fumbo API. Nothing leaves your machine except to 127.0.0.1.
(function () {
  if (window.__fumboDomReporter) return;
  window.__fumboDomReporter = true;
  var API = "http://127.0.0.1:8090/api/dom-report";
  var lastMessage = "";
  function safeDecode(s) { try { return decodeURIComponent(s); } catch (e) { return s; } }
  function sourcesFor(value) {
    var v = String(value), sources = [];
    var hash = location.hash ? safeDecode(location.hash.slice(1)) : "";
    if (hash && v.indexOf(hash) >= 0) sources.push("location.hash");
    var search = location.search ? safeDecode(location.search.slice(1)) : "";
    if (search && v.indexOf(search) >= 0) sources.push("location.search");
    // Also match single query values, the common DOM XSS shape.
    try {
      new URLSearchParams(location.search).forEach(function (val) {
        if (val && val.length > 2 && v.indexOf(val) >= 0 && sources.indexOf("location.search") < 0)
          sources.push("location.search");
      });
    } catch (e) { /* older browser */ }
    if (document.referrer && v.indexOf(document.referrer) >= 0) sources.push("document.referrer");
    if (document.URL && v.indexOf(document.URL) >= 0) sources.push("document.URL");
    if (window.name && v.indexOf(window.name) >= 0) sources.push("window.name");
    if (lastMessage && v.indexOf(lastMessage) >= 0) sources.push("postMessage");
    return sources;
  }
  function report(sink, value, forceSource) {
    var sources = sourcesFor(value);
    if (forceSource && sources.indexOf(forceSource) < 0) sources.push(forceSource);
    try {
      fetch(API, { method: "POST", headers: { "Content-Type": "application/json" },
        keepalive: true,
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
      get: desc.get, configurable: true,
      set: function (v) { report(prop, v); return desc.set.call(this, v); }
    });
  });
  var origWrite = document.write.bind(document);
  document.write = function (v) { report("document.write", v); return origWrite(v); };
  var origWriteln = document.writeln.bind(document);
  document.writeln = function (v) { report("document.writeln", v); return origWriteln(v); };
  var origInsert = Element.prototype.insertAdjacentHTML;
  Element.prototype.insertAdjacentHTML = function (pos, v) {
    report("insertAdjacentHTML", v); return origInsert.call(this, pos, v);
  };
  var origEval = window.eval;
  window.eval = function (code) { report("eval", code); return origEval.call(window, code); };
  var OrigFunction = window.Function;
  window.Function = function () {
    report("Function", arguments[arguments.length - 1]);
    return OrigFunction.apply(window, arguments);
  };
  window.Function.prototype = OrigFunction.prototype;
  ["setTimeout", "setInterval"].forEach(function (name) {
    var orig = window[name];
    window[name] = function (fn, delay) {
      if (typeof fn === "string") report(name, fn);
      return orig.apply(window, arguments);
    };
  });
  // Navigation sinks: javascript: URLs and tainted redirects.
  ["assign", "replace"].forEach(function (name) {
    try {
      var orig = Location.prototype[name];
      Location.prototype[name] = function (url) {
        report("location." + name, url); return orig.call(this, url);
      };
    } catch (e) { /* Location may be unforgeable in some browsers */ }
  });
  // postMessage: track message data as a source, and flag listeners
  // whose handler never mentions event.origin (a classic DOM bug).
  var origAdd = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (type, listener, options) {
    if (type === "message" && typeof listener === "function") {
      var src = "";
      try { src = Function.prototype.toString.call(listener); } catch (e) { src = ""; }
      if (src && src.indexOf("origin") < 0) {
        report("postMessage-listener-no-origin-check", src.slice(0, 200), "postMessage");
      }
      var wrapped = function (event) {
        try { lastMessage = typeof event.data === "string" ? event.data : JSON.stringify(event.data); }
        catch (e) { lastMessage = ""; }
        return listener.call(this, event);
      };
      return origAdd.call(this, type, wrapped, options);
    }
    return origAdd.call(this, type, listener, options);
  };
  // jQuery html() sink, if jQuery loads after us poll briefly.
  var tries = 0;
  var timer = setInterval(function () {
    tries += 1;
    if (window.jQuery && window.jQuery.fn && !window.jQuery.fn.__fumboHooked) {
      window.jQuery.fn.__fumboHooked = true;
      var origHtml = window.jQuery.fn.html;
      window.jQuery.fn.html = function (v) {
        if (typeof v === "string") report("jQuery.html", v);
        return origHtml.apply(this, arguments);
      };
      clearInterval(timer);
    } else if (tries > 40) { clearInterval(timer); }
  }, 250);
  console.log("[fumbo] DOM reporter installed. Sinks: innerHTML, outerHTML, document.write/writeln, insertAdjacentHTML, eval, Function, setTimeout/setInterval string, location.assign/replace, jQuery.html, postMessage listeners. Sources: location.hash/search, document.referrer/URL, window.name, postMessage.");
})();
