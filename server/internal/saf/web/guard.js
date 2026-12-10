/* SENTINEL-AGENTIC-FIM — in-page guard for payment pages (PCI DSS 6.4.3 / 11.6.1).
 * Include it first in the page, from your own domain or the DMZ collector:
 *   <script src="https://collecteur.banque.fr/guard.js" data-token="JETON" data-endpoint="https://collecteur.banque.fr"></script>
 * It never reads field values. It reports script sources, hashes of inline
 * code, contacted origins and form targets, deduplicated per session. */
(function () {
  "use strict";
  var me = document.currentScript;
  if (!me || window.__safGuard) return;
  window.__safGuard = true;
  var token = me.getAttribute("data-token");
  var endpoint = (me.getAttribute("data-endpoint") || new URL(me.src).origin).replace(/\/$/, "");
  var rate = parseFloat(me.getAttribute("data-sample") || "1");
  if (!token || Math.random() > rate) return;
  var sid = (crypto.randomUUID ? crypto.randomUUID() : String(Math.random()).slice(2) + Date.now()).replace(/-/g, "");
  var sent = {}, queue = { scripts: [], origins: [], forms: [] }, timer = null, loaded = false;
  var TOKENISH = /[A-Za-z0-9_\-+\/=]{24,}/g;

  function sha256(text) {
    var norm = text.trim().replace(TOKENISH, "‹jeton›");
    return crypto.subtle.digest("SHA-256", new TextEncoder().encode(norm)).then(function (b) {
      return Array.prototype.map.call(new Uint8Array(b), function (x) { return ("0" + x.toString(16)).slice(-2); }).join("");
    });
  }
  function flush() {
    timer = null;
    if (!queue.scripts.length && !queue.origins.length && !queue.forms.length) return;
    var body = JSON.stringify({ v: 1, sid: sid, page: location.origin + location.pathname, scripts: queue.scripts, origins: queue.origins, forms: queue.forms });
    queue = { scripts: [], origins: [], forms: [] };
    var url = endpoint + "/guard/" + encodeURIComponent(token);
    try {
      if (!navigator.sendBeacon || !navigator.sendBeacon(url, new Blob([body], { type: "text/plain" }))) {
        fetch(url, { method: "POST", body: body, keepalive: true, mode: "no-cors", credentials: "omit" });
      }
    } catch (e) {}
  }
  function schedule() { if (!timer) timer = setTimeout(flush, loaded ? 1500 : 4000); }
  function once(k) { if (sent[k]) return false; sent[k] = 1; return true; }

  function script(el) {
    if (el === me || (el.src && el.src.indexOf(endpoint + "/") === 0)) return; // the guard itself
    if (el.type && !/^(text|application)\/(java|ecma)script$|^module$/i.test(el.type)) return;
    if (el.src) {
      if (/^(https?:)/.test(el.src) && once("s" + el.src)) { queue.scripts.push({ src: el.src, late: loaded }); schedule(); }
    } else if (el.textContent && el.textContent.trim()) {
      var late = loaded;
      sha256(el.textContent).then(function (h) { if (once("i" + h)) { queue.scripts.push({ sha: h, late: late }); schedule(); } });
    }
  }
  function origin(u, t) {
    try { var o = new URL(u, location.href); if (!/^(https?|wss?):$/.test(o.protocol) || o.origin === endpoint) return; if (once("o" + o.origin + t)) { queue.origins.push({ o: o.origin, t: t }); schedule(); } } catch (e) {}
  }
  function form(f) { try { var a = new URL(f.getAttribute("action") || location.href, location.href).href; if (once("f" + a)) { queue.forms.push(a); schedule(); } } catch (e) {} }

  Array.prototype.forEach.call(document.scripts, script);
  new MutationObserver(function (muts) {
    muts.forEach(function (m) {
      if (m.type === "attributes") { if (m.target.tagName === "FORM") form(m.target); else if (m.target.tagName === "SCRIPT") script(m.target); return; }
      m.addedNodes.forEach(function (n) {
        if (n.nodeType !== 1) return;
        if (n.tagName === "SCRIPT") script(n);
        if (n.tagName === "IFRAME" && n.src) origin(n.src, "iframe");
        if (n.tagName === "FORM") form(n);
        if (n.querySelectorAll) { Array.prototype.forEach.call(n.querySelectorAll("script"), script); Array.prototype.forEach.call(n.querySelectorAll("form"), form); }
      });
    });
  }).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["src", "action"] });
  if (window.PerformanceObserver) {
    try {
      new PerformanceObserver(function (l) { l.getEntries().forEach(function (e) { origin(e.name, e.initiatorType || "other"); }); }).observe({ type: "resource", buffered: true });
    } catch (e) {}
  }
  // beacons and websockets are not always visible in Resource Timing
  var sb = navigator.sendBeacon && navigator.sendBeacon.bind(navigator);
  if (sb) navigator.sendBeacon = function (u, d) { if (String(u).indexOf(endpoint) !== 0) origin(u, "beacon"); return sb(u, d); };
  var WS = window.WebSocket;
  if (WS) { window.WebSocket = function (u, p) { origin(u, "websocket"); return p === undefined ? new WS(u) : new WS(u, p); }; window.WebSocket.prototype = WS.prototype; }
  document.addEventListener("submit", function (e) { if (e.target && e.target.tagName === "FORM") { form(e.target); flush(); } }, true);
  window.addEventListener("load", function () { loaded = true; Array.prototype.forEach.call(document.forms, form); schedule(); });
  document.addEventListener("visibilitychange", function () { if (document.visibilityState === "hidden") flush(); });
})();
