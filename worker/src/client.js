// Browser-side runtime injected into proxied HTML pages.
// Exported as a string so the Worker can serve it at /__px/client.js.
// The token codec (token.js) is embedded so dynamically created URLs are encrypted in the
// browser with the per-session key; destinations never appear in URLs.
import { CODEC_SOURCE } from "./token.js";

export const CLIENT_JS = String.raw`(function () {
  "use strict";
  ${CODEC_SOURCE}
  "use strict";
  var PX = window.__PX__;
  if (!PX || window.__PX_INSTALLED__) return;
  window.__PX_INSTALLED__ = true;
  var ORIGIN = PX.origin || location.origin;
  var PREFIX = PX.prefix || "/p/";
  var BASE = PX.base;
  var SKIP = /^(data|blob|javascript|about|mailto|tel|sms):/i;
  var CODEC = pxCreateCodec(pxHexDec(PX.key));
  function isProxied(u) {
    return typeof u === "string" && (u.indexOf(PREFIX) === 0 || u.indexOf(ORIGIN + PREFIX) === 0 || u.indexOf(ORIGIN + "/ws/") === 0);
  }
  // Convert a URL the page uses into a proxy URL.
  function toProxy(input, wsMode) {
    if (input == null) return input;
    var raw = String(input).trim();
    if (!raw || raw.charAt(0) === "#" || SKIP.test(raw) || isProxied(raw)) return input;
    var abs;
    try {
      // Absolute paths/URLs pointing at the proxy origin but not proxied: resolve against target.
      if (raw.indexOf(ORIGIN) === 0) raw = raw.slice(ORIGIN.length) || "/";
      abs = new URL(raw, BASE);
    } catch (e) { return input; }
    var hash = abs.hash; abs.hash = "";
    if (wsMode || abs.protocol === "ws:" || abs.protocol === "wss:") {
      if (abs.protocol === "http:") abs.protocol = "ws:";
      if (abs.protocol === "https:") abs.protocol = "wss:";
      var wsOrigin = ORIGIN.replace(/^http/, "ws");
      return wsOrigin + "/ws/" + CODEC.encode(abs.href);
    }
    if (abs.protocol !== "http:" && abs.protocol !== "https:") return input;
    return ORIGIN + PREFIX + CODEC.encode(abs.href) + hash;
  }
  // Recover the real target URL from a proxied URL (for location-like APIs).
  function fromProxy(u) {
    try {
      var p = new URL(u, location.href);
      if (p.pathname.indexOf(PREFIX) !== 0) return u;
      var t = new URL(CODEC.decode(p.pathname.slice(PREFIX.length).split("/")[0]));
      if (p.search) t.search = p.search;
      t.hash = p.hash;
      return t.href;
    } catch (e) { return u; }
  }
  window.__pxToProxy = toProxy;
  window.__pxFromProxy = fromProxy;

  // fetch
  var nativeFetch = window.fetch;
  if (nativeFetch) {
    window.fetch = function (input, init) {
      try {
        if (input instanceof Request) {
          if (!isProxied(input.url)) input = new Request(toProxy(input.url), input);
        } else {
          input = toProxy(String(input));
        }
      } catch (e) {}
      init = init || {};
      if (!init.credentials) init.credentials = "include";
      return nativeFetch.call(this, input, init);
    };
  }

  // XMLHttpRequest
  var xo = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (method, url) {
    var args = Array.prototype.slice.call(arguments);
    args[1] = toProxy(url);
    this.withCredentials = true;
    return xo.apply(this, args);
  };

  // WebSocket
  var NativeWS = window.WebSocket;
  if (NativeWS) {
    var PxWS = function (url, protocols) {
      var u = toProxy(url, true);
      return protocols !== undefined ? new NativeWS(u, protocols) : new NativeWS(u);
    };
    PxWS.prototype = NativeWS.prototype;
    ["CONNECTING", "OPEN", "CLOSING", "CLOSED"].forEach(function (k) { PxWS[k] = NativeWS[k]; });
    window.WebSocket = PxWS;
  }

  // EventSource
  if (window.EventSource) {
    var NativeES = window.EventSource;
    var PxES = function (url, cfg) { return new NativeES(toProxy(url), cfg || { withCredentials: true }); };
    PxES.prototype = NativeES.prototype;
    window.EventSource = PxES;
  }

  // sendBeacon / window.open / history
  if (navigator.sendBeacon) {
    var sb = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function (url, data) { return sb(toProxy(url), data); };
  }
  var wo = window.open;
  window.open = function (url) {
    var a = Array.prototype.slice.call(arguments);
    if (url) a[0] = toProxy(url);
    return wo.apply(window, a);
  };
  ["pushState", "replaceState"].forEach(function (fn) {
    var orig = history[fn];
    history[fn] = function (state, title, url) {
      if (url != null) {
        try { BASE = new URL(url, BASE).href; } catch (e) {}
        url = toProxy(url);
      }
      return orig.call(history, state, title, url);
    };
  });

  // Dynamic DOM URL attributes
  var URL_ATTRS = { href: 1, src: 1, action: 1, formaction: 1, poster: 1, data: 1 };
  var sa = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (name, value) {
    var n = String(name).toLowerCase();
    if (URL_ATTRS[n] && !(this.tagName === "BASE")) value = toProxy(value);
    else if (n === "srcset") value = rewriteSrcset(value);
    else if (n === "style" && typeof rewriteCss === "function") value = rewriteCss(String(value));
    return sa.call(this, name, value);
  };
  function rewriteSrcset(v) {
    return String(v).split(/,(?=\s*\S)/).map(function (p) {
      var m = p.trim().match(/^(\S+)(\s+.*)?$/);
      return m ? toProxy(m[1]) + (m[2] || "") : p;
    }).join(", ");
  }
  function patchProp(Ctor, prop, fn) {
    if (!Ctor) return;
    var d = Object.getOwnPropertyDescriptor(Ctor.prototype, prop);
    if (!d || !d.set) return;
    Object.defineProperty(Ctor.prototype, prop, {
      configurable: true, enumerable: d.enumerable,
      get: function () { return d.get.call(this); },
      set: function (v) { d.set.call(this, fn ? fn(v) : toProxy(v)); }
    });
  }
  patchProp(window.HTMLImageElement, "src");
  patchProp(window.HTMLImageElement, "srcset", rewriteSrcset);
  patchProp(window.HTMLSourceElement, "srcset", rewriteSrcset);
  patchProp(window.HTMLScriptElement, "src");
  patchProp(window.HTMLIFrameElement, "src");
  patchProp(window.HTMLMediaElement, "src");
  patchProp(window.HTMLSourceElement, "src");
  patchProp(window.HTMLLinkElement, "href");
  patchProp(window.HTMLAnchorElement, "href");
  patchProp(window.HTMLFormElement, "action");
  patchProp(window.HTMLEmbedElement, "src");

  // Dynamic CSS: scripts (e.g. MediaWiki's mw.loader) inject <style> text and CSSOM rules whose
  // url()/@import would otherwise make the browser contact the target site directly.
  var CSS_URL = /url\(\s*(['"]?)([^'")]*?)\1\s*\)/gi;
  var CSS_IMPORT = /@import\s+(['"])([^'"]+)\1/gi;
  function rewriteCss(css) {
    if (typeof css !== "string" || (css.indexOf("url(") < 0 && css.indexOf("@import") < 0)) return css;
    return css
      .replace(CSS_URL, function (m, q, u) {
        var t = u.trim();
        if (!t || t.charAt(0) === "#" || SKIP.test(t) || isProxied(t)) return m;
        return "url(" + q + toProxy(t) + q + ")";
      })
      .replace(CSS_IMPORT, function (m, q, u) { return isProxied(u) ? m : "@import " + q + toProxy(u) + q; });
  }
  window.__pxRewriteCss = rewriteCss;
  function isStyle(el) { return el && el.nodeType === 1 && el.tagName === "STYLE"; }
  function fixTextFor(parent, node) {
    if (isStyle(parent) && node && node.nodeType === 3) {
      var r = rewriteCss(node.data);
      if (r !== node.data) node.data = r;
    }
  }
  function fixStyleEl(el) {
    var t = el.textContent, r = rewriteCss(t);
    if (r !== t) el.textContent = r;
  }
  var nAppend = Node.prototype.appendChild, nInsert = Node.prototype.insertBefore;
  Node.prototype.appendChild = function (node) {
    fixTextFor(this, node);
    if (isStyle(node)) fixStyleEl(node);
    return nAppend.call(this, node);
  };
  Node.prototype.insertBefore = function (node, ref) {
    fixTextFor(this, node);
    if (isStyle(node)) fixStyleEl(node);
    return nInsert.call(this, node, ref);
  };
  patchProp(window.HTMLStyleElement, "innerHTML", rewriteCss);
  (function () {
    var d = Object.getOwnPropertyDescriptor(Node.prototype, "textContent");
    if (!d || !d.set) return;
    Object.defineProperty(Node.prototype, "textContent", {
      configurable: true, enumerable: d.enumerable,
      get: function () { return d.get.call(this); },
      set: function (v) { d.set.call(this, isStyle(this) ? rewriteCss(v == null ? "" : String(v)) : v); }
    });
  })();
  if (window.CSSStyleSheet) {
    var ir = CSSStyleSheet.prototype.insertRule;
    CSSStyleSheet.prototype.insertRule = function (rule, i) { return ir.call(this, rewriteCss(String(rule)), i); };
    ["replace", "replaceSync"].forEach(function (fn) {
      var o = CSSStyleSheet.prototype[fn];
      if (o) CSSStyleSheet.prototype[fn] = function (text) { return o.call(this, rewriteCss(String(text))); };
    });
  }
  if (window.CSSStyleDeclaration) {
    var sp = CSSStyleDeclaration.prototype.setProperty;
    CSSStyleDeclaration.prototype.setProperty = function (k, v, pr) { return sp.call(this, k, rewriteCss(v == null ? v : String(v)), pr); };
    var cd = Object.getOwnPropertyDescriptor(CSSStyleDeclaration.prototype, "cssText");
    if (cd && cd.set) Object.defineProperty(CSSStyleDeclaration.prototype, "cssText", {
      configurable: true, get: function () { return cd.get.call(this); },
      set: function (v) { cd.set.call(this, rewriteCss(String(v))); }
    });
  }
  // Backstop for anything that slipped through (parser-inserted or exotic insertion paths).
  try {
    new MutationObserver(function (muts) {
      muts.forEach(function (m) {
        if (m.type === "characterData") { var p = m.target.parentNode; if (isStyle(p)) fixStyleEl(p); return; }
        if (m.type === "attributes") {
          var v = m.target.getAttribute("style"), r = rewriteCss(v);
          if (r !== v) sa.call(m.target, "style", r);
          return;
        }
        m.addedNodes.forEach(function (n) {
          if (isStyle(n)) fixStyleEl(n);
          else if (n.nodeType === 3 && isStyle(n.parentNode)) fixStyleEl(n.parentNode);
          else if (n.querySelectorAll) n.querySelectorAll("style").forEach(fixStyleEl);
        });
      });
    }).observe(document.documentElement, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ["style"] });
  } catch (e) {}

  // Script-visible cookies (non-HttpOnly), synchronised with the server-side jar.
  var jar = {};
  (PX.cookies || []).forEach(function (c) { jar[c.name] = c.value; });
  try {
    Object.defineProperty(document, "cookie", {
      configurable: true,
      get: function () {
        return Object.keys(jar).map(function (k) { return k + "=" + jar[k]; }).join("; ");
      },
      set: function (v) {
        var s = String(v), first = s.split(";")[0], i = first.indexOf("=");
        if (i < 0) return;
        var name = first.slice(0, i).trim(), val = first.slice(i + 1).trim();
        var expired = /max-age\s*=\s*(-\d+|0)\b/i.test(s) ||
          (/expires\s*=\s*([^;]+)/i.test(s) && Date.parse(RegExp.$1) < Date.now());
        if (expired) delete jar[name]; else jar[name] = val;
        try {
          nativeFetch.call(window, ORIGIN + "/__px/cookie", {
            method: "POST", credentials: "include", keepalive: true,
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ url: BASE, cookie: s })
          });
        } catch (e) {}
      }
    });
  } catch (e) {}

  // Click fallback for anchors created in ways that bypass the patches.
  document.addEventListener("click", function (ev) {
    var a = ev.target && ev.target.closest && ev.target.closest("a[href]");
    if (!a) return;
    var h = a.getAttribute("href");
    if (h && !isProxied(h) && !SKIP.test(h) && h.charAt(0) !== "#") a.setAttribute("href", h);
  }, true);
})();
`;
