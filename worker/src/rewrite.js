// URL rewriting for HTML, CSS, headers. Uses HTMLRewriter on Workers (streaming),
// with a string-based fallback used in Node tests and for non-Workers runtimes.
import { proxify, PROXY_PREFIX } from "./urlcodec.js";

const SKIP_SCHEMES = /^(data|blob|javascript|about|mailto|tel|sms|intent|chrome|view-source):/i;

/** Rewrite a single URL value (relative or absolute) into a proxied path. */
export function rewriteUrl(value, baseUrl, px) {
  if (value == null) return value;
  const raw = String(value).trim();
  if (!raw || raw.startsWith("#") || SKIP_SCHEMES.test(raw)) return value;
  // Already proxied
  if (raw.startsWith(PROXY_PREFIX) || (px.origin && raw.startsWith(px.origin + PROXY_PREFIX))) return value;
  let abs;
  try {
    abs = new URL(raw, baseUrl);
  } catch {
    return value;
  }
  if (!["http:", "https:"].includes(abs.protocol)) return value;
  return proxify(abs.href, px);
}

export function rewriteSrcset(value, baseUrl, px) {
  if (!value) return value;
  return value
    .split(/,(?=\s*\S)/)
    .map((part) => {
      const m = part.trim().match(/^(\S+)(\s+.*)?$/);
      if (!m) return part;
      return rewriteUrl(m[1], baseUrl, px) + (m[2] || "");
    })
    .join(", ");
}

/** Rewrite url(...) and @import references inside CSS text. */
export function rewriteCss(css, baseUrl, px) {
  if (!css) return css;
  return css
    .replace(/url\(\s*(['"]?)([^'")]*?)\1\s*\)/gi, (m, q, u) => `url(${q}${rewriteUrl(u, baseUrl, px)}${q})`)
    .replace(/@import\s+(['"])([^'"]+)\1/gi, (m, q, u) => `@import ${q}${rewriteUrl(u, baseUrl, px)}${q}`);
}

export function rewriteMetaRefresh(content, baseUrl, px) {
  const m = /^(\s*\d+\s*;\s*url\s*=\s*)(['"]?)(.+?)\2\s*$/i.exec(content || "");
  if (!m) return content;
  return `${m[1]}${m[2]}${rewriteUrl(m[3], baseUrl, px)}${m[2]}`;
}

/** Rewrite a Location header (absolute or relative) for redirects. */
export function rewriteLocation(location, baseUrl, px) {
  return rewriteUrl(location, baseUrl, px);
}

// Attributes that carry URLs, per element.
export const URL_ATTRS = {
  a: ["href"],
  area: ["href"],
  link: ["href"],
  img: ["src", "lowsrc", "data-src"],
  image: ["href", "xlink:href"],
  use: ["href", "xlink:href"],
  source: ["src"],
  script: ["src"],
  iframe: ["src"],
  frame: ["src"],
  embed: ["src"],
  video: ["src", "poster"],
  audio: ["src"],
  track: ["src"],
  input: ["src", "formaction"],
  button: ["formaction"],
  form: ["action"],
  object: ["data"],
  body: ["background"],
  table: ["background"],
  td: ["background"],
  blockquote: ["cite"],
  q: ["cite"],
};
const SRCSET_TAGS = ["img", "source"];

export function clientBootstrap(targetUrl, px, cookies = []) {
  // The page receives the target URL and its session key so the runtime can build tokens
  // for dynamically created URLs. Neither ever appears in a URL.
  const cfg = JSON.stringify({ base: targetUrl, origin: px.origin, prefix: PROXY_PREFIX, key: px.keyHex, cookies })
    .replace(/</g, "\\u003c")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
  return `<script>window.__PX__=${cfg};</script><script src="${px.origin}/__px/client.js"></script>`;
}

function escapeAttr(v) {
  return String(v).replace(/&/g, "&amp;").replace(/"/g, "&quot;");
}
const NAMED_ENTITIES = { amp: "&", quot: '"', apos: "'", lt: "<", gt: ">", nbsp: "\u00a0" };
/** Decode HTML character references in attribute values (HTMLRewriter returns raw values). */
export function decodeEntities(v) {
  if (v == null) return v;
  return String(v).replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] === "#") {
      const cp = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    const n = NAMED_ENTITIES[e.toLowerCase()];
    return n !== undefined ? n : m;
  });
}
const unescapeAttr = decodeEntities;
const attr = (el, name) => decodeEntities(el.getAttribute(name));

/**
 * String-based HTML rewriting (fallback / tests). Not a full HTML parser, but handles
 * quoted and unquoted attributes, <base>, <style>, inline style, srcset, meta refresh.
 */
export function rewriteHtmlString(html, targetUrl, px, cookies = []) {
  let base = targetUrl;
  const baseMatch = /<base\b[^>]*\bhref\s*=\s*(["']?)([^"'\s>]+)\1[^>]*>/i.exec(html);
  if (baseMatch) {
    try {
      base = new URL(unescapeAttr(baseMatch[2]), targetUrl).href;
    } catch {}
    html = html.replace(baseMatch[0], "");
  }

  // <style> blocks
  html = html.replace(/(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi, (m, a, css, c) => a + rewriteCss(css, base, px) + c);

  // Tags with attributes
  html = html.replace(/<([a-zA-Z][a-zA-Z0-9-]*)(\s[^<>]*?)?(\/?)>/g, (m, tag, attrs, selfClose) => {
    if (!attrs) return m;
    const t = tag.toLowerCase();
    const urlAttrs = URL_ATTRS[t] || [];
    const isRefresh = t === "meta" && /http-equiv\s*=\s*["']?refresh/i.test(attrs);
    const out = attrs.replace(
      /([^\s"'=<>\/]+)(\s*=\s*)("([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g,
      (am, name, eq, _q, dq, sq, uq) => {
        const n = name.toLowerCase();
        const val = unescapeAttr(dq ?? sq ?? uq ?? "");
        let nv = null;
        if (urlAttrs.includes(n)) nv = rewriteUrl(val, base, px);
        else if (n === "srcset" && SRCSET_TAGS.includes(t)) nv = rewriteSrcset(val, base, px);
        else if (n === "style") nv = rewriteCss(val, base, px);
        else if (n === "content" && isRefresh) nv = rewriteMetaRefresh(val, base, px);
        else if (n === "integrity" || n === "nonce") return "";
        if (nv === null) return am;
        return `${name}="${escapeAttr(nv)}"`;
      }
    );
    return `<${tag}${out}${selfClose}>`;
  });

  // Remove CSP meta tags (they would block the injected client).
  html = html.replace(/<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy[^>]*>/gi, "");

  const boot = clientBootstrap(base, px, cookies);
  if (/<head\b[^>]*>/i.test(html)) return html.replace(/<head\b[^>]*>/i, (h) => h + boot);
  if (/<html\b[^>]*>/i.test(html)) return html.replace(/<html\b[^>]*>/i, (h) => h + boot);
  return boot + html;
}

/** Streaming HTML rewriting with Cloudflare's HTMLRewriter. */
export function rewriteHtmlStream(response, targetUrl, px, cookies = []) {
  const state = { base: targetUrl, injected: false };
  const boot = () => clientBootstrap(state.base, px, cookies);

  let rw = new HTMLRewriter()
    .on("base[href]", {
      element(el) {
        try {
          state.base = new URL(attr(el, "href"), targetUrl).href;
        } catch {}
        el.remove();
      },
    })
    .on("head", {
      element(el) {
        if (!state.injected) {
          state.injected = true;
          el.prepend(boot(), { html: true });
        }
      },
    })
    .on("meta[http-equiv]", {
      element(el) {
        const he = (el.getAttribute("http-equiv") || "").toLowerCase();
        if (he === "content-security-policy") el.remove();
        else if (he === "refresh") el.setAttribute("content", rewriteMetaRefresh(attr(el, "content"), state.base, px));
      },
    })
    .on("[style]", {
      element(el) {
        el.setAttribute("style", rewriteCss(attr(el, "style"), state.base, px));
      },
    })
    .on("[integrity]", { element: (el) => el.removeAttribute("integrity") })
    .on("[nonce]", { element: (el) => el.removeAttribute("nonce") })
    .on("style", styleTextHandler(state, px));

  for (const [tag, attrs] of Object.entries(URL_ATTRS)) {
    for (const name of attrs) {
      const sel = `${tag}[${name.replace(":", "\\:")}]`;
      rw = rw.on(sel, {
        element(el) {
          el.setAttribute(name, rewriteUrl(attr(el, name), state.base, px));
        },
      });
    }
  }
  for (const tag of SRCSET_TAGS) {
    rw = rw.on(`${tag}[srcset]`, {
      element(el) {
        el.setAttribute("srcset", rewriteSrcset(attr(el, "srcset"), state.base, px));
      },
    });
  }
  // Fallback injection if the document has no <head>.
  rw = rw.on("body", {
    element(el) {
      if (!state.injected) {
        state.injected = true;
        el.prepend(boot(), { html: true });
      }
    },
  });
  return rw.transform(response);
}

function styleTextHandler(state, px) {
  let buf = "";
  return {
    text(chunk) {
      buf += chunk.text;
      if (chunk.lastInTextNode) {
        chunk.replace(rewriteCss(buf, state.base, px), { html: true });
        buf = "";
      } else {
        chunk.remove();
      }
    },
  };
}
