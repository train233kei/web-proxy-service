// Core HTTP/HTTPS relay: request header shaping, cookie jar integration,
// manual redirect handling, response header sanitising and content rewriting.
import { validateTarget, checkDns } from "./ssrf.js";
import { ProxyError, parseProxyRequest, PROXY_PREFIX } from "./urlcodec.js";
import { getCookiesForRequest, cookieHeader, setCookiesFromResponse, isCrossSite } from "./cookies.js";
import { rewriteHtmlStream, rewriteHtmlString, rewriteCss, rewriteLocation, rewriteMetaRefresh } from "./rewrite.js";

const FORWARD_REQUEST_HEADERS = [
  "accept",
  "accept-language",
  "authorization",
  "cache-control",
  "content-type",
  "if-match",
  "if-modified-since",
  "if-none-match",
  "if-range",
  "if-unmodified-since",
  "pragma",
  "range",
  "user-agent",
  "x-requested-with",
  "sec-fetch-dest",
  "sec-fetch-mode",
];

const STRIP_RESPONSE_HEADERS = [
  "content-security-policy",
  "content-security-policy-report-only",
  "cross-origin-embedder-policy",
  "cross-origin-opener-policy",
  "cross-origin-resource-policy",
  "x-frame-options",
  "strict-transport-security",
  "public-key-pins",
  "set-cookie",
  "set-cookie2",
  "clear-site-data",
  "alt-svc",
  "link",
  "report-to",
  "nel",
  "access-control-allow-origin",
  "access-control-allow-credentials",
  "access-control-allow-headers",
  "access-control-allow-methods",
  "access-control-expose-headers",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "upgrade",
  "proxy-authenticate",
  "server-timing",
];

export const PROXIED_CSP = [
  "default-src 'self' 'unsafe-inline' 'unsafe-eval' data: blob:",
  "connect-src 'self'",
  "form-action 'self'",
  "base-uri 'self'",
  "frame-ancestors 'self'",
].join("; ");

const BLOCKED_METHODS = new Set(["CONNECT", "TRACE", "TRACK"]);

/** Recover the real page URL from the Referer the browser sent to the proxy. */
export function refererTarget(request, selfOrigin, codec) {
  const ref = request.headers.get("referer");
  if (!ref) return null;
  try {
    const r = new URL(ref);
    if (r.origin !== selfOrigin) return null;
    return parseProxyRequest(r.href, codec, PROXY_PREFIX);
  } catch {
    return null;
  }
}

function getSetCookies(headers) {
  if (typeof headers.getSetCookie === "function") return headers.getSetCookie();
  if (typeof headers.getAll === "function") {
    try {
      return headers.getAll("set-cookie");
    } catch {}
  }
  const v = headers.get("set-cookie");
  return v ? v.split(/,(?=\s*[^;,=\s]+=)/) : [];
}

export async function proxyRequest(request, env, ctx, cfg, session, deps = {}) {
  const fetchImpl = deps.fetch || fetch;
  const selfUrl = new URL(request.url);
  const origin = selfUrl.origin;
  const px = session.px(origin);
  const target = parseProxyRequest(request.url, session.codec);
  if (!target) throw new ProxyError(400, "invalid_target", "Missing target URL");

  const method = request.method.toUpperCase();
  if (BLOCKED_METHODS.has(method)) throw new ProxyError(405, "method_not_allowed", `Method ${method} is not allowed`);

  validateTarget(target, cfg, selfUrl.hostname);
  if (cfg.dnsCheck) await checkDns(target.hostname, deps.dnsFetch || fetchImpl);

  // Build upstream request headers.
  const headers = new Headers();
  for (const h of FORWARD_REQUEST_HEADERS) {
    const v = request.headers.get(h);
    if (v) headers.set(h, v);
  }
  if (!headers.has("user-agent")) headers.set("user-agent", "Mozilla/5.0 (compatible; WebProxy/1.0)");

  const refTarget = refererTarget(request, origin, session.codec);
  if (refTarget) headers.set("referer", refTarget.href);
  if (request.headers.has("origin")) {
    headers.set("origin", refTarget ? refTarget.origin : target.origin);
  }

  const mode = request.headers.get("sec-fetch-mode") || "";
  const dest = request.headers.get("sec-fetch-dest") || "";
  const topLevelNavigation = mode === "navigate" && (dest === "document" || dest === "");
  const crossSite = refTarget ? isCrossSite(refTarget.href, target.href) : false;
  const cookies = getCookiesForRequest(session.jar, target, { crossSite, topLevelNavigation, method });
  if (cookies.length) headers.set("cookie", cookieHeader(cookies));

  // Request body with size guard.
  let body = null;
  if (!["GET", "HEAD"].includes(method)) {
    const len = Number(request.headers.get("content-length") || 0);
    if (len > cfg.maxRequestBody) throw new ProxyError(413, "body_too_large", "Request body too large");
    const buf = await request.arrayBuffer();
    if (buf.byteLength > cfg.maxRequestBody) throw new ProxyError(413, "body_too_large", "Request body too large");
    body = buf.byteLength ? buf : null;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), cfg.upstreamTimeoutMs);
  let upstream;
  try {
    upstream = await fetchImpl(target.href, { method, headers, body, redirect: "manual", signal: controller.signal });
  } catch (e) {
    if (e && e.name === "AbortError") throw new ProxyError(504, "upstream_timeout", "Upstream server timed out");
    throw new ProxyError(502, "upstream_unreachable", `Could not reach upstream: ${e && e.message ? e.message : e}`);
  } finally {
    clearTimeout(timer);
  }

  // Cookie jar update.
  const setCookies = getSetCookies(upstream.headers);
  if (setCookies.length && setCookiesFromResponse(session.jar, setCookies, target)) session.dirty = true;

  // Response headers.
  const out = new Headers(upstream.headers);
  for (const h of STRIP_RESPONSE_HEADERS) out.delete(h);
  out.set("referrer-policy", "same-origin");
  out.set("x-content-type-options", "nosniff");
  // Containment: proxied pages may only load from / connect to the proxy origin itself. Anything
  // the URL rewriting misses is blocked instead of leaking a direct request to the target site.
  if (cfg.strictCsp) out.set("content-security-policy", PROXIED_CSP);

  // Redirects: rewrite Location so the browser follows through the proxy.
  if (upstream.status >= 300 && upstream.status < 400 && upstream.headers.has("location")) {
    const loc = upstream.headers.get("location");
    let next;
    try {
      next = new URL(loc, target);
      validateTarget(next, cfg, selfUrl.hostname);
    } catch (e) {
      if (e instanceof ProxyError) throw new ProxyError(e.status, "redirect_blocked", `Redirect blocked: ${e.message}`);
      throw new ProxyError(502, "bad_redirect", "Upstream sent an invalid redirect");
    }
    out.set("location", rewriteLocation(next.href, target.href, px));
    out.delete("content-length");
    return new Response(upstream.body, { status: upstream.status, statusText: upstream.statusText, headers: out });
  }
  if (upstream.headers.has("refresh")) out.set("refresh", rewriteMetaRefresh(upstream.headers.get("refresh"), target.href, px));

  const ctype = (upstream.headers.get("content-type") || "").toLowerCase();
  const nullBody = method === "HEAD" || [101, 204, 205, 304].includes(upstream.status);
  if (nullBody) return new Response(null, { status: upstream.status, statusText: upstream.statusText, headers: out });

  const scriptCookies = getCookiesForRequest(session.jar, target, { script: true }).map((c) => ({ name: c.name, value: c.value }));

  if (ctype.includes("text/html") || ctype.includes("application/xhtml")) {
    out.delete("content-length");
    out.delete("content-encoding");
    out.set("cache-control", "private, no-store");
    const base = new Response(upstream.body, { status: upstream.status, statusText: upstream.statusText, headers: out });
    if (typeof HTMLRewriter !== "undefined" && !deps.forceStringRewrite) {
      return rewriteHtmlStream(base, target.href, px, scriptCookies);
    }
    const html = await readLimited(base, cfg.maxRewriteBytes);
    return new Response(rewriteHtmlString(html, target.href, px, scriptCookies), { status: upstream.status, headers: out });
  }

  if (ctype.includes("text/css")) {
    out.delete("content-length");
    out.delete("content-encoding");
    const css = await readLimited(upstream, cfg.maxRewriteBytes);
    return new Response(rewriteCss(css, target.href, px), { status: upstream.status, statusText: upstream.statusText, headers: out });
  }

  // JS, images, fonts, JSON, media: stream through unchanged.
  return new Response(upstream.body, { status: upstream.status, statusText: upstream.statusText, headers: out });
}

async function readLimited(response, limit) {
  const buf = await response.arrayBuffer();
  if (buf.byteLength > limit) throw new ProxyError(413, "response_too_large", "Response too large to rewrite");
  return new TextDecoder().decode(buf);
}
