// Cloudflare Worker entry point and router.
import { loadConfig } from "./config.js";
import { ProxyError, PROXY_PREFIX, WS_PREFIX, proxify } from "./urlcodec.js";
import { validateTarget } from "./ssrf.js";
import { Session, sessionCookieHeader, clearSessionCookieHeader } from "./session.js";
import { proxyRequest, refererTarget } from "./proxy.js";
import { proxyWebSocket } from "./websocket.js";
import { parseSetCookie, storeCookie } from "./cookies.js";
import { CLIENT_JS } from "./client.js";

export const VERSION = "2.0.0";
const rateBuckets = new Map();

function rateLimited(ip, cfg) {
  if (!cfg.rateLimitPerMinute) return false;
  ip = ip || "local";
  const now = Date.now();
  const minute = Math.floor(now / 60000);
  const b = rateBuckets.get(ip);
  if (!b || b.minute !== minute) {
    rateBuckets.set(ip, { minute, count: 1 });
    if (rateBuckets.size > 10000) rateBuckets.clear();
    return false;
  }
  b.count++;
  return b.count > cfg.rateLimitPerMinute;
}

function corsHeaders(request, cfg) {
  const origin = request.headers.get("origin");
  const h = new Headers();
  if (origin && cfg.frontendUrl && origin === new URL(cfg.frontendUrl).origin) {
    h.set("access-control-allow-origin", origin);
    h.set("access-control-allow-methods", "GET, POST, OPTIONS");
    h.set("access-control-allow-headers", "content-type");
    h.set("access-control-max-age", "86400");
    h.set("vary", "origin");
  }
  return h;
}

function json(data, status = 200, extra = new Headers()) {
  const h = new Headers(extra);
  h.set("content-type", "application/json; charset=utf-8");
  h.set("cache-control", "no-store");
  return new Response(JSON.stringify(data), { status, headers: h });
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

export function errorResponse(err, request, cfg) {
  const status = err instanceof ProxyError ? err.status : 500;
  const code = err instanceof ProxyError ? err.code : "internal_error";
  const message = err instanceof ProxyError ? err.message : "Unexpected proxy error";
  const accept = request.headers.get("accept") || "";
  const dest = request.headers.get("sec-fetch-dest") || "";
  if (accept.includes("text/html") && (dest === "document" || dest === "")) {
    const home = cfg.frontendUrl || "/";
    const html = `<!doctype html><html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Proxy error ${status}</title>
<style>body{font-family:system-ui,sans-serif;background:#0f1115;color:#e6e8ec;display:grid;place-items:center;min-height:100vh;margin:0}
main{max-width:560px;padding:32px;border:1px solid #262a33;border-radius:12px;background:#151821}
h1{font-size:20px;margin:0 0 8px}code{background:#1e2230;padding:2px 6px;border-radius:4px}a{color:#7aa2ff}</style></head>
<body><main><h1>プロキシエラー (${status})</h1><p>${escapeHtml(message)}</p><p>コード: <code>${escapeHtml(code)}</code></p><p><a href="${escapeHtml(home)}">トップへ戻る</a></p></main></body></html>`;
    return new Response(html, { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
  }
  return json({ error: { status, code, message } }, status);
}

function safeEqual(a, b) {
  a = String(a || "");
  b = String(b || "");
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) diff |= (a.charCodeAt(i) | 0) ^ (b.charCodeAt(i) | 0);
  return diff === 0 && a.length > 0;
}

/**
 * Relay gate. When RELAY_SECRET is set the Worker is only reachable through the Render relay:
 * requests must carry the shared secret in X-PX-Relay, and are re-addressed to PUBLIC_ORIGIN so
 * every generated URL, cookie and Origin check uses the onrender.com origin the browser sees.
 * Returns { request, clientIp }.
 */
export function relayGate(request, env, cfg) {
  const direct = { request, clientIp: request.headers.get("cf-connecting-ip") };
  if (!env.RELAY_SECRET) return direct;
  const url = new URL(request.url);
  if (!safeEqual(request.headers.get("x-px-relay"), env.RELAY_SECRET)) {
    throw new ProxyError(403, "direct_access_forbidden", "このプロキシはフロントエンド経由でのみ利用できます。");
  }
  // Never let a proxied page target the Worker's own hostname.
  cfg.blockedHosts.push(url.hostname.toLowerCase());
  const pub = env.PUBLIC_ORIGIN || cfg.frontendUrl;
  const target = pub ? new URL(url.pathname + url.search, pub) : url;
  const headers = new Headers(request.headers);
  const clientIp = headers.get("x-px-client-ip") || direct.clientIp;
  headers.delete("x-px-relay");
  headers.delete("x-px-client-ip");
  const init = { method: request.method, headers, redirect: "manual" };
  if (request.method !== "GET" && request.method !== "HEAD") {
    init.body = request.body;
    init.duplex = "half"; // required by undici (Node tests) for streaming bodies; ignored by Workers
  }
  return { request: new Request(target.href, init), clientIp };
}

/** Read the "url" field from a JSON or form-encoded POST body. */
async function readInput(request) {
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  const len = Number(request.headers.get("content-length") || 0);
  if (len > 16384) throw new ProxyError(413, "body_too_large", "Input too large");
  if (ct.includes("application/json")) {
    const body = await request.json().catch(() => ({}));
    return body && body.url;
  }
  if (ct.includes("application/x-www-form-urlencoded") || ct.includes("multipart/form-data")) {
    const form = await request.formData();
    return form.get("url");
  }
  throw new ProxyError(415, "unsupported_media_type", "Send JSON or form data");
}

/** Normalise free-form user input into a URL (or a search query). */
export function normalizeInput(input) {
  const s = String(input || "").trim();
  if (!s) throw new ProxyError(400, "missing_url", "URL is required");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) return new URL(s);
  if (!/\s/.test(s) && /^[^\s/]+\.[^\s/]{2,}(\/.*)?$/.test(s)) return new URL("https://" + s);
  return new URL("https://duckduckgo.com/html/?q=" + encodeURIComponent(s));
}

async function withSession(request, env, cfg, fn, ctx = {}) {
  const session = await Session.load(request, env, cfg.sessionTtl);
  const res = await fn(session);
  // Persist before responding so the very next request (e.g. a redirect target) sees new cookies.
  // save() never throws, so KV hiccups cannot break the response.
  await session.save();
  if (session.isNew && res.status !== 101) {
    const secure = new URL(request.url).protocol === "https:";
    const r = new Response(res.body, res);
    r.headers.append("set-cookie", sessionCookieHeader(session.id, cfg.sessionTtl, secure, cfg.sameSite));
    return r;
  }
  return res;
}

export async function handle(request, env = {}, ctx = {}, deps = {}) {
  const cfg = loadConfig(env);
  let url = new URL(request.url);

  try {
    // Health stays reachable directly (no data, no proxying) for monitoring.
    if (env.RELAY_SECRET && url.pathname === "/api/health" && !request.headers.has("x-px-relay")) {
      return json({ ok: true, version: VERSION, relayOnly: Boolean(env.RELAY_SECRET) });
    }
    const gated = relayGate(request, env, cfg);
    request = gated.request;
    url = new URL(request.url);
    const path = url.pathname;
    if (rateLimited(gated.clientIp, cfg)) throw new ProxyError(429, "rate_limited", "Too many requests");

    if (request.method === "OPTIONS" && path.startsWith("/api/")) {
      return new Response(null, { status: 204, headers: corsHeaders(request, cfg) });
    }

    if (path === "/" || path === "") {
      if (cfg.frontendUrl) return Response.redirect(cfg.frontendUrl, 302);
      return json({ service: "web-proxy-worker", version: VERSION, usage: "POST /go (form field: url)" });
    }

    if (path === "/api/health") {
      return json({ ok: true, version: VERSION, store: env.SESSION_DO ? "durable_object" : env.SESSIONS ? "kv" : "memory", relayOnly: Boolean(env.RELAY_SECRET), websocket: cfg.enableWebSocket, allowlist: cfg.allowedHosts.length > 0 }, 200, corsHeaders(request, cfg));
    }

    if (path === "/api/resolve") {
      // Validates input without fetching. POST body only, so the destination never appears in a URL.
      if (request.method !== "POST") throw new ProxyError(405, "method_not_allowed", "Use POST with a JSON body {\"url\": ...}");
      const input = await readInput(request);
      const target = normalizeInput(input);
      validateTarget(target, cfg, url.hostname);
      return json({ ok: true, target: target.href }, 200, corsHeaders(request, cfg));
    }

    if (path === "/__px/client.js") {
      return new Response(CLIENT_JS, {
        headers: { "content-type": "application/javascript; charset=utf-8", "cache-control": "public, max-age=300" },
      });
    }

    if (path === "/go") {
      // Entry point from the frontend: a top-level form POST. The destination is only in the
      // request body; the browser is redirected to an opaque, session-bound token URL.
      if (request.method !== "POST") {
        throw new ProxyError(405, "method_not_allowed", "宛先 URL をクエリに含める方式は廃止されました。フロントエンドのフォームから開いてください。");
      }
      const input = await readInput(request);
      const target = normalizeInput(input);
      validateTarget(target, cfg, url.hostname);
      return await withSession(request, env, cfg, async (session) =>
        new Response(null, { status: 303, headers: { location: proxify(target.href, session.px(url.origin)), "cache-control": "no-store", "referrer-policy": "no-referrer" } })
      );
    }

    if (path === "/__px/cookie" && request.method === "POST") {
      if (request.headers.get("origin") !== url.origin) throw new ProxyError(403, "bad_origin", "Cross-origin cookie writes are not allowed");
      return await withSession(request, env, cfg, async (session) => {
        const body = await request.json().catch(() => ({}));
        let target;
        try {
          target = new URL(body.url);
          validateTarget(target, cfg, url.hostname);
        } catch {
          throw new ProxyError(400, "invalid_target", "Invalid cookie URL");
        }
        const c = parseSetCookie(String(body.cookie || "").slice(0, 4096), target);
        if (!c || c.httpOnly) return json({ ok: false }, 400);
        if (storeCookie(session.jar, c, Date.now(), { fromScript: true })) session.dirty = true;
        return json({ ok: true });
      });
    }

    if (path === "/__px/clear") {
      if (request.method !== "POST") throw new ProxyError(405, "method_not_allowed", "Use POST");
      const reqOrigin = request.headers.get("origin");
      const allowed = [url.origin, cfg.frontendUrl ? new URL(cfg.frontendUrl).origin : null].filter(Boolean);
      if (reqOrigin && !allowed.includes(reqOrigin)) throw new ProxyError(403, "bad_origin", "Origin not allowed");
      const session = await Session.load(request, env, cfg.sessionTtl);
      await session.destroy();
      const secure = url.protocol === "https:";
      const headers = new Headers({ "set-cookie": clearSessionCookieHeader(secure, cfg.sameSite), "cache-control": "no-store" });
      if (cfg.frontendUrl) {
        headers.set("location", cfg.frontendUrl + (cfg.frontendUrl.includes("?") ? "&" : "?") + "cleared=1");
        return new Response(null, { status: 303, headers });
      }
      return json({ ok: true, cleared: true }, 200, headers);
    }

    if (path === "/__px/session") {
      return await withSession(request, env, cfg, async (session) =>
        json({
          sessionActive: !session.isNew,
          cookies: session.jar.cookies.map((c) => ({
            name: c.name,
            domain: (c.hostOnly ? "" : ".") + c.domain,
            path: c.path,
            expires: c.expires ? new Date(c.expires).toISOString() : "session",
            secure: c.secure,
            httpOnly: c.httpOnly,
            sameSite: c.sameSite,
          })),
        })
      );
    }

    if (path.startsWith(WS_PREFIX)) {
      return await withSession(request, env, cfg, (session) => proxyWebSocket(request, env, cfg, session, deps), ctx);
    }

    if (path.startsWith(PROXY_PREFIX)) {
      return await withSession(request, env, cfg, (session) => proxyRequest(request, env, ctx, cfg, session, deps), ctx);
    }

    // Fallback: a page navigated to an absolute path like "/login" without going through the client patch.
    // Resolve it against the page the browser came from (Referer) and redirect into the proxy.
    if (request.headers.get("referer")) {
      return await withSession(request, env, cfg, async (session) => {
        let ref = null;
        try {
          ref = refererTarget(request, url.origin, session.codec);
        } catch {}
        if (!ref) throw new ProxyError(404, "not_found", "Not found");
        const resolved = new URL(path + url.search, ref);
        validateTarget(resolved, cfg, url.hostname);
        return new Response(null, { status: 307, headers: { location: proxify(resolved.href, session.px(url.origin)), "cache-control": "no-store" } });
      });
    }
    throw new ProxyError(404, "not_found", "Not found");
  } catch (err) {
    if (!(err instanceof ProxyError)) console.error("proxy error", err && err.stack ? err.stack : err);
    return errorResponse(err, request, cfg);
  }
}

export { SessionStore } from "./sessiondo.js";

export default {
  fetch: (request, env, ctx) => handle(request, env, ctx),
};
