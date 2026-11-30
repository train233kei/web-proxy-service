import { test } from "node:test";
import assert from "node:assert/strict";
import { handle, normalizeInput } from "../src/index.js";
import { CLIENT_JS } from "../src/client.js";
import { pxCreateCodec, deriveSessionKey } from "../src/token.js";

const O = "https://px.test";
const SECRET = "test-secret";
const env = { DNS_CHECK: "false", RATE_LIMIT_PER_MINUTE: "0", PROXY_SECRET: SECRET };

// Each test uses its own session id so the in-memory jar is isolated.
let sidCounter = 0;
function newSession() {
  const sid = (++sidCounter).toString(16).padStart(48, "0");
  const codec = pxCreateCodec(deriveSessionKey(SECRET, sid));
  return { sid, cookie: `__pxs=${sid}`, p: (u) => `${O}/p/${codec.encode(u)}`, ws: (u) => `${O}/ws/${codec.encode(u)}`, codec };
}

function mockUpstream(routes) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    calls.push({ url, init, headers: new Headers(init.headers) });
    const r = routes[url] || routes["*"];
    if (!r) throw new Error("ENOTFOUND " + url);
    return typeof r === "function" ? r(url, init) : r.clone();
  };
  return { fetch, calls, forceStringRewrite: true };
}

const req = (url, init = {}) => new Request(url, init);
const sessionCookie = (res) => (res.headers.get("set-cookie") || "").match(/__pxs=([a-f0-9]+)/)?.[1];
const form = (obj) => ({ method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(obj).toString() });

test("normalizeInput", () => {
  assert.equal(normalizeInput("example.com").href, "https://example.com/");
  assert.equal(normalizeInput("http://a.example/x").href, "http://a.example/x");
  assert.ok(normalizeInput("hello world").href.startsWith("https://duckduckgo.com/html/?q=hello%20world"));
});

test("POST /go redirects to an opaque, session-bound token URL", async () => {
  const res = await handle(req(`${O}/go`, form({ url: "secret-site.example/path?x=1" })), env);
  assert.equal(res.status, 303);
  const loc = res.headers.get("location");
  assert.ok(loc.startsWith(`${O}/p/`));
  assert.ok(!loc.includes("secret-site"), "destination must not appear in the URL");
  assert.ok(!loc.includes("?"), "no query string");
  const sid = sessionCookie(res);
  assert.ok(sid);
  assert.match(res.headers.get("set-cookie"), /SameSite=None; Secure/);
  const codec = pxCreateCodec(deriveSessionKey(SECRET, sid));
  assert.equal(codec.decode(loc.slice(`${O}/p/`.length)), "https://secret-site.example/path?x=1");
});

test("POST /go reuses the existing session", async () => {
  const s = newSession();
  const res = await handle(req(`${O}/go`, { ...form({ url: "example.com" }), headers: { "content-type": "application/x-www-form-urlencoded", cookie: s.cookie } }), env);
  assert.equal(res.headers.get("location"), s.p("https://example.com/"));
  assert.equal(res.headers.get("set-cookie"), null);
});

test("GET /go with the destination in the query string is rejected", async () => {
  const res = await handle(req(`${O}/go?url=example.com`), env);
  assert.equal(res.status, 405);
});

test("POST /go blocks SSRF targets", async () => {
  const res = await handle(req(`${O}/go`, form({ url: "http://169.254.169.254/" })), env);
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error.code, "private_address");
});

test("/api/resolve accepts JSON POST only and returns no proxy URL", async () => {
  const e = { ...env, FRONTEND_URL: "https://front.example" };
  const ok = await handle(req(`${O}/api/resolve`, { method: "POST", headers: { "content-type": "application/json", origin: "https://front.example" }, body: JSON.stringify({ url: "example.com" }) }), e);
  assert.deepEqual(await ok.json(), { ok: true, target: "https://example.com/" });
  assert.equal(ok.headers.get("access-control-allow-origin"), "https://front.example");
  assert.equal((await handle(req(`${O}/api/resolve?url=example.com`), e)).status, 405);
});

test("tokens from another session or plain base64 URLs are rejected", async () => {
  const a = newSession(), b = newSession();
  const r1 = await handle(req(a.p("https://site.example/"), { headers: { cookie: b.cookie } }), env);
  assert.equal(r1.status, 400);
  assert.equal((await r1.json()).error.code, "invalid_token");
  const legacy = `${O}/p/${Buffer.from("https://site.example/").toString("base64url")}`;
  assert.equal((await handle(req(legacy, { headers: { cookie: a.cookie } }), env)).status, 400);
});

test("HTML is proxied, rewritten with tokens, sanitised; cookies persisted", async () => {
  const s = newSession();
  const up = mockUpstream({
    "https://site.example/": () =>
      new Response(`<html><head><title>t</title></head><body><a href="/a">a</a><img src="i.png"></body></html>`, {
        headers: [
          ["content-type", "text/html; charset=utf-8"],
          ["content-security-policy", "default-src 'none'"],
          ["x-frame-options", "DENY"],
          ["set-cookie", "sid=xyz; Path=/; HttpOnly; Secure; SameSite=Lax"],
          ["set-cookie", "pref=dark; Path=/"],
        ],
      }),
    "https://site.example/a": () => new Response("ok", { headers: { "content-type": "text/plain" } }),
  });
  const r1 = await handle(req(s.p("https://site.example/"), { headers: { cookie: s.cookie, accept: "text/html", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" } }), env, {}, up);
  assert.equal(r1.status, 200);
  const body = await r1.text();
  assert.ok(body.includes(`href="${s.p("https://site.example/a")}"`));
  assert.ok(body.includes(`src="${s.p("https://site.example/i.png")}"`));
  assert.ok(!/href="[^"]*site\.example/.test(body), "no plain destination in rewritten links");
  assert.ok(body.includes("/__px/client.js"));
  assert.ok(body.includes('"name":"pref"'));
  assert.ok(!body.includes('"name":"sid"'));
  assert.match(r1.headers.get("content-security-policy"), /^default-src 'self' 'unsafe-inline'/, "upstream CSP replaced by the containment CSP");
  assert.match(r1.headers.get("content-security-policy"), /connect-src 'self'/);
  assert.equal(r1.headers.get("x-frame-options"), null);
  assert.equal(r1.headers.get("x-proxy-target"), null, "target is not leaked in headers");
  assert.equal(r1.headers.get("set-cookie"), null, "upstream cookies are not leaked to the browser");

  const r2 = await handle(req(s.p("https://site.example/a"), { headers: { cookie: s.cookie, referer: s.p("https://site.example/") } }), env, {}, up);
  assert.equal(await r2.text(), "ok");
  const sent = up.calls[1].headers;
  assert.equal(sent.get("cookie"), "sid=xyz; pref=dark");
  assert.equal(sent.get("referer"), "https://site.example/");

  const info = await (await handle(req(`${O}/__px/session`, { headers: { cookie: s.cookie } }), env)).json();
  assert.deepEqual(info.cookies.map((c) => c.name).sort(), ["pref", "sid"]);
});

test("redirects are passed to the browser with a token Location", async () => {
  const s = newSession();
  const up = mockUpstream({ "https://site.example/old": () => new Response(null, { status: 301, headers: { location: "/new?x=1" } }) });
  const r = await handle(req(s.p("https://site.example/old"), { headers: { cookie: s.cookie } }), env, {}, up);
  assert.equal(r.status, 301);
  assert.equal(r.headers.get("location"), s.p("https://site.example/new?x=1"));
  assert.ok(!r.headers.get("location").includes("site.example"));
  assert.equal(up.calls[0].init.redirect, "manual");
});

test("redirects to private addresses are blocked", async () => {
  const s = newSession();
  const up = mockUpstream({ "https://site.example/r": () => new Response(null, { status: 302, headers: { location: "http://127.0.0.1/admin" } }) });
  const r = await handle(req(s.p("https://site.example/r"), { headers: { cookie: s.cookie } }), env, {}, up);
  assert.equal(r.status, 403);
  assert.equal((await r.json()).error.code, "redirect_blocked");
});

test("direct SSRF via a valid token is blocked and returns HTML error page for navigations", async () => {
  const s = newSession();
  const r = await handle(req(s.p("http://10.0.0.5/"), { headers: { cookie: s.cookie, accept: "text/html" } }), env);
  assert.equal(r.status, 403);
  assert.match(r.headers.get("content-type"), /text\/html/);
  assert.match(await r.text(), /private_address/);
});

test("fetch/XHR style POST forwards body and rewrites Origin/Referer", async () => {
  const s = newSession();
  const up = mockUpstream({
    "https://api.example/data": async (u, init) => new Response(JSON.stringify({ got: new TextDecoder().decode(init.body) }), { headers: { "content-type": "application/json", "access-control-allow-origin": "*" } }),
  });
  const r = await handle(
    req(s.p("https://api.example/data"), {
      method: "POST",
      body: JSON.stringify({ a: 1 }),
      headers: { cookie: s.cookie, "content-type": "application/json", origin: O, referer: s.p("https://site.example/page"), "x-requested-with": "XMLHttpRequest" },
    }),
    env, {}, up
  );
  assert.deepEqual(await r.json(), { got: '{"a":1}' });
  const h = up.calls[0].headers;
  assert.equal(h.get("origin"), "https://site.example");
  assert.equal(h.get("referer"), "https://site.example/page");
  assert.equal(h.get("x-requested-with"), "XMLHttpRequest");
  assert.equal(r.headers.get("access-control-allow-origin"), null);
});

test("cross-site subresource requests do not send SameSite=Lax cookies", async () => {
  const s = newSession();
  const up = mockUpstream({
    "https://b.example/set": () => new Response("x", { headers: [["set-cookie", "lax=1; SameSite=Lax"], ["set-cookie", "none=1; SameSite=None; Secure"]] }),
    "https://b.example/img": () => new Response("img", { headers: { "content-type": "image/png" } }),
  });
  await handle(req(s.p("https://b.example/set"), { headers: { cookie: s.cookie } }), env, {}, up);
  await handle(req(s.p("https://b.example/img"), { headers: { cookie: s.cookie, referer: s.p("https://a.example/"), "sec-fetch-mode": "no-cors", "sec-fetch-dest": "image" } }), env, {}, up);
  assert.equal(up.calls[1].headers.get("cookie"), "none=1");
});

test("CSS responses are rewritten; binary responses streamed", async () => {
  const s = newSession();
  const up = mockUpstream({
    "https://site.example/s.css": () => new Response("a{background:url(x.png)}", { headers: { "content-type": "text/css" } }),
    "https://site.example/x.png": () => new Response(new Uint8Array([137, 80, 78, 71]), { headers: { "content-type": "image/png" } }),
  });
  const css = await (await handle(req(s.p("https://site.example/s.css"), { headers: { cookie: s.cookie } }), env, {}, up)).text();
  assert.equal(css, `a{background:url(${s.p("https://site.example/x.png")})}`);
  const img = new Uint8Array(await (await handle(req(s.p("https://site.example/x.png"), { headers: { cookie: s.cookie } }), env, {}, up)).arrayBuffer());
  assert.deepEqual([...img], [137, 80, 78, 71]);
});

test("upstream failure returns 502 JSON", async () => {
  const s = newSession();
  const r = await handle(req(s.p("https://down.example/"), { headers: { cookie: s.cookie } }), env, {}, mockUpstream({}));
  assert.equal(r.status, 502);
  assert.equal((await r.json()).error.code, "upstream_unreachable");
});

test("referer fallback for unproxied absolute paths", async () => {
  const s = newSession();
  const r = await handle(req(`${O}/login?x=1`, { headers: { cookie: s.cookie, referer: s.p("https://site.example/dir/page") } }), env);
  assert.equal(r.status, 307);
  assert.equal(r.headers.get("location"), s.p("https://site.example/login?x=1"));
});

test("script cookies via /__px/cookie: same-origin only, never HttpOnly", async () => {
  const s = newSession();
  const post = (cookie, origin = O) => req(`${O}/__px/cookie`, { method: "POST", headers: { cookie: s.cookie, origin, "content-type": "application/json" }, body: JSON.stringify({ url: "https://site.example/", cookie }) });
  assert.equal((await handle(post("js=1; path=/"), env)).status, 200);
  assert.equal((await handle(post("h=1; HttpOnly"), env)).status, 400);
  assert.equal((await handle(post("evil=1", "https://attacker.example"), env)).status, 403);
  const up = mockUpstream({ "*": () => new Response("ok") });
  await handle(req(s.p("https://site.example/"), { headers: { cookie: s.cookie } }), env, {}, up);
  assert.equal(up.calls[0].headers.get("cookie"), "js=1");
});

test("session clear: POST only with allowed Origin", async () => {
  const e = { ...env, FRONTEND_URL: "https://front.example" };
  assert.equal((await handle(req(`${O}/__px/clear`), e)).status, 405);
  assert.equal((await handle(req(`${O}/__px/clear`, { method: "POST", headers: { origin: "https://attacker.example" } }), e)).status, 403);
  const r = await handle(req(`${O}/__px/clear`, { method: "POST", headers: { origin: "https://front.example" } }), e);
  assert.equal(r.status, 303);
  assert.match(r.headers.get("set-cookie"), /Max-Age=0/);
});

test("WebSocket endpoint requires upgrade and validates target", async () => {
  const s = newSession();
  const r = await handle(req(s.ws("wss://echo.example/"), { headers: { cookie: s.cookie } }), env);
  assert.equal(r.status, 426);
  const r2 = await handle(req(s.ws("ws://127.0.0.1/"), { headers: { cookie: s.cookie, upgrade: "websocket" } }), env);
  assert.equal(r2.status, 403);
});

test("blocked methods and health/CORS", async () => {
  const s = newSession();
  const fake = { method: "TRACE", url: s.p("https://site.example/"), headers: new Headers({ cookie: s.cookie }) };
  assert.equal((await handle(fake, env)).status, 405);
  const h = await handle(req(`${O}/api/health`, { headers: { origin: "https://front.example" } }), { ...env, FRONTEND_URL: "https://front.example" });
  assert.equal(h.headers.get("access-control-allow-origin"), "https://front.example");
  assert.equal((await h.json()).ok, true);
});

test("rate limiting", async () => {
  const e = { ...env, RATE_LIMIT_PER_MINUTE: "2" };
  const mk = () => req(`${O}/api/health`, { headers: { "cf-connecting-ip": "203.0.113.77" } });
  await handle(mk(), e); await handle(mk(), e);
  assert.equal((await handle(mk(), e)).status, 429);
});

test("a failing KV write does not break the proxied response", async () => {
  const s = newSession();
  const brokenKv = { get: async () => null, put: async () => { throw new Error("KV PUT failed: 429"); }, delete: async () => {} };
  const up = mockUpstream({ "*": () => new Response("img", { headers: [["content-type", "image/png"], ["set-cookie", "a=1"]] }) });
  const r = await handle(req(s.p("https://img.example/x.png"), { headers: { cookie: s.cookie } }), { ...env, SESSIONS: brokenKv }, {}, up);
  assert.equal(r.status, 200);
  assert.equal(await r.text(), "img");
});

test("client runtime is valid JS, holds no key itself, and produces the same tokens as the Worker", () => {
  assert.doesNotThrow(() => new Function(CLIENT_JS));
  assert.ok(!/[a-f0-9]{64}/.test(CLIENT_JS), "no key material in the cached client script");
  // Run the embedded codec the way the browser does.
  const s = newSession();
  const key = Buffer.from(deriveSessionKey(SECRET, s.sid)).toString("hex");
  const src = CLIENT_JS.slice(CLIENT_JS.indexOf("function pxSha256"), CLIENT_JS.indexOf("var PX = window.__PX__"));
  const browserCodec = new Function(src + "; return pxCreateCodec(pxHexDec(" + JSON.stringify(key) + "));")();
  assert.equal(`${O}/p/${browserCodec.encode("https://site.example/a?b=1")}`, s.p("https://site.example/a?b=1"));
});

// --- Durable Object session store -------------------------------------------------------------
import { SessionStore } from "../src/sessiondo.js";

function mockDurableNamespace() {
  const instances = new Map();
  const makeStorage = () => {
    const m = new Map();
    return {
      alarm: null,
      get: async (k) => m.get(k),
      put: async (k, v) => void m.set(k, v),
      deleteAll: async () => void m.clear(),
      setAlarm: async function (t) { this.alarm = t; },
      _map: m,
    };
  };
  return {
    instances,
    idFromName: (name) => name,
    get(id) {
      if (!instances.has(id)) instances.set(id, new SessionStore({ storage: makeStorage() }));
      const obj = instances.get(id);
      return { fetch: (url, init) => obj.fetch(new Request(url, init)) };
    },
  };
}

// KV that serves cached (stale) values for keys it has already read, like the edge cache.
function staleKv() {
  const data = new Map(), cache = new Map();
  return {
    get: async (k) => (cache.has(k) ? cache.get(k) : (cache.set(k, data.get(k) ?? null), data.get(k) ?? null)),
    put: async (k, v) => void data.set(k, v),
    delete: async (k) => void data.delete(k),
  };
}

async function redirectCookieFlow(storeEnv) {
  const s = newSession();
  const up = mockUpstream({
    "https://a.example/page": new Response("<p>hi</p>", { headers: { "content-type": "text/html" } }),
    "https://a.example/set": new Response(null, { status: 302, headers: { location: "/check", "set-cookie": "demo=ok; Path=/" } }),
    "https://a.example/check": (u, init) => new Response(new Headers(init.headers).get("cookie") || "none"),
  });
  const e = { ...env, ...storeEnv };
  await handle(req(s.p("https://a.example/page"), { headers: { cookie: s.cookie } }), e, {}, up); // warms any read cache
  await handle(req(s.p("https://a.example/set"), { headers: { cookie: s.cookie } }), e, {}, up);
  const r = await handle(req(s.p("https://a.example/check"), { headers: { cookie: s.cookie } }), e, {}, up);
  return r.text();
}

test("stale KV reproduces the lost-cookie-after-redirect bug (documents why DO is used)", async () => {
  assert.equal(await redirectCookieFlow({ SESSIONS: staleKv() }), "none");
});

test("Durable Object store keeps cookies set on a redirect for the next request", async () => {
  const ns = mockDurableNamespace();
  assert.equal(await redirectCookieFlow({ SESSION_DO: ns, SESSIONS: staleKv() }), "demo=ok");
  const [obj] = ns.instances.values();
  assert.ok(obj.storage.alarm > Date.now(), "TTL alarm scheduled");
});

test("Durable Object store: clear deletes the jar; alarm expires it", async () => {
  const ns = mockDurableNamespace();
  const stub = ns.get("x");
  await stub.fetch("https://session.internal/jar?ttl=60", { method: "PUT", body: '{"cookies":[]}' });
  assert.equal((await stub.fetch("https://session.internal/jar", { method: "GET" })).status, 200);
  await ns.instances.get("x").alarm();
  assert.equal((await stub.fetch("https://session.internal/jar", { method: "GET" })).status, 404);
});

// --- Relay-only mode (browser talks to Render only) --------------------------------------------
const RELAY = { ...env, RELAY_SECRET: "relay-secret-123", PUBLIC_ORIGIN: "https://front.example" };
const relayed = (url, init = {}) => {
  const h = new Headers(init.headers);
  h.set("x-px-relay", "relay-secret-123");
  h.set("x-px-client-ip", "198.51.100.9");
  return req(url, { ...init, headers: h });
};

test("relay mode: direct access to the Worker is refused", async () => {
  const s = newSession();
  for (const r of [
    req(s.p("https://site.example/"), { headers: { cookie: s.cookie } }),
    req(`${O}/go`, form({ url: "https://site.example/" })),
    req(s.p("https://site.example/"), { headers: { cookie: s.cookie, "x-px-relay": "wrong" } }),
  ]) assert.equal((await handle(r, RELAY)).status, 403);
  const h = await handle(req(`${O}/api/health`), RELAY);
  assert.equal(h.status, 200);
  assert.equal((await h.json()).relayOnly, true);
});

test("relay mode: URLs, Location and the session cookie use the public (Render) origin", async () => {
  const r = await handle(relayed(`${O}/go`, form({ url: "https://site.example/a" })), RELAY);
  assert.equal(r.status, 303);
  const loc = r.headers.get("location");
  assert.ok(loc.startsWith("https://front.example/p/"), loc);
  assert.ok(!loc.includes("site.example"));
  const sc = r.headers.get("set-cookie");
  assert.match(sc, /SameSite=Lax; Secure/);
  assert.ok(!/Domain=/i.test(sc));

  const sid = sessionCookie(r);
  const up = mockUpstream({
    "https://site.example/a": (u, init) => {
      const h = new Headers(init.headers);
      assert.equal(h.get("x-px-relay"), null, "relay secret must never reach the target site");
      assert.equal(h.get("x-px-client-ip"), null);
      return new Response('<a href="/b">b</a>', { headers: { "content-type": "text/html" } });
    },
  });
  const page = await handle(relayed(loc.replace("https://front.example", O), { headers: { cookie: `__pxs=${sid}` } }), RELAY, {}, up);
  const html = await page.text();
  assert.match(html, /href="https:\/\/front\.example\/p\/[A-Za-z0-9_-]+"/);
  assert.ok(!html.includes(O), "Worker origin must not appear in rewritten pages");
});

test("relay mode: cookie endpoint Origin check uses the public origin; Worker host is not a valid target", async () => {
  const r = await handle(relayed(`${O}/go`, form({ url: "https://site.example/" })), RELAY);
  const sid = sessionCookie(r);
  const ok = await handle(relayed(`${O}/__px/cookie`, { method: "POST", headers: { cookie: `__pxs=${sid}`, origin: "https://front.example", "content-type": "application/json" }, body: JSON.stringify({ url: "https://site.example/", cookie: "x=1" }) }), RELAY);
  assert.equal(ok.status, 200);
  const bad = await handle(relayed(`${O}/__px/cookie`, { method: "POST", headers: { cookie: `__pxs=${sid}`, origin: O, "content-type": "application/json" }, body: "{}" }), RELAY);
  assert.equal(bad.status, 403);
  const self = await handle(relayed(`${O}/go`, form({ url: O + "/" })), RELAY);
  assert.equal(self.status, 403);
});

test("relay mode: rate limit keys on the client IP forwarded by the relay", async () => {
  const e = { ...RELAY, RATE_LIMIT_PER_MINUTE: "2" };
  const mk = (ip) => req(`${O}/api/resolve`, { method: "POST", headers: { "x-px-relay": "relay-secret-123", "x-px-client-ip": ip, "content-type": "application/json" }, body: '{"url":"https://site.example/"}' });
  await handle(mk("192.0.2.1"), e); await handle(mk("192.0.2.1"), e);
  assert.equal((await handle(mk("192.0.2.1"), e)).status, 429);
  assert.equal((await handle(mk("192.0.2.2"), e)).status, 200);
});
