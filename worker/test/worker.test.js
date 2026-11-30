import { test } from "node:test";
import assert from "node:assert/strict";
import { handle, normalizeInput } from "../src/index.js";
import { encodeTarget } from "../src/urlcodec.js";
import { CLIENT_JS } from "../src/client.js";

const O = "https://px.test";
const env = { DNS_CHECK: "false", RATE_LIMIT_PER_MINUTE: "0" };
const p = (u) => `${O}/p/${encodeTarget(u)}`;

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

test("normalizeInput", () => {
  assert.equal(normalizeInput("example.com").href, "https://example.com/");
  assert.equal(normalizeInput("http://a.example/x").href, "http://a.example/x");
  assert.ok(normalizeInput("hello world").href.startsWith("https://duckduckgo.com/html/?q=hello%20world"));
});

test("/go redirects into the proxy", async () => {
  const res = await handle(req(`${O}/go?url=example.com/path`), env);
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), p("https://example.com/path"));
});

test("/go blocks SSRF targets", async () => {
  const res = await handle(req(`${O}/go?url=http://169.254.169.254/`), env);
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error.code, "private_address");
});

test("HTML is proxied, rewritten, sanitised; cookies persisted across requests", async () => {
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
  const r1 = await handle(req(p("https://site.example/"), { headers: { accept: "text/html", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" } }), env, {}, up);
  assert.equal(r1.status, 200);
  const body = await r1.text();
  assert.ok(body.includes(`href="${p("https://site.example/a")}"`));
  assert.ok(body.includes(`src="${p("https://site.example/i.png")}"`));
  assert.ok(body.includes("/__px/client.js"));
  assert.ok(body.includes('"name":"pref"'), "non-HttpOnly cookie exposed to client");
  assert.ok(!body.includes('"name":"sid"'), "HttpOnly cookie hidden from client");
  assert.equal(r1.headers.get("content-security-policy"), null);
  assert.equal(r1.headers.get("x-frame-options"), null);
  const sc = r1.headers.get("set-cookie");
  assert.ok(!sc.includes("sid=xyz"), "upstream cookies are not leaked to the browser");
  const sid = sessionCookie(r1);
  assert.ok(sid);

  const r2 = await handle(req(p("https://site.example/a"), { headers: { cookie: `__pxs=${sid}`, referer: p("https://site.example/") } }), env, {}, up);
  assert.equal(await r2.text(), "ok");
  const sent = up.calls[1].headers;
  assert.equal(sent.get("cookie"), "sid=xyz; pref=dark");
  assert.equal(sent.get("referer"), "https://site.example/");
  assert.equal(r2.headers.get("set-cookie"), null, "existing session not reissued");

  const s = await handle(req(`${O}/__px/session`, { headers: { cookie: `__pxs=${sid}` } }), env);
  const info = await s.json();
  assert.deepEqual(info.cookies.map((c) => c.name).sort(), ["pref", "sid"]);
});

test("redirects are passed to the browser with rewritten Location", async () => {
  const up = mockUpstream({ "https://site.example/old": () => new Response(null, { status: 301, headers: { location: "/new?x=1" } }) });
  const r = await handle(req(p("https://site.example/old")), env, {}, up);
  assert.equal(r.status, 301);
  assert.equal(r.headers.get("location"), p("https://site.example/new?x=1"));
  assert.equal(up.calls[0].init.redirect, "manual");
});

test("redirects to private addresses are blocked", async () => {
  const up = mockUpstream({ "https://site.example/r": () => new Response(null, { status: 302, headers: { location: "http://127.0.0.1/admin" } }) });
  const r = await handle(req(p("https://site.example/r")), env, {}, up);
  assert.equal(r.status, 403);
  assert.equal((await r.json()).error.code, "redirect_blocked");
});

test("direct SSRF via /p/ is blocked and returns HTML error page for navigations", async () => {
  const r = await handle(req(p("http://10.0.0.5/"), { headers: { accept: "text/html" } }), env);
  assert.equal(r.status, 403);
  assert.match(r.headers.get("content-type"), /text\/html/);
  assert.match(await r.text(), /private_address/);
});

test("fetch/XHR style POST forwards body and rewrites Origin/Referer", async () => {
  const up = mockUpstream({
    "https://api.example/data": async (u, init) => new Response(JSON.stringify({ got: new TextDecoder().decode(init.body) }), { headers: { "content-type": "application/json", "access-control-allow-origin": "*" } }),
  });
  const r = await handle(
    req(p("https://api.example/data"), {
      method: "POST",
      body: JSON.stringify({ a: 1 }),
      headers: { "content-type": "application/json", origin: O, referer: p("https://site.example/page"), "x-requested-with": "XMLHttpRequest" },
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
  const up = mockUpstream({
    "https://b.example/set": () => new Response("x", { headers: [["set-cookie", "lax=1; SameSite=Lax"], ["set-cookie", "none=1; SameSite=None; Secure"]] }),
    "https://b.example/img": () => new Response("img", { headers: { "content-type": "image/png" } }),
  });
  const r1 = await handle(req(p("https://b.example/set")), env, {}, up);
  const sid = sessionCookie(r1);
  await handle(req(p("https://b.example/img"), { headers: { cookie: `__pxs=${sid}`, referer: p("https://a.example/"), "sec-fetch-mode": "no-cors", "sec-fetch-dest": "image" } }), env, {}, up);
  assert.equal(up.calls[1].headers.get("cookie"), "none=1");
});

test("CSS responses are rewritten; binary responses streamed", async () => {
  const up = mockUpstream({
    "https://site.example/s.css": () => new Response("a{background:url(x.png)}", { headers: { "content-type": "text/css" } }),
    "https://site.example/x.png": () => new Response(new Uint8Array([137, 80, 78, 71]), { headers: { "content-type": "image/png" } }),
  });
  const css = await (await handle(req(p("https://site.example/s.css")), env, {}, up)).text();
  assert.equal(css, `a{background:url(${p("https://site.example/x.png")})}`);
  const img = new Uint8Array(await (await handle(req(p("https://site.example/x.png")), env, {}, up)).arrayBuffer());
  assert.deepEqual([...img], [137, 80, 78, 71]);
});

test("upstream failure returns 502 JSON", async () => {
  const up = mockUpstream({});
  const r = await handle(req(p("https://down.example/")), env, {}, up);
  assert.equal(r.status, 502);
  assert.equal((await r.json()).error.code, "upstream_unreachable");
});

test("referer fallback for unproxied absolute paths", async () => {
  const r = await handle(req(`${O}/login?x=1`, { headers: { referer: p("https://site.example/dir/page") } }), env);
  assert.equal(r.status, 307);
  assert.equal(r.headers.get("location"), p("https://site.example/login?x=1"));
});

test("script cookies via /__px/cookie are stored but cannot be HttpOnly", async () => {
  const r1 = await handle(req(`${O}/__px/cookie`, { method: "POST", body: JSON.stringify({ url: "https://site.example/", cookie: "js=1; path=/" }) }), env);
  assert.equal(r1.status, 200);
  const sid = sessionCookie(r1);
  const r2 = await handle(req(`${O}/__px/cookie`, { method: "POST", headers: { cookie: `__pxs=${sid}` }, body: JSON.stringify({ url: "https://site.example/", cookie: "h=1; HttpOnly" }) }), env);
  assert.equal(r2.status, 400);
  const up = mockUpstream({ "*": () => new Response("ok") });
  await handle(req(p("https://site.example/"), { headers: { cookie: `__pxs=${sid}` } }), env, {}, up);
  assert.equal(up.calls[0].headers.get("cookie"), "js=1");
});

test("session clear", async () => {
  const r = await handle(req(`${O}/__px/clear`), { ...env, FRONTEND_URL: "https://front.example" });
  assert.equal(r.status, 302);
  assert.match(r.headers.get("set-cookie"), /Max-Age=0/);
});

test("WebSocket endpoint requires upgrade and validates target", async () => {
  const r = await handle(req(`${O}/ws/${encodeTarget("wss://echo.example/")}`), env);
  assert.equal(r.status, 426);
  const r2 = await handle(req(`${O}/ws/${encodeTarget("ws://127.0.0.1/")}`, { headers: { upgrade: "websocket" } }), env);
  assert.equal(r2.status, 403);
});

test("blocked methods and health/CORS", async () => {
  // Request constructor in Node forbids CONNECT/TRACE, so test via handle-level check with a stub.
  const fake = { method: "TRACE", url: p("https://site.example/"), headers: new Headers() };
  const r = await handle(fake, env);
  assert.equal(r.status, 405);
  const h = await handle(req(`${O}/api/health`, { headers: { origin: "https://front.example" } }), { ...env, FRONTEND_URL: "https://front.example" });
  assert.equal(h.headers.get("access-control-allow-origin"), "https://front.example");
  assert.equal((await h.json()).ok, true);
});

test("rate limiting", async () => {
  const e = { DNS_CHECK: "false", RATE_LIMIT_PER_MINUTE: "2" };
  const mk = () => req(`${O}/api/health`, { headers: { "cf-connecting-ip": "203.0.113.77" } });
  await handle(mk(), e); await handle(mk(), e);
  assert.equal((await handle(mk(), e)).status, 429);
});

test("client runtime is syntactically valid JS", () => {
  assert.doesNotThrow(() => new Function(CLIENT_JS));
});

test("a failing KV write does not break the proxied response", async () => {
  const brokenKv = { get: async () => null, put: async () => { throw new Error("KV PUT failed: 429 Too Many Requests"); }, delete: async () => {} };
  const up = mockUpstream({ "*": () => new Response("img", { headers: [["content-type", "image/png"], ["set-cookie", "a=1"]] }) });
  const r = await handle(req(p("https://img.example/x.png")), { ...env, SESSIONS: brokenKv }, {}, up);
  assert.equal(r.status, 200);
  assert.equal(await r.text(), "img");
});
