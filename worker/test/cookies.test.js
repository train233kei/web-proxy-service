import { test } from "node:test";
import assert from "node:assert/strict";
import { parseSetCookie, createJar, setCookiesFromResponse, getCookiesForRequest, cookieHeader, isCrossSite, storeCookie } from "../src/cookies.js";

const NOW = Date.UTC(2026, 0, 1);

test("parses all attributes", () => {
  const c = parseSetCookie("sid=abc; Domain=.example.com; Path=/app; Max-Age=60; Secure; HttpOnly; SameSite=Strict", "https://www.example.com/app/x", NOW);
  assert.deepEqual(
    { n: c.name, v: c.value, d: c.domain, h: c.hostOnly, p: c.path, e: c.expires, s: c.secure, ho: c.httpOnly, ss: c.sameSite },
    { n: "sid", v: "abc", d: "example.com", h: false, p: "/app", e: NOW + 60000, s: true, ho: true, ss: "strict" }
  );
});

test("Expires is parsed and Max-Age takes precedence", () => {
  const a = parseSetCookie("a=1; Expires=Wed, 21 Oct 2099 07:28:00 GMT", "https://example.com/", NOW);
  assert.equal(a.expires, Date.parse("Wed, 21 Oct 2099 07:28:00 GMT"));
  const b = parseSetCookie("b=1; Max-Age=10; Expires=Wed, 21 Oct 2099 07:28:00 GMT", "https://example.com/", NOW);
  assert.equal(b.expires, NOW + 10000);
});

test("default path and host-only", () => {
  const c = parseSetCookie("a=1", "https://example.com/dir/page.html", NOW);
  assert.equal(c.path, "/dir");
  assert.equal(c.hostOnly, true);
  assert.equal(c.sameSite, "lax");
});

test("rejects invalid domains, insecure Secure, SameSite=None without Secure, and prefixes", () => {
  assert.equal(parseSetCookie("a=1; Domain=evil.com", "https://example.com/", NOW), null);
  assert.equal(parseSetCookie("a=1; Domain=com", "https://example.com/", NOW), null);
  assert.equal(parseSetCookie("a=1; Domain=co.jp", "https://example.co.jp/", NOW), null);
  assert.equal(parseSetCookie("a=1; Secure", "http://example.com/", NOW), null);
  assert.equal(parseSetCookie("a=1; SameSite=None", "https://example.com/", NOW), null);
  assert.equal(parseSetCookie("__Host-a=1; Secure; Path=/; Domain=example.com", "https://example.com/", NOW), null);
  assert.ok(parseSetCookie("__Host-a=1; Secure; Path=/", "https://example.com/", NOW));
});

test("jar matching by domain, path, secure, expiry", () => {
  const jar = createJar();
  setCookiesFromResponse(jar, [
    "root=1; Path=/",
    "app=2; Path=/app",
    "sec=3; Secure",
    "dom=4; Domain=example.com",
    "gone=5; Max-Age=1",
  ], "https://www.example.com/", NOW);
  const names = (u, ctx = {}, t = NOW) => getCookiesForRequest(jar, u, ctx, t).map((c) => c.name).sort();
  assert.deepEqual(names("https://www.example.com/app/x"), ["app", "dom", "gone", "root", "sec"]);
  assert.deepEqual(names("https://www.example.com/application"), ["dom", "gone", "root", "sec"]);
  assert.deepEqual(names("http://www.example.com/"), ["dom", "gone", "root"]);
  assert.deepEqual(names("https://api.example.com/"), ["dom"]);
  assert.deepEqual(names("https://www.example.com/", {}, NOW + 5000), ["dom", "root", "sec"]);
});

test("Secure cookies are sent to HTTPS targets", () => {
  const jar = createJar();
  setCookiesFromResponse(jar, ["s=1; Secure; HttpOnly"], "https://example.com/", NOW);
  assert.equal(cookieHeader(getCookiesForRequest(jar, "https://example.com/", {}, NOW)), "s=1");
});

test("SameSite enforcement", () => {
  const jar = createJar();
  setCookiesFromResponse(jar, ["st=1; SameSite=Strict", "lx=2; SameSite=Lax", "no=3; SameSite=None; Secure"], "https://example.com/", NOW);
  const names = (ctx) => getCookiesForRequest(jar, "https://example.com/", ctx, NOW).map((c) => c.name).sort();
  assert.deepEqual(names({ crossSite: false }), ["lx", "no", "st"]);
  assert.deepEqual(names({ crossSite: true, topLevelNavigation: true, method: "GET" }), ["lx", "no"]);
  assert.deepEqual(names({ crossSite: true, topLevelNavigation: true, method: "POST" }), ["no"]);
  assert.deepEqual(names({ crossSite: true, topLevelNavigation: false }), ["no"]);
});

test("HttpOnly cookies hidden from script and not overwritable by script", () => {
  const jar = createJar();
  setCookiesFromResponse(jar, ["h=1; HttpOnly", "v=2"], "https://example.com/", NOW);
  assert.deepEqual(getCookiesForRequest(jar, "https://example.com/", { script: true }, NOW).map((c) => c.name), ["v"]);
  const overwrite = parseSetCookie("h=evil", "https://example.com/", NOW);
  assert.equal(storeCookie(jar, overwrite, NOW, { fromScript: true }), false);
});

test("deletion via Max-Age=0 and replacement", () => {
  const jar = createJar();
  setCookiesFromResponse(jar, ["a=1"], "https://example.com/", NOW);
  setCookiesFromResponse(jar, ["a=2"], "https://example.com/", NOW);
  assert.equal(cookieHeader(getCookiesForRequest(jar, "https://example.com/", {}, NOW)), "a=2");
  setCookiesFromResponse(jar, ["a=x; Max-Age=0"], "https://example.com/", NOW);
  assert.equal(jar.cookies.length, 0);
});

test("site comparison", () => {
  assert.equal(isCrossSite("https://a.example.com/", "https://b.example.com/"), false);
  assert.equal(isCrossSite("https://a.example.co.jp/", "https://b.other.co.jp/"), true);
  assert.equal(isCrossSite("http://example.com/", "https://example.com/"), true);
});

test("re-sending an identical cookie is not a change (avoids KV write storms)", () => {
  const jar = createJar();
  assert.equal(setCookiesFromResponse(jar, ["GeoIP=JP; Path=/; Secure; SameSite=None"], "https://upload.example.org/a.png", NOW), true);
  assert.equal(setCookiesFromResponse(jar, ["GeoIP=JP; Path=/; Secure; SameSite=None"], "https://upload.example.org/b.png", NOW + 1000), false);
  assert.equal(setCookiesFromResponse(jar, ["GeoIP=US; Path=/; Secure; SameSite=None"], "https://upload.example.org/c.png", NOW + 2000), true);
});
