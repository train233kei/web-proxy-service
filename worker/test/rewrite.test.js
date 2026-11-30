import { test } from "node:test";
import assert from "node:assert/strict";
import { rewriteUrl, rewriteSrcset, rewriteCss, rewriteHtmlString, rewriteLocation } from "../src/rewrite.js";
import { parseProxyRequest, proxify } from "../src/urlcodec.js";
import { pxCreateCodec, deriveSessionKey, toHex } from "../src/token.js";

const O = "https://px.test";
const B = "https://site.example/dir/page.html";
const KEY = deriveSessionKey("test-secret", "a".repeat(48));
const codec = pxCreateCodec(KEY);
const PX = { origin: O, codec, keyHex: toHex(KEY) };
const p = (u) => `${O}/p/${codec.encode(u)}`;

test("proxy URLs never contain the destination (plain, encoded or base64)", () => {
  const u = "https://secret-destination.example/private/path?user=alice";
  const out = proxify(u, PX);
  const b64 = Buffer.from(u).toString("base64url");
  assert.ok(!out.includes("secret-destination"));
  assert.ok(!out.includes(encodeURIComponent(u)));
  assert.ok(!out.includes(b64.slice(0, 12)));
  assert.ok(!Buffer.from(out.split("/p/")[1], "base64url").toString("latin1").includes("secret"));
});

test("token roundtrip incl. unicode and GET form query override", () => {
  const u = "https://例え.jp/パス?q=日本語&x=1";
  assert.equal(codec.decode(codec.encode(u)), u);
  const t = parseProxyRequest(proxify("https://site.example/search?old=1", PX) + "?q=new", codec);
  assert.equal(t.href, "https://site.example/search?q=new");
  assert.equal(proxify("https://a.example/x#frag", PX), `${O}/p/${codec.encode("https://a.example/x")}#frag`);
});

test("tokens are deterministic per session, differ across sessions, and reject tampering", () => {
  const other = pxCreateCodec(deriveSessionKey("test-secret", "b".repeat(48)));
  const u = "https://site.example/";
  assert.equal(codec.encode(u), codec.encode(u));
  assert.notEqual(codec.encode(u), other.encode(u));
  assert.throws(() => other.decode(codec.encode(u)));
  const t = codec.encode(u);
  const flipped = t.slice(0, -2) + (t.at(-2) === "A" ? "B" : "A") + t.at(-1);
  assert.throws(() => codec.decode(flipped));
  assert.throws(() => parseProxyRequest(`${O}/p/${Buffer.from(u).toString("base64url")}`, codec), (e) => e.code === "invalid_token");
});

test("relative and absolute URL rewriting", () => {
  assert.equal(rewriteUrl("img/a.png", B, PX), p("https://site.example/dir/img/a.png"));
  assert.equal(rewriteUrl("/root.css", B, PX), p("https://site.example/root.css"));
  assert.equal(rewriteUrl("../up.js", B, PX), p("https://site.example/up.js"));
  assert.equal(rewriteUrl("//cdn.example/x.js", B, PX), p("https://cdn.example/x.js"));
  assert.equal(rewriteUrl("https://other.example/a?b=1", B, PX), p("https://other.example/a?b=1"));
});

test("special URLs are left untouched", () => {
  for (const u of ["#top", "data:image/png;base64,AAA", "javascript:void(0)", "mailto:a@b.c", "blob:https://x/1", ""]) {
    assert.equal(rewriteUrl(u, B, PX), u);
  }
  const already = p("https://site.example/");
  assert.equal(rewriteUrl(already, B, PX), already);
});

test("srcset", () => {
  assert.equal(rewriteSrcset("a.png 1x, /b.png 2x", B, PX), `${p("https://site.example/dir/a.png")} 1x, ${p("https://site.example/b.png")} 2x`);
});

test("CSS url() and @import", () => {
  const css = `@import "base.css"; .a{background:url(bg.png)} .b{background:url('/x.svg')} .c{background:url("data:image/png;base64,AA")}`;
  const out = rewriteCss(css, B, PX);
  assert.ok(out.includes(`@import "${p("https://site.example/dir/base.css")}"`));
  assert.ok(out.includes(`url(${p("https://site.example/dir/bg.png")})`));
  assert.ok(out.includes(`url('${p("https://site.example/x.svg")}')`));
  assert.ok(out.includes(`url("data:image/png;base64,AA")`));
});

test("HTML rewriting: attributes, base, style, meta refresh, CSP removal, client injection", () => {
  const html = `<!doctype html><html><head><base href="https://cdn.example/assets/">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'">
<meta http-equiv="refresh" content="5; url=/next">
<link rel="stylesheet" href="style.css" integrity="sha384-abc">
<style>body{background:url(bg.jpg)}</style></head>
<body><a href="/about">About</a><a href='#x'>x</a><img src=logo.png srcset="a.png 1x, b.png 2x">
<form action="/search" method="get"><input name="q"></form>
<div style="background:url(/d.png)"></div><script src="https://js.example/app.js"></script></body></html>`;
  const out = rewriteHtmlString(html, B, PX);
  assert.ok(!out.includes("<base"));
  assert.ok(!/Content-Security-Policy/i.test(out));
  assert.ok(!out.includes("integrity"));
  assert.ok(out.includes(`href="${p("https://cdn.example/assets/style.css")}"`));
  assert.ok(out.includes(`href="${p("https://cdn.example/about")}"`));
  assert.ok(out.includes(`href="#x"`));
  assert.ok(out.includes(`src="${p("https://cdn.example/assets/logo.png")}"`));
  assert.ok(out.includes(`${p("https://cdn.example/assets/b.png")} 2x`));
  assert.ok(out.includes(`action="${p("https://cdn.example/search")}"`));
  assert.ok(out.includes(`url(${p("https://cdn.example/assets/bg.jpg")})`));
  assert.ok(out.includes(`url(${p("https://cdn.example/d.png")})`));
  assert.ok(out.includes(`src="${p("https://js.example/app.js")}"`));
  assert.ok(out.includes(`url=${p("https://cdn.example/next")}`));
  assert.ok(out.includes(`${O}/__px/client.js`));
  assert.ok(out.indexOf("__px/client.js") < out.indexOf("stylesheet"), "client injected at head start");
});

test("bootstrap JSON cannot break out of script", () => {
  const out = rewriteHtmlString("<head></head>", B, PX, [{ name: "x", value: "</script><script>alert(1)</script>" }]);
  assert.ok(!out.includes("</script><script>alert"));
});

test("Location header rewriting", () => {
  assert.equal(rewriteLocation("/login?next=1", B, PX), p("https://site.example/login?next=1"));
  assert.equal(rewriteLocation("https://auth.example/", B, PX), p("https://auth.example/"));
});

test("HTML entities in attribute values are decoded before URL resolution", async () => {
  const { decodeEntities } = await import("../src/rewrite.js");
  assert.equal(decodeEntities("/w/load.php?lang=ja&amp;modules=a%7Cb&amp;only=styles"), "/w/load.php?lang=ja&modules=a%7Cb&only=styles");
  assert.equal(decodeEntities("&#x2F;a&#47;b&quot;&lt;&unknown;"), '/a/b"<&unknown;');
  const out = rewriteHtmlString(`<link rel="stylesheet" href="/w/load.php?lang=ja&amp;only=styles">`, B, PX);
  assert.ok(out.includes(p("https://site.example/w/load.php?lang=ja&only=styles")));
});
