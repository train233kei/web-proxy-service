import { test } from "node:test";
import assert from "node:assert/strict";
import { rewriteUrl, rewriteSrcset, rewriteCss, rewriteHtmlString, rewriteLocation } from "../src/rewrite.js";
import { encodeTarget, decodeTarget, parseProxyRequest, proxify } from "../src/urlcodec.js";

const O = "https://px.test";
const B = "https://site.example/dir/page.html";
const p = (u) => `${O}/p/${encodeTarget(u)}`;

test("url codec roundtrip incl. unicode and GET form query override", () => {
  const u = "https://例え.jp/パス?q=日本語&x=1";
  assert.equal(decodeTarget(encodeTarget(u)), u);
  const t = parseProxyRequest(proxify("https://site.example/search?old=1", O) + "?q=new");
  assert.equal(t.href, "https://site.example/search?q=new");
  assert.equal(proxify("https://a.example/x#frag", O), `${O}/p/${encodeTarget("https://a.example/x")}#frag`);
});

test("relative and absolute URL rewriting", () => {
  assert.equal(rewriteUrl("img/a.png", B, O), p("https://site.example/dir/img/a.png"));
  assert.equal(rewriteUrl("/root.css", B, O), p("https://site.example/root.css"));
  assert.equal(rewriteUrl("../up.js", B, O), p("https://site.example/up.js"));
  assert.equal(rewriteUrl("//cdn.example/x.js", B, O), p("https://cdn.example/x.js"));
  assert.equal(rewriteUrl("https://other.example/a?b=1", B, O), p("https://other.example/a?b=1"));
});

test("special URLs are left untouched", () => {
  for (const u of ["#top", "data:image/png;base64,AAA", "javascript:void(0)", "mailto:a@b.c", "blob:https://x/1", ""]) {
    assert.equal(rewriteUrl(u, B, O), u);
  }
  const already = p("https://site.example/");
  assert.equal(rewriteUrl(already, B, O), already);
});

test("srcset", () => {
  assert.equal(rewriteSrcset("a.png 1x, /b.png 2x", B, O), `${p("https://site.example/dir/a.png")} 1x, ${p("https://site.example/b.png")} 2x`);
});

test("CSS url() and @import", () => {
  const css = `@import "base.css"; .a{background:url(bg.png)} .b{background:url('/x.svg')} .c{background:url("data:image/png;base64,AA")}`;
  const out = rewriteCss(css, B, O);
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
  const out = rewriteHtmlString(html, B, O);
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
  const out = rewriteHtmlString("<head></head>", B, O, [{ name: "x", value: "</script><script>alert(1)</script>" }]);
  assert.ok(!out.includes("</script><script>alert"));
});

test("Location header rewriting", () => {
  assert.equal(rewriteLocation("/login?next=1", B, O), p("https://site.example/login?next=1"));
  assert.equal(rewriteLocation("https://auth.example/", B, O), p("https://auth.example/"));
});

test("HTML entities in attribute values are decoded before URL resolution", async () => {
  const { decodeEntities } = await import("../src/rewrite.js");
  assert.equal(decodeEntities("/w/load.php?lang=ja&amp;modules=a%7Cb&amp;only=styles"), "/w/load.php?lang=ja&modules=a%7Cb&only=styles");
  assert.equal(decodeEntities("&#x2F;a&#47;b&quot;&lt;&unknown;"), '/a/b"<&unknown;');
  const out = rewriteHtmlString(`<link rel="stylesheet" href="/w/load.php?lang=ja&amp;only=styles">`, B, O);
  assert.ok(out.includes(p("https://site.example/w/load.php?lang=ja&only=styles")));
});
