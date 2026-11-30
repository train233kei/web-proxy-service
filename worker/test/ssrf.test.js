import { test } from "node:test";
import assert from "node:assert/strict";
import { validateTarget, isPrivateAddress, checkDns } from "../src/ssrf.js";
import { loadConfig } from "../src/config.js";

const cfg = loadConfig({});
const rejects = (u, code, c = cfg) => assert.throws(() => validateTarget(new URL(u), c, "proxy.example.workers.dev"), (e) => e.code === code, u);

test("allows normal public URLs", () => {
  for (const u of ["https://example.com/", "http://example.com:8080/a", "https://sub.example.co.jp/x?y=1", "wss://echo.websocket.org/"]) {
    assert.ok(validateTarget(new URL(u), cfg));
  }
});

test("rejects non-http schemes", () => {
  rejects("file:///etc/passwd", "scheme_not_allowed");
  rejects("ftp://example.com/", "scheme_not_allowed");
  rejects("gopher://example.com/", "scheme_not_allowed");
});

test("rejects loopback, private, link-local and metadata addresses", () => {
  for (const u of [
    "http://127.0.0.1/", "http://10.0.0.1/", "http://172.16.5.4/", "http://192.168.1.1/", "http://169.254.169.254/latest/meta-data/",
    "http://100.64.0.1/", "http://0.0.0.0/", "http://224.0.0.1/", "http://[::1]/", "http://[fd00::1]/", "http://[fe80::1]/",
    "http://[::ffff:127.0.0.1]/", "http://[::ffff:a9fe:a9fe]/", "http://[64:ff9b::7f00:1]/",
  ]) rejects(u, "private_address");
});

test("rejects obfuscated IPv4 forms (normalised by URL parser or numeric)", () => {
  // WHATWG URL normalises these to 127.0.0.1, which is then caught as private.
  for (const u of ["http://2130706433/", "http://0x7f.0.0.1/", "http://0177.0.0.1/", "http://127.1/"]) {
    assert.throws(() => validateTarget(new URL(u), cfg), (e) => ["private_address", "host_blocked"].includes(e.code), u);
  }
});

test("rejects internal hostnames and single-label hosts", () => {
  rejects("http://localhost/", "host_blocked");
  rejects("http://foo.localhost/", "host_blocked");
  rejects("http://metadata.google.internal/", "host_blocked");
  rejects("http://printer.local/", "host_blocked");
  rejects("http://intranet/", "host_blocked");
});

test("rejects disallowed ports, credentials and proxy loops", () => {
  rejects("http://example.com:22/", "port_not_allowed");
  rejects("http://example.com:6379/", "port_not_allowed");
  rejects("https://user:pass@example.com/", "credentials_in_url");
  rejects("https://proxy.example.workers.dev/p/abc", "proxy_loop");
});

test("allowlist and blocklist", () => {
  const c = loadConfig({ ALLOWED_HOSTS: "example.com,*.wikipedia.org", BLOCKED_HOSTS: "bad.example.com" });
  assert.ok(validateTarget(new URL("https://www.example.com/"), c));
  assert.ok(validateTarget(new URL("https://ja.wikipedia.org/"), c));
  rejects("https://other.org/", "host_not_allowed", c);
  rejects("https://bad.example.com/", "host_blocked", c);
});

test("isPrivateAddress basics", () => {
  assert.equal(isPrivateAddress("8.8.8.8"), false);
  assert.equal(isPrivateAddress("2606:4700:4700::1111"), false);
  assert.equal(isPrivateAddress("192.168.0.10"), true);
});

test("DNS rebinding protection rejects hosts resolving to private IPs", async () => {
  const fakeDoh = async (u) => new Response(JSON.stringify({ Answer: u.includes("type=A&") || u.endsWith("type=A") ? [{ type: 1, data: "10.1.2.3" }] : [] }));
  await assert.rejects(checkDns("rebind.attacker.test", fakeDoh), (e) => e.code === "private_address");
  const okDoh = async () => new Response(JSON.stringify({ Answer: [{ type: 1, data: "93.184.216.34" }] }));
  await checkDns("public.example.test", okDoh);
});
