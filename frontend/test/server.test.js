// Tests for the Render relay server against a local mock Worker.
const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const http = require("http");
const net = require("net");

let mock, relay, relayPort, seen = [];
const wsSockets = [];

before(async () => {
  mock = http.createServer((req, res) => {
    seen.push({ url: req.url, headers: req.headers });
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      res.setHeader("set-cookie", ["__pxs=abc; Path=/; HttpOnly", "other=1; Path=/"]);
      res.setHeader("content-type", "application/json");
      if (req.url === "/go") { res.writeHead(303, { location: "/p/TOKEN" }); return res.end(); }
      res.end(JSON.stringify({ url: req.url, method: req.method, body }));
    });
  });
  mock.on("upgrade", (req, socket) => {
    seen.push({ url: req.url, headers: req.headers, upgrade: true });
    wsSockets.push(socket);
    socket.on("end", () => socket.destroy());
    socket.write("HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\r\n");
    socket.on("data", (d) => socket.write("echo:" + d));
  });
  await new Promise((r) => mock.listen(0, r));
  process.env.WORKER_URL = `http://127.0.0.1:${mock.address().port}`;
  process.env.RELAY_SECRET = "s3cret";
  const { createServer } = require("../server.js");
  relay = createServer();
  await new Promise((r) => relay.listen(0, r));
  relayPort = relay.address().port;
});
after(() => {
  for (const s of [relay, mock]) { s.closeAllConnections(); s.close(); }
  http.globalAgent.destroy();
  wsSockets.forEach((s) => s.destroy());
});

function request(path, opts = {}, body) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: "127.0.0.1", port: relayPort, path, ...opts }, (res) => {
      let data = "";
      res.on("data", (c) => (data += c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    r.on("error", reject);
    r.end(body);
  });
}

test("serves the frontend itself with strict security headers", async () => {
  seen = [];
  const r = await request("/");
  assert.equal(r.status, 200);
  assert.match(r.body, /<form/);
  assert.match(r.headers["content-security-policy"], /connect-src 'self'/);
  assert.equal(seen.length, 0, "static files are not sent to the Worker");
});

test("relays proxy requests with the secret, replacing any client-supplied relay headers", async () => {
  seen = [];
  const r = await request("/go", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", "x-px-relay": "forged", "x-forwarded-for": "203.0.113.5" } }, "url=https%3A%2F%2Fexample.com");
  assert.equal(r.status, 303);
  assert.equal(r.headers.location, "/p/TOKEN");
  assert.deepEqual(r.headers["set-cookie"], ["__pxs=abc; Path=/; HttpOnly", "other=1; Path=/"]);
  assert.equal(seen[0].headers["x-px-relay"], "s3cret");
  assert.equal(seen[0].headers["x-px-client-ip"], "203.0.113.5");
  assert.equal(seen[0].headers["x-forwarded-for"], undefined);
});

test("bodies and query strings pass through unchanged", async () => {
  const r = await request("/p/TOKEN?a=1", { method: "PUT", headers: { "content-type": "text/plain" } }, "hello");
  const j = JSON.parse(r.body);
  assert.deepEqual([j.url, j.method, j.body], ["/p/TOKEN?a=1", "PUT", "hello"]);
});

test("static paths requested from inside a proxied page go to the Worker (referer fallback)", async () => {
  seen = [];
  const r = await request("/app.js", { headers: { referer: `http://127.0.0.1:${relayPort}/p/TOKEN` } });
  assert.equal(JSON.parse(r.body).url, "/app.js");
  assert.equal(seen.length, 1);
});

test("WebSocket upgrades on /ws/ are tunnelled to the Worker with the secret", async () => {
  seen = [];
  const sock = net.connect(relayPort, "127.0.0.1");
  await new Promise((r) => sock.on("connect", r));
  sock.write("GET /ws/TOKEN HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
  let buf = "";
  await new Promise((r) => sock.on("data", (d) => { buf += d; if (buf.includes("\r\n\r\n")) r(); }));
  assert.match(buf, /^HTTP\/1.1 101/);
  sock.write("ping");
  await new Promise((r) => sock.on("data", (d) => { buf += d; if (buf.includes("echo:ping")) r(); }));
  sock.destroy();
  assert.equal(seen[0].headers["x-px-relay"], "s3cret");
  assert.equal(seen[0].headers["sec-websocket-key"], "dGhlIHNhbXBsZSBub25jZQ==");
});

test("upgrades outside /ws/ are rejected", async () => {
  const sock = net.connect(relayPort, "127.0.0.1");
  await new Promise((r) => sock.on("connect", r));
  sock.write("GET /p/x HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
  const d = await new Promise((r) => sock.on("data", r));
  assert.match(String(d), /^HTTP\/1.1 400/);
  sock.destroy();
});
