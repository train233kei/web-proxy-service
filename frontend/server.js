// Render web service: serves the frontend and relays every proxy request to the Cloudflare Worker
// server-side, so the browser only ever talks to this origin (*.onrender.com).
//
//   Browser ──HTTPS──> Render (this server) ──HTTPS + X-PX-Relay secret──> Worker ──> target site
//
// The Worker rejects requests without the shared RELAY_SECRET, so it cannot be used directly.
"use strict";
const http = require("http");
const https = require("https");
const tls = require("tls");
const fs = require("fs");
const path = require("path");

const WORKER = new URL(process.env.WORKER_URL || "http://127.0.0.1:8787");
const SECRET = process.env.RELAY_SECRET || "";
const PORT = Number(process.env.PORT || 10000);
const UPSTREAM_TIMEOUT_MS = Number(process.env.UPSTREAM_TIMEOUT_MS || 60000);

if (!SECRET) console.warn("[relay] RELAY_SECRET is not set: the Worker must run without a relay secret (dev only)");

const STATIC = {
  "/": ["index.html", "text/html; charset=utf-8"],
  "/index.html": ["index.html", "text/html; charset=utf-8"],
  "/app.js": ["app.js", "application/javascript; charset=utf-8"],
  "/style.css": ["style.css", "text/css; charset=utf-8"],
};
const files = {};
for (const [, [name]] of Object.entries(STATIC)) files[name] = fs.readFileSync(path.join(__dirname, name));

const STATIC_HEADERS = {
  "content-security-policy":
    "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  // same-origin (not no-referrer): form POSTs must carry a real Origin for the Worker's CSRF checks.
  "referrer-policy": "same-origin",
  "cache-control": "no-cache",
};

// RFC 7230 hop-by-hop headers plus headers only this relay may set.
const HOP = new Set([
  "connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization",
  "te", "trailer", "transfer-encoding", "upgrade", "host",
  "x-px-relay", "x-px-client-ip", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
  "x-real-ip", "forwarded", "true-client-ip", "cf-connecting-ip",
]);

function clientIp(req) {
  const xff = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  return xff || req.socket.remoteAddress || "unknown";
}

function relayHeaders(req) {
  const out = {};
  for (const [k, v] of Object.entries(req.headers)) if (!HOP.has(k)) out[k] = v;
  out.host = WORKER.host;
  out["x-px-client-ip"] = clientIp(req);
  if (SECRET) out["x-px-relay"] = SECRET;
  return out;
}

/** A request comes from inside a proxied page if its Referer is a proxy URL on this origin. */
function fromProxiedPage(req) {
  try {
    const p = new URL(req.headers.referer).pathname;
    return p.startsWith("/p/") || p.startsWith("/ws/");
  } catch {
    return false;
  }
}

function isStatic(req, pathname) {
  return (req.method === "GET" || req.method === "HEAD") && STATIC[pathname] && !fromProxiedPage(req);
}

function sendStatic(req, res, pathname) {
  const [name, type] = STATIC[pathname];
  res.writeHead(200, { ...STATIC_HEADERS, "content-type": type, "content-length": files[name].length });
  res.end(req.method === "HEAD" ? undefined : files[name]);
}

function relayError(res, status, message) {
  if (res.headersSent) return res.destroy();
  res.writeHead(status, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
  res.end(message);
}

function forward(req, res) {
  const client = WORKER.protocol === "https:" ? https : http;
  const up = client.request(
    {
      hostname: WORKER.hostname,
      port: WORKER.port || (WORKER.protocol === "https:" ? 443 : 80),
      method: req.method,
      path: req.url,
      headers: relayHeaders(req),
      timeout: UPSTREAM_TIMEOUT_MS,
    },
    (ur) => {
      const headers = {};
      for (const [k, v] of Object.entries(ur.headers)) if (!HOP.has(k) || k === "host") headers[k] = v;
      delete headers.host;
      res.writeHead(ur.statusCode, headers);
      ur.pipe(res);
      ur.on("error", () => res.destroy());
    }
  );
  up.on("timeout", () => up.destroy(new Error("timeout")));
  up.on("error", (e) => relayError(res, 502, "Relay error: " + e.message));
  req.on("aborted", () => up.destroy());
  req.pipe(up);
}

function handleUpgrade(req, socket, head) {
  const pathname = req.url.split("?")[0];
  if (!pathname.startsWith("/ws/") || String(req.headers.upgrade || "").toLowerCase() !== "websocket") {
    socket.end("HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n");
    return;
  }
  const secure = WORKER.protocol === "https:";
  const port = Number(WORKER.port || (secure ? 443 : 80));
  const onConnect = () => {
    const h = relayHeaders(req);
    h.connection = "Upgrade";
    h.upgrade = "websocket";
    let raw = `GET ${req.url} HTTP/1.1\r\n`;
    for (const [k, v] of Object.entries(h)) for (const val of [].concat(v)) raw += `${k}: ${String(val).replace(/[\r\n]/g, "")}\r\n`;
    up.write(raw + "\r\n");
    if (head && head.length) up.write(head);
    up.pipe(socket);
    socket.pipe(up);
  };
  const up = secure
    ? tls.connect({ host: WORKER.hostname, port, servername: WORKER.hostname, ALPNProtocols: ["http/1.1"] }, onConnect)
    : require("net").connect({ host: WORKER.hostname, port }, onConnect);
  const close = () => { up.destroy(); socket.destroy(); };
  up.on("error", close);
  socket.on("error", close);
  up.on("close", () => socket.destroy());
  socket.on("close", () => up.destroy());
}

function createServer() {
  const server = http.createServer((req, res) => {
    if (!req.url.startsWith("/")) return relayError(res, 400, "Bad request");
    const pathname = req.url.split("?")[0];
    if (pathname === "/healthz") {
      res.writeHead(200, { "content-type": "text/plain" });
      return res.end("ok");
    }
    if (isStatic(req, pathname)) return sendStatic(req, res, pathname);
    forward(req, res);
  });
  server.on("upgrade", handleUpgrade);
  server.keepAliveTimeout = 65000;
  return server;
}

module.exports = { createServer, relayHeaders, fromProxiedPage };

if (require.main === module) {
  createServer().listen(PORT, () => console.log(`[relay] listening on :${PORT} -> ${WORKER.origin}`));
}
