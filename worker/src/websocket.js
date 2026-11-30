// WebSocket relay: browser <-> Worker (WebSocketPair) <-> upstream (fetch with Upgrade).
import { validateTarget, checkDns } from "./ssrf.js";
import { ProxyError, parseProxyRequest, WS_PREFIX } from "./urlcodec.js";
import { getCookiesForRequest, cookieHeader } from "./cookies.js";

export async function proxyWebSocket(request, env, cfg, session, deps = {}) {
  if (!cfg.enableWebSocket) throw new ProxyError(403, "websocket_disabled", "WebSocket proxying is disabled");
  if ((request.headers.get("upgrade") || "").toLowerCase() !== "websocket") {
    throw new ProxyError(426, "upgrade_required", "Expected a WebSocket upgrade request");
  }
  const fetchImpl = deps.fetch || fetch;
  const selfUrl = new URL(request.url);
  const target = parseProxyRequest(request.url, session.codec, WS_PREFIX);
  if (!target) throw new ProxyError(400, "invalid_target", "Missing WebSocket target");
  validateTarget(target, cfg, selfUrl.hostname);
  if (cfg.dnsCheck) await checkDns(target.hostname, deps.dnsFetch || fetchImpl);

  // Workers fetch() requires http(s) scheme for upgrades.
  const httpUrl = new URL(target.href);
  httpUrl.protocol = target.protocol === "ws:" ? "http:" : "https:";

  const headers = new Headers({ upgrade: "websocket" });
  const proto = request.headers.get("sec-websocket-protocol");
  if (proto) headers.set("sec-websocket-protocol", proto);
  const ua = request.headers.get("user-agent");
  if (ua) headers.set("user-agent", ua);
  headers.set("origin", httpUrl.origin);
  const cookies = getCookiesForRequest(session.jar, target, { crossSite: false });
  if (cookies.length) headers.set("cookie", cookieHeader(cookies));

  let upstreamResp;
  try {
    upstreamResp = await fetchImpl(httpUrl.href, { headers });
  } catch (e) {
    throw new ProxyError(502, "upstream_unreachable", `WebSocket upstream unreachable: ${e.message}`);
  }
  const upstream = upstreamResp.webSocket;
  if (!upstream) throw new ProxyError(502, "websocket_rejected", `Upstream refused WebSocket (HTTP ${upstreamResp.status})`);

  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();
  upstream.accept();

  const safeClose = (ws, code, reason) => {
    try {
      // 1005/1006 are reserved and cannot be sent.
      const c = code && code !== 1005 && code !== 1006 ? code : 1000;
      ws.close(c, reason || "");
    } catch {}
  };
  server.addEventListener("message", (e) => {
    try {
      upstream.send(e.data);
    } catch {
      safeClose(server, 1011, "upstream send failed");
    }
  });
  upstream.addEventListener("message", (e) => {
    try {
      server.send(e.data);
    } catch {
      safeClose(upstream, 1011, "client send failed");
    }
  });
  server.addEventListener("close", (e) => safeClose(upstream, e.code, e.reason));
  upstream.addEventListener("close", (e) => safeClose(server, e.code, e.reason));
  server.addEventListener("error", () => safeClose(upstream, 1011, "client error"));
  upstream.addEventListener("error", () => safeClose(server, 1011, "upstream error"));

  const respHeaders = new Headers();
  const chosen = upstreamResp.headers.get("sec-websocket-protocol");
  if (chosen) respHeaders.set("sec-websocket-protocol", chosen);
  return new Response(null, { status: 101, webSocket: client, headers: respHeaders });
}
