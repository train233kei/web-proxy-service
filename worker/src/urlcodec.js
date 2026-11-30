// Proxy URL scheme: /p/<opaque-token>  (HTTP)   and   /ws/<opaque-token>  (WebSocket)
// The token is a per-session authenticated encryption of the target URL (see token.js),
// so the destination never appears in the proxy URL, query string, or browser history.
// A path-based scheme survives GET form submissions, which replace the query string.

export const PROXY_PREFIX = "/p/";
export const WS_PREFIX = "/ws/";

export class ProxyError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/**
 * Build a proxied URL.
 * @param {string} targetUrl absolute target URL
 * @param {{origin: string, codec: {encode: Function}}} px proxy context
 */
export function proxify(targetUrl, px, prefix = PROXY_PREFIX) {
  const u = new URL(targetUrl);
  const hash = u.hash;
  u.hash = "";
  return `${px.origin || ""}${prefix}${px.codec.encode(u.href)}${hash}`;
}

/**
 * Parse the target out of an incoming proxy request URL.
 * If the incoming request carries its own query string (e.g. GET form submit),
 * it replaces the target's query string.
 */
export function parseProxyRequest(requestUrl, codec, prefix = PROXY_PREFIX) {
  const u = new URL(requestUrl);
  if (!u.pathname.startsWith(prefix)) return null;
  const token = u.pathname.slice(prefix.length).split("/")[0];
  if (!token) return null;
  let target;
  try {
    target = new URL(codec.decode(token));
  } catch {
    throw new ProxyError(400, "invalid_token", "このリンクは無効か、別のセッションで発行されたものです。トップページから開き直してください。");
  }
  if (u.search) target.search = u.search;
  return target;
}
