// Encodes target URLs into proxy paths: /p/<base64url(target)>
// A path-based scheme survives GET form submissions, which replace the query string.

export const PROXY_PREFIX = "/p/";
export const WS_PREFIX = "/ws/";

function b64urlEncode(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(s) {
  const pad = s.length % 4 ? "=".repeat(4 - (s.length % 4)) : "";
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

export function encodeTarget(url) {
  return b64urlEncode(String(url));
}

export function decodeTarget(token) {
  return b64urlDecode(token);
}

/** Build a proxied URL (path only, or absolute when origin is supplied). */
export function proxify(targetUrl, origin = "", prefix = PROXY_PREFIX) {
  const u = new URL(targetUrl);
  const hash = u.hash;
  u.hash = "";
  return `${origin}${prefix}${encodeTarget(u.href)}${hash}`;
}

/**
 * Parse the target out of an incoming proxy request URL.
 * If the incoming request carries its own query string (e.g. GET form submit),
 * it replaces the target's query string.
 */
export function parseProxyRequest(requestUrl, prefix = PROXY_PREFIX) {
  const u = new URL(requestUrl);
  if (!u.pathname.startsWith(prefix)) return null;
  const token = u.pathname.slice(prefix.length).split("/")[0];
  if (!token) return null;
  let target;
  try {
    target = new URL(decodeTarget(token));
  } catch {
    throw new ProxyError(400, "invalid_target", "Target URL could not be decoded");
  }
  if (u.search) target.search = u.search;
  return target;
}

export class ProxyError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
