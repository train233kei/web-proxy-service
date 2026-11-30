// Runtime configuration derived from Worker environment variables.
// Every value has a safe default so the Worker runs without extra setup.

const list = (v) =>
  String(v || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

export function loadConfig(env = {}) {
  return {
    frontendUrl: env.FRONTEND_URL || "",
    // Empty allowlist = any public host is allowed (still SSRF-filtered).
    allowedHosts: list(env.ALLOWED_HOSTS),
    blockedHosts: list(env.BLOCKED_HOSTS),
    allowedPorts: list(env.ALLOWED_PORTS || "80,443,8080,8443").map(Number),
    maxRequestBody: Number(env.MAX_REQUEST_BODY || 10 * 1024 * 1024),
    maxRewriteBytes: Number(env.MAX_REWRITE_BYTES || 8 * 1024 * 1024),
    sessionTtl: Number(env.SESSION_TTL || 60 * 60 * 24 * 7),
    dnsCheck: env.DNS_CHECK !== "false",
    rateLimitPerMinute: Number(env.RATE_LIMIT_PER_MINUTE || 300),
    upstreamTimeoutMs: Number(env.UPSTREAM_TIMEOUT_MS || 30000),
    enableWebSocket: env.ENABLE_WEBSOCKET !== "false",
    // CSP on proxied responses that confines the page to the proxy origin (blocks direct leaks).
    strictCsp: env.STRICT_CSP !== "false",
    // Same-origin behind the relay -> Lax; split origins (direct mode) -> None.
    sameSite: env.RELAY_SECRET ? "Lax" : "None",
  };
}
