// SSRF protection: scheme/port/host validation, private IP detection,
// and optional DNS-over-HTTPS resolution checks against rebinding to private ranges.
import { ProxyError } from "./urlcodec.js";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "kubernetes.default",
  "kubernetes.default.svc",
]);
const BLOCKED_SUFFIXES = [".localhost", ".local", ".internal", ".lan", ".home.arpa", ".intranet", ".corp", ".svc", ".cluster.local"];

function parseIPv4(host) {
  // Accept only canonical dotted quads here; non-canonical forms are rejected separately.
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255)) return null;
  return parts;
}

export function isPrivateIPv4(parts) {
  const [a, b, c] = parts;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) || // CGNAT
    (a === 169 && b === 254) || // link-local / cloud metadata
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224 // multicast + reserved + broadcast
  );
}

function expandIPv6(host) {
  let h = host.replace(/^\[|\]$/g, "").toLowerCase();
  const zone = h.indexOf("%");
  if (zone >= 0) h = h.slice(0, zone);
  if (!h.includes(":")) return null;
  // Embedded IPv4 tail (e.g. ::ffff:1.2.3.4)
  const v4 = h.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const p = parseIPv4(v4[1]);
    if (!p) return null;
    h = h.slice(0, -v4[1].length) + ((p[0] << 8) | p[1]).toString(16) + ":" + ((p[2] << 8) | p[3]).toString(16);
  }
  const [head, tail] = h.split("::");
  const hp = head ? head.split(":") : [];
  const tp = tail !== undefined && tail !== "" ? tail.split(":") : [];
  if (h.split("::").length > 2) return null;
  const fill = h.includes("::") ? 8 - hp.length - tp.length : 0;
  const groups = [...hp, ...Array(Math.max(fill, 0)).fill("0"), ...tp];
  if (groups.length !== 8) return null;
  const nums = groups.map((g) => parseInt(g || "0", 16));
  if (nums.some((n) => Number.isNaN(n) || n > 0xffff)) return null;
  return nums;
}

export function isPrivateIPv6(groups) {
  const allZeroPrefix = groups.slice(0, 5).every((g) => g === 0);
  if (groups.every((g) => g === 0)) return true; // ::
  if (allZeroPrefix && groups[5] === 0 && groups[6] === 0 && groups[7] === 1) return true; // ::1
  // IPv4-mapped / compatible
  if (allZeroPrefix && (groups[5] === 0xffff || groups[5] === 0)) {
    const v4 = [groups[6] >> 8, groups[6] & 255, groups[7] >> 8, groups[7] & 255];
    return isPrivateIPv4(v4);
  }
  const g0 = groups[0];
  if ((g0 & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
  if ((g0 & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((g0 & 0xffc0) === 0xfec0) return true; // site-local (deprecated)
  if ((g0 & 0xff00) === 0xff00) return true; // multicast
  if (g0 === 0x2001 && groups[1] === 0x0db8) return true; // documentation
  if (g0 === 0x64 && groups[1] === 0xff9b) {
    // NAT64: check embedded IPv4
    return isPrivateIPv4([groups[6] >> 8, groups[6] & 255, groups[7] >> 8, groups[7] & 255]);
  }
  if (g0 === 0x2002) {
    // 6to4: embedded IPv4 in groups 1-2
    return isPrivateIPv4([groups[1] >> 8, groups[1] & 255, groups[2] >> 8, groups[2] & 255]);
  }
  return false;
}

export function isPrivateAddress(ip) {
  const v4 = parseIPv4(ip);
  if (v4) return isPrivateIPv4(v4);
  const v6 = expandIPv6(ip);
  if (v6) return isPrivateIPv6(v6);
  return false;
}

function hostMatches(host, pattern) {
  if (pattern.startsWith("*.")) return host.endsWith(pattern.slice(1)) || host === pattern.slice(2);
  return host === pattern || host.endsWith("." + pattern);
}

/**
 * Synchronous validation of a target URL. Throws ProxyError on rejection.
 * @param {URL} url
 * @param {object} cfg config from loadConfig
 * @param {string} selfHost the Worker's own hostname (prevents proxy loops)
 */
export function validateTarget(url, cfg, selfHost = "") {
  if (!(url instanceof URL)) url = new URL(url);
  if (!["http:", "https:", "ws:", "wss:"].includes(url.protocol)) {
    throw new ProxyError(400, "scheme_not_allowed", `Scheme ${url.protocol} is not allowed`);
  }
  if (url.username || url.password) {
    throw new ProxyError(400, "credentials_in_url", "URLs with embedded credentials are not allowed");
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) throw new ProxyError(400, "invalid_host", "Missing host");

  const defaultPort = url.protocol === "https:" || url.protocol === "wss:" ? 443 : 80;
  const port = url.port ? Number(url.port) : defaultPort;
  if (!cfg.allowedPorts.includes(port)) {
    throw new ProxyError(403, "port_not_allowed", `Port ${port} is not allowed`);
  }

  if (BLOCKED_HOSTNAMES.has(host) || BLOCKED_SUFFIXES.some((s) => host.endsWith(s))) {
    throw new ProxyError(403, "host_blocked", "Internal hostnames are not allowed");
  }
  if (selfHost && host === selfHost.toLowerCase()) {
    throw new ProxyError(403, "proxy_loop", "Proxying the proxy itself is not allowed");
  }
  // Single-label hosts (intranet names) are rejected unless they are IP literals.
  const isIpLiteral = parseIPv4(host) || host.startsWith("[") || host.includes(":");
  if (!isIpLiteral && !host.includes(".")) {
    throw new ProxyError(403, "host_blocked", "Single-label hostnames are not allowed");
  }
  // Reject numeric-looking hosts that are not canonical dotted quads (e.g. 2130706433, 0x7f.1).
  if (!isIpLiteral && /^[0-9x.]+$/i.test(host) && /^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+))*$/i.test(host)) {
    throw new ProxyError(403, "host_blocked", "Non-canonical IP addresses are not allowed");
  }
  if (isPrivateAddress(host)) {
    throw new ProxyError(403, "private_address", "Private or reserved IP addresses are not allowed");
  }
  if (cfg.blockedHosts.some((p) => hostMatches(host, p))) {
    throw new ProxyError(403, "host_blocked", "This host is blocked by policy");
  }
  if (cfg.allowedHosts.length && !cfg.allowedHosts.some((p) => hostMatches(host, p))) {
    throw new ProxyError(403, "host_not_allowed", "This host is not in the allowlist");
  }
  return url;
}

const dnsCache = new Map();

/** Resolve a hostname via DoH and reject if any A/AAAA record is private. */
export async function checkDns(hostname, fetchImpl = fetch) {
  const host = hostname.replace(/^\[|\]$/g, "");
  if (parseIPv4(host) || host.includes(":")) return; // literal already validated
  const cached = dnsCache.get(host);
  if (cached && cached.exp > Date.now()) {
    if (cached.bad) throw new ProxyError(403, "private_address", "Host resolves to a private address");
    return;
  }
  let bad = false;
  for (const type of ["A", "AAAA"]) {
    try {
      const res = await fetchImpl(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=${type}`, {
        headers: { accept: "application/dns-json" },
      });
      if (!res.ok) continue;
      const data = await res.json();
      for (const ans of data.Answer || []) {
        if ((ans.type === 1 || ans.type === 28) && isPrivateAddress(ans.data)) bad = true;
      }
    } catch {
      // DNS lookup failure is not fatal; the upstream fetch will fail on its own.
    }
  }
  dnsCache.set(host, { bad, exp: Date.now() + 60_000 });
  if (dnsCache.size > 5000) dnsCache.clear();
  if (bad) throw new ProxyError(403, "private_address", "Host resolves to a private address");
}
