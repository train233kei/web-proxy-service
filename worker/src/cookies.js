// RFC 6265-style cookie jar with Domain / Path / Expires / Max-Age / Secure / HttpOnly / SameSite.
// Jar is a plain serialisable object so it can be persisted in KV.

// Minimal public-suffix guard: refuse Domain= values that are bare TLDs or common multi-part suffixes.
const MULTI_PART_SUFFIXES = new Set([
  "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
  "co.nz", "com.br", "com.cn", "com.tw", "co.kr", "co.in", "github.io", "herokuapp.com", "onrender.com",
  "workers.dev", "pages.dev", "vercel.app", "netlify.app", "appspot.com", "azurewebsites.net", "cloudfront.net",
]);

function isPublicSuffix(domain) {
  return !domain.includes(".") || MULTI_PART_SUFFIXES.has(domain);
}

export function domainMatch(host, domain) {
  host = host.toLowerCase();
  domain = domain.toLowerCase();
  return host === domain || (host.endsWith("." + domain) && !/^\d+\.\d+\.\d+\.\d+$/.test(host));
}

export function defaultPath(pathname) {
  if (!pathname || pathname[0] !== "/") return "/";
  const i = pathname.lastIndexOf("/");
  return i <= 0 ? "/" : pathname.slice(0, i);
}

export function pathMatch(reqPath, cookiePath) {
  if (reqPath === cookiePath) return true;
  if (reqPath.startsWith(cookiePath)) {
    return cookiePath.endsWith("/") || reqPath[cookiePath.length] === "/";
  }
  return false;
}

/** Parse one Set-Cookie header value in the context of the response URL. Returns cookie or null. */
export function parseSetCookie(header, url, now = Date.now()) {
  url = url instanceof URL ? url : new URL(url);
  const parts = header.split(";");
  const first = parts.shift();
  const eq = first.indexOf("=");
  if (eq < 0) return null;
  const name = first.slice(0, eq).trim();
  const value = first.slice(eq + 1).trim();
  if (!name) return null;

  const host = url.hostname.toLowerCase();
  const cookie = {
    name,
    value,
    domain: host,
    hostOnly: true,
    path: defaultPath(url.pathname),
    expires: null, // ms epoch, null = session cookie
    secure: false,
    httpOnly: false,
    sameSite: "lax", // browsers default to Lax when unspecified
    created: now,
  };
  let maxAgeSet = false;

  for (const raw of parts) {
    const i = raw.indexOf("=");
    const key = (i < 0 ? raw : raw.slice(0, i)).trim().toLowerCase();
    const val = i < 0 ? "" : raw.slice(i + 1).trim();
    switch (key) {
      case "domain": {
        let d = val.replace(/^\./, "").toLowerCase();
        if (!d) break;
        if (isPublicSuffix(d) && d !== host) return null;
        if (!domainMatch(host, d)) return null; // domain must cover the setting host
        cookie.domain = d;
        cookie.hostOnly = false;
        break;
      }
      case "path":
        cookie.path = val && val.startsWith("/") ? val : defaultPath(url.pathname);
        break;
      case "expires": {
        if (maxAgeSet) break;
        const t = Date.parse(val);
        if (!Number.isNaN(t)) cookie.expires = t;
        break;
      }
      case "max-age": {
        if (!/^-?\d+$/.test(val)) break;
        const n = Number(val);
        cookie.expires = n <= 0 ? 0 : now + n * 1000;
        maxAgeSet = true;
        break;
      }
      case "secure":
        cookie.secure = true;
        break;
      case "httponly":
        cookie.httpOnly = true;
        break;
      case "samesite": {
        const v = val.toLowerCase();
        cookie.sameSite = v === "strict" ? "strict" : v === "none" ? "none" : "lax";
        break;
      }
    }
  }

  // SameSite=None requires Secure.
  if (cookie.sameSite === "none" && !cookie.secure) return null;
  // Secure cookies may only be set from secure origins.
  if (cookie.secure && url.protocol !== "https:" && url.protocol !== "wss:") return null;
  // Cookie prefixes.
  if (name.startsWith("__Secure-") && !cookie.secure) return null;
  if (name.startsWith("__Host-") && (!cookie.secure || !cookie.hostOnly || cookie.path !== "/")) return null;
  return cookie;
}

export function createJar() {
  return { cookies: [] };
}

function sameKey(a, b) {
  return a.name === b.name && a.domain === b.domain && a.path === b.path;
}

/** Store a cookie into the jar (replacing existing, deleting if expired). */
export function storeCookie(jar, cookie, now = Date.now(), { fromScript = false } = {}) {
  const idx = jar.cookies.findIndex((c) => sameKey(c, cookie));
  if (idx >= 0) {
    const old = jar.cookies[idx];
    // Scripts cannot overwrite HttpOnly cookies.
    if (fromScript && old.httpOnly) return false;
    // Identical cookie re-sent (common for analytics cookies): no change, avoids needless KV writes.
    // Expiry drift under 60s is ignored as well.
    if (
      old.value === cookie.value && old.secure === cookie.secure && old.httpOnly === cookie.httpOnly &&
      old.sameSite === cookie.sameSite && old.hostOnly === cookie.hostOnly &&
      (old.expires === cookie.expires || (old.expires !== null && cookie.expires !== null && cookie.expires > now && Math.abs(old.expires - cookie.expires) < 60000))
    ) return false;
    cookie.created = jar.cookies[idx].created;
    jar.cookies.splice(idx, 1);
  }
  if (cookie.expires !== null && cookie.expires <= now) return true; // deletion
  jar.cookies.push(cookie);
  // Bound jar size: drop oldest beyond 3000 cookies.
  if (jar.cookies.length > 3000) jar.cookies.sort((a, b) => a.created - b.created).splice(0, jar.cookies.length - 3000);
  return true;
}

export function setCookiesFromResponse(jar, setCookieHeaders, url, now = Date.now()) {
  let changed = false;
  for (const h of setCookieHeaders) {
    const c = parseSetCookie(h, url, now);
    if (c && storeCookie(jar, c, now)) changed = true;
  }
  return changed;
}

export function purgeExpired(jar, now = Date.now()) {
  const before = jar.cookies.length;
  jar.cookies = jar.cookies.filter((c) => c.expires === null || c.expires > now);
  return before !== jar.cookies.length;
}

/**
 * Select cookies to send for a request.
 * @param {object} ctx { crossSite: boolean, topLevelNavigation: boolean, method: string, script: boolean }
 */
export function getCookiesForRequest(jar, url, ctx = {}, now = Date.now()) {
  url = url instanceof URL ? url : new URL(url);
  const host = url.hostname.toLowerCase();
  const secureChannel = url.protocol === "https:" || url.protocol === "wss:";
  const path = url.pathname || "/";
  const method = (ctx.method || "GET").toUpperCase();
  const safeMethod = ["GET", "HEAD", "OPTIONS"].includes(method);

  return jar.cookies
    .filter((c) => {
      if (c.expires !== null && c.expires <= now) return false;
      if (c.hostOnly ? host !== c.domain : !domainMatch(host, c.domain)) return false;
      if (!pathMatch(path, c.path)) return false;
      if (c.secure && !secureChannel) return false;
      if (ctx.script && c.httpOnly) return false;
      if (ctx.crossSite) {
        if (c.sameSite === "strict") return false;
        if (c.sameSite === "lax" && !(ctx.topLevelNavigation && safeMethod)) return false;
      }
      return true;
    })
    .sort((a, b) => b.path.length - a.path.length || a.created - b.created);
}

export function cookieHeader(cookies) {
  return cookies.map((c) => `${c.name}=${c.value}`).join("; ");
}

/** Registrable-domain approximation used for SameSite "site" comparisons. */
export function siteOf(hostname) {
  const h = hostname.toLowerCase();
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h) || h.includes(":")) return h;
  const labels = h.split(".");
  if (labels.length <= 2) return h;
  const last2 = labels.slice(-2).join(".");
  if (MULTI_PART_SUFFIXES.has(last2)) return labels.slice(-3).join(".");
  return last2;
}

export function isCrossSite(a, b) {
  try {
    const ua = new URL(a);
    const ub = new URL(b);
    const schemeA = ua.protocol.replace("wss:", "https:").replace("ws:", "http:");
    const schemeB = ub.protocol.replace("wss:", "https:").replace("ws:", "http:");
    return siteOf(ua.hostname) !== siteOf(ub.hostname) || schemeA !== schemeB;
  } catch {
    return true;
  }
}
