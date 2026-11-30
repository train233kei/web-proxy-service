// Session management: an opaque random session id in an HttpOnly cookie on the proxy origin,
// with the per-session cookie jar persisted to a Durable Object (strongly consistent),
// falling back to Workers KV, then to an in-memory map for dev/tests.
import { createJar, purgeExpired } from "./cookies.js";
import { deriveSessionKey, pxCreateCodec, toHex } from "./token.js";

const DEV_SECRET = "insecure-dev-secret-change-me";

export const SESSION_COOKIE = "__pxs";
const memoryStore = new Map();

/** Uniform async store: Durable Object (preferred) > KV > memory. */
export function sessionStore(env) {
  if (env.SESSION_DO) {
    const call = async (id, method, body, ttl) => {
      const stub = env.SESSION_DO.get(env.SESSION_DO.idFromName(id));
      const r = await stub.fetch(`https://session.internal/jar?ttl=${ttl || ""}`, { method, body });
      if (method === "GET") return r.status === 200 ? r.text() : null;
      if (!r.ok) throw new Error(`session store ${method} failed: ${r.status}`);
      return null;
    };
    return {
      get: (id) => call(id, "GET"),
      put: (id, raw, ttl) => call(id, "PUT", raw, ttl),
      delete: (id) => call(id, "DELETE"),
    };
  }
  if (env.SESSIONS) {
    const kv = env.SESSIONS;
    return {
      get: (id) => kv.get(`jar:${id}`),
      put: (id, raw, ttl) => kv.put(`jar:${id}`, raw, { expirationTtl: Math.max(60, ttl) }),
      delete: (id) => kv.delete(`jar:${id}`),
    };
  }
  return {
    get: async (id) => memoryStore.get(id) || null,
    put: async (id, raw) => void memoryStore.set(id, raw),
    delete: async (id) => void memoryStore.delete(id),
  };
}

function randomId() {
  const b = new Uint8Array(24);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function readSessionId(request) {
  const header = request.headers.get("cookie") || "";
  for (const part of header.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === SESSION_COOKIE) {
      const id = v.join("=");
      if (/^[a-f0-9]{48}$/.test(id)) return id;
    }
  }
  return null;
}

// Behind the Render relay the frontend and the proxy share one origin, so SameSite=Lax is enough.
// Without the relay (frontend on another origin) SameSite=None keeps the session across the
// cross-site POST to /go; CSRF is then mitigated by session-bound tokens and Origin checks.
export function sessionCookieHeader(id, ttl, secure = true, sameSite = "None") {
  return `${SESSION_COOKIE}=${id}; Path=/; Max-Age=${ttl}; HttpOnly; ${attrs(secure, sameSite)}`;
}

export function clearSessionCookieHeader(secure = true, sameSite = "None") {
  return `${SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; ${attrs(secure, sameSite)}`;
}

function attrs(secure, sameSite) {
  if (!secure) return "SameSite=Lax";
  return sameSite === "Lax" ? "SameSite=Lax; Secure" : "SameSite=None; Secure";
}

export class Session {
  constructor(id, jar, store, ttl, isNew, secret = DEV_SECRET) {
    this.id = id;
    const key = deriveSessionKey(secret, id);
    this.keyHex = toHex(key);
    this.codec = pxCreateCodec(key);
    this.jar = jar;
    this.store = store;
    this.ttl = ttl;
    this.isNew = isNew;
    this.dirty = false;
  }

  /** Proxy context used by URL rewriting: origin + per-session codec. */
  px(origin) {
    return { origin, codec: this.codec, keyHex: this.keyHex };
  }

  static async load(request, env, ttl) {
    const store = sessionStore(env);
    const secret = env.PROXY_SECRET || DEV_SECRET;
    let id = readSessionId(request);
    let jar = null;
    if (id) {
      try {
        const raw = await store.get(id);
        if (raw) jar = JSON.parse(raw);
      } catch {
        jar = null;
      }
    }
    const isNew = !id;
    if (!id) id = randomId();
    if (!jar || !Array.isArray(jar.cookies)) jar = createJar();
    if (purgeExpired(jar)) {
      const s = new Session(id, jar, store, ttl, isNew, secret);
      s.dirty = true;
      return s;
    }
    return new Session(id, jar, store, ttl, isNew, secret);
  }

  /** Persist the jar. Never throws: a failed write (e.g. KV per-key rate limit) must not break the response. */
  async save() {
    if (!this.dirty) return true;
    const raw = JSON.stringify(this.jar);
    try {
      await this.store.put(this.id, raw, this.ttl);
      this.dirty = false;
      return true;
    } catch (e) {
      console.warn("session save failed", e && e.message ? e.message : e);
      return false;
    }
  }

  async destroy() {
    await this.store.delete(this.id);
    this.jar = createJar();
  }
}
