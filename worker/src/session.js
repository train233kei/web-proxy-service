// Session management: an opaque random session id in an HttpOnly cookie on the proxy origin,
// with the per-session cookie jar persisted to Workers KV (in-memory fallback for dev/tests).
import { createJar, purgeExpired } from "./cookies.js";

export const SESSION_COOKIE = "__pxs";
const memoryStore = new Map();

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

export function sessionCookieHeader(id, ttl, secure = true) {
  return `${SESSION_COOKIE}=${id}; Path=/; Max-Age=${ttl}; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
}

export function clearSessionCookieHeader(secure = true) {
  return `${SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
}

export class Session {
  constructor(id, jar, store, ttl, isNew) {
    this.id = id;
    this.jar = jar;
    this.store = store;
    this.ttl = ttl;
    this.isNew = isNew;
    this.dirty = false;
  }

  static async load(request, env, ttl) {
    const store = env.SESSIONS || null;
    let id = readSessionId(request);
    let jar = null;
    if (id) {
      try {
        const raw = store ? await store.get(`jar:${id}`) : memoryStore.get(id);
        if (raw) jar = JSON.parse(raw);
      } catch {
        jar = null;
      }
    }
    const isNew = !id;
    if (!id) id = randomId();
    if (!jar || !Array.isArray(jar.cookies)) jar = createJar();
    if (purgeExpired(jar)) {
      const s = new Session(id, jar, store, ttl, isNew);
      s.dirty = true;
      return s;
    }
    return new Session(id, jar, store, ttl, isNew);
  }

  /** Persist the jar. Never throws: a failed write (e.g. KV per-key rate limit) must not break the response. */
  async save() {
    if (!this.dirty) return true;
    const raw = JSON.stringify(this.jar);
    try {
      if (this.store) await this.store.put(`jar:${this.id}`, raw, { expirationTtl: Math.max(60, this.ttl) });
      else memoryStore.set(this.id, raw);
      this.dirty = false;
      return true;
    } catch (e) {
      console.warn("session save failed", e && e.message ? e.message : e);
      return false;
    }
  }

  async destroy() {
    if (this.store) await this.store.delete(`jar:${this.id}`);
    else memoryStore.delete(this.id);
    this.jar = createJar();
  }
}
