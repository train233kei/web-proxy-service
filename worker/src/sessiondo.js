// Strongly consistent per-session cookie jar storage.
// Workers KV is eventually consistent (edge reads may be cached ~60s), which loses cookies set on a
// redirect when the very next request reads a stale jar. One Durable Object instance per session id
// gives read-your-writes consistency; an alarm deletes the jar after the session TTL.
// Uses the plain fetch() interface (no `cloudflare:workers` import) so it also runs under Node tests.
export class SessionStore {
  constructor(state) {
    this.storage = state.storage;
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "GET") {
      const raw = await this.storage.get("jar");
      return new Response(raw || "", { status: raw ? 200 : 404 });
    }
    if (request.method === "PUT") {
      const ttl = Math.max(60, Number(url.searchParams.get("ttl")) || 604800);
      await this.storage.put("jar", await request.text());
      await this.storage.setAlarm(Date.now() + ttl * 1000);
      return new Response(null, { status: 204 });
    }
    if (request.method === "DELETE") {
      await this.storage.deleteAll();
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 405 });
  }

  async alarm() {
    await this.storage.deleteAll();
  }
}
