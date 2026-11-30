// Opaque, authenticated target-URL tokens.
//
// Proxy URLs never contain the destination URL in plain or merely-encoded form.
// Each session gets its own key: K_s = HMAC-SHA256(PROXY_SECRET, "session:" + sessionId).
// A token is a deterministic authenticated encryption (SIV-style) of the URL:
//   tag   = HMAC(K_mac, url)[0..16)          (synthetic IV + integrity tag)
//   ks    = SHA256(K_enc || tag || ctr) ...    (keystream)
//   token = base64url(tag || (url XOR ks))
// Decryption recomputes the tag over the plaintext and rejects any mismatch, so tokens
// from another session (or forged/modified tokens) are rejected.
//
// Everything is synchronous pure JS so it can run inside HTMLRewriter handlers and in the
// browser runtime (the functions below are serialised into client.js via toString()).

export function pxSha256(data) {
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const len = data.length;
  const total = ((len + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(total);
  buf.set(data);
  buf[len] = 0x80;
  const bitsHi = Math.floor((len * 8) / 0x100000000);
  const bitsLo = (len * 8) >>> 0;
  buf[total - 8] = bitsHi >>> 24; buf[total - 7] = bitsHi >>> 16; buf[total - 6] = bitsHi >>> 8; buf[total - 5] = bitsHi;
  buf[total - 4] = bitsLo >>> 24; buf[total - 3] = bitsLo >>> 16; buf[total - 2] = bitsLo >>> 8; buf[total - 1] = bitsLo;
  const w = new Uint32Array(64);
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = (buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3];
    }
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15], b = w[i - 2];
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const mj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + mj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    out[i * 4] = H[i] >>> 24; out[i * 4 + 1] = H[i] >>> 16; out[i * 4 + 2] = H[i] >>> 8; out[i * 4 + 3] = H[i];
  }
  return out;
}

export function pxHmac(key, data) {
  if (key.length > 64) key = pxSha256(key);
  const k = new Uint8Array(64);
  k.set(key);
  const inner = new Uint8Array(64 + data.length);
  const outer = new Uint8Array(64 + 32);
  for (let i = 0; i < 64; i++) {
    inner[i] = k[i] ^ 0x36;
    outer[i] = k[i] ^ 0x5c;
  }
  inner.set(data, 64);
  outer.set(pxSha256(inner), 64);
  return pxSha256(outer);
}

export function pxB64uEnc(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function pxB64uDec(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("bad token");
  let t = s.replace(/-/g, "+").replace(/_/g, "/");
  while (t.length % 4) t += "=";
  const bin = atob(t);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function pxHexDec(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

/** Build an encode/decode codec from a 32-byte session key. */
export function pxCreateCodec(sessionKey) {
  const enc = new TextEncoder();
  const dec = new TextDecoder("utf-8", { fatal: true });
  const kMac = pxHmac(sessionKey, enc.encode("px-mac"));
  const kEnc = pxHmac(sessionKey, enc.encode("px-enc"));
  const TAG = 16;
  const cache = new Map();
  function keystream(tag, n) {
    const out = new Uint8Array(n);
    const block = new Uint8Array(kEnc.length + TAG + 4);
    block.set(kEnc);
    block.set(tag, kEnc.length);
    for (let ctr = 0, off = 0; off < n; ctr++, off += 32) {
      const p = kEnc.length + TAG;
      block[p] = ctr >>> 24; block[p + 1] = ctr >>> 16; block[p + 2] = ctr >>> 8; block[p + 3] = ctr;
      const ks = pxSha256(block);
      out.set(ks.subarray(0, Math.min(32, n - off)), off);
    }
    return out;
  }
  function equal(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }
  return {
    encode(url) {
      const s = String(url);
      const hit = cache.get(s);
      if (hit) return hit;
      const pt = enc.encode(s);
      const tag = pxHmac(kMac, pt).subarray(0, TAG);
      const ks = keystream(tag, pt.length);
      const outBytes = new Uint8Array(TAG + pt.length);
      outBytes.set(tag);
      for (let i = 0; i < pt.length; i++) outBytes[TAG + i] = pt[i] ^ ks[i];
      const token = pxB64uEnc(outBytes);
      if (cache.size > 2000) cache.clear();
      cache.set(s, token);
      return token;
    },
    decode(token) {
      const raw = pxB64uDec(token);
      if (raw.length <= TAG) throw new Error("bad token");
      const tag = raw.subarray(0, TAG);
      const ct = raw.subarray(TAG);
      const ks = keystream(tag, ct.length);
      const pt = new Uint8Array(ct.length);
      for (let i = 0; i < ct.length; i++) pt[i] = ct[i] ^ ks[i];
      if (!equal(pxHmac(kMac, pt).subarray(0, TAG), tag)) throw new Error("bad token");
      return dec.decode(pt);
    },
  };
}

/** Derive the per-session key from the Worker secret and the session id. */
export function deriveSessionKey(secret, sessionId) {
  const enc = new TextEncoder();
  return pxHmac(enc.encode(String(secret)), enc.encode("session:" + sessionId));
}

export function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Source of the codec, injected into the browser runtime. */
export const CODEC_SOURCE = [pxSha256, pxHmac, pxB64uEnc, pxB64uDec, pxHexDec, pxCreateCodec].map((f) => f.toString()).join("\n");
