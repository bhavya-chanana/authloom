/** HMAC-SHA256 signed values built on Web Crypto only (works on Node, Edge, Bun, Deno). */
const enc = new TextEncoder();
const dec = new TextDecoder();

export function toB64u(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64u(s: string): Uint8Array {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out;
}

/** HMAC key derived from `secret` (HKDF, fixed salt, own info label) so it is never the raw secret or another purpose's key. */
async function hmacKey(secret: string, usage: "sign" | "verify"): Promise<Awaited<ReturnType<typeof crypto.subtle.importKey>>> {
  const ikm = await crypto.subtle.importKey("raw", enc.encode(secret), "HKDF", false, ["deriveKey"]);
  const params = { name: "HKDF", hash: "SHA-256", salt: enc.encode("authloom:kdf-salt:v1"), info: enc.encode("authloom:signed-state:v1") };
  return crypto.subtle.deriveKey(params, ikm, { name: "HMAC", hash: "SHA-256", length: 256 }, false, [usage]);
}

/** `base64url(json).base64url(hmac)` */
export async function signJson(secret: string, data: unknown): Promise<string> {
  const payload = toB64u(enc.encode(JSON.stringify(data)));
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(secret, "sign"), enc.encode(payload));
  return `${payload}.${toB64u(new Uint8Array(sig))}`;
}

/** Returns the decoded JSON, or null when the value is malformed or the signature does not verify (constant-time). */
export async function verifyJson(secret: string, raw: string): Promise<unknown> {
  const dot = raw.indexOf(".");
  if (dot <= 0) return null;
  const payload = raw.slice(0, dot);
  try {
    const ok = await crypto.subtle.verify("HMAC", await hmacKey(secret, "verify"), fromB64u(raw.slice(dot + 1)), enc.encode(payload));
    if (!ok) return null;
    return JSON.parse(dec.decode(fromB64u(payload))) as unknown;
  } catch {
    return null;
  }
}
