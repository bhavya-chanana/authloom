/** RFC 4226 / RFC 6238 TOTP built on node:crypto. */
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export const TOTP_PERIOD = 30;
export const TOTP_DIGITS = 6;

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

/** Case-insensitive; tolerates spaces, dashes and trailing "=". Throws on invalid characters. */
export function base32Decode(input: string): Buffer {
  const s = input.replace(/[\s-]/g, "").replace(/=+$/, "").toUpperCase();
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of s) {
    const i = B32.indexOf(ch);
    if (i < 0) throw new Error("Invalid base32 input");
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export const generateTotpSecret = (): Buffer => randomBytes(20);

export const totpStep = (date: Date, period = TOTP_PERIOD): number => Math.floor(date.getTime() / 1000 / period);

/** RFC 4226 HOTP (HMAC-SHA1). */
export function hotp(secret: Uint8Array, counter: number, digits = TOTP_DIGITS): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = createHmac("sha1", secret).update(msg).digest();
  const off = h[h.length - 1]! & 0x0f;
  const bin = h.readUInt32BE(off) & 0x7fffffff;
  return (bin % 10 ** digits).toString().padStart(digits, "0");
}

export const totpAt = (secret: Uint8Array, step: number, digits = TOTP_DIGITS): string => hotp(secret, step, digits);

/** Returns the matched time step (within ±window steps of now) or null. Constant-time compare per candidate. */
export function verifyTotp(secret: Uint8Array, code: string, now: Date, window = 1, digits = TOTP_DIGITS): number | null {
  const given = typeof code === "string" ? code.replace(/\s/g, "") : "";
  if (!/^\d+$/.test(given) || given.length !== digits) return null;
  const g = Buffer.from(given);
  const cur = totpStep(now);
  let matched: number | null = null;
  for (let d = -window; d <= window; d++) {
    const step = cur + d;
    if (step < 0) continue;
    if (timingSafeEqual(g, Buffer.from(hotp(secret, step, digits))) && matched === null) matched = step;
  }
  return matched;
}

export function otpauthUrl(o: { issuer: string; account: string; secretBase32: string }): string {
  const label = `${encodeURIComponent(o.issuer)}:${encodeURIComponent(o.account)}`;
  const q = new URLSearchParams({
    secret: o.secretBase32,
    issuer: o.issuer,
    algorithm: "SHA1",
    digits: String(TOTP_DIGITS),
    period: String(TOTP_PERIOD),
  });
  return `otpauth://totp/${label}?${q.toString().replace(/\+/g, "%20")}`;
}
