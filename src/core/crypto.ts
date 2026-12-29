import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

/** UUIDv7 string: 48-bit ms timestamp + random bits. Time-sortable. */
export function generateId(nowMs: number = Date.now()): string {
  const b = randomBytes(16);
  b[0] = (nowMs / 2 ** 40) & 0xff;
  b[1] = (nowMs / 2 ** 32) & 0xff;
  b[2] = (nowMs / 2 ** 24) & 0xff;
  b[3] = (nowMs / 2 ** 16) & 0xff;
  b[4] = (nowMs / 2 ** 8) & 0xff;
  b[5] = nowMs & 0xff;
  b[6] = (b[6]! & 0x0f) | 0x70;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = b.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** Cryptographically random token, base64url (no padding). */
export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

const hashHex = (alg: "sha256" | "sha384", s: string): string => createHash(alg).update(s).digest("hex");

/** SHA-256 hex. What is stored goes through `createTokenHasher`, which knows when it must be SHA-384. */
export const sha256Hex = (s: string): string => hashHex("sha256", s);

export function timingSafeEqualStr(a: string, b: string): boolean {
  const ha = createHash("sha384").update(a).digest();
  const hb = createHash("sha384").update(b).digest();
  return timingSafeEqual(ha, hb) && a.length === b.length;
}

/** `cnsa2.existingData`: what happens to values written before the mode was turned on. */
export type ExistingData = "migrate" | "refuse";

/** Hashes for stored tokens, codes, API keys and client secrets: SHA-256, or SHA-384 for what is written with `cnsa2`. */
export interface TokenHasher {
  /** A new token: 32 random bytes, 48 with `cnsa2`. */
  newToken(): string;
  /**
   * The hash a token is stored under. Its length says which: 48-byte tokens (64 characters) are SHA-384, 32-byte ones (43)
   * SHA-256, so one lookup finds either. "refuse" knows only SHA-384, which finds no old row.
   */
  hashToken(token: string): string;
  /** The hash of anything that is not one of those tokens (a recovery code, a session id): SHA-256, or SHA-384 with `cnsa2`. */
  hash(s: string): string;
  /** Every hash an accepted row for `s` may hold, for values whose length does not say which. The one new rows get is first. */
  hashes(s: string): string[];
  /** Does `s` hash to `stored`? Constant time; the length of `stored` says which hash it is. Null (no such row) does the same work and is false. */
  matchesHash(s: string, stored: string | null): boolean;
  /** False for a hash that `cnsa2` refuses. */
  acceptsHash(stored: string): boolean;
}

const SHA256_HEX = 64;
const SHA384_HEX = 96;
/** 48 bytes in base64url. */
const LONG_TOKEN = 64;

export function createTokenHasher(cnsa2: ExistingData | null): TokenHasher {
  // SHA-384 is read with the mode off too, so that turning it off again ends no session, API key or client secret.
  const sha384 = (s: string) => hashHex("sha384", s);
  const readSha256 = cnsa2 !== "refuse";
  const hash = cnsa2 ? sha384 : sha256Hex;
  const acceptsHash = (stored: string) => stored.length === SHA384_HEX || (readSha256 && stored.length === SHA256_HEX);
  return {
    newToken: () => randomToken(cnsa2 ? 48 : 32),
    hashToken: (t) => (t.length >= LONG_TOKEN || !readSha256 ? sha384(t) : sha256Hex(t)),
    hash,
    hashes: (s) => (!readSha256 ? [sha384(s)] : cnsa2 ? [sha384(s), sha256Hex(s)] : [sha256Hex(s), sha384(s)]),
    acceptsHash,
    matchesHash(s, stored) {
      const usable = stored !== null && acceptsHash(stored);
      const h = usable ? (stored.length === SHA384_HEX ? sha384(s) : sha256Hex(s)) : hash(s);
      return timingSafeEqualStr(h, usable ? stored : "0".repeat(h.length));
    },
  };
}
