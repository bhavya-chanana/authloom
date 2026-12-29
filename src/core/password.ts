import { createHash } from "node:crypto";
import { hash, verify, type Algorithm } from "@node-rs/argon2";
import { AuthloomError } from "../errors.js";
import type { AuthloomConfig } from "../config.js";

const PARAMS = { algorithm: 2 as Algorithm /* Argon2id */, memoryCost: 19456, timeCost: 2, parallelism: 1 } as const;

const nfkc = (p: string) => p.normalize("NFKC");

export async function hashPassword(password: string): Promise<string> {
  return hash(nfkc(password), PARAMS);
}

/** Never throws: malformed hashes return false. */
export async function verifyPassword(passwordHash: string, password: string): Promise<boolean> {
  try {
    if (await verify(passwordHash, nfkc(password))) return true;
    // shortcut: legacy non-NFKC hashes are never rehashed; drop this fallback in the next major.
    return password !== nfkc(password) && (await verify(passwordHash, password));
  } catch {
    return false;
  }
}

/** True if the hash is not argon2id with the current parameters. */
export function needsRehash(passwordHash: string): boolean {
  const m = /^\$argon2id\$v=\d+\$m=(\d+),t=(\d+),p=(\d+)\$/.exec(passwordHash);
  if (!m) return true;
  return Number(m[1]) !== PARAMS.memoryCost || Number(m[2]) !== PARAMS.timeCost || Number(m[3]) !== PARAMS.parallelism;
}

let dummy: Promise<string> | undefined;
/** Verify against a throwaway hash to equalize timing for unknown users. */
export async function verifyDummy(password: string): Promise<void> {
  dummy ??= hashPassword("authloom-dummy-password");
  await verifyPassword(await dummy, password);
}

export async function checkPasswordPolicy(
  password: unknown,
  cfg: AuthloomConfig["password"],
  ctx: { email?: string } = {},
): Promise<void> {
  const min = Math.max(8, cfg?.minLength ?? 15);
  const max = cfg?.maxLength ?? 256;
  if (typeof password !== "string") throw new AuthloomError("WEAK_PASSWORD", "Password must be a string");
  const n = [...nfkc(password)].length;
  if (n < min) throw new AuthloomError("WEAK_PASSWORD", `Password must be at least ${min} characters`);
  if (n > max) throw new AuthloomError("WEAK_PASSWORD", `Password must be at most ${max} characters`);
  if (ctx.email) {
    const lower = nfkc(password).toLowerCase();
    const email = ctx.email.toLowerCase();
    const local = email.split("@")[0]!;
    if (lower.includes(email) || (local.length >= 4 && lower.includes(local)))
      throw new AuthloomError("WEAK_PASSWORD", "Password must not contain your email address");
  }
  if (cfg?.validate) {
    const msg = await cfg.validate(password);
    if (msg) throw new AuthloomError("WEAK_PASSWORD", msg);
  }
}

/** Breached-password check for `password.validate` (HIBP range API; only a 5-char SHA-1 prefix leaves the server). Fails open. */
export function pwnedPasswords(opts: { timeoutMs?: number; fetch?: typeof fetch } = {}): (password: string) => Promise<string | null> {
  const validate = async (password: string) => {
    const sha = createHash("sha1").update(nfkc(password)).digest("hex").toUpperCase(); // lookup key, not a security hash
    try {
      const res = await (opts.fetch ?? fetch)(`https://api.pwnedpasswords.com/range/${sha.slice(0, 5)}`, {
        headers: { "Add-Padding": "true" },
        signal: AbortSignal.timeout(opts.timeoutMs ?? 2000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const suffix = sha.slice(5);
      for (const line of (await res.text()).split("\n")) {
        const [h, c] = line.trim().split(":");
        if (h === suffix && Number(c) > 0) return "This password has appeared in a data breach";
      }
    } catch (err) {
      console.warn("[authloom] pwnedPasswords lookup failed, allowing password:", err);
    }
    return null;
  };
  pwnedValidators.add(validate);
  return validate;
}

const pwnedValidators = new WeakSet<object>();
/** Lets `createAuthloom` refuse `password.validate: pwnedPasswords()` with `cnsa2`. */
export const isPwnedPasswords = (validate: object): boolean => pwnedValidators.has(validate);
