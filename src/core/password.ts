import { hash, verify, type Algorithm } from "@node-rs/argon2";
import { AuthloomError } from "../errors.js";
import type { AuthloomConfig } from "../config.js";

const PARAMS = { algorithm: 2 as Algorithm /* Argon2id */, memoryCost: 19456, timeCost: 2, parallelism: 1 } as const;

export async function hashPassword(password: string): Promise<string> {
  return hash(password, PARAMS);
}

/** Never throws: malformed hashes return false. */
export async function verifyPassword(passwordHash: string, password: string): Promise<boolean> {
  try {
    return await verify(passwordHash, password);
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

export async function checkPasswordPolicy(password: unknown, cfg: AuthloomConfig["password"]): Promise<void> {
  const min = cfg?.minLength ?? 8;
  const max = cfg?.maxLength ?? 256;
  if (typeof password !== "string") throw new AuthloomError("WEAK_PASSWORD", "Password must be a string");
  if (password.length < min) throw new AuthloomError("WEAK_PASSWORD", `Password must be at least ${min} characters`);
  if (password.length > max) throw new AuthloomError("WEAK_PASSWORD", `Password must be at most ${max} characters`);
  if (cfg?.validate) {
    const msg = await cfg.validate(password);
    if (msg) throw new AuthloomError("WEAK_PASSWORD", msg);
  }
}
