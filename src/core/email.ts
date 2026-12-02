import { AuthloomError } from "../errors.js";

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

/** Pragmatic check; real verification is the emailed token. */
export function isValidEmail(normalized: string): boolean {
  if (normalized.length === 0 || normalized.length > 254) return false;
  if (/\s/.test(normalized)) return false;
  const parts = normalized.split("@");
  if (parts.length !== 2) return false;
  const [local, domain] = parts as [string, string];
  if (!local || !domain || local.length > 64) return false;
  if (!domain.includes(".") || domain.startsWith(".") || domain.endsWith(".") || domain.includes("..")) return false;
  return true;
}

/** Normalizes and validates; throws INVALID_EMAIL. */
export function parseEmail(email: unknown): string {
  if (typeof email !== "string") throw new AuthloomError("INVALID_EMAIL", "Email must be a string");
  const n = normalizeEmail(email);
  if (!isValidEmail(n)) throw new AuthloomError("INVALID_EMAIL", "Invalid email address");
  return n;
}
