/**
 * The opt-in `cnsa2` mode: authloom's own cryptography limited to the algorithms on the NSA's CNSA 2.0 list, except password
 * hashing, which stays Argon2id. This file validates the setting and refuses, at start, what the list does not allow. The
 * algorithms themselves live where they are used (crypto.ts, secret-box.ts, jwt.ts, http/signed.ts, provider/util.ts).
 */
import { createPrivateKey } from "node:crypto";
import type { AuthloomConfig, Cnsa2Exception } from "../config.js";
import { AuthloomError } from "../errors.js";
import type { ExistingData } from "./crypto.js";
import { isPwnedPasswords } from "./password.js";
import { localKmsMode } from "./secret-box.js";

export const CNSA2_ALG = "ML-DSA-87";

const bad = (message: string) => new AuthloomError("CONFIG_ERROR", message);

export interface Cnsa2 {
  readonly existingData: ExistingData;
  allows(feature: Cnsa2Exception): boolean;
  /** Throws CONFIG_ERROR unless the app named `feature` in `cnsa2.exceptions`. */
  assertAllowed(feature: Cnsa2Exception): void;
}

const WHY: Record<Cnsa2Exception, string> = {
  passkeys: "passkeys (`webauthn`) are signed with an algorithm the authenticator picks",
  pkce: "the OIDC provider (createProvider) needs PKCE S256, which uses SHA-256",
  "pwned-passwords": "pwnedPasswords() looks passwords up by SHA-1",
  "social-login": "social login (createOAuth) uses the algorithms of the login provider",
  sso: "enterprise SSO (`sso`) uses the algorithms of the identity provider",
  totp: "TOTP codes (`mfa`) use HMAC-SHA-1",
};
const EXCEPTIONS = Object.keys(WHY) as Cnsa2Exception[];

/** Null when the mode is off. Throws CONFIG_ERROR for a bad setting and for anything configured that the list does not allow. */
export function resolveCnsa2(config: AuthloomConfig): Cnsa2 | null {
  const c = config.cnsa2;
  if (c === undefined) return null;
  // null, false or "" must not read as off: whoever wrote the key wanted the mode.
  if (!c || typeof c !== "object") throw bad('cnsa2 must be an object: { existingData: "migrate" | "refuse", exceptions?: [...] }');
  const unknown = Object.keys(c).find((k) => k !== "existingData" && k !== "exceptions");
  if (unknown !== undefined) throw bad(`cnsa2 has no setting "${unknown}"`);
  const { existingData } = c;
  if (existingData !== "migrate" && existingData !== "refuse") throw bad('cnsa2.existingData is required: "migrate" or "refuse"');
  const list = c.exceptions ?? [];
  if (!Array.isArray(list) || list.some((e) => !EXCEPTIONS.includes(e))) throw bad(`cnsa2.exceptions may only list: ${EXCEPTIONS.join(", ")}`);
  const exceptions = new Set(list);

  const mode: Cnsa2 = {
    existingData,
    allows: (f) => exceptions.has(f),
    assertAllowed(f) {
      if (!exceptions.has(f)) throw bad(`cnsa2: ${WHY[f]}. Turn the feature off, or accept it with cnsa2.exceptions: ["${f}"]`);
    },
  };
  if (config.webauthn !== undefined) mode.assertAllowed("passkeys");
  if (config.mfa !== undefined) mode.assertAllowed("totp");
  if (config.sso !== undefined) mode.assertAllowed("sso");
  if (config.password?.validate && isPwnedPasswords(config.password.validate)) mode.assertAllowed("pwned-passwords");
  const kmsMode = config.kms ? localKmsMode(config.kms) : undefined;
  if (kmsMode !== undefined && kmsMode !== existingData) throw bad(`cnsa2: create this localKms with the same setting as existingData: localKms(secret, keyId, { cnsa2: "${existingData}" })`);
  if (config.jwt) checkKeys(config.jwt, existingData);
  return mode;
}

/**
 * ML-DSA-87 signs. Another algorithm may only verify, only with "migrate", and only until a date: it lets access tokens
 * signed before the mode was on run out. Called at start, so a wrong key does not wait for the first sign-in.
 */
function checkKeys(jwt: NonNullable<AuthloomConfig["jwt"]>, existingData: ExistingData): void {
  const keys = Array.isArray(jwt.keys) ? jwt.keys : [];
  const check = (what: string, alg: unknown, pem: unknown) => {
    if (alg !== CNSA2_ALG) throw bad(`cnsa2: ${what} must be "${CNSA2_ALG}", got "${String(alg)}"`);
    if (typeof pem !== "string" || !pem) return; // reported by createJwtService
    let type: string | undefined;
    try {
      type = createPrivateKey(pem).asymmetricKeyType;
    } catch {
      throw bad(`cnsa2: a jwt private key cannot be read as ${CNSA2_ALG}. ML-DSA requires Node.js 24.7+ or Bun 1.5+`);
    }
    // A runtime that reads the key but does not name its type leaves the check to createJwtService.
    if (type !== undefined && type !== CNSA2_ALG.toLowerCase()) throw bad(`cnsa2: jwt private keys must be ${CNSA2_ALG} keys, got "${type}"`);
  };
  if (keys.length === 0) return check("jwt.alg", jwt.alg ?? "ES256 (the default)", jwt.privateKeyPem);
  for (const k of keys) {
    const alg = k?.alg ?? jwt.alg ?? "ES256 (the default)";
    if (alg !== CNSA2_ALG && k?.status === "verify-only") {
      if (existingData === "migrate" && k.verifyUntil !== undefined) continue;
      throw bad(`cnsa2: a verify-only ${alg} key is allowed only with existingData "migrate" and verifyUntil`);
    }
    check("the alg of every jwt.keys entry", alg, k?.privateKeyPem);
  }
}
