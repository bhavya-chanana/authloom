import { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from "node:crypto";
import { calculateJwkThumbprint, exportJWK, importPKCS8, jwtVerify, SignJWT, errors, type JWK, type JWTPayload } from "jose";
import type { AccessTokenClaims, JwtConfig, JwtSigningKey } from "../config.js";
import type { AuthMethod } from "../types.js";
import { AuthloomError } from "../errors.js";
import { generateId, type ExistingData } from "./crypto.js";

const CNSA2_ALG = "ML-DSA-87";

type Alg = NonNullable<JwtConfig["alg"]>;
type KeyAlg = NonNullable<JwtSigningKey["alg"]>;
const KEY_ALGS: readonly string[] = ["ES256", "ES384", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "RS256"];

export interface JwtService {
  /** `opts.issuer` overrides the configured issuer (per-tenant issuers); `tid`, `amr` and `refreshTokenHash` (as `al_rt`) become claims. */
  sign(
    sub: string,
    extraClaims?: Record<string, unknown>,
    opts?: { issuer?: string; tid?: string; amr?: AuthMethod[]; refreshTokenHash?: string },
  ): Promise<{ token: string; expiresIn: number }>;
  verify(token: string, opts?: { audience?: string | string[]; issuer?: string }): Promise<AccessTokenClaims>;
  getJwks(): Promise<{ keys: Record<string, unknown>[] }>;
  /** Signing algorithm in use (the active key's). */
  readonly alg: Alg;
  /**
   * Signs arbitrary claims with the service key (OIDC ID tokens, RFC 9068 access tokens, signed state).
   * Adds iss, aud, iat, exp and jti; `subject` sets sub. `typ` defaults to "JWT".
   */
  signJwt(
    claims: Record<string, unknown>,
    opts: { issuer: string; audience: string | string[]; expiresInSeconds: number; typ?: string; subject?: string },
  ): Promise<string>;
  /**
   * Verifies signature, issuer and (optionally) audience and header `typ`. With ignoreExpiration the
   * signature is still checked but expiry is not (e.g. id_token_hint). Throws TOKEN_EXPIRED / INVALID_TOKEN.
   */
  verifyJwt(token: string, opts: { issuer: string; audience?: string | string[]; typ?: string; ignoreExpiration?: boolean }): Promise<JWTPayload>;
}

// azp, nonce and at_hash mark OIDC ID tokens (see authloom/resource), so first-party access tokens never carry them.
// al_rt, al_sid and al_con say which refresh token, session and consent back a token (jwt.checkRevocation), so callers never set them.
const RESERVED = new Set(["iss", "aud", "sub", "iat", "exp", "jti", "nbf", "tid", "amr", "azp", "nonce", "at_hash", "client_id", "al_rt", "al_sid", "al_con"]);

export function generateKeyPairPem(alg: "ES256" | "ES384" | "EdDSA" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" = "ES256"): { privateKeyPem: string; publicKeyPem: string } {
  const opts = { privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } } as const;
  const r = (
    alg === "ES256" || alg === "ES384"
      ? generateKeyPairSync("ec", { namedCurve: alg === "ES256" ? "P-256" : "P-384", ...opts })
      : alg === "EdDSA"
        ? generateKeyPairSync("ed25519", opts)
        : generateKeyPairSync(alg.toLowerCase() as "x448", opts) // cast: @types/node predates ml-dsa
  ) as unknown as { privateKey: string; publicKey: string };
  return { privateKeyPem: r.privateKey, publicKeyPem: r.publicKey };
}

interface SigningEntry {
  kid: string;
  alg: KeyAlg;
  verifyKey: KeyObject;
  publicJwk: JWK;
  verifyUntil?: Date;
}

/**
 * `cnsa2`: default key ids are SHA-384 thumbprints, "migrate" also accepts and publishes the SHA-256 ones. That only ML-DSA-87
 * signs is checked by `resolveCnsa2` when the app starts.
 */
export async function createJwtService(cfg: JwtConfig, now: () => Date, cnsa2: ExistingData | null = null): Promise<JwtService> {
  if ((cfg.alg as string) === "RS256") {
    throw new AuthloomError(
      "CONFIG_ERROR",
      'jwt.alg "RS256" is no longer supported for signing. Put the RSA key in jwt.keys as { alg: "RS256", status: "verify-only" } and sign with a new ES256 or ML-DSA key',
    );
  }
  let alg: Alg = cfg.alg ?? "ES256";
  const ttl = cfg.accessTokenTtlSeconds ?? 900;
  const tolerance = cfg.clockToleranceSeconds ?? 30;
  // RFC 8725 3.10: a small leeway, a few minutes at most.
  if (typeof tolerance !== "number" || !(tolerance >= 0 && tolerance <= 300)) {
    throw new AuthloomError("CONFIG_ERROR", "jwt.clockToleranceSeconds must be a number from 0 to 300");
  }

  let signKey: KeyObject | Uint8Array;
  let kid: string;
  /** kid -> verification key. In single-key mode this has one entry and the header kid is not enforced. */
  const verifyKeys = new Map<string, SigningEntry>();
  let enforceKid = false;
  let fixedVerifyKey: KeyObject | Uint8Array | null = null;

  async function loadAsymmetric(pem: string, explicitKid: string | undefined, alg: KeyAlg) {
    try {
      await importPKCS8(pem, alg); // validates alg/key match
      const priv = createPrivateKey(pem);
      const pub = createPublicKey(priv);
      const jwk = await exportJWK(pub);
      return { priv, entry: { kid: explicitKid ?? (await calculateJwkThumbprint(jwk, cnsa2 ? "sha384" : "sha256")), alg, verifyKey: pub, publicJwk: jwk } as SigningEntry };
    } catch (e) {
      if (e instanceof AuthloomError) throw e;
      if (alg.startsWith("ML-DSA")) {
        try {
          generateKeyPairSync("ml-dsa-44" as "x448");
        } catch {
          throw new AuthloomError("CONFIG_ERROR", `ML-DSA requires Node.js 24.7+ or Bun 1.5+ (${(e as Error).message})`);
        }
      }
      throw new AuthloomError("CONFIG_ERROR", `Invalid private key for ${alg}: ${(e as Error).message}`);
    }
  }

  /**
   * Turning `cnsa2` on or off changes the default kid of a key (SHA-256 or SHA-384 thumbprint), and tokens signed before carry
   * the other one. So the other one is a second name of the same key: with "migrate", and with the mode off for the only alg the
   * mode signs with. "refuse" knows no SHA-256.
   */
  const otherKids = new Map<string, SigningEntry>();
  async function addOtherKid(entry: SigningEntry, explicitKid: string | undefined): Promise<void> {
    if (explicitKid !== undefined || cnsa2 === "refuse" || (cnsa2 === null && entry.alg !== CNSA2_ALG)) return;
    const kid = await calculateJwkThumbprint(entry.publicJwk, cnsa2 ? "sha256" : "sha384");
    otherKids.set(kid, { ...entry, kid });
  }

  if (cfg.keys !== undefined) {
    if (alg === "HS256") throw new AuthloomError("CONFIG_ERROR", "jwt.keys requires an asymmetric alg (ES256, ES384, EdDSA or ML-DSA)");
    if (cfg.privateKeyPem || cfg.kid || cfg.secret) {
      throw new AuthloomError("CONFIG_ERROR", "Use either jwt.keys or jwt.privateKeyPem/kid/secret, not both");
    }
    if (!Array.isArray(cfg.keys) || cfg.keys.length === 0) throw new AuthloomError("CONFIG_ERROR", "jwt.keys must list at least one key");
    let active: { priv: KeyObject; kid: string; alg: KeyAlg } | null = null;
    for (const k of cfg.keys) {
      const status = k.status ?? "active";
      if (status !== "active" && status !== "verify-only") throw new AuthloomError("CONFIG_ERROR", `Invalid jwt.keys status "${String(status)}"`);
      if (typeof k.privateKeyPem !== "string" || !k.privateKeyPem) throw new AuthloomError("CONFIG_ERROR", "Every jwt.keys entry needs privateKeyPem (PKCS#8 PEM)");
      if (k.kid !== undefined && (typeof k.kid !== "string" || !k.kid)) throw new AuthloomError("CONFIG_ERROR", "jwt.keys kid must be a non-empty string");
      const keyAlg: KeyAlg = k.alg ?? (alg as KeyAlg);
      if (!KEY_ALGS.includes(keyAlg)) throw new AuthloomError("CONFIG_ERROR", `Invalid jwt.keys alg "${String(keyAlg)}"`);
      if (keyAlg === "RS256" && status === "active") {
        throw new AuthloomError("CONFIG_ERROR", 'RS256 keys are verify-only: set status "verify-only" and sign with an ES256 or ML-DSA key');
      }
      if (k.verifyUntil !== undefined && status === "active") throw new AuthloomError("CONFIG_ERROR", "jwt.keys verifyUntil is only for verify-only keys");
      const verifyUntil = k.verifyUntil === undefined ? undefined : new Date(k.verifyUntil);
      if (verifyUntil && Number.isNaN(verifyUntil.getTime())) throw new AuthloomError("CONFIG_ERROR", "jwt.keys verifyUntil is not a valid date");
      const { priv, entry } = await loadAsymmetric(k.privateKeyPem, k.kid, keyAlg);
      if (verifyUntil) entry.verifyUntil = verifyUntil;
      if (verifyKeys.has(entry.kid)) throw new AuthloomError("CONFIG_ERROR", `Duplicate jwt.keys kid "${entry.kid}"`);
      verifyKeys.set(entry.kid, entry);
      await addOtherKid(entry, k.kid);
      if (status === "active") {
        if (active) throw new AuthloomError("CONFIG_ERROR", "jwt.keys must have exactly one active key, found more than one");
        active = { priv, kid: entry.kid, alg: keyAlg };
      }
    }
    if (!active) throw new AuthloomError("CONFIG_ERROR", "jwt.keys must have exactly one active key, found none");
    signKey = active.priv;
    kid = active.kid;
    alg = active.alg as Alg;
    enforceKid = true;
  } else if (alg === "HS256") {
    if (!cfg.secret || Buffer.byteLength(cfg.secret) < 32) {
      throw new AuthloomError("CONFIG_ERROR", "HS256 requires jwt.secret of at least 32 bytes");
    }
    signKey = fixedVerifyKey = new TextEncoder().encode(cfg.secret);
    kid = cfg.kid ?? "hs256";
  } else {
    if (!cfg.privateKeyPem) throw new AuthloomError("CONFIG_ERROR", `${alg} requires jwt.privateKeyPem (PKCS#8 PEM)`);
    const { priv, entry } = await loadAsymmetric(cfg.privateKeyPem, cfg.kid, alg as KeyAlg);
    signKey = priv;
    fixedVerifyKey = entry.verifyKey;
    kid = entry.kid;
    verifyKeys.set(kid, entry);
    await addOtherKid(entry, cfg.kid);
  }

  const isRetired = (e: SigningEntry) => e.verifyUntil !== undefined && now().getTime() >= e.verifyUntil.getTime();

  /** jose key resolver: by header `kid` in rotation mode (unknown or missing kid fails closed), else the one key. */
  const resolveKey = async (header: { kid?: string; alg?: string }): Promise<KeyObject | Uint8Array> => {
    if (!enforceKid) return fixedVerifyKey!;
    const entry = typeof header.kid === "string" ? (verifyKeys.get(header.kid) ?? otherKids.get(header.kid)) : undefined;
    if (!entry) throw new AuthloomError("INVALID_TOKEN", "Unknown signing key");
    if (header.alg !== entry.alg) throw new AuthloomError("INVALID_TOKEN", "Token alg does not match key");
    if (isRetired(entry)) throw new AuthloomError("INVALID_TOKEN", "Signing key retired");
    return entry.verifyKey;
  };
  const algorithms = [...new Set<string>([alg, ...[...verifyKeys.values()].map((e) => e.alg)])];

  return {
    alg,
    async signJwt(claims, o) {
      const iat = Math.floor(now().getTime() / 1000);
      const jwt = new SignJWT({ ...claims })
        .setProtectedHeader({ alg, kid, typ: o.typ ?? "JWT" })
        .setIssuer(o.issuer)
        .setAudience(o.audience)
        .setIssuedAt(iat)
        .setExpirationTime(iat + o.expiresInSeconds)
        .setJti(generateId());
      if (o.subject) jwt.setSubject(o.subject);
      return jwt.sign(signKey);
    },
    async verifyJwt(token, o) {
      let payload: JWTPayload;
      const at = now();
      try {
        ({ payload } = await jwtVerify(token, resolveKey, {
          issuer: o.issuer,
          ...(o.audience !== undefined ? { audience: o.audience } : {}),
          ...(o.typ ? { typ: o.typ } : {}),
          algorithms,
          clockTolerance: tolerance,
          currentDate: at,
        }));
      } catch (e) {
        // jose checks `exp` last, after the signature and every other claim (nbf included) passed.
        if (o.ignoreExpiration && e instanceof errors.JWTExpired && e.claim === "exp") payload = e.payload;
        else if (e instanceof errors.JWTExpired) throw new AuthloomError("TOKEN_EXPIRED", "Token expired");
        else throw new AuthloomError("INVALID_TOKEN", "Invalid token");
      }
      if (typeof payload.iat === "number" && payload.iat > at.getTime() / 1000 + tolerance) throw new AuthloomError("INVALID_TOKEN", "Invalid token");
      return payload;
    },
    async sign(sub, extraClaims = {}, opts = {}) {
      const claims: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(extraClaims)) if (!RESERVED.has(k)) claims[k] = v;
      if (opts.tid !== undefined) claims.tid = opts.tid;
      if (opts.amr !== undefined) claims.amr = opts.amr;
      if (opts.refreshTokenHash !== undefined) claims.al_rt = opts.refreshTokenHash;
      const iat = Math.floor(now().getTime() / 1000);
      const token = await new SignJWT(claims)
        .setProtectedHeader({ alg, kid, typ: "JWT" })
        .setIssuer(opts.issuer ?? cfg.issuer)
        .setAudience(cfg.audience)
        .setSubject(sub)
        .setIssuedAt(iat)
        .setExpirationTime(iat + ttl)
        .setJti(generateId())
        .sign(signKey);
      return { token, expiresIn: ttl };
    },
    async verify(token, opts) {
      try {
        const { payload } = await jwtVerify(token, resolveKey, {
          issuer: opts?.issuer ?? cfg.issuer,
          audience: opts?.audience ?? cfg.audience,
          algorithms,
          typ: "JWT",
          clockTolerance: tolerance,
          currentDate: now(),
        });
        if (!payload.sub || !payload.jti || payload.exp === undefined || payload.iat === undefined) {
          throw new AuthloomError("INVALID_TOKEN", "Missing required claims");
        }
        // ID tokens (azp/nonce/at_hash) and OAuth-provider access tokens (client_id; also typ at+jwt) are never first-party access tokens.
        if ("azp" in payload || "nonce" in payload || "at_hash" in payload || "client_id" in payload) throw new AuthloomError("INVALID_TOKEN", "Invalid access token");
        return payload as unknown as AccessTokenClaims;
      } catch (e) {
        if (e instanceof AuthloomError) throw e;
        if (e instanceof errors.JWTExpired) throw new AuthloomError("TOKEN_EXPIRED", "Access token expired");
        throw new AuthloomError("INVALID_TOKEN", "Invalid access token");
      }
    },
    async getJwks() {
      // With the mode off the JWKS stays as it was: only "migrate" publishes the second names.
      const extra = cnsa2 ? [...otherKids.values()].filter((e) => !verifyKeys.has(e.kid)) : [];
      return { keys: [...verifyKeys.values(), ...extra].filter((e) => !isRetired(e)).map((e) => ({ ...e.publicJwk, kid: e.kid, alg: e.alg, use: "sig" })) };
    },
  };
}
