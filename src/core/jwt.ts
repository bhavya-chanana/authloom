import { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from "node:crypto";
import { calculateJwkThumbprint, exportJWK, importPKCS8, jwtVerify, SignJWT, errors, type JWK, type JWTPayload } from "jose";
import type { AccessTokenClaims, JwtConfig } from "../config.js";
import type { AuthMethod } from "../types.js";
import { AuthloomError } from "../errors.js";
import { generateId } from "./crypto.js";

type Alg = NonNullable<JwtConfig["alg"]>;

export interface JwtService {
  /** `opts.issuer` overrides the configured issuer (per-tenant issuers); `tid` and `amr` become claims. */
  sign(
    sub: string,
    extraClaims?: Record<string, unknown>,
    opts?: { issuer?: string; tid?: string; amr?: AuthMethod[] },
  ): Promise<{ token: string; expiresIn: number }>;
  verify(token: string, opts?: { audience?: string | string[]; issuer?: string }): Promise<AccessTokenClaims>;
  getJwks(): Promise<{ keys: Record<string, unknown>[] }>;
  /** Signing algorithm in use. */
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

const RESERVED = new Set(["iss", "aud", "sub", "iat", "exp", "jti", "nbf", "tid", "amr"]);

export function generateKeyPairPem(alg: "ES256" | "EdDSA" | "RS256" = "ES256"): { privateKeyPem: string; publicKeyPem: string } {
  const opts = { privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } } as const;
  const r = (
    alg === "ES256"
      ? generateKeyPairSync("ec", { namedCurve: "P-256", ...opts })
      : alg === "EdDSA"
        ? generateKeyPairSync("ed25519", opts)
        : generateKeyPairSync("rsa", { modulusLength: 2048, ...opts })
  ) as unknown as { privateKey: string; publicKey: string };
  return { privateKeyPem: r.privateKey, publicKeyPem: r.publicKey };
}

export async function createJwtService(cfg: JwtConfig, now: () => Date): Promise<JwtService> {
  const alg: Alg = cfg.alg ?? "ES256";
  const ttl = cfg.accessTokenTtlSeconds ?? 900;
  const tolerance = cfg.clockToleranceSeconds ?? 30;

  let signKey: KeyObject | Uint8Array;
  let verifyKey: KeyObject | Uint8Array;
  let publicJwk: JWK | null = null;
  let kid: string;

  if (alg === "HS256") {
    if (!cfg.secret || Buffer.byteLength(cfg.secret) < 32) {
      throw new AuthloomError("CONFIG_ERROR", "HS256 requires jwt.secret of at least 32 bytes");
    }
    signKey = verifyKey = new TextEncoder().encode(cfg.secret);
    kid = cfg.kid ?? "hs256";
  } else {
    if (!cfg.privateKeyPem) throw new AuthloomError("CONFIG_ERROR", `${alg} requires jwt.privateKeyPem (PKCS#8 PEM)`);
    try {
      await importPKCS8(cfg.privateKeyPem, alg); // validates alg/key match
      const priv = createPrivateKey(cfg.privateKeyPem);
      signKey = priv;
      verifyKey = createPublicKey(priv);
      publicJwk = await exportJWK(verifyKey);
    } catch (e) {
      if (e instanceof AuthloomError) throw e;
      throw new AuthloomError("CONFIG_ERROR", `Invalid private key for ${alg}: ${(e as Error).message}`);
    }
    kid = cfg.kid ?? (await calculateJwkThumbprint(publicJwk));
  }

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
      try {
        const { payload } = await jwtVerify(token, verifyKey, {
          issuer: o.issuer,
          ...(o.audience !== undefined ? { audience: o.audience } : {}),
          ...(o.typ ? { typ: o.typ } : {}),
          algorithms: [alg],
          clockTolerance: o.ignoreExpiration ? 10 * 365 * 86_400 : tolerance,
          currentDate: now(),
        });
        return payload;
      } catch (e) {
        if (e instanceof errors.JWTExpired) throw new AuthloomError("TOKEN_EXPIRED", "Token expired");
        throw new AuthloomError("INVALID_TOKEN", "Invalid token");
      }
    },
    async sign(sub, extraClaims = {}, opts = {}) {
      const claims: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(extraClaims)) if (!RESERVED.has(k)) claims[k] = v;
      if (opts.tid !== undefined) claims.tid = opts.tid;
      if (opts.amr !== undefined) claims.amr = opts.amr;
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
        const { payload } = await jwtVerify(token, verifyKey, {
          issuer: opts?.issuer ?? cfg.issuer,
          audience: opts?.audience ?? cfg.audience,
          algorithms: [alg],
          clockTolerance: tolerance,
          currentDate: now(),
        });
        if (!payload.sub || !payload.jti || payload.exp === undefined || payload.iat === undefined) {
          throw new AuthloomError("INVALID_TOKEN", "Missing required claims");
        }
        return payload as unknown as AccessTokenClaims;
      } catch (e) {
        if (e instanceof AuthloomError) throw e;
        if (e instanceof errors.JWTExpired) throw new AuthloomError("TOKEN_EXPIRED", "Access token expired");
        throw new AuthloomError("INVALID_TOKEN", "Invalid access token");
      }
    },
    async getJwks() {
      if (!publicJwk) return { keys: [] };
      return { keys: [{ ...publicJwk, kid, alg, use: "sig" }] };
    },
  };
}
