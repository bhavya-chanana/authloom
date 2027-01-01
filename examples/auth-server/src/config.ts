import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { generateKeyPairPem } from "authloom";
import { mailConfig, type MailConfig } from "./outbox.js";

export interface Config {
  /** Public origin of this server. It is the OIDC issuer, so it must be exactly what clients and browsers use. */
  issuer: string;
  port: number;
  /** A sqlite file path, or "memory". Ignored when `databaseUrl` is set. */
  database: string;
  /** postgres:// URL (DATABASE_URL). Add sslmode=require (or verify-full) for TLS. Takes precedence over `database`. */
  databaseUrl: string | null;
  /** redis:// or rediss:// URL (REDIS_URL): a shared rate limiter for several instances. null keeps the in-memory limiter. */
  redisUrl: string | null;
  /** Audience of access tokens: the identifier your APIs check with authloom/resource. */
  audience: string;
  /** Shown on the pages. */
  company: string;
  secret: string;
  privateKeyPem: string;
  /** Signing algorithm (JWT_ALG). ML-DSA (post-quantum) needs Node.js 24.7+; the image ships Node 24. */
  jwtAlg: JwtAlg;
  /**
   * What to do with TOTP secrets that authloom 0.8.0 stored unbound (MFA_UNBOUND_SECRETS): "reject" (default), or "accept"
   * until `node dist/server.js bind-totp-secrets` has nothing left to bind or report.
   */
  mfaUnboundSecrets: "accept" | "reject";
  /** Cookies are Secure (and __Host- prefixed) whenever the issuer is https. */
  secureCookies: boolean;
  /** Passed to express "trust proxy" when set (e.g. "1" behind one reverse proxy). */
  trustProxy: string | undefined;
  /** jwt.checkRevocation, off with CHECK_REVOCATION=0: userinfo and introspection refuse a token as soon as what it came from is revoked. */
  checkRevocation: boolean;
  /**
   * REVOKE_ON_SIGN_OUT=1: the provider's revokeOnSignOut. Signing in again signs the earlier session out (finishSignIn), so
   * an app that asks for prompt=login then ends the refresh tokens other apps got from that session.
   */
  revokeOnSignOut: boolean;
  /**
   * How invitation and verification emails are sent: SMTP_URL (any SMTP server, Amazon SES included) or RESEND_API_KEY,
   * from MAIL_FROM. null falls back to the outbox below, which is refused when NODE_ENV=production.
   */
  mail: MailConfig | null;
  /**
   * Development fallback when `mail` is null: one JSON file per message here. null for an in-memory or Postgres
   * database, where messages are only logged (without the link).
   */
  outboxDir: string | null;
  /** Development and tests only: a JSON file of TXT records that replaces DNS when an admin verifies a domain. Refused in production. */
  devDnsFile: string | null;
}

const JWT_ALGS = ["ES256", "ES384", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
type JwtAlg = (typeof JWT_ALGS)[number];

/** The seed creates accounts with fixed passwords: refuse production and any Postgres unless SEED_DEMO=1. */
export function assertSeedAllowed(env: NodeJS.ProcessEnv = process.env): void {
  if (env.NODE_ENV === "production") throw new Error("The seed script creates demo accounts with fixed passwords and must not run when NODE_ENV=production");
  if (env.DATABASE_URL && env.SEED_DEMO !== "1") throw new Error("DATABASE_URL is set: set SEED_DEMO=1 to confirm demo accounts may be created in that database");
}

/** The tenant authloom calls the default one: the B2C accounts at the root of this server. Organizations live under /t/<id>. */
export const DEFAULT_TENANT = "default";

/** Scopes this server offers on top of the OIDC ones. "projects:*" belong to the B2B sample (examples/b2b-express). */
export const EXTRA_SCOPES = ["orders:read", "projects:read", "projects:write"];

/** An on/off variable: 1 or 0; empty or unset is `byDefault`. Anything else stops startup, so "true" is not silently off. */
function flag(env: NodeJS.ProcessEnv, name: string, byDefault: "0" | "1"): boolean {
  const v = env[name] || byDefault;
  if (v !== "0" && v !== "1") throw new Error(`${name} must be 1 or 0`);
  return v === "1";
}

/** Reads a dev secret from `dir`, creating it on first use. */
function persisted(dir: string, file: string, create: () => string, memory: boolean): string {
  if (memory) return create();
  const path = resolve(dir, file);
  if (existsSync(path)) return readFileSync(path, "utf8").trim();
  mkdirSync(dir, { recursive: true });
  const value = create();
  writeFileSync(path, value + "\n", { mode: 0o600 });
  chmodSync(path, 0o600);
  return value;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const issuer = (env.ISSUER ?? "http://localhost:4000").replace(/\/+$/, "");
  const url = new URL(issuer);
  if (url.pathname !== "/") throw new Error("ISSUER must be an origin without a path, e.g. https://auth.example.com");
  const production = env.NODE_ENV === "production";
  if (production && url.protocol !== "https:") throw new Error("ISSUER must be https:// when NODE_ENV=production");
  const jwtAlg = (env.JWT_ALG ?? "ES256") as JwtAlg;
  if (!JWT_ALGS.includes(jwtAlg)) throw new Error(`JWT_ALG must be one of ${JWT_ALGS.join(", ")}`);
  const mfaUnboundSecrets = env.MFA_UNBOUND_SECRETS ?? "reject";
  if (mfaUnboundSecrets !== "accept" && mfaUnboundSecrets !== "reject") throw new Error("MFA_UNBOUND_SECRETS must be accept or reject");
  const database = env.DATABASE ?? "./data/auth.db";
  const databaseUrl = env.DATABASE_URL || null;
  if (databaseUrl && !/^postgres(ql)?:\/\//.test(databaseUrl)) throw new Error("DATABASE_URL must be a postgres:// URL");
  const memory = database === "memory" && !databaseUrl;
  const dataDir = resolve(env.DATA_DIR ?? (memory || databaseUrl ? "./data" : dirname(database)));

  let secret = env.AUTHLOOM_SECRET;
  let privateKeyPem = env.AUTHLOOM_PRIVATE_KEY?.replace(/\\n/g, "\n");
  if (production && (!secret || !privateKeyPem)) {
    throw new Error("AUTHLOOM_SECRET and AUTHLOOM_PRIVATE_KEY are required when NODE_ENV=production");
  }
  if (!secret || !privateKeyPem) {
    console.warn(
      `[auth-server] WARNING: AUTHLOOM_SECRET / AUTHLOOM_PRIVATE_KEY not set, so a dev secret and signing key are ${memory ? "generated in memory" : `kept in ${dataDir}`}. ` +
        "Do not use them in production: pass both (see README).",
    );
  }
  secret ??= persisted(dataDir, "dev-secret", () => randomBytes(48).toString("base64url"), memory);
  privateKeyPem ??= persisted(dataDir, "dev-signing-key.pem", () => generateKeyPairPem(jwtAlg).privateKeyPem, memory);

  const devDnsFile = env.DEV_DNS_FILE ? resolve(env.DEV_DNS_FILE) : null;
  if (production && devDnsFile) throw new Error("DEV_DNS_FILE replaces DNS domain verification and must not be set when NODE_ENV=production");

  return {
    issuer,
    mail: mailConfig(env, production),
    outboxDir: env.OUTBOX_DIR ? resolve(env.OUTBOX_DIR) : memory || databaseUrl ? null : resolve(dataDir, "outbox"),
    devDnsFile,
    port: Number(env.PORT ?? (url.port || 4000)),
    database,
    databaseUrl,
    redisUrl: env.REDIS_URL || null,
    audience: env.AUDIENCE ?? "sample-api",
    company: env.COMPANY_NAME ?? "Acme Accounts",
    secret,
    privateKeyPem,
    jwtAlg,
    mfaUnboundSecrets,
    secureCookies: url.protocol === "https:",
    trustProxy: env.TRUST_PROXY,
    checkRevocation: flag(env, "CHECK_REVOCATION", "1"),
    revokeOnSignOut: flag(env, "REVOKE_ON_SIGN_OUT", "0"),
  };
}
