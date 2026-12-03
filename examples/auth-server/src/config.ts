import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { generateKeyPairPem } from "authloom";

export interface Config {
  /** Public origin of this server. It is the OIDC issuer, so it must be exactly what clients and browsers use. */
  issuer: string;
  port: number;
  /** A sqlite file path, or "memory". */
  database: string;
  /** Audience of access tokens: the identifier your APIs check with authloom/resource. */
  audience: string;
  /** Shown on the pages. */
  company: string;
  secret: string;
  privateKeyPem: string;
  /** Cookies are Secure (and __Host- prefixed) whenever the issuer is https. */
  secureCookies: boolean;
  /** Passed to express "trust proxy" when set (e.g. "1" behind one reverse proxy). */
  trustProxy: string | undefined;
}

/** Scopes this server offers on top of the OIDC ones. */
export const EXTRA_SCOPES = ["orders:read"];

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
  const database = env.DATABASE ?? "./data/auth.db";
  const memory = database === "memory";
  const dataDir = resolve(env.DATA_DIR ?? (memory ? "./data" : dirname(database)));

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
  privateKeyPem ??= persisted(dataDir, "dev-signing-key.pem", () => generateKeyPairPem("ES256").privateKeyPem, memory);

  return {
    issuer,
    port: Number(env.PORT ?? (url.port || 4000)),
    database,
    audience: env.AUDIENCE ?? "sample-api",
    company: env.COMPANY_NAME ?? "Acme Accounts",
    secret,
    privateKeyPem,
    secureCookies: url.protocol === "https:",
    trustProxy: env.TRUST_PROXY,
  };
}
