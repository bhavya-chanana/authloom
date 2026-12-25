import { mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { createAuthloom } from "authloom";
import pg from "pg";
import { Redis } from "ioredis";
import type { Authloom, AuthloomConfig, DatabaseAdapter, Json } from "authloom";
import { memoryAdapter } from "authloom/adapters/memory";
import { postgresAdapter } from "authloom/adapters/postgres";
import { sqliteAdapter } from "authloom/adapters/sqlite";
import { createProvider } from "authloom/provider";
import { DEFAULT_TENANT, EXTRA_SCOPES, type Config } from "./config.js";
import { createOutbox, resendSender } from "./outbox.js";
import { smtpSender } from "./smtp.js";
import { redisRateLimiter } from "./rate-limit.js";

/** URL prefix of a tenant's pages and endpoints: "" for the default tenant (B2C), "/t/<id>" for an organization. */
export const basePath = (tenantId: string): string => (tenantId === DEFAULT_TENANT ? "" : `/t/${encodeURIComponent(tenantId)}`);

/** Development only: TXT records from a JSON file ({ "_authloom.acme.com": ["authloom-verification=..."] }) in place of DNS. */
function fileDns(path: string): NonNullable<AuthloomConfig["dns"]> {
  return {
    async resolveTxt(name) {
      try {
        const records = (JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>)[name];
        return Array.isArray(records) ? records.filter((r): r is string => typeof r === "string").map((r) => [r]) : [];
      } catch {
        return [];
      }
    },
  };
}

export interface ServiceOverrides {
  /** Replaces the default mail hooks (the seed script captures invitation tokens this way). */
  hooks?: AuthloomConfig["hooks"];
  /** Replaces the DNS resolver (the seed script proves its demo domains this way). */
  dns?: AuthloomConfig["dns"];
}

/** The authloom instance and the OIDC provider on top of it. Shared by the server and the seed script. */
export async function createServices(config: Config, overrides: ServiceOverrides = {}) {
  let adapter: DatabaseAdapter;
  if (config.databaseUrl) {
    const pool = new pg.Pool({ connectionString: config.databaseUrl });
    // An idle connection dropped by the server (restart, failover) emits "error"; unhandled it would crash the process.
    pool.on("error", (err) => console.error("[auth-server] postgres connection error:", err.message));
    adapter = postgresAdapter({ pool });
  } else if (config.database === "memory") {
    adapter = memoryAdapter();
  } else {
    mkdirSync(dirname(config.database), { recursive: true });
    // Loaded only when used: Node 20 has no node:sqlite, and Postgres and in-memory setups do not need it.
    const { DatabaseSync } = await import("node:sqlite");
    adapter = sqliteAdapter({ database: new DatabaseSync(config.database) });
  }
  await adapter.migrate?.();

  const dns = overrides.dns ?? (config.devDnsFile ? fileDns(config.devDnsFile) : undefined);
  const { mail } = config;
  const outbox =
    mail?.transport === "smtp" ? smtpSender(mail.url, mail.from) : mail?.transport === "resend" ? resendSender(mail.apiKey, mail.from) : createOutbox(config.outboxDir);
  const link = (tenantId: string, path: string, token: string) => `${config.issuer}${basePath(tenantId)}${path}?${new URLSearchParams({ token })}`;
  const orgName = async (tenantId: string) => (await auth.tenants.get(tenantId))?.name ?? tenantId;

  const redis = config.redisUrl ? new Redis(config.redisUrl) : null;
  const auth: Authloom = createAuthloom({
    adapter,
    ...(redis ? { rateLimit: { limiter: redisRateLimiter(redis) } } : {}),
    secret: config.secret,
    jwt: { issuer: config.issuer, audience: config.audience, privateKeyPem: config.privateKeyPem, alg: config.jwtAlg, checkRevocation: config.checkRevocation },
    // Local development may use an http:// identity provider (the issuer itself is http then); production never does.
    sso: { allowInsecureRequests: config.issuer.startsWith("http://"), allowPrivateNetwork: config.issuer.startsWith("http://") },
    ...(dns ? { dns } : {}),
    hooks: overrides.hooks ?? {
      // The user only sees a wrong code.
      onEvent: (e) => {
        if (e.type !== "mfa.factor_refused") return;
        const why = e.reason === "unbound"
          ? "right after an upgrade from 0.8.0, bind its secrets (examples/README.md); at any other time treat it as tampering: remove the factor, do not bind it"
          : "no configured key opens its secret, or it was copied from another account";
        console.warn(`[auth-server] MFA factor ${e.factorId} refused (${e.reason}): ${why}`);
      },
      sendInvitation: async ({ tenantId, invitation, token }) => {
        await outbox.send({
          kind: "invitation",
          tenantId,
          to: invitation.email,
          subject: `You are invited to join ${await orgName(tenantId)}`,
          link: link(tenantId, "/invitations/accept", token),
        });
      },
      // Every tenant: an unconfirmed address cannot turn on two-step verification.
      sendVerificationEmail: async ({ tenantId, user, token }) => {
        await outbox.send({ kind: "verification", tenantId, to: user.email, subject: "Confirm your email address", link: link(tenantId, "/verify-email", token) });
      },
      // Also how someone whose unconfirmed account was reset by accepting an invitation gets a password.
      // Organizations only: the B2C tenant has no password-reset pages in this sample.
      sendPasswordResetEmail: async ({ tenantId, user, token }) => {
        if (tenantId === DEFAULT_TENANT) return;
        await outbox.send({ kind: "password-reset", tenantId, to: user.email, subject: "Set a new password", link: link(tenantId, "/reset-password", token) });
      },
    },
    // The reset hook would switch the default to "reset" (wrong guesses lock the account until a reset): keep plain rate limits.
    signIn: { onMaxAttempts: "none" },
    mfa: { unboundSecrets: config.mfaUnboundSecrets },
  });

  const provider = createProvider(auth, {
    extraScopes: EXTRA_SCOPES,
    revokeOnSignOut: config.revokeOnSignOut,
    // authorize() sends the browser here when nobody is signed in (or the client asked for a fresh login).
    // After sign-in, our page sends it back to `returnTo` and the flow resumes. Each tenant has its own pages.
    loginUrl: ({ tenantId, returnTo, loginHint }) => {
      const q = new URLSearchParams({ returnTo });
      if (loginHint) q.set("login_hint", loginHint);
      return `${basePath(tenantId)}/sign-in?${q}`;
    },
    // ...and here when the user has not yet approved the scopes a third-party client asked for.
    consentUrl: ({ tenantId, consentToken }) => `${basePath(tenantId)}/consent?${new URLSearchParams({ token: consentToken })}`,
    // The access token carries no roles (authloom puts none in it), so apps read them from the ID token and userinfo.
    extraClaims: async ({ tenantId, userId }): Promise<Record<string, Json>> => {
      if (tenantId === DEFAULT_TENANT) return {};
      return { roles: await auth.tenant(tenantId).rbac.getUserRoles(userId) };
    },
  });

  return { auth, provider, close: async () => void (await Promise.all([adapter.close?.(), redis?.quit()])) };
}

export type Services = Awaited<ReturnType<typeof createServices>>;
