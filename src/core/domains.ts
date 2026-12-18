/** Verified domains (DNS TXT proof) and email-domain discovery. */
import { AdapterConflictError } from "../adapter.js";
import type { Discovery, Domains } from "../config.js";
import { AuthloomError } from "../errors.js";
import type { RequestContext, TenantDomain } from "../types.js";
import type { AuthloomInternals } from "./context.js";
import { timingSafeEqualStr } from "./crypto.js";
import { isValidEmail, normalizeEmail } from "./email.js";
import { emailDomain, normalizeDomain, PUBLIC_EMAIL_DOMAINS } from "./org.js";

const RECORD_PREFIX = "_authloom.";
const VALUE_PREFIX = "authloom-verification=";

const txtRecord = (d: TenantDomain) => ({ name: `${RECORD_PREFIX}${d.domain}`, value: `${VALUE_PREFIX}${d.verificationToken}` });
const notFound = (): AuthloomError => new AuthloomError("DOMAIN_NOT_FOUND", "Domain not found");

export function createDomains(internals: AuthloomInternals, tenantId: string): Domains {
  const { adapter, config, now, crypto } = internals;

  /** The resolver is injectable; the default loads node:dns lazily so importing core never pulls it in. */
  async function resolveTxt(name: string): Promise<string[][]> {
    if (config.dns) return config.dns.resolveTxt(name);
    const dns = await import("node:dns/promises");
    return dns.resolveTxt(name);
  }

  /** "match", "miss" (the DNS answer definitively lacks the record) or "error" (could not tell). Verifying treats both as "no". */
  async function proves(d: TenantDomain): Promise<"match" | "miss" | "error"> {
    let records: unknown;
    try {
      records = await resolveTxt(`${RECORD_PREFIX}${d.domain}`);
    } catch (e) {
      const c = (e as { code?: unknown } | null)?.code;
      return c === "ENOTFOUND" || c === "ENODATA" ? "miss" : "error";
    }
    if (!Array.isArray(records)) return "error";
    const expected = txtRecord(d).value;
    let found = false;
    for (const rec of records) {
      // A TXT record arrives as chunks of at most 255 bytes that join into one value.
      const value = Array.isArray(rec) && rec.every((c) => typeof c === "string") ? (rec as string[]).join("").trim() : null;
      if (value !== null && timingSafeEqualStr(value, expected)) found = true; // no early exit: same work whichever record matches
    }
    return found ? "match" : "miss";
  }

  async function own(id: string): Promise<TenantDomain | null> {
    if (typeof id !== "string" || !id) return null;
    const d = await adapter.getTenantDomain(id);
    return d && d.tenantId === tenantId ? d : null;
  }

  return {
    async add(input) {
      const domain = normalizeDomain(input);
      if (!domain) throw new AuthloomError("INVALID_REQUEST", "Invalid domain");
      if (PUBLIC_EMAIL_DOMAINS.has(domain)) throw new AuthloomError("INVALID_REQUEST", "Public email provider domains cannot be claimed");
      const existing = await adapter.getTenantDomainByName(tenantId, domain);
      if (existing) return { domain: existing, txtRecord: txtRecord(existing) };
      const t = now();
      try {
        const created = await adapter.createTenantDomain({
          id: crypto.generateId(t.getTime()),
          tenantId,
          domain,
          verificationToken: crypto.randomToken(24),
          verifiedAt: null,
          createdAt: t,
        });
        return { domain: created, txtRecord: txtRecord(created) };
      } catch (e) {
        if (!(e instanceof AdapterConflictError)) throw e;
        const raced = await adapter.getTenantDomainByName(tenantId, domain); // claimed concurrently by this tenant
        if (!raced) throw e;
        return { domain: raced, txtRecord: txtRecord(raced) };
      }
    },

    async verify(id) {
      const d = await own(id);
      if (!d) throw notFound();
      if (d.verifiedAt) return { verified: true, domain: d };
      // Skip the DNS lookup when someone else already holds the domain.
      if (await adapter.getVerifiedTenantDomain(d.domain)) throw new AuthloomError("DOMAIN_TAKEN", "Domain is already verified by another tenant");
      if ((await proves(d)) !== "match") return { verified: false, domain: d };
      try {
        const marked = await adapter.markTenantDomainVerified(d.id, now());
        if (!marked) throw notFound();
        return { verified: true, domain: marked };
      } catch (e) {
        // Two tenants proved the same domain at once: the database lets exactly one win.
        if (e instanceof AdapterConflictError) throw new AuthloomError("DOMAIN_TAKEN", "Domain is already verified by another tenant");
        throw e;
      }
    },

    async recheck(id) {
      const d = await own(id);
      if (!d) throw notFound();
      if (!d.verifiedAt) return this.verify(id);
      const r = await proves(d);
      if (r === "miss") {
        await adapter.deleteTenantDomain(d.id);
        return { verified: false, domain: null };
      }
      return { verified: true, domain: d };
    },

    list: () => adapter.listTenantDomains(tenantId),

    async remove(id) {
      const d = await own(id);
      if (d) await adapter.deleteTenantDomain(d.id);
    },
  };
}

/** `auth.discover(email)`: the tenant that verified the email's domain, if any. */
export function createDiscover(internals: AuthloomInternals): (email: string, ctx?: RequestContext) => Promise<Discovery | null> {
  return async (email, ctx) => {
    await internals.rateLimit("discover", [ctx?.ip ? `discover:ip:${ctx.ip}` : null], internals.defaultTenantId);
    if (typeof email !== "string") return null;
    const normalized = normalizeEmail(email);
    if (!isValidEmail(normalized)) return null;
    const claim = await internals.adapter.getVerifiedTenantDomain(emailDomain(normalized));
    if (!claim) return null;
    const connection = (await internals.adapter.listSsoConnections(claim.tenantId)).find((c) => c.enabled);
    return { tenantId: claim.tenantId, ssoConnectionId: connection?.id ?? null };
  };
}
