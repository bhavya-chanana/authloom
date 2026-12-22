import { createCipheriv, createHmac, hkdfSync, randomBytes } from "node:crypto";
import pg from "pg";
import { describe, expect, it } from "vitest";
import type { DatabaseAdapter } from "../../src/adapter.js";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { postgresAdapter } from "../../src/adapters/postgres/index.js";
import { sqliteAdapter } from "../../src/adapters/sqlite/index.js";
import { createSecretBox } from "../../src/core/secret-box.js";
import { base32Decode, base32Encode, generateTotpSecret, hotp, totpStep } from "../../src/core/totp.js";
import { createAuthloom, localKms } from "../../src/index.js";
import type { AuthloomConfig, AuthloomEvent } from "../../src/index.js";
import { code } from "./helpers.js";

const S1 = "k".repeat(40);
const S2 = "r".repeat(40);
const T0 = Date.UTC(2026, 0, 1);

/** A `v2.` (or `v1.`) TOTP value as 0.8.0 and earlier wrote it: unsalted HKDF, no AAD. */
function legacy(plain: string, v: "v1" | "v2" = "v2", secret = S1): string {
  const key = Buffer.from(hkdfSync("sha256", secret, Buffer.alloc(0), "authloom:totp:v1", 32));
  const ref = createHmac("sha256", key).update("authloom:keyid").digest().subarray(0, 8).toString("base64url");
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  return [v, ...(v === "v2" ? [ref] : []), iv.toString("base64url"), ct.toString("base64url"), c.getAuthTag().toString("base64url")].join(".");
}

const newSecret = () => base32Encode(generateTotpSecret());

function world(adapter: DatabaseAdapter = memoryAdapter(), base: Partial<AuthloomConfig> = { secret: S1 }) {
  let t = T0;
  let n = 0;
  const events: AuthloomEvent[] = [];
  /** An instance over the same database and clock. */
  const instance = (over: Partial<AuthloomConfig> = {}) =>
    createAuthloom({ adapter, now: () => new Date(t), rateLimit: { limiter: false }, hooks: { onEvent: (e) => void events.push(e) }, ...base, ...over });
  const auth = instance();
  async function addUser(id = `u${String(++n).padStart(4, "0")}`, tenantId = "default") {
    if (!(await adapter.getTenant(tenantId))) await (tenantId === "default" ? auth.tenants.list() : auth.tenants.create({ id: tenantId, name: tenantId }));
    const at = new Date(t);
    await adapter.createUser({
      id, tenantId, email: `${id}@x.co`, emailVerifiedAt: at, passwordHash: null, name: null, image: null, metadata: {}, mfaEnabled: true,
      failedSignIns: 0, signInLockedAt: null, disabledAt: null, externalId: null, createdAt: at, updatedAt: at,
    });
    return id;
  }
  async function addFactor(userId: string, secret: string, id = `f-${userId}`, confirmed = true) {
    const at = new Date(t);
    await adapter.createMfaFactor({ id, userId, type: "totp", secret, label: null, confirmedAt: confirmed ? at : null, lastUsedStep: null, createdAt: at });
    return id;
  }
  const stored = async (id: string) => (await adapter.getMfaFactor(id))!.secret;
  const codeFor = (b32: string) => hotp(base32Decode(b32), totpStep(new Date(t)));
  return { adapter, instance, auth, events, addUser, addFactor, stored, codeFor, tick: () => (t += 31_000) };
}

const sqliteModule = await import("node:sqlite").catch(() => null);
const url = process.env.DATABASE_URL;

const backends: Array<[string, boolean, () => Promise<{ adapter: DatabaseAdapter; cleanup: () => Promise<unknown> }>]> = [
  ["memory", true, async () => ({ adapter: memoryAdapter(), cleanup: async () => undefined })],
  ["sqlite", !!sqliteModule, async () => {
    const adapter = sqliteAdapter({ database: new sqliteModule!.DatabaseSync(":memory:") });
    await adapter.migrate!();
    return { adapter, cleanup: async () => adapter.close!() };
  }],
  ["postgres", !!url, async () => {
    const pool = new pg.Pool({ connectionString: url, max: 5 });
    const schema = `al_test_${randomBytes(6).toString("hex")}`;
    const adapter = postgresAdapter({ pool, schema });
    await adapter.migrate!();
    return { adapter, cleanup: async () => { await pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); await pool.end(); } };
  }],
];

for (const [name, available, open] of backends) {
  (available ? describe : describe.skip)(`bindTotpSecrets (${name})`, () => {
    const run = (fn: (w: ReturnType<typeof world>) => Promise<void>) => async () => {
      const { adapter, cleanup } = await open();
      try {
        await fn(world(adapter));
      } finally {
        await cleanup();
      }
    };

    it("binds every unbound secret in every tenant and page, once, and its owner's codes then work with \"reject\"", run(async (w) => {
      const all: Array<{ tenant: string; user: string; factor: string; b32: string }> = [];
      for (let i = 0; i < 205; i++) await w.addUser(); // more than one page of listUsers
      const users = await w.adapter.listUsers("default", { limit: 1000 });
      for (const u of [users[0]!, users[199]!, users[200]!, users[204]!]) {
        const b32 = newSecret();
        all.push({ tenant: "default", user: u.id, factor: await w.addFactor(u.id, legacy(b32)), b32 });
      }
      for (const tenant of ["acme", "globex"]) {
        const b32 = newSecret();
        const user = await w.addUser(`${tenant}-user`, tenant);
        all.push({ tenant, user, factor: await w.addFactor(user, legacy(b32, "v1")), b32 });
      }
      const pending = await w.addFactor(users[3]!.id, legacy(newSecret()), "f-pending", false);
      const reject = w.instance({ mfa: { unboundSecrets: "reject" } });
      expect(await reject.mfa.verifyCode(users[204]!.id, w.codeFor(all[3]!.b32))).toBe(false);

      expect(await w.auth.bindTotpSecrets()).toEqual({ checked: 7, bound: 7, duplicates: [], unreadable: [], changed: [] });
      const unboundBox = createSecretBox(S1, "totp");
      for (const id of [...all.map((a) => a.factor), pending]) {
        expect(await w.stored(id)).toMatch(/^v3\./);
        await expect(unboundBox.decrypt(await w.stored(id))).rejects.toThrow("cannot decrypt");
      }
      expect((await w.adapter.getMfaFactor(pending))!.confirmedAt).toBeNull();
      for (const a of all) expect(await reject.tenant(a.tenant).mfa.verifyCode(a.user, w.codeFor(a.b32))).toBe(true);

      const before = await Promise.all(all.map((a) => w.stored(a.factor)));
      expect(await w.auth.bindTotpSecrets()).toEqual({ checked: 7, bound: 0, duplicates: [], unreadable: [], changed: [] });
      expect(await Promise.all(all.map((a) => w.stored(a.factor)))).toEqual(before);
    }));

    it("reports a secret found on several factors, bound copies included, and leaves those factors alone", run(async (w) => {
      const [a, b, c, d, e] = [await w.addUser("a"), await w.addUser("b", "acme"), await w.addUser("c"), await w.addUser("d"), await w.addUser("e")];
      const [shared, laundered, own] = [newSecret(), newSecret(), newSecret()];
      const value = legacy(shared);
      await w.addFactor(a, value);
      await w.addFactor(b, value);
      // c signed in after the upgrade, so its value is bound already; d holds a copy of the old value
      const old = legacy(laundered);
      await w.addFactor(c, old);
      await w.addFactor(d, old);
      expect(await w.auth.mfa.verifyCode(c, w.codeFor(laundered))).toBe(true);
      await w.addFactor(e, legacy(own));
      const before = await Promise.all(["f-a", "f-b", "f-c", "f-d"].map(w.stored));

      const r = await w.auth.bindTotpSecrets();
      expect(r).toMatchObject({ checked: 5, bound: 1, unreadable: [], changed: [] });
      const groups = r.duplicates.map((g) => [...g].sort((x, y) => (x.factorId < y.factorId ? -1 : 1))).sort((x, y) => (x[0]!.factorId < y[0]!.factorId ? -1 : 1));
      expect(groups).toEqual([
        [{ tenantId: "default", userId: "a", factorId: "f-a" }, { tenantId: "acme", userId: "b", factorId: "f-b" }],
        [{ tenantId: "default", userId: "c", factorId: "f-c" }, { tenantId: "default", userId: "d", factorId: "f-d" }],
      ]);
      expect(await Promise.all(["f-a", "f-b", "f-c", "f-d"].map(w.stored))).toEqual(before);
      for (const s of [shared, laundered, own]) expect(JSON.stringify(r)).not.toContain(s);

      w.tick();
      const reject = w.instance({ mfa: { unboundSecrets: "reject" } });
      expect(await reject.tenant("acme").mfa.verifyCode(b, w.codeFor(shared))).toBe(false);
      expect(await reject.mfa.verifyCode(d, w.codeFor(laundered))).toBe(false);
      expect(await reject.mfa.verifyCode(e, w.codeFor(own))).toBe(true);
    }));

    it("reports values it cannot decrypt and carries on", run(async (w) => {
      await w.addFactor(await w.addUser("a"), legacy(newSecret(), "v2", S2)); // key not configured
      await w.addFactor(await w.addUser("b"), "junk");
      await w.addFactor(await w.addUser("c"), legacy(newSecret()));
      const r = await w.auth.bindTotpSecrets();
      expect(r).toMatchObject({ checked: 3, bound: 1, duplicates: [], changed: [] });
      expect(r.unreadable).toEqual([{ tenantId: "default", userId: "a", factorId: "f-a" }, { tenantId: "default", userId: "b", factorId: "f-b" }]);
      expect(await w.stored("f-b")).toBe("junk");
      // with both secrets configured the first one is readable too, and is written with the current secret
      expect(await w.instance({ secret: [S2, S1] }).bindTotpSecrets()).toMatchObject({ checked: 3, bound: 1, unreadable: [{ factorId: "f-b" }] });
    }));
  });
}

describe("bindTotpSecrets", () => {
  it("binds kms values under the current kms key", async () => {
    const kms = localKms(S2, "kid");
    const w = world(memoryAdapter(), { kms });
    const [b32, own] = [newSecret(), newSecret()];
    const u = await w.addUser("a");
    await w.addFactor(u, await createSecretBox(undefined, "totp", kms).encrypt(b32));
    await w.addFactor(await w.addUser("b"), await createSecretBox(undefined, "totp", kms).encrypt(own));
    await w.adapter.createMfaFactor({ ...(await w.adapter.getMfaFactor("f-b"))!, id: "f-b2", userId: await w.addUser("c") });
    const reject = w.instance({ mfa: { unboundSecrets: "reject" } });
    expect(await reject.mfa.verifyCode(u, w.codeFor(b32))).toBe(false);
    expect(await reject.bindTotpSecrets()).toMatchObject({ checked: 3, bound: 1, duplicates: [[{ factorId: "f-b" }, { factorId: "f-b2" }]] });
    expect(await w.stored("f-a")).toMatch(/^e1\./);
    expect(await reject.mfa.verifyCode(u, w.codeFor(b32))).toBe(true);
    expect(await reject.mfa.verifyCode("c", w.codeFor(own))).toBe(false);
  });

  it("does not undo what happens to a factor while it runs", async () => {
    const inner = memoryAdapter();
    let onReread: ((id: string) => Promise<void>) | null = null;
    const adapter: DatabaseAdapter = { ...inner, getMfaFactor: async (id) => (await onReread?.(id), inner.getMfaFactor(id)) };
    const w = world(adapter, { secret: [S1, S2] });
    const secrets = { rewritten: newSecret(), removed: newSecret(), swapped: newSecret(), quiet: newSecret() };
    for (const [u, b32] of Object.entries(secrets)) await w.addFactor(await w.addUser(u), legacy(b32));
    let rewritten = "";
    const swap = legacy(newSecret());
    onReread = async (id) => {
      if (id === "f-rewritten") {
        // a user signs in on an instance that already moved to the next secret
        await w.instance({ secret: [S2, S1] }).mfa.verifyCode("rewritten", w.codeFor(secrets.rewritten));
        rewritten = (await inner.getMfaFactor(id))!.secret;
      }
      if (id === "f-removed") await inner.deleteMfaFactor(id);
      if (id === "f-swapped") await inner.updateMfaFactor(id, { secret: swap });
    };
    expect(await w.auth.bindTotpSecrets()).toEqual({
      checked: 4, bound: 1, duplicates: [], unreadable: [], changed: [{ tenantId: "default", userId: "swapped", factorId: "f-swapped" }],
    });
    onReread = null;
    expect(rewritten).toMatch(/^v3\./);
    expect(await w.stored("f-rewritten")).toBe(rewritten);
    expect(await inner.getMfaFactor("f-removed")).toBeNull();
    expect(await w.stored("f-swapped")).toBe(swap);
  });

  it("needs a secret or kms", async () => {
    expect(await code(world(memoryAdapter(), {}).auth.bindTotpSecrets())).toBe("CONFIG_ERROR");
  });
});

describe('mfa.unboundSecrets: "reject"', () => {
  it("refuses a value copied from another account, never binds it, and leaves recovery codes working", async () => {
    const w = world();
    const mine = newSecret();
    const value = legacy(mine);
    await w.addFactor(await w.addUser("attacker"), value);
    const victim = await w.addUser("victim");
    await w.addFactor(victim, value);
    const auth = w.instance({ mfa: { unboundSecrets: "reject" }, rateLimit: { limits: { mfaFailure: { limit: 2, windowSeconds: 3600 } } } });
    const recoveryCodes = await auth.mfa.regenerateRecoveryCodes(victim);
    const signIn = async () => {
      const r = await auth.completeSignIn(victim, ["pwd"]);
      if (!r.mfaRequired) throw new Error("expected an MFA challenge");
      return r.mfaToken;
    };

    const refused = await auth.mfa.verifySignIn(await signIn(), { code: w.codeFor(mine) }).catch((e: unknown) => e);
    const wrong = await auth.mfa.verifySignIn(await signIn(), { code: "abcdef" }).catch((e: unknown) => e);
    expect(refused).toMatchObject({ code: "INVALID_MFA_CODE" });
    expect(refused).toEqual(wrong); // the caller can't tell a refused factor from a wrong code
    expect(await w.stored("f-victim")).toBe(value);
    expect((await w.adapter.getMfaFactor("f-victim"))!.lastUsedStep).toBeNull();
    expect(w.events.filter((e) => e.type === "mfa.factor_refused")[0]).toEqual({ type: "mfa.factor_refused", tenantId: "default", userId: victim, factorId: "f-victim" });
    expect(JSON.stringify(w.events)).not.toContain(mine);
    // it counted against the user like any wrong code
    expect(await code(auth.mfa.verifyCode(victim, w.codeFor(mine)))).toBe("RATE_LIMITED");

    const later = w.instance({ mfa: { unboundSecrets: "reject" } });
    const c = await later.completeSignIn(victim, ["pwd"]);
    if (!c.mfaRequired) throw new Error("expected an MFA challenge");
    expect((await later.mfa.verifySignIn(c.mfaToken, { recoveryCode: recoveryCodes[0]! })).user.id).toBe(victim);
  });

  it.each(["f-1-old", "f-9-old"])("a refused factor (%s) does not stop the user's good one", async (oldId) => {
    const w = world();
    const auth = w.instance({ mfa: { unboundSecrets: "reject" } });
    const u = await w.addUser("a");
    const [bad, good] = [newSecret(), newSecret()];
    await w.addFactor(u, legacy(bad), oldId);
    await w.addFactor(u, await createSecretBox(S1, "totp").encrypt(good, JSON.stringify(["totp", "default", u, "f-5-good"])), "f-5-good");
    expect(await auth.mfa.verifyCode(u, w.codeFor(bad))).toBe(false);
    expect(await auth.mfa.verifyCode(u, w.codeFor(good))).toBe(true);
  });

  it("refuses to confirm an unbound factor; enrolling again works", async () => {
    const w = world();
    const auth = w.instance({ mfa: { unboundSecrets: "reject" } });
    const u = await w.addUser("a");
    const b32 = newSecret();
    await w.addFactor(u, legacy(b32), "f-old", false);
    expect(await code(auth.mfa.confirmTotp(u, "f-old", w.codeFor(b32)))).toBe("INVALID_MFA_CODE");
    expect((await w.adapter.getMfaFactor("f-old"))!.confirmedAt).toBeNull();
    const enr = await auth.mfa.enrollTotp(u);
    expect((await auth.mfa.confirmTotp(u, enr.factorId, w.codeFor(enr.secret))).recoveryCodes).toHaveLength(10);
  });

  it("still rewrites a bound value stored under an older secret", async () => {
    const w = world();
    const u = await w.addUser("a");
    const enr = await w.auth.mfa.enrollTotp(u);
    await w.auth.mfa.confirmTotp(u, enr.factorId, w.codeFor(enr.secret));
    w.tick();
    const before = await w.stored(enr.factorId);
    expect(await w.instance({ secret: [S2, S1], mfa: { unboundSecrets: "reject" } }).mfa.verifyCode(u, w.codeFor(enr.secret))).toBe(true);
    expect(await w.stored(enr.factorId)).not.toBe(before);
  });

  it("is off by default and rejects unknown values", async () => {
    const w = world();
    for (const over of [{}, { mfa: { unboundSecrets: "accept" as const } }]) {
      const b32 = newSecret();
      const u = await w.addUser();
      await w.addFactor(u, legacy(b32));
      expect(await w.instance(over).mfa.verifyCode(u, w.codeFor(b32))).toBe(true);
    }
    for (const bad of ["Reject", "", true, null]) {
      expect(() => w.instance({ mfa: { unboundSecrets: bad as unknown as "reject" } })).toThrow(/mfa\.unboundSecrets/);
    }
  });
});
