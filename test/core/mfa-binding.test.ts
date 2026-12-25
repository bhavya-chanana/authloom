import { createCipheriv, createHmac, hkdfSync, randomBytes } from "node:crypto";
import pg from "pg";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { DatabaseAdapter } from "../../src/adapter.js";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { postgresAdapter } from "../../src/adapters/postgres/index.js";
import { sqliteAdapter } from "../../src/adapters/sqlite/index.js";
import { createSecretBox } from "../../src/core/secret-box.js";
import { base32Decode, base32Encode, generateTotpSecret, hotp, totpStep } from "../../src/core/totp.js";
import { createAuthloom, localKms } from "../../src/index.js";
import type { AuthloomConfig, AuthloomEvent, KeyManagementProvider, TotpFactorRef } from "../../src/index.js";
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

/** What a run reports when there was nothing to say, plus `over`. */
const report = (over: object = {}) => ({ dryRun: false, checked: 0, bound: [], duplicates: [], unreadable: [], skipped: [], ...over });
const ref = (userId: string, factorId = `f-${userId}`, tenantId = "default"): TotpFactorRef => ({ tenantId, userId, factorId });
const ids = (refs: TotpFactorRef[]) => refs.map((r) => r.factorId).sort();

const newSecret = () => base32Encode(generateTotpSecret());

function world(adapter: DatabaseAdapter = memoryAdapter(), base: Partial<AuthloomConfig> = { secret: S1 }) {
  let t = T0;
  let n = 0;
  const events: AuthloomEvent[] = [];
  /** An instance over the same database and clock, set up for the upgrade from 0.8.0 unless told otherwise. */
  const instance = (over: Partial<AuthloomConfig> = {}) =>
    createAuthloom({ adapter, now: () => new Date(t), rateLimit: { limiter: false }, hooks: { onEvent: (e) => void events.push(e) }, mfa: { unboundSecrets: "accept" }, ...base, ...over });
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

      const dry = await w.auth.bindTotpSecrets({ dryRun: true });
      expect(dry).toEqual(report({ dryRun: true, checked: 7, bound: expect.anything() }));
      for (const id of ids(dry.bound)) expect(await w.stored(id)).toMatch(/^v[12]\./);
      const r = await w.auth.bindTotpSecrets();
      expect(r).toEqual({ ...dry, dryRun: false });
      expect(ids(r.bound)).toEqual([...all.map((a) => a.factor), pending].sort());
      expect(r.bound).toContainEqual(ref("acme-user", "f-acme-user", "acme"));
      const unboundBox = createSecretBox(S1, "totp");
      for (const id of [...all.map((a) => a.factor), pending]) {
        expect(await w.stored(id)).toMatch(/^v3\./);
        await expect(unboundBox.decrypt(await w.stored(id))).rejects.toThrow("cannot decrypt");
      }
      expect((await w.adapter.getMfaFactor(pending))!.confirmedAt).toBeNull();
      for (const a of all) expect(await reject.tenant(a.tenant).mfa.verifyCode(a.user, w.codeFor(a.b32))).toBe(true);

      const before = await Promise.all(all.map((a) => w.stored(a.factor)));
      expect(await w.auth.bindTotpSecrets()).toEqual(report({ checked: 7 }));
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
      expect(r).toMatchObject({ checked: 5, bound: [ref("e")], unreadable: [], skipped: [] });
      const groups = r.duplicates.map((g) => [...g].sort((x, y) => (x.factorId < y.factorId ? -1 : 1))).sort((x, y) => (x[0]!.factorId < y[0]!.factorId ? -1 : 1));
      expect(groups).toEqual([
        [{ ...ref("a"), bound: false }, { ...ref("b", "f-b", "acme"), bound: false }],
        [{ ...ref("c"), bound: true }, { ...ref("d"), bound: false }], // c keeps working with "reject"
      ]);
      expect(await Promise.all(["f-a", "f-b", "f-c", "f-d"].map(w.stored))).toEqual(before);
      for (const s of [shared, laundered, own]) expect(JSON.stringify(r)).not.toContain(s);

      w.tick();
      const reject = w.instance({ mfa: { unboundSecrets: "reject" } });
      expect(await reject.tenant("acme").mfa.verifyCode(b, w.codeFor(shared))).toBe(false);
      expect(await reject.mfa.verifyCode(d, w.codeFor(laundered))).toBe(false);
      expect(await reject.mfa.verifyCode(e, w.codeFor(own))).toBe(true);
    }));

    it("binds nothing while a value cannot be read: it may be the original of a copy that can", run(async (w) => {
      const [moved, own] = [newSecret(), newSecret()];
      // a's value was written with S2 after a rotation; b holds a copy of a's older value
      await w.addFactor(await w.addUser("a"), legacy(moved, "v2", S2));
      await w.addFactor(await w.addUser("b"), legacy(moved));
      await w.addFactor(await w.addUser("c"), legacy(own));
      const before = await Promise.all(["f-a", "f-b", "f-c"].map(w.stored));
      for (const dryRun of [true, false]) {
        expect(await w.auth.bindTotpSecrets({ dryRun })).toEqual(report({ dryRun, checked: 3, unreadable: [ref("a")], skipped: [ref("b"), ref("c")] }));
      }
      expect(await Promise.all(["f-a", "f-b", "f-c"].map(w.stored))).toEqual(before);

      // with every secret configured the copy shows, and the rest is bound
      const all = w.instance({ secret: [S2, S1] });
      expect(await all.bindTotpSecrets()).toEqual(
        report({ checked: 3, bound: [ref("c")], duplicates: [[{ ...ref("a"), bound: false }, { ...ref("b"), bound: false }]] }),
      );
      await w.addFactor(await w.addUser("d"), "junk");
      expect(await all.bindTotpSecrets()).toMatchObject({ checked: 4, unreadable: [ref("d")] });
      expect(await w.stored("f-d")).toBe("junk");
    }));
  });
}

describe("bindTotpSecrets", () => {
  afterEach(() => void vi.restoreAllMocks());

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
    expect(await reject.bindTotpSecrets()).toMatchObject({ dryRun: true, bound: [ref("a")] }); // "reject": report only unless told otherwise
    expect(await reject.mfa.verifyCode(u, w.codeFor(b32))).toBe(false);
    expect(await reject.bindTotpSecrets({ dryRun: false })).toMatchObject({ checked: 3, bound: [ref("a")], duplicates: [[{ factorId: "f-b" }, { factorId: "f-b2" }]] });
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
    expect(await w.auth.bindTotpSecrets()).toEqual(report({ checked: 4, bound: [ref("quiet")], skipped: [ref("swapped")] }));
    onReread = null;
    expect(rewritten).toMatch(/^v3\./);
    expect(await w.stored("f-rewritten")).toBe(rewritten);
    expect(await inner.getMfaFactor("f-removed")).toBeNull();
    expect(await w.stored("f-swapped")).toBe(swap);
  });

  it('with "reject" it only reports unless told to write, so a value that shows up later is not bound', async () => {
    const w = world();
    const good = newSecret();
    await w.addFactor(await w.addUser("a"), legacy(good));
    await w.auth.bindTotpSecrets();
    const reject = w.instance({ mfa: { unboundSecrets: "reject" } });
    expect(await reject.bindTotpSecrets()).toEqual(report({ dryRun: true, checked: 1 }));

    const planted = legacy(newSecret());
    await w.addFactor(await w.addUser("b"), planted);
    for (const opts of [undefined, {}, { dryRun: undefined }]) {
      expect(await reject.bindTotpSecrets(opts)).toEqual(report({ dryRun: true, checked: 2, bound: [ref("b")] }));
    }
    expect(await w.stored("f-b")).toBe(planted);
    expect(await reject.bindTotpSecrets({ dryRun: false })).toEqual(report({ checked: 2, bound: [ref("b")] }));
    expect(await w.stored("f-b")).toMatch(/^v3\./);
  });

  it("binds nothing while the kms fails for a value whose copy it can read", async () => {
    const inner = localKms(S2, "kid");
    let failOn: string | null = null;
    const kms: KeyManagementProvider = { ...inner, unwrapKey: async (wrapped, id) => {
      if (wrapped === failOn) throw new Error("kms unavailable");
      return inner.unwrapKey(wrapped, id);
    } };
    const w = world(memoryAdapter(), { kms });
    const b32 = newSecret();
    // a signed in after the upgrade (bound, own data key); b holds a copy of a's older value
    const old = await createSecretBox(undefined, "totp", kms).encrypt(b32);
    await w.addFactor(await w.addUser("a"), old);
    await w.addFactor(await w.addUser("b"), old);
    expect(await w.auth.mfa.verifyCode("a", w.codeFor(b32))).toBe(true);
    failOn = Buffer.from((await w.stored("f-a")).split(".")[2]!, "base64url").toString();
    expect(await w.auth.bindTotpSecrets()).toEqual(report({ checked: 2, unreadable: [ref("a")], skipped: [ref("b")] }));
    expect(await w.stored("f-b")).toBe(old);
    failOn = null;
    expect(await w.auth.bindTotpSecrets()).toEqual(report({ checked: 2, duplicates: [[{ ...ref("a"), bound: true }, { ...ref("b"), bound: false }]] }));
  });

  it("reports a factor it could not write and goes on", async () => {
    const inner = memoryAdapter();
    const secrets = [newSecret(), newSecret(), newSecret()] as const;
    const broken = Object.assign(new Error(`write failed: ${secrets[0]}`), { code: "57014" });
    const adapter: DatabaseAdapter = { ...inner, updateMfaFactor: async (id, patch, ifSecret) => {
      if (id === "f-a") throw broken;
      return inner.updateMfaFactor(id, patch, ifSecret);
    } };
    const kms = localKms(S2, "kid");
    let wraps = 0;
    const w = world(adapter, { secret: S1, kms: { ...kms, wrapKey: async (k) => {
      if (++wraps === 2) throw new Error("kms throttled");
      return kms.wrapKey(k);
    } } });
    for (const [i, u] of ["a", "b", "c"].entries()) await w.addFactor(await w.addUser(u), legacy(secrets[i]!));
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    expect(await w.auth.bindTotpSecrets()).toEqual(report({ checked: 3, bound: [ref("c")], skipped: [ref("a"), ref("b")] }));
    expect(warn.mock.calls).toEqual([
      ["[authloom] bindTotpSecrets could not bind factor f-a:", "Error 57014"],
      ["[authloom] bindTotpSecrets could not bind factor f-b:", "Error"],
    ]);
  });

  it.each(["bindTotpSecrets", "a sign-in"])("%s on an instance with an older key does not overwrite what a sign-in under the newer key just wrote", async (who) => {
    const inner = localKms(S2, "old");
    const b32 = newSecret();
    let race: (() => Promise<unknown>) | null = null;
    const kms: KeyManagementProvider = { ...inner, wrapKey: async (k) => {
      const run = race;
      race = null;
      await run?.();
      return inner.wrapKey(k);
    } };
    const w = world(memoryAdapter(), { secret: S1, kms });
    const newer = localKms(S1, "new");
    const upgraded = w.instance({ kms: { ...newer, unwrapKey: (v, id) => (id === "new" ? newer : inner).unwrapKey(v, id) } });
    await w.addFactor(await w.addUser("a"), legacy(b32));
    if (who === "a sign-in") w.tick();
    const early = w.codeFor(b32);
    race = async () => {
      w.tick();
      expect(await upgraded.mfa.verifyCode("a", w.codeFor(b32))).toBe(true);
    };
    if (who === "a sign-in") expect(await w.auth.mfa.verifyCode("a", early)).toBe(true);
    else expect(await w.auth.bindTotpSecrets()).toEqual(report({ checked: 1, skipped: [ref("a")] }));
    expect((await w.stored("f-a")).split(".")[1]).toBe(Buffer.from("new").toString("base64url"));
  });

  it("lets other work run between pages of users and between batches of writes", async () => {
    const w = world();
    for (let i = 0; i < 450; i++) {
      const u = await w.addUser();
      await w.addFactor(u, legacy(newSecret()));
    }
    let turns = 0;
    let running = true;
    const count = () => {
      turns++;
      if (running) setImmediate(count);
    };
    setImmediate(count);
    expect((await w.auth.bindTotpSecrets({ dryRun: true })).bound).toHaveLength(450);
    const dry = turns;
    expect(dry).toBeGreaterThanOrEqual(3);
    expect((await w.auth.bindTotpSecrets()).bound).toHaveLength(450);
    running = false;
    expect(turns - dry).toBeGreaterThanOrEqual(5);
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
    expect(w.events.filter((e) => e.type === "mfa.factor_refused")[0]).toEqual({ type: "mfa.factor_refused", tenantId: "default", userId: victim, factorId: "f-victim", reason: "unbound" });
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

  it("is the default; accept has to be asked for, and unknown values are refused", async () => {
    const w = world();
    const cases = [[{ mfa: undefined }, false], [{ mfa: {} }, false], [{ mfa: { unboundSecrets: undefined } }, false], [{ mfa: { unboundSecrets: "accept" as const } }, true]] as const;
    for (const [over, works] of cases) {
      const b32 = newSecret();
      const u = await w.addUser();
      await w.addFactor(u, legacy(b32));
      const auth = w.instance(over);
      expect((await auth.bindTotpSecrets()).dryRun).toBe(!works);
      expect(await auth.mfa.verifyCode(u, w.codeFor(b32))).toBe(works);
    }
    for (const bad of ["Reject", "", true, null]) {
      expect(() => w.instance({ mfa: { unboundSecrets: bad as unknown as "reject" } })).toThrow(/mfa\.unboundSecrets/);
    }
  });
});

describe("a factor whose stored secret cannot be read", () => {
  for (const unboundSecrets of ["accept", "reject"] as const) {
    it.each(["f-1-dead", "f-9-dead"])(`(%s) does not stop the user's good one, and wrong codes count (${unboundSecrets})`, async (deadId) => {
      const w = world(memoryAdapter(), { secret: S1, mfa: { unboundSecrets }, rateLimit: { limits: { mfaFailure: { limit: 2, windowSeconds: 3600 } } } });
      const u = await w.addUser("a");
      const good = newSecret();
      await w.addFactor(u, legacy(newSecret(), "v2", S2), deadId); // written under a secret that is no longer configured
      await w.addFactor(u, await createSecretBox(S1, "totp").encrypt(good, JSON.stringify(["totp", "default", u, "f-5-good"])), "f-5-good");
      expect(await w.auth.mfa.verifyCode(u, w.codeFor(good))).toBe(true);
      expect(await w.auth.mfa.verifyCode(u, "abcdef")).toBe(false);
      expect(w.events).toContainEqual({ type: "mfa.factor_refused", tenantId: "default", userId: u, factorId: deadId, reason: "unreadable" });
      expect(await w.auth.mfa.verifyCode(u, "abcdef")).toBe(false);
      expect(await code(w.auth.mfa.verifyCode(u, "abcdef"))).toBe("RATE_LIMITED");
    });

    it(`is a server error, not a wrong code, when no factor can be read (${unboundSecrets})`, async () => {
      const w = world(memoryAdapter(), { secret: S1, mfa: { unboundSecrets }, rateLimit: { limits: { mfaFailure: { limit: 1, windowSeconds: 3600 } } } });
      const u = await w.addUser("a");
      await w.addFactor(u, legacy(newSecret(), "v2", S2), "f-1");
      await w.addFactor(u, "junk", "f-2");
      for (let i = 0; i < 3; i++) expect(await code(w.auth.mfa.verifyCode(u, "123456"))).toBe("CONFIG_ERROR");
      await w.addFactor(u, legacy(newSecret(), "v2", S2), "f-3", false);
      expect(await code(w.auth.mfa.confirmTotp(u, "f-3", "123456"))).toBe("CONFIG_ERROR");
    });
  }

  it("is a server error too when the only factor that can be read is a refused one", async () => {
    const w = world(memoryAdapter(), { secret: S1, mfa: { unboundSecrets: "reject" }, rateLimit: { limits: { mfaFailure: { limit: 1, windowSeconds: 3600 } } } });
    const u = await w.addUser("a");
    await w.addFactor(u, legacy(newSecret()), "f-1-unbound");
    await w.addFactor(u, legacy(newSecret(), "v2", S2), "f-2-dead");
    for (let i = 0; i < 3; i++) expect(await code(w.auth.mfa.verifyCode(u, "123456"))).toBe("CONFIG_ERROR");
  });
});
