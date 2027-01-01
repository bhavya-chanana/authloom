/** A revoking UPDATE sees only rows committed before it started. These tests hold it there while a rotation stores its child. */
import { randomBytes } from "node:crypto";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { postgresAdapter } from "../../src/adapters/postgres/index.js";
import type { DatabaseAdapter } from "../../src/adapter.js";
import { sha256Hex } from "../../src/core/crypto.js";
import { createAuthloom, generateKeyPairPem } from "../../src/index.js";
import type { Authloom } from "../../src/index.js";
import { createProvider } from "../../src/provider/index.js";
import type { Provider } from "../../src/provider/index.js";
import { signUpOk } from "../core/helpers.js";
import { basic, form, getCode, ISS, PW, REDIRECT, SECRET, type Harness } from "../provider/helpers.js";

const url = process.env.DATABASE_URL;

(url ? describe : describe.skip)("postgres: a revocation in flight while a refresh stores its child", () => {
  const schema = `al_test_${randomBytes(6).toString("hex")}`;
  const pool = new pg.Pool({ connectionString: url, max: 10 });
  const privateKeyPem = generateKeyPairPem().privateKeyPem;
  let adapter: DatabaseAdapter;

  beforeAll(async () => {
    adapter = postgresAdapter({ pool, schema });
    await adapter.migrate!();
  });
  afterAll(async () => {
    await pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
    await pool.end();
  });

  function world(reuseIntervalSeconds: number) {
    // Its own object, so a test can hold createRefreshToken.
    const db = { ...adapter };
    const auth = createAuthloom({ adapter: db, secret: SECRET, rateLimit: { limiter: false }, jwt: { issuer: ISS, audience: "api", privateKeyPem }, refreshToken: { reuseIntervalSeconds } });
    const provider = createProvider(auth, { loginUrl: () => "/login", consentUrl: () => "/consent", revokeOnSignOut: true });
    return { db, auth, provider };
  }
  type W = ReturnType<typeof world>;
  interface Flow {
    refresh: (token: string) => Promise<string | null>;
    token: string;
  }

  async function firstParty({ auth }: W, userId: string, sessionId: string): Promise<Flow> {
    const refresh = (t: string) => auth.refresh(t).then((r) => r.refreshToken, () => null);
    return { refresh, token: (await auth.issueTokens(userId, undefined, { sessionId })).refreshToken };
  }
  async function client({ auth, provider }: W, userId: string, sessionId: string): Promise<Flow> {
    const c = await provider.clients.create({ name: "App", firstParty: true, redirectUris: [REDIRECT], scopes: ["openid", "offline_access"] });
    const post = async (p: Record<string, string>) => ((await provider.token(form(p, basic(c.client.id, c.clientSecret!)))).body!.refresh_token as string | undefined) ?? null;
    const session = { userId, authTime: new Date(), amr: ["pwd" as const], sessionId };
    const g = await getCode({ auth, provider } as unknown as Harness, c.client.id, session, { scope: "openid offline_access" });
    return {
      refresh: (t) => post({ grant_type: "refresh_token", refresh_token: t }),
      token: (await post({ grant_type: "authorization_code", code: g.code, redirect_uri: REDIRECT, code_verifier: g.verifier }))!,
    };
  }

  interface Ctx extends Flow {
    auth: Authloom;
    provider: Provider;
    userId: string;
    sessionToken: string;
    parent: string;
  }
  const ends: Array<[string, number, (x: Ctx) => Promise<unknown>]> = [
    ["signOut", 0, (x) => x.auth.signOut(x.sessionToken)],
    ["signOut, with a reuse interval", 60, (x) => x.auth.signOut(x.sessionToken)],
    ["signOutEverywhere", 0, (x) => x.auth.signOutEverywhere(x.userId)],
    ["disableUser", 0, (x) => x.auth.disableUser(x.userId)],
    ["a revocation that spares another family", 0, (x) => adapter.revokeRefreshTokensByUser(x.userId, new Date(), { exceptFamilyId: "another" })],
    ["reuse detection", 0, (x) => x.refresh(x.parent)],
  ];

  /** Resolves once `n` revoking UPDATEs of this schema have started and wait for a locked row. */
  async function blocked(n = 1) {
    for (let i = 0; i < 400; i++) {
      const r = await pool.query(`SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE $1`, [`UPDATE "${schema}".refresh_tokens SET revoked_at%`]);
      if (r.rowCount! >= n) return;
      await new Promise((ok) => setTimeout(ok, 10));
    }
    throw new Error("the revoking UPDATE never waited");
  }

  it("two revocations overlap: the one that finds its rows already revoked still ends the child stored meanwhile", async () => {
    // B is another instance that stops (a crash, say) after its first UPDATE.
    const poolB = new pg.Pool({ connectionString: url, max: 5 });
    const query = poolB.query.bind(poolB) as (...a: unknown[]) => Promise<unknown>;
    let updates = 0;
    poolB.query = ((...a: unknown[]) => (updates > 0 ? new Promise(() => undefined) : (/SET revoked_at/.test(String(a[0])) && updates++, query(...a)))) as typeof poolB.query;
    const lock = await pool.connect();
    try {
      const w = world(0);
      const u = await signUpOk(w.auth.signUp({ email: `${randomBytes(6).toString("hex")}@example.com`, password: PW }));
      const first = await w.auth.issueTokens(u.user.id);
      const parent = await w.auth.refresh(first.refreshToken);
      const familyId = (await adapter.getRefreshTokenByHash(sha256Hex(first.refreshToken)))!.familyId;
      const create = w.db.createRefreshToken;
      let ended: Promise<unknown> | undefined;
      w.db.createRefreshToken = async (row) => {
        w.db.createRefreshToken = create;
        await lock.query("BEGIN");
        await lock.query(`SELECT 1 FROM "${schema}".refresh_tokens WHERE token_hash = $1 FOR UPDATE`, [sha256Hex(parent.refreshToken)]);
        void postgresAdapter({ pool: poolB, schema }).revokeRefreshTokenFamily(familyId, new Date());
        await blocked(1);
        ended = w.auth.signOutEverywhere(u.user.id);
        await blocked(2);
        return create(row);
      };
      const child = await w.auth.refresh(parent.refreshToken);
      await lock.query("COMMIT");
      await ended;
      expect((await adapter.getRefreshTokenByHash(sha256Hex(child.refreshToken)))!.revokedAt).not.toBeNull();
    } finally {
      await lock.query("ROLLBACK");
      lock.release();
      await poolB.end();
    }
  });

  const kinds = [["first-party", firstParty], ["client", client]] as const;
  it.each(kinds.flatMap(([kind, start]) => ends.map(([end, interval, run]) => [kind, end, interval, start, run] as const)))("%s refresh, %s: no token of the family survives", async (_k, _e, interval, start, end) => {
    const w = world(interval);
    const u = await signUpOk(w.auth.signUp({ email: `${randomBytes(6).toString("hex")}@example.com`, password: PW }));
    const flow = await start(w, u.user.id, u.session.id);
    const parent = (await flow.refresh(flow.token))!;
    if (interval) expect(await flow.refresh(parent)).not.toBeNull(); // the refresh below is then a repeat inside the interval

    const lock = await pool.connect();
    const create = w.db.createRefreshToken;
    let ended: Promise<unknown> | undefined;
    try {
      w.db.createRefreshToken = async (row) => {
        w.db.createRefreshToken = create;
        await lock.query("BEGIN");
        await lock.query(`SELECT 1 FROM "${schema}".refresh_tokens WHERE token_hash = $1 FOR UPDATE`, [sha256Hex(flow.token)]);
        ended = end({ ...flow, auth: w.auth, provider: w.provider, userId: u.user.id, sessionToken: u.sessionToken, parent });
        await blocked();
        return create(row);
      };
      const child = await flow.refresh(parent);
      await lock.query("COMMIT");
      await ended;
      expect(child).not.toBeNull(); // the refresh finished before the revocation did
      expect((await adapter.getRefreshTokenByHash(sha256Hex(child!)))!.revokedAt).not.toBeNull();
      await w.auth.enableUser(u.user.id);
      expect(await flow.refresh(child!)).toBeNull();
    } finally {
      await lock.query("ROLLBACK");
      lock.release();
    }
  });
});
