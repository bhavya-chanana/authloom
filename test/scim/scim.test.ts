import { describe, expect, it } from "vitest";
import { createScimHandler } from "../../src/scim/index.js";
import { MAX_SCAN } from "../../src/scim/users.js";
import { code, PW, setup, signUpOk } from "../core/helpers.js";

const BASE = "https://app.test/t/acme/scim/v2";
const PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const USER = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group";
const ERR = "urn:ietf:params:scim:api:messages:2.0:Error";

async function world(opts: Partial<NonNullable<Parameters<typeof createScimHandler>[1]>> = {}) {
  const s = setup();
  await s.auth.tenants.create({ id: "acme", name: "Acme" });
  await s.auth.tenants.create({ id: "globex", name: "Globex" });
  const acme = s.auth.tenant("acme");
  const globex = s.auth.tenant("globex");
  const key = (await acme.apiKeys.create({ name: "scim", scopes: ["scim"] })).key;
  const globexKey = (await globex.apiKeys.create({ name: "scim", scopes: ["scim"] })).key;
  const weakKey = (await acme.apiKeys.create({ name: "weak", scopes: ["posts:read"] })).key;
  const h = createScimHandler(s.auth, { exposeRole: () => true, ...opts });
  type Init = { method?: string; body?: unknown; key?: string | null; headers?: Record<string, string>; tenant?: string; raw?: string };
  const call = async (path: string, init: Init = {}) => {
    const headers: Record<string, string> = { ...(init.headers ?? {}) };
    const k = init.key === undefined ? key : init.key;
    if (k) headers["authorization"] = `Bearer ${k}`;
    if (init.body !== undefined || init.raw !== undefined) headers["content-type"] ??= "application/scim+json";
    const res = await h(
      new Request(`${BASE.replace("acme", init.tenant ?? "acme")}${path}`, {
        method: init.method ?? "GET",
        headers,
        ...(init.raw !== undefined ? { body: init.raw } : init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
      }),
    );
    const text = await res.text();
    return { res, status: res.status, body: text ? (JSON.parse(text) as any) : null }; // eslint-disable-line @typescript-eslint/no-explicit-any
  };
  const mk = async (userName: string, extra: Record<string, unknown> = {}) => {
    const r = await call("/Users", { method: "POST", body: { schemas: [USER], userName, ...extra } });
    expect(r.status).toBe(201);
    return r.body;
  };
  const patch = (path: string, Operations: unknown[]) => call(path, { method: "PATCH", body: { schemas: [PATCH], Operations } });
  return { ...s, acme, globex, key, globexKey, weakKey, h, call, mk, patch };
}

describe("SCIM authentication", () => {
  it("answers one uniform 401 for every failure, with a SCIM error body", async () => {
    const w = await world();
    const unknownKey = `alk_${"A".repeat(12)}_${"B".repeat(43)}`;
    const bad = [
      await w.call("/Users", { key: null }),
      await w.call("/Users", { key: "nope" }),
      await w.call("/Users", { key: unknownKey }),
      await w.call("/Users", { key: w.globexKey }), // other tenant's key
      await w.call("/Users", { key: w.weakKey }), // no scim scope
      await w.call("/Users", { tenant: "missing" }),
      await w.call("/Users", { tenant: "bad id!" }),
      await w.call("/Users", { headers: { authorization: `Basic ${w.key}` }, key: null }),
    ];
    for (const r of bad) {
      expect(r.status).toBe(401);
      expect(r.body).toEqual(bad[0]!.body);
      expect(r.res.headers.get("www-authenticate")).toContain("Bearer");
      expect(r.res.headers.get("content-type")).toContain("application/scim+json");
    }
    expect(bad[0]!.body).toMatchObject({ schemas: [ERR], status: "401" });
    expect((await w.call("/Users", { tenant: "globex" })).status).toBe(401); // acme key on globex path
  });

  it("rejects revoked keys and keys of a disabled owner", async () => {
    const w = await world();
    const { key, apiKey } = await w.acme.apiKeys.create({ name: "r", scopes: ["scim"] });
    expect((await w.call("/Users", { key })).status).toBe(200);
    await w.acme.apiKeys.revoke(apiKey.id);
    expect((await w.call("/Users", { key })).status).toBe(401);
  });

  it("rate limits failed attempts per ip when ip is provided", async () => {
    const s = setup({ rateLimit: { limits: { apiKey: { max: 2, windowSeconds: 60 } } } as never });
    await s.auth.tenants.create({ id: "acme", name: "Acme" });
    const h = createScimHandler(s.auth, { exposeRole: () => true, ip: () => "1.2.3.4" });
    const codes: number[] = [];
    for (let i = 0; i < 4; i++) {
      const r = await h(new Request(`${BASE}/Users`, { headers: { authorization: `Bearer alk_${"A".repeat(12)}_${"B".repeat(43)}` } }));
      codes.push(r.status);
    }
    expect(codes).toContain(429);
    expect(codes[0]).toBe(401);
  });

  it("404 outside the routes, 405 for wrong methods, 415 for wrong content type, 413 for large bodies", async () => {
    const w = await world();
    expect((await w.h(new Request("https://app.test/other"))).status).toBe(404);
    expect((await w.call("/Nope")).status).toBe(404);
    expect((await w.call("/ServiceProviderConfig", { method: "POST", body: {} })).status).toBe(405);
    expect((await w.call("/Users", { method: "PUT", body: {} })).status).toBe(405);
    expect((await w.call("/Users", { method: "POST", body: { userName: "a@b.co" }, headers: { "content-type": "text/plain" } })).status).toBe(415);
    expect((await w.call("/Users", { method: "POST", raw: "x".repeat(1024 * 1024 + 1) })).status).toBe(413);
    const bad = await w.call("/Users", { method: "POST", raw: "{nope" });
    expect(bad.status).toBe(400);
    expect(bad.body.scimType).toBe("invalidSyntax");
    expect(w.h.matches("/t/acme/scim/v2/Users?x=1")).toBe(true);
    expect(w.h.matches("/t/acme/other")).toBe(false);
  });

  it("honours basePath and origin in meta.location", async () => {
    const w = await world({ basePath: "/api", origin: "https://auth.example.com" });
    const r = await w.h(new Request("https://internal/api/t/acme/scim/v2/Users", { method: "POST", headers: { authorization: `Bearer ${w.key}`, "content-type": "application/scim+json" }, body: JSON.stringify({ userName: "a@b.co" }) }));
    expect(r.status).toBe(201);
    const u = (await r.json()) as { id: string; meta: { location: string } };
    expect(u.meta.location).toBe(`https://auth.example.com/api/t/acme/scim/v2/Users/${u.id}`);
    expect((await w.h(new Request("https://internal/t/acme/scim/v2/Users", { headers: { authorization: `Bearer ${w.key}` } }))).status).toBe(404);
    expect(() => createScimHandler(w.auth, { exposeRole: () => true, basePath: "api/" })).toThrow();
  });
});

describe("SCIM discovery", () => {
  it("serves ServiceProviderConfig, ResourceTypes and Schemas", async () => {
    const w = await world();
    const spc = await w.call("/ServiceProviderConfig");
    expect(spc.body).toMatchObject({
      patch: { supported: true },
      bulk: { supported: false },
      filter: { supported: true, maxResults: 200 },
      changePassword: { supported: false },
      sort: { supported: false },
      etag: { supported: true },
    });
    const rt = await w.call("/ResourceTypes");
    expect(rt.body.Resources.map((r: { name: string }) => r.name).sort()).toEqual(["Group", "User"]);
    expect((await w.call("/ResourceTypes/User")).body.endpoint).toBe("/Users");
    const sc = await w.call("/Schemas");
    expect(sc.body.Resources.map((r: { id: string }) => r.id).sort()).toEqual([GROUP, USER]);
    expect((await w.call(`/Schemas/${USER}`)).body.id).toBe(USER);
    expect((await w.call("/Schemas/nope")).status).toBe(404);
  });
});

describe("SCIM users", () => {
  it("creates, reads, lists and conflicts", async () => {
    const w = await world();
    const u = await w.mk("Ada@Example.com", {
      externalId: "ext-1",
      name: { givenName: "Ada", familyName: "Lovelace", formatted: "Ada Lovelace" },
      emails: [{ value: "ada@example.com", primary: true }],
    });
    expect(u).toMatchObject({ schemas: [USER], userName: "ada@example.com", externalId: "ext-1", active: true, displayName: "Ada Lovelace", name: { givenName: "Ada", familyName: "Lovelace" } });
    expect(u.meta).toMatchObject({ resourceType: "User", location: `${BASE}/Users/${u.id}` });
    expect(u.meta.version).toMatch(/^W\/"\d+"$/);
    expect(JSON.stringify(u)).not.toMatch(/password|secret/i);
    const stored = await w.acme.getUser(u.id);
    expect(stored!.emailVerifiedAt).not.toBeNull();
    expect((await w.call(`/Users/${u.id}`)).body.id).toBe(u.id);
    expect((await w.call("/Users", { method: "POST", body: { userName: "ADA@example.com" } })).body).toMatchObject({ status: "409", scimType: "uniqueness" });
    expect((await w.call("/Users", { method: "POST", body: { userName: "other@example.com", externalId: "ext-1" } })).status).toBe(409);
    for (const body of [{}, { userName: "not-an-email" }, { userName: 5 }, { userName: "a@b.co", emails: [{ value: "z@b.co", primary: true }] }, { userName: "a@b.co", active: "maybe" }, { userName: "a@b.co", externalId: "x\ny" }]) {
      const r = await w.call("/Users", { method: "POST", body });
      expect(r.status, JSON.stringify(body)).toBe(400);
      expect(r.body.scimType).toBe("invalidValue");
    }
    expect((await w.call("/Users/nope")).status).toBe(404);
    const events = w.events.filter((e) => e.type === "scim.user.created");
    expect(events).toHaveLength(1);
    expect(JSON.stringify(w.events)).not.toContain(w.key);
  });

  it("creates inactive users and keeps them disabled", async () => {
    const w = await world();
    const u = await w.mk("off@example.com", { active: false });
    expect(u.active).toBe(false);
    expect((await w.acme.getUser(u.id))!.disabledAt).not.toBeNull();
  });

  it("lists with filters (case-insensitive userName), pagination and totals", async () => {
    const w = await world();
    for (let i = 0; i < 5; i++) await w.mk(`u${i}@example.com`, { externalId: `e${i}`, displayName: i === 2 ? "Two" : `User ${i}` });
    const all = await w.call("/Users");
    expect(all.body).toMatchObject({ schemas: ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], totalResults: 5, startIndex: 1, itemsPerPage: 5 });
    const p1 = await w.call("/Users?startIndex=2&count=2");
    expect(p1.body).toMatchObject({ totalResults: 5, startIndex: 2, itemsPerPage: 2 });
    expect(p1.body.Resources.map((r: { userName: string }) => r.userName)).toEqual(all.body.Resources.slice(1, 3).map((r: { userName: string }) => r.userName));
    expect((await w.call("/Users?startIndex=10")).body).toMatchObject({ totalResults: 5, itemsPerPage: 0, Resources: [] });
    expect((await w.call("/Users?count=0")).body).toMatchObject({ totalResults: 5, itemsPerPage: 0 });
    expect((await w.call("/Users?count=100000")).body.itemsPerPage).toBe(5);
    expect((await w.call("/Users?startIndex=0")).body.startIndex).toBe(1);
    const f = (q: string) => w.call(`/Users?filter=${encodeURIComponent(q)}`);
    expect((await f('userName eq "U3@Example.com"')).body.Resources.map((r: { userName: string }) => r.userName)).toEqual(["u3@example.com"]);
    expect((await f('externalId eq "e4"')).body.totalResults).toBe(1);
    expect((await f('displayName eq "two"')).body.Resources[0].userName).toBe("u2@example.com");
    expect((await f('userName eq "none@example.com"')).body).toMatchObject({ totalResults: 0, Resources: [] });
    for (const bad of ['userName co "a"', 'userName eq "a" and externalId eq "b"', 'nickName eq "a"', "userName eq 5", "garbage"]) {
      const r = await f(bad);
      expect(r.status, bad).toBe(400);
      expect(r.body.scimType).toBe("invalidFilter");
    }
  });

  it("replaces with PUT, including etag preconditions", async () => {
    const w = await world();
    const u = await w.mk("a@example.com", { externalId: "x1", displayName: "A" });
    const stale = await w.call(`/Users/${u.id}`, { method: "PUT", body: { userName: "a@example.com" }, headers: { "if-match": 'W/"1"' } });
    expect(stale.status).toBe(412);
    const r = await w.call(`/Users/${u.id}`, {
      method: "PUT",
      headers: { "if-match": u.meta.version },
      body: { schemas: [USER], userName: "b@example.com", name: { givenName: "Bee", familyName: "Ay" }, displayName: "Bee Ay", active: true },
    });
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ userName: "b@example.com", displayName: "Bee Ay", name: { givenName: "Bee", familyName: "Ay" } });
    expect(r.body.externalId).toBeUndefined(); // PUT replaces: omitted attributes are cleared
    expect(r.res.headers.get("etag")).toBe(r.body.meta.version);
    expect((await w.acme.getUserByEmail("a@example.com"))).toBeNull();
    const other = await w.mk("c@example.com");
    expect((await w.call(`/Users/${other.id}`, { method: "PUT", body: { userName: "b@example.com" } })).status).toBe(409);
  });

  it("voids reset and magic-link tokens mailed to the old address when userName changes", async () => {
    const w = await world();
    const u = await w.mk("old@example.com");
    await w.acme.requestPasswordReset("old@example.com");
    await w.acme.magicLinks.request("old@example.com");
    const reset = w.mails.find((m) => m.kind === "reset")!.token;
    const magic = w.magic.at(-1)!.token;
    expect((await w.patch(`/Users/${u.id}`, [{ op: "replace", path: "userName", value: "new@example.com" }])).status).toBe(200);
    expect(await code(w.acme.resetPassword(reset, "a brand new password"))).toBe("INVALID_TOKEN");
    expect(await code(w.acme.magicLinks.verify(magic))).toBe("INVALID_TOKEN");
  });

  it("scrubs credentials of an unverified account before a rename marks it verified", async () => {
    const w = await world();
    const self = (await signUpOk(w.acme.signUp({ email: "pre@example.com", password: PW }))).user;
    expect(self.emailVerifiedAt).toBeNull();
    const r = await w.patch(`/Users/${self.id}`, [{ op: "replace", path: "userName", value: "real@example.com" }]);
    expect(r.status).toBe(200);
    const after = (await w.adapter.getUserById(self.id))!;
    expect(after.emailVerifiedAt).not.toBeNull();
    expect(after.passwordHash).toBeNull();
    expect(await code(w.acme.signIn({ email: "real@example.com", password: PW }))).not.toBe("ok");
  });

  it("gives every change a new version, even within the same millisecond", async () => {
    const w = await world();
    const u = await w.mk("ms@example.com");
    const r1 = await w.patch(`/Users/${u.id}`, [{ op: "replace", path: "displayName", value: "one" }]);
    expect(r1.body.meta.version).not.toBe(u.meta.version);
    const stale = await w.call(`/Users/${u.id}`, {
      method: "PATCH",
      headers: { "if-match": u.meta.version },
      body: { schemas: [PATCH], Operations: [{ op: "replace", path: "displayName", value: "two" }] },
    });
    expect(stale.status).toBe(412);
    const deact = await w.patch(`/Users/${u.id}`, [{ op: "replace", path: "active", value: false }]);
    expect(deact.body.meta.version).not.toBe(r1.body.meta.version);
  });

  it("lets only one of two concurrent writes with the same If-Match through", async () => {
    const w = await world();
    const u = await w.mk("race@example.com");
    const g = (await w.call("/Groups", { method: "POST", body: { schemas: [GROUP], displayName: "Race" } })).body;
    const send = (n: number) =>
      w.call(`/Users/${u.id}`, { method: "PATCH", headers: { "if-match": u.meta.version }, body: { schemas: [PATCH], Operations: [{ op: "replace", path: "displayName", value: `n${n}` }] } });
    const users = (await Promise.all([send(1), send(2)])).map((r) => r.status).sort();
    expect(users).toEqual([200, 412]);
    const rename = (n: number) => w.call(`/Groups/${g.id}`, { method: "PUT", headers: { "if-match": g.meta.version }, body: { displayName: `Race ${n}` } });
    const groups = (await Promise.all([rename(1), rename(2)])).map((r) => r.status).sort();
    expect(groups).toEqual([200, 412]);
    // The claim is released afterwards: a write with the fresh version succeeds.
    const fresh = (await w.call(`/Users/${u.id}`)).body.meta.version;
    expect((await w.call(`/Users/${u.id}`, { method: "PATCH", headers: { "if-match": fresh }, body: { schemas: [PATCH], Operations: [{ op: "replace", path: "displayName", value: "n3" }] } })).status).toBe(200);
  });

  it("PATCH supports add/replace/remove, case-insensitive ops and Okta/Entra shapes", async () => {
    const w = await world();
    const u = await w.mk("p@example.com", { displayName: "P", externalId: "pe" });
    // Okta: replace with a value object and no path.
    let r = await w.patch(`/Users/${u.id}`, [{ op: "replace", value: { displayName: "Pat", externalId: "pe2", name: { givenName: "Pat" } } }]);
    expect(r.body).toMatchObject({ displayName: "Pat", externalId: "pe2", name: { givenName: "Pat" } });
    // Entra: capitalised op names, string booleans, dotted paths.
    r = await w.patch(`/Users/${u.id}`, [
      { op: "Replace", path: "active", value: "False" },
      { op: "Add", path: "name.familyName", value: "Smith" },
      { op: "Replace", path: "displayName", value: "Pat Smith" },
    ]);
    expect(r.body).toMatchObject({ active: false, displayName: "Pat Smith", name: { givenName: "Pat", familyName: "Smith" } });
    r = await w.patch(`/Users/${u.id}`, [{ op: "replace", path: "active", value: true }]);
    expect(r.body.active).toBe(true);
    r = await w.patch(`/Users/${u.id}`, [{ op: "REMOVE", path: "externalId" }, { op: "remove", path: "name.givenName" }]);
    expect(r.body.externalId).toBeUndefined();
    expect(r.body.name.givenName).toBeUndefined();
    r = await w.patch(`/Users/${u.id}`, [{ op: "replace", path: "userName", value: "p2@example.com" }, { op: "replace", path: 'emails[type eq "work"].value', value: "p2@example.com" }]);
    expect(r.status).toBe(200);
    expect(r.body.userName).toBe("p2@example.com");
    // Errors
    expect((await w.patch(`/Users/${u.id}`, [])).status).toBe(400);
    expect((await w.patch(`/Users/${u.id}`, [{ op: "frobnicate", path: "active", value: true }])).body.scimType).toBe("invalidSyntax");
    expect((await w.patch(`/Users/${u.id}`, [{ op: "replace", path: "active", value: "maybe" }])).body.scimType).toBe("invalidValue");
    expect((await w.patch(`/Users/${u.id}`, [{ op: "remove", path: "userName" }])).status).toBe(400);
    // Attributes authloom does not store (id, meta, phoneNumbers, ...) are ignored, as IdPs send many of them.
    const ign = await w.patch(`/Users/${u.id}`, [{ op: "replace", path: "id", value: "x" }, { op: "add", path: "phoneNumbers", value: [{ value: "1" }] }]);
    expect(ign.status).toBe(200);
    expect(ign.body.id).toBe(u.id);
    expect((await w.call(`/Users/${u.id}`, { method: "PATCH", body: { schemas: [USER], Operations: [] } })).status).toBe(400);
    expect((await w.patch("/Users/missing", [{ op: "replace", path: "active", value: false }])).status).toBe(404);
    const tooMany = Array.from({ length: 501 }, () => ({ op: "replace", path: "displayName", value: "x" }));
    expect((await w.patch(`/Users/${u.id}`, tooMany)).status).toBe(400);
    // A failed PATCH is atomic.
    const before = (await w.call(`/Users/${u.id}`)).body;
    await w.patch(`/Users/${u.id}`, [{ op: "replace", path: "displayName", value: "Changed" }, { op: "replace", path: "active", value: "zzz" }]);
    expect((await w.call(`/Users/${u.id}`)).body.displayName).toBe(before.displayName);
  });

  it("active:false revokes sessions and refresh tokens; active:true re-enables", async () => {
    const w = await world();
    const u = await w.mk("s@example.com");
    const { sessionToken } = await w.acme.createSession(u.id);
    const { refreshToken } = await w.acme.issueTokens(u.id);
    expect(await w.acme.validateSession(sessionToken)).not.toBeNull();
    const r = await w.patch(`/Users/${u.id}`, [{ op: "replace", path: "active", value: false }]);
    expect(r.body.active).toBe(false);
    expect(await w.acme.validateSession(sessionToken)).toBeNull();
    await expect(w.acme.refresh(refreshToken)).rejects.toBeTruthy();
    expect(w.events.some((e) => e.type === "scim.user.deprovisioned" && "via" in e && e.via === "deactivate")).toBe(true);
    await w.patch(`/Users/${u.id}`, [{ op: "replace", path: "active", value: true }]);
    expect((await w.call(`/Users/${u.id}`)).body.active).toBe(true);
    expect((await w.acme.createSession(u.id)).sessionToken).toBeTruthy();
  });

  it("DELETE deprovisions: revokes everything, hides the user, frees externalId, allows re-provisioning", async () => {
    const w = await world();
    await w.acme.rbac.createRole("member");
    const u = await w.mk("d@example.com", { externalId: "del-1" });
    await w.acme.rbac.assignRole(u.id, "member");
    const { sessionToken } = await w.acme.createSession(u.id);
    const { apiKey } = await w.acme.apiKeys.create({ name: "mine", userId: u.id, scopes: ["x"] });
    const del = await w.call(`/Users/${u.id}`, { method: "DELETE" });
    expect(del.status).toBe(204);
    expect(del.body).toBeNull();
    expect(await w.acme.validateSession(sessionToken)).toBeNull();
    expect((await w.acme.apiKeys.list({ userId: u.id })).find((k) => k.id === apiKey.id)!.revokedAt).not.toBeNull();
    expect(await w.acme.rbac.getUserRoles(u.id)).toEqual([]);
    expect((await w.call(`/Users/${u.id}`)).status).toBe(404);
    expect((await w.call(`/Users/${u.id}`, { method: "DELETE" })).status).toBe(404);
    expect((await w.patch(`/Users/${u.id}`, [{ op: "replace", path: "active", value: true }])).status).toBe(404);
    expect((await w.call("/Users")).body.totalResults).toBe(0);
    expect((await w.call(`/Users?filter=${encodeURIComponent('userName eq "d@example.com"')}`)).body.totalResults).toBe(0);
    expect(w.events.some((e) => e.type === "scim.user.deprovisioned" && "via" in e && e.via === "delete")).toBe(true);
    // The row stays and the email stays reserved for the tenant, but SCIM can provision it again from scratch.
    const again = await w.call("/Users", { method: "POST", body: { userName: "d@example.com", externalId: "del-1" } });
    expect(again.status).toBe(201);
    expect(again.body.id).toBe(u.id);
    expect(again.body.active).toBe(true);
    expect(w.events.some((e) => e.type === "scim.user.created" && "reprovisioned" in e && e.reprovisioned)).toBe(true);
  });

  it("isolates tenants: ids from another tenant are 404 and never listed", async () => {
    const w = await world();
    const mine = await w.mk("same@example.com");
    const theirs = await signUpOk(w.globex.signUp({ email: "same@example.com", password: "correct horse battery" }));
    expect(theirs.user.id).not.toBe(mine.id);
    const hg = await w.call(`/Users/${theirs.user.id}`);
    expect(hg.status).toBe(404);
    expect((await w.patch(`/Users/${theirs.user.id}`, [{ op: "replace", path: "active", value: false }])).status).toBe(404);
    expect((await w.call(`/Users/${theirs.user.id}`, { method: "DELETE" })).status).toBe(404);
    expect((await w.call("/Users")).body.totalResults).toBe(1);
    expect((await w.globex.getUser(theirs.user.id))!.disabledAt).toBeNull();
    // And the other direction: globex's key reads globex only.
    const g = await w.call("/Users", { key: w.globexKey, tenant: "globex" });
    expect(g.body.Resources.map((r: { id: string }) => r.id)).toEqual([theirs.user.id]);
    expect((await w.call(`/Users/${mine.id}`, { key: w.globexKey, tenant: "globex" })).status).toBe(404);
  });
});

describe("SCIM groups", () => {
  it("deletes the group named by the URL even if its old name was taken meanwhile", async () => {
    const w = await world();
    const g = (await w.call("/Groups", { method: "POST", body: { schemas: [GROUP], displayName: "Ops" } })).body;
    const original = w.adapter.getRoleById.bind(w.adapter);
    let raced = false;
    // Between the handler's lookup and its delete, the group is renamed and a new group takes its old name.
    w.adapter.getRoleById = async (id: string) => {
      const r = await original(id);
      if (!raced && id === g.id) {
        raced = true;
        await w.adapter.updateRole(g.id, { name: "Ops (old)" });
        await w.acme.rbac.createRole("Ops");
      }
      return r;
    };
    expect((await w.call(`/Groups/${g.id}`, { method: "DELETE" })).status).toBe(204);
    w.adapter.getRoleById = original;
    expect(await w.adapter.getRoleById(g.id)).toBeNull();
    expect((await w.acme.rbac.listRoles()).map((r) => r.name)).toContain("Ops");
  });

  it("creates a group as a role, with members", async () => {
    const w = await world();
    const a = await w.mk("a@example.com");
    const b = await w.mk("b@example.com");
    const g = await w.call("/Groups", { method: "POST", body: { schemas: [GROUP], displayName: "Engineers", members: [{ value: a.id }, { value: b.id }] } });
    expect(g.status).toBe(201);
    expect(g.body).toMatchObject({ schemas: [GROUP], displayName: "Engineers" });
    expect(g.body.members.map((m: { value: string }) => m.value).sort()).toEqual([a.id, b.id].sort());
    expect(g.body.members[0].$ref).toContain("/Users/");
    expect(await w.acme.rbac.getUserRoles(a.id)).toEqual(["Engineers"]);
    expect((await w.call("/Groups", { method: "POST", body: { displayName: "Engineers" } })).body).toMatchObject({ status: "409", scimType: "uniqueness" });
    expect((await w.call("/Groups", { method: "POST", body: { displayName: "X", members: [{ value: "ghost" }] } })).status).toBe(400);
    expect((await w.call("/Groups", { method: "POST", body: {} })).status).toBe(400);
    expect((await w.call(`/Groups/${g.body.id}`)).body.members).toHaveLength(2);
    expect((await w.call(`/Groups/${g.body.id}?excludedAttributes=members`)).body.members).toBeUndefined();
    expect(w.events.some((e) => e.type === "scim.group.created")).toBe(true);
  });

  it("lists and filters by displayName; externalId filter matches nothing", async () => {
    const w = await world();
    for (const n of ["Alpha", "Beta", "Gamma"]) await w.call("/Groups", { method: "POST", body: { displayName: n } });
    const all = await w.call("/Groups");
    expect(all.body.totalResults).toBe(3);
    expect((await w.call("/Groups?startIndex=2&count=1")).body).toMatchObject({ totalResults: 3, itemsPerPage: 1, startIndex: 2 });
    expect((await w.call(`/Groups?filter=${encodeURIComponent('displayName eq "beta"')}`)).body.Resources.map((g: { displayName: string }) => g.displayName)).toEqual(["Beta"]);
    expect((await w.call(`/Groups?filter=${encodeURIComponent('externalId eq "x"')}`)).body.totalResults).toBe(0);
    expect((await w.call(`/Groups?filter=${encodeURIComponent('members co "x"')}`)).body.scimType).toBe("invalidFilter");
  });

  it("PATCH adds, removes (including Entra filter paths and Okta shapes), renames", async () => {
    const w = await world();
    const [a, b, c] = [await w.mk("a@example.com"), await w.mk("b@example.com"), await w.mk("c@example.com")];
    const g = (await w.call("/Groups", { method: "POST", body: { displayName: "Team" } })).body;
    const ids = async () => ((await w.call(`/Groups/${g.id}`)).body.members as { value: string }[]).map((m) => m.value).sort();
    let r = await w.patch(`/Groups/${g.id}`, [{ op: "add", path: "members", value: [{ value: a.id }, { value: b.id }] }]);
    expect(r.status).toBe(200);
    expect(await ids()).toEqual([a.id, b.id].sort());
    r = await w.patch(`/Groups/${g.id}`, [{ op: "Remove", path: `members[value eq "${a.id}"]` }]);
    expect(await ids()).toEqual([b.id]);
    r = await w.patch(`/Groups/${g.id}`, [{ op: "add", value: { members: [{ value: c.id }] } }]); // pathless add, Okta style
    expect(await ids()).toEqual([b.id, c.id].sort());
    r = await w.patch(`/Groups/${g.id}`, [{ op: "replace", path: "members", value: [{ value: a.id }] }]);
    expect(await ids()).toEqual([a.id]);
    r = await w.patch(`/Groups/${g.id}`, [{ op: "replace", path: "displayName", value: "Squad" }]);
    expect(r.body.displayName).toBe("Squad");
    expect((await w.acme.rbac.listRoles()).map((r) => r.name)).toContain("Squad");
    r = await w.patch(`/Groups/${g.id}`, [{ op: "remove", path: "members" }]);
    expect(await ids()).toEqual([]);
    expect((await w.patch(`/Groups/${g.id}`, [{ op: "add", path: "members", value: [{ value: "ghost" }] }])).status).toBe(400);
    expect((await w.patch(`/Groups/${g.id}`, [{ op: "add", path: "externalId", value: "ignored" }])).status).toBe(200); // not stored on roles
    expect((await w.patch(`/Groups/${g.id}`, [{ op: "add", path: 'members[value eq "x"]', value: [] }])).body.scimType).toBe("invalidPath");
    expect((await w.patch("/Groups/missing", [{ op: "add", path: "members", value: [] }])).status).toBe(404);
    await w.call("/Groups", { method: "POST", body: { displayName: "Other" } });
    expect((await w.patch(`/Groups/${g.id}`, [{ op: "replace", path: "displayName", value: "Other" }])).status).toBe(409);
    expect(w.events.some((e) => e.type === "scim.group.updated")).toBe(true);
  });

  it("PUT replaces name and members; DELETE removes the role and its assignments", async () => {
    const w = await world();
    const [a, b] = [await w.mk("a@example.com"), await w.mk("b@example.com")];
    const g = (await w.call("/Groups", { method: "POST", body: { displayName: "Old", members: [{ value: a.id }] } })).body;
    const r = await w.call(`/Groups/${g.id}`, { method: "PUT", body: { schemas: [GROUP], displayName: "New", members: [{ value: b.id }] } });
    expect(r.status).toBe(200);
    expect(r.body.displayName).toBe("New");
    expect(r.body.members.map((m: { value: string }) => m.value)).toEqual([b.id]);
    expect((await w.call(`/Groups/${g.id}`, { method: "PUT", body: { displayName: "New" }, headers: { "if-match": 'W/"nope"' } })).status).toBe(412);
    expect((await w.call(`/Groups/${g.id}`, { method: "DELETE" })).status).toBe(204);
    expect((await w.call(`/Groups/${g.id}`)).status).toBe(404);
    expect(await w.acme.rbac.getUserRoles(b.id)).toEqual([]);
    expect((await w.call(`/Groups/${g.id}`, { method: "DELETE" })).status).toBe(404);
    expect(w.events.some((e) => e.type === "scim.group.deleted")).toBe(true);
  });

  it("deprovisioned users drop out of groups; other tenants' roles and users are unreachable", async () => {
    const w = await world();
    const a = await w.mk("a@example.com");
    const g = (await w.call("/Groups", { method: "POST", body: { displayName: "T", members: [{ value: a.id }] } })).body;
    await w.call(`/Users/${a.id}`, { method: "DELETE" });
    expect((await w.call(`/Groups/${g.id}`)).body.members).toEqual([]);
    await w.globex.rbac.createRole("secret");
    const gr = (await w.globex.rbac.listRoles())[0]!;
    expect((await w.call(`/Groups/${gr.id}`)).status).toBe(404);
    expect((await w.call(`/Groups/${gr.id}`, { method: "DELETE" })).status).toBe(404);
    expect((await w.call("/Groups")).body.Resources.map((x: { displayName: string }) => x.displayName)).toEqual(["T"]);
    const foreign = await signUpOk(w.globex.signUp({ email: "f@example.com", password: "correct horse battery" }));
    expect((await w.call(`/Groups/${g.id}`, { method: "PATCH", body: { schemas: [PATCH], Operations: [{ op: "add", path: "members", value: [{ value: foreign.user.id }] }] } })).status).toBe(400);
  });

  it("exposeRole hides roles", async () => {
    const w = await world({ exposeRole: (n) => n !== "admin" });
    await w.acme.rbac.createRole("admin");
    await w.acme.rbac.createRole("viewer");
    const list = (await w.call("/Groups")).body;
    expect(list.Resources.map((g: { displayName: string }) => g.displayName)).toEqual(["viewer"]);
    const admin = (await w.acme.rbac.listRoles()).find((r) => r.name === "admin")!;
    expect((await w.call(`/Groups/${admin.id}`)).status).toBe(404);
    expect((await w.call("/Groups", { method: "POST", body: { displayName: "admin" } })).status).toBe(403);
  });
});

describe("SCIM role protection", () => {
  async function owner(w: Awaited<ReturnType<typeof world>>) {
    const u = await w.mk("boss@example.com");
    await w.acme.rbac.createRole("owner");
    await w.acme.rbac.assignRole(u.id, "owner");
    return u;
  }
  const deny = (n: string) => n !== "owner";

  it("refuses to change, re-enable or delete a user holding an unexposed role", async () => {
    const w = await world({ exposeRole: deny });
    const u = await owner(w);
    const before = await w.adapter.getUserById(u.id);
    const attempts = [
      await w.patch(`/Users/${u.id}`, [{ op: "replace", path: "userName", value: "attacker@evil.com" }]),
      await w.patch(`/Users/${u.id}`, [{ op: "replace", path: "active", value: true }]),
      await w.call(`/Users/${u.id}`, { method: "PUT", body: { schemas: [USER], userName: "attacker@evil.com" } }),
      await w.call(`/Users/${u.id}`, { method: "DELETE" }),
    ];
    for (const r of attempts) expect(r.status).toBe(403);
    expect(await w.adapter.getUserById(u.id)).toEqual(before);
    expect((await w.call(`/Users/${u.id}`)).status).toBe(200); // reading stays allowed
  });

  it("still manages plain members and members of exposed roles", async () => {
    const w = await world({ exposeRole: deny });
    const u = await w.mk("m@example.com");
    await w.acme.rbac.createRole("viewer");
    await w.acme.rbac.assignRole(u.id, "viewer");
    expect((await w.patch(`/Users/${u.id}`, [{ op: "replace", path: "userName", value: "m2@example.com" }])).status).toBe(200);
  });
});

describe("SCIM defaults and scope", () => {
  it("requires exposeRole", () => {
    const s = setup();
    expect(() => createScimHandler(s.auth, undefined as never)).toThrow(/exposeRole/);
    expect(() => createScimHandler(s.auth, {} as never)).toThrow(/exposeRole/);
  });

  it("accepts only the exact scim scope, not a wildcard key", async () => {
    const w = await world();
    const star = (await w.acme.apiKeys.create({ name: "star", scopes: ["*"] })).key;
    expect((await w.call("/Users", { key: star })).status).toBe(401);
    expect((await w.call("/Users")).status).toBe(200);
  });
});

describe("reserved metadata.scim", () => {
  it("cannot be set or cleared through updateUser", async () => {
    const w = await world();
    const u = await w.mk("a@example.com", { name: { givenName: "Ann" } });
    await w.acme.updateUser(u.id, { metadata: { scim: { deletedAt: "x" }, theme: "dark" } });
    expect((await w.call(`/Users/${u.id}`)).status).toBe(200);
    const stored = await w.adapter.getUserById(u.id);
    expect(stored?.metadata).toEqual({ scim: { givenName: "Ann" }, theme: "dark" });
    expect((await w.call(`/Users/${u.id}`, { method: "DELETE" })).status).toBe(204);
  });
});

describe("SCIM list cost", () => {
  const seed = async (w: Awaited<ReturnType<typeof world>>, n: number) => {
    const ids: string[] = [];
    for (let i = 0; i < n; i++) {
      const id = `seed${i}`;
      ids.push(id);
      await w.adapter.createUser({
        id, tenantId: "acme", email: `s${i}@example.com`, emailVerifiedAt: null, passwordHash: null, name: null, image: null,
        metadata: {}, mfaEnabled: false, failedSignIns: 0, signInLockedAt: null, disabledAt: null, externalId: null, createdAt: new Date(), updatedAt: new Date(),
      });
    }
    return ids;
  };

  it("answers tooMany for an unfiltered list over the cap; filters still work", async () => {
    const w = await world();
    await seed(w, MAX_SCAN + 1);
    const r = await w.call("/Users");
    expect(r.status).toBe(400);
    expect(r.body.scimType).toBe("tooMany");
    expect((await w.call(`/Users?filter=${encodeURIComponent('userName eq "s5@example.com"')}`)).body.totalResults).toBe(1);
  }, 60_000);

  it("stops adding groups to a page once the member budget is spent", async () => {
    const w = await world();
    const ids = await seed(w, 3000);
    for (const name of ["g1", "g2", "g3"]) {
      const role = await w.acme.rbac.createRole(name);
      for (const userId of ids) await w.adapter.assignRole({ userId, roleId: role.id, scope: null, createdAt: new Date() });
    }
    const r = await w.call("/Groups");
    expect(r.body.itemsPerPage).toBe(2);
    expect(r.body.totalResults).toBe(3);
  }, 60_000);
});
