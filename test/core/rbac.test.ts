import { beforeEach, describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom } from "../../src/index.js";
import { permissionMatches } from "../../src/core/rbac.js";
import type { Authloom, Rbac } from "../../src/index.js";
import { signUpOk } from "./helpers.js";

describe("permissionMatches", () => {
  it.each([
    ["*", "anything:at:all", true],
    ["posts:read", "posts:read", true],
    ["posts:read", "posts:write", false],
    ["posts:*", "posts:read", true],
    ["posts:*", "posts:read:own", true],
    ["posts:*", "posts", false],
    ["posts:*", "postscript:read", false],
    ["posts", "posts:read", false],
  ])("%s vs %s", (g, r, e) => expect(permissionMatches(g, r)).toBe(e));
});

describe("rbac", () => {
  let auth: Authloom;
  let rbac: Rbac;
  let u: string;
  let u1: string;
  let u2: string;
  const PW = "correct horse battery";
  beforeEach(async () => {
    auth = createAuthloom({ adapter: memoryAdapter(), rateLimit: { limiter: false } });
    rbac = auth.rbac;
    u = (await signUpOk(auth.signUp({ email: "u@b.co", password: PW }))).user.id;
    u1 = (await signUpOk(auth.signUp({ email: "u1@b.co", password: PW }))).user.id;
    u2 = (await signUpOk(auth.signUp({ email: "u2@b.co", password: PW }))).user.id;
  });

  it("creates roles with permissions and rejects duplicates", async () => {
    await rbac.createRole("editor", { description: "Editors", permissions: ["posts:*"] });
    await expect(rbac.createRole("editor")).rejects.toMatchObject({ code: "ROLE_EXISTS" });
    expect((await rbac.listRoles()).map((r) => r.name)).toEqual(["editor"]);
    expect((await rbac.listRoles())[0]!.tenantId).toBe("default");
  });
  it("unknown roles raise ROLE_NOT_FOUND", async () => {
    for (const fn of [
      () => rbac.deleteRole("x"),
      () => rbac.grant("x", "a"),
      () => rbac.revoke("x", "a"),
      () => rbac.assignRole(u, "x"),
      () => rbac.removeRole(u, "x"),
    ]) {
      await expect(fn()).rejects.toMatchObject({ code: "ROLE_NOT_FOUND" });
    }
  });
  it("can/assert with wildcards", async () => {
    await rbac.createRole("editor", { permissions: ["posts:*"] });
    await rbac.createRole("root", { permissions: ["*"] });
    await rbac.assignRole(u1, "editor");
    await rbac.assignRole(u2, "root");
    expect(await rbac.can(u1, "posts:publish")).toBe(true);
    expect(await rbac.can(u1, "users:delete")).toBe(false);
    expect(await rbac.can(u2, "users:delete")).toBe(true);
    await expect(rbac.assert(u1, "users:delete")).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(rbac.assert(u1, "posts:read")).resolves.toBeUndefined();
    expect(await rbac.can("unknown-user", "posts:read")).toBe(false);
  });
  it("grant/revoke are idempotent", async () => {
    await rbac.createRole("r");
    await rbac.grant("r", "a:b", "a:b", "c");
    await rbac.assignRole(u, "r");
    expect((await rbac.getUserPermissions(u)).sort()).toEqual(["a:b", "c"]);
    await rbac.revoke("r", "a:b", "zzz");
    expect(await rbac.getUserPermissions(u)).toEqual(["c"]);
  });
  it("scoped assignments; unscoped assignments apply to every scope", async () => {
    await rbac.createRole("admin", { permissions: ["users:*"] });
    await rbac.createRole("viewer", { permissions: ["posts:read"] });
    await rbac.assignRole(u, "admin", { scope: "ws1" });
    await rbac.assignRole(u, "viewer");
    expect(await rbac.can(u, "users:delete", { scope: "ws1" })).toBe(true);
    expect(await rbac.can(u, "users:delete", { scope: "ws2" })).toBe(false);
    expect(await rbac.can(u, "users:delete")).toBe(false); // unscoped-only when scope omitted
    expect(await rbac.can(u, "posts:read", { scope: "ws2" })).toBe(true);
    expect((await rbac.getUserRoles(u)).sort()).toEqual(["admin", "viewer"]);
    expect(await rbac.getUserRoles(u, { scope: "ws2" })).toEqual(["viewer"]);
    expect(await rbac.getUserRoles(u, { scope: null })).toEqual(["viewer"]);
    await rbac.removeRole(u, "admin", { scope: "ws1" });
    expect(await rbac.can(u, "users:delete", { scope: "ws1" })).toBe(false);
  });
  it("deleting a role removes assignments", async () => {
    await rbac.createRole("r", { permissions: ["a"] });
    await rbac.assignRole(u, "r");
    await rbac.deleteRole("r");
    expect(await rbac.can(u, "a")).toBe(false);
    expect(await rbac.getUserRoles(u)).toEqual([]);
  });

  it("roles are per tenant and users from other tenants never pass", async () => {
    await auth.tenants.create({ id: "acme", name: "Acme" });
    const acme = auth.tenant("acme");
    const au = (await signUpOk(acme.signUp({ email: "u@b.co", password: PW }))).user.id; // same email, other tenant
    expect(au).not.toBe(u);
    await rbac.createRole("admin", { permissions: ["*"] });
    await acme.rbac.createRole("admin", { permissions: ["only:acme"] }); // same name allowed
    expect((await acme.rbac.listRoles()).map((r) => r.tenantId)).toEqual(["acme"]);
    await rbac.assignRole(u, "admin");
    await acme.rbac.assignRole(au, "admin");
    expect(await rbac.can(u, "anything")).toBe(true);
    expect(await acme.rbac.can(au, "anything")).toBe(false);
    expect(await acme.rbac.can(au, "only:acme")).toBe(true);
    // cross-tenant use is rejected
    expect(await acme.rbac.can(u, "anything")).toBe(false);
    expect(await rbac.can(au, "only:acme")).toBe(false);
    await expect(acme.rbac.assert(u, "anything")).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(acme.rbac.assignRole(u, "admin")).rejects.toMatchObject({ code: "USER_NOT_FOUND" });
    expect(await acme.rbac.getUserRoles(u)).toEqual([]);
    expect(await acme.rbac.getUserPermissions(u)).toEqual([]);
    // a role of tenant A is not visible from tenant B
    await rbac.createRole("only-default");
    await expect(acme.rbac.grant("only-default", "x")).rejects.toMatchObject({ code: "ROLE_NOT_FOUND" });
  });
});
