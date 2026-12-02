import { beforeEach, describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createRbac, permissionMatches } from "../../src/core/rbac.js";
import type { Rbac } from "../../src/config.js";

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
  let rbac: Rbac;
  beforeEach(() => {
    rbac = createRbac(memoryAdapter(), () => new Date());
  });

  it("creates roles with permissions and rejects duplicates", async () => {
    await rbac.createRole("editor", { description: "Editors", permissions: ["posts:*"] });
    await expect(rbac.createRole("editor")).rejects.toMatchObject({ code: "ROLE_EXISTS" });
    expect((await rbac.listRoles()).map((r) => r.name)).toEqual(["editor"]);
  });
  it("unknown roles raise ROLE_NOT_FOUND", async () => {
    for (const fn of [
      () => rbac.deleteRole("x"),
      () => rbac.grant("x", "a"),
      () => rbac.revoke("x", "a"),
      () => rbac.assignRole("u", "x"),
      () => rbac.removeRole("u", "x"),
    ]) {
      await expect(fn()).rejects.toMatchObject({ code: "ROLE_NOT_FOUND" });
    }
  });
  it("can/assert with wildcards", async () => {
    await rbac.createRole("editor", { permissions: ["posts:*"] });
    await rbac.createRole("root", { permissions: ["*"] });
    await rbac.assignRole("u1", "editor");
    await rbac.assignRole("u2", "root");
    expect(await rbac.can("u1", "posts:publish")).toBe(true);
    expect(await rbac.can("u1", "users:delete")).toBe(false);
    expect(await rbac.can("u2", "users:delete")).toBe(true);
    await expect(rbac.assert("u1", "users:delete")).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(rbac.assert("u1", "posts:read")).resolves.toBeUndefined();
  });
  it("grant/revoke are idempotent", async () => {
    await rbac.createRole("r");
    await rbac.grant("r", "a:b", "a:b", "c");
    await rbac.assignRole("u", "r");
    expect((await rbac.getUserPermissions("u")).sort()).toEqual(["a:b", "c"]);
    await rbac.revoke("r", "a:b", "zzz");
    expect(await rbac.getUserPermissions("u")).toEqual(["c"]);
  });
  it("tenant scoping, and global roles apply to tenants", async () => {
    await rbac.createRole("admin", { permissions: ["users:*"] });
    await rbac.createRole("viewer", { permissions: ["posts:read"] });
    await rbac.assignRole("u", "admin", { tenantId: "t1" });
    await rbac.assignRole("u", "viewer");
    expect(await rbac.can("u", "users:delete", { tenantId: "t1" })).toBe(true);
    expect(await rbac.can("u", "users:delete", { tenantId: "t2" })).toBe(false);
    expect(await rbac.can("u", "users:delete")).toBe(false); // global-only when tenant omitted
    expect(await rbac.can("u", "posts:read", { tenantId: "t2" })).toBe(true); // global applies everywhere
    expect((await rbac.getUserRoles("u")).sort()).toEqual(["admin", "viewer"]);
    expect((await rbac.getUserRoles("u", { tenantId: "t2" }))).toEqual(["viewer"]);
    expect(await rbac.getUserRoles("u", { tenantId: null })).toEqual(["viewer"]);
    await rbac.removeRole("u", "admin", { tenantId: "t1" });
    expect(await rbac.can("u", "users:delete", { tenantId: "t1" })).toBe(false);
  });
  it("deleting a role removes assignments", async () => {
    await rbac.createRole("r", { permissions: ["a"] });
    await rbac.assignRole("u", "r");
    await rbac.deleteRole("r");
    expect(await rbac.can("u", "a")).toBe(false);
    expect(await rbac.getUserRoles("u")).toEqual([]);
  });
});
