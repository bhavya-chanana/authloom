import { AdapterConflictError } from "../adapter.js";
import type { Rbac } from "../config.js";
import { AuthloomError } from "../errors.js";
import type { Role } from "../types.js";
import type { AuthloomInternals } from "./context.js";

/** Does a granted permission cover the requested one? Exact, "*", or "a:*" (any depth under "a:"). */
export function permissionMatches(granted: string, requested: string): boolean {
  if (granted === "*" || granted === requested) return true;
  if (granted.endsWith(":*")) return requested.startsWith(granted.slice(0, -1));
  return false;
}

/** Roles live in one tenant; assignments may carry a finer `scope` inside it. */
export function createRbac(internals: AuthloomInternals, tenantId: string): Rbac {
  const { adapter, now, crypto } = internals;

  async function role(name: string): Promise<Role> {
    const r = await adapter.getRoleByName(tenantId, name);
    if (!r) throw new AuthloomError("ROLE_NOT_FOUND", `Role not found: ${name}`);
    return r;
  }

  async function inTenant(userId: string): Promise<boolean> {
    if (typeof userId !== "string" || !userId) return false;
    const u = await adapter.getUserById(userId);
    return !!u && u.tenantId === tenantId;
  }

  async function can(userId: string, permission: string, opts?: { scope?: string | null }): Promise<boolean> {
    if (!(await inTenant(userId))) return false;
    // Omitted scope means "unscoped assignments only", so scoped grants never leak into tenant-wide checks.
    const perms = await adapter.listUserPermissions(userId, opts?.scope ?? null);
    return perms.some((g) => permissionMatches(g, permission));
  }

  return {
    async createRole(name, opts) {
      if (await adapter.getRoleByName(tenantId, name)) throw new AuthloomError("ROLE_EXISTS", `Role already exists: ${name}`);
      let created: Role;
      try {
        created = await adapter.createRole({
          id: crypto.generateId(),
          tenantId,
          name,
          description: opts?.description ?? null,
          createdAt: now(),
        });
      } catch (e) {
        if (e instanceof AdapterConflictError) throw new AuthloomError("ROLE_EXISTS", `Role already exists: ${name}`);
        throw e;
      }
      for (const p of opts?.permissions ?? []) await adapter.addPermissionToRole(created.id, p);
      return created;
    },
    async deleteRole(name) {
      await adapter.deleteRole((await role(name)).id);
    },
    listRoles: () => adapter.listRoles(tenantId),
    async grant(roleName, ...permissions) {
      const r = await role(roleName);
      for (const p of permissions) await adapter.addPermissionToRole(r.id, p);
    },
    async revoke(roleName, ...permissions) {
      const r = await role(roleName);
      for (const p of permissions) await adapter.removePermissionFromRole(r.id, p);
    },
    async assignRole(userId, roleName, opts) {
      const r = await role(roleName);
      if (!(await inTenant(userId))) throw new AuthloomError("USER_NOT_FOUND", "User not found");
      await adapter.assignRole({ userId, roleId: r.id, scope: opts?.scope ?? null, createdAt: now() });
    },
    async removeRole(userId, roleName, opts) {
      const r = await role(roleName);
      await adapter.removeRole(userId, r.id, opts?.scope ?? null);
    },
    async getUserRoles(userId, opts) {
      if (!(await inTenant(userId))) return [];
      const rows = await adapter.listUserRoles(userId, opts?.scope);
      return [...new Set(rows.filter((x) => x.role.tenantId === tenantId).map((x) => x.role.name))];
    },
    async getUserPermissions(userId, opts) {
      if (!(await inTenant(userId))) return [];
      return adapter.listUserPermissions(userId, opts?.scope);
    },
    can,
    async assert(userId, permission, opts) {
      if (!(await can(userId, permission, opts))) throw new AuthloomError("FORBIDDEN", `Missing permission: ${permission}`);
    },
  };
}
