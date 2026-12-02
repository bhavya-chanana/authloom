import type { DatabaseAdapter } from "../adapter.js";
import { AdapterConflictError } from "../adapter.js";
import type { Rbac } from "../config.js";
import { KeywardError } from "../errors.js";
import type { Role } from "../types.js";
import { generateId } from "./crypto.js";

/** Does a granted permission cover the requested one? Exact, "*", or "a:*" (any depth under "a:"). */
export function permissionMatches(granted: string, requested: string): boolean {
  if (granted === "*" || granted === requested) return true;
  if (granted.endsWith(":*")) return requested.startsWith(granted.slice(0, -1));
  return false;
}

export function createRbac(adapter: DatabaseAdapter, now: () => Date): Rbac {
  async function role(name: string): Promise<Role> {
    const r = await adapter.getRoleByName(name);
    if (!r) throw new KeywardError("ROLE_NOT_FOUND", `Role not found: ${name}`);
    return r;
  }

  async function can(userId: string, permission: string, opts?: { tenantId?: string | null }): Promise<boolean> {
    // Omitted tenantId means "global only" for checks, so tenant-scoped grants never leak into global checks.
    const perms = await adapter.listUserPermissions(userId, opts?.tenantId ?? null);
    return perms.some((g) => permissionMatches(g, permission));
  }

  return {
    async createRole(name, opts) {
      if (await adapter.getRoleByName(name)) throw new KeywardError("ROLE_EXISTS", `Role already exists: ${name}`);
      let created: Role;
      try {
        created = await adapter.createRole({ id: generateId(), name, description: opts?.description ?? null, createdAt: now() });
      } catch (e) {
        if (e instanceof AdapterConflictError) throw new KeywardError("ROLE_EXISTS", `Role already exists: ${name}`);
        throw e;
      }
      for (const p of opts?.permissions ?? []) await adapter.addPermissionToRole(created.id, p);
      return created;
    },
    async deleteRole(name) {
      await adapter.deleteRole((await role(name)).id);
    },
    listRoles: () => adapter.listRoles(),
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
      await adapter.assignRole({ userId, roleId: r.id, tenantId: opts?.tenantId ?? null, createdAt: now() });
    },
    async removeRole(userId, roleName, opts) {
      const r = await role(roleName);
      await adapter.removeRole(userId, r.id, opts?.tenantId ?? null);
    },
    async getUserRoles(userId, opts) {
      const rows = await adapter.listUserRoles(userId, opts?.tenantId);
      return [...new Set(rows.map((x) => x.role.name))];
    },
    getUserPermissions: (userId, opts) => adapter.listUserPermissions(userId, opts?.tenantId),
    can,
    async assert(userId, permission, opts) {
      if (!(await can(userId, permission, opts))) throw new KeywardError("FORBIDDEN", `Missing permission: ${permission}`);
    },
  };
}
