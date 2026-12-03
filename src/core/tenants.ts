import { AdapterConflictError } from "../adapter.js";
import type { TenantAdmin } from "../config.js";
import { AuthloomError } from "../errors.js";
import type { Tenant } from "../types.js";
import { defaultTenantSettings } from "../settings.js";
import { isValidTenantId, type AuthloomInternals } from "./context.js";
import { mergeSettings } from "./org.js";

export function createTenants(internals: AuthloomInternals): TenantAdmin {
  const { adapter, now, defaultTenantId } = internals;

  return {
    async create(input) {
      await internals.ensureTenant(defaultTenantId);
      if (!isValidTenantId(input?.id)) {
        throw new AuthloomError("CONFIG_ERROR", "Tenant id must match /^[a-z0-9][a-z0-9_-]{0,62}$/");
      }
      if (typeof input.name !== "string" || !input.name.trim()) throw new AuthloomError("CONFIG_ERROR", "Tenant name is required");
      if (await adapter.getTenant(input.id)) throw new AuthloomError("TENANT_EXISTS", `Tenant already exists: ${input.id}`);
      const t = now();
      try {
        return await adapter.createTenant({ id: input.id, name: input.name, metadata: input.metadata ?? {}, settings: defaultTenantSettings(), createdAt: t, updatedAt: t });
      } catch (e) {
        if (e instanceof AdapterConflictError) throw new AuthloomError("TENANT_EXISTS", `Tenant already exists: ${input.id}`);
        throw e;
      }
    },
    async get(id) {
      await internals.ensureTenant(defaultTenantId);
      return typeof id === "string" ? adapter.getTenant(id) : null;
    },
    async list() {
      await internals.ensureTenant(defaultTenantId);
      return adapter.listTenants();
    },
    async update(id, patch) {
      await internals.ensureTenant(defaultTenantId);
      const next: Partial<Pick<Tenant, "name" | "metadata">> = {};
      if (patch.name !== undefined) next.name = patch.name;
      if (patch.metadata !== undefined) next.metadata = patch.metadata;
      const updated = typeof id === "string" ? await adapter.updateTenant(id, { ...next, updatedAt: now() }) : null;
      if (!updated) throw new AuthloomError("TENANT_NOT_FOUND", `Tenant not found: ${String(id)}`);
      return updated;
    },
    async updateSettings(id, patch) {
      await internals.ensureTenant(defaultTenantId);
      const tenant = typeof id === "string" ? await adapter.getTenant(id) : null;
      if (!tenant) throw new AuthloomError("TENANT_NOT_FOUND", `Tenant not found: ${String(id)}`);
      const settings = await mergeSettings(internals, tenant, patch);
      const updated = await adapter.updateTenant(id, { settings, updatedAt: now() });
      if (!updated) throw new AuthloomError("TENANT_NOT_FOUND", `Tenant not found: ${String(id)}`);
      return updated;
    },
    async delete(id) {
      if (id === defaultTenantId) throw new AuthloomError("CONFIG_ERROR", "The default tenant cannot be deleted");
      await internals.ensureTenant(defaultTenantId);
      if (typeof id !== "string" || !(await adapter.getTenant(id))) throw new AuthloomError("TENANT_NOT_FOUND", `Tenant not found: ${String(id)}`);
      await adapter.deleteTenant(id);
      internals.forgetTenant(id);
    },
  };
}
