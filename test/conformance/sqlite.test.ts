import type { DatabaseSync as Db } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { AdapterConflictError } from "../../src/adapter.js";
import { migrations, sqliteAdapter } from "../../src/adapters/sqlite/index.js";
import { defaultTenantSettings } from "../../src/settings.js";
import type { Tenant, User } from "../../src/types.js";
import { runAdapterConformance } from "./adapter-conformance.js";

// node:sqlite ships with Node 22.5+; Bun has bun:sqlite instead. Elsewhere (CI still runs Node 20) skip the suite.
const sqliteModule = await import("node:sqlite").catch(() => null);
const bunSqliteId = "bun:sqlite"; // a variable, so typecheck and Node's resolver leave it alone
const bunSqlite = sqliteModule ? null : ((await import(bunSqliteId).catch(() => null)) as { Database: typeof Db } | null);
const DatabaseSync = (sqliteModule?.DatabaseSync ?? bunSqlite?.Database) as typeof Db;
const suite = DatabaseSync ? describe : describe.skip;

const now = new Date("2026-01-01T00:00:00.000Z");
const tenant = (id = "t1"): Tenant => ({ id, name: id, metadata: {}, settings: defaultTenantSettings(), createdAt: now, updatedAt: now });
const user = (id: string, tenantId = "t1"): User => ({
  id,
  tenantId,
  email: `${id}@example.com`,
  emailVerifiedAt: null,
  passwordHash: null,
  name: null,
  image: null,
  metadata: {},
  mfaEnabled: false,
  failedSignIns: 0,
  signInLockedAt: null,
  disabledAt: null,
  externalId: null,
  createdAt: now,
  updatedAt: now,
});
const tableNames = (db: Db): string[] =>
  (db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all() as Array<{ name: string }>).map((r) => r.name);
const count = (db: Db, table: string): number =>
  (db.prepare(`SELECT count(*) AS n FROM "${table}"`).get() as { n: number }).n;

suite("sqlite adapter", () => {
  runAdapterConformance("sqlite", async () => {
    const database = new DatabaseSync(":memory:");
    const adapter = sqliteAdapter({ database });
    await adapter.migrate!();
    return { adapter, cleanup: () => adapter.close!() };
  });

  describe("sqlite specifics", () => {
    it("migrate() is idempotent and records every migration", async () => {
      const db = new DatabaseSync(":memory:");
      const a = sqliteAdapter({ database: db });
      await a.migrate!();
      await a.migrate!();
      const rows = db.prepare('SELECT id FROM "authloom_migrations" ORDER BY id').all() as Array<{ id: string }>;
      expect(rows.map((r) => r.id)).toEqual(migrations.map((m) => m.id));
      for (const t of ["tenants", "users", "accounts", "sessions", "refresh_tokens", "verification_tokens", "roles", "role_permissions", "user_roles", "mfa_factors", "recovery_codes", "passkeys", "oauth_clients", "authorization_codes", "consents"]) {
        expect(tableNames(db)).toContain(`authloom_${t}`);
      }
    });

    it("tablePrefix prefixes every table and keeps two adapters apart", async () => {
      const db = new DatabaseSync(":memory:");
      const a = sqliteAdapter({ database: db, tablePrefix: "a_" });
      const b = sqliteAdapter({ database: db, tablePrefix: "b_" });
      await a.migrate!();
      await b.migrate!();
      const names = tableNames(db);
      expect(names.filter((n) => !n.startsWith("a_") && !n.startsWith("b_") && !n.startsWith("sqlite_"))).toEqual([]);
      expect(names).toContain("a_users");
      expect(names).toContain("b_users");
      await a.createTenant(tenant());
      expect(await a.getTenant("t1")).not.toBeNull();
      expect(await b.getTenant("t1")).toBeNull();
    });

    it("rejects an invalid table prefix", () => {
      expect(() => sqliteAdapter({ database: new DatabaseSync(":memory:"), tablePrefix: 'x"; drop' })).toThrow(/Invalid table prefix/);
    });

    it("foreign-key cascades fire", async () => {
      const db = new DatabaseSync(":memory:");
      const a = sqliteAdapter({ database: db });
      await a.migrate!();
      await a.createTenant(tenant());
      await a.createUser(user("u1"));
      await a.createRole({ id: "r1", tenantId: "t1", name: "admin", description: null, createdAt: now });
      await a.addPermissionToRole("r1", "x:y");
      await a.assignRole({ userId: "u1", roleId: "r1", scope: null, createdAt: now });
      expect(count(db, "authloom_user_roles")).toBe(1);

      await a.deleteRole("r1");
      expect(count(db, "authloom_role_permissions")).toBe(0);
      expect(count(db, "authloom_user_roles")).toBe(0);

      await a.deleteTenant("t1");
      expect(count(db, "authloom_users")).toBe(0);
    });

    it("rejects rows that violate foreign keys", async () => {
      const db = new DatabaseSync(":memory:");
      const a = sqliteAdapter({ database: db });
      await a.migrate!();
      await expect(a.createUser(user("u1", "missing"))).rejects.toThrow(/FOREIGN KEY/);
    });

    it("assignRole is idempotent for NULL and non-NULL scopes, and createUser maps conflicts", async () => {
      const db = new DatabaseSync(":memory:");
      const a = sqliteAdapter({ database: db });
      await a.migrate!();
      await a.createTenant(tenant());
      await a.createUser(user("u1"));
      await a.createRole({ id: "r1", tenantId: "t1", name: "admin", description: null, createdAt: now });
      for (const scope of [null, null, "ws", "ws", ""]) {
        await a.assignRole({ userId: "u1", roleId: "r1", scope, createdAt: now });
      }
      expect(count(db, "authloom_user_roles")).toBe(3);
      const err = await a.createUser({ ...user("u2"), email: "u1@example.com" }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(AdapterConflictError);
      expect((err as AdapterConflictError).field).toBe("email");
    });
  });
});
