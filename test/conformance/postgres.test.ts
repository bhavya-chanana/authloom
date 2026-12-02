import { randomBytes } from "node:crypto";
import pg from "pg";
import { describe, expect, it } from "vitest";
import { migrations, postgresAdapter, runMigrations } from "../../src/adapters/postgres/index.js";
import { runAdapterConformance } from "./adapter-conformance.js";

const url = process.env.DATABASE_URL;
const suite = url ? describe : describe.skip;

const randomSchema = (): string => `al_test_${randomBytes(6).toString("hex")}`;

suite("postgres adapter", () => {
  runAdapterConformance("postgres", async () => {
    const pool = new pg.Pool({ connectionString: url, max: 15 });
    const schema = randomSchema();
    const adapter = postgresAdapter({ pool, schema });
    await adapter.migrate!();
    return {
      adapter,
      cleanup: async () => {
        try {
          await pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
        } finally {
          await pool.end();
        }
      },
    };
  });

  describe("migrations", () => {
    it("is idempotent and safe under concurrent calls", async () => {
      const pool = new pg.Pool({ connectionString: url, max: 10 });
      const schema = randomSchema();
      try {
        await Promise.all([1, 2, 3].map(() => runMigrations(pool, { schema })));
        await runMigrations(pool, { schema });
        const res = await pool.query(`SELECT id FROM "${schema}".authloom_migrations ORDER BY id`);
        expect(res.rows.map((r: { id: string }) => r.id)).toEqual(migrations.map((m) => m.id));
        const tables = await pool.query(`SELECT table_name FROM information_schema.tables WHERE table_schema = $1`, [schema]);
        const names = tables.rows.map((r: { table_name: string }) => r.table_name);
        for (const t of [
          "tenants", "users", "accounts", "sessions", "refresh_tokens", "verification_tokens", "roles", "role_permissions",
          "user_roles", "mfa_factors", "recovery_codes", "passkeys", "oauth_clients", "authorization_codes", "consents",
        ]) {
          expect(names).toContain(t);
        }
      } finally {
        await pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
        await pool.end();
      }
    });

    it("rejects invalid schema names", async () => {
      const pool = new pg.Pool({ connectionString: url });
      try {
        await expect(runMigrations(pool, { schema: 'bad"; drop' })).rejects.toThrow(/Invalid schema/);
        expect(() => postgresAdapter({ pool, schema: "Bad-Name" })).toThrow(/Invalid schema/);
      } finally {
        await pool.end();
      }
    });
  });
});
