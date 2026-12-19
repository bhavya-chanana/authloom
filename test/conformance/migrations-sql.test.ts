import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { migrations } from "../../src/adapters/postgres/migrations.js";

// migrations/*.sql ship in the package for teams that run SQL with their own tooling; each must mirror a Postgres migration.
const dir = new URL("../../migrations/", import.meta.url);
const body = (sql: string) => sql.split("\n").filter((l) => !l.startsWith("--") && l.trim() !== "").map((l) => l.trim()).join("\n");

describe("migrations/*.sql", () => {
  it("has one file per Postgres migration, in order", () => {
    expect(readdirSync(dir).filter((f) => f.endsWith(".sql")).sort()).toEqual(migrations.map((m) => `${m.id}.sql`));
  });
  it.each(migrations.map((m) => [m.id, m] as const))("%s.sql matches the migration for schema \"authloom\"", (id, m) => {
    // The file also creates the schema, which runMigrations does before it applies migrations.
    const file = readFileSync(new URL(`${id}.sql`, dir), "utf8").replace('CREATE SCHEMA IF NOT EXISTS "authloom";', "");
    expect(body(file)).toBe(body(m.sql('"authloom"')));
  });
});
