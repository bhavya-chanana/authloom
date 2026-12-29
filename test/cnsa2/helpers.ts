import { generateKeyPairSync, randomBytes } from "node:crypto";
import type { DatabaseSync as Db } from "node:sqlite";
import { MongoClient } from "mongodb";
import pg from "pg";
import type { DatabaseAdapter } from "../../src/adapter.js";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { mongodbAdapter } from "../../src/adapters/mongodb/index.js";
import { postgresAdapter } from "../../src/adapters/postgres/index.js";
import { sqliteAdapter } from "../../src/adapters/sqlite/index.js";

export const SECRET = "cnsa2-test-secret-0123456789abcdef-xyz";
export const PW = "correct horse battery";
export const SHA256 = /^[0-9a-f]{64}$/;
export const SHA384 = /^[0-9a-f]{96}$/;
export const code = (p: Promise<unknown>) => p.then(() => "ok", (e: { code?: string }) => e.code);

/** Node.js 24.7+ and Bun 1.5+. */
export const mlDsa = (() => {
  try {
    generateKeyPairSync("ml-dsa-87" as "x448");
    return true;
  } catch {
    return false;
  }
})();

const sqlite = await import("node:sqlite").catch(() => null);
const bunSqliteId = "bun:sqlite";
const bunSqlite = sqlite ? null : ((await import(bunSqliteId).catch(() => null)) as { Database: typeof Db } | null);
const DatabaseSync = (sqlite?.DatabaseSync ?? bunSqlite?.Database) as typeof Db | undefined;
const { DATABASE_URL, MONGODB_URL } = process.env;

export interface Opened {
  adapter: DatabaseAdapter;
  close: () => Promise<void>;
}

/** Every adapter this machine can run: `open` gives an empty, migrated database. */
export const ADAPTERS: { name: string; available: boolean; open: () => Promise<Opened> }[] = [
  { name: "memory", available: true, open: async () => ({ adapter: memoryAdapter(), close: async () => {} }) },
  {
    name: "sqlite",
    available: DatabaseSync !== undefined,
    async open() {
      const adapter = sqliteAdapter({ database: new DatabaseSync!(":memory:") });
      await adapter.migrate!();
      return { adapter, close: () => adapter.close!() };
    },
  },
  {
    name: "postgres",
    available: !!DATABASE_URL,
    async open() {
      const schema = `al_test_${randomBytes(6).toString("hex")}`;
      const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 5 });
      const adapter = postgresAdapter({ pool, schema });
      await adapter.migrate!();
      return {
        adapter,
        close: async () => {
          await pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
          await pool.end();
        },
      };
    },
  },
  {
    name: "mongodb",
    available: !!MONGODB_URL,
    async open() {
      const client = new MongoClient(MONGODB_URL!);
      await client.connect();
      const dbName = `al_test_${randomBytes(6).toString("hex")}`;
      const adapter = mongodbAdapter({ client, dbName });
      await adapter.migrate!();
      return {
        adapter,
        close: async () => {
          await client.db(dbName).dropDatabase();
          await client.close();
        },
      };
    },
  },
];
