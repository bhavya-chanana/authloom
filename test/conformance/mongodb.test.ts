import { randomBytes } from "node:crypto";
import { MongoClient } from "mongodb";
import { describe, expect, it } from "vitest";
import { mongodbAdapter } from "../../src/adapters/mongodb/index.js";
import { runAdapterConformance } from "./adapter-conformance.js";

const url = process.env.MONGODB_URL;
const suite = url ? describe : describe.skip;

const randomDb = (): string => `al_test_${randomBytes(6).toString("hex")}`;

suite(url ? "mongodb adapter" : "mongodb adapter (skipped: MONGODB_URL not set)", () => {
  runAdapterConformance("mongodb", async () => {
    const client = new MongoClient(url!);
    await client.connect();
    const dbName = randomDb();
    const adapter = mongodbAdapter({ client, dbName });
    await adapter.migrate!();
    return {
      adapter,
      cleanup: async () => {
        try {
          await client.db(dbName).dropDatabase();
        } finally {
          await client.close();
        }
      },
    };
  });

  describe("migrate", () => {
    it("is idempotent and safe under concurrent calls", async () => {
      const client = new MongoClient(url!);
      await client.connect();
      const dbName = randomDb();
      try {
        const adapter = mongodbAdapter({ client, dbName });
        await adapter.migrate!();
        await adapter.migrate!();
        await Promise.all([1, 2, 3].map(() => mongodbAdapter({ client, dbName }).migrate!()));
        const indexes = await client.db(dbName).collection("authloom_users").indexes();
        expect(indexes.map((i) => i.name)).toContain("uq_users_tenant_email");
        const collections = (await client.db(dbName).listCollections().toArray()).map((c) => c.name);
        expect(collections).toContain("authloom_tenants");
        expect(collections).toContain("authloom_consents");
      } finally {
        await client.db(dbName).dropDatabase();
        await client.close();
      }
    });

    it("honours collectionPrefix and only closes an owned client", async () => {
      const client = new MongoClient(url!);
      await client.connect();
      const dbName = randomDb();
      try {
        const adapter = mongodbAdapter({ client, dbName, collectionPrefix: "x_" });
        await adapter.migrate!();
        await adapter.close!();
        const names = (await client.db(dbName).listCollections().toArray()).map((c) => c.name);
        expect(names).toContain("x_users");
        expect(names).not.toContain("authloom_users");
        // client still usable: close() did not close it.
        await client.db(dbName).command({ ping: 1 });
      } finally {
        await client.db(dbName).dropDatabase();
        await client.close();
      }
    });
  });
});
