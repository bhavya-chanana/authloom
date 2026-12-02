import { describe, expect, it } from "vitest";
import { checkPasswordPolicy, hashPassword, needsRehash, verifyDummy, verifyPassword } from "../../src/core/password.js";
import { hash } from "@node-rs/argon2";

describe("password", () => {
  it("hashes with argon2id and verifies", async () => {
    const h = await hashPassword("correct horse");
    expect(h.startsWith("$argon2id$")).toBe(true);
    expect(await verifyPassword(h, "correct horse")).toBe(true);
    expect(await verifyPassword(h, "wrong")).toBe(false);
    expect(needsRehash(h)).toBe(false);
  });
  it("returns false for malformed hashes", async () => {
    expect(await verifyPassword("garbage", "x")).toBe(false);
    expect(await verifyPassword("", "x")).toBe(false);
  });
  it("needsRehash detects weaker params and other formats", async () => {
    const weak = await hash("pw", { memoryCost: 8192, timeCost: 1, parallelism: 1 });
    expect(needsRehash(weak)).toBe(true);
    expect(needsRehash("$2b$10$abc")).toBe(true);
  });
  it("verifyDummy resolves", async () => {
    await expect(verifyDummy("whatever")).resolves.toBeUndefined();
  });
  it("enforces policy", async () => {
    await expect(checkPasswordPolicy("short", undefined)).rejects.toMatchObject({ code: "WEAK_PASSWORD" });
    await expect(checkPasswordPolicy("x".repeat(300), undefined)).rejects.toMatchObject({ code: "WEAK_PASSWORD" });
    await expect(checkPasswordPolicy("longenough", { minLength: 12 })).rejects.toMatchObject({ code: "WEAK_PASSWORD" });
    await expect(checkPasswordPolicy("longenough", undefined)).resolves.toBeUndefined();
    await expect(checkPasswordPolicy("password123", { validate: async () => "breached" })).rejects.toMatchObject({
      code: "WEAK_PASSWORD",
      message: "breached",
    });
    await expect(checkPasswordPolicy("password123", { validate: () => null })).resolves.toBeUndefined();
  });
});
