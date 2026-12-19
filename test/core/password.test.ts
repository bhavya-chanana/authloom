import { describe, expect, it } from "vitest";
import { checkPasswordPolicy, hashPassword, needsRehash, pwnedPasswords, verifyDummy, verifyPassword } from "../../src/core/password.js";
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
    await expect(checkPasswordPolicy("longenough-enough", undefined)).resolves.toBeUndefined();
    await expect(checkPasswordPolicy("password123-long-enough", { validate: async () => "breached" })).rejects.toMatchObject({
      code: "WEAK_PASSWORD",
      message: "breached",
    });
    await expect(checkPasswordPolicy("password123-long-enough", { validate: () => null })).resolves.toBeUndefined();
  });
  it("defaults to 15 code points, never below 8", async () => {
    await expect(checkPasswordPolicy("password1234", undefined)).rejects.toMatchObject({ code: "WEAK_PASSWORD" });
    await expect(checkPasswordPolicy("pw1234", { minLength: 3 })).rejects.toMatchObject({ code: "WEAK_PASSWORD" });
    await expect(checkPasswordPolicy("password1234", { minLength: 8 })).resolves.toBeUndefined();
  });
  it("counts code points after NFKC", async () => {
    await expect(checkPasswordPolicy("e\u0301".repeat(15), undefined)).resolves.toBeUndefined();
    await expect(checkPasswordPolicy("e\u0301".repeat(14), undefined)).rejects.toMatchObject({ code: "WEAK_PASSWORD" });
  });
  it("NFC and NFD forms of a password are the same password", async () => {
    const h = await hashPassword("caf\u00e9-correct-horse");
    expect(await verifyPassword(h, "cafe\u0301-correct-horse")).toBe(true);
  });
  it("hashes made from a non-NFKC password before normalization still verify", async () => {
    const raw = "cafe\u0301-correct-horse";
    const legacy = await hash(raw, { algorithm: 2, memoryCost: 19456, timeCost: 2, parallelism: 1 });
    expect(await verifyPassword(legacy, raw)).toBe(true);
    expect(await verifyPassword(legacy, "wrong-correct-horse")).toBe(false);
  });
  it("rejects a password containing the email", async () => {
    const bad = (pw: string) => checkPasswordPolicy(pw, {}, { email: "alice@x.co" });
    await expect(bad("xx-alice@x.co-xx-2026")).rejects.toMatchObject({ code: "WEAK_PASSWORD" });
    await expect(bad("Alice-is-great-2026")).rejects.toMatchObject({ code: "WEAK_PASSWORD" });
    await expect(bad("unrelated-horse-battery")).resolves.toBeUndefined();
  });
  it("pwnedPasswords: hit rejects, miss and network errors pass", async () => {
    const sha = (await import("node:crypto")).createHash("sha1").update("password-pwned-123").digest("hex").toUpperCase();
    let url = "";
    const hit = pwnedPasswords({ fetch: (async (u: string) => ((url = u), new Response(`${sha.slice(5)}:7\nAAAA:1`))) as never });
    expect(await hit("password-pwned-123")).toMatch(/data breach/);
    expect(url).toBe(`https://api.pwnedpasswords.com/range/${sha.slice(0, 5)}`);
    const miss = pwnedPasswords({ fetch: (async () => new Response("AAAA:1")) as never });
    expect(await miss("password-pwned-123")).toBeNull();
    const down = pwnedPasswords({ fetch: (async () => { throw new Error("down"); }) as never });
    expect(await down("x")).toBeNull();
  });
});
