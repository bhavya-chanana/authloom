import { createCipheriv, hkdfSync, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { localKms } from "../../src/index.js";
import { createSecretBox } from "../../src/core/secret-box.js";
import type { KeyManagementProvider } from "../../src/config.js";

const S1 = "a".repeat(40);
const S2 = "b".repeat(40);
const S3 = "c".repeat(40);

/** Writes a legacy `v1.` value exactly as the pre-rotation implementation did. */
function legacyV1(secret: string, info: string, plain: string, aad?: string): string {
  const key = Buffer.from(hkdfSync("sha256", secret, Buffer.alloc(0), info, 32));
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  if (aad !== undefined) c.setAAD(Buffer.from(aad, "utf8"));
  const ct = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  return ["v1", iv.toString("base64url"), ct.toString("base64url"), c.getAuthTag().toString("base64url")].join(".");
}

const flip = (s: string) => (s[0] === "A" ? "B" : "A") + s.slice(1);

describe("secret box (secrets)", () => {
  it("round-trips with random IVs in v3 format", async () => {
    const b = createSecretBox(S1);
    const a1 = await b.encrypt("hello");
    expect(a1).toMatch(/^v3\.[\w-]{11}\.[\w-]+\.[\w-]+\.[\w-]+$/);
    expect(await b.encrypt("hello")).not.toBe(a1);
    expect(await b.decrypt(a1)).toBe("hello");
    expect(b.needsReencrypt(a1)).toBe(false);
  });

  it("rejects short, missing and mixed-length secrets", () => {
    expect(() => createSecretBox("short")).toThrow(/32/);
    expect(() => createSecretBox(undefined)).toThrow();
    expect(() => createSecretBox([])).toThrow();
    expect(() => createSecretBox([S1, "short"])).toThrow(/32/);
  });

  it("binds AAD and purpose", async () => {
    const b = createSecretBox(S1);
    const t = await b.encrypt("x", "ctx-1");
    expect(await b.decrypt(t, "ctx-1")).toBe("x");
    await expect(b.decrypt(t, "ctx-2")).rejects.toThrow("cannot decrypt");
    await expect(b.decrypt(t)).rejects.toThrow("cannot decrypt");
    await expect(createSecretBox(S1, "oauth-tokens").decrypt(t, "ctx-1")).rejects.toThrow("cannot decrypt");
  });

  it("fails closed on tampering, truncation, wrong secret and unknown formats", async () => {
    const b = createSecretBox(S1);
    const tok = await b.encrypt("x");
    await expect(createSecretBox(S3).decrypt(tok)).rejects.toThrow("cannot decrypt");
    await expect(b.decrypt("v2.a.b")).rejects.toThrow("cannot decrypt");
    await expect(b.decrypt("v1.a.b")).rejects.toThrow("cannot decrypt");
    await expect(b.decrypt("v9.a.b.c.d")).rejects.toThrow("cannot decrypt");
    await expect(b.decrypt("plaintext")).rejects.toThrow("cannot decrypt");
    await expect(b.decrypt(`${tok}.extra`)).rejects.toThrow("cannot decrypt");
    for (const i of [2, 3, 4]) {
      const parts = tok.split(".");
      parts[i] = flip(parts[i]!);
      await expect(b.decrypt(parts.join("."))).rejects.toThrow("cannot decrypt");
    }
    // a v3 keyRef that points at a different configured secret does not decrypt either
    const other = (await createSecretBox(S2).encrypt("x")).split(".");
    const mixed = [...tok.split(".")];
    mixed[1] = other[1]!;
    await expect(createSecretBox([S1, S2]).decrypt(mixed.join("."))).rejects.toThrow("cannot decrypt");
  });

  it("rotates: old values decrypt, new writes use the current secret", async () => {
    const old = createSecretBox(S1);
    const oldTok = await old.encrypt("secret-value", "aad");
    const rotated = createSecretBox([S2, S1]);
    expect(await rotated.decrypt(oldTok, "aad")).toBe("secret-value");
    expect(rotated.needsReencrypt(oldTok)).toBe(true);
    const fresh = await rotated.encrypt("secret-value", "aad");
    expect(rotated.needsReencrypt(fresh)).toBe(false);
    expect(fresh.split(".")[1]).not.toBe(oldTok.split(".")[1]);
    // once the old secret is dropped, only re-encrypted values survive
    const after = createSecretBox([S2]);
    expect(await after.decrypt(fresh, "aad")).toBe("secret-value");
    await expect(after.decrypt(oldTok, "aad")).rejects.toThrow("cannot decrypt");
    // order matters: the first secret is the writer
    const writerFirst = createSecretBox([S1, S2]);
    expect(writerFirst.needsReencrypt(fresh)).toBe(true);
    expect(writerFirst.needsReencrypt(oldTok)).toBe(false);
  });

  it("decrypts legacy v1 values with any configured secret and flags them for re-encryption", async () => {
    const v1 = legacyV1(S1, "authloom:totp:v1", "legacy", "aad");
    const b = createSecretBox([S2, S1]);
    expect(await b.decrypt(v1, "aad")).toBe("legacy");
    await expect(b.decrypt(v1, "other")).rejects.toThrow("cannot decrypt");
    expect(b.needsReencrypt(v1)).toBe(true);
    expect(createSecretBox(S1).needsReencrypt(v1)).toBe(true);
    // v1 under the wrong purpose label stays unreadable
    await expect(createSecretBox([S2, S1], "oauth-tokens").decrypt(v1, "aad")).rejects.toThrow("cannot decrypt");
    expect(createSecretBox(S1).needsReencrypt("not-a-token")).toBe(true);
  });

  it("ignores duplicate secrets", async () => {
    const b = createSecretBox([S1, S1]);
    expect(await b.decrypt(await b.encrypt("x"))).toBe("x");
  });
});

describe("secret box (kms)", () => {
  const kms = localKms(S1, "key-1");

  it("round-trips in e1 format with a fresh data key per value", async () => {
    const b = createSecretBox(undefined, "totp", kms);
    const a = await b.encrypt("hello", "aad");
    const parts = a.split(".");
    expect(parts).toHaveLength(6);
    expect(parts[0]).toBe("e1");
    expect(a).not.toContain("hello");
    expect(await b.decrypt(a, "aad")).toBe("hello");
    expect(b.needsReencrypt(a)).toBe(false);
    const a2 = await b.encrypt("hello", "aad");
    expect(a2.split(".")[2]).not.toBe(parts[2]); // different wrapped data key
  });

  it("binds AAD and purpose", async () => {
    const b = createSecretBox(undefined, "totp", kms);
    const a = await b.encrypt("x", "ctx-1");
    await expect(b.decrypt(a, "ctx-2")).rejects.toThrow("cannot decrypt");
    await expect(b.decrypt(a)).rejects.toThrow("cannot decrypt");
    await expect(createSecretBox(undefined, "oauth-tokens", kms).decrypt(a, "ctx-1")).rejects.toThrow("cannot decrypt");
  });

  it("handles key ids and wrapped keys containing dots", async () => {
    const dotted: KeyManagementProvider = {
      keyId: "arn:aws:kms:eu-1:123:key/a.b.c",
      wrapKey: async (k) => `w.${Buffer.from(k).toString("base64")}.`,
      unwrapKey: async (w, id) => {
        expect(id).toBe("arn:aws:kms:eu-1:123:key/a.b.c");
        return new Uint8Array(Buffer.from(w.split(".")[1]!, "base64"));
      },
    };
    const b = createSecretBox(undefined, "totp", dotted);
    const t = await b.encrypt("v");
    expect(t.split(".")).toHaveLength(6);
    expect(await b.decrypt(t)).toBe("v");
  });

  it("passes the stored keyId to unwrapKey and fails on a wrong keyId", async () => {
    const seen: string[] = [];
    const spy: KeyManagementProvider = { ...kms, unwrapKey: async (w, id) => (seen.push(id), kms.unwrapKey(w, id)) };
    const t = await createSecretBox(undefined, "totp", kms).encrypt("x");
    expect(await createSecretBox(undefined, "totp", spy).decrypt(t)).toBe("x");
    expect(seen).toEqual(["key-1"]);
    // same wrapped key but a tampered keyId field: KMS refuses
    const parts = t.split(".");
    parts[1] = Buffer.from("key-2").toString("base64url");
    await expect(createSecretBox(undefined, "totp", kms).decrypt(parts.join("."))).rejects.toThrow("cannot decrypt");
  });

  it("fails closed on tampering and on malformed data keys", async () => {
    const b = createSecretBox(undefined, "totp", kms);
    const t = await b.encrypt("x");
    for (const i of [2, 3, 4, 5]) {
      const parts = t.split(".");
      parts[i] = flip(parts[i]!);
      await expect(b.decrypt(parts.join("."))).rejects.toThrow("cannot decrypt");
    }
    await expect(b.decrypt(`${t}.x`)).rejects.toThrow("cannot decrypt");
    await expect(b.decrypt("e1.a.b")).rejects.toThrow("cannot decrypt");
    const short: KeyManagementProvider = { ...kms, unwrapKey: async () => new Uint8Array(16) };
    await expect(createSecretBox(undefined, "totp", short).decrypt(t)).rejects.toThrow("cannot decrypt");
    const boom: KeyManagementProvider = { ...kms, unwrapKey: async () => Promise.reject(new Error("kms down")) };
    await expect(createSecretBox(undefined, "totp", boom).decrypt(t)).rejects.toThrow("cannot decrypt");
    // e1 values are unreadable without a kms
    await expect(createSecretBox(S1).decrypt(t)).rejects.toThrow("cannot decrypt");
  });

  it("migrates from secrets to kms and between kms keys", async () => {
    const v2 = await createSecretBox(S1).encrypt("x", "a");
    const v1 = legacyV1(S1, "authloom:totp:v1", "y", "a");
    const withKms = createSecretBox(S1, "totp", kms);
    expect(await withKms.decrypt(v2, "a")).toBe("x");
    expect(await withKms.decrypt(v1, "a")).toBe("y");
    expect(withKms.needsReencrypt(v2)).toBe(true);
    expect(withKms.needsReencrypt(v1)).toBe(true);
    const e1 = await withKms.encrypt("x", "a");
    // rotate the KMS key: the new box still unwraps old values (the provider handles old ids) but flags them
    const rotatedKms: KeyManagementProvider = {
      keyId: "key-2",
      wrapKey: (k) => localKms(S1, "key-2").wrapKey(k),
      unwrapKey: (w, id) => localKms(S1, id).unwrapKey(w, id),
    };
    const next = createSecretBox(undefined, "totp", rotatedKms);
    expect(await next.decrypt(e1, "a")).toBe("x");
    expect(next.needsReencrypt(e1)).toBe(true);
    expect(next.needsReencrypt(await next.encrypt("x", "a"))).toBe(false);
  });

  it("validates kms config and localKms", async () => {
    expect(() => createSecretBox(undefined, "totp", { keyId: "", wrapKey: kms.wrapKey, unwrapKey: kms.unwrapKey })).toThrow(/kms/);
    expect(() => localKms("short")).toThrow(/32/);
    expect(() => localKms(S1, "")).toThrow();
    const a = localKms(S1, "k");
    const dk = randomBytes(32);
    const w = await a.wrapKey(new Uint8Array(dk));
    expect(Buffer.from(await a.unwrapKey(w, "k")).equals(dk)).toBe(true);
    await expect(a.unwrapKey(w, "other")).rejects.toThrow();
    await expect(localKms(S2, "k").unwrapKey(w, "k")).rejects.toThrow();
    expect(localKms(S1).keyId).toBe("local");
  });
});
