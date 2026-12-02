import { describe, expect, it } from "vitest";
import { generateId, randomToken, sha256Hex, timingSafeEqualStr } from "../../src/core/crypto.js";

describe("crypto", () => {
  it("generates UUIDv7 ids that are unique and time-sortable", () => {
    const a = generateId(1_700_000_000_000);
    const b = generateId(1_700_000_001_000);
    expect(a).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(a < b).toBe(true);
    expect(new Set(Array.from({ length: 100 }, () => generateId())).size).toBe(100);
  });
  it("encodes the timestamp", () => {
    const id = generateId(0x0123456789ab);
    expect(id.replace(/-/g, "").slice(0, 12)).toBe("0123456789ab");
  });
  it("randomToken is base64url with expected length", () => {
    const t = randomToken();
    expect(t).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(randomToken(16)).toHaveLength(22);
    expect(randomToken()).not.toBe(t);
  });
  it("sha256Hex matches known vector", () => {
    expect(sha256Hex("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });
  it("timingSafeEqualStr", () => {
    expect(timingSafeEqualStr("a", "a")).toBe(true);
    expect(timingSafeEqualStr("a", "b")).toBe(false);
    expect(timingSafeEqualStr("a", "ab")).toBe(false);
  });
});
