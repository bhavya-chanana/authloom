import { describe, expect, it } from "vitest";
import { base32Decode, base32Encode, generateTotpSecret, hotp, otpauthUrl, totpStep, verifyTotp } from "../../src/core/totp.js";

const seed = Buffer.from("12345678901234567890");

describe("totp", () => {
  it("matches RFC 6238 Appendix B SHA-1 vectors (8 digits)", () => {
    const v: Array<[number, string]> = [
      [59, "94287082"],
      [1111111109, "07081804"],
      [1111111111, "14050471"],
      [1234567890, "89005924"],
      [2000000000, "69279037"],
      [20000000000, "65353130"],
    ];
    for (const [t, want] of v) expect(hotp(seed, Math.floor(t / 30), 8)).toBe(want);
  });

  it("matches RFC 4226 HOTP vectors", () => {
    const want = ["755224", "287082", "359152", "969429", "338314", "254676"];
    want.forEach((w, i) => expect(hotp(seed, i)).toBe(w));
  });

  it("base32 round-trips and matches RFC 4648", () => {
    expect(base32Encode(Buffer.from("foobar"))).toBe("MZXW6YTBOI");
    expect(base32Decode("mzxw 6ytb-oi======").toString()).toBe("foobar");
    for (let i = 0; i < 20; i++) {
      const b = generateTotpSecret();
      expect(b).toHaveLength(20);
      expect(base32Decode(base32Encode(b)).equals(b)).toBe(true);
    }
    expect(() => base32Decode("1!")).toThrow();
  });

  it("accepts ±1 step and rejects beyond, returning the step", () => {
    const now = new Date(1_700_000_000_000);
    const s = totpStep(now);
    expect(verifyTotp(seed, hotp(seed, s), now)).toBe(s);
    expect(verifyTotp(seed, hotp(seed, s - 1), now)).toBe(s - 1);
    expect(verifyTotp(seed, hotp(seed, s + 1), now)).toBe(s + 1);
    expect(verifyTotp(seed, hotp(seed, s + 2), now)).toBeNull();
    expect(verifyTotp(seed, hotp(seed, s - 2), now)).toBeNull();
    expect(verifyTotp(seed, hotp(seed, s - 2), now, 2)).toBe(s - 2);
  });

  it("rejects malformed codes", () => {
    const now = new Date(59_000);
    for (const c of ["", "12345", "1234567", "abcdef", "12345a", "２８７０８２"]) expect(verifyTotp(seed, c, now)).toBeNull();
    expect(verifyTotp(seed, "287 082", now)).toBe(1);
  });

  it("builds an encoded otpauth URL", () => {
    const u = otpauthUrl({ issuer: "My App", account: "a+b@x.co", secretBase32: "ABC234" });
    expect(u.startsWith("otpauth://totp/My%20App:a%2Bb%40x.co?")).toBe(true);
    const q = new URL(u).searchParams;
    expect(q.get("secret")).toBe("ABC234");
    expect(q.get("issuer")).toBe("My App");
    expect(q.get("algorithm")).toBe("SHA1");
    expect(q.get("digits")).toBe("6");
    expect(q.get("period")).toBe("30");
  });
});

