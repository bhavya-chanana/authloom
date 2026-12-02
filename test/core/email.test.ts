import { describe, expect, it } from "vitest";
import { isValidEmail, normalizeEmail, parseEmail } from "../../src/core/email.js";

describe("email", () => {
  it("normalizes", () => expect(normalizeEmail("  Foo@Example.COM ")).toBe("foo@example.com"));
  it("accepts valid", () => {
    expect(parseEmail(" A@b.co ")).toBe("a@b.co");
  });
  it.each(["", "a", "a@b", "@b.com", "a@", "a@@b.com", "a b@c.com", "a@.com", "a@b..com", "a@b.", `${"a".repeat(250)}@b.com`])(
    "rejects %j",
    (e) => {
      expect(isValidEmail(e)).toBe(false);
      expect(() => parseEmail(e)).toThrowError(expect.objectContaining({ code: "INVALID_EMAIL" }));
    },
  );
  it("rejects non-strings", () => expect(() => parseEmail(5)).toThrow());
});
