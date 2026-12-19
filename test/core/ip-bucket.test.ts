import { describe, expect, it } from "vitest";
import { ipBucketKey } from "../../src/core/rate-limit.js";
import { createAuthloom } from "../../src/index.js";
import { memoryAdapter } from "../../src/adapters/memory/index.js";

describe("ipBucketKey", () => {
  it("counts IPv6 by /64 and leaves other keys alone", () => {
    expect(ipBucketKey("signIn:t:ip:1.2.3.4")).toBe("signIn:t:ip:1.2.3.4");
    expect(ipBucketKey("signIn:t:ip:2001:db8:aa:bb:1:2:3:4")).toBe("signIn:t:ip:2001:db8:aa:bb::/64");
    expect(ipBucketKey("signIn:t:ip:2001:DB8:AA:BB::9")).toBe("signIn:t:ip:2001:db8:aa:bb::/64");
    expect(ipBucketKey("signIn:t:ip:2001:0db8:00aa:00bb::")).toBe("signIn:t:ip:2001:db8:aa:bb::/64");
    expect(ipBucketKey("signIn:t:ip:fe80::1%en0")).toBe("signIn:t:ip:fe80:0:0:0::/64");
    expect(ipBucketKey("signIn:t:ip:::ffff:10.0.0.1")).toBe("signIn:t:ip:10.0.0.1");
    // Every spelling of an IPv4-mapped address is that IPv4 client, never one shared bucket.
    for (const v of ["::ffff:a00:1", "0:0:0:0:0:ffff:a00:1", "0000:0000:0000:0000:0000:ffff:0a00:0001", "::FFFF:A00:1", "0:0:0:0:0:ffff:10.0.0.1"]) {
      expect(ipBucketKey(`signIn:t:ip:${v}`)).toBe("signIn:t:ip:10.0.0.1");
    }
    expect(ipBucketKey("signIn:t:ip:::ffff:a00:2")).toBe("signIn:t:ip:10.0.0.2");
    expect(ipBucketKey("signIn:t:ip:64:ff9b::10.0.0.1")).toBe("signIn:t:ip:64:ff9b:0:0::/64");
    expect(ipBucketKey("signIn:t:email:a@b.co")).toBe("signIn:t:email:a@b.co");
    expect(ipBucketKey("signIn:t:ip:not-an-ip")).toBe("signIn:t:ip:not-an-ip");
  });

  it("rotating addresses inside one /64 shares one sign-up limit", async () => {
    const auth = createAuthloom({ adapter: memoryAdapter(), jwt: { issuer: "https://a.test", audience: "api", secret: "k".repeat(40) }, secret: "s".repeat(40) });
    const results: string[] = [];
    for (let i = 1; i <= 7; i++) {
      results.push(await auth.signUp({ email: `u${i}@b.co`, password: "correct horse battery" }, { ip: `2001:db8:1:2::${i.toString(16)}` }).then(() => "ok", (e: { code?: string }) => e.code ?? "err"));
    }
    expect(results.slice(0, 5)).toEqual(["ok", "ok", "ok", "ok", "ok"]);
    expect(results.slice(5)).toEqual(["RATE_LIMITED", "RATE_LIMITED"]);
  });
});
