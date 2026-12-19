import { describe, expect, it } from "vitest";
import { code, PW, setup, signUpOk } from "./helpers.js";

/** A fake DNS whose answers the test edits. Records every name asked. */
function fakeDns() {
  const records: Record<string, unknown> = {};
  const asked: string[] = [];
  return {
    records,
    asked,
    dns: {
      resolveTxt: async (name: string): Promise<string[][]> => {
        asked.push(name);
        const r = records[name];
        if (r instanceof Error) throw r;
        if (!r) throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });
        return r as string[][];
      },
    },
  };
}

async function two(over: Parameters<typeof setup>[0] = {}) {
  const f = fakeDns();
  const s = setup({ dns: f.dns, ...over });
  await s.auth.tenants.create({ id: "acme", name: "Acme" });
  await s.auth.tenants.create({ id: "globex", name: "Globex" });
  return { ...s, ...f, acme: s.auth.tenant("acme"), globex: s.auth.tenant("globex") };
}

describe("domains.add", () => {
  it("returns a pending claim and the TXT record to publish", async () => {
    const { acme } = await two();
    const { domain, txtRecord } = await acme.domains.add(" Acme.COM ");
    expect(domain).toMatchObject({ tenantId: "acme", domain: "acme.com", verifiedAt: null });
    expect(txtRecord.name).toBe("_authloom.acme.com");
    expect(txtRecord.value).toBe(`authloom-verification=${domain.verificationToken}`);
    expect(domain.verificationToken.length).toBeGreaterThanOrEqual(24);
  });

  it("is idempotent for the same tenant, and two tenants get different tokens", async () => {
    const { acme, globex } = await two();
    const a = await acme.domains.add("shared.com");
    const again = await acme.domains.add("SHARED.com.");
    expect(again.domain.id).toBe(a.domain.id);
    expect(again.txtRecord).toEqual(a.txtRecord);
    const g = await globex.domains.add("shared.com"); // pending claims do not collide
    expect(g.domain.verificationToken).not.toBe(a.domain.verificationToken);
    expect(await acme.domains.list()).toHaveLength(1);
  });

  it("rejects invalid names and public email providers with INVALID_REQUEST", async () => {
    const { acme } = await two();
    for (const d of ["", "localhost", "1.2.3.4", "a b.com", "http://acme.com", "gmail.com", "Outlook.com", "proton.me", "gmx.com", 5 as unknown as string]) {
      expect(await code(acme.domains.add(d))).toBe("INVALID_REQUEST");
    }
    expect(await acme.domains.list()).toEqual([]);
  });
});

describe("domains.verify", () => {
  it("verifies when the TXT record matches, joining split chunks, and is idempotent afterwards", async () => {
    const { acme, records, asked, clock } = await two();
    const { domain, txtRecord } = await acme.domains.add("acme.com");
    const half = Math.floor(txtRecord.value.length / 2);
    records[txtRecord.name] = [["unrelated"], [txtRecord.value.slice(0, half), txtRecord.value.slice(half)]];
    const r = await acme.domains.verify(domain.id);
    expect(r.verified).toBe(true);
    expect(r.domain.verifiedAt).toEqual(clock.now());
    expect(asked).toEqual(["_authloom.acme.com"]);
    const again = await acme.domains.verify(domain.id);
    expect(again.verified).toBe(true);
    expect(again.domain.verifiedAt).toEqual(r.domain.verifiedAt);
    expect(asked).toHaveLength(1); // no second lookup
    expect((await acme.domains.list())[0]!.verifiedAt).not.toBeNull();
  });

  it("returns verified:false (not an error) when the record is missing, wrong or the lookup fails", async () => {
    const { acme, records } = await two();
    const { domain, txtRecord } = await acme.domains.add("acme.com");
    expect((await acme.domains.verify(domain.id)).verified).toBe(false); // ENOTFOUND
    records[txtRecord.name] = new Error("SERVFAIL");
    expect((await acme.domains.verify(domain.id)).verified).toBe(false);
    records[txtRecord.name] = [["authloom-verification=wrong"], [`${txtRecord.value}x`], [`x${txtRecord.value}`]];
    expect((await acme.domains.verify(domain.id)).verified).toBe(false);
    records[txtRecord.name] = "garbage";
    expect((await acme.domains.verify(domain.id)).verified).toBe(false);
    records[txtRecord.name] = [[1, 2]];
    expect((await acme.domains.verify(domain.id)).verified).toBe(false);
    expect((await acme.domains.list())[0]!.verifiedAt).toBeNull();
    records[txtRecord.name] = [[txtRecord.value]];
    expect((await acme.domains.verify(domain.id)).verified).toBe(true);
  });

  it("another tenant's token does not prove my claim", async () => {
    const { acme, globex, records } = await two();
    const a = await acme.domains.add("shared.com");
    const g = await globex.domains.add("shared.com");
    records[g.txtRecord.name] = [[g.txtRecord.value]];
    expect((await acme.domains.verify(a.domain.id)).verified).toBe(false);
    expect((await globex.domains.verify(g.domain.id)).verified).toBe(true);
  });

  it("is unique deployment-wide: the second tenant gets DOMAIN_TAKEN before any lookup", async () => {
    const { acme, globex, records, asked } = await two();
    const a = await acme.domains.add("shared.com");
    const g = await globex.domains.add("shared.com");
    records[a.txtRecord.name] = [[a.txtRecord.value], [g.txtRecord.value]];
    await acme.domains.verify(a.domain.id);
    asked.length = 0;
    const e = await globex.domains.verify(g.domain.id).catch((x: unknown) => x);
    expect(e).toMatchObject({ code: "DOMAIN_TAKEN", status: 409 });
    expect(asked).toEqual([]);
    expect((await globex.domains.list())[0]!.verifiedAt).toBeNull();
    expect((await acme.domains.add("shared.com")).domain.id).toBe(a.domain.id); // the owner may re-add harmlessly
  });

  it("when two tenants prove at once exactly one wins", async () => {
    const { acme, globex, records } = await two();
    const a = await acme.domains.add("race.com");
    const g = await globex.domains.add("race.com");
    records[a.txtRecord.name] = [[a.txtRecord.value], [g.txtRecord.value]];
    const out = await Promise.all(
      [acme.domains.verify(a.domain.id), globex.domains.verify(g.domain.id)].map((p) => p.then((r) => r.verified, (e: { code: string }) => e.code)),
    );
    expect(out.filter((x) => x === true)).toHaveLength(1);
    expect(out.filter((x) => x === "DOMAIN_TAKEN")).toHaveLength(1);
  });

  it("unknown, foreign and malformed ids are DOMAIN_NOT_FOUND", async () => {
    const { acme, globex } = await two();
    const g = await globex.domains.add("theirs.com");
    expect(await code(acme.domains.verify("nope"))).toBe("DOMAIN_NOT_FOUND");
    expect(await code(acme.domains.verify(g.domain.id))).toBe("DOMAIN_NOT_FOUND");
    expect(await code(acme.domains.verify(undefined as unknown as string))).toBe("DOMAIN_NOT_FOUND");
  });
});

describe("domains.list / remove", () => {
  it("lists only this tenant's claims", async () => {
    const { acme, globex } = await two();
    await acme.domains.add("a.com");
    await acme.domains.add("b.com");
    await globex.domains.add("c.com");
    expect((await acme.domains.list()).map((d) => d.domain).sort()).toEqual(["a.com", "b.com"]);
    expect((await globex.domains.list()).map((d) => d.domain)).toEqual(["c.com"]);
  });

  it("remove is idempotent, tenant scoped, and frees a verified domain for another tenant", async () => {
    const { acme, globex, records } = await two();
    const a = await acme.domains.add("shared.com");
    records[a.txtRecord.name] = [[a.txtRecord.value]];
    await acme.domains.verify(a.domain.id);
    const g = await globex.domains.add("shared.com");
    await globex.domains.remove(a.domain.id); // someone else's id: nothing happens
    expect(await acme.domains.list()).toHaveLength(1);
    await acme.domains.remove(a.domain.id);
    await acme.domains.remove(a.domain.id);
    await acme.domains.remove("nope");
    expect(await acme.domains.list()).toEqual([]);
    records[g.txtRecord.name] = [[g.txtRecord.value]];
    expect((await globex.domains.verify(g.domain.id)).verified).toBe(true);
  });

  it("deleting the tenant frees its verified domains", async () => {
    const { auth, acme, globex, records } = await two();
    const a = await acme.domains.add("shared.com");
    records[a.txtRecord.name] = [[a.txtRecord.value]];
    await acme.domains.verify(a.domain.id);
    await auth.tenants.delete("acme");
    expect(await auth.discover("x@shared.com")).toBeNull();
    const g = await globex.domains.add("shared.com");
    records[g.txtRecord.name] = [[g.txtRecord.value]];
    expect((await globex.domains.verify(g.domain.id)).verified).toBe(true);
  });
});

describe("auth.discover", () => {
  it("finds the tenant that verified the domain, and nothing for pending, unknown or malformed emails", async () => {
    const { auth, acme, globex, records } = await two();
    const a = await acme.domains.add("acme.com");
    await globex.domains.add("acme.com"); // a pending claim by someone else
    expect(await auth.discover("bob@acme.com")).toBeNull();
    records[a.txtRecord.name] = [[a.txtRecord.value]];
    await acme.domains.verify(a.domain.id);
    expect(await auth.discover("bob@acme.com")).toEqual({ tenantId: "acme", ssoConnectionId: null });
    expect(await auth.discover("  BOB@Acme.COM ")).toEqual({ tenantId: "acme", ssoConnectionId: null });
    for (const e of ["bob@other.com", "bob@sub.acme.com", "nope", "", "@", undefined, 5]) {
      expect(await auth.discover(e as string)).toBeNull();
    }
  });

  it("does not depend on whether the user exists", async () => {
    const { auth, acme, records } = await two();
    const a = await acme.domains.add("acme.com");
    records[a.txtRecord.name] = [[a.txtRecord.value]];
    await acme.domains.verify(a.domain.id);
    await signUpOk(acme.signUp({ email: "real@acme.com", password: PW }));
    expect(await auth.discover("real@acme.com")).toEqual(await auth.discover("ghost@acme.com"));
  });
});

describe("domains.recheck", () => {
  const verified = async () => {
    const t = await two();
    const a = await t.acme.domains.add("acme.com");
    t.records[a.txtRecord.name] = [[a.txtRecord.value]];
    await t.acme.domains.verify(a.domain.id);
    return { ...t, a };
  };

  it("deletes the claim when the record is definitively gone", async () => {
    const { auth, acme, records, a } = await verified();
    delete records[a.txtRecord.name];
    expect(await acme.domains.recheck(a.domain.id)).toEqual({ verified: false, domain: null });
    expect(await auth.discover("bob@acme.com")).toBeNull();
    expect(await acme.domains.list()).toEqual([]);
  });

  it("keeps the claim on a transient DNS error", async () => {
    const { acme, records, a } = await verified();
    records[a.txtRecord.name] = Object.assign(new Error("timeout"), { code: "ETIMEOUT" });
    expect((await acme.domains.recheck(a.domain.id)).verified).toBe(true);
    expect(await acme.domains.list()).toHaveLength(1);
  });

  it("keeps a claim whose record still matches", async () => {
    const { acme, a } = await verified();
    expect(await acme.domains.recheck(a.domain.id)).toMatchObject({ verified: true });
  });
});

describe("auth.discover rate limit", () => {
  it("returns 429-style RATE_LIMITED after 30 lookups per minute per IP, other IPs unaffected", async () => {
    const { auth } = await two();
    for (let i = 0; i < 30; i++) await auth.discover("x@acme.com", { ip: "1.1.1.1" });
    expect(await code(auth.discover("x@acme.com", { ip: "1.1.1.1" }))).toBe("RATE_LIMITED");
    expect(await code(auth.discover("x@acme.com", { ip: "2.2.2.2" }))).toBe("ok");
  });
});
