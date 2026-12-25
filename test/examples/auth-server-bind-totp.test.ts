import { createCipheriv, createHmac, hkdfSync, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { base32Encode, generateTotpSecret } from "../../src/core/totp.js";
import type { Authloom } from "../../src/index.js";

const load = (file: string) => import(/* @vite-ignore */ new URL(`../../examples/auth-server/src/${file}.ts`, import.meta.url).href);
const { loadConfig } = await load("config");
const { createServices } = await load("services");
const { bindTotpSecrets } = await load("bind-totp");

const hasSqlite = !!(await import("node:sqlite").catch(() => null)); // not in Node 20
const SECRET = "x".repeat(40);
const env = { DATABASE: "memory", AUTHLOOM_SECRET: SECRET, AUTHLOOM_PRIVATE_KEY: "pem" };
/** What the upgrade from 0.8.0 sets until its secrets are bound. */
const UPGRADE = { MFA_UNBOUND_SECRETS: "accept" };

/** A TOTP secret as 0.8.0 stored it: encrypted, not bound to its factor. */
function legacy(plain = base32Encode(generateTotpSecret())): string {
  const key = Buffer.from(hkdfSync("sha256", SECRET, Buffer.alloc(0), "authloom:totp:v1", 32));
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  const ref = createHmac("sha256", key).update("authloom:keyid").digest().subarray(0, 8);
  return ["v2", ...[ref, iv, ct, c.getAuthTag()].map((b) => b.toString("base64url"))].join(".");
}

async function boot(over: Record<string, string> = {}) {
  const services = (await createServices(loadConfig({ ...env, ...over }))) as { auth: Authloom; close(): Promise<void> };
  const { auth } = services;
  const addFactor = async (id: string, secret = legacy()) => {
    const r = await auth.signUp({ email: `${id}@b.co`, password: "correct horse battery 1" });
    if (r.verificationRequired) throw new Error("expected a session");
    await auth.adapter.createMfaFactor({ id, userId: r.user.id, type: "totp", secret, label: null, confirmedAt: new Date(), lastUsedStep: null, createdAt: new Date() });
  };
  return { ...services, addFactor };
}

describe("MFA_UNBOUND_SECRETS", () => {
  it("is reject by default, passed to authloom, and anything unknown stops the start", async () => {
    expect(loadConfig(env).mfaUnboundSecrets).toBe("reject");
    for (const bad of ["", "Reject", "1"]) expect(() => loadConfig({ ...env, MFA_UNBOUND_SECRETS: bad })).toThrow(/MFA_UNBOUND_SECRETS/);
    expect((await (await boot()).auth.bindTotpSecrets()).dryRun).toBe(true); // authloom's default with "reject"
    expect((await (await boot({ MFA_UNBOUND_SECRETS: "accept" })).auth.bindTotpSecrets()).dryRun).toBe(false);
  });

  it("logs a refused factor once per check, by id only", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const { auth, addFactor } = await boot();
      await addFactor("f1");
      const userId = (await auth.adapter.getMfaFactor("f1"))!.userId;
      warn.mockClear();
      expect(await auth.mfa.verifyCode(userId, "123456")).toBe(false);
      expect(warn.mock.calls).toEqual([[expect.stringMatching(/^\[auth-server\] MFA factor f1 refused \(unbound\).*tampering/)]]);
    } finally {
      warn.mockRestore();
    }
  });
});

describe("bind-totp-secrets", () => {
  it("exits 0 only when nothing needs attention", async () => {
    const { auth, addFactor } = await boot(UPGRADE);
    await addFactor("f1");
    const dry = await bindTotpSecrets(auth, ["--dry-run"]);
    expect(dry).toMatchObject({ exitCode: 2, result: { dryRun: true, bound: [{ factorId: "f1" }] } });
    expect(await bindTotpSecrets(auth, [])).toMatchObject({ exitCode: 0, result: { dryRun: false, bound: [{ factorId: "f1" }] } });
    expect(await bindTotpSecrets(auth, ["--dry-run"])).toMatchObject({ exitCode: 0, result: { checked: 1, bound: [] } });
    const copied = legacy();
    await addFactor("f2", copied);
    await addFactor("f3", copied);
    expect(await bindTotpSecrets(auth, [])).toMatchObject({ exitCode: 2, result: { bound: [], duplicates: [[{ factorId: "f2" }, { factorId: "f3" }]] } });
    await addFactor("f4", "junk");
    expect(await bindTotpSecrets(auth, [])).toMatchObject({ exitCode: 2, result: { unreadable: [{ factorId: "f4" }] } });
  });

  it("without accept it only reports, so a skipped step shows", async () => {
    const { auth, addFactor } = await boot();
    await addFactor("f1");
    expect(await bindTotpSecrets(auth, [])).toMatchObject({ exitCode: 2, result: { dryRun: true, bound: [{ factorId: "f1" }] } });
    expect((await auth.adapter.getMfaFactor("f1"))!.secret).toMatch(/^v2\./);
  });

  it("refuses an unknown option instead of writing", async () => {
    const { auth, addFactor } = await boot(UPGRADE);
    await addFactor("f1");
    await expect(bindTotpSecrets(auth, ["--dryrun"])).rejects.toThrow(/--dry-run/);
    expect((await auth.adapter.getMfaFactor("f1"))!.secret).toMatch(/^v2\./);
  });

  it.each([["bind-totp-secret", "--dry-run"], ["--dry-run"]])("server.ts refuses a mistyped command instead of starting a server (%s)", async (...args) => {
    const { argv } = process;
    try {
      process.argv = ["node", "server.js", ...args];
      await expect(load("server")).rejects.toThrow(/Usage/);
    } finally {
      process.argv = argv;
      vi.resetModules(); // the next test loads server.ts again
    }
  });

  it.skipIf(!hasSqlite)("runs from server.ts: prints the result as JSON and exits without listening", async () => {
    const dir = mkdtempSync(join(tmpdir(), "authloom-bind-"));
    const over = { DATABASE_URL: "", DATABASE: join(dir, "auth.db"), AUTHLOOM_PRIVATE_KEY: "pem", REDIS_URL: "redis://127.0.0.1:1", PORT: "0", ...UPGRADE };
    const before = await boot({ DATABASE: over.DATABASE });
    await before.addFactor("f1");
    const { argv } = process;
    const log = vi.spyOn(console, "log").mockImplementation(() => undefined);
    const exited = new Promise((resolve) => vi.spyOn(process, "exit").mockImplementation((c) => (resolve(c), undefined as never)));
    const out: string[] = [];
    vi.spyOn(process.stdout, "write").mockImplementation(((s: string, cb?: () => void) => (out.push(s), cb?.(), true)) as typeof process.stdout.write);
    try {
      for (const [k, v] of Object.entries({ ...env, ...over })) vi.stubEnv(k, v);
      process.argv = ["node", "server.js", "bind-totp-secrets"];
      await load("server");
      expect(await exited).toBe(0);
      expect(log).not.toHaveBeenCalled(); // no "listening" line
      expect(JSON.parse(out.join(""))).toMatchObject({ dryRun: false, checked: 1, bound: [{ tenantId: "default", factorId: "f1" }] });
      expect((await before.auth.adapter.getMfaFactor("f1"))!.secret).toMatch(/^v3\./);
    } finally {
      process.argv = argv;
      vi.unstubAllEnvs();
      vi.restoreAllMocks();
      await before.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
