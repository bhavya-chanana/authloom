/**
 * Records every algorithm authloom and its dependencies ask Node.js for while the app is used. With "refuse" and no
 * exceptions only SHA-384, SHA-512, AES-256-GCM and ML-DSA-87 may appear, plus Argon2id for passwords.
 */
import nodeCrypto from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createSecretBox } from "../../src/core/secret-box.js";
import { signJson, verifyJson } from "../../src/http/signed.js";
import { createCore } from "../../src/http/core.js";
import { generateKeyPairPem, localKms } from "../../src/index.js";
import type { AuthloomConfig } from "../../src/index.js";
import { createResourceServer } from "../../src/resource/index.js";
import { createScimHandler } from "../../src/scim/index.js";
import { ok, setup, verifiedSignUp } from "../core/helpers.js";
import { code, mlDsa, PW, SECRET } from "./helpers.js";

const used = vi.hoisted(() => new Set<string>());
vi.mock("@node-rs/argon2", async (original) => {
  const m = await original<typeof import("@node-rs/argon2")>();
  return {
    ...m,
    hash: (...a: Parameters<typeof m.hash>) => (used.add(a[1]?.algorithm === 2 ? "argon2id" : "argon2 (other)"), m.hash(...a)),
    verify: (...a: Parameters<typeof m.verify>) => (used.add(String(a[0]).split("$")[1]!), m.verify(...a)),
  };
});

type Fn = (...args: unknown[]) => unknown;
const note = (s: unknown) => void used.add(String(s).toLowerCase().replace(/^sha-/, "sha"));
/** Where each node:crypto function takes the name of its algorithm. */
const NAMED_FIRST = ["createHash", "hash", "createHmac", "hkdf", "hkdfSync", "createCipheriv", "createDecipheriv", "createSign", "createVerify"];
const NAMED_FIFTH = ["pbkdf2", "pbkdf2Sync"];
/** Used by nothing here; a call is recorded under its own name and fails the test. sign and verify take the key's algorithm. */
const NEVER = ["scrypt", "scryptSync", "createDiffieHellman", "createECDH", "diffieHellman", "publicEncrypt", "privateDecrypt", "sign", "verify"];
const SUBTLE = ["digest", "importKey", "sign", "verify", "deriveKey", "deriveBits", "encrypt", "decrypt", "generateKey", "unwrapKey", "wrapKey"];

/** Every algorithm name in a Web Crypto argument: "SHA-384", { name, hash }, or a CryptoKey. */
function noteWeb(a: unknown): void {
  if (typeof a === "string" && /^(sha|hmac|hkdf|aes|ecdsa|ed|rsa|ml-|pbkdf2|x25519|ecdh)/i.test(a)) note(a);
  else if (nodeCrypto.webcrypto.CryptoKey && a instanceof nodeCrypto.webcrypto.CryptoKey) noteWeb(a.algorithm);
  else if (a && typeof a === "object" && !ArrayBuffer.isView(a)) {
    const { name, hash, length, namedCurve } = a as { name?: unknown; hash?: unknown; length?: number; namedCurve?: string };
    if (typeof name === "string") note(name + (/^aes/i.test(name) && length ? `-${length}` : "") + (namedCurve ? ` ${namedCurve}` : ""));
    if (hash) noteWeb(hash);
  }
}

const restore: (() => void)[] = [];
beforeAll(() => {
  const patch = (target: Record<string, unknown>, name: string, before: (args: unknown[]) => void) => {
    const original = target[name] as Fn | undefined;
    if (typeof original !== "function") return; // not in this Node.js version
    target[name] = function (this: unknown, ...args: unknown[]) {
      before(args);
      return original.apply(this, args);
    };
    restore.push(() => void (target[name] = original));
  };
  const c = nodeCrypto as unknown as Record<string, unknown>;
  for (const n of NAMED_FIRST) patch(c, n, (a) => note(a[0]));
  for (const n of NAMED_FIFTH) patch(c, n, (a) => note(a[4]));
  for (const n of NEVER) patch(c, n, () => note(n));
  const subtle = Object.getPrototypeOf(globalThis.crypto.subtle) as Record<string, unknown>;
  for (const n of SUBTLE) patch(subtle, n, (a) => a.forEach(noteWeb));
  syncBuiltinESMExports();
});
afterAll(() => {
  restore.forEach((f) => f());
  syncBuiltinESMExports();
});
beforeEach(() => used.clear());

/** Constructions, not algorithms: the hash they run on is recorded next to them. */
const seen = () => [...used].filter((a) => a !== "hmac" && a !== "hkdf").sort();

const ISS = "https://auth.test";
const email = "ann@example.com";
const pem = generateKeyPairPem(mlDsa ? "ML-DSA-87" : "ES256").privateKeyPem;

async function useEverything(over: Partial<AuthloomConfig>, mode?: "refuse") {
  const s = setup({
    secret: SECRET,
    emailVerification: {},
    dns: { resolveTxt: async () => [[txt]] },
    jwt: mlDsa ? { issuer: ISS, audience: "api", alg: "ML-DSA-87", privateKeyPem: pem, checkRevocation: true } : undefined,
    ...over,
  });
  let txt = "";
  const { auth, adapter, mails, magic, invites } = s;

  // Sign-up, email, sessions, passwords.
  const { user, session, sessionToken } = await verifiedSignUp(adapter, auth.signUp({ email, password: PW }));
  await adapter.updateUser(user.id, { emailVerifiedAt: null });
  await auth.requestEmailVerification(user.id);
  await auth.verifyEmail(mails.at(-1)!.token, { keepSessionId: session.id });
  expect((await auth.validateSession(sessionToken))!.user.id).toBe(user.id);
  expect(await code(auth.signIn({ email, password: "wrong password here" }))).toBe("INVALID_CREDENTIALS");
  expect(await code(auth.signIn({ email: "nobody@example.com", password: PW }))).toBe("INVALID_CREDENTIALS");
  await auth.changePassword(user.id, PW, "another long passphrase");
  await auth.requestPasswordReset(email);
  await auth.resetPassword(mails.at(-1)!.token, PW);
  await auth.signOut((await ok(auth.signIn({ email, password: PW }))).sessionToken);
  await auth.magicLinks.request(email);
  await ok(auth.magicLinks.verify(magic.at(-1)!.token));

  // Invitations, API keys, domains, SCIM.
  await auth.invitations.create({ email: "bob@example.com" });
  await auth.invitations.accept(invites.at(-1)!.token, { password: PW });
  const { key } = await auth.apiKeys.create({ name: "k", scopes: ["scim"] });
  await auth.apiKeys.verify(key);
  expect(await code(auth.apiKeys.verify(`${key.slice(0, -4)}AAAA`))).toBe("INVALID_API_KEY");
  const d = await auth.domains.add("example.com");
  txt = d.txtRecord.value;
  expect((await auth.domains.verify(d.domain.id)).verified).toBe(true);
  const scim = createScimHandler(auth, { exposeRole: () => true });
  const call = (path: string, init: RequestInit = {}) =>
    scim(new Request(`https://app.test/t/default/scim/v2${path}`, { ...init, headers: { authorization: `Bearer ${key}`, "content-type": "application/scim+json", ...init.headers } }));
  const made = await call("/Users", { method: "POST", body: JSON.stringify({ schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"], userName: "carol@example.com" }) });
  expect(made.status).toBe(201);
  const { id } = (await made.json()) as { id: string };
  const etag = made.headers.get("etag")!;
  const put = await call(`/Users/${id}`, { method: "PUT", headers: { "if-match": etag }, body: JSON.stringify({ schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"], userName: "carol@example.com", displayName: "Carol" }) });
  expect(put.status).toBe(200);

  // HTTP layer.
  const core = createCore(auth, { secret: SECRET });
  const post = { method: "POST", url: "https://app.test/sign-in", path: "/sign-in", header: (n: string) => (n.toLowerCase() === "origin" ? "https://app.test" : null), body: { email, password: PW }, ip: "203.0.113.7" };
  expect((await core.handle(post, () => undefined))!.status).toBe(200);

  // Second factor: a user who has MFA from before signs in with a recovery code.
  await adapter.updateUser(user.id, { mfaEnabled: true });
  const [recoveryCode] = await auth.mfa.regenerateRecoveryCodes(user.id);
  const challenge = await auth.signIn({ email, password: PW });
  if (!challenge.mfaRequired) throw new Error("MFA was skipped");
  await auth.mfa.verifySignIn(challenge.mfaToken, { recoveryCode: recoveryCode! });

  // Tokens.
  if (mlDsa) {
    const first = await auth.issueTokens(user.id);
    const second = await auth.refresh(first.refreshToken);
    await auth.verifyAccessToken(second.accessToken);
    const rs = createResourceServer({ issuer: ISS, audience: "api", jwks: (await auth.getJwks()) as never, now: s.clock.now, ...(mode ? { cnsa2: true } : {}) } as Parameters<typeof createResourceServer>[0]);
    if (mode) await rs.verify(second.accessToken);
    expect(await code(auth.refresh(first.refreshToken))).toBe("TOKEN_REUSED");
  }

  // Encryption and cookie signing. Every feature that stores a secret needs an exception, so these run on their own.
  for (const kms of [undefined, localKms(SECRET, "k", { cnsa2: mode })]) {
    const box = createSecretBox(SECRET, "totp", kms, mode ?? null);
    expect(await box.decrypt(await box.encrypt("s", "a"), "a")).toBe("s");
  }
  const h = mode ? "SHA-384" : "SHA-256";
  expect(await verifyJson(SECRET, await signJson(SECRET, 1, h), [h])).toBe(1);
}

describe("algorithms in use", () => {
  it('"refuse" with no exceptions: only the list, and Argon2id for passwords', async () => {
    await useEverything({ cnsa2: { existingData: "refuse" } }, "refuse");
    const allowed = ["aes-256-gcm", "argon2id", "ml-dsa-87", "sha384", "sha512"];
    expect(seen().filter((a) => !allowed.includes(a))).toEqual([]);
    expect(seen()).toEqual(expect.arrayContaining(["aes-256-gcm", "argon2id", "sha384", ...(mlDsa ? ["ml-dsa-87"] : [])]));
  });

  // The test above sees only the flows it runs. A file missing here is a new use of SHA-1 or SHA-256: make it follow `cnsa2`
  // (or an exception), then list it.
  it("only these source files name SHA-1 or SHA-256", () => {
    const src = new URL("../../src/", import.meta.url);
    const files = readdirSync(src, { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".ts"));
    const named = files.filter((f) => /["'`]sha-?(1|256)["'`]|\bsha256Hex\b/i.test(readFileSync(new URL(f.replaceAll("\\", "/"), src), "utf8")));
    expect(named.map((f) => f.replaceAll("\\", "/")).sort()).toEqual([
      "core/crypto.ts",
      "core/jwt.ts",
      "core/password.ts",
      "core/secret-box.ts",
      "core/totp.ts",
      "http/core.ts",
      "http/signed.ts",
      "provider/tenant.ts",
      "provider/util.ts",
    ]);
  });

  it("the recorder sees what the default mode uses", async () => {
    await useEverything({});
    expect(seen()).toEqual(expect.arrayContaining(["aes-256-gcm", "argon2id", "sha256"]));
  });
});
