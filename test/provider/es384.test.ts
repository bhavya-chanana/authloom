import { createHash } from "node:crypto";
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify } from "jose";
import { describe, expect, it } from "vitest";
import { generateKeyPairPem } from "../../src/index.js";
import { createResourceServer } from "../../src/resource/index.js";
import { basic, form, getCode, ISS, newClient, setup, signedUp } from "./helpers.js";

async function tokens(h: ReturnType<typeof setup>) {
  const c = await newClient(h, { scopes: ["openid"], grantTypes: ["authorization_code"] });
  const { session } = await signedUp(h);
  const g = await getCode(h, c.client.id, session, { scope: "openid", nonce: "n-1" });
  const r = await h.provider.token(
    form({ grant_type: "authorization_code", code: g.code, redirect_uri: "https://app.test/cb", code_verifier: g.verifier }, basic(c.client.id, c.secret!)),
  );
  return { clientId: c.client.id, ...(r.body as unknown as { id_token: string; access_token: string }) };
}
const leftHalf = (hash: string, token: string) => {
  const d = createHash(hash).update(token).digest();
  return d.subarray(0, d.length / 2).toString("base64url");
};

describe("provider with an ES384 signing key", () => {
  it("one setting: signs, publishes and advertises ES384, and at_hash uses SHA-384", async () => {
    const h = setup({ jwt: { issuer: ISS, audience: "api", alg: "ES384", privateKeyPem: generateKeyPairPem("ES384").privateKeyPem } });
    expect(h.provider.discovery().id_token_signing_alg_values_supported).toEqual(["ES384"]);
    const t = await tokens(h);
    expect(decodeProtectedHeader(t.id_token).alg).toBe("ES384");
    expect(decodeProtectedHeader(t.access_token)).toMatchObject({ alg: "ES384", typ: "at+jwt" });

    const jwks = (await h.auth.getJwks()) as never;
    const { payload } = await jwtVerify(t.id_token, createLocalJWKSet(jwks), { issuer: ISS, audience: t.clientId, algorithms: ["ES384"] });
    // OIDC Core 3.1.3.6: left half of the hash that the ID token's alg uses
    expect(payload.at_hash).toBe(leftHalf("sha384", t.access_token));

    const verify = (algorithms?: string[]) => createResourceServer({ issuer: ISS, audience: "api", jwks, algorithms }).verify(t.access_token);
    expect((await verify()).clientId).toBe(t.clientId);
    expect((await verify(["ES384"])).clientId).toBe(t.clientId);
    expect(() => createResourceServer({ issuer: ISS, audience: "api", jwks, algorithms: ["ES256"] })).toThrow(/algorithms/);
    // an ID token is never an access token
    await expect(createResourceServer({ issuer: ISS, audience: t.clientId, jwks }).verify(t.id_token)).rejects.toMatchObject({ code: "invalid_token" });
  });

  it("follows the active key during a rotation, while jwt.alg stays at its ES256 default", async () => {
    const es256 = { privateKeyPem: generateKeyPairPem("ES256").privateKeyPem };
    const es384 = { privateKeyPem: generateKeyPairPem("ES384").privateKeyPem, alg: "ES384" as const };
    const before = setup({ jwt: { issuer: ISS, audience: "api", keys: [es256, { ...es384, status: "verify-only" }] } });
    expect(before.provider.discovery().id_token_signing_alg_values_supported).toEqual(["ES256"]);
    const a = await tokens(before);
    expect(decodeProtectedHeader(a.id_token).alg).toBe("ES256");
    const after = setup({ jwt: { issuer: ISS, audience: "api", keys: [{ ...es256, status: "verify-only" }, es384] } });
    expect(after.provider.discovery().id_token_signing_alg_values_supported).toEqual(["ES384"]);
    const b = await tokens(after);
    expect(decodeProtectedHeader(b.id_token).alg).toBe("ES384");

    // either JWKS verifies tokens from both sides of the switch, each with its own at_hash
    for (const h of [before, after]) {
      const keys = createLocalJWKSet((await h.auth.getJwks()) as never);
      expect((await jwtVerify(a.id_token, keys, { issuer: ISS })).payload.at_hash).toBe(leftHalf("sha256", a.access_token));
      expect((await jwtVerify(b.id_token, keys, { issuer: ISS })).payload.at_hash).toBe(leftHalf("sha384", b.access_token));
    }
  });
});
