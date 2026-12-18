import { generateKeyPairSync } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify } from "jose";
import { describe, expect, it } from "vitest";
import { generateKeyPairPem } from "../../src/index.js";
import { createResourceServer } from "../../src/resource/index.js";
import { basic, form, getCode, ISS, newClient, setup, signedUp } from "./helpers.js";

const supported = (() => {
  try {
    generateKeyPairSync("ml-dsa-44" as "x448");
    return true;
  } catch {
    return false;
  }
})();

describe.skipIf(!supported)("provider with an ML-DSA signing key", () => {
  // Active ML-DSA-65 key with jwt.alg left at its ES256 default: discovery must follow the active key.
  const mkKeys = () => [
    { privateKeyPem: generateKeyPairPem("ES256").privateKeyPem, status: "verify-only" as const },
    { privateKeyPem: generateKeyPairPem("ML-DSA-65").privateKeyPem, alg: "ML-DSA-65" as const },
  ];

  it("advertises the active key's alg in discovery", () => {
    const h = setup({ jwt: { issuer: ISS, audience: "api", keys: mkKeys() } });
    expect(h.provider.discovery().id_token_signing_alg_values_supported).toEqual(["ML-DSA-65"]);
  });

  it("issues an ID token without at_hash", async () => {
    const h = setup({ jwt: { issuer: ISS, audience: "api", keys: mkKeys() } });
    const c = await newClient(h, { scopes: ["openid"], grantTypes: ["authorization_code"] });
    const { session } = await signedUp(h);
    const g = await getCode(h, c.client.id, session, { scope: "openid", nonce: "n-1" });
    const r = await h.provider.token(
      form({ grant_type: "authorization_code", code: g.code, redirect_uri: "https://app.test/cb", code_verifier: g.verifier }, basic(c.client.id, c.secret!)),
    );
    const body = r.body as unknown as { id_token: string };
    expect(decodeProtectedHeader(body.id_token).alg).toBe("ML-DSA-65");
    const idt = await jwtVerify(body.id_token, createLocalJWKSet((await h.auth.getJwks()) as never), { issuer: ISS, audience: c.client.id });
    expect(idt.payload.nonce).toBe("n-1");
    expect(idt.payload).not.toHaveProperty("at_hash");
  });

  it("never accepts an ML-DSA ID token without nonce as an access token", async () => {
    // ML-DSA ID tokens carry no at_hash; without a nonce they must still be told apart from first-party JWTs.
    const h = setup({ jwt: { issuer: ISS, audience: "api", keys: mkKeys() } });
    const c = await newClient(h, { scopes: ["openid"], grantTypes: ["authorization_code"] });
    const { session } = await signedUp(h);
    const g = await getCode(h, c.client.id, session, { scope: "openid" });
    const r = await h.provider.token(
      form({ grant_type: "authorization_code", code: g.code, redirect_uri: "https://app.test/cb", code_verifier: g.verifier }, basic(c.client.id, c.secret!)),
    );
    const idToken = (r.body as unknown as { id_token: string }).id_token;
    const rs = createResourceServer({ issuer: ISS, audience: c.client.id, jwks: (await h.auth.getJwks()) as never });
    await expect(rs.verify(idToken)).rejects.toMatchObject({ code: "invalid_token" });
  });
});

describe.skipIf(!supported)("ML-DSA-only app (no ES256 key anywhere)", () => {
  it("signs, publishes, advertises and is verified by a pinned resource server", async () => {
    // One setting: jwt.alg. No jwt.keys, no ES256 key.
    const h = setup({ jwt: { issuer: ISS, audience: "api", alg: "ML-DSA-87", privateKeyPem: generateKeyPairPem("ML-DSA-87").privateKeyPem } });
    expect(h.provider.discovery().id_token_signing_alg_values_supported).toEqual(["ML-DSA-87"]);
    const jwks = (await h.auth.getJwks()) as { keys: { alg: string }[] };
    expect(jwks.keys.map((k) => k.alg)).toEqual(["ML-DSA-87"]);

    const c = await newClient(h, { scopes: ["openid"], grantTypes: ["authorization_code", "client_credentials"] });
    const { session } = await signedUp(h);
    const g = await getCode(h, c.client.id, session, { scope: "openid", nonce: "n" });
    const r = await h.provider.token(
      form({ grant_type: "authorization_code", code: g.code, redirect_uri: "https://app.test/cb", code_verifier: g.verifier }, basic(c.client.id, c.secret!)),
    );
    const body = r.body as unknown as { id_token: string; access_token: string };
    expect(decodeProtectedHeader(body.id_token).alg).toBe("ML-DSA-87");
    expect(decodeProtectedHeader(body.access_token).alg).toBe("ML-DSA-87");

    const server = createServer((_q, res) => void res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(jwks)));
    await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
    try {
      const jwksUri = `http://127.0.0.1:${(server.address() as AddressInfo).port}/jwks.json`;
      const rs = createResourceServer({ issuer: ISS, audience: "api", jwksUri, algorithms: ["ML-DSA-87"] });
      expect((await rs.verify(body.access_token)).clientId).toBe(c.client.id);
      // pinned to a different PQ level, the same token is refused
      const other = createResourceServer({ issuer: ISS, audience: "api", jwksUri, algorithms: ["ML-DSA-65"] });
      await expect(other.verify(body.access_token)).rejects.toMatchObject({ code: "invalid_token" });
    } finally {
      await new Promise((ok) => server.close(ok));
    }
  });
});
