import { describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom, generateKeyPairPem } from "../../src/index.js";
import { sha256Hex } from "../../src/core/crypto.js";
import { createProvider } from "../../src/provider/index.js";
import { code, getCode, newClient, form, basic, REDIRECT, setup, signedUp } from "./helpers.js";

const opts = { loginUrl: () => "https://x/login", consentUrl: () => "https://x/consent" };

describe("createProvider configuration", () => {
  it("requires jwt, an asymmetric alg and config.secret", () => {
    const noJwt = createAuthloom({ adapter: memoryAdapter(), secret: "s".repeat(40) });
    expect(() => createProvider(noJwt, opts)).toThrowError(expect.objectContaining({ code: "CONFIG_ERROR" }));
    const hs = createAuthloom({ adapter: memoryAdapter(), secret: "s".repeat(40), jwt: { issuer: "https://a", audience: "x", alg: "HS256", secret: "k".repeat(32) } });
    expect(() => createProvider(hs, opts)).toThrowError(expect.objectContaining({ code: "CONFIG_ERROR" }));
    const noSecret = createAuthloom({ adapter: memoryAdapter(), jwt: { issuer: "https://a", audience: "x", privateKeyPem: generateKeyPairPem().privateKeyPem } });
    expect(() => createProvider(noSecret, opts)).toThrowError(expect.objectContaining({ code: "CONFIG_ERROR" }));
    expect(() => createProvider({} as never, opts)).toThrowError(expect.objectContaining({ code: "CONFIG_ERROR" }));
  });
  it("caches tenants and exposes the default tenant at the root", () => {
    const { provider } = setup();
    expect(provider.tenant("acme")).toBe(provider.tenant("acme"));
    expect(provider.tenantId).toBe("default");
    expect(provider.issuer).toBe("https://auth.test");
    expect(provider.tenant("acme").issuer).toBe("https://auth.test/t/acme");
  });
});

describe("client admin", () => {
  it("creates confidential clients with a one-time secret stored only as a hash", async () => {
    const h = setup();
    const { client, clientSecret } = await h.provider.clients.create({ name: "My App", redirectUris: [REDIRECT] });
    expect(client.id).toMatch(/^[A-Za-z0-9_-]{24}$/);
    expect(clientSecret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(client).not.toHaveProperty("secretHash");
    expect(client).toMatchObject({
      tenantId: "default",
      grantTypes: ["authorization_code", "refresh_token"],
      scopes: ["openid", "profile", "email"],
      tokenEndpointAuthMethod: "client_secret_basic",
      firstParty: false,
    });
    const stored = await h.adapter.getClient(client.id);
    expect(stored?.secretHash).toMatch(/^[0-9a-f]{64}$/);
    expect(stored?.secretHash).not.toContain(clientSecret!);
    expect(await h.provider.clients.get(client.id)).toEqual(client);
    expect(await h.provider.clients.list()).toEqual([client]);
  });
  it("creates public clients without a secret", async () => {
    const h = setup();
    const { client, clientSecret } = await h.provider.clients.create({ name: "SPA", redirectUris: ["http://localhost:3000/cb"], tokenEndpointAuthMethod: "none" });
    expect(clientSecret).toBeNull();
    expect((await h.adapter.getClient(client.id))?.secretHash).toBeNull();
    expect(await code(h.provider.clients.rotateSecret(client.id))).toBe("INVALID_REQUEST");
  });
  it("validates redirect URIs", async () => {
    const { provider } = setup();
    const bad = (uris: string[]) => code(provider.clients.create({ name: "x", redirectUris: uris }));
    expect(await bad(["http://app.test/cb"])).toBe("INVALID_REQUEST");
    expect(await bad(["/relative"])).toBe("INVALID_REQUEST");
    expect(await bad(["https://app.test/cb#frag"])).toBe("INVALID_REQUEST");
    expect(await bad(["https://*.app.test/cb"])).toBe("INVALID_REQUEST");
    expect(await bad(["https://user:pw@app.test/cb"])).toBe("INVALID_REQUEST");
    expect(await bad(["javascript:alert(1)"])).toBe("INVALID_REQUEST");
    expect(await bad([])).toBe("INVALID_REQUEST");
    expect(await bad(["http://localhost:8080/cb", "http://127.0.0.1/cb", "https://app.test/cb"])).toBe("ok");
    expect(await code(provider.clients.create({ name: "x", redirectUris: [REDIRECT], postLogoutRedirectUris: ["http://evil.test/"] }))).toBe("INVALID_REQUEST");
  });
  it("validates grants, scopes, names and public-client rules", async () => {
    const { provider } = setup({}, { extraScopes: ["api:read"] });
    const c = (i: object) => code(provider.clients.create({ name: "x", redirectUris: [REDIRECT], ...i }));
    expect(await c({ name: "" })).toBe("INVALID_REQUEST");
    expect(await c({ grantTypes: ["password"] })).toBe("INVALID_REQUEST");
    expect(await c({ grantTypes: [] })).toBe("INVALID_REQUEST");
    expect(await c({ scopes: ["openid", "admin"] })).toBe("INVALID_SCOPE");
    expect(await c({ scopes: ["openid", "api:read", "offline_access"] })).toBe("ok");
    expect(await c({ tokenEndpointAuthMethod: "none", grantTypes: ["client_credentials"] })).toBe("INVALID_REQUEST");
    expect(await c({ tokenEndpointAuthMethod: "bogus" })).toBe("INVALID_REQUEST");
    expect(await c({ grantTypes: ["client_credentials"], redirectUris: [] })).toBe("ok");
  });
  it("updates (revalidating), rotates secrets and deletes with cascade", async () => {
    const h = setup();
    const { client, secret } = await newClient(h, { firstParty: false });
    const upd = await h.provider.clients.update(client.id, { name: "Renamed", scopes: ["openid"], redirectUris: [REDIRECT, "https://app.test/cb2"] });
    expect(upd).toMatchObject({ name: "Renamed", scopes: ["openid"] });
    expect(upd).not.toHaveProperty("secretHash");
    expect(await code(h.provider.clients.update(client.id, { redirectUris: ["http://evil.test/"] }))).toBe("INVALID_REQUEST");
    expect(await code(h.provider.clients.update(client.id, { tokenEndpointAuthMethod: "none" }))).toBe("INVALID_REQUEST");
    expect(await code(h.provider.clients.update("nope", { name: "x" }))).toBe("INVALID_CLIENT");

    const rot = await h.provider.clients.rotateSecret(client.id);
    expect(rot.clientSecret).not.toBe(secret);
    const p = { grant_type: "client_credentials" };
    expect((await h.provider.token(form(p, basic(client.id, secret!)))).status).toBe(401);

    const { session } = await signedUp(h);
    const rc = await newClient(h, { scopes: ["openid", "offline_access"] });
    const { code: c1, verifier } = await getCode(h, rc.client.id, session, { scope: "openid offline_access" });
    const tok = await h.provider.token(form({ grant_type: "authorization_code", code: c1, redirect_uri: REDIRECT, code_verifier: verifier }, basic(rc.client.id, rc.secret!)));
    expect(tok.body?.refresh_token).toBeTruthy();
    await h.provider.clients.delete(rc.client.id);
    expect(await h.provider.clients.get(rc.client.id)).toBeNull();
    expect(await h.adapter.getRefreshTokenByHash(sha256Hex(tok.body!.refresh_token as string))).toBeNull();
    await h.provider.clients.delete(rc.client.id); // idempotent
  });
  it("scopes admin to the tenant", async () => {
    const h = setup();
    await h.auth.tenants.create({ id: "acme", name: "Acme" });
    const { client } = await newClient(h);
    const b = h.provider.tenant("acme").clients;
    expect(await b.get(client.id)).toBeNull();
    expect(await b.list()).toEqual([]);
    expect(await code(b.update(client.id, { name: "x" }))).toBe("INVALID_CLIENT");
    await b.delete(client.id);
    expect(await h.provider.clients.get(client.id)).not.toBeNull();
    expect(await code(h.provider.tenant("ghost").clients.create({ name: "x", redirectUris: [REDIRECT] }))).toBe("TENANT_NOT_FOUND");
  });
});

describe("discovery", () => {
  it("advertises the endpoint layout for each tenant", async () => {
    const h = setup({}, { extraScopes: ["api:read"] });
    await h.auth.tenants.create({ id: "acme", name: "Acme" });
    const d = h.provider.discovery();
    expect(d).toMatchObject({
      issuer: "https://auth.test",
      authorization_endpoint: "https://auth.test/oauth2/authorize",
      token_endpoint: "https://auth.test/oauth2/token",
      userinfo_endpoint: "https://auth.test/oauth2/userinfo",
      revocation_endpoint: "https://auth.test/oauth2/revoke",
      introspection_endpoint: "https://auth.test/oauth2/introspect",
      end_session_endpoint: "https://auth.test/oauth2/logout",
      jwks_uri: "https://auth.test/.well-known/jwks.json",
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["ES256"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
    });
    expect(d.scopes_supported).toEqual(["openid", "profile", "email", "offline_access", "api:read"]);
    expect(d.grant_types_supported).toEqual(["authorization_code", "refresh_token", "client_credentials"]);
    expect(d.claims_supported).toEqual(expect.arrayContaining(["sub", "auth_time", "nonce", "at_hash", "email"]));
    expect(d.prompt_values_supported).toEqual(["none", "login", "consent"]);
    const a = h.provider.tenant("acme").discovery();
    expect(a.issuer).toBe("https://auth.test/t/acme");
    expect(a.token_endpoint).toBe("https://auth.test/t/acme/oauth2/token");
    expect(a.jwks_uri).toBe("https://auth.test/t/acme/.well-known/jwks.json");
  });
});
