import { describe, expect, it } from "vitest";
import { basic, authorizeUrl, form, ISS, newClient, pkce, q, REDIRECT, setup, signedUp } from "./helpers.js";

const scope = "openid profile email offline_access";

async function world() {
  const records: Record<string, string[][]> = {};
  const h = setup({ dns: { resolveTxt: async (n: string) => records[n] ?? Promise.reject(new Error("ENOTFOUND")) } });
  await h.auth.tenants.create({ id: "acme", name: "Acme" });
  const acme = h.auth.tenant("acme");
  const { domain, txtRecord } = await acme.domains.add("acme.com");
  records[txtRecord.name] = [[txtRecord.value]];
  await acme.domains.verify(domain.id);
  await acme.sso.create({ name: "IdP", issuer: "https://idp.test", clientId: "c", clientSecret: "s" });
  const tp = h.provider.tenant("acme");
  const iss = `${ISS}/t/acme`;
  const { client, secret } = await newClient(h, { scopes: ["openid", "profile", "email", "offline_access"], grantTypes: ["authorization_code", "refresh_token"] }, "acme");
  const user = (await signedUp(h, "ann@acme.com", "acme")).user;
  const session = (amr: ("pwd" | "sso")[]) => ({ userId: user.id, authTime: new Date(), amr });
  const enforce = () => h.auth.tenants.updateSettings("acme", { enforceSso: true });
  const authorize = (amr: ("pwd" | "sso")[], extra: Record<string, string> = {}) =>
    tp.authorize(authorizeUrl(client.id, { challenge: pkce().challenge, scope, ...extra }, iss), session(amr));
  const mint = async (amr: ("pwd" | "sso")[]) => {
    const { verifier, challenge } = pkce();
    const r = await tp.authorize(authorizeUrl(client.id, { challenge, scope }, iss), session(amr));
    if (r.type !== "redirect") throw new Error("no code");
    return { code: q(r.url).get("code")!, verifier };
  };
  const exchange = (params: Record<string, string>) => tp.token(form(params, basic(client.id, secret!)));
  const redeem = (g: { code: string; verifier: string }) => exchange({ grant_type: "authorization_code", code: g.code, redirect_uri: REDIRECT, code_verifier: g.verifier });
  const introspect = (params: Record<string, string>) => tp.introspect(form(params, basic(client.id, secret!)));
  return { h, introspect, enforce, authorize, mint, exchange, redeem };
}

describe("enforceSso in the provider", () => {
  it("authorize: a non-SSO session is sent to login (login_required with prompt=none); an SSO session gets a code", async () => {
    const w = await world();
    await w.enforce();
    expect((await w.authorize(["pwd"])).type).toBe("login");
    const none = await w.authorize(["pwd"], { prompt: "none" });
    expect(none.type === "redirect" && q(none.url).get("error")).toBe("login_required");
    const ok = await w.authorize(["sso"]);
    expect(ok.type === "redirect" && q(ok.url).get("code")).toBeTruthy();
  });

  it("code grant: a code minted from a password session is refused once enforcement is on", async () => {
    const w = await world();
    const g = await w.mint(["pwd"]);
    await w.enforce();
    const r = await w.redeem(g);
    expect(r.status).toBe(400);
    expect(r.body?.error).toBe("invalid_grant");
    expect((await w.redeem(await w.mint(["sso"]))).status).toBe(200);
  });

  it("refresh grant: a non-SSO token is refused and its family revoked; an SSO token rotates", async () => {
    const w = await world();
    const pwd = (await w.redeem(await w.mint(["pwd"]))).body!.refresh_token as string;
    await w.enforce();
    const sso = (await w.redeem(await w.mint(["sso"]))).body!.refresh_token as string;
    const rt = (t: string) => w.exchange({ grant_type: "refresh_token", refresh_token: t });
    expect(await rt(pwd)).toMatchObject({ status: 400, body: { error: "invalid_grant" } });
    expect(await rt(pwd)).toMatchObject({ status: 400, body: { error: "invalid_grant", error_description: "Refresh token revoked" } });
    expect((await rt(sso)).status).toBe(200);
  });

  it("introspection reports a non-SSO refresh token as inactive once enforcement is on", async () => {
    const w = await world();
    const pwd = (await w.redeem(await w.mint(["pwd"]))).body!.refresh_token as string;
    const sso = (await w.redeem(await w.mint(["sso"]))).body!.refresh_token as string;
    const ask = (t: string) => w.introspect({ token: t, token_type_hint: "refresh_token" });
    expect((await ask(pwd)).body?.active).toBe(true);
    await w.enforce();
    expect((await ask(pwd)).body?.active).toBe(false);
    expect((await ask(sso)).body?.active).toBe(true);
  });
});
