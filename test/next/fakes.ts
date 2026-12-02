import { vi } from "vitest";
import type { Provider, ProviderTenant, AuthorizeResult, EndpointRequest, ConsentRequest } from "../../src/provider/types.js";

/** Hand-written Provider fake that records calls. */
export function fakeProvider(opts: { authorize?: (url: string, session: unknown) => AuthorizeResult } = {}) {
  const calls: Record<string, unknown[]> = {};
  const rec = (n: string, v: unknown) => void (calls[n] ??= []).push(v);
  const mkTenant = (tenantId: string): ProviderTenant => ({
    tenantId,
    issuer: `https://auth.test${tenantId === "default" ? "" : `/t/${tenantId}`}`,
    clients: {} as ProviderTenant["clients"],
    discovery: () => ({ issuer: `https://auth.test/${tenantId}` }),
    authorize: (url, session) => {
      rec(`authorize:${tenantId}`, { url: String(url), session });
      return Promise.resolve(opts.authorize ? opts.authorize(String(url), session) : { type: "redirect", url: "https://rp.test/cb?code=abc" });
    },
    getConsentRequest: (t) => {
      rec("getConsent", t);
      const r: ConsentRequest = { clientId: "c1", clientName: "App", userId: t.split(":")[1] ?? "u", scopes: ["openid"], returnTo: "https://auth.test/oauth2/authorize?x=1", expiresAt: new Date(0) };
      return Promise.resolve(r);
    },
    submitConsent: (t, d) => {
      rec("submitConsent", { t, d });
      return Promise.resolve({ url: "https://auth.test/oauth2/authorize?x=1" });
    },
    token: (r: EndpointRequest) => {
      rec(`token:${tenantId}`, r);
      return Promise.resolve({ status: 200, headers: { "Cache-Control": "no-store" }, body: { access_token: "at", token_type: "Bearer" } });
    },
    userinfo: (r) => {
      rec("userinfo", r);
      return Promise.resolve({ status: 200, headers: {}, body: { sub: "u" } });
    },
    revoke: (r) => {
      rec("revoke", r);
      return Promise.resolve({ status: 200, headers: {}, body: null });
    },
    introspect: (r) => {
      rec("introspect", r);
      return Promise.resolve({ status: 200, headers: {}, body: { active: false } });
    },
    endSession: (r) => {
      rec("endSession", r);
      return Promise.resolve({ url: r.params.post_logout_redirect_uri ?? null, signOutUserId: r.params.sign_out_user ?? null });
    },
    listConsents: () => Promise.resolve([]),
    revokeConsent: () => Promise.resolve(),
  });
  const tenants = new Map<string, ProviderTenant>();
  const get = (id: string): ProviderTenant => tenants.get(id) ?? (tenants.set(id, mkTenant(id)), tenants.get(id)!);
  const provider: Provider = { ...mkTenant("default"), tenant: vi.fn((id: string) => get(id)) };
  return { provider, calls };
}
