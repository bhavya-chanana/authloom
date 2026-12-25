import { createHash, randomBytes } from "node:crypto";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom, generateKeyPairPem } from "../../src/index.js";
import type { Authloom, AuthloomConfig, AuthloomEvent } from "../../src/index.js";
import { createProvider } from "../../src/provider/index.js";
import type { CreateClientInput, EndpointResponse, ProviderOptions, ProviderSessionInfo } from "../../src/provider/index.js";
import { signUpOk } from "../core/helpers.js";

export const ISS = "https://auth.test";
export const PW = "correct horse battery";
export const REDIRECT = "https://app.test/cb";
export const SECRET = "s".repeat(40);
const pem = generateKeyPairPem("ES256").privateKeyPem;

export function setup(over: Partial<AuthloomConfig> = {}, opts: Partial<ProviderOptions> = {}) {
  // Starts at the real time so oauth4webapi (which reads the system clock) agrees with token timestamps.
  let t = Date.now();
  const clock = { now: () => new Date(t), advance: (ms: number) => (t += ms) };
  const events: AuthloomEvent[] = [];
  const adapter = memoryAdapter();
  const auth: Authloom = createAuthloom({
    adapter,
    secret: SECRET,
    jwt: { issuer: ISS, audience: "api", privateKeyPem: pem },
    now: clock.now,
    hooks: { onEvent: (e) => void events.push(e) },
    ...over,
  });
  const provider = createProvider(auth, {
    loginUrl: ({ tenantId, returnTo, loginHint, prompt }) =>
      `https://auth.test/login?tenant=${tenantId}&returnTo=${encodeURIComponent(returnTo)}${loginHint ? `&hint=${encodeURIComponent(loginHint)}` : ""}${prompt ? `&prompt=${prompt}` : ""}`,
    consentUrl: ({ tenantId, consentToken, returnTo }) =>
      `https://auth.test/consent?tenant=${tenantId}&token=${consentToken}&returnTo=${encodeURIComponent(returnTo)}`,
    ...opts,
  });
  return { auth, adapter, provider, clock, events };
}
export type Harness = ReturnType<typeof setup>;

export const code = (p: Promise<unknown>) => p.then(() => "ok", (e: { code?: string }) => e.code);

export async function signedUp(h: Harness, email = "ann@example.com", tenant?: string) {
  const a = tenant ? h.auth.tenant(tenant) : h.auth;
  const r = await signUpOk(a.signUp({ email, password: PW, name: "Ann Lee" }));
  const session: ProviderSessionInfo = { userId: r.user.id, authTime: r.session.createdAt, amr: r.session.amr, sessionId: r.session.id };
  return { user: r.user, session, sessionToken: r.sessionToken };
}

export function pkce() {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

export function authorizeUrl(clientId: string, p: Record<string, string | undefined> & { challenge?: string } = {}, iss = ISS) {
  const { challenge, ...rest } = p;
  const q = new URLSearchParams({
    client_id: clientId,
    redirect_uri: REDIRECT,
    response_type: "code",
    scope: "openid profile email",
    state: "st-1",
    code_challenge_method: "S256",
    ...(challenge ? { code_challenge: challenge } : {}),
  });
  for (const [k, v] of Object.entries(rest)) {
    if (v === undefined) q.delete(k);
    else q.set(k, v);
  }
  return `${iss}/oauth2/authorize?${q}`;
}

export const basic = (id: string, secret: string) =>
  "Basic " + Buffer.from(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`).toString("base64");

export const q = (url: string) => new URL(url).searchParams;

export async function newClient(h: Harness, input: Partial<CreateClientInput> = {}, tenant?: string) {
  const p = tenant ? h.provider.tenant(tenant) : h.provider;
  const r = await p.clients.create({ name: "App", firstParty: true, redirectUris: [REDIRECT], postLogoutRedirectUris: ["https://app.test/bye"], ...input });
  return { client: r.client, secret: r.clientSecret };
}

/** Runs authorize for a signed-in, pre-consented (or first-party) flow and returns the code. */
export async function getCode(h: Harness, clientId: string, session: ProviderSessionInfo, extra: Record<string, string | undefined> = {}) {
  const { verifier, challenge } = pkce();
  const r = await h.provider.authorize(authorizeUrl(clientId, { challenge, ...extra }), session);
  if (r.type !== "redirect") throw new Error(`expected redirect, got ${JSON.stringify(r)}`);
  const c = q(r.url).get("code");
  if (!c) throw new Error(`no code in ${r.url}`);
  return { code: c, verifier, challenge };
}

export const form = (params: Record<string, string | undefined>, authorization?: string, ip?: string) => ({ params, authorization, ...(ip ? { ip } : {}) });

export function expectNoStore(r: EndpointResponse) {
  return r.headers["Cache-Control"] === "no-store" && r.headers.Pragma === "no-cache";
}
