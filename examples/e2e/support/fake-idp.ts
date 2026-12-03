/**
 * A fake enterprise identity provider (an Okta or Entra stand-in) for the SSO tests: a real OpenID Connect provider over HTTP,
 * in this process. Discovery, JWKS, an authorization endpoint that signs in whoever `signInAs` last named (no login page),
 * and a token endpoint that checks the client secret and the PKCE verifier and returns a signed ID token.
 */
import { createHash, createSign, generateKeyPairSync, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";

export interface FakeIdp {
  issuer: string;
  clientId: string;
  clientSecret: string;
  /** The identity the next sign-in(s) at this provider produce. */
  signInAs(user: { email: string; name?: string; sub?: string; emailVerified?: boolean }): void;
  /** Every redirect URI the provider has sent a code to (to assert which tenants' callbacks were used). */
  readonly redirects: string[];
  stop(): Promise<void>;
}

const b64 = (v: Buffer | string) => Buffer.from(v).toString("base64url");

export async function startFakeIdp(): Promise<FakeIdp> {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const kid = randomBytes(6).toString("hex");
  const jwk = { ...publicKey.export({ format: "jwk" }), kid, alg: "RS256", use: "sig" };
  const signer = privateKey;
  const sign = (claims: Record<string, unknown>): string => {
    const input = `${b64(JSON.stringify({ alg: "RS256", typ: "JWT", kid }))}.${b64(JSON.stringify(claims))}`;
    return `${input}.${createSign("RSA-SHA256").update(input).sign(signer).toString("base64url")}`;
  };

  const clientId = `fake-idp-${randomBytes(4).toString("hex")}`;
  const clientSecret = randomBytes(24).toString("base64url");
  let current: { email: string; name?: string; sub?: string; emailVerified?: boolean } = { email: "nobody@example.com" };
  const codes = new Map<string, { redirectUri: string; challenge: string; nonce: string; user: typeof current }>();
  const redirects: string[] = [];
  let issuer = "";

  const json = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" }).end(JSON.stringify(body));
  };
  const readForm = (req: IncomingMessage): Promise<URLSearchParams> =>
    new Promise((resolve) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => resolve(new URLSearchParams(Buffer.concat(chunks).toString())));
    });

  const server: Server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", issuer);
    if (url.pathname === "/.well-known/openid-configuration") {
      return json(res, 200, {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/jwks`,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
        token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
        code_challenge_methods_supported: ["S256"],
        scopes_supported: ["openid", "email", "profile"],
        authorization_response_iss_parameter_supported: true,
      });
    }
    if (url.pathname === "/jwks") return json(res, 200, { keys: [jwk] });
    if (url.pathname === "/authorize") {
      const q = url.searchParams;
      const redirectUri = q.get("redirect_uri") ?? "";
      if (q.get("client_id") !== clientId || q.get("response_type") !== "code" || q.get("code_challenge_method") !== "S256" || !redirectUri) {
        return json(res, 400, { error: "invalid_request" });
      }
      const code = randomBytes(16).toString("base64url");
      codes.set(code, { redirectUri, challenge: q.get("code_challenge") ?? "", nonce: q.get("nonce") ?? "", user: current });
      redirects.push(redirectUri);
      const back = new URL(redirectUri);
      back.searchParams.set("code", code);
      back.searchParams.set("state", q.get("state") ?? "");
      back.searchParams.set("iss", issuer);
      res.writeHead(302, { location: back.toString() }).end();
      return;
    }
    if (url.pathname === "/token" && req.method === "POST") {
      const form = await readForm(req);
      let id = form.get("client_id");
      let secret = form.get("client_secret");
      const basic = /^Basic (.+)$/.exec(req.headers.authorization ?? "")?.[1];
      if (basic) {
        const [i, s] = Buffer.from(basic, "base64").toString().split(":");
        id = decodeURIComponent(i ?? "");
        secret = decodeURIComponent(s ?? "");
      }
      if (id !== clientId || secret !== clientSecret) return json(res, 401, { error: "invalid_client" });
      const entry = codes.get(form.get("code") ?? "");
      codes.delete(form.get("code") ?? ""); // single use
      if (!entry || form.get("redirect_uri") !== entry.redirectUri) return json(res, 400, { error: "invalid_grant" });
      if (createHash("sha256").update(form.get("code_verifier") ?? "").digest("base64url") !== entry.challenge) return json(res, 400, { error: "invalid_grant" });
      const now = Math.floor(Date.now() / 1000);
      const u = entry.user;
      return json(res, 200, {
        token_type: "Bearer",
        access_token: randomBytes(16).toString("base64url"),
        expires_in: 300,
        id_token: sign({
          iss: issuer,
          aud: clientId,
          sub: u.sub ?? `fake|${u.email}`,
          iat: now,
          exp: now + 300,
          nonce: entry.nonce,
          email: u.email,
          email_verified: u.emailVerified ?? true,
          ...(u.name ? { name: u.name } : {}),
        }),
      });
    }
    json(res, 404, { error: "not_found" });
  });
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const { port } = server.address() as { port: number };
  issuer = `http://localhost:${port}`;

  return {
    issuer,
    clientId,
    clientSecret,
    signInAs(user) {
      current = user;
    },
    redirects,
    stop: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
