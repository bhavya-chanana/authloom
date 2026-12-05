import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { exportJWK, generateKeyPair, SignJWT, type JWK } from "jose";

export type IdTokenMode = "ok" | "expired" | "wrong-key" | "wrong-nonce" | "wrong-audience";

export interface CodeOptions {
  claims?: Record<string, unknown>;
  mode?: IdTokenMode;
  /** Data returned from /userinfo for this code's access token. */
  userinfo?: Record<string, unknown>;
  /** GitHub style: payload for /user and /user/emails. */
  github?: { user?: Record<string, unknown>; emails?: unknown[] | null };
  /** Omit the id_token entirely (plain OAuth 2.0 flow). */
  noIdToken?: boolean;
  /** Omit refresh_token from the token response. */
  noRefreshToken?: boolean;
}

interface Issued extends CodeOptions {
  challenge: string;
  nonce: string | null;
  clientId: string;
}

export interface FakeProvider {
  base: string;
  issuer: string;
  clientId: string;
  clientSecret: string;
  /** Pretend this is what discovery reports as `issuer` (e.g. Entra's {tenantid} template). */
  setDiscoveryIssuer(issuer: string | null): void;
  /** Registers an authorization code for the authorization URL the library built. */
  issueCode(authorizationUrl: string, opts?: CodeOptions): string;
  /** fetch that sends https://api.github.com and https://login.microsoftonline.com to this server. */
  fetch: typeof fetch;
  close(): Promise<void>;
  tokenRequests: Array<Record<string, string>>;
}

const b64url = (buf: Buffer) => buf.toString("base64url");

export async function startFakeProvider(alg: "ES256" | "RS256" | "ML-DSA-65" = "ES256"): Promise<FakeProvider> {
  const { publicKey, privateKey } = await generateKeyPair(alg);
  const other = await generateKeyPair(alg);
  const jwk: JWK = { ...(await exportJWK(publicKey)), kid: "k1", alg, use: "sig" };
  const clientId = "client-123";
  const clientSecret = "s3cret-value-xyz";
  const codes = new Map<string, Issued>();
  const tokens = new Map<string, Issued>();
  const tokenRequests: Array<Record<string, string>> = [];
  let discoveryIssuer: string | null = null;
  let counter = 0;
  let base = "";

  const json = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  };
  const readForm = (req: IncomingMessage) =>
    new Promise<Record<string, string>>((resolve) => {
      let data = "";
      req.on("data", (c) => (data += c));
      req.on("end", () => resolve(Object.fromEntries(new URLSearchParams(data))));
    });

  async function idToken(issued: Issued): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    const mode = issued.mode ?? "ok";
    const payload: Record<string, unknown> = {
      iss: base,
      aud: mode === "wrong-audience" ? "someone-else" : issued.clientId,
      sub: "sub-1",
      nonce: mode === "wrong-nonce" ? "not-the-nonce" : issued.nonce,
      iat: mode === "expired" ? now - 7200 : now,
      exp: mode === "expired" ? now - 3600 : now + 300,
      ...issued.claims,
    };
    return new SignJWT(payload).setProtectedHeader({ alg, kid: "k1" }).sign(mode === "wrong-key" ? other.privateKey : privateKey);
  }

  const server: Server = createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? "/", base);
      if (url.pathname.endsWith("/.well-known/openid-configuration")) {
        return json(res, 200, {
          issuer: discoveryIssuer ?? base,
          authorization_endpoint: `${base}/authorize`,
          token_endpoint: `${base}/token`,
          userinfo_endpoint: `${base}/userinfo`,
          jwks_uri: `${base}/jwks`,
          response_types_supported: ["code"],
          subject_types_supported: ["public"],
          id_token_signing_alg_values_supported: [alg],
        });
      }
      if (url.pathname === "/jwks") return json(res, 200, { keys: [jwk] });
      if (url.pathname === "/token" && req.method === "POST") {
        const form = await readForm(req);
        // client_secret_basic: credentials in the Authorization header, form-urlencoded then base64 (RFC 6749 2.3.1).
        const basic = /^Basic (.+)$/.exec(req.headers.authorization ?? "")?.[1];
        if (basic) {
          const [id = "", secret = ""] = Buffer.from(basic, "base64").toString("utf8").split(":");
          if (form.client_secret !== undefined) form.auth_method = "both";
          else form.auth_method = "client_secret_basic";
          form.client_id ??= decodeURIComponent(id.replace(/\+/g, " "));
          form.client_secret ??= decodeURIComponent(secret.replace(/\+/g, " "));
        } else {
          form.auth_method = form.client_secret === undefined ? "none" : "client_secret_post";
        }
        tokenRequests.push(form);
        const issued = codes.get(form.code ?? "");
        const fail = (error: string) => json(res, 400, { error, error_description: `bad request, secret ${form.client_secret ?? ""}` });
        if (!issued || form.grant_type !== "authorization_code") return fail("invalid_grant");
        codes.delete(form.code!); // single use
        if (form.client_secret !== undefined && form.client_secret !== clientSecret) return fail("invalid_client");
        if (form.client_id !== issued.clientId) return fail("invalid_client");
        const challenge = b64url(createHash("sha256").update(form.code_verifier ?? "").digest());
        if (challenge !== issued.challenge) return fail("invalid_grant");
        const access = `at-${++counter}`;
        tokens.set(access, issued);
        const body: Record<string, unknown> = {
          access_token: access,
          token_type: "Bearer",
          expires_in: 3600,
          ...(issued.noRefreshToken ? {} : { refresh_token: `rt-${counter}` }),
          scope: "openid email profile",
        };
        if (!issued.noIdToken) body.id_token = await idToken(issued);
        return json(res, 200, body);
      }
      const bearer = /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1];
      const issued = bearer ? tokens.get(bearer) : undefined;
      if (url.pathname === "/userinfo") {
        if (!issued) return json(res, 401, { error: "invalid_token" });
        return json(res, 200, { sub: issued.claims?.sub ?? "sub-1", ...issued.userinfo });
      }
      if (url.pathname === "/user" || url.pathname === "/user/emails") {
        if (!issued || req.headers["user-agent"] !== "authloom" || req.headers.accept !== "application/vnd.github+json") {
          return json(res, 401, { message: "bad credentials" });
        }
        if (url.pathname === "/user") return json(res, 200, { id: 4242, login: "octo", ...issued.github?.user });
        if (issued.github?.emails === null) return json(res, 404, { message: "Not Found" });
        return json(res, 200, issued.github?.emails ?? []);
      }
      return json(res, 404, { error: "not_found" });
    })().catch((e) => {
      res.writeHead(500);
      res.end(String(e));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const rewrite = (input: string | URL | Request): string => {
    const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    return u.replace("https://api.github.com", base).replace("https://login.microsoftonline.com", base);
  };

  return {
    base,
    issuer: base,
    clientId,
    clientSecret,
    tokenRequests,
    setDiscoveryIssuer: (i) => void (discoveryIssuer = i),
    issueCode(authorizationUrl, opts = {}) {
      const p = new URL(authorizationUrl).searchParams;
      const code = `code-${++counter}`;
      codes.set(code, {
        ...opts,
        challenge: p.get("code_challenge") ?? "",
        nonce: p.get("nonce"),
        clientId: p.get("client_id") ?? "",
      });
      return code;
    },
    fetch: ((input: string | URL | Request, init?: RequestInit) => fetch(rewrite(input), init)) as typeof fetch,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}
