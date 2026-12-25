import express from "express";
import { MongoClient } from "mongodb";
import { createAuthloom, generateKeyPairPem } from "authloom";
import { memoryAdapter } from "authloom/adapters/memory";
import { mongodbAdapter } from "authloom/adapters/mongodb";
import { authloomExpress } from "authloom/express";
import { createOAuth, oidc } from "authloom/oauth";
import { createProvider } from "authloom/provider";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { PAGE, SCRIPT, readerPage } from "./pages.js";

/** Starts the notes app on `port` and Reader, a second app that signs in through it, on `port + 1`. */
export async function start(opts: { port: number; mongodbUrl?: string; dbName: string; demo?: boolean; alg?: "ES256" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" }) {
  const { port, alg = "ML-DSA-65" } = opts;
  const origin = `http://localhost:${port}`;
  const readerOrigin = `http://localhost:${port + 1}`;
  const mails: { kind: string; to: string; token: string }[] = []; // stands in for a mail provider

  // Without a MongoDB URL everything stays in memory (the Safari run has no MongoDB).
  const client = opts.mongodbUrl ? await new MongoClient(opts.mongodbUrl).connect() : null;
  const adapter = client ? mongodbAdapter({ client, dbName: opts.dbName }) : memoryAdapter();
  await adapter.migrate?.();

  const secret = randomBytes(48).toString("base64");
  const auth = createAuthloom({
    adapter,
    secret,
    jwt: { issuer: origin, audience: "notes", alg, privateKeyPem: generateKeyPairPem(alg).privateKeyPem },
    webauthn: { rpId: "localhost", rpName: "Notes", origins: [origin] },
    hooks: {
      sendVerificationEmail: ({ user, token }) => void mails.push({ kind: "verify", to: user.email, token }),
      sendPasswordResetEmail: ({ user, token }) => void mails.push({ kind: "reset", to: user.email, token }),
      sendMagicLink: ({ email, token }) => void mails.push({ kind: "magic", to: email, token }),
    },
  });
  await auth.rbac.createRole("writer", { permissions: ["notes:write"] }).catch(() => {});

  const provider = createProvider(auth, {
    loginUrl: ({ returnTo }) => `/?${new URLSearchParams({ returnTo })}`,
    consentUrl: ({ consentToken }) => `/?${new URLSearchParams({ consent: consentToken })}`,
  });
  const http = authloomExpress(auth, { secret, provider, cookie: { secure: false } });

  const kept: { by: string; text: string }[] = [];
  const collection = client?.db(opts.dbName).collection<{ by: string; text: string }>("notes");
  const notesBy = async (by: string) => (collection ? await collection.find({ by }).toArray() : kept.filter((n) => n.by === by)).map((n) => n.text);
  const app = express();
  app.use((_req, res, next) => {
    res.setHeader("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'");
    res.setHeader("Referrer-Policy", "same-origin");
    next();
  });
  app.get("/", (_req, res) => void res.type("html").send(PAGE));
  app.get("/app.js", (_req, res) => void res.type("js").send(SCRIPT));
  // Demo only: hands the confirmation token to the person who just signed up, in place of an email.
  if (opts.demo) app.get("/demo/mail", http.requireAuth(), (req, res) => res.json({ token: mails.findLast((m) => m.kind === "verify" && m.to === req.authloom!.user?.email)?.token }));
  app.get("/webauthn.js", (_req, res) => res.sendFile(fileURLToPath(new URL("../node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js", import.meta.url))));
  app.get("/notes", http.requireAuth(), async (req, res) => {
    const by = req.authloom!.userId;
    res.json({ notes: await notesBy(by), canWrite: await auth.rbac.can(by, "notes:write") });
  });
  app.post("/notes", http.requirePermission("notes:write"), express.json(), async (req, res) => {
    const note = { by: req.authloom!.userId, text: String(req.body.text).slice(0, 500) };
    if (collection) await collection.insertOne(note);
    else kept.push(note);
    res.status(201).json({ ok: true });
  });
  app.use("/", http.router);
  app.use(http.errorHandler());

  // Reader: another app with its own users and database, which only knows the notes app's issuer URL.
  const registered = await provider.clients.create({
    name: "Reader",
    redirectUris: [`${readerOrigin}/auth/oauth/notes/callback`],
    scopes: ["openid", "profile", "email"],
    tokenEndpointAuthMethod: "client_secret_post",
  });
  const readerSecret = randomBytes(48).toString("base64");
  const readerAuth = createAuthloom({ adapter: memoryAdapter(), secret: readerSecret });
  const oauth = createOAuth(readerAuth, {
    providers: [oidc({ id: "notes", name: "Notes", issuer: origin, clientId: registered.client.id, clientSecret: registered.clientSecret!, redirectUri: `${readerOrigin}/auth/oauth/notes/callback` })],
    storeTokens: true,
    allowInsecureRequests: true,
  });
  // Cookies ignore ports, so the two apps on localhost need different cookie names.
  const readerHttp = authloomExpress(readerAuth, { secret: readerSecret, oauth, cookie: { name: "reader.session", secure: false }, oauthRedirect: { success: "/", failure: "/?failed=1" } });
  const reader = express();
  reader.get("/", readerHttp.optionalAuth(), async (req, res) => {
    const me = req.authloom?.user;
    const token = me ? (await oauth.getAccountTokens(me.id, "notes"))?.accessToken : null;
    const usedAlg = token ? (JSON.parse(Buffer.from(token.split(".")[0]!, "base64url").toString()) as { alg: string }).alg : null;
    res.type("html").send(readerPage(me?.email ?? null, usedAlg));
  });
  reader.use("/auth", readerHttp.router);
  reader.use(readerHttp.errorHandler());

  const servers = [app.listen(port), reader.listen(port + 1)];
  return {
    origin,
    readerOrigin,
    auth,
    mail: (kind: string, to: string) => mails.findLast((m) => m.kind === kind && m.to === to)?.token,
    stop: async () => {
      for (const s of servers) {
        s.close();
        s.closeAllConnections();
      }
      await client?.close();
    },
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const app = await start({ port: Number(process.env.PORT ?? 4300), mongodbUrl: process.env.MONGODB_URL, dbName: "authloom_notes", demo: true, alg: (process.env.ALG ?? "ES256") as "ES256" });
  console.log(`Notes: ${app.origin}\nReader: ${app.readerOrigin}`);
}
