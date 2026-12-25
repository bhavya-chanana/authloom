/** Boots examples/auth-server in memory, against the source, with captured mail tokens. */
import type { Express } from "express";
import request from "supertest";
import type { Authloom } from "../../src/index.js";

// Loaded through a computed URL: the example has its own tsconfig and dependencies, so this one must not type-check it.
const load = (file: string) => import(/* @vite-ignore */ new URL(`../../examples/auth-server/src/${file}.ts`, import.meta.url).href);

interface Booted {
  app: Express;
  auth: Authloom;
  browser: ReturnType<typeof request.agent>;
  /** Submits a form with the CSRF token of the page it is on. */
  submit(page: string, action: string, fields: Record<string, string>): Promise<request.Response>;
  mails: { kind: string; token: string }[];
  txt: Record<string, string[][]>;
}

export async function bootAuthServer(): Promise<Booted> {
  const [{ createApp }, { loadConfig }, { createServices }] = await Promise.all([load("app"), load("config"), load("services")]);
  const mails: Booted["mails"] = [];
  const txt: Booted["txt"] = {};
  const capture = (kind: string) => ({ token }: { token: string }) => void mails.push({ kind, token });
  const services = (await createServices(loadConfig({ DATABASE: "memory", ISSUER: "http://127.0.0.1:4000" }), {
    dns: { resolveTxt: (name: string) => Promise.resolve(txt[name] ?? []) },
    hooks: { sendInvitation: capture("invitation"), sendVerificationEmail: capture("verification"), sendPasswordResetEmail: capture("password-reset") },
  })) as { auth: Authloom };
  const app = createApp(loadConfig({ DATABASE: "memory", ISSUER: "http://127.0.0.1:4000" }), services) as Express;
  const browser = request.agent(app);
  const submit: Booted["submit"] = async (page, action, fields) => {
    const html = (await browser.get(page)).text;
    return browser.post(action).type("form").send({ _csrf: /name="_csrf" value="([^"]+)"/.exec(html)![1]!, ...fields });
  };
  return { app, auth: services.auth, browser, submit, mails, txt };
}
