import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import request from "supertest";
import { build, type Options } from "tsup";
import { expect, it } from "vitest";
import config from "../tsup.config.js";

// What `require("authloom")` gets, built with the real config: the other tests import src/ and see one copy of every class.
it("the CommonJS build recognises errors across its entry points", async () => {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const outDir = mkdtempSync(join(root, "node_modules", ".authloom-cjs-")); // inside the repo, so dependencies resolve
  try {
    await build({ ...(config as Options), config: false, format: ["cjs"], dts: false, sourcemap: false, clean: false, silent: true, outDir });
    const load = createRequire(join(outDir, "x.cjs"));
    const { createAuthloom, generateKeyPairPem, AuthloomError } = load("./index.cjs") as typeof import("../src/index.js");
    const { memoryAdapter } = load("./adapters/memory/index.cjs") as typeof import("../src/adapters/memory/index.js");
    const { authloomNext, withToken } = load("./next/index.cjs") as typeof import("../src/next/index.js");
    const { authloomExpress } = load("./express/index.cjs") as typeof import("../src/express/index.js");
    const { createResourceServer } = load("./resource/index.cjs") as typeof import("../src/resource/index.js");
    const secret = "s".repeat(40);
    const auth = createAuthloom({
      adapter: memoryAdapter(), secret, rateLimit: { limiter: false },
      jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: generateKeyPairPem().privateKeyPem },
    });
    const kw = authloomNext(auth, { secret });
    const post = async (path: string, body: unknown) =>
      (await kw.handler(new Request(`http://app.test/api/auth${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }))).status;
    expect(await post("/sign-up", { email: "a@b.co", password: "correct horse battery" })).toBe(201);
    expect(await post("/sign-in", { email: "a@b.co", password: "wrong horse battery" })).toBe(401);
    expect(await kw.getAuth({ cookies: null, authorization: "Bearer junk" })).toBeNull();
    await expect(auth.verifyAccessToken("junk")).rejects.toBeInstanceOf(AuthloomError);
    const app = express();
    const ex = authloomExpress(auth, { secret });
    app.get("/maybe", ex.optionalAuth(), (req, res) => void res.json({ id: req.authloom?.userId ?? null }));
    app.use(ex.errorHandler());
    const maybe = await request(app).get("/maybe").set("authorization", "Bearer junk");
    expect([maybe.status, maybe.body]).toEqual([200, { id: null }]);
    const guarded = withToken(createResourceServer({ issuer: "https://auth.test", audience: "api", jwks: (await auth.getJwks()) as { keys: never[] } }), () => new Response("ok"));
    expect((await guarded(new Request("http://app.test/", { headers: { authorization: "Bearer junk" } }), {})).status).toBe(401);
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});

// tsup writes the absolute build path into the source maps of the CommonJS build, so package.json leaves those out.
it("the npm package does not contain the path of the machine that built it", async () => {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const dir = mkdtempSync(join(root, "node_modules", ".authloom-pack-"));
  try {
    await build({ ...(config as Options), config: false, dts: false, clean: false, silent: true, outDir: join(dir, "dist") });
    copyFileSync(join(root, "package.json"), join(dir, "package.json"));
    const out = execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: dir, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
    const files = (JSON.parse(out) as [{ files: { path: string }[] }])[0].files.map((f) => f.path);
    expect(files).toEqual(expect.arrayContaining(["dist/index.js", "dist/index.js.map", "dist/index.cjs", "dist/next/index.cjs"]));
    expect(files.filter((f) => readFileSync(join(dir, f), "utf8").includes(root))).toEqual([]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
