import { spawn, spawnSync } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { ORG_ADMIN_PASSWORD } from "../../auth-server/src/demo.js";

const examples = fileURLToPath(new URL("../..", import.meta.url));
const authServerDir = join(examples, "auth-server");
const b2cDir = join(examples, "b2c-next");
const b2bDir = join(examples, "b2b-express");

export interface Stack {
  /** Origins, e.g. http://localhost:51234 */
  idp: string;
  app: string;
  /** Where the auth server writes the "emails" it would send (confirmation links). */
  outboxDir: string;
  /** Client id of the public probe client (see probe-client.ts). */
  probeClientId: string;
  probeRedirectUri: string;
  stop(): Promise<void>;
}

const children = new Set<ChildProcess>();
// Last resort if the test run is killed: never leave servers behind.
process.on("exit", () => children.forEach((c) => killGroup(c, "SIGKILL")));

function killGroup(child: ChildProcess, signal: NodeJS.Signals): void {
  try {
    if (child.pid) process.kill(-child.pid, signal);
  } catch {
    // already gone
  }
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once("error", reject);
    srv.listen(0, () => {
      const { port } = srv.address() as { port: number };
      srv.close(() => resolve(port));
    });
  });
}

/** Runs a script with the auth server's tsx (so TypeScript runs without a build) and returns stdout. */
function runTs(script: string, env: NodeJS.ProcessEnv): string {
  const r = spawnSync(process.execPath, ["--import", "tsx", script], { cwd: authServerDir, env, encoding: "utf8" });
  if (r.status !== 0) throw new Error(`${script} failed (${r.status}):\n${r.stdout}\n${r.stderr}`);
  return r.stdout;
}

function start(name: string, cmd: string, args: string[], cwd: string, env: NodeJS.ProcessEnv): { child: ChildProcess; logs: string[] } {
  const logs: string[] = [];
  // detached: its own process group, so stop() takes down anything it spawned too.
  const child = spawn(cmd, args, { cwd, env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
  children.add(child);
  const sink = (chunk: Buffer) => {
    logs.push(chunk.toString());
    if (process.env.E2E_VERBOSE) process.stderr.write(`[${name}] ${chunk}`);
  };
  child.stdout?.on("data", sink);
  child.stderr?.on("data", sink);
  return { child, logs };
}

async function waitFor(url: string, proc: { child: ChildProcess; logs: string[] }, name: string): Promise<void> {
  const deadline = Date.now() + 90_000;
  while (Date.now() < deadline) {
    if (proc.child.exitCode !== null) throw new Error(`${name} exited early:\n${proc.logs.join("")}`);
    try {
      if ((await fetch(url)).ok) return;
    } catch {
      // not listening yet
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`${name} did not become ready:\n${proc.logs.join("")}`);
}

async function stopChild(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null) return;
  const exited = new Promise<void>((resolve) => child.once("exit", () => resolve()));
  killGroup(child, "SIGTERM");
  const timer = setTimeout(() => killGroup(child, "SIGKILL"), 5_000);
  await exited;
  clearTimeout(timer);
  children.delete(child);
}

/**
 * Seeds a fresh database, then starts the auth server and the B2C Shop (production build; set E2E_NEXT=dev
 * for `next dev`) on free ports, with all state in a temp directory.
 */
export async function startStack(): Promise<Stack> {
  const dir = mkdtempSync(join(tmpdir(), "authloom-e2e-"));
  const [idpPort, appPort] = [await freePort(), await freePort()];
  const idp = `http://localhost:${idpPort}`;
  const app = `http://localhost:${appPort}`;
  const envFile = join(dir, "b2c.env");
  const outboxDir = join(dir, "outbox");
  const authEnv = { ...process.env, ISSUER: idp, PORT: String(idpPort), DATABASE: join(dir, "auth.db"), B2C_URL: app, ENV_FILE: envFile, B2B_ENV_FILE: join(dir, "b2b.env"), OUTBOX_DIR: outboxDir, NODE_ENV: "test", SEED_DEMO: "1" };
  const started: ChildProcess[] = [];
  try {
    runTs("src/seed.ts", authEnv);
    const { clientId } = JSON.parse(runTs("../e2e/support/probe-client.ts", authEnv).trim().split("\n").pop()!) as { clientId: string };

    const authServer = start("auth-server", process.execPath, ["--import", "tsx", "src/server.ts"], authServerDir, authEnv);
    started.push(authServer.child);
    await waitFor(`${idp}/.well-known/openid-configuration`, authServer, "auth server");

    const b2cEnv: NodeJS.ProcessEnv = { ...process.env };
    delete b2cEnv.NODE_ENV; // next sets it itself
    for (const line of readFileSync(envFile, "utf8").split("\n")) {
      const m = /^([A-Z0-9_]+)=(.*)$/.exec(line);
      if (m) b2cEnv[m[1]!] = m[2]!;
    }
    Object.assign(b2cEnv, { DATABASE: join(dir, "app.db"), NEXT_DIST_DIR: ".next-e2e", NEXT_TELEMETRY_DISABLED: "1" });
    const next = join(b2cDir, "node_modules/next/dist/bin/next");
    const dev = process.env.E2E_NEXT === "dev";
    if (!dev) {
      const build = spawnSync(process.execPath, [next, "build"], { cwd: b2cDir, env: b2cEnv, encoding: "utf8" });
      if (build.status !== 0) throw new Error(`next build failed:\n${build.stdout}\n${build.stderr}`);
    }
    const web = start("b2c-next", process.execPath, [next, dev ? "dev" : "start", "-p", String(appPort)], b2cDir, b2cEnv);
    started.push(web.child);
    await waitFor(`${app}/`, web, "B2C Shop");

    return {
      idp,
      app,
      outboxDir,
      probeClientId: clientId,
      probeRedirectUri: "http://localhost/e2e-probe/callback",
      async stop() {
        await Promise.all(started.map(stopChild));
        rmSync(dir, { recursive: true, force: true });
      },
    };
  } catch (e) {
    await Promise.all(started.map(stopChild));
    rmSync(dir, { recursive: true, force: true });
    throw e;
  }
}

export interface B2bStack {
  /** Origins, e.g. http://localhost:51234 */
  idp: string;
  app: string;
  /** Where the auth server writes the "emails" it would send (invitation and confirmation links). */
  outboxDir: string;
  /** A JSON file of TXT records the auth server's domain verification reads in place of DNS. */
  dnsFile: string;
  /** The auth server's SQLite file, for tests that need to age a session or clear a password. */
  authDb: string;
  /** The password of both seeded org admins (admin@acme.example, admin@globex.example). */
  adminPassword: string;
  /** Client ids of the public probe clients, one per organization (see probe-b2b-clients.ts). */
  probe: Record<"acme" | "globex", string>;
  probeRedirectUri: string;
  stop(): Promise<void>;
}

/**
 * Seeds a fresh database (two organizations), then starts the auth server and Acme Projects (the b2b-express app) on free
 * ports, with all state in a temp directory.
 */
export async function startB2bStack(): Promise<B2bStack> {
  const dir = mkdtempSync(join(tmpdir(), "authloom-e2e-b2b-"));
  const [idpPort, appPort] = [await freePort(), await freePort()];
  const idp = `http://localhost:${idpPort}`;
  const app = `http://localhost:${appPort}`;
  const outboxDir = join(dir, "outbox");
  const dnsFile = join(dir, "dns.json");
  const b2bEnvFile = join(dir, "b2b.env");
  writeFileSync(dnsFile, "{}");
  const authEnv = {
    ...process.env,
    ISSUER: idp,
    PORT: String(idpPort),
    DATABASE: join(dir, "auth.db"),
    ENV_FILE: join(dir, "b2c.env"),
    B2B_URL: app,
    B2B_ENV_FILE: b2bEnvFile,
    ADMIN_PASSWORD: ORG_ADMIN_PASSWORD,
    OUTBOX_DIR: outboxDir,
    DEV_DNS_FILE: dnsFile,
    NODE_ENV: "test",
    SEED_DEMO: "1",
  };
  const started: ChildProcess[] = [];
  try {
    runTs("src/seed.ts", authEnv);
    const probe = JSON.parse(runTs("../e2e/support/probe-b2b-clients.ts", authEnv).trim().split("\n").pop()!) as Record<"acme" | "globex", string>;

    const authServer = start("auth-server", process.execPath, ["--import", "tsx", "src/server.ts"], authServerDir, authEnv);
    started.push(authServer.child);
    await waitFor(`${idp}/.well-known/openid-configuration`, authServer, "auth server");

    const appEnv: NodeJS.ProcessEnv = { ...process.env, DATABASE: join(dir, "projects.db") };
    delete appEnv.NODE_ENV;
    for (const line of readFileSync(b2bEnvFile, "utf8").split("\n")) {
      const m = /^([A-Z0-9_]+)=(.*)$/.exec(line);
      if (m) appEnv[m[1]!] = m[2]!;
    }
    const web = start("b2b-express", process.execPath, ["--import", "tsx", "src/server.ts"], b2bDir, appEnv);
    started.push(web.child);
    await waitFor(`${app}/`, web, "Acme Projects");

    return {
      idp,
      app,
      outboxDir,
      dnsFile,
      authDb: authEnv.DATABASE,
      adminPassword: ORG_ADMIN_PASSWORD,
      probe,
      probeRedirectUri: "http://localhost/e2e-probe/callback",
      async stop() {
        await Promise.all(started.map(stopChild));
        rmSync(dir, { recursive: true, force: true });
      },
    };
  } catch (e) {
    await Promise.all(started.map(stopChild));
    rmSync(dir, { recursive: true, force: true });
    throw e;
  }
}
