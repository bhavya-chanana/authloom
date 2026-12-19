import { createServer, type Server } from "node:http";
import { brotliCompressSync, deflateSync, gzipSync } from "node:zlib";
import { createServer as createNetServer, type AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createSafeFetch } from "../../src/oauth/safe-fetch.js";

let server: Server;
let port = 0;
let hits = 0;
beforeAll(async () => {
  server = createServer((req, res) => {
    hits++;
    if (req.url === "/redirect") return void res.writeHead(302, { location: "http://127.0.0.1/x" }).end();
    if (req.url === "/big") return void res.end("x".repeat(2 * 1024 * 1024));
    const json = Buffer.from(JSON.stringify({ ok: true }));
    if (req.url === "/gzip") return void res.writeHead(200, { "content-encoding": "gzip", "content-type": "application/json" }).end(gzipSync(json));
    if (req.url === "/br") return void res.writeHead(200, { "content-encoding": "br", "content-type": "application/json" }).end(brotliCompressSync(json));
    if (req.url === "/deflate") return void res.writeHead(200, { "content-encoding": "deflate" }).end(deflateSync(json));
    if (req.url === "/bomb") return void res.writeHead(200, { "content-encoding": "gzip" }).end(gzipSync(Buffer.alloc(2 * 1024 * 1024)));
    if (req.url === "/weird") return void res.writeHead(200, { "content-encoding": "compress" }).end(json);
    if (req.url === "/status600") return void res.writeHead(600).end("{}");
    res.end(JSON.stringify({ host: req.headers.host }));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  port = (server.address() as AddressInfo).port;
});
afterAll(() => new Promise<void>((r) => server.close(() => r())));

const BLOCKED = [
  "https://127.0.0.1/",
  "http://169.254.169.254/latest/meta-data/",
  "https://localhost/",
  "https://[::1]/",
  "http://[::ffff:127.0.0.1]/",
  "http://[::ffff:7f00:1]/",
  "http://2130706433/",
  "http://[::ffff:10.0.0.1]/",
  "http://[fd00::1]/",
  "http://[64:ff9b::a00:1]/",
  "http://0.0.0.0/",
];

describe("createSafeFetch", () => {
  it("refuses loopback, private, link-local and metadata destinations before connecting", async () => {
    const f = createSafeFetch({ allowPrivate: false });
    const before = hits;
    for (const url of BLOCKED) await expect(f(url), url).rejects.toThrow(/allowPrivateNetwork/);
    await expect(f(`http://127.0.0.1:${port}/`)).rejects.toThrow(/allowPrivateNetwork/);
    expect(hits).toBe(before);
  });

  it("allows them with allowPrivate, pins Host, and does not follow redirects", async () => {
    const f = createSafeFetch({ allowPrivate: true });
    const r = await f(`http://127.0.0.1:${port}/`);
    expect(r.status).toBe(200);
    expect(((await r.json()) as { host: string }).host).toBe(`127.0.0.1:${port}`);
    const red = await f(`http://127.0.0.1:${port}/redirect`);
    expect(red.status).toBe(302);
  });

  it("caps the body size", async () => {
    const f = createSafeFetch({ allowPrivate: true });
    await expect(f(`http://127.0.0.1:${port}/big`)).rejects.toThrow();
  });

  it("decodes gzip, deflate and br bodies", async () => {
    const f = createSafeFetch({ allowPrivate: true });
    for (const p of ["gzip", "br", "deflate"]) {
      const r = await f(`http://127.0.0.1:${port}/${p}`);
      expect(r.headers.get("content-encoding")).toBeNull();
      expect(await r.json()).toEqual({ ok: true });
    }
  });

  it("caps the decompressed size and rejects unknown encodings", async () => {
    const f = createSafeFetch({ allowPrivate: true });
    await expect(f(`http://127.0.0.1:${port}/bomb`)).rejects.toThrow(/Response too large/);
    await expect(f(`http://127.0.0.1:${port}/weird`)).rejects.toThrow(/Unsupported content encoding/);
  });

  it("rejects a protocol upgrade instead of hanging", async () => {
    const raw = createNetServer((s) => s.end("HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n"));
    await new Promise<void>((r) => raw.listen(0, "127.0.0.1", r));
    try {
      const f = createSafeFetch({ allowPrivate: true });
      await expect(f(`http://127.0.0.1:${(raw.address() as AddressInfo).port}/`)).rejects.toThrow(process.versions.bun ? /Upgrade/ : /protocol upgrade/); // Bun's client refuses it itself (UnrequestedUpgrade)
    } finally {
      raw.close(); // not awaited: the server-side socket of the upgraded connection lingers half-open
    }
  }, 5000);

  it("honours an aborted signal through DNS resolution and never connects", async () => {
    const f = createSafeFetch({ allowPrivate: true });
    const before = hits;
    await expect(f(`http://localhost:${port}/`, { signal: AbortSignal.abort() })).rejects.toThrow(/aborted/);
    expect(hits).toBe(before);
  });

  it("an aborted fetch to a name that does not resolve leaves no unhandled rejection", async () => {
    const seen: unknown[] = [];
    const on = (e: unknown) => seen.push(e);
    process.on("unhandledRejection", on);
    try {
      const f = createSafeFetch({ allowPrivate: true });
      await expect(f("http://no-such-host.invalid/", { signal: AbortSignal.abort() })).rejects.toThrow(/aborted/);
      await new Promise((r) => setTimeout(r, 300));
      expect(seen).toEqual([]);
    } finally {
      process.off("unhandledRejection", on);
    }
  });

  it("rejects a response it cannot represent instead of throwing outside the promise", async () => {
    const f = createSafeFetch({ allowPrivate: true });
    await expect(f(`http://127.0.0.1:${port}/status600`)).rejects.toThrow(/Invalid response/);
  });
});
