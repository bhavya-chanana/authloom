import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { expect, it, vi } from "vitest";

// The IdP name resolves to two checked addresses; only the second one is listening.
vi.mock("node:dns/promises", () => ({
  lookup: async () => [
    { address: "::1", family: 6 },
    { address: "127.0.0.1", family: 4 },
  ],
}));

it("falls back to the next checked address when the first refuses the connection", async () => {
  const { createSafeFetch } = await import("../../src/oauth/safe-fetch.js");
  const server = createServer((_q, r) => r.end('{"ok":true}'));
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try {
    const f = createSafeFetch({ allowPrivate: true });
    const res = await f(`http://idp.example:${(server.address() as AddressInfo).port}/`);
    expect(await res.json()).toEqual({ ok: true });
  } finally {
    await new Promise((r) => server.close(r));
  }
});
