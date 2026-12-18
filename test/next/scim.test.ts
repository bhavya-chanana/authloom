import { describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom, generateKeyPairPem } from "../../src/index.js";
import { authloomScimNext } from "../../src/next/index.js";

const pem = generateKeyPairPem().privateKeyPem;

describe("authloomScimNext", () => {
  it("exposes the route handlers for every SCIM method", async () => {
    const auth = createAuthloom({ adapter: memoryAdapter(), jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem }, rateLimit: { limiter: false } });
    await auth.tenants.create({ id: "acme", name: "Acme" });
    const { key } = await auth.tenant("acme").apiKeys.create({ name: "scim", scopes: ["scim"] });
    const { GET, POST, PUT, PATCH, DELETE, handler } = authloomScimNext(auth, { exposeRole: () => true, basePath: "/api", ip: (r) => r.headers.get("x-real-ip") });
    const headers = { authorization: `Bearer ${key}`, "content-type": "application/scim+json" };
    const url = (p: string) => `https://app.test/api/t/acme/scim/v2${p}`;
    expect((await GET(new Request(url("/Users")))).status).toBe(401);
    const created = await POST(new Request(url("/Users"), { method: "POST", headers, body: JSON.stringify({ userName: "n@x.co" }) }));
    expect(created.status).toBe(201);
    const u = (await created.json()) as { id: string };
    const put = await PUT(new Request(url(`/Users/${u.id}`), { method: "PUT", headers, body: JSON.stringify({ userName: "n@x.co", displayName: "N" }) }));
    expect(((await put.json()) as { displayName: string }).displayName).toBe("N");
    const patch = await PATCH(new Request(url(`/Users/${u.id}`), { method: "PATCH", headers, body: JSON.stringify({ Operations: [{ op: "replace", path: "active", value: false }] }) }));
    expect(((await patch.json()) as { active: boolean }).active).toBe(false);
    expect((await GET(new Request(url("/Users"), { headers }))).status).toBe(200);
    expect((await DELETE(new Request(url(`/Users/${u.id}`), { method: "DELETE", headers }))).status).toBe(204);
    expect(handler.matches("/api/t/acme/scim/v2/Users")).toBe(true);
    expect(handler.matches("/t/acme/scim/v2/Users")).toBe(false);
  });
});
