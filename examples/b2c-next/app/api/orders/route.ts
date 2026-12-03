import { withToken } from "authloom/next";
import { getApp } from "@/lib/auth";

export const dynamic = "force-dynamic";

const ORDERS = [
  { id: "ord_1001", item: "Linen shirt", total: "$48.00" },
  { id: "ord_1002", item: "Canvas tote", total: "$22.50" },
];

/**
 * A protected API. It needs a Bearer access token issued by the auth server, for this API's audience, that
 * carries the orders:read scope. Missing or bad token: 401. Valid token without the scope: 403.
 */
export async function GET(req: Request) {
  const { resources } = await getApp();
  const handler = withToken(
    resources,
    (_req, token) => Response.json({ sub: token.sub, orders: ORDERS }, { headers: { "Cache-Control": "no-store" } }),
    { scopes: ["orders:read"] },
  );
  return handler(req, undefined);
}
