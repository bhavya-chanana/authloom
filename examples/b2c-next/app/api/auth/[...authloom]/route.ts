import { getApp, PROVIDER_ID } from "@/lib/auth";

export const dynamic = "force-dynamic";

// authloom's handler serves a whole JSON auth API (sign-up, sign-in, ...). This app signs users in only through
// the auth server, so expose just the two OIDC routes: start the login, and the callback the provider redirects to.
const ALLOWED = new Set([`/api/auth/oauth/${PROVIDER_ID}`, `/api/auth/oauth/${PROVIDER_ID}/callback`]);

export async function GET(req: Request) {
  if (!ALLOWED.has(new URL(req.url).pathname)) return new Response("Not found", { status: 404 });
  const { authHttp } = await getApp();
  return authHttp.handler(req);
}
