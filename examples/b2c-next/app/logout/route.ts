import { getApp } from "@/lib/auth";

export const dynamic = "force-dynamic";

/**
 * Sign out: end our own session, then send the browser to the auth server's end-session endpoint
 * (OIDC RP-initiated logout) so the single sign-on session ends too, and come back to the home page.
 */
export async function POST(req: Request) {
  const { appUrl, issuer, clientId, authHttp } = await getApp();
  // CSRF: browsers always send Origin on a form POST.
  if (req.headers.get("origin") !== new URL(appUrl).origin) return new Response("Forbidden", { status: 403 });

  // authloom's own sign-out route revokes the session and returns the Set-Cookie that clears it.
  const signOut = await authHttp.handler(new Request(`${appUrl}/api/auth/sign-out`, { method: "POST", headers: { cookie: req.headers.get("cookie") ?? "" } }));

  const logout = new URL(`${issuer}/oauth2/logout`);
  logout.searchParams.set("client_id", clientId);
  logout.searchParams.set("post_logout_redirect_uri", `${appUrl}/`);
  const headers = new Headers({ Location: logout.toString(), "Cache-Control": "no-store" });
  for (const cookie of signOut.headers.getSetCookie()) headers.append("Set-Cookie", cookie);
  return new Response(null, { status: 303, headers });
}
