import { redirect } from "next/navigation";
import { getAccessToken, getApp, getUser, PROVIDER_ID } from "@/lib/auth";

export const dynamic = "force-dynamic";

interface Order {
  id: string;
  item: string;
  total: string;
}

/** Calls an API with the user's access token. Runs on the server: the token never reaches the browser. */
async function callApi<T>(url: string, accessToken: string): Promise<T | null> {
  const res = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` }, cache: "no-store" });
  return res.ok ? ((await res.json()) as T) : null;
}

export default async function Profile() {
  const user = await getUser();
  if (!user) redirect("/");
  const { appUrl, issuer } = await getApp();
  const accessToken = await getAccessToken(user.id);

  // Claims about the user come from the auth server's userinfo endpoint; orders from our own protected API.
  const claims = accessToken ? await callApi<Record<string, unknown>>(`${issuer}/oauth2/userinfo`, accessToken) : null;
  const orders = accessToken ? await callApi<{ orders: Order[] }>(`${appUrl}/api/orders`, accessToken) : null;

  return (
    <>
      <h2>Profile</h2>
      {claims ? <pre data-testid="claims">{JSON.stringify(claims, null, 2)}</pre> : <p>No claims available.</p>}

      <h2>Orders</h2>
      {orders ? (
        <ul data-testid="orders">
          {orders.orders.map((o) => (
            <li key={o.id}>{o.id}: {o.item} ({o.total})</li>
          ))}
        </ul>
      ) : (
        <p className="error">
          Your access token has expired or was refused. <a href={`/api/auth/oauth/${PROVIDER_ID}`}>Sign in again</a>.
        </p>
      )}

      <p><a href="/">Home</a></p>
      <form action="/logout" method="post">
        <button type="submit">Sign out</button>
      </form>
    </>
  );
}
