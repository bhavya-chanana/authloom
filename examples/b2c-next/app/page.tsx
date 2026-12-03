import { getUser, PROVIDER_ID } from "@/lib/auth";

export const dynamic = "force-dynamic";

export default async function Home({ searchParams }: { searchParams: Promise<{ error?: string }> }) {
  const user = await getUser();
  const { error } = await searchParams;

  if (!user) {
    return (
      <>
        {error && <p className="error">Sign-in failed. Please try again.</p>}
        <p>Sign in with your Acme account to see your orders.</p>
        {/* A plain link: this starts the OAuth redirect, so it must not be prefetched. */}
        <a className="button" href={`/api/auth/oauth/${PROVIDER_ID}`}>Sign in</a>
      </>
    );
  }
  return (
    <>
      <p>Welcome back, {user.name ?? user.email}.</p>
      <p><a href="/profile">Your profile and orders</a></p>
      <form action="/logout" method="post">
        <button type="submit">Sign out</button>
      </form>
    </>
  );
}
