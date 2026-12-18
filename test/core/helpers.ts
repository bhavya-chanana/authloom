import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom, generateKeyPairPem } from "../../src/index.js";
import type { AuthloomConfig, AuthloomEvent, PublicInvitation, SessionResult, SignInResult, SignUpResult } from "../../src/index.js";

export const PW = "correct horse battery";
export const DAY = 86_400_000;
const pem = generateKeyPairPem().privateKeyPem;

export function setup(over: Partial<AuthloomConfig> = {}) {
  let t = Date.UTC(2026, 0, 1);
  const clock = { now: () => new Date(t), advance: (ms: number) => (t += ms) };
  const events: AuthloomEvent[] = [];
  const magic: { tenantId: string; email: string; token: string; hasUser: boolean }[] = [];
  const mails: { kind: string; tenantId: string; email: string; token: string }[] = [];
  const invites: { tenantId: string; invitation: PublicInvitation; token: string }[] = [];
  const adapter = memoryAdapter();
  const auth = createAuthloom({
    adapter,
    jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem },
    now: clock.now,
    hooks: {
      onEvent: (e) => void events.push(e),
      sendVerificationEmail: ({ tenantId, user, token }) => void mails.push({ kind: "verify", tenantId, email: user.email, token }),
      sendPasswordResetEmail: ({ tenantId, user, token }) => void mails.push({ kind: "reset", tenantId, email: user.email, token }),
      sendMagicLink: ({ tenantId, email, user, token }) => void magic.push({ tenantId, email, token, hasUser: !!user }),
      sendInvitation: ({ tenantId, invitation, token }) => void invites.push({ tenantId, invitation, token }),
    },
    ...over,
  });
  return { auth, adapter, clock, events, mails, magic, invites };
}

export const code = (p: Promise<unknown>) => p.then(() => "ok", (e: { code?: string }) => e.code);

/** Asserts a sign-in finished with a session (no MFA challenge). */
export async function ok(p: Promise<SignInResult>): Promise<SessionResult> {
  const r = await p;
  if (r.mfaRequired) throw new Error("unexpected MFA challenge");
  return r;
}

/** A sign-up that is expected to come back with a session (no verification-required mode). */
export async function signUpOk(p: Promise<SignUpResult>): Promise<SessionResult> {
  const r = await p;
  if (r.verificationRequired) throw new Error("unexpected verificationRequired");
  return r;
}

/** Marks a user's email verified (what the inbox link does), so tests can enrol passkeys and API keys. */
export const markVerified = (adapter: ReturnType<typeof memoryAdapter>, userId: string) => adapter.updateUser(userId, { emailVerifiedAt: new Date() });

/** Sign-up followed by marking the address verified. */
export async function verifiedSignUp(adapter: ReturnType<typeof memoryAdapter>, p: Promise<SignUpResult>): Promise<SessionResult> {
  const r = await signUpOk(p);
  await markVerified(adapter, r.user.id);
  return r;
}
