import type { Authloom, BindTotpSecretsResult } from "authloom";

/**
 * `node dist/server.js bind-totp-secrets [--dry-run]`: binds the TOTP secrets authloom 0.8.0 stored to their factor.
 * It writes only with MFA_UNBOUND_SECRETS=accept; otherwise it reports. Exit code 0: nothing left to do. 2: look at the lists (1 is a crash).
 */
export async function bindTotpSecrets(auth: Authloom, args: string[]): Promise<{ result: BindTotpSecretsResult; exitCode: 0 | 2 }> {
  // A mistyped --dry-run must not write.
  if (args.some((a) => a !== "--dry-run")) throw new Error("Usage: bind-totp-secrets [--dry-run]");
  const result = await auth.bindTotpSecrets(args.length > 0 ? { dryRun: true } : {});
  const { dryRun, bound, duplicates, unreadable, skipped } = result;
  const todo = duplicates.length + unreadable.length + skipped.length + (dryRun ? bound.length : 0);
  return { result, exitCode: todo > 0 ? 2 : 0 };
}
