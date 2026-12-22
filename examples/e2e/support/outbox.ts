import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

/** The newest "email" the auth server wrote for `to`: its link (invitation or confirmation). */
export function outboxLink(outboxDir: string, kind: "invitation" | "verification", to: string): string {
  const mails = readdirSync(outboxDir)
    .map((f) => JSON.parse(readFileSync(join(outboxDir, f), "utf8")) as { kind: string; to: string; link: string; createdAt: string })
    .filter((m) => m.kind === kind && m.to === to)
    .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  const last = mails.at(-1);
  if (!last) throw new Error(`No ${kind} email for ${to} in the outbox`);
  return last.link;
}
