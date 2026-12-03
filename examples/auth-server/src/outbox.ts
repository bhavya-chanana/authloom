import { randomBytes } from "node:crypto";
import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface Mail {
  kind: "invitation" | "verification";
  tenantId: string;
  to: string;
  subject: string;
  /** The single-use link. It is a credential: it goes into the outbox file and nowhere else. */
  link: string;
}

/**
 * A development stand-in for an email provider. authloom hands invitation and verification tokens to hooks and never
 * stores them, so something has to deliver them: this writes one JSON file per message (mode 0600, in a directory
 * that is git-ignored) and logs only that a message exists, never the link. Swap it for your mail provider.
 */
export function createOutbox(dir: string | null) {
  if (dir) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    chmodSync(dir, 0o700);
  }
  return {
    async send(mail: Mail): Promise<void> {
      if (dir) {
        const name = `${Date.now()}-${randomBytes(6).toString("hex")}.json`;
        writeFileSync(join(dir, name), JSON.stringify({ ...mail, createdAt: new Date().toISOString() }, null, 2) + "\n", { mode: 0o600 });
      }
      console.log(`[auth-server] ${mail.kind} email for ${mail.tenantId} queued${dir ? ` in ${dir}` : " (no outbox with an in-memory database, so it is dropped)"}`);
    },
  };
}
