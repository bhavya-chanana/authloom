import { randomBytes } from "node:crypto";
import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface Mail {
  kind: "invitation" | "verification" | "password-reset";
  tenantId: string;
  to: string;
  subject: string;
  /** The single-use link. It is a credential: it goes into the email (or the outbox file) and never into a log. */
  link: string;
}

/**
 * A development stand-in for an email provider. authloom hands invitation and verification tokens to hooks and never
 * stores them, so something has to deliver them: this writes one JSON file per message (mode 0600, in a directory
 * that is git-ignored) and logs only that a message exists, never the link. Set SMTP_URL or RESEND_API_KEY to send
 * real mail (see config.ts).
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

export type MailConfig = { transport: "smtp"; url: string; from: string } | { transport: "resend"; apiKey: string; from: string };

/** Picks the transport from SMTP_URL or RESEND_API_KEY (plus MAIL_FROM). null means the outbox, which production refuses. */
export function mailConfig(env: NodeJS.ProcessEnv, production: boolean): MailConfig | null {
  const from = env.MAIL_FROM || "";
  const smtpUrl = env.SMTP_URL || "";
  const resendKey = env.RESEND_API_KEY || "";
  if (smtpUrl && resendKey) throw new Error("Set either SMTP_URL or RESEND_API_KEY, not both");
  if (smtpUrl && !/^smtps?:\/\//.test(smtpUrl)) throw new Error("SMTP_URL must be an smtp:// or smtps:// URL");
  if ((smtpUrl || resendKey) && !from) throw new Error("MAIL_FROM is required with SMTP_URL or RESEND_API_KEY");
  if (smtpUrl) return { transport: "smtp", url: smtpUrl, from };
  if (resendKey) return { transport: "resend", apiKey: resendKey, from };
  if (production) throw new Error("A mail transport (SMTP_URL or RESEND_API_KEY, plus MAIL_FROM) is required when NODE_ENV=production");
  return null;
}

/** Plain-text body shared by the real transports. */
export const mailText = (mail: Mail): string =>
  `${mail.subject}\n\nOpen this link to continue:\n${mail.link}\n\nIf you did not expect this email, you can ignore it.\n`;

/** Resend's HTTP API (https://resend.com/docs/api-reference/emails/send-email) over fetch: no SDK needed. */
export function resendSender(apiKey: string, from: string) {
  return {
    async send(mail: Mail): Promise<void> {
      const res = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json" },
        body: JSON.stringify({ from, to: [mail.to], subject: mail.subject, text: mailText(mail) }),
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) throw new Error(`[auth-server] Resend rejected the ${mail.kind} email (HTTP ${res.status})`);
      console.log(`[auth-server] ${mail.kind} email for ${mail.tenantId} sent via Resend`);
    },
  };
}
