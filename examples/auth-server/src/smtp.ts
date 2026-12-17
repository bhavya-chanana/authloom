import nodemailer from "nodemailer";
import { mailText, type Mail } from "./outbox.js";

/**
 * Any SMTP server, from an smtp:// (STARTTLS, required) or smtps:// (TLS) URL with the credentials in it.
 * Amazon SES works through its SMTP interface: smtp://<smtp-user>:<smtp-password>@email-smtp.<region>.amazonaws.com:587
 * Kept out of outbox.ts so the tests (run from the repo root, without this example's node_modules) never load nodemailer.
 */
export function smtpSender(url: string, from: string) {
  // requireTLS: without it nodemailer sends AUTH in cleartext when a network attacker strips the STARTTLS offer.
  const transport = nodemailer.createTransport({ url, requireTLS: url.startsWith("smtp:") });
  return {
    async send(mail: Mail): Promise<void> {
      await transport.sendMail({ from, to: mail.to, subject: mail.subject, text: mailText(mail) });
      console.log(`[auth-server] ${mail.kind} email for ${mail.tenantId} sent via SMTP`);
    },
  };
}
