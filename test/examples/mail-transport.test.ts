import { afterEach, describe, expect, it, vi } from "vitest";
import { mailConfig, resendSender, type Mail } from "../../examples/auth-server/src/outbox.js";

const from = "Acme <no-reply@acme.example>";

describe("mailConfig", () => {
  it("falls back to the outbox outside production", () => {
    expect(mailConfig({}, false)).toBeNull();
  });

  it("refuses to start in production without a transport", () => {
    expect(() => mailConfig({}, true)).toThrow(/mail transport .* required when NODE_ENV=production/);
    expect(() => mailConfig({ MAIL_FROM: from, OUTBOX_DIR: "/tmp/x" }, true)).toThrow(/required when NODE_ENV=production/);
  });

  it("selects SMTP (SES through its SMTP interface too)", () => {
    const url = "smtp://user:pass@email-smtp.eu-west-1.amazonaws.com:587";
    expect(mailConfig({ SMTP_URL: url, MAIL_FROM: from }, true)).toEqual({ transport: "smtp", url, from });
  });

  it("selects Resend", () => {
    expect(mailConfig({ RESEND_API_KEY: "re_test", MAIL_FROM: from }, true)).toEqual({ transport: "resend", apiKey: "re_test", from });
  });

  it("rejects ambiguous or incomplete settings", () => {
    expect(() => mailConfig({ SMTP_URL: "smtp://h", RESEND_API_KEY: "re_test", MAIL_FROM: from }, false)).toThrow(/not both/);
    expect(() => mailConfig({ SMTP_URL: "https://h", MAIL_FROM: from }, false)).toThrow(/smtp:\/\//);
    expect(() => mailConfig({ RESEND_API_KEY: "re_test" }, false)).toThrow(/MAIL_FROM/);
  });

  it("treats empty values (compose's ${VAR:-}) as unset", () => {
    expect(mailConfig({ SMTP_URL: "", RESEND_API_KEY: "", MAIL_FROM: "" }, false)).toBeNull();
  });
});

describe("resendSender", () => {
  const mail: Mail = { kind: "invitation", tenantId: "acme", to: "a@b.example", subject: "Join", link: "https://auth.example/x?token=secret" };
  afterEach(() => vi.restoreAllMocks());

  it("posts the message to Resend and never logs the link or the key", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}", { status: 200 }));
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    await resendSender("re_key", from).send(mail);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe("https://api.resend.com/emails");
    expect(new Headers(init!.headers).get("authorization")).toBe("Bearer re_key");
    const body = JSON.parse(String(init!.body));
    expect(body).toMatchObject({ from, to: ["a@b.example"], subject: "Join" });
    expect(body.text).toContain(mail.link);
    expect(JSON.stringify(log.mock.calls)).not.toMatch(/secret|re_key/);
  });

  it("throws on a non-2xx answer without echoing the request", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("bad", { status: 422 }));
    const err = await resendSender("re_key", from).send(mail).catch((e: Error) => e);
    expect(String(err)).toMatch(/HTTP 422/);
    expect(String(err)).not.toMatch(/secret|re_key/);
  });
});
