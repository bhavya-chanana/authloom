/**
 * A tiny browser for the tests: a cookie jar and manual redirect following. No JavaScript, no rendering.
 * Like a real browser, cookies are keyed by host name and ignore ports, so apps on localhost share them.
 * That is deliberate: it catches session cookies from different apps colliding.
 */

export interface Page {
  status: number;
  url: URL;
  headers: Headers;
  text: string;
  /** Every URL requested on the way, the first one included. */
  chain: URL[];
}

const unescapeHtml = (s: string) =>
  s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");

export class Browser {
  private jar = new Map<string, Map<string, string>>();
  /** Raw Set-Cookie header values seen so far, for asserting cookie attributes. */
  readonly setCookies: string[] = [];

  cookie(host: string, name: string): string | undefined {
    return this.jar.get(host)?.get(name);
  }

  private store(url: URL, res: Response): void {
    for (const line of res.headers.getSetCookie()) {
      this.setCookies.push(line);
      const [pair = "", ...attrs] = line.split(";").map((s) => s.trim());
      const eq = pair.indexOf("=");
      const name = pair.slice(0, eq);
      const value = decodeURIComponent(pair.slice(eq + 1));
      const lower = attrs.map((a) => a.toLowerCase());
      const gone = lower.includes("max-age=0") || lower.some((a) => a.startsWith("expires=thu, 01 jan 1970"));
      const cookies = this.jar.get(url.hostname) ?? new Map<string, string>();
      if (gone || value === "") cookies.delete(name);
      else cookies.set(name, value);
      this.jar.set(url.hostname, cookies);
    }
  }

  /**
   * Requests `url` and follows redirects. A POST (`form`) is sent url-encoded with an Origin header, like a
   * browser form on the page `from` (without it: on a page of the target's own origin). `stopAt` ends the chain at a redirect target without requesting it (for redirect URIs
   * that no server listens on); the page returned then has status 302 and `url` set to that target.
   */
  async request(
    url: URL | string,
    opts: { form?: Record<string, string>; from?: Page; headers?: Record<string, string>; stopAt?: (u: URL) => boolean } = {},
  ): Promise<Page> {
    let target = new URL(url);
    let form = opts.form;
    const chain: URL[] = [];
    for (let hop = 0; hop < 20; hop++) {
      chain.push(target);
      const cookies = [...(this.jar.get(target.hostname) ?? [])].map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("; ");
      const headers: Record<string, string> = { ...(cookies ? { cookie: cookies } : {}), ...opts.headers };
      if (form) {
        headers["content-type"] = "application/x-www-form-urlencoded";
        headers.origin ??= opts.from ? formOrigin(opts.from, target) : target.origin;
      }
      const res = await fetch(target, { method: form ? "POST" : "GET", headers, ...(form ? { body: new URLSearchParams(form) } : {}), redirect: "manual" });
      this.store(target, res);
      const location = res.headers.get("location");
      if (res.status >= 300 && res.status < 400 && location) {
        await res.arrayBuffer();
        target = new URL(location, target);
        form = undefined; // 302/303 after a POST is a GET
        if (opts.stopAt?.(target)) return { status: res.status, url: target, headers: res.headers, text: "", chain };
        continue;
      }
      return { status: res.status, url: target, headers: res.headers, text: await res.text(), chain };
    }
    throw new Error(`Too many redirects from ${url}`);
  }

  get(url: URL | string, opts: { stopAt?: (u: URL) => boolean } = {}): Promise<Page> {
    return this.request(url, opts);
  }

  /** Submits the first <form method="post"> on `page`: its hidden fields, plus `fields` (inputs and the pressed button). */
  submit(page: Page, fields: Record<string, string> = {}, opts: { stopAt?: (u: URL) => boolean } = {}): Promise<Page> {
    return this.request(new URL(formAction(page), page.url), { form: { ...hiddenFields(page.text), ...fields }, from: page, ...opts });
  }
}

/**
 * The Origin header a browser sends when a form on `page` is posted to `target`. The page's referrer policy decides:
 * see "Effect on the Origin header" in MDN's Referrer-Policy page.
 */
function formOrigin(page: Page, target: URL): string {
  const policy = page.headers.get("referrer-policy")?.split(",").pop()!.trim().toLowerCase();
  if (policy === "no-referrer") return "null";
  if (policy === "same-origin" && page.url.origin !== target.origin) return "null";
  return page.url.origin;
}

/** The POST form whose action ends with `actionSuffix` on a page that has several (the admin console's). */
export function submitForm(b: Browser, page: Page, actionSuffix: string, fields: Record<string, string> = {}): Promise<Page> {
  for (const m of page.text.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/g)) {
    const attrs = m[1]!;
    const action = unescapeHtml(/action="([^"]*)"/.exec(attrs)?.[1] ?? "");
    if (/method="post"/i.test(attrs) && action.split("?")[0]!.endsWith(actionSuffix)) {
      return b.request(new URL(action, page.url), { form: { ...hiddenFields(m[2]!), ...fields }, from: page });
    }
  }
  throw new Error(`No POST form ending in ${actionSuffix} on ${page.url}`);
}

export function formAction(page: Page): string {
  for (const m of page.text.matchAll(/<form\b([^>]*)>/g)) {
    const attrs = m[1]!;
    if (/method="post"/i.test(attrs)) return unescapeHtml(/action="([^"]*)"/.exec(attrs)?.[1] ?? "");
  }
  throw new Error(`No POST form on ${page.url}`);
}

export function hiddenFields(html: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) out[unescapeHtml(m[1]!)] = unescapeHtml(m[2]!);
  return out;
}

/** The text of a page: scripts, tags and React's `<!-- -->` markers removed, entities decoded. */
export function textOf(html: string): string {
  return unescapeHtml(html.replace(/<script[\s\S]*?<\/script>/g, "").replace(/<!--[\s\S]*?-->/g, "").replace(/<[^>]+>/g, ""));
}

export function href(html: string, startsWith: string): string {
  for (const m of html.matchAll(/href="([^"]+)"/g)) {
    const h = unescapeHtml(m[1]!);
    if (h.startsWith(startsWith)) return h;
  }
  throw new Error(`No link starting with ${startsWith}`);
}
