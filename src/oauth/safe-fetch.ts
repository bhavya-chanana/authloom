/**
 * A `fetch` for requests whose destination a tenant admin (or the admin's identity provider) chooses. It resolves the
 * host itself, refuses loopback, private, link-local and metadata addresses, then connects to the address it checked,
 * so a second DNS answer cannot redirect the request. Redirects are not followed. Standard library only.
 */
import { lookup } from "node:dns/promises";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP } from "node:net";
import { brotliDecompressSync, gunzipSync, inflateRawSync, inflateSync } from "node:zlib";
import { AuthloomError } from "../errors.js";

const TIMEOUT_MS = 10_000;
const MAX_BODY = 1024 * 1024;

const v4 = new BlockList();
for (const [net, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 4], ["240.0.0.0", 4]] as const) v4.addSubnet(net, bits, "ipv4");
const v6 = new BlockList();
for (const [net, bits] of [["fc00::", 7], ["fe80::", 10], ["ff00::", 8]] as const) v6.addSubnet(net, bits, "ipv6");

/** The eight 16-bit groups of an IPv6 address (dotted IPv4 tails included). */
function groups(addr: string): number[] {
  let a = addr.split("%")[0]!;
  const dotted = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(a);
  if (dotted) a = a.slice(0, dotted.index) + ((+dotted[1]! << 8) | +dotted[2]!).toString(16) + ":" + ((+dotted[3]! << 8) | +dotted[4]!).toString(16);
  const [head = "", tail] = a.split("::");
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const mid = tail === undefined ? [] : Array<string>(8 - h.length - t.length).fill("0");
  return [...h, ...mid, ...t].map((g) => parseInt(g, 16));
}

function blocked(addr: string): boolean {
  if (isIP(addr) === 4) return v4.check(addr, "ipv4");
  const g = groups(addr);
  const ip4 = (hi: number, lo: number) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  // The IPv4 address embedded in ::/96, IPv4-mapped, NAT64 (64:ff9b::/96) and 6to4 (2002::/16) addresses is what gets reached.
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return v4.check(ip4(g[6]!, g[7]!), "ipv4");
  if (g.slice(0, 6).every((x) => x === 0)) return v4.check(ip4(g[6]!, g[7]!), "ipv4");
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return v4.check(ip4(g[6]!, g[7]!), "ipv4");
  if (g[0] === 0x2002) return v4.check(ip4(g[1]!, g[2]!), "ipv4");
  return v6.check(addr.split("%")[0]!, "ipv6");
}

const refuse = (): AuthloomError =>
  new AuthloomError("OAUTH_ERROR", "Refusing to contact a private or loopback address; set sso.allowPrivateNetwork to allow an on-prem identity provider");

/** Decompress a response body, capping the DECOMPRESSED size at MAX_BODY (zlib stops allocating at the cap). */
function decode(body: Buffer, encoding: string | undefined): Buffer {
  const enc = (encoding ?? "identity").trim().toLowerCase();
  const opts = { maxOutputLength: MAX_BODY };
  try {
    switch (enc) {
      case "":
      case "identity":
        return body;
      case "gzip":
      case "x-gzip":
        return gunzipSync(body, opts);
      case "br":
        return brotliDecompressSync(body, opts);
      case "deflate":
        // Servers disagree on whether "deflate" is zlib-wrapped or raw.
        try {
          return inflateSync(body, opts);
        } catch (e) {
          if ((e as { code?: string }).code === "ERR_BUFFER_TOO_LARGE") throw e;
          return inflateRawSync(body, opts);
        }
    }
  } catch (e) {
    if ((e as { code?: string }).code === "ERR_BUFFER_TOO_LARGE") throw new AuthloomError("OAUTH_ERROR", "Response too large");
    throw new AuthloomError("OAUTH_ERROR", "Invalid response from identity provider");
  }
  throw new AuthloomError("OAUTH_ERROR", "Unsupported content encoding");
}

export function createSafeFetch(opts: { allowPrivate: boolean }): typeof fetch {
  return async (input, init) => {
    const req = input instanceof Request ? input : null;
    // One deadline and one cancel signal cover DNS resolution as well as the request.
    const deadline = Date.now() + TIMEOUT_MS;
    const signal = init?.signal ?? req?.signal;
    const bounded = <T>(p: Promise<T>) =>
      new Promise<T>((resolve, reject) => {
        // Handlers go on `p` first, so its later rejection is never unhandled whichever way this settles.
        const onAbort = () => reject(new AuthloomError("OAUTH_ERROR", "Request aborted"));
        const t = setTimeout(() => reject(new AuthloomError("OAUTH_ERROR", "Request timed out")), deadline - Date.now());
        p.then(resolve, reject).finally(() => (clearTimeout(t), signal?.removeEventListener("abort", onAbort)));
        if (signal?.aborted) onAbort();
        else signal?.addEventListener("abort", onAbort, { once: true });
      });
    const url = new URL(req ? req.url : String(input));
    if (url.protocol !== "https:" && url.protocol !== "http:") throw new AuthloomError("OAUTH_ERROR", "Unsupported URL scheme");
    const host = url.hostname.replace(/^\[|\]$/g, "");
    const addrs = isIP(host) ? [{ address: host, family: isIP(host) }] : await bounded(lookup(host, { all: true }));
    if (addrs.length === 0 || (!opts.allowPrivate && addrs.some((a) => blocked(a.address)))) throw refuse();
    const target = addrs[0]!;

    const headers = new Headers(req?.headers);
    new Headers(init?.headers).forEach((v, k) => headers.set(k, v));
    const method = init?.method ?? req?.method ?? "GET";
    const b = init?.body ?? (req ? Buffer.from(await req.arrayBuffer()) : null);
    const body = b == null ? null : typeof b === "string" || b instanceof Uint8Array ? b : b instanceof URLSearchParams ? b.toString() : null;
    if (b instanceof URLSearchParams && !headers.has("content-type")) headers.set("content-type", "application/x-www-form-urlencoded;charset=UTF-8");
    if (b != null && body === null) throw new AuthloomError("OAUTH_ERROR", "Unsupported request body");
    if (!headers.has("accept-encoding")) headers.set("accept-encoding", "gzip, deflate, br");
    if (body !== null) headers.set("content-length", String(Buffer.byteLength(body)));

    return new Promise<Response>((resolve, reject) => {
      const send = url.protocol === "https:" ? httpsRequest : httpRequest;
      const r = send(url, {
        method,
        headers: Object.fromEntries(headers),
        // Connect only to addresses that were checked (all of them, so Node can fall back between them); the URL host still drives Host and TLS server name.
        lookup: (_h, o, cb) => (o && (o as { all?: boolean }).all ? (cb as never as (e: null, a: unknown) => void)(null, addrs) : cb(null, target.address, target.family)),
      });
      // Settle the promise directly: after some outcomes (e.g. an upgrade) the request emits nothing more.
      const fail = (e: unknown) => (clearTimeout(timer), reject(e));
      const abort = (message: string) => {
        const e = new AuthloomError("OAUTH_ERROR", message);
        fail(e);
        r.destroy(e);
      };
      const timer = setTimeout(() => abort("Request timed out"), Math.max(0, deadline - Date.now()));
      if (signal?.aborted) abort("Request aborted");
      else signal?.addEventListener("abort", () => abort("Request aborted"), { once: true });
      r.on("error", fail);
      r.on("upgrade", (_res, socket) => {
        socket.destroy();
        fail(new AuthloomError("OAUTH_ERROR", "Unexpected protocol upgrade from identity provider"));
      });
      r.on("response", (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (c: Buffer) => {
          size += c.length;
          if (size > MAX_BODY) res.destroy(new AuthloomError("OAUTH_ERROR", "Response too large"));
          else chunks.push(c);
        });
        res.on("error", fail);
        res.on("end", () => {
          clearTimeout(timer);
          let payload: Buffer;
          try {
            payload = decode(Buffer.concat(chunks), res.headers["content-encoding"]);
          } catch (e) {
            return reject(e);
          }
          // An IdP can send a status or header fetch cannot represent; fail this request, never the process.
          try {
            const h = new Headers();
            for (const [k, v] of Object.entries(res.headers)) for (const x of Array.isArray(v) ? v : v === undefined ? [] : [v]) h.append(k, x);
            h.delete("content-encoding"); // the body is decoded now, so these no longer describe it
            h.delete("content-length");
            const status = res.statusCode ?? 502;
            resolve(new Response([204, 205, 304].includes(status) ? null : payload, { status, headers: h }));
          } catch {
            reject(new AuthloomError("OAUTH_ERROR", "Invalid response from identity provider"));
          }
        });
      });
      r.end(body);
    });
  };
}
