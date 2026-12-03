/** Shared SCIM plumbing: schema URNs, the error type, JSON helpers, a tiny hash for weak ETags. Edge-safe (no node: imports). */

export const URN = {
  user: "urn:ietf:params:scim:schemas:core:2.0:User",
  group: "urn:ietf:params:scim:schemas:core:2.0:Group",
  list: "urn:ietf:params:scim:api:messages:2.0:ListResponse",
  error: "urn:ietf:params:scim:api:messages:2.0:Error",
  patch: "urn:ietf:params:scim:api:messages:2.0:PatchOp",
  spc: "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig",
  resourceType: "urn:ietf:params:scim:schemas:core:2.0:ResourceType",
  schema: "urn:ietf:params:scim:schemas:core:2.0:Schema",
} as const;

export const SCIM_CONTENT_TYPE = "application/scim+json";

export type ScimType =
  | "invalidFilter"
  | "tooMany"
  | "uniqueness"
  | "mutability"
  | "invalidSyntax"
  | "invalidPath"
  | "noTarget"
  | "invalidValue"
  | "invalidVers"
  | "sensitive";

/** An error that becomes a SCIM error response (RFC 7644 section 3.12). Details are fixed text, never request data. */
export class ScimError extends Error {
  constructor(
    readonly status: number,
    readonly detail: string,
    readonly scimType?: ScimType,
    readonly headers: Record<string, string> = {},
  ) {
    super(detail);
    this.name = "ScimError";
  }
}

export const invalidValue = (detail: string): ScimError => new ScimError(400, detail, "invalidValue");
export const invalidSyntax = (detail: string): ScimError => new ScimError(400, detail, "invalidSyntax");
export const invalidPath = (detail: string): ScimError => new ScimError(400, detail, "invalidPath");
export const notFound = (detail = "Resource not found"): ScimError => new ScimError(404, detail);
export const uniqueness = (detail: string): ScimError => new ScimError(409, detail, "uniqueness");

export const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Own-property lookup that cannot hit Object.prototype (`__proto__`, `constructor`, ...). */
export const has = (o: Record<string, unknown>, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

export const MAX_DISPLAY = 200;
export const MAX_NAME_PART = 100;
export const MAX_EXTERNAL_ID = 255;
export const MAX_OPERATIONS = 500;
export const MAX_MEMBERS = 5000;

/** Control characters (including newlines) have no place in a name or an id; they would travel into logs and headers. */
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/;

/** A string of 1..max characters without control characters. Throws invalidValue naming the attribute. */
export function checkString(v: unknown, attr: string, max: number): string {
  if (typeof v !== "string") throw invalidValue(`${attr} must be a string`);
  if (v.length === 0 || v.length > max) throw invalidValue(`${attr} must be 1 to ${max} characters`);
  if (CONTROL.test(v)) throw invalidValue(`${attr} must not contain control characters`);
  return v;
}

/** Optional text attribute: null or "" clears it. */
export function optionalString(v: unknown, attr: string, max: number): string | null {
  if (v === null || v === "") return null;
  return checkString(v, attr, max);
}

/** Booleans arrive as `true`/`false`, and from Entra ID as the strings "True"/"False". */
export function checkBool(v: unknown, attr: string): boolean {
  if (typeof v === "boolean") return v;
  if (typeof v === "string") {
    const s = v.trim().toLowerCase();
    if (s === "true") return true;
    if (s === "false") return false;
  }
  throw invalidValue(`${attr} must be a boolean`);
}

/** cyrb53: a fast non-cryptographic hash, enough for a weak ETag over non-secret data. */
export function weakHash(input: string): string {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16);
}

export interface Filter {
  attr: string;
  value: string;
}

const FILTER_RE = /^\s*([A-Za-z][A-Za-z0-9_.$-]*)\s+[eE][qQ]\s+("(?:[^"\\]|\\.)*")\s*$/;
const MAX_FILTER_LENGTH = 1000;

/**
 * Parses `attr eq "value"`, the only filter supported. `allowed` are lowercase attribute names. Anything else
 * (other operators, `and`/`or`, grouping, an unknown attribute, a non-string value) is 400 invalidFilter.
 */
export function parseFilter(raw: string | null, allowed: readonly string[]): Filter | null {
  if (raw === null || raw.trim() === "") return null;
  const bad = (): ScimError =>
    new ScimError(400, `Unsupported filter. Only 'attr eq "value"' on ${allowed.join(", ")} is supported`, "invalidFilter");
  if (raw.length > MAX_FILTER_LENGTH) throw bad();
  const m = FILTER_RE.exec(raw);
  if (!m) throw bad();
  const attr = m[1]!.toLowerCase();
  if (!allowed.includes(attr)) throw bad();
  let value: unknown;
  try {
    value = JSON.parse(m[2]!);
  } catch {
    throw bad();
  }
  if (typeof value !== "string") throw bad();
  return { attr, value };
}

export interface Page {
  startIndex: number;
  count: number;
}

export const DEFAULT_COUNT = 100;
export const MAX_COUNT = 200;
const MAX_START_INDEX = 1_000_000_000;

/** startIndex is 1-based (values below 1 mean 1); count defaults to 100 and is capped at 200 (negative means 0). */
export function parsePage(params: URLSearchParams): Page {
  const read = (name: string): number | null => {
    const raw = params.get(name);
    if (raw === null || raw === "") return null;
    if (!/^-?[0-9]{1,12}$/.test(raw)) throw invalidValue(`${name} must be an integer`);
    return Number(raw);
  };
  const start = read("startIndex");
  const count = read("count");
  return {
    startIndex: Math.min(MAX_START_INDEX, Math.max(1, start ?? 1)),
    count: Math.min(MAX_COUNT, Math.max(0, count ?? DEFAULT_COUNT)),
  };
}

/** Is `If-Match` satisfied by this weak ETag? An absent header is always satisfied. */
export function ifMatchOk(header: string | null, etag: string): boolean {
  if (header === null) return true;
  const strip = (t: string): string => t.trim().replace(/^W\//, "");
  const want = strip(etag);
  return header.split(",").some((t) => {
    const s = strip(t);
    return s === "*" || s === want;
  });
}

export interface ParsedPath {
  /** Lowercase attribute name, e.g. "members", "name", "emails". */
  attr: string;
  /** Lowercase sub-attribute, e.g. "givenname". */
  sub?: string;
  /** Raw text between `[` and `]` of a value path. */
  filter?: string;
}

const USER_URN_PREFIX = `${URN.user}:`.toLowerCase();
const GROUP_URN_PREFIX = `${URN.group}:`.toLowerCase();
const ATTR_RE = /^[a-z][a-z0-9$_]*$/;

/** Splits a PATCH path such as `name.givenName`, `emails[type eq "work"].value` or `members[value eq "1"]`. Throws invalidPath. */
export function parsePath(path: string): ParsedPath {
  if (path.length > 500) throw invalidPath("path is too long");
  let s = path.trim();
  const lower = s.toLowerCase();
  if (lower.startsWith(USER_URN_PREFIX)) s = s.slice(USER_URN_PREFIX.length);
  else if (lower.startsWith(GROUP_URN_PREFIX)) s = s.slice(GROUP_URN_PREFIX.length);
  let attr: string;
  let sub: string | undefined;
  let filter: string | undefined;
  const open = s.indexOf("[");
  if (open >= 0) {
    const close = s.lastIndexOf("]");
    if (close < open) throw invalidPath("unbalanced brackets in path");
    attr = s.slice(0, open);
    filter = s.slice(open + 1, close);
    const rest = s.slice(close + 1);
    if (rest !== "") {
      if (!rest.startsWith(".")) throw invalidPath("unexpected text after the value filter");
      sub = rest.slice(1);
    }
  } else {
    const parts = s.split(".");
    attr = parts[0]!;
    if (parts.length > 1) sub = parts.slice(1).join(".");
  }
  attr = attr.toLowerCase();
  if (!ATTR_RE.test(attr)) throw invalidPath("invalid attribute name in path");
  if (sub !== undefined) {
    sub = sub.toLowerCase();
    if (!ATTR_RE.test(sub)) throw invalidPath("invalid sub-attribute name in path");
  }
  return { attr, ...(sub !== undefined ? { sub } : {}), ...(filter !== undefined ? { filter } : {}) };
}

export interface PatchOp {
  op: "add" | "replace" | "remove";
  path: string | null;
  value: unknown;
  hasValue: boolean;
}

/** Validates the envelope of a PatchOp request. Operation names are case-insensitive (Entra sends `Add`, `Replace`, `Remove`). */
export function parsePatchBody(body: Record<string, unknown>): PatchOp[] {
  const ops = body["Operations"] ?? body["operations"];
  if (!Array.isArray(ops) || ops.length === 0) throw invalidSyntax("Operations must be a non-empty array");
  if (ops.length > MAX_OPERATIONS) throw new ScimError(400, `At most ${MAX_OPERATIONS} operations per request`, "tooMany");
  return ops.map((o): PatchOp => {
    if (!isObject(o)) throw invalidSyntax("Each operation must be an object");
    const name = typeof o["op"] === "string" ? o["op"].trim().toLowerCase() : "";
    if (name !== "add" && name !== "replace" && name !== "remove") throw invalidSyntax("op must be add, replace or remove");
    const rawPath = o["path"];
    if (rawPath !== undefined && rawPath !== null && typeof rawPath !== "string") throw invalidPath("path must be a string");
    const path = typeof rawPath === "string" && rawPath.trim() !== "" ? rawPath : null;
    return { op: name, path, value: o["value"], hasValue: o["value"] !== undefined };
  });
}

/** A path or key under a schema extension (for example the enterprise User extension). Unsupported attributes are ignored, not errors. */
export function isForeignUrn(path: string): boolean {
  const l = path.trim().toLowerCase();
  return l.startsWith("urn:") && !l.startsWith(USER_URN_PREFIX) && !l.startsWith(GROUP_URN_PREFIX);
}

/** Reads a JSON body into an object. */
export function parseJsonObject(text: string): Record<string, unknown> {
  if (text.trim() === "") throw invalidSyntax("Request body is required");
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw invalidSyntax("Request body is not valid JSON");
  }
  if (!isObject(v)) throw invalidSyntax("Request body must be a JSON object");
  return v;
}
