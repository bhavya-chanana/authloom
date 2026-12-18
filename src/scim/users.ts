/**
 * SCIM /Users on top of authloom users.
 *
 * Mapping: userName and the primary email are the user's email (normalized, unique per tenant); displayName and
 * name.formatted are `users.name`; name.givenName / familyName are kept in `metadata.scim`; externalId is
 * `users.externalId`; active is `disabledAt === null`.
 *
 * Deprovisioning (DELETE): the user is disabled (sessions and refresh tokens revoked), their API keys are revoked,
 * their role assignments removed, `externalId` is freed, and `metadata.scim.deletedAt` is set. A deleted user no
 * longer appears in /Users or /Groups and answers 404. The row stays (the email stays reserved, audit records keep
 * pointing at it). Creating the same email again through SCIM re-provisions that row from scratch: password, MFA,
 * passkeys, linked OAuth accounts and tokens are wiped first.
 */
import { AdapterConflictError } from "../adapter.js";
import { AuthloomError } from "../errors.js";
import { normalizeEmail, parseEmail } from "../core/email.js";
import { scrubUnverifiedCredentials } from "../core/org.js";
import type { Json, User } from "../types.js";
import type { ScimCtx, ScimReply } from "./ctx.js";
import { staleVersion, underVersion } from "./version.js";
import {
  MAX_DISPLAY,
  MAX_EXTERNAL_ID,
  MAX_NAME_PART,
  ScimError,
  URN,
  checkBool,
  checkString,
  ifMatchOk,
  invalidPath,
  invalidValue,
  isForeignUrn,
  isObject,
  notFound,
  optionalString,
  parseFilter,
  parsePage,
  parsePatchBody,
  parsePath,
  uniqueness,
  type PatchOp,
} from "./util.js";

interface ScimUserMeta {
  givenName?: string;
  familyName?: string;
  deletedAt?: string;
}

const scimMeta = (u: User): ScimUserMeta => {
  const m = u.metadata?.["scim"];
  return isObject(m) ? (m as ScimUserMeta) : {};
};
export const isDeprovisioned = (u: User): boolean => typeof scimMeta(u).deletedAt === "string";

/** Copy of the user's metadata with the `scim` entry replaced (empty entry removes it). Other keys are untouched. */
function metadataWith(u: User | null, scim: ScimUserMeta): Record<string, Json> {
  const out: Record<string, Json> = { ...(u?.metadata ?? {}) };
  const entry: Record<string, Json> = {};
  if (scim.givenName) entry["givenName"] = scim.givenName;
  if (scim.familyName) entry["familyName"] = scim.familyName;
  if (scim.deletedAt) entry["deletedAt"] = scim.deletedAt;
  if (Object.keys(entry).length > 0) out["scim"] = entry;
  else delete out["scim"];
  return out;
}

/** What a SCIM request wants a user to look like. */
interface UserState {
  userName: string;
  externalId: string | null;
  displayName: string | null;
  givenName: string | null;
  familyName: string | null;
  /** undefined: not mentioned, leave as is. */
  active: boolean | undefined;
  /** Normalized email the client sent in `emails`; must equal userName. */
  emailClaim: string | null;
}

const stateOf = (u: User): UserState => ({
  userName: u.email,
  externalId: u.externalId,
  displayName: u.name,
  givenName: scimMeta(u).givenName ?? null,
  familyName: scimMeta(u).familyName ?? null,
  active: u.disabledAt === null,
  emailClaim: null,
});

export const userEtag = (u: User): string => `W/"${u.updatedAt.getTime()}"`;

export function userResource(ctx: ScimCtx, u: User): Record<string, unknown> {
  const m = scimMeta(u);
  const name: Record<string, string> = {};
  if (u.name) name["formatted"] = u.name;
  if (m.givenName) name["givenName"] = m.givenName;
  if (m.familyName) name["familyName"] = m.familyName;
  return {
    schemas: [URN.user],
    id: u.id,
    ...(u.externalId ? { externalId: u.externalId } : {}),
    userName: u.email,
    ...(Object.keys(name).length > 0 ? { name } : {}),
    ...(u.name ? { displayName: u.name } : {}),
    emails: [{ value: u.email, type: "work", primary: true }],
    active: u.disabledAt === null,
    meta: {
      resourceType: "User",
      created: u.createdAt.toISOString(),
      lastModified: u.updatedAt.toISOString(),
      location: `${ctx.base}/Users/${u.id}`,
      version: userEtag(u),
    },
  };
}

const reply = (ctx: ScimCtx, status: number, u: User): ScimReply => ({
  status,
  body: userResource(ctx, u),
  headers: { ETag: userEtag(u), ...(status === 201 ? { Location: `${ctx.base}/Users/${u.id}` } : {}) },
});

// ── parsing ────────────────────────────────────────────────

function parseUserName(v: unknown): string {
  if (typeof v !== "string" || v.length === 0) throw invalidValue("userName is required");
  try {
    return parseEmail(v);
  } catch (e) {
    if (e instanceof AuthloomError && e.code === "INVALID_EMAIL") throw invalidValue("userName must be a valid email address");
    throw e;
  }
}

/** The address a client claims in `emails`: the primary entry, else the first. Throws invalidValue on a malformed list. */
function emailClaimOf(v: unknown): string | null {
  if (v === undefined || v === null) return null;
  const entries = Array.isArray(v) ? v : [v];
  if (entries.length > 50) throw invalidValue("emails has too many entries");
  const picked: string[] = [];
  let primary: string | null = null;
  for (const e of entries) {
    if (typeof e === "string") {
      picked.push(e);
      continue;
    }
    if (!isObject(e) || typeof e["value"] !== "string") throw invalidValue("each emails entry needs a string value");
    if (e["primary"] === true && primary === null) primary = e["value"];
    picked.push(e["value"]);
  }
  const chosen = primary ?? picked[0];
  if (chosen === undefined) return null;
  if (chosen.length > 320) throw invalidValue("email is too long");
  return normalizeEmail(chosen);
}

/** Body of POST and PUT. Attributes the server does not handle (and read-only ones such as id, meta, groups) are ignored. */
function parseUserResource(body: Record<string, unknown>): UserState {
  const state: UserState = {
    userName: parseUserName(body["userName"]),
    externalId: null,
    displayName: null,
    givenName: null,
    familyName: null,
    active: undefined,
    emailClaim: emailClaimOf(body["emails"]),
  };
  if (body["externalId"] !== undefined && body["externalId"] !== null) state.externalId = checkString(body["externalId"], "externalId", MAX_EXTERNAL_ID);
  let formatted: string | null = null;
  const name = body["name"];
  if (name !== undefined && name !== null) {
    if (!isObject(name)) throw invalidValue("name must be an object");
    formatted = optionalString(name["formatted"] ?? null, "name.formatted", MAX_DISPLAY);
    state.givenName = optionalString(name["givenName"] ?? null, "name.givenName", MAX_NAME_PART);
    state.familyName = optionalString(name["familyName"] ?? null, "name.familyName", MAX_NAME_PART);
  }
  const display = optionalString(body["displayName"] ?? null, "displayName", MAX_DISPLAY);
  const joined = [state.givenName, state.familyName].filter(Boolean).join(" ");
  state.displayName = display ?? formatted ?? (joined !== "" ? joined.slice(0, MAX_DISPLAY) : null);
  if (body["active"] !== undefined && body["active"] !== null) state.active = checkBool(body["active"], "active");
  return state;
}

function checkEmailClaim(s: UserState): void {
  if (s.emailClaim !== null && s.emailClaim !== s.userName) throw invalidValue("emails must carry the same address as userName");
}

// ── PATCH ──────────────────────────────────────────────────

function applyOne(s: UserState, op: PatchOp["op"], rawPath: string, value: unknown, hasValue: boolean): void {
  if (isForeignUrn(rawPath)) return; // extension attributes (enterprise User, ...) are not stored
  const p = parsePath(rawPath);
  const needValue = (): void => {
    if (op !== "remove" && !hasValue) throw invalidValue(`${op} needs a value`);
  };
  switch (p.attr) {
    case "active":
      if (op === "remove") throw new ScimError(400, "active cannot be removed", "mutability");
      needValue();
      s.active = checkBool(value, "active");
      return;
    case "username":
      if (op === "remove") throw new ScimError(400, "userName cannot be removed", "mutability");
      needValue();
      s.userName = parseUserName(value);
      return;
    case "externalid":
      if (op === "remove") s.externalId = null;
      else {
        needValue();
        s.externalId = value === null ? null : checkString(value, "externalId", MAX_EXTERNAL_ID);
      }
      return;
    case "displayname":
      if (op === "remove") s.displayName = null;
      else {
        needValue();
        s.displayName = optionalString(value, "displayName", MAX_DISPLAY);
      }
      return;
    case "name": {
      const set = (sub: string, v: unknown, max: number): void => {
        const text = optionalString(v ?? null, `name.${sub}`, max);
        if (sub === "formatted") s.displayName = text;
        else if (sub === "givenname") s.givenName = text;
        else if (sub === "familyname") s.familyName = text;
      };
      if (p.sub === undefined) {
        if (op === "remove") {
          s.displayName = null;
          s.givenName = null;
          s.familyName = null;
          return;
        }
        needValue();
        if (!isObject(value)) throw invalidValue("name must be an object");
        for (const [k, v] of Object.entries(value)) {
          const sub = k.toLowerCase();
          if (sub === "formatted") set(sub, v, MAX_DISPLAY);
          else if (sub === "givenname" || sub === "familyname") set(sub, v, MAX_NAME_PART);
        }
        return;
      }
      if (p.sub !== "formatted" && p.sub !== "givenname" && p.sub !== "familyname") return;
      if (op === "remove") set(p.sub, null, MAX_NAME_PART);
      else {
        needValue();
        set(p.sub, value, p.sub === "formatted" ? MAX_DISPLAY : MAX_NAME_PART);
      }
      return;
    }
    case "emails":
      // The only stored address is userName, so removing it is a no-op and adding one is a consistency check.
      if (op === "remove") return;
      needValue();
      if (p.sub !== undefined && p.sub !== "value") return;
      if (p.sub === "value") {
        if (typeof value !== "string") throw invalidValue("emails value must be a string");
        s.emailClaim = emailClaimOf(value);
      } else s.emailClaim = emailClaimOf(value);
      return;
    default:
      return; // id, meta, groups, phoneNumbers, title, ...: not stored here
  }
}

function applyUserOps(s: UserState, ops: PatchOp[]): void {
  for (const o of ops) {
    if (o.path === null) {
      if (o.op === "remove") throw invalidPath("remove needs a path");
      if (!isObject(o.value)) throw invalidValue("value must be an object when path is omitted");
      for (const [k, v] of Object.entries(o.value)) applyOne(s, o.op, k, v, true);
    } else applyOne(s, o.op, o.path, o.value, o.hasValue);
  }
  checkEmailClaim(s);
}

// ── data access ────────────────────────────────────────────

/** The user when it exists in this tenant and has not been deprovisioned; otherwise null. */
export async function visibleUser(ctx: ScimCtx, id: string): Promise<User | null> {
  if (typeof id !== "string" || id.length === 0 || id.length > 128) return null;
  const u = await ctx.adapter.getUserById(id);
  return u && u.tenantId === ctx.tenantId && !isDeprovisioned(u) ? u : null;
}

async function requireUser(ctx: ScimCtx, id: string): Promise<User> {
  const u = await visibleUser(ctx, id);
  if (!u) throw notFound("User not found");
  return u;
}

/** A user who holds a role SCIM does not expose (an admin, say) is not managed through SCIM. */
async function assertScimManageable(ctx: ScimCtx, user: User): Promise<void> {
  for (const r of await ctx.adapter.listUserRoles(user.id)) {
    const role = await ctx.adapter.getRoleById(r.roleId);
    if (role && role.tenantId === ctx.tenantId && !ctx.exposeRole(role.name)) {
      throw new ScimError(403, "User holds a role that is not managed by SCIM");
    }
  }
}

const SCAN_PAGE = 500;
export const MAX_SCAN = 10_000;
async function* scanUsers(ctx: ScimCtx): AsyncGenerator<User> {
  let after: string | undefined;
  for (;;) {
    const page = await ctx.adapter.listUsers(ctx.tenantId, after === undefined ? { limit: SCAN_PAGE } : { limit: SCAN_PAGE, after });
    for (const u of page) if (u.tenantId === ctx.tenantId && !isDeprovisioned(u)) yield u;
    if (page.length < SCAN_PAGE) return;
    after = page[page.length - 1]!.id;
  }
}

async function assertExternalIdFree(ctx: ScimCtx, externalId: string | null, exceptUserId: string | null): Promise<void> {
  if (externalId === null) return;
  const other = await ctx.adapter.getUserByExternalId(ctx.tenantId, externalId);
  if (other && other.id !== exceptUserId) throw uniqueness("externalId is already taken");
}

const conflict = (e: unknown): ScimError | null =>
  e instanceof AdapterConflictError ? uniqueness(e.field === "externalId" ? "externalId is already taken" : "userName is already taken") : null;

// ── operations ─────────────────────────────────────────────

export async function listUsers(ctx: ScimCtx, params: URLSearchParams): Promise<ScimReply> {
  const filter = parseFilter(params.get("filter"), ["username", "externalid", "displayname"]);
  const { startIndex, count } = parsePage(params);
  const from = startIndex - 1;
  const window: User[] = [];
  let total = 0;
  let scanned = 0;
  const take = (u: User): void => {
    if (total >= from && window.length < count) window.push(u);
    total++;
  };

  if (filter?.attr === "username") {
    const u = await ctx.adapter.getUserByEmail(ctx.tenantId, normalizeEmail(filter.value));
    if (u && u.tenantId === ctx.tenantId && !isDeprovisioned(u)) take(u);
  } else if (filter?.attr === "externalid") {
    const u = filter.value.length <= MAX_EXTERNAL_ID ? await ctx.adapter.getUserByExternalId(ctx.tenantId, filter.value) : null;
    if (u && u.tenantId === ctx.tenantId && !isDeprovisioned(u)) take(u);
  } else {
    const want = filter ? filter.value.toLowerCase() : null;
    for await (const u of scanUsers(ctx)) {
      // shortcut: bounded scan instead of adapter count/offset paging; add them to list large tenants unfiltered.
      if (++scanned > MAX_SCAN) throw new ScimError(400, 'Too many results; use filter=userName eq "..." or externalId eq', "tooMany");
      if (want !== null && (u.name ?? "").toLowerCase() !== want) continue;
      take(u);
    }
  }
  return {
    status: 200,
    body: {
      schemas: [URN.list],
      totalResults: total,
      startIndex,
      itemsPerPage: window.length,
      Resources: window.map((u) => userResource(ctx, u)),
    },
  };
}

export async function getUser(ctx: ScimCtx, id: string): Promise<ScimReply> {
  return reply(ctx, 200, await requireUser(ctx, id));
}

export async function createUser(ctx: ScimCtx, body: Record<string, unknown>): Promise<ScimReply> {
  const s = parseUserResource(body);
  checkEmailClaim(s);
  const { adapter, tenantId, internals } = ctx;
  const t = internals.now();
  const existing = await adapter.getUserByEmail(tenantId, s.userName);
  let user: User;
  let reprovisioned = false;

  if (existing) {
    if (!isDeprovisioned(existing)) throw uniqueness("userName is already taken");
    await assertExternalIdFree(ctx, s.externalId, existing.id);
    // The row belonged to someone who was deprovisioned; nothing of their credentials may carry over.
    await scrubUnverifiedCredentials(internals, existing.id);
    for (const a of await adapter.listAccountsByUser(existing.id)) await adapter.deleteAccount(a.id);
    for (const r of await adapter.listUserRoles(existing.id)) await adapter.removeRole(existing.id, r.roleId, r.scope);
    for (const type of ["password_reset", "email_verification", "mfa_pending", "magic_link"] as const) {
      await adapter.deleteVerificationTokens(tenantId, existing.id, type);
    }
    try {
      user =
        (await adapter.updateUser(existing.id, {
          passwordHash: null,
          mfaEnabled: false,
          emailVerifiedAt: t,
          name: s.displayName,
          metadata: metadataWith(existing, { ...(s.givenName ? { givenName: s.givenName } : {}), ...(s.familyName ? { familyName: s.familyName } : {}) }),
          disabledAt: s.active === false ? t : null,
          externalId: s.externalId,
          updatedAt: t,
        })) ?? existing;
    } catch (e) {
      throw conflict(e) ?? e;
    }
    reprovisioned = true;
  } else {
    await assertExternalIdFree(ctx, s.externalId, null);
    try {
      user = await adapter.createUser({
        id: internals.crypto.generateId(t.getTime()),
        tenantId,
        email: s.userName,
        emailVerifiedAt: t, // the identity provider vouches for the address
        passwordHash: null,
        name: s.displayName,
        image: null,
        metadata: metadataWith(null, { ...(s.givenName ? { givenName: s.givenName } : {}), ...(s.familyName ? { familyName: s.familyName } : {}) }),
        mfaEnabled: false,
        failedSignIns: 0,
        signInLockedAt: null,
        disabledAt: s.active === false ? t : null,
        externalId: s.externalId,
        createdAt: t,
        updatedAt: t,
      });
    } catch (e) {
      throw conflict(e) ?? e;
    }
  }
  await internals.emit({ type: "scim.user.created", tenantId, userId: user.id, apiKeyPublicId: ctx.apiKeyPublicId, reprovisioned });
  return reply(ctx, 201, user);
}

/** Writes the difference between `before` and the wanted state: disable first (fail closed), update, enable last. */
async function commit(ctx: ScimCtx, before: User, s: UserState): Promise<User> {
  const { adapter, tenantId, internals } = ctx;
  const t = internals.now();
  const fields: string[] = [];
  const patch: Parameters<typeof adapter.updateUser>[1] = {};

  if (s.userName !== before.email) {
    const clash = await adapter.getUserByEmail(tenantId, s.userName);
    if (clash && clash.id !== before.id) throw uniqueness("userName is already taken");
    patch.email = s.userName;
    patch.emailVerifiedAt = before.emailVerifiedAt ?? t;
    fields.push("userName");
  }
  if (s.externalId !== before.externalId) {
    await assertExternalIdFree(ctx, s.externalId, before.id);
    patch.externalId = s.externalId;
    fields.push("externalId");
  }
  if (s.displayName !== before.name) {
    patch.name = s.displayName;
    fields.push("displayName");
  }
  const m = scimMeta(before);
  if (s.givenName !== (m.givenName ?? null) || s.familyName !== (m.familyName ?? null)) {
    patch.metadata = metadataWith(before, {
      ...(s.givenName ? { givenName: s.givenName } : {}),
      ...(s.familyName ? { familyName: s.familyName } : {}),
    });
    fields.push("name");
  }

  const wasActive = before.disabledAt === null;
  const deactivate = s.active === false && wasActive;
  const activate = s.active === true && !wasActive;

  if (deactivate) await ctx.tenant.disableUser(before.id);
  if (patch.email !== undefined && before.emailVerifiedAt === null) {
    // The rename marks the address verified. Credentials set up while it was unverified may belong to whoever
    // pre-registered it, so they go first, as in the invitation and magic-link flows.
    await scrubUnverifiedCredentials(internals, before.id);
  }
  if (Object.keys(patch).length > 0) {
    try {
      await adapter.updateUser(before.id, { ...patch, updatedAt: t });
    } catch (e) {
      throw conflict(e) ?? e;
    }
  }
  if (patch.email !== undefined) {
    // Reset and sign-in links already mailed to the old address must not keep working once the account moved.
    for (const type of ["password_reset", "email_verification", "magic_link"] as const) {
      await adapter.deleteVerificationTokens(tenantId, before.id, type);
    }
  }
  if (activate) await ctx.tenant.enableUser(before.id);

  let after = (await adapter.getUserById(before.id)) ?? before;
  if ((fields.length > 0 || deactivate || activate) && after.updatedAt.getTime() <= before.updatedAt.getTime()) {
    // The ETag is updatedAt in ms: a change within the same millisecond (or after the clock stepped back) must still
    // produce a new version, or a stale If-Match would pass.
    after = (await adapter.updateUser(before.id, { updatedAt: new Date(before.updatedAt.getTime() + 1) })) ?? after;
  }
  if (activate) fields.push("active");
  if (fields.length > 0) {
    await internals.emit({ type: "scim.user.updated", tenantId, userId: before.id, fields, apiKeyPublicId: ctx.apiKeyPublicId });
  }
  if (deactivate) {
    await internals.emit({ type: "scim.user.deprovisioned", tenantId, userId: before.id, via: "deactivate", apiKeyPublicId: ctx.apiKeyPublicId });
  }
  return after;
}

function checkVersion(ifMatch: string | null, u: User): void {
  if (!ifMatchOk(ifMatch, userEtag(u))) throw staleVersion();
}

/** Re-checks If-Match atomically with the write (see version.ts). */
function guarded<T>(ctx: ScimCtx, before: User, ifMatch: string | null, write: () => Promise<T>): Promise<T> {
  return underVersion(ctx, "User", before.id, ifMatch, userEtag(before), async () => userEtag(await requireUser(ctx, before.id)), async () => {
    await assertScimManageable(ctx, before); // again at write time: a role may have been assigned since the first check
    return write();
  });
}

/** PUT: replaces the mutable attributes. Omitted name attributes and externalId are cleared; an omitted `active` is left alone. */
export async function replaceUser(ctx: ScimCtx, id: string, body: Record<string, unknown>, ifMatch: string | null): Promise<ScimReply> {
  const before = await requireUser(ctx, id);
  await assertScimManageable(ctx, before);
  checkVersion(ifMatch, before);
  const s = parseUserResource(body);
  checkEmailClaim(s);
  return reply(ctx, 200, await guarded(ctx, before, ifMatch, () => commit(ctx, before, s)));
}

export async function patchUser(ctx: ScimCtx, id: string, body: Record<string, unknown>, ifMatch: string | null): Promise<ScimReply> {
  const before = await requireUser(ctx, id);
  await assertScimManageable(ctx, before);
  checkVersion(ifMatch, before);
  const ops = parsePatchBody(body);
  const s = stateOf(before);
  applyUserOps(s, ops);
  return reply(ctx, 200, await guarded(ctx, before, ifMatch, () => commit(ctx, before, s)));
}

export async function deleteUser(ctx: ScimCtx, id: string, ifMatch: string | null): Promise<ScimReply> {
  const user = await requireUser(ctx, id);
  await assertScimManageable(ctx, user);
  checkVersion(ifMatch, user);
  return guarded(ctx, user, ifMatch, () => deprovision(ctx, user));
}

async function deprovision(ctx: ScimCtx, user: User): Promise<ScimReply> {
  const { adapter, tenantId, internals } = ctx;
  await ctx.tenant.disableUser(user.id); // also ends sessions and refresh tokens
  for (const k of await adapter.listApiKeys(tenantId, { userId: user.id })) {
    if (!k.revokedAt) await adapter.revokeApiKey(k.id, internals.now());
  }
  for (const r of await adapter.listUserRoles(user.id)) await adapter.removeRole(user.id, r.roleId, r.scope);
  const t = internals.now();
  await adapter.updateUser(user.id, {
    externalId: null,
    metadata: metadataWith(user, { ...scimMeta(user), deletedAt: t.toISOString() }),
    updatedAt: t,
  });
  await internals.emit({ type: "scim.user.deprovisioned", tenantId, userId: user.id, via: "delete", apiKeyPublicId: ctx.apiKeyPublicId });
  return { status: 204 };
}
