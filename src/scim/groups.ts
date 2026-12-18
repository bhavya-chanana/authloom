/**
 * SCIM /Groups on top of RBAC roles.
 *
 * A group is a role of the tenant: `displayName` is the role name, `members` are the users holding the role
 * tenant-wide (assignments with a `scope` are not members and are never touched). Creating a group creates a role
 * without permissions; deleting one deletes the role with its permissions and assignments; renaming renames the role.
 * Roles have no external id, so groups do not carry `externalId` (it is ignored on write, and filtering on it
 * matches nothing). The `exposeRole` option hides roles from SCIM entirely.
 */
import { AdapterConflictError } from "../adapter.js";
import { AuthloomError } from "../errors.js";
import type { Role, User } from "../types.js";
import type { ScimCtx, ScimReply } from "./ctx.js";
import { staleVersion, underVersion } from "./version.js";
import { visibleUser } from "./users.js";
import {
  MAX_DISPLAY,
  MAX_MEMBERS,
  ScimError,
  URN,
  checkString,
  ifMatchOk,
  invalidPath,
  invalidValue,
  isForeignUrn,
  isObject,
  notFound,
  parseFilter,
  parsePage,
  parsePatchBody,
  parsePath,
  uniqueness,
  weakHash,
  type PatchOp,
} from "./util.js";

const MAX_MEMBER_ID = 128;
const RESOLVE_CHUNK = 25;

interface Loaded {
  role: Role;
  /** Users holding the role tenant-wide, in assignment order (raw ids, before the tenant / deprovisioned check). */
  memberIds: string[];
}

const etagOf = (l: Loaded): string => `W/"${weakHash(`${l.role.name}\0${l.memberIds.join("\0")}`)}"`;

async function loadMembers(ctx: ScimCtx, role: Role): Promise<Loaded> {
  const rows = await ctx.adapter.listRoleAssignments(role.id);
  const ids: string[] = [];
  for (const r of rows) if (r.scope === null && !ids.includes(r.userId)) ids.push(r.userId);
  return { role, memberIds: ids };
}

async function visibleRole(ctx: ScimCtx, id: string): Promise<Role | null> {
  if (typeof id !== "string" || id.length === 0 || id.length > 128) return null;
  const role = await ctx.adapter.getRoleById(id);
  return role && role.tenantId === ctx.tenantId && ctx.exposeRole(role.name) ? role : null;
}

async function requireGroup(ctx: ScimCtx, id: string): Promise<Loaded> {
  const role = await visibleRole(ctx, id);
  if (!role) throw notFound("Group not found");
  return loadMembers(ctx, role);
}

async function resolveUsers(ctx: ScimCtx, ids: string[]): Promise<User[]> {
  const out: User[] = [];
  for (let i = 0; i < ids.length; i += RESOLVE_CHUNK) {
    const got = await Promise.all(ids.slice(i, i + RESOLVE_CHUNK).map((id) => visibleUser(ctx, id)));
    for (const u of got) if (u) out.push(u);
  }
  return out;
}

async function groupResource(ctx: ScimCtx, l: Loaded, withMembers: boolean): Promise<Record<string, unknown>> {
  const members = withMembers ? await resolveUsers(ctx, l.memberIds) : [];
  return {
    schemas: [URN.group],
    id: l.role.id,
    displayName: l.role.name,
    ...(withMembers
      ? { members: members.map((u) => ({ value: u.id, display: u.name ?? u.email, type: "User", $ref: `${ctx.base}/Users/${u.id}` })) }
      : {}),
    meta: {
      resourceType: "Group",
      created: l.role.createdAt.toISOString(),
      lastModified: l.role.createdAt.toISOString(),
      location: `${ctx.base}/Groups/${l.role.id}`,
      version: etagOf(l),
    },
  };
}

async function reply(ctx: ScimCtx, status: number, l: Loaded, withMembers = true): Promise<ScimReply> {
  return {
    status,
    body: await groupResource(ctx, l, withMembers),
    headers: { ETag: etagOf(l), ...(status === 201 ? { Location: `${ctx.base}/Groups/${l.role.id}` } : {}) },
  };
}

// ── parsing ────────────────────────────────────────────────

function parseName(v: unknown): string {
  if (typeof v !== "string") throw invalidValue("displayName is required");
  const name = checkString(v.trim(), "displayName", MAX_DISPLAY);
  return name;
}

/** `members` list: ids of users. Nested groups are rejected. */
function parseMemberIds(v: unknown): string[] {
  if (v === null) return [];
  if (!Array.isArray(v)) throw invalidValue("members must be an array");
  if (v.length > MAX_MEMBERS) throw new ScimError(400, `At most ${MAX_MEMBERS} members per request`, "tooMany");
  const ids: string[] = [];
  for (const m of v) {
    if (!isObject(m)) throw invalidValue("each member must be an object");
    if (m["type"] !== undefined && (typeof m["type"] !== "string" || m["type"].toLowerCase() !== "user")) {
      throw invalidValue("Only users can be members; nested groups are not supported");
    }
    const id = checkString(m["value"], "members.value", MAX_MEMBER_ID);
    if (!ids.includes(id)) ids.push(id);
  }
  return ids;
}

/** Every id must be a user of this tenant that is not deprovisioned. */
async function requireUsers(ctx: ScimCtx, ids: string[], cache: Map<string, boolean>): Promise<void> {
  const unknown = ids.filter((id) => !cache.has(id));
  for (let i = 0; i < unknown.length; i += RESOLVE_CHUNK) {
    await Promise.all(
      unknown.slice(i, i + RESOLVE_CHUNK).map(async (id) => {
        cache.set(id, (await visibleUser(ctx, id)) !== null);
      }),
    );
  }
  if (ids.some((id) => cache.get(id) !== true)) throw invalidValue("A member is not a user of this tenant");
}

// ── PATCH ──────────────────────────────────────────────────

interface GroupState {
  name: string;
  members: Set<string>;
}

const MEMBER_FILTER = /^\s*value\s+eq\s+("(?:[^"\\]|\\.)*")\s*$/i;

async function applyOne(ctx: ScimCtx, s: GroupState, cache: Map<string, boolean>, op: PatchOp["op"], rawPath: string, value: unknown, hasValue: boolean): Promise<void> {
  if (isForeignUrn(rawPath)) return;
  const p = parsePath(rawPath);
  switch (p.attr) {
    case "displayname":
      if (op === "remove") throw new ScimError(400, "displayName cannot be removed", "mutability");
      if (!hasValue) throw invalidValue(`${op} needs a value`);
      s.name = parseName(value);
      return;
    case "members": {
      if (p.filter !== undefined) {
        // members[value eq "id"]: only removal is defined for a member filter.
        if (op !== "remove") throw invalidPath("A member filter is only supported with remove");
        const m = MEMBER_FILTER.exec(p.filter);
        if (!m) throw invalidPath('Only members[value eq "id"] is supported');
        let id: unknown;
        try {
          id = JSON.parse(m[1]!);
        } catch {
          throw invalidPath("Invalid member filter");
        }
        if (typeof id === "string") s.members.delete(id);
        return;
      }
      if (p.sub !== undefined) return;
      if (op === "remove") {
        if (hasValue) for (const id of parseMemberIds(value)) s.members.delete(id);
        else s.members.clear();
        return;
      }
      if (!hasValue) throw invalidValue(`${op} needs a value`);
      const ids = parseMemberIds(value);
      await requireUsers(ctx, ids, cache);
      if (op === "replace") s.members = new Set(ids);
      else for (const id of ids) s.members.add(id);
      return;
    }
    default:
      return; // externalId, id, meta: not stored on a role
  }
}

async function applyGroupOps(ctx: ScimCtx, s: GroupState, ops: PatchOp[]): Promise<void> {
  const cache = new Map<string, boolean>();
  for (const o of ops) {
    if (o.path === null) {
      if (o.op === "remove") throw invalidPath("remove needs a path");
      if (!isObject(o.value)) throw invalidValue("value must be an object when path is omitted");
      for (const [k, v] of Object.entries(o.value)) await applyOne(ctx, s, cache, o.op, k, v, true);
    } else await applyOne(ctx, s, cache, o.op, o.path, o.value, o.hasValue);
    if (s.members.size > MAX_MEMBERS * 4) throw new ScimError(400, "Too many members", "tooMany");
  }
}

// ── writes ─────────────────────────────────────────────────

const roleExists = (e: unknown): ScimError | null =>
  e instanceof AuthloomError && e.code === "ROLE_EXISTS" ? uniqueness("displayName is already taken") : null;

function checkVersion(ifMatch: string | null, l: Loaded): void {
  if (!ifMatchOk(ifMatch, etagOf(l))) throw staleVersion();
}

/** Re-checks If-Match atomically with the write (see version.ts). */
function guarded<T>(ctx: ScimCtx, before: Loaded, ifMatch: string | null, write: () => Promise<T>): Promise<T> {
  return underVersion(ctx, "Group", before.role.id, ifMatch, etagOf(before), async () => etagOf(await requireGroup(ctx, before.role.id)), write);
}

/** Brings the role to `name` and the member set to `wanted`. Returns what changed. */
async function apply(ctx: ScimCtx, before: Loaded, name: string, wanted: Set<string>): Promise<{ renamed: boolean; added: number; removed: number }> {
  const { adapter, internals } = ctx;
  const role = before.role;
  const renamed = name !== role.name;
  if (renamed) {
    if (!ctx.exposeRole(name)) throw new ScimError(403, "That group name is reserved");
    const clash = await adapter.getRoleByName(ctx.tenantId, name);
    if (clash && clash.id !== role.id) throw uniqueness("displayName is already taken");
  }
  const current = new Set(before.memberIds);
  const add = [...wanted].filter((id) => !current.has(id));
  const remove = before.memberIds.filter((id) => !wanted.has(id));
  if (renamed) {
    try {
      await adapter.updateRole(role.id, { name });
    } catch (e) {
      if (e instanceof AdapterConflictError && e.field === "name") throw uniqueness("displayName is already taken");
      throw e;
    }
  }
  // Removals first: a failure part-way leaves less access, not more.
  for (const userId of remove) await adapter.removeRole(userId, role.id, null);
  for (const userId of add) await adapter.assignRole({ userId, roleId: role.id, scope: null, createdAt: internals.now() });
  return { renamed, added: add.length, removed: remove.length };
}

async function emitUpdated(ctx: ScimCtx, role: Role, name: string, r: { renamed: boolean; added: number; removed: number }): Promise<void> {
  if (!r.renamed && r.added === 0 && r.removed === 0) return;
  await ctx.internals.emit({ type: "scim.group.updated", tenantId: ctx.tenantId, roleId: role.id, name, ...r, apiKeyPublicId: ctx.apiKeyPublicId });
}

// ── operations ─────────────────────────────────────────────

const MAX_PAGE_MEMBERS = 5000;

export async function listGroups(ctx: ScimCtx, params: URLSearchParams): Promise<ScimReply> {
  const filter = parseFilter(params.get("filter"), ["displayname", "externalid"]);
  const { startIndex, count } = parsePage(params);
  const excluded = (params.get("excludedAttributes") ?? "").split(",").map((a) => a.trim().toLowerCase());
  const withMembers = !excluded.includes("members");

  let roles: Role[] = [];
  if (!filter || filter.attr === "displayname") {
    const want = filter ? filter.value.toLowerCase() : null;
    roles = (await ctx.adapter.listRoles(ctx.tenantId)).filter(
      (r) => r.tenantId === ctx.tenantId && ctx.exposeRole(r.name) && (want === null || r.name.toLowerCase() === want),
    );
  } // externalId: groups have none, so nothing matches
  const page = roles.slice(startIndex - 1, startIndex - 1 + count);
  const resources = [];
  let members = 0;
  for (const r of page) {
    const g = await loadMembers(ctx, r);
    // shortcut: a per-page member budget (RFC 7644 lets a page be short); add counted paging to remove it.
    if (withMembers) members += g.memberIds.length;
    resources.push(await groupResource(ctx, g, withMembers));
    if (members > MAX_PAGE_MEMBERS) break;
  }
  return {
    status: 200,
    body: { schemas: [URN.list], totalResults: roles.length, startIndex, itemsPerPage: resources.length, Resources: resources },
  };
}

export async function getGroup(ctx: ScimCtx, id: string, params: URLSearchParams): Promise<ScimReply> {
  const excluded = (params.get("excludedAttributes") ?? "").split(",").map((a) => a.trim().toLowerCase());
  return reply(ctx, 200, await requireGroup(ctx, id), !excluded.includes("members"));
}

export async function createGroup(ctx: ScimCtx, body: Record<string, unknown>): Promise<ScimReply> {
  const name = parseName(body["displayName"]);
  if (!ctx.exposeRole(name)) throw new ScimError(403, "That group name is reserved");
  const ids = body["members"] === undefined ? [] : parseMemberIds(body["members"]);
  await requireUsers(ctx, ids, new Map());
  let role: Role;
  try {
    role = await ctx.tenant.rbac.createRole(name);
  } catch (e) {
    throw roleExists(e) ?? e;
  }
  for (const userId of ids) await ctx.adapter.assignRole({ userId, roleId: role.id, scope: null, createdAt: ctx.internals.now() });
  await ctx.internals.emit({ type: "scim.group.created", tenantId: ctx.tenantId, roleId: role.id, name, members: ids.length, apiKeyPublicId: ctx.apiKeyPublicId });
  return reply(ctx, 201, await loadMembers(ctx, role));
}

/** PUT: renames and replaces the member set. An omitted `members` means no members. */
export async function replaceGroup(ctx: ScimCtx, id: string, body: Record<string, unknown>, ifMatch: string | null): Promise<ScimReply> {
  const before = await requireGroup(ctx, id);
  checkVersion(ifMatch, before);
  const name = parseName(body["displayName"]);
  const ids = body["members"] === undefined ? [] : parseMemberIds(body["members"]);
  await requireUsers(ctx, ids, new Map());
  const r = await guarded(ctx, before, ifMatch, () => apply(ctx, before, name, new Set(ids)));
  await emitUpdated(ctx, before.role, name, r);
  return reply(ctx, 200, await loadMembers(ctx, (await ctx.adapter.getRoleById(id)) ?? before.role));
}

export async function patchGroup(ctx: ScimCtx, id: string, body: Record<string, unknown>, ifMatch: string | null): Promise<ScimReply> {
  const before = await requireGroup(ctx, id);
  checkVersion(ifMatch, before);
  const ops = parsePatchBody(body);
  const s: GroupState = { name: before.role.name, members: new Set(before.memberIds) };
  await applyGroupOps(ctx, s, ops);
  const r = await guarded(ctx, before, ifMatch, () => apply(ctx, before, s.name, s.members));
  await emitUpdated(ctx, before.role, s.name, r);
  return reply(ctx, 200, await loadMembers(ctx, (await ctx.adapter.getRoleById(id)) ?? before.role));
}

export async function deleteGroup(ctx: ScimCtx, id: string, ifMatch: string | null): Promise<ScimReply> {
  const before = await requireGroup(ctx, id);
  checkVersion(ifMatch, before);
  // By id: the name is mutable and could by now belong to another group.
  await guarded(ctx, before, ifMatch, () => ctx.adapter.deleteRole(before.role.id));
  await ctx.internals.emit({ type: "scim.group.deleted", tenantId: ctx.tenantId, roleId: before.role.id, name: before.role.name, apiKeyPublicId: ctx.apiKeyPublicId });
  return { status: 204 };
}
