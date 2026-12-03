/**
 * If-Match enforcement that holds under concurrency.
 *
 * Reading a resource, comparing its ETag and then writing leaves a window in which two requests carrying the same
 * If-Match both pass the check. To close it, a request that names a version first claims that version: it inserts a
 * short-lived verification-token row whose token hash is derived from (tenant, resource, id, version). The token hash
 * is unique in every adapter, so only one request can hold a given version at a time; the loser answers 412. The
 * holder then re-reads the resource and checks the version again before writing, so a request that claims a version
 * only after the previous holder committed (and released) still sees the newer version and answers 412.
 *
 * The claim is released when the write finishes. A claim left behind by a crashed process expires after
 * CLAIM_TTL_SECONDS and is taken over by the next request.
 */
import { AdapterConflictError } from "../adapter.js";
import type { VerificationToken } from "../types.js";
import type { ScimCtx } from "./ctx.js";
import { ScimError } from "./util.js";

const CLAIM_TTL_SECONDS = 30;

export const staleVersion = (): ScimError => new ScimError(412, "The resource changed since it was read", "invalidVers");

/** True when the header pins a concrete version (absent and "*" match any version and need no claim). */
const pinsVersion = (ifMatch: string | null): ifMatch is string =>
  ifMatch !== null && !ifMatch.split(",").some((t) => t.trim() === "*");

async function claim(ctx: ScimCtx, row: VerificationToken): Promise<boolean> {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      await ctx.adapter.createVerificationToken(row);
      return true;
    } catch (e) {
      if (!(e instanceof AdapterConflictError)) throw e;
      const held = await ctx.adapter.getVerificationToken(row.tokenHash, "scim_version");
      if (held && held.expiresAt > row.createdAt) return false;
      // The holder is gone (expired claim) or released between our insert and our read: take it over.
      if (held) await ctx.adapter.consumeVerificationToken(row.tokenHash, "scim_version");
    }
  }
  return false;
}

/**
 * Runs `write` while holding the version `etag` of resource `kind/id`. `etag` is the version the caller already
 * checked against If-Match; `current` re-reads the resource's version (and throws 404 if it is gone).
 */
export async function underVersion<T>(
  ctx: ScimCtx,
  kind: "User" | "Group",
  id: string,
  ifMatch: string | null,
  etag: string,
  current: () => Promise<string>,
  write: () => Promise<T>,
): Promise<T> {
  if (!pinsVersion(ifMatch)) return write();
  const { internals, tenantId } = ctx;
  const t = internals.now();
  const row: VerificationToken = {
    id: internals.crypto.generateId(t.getTime()),
    tenantId,
    identifier: `scim:${kind}:${id}`,
    type: "scim_version",
    tokenHash: internals.crypto.sha256Hex(`scim-version\0${tenantId}\0${kind}\0${id}\0${etag}`),
    data: null,
    expiresAt: new Date(t.getTime() + CLAIM_TTL_SECONDS * 1000),
    createdAt: t,
  };
  if (!(await claim(ctx, row))) throw staleVersion();
  try {
    if ((await current()) !== etag) throw staleVersion();
    return await write();
  } finally {
    await ctx.adapter.consumeVerificationToken(row.tokenHash, "scim_version");
  }
}
