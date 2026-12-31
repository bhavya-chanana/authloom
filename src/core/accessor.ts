/** How sibling entry points (authloom/oauth, /provider, /scim, /express, /next) reach the internals. No runtime imports beyond errors, so it adds nothing to their bundles. */
import { AuthloomError } from "../errors.js";
import type { AuthloomInternals } from "./context.js";

const INTERNALS = Symbol.for("authloom.internals");

/** Attaches the internals as a non-enumerable symbol property. */
export function attachInternals<T extends object>(api: T, internals: AuthloomInternals): T {
  Object.defineProperty(api, INTERNALS, { value: internals, enumerable: false, configurable: false, writable: false });
  return api;
}

export function findInternals(api: object | null | undefined): AuthloomInternals | undefined {
  return (api as Record<symbol, AuthloomInternals | undefined> | null | undefined)?.[INTERNALS];
}

/** Internal access for modules that need the adapter (OAuth). Throws CONFIG_ERROR for objects not made by createAuthloom. */
export function getInternals(api: object): AuthloomInternals {
  const i = findInternals(api);
  if (!i) throw new AuthloomError("CONFIG_ERROR", "Expected an instance created by createAuthloom()");
  return i;
}
