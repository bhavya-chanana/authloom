import { HttpError } from "./errors.js";

/**
 * Origin check for state-changing requests. Requests WITHOUT an Origin header pass (non-browser clients);
 * browsers always send one on cross-site POSTs.
 */
export function checkOrigin(args: { method: string; origin: string | null; ownOrigin: string; allowed: ReadonlySet<string> }): void {
  const m = args.method.toUpperCase();
  if (m === "GET" || m === "HEAD" || m === "OPTIONS") return;
  if (args.origin === null) return;
  if (args.origin === args.ownOrigin || args.allowed.has(args.origin)) return;
  throw new HttpError(403, "FORBIDDEN", "Cross-origin request rejected");
}
