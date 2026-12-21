import { errorStatus, isAuthloomError } from "../errors.js";

export const BEARER_CHALLENGE = 'Bearer realm="authloom"';

/** An HTTP-level failure raised by the adapters themselves (bad input, CSRF, step-up...). */
export class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly headers: Record<string, string> = {},
  ) {
    super(message);
  }
}

export interface ErrorResponse {
  status: number;
  headers: Record<string, string>;
  /** `connectionId` is only set for SSO_REQUIRED: where the login page should send the user. */
  body: { error: { code: string; message: string; connectionId?: string } };
}

/** AuthloomError -> its status (5xx ones become the generic 500) (+ Retry-After for RATE_LIMITED); HttpError as-is; anything else is a leak-free 500. */
export function errorResponse(err: unknown): ErrorResponse {
  // CONFIG_ERROR (the only 5xx code) can carry key or config details: clients get the generic 500.
  if (isAuthloomError(err) && errorStatus[err.code] < 500) {
    const headers: Record<string, string> = {};
    const ra = err.details?.retryAfterSeconds;
    if (err.code === "RATE_LIMITED" && typeof ra === "number") headers["Retry-After"] = String(Math.ceil(ra));
    if (err.code === "INVALID_API_KEY") headers["WWW-Authenticate"] = BEARER_CHALLENGE;
    if (err.code === "INSUFFICIENT_SCOPE") headers["WWW-Authenticate"] = `${BEARER_CHALLENGE}, error="insufficient_scope"`;
    const connectionId = err.code === "SSO_REQUIRED" ? err.details?.connectionId : undefined;
    return {
      status: errorStatus[err.code],
      headers,
      body: { error: { code: err.code, message: err.message, ...(typeof connectionId === "string" ? { connectionId } : {}) } },
    };
  }
  if (err instanceof HttpError) {
    return { status: err.status, headers: { ...err.headers }, body: { error: { code: err.code, message: err.message } } };
  }
  return { status: 500, headers: {}, body: { error: { code: "INTERNAL", message: "Internal server error" } } };
}
