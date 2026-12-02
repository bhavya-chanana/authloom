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
  body: { error: { code: string; message: string } };
}

/** AuthloomError -> its status (+ Retry-After for RATE_LIMITED); HttpError as-is; anything else is a leak-free 500. */
export function errorResponse(err: unknown): ErrorResponse {
  if (isAuthloomError(err)) {
    const headers: Record<string, string> = {};
    const ra = err.details?.retryAfterSeconds;
    if (err.code === "RATE_LIMITED" && typeof ra === "number") headers["Retry-After"] = String(Math.ceil(ra));
    if (err.code === "INVALID_API_KEY") headers["WWW-Authenticate"] = BEARER_CHALLENGE;
    if (err.code === "INSUFFICIENT_SCOPE") headers["WWW-Authenticate"] = `${BEARER_CHALLENGE}, error="insufficient_scope"`;
    return { status: errorStatus[err.code], headers, body: { error: { code: err.code, message: err.message } } };
  }
  if (err instanceof HttpError) {
    return { status: err.status, headers: { ...err.headers }, body: { error: { code: err.code, message: err.message } } };
  }
  return { status: 500, headers: {}, body: { error: { code: "INTERNAL", message: "Internal server error" } } };
}
