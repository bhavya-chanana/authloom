export type KeywardErrorCode =
  | "INVALID_CREDENTIALS"
  | "EMAIL_TAKEN"
  | "INVALID_EMAIL"
  | "WEAK_PASSWORD"
  | "EMAIL_NOT_VERIFIED"
  | "USER_DISABLED"
  | "USER_NOT_FOUND"
  | "INVALID_TOKEN"
  | "TOKEN_EXPIRED"
  | "TOKEN_REUSED"
  | "RATE_LIMITED"
  | "FORBIDDEN"
  | "ROLE_NOT_FOUND"
  | "ROLE_EXISTS"
  | "OAUTH_ERROR"
  | "ACCOUNT_LINK_DENIED"
  | "CONFIG_ERROR";

/** HTTP status that framework adapters should use for each code. */
export const errorStatus: Record<KeywardErrorCode, number> = {
  INVALID_CREDENTIALS: 401,
  EMAIL_TAKEN: 409,
  INVALID_EMAIL: 400,
  WEAK_PASSWORD: 400,
  EMAIL_NOT_VERIFIED: 403,
  USER_DISABLED: 403,
  USER_NOT_FOUND: 404,
  INVALID_TOKEN: 401,
  TOKEN_EXPIRED: 401,
  TOKEN_REUSED: 401,
  RATE_LIMITED: 429,
  FORBIDDEN: 403,
  ROLE_NOT_FOUND: 404,
  ROLE_EXISTS: 409,
  OAUTH_ERROR: 400,
  ACCOUNT_LINK_DENIED: 409,
  CONFIG_ERROR: 500,
};

export class KeywardError extends Error {
  readonly status: number;
  constructor(
    readonly code: KeywardErrorCode,
    message?: string,
    readonly details?: { retryAfterSeconds?: number; [key: string]: unknown },
  ) {
    super(message ?? code);
    this.name = "KeywardError";
    this.status = errorStatus[code];
  }
}

export function isKeywardError(err: unknown): err is KeywardError {
  return err instanceof KeywardError;
}
