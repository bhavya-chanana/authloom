export type AuthloomErrorCode =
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
  | "TENANT_NOT_FOUND"
  | "TENANT_EXISTS"
  | "MFA_REQUIRED"
  | "INVALID_MFA_CODE"
  | "MFA_NOT_ENABLED"
  | "PASSKEY_ERROR"
  | "INVALID_CLIENT"
  | "INVALID_GRANT"
  | "INVALID_REQUEST"
  | "INVALID_SCOPE"
  | "UNAUTHORIZED_CLIENT"
  | "CONSENT_REQUIRED"
  | "LOGIN_REQUIRED"
  | "INVALID_API_KEY"
  | "INSUFFICIENT_SCOPE"
  | "SIGNUP_NOT_ALLOWED"
  | "DOMAIN_TAKEN"
  | "DOMAIN_NOT_FOUND"
  | "INVITATION_EXISTS"
  | "INVITATION_NOT_FOUND"
  | "CONFIG_ERROR";

/** HTTP status that framework adapters should use for each code. */
export const errorStatus: Record<AuthloomErrorCode, number> = {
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
  TENANT_NOT_FOUND: 404,
  TENANT_EXISTS: 409,
  MFA_REQUIRED: 401,
  INVALID_MFA_CODE: 401,
  MFA_NOT_ENABLED: 400,
  PASSKEY_ERROR: 400,
  INVALID_CLIENT: 401,
  INVALID_GRANT: 400,
  INVALID_REQUEST: 400,
  INVALID_SCOPE: 400,
  UNAUTHORIZED_CLIENT: 400,
  CONSENT_REQUIRED: 400,
  LOGIN_REQUIRED: 400,
  INVALID_API_KEY: 401,
  INSUFFICIENT_SCOPE: 403,
  SIGNUP_NOT_ALLOWED: 403,
  DOMAIN_TAKEN: 409,
  DOMAIN_NOT_FOUND: 404,
  INVITATION_EXISTS: 409,
  INVITATION_NOT_FOUND: 404,
  CONFIG_ERROR: 500,
};

export class AuthloomError extends Error {
  readonly status: number;
  constructor(
    readonly code: AuthloomErrorCode,
    message?: string,
    readonly details?: { retryAfterSeconds?: number; [key: string]: unknown },
  ) {
    super(message ?? code);
    this.name = "AuthloomError";
    this.status = errorStatus[code];
  }
}

export function isAuthloomError(err: unknown): err is AuthloomError {
  return err instanceof AuthloomError;
}
