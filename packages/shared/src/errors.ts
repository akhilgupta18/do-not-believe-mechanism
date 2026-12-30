/** Stable machine-readable error codes. Never remove a code; clients depend on them. */
export const ERROR_CODES = {
  VALIDATION_FAILED: 400,
  CSRF_FAILED: 403,
  UNAUTHENTICATED: 401,
  INVALID_CREDENTIALS: 401,
  MFA_REQUIRED: 401,
  REAUTH_REQUIRED: 403,
  /** This app wants a passkey each time it is opened: details.options has the challenge. */
  PASSKEY_REQUIRED: 403,
  FORBIDDEN: 403,
  NOT_FOUND: 404,
  CONFLICT: 409,
  /** Stored, not made: a second administrator has to approve it. */
  APPROVAL_REQUIRED: 409,
  RATE_LIMITED: 429,
  QUOTA_EXCEEDED: 403,
  ORGANIZATION_REQUIRED: 400,
  TENANT_SUSPENDED: 403,
  ACCESS_DENIED: 403,
  DEVICE_POSTURE_FAILED: 403,
  CONNECTOR_UNAVAILABLE: 503,
  UPSTREAM_ERROR: 502,
  INTERNAL: 500,
  NOT_SUPPORTED: 501,
} as const;
export type ErrorCode = keyof typeof ERROR_CODES;

export interface ApiErrorBody {
  error: { code: ErrorCode | string; message: string; details?: unknown; requestId?: string };
}
