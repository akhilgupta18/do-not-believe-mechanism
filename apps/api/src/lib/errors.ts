import { ERROR_CODES, type ErrorCode } from '@dnb/shared';

/** Errors thrown anywhere in the API are rendered as the standard error envelope. */
export class AppError extends Error {
  code: ErrorCode;
  details?: unknown;
  status: number;
  constructor(code: ErrorCode, message: string, details?: unknown, status: number = ERROR_CODES[code] ?? 500) {
    super(message);
    this.code = code;
    this.details = details;
    this.status = status;
  }
  /** Fastify-compatible status (used by encapsulated error handlers, e.g. SCIM). */
  get statusCode() {
    return this.status;
  }
}
export const notFound = (what = 'Resource') => new AppError('NOT_FOUND', `${what} not found.`);
export const forbidden = (msg = 'You do not have permission to perform this action.') => new AppError('FORBIDDEN', msg);
