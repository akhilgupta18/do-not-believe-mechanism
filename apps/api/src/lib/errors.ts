import { ERROR_CODES, type ErrorCode } from '@zt/shared';

/** Errors thrown anywhere in the API are rendered as the standard error envelope. */
export class AppError extends Error {
  constructor(public code: ErrorCode, message: string, public details?: unknown, public status: number = ERROR_CODES[code] ?? 500) {
    super(message);
  }
}
export const notFound = (what = 'Resource') => new AppError('NOT_FOUND', `${what} not found.`);
export const forbidden = (msg = 'You do not have permission to perform this action.') => new AppError('FORBIDDEN', msg);
