// Shared domain types and constants used by the API, web console and connector.
export * from './types.ts';
export * from './errors.ts';

/** Microsoft Entra ID names a person differently for every client ID (its `sub` is "pairwise"): with another client ID nobody is recognised. */
export const subjectsPerClient = (issuer: string): boolean => {
  try {
    return /^(login\.microsoftonline\.(com|us)|login\.partner\.microsoftonline\.cn|sts\.windows\.net)$/i.test(
      new URL(issuer).hostname,
    );
  } catch {
    return false;
  }
};
