import {
  browserSupportsWebAuthn,
  startAuthentication,
  startRegistration,
  WebAuthnError,
} from '@simplewebauthn/browser';
import { ApiError, http } from './api';

export const passkeysSupported = () => typeof window !== 'undefined' && browserSupportsWebAuthn();

/** Turn browser WebAuthn errors into plain language (user cancelled, no authenticator, ...). */
export function passkeyErrorMessage(e: unknown): string | null {
  // The library passes some errors through: then its code says only that, and the browser's own name counts.
  const own = (e as { name?: string })?.name;
  const name = e instanceof WebAuthnError && e.code !== 'ERROR_PASSTHROUGH_SEE_CAUSE_PROPERTY' ? e.code : own;
  if (name === 'ERROR_CEREMONY_ABORTED' || name === 'NotAllowedError')
    return 'The passkey prompt was cancelled or timed out.';
  if (name === 'ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED' || name === 'InvalidStateError')
    return 'This device already has a passkey for your account.';
  if (name === 'NotSupportedError') return 'This browser or device does not support passkeys.';
  return null;
}

/** Sign in (or step up) with a discoverable passkey. Returns once the server issued the session. */
export async function signInWithPasskey(): Promise<void> {
  const optionsJSON = await http.post<Parameters<typeof startAuthentication>[0]['optionsJSON']>(
    '/api/auth/passkeys/login/options',
  );
  const response = await startAuthentication({ optionsJSON });
  await http.post('/api/auth/passkeys/login/verify', { response });
}

/** Create a passkey for the signed-in user. */
export async function addPasskey(name: string): Promise<{ id: string; name: string }> {
  const optionsJSON = await http.post<Parameters<typeof startRegistration>[0]['optionsJSON']>(
    '/api/auth/passkeys/register/options',
  );
  const response = await startRegistration({ optionsJSON });
  return http.post('/api/auth/passkeys/register/verify', { response, name });
}

type AuthOptions = Parameters<typeof startAuthentication>[0]['optionsJSON'];
/** Some apps ask for a passkey each time they are opened: signs the server's question. Null: this error is about something else. */
export async function answerPasskeyQuestion(e: unknown): Promise<unknown | null> {
  const options =
    e instanceof ApiError && e.code === 'PASSKEY_REQUIRED'
      ? (e.details as { options?: AuthOptions } | undefined)?.options
      : undefined;
  return options ? startAuthentication({ optionsJSON: options }) : null;
}
