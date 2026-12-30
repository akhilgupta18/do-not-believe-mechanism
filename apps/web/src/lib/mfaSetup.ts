/**
 * One-time MFA setup links look like /portal/security#mfa-setup=<token>. The token is in the fragment
 * (never sent to servers or logs). It is captured at page load, before any sign-in redirect can drop the
 * fragment, kept for this tab only, and removed from the address bar.
 */
const KEY = 'dnb_mfa_setup';
export const EVENT = 'dnb-mfa-setup';
const ONE_TIME = /^\/(accept-invite|reset-password|guest|portal\/device\/claim)$/;

export function captureMfaSetupToken() {
  const m = /^#mfa-setup=([A-Za-z0-9_-]{10,200})$/.exec(window.location.hash);
  if (!m) return;
  try {
    sessionStorage.setItem(KEY, m[1]!);
  } catch {
    /* storage blocked: the link must then be opened while signed in */ (
      window as { __dnbMfaSetup?: string }
    ).__dnbMfaSetup = m[1];
  }
  history.replaceState(null, '', window.location.pathname + window.location.search);
  window.dispatchEvent(new Event(EVENT));
}
/** Also when the link is pasted into a tab that is already open (only the fragment changes, no reload). */
export function watchMfaSetupLinks() {
  captureMfaSetupToken();
  captureClaimToken();
  window.addEventListener('hashchange', captureMfaSetupToken);
  // The other one-time links are read when their page loads. Pasted into a tab that shows that page, only the fragment changes.
  window.addEventListener('hashchange', () => {
    if (ONE_TIME.test(window.location.pathname) && /^#(token=|dnbcl_)/.test(window.location.hash))
      window.location.reload();
  });
}

/**
 * Device claim links (/portal/device/claim#dnbcl_…) work the same way: captured before a sign-in
 * redirect can drop the fragment, so "open the link, sign in, done" works in a signed-out browser.
 */
const CLAIM_KEY = 'dnb_device_claim';
/** A device claim code in a link's fragment: `#dnbcl_…`. */
export const CLAIM_TOKEN = /^#(dnbcl_[A-Za-z0-9_-]{10,200})$/;

export function captureClaimToken() {
  if (window.location.pathname !== '/portal/device/claim') return;
  const m = CLAIM_TOKEN.exec(window.location.hash);
  if (!m) return;
  try {
    sessionStorage.setItem(CLAIM_KEY, m[1]!);
  } catch {
    (window as { __dnbClaim?: string }).__dnbClaim = m[1];
  }
  history.replaceState(null, '', window.location.pathname);
}
export function takeClaimToken(): string | null {
  let t: string | null = null;
  try {
    t = sessionStorage.getItem(CLAIM_KEY);
    sessionStorage.removeItem(CLAIM_KEY);
  } catch {
    /* storage blocked */
  }
  t ??= (window as { __dnbClaim?: string }).__dnbClaim ?? null;
  delete (window as { __dnbClaim?: string }).__dnbClaim;
  return t;
}
export function readMfaSetupToken(): string | null {
  try {
    return sessionStorage.getItem(KEY) ?? (window as { __dnbMfaSetup?: string }).__dnbMfaSetup ?? null;
  } catch {
    return (window as { __dnbMfaSetup?: string }).__dnbMfaSetup ?? null;
  }
}
export function clearMfaSetupToken() {
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    /* ignore */
  }
  delete (window as { __dnbMfaSetup?: string }).__dnbMfaSetup;
}
