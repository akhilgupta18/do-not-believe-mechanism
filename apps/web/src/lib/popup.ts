/**
 * Browsers only allow pop-ups during the click itself, not after awaited requests. Open a blank window
 * synchronously, then point it at the URL once known (or close it on failure). `null` means the browser
 * blocked it: show a plain link instead.
 */
/** A link from the server or a provider, checked before the browser goes there: http or https only, never javascript: or data:. */
export function webAddress(url: string): string {
  const u = new URL(url, window.location.origin);
  if (u.protocol !== 'https:' && u.protocol !== 'http:')
    throw new Error('The server returned a link that is not a web address.');
  return u.toString();
}

export function openPendingWindow(): { go: (url: string) => boolean; cancel: () => void } {
  const w = window.open('about:blank', '_blank');
  if (w) w.opener = null; // same effect as noopener, while keeping a handle to navigate it
  return {
    go: (url) => {
      // The blank window shares this page's origin: a javascript: link would run as the console.
      const href = webAddress(url);
      if (!w || w.closed) return false;
      w.location.href = href;
      return true;
    },
    cancel: () => {
      try {
        w?.close();
      } catch {
        /* ignore */
      }
    },
  };
}
