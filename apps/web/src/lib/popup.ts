/**
 * Browsers only allow pop-ups during the click itself, not after awaited requests. Open a blank window
 * synchronously, then point it at the URL once known (or close it on failure). `null` means the browser
 * blocked it: show a plain link instead.
 */
export function openPendingWindow(): { go: (url: string) => boolean; cancel: () => void } {
  const w = window.open('about:blank', '_blank');
  if (w) w.opener = null; // same effect as noopener, while keeping a handle to navigate it
  return {
    go: (url) => { if (!w || w.closed) return false; w.location.href = new URL(url, window.location.origin).toString(); return true; },
    cancel: () => { try { w?.close(); } catch { /* ignore */ } },
  };
}
