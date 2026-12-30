import { useEffect } from 'react';

const QUESTION = 'Leave this page? What you entered here is not saved.';

/** Ask before a link, the Back button, a reload or closing the tab throws away what was typed. Going on after saving is not a link, so it never asks. */
export function useUnsavedWarning(dirty: boolean) {
  useEffect(() => {
    if (!dirty) return;
    const onLeave = (e: BeforeUnloadEvent) => {
      e.preventDefault();
    };
    const onClick = (e: MouseEvent) => {
      const a = (e.target as Element | null)?.closest?.('a[href]');
      if (
        !a ||
        e.defaultPrevented ||
        e.button !== 0 ||
        e.ctrlKey ||
        e.metaKey ||
        e.shiftKey ||
        a.getAttribute('target') === '_blank' ||
        a.getAttribute('href')!.startsWith('#')
      )
        return;
      if (!window.confirm(QUESTION)) {
        e.preventDefault();
        e.stopPropagation();
      }
    };
    // Back and Forward have already happened when we hear of them: "stay" goes the same way back. In the capture phase, so that the
    // router doesn't show the other page meanwhile. The router numbers the pages (state.idx).
    const index = () => (window.history.state as { idx?: number } | null)?.idx ?? 0;
    const here = index();
    let returning = false;
    const onPop = (e: PopStateEvent) => {
      if (returning) {
        returning = false;
        e.stopImmediatePropagation();
        return;
      }
      const moved = index() - here;
      if (!moved || window.confirm(QUESTION)) return;
      e.stopImmediatePropagation();
      returning = true;
      window.history.go(-moved);
    };
    window.addEventListener('beforeunload', onLeave);
    window.addEventListener('popstate', onPop, true);
    document.addEventListener('click', onClick, true);
    return () => {
      window.removeEventListener('beforeunload', onLeave);
      window.removeEventListener('popstate', onPop, true);
      document.removeEventListener('click', onClick, true);
    };
  }, [dirty]);
}
