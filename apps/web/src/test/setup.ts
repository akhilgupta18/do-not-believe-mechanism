import '@testing-library/jest-dom/vitest';
import { afterEach } from 'vitest';
import { cleanup } from '@testing-library/react';

afterEach(() => { cleanup(); document.cookie = 'dnb_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/'; });

// jsdom lacks matchMedia / scrollIntoView.
if (!window.matchMedia) {
  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    value: (query: string) => ({ matches: false, media: query, onchange: null, addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {}, dispatchEvent: () => false }),
  });
}
if (!Element.prototype.scrollIntoView) Element.prototype.scrollIntoView = () => {};
