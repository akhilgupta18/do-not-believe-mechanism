import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook, waitFor } from '@testing-library/react';
import { useApiQuery } from './hooks';
import { json, mockFetch } from '../test/utils';

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('useApiQuery', () => {
  it('never shows the previous resource while a new one loads', async () => {
    let releaseB: () => void = () => undefined;
    const gateB = new Promise<void>((r) => {
      releaseB = r;
    });
    mockFetch([
      { path: '/api/users/A', handler: () => ({ name: 'Alice' }) },
      { path: /^\/api\/users\/B$/, handler: () => ({ name: 'Bob' }) },
    ]);
    const realFetch = globalThis.fetch;
    vi.stubGlobal('fetch', async (u: string, i: RequestInit) => {
      if (String(u).includes('/B')) await gateB;
      return realFetch(u, i);
    });
    const { result, rerender } = renderHook(({ p }) => useApiQuery<{ name: string }>(p), {
      initialProps: { p: '/api/users/A' },
    });
    await waitFor(() => expect(result.current.data?.name).toBe('Alice'));
    rerender({ p: '/api/users/B' });
    await waitFor(() => expect(result.current.loading).toBe(true));
    expect(result.current.data).toBeUndefined(); // not Alice under Bob's URL
    releaseB();
    await waitFor(() => expect(result.current.data?.name).toBe('Bob'));
  });

  it('keeps the current list while only the query changes (no flash on typing a search)', async () => {
    mockFetch([
      { path: '/api/users', handler: (c) => ({ q: new URL(c.url, 'http://x').searchParams.get('q') ?? '' }) },
    ]);
    const { result, rerender } = renderHook(({ q }) => useApiQuery<{ q: string }>('/api/users', { q }), {
      initialProps: { q: 'a' },
    });
    await waitFor(() => expect(result.current.data?.q).toBe('a'));
    rerender({ q: 'ab' });
    expect(result.current.data?.q).toBe('a'); // still shown while 'ab' loads
    await waitFor(() => expect(result.current.data?.q).toBe('ab'));
  });

  it('a failed background poll keeps the last good data and shows no error', async () => {
    let fail = false;
    mockFetch([
      {
        path: '/api/overview',
        handler: () => (fail ? json(503, { error: { code: 'INTERNAL', message: 'blip' } }) : { n: 1 }),
      },
    ]);
    const { result } = renderHook(() => useApiQuery<{ n: number }>('/api/overview', undefined, { pollMs: 30 }));
    await waitFor(() => expect(result.current.data?.n).toBe(1));
    fail = true;
    await act(async () => {
      await new Promise((r) => setTimeout(r, 120));
    }); // several failed polls
    expect(result.current.error).toBeNull();
    expect(result.current.data?.n).toBe(1);
    // A foreground load (e.g. first load or explicit retry without data) still reports errors.
    const first = renderHook(() => useApiQuery<{ n: number }>('/api/overview'));
    await waitFor(() => expect(first.result.current.error).toBeTruthy());
  });
});
