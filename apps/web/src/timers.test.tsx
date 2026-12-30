/** What waits to disappear must not outlive the page it is on. */
import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { CopyButton } from './components/ui/CopyButton';
import { ToastProvider, useToast } from './components/ui/Toast';

const Say = () => {
  const { success } = useToast();
  return <button onClick={() => success('Saved')}>say</button>;
};
beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

describe('a message', () => {
  it('disappears by itself after five seconds', () => {
    render(
      <ToastProvider>
        <Say />
      </ToastProvider>,
    );
    fireEvent.click(screen.getByText('say'));
    expect(screen.getByText('Saved')).toBeInTheDocument();
    act(() => {
      vi.advanceTimersByTime(5000);
    });
    expect(screen.queryByText('Saved')).toBeNull();
  });
  it('leaves nothing running when its page goes first', () => {
    const page = render(
      <ToastProvider>
        <Say />
      </ToastProvider>,
    );
    fireEvent.click(screen.getByText('say'));
    expect(vi.getTimerCount()).toBe(1);
    page.unmount();
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe('the copy button', () => {
  beforeEach(() => {
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: async () => undefined }, configurable: true });
  });
  it('says "Copied" for a moment, and leaves nothing running when its page goes first', async () => {
    const page = render(<CopyButton text="x" />);
    await act(async () => {
      fireEvent.click(screen.getByRole('button'));
    });
    expect(screen.getByText('Copied')).toBeInTheDocument();
    act(() => {
      vi.advanceTimersByTime(1800);
    });
    expect(screen.getByText('Copy')).toBeInTheDocument();
    await act(async () => {
      fireEvent.click(screen.getByRole('button'));
    });
    page.unmount();
    expect(vi.getTimerCount()).toBe(0);
  });
});
