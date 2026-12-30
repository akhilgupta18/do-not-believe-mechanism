import { afterEach, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { useUnsavedWarning } from './unsaved';

afterEach(() => vi.unstubAllGlobals());
function Form() {
  useUnsavedWarning(true);
  return <p>form</p>;
}

it('the Back button asks: "stay" keeps the page and its address, "leave" goes back', async () => {
  window.history.replaceState({ idx: 0 }, '', '/list');
  window.history.pushState({ idx: 1 }, '', '/form');
  render(
    <BrowserRouter>
      <Routes>
        <Route path="/form" element={<Form />} />
        <Route path="*" element={<p>list</p>} />
      </Routes>
    </BrowserRouter>,
  );
  const ask = vi.fn(() => false);
  vi.stubGlobal('confirm', ask);
  window.history.back();
  await waitFor(() => expect(ask).toHaveBeenCalledTimes(1));
  await waitFor(() => expect(window.location.pathname).toBe('/form'));
  await new Promise((r) => {
    setTimeout(r, 50);
  });
  expect(screen.getByText('form')).toBeInTheDocument();
  ask.mockReturnValue(true);
  window.history.back();
  expect(await screen.findByText('list')).toBeInTheDocument();
  expect(ask).toHaveBeenCalledTimes(2);
});
