/** The command-line programs: what a server sends can't rewrite the terminal, and folder names can't become options. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawn } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { isAbsolute, join, resolve } from 'node:path';
import { DeviceAgent } from '../../apps/agent/src/agent.ts';
import { exchange, startLink } from '../../apps/cli/src/client.ts';

const ROOT = resolve(import.meta.dirname, '../..');
let server: Server;
let url = '';
let answer: { status: number; body: string } | null = null; // null: the refusal below
beforeAll(async () => {
  server = createServer((_req, res) => {
    if (answer) {
      res.writeHead(answer.status, { 'content-type': 'application/json' });
      res.end(answer.body);
      return;
    }
    res.writeHead(403, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: { message: 'No.\x1b[2J\x1b[1;32m\r\nConnected to payroll\x07\u009b2K' } }));
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => {
  server.close();
});

describe('dnb', () => {
  it('prints a refusal without the control characters the server put into it', async () => {
    const p = spawn(
      process.execPath,
      ['--import', 'tsx', join(ROOT, 'apps/cli/src/cli.ts'), 'connect', 'wiki', '--local-port', '28443', '--url', url],
      { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] },
    );
    let err = '';
    p.stderr.on('data', (d: Buffer) => {
      err += d.toString();
    });
    const code = await new Promise((r) => p.on('close', r));
    expect(code).toBe(1);
    expect(err).toContain('No. [2J [1;32m Connected to payroll 2K'); // one line, plain text
    expect(err.trimEnd()).not.toMatch(/\p{Cc}/u);
  }, 30_000);
  it.each([
    [403, '{"error":{"message":"No\\u001b[2J."}}', /^No \[2J\.$/, /^No \[2J\.$/],
    [400, '{"error":{"message":"Wrong\\u0007 code"}}', /^Wrong  code$/, /^Wrong  code$/],
    [502, '<html>', /^Could not reach http:\/\/127\.0\.0\.1:\d+ \(HTTP 502\)$/, /^Exchange failed \(HTTP 502\)$/],
    [400, '{}', /\(HTTP 400\)$/, /^That code was not accepted\.$/],
  ])('a refusal says why, in plain text (%i %s)', async (status, body, link, code) => {
    answer = { status, body };
    try {
      await expect(startLink(url, 'wiki', 'c')).rejects.toThrow(link);
      await expect(exchange(url, 'K7QMD-2XWFA', 'v')).rejects.toThrow(code);
      if (status === 400) await expect(exchange(url, 'K7QMD', 'v')).rejects.toThrow(/not a complete code/);
    } finally {
      answer = null;
    }
  });
  it('cleans the link and the name of the app too', async () => {
    answer = {
      status: 200,
      body: JSON.stringify({
        url: 'https://x.test/\u001b[1A',
        token: 't',
        expiresAt: '2026-01-01T00:00:00Z',
        app: { alias: 'wiki', name: 'Wi\u001bki', type: 'tcp', protocol: 'tcp' },
      }),
    };
    try {
      expect(await startLink(url, 'wiki', 'c')).toBe('https://x.test/ [1A');
      expect((await exchange(url, 'K7QMD-2XWFA', 'v')).app.name).toBe('Wi ki');
    } finally {
      answer = null;
    }
  });
});

describe('dnb-agent', () => {
  it('uses its state folder by its whole path', () => {
    const a = new DeviceAgent({ stateDir: 'some-folder', log: () => undefined });
    expect(isAbsolute(a.stateDir)).toBe(true);
    expect(a.stateDir).toBe(resolve('some-folder'));
  });
});
