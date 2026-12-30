/** A refused WebSocket handshake must not leave a connection behind: nobody needs to sign in to try one. */
import type { FastifyInstance } from 'fastify';
import { connect, type AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { buildApp } from '../../apps/api/src/app.ts';
import { loadConfig } from '../../apps/api/src/config.ts';
import { migrate } from '../../apps/api/src/db/index.ts';
import { testDb } from '../helpers/harness.ts';

let app: FastifyInstance;
let port: number;
let drop: () => Promise<void>;
beforeAll(async () => {
  const t = await testDb();
  drop = t.drop;
  await migrate(t.db);
  app = await buildApp({ ...loadConfig(), part: 'api', internalUrl: 'http://127.0.0.1:1' }, t.db, { jobs: false });
  await app.listen({ port: 0, host: '127.0.0.1' });
  port = (app.server.address() as AddressInfo).port;
});
afterAll(async () => {
  await app.close();
  await drop();
});
const open = () => new Promise<number>((done) => app.server.getConnections((_e, n) => done(n)));

/** Sends a handshake, keeps its own side open, and says how the answer begins and whether the server hung up. */
const handshake = (path: string) =>
  new Promise<string>((done) => {
    const s = connect({ port, host: '127.0.0.1', allowHalfOpen: true });
    let said = '';
    s.on('data', (d) => (said += d));
    s.on('error', () => undefined);
    s.on('end', () => {
      s.destroy();
      done(said.split('\r\n')[0]!);
    });
    s.write(
      `GET ${path} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n`,
    );
  });

describe('a refused handshake', () => {
  it.each([
    ['/connector/v1/stream', 421],
    ['/internal/v1/stream', 401],
    ['/nothing', 404],
  ])('%s: answered with %i, and the connection is closed', async (path, status) => {
    expect(await handshake(path)).toContain(` ${status} `);
    await expect.poll(open).toBe(0);
  });
  it('many of them leave nothing behind', async () => {
    await Promise.all(Array.from({ length: 50 }, () => handshake('/connector/v1/stream')));
    await expect.poll(open).toBe(0);
  });
  it('one that is accepted stays open', async () => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/api/users`);
    await new Promise((done) => ws.once('open', done));
    expect(await open()).toBe(1);
    ws.terminate();
    await expect.poll(open).toBe(0);
  });
});
