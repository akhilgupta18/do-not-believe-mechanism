import { describe, expect, it } from 'vitest';
import { EventEmitter } from 'node:events';
import { StreamHub } from './streams.ts';

/** Minimal stand-in for a ws WebSocket on the control-plane side. */
class FakeWs extends EventEmitter {
  OPEN = 1; readyState = 1; bufferedAmount = 0; sent: (string | Buffer)[] = [];
  send(d: string | Buffer) { this.sent.push(d); }
  close() { this.readyState = 3; this.emit('close'); }
  terminate() { this.close(); }
}
const frame = (sid: number, text: string) => { const h = Buffer.alloc(4); h.writeUInt32BE(sid); return Buffer.concat([h, Buffer.from(text)]); };

describe('StreamHub', () => {
  it('never loses server-speaks-first bytes that arrive together with "opened"', async () => {
    const hub = new StreamHub();
    const ws = new FakeWs();
    hub.attach('con_1', 'grp', ws as never);
    const opening = hub.open('grp', 'app', 'db', 5432);
    const { sid } = JSON.parse(String(ws.sent[0]));
    // Same network read: "opened" and the first data frame are emitted synchronously, back to back.
    ws.emit('message', Buffer.from(JSON.stringify({ t: 'opened', sid })), false);
    ws.emit('message', frame(sid, 'SSH-2.0-OpenSSH_9.6\r\n'), true);
    const stream = await opening;
    await new Promise((r) => setTimeout(r, 5)); // consumer attaches late (e.g. after an await)
    const got: string[] = [];
    stream.on('data', (d: Buffer) => got.push(d.toString()));
    await new Promise((r) => setTimeout(r, 5));
    expect(got.join('')).toBe('SSH-2.0-OpenSSH_9.6\r\n');
    expect(stream.bytesIn).toBe(21);
  });

  it('reports a close that happened before the consumer listened', async () => {
    const hub = new StreamHub();
    const ws = new FakeWs();
    hub.attach('con_1', 'grp', ws as never);
    const opening = hub.open('grp', 'app', 'h', 1);
    const { sid } = JSON.parse(String(ws.sent[0]));
    ws.emit('message', Buffer.from(JSON.stringify({ t: 'opened', sid })), false);
    ws.emit('message', Buffer.from(JSON.stringify({ t: 'close', sid })), false);
    const stream = await opening;
    const reason = await new Promise((r) => stream.on('close', r));
    expect(reason).toBe('closed by connector');
  });

  it('rejects opens when no connector of the group is connected, and fails pending opens on disconnect', async () => {
    const hub = new StreamHub();
    await expect(hub.open('grp', 'a', 'h', 1)).rejects.toThrow(/no connector/);
    const ws = new FakeWs();
    hub.attach('con_1', 'grp', ws as never);
    const p = hub.open('grp', 'a', 'h', 1);
    ws.close();
    await expect(p).rejects.toThrow(/disconnected/);
  });

  it('closes a stream the connector opens after the broker gave up waiting', () => {
    const hub = new StreamHub();
    const ws = new FakeWs();
    hub.attach('con_1', 'grp', ws as never);
    ws.emit('message', Buffer.from(JSON.stringify({ t: 'opened', sid: 4242 })), false); // no pending open: too late
    expect(ws.sent.map(String)).toContain(JSON.stringify({ t: 'close', sid: 4242 }));
  });
});
