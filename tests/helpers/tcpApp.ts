import type { AddressInfo, Server } from 'node:net';
import { Connector } from '../../apps/connector/src/connector.ts';
import { exchange, serve, type TunnelInfo } from '../../apps/cli/src/client.ts';
import { Client, createHarness, launchTcp, type Harness } from './harness.ts';
import { tempDir } from './tmp.ts';

/** DNB, a real connector and the real dnb client, for apps that are not websites. */
export interface TcpBench {
  h: Harness;
  base: string;
  admin: Client;
  conn: Connector;
  addApp: (o: { alias: string; appType: string; port: number; protocol?: string }) => Promise<string>;
  /** As `dnb connect`, signed in as this person: the local port, and what the client was told. */
  open: (
    appId: string,
    who?: string,
  ) => Promise<{ port: number; info: TunnelInfo; sessionId: string; closed: { code: number; reason: string }[] }>;
  close: () => Promise<void>;
}
export async function tcpBench(overrides: Parameters<typeof createHarness>[0] = {}): Promise<TcpBench> {
  const h = await createHarness(overrides);
  const servers: Server[] = [];
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  const base = `http://127.0.0.1:${(h.app.server.address() as AddressInfo).port}`;
  const admin = new Client(h.app);
  await admin.login('admin');
  const conn = new Connector({
    controlPlaneUrl: base,
    enrollmentToken: h.enrollmentToken,
    stateDir: tempDir('dnbc-'),
    log: () => undefined,
    pollWaitSeconds: 1,
  });
  await conn.start();
  for (let i = 0; i < 100 && !h.app.deps.streams.connected('cg_hq').length; i++)
    await new Promise((r) => setTimeout(r, 50));
  return {
    h,
    base,
    admin,
    conn,
    async addApp(o) {
      const r = await admin.post('/api/apps', {
        name: `App ${o.alias}`,
        appType: o.appType,
        internalHost: '127.0.0.1',
        internalPort: o.port,
        publicAlias: o.alias,
        sensitivity: 'low',
        connectorGroupId: 'cg_hq',
        ...(o.protocol ? { protocol: o.protocol } : {}),
      });
      if (r.status !== 201) throw new Error(`app: ${r.status} ${r.text}`);
      await admin.post(`/api/apps/${r.body.id}/publish`);
      await admin.post('/api/policies', {
        name: `Engineering to ${o.alias}`,
        effect: 'allow',
        subjects: { groups: ['grp_engineering'] },
        targets: { applications: [r.body.id] },
        conditions: { minAuthStrength: 'mfa', device: 'registered' },
      });
      await conn.heartbeat();
      return r.body.id as string;
    },
    async open(appId, who = 'alice') {
      const c = new Client(h.app);
      await c.login(who);
      await c.post(`/api/portal/devices/dev_${who}_mbp/use-demo`);
      const l = await launchTcp(c, appId);
      if (l.status !== 201) throw new Error(`access: ${l.status} ${JSON.stringify(l.body)}`);
      const info = await exchange(base, l.code, l.verifier);
      const closed: { code: number; reason: string }[] = [];
      const srv = await serve({
        url: base,
        token: info.token,
        localPort: 0,
        onClosed: (i) => closed.push(i),
        halfOpenMs: 1000,
      });
      servers.push(srv);
      return { port: (srv.address() as AddressInfo).port, info, sessionId: l.sessionId, closed };
    },
    async close() {
      conn.stop();
      for (const s of servers) s.close();
      await h.close();
    },
  };
}
