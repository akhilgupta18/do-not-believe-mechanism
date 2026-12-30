import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { CROWDSTRIKE_CLOUDS, DEFENDER } from '../../apps/api/src/services/edrClients.ts';

type Json = Record<string, unknown>;
/** CrowdStrike Falcon and Microsoft Defender, as far as DNB asks them; made after gofalcon's models and Microsoft's API pages. */
export class FakeEdr {
  alerts: Json[] = [];
  hosts: Json[] = [];
  machines: Json[] = [];
  msAlerts: Json[] = [];
  secret = 's'.repeat(40);
  /** Answer everything with this status. */ broken = 0;
  asked: { method: string; url: string; body: string; auth?: string }[] = [];
  pageSize = 2;
  nextLinkOrigin = '';
  private server!: Server;
  base = '';
  private was = { eu: CROWDSTRIKE_CLOUDS['eu-1']!, ...DEFENDER };
  async start() {
    this.server = createServer((q, r) => {
      let body = '';
      q.on('data', (d) => {
        body += d;
      });
      q.on('end', () => {
        const u = new URL(q.url!, this.base);
        this.asked.push({ method: q.method!, url: q.url!, body, auth: q.headers.authorization });
        const send = (status: number, j: unknown) => {
          r.statusCode = status;
          r.setHeader('content-type', 'application/json');
          r.end(typeof j === 'string' ? j : JSON.stringify(j));
        };
        if (this.broken)
          return send(
            this.broken,
            this.broken === 200 ? '<html>maintenance</html>' : { errors: [{ code: this.broken, message: 'no' }] },
          );
        if (u.pathname.endsWith('/token')) {
          const f = new URLSearchParams(body);
          return f.get('client_secret') === this.secret
            ? send(u.pathname === '/oauth2/token' ? 201 : 200, { access_token: 'tok', expires_in: 1799 })
            : send(u.pathname === '/oauth2/token' ? 403 : 401, { error: 'invalid_client' });
        }
        if (q.headers.authorization !== 'Bearer tok') return send(401, {});
        const page = <T>(all: T[], at: number, n: number) => all.slice(at, at + n);
        if (u.pathname === '/alerts/queries/alerts/v2') {
          const since = /^updated_timestamp:>='(.+)'$/.exec(u.searchParams.get('filter')!)![1]!;
          const ids = this.alerts
            .filter((a) => String(a.updated_timestamp) >= since)
            .sort((a, b) => (String(a.updated_timestamp) < String(b.updated_timestamp) ? -1 : 1))
            .map((a) => a.composite_id);
          return send(200, {
            resources: page(ids, Number(u.searchParams.get('offset')), Number(u.searchParams.get('limit'))),
          });
        }
        if (u.pathname === '/alerts/entities/alerts/v2') {
          const { composite_ids } = JSON.parse(body) as { composite_ids: string[] };
          return send(200, { resources: this.alerts.filter((a) => composite_ids.includes(a.composite_id as string)) });
        }
        if (u.pathname === '/devices/combined/devices/v1') {
          const at = Number(u.searchParams.get('offset') ?? 0);
          const next = at + this.pageSize < this.hosts.length ? String(at + this.pageSize) : '';
          return send(200, {
            meta: { pagination: { next, total: this.hosts.length } },
            resources: page(this.hosts, at, this.pageSize),
          });
        }
        if (u.pathname === '/api/alerts') {
          const since = u.searchParams.get('$filter')!.replace('lastUpdateTime ge ', '');
          return send(200, { value: this.msAlerts.filter((a) => String(a.lastUpdateTime) >= since) });
        }
        if (u.pathname === '/api/machines') {
          if (!this.machines.length) return send(404, {});
          const at = Number(u.searchParams.get('$skip') ?? 0);
          return send(200, {
            value: page(this.machines, at, this.pageSize),
            ...(at + this.pageSize < this.machines.length
              ? { '@odata.nextLink': `${this.nextLinkOrigin || this.base}/api/machines?$skip=${at + this.pageSize}` }
              : {}),
          });
        }
        return send(404, {});
      });
    });
    await new Promise<void>((r) => this.server.listen(0, '127.0.0.1', r));
    this.base = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
    CROWDSTRIKE_CLOUDS['eu-1'] = this.base;
    DEFENDER.login = this.base;
    DEFENDER.api = this.base;
    return this;
  }
  stop() {
    CROWDSTRIKE_CLOUDS['eu-1'] = this.was.eu;
    DEFENDER.login = this.was.login;
    DEFENDER.api = this.was.api;
    this.server.closeAllConnections();
    this.server.close();
  }
  alert(id: string, host: string, o: Json = {}): Json {
    const a = {
      composite_id: id,
      display_name: 'Credential dumping',
      severity: 70,
      severity_name: 'High',
      status: 'new',
      created_timestamp: new Date().toISOString(),
      updated_timestamp: new Date().toISOString(),
      agent_id: host,
      device: { device_id: host, hostname: 'ALICE-MBP' },
      ...o,
    };
    this.alerts = [...this.alerts.filter((x) => x.composite_id !== id), a];
    return a;
  }
  host(id: string, o: Json = {}): Json {
    const x = {
      device_id: id,
      hostname: id,
      serial_number: '',
      platform_name: 'Mac',
      last_seen: new Date().toISOString(),
      status: 'normal',
      reduced_functionality_mode: 'no',
      ...o,
    };
    this.hosts = [...this.hosts.filter((y) => y.device_id !== id), x];
    return x;
  }
}
export const FALCON = { provider: 'crowdstrike', region: 'eu-1', clientId: 'a'.repeat(32), secret: 's'.repeat(40) };
export const MSDEF = {
  provider: 'defender',
  region: '11111111-2222-4333-8444-555555555555',
  clientId: '99999999-2222-4333-8444-555555555555',
  secret: 's'.repeat(40),
};
