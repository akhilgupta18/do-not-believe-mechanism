import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { INTUNE, JAMF } from '../../apps/api/src/services/mdmClients.ts';

type Json = Record<string, unknown>;
/** Microsoft Intune (Graph) and Jamf Pro, as far as DNB asks them; made after Microsoft's and Jamf's published API pages. */
export class FakeMdm {
  devices: Json[] = [];
  macs: Json[] = [];
  secret = 'm'.repeat(40);
  broken = 0;
  pageSize = 2;
  nextLinkOrigin = '';
  asked: { url: string; body: string }[] = [];
  private server!: Server;
  base = '';
  private was = { ...INTUNE };
  private jamfBase = JAMF.base;
  async start() {
    this.server = createServer((q, r) => {
      let body = '';
      q.on('data', (d) => {
        body += d;
      });
      q.on('end', () => {
        const u = new URL(q.url!, this.base);
        this.asked.push({ url: q.url!, body });
        const send = (status: number, j: unknown) => {
          r.statusCode = status;
          r.setHeader('content-type', 'application/json');
          r.end(JSON.stringify(j));
        };
        if (this.broken) return send(this.broken, { error: { code: 'x' } });
        if (u.pathname.endsWith('/token'))
          return new URLSearchParams(body).get('client_secret') === this.secret
            ? send(200, { access_token: 'tok', expires_in: 1199 })
            : send(401, { error: 'invalid_client' });
        if (q.headers.authorization !== 'Bearer tok') return send(401, {});
        if (u.pathname === '/v1.0/deviceManagement/managedDevices') {
          const at = Number(u.searchParams.get('$skiptoken') ?? 0);
          const more = at + this.pageSize < this.devices.length;
          return send(200, {
            value: this.devices.slice(at, at + this.pageSize),
            ...(more
              ? {
                  '@odata.nextLink': `${this.nextLinkOrigin || this.base}/v1.0/deviceManagement/managedDevices?$skiptoken=${at + this.pageSize}`,
                }
              : {}),
          });
        }
        if (u.pathname === '/api/v4/computers-inventory') {
          const n = Number(u.searchParams.get('page-size'));
          const at = Number(u.searchParams.get('page')) * n;
          return send(200, { totalCount: this.macs.length, results: this.macs.slice(at, at + n) });
        }
        return send(404, {});
      });
    });
    await new Promise<void>((r) => this.server.listen(0, '127.0.0.1', r));
    this.base = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
    INTUNE.login = this.base;
    INTUNE.api = this.base;
    JAMF.base = () => this.base;
    return this;
  }
  stop() {
    Object.assign(INTUNE, this.was);
    JAMF.base = this.jamfBase;
    this.server.closeAllConnections();
    this.server.close();
  }
  device(id: string, o: Json = {}) {
    this.devices = [
      ...this.devices.filter((d) => d.id !== id),
      {
        id,
        deviceName: id,
        serialNumber: `SER-${id}`,
        operatingSystem: 'Windows',
        osVersion: '10.0.22631.3155',
        complianceState: 'compliant',
        isEncrypted: true,
        lastSyncDateTime: new Date().toISOString(),
        managementState: 'managed',
        ...o,
      },
    ];
  }
  mac(id: string, o: Json = {}) {
    this.macs = [
      ...this.macs.filter((d) => d.id !== id),
      {
        id,
        udid: `U-${id}`,
        general: {
          name: `mac-${id}`,
          platform: 'Mac',
          remoteManagement: { managed: true },
          lastContact: new Date().toISOString(),
        },
        hardware: { serialNumber: `C02${id}` },
        operatingSystem: { version: '26.2', fileVault2Status: 'ALL_ENCRYPTED' },
        diskEncryption: { bootPartitionEncryptionDetails: { partitionFileVault2State: 'ENCRYPTED' } },
        ...o,
      },
    ];
  }
}
export const MSINTUNE = {
  provider: 'intune',
  region: '11111111-2222-4333-8444-555555555555',
  clientId: '99999999-2222-4333-8444-555555555555',
  secret: 'm'.repeat(40),
};
export const JAMFPRO = {
  provider: 'jamf',
  region: 'https://Acme.jamfcloud.com/',
  clientId: 'abcdef12-3456-7890-abcd-ef1234567890',
  secret: 'm'.repeat(40),
};
