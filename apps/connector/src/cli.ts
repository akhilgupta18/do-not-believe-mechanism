#!/usr/bin/env node
import { existsSync, readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { Connector } from './connector.ts';
import { startDemoTcpService, startDemoUpstreams } from './demo-upstreams.ts';

const { values } = parseArgs({
  options: {
    url: { type: 'string' }, token: { type: 'string' }, 'state-dir': { type: 'string' }, name: { type: 'string' },
    demo: { type: 'boolean', default: false }, help: { type: 'boolean', short: 'h' },
  },
});
if (values.help) {
  console.log(`dnb-connector — outbound-only private app connector

Options (or environment variables):
  --url        DNB_CONTROL_PLANE_URL   Control plane URL (https://...; http only for localhost)
  --token      DNB_ENROLLMENT_TOKEN    One-time enrollment token (first start only)
  --state-dir  DNB_STATE_DIR           Where the connector credential is stored (default ./.data/connector)
  --name       DNB_CONNECTOR_NAME      Display name (default: hostname)
               DNB_ALLOW_INSECURE_CONTROL_PLANE=true  allow http:// to a non-local host (docker compose demo only)
  --demo                              Also start demo private apps on 127.0.0.1:9101-9104 and use .data/demo-enrollment.token`);
  process.exit(0);
}
const url = values.url ?? process.env.DNB_CONTROL_PLANE_URL ?? 'http://localhost:8080';
const stateDir = values['state-dir'] ?? process.env.DNB_STATE_DIR ?? '.data/connector';
let token = values.token ?? process.env.DNB_ENROLLMENT_TOKEN;
if (values.demo) {
  // Wait (up to 60s) for the API to seed demo data and write the enrollment token, unless already enrolled.
  const tokenFile = process.env.DNB_DEMO_TOKEN_FILE ?? '.data/demo-enrollment.token';
  for (let i = 0; !token && !existsSync(`${stateDir}/connector.json`) && !existsSync(tokenFile) && i < 60; i++) await new Promise((r) => setTimeout(r, 1000));
  if (!token && existsSync(tokenFile)) token = readFileSync(tokenFile, 'utf8').trim();
  startDemoUpstreams();
  startDemoTcpService();
  console.log(JSON.stringify({ level: 'info', msg: 'demo private apps listening on 127.0.0.1:9101-9104 (web) and 127.0.0.1:9122 (TCP); reachable only via the connector' }));
}
const allowInsecure = process.env.DNB_ALLOW_INSECURE_CONTROL_PLANE === 'true';
if (allowInsecure && !url.startsWith('https://')) console.warn(JSON.stringify({ level: 'warn', msg: 'DNB_ALLOW_INSECURE_CONTROL_PLANE=true: the connector credential travels over plain http. Local demos only.' }));
// Revoked: exit non-zero so the container/service is visibly failing (it would otherwise idle forever as "running").
const c = new Connector({ controlPlaneUrl: url, enrollmentToken: token, stateDir, allowInsecure, onRevoked: () => process.exit(3), name: values.name ?? process.env.DNB_CONNECTOR_NAME ?? (values.demo ? 'hq-connector-sim' : undefined) });
const start = async () => {
  for (let attempt = 1; ; attempt++) {
    try { await c.start(); return; }
    catch (e) {
      const msg = (e as Error).message;
      if (/Registration failed|No saved credential/.test(msg)) { console.error(JSON.stringify({ level: 'error', msg })); process.exit(1); }
      const wait = Math.min(30, attempt * 2);
      console.error(JSON.stringify({ level: 'warn', msg: `control plane not reachable yet, retrying in ${wait}s`, error: msg }));
      await new Promise((r) => setTimeout(r, wait * 1000));
    }
  }
};
await start();
const bye = () => { c.stop(); process.exit(0); };
process.on('SIGINT', bye);
process.on('SIGTERM', bye);
