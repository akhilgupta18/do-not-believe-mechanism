import { createServer, type Server } from 'node:http';
import { createServer as createTcpServer, type Server as TcpServer } from 'node:net';

/**
 * DEMO ONLY: tiny "private" web apps bound to 127.0.0.1 that stand in for internal services.
 * They render the identity headers injected by the broker so you can see Do Not Believe context
 * flowing end to end. They are only reachable through the connector.
 */
const APPS: { port: number; name: string; color: string; body: string }[] = [
  {
    port: 9101,
    name: 'Team Wiki',
    color: '#0ea5e9',
    body: '<h2>Runbooks</h2><ul><li>Incident response</li><li>On-call handbook</li><li>Onboarding guide</li></ul>',
  },
  {
    port: 9102,
    name: 'GitLab (simulated)',
    color: '#f97316',
    body: '<h2>Projects</h2><ul><li>platform/api — main ✔ pipeline passed</li><li>platform/web — 3 open merge requests</li></ul>',
  },
  {
    port: 9103,
    name: 'Grafana (simulated)',
    color: '#22c55e',
    body: '<h2>Dashboards</h2><ul><li>API latency p99: 182 ms</li><li>Error rate: 0.02%</li></ul>',
  },
  {
    port: 9104,
    name: 'Payroll (simulated)',
    color: '#a855f7',
    body: '<h2>Payroll run — November</h2><p>Status: awaiting approval</p>',
  },
];

const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

/** DEMO ONLY: a private line-based TCP service on 127.0.0.1:9122 for trying `dnb connect`. */
export function startDemoTcpService(port = 9122): TcpServer {
  const s = createTcpServer((sock) => {
    sock.write(
      'Connected to the Lab echo service (127.0.0.1:9122) through a Do Not Believe tunnel.\r\nType a line and press Enter; it is echoed back. Ctrl-] then quit to leave.\r\n',
    );
    let buf = '';
    sock.on('data', (d) => {
      buf += d.toString('utf8');
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).replace(/\r$/, '');
        buf = buf.slice(i + 1);
        sock.write(`echo: ${line}\r\n`);
      }
    });
    sock.on('error', () => undefined);
  });
  s.listen(port, '127.0.0.1');
  return s;
}

export function startDemoUpstreams(): Server[] {
  return APPS.map((a) => {
    const s = createServer((req, res) => {
      const h = (k: string) => esc(String(req.headers[k] ?? '—'));
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
      res.end(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(a.name)}</title>
<style>body{font-family:system-ui,sans-serif;margin:0;background:#f8fafc;color:#0f172a}header{background:${a.color};color:#fff;padding:16px 24px}main{padding:24px;max-width:760px}
table{border-collapse:collapse;margin-top:16px;font-size:14px}td{border:1px solid #e2e8f0;padding:6px 10px}td:first-child{color:#64748b}.n{background:#fef9c3;padding:8px 12px;border-radius:8px;font-size:13px}</style></head>
<body><header><strong>${esc(a.name)}</strong> · private app on 127.0.0.1:${a.port}</header><main>${a.body}
<p class="n">You reached this private application through the Do Not Believe broker and an outbound-only connector. The identity context below was injected and signed by the broker.</p>
<table><tr><td>User</td><td>${h('x-dnb-user-email')}</td></tr><tr><td>Groups</td><td>${esc(
        String(req.headers['x-dnb-groups'] ?? '')
          .split(',')
          .filter(Boolean)
          .map((g) => {
            try {
              return decodeURIComponent(g);
            } catch {
              return g;
            }
          })
          .join(', ') || '—',
      )}</td></tr><tr><td>Auth strength</td><td>${h('x-dnb-auth-strength')}</td></tr>
<tr><td>Access decision</td><td>${h('x-dnb-access')}</td></tr><tr><td>Session</td><td>${h('x-dnb-session')}</td></tr><tr><td>Signature</td><td>${h('x-dnb-signature').slice(0, 24)}…</td></tr>
<tr><td>Path</td><td>${esc(req.method ?? '')} ${esc(req.url ?? '')}</td></tr></table></main></body></html>`);
    });
    s.listen(a.port, '127.0.0.1');
    return s;
  });
}
