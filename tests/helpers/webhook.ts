import { createServer, type Server } from 'node:http';

/** Stands in for Slack and Teams: records every message; `reply` decides what it answers. */
export class FakeWebhook {
  posts: { path: string; body: any }[] = [];
  reply: { status: number; text: string } = { status: 200, text: 'ok' };
  port = 0;
  private server!: Server;
  async start(port = 0) {
    this.server = createServer((req, res) => {
      let raw = '';
      req.on('data', (d) => (raw += d));
      req.on('end', () => {
        this.posts.push({ path: req.url ?? '', body: JSON.parse(raw) });
        res.writeHead(this.reply.status, { 'content-type': 'text/plain' });
        res.end(this.reply.text);
      });
    });
    await new Promise<void>((r) => this.server.listen(port, '127.0.0.1', r));
    this.port = (this.server.address() as { port: number }).port;
    return this;
  }
  url(path = '/services/T0/B0/secret-part') {
    return `http://127.0.0.1:${this.port}${path}`;
  }
  stop() {
    this.server.closeAllConnections();
    return new Promise<void>((r) => this.server.close(() => r()));
  }
}
