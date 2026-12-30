/** A small file in the MaxMind format, for tests: networks (IPv4 as a.b.c.d/n) with their countries. */
type Value = string | number | boolean | Value[] | { [k: string]: Value };
const head = (type: number, size: number): Buffer => {
  const t = type <= 7 ? type << 5 : 0;
  const ext = type > 7 ? [type - 7] : [];
  return size < 29 ? Buffer.from([t | size, ...ext]) : Buffer.from([t | 29, ...ext, size - 29]);
};
function encode(v: Value): Buffer {
  if (typeof v === 'string') {
    const b = Buffer.from(v);
    return Buffer.concat([head(2, b.length), b]);
  }
  if (typeof v === 'boolean') return head(14, v ? 1 : 0);
  if (typeof v === 'number') {
    const hex = v.toString(16);
    const b = v ? Buffer.from(hex.padStart(hex.length + (hex.length % 2), '0'), 'hex') : Buffer.alloc(0);
    return Buffer.concat([head(b.length > 4 ? 9 : 6, b.length), b]);
  }
  if (Array.isArray(v)) return Buffer.concat([head(11, v.length), ...v.map(encode)]);
  return Buffer.concat([
    head(7, Object.keys(v).length),
    ...Object.entries(v).flatMap(([k, x]) => [encode(k), encode(x)]),
  ]);
}
export function countryFile(networks: Record<string, Value>, o: { type?: string; builtAt?: Date } = {}): Buffer {
  const data: Buffer[] = [];
  let at = 0;
  type Node = [number | null | Node, number | null | Node];
  const root: Node = [null, null];
  for (const [net, value] of Object.entries(networks)) {
    const [ip, n] = net.split('/') as [string, string];
    const bits =
      '0'.repeat(96) +
      ip
        .split('.')
        .map((x) => Number(x).toString(2).padStart(8, '0'))
        .join('');
    const len = 96 + Number(n);
    let node = root;
    for (let i = 0; i < len - 1; i++) {
      const b = Number(bits[i]) as 0 | 1;
      if (!Array.isArray(node[b])) node[b] = [null, null];
      node = node[b] as Node;
    }
    node[Number(bits[len - 1]) as 0 | 1] = at;
    const e = encode(value);
    data.push(e);
    at += e.length;
  }
  const nodes: Node[] = [];
  const number = new Map<Node, number>();
  const walk = (x: Node) => {
    number.set(x, nodes.length);
    nodes.push(x);
    for (const c of x) if (Array.isArray(c)) walk(c);
  };
  walk(root);
  const tree = Buffer.alloc(nodes.length * 6);
  const pointer = (c: Node[0]) =>
    Array.isArray(c) ? number.get(c)! : c === null ? nodes.length : nodes.length + 16 + c;
  nodes.forEach((x, i) => {
    tree.writeUIntBE(pointer(x[0]), i * 6, 3);
    tree.writeUIntBE(pointer(x[1]), i * 6 + 3, 3);
  });
  const about = encode({
    node_count: nodes.length,
    record_size: 24,
    ip_version: 6,
    database_type: o.type ?? 'DBIP-Country-Lite',
    languages: ['en'],
    binary_format_major_version: 2,
    binary_format_minor_version: 0,
    build_epoch: Math.floor((o.builtAt ?? new Date()).getTime() / 1000),
    description: { en: 'test' },
  });
  return Buffer.concat([tree, Buffer.alloc(16), ...data, Buffer.from('\xab\xcd\xefMaxMind.com', 'latin1'), about]);
}
export const country = (code: string) => ({ country: { iso_code: code } });
