import { randomBytes } from 'node:crypto';

/**
 * W3C Trace Context propagation (traceparent). Every request gets a trace id that is logged and
 * returned, and is forwarded to connectors/upstream apps. This is the tracing *hook*: to export
 * spans, set OTEL_EXPORTER_OTLP_ENDPOINT and preload the OpenTelemetry Node SDK
 * (`node --import @opentelemetry/auto-instrumentations-node/register`), see docs/development/README.md.
 */
export function traceContext(header: string | string[] | undefined): {
  traceId: string;
  spanId: string;
  traceparent: string;
} {
  const h = Array.isArray(header) ? header[0] : header;
  const m = h ? /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/.exec(h) : null;
  const traceId = m && m[1] !== '0'.repeat(32) ? m[1]! : randomBytes(16).toString('hex');
  const spanId = randomBytes(8).toString('hex');
  return { traceId, spanId, traceparent: `00-${traceId}-${spanId}-01` };
}
