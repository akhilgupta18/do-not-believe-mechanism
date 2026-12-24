// Types for dnb-agent.mjs, for agents written in TypeScript.
export declare class DnbAgent {
  constructor(o: { url: string; clientId: string; clientSecret: string; delegationId?: string });
  /** A fresh DPoP proof for one request. */
  proof(method: string, url: string, token?: string): string;
  /** An access token bound to this agent's key, reused until shortly before it ends. */
  token(): Promise<string>;
  /** The headers that authenticate one request (DPoP proof and token). */
  headers(method: string, url: string, o?: { proxy?: boolean }): Promise<Record<string, string>>;
  /** Like fetch(), through Do Not Believe. */
  fetch(url: string, init?: RequestInit): Promise<Response>;
}
