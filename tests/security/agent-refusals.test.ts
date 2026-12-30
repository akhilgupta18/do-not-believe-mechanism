/** Two copies of DNB on one database: an agent, or many together, can't stay below a limit by spreading refusals over them. */
import { afterAll, beforeAll, beforeEach, expect, it } from 'vitest';
import { AgentGuard, SWARM_DENY_THRESHOLD } from '../../apps/api/src/services/agents.ts';
import { asSystem } from '../../apps/api/src/db/scope.ts';
import { createHarness, type Harness } from '../helpers/harness.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let copies: AgentGuard[];
beforeAll(async () => {
  h = await createHarness();
  copies = [h.app.deps.agentGuard, new AgentGuard(h.app.deps)];
  for (let i = 0; i < 40; i++)
    await h.db.query(
      `INSERT INTO agents (id, tenant_id, name, description, kind, token_ttl_seconds, created_by) VALUES ($1,$2,$1,'','ai_agent',900,'usr_admin')`,
      [`agt_r${i}`, T],
    );
});
afterAll(() => h?.close());
beforeEach(async () => {
  await h.db.query('DELETE FROM agent_refusals');
  await h.db.query('DELETE FROM agent_swarms');
  await h.db.query(`UPDATE agents SET status = 'active', disabled_reason = NULL`);
});
const refuse = (copy: number, agent = 0, code = 'NOT_ENTITLED') =>
  asSystem(() =>
    copies[copy]!.denied({ agentId: `agt_r${agent}`, agentName: `agt_r${agent}`, tenantId: T, delegation: null }, code),
  );
const count = async (sql: string) => (await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM ${sql}`))!.n;

it('refusals on both copies add up, also when they come at the same moment', async () => {
  const limit = copies[0]!.threshold;
  for (let i = 0; i < limit - 4; i++) expect(await refuse(i % 2)).toBe(false);
  const last = await Promise.all([refuse(0), refuse(1), refuse(0), refuse(1)]);
  expect(last.filter(Boolean)).toHaveLength(1); // suspended once, by one of them
  expect(await count(`agents WHERE id = 'agt_r0' AND status = 'disabled'`)).toBe(1);
  expect(await count(`audit_events WHERE action = 'agent.auto_suspended'`)).toBe(1);
});

it('old refusals, and those that already led to a suspension, no longer count', async () => {
  const limit = copies[0]!.threshold;
  for (let i = 0; i < limit - 1; i++) await refuse(i % 2);
  await h.db.query(`UPDATE agent_refusals SET at = now() - interval '6 minutes'`);
  expect(await refuse(0)).toBe(false);
  for (let i = 0; i < limit - 1; i++) await refuse(i % 2);
  expect(await count(`agents WHERE id = 'agt_r0' AND status = 'disabled'`)).toBe(1);
  await h.db.query(`UPDATE agents SET status = 'active'`); // an administrator lets it go on
  expect(await refuse(1)).toBe(false);
  expect(await refuse(1, 1, 'STEP_UP_REQUIRED')).toBe(false);
  expect(await count(`agent_refusals WHERE agent_id = 'agt_r1'`)).toBe(0); // no misbehaviour: not even noted
});

it('a swarm spread over both copies raises one alert, and both are strict afterwards', async () => {
  const before = await count(`audit_events WHERE action = 'agent.swarm_detected'`);
  const all = copies[0]!.swarmThreshold;
  for (let i = 0; i < all - 6; i++) await refuse(i % 2, 1 + (i % 39));
  await Promise.all(Array.from({ length: 12 }, (_, i) => refuse(i % 2, 1 + (i % 39))));
  expect(await count(`audit_events WHERE action = 'agent.swarm_detected'`)).toBe(before + 1);
  for (let i = 0; i < SWARM_DENY_THRESHOLD; i++) await refuse(i % 2, 0);
  expect(await count(`agents WHERE id = 'agt_r0' AND status = 'disabled'`)).toBe(1);
  await h.db.query(`UPDATE agent_swarms SET until = now() - interval '1 second'`);
  // As many refusals as were too many while it lasted: now they are not.
  await h.db.query(`DELETE FROM agent_refusals`);
  await h.db.query(`UPDATE agents SET status = 'active' WHERE id = 'agt_r20'`);
  for (let i = 0; i < SWARM_DENY_THRESHOLD; i++) await refuse(0, 20);
  expect(await count(`agents WHERE id = 'agt_r20' AND status = 'active'`)).toBe(1);
});
