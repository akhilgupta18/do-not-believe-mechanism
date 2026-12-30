import { describe as group, expect, it } from 'vitest';
import { ACTIONS, describe } from '../../apps/api/src/services/alerts.ts';

const event = (action: string, label: string | null) =>
  ({
    action,
    target_label: label,
    actor_label: 'Ada',
    source_ip: null,
    reason: null,
    details: {},
    occurred_at: new Date(),
  }) as never;
group('what an alert says', () => {
  it('every kind has words of its own, never only the name of the event', () => {
    const all = Object.values(ACTIONS).flat();
    expect(all.length).toBeGreaterThan(40);
    const bare = all.filter((a) => describe(event(a, 'Bob')).title === a);
    expect(bare).toEqual([]);
  });
  it('one that is about nobody in particular names nobody', () => {
    expect(describe(event('access_review.not_started', null)).detail).not.toMatch(/unknown/);
  });
  it('a new password link does not claim what only its use does', () => {
    expect(describe(event('user.password_reset_link_issued', 'Bob')).detail).toMatch(
      /When they use it, they are signed out everywhere/,
    );
  });
});
