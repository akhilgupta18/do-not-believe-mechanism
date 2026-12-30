/** Just-in-time access requests: shared by the portal and the console. */
export interface AccessRequest {
  id: string;
  status: string;
  reason: string;
  minutes: number;
  readOnly: boolean;
  createdAt: string;
  mine?: boolean;
  /** While it waits: what the app's rules still ask of the person. One line for each rule; meeting one is enough. */
  requirements?: string[];
  user: { id: string; email: string; displayName: string | null };
  application: { id: string; name: string };
  decidedBy: string | null;
  decidedAt: string | null;
  note: string | null;
  startsAt: string | null;
  expiresAt: string | null;
}
export const DURATIONS = [15, 30, 60, 120, 240, 480, 1440, 4320, 10080];
export const durationLabel = (m: number) =>
  m % 1440 === 0
    ? `${m / 1440} day${m === 1440 ? '' : 's'}`
    : m % 60 === 0
      ? `${m / 60} hour${m === 60 ? '' : 's'}`
      : `${m} minutes`;
