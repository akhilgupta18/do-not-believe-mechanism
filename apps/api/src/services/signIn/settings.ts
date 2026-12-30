import type { Db } from '../../db/index.ts';
import type { AppFacts } from '../context.ts';

/** How DNB itself signs in to an app (app_sign_in): nothing secret in here, except `secret_enc`. */
export interface SshSettings {
  logins: string[];
  hostKey: string;
}
/** PostgreSQL, MySQL and MariaDB. */
export interface DatabaseSettings {
  user: string;
  role: string;
  database: string;
  tls: 'off' | 'require' | 'verify';
  ca?: string;
}
export interface SshSecret {
  ca: string;
  gateway: string;
}
/** The groups people get in the cluster; namespaces: only these (none: the cluster's own rules decide). */
export interface KubernetesSettings {
  groups: string[];
  namespaces: string[];
  ca?: string;
  serverName?: string;
}
export type SignInKind = 'ssh' | 'postgres' | 'mysql' | 'kubernetes';
export interface SignInRow {
  application_id: string;
  tenant_id: string;
  kind: SignInKind;
  target: string;
  settings: SshSettings | DatabaseSettings | KubernetesSettings;
  secret_enc: string;
  record: boolean;
  watch: boolean;
  version: number;
  updated_at: Date;
}
export type Target = Pick<AppFacts, 'connector_group_id' | 'internal_host' | 'internal_port'>;

export const targetOf = (a: Target) =>
  `${a.connector_group_id ?? ''}|${a.internal_host.toLowerCase()}:${a.internal_port}`;
/** Which apps DNB can sign in to by itself. */
export function signInKind(a: { app_type: string; protocol: string }): SignInKind | null {
  if (a.app_type === 'ssh') return 'ssh';
  if (a.app_type === 'kubernetes') return 'kubernetes';
  if (a.app_type !== 'database') return null;
  if (/^postgres(ql)?$/.test(a.protocol)) return 'postgres';
  return /^(mysql|mariadb)$/.test(a.protocol) ? 'mysql' : null;
}
export const loadSignIn = (db: Db, appId: string) =>
  db.one<SignInRow>(`SELECT * FROM app_sign_in WHERE application_id = $1`, [appId]);

/** Set up for another address or kind of app: it is not used, and the app is not opened without it either. */
export const outdated = (s: SignInRow, a: Target & { app_type: string; protocol: string }) =>
  s.kind !== signInKind(a) || s.target !== targetOf(a);
export const OUTDATED = 'the address of this app changed: an administrator must save its sign-in settings again';
