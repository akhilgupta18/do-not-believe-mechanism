import pg from 'pg';

/**
 * Removes a database that a tool made, and the login role DNB gave it (roles belong to the whole server and would pile up there). The
 * role's name is asked from the database itself, so that no other installation's role can be meant.
 */
export async function dropDatabase(admin: string, name: string): Promise<void> {
  const inside = new URL(admin);
  inside.pathname = `/${name}`;
  let login: string | undefined;
  const d = new pg.Client({ connectionString: inside.href });
  try {
    await d.connect();
    const r = await d.query<{ value: string }>(`SELECT value FROM dnb_internal`);
    login = r.rows.map((x) => x.value).find((v) => /^dnb_login_[0-9a-f]{12}$/.test(v));
  } catch {
    // it never got that far
  } finally {
    await d.end().catch(() => undefined);
  }
  const c = new pg.Client({ connectionString: admin });
  await c.connect();
  try {
    await c.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    if (login) await c.query(`DROP ROLE IF EXISTS "${login}"`);
  } finally {
    await c.end();
  }
}
