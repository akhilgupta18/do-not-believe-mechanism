/** How the connector talks to a web app inside the network. People always reach it over HTTPS. */
/** DNB can sign in to these by itself. */
export const DATABASES = [
  { value: 'postgres', label: 'PostgreSQL', port: '5432' },
  { value: 'mysql', label: 'MySQL', port: '3306' },
  { value: 'mariadb', label: 'MariaDB', port: '3306' },
  { value: 'other', label: 'Another database', port: '' },
];
export const WEB_PROTOCOLS = [
  { value: 'https', label: 'HTTPS' },
  { value: 'http', label: 'HTTP (not encrypted)' },
];
export const WEB_PROTOCOL_HINT = 'How the app itself answers inside your network. Users always connect over HTTPS.';
export const WEB_PROTOCOL_PORT: Record<string, string> = { https: '443', http: '80' };
