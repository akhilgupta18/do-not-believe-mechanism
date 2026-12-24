/** How the connector talks to a web app inside the network. People always reach it over HTTPS. */
export const WEB_PROTOCOLS = [{ value: 'https', label: 'HTTPS' }, { value: 'http', label: 'HTTP (not encrypted)' }];
export const WEB_PROTOCOL_HINT = 'How the app itself answers inside your network. Users always connect over HTTPS.';
export const WEB_PROTOCOL_PORT: Record<string, string> = { https: '443', http: '80' };
