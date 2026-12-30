# Checked against OWASP ASVS

[OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/) is a list of what a secure application must do. Level 1 is the minimum, level 2 is for applications that hold sensitive data, such as DNB.

> **This is our own judgment, not a certificate.** The people who write DNB went through the list, with the code and the tests beside it. Nobody from outside has checked it yet.

## Result

| | Requirements | Met | Partly | Not met | Doesn't apply |
|---|---:|---:|---:|---:|---:|
| **Level 1** | 70 | 59 | 3 | 1 | 7 |
| **Level 2** (added to level 1) | 183 | 125 | 27 | 1 | 30 |
| **Together** | 253 | 184 | 30 | 2 | 37 |

So DNB does **not** fulfil level 2 completely.

## By chapter

| Chapter | Met | Partly | Not met | Doesn't apply | Where to look |
|---|---:|---:|---:|---:|---|
| 1 Encoding and Sanitization | 16 | 0 | 0 | 11 | `mcp.test.ts`, `pentest.test.ts`, `tests/fuzz`, Semgrep |
| 2 Validation and Business Logic | 9 | 2 | 0 | 0 | Schemas of every address ([API](api.md)), `tenant-sweep.test.ts` |
| 3 Web Frontend Security | 17 | 1 | 0 | 1 | `review24-cookies.test.ts`, `web-sockets.test.ts` |
| 4 API and Web Service | 8 | 0 | 0 | 2 | `review12-proxy.test.ts`, Go tests of the gateway |
| 5 File Handling | 4 | 1 | 0 | 4 | `country-lookup.test.ts`, `updates.test.ts` |
| 6 Authentication | 29 | 5 | 0 | 1 | `security.test.ts`, `accounts-basics.test.ts`, `identity-checks.test.ts` |
| 7 Session Management | 16 | 2 | 0 | 0 | `auth-cache.test.ts`, `accounts-basics.test.ts` |
| 8 Authorization | 6 | 1 | 0 | 0 | `role-matrix.test.ts`, `rls.test.ts`, `tenant-sweep.test.ts` |
| 9 Self-contained Tokens | 6 | 0 | 0 | 1 | `workload-identity.test.ts` |
| 10 OAuth and OIDC | 19 | 0 | 0 | 10 | `agents-dpop.test.ts`, `sso-link.test.ts` |
| 11 Cryptography | 10 | 4 | 0 | 0 | `crypto-rules.test.ts`, `keys.test.ts`, `keys-and-walls.test.ts` |
| 12 Secure Communication | 5 | 3 | 1 | 0 | `aws-kms.test.ts`, gateway tests |
| 13 Configuration | 8 | 5 | 0 | 0 | `env-template.test.ts`, installation drills |
| 14 Data Protection | 6 | 3 | 0 | 0 | `accounts-basics.test.ts` |
| 15 Secure Coding and Architecture | 11 | 1 | 1 | 0 | `make security-scan`, `used-up.test.ts` |
| 16 Security Logging and Error Handling | 14 | 2 | 0 | 0 | `audit-retention.test.ts`, `audit-stream.test.ts` |
| 17 WebRTC | 0 | 0 | 0 | 7 | – |

## Not met

| Number | Level | Why |
|---|---:|---|
| 12.3.3 | 2 | The copies of DNB call each other by http, signed but not encrypted. Keep them in one private network |
| 15.1.1 | 1 | No promise yet how fast a known hole is fixed: a decision of the maintainers |

## Partly met

| Number | Level | What is missing |
|---|---:|---|
| 2.1.2 | 2 | Which entries must fit together is checked, but not described in one place |
| 2.1.3 | 2 | Limits are in [Configuration](configuration.md); there is no complete list with reasons |
| 3.4.3 | 2 | Strict for scripts. Styles in the page are allowed (`style-src 'unsafe-inline'`) |
| 5.1.1 | 2 | Size limits are documented, permitted types of the few import files are not in one place |
| 6.2.12 | 2 | Checked against the 10,000 most common leaked passwords, offline. Not against a full collection of leaks: that would mean asking somebody outside |
| 6.3.3 | 2 | A second factor is available to all and your rules can demand it for every app. It isn't forced for signing in to the portal itself |
| 6.4.1 | 1 | Invitations are random and work once, but for up to 7 days |
| 6.5.2 | 2 | The short codes for `dnb connect` (50 bits) are stored as plain SHA-256. They live 5 minutes and are useless without the client's own secret |
| 6.5.5 | 2 | Authenticator codes are taken 30 seconds before and after their time, for clocks that are off. Each works once |
| 7.1.3 | 2 | What happens at your identity provider and here is described for each case, not in one place |
| 7.6.1 | 2 | Signing out at the identity provider doesn't end the session here; it ends after the idle time, or at once through SCIM |
| 8.1.2 | 2 | Which role may do what is documented; which single fields it may see or change is only in the code |
| 11.1.1 | 2 | How keys are made, changed and destroyed is documented, not along a standard such as NIST SP 800-57 |
| 11.2.2 | 2 | Stored values name their method and key, so it can be changed; there is no setting for it |
| 11.2.3 | 2 | Identity providers' and Google's RSA keys have often 2048 bits (112 bits of security) |
| 11.4.1 | 1 | SHA-1 where a foreign protocol prescribes it: authenticator codes (HMAC), and MySQL's sign-in without TLS (RSA-OAEP) |
| 12.3.1 | 2 | You may connect apps by plain http and databases without TLS. Inside the installation the gateway and the copies of DNB talk http |
| 12.3.2 | 2 | For PostgreSQL and MySQL apps, checking the certificate can be left out |
| 12.3.4 | 2 | As 12.3.3: no TLS there yet |
| 13.1.1 | 2 | Each connection is documented where it is set up; there is no single list |
| 13.2.1 | 2 | The connection to the database uses a fixed password (or a managed one) |
| 13.2.4 | 2 | Internal addresses are refused. Administrators may enter any public one |
| 13.2.5 | 2 | As 13.2.4 |
| 13.3.1 | 2 | With Vault or AWS KMS. By default the master key is in the server's environment |
| 14.1.1 | 2 | What is secret is encrypted and listed; there is no classification in levels |
| 14.1.2 | 2 | As 14.1.1 |
| 14.2.4 | 2 | As 14.1.1 |
| 15.2.1 | 1 | CI refuses known holes; see 15.1.1 |
| 16.1.1 | 2 | All logs are described in [Operations](operations.md), not in one table |
| 16.4.3 | 2 | Built in (stream to your log system), but you have to switch it on |

## Doesn't apply

| Numbers | Why |
|---|---|
| 1.2.6, 1.2.8, 1.3.8, 1.3.9 | LDAP, LaTeX, JNDI and memcache are not used |
| 1.3.1, 1.3.4, 1.3.5, 1.3.7 | No editor for formatted text, no uploaded pictures or templates that DNB shows |
| 1.4.1, 1.4.2, 1.4.3 | Written in TypeScript and Go, which manage memory themselves |
| 4.3.1, 4.3.2 | No GraphQL |
| 5.2.2, 5.3.1, 5.4.1, 5.4.3 | DNB stores no files that people upload for others; files for apps pass through |
| 6.6.1 | No codes by phone or SMS |
| 10.4.1, 10.4.2, 10.4.3, 10.4.5, 10.4.6, 10.4.7, 10.4.8 | DNB gives tokens to services and agents only: no redirects, codes or refresh tokens |
| 10.5.5, 10.6.1, 10.6.2 | No back-channel logout, and DNB is not an OpenID provider |
| 3.5.5 | Pages of DNB exchange no messages with other pages |
| 9.2.4 | The tokens DNB gives out say nothing themselves; they are looked up |
| 17.1.1, 17.2.1, 17.2.2, 17.2.3, 17.2.4, 17.3.1, 17.3.2 | No WebRTC |

All other requirements of levels 1 and 2 count as met.

## Which cryptography is used where

| For | Method |
|---|---|
| Secrets in the database, recordings | AES-256-GCM, a key for each organization, wrapped by the master key |
| Passwords | scrypt (2^15, 8, 3) with a salt each |
| Tokens, codes, links | 256 random bits, stored as SHA-256; short codes see 6.5.2 |
| Certificates of devices and connectors, proofs of computers | ECDSA P-256 with SHA-256 |
| Proofs of AI agents and services | ECDSA P-256, Ed25519 or RSA, as the agent chooses |
| SSH certificates | Ed25519 |
| Audit log, signed headers for apps, calls between copies of DNB | SHA-256 and HMAC-SHA-256 |
| Release file | Ed25519 |
| The way to browsers, connectors and providers | TLS 1.2 or 1.3 |
| Prescribed by others | HMAC-SHA-1 (authenticator codes), RSA (identity providers, Google); for signing in to databases SCRAM-SHA-256 (PostgreSQL), SHA-256 and RSA-OAEP with SHA-1 (MySQL), Ed25519 (MariaDB) |

## The other lists

| [OWASP API Security Top 10](https://owasp.org/API-Security/) | What stands against it |
|---|---|
| 1 Another's objects | Every query names the organization, and the database refuses others by itself; `tenant-sweep.test.ts` tries every address with foreign numbers |
| 2 Broken sign-in | Passkeys, limits that count over all copies, codes that work once |
| 3 Single fields | Fixed schemas: fields nobody asked for have no effect, answers name their fields |
| 4 Using up resources | Limits for requests, connections, bandwidth and unread answers: `used-up.test.ts` |
| 5 Functions for others | Every address names its permission; `role-matrix.test.ts` tries all roles |
| 6 Abused processes | A second administrator, waiting times after recovery, limits for each step |
| 7 The server as a tool (SSRF) | Internal addresses are refused after the name is resolved, redirects are not followed |
| 8 Wrong settings | Production refuses to start with unsafe ones; `make security-scan` |
| 9 Forgotten addresses | One list made from the code: [API](api.md); CI refuses a list that is out of date |
| 10 Trusting other services | Their answers are read by schema, limited in size and time |

| [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final), zero trust | In DNB |
|---|---|
| Everything is a resource; the network gives no trust | Each app has its own rule; being in the office changes nothing unless a rule says so |
| Communication is secured wherever it runs | To browsers and connectors: TLS. To an app: only if it speaks TLS. Between copies of DNB: not yet |
| Access for each session, as little as possible | One app at a time, for at most the time of the access session |
| Dynamic rules: person, device, behaviour | Yes; [Policies](policy-model.md) |
| The state of devices is watched | Yes, but computers without device management report about themselves |
| Checked strictly before and during access | Every 30 seconds, and at once when something changes |
| Information is collected to improve | Audit log, security score, weekly report |

The NIST Cybersecurity Framework 2.0 is about how an organization works, not about a program. DNB can be a tool for it; whoever runs DNB has to answer it.
