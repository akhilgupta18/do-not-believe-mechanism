# Install it on one server

[1. Understand it](how-it-works.md) → [2. Try it](demo-walkthrough.md) → **3. Install it** → [4. Set it up](guides/administrator.md)

From an empty Linux server to your own running DNB, in about 20 minutes. One server is enough for about 1,000 people; it has no spare, so an outage lasts until it is repaired.

Do you need it to survive the loss of a server? Then [install it on Kubernetes](install-kubernetes.md) instead (about an hour).

## Have this ready

- **A Linux server** with 2 processors, 4 GB of memory and 20 GB of disk. It has a public address, and ports **80 and 443** are open (TCP). No other ports.
- **Docker** 24 or later on it, with the Compose plugin. `docker compose version` shows whether it's there.
- **A domain** in which you can create DNS records.
- **A password manager**, for two keys that nobody can restore for you.

You don't need Okta, CrowdStrike, a mail server or anything else yet. You can add them later.

## 1. Choose two names

| Name | Example | For |
|---|---|---|
| Console | `access.example.com` | Where everyone signs in |
| Apps | `apps.example.com` | Every website gets an address below it, such as `wiki.apps.example.com` |

The console's name must not be below the apps' name. Better still, use a separate domain for the apps, such as `example-apps.com`: then a page of an app can't set cookies for the console's domain.

## 2. Create two DNS records

Both point to your server:

```
access.example.com     A    203.0.113.10
*.apps.example.com     A    203.0.113.10
```

**Check:** `dig +short access.example.com` and `dig +short wiki.apps.example.com` both show your server's address. Wait until they do, because the certificates depend on it. At Cloudflare, set both records to *DNS only* (grey cloud).

**Only A records, no AAAA.** On one server DNB works over IPv4. Visitors over IPv6 would get in, but Docker hands them on under one internal address, so limits for each address, the audit log and rules about countries or address ranges would take all of them for the same visitor. People with IPv6 reach an A record without a problem.

## 3. Run the setup

```bash
git clone --branch v0.1.0 https://github.com/akhilgupta18/do-not-believe-mechanism.git dnb
cd dnb/infra/single-server
./setup.sh
```

If `git clone` says that the branch `v0.1.0` doesn't exist, look under [Releases](https://github.com/akhilgupta18/do-not-believe-mechanism/releases) for the versions there are. To try DNB from its source: leave out `--branch v0.1.0`, and run `./setup.sh --build`.

`setup.sh` asks for your two names, your email, your organization's name and a contact address for Let's Encrypt, then:

- checks that the names resolve, generates every secret, and writes them to `.env`, readable only by you;
- downloads everything DNB needs: DNB itself (`dnb-api`), its nightly backup (`dnb-backup`), its gateway for HTTPS (`dnb-gateway`) and a database. You don't have to install or look after any of them separately;
- creates the key pair for backups (the server keeps only the public half);
- shows **two things to put in your password manager now**: the encryption key (`DNB_ENCRYPTION_KEY`) and the backup
  private key (`AGE-SECRET-KEY-…`). Nobody can get them back for you, and the backup key must not stay on the server;
- starts everything and prints your **first sign-in link**.

**Also keep a copy of `.env` outside this server**, and again whenever you change it (for example after adding a bucket for backups). With it, a lost server is [rebuilt](outage.md#c-server-lost) in minutes.

Building the images from this checkout instead of downloading them: `./setup.sh --build`.

<details>
<summary>Prefer to do it by hand?</summary>

```bash
cp .env.example .env && chmod 600 .env
chmod a+r postgres-init.sh     # the database's container reads it as another user
```

| Setting | Enter |
|---|---|
| `CONSOLE_HOST`, `APPS_DOMAIN` | Your two names |
| `ACME_EMAIL` | Contact address of the Let's Encrypt account. It sends no notices before a certificate ends: let your monitoring open the console's address |
| `ADMIN_EMAIL`, `ORG_NAME` | The first administrator and your organization |
| `DNB_ENCRYPTION_KEY` | The output of `openssl rand -base64 32` |
| `POSTGRES_PASSWORD` | The output of `openssl rand -hex 24` |
| `DNB_DB_PASSWORD` | The output of `openssl rand -hex 24`, run again |

Then `docker compose run --rm --no-deps backup keygen` and enter the **public** key it prints (`age1…`) as
`BACKUP_AGE_RECIPIENTS`. Store `DNB_ENCRYPTION_KEY` and the private key in your password manager. Start with
`docker compose up -d`, and find the sign-in link with `docker compose logs api | grep inviteUrl`.
</details>

## 4. Check that it runs

```bash
docker compose logs api traffic | grep -E 'row-level security|ready'
curl -fsS https://access.example.com/readyz      # {"status":"ready"}
```

The first command shows `row-level security enforced` and `do-not-believe control plane ready`, for each of the two parts: `api` for sign-in and the console, `traffic` for the apps. The first visit takes a few seconds, while the certificate is created.

Something else? See [Troubleshooting](troubleshooting.md#installing), or run `./diagnostics.sh`.

## 5. Sign in

Open the sign-in link that `setup.sh` printed and choose a password. The link works once, for 24 hours.

**DNB is running.** Next: **[4. Set it up](guides/administrator.md)**, from your own account to the first app a colleague opens.

## For later

- **Backups:** one is made at the first start and then every night, on the server. Set `BACKUP_S3_*` for a copy elsewhere: [Backup and restore](operations.md#backup-and-restore).
- **Upgrade, or go back:** [Upgrade](operations.md#upgrade-one-server).
- **A problem:** `docker compose logs -f api` shows the log, and `./diagnostics.sh` collects what support needs.
