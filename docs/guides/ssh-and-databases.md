# SSH and databases without keys and passwords

DNB can sign in to your SSH servers and to PostgreSQL, MySQL and MariaDB databases itself. People then need no key and no database password, so there is nothing to lose, share or forget, and DNB can record what they do.

It is off until you set it up, for each app. Without it, SSH and databases work as before: DNB passes the connection on, people sign in with what they have, and DNB can't see inside.

| | SSH server | Database |
|---|---|---|
| How DNB signs in | With a certificate that is valid for 5 minutes | With a database user made for this one connection, removed afterwards |
| Who it was, in the server's own log | `ID dnb:alice@example.com:rec_…` | The user is called `dnb_tmp_…_alice` |
| What is recorded | What the terminal showed; commands with their input and output | Every statement, and how it ended |
| What is **not** recorded | What someone types unseen (passwords); names and contents of files copied with SFTP; more than 1 MB of a command's input or output | Values given to prepared statements, results, data of `COPY` |

You need to be the app's owner or a security admin, and to have signed in with MFA recently. **App owners:** ask for a rule for the app first (its page → **Policies**). Until a security admin has approved it, DNB doesn't contact the server for you, so you can't read its key or test the sign-in.

## Set up an SSH server

1. Publish the server as an app of type *SSH*, and open it under **Applications**.
2. Under **Sign-in by DNB**, choose **Set up**.
3. Enter the login names people may use, such as `deploy`. Leave out `root` unless they need it.
4. Choose **Read it from the server**, and compare the fingerprint with what the server itself says:
   ```bash
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```
   DNB connects only to a server that shows this key. If the server has several, use the one DNB read.
5. Save. DNB shows the key of this app. On the server, save it as `/etc/ssh/dnb.pub`, add this line to `/etc/ssh/sshd_config`, and reload sshd:
   ```
   TrustedUserCAKeys /etc/ssh/dnb.pub
   ```
6. Choose **Test sign-in**.

This key can sign in as **every** login on that server, unless you limit it. To allow only `deploy`, add this too:

```
AuthorizedPrincipalsFile /etc/ssh/principals/%u
```

and create `/etc/ssh/principals/deploy` with the line `deploy`. Logins without such a file then refuse DNB.

Each app has a key of its own. For several servers behind one app (a load balancer), they all need the same host key.

People connect with the command that `dnb connect` prints. Port forwarding, agent forwarding and X11 don't work: they would lead past the one server.

## Set up a PostgreSQL database

DNB needs a role with the rights people should have, and an account that may create users in that role. As a database administrator:

```sql
CREATE ROLE readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO readonly;
CREATE ROLE dnb_manager LOGIN CREATEROLE PASSWORD 'a long random password';
GRANT readonly TO dnb_manager WITH ADMIN OPTION;
```

Don't use a superuser for either. In `pg_hba.conf`, `dnb_manager` and the temporary users must be able to connect from the connector with `scram-sha-256`; DNB refuses weaker methods, because they would show the password.

1. Publish the database as an app of type *Database*, choose *PostgreSQL*, and open it.
2. Under **Sign-in by DNB**, choose **Set up**, and enter the role, the management account and its password.
3. Choose **Test sign-in**.

People connect with any program, any user name and no password: `psql -h 127.0.0.1 -p 15432 mydatabase`. What they create belongs to the role. For people with different rights, publish the database twice with different roles.

## Set up MySQL or MariaDB

It works as for PostgreSQL. Tested with MySQL 8.4 and MariaDB 11.4; older versions need roles and account locking. As a database administrator:

```sql
CREATE ROLE readonly;
GRANT SELECT ON shop.* TO readonly;
CREATE USER dnb_manager@'%' IDENTIFIED WITH caching_sha2_password BY 'a long random password';
GRANT CREATE USER ON *.* TO dnb_manager@'%';
GRANT SELECT (User, Host) ON mysql.user TO dnb_manager@'%';
GRANT readonly TO dnb_manager@'%' WITH ADMIN OPTION;
```

**On MariaDB**, put these two lines in place of the third. The password must be exactly 32 characters long; `openssl rand -base64 24` makes one.

```sql
INSTALL SONAME 'auth_ed25519';
CREATE USER dnb_manager@'%' IDENTIFIED VIA ed25519 USING PASSWORD('exactly 32 random characters');
```

DNB doesn't sign in with the older method `mysql_native_password`, because it rests on SHA-1. It is MariaDB's default, hence these lines. An account that has it already: `ALTER USER dnb_manager@'%' IDENTIFIED …`, as above. Accounts that DNB doesn't use are not affected.

`CREATE USER` is a strong right: whoever has the management account can also change the passwords of other users. Use it for nothing else. The second-last line lets DNB find users that a crash left behind.

1. Publish the database as an app of type *Database*, choose *MySQL* or *MariaDB*, and open it.
2. Under **Sign-in by DNB**, choose **Set up**, enter the role, the management account and its password, and choose **Test sign-in**.

People connect with `mysql -h 127.0.0.1 -P 15432`, any user name and no password. Good to know:

- The connection from the program to DNB has no TLS of its own, because the tunnel encrypts it already. The MariaDB program asks for TLS by default: add `--skip-ssl`.
- Set TLS to **Required, and the certificate is checked** if you can. MySQL may ask for the whole password when DNB signs in, so a server that only pretends to be your database could get it. (MariaDB gets a signature, never the password.)
- Not available: `LOAD DATA LOCAL`, compression, and changing the user of an open connection.
- Views, procedures and triggers that someone creates belong to their temporary user, so MySQL may refuse to remove it. It stays locked. Create such objects with an account of your own.

Other databases (SQL Server, Oracle and so on) work as before, without this.

## In the browser

People who have the app can also use it without installing anything: in the portal they open the app and choose **Open in the browser**. An SSH server shows a terminal; a database shows a page to run SQL in, with the first 1000 rows of each result (fewer if they are very large; long values are cut).

It is the same connection as with `dnb connect`: the same rules, the same recording, the same watcher. It closes when the page is closed, when access ends, or when the person signs out. Files can't be copied this way; use the dnb client with `sftp` for that.

## Recordings

**Recordings** in the console shows who did what. Security admins and auditors can open them, and every time someone does is itself in the audit log.

- They are encrypted in the database with a key of their own, and written every 2 seconds.
- The audit log keeps the number of parts and a checksum of each recording.
- If a recording can't be written, the session ends: nothing goes on unrecorded. The same happens when one reaches 512 MB, for example through a command that prints without end.
- They are deleted after 90 days (`DNB_RECORDING_DAYS`, see [Configuration](../configuration.md#sessions)). They are part of your backups, so plan for their size.
- Only a security admin can leave sessions unrecorded or turn sign-in by DNB off.

**Tell your people.** SSH programs show a notice, and so does the portal. Many countries also ask for a written rule, or the agreement of a works council, before you record employees.

## Watch a running session, and end it

A running session shows under **Recordings** as *Running*. Choose **Watch** to see what happens, about 2 seconds later. **End session** closes it at once, and its permission with it: the person has to open the app again, which DNB checks as usual. To keep someone out, remove their access; to keep an AI agent out, switch it off. Security admins can end sessions; auditors can only look.

### Somebody has to watch

For servers where nobody should work alone, switch on **Somebody has to watch** in the sign-in settings of the app:

1. Someone connects. Their SSH program says that it waits; database programs just wait. Nothing reaches the server yet.
2. Security admins see *Waits for somebody to watch* under **Recordings**, and get an alert if [alerts](../operations.md#email-and-alerts) are set up.
3. One of them chooses **Let it start, and watch**. It can't be the person who connected, and it needs a sign-in with MFA or a passkey.
4. The session ends about 90 seconds after the watcher closes the page, loses the connection or is signed out for inactivity.

If nobody comes within 10 minutes, the connection is closed. Many database programs give up earlier, so arrange it with a colleague first. AI agents and scheduled jobs wait as well: give them an app of their own without this. Only a security admin can switch it off again.

On a Kubernetes cluster, only terminals and commands in containers wait (`kubectl exec`, `kubectl attach`). Every other request, also one that changes or deletes something, goes through at once and is in the audit log. What the group may do in the cluster is the limit there.

## If something doesn't work

| You see | Do this |
|---|---|
| *The server did not accept DNB* | Is the app's key in `TrustedUserCAKeys`, was sshd reloaded, and does the login exist? |
| *This server's identity changed* | The server shows another host key. If it was reinstalled, read the key again and compare it. If not, find out why before you go on |
| *Nobody can open this app right now* | The app's address changed. Check the sign-in settings and save them again, with the password for a database |
| *The database could not be opened* | The audit log says why, under *DNB could not sign in to an app* |
| *A temporary user could not be removed* | Something in another database belongs to it. It can't sign in any more; remove it by hand |
