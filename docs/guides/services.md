# Services and CI jobs without a stored secret

A deployment job needs the database, a program needs a private API. Usually someone stores a password for it, and it stays there for years. GitHub Actions, GitLab and Kubernetes can do better: they sign a short token that says which job or program this is. DNB accepts it from exactly the one you name, and gives it access for minutes.

You need to be a security admin, signed in with MFA recently.

## 1. Create the service

1. In the console, under **Agents**, choose **New agent** with the type *Service account*. Close the window with the client secret; you won't need it.
2. On its page, under **Sign-in without a secret**, choose **Add**, and say where it runs:

   | It runs in | Enter |
   |---|---|
   | GitHub Actions | The repository, such as `acme/shop`, and the branch or environment |
   | GitLab CI/CD | The project, and the branch or environment. For your own GitLab, its address as the issuer. If it has a private address, or DNB can't reach it, also its public keys: what `https://<your GitLab>/oauth/discovery/keys` shows |
   | Kubernetes | The issuer, the namespace and the service account. If the cluster has a private address, or DNB can't reach it, also its public keys |
   | Anything else with OpenID Connect | The issuer and the exact subject |

   **Name a protected branch or an environment.** Otherwise everyone who may push to the project can use this service.
3. Note the client ID. It is not a secret.
4. Once it works, revoke the client credential above it. Then no secret is left.
5. Choose **Give access**, as for [AI agents](ai-agents.md#2-give-it-access): without a rule it may do nothing.

## 2. Use it in the job

`dnb connect` finds the token of the platform by itself, opens the way to the app, runs your command and closes it again. Its own token is bound to a key that exists only in this job.

The job needs the program `dnb`. It is in every [release](https://github.com/akhilgupta18/do-not-believe-mechanism/releases), with checksums. These lines get it, and stop if it isn't the right one:

```bash
v=0.1.0; from=https://github.com/akhilgupta18/do-not-believe-mechanism/releases/download/v$v
curl -fsSLO "$from/dnb-linux-x64"
curl -fsSLO "$from/SHA256SUMS"
grep ' dnb-linux-x64$' SHA256SUMS | sha256sum -c -
install -m 755 dnb-linux-x64 /usr/local/bin/dnb       # with sudo where the job isn't root
```

The checksum only finds a broken download: it comes from the same page as the program. Better: download `dnb` once, [check who built it](devices.md#1-get-the-programs), and write its checksum into your own repository in place of the two lines with `SHA256SUMS`.

In the examples below they are the file `get-dnb.sh` of your repository, with `set -e` as its first line.

**GitHub Actions**

```yaml
permissions:
  id-token: write      # the job may ask GitHub for its token
  contents: read
steps:
  - uses: actions/checkout@v5
  - run: sudo sh ./get-dnb.sh
  - run: >
      dnb connect shopdb --url https://access.example.com --service zag_…
      --local-port 15432 -- psql -h 127.0.0.1 -p 15432 -f migrate.sql shop
```

**GitLab**

```yaml
migrate:
  id_tokens:
    DNB_ID_TOKEN: { aud: https://access.example.com }
  script:
    - sh ./get-dnb.sh
    - dnb connect shopdb --url https://access.example.com --service zag_… --local-port 15432 -- psql -h 127.0.0.1 -p 15432 -f migrate.sql shop
```

**Kubernetes:** give the pod a token made for DNB, and run `dnb connect` next to your program. The program `dnb` has to be in the container's image: put the lines above into its Dockerfile.

```yaml
spec:
  serviceAccountName: shop
  volumes:
    - name: dnb
      projected:
        sources: [{ serviceAccountToken: { path: token, audience: https://access.example.com, expirationSeconds: 3600 } }]
  containers:
    - name: shop
      volumeMounts: [{ name: dnb, mountPath: /var/run/secrets/dnb }]
```

The issuer and the keys of a cluster:

```bash
kubectl get --raw /.well-known/openid-configuration
kubectl get --raw /openid/v1/jwks
```

A cluster changes its keys rarely, for example when it is set up again. If you pasted them, paste the new ones then.

For **SSH servers and databases** DNB signs in to, the job needs no password for those either: [SSH and databases](ssh-and-databases.md).

### Web apps

The files for [AI agents](ai-agents.md#3-call-an-app) need a client secret, so they don't fit a service without one. A program that can sign its requests itself sends the platform's token to `/oauth2/token` as `client_assertion` (with `client_id` and `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`), together with a DPoP proof. For others, switch off **Require the agent's own key** on the page of the service, and fetch an ordinary token:

```bash
TOKEN=$(dnb token --url https://access.example.com --service zag_…)
curl -H "Proxy-Authorization: Bearer $TOKEN" https://tickets.apps.example.com/api/tickets
```

## If something doesn't work

`dnb` says why it was refused, and so does the audit log.

| You see | Do this |
|---|---|
| *This job may not ask GitHub for a token* | Add `permissions: id-token: write` to the job |
| *The token was made for someone else (audience)* | The audience must be the address of your DNB, without a path |
| *The token is for another job or program* | In brackets is what differs: another branch, repository or service account |
| *The keys of the issuer could not be fetched* | DNB can't reach the issuer: paste its public keys |
| *Access was denied by policy* | It is signed in, but no rule gives it this app |
