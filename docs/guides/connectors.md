# Connectors

A connector is a small program that links one private network to DNB. Install it inside that network, near the apps.

## What you need

- A Linux machine with Docker, or a Kubernetes cluster, **inside** the network. Two machines are better: if one fails, the other carries on.
- Outgoing HTTPS (port 443) from there to your console address. **No incoming port.**
- From there, the apps' names must resolve and their ports must be reachable.

## Install with Docker

1. In the console, open **Connectors** and click **Deploy connector**. Choose **+ Create a new group** for this network, such as *Berlin office*.
2. Choose how many connectors you will run: **2** for the Compose file below (the default is 1, for a single `docker run`). Click **Generate install command**. For the Compose file, copy the token from **Only the token, for Docker Compose** below the command. It is valid for 1 hour and works for exactly that many registrations, so a leaked token can't add an unknown connector.
3. On the machine, with the files from `infra/connector-docker/`:

   ```bash
   cd infra/connector-docker
   echo 'DNB_CONTROL_PLANE_URL=https://access.example.com' > .env      # kept here: every later command needs it
   DNB_ENROLLMENT_TOKEN=<token> docker compose up -d                   # the token is needed this once
   docker compose logs -f     # "registered with control plane", then "connector running"
   ```

   This starts two connectors. On a single machine they protect against a crash, not against losing the machine. For that, run one on each of two machines with the `docker run` command the console shows.
4. The group turns **healthy** in the console within about 10 seconds.

Keep the Docker volumes. Each connector stores its own credential there and doesn't need the token again.

## Install on Kubernetes

Choose **2** connectors in the console before you generate the token: it works for exactly that many registrations.

```bash
helm upgrade --install dnb-connector ./infra/helm/dnb-connector -n dnb-connector --create-namespace \
  --set controlPlaneUrl=https://access.example.com --set enrollmentToken=<token> --set replicas=2
```

The chart uses a StatefulSet with a small volume per connector, for its credential. The token is needed only to register: upgrades work without it. Nothing can connect to the connector (NetworkPolicy); limit where it may connect to with `networkPolicy.egress`. To add replicas later, pass a new token.

## What a connector may do

It reaches only the addresses of apps assigned to its group, and refuses everything else, even if DNB were to ask for it. It also refuses cloud metadata addresses such as `169.254.169.254`, Alibaba Cloud's `100.100.100.200`, Azure's `168.63.129.16` and Google Cloud's `fd20:ce::254`, also when an IPv4 one is written as IPv6.

### Give it a list of its own

The apps of a group come from DNB. If somebody took over DNB, they could name any address in your network. So tell the connector, **on its own computer**, what it may reach. DNB can't change that:

```bash
DNB_ALLOWED_TARGETS=10.20.0.0/16:443,*.corp.internal:443,db1.corp.internal:5432
```

| Entry | Allows |
|---|---|
| `10.20.0.0/16:443`, `[fd12::/64]:443` | Every address of this network, on this port |
| `10.20.0.7:22` | One address |
| `db1.corp.internal:5432` | This name, wherever your DNS leads |
| `*.corp.internal:443` | All names below `corp.internal`, but not `corp.internal` itself |
| `…:8000-8100`, `…:*` | A range of ports, or every port |

- **Docker Compose:** put the line into `.env` and run `docker compose up -d`. **`docker run`:** add `-e DNB_ALLOWED_TARGETS=…`. **Helm:** `allowedTargets`. **Terraform:** `allowed_targets`.
- An app that isn't on the list doesn't open, and **Test connectivity** says so. Add new apps here as well. An app whose address is a name needs an entry with that name, or its addresses must be in a listed network.
- Networks are safest: they are compared with the address that is really dialled. With a name you trust your DNS, too.
- With a mistake in the list, the connector doesn't start, and its log says which entry it is. Without a list it works as before, and **Connectors** shows *No target list of its own*.
- The list replaces no firewall: it limits what DNB can ask for, not what somebody can do who controls the connector's computer.

## Upgrade

**Installed with the `docker run` command from the console?** Replace the container; its volume keeps the credential, so no token is needed. The names are in the command you started it with (`docker ps` shows them):

```bash
docker pull ghcr.io/akhilgupta18/dnb-connector:0.2.0
docker rm -f dnb-connector-berlin-office-1a2b3c      # your name: a group with capitals or spaces gets six more characters
docker run …                  # the same command as before, without DNB_ENROLLMENT_TOKEN and with the new version
```

**With Compose or Helm:** set the new version in `.env` next to the Compose file (`DNB_VERSION=…`, beside `DNB_CONTROL_PLANE_URL`) and run `docker compose pull && docker compose up -d`, or `helm upgrade <release> ./infra/helm/dnb-connector -n dnb-connector --reset-then-reuse-values` from the new release (`helm list -n dnb-connector` shows the release: `dnb-connector-<group>` if you used the console's command). That option keeps your settings and adds the new chart's; with `--reuse-values` a new chart can fail, and without either Helm forgets your settings, the address too. Connectors keep their credentials. The release notes say when connectors must be upgraded too; **Settings → Version and updates** lists those that lag behind.

## Remove one

**Connectors → connector → Revoke.** It is cut off at once. Then remove the container and its volume.

## Problems

| What you see | What to do |
|---|---|
| The console keeps "waiting for connector" | Check outgoing access from the machine: `curl https://access.example.com/healthz`. If that works, the token may have expired: create a new one |
| Log: `Registration failed` | The token is older than an hour or was used for all its registrations. Create a new one |
| Log: `credential rejected`, the container starts again and again | The connector was revoked or deleted. Remove its volume and register it again |
| Log: `Control plane URL must use https://` | Use the public `https://` address |
| **Test connectivity** fails for an app | Try the address from the connector's machine. Usually a name that doesn't resolve there or a firewall in between |
| It was healthy and is offline now | [Connector offline](../outage.md#connector-offline) |

How it works underneath: [Connector protocol](../connector-model.md).
