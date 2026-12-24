# Connectors

A connector is a small program that links one private network to DNB. Install it inside that network, near the apps.

## What you need

- A Linux machine with Docker, or a Kubernetes cluster, **inside** the network. Two machines are better: if one fails, the other carries on.
- Outgoing HTTPS (port 443) from there to your console address. **No incoming port.**
- From there, the apps' names must resolve and their ports must be reachable.

## Install with Docker

1. In the console, open **Connectors** and click **Deploy connector**. Choose **+ Create a new group** for this network, such as *Berlin office*.
2. Choose how many connectors you will run: **2** for the Compose file below (the default is 1, for a single `docker run`). Click **Generate install command**. For the Compose file, copy the token out of the command (after `DNB_ENROLLMENT_TOKEN=`). It is valid for 1 hour and works for exactly that many registrations, so a leaked token can't add an unknown connector.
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

```bash
helm upgrade --install dnb-connector ./infra/helm/dnb-connector -n dnb-connector --create-namespace \
  --set controlPlaneUrl=https://access.example.com --set enrollmentToken=<token> --set replicas=2
```

The chart uses a StatefulSet with a small volume per connector, for its credential. The token is needed only to register: upgrades work without it. Nothing can connect to the connector (NetworkPolicy); limit where it may connect to with `networkPolicy.egress`. To add replicas later, pass a new token.

## What a connector may do

It reaches only the addresses of apps assigned to its group, and refuses everything else, even if DNB were to ask for it. It also refuses cloud metadata addresses such as `169.254.169.254`, Alibaba Cloud's `100.100.100.200`, Azure's `168.63.129.16` and Google Cloud's `fd20:ce::254`, also when an IPv4 one is written as IPv6.

## Upgrade

**Installed with the `docker run` command from the console?** Replace the container; its volume keeps the credential, so no token is needed. The names are in the command you started it with (`docker ps` shows them):

```bash
docker pull ghcr.io/akhilgupta18/dnb-connector:0.2.0
docker rm -f dnb-connector-berlin-office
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
