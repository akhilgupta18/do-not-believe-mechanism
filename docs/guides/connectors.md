# Connectors

A connector is a small program that links one private network to DNB. Install it inside that network, near the apps.

## What you need

- A Linux machine with Docker, or a Kubernetes cluster, **inside** the network. Two machines are better: if one fails, the other carries on.
- Outgoing HTTPS (port 443) from there to your console address. **No incoming port.**
- From there, the apps' names must resolve and their ports must be reachable.

## Install with Docker

1. In the console, open **Connectors**. Create a group for this network, such as *Berlin office*, and click **Deploy connector**.
2. Choose how many connectors you will run (2) and copy the token. It is valid for 1 hour.
3. On the machine, with the files from `infra/connector-docker/`:

   ```bash
   cd infra/connector-docker
   DNB_CONTROL_PLANE_URL=https://access.example.com DNB_ENROLLMENT_TOKEN=<token> docker compose up -d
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

The chart uses a StatefulSet with a small volume per connector, for its credential.

## What a connector may do

It reaches only the addresses of apps assigned to its group, and refuses everything else, even if DNB were to ask for it. It also refuses cloud metadata addresses such as `169.254.169.254`.

## Upgrade

Set the new `DNB_VERSION` next to the Compose file and run `docker compose pull && docker compose up -d`, or `helm upgrade` with the new chart. Connectors keep their credentials. Older connectors keep working with a newer DNB. **Settings → Version and updates** lists those that lag behind.

## Remove one

**Connectors → connector → Revoke.** It is cut off at once. Then remove the container and its volume.

## Problems

| What you see | What to do |
|---|---|
| The console keeps "waiting for connector" | Check outgoing access from the machine: `curl https://access.example.com/healthz`. If that works, the token may have expired: create a new one |
| Log: `Registration failed` | The token is older than an hour or was used for all its registrations. Create a new one |
| Log: `credential rejected`, the container stops | The connector was revoked or deleted. Remove its volume and register it again |
| Log: `Control plane URL must use https://` | Use the public `https://` address |
| **Test connectivity** fails for an app | Try the address from the connector's machine. Usually a name that doesn't resolve there or a firewall in between |
| It was healthy and is offline now | [Connector offline](../operations.md#connector-offline) |

How it works underneath: [Connector protocol](../connector-model.md).
