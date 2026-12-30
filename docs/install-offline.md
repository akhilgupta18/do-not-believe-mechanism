# Install without internet access

For a server that must not reach the internet, or doesn't trust it. You prepare one file on another computer and carry it over. DNB itself needs nothing from outside: it asks nobody for permission, updates or addresses.

```mermaid
flowchart LR
  A["Computer with<br/>internet"] -->|"makes one file"| B["The bundle:<br/>images, files, guides"]
  B -->|"USB stick,<br/>file transfer"| C["Your server,<br/>no internet"]
  D["Your certificate<br/>authority"] -->|"certificate"| C
```

## Have this ready

- **A computer with internet** and Docker 28 or later, with the same kind of processor as the server, or name the other one in step 1.
- **The server**, as for [the ordinary installation](install.md#have-this-ready), with Docker and the Compose plugin installed. 5 GB of free space for the images.
- **Two names** in your own DNS, both pointing to the server: one for the console, such as `access.corp.example`, and `*.apps.corp.example` for the apps. [How to choose them](install.md#1-choose-two-names).
- **A certificate** for both, from your company's certificate authority. People's computers must trust that authority already.

## 1. Make the bundle

On the computer with internet:

```bash
git clone --branch v0.1.0 https://github.com/akhilgupta18/do-not-believe-mechanism.git dnb
cd dnb
scripts/offline-bundle.sh                              # for this computer's kind of processor
scripts/offline-bundle.sh --platform linux/arm64       # or for another one
```

It prints the name of the file and its checksum. Add `--programs <folder>` to take the programs `dnb` and `dnb-agent` along, downloaded from the [release](https://github.com/akhilgupta18/do-not-believe-mechanism/releases). Check them before, because that needs the internet: the command is in [Get the programs](guides/devices.md#1-get-the-programs). The checksums in the bundle only prove that nothing changed after it was made.

## 2. Unpack it on the server

```bash
sha256sum dnb-offline-0.1.0-linux-amd64.tar            # the same as in step 1?
tar xf dnb-offline-0.1.0-linux-amd64.tar && cd dnb-offline-0.1.0-linux-amd64
sha256sum -c --quiet SHA256SUMS                        # says nothing if all is well
```

## 3. Put your certificate there

```bash
cd infra/single-server && mkdir -p certs
cp /path/to/certificate-with-chain.pem certs/fullchain.pem
cp /path/to/private-key.pem certs/privkey.pem
sudo chown 10001 certs/privkey.pem && sudo chmod 400 certs/privkey.pem
```

`fullchain.pem` holds your certificate first and then those that signed it. It must be for the console's name **and** for `*.` with the apps' name. The gateway runs as user 10001 and has to read the key.

**Renewing it:** replace both files. The gateway notices within half a minute, without a restart. If the new files don't fit together, it says so in `docker compose logs gateway` and keeps the old certificate.

Your authority speaks ACME (step-ca, for example)? Then you need no certificate files: write `ACME_DIRECTORY=https://…` into `.env.example` before step 4. The gateway has to trust that authority: put its `ca.pem` next to `docker-compose.yml`, and into `docker-compose.override.yml`: `services: { gateway: { environment: { SSL_CERT_FILE: /etc/dnb/ca.pem }, volumes: ["./ca.pem:/etc/dnb/ca.pem:ro"] } }`.

## 4. Run the setup

```bash
./setup.sh --offline
```

It asks the same questions as [the ordinary setup](install.md#3-run-the-setup), loads the images from the bundle and downloads nothing. Open the link it prints, and go on with [Set it up](guides/administrator.md).

## Connectors

On each machine for a connector, load the images from the same bundle first: `docker load -i images.tar.gz`. The command from the console then finds them. If your certificate authority is not a public one, tell the connector about it: [Trust your own certificate authority](configuration.md#trust-your-own-certificate-authority).

## What is different without internet

| | |
|---|---|
| **Upgrade** | Make a backup first, from the old folder. Make a bundle of the new version, unpack it into a new folder, and load its images (`docker load -i images.tar.gz`). From the old folder `infra/single-server`, copy what is yours (`sudo cp -a`, so that the gateway can still read its key): `.env`, the folder `certs`, and `docker-compose.override.yml` with the files it names (such as `ca.pem`). Set `DNB_VERSION` in `.env` to the new version. Then follow [Upgrade](operations.md#upgrade-one-server) in the new folder, without `git` and `docker compose pull` |
| **Known holes in this version** | Import the signed release file by hand once a month: [Updates](operations.md#updates) |
| **Sign-in, mail, alerts** | A provider, mail server and log system inside your network. [Keycloak](what-you-need.md#sign-in) works well; Slack, Teams, CrowdStrike and Intune are out of reach |
| **Rules about countries** | A [country file](guides/policies.md#rules-about-countries) from a folder, not an address |
| **Backups** | On the server, and in an S3 storage of your own, if you have one |

## Your own registry, and Kubernetes

Where servers may reach a registry of yours, load the bundle on one computer, then tag and push the images there:

```bash
docker load -i images.tar.gz
for i in api connector backup gateway; do
  docker tag ghcr.io/akhilgupta18/dnb-$i:0.1.0 registry.corp.example/dnb-$i:0.1.0
  docker push registry.corp.example/dnb-$i:0.1.0
done
```

The Helm charts and the plain manifests are in the bundle too (`infra/helm`, `infra/kubernetes`). For DNB's chart, set `image.repository` to `registry.corp.example/dnb-api` (and `backup.image.repository`), for the connector's chart to `registry.corp.example/dnb-connector`; in the plain manifests, change the `image:` lines. Envoy Gateway and cert-manager are not in the bundle. The rest is as in [Install on Kubernetes](install-kubernetes.md).
