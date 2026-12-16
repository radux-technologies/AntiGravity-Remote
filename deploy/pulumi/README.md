# AntiGravity-Remote — Pure-GCP Declarative Pulumi Infrastructure (`deploy/pulumi/`)

100% **Google Cloud Platform (`@pulumi/gcp`)** declarative TypeScript Infrastructure-as-Code provisioning both remote connectivity tracks for `antigravity-remote` `v4.0.0`—with zero Cloudflare Workers, zero Wrangler CLI, and zero `@pulumi/command` side effects.

## Modular `ComponentResource` Architecture

- **`AgRemoteFoundation` (`src/components/foundation.ts`):** Enables required GCP APIs, creates (on `stable`) or reuses (on `canary` via `shareNetworkWithStable: true`) the isolated VPC & subnet, provisions the Artifact Registry Docker repository (`ag-remote-images`), creates least-privilege Service Accounts (`broker`, `relay`), and reserves deterministic static external (`STANDARD` network tier) and internal VPC IPs for the Relay Gateway before Cloud Run starts (eliminating circular dependencies).
- **`AgRemoteAuthBroker` (`src/components/auth-broker.ts`):** Provisions the Track A Control Plane—serverless **Cloud Run v2** (`*.run.app`) with **Direct VPC Egress** (`PRIVATE_RANGES_ONLY`, `$0` fixed connector fee), **Firestore (Native Mode)** in `europe-west2` (`(default)` on `stable`, `ag-remote-canary` on `canary`) with 8 native server-side TTL `gcp.firestore.Field` policies + 2 composite `gcp.firestore.Index` definitions, **Cloud KMS** (`EC_SIGN_ED25519`, `ASYMMETRIC_SIGN`, `SOFTWARE`, `deletionPolicy: "PREVENT"` + `protect: true` on `stable`; `"ABANDON"` on `canary`), and GCP Secret Manager for the Google OAuth client secret.
- **`AgRemoteRelayGateway` (`src/components/relay-gateway.ts`):** Provisions the Track A Data Plane—an auto-healed **Container-Optimized OS (`cos-cloud/cos-stable`)** Stateful Managed Instance Group (`gcp.compute.PerInstanceConfig` preserving both static `STANDARD`-tier external IP and static internal VPC IP `10.240.2.10`/`10.240.2.11`, `e2-small` on `stable`, `e2-micro` on `canary`) running Caddy Auto-TLS (`relay-<ip-dashed>.sslip.io`) in front of the pinned `relay-gateway` container (`:8080` public, `:8089` private VPC OIDC-authenticated `/internal/disconnect`).
- **`AgRemoteHeadscale` (`src/components/headscale.ts` & `src/headscale-cloud-init.ts`):** Provisions Track B on `stable` (skipped automatically on `canary` via `deployHeadscale: false`)—self-hosted Headscale `v0.25.1` + Caddy auto-TLS (`hs-<ip-dashed>.sslip.io`) + Hybrid DERP on a GCP `e2-micro` VM (`europe-west2-b`, `pd-standard` 20 GB, regional `STANDARD` static IPv4, IAP-only SSH `35.235.240.0/20`), plus **Litestream** continuous SQLite WAL replication to a private versioned GCS bucket (`<projectId>-ag-headscale-backup`).
- **`AgRemoteGithubCi` (`src/components/github-ci.ts`):** Provisions 100% keyless GitHub Actions **Workload Identity Federation (WIF)** (`ag-remote-github-pool`, OIDC provider locked strictly to `radux-technologies/AntiGravity-Remote`, and `ag-remote-ci` SA) on `stable`—zero long-lived GCP JSON keys.
- **`AgRemoteDns` (`src/components/dns.ts`):** Optional 100% **Google Cloud DNS** (`gcp.dns.RecordSet`) + `gcp.cloudrun.DomainMapping` for custom hostnames alongside zero-domain defaults (`*.run.app` and `*.sslip.io`).

---

## Backend Isolation Warning

`Pulumi.yaml` pins a project-scoped Pulumi Cloud backend (`backend.url: https://api.pulumi.com`).

- **Never run global `pulumi login`** on workstations that use a local file backend in `~/.pulumi/credentials.json` for other projects.
- Authenticate strictly per-shell using `PULUMI_ACCESS_TOKEN`:
  ```pwsh
  $env:PULUMI_ACCESS_TOKEN = "<PULUMI_CLOUD_ACCESS_TOKEN>"
  ```

---

## Prerequisites

1. **Node.js `>=26.0.0`** and **Pulumi CLI v3**.
2. **GCP Application Default Credentials** (local interactive runs) or **GitHub Actions Workload Identity Federation (WIF)** (CI/CD — zero long-lived SA JSON keys):
   ```pwsh
   gcloud auth application-default login
   gcloud auth application-default set-quota-project <YOUR_GCP_PROJECT_ID>
   ```
3. **Container Images in GCP Artifact Registry:** CI builds and pushes immutable `@sha256:...` digests for `auth-broker` and `relay-gateway` automatically via `.github/workflows/canary.yml` and promotes exact digests to `stable` via `.github/workflows/release.yml`. For manual first-time local deploys, build and push both Dockerfiles from `deploy/gcp-broker/` after creating the Artifact Registry repo.

---

## Live Upgrade Runbook: Preserving Existing `homelab` Headscale VM (`homelab` -> `stable`)

If you already deployed the live Track B Headscale VM under `radux-technologies/antigravity-remote-infra/homelab`, all 14 existing GCP resources (`ag-remote-compute-api`, `ag-remote-secretmanager-api`, VPC, subnet, Headscale SA, static IP, 4 firewalls, 3 OIDC Secret Manager resources, and `ag-remote-headscale-vm`) carry explicit `aliases: [{ parent: pulumi.rootStackResource }]` on `stable` and retain the root provider logical name `ag-remote-gcp-provider`.

1. **Rename the live stack in-place (preserves Pulumi state & zero VM recreation):**
   ```pwsh
   cd deploy/pulumi
   npm install
   $env:PULUMI_ACCESS_TOKEN = "<PULUMI_CLOUD_ACCESS_TOKEN>"
   pulumi stack select radux-technologies/antigravity-remote-infra/homelab
   pulumi stack rename stable
   ```
2. **Remove retired Cloudflare config keys and set pure-GCP `stable` config:**
   ```pwsh
   pulumi config rm cloudflareAccountId
   pulumi config rm cloudflareApiToken
   pulumi config set channel stable
   pulumi config set deployHeadscale true
   pulumi config set enableLitestreamBackup true
   # Pin built Artifact Registry image digests (or let CI pass them via --config):
   pulumi config set brokerImageDigest "europe-west2-docker.pkg.dev/<PROJECT_ID>/ag-remote-images/auth-broker@sha256:<DIGEST>"
   pulumi config set relayImageDigest "europe-west2-docker.pkg.dev/<PROJECT_ID>/ag-remote-images/relay-gateway@sha256:<DIGEST>"
   ```
3. **Verify zero replacement on `ag-remote-headscale-vm` before applying:**
   ```pwsh
   pulumi preview --diff
   ```
   Confirm `ag-remote-headscale-vm` shows **in-place update (`~`) only** (updating `metadata["ag-headscale-bundle-b64"]` to start Litestream WAL replication to GCS—never `-+` replace, preserving `/var/lib/headscale/db.sqlite`), while the retired Cloudflare Worker resources are cleanly removed and the new Cloud Run v2 + Firestore + Cloud KMS + COS Relay Gateway resources are created.
4. **Apply and update Google OAuth Authorized Redirect URIs:**
   ```pwsh
   pulumi up
   pulumi stack output oauthRedirectUris --json
   ```
   Add the new Cloud Run `https://ag-remote-broker-<hash>-ue.a.run.app/v1/auth/callback` URI to your Google Cloud OAuth 2.0 Web Client (keeping the existing Headscale `https://hs-<ip>.sslip.io/oidc/callback` URI intact).

---

## Deploying the Isolated `canary` Stack (Track A Only)

The `canary` stack shares `stable`'s VPC & subnet (`shareNetworkWithStable: true`), skips Headscale (`deployHeadscale: false`), and creates an isolated Cloud Run service, isolated Firestore database (`ag-remote-canary`), isolated Cloud KMS KeyRing (`deletionPolicy: "ABANDON"`), and isolated `e2-micro` COS Relay MIG (`10.240.0.11`):

```pwsh
cd deploy/pulumi
$env:PULUMI_ACCESS_TOKEN = "<PULUMI_CLOUD_ACCESS_TOKEN>"

pulumi stack init canary
pulumi config set channel canary
pulumi config set deployHeadscale false
pulumi config set shareNetworkWithStable true
pulumi config set gcpProjectId "<YOUR_GCP_PROJECT_ID>"
pulumi config set allowedEmails '["operator@example.com"]'
pulumi config set brokerImageDigest "europe-west2-docker.pkg.dev/<PROJECT_ID>/ag-remote-images/auth-broker@sha256:<DIGEST>"
pulumi config set relayImageDigest "europe-west2-docker.pkg.dev/<PROJECT_ID>/ag-remote-images/relay-gateway@sha256:<DIGEST>"
pulumi preview
pulumi up
```

Then add `pulumi stack output oauthRedirectUris --json` to your Google Cloud OAuth 2.0 Web Client and activate OIDC in Phase 2:

```pwsh
pulumi config set googleClientId "<CLIENT_ID>.apps.googleusercontent.com"
pulumi config set --secret googleClientSecret "<CLIENT_SECRET>"
pulumi up
```

---

## Optional — 100% Google Cloud DNS Custom Domains

Zero-domain defaults (`*.run.app` and `*.sslip.io`) work automatically out of the box. To attach custom hostnames simultaneously with zero cutover downtime:

1. Pre-register `https://broker.example.com/v1/auth/callback` (and `https://hs.example.com/oidc/callback` on `stable`) on your Google OAuth Web Client while keeping the `*.run.app` and `*.sslip.io` URIs intact.
2. Configure your existing Google Cloud DNS Managed Zone name and custom hostnames:
   ```pwsh
   pulumi config set gcpDnsZoneName "example-zone"
   pulumi config set customBrokerDomain "broker.example.com"
   pulumi config set customRelayDomain "relay.example.com"
   pulumi config set customHeadscaleDomain "hs.example.com"   # stable only
   pulumi up
   ```

---

## Configuration Reference

| Key | Required | Default | Notes |
| :--- | :---: | :--- | :--- |
| `channel` | No | `stable` | `stable` (Track A + Track B Headscale) or `canary` (Track A only, suffixed `-canary`) |
| `gcpProjectId` | Yes | — | Target GCP project ID |
| `gcpRegion` | No | `europe-west2` | Target GCP region (London, UK South East) |
| `gcpZone` | No | `europe-west2-b` | Must belong to `gcpRegion` |
| `deployHeadscale` | No | `true` (`false` on `canary`) | Provisions Track B Headscale VM + Litestream GCS bucket |
| `shareNetworkWithStable` | No | `false` (`true` on `canary`) | Looks up existing `sharedVpcName` / `sharedSubnetName` instead of creating a new VPC |
| `sharedVpcName` | No | `ag-remote-headscale-vpc` | Shared VPC name |
| `sharedSubnetName` | No | `ag-remote-subnet-euw2` | Shared regional subnet name (`10.240.2.0/24`) |
| `artifactRepoId` | No | `ag-remote-images` | GCP Artifact Registry Docker repository ID |
| `brokerImageDigest` | CI/Prod | `.../auth-broker:latest` | Pinned Artifact Registry image ref (`@sha256:...` recommended) |
| `relayImageDigest` | CI/Prod | `.../relay-gateway:latest` | Pinned Artifact Registry image ref (`@sha256:...` recommended) |
| `firestoreLocation` | No | `europe-west2` | Firestore Native location (London regional, 3-zone HA, Always Free eligible) |
| `firestoreDatabaseId` | No | `(default)` / `ag-remote-canary` | Firestore database name per channel |
| `relayMachineType` | No | `e2-small` (`e2-micro` on `canary`) | COS Relay Stateful MIG machine type |
| `relayReplicas` | No | `1` | MIG target size (`1`–`3`) |
| `relayInternalIp` | No | `10.240.2.10` (`10.240.2.11` on `canary`) | Reserved private VPC IPv4 for `:8089` Direct VPC Egress disconnect |
| `enableGithubWif` | No | `true` (`false` on `canary`) | Provisions declarative GitHub Actions keyless WIF pool/provider + `ag-remote-ci` SA |
| `maxCallersPerHost` | No | `16` | Max concurrent caller WebSockets per connected host |
| `gcpMachineType` | No | `e2-micro` | Headscale VM machine type (Always Free) |
| `gcpDiskType` | No | `pd-standard` | Headscale boot disk type (Always Free) |
| `gcpDiskSizeGb` | No | `20` | Headscale boot disk size (`<= 30 GB` Always Free ceiling) |
| `headscaleVersion` | No | `0.25.1` | Official amd64 `.deb` release (SHA-256 verified) |
| `headscaleMagicDnsBaseDomain` | No | `tailnet.example.internal` | Must differ from Headscale `server_url` domain |
| `enableLitestreamBackup` | No | `true` | Enables continuous Headscale SQLite WAL replication to private GCS bucket |
| `googleClientId` | Phase 2 | — | Google OAuth 2.0 Web Client ID |
| `googleClientSecret` | Phase 2 (secret) | — | Encrypted in Pulumi state & GCP Secret Manager |
| `enableOidc` | No | auto | Auto-enabled when both `googleClientId` and `googleClientSecret` are set |
| `allowedEmails` | Yes* | `[]` | Authorized Google emails (Track A `ALLOWED_EMAILS` & Track B `oidc.allowed_users`) |
| `allowedDomains` | No* | `[]` | Optional Google Workspace domains (keep `[]` for personal Gmail accounts) |
| `acmeEmail` | No | First `allowedEmails` entry | Contact email for Caddy Auto-TLS (Let's Encrypt + ZeroSSL) |
| `gcpDnsZoneName` | Optional | — | Required when configuring any `custom*Domain` |
| `customBrokerDomain` | Optional | — | Cloud Run `DomainMapping` + Cloud DNS record |
| `customRelayDomain` | Optional | — | Cloud DNS `A` record pointing to `relayIp` |
| `customHeadscaleDomain` | Optional | — | Cloud DNS `A` record pointing to `headscaleIp` |

## Stack Outputs

| Output | Description |
| :--- | :--- |
| `brokerUrl` / `brokerRunUrl` | Effective AuthBroker HTTPS origin (custom domain if set, else Cloud Run `*.run.app`) |
| `relayUrl` / `relaySslipUrl` / `relayIp` | Effective COS Relay Gateway HTTPS origin (`relay-<ip>.sslip.io` or custom domain) and static IPv4 |
| `relayInternalUrl` | Private VPC `:8089` disconnect URL reached by Cloud Run via Direct VPC Egress |
| `firestoreDatabase` / `kmsKeyName` / `artifactRegistryUrl` | Provisioned GCP control-plane state, KMS signing key, and Artifact Registry base path |
| `headscaleUrl` / `headscaleIp` / `headscaleBackupBucket` | Track B Headscale URL, static IPv4, and Litestream GCS backup bucket (`null` on `canary`) |
| `oauthRedirectUris` | Complete list of exact Authorized Redirect URIs to register on the Google OAuth 2.0 Web Client |

---

## Testing & Rescue Administration via IAP SSH

Run pure-GCP Pulumi unit tests (mocked providers, zero cloud credentials required):

```pwsh
cd deploy/pulumi
npm run typecheck
npm test
```

Public TCP 22 is blocked across all VMs. Connect strictly through GCP Identity-Aware Proxy (IAP):

```pwsh
# Track B Headscale VM (stable)
gcloud compute ssh ag-remote-headscale --project <YOUR_GCP_PROJECT_ID> --zone europe-west2-b --tunnel-through-iap

# Track A COS Relay Gateway (find MIG instance name first)
gcloud compute instances list --project <YOUR_GCP_PROJECT_ID> --filter="name~ag-remote-relay"
gcloud compute ssh <RELAY_INSTANCE_NAME> --project <YOUR_GCP_PROJECT_ID> --zone europe-west2-b --tunnel-through-iap
```

Useful commands on the Headscale VM:

```bash
sudo systemctl status headscale caddy litestream ag-headscale-config-watch
sudo headscale users list
sudo headscale nodes list
# Disaster-recovery SQLite restore from GCS via Litestream:
sudo systemctl stop headscale litestream
sudo litestream restore -if-replica-exists -o /var/lib/headscale/db.sqlite gcs://<PROJECT_ID>-ag-headscale-backup/headscale/db.sqlite
sudo systemctl start headscale litestream
```
