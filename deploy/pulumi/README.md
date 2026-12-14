# AntiGravity-Remote — Declarative Pulumi Infrastructure (`deploy/pulumi/`)

Declarative TypeScript Infrastructure-as-Code provisioning both zero-cost remote connectivity tracks for `antigravity-remote`:

- **Track A (`src/cloudflare-relay.ts`):** Cloudflare Workers Free confidential Google OIDC attestation broker + zero-SQLite-write hibernating E2EE WSS relay (`deploy/cf-relay-broker`), always live on `*.workers.dev` and optionally bound simultaneously to a `cloudflare.WorkersCustomDomain` (e.g., `relay.example.com`).
- **Track B (`src/gcp-headscale.ts` & `src/headscale-cloud-init.ts`):** Self-hosted Headscale `v0.25.1` + Caddy auto-TLS + Hybrid DERP (embedded region `999` + Tailscale public DERP map) on a **GCP Always Free `e2-micro`** VM (`pd-standard` 20 GB <= 30 GB, regional `STANDARD` network-tier pinned static IPv4, zero public SSH — IAP-only `35.235.240.0/20`, isolated custom VPC, dedicated least-privilege VM SA + Secret Manager), always live on `hs-<ip-dashed>.sslip.io` and optionally paired simultaneously with a Cloudflare DNS-only (`proxied: false`) `A` record (e.g., `hs.example.com`).

---

## Backend Isolation Warning

`Pulumi.yaml` pins a project-scoped Pulumi Cloud backend (`backend.url: https://api.pulumi.com`) intended for your Pulumi organization (e.g. `your-org/prod`).

- **Never run global `pulumi login`** on workstations that use a local file backend in `~/.pulumi/credentials.json` for other projects.
- Authenticate strictly per-shell using `PULUMI_ACCESS_TOKEN`:
  ```pwsh
  $env:PULUMI_ACCESS_TOKEN = "<PULUMI_CLOUD_ACCESS_TOKEN>"
  ```

---

## Prerequisites

1. **Node.js `>=26.0.0`** and **Pulumi CLI v3**.
2. **GCP Application Default Credentials** with permissions on your target project (e.g., `your-gcp-project-id`):
   ```pwsh
   gcloud auth application-default login
   gcloud auth application-default set-quota-project your-gcp-project-id
   ```
3. **Cloudflare API Token** with permissions:
   - `Account -> Workers Scripts: Edit`
   - `Zone -> DNS: Edit` and `Zone -> Workers Routes: Edit` (required only when configuring custom domains)

---

## Two-Phase Zero-Downtime Deployment Workflow

### Phase 1 — Initial Bootstrap (Before Google OAuth Web Client Exists)

Provision the Cloudflare Worker (`*.workers.dev`) and GCP `e2-micro` Headscale VM (`hs-<ip-dashed>.sslip.io`) first so Pulumi outputs the exact Authorized Redirect URIs:

```pwsh
cd deploy/pulumi
npm install
$env:PULUMI_ACCESS_TOKEN = "<PULUMI_CLOUD_ACCESS_TOKEN>"

pulumi stack select -c your-org/prod
pulumi config set gcpProjectId "your-gcp-project-id"
pulumi config set cloudflareAccountId "<32_HEX_CLOUDFLARE_ACCOUNT_ID>"
pulumi config set --secret cloudflareApiToken "<CF_API_TOKEN>"
pulumi config set allowedEmails '["operator@example.com"]'
pulumi preview
pulumi up
```

Inspect the exported redirect URIs:

```pwsh
pulumi stack output oauthRedirectUris --json
```

### Phase 2 — Activate Google OIDC In-Place (Zero VM Recreation, Preserves `db.sqlite`)

1. In Google Cloud Console -> **Google Auth Platform -> Clients -> Create OAuth client ID** (**Web application**), add **every** URI from `oauthRedirectUris` under **Authorized redirect URIs**.
   - Scopes requested are strictly non-sensitive `openid profile email` (no Google App Verification needed).
2. Store the OAuth credentials in Pulumi Cloud stack config and re-apply:
   ```pwsh
   pulumi config set googleClientId "<CLIENT_ID>.apps.googleusercontent.com"
   pulumi config set --secret googleClientSecret "<CLIENT_SECRET>"
   pulumi up
   ```
   - Track A updates Worker secrets via `wrangler secret bulk` over `stdin` (never touching disk or stdout).
   - Track B updates GCE instance metadata in-place (`metadata["ag-headscale-bundle-b64"]`); the VM's `ag-headscale-config-watch.service` long-polls GCE metadata and runs `/usr/local/sbin/apply-headscale-config.sh` within ~2 seconds, updating `/etc/headscale/config.yaml` (`0600 headscale:headscale`) and restarting Headscale **without recreating the VM or losing `/var/lib/headscale/db.sqlite`**.

### Optional — Simultaneous Dual-Mode Custom Domains

Both `*.workers.dev` / `sslip.io` AND your custom domains work simultaneously with zero cutover downtime:

1. Pre-register `https://relay.example.com/v1/auth/callback` and `https://hs.example.com/oidc/callback` on the Google OAuth Web Client (keep the `*.workers.dev` and `sslip.io` URIs intact).
2. Configure the Cloudflare Zone ID and hostnames, then apply:
   ```pwsh
   pulumi config set cloudflareZoneId "<CF_ZONE_ID>"
   pulumi config set customRelayDomain "relay.example.com"
   pulumi config set customHeadscaleDomain "hs.example.com"
   pulumi up
   ```

---

## Configuration Reference

| Key | Required | Default | Notes |
| :--- | :---: | :--- | :--- |
| `gcpProjectId` | Yes | — | GCP project ID (e.g. `your-gcp-project-id`) |
| `gcpRegion` | No | `us-east1` | Always Free eligible US region (`us-west1`, `us-central1`, `us-east1`) |
| `gcpZone` | No | `us-east1-b` | Must belong to `gcpRegion` |
| `gcpMachineType` | No | `e2-micro` | GCP Always Free tier |
| `gcpDiskType` | No | `pd-standard` | GCP Always Free tier |
| `gcpDiskSizeGb` | No | `20` | Always Free ceiling is 30 GB |
| `headscaleVersion` | No | `0.25.1` | Official amd64 `.deb` release (pinned SHA-256 verified) |
| `headscaleMagicDnsBaseDomain` | No | `tailnet.example.internal` | Must differ from Headscale `server_url` domain |
| `cloudflareAccountId` | Yes | — | 32-char Cloudflare Account ID |
| `cloudflareApiToken` | Yes (secret) | — | Passed only to provider & secret env vars |
| `googleClientId` | Phase 2 | — | OAuth 2.0 Web Client ID |
| `googleClientSecret` | Phase 2 (secret) | — | Encrypted in Pulumi state & GCP Secret Manager (fetched by least-privilege VM SA) |
| `enableOidc` | No | auto | Auto-enabled when both `googleClientId` and `googleClientSecret` are set |
| `allowedEmails` | Yes* | `[]` | Authorized Google emails (Track A `ALLOWED_EMAILS`, Track B `oidc.allowed_users` & `group:ag-operators`) |
| `allowedDomains` | No* | `[]` | Optional Workspace domains. Note: Headscale v0.25 evaluates `allowed_domains` AND `allowed_users` together when both are non-empty; keep `[]` when authorizing personal Gmail accounts |
| `acmeEmail` | No | First `allowedEmails` entry | Enables Caddy automatic Let's Encrypt + ZeroSSL dual-CA fallback |
| `cloudflareZoneId` | Optional | — | Required when setting `customRelayDomain` or `customHeadscaleDomain` |
| `customRelayDomain` | Optional | — | Attaches `cloudflare.WorkersCustomDomain` alongside `*.workers.dev` |
| `customHeadscaleDomain` | Optional | — | Creates DNS-only (`proxied: false`) Cloudflare `A` record alongside `sslip.io` |

---

## Rescue Administration via IAP SSH

Public TCP 22 is blocked. Connect strictly through GCP Identity-Aware Proxy:

```pwsh
gcloud compute ssh ag-remote-headscale --project your-gcp-project-id --zone us-east1-b --tunnel-through-iap
```

Useful commands on the VM:

```bash
sudo systemctl status headscale caddy ag-headscale-config-watch
sudo headscale users list
sudo headscale nodes list
sudo /usr/local/sbin/apply-headscale-config.sh --force
```
