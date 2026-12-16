# AntiGravity-Remote — GCP Split-Origin Track A Backend (`deploy/gcp-broker/`)

Pure Node.js 26 Active LTS (`>=26.0.0`) implementation of **Track A** (`AuthBroker` + `RelayGateway`) running 100% on Google Cloud Platform with zero Cloudflare Workers or Wrangler dependencies.

---

## Split-Origin Architecture (`v4.0.0`)

Track A separates bursty serverless control-plane traffic from long-lived WebSocket tunnels so both tiers run on ideal GCP primitives:

```mermaid
flowchart LR
    Client["Local Hub / Remote HostDaemon"] -->|HTTPS Control Plane| Broker["AuthBroker (Cloud Run v2, *.run.app)"]
    Broker -->|ACID State + Native TTL| FS[("Firestore Native Mode")]
    Broker -->|PureEdDSA Ed25519 Sign| KMS["Cloud KMS (EC_SIGN_ED25519)"]
    Broker -->|Direct VPC Egress OIDC :8089| Relay["RelayGateway (COS MIG + Caddy Auto-TLS)"]
    Client -->|WSS E2EE Relay + SwarmBoard HTTPS| Relay
    Relay -.->|JWKS Cache Fetch| Broker
    Relay -->|SwarmBoard Post Persistence| FS
```

### 1. Control Plane — `AuthBroker` (Cloud Run v2, `Dockerfile.broker`)

- **Authentication & Attestation:** Confidential Google OAuth 2.0 OIDC PKCE + headless 8-char short-code login (`/v1/auth/start`, `/v1/auth/callback`, `/v1/auth/poll`, `/v1/auth/session`, `/v1/auth/logout`, `/v1/auth/attest`).
- **Cloud KMS Signing (`EC_SIGN_ED25519`):** Signs 30-day `BrokerIdentityAttestation` (`agba1.`), short-lived `RelayConnectTicket` (`agrt1.`), and `SwarmConnectTicket` (`agst1.`) using PureEdDSA inside GCP Cloud KMS—private signing keys never leave Cloud KMS. Publishes all active `ENABLED` key versions at `/.well-known/jwks.json` for zero-downtime key rotation.
- **Split-Origin Cryptographic Binding:** Every `agrt1.` and `agst1.` ticket cryptographically signs the authorized `relayOrigin` (plus `aud`, `jti`, `hostId`/`swarmId`, and short TTL). Clients verify the ticket signature against the pinned broker JWKS before dialing the Relay Gateway.
- **Registry & Instant Revocation:** Stores sessions, hosts, revocations, and zero-knowledge `SwarmRegistry` entries in **Firestore (Native Mode)** with native server-side TTL cleanup. On `POST /v1/revoke` (or host revocation), `AuthBroker` immediately invokes `RelayGateway`'s private VPC `:8089` `/internal/disconnect` endpoint over Cloud Run Direct VPC Egress (`PRIVATE_RANGES_ONLY`) authenticated with a GCP OIDC ID token (`BROKER_SA_EMAIL`).

### 2. Data Plane — `RelayGateway` (Container-Optimized OS MIG + Caddy Auto-TLS, `Dockerfile.relay`)

- **Zero-DB-Write Binary E2EE Relay (`/v1/relay/host`, `/v1/relay/connect`):** Multiplexes long-lived WebSocket tunnels for `HostDaemon` and `LocalHub` clients (`X25519` + `AES-256-GCM` ciphertext only; the gateway never sees plaintext). Verifies broker-signed `agrt1.` tickets against cached `/.well-known/jwks.json` (with automatic one-shot refresh on unknown `kid`), enforces single-use `jti` replay protection and `MAX_CALLERS_PER_HOST` backpressure, and performs zero Firestore writes on the frame hot path.
- **E2EE Distributed Swarm Board (`/v1/swarm/:swarmId/posts`, `/v1/swarm/:swarmId/members`, `/v1/swarm/:swarmId/ws`):** Verifies broker-signed `agst1.` tickets, persists opaque ciphertext posts into Firestore (`swarm_posts` collection with native TTL), and broadcasts real-time post notifications to connected swarm WebSockets.
- **Private VPC Control Listener (`:8089`):** Never exposed publicly (restricted by GCP VPC firewall to the subnet CIDR). Verifies GCP OIDC Bearer ID tokens (`expectedAudience` + `expectedBrokerSaEmail`) before disconnecting revoked hosts or peers immediately.

---

## Endpoints Summary

| Plane | Method & Path | Purpose |
| :--- | :--- | :--- |
| **AuthBroker** | `GET /health` | Liveness & metadata (`version`, `channel`, `relayOrigin`) |
| **AuthBroker** | `GET /.well-known/jwks.json` | Ed25519 public JWKS (all `ENABLED` Cloud KMS key versions) |
| **AuthBroker** | `POST /v1/auth/start`, `GET /v1/auth/callback`, `GET /v1/auth/poll`, `POST /v1/auth/session`, `POST /v1/auth/logout`, `POST /v1/auth/attest` | Google OIDC login & 30-day Ed25519 identity attestation |
| **AuthBroker** | `POST /v1/hosts/register`, `GET /v1/hosts`, `POST /v1/relay/ticket` | Host discovery registry & split-origin `agrt1.` relay ticket issuance |
| **AuthBroker** | `POST /v1/swarms`, `GET /v1/swarms`, `POST /v1/swarm/ticket` | Zero-knowledge X25519 swarm registry & split-origin `agst1.` board ticket issuance |
| **AuthBroker** | `POST /v1/revoke` | Record revocation in Firestore + trigger immediate VPC `:8089` relay disconnect |
| **RelayGateway** | `GET /health` | Public liveness probe (used by GCP MIG auto-healer on `:8080`) |
| **RelayGateway** | `WS /v1/relay/host`, `WS /v1/relay/connect` | Zero-DB-write E2EE WebSocket relay tunnels |
| **RelayGateway** | `GET/POST /v1/swarm/:id/posts`, `GET/POST /v1/swarm/:id/members`, `WS /v1/swarm/:id/ws` | E2EE Swarm Board ciphertext storage & WebSocket fan-out |
| **RelayGateway (VPC `:8089`)** | `POST /internal/disconnect` | Private IAM/OIDC-authenticated instant host/peer WebSocket teardown |

---

## Environment Variables

### `AuthBroker` (`src/broker/index.ts`)

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `PORT` | No | `8080` | HTTP listen port (Cloud Run injects `PORT=8080`) |
| `CHANNEL` | No | `stable` | Release channel (`stable` or `canary`) |
| `BROKER_PUBLIC_ORIGIN` | No | Request origin | Explicit canonical public broker URL (recommended for custom domains) |
| `RELAY_PUBLIC_ORIGIN` | Yes | — | Public HTTPS origin of the paired Relay Gateway signed into tickets |
| `RELAY_INTERNAL_URL` | No | — | Private VPC `:8089` URL of the Relay Gateway (e.g., `http://10.240.0.10:8089`) |
| `KMS_CRYPTO_KEY_NAME` | Prod | — | Full Cloud KMS CryptoKey resource path (`projects/.../cryptoKeys/...`) |
| `LOCAL_BROKER_SIGNING_KEY_PEM` | Dev only | Ephemeral | Local Ed25519 PEM used only when `KMS_CRYPTO_KEY_NAME` is unset |
| `GCP_PROJECT` / `GOOGLE_CLOUD_PROJECT` | Prod | ADC default | GCP project ID for Firestore |
| `FIRESTORE_DATABASE_ID` | No | `(default)` | Firestore database name (`(default)` on `stable`, `ag-remote-canary` on `canary`) |
| `GOOGLE_CLIENT_ID` | Phase 2 | — | Google OAuth 2.0 Web Client ID |
| `GOOGLE_CLIENT_SECRET` | Phase 2 | — | Google OAuth 2.0 Web Client Secret (mounted via GCP Secret Manager) |
| `ALLOWED_EMAILS` | Yes* | — | Comma-separated authorized operator emails |
| `ALLOWED_DOMAINS` | No* | — | Optional comma-separated Google Workspace domains |
| `ATTESTATION_TTL_SEC` | No | `2592000` | Broker attestation lifetime in seconds (30 days) |
| `RELAY_TICKET_TTL_SEC` | No | `120` | Relay/Swarm connect ticket lifetime in seconds |
| `INTERNAL_STATIC_AUTH_TOKEN` | Dev only | — | Local test override replacing GCP OIDC ID token signing |

### `RelayGateway` (`src/relay/index.ts`)

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `PORT` | No | `8080` | Public HTTP/WS listener (fronted by Caddy Auto-TLS `:443`) |
| `INTERNAL_PORT` | No | `8089` | Private VPC HTTP listener for `/internal/disconnect` |
| `CHANNEL` | No | `stable` | Release channel (`stable` or `canary`) |
| `BROKER_PUBLIC_ORIGIN` | Yes | — | Public HTTPS origin of `AuthBroker` (used to fetch `/.well-known/jwks.json`) |
| `RELAY_PUBLIC_ORIGIN` | Yes | — | Canonical public HTTPS origin verified against ticket `relayOrigin` claims |
| `RELAY_INTERNAL_AUDIENCE` | Prod | — | Expected GCP OIDC token `aud` claim on `:8089` |
| `BROKER_SA_EMAIL` | Prod | — | Expected GCP Service Account email of `AuthBroker` on `:8089` |
| `FIRESTORE_DATABASE_ID` | No | `(default)` | Firestore database name for `swarm_posts` persistence |
| `MAX_CALLERS_PER_HOST` | No | `16` | Maximum concurrent caller WebSockets per connected host |
| `INTERNAL_STATIC_AUTH_TOKEN` | Dev only | — | Local test override replacing GCP OIDC ID token verification |

---

## Local Development, Testing & Container Builds

```pwsh
cd deploy/gcp-broker
npm install
npm run typecheck
npm test
```

Both Dockerfiles use a multi-stage Node.js 26 Active LTS (`node:26-slim`) build running as a non-root user:

```pwsh
# Build locally (CI pushes immutable @sha256:... digests to GCP Artifact Registry)
docker build -f Dockerfile.broker -t ag-remote-auth-broker:local .
docker build -f Dockerfile.relay  -t ag-remote-relay-gateway:local .
```

For full declarative GCP deployment (Cloud Run v2, Firestore Native + TTL policies, Cloud KMS, COS Relay MIG + Caddy, Headscale + Litestream GCS backup, and optional Google Cloud DNS), see [deploy/pulumi/README.md](../pulumi/README.md).
