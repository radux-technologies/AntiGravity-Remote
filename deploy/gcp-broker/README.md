# AntiGravity-Remote — GCP Split-Origin Track A Backend (`deploy/gcp-broker/`)

Pure Node.js 26 Active LTS (`>=26.0.0`) implementation of **Track A** (`AuthBroker` + `RelayGateway`) running 100% on Google Cloud Platform with zero Cloudflare Workers or Wrangler dependencies.

---

## Split-Origin Architecture

Track A separates bursty serverless control-plane traffic from long-lived WebSocket tunnels so both tiers run on ideal GCP primitives:

```mermaid
flowchart LR
    Client["Local Hub / Remote HostDaemon"] -->|HTTPS Control Plane| Broker["AuthBroker (Cloud Run v2, *.run.app)"]
    Broker -->|ACID State + Native TTL| FS[("Firestore Native Mode")]
    Broker -->|PureEdDSA Ed25519 Sign| KMS["Cloud KMS (EC_SIGN_ED25519)"]
    Broker -->|Direct VPC Egress OIDC :8089| Relay["RelayGateway (COS MIG + Caddy Auto-TLS)"]
    Broker -.->|Optional HTTPS Admin API| HS["Headscale v0.25.1+ (Track B)"]
    Client -->|WSS E2EE Relay + SwarmBoard HTTPS| Relay
    Relay -.->|JWKS Cache Fetch| Broker
    Relay -->|SwarmBoard Post Persistence| FS
```

### 1. Control Plane — `AuthBroker` (Cloud Run v2, `Dockerfile.broker`)

- **Authentication & Attestation:** Confidential Google OAuth 2.0 OIDC PKCE + headless 8-char short-code login (`POST /v1/auth/start`, `GET/POST /v1/auth/authorize`, `GET/POST /v1/auth/device`, `GET /v1/auth/callback`, `POST /v1/auth/poll`). Strict zero-token-custody: extracts only `id_token` and discards access/refresh tokens immediately.
- **Cloud KMS Signing (`EC_SIGN_ED25519`):** Signs 30-day `GoogleOidcBrokerAttestation` objects, short-lived `RelayConnectTicket` (`agrt1.`), and `SwarmConnectTicket` (`agst1.`) using PureEdDSA inside GCP Cloud KMS—private signing keys never leave Cloud KMS. Publishes all active `ENABLED` key versions at `/.well-known/ag-broker-jwks.json` for zero-downtime key rotation.
- **Split-Origin Cryptographic Binding:** Every `agrt1.` and `agst1.` ticket cryptographically signs the authorized `relayOrigin` (plus `jti`, `targetHostId`/`swarmId`, `peerHostId`, and short TTL). Clients verify the ticket signature against the pinned broker JWKS before dialing the Relay Gateway.
- **Registry, Management & Instant Revocation:** Stores hosts (including A2A `1.x` `supportedInterfaces[]`, optional `a2aVersion`, and `version`), attested devices, revocations, zero-knowledge `SwarmRegistry` entries, E2EE `hub_state` (optimistic-concurrency revisioned envelope), and 5-minute TTL `hub_metrics` buckets in **Firestore (Native Mode)**. On `POST /v1/devices/revoke` (or operator `POST /v1/relay/disconnect`), `AuthBroker` immediately invokes `RelayGateway`'s private VPC `:8089` `/internal/disconnect` endpoint over Cloud Run Direct VPC Egress (`PRIVATE_RANGES_ONLY`) authenticated with a GCP OIDC ID token (`BROKER_SA_EMAIL`).
- **Authenticated Telemetry & Low-Write Metrics:** `GET /v1/status` joins Firestore state with live `RelayGateway` `:8089 GET /internal/status` (2.5s graceful timeout) for accurate online/stale host status without hot-path DB writes. On successful Relay status fetch, `AuthBroker` snapshots Relay counters into `hub_metrics` at most once per 5-minute bucket per owner (`<= 288` writes/day/owner, staying well under 1,000 Firestore writes/day with zero extra IAM on Relay).
- **Optional Headscale Admin API Proxy:** When both `HEADSCALE_URL` (`https://`) and `HEADSCALE_API_KEY` (Secret Manager) are configured, `/v1/headscale/*` exposes authenticated Headscale v0.25.1 management routes without leaking API/pre-auth key secrets in overview responses and without following HTTP redirects. Returns HTTP `503` when unconfigured; `AuthBroker` starts normally without them.

### 2. Data Plane — `RelayGateway` (Container-Optimized OS MIG + Caddy Auto-TLS, `Dockerfile.relay`)

- **Zero-DB-Write Binary E2EE Relay (`WS /v1/relay/ws`):** Multiplexes long-lived WebSocket tunnels for `HostDaemon` and `LocalHub` clients (`X25519` + `AES-256-GCM` ciphertext only; the gateway never sees plaintext). Verifies broker-signed `agrt1.` tickets against cached `/.well-known/ag-broker-jwks.json` (with automatic one-shot refresh on unknown `kid`), enforces single-use `jti` replay protection and `MAX_CALLERS_PER_HOST` backpressure, tracks lightweight in-memory counters, and performs zero Firestore writes on the frame hot path.
- **E2EE Distributed Swarm Board (`/v1/swarm/:swarmId/posts`, `/v1/swarm/:swarmId/members`, `/v1/swarm/:swarmId/roster`, `/v1/swarm/:swarmId/ws`):** Verifies broker-signed `agst1.` tickets, persists opaque ciphertext posts and roster members into Firestore (`swarm_boards/{boardScope}/{posts,post_idempotency,members}` with 30-day native TTL), and broadcasts real-time `@mention`/`@#channel`/`@all` wakeups to connected swarm WebSockets.
- **Private VPC Control Listener (`:8089`):** Never exposed publicly (restricted by GCP VPC firewall to the subnet CIDR). Verifies GCP OIDC Bearer ID tokens (`expectedAudience` + `expectedBrokerSaEmail`) for `GET /internal/status` and `POST /internal/disconnect` (supports full device disconnect or single `connIdHex` teardown, with `revoked: false` for non-revocation operator disconnects).

---

## Firestore Collections & Native TTL

All TTL-managed collections expire automatically via Firestore TTL policies on the `expiresAt` Timestamp field (provisioned in `deploy/pulumi/src/components/auth-broker.ts`):

| Collection | TTL | Purpose |
| :--- | :--- | :--- |
| `oauth_sessions` | 10 min | Pending/exchanging OAuth PKCE & device-code sessions |
| `pop_nonces` | 125 sec | Single-use Ed25519 `ag-pop-v1` replay protection nonces |
| `swarm_registry` | 30 days | Owner-scoped zero-knowledge swarm registry entries |
| `swarm_boards` | 30 days | Distributed E2EE swarm board metadata (`nextSeq`, `allowedHosts`) |
| `posts` (subcollection) | 30 days | Encrypted AES-256-GCM board posts (rolling 2,000-post cap) |
| `post_idempotency` (subcollection) | 30 days | `clientPostId` deduplication markers |
| `members` (subcollection) | 30 days | Active swarm worker roster entries |
| `ws_ticket_jtis` | Ticket TTL | One-shot `agst1.` WebSocket upgrade `jti` markers |
| `hub_metrics` | 14 days | 5-minute owner-scoped `local_hub` and `relay` telemetry buckets |
| `hosts` | None | Registered fleet hosts (`supportedInterfaces`, `a2aVersion`, `version`) |
| `attested_devices` | None | OIDC-attested Ed25519 device identities |
| `revocations` | None | Revoked `deviceHostId` records |
| `swarm_scopes` | None | Owner `boardScope` index |
| `hub_state` | None | Owner-scoped E2EE synced Hub state envelope (`revision` OCC) |

---

## Endpoints Summary

| Plane | Method & Path | Purpose |
| :--- | :--- | :--- |
| **AuthBroker** | `GET /health` | Liveness & metadata (`ok`, `service`, `channel`, `version`, `activeKeyId`, `relayOrigin`, `timestamp`) |
| **AuthBroker** | `GET /.well-known/ag-broker-jwks.json` | Ed25519 public JWKS (all `ENABLED` Cloud KMS key versions) |
| **AuthBroker** | `POST /v1/auth/start`, `GET/POST /v1/auth/authorize`, `GET/POST /v1/auth/device`, `GET /v1/auth/callback`, `POST /v1/auth/poll` | Google OIDC login & 30-day Ed25519 identity attestation |
| **AuthBroker** | `POST /v1/hosts/register`, `POST /v1/hosts/discover`, `DELETE /v1/hosts/:hostId` | Host registration (A2A `1.x` `supportedInterfaces[]`), discovery & owner deletion |
| **AuthBroker** | `POST /v1/relay/ticket`, `POST /v1/relay/disconnect` | Split-origin `agrt1.` relay ticket issuance & non-revocation host/connection disconnect |
| **AuthBroker** | `POST /v1/swarms`, `GET /v1/swarms`, `POST /v1/swarm/ticket`, `POST /v1/swarms/prune` | Zero-knowledge swarm registry, `agst1.` ticket issuance & owner-scoped prune |
| **AuthBroker** | `POST /v1/devices/revoke`, `GET /v1/revocations`, `POST /v1/revocations/remove` | Record revocation (+ VPC disconnect), list revocations & owner un-revoke |
| **AuthBroker** | `GET /v1/status` | Authenticated broker + JWKS + Firestore counts + live Relay `:8089` join |
| **AuthBroker** | `GET /v1/hub-state`, `PUT /v1/hub-state` | Owner-scoped E2EE Hub state sync (512 KiB ciphertext cap, 64 wrapped keys, revision `409`) |
| **AuthBroker** | `GET /v1/metrics`, `POST /v1/metrics` | 5-minute TTL metrics query (`range=1h\|24h\|7d\|14d`) & bucket upsert |
| **AuthBroker** | `GET /v1/headscale/overview`, `POST /v1/headscale/nodes/:id/expire`, `DELETE /v1/headscale/nodes/:id`, `POST /v1/headscale/routes/:id/{enable,disable}`, `POST /v1/headscale/preauthkeys`, `POST /v1/headscale/preauthkeys/expire` | Optional authenticated Headscale v0.25.1 Admin API proxy (`503` when unconfigured) |
| **RelayGateway** | `GET /health` | Minimal public liveness probe (`ok`, `service`, `channel`, `version`, `timestamp`) |
| **RelayGateway** | `WS /v1/relay/ws` | Zero-DB-write E2EE WebSocket relay multiplexer (`role=host\|caller`) |
| **RelayGateway** | `GET/POST /v1/swarm/:id/posts`, `GET/POST /v1/swarm/:id/{members,roster}`, `WS /v1/swarm/:id/ws` | E2EE Swarm Board ciphertext storage & WebSocket fan-out |
| **RelayGateway (VPC `:8089`)** | `GET /health`, `GET /internal/status`, `POST /internal/disconnect` | Private IAM/OIDC-authenticated telemetry & instant host/peer WebSocket teardown |

Authenticated `GET`/`DELETE` endpoints require `X-AG-Attestation` (base64url JSON `GoogleOidcBrokerAttestation`) plus Ed25519 `ag-pop-v1` headers (`X-AG-Peer-Id`, `X-AG-Timestamp`, `X-AG-Nonce`, `X-AG-Signature`). New `POST`/`PUT` endpoints accept the attestation in either `X-AG-Attestation` or `body.attestation`.

---

## Environment Variables

### `AuthBroker` (`src/broker/index.ts`)

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `PORT` | No | `8080` | HTTP listen port (Cloud Run injects `PORT=8080`) |
| `CHANNEL` | No | `stable` | Release channel label reported on `/health` (`stable`) |
| `BROKER_PUBLIC_ORIGIN` | No | Request origin | Explicit canonical public broker URL (recommended for custom domains) |
| `RELAY_PUBLIC_ORIGIN` | Yes | — | Public HTTPS origin of the paired Relay Gateway signed into tickets |
| `RELAY_INTERNAL_URL` | No | — | Private VPC `:8089` URL of the Relay Gateway (e.g., `http://10.240.2.10:8089`) |
| `HEADSCALE_URL` | No | — | Optional `https://` Headscale control-plane URL for `/v1/headscale/*` |
| `HEADSCALE_API_KEY` | No | — | Optional Headscale Admin API key (mounted via GCP Secret Manager) |
| `KMS_CRYPTO_KEY_NAME` | Prod | — | Full Cloud KMS CryptoKey resource path (`projects/.../cryptoKeys/...`) |
| `LOCAL_BROKER_SIGNING_KEY_PEM` | Dev only | Ephemeral | Local Ed25519 PEM used only when `KMS_CRYPTO_KEY_NAME` is unset |
| `GCP_PROJECT` / `GOOGLE_CLOUD_PROJECT` | Prod | ADC default | GCP project ID for Firestore |
| `FIRESTORE_DATABASE_ID` | No | `(default)` | Firestore database name |
| `GOOGLE_CLIENT_ID` | Phase 2 | — | Google OAuth 2.0 Web Client ID |
| `GOOGLE_CLIENT_SECRET` | Phase 2 | — | Google OAuth 2.0 Web Client Secret (mounted via GCP Secret Manager) |
| `ALLOWED_EMAILS` | Yes* | — | Comma-separated authorized operator emails |
| `ALLOWED_DOMAINS` | No* | — | Optional comma-separated Google Workspace domains |
| `ATTESTATION_TTL_SEC` | No | `2592000` | Broker attestation lifetime in seconds (30 days) |
| `RELAY_TICKET_TTL_SEC` | No | `60` | Relay/Swarm connect ticket lifetime in seconds |
| `INTERNAL_STATIC_AUTH_TOKEN` | Dev only | — | Local test override replacing GCP OIDC ID token signing |

### `RelayGateway` (`src/relay/index.ts`)

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `PORT` | No | `8080` | Public HTTP/WS listener (fronted by Caddy Auto-TLS `:443`) |
| `INTERNAL_PORT` | No | `8089` | Private VPC HTTP listener for `/internal/status` and `/internal/disconnect` |
| `CHANNEL` | No | `stable` | Release channel label reported on `/health` (`stable`) |
| `BROKER_PUBLIC_ORIGIN` | Yes | — | Public HTTPS origin of `AuthBroker` (used to fetch `/.well-known/ag-broker-jwks.json`) |
| `RELAY_PUBLIC_ORIGIN` | Yes | — | Canonical public HTTPS origin verified against ticket `relayOrigin` claims |
| `RELAY_INTERNAL_AUDIENCE` | Prod | — | Expected GCP OIDC token `aud` claim on `:8089` |
| `BROKER_SA_EMAIL` | Prod | — | Expected GCP Service Account email of `AuthBroker` on `:8089` |
| `FIRESTORE_DATABASE_ID` | No | `(default)` | Firestore database name for `swarm_boards` persistence |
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
