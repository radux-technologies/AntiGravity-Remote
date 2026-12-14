# AntiGravity Remote — Cloudflare Workers Free OIDC Broker & E2EE Relay

Standalone, zero-runtime-dependency Cloudflare Workers package providing:

1. **Confidential Google OIDC Broker (`AuthBrokerDO`):** Keeps the Google Web Application `client_secret` strictly inside Cloudflare Wrangler Secrets, requests **only** non-sensitive `openid email profile` scopes (zero Google App Verification, no 7-day testing expiry, no 100-user cap), discards Google tokens immediately (storing **zero** Google access/refresh tokens in SQLite), and supports both **Desktop Browser PKCE** and **Headless CLI short-code (`cli_device`)** login flows.
2. **Zero-SQLite-Write Hibernating E2EE Relay (`HostRelayDO`):** Uses Cloudflare Workers Free SQLite-backed Durable Objects (`new_sqlite_classes`) with the WebSocket Hibernation API (`ctx.acceptWebSocket`), edge `ping` -> `pong` auto-responses (`ctx.setWebSocketAutoResponse`), and **strictly zero `storage.sql` / `storage.put` writes on the frame hot path** to stay cleanly inside Workers Free limits (100k DO requests/day, 13,000 GB-s/day, 100k SQLite row writes/day). All RPC payloads, leases, prompts, diffs, and event streams are relayed strictly as opaque end-to-end encrypted binary frames.

> **Workspace Isolation:** This directory lives outside root `package.json`'s `"workspaces": ["packages/*"]` so `@cloudflare/workers-types`, `wrangler`, and `vitest` never hoist into the root Node workspace or get bundled into `plugins/antigravity-remote/`.

---

## One-Time Operator Setup ($0 Commercial-Safe)

### 1. Create a Google Cloud Web OAuth Client (No App Verification Needed)

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create or select a project.
2. Navigate to **Google Auth Platform -> Branding / Audience (OAuth consent screen)**:
   - Choose **`Internal`** (if restricting strictly to a single Google Workspace organization) **OR** **`External`** and set **Publishing status** to **`In production`**.
   - Because this broker requests **only** `openid email profile` (non-sensitive OIDC scopes), publishing as **`In production`** requires **no Google app review**, displays **no unverified-app warning**, and imposes **no 7-day refresh-token expiry** or 100-user test cap.
3. Navigate to **Clients -> Create OAuth client ID**:
   - Application type: **Web application**
   - Authorized redirect URI:
     - Default free `*.workers.dev` URL: `https://ag-remote-broker.<your-subdomain>.workers.dev/v1/auth/callback`
     - Or your optional custom domain: `https://relay.example.com/v1/auth/callback`
4. Copy the generated **Client ID** and **Client Secret**.

### 2. Deploy to Cloudflare Workers Free ($0, No Credit Card Required)

From PowerShell 7 (`pwsh`) or POSIX shell:

```pwsh
cd deploy/cf-relay-broker
npm install
npx wrangler login
npx wrangler secret put GOOGLE_CLIENT_ID
npx wrangler secret put GOOGLE_CLIENT_SECRET
# Optional fail-closed edge identity allowlist (see below):
# npx wrangler secret put ALLOWED_EMAILS
# npx wrangler secret put ALLOWED_DOMAINS
npm run deploy
```

Wrangler prints your live URL (for example `https://ag-remote-broker.<your-subdomain>.workers.dev`).

#### Optional: Fail-Closed Edge Identity Allowlist (`ALLOWED_EMAILS` / `ALLOWED_DOMAINS`)

Every enrolled host enforces per-host fail-closed authorization through `HostPolicyEngine` (`ownerIdentity` + `allowedIdentities[]`), so unapproved Google users can never access your hosts even when your GCP OAuth client audience is **`External`** (`In production`).

For defense-in-depth at the Cloudflare edge—rejecting unapproved Google accounts **before** `AuthBrokerDO` mints a `GoogleOidcBrokerAttestation`—configure one or both comma-separated Wrangler secrets:

```pwsh
# Allow explicit verified Google accounts (case-insensitive, comma-separated):
npx wrangler secret put ALLOWED_EMAILS
# Example value: operator@example.com,operator.personal@gmail.com

# Allow an entire Google Workspace domain (matched strictly against signed `id_token.hd`):
npx wrangler secret put ALLOWED_DOMAINS
# Example value: example.com
```

Allowlist semantics:
- **Both unset or empty (default):** Open self-hosted behavior is preserved; per-host `HostPolicyEngine` remains authoritative.
- **Either set (non-empty):** `AuthBrokerDO` evaluates the allowlist **after** verifying Google's RS256 signature and `email_verified === true`, and fails closed unless:
  - The verified `email` (lowercased) is in `ALLOWED_EMAILS`, **OR**
  - The verified Google Workspace `hd` claim (lowercased, strictly from Google's signed `id_token.hd` claim—**never** inferred by splitting `email`) is in `ALLOWED_DOMAINS`.
- **Combining both:** Set `ALLOWED_DOMAINS` to your Google Workspace domain and `ALLOWED_EMAILS` to any explicit personal Gmail accounts you want to cross-link via `--allow-identity`.
- **Fail-closed rejection (OAuth & post-OAuth):** Disallowed accounts receive HTTP `403` with a clean HTML error page during OAuth callback (session marked `failed`, `pkce_verifier` wiped, zero attestation minted on `/v1/auth/poll`, zero Google tokens stored). Previously-attested accounts removed from `ALLOWED_EMAILS` / `ALLOWED_DOMAINS` are also immediately rejected with HTTP `403` (`broker_allowlist_denied`) on `/v1/hosts/register`, `/v1/hosts/discover`, and `/v1/relay/ticket`, while `/v1/devices/revoke` and `/v1/revocations` remain callable for clean self-revocation on logout and revocation sync.
- **Prefer Wrangler secrets over `wrangler.jsonc` `vars`** so operator email addresses and domain lists are never committed to Git. To remove a configured secret later, run `npx wrangler secret delete ALLOWED_EMAILS` (or `ALLOWED_DOMAINS`).

#### Optional: Zero-Downtime Switchover from `*.workers.dev` to a Custom Domain

If a corporate firewall blocks `*.workers.dev` or you prefer a first-party hostname in a Cloudflare-managed DNS zone, use the gitignored custom-domain override template ([wrangler.custom.example.jsonc](./wrangler.custom.example.jsonc)) without modifying tracked `wrangler.jsonc`:

1. **Pre-register the second Google Cloud redirect URI first (zero downtime):**
   - In Google Cloud Console -> **Clients** -> your Web OAuth client -> **Authorized redirect URIs**, **add** `https://relay.example.com/v1/auth/callback` while keeping the existing `https://ag-remote-broker.<your-subdomain>.workers.dev/v1/auth/callback` URI intact.
2. **Create your local untracked Wrangler config:**
   ```pwsh
   cd deploy/cf-relay-broker
   Copy-Item wrangler.custom.example.jsonc wrangler.custom.local.jsonc
   ```
   Edit `wrangler.custom.local.jsonc` (gitignored) and replace `relay.example.com` with your Cloudflare DNS hostname. Keep `"workers_dev": true` during migration so existing hosts remain connected over `*.workers.dev` while you roll over.
3. **Deploy with the custom-domain config:**
   ```pwsh
   npm run deploy:custom
   ```
   (Wrangler reuses the same `ag-remote-broker` Worker name, Durable Object SQLite state, and existing Wrangler secrets, and automatically provisions the Cloudflare Custom Domain DNS record and TLS certificate.)
4. **Verify the custom-domain endpoints:**
   ```pwsh
   Invoke-RestMethod https://relay.example.com/health
   Invoke-RestMethod https://relay.example.com/.well-known/ag-broker-jwks.json
   ```
5. **Re-authenticate hub & re-enroll hosts onto the custom domain:**
   ```pwsh
   antigravity-remote login --broker https://relay.example.com
   antigravity-remote host enroll --broker https://relay.example.com
   ```
   Restart each host service after re-enrollment (re-issuing attestations bound to the new `brokerUrl` origin), then confirm discovery and connectivity with `antigravity-remote hosts discover` and `antigravity-remote hosts probe`.
6. **Optional post-cutover lockdown:**
   - Once every hub and host is verified on the custom domain, optionally set `"workers_dev": false` in `wrangler.custom.local.jsonc`, re-run `npm run deploy:custom`, and remove the legacy `*.workers.dev` redirect URI from Google Cloud Console.

#### Optional: Operator-Managed Ed25519 Key Rotation

By default, `AuthBrokerDO` generates and persists an Ed25519 broker signing keypair in SQLite (`broker_keys`) on first boot. To supply or rotate your own PKCS8 Ed25519 signing key without downtime (`active` -> `retiring`):

```pwsh
npx wrangler secret put BROKER_SIGNING_KEY_PKCS8
```

Existing attestations signed by the retiring key remain verifiable while new attestations and relay tickets are signed by the active key.

### 3. Verify Deployment

```pwsh
Invoke-RestMethod https://ag-remote-broker.<your-subdomain>.workers.dev/health
Invoke-RestMethod https://ag-remote-broker.<your-subdomain>.workers.dev/.well-known/ag-broker-jwks.json
```

---

## Local Development & Automated Testing

Run strict TypeScript typechecking and the real Cloudflare `workerd` / Miniflare Durable Objects test suite:

```pwsh
cd deploy/cf-relay-broker
npm install
npm run typecheck
npm test
```

The test suite verifies:
- Front-door WebSocket `400`/`401` rejection before waking any `HostRelayDO`
- Desktop PKCE and Headless CLI short-code (`cli_device`) flows, strict `scope=openid email profile`, PKCE `S256`, and **zero Google tokens stored in SQLite**
- RS256 Google JWKS rejection cases (`email_verified: false`, wrong `aud`, wrong `iss`, expired token, tampered payload)
- Optional fail-closed edge identity allowlist (`ALLOWED_EMAILS`, `ALLOWED_DOMAINS` strictly matching signed `id_token.hd`, combined Workspace + personal Gmail cross-linking, whitespace-only safety, HTTP `403` + zero minted attestation on `/v1/auth/poll`)
- Ed25519 `ag-pop-v1` Proof-of-Possession verification, clock-skew enforcement, and nonce replay defense
- Auto-enroll `turbo` ceiling rejection, same-account & cross-account (`allowedIdentities[]`) host discovery, and 60-second `RelayConnectTicket` authorization
- **Zero SQLite / storage writes in `HostRelayDO` across 1,000 relayed binary frames**, server-stamped 16-byte `connId` anti-spoofing, `ping` -> `pong` edge auto-response, host replacement (`4001`), host offline (`4004`), and structured `429` quota headers (`X-AG-Quota-Reset`, `Retry-After`)
- Immediate socket termination (`4003`) via `POST /v1/devices/revoke` -> `POST /internal/disconnect` and delta sync via `GET /v1/revocations?since=<iso>`

---

## Wire Protocol Summary

### Ed25519 Request Proof-of-Possession (`ag-pop-v1`)

Authenticated HTTP endpoints require:
- `X-AG-Peer-Id`: 16-char lowercase hex `sha256(spkiDer(devicePublicKeyPem)).slice(0, 16)`
- `X-AG-Timestamp`: Unix epoch milliseconds (`+/- 60,000` ms allowed skew)
- `X-AG-Nonce`: unique random string (8–128 chars, single-use replay cache)
- `X-AG-Signature`: base64url (no padding) Ed25519 signature over UTF-8 bytes of:
  ```text
  ag-pop-v1\n<METHOD>\n<pathAndQuery>\n<brokerOrigin>\n<peerHostId>\n<timestampMs>\n<nonce>\n<bodySha256Hex>
  ```
  where `<brokerOrigin>` is `new URL(brokerUrl).origin` and empty-body requests use `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.

### HTTP Endpoints

| Method & Path | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /health` | Public | Broker liveness & active `kid` |
| `GET /.well-known/ag-broker-jwks.json` | Public | Broker Ed25519 public JWKS + PEM keys |
| `POST /v1/auth/start` | Ed25519 PoP | Start `desktop_pkce` or `cli_device` login session |
| `GET /v1/auth/authorize?session=...` | Browser | Redirect to Google OIDC (`openid email profile`, PKCE `S256`) |
| `GET/POST /v1/auth/device` | Browser | Headless CLI 8-character `userCode` entry page & redirect |
| `GET /v1/auth/callback` | Google OIDC | Verify RS256 `id_token`, discard Google tokens, mint 30-day attestation |
| `POST /v1/auth/poll` | Ed25519 PoP | Single-use fetch of minted `GoogleOidcBrokerAttestation` + JWKS |
| `POST /v1/hosts/register` | PoP + Attestation | Register host descriptor (`autoEnrollMaxMode` capped at `<= sandbox_auto`) |
| `POST /v1/hosts/discover` | PoP + Attestation | Discover authorized hosts by `(iss, sub)` or `allowedIdentities[]` |
| `POST /v1/relay/ticket` | PoP + Attestation | Mint 60-second Ed25519-signed `RelayConnectTicket` (`agrt1.<b64u>.<sig>`) |
| `POST /v1/devices/revoke` | PoP + Attestation | Persist revocation & push immediate `4003` disconnect to `HostRelayDO` |
| `GET /v1/revocations?since=<iso>` | PoP (+ optional `X-AG-Attestation`) | Fetch delta revocations for account |
| `GET /v1/relay/ws?hostId=...&role=...&ticket=...` | `RelayConnectTicket` | Hibernating binary E2EE WebSocket relay (`Upgrade: websocket`) |

### Binary Relay Outer Frame (18-Byte Header)

- Byte `0`: `0x01` (`RELAY_FRAME_VERSION`)
- Byte `1`: `0x01` (Handshake), `0x02` (AES-256-GCM Encrypted Data), `0x03` (Relay Control JSON)
- Bytes `2..17`: 16-byte `connId` (server-stamped by `HostRelayDO` on every caller frame to prevent spoofing)
- Bytes `18..end`: Frame payload (max `4 MiB + 4 KiB`)

### WebSocket Close Codes & Quota Failover

- `4001`: Replaced by newer host connection
- `4003`: Device revoked (immediate disconnect push)
- `4004`: Target host offline / disconnected
- `1013` / HTTP `429` or `503` (with `X-AG-Quota-Reset` and `Retry-After`): Relay quota or capacity reached (triggers immediate client failover to `https-mtls` / `ssh-stdio`).
