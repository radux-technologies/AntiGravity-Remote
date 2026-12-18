# Commercial-Safe Headscale / Tailscale Mesh Overlay Setup (Track B)

This directory provides production-ready templates for running **Track B (`overlay-https`)** of `antigravity-remote` over a self-hosted **Headscale v0.25+** WireGuard mesh control plane at **$0 SaaS cost**.

> **WARNING — Commercial Licensing Boundary (Tailscale Personal Free vs. Headscale):**
> Tailscale's **Personal Free** tier ($0, up to 6 users, 50 tagged nodes) is **strictly non-commercial** under Tailscale's Terms of Service. Commercial/work fleets MUST NOT run on Tailscale Personal Free — use either **self-hosted Headscale + Google OIDC** (BSD-3-Clause OSS, $0 software license) or paid **Tailscale Standard** ($8/user/mo). Personal, non-commercial machines may optionally use Tailscale Personal Free with zero code changes in `antigravity-remote`.

---

## Licensing & Terms of Service Boundary Table

| Control Plane | SaaS License Cost | Commercial / Work Hosts Permitted? | Google Auth Setup | `tailscale cert` (`*.ts.net`)? | Recommended `overlay-https` `tlsMode` | Infrastructure Needed |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Self-Hosted Headscale + Google OIDC** *(Recommended for Work + Personal)* | **$0** (BSD-3-Clause OSS) | **Yes (100% commercial-safe)** | 1x Google Web OAuth client (`openid profile email`, zero App Verification) | **No** (ACME is control-plane only) | **`mtls`** (existing Fleet `certs/ca.crt`) or **`pinned-pop`** (auto-generated self-signed ECDSA P-256 cert + PoP) | Existing server / Oracle Cloud Always Free ARM VM / ~$4-5/mo VPS + 1 domain |
| **Tailscale Personal Free** | **$0** (6 users, 50 tagged nodes) | **NO — Strictly Non-Commercial Only** | Turnkey Google SSO (0 GCP setup) | **Yes** (auto Let's Encrypt `*.ts.net`) | **`system-ca-pop`** or **`mtls`** | None (Tailscale SaaS) |
| **Tailscale Standard** | **$8/user/mo** | **Yes** | Turnkey Google SSO / Workspace (0 GCP setup) | **Yes** (auto Let's Encrypt `*.ts.net`) | **`system-ca-pop`** or **`mtls`** | None (Tailscale SaaS) |

---

## Architecture Defaults

1. **Hosting Target:** Deploy Headscale (~40 MB RAM single Go binary) on an existing server, cloud VM, or Oracle Cloud Always Free ARM VM behind **Caddy** for automatic HTTPS on TCP `:443`.
2. **Overlay TLS Modes (`overlayTlsMode`):**
   - `mtls`: Default whenever a Fleet CA (`certs/ca.crt`) exists — reuses existing mTLS PKI inside WireGuard.
   - `pinned-pop`: Default on new Headscale hosts without a Fleet CA — `antigravity-remote-host serve --overlay-enabled --overlay-auto-self-signed-cert` automatically generates a 1-year self-signed ECDSA P-256 certificate at `<dataDir>/certs/overlay-self.{crt,key}` with owner-only ACLs, advertises its SHA-256 fingerprint on the JWS-signed `AgentCard`, and authenticates every A2A v1.0 request (`POST /a2a`, `/v1/*`, optional gRPC `:8444`) and `GET /events` request with Ed25519 Request Proof-of-Possession (PoP).
   - `system-ca-pop`: For Tailscale SaaS personal tailnets using `tailscale cert <host>.<tailnet>.ts.net` (or operator-managed public ACME certificates). Ignores any local `certs/ca.crt` so Node validates against system root CAs while still enforcing Ed25519 PoP.
3. **Hybrid DERP Failover:** `config.yaml.example` enables Headscale's **embedded DERP server (`region_id: 999`, UDP `3478` STUN)** alongside **Tailscale's public DERP map** (`https://controlplane.tailscale.com/derpmap/default`). Direct LAN/WAN WireGuard UDP is always preferred; when symmetric NATs or strict firewalls block UDP, DERP relays **WireGuard ChaCha20-Poly1305 ciphertext only**.
4. **Workstation vs. Headless Server Tagging (`tag:ag-host`):**
   - **Operator Workstations** stay **user-owned (untagged)** so local `/localapi/v0/whois` reports their verified Google OIDC email for brokerless auto-enrollment (capped at `<= sandbox_auto`; `turbo` always requires explicit per-device SAS step-up).
   - **Headless Servers** are tagged **`tag:ag-host`**, which automatically disables 180-day WireGuard key expiry and makes them discoverable via `discoverOverlayHosts()`. Because tagged nodes report synthetic `UserProfile.LoginName = "tagged-devices"`, `OverlayWhoisVerifier` **fails closed** on tagged devices for email auto-enrollment — server-to-server callers authenticate via Broker OIDC attestations or explicit pinned `trustedPeers[]` entries.

---

## 1. Deploy Headscale Behind Caddy

1. Open firewall ports on your Headscale host:
   - **TCP `443`** (Headscale control plane + embedded DERP HTTPS)
   - **TCP `80`** (Caddy ACME HTTP-01 challenge)
   - **UDP `3478`** (Embedded DERP STUN)

2. Copy and edit the templates:
   ```bash
   sudo mkdir -p /etc/headscale /var/lib/headscale
   sudo cp deploy/headscale/config.yaml.example /etc/headscale/config.yaml
   sudo cp deploy/headscale/policy.hujson.example /etc/headscale/policy.hujson
   ```
   Update `server_url`, `dns.base_domain`, `oidc.client_id`, `oidc.client_secret`, `oidc.allowed_domains` / `oidc.allowed_users`, `derp.server.ipv4`, and `policy.hujson` operator emails.

3. Example `Caddyfile` reverse proxy:
   ```caddyfile
   hs.example.com {
     reverse_proxy 127.0.0.1:8080
   }
   ```

4. Start Headscale and create a pre-auth key for headless servers:
   ```bash
   sudo systemctl enable --now headscale caddy
   headscale users list
   # Replace <USER_ID> with the operator user id owning tag:ag-host:
   headscale preauthkeys create --user <USER_ID> --tags tag:ag-host --expiration 1h
   ```

---

## 2. Enroll Nodes Across OSes

### Windows Operator Workstation (Untagged User-Owned -> Real Email in `/whois`)
```pwsh
& "C:\Program Files\Tailscale\tailscale.exe" up `
  --login-server=https://hs.example.com `
  --unattended
```

### Windows Headless Server (Tagged `tag:ag-host`, Non-Expiring, Pre-Login Unattended)
```pwsh
& "C:\Program Files\Tailscale\tailscale.exe" up `
  --login-server=https://hs.example.com `
  --authkey=<HS_PREAUTH_KEY> `
  --advertise-tags=tag:ag-host `
  --unattended
```

### Linux Headless Server (`systemd`)
```bash
sudo tailscale up \
  --login-server=https://hs.example.com \
  --authkey=<HS_PREAUTH_KEY> \
  --advertise-tags=tag:ag-host
```

### macOS Operator Laptop (Tailscale App or CLI)
```bash
tailscale up --login-server=https://hs.example.com
```

---

## 3. Configure `antigravity-remote-host` for Track B Overlay

Add overlay settings to `<dataDir>/daemon-config.json` (canonical `~/.gemini/config/antigravity-remote/daemon-config.json`):

```json
{
  "httpsPort": 8443,
  "overlayEnabled": true,
  "overlayTlsMode": "pinned-pop",
  "overlayAutoSelfSignedCert": true,
  "overlayWhoisAuth": true
}
```

Or pass equivalent flags directly to `serve`:

```pwsh
node dist/antigravity-remote-host.mjs serve `
  --https-port 8443 `
  --overlay-enabled `
  --overlay-tls-mode pinned-pop `
  --overlay-auto-self-signed-cert `
  --overlay-whois-auth
```

- When a Fleet CA (`certs/ca.crt` + `--tls-cert` / `--tls-key`) is already present on commercial fleet hosts, set `"overlayTlsMode": "mtls"` (the default whenever `certs/ca.crt` exists).
- When running on a **personal non-commercial** Tailscale Free tailnet with `tailscale cert <host>.<tailnet>.ts.net`, set `"overlayTlsMode": "system-ca-pop"` and point `--tls-cert` / `--tls-key` to the `tailscale cert` files.
- To enable brokerless same-account auto-enrollment (`<= sandbox_auto`, `turbo` still requires explicit SAS step-up), opt in explicitly in `host-policy.json`:
  ```json
  "enrollment": {
    "enabled": true,
    "allowOverlayWhois": true,
    "ownerIdentity": {
      "iss": "https://accounts.google.com",
      "sub": "YOUR_GOOGLE_SUB",
      "email": "you@example.com",
      "emailVerified": true
    },
    "allowedIdentities": [],
    "autoEnrollMaxMode": "sandbox_auto",
    "turboRequiresStepUp": true,
    "trustedBrokers": []
  }
  ```

---

## 4. Zero-VPN Client Fast-Skip Behavior

Clients that do **not** have Tailscale installed pay zero penalty under the default Global-first Overlay failover order (`overlay-https -> relay-wss-e2ee -> https-mtls`):
- `probeOverlayAvailability()` checks the OS LocalAPI named pipe / Unix socket directly without spawning any subprocess and returns `available: false` in `<5 ms`, immediately failing over to `relay-wss-e2ee` or `https-mtls`.
