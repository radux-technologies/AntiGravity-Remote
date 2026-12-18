<img src="./plugins/antigravity-remote/assets/logo.svg" alt="Remote Fleet" width="56" />

# Remote Fleet (`antigravity-remote`)

**Native cross-host agent-to-agent orchestration (`v7.0.0`, pure A2A v1.0 wire protocol) for Antigravity 2.0 Desktop App and `agy` CLI across Windows, Linux, and macOS.**  
Built on **Node.js 26 Active LTS (`>=26.0.0`)** and the official Linux Foundation **`@a2a-js/sdk` (`^1.3.0`)** with Federated Mesh Hubs (`This Host` + shared same-owner fleet visibility), zero-port end-to-end encrypted cloud relay, commercial-safe mesh overlay support, sovereign human-in-the-loop approvals, and a dual-surface Onyx UI.

[Quick Install](#quick-install-v700) · [Architecture Overview](#architecture-overview) · [Graphical Highlights](#graphical-highlights) · [Technical Overview](./docs/TECHNICAL_OVERVIEW.md)

![Remote Fleet v7.0.0 Cockpit Walkthrough](./docs/media/fleet-cockpit-tour.gif)

## Highlights

- **Pure A2A v1.0 Wire Protocol (`@a2a-js/sdk` `^1.3.0`):** Speaks the **11 core A2A v1.0 methods** in strict no-`v0.3` mode (`legacyCompat` omitted) across **JSON-RPC 2.0** (`POST /a2a` on `:8443`), **HTTP+JSON / REST** (`/v1/*` via Express on `:8443`, toggleable via `restEnabled`), and optional **gRPC** (`:8444` default, pure `lf.a2a.v1.A2AService`, toggleable via `grpcEnabled` / `grpcPort`). Backed by persistent SQLite `DatabaseTaskStore` & `DatabasePushNotificationStore` (`kysely` + Node 26 built-in `node:sqlite`, zero native addons), **RFC 8785 JCS + JWS `EdDSA`-signed `AgentCard`s** (`GET /.well-known/agent-card.json` minimal + authenticated `GetExtendedAgentCard`), and **8 official A2A extensions** (`https://radux.uk/a2a/ext/*/v1`) plus **28 `ag.*` Method Extensions** (strictly on `:8443` `POST /a2a`, `/v1/extensions/ag/...`, `relay-wss-e2ee`, and the local attach pipe; `:8444` stays pure `lf.a2a.v1.A2AService`). In `v7.0.0` (Phase 2), legacy `POST /rpc` was removed and returns `404`, and `signHostCard`/`verifyHostCard` were removed in favor of RFC 8785 JCS + JWS `EdDSA`-signed `AgentCard`s; `GET /events` SSE, relay `ev_sub`, and local attach `events/push` remain active alongside `ag.events/subscribe`.
- **Global-First 3-Transport Failover:** Seamless ordered fallback across `overlay-https` (self-hosted Headscale / Tailscale), `relay-wss-e2ee` (zero-port GCP Split-Origin Cloud Run AuthBroker + COS E2EE Relay Gateway with Cloud KMS Ed25519 signed tickets and X25519 + AES-256-GCM E2EE carrying A2A JSON-RPC 2.0 streaming), and `https-mtls` (TLS 1.3 LAN/domain), keeping exact lossless `eventSeq` cursors across switches.
- **Multi-Driver Host Runtime:** Concurrent sessions per host across `agy-acp` (default), `a2a-v1.0` (outbound A2A v1.0 via `@a2a-js/sdk/client` with SSRF guards, JSON-RPC/REST/gRPC, and multi-skill routing), `agy-sdk` (isolated Python worker profiles), and `ahp-v1.1` (VS Code Agent Host Protocol), plus an opt-in external Inbound A2A `v1.0` surface with per-route mTLS for `<= sandbox_auto`-clamped `bearer_token` callers (`404` fail-closed for external callers by default).
- **Sovereign Security & Explicit SAS Step-Up:** `effectiveMode = min(caller, lease, hostPolicy, workspacePolicy)`. Same-account discovery auto-enrolls up to `bridged` or `sandbox_auto` with a 1-year or permanent lease; `turbo` always requires out-of-band 6-digit + 3-word SAS verification, and instant per-device revocation immediately terminates streams and leases.
- **Federated Mesh Hubs & Shared Same-Owner Fleet State:** Every workstation runs its own Local Hub + co-located `HostDaemon` (`This Host` local pipe attach) with configurable `sessionSharingPolicy` (`owner_full`, `owner_observe`, `peer_isolated`), durable `sessions-history.jsonl` ledgers (`sessions list --history --local`), and **Zero-Knowledge Swarm Registry** (`X25519` key wrapping + `swarm list` / **Discover Fleet Swarms**) so inbound sessions and swarms initiated from any same-owner workstation stay visible across the entire fleet without exposing secrets to guest peers or the broker.
- **Cross-Host Swarm Workstreams & E2EE Board:** Correlates local `/swarm` and `/council-swarm` plans and broker/overlay-discovered fleet swarms with remote workers (`worker@host`), visual SVG topology graphs, HKDF-SHA256 + AES-256-GCM distributed boards for autonomous `@mention` wakeups, and one-click **Hand Off to Chat** / `mirrorToDesktopConversations` Antigravity 2.0 bookmarks.
- **Dual-Surface Stage 4.5 Cockpit:** Full telemetry, `This Host` card, session scope filter chips (`Hosted Here` / `Fleet Peer` / `History`), swarm topology, live diff drawer, Queue/Steer composer, setup readiness, and rolling fleet upgrades shared identically across both the **MCP App** (`open_remote_fleet`, `< 800 KiB`) and **Live Sidecar Cockpit** (`sidecar://antigravity-remote/fleet_board/`).
- **100% Pure-GCP & Pure-Pulumi Releases (`stable`):** Automated single-stream SemVer 2.0 release pipeline on `main` uses `scripts/bump-version.mjs` with Conventional Commits to auto-release verified `vX.Y.Z` releases on push to `main`, builds immutable Node 26 container digests to GCP Artifact Registry via keyless Workload Identity Federation (WIF), and deploys the `stable` Pulumi stack (Track A: Cloud Run v2 AuthBroker + Firestore + Cloud KMS + COS Relay MIG, plus Track B Headscale VM with Litestream GCS WAL replication) when `deploy/` changes.
- **Autonomous Hybrid Pull + Native RPC Fleet Auto-Updates:** Every `HostDaemon` runs a lightweight ETag-cached `HostSelfUpdateAgent` (12h default poll (configurable), mandatory `SHA256SUMS.txt` verification, rollback snapshot, detached restart) coordinated with `LocalHub` via a shared lockfile; `LocalHub` orchestrates ordered Remote -> Local rollouts over `ag.host/applyUpdate` across all 3 transports.
- **Lean CLI Hygiene & 4-Tier `agentControlPolicy`:** Defaults strictly to `agentControlPolicy: "standard"` (**10 agent tools**, including optional `includeAgentCard` on `list_hosts`, zero `app_*` leakage, privileged CLI/IPC fail-closed for agent shells); owners can explicitly elevate individual hubs/hosts to `"updates"`, `"admin"`, or `"unrestricted"` to unlock matching CLI/IPC controls and a single conditional 11th multiplexed **`manage_fleet`** MCP tool with truthful `actor: "mcp_agent"` audit logging. UI hosts negotiate **52 UI tools** (`open_remote_fleet` + 51 `app_*` tools, including read-only `app_get_agent_card`; **62 tools total** in standard mode) strictly via `io.modelcontextprotocol/ui`.

---

## Quick Install (`v7.0.0`)

**Prerequisites:** **Node.js 26 Active LTS (`>=26.0.0`)**, **Git**, and authenticated **Antigravity CLI (`agy`)** on hosts you control.

### 1. Install the Antigravity Plugin (Pre-Built Release)

Download and extract the latest pre-built [`v7.0.0` plugin archive](https://github.com/radux-technologies/AntiGravity-Remote/releases/tag/v7.0.0) into `~/.gemini/config/plugins/antigravity-remote` (verify hashes against [`SHA256SUMS.txt`](https://github.com/radux-technologies/AntiGravity-Remote/releases/download/v7.0.0/SHA256SUMS.txt) if desired):

#### Windows (PowerShell 5.1+ / `pwsh`)

```pwsh
$tmp = Join-Path $env:TEMP 'ag-remote-v7.0.0'
New-Item -ItemType Directory -Force $tmp | Out-Null
Invoke-WebRequest -Uri 'https://github.com/radux-technologies/AntiGravity-Remote/releases/download/v7.0.0/antigravity-remote-plugin-v7.0.0.zip' -OutFile "$tmp\plugin.zip"
Expand-Archive "$tmp\plugin.zip" "$tmp\extracted" -Force
$src = (Get-ChildItem "$tmp\extracted" -Recurse -Filter plugin.json | Select-Object -First 1).DirectoryName
$dest = Join-Path $HOME '.gemini\config\plugins\antigravity-remote'
New-Item -ItemType Directory -Force $dest | Out-Null
Copy-Item "$src\*" $dest -Recurse -Force
agy plugin validate --strict $dest
```

#### Linux / macOS (`bash`)

```bash
tmp=$(mktemp -d)
curl -fsSL "https://github.com/radux-technologies/AntiGravity-Remote/releases/download/v7.0.0/antigravity-remote-plugin-v7.0.0.tar.gz" -o "$tmp/plugin.tar.gz"
mkdir -p "$tmp/extracted" "$HOME/.gemini/config/plugins/antigravity-remote"
tar -xzf "$tmp/plugin.tar.gz" -C "$tmp/extracted"
src=$(dirname "$(find "$tmp/extracted" -name plugin.json | head -n 1)")
cp -a "$src"/. "$HOME/.gemini/config/plugins/antigravity-remote/"
agy plugin validate --strict "$HOME/.gemini/config/plugins/antigravity-remote"
```

> Never hand-edit `~/.gemini/config/config.json`. Enable the optional `antigravity-remote/fleet_board` Live SSE Sidecar once in Antigravity **Customizations -> Plugins -> Remote Fleet**.

### 2. Install Remote Host Service & `antigravity-remote` CLI

Run on each workstation you want to orchestrate or pair with. Both installers deploy the daemon bundle (`antigravity-remote-host.mjs`) and the human `antigravity-remote` CLI shim on `PATH`:

#### Windows Host (PowerShell)

```pwsh
$bin = Join-Path $env:TEMP 'ag-remote-host-v7.0.0'
New-Item -ItemType Directory -Force $bin | Out-Null
foreach ($f in @('install-host-service.ps1', 'antigravity-remote-host.mjs', 'antigravity-remote-cli.mjs')) {
  Invoke-WebRequest -Uri "https://github.com/radux-technologies/AntiGravity-Remote/releases/download/v7.0.0/$f" -OutFile (Join-Path $bin $f)
}
# Registers Scheduled Task "AntiGravityRemoteHost" in strict bridged default mode
# (add -UnrestrictedTurbo -HttpsPort 8443 for autonomous turbo + LAN mTLS; add -EnableGrpc [-GrpcPort 8444] for A2A v1.0 gRPC)
pwsh -NoProfile -File "$bin\install-host-service.ps1" -SourceBundle "$bin\antigravity-remote-host.mjs" -CliBundle "$bin\antigravity-remote-cli.mjs" -RegisterTask
```

#### Linux / macOS Host (`bash`)

```bash
bin=$(mktemp -d)
for f in install-host-service.sh antigravity-remote-host.mjs antigravity-remote-cli.mjs; do
  curl -fsSL "https://github.com/radux-technologies/AntiGravity-Remote/releases/download/v7.0.0/$f" -o "$bin/$f"
done
chmod +x "$bin/install-host-service.sh"
# Use --systemd on Linux or --launchd on macOS (add --enable-grpc [--grpc-port 8444] for A2A v1.0 gRPC)
"$bin/install-host-service.sh" --source "$bin/antigravity-remote-host.mjs" --cli-source "$bin/antigravity-remote-cli.mjs" --systemd
```

### 3. Global Sign-In, Explicit Enrollment & Discovery

Run from an interactive human terminal (`antigravity-remote` privileged mutations strictly fail closed for agent shells and non-TTY sessions):

```pwsh
# 1. Sign in via GCP Cloud Run Google OIDC AuthBroker (pass --headless for the 8-char short code)
antigravity-remote login --broker https://ag-remote-broker-<hash>-ue.a.run.app

# 2. Explicitly enroll this host for Split-Origin Broker / Overlay discovery
antigravity-remote host enroll --broker https://ag-remote-broker-<hash>-ue.a.run.app

# 3. Discover same-account & allowlisted hosts across Broker + Overlay
antigravity-remote hosts discover
```

<details>
<summary>Build & install from source (for contributors or custom forks)</summary>

```pwsh
node -v        # >= v26.0.0
npm install
npm run verify # Typecheck, build bundles, unit + integration + strict packaging tests

# Install rebuilt plugin cleanly into ~/.gemini/config/plugins/antigravity-remote
pwsh -NoProfile -File scripts/install-plugin.ps1 -Rebuild

# Install local host daemon + CLI PATH shim from source dist/
pwsh -NoProfile -File scripts/install-host-service.ps1 -RegisterTask   # Windows
./scripts/install-host-service.sh --systemd                           # Linux (--launchd on macOS)
```

For full rolling fleet upgrade commands (`hosts upgrade`), offline LAN pairing (`host pair-token` / `pair`), and the complete CLI reference table, see [docs/TECHNICAL_OVERVIEW.md](./docs/TECHNICAL_OVERVIEW.md).

</details>

---

## Architecture Overview

### End-to-End Topology, 3-Transport Failover & Multi-Driver Execution

```mermaid
flowchart TB
    subgraph Local["Local Operator Workstation"]
        AGApp["Antigravity 2.0 App / agy CLI"]
        Coord["10 Agent MCP Tools (wait_remote_event background)"]
        MCP["MCP App UI (open_remote_fleet + 51 app_* tools)"]
        Sidecar["Live Sidecar Cockpit (127.0.0.1 + SSE)"]
        Hub["Local Hub Daemon (A2A v1.0 Client + Named Pipe / Unix Socket)"]
        SelfHost["Co-located HostDaemon (This Host Local Attach, A2A JSON-RPC)"]
    end

    subgraph Transports["3-Transport Auto Failover (A2A v1.0 + Lossless eventSeq)"]
        T1["1. overlay-https (Headscale / Tailscale: JSON-RPC / REST :8443, gRPC :8444)"]
        T2["2. relay-wss-e2ee (GCP AuthBroker + COS Relay E2EE: JSON-RPC 2.0 streaming)"]
        T3["3. https-mtls (Direct TLS 1.3 LAN/Domain: JSON-RPC / REST :8443, gRPC :8444)"]
    end

    subgraph Cloud["Optional Global Plane (100% GCP / Pure Pulumi)"]
        Broker["GCP Cloud Run AuthBroker (Cloud KMS + Firestore) + COS Relay/SwarmBoard (E2EE)"]
        Mesh["GCP Headscale WireGuard Mesh + Litestream GCS Backup (System / Whois / PoP)"]
    end

    subgraph Remote["Remote Host Daemon (Win / Linux / macOS)"]
        Host["HostDaemon + A2A v1.0 Server (@a2a-js/sdk) + node:sqlite Store + DriverRegistry"]
        D1["agy-acp (Default ACP Runtime)"]
        D2["a2a-v1.0 (Outbound @a2a-js/sdk Client)"]
        D3["agy-sdk (Python Worker Profiles)"]
        D4["ahp-v1.1 (VS Code AHP WS / Stdio)"]
        InA2A["11 Core A2A + 28 ag.* Ext (:8443) | Pure gRPC (:8444)"]
    end

    AGApp --> Coord
    Coord --> Hub
    MCP --> Hub
    Sidecar --> Hub
    Hub <--> SelfHost

    Hub --> T1
    T1 -. failover .-> T2
    T2 -. failover .-> T3

    T1 <--> Mesh
    Mesh <--> Host
    T2 <--> Broker
    Broker <--> Host
    T3 <--> Host

    Host --> D1
    Host --> D2
    Host --> D3
    Host --> D4
    InA2A --> Host
```

### Sovereign Permission Clamping, Approvals & Safe Landing

```mermaid
flowchart LR
    Call["Remote Session Request (callerMode)"] --> Clamp["Policy Clamping: min(caller, lease, host, workspace)"]
    Enroll["Explicit Host Enroll (host enroll)"] --> Auto["Auto-Enrolled Cap (bridged / sandbox_auto, 1y or Permanent)"]
    Auto --> Clamp
    Lease["Capability Lease (TTL or Permanent)"] --> Clamp

    Clamp --> Bridged["bridged (All Tools Escalate)"]
    Clamp --> Sandbox["sandbox_auto (Worktree Sandbox)"]
    Clamp --> TurboGate{"6-Digit + 3-Word SAS Step-Up?"}

    TurboGate -- Verified and Host Policy --> Turbo["turbo / Unrestricted Turbo"]
    Bridged --> Queue["Human Approval Queue (UI or TTY CLI)"]
    Sandbox -. Out-of-worktree or Push .-> Queue
    Queue -- Allow or Deny --> Exec["Isolated Worktree Session"]
    Turbo --> Exec

    Exec --> Landing{"Safe Landing Mode"}
    Landing -- Default --> Patch["patch (export_remote_patch + git apply --check)"]
    Landing -- Opt-In Policy --> Branch["ephemeral_branch (refs/heads/swarm/...)"]
    Patch --> Dispose["dispose_remote_session (Clean Worktree)"]
    Branch --> Dispose
```

> Deep technical architecture, the Cross-Host Swarm & E2EE Board Sequence Diagram, full CLI reference, and rolling upgrade mechanics live in [docs/TECHNICAL_OVERVIEW.md](./docs/TECHNICAL_OVERVIEW.md).

---

## Graphical Highlights

All screenshots below automatically adapt to your GitHub Dark or Light theme.

### Sovereign Approvals to Resumed Session Stream

Out-of-worktree actions and gated pushes pause cleanly in the approval queue until an interactive human grants Allow, immediately resuming the remote turn with live streamed diffs.

![Sovereign Approvals to Resumed Session Flow](./docs/media/approval-session-flow.gif)

### Fleet Overview, Multi-Driver Pills & SAS Turbo Step-Up

Track `UNRESTRICTED` posture, per-host failover order, active leases, available drivers (`ACP`, `A2A v1.0`, `AGY SDK`, `AHP v1.1`, `A2A In`), and 6-digit + 3-word SAS `turbo` step-up prompts at a glance.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/media/fleet-overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/media/fleet-overview-light.png" />
  <img alt="Remote Fleet Overview showing paired hosts, multi-driver badges, transport failover order, and SAS turbo step-up" src="./docs/media/fleet-overview-dark.png" />
</picture>

### Swarm Workstreams, Pure-DOM SVG Topology & E2EE Board

Correlates local Antigravity coordinators with remote `<worker>@<host>` slices, live transport RTTs, `patch ready` landing states, and the end-to-end encrypted Distributed Board Feed.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/media/swarm-topology-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/media/swarm-topology-light.png" />
  <img alt="Remote Fleet Swarm Workstreams with SVG Hub-to-Host-to-Worker topology graph and E2EE board" src="./docs/media/swarm-topology-dark.png" />
</picture>

### Live Session Cockpit & Monospace Diff Drawer

Inspect bounded `< 16 KiB` untrusted remote output, collapsible tool calls, `+`/`-`/`@@` unified diffs, isolated Git worktree branch bindings, and Cancel/Dispose controls in real time.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/media/session-diff-cockpit-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/media/session-diff-cockpit-light.png" />
  <img alt="Remote Fleet Live Session Cockpit with thought/tool stream and monospace diff drawer" src="./docs/media/session-diff-cockpit-dark.png" />
</picture>

### Dual-Surface MCP App Aux Pane Parity

Lean `< 800 KiB` SEP-1865 MCP App running inside Antigravity 2.0 desktop sidebar/Aux Pane with 1-click Discovered Fleet pairing and full Stage 4.5 Cockpit parity.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/media/mcp-app-aux-pane-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/media/mcp-app-aux-pane-light.png" />
  <img alt="Remote Fleet MCP App Aux Pane showing Discovered Fleet 1-click pairing and host summary" src="./docs/media/mcp-app-aux-pane-dark.png" />
</picture>

### Auto-Setup Readiness, Auto-Update & Rolling Fleet Upgrades

Pre-flight diagnostics for Node 26, Local Hub pipe, GCP Split-Origin E2EE Relay, LAN mTLS, and Mesh Overlay alongside GitHub Release checks and rolling upgrade dry-run plans.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/media/setup-discovery-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/media/setup-discovery-light.png" />
  <img alt="Remote Fleet Setup Readiness cards, GitHub Auto-Update controls, and Rolling Fleet Upgrade dry-run table" src="./docs/media/setup-discovery-dark.png" />
</picture>

---

## Documentation & Deployment Guides

| Document | Scope |
| :--- | :--- |
| [Technical Overview](./docs/TECHNICAL_OVERVIEW.md) | Full `v7.0.0` pure A2A v1.0 architecture, Cross-Host Swarm E2EE Sequence Diagram, security model, source build guide, and complete CLI reference |
| [Plugin Reference](./plugins/antigravity-remote/README.md) | Bundled plugin manifest highlights, dual-surface controls, and operator CLI summary |
| [GCP Split-Origin Broker & Relay](./deploy/gcp-broker/README.md) | Track A: Cloud Run v2 AuthBroker (Cloud KMS Ed25519 + Firestore Native) and auto-healed COS E2EE WSS Relay & SwarmBoard Gateway |
| [Self-Hosted Headscale Mesh](./deploy/headscale/README.md) | Track B: Commercial-safe Headscale v0.25+ WireGuard mesh overlay + Litestream GCS WAL backup setup |
| [Pure-GCP Pulumi IaC Stack](./deploy/pulumi/README.md) | 100% `@pulumi/gcp` declarative TypeScript provisioning for `stable` Track A + Track B infrastructure |
| [Media Capture Script](./scripts/capture-readme-media.mjs) | Deterministic headless Chromium generator reproducing all 12 screenshots and GIFs in `docs/media/` |
