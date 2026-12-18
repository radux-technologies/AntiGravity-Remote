# Remote Fleet (`antigravity-remote`) — Technical Documentation Overview

> **Looking for quick overview, screenshots, or pre-built installation?** See the repository [README.md](../README.md).

Native cross-host agent-to-agent (A2A v1.0) orchestration (`v7.0.0`, pure A2A v1.0 wire protocol) for **Antigravity 2.0 Desktop App** and **Antigravity CLI (`agy`)** across Windows, Linux, and macOS, built for **Node.js 26 Active LTS (`>=26.0.0`)** and the official Linux Foundation **`@a2a-js/sdk` (`^1.3.0`)**.

## Prerequisites

- **Node.js 26 Active LTS (`>=26.0.0`)** on every local workstation and remote host (`engines.node: ">=26.0.0"`, `esbuild` target `node26`, TypeScript `ES2024`).
- **Antigravity CLI (`agy`)** authenticated on each remote host (cached login auth reused by the `agy-acp` driver).
- **Git** for isolated per-session worktrees and patch export.
- **Optional global transports & IaC deployment:**
  - **Track A (Zero-Port Global Split-Origin E2EE Relay & Google OIDC AuthBroker):** 100% GCP deployment — Cloud Run v2 AuthBroker (Cloud KMS Ed25519 + Firestore Native) + auto-healed COS MIG E2EE Relay/SwarmBoard Gateway ([deploy/gcp-broker/README.md](../deploy/gcp-broker/README.md)).
  - **Track B (Mesh Overlay):** Self-hosted commercial-safe Headscale (with Litestream continuous GCS SQLite WAL replication) or Tailscale WireGuard mesh ([deploy/headscale/README.md](../deploy/headscale/README.md)).
  - **Declarative Pure-GCP Pulumi Stack (Track A + Track B):** End-to-end `@pulumi/gcp` IaC provisioning for `stable` ([deploy/pulumi/README.md](../deploy/pulumi/README.md)).

## Architecture Overview

- **Headless Local Hub Daemon & Federated Mesh (`plugins/antigravity-remote/mcp/remote_hub/local-hub.mjs`):** Singleton local daemon over an authenticated Windows named pipe (`\\.\pipe\antigravity-remote-hub-<hash>`) or `0600` POSIX Unix socket rooted in `$HOME/.gemini/config/antigravity-remote` with mandatory `ipc/hello` `bootToken` handshake. Multiplexes Antigravity 2.0 App, the **Remote Fleet** MCP App UI, the Live SSE Aux Pane Sidecar, `agy` CLI, and the `antigravity-remote` human terminal CLI—surviving UI restarts. Supports optional `<configDir>/hub-config.json` (`defaultCallerMode`, `defaultMode`, `mirrorToDesktopConversations`, `tlsCertPath`, `tlsKeyPath`, `tlsCaPath`). `LocalHubService` automatically attaches to the co-located `HostDaemon` pipe/socket (`This Host` / `localHostCard`) sharing `keys/host-x25519.{key,pub}`, syncs opt-in Antigravity 2.0 `ConversationService` bookmarks (`desktop-bookmarks.json`), and performs dual-path Zero-Knowledge Swarm discovery (`hub/discoverSwarms`). Includes hardened Windows elevation/firewall readiness probing in `SetupEngine` (`8000 ms` timeout with automatic `pwsh -> powershell` fallback).
- **Global-First 3-Transport `MultiTransportAdapter` (`@ag-remote/transport`):**
  Automatic ordered failover across up to 3 transports (**default order:** `overlay-https -> relay-wss-e2ee -> https-mtls`, customizable per host via `hosts transport-order`), preserving exact lossless `eventSeq` cursors across failovers:
  1. **`overlay-https` (Track B — Mesh Overlay):** Direct WireGuard LAN/WAN over self-hosted commercial-safe Headscale (or Tailscale) supporting `mtls`, `pinned-pop`, and `system-ca-pop` TLS modes with local `/localapi/v0/whois` or Ed25519 Proof-of-Possession verification and `<5 ms` fast-skip when no overlay daemon is present. See [deploy/headscale/README.md](../deploy/headscale/README.md).
  2. **`relay-wss-e2ee` (Track A — Zero-Port Split-Origin E2EE Relay & Confidential Google OIDC AuthBroker):** Outbound-only GCP Split-Origin transport pairing a serverless **Cloud Run v2 AuthBroker** (Firestore Native Mode + Cloud KMS `EC_SIGN_ED25519` PureEdDSA) with an auto-healed **Container-Optimized OS (COS) Relay Gateway** (Caddy Auto-TLS `relay-<ip>.sslip.io` or Cloud DNS custom domain, zero DB writes on the binary frame hot path). Every `agrt1.`/`agst1.` ticket cryptographically signs the authorized `relayOrigin` verified by clients before dialing, with forward-secret X25519 + AES-256-GCM end-to-end encryption and automatic single-step failover on `relay_quota_exhausted`. See [deploy/gcp-broker/README.md](../deploy/gcp-broker/README.md).
  3. **`https-mtls` (Direct LAN/Domain mTLS):** Direct TLS 1.3 mutual-auth HTTPS (`POST /a2a` JSON-RPC 2.0, `/v1/*` HTTP+JSON/REST, and optional `:8444` gRPC `lf.a2a.v1.A2AService`, with CA verification and SHA-256 certificate fingerprint pinning). Legacy `POST /rpc` was removed in `v7.0.0` and returns `404`; `GET /events` SSE remains active alongside `ag.events/subscribe`.
- **Pure A2A v1.0 Wire Protocol (`v7.0.0`, `@a2a-js/sdk` `^1.3.0` + `@ag-remote/protocol` `a2a-extensions.ts`):**
  - **Strict A2A v1.0 (Zero `v0.3` Compatibility):** `legacyCompat` is omitted everywhere; legacy `v0.3` method names (such as `message/send`) and missing/non-`1.0` `A2A-Version` headers are rejected.
  - **11 Core A2A v1.0 Methods Across 3 Bindings:** `SendMessage`, `SendStreamingMessage`, `GetTask`, `ListTasks`, `CancelTask`, `SubscribeToTask`, `CreateTaskPushNotificationConfig`, `GetTaskPushNotificationConfig`, `DeleteTaskPushNotificationConfig`, `ListTaskPushNotificationConfigs`, and `GetExtendedAgentCard`:
    - **JSON-RPC 2.0 (always on):** `POST /a2a` on `:8443` (also carried over `relay-wss-e2ee` via `rpc_stream_chunk` / `rpc_stream_end` frames and over the co-located `LocalHostAttach` named pipe / Unix socket).
    - **HTTP+JSON / REST (enabled by default, `restEnabled`):** `/v1/*` mounted via `@a2a-js/sdk/server/express` (`express@^5.1.0`) on the same `:8443` `HostHttpsServer`.
    - **gRPC (optional, `grpcEnabled`, default `grpcPort: 8444`):** Dedicated HTTP/2 TLS 1.3 listener (`@grpc/grpc-js`) serving **pure `lf.a2a.v1.A2AService`**. Note that `relay-wss-e2ee` uses JSON-RPC 2.0 rather than gRPC, with zero changes to `RelayGateway` binary routing.
  - **Persistent SQLite Stores (`node:sqlite`):** `DatabaseTaskStore` and `DatabasePushNotificationStore` backed by `kysely` + a lightweight Node 26 built-in `node:sqlite` (`DatabaseSync`) dialect (`taskDbPath`, WAL mode, idempotent startup DDL, owner-only ACLs, periodic retention pruning, and cross-tenant `ownerResolver` isolation returning indistinguishable not-found errors) — zero native addons (`better-sqlite3` is never bundled).
  - **RFC 8785 JCS + JWS Flattened `EdDSA`-Signed `AgentCard`:** Signed with the host's Ed25519 key (`alg: "EdDSA"`, `kid: hostId`). `GET /.well-known/agent-card.json` serves the minimal card (gated by `inboundA2a.publicAgentCard`, `false` by default); authenticated `GetExtendedAgentCard` returns full telemetry, workspaces, drivers, and transports. `AuthBroker` host registration/discovery optionally stores and returns validated `supportedInterfaces[]` (max 8 entries).
  - **8 Official A2A Extensions (`https://radux.uk/a2a/ext/*/v1`) & 28 `ag.*` Method Extensions:** `host-telemetry`, `workspace-isolation`, `session-control`, `approvals`, `artifacts`, `fleet-admin`, `swarm`, and `delegation`. All **28 `ag.*` Method Extensions** live **strictly on `:8443` `POST /a2a` (JSON-RPC) + `/v1/extensions/ag/...` (REST) + `relay-wss-e2ee` + the local attach pipe** — keeping `:8444` pure `lf.a2a.v1.A2AService`. Every `ag.*` call requires its `A2A-Extensions` URI, `fleet_pop_mtls` auth (never `bearer_token`), and Zod `.strict()` parameter validation.
  - **Per-Route mTLS & Enforced `X-AG-Lease` Verification:** Under `tlsMode: 'mtls'`, `HostHttpsServer` keeps `rejectUnauthorized: true` whenever `bearer_token` is disabled; it sets `requestCert: true, rejectUnauthorized: false` **only** when `inboundA2a.enabled && authModes.includes('bearer_token')`, allowing external `bearer_token` callers on core A2A routes (hard-clamped `<= sandbox_auto`) while strictly enforcing `socket.authorized === true` + Ed25519 PoP on every fleet route, `GetExtendedAgentCard`, and `ag.*` extension. **`X-AG-Lease` capability lease verification is enforced when supplied** (both on HTTPS and A2A/gRPC auth gates).
  - **Legacy RPC Removal (`v7.0.0`, Phase 2):** Legacy `POST /rpc` was removed and returns `404`, and legacy RPC method names over `relay-wss-e2ee` and the local attach IPC pipe return `-32601` (only A2A v1.0 core methods + `ag.*` extensions are accepted, plus `attach/hello` and `events/subscribe` on IPC). `signHostCard` and `verifyHostCard` were removed in favor of RFC 8785 JCS + JWS `EdDSA`-signed `AgentCard`s (`HostCard.signature` is now optional on internal telemetry projections). `GET /events` SSE, relay `ev_sub`, and local attach `events/push` remain active alongside `ag.events/subscribe`. Peers must be upgraded to `v6.0.0` before moving to `v7.0.0`.
- **Remote Host Daemon (`dist/antigravity-remote-host.mjs`) & Multi-Driver `DriverRegistry` (`@ag-remote/drivers`):**
  - Hosts run a pluggable `DriverRegistry` supporting concurrent sessions across multiple drivers on a single `HostDaemon` (with `${driverKind}:${driverSessionId}` collision-isolated routing, sovereign per-host and per-workspace `allowedDrivers[]` / `defaultDriver` policy clamping defaulting to `["agy-acp"]`, live `HostCard.drivers[]` health & sanitized `profiles[]`, and read-only `ag.host/drivers` RPC):
    1. **`agy-acp` (default):** Wraps `agy acp --process-per-session` (`--sandbox` by default, or `--dangerously-skip-permissions` exclusively when Full Unrestricted Turbo is enabled) across Windows, Linux, and macOS, reusing cached `agy` auth and preserving native `fork`, `steer`/FIFO queue, `cancel`, diffs, and primary/subagent permission callbacks. Includes async health checks (`15,000 ms` timeout + automatic retry) and background `HostDaemon` driver recovery (`driverRecoveryDelaysMs: [15_000, 60_000]`).
    2. **`a2a-v1.0` (Outbound Google/LF A2A `v1.0` Driver):** Powered by `@a2a-js/sdk/client` (`ClientFactory`, `DefaultAgentCardResolver`, `JsonRpcTransportFactory`, `RestTransportFactory`, `GrpcTransportFactory`) targeting host-local `daemon-config.json` `drivers.a2a.targets[]` profiles. Uses `createGuardedA2aFetch()` for `/.well-known/agent-card.json` discovery (with configurable `cardCacheTtlMs`, default 5 min) and strict SSRF guards (`https:` default, loopback-only `http:` opt-in, rejects `169.254.*`/`0.0.0.0`/redirects/cross-origin `supportedInterfaces[].url`, UTF-8 byte-counting caps of `256 KiB` card / `2 MiB` JSON-RPC / `512 KiB` SSE, optional `cork()` TLS fingerprint pin & custom CA), supports `metadata.skillId` multi-skill routing, `text`/`raw`/`url`/`data` parts, configurable auth modes (`header`, `bearer`, `mtls`, `pop`, `oauth2`), strict `A2A-Version: 1.0`, `TASK_STATE_INPUT_REQUIRED` elicitation bridging, `Artifact` diff/delta streaming, and host-local `authEnvVar` secret scrubbing.
    3. **`agy-sdk` (Multi-Backend Per-Session Python Antigravity SDK Driver):** Runs an isolated per-session Python 3.10+ worker (`agy-sdk-worker.py`, embedded inside `dist/antigravity-remote-host.mjs` and extracted atomically with owner-only ACLs) wrapping host-installed `google_antigravity` across `local-compat` (local compatible HTTP endpoints such as Ollama / LM Studio), `litert`, `gemini-api`, and `vertex` profiles with strict allowlisted child env, host-local `apiKeyEnvVar` / `projectEnvVar` isolation, fail-closed `sandbox` enforcement, `reapProcessTree` teardown, and defense-in-depth secret scrubbing.
    4. **`ahp-v1.1` (VS Code Agent Host Protocol `v1.1`/`v1.2` Driver):** Pure-Node-26 zero-dependency driver supporting SSRF-guarded WebSocket (`wss:` default, loopback-only `ws:` opt-in) and host-local `stdio` (`shell: false`, allowlisted env, `reapProcessTree`) Agent Hosts configured under `drivers.ahp.targets[]`, with protocol negotiation, monotonic-seq reducer replay across transient WS reconnects, `fork`/`steer`/`cancel`/diffs/`subagent_approvals`, and honest `sandbox` reporting (falls back to unavailable stub status when disabled).
  - **Opt-In External Inbound A2A `v1.0` Surface (`daemon-config.json` `inboundA2a`):** Disabled (`404`) by default for unauthenticated/external callers on `HostHttpsServer`. When explicitly enabled, exposes `GET /.well-known/agent-card.json` (`publicAgentCard: false` by default) and the 11 core A2A v1.0 methods across `POST /a2a` (JSON-RPC), `/v1/*` (REST when `restEnabled !== false`), and optional `:8444` gRPC (`grpcEnabled: true`) with `fleet_pop_mtls` + per-route opt-in `bearer_token` (hard-clamped `<= sandbox_auto`), strict per-actor SQLite tenant isolation, `tool_permission` (`TASK_STATE_WORKING`, operator-only) vs `elicitation` (`TASK_STATE_INPUT_REQUIRED`) separation, `thought` delta stripping on both `SendMessage` and `SendStreamingMessage`, configurable per-skill `disposeOnComplete`, and read-only `antigravity-remote host a2a-card [--json]` inspection of the JWS-signed `AgentCard`.
  - **E2EE Distributed Swarm Board, Same-Owner Sharing & Zero-Knowledge Discovery:** Enforces `sessionSharingPolicy` (`owner_full` default for verified same-owner peers, `owner_observe` read-only, or fail-closed `peer_isolated` for guest/manual peers), persists durable session history on each `HostDaemon` in `<dataDir>/sessions-history.jsonl` (`500`-entry ring, `<= 16 KiB` per line), and supports cross-session discovery (`list_hosts({ includeSessions: true, includeLocal: true, includeHistory: true })`, `wait_remote_event({ swarmId })`), verified tamper-evident multi-hop delegation (`AG_REMOTE_DELEGATION_CHAIN` with anti-escalation & cycle detection), subagent attribution (`sourceAgent`, `subagentId`), and an end-to-end encrypted (`HKDF-SHA256` + `AES-256-GCM`) distributed swarm board across the GCP Split-Origin COS Relay Gateway (`broker`, backed by Firestore Native TTL persistence and Cloud KMS-signed `agst1.` tickets) and always-on `HostDaemon` Overlay HTTPS (`overlay`) with single-swarm worker IPC pipes (`antigravity-remote swarm post|read`) and autonomous `@mention`/`@#channel` wakeups that survive originating Hub sleep. Origin Hubs wrap `swarmKey` per verified same-owner host via `X25519` (`encryptionPublicKeyPem`) and publish opaque `SwarmRegistryEntry` metadata to `POST /v1/swarms` and `HostDaemon` `GET /swarm` / `POST /swarm/:swarmId/meta` (`swarm/list` + `swarm/announce`) with zero plaintext leakage to brokers.
  - Loads `<dataDir>/daemon-config.json` merged under CLI flags (`--service`, `--https-host`, `--https-port`, `--https-advertise-host`, `--tls-cert`, `--tls-key`, `--tls-ca`, `grpcEnabled`, `grpcPort`, `restEnabled`, `taskDbPath`, overlay, relay broker, `inboundA2a`, and host-local `drivers` config). Installers pass `--service` explicitly so service status is accurately reported.
- **Dual-Surface AntiGravity 2.0 UI & Shared Stage 4.5 Cockpit (`@ag-remote/mcp-server`, `@ag-remote/ui-shared`, `@ag-remote/ui-mcp-app`, `@ag-remote/sidecar-board`):**
  - **Onyx Light & Dark Design System:** Quiet monochrome surfaces, hairline borders, crisp inline SVG icons, strict zero-`innerHTML` DOM construction, keyboard-accessible tabs, `This Host` card, live Host Card driver pills (`ACP`, `A2A v1.0`, `AGY SDK`, `AHP v1.1`, plus `A2A In`, active A2A binding pill `gRPC`/`REST`/`JSON-RPC`, `JWS Verified` badge, and inspectable `AgentCard` skills list) + Session/Swarm `driverKind`/`driverProfile` & `ownerScope` provenance badges (`Hosted Here`, `Fleet Peer`, `History`) with scope filter chips + collapsible **Distributed Board Feed**, and automatic host theme synchronization across inline, Aux Pane, and global full-page layouts.
  - **Shared Stage 4.5 Cockpit Parity (`@ag-remote/ui-shared/cockpit`):** Both the **Remote Fleet MCP App** (`fleet.html`) and **Live Sidecar Cockpit** mount the shared Stage 4.5 Cockpit controllers (`fleet-config`, `session-cockpit`, `swarm-cockpit`, `telemetry-panel`, `ag2-bridge`), delivering interactive host/workspace policy configuration (`sessionSharingPolicy`, `mirrorToDesktopConversations`), daemon log & hardware telemetry tails, live session `launch`/`fork`/model+mode switching/FIFO Queue-vs-Steer control, **Hand Off to Chat** Antigravity 2.0 conversation launcher, **Discover Fleet Swarms**, pure-DOM SVG Fleet & Swarm Topology Graph with Human `@mention` E2EE board posting, Rolling Fleet Upgrades (`upgrade.progress`), and Antigravity 2.0 plugin drift/MCP refresh/coordinator integration on either surface.
  - **MCP App (`Remote Fleet` via `open_remote_fleet`):** Global left-sidebar, Aux Pane, and responsive inline UI compiled into a lean `< 800 KiB`, zero-CDN HTML bundle (`fleet.html`) with a strict concurrency-3 FIFO + reserved urgent slot 4 scheduler, bounded parallel `listHosts` probing with cached offline host cards, retry banner with exponential-backoff auto-retry, and one-click **Open Full Cockpit in Sidecar** (`sidecar://antigravity-remote/fleet_board/`) handoff.
  - **Live Sidecar Cockpit (`sidecar://antigravity-remote/fleet_board/`):** Custom `127.0.0.1` HTTP + Named-Pipe push SSE (`hub/subscribeEvents`) server loading `sidecar_sdk/preload.js` before `/styles.css` with strict CSP (including `plugin:` `frame-ancestors`), virtual-origin `Host`/`Origin`/`X-Sidecar-Token` validation, SHA-256 `ETag` + `?since=` delta `/api/snapshot` gateway fallback, SSE polling fallback, Two-Tier Sovereign Remote Admin policy/daemon-config editing (`allowRemoteAdmin: true` + Turbo peer for Tier-1 ops vs local-only `403 LOCAL_ONLY_ESCALATION` locks on Tier-2 security relaxations), and hidden-frame pause/60s keepalive.
  - **CLI Context Hygiene:** `server.mjs` inspects MCP `initialize` `capabilities.extensions["io.modelcontextprotocol/ui"]`; `agy` CLI receives **only the 10 agent tools** (supporting `includeLocal`/`includeHistory`/`includeAgentCard` on `list_hosts` and optional `driverKind`/`driverProfile` on `create_remote_session`, zero `app_*` tools leaked; conditional 11th `manage_fleet` tool only when `agentControlPolicy !== "standard"`), while `open_remote_fleet` plus **67 `app_*` tools** (**68 UI tools**, **78 tools total** in standard mode, including read-only `app_get_agent_card`, `app_get_swarm_workstreams`, `app_discover_swarms`, `app_handoff_to_chat`, `app_get_session_stream`, `app_send_session_message`, and the 16 Hub/Remote/Headscale management tools) are exposed strictly to UI hosts; `wait_remote_event` runs with `background: "always"` and `timeoutSeconds: -1`.

## Sovereign Permission Model, OIDC Enrollment & Instant Revocation

Every remote session clamps permissions strictly via:

```text
effectiveMode = min(callerMode, lease.maxMode, hostPolicy.maxAllowedMode, workspacePolicy.maxAllowedMode)
```

1. **Explicit Local Enrollment (`antigravity-remote host enroll`):** Enabling remote discovery, OIDC Broker attestation, or overlay transports is an explicit per-host local operator action—completely independent of Antigravity 2.0 App Remote Control (`agy remote-control`).
2. **Same-Account Auto-Enrollment Ceiling & Lease Defaults:** Authenticated same-account (or explicitly allowlisted) peers auto-enroll up to `bridged` or `sandbox_auto` with a **1-year default (`31,536,000` s)** or selectable **Permanent (`expiresAt: null`)** lease—auto-enrollment **never** grants `turbo`.
3. **`bridged` (default):** Sovereign remote policy + bridged human Allow/Deny approvals (`inputNeeded` queue -> **Remote Fleet** MCP App, Live SSE Sidecar, or `antigravity-remote approve <id>`). Agents can never self-approve; all privileged CLI and Local Hub IPC mutations fail closed by default whenever agent environment markers are present or stdin is non-TTY.
4. **`sandbox_auto`:** Auto-approves in-worktree sandboxed actions (`--sandbox`); escalates `git push`, destructive commands, host `ask` rules, and outside-worktree paths (including symlink escapes) to the human approval queue.
5. **Constrained `turbo` & Explicit SAS Step-Up:** Promoting any auto-enrolled peer to `turbo` requires explicit human out-of-band **6-digit + 3-word Short Authentication String (SAS)** verification (`host promote-peer` or MCP App SAS step-up modal), plus remote `host-policy.json` (`allowTurbo: true`) and a human-authorized `turbo` lease (finite TTL or permanent). Keeps `hardDenyPathGlobs` / `hardDenyCommandRegexes` and hash-chained JSONL audit logging enforced.
6. **Full Unrestricted Turbo (`unrestrictedTurbo: true`):** Owner-authorized autonomous mode initialized via `host init --unrestricted-turbo` (sets `unrestrictedTurbo: true`, `allowArbitraryCwd: true`, `allowUnsandboxedTurbo: true`, `defaultMode: "turbo"`, and `0` = unlimited caps for concurrent sessions, delegation depth, rate limits, and snapshot/patch/stage byte limits; optional `auditEnabled: false`). Combined with SAS-verified `turbo` promotion or one-time permanent pairing (`pair --permanent --mode turbo`) and `hub-config.json` (`defaultCallerMode: "turbo"`), agents can spawn autonomous non-sandboxed sessions (`--dangerously-skip-permissions`) in any remote `cwd` with zero approval prompts—while `bridged` and `sandbox_auto` sessions remain strictly enforced whenever requested.
7. **Instant Per-Device Revocation:** Running `antigravity-remote host revoke-peer <peerHostId>` (or clicking **Revoke** in the UI) immediately revokes the device locally, purges active leases, triggers immediate Cloud Run AuthBroker -> COS Relay Gateway private VPC `:8089` OIDC-authenticated disconnect, and terminates live streams regardless of remaining lease TTL.
8. **Sovereign Hybrid Safe Landing (`patch` default + opt-in `allowEphemeralBranchPush`):** Remote sessions default to `landingMode: "patch"` (`export_remote_patch` -> local `git apply --check` -> independent read-only review -> local merge -> `dispose_remote_session`). Large/binary diffs can opt into `landingMode: "ephemeral_branch"` (`export_remote_patch(pushEphemeralBranch: true)`) ONLY when the target host explicitly enables `allowEphemeralBranchPush: true` (default `false` even on `unrestrictedTurbo` hosts) in `host-policy.json` or its workspace export; pushes are strictly locked to `refs/heads/swarm/<swarmId>/<workerName>` on `allowedPushRemote` (default `origin`) with zero `--force`, never touching `main`/`master`, and record a hash-chained `session.ephemeral_branch_pushed` audit entry.
9. **Tiered `agentControlPolicy` (`standard` | `updates` | `admin` | `unrestricted`) & Fail-Closed Default:** By default (`agentControlPolicy: "standard"`), all privileged CLI, `host-daemon`, and Local Hub IPC mutations strictly fail closed whenever agent environment markers are detected or stdin is non-TTY, and `agy` CLI sees strictly 10 agent tools. Fleet owners may explicitly opt into higher tiers in `hub-config.json` / `host-policy.json`:
   - `updates`: unlocks update check/apply/rollback/config and rolling fleet upgrades (`manage_fleet` tool exposed as conditional 11th MCP tool).
   - `admin`: unlocks hub/host config, host policy & daemon config updates, restart/reload, diagnostics, logs, transport ordering, and session control.
   - `unrestricted`: unlocks approvals, pairing, leases, SAS step-up, peer revocation, enrollment, and setup with truthful `actor: "mcp_agent"` audit logging.
10. **Single-Stream SemVer 2.0 Release Pipeline (`stable`) & Autonomous Fleet Self-Updates:**
   - **CI/CD & Pure-GCP Infra Stack:** `.github/workflows/release.yml` runs on push to `main` (and `workflow_dispatch` / tag push), uses `scripts/bump-version.mjs` with Conventional Commits to publish verified `vX.Y.Z` `stable` SemVer 2.0 GitHub Releases, and—when `deploy/` changes—authenticates to GCP via keyless Workload Identity Federation (WIF), builds and pushes immutable pinned `@sha256:...` `auth-broker` and `relay-gateway` Node 26 container images to Artifact Registry, and deploys the pure-GCP Pulumi `stable` stack (Track A + Track B Headscale VM with Litestream GCS WAL backup).
   - **Autonomous Pull + Native RPC Push Rollout:** `HostDaemon` runs a background `HostSelfUpdateAgent` (ETag `If-None-Match` / `304 Not Modified`, 12h default poll (configurable), shared `updates/update.lock` with `LocalHub`, mandatory `SHA256SUMS.txt` check + `node --check` + rollback snapshot + detached restart). `LocalHub` orchestrates rolling fleet upgrades (`Remote -> Local`) natively over `ag.host/applyUpdate` across all 3 transports.

## Cross-Host Swarm Orchestration (`fleet-swarm` & `council-swarm`)

- **`fleet-swarm` Plugin Skill (`plugins/antigravity-remote/skills/fleet-swarm/SKILL.md`):** Guides multi-host `/swarm` fan-out across paired workstations using the exact 10 existing agent MCP tools: tag parallel `create_remote_session` calls with `swarmContext: { swarmId, threadId, workerName, role, councilMode }` and `landingMode`, then park on a single reactive `wait_remote_event(sessionIds: [...])`.
- **`council-swarm` Offload Conventions:** `/council-swarm:orchestrate` and `/council-swarm:council-build` coordinators can offload heavy build, test, and implementation slices to paired remote hosts while preserving the 5-step `council.json` worktree landing discipline (`Commit -> Cross-Family Verify -> Merge/Cherry-Pick -> Confirm Clean -> Kill`) and keeping independent cross-family verification separate from remote authoring (always treating remote diffs and outputs strictly as untrusted data).
- **Live Swarm Correlation & Read-Only Viewer CLI:** Local Hub's strictly read-only `SwarmCorrelator` safely merges local Antigravity `.system_generated/swarm/{plan.json,members.json}` (with UUID validation, `realpath` containment, and 64 KiB read caps) with remote `swarmContext` sessions into the **Swarm Workstreams** tab and the read-only `antigravity-remote swarm --json [--watch] <swarmId>` NDJSON viewer CLI.
- **Proactive Fleet Health Alerts (`healthAlerts[]`):** Surfaces 30-day broker attestation expiry warnings (`<= 7 days` / expired), `relay_quota_exhausted`, and degraded transport failovers automatically across `list_hosts`, `whoami`, `hosts list`, the sticky Health Alert Strip, and the Live Sidecar (strictly redacted, zero secrets).

```mermaid
sequenceDiagram
    autonumber
    participant Coord as "Local Coordinator (Antigravity)"
    participant Hub as "Local Hub Daemon (IPC + Swarms)"
    participant Board as "E2EE Swarm Board (GCP COS Relay / Overlay)"
    participant Host as "Remote Host Daemon (DriverRegistry)"
    participant Worker as "Remote Worker (agy-acp / sdk / ahp)"

    Coord->>Hub: "create_remote_session(hostId, swarmContext, landingMode)"
    Hub->>Host: "MultiTransportAdapter (overlay -> relay-wss-e2ee -> https-mtls)"
    Host->>Worker: "Spawn isolated git worktree + sandboxed driver process"
    Coord->>Hub: "wait_remote_event(sessionIds, swarmId)"

    Worker-->>Host: "Execution stream deltas + untrusted diff"
    Host->>Board: "Post HKDF-SHA256 + AES-256-GCM encrypted board message"
    Board-->>Host: "Push wakeup to @mentioned worker or coordinator channel"
    Host-->>Hub: "Stream eventSeq deltas and approval requests"

    alt "Human Approval Required (bridged or out-of-worktree)"
        Hub-->>Coord: "Wakeup with needs_input and approvalId"
        Coord->>Host: "Human Allow/Deny via UI or interactive TTY CLI"
        Host->>Worker: "Resume turn with approved capability"
    end

    Worker-->>Host: "Turn completed with verified changes"
    Host-->>Hub: "Reactive completion event via wait_remote_event"
    Coord->>Hub: "export_remote_patch or fetch_remote_artifact (untrusted)"
    Coord->>Coord: "Independent review + git apply --check + merge"
    Coord->>Hub: "dispose_remote_session(removeWorktree: true)"
```

## Build & Install From Source (Node.js 26 Active LTS)

For pre-built GitHub Release binaries and archive installation, see [README.md](../README.md#quick-install-v700). To build, verify, and install from a Git checkout:

### 1. Build & Verify Locally

```pwsh
node -v        # >= v26.0.0
npm install
npm run verify
```

### 2. Install Plugin (Global Antigravity App & CLI)

```pwsh
# Dry-run preview + strict plugin validation
pwsh -NoProfile -File scripts/install-plugin.ps1 -Rebuild -WhatIf

# Live sync into ~/.gemini/config/plugins/antigravity-remote
pwsh -NoProfile -File scripts/install-plugin.ps1 -Rebuild
```

> Never hand-edit `~/.gemini/config/config.json`. Enable the optional `antigravity-remote/fleet_board` Live SSE Sidecar once in Antigravity **Customizations -> Plugins -> Remote Fleet**.

### 3. Install Remote Host Service & `antigravity-remote` PATH Shim

On each Windows, Linux, or macOS host, the host installer deploys both `antigravity-remote-host.mjs` and the `antigravity-remote` CLI PATH shim (`$DataDir\bin\antigravity-remote.{cmd,ps1}` on User `PATH` for Windows, or `~/.local/bin/antigravity-remote` on Linux/macOS):

```pwsh
# Windows host (strict bridged default, registers Scheduled Task "AntiGravityRemoteHost" + User PATH shim)
pwsh -NoProfile -File scripts/install-host-service.ps1 -RegisterTask

# Windows host (Full Unrestricted Turbo + HTTPS mTLS on TCP 8443 + optional A2A v1.0 gRPC on TCP 8444 + User PATH shim)
pwsh -NoProfile -File scripts/install-host-service.ps1 -UnrestrictedTurbo -HttpsPort 8443 -EnableGrpc -GrpcPort 8444 -RegisterTask

# Linux/macOS host (installs service + ~/.local/bin/antigravity-remote shim; add --enable-grpc [--grpc-port 8444] for gRPC)
./scripts/install-host-service.sh --systemd   # or --launchd on macOS
```

### 4. Global Sign-In, Explicit Enrollment & Discovery (Track A / Track B)

```pwsh
# Sign in via GCP Cloud Run Google OIDC AuthBroker (pass --headless for the 8-char short-code flow)
antigravity-remote login --broker https://ag-remote-broker-<hash>-ue.a.run.app

# Explicitly enroll this host for Split-Origin Broker / Overlay discovery
antigravity-remote host enroll --broker https://ag-remote-broker-<hash>-ue.a.run.app

# Discover same-account & allowlisted hosts across Broker + Overlay
antigravity-remote hosts discover

# Optional: Promote a discovered peer to turbo via 6-digit + 3-word SAS verification
antigravity-remote host promote-peer <peerHostId> --mode turbo --sas <code6> [--challenge <id>] [--workspaces <w1,w2|*>] [--unrestricted]
```

For offline/LAN-only manual pairing without a broker:

```pwsh
# On remote host:
antigravity-remote host pair-token --endpoint https://remote-host:8443

# On local workstation (interactive TTY) — primary https-mtls + permanent lease:
antigravity-remote pair <pairing-token> --transport https-mtls --mode turbo --permanent
```

## Zero-Downtime Rolling Fleet Upgrades (`hosts upgrade` & `-UpgradeOnly` / `--upgrade-only`)

Existing hosts running `overlay-https`, `relay-wss-e2ee`, or `https-mtls` upgrade in place with zero policy, certificate, or lease loss:

```pwsh
# Human-only rolling fleet upgrade across paired hosts in strict Remote -> Local order
# (pre-validates bundle via `node --check`, verifies remote SHA-256 BEFORE stopping the service,
# preserves host-policy.json / daemon-config.json / certs/, probes post-upgrade health,
# and automatically rolls back to *.prev.mjs and aborts remaining hosts on failure):
antigravity-remote hosts upgrade --dry-run
antigravity-remote hosts upgrade

# Single-host manual upgrade on Windows (PowerShell 5.1+):
pwsh -NoProfile -File scripts/install-host-service.ps1 -UpgradeOnly

# Single-host manual upgrade on Linux / macOS:
./scripts/install-host-service.sh --upgrade-only --systemd   # or --launchd on macOS
```

- **Automatic v1 -> v2 Store Migration:** On first startup, Local Hub atomically backs up `known-hosts.v1.bak.json` (owner-only ACLs) before migrating `known-hosts.json` to schema v2 while retaining all pinned keys, endpoints, and permanent `turbo` leases.
- **Recommended Rollout Order:** Run `antigravity-remote hosts upgrade` (**Remote -> Local**, strictly fail-closed human TTY), followed by `scripts/install-plugin.ps1 -Rebuild` (or pre-built GitHub Release update) on operator workstations.

## Operator Terminal CLI Reference (`antigravity-remote`)

Once installed via `install-host-service.{ps1,sh}`, invoke `antigravity-remote` directly from `PATH` (or run `node dist/antigravity-remote-cli.mjs` from a repo checkout). Privileged commands strictly fail closed when invoked from agent shells or non-TTY stdin and must be run in an interactive human terminal.

| Command | Description |
| :--- | :--- |
| `antigravity-remote login [--broker <url>] [--headless] [--no-browser]` | Sign in via Google OIDC Broker (Desktop PKCE or headless short-code flow; pass `--headless` / `--no-browser` when no GUI is available) |
| `antigravity-remote logout` | Revoke Broker session and remove local auth session |
| `antigravity-remote whoami [--json]` | Inspect signed-in Google identity, local `hostId`, broker URL, overlay identity, and proactive `healthAlerts[]` |
| `antigravity-remote hub start\|status\|stop` | Manage the local headless Hub Daemon |
| `antigravity-remote host enroll [--broker <url>] [--overlay] [--allow-identity <email\|hd:domain>]` | Explicitly enroll the local host for remote discovery and transports |
| `antigravity-remote hosts discover [--broker <url>] [--json]` | Discover same-account and allowlisted hosts across Broker + Overlay |
| `antigravity-remote hosts list\|probe\|remove <hostId>` | Inspect paired hosts (active/fallback transports, live drivers, `UNRESTRICTED` posture, identity, `healthAlerts[]`) or remove a host |
| `antigravity-remote hosts drivers <hostId> [--refresh] [--json]` | Inspect live driver availability, capabilities, and sanitized `profiles[]` on a paired remote host (read-only) |
| `antigravity-remote host a2a-card [--json]` | Inspect the local host's synthesized opt-in Inbound A2A `v1.0` `AgentCard` (read-only, zero secrets) |
| `antigravity-remote hosts transport-order <hostId> <overlay-https,relay-wss-e2ee,https-mtls \| default>` | Customize per-host automatic failover order |
| `antigravity-remote hosts upgrade [--hosts <h1,h2\|all>] [--dry-run] [--skip-local] [--json]` | Rolling Remote -> Local fleet upgrade with SHA-256 verification, health probe, and automatic `.prev.mjs` rollback (TTY-only) |
| `antigravity-remote swarm list [--refresh] [--json]` | Discover active/historical cross-host E2EE swarms across Broker, Overlay, and the local host with X25519 key unwrapping |
| `antigravity-remote swarm post\|read [--channel <ch>] [--swarm <swarmId>] [--json]` | Post or read E2EE distributed swarm board messages from inside a remote session or via Local Hub |
| `antigravity-remote swarm --json [--watch] [--roster-only] [--db <db>] <swarmId>` | Strictly read-only NDJSON viewer emitting correlated local + remote swarm snapshots/deltas compatible with builtin `swarm_board` |
| `antigravity-remote pair <token> [--transport ...] [--mode ...] [--permanent] [--unlimited]` | Verify a 5-minute signed pairing token, pin host + fallback transports, and optionally mint a permanent lease (TTY-only) |
| `antigravity-remote host promote-peer <peerHostId> --mode turbo --sas <code6> [--challenge <id>] [--workspaces <w1,w2\|*>] [--unrestricted]` | Complete out-of-band 6-digit + 3-word SAS step-up to promote a peer to `turbo` (TTY-only) |
| `antigravity-remote host revoke-peer <peerHostId> [--reason <text>]` | Instant local + Broker revocation, lease purge, and live stream disconnect (TTY-only) |
| `antigravity-remote host allow-identity <add\|remove\|list> [<email\|hd:domain>]` | Manage cross-account identity allowlist entries on the local host |
| `antigravity-remote lease mint <hostId> [--workspaces <ids\|*>] [--mode bridged\|sandbox_auto\|turbo] [--ttl 1y\|<dur>] [--permanent] [--unlimited] [--confirm-turbo]` | Mint capability leases (1-year default for `bridged`/`sandbox_auto`, optional permanent/unlimited caps; `lease create --host <id>` supported as alias; TTY-only) |
| `antigravity-remote lease list [--host <id>]` / `lease revoke <leaseId>` | Inspect active leases or revoke a specific lease |
| `antigravity-remote sessions list [--host <id>] [--local] [--history] [--json]\|inspect <hostId> <sessionId>\|cancel\|dispose` | Inspect (live, local-inbound, or persisted `sessions-history.jsonl` records) and control remote sessions headlessly |
| `antigravity-remote approvals list\|watch` | View or stream pending cross-host human approvals |
| `antigravity-remote approve <approvalId>` / `deny <approvalId>` | Sign and submit human Allow/Deny decision (TTY-only) |
| `antigravity-remote host init [--unrestricted-turbo]\|trust-peer\|pair-token\|serve\|status\|drivers [--json]` | Delegate directly to the Remote Host Daemon CLI (`host drivers` is read-only and never prints secrets) |

## Extension Slots, Protocol Integrations & Media Generation

- **A2A `v1.0` Server & Extensions (`@a2a-js/sdk` `^1.3.0`):** Official SDK transport handlers (`JsonRpcTransportHandler`, Express `restHandler`, gRPC `A2AService`), SQLite stores (`kysely` + `node:sqlite`), and `@ag-remote/protocol` `a2a-extensions.ts` (8 extension URIs under `https://radux.uk/a2a/ext/*/v1` and 28 Zod-`.strict()` `ag.*` Method Extensions on `:8443` / relay / local pipe) power `HostDaemon` with RFC 8785 JCS + JWS `EdDSA`-signed `AgentCard`s, Ed25519 PoP, per-route mTLS, enforced `X-AG-Lease` capability lease verification, and zero-trust framing.
- **VS Code AHP `v1.1.0` (`ahp-v1.1`):** Supported natively on `HostDaemon` as a read-only/sandboxed inspection driver alongside `agy-acp`, `a2a-v1.0`, and `agy-sdk`.
- **Deterministic Documentation Media (`scripts/capture-readme-media.mjs`):** Serves compiled `v7.0.0` Sidecar and MCP App bundles with synthetic zero-PII fixtures to regenerate Dark/Light PNGs and GIF89a walkthroughs cleanly into `docs/media/`.
