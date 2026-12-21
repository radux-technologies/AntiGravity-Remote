# Remote Fleet Architecture & Protocol Reference

Deep protocol, transport, multi-driver, UI surface, and release architecture for **`antigravity-remote`** (**Remote Fleet**). Load on demand when troubleshooting transport failover, A2A v1.0 wire bindings, driver profiles, UI surfaces, or `agentControlPolicy` tiers.

## 1. Global-First 3-Transport Failover & Identity Provenance

Unless overridden per host via `antigravity-remote hosts transport-order`, the Local Hub connects in ordered failover priority:

1. **`overlay-https`:** Direct WireGuard mesh LAN/WAN via Headscale/Tailscale with local Whois or Proof-of-Possession verification and `<5 ms` fast-skip when no overlay daemon is present.
2. **`relay-wss-e2ee`:** Outbound-only GCP Split-Origin Cloud Run AuthBroker + COS Relay Gateway with Cloud KMS-signed `relayOrigin` tickets and forward-secret X25519 + AES-256-GCM end-to-end encryption (zero inbound firewall ports).
3. **`https-mtls`:** Direct LAN TLS 1.3 mutual-auth.

Key transport and identity telemetry surfaced by `list_hosts`:

- **`activeTransport` & `availableTransports`:** Live connected transport (or `null` when offline / `probeTimedOut: true`) and all configured transports across the 3 supported links.
- **`relayQuotaExhausted`:** When `true`, free relay quota was reached and the Hub automatically failed over to the next available transport (`https-mtls` / `overlay-https`) without dropping `eventSeq` cursors. Report concisely as a non-fatal failover notice.
- **`healthAlerts[]` (read-only proactive telemetry):**
  - `attestation_expiring` (`<= 7d` remaining on the 30-day broker attestation) / `attestation_expired`: advise the human operator to run `antigravity-remote login` or click **Renew Sign-In** in the **Remote Fleet** MCP App.
  - `relay_quota_exhausted` / `transport_degraded`: non-fatal failover notices.
  - `legacy_peer_missing_owner_identity`: clears automatically on verified same-owner `google-oidc-broker` / `overlay-whois` reconnect (preserving `publicKeyPem` and `maxAllowedMode` with `peer.ownership_backfilled` audit provenance), or manually via interactive terminal `antigravity-remote host reconcile-peers --same-owner`.
- **`identityProvider`, `ownerEmail`, `ownerHd`, `overlayNodeStableId`, `autoEnrolledMode`:** Read-only provenance (`google-oidc-broker`, `overlay-whois`, or `pinned-key-only`). Explicit per-host enrollment (`antigravity-remote host enroll`) is strictly local and completely independent of Antigravity 2.0 App Remote Control / `agy remote-control`.
- **`stepUpRequiredForTurbo`:** When `true`, an auto-enrolled peer is capped at `bridged` or `sandbox_auto` until explicit out-of-band 6-digit + 3-word SAS step-up completes.

## 2. Pure A2A v1.0 Wire Protocol & Federated Mesh

- **Pure A2A v1.0 (`@a2a-js/sdk` `^1.3.0`):** Local Hub speaks strict A2A v1.0 (zero `v0.3` compat) using the **11 core methods** over JSON-RPC 2.0 (`POST /a2a` on `:8443`, `relay-wss-e2ee`, and the local attach pipe), HTTP+JSON/REST (`/v1/*` on `:8443`), and optional gRPC (`:8444`, pure `lf.a2a.v1.A2AService`), plus **28 `ag.*` Method Extensions** under 8 extension URIs (`https://radux.uk/a2a/ext/*/v1`) served strictly on `:8443` `POST /a2a`, `/v1/extensions/ag/...`, `relay-wss-e2ee`, and the local attach pipe.
- **Persistence & Signing:** Tasks persist in SQLite (`kysely` + Node 26 `node:sqlite`, zero native addons). `AgentCard`s are signed with **RFC 8785 JCS + JWS `EdDSA`** (`GET /.well-known/agent-card.json` minimal + authenticated `GetExtendedAgentCard` full telemetry). Legacy `POST /rpc` returns `404` and legacy `signHostCard`/`verifyHostCard` were removed; `GET /events` SSE, relay `ev_sub`, and local attach `events/push` remain active alongside `ag.events/subscribe`.
- **Federated Mesh (`This Host` & Same-Owner Sharing):** `list_hosts` returns both paired remote peers and `localHostCard` (the co-located `HostDaemon` attached over the local IPC pipe, tagged `[This Host]`, subject to `sessionSharingPolicy`: `"owner_full"` default for verified same-owner peers, `"owner_observe"` read-only, or fail-closed `"peer_isolated"` for guest/manual peers). Pass `includeSessions: true` alongside optional `includeLocal: true`, `includeHistory: true` (reading each host's durable `sessions-history.jsonl` ledger), `swarmId`, or `sessionLifecycles` to discover live and historical sessions (`ownerScope`: `local_inbound` | `same_owner_peer` | `peer_isolated`, `persistedHistory`) without pulling untrusted snapshot text.
- **Read-Only Diagnostic CLI:** Operators and agents may run `antigravity-remote hosts drivers <hostId> [--refresh]`, `antigravity-remote sessions list --history --local`, or `antigravity-remote swarm list [--refresh]`.

## 3. Multi-Driver Backend Specifications & Policy Boundaries

Each remote host enforces sovereign `defaultDriver` (default `"agy-acp"`) and `allowedDrivers[]` (globally in `host-policy.json` and optionally narrowed per workspace), plus host-local target/profile definitions in `daemon-config.json`. Callers select only advertised `driverKind` and `driverProfile` IDs—never raw endpoint URLs, credentials, or Python executable paths:

- **`agy-acp` (default workspace coding agent):** Runs one isolated `agy acp` process per session with capabilities `fork`, `cancel`, `diffs`, `subagent_approvals`, `sandbox` (`supportsSteer: false` — mid-turn `mode: "steer"` fails closed with `STEER_UNSUPPORTED`; preempt active turns via `mode: "queue"` + `cancel_remote_turn`). Use for standard Git worktree coding, builds, tests, and interactive remote engineering.
- **`a2a-v1.0` (outbound opaque-agent delegation):** Powered by `@a2a-js/sdk/client` (JSON-RPC 2.0, HTTP+JSON/REST, and gRPC; strict `A2A-Version: 1.0`, zero `v0.3` compat) restricted strictly to named endpoints allowlisted in host-local `daemon-config.json` (no open SSRF proxy). Supports `metadata.skillId` multi-skill routing, `text`/`raw`/`url`/`data` parts, and configurable auth modes (`header`, `bearer`, `mtls`, `pop`, `oauth2`). Reports honest capabilities (`cancel`, `diffs` — never falsely claiming `sandbox` or `fork`). A2A `TASK_STATE_INPUT_REQUIRED` prompts surface in the standard human approval queue (`kind: "elicitation"`), and returned `Artifacts` map to diffs/outputs.
- **`agy-sdk` (per-session Python SDK workers):** Spawns one isolated Python subprocess per session wrapping the host-installed Antigravity Python SDK across host-configured backend profiles:
  - `local-compat`: local compatible HTTP endpoint (such as Ollama or LM Studio) configured strictly on the remote host.
  - `litert`: on-device LiteRT inference backend configured locally on the remote host.
  - `gemini-api`: host-local API key resolved strictly from the remote host environment (secrets never cross remote RPC).
  - `vertex`: host-local Vertex Express key or ADC credentials resolved strictly on the remote host.
- **`ahp-v1.1` (VS Code Agent Host Protocol `v1.1`/`v1.2`):** Pure-Node-26 zero-dependency driver connecting over SSRF-guarded WebSocket (`wss:` default, loopback-only `ws:` opt-in) or host-local `stdio` (`shell: false`, allowlisted env) to allowlisted Agent Host targets under `drivers.ahp.targets[]`, supporting protocol negotiation, monotonic-seq reconnect replay, `fork`/`cancel`/diffs/`subagent_approvals`, dynamic `supportsSteer` reporting, and honest `sandbox` reporting.

## 4. Permission Modes & 5-Way Policy Engine

- **`bridged` (default strict tier):** Remote host enforces sovereign policy and pauses unapproved actions for human Allow/Deny.
- **`sandbox_auto`:** Auto-approves in-worktree sandboxed operations; escalates `git push`, outside-worktree writes, and host `ask` rules to the human approval queue. Same-account auto-enrolled devices receive a 1-year default (`31536000` s) or selectable permanent lease capped at `sandbox_auto` / `bridged`.
- **Constrained `turbo`:** Enabled when host + workspace set `allowTurbo: true` (without `unrestrictedTurbo: true`), the peer has been explicitly promoted via SAS step-up (or paired directly for `turbo`), and a human-authorized `turbo` lease exists. Auto-approves non-denied tools while enforcing `hardDenyPathGlobs` / `hardDenyCommandRegexes` and hash-chained audit logging.
- **Full Unrestricted Turbo (`unrestrictedTurbo: true`):** Owner-provisioned autonomous mode paired/promoted with a human-authorized `turbo` lease (commonly permanent `expiresAt: null` with unlimited `0` caps). Runs remote sessions non-sandboxed (`--dangerously-skip-permissions`), permits arbitrary `cwd`, bypasses approval queues and path/command blocks, defaults `get_remote_session` `maxSnapshotBytes` to `0` (unlimited), and supports unlimited delegation depth, message rate, and artifact transfer sizes.

## 5. Dual-Surface AntiGravity 2.0 Onyx UI Inventory

Both UI surfaces sync automatically with Antigravity 2.0 Light and Dark Onyx themes and show the top-bar **Health Alert Strip** when `healthAlerts[]` reports expiring broker attestation or transport failover:

- **Remote Fleet MCP App (`open_remote_fleet`):** Left sidebar, Aux Pane, or inline card supporting `tab: "fleet" | "hub" | "swarm" | "sessions" | "approvals" | "setup" | "audit"`, `hostId`, and `sessionId`. Includes the `This Host` card, `Offline · probe_timeout` / `lastSeen` freshness badges on cached offline cards, `sessionSharingPolicy` & `mirrorToDesktopConversations` controls, monochrome Onyx driver pills (`ACP` / `A2A v1.0` / `AGY SDK` / `AHP v1.1` / `A2A In`), per-session and Swarm worker `driverKind`/`driverProfile` + provenance badges (`Hosted Here` / `Fleet Peer` / `History`) with scope filter chips, Sign-In / **Renew Sign-In**, Discovered Fleet, SAS Step-Up, Per-Device Revoke, Transport Order, **Discover Fleet Swarms** + **Swarm Workstreams** tab (with collapsible **Distributed Board Feed**), and **Live Streaming Session Log & Diff Drawer** + **Hand Off to Chat** in the **Sessions** tab.
- **Remote Fleet Sidecar Cockpit (`sidecar://antigravity-remote/fleet_board/`):** When enabled and running, supports deep-link query parameters (`?tab=fleet|hub|swarm|sessions|approvals|setup|audit`, `?hostId=<id>`, `?sessionId=<id>`, `?theme=light|dark`), live Named-Pipe push SSE (`ETag` + `?since=` delta gateway fallback), full 3-transport pairing/discovery/SAS/revocation, **Two-Tier Sovereign Remote Admin** (Tier-1 operational config requires `allowRemoteAdmin: true` + Turbo peer; Tier-2 security relaxations remain local-only `403 LOCAL_ONLY_ESCALATION` unless `allowRemoteSecurityEscalation: true` is set locally), Session Launch/Fork/Model+Mode Control/Queue-vs-Steer (fail-closed `STEER_UNSUPPORTED` toast)/Patch/Branch/Artifact Cockpit, Unified Swarm Feed & Topology Graph, Rolling Fleet Upgrades, and Allow/Deny approvals. Only emit a `sidecar://` link if the sidecar is enabled and running.

## 6. SemVer `stable` Releases, Auto-Updates & 4-Tier `agentControlPolicy`

- **SemVer 2.0 `stable` Release Pipeline:** Pushes to `main` auto-release verified `vX.Y.Z` releases via `scripts/bump-version.mjs` Conventional Commits (enforcing strict parity across manifests, runtime constants, and `plugins/antigravity-remote/README.md`); when `deploy/` changes, CI builds immutable Node 26 container digests to GCP Artifact Registry and deploys the pure-GCP Pulumi `stable` stack.
- **Autonomous Hybrid Pull + Native RPC Push Updates:** Each `HostDaemon` runs a background `HostSelfUpdateAgent` (ETag-cached `If-None-Match` / `304 Not Modified`, 12h default poll, mandatory `SHA256SUMS.txt` verification + rollback snapshot + detached restart) coordinated with `LocalHub` via a shared lockfile. `LocalHub` orchestrates rolling fleet upgrades (`Remote -> Local`) natively over the existing 3-transport stack via `ag.host/applyUpdate`.
- **4-Tier `agentControlPolicy` (`standard` | `updates` | `admin` | `unrestricted`):**
  - `standard` (default): Lean **10 agent MCP tools**; privileged CLI and Hub IPC mutations fail closed in agent shells.
  - `updates` / `admin` / `unrestricted`: Dynamically exposes the 11th multiplexed **`manage_fleet`** MCP tool (`action`, `hostId?`, `params?`) and unlocks matching CLI/IPC commands with truthful `actor: "mcp_agent"` audit provenance (`updates`: update checks/applies/config & rolling fleet upgrades; `admin`: hub/host config, policy/daemon edits, diagnostics, logs, transport order, session control; `unrestricted`: approvals, pairing, leases, SAS step-up, peer revocation, and setup).
