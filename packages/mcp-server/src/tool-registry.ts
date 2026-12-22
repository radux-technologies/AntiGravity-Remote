import type { AgentControlPolicy } from '@ag-remote/protocol';

export const MCP_SERVER_INFO = {
  name: 'antigravity-remote-hub',
  version: '9.2.0',
} as const;

export const DEFAULT_MCP_PROTOCOL_VERSION = '2025-03-26';
export const UI_EXTENSION_ID = 'io.modelcontextprotocol/ui';
export const UI_RESOURCE_URI = 'ui://remote-fleet/fleet.html';
export const UI_RESOURCE_MIME = 'text/html;profile=mcp-app';

export interface McpToolAnnotations {
  readonly readOnlyHint?: boolean | undefined;
  readonly destructiveHint?: boolean | undefined;
  readonly idempotentHint?: boolean | undefined;
  readonly openWorldHint?: boolean | undefined;
}

export interface McpToolDefinition {
  readonly name: string;
  readonly title: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
  readonly annotations?: McpToolAnnotations | undefined;
  readonly _meta?: Record<string, unknown> | undefined;
}

export const AGENT_TOOL_DEFINITIONS: readonly McpToolDefinition[] = [
  {
    name: 'list_hosts',
    title: 'List Paired Remote Hosts',
    description:
      'List paired remote hosts with verified HostCard hardware resources (OS, arch, CPU, RAM), active load, live drivers and advertised profiles, permission ceilings, multi-transport status, active A2A v1.0 binding, identity provider, turbo step-up status, proactive healthAlerts, allowlisted workspaces, optional cross-session metadata summaries (includeSessions=true), and optional verified A2A v1.0 AgentCard records (includeAgentCard=true).',
    inputSchema: {
      type: 'object',
      properties: {
        includeOffline: { type: 'boolean', description: 'Include cached offline hosts.' },
        includeLocal: {
          type: 'boolean',
          description: 'Include this workstation local HostDaemon card & sessions if running.',
        },
        platform: { type: 'string', enum: ['win32', 'linux', 'darwin'] },
        minMemoryGiB: { type: 'number', minimum: 0 },
        minCpuCount: { type: 'integer', minimum: 1 },
        includeSessions: {
          type: 'boolean',
          description:
            'Include metadata-only active/recent remote session summaries across conversations (no untrusted snapshot text).',
        },
        includeHistory: {
          type: 'boolean',
          description: 'When includeSessions=true, also include persisted session history across restarts.',
        },
        swarmId: {
          type: 'string',
          minLength: 1,
          maxLength: 64,
          description: 'When includeSessions=true, filter sessions to a specific swarmId.',
        },
        sessionLifecycles: {
          type: 'array',
          minItems: 1,
          maxItems: 8,
          items: {
            type: 'string',
            enum: ['creating', 'idle', 'running', 'needs_input', 'cancelling', 'completed', 'failed', 'disposed'],
          },
          description: 'When includeSessions=true, filter sessions by lifecycle state.',
        },
        includeAgentCard: {
          type: 'boolean',
          description:
            'Include verified A2A v1.0 AgentCard records (agentCardsByHostId) and active protocol binding (a2aBindingByHostId) when available.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'create_remote_session',
    title: 'Create Remote Agent Session',
    description:
      'Start an asynchronous background agent session on a remote host (auto-placed or pinned). Uses isolated Git worktree by default, clamps permission mode strictly via min(caller, lease, hostPolicy, workspacePolicy), and returns immediately with status="started".',
    inputSchema: {
      type: 'object',
      properties: {
        requestId: { type: 'string', minLength: 1, description: 'Idempotency key for safe retries.' },
        prompt: { type: 'string', minLength: 1, description: 'Initial task prompt for the remote agent.' },
        hostId: { type: 'string', description: 'Optional pinned target hostId.' },
        requirements: {
          type: 'object',
          properties: {
            platform: { type: 'string', enum: ['win32', 'linux', 'darwin'] },
            minMemoryGiB: { type: 'number', minimum: 0 },
            minCpuCount: { type: 'integer', minimum: 1 },
          },
          additionalProperties: false,
        },
        workspaceId: { type: 'string', description: 'Allowlisted remote workspace ID.' },
        cwd: {
          type: 'string',
          description:
            'Optional arbitrary working directory path on remote hosts advertising allowArbitraryCwd or unrestrictedTurbo.',
        },
        isolationMode: { type: 'string', enum: ['worktree', 'folder', 'none'] },
        baseBranch: { type: 'string' },
        requestedMode: { type: 'string', enum: ['bridged', 'sandbox_auto', 'turbo'] },
        agentName: { type: 'string' },
        model: { type: 'string' },
        driverKind: {
          type: 'string',
          enum: ['agy-acp', 'a2a-v1.0', 'agy-sdk', 'ahp-v1.1'],
          description:
            'Optional remote runtime driver kind (defaults to remote host policy defaultDriver, typically agy-acp). Subject to remote host allowedDrivers[] sovereignty.',
        },
        driverProfile: {
          type: 'string',
          minLength: 1,
          maxLength: 64,
          pattern: '^[a-zA-Z0-9._-]+$',
          description:
            'Optional host-configured driver profile ID (allowlisted A2A v1.0 target ID, agy-sdk backend profile ID, or AHP v1.1 target ID advertised by list_hosts).',
        },
        forkFromSessionId: { type: 'string' },
        onComplete: { type: 'string', enum: ['notify_origin', 'silent'] },
        swarmContext: {
          type: 'object',
          description:
            'Optional swarm correlation metadata tagging this remote session with a local swarmId, workerName, and optional threadId/role/councilMode.',
          properties: {
            swarmId: { type: 'string', minLength: 1, maxLength: 64 },
            threadId: { type: 'string', minLength: 1, maxLength: 128 },
            workerName: { type: 'string', minLength: 1, maxLength: 24 },
            role: { type: 'string', minLength: 1, maxLength: 64 },
            councilMode: { type: 'string', enum: ['orchestrate', 'council-build', 'swarm'] },
            distributedBoard: {
              type: 'string',
              enum: ['auto', 'broker', 'overlay', 'off'],
              description:
                'Stage 2 E2EE distributed swarm board backend (auto=broker with overlay fallback, broker, overlay, or off).',
            },
            overlayBoardHostId: {
              type: 'string',
              description: 'Optional always-on Overlay hostId to host the peer E2EE swarm board.',
            },
            channels: {
              type: 'array',
              items: { type: 'string', minLength: 1, maxLength: 48 },
              maxItems: 16,
              description:
                'Subscribed swarm board channels for @#channel wakeups (defaults to ["main"]).',
            },
          },
          required: ['swarmId', 'workerName'],
          additionalProperties: false,
        },
        landingMode: {
          type: 'string',
          enum: ['patch', 'ephemeral_branch'],
          description:
            'Preferred landing workflow: pull-verified patch (default) or opt-in ephemeral swarm branch push.',
        },
      },
      required: ['requestId', 'prompt'],
      additionalProperties: false,
    },
  },
  {
    name: 'send_remote_message',
    title: 'Send Message to Remote Session or Swarm Board',
    description:
      'Queue a follow-up message (or steer an active turn when driver supports steering; fails closed with STEER_UNSUPPORTED when session.supportsSteer === false) on an existing remote session, OR publish an E2EE post to a distributed /swarm board when swarmBoard is provided. Rate-limited and requestId-idempotent.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        message: { type: 'string', minLength: 1 },
        requestId: { type: 'string', minLength: 1 },
        mode: {
          type: 'string',
          enum: ['queue', 'steer'],
          description:
            'Delivery mode: "queue" (default) queues the message for the next turn; "steer" fails closed with STEER_UNSUPPORTED whenever session.supportsSteer === false (e.g. agy-acp — re-send with mode="queue" and call cancel_remote_turn to preempt an active turn).',
        },
        swarmBoard: {
          type: 'object',
          description:
            'Publish directly to an E2EE distributed swarm board (alternative to hostId+sessionId).',
          properties: {
            swarmId: { type: 'string', minLength: 1, maxLength: 64 },
            channel: { type: 'string', minLength: 1, maxLength: 48 },
            mentions: { type: 'array', items: { type: 'string' }, maxItems: 16 },
            workerName: { type: 'string', minLength: 1, maxLength: 24 },
          },
          required: ['swarmId'],
          additionalProperties: false,
        },
      },
      required: ['message', 'requestId'],
      additionalProperties: false,
    },
  },
  {
    name: 'get_remote_session',
    title: 'Inspect Remote Session Snapshot',
    description:
      'Fetch current remote session lifecycle, effectiveMode, supportsSteer, notInherited warnings, swarmContext, landingMode, ephemeralBranch metadata, pending human approvals (inputNeeded), and an untrusted-output-framed snapshot (default 32 KiB on standard hosts, unlimited [0] on unrestrictedTurbo hosts, overridable via maxSnapshotBytes).',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        includePendingApprovals: { type: 'boolean' },
        maxSnapshotBytes: {
          type: 'integer',
          minimum: 0,
          maximum: 16777216,
          description:
            'Optional snapshot byte cap override (0 = unlimited on unrestrictedTurbo hosts; clamped to host policy ceiling on standard hosts; defaults to 32768 on standard hosts and 0 on unrestrictedTurbo hosts).',
        },
      },
      required: ['hostId', 'sessionId'],
      additionalProperties: false,
    },
  },
  {
    name: 'wait_remote_event',
    title: 'Wait for Remote Session Event (Background)',
    description:
      'Blocks reactively (configured background="always") until a remote turn completes, fails, cancels, requires human approval, disposes, or posts to a swarm board (omitted eventTypes defaults to those 7 actionable types). Emits automatic MCP notifications/progress when _meta.progressToken is supplied, and supports opt-in ephemeral idleHeartbeatSec. Use instead of polling.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string' },
        sessionIds: { type: 'array', items: { type: 'string' } },
        swarmId: {
          type: 'string',
          minLength: 1,
          maxLength: 64,
          description: 'Filter events to remote sessions correlated with a specific swarmId.',
        },
        afterEventSeq: { type: 'object', additionalProperties: { type: 'integer', minimum: 0 } },
        afterBoardSeq: {
          type: 'integer',
          minimum: 0,
          description:
            'Filter swarm.board_post events strictly after this distributed board sequence number.',
        },
        eventTypes: {
          type: 'array',
          items: {
            type: 'string',
            enum: [
              'turn.completed',
              'turn.failed',
              'turn.cancelled',
              'approval.requested',
              'approval.resolved',
              'session.disposed',
              'swarm.board_post',
            ],
          },
        },
        timeoutSec: { type: 'integer', minimum: 0, maximum: 86400 },
        idleHeartbeatSec: {
          type: 'integer',
          minimum: 10,
          maximum: 3600,
          description:
            'Optional ephemeral idle-heartbeat threshold in seconds (10-3600; default off). Resolves early with heartbeat=true (without writing to the event ring) ONLY if zero turn.delta/turn.tool_call activity occurs for this duration.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'cancel_remote_turn',
    title: 'Cancel Active Remote Turn',
    description: 'Send cancellation to an in-flight turn on a remote session via ACP session/cancel.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        reason: { type: 'string' },
      },
      required: ['hostId', 'sessionId'],
      additionalProperties: false,
    },
  },
  {
    name: 'dispose_remote_session',
    title: 'Dispose Remote Session & Worktree',
    description:
      'Terminate the remote ACP worker process tree cleanly and optionally remove its ephemeral Git worktree.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        removeWorktree: { type: 'boolean' },
      },
      required: ['hostId', 'sessionId'],
      additionalProperties: false,
    },
  },
  {
    name: 'export_remote_patch',
    title: 'Export Remote Worktree Git Patch',
    description:
      'Export a size-bounded (<= 2 MiB) `git diff --binary` patch and changed file list from a remote session worktree, or optionally push an ephemeral swarm branch (`refs/heads/swarm/<swarmId>/<workerName>`) when allowed by remote host policy.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        baseRef: { type: 'string' },
        maxBytes: { type: 'integer', minimum: 0 },
        pushEphemeralBranch: {
          type: 'boolean',
          description:
            'When true, invokes sovereign non-force push to refs/heads/swarm/<swarmId>/<workerName> (fails closed unless remote workspace allows allowEphemeralBranchPush) and returns ephemeralBranch metadata alongside a bounded summary.',
        },
        remoteName: {
          type: 'string',
          minLength: 1,
          maxLength: 64,
          description: 'Optional Git remote name (must match remote host allowedPushRemote).',
        },
        commitMessage: {
          type: 'string',
          minLength: 1,
          maxLength: 512,
          description: 'Optional commit message used when committing uncommitted worktree changes prior to push.',
        },
      },
      required: ['hostId', 'sessionId'],
      additionalProperties: false,
    },
  },
  {
    name: 'fetch_remote_artifact',
    title: 'Fetch Path-Jailed Remote Artifact Chunk',
    description:
      'Read a byte-ranged slice (<= 256 KiB/chunk, or unlimited when permitted by unrestricted host policy) of a file inside a remote session workspace or worktree.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        relativePath: { type: 'string', minLength: 1 },
        offset: { type: 'integer', minimum: 0 },
        length: { type: 'integer', minimum: 0 },
      },
      required: ['hostId', 'sessionId', 'relativePath'],
      additionalProperties: false,
    },
  },
  {
    name: 'stage_remote_context',
    title: 'Stage Bounded Context Files on Remote Worktree',
    description:
      'Write explicit size-bounded context files (<= 1 MiB total) into `<worktree>/.ag-remote-staged/` when permitted by workspace policy.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        files: {
          type: 'array',
          minItems: 1,
          maxItems: 64,
          items: {
            type: 'object',
            properties: {
              relativePath: { type: 'string', minLength: 1 },
              content: { type: 'string' },
              encoding: { type: 'string', enum: ['utf8', 'base64'] },
            },
            required: ['relativePath', 'content'],
            additionalProperties: false,
          },
        },
      },
      required: ['hostId', 'sessionId', 'files'],
      additionalProperties: false,
    },
  },
];

const RAW_UI_TOOL_DEFINITIONS: readonly McpToolDefinition[] = [
  {
    name: 'open_remote_fleet',
    title: 'Remote Fleet',
    description:
      'Open the Remote Fleet Hub (paired hosts, correlated swarm workstreams, active sessions, human approval queue, and audit log) and return a compact summary.',
    inputSchema: {
      type: 'object',
      properties: {
        tab: { type: 'string', enum: ['fleet', 'hub', 'swarm', 'sessions', 'approvals', 'audit', 'setup'] },
        hostId: { type: 'string' },
        sessionId: { type: 'string' },
      },
      additionalProperties: false,
    },
    _meta: {
      ui: {
        resourceUri: UI_RESOURCE_URI,
      },
      'com.google.antigravity/ui': {
        entrypoints: [{ type: 'global', title: 'Remote Fleet' }],
      },
    },
  },
  {
    name: 'app_get_fleet_state',
    title: 'Get Full Remote Fleet State',
    description:
      'App-only UI helper returning hosts, sessions, pending approvals, eventSeq cursors, transport summaries, auth status, and proactive healthAlerts.',
    inputSchema: {
      type: 'object',
      properties: {
        includeOffline: { type: 'boolean' },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_poll_events',
    title: 'Poll Remote Fleet Event Deltas',
    description: 'App-only UI helper polling buffered EventEnvelopes after eventSeq cursors.',
    inputSchema: {
      type: 'object',
      properties: {
        afterEventSeq: { type: 'object', additionalProperties: { type: 'integer', minimum: 0 } },
        limit: { type: 'integer', minimum: 1, maximum: 500 },
      },
      required: ['afterEventSeq'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_resolve_approval',
    title: 'Resolve Pending Remote Approval (Human UI Only)',
    description: 'App-only human action submitting a signed Allow/Deny decision for a pending remote approval.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        approvalId: { type: 'string', minLength: 1 },
        decision: { type: 'string', enum: ['approve', 'deny'] },
        optionId: { type: 'string' },
        answerText: { type: 'string' },
        reason: { type: 'string' },
      },
      required: ['hostId', 'sessionId', 'approvalId', 'decision'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_cancel_or_dispose',
    title: 'Cancel Turn or Dispose Session (Human UI)',
    description: 'App-only UI helper to cancel an active turn or dispose a remote session.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        action: { type: 'string', enum: ['cancel', 'dispose'] },
        removeWorktree: { type: 'boolean' },
      },
      required: ['hostId', 'sessionId', 'action'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_pair_host',
    title: 'Pair Remote Host (Human UI Only)',
    description:
      'App-only human action verifying a signed 5-minute pairing token, pinning a remote host (with optional fallback transports and defaultMode), and optionally minting a permanent lease.',
    inputSchema: {
      type: 'object',
      properties: {
        pairingToken: { type: 'string', minLength: 16 },
        transportKind: {
          type: 'string',
          enum: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
        },
        fallbackTransports: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              kind: {
                type: 'string',
                enum: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
              },
              endpoint: { type: 'string', minLength: 1 },
              certFingerprintSha256: { type: 'string' },
            },
            required: ['kind', 'endpoint'],
            additionalProperties: false,
          },
        },
        defaultMode: { type: 'string', enum: ['bridged', 'sandbox_auto', 'turbo'] },
        permanent: { type: 'boolean' },
        unlimited: { type: 'boolean' },
        confirmTurbo: { type: 'boolean' },
      },
      required: ['pairingToken'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_manage_lease',
    title: 'Manage Capability Leases (Human UI Only)',
    description:
      'App-only human action to list, revoke, or explicitly mint capability leases (including permanent non-expiring leases, unlimited caps, and turbo with confirmTurbo).',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['list', 'create', 'revoke'] },
        hostId: { type: 'string' },
        leaseId: { type: 'string' },
        allowedWorkspaces: { type: 'array', items: { type: 'string' } },
        maxMode: { type: 'string', enum: ['bridged', 'sandbox_auto', 'turbo'] },
        ttlSec: { type: 'integer', minimum: 0, maximum: 31536000 },
        permanent: { type: 'boolean', description: 'Mint a permanent non-expiring lease (expiresAt: null).' },
        unlimited: {
          type: 'boolean',
          description: 'Set unlimited delegation depth, message rate, and artifact byte caps (0).',
        },
        confirmTurbo: { type: 'boolean' },
      },
      required: ['action'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_read_audit_tail',
    title: 'Read Audit Log Tail',
    description: 'App-only UI helper returning recent hash-chained audit entries.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string' },
        limit: { type: 'integer', minimum: 1, maximum: 500 },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_auth_status',
    title: 'Get Broker & Overlay Auth Status (Human UI Only)',
    description:
      'App-only UI helper returning redacted signed-in Google account metadata, broker URL, overlay identity, and attestation expiry (never raw tokens).',
    inputSchema: {
      type: 'object',
      properties: {
        refreshOverlay: { type: 'boolean' },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_auth_action',
    title: 'Sign In or Sign Out (Human UI Only)',
    description:
      'App-only human action to start Desktop PKCE or headless short-code broker sign-in, poll sign-in completion, or sign out.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['start_login', 'poll_login', 'logout'] },
        brokerUrl: { type: 'string', minLength: 1 },
        flowKind: { type: 'string', enum: ['desktop_pkce', 'cli_device'] },
        headless: { type: 'boolean' },
        sessionId: { type: 'string', minLength: 1 },
      },
      required: ['action'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_discover_hosts',
    title: 'Discover Same-Account & Overlay Hosts (Human UI Only)',
    description:
      'App-only UI helper returning merged Google OIDC Broker and Tailscale/Headscale Overlay discovered hosts with auto-enrollment eligibility.',
    inputSchema: {
      type: 'object',
      properties: {
        includePaired: { type: 'boolean' },
        brokerUrl: { type: 'string', minLength: 1 },
        includeOverlay: { type: 'boolean' },
        includeBroker: { type: 'boolean' },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_pair_discovered',
    title: 'Pair Discovered Host (Human UI Only)',
    description:
      'App-only human action to auto-enroll and pair a discovered host up to bridged or sandbox_auto (1-year default lease TTL or permanent; NEVER turbo).',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        maxMode: { type: 'string', enum: ['bridged', 'sandbox_auto'] },
        ttlSec: { type: 'integer', minimum: 0, maximum: 31536000 },
        permanent: { type: 'boolean' },
        brokerUrl: { type: 'string', minLength: 1 },
        displayName: { type: 'string', minLength: 1 },
        publicKeyPem: { type: 'string', minLength: 32 },
        transports: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              kind: {
                type: 'string',
                enum: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
              },
              endpoint: { type: 'string', minLength: 1 },
              certFingerprintSha256: { type: 'string' },
              tlsMode: { type: 'string', enum: ['mtls', 'system-ca-pop', 'pinned-pop'] },
              brokerUrl: { type: 'string' },
              overlayNodeStableId: { type: 'string' },
              overlayDnsName: { type: 'string' },
            },
            required: ['kind', 'endpoint'],
            additionalProperties: false,
          },
        },
        identityProvider: { type: 'string', enum: ['google-oidc-broker', 'overlay-whois'] },
        ownerEmail: { type: 'string' },
        ownerSub: { type: 'string' },
        ownerHd: { type: 'string' },
        overlayNodeStableId: { type: 'string' },
      },
      required: ['hostId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_promote_peer_turbo',
    title: 'Promote Peer to Turbo via SAS Step-Up (Human UI Only)',
    description:
      'App-only human action to initiate a 5-minute 6-digit + 3-word SAS challenge or confirm SAS verification with confirmTurbo=true to promote a peer to turbo.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['challenge', 'confirm'] },
        hostId: { type: 'string', minLength: 1 },
        peerHostId: { type: 'string', minLength: 1 },
        challengeId: { type: 'string', minLength: 1 },
        sasCode: { type: 'string', minLength: 4 },
        confirmTurbo: { type: 'boolean' },
        ttlSec: { type: 'integer', minimum: 0, maximum: 31536000 },
        permanent: { type: 'boolean' },
        unlimited: { type: 'boolean' },
        unrestricted: { type: 'boolean' },
      },
      required: ['action', 'hostId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_revoke_peer',
    title: 'Emergency Revoke Peer Device (Human UI Only)',
    description:
      'App-only urgent human kill-switch revoking a device locally, purging active leases, and triggering immediate broker relay disconnect.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        peerHostId: { type: 'string', minLength: 1 },
        reason: { type: 'string', maxLength: 512 },
        brokerUrl: { type: 'string', minLength: 1 },
        removeKnownHost: { type: 'boolean' },
      },
      required: ['hostId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_update_host_policy_ui',
    title: 'Update Host Transport Order & Allowed Identities (Human UI Only)',
    description:
      'App-only human action to read or update per-host ordered transport failover preferences and allowed cross-account identity rules.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        transportOrder: {
          oneOf: [
            {
              type: 'array',
              minItems: 1,
              items: {
                type: 'string',
                enum: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
              },
            },
            { type: 'string', enum: ['default'] },
          ],
        },
        allowedIdentities: {
          type: 'array',
          items: { type: 'string', minLength: 1 },
        },
        addAllowedIdentity: { type: 'string', minLength: 1 },
        removeAllowedIdentity: { type: 'string', minLength: 1 },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_swarm_workstreams',
    title: 'Get Correlated Swarm Workstreams',
    description:
      'App-only read-only UI helper returning correlated local swarm plan/members and active cross-host remote sessions grouped by outcome thread.',
    inputSchema: {
      type: 'object',
      properties: {
        swarmId: { type: 'string', minLength: 1 },
        includeDisposed: { type: 'boolean' },
        includePosts: { type: 'boolean' },
        limit: { type: 'integer', minimum: 1, maximum: 500 },
        offset: { type: 'integer', minimum: 0 },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_session_stream',
    title: 'Get Live Remote Session Stream Entries',
    description:
      'App-only read-only UI helper returning ring-buffered turn deltas, tool calls, diffs, and approval events for an active remote session.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        afterEventSeq: { type: 'integer', minimum: 0 },
        limit: { type: 'integer', minimum: 1, maximum: 500 },
      },
      required: ['sessionId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_setup_status',
    title: 'Get Local Auto-Configuration Readiness Status (Human UI Only)',
    description:
      'App-only human action running read-only preflight probes across Core Runtime, Broker E2EE Relay, LAN mTLS, and Overlay (Headscale/Tailscale).',
    inputSchema: {
      type: 'object',
      properties: {
        modes: {
          type: 'array',
          items: { type: 'string', enum: ['core', 'relay', 'lan_mtls', 'overlay', 'all'] },
        },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_plan_setup',
    title: 'Preview Dry-Run Auto-Configuration Plan (Human UI Only)',
    description:
      'App-only human action generating a deterministic dry-run SetupPlan with ordered user/admin steps, copyable adminScript, and short-lived confirmation planHash.',
    inputSchema: {
      type: 'object',
      properties: {
        modes: {
          type: 'array',
          minItems: 1,
          items: { type: 'string', enum: ['core', 'relay', 'lan_mtls', 'overlay', 'all'] },
        },
        options: {
          type: 'object',
          properties: {
            brokerUrl: { type: 'string' },
            headscaleUrl: { type: 'string' },
            httpsPort: { type: 'integer', minimum: 1, maximum: 65535 },
            tlsMode: { type: 'string', enum: ['mtls', 'system-ca-pop', 'pinned-pop'] },
            sanDnsNames: { type: 'array', items: { type: 'string' } },
            sanIpAddresses: { type: 'array', items: { type: 'string' } },
            installDeps: { type: 'boolean' },
            unrestrictedTurbo: { type: 'boolean' },
            confirmTurbo: { type: 'boolean' },
          },
          additionalProperties: false,
        },
      },
      required: ['modes'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_apply_setup',
    title: 'Apply Confirmed Auto-Configuration Plan (Human UI Only)',
    description:
      'App-only human action executing a previously previewed SetupPlan verified by planHash, running allowlisted user-space steps directly and admin steps via native OS elevation consent or copyable script.',
    inputSchema: {
      type: 'object',
      properties: {
        planHash: { type: 'string', minLength: 16 },
        confirmPlanHash: { type: 'string', minLength: 16 },
        includeAdminElevation: { type: 'boolean' },
        confirmTurbo: { type: 'boolean' },
        options: {
          type: 'object',
          properties: {
            brokerUrl: { type: 'string' },
            headscaleUrl: { type: 'string' },
            httpsPort: { type: 'integer', minimum: 1, maximum: 65535 },
            tlsMode: { type: 'string', enum: ['mtls', 'system-ca-pop', 'pinned-pop'] },
            sanDnsNames: { type: 'array', items: { type: 'string' } },
            sanIpAddresses: { type: 'array', items: { type: 'string' } },
            installDeps: { type: 'boolean' },
            unrestrictedTurbo: { type: 'boolean' },
            confirmTurbo: { type: 'boolean' },
          },
          additionalProperties: false,
        },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_setup_job',
    title: 'Get Auto-Configuration Job Progress & Logs (Human UI Only)',
    description: 'App-only UI helper retrieving step statuses and secret-scrubbed logs for a setup job.',
    inputSchema: {
      type: 'object',
      properties: {
        jobId: { type: 'string', minLength: 1 },
      },
      required: ['jobId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_update_status',
    title: 'Get Plugin Update Status (Human UI Only)',
    description:
      'App-only UI helper returning current/latest GitHub Release version, auth source, auto-apply config, rollback availability, and reload status.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_check_updates',
    title: 'Check GitHub Releases for Updates (Human UI Only)',
    description: 'App-only human action checking GitHub Releases (respecting 12h cache unless force=true).',
    inputSchema: {
      type: 'object',
      properties: {
        force: { type: 'boolean' },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_apply_update',
    title: 'Download, Verify & Apply Plugin Update (Human UI Only)',
    description:
      'App-only human action downloading a verified GitHub Release, checking SHA256SUMS, snapshotting rollback outside plugins/, and atomically updating components.',
    inputSchema: {
      type: 'object',
      properties: {
        version: { type: 'string' },
        updatePlugin: { type: 'boolean' },
        updateHostDaemon: { type: 'boolean' },
        updateCli: { type: 'boolean' },
        triggerFleetUpgrade: { type: 'boolean' },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_rollback_update',
    title: 'Rollback Plugin to Previous Snapshot (Human UI Only)',
    description: 'App-only human action restoring the previous plugin & bin rollback snapshot cleanly.',
    inputSchema: {
      type: 'object',
      properties: {
        version: { type: 'string' },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_update_config',
    title: 'Update Plugin Auto-Update Settings (Human UI Only)',
    description:
      'App-only human action configuring GitHub repository, autoCheck, autoApply, polling interval, auto fleet rollout, component flags, or optional owner-only PAT.',
    inputSchema: {
      type: 'object',
      properties: {
        repo: { type: 'string' },
        autoCheck: { type: 'boolean' },
        autoApply: { type: 'boolean' },
        checkIntervalMinutes: { type: 'integer', minimum: 5, maximum: 10080 },
        autoRolloutFleet: { type: 'boolean' },
        autoRefreshMcp: { type: 'boolean' },
        autoRestartOnStalePlugin: { type: 'boolean' },
        updatePlugin: { type: 'boolean' },
        updateHostDaemon: { type: 'boolean' },
        updateCli: { type: 'boolean' },
        githubToken: { type: ['string', 'null'] },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_enroll_host',
    title: 'Enroll Local Host into Broker (Human UI Only)',
    description: 'App-only human action enrolling the local host daemon with the configured cloud broker.',
    inputSchema: {
      type: 'object',
      properties: {
        brokerUrl: { type: 'string' },
        displayName: { type: 'string' },
        allowedIdentities: { type: 'array', items: { type: 'object' } },
        transports: { type: 'array', items: { type: 'object' } },
        autoEnrollMaxMode: { type: 'string', enum: ['bridged', 'sandbox_auto'] },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_remove_host',
    title: 'Remove Paired Host (Human UI Only)',
    description: 'App-only human action removing a paired remote host and revoking its local known-host entry.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
      },
      required: ['hostId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_list_host_drivers',
    title: 'List or Refresh Host Drivers (Human UI Only)',
    description: 'App-only human action listing or live-probing available execution drivers for the hub or a remote host.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        refresh: { type: 'boolean' },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_hub_config',
    title: 'Get Local Hub Config (Human UI Only)',
    description: 'App-only human action reading local hub defaults, transport order, broker URL, and failback settings.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_update_hub_config',
    title: 'Update Local Hub Config (Human UI Only)',
    description: 'App-only human action updating local hub configuration defaults and transport preferences.',
    inputSchema: {
      type: 'object',
      properties: {
        patch: { type: 'object' },
      },
      required: ['patch'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_update_known_host',
    title: 'Update Paired Known-Host Settings (Human UI Only)',
    description: 'App-only human action updating hub-side settings (display name, mode, transport order) for a paired host.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        patch: { type: 'object' },
      },
      required: ['hostId', 'patch'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_host_config',
    title: 'Get Host Sovereign Config Snapshot (Human UI Only)',
    description: 'App-only human action reading a host policy, daemon config, remote admin tier, and config hash.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
      },
      required: ['hostId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_update_host_policy',
    title: 'Update Sovereign Host Policy (Human UI Only)',
    description: 'App-only human action updating remote/local host security policy, workspaces, and limits with optional typed hostId confirmation.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        patch: { type: 'object' },
        confirmHostId: { type: 'string', minLength: 1 },
        expectedConfigHash: { type: 'string', minLength: 8 },
      },
      required: ['hostId', 'patch'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_update_host_daemon_config',
    title: 'Update Host Daemon Config (Human UI Only)',
    description: 'App-only human action updating host daemon bind/TLS/overlay/relay/driver settings with CAS hash validation.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        patch: { type: 'object' },
        confirmHostId: { type: 'string', minLength: 1 },
        expectedConfigHash: { type: 'string', minLength: 8 },
      },
      required: ['hostId', 'patch'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_reload_or_restart_host',
    title: 'Reload or Restart Host Daemon (Human UI Only)',
    description: 'App-only human action reloading policy, refreshing drivers, or restarting the host daemon with explicit typed hostId confirmation.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        action: { type: 'string', enum: ['reload_policy', 'refresh_drivers', 'restart_daemon'] },
        confirmHostId: { type: 'string', minLength: 1 },
      },
      required: ['hostId', 'action', 'confirmHostId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_host_diagnostics',
    title: 'Get Host Runtime Diagnostics (Human UI Only)',
    description: 'App-only human action fetching CPU/memory/uptime/transport/driver diagnostics from a host daemon.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
      },
      required: ['hostId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_host_daemon_logs',
    title: 'Get Host Daemon Log Tail (Human UI Only)',
    description: 'App-only human action reading redacted recent daemon log entries for a host.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        limit: { type: 'integer', minimum: 1, maximum: 200 },
      },
      required: ['hostId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_run_fleet_upgrade',
    title: 'Run Coordinated Fleet Upgrade (Human UI Only)',
    description: 'App-only human action launching a coordinated multi-host rolling fleet upgrade job (Remotes -> Local).',
    inputSchema: {
      type: 'object',
      properties: {
        hostIds: { type: 'array', items: { type: 'string', minLength: 1 } },
        dryRun: { type: 'boolean' },
        skipLocal: { type: 'boolean' },
        expectedVersion: { type: 'string' },
        sourceHostPath: { type: 'string' },
        sourceCliPath: { type: 'string' },
        sourceInstallerPath: { type: 'string' },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_fleet_upgrade_status',
    title: 'Get Fleet Upgrade Job Status (Human UI Only)',
    description: 'App-only human action inspecting active and recent coordinated fleet upgrade jobs.',
    inputSchema: {
      type: 'object',
      properties: {
        jobId: { type: 'string', minLength: 1 },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_create_session',
    title: 'Create or Fork Remote Session (Human UI Only)',
    description: 'App-only human action launching or forking a remote agent session from the Fleet Cockpit.',
    inputSchema: {
      type: 'object',
      properties: {
        requestId: { type: 'string', minLength: 1 },
        prompt: { type: 'string' },
        hostId: { type: 'string', minLength: 1 },
        requirements: { type: 'object' },
        workspaceId: { type: 'string' },
        cwd: { type: 'string' },
        isolationMode: { type: 'string', enum: ['worktree', 'folder', 'none'] },
        baseBranch: { type: 'string' },
        requestedMode: { type: 'string', enum: ['bridged', 'sandbox_auto', 'turbo'] },
        agentName: { type: 'string' },
        model: { type: 'string' },
        driverKind: { type: 'string', enum: ['agy-acp', 'a2a-v1.0', 'agy-sdk', 'ahp-v1.1'] },
        driverProfile: { type: 'string' },
        forkFromSessionId: { type: 'string', minLength: 1 },
        onComplete: { type: 'string', enum: ['notify_origin', 'silent'] },
        swarmContext: { type: 'object' },
        landingMode: { type: 'string', enum: ['patch', 'ephemeral_branch'] },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_send_session_message',
    title: 'Send Session or Swarm Board Message (Human UI Only)',
    description: 'App-only human action queuing or steering a turn in a remote session or posting to an E2EE swarm board.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        message: { type: 'string', minLength: 1 },
        requestId: { type: 'string', minLength: 1 },
        mode: { type: 'string', enum: ['queue', 'steer'] },
        swarmBoard: {
          type: 'object',
          properties: {
            swarmId: { type: 'string', minLength: 1 },
            channel: { type: 'string', minLength: 1 },
            mentions: { type: 'array', items: { type: 'string' } },
            workerName: { type: 'string' },
          },
          required: ['swarmId'],
          additionalProperties: false,
        },
      },
      required: ['message'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_update_session_control',
    title: 'Update Live Session Model or Mode (Human UI Only)',
    description: 'App-only human action changing the active model or permission mode on a running session.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        model: { type: 'string', minLength: 1 },
        mode: { type: 'string', enum: ['bridged', 'sandbox_auto', 'turbo'] },
      },
      required: ['sessionId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_session_queue',
    title: 'Get Queued Turns for Session (Human UI Only)',
    description: 'App-only human action inspecting queued follow-up turns on a remote session.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
      },
      required: ['sessionId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_cancel_queued_turn',
    title: 'Cancel Queued Turn on Session (Human UI Only)',
    description: 'App-only human action cancelling a pending queued turn on a remote session.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        turnId: { type: 'string', minLength: 1 },
      },
      required: ['sessionId', 'turnId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_session_history',
    title: 'Get Paginated Session Event History (Human UI Only)',
    description: 'App-only human action paginating backwards through persisted remote session events.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        beforeSeq: { type: 'integer', minimum: 0 },
        limit: { type: 'integer', minimum: 1, maximum: 500 },
        types: { type: 'array', items: { type: 'string' } },
      },
      required: ['sessionId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_export_patch',
    title: 'Export Session Git Patch (Human UI Only)',
    description: 'App-only human action exporting an inspectable diff patch from a remote session worktree.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        baseRef: { type: 'string' },
        maxBytes: { type: 'integer', minimum: 0 },
      },
      required: ['sessionId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_push_ephemeral_branch',
    title: 'Push Ephemeral Swarm Branch (Human UI Only)',
    description: 'App-only human action pushing a sovereign non-destructive refs/heads/swarm/* branch from a remote session.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        remoteName: { type: 'string' },
        commitMessage: { type: 'string' },
      },
      required: ['sessionId'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_fetch_artifact',
    title: 'Fetch Remote Session Artifact (Human UI Only)',
    description: 'App-only human action inspecting a relative artifact file inside a remote session workspace.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        relativePath: { type: 'string', minLength: 1 },
        offset: { type: 'integer', minimum: 0 },
        length: { type: 'integer', minimum: 1 },
      },
      required: ['sessionId', 'relativePath'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_discover_swarms',
    title: 'Discover Fleet Swarms (Human UI Only)',
    description:
      'App-only human action querying broker, local daemon, and same-owner peers for federated swarms, unwrapping X25519-sealed E2EE board keys for this host.',
    inputSchema: {
      type: 'object',
      properties: {
        refresh: { type: 'boolean' },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_agent_card',
    title: 'Get Verified A2A AgentCard (Human UI Only)',
    description:
      'App-only read-only UI helper retrieving a host verified A2A v1.0 AgentCard, JWS signature verification status, and active protocol binding.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        refresh: {
          type: 'boolean',
          description: 'Bypass cached AgentCard and fetch fresh from the host.',
        },
      },
      required: ['hostId'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_handoff_to_chat',
    title: 'Hand Off Session Summary to Antigravity Chat (Human UI Only)',
    description:
      'App-only human action creating an interactive Antigravity 2.0 conversation preloaded with a concise remote workstream summary (or returning a host-chat fallback payload).',
    inputSchema: {
      type: 'object',
      properties: {
        title: { type: 'string', minLength: 1, maxLength: 200 },
        summaryText: { type: 'string', minLength: 1, maxLength: 16384 },
        tags: { type: 'array', items: { type: 'string', minLength: 1, maxLength: 64 }, maxItems: 16 },
        hostId: { type: 'string', minLength: 1 },
        sessionId: { type: 'string', minLength: 1 },
        swarmId: { type: 'string', minLength: 1, maxLength: 64 },
      },
      required: ['title', 'summaryText'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_hub_diagnostics',
    title: 'Get Local Hub Diagnostics (Human UI Only)',
    description:
      'App-only read-only UI helper returning Local Hub PID, uptime, version, memory, IPC/SSE clients, sync status, peer hubs, and competing auto-rollout hubs.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_hub_logs',
    title: 'Get Local Hub Log Tail (Human UI Only)',
    description: 'App-only read-only UI helper reading a bounded tail of local-hub.log (default 200, max 1000 lines).',
    inputSchema: {
      type: 'object',
      properties: {
        lines: { type: 'integer', minimum: 1, maximum: 1000 },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_hub_lifecycle',
    title: 'Restart or Stop Local Hub (Human UI Only)',
    description: 'App-only confirmed human action scheduling a graceful restart or stop of the headless Local Hub daemon.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['restart', 'stop'] },
        confirm: { type: 'boolean', const: true },
      },
      required: ['action', 'confirm'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_hub_sync_now',
    title: 'Trigger E2EE Hub State Sync (Human UI Only)',
    description: 'App-only human action triggering an immediate E2EE Hub-to-Hub state sync with the configured AuthBroker.',
    inputSchema: {
      type: 'object',
      properties: {
        force: { type: 'boolean' },
        direction: { type: 'string', enum: ['auto', 'pull', 'push'] },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_hub_set_sync_enabled',
    title: 'Toggle Local Hub State Sync (Human UI Only)',
    description: 'App-only human action enabling or disabling automatic E2EE Hub-to-Hub state sync locally (flag is never synced).',
    inputSchema: {
      type: 'object',
      properties: {
        enabled: { type: 'boolean' },
      },
      required: ['enabled'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_remote_hub_status',
    title: 'Get Remote Hub (Broker & Relay) Status (Human UI Only)',
    description: 'App-only read-only UI helper probing AuthBroker GET /v1/status and RelayGateway /health RTT.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_hub_metrics',
    title: 'Get Hub 5-Minute Time-Series Metrics (Human UI Only)',
    description: 'App-only read-only UI helper returning merged Firestore and live in-memory 5-minute metric buckets.',
    inputSchema: {
      type: 'object',
      properties: {
        range: { type: 'string', enum: ['1h', '24h', '7d', '14d'] },
        sourceId: { type: 'string', minLength: 1, maxLength: 64 },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_remote_relay_disconnect',
    title: 'Force-Disconnect Relay Session (Human UI Only)',
    description: 'App-only confirmed human action disconnecting a host or caller from RelayGateway without revoking its attestation.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1, maxLength: 128 },
        connIdHex: { type: 'string', pattern: '^[a-fA-F0-9]{32}$' },
        reason: { type: 'string', maxLength: 256 },
      },
      required: ['hostId'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_remote_deregister_host',
    title: 'Deregister Host from AuthBroker (Human UI Only)',
    description: 'App-only confirmed human action deleting a stale registered host entry from AuthBroker.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1, maxLength: 128 },
      },
      required: ['hostId'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_remote_remove_revocation',
    title: 'Remove Broker Device Revocation (Human UI Only)',
    description: 'App-only confirmed human action removing a revocation entry from AuthBroker.',
    inputSchema: {
      type: 'object',
      properties: {
        targetId: { type: 'string', minLength: 1, maxLength: 128 },
      },
      required: ['targetId'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_remote_prune_swarm',
    title: 'Prune Remote Swarm Board & Registry (Human UI Only)',
    description: 'App-only confirmed human action pruning a swarm registry entry and distributed board from AuthBroker/Firestore.',
    inputSchema: {
      type: 'object',
      properties: {
        swarmId: { type: 'string', minLength: 1, maxLength: 128 },
      },
      required: ['swarmId'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_headscale_overview',
    title: 'Get Headscale Mesh Overview (Human UI Only)',
    description: 'App-only read-only UI helper proxying AuthBroker GET /v1/headscale/overview (returns configured=false cleanly when unset).',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_headscale_node_action',
    title: 'Expire or Delete Headscale Node (Human UI Only)',
    description: 'App-only confirmed human action expiring or deleting a Headscale node via AuthBroker admin proxy.',
    inputSchema: {
      type: 'object',
      properties: {
        nodeId: { type: 'string', pattern: '^[0-9]{1,20}$' },
        action: { type: 'string', enum: ['expire', 'delete'] },
      },
      required: ['nodeId', 'action'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_headscale_route_action',
    title: 'Enable or Disable Headscale Route (Human UI Only)',
    description: 'App-only confirmed human action enabling or disabling an advertised Headscale route via AuthBroker admin proxy.',
    inputSchema: {
      type: 'object',
      properties: {
        routeId: { type: 'string', pattern: '^[0-9]{1,20}$' },
        action: { type: 'string', enum: ['enable', 'disable'] },
      },
      required: ['routeId', 'action'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_headscale_create_preauth_key',
    title: 'Create Headscale Pre-Auth Key (Human UI Only)',
    description: 'App-only human action creating a new Headscale pre-auth key (returned once).',
    inputSchema: {
      type: 'object',
      properties: {
        user: { type: 'string', minLength: 1, maxLength: 128 },
        reusable: { type: 'boolean' },
        ephemeral: { type: 'boolean' },
        expiration: { type: 'string', minLength: 10, maxLength: 64 },
        aclTags: { type: 'array', items: { type: 'string', minLength: 1, maxLength: 64 }, maxItems: 32 },
      },
      required: ['user'],
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_headscale_expire_preauth_key',
    title: 'Expire Headscale Pre-Auth Key (Human UI Only)',
    description: 'App-only confirmed human action expiring an existing Headscale pre-auth key.',
    inputSchema: {
      type: 'object',
      properties: {
        user: { type: 'string', minLength: 1, maxLength: 128 },
        key: { type: 'string', minLength: 1, maxLength: 256 },
      },
      required: ['user', 'key'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_reconcile_host_firewall',
    title: 'Reconcile Host OS Firewall (Human UI Only)',
    description:
      'App-only human action checking or applying scoped OS firewall rules for AntiGravity Remote HTTPS, gRPC, and WireGuard.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', minLength: 1 },
        dryRun: { type: 'boolean' },
        includeWireGuard: { type: 'boolean' },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'app_get_mcp_runtime_status',
    title: 'Get MCP Runtime & Auto-Refresh Status',
    description:
      'App-only helper returning connected MCP clients, disk plugin version, reloadRequired state, and Antigravity Language Server bridge count.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    _meta: { ui: { visibility: ['app'] } },
  },
];

const UI_SESSION_NONCE_PROPERTY: Readonly<Record<string, unknown>> = {
  type: 'string',
  description: 'Internal MCP App UI session nonce.',
};

export const UI_TOOL_DEFINITIONS: readonly McpToolDefinition[] = RAW_UI_TOOL_DEFINITIONS.map((tool) => {
  if (!tool.name.startsWith('app_')) return tool;
  const schemaProps =
    tool.inputSchema['properties'] &&
    typeof tool.inputSchema['properties'] === 'object' &&
    !Array.isArray(tool.inputSchema['properties'])
      ? (tool.inputSchema['properties'] as Record<string, unknown>)
      : {};
  return {
    ...tool,
    inputSchema: {
      ...tool.inputSchema,
      properties: {
        ...schemaProps,
        _uiSessionNonce: UI_SESSION_NONCE_PROPERTY,
      },
    },
  };
});

export const MANAGE_FLEET_TOOL_DEFINITION: McpToolDefinition = {
  name: 'manage_fleet',
  title: 'Manage Fleet Control Plane (Policy-Gated)',
  description:
    'Multiplexed fleet management tool dynamically exposed only when hub agentControlPolicy is "updates", "admin", or "unrestricted". Supports release updates/rollouts (updates+), hub/host config & diagnostics & session control (admin+), and approvals/pairing/leases/step-up/setup (unrestricted).',
  inputSchema: {
    type: 'object',
    properties: {
      action: {
        type: 'string',
        enum: [
          'update_status',
          'check_updates',
          'apply_update',
          'rollback_update',
          'update_config',
          'run_fleet_upgrade',
          'fleet_upgrade_status',
          'host_update_status',
          'host_update_config',
          'host_apply_update',
          'get_hub_config',
          'update_hub_config',
          'get_host_config',
          'update_host_policy',
          'update_host_daemon_config',
          'update_known_host',
          'reload_or_restart_host',
          'get_host_diagnostics',
          'get_host_logs',
          'update_transport_order',
          'update_session_control',
          'get_session_queue',
          'cancel_queued_turn',
          'discover_swarms',
          'discover_hosts',
          'auth_status',
          'read_audit',
          'resolve_approval',
          'pair_host',
          'pair_discovered',
          'remove_host',
          'enroll_host',
          'manage_lease',
          'promote_peer_turbo',
          'revoke_peer',
          'get_setup_status',
          'plan_setup',
          'apply_setup',
          'get_setup_job',
        ],
      },
      hostId: {
        type: 'string',
        minLength: 1,
        description: 'Optional target hostId for host-scoped actions.',
      },
      params: {
        type: 'object',
        description: 'Action-specific parameters object.',
        additionalProperties: true,
      },
    },
    required: ['action'],
    additionalProperties: false,
  },
};

const AGENT_TOOL_NAMES = new Set(AGENT_TOOL_DEFINITIONS.map((t) => t.name));
const UI_TOOL_NAMES = new Set(UI_TOOL_DEFINITIONS.map((t) => t.name));

export function isAgentTool(
  name: string,
  agentControlPolicy: AgentControlPolicy = 'standard',
): boolean {
  if (AGENT_TOOL_NAMES.has(name)) return true;
  if (name === MANAGE_FLEET_TOOL_DEFINITION.name && agentControlPolicy !== 'standard') {
    return true;
  }
  return false;
}

export function isUiOnlyTool(name: string): boolean {
  return UI_TOOL_NAMES.has(name);
}

export function isAppOnlyTool(name: string): boolean {
  return UI_TOOL_NAMES.has(name) && name !== 'open_remote_fleet';
}

export function getVisibleTools(
  supportsUiExtension: boolean,
  agentControlPolicy: AgentControlPolicy = 'standard',
): readonly McpToolDefinition[] {
  const agentTools =
    agentControlPolicy === 'standard'
      ? AGENT_TOOL_DEFINITIONS
      : [...AGENT_TOOL_DEFINITIONS, MANAGE_FLEET_TOOL_DEFINITION];
  return supportsUiExtension ? [...agentTools, ...UI_TOOL_DEFINITIONS] : [...agentTools];
}

export function getVisibleResources(supportsUiExtension: boolean) {
  if (!supportsUiExtension) return [];
  return [
    {
      uri: UI_RESOURCE_URI,
      name: 'Remote Fleet Hub',
      description: 'Interactive fleet status, remote sessions, human approval queue, and audit viewer',
      mimeType: UI_RESOURCE_MIME,
      _meta: {
        ui: {
          prefersBorder: false,
          csp: {
            connectDomains: [],
            resourceDomains: [],
            frameDomains: [],
          },
        },
      },
    },
  ];
}
