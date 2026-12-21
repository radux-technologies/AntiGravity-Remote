import { randomUUID } from 'node:crypto';
import { SwarmCorrelator, validateSwarmId } from '@ag-remote/local-hub';
import {
  agentControlPolicyAllows,
  AgentToolInputSchemas,
  decodeDelegationToken,
  DEFAULT_MCP_SNAPSHOT_BYTES,
  DEFAULT_SNAPSHOT_MAX_BYTES,
  DELEGATION_ENV_VAR,
  frameUntrustedRemoteOutput,
  isWellFormedEncodedDelegationToken,
  MANAGE_FLEET_ACTION_REQUIRED_POLICY,
  ManageFleetInputSchema,
  normalizeAgentControlPolicy,
  UNTRUSTED_REMOTE_NOTICE,
  UNTRUSTED_SWARM_POST_NOTICE,
  type AgentControlPolicy,
  type HostDriverDescriptor,
  type LocalHubIpcMessages,
  type ManageFleetAction,
  type McpToolSchemas,
} from '@ag-remote/protocol';

function sanitizeHostListText(value: string, maxLen = 128): string {
  const cleaned = value
    .replace(/[\x00-\x1f\x7f<>]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 3)}...` : cleaned;
}

function formatHostDriversSummary(drivers: readonly HostDriverDescriptor[]): string {
  const live = drivers.filter((d) => d.available);
  if (live.length === 0) return '';
  return live
    .map((d) => {
      const profileIds = (d.profiles ?? [])
        .map((p) => sanitizeHostListText(p.id, 64))
        .filter(Boolean);
      const kind = sanitizeHostListText(d.kind, 48);
      return profileIds.length > 0 ? `${kind}(${profileIds.join(',')})` : kind;
    })
    .join(', ');
}

function formatAgentCardSummary(card: Record<string, unknown>): string {
  const skills = Array.isArray(card['skills']) ? card['skills'].length : 0;
  const signed = Array.isArray(card['signatures']) && card['signatures'].length > 0 ? 'yes' : 'no';
  const bindings: string[] = [];
  if (Array.isArray(card['supportedInterfaces'])) {
    for (const iface of card['supportedInterfaces']) {
      if (!iface || typeof iface !== 'object' || Array.isArray(iface)) continue;
      const raw = (iface as Record<string, unknown>)['protocolBinding'];
      if (typeof raw !== 'string') continue;
      const cleaned = sanitizeHostListText(raw, 32);
      if (cleaned && !bindings.includes(cleaned)) {
        bindings.push(cleaned);
      }
    }
  }
  return `agentCard: skills=${skills}, signed=${signed}, bindings=[${bindings.join(',')}]`;
}

export interface HubRpcClient {
  request<TResult = unknown>(
    method: string,
    params?: Record<string, unknown>,
    timeoutMs?: number,
  ): Promise<TResult>;
  onNotification?(handler: (method: string, params: Record<string, unknown>) => void): () => void;
  close?(): void;
}

export interface McpToolCallResult {
  readonly isError?: boolean | undefined;
  readonly content: readonly { readonly type: 'text'; readonly text: string }[];
  readonly structuredContent?: unknown;
}

export function makeToolError(message: string): McpToolCallResult {
  return {
    isError: true,
    content: [{ type: 'text', text: message }],
  };
}

const MANAGE_FLEET_ACTION_TO_IPC: Readonly<Record<ManageFleetAction, string>> = {
  update_status: 'hub/getUpdateStatus',
  check_updates: 'hub/checkUpdates',
  apply_update: 'hub/applyUpdate',
  rollback_update: 'hub/rollbackUpdate',
  update_config: 'hub/setUpdateConfig',
  run_fleet_upgrade: 'hub/runFleetUpgrade',
  fleet_upgrade_status: 'hub/getFleetUpgradeStatus',
  host_update_status: 'hub/getHostUpdateStatus',
  host_update_config: 'hub/setHostUpdateConfig',
  host_apply_update: 'hub/applyHostUpdate',
  get_hub_config: 'hub/getHubConfig',
  update_hub_config: 'hub/updateHubConfig',
  get_host_config: 'hub/getHostConfig',
  update_host_policy: 'hub/updateHostPolicy',
  update_host_daemon_config: 'hub/updateHostDaemonConfig',
  update_known_host: 'hub/updateKnownHost',
  reload_or_restart_host: 'hub/reloadOrRestartHost',
  get_host_diagnostics: 'hub/getHostDiagnostics',
  get_host_logs: 'hub/getHostDaemonLogs',
  update_transport_order: 'hub/setTransportOrder',
  update_session_control: 'hub/updateSessionControl',
  get_session_queue: 'hub/getSessionQueue',
  cancel_queued_turn: 'hub/cancelQueuedTurn',
  discover_swarms: 'hub/discoverSwarms',
  discover_hosts: 'hub/discoverHosts',
  auth_status: 'hub/getAuthStatus',
  read_audit: 'hub/readAudit',
  resolve_approval: 'hub/resolveApproval',
  pair_host: 'hub/pairHost',
  pair_discovered: 'hub/pairDiscoveredHost',
  remove_host: 'hub/removeHost',
  enroll_host: 'hub/enrollHost',
  manage_lease: 'hub/manageLease',
  promote_peer_turbo: 'hub/promotePeer',
  revoke_peer: 'hub/revokePeer',
  get_setup_status: 'hub/getSetupStatus',
  plan_setup: 'hub/planSetup',
  apply_setup: 'hub/applySetup',
  get_setup_job: 'hub/getSetupJob',
};

export interface HandleAgentToolCallOptions {
  readonly agentControlPolicy?: AgentControlPolicy | undefined;
  readonly brainDirs?: readonly string[] | undefined;
  readonly progressIntervalMs?: number | undefined;
  readonly progressToken?: string | number | undefined;
  readonly emitProgress?:
    | ((progress: {
        readonly progress: number;
        readonly total?: number | undefined;
        readonly message?: string | undefined;
      }) => void)
    | undefined;
  readonly hasActiveLocalSwarm?: (() => boolean | Promise<boolean>) | undefined;
}

async function detectActiveLocalSwarm(opts?: HandleAgentToolCallOptions): Promise<boolean> {
  if (opts?.hasActiveLocalSwarm) {
    try {
      return Boolean(await opts.hasActiveLocalSwarm());
    } catch {
      return false;
    }
  }
  const correlator = new SwarmCorrelator(
    opts?.brainDirs !== undefined ? { brainDirs: opts.brainDirs } : {},
  );
  try {
    const convId = process.env['ANTIGRAVITY_CONVERSATION_ID']?.trim();
    if (convId && validateSwarmId(convId)) {
      const local = correlator.readLocalSwarm(convId);
      if (local) {
        const specific = correlator.correlateWorkstreams({
          sessions: [],
          swarmId: convId,
          includeDisposed: false,
        });
        if (specific.some((sw) => sw.activeWorkerCount > 0) || local.members !== null) {
          return true;
        }
      }
    }
    const workstreams = correlator.correlateWorkstreams({
      sessions: [],
      includeDisposed: false,
    });
    return workstreams.some((sw) => sw.activeWorkerCount > 0);
  } catch {
    return false;
  } finally {
    correlator.close();
  }
}

export async function handleAgentToolCall(
  name: string,
  rawArgs: unknown,
  hub: HubRpcClient,
  opts?: HandleAgentToolCallOptions,
): Promise<McpToolCallResult> {
  const obj = rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? rawArgs : {};

  try {
    switch (name) {
      case 'list_hosts': {
        const args = AgentToolInputSchemas.list_hosts.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/listHosts']['result']>(
          'hub/listHosts',
          args as Record<string, unknown>,
        );
        const lines =
          res.hosts.length === 0
            ? ['No paired remote hosts currently available.']
            : res.hosts.flatMap((h) => {
                const trStatus = res.transportStatus?.[h.hostId];
                const summary = res.transportSummaryByHostId?.[h.hostId];
                const freshness = res.hostFreshnessById?.[h.hostId];
                const isLocalAttached = Boolean(
                  freshness?.isLocalAttached ??
                    summary?.isLocalAttached ??
                    trStatus?.isLocalAttached,
                );
                const probeTimedOut = Boolean(
                  freshness?.probeTimedOut ??
                    summary?.probeTimedOut ??
                    trStatus?.probeTimedOut,
                );
                const isConnected =
                  freshness?.connected ??
                  trStatus?.connected ??
                  (summary ? summary.activeTransport !== null : true);
                const lastSeenAt =
                  freshness?.lastSeenAt ?? summary?.lastSeenAt ?? trStatus?.lastSeenAt;
                const cardIssuedAt =
                  freshness?.cardIssuedAt ??
                  summary?.cardIssuedAt ??
                  trStatus?.cardIssuedAt ??
                  h.issuedAt;
                const localTag = isLocalAttached ? ' [This Host]' : '';
                const trLabel = probeTimedOut
                  ? `offline (probe_timeout, cached=${sanitizeHostListText(cardIssuedAt, 64)})`
                  : summary
                    ? `${summary.activeTransport ?? 'offline'} (avail=${summary.availableTransports.join(',')}${summary.relayQuotaExhausted ? ', relayQuotaExhausted=true' : ''})`
                    : trStatus
                      ? `${trStatus.connected ? trStatus.activeKind : 'offline'}${trStatus.connected && trStatus.fallbackKinds.length > 0 ? `+fallback:${trStatus.fallbackKinds.join(',')}` : ''}`
                      : h.transports.map((t) => t.kind).join(',') || 'unknown';
                const lastSeenLabel =
                  !isConnected && lastSeenAt
                    ? `, lastSeen=${sanitizeHostListText(lastSeenAt, 64)}`
                    : '';
                const a2aBinding = res.a2aBindingByHostId?.[h.hostId];
                const a2aLabel = a2aBinding ? `, a2a=${sanitizeHostListText(a2aBinding, 32)}` : '';
                const identLabel = summary
                  ? `identity=${sanitizeHostListText(summary.identityProvider, 32)}${summary.ownerEmail ? `(${sanitizeHostListText(summary.ownerEmail, 80)})` : ''}`
                  : '';
                const modeFlags = [
                  `maxMode=${h.maxAllowedMode}`,
                  ...(h.unrestrictedTurbo ? ['unrestrictedTurbo=true'] : []),
                  ...(h.allowArbitraryCwd ? ['allowArbitraryCwd=true'] : []),
                  ...(h.defaultMode ? [`defaultMode=${h.defaultMode}`] : []),
                  ...(summary?.autoEnrolledMode ? [`autoEnrolledMode=${summary.autoEnrolledMode}`] : []),
                  ...(summary?.stepUpRequiredForTurbo ? ['stepUpRequiredForTurbo=true'] : []),
                ].join(', ');
                const driversLabel = formatHostDriversSummary(h.drivers);
                const workspaceIds = h.workspaces.map((w) => sanitizeHostListText(w.id, 64)).join(', ');
                const entryLines = [
                  `- ${sanitizeHostListText(h.displayName, 96)} (${sanitizeHostListText(h.hostId, 64)})${localTag}: ${h.resources.platform}/${h.resources.arch}, ${h.resources.cpuCount} CPU, ${(h.resources.memoryBytes / 1024 ** 3).toFixed(1)} GiB RAM, load=${h.activeSessions}+${h.pendingCreations}, transport=${trLabel}${lastSeenLabel}${a2aLabel}${identLabel ? `, ${identLabel}` : ''}, ${modeFlags}, drivers=[${driversLabel}], workspaces=[${workspaceIds}]`,
                ];
                if (args.includeAgentCard) {
                  const agentCard = res.agentCardsByHostId?.[h.hostId];
                  if (agentCard && typeof agentCard === 'object' && !Array.isArray(agentCard)) {
                    entryLines.push(`  ${formatAgentCardSummary(agentCard)}`);
                  }
                }
                return entryLines;
              });
        if (res.sessions !== undefined) {
          if (res.sessions.length === 0) {
            lines.push('Remote sessions (0): none matching filter.');
          } else {
            lines.push(`Remote sessions (${res.sessions.length}):`);
            for (const s of res.sessions) {
              const swarmTag = s.swarmContext
                ? `, swarm=${sanitizeHostListText(s.swarmContext.swarmId, 64)}/${sanitizeHostListText(s.swarmContext.workerName, 64)}`
                : '';
              const driverTag = s.driverProfile
                ? `${s.driverKind}(${sanitizeHostListText(s.driverProfile, 64)})`
                : s.driverKind;
              lines.push(
                `- ${sanitizeHostListText(s.sessionId, 64)} @ ${sanitizeHostListText(s.hostId, 64)}: lifecycle=${s.lifecycle}, driver=${driverTag}, mode=${s.effectiveMode}, depth=${s.delegationDepth}, pendingApprovals=${s.pendingApprovals}${swarmTag}`,
              );
            }
          }
        }
        if (res.healthAlerts && res.healthAlerts.length > 0) {
          lines.push(`Health alerts (${res.healthAlerts.length}):`);
          for (const alert of res.healthAlerts) {
            lines.push(
              `- [${sanitizeHostListText(alert.severity.toUpperCase(), 16)}] ${sanitizeHostListText(alert.kind, 48)}${alert.hostId ? ` (${sanitizeHostListText(alert.hostId, 64)})` : ''}: ${sanitizeHostListText(alert.message, 256)}`,
            );
          }
        }
        return {
          content: [{ type: 'text', text: lines.join('\n') }],
          structuredContent: res,
        };
      }

      case 'create_remote_session': {
        const args = AgentToolInputSchemas.create_remote_session.parse(obj);
        let propagatedDelegationToken: string | undefined;
        const rawDelegationEnv = process.env[DELEGATION_ENV_VAR];
        if (rawDelegationEnv !== undefined && rawDelegationEnv.trim().length > 0) {
          const trimmedToken = rawDelegationEnv.trim();
          // Fail closed immediately on malformed/corrupted inherited delegation tokens;
          // LocalHubService verifies the Ed25519 signature against trusted local/known signer keys.
          if (!isWellFormedEncodedDelegationToken(trimmedToken)) {
            throw new Error(
              `Security refusal: inherited ${DELEGATION_ENV_VAR} has invalid format.`,
            );
          }
          try {
            decodeDelegationToken(trimmedToken);
          } catch (decodeErr) {
            const reason = decodeErr instanceof Error ? decodeErr.message : String(decodeErr);
            throw new Error(
              `Security refusal: inherited ${DELEGATION_ENV_VAR} failed decoding: ${reason}`,
            );
          }
          propagatedDelegationToken = trimmedToken;
        }
        let res: LocalHubIpcMessages['hub/createSession']['result'];
        try {
          res = await hub.request<LocalHubIpcMessages['hub/createSession']['result']>(
            'hub/createSession',
            {
              ...args,
              originConversationId: process.env.ANTIGRAVITY_CONVERSATION_ID || undefined,
              ...(propagatedDelegationToken !== undefined
                ? { delegationToken: propagatedDelegationToken }
                : {}),
            },
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (msg.includes('TURBO_STEP_UP_REQUIRED')) {
            return {
              isError: true,
              content: [
                {
                  type: 'text',
                  text:
                    `${msg}\n\n` +
                    'Human action required: `host promote-peer` and `lease mint` require interactive human terminal authorization. ' +
                    'Ask the human operator to either complete SAS verification in the Remote Fleet MCP App (Step Up to Turbo) ' +
                    'or run `antigravity-remote host promote-peer <peerId> --mode turbo --sas <6-digit-code>` on the target host, ' +
                    'or proceed in `sandbox_auto` mode instead.',
                },
              ],
              structuredContent: {
                code: 'TURBO_STEP_UP_REQUIRED',
                ...(args.hostId ? { hostId: args.hostId } : {}),
                actionRequired: 'human_turbo_sas_step_up',
                message: msg,
              },
            };
          }
          throw err;
        }
        const showSwarmHint = !args.swarmContext && (await detectActiveLocalSwarm(opts));
        const lines = [
          `Remote session started: host=${res.hostId}, session=${res.sessionId}`,
          `effectiveMode=${res.effectiveMode} | supportsSteer=${Boolean(res.supportsSteer)} | placement=${res.placementReason}`,
          ...(args.driverKind
            ? [
                `driver=${args.driverKind}${args.driverProfile ? ` (${args.driverProfile})` : ''}`,
              ]
            : args.driverProfile
              ? [`driverProfile=${args.driverProfile}`]
              : []),
          ...(res.worktreeBranch ? [`worktreeBranch=${res.worktreeBranch}`] : []),
          ...(args.swarmContext
            ? [
                `swarmContext=${args.swarmContext.swarmId}/${args.swarmContext.workerName}${args.swarmContext.threadId ? ` (thread=${args.swarmContext.threadId})` : ''}`,
              ]
            : []),
          ...(args.landingMode ? [`landingMode=${args.landingMode}`] : []),
          ...(res.notInherited.length > 0
            ? [`notInherited: ${res.notInherited.join('; ')}`]
            : []),
          ...(showSwarmHint
            ? [
                'Note: swarmContext omitted; pass swarmContext to correlate this session in the Swarm tab.',
              ]
            : []),
          'Use wait_remote_event (background) to wake reactively on completion or human approval requests.',
        ];
        return {
          content: [{ type: 'text', text: lines.join('\n') }],
          structuredContent: res,
        };
      }

      case 'send_remote_message': {
        const args = AgentToolInputSchemas.send_remote_message.parse(obj);
        let res: LocalHubIpcMessages['hub/sendMessage']['result'];
        try {
          res = await hub.request<LocalHubIpcMessages['hub/sendMessage']['result']>(
            'hub/sendMessage',
            args as Record<string, unknown>,
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const errCode =
            err && typeof err === 'object' ? (err as { code?: unknown }).code : undefined;
          if (errCode === 'STEER_UNSUPPORTED' || msg.includes('STEER_UNSUPPORTED')) {
            return {
              isError: true,
              content: [
                {
                  type: 'text',
                  text:
                    `${msg}\n\n` +
                    'Action required: this session driver does not support mid-turn mode="steer" (supportsSteer=false). ' +
                    'Retry with mode="queue" to queue the follow-up turn, or call cancel_remote_turn first and then send_remote_message with mode="queue".',
                },
              ],
              structuredContent: {
                code: 'STEER_UNSUPPORTED',
                ...(args.hostId ? { hostId: args.hostId } : {}),
                ...(args.sessionId ? { sessionId: args.sessionId } : {}),
                supportsSteer: false,
                recommendedMode: 'queue',
                message: msg,
              },
            };
          }
          throw err;
        }
        const summaryText =
          res.boardSeq !== undefined
            ? `Swarm board post published (swarm=${res.swarmId ?? args.swarmBoard?.swarmId ?? ''}, seq=#${res.boardSeq}, backend=${res.backend ?? 'unknown'}, postId=${res.turnId}).`
            : `Message ${res.status} (turnId=${res.turnId}, queuedCount=${res.queuedCount}).`;
        return {
          content: [
            {
              type: 'text',
              text: summaryText,
            },
          ],
          structuredContent: res,
        };
      }

      case 'get_remote_session': {
        const args = AgentToolInputSchemas.get_remote_session.parse(obj);
        const requestedMaxSnapshotBytes =
          typeof args.maxSnapshotBytes === 'number' &&
          Number.isFinite(args.maxSnapshotBytes) &&
          args.maxSnapshotBytes >= 0
            ? Math.trunc(args.maxSnapshotBytes)
            : undefined;
        const res = await hub.request<LocalHubIpcMessages['hub/getSession']['result']>(
          'hub/getSession',
          {
            hostId: args.hostId,
            sessionId: args.sessionId,
            ...(args.includePendingApprovals !== undefined
              ? { includePendingApprovals: args.includePendingApprovals }
              : {}),
            ...(requestedMaxSnapshotBytes !== undefined
              ? { maxSnapshotBytes: requestedMaxSnapshotBytes }
              : {}),
          },
        );

        const hostLimit =
          typeof res.maxSnapshotBytes === 'number' && Number.isFinite(res.maxSnapshotBytes)
            ? Math.max(0, Math.trunc(res.maxSnapshotBytes))
            : DEFAULT_MCP_SNAPSHOT_BYTES;
        const upstreamAppliedCaps = [
          res.appliedMaxSnapshotBytes,
          res.session.appliedMaxSnapshotBytes,
        ]
          .filter((n): n is number => typeof n === 'number' && Number.isFinite(n) && n > 0)
          .map((n) => Math.trunc(n));
        const upstreamAppliedCap =
          upstreamAppliedCaps.length > 0 ? Math.min(...upstreamAppliedCaps) : undefined;
        const policyEffectiveLimit =
          hostLimit === 0
            ? (requestedMaxSnapshotBytes ?? 0)
            : requestedMaxSnapshotBytes === undefined
              ? Math.min(DEFAULT_MCP_SNAPSHOT_BYTES, hostLimit)
              : requestedMaxSnapshotBytes === 0
                ? hostLimit
                : Math.min(requestedMaxSnapshotBytes, hostLimit);
        const positiveAppliedCaps = [
          hostLimit,
          requestedMaxSnapshotBytes,
          policyEffectiveLimit,
          upstreamAppliedCap,
        ].filter((n): n is number => typeof n === 'number' && Number.isFinite(n) && n > 0);
        const appliedLimit =
          positiveAppliedCaps.length > 0 ? Math.min(...positiveAppliedCaps) : 0;
        const reportedMaxSnapshotBytes = policyEffectiveLimit === 0 ? 0 : appliedLimit;

        const sess = res.session;
        let framedSnapshotText = '';
        const framedInputNeeded = (sess.inputNeeded ?? []).map((a) => ({
          ...a,
          toolSummary: frameUntrustedRemoteOutput(a.toolSummary, {
            hostId: a.hostId,
            sessionId: a.sessionId,
            maxBytes: 512,
          }).text,
          argumentsPreview: frameUntrustedRemoteOutput(a.argumentsPreview, {
            hostId: a.hostId,
            sessionId: a.sessionId,
            maxBytes: 2048,
          }).text,
        }));

        let framedLatestSnapshot = sess.latestSnapshot;
        if (sess.latestSnapshot) {
          const framed = frameUntrustedRemoteOutput(sess.latestSnapshot.text, {
            hostId: sess.hostId,
            sessionId: sess.sessionId,
            maxBytes: appliedLimit,
            ...(sess.latestSnapshot.truncated === true
              ? {
                  forceTruncatedNotice: true,
                  truncatedLimitBytes: appliedLimit,
                }
              : {}),
          });
          framedSnapshotText = framed.text;
          const nextError =
            typeof sess.latestSnapshot.error === 'string' && sess.latestSnapshot.error.length > 0
              ? frameUntrustedRemoteOutput(sess.latestSnapshot.error, {
                  hostId: sess.hostId,
                  sessionId: sess.sessionId,
                  maxBytes: 2048,
                }).text
              : sess.latestSnapshot.error;
          framedLatestSnapshot = {
            ...sess.latestSnapshot,
            text: framed.text,
            truncated: sess.latestSnapshot.truncated || framed.truncated,
            ...(nextError !== undefined ? { error: nextError } : {}),
          };
        }

        const boundedSession: typeof sess = {
          ...sess,
          inputNeeded: framedInputNeeded,
          ...(framedLatestSnapshot !== undefined ? { latestSnapshot: framedLatestSnapshot } : {}),
          appliedMaxSnapshotBytes: appliedLimit,
        };

        const pendingCount = boundedSession.inputNeeded.filter((a) => a.status === 'pending').length;
        const swarmLine = boundedSession.swarmContext
          ? `swarm=${boundedSession.swarmContext.swarmId}/${boundedSession.swarmContext.workerName}${boundedSession.swarmContext.threadId ? ` (thread=${boundedSession.swarmContext.threadId})` : ''}${boundedSession.landingMode ? `, landingMode=${boundedSession.landingMode}` : ''}`
          : boundedSession.landingMode
            ? `landingMode=${boundedSession.landingMode}`
            : undefined;
        const branchLine = boundedSession.ephemeralBranch
          ? `ephemeralBranch=${boundedSession.ephemeralBranch.branchName} @ ${boundedSession.ephemeralBranch.remoteName} (${boundedSession.ephemeralBranch.commitSha.slice(0, 12)})`
          : undefined;
        const driverLabel = boundedSession.driverProfile
          ? `${boundedSession.driverKind} (${boundedSession.driverProfile})`
          : boundedSession.driverKind;
        const summary = [
          `Session ${boundedSession.sessionId} on host ${boundedSession.hostId}: lifecycle=${boundedSession.lifecycle}, driver=${driverLabel}, mode=${boundedSession.effectiveMode}, supportsSteer=${Boolean(boundedSession.supportsSteer)}, pendingApprovals=${pendingCount}`,
          ...(swarmLine ? [swarmLine] : []),
          ...(branchLine ? [branchLine] : []),
          ...(pendingCount > 0
            ? [
                'Human action required: ask the user to approve/deny via Remote Fleet Hub, Remote Fleet Sidecar, or `antigravity-remote approve <id>`.',
              ]
            : []),
          ...(framedSnapshotText ? ['', framedSnapshotText] : []),
        ].join('\n');

        return {
          content: [{ type: 'text', text: summary }],
          structuredContent: {
            session: boundedSession,
            untrustedContentNotice: UNTRUSTED_REMOTE_NOTICE,
            maxSnapshotBytes: reportedMaxSnapshotBytes,
            appliedMaxSnapshotBytes: appliedLimit,
          } satisfies McpToolSchemas['get_remote_session']['output'],
        };
      }

      case 'wait_remote_event': {
        const args = AgentToolInputSchemas.wait_remote_event.parse(obj);
        // Never apply a short IPC timeout to a background wait_remote_event call
        const timeoutMs =
          args.timeoutSec === 0
            ? 24 * 60 * 60 * 1000
            : ((args.timeoutSec ?? 1800) + 30) * 1000;

        const hasProgressEmitter =
          opts?.progressToken !== undefined && typeof opts.emitProgress === 'function';
        const progressWaitId = hasProgressEmitter ? randomUUID() : undefined;
        let progressTimer: NodeJS.Timeout | undefined;
        let unsubNotif: (() => void) | undefined;
        let subscribedEvents = false;

        if (hasProgressEmitter) {
          const progressIntervalMs = Math.max(50, opts.progressIntervalMs ?? 5_000);
          const waitStartedAtMs = Date.now();
          let lastActivityMs = waitStartedAtMs;
          let lastToolName: string | undefined;
          let lastEmittedAtMs = 0;
          let progressCount = 0;
          const watchedSessionSet =
            args.sessionIds && args.sessionIds.length > 0 ? new Set(args.sessionIds) : undefined;

          const emitProgressFrame = (force = false): void => {
            const now = Date.now();
            if (!force && lastEmittedAtMs > 0 && now - lastEmittedAtMs < progressIntervalMs) {
              return;
            }
            lastEmittedAtMs = now;
            progressCount += 1;
            const elapsedSec = Math.max(0, Math.floor((now - waitStartedAtMs) / 1000));
            const idleSec = Math.max(0, Math.floor((now - lastActivityMs) / 1000));
            const toolPart = lastToolName
              ? `, lastTool=${sanitizeHostListText(lastToolName, 64)}`
              : '';
            const message = `Waiting for remote events (elapsed=${elapsedSec}s, idle=${idleSec}s${toolPart})`;
            try {
              opts.emitProgress?.({
                progress: progressCount,
                message,
              });
            } catch {
              // Isolate progress callback errors from wait_remote_event execution
            }
          };

          if (typeof hub.onNotification === 'function') {
            unsubNotif = hub.onNotification((notifMethod, notifParams) => {
              if (!notifParams || typeof notifParams !== 'object') return;
              if (
                notifMethod === 'ipc/waitProgress' &&
                notifParams['waitId'] === progressWaitId
              ) {
                if (notifParams['idleSec'] === 0) {
                  lastActivityMs = Date.now();
                }
                const rawTool = notifParams['lastToolName'];
                if (typeof rawTool === 'string' && rawTool.trim().length > 0) {
                  lastToolName = rawTool.trim();
                }
                emitProgressFrame(false);
                return;
              }
              if (!args.swarmId && notifMethod === 'ipc/event') {
                const ev = notifParams['event'];
                if (!ev || typeof ev !== 'object' || Array.isArray(ev)) return;
                const evRec = ev as Record<string, unknown>;
                const evType = evRec['type'];
                if (evType !== 'turn.delta' && evType !== 'turn.tool_call') return;
                if (args.hostId && evRec['hostId'] !== args.hostId) return;
                if (watchedSessionSet) {
                  const sid = evRec['sessionId'];
                  if (typeof sid !== 'string' || !watchedSessionSet.has(sid)) return;
                }
                lastActivityMs = Date.now();
                if (
                  evType === 'turn.tool_call' &&
                  evRec['payload'] &&
                  typeof evRec['payload'] === 'object' &&
                  !Array.isArray(evRec['payload'])
                ) {
                  const rawTool = (evRec['payload'] as Record<string, unknown>)['toolName'];
                  if (typeof rawTool === 'string' && rawTool.trim().length > 0) {
                    lastToolName = rawTool.trim();
                  }
                }
                emitProgressFrame(false);
              }
            });

            if (!args.swarmId) {
              try {
                await hub.request('hub/subscribeEvents', {}, 5_000);
                subscribedEvents = true;
              } catch {
                // Under standard policy, mcp_agent cannot call hub/subscribeEvents;
                // hub/waitEvent pushes scoped ipc/waitProgress notifications directly.
                subscribedEvents = false;
              }
            }
          }

          progressTimer = setInterval(() => {
            emitProgressFrame(false);
          }, progressIntervalMs);
          progressTimer.unref();
        }

        let res: LocalHubIpcMessages['hub/waitEvent']['result'];
        try {
          res = await hub.request<LocalHubIpcMessages['hub/waitEvent']['result']>(
            'hub/waitEvent',
            {
              ...(args as Record<string, unknown>),
              ...(progressWaitId !== undefined ? { _progressWaitId: progressWaitId } : {}),
            },
            timeoutMs,
          );
        } finally {
          if (progressTimer !== undefined) {
            clearInterval(progressTimer);
            progressTimer = undefined;
          }
          unsubNotif?.();
          if (subscribedEvents) {
            await hub.request('hub/unsubscribeEvents', {}, 5_000).catch(() => {});
          }
        }

        const framedEvents = res.events.map((ev) => {
          if (!ev.payload || typeof ev.payload !== 'object' || Array.isArray(ev.payload)) {
            return ev;
          }
          const payloadRec = ev.payload as Record<string, unknown>;
          if (ev.type === 'swarm.board_post') {
            const postObj =
              payloadRec['post'] &&
              typeof payloadRec['post'] === 'object' &&
              !Array.isArray(payloadRec['post'])
                ? (payloadRec['post'] as Record<string, unknown>)
                : null;
            if (!postObj || typeof postObj['text'] !== 'string') return ev;
            const rawText = postObj['text'];
            const framedText = `${UNTRUSTED_SWARM_POST_NOTICE}\n${frameUntrustedRemoteOutput(rawText, {
              hostId: ev.hostId,
              ...(ev.sessionId ? { sessionId: ev.sessionId } : {}),
              maxBytes: DEFAULT_MCP_SNAPSHOT_BYTES,
            }).text}`;
            return {
              ...ev,
              payload: {
                ...payloadRec,
                post: {
                  ...postObj,
                  text: framedText,
                },
              },
            };
          }
          let nextPayload: Record<string, unknown> | null = null;
          for (const key of ['delta', 'text', 'finalText', 'reason', 'error']) {
            const val = payloadRec[key];
            if (typeof val === 'string' && val.length > 0) {
              nextPayload ??= { ...payloadRec };
              nextPayload[key] = frameUntrustedRemoteOutput(val, {
                hostId: ev.hostId,
                ...(ev.sessionId ? { sessionId: ev.sessionId } : {}),
                maxBytes: DEFAULT_MCP_SNAPSHOT_BYTES,
              }).text;
            }
          }
          if (
            payloadRec['snapshot'] &&
            typeof payloadRec['snapshot'] === 'object' &&
            !Array.isArray(payloadRec['snapshot'])
          ) {
            const snap = payloadRec['snapshot'] as Record<string, unknown>;
            let nextSnap: Record<string, unknown> | null = null;
            if (typeof snap['text'] === 'string') {
              const framedSnap = frameUntrustedRemoteOutput(snap['text'], {
                hostId: ev.hostId,
                ...(ev.sessionId ? { sessionId: ev.sessionId } : {}),
                maxBytes: DEFAULT_MCP_SNAPSHOT_BYTES,
                ...(snap['truncated'] === true
                  ? { forceTruncatedNotice: true, truncatedLimitBytes: 0 }
                  : {}),
              });
              nextSnap = {
                ...snap,
                text: framedSnap.text,
                truncated: Boolean(snap['truncated']) || framedSnap.truncated,
              };
            }
            if (typeof snap['error'] === 'string' && snap['error'].length > 0) {
              nextSnap ??= { ...snap };
              nextSnap['error'] = frameUntrustedRemoteOutput(snap['error'], {
                hostId: ev.hostId,
                ...(ev.sessionId ? { sessionId: ev.sessionId } : {}),
                maxBytes: 2048,
              }).text;
            }
            if (nextSnap) {
              nextPayload ??= { ...payloadRec };
              nextPayload['snapshot'] = nextSnap;
            }
          }
          if (
            payloadRec['approval'] &&
            typeof payloadRec['approval'] === 'object' &&
            !Array.isArray(payloadRec['approval'])
          ) {
            const approval = payloadRec['approval'] as Record<string, unknown>;
            let nextApproval: Record<string, unknown> | null = null;
            if (typeof approval['toolSummary'] === 'string') {
              nextApproval ??= { ...approval };
              nextApproval['toolSummary'] = frameUntrustedRemoteOutput(approval['toolSummary'], {
                hostId: ev.hostId,
                ...(ev.sessionId ? { sessionId: ev.sessionId } : {}),
                maxBytes: 512,
              }).text;
            }
            if (typeof approval['argumentsPreview'] === 'string') {
              nextApproval ??= { ...approval };
              nextApproval['argumentsPreview'] = frameUntrustedRemoteOutput(
                approval['argumentsPreview'],
                {
                  hostId: ev.hostId,
                  ...(ev.sessionId ? { sessionId: ev.sessionId } : {}),
                  maxBytes: 2048,
                },
              ).text;
            }
            if (nextApproval) {
              nextPayload ??= { ...payloadRec };
              nextPayload['approval'] = nextApproval;
            }
          }
          return nextPayload ? { ...ev, payload: nextPayload } : ev;
        });
        const framedPendingApprovals = res.pendingApprovals.map((a) => ({
          ...a,
          toolSummary: frameUntrustedRemoteOutput(a.toolSummary, {
            hostId: a.hostId,
            sessionId: a.sessionId,
            maxBytes: 512,
          }).text,
          argumentsPreview: frameUntrustedRemoteOutput(a.argumentsPreview, {
            hostId: a.hostId,
            sessionId: a.sessionId,
            maxBytes: 2048,
          }).text,
        }));
        const framedRes = { ...res, events: framedEvents, pendingApprovals: framedPendingApprovals };
        const lines: string[] = [];
        if (framedEvents.length === 0) {
          if (res.heartbeat === true) {
            const lifecycleSummary = res.sessionLifecycles
              ? Object.entries(res.sessionLifecycles)
                  .map(
                    ([sid, lc]) =>
                      `${sanitizeHostListText(sid, 64)}=${sanitizeHostListText(lc, 32)}`,
                  )
                  .join(', ')
              : '';
            const hbParts = [
              `elapsed=${res.elapsedSec ?? 0}s`,
              `idle=${res.idleSec ?? 0}s`,
              ...(res.lastToolName ? [`lastTool=${sanitizeHostListText(res.lastToolName, 64)}`] : []),
              ...(res.lastActivityAt
                ? [`lastActivityAt=${sanitizeHostListText(res.lastActivityAt, 64)}`]
                : []),
              ...(lifecycleSummary ? [`sessions=[${lifecycleSummary}]`] : []),
            ];
            lines.push(
              `wait_remote_event idle heartbeat (no actionable events yet): ${hbParts.join(', ')}.`,
            );
          } else {
            lines.push('wait_remote_event timed out with no new matching events.');
          }
        } else {
          for (const ev of framedEvents) {
            lines.push(
              `- [${ev.eventId}] ${ev.type} (host=${ev.hostId}, session=${ev.sessionId ?? '-'})`,
            );
          }
        }
        if (framedRes.pendingApprovals.length > 0) {
          lines.push(
            `Pending human approvals (${framedRes.pendingApprovals.length}): ${framedRes.pendingApprovals.map((a) => `${a.approvalId} (${sanitizeHostListText(a.toolSummary, 160)})`).join('; ')}`,
          );
        }
        return {
          content: [{ type: 'text', text: lines.join('\n') }],
          structuredContent: framedRes,
        };
      }

      case 'cancel_remote_turn': {
        const args = AgentToolInputSchemas.cancel_remote_turn.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/cancelTurn']['result']>(
          'hub/cancelTurn',
          args as Record<string, unknown>,
        );
        return {
          content: [
            { type: 'text', text: `Session ${res.sessionId} cancel status: ${res.status}.` },
          ],
          structuredContent: res,
        };
      }

      case 'dispose_remote_session': {
        const args = AgentToolInputSchemas.dispose_remote_session.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/disposeSession']['result']>(
          'hub/disposeSession',
          args as Record<string, unknown>,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Session disposed (worktreeRemoved=${res.worktreeRemoved}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'export_remote_patch': {
        const args = AgentToolInputSchemas.export_remote_patch.parse(obj);
        if (args.pushEphemeralBranch === true) {
          const ephemeralBranch = await hub.request<
            LocalHubIpcMessages['hub/pushEphemeralBranch']['result']
          >('hub/pushEphemeralBranch', {
            hostId: args.hostId,
            sessionId: args.sessionId,
            ...(args.remoteName !== undefined ? { remoteName: args.remoteName } : {}),
            ...(args.commitMessage !== undefined ? { commitMessage: args.commitMessage } : {}),
          });

          const boundedSummaryMaxBytes =
            args.maxBytes !== undefined && args.maxBytes > 0
              ? Math.min(args.maxBytes, 65_536)
              : DEFAULT_SNAPSHOT_MAX_BYTES;
          let patchSummary: McpToolSchemas['export_remote_patch']['output'] = {
            patch: '',
            bytes: 0,
            truncated: false,
            changedFiles: [],
          };
          try {
            patchSummary = await hub.request<LocalHubIpcMessages['hub/exportPatch']['result']>(
              'hub/exportPatch',
              {
                hostId: args.hostId,
                sessionId: args.sessionId,
                ...(args.baseRef !== undefined ? { baseRef: args.baseRef } : {}),
                maxBytes: boundedSummaryMaxBytes,
              },
            );
          } catch {
            // Bounded diff preview is best-effort after an ephemeral branch push
          }

          const framedPreview =
            patchSummary.patch.length > 0
              ? frameUntrustedRemoteOutput(patchSummary.patch, {
                  hostId: args.hostId,
                  sessionId: args.sessionId,
                  maxBytes: boundedSummaryMaxBytes,
                })
              : { text: '', truncated: false };
          const framedPatch = framedPreview.text;
          const combined: McpToolSchemas['export_remote_patch']['output'] = {
            ...patchSummary,
            patch: framedPatch,
            truncated: patchSummary.truncated || framedPreview.truncated,
            ephemeralBranch,
          };
          const header = `Pushed ephemeral branch ${ephemeralBranch.branchName} (${ephemeralBranch.commitSha.slice(0, 12)}) to remote "${ephemeralBranch.remoteName}" (summary: ${patchSummary.bytes} bytes, files=${patchSummary.changedFiles.length}, truncated=${combined.truncated}).`;
          const previewText = framedPatch.length > 0 ? `\n${framedPatch}` : '';
          return {
            content: [{ type: 'text', text: `${header}${previewText}` }],
            structuredContent: combined,
          };
        }

        const res = await hub.request<LocalHubIpcMessages['hub/exportPatch']['result']>(
          'hub/exportPatch',
          {
            hostId: args.hostId,
            sessionId: args.sessionId,
            ...(args.baseRef !== undefined ? { baseRef: args.baseRef } : {}),
            ...(args.maxBytes !== undefined ? { maxBytes: args.maxBytes } : {}),
          },
        );
        const preview = frameUntrustedRemoteOutput(res.patch, {
          hostId: args.hostId,
          sessionId: args.sessionId,
          maxBytes: args.maxBytes ?? 0,
        });
        const framedPatchRes: McpToolSchemas['export_remote_patch']['output'] = {
          ...res,
          patch: preview.text,
          truncated: res.truncated || preview.truncated,
        };
        return {
          content: [
            {
              type: 'text',
              text: `Exported patch (${framedPatchRes.bytes} bytes, truncated=${framedPatchRes.truncated}, files=${framedPatchRes.changedFiles.length}):\n${preview.text}`,
            },
          ],
          structuredContent: framedPatchRes,
        };
      }

      case 'fetch_remote_artifact': {
        const args = AgentToolInputSchemas.fetch_remote_artifact.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/fetchArtifact']['result']>(
          'hub/fetchArtifact',
          args as Record<string, unknown>,
        );
        const preview = frameUntrustedRemoteOutput(res.content, {
          hostId: args.hostId,
          sessionId: args.sessionId,
          maxBytes: 0,
        });
        const framedArtifactRes = {
          ...res,
          content: preview.text,
        };
        return {
          content: [
            {
              type: 'text',
              text: `Fetched ${args.relativePath} (offset=${res.offset}, bytesRead=${res.bytesRead}/${res.totalBytes}, eof=${res.eof}):\n${preview.text}`,
            },
          ],
          structuredContent: framedArtifactRes,
        };
      }

      case 'stage_remote_context': {
        const args = AgentToolInputSchemas.stage_remote_context.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/stageContext']['result']>(
          'hub/stageContext',
          args as Record<string, unknown>,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Staged ${res.stagedPaths.length} file(s) (${res.totalBytes} bytes): ${res.stagedPaths.join(', ')}`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'manage_fleet': {
        const activePolicy = normalizeAgentControlPolicy(opts?.agentControlPolicy);
        const args = ManageFleetInputSchema.parse(obj);
        const requiredTier = MANAGE_FLEET_ACTION_REQUIRED_POLICY[args.action];
        if (!agentControlPolicyAllows(activePolicy, requiredTier)) {
          return makeToolError(
            `Forbidden: manage_fleet action "${args.action}" requires agentControlPolicy="${requiredTier}" (active="${activePolicy}").`,
          );
        }
        const ipcMethod = MANAGE_FLEET_ACTION_TO_IPC[args.action];
        const mergedParams: Record<string, unknown> = {
          ...(args.params ?? {}),
          ...(args.hostId !== undefined ? { hostId: args.hostId } : {}),
        };
        if (args.action === 'update_config') {
          delete mergedParams['channel'];
        } else if (
          args.action === 'host_update_config' &&
          mergedParams['patch'] &&
          typeof mergedParams['patch'] === 'object' &&
          !Array.isArray(mergedParams['patch'])
        ) {
          const {
            channel: _ignoredChannel,
            ...cleanPatch
          } = mergedParams['patch'] as Record<string, unknown>;
          mergedParams['patch'] = cleanPatch;
        }
        const timeoutMs =
          args.action === 'apply_update' ||
          args.action === 'host_apply_update' ||
          args.action === 'run_fleet_upgrade' ||
          args.action === 'apply_setup'
            ? 120_000
            : args.action === 'get_host_diagnostics'
              ? 50_000
              : 30_000;
        const res = await hub.request<Record<string, unknown>>(ipcMethod, mergedParams, timeoutMs);
        return {
          content: [
            {
              type: 'text',
              text: `manage_fleet(${args.action}) succeeded${args.hostId ? ` [host=${args.hostId}]` : ''}.`,
            },
          ],
          structuredContent: res,
        };
      }

      default:
        return makeToolError(`Unknown agent tool: ${name}`);
    }
  } catch (err) {
    return makeToolError(err instanceof Error ? err.message : String(err));
  }
}
