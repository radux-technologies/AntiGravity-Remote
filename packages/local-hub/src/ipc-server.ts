import { randomBytes } from 'node:crypto';
import {
  agentControlPolicyAllows,
  createLocalIpcServer,
  deriveIpcEndpointPath,
  isProcessAlive,
  normalizeAgentControlPolicy,
  probeIpcEndpoint,
  type AgentControlPolicy,
  type ControlApprovalActor,
  type HubEndpointDescriptor,
  type HumanApprovalActor,
  type LocalHubIpcMessages,
  type LocalIpcClientContext,
  type LocalIpcServerHandle,
} from '@ag-remote/protocol';
import { LocalHubService } from './hub-service.js';

/**
 * Explicit baseline allowlist of Local Hub IPC methods callable by `mcp_agent` clients
 * under the default `"standard"` `agentControlPolicy`.
 * Higher tiers (`"updates"`, `"admin"`, `"unrestricted"`) progressively unlock additional
 * control-plane methods when explicitly configured by the fleet owner in `hub-config.json`.
 */
export const AGENT_ALLOWED_IPC_METHODS = new Set<string>([
  'hub/listHosts',
  'hub/getHosts',
  'hub/createSession',
  'hub/sendMessage',
  'hub/getSession',
  'hub/waitEvent',
  'hub/cancelTurn',
  'hub/disposeSession',
  'hub/exportPatch',
  'hub/pushEphemeralBranch',
  'hub/fetchArtifact',
  'hub/stageContext',
]);

export const AGENT_UPDATES_IPC_METHODS = new Set<string>([
  'hub/getUpdateStatus',
  'hub/checkUpdates',
  'hub/applyUpdate',
  'hub/rollbackUpdate',
  'hub/setUpdateConfig',
  'hub/runFleetUpgrade',
  'hub/getFleetUpgradeStatus',
  'hub/getHostUpdateStatus',
  'hub/setHostUpdateConfig',
  'hub/applyHostUpdate',
]);

export const AGENT_ADMIN_IPC_METHODS = new Set<string>([
  'hub/getOverview',
  'hub/getHubConfig',
  'hub/updateHubConfig',
  'hub/getHostConfig',
  'hub/updateHostPolicy',
  'hub/updateHostDaemonConfig',
  'hub/updateKnownHost',
  'hub/reloadOrRestartHost',
  'hub/getHostDiagnostics',
  'hub/getHostDaemonLogs',
  'hub/setTransportOrder',
  'hub/updateAllowedIdentities',
  'hub/updateSessionControl',
  'hub/getSessionQueue',
  'hub/cancelQueuedTurn',
  'hub/getSessionHistory',
  'hub/getSessionStream',
  'hub/getSwarmWorkstreams',
  'hub/watchSwarmBoard',
  'hub/discoverSwarms',
  'hub/discoverHosts',
  'hub/getAuthStatus',
  'hub/getHealthAlerts',
  'hub/readAudit',
  'hub/listHostDrivers',
  'hub/getAgentCard',
  'hub/pollEvents',
  'hub/getTurboStepUpStatus',
]);

export function getRequiredAgentPolicyForIpcMethod(method: string): AgentControlPolicy {
  if (AGENT_ALLOWED_IPC_METHODS.has(method)) return 'standard';
  if (AGENT_UPDATES_IPC_METHODS.has(method)) return 'updates';
  if (AGENT_ADMIN_IPC_METHODS.has(method)) return 'admin';
  return 'unrestricted';
}

function verifiedHumanActor(clientKind: LocalIpcClientContext['clientKind']): HumanApprovalActor {
  if (clientKind === 'sidecar_ui') return 'human_sidecar';
  if (clientKind === 'mcp_app_ui') return 'human_mcp_app';
  if (clientKind === 'human_cli') return 'human_cli';
  throw new Error(`Forbidden: clientKind "${clientKind}" cannot act as a human operator.`);
}

function verifiedSessionActor(
  clientKind: LocalIpcClientContext['clientKind'],
): ControlApprovalActor {
  if (clientKind === 'mcp_agent') return 'mcp_agent';
  return verifiedHumanActor(clientKind);
}

export interface StartHubIpcServerOptions {
  readonly service: LocalHubService;
  readonly endpointPath?: string | undefined;
  readonly bootToken?: string | undefined;
  readonly agentBootToken?: string | undefined;
}

const MAX_IPC_EVENT_SUBSCRIPTIONS = 64;

export interface RunningHubIpcServer {
  readonly descriptor: HubEndpointDescriptor;
  readonly handle: LocalIpcServerHandle;
  close(): Promise<void>;
}

/**
 * Starts the authenticated Local Hub IPC server and publishes lock-free `hub-endpoint.json`.
 * Strictly enforces an explicit `AGENT_ALLOWED_IPC_METHODS` allowlist so `mcp_agent` clients
 * can NEVER invoke human-only UI/CLI, config, admin, pairing, subscription, or upgrade RPCs,
 * while granting hardened `sidecar_ui` full human UI parity with `mcp_app_ui`.
 */
export async function startHubIpcServer(
  opts: StartHubIpcServerOptions,
): Promise<RunningHubIpcServer> {
  const { service } = opts;
  const existing = service.store.readEndpointDescriptor();
  if (existing && isProcessAlive(existing.pid)) {
    const reachable = await probeIpcEndpoint(existing.pipeOrSocket, 800);
    if (reachable) {
      throw new Error(
        `Local Hub Daemon is already running (pid=${existing.pid}, endpoint=${existing.pipeOrSocket}).`,
      );
    }
  }

  const endpointPath =
    opts.endpointPath ?? deriveIpcEndpointPath('hub', { configDir: service.store.configDir });
  const bootToken = opts.bootToken ?? randomBytes(32).toString('hex');
  const agentBootToken = opts.agentBootToken ?? randomBytes(32).toString('hex');

  const eventSubscriptions = new Map<
    string,
    {
      readonly pushNotification: LocalIpcClientContext['pushNotification'];
      minSeq: number;
    }
  >();
  const unsubscribeHubEvents = service.subscribeEvents((seq, event) => {
    for (const [socketId, sub] of eventSubscriptions.entries()) {
      if (seq <= sub.minSeq) continue;
      sub.minSeq = seq;
      const delivered = sub.pushNotification('ipc/event', { event });
      if (!delivered) {
        eventSubscriptions.delete(socketId);
      }
    }
  });

  let handle: LocalIpcServerHandle;
  try {
    handle = await createLocalIpcServer({
      endpointPath,
      bootToken,
      roleTokens: { mcp_agent: agentBootToken },
      hubHostId: service.identity.hostId,
      hubVersion: service.hubVersion,
      onSocketClosed(socketId: string) {
        eventSubscriptions.delete(socketId);
      },
      onError(err: Error) {
        try {
          process.stderr.write(`[local-hub] ${new Date().toISOString()} IPC server error: ${err.message}\n`);
        } catch {
          // ignore stderr failures
        }
      },
      async onRequest(method: string, params: Record<string, unknown>, ctx: LocalIpcClientContext) {
        if (ctx.clientKind === 'mcp_agent') {
          const requiredPolicy = getRequiredAgentPolicyForIpcMethod(method);
          const activePolicy = normalizeAgentControlPolicy(
            service.store.loadHubConfig().agentControlPolicy,
          );
          if (!agentControlPolicyAllows(activePolicy, requiredPolicy)) {
            throw new Error(
              `Forbidden: IPC method "${method}" cannot be invoked by an LLM agent client under agentControlPolicy="${activePolicy}" (requires "${requiredPolicy}").`,
            );
          }
        }

        switch (method) {
          case 'hub/getOverview':
            return service.getOverview(params as LocalHubIpcMessages['hub/getOverview']['params']);
          case 'hub/listHosts':
            return service.listHosts(params as LocalHubIpcMessages['hub/listHosts']['params']);
          case 'hub/getHosts':
            return service.getHosts(params as LocalHubIpcMessages['hub/getHosts']['params']);
          case 'hub/createSession': {
            if (ctx.clientKind === 'mcp_agent') {
              if (
                params['delegationChain'] !== undefined ||
                params['parentEffectiveMode'] !== undefined
              ) {
                throw new Error(
                  'Forbidden: mcp_agent clients cannot pass raw unsigned delegationChain or parentEffectiveMode; supply a signed delegationToken.',
                );
              }
              if (params['callerMode'] !== undefined) {
                throw new Error(
                  'Forbidden: mcp_agent clients cannot override callerMode.',
                );
              }
              if (params['actor'] !== undefined && params['actor'] !== 'mcp_agent') {
                throw new Error(
                  'Forbidden: mcp_agent clients cannot spoof human actor provenance.',
                );
              }
            }
            return service.createSession({
              ...(params as LocalHubIpcMessages['hub/createSession']['params']),
              actor: verifiedSessionActor(ctx.clientKind),
            });
          }
          case 'hub/sendMessage': {
            if (
              ctx.clientKind === 'mcp_agent' &&
              params['actor'] !== undefined &&
              params['actor'] !== 'mcp_agent'
            ) {
              throw new Error(
                'Forbidden: mcp_agent clients cannot spoof human actor provenance.',
              );
            }
            return service.sendMessage({
              ...(params as LocalHubIpcMessages['hub/sendMessage']['params']),
              actor: verifiedSessionActor(ctx.clientKind),
            });
          }
          case 'hub/getSession':
            return service.getSession(params as LocalHubIpcMessages['hub/getSession']['params']);
          case 'hub/waitEvent':
            return service.waitEvent(
              params as LocalHubIpcMessages['hub/waitEvent']['params'],
              ctx.signal,
            );
          case 'hub/pollEvents':
            return service.pollEvents(params as LocalHubIpcMessages['hub/pollEvents']['params']);
          case 'hub/cancelTurn':
            return service.cancelTurn(params as LocalHubIpcMessages['hub/cancelTurn']['params']);
          case 'hub/disposeSession':
            return service.disposeSession(
              params as LocalHubIpcMessages['hub/disposeSession']['params'],
            );
          case 'hub/exportPatch':
            return service.exportPatch(params as LocalHubIpcMessages['hub/exportPatch']['params']);
          case 'hub/fetchArtifact':
            return service.fetchArtifact(
              params as LocalHubIpcMessages['hub/fetchArtifact']['params'],
            );
          case 'hub/stageContext':
            return service.stageContext(params as LocalHubIpcMessages['hub/stageContext']['params']);
          case 'hub/resolveApproval':
            return service.resolveApproval({
              ...(params as LocalHubIpcMessages['hub/resolveApproval']['params']),
              actor: verifiedSessionActor(ctx.clientKind),
            });
          case 'hub/pairHost':
            return service.pairHost(params as LocalHubIpcMessages['hub/pairHost']['params']);
          case 'hub/removeHost':
            return service.removeHost(String(params['hostId'] ?? ''));
          case 'hub/manageLease':
            return service.manageLease(params as LocalHubIpcMessages['hub/manageLease']['params']);
          case 'hub/readAudit':
            return service.readAudit(params as LocalHubIpcMessages['hub/readAudit']['params']);
          case 'hub/getAuthStatus':
            return service.getAuthStatus(
              params as LocalHubIpcMessages['hub/getAuthStatus']['params'],
            );
          case 'hub/discoverHosts':
            return service.discoverHosts(
              params as LocalHubIpcMessages['hub/discoverHosts']['params'],
            );
          case 'hub/getTurboStepUpStatus':
            return service.getTurboStepUpStatus(
              params as LocalHubIpcMessages['hub/getTurboStepUpStatus']['params'],
            );
          case 'hub/login':
            return service.login(params as LocalHubIpcMessages['hub/login']['params']);
          case 'hub/logout':
            return service.logout(params as LocalHubIpcMessages['hub/logout']['params']);
          case 'hub/enrollHost':
            return service.enrollHost(params as LocalHubIpcMessages['hub/enrollHost']['params']);
          case 'hub/pairDiscoveredHost':
            return service.pairDiscoveredHost(
              params as LocalHubIpcMessages['hub/pairDiscoveredHost']['params'],
            );
          case 'hub/promotePeer':
            return service.promotePeer({
              ...(params as LocalHubIpcMessages['hub/promotePeer']['params']),
              actor: verifiedSessionActor(ctx.clientKind),
            });
          case 'hub/revokePeer':
            return service.revokePeer(params as LocalHubIpcMessages['hub/revokePeer']['params']);
          case 'hub/updateAllowedIdentities':
            return service.updateAllowedIdentities(
              params as LocalHubIpcMessages['hub/updateAllowedIdentities']['params'],
            );
          case 'hub/setTransportOrder':
            return service.setTransportOrder(
              params as LocalHubIpcMessages['hub/setTransportOrder']['params'],
            );
          case 'hub/getSwarmWorkstreams':
            return service.getSwarmWorkstreams(
              params as LocalHubIpcMessages['hub/getSwarmWorkstreams']['params'],
            );
          case 'hub/getSessionStream':
            return service.getSessionStream(
              params as LocalHubIpcMessages['hub/getSessionStream']['params'],
            );
          case 'hub/watchSwarmBoard':
            return service.watchSwarmBoard(
              params as LocalHubIpcMessages['hub/watchSwarmBoard']['params'],
            );
          case 'hub/getHealthAlerts':
            return service.getHealthAlerts(
              params as LocalHubIpcMessages['hub/getHealthAlerts']['params'],
            );
          case 'hub/pushEphemeralBranch':
            return service.pushEphemeralBranch(
              params as LocalHubIpcMessages['hub/pushEphemeralBranch']['params'],
            );
          case 'hub/listHostDrivers':
            return service.listHostDrivers(
              params as LocalHubIpcMessages['hub/listHostDrivers']['params'],
            );
          case 'hub/getAgentCard':
            return service.getAgentCard(
              params as LocalHubIpcMessages['hub/getAgentCard']['params'],
            );
          case 'hub/getSetupStatus':
            return service.getSetupStatus(
              params as LocalHubIpcMessages['hub/getSetupStatus']['params'],
            );
          case 'hub/planSetup':
            return service.planSetup(params as LocalHubIpcMessages['hub/planSetup']['params']);
          case 'hub/applySetup':
            return service.applySetup(params as LocalHubIpcMessages['hub/applySetup']['params']);
          case 'hub/getSetupJob':
            return service.getSetupJob(params as LocalHubIpcMessages['hub/getSetupJob']['params']);
          case 'hub/getUpdateStatus':
            return service.getUpdateStatus(
              params as LocalHubIpcMessages['hub/getUpdateStatus']['params'],
            );
          case 'hub/checkUpdates':
            return service.checkUpdates(
              params as LocalHubIpcMessages['hub/checkUpdates']['params'],
            );
          case 'hub/applyUpdate':
            return service.applyUpdate(
              params as LocalHubIpcMessages['hub/applyUpdate']['params'],
            );
          case 'hub/rollbackUpdate':
            return service.rollbackUpdate(
              params as LocalHubIpcMessages['hub/rollbackUpdate']['params'],
            );
          case 'hub/setUpdateConfig':
            return service.setUpdateConfig(
              params as LocalHubIpcMessages['hub/setUpdateConfig']['params'],
            );
          case 'hub/getHostUpdateStatus':
            return service.getHostUpdateStatus(
              params as LocalHubIpcMessages['hub/getHostUpdateStatus']['params'],
            );
          case 'hub/setHostUpdateConfig':
            return service.setHostUpdateConfig({
              ...(params as unknown as LocalHubIpcMessages['hub/setHostUpdateConfig']['params']),
              actor: verifiedSessionActor(ctx.clientKind),
            });
          case 'hub/applyHostUpdate':
            return service.applyHostUpdate({
              ...(params as unknown as LocalHubIpcMessages['hub/applyHostUpdate']['params']),
              actor: verifiedSessionActor(ctx.clientKind),
            });
          case 'hub/subscribeEvents': {
            if (!eventSubscriptions.has(ctx.socketId) && eventSubscriptions.size >= MAX_IPC_EVENT_SUBSCRIPTIONS) {
              throw new Error('Too many active IPC event subscriptions.');
            }
            const latestEventId = service.getLatestEventSeq();
            const rawSince = params['sinceEventId'];
            const hasSince =
              typeof rawSince === 'number' && Number.isFinite(rawSince) && rawSince >= 0;
            const sinceEventId = hasSince ? Math.floor(rawSince) : latestEventId;
            const replay = hasSince ? service.getHubEventsSince(sinceEventId) : [];
            let lastSentSeq = sinceEventId;
            for (const entry of replay) {
              if (entry.seq <= lastSentSeq) continue;
              ctx.pushNotification('ipc/event', { event: entry.event });
              lastSentSeq = entry.seq;
            }
            eventSubscriptions.set(ctx.socketId, {
              pushNotification: ctx.pushNotification,
              minSeq: Math.max(sinceEventId, lastSentSeq, latestEventId),
            });
            return { subscribed: true, latestEventId };
          }
          case 'hub/unsubscribeEvents': {
            const existed = eventSubscriptions.delete(ctx.socketId);
            return { unsubscribed: existed };
          }
          case 'hub/getHubConfig':
            return service.getHubConfig(
              params as LocalHubIpcMessages['hub/getHubConfig']['params'],
            );
          case 'hub/updateHubConfig':
            return service.updateHubConfig({
              ...(params as LocalHubIpcMessages['hub/updateHubConfig']['params']),
              actor: verifiedSessionActor(ctx.clientKind),
            });
          case 'hub/updateKnownHost':
            return service.updateKnownHost({
              ...(params as LocalHubIpcMessages['hub/updateKnownHost']['params']),
              actor: verifiedSessionActor(ctx.clientKind),
            });
          case 'hub/getHostConfig':
            return service.getHostConfig(
              params as LocalHubIpcMessages['hub/getHostConfig']['params'],
            );
          case 'hub/updateHostPolicy':
            return service.updateHostPolicy({
              ...(params as LocalHubIpcMessages['hub/updateHostPolicy']['params']),
              actor: verifiedSessionActor(ctx.clientKind),
            });
          case 'hub/updateHostDaemonConfig':
            return service.updateHostDaemonConfig({
              ...(params as LocalHubIpcMessages['hub/updateHostDaemonConfig']['params']),
              actor: verifiedSessionActor(ctx.clientKind),
            });
          case 'hub/reloadOrRestartHost':
            return service.reloadOrRestartHost({
              ...(params as LocalHubIpcMessages['hub/reloadOrRestartHost']['params']),
              actor: verifiedSessionActor(ctx.clientKind),
            });
          case 'hub/getHostDiagnostics':
            return service.getHostDiagnostics(
              params as LocalHubIpcMessages['hub/getHostDiagnostics']['params'],
            );
          case 'hub/getHostDaemonLogs':
            return service.getHostDaemonLogs(
              params as LocalHubIpcMessages['hub/getHostDaemonLogs']['params'],
            );
          case 'hub/updateSessionControl':
            return service.updateSessionControl({
              ...(params as LocalHubIpcMessages['hub/updateSessionControl']['params']),
              actor: verifiedSessionActor(ctx.clientKind),
            });
          case 'hub/getSessionQueue':
            return service.getSessionQueue(
              params as LocalHubIpcMessages['hub/getSessionQueue']['params'],
            );
          case 'hub/cancelQueuedTurn':
            return service.cancelQueuedTurn({
              ...(params as LocalHubIpcMessages['hub/cancelQueuedTurn']['params']),
              actor: verifiedSessionActor(ctx.clientKind),
            });
          case 'hub/getSessionHistory':
            return service.getSessionHistory(
              params as LocalHubIpcMessages['hub/getSessionHistory']['params'],
            );
          case 'hub/runFleetUpgrade':
            return service.runFleetUpgrade({
              ...(params as LocalHubIpcMessages['hub/runFleetUpgrade']['params']),
              actor: verifiedSessionActor(ctx.clientKind),
            });
          case 'hub/getFleetUpgradeStatus':
            return service.getFleetUpgradeStatus(
              params as LocalHubIpcMessages['hub/getFleetUpgradeStatus']['params'],
            );
          case 'hub/discoverSwarms':
            return service.discoverSwarms(
              params as LocalHubIpcMessages['hub/discoverSwarms']['params'],
            );
          default:
            throw new Error(`Unknown Local Hub IPC method: ${method}`);
        }
      },
    });
  } catch (err) {
    unsubscribeHubEvents();
    eventSubscriptions.clear();
    throw err;
  }

  const descriptor: HubEndpointDescriptor = {
    schemaVersion: 1,
    pid: process.pid,
    startedAt: new Date().toISOString(),
    pipeOrSocket: endpointPath,
    bootToken,
    agentBootToken,
    version: service.hubVersion,
    hostId: service.identity.hostId,
  };
  service.store.writeEndpointDescriptor(descriptor);

  return {
    descriptor,
    handle,
    async close() {
      unsubscribeHubEvents();
      eventSubscriptions.clear();
      await handle.close();
      const current = service.store.readEndpointDescriptor();
      if (current && current.pid === process.pid) {
        service.store.removeEndpointDescriptor();
      }
      await service.stop();
    },
  };
}
