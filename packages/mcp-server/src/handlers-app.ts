import { randomUUID } from 'node:crypto';
import { isAbsolute } from 'node:path';
import {
  buildHandoffConversationPrompt,
  createAg2Conversation,
  DEFAULT_TRANSPORT_ORDER,
  UiToolInputSchemas,
  type LocalHubIpcMessages,
  type McpToolSchemas,
  type TransportKind,
} from '@ag-remote/protocol';
import { makeToolError, type HubRpcClient, type McpToolCallResult } from './handlers-agent.js';

async function resolveSessionHostId(
  hub: HubRpcClient,
  sessionId: string,
  explicitHostId?: string,
): Promise<string> {
  const trimmed = explicitHostId?.trim();
  if (trimmed) return trimmed;
  const overview = await hub.request<LocalHubIpcMessages['hub/getOverview']['result']>(
    'hub/getOverview',
    { includeOffline: true },
  );
  const match = overview.sessions.find((s) => s.sessionId === sessionId);
  if (!match?.hostId) {
    throw new Error(`hostId is required and session ${sessionId} was not found in fleet overview.`);
  }
  return match.hostId;
}

export async function handleAppToolCall(
  name: string,
  rawArgs: unknown,
  hub: HubRpcClient,
): Promise<McpToolCallResult> {
  const obj = rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? rawArgs : {};

  try {
    switch (name) {
      case 'open_remote_fleet': {
        // Entrypoint launches call tools with `{}` — all args optional, compact <32 KiB payload
        const args = UiToolInputSchemas.open_remote_fleet.parse(obj);
        const overview = await hub.request<LocalHubIpcMessages['hub/getOverview']['result']>(
          'hub/getOverview',
          { includeOffline: true },
        );
        const initialTab = args.tab ?? (overview.pendingApprovals.length > 0 ? 'approvals' : 'fleet');
        const summary: McpToolSchemas['open_remote_fleet']['output'] = {
          hostCount: overview.hosts.length,
          activeSessionCount: overview.sessions.filter(
            (s) => s.lifecycle !== 'disposed' && s.lifecycle !== 'completed',
          ).length,
          pendingApprovalCount: overview.pendingApprovals.length,
          initialTab,
        };
        return {
          content: [
            {
              type: 'text',
              text: `Remote Fleet Hub: ${summary.hostCount} host(s), ${summary.activeSessionCount} active session(s), ${summary.pendingApprovalCount} pending approval(s).`,
            },
          ],
          structuredContent: {
            ...summary,
            focusHostId: args.hostId ?? null,
            focusSessionId: args.sessionId ?? null,
          },
        };
      }

      case 'app_get_fleet_state': {
        const args = UiToolInputSchemas.app_get_fleet_state.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/getOverview']['result']>(
          'hub/getOverview',
          args as Record<string, unknown>,
        );
        const alertCount = res.healthAlerts?.length ?? 0;
        return {
          content: [
            {
              type: 'text',
              text: `Loaded fleet state (${res.hosts.length} hosts, ${res.sessions.length} sessions, ${res.pendingApprovals.length} pending approvals${alertCount > 0 ? `, ${alertCount} health alert(s)` : ''}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_poll_events': {
        const args = UiToolInputSchemas.app_poll_events.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/pollEvents']['result']>(
          'hub/pollEvents',
          args as Record<string, unknown>,
        );
        return {
          content: [{ type: 'text', text: `Polled ${res.events.length} event(s).` }],
          structuredContent: res,
        };
      }

      case 'app_resolve_approval': {
        const args = UiToolInputSchemas.app_resolve_approval.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/resolveApproval']['result']>(
          'hub/resolveApproval',
          {
            ...args,
            actor: 'human_mcp_app',
          },
        );
        return {
          content: [
            {
              type: 'text',
              text: `Approval ${res.approvalId} resolved (${res.status}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_cancel_or_dispose': {
        const args = UiToolInputSchemas.app_cancel_or_dispose.parse(obj);
        if (args.action === 'cancel') {
          const res = await hub.request<LocalHubIpcMessages['hub/cancelTurn']['result']>(
            'hub/cancelTurn',
            { hostId: args.hostId, sessionId: args.sessionId },
          );
          return {
            content: [{ type: 'text', text: `Cancelled turn (${res.status}).` }],
            structuredContent: { ok: true, status: res.status },
          };
        }
        const res = await hub.request<LocalHubIpcMessages['hub/disposeSession']['result']>(
          'hub/disposeSession',
          {
            hostId: args.hostId,
            sessionId: args.sessionId,
            removeWorktree: args.removeWorktree ?? true,
          },
        );
        return {
          content: [{ type: 'text', text: `Disposed session (${res.status}).` }],
          structuredContent: { ok: true, status: res.status },
        };
      }

      case 'app_pair_host': {
        const args = UiToolInputSchemas.app_pair_host.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/pairHost']['result']>(
          'hub/pairHost',
          args as Record<string, unknown>,
        );
        return {
          content: [
            { type: 'text', text: `Paired host ${res.displayName} (${res.hostId}).` },
          ],
          structuredContent: res,
        };
      }

      case 'app_manage_lease': {
        const args = UiToolInputSchemas.app_manage_lease.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/manageLease']['result']>(
          'hub/manageLease',
          args as Record<string, unknown>,
        );
        const createdSummary = res.created
          ? ` (created=${res.created.leaseId}, expires=${res.created.expiresAt ?? 'permanent'})`
          : '';
        return {
          content: [
            {
              type: 'text',
              text: `Lease action "${args.action}" completed${createdSummary} (${res.leases.length} active lease(s)).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_read_audit_tail': {
        const args = UiToolInputSchemas.app_read_audit_tail.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/readAudit']['result']>(
          'hub/readAudit',
          args as Record<string, unknown>,
        );
        return {
          content: [{ type: 'text', text: `Loaded ${res.entries.length} audit record(s).` }],
          structuredContent: res,
        };
      }

      case 'app_auth_status': {
        const args = UiToolInputSchemas.app_auth_status.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/getAuthStatus']['result']>(
          'hub/getAuthStatus',
          args as Record<string, unknown>,
        );
        return {
          content: [
            {
              type: 'text',
              text: res.signedIn
                ? `Signed in as ${res.email ?? res.sub ?? 'verified account'} (provider=${res.identityProvider ?? 'google-oidc-broker'}).`
                : `Not signed in (provider=${res.identityProvider ?? 'pinned-key-only'}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_auth_action': {
        const args = UiToolInputSchemas.app_auth_action.parse(obj);
        if (args.action === 'logout') {
          const res = await hub.request<LocalHubIpcMessages['hub/logout']['result']>(
            'hub/logout',
            {},
          );
          return {
            content: [{ type: 'text', text: 'Signed out of AntiGravity Remote broker.' }],
            structuredContent: res,
          };
        }
        const res = await hub.request<LocalHubIpcMessages['hub/login']['result']>('hub/login', {
          action: args.action,
          ...(args.brokerUrl !== undefined ? { brokerUrl: args.brokerUrl } : {}),
          ...(args.flowKind !== undefined ? { flowKind: args.flowKind } : {}),
          ...(args.headless !== undefined ? { headless: args.headless } : {}),
          ...(args.sessionId !== undefined ? { sessionId: args.sessionId } : {}),
        });
        const label =
          res.status === 'signed_in'
            ? `Signed in as ${res.authStatus.email ?? res.authStatus.sub ?? 'verified account'}.`
            : res.userCode
              ? `Pending sign-in: enter code ${res.userCode} at ${res.verificationUrl ?? ''}.`
              : `Sign-in pending (${res.sessionId ?? ''}).`;
        return {
          content: [{ type: 'text', text: label }],
          structuredContent: res,
        };
      }

      case 'app_discover_hosts': {
        const args = UiToolInputSchemas.app_discover_hosts.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/discoverHosts']['result']>(
          'hub/discoverHosts',
          args as Record<string, unknown>,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Discovered ${res.hosts.length} host(s) (overlayAvailable=${String(res.overlayAvailable)}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_pair_discovered': {
        const args = UiToolInputSchemas.app_pair_discovered.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/pairDiscoveredHost']['result']>(
          'hub/pairDiscoveredHost',
          args as Record<string, unknown>,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Auto-enrolled host ${res.displayName} (${res.hostId}) at maxMode=${res.effectiveMaxMode} (turbo step-up required).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_promote_peer_turbo': {
        const args = UiToolInputSchemas.app_promote_peer_turbo.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/promotePeer']['result']>(
          'hub/promotePeer',
          {
            ...args,
            actor: 'human_mcp_app',
          },
        );
        const msg =
          res.status === 'challenge_issued'
            ? `SAS challenge issued for ${res.hostId}: ${res.sasFormatted ?? res.sasCodeDisplay ?? ''}.`
            : `Promoted peer ${res.peerHostId} on host ${res.hostId} to turbo.`;
        return {
          content: [{ type: 'text', text: msg }],
          structuredContent: res,
        };
      }

      case 'app_revoke_peer': {
        const args = UiToolInputSchemas.app_revoke_peer.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/revokePeer']['result']>(
          'hub/revokePeer',
          args as Record<string, unknown>,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Revoked peer ${res.hostId} (leasesPurged=${res.revokedLeaseCount}, brokerRevoked=${String(res.brokerRevoked)}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_update_host_policy_ui': {
        const args = UiToolInputSchemas.app_update_host_policy_ui.parse(obj);
        const warnings: string[] = [];
        let transportOrder: TransportKind[] | undefined;
        let allowedIdentities: string[] | undefined;

        if (args.transportOrder !== undefined) {
          if (!args.hostId) {
            throw new Error('hostId is required when updating transportOrder.');
          }
          const trRes = await hub.request<LocalHubIpcMessages['hub/setTransportOrder']['result']>(
            'hub/setTransportOrder',
            {
              hostId: args.hostId,
              transportOrder: args.transportOrder,
            },
          );
          transportOrder = trRes.transportOrder;
        }

        const hasIdentityMutation =
          args.allowedIdentities !== undefined ||
          args.addAllowedIdentity !== undefined ||
          args.removeAllowedIdentity !== undefined;
        const isHydrationOnly = args.transportOrder === undefined && !hasIdentityMutation;

        if (hasIdentityMutation || isHydrationOnly) {
          const idRes = await hub.request<
            LocalHubIpcMessages['hub/updateAllowedIdentities']['result']
          >('hub/updateAllowedIdentities', {
            ...(args.hostId !== undefined ? { hostId: args.hostId } : {}),
            ...(args.allowedIdentities !== undefined
              ? { allowedIdentities: args.allowedIdentities }
              : {}),
            ...(args.addAllowedIdentity !== undefined
              ? { addAllowedIdentity: args.addAllowedIdentity }
              : {}),
            ...(args.removeAllowedIdentity !== undefined
              ? { removeAllowedIdentity: args.removeAllowedIdentity }
              : {}),
          });
          allowedIdentities = idRes.allowedIdentities;
          if (idRes.warnings) warnings.push(...idRes.warnings);
        }

        if (isHydrationOnly && args.hostId) {
          try {
            const listRes = await hub.request<LocalHubIpcMessages['hub/listHosts']['result']>(
              'hub/listHosts',
              { includeOffline: true },
            );
            const existingOrder =
              listRes.transportSummaryByHostId?.[args.hostId]?.transportOrder ??
              listRes.transportStatus?.[args.hostId]?.transportOrder;
            transportOrder = existingOrder ? [...existingOrder] : [...DEFAULT_TRANSPORT_ORDER];
          } catch {
            transportOrder = [...DEFAULT_TRANSPORT_ORDER];
          }
        }

        const out: McpToolSchemas['app_update_host_policy_ui']['output'] = {
          ok: true,
          ...(args.hostId !== undefined ? { hostId: args.hostId } : {}),
          ...(transportOrder !== undefined ? { transportOrder } : {}),
          ...(allowedIdentities !== undefined ? { allowedIdentities } : {}),
          ...(warnings.length > 0 ? { warnings } : {}),
        };
        return {
          content: [
            {
              type: 'text',
              text: isHydrationOnly
                ? `Loaded host policy metadata for ${args.hostId ?? 'local host'}.`
                : `Updated host policy for ${args.hostId ?? 'local host'}.`,
            },
          ],
          structuredContent: out,
        };
      }

      case 'app_get_swarm_workstreams': {
        const args = UiToolInputSchemas.app_get_swarm_workstreams.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/getSwarmWorkstreams']['result']>(
          'hub/getSwarmWorkstreams',
          args as Record<string, unknown>,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Loaded ${res.swarms.length} swarm workstream(s).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_get_session_stream': {
        const args = UiToolInputSchemas.app_get_session_stream.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/getSessionStream']['result']>(
          'hub/getSessionStream',
          args as Record<string, unknown>,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Loaded ${res.entries.length} stream entr${res.entries.length === 1 ? 'y' : 'ies'} for session ${res.sessionId} (lastEventSeq=${res.lastEventSeq}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_get_setup_status': {
        const args = UiToolInputSchemas.app_get_setup_status.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/getSetupStatus']['result']>(
          'hub/getSetupStatus',
          args as Record<string, unknown>,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Setup readiness: ${res.overallStatus} (${res.cards.filter((c) => c.ready).length}/${res.cards.length} modes ready).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_plan_setup': {
        const args = UiToolInputSchemas.app_plan_setup.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/planSetup']['result']>(
          'hub/planSetup',
          args as Record<string, unknown>,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Setup plan ${res.planId}: ${res.pendingUserSteps} user step(s), ${res.pendingAdminSteps} admin step(s).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_apply_setup': {
        const args = UiToolInputSchemas.app_apply_setup.parse(obj);
        const planHash = args.planHash ?? args.confirmPlanHash ?? '';
        const res = await hub.request<LocalHubIpcMessages['hub/applySetup']['result']>(
          'hub/applySetup',
          {
            planHash,
            ...(args.includeAdminElevation !== undefined
              ? { includeAdminElevation: args.includeAdminElevation }
              : {}),
            ...(args.options !== undefined ? { options: args.options } : {}),
          },
          180_000,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Setup job ${res.jobId} finished with status "${res.status}".`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_get_setup_job': {
        const args = UiToolInputSchemas.app_get_setup_job.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/getSetupJob']['result']>(
          'hub/getSetupJob',
          args as Record<string, unknown>,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Setup job ${res.jobId}: ${res.status} (${res.steps.length} steps).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_get_update_status': {
        UiToolInputSchemas.app_get_update_status.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/getUpdateStatus']['result']>(
          'hub/getUpdateStatus',
          {},
        );
        return {
          content: [
            {
              type: 'text',
              text: res.updateAvailable
                ? `Update available: v${res.latestVersion} (current v${res.currentVersion}).`
                : `AntiGravity Remote v${res.currentVersion} (${res.state}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_check_updates': {
        const args = UiToolInputSchemas.app_check_updates.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/checkUpdates']['result']>(
          'hub/checkUpdates',
          args as Record<string, unknown>,
          30_000,
        );
        return {
          content: [
            {
              type: 'text',
              text: res.updateAvailable
                ? `New release found: v${res.latestVersion}.`
                : `Checked updates: v${res.currentVersion} (${res.state}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_apply_update': {
        const args = UiToolInputSchemas.app_apply_update.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/applyUpdate']['result']>(
          'hub/applyUpdate',
          args as Record<string, unknown>,
          120_000,
        );
        return {
          content: [{ type: 'text', text: res.message }],
          structuredContent: res,
        };
      }

      case 'app_rollback_update': {
        const args = UiToolInputSchemas.app_rollback_update.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/rollbackUpdate']['result']>(
          'hub/rollbackUpdate',
          args as Record<string, unknown>,
          60_000,
        );
        return {
          content: [{ type: 'text', text: res.message }],
          structuredContent: res,
        };
      }

      case 'app_update_config': {
        const args = UiToolInputSchemas.app_update_config.parse(obj);
        const { channel: _ignoredChannel, ...forwardArgs } = args;
        const res = await hub.request<LocalHubIpcMessages['hub/setUpdateConfig']['result']>(
          'hub/setUpdateConfig',
          forwardArgs as Record<string, unknown>,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Updated plugin auto-update config (autoCheck=${String(res.config.autoCheck)}, autoApply=${String(res.config.autoApply)}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_enroll_host': {
        const args = UiToolInputSchemas.app_enroll_host.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/enrollHost']['result']>(
          'hub/enrollHost',
          args as Record<string, unknown>,
          30_000,
        );
        return {
          content: [
            {
              type: 'text',
              text: res.registered
                ? `Enrolled local host ${res.hostId}.`
                : `Host enrollment returned registered=false for ${res.hostId}.`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_remove_host': {
        const args = UiToolInputSchemas.app_remove_host.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/removeHost']['result']>(
          'hub/removeHost',
          { hostId: args.hostId },
        );
        return {
          content: [
            {
              type: 'text',
              text: res.removed ? `Removed paired host ${res.hostId}.` : `Host ${res.hostId} not found.`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_list_host_drivers': {
        const args = UiToolInputSchemas.app_list_host_drivers.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/listHostDrivers']['result']>(
          'hub/listHostDrivers',
          args as Record<string, unknown>,
          20_000,
        );
        return {
          content: [{ type: 'text', text: `Loaded ${res.drivers.length} driver descriptor(s).` }],
          structuredContent: res,
        };
      }

      case 'app_get_hub_config': {
        UiToolInputSchemas.app_get_hub_config.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/getHubConfig']['result']>(
          'hub/getHubConfig',
          {},
        );
        return {
          content: [{ type: 'text', text: 'Loaded local hub config.' }],
          structuredContent: res,
        };
      }

      case 'app_update_hub_config': {
        const args = UiToolInputSchemas.app_update_hub_config.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/updateHubConfig']['result']>(
          'hub/updateHubConfig',
          { patch: args.patch, actor: 'human_mcp_app' },
        );
        return {
          content: [
            {
              type: 'text',
              text: `Updated local hub config (${res.updatedFields.join(', ') || 'no fields'}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_update_known_host': {
        const args = UiToolInputSchemas.app_update_known_host.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/updateKnownHost']['result']>(
          'hub/updateKnownHost',
          { hostId: args.hostId, patch: args.patch, actor: 'human_mcp_app' },
        );
        return {
          content: [
            {
              type: 'text',
              text: `Updated known-host config for ${res.host.hostId} (${res.updatedFields.join(', ') || 'no fields'}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_get_host_config': {
        const args = UiToolInputSchemas.app_get_host_config.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/getHostConfig']['result']>(
          'hub/getHostConfig',
          { hostId: args.hostId },
        );
        return {
          content: [{ type: 'text', text: `Loaded sovereign config for host ${args.hostId}.` }],
          structuredContent: res,
        };
      }

      case 'app_update_host_policy': {
        const args = UiToolInputSchemas.app_update_host_policy.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/updateHostPolicy']['result']>(
          'hub/updateHostPolicy',
          {
            hostId: args.hostId,
            patch: args.patch,
            actor: 'human_mcp_app',
            ...(args.confirmHostId !== undefined ? { confirmHostId: args.confirmHostId } : {}),
            ...(args.expectedConfigHash !== undefined
              ? { expectedConfigHash: args.expectedConfigHash }
              : {}),
          },
          20_000,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Updated policy for ${args.hostId}: ${res.diffSummary.join(', ') || 'applied'}.`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_update_host_daemon_config': {
        const args = UiToolInputSchemas.app_update_host_daemon_config.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/updateHostDaemonConfig']['result']>(
          'hub/updateHostDaemonConfig',
          {
            hostId: args.hostId,
            patch: args.patch,
            actor: 'human_mcp_app',
            ...(args.confirmHostId !== undefined ? { confirmHostId: args.confirmHostId } : {}),
            ...(args.expectedConfigHash !== undefined
              ? { expectedConfigHash: args.expectedConfigHash }
              : {}),
          },
          20_000,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Updated daemon config for ${args.hostId}: ${res.diffSummary.join(', ') || 'applied'}.`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_reload_or_restart_host': {
        const args = UiToolInputSchemas.app_reload_or_restart_host.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/reloadOrRestartHost']['result']>(
          'hub/reloadOrRestartHost',
          {
            hostId: args.hostId,
            action: args.action,
            confirmHostId: args.confirmHostId,
            actor: 'human_mcp_app',
          },
          30_000,
        );
        return {
          content: [
            {
              type: 'text',
              text: res.message ?? `Host ${args.hostId} ${args.action} completed.`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_get_host_diagnostics': {
        const args = UiToolInputSchemas.app_get_host_diagnostics.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/getHostDiagnostics']['result']>(
          'hub/getHostDiagnostics',
          { hostId: args.hostId },
          20_000,
        );
        return {
          content: [{ type: 'text', text: `Loaded diagnostics for ${args.hostId}.` }],
          structuredContent: res,
        };
      }

      case 'app_get_host_daemon_logs': {
        const args = UiToolInputSchemas.app_get_host_daemon_logs.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/getHostDaemonLogs']['result']>(
          'hub/getHostDaemonLogs',
          {
            hostId: args.hostId,
            ...(args.limit !== undefined ? { limit: args.limit } : {}),
          },
          20_000,
        );
        return {
          content: [
            { type: 'text', text: `Loaded ${res.entries.length} log entries for ${args.hostId}.` },
          ],
          structuredContent: res,
        };
      }

      case 'app_run_fleet_upgrade': {
        const args = UiToolInputSchemas.app_run_fleet_upgrade.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/runFleetUpgrade']['result']>(
          'hub/runFleetUpgrade',
          {
            ...args,
            actor: 'human_mcp_app',
          },
          60_000,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Fleet upgrade job ${res.jobId} (${res.status}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_get_fleet_upgrade_status': {
        const args = UiToolInputSchemas.app_get_fleet_upgrade_status.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/getFleetUpgradeStatus']['result']>(
          'hub/getFleetUpgradeStatus',
          args as Record<string, unknown>,
        );
        return {
          content: [
            {
              type: 'text',
              text: res.job
                ? `Fleet upgrade job ${res.job.jobId}: ${res.job.status}.`
                : 'No active fleet upgrade job.',
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_create_session': {
        const args = UiToolInputSchemas.app_create_session.parse(obj);
        const prompt =
          typeof args.prompt === 'string' && args.prompt.trim().length > 0
            ? args.prompt
            : 'Continue from forked parent session.';
        const res = await hub.request<LocalHubIpcMessages['hub/createSession']['result']>(
          'hub/createSession',
          {
            ...args,
            prompt,
            requestId: args.requestId ?? randomUUID(),
            actor: 'human_mcp_app',
          },
          60_000,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Started session ${res.sessionId} on ${res.hostId} (${res.effectiveMode}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_send_session_message': {
        const args = UiToolInputSchemas.app_send_session_message.parse(obj);
        let resolvedHostId = args.hostId;
        if (args.sessionId && !args.swarmBoard) {
          resolvedHostId = await resolveSessionHostId(hub, args.sessionId, args.hostId);
        }
        const res = await hub.request<LocalHubIpcMessages['hub/sendMessage']['result']>(
          'hub/sendMessage',
          {
            ...args,
            ...(resolvedHostId !== undefined ? { hostId: resolvedHostId } : {}),
            requestId: args.requestId ?? randomUUID(),
            actor: 'human_mcp_app',
          },
          60_000,
        );
        return {
          content: [
            {
              type: 'text',
              text: res.swarmId
                ? `Posted to swarm board ${res.swarmId} (seq=${res.boardSeq ?? '?'}).`
                : `Sent message (${res.status}, turn=${res.turnId}).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_update_session_control': {
        const args = UiToolInputSchemas.app_update_session_control.parse(obj);
        const hostId = await resolveSessionHostId(hub, args.sessionId, args.hostId);
        const res = await hub.request<LocalHubIpcMessages['hub/updateSessionControl']['result']>(
          'hub/updateSessionControl',
          {
            hostId,
            sessionId: args.sessionId,
            ...(args.model !== undefined ? { model: args.model } : {}),
            ...(args.mode !== undefined ? { mode: args.mode } : {}),
            actor: 'human_mcp_app',
          },
          20_000,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Updated session ${res.sessionId} controls.`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_get_session_queue': {
        const args = UiToolInputSchemas.app_get_session_queue.parse(obj);
        const hostId = await resolveSessionHostId(hub, args.sessionId, args.hostId);
        const res = await hub.request<LocalHubIpcMessages['hub/getSessionQueue']['result']>(
          'hub/getSessionQueue',
          { hostId, sessionId: args.sessionId },
        );
        return {
          content: [
            { type: 'text', text: `Session ${res.sessionId}: ${res.queue.length} queued turn(s).` },
          ],
          structuredContent: res,
        };
      }

      case 'app_cancel_queued_turn': {
        const args = UiToolInputSchemas.app_cancel_queued_turn.parse(obj);
        const hostId = await resolveSessionHostId(hub, args.sessionId, args.hostId);
        const res = await hub.request<LocalHubIpcMessages['hub/cancelQueuedTurn']['result']>(
          'hub/cancelQueuedTurn',
          {
            hostId,
            sessionId: args.sessionId,
            turnId: args.turnId,
            actor: 'human_mcp_app',
          },
        );
        return {
          content: [
            {
              type: 'text',
              text: res.cancelled
                ? `Cancelled queued turn ${res.turnId}.`
                : `Queued turn ${res.turnId} not cancelled.`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_get_session_history': {
        const args = UiToolInputSchemas.app_get_session_history.parse(obj);
        const hostId = await resolveSessionHostId(hub, args.sessionId, args.hostId);
        const res = await hub.request<LocalHubIpcMessages['hub/getSessionHistory']['result']>(
          'hub/getSessionHistory',
          {
            hostId,
            sessionId: args.sessionId,
            ...(args.beforeSeq !== undefined ? { beforeSeq: args.beforeSeq } : {}),
            ...(args.limit !== undefined ? { limit: args.limit } : {}),
            ...(args.types !== undefined ? { types: args.types } : {}),
          },
        );
        return {
          content: [
            { type: 'text', text: `Loaded ${res.events.length} historical session event(s).` },
          ],
          structuredContent: res,
        };
      }

      case 'app_export_patch': {
        const args = UiToolInputSchemas.app_export_patch.parse(obj);
        const hostId = await resolveSessionHostId(hub, args.sessionId, args.hostId);
        const res = await hub.request<LocalHubIpcMessages['hub/exportPatch']['result']>(
          'hub/exportPatch',
          {
            hostId,
            sessionId: args.sessionId,
            ...(args.baseRef !== undefined ? { baseRef: args.baseRef } : {}),
            ...(args.maxBytes !== undefined ? { maxBytes: args.maxBytes } : {}),
          },
          30_000,
        );
        return {
          content: [
            { type: 'text', text: `Exported patch (${res.changedFiles.length} file(s)).` },
          ],
          structuredContent: res,
        };
      }

      case 'app_push_ephemeral_branch': {
        const args = UiToolInputSchemas.app_push_ephemeral_branch.parse(obj);
        const hostId = await resolveSessionHostId(hub, args.sessionId, args.hostId);
        const res = await hub.request<LocalHubIpcMessages['hub/pushEphemeralBranch']['result']>(
          'hub/pushEphemeralBranch',
          {
            hostId,
            sessionId: args.sessionId,
            ...(args.remoteName !== undefined ? { remoteName: args.remoteName } : {}),
            ...(args.commitMessage !== undefined ? { commitMessage: args.commitMessage } : {}),
          },
          30_000,
        );
        return {
          content: [
            { type: 'text', text: `Pushed ephemeral branch ${res.branchName} (${res.commitSha}).` },
          ],
          structuredContent: res,
        };
      }

      case 'app_fetch_artifact': {
        const args = UiToolInputSchemas.app_fetch_artifact.parse(obj);
        if (isAbsolute(args.relativePath)) {
          return makeToolError('relativePath must be relative.');
        }
        const hostId = await resolveSessionHostId(hub, args.sessionId, args.hostId);
        const res = await hub.request<LocalHubIpcMessages['hub/fetchArtifact']['result']>(
          'hub/fetchArtifact',
          {
            hostId,
            sessionId: args.sessionId,
            relativePath: args.relativePath,
            ...(args.offset !== undefined ? { offset: args.offset } : {}),
            ...(args.length !== undefined ? { length: args.length } : {}),
          },
          30_000,
        );
        return {
          content: [{ type: 'text', text: `Fetched artifact ${args.relativePath} (${res.totalBytes} B).` }],
          structuredContent: res,
        };
      }

      case 'app_discover_swarms': {
        const args = UiToolInputSchemas.app_discover_swarms.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/discoverSwarms']['result']>(
          'hub/discoverSwarms',
          args as Record<string, unknown>,
          30_000,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Discovered ${res.discoveredCount} federated swarm(s) (${res.swarms.length} workstream(s)).`,
            },
          ],
          structuredContent: res,
        };
      }

      case 'app_get_agent_card': {
        const args = UiToolInputSchemas.app_get_agent_card.parse(obj);
        const res = await hub.request<LocalHubIpcMessages['hub/getAgentCard']['result']>(
          'hub/getAgentCard',
          args as Record<string, unknown>,
          20_000,
        );
        const bindingLabel = res.binding ? `, binding=${res.binding}` : '';
        const text = res.agentCard
          ? `Loaded AgentCard for ${res.hostId} (verified=${String(res.verified)}${bindingLabel}).`
          : `No AgentCard available for ${res.hostId}${res.verificationError ? `: ${res.verificationError}` : ''}.`;
        return {
          content: [{ type: 'text', text }],
          structuredContent: res,
        };
      }

      case 'app_handoff_to_chat': {
        const args = UiToolInputSchemas.app_handoff_to_chat.parse(obj);
        const prompt = buildHandoffConversationPrompt({
          title: args.title,
          summaryText: args.summaryText,
          hostId: args.hostId,
          sessionId: args.sessionId,
          swarmId: args.swarmId,
        });
        const created = await createAg2Conversation({
          lsAddress: process.env['ANTIGRAVITY_LS_ADDRESS'],
          csrfToken: process.env['ANTIGRAVITY_CSRF_TOKEN'],
          projectId: process.env['ANTIGRAVITY_PROJECT_ID'],
          title: args.title,
          tags: args.tags ?? ['antigravity-remote', 'handoff'],
          promptText: prompt,
        });
        const out: McpToolSchemas['app_handoff_to_chat']['output'] = {
          ok: created.ok,
          ...(created.conversationId !== undefined ? { conversationId: created.conversationId } : {}),
          fallbackToHostSendMessage: !created.ok,
          title: created.title,
          prompt,
        };
        return {
          content: [
            {
              type: 'text',
              text: out.ok
                ? `Created chat conversation "${out.title}" (${out.conversationId}).`
                : `Direct ConversationService unavailable; prepared host-chat handoff for "${out.title}".`,
            },
          ],
          structuredContent: out,
        };
      }

      default:
        return makeToolError(`Unknown UI tool: ${name}`);
    }
  } catch (err) {
    return makeToolError(err instanceof Error ? err.message : String(err));
  }
}
