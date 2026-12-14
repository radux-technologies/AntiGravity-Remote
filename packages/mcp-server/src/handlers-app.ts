import {
  DEFAULT_TRANSPORT_ORDER,
  UiToolInputSchemas,
  type LocalHubIpcMessages,
  type McpToolSchemas,
  type TransportKind,
} from '@ag-remote/protocol';
import { makeToolError, type HubRpcClient, type McpToolCallResult } from './handlers-agent.js';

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
        const res = await hub.request<LocalHubIpcMessages['hub/setUpdateConfig']['result']>(
          'hub/setUpdateConfig',
          args as Record<string, unknown>,
        );
        return {
          content: [
            {
              type: 'text',
              text: `Updated plugin auto-update config (channel=${res.config.channel}, autoApply=${String(res.config.autoApply)}).`,
            },
          ],
          structuredContent: res,
        };
      }

      default:
        return makeToolError(`Unknown UI tool: ${name}`);
    }
  } catch (err) {
    return makeToolError(err instanceof Error ? err.message : String(err));
  }
}
