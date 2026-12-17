import type {
  ApprovalRequest,
  AuthHealthWarning,
  CapabilityLease,
  DiscoveredHostSummary,
  HostCard,
  HostDriversListResult,
  HostIdentityAndTransportSummary,
  HostTransportStatus,
  RedactedAuthStatus,
  RemoteSessionState,
  RemoteSessionSummary,
  SetupJob,
  SetupPlan,
  SetupStatusSnapshot,
  SwarmWorkstreamSnapshot,
  TransportKind,
  UpdateStatusSnapshot,
} from '@ag-remote/protocol';
import { formatRemainingDuration } from './duration.js';
import type { FleetUpgradeReport } from './fleet-upgrade.js';

function formatTransportBadge(kind: TransportKind): string {
  switch (kind) {
    case 'overlay-https':
      return 'Overlay';
    case 'relay-wss-e2ee':
      return 'E2EE Relay';
    case 'https-mtls':
      return 'LAN mTLS';
  }
}

export function formatHealthAlerts(alerts?: readonly AuthHealthWarning[]): string {
  if (!alerts || alerts.length === 0) return '';
  const lines = ['Health Alerts:'];
  for (const alert of alerts) {
    const level = alert.severity === 'error' ? 'ERROR' : 'WARN';
    const hostTag =
      alert.hostId && !alert.message.includes(alert.hostId) ? `[${alert.hostId}] ` : '';
    let text = alert.message.trim();
    if (
      (alert.kind === 'attestation_expiring' || alert.kind === 'attestation_expired') &&
      !text.toLowerCase().includes('antigravity-remote login')
    ) {
      text = `${text} — run 'antigravity-remote login' to renew`;
    }
    lines.push(`  ${level}: ${hostTag}${text}`);
  }
  return lines.join('\n');
}

export function formatHostsTable(
  hosts: readonly HostCard[],
  transportStatus?: Readonly<Record<string, HostTransportStatus>>,
  transportSummaryByHostId?: Readonly<Record<string, HostIdentityAndTransportSummary>>,
  healthAlerts?: readonly AuthHealthWarning[],
): string {
  const alertsBlock = formatHealthAlerts(healthAlerts);
  if (hosts.length === 0) {
    return alertsBlock ? `No paired hosts.\n\n${alertsBlock}` : 'No paired hosts.';
  }
  const lines = [
    'HOST ID           NAME                 PLATFORM      LOAD   MODE                  TRANSPORT               IDENTITY                  WORKSPACES',
    '----------------  -------------------  ------------  -----  --------------------  ----------------------  ------------------------  --------------------',
  ];
  for (const h of hosts) {
    const id = h.hostId.padEnd(16);
    const name = h.displayName.slice(0, 19).padEnd(19);
    const plat = `${h.resources.platform}/${h.resources.arch}`.padEnd(12);
    const load = `${h.activeSessions}+${h.pendingCreations}`.padEnd(5);
    const summary = transportSummaryByHostId?.[h.hostId];
    const modeRaw = h.unrestrictedTurbo
      ? `${h.maxAllowedMode} (UNRESTRICTED)`
      : summary?.stepUpRequiredForTurbo
        ? `${summary.autoEnrolledMode ?? h.maxAllowedMode} (step-up)`
        : h.maxAllowedMode;
    const mode = modeRaw.slice(0, 20).padEnd(20);
    const ts = transportStatus?.[h.hostId];
    const availCount =
      summary?.availableTransports.length ??
      ts?.availableKinds?.length ??
      h.transports.length;
    const baseTr = ts
      ? `${ts.activeKind}${ts.fallbackKinds.length > 0 ? `+${ts.fallbackKinds.join(',')}` : ''}`
      : h.transports.map((t) => t.kind).join(',') || '-';
    const trSuffix = ts?.relayQuotaExhausted || summary?.relayQuotaExhausted
      ? ' [quota]'
      : availCount > 1 && !baseTr.includes('+')
        ? ` (${availCount})`
        : '';
    const tr = `${baseTr}${trSuffix}`.slice(0, 22).padEnd(22);

    const identRaw = summary
      ? summary.ownerEmail
        ? `${summary.ownerEmail}`
        : summary.ownerHd
          ? `hd:${summary.ownerHd}`
          : summary.identityProvider
      : h.ownerEmail ?? 'pinned-key-only';
    const ident = identRaw.slice(0, 24).padEnd(24);

    const wsNames = h.workspaces.map((w) => w.id);
    if (h.allowArbitraryCwd || h.unrestrictedTurbo) {
      wsNames.push('*(any-cwd)');
    }
    const ws = wsNames.join(', ') || '-';
    lines.push(`${id}  ${name}  ${plat}  ${load}  ${mode}  ${tr}  ${ident}  ${ws}`);
  }
  return alertsBlock ? `${lines.join('\n')}\n\n${alertsBlock}` : lines.join('\n');
}

export function formatDriversTable(
  result: HostDriversListResult & { readonly hostId?: string | undefined },
): string {
  const headerLines: string[] = [];
  if (result.hostId) {
    headerLines.push(`Host:            ${result.hostId}`);
  }
  headerLines.push(`Default Driver:  ${result.defaultDriver}`);
  headerLines.push(
    `Allowed Drivers: ${result.allowedDrivers.length > 0 ? result.allowedDrivers.join(', ') : '(none)'}`,
  );
  if (result.drivers.length === 0) {
    return `${headerLines.join('\n')}\n\nNo drivers reported.`;
  }

  const rows = result.drivers.map((d) => {
    const status = d.available ? 'available' : 'unavailable';
    const version = d.version || '-';
    const capabilities = d.capabilities.length > 0 ? d.capabilities.join(', ') : '-';
    const profiles =
      d.profiles && d.profiles.length > 0
        ? d.profiles
            .map((p) => (p.backend ? `${p.id} (${p.backend})` : p.id))
            .join(', ')
        : '-';
    const details = d.details?.trim() || '-';
    return { kind: d.kind, status, version, capabilities, profiles, details };
  });

  const wKind = Math.max('DRIVER'.length, ...rows.map((r) => r.kind.length));
  const wStatus = Math.max('STATUS'.length, ...rows.map((r) => r.status.length));
  const wVer = Math.max('VERSION'.length, ...rows.map((r) => r.version.length));
  const wCaps = Math.max('CAPABILITIES'.length, ...rows.map((r) => r.capabilities.length));
  const wProfiles = Math.max('PROFILES'.length, ...rows.map((r) => r.profiles.length));

  const tableLines = [
    `${'DRIVER'.padEnd(wKind)}  ${'STATUS'.padEnd(wStatus)}  ${'VERSION'.padEnd(wVer)}  ${'CAPABILITIES'.padEnd(wCaps)}  ${'PROFILES'.padEnd(wProfiles)}  DETAILS`,
    `${'-'.repeat(wKind)}  ${'-'.repeat(wStatus)}  ${'-'.repeat(wVer)}  ${'-'.repeat(wCaps)}  ${'-'.repeat(wProfiles)}  ${'-'.repeat(24)}`,
  ];
  for (const r of rows) {
    tableLines.push(
      `${r.kind.padEnd(wKind)}  ${r.status.padEnd(wStatus)}  ${r.version.padEnd(wVer)}  ${r.capabilities.padEnd(wCaps)}  ${r.profiles.padEnd(wProfiles)}  ${r.details}`,
    );
  }

  return `${headerLines.join('\n')}\n\n${tableLines.join('\n')}`;
}

export function formatDiscoveredHostsTable(hosts: readonly DiscoveredHostSummary[]): string {
  if (hosts.length === 0) return 'No discovered hosts found.';
  const lines = [
    'HOST ID           NAME                 OWNER                     TRANSPORTS                    STATUS                        TURBO',
    '----------------  -------------------  ------------------------  ----------------------------  ----------------------------  ----------------',
  ];
  for (const h of hosts) {
    const id = h.hostId.padEnd(16);
    const name = h.displayName.slice(0, 19).padEnd(19);
    const owner = (h.ownerEmail ?? (h.ownerHd ? `hd:${h.ownerHd}` : h.identityProvider))
      .slice(0, 24)
      .padEnd(24);
    const transports = h.availableTransports
      .map(formatTransportBadge)
      .join(', ')
      .slice(0, 28)
      .padEnd(28);
    const statusRaw =
      h.enrollmentStatus === 'trusted_turbo'
        ? 'trusted: turbo'
        : h.enrollmentStatus === 'auto_enrolled'
          ? `auto-enrolled: ${h.autoEnrollMaxMode}`
          : `discovered (max: ${h.autoEnrollMaxMode})`;
    const status = statusRaw.slice(0, 28).padEnd(28);
    const turbo = h.stepUpRequiredForTurbo ? 'step-up required' : 'verified';
    lines.push(`${id}  ${name}  ${owner}  ${transports}  ${status}  ${turbo}`);
  }
  return lines.join('\n');
}

export function formatWhoami(
  status: RedactedAuthStatus,
  healthAlerts?: readonly AuthHealthWarning[],
): string {
  const lines = [
    `Local Host ID:     ${status.hostId}`,
    `Signed In:         ${status.signedIn ? 'yes' : 'no'}`,
    `Identity Provider: ${status.identityProvider ?? 'pinned-key-only'}`,
  ];
  if (status.signedIn) {
    if (status.email) lines.push(`Google Email:      ${status.email}`);
    if (status.sub) lines.push(`Google Subject:    ${status.sub}`);
    if (status.hd) lines.push(`Workspace Domain:  ${status.hd}`);
    if (status.brokerUrl) lines.push(`Broker URL:        ${status.brokerUrl}`);
    if (status.expiresAt) {
      lines.push(
        `Attestation Exp:   ${status.expiresAt} (${formatRemainingDuration(status.expiresAt)})`,
      );
    }
  } else if (status.brokerUrl) {
    lines.push(`Default Broker:    ${status.brokerUrl}`);
  }
  if (status.overlayAvailable !== undefined) {
    lines.push(`Overlay Active:    ${status.overlayAvailable ? 'yes' : 'no'}`);
    if (status.overlayIdentity) lines.push(`Overlay Identity:  ${status.overlayIdentity}`);
    if (status.overlayNodeStableId) lines.push(`Overlay Node ID:   ${status.overlayNodeStableId}`);
  }
  const alertsBlock = formatHealthAlerts(healthAlerts);
  return alertsBlock ? `${lines.join('\n')}\n\n${alertsBlock}` : lines.join('\n');
}

export function formatSessionsTable(
  sessions: readonly (RemoteSessionState | RemoteSessionSummary)[],
): string {
  if (sessions.length === 0) return 'No remote sessions.';
  const lines = [
    'SESSION ID        HOST ID           LIFECYCLE    MODE          APPROVALS  SCOPE                   WORKSPACE',
    '----------------  ----------------  -----------  ------------  ---------  ----------------------  ----------------',
  ];
  for (const s of sessions) {
    const sid = s.sessionId.slice(0, 16).padEnd(16);
    const hid = s.hostId.slice(0, 16).padEnd(16);
    const lc = s.lifecycle.padEnd(11);
    const mode = s.effectiveMode.padEnd(12);
    const pendingCount =
      'inputNeeded' in s
        ? s.inputNeeded.filter((a) => a.status === 'pending').length
        : s.pendingApprovals;
    const apr = String(pendingCount).padEnd(9);
    const scopeBase = s.ownerScope ?? '-';
    const scope = `${scopeBase}${s.persistedHistory ? ' [history]' : ''}`.slice(0, 22).padEnd(22);
    const ws = s.workspaceId ?? '-';
    lines.push(`${sid}  ${hid}  ${lc}  ${mode}  ${apr}  ${scope}  ${ws}`);
  }
  return lines.join('\n');
}

export function formatSwarmsTable(swarms: readonly SwarmWorkstreamSnapshot[]): string {
  if (swarms.length === 0) return 'No federated or local swarms discovered.';
  const lines = [
    'SWARM ID                  TITLE                       SOURCE       HOSTS  WORKERS  UPDATED AT',
    '------------------------  --------------------------  -----------  -----  -------  ------------------------',
  ];
  for (const sw of swarms) {
    const id = sw.swarmId.slice(0, 24).padEnd(24);
    const title = (sw.title || '-').slice(0, 26).padEnd(26);
    const source = sw.source.slice(0, 11).padEnd(11);
    const hosts = String(sw.hostCount).padEnd(5);
    const activeCount = sw.workers.filter(
      (w) => w.status === 'working' || w.status === 'needs_input',
    ).length;
    const workers = `${activeCount}/${sw.workers.length}`.padEnd(7);
    const updated = sw.updatedAt.slice(0, 24);
    lines.push(`${id}  ${title}  ${source}  ${hosts}  ${workers}  ${updated}`);
  }
  return lines.join('\n');
}

export function formatApprovalsTable(approvals: readonly ApprovalRequest[]): string {
  if (approvals.length === 0) return 'No pending approvals.';
  const lines = [
    'APPROVAL ID       HOST ID           SESSION ID        REASON                   TOOL SUMMARY',
    '----------------  ----------------  ----------------  -----------------------  ----------------------------',
  ];
  for (const a of approvals) {
    const aid = a.approvalId.slice(0, 16).padEnd(16);
    const hid = a.hostId.slice(0, 16).padEnd(16);
    const sid = a.sessionId.slice(0, 16).padEnd(16);
    const reason = a.reasonForEscalation.slice(0, 23).padEnd(23);
    lines.push(`${aid}  ${hid}  ${sid}  ${reason}  ${a.toolSummary}`);
  }
  return lines.join('\n');
}

function formatLeaseCaps(lease: CapabilityLease): string {
  if (
    lease.maxDepth === 0 &&
    lease.maxMessagesPerHour === 0 &&
    lease.maxArtifactBytes === 0
  ) {
    return 'unlimited';
  }
  const depth = lease.maxDepth === 0 ? 'unlimited' : String(lease.maxDepth);
  const rate = lease.maxMessagesPerHour === 0 ? 'unlimited' : `${lease.maxMessagesPerHour}/h`;
  const bytes =
    lease.maxArtifactBytes === 0
      ? 'unlimited'
      : `${Math.round(lease.maxArtifactBytes / 1024)}KiB`;
  return `d:${depth} r:${rate} b:${bytes}`;
}

export function formatLeasesTable(
  leases: readonly CapabilityLease[],
  nowMs: number = Date.now(),
): string {
  if (leases.length === 0) return 'No active leases.';
  const lines = [
    'LEASE ID          HOST ID           MAX MODE      HUMAN  EXPIRES                   CAPS                  WORKSPACES',
    '----------------  ----------------  ------------  -----  ------------------------  --------------------  ----------------',
  ];
  for (const l of leases) {
    const lid = l.leaseId.slice(0, 16).padEnd(16);
    const hid = l.subjectHostId.slice(0, 16).padEnd(16);
    const mode = l.maxMode.padEnd(12);
    const human = (l.humanAuthorized ? 'yes' : 'no').padEnd(5);
    const exp = formatRemainingDuration(l.expiresAt, nowMs).slice(0, 24).padEnd(24);
    const caps = formatLeaseCaps(l).slice(0, 20).padEnd(20);
    const ws = l.allowedWorkspaces.join(', ') || '*';
    lines.push(`${lid}  ${hid}  ${mode}  ${human}  ${exp}  ${caps}  ${ws}`);
  }
  return lines.join('\n');
}

export function formatFleetUpgradeReport(report: FleetUpgradeReport): string {
  const statusTag = report.dryRun
    ? 'DRY RUN (no changes applied)'
    : report.ok
      ? 'COMPLETED'
      : report.aborted
        ? 'ABORTED'
        : 'FAILED';

  const lines: string[] = [
    `Fleet Rolling Upgrade: ${statusTag}`,
    `Job ID:   ${report.jobId}`,
    `Source:   GitHub Releases (via Local Hub RPC)`,
  ];
  if (report.targetVersion) {
    lines.push(`Version:  ${report.targetVersion}`);
  }
  if (report.results.length === 0) {
    lines.push('', 'No eligible upgrade targets matched.');
  } else {
    lines.push(
      '',
      '#   ROLE    HOST ID           NAME                 PLATFORM  STATUS           SHA-256  PROBE    ROLLBACK          DETAIL',
      '--  ------  ----------------  -------------------  --------  ---------------  -------  -------  ----------------  ------------------------------',
    );

    for (const r of report.results) {
      const idx = String(r.orderIndex + 1).padEnd(2);
      const role = r.role.toUpperCase().padEnd(6);
      const hid = r.hostId.slice(0, 16).padEnd(16);
      const name = r.displayName.slice(0, 19).padEnd(19);
      const plat = r.platform.padEnd(8);
      const st = r.status.padEnd(15);
      const sha = (
        r.sha256Verified === undefined || r.status === 'skipped' || r.status === 'planned'
          ? '-'
          : r.sha256Verified
            ? 'ok'
            : 'FAIL'
      ).padEnd(7);
      const probe = (
        r.probeHealthy === undefined ? '-' : r.probeHealthy ? 'ok' : 'FAIL'
      ).padEnd(7);
      const rb = (
        !r.rollbackAttempted
          ? '-'
          : r.rollbackSucceeded
            ? 'restored .prev'
            : 'ROLLBACK FAILED'
      ).padEnd(16);
      const detail = r.error ?? r.detail ?? '-';
      lines.push(`${idx}  ${role}  ${hid}  ${name}  ${plat}  ${st}  ${sha}  ${probe}  ${rb}  ${detail}`);
    }
  }

  if (report.error) {
    lines.push('', `Error: ${report.error}`);
  }
  if (report.aborted) {
    lines.push(
      '',
      `ABORTED rollout at host ${report.abortedAtHostId ?? 'unknown'}; remaining hosts were not modified.`,
    );
  }
  return lines.join('\n');
}

export function formatSetupStatusReport(snapshot: SetupStatusSnapshot): string {
  const lines: string[] = [
    `AntiGravity Remote Doctor — ${snapshot.hostname} (${snapshot.platform}/${snapshot.arch})`,
    `Host ID:    ${snapshot.hostId}`,
    `Config Dir: ${snapshot.configDir}`,
    `Elevated:   ${snapshot.isElevated ? 'yes' : 'no'}`,
    `Overall:    ${snapshot.overallStatus.toUpperCase()}`,
    '',
  ];

  for (const card of snapshot.cards) {
    const icon = card.ready ? '[OK]' : card.status === 'missing_deps' ? '[MISSING]' : '[SETUP]';
    lines.push(`${icon} ${card.title} (${card.mode}) — ${card.summary}`);
    for (const chk of card.checks) {
      const tag = chk.status === 'pass' ? '  PASS' : chk.status === 'warn' ? '  WARN' : '  FAIL';
      const adm = chk.requiresAdmin ? ' [admin]' : '';
      lines.push(`${tag} ${chk.label}${adm}: ${chk.detail}`);
    }
    lines.push('');
  }
  return lines.join('\n').trimEnd();
}

export function formatSetupPlanReport(plan: SetupPlan): string {
  const lines: string[] = [
    `Setup Plan (${plan.planId}) — modes: ${plan.modes.join(', ')}`,
    `Plan Hash:   ${plan.planHash}`,
    `Expires At:  ${plan.expiresAt}`,
    `Pending:     ${plan.pendingUserSteps} user step(s), ${plan.pendingAdminSteps} admin step(s)`,
    '',
  ];
  for (const step of plan.steps) {
    const state = step.alreadySatisfied ? 'SKIP (ok)' : step.scope === 'admin' ? 'ADMIN' : 'USER ';
    lines.push(`  [${state}] (${step.mode}) ${step.title}`);
    lines.push(`          ${step.description}`);
    if (step.commandPreview && !step.alreadySatisfied) {
      lines.push(`          cmd: ${step.commandPreview.split('\n')[0]}`);
    }
  }
  if (plan.warnings.length > 0) {
    lines.push('', 'Warnings:');
    for (const w of plan.warnings) lines.push(`  - ${w}`);
  }
  if (plan.adminScript) {
    lines.push(
      '',
      `Admin Script (${plan.adminScriptShell ?? 'pwsh'}):`,
      '----------------------------------------',
      plan.adminScript,
      '----------------------------------------',
    );
  }
  return lines.join('\n');
}

export function formatSetupJobReport(job: SetupJob): string {
  const lines: string[] = [
    `Setup Job ${job.jobId} — status: ${job.status.toUpperCase()}`,
    `Modes: ${job.modes.join(', ')}`,
    '',
  ];
  for (const step of job.steps) {
    const detail = step.error ?? step.message ?? '';
    lines.push(
      `  [${step.status.toUpperCase().padEnd(15)}] (${step.scope}) ${step.title}${detail ? ` — ${detail}` : ''}`,
    );
  }
  if (job.status === 'partial_needs_elevation' && job.adminScript) {
    lines.push(
      '',
      `Remaining admin steps require elevation (${job.adminScriptShell ?? 'pwsh'}):`,
      '----------------------------------------',
      job.adminScript,
      '----------------------------------------',
    );
  }
  if (job.requiresRestart) {
    lines.push('', 'Note: Restart local Host Daemon / reload plugin to apply configuration changes.');
  }
  return lines.join('\n');
}

export function formatUpdateStatusReport(status: UpdateStatusSnapshot): string {
  const intervalLabel =
    status.config.checkIntervalMinutes < 60
      ? `${status.config.checkIntervalMinutes}m`
      : status.config.checkIntervalMinutes % 60 === 0
        ? `${status.config.checkIntervalMinutes / 60}h`
        : `${status.config.checkIntervalMinutes}m`;
  const lines: string[] = [
    `AntiGravity Remote Updates (${status.repo})`,
    `Current Version:  v${status.currentVersion}`,
    `Latest Version:   ${status.latestVersion ? `v${status.latestVersion}` : 'unknown'}`,
    `Status:           ${status.state}${status.updateAvailable ? ' (update available!)' : ''}`,
    `Auto-Check:       ${status.config.autoCheck ? `enabled (every ${intervalLabel})` : 'disabled'}`,
    `Auto-Apply:       ${status.config.autoApply ? 'enabled' : 'disabled'}`,
    `Fleet Rollout:    ${status.config.autoRolloutFleet ? 'enabled' : 'disabled'}`,
    `GitHub Auth:      ${status.authSource}${status.config.hasCustomToken ? ' (custom PAT configured)' : ''}`,
    `Components:       plugin=${status.config.updatePlugin}, host=${status.config.updateHostDaemon}, cli=${status.config.updateCli}`,
    `Rollback:         ${status.rollbackAvailable ? `available (v${status.rollbackVersion})` : 'none'}`,
  ];
  if (status.lastCheckedAt) lines.push(`Last Checked:     ${status.lastCheckedAt}`);
  if (status.reloadRequired && status.reloadMessage) {
    lines.push(`Reload Required:  ${status.reloadMessage}`);
  }
  if (status.lastError) lines.push(`Last Error:       ${status.lastError}`);
  if (status.latestRelease?.htmlUrl) lines.push(`Release URL:      ${status.latestRelease.htmlUrl}`);
  return lines.join('\n');
}
