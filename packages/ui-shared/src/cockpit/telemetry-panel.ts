import type { HostCard, RemoteAdminStatus } from '@ag-remote/protocol';
import { formatBytes, formatTimestampShort } from '../components.js';
import type { FleetBoardRenderContext, FleetOverviewState } from '../types.js';
import { safeCopyText } from './ag2-bridge.js';
import type { CockpitApi } from './cockpit-api.js';
import { createSemanticTable, createStatusPill, domEl, openCockpitPopoverInspector } from './cockpit-dialogs.js';
import type { CockpitRuntimeStore } from './cockpit-store.js';

function formatUptimeSec(uptimeSec: number | undefined): string {
  if (typeof uptimeSec !== 'number' || !Number.isFinite(uptimeSec) || uptimeSec < 0) return '—';
  const hrs = Math.floor(uptimeSec / 3600);
  const mins = Math.floor((uptimeSec % 3600) / 60);
  const secs = Math.floor(uptimeSec % 60);
  if (hrs > 0) return `${hrs}h ${mins}m`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

export function renderRemoteAdminBadge(doc: Document, status: RemoteAdminStatus | undefined): HTMLElement {
  if (status === 'operational') {
    return createStatusPill(doc, 'ok', 'Remote Admin: Operational (Tier-1)');
  }
  if (status === 'full_escalation') {
    return createStatusPill(doc, 'warn', 'Remote Admin: Full Escalation');
  }
  return createStatusPill(doc, 'neutral', 'Remote Admin: Disabled (Local-Only Lock)');
}

function buildResourceMeter(
  doc: Document,
  label: string,
  usedPct: number,
  detail: string,
): HTMLElement {
  const wrap = domEl(doc, 'div', 'agr-stack-xs agr-cockpit-min0');
  const head = domEl(doc, 'div', 'agr-cockpit-between');
  head.appendChild(domEl(doc, 'span', 'agr-field-label', label));
  head.appendChild(domEl(doc, 'span', 'agr-muted mono tabular', detail));
  wrap.appendChild(head);

  const track = domEl(doc, 'div', 'agr-cockpit-bar-track');
  const pct = Math.max(0, Math.min(100, Math.round(usedPct)));
  const fill = domEl(doc, 'div', `agr-cockpit-bar-fill${pct >= 85 ? ' warn' : ''}`);
  fill.style.width = `${pct}%`;
  track.appendChild(fill);
  wrap.appendChild(track);
  return wrap;
}

export function getSelectableHosts(state: FleetOverviewState): HostCard[] {
  const list: HostCard[] = [...state.hosts];
  if (state.localHostCard && !list.some((h) => h.hostId === state.localHostCard!.hostId)) {
    list.push(state.localHostCard);
  }
  return list;
}

export function resolveTargetHostCard(
  state: FleetOverviewState,
  store: CockpitRuntimeStore,
): HostCard | undefined {
  const all = getSelectableHosts(state);
  const targetId = store.selectedAdminHostId ?? state.selectedHostId;
  if (targetId) {
    const found = all.find((h) => h.hostId === targetId);
    if (found) return found;
  }
  return all[0];
}

export function renderTelemetryInspectorCard(opts: {
  readonly doc: Document;
  readonly state: FleetOverviewState;
  readonly api: CockpitApi;
  readonly store: CockpitRuntimeStore;
  readonly ctx: FleetBoardRenderContext;
}): HTMLElement {
  const { doc, state, api, store, ctx } = opts;
  const selectableHosts = getSelectableHosts(state);
  const hostCard = resolveTargetHostCard(state, store);
  const diag = hostCard ? store.diagnosticsByHostId[hostCard.hostId] : undefined;
  const logs = hostCard ? store.logsByHostId[hostCard.hostId] : undefined;

  const card = domEl(doc, 'section', 'agr-cockpit-card');
  card.setAttribute('data-cockpit-telemetry', 'true');

  const head = domEl(doc, 'div', 'agr-cockpit-between');
  const titleRow = domEl(doc, 'div', 'agr-cockpit-flex');
  titleRow.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Host Telemetry & Daemon Logs'));
  if (hostCard) {
    titleRow.appendChild(renderRemoteAdminBadge(doc, diag?.remoteAdminStatus ?? hostCard.remoteAdminStatus));
  }
  head.appendChild(titleRow);

  if (selectableHosts.length > 0 && hostCard) {
    const controls = domEl(doc, 'div', 'agr-cockpit-flex');
    const hostSel = domEl(doc, 'select', 'agr-select agr-select-inline');
    hostSel.setAttribute('aria-label', 'Select host for telemetry inspection');
    hostSel.setAttribute('data-field-id', 'cockpit-telemetry-host');
    for (const h of selectableHosts) {
      const isLocal = state.localHostCard?.hostId === h.hostId;
      const opt = domEl(
        doc,
        'option',
        undefined,
        `${h.displayName}${isLocal ? ' [local]' : ''} (${h.hostId.slice(0, 8)})`,
      );
      opt.value = h.hostId;
      opt.selected = h.hostId === hostCard.hostId;
      hostSel.appendChild(opt);
    }
    hostSel.addEventListener('change', () => {
      store.selectedAdminHostId = hostSel.value;
      ctx.controller.render();
    });
    controls.appendChild(hostSel);

    const loadDiagBtn = domEl(
      doc,
      'button',
      'agr-btn agr-btn-sm agr-btn-primary',
      store.busy[`diag:${hostCard.hostId}`] ? 'Probing...' : 'Probe Telemetry & Logs',
    );
    loadDiagBtn.type = 'button';
    loadDiagBtn.setAttribute('data-action', 'cockpit-load-diagnostics');
    loadDiagBtn.disabled = Boolean(store.busy[`diag:${hostCard.hostId}`]);
    loadDiagBtn.addEventListener('click', () => {
      store.busy[`diag:${hostCard.hostId}`] = true;
      ctx.controller.render();
      void Promise.allSettled([
        api.getHostDiagnostics(hostCard.hostId),
        api.getHostDaemonLogs(hostCard.hostId, 100),
      ])
        .then(([diagRes, logsRes]) => {
          const errs: string[] = [];
          if (diagRes.status === 'fulfilled') {
            store.diagnosticsByHostId[hostCard.hostId] = diagRes.value;
          } else {
            errs.push(`telemetry: ${diagRes.reason instanceof Error ? diagRes.reason.message : String(diagRes.reason)}`);
          }
          if (logsRes.status === 'fulfilled') {
            store.logsByHostId[hostCard.hostId] = logsRes.value.entries ?? [];
          } else {
            errs.push(`logs: ${logsRes.reason instanceof Error ? logsRes.reason.message : String(logsRes.reason)}`);
          }
          if (errs.length === 0) {
            ctx.controller.showToast(`Loaded telemetry & logs for ${hostCard.displayName}.`, 'ok');
          } else if (errs.length === 1) {
            ctx.controller.showToast(
              `Partial probe for ${hostCard.displayName} (${errs[0]}).`,
              'warn',
            );
          } else {
            ctx.controller.showToast(`Telemetry probe failed: ${errs.join('; ')}`, 'err');
          }
        })
        .finally(() => {
          store.busy[`diag:${hostCard.hostId}`] = false;
          ctx.controller.render();
        });
    });
    controls.appendChild(loadDiagBtn);

    if (diag) {
      const popBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Pop-Out Inspector');
      popBtn.type = 'button';
      popBtn.addEventListener('click', () => {
        openCockpitPopoverInspector({
          doc,
          title: `Host Inspector — ${hostCard.displayName}`,
          bodyBuilder: (body) => {
            body.appendChild(
              domEl(
                doc,
                'div',
                'agr-meta-line mono',
                `PID ${diag.pid} · Uptime ${formatUptimeSec(diag.uptimeSec)} · Service: ${diag.serviceStatus} · v${diag.daemonVersion}`,
              ),
            );
            if (diag.warnings && diag.warnings.length > 0) {
              for (const w of diag.warnings) {
                body.appendChild(createStatusPill(doc, 'warn', w));
              }
            }
          },
        });
      });
      controls.appendChild(popBtn);
    }
    head.appendChild(controls);
  }
  card.appendChild(head);

  if (!hostCard) {
    card.appendChild(domEl(doc, 'div', 'agr-muted', 'Pair a host first to inspect hardware, transport RTT, and daemon logs.'));
    return card;
  }

  // Render available telemetry from HostCard + probed HostDiagnosticsSnapshot
  const memTotal = diag?.memoryBytes ?? hostCard.resources.memoryBytes;
  const memFree = diag?.freeMemoryBytes ?? hostCard.resources.freeMemoryBytes;
  const memUsed = Math.max(0, memTotal - memFree);
  const memPct = memTotal > 0 ? (memUsed / memTotal) * 100 : 0;

  const diskTotal = diag?.diskTotalBytes ?? hostCard.diskTotalBytes;
  const diskFree = diag?.diskFreeBytes ?? hostCard.diskFreeBytes;
  const cpuPercent = diag?.cpuPercent ?? hostCard.cpuPercent;
  const uptimeSec = diag?.uptimeSec ?? hostCard.daemonUptimeSec;
  const pid = diag?.pid ?? hostCard.daemonPid;
  const svcStatus = diag?.serviceStatus ?? hostCard.serviceStatus ?? 'unknown';

  const hasDisk = typeof diskTotal === 'number' && diskTotal > 0 && typeof diskFree === 'number';
  const metricsGrid = domEl(
    doc,
    'div',
    `agr-cockpit-grid ${hasDisk ? 'agr-cockpit-grid-3' : 'agr-cockpit-grid-2'}`,
  );
  metricsGrid.appendChild(
    buildResourceMeter(
      doc,
      'Memory',
      memPct,
      `${formatBytes(memUsed)} / ${formatBytes(memTotal)} (${Math.round(memPct)}%)`,
    ),
  );
  if (hasDisk) {
    const diskUsed = Math.max(0, diskTotal - diskFree);
    const diskPct = (diskUsed / diskTotal) * 100;
    metricsGrid.appendChild(
      buildResourceMeter(
        doc,
        'Disk',
        diskPct,
        `${formatBytes(diskFree)} free / ${formatBytes(diskTotal)}`,
      ),
    );
  }
  metricsGrid.appendChild(
    buildResourceMeter(
      doc,
      'CPU Load',
      typeof cpuPercent === 'number' ? cpuPercent : 0,
      typeof cpuPercent === 'number'
        ? `${cpuPercent.toFixed(1)}% · ${hostCard.resources.cpuCount} cores`
        : `${hostCard.resources.cpuCount} cores`,
    ),
  );
  card.appendChild(metricsGrid);

  const metaParts: string[] = [
    `Daemon v${diag?.daemonVersion ?? hostCard.daemonVersion}`,
    `Service: ${svcStatus}`,
    `Uptime: ${formatUptimeSec(uptimeSec)}`,
    ...(typeof pid === 'number' ? [`PID ${pid}`] : []),
    ...(typeof cpuPercent === 'number' ? [`CPU ${cpuPercent.toFixed(1)}%`] : []),
    ...(hostCard.resources.gpuSummary ? [`GPU: ${hostCard.resources.gpuSummary}`] : []),
  ];
  card.appendChild(domEl(doc, 'div', 'agr-meta-line mono', metaParts.join(' · ')));

  const trDiags = diag?.transportDiagnostics ?? hostCard.transportDiagnostics ?? [];
  if (trDiags.length > 0) {
    const rows = trDiags.map((tr) => [
      tr.transport,
      createStatusPill(doc, tr.healthy ? 'ok' : 'danger', tr.healthy ? 'Healthy' : 'Degraded'),
      typeof tr.rttMs === 'number' ? `${Math.round(tr.rttMs)} ms` : '—',
      tr.lastSuccessAt ? formatTimestampShort(tr.lastSuccessAt) : '—',
      tr.lastError ?? '—',
    ]);
    card.appendChild(
      createSemanticTable(
        doc,
        'Per-Transport RTT & Failover Diagnostics',
        ['Transport', 'Health', 'RTT', 'Last Success', 'Last Error'],
        rows,
      ),
    );
  }

  const firewallStatus = diag?.firewallStatus;
  if (diag && (firewallStatus || api.reconcileHostFirewall)) {
    const fwWrap = domEl(doc, 'div', 'agr-stack-xs');
    fwWrap.setAttribute('data-cockpit-firewall', 'true');
    const fwHead = domEl(doc, 'div', 'agr-cockpit-between');
    const fwTitle = domEl(doc, 'div', 'agr-cockpit-flex');
    fwTitle.appendChild(domEl(doc, 'span', 'agr-field-label', 'OS Firewall Status'));
    if (firewallStatus) {
      const fwTone =
        firewallStatus.status === 'ok'
          ? 'ok'
          : firewallStatus.status === 'missing' || firewallStatus.status === 'elevation_required'
            ? 'warn'
            : firewallStatus.status === 'error'
              ? 'danger'
              : 'neutral';
      fwTitle.appendChild(
        createStatusPill(doc, fwTone, `${firewallStatus.status} (${firewallStatus.backend})`),
      );
    }
    fwHead.appendChild(fwTitle);

    if (api.reconcileHostFirewall) {
      const fwBtns = domEl(doc, 'div', 'agr-cockpit-flex');
      const fwBusy = Boolean(store.busy[`fw:${hostCard.hostId}`]);
      const runReconcile = (dryRun: boolean) => {
        store.busy[`fw:${hostCard.hostId}`] = true;
        ctx.controller.render();
        void api
          .reconcileHostFirewall!({ hostId: hostCard.hostId, dryRun })
          .then((res) => {
            if (dryRun) {
              store.firewallPreviewByHostId[hostCard.hostId] = res;
              ctx.controller.showToast(
                res.changed
                  ? `Preview: +${res.addedRules.length} add, -${res.removedRules.length} remove.`
                  : 'Firewall rules already match desired state.',
                res.changed ? 'warn' : 'ok',
              );
            } else {
              delete store.firewallPreviewByHostId[hostCard.hostId];
              const curDiag = store.diagnosticsByHostId[hostCard.hostId];
              if (curDiag) {
                store.diagnosticsByHostId[hostCard.hostId] = {
                  ...curDiag,
                  firewallStatus: res.status,
                };
              }
              ctx.controller.showToast(
                res.ok
                  ? `Firewall reconciled (${res.status.status}, +${res.addedRules.length}/-${res.removedRules.length}).`
                  : res.error || `Firewall status: ${res.status.status}`,
                res.ok ? 'ok' : res.status.status === 'elevation_required' ? 'warn' : 'err',
              );
            }
          })
          .catch((err) => {
            ctx.controller.showToast(
              `Firewall reconcile failed: ${err instanceof Error ? err.message : String(err)}`,
              'err',
            );
          })
          .finally(() => {
            store.busy[`fw:${hostCard.hostId}`] = false;
            ctx.controller.render();
          });
      };

      const prevBtn = domEl(
        doc,
        'button',
        'agr-btn agr-btn-sm',
        fwBusy ? 'Working...' : 'Preview Firewall',
      );
      prevBtn.type = 'button';
      prevBtn.disabled = fwBusy;
      prevBtn.setAttribute('data-action', 'cockpit-firewall-preview');
      prevBtn.addEventListener('click', () => runReconcile(true));
      fwBtns.appendChild(prevBtn);

      const applyBtn = domEl(
        doc,
        'button',
        'agr-btn agr-btn-sm agr-btn-primary',
        fwBusy ? 'Applying...' : 'Reconcile Firewall',
      );
      applyBtn.type = 'button';
      applyBtn.disabled = fwBusy;
      applyBtn.setAttribute('data-action', 'cockpit-firewall-reconcile');
      applyBtn.addEventListener('click', () => runReconcile(false));
      fwBtns.appendChild(applyBtn);
      fwHead.appendChild(fwBtns);
    }
    fwWrap.appendChild(fwHead);

    const preview = store.firewallPreviewByHostId[hostCard.hostId];
    if (preview && preview.dryRun) {
      const addTxt =
        preview.addedRules.length > 0 ? `+${preview.addedRules.join(', ')}` : '0 additions';
      const remTxt =
        preview.removedRules.length > 0 ? `-${preview.removedRules.join(', ')}` : '0 removals';
      const prevNote = domEl(
        doc,
        'div',
        'agr-muted agr-text-xs mono',
        `Dry-run plan: ${addTxt} · ${remTxt}`,
      );
      prevNote.setAttribute('data-cockpit-firewall-preview', 'true');
      fwWrap.appendChild(prevNote);
    }

    if (firewallStatus && firewallStatus.rules.length > 0) {
      const fwRows = firewallStatus.rules.map((r) => [
        r.name,
        `${r.protocol} ${r.port}`,
        `${r.scope}${r.profiles?.length ? ` (${r.profiles.join(', ')})` : ''}`,
        createStatusPill(doc, r.present ? 'ok' : 'warn', r.present ? 'Present' : 'Missing'),
      ]);
      fwWrap.appendChild(
        createSemanticTable(
          doc,
          'OS Firewall Rules',
          ['Rule', 'Protocol / Port', 'Scope / Profile', 'Status'],
          fwRows,
        ),
      );
    }

    if (firewallStatus?.commandHint) {
      const hintPre = domEl(doc, 'pre', 'agr-pre agr-text-xs', firewallStatus.commandHint);
      fwWrap.appendChild(hintPre);
      const copyBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Copy Firewall Command');
      copyBtn.type = 'button';
      copyBtn.setAttribute('data-action', 'cockpit-firewall-copy-hint');
      copyBtn.addEventListener('click', () => {
        void safeCopyText(doc, firewallStatus.commandHint!).then((ok) =>
          ctx.controller.showToast(
            ok ? 'Copied firewall command.' : 'Copy firewall command manually.',
            ok ? 'ok' : 'warn',
          ),
        );
      });
      fwWrap.appendChild(copyBtn);
    }

    card.appendChild(fwWrap);
  }

  if (logs && logs.length > 0) {
    const logHead = domEl(doc, 'div', 'agr-cockpit-between');
    logHead.appendChild(domEl(doc, 'span', 'agr-field-label', `Redacted Daemon Log Tail (${logs.length})`));
    card.appendChild(logHead);
    const stream = domEl(doc, 'pre', 'agr-log-stream');
    stream.setAttribute('data-cockpit-daemon-logs', 'true');
    stream.textContent = logs
      .map((entry) => {
        const ts = formatTimestampShort(entry.timestamp);
        const src = entry.source ? `[${entry.source}] ` : '';
        return `${ts} ${entry.level.toUpperCase()} ${src}${entry.message}`;
      })
      .join('\n');
    card.appendChild(stream);
  }

  return card;
}
