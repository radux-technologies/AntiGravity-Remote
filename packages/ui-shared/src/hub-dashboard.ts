import type {
  AuthHealthWarning,
  HeadscaleOverview,
  HubMetricsBucket,
  HubMetricsRange,
  RelayInternalHostStatus,
  RelayInternalStatus,
} from '@ag-remote/protocol';
import { formatHealthAlertMeta, formatTimestampShort } from './components.js';
import type { FleetBoardRenderContext, FleetOverviewState, UpdateChannel } from './types.js';
import { safeCopyText } from './cockpit/ag2-bridge.js';
import type { CockpitApi, RemoteHubStatusResponse } from './cockpit/cockpit-api.js';
import {
  createSemanticTable,
  createStatusPill,
  domEl,
  openCockpitModal,
  openConfirmModal,
  svgEl,
} from './cockpit/cockpit-dialogs.js';
import type { CockpitRuntimeStore, HubDashboardSection } from './cockpit/cockpit-store.js';
import { openHubConfigDialog, renderAg2InspectorCard } from './cockpit/fleet-config.js';

const HUB_SECTIONS: readonly { readonly id: HubDashboardSection; readonly label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'local', label: 'Local & Sync' },
  { id: 'remote', label: 'Remote Hub' },
  { id: 'headscale', label: 'Headscale' },
  { id: 'analytics', label: 'Analytics' },
];

const METRICS_RANGES: readonly HubMetricsRange[] = ['1h', '24h', '7d', '14d'];
const LOG_LINE_OPTIONS: readonly number[] = [100, 200, 500, 1000];

function formatBytes(bytes: number | undefined): string {
  if (bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[idx]}`;
}

function formatDurationSec(sec: number | undefined): string {
  if (sec === undefined || !Number.isFinite(sec) || sec < 0) return '—';
  const total = Math.floor(sec);
  const d = Math.floor(total / 86400);
  const h = Math.floor((total % 86400) / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function formatEpochMs(ms: number | undefined): string {
  if (ms === undefined || !Number.isFinite(ms) || ms <= 0) return '—';
  return formatTimestampShort(new Date(ms).toISOString());
}

function formatCount(val: number | undefined): string {
  if (val === undefined || !Number.isFinite(val)) return '—';
  return Math.round(val).toLocaleString();
}

function formatMs(val: number | undefined): string {
  if (val === undefined || !Number.isFinite(val)) return '—';
  return val >= 100 ? `${Math.round(val)} ms` : `${val.toFixed(1)} ms`;
}

function createKpiCard(
  doc: Document,
  label: string,
  value: string,
  sub?: string,
  tone?: 'ok' | 'warn' | 'danger' | 'neutral',
): HTMLElement {
  const card = domEl(doc, 'div', 'agr-kpi');
  if (tone && tone !== 'neutral') {
    card.setAttribute('data-kpi-tone', tone);
  }
  card.appendChild(domEl(doc, 'div', 'agr-kpi-label', label));
  const valEl = domEl(doc, 'div', 'agr-kpi-value tabular', value);
  card.appendChild(valEl);
  if (sub) {
    card.appendChild(domEl(doc, 'div', 'agr-muted agr-text-xs mono agr-truncate', sub));
  }
  return card;
}

export interface SparklineSeries {
  readonly label: string;
  readonly values: readonly number[];
  readonly stroke: string;
}

/**
 * Pure-DOM responsive inline SVG sparkline built with `document.createElementNS`.
 * Safe when given 0, 1, or N points (never produces NaN coordinates).
 */
export function buildSparklineSvg(
  doc: Document,
  series: readonly SparklineSeries[],
  ariaLabel: string,
): HTMLElement | SVGElement {
  const width = 240;
  const height = 56;
  const padX = 4;
  const padY = 6;

  if (typeof doc.createElementNS !== 'function') {
    const fallback = domEl(doc, 'div', 'agr-muted agr-text-xs', `${ariaLabel} (SVG unavailable)`);
    fallback.setAttribute('data-sparkline-fallback', 'true');
    return fallback;
  }

  const svg = svgEl(doc, 'svg', {
    class: 'agr-sparkline-svg',
    viewBox: `0 0 ${width} ${height}`,
    preserveAspectRatio: 'none',
    role: 'img',
    'aria-label': ariaLabel,
  });

  const allFinite: number[] = [];
  for (const s of series) {
    for (const v of s.values) {
      if (Number.isFinite(v)) allFinite.push(v);
    }
  }

  // Baseline gridline
  svg.appendChild(
    svgEl(doc, 'line', {
      x1: padX,
      y1: height - padY,
      x2: width - padX,
      y2: height - padY,
      stroke: 'var(--agr-line, currentColor)',
      'stroke-opacity': '0.45',
      'stroke-width': '1',
    }),
  );

  if (allFinite.length === 0) {
    const emptyText = svgEl(doc, 'text', {
      x: width / 2,
      y: height / 2 + 4,
      'text-anchor': 'middle',
      fill: 'var(--agr-fg-muted, currentColor)',
      'font-size': '11',
    });
    emptyText.textContent = 'No data';
    svg.appendChild(emptyText);
    return svg;
  }

  const minVal = Math.min(0, ...allFinite);
  const maxVal = Math.max(...allFinite);
  const span = maxVal - minVal > 0 ? maxVal - minVal : 1;
  const plotW = width - padX * 2;
  const plotH = height - padY * 2;

  for (const s of series) {
    const pts: Array<{ x: number; y: number }> = [];
    const n = s.values.length;
    for (let i = 0; i < n; i += 1) {
      const v = s.values[i];
      if (v === undefined || !Number.isFinite(v)) continue;
      const x = n <= 1 ? width / 2 : padX + (i / (n - 1)) * plotW;
      const norm = (v - minVal) / span;
      const y = height - padY - norm * plotH;
      pts.push({ x, y });
    }
    if (pts.length === 1) {
      const p = pts[0]!;
      svg.appendChild(
        svgEl(doc, 'circle', {
          cx: p.x.toFixed(1),
          cy: p.y.toFixed(1),
          r: '3',
          fill: s.stroke,
        }),
      );
    } else if (pts.length > 1) {
      const d = pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
      svg.appendChild(
        svgEl(doc, 'polyline', {
          fill: 'none',
          stroke: s.stroke,
          'stroke-width': '1.8',
          'stroke-linecap': 'round',
          'stroke-linejoin': 'round',
          points: d,
        }),
      );
    }
  }

  return svg;
}

export async function refreshHubSectionData(
  section: 'all' | 'local' | 'logs' | 'remote' | 'headscale' | 'analytics',
  api: CockpitApi,
  store: CockpitRuntimeStore,
  ctx: FleetBoardRenderContext,
): Promise<void> {
  const tasks: Promise<void>[] = [];

  if ((section === 'all' || section === 'local') && api.getHubDiagnostics) {
    store.busy['hub:local'] = true;
    tasks.push(
      api
        .getHubDiagnostics()
        .then((res) => {
          store.hubDiagnostics = res;
          delete store.hubErrors['local'];
        })
        .catch((err) => {
          store.hubErrors['local'] = err instanceof Error ? err.message : String(err);
        })
        .finally(() => {
          store.busy['hub:local'] = false;
        }),
    );
  }

  if ((section === 'all' || section === 'local') && api.getMcpRuntimeStatus) {
    tasks.push(
      api
        .getMcpRuntimeStatus()
        .then((res) => {
          store.mcpRuntimeStatus = res;
        })
        .catch(() => {
          // Non-fatal if connected LocalHub predates mcp-runtime endpoint
        }),
    );
  }

  if (section === 'logs' && api.getHubLogs) {
    store.busy['hub:logs'] = true;
    tasks.push(
      api
        .getHubLogs({ lines: store.hubLogLines })
        .then((res) => {
          store.hubLogs = res;
          if (!res.ok && res.error) {
            store.hubErrors['logs'] = res.error;
          } else {
            delete store.hubErrors['logs'];
          }
        })
        .catch((err) => {
          store.hubErrors['logs'] = err instanceof Error ? err.message : String(err);
        })
        .finally(() => {
          store.busy['hub:logs'] = false;
        }),
    );
  }

  if ((section === 'all' || section === 'remote') && api.getRemoteHubStatus) {
    store.busy['hub:remote'] = true;
    tasks.push(
      api
        .getRemoteHubStatus()
        .then((res) => {
          store.remoteHubStatus = res;
          delete store.hubErrors['remote'];
        })
        .catch((err) => {
          store.hubErrors['remote'] = err instanceof Error ? err.message : String(err);
        })
        .finally(() => {
          store.busy['hub:remote'] = false;
        }),
    );
  }

  if ((section === 'all' || section === 'headscale') && api.getHeadscaleOverview) {
    store.busy['hub:headscale'] = true;
    tasks.push(
      api
        .getHeadscaleOverview()
        .then((res) => {
          store.headscaleOverview = res;
          delete store.hubErrors['headscale'];
        })
        .catch((err) => {
          store.hubErrors['headscale'] = err instanceof Error ? err.message : String(err);
        })
        .finally(() => {
          store.busy['hub:headscale'] = false;
        }),
    );
  }

  if ((section === 'all' || section === 'analytics') && api.getHubMetrics) {
    store.busy['hub:analytics'] = true;
    const opts = {
      range: store.hubMetricsRange,
      ...(store.hubMetricsSourceId && store.hubMetricsSourceId !== 'all'
        ? { sourceId: store.hubMetricsSourceId }
        : {}),
    };
    tasks.push(
      api
        .getHubMetrics(opts)
        .then((res) => {
          store.hubMetrics = res;
          const known = new Set<string>(store.hubKnownMetricSources ?? []);
          for (const b of res.buckets ?? []) known.add(b.sourceId);
          if (res.liveBucket) known.add(res.liveBucket.sourceId);
          store.hubKnownMetricSources = Array.from(known).sort();
          delete store.hubErrors['analytics'];
        })
        .catch((err) => {
          store.hubErrors['analytics'] = err instanceof Error ? err.message : String(err);
        })
        .finally(() => {
          store.busy['hub:analytics'] = false;
        }),
    );
  }

  if (tasks.length > 0) {
    ctx.controller.render();
    await Promise.allSettled(tasks);
    ctx.controller.render();
  }
}

function renderHealthAlertsCard(
  doc: Document,
  alerts: readonly AuthHealthWarning[],
): HTMLElement {
  const card = domEl(doc, 'section', 'agr-cockpit-card');
  card.setAttribute('data-hub-health-alerts', 'true');
  const head = domEl(doc, 'div', 'agr-cockpit-between');
  head.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Hub & Fleet Health Alerts'));
  head.appendChild(
    createStatusPill(
      doc,
      alerts.length === 0
        ? 'ok'
        : alerts.some((a) => a.severity === 'error')
          ? 'danger'
          : 'warn',
      alerts.length === 0 ? 'All healthy' : `${alerts.length} active`,
    ),
  );
  card.appendChild(head);

  if (alerts.length === 0) {
    card.appendChild(
      domEl(doc, 'div', 'agr-muted agr-text-xs', 'No local daemon, broker version, sync conflict, or disk space alerts.'),
    );
    return card;
  }

  const list = domEl(doc, 'div', 'agr-stack-xs');
  for (const alert of alerts) {
    const meta = formatHealthAlertMeta(alert);
    const row = domEl(
      doc,
      'div',
      `agr-cockpit-card ${alert.severity === 'error' ? 'agr-cockpit-card-danger' : 'agr-cockpit-card-warn'}`,
    );
    row.setAttribute('data-hub-alert-kind', String(alert.kind));
    const top = domEl(doc, 'div', 'agr-cockpit-flex');
    top.appendChild(domEl(doc, 'span', meta.pillClass, meta.label));
    top.appendChild(domEl(doc, 'span', 'agr-badge agr-badge-muted mono', alert.severity));
    if (alert.hostId) {
      top.appendChild(domEl(doc, 'span', 'agr-pill mono', alert.hostId));
    }
    row.appendChild(top);
    row.appendChild(domEl(doc, 'div', 'agr-text-sm', alert.message));
    list.appendChild(row);
  }
  card.appendChild(list);
  return card;
}

function renderLocalHubSection(
  doc: Document,
  state: FleetOverviewState,
  api: CockpitApi,
  store: CockpitRuntimeStore,
  ctx: FleetBoardRenderContext,
): HTMLElement {
  const section = domEl(doc, 'section', 'agr-cockpit-card');
  section.setAttribute('data-hub-section', 'local');

  const head = domEl(doc, 'div', 'agr-cockpit-between');
  const titleWrap = domEl(doc, 'div', 'agr-cockpit-flex');
  titleWrap.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Local Hub & E2EE Sync'));
  const diag = store.hubDiagnostics;
  if (diag) {
    titleWrap.appendChild(
      createStatusPill(doc, 'ok', `v${diag.version} · PID ${diag.pid}`),
    );
    const acp = diag.agentControlPolicy ?? 'standard';
    if (acp === 'admin' || acp === 'unrestricted') {
      const badge = createStatusPill(
        doc,
        acp === 'unrestricted' ? 'danger' : 'warn',
        `agentControlPolicy: ${acp} (syncs across hubs)`,
      );
      badge.setAttribute('data-hub-acp-warning', acp);
      titleWrap.appendChild(badge);
    }
  }
  head.appendChild(titleWrap);

  const actions = domEl(doc, 'div', 'agr-cockpit-flex');
  const refreshBtn = domEl(
    doc,
    'button',
    'agr-btn agr-btn-sm',
    store.busy['hub:local'] ? 'Refreshing...' : 'Refresh',
  );
  refreshBtn.type = 'button';
  refreshBtn.disabled = Boolean(store.busy['hub:local']);
  refreshBtn.setAttribute('data-action', 'hub-refresh-local');
  refreshBtn.addEventListener('click', () => {
    void refreshHubSectionData('local', api, store, ctx);
  });
  actions.appendChild(refreshBtn);

  const cfgBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Hub Config');
  cfgBtn.type = 'button';
  cfgBtn.setAttribute('data-action', 'hub-open-config');
  cfgBtn.addEventListener('click', () => {
    openHubConfigDialog(doc, api, store, ctx);
  });
  actions.appendChild(cfgBtn);

  if (api.hubLifecycle) {
    const restartBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Restart Hub');
    restartBtn.type = 'button';
    restartBtn.setAttribute('data-action', 'hub-restart');
    restartBtn.addEventListener('click', () => {
      openConfirmModal({
        doc,
        title: 'Restart Local Hub?',
        message: 'Restarting the Local Hub briefly disconnects active IPC clients, SSE streams, and MCP App bridges.',
        detail: 'Running remote host daemons and sessions stay alive and will reattach automatically.',
        confirmLabel: 'Restart Hub',
        confirmTone: 'primary',
        onConfirm: async () => {
          try {
            const res = await api.hubLifecycle!({ action: 'restart', confirm: true });
            ctx.controller.showToast(
              res.ok ? (res.message ?? 'Local Hub restart scheduled.') : (res.error ?? 'Restart failed.'),
              res.ok ? 'ok' : 'err',
            );
          } catch (err) {
            ctx.controller.showToast(
              `Restart failed: ${err instanceof Error ? err.message : String(err)}`,
              'err',
            );
          }
        },
      });
    });
    actions.appendChild(restartBtn);

    const stopBtn = domEl(doc, 'button', 'agr-btn agr-btn-danger agr-btn-sm', 'Stop Hub');
    stopBtn.type = 'button';
    stopBtn.setAttribute('data-action', 'hub-stop');
    stopBtn.addEventListener('click', () => {
      openConfirmModal({
        doc,
        title: 'Stop Local Hub?',
        message: 'Stopping the Local Hub shuts down the background control daemon until it is started again.',
        detail: 'You will need to relaunch the sidecar or MCP server to bring the hub back online.',
        confirmLabel: 'Stop Hub',
        confirmTone: 'danger',
        onConfirm: async () => {
          try {
            const res = await api.hubLifecycle!({ action: 'stop', confirm: true });
            ctx.controller.showToast(
              res.ok ? (res.message ?? 'Local Hub stop scheduled.') : (res.error ?? 'Stop failed.'),
              res.ok ? 'ok' : 'err',
            );
          } catch (err) {
            ctx.controller.showToast(
              `Stop failed: ${err instanceof Error ? err.message : String(err)}`,
              'err',
            );
          }
        },
      });
    });
    actions.appendChild(stopBtn);
  }

  head.appendChild(actions);
  section.appendChild(head);

  if (store.hubErrors['local']) {
    const errBox = domEl(doc, 'div', 'agr-cockpit-card agr-cockpit-card-danger');
    errBox.appendChild(domEl(doc, 'div', 'agr-text-sm', `Failed to load local hub diagnostics: ${store.hubErrors['local']}`));
    section.appendChild(errBox);
  } else if (!diag) {
    section.appendChild(
      domEl(
        doc,
        'div',
        'agr-muted agr-text-sm',
        api.getHubDiagnostics
          ? (store.busy['hub:local'] ? 'Loading local hub diagnostics...' : 'No diagnostics loaded yet. Click Refresh.')
          : 'Local hub diagnostics API is unavailable on this client.',
      ),
    );
  } else {
    const competing = Array.isArray(diag.competingAutoRolloutHubs)
      ? diag.competingAutoRolloutHubs
      : [];
    if (competing.length > 0) {
      const warn = domEl(doc, 'div', 'agr-cockpit-card agr-cockpit-card-warn');
      warn.setAttribute('data-hub-competing-rollout', 'true');
      warn.appendChild(
        domEl(
          doc,
          'div',
          'agr-text-sm',
          `Competing auto-rollout hubs detected: ${competing.join(', ')}. Set autoRolloutHubId in Hub Config or disable autoRolloutFleet on secondary hubs to prevent concurrent fleet rollouts.`,
        ),
      );
      section.appendChild(warn);
    }

    const ipcBreakdown = Object.entries(diag.ipcClientsByKind ?? {})
      .map(([k, v]) => `${k}:${v}`)
      .join(', ');

    const kpis = domEl(doc, 'div', 'agr-grid-kpi');
    kpis.appendChild(createKpiCard(doc, 'PID / Uptime', `${diag.pid}`, formatDurationSec(diag.uptimeSec)));
    kpis.appendChild(createKpiCard(doc, 'Version', `v${diag.version}`, `Node ${diag.nodeVersion}`));
    kpis.appendChild(
      createKpiCard(
        doc,
        'Memory (Heap / RSS)',
        formatBytes(diag.heapUsedBytes),
        `RSS ${formatBytes(diag.memoryRssBytes)}`,
      ),
    );
    kpis.appendChild(
      createKpiCard(
        doc,
        'IPC Clients',
        formatCount(diag.connectedIpcClients),
        ipcBreakdown || 'none',
      ),
    );
    kpis.appendChild(
      createKpiCard(
        doc,
        'SSE / Adapters',
        `${diag.sseSubscribers} / ${diag.activeAdapters}`,
        `Events buf: ${diag.inMemoryCounts?.events ?? 0}`,
      ),
    );
    kpis.appendChild(
      createKpiCard(
        doc,
        'Local HostDaemon',
        diag.localDaemonAttached ? 'Attached' : 'Detached',
        diag.localDaemonError ?? `${diag.inMemoryCounts?.hosts ?? 0} hosts · ${diag.inMemoryCounts?.sessions ?? 0} sessions`,
        diag.localDaemonAttached ? 'ok' : 'warn',
      ),
    );
    section.appendChild(kpis);

    if (diag.localDaemonError) {
      const dErr = domEl(doc, 'div', 'agr-cockpit-card agr-cockpit-card-warn');
      dErr.appendChild(domEl(doc, 'div', 'agr-text-xs mono', `Local HostDaemon error: ${diag.localDaemonError}`));
      section.appendChild(dErr);
    }

    // E2EE Sync + Update Config side-by-side grid
    const subGrid = domEl(doc, 'div', 'agr-cockpit-grid agr-cockpit-grid-2');

    // E2EE Sync card
    const syncCard = domEl(doc, 'div', 'agr-cockpit-card');
    syncCard.setAttribute('data-hub-sync-card', 'true');
    const sync = diag.syncStatus;
    const syncHead = domEl(doc, 'div', 'agr-cockpit-between');
    syncHead.appendChild(domEl(doc, 'strong', 'agr-section-title', 'E2EE Cross-Device Sync'));
    syncHead.appendChild(
      createStatusPill(
        doc,
        sync.conflict ? 'warn' : sync.lastError ? 'danger' : sync.enabled ? 'ok' : 'neutral',
        sync.conflict ? 'Conflict' : sync.lastError ? 'Error' : sync.enabled ? `Rev ${sync.revision}` : 'Disabled',
      ),
    );
    syncCard.appendChild(syncHead);
    syncCard.appendChild(
      domEl(
        doc,
        'div',
        'agr-meta-line mono',
        `Revision: ${sync.revision} · Last synced: ${formatEpochMs(sync.lastSyncedAtMs)}`,
      ),
    );
    if (sync.lastError) {
      syncCard.appendChild(domEl(doc, 'div', 'agr-text-xs mono', `Last sync error: ${sync.lastError}`));
    }

    const syncControls = domEl(doc, 'div', 'agr-cockpit-flex');
    if (api.hubSetSyncEnabled) {
      const toggleLabel = domEl(doc, 'label', 'agr-cockpit-flex agr-text-xs');
      const toggle = domEl(doc, 'input');
      toggle.type = 'checkbox';
      toggle.checked = Boolean(sync.enabled);
      toggle.disabled = Boolean(store.busy['hub:sync-toggle']);
      toggle.setAttribute('data-action', 'hub-sync-toggle');
      toggle.setAttribute('data-field-id', 'hub-sync-enabled');
      toggle.addEventListener('change', () => {
        const nextEnabled = toggle.checked;
        store.busy['hub:sync-toggle'] = true;
        ctx.controller.render();
        void api
          .hubSetSyncEnabled!({ enabled: nextEnabled })
          .then((res) => {
            ctx.controller.showToast(
              res.ok
                ? `E2EE hub sync ${res.syncEnabled ? 'enabled' : 'disabled'} (local-only flag).`
                : (res.error ?? 'Failed to toggle sync.'),
              res.ok ? 'ok' : 'err',
            );
            return refreshHubSectionData('local', api, store, ctx);
          })
          .catch((err) => {
            ctx.controller.showToast(
              `Sync toggle failed: ${err instanceof Error ? err.message : String(err)}`,
              'err',
            );
          })
          .finally(() => {
            store.busy['hub:sync-toggle'] = false;
            ctx.controller.render();
          });
      });
      toggleLabel.appendChild(toggle);
      toggleLabel.appendChild(domEl(doc, 'span', undefined, 'Enable E2EE Sync (local-only)'));
      syncControls.appendChild(toggleLabel);
    }

    if (api.hubSyncNow) {
      const dirSel = domEl(doc, 'select', 'agr-select agr-select-inline');
      dirSel.setAttribute('aria-label', 'Sync direction');
      dirSel.setAttribute('data-field-id', 'hub-sync-direction');
      for (const dir of ['auto', 'pull', 'push'] as const) {
        const opt = domEl(doc, 'option', undefined, dir);
        opt.value = dir;
        dirSel.appendChild(opt);
      }
      syncControls.appendChild(dirSel);

      const syncBtn = domEl(
        doc,
        'button',
        'agr-btn agr-btn-primary agr-btn-sm',
        store.busy['hub:sync-now'] ? 'Syncing...' : 'Sync Now',
      );
      syncBtn.type = 'button';
      syncBtn.disabled = Boolean(store.busy['hub:sync-now']);
      syncBtn.setAttribute('data-action', 'hub-sync-now');
      syncBtn.addEventListener('click', () => {
        store.busy['hub:sync-now'] = true;
        ctx.controller.render();
        const direction = dirSel.value as 'auto' | 'pull' | 'push';
        void api
          .hubSyncNow!({ direction })
          .then((res) => {
            ctx.controller.showToast(
              res.ok
                ? `Hub sync complete (${res.status ?? 'ok'}, rev ${res.revision ?? '?'}).`
                : (res.error ?? 'Hub sync failed.'),
              res.conflict ? 'warn' : res.ok ? 'ok' : 'err',
            );
            return refreshHubSectionData('local', api, store, ctx);
          })
          .catch((err) => {
            ctx.controller.showToast(
              `Hub sync failed: ${err instanceof Error ? err.message : String(err)}`,
              'err',
            );
          })
          .finally(() => {
            store.busy['hub:sync-now'] = false;
            ctx.controller.render();
          });
      });
      syncControls.appendChild(syncBtn);
    }
    syncCard.appendChild(syncControls);
    syncCard.appendChild(
      domEl(
        doc,
        'div',
        'agr-muted agr-text-xs',
        'Synced (E2EE, recipient-wrapped): knownHosts, desktopBookmarks, sharedConfig (incl. agentControlPolicy, defaultBrokerUrl, transport order, autoRolloutHubId, updateConfig). Local-only (never synced): private keys, capability leases, audit logs, syncEnabled.',
      ),
    );
    subGrid.appendChild(syncCard);

    // Update Config quick card
    subGrid.appendChild(renderUpdateConfigCard(doc, state, api, store, ctx));
    section.appendChild(subGrid);

    // Peer Local Hubs table
    const peers = Array.isArray(diag.peerHubs) ? diag.peerHubs : [];
    const peerCard = domEl(doc, 'div', 'agr-stack-xs');
    peerCard.appendChild(domEl(doc, 'strong', 'agr-field-label', `Peer Local Hubs (${peers.length})`));
    if (peers.length === 0) {
      peerCard.appendChild(domEl(doc, 'div', 'agr-muted agr-text-xs', 'No peer local hubs reported by online fleet daemons.'));
    } else {
      const peerRows = peers.map((p) => [
        p.label ? `${p.label} (${p.hostId})` : p.hostId,
        createStatusPill(doc, p.localHubStatus.running ? 'ok' : 'neutral', p.localHubStatus.running ? 'Running' : 'Stopped'),
        p.localHubStatus.version ? `v${p.localHubStatus.version}` : '—',
        formatDurationSec(p.localHubStatus.uptimeSec),
        p.localHubStatus.autoRolloutFleet ? createStatusPill(doc, 'warn', 'Enabled') : domEl(doc, 'span', 'agr-muted', 'Off'),
        p.localHubStatus.syncRevision !== undefined ? `rev ${p.localHubStatus.syncRevision}` : '—',
      ]);
      peerCard.appendChild(
        createSemanticTable(
          doc,
          'Peer Local Hubs',
          ['Host', 'State', 'Version', 'Uptime', 'Auto-Rollout', 'Sync Rev'],
          peerRows,
        ),
      );
    }
    section.appendChild(peerCard);
  }

  if (store.mcpRuntimeStatus || diag) {
    section.appendChild(renderMcpRuntimeCard(doc, store));
  }

  // local-hub.log tail viewer
  if (api.getHubLogs) {
    const logCard = domEl(doc, 'div', 'agr-cockpit-card');
    const logHead = domEl(doc, 'div', 'agr-cockpit-between');
    logHead.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Local Hub Log Tail (local-hub.log)'));
    const logCtrls = domEl(doc, 'div', 'agr-cockpit-flex');
    const linesSel = domEl(doc, 'select', 'agr-select agr-select-inline');
    linesSel.setAttribute('aria-label', 'Log line count');
    linesSel.setAttribute('data-field-id', 'hub-log-lines');
    for (const n of LOG_LINE_OPTIONS) {
      const opt = domEl(doc, 'option', undefined, `${n} lines`);
      opt.value = String(n);
      opt.selected = store.hubLogLines === n;
      linesSel.appendChild(opt);
    }
    linesSel.addEventListener('change', () => {
      const parsed = Number.parseInt(linesSel.value, 10);
      if (Number.isInteger(parsed) && parsed > 0) {
        store.hubLogLines = parsed;
      }
    });
    logCtrls.appendChild(linesSel);

    const loadLogBtn = domEl(
      doc,
      'button',
      'agr-btn agr-btn-sm',
      store.busy['hub:logs'] ? 'Loading...' : store.hubLogs ? 'Refresh Logs' : 'Load Logs',
    );
    loadLogBtn.type = 'button';
    loadLogBtn.disabled = Boolean(store.busy['hub:logs']);
    loadLogBtn.setAttribute('data-action', 'hub-load-logs');
    loadLogBtn.addEventListener('click', () => {
      void refreshHubSectionData('logs', api, store, ctx);
    });
    logCtrls.appendChild(loadLogBtn);
    logHead.appendChild(logCtrls);
    logCard.appendChild(logHead);

    if (store.hubErrors['logs']) {
      logCard.appendChild(domEl(doc, 'div', 'agr-text-xs mono', `Log read error: ${store.hubErrors['logs']}`));
    } else if (store.hubLogs) {
      if (store.hubLogs.path) {
        logCard.appendChild(
          domEl(
            doc,
            'div',
            'agr-muted agr-text-xs mono',
            `${store.hubLogs.path}${store.hubLogs.truncated ? ' (truncated)' : ''}`,
          ),
        );
      }
      const pre = domEl(
        doc,
        'pre',
        'agr-pre agr-hub-log-pre',
        store.hubLogs.lines.length > 0 ? store.hubLogs.lines.join('\n') : '(log empty)',
      );
      logCard.appendChild(pre);
    } else {
      logCard.appendChild(domEl(doc, 'div', 'agr-muted agr-text-xs', 'Click Load Logs to fetch the recent local-hub.log tail.'));
    }
    section.appendChild(logCard);
  }

  // Sidecar-only AG2 Plugin & Drift Inspector
  if (state.surface === 'sidecar') {
    section.appendChild(renderAg2InspectorCard(doc, state, api, store, ctx));
  } else {
    const hint = domEl(
      doc,
      'div',
      'agr-muted agr-text-xs',
      'Open the Remote Fleet Aux Pane sidecar for AG2 runtime controls.',
    );
    hint.setAttribute('data-mcp-sidecar-hint', 'true');
    section.appendChild(hint);
  }

  return section;
}

function renderMcpRuntimeCard(
  doc: Document,
  store: CockpitRuntimeStore,
): HTMLElement {
  const card = domEl(doc, 'div', 'agr-cockpit-card');
  card.setAttribute('data-mcp-runtime-card', 'true');
  const rt = store.mcpRuntimeStatus;

  const head = domEl(doc, 'div', 'agr-cockpit-between');
  head.appendChild(domEl(doc, 'strong', 'agr-section-title', 'MCP Runtime & Auto-Refresh'));
  if (rt) {
    const staleOrReload = rt.reloadRequired || rt.staleClientCount > 0;
    head.appendChild(
      createStatusPill(
        doc,
        staleOrReload ? 'warn' : 'ok',
        rt.reloadRequired ? 'Reload Required' : rt.staleClientCount > 0 ? `${rt.staleClientCount} Stale` : 'In Sync',
      ),
    );
  } else {
    head.appendChild(createStatusPill(doc, 'neutral', 'Unavailable'));
  }
  card.appendChild(head);

  if (!rt) {
    card.appendChild(
      domEl(doc, 'div', 'agr-muted agr-text-xs', 'MCP runtime telemetry not loaded yet; click Refresh All.'),
    );
    return card;
  }

  const kpis = domEl(doc, 'div', 'agr-grid-kpi');
  kpis.appendChild(createKpiCard(doc, 'LocalHub Version', `v${rt.currentVersion}`));
  kpis.appendChild(
    createKpiCard(
      doc,
      'Plugin on Disk',
      rt.installedPluginVersion ? `v${rt.installedPluginVersion}` : '—',
      rt.latestVersion ? `Latest v${rt.latestVersion}` : undefined,
    ),
  );
  kpis.appendChild(createKpiCard(doc, 'LS Bridges', formatCount(rt.lsBridgeCount)));
  kpis.appendChild(
    createKpiCard(
      doc,
      'Stale Clients',
      formatCount(rt.staleClientCount),
      rt.autoRefreshMcp ? 'Auto-refresh ON' : 'Auto-refresh OFF',
      rt.staleClientCount > 0 ? 'warn' : 'ok',
    ),
  );
  card.appendChild(kpis);

  if (rt.lastRefreshMessage) {
    card.appendChild(
      domEl(
        doc,
        'div',
        'agr-muted agr-text-xs mono',
        rt.lastRefreshAt
          ? `${formatTimestampShort(rt.lastRefreshAt)} · ${rt.lastRefreshMessage}`
          : rt.lastRefreshMessage,
      ),
    );
  }

  if (rt.connectedClients.length > 0) {
    const rows = rt.connectedClients.map((c) => [
      c.kind,
      c.clientVersion ? `v${c.clientVersion}` : '—',
      createStatusPill(doc, c.hasLsBridge ? 'ok' : 'neutral', c.hasLsBridge ? 'Yes' : 'No'),
    ]);
    card.appendChild(
      createSemanticTable(doc, 'Connected IPC / MCP Clients', ['Client', 'Version', 'LS Bridge'], rows),
    );
  }

  return card;
}

function renderUpdateConfigCard(
  doc: Document,
  state: FleetOverviewState,
  api: CockpitApi,
  store: CockpitRuntimeStore,
  ctx: FleetBoardRenderContext,
): HTMLElement {
  const card = domEl(doc, 'div', 'agr-cockpit-card');
  const head = domEl(doc, 'div', 'agr-cockpit-between');
  head.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Update & Rollout Config'));
  const loadBtn = domEl(
    doc,
    'button',
    'agr-btn agr-btn-sm',
    store.busy['hub:upd-cfg'] ? 'Loading...' : 'Load',
  );
  loadBtn.type = 'button';
  loadBtn.disabled = Boolean(store.busy['hub:upd-cfg']);
  loadBtn.setAttribute('data-action', 'hub-load-update-config');
  loadBtn.addEventListener('click', () => {
    store.busy['hub:upd-cfg'] = true;
    ctx.controller.render();
    void api
      .getUpdateConfig()
      .then((res) => {
        store.extendedUpdateStatus = res;
      })
      .catch((err) => {
        ctx.controller.showToast(
          `Load update config failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      })
      .finally(() => {
        store.busy['hub:upd-cfg'] = false;
        ctx.controller.render();
      });
  });
  head.appendChild(loadBtn);
  card.appendChild(head);

  const cfg = store.extendedUpdateStatus?.config ?? state.updateStatus?.config;
  if (!cfg) {
    card.appendChild(domEl(doc, 'div', 'agr-muted agr-text-xs', 'Click Load to inspect release check & auto-rollout settings.'));
    return card;
  }

  const form = domEl(doc, 'div', 'agr-cockpit-flex');
  const chSel = domEl(doc, 'select', 'agr-select agr-select-inline');
  chSel.setAttribute('aria-label', 'Update channel');
  const chOpt = domEl(doc, 'option', undefined, 'stable');
  chOpt.value = 'stable';
  chOpt.selected = true;
  chSel.appendChild(chOpt);
  form.appendChild(chSel);

  const intIn = domEl(doc, 'input', 'agr-input tabular');
  intIn.type = 'number';
  intIn.min = '5';
  intIn.max = '10080';
  intIn.style.width = '88px';
  intIn.value = String(cfg.checkIntervalMinutes ?? 60);
  intIn.setAttribute('aria-label', 'Check interval minutes');
  intIn.title = 'Check interval (minutes)';
  form.appendChild(intIn);

  const mkCheck = (label: string, checked: boolean) => {
    const l = domEl(doc, 'label', 'agr-cockpit-flex agr-text-xs');
    const cb = domEl(doc, 'input');
    cb.type = 'checkbox';
    cb.checked = checked;
    l.appendChild(cb);
    l.appendChild(domEl(doc, 'span', undefined, label));
    form.appendChild(l);
    return cb;
  };
  const autoCheckCb = mkCheck('Auto-check', Boolean(cfg.autoCheck));
  const autoApplyCb = mkCheck('Auto-apply', Boolean(cfg.autoApply));
  const autoRolloutCb = mkCheck('Auto-rollout fleet', Boolean(cfg.autoRolloutFleet));
  const autoRefreshCb = mkCheck('Auto-refresh MCP', cfg.autoRefreshMcp !== false);
  const autoRestartCb = mkCheck('Auto-restart stale plugin', cfg.autoRestartOnStalePlugin !== false);

  const saveBtn = domEl(
    doc,
    'button',
    'agr-btn agr-btn-sm agr-btn-primary',
    store.busy['hub:upd-save'] ? 'Saving...' : 'Save',
  );
  saveBtn.type = 'button';
  saveBtn.disabled = Boolean(store.busy['hub:upd-save']);
  saveBtn.setAttribute('data-action', 'hub-save-update-config');
  saveBtn.addEventListener('click', () => {
    const minutes = Number.parseInt(intIn.value, 10);
    store.busy['hub:upd-save'] = true;
    ctx.controller.render();
    void api
      .setUpdateConfig({
        channel: chSel.value as UpdateChannel,
        autoCheck: autoCheckCb.checked,
        autoApply: autoApplyCb.checked,
        autoRolloutFleet: autoRolloutCb.checked,
        autoRefreshMcp: autoRefreshCb.checked,
        autoRestartOnStalePlugin: autoRestartCb.checked,
        ...(Number.isInteger(minutes) && minutes >= 5 && minutes <= 10080
          ? { checkIntervalMinutes: minutes }
          : {}),
      })
      .then((res) => {
        store.extendedUpdateStatus = res;
        ctx.controller.showToast('Update config saved.', 'ok');
        return refreshHubSectionData('local', api, store, ctx);
      })
      .catch((err) => {
        ctx.controller.showToast(
          `Save update config failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      })
      .finally(() => {
        store.busy['hub:upd-save'] = false;
        ctx.controller.render();
      });
  });
  form.appendChild(saveBtn);
  card.appendChild(form);
  card.appendChild(
    domEl(doc, 'div', 'agr-muted agr-text-xs mono', `Repo: ${cfg.repo} · Token: ${cfg.hasCustomToken ? 'custom' : 'default'}`),
  );
  return card;
}

function renderRemoteHubSection(
  doc: Document,
  state: FleetOverviewState,
  api: CockpitApi,
  store: CockpitRuntimeStore,
  ctx: FleetBoardRenderContext,
): HTMLElement {
  const section = domEl(doc, 'section', 'agr-cockpit-card');
  section.setAttribute('data-hub-section', 'remote');

  const head = domEl(doc, 'div', 'agr-cockpit-between');
  head.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Remote Hub (AuthBroker & RelayGateway)'));
  const refreshBtn = domEl(
    doc,
    'button',
    'agr-btn agr-btn-sm',
    store.busy['hub:remote'] ? 'Refreshing...' : 'Refresh',
  );
  refreshBtn.type = 'button';
  refreshBtn.disabled = Boolean(store.busy['hub:remote']);
  refreshBtn.setAttribute('data-action', 'hub-refresh-remote');
  refreshBtn.addEventListener('click', () => {
    void refreshHubSectionData('remote', api, store, ctx);
  });
  head.appendChild(refreshBtn);
  section.appendChild(head);

  const remote: RemoteHubStatusResponse | null = store.remoteHubStatus;
  if (store.hubErrors['remote']) {
    const err = domEl(doc, 'div', 'agr-cockpit-card agr-cockpit-card-danger');
    err.appendChild(domEl(doc, 'div', 'agr-text-sm', `Remote Hub error: ${store.hubErrors['remote']}`));
    section.appendChild(err);
    return section;
  }
  if (!remote) {
    section.appendChild(
      domEl(
        doc,
        'div',
        'agr-muted agr-text-sm',
        api.getRemoteHubStatus
          ? (store.busy['hub:remote'] ? 'Loading Remote Hub status...' : 'Click Refresh to query AuthBroker & RelayGateway.')
          : 'Remote Hub status API is unavailable on this client.',
      ),
    );
    return section;
  }
  if (!remote.configured) {
    section.appendChild(
      domEl(
        doc,
        'div',
        'agr-muted agr-text-sm',
        remote.error ?? 'Remote Hub is not configured. Configure a broker URL in Hub Config or Setup to inspect AuthBroker & RelayGateway.',
      ),
    );
    return section;
  }
  if (!remote.ok || !remote.status) {
    const warn = domEl(doc, 'div', 'agr-cockpit-card agr-cockpit-card-warn');
    warn.appendChild(
      domEl(
        doc,
        'div',
        'agr-text-sm',
        `Remote Hub unreachable${remote.brokerUrl ? ` (${remote.brokerUrl})` : ''}: ${remote.error ?? 'Unknown error'}`,
      ),
    );
    section.appendChild(warn);
    return section;
  }

  const st = remote.status;
  const localVer = store.hubDiagnostics?.version;
  const brokerMismatch = Boolean(localVer && st.broker.version && localVer !== st.broker.version);
  const relayOk: RelayInternalStatus | null = st.relay && st.relay.ok === true ? st.relay : null;
  const relayMismatch = Boolean(localVer && relayOk && localVer !== relayOk.version);

  // Broker & Relay health cards
  const healthGrid = domEl(doc, 'div', 'agr-cockpit-grid agr-cockpit-grid-2');

  const brokerCard = domEl(doc, 'div', 'agr-cockpit-card');
  const bHead = domEl(doc, 'div', 'agr-cockpit-between');
  bHead.appendChild(domEl(doc, 'strong', 'agr-section-title', `AuthBroker (${st.broker.channel})`));
  const bPills = domEl(doc, 'div', 'agr-cockpit-flex');
  bPills.appendChild(createStatusPill(doc, 'ok', `v${st.broker.version}`));
  if (brokerMismatch) {
    bPills.appendChild(createStatusPill(doc, 'warn', `Mismatch vs local v${localVer}`));
  }
  bHead.appendChild(bPills);
  brokerCard.appendChild(bHead);
  brokerCard.appendChild(
    domEl(
      doc,
      'div',
      'agr-meta-line mono',
      `RTT: ${formatMs(remote.brokerRttMs)} · Uptime: ${formatDurationSec(st.broker.uptimeSec)} · RSS: ${formatBytes(st.broker.memoryRssBytes)}`,
    ),
  );
  brokerCard.appendChild(
    domEl(doc, 'div', 'agr-muted agr-text-xs mono agr-truncate', `Active KMS kid: ${st.broker.activeKeyId}`),
  );
  brokerCard.appendChild(
    domEl(doc, 'div', 'agr-muted agr-text-xs mono agr-truncate', `Relay origin: ${st.broker.relayOrigin}`),
  );
  healthGrid.appendChild(brokerCard);

  const relayCard = domEl(doc, 'div', 'agr-cockpit-card');
  const rHead = domEl(doc, 'div', 'agr-cockpit-between');
  rHead.appendChild(domEl(doc, 'strong', 'agr-section-title', 'RelayGateway'));
  if (relayOk) {
    const rPills = domEl(doc, 'div', 'agr-cockpit-flex');
    rPills.appendChild(createStatusPill(doc, 'ok', `v${relayOk.version}`));
    if (relayMismatch) {
      rPills.appendChild(createStatusPill(doc, 'warn', `Mismatch vs local v${localVer}`));
    }
    rHead.appendChild(rPills);
    relayCard.appendChild(rHead);
    relayCard.appendChild(
      domEl(
        doc,
        'div',
        'agr-meta-line mono',
        `RTT: ${formatMs(remote.relayRttMs)} · Uptime: ${formatDurationSec(relayOk.uptimeSec)} · RSS: ${formatBytes(relayOk.memoryRssBytes)}`,
      ),
    );
    relayCard.appendChild(
      domEl(
        doc,
        'div',
        'agr-muted agr-text-xs mono',
        `Active hosts: ${relayOk.activeHosts} · Callers: ${relayOk.activeCallers} (max ${relayOk.maxCallersPerHost}/host) · Swarm sockets: ${relayOk.activeSwarmSockets}`,
      ),
    );
    relayCard.appendChild(
      domEl(
        doc,
        'div',
        'agr-muted agr-text-xs mono',
        `Relayed: ${formatCount(relayOk.counters.framesRelayed)} frames (${formatBytes(relayOk.counters.bytesRelayed)}) · Ticket rejects: ${relayOk.counters.ticketRejects}`,
      ),
    );
  } else {
    rHead.appendChild(createStatusPill(doc, 'danger', 'Error'));
    relayCard.appendChild(rHead);
    relayCard.appendChild(
      domEl(doc, 'div', 'agr-text-xs mono', st.relay && 'error' in st.relay ? st.relay.error : 'Relay status unavailable.'),
    );
  }
  healthGrid.appendChild(relayCard);
  section.appendChild(healthGrid);

  // Counts KPIs
  const kpis = domEl(doc, 'div', 'agr-grid-kpi');
  kpis.appendChild(createKpiCard(doc, 'Registered Hosts', formatCount(st.counts.registeredHosts)));
  kpis.appendChild(createKpiCard(doc, 'Online Hosts', formatCount(st.counts.onlineHosts), undefined, 'ok'));
  kpis.appendChild(createKpiCard(doc, 'Stale Hosts', formatCount(st.counts.staleHosts), undefined, st.counts.staleHosts > 0 ? 'warn' : 'neutral'));
  kpis.appendChild(createKpiCard(doc, 'Attested Devices', formatCount(st.counts.attestedDevices)));
  kpis.appendChild(createKpiCard(doc, 'Swarms / Boards', `${st.counts.swarmRegistry} / ${st.counts.swarmBoards}`));
  kpis.appendChild(createKpiCard(doc, 'Revocations', formatCount(st.counts.revocations)));
  kpis.appendChild(createKpiCard(doc, 'Pending OAuth', formatCount(st.counts.pendingOauthSessions)));
  section.appendChild(kpis);

  // E2EE privacy note
  section.appendChild(
    domEl(
      doc,
      'div',
      'agr-muted agr-text-xs',
      'Privacy boundary: All RPC, session stream, swarm board, and hub-sync payloads remain end-to-end encrypted (E2EE). AuthBroker & RelayGateway only observe plaintext metadata (hostIds, timestamps, connection/frame/byte counts, and declared A2A interface descriptors).',
    ),
  );

  // JWKS keys table
  if (st.jwksKeys.length > 0) {
    const jwksRows = st.jwksKeys.map((k) => {
      const status = k.status ?? (k.active ? 'active' : 'retiring');
      return [
        k.kid,
        `${k.kty} / ${k.crv}`,
        createStatusPill(doc, status === 'active' ? 'ok' : 'warn', status),
      ];
    });
    section.appendChild(createSemanticTable(doc, 'AuthBroker JWKS Keys', ['Key ID (kid)', 'Type / Curve', 'Status'], jwksRows));
  }

  // Live joined hosts & relay tunnels
  const relayHostMap = new Map<string, RelayInternalHostStatus>();
  if (relayOk) {
    for (const rh of relayOk.hosts) relayHostMap.set(rh.hostId, rh);
  }
  const hostRows = st.hosts.map((h) => {
    const rh = relayHostMap.get(h.hostId);
    const maxCallers = relayOk?.maxCallersPerHost;
    const callers = rh?.callerCount ?? h.callerCount ?? 0;
    const ifaces = Array.isArray(h.supportedInterfaces)
      ? h.supportedInterfaces.map((i) => i.protocolBinding ?? i.url ?? '?').join(', ')
      : '';
    const actWrap = domEl(doc, 'div', 'agr-cockpit-flex');
    if (h.online && api.remoteRelayDisconnect) {
      const discBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Force Disconnect');
      discBtn.type = 'button';
      discBtn.setAttribute('data-action', 'hub-remote-disconnect');
      discBtn.setAttribute('data-host-id', h.hostId);
      discBtn.addEventListener('click', () => {
        openConfirmModal({
          doc,
          title: `Force disconnect ${h.label ?? h.hostId}?`,
          message: 'Drops active relay sockets for this host without revoking its identity or attestation.',
          confirmLabel: 'Force Disconnect',
          confirmTone: 'primary',
          onConfirm: async () => {
            try {
              const res = await api.remoteRelayDisconnect!({
                hostId: h.hostId,
                reason: 'operator_force_disconnect',
              });
              ctx.controller.showToast(
                res.ok ? `Disconnected ${h.hostId}.` : (res.error ?? 'Disconnect failed.'),
                res.ok ? 'ok' : 'err',
              );
              await refreshHubSectionData('remote', api, store, ctx);
            } catch (err) {
              ctx.controller.showToast(
                `Disconnect failed: ${err instanceof Error ? err.message : String(err)}`,
                'err',
              );
            }
          },
        });
      });
      actWrap.appendChild(discBtn);
    }
    if (!h.online && api.remoteDeregisterHost) {
      const deregBtn = domEl(doc, 'button', 'agr-btn agr-btn-danger agr-btn-sm', 'Deregister Stale');
      deregBtn.type = 'button';
      deregBtn.setAttribute('data-action', 'hub-remote-deregister');
      deregBtn.setAttribute('data-host-id', h.hostId);
      deregBtn.addEventListener('click', () => {
        openConfirmModal({
          doc,
          title: `Deregister stale host ${h.label ?? h.hostId}?`,
          message: 'Removes this host registration from the AuthBroker directory. It can re-enroll later.',
          confirmLabel: 'Deregister Stale',
          confirmTone: 'danger',
          onConfirm: async () => {
            try {
              const res = await api.remoteDeregisterHost!({ hostId: h.hostId });
              ctx.controller.showToast(
                res.ok ? `Deregistered ${h.hostId}.` : (res.error ?? 'Deregister failed.'),
                res.ok ? 'ok' : 'err',
              );
              await refreshHubSectionData('remote', api, store, ctx);
            } catch (err) {
              ctx.controller.showToast(
                `Deregister failed: ${err instanceof Error ? err.message : String(err)}`,
                'err',
              );
            }
          },
        });
      });
      actWrap.appendChild(deregBtn);
    }
    return [
      h.label ? `${h.label} (${h.hostId})` : h.hostId,
      createStatusPill(doc, h.online ? 'ok' : 'neutral', h.online ? 'Online' : 'Stale'),
      h.connectedAtMs ? formatEpochMs(h.connectedAtMs) : rh ? formatEpochMs(rh.connectedAtMs) : '—',
      formatEpochMs(h.lastSeenAtMs),
      maxCallers !== undefined ? `${callers} / ${maxCallers}` : String(callers),
      rh ? `${formatCount(rh.framesRelayed)} / ${formatBytes(rh.bytesRelayed)}` : '—',
      [h.a2aVersion ? `A2A ${h.a2aVersion}` : '', ifaces, h.version ? `v${h.version}` : ''].filter(Boolean).join(' · ') || '—',
      actWrap,
    ];
  });
  section.appendChild(
    hostRows.length > 0
      ? createSemanticTable(
          doc,
          'Registered Hosts & Relay Tunnels',
          ['Host', 'Status', 'Connected', 'Last Seen', 'Callers', 'Frames / Bytes', 'Interfaces / Ver', 'Actions'],
          hostRows,
        )
      : domEl(doc, 'div', 'agr-muted agr-text-xs', 'No hosts registered with this Remote Hub.'),
  );

  // Revocations & Swarm Pruning
  const mgmtGrid = domEl(doc, 'div', 'agr-cockpit-grid agr-cockpit-grid-2');

  // Un-Revoke card
  const revCard = domEl(doc, 'div', 'agr-cockpit-card');
  revCard.appendChild(domEl(doc, 'strong', 'agr-section-title', `Revocations (${st.counts.revocations})`));
  const revList = Array.isArray(st.revocations) ? st.revocations : [];
  if (revList.length > 0) {
    const rows = revList.map((r) => {
      const btn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Un-Revoke');
      btn.type = 'button';
      btn.addEventListener('click', () => triggerUnrevoke(doc, r.targetId, api, store, ctx));
      return [r.targetId, r.reason ?? '—', btn];
    });
    revCard.appendChild(createSemanticTable(doc, 'Active Revocations', ['Target ID', 'Reason', 'Action'], rows));
  }
  if (api.remoteRemoveRevocation) {
    const row = domEl(doc, 'div', 'agr-cockpit-flex');
    const inp = domEl(doc, 'input', 'agr-input mono');
    inp.type = 'text';
    inp.placeholder = 'Target hostId / deviceId to un-revoke';
    inp.value = store.hubUnrevokeDraft;
    inp.style.flex = '1 1 180px';
    inp.setAttribute('data-field-id', 'hub-unrevoke-target');
    inp.addEventListener('input', () => {
      store.hubUnrevokeDraft = inp.value;
    });
    const btn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Un-Revoke');
    btn.type = 'button';
    btn.setAttribute('data-action', 'hub-remote-unrevoke');
    btn.addEventListener('click', () => {
      const targetId = inp.value.trim();
      if (!targetId) {
        ctx.controller.showToast('Enter a target ID to un-revoke.', 'warn');
        return;
      }
      triggerUnrevoke(doc, targetId, api, store, ctx);
    });
    row.appendChild(inp);
    row.appendChild(btn);
    revCard.appendChild(row);
  }
  mgmtGrid.appendChild(revCard);

  // Prune Swarm card (only real swarmIds — never hashed relay boardScopes!)
  const swarmCard = domEl(doc, 'div', 'agr-cockpit-card');
  swarmCard.appendChild(domEl(doc, 'strong', 'agr-section-title', `Remote Swarms (${st.counts.swarmRegistry})`));
  const knownSwarms = new Map<string, string>();
  if (Array.isArray(st.swarms)) {
    for (const s of st.swarms) knownSwarms.set(s.swarmId, s.title ?? '');
  }
  if (Array.isArray(state.swarmWorkstreams)) {
    for (const s of state.swarmWorkstreams) {
      if (!knownSwarms.has(s.swarmId)) knownSwarms.set(s.swarmId, s.title ?? '');
    }
  }
  if (knownSwarms.size > 0 && api.remotePruneSwarm) {
    const rows = Array.from(knownSwarms.entries()).map(([swarmId, meta]) => {
      const btn = domEl(doc, 'button', 'agr-btn agr-btn-danger agr-btn-sm', 'Prune Swarm');
      btn.type = 'button';
      btn.setAttribute('data-action', 'hub-remote-prune-row');
      btn.setAttribute('data-swarm-id', swarmId);
      btn.addEventListener('click', () => triggerPruneSwarm(doc, swarmId, api, store, ctx));
      return [swarmId, meta || '—', btn];
    });
    swarmCard.appendChild(createSemanticTable(doc, 'Swarms', ['Swarm ID', 'Detail', 'Action'], rows));
  }
  const scopeEntries = relayOk?.swarmSocketsByScope ? Object.entries(relayOk.swarmSocketsByScope) : [];
  if (scopeEntries.length > 0) {
    const scopeRows = scopeEntries.map(([scope, count]) => [scope, `${count} active socket(s)`]);
    const scopeTable = createSemanticTable(
      doc,
      'Active Relay Swarm Scopes (SHA-256 digests, read-only)',
      ['Board Scope Digest', 'Sockets'],
      scopeRows,
    );
    scopeTable.setAttribute('data-relay-swarm-scopes', 'true');
    swarmCard.appendChild(scopeTable);
  }
  if (api.remotePruneSwarm) {
    const row = domEl(doc, 'div', 'agr-cockpit-flex');
    const inp = domEl(doc, 'input', 'agr-input mono');
    inp.type = 'text';
    inp.placeholder = 'Swarm ID to prune';
    inp.value = store.hubPruneSwarmDraft;
    inp.style.flex = '1 1 180px';
    inp.setAttribute('data-field-id', 'hub-prune-swarm');
    inp.addEventListener('input', () => {
      store.hubPruneSwarmDraft = inp.value;
    });
    const btn = domEl(doc, 'button', 'agr-btn agr-btn-danger agr-btn-sm', 'Prune Swarm');
    btn.type = 'button';
    btn.setAttribute('data-action', 'hub-remote-prune-swarm');
    btn.addEventListener('click', () => {
      const swarmId = inp.value.trim();
      if (!swarmId) {
        ctx.controller.showToast('Enter a swarm ID to prune.', 'warn');
        return;
      }
      triggerPruneSwarm(doc, swarmId, api, store, ctx);
    });
    row.appendChild(inp);
    row.appendChild(btn);
    swarmCard.appendChild(row);
  }
  mgmtGrid.appendChild(swarmCard);

  section.appendChild(mgmtGrid);
  return section;
}

function triggerUnrevoke(
  doc: Document,
  targetId: string,
  api: CockpitApi,
  store: CockpitRuntimeStore,
  ctx: FleetBoardRenderContext,
): void {
  if (!api.remoteRemoveRevocation) return;
  openConfirmModal({
    doc,
    title: `Remove revocation for ${targetId}?`,
    message: 'Restores broker access for this host/device ID on subsequent connections.',
    confirmLabel: 'Un-Revoke',
    confirmTone: 'primary',
    onConfirm: async () => {
      try {
        const res = await api.remoteRemoveRevocation!({ targetId });
        if (res.ok) store.hubUnrevokeDraft = '';
        ctx.controller.showToast(
          res.ok ? `Removed revocation for ${targetId}.` : (res.error ?? 'Un-revoke failed.'),
          res.ok ? 'ok' : 'err',
        );
        await refreshHubSectionData('remote', api, store, ctx);
      } catch (err) {
        ctx.controller.showToast(
          `Un-revoke failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      }
    },
  });
}

function triggerPruneSwarm(
  doc: Document,
  swarmId: string,
  api: CockpitApi,
  store: CockpitRuntimeStore,
  ctx: FleetBoardRenderContext,
): void {
  if (!api.remotePruneSwarm) return;
  openConfirmModal({
    doc,
    title: `Prune remote swarm ${swarmId}?`,
    message: 'Removes this swarm entry and its encrypted board state from the AuthBroker.',
    confirmLabel: 'Prune Swarm',
    confirmTone: 'danger',
    onConfirm: async () => {
      try {
        const res = await api.remotePruneSwarm!({ swarmId });
        if (res.ok) store.hubPruneSwarmDraft = '';
        ctx.controller.showToast(
          res.ok ? `Pruned swarm ${swarmId}.` : (res.error ?? 'Prune swarm failed.'),
          res.ok ? 'ok' : 'err',
        );
        await refreshHubSectionData('remote', api, store, ctx);
      } catch (err) {
        ctx.controller.showToast(
          `Prune swarm failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      }
    },
  });
}

function renderHeadscaleSection(
  doc: Document,
  api: CockpitApi,
  store: CockpitRuntimeStore,
  ctx: FleetBoardRenderContext,
): HTMLElement {
  const section = domEl(doc, 'section', 'agr-cockpit-card');
  section.setAttribute('data-hub-section', 'headscale');

  const head = domEl(doc, 'div', 'agr-cockpit-between');
  head.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Headscale Overlay Admin (Track B)'));
  const refreshBtn = domEl(
    doc,
    'button',
    'agr-btn agr-btn-sm',
    store.busy['hub:headscale'] ? 'Refreshing...' : 'Refresh',
  );
  refreshBtn.type = 'button';
  refreshBtn.disabled = Boolean(store.busy['hub:headscale']);
  refreshBtn.setAttribute('data-action', 'hub-refresh-headscale');
  refreshBtn.addEventListener('click', () => {
    void refreshHubSectionData('headscale', api, store, ctx);
  });
  head.appendChild(refreshBtn);
  section.appendChild(head);

  const hs = store.headscaleOverview;
  if (store.hubErrors['headscale']) {
    const err = domEl(doc, 'div', 'agr-cockpit-card agr-cockpit-card-danger');
    err.appendChild(domEl(doc, 'div', 'agr-text-sm', `Headscale error: ${store.hubErrors['headscale']}`));
    section.appendChild(err);
    return section;
  }
  if (!hs) {
    section.appendChild(
      domEl(
        doc,
        'div',
        'agr-muted agr-text-sm',
        api.getHeadscaleOverview
          ? (store.busy['hub:headscale'] ? 'Loading Headscale overview...' : 'Click Refresh to query Headscale.')
          : 'Headscale API is unavailable on this client.',
      ),
    );
    return section;
  }
  if (hs.configured === false) {
    const note = domEl(
      doc,
      'div',
      'agr-muted agr-text-sm',
      'Not configured — set headscaleApiKey in Pulumi / GCP Secret Manager to enable Headscale Admin API.',
    );
    note.setAttribute('data-headscale-unconfigured', 'true');
    section.appendChild(note);
    return section;
  }
  if (!hs.ok) {
    const warn = domEl(doc, 'div', 'agr-cockpit-card agr-cockpit-card-warn');
    warn.appendChild(domEl(doc, 'div', 'agr-text-sm', `Headscale error: ${hs.error}`));
    section.appendChild(warn);
    return section;
  }

  const okHs = hs as Extract<HeadscaleOverview, { ok: true }>;
  const meta = domEl(doc, 'div', 'agr-cockpit-flex');
  meta.appendChild(createStatusPill(doc, okHs.healthy ? 'ok' : 'danger', okHs.healthy ? 'Healthy' : 'Unhealthy'));
  meta.appendChild(domEl(doc, 'span', 'agr-meta-line mono', okHs.headscaleUrl));
  meta.appendChild(domEl(doc, 'span', 'agr-badge agr-badge-muted', `${okHs.nodes.length} nodes · ${okHs.routes.length} routes · ${okHs.users.length} users`));
  section.appendChild(meta);

  // Nodes table
  const nodeRows = okHs.nodes.map((n) => {
    const nodeId = String(n.id);
    const acts = domEl(doc, 'div', 'agr-cockpit-flex');
    if (api.headscaleNodeAction) {
      const expBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Expire');
      expBtn.type = 'button';
      expBtn.addEventListener('click', () => {
        openConfirmModal({
          doc,
          title: `Expire Headscale node ${n.name}?`,
          message: 'Forces the node to re-authenticate before accessing the overlay mesh.',
          confirmLabel: 'Expire',
          confirmTone: 'primary',
          onConfirm: async () => {
            try {
              const res = await api.headscaleNodeAction!({ nodeId, action: 'expire' });
              ctx.controller.showToast(
                res.ok ? `Expired node ${n.name}.` : (res.error ?? 'Expire failed.'),
                res.ok ? 'ok' : 'err',
              );
              await refreshHubSectionData('headscale', api, store, ctx);
            } catch (err) {
              ctx.controller.showToast(`Expire failed: ${err instanceof Error ? err.message : String(err)}`, 'err');
            }
          },
        });
      });
      acts.appendChild(expBtn);

      const delBtn = domEl(doc, 'button', 'agr-btn agr-btn-danger agr-btn-sm', 'Delete');
      delBtn.type = 'button';
      delBtn.addEventListener('click', () => {
        openConfirmModal({
          doc,
          title: `Delete Headscale node ${n.name}?`,
          message: 'Permanently removes this node from Headscale. The machine will need a new pre-auth key to rejoin.',
          confirmLabel: 'Delete',
          confirmTone: 'danger',
          onConfirm: async () => {
            try {
              const res = await api.headscaleNodeAction!({ nodeId, action: 'delete' });
              ctx.controller.showToast(
                res.ok ? `Deleted node ${n.name}.` : (res.error ?? 'Delete failed.'),
                res.ok ? 'ok' : 'err',
              );
              await refreshHubSectionData('headscale', api, store, ctx);
            } catch (err) {
              ctx.controller.showToast(`Delete failed: ${err instanceof Error ? err.message : String(err)}`, 'err');
            }
          },
        });
      });
      acts.appendChild(delBtn);
    }
    return [
      n.givenName && n.givenName !== n.name ? `${n.givenName} (${n.name})` : n.name,
      n.user?.name ?? '—',
      (n.ipAddresses ?? []).join(', ') || '—',
      createStatusPill(doc, n.online ? 'ok' : 'neutral', n.online ? 'Online' : (n.lastSeen ? formatTimestampShort(n.lastSeen) : 'Offline')),
      n.expiry ? formatTimestampShort(n.expiry) : 'Never',
      'redacted',
      acts,
    ];
  });
  section.appendChild(
    nodeRows.length > 0
      ? createSemanticTable(doc, 'Headscale Nodes', ['Name', 'User', 'IPs', 'Status / Last Seen', 'Expiry', 'Pre-Auth Key', 'Actions'], nodeRows)
      : domEl(doc, 'div', 'agr-muted agr-text-xs', 'No Headscale nodes found.'),
  );

  // Routes table
  const routeRows = okHs.routes.map((r) => {
    const routeId = String(r.id);
    const enabled = Boolean(r.enabled);
    const acts = domEl(doc, 'div', 'agr-cockpit-flex');
    if (api.headscaleRouteAction) {
      const nextAction = enabled ? 'disable' : 'enable';
      const btn = domEl(doc, 'button', 'agr-btn agr-btn-sm', enabled ? 'Disable' : 'Enable');
      btn.type = 'button';
      btn.addEventListener('click', () => {
        openConfirmModal({
          doc,
          title: `${enabled ? 'Disable' : 'Enable'} route ${r.prefix}?`,
          message: `Updates subnet routing for ${r.node?.name ?? 'node'} on Headscale.`,
          confirmLabel: enabled ? 'Disable' : 'Enable',
          confirmTone: enabled ? 'danger' : 'primary',
          onConfirm: async () => {
            try {
              const res = await api.headscaleRouteAction!({ routeId, action: nextAction });
              ctx.controller.showToast(
                res.ok ? `Route ${r.prefix} ${nextAction}d.` : (res.error ?? 'Route action failed.'),
                res.ok ? 'ok' : 'err',
              );
              await refreshHubSectionData('headscale', api, store, ctx);
            } catch (err) {
              ctx.controller.showToast(`Route action failed: ${err instanceof Error ? err.message : String(err)}`, 'err');
            }
          },
        });
      });
      acts.appendChild(btn);
    }
    return [
      r.prefix,
      r.node?.name ?? '—',
      r.advertised ? 'Yes' : 'No',
      createStatusPill(doc, enabled ? 'ok' : 'neutral', enabled ? (r.isPrimary ? 'Enabled (Primary)' : 'Enabled') : 'Disabled'),
      acts,
    ];
  });
  if (routeRows.length > 0) {
    section.appendChild(createSemanticTable(doc, 'Headscale Routes', ['Prefix', 'Node', 'Advertised', 'State', 'Actions'], routeRows));
  }

  // Pre-auth keys section
  const pkHead = domEl(doc, 'div', 'agr-cockpit-between');
  pkHead.appendChild(domEl(doc, 'strong', 'agr-field-label', `Pre-Auth Keys (${okHs.preauthKeys.length}) — secrets are redacted after creation`));
  const pkBtns = domEl(doc, 'div', 'agr-cockpit-flex');
  if (api.headscaleCreatePreauthKey) {
    const createBtn = domEl(doc, 'button', 'agr-btn agr-btn-primary agr-btn-sm', 'Create Pre-Auth Key');
    createBtn.type = 'button';
    createBtn.setAttribute('data-action', 'hub-headscale-create-pk');
    createBtn.addEventListener('click', () => openCreatePreauthKeyModal(doc, okHs, api, store, ctx));
    pkBtns.appendChild(createBtn);
  }
  if (api.headscaleExpirePreauthKey) {
    const expPkBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Expire Key');
    expPkBtn.type = 'button';
    expPkBtn.setAttribute('data-action', 'hub-headscale-expire-pk');
    expPkBtn.addEventListener('click', () => openExpirePreauthKeyModal(doc, okHs, api, store, ctx));
    pkBtns.appendChild(expPkBtn);
  }
  pkHead.appendChild(pkBtns);
  section.appendChild(pkHead);

  if (okHs.preauthKeys.length > 0) {
    const pkRows = okHs.preauthKeys.map((k) => {
      const userName = typeof k.user === 'string' ? k.user : k.user?.name ?? '—';
      return [
        k.prefix ?? (k.id !== undefined ? `#${k.id}` : 'redacted'),
        userName,
        [k.reusable ? 'reusable' : 'one-shot', k.ephemeral ? 'ephemeral' : 'persistent', k.used ? 'used' : 'unused'].join(', '),
        k.expiration ? formatTimestampShort(k.expiration) : '—',
        (k.aclTags ?? []).join(', ') || '—',
      ];
    });
    section.appendChild(createSemanticTable(doc, 'Pre-Auth Keys (Metadata Only)', ['Prefix / ID', 'User', 'Flags', 'Expiration', 'ACL Tags'], pkRows));
  }

  // API keys metadata table
  if (okHs.apiKeys.length > 0) {
    const akRows = okHs.apiKeys.map((k) => [
      k.prefix ?? (k.id !== undefined ? `#${k.id}` : '—'),
      k.id !== undefined ? String(k.id) : '—',
      k.expiration ? formatTimestampShort(k.expiration) : 'Never',
      k.lastSeen ? formatTimestampShort(k.lastSeen) : '—',
    ]);
    section.appendChild(createSemanticTable(doc, 'API Keys (Metadata Only)', ['Prefix', 'ID', 'Expiration', 'Last Seen'], akRows));
  }

  // Collapsible policy viewer
  if (okHs.policy !== undefined && okHs.policy !== null) {
    const details = domEl(doc, 'details', 'agr-cockpit-card');
    const summary = domEl(doc, 'summary', 'agr-details-summary agr-section-title', 'ACL Policy Viewer');
    details.appendChild(summary);
    const policyStr = typeof okHs.policy === 'string' ? okHs.policy : JSON.stringify(okHs.policy, null, 2);
    details.appendChild(domEl(doc, 'pre', 'agr-pre agr-hub-log-pre', policyStr));
    section.appendChild(details);
  }

  return section;
}

function openCreatePreauthKeyModal(
  doc: Document,
  hs: Extract<HeadscaleOverview, { ok: true }>,
  api: CockpitApi,
  store: CockpitRuntimeStore,
  ctx: FleetBoardRenderContext,
): void {
  openCockpitModal({
    doc,
    title: 'Create Headscale Pre-Auth Key',
    bodyBuilder(body, close) {
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'User'));
      const userIn = domEl(doc, 'input', 'agr-input mono');
      userIn.type = 'text';
      userIn.value = hs.users[0]?.name ?? 'default';
      body.appendChild(userIn);

      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Expiration (ISO-8601, optional)'));
      const expIn = domEl(doc, 'input', 'agr-input mono');
      expIn.type = 'text';
      expIn.placeholder = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
      body.appendChild(expIn);

      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'ACL Tags (comma-separated, optional)'));
      const tagsIn = domEl(doc, 'input', 'agr-input mono');
      tagsIn.type = 'text';
      tagsIn.placeholder = 'tag:fleet-host';
      body.appendChild(tagsIn);

      const flags = domEl(doc, 'div', 'agr-cockpit-flex');
      const reusableCb = domEl(doc, 'input');
      reusableCb.type = 'checkbox';
      const rLbl = domEl(doc, 'label', 'agr-cockpit-flex agr-text-xs');
      rLbl.appendChild(reusableCb);
      rLbl.appendChild(domEl(doc, 'span', undefined, 'Reusable'));
      flags.appendChild(rLbl);

      const ephCb = domEl(doc, 'input');
      ephCb.type = 'checkbox';
      const eLbl = domEl(doc, 'label', 'agr-cockpit-flex agr-text-xs');
      eLbl.appendChild(ephCb);
      eLbl.appendChild(domEl(doc, 'span', undefined, 'Ephemeral'));
      flags.appendChild(eLbl);
      body.appendChild(flags);

      const revealBox = domEl(doc, 'div', 'agr-stack-xs');
      body.appendChild(revealBox);

      const footer = domEl(doc, 'div', 'agr-dialog-footer');
      const cancel = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Close');
      cancel.type = 'button';
      cancel.addEventListener('click', close);
      footer.appendChild(cancel);

      const submit = domEl(doc, 'button', 'agr-btn agr-btn-primary agr-btn-sm', 'Create Key');
      submit.type = 'button';
      submit.addEventListener('click', () => {
        const user = userIn.value.trim();
        if (!user) {
          ctx.controller.showToast('User is required.', 'warn');
          return;
        }
        const aclTags = tagsIn.value
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean);
        submit.disabled = true;
        void api
          .headscaleCreatePreauthKey!({
            user,
            reusable: reusableCb.checked,
            ephemeral: ephCb.checked,
            ...(expIn.value.trim() ? { expiration: expIn.value.trim() } : {}),
            ...(aclTags.length > 0 ? { aclTags } : {}),
          })
          .then((res) => {
            if (!res.ok) {
              ctx.controller.showToast(
                'error' in res && typeof res.error === 'string' ? res.error : 'Create pre-auth key failed.',
                'err',
              );
              submit.disabled = false;
              return;
            }
            const pk = 'preAuthKey' in res && res.preAuthKey && typeof res.preAuthKey === 'object'
              ? (res.preAuthKey as { key?: string; prefix?: string })
              : undefined;
            const rawKey = pk?.key ?? '';
            revealBox.replaceChildren();
            const card = domEl(doc, 'div', 'agr-cockpit-card agr-cockpit-card-accent agr-hub-key-reveal');
            card.appendChild(
              domEl(
                doc,
                'div',
                'agr-text-xs',
                'Copy this pre-auth key now. It is displayed only once and will be redacted in future listings.',
              ),
            );
            const row = domEl(doc, 'div', 'agr-cockpit-flex');
            const code = domEl(doc, 'code', 'mono agr-truncate', rawKey || '(key omitted by server)');
            row.appendChild(code);
            if (rawKey) {
              const copyBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Copy');
              copyBtn.type = 'button';
              copyBtn.addEventListener('click', () => {
                void safeCopyText(doc, rawKey).then((ok) => {
                  ctx.controller.showToast(ok ? 'Pre-auth key copied.' : 'Copy failed.', ok ? 'ok' : 'warn');
                });
              });
              row.appendChild(copyBtn);
            }
            card.appendChild(row);
            revealBox.appendChild(card);
            void refreshHubSectionData('headscale', api, store, ctx);
          })
          .catch((err) => {
            submit.disabled = false;
            ctx.controller.showToast(
              `Create pre-auth key failed: ${err instanceof Error ? err.message : String(err)}`,
              'err',
            );
          });
      });
      footer.appendChild(submit);
      body.appendChild(footer);
    },
  });
}

function openExpirePreauthKeyModal(
  doc: Document,
  hs: Extract<HeadscaleOverview, { ok: true }>,
  api: CockpitApi,
  store: CockpitRuntimeStore,
  ctx: FleetBoardRenderContext,
): void {
  openCockpitModal({
    doc,
    title: 'Expire Headscale Pre-Auth Key',
    bodyBuilder(body, close) {
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'User'));
      const userIn = domEl(doc, 'input', 'agr-input mono');
      userIn.type = 'text';
      userIn.value = hs.users[0]?.name ?? 'default';
      body.appendChild(userIn);

      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Pre-Auth Key'));
      const keyIn = domEl(doc, 'input', 'agr-input mono');
      keyIn.type = 'password';
      keyIn.placeholder = 'Paste pre-auth key to expire';
      body.appendChild(keyIn);

      const footer = domEl(doc, 'div', 'agr-dialog-footer');
      const cancel = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Cancel');
      cancel.type = 'button';
      cancel.addEventListener('click', close);
      footer.appendChild(cancel);

      const submit = domEl(doc, 'button', 'agr-btn agr-btn-danger agr-btn-sm', 'Expire Key');
      submit.type = 'button';
      submit.addEventListener('click', () => {
        const user = userIn.value.trim();
        const key = keyIn.value.trim();
        if (!user || !key) {
          ctx.controller.showToast('Both user and key are required.', 'warn');
          return;
        }
        close();
        openConfirmModal({
          doc,
          title: `Confirm expire pre-auth key for ${user}?`,
          message: 'Expired keys can no longer register new nodes.',
          confirmLabel: 'Expire Key',
          confirmTone: 'danger',
          onConfirm: async () => {
            try {
              const res = await api.headscaleExpirePreauthKey!({ user, key });
              ctx.controller.showToast(
                res.ok ? 'Pre-auth key expired.' : (res.error ?? 'Expire key failed.'),
                res.ok ? 'ok' : 'err',
              );
              await refreshHubSectionData('headscale', api, store, ctx);
            } catch (err) {
              ctx.controller.showToast(
                `Expire key failed: ${err instanceof Error ? err.message : String(err)}`,
                'err',
              );
            }
          },
        });
      });
      footer.appendChild(submit);
      body.appendChild(footer);
    },
  });
}

/**
 * Deduplicates fetched metric buckets with an optional in-progress `liveBucket`
 * keyed by `(sourceId, bucketStartMs)`, letting `liveBucket` overwrite any matching
 * flushed bucket so counters are never double-counted.
 */
export function mergeMetricsBuckets(
  rawBuckets: readonly HubMetricsBucket[],
  liveBucket?: HubMetricsBucket | null,
): HubMetricsBucket[] {
  const byKey = new Map<string, HubMetricsBucket>();
  for (const b of rawBuckets) {
    byKey.set(`${b.sourceId}:${b.bucketStartMs}`, b);
  }
  if (liveBucket) {
    byKey.set(`${liveBucket.sourceId}:${liveBucket.bucketStartMs}`, liveBucket);
  }
  return Array.from(byKey.values());
}

function aggregateBucketsByTime(buckets: readonly HubMetricsBucket[]): HubMetricsBucket[] {
  const byStart = new Map<number, HubMetricsBucket>();
  const avgCounts = new Map<number, Record<string, number>>();
  const avgKeys = new Set(['rpcLatencyAvgMs', 'rpcLatencyP95Ms', 'relayRttAvgMs', 'directRttAvgMs']);

  for (const b of buckets) {
    const existing = byStart.get(b.bucketStartMs);
    if (!existing) {
      byStart.set(b.bucketStartMs, {
        sourceKind: b.sourceKind,
        sourceId: b.sourceId,
        bucketStartMs: b.bucketStartMs,
        metrics: { ...b.metrics },
      });
      const counts: Record<string, number> = {};
      for (const k of avgKeys) {
        if (typeof b.metrics[k] === 'number') counts[k] = 1;
      }
      avgCounts.set(b.bucketStartMs, counts);
      continue;
    }
    const counts = avgCounts.get(b.bucketStartMs)!;
    const nextMetrics: Record<string, number> = { ...(existing.metrics as Record<string, number>) };
    for (const [k, v] of Object.entries(b.metrics)) {
      if (typeof v !== 'number' || !Number.isFinite(v)) continue;
      if (k === 'rpcLatencyP95Ms') {
        nextMetrics[k] = Math.max(nextMetrics[k] ?? 0, v);
      } else if (avgKeys.has(k)) {
        const prevC = counts[k] ?? 0;
        nextMetrics[k] = ((nextMetrics[k] ?? 0) * prevC + v) / (prevC + 1);
        counts[k] = prevC + 1;
      } else {
        nextMetrics[k] = (nextMetrics[k] ?? 0) + v;
      }
    }
    byStart.set(b.bucketStartMs, {
      ...existing,
      sourceId: 'all',
      metrics: nextMetrics,
    });
  }
  return Array.from(byStart.values()).sort((a, b) => a.bucketStartMs - b.bucketStartMs);
}

function renderAnalyticsSection(
  doc: Document,
  api: CockpitApi,
  store: CockpitRuntimeStore,
  ctx: FleetBoardRenderContext,
): HTMLElement {
  const section = domEl(doc, 'section', 'agr-cockpit-card');
  section.setAttribute('data-hub-section', 'analytics');

  const head = domEl(doc, 'div', 'agr-cockpit-between');
  head.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Hub & Relay Analytics'));

  const ctrls = domEl(doc, 'div', 'agr-cockpit-flex');
  const rangeSeg = domEl(doc, 'div', 'agr-cockpit-seg');
  rangeSeg.setAttribute('role', 'group');
  rangeSeg.setAttribute('aria-label', 'Metrics range');
  for (const r of METRICS_RANGES) {
    const btn = domEl(doc, 'button', 'agr-cockpit-seg-btn', r);
    btn.type = 'button';
    btn.setAttribute('aria-pressed', String(store.hubMetricsRange === r));
    btn.setAttribute('data-action', `hub-metrics-range-${r}`);
    btn.addEventListener('click', () => {
      if (store.hubMetricsRange === r) return;
      store.hubMetricsRange = r;
      void refreshHubSectionData('analytics', api, store, ctx);
    });
    rangeSeg.appendChild(btn);
  }
  ctrls.appendChild(rangeSeg);

  const rawBuckets = store.hubMetrics?.buckets ?? [];
  const liveBucket = store.hubMetrics?.liveBucket ?? null;
  const sourceIds = new Set<string>(store.hubKnownMetricSources ?? []);
  for (const b of rawBuckets) sourceIds.add(b.sourceId);
  if (liveBucket) sourceIds.add(liveBucket.sourceId);
  if (store.hubMetricsSourceId && store.hubMetricsSourceId !== 'all') {
    sourceIds.add(store.hubMetricsSourceId);
  }

  const srcSel = domEl(doc, 'select', 'agr-select agr-select-inline');
  srcSel.setAttribute('aria-label', 'Metrics source filter');
  srcSel.setAttribute('data-field-id', 'hub-metrics-source');
  const allOpt = domEl(doc, 'option', undefined, 'All sources');
  allOpt.value = 'all';
  allOpt.selected = store.hubMetricsSourceId === 'all';
  srcSel.appendChild(allOpt);
  for (const sid of Array.from(sourceIds).sort()) {
    const opt = domEl(doc, 'option', undefined, sid);
    opt.value = sid;
    opt.selected = store.hubMetricsSourceId === sid;
    srcSel.appendChild(opt);
  }
  srcSel.addEventListener('change', () => {
    store.hubMetricsSourceId = srcSel.value || 'all';
    void refreshHubSectionData('analytics', api, store, ctx);
  });
  ctrls.appendChild(srcSel);

  const refreshBtn = domEl(
    doc,
    'button',
    'agr-btn agr-btn-sm',
    store.busy['hub:analytics'] ? 'Refreshing...' : 'Refresh',
  );
  refreshBtn.type = 'button';
  refreshBtn.disabled = Boolean(store.busy['hub:analytics']);
  refreshBtn.setAttribute('data-action', 'hub-refresh-analytics');
  refreshBtn.addEventListener('click', () => {
    void refreshHubSectionData('analytics', api, store, ctx);
  });
  ctrls.appendChild(refreshBtn);
  head.appendChild(ctrls);
  section.appendChild(head);

  if (store.hubErrors['analytics']) {
    const err = domEl(doc, 'div', 'agr-cockpit-card agr-cockpit-card-danger');
    err.appendChild(domEl(doc, 'div', 'agr-text-sm', `Metrics error: ${store.hubErrors['analytics']}`));
    section.appendChild(err);
    return section;
  }
  if (!store.hubMetrics) {
    section.appendChild(
      domEl(
        doc,
        'div',
        'agr-muted agr-text-sm',
        api.getHubMetrics
          ? (store.busy['hub:analytics'] ? 'Loading metrics...' : 'Click Refresh to load time-series metrics.')
          : 'Metrics API is unavailable on this client.',
      ),
    );
    return section;
  }
  if (store.hubMetrics.remoteError) {
    section.appendChild(
      domEl(doc, 'div', 'agr-muted agr-text-xs', `Remote metrics notice: ${store.hubMetrics.remoteError} (showing local live bucket).`),
    );
  }

  const combined = mergeMetricsBuckets(rawBuckets, liveBucket);
  const filtered =
    store.hubMetricsSourceId === 'all'
      ? aggregateBucketsByTime(combined)
      : combined
          .filter((b) => b.sourceId === store.hubMetricsSourceId)
          .sort((a, b) => a.bucketStartMs - b.bucketStartMs);

  const sumKey = (k: string) => filtered.reduce((acc, b) => acc + (Number(b.metrics[k]) || 0), 0);
  const avgKey = (k: string) => {
    const vals = filtered.map((b) => b.metrics[k]).filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
    if (vals.length === 0) return undefined;
    return vals.reduce((a, b) => a + b, 0) / vals.length;
  };
  const maxKey = (k: string) => {
    const vals = filtered.map((b) => b.metrics[k]).filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
    return vals.length === 0 ? undefined : Math.max(...vals);
  };
  const seriesOf = (k: string) => filtered.map((b) => Number(b.metrics[k] ?? 0));

  const kpis = domEl(doc, 'div', 'agr-grid-kpi');
  kpis.appendChild(createKpiCard(doc, 'IPC Requests', formatCount(sumKey('ipcRequests')), `${formatCount(sumKey('ipcErrors'))} errors`));
  kpis.appendChild(createKpiCard(doc, 'RPC Latency (avg)', formatMs(avgKey('rpcLatencyAvgMs')), `p95 max ${formatMs(maxKey('rpcLatencyP95Ms'))}`));
  kpis.appendChild(createKpiCard(doc, 'Relay / Direct RTT', formatMs(avgKey('relayRttAvgMs')), `Direct ${formatMs(avgKey('directRttAvgMs'))}`));
  kpis.appendChild(createKpiCard(doc, 'Relayed Traffic', formatBytes(sumKey('bytesRelayed')), `${formatCount(sumKey('framesRelayed'))} frames`));
  kpis.appendChild(createKpiCard(doc, 'Failovers / Rejects', `${formatCount(sumKey('transportFailovers'))} / ${formatCount(sumKey('ticketRejects'))}`));
  kpis.appendChild(createKpiCard(doc, 'Sessions', `${formatCount(sumKey('sessionsCreated'))} created`, `${formatCount(sumKey('sessionsCompleted'))} ok · ${formatCount(sumKey('sessionsFailed'))} fail`));
  section.appendChild(kpis);

  const charts = domEl(doc, 'div', 'agr-sparkline-grid');
  const addChart = (title: string, summary: string, series: readonly SparklineSeries[]) => {
    const card = domEl(doc, 'div', 'agr-sparkline-card');
    const top = domEl(doc, 'div', 'agr-cockpit-between');
    top.appendChild(domEl(doc, 'span', 'agr-field-label', title));
    top.appendChild(domEl(doc, 'span', 'agr-muted agr-text-xs mono', summary));
    card.appendChild(top);
    card.appendChild(buildSparklineSvg(doc, series, title));
    const legend = domEl(doc, 'div', 'agr-cockpit-flex agr-text-xs agr-muted');
    for (const s of series) {
      const item = domEl(doc, 'span', 'agr-cockpit-flex');
      const sw = domEl(doc, 'span', 'agr-sparkline-swatch');
      sw.style.background = s.stroke;
      item.appendChild(sw);
      item.appendChild(domEl(doc, 'span', undefined, s.label));
      legend.appendChild(item);
    }
    card.appendChild(legend);
    charts.appendChild(card);
  };

  addChart('IPC Requests & Errors', `${filtered.length} buckets`, [
    { label: 'Requests', values: seriesOf('ipcRequests'), stroke: 'var(--agr-primary, #3b82f6)' },
    { label: 'Errors', values: seriesOf('ipcErrors'), stroke: 'var(--agr-danger, #ef4444)' },
  ]);
  addChart('RPC Latency (ms)', `avg ${formatMs(avgKey('rpcLatencyAvgMs'))}`, [
    { label: 'Avg', values: seriesOf('rpcLatencyAvgMs'), stroke: 'var(--agr-primary, #3b82f6)' },
    { label: 'p95', values: seriesOf('rpcLatencyP95Ms'), stroke: 'var(--agr-warn-fg, #f59e0b)' },
  ]);
  addChart('Relay & Direct RTT (ms)', `relay ${formatMs(avgKey('relayRttAvgMs'))}`, [
    { label: 'Relay', values: seriesOf('relayRttAvgMs'), stroke: 'var(--agr-warn-fg, #f59e0b)' },
    { label: 'Direct', values: seriesOf('directRttAvgMs'), stroke: 'var(--agr-ok, #22c55e)' },
  ]);
  addChart('Transport Failovers', formatCount(sumKey('transportFailovers')), [
    { label: 'Failovers', values: seriesOf('transportFailovers'), stroke: 'var(--agr-warn-fg, #f59e0b)' },
  ]);
  addChart('Relay Bytes Relayed', formatBytes(sumKey('bytesRelayed')), [
    { label: 'Bytes', values: seriesOf('bytesRelayed'), stroke: 'var(--agr-primary, #3b82f6)' },
  ]);
  addChart('Relay Frames Relayed', `${formatCount(sumKey('framesRelayed'))} frames`, [
    { label: 'Frames', values: seriesOf('framesRelayed'), stroke: 'var(--agr-ok, #22c55e)' },
  ]);
  addChart('Ticket Rejects', formatCount(sumKey('ticketRejects')), [
    { label: 'Rejects', values: seriesOf('ticketRejects'), stroke: 'var(--agr-danger, #ef4444)' },
  ]);
  addChart('Session Outcomes', `${formatCount(sumKey('sessionsCreated'))} total`, [
    { label: 'Created', values: seriesOf('sessionsCreated'), stroke: 'var(--agr-primary, #3b82f6)' },
    { label: 'Completed', values: seriesOf('sessionsCompleted'), stroke: 'var(--agr-ok, #22c55e)' },
    { label: 'Failed', values: seriesOf('sessionsFailed'), stroke: 'var(--agr-danger, #ef4444)' },
  ]);

  section.appendChild(charts);
  return section;
}

export function renderHubDashboard(
  doc: Document,
  state: FleetOverviewState,
  api: CockpitApi,
  store: CockpitRuntimeStore,
  ctx: FleetBoardRenderContext,
): HTMLElement {
  if (!store.hubLoaded && (api.getHubDiagnostics || api.getRemoteHubStatus || api.getHeadscaleOverview || api.getHubMetrics)) {
    store.hubLoaded = true;
    void Promise.resolve().then(() => refreshHubSectionData('all', api, store, ctx));
  }

  const root = domEl(doc, 'div', 'agr-cockpit-root');
  root.setAttribute('data-hub-dashboard', 'true');

  // Top sub-navigation & Refresh All
  const topBar = domEl(doc, 'div', 'agr-cockpit-between agr-hub-subnav');
  const seg = domEl(doc, 'div', 'agr-cockpit-seg');
  seg.setAttribute('role', 'group');
  seg.setAttribute('aria-label', 'Hub dashboard sections');
  for (const s of HUB_SECTIONS) {
    const btn = domEl(doc, 'button', 'agr-cockpit-seg-btn', s.label);
    btn.type = 'button';
    btn.setAttribute('aria-pressed', String(store.hubSection === s.id));
    btn.setAttribute('data-action', `hub-section-${s.id}`);
    btn.addEventListener('click', () => {
      store.hubSection = s.id;
      ctx.controller.render();
    });
    seg.appendChild(btn);
  }
  topBar.appendChild(seg);

  const anyBusy =
    store.busy['hub:local'] ||
    store.busy['hub:remote'] ||
    store.busy['hub:headscale'] ||
    store.busy['hub:analytics'];
  const refreshAllBtn = domEl(
    doc,
    'button',
    'agr-btn agr-btn-primary agr-btn-sm',
    anyBusy ? 'Refreshing...' : 'Refresh All',
  );
  refreshAllBtn.type = 'button';
  refreshAllBtn.disabled = Boolean(anyBusy);
  refreshAllBtn.setAttribute('data-action', 'hub-refresh-all');
  refreshAllBtn.addEventListener('click', () => {
    void refreshHubSectionData('all', api, store, ctx);
  });
  topBar.appendChild(refreshAllBtn);
  root.appendChild(topBar);

  root.appendChild(renderHealthAlertsCard(doc, state.healthAlerts ?? []));

  const cur = store.hubSection;
  if (cur === 'all' || cur === 'local') {
    root.appendChild(renderLocalHubSection(doc, state, api, store, ctx));
  }
  if (cur === 'all' || cur === 'remote') {
    root.appendChild(renderRemoteHubSection(doc, state, api, store, ctx));
  }
  if (cur === 'all' || cur === 'headscale') {
    root.appendChild(renderHeadscaleSection(doc, api, store, ctx));
  }
  if (cur === 'all' || cur === 'analytics') {
    root.appendChild(renderAnalyticsSection(doc, api, store, ctx));
  }

  return root;
}
