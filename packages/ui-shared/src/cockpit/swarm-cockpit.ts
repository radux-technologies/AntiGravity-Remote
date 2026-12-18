import type { ApprovalActor, SwarmWorkstreamSnapshot } from '@ag-remote/protocol';
import {
  deriveSwarmWorkstreamsFromSessions,
  formatTimestampShort,
  isHostOnline,
} from '../components.js';
import type { FleetBoardRenderContext, FleetOverviewState } from '../types.js';
import { addArtifactComment, getConversationId, toggleConversation } from './ag2-bridge.js';
import type { CockpitApi } from './cockpit-api.js';
import { createStatusPill, domEl, openCockpitModal, svgEl } from './cockpit-dialogs.js';
import type { CockpitRuntimeStore } from './cockpit-store.js';

interface MergedSwarmPost {
  readonly source: 'local' | 'remote';
  readonly seq: number;
  readonly sender: string;
  readonly verifiedActor?: ApprovalActor | undefined;
  readonly channel: string;
  readonly text: string;
  readonly time: string;
}

function mergeSwarmBoardPosts(swarms: readonly SwarmWorkstreamSnapshot[]): MergedSwarmPost[] {
  const merged: MergedSwarmPost[] = [];
  for (const sw of swarms) {
    for (const lp of sw.localBoardPosts ?? []) {
      const lpActor = (lp as { verifiedActor?: ApprovalActor }).verifiedActor;
      merged.push({
        source: 'local',
        seq: lp.seq,
        sender: lp.agent,
        ...(lpActor !== undefined ? { verifiedActor: lpActor } : {}),
        channel: lp.channel ?? 'main',
        text: lp.text,
        time: lp.time,
      });
    }
    for (const rp of sw.distributedBoard?.posts ?? []) {
      const rpActor = (rp as { verifiedActor?: ApprovalActor }).verifiedActor;
      merged.push({
        source: 'remote',
        seq: rp.seq,
        sender: rp.senderWorker,
        ...(rpActor !== undefined ? { verifiedActor: rpActor } : {}),
        channel: rp.channel ?? 'main',
        text: rp.text,
        time: rp.time || rp.createdAt,
      });
    }
  }
  merged.sort((a, b) => Date.parse(a.time) - Date.parse(b.time) || a.seq - b.seq);
  return merged;
}

function truncateTopologyLabel(text: string, maxChars: number): string {
  return text.length > maxChars ? `${text.slice(0, maxChars - 3)}...` : text;
}

function renderTopologyGraphSvg(opts: {
  readonly doc: Document;
  readonly state: FleetOverviewState;
  readonly ctx: FleetBoardRenderContext;
}): HTMLElement {
  const { doc, state, ctx } = opts;
  const wrap = domEl(doc, 'div', 'agr-topology-wrap');

  const hosts = state.hosts.slice(0, 6);
  const extraHosts = Math.max(0, state.hosts.length - hosts.length);
  const rawSwarms = Array.isArray(state.swarmWorkstreams) ? state.swarmWorkstreams : [];
  const swarmsForTopo =
    rawSwarms.length > 0 ? rawSwarms : deriveSwarmWorkstreamsFromSessions(state);
  const flatWorkers = swarmsForTopo.flatMap((sw) =>
    (Array.isArray(sw.workers) ? sw.workers : []).map((w) => ({ swarmId: sw.swarmId, worker: w })),
  );
  const allWorkers = flatWorkers.slice(0, 8);
  const extraWorkers = Math.max(0, flatWorkers.length - allWorkers.length);
  const hostRows = hosts.length + (extraHosts > 0 ? 1 : 0);
  const workerRows = allWorkers.length + (extraWorkers > 0 ? 1 : 0);
  const rowCount = Math.max(hostRows, workerRows, 1);
  const width = 840;
  const height = Math.max(190, 56 + rowCount * 46);

  const svg = svgEl(doc, 'svg', {
    class: 'agr-topology-svg',
    viewBox: `0 0 ${width} ${height}`,
    role: 'img',
    'aria-label': 'Interactive Fleet and Swarm Topology Graph',
    'data-cockpit-topology-svg': 'true',
  });

  const addBox = (params: {
    x: number;
    y: number;
    w: number;
    h: number;
    title: string;
    subtitle: string;
    accent?: string | undefined;
    nodeId: string;
    onActivate?: () => void;
  }) => {
    const g = svgEl(doc, 'g', {
      class: 'agr-topo-node',
      tabindex: 0,
      role: 'button',
      'aria-label': `${params.title} ${params.subtitle}`,
      'data-topo-node': params.nodeId,
    });
    const rect = svgEl(doc, 'rect', {
      x: params.x,
      y: params.y,
      width: params.w,
      height: params.h,
      rx: 8,
      fill: 'var(--agr-card)',
      stroke: params.accent ?? 'var(--agr-border)',
      'stroke-width': 1.4,
    });
    const t1 = svgEl(doc, 'text', {
      x: params.x + 10,
      y: params.y + 15,
      fill: 'var(--agr-fg)',
      'font-size': 11,
      'font-weight': 600,
    });
    t1.textContent = truncateTopologyLabel(params.title, 30);
    const t2 = svgEl(doc, 'text', {
      x: params.x + 10,
      y: params.y + 29,
      fill: 'var(--agr-fg-2)',
      'font-size': 9.5,
    });
    t2.textContent = truncateTopologyLabel(params.subtitle, 34);
    const titleEl = svgEl(doc, 'title');
    titleEl.textContent = `${params.title} — ${params.subtitle}`;

    g.appendChild(rect);
    g.appendChild(t1);
    g.appendChild(t2);
    g.appendChild(titleEl);
    if (params.onActivate) {
      g.addEventListener('click', params.onActivate);
      g.addEventListener('keydown', (ev) => {
        const key = (ev as KeyboardEvent).key;
        if (key === 'Enter' || key === ' ') {
          (ev as Event).preventDefault?.();
          params.onActivate?.();
        }
      });
    }
    svg.appendChild(g);
  };

  // Column 1: Local Hub
  const hubY = Math.round(height / 2 - 20);
  addBox({
    x: 14,
    y: hubY,
    w: 150,
    h: 40,
    title: 'Local Hub',
    subtitle: `${state.hosts.length} host(s) · ${flatWorkers.length} worker(s)`,
    accent: 'var(--agr-primary)',
    nodeId: 'hub:local',
    onActivate: () => ctx.controller.selectTab('fleet'),
  });

  // Column 2: Transports + Hosts
  const hostCenters = new Map<string, { x: number; y: number }>();
  hosts.forEach((host, idx) => {
    const hy = 24 + idx * 46;
    const tr =
      state.transportSummaryByHostId[host.hostId]?.activeTransport ??
      state.transportStatusById[host.hostId]?.activeKind ??
      host.transports[0]?.kind ??
      'direct';
    const rtt = host.transportDiagnostics?.find((d) => d.transport === tr)?.rttMs;
    const status = isHostOnline(state, host);
    const online = status === 'online';

    const edge = svgEl(doc, 'line', {
      x1: 164,
      y1: hubY + 20,
      x2: 320,
      y2: hy + 19,
      stroke: online ? 'var(--agr-primary)' : 'var(--agr-border)',
      'stroke-width': 1.8,
      ...(online ? {} : { 'stroke-dasharray': '4 3' }),
    });
    svg.appendChild(edge);

    const badgeText = `${tr}${typeof rtt === 'number' ? ` (${Math.round(rtt)}ms)` : ''}`;
    const midY = Math.round((hubY + 20 + hy + 19) / 2);
    const pillW = Math.max(44, Math.min(136, Math.round(badgeText.length * 5.6 + 12)));
    const pillH = 16;
    svg.appendChild(
      svgEl(doc, 'rect', {
        x: Math.round(242 - pillW / 2),
        y: midY - pillH / 2,
        width: pillW,
        height: pillH,
        rx: 4,
        fill: 'var(--agr-bg)',
        stroke: 'var(--agr-border)',
        'stroke-width': 1,
      }),
    );
    const trBadge = svgEl(doc, 'text', {
      x: 242,
      y: midY + 3,
      'text-anchor': 'middle',
      fill: 'var(--agr-fg-2)',
      'font-size': 9,
    });
    trBadge.textContent = badgeText;
    svg.appendChild(trBadge);

    addBox({
      x: 320,
      y: hy,
      w: 205,
      h: 38,
      title: host.displayName,
      subtitle: `${host.maxAllowedMode} · ${status}`,
      accent: online ? 'var(--agr-ok)' : 'var(--agr-border)',
      nodeId: `host:${host.hostId}`,
      onActivate: () => ctx.controller.selectTab('fleet', { hostId: host.hostId }),
    });
    hostCenters.set(host.hostId, { x: 525, y: hy + 19 });
  });
  if (extraHosts > 0) {
    addBox({
      x: 320,
      y: 24 + hosts.length * 46,
      w: 205,
      h: 34,
      title: `+${extraHosts} more host(s)`,
      subtitle: 'Open Fleet tab to inspect all',
      nodeId: 'hosts:more',
      onActivate: () => ctx.controller.selectTab('fleet'),
    });
  }

  // Column 3: Swarm Workers & Multi-hop Delegation Edges
  const workerCoords = new Map<string, { x: number; y: number }>();
  allWorkers.forEach(({ worker }, idx) => {
    const wy = 24 + idx * 46;
    const fromHost = worker.hostId ? hostCenters.get(worker.hostId) : undefined;
    const startX = fromHost?.x ?? 164;
    const startY = fromHost?.y ?? hubY + 20;

    svg.appendChild(
      svgEl(doc, 'line', {
        x1: startX,
        y1: startY,
        x2: 590,
        y2: wy + 19,
        stroke: 'var(--agr-border)',
        'stroke-width': 1.5,
      }),
    );

    if (worker.sessionId) {
      workerCoords.set(worker.sessionId, { x: 590, y: wy + 19 });
    }

    addBox({
      x: 590,
      y: wy,
      w: 236,
      h: 38,
      title: `${worker.workerName} (${worker.location})`,
      subtitle: `${worker.status}${worker.role ? ` · ${worker.role}` : ''}`,
      accent:
        worker.status === 'working'
          ? 'var(--agr-primary)'
          : worker.status === 'needs_input'
            ? 'var(--agr-warn-fg)'
            : undefined,
      nodeId: `worker:${worker.workerName}`,
      onActivate: () => {
        if (worker.sessionId) {
          ctx.controller.selectTab('sessions', {
            hostId: worker.hostId,
            sessionId: worker.sessionId,
          });
        } else if (worker.conversationId && state.surface === 'sidecar') {
          void toggleConversation(worker.conversationId).then((ok) => {
            if (!ok) {
              ctx.controller.showToast('Conversation bridge requires Antigravity host.', 'warn');
            }
          });
        }
      },
    });
  });
  if (extraWorkers > 0) {
    addBox({
      x: 590,
      y: 24 + allWorkers.length * 46,
      w: 236,
      h: 34,
      title: `+${extraWorkers} more worker(s)`,
      subtitle: 'Open Sessions tab to inspect all',
      nodeId: 'workers:more',
      onActivate: () => ctx.controller.selectTab('sessions'),
    });
  }

  // Multi-hop delegation curved edges between workers
  for (const sw of swarmsForTopo) {
    for (const edge of sw.delegationEdges ?? []) {
      const src = edge.parentSessionId ? workerCoords.get(edge.parentSessionId) : undefined;
      const dst = workerCoords.get(edge.childSessionId);
      if (src && dst) {
        svg.appendChild(
          svgEl(doc, 'path', {
            d: `M ${src.x + 236} ${src.y} C ${src.x + 248} ${src.y}, ${dst.x + 248} ${dst.y}, ${dst.x + 236} ${dst.y}`,
            fill: 'none',
            stroke: 'var(--agr-warn-fg)',
            'stroke-width': 1.4,
            'stroke-dasharray': '3 3',
          }),
        );
      }
    }
  }

  wrap.appendChild(svg);
  return wrap;
}

export function renderSwarmCockpitExtension(opts: {
  readonly doc: Document;
  readonly state: FleetOverviewState;
  readonly api: CockpitApi;
  readonly store: CockpitRuntimeStore;
  readonly ctx: FleetBoardRenderContext;
}): HTMLElement {
  const { doc, state, api, store, ctx } = opts;
  const root = domEl(doc, 'div', 'agr-cockpit-root');
  root.setAttribute('data-cockpit-swarm', 'true');

  // 1. Interactive Pure-DOM SVG Topology Card
  const topoCard = domEl(doc, 'section', 'agr-cockpit-card');
  const topoHead = domEl(doc, 'div', 'agr-cockpit-between');
  topoHead.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Fleet & Swarm Topology Graph'));
  const topoActions = domEl(doc, 'div', 'agr-cockpit-flex');
  topoActions.appendChild(
    domEl(doc, 'span', 'agr-muted', 'Click any node to jump to host, remote session, or local conversation'),
  );
  const discoverSwarmsBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm agr-btn-primary', 'Discover Fleet Swarms');
  discoverSwarmsBtn.type = 'button';
  discoverSwarmsBtn.setAttribute('data-action', 'cockpit-discover-swarms');
  discoverSwarmsBtn.addEventListener('click', () => {
    void api
      .discoverSwarms(true)
      .then((res) => {
        const nextSwarms = Array.isArray(res?.swarms) ? [...res.swarms] : [];
        if (Array.isArray(res?.swarms)) {
          state.swarmWorkstreams = nextSwarms;
        }
        const discoveredCount =
          typeof res?.discoveredCount === 'number' ? res.discoveredCount : nextSwarms.length;
        ctx.controller.showToast(
          `Discovered ${discoveredCount} federated swarm(s) (${nextSwarms.length} workstream(s)).`,
          Array.isArray(res?.swarms) ? 'ok' : 'warn',
        );
        ctx.controller.render();
      })
      .catch((err) => {
        ctx.controller.showToast(
          `Swarm discovery failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      });
  });
  topoActions.appendChild(discoverSwarmsBtn);
  topoHead.appendChild(topoActions);
  topoCard.appendChild(topoHead);
  topoCard.appendChild(renderTopologyGraphSvg({ doc, state, ctx }));
  root.appendChild(topoCard);

  // 2. Unified Local + Remote E2EE Board Feed & Human Composer
  const rawSwarms = Array.isArray(state.swarmWorkstreams) ? state.swarmWorkstreams : [];
  const swarms =
    rawSwarms.length > 0 ? rawSwarms : deriveSwarmWorkstreamsFromSessions(state);
  if (!store.swarmComposerSwarmId && swarms.length > 0) {
    store.swarmComposerSwarmId = swarms[0]!.swarmId;
  }

  const allMerged = mergeSwarmBoardPosts(swarms);
  const channels = new Set<string>(['main']);
  for (const p of allMerged) channels.add(p.channel);

  const boardCard = domEl(doc, 'section', 'agr-cockpit-card');
  const boardHead = domEl(doc, 'div', 'agr-cockpit-between');
  boardHead.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Unified Swarm Feed & Human E2EE Board'));

  const boardFilters = domEl(doc, 'div', 'agr-cockpit-flex');
  const chanFilterSel = domEl(doc, 'select', 'agr-select agr-select-inline');
  chanFilterSel.setAttribute('aria-label', 'Filter swarm feed by channel');
  chanFilterSel.setAttribute('data-field-id', 'cockpit-swarm-channel-filter');
  const allChanOpt = domEl(doc, 'option', undefined, 'All channels');
  allChanOpt.value = 'all';
  allChanOpt.selected = store.swarmChannelFilter === 'all';
  chanFilterSel.appendChild(allChanOpt);
  for (const ch of Array.from(channels).sort()) {
    const opt = domEl(doc, 'option', undefined, `#${ch}`);
    opt.value = ch;
    opt.selected = store.swarmChannelFilter === ch;
    chanFilterSel.appendChild(opt);
  }
  chanFilterSel.addEventListener('change', () => {
    store.swarmChannelFilter = chanFilterSel.value || 'all';
    ctx.controller.render();
  });
  boardFilters.appendChild(chanFilterSel);

  const filterSeg = domEl(doc, 'div', 'agr-cockpit-seg');
  filterSeg.setAttribute('role', 'group');
  filterSeg.setAttribute('aria-label', 'Filter swarm feed source');
  for (const [val, lbl] of [
    ['unified', 'Unified'],
    ['local', 'Local'],
    ['remote', 'Remote E2EE'],
  ] as const) {
    const b = domEl(doc, 'button', 'agr-cockpit-seg-btn', lbl);
    b.type = 'button';
    b.setAttribute('aria-pressed', store.swarmFeedFilter === val ? 'true' : 'false');
    b.setAttribute('data-action', `swarm-feed-${val}`);
    b.addEventListener('click', () => {
      store.swarmFeedFilter = val;
      ctx.controller.render();
    });
    filterSeg.appendChild(b);
  }
  boardFilters.appendChild(filterSeg);
  boardHead.appendChild(boardFilters);
  boardCard.appendChild(boardHead);

  // Merged posts table / list
  const merged = allMerged.filter((post) => {
    if (store.swarmFeedFilter !== 'unified' && post.source !== store.swarmFeedFilter) return false;
    if (store.swarmChannelFilter !== 'all' && post.channel !== store.swarmChannelFilter) return false;
    return true;
  });

  if (merged.length === 0) {
    boardCard.appendChild(domEl(doc, 'div', 'agr-muted', 'No board posts match the current filter yet.'));
  } else {
    const list = domEl(doc, 'div', 'agr-stack-xs');
    for (const post of merged.slice(-40)) {
      const row = domEl(doc, 'div', 'agr-step-row');
      const rHead = domEl(doc, 'div', 'agr-cockpit-between');
      const left = domEl(doc, 'div', 'agr-cockpit-flex');
      left.appendChild(
        createStatusPill(
          doc,
          post.source === 'remote' ? 'ok' : 'neutral',
          post.source === 'remote' ? 'Remote E2EE' : 'Local',
        ),
      );
      left.appendChild(domEl(doc, 'span', 'mono', `#${post.channel}`));
      left.appendChild(domEl(doc, 'strong', 'mono', post.sender));
      if (post.verifiedActor === 'human_sidecar' || post.verifiedActor === 'human_mcp_app' || post.verifiedActor === 'human_cli') {
        left.appendChild(createStatusPill(doc, 'warn', 'Human Operator'));
      } else if (post.source === 'remote') {
        left.appendChild(createStatusPill(doc, 'neutral', '[UNTRUSTED REMOTE]'));
      }
      rHead.appendChild(left);
      rHead.appendChild(domEl(doc, 'span', 'agr-muted mono', `#${post.seq} · ${formatTimestampShort(post.time)}`));
      row.appendChild(rHead);
      row.appendChild(domEl(doc, 'div', 'agr-cockpit-min0', post.text));
      list.appendChild(row);
    }
    boardCard.appendChild(list);
  }

  // Human @mention / @#channel E2EE Board Composer
  const composerWrap = domEl(doc, 'div', 'agr-stack-xs');
  composerWrap.appendChild(domEl(doc, 'span', 'agr-field-label', 'Post to Swarm E2EE Board ([Human Operator])'));
  const targetRow = domEl(doc, 'div', 'agr-cockpit-flex');

  const swarmSel = domEl(doc, 'select', 'agr-select');
  swarmSel.setAttribute('data-field-id', 'cockpit-swarm-select');
  if (swarms.length === 0) {
    const emptyOpt = domEl(doc, 'option', undefined, '(No active swarms)');
    emptyOpt.value = '';
    swarmSel.appendChild(emptyOpt);
  } else {
    for (const sw of swarms) {
      const opt = domEl(doc, 'option', undefined, `${sw.title} (${sw.swarmId})`);
      opt.value = sw.swarmId;
      opt.selected = store.swarmComposerSwarmId === sw.swarmId;
      swarmSel.appendChild(opt);
    }
  }
  swarmSel.addEventListener('change', () => {
    store.swarmComposerSwarmId = swarmSel.value;
    ctx.controller.render();
  });
  targetRow.appendChild(swarmSel);

  const chanInput = domEl(doc, 'input', 'agr-input mono');
  chanInput.type = 'text';
  chanInput.placeholder = 'Channel (default: main)';
  chanInput.value = store.swarmComposerChannel;
  chanInput.setAttribute('data-field-id', 'cockpit-swarm-channel');
  chanInput.addEventListener('input', () => {
    store.swarmComposerChannel = chanInput.value;
  });
  targetRow.appendChild(chanInput);
  composerWrap.appendChild(targetRow);

  const msgBox = domEl(doc, 'textarea', 'agr-code-textarea');
  msgBox.style.minHeight = '70px';
  msgBox.placeholder = 'Type @worker or @all board message...';
  msgBox.value = store.swarmComposerText;
  msgBox.setAttribute('data-field-id', 'cockpit-swarm-message');
  msgBox.addEventListener('input', () => {
    store.swarmComposerText = msgBox.value;
  });
  composerWrap.appendChild(msgBox);

  const sendRow = domEl(doc, 'div', 'agr-cockpit-flex');
  const postBtn = domEl(
    doc,
    'button',
    'agr-btn agr-btn-primary agr-btn-sm',
    store.busy['swarm:post'] ? 'Posting...' : 'Post to E2EE Board',
  );
  postBtn.type = 'button';
  postBtn.setAttribute('data-action', 'cockpit-swarm-post');
  postBtn.disabled = Boolean(store.busy['swarm:post']) || !store.swarmComposerSwarmId;
  postBtn.addEventListener('click', () => {
    const msg = store.swarmComposerText.trim();
    if (!msg) {
      ctx.controller.showToast('Enter a swarm message first.', 'warn');
      return;
    }
    store.busy['swarm:post'] = true;
    ctx.controller.render();
    void api
      .postSwarmBoardMessage(store.swarmComposerSwarmId, {
        message: msg,
        channel: store.swarmComposerChannel.trim() || 'main',
      })
      .then(() => {
        store.swarmComposerText = '';
        ctx.controller.showToast('Posted E2EE swarm message.', 'ok');
        void ctx.controller.refreshSwarmWorkstreams();
      })
      .catch((err) => {
        ctx.controller.showToast(
          `Swarm post failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      })
      .finally(() => {
        store.busy['swarm:post'] = false;
        ctx.controller.render();
      });
  });
  sendRow.appendChild(postBtn);
  composerWrap.appendChild(sendRow);
  boardCard.appendChild(composerWrap);
  root.appendChild(boardCard);

  // 3. Local Worker & Coordinator Bridge Actions (Sidecar-only)
  if (state.surface !== 'sidecar') {
    const hint = domEl(
      doc,
      'div',
      'agr-muted agr-text-xs',
      'Open the Remote Fleet Aux Pane sidecar for AG2 runtime controls.',
    );
    hint.setAttribute('data-mcp-sidecar-hint', 'true');
    root.appendChild(hint);
    return root;
  }

  const localConvs = new Set<string>();
  const currentConvId = getConversationId();
  if (currentConvId) localConvs.add(currentConvId);
  for (const sw of swarms) {
    for (const w of Array.isArray(sw.workers) ? sw.workers : []) {
      if (w.location === 'local' && w.conversationId) {
        localConvs.add(w.conversationId);
      }
    }
  }

  const localCard = domEl(doc, 'section', 'agr-cockpit-card');
  localCard.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Local Antigravity Coordinator & Workers'));
  const localActions = domEl(doc, 'div', 'agr-cockpit-flex');

  const convList = [...localConvs];
  const convSel = domEl(doc, 'select', 'agr-select');
  convSel.setAttribute('aria-label', 'Target local conversation');
  convSel.setAttribute('data-field-id', 'cockpit-swarm-conv');
  if (convList.length === 0) {
    const opt = domEl(doc, 'option', undefined, 'No local conversation detected');
    opt.value = '';
    convSel.appendChild(opt);
  } else {
    if (!store.swarmSelectedConvId || !convList.includes(store.swarmSelectedConvId)) {
      store.swarmSelectedConvId = convList[0]!;
    }
    for (const cid of convList) {
      const opt = domEl(doc, 'option', undefined, cid);
      opt.value = cid;
      opt.selected = store.swarmSelectedConvId === cid;
      convSel.appendChild(opt);
    }
  }
  convSel.addEventListener('change', () => {
    store.swarmSelectedConvId = convSel.value;
  });
  localActions.appendChild(convSel);

  const openConvBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Open Conversation');
  openConvBtn.type = 'button';
  openConvBtn.disabled = convList.length === 0;
  openConvBtn.addEventListener('click', () => {
    if (!convSel.value) return;
    void toggleConversation(convSel.value).then((ok) => {
      if (!ok) ctx.controller.showToast('Sidecar conversation bridge is available inside Antigravity.', 'warn');
    });
  });
  localActions.appendChild(openConvBtn);

  const draftPillBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm agr-btn-primary', 'Draft Pill to Coordinator');
  draftPillBtn.type = 'button';
  draftPillBtn.setAttribute('data-action', 'cockpit-draft-coordinator-pill');
  draftPillBtn.addEventListener('click', () => {
    const summaryText = `Swarm status: ${swarms.length} active workstream(s), ${state.pendingApprovals.length} pending approval(s).`;
    void addArtifactComment({
      uri: 'sidecar://antigravity-remote/fleet_board/',
      pageTitle: 'Remote Fleet Cockpit',
      comment: summaryText,
      ...(convSel.value ? { fallbackConversationId: convSel.value } : {}),
    }).then((ok) => {
      ctx.controller.showToast(
        ok ? 'Attached draft pill to coordinator composer.' : 'Artifact comment bridge unavailable outside Antigravity.',
        ok ? 'ok' : 'warn',
      );
    });
  });
  localActions.appendChild(draftPillBtn);

  const nudgeBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Confirmed Direct Nudge');
  nudgeBtn.type = 'button';
  nudgeBtn.setAttribute('data-action', 'cockpit-open-nudge-modal');
  nudgeBtn.addEventListener('click', () => {
    openCockpitModal({
      doc,
      title: 'Confirm Direct Coordinator Nudge',
      closedBy: 'none',
      bodyBuilder: (body, close) => {
        body.appendChild(
          createStatusPill(
            doc,
            'warn',
            'Sends a user-attributed message directly into the local Antigravity conversation.',
          ),
        );
        const cidInput = domEl(doc, 'input', 'agr-input mono');
        cidInput.type = 'text';
        cidInput.placeholder = 'Conversation UUID or v1/... ID';
        cidInput.value = convSel.value || '';
        body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Target Conversation ID'));
        body.appendChild(cidInput);

        const textEl = domEl(doc, 'textarea', 'agr-code-textarea');
        textEl.placeholder = 'Message to send to coordinator...';
        body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Message'));
        body.appendChild(textEl);

        const footer = domEl(doc, 'div', 'agr-dialog-footer');
        const cancelBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Cancel');
        cancelBtn.type = 'button';
        cancelBtn.addEventListener('click', close);
        footer.appendChild(cancelBtn);

        const sendConfirm = domEl(doc, 'button', 'agr-btn agr-btn-primary agr-btn-sm', 'Send Direct Nudge');
        sendConfirm.type = 'button';
        sendConfirm.setAttribute('data-action', 'cockpit-confirm-nudge');
        sendConfirm.addEventListener('click', () => {
          void api
            .nudgeCoordinator({
              conversationId: cidInput.value.trim(),
              message: textEl.value,
              title: 'Fleet Cockpit Nudge',
              confirmDirectSend: true,
            })
            .then(() => {
              close();
              ctx.controller.showToast('Sent direct coordinator nudge.', 'ok');
            })
            .catch((err) => {
              ctx.controller.showToast(
                `Nudge rejected: ${err instanceof Error ? err.message : String(err)}`,
                'err',
              );
            });
        });
        footer.appendChild(sendConfirm);
        body.appendChild(footer);
      },
    });
  });
  localActions.appendChild(nudgeBtn);

  localCard.appendChild(localActions);
  root.appendChild(localCard);

  return root;
}
