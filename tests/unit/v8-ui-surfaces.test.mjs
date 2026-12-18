import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = resolve(fileURLToPath(import.meta.url), '..');
const REPO_ROOT = resolve(__dirname, '..', '..');

const uiShared = await import(
  new URL('../../packages/ui-shared/dist/index.js', import.meta.url)
);
const mcpFleet = await import(
  new URL('../../packages/ui-mcp-app/dist/fleet.js', import.meta.url)
);
const sidecarFrontend = await import(
  new URL('../../packages/sidecar-board/dist/frontend.js', import.meta.url)
);
const sidecarClient = await import(
  new URL('../../packages/sidecar-board/dist/cockpit/cockpit-client.js', import.meta.url)
);

function createFakeDom() {
  let htmlWrites = 0;
  class FakeEl {
    constructor(tag) {
      this.tagName = tag.toUpperCase();
      this.id = '';
      this.className = '';
      this.textContent = '';
      this.title = '';
      this.attrs = new Map();
      this.children = [];
      this.parentNode = null;
      this.style = { getPropertyValue: () => '' };
      this.dataset = {};
      this.disabled = false;
      this.type = '';
      this.value = '';
      this.checked = false;
      this.selected = false;
      this.open = false;
      this.tabIndex = 0;
      this.scrollLeft = 0;
      this.scrollTop = 0;
      this.scrollWidth = 0;
      this.clientWidth = 0;
      this.scrollHeight = 0;
      this.listeners = new Map();
      this.classList = {
        contains: (c) => this.className.split(/\s+/).includes(c),
        toggle: (c, force) => {
          const set = new Set(this.className.split(/\s+/).filter(Boolean));
          if (force === undefined ? !set.has(c) : force) set.add(c);
          else set.delete(c);
          this.className = [...set].join(' ');
        },
      };
    }
    set innerHTML(_v) {
      htmlWrites += 1;
      throw new Error('Forbidden HTML write');
    }
    set outerHTML(_v) {
      htmlWrites += 1;
      throw new Error('Forbidden HTML write');
    }
    insertAdjacentHTML() {
      htmlWrites += 1;
      throw new Error('Forbidden HTML insert');
    }
    setAttribute(k, v) {
      this.attrs.set(k, String(v));
      if (k === 'id') this.id = String(v);
      if (k === 'class') this.className = String(v);
    }
    removeAttribute(k) {
      this.attrs.delete(k);
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    appendChild(c) {
      if (c && typeof c === 'object') c.parentNode = this;
      this.children.push(c);
      return c;
    }
    remove() {
      if (!this.parentNode) return;
      this.parentNode.children = this.parentNode.children.filter((x) => x !== this);
      this.parentNode = null;
    }
    replaceChildren(...ns) {
      for (const c of this.children) {
        if (c && typeof c === 'object') c.parentNode = null;
      }
      this.children = [];
      for (const n of ns) this.appendChild(n);
    }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, []);
      this.listeners.get(ev).push(fn);
    }
    removeEventListener(ev, fn) {
      const list = this.listeners.get(ev);
      if (list) this.listeners.set(ev, list.filter((x) => x !== fn));
    }
    async click() {
      for (const fn of this.listeners.get('click') ?? []) {
        await fn({ target: this, preventDefault() {}, stopPropagation() {} });
      }
    }
    emit(ev, payload = {}) {
      for (const fn of this.listeners.get(ev) ?? []) {
        fn({ target: this, preventDefault() {}, ...payload });
      }
    }
    focus() {
      if (this.ownerDocument) this.ownerDocument.activeElement = this;
    }
    get allText() {
      return [this.textContent, ...this.children.map((c) => c.allText ?? '')].join(' ');
    }
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] ?? null;
    }
    querySelectorAll(sel) {
      const out = [];
      const attrMatch = /^([a-z0-9]*)?\[([^=\]]+)(?:="([^"]*)")?\]$/i.exec(sel.trim());
      const visit = (n) => {
        for (const c of n.children ?? []) {
          if (!c.tagName) continue;
          let hit = false;
          if (sel.startsWith('.')) {
            hit = c.classList.contains(sel.slice(1));
          } else if (sel.startsWith('#')) {
            hit = c.id === sel.slice(1);
          } else if (attrMatch) {
            const [, tag, attr, val] = attrMatch;
            const tagOk = !tag || c.tagName === tag.toUpperCase();
            const cur = c.getAttribute(attr);
            hit = tagOk && (val === undefined ? cur !== null : cur === val);
          } else {
            hit = c.tagName === sel.toUpperCase();
          }
          if (hit) out.push(c);
          visit(c);
        }
      };
      visit(this);
      return out;
    }
    closest() {
      return null;
    }
  }
  const doc = {
    activeElement: null,
    documentElement: null,
    body: null,
    metaNonce: null,
    createElement(t) {
      const n = new FakeEl(t);
      n.ownerDocument = doc;
      return n;
    },
    createElementNS(_ns, t) {
      const n = new FakeEl(t);
      n.ownerDocument = doc;
      return n;
    },
    createTextNode(t) {
      const n = new FakeEl('#text');
      n.textContent = String(t);
      return n;
    },
    getElementById(id) {
      return doc.body.querySelector(`#${id}`);
    },
    querySelector(sel) {
      if (sel === 'meta[name="ag-ui-nonce"]') {
        return doc.metaNonce ? { getAttribute: () => doc.metaNonce } : null;
      }
      return doc.body.querySelector(sel) ?? doc.documentElement.querySelector(sel);
    },
    addEventListener() {},
    removeEventListener() {},
  };
  doc.documentElement = doc.createElement('html');
  doc.body = doc.createElement('body');
  doc.documentElement.appendChild(doc.body);
  const root = doc.createElement('div');
  doc.body.appendChild(root);
  return { doc, root, getHtmlWrites: () => htmlWrites };
}

function makeHost(id = 'host-1', overrides = {}) {
  return {
    hostId: id,
    displayName: `Host ${id}`,
    daemonVersion: '7.0.0',
    maxAllowedMode: 'sandbox_auto',
    activeSessions: 0,
    pendingCreations: 0,
    resources: { platform: 'linux', arch: 'x64', cpuCount: 4, memoryBytes: 8e9, freeMemoryBytes: 4e9 },
    drivers: [{ kind: 'agy-acp', version: '1.0', available: true }],
    transports: [{ kind: 'overlay-https', endpoint: 'https://100.64.0.2:8443' }],
    workspaces: [{ id: 'ws-main', rootPath: '/repo', isGitRepo: true, maxAllowedMode: 'sandbox_auto', allowTurbo: false, allowedIsolations: ['worktree'] }],
    ...overrides,
  };
}

function makeSession(id = 'sess-1', overrides = {}) {
  return {
    sessionId: id,
    hostId: 'host-1',
    lifecycle: 'running',
    driverKind: 'agy-acp',
    effectiveMode: 'bridged',
    workspaceId: 'ws-main',
    isolationMode: 'worktree',
    queuedCount: 0,
    notInherited: [],
    inputNeeded: [],
    origin: { depth: 0 },
    updatedAt: new Date().toISOString(),
    ...overrides,
  };
}

describe('v8 UI Surfaces, Hub Dashboard & QA fixes', () => {
  it('registers 7 tabs with hub after fleet across shared, MCP App, and sidecar', () => {
    assert.deepEqual(uiShared.TAB_ORDER, [
      'fleet',
      'hub',
      'swarm',
      'sessions',
      'approvals',
      'setup',
      'audit',
    ]);
    assert.equal(mcpFleet.isValidTab('hub'), true);
    assert.equal(mcpFleet.isValidTab('unknown'), false);
    assert.equal(sidecarFrontend.parseSidecarQueryParams('?tab=hub').tab, 'hub');
  });

  it('sends _uiSessionNonce in both arguments and params._meta for app_* tools', async () => {
    const prevDoc = globalThis.document;
    const { doc } = createFakeDom();
    doc.metaNonce = 'nonce-secret-123';
    globalThis.document = doc;
    try {
      const seen = [];
      const fakeApp = {
        async callServerTool(params) {
          seen.push(params);
          return { structuredContent: { ok: true, lines: [] } };
        },
        getHostCapabilities: () => ({}),
      };
      const api = mcpFleet.createMcpCockpitApi(fakeApp);
      await api.getHubLogs({ lines: 50 });
      assert.equal(seen.length, 1);
      assert.equal(seen[0].name, 'app_get_hub_logs');
      assert.deepEqual(seen[0].arguments, { lines: 50, _uiSessionNonce: 'nonce-secret-123' });
      assert.deepEqual(seen[0]._meta, { uiSessionNonce: 'nonce-secret-123' });
    } finally {
      if (prevDoc === undefined) delete globalThis.document;
      else globalThis.document = prevDoc;
    }
  });

  it('classifies MCP display surface without mislabeling displayMode:inline lacking maxHeight', () => {
    const withCaps = { canSendMessage: true, canUpdateModelContext: true };
    const noCaps = { canSendMessage: false, canUpdateModelContext: false };
    assert.equal(
      mcpFleet.detectMcpDisplaySurface({ displayMode: 'inline', containerDimensions: { width: 600 } }, withCaps),
      'aux_pane',
    );
    assert.equal(
      mcpFleet.detectMcpDisplaySurface({ displayMode: 'inline', containerDimensions: { maxHeight: 500 } }, withCaps),
      'inline',
    );
    assert.equal(
      mcpFleet.detectMcpDisplaySurface({ displayMode: 'inline' }, noCaps),
      'global',
    );
    assert.equal(
      mcpFleet.detectMcpDisplaySurface({ displayMode: 'fullscreen' }, withCaps),
      'global',
    );
  });

  it('does not default unknown hosts to online and honors hostStatusById / connected', () => {
    const state = uiShared.createInitialFleetState('sidecar');
    const h1 = makeHost('h1');
    const h2 = makeHost('h2');
    const h3 = makeHost('h3');
    uiShared.applyFleetStateSnapshot(state, {
      hosts: [h1, h2, h3],
      sessions: [],
      pendingApprovals: [],
      hostStatusById: { h1: 'online' },
      transportStatus: { h2: { connected: false } },
      cursors: {},
    });
    assert.equal(uiShared.isHostOnline(state, h1), 'online');
    assert.equal(uiShared.isHostOnline(state, h2), 'offline');
    assert.equal(uiShared.isHostOnline(state, h3), 'unknown');
  });

  it('labels unverified JWS signatures as JWS Signed (unverified) until verified', () => {
    const { doc } = createFakeDom();
    const state = uiShared.createInitialFleetState('sidecar');
    uiShared.applyFleetStateSnapshot(state, {
      hosts: [makeHost('h1')],
      sessions: [],
      pendingApprovals: [],
      agentCardsByHostId: { h1: { name: 'h1', signatures: [{ protected: 'x', signature: 'y' }] } },
      cursors: {},
    });
    assert.equal(state.agentCardsByHostId.h1.verified, false);
    const unv = uiShared.renderJwsVerifiedBadge(doc, undefined, false);
    assert.equal(unv.textContent, 'JWS Signed (unverified)');
    assert.equal(unv.getAttribute('data-a2a-jws-verified'), 'false');
    const ver = uiShared.renderJwsVerifiedBadge(doc, 'kid-1', true);
    assert.equal(ver.textContent, 'JWS Verified');
    assert.equal(ver.getAttribute('data-a2a-jws-verified'), 'true');
  });

  it('propagates boolean false from window.sidecar.ui bridge calls', async () => {
    const prevWin = globalThis.window;
    globalThis.window = {
      sidecar: {
        ui: {
          toggleConversation: async () => false,
          addArtifactComment: async () => ({ ok: false }),
          toggleAuxPane: async () => true,
        },
      },
    };
    try {
      assert.equal(await uiShared.toggleConversation('c1'), false);
      assert.equal(await uiShared.addArtifactComment({ uri: 'u', comment: 'c' }), false);
      assert.equal(await uiShared.openAuxPaneFileView('/tmp/a'), true);
    } finally {
      if (prevWin === undefined) delete globalThis.window;
      else globalThis.window = prevWin;
    }
  });

  it('hides sidecar-only controls on MCP App and gates Hand Off to Chat on capability + res.ok', async () => {
    const { doc } = createFakeDom();
    const toasts = [];
    const ctx = { controller: { render() {}, showToast(t, k) { toasts.push({ t, k }); }, refresh: async () => {}, selectTab() {}, refreshSwarmWorkstreams: async () => {} } };
    const store = uiShared.createCockpitRuntimeStore();
    const state = uiShared.createInitialFleetState('mcp_app', {
      capabilities: { canSendMessage: false, canUpdateModelContext: false, isGlobalView: true },
    });
    state.hosts = [makeHost('host-1')];
    state.sessions = [makeSession('sess-1', { supportsSteer: false })];
    state.selectedSessionId = 'sess-1';
    const api = {
      handoffToChat: async () => ({ ok: false, error: 'no chat' }),
      getAg2Health: async () => ({ available: false, pluginFound: false, mcpServers: [], sidecars: [], drift: { staleFiles: [], syncRecommended: false } }),
    };

    const sessEl = uiShared.renderSessionCockpitExtension({ doc, state, api, store, ctx });
    assert.equal(sessEl.querySelector('[data-action="cockpit-handoff-chat"]'), null);
    assert.equal(sessEl.querySelector('[data-action="cockpit-attach-summary"]'), null);
    assert.equal(sessEl.querySelector('[data-action="cockpit-open-aux-pane"]'), null);

    const swarmEl = uiShared.renderSwarmCockpitExtension({ doc, state, api, store, ctx });
    assert.equal(swarmEl.querySelector('[data-action="cockpit-open-nudge-modal"]'), null);
    assert.ok(swarmEl.querySelector('[data-mcp-sidecar-hint="true"]'));

    const setupEl = uiShared.renderSetupCockpitExtension({ doc, state, api, store, ctx });
    assert.equal(setupEl.querySelector('[data-ag2-inspector="true"]'), null);

    // Enable sendMessage and ensure ok:false does NOT emit green 'ok' toast
    state.capabilities = { canSendMessage: true, canUpdateModelContext: false, isGlobalView: false };
    const sessEl2 = uiShared.renderSessionCockpitExtension({ doc, state, api, store, ctx });
    const handoffBtn = sessEl2.querySelector('[data-action="cockpit-handoff-chat"]');
    assert.ok(handoffBtn);
    await handoffBtn.click();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(toasts[0]?.k, 'warn');
  });

  it('respects session capability flags, sets aria-pressed cleanly, and prepends older history', async () => {
    const caps = uiShared.getDriverCapabilities({ driverKind: 'agy-acp', supportsSteer: false, supportsFork: true, supportsModeSwitch: false });
    assert.deepEqual(caps, { steer: false, fork: true, modeSwitch: false });

    const { doc } = createFakeDom();
    const ctx = { controller: { render() {}, showToast() {} } };
    const store = uiShared.createCockpitRuntimeStore();
    const state = uiShared.createInitialFleetState('sidecar');
    state.hosts = [makeHost('host-1')];
    state.sessions = [makeSession('sess-1', { supportsSteer: false })];
    state.selectedSessionId = 'sess-1';
    const sc = uiShared.getOrCreateSessionControls(store, 'sess-1');
    sc.sendMode = 'steer';
    sc.historyEvents = [{ eventSeq: 10, type: 'turn.completed', timestamp: new Date().toISOString() }];
    sc.historyHasMore = true;
    sc.historyOldestSeq = 10;

    const api = {
      getSessionHistory: async () => ({
        events: [{ eventSeq: 8, type: 'turn.started', timestamp: new Date().toISOString() }],
        hasMore: false,
        oldestSeq: 8,
      }),
    };
    const el1 = uiShared.renderSessionCockpitExtension({ doc, state, api, store, ctx });
    const segBtns = el1.querySelectorAll('.agr-cockpit-seg-btn');
    assert.equal(segBtns[0].getAttribute('aria-pressed'), 'true');
    assert.equal(segBtns[1].getAttribute('aria-pressed'), 'false');

    await el1.querySelector('[data-action="cockpit-load-history"]').click();
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(sc.historyEvents.map((e) => e.eventSeq), [8, 10]);
    const el2 = uiShared.renderSessionCockpitExtension({ doc, state, api, store, ctx });
    assert.equal(el2.querySelector('[data-action="cockpit-load-history"]').disabled, true);
  });

  it('renders Hub Management Dashboard (4 sections, 6 new alerts, sparklines with 0/1/N points, zero HTML injection)', () => {
    const { doc, getHtmlWrites } = createFakeDom();
    // Sparklines with 0, 1, and 3 points
    const s0 = uiShared.buildSparklineSvg(doc, [{ label: 'a', values: [], stroke: '#fff' }], 'empty');
    assert.ok(s0.allText.includes('No data'));
    const s1 = uiShared.buildSparklineSvg(doc, [{ label: 'a', values: [42], stroke: '#fff' }], 'one');
    assert.equal(s1.querySelectorAll('circle').length, 1);
    const s3 = uiShared.buildSparklineSvg(doc, [{ label: 'a', values: [1, 5, 3], stroke: '#fff' }], 'three');
    assert.equal(s3.querySelectorAll('polyline').length, 1);

    const state = uiShared.createInitialFleetState('sidecar');
    const newKinds = [
      'local_host_daemon_stopped',
      'broker_version_mismatch',
      'legacy_peer_missing_owner_identity',
      'low_disk_space',
      'competing_auto_rollout_hubs',
      'hub_sync_conflict',
    ];
    state.healthAlerts = newKinds.map((kind) => ({ kind, severity: 'warn', message: `Alert ${kind}` }));
    const store = uiShared.createCockpitRuntimeStore();
    store.hubLoaded = true;
    store.hubDiagnostics = {
      pid: 1234,
      uptimeSec: 120,
      startedAtMs: Date.now() - 120_000,
      version: '7.0.0',
      nodeVersion: 'v22.0.0',
      memoryRssBytes: 50_000_000,
      heapUsedBytes: 20_000_000,
      pipePath: '/tmp/hub.sock',
      connectedIpcClients: 2,
      ipcClientsByKind: { mcp: 1, sidecar: 1 },
      sseSubscribers: 1,
      activeAdapters: 1,
      inMemoryCounts: { hosts: 1, sessions: 1, pendingApprovals: 0, swarms: 0, events: 5 },
      localDaemonAttached: true,
      syncStatus: { enabled: true, revision: 3 },
      autoRolloutFleet: false,
      agentControlPolicy: 'unrestricted',
      peerHubs: [{ hostId: 'peer-1', localHubStatus: { running: true, version: '7.0.0' } }],
      competingAutoRolloutHubs: ['peer-2'],
    };
    store.remoteHubStatus = { ok: false, configured: false, error: 'not set' };
    store.headscaleOverview = { ok: false, configured: false, error: 'not configured' };
    store.hubMetrics = { ok: true, range: '24h', bucketMs: 300_000, buckets: [] };

    const api = {
      getAg2Health: async () => ({ available: false, pluginFound: false, mcpServers: [], sidecars: [], drift: { staleFiles: [], syncRecommended: false } }),
      getHubLogs: async () => ({ ok: true, lines: [] }),
      hubLifecycle: async () => ({ ok: true, action: 'restart' }),
      hubSyncNow: async () => ({ ok: true, revision: 4 }),
      hubSetSyncEnabled: async () => ({ ok: true, syncEnabled: true }),
      getUpdateConfig: async () => ({}),
      setUpdateConfig: async () => ({}),
    };
    const ctx = { controller: { render() {}, showToast() {} } };

    const dash = uiShared.renderHubDashboard(doc, state, api, store, ctx);
    assert.ok(dash.querySelector('[data-hub-section="local"]'));
    assert.ok(dash.querySelector('[data-hub-section="remote"]'));
    assert.ok(dash.querySelector('[data-hub-section="headscale"]'));
    assert.ok(dash.querySelector('[data-hub-section="analytics"]'));
    assert.ok(dash.querySelector('[data-hub-competing-rollout="true"]'));
    assert.ok(dash.querySelector('[data-hub-acp-warning="unrestricted"]'));
    assert.ok(dash.querySelector('[data-headscale-unconfigured="true"]'));
    for (const k of newKinds) {
      assert.ok(dash.querySelector(`[data-hub-alert-kind="${k}"]`), `missing alert ${k}`);
    }
    assert.equal(getHtmlWrites(), 0);
  });

  it('computes minimal daemon config diff and edits known host with explicit overlayOnly boolean', async () => {
    const diff = uiShared.computeMinimalConfigDiff(
      { httpsPort: 8443, nested: { a: 1, b: 2 }, readOnly: 'keep', removedKey: 'old' },
      JSON.parse('{"httpsPort":8443,"nested":{"a":1,"b":3},"readOnly":"keep","__proto__":{"polluted":true},"constructor":"bad"}'),
    );
    assert.deepEqual(diff, { nested: { b: 3 } });
    assert.equal(Object.prototype.hasOwnProperty.call(diff, 'removedKey'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(diff, '__proto__'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(diff, 'constructor'), false);

    const { doc } = createFakeDom();
    const calls = [];
    const api = { updateKnownHost: async (id, patch) => { calls.push({ id, patch }); return { ok: true }; } };
    const ctx = { controller: { showToast() {}, refresh: async () => {} } };
    uiShared.openEditKnownHostDialog(doc, 'h1', 'Host 1', api, ctx, true);
    const cb = doc.body.querySelector('[data-field-id="known-host-overlay-only"]');
    assert.equal(cb.checked, true);
    cb.checked = false;
    const saveBtn = doc.body.querySelectorAll('button').find((b) => b.textContent === 'Save Known Host');
    await saveBtn.click();
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(calls, [{ id: 'h1', patch: { overlayOnly: false } }]);
  });

  it('wires all 16 Hub API methods + getAgentCard on both MCP App and Sidecar clients', async () => {
    const mcpCalls = [];
    const mcpApi = mcpFleet.createMcpCockpitApi({
      callServerTool: async (p) => { mcpCalls.push(p.name); return { structuredContent: { ok: true } }; },
      getHostCapabilities: () => ({}),
    });
    const prevWin = globalThis.window;
    const scCalls = [];
    globalThis.window = {
      sidecar: {
        fetch: async (url, init) => {
          scCalls.push(`${init.method} ${url}`);
          return { ok: true, status: 200, headers: new Headers(), json: async () => ({ ok: true }) };
        },
      },
    };
    try {
      const scApi = sidecarClient.createCockpitApi('tok');
      for (const api of [mcpApi, scApi]) {
        await api.getAgentCard({ hostId: 'h1', refresh: true });
        await api.getHubDiagnostics();
        await api.getHubLogs({ lines: 100 });
        await api.hubLifecycle({ action: 'restart', confirm: true });
        await api.hubSyncNow({ direction: 'pull' });
        await api.hubSetSyncEnabled({ enabled: false });
        await api.getRemoteHubStatus();
        await api.getHubMetrics({ range: '7d', sourceId: 's1' });
        await api.remoteRelayDisconnect({ hostId: 'h1' });
        await api.remoteDeregisterHost({ hostId: 'h1' });
        await api.remoteRemoveRevocation({ targetId: 't1' });
        await api.remotePruneSwarm({ swarmId: 'sw1' });
        await api.getHeadscaleOverview();
        await api.headscaleNodeAction({ nodeId: '1', action: 'expire' });
        await api.headscaleRouteAction({ routeId: '2', action: 'enable' });
        await api.headscaleCreatePreauthKey({ user: 'alex' });
        await api.headscaleExpirePreauthKey({ user: 'alex', key: 'k' });
      }
      assert.equal(mcpCalls.length, 17);
      assert.ok(mcpCalls.includes('app_get_hub_diagnostics'));
      assert.ok(mcpCalls.includes('app_headscale_expire_preauth_key'));
      assert.equal(scCalls.length, 17);
      assert.ok(scCalls.includes('GET /api/hosts/h1/agent-card?refresh=true'));
      assert.ok(scCalls.includes('DELETE /api/hub/remote/hosts/h1'));
      assert.ok(scCalls.includes('POST /api/hub/headscale/nodes/1/expire'));
      assert.ok(scCalls.includes('POST /api/hub/headscale/routes/2/enable'));
    } finally {
      if (prevWin === undefined) delete globalThis.window;
      else globalThis.window = prevWin;
    }
  });

  it('guards null/undefined exportPatch and discoverSwarms payloads without breaking tab switching', async () => {
    const { doc, root } = createFakeDom();
    const toasts = [];
    const ctx = { controller: { render() {}, showToast(t, k) { toasts.push({ t, k }); } } };
    const store = uiShared.createCockpitRuntimeStore();
    const state = uiShared.createInitialFleetState('mcp_app');
    state.hosts = [makeHost('host-1')];
    state.sessions = [makeSession('sess-1')];
    state.selectedSessionId = 'sess-1';
    state.swarmWorkstreams = [];

    const badApi = {
      exportPatch: async () => ({ ok: true }),
      discoverSwarms: async () => ({ ok: true }),
    };
    const sessEl = uiShared.renderSessionCockpitExtension({ doc, state, api: badApi, store, ctx });
    await sessEl.querySelector('[data-action="cockpit-export-patch"]').click();
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(store.sessionControlsById['sess-1'].patchStats.includes('0 file(s)'));

    const swarmEl = uiShared.renderSwarmCockpitExtension({ doc, state, api: badApi, store, ctx });
    await swarmEl.querySelector('[data-action="cockpit-discover-swarms"]').click();
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(Array.isArray(state.swarmWorkstreams));

    // Corrupt extension error must not prevent switching tabs
    const app = uiShared.createFleetBoardApp(
      root,
      {
        surface: 'sidecar',
        getFleetState: async () => ({ hosts: [], sessions: [], pendingApprovals: [], cursors: {} }),
        resolveApproval: async () => ({}),
        cancelOrDispose: async () => ({}),
        pairHost: async () => ({}),
        manageLease: async () => ({ leases: [] }),
        readAuditTail: async () => ({ entries: [] }),
      },
      {
        onRenderTabExtension(tab) {
          if (tab === 'swarm') throw new Error('boom');
        },
      },
    );
    app.selectTab('swarm');
    assert.ok(root.querySelector('[data-render-error="true"]'));
    app.selectTab('hub');
    assert.equal(app.state.activeTab, 'hub');
    assert.equal(root.querySelector('[data-render-error="true"]'), null);
    app.destroy();
  });

  it('supports --help and Hub/SSE-ticket/mcp-host?mode=global routes on capture-readme-media.mjs', async () => {
    const scriptPath = resolve(REPO_ROOT, 'scripts', 'capture-readme-media.mjs');
    const helpOut = execFileSync(process.execPath, [scriptPath, '--help'], { encoding: 'utf8' });
    assert.ok(helpOut.includes('--serve-only'));
    assert.ok(helpOut.includes('--mode') || helpOut.includes('mode='));

    const proc = spawn(process.execPath, [scriptPath, '--serve-only', '--port', '0'], {
      cwd: REPO_ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    try {
      const baseUrl = await new Promise((res, rej) => {
        let buf = '';
        const timer = setTimeout(() => rej(new Error(`Fixture server timeout: ${buf}`)), 10_000);
        proc.stdout.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          const m = /Serving fixture preview at (http:\/\/127\.0\.0\.1:\d+)/.exec(buf);
          if (m) {
            clearTimeout(timer);
            res(m[1]);
          }
        });
        proc.stderr.on('data', (c) => { buf += c.toString('utf8'); });
        proc.once('exit', (code) => { clearTimeout(timer); rej(new Error(`Exited ${code}: ${buf}`)); });
      });

      const ticketRes = await fetch(`${baseUrl}/api/events/ticket`, { method: 'POST' });
      assert.equal(ticketRes.status, 200);
      const ticketJson = await ticketRes.json();
      assert.ok(typeof ticketJson.ticket === 'string' && ticketJson.ticket.length > 0);

      const diagRes = await fetch(`${baseUrl}/api/hub/diagnostics`);
      assert.equal(diagRes.status, 200);
      const diag = await diagRes.json();
      assert.ok(typeof diag.pid === 'number');

      const cardRes = await fetch(`${baseUrl}/api/hosts/host-win-01/agent-card`);
      assert.equal(cardRes.status, 200);
      const card = await cardRes.json();
      assert.equal(card.verified, true);

      const mcpGlobalRes = await fetch(`${baseUrl}/mcp-host.html?mode=global&tab=hub&theme=dark`);
      assert.equal(mcpGlobalRes.status, 200);
      const html = await mcpGlobalRes.text();
      assert.ok(html.includes('var isGlobal = true'));
      assert.ok(html.includes('var targetTab = "hub"'));
      assert.ok(html.includes('--color-background-primary'));
    } finally {
      proc.kill();
    }
  });

  it('keeps relay swarmSocketsByScope read-only, deduplicates liveBucket metrics, preserves known sources, and avoids popover listener leaks', async () => {
    // 1. mergeMetricsBuckets deduplicates (sourceId, bucketStartMs) with liveBucket overwriting
    const merged = uiShared.mergeMetricsBuckets(
      [
        { sourceKind: 'local_hub', sourceId: 'h1', bucketStartMs: 1000, metrics: { ipcRequests: 10 } },
        { sourceKind: 'local_hub', sourceId: 'h1', bucketStartMs: 2000, metrics: { ipcRequests: 20 } },
      ],
      { sourceKind: 'local_hub', sourceId: 'h1', bucketStartMs: 2000, metrics: { ipcRequests: 25 } },
    );
    assert.equal(merged.length, 2);
    assert.equal(merged.find((b) => b.bucketStartMs === 2000).metrics.ipcRequests, 25);

    // 2. swarmSocketsByScope digest is rendered read-only (never wired to Prune Swarm)
    const { doc } = createFakeDom();
    const digest = 'a'.repeat(64);
    const state = uiShared.createInitialFleetState('sidecar');
    const store = uiShared.createCockpitRuntimeStore();
    store.hubLoaded = true;
    store.hubKnownMetricSources = ['h1', 'relay-1'];
    store.hubMetricsSourceId = 'h1';
    store.hubMetrics = {
      ok: true,
      range: '24h',
      bucketMs: 300_000,
      buckets: [{ sourceKind: 'local_hub', sourceId: 'h1', bucketStartMs: 1000, metrics: { ipcRequests: 5 } }],
      liveBucket: null,
    };
    store.remoteHubStatus = {
      ok: true,
      configured: true,
      status: {
        ok: true,
        broker: { service: 'b', channel: 'stable', version: '7.0.0', activeKeyId: 'k1', relayOrigin: 'wss://r', uptimeSec: 1, startedAtMs: 1, memoryRssBytes: 1, allowedEmails: [], allowedDomains: [], timestamp: '2026-01-01T00:00:00Z' },
        jwksKeys: [],
        counts: { registeredHosts: 0, onlineHosts: 0, staleHosts: 0, attestedDevices: 0, swarmRegistry: 1, swarmBoards: 1, revocations: 0, pendingOauthSessions: 0 },
        hosts: [],
        relay: {
          ok: true, service: 'r', channel: 'stable', version: '7.0.0', relayOrigin: 'wss://r', uptimeSec: 1, startedAtMs: 1, memoryRssBytes: 1, heapUsedBytes: 1, maxCallersPerHost: 4,
          counters: { framesRelayed: 0, bytesRelayed: 0, hostConnects: 0, callerConnects: 0, ticketRejects: 0, ticketReplays: 0, authErrors: 0 },
          hosts: [], swarmSocketsByScope: { [digest]: 2 }, activeHosts: 0, activeCallers: 0, activeSwarmSockets: 2, timestamp: '2026-01-01T00:00:00Z',
        },
        headscaleConfigured: false,
      },
    };
    const pruned = [];
    const dash = uiShared.renderHubDashboard(
      doc,
      state,
      { remotePruneSwarm: async (i) => { pruned.push(i.swarmId); return { ok: true }; }, getAg2Health: async () => ({ available: false, pluginFound: false, mcpServers: [], sidecars: [], drift: { staleFiles: [], syncRecommended: false } }) },
      store,
      { controller: { render() {}, showToast() {} } },
    );
    assert.ok(dash.querySelector('[data-relay-swarm-scopes="true"]'));
    assert.equal(dash.querySelector('[data-action="hub-remote-prune-row"]'), null);
    assert.equal(pruned.length, 0);

    // 3. hubKnownMetricSources retains relay-1 even when filtered to h1
    const srcSel = dash.querySelector('[data-field-id="hub-metrics-source"]');
    assert.ok(srcSel.querySelectorAll('option').some((o) => o.value === 'relay-1'));

    // 4. Replacing an open popover inspector removes previous window & doc listeners
    const prevWin = globalThis.window;
    const winListeners = new Map();
    const docListeners = new Map();
    globalThis.window = {
      addEventListener(ev, fn) { if (!winListeners.has(ev)) winListeners.set(ev, new Set()); winListeners.get(ev).add(fn); },
      removeEventListener(ev, fn) { winListeners.get(ev)?.delete(fn); },
    };
    doc.addEventListener = (ev, fn) => { if (!docListeners.has(ev)) docListeners.set(ev, new Set()); docListeners.get(ev).add(fn); };
    doc.removeEventListener = (ev, fn) => { docListeners.get(ev)?.delete(fn); };
    try {
      uiShared.openCockpitPopoverInspector({ doc, title: 'First', bodyBuilder() {} });
      const h2 = uiShared.openCockpitPopoverInspector({ doc, title: 'Second', bodyBuilder() {} });
      assert.equal(winListeners.get('pointermove')?.size, 1);
      assert.equal(winListeners.get('pointerup')?.size, 1);
      assert.equal(winListeners.get('pointercancel')?.size, 1);
      assert.equal(docListeners.get('keydown')?.size, 1);
      h2.close();
      assert.equal(winListeners.get('pointermove')?.size, 0);
      assert.equal(winListeners.get('pointercancel')?.size, 0);
      assert.equal(docListeners.get('keydown')?.size, 0);
    } finally {
      if (prevWin === undefined) delete globalThis.window;
      else globalThis.window = prevWin;
    }
  });

  it('v9 wires firewall + MCP runtime APIs, deduplicates Hub alerts, renders Reload UI CTA on nonce error, and drops checkIntervalHours', async () => {
    const { doc, root, getHtmlWrites } = createFakeDom();
    const mcpCalls = [];
    const mcpApi = mcpFleet.createMcpCockpitApi({
      callServerTool: async (p) => {
        mcpCalls.push(p.name);
        return { structuredContent: { ok: true } };
      },
      getHostCapabilities: () => ({}),
    });
    const prevWin = globalThis.window;
    const scCalls = [];
    globalThis.window = {
      sidecar: {
        fetch: async (url, init) => {
          scCalls.push(`${init.method} ${url}`);
          return { ok: true, status: 200, headers: new Headers(), json: async () => ({ ok: true }) };
        },
      },
    };
    try {
      const scApi = sidecarClient.createCockpitApi('tok');
      for (const api of [mcpApi, scApi]) {
        await api.reconcileHostFirewall({ hostId: 'h1', dryRun: true });
        await api.getMcpRuntimeStatus();
      }
      assert.deepEqual(mcpCalls, ['app_reconcile_host_firewall', 'app_get_mcp_runtime_status']);
      assert.deepEqual(scCalls, ['POST /api/hosts/h1/reconcile-firewall', 'GET /api/hub/mcp-runtime']);
    } finally {
      if (prevWin === undefined) delete globalThis.window;
      else globalThis.window = prevWin;
    }

    assert.equal(
      uiShared.formatHealthAlertMeta({ kind: 'firewall_rule_missing', severity: 'warn', message: 'fw missing' }).label,
      'Firewall Rule Missing',
    );

    // Hub badge reflects total healthAlerts.length and hides topbar alert strip on activeTab === 'hub'
    let hubRenders = 0;
    const app = uiShared.createFleetBoardApp(
      root,
      {
        surface: 'sidecar',
        getFleetState: async () => ({
          hosts: [makeHost('h1')],
          sessions: [],
          pendingApprovals: [],
          healthAlerts: [
            { kind: 'transport_degraded', severity: 'warn', hostId: 'h1', message: 'degraded transport banner' },
            { kind: 'firewall_rule_missing', severity: 'warn', hostId: 'h1', message: 'missing rule 8444' },
          ],
          cursors: {},
        }),
        resolveApproval: async () => ({}),
        cancelOrDispose: async () => ({}),
        pairHost: async () => ({}),
        manageLease: async () => ({ leases: [] }),
        readAuditTail: async () => ({ entries: [] }),
      },
      {
        onRenderTabExtension(tab) {
          if (tab === 'hub') hubRenders += 1;
          return null;
        },
      },
    );
    await app.refresh();
    const hubTabBtn = root.querySelectorAll('button').find((b) => b.allText.includes('Hub') && b.allText.includes('2'));
    assert.ok(hubTabBtn, 'Hub tab badge must match total state.healthAlerts.length (2)');
    assert.ok(root.allText.includes('degraded transport banner'), 'Topbar alert strip should render on Fleet tab');

    app.selectTab('hub');
    assert.ok(hubRenders >= 1);
    assert.equal(root.allText.includes('degraded transport banner'), false, 'Topbar alert strip must hide on Hub tab to avoid duplicate stack');

    app.showToast('MCP error: Invalid or missing MCP App UI session nonce; reload the UI resource.', 'err');
    const reloadBtn = root.querySelector('[data-action="reload-ui"]');
    assert.ok(reloadBtn, 'Nonce error toast must expose Reload UI button');
    assert.equal(reloadBtn.textContent, 'Reload UI');
    app.destroy();

    // Telemetry panel renders OS Firewall Status and reconciles rules
    const store = uiShared.createCockpitRuntimeStore();
    const state = uiShared.createInitialFleetState('sidecar');
    const host1 = makeHost('h1');
    state.hosts = [host1];
    store.diagnosticsByHostId.h1 = {
      hostId: 'h1',
      displayName: 'Host 1',
      daemonVersion: '8.0.0',
      platform: 'win32',
      arch: 'x64',
      pid: 100,
      uptimeSec: 10,
      serviceStatus: 'service',
      remoteAdminStatus: 'operational',
      activeSessions: 0,
      pendingCreations: 0,
      resources: host1.resources,
      transportDiagnostics: [],
      recentLogs: [],
      firewallStatus: {
        platform: 'win32',
        backend: 'windows_netsecurity',
        status: 'missing',
        autoManageFirewall: true,
        elevated: false,
        rules: [{ name: 'Rule-8444', service: 'grpc', protocol: 'TCP', port: 8444, scope: 'lan', present: false }],
        commandHint: 'antigravity-remote host firewall sync',
      },
    };
    const reconcilePayloads = [];
    const ctx = { controller: { render() {}, showToast() {} } };
    const fwApi = {
      reconcileHostFirewall: async (input) => {
        reconcilePayloads.push(input);
        return {
          ok: true,
          hostId: 'h1',
          changed: true,
          dryRun: Boolean(input.dryRun),
          addedRules: ['Rule-8444'],
          removedRules: [],
          status: {
            platform: 'win32',
            backend: 'windows_netsecurity',
            status: input.dryRun ? 'missing' : 'ok',
            autoManageFirewall: true,
            elevated: true,
            rules: [{ name: 'Rule-8444', service: 'grpc', protocol: 'TCP', port: 8444, scope: 'lan', present: !input.dryRun }],
          },
        };
      },
    };
    const tel = uiShared.renderTelemetryInspectorCard({ doc, state, api: fwApi, store, ctx });
    assert.ok(tel.querySelector('[data-cockpit-firewall="true"]'));
    await tel.querySelector('[data-action="cockpit-firewall-preview"]').click();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(reconcilePayloads[0]?.dryRun, true);
    await tel.querySelector('[data-action="cockpit-firewall-reconcile"]').click();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(reconcilePayloads[1]?.dryRun, false);
    assert.equal(store.diagnosticsByHostId.h1.firewallStatus.status, 'ok');

    // Hub dashboard renders MCP Runtime card & submits checkIntervalMinutes + autoRefresh toggles
    store.hubLoaded = true;
    store.hubDiagnostics = {
      pid: 1, uptimeSec: 5, startedAtMs: 1, version: '8.0.0', nodeVersion: 'v22', memoryRssBytes: 1, heapUsedBytes: 1,
      pipePath: '/p', connectedIpcClients: 1, ipcClientsByKind: {}, sseSubscribers: 0, activeAdapters: 0,
      inMemoryCounts: { hosts: 1, sessions: 0, pendingApprovals: 0, swarms: 0, events: 0 },
      localDaemonAttached: true, syncStatus: { enabled: true, revision: 1 }, autoRolloutFleet: false,
      agentControlPolicy: 'standard', peerHubs: [], competingAutoRolloutHubs: [],
    };
    store.mcpRuntimeStatus = {
      currentVersion: '8.0.0',
      installedPluginVersion: '8.0.0',
      latestVersion: '8.0.0',
      staleClientCount: 0,
      reloadRequired: false,
      autoRefreshMcp: true,
      autoRestartOnStalePlugin: true,
      lsBridgeCount: 1,
      lastRefreshMessage: 'Refreshed cleanly',
      connectedClients: [{ clientId: 'c1', kind: 'mcp_app_ui', clientVersion: '8.0.0', hasLsBridge: true, connectedAt: new Date().toISOString() }],
    };
    state.updateStatus = {
      currentVersion: '8.0.0',
      updateAvailable: false,
      state: 'up_to_date',
      repo: 'radux-technologies/AntiGravity-Remote',
      authSource: 'gh_cli',
      rollbackAvailable: false,
      reloadRequired: false,
      config: {
        repo: 'radux-technologies/AntiGravity-Remote',
        channel: 'stable',
        autoCheck: true,
        autoApply: false,
        checkIntervalMinutes: 120,
        autoRefreshMcp: true,
        autoRestartOnStalePlugin: false,
        updatePlugin: true,
        updateHostDaemon: true,
        updateCli: true,
        hasCustomToken: false,
      },
    };
    const savedConfigs = [];
    const dash = uiShared.renderHubDashboard(
      doc,
      state,
      {
        setUpdateConfig: async (patch) => {
          savedConfigs.push(patch);
          return state.updateStatus;
        },
        getAg2Health: async () => ({ available: false, pluginFound: false, mcpServers: [], sidecars: [], drift: { staleFiles: [], syncRecommended: false } }),
      },
      store,
      ctx,
    );
    assert.ok(dash.querySelector('[data-mcp-runtime-card="true"]'));
    await dash.querySelector('[data-action="hub-save-update-config"]').click();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(savedConfigs.length, 1);
    assert.equal(savedConfigs[0].checkIntervalMinutes, 120);
    assert.equal('checkIntervalHours' in savedConfigs[0], false);
    assert.equal(savedConfigs[0].autoRefreshMcp, true);
    assert.equal(savedConfigs[0].autoRestartOnStalePlugin, false);
    assert.equal(getHtmlWrites(), 0);
  });
});
