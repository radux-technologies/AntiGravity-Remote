import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  projectRedactedSidecarSnapshot,
  sanitizeHostIdentitySummary,
} from '../../packages/sidecar-board/dist/main.js';
import {
  applyFleetStateSnapshot,
  CockpitClientError,
  createFleetBoardApp,
  createInitialFleetState,
  formatSessionSendError,
  getDriverCapabilities,
  isHostOnline,
  resolveHostFreshnessMeta,
} from '../../packages/ui-shared/dist/index.js';
import {
  applyVersionAcrossRepo,
  checkVersionParity,
} from '../../scripts/bump-version.mjs';

const __dirname = fileURLToPath(new URL('.', import.meta.url));
const REPO_ROOT = resolve(__dirname, '..', '..');

const tempDirs = [];
function makeTempDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeText(root, relPath, content) {
  const full = join(root, relPath);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, content, 'utf8');
}

function makeFakeHostCard(hostId, displayName, issuedAt = '2026-12-20T18:00:00.000Z') {
  return {
    schemaVersion: 1,
    hostId,
    displayName,
    publicKeyPem: '-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----',
    daemonVersion: '9.0.2',
    resources: {
      platform: 'win32',
      arch: 'x64',
      cpuCount: 8,
      memoryBytes: 16 * 1024 ** 3,
      freeMemoryBytes: 8 * 1024 ** 3,
    },
    drivers: [],
    transports: [{ kind: 'https-mtls', endpoint: `https://${displayName.toLowerCase()}.lan:8443` }],
    workspaces: [],
    maxAllowedMode: 'turbo',
    activeSessions: 0,
    pendingCreations: 0,
    issuedAt,
  };
}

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

function seedFakeParityRepo(version, readmeHeaderVersion = version) {
  const root = makeTempDir('ag-v91-parity-');
  const pkgJson = JSON.stringify({ name: 'antigravity-remote', version }, null, 2) + '\n';
  writeText(root, 'package.json', pkgJson);
  writeText(root, 'deploy/gcp-broker/package.json', pkgJson);
  writeText(root, 'deploy/pulumi/package.json', pkgJson);
  writeText(root, 'plugins/antigravity-remote/plugin.json', JSON.stringify({ name: 'antigravity-remote', version }, null, 2) + '\n');
  writeText(
    root,
    'packages/protocol/package.json',
    JSON.stringify({ name: '@ag-remote/protocol', version }, null, 2) + '\n',
  );
  writeText(
    root,
    'packages/mcp-server/src/tool-registry.ts',
    `export const MCP_SERVER_INFO = { name: 'antigravity-remote', version: '${version}' };\n`,
  );
  writeText(
    root,
    'packages/host-daemon/src/daemon.ts',
    `export const DEFAULT_DAEMON_VERSION = '${version}';\n`,
  );
  writeText(
    root,
    'packages/ui-mcp-app/src/fleet.ts',
    `const app = new App({ name: 'Remote Fleet', version: '${version}' });\n`,
  );
  writeText(
    root,
    'packages/local-hub/src/hub-service.ts',
    `this.hubVersion = opts.hubVersion ?? '${version}';\n`,
  );
  writeText(
    root,
    'packages/local-hub/src/launcher.ts',
    `export const DEFAULT_LOCAL_HUB_VERSION = '${version}';\n`,
  );
  writeText(
    root,
    'packages/drivers/src/agy-acp-driver.ts',
    `this.#detectedVersion = opts.driverVersion ?? '${version}';\nconst c = { clientInfo: { name: 'antigravity-remote-host', version: '${version}' } };\n`,
  );
  writeText(
    root,
    'packages/drivers/src/a2a-v1-driver.ts',
    `this.#version = opts.driverVersion ?? '${version}';\n`,
  );
  writeText(
    root,
    'packages/drivers/src/agy-sdk-driver.ts',
    `const DEFAULT_DRIVER_VERSION = '${version}';\n`,
  );
  writeText(
    root,
    'deploy/gcp-broker/src/shared/types.ts',
    `export const GCP_BROKER_VERSION = '${version}';\n`,
  );
  writeText(
    root,
    'plugins/antigravity-remote/README.md',
    [
      '# Remote Fleet (`antigravity-remote`)',
      '',
      `Native cross-host agent-to-agent orchestration plugin (\`v${readmeHeaderVersion}\`, pure A2A v1.0 wire protocol) for Antigravity.`,
      '',
      'In `v7.0.0`, legacy `POST /rpc` was removed and returns `404`.',
      '',
    ].join('\n'),
  );
  return root;
}

after(() => {
  for (const dir of tempDirs) {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // ignore temp cleanup errors
    }
  }
});

describe('v9.1.0 Sidecar Freshness Preservation (#4)', () => {
  it('preserves isLocalAttached, probeTimedOut, lastSeenAt, and cardIssuedAt in sanitizeHostIdentitySummary', () => {
    const timedOutHost = makeFakeHostCard('host-offline', 'RDX-WIN-PC1', '2026-12-19T10:00:00.000Z');
    const summary = sanitizeHostIdentitySummary(
      {
        activeTransport: null,
        availableTransports: ['overlay-https', 'https-mtls'],
        transportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
        identityProvider: 'google-oidc-broker',
        stepUpRequiredForTurbo: false,
        isLocalAttached: false,
        probeTimedOut: true,
        lastSeenAt: '2026-12-19T11:30:00.000Z',
        cardIssuedAt: '2026-12-19T10:00:00.000Z',
      },
      timedOutHost,
    );

    assert.equal(summary.activeTransport, null);
    assert.equal(summary.isLocalAttached, false);
    assert.equal(summary.probeTimedOut, true);
    assert.equal(summary.lastSeenAt, '2026-12-19T11:30:00.000Z');
    assert.equal(summary.cardIssuedAt, '2026-12-19T10:00:00.000Z');

    // Backfills freshness fields from HostFreshnessStatus & suppresses stale activeTransport on probe timeout
    const fromFreshness = sanitizeHostIdentitySummary(
      {},
      timedOutHost,
      {
        activeKind: 'https-mtls',
        primaryKind: 'https-mtls',
        fallbackKinds: [],
        availableKinds: ['https-mtls'],
        transportOrder: ['https-mtls'],
        connected: false,
      },
      {
        connected: false,
        probeTimedOut: true,
        lastSeenAt: '2026-12-19T11:45:00.000Z',
        cardIssuedAt: '2026-12-19T10:00:00.000Z',
      },
    );
    assert.equal(fromFreshness.activeTransport, null);
    assert.equal(fromFreshness.probeTimedOut, true);
    assert.equal(fromFreshness.lastSeenAt, '2026-12-19T11:45:00.000Z');
    assert.equal(fromFreshness.cardIssuedAt, '2026-12-19T10:00:00.000Z');

    // Preserves isLocalAttached for local host without adding unrelated freshness keys when absent
    const localHost = makeFakeHostCard('host-local', 'RDX-WIN-SVR2');
    const localSummary = sanitizeHostIdentitySummary(
      { activeTransport: 'overlay-https', isLocalAttached: true },
      localHost,
    );
    assert.equal(localSummary.isLocalAttached, true);
    assert.equal('probeTimedOut' in localSummary, false);
    assert.equal('lastSeenAt' in localSummary, false);
  });

  it('forwards hostFreshnessById cleanly in projectRedactedSidecarSnapshot without mutating hostStatusById', () => {
    const localHost = makeFakeHostCard('host-local', 'RDX-WIN-SVR2');
    const offlineHost = makeFakeHostCard('host-pc1', 'RDX-WIN-PC1', '2026-12-19T09:00:00.000Z');

    const projected = projectRedactedSidecarSnapshot({
      localHostId: 'host-local',
      localHostCard: localHost,
      hosts: [localHost, offlineHost],
      sessions: [],
      pendingApprovals: [],
      cursors: {},
      hostStatusById: {
        'host-local': 'online',
        'host-pc1': 'offline',
      },
      hostFreshnessById: {
        'host-local': {
          connected: true,
          isLocalAttached: true,
          cardIssuedAt: '2026-12-20T18:00:00.000Z',
        },
        'host-pc1': {
          connected: false,
          probeTimedOut: true,
          lastSeenAt: '2026-12-19T12:00:00.000Z',
          cardIssuedAt: '2026-12-19T09:00:00.000Z',
        },
      },
      transportSummaryByHostId: {
        'host-local': {
          activeTransport: 'overlay-https',
          availableTransports: ['overlay-https'],
          transportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
          identityProvider: 'google-oidc-broker',
          stepUpRequiredForTurbo: false,
          isLocalAttached: true,
        },
        'host-pc1': {
          activeTransport: null,
          availableTransports: ['overlay-https', 'https-mtls'],
          transportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
          identityProvider: 'google-oidc-broker',
          stepUpRequiredForTurbo: false,
          probeTimedOut: true,
          lastSeenAt: '2026-12-19T12:00:00.000Z',
          cardIssuedAt: '2026-12-19T09:00:00.000Z',
        },
      },
    });

    // FleetStateSnapshot.hostStatusById stays string-valued ('online' | 'offline')
    assert.deepEqual(projected.hostStatusById, {
      'host-local': 'online',
      'host-pc1': 'offline',
    });
    assert.deepEqual(projected.hostFreshnessById?.['host-pc1'], {
      connected: false,
      probeTimedOut: true,
      lastSeenAt: '2026-12-19T12:00:00.000Z',
      cardIssuedAt: '2026-12-19T09:00:00.000Z',
    });
    assert.equal(projected.transportSummaryByHostId?.['host-local']?.isLocalAttached, true);
    assert.equal(projected.transportSummaryByHostId?.['host-pc1']?.probeTimedOut, true);
    assert.equal(projected.transportSummaryByHostId?.['host-pc1']?.lastSeenAt, '2026-12-19T12:00:00.000Z');
    assert.equal(projected.transportSummaryByHostId?.['host-pc1']?.activeTransport, null);
  });
});

describe('v9.1.0 UI supportsSteer Fail-Closed & Freshness Badges (#2 & #4)', () => {
  it('defaults supportsSteer to false on agy-acp (and other drivers) unless explicitly confirmed true', () => {
    assert.deepEqual(getDriverCapabilities({ driverKind: 'agy-acp' }), {
      steer: false,
      fork: true,
      modeSwitch: true,
    });
    assert.deepEqual(getDriverCapabilities({ driverKind: 'agy-acp', supportsSteer: false }), {
      steer: false,
      fork: true,
      modeSwitch: true,
    });
    assert.deepEqual(getDriverCapabilities({ driverKind: 'agy-acp', supportsSteer: true }), {
      steer: true,
      fork: true,
      modeSwitch: true,
    });
    assert.deepEqual(getDriverCapabilities({ driverKind: 'ahp-v1.1' }), {
      steer: false,
      fork: false,
      modeSwitch: true,
    });
    assert.deepEqual(getDriverCapabilities({ driverKind: 'ahp-v1.1', supportsSteer: true }), {
      steer: true,
      fork: false,
      modeSwitch: true,
    });
    assert.deepEqual(getDriverCapabilities({ driverKind: 'a2a-v1.0' }), {
      steer: false,
      fork: false,
      modeSwitch: false,
    });
  });

  it('formats STEER_UNSUPPORTED errors cleanly as a Queue+Cancel composer toast across Sidecar and MCP App', () => {
    const sidecarErr = new CockpitClientError('Mid-turn steer unsupported', 400, 'STEER_UNSUPPORTED');
    const formattedSidecar = formatSessionSendError(sidecarErr, 'agy-acp');
    assert.equal(formattedSidecar.steerUnsupported, true);
    assert.equal(formattedSidecar.kind, 'warn');
    assert.match(formattedSidecar.text, /STEER_UNSUPPORTED/);
    assert.match(formattedSidecar.text, /Queue \(FIFO\)/);

    const mcpErr = new Error('STEER_UNSUPPORTED: Session driver (agy-acp) does not support mid-turn steer');
    const formattedMcp = formatSessionSendError(mcpErr, 'agy-acp');
    assert.equal(formattedMcp.steerUnsupported, true);
    assert.equal(formattedMcp.kind, 'warn');

    const genericErr = new Error('Connection reset');
    const formattedGeneric = formatSessionSendError(genericErr, 'agy-acp');
    assert.equal(formattedGeneric.steerUnsupported, false);
    assert.equal(formattedGeneric.kind, 'err');
    assert.match(formattedGeneric.text, /Connection reset/);
  });

  it('tracks hostFreshnessById in FleetOverviewState and formats probe_timeout / lastSeen badges', () => {
    const state = createInitialFleetState('sidecar');
    const offlineHost = makeFakeHostCard('host-pc1', 'RDX-WIN-PC1', '2026-12-19T09:00:00.000Z');
    const localHost = makeFakeHostCard('host-svr2', 'RDX-WIN-SVR2', '2026-12-20T18:00:00.000Z');

    applyFleetStateSnapshot(state, {
      localHostId: 'host-svr2',
      localHostCard: localHost,
      hosts: [localHost, offlineHost],
      sessions: [],
      pendingApprovals: [],
      cursors: {},
      hostFreshnessById: {
        'host-svr2': { connected: true, isLocalAttached: true },
        'host-pc1': {
          connected: false,
          probeTimedOut: true,
          lastSeenAt: '2026-12-19T12:00:00.000Z',
          cardIssuedAt: '2026-12-19T09:00:00.000Z',
        },
      },
    });

    assert.equal(isHostOnline(state, localHost), 'online');
    assert.equal(isHostOnline(state, offlineHost), 'offline');

    const offlineMeta = resolveHostFreshnessMeta({
      status: isHostOnline(state, offlineHost),
      freshness: state.hostFreshnessById?.['host-pc1'],
    });
    assert.equal(offlineMeta.probeTimedOut, true);
    assert.equal(offlineMeta.isLocalAttached, false);
    assert.equal(offlineMeta.pillText, 'Offline · probe_timeout');
    assert.match(offlineMeta.metaText ?? '', /probe_timeout/);
    assert.match(offlineMeta.metaText ?? '', /lastSeen:/);
    assert.match(offlineMeta.metaText ?? '', /cached:/);

    const localMeta = resolveHostFreshnessMeta({
      status: isHostOnline(state, localHost),
      freshness: state.hostFreshnessById?.['host-svr2'],
    });
    assert.equal(localMeta.isLocalAttached, true);
    assert.equal(localMeta.probeTimedOut, false);
    assert.equal(localMeta.pillText, undefined);
  });

  it('recomputes hostStatusById freshly on every snapshot without caching stale derived statuses (R2-#20)', () => {
    const state = createInitialFleetState('sidecar');
    const hostA = makeFakeHostCard('host-a', 'RDX-WIN-PC1');
    const hostB = makeFakeHostCard('host-b', 'RDX-WIN-PC2');
    const hostC = makeFakeHostCard('host-c', 'RDX-WIN-PC3');

    // Snapshot 1: omits hostStatusById; hostFreshnessById.connected=false must win over stale transportStatus.connected=true
    applyFleetStateSnapshot(state, {
      hosts: [hostA],
      sessions: [],
      pendingApprovals: [],
      cursors: {},
      hostFreshnessById: {
        'host-a': { connected: false, probeTimedOut: true },
      },
      transportStatus: {
        'host-a': {
          activeKind: 'https-mtls',
          primaryKind: 'https-mtls',
          fallbackKinds: [],
          availableKinds: ['https-mtls'],
          transportOrder: ['https-mtls'],
          connected: true,
        },
      },
    });
    assert.equal(state.hostStatusById['host-a'], 'offline');
    assert.equal(isHostOnline(state, hostA), 'offline');

    // Snapshot 2: omits hostStatusById; hostFreshnessById.connected=true must transition offline -> online
    // even when transportStatusById still reports connected=false
    applyFleetStateSnapshot(state, {
      hosts: [hostA],
      sessions: [],
      pendingApprovals: [],
      cursors: {},
      hostFreshnessById: {
        'host-a': { connected: true },
      },
      transportStatus: {
        'host-a': {
          activeKind: 'https-mtls',
          primaryKind: 'https-mtls',
          fallbackKinds: [],
          availableKinds: ['https-mtls'],
          transportOrder: ['https-mtls'],
          connected: false,
        },
      },
    });
    assert.equal(state.hostStatusById['host-a'], 'online');
    assert.equal(isHostOnline(state, hostA), 'online');

    // Snapshot 3: explicit snapshot.hostStatusById is preserved for supplied hosts while missing hosts derive freshly
    applyFleetStateSnapshot(state, {
      hosts: [hostA, hostB, hostC],
      sessions: [],
      pendingApprovals: [],
      cursors: {},
      hostStatusById: {
        'host-a': 'degraded',
      },
      hostFreshnessById: {
        'host-a': { connected: true },
        'host-b': { connected: false },
      },
      transportStatus: {
        'host-b': {
          activeKind: 'overlay-https',
          primaryKind: 'overlay-https',
          fallbackKinds: [],
          availableKinds: ['overlay-https'],
          transportOrder: ['overlay-https'],
          connected: true,
        },
      },
    });
    assert.equal(state.hostStatusById['host-a'], 'degraded');
    assert.equal(isHostOnline(state, hostA), 'degraded');
    assert.equal(state.hostStatusById['host-b'], 'offline');
    assert.equal(isHostOnline(state, hostB), 'offline');
    assert.equal(state.hostStatusById['host-c'], 'unknown');
    assert.equal(isHostOnline(state, hostC), 'unknown');

    // Snapshot 4: omitting hostStatusById later drops prior explicit/removed entries and falls back to transportStatus when freshness is absent
    applyFleetStateSnapshot(state, {
      hosts: [hostA, hostB],
      sessions: [],
      pendingApprovals: [],
      cursors: {},
      hostFreshnessById: {
        'host-a': { connected: true },
      },
      transportStatus: {
        'host-b': {
          activeKind: 'overlay-https',
          primaryKind: 'overlay-https',
          fallbackKinds: [],
          availableKinds: ['overlay-https'],
          transportOrder: ['overlay-https'],
          connected: true,
        },
      },
    });
    assert.equal(state.hostStatusById['host-a'], 'online');
    assert.equal(state.hostStatusById['host-b'], 'online');
    assert.equal('host-c' in state.hostStatusById, false);
  });

  it('renders This Host badge (data-host-local-attached="true") for co-located local host and reflects freshness transitions in createFleetBoardApp (R2-#20 & R2-#21)', async () => {
    const { root, getHtmlWrites } = createFakeDom();
    const localHost = makeFakeHostCard('host-svr2', 'RDX-WIN-SVR2', '2026-12-20T18:00:00.000Z');
    const remoteHost = makeFakeHostCard('host-pc1', 'RDX-WIN-PC1', '2026-12-19T09:00:00.000Z');

    const app = createFleetBoardApp(root, {
      surface: 'sidecar',
      getFleetState: async () => ({
        localHostId: 'host-svr2',
        localHostCard: localHost,
        hosts: [localHost, remoteHost],
        sessions: [],
        pendingApprovals: [],
        cursors: {},
        hostFreshnessById: {
          'host-svr2': {
            connected: true,
            isLocalAttached: true,
            cardIssuedAt: '2026-12-20T18:00:00.000Z',
          },
          'host-pc1': {
            connected: false,
            probeTimedOut: true,
            lastSeenAt: '2026-12-19T12:00:00.000Z',
            cardIssuedAt: '2026-12-19T09:00:00.000Z',
          },
        },
      }),
      resolveApproval: async () => ({}),
      cancelOrDispose: async () => ({}),
      pairHost: async () => ({}),
      manageLease: async () => ({ leases: [] }),
      readAuditTail: async () => ({ entries: [] }),
    });

    try {
      await app.refresh();

      const localBadges = root.querySelectorAll('[data-host-local-attached="true"]');
      assert.equal(localBadges.length, 1);
      assert.equal(localBadges[0].textContent, 'This Host');

      const hostCards = root.querySelectorAll('article');
      assert.equal(hostCards.length, 2);
      const localCard = hostCards.find((card) => card.allText.includes('RDX-WIN-SVR2'));
      const remoteCard = hostCards.find((card) => card.allText.includes('RDX-WIN-PC1'));
      assert.ok(localCard, 'Expected co-located local host card to be rendered');
      assert.ok(remoteCard, 'Expected remote host card to be rendered');

      const localCardBadge = localCard.querySelector('[data-host-local-attached="true"]');
      assert.ok(localCardBadge, 'Expected This Host badge on co-located local host card');
      assert.equal(localCardBadge.textContent, 'This Host');
      assert.equal(
        remoteCard.querySelector('[data-host-local-attached="true"]'),
        null,
        'Remote peer host must not render This Host badge',
      );
      assert.ok(remoteCard.querySelector('.agr-dot-offline'));

      // Subsequent snapshot omitting hostStatusById transitions remote host offline -> online in rendered DOM
      app.applySnapshot({
        localHostId: 'host-svr2',
        localHostCard: localHost,
        hosts: [localHost, remoteHost],
        sessions: [],
        pendingApprovals: [],
        cursors: {},
        hostFreshnessById: {
          'host-svr2': {
            connected: true,
            isLocalAttached: true,
            cardIssuedAt: '2026-12-20T18:00:00.000Z',
          },
          'host-pc1': {
            connected: true,
            cardIssuedAt: '2026-12-20T18:05:00.000Z',
          },
        },
      });

      assert.equal(app.state.hostStatusById['host-pc1'], 'online');
      const updatedRemoteCard = root
        .querySelectorAll('article')
        .find((card) => card.allText.includes('RDX-WIN-PC1'));
      assert.ok(updatedRemoteCard);
      assert.ok(updatedRemoteCard.querySelector('.agr-dot-online'));
      assert.equal(updatedRemoteCard.querySelector('.agr-dot-offline'), null);
      assert.equal(getHtmlWrites(), 0);
    } finally {
      app.destroy();
    }
  });

  it('clears stale hostFreshnessById when a subsequent full snapshot omits it (R3-#16)', async () => {
    const state = createInitialFleetState('sidecar');
    const hostA = makeFakeHostCard('host-a', 'RDX-WIN-PC1', '2026-12-19T09:00:00.000Z');

    // Snapshot 1: marks host-a offline & probeTimedOut via hostFreshnessById
    applyFleetStateSnapshot(state, {
      hosts: [hostA],
      sessions: [],
      pendingApprovals: [],
      cursors: {},
      hostFreshnessById: {
        'host-a': {
          connected: false,
          probeTimedOut: true,
          lastSeenAt: '2026-12-19T12:00:00.000Z',
          cardIssuedAt: '2026-12-19T09:00:00.000Z',
        },
      },
      transportStatus: {
        'host-a': {
          activeKind: 'https-mtls',
          primaryKind: 'https-mtls',
          fallbackKinds: [],
          availableKinds: ['https-mtls'],
          transportOrder: ['https-mtls'],
          connected: false,
        },
      },
    });
    assert.equal(state.hostStatusById['host-a'], 'offline');
    assert.equal(isHostOnline(state, hostA), 'offline');
    assert.equal(state.hostFreshnessById?.['host-a']?.probeTimedOut, true);

    // Snapshot 2: full snapshot omitting hostFreshnessById with connected transport must clear stale freshness and flip online
    applyFleetStateSnapshot(state, {
      hosts: [hostA],
      sessions: [],
      pendingApprovals: [],
      cursors: {},
      transportStatus: {
        'host-a': {
          activeKind: 'https-mtls',
          primaryKind: 'https-mtls',
          fallbackKinds: [],
          availableKinds: ['https-mtls'],
          transportOrder: ['https-mtls'],
          connected: true,
        },
      },
    });
    assert.deepEqual(state.hostFreshnessById, {});
    assert.equal(state.hostFreshnessById?.['host-a'], undefined);
    assert.equal(state.hostStatusById['host-a'], 'online');
    assert.equal(isHostOnline(state, hostA), 'online');

    const freshMeta = resolveHostFreshnessMeta({
      status: isHostOnline(state, hostA),
      freshness: state.hostFreshnessById?.['host-a'],
      transportStatus: state.transportStatusById['host-a'],
    });
    assert.equal(freshMeta.probeTimedOut, false);
    assert.equal(freshMeta.pillText, undefined);

    // Verify rendered Fleet Board DOM also drops stale probe_timeout badge and switches to online dot
    const { root, getHtmlWrites } = createFakeDom();
    const app = createFleetBoardApp(root, {
      surface: 'sidecar',
      getFleetState: async () => ({
        hosts: [hostA],
        sessions: [],
        pendingApprovals: [],
        cursors: {},
        hostFreshnessById: {
          'host-a': {
            connected: false,
            probeTimedOut: true,
            lastSeenAt: '2026-12-19T12:00:00.000Z',
            cardIssuedAt: '2026-12-19T09:00:00.000Z',
          },
        },
        transportStatus: {
          'host-a': {
            activeKind: 'https-mtls',
            primaryKind: 'https-mtls',
            fallbackKinds: [],
            availableKinds: ['https-mtls'],
            transportOrder: ['https-mtls'],
            connected: false,
          },
        },
      }),
      resolveApproval: async () => ({}),
      cancelOrDispose: async () => ({}),
      pairHost: async () => ({}),
      manageLease: async () => ({ leases: [] }),
      readAuditTail: async () => ({ entries: [] }),
    });
    try {
      await app.refresh();
      assert.ok(root.querySelector('[data-host-probe-timeout="true"]'));
      assert.ok(root.querySelector('.agr-dot-offline'));

      app.applySnapshot({
        hosts: [hostA],
        sessions: [],
        pendingApprovals: [],
        cursors: {},
        transportStatus: {
          'host-a': {
            activeKind: 'https-mtls',
            primaryKind: 'https-mtls',
            fallbackKinds: [],
            availableKinds: ['https-mtls'],
            transportOrder: ['https-mtls'],
            connected: true,
          },
        },
      });
      assert.deepEqual(app.state.hostFreshnessById, {});
      assert.equal(isHostOnline(app.state, hostA), 'online');
      assert.equal(root.querySelector('[data-host-probe-timeout="true"]'), null);
      assert.ok(root.querySelector('.agr-dot-online'));
      assert.equal(root.querySelector('.agr-dot-offline'), null);
      assert.equal(getHtmlWrites(), 0);
    } finally {
      app.destroy();
    }
  });
});

describe('v9.1.0 bump-version.mjs README.md Version Parity (#7C)', () => {
  it('catches plugins/antigravity-remote/README.md header drift in checkVersionParity and syncs it via applyVersionAcrossRepo', () => {
    const fakeRepo = seedFakeParityRepo('9.0.2', '7.0.0');

    const drifted = checkVersionParity(fakeRepo);
    assert.equal(drifted.ok, false);
    assert.ok(
      drifted.mismatches.some(
        (m) => m.includes('plugins/antigravity-remote/README.md') && m.includes('7.0.0') && m.includes('9.0.2'),
      ),
      `Expected README.md mismatch, got: ${JSON.stringify(drifted.mismatches)}`,
    );

    const applied = applyVersionAcrossRepo('9.1.0', { repoRoot: fakeRepo });
    assert.equal(applied.version, '9.1.0');

    const readmeAfter = readFileSync(
      join(fakeRepo, 'plugins', 'antigravity-remote', 'README.md'),
      'utf8',
    );
    assert.ok(
      readmeAfter.includes('Native cross-host agent-to-agent orchestration plugin (`v9.1.0`, pure A2A v1.0 wire protocol)'),
      'Expected README.md header version to be updated to v9.1.0',
    );
    assert.ok(
      readmeAfter.includes('In `v7.0.0`, legacy `POST /rpc` was removed'),
      'Historical v7.0.0 changelog sentence must remain untouched',
    );

    const synced = checkVersionParity(fakeRepo);
    assert.equal(
      synced.ok,
      true,
      `Expected clean parity after applyVersionAcrossRepo, got: ${JSON.stringify(synced.mismatches)}`,
    );
  });

  it('passes live `node scripts/bump-version.mjs --check --json` on the repository', () => {
    const out = execFileSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts', 'bump-version.mjs'), '--check', '--json'],
      { encoding: 'utf8', windowsHide: true },
    );
    const parsed = JSON.parse(out);
    assert.equal(parsed.ok, true, `Live bump-version --check failed: ${JSON.stringify(parsed.mismatches)}`);
  });
});
