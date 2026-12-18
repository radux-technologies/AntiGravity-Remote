import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  appendSessionStreamEntries,
  applyFleetStateSnapshot,
  applyMcpHostContextTheme,
  applyThemeCssVariables,
  classifyDiffLine,
  createDefaultLeaseDraft,
  createFleetBoardApp,
  createInitialFleetState,
  DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC,
  detectThemeFromColor,
  detectThemeFromCssVariables,
  formatCountdown,
  formatDriverPillMeta,
  formatDriverTooltip,
  formatLandingStatusMeta,
  formatTransportPillMeta,
  hasHostThemeTokens,
  installSidecarThemeBridge,
  isSwarmActive,
  MAX_FINITE_LEASE_TTL_SEC,
  MAX_SESSION_STREAM_ENTRIES,
  normalizeHostThemeType,
  parseColorLuminance,
  renderDiffBlock,
  renderDriverPill,
  renderSessionDriverBadge,
  toggleUserTheme,
} from '../../packages/ui-shared/dist/index.js';
import {
  createMcpAppTransport,
  detectMcpDisplaySurface,
  mergeMcpHostContext,
  ToolCallScheduler,
} from '../../packages/ui-mcp-app/dist/fleet.js';
import {
  createSidecarTransport,
  parseSidecarQueryParams,
} from '../../packages/sidecar-board/dist/frontend.js';

const __dirname = fileURLToPath(new URL('.', import.meta.url));
const REPO_ROOT = resolve(__dirname, '..', '..');

function createMockRootElement() {
  const props = new Map();
  return {
    dataset: {},
    style: {
      colorScheme: '',
      setProperty(k, v) {
        props.set(k, String(v));
      },
      getPropertyValue(k) {
        return props.get(k) ?? '';
      },
    },
    _props: props,
  };
}

describe('AntiGravity 2.0 Onyx Theme, Surface Detection & UI Helpers', () => {
  it('parses luminance accurately for hex, rgb/rgba, CSS Color 4 color(srgb ...), and hsl()', () => {
    // Onyx Light colors -> luminance >= 0.5 -> light
    assert.ok((parseColorLuminance('#f7f7f8') ?? 0) > 0.9);
    assert.equal(detectThemeFromColor('#f7f7f8'), 'light');
    assert.equal(detectThemeFromColor('#fff'), 'light');
    assert.equal(detectThemeFromColor('rgb(247, 247, 248)'), 'light');
    assert.equal(detectThemeFromColor('rgb(247 247 248 / 1)'), 'light');
    assert.equal(detectThemeFromColor('color(srgb 0.9686 0.9686 0.9725)'), 'light');
    assert.equal(detectThemeFromColor('color(display-p3 0.96 0.96 0.97 / 1)'), 'light');
    assert.equal(detectThemeFromColor('hsl(240, 8%, 97%)'), 'light');

    // Onyx Dark colors -> luminance < 0.5 -> dark
    assert.ok((parseColorLuminance('#070708') ?? 1) < 0.1);
    assert.equal(detectThemeFromColor('#070708'), 'dark');
    assert.equal(detectThemeFromColor('#000'), 'dark');
    assert.equal(detectThemeFromColor('rgb(7, 7, 8)'), 'dark');
    assert.equal(detectThemeFromColor('rgba(19, 19, 23, 0.98)'), 'dark');
    assert.equal(detectThemeFromColor('color(srgb 0.027 0.027 0.031)'), 'dark');
    assert.equal(detectThemeFromColor('color(srgb 0.075 0.075 0.09 / 1)'), 'dark');
    assert.equal(detectThemeFromColor('hsl(240, 12%, 4%)'), 'dark');

    assert.equal(parseColorLuminance('not-a-color'), null);
    assert.equal(detectThemeFromColor(''), null);
  });

  it('detects host theme from both MCP App and Sidecar CSS variables without mutating stale aliases', () => {
    assert.equal(
      detectThemeFromCssVariables({
        '--color-background-primary': 'color(srgb 0.027 0.027 0.031)',
      }),
      'dark',
    );
    assert.equal(
      detectThemeFromCssVariables({
        '--background': 'color(srgb 0.968 0.968 0.973)',
      }),
      'light',
    );

    const root = createMockRootElement();
    applyThemeCssVariables(
      {
        '--background': '#070708',
        '--foreground': '#ffffff',
        '--error': '#de5555',
      },
      root,
    );

    assert.equal(root.dataset.theme, 'dark');
    assert.equal(root.dataset.themeSource, 'host');
    assert.equal(root.style.colorScheme, 'dark');
    assert.equal(root._props.get('--background'), '#070708');
    assert.equal(root._props.get('--error'), '#de5555');
    // Must NOT copy stale cross-surface aliases onto :root!
    assert.equal(root._props.has('--color-background-primary'), false);
    assert.equal(root._props.has('--color-text-danger'), false);
  });

  it('supports user Light/Dark toggle override that cleanly yields on next host theme update', () => {
    const root = createMockRootElement();
    applyMcpHostContextTheme({ theme: 'dark' }, root);
    assert.equal(root.dataset.theme, 'dark');
    assert.equal(root.dataset.themeSource, 'host');

    const toggled = toggleUserTheme(root);
    assert.equal(toggled, 'light');
    assert.equal(root.dataset.theme, 'light');
    assert.equal(root.dataset.themeSource, 'user');
    assert.equal(root.style.colorScheme, 'light');

    // Host pushes a new theme update -> user override yields cleanly
    applyMcpHostContextTheme({ theme: 'dark' }, root);
    assert.equal(root.dataset.theme, 'dark');
    assert.equal(root.dataset.themeSource, 'host');

    // When ctx.theme is omitted, falls back cleanly to CSS variable luminance
    applyMcpHostContextTheme(
      {
        styles: {
          variables: {
            '--color-background-primary': 'color(srgb 0.97 0.97 0.975)',
          },
        },
      },
      root,
    );
    assert.equal(root.dataset.theme, 'light');
    assert.equal(root.dataset.themeSource, 'host');
  });

  it('classifies MCP App display surfaces (inline, aux_pane, global) cleanly', () => {
    assert.equal(
      detectMcpDisplaySurface(
        { containerDimensions: { maxHeight: 600, maxWidth: 680 } },
        { canSendMessage: true, canUpdateModelContext: true },
      ),
      'inline',
    );
    assert.equal(
      detectMcpDisplaySurface(
        { containerDimensions: { height: 900, width: 420 } },
        { canSendMessage: true, canUpdateModelContext: true },
      ),
      'aux_pane',
    );
    assert.equal(
      detectMcpDisplaySurface(
        { containerDimensions: { height: 960, width: 1280 } },
        { canSendMessage: false, canUpdateModelContext: false },
      ),
      'global',
    );
    assert.equal(
      detectMcpDisplaySurface(
        { displayMode: 'fullscreen' },
        { canSendMessage: true, canUpdateModelContext: true },
      ),
      'global',
    );

    // Partial host-context-changed delta ({ theme: 'dark' } without containerDimensions)
    // MUST preserve inline containerDimensions so data-surface="inline" is never clobbered!
    const initialInline = {
      theme: 'light',
      containerDimensions: { maxHeight: 600, maxWidth: 680 },
      styles: { variables: { '--color-background-primary': '#f7f7f8' } },
    };
    const mergedAfterThemeChange = mergeMcpHostContext(initialInline, {
      theme: 'dark',
      styles: { variables: { '--color-background-primary': '#070708' } },
    });
    assert.equal(mergedAfterThemeChange.theme, 'dark');
    assert.equal(
      detectMcpDisplaySurface(mergedAfterThemeChange, {
        canSendMessage: true,
        canUpdateModelContext: true,
      }),
      'inline',
    );
  });

  it('parses sidecar deep-link query params (?tab, ?hostId, ?sessionId, ?theme)', () => {
    const full = parseSidecarQueryParams(
      '?token=tok123&tab=approvals&hostId=h-alpha&sessionId=s-42&theme=dark',
    );
    assert.deepEqual(full, {
      token: 'tok123',
      tab: 'approvals',
      hostId: 'h-alpha',
      sessionId: 's-42',
      theme: 'dark',
    });

    // sessionId without tab defaults cleanly to sessions tab
    const sessionDeepLink = parseSidecarQueryParams('?sessionId=sess-99');
    assert.equal(sessionDeepLink.tab, 'sessions');
    assert.equal(sessionDeepLink.sessionId, 'sess-99');

    // ?tab=swarm deep-link is supported
    const swarmDeepLink = parseSidecarQueryParams('?token=tok123&tab=swarm&theme=light');
    assert.equal(swarmDeepLink.tab, 'swarm');
    assert.equal(swarmDeepLink.theme, 'light');

    // Invalid tab and theme values are ignored safely
    const invalid = parseSidecarQueryParams('?tab=bogus&theme=neon');
    assert.equal(invalid.tab, undefined);
    assert.equal(invalid.theme, undefined);
  });

  it('initializes narrow master-detail state and focuses selected host in lease draft', () => {
    const state = createInitialFleetState('sidecar', {
      initialTab: 'sessions',
      initialHostId: 'host-b',
      initialSessionId: 'sess-2',
    });
    assert.equal(state.narrowSessionDetailOpen, true);
    assert.equal(state.selectedHostId, 'host-b');
    assert.equal(state.selectedSessionId, 'sess-2');

    applyFleetStateSnapshot(state, {
      hosts: [
        {
          schemaVersion: 1,
          hostId: 'host-a',
          displayName: 'Host A',
          publicKeyPem: 'pk-a',
          daemonVersion: '1.0.0',
          resources: { platform: 'win32', arch: 'x64', cpuCount: 8, memoryBytes: 16e9, freeMemoryBytes: 8e9 },
          drivers: [],
          transports: [{ kind: 'https-mtls', endpoint: '10.0.0.1:8443' }],
          workspaces: [],
          maxAllowedMode: 'turbo',
          activeSessions: 0,
          pendingCreations: 0,
          issuedAt: new Date().toISOString(),
          signature: 'sig-a',
        },
        {
          schemaVersion: 1,
          hostId: 'host-b',
          displayName: 'Host B',
          publicKeyPem: 'pk-b',
          daemonVersion: '1.0.0',
          resources: { platform: 'win32', arch: 'x64', cpuCount: 16, memoryBytes: 32e9, freeMemoryBytes: 16e9 },
          drivers: [],
          transports: [{ kind: 'https-mtls', endpoint: '10.0.0.2:8443' }],
          workspaces: [
            {
              id: 'ws-b',
              rootPath: 'C:/ws-b',
              isGitRepo: true,
              allowedIsolations: ['worktree'],
              maxAllowedMode: 'turbo',
              allowTurbo: true,
              allowArtifactRead: true,
              allowContextStage: true,
            },
          ],
          maxAllowedMode: 'turbo',
          activeSessions: 0,
          pendingCreations: 0,
          issuedAt: new Date().toISOString(),
          signature: 'sig-b',
        },
      ],
      sessions: [],
      pendingApprovals: [],
      cursors: {},
    });

    assert.equal(state.leaseDraft.hostId, 'host-b');
    assert.equal(state.leaseDraft.allowedWorkspaces, 'ws-b');
  });

  it('formats 1-year, multi-day, and permanent countdowns and defaults lease draft to 1 year (31536000 s)', () => {
    const nowMs = Date.parse('2026-01-01T00:00:00.000Z');

    assert.equal(DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC, 31_536_000);
    assert.equal(MAX_FINITE_LEASE_TTL_SEC, 31_536_000);

    const draft = createDefaultLeaseDraft('host-a', 'repo-1');
    assert.equal(draft.ttlSec, '31536000');
    assert.equal(draft.permanent, false);

    // Exact 1 year (365 days = 31,536,000 s) -> "1y"
    const exact1y = formatCountdown(new Date(nowMs + 31_536_000 * 1000).toISOString(), nowMs);
    assert.equal(exact1y.text, '1y');
    assert.equal(exact1y.expired, false);
    assert.equal(exact1y.expiring, false);

    // 1 second into a 1-year lease -> "364d 23h"
    const justUnder1y = formatCountdown(new Date(nowMs + 31_535_999 * 1000).toISOString(), nowMs);
    assert.equal(justUnder1y.text, '364d 23h');
    assert.equal(justUnder1y.expired, false);

    // 90 days -> "90d"
    const ninetyDays = formatCountdown(new Date(nowMs + 7_776_000 * 1000).toISOString(), nowMs);
    assert.equal(ninetyDays.text, '90d');

    // Permanent (null) -> "Permanent"
    const perm = formatCountdown(null, nowMs);
    assert.equal(perm.text, 'Permanent');
    assert.equal(perm.expired, false);
    assert.equal(perm.expiring, false);

    // Transport pill semantic mapping
    assert.equal(formatTransportPillMeta('overlay-https').label, 'Overlay');
    assert.equal(formatTransportPillMeta('relay-wss-e2ee').label, 'E2EE Relay');
    assert.equal(formatTransportPillMeta('https-mtls').label, 'LAN mTLS');
  });

  it('routes app_revoke_peer through ToolCallScheduler urgent slot 4 and wires all 7 new app_* tools', async () => {
    const scheduler = new ToolCallScheduler(3, 4);
    const pending = [];
    const calledTools = [];

    const fakeApp = {
      callServerTool({ name, arguments: args }) {
        calledTools.push({ name, args });
        return new Promise((resolve) => {
          pending.push({ name, resolve });
        });
      },
      getHostCapabilities() {
        return {};
      },
    };

    const transport = createMcpAppTransport(fakeApp, scheduler);

    // Fill all 3 normal slots + queue 1 extra normal call
    const p1 = transport.getFleetState({ includeOffline: true });
    const p2 = transport.discoverHosts({ includePaired: true });
    const p3 = transport.getAuthStatus({ refreshOverlay: true });
    const p4Queued = transport.updateHostPolicy({ hostId: 'h1', transportOrder: 'default' });
    await Promise.resolve();

    assert.equal(scheduler.inFlightNormal, 3);
    assert.equal(scheduler.pendingNormal, 1);
    assert.deepEqual(
      calledTools.map((c) => c.name),
      ['app_get_fleet_state', 'app_discover_hosts', 'app_auth_status'],
    );

    // Emergency revokePeer MUST jump into reserved urgent slot 4 IMMEDIATELY!
    const pUrgentRevoke = transport.revokePeer({ hostId: 'h-lost', reason: 'stolen laptop' });
    await Promise.resolve();

    assert.equal(scheduler.inFlightUrgent, 1);
    assert.equal(scheduler.inFlightTotal, 4);
    assert.deepEqual(
      calledTools.map((c) => c.name),
      ['app_get_fleet_state', 'app_discover_hosts', 'app_auth_status', 'app_revoke_peer'],
    );
    assert.deepEqual(calledTools[3].args, { hostId: 'h-lost', reason: 'stolen laptop' });

    // Resolve urgent revoke and the 3 normal slots so queued call executes
    const resolveNamed = (toolName, structuredContent) => {
      const idx = pending.findIndex((item) => item.name === toolName);
      assert.ok(idx >= 0, `Missing pending call for ${toolName}`);
      const [entry] = pending.splice(idx, 1);
      entry.resolve({ structuredContent });
    };

    resolveNamed('app_revoke_peer', {
      revoked: true,
      hostId: 'h-lost',
      revokedAt: '2026-01-01T00:00:00.000Z',
      brokerRevoked: true,
      revokedLeaseCount: 1,
      revokedLeaseIds: ['l1'],
    });
    resolveNamed('app_get_fleet_state', { hosts: [], sessions: [], pendingApprovals: [], cursors: {} });
    resolveNamed('app_discover_hosts', { hosts: [], overlayAvailable: true });
    resolveNamed('app_auth_status', { signedIn: false });
    await Promise.all([pUrgentRevoke, p1, p2, p3]);
    await Promise.resolve();

    assert.equal(calledTools[4].name, 'app_update_host_policy_ui');
    resolveNamed('app_update_host_policy_ui', { ok: true, hostId: 'h1' });
    await p4Queued;
    await Promise.resolve();
    assert.equal(scheduler.inFlightTotal, 0);

    // Verify remaining 3 new tools wire exact MCP names cleanly
    const pAuthAct = transport.authAction({ action: 'start_login', headless: true });
    const pPairDisc = transport.pairDiscoveredHost({ hostId: 'h2', maxMode: 'sandbox_auto', ttlSec: 31_536_000 });
    const pPromote = transport.promotePeerTurbo({ action: 'challenge', hostId: 'h2' });
    await Promise.resolve();
    assert.deepEqual(
      calledTools.slice(5).map((c) => c.name),
      ['app_auth_action', 'app_pair_discovered', 'app_promote_peer_turbo'],
    );
    resolveNamed('app_auth_action', { ok: true, status: 'pending', authStatus: { signedIn: false } });
    resolveNamed('app_pair_discovered', {
      paired: true,
      hostId: 'h2',
      displayName: 'Host 2',
      effectiveMaxMode: 'sandbox_auto',
      stepUpRequiredForTurbo: true,
    });
    resolveNamed('app_promote_peer_turbo', {
      status: 'challenge_issued',
      hostId: 'h2',
      peerHostId: 'self',
      sasCodeDisplay: '482-917',
      sasWordsDisplay: 'amber-cedar-falcon',
    });
    await Promise.all([pAuthAct, pPairDisc, pPromote]);
  });

  it('renders capability-gated Sidecar Cockpit & MCP App parity (all 3 transports, discover/step-up/revoke/policy) plus Open Full Cockpit handoff on MCP App only', async () => {
    function createFakeDom() {
      class FakeNode {
        constructor(tag) {
          this.tagName = tag.toUpperCase();
          this.className = '';
          this.textContent = '';
          this.attrs = new Map();
          this.children = [];
          this.style = {};
          this.dataset = {};
          this.disabled = false;
          this.type = '';
          this.value = '';
          this.checked = false;
          this.selected = false;
          this.listeners = new Map();
          this.classList = {
            contains: (c) => this.className.split(/\s+/).includes(c),
            toggle: () => {},
          };
        }
        setAttribute(k, v) {
          this.attrs.set(k, String(v));
        }
        getAttribute(k) {
          return this.attrs.get(k) ?? null;
        }
        appendChild(child) {
          this.children.push(child);
          return child;
        }
        replaceChildren(...nodes) {
          this.children = [...nodes];
        }
        addEventListener(ev, fn) {
          this.listeners.set(ev, fn);
        }
        querySelector() {
          return null;
        }
        querySelectorAll() {
          return [];
        }
        closest() {
          return null;
        }
      }

      const doc = {
        activeElement: null,
        documentElement: new FakeNode('html'),
        createElement(tag) {
          const n = new FakeNode(tag);
          n.ownerDocument = doc;
          return n;
        },
        createElementNS(_ns, tag) {
          const n = new FakeNode(tag);
          n.ownerDocument = doc;
          return n;
        },
        createTextNode(text) {
          const n = new FakeNode('#text');
          n.textContent = String(text);
          return n;
        },
      };
      doc.documentElement.ownerDocument = doc;
      const root = doc.createElement('div');
      return { doc, root };
    }

    function collectNodes(node, out = []) {
      out.push(node);
      for (const c of node.children ?? []) collectNodes(c, out);
      return out;
    }

    const richSnapshot = {
      hosts: [
        {
          schemaVersion: 1,
          hostId: 'host-auto-1',
          displayName: 'LAPTOP-01',
          publicKeyPem: 'pk-1',
          daemonVersion: '1.2.0',
          resources: { platform: 'win32', arch: 'x64', cpuCount: 12, memoryBytes: 32e9, freeMemoryBytes: 16e9 },
          drivers: [],
          transports: [{ kind: 'overlay-https', endpoint: 'https://100.64.0.2:8443' }],
          workspaces: [],
          maxAllowedMode: 'sandbox_auto',
          ownerEmail: 'operator@example.com',
          turboRequiresStepUp: true,
          activeSessions: 0,
          pendingCreations: 0,
          issuedAt: new Date().toISOString(),
          signature: 'sig-1',
        },
      ],
      sessions: [],
      pendingApprovals: [],
      cursors: {},
      transportStatus: {
        'host-auto-1': {
          activeKind: 'overlay-https',
          primaryKind: 'overlay-https',
          fallbackKinds: ['relay-wss-e2ee', 'https-mtls'],
          availableKinds: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
          transportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
          connected: true,
          relayQuotaExhausted: true,
        },
      },
      transportSummaryByHostId: {
        'host-auto-1': {
          activeTransport: 'overlay-https',
          availableTransports: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
          transportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
          identityProvider: 'google-oidc-broker',
          ownerEmail: 'operator@example.com',
          ownerHd: 'example.com',
          autoEnrolledMode: 'sandbox_auto',
          stepUpRequiredForTurbo: true,
          relayQuotaExhausted: true,
        },
      },
      authStatus: {
        signedIn: true,
        hostId: 'local-1',
        email: 'operator@example.com',
        hd: 'example.com',
        identityProvider: 'google-oidc-broker',
      },
    };

    // 1. SIDECAR surface (minimal client without optional interactive methods): all 3 transports in pair wizard, no handoff banner
    const sidecarDom = createFakeDom();
    const sidecarPairCalls = [];
    const sidecarClient = {
      surface: 'sidecar',
      async getFleetState() { return richSnapshot; },
      async resolveApproval() { return { resolved: true, approvalId: 'a', status: 'approved' }; },
      async cancelOrDispose() { return { ok: true, status: 'idle' }; },
      async pairHost(input) {
        sidecarPairCalls.push(input);
        return { paired: true, hostId: 'x', displayName: 'x' };
      },
      async manageLease() { return { leases: [] }; },
      async readAuditTail() { return { entries: [] }; },
    };
    const sidecarApp = createFleetBoardApp(sidecarDom.root, sidecarClient);
    sidecarApp.applySnapshot(richSnapshot);

    // Pair wizard defaults to Auto ('') and Sidecar unlocks ALL 3 Global-First transports
    assert.equal(sidecarApp.state.pairDraft.transportKind, '');
    sidecarApp.state.wizardOpen = 'pair';
    sidecarApp.render();
    const sidecarPairSel = collectNodes(sidecarDom.root).find(
      (n) => n.tagName === 'SELECT' && n.getAttribute('data-field-id') === 'pair-transport',
    );
    assert.ok(sidecarPairSel);
    assert.deepEqual(
      sidecarPairSel.children.map((o) => o.value),
      ['', 'overlay-https', 'relay-wss-e2ee', 'https-mtls'],
    );
    // Submitting with Auto ('') omits transportKind so token endpoints are never mislabeled
    sidecarApp.state.pairDraft.pairingToken = 'agrp1.test-token-value-0123456789';
    const sidecarPairBtn = collectNodes(sidecarDom.root).find(
      (n) => n.tagName === 'BUTTON' && n.textContent === 'Pair Host',
    );
    assert.ok(sidecarPairBtn);
    sidecarPairBtn.listeners.get('click')();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(sidecarPairCalls.length, 1);
    assert.equal('transportKind' in sidecarPairCalls[0], false);

    // Sidecar surface MUST NOT show the "Open Full Cockpit in Sidecar" MCP-only handoff banner
    const scMinimalNodes = collectNodes(sidecarDom.root);
    assert.equal(scMinimalNodes.some((n) => n.getAttribute('data-sidecar-handoff') === 'true'), false);
    assert.ok(scMinimalNodes.some((n) => n.getAttribute('data-transport-kind') === 'overlay-https'));
    assert.ok(scMinimalNodes.some((n) => n.getAttribute('data-relay-quota-exhausted') === 'true'));
    assert.ok(scMinimalNodes.some((n) => n.getAttribute('data-identity-badge') === 'topbar'));
    assert.ok(scMinimalNodes.some((n) => n.getAttribute('data-identity-badge') === 'host'));
    assert.ok(scMinimalNodes.some((n) => n.getAttribute('data-turbo-step-up-banner') === 'host-auto-1'));
    sidecarApp.destroy();

    // 1b. Full-capability SIDECAR Cockpit client: unlocks Discover Fleet, Step Up to Turbo, Revoke Device, Transport Order & Allowed Identities!
    const fullSidecarDom = createFakeDom();
    const fullSidecarClient = {
      ...sidecarClient,
      async getAuthStatus() { return richSnapshot.authStatus; },
      async authAction() { return { ok: true, status: 'signed_out', authStatus: { signedIn: false } }; },
      async discoverHosts() { return { hosts: [], overlayAvailable: true }; },
      async pairDiscoveredHost() {
        return { paired: true, hostId: 'd1', displayName: 'D1', effectiveMaxMode: 'sandbox_auto', stepUpRequiredForTurbo: true };
      },
      async promotePeerTurbo() {
        return {
          status: 'challenge_issued',
          hostId: 'host-auto-1',
          peerHostId: 'local-1',
          challengeId: 'ch-1',
          sasCodeDisplay: '482-917',
          sasWordsDisplay: 'amber-cedar-falcon',
          expiresAt: new Date(Date.now() + 300_000).toISOString(),
          cliFallbackCommand: 'antigravity-remote host promote-peer local-1 --mode turbo --sas 482917',
        };
      },
      async revokePeer() {
        return { revoked: true, hostId: 'host-auto-1', revokedAt: new Date().toISOString(), brokerRevoked: true, revokedLeaseCount: 0, revokedLeaseIds: [] };
      },
      async updateHostPolicy() {
        return { ok: true, hostId: 'host-auto-1', transportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'], allowedIdentities: [] };
      },
    };
    const fullSidecarApp = createFleetBoardApp(fullSidecarDom.root, fullSidecarClient);
    fullSidecarApp.applySnapshot(richSnapshot);
    const fullScButtons = collectNodes(fullSidecarDom.root)
      .filter((n) => n.tagName === 'BUTTON')
      .map((n) => n.textContent);
    for (const required of [
      'Sign Out',
      'Discover Fleet',
      'Step Up to Turbo',
      'Revoke Device',
      'Transport Order',
      'Allowed Identities',
    ]) {
      assert.ok(
        fullScButtons.includes(required),
        `Full-capability Sidecar Cockpit must render "${required}" control`,
      );
    }
    fullSidecarApp.destroy();

    // 2. MCP APP surface: renders Sign-In banner, Discover, Step Up to Turbo, SAS modal, Revoke, and Transport Order!
    const mcpDom = createFakeDom();
    const mcpClient = {
      ...sidecarClient,
      surface: 'mcp_app',
      async getAuthStatus() { return richSnapshot.authStatus; },
      async authAction() { return { ok: true, status: 'signed_out', authStatus: { signedIn: false } }; },
      async discoverHosts() { return { hosts: [], overlayAvailable: true }; },
      async pairDiscoveredHost() {
        return { paired: true, hostId: 'd1', displayName: 'D1', effectiveMaxMode: 'sandbox_auto', stepUpRequiredForTurbo: true };
      },
      async promotePeerTurbo() {
        return {
          status: 'challenge_issued',
          hostId: 'host-auto-1',
          peerHostId: 'local-1',
          challengeId: 'ch-1',
          sasCodeDisplay: '482-917',
          sasWordsDisplay: 'amber-cedar-falcon',
          expiresAt: new Date(Date.now() + 300_000).toISOString(),
          cliFallbackCommand: 'antigravity-remote host promote-peer local-1 --mode turbo --sas 482917',
        };
      },
      async revokePeer() {
        return { revoked: true, hostId: 'host-auto-1', revokedAt: new Date().toISOString(), brokerRevoked: true, revokedLeaseCount: 0, revokedLeaseIds: [] };
      },
      async updateHostPolicy() {
        return { ok: true, hostId: 'host-auto-1', transportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'], allowedIdentities: [] };
      },
    };
    const mcpApp = createFleetBoardApp(mcpDom.root, mcpClient);
    mcpApp.applySnapshot(richSnapshot);

    const mcpNodes = collectNodes(mcpDom.root);
    const mcpButtons = mcpNodes.filter((n) => n.tagName === 'BUTTON').map((n) => n.textContent);
    const handoffAnchor = mcpNodes.find((n) => n.getAttribute('data-action') === 'open-sidecar-cockpit');
    assert.equal(handoffAnchor, undefined, 'MCP App must not render deprecated Sidecar handoff banner');
    assert.equal(
      mcpNodes.some((n) => n.getAttribute('data-sidecar-handoff') === 'true'),
      false,
      'MCP App must not render data-sidecar-handoff banner',
    );
    assert.ok(mcpNodes.some((n) => n.getAttribute('data-auth-banner') === 'true'));
    assert.ok(mcpButtons.includes('Sign Out'));
    assert.ok(mcpButtons.includes('Discover Fleet'));
    assert.ok(mcpButtons.includes('Step Up to Turbo'));
    assert.ok(mcpButtons.includes('Revoke Device'));
    assert.ok(mcpButtons.includes('Transport Order'));
    assert.ok(mcpButtons.includes('Allowed Identities'));

    // Verify persistent error banner + Retry Now button on initial load failure
    mcpApp.state.initialLoadSucceeded = false;
    mcpApp.state.lastRefreshError = 'Timed out connecting to local hub';
    mcpApp.render();
    const errNodes = collectNodes(mcpDom.root);
    assert.ok(
      errNodes.some((n) => n.getAttribute('data-refresh-error-banner') === 'true'),
      'MCP App must render persistent refresh error banner when load fails',
    );
    assert.ok(
      errNodes.some(
        (n) => n.tagName === 'BUTTON' && n.getAttribute('data-action') === 'retry-fleet-refresh',
      ),
      'Refresh error banner must expose Retry Now button',
    );
    mcpApp.state.initialLoadSucceeded = true;
    mcpApp.state.lastRefreshError = null;

    // Verify Discover drawer NEVER offers 1-click turbo
    mcpApp.state.discoveredHosts = [
      {
        hostId: 'disc-1',
        displayName: 'SERVER-01',
        source: 'both',
        availableTransports: ['overlay-https', 'relay-wss-e2ee'],
        autoEnrollMaxMode: 'sandbox_auto',
        alreadyPaired: false,
        enrollmentStatus: 'discovered',
        stepUpRequiredForTurbo: true,
      },
    ];
    mcpApp.state.wizardOpen = 'discover';
    mcpApp.render();
    const discButtons = collectNodes(mcpDom.root)
      .filter((n) => n.tagName === 'BUTTON')
      .map((n) => n.textContent);
    assert.ok(discButtons.includes('Pair (sandbox_auto)'));
    assert.ok(discButtons.includes('Pair (bridged)'));
    assert.equal(discButtons.some((t) => /Pair\s*\(turbo\)/i.test(t)), false);

    // Verify SAS modal renders 6-digit + 3-word SAS, CLI fallback, and formats chosen TTL in confirmation toast
    mcpApp.state.sasDraft = {
      hostId: 'host-auto-1',
      peerHostId: 'local-1',
      challengeId: 'ch-1',
      sasCodeDisplay: '482-917',
      sasWordsDisplay: 'amber-cedar-falcon',
      inputSas: '482-917',
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      cliFallbackCommand: 'antigravity-remote host promote-peer local-1 --mode turbo --sas 482917',
      permanent: false,
      ttlSec: '86400',
      confirmTurbo: true,
    };
    mcpApp.state.wizardOpen = 'sas_step_up';
    mcpApp.render();
    const sasNodes = collectNodes(mcpDom.root);
    assert.ok(sasNodes.some((n) => n.getAttribute('data-sas-code') === '482-917'));
    assert.ok(sasNodes.some((n) => n.getAttribute('data-sas-words') === 'amber-cedar-falcon'));
    assert.ok(
      sasNodes.some(
        (n) =>
          n.tagName === 'PRE' &&
          n.textContent.includes('antigravity-remote host promote-peer local-1 --mode turbo --sas 482917'),
      ),
    );
    const sasConfirmBtn = sasNodes.find(
      (n) => n.tagName === 'BUTTON' && n.getAttribute('data-action') === 'sas-confirm',
    );
    assert.ok(sasConfirmBtn);
    sasConfirmBtn.listeners.get('click')();
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(
      mcpApp.state.toast?.text.includes('(1d lease)'),
      `Expected SAS toast to reflect chosen 86400s TTL (1d lease), got: ${mcpApp.state.toast?.text}`,
    );

    // MCP App pair wizard offers Auto ('') + all 3 ordered transports
    mcpApp.state.wizardOpen = 'pair';
    mcpApp.render();
    const mcpPairSel = collectNodes(mcpDom.root).find(
      (n) => n.tagName === 'SELECT' && n.getAttribute('data-field-id') === 'pair-transport',
    );
    assert.ok(mcpPairSel);
    assert.deepEqual(
      mcpPairSel.children.map((o) => o.value),
      ['', 'overlay-https', 'relay-wss-e2ee', 'https-mtls'],
    );
    mcpApp.destroy();
  });

  it('renders Swarm Workstreams tab, Health Alert Strip surface gating, and Live Session Log & Diff Drawer with zero HTML injection', async () => {
    let htmlInjectionAttempts = 0;

    function createStrictFakeDom() {
      class StrictFakeNode {
        constructor(tag) {
          this.tagName = tag.toUpperCase();
          this.id = '';
          this.className = '';
          this.textContent = '';
          this.attrs = new Map();
          this.children = [];
          this.style = {};
          this.dataset = {};
          this.disabled = false;
          this.type = '';
          this.value = '';
          this.checked = false;
          this.selected = false;
          this.tabIndex = 0;
          this.scrollTop = 0;
          this.scrollHeight = 420;
          this.listeners = new Map();
          this.classList = {
            contains: (c) => this.className.split(/\s+/).includes(c),
            toggle: () => {},
          };
        }
        set innerHTML(_v) {
          htmlInjectionAttempts += 1;
          throw new Error('Forbidden HTML property write');
        }
        set outerHTML(_v) {
          htmlInjectionAttempts += 1;
          throw new Error('Forbidden HTML property write');
        }
        insertAdjacentHTML() {
          htmlInjectionAttempts += 1;
          throw new Error('Forbidden HTML insertion call');
        }
        setAttribute(k, v) {
          this.attrs.set(k, String(v));
        }
        getAttribute(k) {
          return this.attrs.get(k) ?? null;
        }
        appendChild(child) {
          this.children.push(child);
          return child;
        }
        replaceChildren(...nodes) {
          this.children = [...nodes];
        }
        addEventListener(ev, fn) {
          this.listeners.set(ev, fn);
        }
        focus() {}
        querySelector(sel) {
          const all = [];
          const walk = (n) => {
            all.push(n);
            for (const c of n.children ?? []) walk(c);
          };
          walk(this);
          if (sel === '[data-stream-viewport]') {
            return all.find((n) => n.getAttribute('data-stream-viewport') !== null) ?? null;
          }
          if (sel.startsWith('#')) {
            const targetId = sel.slice(1);
            return all.find((n) => n.id === targetId) ?? null;
          }
          return null;
        }
        querySelectorAll() {
          return [];
        }
        closest() {
          return null;
        }
      }

      const doc = {
        activeElement: null,
        documentElement: new StrictFakeNode('html'),
        createElement(tag) {
          const n = new StrictFakeNode(tag);
          n.ownerDocument = doc;
          return n;
        },
        createElementNS(_ns, tag) {
          const n = new StrictFakeNode(tag);
          n.ownerDocument = doc;
          return n;
        },
        createTextNode(text) {
          const n = new StrictFakeNode('#text');
          n.textContent = String(text);
          return n;
        },
      };
      doc.documentElement.ownerDocument = doc;
      const root = doc.createElement('div');
      return { doc, root };
    }

    function collectNodes(node, out = []) {
      out.push(node);
      for (const c of node.children ?? []) collectNodes(c, out);
      return out;
    }

    // 1. Diff line classification + pure-DOM renderDiffBlock (zero HTML injection)
    assert.equal(classifyDiffLine('diff --git a/src/a.ts b/src/a.ts'), 'meta');
    assert.equal(classifyDiffLine('--- a/src/a.ts'), 'meta');
    assert.equal(classifyDiffLine('+++ b/src/a.ts'), 'meta');
    assert.equal(classifyDiffLine('@@ -1,3 +1,4 @@'), 'hunk');
    assert.equal(classifyDiffLine('+<script>alert("xss")</script>'), 'add');
    assert.equal(classifyDiffLine('-const oldVal = 1;'), 'del');
    assert.equal(classifyDiffLine(' const unchanged = true;'), 'context');

    const diffDom = createStrictFakeDom();
    const xssDiff = [
      '--- a/src/ui.ts',
      '+++ b/src/ui.ts',
      '@@ -10,2 +10,2 @@',
      '-const label = "old";',
      '+const label = "<script>alert(1)</script>";',
      ' export default label;',
    ].join('\n');
    const diffEl = renderDiffBlock(diffDom.doc, xssDiff, 'src/ui.ts');
    const diffLines = collectNodes(diffEl).filter((n) => n.getAttribute('data-diff-line') !== null);
    assert.equal(diffLines.length, 6);
    assert.equal(diffLines[2].getAttribute('data-diff-line'), 'hunk');
    assert.equal(diffLines[3].getAttribute('data-diff-line'), 'del');
    assert.equal(diffLines[4].getAttribute('data-diff-line'), 'add');
    assert.equal(diffLines[4].textContent, '+const label = "<script>alert(1)</script>";');
    assert.equal(diffLines[5].getAttribute('data-diff-line'), 'context');
    assert.equal(htmlInjectionAttempts, 0);

    // 2. Bounded client stream buffer enforces MAX_SESSION_STREAM_ENTRIES (500)
    const manyEntries = Array.from({ length: 560 }, (_, idx) => ({
      eventSeq: idx + 1,
      timestamp: '2026-01-01T00:00:00.000Z',
      type: 'turn.delta',
      channel: 'message',
      text: `chunk-${idx + 1}`,
    }));
    const boundedRes = appendSessionStreamEntries([], manyEntries, MAX_SESSION_STREAM_ENTRIES);
    assert.equal(boundedRes.entries.length, 500);
    assert.equal(boundedRes.truncated, true);
    assert.equal(boundedRes.entries[0].eventSeq, 61);
    assert.equal(boundedRes.lastEventSeq, 560);

    // 3. Health Alert Strip surface gating + Swarm Workstreams + Live Log & Diff Drawer
    const sampleSwarms = [
      {
        swarmId: 'swarm-plan-c-01',
        title: 'Plan C Multi-Host Build',
        councilMode: 'orchestrate',
        source: 'correlated',
        hostCount: 2,
        activeWorkerCount: 2,
        pendingApprovalCount: 1,
        updatedAt: '2026-01-01T00:00:00.000Z',
        threads: [
          {
            threadId: 'thread-build',
            title: 'Compile & Verify',
            status: 'active',
            workers: [
              {
                workerName: 'builder',
                role: 'remote-worker',
                location: 'remote',
                hostId: 'host-dc1',
                hostDisplayName: 'SERVER-01',
                ownerLabel: 'builder@SERVER-01',
                sessionId: 'sess-swarm-1',
                threadId: 'thread-build',
                status: 'working',
                activeTransport: 'overlay-https',
                pendingApprovals: 1,
                landingMode: 'patch',
                landingStatus: 'active',
              },
              {
                workerName: 'verifier',
                role: 'verifier',
                location: 'remote',
                hostId: 'host-lap1',
                hostDisplayName: 'LAPTOP-01',
                ownerLabel: 'verifier@LAPTOP-01',
                sessionId: 'sess-swarm-2',
                threadId: 'thread-build',
                status: 'completed',
                activeTransport: 'relay-wss-e2ee',
                pendingApprovals: 0,
                landingMode: 'ephemeral_branch',
                landingStatus: 'branch_pushed',
                ephemeralBranch: {
                  branchName: 'swarm/swarm-plan-c-01/verifier',
                  commitSha: 'abcdef1234567890',
                  remoteName: 'origin',
                },
              },
            ],
          },
        ],
        workers: [],
      },
    ];

    const sampleStreamEntries = [
      {
        eventSeq: 1,
        timestamp: '2026-01-01T00:00:01.000Z',
        type: 'turn.delta',
        channel: 'thought',
        text: 'Planning test matrix...',
      },
      {
        eventSeq: 2,
        timestamp: '2026-01-01T00:00:02.000Z',
        type: 'turn.delta',
        channel: 'message',
        text: 'Running workspace checks ',
      },
      {
        eventSeq: 3,
        timestamp: '2026-01-01T00:00:03.000Z',
        type: 'turn.delta',
        channel: 'message',
        text: 'now.',
      },
      {
        eventSeq: 4,
        timestamp: '2026-01-01T00:00:04.000Z',
        type: 'turn.tool_call',
        toolName: 'run_command',
        toolStatus: 'completed',
        summary: 'npm run test:unit',
        text: 'All 101 tests passed.',
      },
      {
        eventSeq: 5,
        timestamp: '2026-01-01T00:00:05.000Z',
        type: 'turn.diff',
        path: 'src/ui.ts',
        diff: xssDiff,
      },
    ];

    const alertSnapshot = {
      hosts: [
        {
          schemaVersion: 1,
          hostId: 'host-dc1',
          displayName: 'SERVER-01',
          publicKeyPem: 'pk-dc1',
          daemonVersion: '1.2.1',
          resources: { platform: 'win32', arch: 'x64', cpuCount: 16, memoryBytes: 64e9, freeMemoryBytes: 32e9 },
          drivers: [],
          transports: [{ kind: 'overlay-https', endpoint: 'https://100.64.0.5:8443' }],
          workspaces: [],
          maxAllowedMode: 'turbo',
          activeSessions: 1,
          pendingCreations: 0,
          issuedAt: '2026-01-01T00:00:00.000Z',
          signature: 'sig-dc1',
        },
      ],
      sessions: [
        {
          sessionId: 'sess-swarm-1',
          driverKind: 'agy-acp',
          driverSessionId: 'drv-1',
          hostId: 'host-dc1',
          workspaceId: 'repo-main',
          isolationMode: 'worktree',
          worktreeBranch: 'ag-remote/sess-swarm-1',
          swarmContext: {
            swarmId: 'swarm-plan-c-01',
            threadId: 'thread-build',
            workerName: 'builder',
            role: 'remote-worker',
            councilMode: 'orchestrate',
          },
          landingMode: 'patch',
          effectiveMode: 'sandbox_auto',
          notInherited: [],
          lifecycle: 'running',
          origin: { hostId: 'local-1', depth: 1, onComplete: 'notify_origin' },
          delegationChain: [],
          lastEventSeq: 5,
          queuedCount: 0,
          inputNeeded: [],
          createdAt: '2026-01-01T00:00:00.000Z',
          updatedAt: '2026-01-01T00:00:05.000Z',
        },
      ],
      pendingApprovals: [],
      cursors: { 'host-dc1': 5 },
      healthAlerts: [
        {
          kind: 'attestation_expiring',
          severity: 'warn',
          daysRemaining: 4,
          expiresAt: '2026-01-05T00:00:00.000Z',
          message: 'Broker attestation expires in 4 days.',
        },
        {
          kind: 'relay_quota_exhausted',
          severity: 'warn',
          hostId: 'host-dc1',
          message: 'Free relay quota exhausted; failed over to Overlay.',
        },
      ],
      swarmWorkstreams: sampleSwarms,
    };

    const streamCalls = [];
    const authActionCalls = [];

    const baseMockClient = {
      async getFleetState() { return alertSnapshot; },
      async resolveApproval() { return { resolved: true, approvalId: 'a', status: 'approved' }; },
      async cancelOrDispose() { return { ok: true, status: 'idle' }; },
      async pairHost() { return { paired: true, hostId: 'x', displayName: 'x' }; },
      async manageLease() { return { leases: [] }; },
      async readAuditTail() { return { entries: [] }; },
      async getSwarmWorkstreams() {
        return { swarms: sampleSwarms, updatedAt: '2026-01-01T00:00:05.000Z' };
      },
      async getSessionStream(sessionId, afterEventSeq) {
        streamCalls.push({ sessionId, afterEventSeq });
        return {
          sessionId,
          hostId: 'host-dc1',
          entries: sampleStreamEntries,
          lastEventSeq: 5,
          truncated: false,
        };
      },
    };

    // 3a. Sidecar surface: Health Alert Strip is strictly READ-ONLY (zero Renew Sign-In button, zero data-mcp-only)
    const sidecarDom = createStrictFakeDom();
    const sidecarApp = createFleetBoardApp(sidecarDom.root, {
      ...baseMockClient,
      surface: 'sidecar',
    });
    sidecarApp.applySnapshot(alertSnapshot);
    const scNodes = collectNodes(sidecarDom.root);
    assert.ok(scNodes.some((n) => n.getAttribute('data-health-alert-strip') === 'true'));
    assert.ok(scNodes.some((n) => n.getAttribute('data-health-alert-kind') === 'attestation_expiring'));
    assert.ok(scNodes.some((n) => n.getAttribute('data-health-alert-kind') === 'relay_quota_exhausted'));
    assert.ok(scNodes.some((n) => n.getAttribute('data-health-readonly-hint') === 'true'));
    assert.equal(
      scNodes.some((n) => n.tagName === 'BUTTON' && n.textContent === 'Renew Sign-In'),
      false,
      'Sidecar must NEVER render Renew Sign-In button',
    );
    assert.equal(
      scNodes.filter((n) => n.getAttribute('data-mcp-only') !== null).length,
      0,
      'Sidecar must render zero data-mcp-only nodes',
    );
    sidecarApp.destroy();

    // 3b. MCP App surface: Renew Sign-In button present & wired, Swarm tab + click-to-inspect + Stream Drawer
    const mcpDom = createStrictFakeDom();
    const mcpApp = createFleetBoardApp(mcpDom.root, {
      ...baseMockClient,
      surface: 'mcp_app',
      async authAction(input) {
        authActionCalls.push(input);
        return { ok: true, status: 'pending', authStatus: { signedIn: false } };
      },
    });
    mcpApp.applySnapshot(alertSnapshot);

    const mcpTopNodes = collectNodes(mcpDom.root);
    const renewBtn = mcpTopNodes.find(
      (n) => n.tagName === 'BUTTON' && n.getAttribute('data-action') === 'renew-sign-in',
    );
    assert.ok(renewBtn, 'MCP App must render Renew Sign-In button for attestation alert');
    assert.equal(renewBtn.textContent, 'Renew Sign-In');
    renewBtn.listeners.get('click')();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(authActionCalls.length, 1);
    assert.equal(authActionCalls[0].action, 'start_login');

    // Keyboard ArrowRight from Fleet tab navigates to Hub tab, then to Swarm tab
    const fleetTabBtn = mcpTopNodes.find((n) => n.id === 'agr-tab-fleet');
    assert.ok(fleetTabBtn);
    fleetTabBtn.listeners.get('keydown')({ key: 'ArrowRight', preventDefault() {} });
    assert.equal(mcpApp.state.activeTab, 'hub');
    const hubTabBtn = collectNodes(mcpDom.root).find((n) => n.id === 'agr-tab-hub');
    assert.ok(hubTabBtn);
    hubTabBtn.listeners.get('keydown')({ key: 'ArrowRight', preventDefault() {} });
    assert.equal(mcpApp.state.activeTab, 'swarm');
    await new Promise((r) => setTimeout(r, 10));

    // Verify Swarm Workstreams tab renders thread, <worker>@<host> pills, transport pill, pending approvals, landing status
    const swarmNodes = collectNodes(mcpDom.root);
    assert.ok(swarmNodes.some((n) => n.getAttribute('data-swarm-id') === 'swarm-plan-c-01'));
    assert.ok(swarmNodes.some((n) => n.getAttribute('data-thread-id') === 'thread-build'));
    assert.ok(swarmNodes.some((n) => n.getAttribute('data-worker-owner-pill') === 'builder@SERVER-01'));
    assert.ok(swarmNodes.some((n) => n.getAttribute('data-worker-owner-pill') === 'verifier@LAPTOP-01'));
    assert.ok(swarmNodes.some((n) => n.getAttribute('data-transport-kind') === 'overlay-https'));
    assert.ok(swarmNodes.some((n) => n.getAttribute('data-worker-pending-approvals') === '1'));
    assert.ok(swarmNodes.some((n) => n.getAttribute('data-landing-status') === 'working'));
    assert.ok(swarmNodes.some((n) => n.getAttribute('data-landing-status') === 'branch_pushed'));

    // Click-to-inspect jumps straight into Sessions tab + Live Log & Diff Drawer
    const inspectBtn = swarmNodes.find(
      (n) =>
        n.tagName === 'BUTTON' &&
        n.getAttribute('data-action') === 'inspect-swarm-worker' &&
        n.getAttribute('data-session-id') === 'sess-swarm-1',
    );
    assert.ok(inspectBtn);
    inspectBtn.listeners.get('click')();
    await new Promise((r) => setTimeout(r, 10));

    assert.equal(mcpApp.state.activeTab, 'sessions');
    assert.equal(mcpApp.state.selectedSessionId, 'sess-swarm-1');
    assert.equal(mcpApp.state.narrowSessionDetailOpen, true);
    assert.ok(streamCalls.some((c) => c.sessionId === 'sess-swarm-1'));

    const streamNodes = collectNodes(mcpDom.root);
    assert.ok(streamNodes.some((n) => n.getAttribute('data-stream-drawer') === 'sess-swarm-1'));
    const thoughtBox = streamNodes.find((n) => n.getAttribute('data-stream-channel') === 'thought');
    const messageBox = streamNodes.find((n) => n.getAttribute('data-stream-channel') === 'message');
    assert.ok(thoughtBox, 'Expected thought channel delta block');
    assert.ok(messageBox, 'Expected message channel delta block');
    assert.ok(
      collectNodes(messageBox).some((n) => n.textContent.includes('Running workspace checks now.')),
      'Consecutive message deltas should coalesce cleanly',
    );

    // Collapsible tool call starts collapsed, expands on click
    const toolToggle = streamNodes.find(
      (n) => n.tagName === 'BUTTON' && n.getAttribute('data-action') === 'toggle-tool-call',
    );
    assert.ok(toolToggle);
    assert.equal(toolToggle.getAttribute('aria-expanded'), 'false');
    toolToggle.listeners.get('click')();
    const expandedNodes = collectNodes(mcpDom.root);
    const toolToggleAfter = expandedNodes.find(
      (n) => n.tagName === 'BUTTON' && n.getAttribute('data-action') === 'toggle-tool-call',
    );
    assert.equal(toolToggleAfter.getAttribute('aria-expanded'), 'true');
    assert.ok(
      expandedNodes.some((n) => n.tagName === 'PRE' && n.textContent.includes('All 101 tests passed.')),
    );

    // Diff block rendered inside drawer with + / - lines
    assert.ok(expandedNodes.some((n) => n.getAttribute('data-diff-line') === 'add'));
    assert.ok(expandedNodes.some((n) => n.getAttribute('data-diff-line') === 'del'));

    // Follow / Pause-scroll toggle flips cleanly
    const followBtn = expandedNodes.find(
      (n) => n.tagName === 'BUTTON' && n.getAttribute('data-action') === 'toggle-stream-follow',
    );
    assert.ok(followBtn);
    assert.equal(followBtn.getAttribute('aria-pressed'), 'true');
    followBtn.listeners.get('click')();
    assert.equal(mcpApp.state.streamFollowScroll, false);

    assert.equal(htmlInjectionAttempts, 0);
    mcpApp.destroy();
  });

  it('keeps app_get_swarm_workstreams and app_get_session_stream on normal slots while preserving urgent slot 4 for approvals and revocations', async () => {
    const scheduler = new ToolCallScheduler(3, 4);
    const pending = [];
    const calledTools = [];

    const fakeApp = {
      callServerTool({ name, arguments: args }) {
        calledTools.push({ name, args });
        return new Promise((resolve) => {
          pending.push({ name, resolve });
        });
      },
      getHostCapabilities() {
        return {};
      },
    };

    const transport = createMcpAppTransport(fakeApp, scheduler);

    // Occupy all 3 normal slots with swarm + session stream + fleet state, plus queue 1 normal call
    const pSwarm = transport.getSwarmWorkstreams({ includeDisposed: false });
    const pStream = transport.getSessionStream('sess-42', 10, { hostId: 'h1', limit: 200 });
    const pFleet = transport.getFleetState({ includeOffline: true });
    const pQueuedStream = transport.getSessionStream({ sessionId: 'sess-99', afterEventSeq: 5 });
    await Promise.resolve();

    assert.equal(scheduler.inFlightNormal, 3);
    assert.equal(scheduler.pendingNormal, 1);
    assert.deepEqual(
      calledTools.map((c) => c.name),
      ['app_get_swarm_workstreams', 'app_get_session_stream', 'app_get_fleet_state'],
    );
    assert.deepEqual(calledTools[1].args, {
      sessionId: 'sess-42',
      hostId: 'h1',
      afterEventSeq: 10,
      limit: 200,
    });

    // Urgent approval MUST jump straight into reserved slot 4 immediately!
    const pUrgentApproval = transport.resolveApproval({
      hostId: 'h1',
      sessionId: 'sess-42',
      approvalId: 'appr-1',
      decision: 'approve',
    });
    await Promise.resolve();
    assert.equal(scheduler.inFlightUrgent, 1);
    assert.equal(scheduler.inFlightTotal, 4);
    assert.equal(calledTools[3].name, 'app_resolve_approval');

    const resolveNamed = (toolName, structuredContent) => {
      const idx = pending.findIndex((item) => item.name === toolName);
      assert.ok(idx >= 0, `Missing pending call for ${toolName}`);
      const [entry] = pending.splice(idx, 1);
      entry.resolve({ structuredContent });
    };

    resolveNamed('app_resolve_approval', { resolved: true, approvalId: 'appr-1', status: 'approved' });
    await pUrgentApproval;
    await Promise.resolve();

    // Urgent revoke MUST also jump straight into slot 4 while the 3 normal calls remain in flight!
    const pUrgentRevoke = transport.revokePeer({ hostId: 'h1', reason: 'emergency' });
    await Promise.resolve();
    assert.equal(scheduler.inFlightUrgent, 1);
    assert.equal(scheduler.inFlightTotal, 4);
    assert.equal(calledTools[4].name, 'app_revoke_peer');

    resolveNamed('app_revoke_peer', {
      revoked: true,
      hostId: 'h1',
      revokedAt: '2026-01-01T00:00:00.000Z',
      brokerRevoked: true,
      revokedLeaseCount: 0,
      revokedLeaseIds: [],
    });
    resolveNamed('app_get_swarm_workstreams', { swarms: [], updatedAt: '2026-01-01T00:00:00.000Z' });
    resolveNamed('app_get_session_stream', { sessionId: 'sess-42', entries: [], lastEventSeq: 10 });
    resolveNamed('app_get_fleet_state', { hosts: [], sessions: [], pendingApprovals: [], cursors: {} });
    await Promise.all([pUrgentRevoke, pSwarm, pStream, pFleet]);
    await Promise.resolve();

    assert.equal(calledTools[5].name, 'app_get_session_stream');
    assert.deepEqual(calledTools[5].args, { sessionId: 'sess-99', afterEventSeq: 5 });
    resolveNamed('app_get_session_stream', { sessionId: 'sess-99', entries: [], lastEventSeq: 5 });
    await pQueuedStream;
    await Promise.resolve();
    assert.equal(scheduler.inFlightTotal, 0);
  });

  it('renders Host Card driver pills (ACP, A2A v1.0, AGY SDK + profile titles, unavailable excluded/muted) and Session / Swarm driver badges with zero innerHTML usage', () => {
    let htmlInjectionAttempts = 0;

    function createStrictDom() {
      class StrictNode {
        constructor(tag) {
          this.tagName = tag.toUpperCase();
          this.id = '';
          this.className = '';
          this.textContent = '';
          this.title = '';
          this.attrs = new Map();
          this.children = [];
          this.style = {};
          this.dataset = {};
          this.disabled = false;
          this.type = '';
          this.value = '';
          this.checked = false;
          this.selected = false;
          this.tabIndex = 0;
          this.scrollTop = 0;
          this.scrollHeight = 200;
          this.listeners = new Map();
          this.classList = {
            contains: (c) => this.className.split(/\s+/).includes(c),
            toggle: () => {},
          };
        }
        set innerHTML(_v) {
          htmlInjectionAttempts += 1;
          throw new Error('Forbidden HTML write');
        }
        set outerHTML(_v) {
          htmlInjectionAttempts += 1;
          throw new Error('Forbidden HTML write');
        }
        insertAdjacentHTML() {
          htmlInjectionAttempts += 1;
          throw new Error('Forbidden HTML insertion');
        }
        setAttribute(k, v) {
          this.attrs.set(k, String(v));
        }
        getAttribute(k) {
          return this.attrs.get(k) ?? null;
        }
        appendChild(child) {
          this.children.push(child);
          return child;
        }
        replaceChildren(...nodes) {
          this.children = [...nodes];
        }
        addEventListener(ev, fn) {
          this.listeners.set(ev, fn);
        }
        focus() {}
        querySelector() {
          return null;
        }
        querySelectorAll() {
          return [];
        }
        closest() {
          return null;
        }
      }

      const doc = {
        activeElement: null,
        documentElement: new StrictNode('html'),
        createElement(tag) {
          const n = new StrictNode(tag);
          n.ownerDocument = doc;
          return n;
        },
        createElementNS(_ns, tag) {
          const n = new StrictNode(tag);
          n.ownerDocument = doc;
          return n;
        },
        createTextNode(text) {
          const n = new StrictNode('#text');
          n.textContent = String(text);
          return n;
        },
      };
      doc.documentElement.ownerDocument = doc;
      return { doc, root: doc.createElement('div') };
    }

    function collectNodes(node, out = []) {
      out.push(node);
      for (const c of node.children ?? []) collectNodes(c, out);
      return out;
    }

    // 1. Direct helper checks for labels, tooltips, and unavailable muting
    assert.equal(formatDriverPillMeta('agy-acp').label, 'ACP');
    assert.equal(formatDriverPillMeta('a2a-v1.0').label, 'A2A v1.0');
    assert.equal(formatDriverPillMeta('agy-sdk').label, 'AGY SDK');
    assert.equal(formatDriverPillMeta('ahp-v1.1').label, 'AHP v1.1');

    const directDom = createStrictDom();
    const unavailableStub = {
      kind: 'ahp-v1.1',
      version: '1.1.0-stub',
      available: false,
      capabilities: [],
      details: 'Deferred phase-2 stub',
    };
    const mutedPill = renderDriverPill(directDom.doc, unavailableStub);
    assert.equal(mutedPill.textContent, 'AHP v1.1');
    assert.equal(mutedPill.getAttribute('data-driver-available'), 'false');
    assert.ok(mutedPill.classList.contains('agr-drv-unavailable'));
    assert.ok(formatDriverTooltip(unavailableStub).includes('(unavailable)'));

    const directBadge = renderSessionDriverBadge(directDom.doc, 'agy-sdk', 'local-compat', 'session');
    assert.equal(directBadge.textContent, 'AGY SDK · local-compat');
    assert.equal(directBadge.getAttribute('data-session-driver-kind'), 'agy-sdk');
    assert.equal(directBadge.getAttribute('data-session-driver-profile'), 'local-compat');
    assert.equal(directBadge.getAttribute('data-driver-badge-scope'), 'session');

    // 2. Host Card live driver pills + unavailable driver exclusion + tooltip profiles/capabilities
    const multiDriverSnapshot = {
      hosts: [
        {
          schemaVersion: 1,
          hostId: 'host-multi-1',
          displayName: 'WORKSTATION-01',
          publicKeyPem: 'pk-multi',
          daemonVersion: '1.3.0',
          resources: {
            platform: 'win32',
            arch: 'x64',
            cpuCount: 16,
            memoryBytes: 64e9,
            freeMemoryBytes: 32e9,
          },
          drivers: [
            {
              kind: 'agy-acp',
              version: '1.5.23',
              available: true,
              capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
            },
            {
              kind: 'a2a-v1.0',
              version: '1.0.0',
              available: true,
              capabilities: ['cancel', 'diffs'],
              profiles: [
                { id: 'research', label: 'Research Agent', backend: 'a2a-v1.0' },
                { id: 'triage', label: 'Triage Agent', backend: 'a2a-v1.0' },
              ],
            },
            {
              kind: 'agy-sdk',
              version: '0.2.0',
              available: true,
              capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
              profiles: [
                { id: 'local-compat', label: 'Local Ollama', backend: 'local-compat' },
                { id: 'on-device', label: 'LiteRT Worker', backend: 'litert' },
              ],
              details: '<img src=x onerror=alert(1)>',
            },
            {
              kind: 'ahp-v1.1',
              version: '0.0.0',
              available: false,
              capabilities: [],
              details: 'Deferred',
            },
          ],
          transports: [{ kind: 'overlay-https', endpoint: 'https://100.64.0.10:8443' }],
          workspaces: [],
          maxAllowedMode: 'turbo',
          activeSessions: 3,
          pendingCreations: 0,
          issuedAt: '2026-01-01T00:00:00.000Z',
          signature: 'sig-multi',
        },
      ],
      sessions: [
        {
          sessionId: 'sess-acp-1',
          driverKind: 'agy-acp',
          driverSessionId: 'drv-acp-1',
          hostId: 'host-multi-1',
          workspaceId: 'repo-main',
          isolationMode: 'worktree',
          effectiveMode: 'sandbox_auto',
          notInherited: [],
          lifecycle: 'running',
          origin: { hostId: 'local-1', depth: 1, onComplete: 'notify_origin' },
          delegationChain: [],
          lastEventSeq: 3,
          queuedCount: 0,
          inputNeeded: [],
          swarmContext: {
            swarmId: 'swarm-multi-drv',
            threadId: 'thread-hetero',
            workerName: 'coder',
            role: 'author',
          },
          createdAt: '2026-01-01T00:00:00.000Z',
          updatedAt: '2026-01-01T00:00:03.000Z',
        },
        {
          sessionId: 'sess-a2a-2',
          driverKind: 'a2a-v1.0',
          driverProfile: 'research',
          driverSessionId: 'drv-a2a-2',
          hostId: 'host-multi-1',
          workspaceId: 'repo-main',
          isolationMode: 'none',
          effectiveMode: 'bridged',
          notInherited: [],
          lifecycle: 'running',
          origin: { hostId: 'local-1', depth: 1, onComplete: 'notify_origin' },
          delegationChain: [],
          lastEventSeq: 4,
          queuedCount: 0,
          inputNeeded: [],
          swarmContext: {
            swarmId: 'swarm-multi-drv',
            threadId: 'thread-hetero',
            workerName: 'researcher',
            role: 'investigator',
          },
          createdAt: '2026-01-01T00:00:00.000Z',
          updatedAt: '2026-01-01T00:00:04.000Z',
        },
        {
          sessionId: 'sess-sdk-3',
          driverKind: 'agy-sdk',
          driverProfile: 'local-compat',
          driverSessionId: 'drv-sdk-3',
          hostId: 'host-multi-1',
          workspaceId: 'repo-main',
          isolationMode: 'worktree',
          effectiveMode: 'sandbox_auto',
          notInherited: [],
          lifecycle: 'completed',
          origin: { hostId: 'local-1', depth: 1, onComplete: 'notify_origin' },
          delegationChain: [],
          lastEventSeq: 5,
          queuedCount: 0,
          inputNeeded: [],
          swarmContext: {
            swarmId: 'swarm-multi-drv',
            threadId: 'thread-hetero',
            workerName: 'sdk-worker',
            role: 'verifier',
          },
          createdAt: '2026-01-01T00:00:00.000Z',
          updatedAt: '2026-01-01T00:00:05.000Z',
        },
      ],
      pendingApprovals: [],
      cursors: { 'host-multi-1': 5 },
    };

    const dom = createStrictDom();
    const mockClient = {
      surface: 'mcp_app',
      async getFleetState() {
        return multiDriverSnapshot;
      },
      async resolveApproval() {
        return { resolved: true, approvalId: 'a', status: 'approved' };
      },
      async cancelOrDispose() {
        return { ok: true, status: 'idle' };
      },
      async pairHost() {
        return { paired: true, hostId: 'x', displayName: 'x' };
      },
      async manageLease() {
        return { leases: [] };
      },
      async readAuditTail() {
        return { entries: [] };
      },
    };

    const app = createFleetBoardApp(dom.root, mockClient);
    app.applySnapshot(multiDriverSnapshot);

    // Check Fleet tab Host Card driver pills
    const fleetNodes = collectNodes(dom.root);
    const driverRow = fleetNodes.find((n) => n.getAttribute('data-host-drivers') === 'host-multi-1');
    assert.ok(driverRow, 'Host Card must render a live drivers row');
    const driverPills = collectNodes(driverRow).filter((n) => n.getAttribute('data-driver-kind') !== null);
    assert.deepEqual(
      driverPills.map((p) => p.getAttribute('data-driver-kind')),
      ['agy-acp', 'a2a-v1.0', 'agy-sdk'],
      'Unavailable ahp-v1.1 stub must be excluded from live Host Card driver pills',
    );
    assert.deepEqual(
      driverPills.map((p) => p.textContent),
      ['ACP', 'A2A v1.0', 'AGY SDK'],
    );
    const a2aPill = driverPills.find((p) => p.getAttribute('data-driver-kind') === 'a2a-v1.0');
    assert.equal(a2aPill.getAttribute('data-driver-profiles'), 'research,triage');
    assert.ok(a2aPill.title.includes('profiles: research (a2a-v1.0), triage (a2a-v1.0)'));
    assert.ok(a2aPill.title.includes('capabilities: cancel, diffs'));

    const sdkPill = driverPills.find((p) => p.getAttribute('data-driver-kind') === 'agy-sdk');
    assert.equal(sdkPill.getAttribute('data-driver-profiles'), 'local-compat,on-device');
    assert.ok(sdkPill.title.includes('local-compat (local-compat)'));
    assert.ok(sdkPill.title.includes('on-device (litert)'));
    assert.ok(sdkPill.title.includes('capabilities: fork, steer, cancel, diffs, subagent_approvals, sandbox'));

    // 3. Check Sessions tab rows + Detail Drawer driver badges
    app.selectTab('sessions', { sessionId: 'sess-a2a-2' });
    const sessionNodes = collectNodes(dom.root);
    const sessionBadges = sessionNodes.filter(
      (n) => n.getAttribute('data-driver-badge-scope') === 'session',
    );
    const sessionBadgeTexts = sessionBadges.map((b) => b.textContent);
    assert.ok(sessionBadgeTexts.includes('ACP'), 'Expected ACP badge on session row');
    assert.ok(
      sessionBadgeTexts.includes('A2A v1.0 · research'),
      'Expected A2A v1.0 · research badge on session row & drawer',
    );
    assert.ok(
      sessionBadgeTexts.includes('AGY SDK · local-compat'),
      'Expected AGY SDK · local-compat badge on session row',
    );
    assert.ok(
      sessionBadges.some(
        (b) =>
          b.getAttribute('data-session-driver-kind') === 'a2a-v1.0' &&
          b.getAttribute('data-session-driver-profile') === 'research',
      ),
    );
    assert.ok(
      sessionBadges.some(
        (b) =>
          b.getAttribute('data-session-driver-kind') === 'agy-sdk' &&
          b.getAttribute('data-session-driver-profile') === 'local-compat',
      ),
    );

    // 4. Check Swarm Workstreams tab worker driver badges (derived & correlated)
    app.selectTab('swarm');
    const swarmNodes = collectNodes(dom.root);
    const swarmBadges = swarmNodes.filter(
      (n) => n.getAttribute('data-driver-badge-scope') === 'swarm',
    );
    assert.deepEqual(
      swarmBadges.map((b) => b.textContent),
      ['ACP', 'A2A v1.0 · research', 'AGY SDK · local-compat'],
    );
    assert.deepEqual(
      swarmBadges.map((b) => b.getAttribute('data-session-driver-kind')),
      ['agy-acp', 'a2a-v1.0', 'agy-sdk'],
    );
    assert.equal(swarmBadges[1].getAttribute('data-session-driver-profile'), 'research');
    assert.equal(swarmBadges[2].getAttribute('data-session-driver-profile'), 'local-compat');

    assert.equal(htmlInjectionAttempts, 0);
    app.destroy();
  });

  it('renders retired/waiting local swarm workers neutrally without false failed pills, preserves red failed for true failures, and filters Active vs History accurately', () => {
    // 1. Direct formatLandingStatusMeta assertions
    assert.deepEqual(formatLandingStatusMeta(undefined, 'killed'), {
      label: 'retired',
      className: 'agr-pill',
      normalized: 'retired',
    });
    assert.deepEqual(formatLandingStatusMeta(undefined, 'waiting'), {
      label: 'waiting',
      className: 'agr-pill',
      normalized: 'waiting',
    });
    assert.deepEqual(formatLandingStatusMeta(undefined, 'completed'), {
      label: 'completed',
      className: 'agr-pill agr-pill-ok',
      normalized: 'completed',
    });
    assert.deepEqual(formatLandingStatusMeta(undefined, 'disposed'), {
      label: 'disposed',
      className: 'agr-pill',
      normalized: 'disposed',
    });
    assert.deepEqual(formatLandingStatusMeta(undefined, 'failed'), {
      label: 'failed',
      className: 'agr-pill agr-pill-danger',
      normalized: 'failed',
    });
    assert.deepEqual(formatLandingStatusMeta('failed', 'failed'), {
      label: 'failed',
      className: 'agr-pill agr-pill-danger',
      normalized: 'failed',
    });
    assert.deepEqual(formatLandingStatusMeta('patch_ready', 'completed'), {
      label: 'patch ready',
      className: 'agr-pill agr-pill-ok',
      normalized: 'patch_ready',
    });

    // 2. Direct isSwarmActive assertions
    const historicalSwarm = {
      swarmId: 'swarm-hist-local-01',
      title: 'Historical Local Swarm',
      source: 'local_only',
      hostCount: 1,
      activeWorkerCount: 0,
      pendingApprovalCount: 0,
      updatedAt: '2026-12-12T10:00:00.000Z',
      threads: [
        {
          threadId: 't-hist',
          title: 'Completed Local Work',
          status: 'done',
          workers: [
            {
              workerName: 'done-worker',
              role: 'worker',
              location: 'local',
              hostId: 'local-pc1',
              hostDisplayName: 'WORKSTATION-01',
              ownerLabel: 'done-worker@WORKSTATION-01',
              status: 'completed',
              pendingApprovals: 0,
            },
            {
              workerName: 'retired-worker',
              role: 'worker',
              location: 'local',
              hostId: 'local-pc1',
              hostDisplayName: 'WORKSTATION-01',
              ownerLabel: 'retired-worker@WORKSTATION-01',
              status: 'killed',
              pendingApprovals: 0,
            },
            {
              workerName: 'coordinator',
              role: 'coordinator',
              location: 'local',
              hostId: 'local-pc1',
              hostDisplayName: 'WORKSTATION-01',
              ownerLabel: 'coordinator@WORKSTATION-01',
              status: 'waiting',
              pendingApprovals: 0,
            },
          ],
        },
      ],
      workers: [],
    };
    const activeSwarm = {
      swarmId: 'swarm-active-mixed-02',
      title: 'Active Correlated Swarm',
      source: 'correlated',
      hostCount: 2,
      activeWorkerCount: 1,
      pendingApprovalCount: 0,
      updatedAt: '2026-12-13T00:15:00.000Z',
      threads: [
        {
          threadId: 't-live',
          title: 'Live Execution',
          status: 'failed',
          workers: [
            {
              workerName: 'live-local',
              role: 'worker',
              location: 'local',
              hostId: 'local-pc1',
              hostDisplayName: 'WORKSTATION-01',
              ownerLabel: 'live-local@WORKSTATION-01',
              status: 'working',
              pendingApprovals: 0,
            },
            {
              workerName: 'failed-remote',
              role: 'remote-worker',
              location: 'remote',
              hostId: 'host-dc1',
              hostDisplayName: 'SERVER-01',
              ownerLabel: 'failed-remote@SERVER-01',
              sessionId: 'sess-fail-1',
              status: 'failed',
              landingStatus: 'failed',
              pendingApprovals: 0,
            },
          ],
        },
      ],
      workers: [],
    };
    assert.equal(isSwarmActive(historicalSwarm), false);
    assert.equal(isSwarmActive(activeSwarm), true);
    assert.equal(isSwarmActive({ ...historicalSwarm, pendingApprovalCount: 1 }), true);

    // 3. DOM rendering verification on both MCP App and Sidecar surfaces
    function createDom() {
      class Node {
        constructor(tag) {
          this.tagName = tag.toUpperCase();
          this.id = '';
          this.className = '';
          this.textContent = '';
          this.title = '';
          this.attrs = new Map();
          this.children = [];
          this.style = {};
          this.dataset = {};
          this.disabled = false;
          this.type = '';
          this.value = '';
          this.checked = false;
          this.selected = false;
          this.tabIndex = 0;
          this.listeners = new Map();
          this.classList = {
            contains: (c) => this.className.split(/\s+/).includes(c),
            toggle: () => {},
          };
        }
        setAttribute(k, v) { this.attrs.set(k, String(v)); }
        getAttribute(k) { return this.attrs.get(k) ?? null; }
        appendChild(child) { this.children.push(child); return child; }
        replaceChildren(...nodes) { this.children = [...nodes]; }
        addEventListener(ev, fn) { this.listeners.set(ev, fn); }
        focus() {}
        querySelector() { return null; }
        querySelectorAll() { return []; }
        closest() { return null; }
      }
      const doc = {
        activeElement: null,
        documentElement: new Node('html'),
        createElement(tag) { const n = new Node(tag); n.ownerDocument = doc; return n; },
        createElementNS(_ns, tag) { const n = new Node(tag); n.ownerDocument = doc; return n; },
        createTextNode(text) { const n = new Node('#text'); n.textContent = String(text); return n; },
      };
      doc.documentElement.ownerDocument = doc;
      return { doc, root: doc.createElement('div') };
    }
    function collect(node, out = []) {
      out.push(node);
      for (const c of node.children ?? []) collect(c, out);
      return out;
    }

    for (const surface of ['mcp_app', 'sidecar']) {
      const dom = createDom();
      const snapshot = {
        hosts: [],
        sessions: [],
        pendingApprovals: [],
        cursors: {},
        swarmWorkstreams: [activeSwarm, historicalSwarm],
      };
      const client = {
        surface,
        async getFleetState() { return snapshot; },
        async resolveApproval() { return { resolved: true, approvalId: 'a', status: 'approved' }; },
        async cancelOrDispose() { return { ok: true, status: 'idle' }; },
        async pairHost() { return { paired: true, hostId: 'x', displayName: 'x' }; },
        async manageLease() { return { leases: [] }; },
        async readAuditTail() { return { entries: [] }; },
        async getSwarmWorkstreams() { return { swarms: [activeSwarm, historicalSwarm], updatedAt: '2026-12-13T00:15:00.000Z' }; },
      };
      const app = createFleetBoardApp(dom.root, client, { initialTab: 'swarm' });
      app.applySnapshot(snapshot);

      const allNodes = collect(dom.root);
      // Topbar Swarm tab badge reflects active swarms ONLY (1, not 2)
      const swarmTabBtn = allNodes.find((n) => n.id === 'agr-tab-swarm');
      assert.ok(swarmTabBtn);
      const tabBadge = collect(swarmTabBtn).find((n) => n.classList.contains('agr-tab-count'));
      assert.equal(tabBadge?.textContent, '1', `${surface}: topbar Swarm tab count must count active swarms only`);

      // Active Swarms KPI reflects 1 (not 2)
      const activeSwarmsKpi = allNodes.find((n) => n.getAttribute('data-swarm-kpi-value') === 'active-swarms');
      assert.equal(activeSwarmsKpi?.textContent, '1', `${surface}: Active Swarms KPI must be 1`);

      // Retired local worker: neutral styling, label "retired", ZERO landing pill, ZERO danger/failed styling
      const retiredRow = allNodes.find((n) => n.getAttribute('data-worker-name') === 'retired-worker');
      assert.ok(retiredRow);
      const retiredNodes = collect(retiredRow);
      assert.equal(retiredNodes.some((n) => n.getAttribute('data-landing-status') !== null), false);
      assert.equal(retiredNodes.some((n) => n.classList.contains('agr-pill-danger')), false);
      assert.equal(retiredNodes.some((n) => n.classList.contains('agr-dot-offline')), false);
      const retiredPill = retiredNodes.find((n) => n.getAttribute('data-worker-status') === 'killed');
      assert.equal(retiredPill?.textContent, 'retired');
      assert.equal(retiredPill?.className, 'agr-pill');

      // Completed local worker: positive agr-pill-ok, ZERO landing pill
      const doneRow = allNodes.find((n) => n.getAttribute('data-worker-name') === 'done-worker');
      assert.ok(doneRow);
      const doneNodes = collect(doneRow);
      assert.equal(doneNodes.some((n) => n.getAttribute('data-landing-status') !== null), false);
      const donePill = doneNodes.find((n) => n.getAttribute('data-worker-status') === 'completed');
      assert.equal(donePill?.textContent, 'completed');
      assert.ok(donePill?.classList.contains('agr-pill-ok'));

      // Waiting local coordinator: neutral pill, ZERO blue working landing pill
      const coordRow = allNodes.find((n) => n.getAttribute('data-worker-name') === 'coordinator');
      assert.ok(coordRow);
      const coordNodes = collect(coordRow);
      assert.equal(coordNodes.some((n) => n.getAttribute('data-landing-status') !== null), false);
      const coordPill = coordNodes.find((n) => n.getAttribute('data-worker-status') === 'waiting');
      assert.equal(coordPill?.textContent, 'waiting');
      assert.equal(coordPill?.className, 'agr-pill');

      // True failed remote worker STILL renders red failed landing pill, red dot, and red status pill
      const failedRow = allNodes.find((n) => n.getAttribute('data-worker-name') === 'failed-remote');
      assert.ok(failedRow);
      const failedNodes = collect(failedRow);
      const failedLanding = failedNodes.find((n) => n.getAttribute('data-landing-status') === 'failed');
      assert.equal(failedLanding?.textContent, 'failed');
      assert.ok(failedLanding?.classList.contains('agr-pill-danger'));
      assert.ok(failedNodes.some((n) => n.classList.contains('agr-dot-offline')));
      const failedStatus = failedNodes.find((n) => n.getAttribute('data-worker-status') === 'failed');
      assert.equal(failedStatus?.textContent, 'failed');
      assert.ok(failedStatus?.classList.contains('agr-pill-danger'));

      // Filter chips: Active -> only activeSwarm; History -> only historicalSwarm
      const activeFilterBtn = allNodes.find((n) => n.getAttribute('data-swarm-filter') === 'active');
      assert.equal(activeFilterBtn?.textContent, 'Active (1)');
      activeFilterBtn.listeners.get('click')();
      const activeOnlyCards = collect(dom.root).filter((n) => n.getAttribute('data-swarm-id') !== null);
      assert.deepEqual(
        activeOnlyCards.map((c) => c.getAttribute('data-swarm-id')),
        ['swarm-active-mixed-02'],
      );

      const histFilterBtn = collect(dom.root).find((n) => n.getAttribute('data-swarm-filter') === 'history');
      assert.equal(histFilterBtn?.textContent, 'History (1)');
      histFilterBtn.listeners.get('click')();
      const histOnlyCards = collect(dom.root).filter((n) => n.getAttribute('data-swarm-id') !== null);
      assert.deepEqual(
        histOnlyCards.map((c) => c.getAttribute('data-swarm-id')),
        ['swarm-hist-local-01'],
      );

      // Selected swarmFilter persists across subsequent live applySnapshot() refreshes
      app.applySnapshot({
        ...snapshot,
        swarmWorkstreams: [activeSwarm, historicalSwarm],
      });
      assert.equal(app.state.swarmFilter, 'history', `${surface}: swarmFilter must persist across applySnapshot`);
      const histAfterRefreshCards = collect(dom.root).filter((n) => n.getAttribute('data-swarm-id') !== null);
      assert.deepEqual(
        histAfterRefreshCards.map((c) => c.getAttribute('data-swarm-id')),
        ['swarm-hist-local-01'],
      );

      app.destroy();
    }
  });

  it('enforces AntiGravity Onyx CSS token parity, themeType parsing, Sidecar-only Google Fonts, and hides manual theme toggle under host theme', () => {
    const css = readFileSync(join(REPO_ROOT, 'packages', 'ui-shared', 'src', 'styles.css'), 'utf8');
    // P0 token mapping fixes verified against Antigravity MCP host contract
    assert.ok(css.includes('--agr-border: var(--color-border-secondary, var(--border,'));
    assert.ok(css.includes('--agr-card-border: var(--color-border-primary, var(--card-border,'));
    assert.ok(css.includes('--agr-fg-muted: var(--color-text-tertiary, var(--muted-foreground,'));
    assert.ok(css.includes('--agr-fg-faint: var(--color-text-disabled, var(--placeholder,'));
    assert.ok(css.includes('--agr-muted-bg: var(--color-background-disabled, var(--muted,'));
    assert.ok(css.includes('--agr-secondary: var(--color-background-tertiary, var(--secondary,'));
    // Must NEVER bind Antigravity's 100% opaque --color-border-{success,warning,danger,info}
    assert.equal(css.includes('--color-border-success'), false);
    assert.equal(css.includes('--color-border-warning'), false);
    assert.equal(css.includes('--color-border-danger'), false);
    assert.equal(css.includes('--color-border-info'), false);
    // Canonical Onyx Light/Dark fallback hexes & 12px text floor & inline transparency & scoped Google Sans axes
    assert.ok(css.includes('--agr-bg: var(--color-background-primary, var(--background, #ffffff));'));
    assert.ok(css.includes('--text-2xs: 12px;'));
    assert.ok(css.includes(':root[data-surface="inline"]'));
    assert.ok(css.includes('background: transparent !important;'));
    assert.ok(css.includes(':root[data-fonts="google-sans"] body'));

    // Sidecar index.html loads Google Sans Flex & Google Sans Code with zero inline event handlers
    const sidecarHtml = readFileSync(join(REPO_ROOT, 'packages', 'sidecar-board', 'src', 'index.html'), 'utf8');
    assert.ok(sidecarHtml.includes('data-fonts="google-sans"'));
    assert.ok(sidecarHtml.includes('https://fonts.googleapis.com/css2?family=Google+Sans+Flex'));
    assert.ok(sidecarHtml.includes('https://fonts.gstatic.com'));
    assert.equal(/\bonload\s*=/i.test(sidecarHtml), false);

    // normalizeHostThemeType handles light, dark, hcLight, hcDark
    assert.equal(normalizeHostThemeType('dark'), 'dark');
    assert.equal(normalizeHostThemeType('hcDark'), 'dark');
    assert.equal(normalizeHostThemeType('light'), 'light');
    assert.equal(normalizeHostThemeType('hcLight'), 'light');
    assert.equal(normalizeHostThemeType('Onyx Dark'), null);

    // installSidecarThemeBridge parses payload.themeType even when payload.theme is a human label
    const listeners = new Map();
    const prevWin = globalThis.window;
    globalThis.window = {
      addEventListener(ev, fn) { listeners.set(ev, fn); },
      removeEventListener(ev) { listeners.delete(ev); },
    };
    try {
      const root = createMockRootElement();
      const events = [];
      const cleanup = installSidecarThemeBridge(root, {
        onThemeChange(theme, source) {
          events.push({ theme, source });
        },
      });
      const onMsg = listeners.get('message');
      assert.equal(typeof onMsg, 'function');
      onMsg({
        data: {
          type: 'theme-change',
          payload: {
            theme: 'Onyx Dark',
            themeType: 'dark',
            cssVariables: { '--background': '#070708', '--foreground': '#ffffff' },
          },
        },
      });
      assert.equal(root.dataset.theme, 'dark');
      assert.equal(root.dataset.themeSource, 'host');
      assert.equal(hasHostThemeTokens(root), true);

      onMsg({
        data: {
          type: 'theme-change',
          payload: {
            theme: 'Onyx High Contrast Light',
            themeType: 'hcLight',
            cssVariables: { '--background': '#ffffff', '--foreground': '#0a0a0c' },
          },
        },
      });
      assert.equal(root.dataset.theme, 'light');
      assert.equal(root.dataset.themeSource, 'host');
      assert.ok(events.some((e) => e.theme === 'dark' && e.source === 'host'));
      assert.ok(events.some((e) => e.theme === 'light' && e.source === 'host'));
      cleanup();
    } finally {
      if (prevWin === undefined) delete globalThis.window;
      else globalThis.window = prevWin;
    }

    // Topbar hides manual theme toggle when host theme is active, shows it in standalone mode
    function makeSimpleDom(hostTheme) {
      class N {
        constructor(tag) {
          this.tagName = tag.toUpperCase();
          this.id = '';
          this.className = '';
          this.textContent = '';
          this.title = '';
          this.attrs = new Map();
          this.children = [];
          this.style = { getPropertyValue: () => '' };
          this.dataset = {};
          this.listeners = new Map();
          this.classList = { contains: (c) => this.className.split(/\s+/).includes(c), toggle: () => {} };
        }
        setAttribute(k, v) { this.attrs.set(k, String(v)); }
        getAttribute(k) { return this.attrs.get(k) ?? null; }
        appendChild(c) { this.children.push(c); return c; }
        replaceChildren(...ns) { this.children = [...ns]; }
        addEventListener(ev, fn) { this.listeners.set(ev, fn); }
        querySelector() { return null; }
        querySelectorAll() { return []; }
        closest() { return null; }
      }
      const doc = {
        activeElement: null,
        documentElement: new N('html'),
        createElement(t) { const n = new N(t); n.ownerDocument = doc; return n; },
        createElementNS(_ns, t) { const n = new N(t); n.ownerDocument = doc; return n; },
        createTextNode(t) { const n = new N('#text'); n.textContent = String(t); return n; },
      };
      if (hostTheme) doc.documentElement.dataset.themeSource = 'host';
      doc.documentElement.ownerDocument = doc;
      return { doc, root: doc.createElement('div') };
    }
    function walk(n, out = []) {
      out.push(n);
      for (const c of n.children ?? []) walk(c, out);
      return out;
    }
    const stubClient = {
      surface: 'mcp_app',
      async getFleetState() { return { hosts: [], sessions: [], pendingApprovals: [], cursors: {} }; },
      async resolveApproval() { return { resolved: true, approvalId: 'a', status: 'approved' }; },
      async cancelOrDispose() { return { ok: true, status: 'idle' }; },
      async pairHost() { return { paired: true, hostId: 'h', displayName: 'h' }; },
      async manageLease() { return { leases: [] }; },
      async readAuditTail() { return { entries: [] }; },
    };

    const hostDom = makeSimpleDom(true);
    const hostApp = createFleetBoardApp(hostDom.root, stubClient);
    assert.equal(
      walk(hostDom.root).some((n) => n.getAttribute('data-action') === 'toggle-theme'),
      false,
      'Manual theme toggle must be hidden when host theme tokens are active',
    );
    hostApp.destroy();

    const standaloneDom = makeSimpleDom(false);
    const standaloneApp = createFleetBoardApp(standaloneDom.root, stubClient);
    assert.equal(
      walk(standaloneDom.root).some((n) => n.getAttribute('data-action') === 'toggle-theme'),
      true,
      'Manual theme toggle must remain visible in standalone browser preview',
    );
    standaloneApp.destroy();
  });

  it('fixes Sign In with Google on BOTH MCP App (app.openLink) and Sidecar (window.open) with Open/Copy buttons, inline error, disclosure, and auto-poll', async () => {
    // 1. MCP App openExternalUrl wires SEP-1865 app.openLink and validates schemes
    const openLinkCalls = [];
    const fakeApp = {
      callServerTool() { return Promise.resolve({ structuredContent: {} }); },
      getHostCapabilities() { return { openLinks: {} }; },
      openLink(params) {
        openLinkCalls.push(params);
        return Promise.resolve({});
      },
    };
    const mcpTransport = createMcpAppTransport(fakeApp, new ToolCallScheduler(3, 4));
    assert.deepEqual(
      await mcpTransport.openExternalUrl('https://broker.example/v1/auth/authorize?session=s1'),
      { ok: true },
    );
    assert.deepEqual(openLinkCalls, [{ url: 'https://broker.example/v1/auth/authorize?session=s1' }]);
    const badScheme = await mcpTransport.openExternalUrl('javascript:alert(1)');
    assert.equal(badScheme.ok, false);
    assert.equal(openLinkCalls.length, 1);

    // 2. Dual-surface Sign-In UI test (MCP App + Sidecar)
    function createAuthDom() {
      class Node {
        constructor(tag) {
          this.tagName = tag.toUpperCase();
          this.id = '';
          this.className = '';
          this.textContent = '';
          this.title = '';
          this.attrs = new Map();
          this.children = [];
          this.style = { getPropertyValue: () => '' };
          this.dataset = {};
          this.disabled = false;
          this.type = '';
          this.value = '';
          this.checked = false;
          this.selected = false;
          this.listeners = new Map();
          this.classList = { contains: (c) => this.className.split(/\s+/).includes(c), toggle: () => {} };
        }
        setAttribute(k, v) { this.attrs.set(k, String(v)); }
        getAttribute(k) { return this.attrs.get(k) ?? null; }
        appendChild(c) { this.children.push(c); return c; }
        replaceChildren(...ns) { this.children = [...ns]; }
        addEventListener(ev, fn) { this.listeners.set(ev, fn); }
        querySelector() { return null; }
        querySelectorAll() { return []; }
        closest() { return null; }
      }
      const doc = {
        activeElement: null,
        documentElement: new Node('html'),
        createElement(t) { const n = new Node(t); n.ownerDocument = doc; return n; },
        createElementNS(_ns, t) { const n = new Node(t); n.ownerDocument = doc; return n; },
        createTextNode(t) { const n = new Node('#text'); n.textContent = String(t); return n; },
      };
      doc.documentElement.ownerDocument = doc;
      return { doc, root: doc.createElement('div') };
    }
    function walk(n, out = []) {
      out.push(n);
      for (const c of n.children ?? []) walk(c, out);
      return out;
    }

    for (const surface of ['mcp_app', 'sidecar']) {
      const dom = createAuthDom();
      const openedUrls = [];
      let failFirstMissingBroker = true;
      let pollCount = 0;
      let signedIn = false;

      const client = {
        surface,
        async getFleetState() {
          return {
            hosts: [],
            sessions: [],
            pendingApprovals: [],
            cursors: {},
            authStatus: signedIn
              ? {
                  signedIn: true,
                  email: 'operator@example.com',
                  brokerUrl: 'https://broker.example',
                  identityProvider: 'google-oidc-broker',
                }
              : { signedIn: false },
          };
        },
        async resolveApproval() { return { resolved: true, approvalId: 'a', status: 'approved' }; },
        async cancelOrDispose() { return { ok: true, status: 'idle' }; },
        async pairHost() { return { paired: true, hostId: 'h', displayName: 'h' }; },
        async manageLease() { return { leases: [] }; },
        async readAuditTail() { return { entries: [] }; },
        async openExternalUrl(url) {
          openedUrls.push(url);
          return { ok: true };
        },
        async authAction(input) {
          if (input.action === 'start_login') {
            if (failFirstMissingBroker && !input.brokerUrl) {
              failFirstMissingBroker = false;
              throw new Error('Broker URL is required to sign in.');
            }
            return {
              ok: true,
              status: 'pending',
              authStatus: { signedIn: false, brokerUrl: input.brokerUrl ?? 'https://broker.example' },
              authUrl: 'https://broker.example/v1/auth/authorize?session=sess-1',
              verificationUrl: 'https://broker.example/v1/auth/authorize?session=sess-1',
              sessionId: 'sess-1',
              expiresAt: new Date(Date.now() + 300_000).toISOString(),
              pollIntervalSec: 2,
            };
          }
          if (input.action === 'poll_login') {
            pollCount += 1;
            signedIn = true;
            return {
              ok: true,
              status: 'signed_in',
              authStatus: {
                signedIn: true,
                email: 'operator@example.com',
                brokerUrl: 'https://broker.example',
                identityProvider: 'google-oidc-broker',
              },
            };
          }
          signedIn = false;
          return { ok: true, status: 'signed_out', authStatus: { signedIn: false } };
        },
      };

      const app = createFleetBoardApp(dom.root, client);
      try {
        app.applySnapshot({
          hosts: [],
          sessions: [],
          pendingApprovals: [],
          cursors: {},
          authStatus: { signedIn: false },
        });

        // Missing broker URL surfaces persistent inline error banner
        const signInBtn1 = walk(dom.root).find((n) => n.getAttribute('data-action') === 'auth-login');
        assert.ok(signInBtn1, `${surface}: Sign In with Google button must render`);
        signInBtn1.listeners.get('click')();
        await new Promise((r) => setTimeout(r, 15));
        const errBanner = walk(dom.root).find((n) => n.getAttribute('data-auth-inline-error') === 'true');
        assert.ok(errBanner, `${surface}: missing broker URL must render inline error banner`);

        // Provide broker URL and click Sign In with Google -> opens URL automatically & renders Open/Copy/Cancel + autopoll
        app.state.authBrokerUrlDraft = 'https://broker.example';
        app.state.authOptionsExpanded = false;
        const signInBtn2 = walk(dom.root).find((n) => n.getAttribute('data-action') === 'auth-login');
        signInBtn2.listeners.get('click')();
        await new Promise((r) => setTimeout(r, 15));

        assert.deepEqual(openedUrls, ['https://broker.example/v1/auth/authorize?session=sess-1']);
        const pendingNodes = walk(dom.root);
        // Configured broker collapses raw broker input behind disclosure toggle
        assert.ok(pendingNodes.some((n) => n.getAttribute('data-action') === 'toggle-auth-options'));
        assert.ok(pendingNodes.some((n) => n.getAttribute('data-auth-pending-box') === 'true'));
        assert.ok(pendingNodes.some((n) => n.getAttribute('data-auth-autopoll') === 'active'));
        const openBtn = pendingNodes.find((n) => n.getAttribute('data-action') === 'auth-open-url');
        const copyBtn = pendingNodes.find((n) => n.getAttribute('data-action') === 'auth-copy-url');
        const pollBtn = pendingNodes.find((n) => n.getAttribute('data-action') === 'auth-poll');
        assert.ok(openBtn && copyBtn && pollBtn, `${surface}: pending box must render Open, Copy, and Check buttons`);

        // Clicking Open re-invokes openExternalUrl
        openBtn.listeners.get('click')();
        await new Promise((r) => setTimeout(r, 10));
        assert.equal(openedUrls.length, 2);

        // Polling completes sign-in and clears pending box + stops auto-poll
        pollBtn.listeners.get('click')();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(pollCount, 1);
        assert.equal(app.state.authStatus?.signedIn, true);
        assert.equal(app.state.authPollingActive, false);
      } finally {
        app.destroy();
      }
    }
  });

  it('wires all 9 Setup & Updates tools/routes and renders Setup 4 Readiness Cards, Dry-Run Plan Preview, Hybrid Elevation, Live Job Logs, and Updates Panel with zero HTML injection', async () => {
    // 1. parseSidecarQueryParams accepts ?tab=setup
    assert.equal(parseSidecarQueryParams('?token=t1&tab=setup').tab, 'setup');

    // 2. MCP App transport wires all 9 Setup & Updates tools cleanly
    const mcpCalled = [];
    const fakeMcpApp = {
      callServerTool({ name, arguments: args }) {
        mcpCalled.push({ name, args });
        return Promise.resolve({ structuredContent: { ok: true } });
      },
      getHostCapabilities() { return { openLinks: {} }; },
    };
    const mcpTr = createMcpAppTransport(fakeMcpApp, new ToolCallScheduler(3, 4));
    await mcpTr.getSetupStatus({ modes: ['core'] });
    await mcpTr.planSetup({ modes: ['all'], options: { tlsMode: 'mtls' } });
    await mcpTr.applySetup({ planHash: 'ph-1', includeAdminElevation: false });
    await mcpTr.getSetupJob('job-1');
    await mcpTr.getUpdateStatus();
    await mcpTr.checkUpdates({ force: true });
    await mcpTr.applyUpdate({ version: '2.1.0', updatePlugin: true });
    await mcpTr.rollbackUpdate({ version: '2.0.1' });
    await mcpTr.setUpdateConfig({ autoApply: true, channel: 'stable' });
    assert.deepEqual(
      mcpCalled.map((c) => c.name),
      [
        'app_get_setup_status',
        'app_plan_setup',
        'app_apply_setup',
        'app_get_setup_job',
        'app_get_update_status',
        'app_check_updates',
        'app_apply_update',
        'app_rollback_update',
        'app_update_config',
      ],
    );

    // 3. Sidecar transport wires /api/auth/*, /api/setup/*, /api/updates/* with X-Sidecar-Token
    const sidecarReqs = [];
    const sidecarOpenCalls = [];
    const prevWin = globalThis.window;
    globalThis.window = {
      open(...args) {
        sidecarOpenCalls.push(args);
        return null;
      },
      sidecar: {
        async fetch(url, init) {
          sidecarReqs.push({
            url,
            method: init?.method ?? 'GET',
            token: init?.headers?.get?.('X-Sidecar-Token'),
          });
          return { ok: true, status: 200, async json() { return { ok: true }; } };
        },
      },
    };
    try {
      const scTr = createSidecarTransport('tok-xyz');
      assert.deepEqual(
        await scTr.openExternalUrl('https://broker.example/v1/auth/authorize?session=s2'),
        { ok: true },
      );
      assert.deepEqual(sidecarOpenCalls, [
        ['https://broker.example/v1/auth/authorize?session=s2', '_blank', 'noopener,noreferrer'],
      ]);
      assert.equal((await scTr.openExternalUrl('file:///C:/Windows/win.ini')).ok, false);
      await scTr.getAuthStatus({ refreshOverlay: true });
      await scTr.authAction({ action: 'start_login', brokerUrl: 'https://broker.example' });
      await scTr.getSetupStatus();
      await scTr.planSetup({ modes: ['lan_mtls'] });
      await scTr.applySetup({ planHash: 'ph-1', includeAdminElevation: true });
      await scTr.getSetupJob('job-42');
      await scTr.getUpdateStatus();
      await scTr.checkUpdates({ force: true });
      await scTr.applyUpdate({ version: '2.1.0' });
      await scTr.rollbackUpdate();
      await scTr.setUpdateConfig({ channel: 'prerelease' });
      assert.deepEqual(
        sidecarReqs.map((r) => `${r.method} ${r.url}`),
        [
          'GET /api/auth/status?refreshOverlay=true',
          'POST /api/auth/action',
          'GET /api/setup/status',
          'POST /api/setup/plan',
          'POST /api/setup/apply',
          'GET /api/setup/jobs/job-42',
          'GET /api/updates/status',
          'POST /api/updates/check',
          'POST /api/updates/apply',
          'POST /api/updates/rollback',
          'POST /api/updates/config',
        ],
      );
      assert.ok(sidecarReqs.every((r) => r.token === 'tok-xyz'));
    } finally {
      if (prevWin === undefined) delete globalThis.window;
      else globalThis.window = prevWin;
    }

    // 4. Full Setup Tab & Updates Panel DOM rendering with strict zero-innerHTML guard
    let htmlInjectionAttempts = 0;
    class StrictNode {
      constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.id = '';
        this.className = '';
        this.textContent = '';
        this.title = '';
        this.attrs = new Map();
        this.children = [];
        this.style = { getPropertyValue: () => '' };
        this.dataset = {};
        this.disabled = false;
        this.type = '';
        this.value = '';
        this.checked = false;
        this.selected = false;
        this.tabIndex = 0;
        this.listeners = new Map();
        this.classList = { contains: (c) => this.className.split(/\s+/).includes(c), toggle: () => {} };
      }
      set innerHTML(_v) { htmlInjectionAttempts += 1; throw new Error('Forbidden HTML write'); }
      set outerHTML(_v) { htmlInjectionAttempts += 1; throw new Error('Forbidden HTML write'); }
      insertAdjacentHTML() { htmlInjectionAttempts += 1; throw new Error('Forbidden HTML insertion'); }
      setAttribute(k, v) { this.attrs.set(k, String(v)); }
      removeAttribute(k) { this.attrs.delete(k); }
      getAttribute(k) { return this.attrs.get(k) ?? null; }
      appendChild(c) { this.children.push(c); return c; }
      replaceChildren(...ns) { this.children = [...ns]; }
      addEventListener(ev, fn) { this.listeners.set(ev, fn); }
      focus() {}
      querySelector() { return null; }
      querySelectorAll() { return []; }
      closest() { return null; }
    }
    const doc = {
      activeElement: null,
      documentElement: new StrictNode('html'),
      createElement(t) { const n = new StrictNode(t); n.ownerDocument = doc; return n; },
      createElementNS(_ns, t) { const n = new StrictNode(t); n.ownerDocument = doc; return n; },
      createTextNode(t) { const n = new StrictNode('#text'); n.textContent = String(t); return n; },
    };
    doc.documentElement.ownerDocument = doc;
    const root = doc.createElement('div');
    const walk = (n, out = []) => {
      out.push(n);
      for (const c of n.children ?? []) walk(c, out);
      return out;
    };

    const sampleSetupStatus = {
      checkedAt: '2026-12-13T01:45:00.000Z',
      platform: 'win32',
      arch: 'x64',
      hostname: 'WORKSTATION-01',
      configDir: 'C:\\Users\\dev\\.gemini\\config\\antigravity-remote',
      hostId: 'd9625c19fc3c5f24',
      isElevated: false,
      overallStatus: 'needs_config',
      detectedEndpoints: {
        brokerUrl: 'https://ag-remote-broker.example-remote.workers.dev',
        lanIps: ['192.0.2.5'],
        httpsPort: 8443,
        overlayIp: '100.64.0.3',
        overlayDnsName: 'workstation-01.tailnet.example.internal',
      },
      cards: [
        { mode: 'core', title: 'Core Runtime & Daemon', description: 'Node, Git, agy, Host Daemon', status: 'ready', ready: true, summary: 'All core checks pass.', checks: [{ id: 'node', label: 'Node.js >= 26', status: 'pass', detail: 'v26.15.0', fixable: false }], missingPrereqs: [], canAutoConfigure: true, requiresAdminForFullSetup: false },
        { mode: 'relay', title: 'Broker E2EE Relay', description: 'Zero-trust E2EE relay', status: 'ready', ready: true, summary: 'Enrolled and connected.', checks: [], missingPrereqs: [], canAutoConfigure: true, requiresAdminForFullSetup: false },
        { mode: 'lan_mtls', title: 'LAN Direct mTLS', description: 'Fleet CA & TCP 8443', status: 'needs_config', ready: false, summary: 'Firewall rule needed.', checks: [{ id: 'fw', label: 'Firewall TCP 8443', status: 'fail', detail: 'Missing rule', fixable: true, requiresAdmin: true }], missingPrereqs: ['Windows Firewall TCP 8443'], canAutoConfigure: true, requiresAdminForFullSetup: true },
        { mode: 'overlay', title: 'Overlay (Headscale / Tailscale)', description: 'Direct WireGuard mesh', status: 'ready', ready: true, summary: 'Connected to tailnet.', checks: [], missingPrereqs: [], canAutoConfigure: true, requiresAdminForFullSetup: true },
      ],
    };
    const samplePlan = {
      planId: 'plan-1',
      planHash: 'hash-abcdef123456',
      createdAt: '2026-12-13T01:45:00.000Z',
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      modes: ['lan_mtls'],
      pendingUserSteps: 1,
      pendingAdminSteps: 1,
      hasAdminSteps: true,
      adminScriptShell: 'pwsh',
      adminScript: 'New-NetFirewallRule -DisplayName "AntiGravity-Remote-LAN-8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow',
      warnings: ['Admin step requires UAC approval.'],
      steps: [
        { stepId: 'cert', mode: 'lan_mtls', title: 'Generate Fleet CA & Leaf Cert', description: 'Pure-Node X.509 cert', scope: 'user', alreadySatisfied: false, filesTouched: ['certs/ca.crt', 'certs/host.crt'], requiresRestart: true },
        { stepId: 'fw', mode: 'lan_mtls', title: 'Allow TCP 8443 Inbound', description: 'Windows Firewall rule', scope: 'admin', alreadySatisfied: false, commandPreview: 'New-NetFirewallRule ...', filesTouched: [], requiresRestart: false },
      ],
    };
    const sampleJob = {
      jobId: 'job-99',
      planId: 'plan-1',
      planHash: 'hash-abcdef123456',
      modes: ['lan_mtls'],
      status: 'partial_needs_elevation',
      startedAt: '2026-12-13T01:45:05.000Z',
      completedAt: '2026-12-13T01:45:07.000Z',
      includeAdminElevation: true,
      requiresRestart: true,
      adminScriptShell: 'pwsh',
      adminScript: samplePlan.adminScript,
      steps: [
        { stepId: 'cert', mode: 'lan_mtls', title: 'Generate Fleet CA & Leaf Cert', scope: 'user', status: 'completed', message: 'Generated certs/host.crt' },
        { stepId: 'fw', mode: 'lan_mtls', title: 'Allow TCP 8443 Inbound', scope: 'admin', status: 'needs_elevation', message: 'Run admin script' },
      ],
      logs: [{ seq: 1, timestamp: '2026-12-13T01:45:06.000Z', stepId: 'cert', level: 'info', message: 'Wrote certs/host.crt <script>safe</script>' }],
    };
    const sampleUpdateStatus = {
      currentVersion: '2.0.1',
      latestVersion: '2.1.0',
      updateAvailable: true,
      state: 'update_available',
      repo: 'radux-technologies/AntiGravity-Remote',
      authSource: 'gh_cli',
      lastCheckedAt: '2026-12-13T01:40:00.000Z',
      latestRelease: {
        version: '2.1.0',
        tagName: 'v2.1.0',
        name: 'v2.1.0',
        prerelease: false,
        publishedAt: '2026-12-13T01:30:00.000Z',
        htmlUrl: 'https://github.com/radux-technologies/AntiGravity-Remote/releases/tag/v2.1.0',
        releaseNotesPreview: 'Onyx parity + Auto-Setup + GitHub Auto-Update',
        assets: [],
      },
      config: {
        repo: 'radux-technologies/AntiGravity-Remote',
        channel: 'stable',
        autoCheck: true,
        autoApply: true,
        checkIntervalMinutes: 720,
        updatePlugin: true,
        updateHostDaemon: true,
        updateCli: true,
        hasCustomToken: false,
      },
      rollbackAvailable: true,
      rollbackVersion: '2.0.0',
      reloadRequired: true,
      reloadMessage: 'Restart MCP server or reload Antigravity.',
      fleetUpgradeCommand: 'antigravity-remote hosts upgrade --all --yes',
    };

    const openedNotes = [];
    const applyCalls = [];
    const configPatches = [];
    const updateApplyCalls = [];
    let rollbackCount = 0;

    const client = {
      surface: 'mcp_app',
      async getFleetState() {
        return {
          hosts: [],
          sessions: [],
          pendingApprovals: [],
          cursors: {},
          healthAlerts: [{ kind: 'plugin_update_available', severity: 'warn', message: 'v2.1.0 available' }],
        };
      },
      async resolveApproval() { return { resolved: true, approvalId: 'a', status: 'approved' }; },
      async cancelOrDispose() { return { ok: true, status: 'idle' }; },
      async pairHost() { return { paired: true, hostId: 'h', displayName: 'h' }; },
      async manageLease() { return { leases: [] }; },
      async readAuditTail() { return { entries: [] }; },
      async openExternalUrl(url) { openedNotes.push(url); return { ok: true }; },
      async getSetupStatus() { return sampleSetupStatus; },
      async planSetup() { return samplePlan; },
      async applySetup(input) { applyCalls.push(input); return sampleJob; },
      async getSetupJob() { return sampleJob; },
      async getUpdateStatus() { return sampleUpdateStatus; },
      async checkUpdates() { return sampleUpdateStatus; },
      async applyUpdate(input) {
        updateApplyCalls.push(input);
        return { ok: true, status: 'applied', fromVersion: '2.0.1', toVersion: '2.1.0', updatedComponents: ['plugin', 'cli'], reloadRequired: true, mcpRefreshed: false, message: 'Applied v2.1.0 cleanly.' };
      },
      async rollbackUpdate() {
        rollbackCount += 1;
        return { ok: true, restoredVersion: '2.0.0', previousVersion: '2.0.1', reloadRequired: true, mcpRefreshed: false, message: 'Rolled back to v2.0.0.' };
      },
      async setUpdateConfig(patch) {
        configPatches.push(patch);
        return { ...sampleUpdateStatus, config: { ...sampleUpdateStatus.config, ...patch } };
      },
    };

    const app = createFleetBoardApp(root, client);
    try {
      await app.refresh();
      await app.refreshUpdateStatus();

    // Topbar renders version pill & clicking switches to Setup tab
    const topNodes = walk(root);
    const verPill = topNodes.find((n) => n.getAttribute('data-action') === 'open-updates-pill');
    assert.ok(verPill, 'Topbar version pill must render when updateStatus is loaded');
    assert.ok(verPill.classList.contains('reload-needed'));
    assert.ok(topNodes.some((n) => n.getAttribute('data-health-alert-kind') === 'plugin_update_available'));
    verPill.listeners.get('click')();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(app.state.activeTab, 'setup');

    // All 4 Readiness Cards rendered
    const setupNodes = walk(root);
    const cardModes = setupNodes
      .filter((n) => n.getAttribute('data-setup-card-mode') !== null)
      .map((n) => n.getAttribute('data-setup-card-mode'));
    assert.deepEqual(cardModes, ['core', 'relay', 'lan_mtls', 'overlay']);

    // Click Auto-Configure on LAN mTLS -> Dry-Run Plan Preview renders with [User]/[Admin] & Hybrid Elevation controls
    const lanBtn = setupNodes.find(
      (n) => n.getAttribute('data-action') === 'setup-plan-mode' && n.getAttribute('data-setup-mode') === 'lan_mtls',
    );
    assert.ok(lanBtn);
    lanBtn.listeners.get('click')();
    await new Promise((r) => setTimeout(r, 15));
    const planNodes = walk(root);
    assert.ok(planNodes.some((n) => n.getAttribute('data-setup-plan-preview') === 'true'));
    assert.ok(planNodes.some((n) => n.getAttribute('data-plan-hash') === 'hash-abcdef123456'));
    const elevBtn = planNodes.find((n) => n.getAttribute('data-action') === 'setup-apply-admin');
    const copyScriptBtn = planNodes.find((n) => n.getAttribute('data-action') === 'setup-copy-admin-script');
    assert.ok(elevBtn && copyScriptBtn, 'Hybrid Elevation buttons must render when plan has admin steps');

    // Apply with OS Elevation -> renders live job progress + scrubbed log stream, and omits unhashed options
    elevBtn.listeners.get('click')();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(applyCalls.length, 1);
    assert.equal(applyCalls[0].planHash, 'hash-abcdef123456');
    assert.equal(applyCalls[0].includeAdminElevation, true);
    assert.equal(applyCalls[0].options, undefined, 'handleApplySetup must omit options so planHash strictly binds options');
    const jobNodes = walk(root);
    assert.ok(jobNodes.some((n) => n.getAttribute('data-setup-job-viewer') === 'job-99'));
    const logPre = jobNodes.find((n) => n.getAttribute('data-setup-job-logs') === 'true');
    assert.ok(logPre && logPre.textContent.includes('Wrote certs/host.crt <script>safe</script>'));

    // Updates panel actions: Release Notes (openExternalUrl), Auto-Apply toggle, Update Now, Rollback, Reload Banner
    assert.ok(jobNodes.some((n) => n.getAttribute('data-update-reload-banner') === 'true'));
    const notesBtn = jobNodes.find((n) => n.getAttribute('data-action') === 'updates-open-notes');
    assert.ok(notesBtn);
    notesBtn.listeners.get('click')();
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(openedNotes, ['https://github.com/radux-technologies/AntiGravity-Remote/releases/tag/v2.1.0']);

    const autoApplyCb = jobNodes.find((n) => n.getAttribute('data-field-id') === 'update-auto-apply');
    assert.ok(autoApplyCb);
    assert.equal(autoApplyCb.checked, true);
    autoApplyCb.checked = false;
    autoApplyCb.listeners.get('change')();
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(configPatches, [{ autoApply: false }]);

    const updateNowBtn = walk(root).find((n) => n.getAttribute('data-action') === 'updates-apply');
    assert.ok(updateNowBtn);
    updateNowBtn.listeners.get('click')();
    assert.equal(updateApplyCalls.length, 0, 'Update Now must require confirmation modal');
    const confirmUpdateBtn = walk(doc.documentElement).find(
      (n) => n.tagName === 'BUTTON' && n.getAttribute('data-action') === 'confirm-modal-ok',
    );
    assert.ok(confirmUpdateBtn, 'Confirmation modal ok button must render for Update Now');
    await confirmUpdateBtn.listeners.get('click')();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(updateApplyCalls.length, 1);

    doc.documentElement.children = [];
    const rollbackBtn = walk(root).find((n) => n.getAttribute('data-action') === 'updates-rollback');
    assert.ok(rollbackBtn);
    rollbackBtn.listeners.get('click')();
    assert.equal(rollbackCount, 0, 'Rollback must require confirmation modal');
    const confirmRollbackBtn = walk(doc.documentElement).find(
      (n) => n.tagName === 'BUTTON' && n.getAttribute('data-action') === 'confirm-modal-ok',
    );
    assert.ok(confirmRollbackBtn, 'Confirmation modal ok button must render for Rollback');
    await confirmRollbackBtn.listeners.get('click')();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(rollbackCount, 1);

    // Live SSE `update.status` wrapped `{ snapshot }` payload updates controller state cleanly
    app.applyEvent({
      hostId: 'local',
      eventSeq: 50,
      type: 'update.status',
      timestamp: '2026-12-13T02:20:00.000Z',
      payload: {
        snapshot: {
          ...sampleUpdateStatus,
          currentVersion: '2.1.0',
          latestVersion: '2.2.0',
          updateAvailable: true,
          state: 'update_available',
        },
      },
    });
    assert.equal(app.state.updateStatus?.currentVersion, '2.1.0');
    assert.equal(app.state.updateStatus?.latestVersion, '2.2.0');

    // Sidecar frontend SSE_EVENT_TYPES must register all Setup & Update named events
    const frontendSrc = readFileSync(
      join(REPO_ROOT, 'packages', 'sidecar-board', 'src', 'frontend.ts'),
      'utf8',
    );
    for (const evName of [
      'setup.step_started',
      'setup.log_line',
      'setup.step_completed',
      'setup.completed',
      'update.status',
      'swarm.board_post',
      'swarm.local_updated',
      'upgrade.progress',
      'host.config_updated',
      'session.queue_updated',
    ]) {
      assert.ok(
        frontendSrc.includes(`'${evName}'`),
        `packages/sidecar-board/src/frontend.ts SSE_EVENT_TYPES must include '${evName}'`,
      );
    }

    assert.equal(htmlInjectionAttempts, 0);
    } finally {
      app.destroy();
    }
  });
});
