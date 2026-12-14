import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { createLocalIpcServer } from '../../packages/protocol/dist/index.js';
import {
  Ag2PlatformError,
  createLocalIpcHubBridge,
  createStandaloneSidecarServer,
  getAg2Health,
  nudgeLocalCoordinator,
  refreshAg2McpServer,
  resolvePreloadJs,
} from '../../packages/sidecar-board/dist/index.js';
import {
  renderFleetCockpitExtension,
  renderSetupCockpitExtension,
} from '../../packages/sidecar-board/dist/cockpit/fleet-config.js';
import { renderSessionCockpitExtension } from '../../packages/sidecar-board/dist/cockpit/session-cockpit.js';
import { renderSwarmCockpitExtension } from '../../packages/sidecar-board/dist/cockpit/swarm-cockpit.js';
import { createCockpitRuntimeStore } from '../../packages/sidecar-board/dist/cockpit/cockpit-store.js';
import { createInitialFleetState } from '../../packages/ui-shared/dist/index.js';

const TEST_TOKEN = 'cockpit-e2e-token-0123456789abcdef';

function rawHttpRequest({ port, method = 'GET', path = '/', headers = {}, body = null }) {
  return new Promise((resolvePromise, rejectPromise) => {
    const req = httpRequest(
      { host: '127.0.0.1', port, method, path, headers },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // non-JSON
          }
          resolvePromise({ status: res.statusCode ?? 0, headers: res.headers, text, json });
        });
      },
    );
    req.on('error', rejectPromise);
    if (body !== null) req.write(body);
    req.end();
  });
}

function createStrictFakeDom() {
  let htmlWrites = 0;
  class StrictNode {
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
      this.listeners = new Map();
      this.classList = {
        contains: (c) => this.className.split(/\s+/).includes(c),
        toggle: () => {},
      };
    }
    set innerHTML(_v) {
      htmlWrites += 1;
      throw new Error('Forbidden innerHTML write');
    }
    set outerHTML(_v) {
      htmlWrites += 1;
      throw new Error('Forbidden outerHTML write');
    }
    insertAdjacentHTML() {
      htmlWrites += 1;
      throw new Error('Forbidden insertAdjacentHTML call');
    }
    setAttribute(k, v) {
      this.attrs.set(k, String(v));
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    removeAttribute(k) {
      this.attrs.delete(k);
    }
    appendChild(c) {
      this.children.push(c);
      return c;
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
    remove() {}
  }

  const doc = {
    body: new StrictNode('body'),
    documentElement: new StrictNode('html'),
    createElement: (tag) => {
      const n = new StrictNode(tag);
      n.ownerDocument = doc;
      return n;
    },
    createElementNS: (_ns, tag) => {
      const n = new StrictNode(tag);
      n.ownerDocument = doc;
      return n;
    },
    createTextNode: (txt) => {
      const n = new StrictNode('#text');
      n.textContent = String(txt);
      return n;
    },
    querySelector: () => null,
  };
  return {
    doc,
    getHtmlWrites: () => htmlWrites,
    collect: (root, out = []) => {
      out.push(root);
      for (const c of root.children ?? []) {
        out.push(c);
        for (const g of c.children ?? []) {
          out.push(g);
        }
      }
      const walk = (node, acc = []) => {
        acc.push(node);
        for (const ch of node.children ?? []) walk(ch, acc);
        return acc;
      };
      return walk(root);
    },
  };
}

describe('Sidecar Cockpit E2E (Named-Pipe Push, ETag Delta, Sovereign Admin, Session/Swarm Cockpit & AG2 Platform)', () => {
  const cleanups = [];

  after(async () => {
    for (const fn of cleanups.reverse()) {
      await Promise.resolve(fn()).catch(() => {});
    }
  });

  it('pushes live Named-Pipe hub/subscribeEvents frames over SSE without polling, scrubs secrets, and auto re-subscribes on reconnect', async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'ag-cockpit-pipe-'));
    cleanups.push(() => rmSync(tmpDir, { recursive: true, force: true }));

    const pipeName =
      process.platform === 'win32'
        ? `\\\\.\\pipe\\ag-cockpit-test-${createHash('sha1').update(tmpDir).digest('hex').slice(0, 12)}`
        : join(tmpDir, 'hub.sock');
    const bootToken = 'boot-token-0123456789abcdef0123456789';
    const subscriptions = new Map();
    let pollCalls = 0;
    let subscribeCalls = 0;

    const startIpc = async () =>
      createLocalIpcServer({
        endpointPath: pipeName,
        bootToken,
        hubHostId: 'hub-local-01',
        hubVersion: '2.2.0',
        onSocketClosed(socketId) {
          subscriptions.delete(socketId);
        },
        async onRequest(method, _params, ctx) {
          if (method === 'hub/getOverview') {
            return {
              hosts: [],
              sessions: [],
              pendingApprovals: [],
              cursors: { 'hub-local-01': 1 },
            };
          }
          if (method === 'hub/pollEvents') {
            pollCalls += 1;
            return { events: [], cursors: {}, pendingApprovals: [] };
          }
          if (method === 'hub/subscribeEvents') {
            subscribeCalls += 1;
            subscriptions.set(ctx.socketId, ctx.pushNotification);
            return { subscribed: true, latestEventId: 1 };
          }
          if (method === 'hub/unsubscribeEvents') {
            subscriptions.delete(ctx.socketId);
            return { unsubscribed: true };
          }
          throw new Error(`Unexpected RPC ${method}`);
        },
      });

    let ipcSrv = await startIpc();
    const endpointFile = join(tmpDir, 'hub-endpoint.json');
    const writeDescriptor = (pid = process.pid) => {
      const desc = {
        schemaVersion: 1,
        pid,
        startedAt: new Date().toISOString(),
        pipeOrSocket: pipeName,
        bootToken,
        version: '2.2.0',
        hostId: 'hub-local-01',
      };
      writeFileSync(endpointFile, JSON.stringify(desc), 'utf8');
    };
    writeDescriptor();

    const bridge = createLocalIpcHubBridge({ endpointFile });
    const srv = await createStandaloneSidecarServer({
      port: 0,
      uiToken: TEST_TOKEN,
      bridge,
      pollIntervalMs: 50,
    });
    cleanups.push(async () => {
      await srv.close();
      await ipcSrv?.close();
    });

    // Establish initial push subscription via bridge overview + open SSE stream
    const snap1 = await rawHttpRequest({
      port: srv.port,
      path: '/api/snapshot',
      headers: { Host: `127.0.0.1:${srv.port}`, 'X-Sidecar-Token': TEST_TOKEN },
    });
    assert.equal(snap1.status, 200);
    assert.ok(subscribeCalls >= 1, 'Bridge must subscribe via hub/subscribeEvents');

    const ticketRes = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/events/ticket',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        'X-Sidecar-Token': TEST_TOKEN,
        'Content-Type': 'application/json',
      },
      body: '{}',
    });
    assert.equal(ticketRes.status, 200);
    const sseTicket = ticketRes.json.ticket;

    const receivedFrames = [];
    const sseReq = httpRequest(
      {
        host: '127.0.0.1',
        port: srv.port,
        path: `/api/events?ticket=${encodeURIComponent(sseTicket)}`,
        headers: { Host: `127.0.0.1:${srv.port}` },
      },
      (res) => {
        res.setEncoding('utf8');
        res.on('data', (chunk) => receivedFrames.push(chunk));
      },
    );
    sseReq.end();
    cleanups.push(() => sseReq.destroy());

    // Wait briefly for SSE registration and confirm zero polling ticks run while push is active
    await new Promise((r) => setTimeout(r, 180));
    assert.equal(pollCalls, 0, 'hub/pollEvents loop must stay idle while Named-Pipe push is subscribed');

    // Push Stage 4.5 events containing an accidental secret over Named-Pipe IPC notification
    const pushAll = (ev) => {
      for (const push of subscriptions.values()) {
        push('ipc/event', { event: ev });
      }
    };
    pushAll({
      eventId: 'hub-local-01:2',
      eventSeq: 2,
      hostId: 'hub-local-01',
      type: 'swarm.board_post',
      timestamp: new Date().toISOString(),
      payload: {
        swarmId: 'sw-live',
        backend: 'broker',
        post: {
          seq: 1,
          senderWorker: 'builder-1',
          channel: 'main',
          text: 'Status ok Bearer super-secret-jwt-123456',
          time: new Date().toISOString(),
        },
      },
    });
    pushAll({
      eventId: 'hub-local-01:3',
      eventSeq: 3,
      hostId: 'hub-local-01',
      type: 'upgrade.progress',
      timestamp: new Date().toISOString(),
      payload: { jobId: 'job-up-1', status: 'running', hostId: 'h1', hostStatus: 'upgrading' },
    });
    await new Promise((r) => setTimeout(r, 60));

    const joinedSse = receivedFrames.join('');
    assert.match(joinedSse, /event: swarm\.board_post/);
    assert.match(joinedSse, /event: upgrade\.progress/);
    assert.equal(joinedSse.includes('super-secret-jwt-123456'), false, 'SSE frame must scrub secrets');
    assert.ok(joinedSse.includes('Bearer [REDACTED]'));

    // Simulate Hub restart: close old IPC server, start new IPC server on same pipe, trigger bridge call -> re-subscribes!
    const prevSubscribeCalls = subscribeCalls;
    await ipcSrv.close();
    ipcSrv = await startIpc();
    await rawHttpRequest({
      port: srv.port,
      path: '/api/snapshot',
      headers: { Host: `127.0.0.1:${srv.port}`, 'X-Sidecar-Token': TEST_TOKEN },
    }).catch(() => {});
    // First call after drop clears stale client; second reconnects & re-subscribes automatically
    const snapAfterRestart = await rawHttpRequest({
      port: srv.port,
      path: '/api/snapshot',
      headers: { Host: `127.0.0.1:${srv.port}`, 'X-Sidecar-Token': TEST_TOKEN },
    });
    assert.equal(snapAfterRestart.status, 200);
    await new Promise((r) => setTimeout(r, 60));
    assert.ok(subscribeCalls > prevSubscribeCalls, 'Bridge must auto re-subscribe after Hub reconnect');
  });

  it('serves ETag 304 & ?since= delta /api/snapshot fallback, /preload.js, all Stage 4.5 Admin/Session/Swarm routes, and AG2 LS/Nudge/Drift integration', async () => {
    const tmpRoot = mkdtempSync(join(tmpdir(), 'ag-cockpit-e2e-'));
    cleanups.push(() => rmSync(tmpRoot, { recursive: true, force: true }));

    // Build mock repo & stale installed plugin directories for drift testing
    const repoPluginDir = join(tmpRoot, 'repo-plugin');
    const instPluginDir = join(tmpRoot, 'inst-plugin');
    mkdirSync(join(repoPluginDir, 'mcp', 'remote_hub', 'dist'), { recursive: true });
    mkdirSync(join(instPluginDir, 'mcp', 'remote_hub', 'dist'), { recursive: true });
    writeFileSync(join(repoPluginDir, 'plugin.json'), JSON.stringify({ name: 'antigravity-remote', version: '2.2.0' }));
    writeFileSync(join(instPluginDir, 'plugin.json'), JSON.stringify({ name: 'antigravity-remote', version: '2.1.0' }));
    const oldDate = new Date(Date.now() - 60_000);
    const instFleet = join(instPluginDir, 'mcp', 'remote_hub', 'dist', 'fleet.html');
    const repoFleet = join(repoPluginDir, 'mcp', 'remote_hub', 'dist', 'fleet.html');
    writeFileSync(instFleet, '<html>old</html>');
    writeFileSync(repoFleet, '<html>new-larger-bundle</html>');
    utimesSync(instFleet, oldDate, oldDate);

    // Verify getAg2Health strips heavy fields & detects drift accurately
    const lsCalls = [];
    const ag2Health = await getAg2Health({
      lsAddress: '127.0.0.1:42999',
      csrfToken: 'csrf-tok-test',
      installedPluginDir: instPluginDir,
      repoPluginDir,
      workspaceUris: ['file:///C:/repo'],
      fetchImpl: async (url, init) => {
        lsCalls.push({ url: String(url), headers: init?.headers, body: init?.body });
        return new Response(
          JSON.stringify({
            plugins: [
              {
                name: 'antigravity-remote',
                displayName: 'Remote Fleet',
                version: '2.2.0',
                path: 'C:\\Users\\Test\\.gemini\\config\\plugins\\antigravity-remote',
                readme: 'MASSIVE_README_PAYLOAD_DO_NOT_FORWARD',
                skills: [{ name: 'huge-skill', body: 'x'.repeat(20000) }],
                agents: [{ name: 'agent-1' }],
                rules: [{ name: 'rule-1' }],
                hooksJson: '{"hooks":[]}',
                mcpServers: [{ serverName: 'remote_hub', command: 'node server.mjs' }],
                sidecars: [{ sidecarId: 'fleet_board', displayName: 'Remote Fleet' }],
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      },
    });
    assert.equal(ag2Health.available, true);
    assert.equal(ag2Health.pluginFound, true);
    assert.equal(ag2Health.customizationUri, 'customization://antigravity-remote');
    assert.equal(ag2Health.mcpServers[0]?.serverName, 'remote_hub');
    assert.equal(JSON.stringify(ag2Health).includes('MASSIVE_README_PAYLOAD_DO_NOT_FORWARD'), false);
    assert.equal(ag2Health.readme, undefined);
    assert.equal(ag2Health.skills, undefined);
    assert.equal(ag2Health.drift.syncRecommended, true);
    assert.ok(ag2Health.drift.staleFiles.includes('mcp/remote_hub/dist/fleet.html'));

    // Verify RefreshMcpServers
    const refreshCalls = [];
    const refreshed = await refreshAg2McpServer({
      lsAddress: '127.0.0.1:42999',
      csrfToken: 'csrf-tok-test',
      fetchImpl: async (url, init) => {
        refreshCalls.push({ url: String(url), body: JSON.parse(String(init?.body ?? '{}')) });
        if (String(url).endsWith('/GetAllPlugins')) {
          return new Response(
            JSON.stringify({ plugins: [{ name: 'antigravity-remote', mcpServers: [{ serverName: 'remote_hub', command: 'node' }] }] }),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    });
    assert.equal(refreshed.serverName, 'remote_hub');
    assert.ok(refreshCalls.some((c) => c.url.endsWith('/RefreshMcpServers') && c.body.serverName === 'remote_hub'));

    // Verify nudgeLocalCoordinator validation, dash-sanitization, secret redaction & DI execFile
    await assert.rejects(
      () =>
        nudgeLocalCoordinator({
          conversationId: '12345678-1234-1234-1234-1234567890ab',
          message: 'hello',
          confirmDirectSend: false,
        }),
      (err) => err instanceof Ag2PlatformError && err.statusCode === 400,
    );
    await assert.rejects(
      () =>
        nudgeLocalCoordinator({
          conversationId: '../escape',
          message: 'hello',
          confirmDirectSend: true,
        }),
      (err) => err instanceof Ag2PlatformError && err.statusCode === 400,
    );
    const execCalls = [];
    const nudgeRes = await nudgeLocalCoordinator({
      agentapiExe: 'C:\\Program Files\\Antigravity\\language_server.exe',
      conversationId: '12345678-1234-1234-1234-1234567890ab',
      message: '--danger-flag ghp_abcdefghijklmnopqrstuvwx',
      title: 'Cockpit Nudge',
      projectId: 'proj-1',
      confirmDirectSend: true,
      execFileImpl: async (file, args, options) => {
        execCalls.push({ file, args, options });
        return { stdout: JSON.stringify({ ok: true }) };
      },
    });
    assert.equal(nudgeRes.deliveredMessage, '[Fleet] --danger-flag [REDACTED]');
    assert.equal(execCalls[0].file, 'C:\\Program Files\\Antigravity\\language_server.exe');
    assert.equal(execCalls[0].options.shell, false);
    assert.equal(execCalls[0].options.windowsHide, true);
    assert.deepEqual(execCalls[0].args.slice(0, 4), [
      'agentapi',
      'send-message',
      '--as-user',
      '--title=Cockpit Nudge',
    ]);
    assert.equal(execCalls[0].args[5], '[Fleet] --danger-flag [REDACTED]');

    // Verify HTTP sidecar server over all Stage 4.5 routes
    const bridgeCalls = [];
    const fixedNow = '2026-12-14T12:00:00.000Z';
    const bridge = {
      async getOverview() {
        return {
          hosts: [
            {
              schemaVersion: 1,
              hostId: 'aaaaaaaaaaaaaaaa',
              displayName: 'BuildHost',
              publicKeyPem: '-----BEGIN PUBLIC KEY-----\nMCow\n-----END PUBLIC KEY-----',
              daemonVersion: '2.2.0',
              resources: { platform: 'linux', arch: 'x64', cpuCount: 16, memoryBytes: 32e9, freeMemoryBytes: 16e9, gpuSummary: 'RTX PRO' },
              drivers: [{ kind: 'agy-acp', version: '2.2.0', available: true }],
              transports: [{ kind: 'overlay-https', endpoint: 'https://100.64.0.2:8443' }],
              workspaces: [
                {
                  id: 'repo-main',
                  rootPath: '/srv/repo',
                  isGitRepo: true,
                  allowedIsolations: ['worktree', 'shared'],
                  maxAllowedMode: 'turbo',
                  allowTurbo: true,
                  allowArtifactRead: true,
                  allowContextStage: true,
                  allowEphemeralBranchPush: true,
                },
              ],
              maxAllowedMode: 'turbo',
              activeSessions: 1,
              pendingCreations: 0,
              serviceStatus: 'service',
              remoteAdminStatus: 'operational',
              issuedAt: fixedNow,
              signature: 'sig-1',
            },
          ],
          sessions: [
            {
              sessionId: 'sess-e2e-1',
              hostId: 'aaaaaaaaaaaaaaaa',
              driverKind: 'agy-acp',
              lifecycle: 'running',
              effectiveMode: 'sandbox_auto',
              model: 'default',
              agentName: 'worker-a',
              notInherited: [],
              origin: { hostId: 'local', depth: 1, onComplete: 'notify_origin' },
              delegationChain: [],
              lastEventSeq: 1,
              queuedCount: 1,
              inputNeeded: [],
              createdAt: fixedNow,
              updatedAt: fixedNow,
            },
          ],
          pendingApprovals: [],
          cursors: { aaaaaaaaaaaaaaaa: 1 },
          swarmWorkstreams: [
            {
              swarmId: 'sw-e2e',
              title: 'Stage 4.5 Build',
              source: 'correlated',
              hostCount: 1,
              activeWorkerCount: 1,
              pendingApprovalCount: 0,
              threads: [],
              workers: [
                {
                  workerName: 'sidecar-cockpit',
                  location: 'local',
                  ownerLabel: 'coordinator',
                  conversationId: '12345678-1234-1234-1234-1234567890ab',
                  status: 'working',
                  pendingApprovals: 0,
                },
              ],
              localBoardPosts: [
                { seq: 1, agent: 'coordinator', text: 'local post @sidecar-cockpit', time: fixedNow, channel: 'main' },
              ],
            },
          ],
        };
      },
      async pollEvents() { return { events: [], cursors: {}, pendingApprovals: [] }; },
      async resolveApproval(i) { return { resolved: true, approvalId: i.approvalId, status: 'approved' }; },
      async cancelTurn(i) { return { status: 'cancelling', sessionId: i.sessionId }; },
      async disposeSession(i) { return { status: 'disposed', worktreeRemoved: Boolean(i.removeWorktree) }; },
      async pairHost(i) { bridgeCalls.push({ op: 'pairHost', transportKind: i.transportKind }); return { paired: true, hostId: 'bbbbbbbbbbbbbbbb', displayName: 'paired' }; },
      async manageLease() { return { leases: [] }; },
      async readAuditTail() { return { entries: [] }; },
      async getHubConfig() { return { config: { defaultMode: 'bridged', defaultTransportOrder: ['overlay-https', 'relay-wss-e2ee'] } }; },
      async updateHubConfig(i) { return { ok: true, config: i.patch, updatedFields: Object.keys(i.patch) }; },
      async updateKnownHost(i) { return { ok: true, host: { hostId: i.hostId, displayName: 'Renamed' }, updatedFields: ['displayName'] }; },
      async getHostConfig(i) {
        return {
          hostId: i.hostId,
          hostPolicy: { schemaVersion: 1, hostId: i.hostId, maxAllowedMode: 'turbo', allowTurbo: true, allowRemoteAdmin: true, allowRemoteSecurityEscalation: false, maxConcurrentSessions: 4, maxDepth: 3, rateLimitMessagesPerHour: 120, approvalTimeoutSec: 300, maxSnapshotBytes: 16384, maxPatchBytes: 65536, maxStageBytes: 65536, hardDenyPathGlobs: [], hardDenyCommandRegexes: [], sandboxAutoEscalateRegexes: [], workspaces: [], trustedPeers: [] },
          daemonConfig: { httpsPort: 8443, overlayEnabled: true },
          remoteAdminStatus: 'operational',
          configHash: 'hash12345678',
          capturedAt: new Date().toISOString(),
        };
      },
      async updateHostPolicy(i) {
        if (i.expectedConfigHash === 'stale-hash') throw new Error('CONFLICT: expectedConfigHash mismatch');
        if (i.patch.allowRemoteSecurityEscalation) throw new Error('LOCAL_ONLY_ESCALATION: must set locally');
        return { policy: {}, hotReloaded: true, restartRequired: false, diffSummary: ['defaultMode'], configHash: 'hash99999999' };
      },
      async updateHostDaemonConfig(i) {
        if (i.patch.requirePopOnMtls === false) throw new Error('LOCAL_ONLY_ESCALATION: requirePopOnMtls lock');
        return { config: { httpsPort: 9443 }, restartRequired: true, diffSummary: ['httpsPort'], configHash: 'hash77777777' };
      },
      async reloadOrRestartHost(i) { return { ok: true, action: i.action, restarted: i.action === 'restart_daemon' }; },
      async getHostDiagnostics(i) {
        return { hostId: i.hostId, displayName: 'BuildHost', daemonVersion: '2.2.0', capturedAt: new Date().toISOString(), uptimeSec: 120, pid: 4242, serviceStatus: 'service', remoteAdminStatus: 'operational', platform: 'linux', arch: 'x64', cpuCount: 16, cpuPercent: 12.5, memoryBytes: 32e9, freeMemoryBytes: 16e9, activeSessions: 1, pendingCreations: 0, transportDiagnostics: [{ transport: 'overlay-https', healthy: true, rttMs: 4.2 }], drivers: [] };
      },
      async getHostDaemonLogs() {
        return { entries: [{ seq: 1, timestamp: new Date().toISOString(), level: 'info', message: 'Connected with ya29.secret-leak-token-here' }] };
      },
      async getUpdateStatus() {
        return { currentVersion: '2.2.0', updateAvailable: false, state: 'idle', repo: 'radux-technologies/AntiGravity-Remote', authSource: 'public', config: { repo: 'radux-technologies/AntiGravity-Remote', channel: 'stable', autoCheck: true, autoApply: false, checkIntervalHours: 24, updatePlugin: true, updateHostDaemon: true, updateCli: true, hasCustomToken: true }, rollbackAvailable: false, reloadRequired: false };
      },
      async setUpdateConfig(p) {
        return { currentVersion: '2.2.0', updateAvailable: false, state: 'idle', repo: p.repo ?? 'radux-technologies/AntiGravity-Remote', authSource: 'config_pat', config: { repo: p.repo ?? 'radux-technologies/AntiGravity-Remote', channel: p.channel ?? 'stable', autoCheck: p.autoCheck ?? true, autoApply: p.autoApply ?? false, checkIntervalHours: p.checkIntervalHours ?? 12, updatePlugin: p.updatePlugin ?? true, updateHostDaemon: p.updateHostDaemon ?? true, updateCli: p.updateCli ?? true, hasCustomToken: true }, rollbackAvailable: false, reloadRequired: false };
      },
      async runFleetUpgrade(i) {
        return { jobId: 'up-job-99', status: 'completed', dryRun: Boolean(i.dryRun), aborted: false, startedAt: new Date().toISOString(), hosts: [{ orderIndex: 0, hostId: 'aaaaaaaaaaaaaaaa', displayName: 'BuildHost', role: 'canary', platform: 'linux', isLocal: false, status: 'upgraded' }] };
      },
      async getFleetUpgradeStatus(i) {
        return { job: { jobId: i?.jobId ?? 'up-job-99', status: 'completed', dryRun: true, aborted: false, startedAt: new Date().toISOString(), hosts: [] } };
      },
      async createSession(i) {
        return { sessionId: i.forkFromSessionId ? 'sess-fork-2' : 'sess-new-2', hostId: i.hostId ?? 'aaaaaaaaaaaaaaaa', driverKind: i.driverKind ?? 'agy-acp', effectiveMode: 'bridged', notInherited: [], turnId: 'turn-1' };
      },
      async sendMessage(i) {
        return { status: i.swarmBoard ? 'posted' : 'queued', turnId: 'turn-2', queuedCount: 1, boardSeq: i.swarmBoard ? 5 : undefined, backend: i.swarmBoard ? 'broker' : undefined };
      },
      async updateSessionControl(i) {
        return { ok: false, applied: false, sessionId: i.sessionId, fallbackRecommended: 'fork', message: 'Live model switch requires fork on this session.' };
      },
      async getSessionQueue(i) {
        return { sessionId: i.sessionId, queue: [{ turnId: 'turn-2', queuedAt: new Date().toISOString(), mode: 'queue', actor: 'human_sidecar', promptPreview: 'run build' }] };
      },
      async cancelQueuedTurn(i) { return { sessionId: i.sessionId, turnId: i.turnId, cancelled: true }; },
      async getSessionHistory() { return { events: [{ hostId: 'aaaaaaaaaaaaaaaa', sessionId: 'sess-e2e-1', eventSeq: 1, eventId: 'aaaaaaaaaaaaaaaa:1', type: 'turn.started', timestamp: new Date().toISOString(), payload: { text: 'Bearer hide-me-token-999' } }], hasMore: true, oldestSeq: 1, newestSeq: 1 }; },
      async exportPatch(i) { return { sessionId: i.sessionId, changedFiles: ['src/a.ts'], patch: 'diff ghp_secretpat0123456789', bytes: 32, truncated: false }; },
      async pushEphemeralBranch() { return { branchName: 'refs/heads/swarm/sw-e2e/worker', commitSha: 'deadbeef', remoteName: 'origin' }; },
      async fetchArtifact() { return { relativePath: 'log.txt', content: 'ok x-sidecar-token=secret12345', totalBytes: 25, offset: 0, encoding: 'utf8', eof: true }; },
    };

    const srv = await createStandaloneSidecarServer({
      port: 0,
      uiToken: TEST_TOKEN,
      bridge,
      pollIntervalMs: 0,
      ag2Platform: {
        getAg2Health: async () => ag2Health,
        refreshAg2McpServer: async () => refreshed,
        nudgeLocalCoordinator: async () => nudgeRes,
      },
    });
    cleanups.push(() => srv.close());

    const headers = { Host: `127.0.0.1:${srv.port}`, 'X-Sidecar-Token': TEST_TOKEN };
    const postHeaders = { ...headers, 'Content-Type': 'application/json' };

    // Preload.js check
    const preloadRes = await rawHttpRequest({ port: srv.port, path: '/preload.js', headers: { Host: `127.0.0.1:${srv.port}` } });
    assert.equal(preloadRes.status, 200);
    assert.ok(preloadRes.text.includes('sidecar'));
    assert.equal(resolvePreloadJs({ allowFallbackStub: true, nodePath: '', homeDir: tmpRoot }).isStub, true);

    // Snapshot ETag 304 + ?since= delta
    const s1 = await rawHttpRequest({ port: srv.port, path: '/api/snapshot', headers });
    assert.equal(s1.status, 200);
    const etag = s1.headers.etag;
    assert.ok(etag, 'Snapshot must return strong ETag');

    const s304 = await rawHttpRequest({
      port: srv.port,
      path: `/api/snapshot?etag=${encodeURIComponent(etag)}`,
      headers: { ...headers, 'If-None-Match': etag },
    });
    assert.equal(s304.status, 304);

    srv.pushEvent({
      eventId: 'aaaaaaaaaaaaaaaa:9',
      eventSeq: 9,
      hostId: 'aaaaaaaaaaaaaaaa',
      type: 'swarm.local_updated',
      timestamp: new Date().toISOString(),
      payload: { swarmId: 'sw-e2e' },
    });
    const sDelta = await rawHttpRequest({
      port: srv.port,
      path: `/api/snapshot?etag=${encodeURIComponent(etag)}&since=5`,
      headers,
    });
    assert.equal(sDelta.status, 200);
    assert.equal(sDelta.json.events.length, 1);
    assert.equal(sDelta.json.events[0].type, 'swarm.local_updated');

    // All 4 transports supported in pair-host
    for (const kind of ['overlay-https', 'relay-wss-e2ee', 'https-mtls', 'ssh-stdio']) {
      const pr = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: '/api/actions/pair-host',
        headers: postHeaders,
        body: JSON.stringify({ pairingToken: 'agrp1.0123456789abcdef', transportKind: kind }),
      });
      assert.equal(pr.status, 200, `pair-host must allow ${kind}`);
    }

    // Config conflict 409, daemon-config LOCAL_ONLY_ESCALATION 403, logs redaction
    const conflict = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/hosts/aaaaaaaaaaaaaaaa/policy',
      headers: postHeaders,
      body: JSON.stringify({ patch: { defaultMode: 'bridged' }, expectedConfigHash: 'stale-hash' }),
    });
    assert.equal(conflict.status, 409);

    const daemonEsc = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/hosts/aaaaaaaaaaaaaaaa/daemon-config',
      headers: postHeaders,
      body: JSON.stringify({ patch: { requirePopOnMtls: false } }),
    });
    assert.equal(daemonEsc.status, 403);
    assert.equal(daemonEsc.json.code, 'LOCAL_ONLY_ESCALATION');

    const logs = await rawHttpRequest({ port: srv.port, path: '/api/hosts/aaaaaaaaaaaaaaaa/logs', headers });
    assert.equal(logs.status, 200);
    assert.equal(logs.text.includes('secret-leak-token-here'), false);

    // Updates config GET/POST redaction + fleet upgrade
    const upCfg = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/updates/config',
      headers: postHeaders,
      body: JSON.stringify({
        autoCheck: true,
        checkIntervalHours: 12,
        channel: 'stable',
        autoApply: false,
        components: { updatePlugin: true, updateHostDaemon: true, updateCli: false },
        githubToken: 'ghp_secretpat0123456789',
      }),
    });
    assert.equal(upCfg.status, 200);
    assert.equal(upCfg.json.hasGithubToken, true);
    assert.equal(upCfg.text.includes('ghp_secretpat0123456789'), false);

    const upJob = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/updates/fleet-upgrade',
      headers: postHeaders,
      body: JSON.stringify({ dryRun: true, canaryHost: 'aaaaaaaaaaaaaaaa' }),
    });
    assert.equal(upJob.status, 200);
    assert.equal(upJob.json.jobId, 'up-job-99');

    // Session Cockpit control/queue/history/patch/artifacts + traversal block
    const ctrl = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/sessions/sess-e2e-1/control',
      headers: postHeaders,
      body: JSON.stringify({ hostId: 'aaaaaaaaaaaaaaaa', model: 'example-model-a' }),
    });
    assert.equal(ctrl.status, 200);
    assert.equal(ctrl.json.fallbackRecommended, 'fork');

    const patchRes = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/sessions/sess-e2e-1/export-patch',
      headers: postHeaders,
      body: JSON.stringify({ hostId: 'aaaaaaaaaaaaaaaa' }),
    });
    assert.equal(patchRes.status, 200);
    assert.equal(patchRes.text.includes('ghp_secretpat0123456789'), false);

    const badArt = await rawHttpRequest({
      port: srv.port,
      path: '/api/sessions/sess-e2e-1/artifacts?hostId=aaaaaaaaaaaaaaaa&relativePath=../secret.txt',
      headers,
    });
    assert.equal(badArt.status, 400);

    const okArt = await rawHttpRequest({
      port: srv.port,
      path: '/api/sessions/sess-e2e-1/artifacts?hostId=aaaaaaaaaaaaaaaa&relativePath=log.txt',
      headers,
    });
    assert.equal(okArt.status, 200);
    assert.equal(okArt.text.includes('secret12345'), false);

    // AG2 HTTP routes
    const ag2Http = await rawHttpRequest({ port: srv.port, path: '/api/ag2/health', headers });
    assert.equal(ag2Http.status, 200);
    assert.equal(ag2Http.json.pluginFound, true);

    const nudgeHttp = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/ag2/nudge-coordinator',
      headers: postHeaders,
      body: JSON.stringify({
        conversationId: '12345678-1234-1234-1234-1234567890ab',
        message: '-hello',
        confirmDirectSend: true,
      }),
    });
    assert.equal(nudgeHttp.status, 200);

    // Pure-DOM Cockpit extension rendering check (zero innerHTML, pure-DOM SVG topology graph)
    const fakeDom = createStrictFakeDom();
    const uiState = createInitialFleetState('sidecar');
    const overview = await bridge.getOverview();
    uiState.hosts = overview.hosts;
    uiState.sessions = [
      ...overview.sessions,
      { ...overview.sessions[0], sessionId: 'sess-a2a', driverKind: 'a2a-v1.0' },
    ];
    uiState.swarmWorkstreams = overview.swarmWorkstreams;
    uiState.selectedSessionId = 'sess-a2a';

    const store = createCockpitRuntimeStore();
    const dummyCtx = {
      controller: {
        render() {},
        async refresh() {},
        async refreshLeases() {},
        async refreshAudit() {},
        async refreshAuth() {},
        async refreshDiscovered() {},
        async refreshSwarmWorkstreams() {},
        async refreshSessionStream() {},
        async refreshSetupStatus() {},
        async refreshUpdateStatus() {},
        inspectSession() {},
        selectTab() {},
        showToast() {},
      },
    };
    const fakeApi = {
      async fetchSnapshotDelta() { return { modified: false }; },
      async enrollHost() { return { registered: true, hostId: 'a' }; },
      async removeHost() { return { removed: true, hostId: 'a' }; },
      async refreshHostDrivers() { return { drivers: [] }; },
      async getHubConfig() { return { config: {} }; },
      async updateHubConfig() { return { ok: true, config: {}, updatedFields: [] }; },
      async updateKnownHost() { return { ok: true, host: {}, updatedFields: [] }; },
      async getHostConfig() { return {}; },
      async updateHostPolicy() { return {}; },
      async updateHostDaemonConfig() { return {}; },
      async reloadOrRestartHost() { return { ok: true, action: 'reload_policy' }; },
      async getHostDiagnostics() { return {}; },
      async getHostDaemonLogs() { return { entries: [] }; },
      async getUpdateConfig() { return {}; },
      async setUpdateConfig() { return {}; },
      async runFleetUpgrade() { return {}; },
      async getFleetUpgradeStatus() { return { job: null }; },
      async createSession() { return {}; },
      async sendSessionMessage() { return {}; },
      async forkSession() { return {}; },
      async updateSessionControl() { return {}; },
      async getSessionQueue() { return { sessionId: 's', queue: [] }; },
      async cancelQueuedTurn() { return { sessionId: 's', turnId: 't', cancelled: true }; },
      async getSessionHistory() { return { events: [], hasMore: false }; },
      async exportPatch() { return {}; },
      async pushEphemeralBranch() { return {}; },
      async fetchArtifact() { return {}; },
      async postSwarmBoardMessage() { return {}; },
      async getAg2Health() { return ag2Health; },
      async refreshAg2Mcp() { return refreshed; },
      async nudgeCoordinator() { return nudgeRes; },
    };

    const fleetEl = renderFleetCockpitExtension({ doc: fakeDom.doc, state: uiState, api: fakeApi, store, ctx: dummyCtx });
    const setupEl = renderSetupCockpitExtension({ doc: fakeDom.doc, state: uiState, api: fakeApi, store, ctx: dummyCtx });
    const sessEl = renderSessionCockpitExtension({ doc: fakeDom.doc, state: uiState, api: fakeApi, store, ctx: dummyCtx });
    const swarmEl = renderSwarmCockpitExtension({ doc: fakeDom.doc, state: uiState, api: fakeApi, store, ctx: dummyCtx });

    assert.equal(fakeDom.getHtmlWrites(), 0, 'Cockpit extensions must perform zero innerHTML/outerHTML writes');
    const swarmNodes = fakeDom.collect(swarmEl);
    assert.ok(swarmNodes.some((n) => n.tagName === 'SVG' && n.getAttribute('data-cockpit-topology-svg') === 'true'));
    assert.ok(swarmNodes.some((n) => n.getAttribute('data-topo-node') === 'hub:local'));

    const sessNodes = fakeDom.collect(sessEl);
    const steerBtn = sessNodes.find((n) => n.tagName === 'BUTTON' && n.textContent === 'Steer (Redirect)');
    assert.ok(steerBtn && steerBtn.disabled === true, 'Steer button must be disabled on a2a-v1.0 sessions');
    assert.ok(fleetEl && setupEl);
  });
});
