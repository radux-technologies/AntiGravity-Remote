import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Script } from 'node:vm';

import {
  createStandaloneSidecarServer,
  resolvePreloadJs,
  SIDECAR_CSP,
} from '../../packages/sidecar-board/dist/index.js';
import {
  applyEventToState,
  createInitialFleetState,
  escapeHtml,
  formatCountdown,
  renderSafeCodeBlock,
} from '../../packages/ui-shared/dist/index.js';
import { ToolCallScheduler } from '../../packages/ui-mcp-app/dist/index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '..', '..');

const TEST_TOKEN = 'test-sidecar-ui-token-0123456789abcdef';

function rawHttpRequest({ port, method = 'GET', path = '/', headers = {}, body = null }) {
  return new Promise((resolvePromise, rejectPromise) => {
    const req = httpRequest(
      {
        host: '127.0.0.1',
        port,
        method,
        path,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // non-JSON response
          }
          resolvePromise({
            status: res.statusCode ?? 0,
            headers: res.headers,
            text,
            json,
          });
        });
      },
    );
    req.on('error', rejectPromise);
    if (body !== null) {
      req.write(body);
    }
    req.end();
  });
}

function makeSampleOverview() {
  return {
    hosts: [
      {
        schemaVersion: 1,
        hostId: 'aaaaaaaaaaaaaaaa',
        displayName: 'linux-build-01',
        publicKeyPem: '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAtest\n-----END PUBLIC KEY-----',
        daemonVersion: '1.0.0',
        resources: {
          platform: 'linux',
          arch: 'x64',
          cpuCount: 8,
          memoryBytes: 16 * 1024 ** 3,
          freeMemoryBytes: 10 * 1024 ** 3,
        },
        drivers: [
          {
            kind: 'agy-acp',
            version: '1.0.0',
            available: true,
            capabilities: ['cancel', 'sandbox', 'subagent_approvals'],
          },
        ],
        transports: [{ kind: 'ssh-stdio', endpoint: 'linux-build-01' }],
        workspaces: [
          {
            id: 'repo-main',
            rootPath: '/srv/repo-main',
            isGitRepo: true,
            defaultBranch: 'main',
            allowedIsolations: ['worktree'],
            maxAllowedMode: 'sandbox_auto',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
          },
        ],
        maxAllowedMode: 'sandbox_auto',
        activeSessions: 1,
        pendingCreations: 0,
        issuedAt: new Date().toISOString(),
        signature: 'dummy-signature-for-test-only-0123456789',
      },
    ],
    sessions: [
      {
        sessionId: 'sess-001',
        driverKind: 'agy-acp',
        driverSessionId: 'drv-001',
        hostId: 'aaaaaaaaaaaaaaaa',
        workspaceId: 'repo-main',
        isolationMode: 'worktree',
        worktreeBranch: 'ag-remote/sess-001',
        effectiveMode: 'bridged',
        notInherited: ['local_mcp_servers', 'turbo_mode'],
        lifecycle: 'needs_input',
        origin: { hostId: 'local-host', depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
        lastEventSeq: 1,
        queuedCount: 0,
        inputNeeded: [],
        latestSnapshot: {
          turnId: 'turn-1',
          status: 'needs_input',
          text: '<script>alert("xss")</script>Remote build output',
          truncated: false,
          modifiedFiles: ['src/app.ts'],
          updatedAt: new Date().toISOString(),
        },
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      },
    ],
    pendingApprovals: [
      {
        approvalId: 'appr-101',
        hostId: 'aaaaaaaaaaaaaaaa',
        sessionId: 'sess-001',
        turnId: 'turn-1',
        kind: 'tool_permission',
        sourceAgent: 'subagent',
        toolName: 'run_command',
        toolSummary: 'Execute npm test inside worktree',
        argumentsPreview: '{"cmd":"npm test && echo <script>alert(1)</script>"}',
        reasonForEscalation: 'bridged_mode',
        options: [
          { optionId: 'allow', label: 'Allow once', kind: 'allow_once' },
          { optionId: 'deny', label: 'Deny', kind: 'reject_once' },
        ],
        createdAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
        status: 'pending',
      },
    ],
    cursors: { aaaaaaaaaaaaaaaa: 1 },
  };
}

function createMockBridge() {
  const calls = {
    resolveApproval: [],
    cancelTurn: [],
    disposeSession: [],
    pairHost: [],
    manageLease: [],
    readAuditTail: [],
  };
  const listeners = new Set();
  const eventHistory = [];

  const bridge = {
    calls,
    emit(ev) {
      eventHistory.push(ev);
      for (const fn of listeners) fn(ev);
    },
    async getOverview() {
      return makeSampleOverview();
    },
    async pollEvents() {
      return { events: [], cursors: { aaaaaaaaaaaaaaaa: eventHistory.length }, pendingApprovals: [] };
    },
    async resolveApproval(input) {
      calls.resolveApproval.push(input);
      return {
        resolved: true,
        approvalId: input.approvalId,
        status: input.decision === 'approve' ? 'approved' : 'denied',
      };
    },
    async cancelTurn(input) {
      calls.cancelTurn.push(input);
      return { status: 'cancelling', sessionId: input.sessionId };
    },
    async disposeSession(input) {
      calls.disposeSession.push(input);
      return { status: 'disposed', worktreeRemoved: Boolean(input.removeWorktree) };
    },
    async pairHost(input) {
      calls.pairHost.push(input);
      return { paired: true, hostId: 'bbbbbbbbbbbbbbbb', displayName: 'paired-box' };
    },
    async manageLease(input) {
      calls.manageLease.push(input);
      return { leases: [] };
    },
    async readAuditTail(input) {
      calls.readAuditTail.push(input);
      return {
        entries: [
          {
            seq: 1,
            timestamp: new Date().toISOString(),
            hostId: 'aaaaaaaaaaaaaaaa',
            sessionId: 'sess-001',
            event: 'approval.resolved',
            effectiveMode: 'bridged',
            decision: 'approve',
            actor: 'human_sidecar',
            details: { approvalId: 'appr-101' },
            prevHash: '0'.repeat(64),
            entryHash: 'a'.repeat(64),
          },
        ],
      };
    },
    subscribeEvents(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    getEventsAfter(lastEventId) {
      const idx = eventHistory.findIndex((e) => e.eventId === lastEventId);
      if (idx < 0) return [];
      return eventHistory.slice(idx + 1);
    },
  };

  return bridge;
}

describe('Sidecar Security, Live SSE & UI Hardening (Phase 1E)', () => {
  const handles = [];

  after(async () => {
    for (const h of handles) {
      await h.close();
    }
  });

  it('serves static assets with strict CSP and resolves preload.js cleanly', async () => {
    const bridge = createMockBridge();
    const srv = await createStandaloneSidecarServer({
      port: 0,
      uiToken: TEST_TOKEN,
      bridge,
      pollIntervalMs: 0,
      keepaliveMs: 15_000,
    });
    handles.push(srv);

    const idxRes = await rawHttpRequest({
      port: srv.port,
      path: '/',
      headers: { Host: `127.0.0.1:${srv.port}` },
    });
    assert.equal(idxRes.status, 200);
    assert.equal(idxRes.headers['content-security-policy'], SIDECAR_CSP);
    assert.equal(idxRes.headers['x-content-type-options'], 'nosniff');
    assert.equal(idxRes.headers['access-control-allow-origin'], undefined);

    const preloadRes = await rawHttpRequest({
      port: srv.port,
      path: '/preload.js',
      headers: { Host: `127.0.0.1:${srv.port}` },
    });
    assert.equal(preloadRes.status, 200);
    assert.match(preloadRes.text, /window\.sidecar/);

    // Verify fallback stub works when NODE_PATH and homeDir have no sidecar_sdk
    const stub = resolvePreloadJs({
      nodePath: '',
      homeDir: join(REPO_ROOT, '__nonexistent_home_dir__'),
      allowFallbackStub: true,
    });
    assert.equal(stub.isStub, true);
    assert.match(stub.source, /X-Sidecar-Token/);
  });

  it('rejects missing/wrong tokens, query tokens on POST, wrong Host, cross-origin Origin, and non-JSON Content-Type', async () => {
    const bridge = createMockBridge();
    const srv = await createStandaloneSidecarServer({
      port: 0,
      uiToken: TEST_TOKEN,
      bridge,
      pollIntervalMs: 0,
    });
    handles.push(srv);

    // 1. Missing token on GET /api/snapshot -> 401
    const noToken = await rawHttpRequest({
      port: srv.port,
      path: '/api/snapshot',
      headers: { Host: `127.0.0.1:${srv.port}` },
    });
    assert.equal(noToken.status, 401);

    // 2. Wrong token on GET /api/snapshot -> 401
    const wrongToken = await rawHttpRequest({
      port: srv.port,
      path: '/api/snapshot',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        'X-Sidecar-Token': 'wrong-token-value-0123456789',
      },
    });
    assert.equal(wrongToken.status, 401);

    // 3. Query ?token= rejected on GET /api/snapshot -> 401
    const queryOnSnap = await rawHttpRequest({
      port: srv.port,
      path: `/api/snapshot?token=${encodeURIComponent(TEST_TOKEN)}`,
      headers: { Host: `127.0.0.1:${srv.port}` },
    });
    assert.equal(queryOnSnap.status, 401);

    // 4. Query ?token= REJECTED on POST /api/actions/* -> 401
    const queryOnPost = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: `/api/actions/resolve-approval?token=${encodeURIComponent(TEST_TOKEN)}`,
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        hostId: 'aaaaaaaaaaaaaaaa',
        sessionId: 'sess-001',
        approvalId: 'appr-101',
        decision: 'approve',
      }),
    });
    assert.equal(queryOnPost.status, 401);
    assert.equal(bridge.calls.resolveApproval.length, 0);

    // 5. Wrong Host header (DNS rebinding attempt) -> 403
    const badHost = await rawHttpRequest({
      port: srv.port,
      path: '/api/snapshot',
      headers: {
        Host: `evil.example:${srv.port}`,
        'X-Sidecar-Token': TEST_TOKEN,
      },
    });
    assert.equal(badHost.status, 403);

    // 5b. Antigravity Electron plugin/gateway Host & Origin headers allowed cleanly (200)
    assert.ok(SIDECAR_CSP.includes('plugin:'), 'SIDECAR_CSP must allow plugin: frame-ancestors');
    for (const [hostVal, originVal] of [
      ['antigravity-remote--fleet_board', 'plugin://antigravity-remote--fleet_board'],
      ['127.0.0.1', 'plugin://antigravity-remote--fleet_board'],
      ['localhost', 'vscode-webview://sidecar-frame-1'],
      [`[::1]:${srv.port}`, `http://[::1]:${srv.port}`],
      ['antigravity-remote.fleet_board', undefined],
    ]) {
      const okRes = await rawHttpRequest({
        port: srv.port,
        path: '/api/snapshot',
        headers: {
          Host: hostVal,
          ...(originVal ? { Origin: originVal } : {}),
          'X-Sidecar-Token': TEST_TOKEN,
        },
      });
      assert.equal(okRes.status, 200, `Expected 200 for Host=${hostVal} Origin=${originVal ?? '<none>'}`);
    }

    // 6. Cross-origin Origin header rejected even with valid token -> 403 & no wildcard CORS
    const badOrigin = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/actions/resolve-approval',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        Origin: 'https://evil.example',
        'X-Sidecar-Token': TEST_TOKEN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        hostId: 'aaaaaaaaaaaaaaaa',
        sessionId: 'sess-001',
        approvalId: 'appr-101',
        decision: 'approve',
      }),
    });
    assert.equal(badOrigin.status, 403);
    assert.equal(badOrigin.headers['access-control-allow-origin'], undefined);
    assert.equal(bridge.calls.resolveApproval.length, 0);

    // 7. Missing Content-Type: application/json rejected -> 415
    const missingCt = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/actions/resolve-approval',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        'X-Sidecar-Token': TEST_TOKEN,
        'Content-Type': 'text/plain',
      },
      body: JSON.stringify({
        hostId: 'aaaaaaaaaaaaaaaa',
        sessionId: 'sess-001',
        approvalId: 'appr-101',
        decision: 'approve',
      }),
    });
    assert.equal(missingCt.status, 415);

    // 8. Origin: null rejected without token -> 401
    const nullOriginNoToken = await rawHttpRequest({
      port: srv.port,
      path: '/api/snapshot',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        Origin: 'null',
      },
    });
    assert.equal(nullOriginNoToken.status, 401);

    // 9. Origin: null allowed when allowNullOrigin=true AND valid X-Sidecar-Token present -> 200
    const nullOriginAuthed = await rawHttpRequest({
      port: srv.port,
      path: '/api/snapshot',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        Origin: 'null',
        'X-Sidecar-Token': TEST_TOKEN,
      },
    });
    assert.equal(nullOriginAuthed.status, 200);

    // 10. Origin: null rejected (403) when allowNullOrigin=false even with valid token
    const strictSrv = await createStandaloneSidecarServer({
      port: 0,
      uiToken: TEST_TOKEN,
      bridge,
      pollIntervalMs: 0,
      allowNullOrigin: false,
    });
    handles.push(strictSrv);
    const nullOriginStrict = await rawHttpRequest({
      port: strictSrv.port,
      path: '/api/snapshot',
      headers: {
        Host: `127.0.0.1:${strictSrv.port}`,
        Origin: 'null',
        'X-Sidecar-Token': TEST_TOKEN,
      },
    });
    assert.equal(nullOriginStrict.status, 403);
  });

  it('handles GET /api/snapshot and POST /api/actions/* enforcing actor: human_sidecar and turbo confirmation', async () => {
    const bridge = createMockBridge();
    const srv = await createStandaloneSidecarServer({
      port: 0,
      uiToken: TEST_TOKEN,
      bridge,
      pollIntervalMs: 0,
    });
    handles.push(srv);

    const snap = await rawHttpRequest({
      port: srv.port,
      path: '/api/snapshot',
      headers: {
        Host: `localhost:${srv.port}`,
        Origin: `http://localhost:${srv.port}`,
        'X-Sidecar-Token': TEST_TOKEN,
      },
    });
    assert.equal(snap.status, 200);
    assert.equal(snap.json.hosts.length, 1);
    assert.equal(snap.json.hosts[0].displayName, 'linux-build-01');
    assert.equal(snap.json.pendingApprovals.length, 1);

    // Resolve approval — even if caller attempts to spoof actor, server MUST enforce human_sidecar
    const approveRes = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/actions/resolve-approval',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        Origin: `http://127.0.0.1:${srv.port}`,
        'X-Sidecar-Token': TEST_TOKEN,
        'Content-Type': 'application/json; charset=utf-8',
      },
      body: JSON.stringify({
        hostId: 'aaaaaaaaaaaaaaaa',
        sessionId: 'sess-001',
        approvalId: 'appr-101',
        decision: 'approve',
        optionId: 'allow',
        actor: 'spoofed_agent',
      }),
    });
    assert.equal(approveRes.status, 200);
    assert.equal(approveRes.json.resolved, true);
    assert.equal(approveRes.json.status, 'approved');
    assert.equal(bridge.calls.resolveApproval.length, 1);
    assert.equal(bridge.calls.resolveApproval[0].actor, 'human_sidecar');

    // Turbo lease mint without confirmTurbo: true MUST be rejected with 400
    const unconfirmedTurbo = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/actions/manage-lease',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        'X-Sidecar-Token': TEST_TOKEN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        action: 'create',
        hostId: 'aaaaaaaaaaaaaaaa',
        maxMode: 'turbo',
        ttlSec: 900,
      }),
    });
    assert.equal(unconfirmedTurbo.status, 400);
    assert.equal(bridge.calls.manageLease.length, 0);

    // Turbo lease mint WITH confirmTurbo: true, permanent: true, unlimited: true succeeds
    const confirmedTurbo = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/actions/manage-lease',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        'X-Sidecar-Token': TEST_TOKEN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        action: 'create',
        hostId: 'aaaaaaaaaaaaaaaa',
        maxMode: 'turbo',
        ttlSec: 0,
        permanent: true,
        unlimited: true,
        confirmTurbo: true,
      }),
    });
    assert.equal(confirmedTurbo.status, 200);
    assert.equal(bridge.calls.manageLease.length, 1);
    assert.equal(bridge.calls.manageLease[0].confirmTurbo, true);
    assert.equal(bridge.calls.manageLease[0].permanent, true);
    assert.equal(bridge.calls.manageLease[0].unlimited, true);
    assert.equal(formatCountdown(null).text, 'Permanent');
    assert.equal(formatCountdown(null).expired, false);
  });

  it('streams live text/event-stream SSE events, sends keepalive, replays missed events via Last-Event-ID, and closes cleanly', async () => {
    const bridge = createMockBridge();
    const srv = await createStandaloneSidecarServer({
      port: 0,
      uiToken: TEST_TOKEN,
      bridge,
      pollIntervalMs: 0,
      keepaliveMs: 120,
    });
    handles.push(srv);

    // Unauthenticated SSE must fail with 401
    const unauthSse = await rawHttpRequest({
      port: srv.port,
      path: '/api/events',
      headers: { Host: `127.0.0.1:${srv.port}` },
    });
    assert.equal(unauthSse.status, 401);

    // Query ?token= on GET /api/events must ALSO fail with 401 (only header or single-use ?ticket= allowed)
    const tokenInSseQuery = await rawHttpRequest({
      port: srv.port,
      path: `/api/events?token=${encodeURIComponent(TEST_TOKEN)}`,
      headers: { Host: `127.0.0.1:${srv.port}` },
    });
    assert.equal(tokenInSseQuery.status, 401);

    // Mint single-use SSE ticket via POST /api/events/ticket
    const ticketRes1 = await rawHttpRequest({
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
    assert.equal(ticketRes1.status, 200);
    const sseTicket1 = ticketRes1.json.ticket;
    assert.ok(typeof sseTicket1 === 'string' && sseTicket1.length >= 32);

    // 1. Live SSE stream with ?ticket= + keepalive check
    const liveChunks = [];
    await new Promise((resolvePromise, rejectPromise) => {
      const req = httpRequest(
        {
          host: '127.0.0.1',
          port: srv.port,
          method: 'GET',
          path: `/api/events?ticket=${encodeURIComponent(sseTicket1)}`,
          headers: { Host: `127.0.0.1:${srv.port}` },
        },
        (res) => {
          try {
            assert.equal(res.statusCode, 200);
            assert.match(String(res.headers['content-type']), /^text\/event-stream/i);
            assert.match(String(res.headers['cache-control']), /no-cache/i);
          } catch (err) {
            req.destroy();
            rejectPromise(err);
            return;
          }

          let emitted = false;
          res.on('data', (chunk) => {
            liveChunks.push(chunk.toString('utf8'));
            const combined = liveChunks.join('');
            if (!emitted && combined.includes(': connected')) {
              emitted = true;
              bridge.emit({
                eventSeq: 1,
                eventId: 'aaaaaaaaaaaaaaaa:1',
                hostId: 'aaaaaaaaaaaaaaaa',
                sessionId: 'sess-001',
                type: 'turn.delta',
                timestamp: new Date().toISOString(),
                payload: { text: 'hello live sse' },
              });
            }
            if (
              combined.includes('id: aaaaaaaaaaaaaaaa:1') &&
              combined.includes('event: turn.delta') &&
              combined.includes(': keepalive')
            ) {
              req.destroy();
              resolvePromise();
            }
          });
        },
      );
      req.on('error', (err) => {
        // Ignore expected ECONNRESET when test calls req.destroy()
        if (liveChunks.join('').includes('id: aaaaaaaaaaaaaaaa:1')) {
          resolvePromise();
        } else {
          rejectPromise(err);
        }
      });
      req.end();
    });

    const liveOutput = liveChunks.join('');
    assert.match(liveOutput, /id: aaaaaaaaaaaaaaaa:1/);
    assert.match(liveOutput, /event: turn\.delta/);
    assert.match(liveOutput, /hello live sse/);
    assert.match(liveOutput, /: keepalive/);

    // 2. Emit events 2 and 3 while disconnected, then reconnect with Last-Event-ID: aaaaaaaaaaaaaaaa:1
    bridge.emit({
      eventSeq: 2,
      eventId: 'aaaaaaaaaaaaaaaa:2',
      hostId: 'aaaaaaaaaaaaaaaa',
      sessionId: 'sess-001',
      type: 'turn.delta',
      timestamp: new Date().toISOString(),
      payload: { text: 'missed event two' },
    });
    bridge.emit({
      eventSeq: 3,
      eventId: 'aaaaaaaaaaaaaaaa:3',
      hostId: 'aaaaaaaaaaaaaaaa',
      sessionId: 'sess-001',
      type: 'turn.completed',
      timestamp: new Date().toISOString(),
      payload: { text: 'final output three' },
    });

    // Replaying consumed SSE ticket must be rejected with 401
    const replayUsedTicket = await rawHttpRequest({
      port: srv.port,
      path: `/api/events?ticket=${encodeURIComponent(sseTicket1)}`,
      headers: { Host: `127.0.0.1:${srv.port}` },
    });
    assert.equal(replayUsedTicket.status, 401);

    // Mint second ticket for reconnect Last-Event-ID replay
    const ticketRes2 = await rawHttpRequest({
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
    assert.equal(ticketRes2.status, 200);
    const sseTicket2 = ticketRes2.json.ticket;

    const replayChunks = [];
    await new Promise((resolvePromise, rejectPromise) => {
      const req = httpRequest(
        {
          host: '127.0.0.1',
          port: srv.port,
          method: 'GET',
          path: `/api/events?ticket=${encodeURIComponent(sseTicket2)}`,
          headers: {
            Host: `127.0.0.1:${srv.port}`,
            'Last-Event-ID': 'aaaaaaaaaaaaaaaa:1',
          },
        },
        (res) => {
          assert.equal(res.statusCode, 200);
          res.on('data', (chunk) => {
            replayChunks.push(chunk.toString('utf8'));
            const combined = replayChunks.join('');
            if (
              combined.includes('id: aaaaaaaaaaaaaaaa:2') &&
              combined.includes('id: aaaaaaaaaaaaaaaa:3')
            ) {
              req.destroy();
              resolvePromise();
            }
          });
        },
      );
      req.on('error', (err) => {
        if (replayChunks.join('').includes('id: aaaaaaaaaaaaaaaa:3')) {
          resolvePromise();
        } else {
          rejectPromise(err);
        }
      });
      req.end();
    });

    const replayText = replayChunks.join('');
    assert.doesNotMatch(replayText, /id: aaaaaaaaaaaaaaaa:1\b/);
    assert.match(replayText, /id: aaaaaaaaaaaaaaaa:2/);
    assert.match(replayText, /missed event two/);
    assert.match(replayText, /id: aaaaaaaaaaaaaaaa:3/);
    assert.match(replayText, /event: turn\.completed/);
  });

  it('escapes malicious script tags in ui-shared and uses zero innerHTML or external CSS URLs', () => {
    const xssPayload = '<script>alert("pwn")</script><img src=x onerror=fetch("https://evil.example")>';
    const escaped = escapeHtml(xssPayload);
    assert.equal(escaped.includes('<script>'), false);
    assert.equal(escaped.includes('<img'), false);
    assert.match(escaped, /&lt;script&gt;alert\(&quot;pwn&quot;\)&lt;\/script&gt;/);

    // Verify renderSafeCodeBlock writes exclusively to textContent (never innerHTML)
    let innerHtmlTouched = false;
    const fakeEl = {
      className: '',
      textContent: '',
      set innerHTML(_v) {
        innerHtmlTouched = true;
      },
      get innerHTML() {
        return '';
      },
    };
    const fakeDoc = {
      createElement(tag) {
        assert.equal(tag, 'pre');
        return fakeEl;
      },
    };
    const rendered = renderSafeCodeBlock(fakeDoc, xssPayload);
    assert.equal(innerHtmlTouched, false);
    assert.equal(rendered.textContent, xssPayload);

    // Verify applyEventToState keeps XSS payload strictly as plain string data
    const st = createInitialFleetState('sidecar');
    applyEventToState(st, {
      eventSeq: 1,
      eventId: 'aaaaaaaaaaaaaaaa:1',
      hostId: 'aaaaaaaaaaaaaaaa',
      type: 'approval.requested',
      timestamp: new Date().toISOString(),
      payload: {
        approvalId: 'appr-xss',
        hostId: 'aaaaaaaaaaaaaaaa',
        sessionId: 'sess-001',
        turnId: 'turn-1',
        kind: 'tool_permission',
        sourceAgent: 'primary',
        toolSummary: xssPayload,
        argumentsPreview: xssPayload,
        reasonForEscalation: 'bridged_mode',
        options: [{ optionId: 'a', label: 'Allow', kind: 'allow_once' }],
        createdAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        status: 'pending',
      },
    });
    assert.equal(st.pendingApprovals.length, 1);

    // Static hygiene assertions on ui-shared sources
    const componentsSrc = readFileSync(
      join(REPO_ROOT, 'packages', 'ui-shared', 'src', 'components.ts'),
      'utf8',
    );
    assert.equal(/\.innerHTML\s*=/.test(componentsSrc), false, 'components.ts must never assign innerHTML');

    const stylesSrc = readFileSync(
      join(REPO_ROOT, 'packages', 'ui-shared', 'src', 'styles.css'),
      'utf8',
    );
    assert.equal(/https?:\/\//i.test(stylesSrc), false, 'styles.css must have zero external http(s) URLs');
  });

  it('enforces MCP App concurrency-3 FIFO semaphore while reserving slot 4 for urgent approvals', async () => {
    const scheduler = new ToolCallScheduler(3, 4);
    const resolvers = [];
    const started = [];

    const makeDeferred = (label, priority = 'normal') =>
      scheduler.schedule(
        () =>
          new Promise((res) => {
            started.push(label);
            resolvers.push({ label, res });
          }),
        priority,
      );

    const p1 = makeDeferred('n1');
    const p2 = makeDeferred('n2');
    const p3 = makeDeferred('n3');
    const p4 = makeDeferred('n4'); // Must queue because 3 normal slots are occupied
    await Promise.resolve();

    assert.deepEqual(started, ['n1', 'n2', 'n3']);
    assert.equal(scheduler.inFlightNormal, 3);
    assert.equal(scheduler.pendingNormal, 1);

    // Urgent approval click MUST run immediately in reserved slot 4!
    const pUrgent = makeDeferred('urgent-approval', 'urgent');
    await Promise.resolve();
    assert.deepEqual(started, ['n1', 'n2', 'n3', 'urgent-approval']);
    assert.equal(scheduler.inFlightTotal, 4);
    assert.equal(scheduler.inFlightUrgent, 1);

    // Complete urgent + n1 -> queued n4 starts strictly next
    resolvers.find((r) => r.label === 'urgent-approval').res('approved');
    resolvers.find((r) => r.label === 'n1').res('done1');
    await Promise.all([pUrgent, p1]);
    await Promise.resolve();

    assert.deepEqual(started, ['n1', 'n2', 'n3', 'urgent-approval', 'n4']);

    resolvers.find((r) => r.label === 'n2').res('done2');
    resolvers.find((r) => r.label === 'n3').res('done3');
    resolvers.find((r) => r.label === 'n4').res('done4');
    await Promise.all([p2, p3, p4]);
    assert.equal(scheduler.inFlightTotal, 0);
  });

  it('ships valid fleet_board sidecar.json and package.json manifests', () => {
    const sidecarJson = JSON.parse(
      readFileSync(
        join(REPO_ROOT, 'plugins', 'antigravity-remote', 'sidecars', 'fleet_board', 'sidecar.json'),
        'utf8',
      ),
    );
    assert.equal(sidecarJson.command, 'node');
    assert.deepEqual(sidecarJson.args, ['main.mjs']);
    assert.equal(sidecarJson.restart_policy, 'always');
    assert.equal(sidecarJson.has_web_ui, true);
    assert.equal(sidecarJson.agent_permissions?.allows_user_interactions, false);
    assert.equal(sidecarJson.ui_config?.views?.[0]?.entrypoint, 'SIDECAR_UI_ENTRYPOINT_AUX_PANE');

    const pkgJson = JSON.parse(
      readFileSync(
        join(REPO_ROOT, 'plugins', 'antigravity-remote', 'sidecars', 'fleet_board', 'package.json'),
        'utf8',
      ),
    );
    assert.equal(pkgJson.type, 'module');
    assert.equal(pkgJson.private, true);
  });

  it('loads /preload.js before /styles.css and aligns with AntiGravity 2.0 Onyx tokens', async () => {
    // 1. Verify fallback index.html from standalone server loads /preload.js before /styles.css
    const bridge = createMockBridge();
    const srv = await createStandaloneSidecarServer({
      port: 0,
      uiToken: TEST_TOKEN,
      bridge,
      staticDir: join(REPO_ROOT, '__nonexistent_static_dir__'),
      pollIntervalMs: 0,
      preloadOptions: { allowFallbackStub: true, nodePath: '', homeDir: join(REPO_ROOT, '__nonexistent_home__') },
    });
    handles.push(srv);

    const fallbackPreloadRes = await rawHttpRequest({
      port: srv.port,
      path: '/preload.js',
      headers: { Host: `127.0.0.1:${srv.port}` },
    });
    assert.equal(fallbackPreloadRes.status, 200);
    assert.doesNotThrow(
      () => new Script(fallbackPreloadRes.text),
      'Fallback /preload.js must parse as valid JS without SyntaxError',
    );
    assert.match(fallbackPreloadRes.text, /history\.replaceState/);

    const fallbackHtmlRes = await rawHttpRequest({
      port: srv.port,
      path: '/',
      headers: { Host: `127.0.0.1:${srv.port}` },
    });
    assert.equal(fallbackHtmlRes.status, 200);
    assert.match(fallbackHtmlRes.text, /<title>Remote Fleet<\/title>/);
    const fbPreloadIdx = fallbackHtmlRes.text.indexOf('<script src="/preload.js"></script>');
    const fbStylesIdx = fallbackHtmlRes.text.indexOf('<link rel="stylesheet" href="/styles.css" />');
    assert.ok(fbPreloadIdx >= 0 && fbStylesIdx > fbPreloadIdx, 'Fallback index.html must load /preload.js before /styles.css');

    // 2. Verify built sidecar index.html loads /preload.js before /styles.css
    const builtSidecarHtml = readFileSync(
      join(REPO_ROOT, 'plugins', 'antigravity-remote', 'sidecars', 'fleet_board', 'index.html'),
      'utf8',
    );
    assert.match(builtSidecarHtml, /<title>Remote Fleet<\/title>/);
    const preloadIdx = builtSidecarHtml.indexOf('<script src="/preload.js"></script>');
    const stylesIdx = builtSidecarHtml.indexOf('<link rel="stylesheet" href="/styles.css" />');
    assert.ok(preloadIdx >= 0 && stylesIdx > preloadIdx, 'Built sidecar index.html must load /preload.js before /styles.css');

    // 3. Verify built MCP App fleet.html uses Remote Fleet title
    const builtFleetHtml = readFileSync(
      join(REPO_ROOT, 'plugins', 'antigravity-remote', 'mcp', 'remote_hub', 'dist', 'fleet.html'),
      'utf8',
    );
    assert.match(builtFleetHtml, /<title>Remote Fleet<\/title>/);

    // 4. Verify Onyx Light & Dark fallback tokens, --error mapping, inline font override, and zero stale aliases
    const stylesSrc = readFileSync(
      join(REPO_ROOT, 'packages', 'ui-shared', 'src', 'styles.css'),
      'utf8',
    );
    assert.ok(
      stylesSrc.includes('--agr-bg: var(--color-background-primary, var(--background, #ffffff))'),
      'styles.css must include canonical Onyx Light background #ffffff',
    );
    assert.ok(stylesSrc.includes('#070708'), 'styles.css must include Onyx Dark background #070708');
    assert.ok(stylesSrc.includes('var(--error,'), 'styles.css must map sidecar --error token');
    assert.equal(stylesSrc.includes('--destructive'), false, 'styles.css must not map non-existent --destructive token');
    assert.ok(stylesSrc.includes('font-family: var(--agr-font) !important'), 'styles.css must override preload.js inline font');
    assert.ok(stylesSrc.includes('[data-surface="inline"]'), 'styles.css must handle inline surface layout');
    assert.equal(/filter:\s*brightness/i.test(stylesSrc), false, 'styles.css must use color-mix hover, not filter:brightness');

    const themeSrc = readFileSync(
      join(REPO_ROOT, 'packages', 'ui-shared', 'src', 'theme.ts'),
      'utf8',
    );
    assert.equal(themeSrc.includes('SIDECAR_TO_MCP_MAP'), false, 'theme.ts must not mutate stale cross-surface aliases');
  });

  it('keeps legacy unimplemented /api/actions/* slugs 404/405, enforces token/Host/Origin/anti-spoofing/confirm on hardened Stage 4.5 Cockpit routes, and redacts secrets on GET /api/snapshot', async () => {
    const baseBridge = createMockBridge();
    const secretSentinelHandle = 'broker-session-secret-handle-do-not-leak-999';
    const secretAccessToken = 'ya29.fake-oauth-access-token-secret-888';
    const secretRefreshToken = '1//0g-fake-refresh-token-secret-777';
    const secretSignature = 'ed25519-private-sig-secret-666';

    const bridge = {
      ...baseBridge,
      async getOverview() {
        const sample = makeSampleOverview();
        return {
          ...sample,
          transportStatus: {
            aaaaaaaaaaaaaaaa: {
              activeKind: 'relay-wss-e2ee',
              primaryKind: 'overlay-https',
              fallbackKinds: ['relay-wss-e2ee', 'https-mtls', 'ssh-stdio'],
              availableKinds: ['overlay-https', 'relay-wss-e2ee', 'https-mtls', 'ssh-stdio'],
              transportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls', 'ssh-stdio'],
              connected: true,
              relayQuotaExhausted: true,
            },
          },
          transportSummaryByHostId: {
            aaaaaaaaaaaaaaaa: {
              activeTransport: 'relay-wss-e2ee',
              availableTransports: ['overlay-https', 'relay-wss-e2ee', 'https-mtls', 'ssh-stdio'],
              transportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls', 'ssh-stdio'],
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
            hostId: 'local-controller-01',
            email: 'operator@example.com',
            sub: 'google-sub-12345',
            hd: 'example.com',
            brokerUrl: 'https://broker.example.workers.dev',
            expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
            identityProvider: 'google-oidc-broker',
            overlayAvailable: true,
            overlayIdentity: 'operator@example.com',
            overlayNodeStableId: 'node-stable-42',
            // Inject sensitive fields that MUST be stripped by Sidecar redaction!
            brokerSessionHandle: secretSentinelHandle,
            accessToken: secretAccessToken,
            refreshToken: secretRefreshToken,
            attestation: { brokerSignature: secretSignature },
            pendingHeadlessAuth: {
              sessionId: 'sess-secret',
              verificationUrl: 'https://broker.example.workers.dev/device',
              userCode: 'ABCD-1234',
              expiresAt: new Date(Date.now() + 300_000).toISOString(),
            },
          },
        };
      },
    };

    const stage45ActorCalls = [];
    bridge.discoverHosts = async () => ({ hosts: [], overlayAvailable: true });
    bridge.pairDiscoveredHost = async (input) => ({ paired: true, hostId: input.hostId, displayName: 'D', effectiveMaxMode: 'sandbox_auto', stepUpRequiredForTurbo: true });
    bridge.enrollHost = async () => ({ registered: true, hostId: 'aaaaaaaaaaaaaaaa' });
    bridge.promotePeerTurbo = async (input) => {
      stage45ActorCalls.push({ route: 'promote-peer', actor: input.actor });
      return { status: 'promoted', hostId: input.hostId, peerHostId: input.peerHostId ?? 'local' };
    };
    bridge.revokePeer = async (input) => ({ revoked: true, hostId: input.hostId, revokedAt: new Date().toISOString(), brokerRevoked: true, revokedLeaseCount: 0, revokedLeaseIds: [] });
    bridge.setTransportOrder = async (input) => ({ ok: true, hostId: input.hostId, transportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls', 'ssh-stdio'] });
    bridge.updateAllowedIdentities = async () => ({ ok: true, allowedIdentities: [] });
    bridge.removeHost = async (input) => ({ removed: true, hostId: input.hostId });
    bridge.listHostDrivers = async () => ({ drivers: [] });
    bridge.getHubConfig = async () => ({ config: { defaultMode: 'bridged' } });
    bridge.updateHubConfig = async (input) => {
      stage45ActorCalls.push({ route: 'hub-config', actor: input.actor });
      return { ok: true, config: input.patch, updatedFields: Object.keys(input.patch) };
    };
    bridge.updateKnownHost = async (input) => ({ ok: true, host: { hostId: input.hostId }, updatedFields: ['displayName'] });
    bridge.getHostConfig = async (input) => ({
      hostId: input.hostId,
      hostPolicy: { maxAllowedMode: 'sandbox_auto', allowTurbo: false, allowRemoteAdmin: false, allowRemoteSecurityEscalation: false, maxConcurrentSessions: 2, maxDepth: 2, rateLimitMessagesPerHour: 100, approvalTimeoutSec: 300, maxSnapshotBytes: 16384, maxPatchBytes: 65536, maxStageBytes: 65536, hardDenyPathGlobs: [], hardDenyCommandRegexes: [], sandboxAutoEscalateRegexes: [], workspaces: [], trustedPeers: [], schemaVersion: 1, hostId: input.hostId },
      daemonConfig: {},
      remoteAdminStatus: 'disabled',
      configHash: '1234567890abcdef',
      capturedAt: new Date().toISOString(),
    });
    bridge.updateHostPolicy = async (input) => {
      stage45ActorCalls.push({ route: 'host-policy', actor: input.actor });
      if (input.patch.allowTurbo === true) {
        const err = new Error('LOCAL_ONLY_ESCALATION: cannot enable allowTurbo remotely without local unlock');
        throw err;
      }
      return { policy: {}, hotReloaded: true, restartRequired: false, diffSummary: ['defaultMode'], configHash: 'abcdef1234567890' };
    };
    bridge.updateHostDaemonConfig = async () => ({ config: {}, restartRequired: false, diffSummary: [], configHash: 'abcdef1234567890' });
    bridge.reloadOrRestartHost = async (input) => ({ ok: true, action: input.action });
    bridge.runFleetUpgrade = async (input) => {
      stage45ActorCalls.push({ route: 'fleet-upgrade', actor: input.actor });
      return { jobId: 'up-1', status: 'completed', dryRun: true, aborted: false, startedAt: new Date().toISOString(), hosts: [] };
    };
    bridge.createSession = async (input) => {
      stage45ActorCalls.push({ route: 'session-create', actor: input.actor });
      return { sessionId: 'sess-new', hostId: input.hostId ?? 'aaaaaaaaaaaaaaaa', driverKind: 'agy-acp', effectiveMode: 'bridged', notInherited: [], turnId: 't-new' };
    };
    bridge.sendMessage = async (input) => {
      stage45ActorCalls.push({ route: input.swarmBoard ? 'swarm-post' : 'session-message', actor: input.actor });
      return { status: 'queued', turnId: 't-2', queuedCount: 1, boardSeq: 1 };
    };
    bridge.updateSessionControl = async () => ({ ok: true, applied: true, sessionId: 'sess-001' });
    bridge.cancelQueuedTurn = async () => ({ sessionId: 'sess-001', turnId: 'turn-1', cancelled: true });
    bridge.exportPatch = async () => ({ sessionId: 'sess-001', changedFiles: [], patch: '', bytes: 0, truncated: false });
    bridge.pushEphemeralBranch = async () => ({ branchName: 'refs/heads/swarm/s1/w1', commitSha: 'abc123', remoteName: 'origin' });

    const srv = await createStandaloneSidecarServer({
      port: 0,
      uiToken: TEST_TOKEN,
      bridge,
      pollIntervalMs: 0,
    });
    handles.push(srv);

    // 1. Legacy unimplemented action slugs MUST still return 404 on POST and 405 on GET!
    const legacyPaths = [
      '/api/actions/login',
      '/api/actions/logout',
      '/api/actions/enroll',
      '/api/actions/discover',
      '/api/actions/transport-order',
      '/api/actions/allowed-identities',
    ];
    for (const p of legacyPaths) {
      const postRes = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: p,
        headers: {
          Host: `127.0.0.1:${srv.port}`,
          'X-Sidecar-Token': TEST_TOKEN,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ hostId: 'aaaaaaaaaaaaaaaa' }),
      });
      assert.equal(postRes.status, 404, `Expected 404 on legacy POST ${p}, got ${postRes.status}`);

      const getRes = await rawHttpRequest({
        port: srv.port,
        method: 'GET',
        path: p,
        headers: {
          Host: `127.0.0.1:${srv.port}`,
          'X-Sidecar-Token': TEST_TOKEN,
        },
      });
      assert.equal(getRes.status, 405, `Expected 405 on legacy GET ${p}, got ${getRes.status}`);
    }

    // 1b. Hardened Stage 4.5 Cockpit endpoints MUST enforce X-Sidecar-Token (401), Origin/Host (403), CT (415), actor=human_sidecar, & confirms!
    const stage45Routes = [
      '/api/actions/discover-hosts',
      '/api/actions/pair-discovered',
      '/api/actions/enroll-host',
      '/api/actions/promote-peer',
      '/api/actions/revoke-peer',
      '/api/actions/set-transport-order',
      '/api/actions/update-allowed-identities',
      '/api/actions/remove-host',
      '/api/actions/refresh-host-drivers',
      '/api/config/hub',
      '/api/config/known-host',
      '/api/hosts/aaaaaaaaaaaaaaaa/policy',
      '/api/hosts/aaaaaaaaaaaaaaaa/daemon-config',
      '/api/hosts/aaaaaaaaaaaaaaaa/reload-or-restart',
      '/api/updates/fleet-upgrade',
      '/api/sessions/create',
      '/api/sessions/sess-001/message',
      '/api/sessions/sess-001/fork',
      '/api/sessions/sess-001/control',
      '/api/sessions/sess-001/queue/turn-1/cancel',
      '/api/sessions/sess-001/export-patch',
      '/api/sessions/sess-001/push-ephemeral-branch',
      '/api/swarm/sw-1/post',
      '/api/ag2/refresh-mcp',
      '/api/ag2/nudge-coordinator',
    ];
    for (const p of stage45Routes) {
      const noTok = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: p,
        headers: { Host: `127.0.0.1:${srv.port}`, 'Content-Type': 'application/json' },
        body: '{}',
      });
      assert.equal(noTok.status, 401, `Missing X-Sidecar-Token must 401 on ${p}`);

      const queryTokOnly = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: `${p}?token=${TEST_TOKEN}`,
        headers: { Host: `127.0.0.1:${srv.port}`, 'Content-Type': 'application/json' },
        body: '{}',
      });
      assert.equal(queryTokOnly.status, 401, `Query token only must 401 on ${p}`);

      const badOrigin = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: p,
        headers: {
          Host: `127.0.0.1:${srv.port}`,
          Origin: 'https://evil.example',
          'X-Sidecar-Token': TEST_TOKEN,
          'Content-Type': 'application/json',
        },
        body: '{}',
      });
      assert.equal(badOrigin.status, 403, `Foreign Origin must 403 on ${p}`);
    }

    // 1c. Anti-spoofing actor=human_sidecar + mandatory confirmations + LOCAL_ONLY_ESCALATION 403 mapping
    const authJsonHeaders = {
      Host: `127.0.0.1:${srv.port}`,
      'X-Sidecar-Token': TEST_TOKEN,
      'Content-Type': 'application/json',
    };
    const noTurboConfirm = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/actions/promote-peer',
      headers: authJsonHeaders,
      body: JSON.stringify({ action: 'confirm', hostId: 'aaaaaaaaaaaaaaaa', sasCode: '482917', confirmTurbo: false }),
    });
    assert.equal(noTurboConfirm.status, 400);

    const noRestartConfirm = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/hosts/aaaaaaaaaaaaaaaa/reload-or-restart',
      headers: authJsonHeaders,
      body: JSON.stringify({ action: 'restart_daemon', confirmHostId: 'wrong-host' }),
    });
    assert.equal(noRestartConfirm.status, 400);

    const noNudgeConfirm = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/ag2/nudge-coordinator',
      headers: authJsonHeaders,
      body: JSON.stringify({ conversationId: '12345678-1234-1234-1234-1234567890ab', message: 'hi', confirmDirectSend: false }),
    });
    assert.equal(noNudgeConfirm.status, 400);

    const localEscRes = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/hosts/aaaaaaaaaaaaaaaa/policy',
      headers: authJsonHeaders,
      body: JSON.stringify({ patch: { allowTurbo: true }, actor: 'mcp_agent' }),
    });
    assert.equal(localEscRes.status, 403);
    assert.equal(localEscRes.json.code, 'LOCAL_ONLY_ESCALATION');

    const okPolicyRes = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/hosts/aaaaaaaaaaaaaaaa/policy',
      headers: authJsonHeaders,
      body: JSON.stringify({ patch: { defaultMode: 'bridged' }, actor: 'policy_timeout' }),
    });
    assert.equal(okPolicyRes.status, 200);

    const okSwarmPost = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/swarm/sw-1/post',
      headers: authJsonHeaders,
      body: JSON.stringify({ message: '@worker hello', actor: 'mcp_agent' }),
    });
    assert.equal(okSwarmPost.status, 200);

    for (const c of stage45ActorCalls) {
      assert.equal(c.actor, 'human_sidecar', `Route ${c.route} must force actor='human_sidecar', got ${c.actor}`);
    }

    // 2. GET /api/snapshot exposes redacted authStatus, transport summaries, relayQuotaExhausted & stepUpRequiredForTurbo
    const snap = await rawHttpRequest({
      port: srv.port,
      path: '/api/snapshot',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        'X-Sidecar-Token': TEST_TOKEN,
      },
    });
    assert.equal(snap.status, 200);
    assert.equal(snap.json.authStatus.signedIn, true);
    assert.equal(snap.json.authStatus.email, 'operator@example.com');
    assert.equal(snap.json.authStatus.hd, 'example.com');
    assert.equal(snap.json.authStatus.identityProvider, 'google-oidc-broker');
    assert.equal(snap.json.authStatus.overlayIdentity, 'operator@example.com');
    assert.equal(snap.json.authStatus.brokerSessionHandle, undefined);
    assert.equal(snap.json.authStatus.accessToken, undefined);
    assert.equal(snap.json.authStatus.refreshToken, undefined);
    assert.equal(snap.json.authStatus.attestation, undefined);
    // Redacted pendingHeadlessAuth is allowed for Sidecar sign-in UX while stripping any secrets
    assert.equal(snap.json.authStatus.pendingHeadlessAuth?.sessionId, 'sess-secret');
    assert.equal(snap.json.authStatus.pendingHeadlessAuth?.userCode, 'ABCD-1234');

    // Ensure ZERO secret sentinels appear anywhere in serialized JSON response
    assert.equal(snap.text.includes(secretSentinelHandle), false);
    assert.equal(snap.text.includes(secretAccessToken), false);
    assert.equal(snap.text.includes(secretRefreshToken), false);
    assert.equal(snap.text.includes(secretSignature), false);

    // Verify per-host transport & step-up telemetry
    const hostSummary = snap.json.transportSummaryByHostId['aaaaaaaaaaaaaaaa'];
    assert.ok(hostSummary, 'Expected transportSummaryByHostId entry for host');
    assert.equal(hostSummary.activeTransport, 'relay-wss-e2ee');
    assert.deepEqual(hostSummary.availableTransports, [
      'overlay-https',
      'relay-wss-e2ee',
      'https-mtls',
      'ssh-stdio',
    ]);
    assert.equal(hostSummary.identityProvider, 'google-oidc-broker');
    assert.equal(hostSummary.ownerEmail, 'operator@example.com');
    assert.equal(hostSummary.stepUpRequiredForTurbo, true);
    assert.equal(hostSummary.relayQuotaExhausted, true);
  });

  it('enforces X-Sidecar-Token, secret redaction, and strictly read-only behavior on GET /api/state, GET /api/swarm, and GET /api/sessions/:id/stream', async () => {
    const baseBridge = createMockBridge();

    // 1. Graceful fallback when Hub IPC mock does not expose getSwarmWorkstreams or getSessionStream
    const minimalSrv = await createStandaloneSidecarServer({
      port: 0,
      uiToken: TEST_TOKEN,
      bridge: baseBridge,
      pollIntervalMs: 0,
    });
    handles.push(minimalSrv);

    const emptySwarm = await rawHttpRequest({
      port: minimalSrv.port,
      path: '/api/swarm',
      headers: {
        Host: `127.0.0.1:${minimalSrv.port}`,
        'X-Sidecar-Token': TEST_TOKEN,
      },
    });
    assert.equal(emptySwarm.status, 200);
    assert.deepEqual(emptySwarm.json.swarms, []);

    const emptyStream = await rawHttpRequest({
      port: minimalSrv.port,
      path: '/api/sessions/sess-001/stream',
      headers: {
        Host: `127.0.0.1:${minimalSrv.port}`,
        'X-Sidecar-Token': TEST_TOKEN,
      },
    });
    assert.equal(emptyStream.status, 200);
    assert.equal(emptyStream.json.sessionId, 'sess-001');
    assert.deepEqual(emptyStream.json.entries, []);

    // 2. Full Plan C mock bridge with accidental secrets injected into alerts, swarms, and stream entries
    const leakedBearer = 'Bearer sk_live_super_secret_bearer_token_99999';
    const leakedOauth = 'ya29.a0AfH6SMB_secret_oauth_token_12345';
    const leakedRefresh = '1//0g_secret_refresh_token_67890';
    const leakedPairing = 'agrp1.eyJzZWNyZXQiOiJ0b2tlbi1wYXlsb2FkIn0.sig';
    const leakedHandle = 'brokerSessionHandle=handle-secret-abcdef12345';
    const leakedPem = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBK\n-----END PRIVATE KEY-----';

    const richBridge = {
      ...baseBridge,
      async getOverview() {
        return {
          ...makeSampleOverview(),
          healthAlerts: [
            {
              kind: 'attestation_expiring',
              severity: 'warn',
              daysRemaining: 3,
              expiresAt: '2026-01-04T00:00:00.000Z',
              message: `Attestation expires in 3d (${leakedOauth} ${leakedHandle})`,
              // Extra unknown secret field that must be stripped by allowlist
              accessToken: leakedOauth,
            },
            {
              kind: 'relay_quota_exhausted',
              severity: 'warn',
              hostId: 'aaaaaaaaaaaaaaaa',
              message: `Relay failed over cleanly; auth=${leakedBearer}`,
            },
          ],
        };
      },
      async getSwarmWorkstreams() {
        return {
          swarms: [
            {
              swarmId: 'swarm-01',
              title: `Swarm Release (${leakedPairing})`,
              source: 'correlated',
              hostCount: 1,
              activeWorkerCount: 1,
              pendingApprovalCount: 0,
              updatedAt: '2026-01-01T00:00:00.000Z',
              threads: [
                {
                  threadId: 'th-1',
                  title: 'Build',
                  status: 'active',
                  note: `Using ${leakedRefresh}`,
                  workers: [
                    {
                      workerName: 'builder',
                      location: 'remote',
                      hostId: 'aaaaaaaaaaaaaaaa',
                      hostDisplayName: 'linux-build-01',
                      ownerLabel: 'builder@linux-build-01',
                      sessionId: 'sess-001',
                      status: 'working',
                      activeTransport: 'overlay-https',
                      pendingApprovals: 0,
                      landingStatus: 'active',
                      brokerSessionHandle: 'must-not-leak-worker-handle',
                    },
                  ],
                },
              ],
              workers: [],
            },
          ],
          updatedAt: '2026-01-01T00:00:00.000Z',
        };
      },
      async getSessionStream(input) {
        return {
          sessionId: input.sessionId,
          hostId: input.hostId ?? 'aaaaaaaaaaaaaaaa',
          entries: [
            {
              eventSeq: 10,
              timestamp: '2026-01-01T00:00:10.000Z',
              type: 'turn.delta',
              channel: 'message',
              text: `Output with ${leakedBearer} and ${leakedOauth}`,
              brokerSessionHandle: 'must-not-leak-stream-handle',
            },
            {
              eventSeq: 11,
              timestamp: '2026-01-01T00:00:11.000Z',
              type: 'turn.diff',
              path: 'src/config.ts',
              diff: `@@ -1 +1 @@\n+const key = "${leakedPem}";\n`,
            },
          ],
          lastEventSeq: 11,
          truncated: false,
        };
      },
    };

    const srv = await createStandaloneSidecarServer({
      port: 0,
      uiToken: TEST_TOKEN,
      bridge: richBridge,
      pollIntervalMs: 0,
    });
    handles.push(srv);

    // Unauthenticated & query-token & wrong-method guards on new read-only endpoints
    for (const p of ['/api/state', '/api/swarm', '/api/sessions/sess-001/stream']) {
      const noTok = await rawHttpRequest({
        port: srv.port,
        path: p,
        headers: { Host: `127.0.0.1:${srv.port}` },
      });
      assert.equal(noTok.status, 401, `Expected 401 without token on ${p}`);

      const queryTok = await rawHttpRequest({
        port: srv.port,
        path: `${p}?token=${encodeURIComponent(TEST_TOKEN)}`,
        headers: { Host: `127.0.0.1:${srv.port}` },
      });
      assert.equal(queryTok.status, 401, `Expected 401 for query ?token= on ${p}`);

      const badMethod = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: p,
        headers: {
          Host: `127.0.0.1:${srv.port}`,
          'X-Sidecar-Token': TEST_TOKEN,
          'Content-Type': 'application/json',
        },
        body: '{}',
      });
      assert.equal(badMethod.status, 405, `Expected 405 for POST on read-only ${p}`);
    }

    // Authenticated GET /api/state returns redacted healthAlerts
    const stateRes = await rawHttpRequest({
      port: srv.port,
      path: '/api/state',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        'X-Sidecar-Token': TEST_TOKEN,
      },
    });
    assert.equal(stateRes.status, 200);
    assert.equal(stateRes.json.healthAlerts.length, 2);
    assert.equal(stateRes.json.healthAlerts[0].kind, 'attestation_expiring');
    assert.equal(stateRes.json.healthAlerts[0].accessToken, undefined);
    assert.equal(stateRes.text.includes('a0AfH6SMB_secret'), false);
    assert.equal(stateRes.text.includes('handle-secret-abcdef12345'), false);
    assert.equal(stateRes.text.includes('sk_live_super_secret'), false);
    assert.ok(stateRes.text.includes('[REDACTED]'));

    // Authenticated GET /api/swarm returns redacted swarms
    const swarmRes = await rawHttpRequest({
      port: srv.port,
      path: '/api/swarm',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        'X-Sidecar-Token': TEST_TOKEN,
      },
    });
    assert.equal(swarmRes.status, 200);
    assert.equal(swarmRes.json.swarms.length, 1);
    assert.equal(swarmRes.json.swarms[0].threads[0].workers[0].ownerLabel, 'builder@linux-build-01');
    assert.equal(swarmRes.json.swarms[0].threads[0].workers[0].brokerSessionHandle, undefined);
    assert.equal(swarmRes.text.includes('eyJzZWNyZXQi'), false);
    assert.equal(swarmRes.text.includes('0g_secret_refresh'), false);
    assert.equal(swarmRes.text.includes('must-not-leak-worker-handle'), false);

    // Authenticated GET /api/sessions/:id/stream returns redacted stream entries
    const streamRes = await rawHttpRequest({
      port: srv.port,
      path: '/api/sessions/sess-001/stream?afterEventSeq=0&limit=50',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        'X-Sidecar-Token': TEST_TOKEN,
      },
    });
    assert.equal(streamRes.status, 200);
    assert.equal(streamRes.json.entries.length, 2);
    assert.equal(streamRes.json.entries[0].brokerSessionHandle, undefined);
    assert.equal(streamRes.text.includes('sk_live_super_secret'), false);
    assert.equal(streamRes.text.includes('a0AfH6SMB_secret'), false);
    assert.equal(streamRes.text.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBK'), false);
    assert.equal(streamRes.text.includes('must-not-leak-stream-handle'), false);
    assert.ok(streamRes.text.includes('[REDACTED_PRIVATE_KEY]'));

    // Confirm ZERO new /api/actions/* mutation routes exist for Plan C features!
    const forbiddenPlanCActions = [
      '/api/actions/renew-sign-in',
      '/api/actions/push-ephemeral-branch',
      '/api/actions/swarm-dispatch',
      '/api/actions/swarm',
      '/api/actions/stream',
      '/api/actions/hosts-upgrade',
    ];
    for (const p of forbiddenPlanCActions) {
      const postRes = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        path: p,
        headers: {
          Host: `127.0.0.1:${srv.port}`,
          'X-Sidecar-Token': TEST_TOKEN,
          'Content-Type': 'application/json',
        },
        body: '{}',
      });
      assert.equal(postRes.status, 404, `Expected 404 on forbidden POST ${p}`);

      const getRes = await rawHttpRequest({
        port: srv.port,
        method: 'GET',
        path: p,
        headers: {
          Host: `127.0.0.1:${srv.port}`,
          'X-Sidecar-Token': TEST_TOKEN,
        },
      });
      assert.equal(getRes.status, 405, `Expected 405 on forbidden GET ${p}`);
    }
  });

  it('enforces X-Sidecar-Token, planHash confirmation, CSP font allowlist, and secret redaction on Auth, Setup, and Update routes', async () => {
    const validPlanHash = 'a'.repeat(64);
    const bridge = {
      ...createMockBridge(),
      async getAuthStatus() {
        return {
          signedIn: false,
          hostId: 'local-host-01',
          brokerUrl: 'https://broker.example.test',
          brokerSessionHandle: 'MUST-NEVER-LEAK-HANDLE',
          pendingHeadlessAuth: {
            sessionId: 'pkce-1',
            flowKind: 'desktop_pkce',
            authUrl: 'https://broker.example.test/auth',
            verificationUrl: 'https://broker.example.test/auth',
            expiresAt: new Date(Date.now() + 300_000).toISOString(),
            pollIntervalSec: 2,
          },
        };
      },
      async authAction(input) {
        return {
          ok: true,
          status: input.action === 'logout' ? 'signed_out' : 'pending',
          authStatus: {
            signedIn: false,
            hostId: 'local-host-01',
            brokerSessionHandle: 'MUST-NEVER-LEAK-ACTION-HANDLE',
          },
          authUrl: 'https://broker.example.test/auth',
          verificationUrl: 'https://broker.example.test/auth',
          sessionId: 'pkce-1',
        };
      },
      async getSetupStatus() {
        return {
          checkedAt: new Date().toISOString(),
          platform: 'win32',
          arch: 'x64',
          hostname: 'test-host',
          configDir: 'C:\\mock',
          hostId: 'local-host-01',
          isElevated: false,
          overallStatus: 'needs_config',
          cards: [],
          detectedEndpoints: { lanIps: ['192.168.1.10'], httpsPort: 8443, sshPort: 22 },
        };
      },
      async planSetup(input) {
        return {
          planId: 'plan-1',
          planHash: validPlanHash,
          createdAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 300_000).toISOString(),
          modes: input.modes.includes('all') ? ['core'] : input.modes,
          steps: [],
          pendingUserSteps: 1,
          pendingAdminSteps: 0,
          hasAdminSteps: false,
          warnings: [],
        };
      },
      async applySetup(input) {
        if (input.planHash !== validPlanHash) {
          throw new Error('Invalid or expired planHash.');
        }
        return {
          jobId: 'job-1',
          planId: 'plan-1',
          planHash: validPlanHash,
          modes: ['core'],
          status: 'completed',
          startedAt: new Date().toISOString(),
          completedAt: new Date().toISOString(),
          includeAdminElevation: Boolean(input.includeAdminElevation),
          steps: [],
          logs: [],
          requiresRestart: false,
        };
      },
      async getSetupJob(input) {
        if (input.jobId === 'job-secret-err') {
          throw new Error('Bridge crash with ghp_1234567890abcdefghij1234567890 and Bearer ya29.supersecret-token-12345');
        }
        if (input.jobId !== 'job-1') throw new Error('Setup job not found.');
        return {
          jobId: 'job-1',
          planId: 'plan-1',
          planHash: validPlanHash,
          modes: ['core'],
          status: 'completed',
          startedAt: new Date().toISOString(),
          includeAdminElevation: false,
          steps: [],
          logs: [],
          requiresRestart: false,
        };
      },
      async getUpdateStatus() {
        return {
          currentVersion: '2.0.1',
          latestVersion: '2.1.0',
          updateAvailable: true,
          state: 'update_available',
          repo: 'radux-technologies/AntiGravity-Remote',
          authSource: 'gh_cli',
          config: {
            repo: 'radux-technologies/AntiGravity-Remote',
            channel: 'stable',
            autoCheck: true,
            autoApply: true,
            checkIntervalHours: 12,
            updatePlugin: true,
            updateHostDaemon: true,
            updateCli: true,
            hasCustomToken: false,
          },
          rollbackAvailable: false,
          reloadRequired: false,
        };
      },
      async checkUpdates(input) {
        if (input?.force) {
          throw new Error('Outer crash with ghp_1234567890abcdefghij1234567890 and Bearer ya29.supersecret-token-12345');
        }
        return this.getUpdateStatus();
      },
      async applyUpdate() {
        return {
          ok: true,
          status: 'applied',
          fromVersion: '2.0.1',
          toVersion: '2.1.0',
          updatedComponents: ['plugin'],
          reloadRequired: true,
          mcpRefreshed: false,
          message: 'Updated to v2.1.0',
        };
      },
      async rollbackUpdate() {
        return {
          ok: true,
          restoredVersion: '2.0.1',
          previousVersion: '2.1.0',
          reloadRequired: true,
          mcpRefreshed: false,
          message: 'Rolled back to v2.0.1',
        };
      },
      async setUpdateConfig() {
        return this.getUpdateStatus();
      },
    };

    const srv = await createStandaloneSidecarServer({
      port: 0,
      uiToken: TEST_TOKEN,
      bridge,
      pollIntervalMs: 0,
    });
    handles.push(srv);

    // 1. Verify Sidecar CSP explicitly allows Google Fonts (style-src + font-src) while blocking arbitrary external scripts
    assert.ok(SIDECAR_CSP.includes('https://fonts.googleapis.com'));
    assert.ok(SIDECAR_CSP.includes('https://fonts.gstatic.com'));
    assert.ok(SIDECAR_CSP.includes("default-src 'self'"));

    // 2. Reject missing/invalid X-Sidecar-Token with 401 on ALL new routes
    const newRoutes = [
      ['GET', '/api/auth/status'],
      ['POST', '/api/auth/action'],
      ['GET', '/api/setup/status'],
      ['POST', '/api/setup/plan'],
      ['POST', '/api/setup/apply'],
      ['GET', '/api/setup/jobs/job-1'],
      ['GET', '/api/updates/status'],
      ['POST', '/api/updates/check'],
      ['POST', '/api/updates/apply'],
      ['POST', '/api/updates/rollback'],
      ['POST', '/api/updates/config'],
    ];
    for (const [m, p] of newRoutes) {
      const noTok = await rawHttpRequest({
        port: srv.port,
        method: m,
        path: p,
        headers: { Host: `127.0.0.1:${srv.port}`, 'Content-Type': 'application/json' },
        body: m === 'POST' ? '{}' : undefined,
      });
      assert.equal(noTok.status, 401, `Expected 401 without token on ${m} ${p}`);

      const badTok = await rawHttpRequest({
        port: srv.port,
        method: m,
        path: p,
        headers: {
          Host: `127.0.0.1:${srv.port}`,
          'X-Sidecar-Token': 'wrong-token-value',
          'Content-Type': 'application/json',
        },
        body: m === 'POST' ? '{}' : undefined,
      });
      assert.equal(badTok.status, 401, `Expected 401 with bad token on ${m} ${p}`);
    }

    const authHeaders = {
      Host: `127.0.0.1:${srv.port}`,
      'X-Sidecar-Token': TEST_TOKEN,
      'Content-Type': 'application/json',
    };

    // 3. Auth routes succeed with token & strip secrets while keeping desktop_pkce pending auth
    const authStatus = await rawHttpRequest({
      port: srv.port,
      path: '/api/auth/status',
      headers: { Host: `127.0.0.1:${srv.port}`, 'X-Sidecar-Token': TEST_TOKEN },
    });
    assert.equal(authStatus.status, 200);
    assert.equal(authStatus.json.pendingHeadlessAuth?.flowKind, 'desktop_pkce');
    assert.equal(authStatus.text.includes('MUST-NEVER-LEAK-HANDLE'), false);

    const authAct = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/auth/action',
      headers: authHeaders,
      body: JSON.stringify({ action: 'start_login', brokerUrl: 'https://broker.example.test' }),
    });
    assert.equal(authAct.status, 200);
    assert.equal(authAct.text.includes('MUST-NEVER-LEAK-ACTION-HANDLE'), false);

    // 4. Setup routes enforce planHash confirmation (400 on missing or wrong planHash)
    const missingPlan = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/setup/apply',
      headers: authHeaders,
      body: JSON.stringify({ includeAdminElevation: false }),
    });
    assert.equal(missingPlan.status, 400);

    const wrongPlan = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/setup/apply',
      headers: authHeaders,
      body: JSON.stringify({ planHash: 'b'.repeat(64) }),
    });
    assert.equal(wrongPlan.status, 400);

    const planRes = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/setup/plan',
      headers: authHeaders,
      body: JSON.stringify({ modes: ['core'] }),
    });
    assert.equal(planRes.status, 200);
    assert.equal(planRes.json.planHash, validPlanHash);

    const applyRes = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/setup/apply',
      headers: authHeaders,
      body: JSON.stringify({ planHash: validPlanHash, includeAdminElevation: false }),
    });
    assert.equal(applyRes.status, 200);
    assert.equal(applyRes.json.status, 'completed');

    const jobRes = await rawHttpRequest({
      port: srv.port,
      path: '/api/setup/jobs/job-1',
      headers: { Host: `127.0.0.1:${srv.port}`, 'X-Sidecar-Token': TEST_TOKEN },
    });
    assert.equal(jobRes.status, 200);
    assert.equal(jobRes.json.jobId, 'job-1');

    // 5. Update routes work cleanly with valid token
    const updStatus = await rawHttpRequest({
      port: srv.port,
      path: '/api/updates/status',
      headers: { Host: `127.0.0.1:${srv.port}`, 'X-Sidecar-Token': TEST_TOKEN },
    });
    assert.equal(updStatus.status, 200);
    assert.equal(updStatus.json.updateAvailable, true);

    const updApply = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/updates/apply',
      headers: authHeaders,
      body: JSON.stringify({ updatePlugin: true }),
    });
    assert.equal(updApply.status, 200);
    assert.equal(updApply.json.ok, true);

    const updRb = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/updates/rollback',
      headers: authHeaders,
      body: JSON.stringify({}),
    });
    assert.equal(updRb.status, 200);
    assert.equal(updRb.json.restoredVersion, '2.0.1');

    const updCfg = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/updates/config',
      headers: authHeaders,
      body: JSON.stringify({ autoApply: false, channel: 'stable' }),
    });
    assert.equal(updCfg.status, 200);

    // 6. Outer error handler must scrub secrets before sending JSON error response
    const errRes = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/updates/check',
      headers: authHeaders,
      body: JSON.stringify({ force: true }),
    });
    assert.equal(errRes.status, 500);
    assert.equal(errRes.text.includes('ghp_1234567890'), false, 'Outer error response must redact GitHub PAT');
    assert.equal(errRes.text.includes('ya29.supersecret-token-12345'), false, 'Outer error response must redact Bearer token');
  });

  it('rejects pluginDir traversal, rejects absolute artifact paths, and redacts deep nested secrets & quoted tokens in responses', async () => {
    const deepNested = {
      l1: { l2: { l3: { l4: { l5: { l6: { l7: { l8: {
        apiKey: 'AIzaSyD12345678901234567890123456789012345',
        githubToken: 'ghp_1234567890abcdef1234567890abcdef',
        note: 'curl -H "authorization": "Basic dXNlcjpzZWNyZXRwYXNz" https://user:pass@host.example/api',
      } } } } } } } },
    };
    const baseBridge = createMockBridge();
    const bridge = {
      ...baseBridge,
      async readAuditTail() {
        return {
          entries: [
            {
              seq: 1,
              timestamp: new Date().toISOString(),
              actor: 'human_sidecar',
              action: 'test.redact',
              details: deepNested,
            },
          ],
          totalRead: 1,
        };
      },
      async fetchArtifact() {
        return { content: 'ok', bytesRead: 2, totalBytes: 2, truncated: false };
      },
    };
    const srv = await createStandaloneSidecarServer({
      port: 0,
      uiToken: TEST_TOKEN,
      bridge,
      pollIntervalMs: 0,
    });
    handles.push(srv);
    const hdrs = {
      Host: `127.0.0.1:${srv.port}`,
      'X-Sidecar-Token': TEST_TOKEN,
      'Content-Type': 'application/json',
    };

    const badAg2Health = await rawHttpRequest({
      port: srv.port,
      path: '/api/ag2/health?pluginDir=../escape',
      headers: { Host: `127.0.0.1:${srv.port}`, 'X-Sidecar-Token': TEST_TOKEN },
    });
    assert.equal(badAg2Health.status, 400);

    const badAg2Refresh = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/ag2/refresh-mcp',
      headers: hdrs,
      body: JSON.stringify({ pluginDir: '../escape' }),
    });
    assert.equal(badAg2Refresh.status, 400);

    for (const absPath of ['/etc/passwd', 'C:\\Windows\\win.ini', '\\\\server\\share\\file']) {
      const badArt = await rawHttpRequest({
        port: srv.port,
        path: `/api/sessions/sess-1/artifacts?hostId=aaaaaaaaaaaaaaaa&relativePath=${encodeURIComponent(absPath)}`,
        headers: { Host: `127.0.0.1:${srv.port}`, 'X-Sidecar-Token': TEST_TOKEN },
      });
      assert.equal(badArt.status, 400, `Expected 400 for absolute relativePath: ${absPath}`);
    }

    const auditRes = await rawHttpRequest({
      port: srv.port,
      path: '/api/audit',
      headers: { Host: `127.0.0.1:${srv.port}`, 'X-Sidecar-Token': TEST_TOKEN },
    });
    assert.equal(auditRes.status, 200);
    assert.equal(auditRes.text.includes('AIzaSyD'), false);
    assert.equal(auditRes.text.includes('ghp_1234567890'), false);
    assert.equal(auditRes.text.includes('dXNlcjpzZWNyZXRwYXNz'), false);
    assert.equal(auditRes.text.includes('user:pass@'), false);
  });
});
