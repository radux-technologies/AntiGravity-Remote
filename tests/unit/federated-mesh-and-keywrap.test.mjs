import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  buildHandoffConversationPrompt,
  createAg2Conversation,
  DesktopBookmarkSyncer,
  generateEd25519KeyPair,
  generateStaticX25519KeyPair,
  generateSwarmBoardKey,
  listAg2Conversations,
  normalizeAg2LoopbackAddress,
  unwrapSwarmBoardKey,
  validateX25519PrivateKeyPem,
  validateX25519PublicKeyPem,
  wrapSwarmBoardKeyForRecipient,
} from '../../packages/protocol/dist/index.js';
import { AgyAcpDriver } from '../../packages/drivers/dist/index.js';
import {
  classifyAndValidatePolicyPatch,
  createDefaultHostPolicy,
  HostDaemon,
  initHostDataDir,
  isSameOwnerPeer,
  isSameOwnerPrincipal,
  SessionHistoryStore,
} from '../../packages/host-daemon/dist/index.js';

const tempDirs = [];
const cleanups = [];

function makeTmpDir(prefix = 'ag-v32-unit-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    try {
      await fn();
    } catch {
      // ignore teardown errors
    }
  }
  for (const d of tempDirs) {
    rmSync(d, { recursive: true, force: true });
  }
});

describe('v3.2.0 X25519 Key Wrapping, SessionHistoryStore, Same-Owner Policy & AG2 Bookmarks', () => {
  it('generates valid X25519 keys, round-trips swarm key wrapping, and rejects wrong recipients or tampering', () => {
    const edKp = generateEd25519KeyPair();
    const xRecipient = generateStaticX25519KeyPair();
    const xWrongRecipient = generateStaticX25519KeyPair();

    assert.equal(validateX25519PublicKeyPem(xRecipient.publicKeyPem), true);
    assert.equal(validateX25519PrivateKeyPem(xRecipient.privateKeyPem), true);
    // Reject non-X25519 Ed25519 PEMs
    assert.equal(validateX25519PublicKeyPem(edKp.publicKeyPem), false);
    assert.equal(validateX25519PrivateKeyPem(edKp.privateKeyPem), false);

    const swarmId = 'swarm-x25519-test-1';
    const boardKeyB64u = generateSwarmBoardKey();
    const wrapped = wrapSwarmBoardKeyForRecipient({
      boardKeyB64u,
      swarmId,
      recipientHostId: 'host-recipient-1',
      recipientX25519PublicKeyPem: xRecipient.publicKeyPem,
    });

    assert.equal(wrapped.version, 1);
    assert.equal(wrapped.recipientHostId, 'host-recipient-1');

    const unwrapped = unwrapSwarmBoardKey({
      wrapped,
      swarmId,
      recipientHostId: 'host-recipient-1',
      recipientX25519PrivateKeyPem: xRecipient.privateKeyPem,
    });
    assert.equal(unwrapped, boardKeyB64u);

    // Wrong private key
    assert.throws(() =>
      unwrapSwarmBoardKey({
        wrapped,
        swarmId,
        recipientHostId: 'host-recipient-1',
        recipientX25519PrivateKeyPem: xWrongRecipient.privateKeyPem,
      }),
    );

    // Mismatched recipientHostId (both pre-check and AAD binding)
    assert.throws(() =>
      unwrapSwarmBoardKey({
        wrapped,
        swarmId,
        recipientHostId: 'host-other',
        recipientX25519PrivateKeyPem: xRecipient.privateKeyPem,
      }),
    );

    // Mismatched swarmId fails AAD verification
    assert.throws(() =>
      unwrapSwarmBoardKey({
        wrapped,
        swarmId: 'swarm-other',
        recipientHostId: 'host-recipient-1',
        recipientX25519PrivateKeyPem: xRecipient.privateKeyPem,
      }),
    );

    // Tampered ciphertext fails AES-GCM auth tag verification
    const rawCipher = Buffer.from(wrapped.ciphertextB64u, 'base64url');
    rawCipher[0] ^= 0xff;
    assert.throws(() =>
      unwrapSwarmBoardKey({
        wrapped: { ...wrapped, ciphertextB64u: rawCipher.toString('base64url') },
        swarmId,
        recipientHostId: 'host-recipient-1',
        recipientX25519PrivateKeyPem: xRecipient.privateKeyPem,
      }),
    );
  });

  it('persists SessionHistoryStore JSONL across reloads, enforces 500 FIFO cap, and compacts >16 KiB lines', () => {
    const dir = makeTmpDir('ag-history-unit-');
    const historyPath = join(dir, 'sessions-history.jsonl');
    const store = new SessionHistoryStore(historyPath);

    const makeSession = (idx, text) => ({
      sessionId: `sess-${String(idx).padStart(4, '0')}`,
      driverKind: 'agy-acp',
      driverSessionId: `acp-${idx}`,
      hostId: 'host-local',
      workspaceId: 'ws-main',
      isolationMode: 'folder',
      effectiveMode: 'sandbox_auto',
      notInherited: [],
      lifecycle: 'completed',
      origin: { hostId: 'peer-1', depth: 1, onComplete: 'notify_origin' },
      delegationChain: [],
      lastEventSeq: idx,
      queuedCount: 0,
      inputNeeded: [],
      latestSnapshot: {
        turnId: `turn-${idx}`,
        status: 'completed',
        text,
        truncated: false,
        modifiedFiles: Array.from({ length: 120 }, (_, i) => `src/file-${i}.ts`),
        updatedAt: `2026-12-15T12:00:${String(idx % 60).padStart(2, '0')}.000Z`,
      },
      createdAt: '2026-12-15T11:00:00.000Z',
      updatedAt: `2026-12-15T12:${String(Math.floor(idx / 60)).padStart(2, '0')}:${String(idx % 60).padStart(2, '0')}.000Z`,
    });

    // Oversized line triggers bounded compaction <= 16 KiB
    store.record('peer-1', makeSession(0, 'A'.repeat(32_000)));
    assert.ok(existsSync(historyPath));
    const lines0 = readFileSync(historyPath, 'utf8').trim().split(/\r?\n/);
    assert.equal(lines0.length, 1);
    assert.ok(
      Buffer.byteLength(lines0[0], 'utf8') <= 16_384,
      `Expected line <= 16384 bytes, got ${Buffer.byteLength(lines0[0], 'utf8')}`,
    );

    // Reload across fresh instance preserves records & applies 500-entry FIFO cap
    for (let i = 1; i <= 504; i += 1) {
      store.record('peer-1', makeSession(i, `summary-${i}`));
    }
    const reloaded = new SessionHistoryStore(historyPath);
    const all = reloaded.list();
    assert.equal(all.length, 500);
    assert.equal(reloaded.get('sess-0000'), undefined);
    assert.equal(reloaded.get('sess-0004'), undefined);
    assert.ok(reloaded.get('sess-0005'));
    assert.ok(reloaded.get('sess-0504'));
  });

  it('enforces isSameOwnerPeer isolation for un-attested peers and Tier-2 classification for sessionSharingPolicy upgrades', () => {
    assert.equal(
      isSameOwnerPrincipal(
        { iss: 'accounts.google.com', sub: 'sub-1' },
        { iss: 'https://accounts.google.com', sub: 'sub-1' },
      ),
      true,
    );
    assert.equal(
      isSameOwnerPrincipal(
        { iss: 'https://accounts.google.com', sub: 'sub-1' },
        { iss: 'https://accounts.google.com', sub: 'sub-2' },
      ),
      false,
    );

    const basePolicy = createDefaultHostPolicy('host-policy-1');
    const policy = {
      ...basePolicy,
      allowRemoteAdmin: true,
      allowRemoteSecurityEscalation: false,
      enrollment: {
        ...basePolicy.enrollment,
        enabled: true,
        allowedIdentities: [],
        autoEnrollMaxMode: 'sandbox_auto',
        trustedBrokers: [],
        allowOverlayWhois: false,
        turboRequiresStepUp: true,
        ownerIdentity: { iss: 'https://accounts.google.com', sub: 'owner-sub-1' },
      },
    };

    // Un-attested manually paired peer MUST return false
    assert.equal(
      isSameOwnerPeer(
        {
          peerHostId: 'guest-1',
          label: 'Guest',
          publicKeyPem: generateEd25519KeyPair().publicKeyPem,
          maxAllowedMode: 'bridged',
          allowedWorkspaces: ['*'],
        },
        policy,
      ),
      false,
    );

    // Revoked peer MUST return false even if sameOwner=true
    assert.equal(
      isSameOwnerPeer(
        {
          peerHostId: 'revoked-1',
          label: 'Revoked',
          publicKeyPem: generateEd25519KeyPair().publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['*'],
          sameOwner: true,
          revoked: true,
        },
        policy,
      ),
      false,
    );

    // Verified same-owner via identityIss/identitySub returns true
    assert.equal(
      isSameOwnerPeer(
        {
          peerHostId: 'same-1',
          label: 'Same Owner',
          publicKeyPem: generateEd25519KeyPair().publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['*'],
          identityIss: 'accounts.google.com',
          identitySub: 'owner-sub-1',
        },
        policy,
      ),
      true,
    );

    // Remote downgrade owner_full -> peer_isolated allowed as Tier 1 under allowRemoteAdmin=true
    const downRes = classifyAndValidatePolicyPatch(
      { ...policy, sessionSharingPolicy: 'owner_full' },
      { sessionSharingPolicy: 'peer_isolated' },
      true,
    );
    assert.equal(downRes.tier, 'tier1');
    assert.equal(downRes.policy.sessionSharingPolicy, 'peer_isolated');

    // Remote upgrade peer_isolated -> owner_observe is Tier 2 -> blocked without allowRemoteSecurityEscalation
    assert.throws(
      () =>
        classifyAndValidatePolicyPatch(
          { ...policy, sessionSharingPolicy: 'peer_isolated' },
          { sessionSharingPolicy: 'owner_observe' },
          true,
        ),
      /LOCAL_ONLY_ESCALATION/,
    );
  });

  it('validates loopback LS addresses, sends Connect headers for AG2 ConversationService, and deduplicates bookmarks', async () => {
    assert.equal(normalizeAg2LoopbackAddress('http://127.0.0.1:4100'), '127.0.0.1:4100');
    assert.equal(normalizeAg2LoopbackAddress('localhost:9000'), 'localhost:9000');
    assert.equal(normalizeAg2LoopbackAddress('[::1]:8443'), '[::1]:8443');
    assert.throws(() => normalizeAg2LoopbackAddress('https://127.0.0.1:4100'));
    assert.throws(() => normalizeAg2LoopbackAddress('example.com:4100'));
    assert.throws(() => normalizeAg2LoopbackAddress('127.0.0.1:4100/path'));

    const calls = [];
    const mockFetch = async (url, init) => {
      const headers = new Headers(init?.headers ?? {});
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      calls.push({ url: String(url), headers, body });
      if (String(url).endsWith('/ListConversations')) {
        return new Response(
          JSON.stringify({
            conversations: [
              { id: 'conv-existing', annotations: { title: 'Existing Swarm', tags: ['swarm-1'] } },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (String(url).endsWith('/CreateConversation')) {
        return new Response(
          JSON.stringify({ conversation: { id: 'conv-created-99' } }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('Not Found', { status: 404 });
    };

    const listed = await listAg2Conversations({
      lsAddress: '127.0.0.1:4100',
      csrfToken: 'csrf-secret-123',
      tags: ['antigravity-remote'],
      fetchImpl: mockFetch,
    });
    assert.equal(listed.available, true);
    assert.equal(listed.conversations[0].id, 'conv-existing');
    assert.equal(calls[0].headers.get('Connect-Protocol-Version'), '1');
    assert.equal(calls[0].headers.get('x-antigravity-csrf-token'), 'csrf-secret-123');

    const created = await createAg2Conversation({
      lsAddress: '127.0.0.1:4100',
      csrfToken: 'csrf-secret-123',
      title: 'Handoff Test',
      tags: ['handoff'],
      promptText: buildHandoffConversationPrompt({
        title: 'Handoff Test',
        summaryText: 'Done checking drivers',
        hostId: 'h-1',
        sessionId: 's-1',
      }),
      fetchImpl: mockFetch,
    });
    assert.equal(created.ok, true);
    assert.equal(created.conversationId, 'conv-created-99');
    assert.equal('model' in calls[1].body, false, 'Must NEVER hardcode a model slug');

    // DesktopBookmarkSyncer idempotency across off / swarms / all
    const savedBookmarks = {};
    let mode = 'off';
    const syncCalls = [];
    const syncFetch = async (url, init) => {
      syncCalls.push({ url: String(url), body: JSON.parse(String(init.body)) });
      if (String(url).endsWith('/ListConversations')) {
        return new Response(JSON.stringify({ conversations: [] }), { status: 200 });
      }
      return new Response(
        JSON.stringify({ conversation: { id: `bm-${syncCalls.length}` } }),
        { status: 200 },
      );
    };

    const syncer = new DesktopBookmarkSyncer({
      getMode: () => mode,
      loadBookmarks: () => savedBookmarks,
      saveBookmark: (k, rec) => {
        savedBookmarks[k] = rec;
      },
      getLsEnv: () => ({ lsAddress: '127.0.0.1:4100', csrfToken: 'csrf-secret-123' }),
      fetchImpl: syncFetch,
    });

    const offRes = await syncer.syncForSwarm({ swarmId: 'sw-1', title: 'Swarm 1' });
    assert.equal(offRes.synced, false);
    assert.equal(syncCalls.length, 0);

    mode = 'swarms';
    const firstSwarm = await syncer.syncForSwarm({ swarmId: 'sw-1', title: 'Swarm 1' });
    assert.equal(firstSwarm.synced, true);
    assert.ok(firstSwarm.conversationId);
    const secondSwarm = await syncer.syncForSwarm({ swarmId: 'sw-1', title: 'Swarm 1' });
    assert.equal(secondSwarm.alreadyExists, true);
    assert.equal(secondSwarm.conversationId, firstSwarm.conversationId);

    // Session skipped under 'swarms' mode, synced cleanly under 'all'
    const sessSkip = await syncer.syncForSession({ hostId: 'h1', sessionId: 's1' });
    assert.equal(sessSkip.synced, false);
    mode = 'all';
    const sessSync = await syncer.syncForSession({
      hostId: 'h1',
      sessionId: 's1',
      workspaceId: 'ws1',
    });
    assert.equal(sessSync.synced, true);
  });

  it('retries timed-out AgyAcpDriver healthCheck and recovers HostDaemon driver status on background retry', async () => {
    let attempts = 0;
    const drv = new AgyAcpDriver({
      healthCheckTimeoutMs: 500,
      execFileImpl: async () => {
        attempts += 1;
        if (attempts === 1) {
          const timeoutErr = Object.assign(new Error('Command failed: timed out'), {
            killed: true,
            signal: 'SIGTERM',
          });
          throw timeoutErr;
        }
        return { stdout: 'agy 1.5.30\n', stderr: '' };
      },
    });
    const probe = await drv.healthCheck();
    assert.equal(attempts, 2);
    assert.equal(probe.ok, true);
    assert.equal(probe.version, 'agy 1.5.30');

    // HostDaemon background driver recovery schedules retry and emits host.status with recoveredDriver
    const dir = makeTmpDir('ag-recovery-unit-');
    const { identity, policy } = initHostDataDir(dir, { displayName: 'RECOVER-HOST' });
    let hcCalls = 0;
    const flakyDriver = {
      kind: 'agy-acp',
      async healthCheck() {
        hcCalls += 1;
        return hcCalls === 1
          ? { ok: false, version: '0.0.0', capabilities: ['cancel'], details: 'startup timeout' }
          : { ok: true, version: '1.5.30', capabilities: ['cancel'] };
      },
      getDescriptor() {
        return {
          kind: 'agy-acp',
          version: '1.5.30',
          available: hcCalls >= 2,
          capabilities: ['cancel'],
        };
      },
      async start() {},
      async stop() {},
      async createSession() {
        throw new Error('unused');
      },
      async resumeSession() {
        throw new Error('unused');
      },
      async sendPrompt() {
        throw new Error('unused');
      },
      async cancelTurn() {},
      async disposeSession() {},
      async respondPermission() {},
      onEvent() {
        return () => {};
      },
      onPermissionRequest() {
        return () => {};
      },
    };

    const daemon = new HostDaemon({
      dataDir: dir,
      identity,
      policy,
      drivers: [flakyDriver],
      enableLocalAttachIpc: false,
      driverRecoveryDelaysMs: [25],
    });
    cleanups.push(() => daemon.stop());

    const recoveredPromise = new Promise((resolve) => {
      const unsub = daemon.onEvent((ev) => {
        if (ev.type === 'host.status' && ev.payload?.recoveredDriver === 'agy-acp') {
          unsub();
          resolve(ev);
        }
      });
    });

    await daemon.start();
    const recoveredEv = await recoveredPromise;
    assert.equal(recoveredEv.payload.recoveredDriver, 'agy-acp');
    assert.ok(hcCalls >= 2);
  });
});
