import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import {
  connectLocalIpcClient,
  generateEd25519KeyPair,
  signApprovalDecision,
} from '../../packages/protocol/dist/index.js';
import {
  createDefaultHostPolicy,
  HostDaemon,
  initHostDataDir,
} from '../../packages/host-daemon/dist/index.js';
import {
  LocalHubService,
  LocalHubStore,
  startHubIpcServer,
} from '../../packages/local-hub/dist/index.js';
import { createMcpSession } from '../../packages/mcp-server/dist/index.js';

const tempDirs = [];
function makeTempDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const d of tempDirs) {
    try {
      rmSync(d, { recursive: true, force: true });
    } catch {
      // ignore cleanup failures
    }
  }
});

describe('E2E HostDaemon Self-Update RPC & Rollback Snapshots', () => {
  it('serves host/getUpdateStatus, host/setUpdateConfig, and SHA-256 verified host/applyUpdate with rollback snapshot', async () => {
    const dataDir = makeTempDir('ag-daemon-selfupd-');
    const { identity, policy } = initHostDataDir(dataDir, { displayName: 'SVR2-Test' });

    const binDir = join(dataDir, 'bin');
    mkdirSync(binDir, { recursive: true });
    writeFileSync(join(binDir, 'antigravity-remote-host.mjs'), 'export const VERSION = "3.2.0";\n', 'utf8');
    writeFileSync(join(binDir, 'antigravity-remote-cli.mjs'), 'export const CLI_VERSION = "3.2.0";\n', 'utf8');

    const newHostJs = Buffer.from('export const VERSION = "4.0.0";\n', 'utf8');
    const newCliJs = Buffer.from('export const CLI_VERSION = "4.0.0";\n', 'utf8');
    const hostHash = createHash('sha256').update(newHostJs).digest('hex');
    const cliHash = createHash('sha256').update(newCliJs).digest('hex');
    const sumsText = `${hostHash}  antigravity-remote-host.mjs\n${cliHash}  antigravity-remote-cli.mjs\n`;

    let tamperHost = false;
    let restartTriggered = false;

    const mockFetch = async (url) => {
      const u = String(url);
      if (u.includes('/releases/tags/v4.0.0') || u.includes('/releases?')) {
        const rel = {
          tag_name: 'v4.0.0',
          name: 'v4.0.0',
          draft: false,
          prerelease: false,
          published_at: '2026-12-15T12:00:00Z',
          html_url: 'https://github.com/radux-technologies/AntiGravity-Remote/releases/tag/v4.0.0',
          assets: [
            {
              name: 'SHA256SUMS.txt',
              size: sumsText.length,
              browser_download_url: 'https://github.com/radux-technologies/AntiGravity-Remote/releases/download/v4.0.0/SHA256SUMS.txt',
            },
            {
              name: 'antigravity-remote-host.mjs',
              size: newHostJs.length,
              browser_download_url: 'https://github.com/radux-technologies/AntiGravity-Remote/releases/download/v4.0.0/antigravity-remote-host.mjs',
            },
            {
              name: 'antigravity-remote-cli.mjs',
              size: newCliJs.length,
              browser_download_url: 'https://github.com/radux-technologies/AntiGravity-Remote/releases/download/v4.0.0/antigravity-remote-cli.mjs',
            },
          ],
        };
        return new Response(JSON.stringify(u.includes('/tags/') ? rel : [rel]), {
          status: 200,
          headers: { etag: 'W/"rel-340-c1"', 'content-type': 'application/json' },
        });
      }
      if (u.endsWith('SHA256SUMS.txt')) {
        return new Response(sumsText, { status: 200 });
      }
      if (u.endsWith('antigravity-remote-host.mjs')) {
        return new Response(tamperHost ? Buffer.from('export const TAMPERED = true;\n') : newHostJs, { status: 200 });
      }
      if (u.endsWith('antigravity-remote-cli.mjs')) {
        return new Response(newCliJs, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    };

    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy: { ...policy, allowRemoteAdmin: true },
      daemonVersion: '3.2.0',
      enableLocalAttachIpc: false,
      enableAutoUpdate: false,
      updateFetchImpl: mockFetch,
      onRestartRequested: () => {
        restartTriggered = true;
      },
    });

    try {
      // Retired canary channel and legacy canaryHostId shims reject cleanly; stable channel applies cleanly
      await assert.rejects(() =>
        daemon.handleRpc('host/setUpdateConfig', {
          patch: { channel: 'canary' },
          actor: 'human_cli',
        }),
      );
      await assert.rejects(() =>
        daemon.handleRpc('host/setUpdateConfig', {
          patch: { canaryHostId: 'legacy-host' },
          actor: 'human_cli',
        }),
      );
      const updatedCfg = await daemon.handleRpc('host/setUpdateConfig', {
        patch: { channel: 'stable', autoCheck: true, autoApply: true, checkIntervalMinutes: 15 },
        actor: 'human_cli',
      });
      assert.equal(updatedCfg.config.channel, 'stable');
      assert.equal(updatedCfg.config.checkIntervalMinutes, 15);
      assert.equal('canaryHostId' in updatedCfg.config, false);
      assert.equal('checkIntervalHours' in updatedCfg.config, false);

      const card = daemon.getHostCard();
      assert.equal(card.updateChannel, 'stable');
      assert.equal(card.autoUpdateEnabled, true);

      // Tampered binary MUST fail closed and leave installed bundle intact
      tamperHost = true;
      const badRes = await daemon.handleRpc('host/applyUpdate', {
        version: '4.0.0',
        updatePlugin: false,
        actor: 'human_cli',
      });
      assert.equal(badRes.ok, false);
      assert.match(badRes.error ?? '', /SHA-256 verification FAILED/i);
      assert.match(readFileSync(join(binDir, 'antigravity-remote-host.mjs'), 'utf8'), /3\.2\.0/);

      // Verified binary succeeds, writes rollback snapshot, and schedules restart
      tamperHost = false;
      const goodRes = await daemon.handleRpc('host/applyUpdate', {
        version: '4.0.0',
        updatePlugin: false,
        actor: 'human_cli',
      });
      assert.equal(goodRes.ok, true);
      assert.equal(goodRes.status, 'scheduled_restart');
      assert.equal(goodRes.toVersion, '4.0.0');
      assert.ok(goodRes.updatedComponents.includes('host_daemon'));
      assert.ok(goodRes.updatedComponents.includes('cli'));
      assert.match(readFileSync(join(binDir, 'antigravity-remote-host.mjs'), 'utf8'), /4\.0\.0/);
      assert.ok(
        existsSync(join(dataDir, 'updates', 'rollback', '3.2.0', 'bin', 'antigravity-remote-host.mjs')),
        'Rollback snapshot for v3.2.0 must exist',
      );

      // Wait briefly for 300ms restart flush callback
      await new Promise((r) => setTimeout(r, 400));
      assert.equal(restartTriggered, true);
    } finally {
      await daemon.stop();
    }
  });
});

describe('E2E LocalHub Tiered IPC & Dynamic MCP manage_fleet Tool Surface', () => {
  it('keeps 10 tools in standard mode and dynamically exposes 11th manage_fleet tool across updates/admin/unrestricted', async () => {
    const configDir = makeTempDir('ag-hub-policy-');
    const store = new LocalHubStore(configDir);
    const service = new LocalHubService({
      store,
      enableAutoUpdateTimer: false,
      enableSwarmWatch: false,
    });
    const ipc = await startHubIpcServer({ service });
    const agentClient = await connectLocalIpcClient({
      endpointPath: ipc.descriptor.pipeOrSocket,
      bootToken: ipc.descriptor.agentBootToken,
      clientKind: 'mcp_agent',
    });

    try {
      // 1. Standard mode (default): strictly 10 agent tools, no manage_fleet, IPC blocks updates & admin
      const stdSession = createMcpSession({
        agentHubClient: agentClient,
        configDir,
      });
      await stdSession.handleMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
      const stdTools = await stdSession.handleMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
      const stdNames = stdTools.result.tools.map((t) => t.name);
      assert.equal(stdNames.length, 10);
      assert.equal(stdNames.includes('manage_fleet'), false);

      await assert.rejects(
        () => agentClient.request('hub/getUpdateStatus', {}),
        /Forbidden.*standard.*updates/i,
      );

      // 2. Updates tier: 11 tools with manage_fleet; update_status allowed, get_hub_config denied
      store.updateHubConfig({ agentControlPolicy: 'updates' });
      const updTools = await stdSession.handleMessage({ jsonrpc: '2.0', id: 3, method: 'tools/list', params: {} });
      const updNames = updTools.result.tools.map((t) => t.name);
      assert.equal(updNames.length, 11);
      assert.equal(updNames.includes('manage_fleet'), true);

      const updCall = await stdSession.handleMessage({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'manage_fleet', arguments: { action: 'update_status' } },
      });
      assert.equal(updCall.result.isError, undefined);
      assert.ok(updCall.result.structuredContent.currentVersion);

      const deniedAdminCall = await stdSession.handleMessage({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: { name: 'manage_fleet', arguments: { action: 'get_hub_config' } },
      });
      assert.equal(deniedAdminCall.result.isError, true);
      assert.match(deniedAdminCall.result.content[0].text, /requires agentControlPolicy="admin"/i);

      // 3. Admin tier: get_hub_config allowed, remove_host denied
      store.updateHubConfig({ agentControlPolicy: 'admin' });
      const adminCall = await stdSession.handleMessage({
        jsonrpc: '2.0',
        id: 6,
        method: 'tools/call',
        params: { name: 'manage_fleet', arguments: { action: 'get_hub_config' } },
      });
      assert.equal(adminCall.result.isError, undefined);
      assert.equal(adminCall.result.structuredContent.config.agentControlPolicy, 'admin');

      const deniedUnrestrictedCall = await stdSession.handleMessage({
        jsonrpc: '2.0',
        id: 7,
        method: 'tools/call',
        params: {
          name: 'manage_fleet',
          arguments: { action: 'remove_host', hostId: 'deadbeef12345678' },
        },
      });
      assert.equal(deniedUnrestrictedCall.result.isError, true);
      assert.match(
        deniedUnrestrictedCall.result.content[0].text,
        /requires agentControlPolicy="unrestricted"/i,
      );

      // 4. Unrestricted tier: remove_host executes cleanly via mcp_agent IPC
      store.updateHubConfig({ agentControlPolicy: 'unrestricted' });
      const unrestrictedCall = await stdSession.handleMessage({
        jsonrpc: '2.0',
        id: 8,
        method: 'tools/call',
        params: {
          name: 'manage_fleet',
          arguments: { action: 'remove_host', hostId: 'deadbeef12345678' },
        },
      });
      assert.equal(unrestrictedCall.result.isError, undefined);
      assert.equal(unrestrictedCall.result.structuredContent.hostId, 'deadbeef12345678');

      // 5. Verify HostPolicyEngine accepts mcp_agent approvals ONLY when agentControlPolicy === 'unrestricted'
      const kp = generateEd25519KeyPair();
      const daemonDir = makeTempDir('ag-apr-policy-');
      const daemon = new HostDaemon({
        dataDir: daemonDir,
        identity: { hostId: kp.hostId, displayName: 'AprHost', publicKeyPem: kp.publicKeyPem, privateKeyPem: kp.privateKeyPem },
        policy: { ...createDefaultHostPolicy(kp.hostId), agentControlPolicy: 'standard' },
        enableLocalAttachIpc: false,
        enableAutoUpdate: false,
      });
      const agentDecision = signApprovalDecision(
        {
          schemaVersion: 1,
          approvalId: 'apr-check',
          hostId: kp.hostId,
          sessionId: 'sess-check',
          decision: 'approve',
          actor: 'mcp_agent',
          signerHostId: kp.hostId,
          signerPublicKeyPem: kp.publicKeyPem,
          decidedAt: new Date().toISOString(),
        },
        kp.privateKeyPem,
      );
      assert.throws(() => daemon.policyEngine.verifyHumanApprovalDecision(agentDecision), /not a permitted approval actor/i);

      daemon.policyEngine.reloadPolicy({ ...createDefaultHostPolicy(kp.hostId), agentControlPolicy: 'unrestricted' });
      assert.doesNotThrow(() => daemon.policyEngine.verifyHumanApprovalDecision(agentDecision));
      await daemon.stop();
    } finally {
      agentClient.close();
      await ipc.close();
    }
  });
});
