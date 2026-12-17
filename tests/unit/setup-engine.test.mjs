import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttpsServer, request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import {
  connectLocalIpcClient,
  generateEd25519KeyPair,
  generateFleetCaCert,
  generateSelfSignedTlsCert,
  inspectX509Cert,
  issueCaSignedTlsCert,
  signHostCard,
} from '../../packages/protocol/dist/index.js';
import { initHostDataDir } from '../../packages/host-daemon/dist/index.js';
import {
  LocalHubService,
  LocalHubStore,
  scrubSetupLogText,
  SetupEngine,
  startHubIpcServer,
} from '../../packages/local-hub/dist/index.js';
import { runCli } from '../../packages/cli/dist/index.js';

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
      // ignore
    }
  }
});

describe('Pure-Node ASN.1 DER X.509 Fleet CA & mTLS Cert Generation (zero openssl)', () => {
  it('generates a valid Fleet Root CA and CA-signed leaf cert that completes a real TLS 1.3 mTLS handshake', async () => {
    const ca = generateFleetCaCert({
      commonName: 'Test Fleet Root CA',
      validDays: 3650,
    });
    const caInfo = inspectX509Cert(ca.certPem);
    assert.equal(caInfo.isCa, true);
    assert.equal(caInfo.expired, false);
    assert.ok(caInfo.daysRemaining >= 3640);

    const serverCert = issueCaSignedTlsCert({
      caCertPem: ca.certPem,
      caKeyPem: ca.keyPem,
      commonName: 'localhost',
      dnsNames: ['worker.lan.local'],
      ipAddresses: ['127.0.0.1', '192.168.10.20', '::1'],
      validDays: 365,
      serverAuth: true,
      clientAuth: true,
    });
    const clientCert = issueCaSignedTlsCert({
      caCertPem: ca.certPem,
      caKeyPem: ca.keyPem,
      commonName: 'hub-client',
      serverAuth: false,
      clientAuth: true,
      validDays: 365,
    });

    const serverInfo = inspectX509Cert(serverCert.certPem, { caCertPem: ca.certPem });
    assert.equal(serverInfo.isCa, false);
    assert.equal(serverInfo.expired, false);
    assert.equal(serverInfo.issuedByCa, true);
    assert.ok(serverInfo.dnsNames.includes('localhost'));
    assert.ok(serverInfo.dnsNames.includes('worker.lan.local'));
    assert.ok(serverInfo.ipAddresses.includes('127.0.0.1'));
    assert.ok(serverInfo.ipAddresses.includes('192.168.10.20'));

    const caX509 = new X509Certificate(ca.certPem);
    const srvX509 = new X509Certificate(serverCert.certPem);
    assert.equal(srvX509.checkIssued(caX509), true);
    assert.equal(srvX509.verify(caX509.publicKey), true);

    // Live TLS 1.3 mTLS handshake verifying mutual auth works cleanly in Node.js!
    const srv = createHttpsServer(
      {
        cert: serverCert.certPem,
        key: serverCert.keyPem,
        ca: ca.certPem,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.3',
      },
      (req, res) => {
        const peer = req.socket.getPeerCertificate();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, cn: peer.subject?.CN ?? null }));
      },
    );

    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const port = srv.address().port;
    try {
      const resp = await new Promise((resolvePromise, rejectPromise) => {
        const req = httpsRequest(
          {
            hostname: '127.0.0.1',
            port,
            path: '/',
            ca: ca.certPem,
            cert: clientCert.certPem,
            key: clientCert.keyPem,
            rejectUnauthorized: true,
          },
          (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () =>
              resolvePromise({
                status: res.statusCode,
                body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
              }),
            );
          },
        );
        req.on('error', rejectPromise);
        req.end();
      });
      assert.equal(resp.status, 200);
      assert.equal(resp.body.ok, true);
      assert.equal(resp.body.cn, 'hub-client');
    } finally {
      await new Promise((r) => srv.close(r));
    }

    // Self-signed helper also works cleanly
    const selfSigned = generateSelfSignedTlsCert({
      commonName: 'self.local',
      ipAddresses: ['10.0.0.5'],
    });
    const selfInfo = inspectX509Cert(selfSigned.certPem);
    assert.equal(selfInfo.isCa, false);
    assert.ok(selfInfo.ipAddresses.includes('10.0.0.5'));
  });
});

describe('Identity Unification & Desktop PKCE Pending Auth Fix', () => {
  it('reuses existing host-identity.json + keys/host.key when LocalHubStore initializes local-identity.json', () => {
    const dir = makeTempDir('ag-id-unify-');
    const hostInit = initHostDataDir(dir, { displayName: 'unified-host' });
    const store = new LocalHubStore(dir);
    assert.equal(existsSync(store.identityPath), false);

    const hubIdentity = store.loadOrCreateIdentity();
    assert.equal(hubIdentity.hostId, hostInit.identity.hostId);
    assert.equal(hubIdentity.publicKeyPem, hostInit.identity.publicKeyPem);
    assert.equal(hubIdentity.privateKeyPem, hostInit.identity.privateKeyPem);
    assert.equal(existsSync(store.identityPath), true);
  });

  it('persists desktop_pkce pending auth without userCode across getAuthStatus refreshes', async () => {
    const dir = makeTempDir('ag-pkce-persist-');
    const store = new LocalHubStore(dir);
    const mockFetch = async (url) => {
      const u = String(url);
      if (u.endsWith('/v1/auth/start')) {
        return new Response(
          JSON.stringify({
            sessionId: 'sess-pkce-001',
            flowKind: 'desktop_pkce',
            authUrl: 'https://broker.example.test/auth/google?state=abc',
            verificationUri: 'https://broker.example.test/auth/google?state=abc',
            expiresAt: new Date(Date.now() + 300_000).toISOString(),
            pollIntervalSec: 2,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (u.endsWith('/v1/auth/poll')) {
        return new Response(
          JSON.stringify({
            status: 'pending',
            expiresAt: new Date(Date.now() + 290_000).toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    };

    const hub = new LocalHubService({
      store,
      fetchImpl: mockFetch,
      enableAutoUpdateTimer: false,
    });
    try {
      const startRes = await hub.login({
        action: 'start_login',
        brokerUrl: 'https://broker.example.test',
        flowKind: 'desktop_pkce',
      });
      assert.equal(startRes.status, 'pending');
      assert.equal(startRes.userCode, undefined);
      assert.equal(startRes.authUrl, 'https://broker.example.test/auth/google?state=abc');
      assert.ok(startRes.authStatus.pendingHeadlessAuth, 'desktop_pkce pending auth must persist in authStatus!');
      assert.equal(startRes.authStatus.pendingHeadlessAuth.sessionId, 'sess-pkce-001');
      assert.equal(startRes.authStatus.pendingHeadlessAuth.flowKind, 'desktop_pkce');
      assert.equal(
        startRes.authStatus.pendingHeadlessAuth.authUrl,
        'https://broker.example.test/auth/google?state=abc',
      );

      // Refreshing getAuthStatus must still return pendingHeadlessAuth
      const refreshed = await hub.getAuthStatus({ refreshOverlay: false });
      assert.ok(refreshed.pendingHeadlessAuth);
      assert.equal(refreshed.pendingHeadlessAuth.sessionId, 'sess-pkce-001');
      assert.equal(refreshed.pendingHeadlessAuth.userCode, undefined);

      // Polling while pending keeps authUrl intact
      const pollRes = await hub.login({ action: 'poll_login', sessionId: 'sess-pkce-001' });
      assert.equal(pollRes.status, 'pending');
      assert.equal(pollRes.authUrl, 'https://broker.example.test/auth/google?state=abc');
    } finally {
      await hub.stop();
    }
  });
});

describe('SetupEngine Preflight, Dry-Run PlanHash Enforcement, Execution & Hybrid Elevation', () => {
  it('runs preflight across 4 modes, enforces planHash TTL fail-closed, executes user steps, and handles hybrid elevation', async () => {
    const dir = makeTempDir('ag-setup-engine-');
    const fakeHome = makeTempDir('ag-setup-home-');
    const store = new LocalHubStore(dir);
    const identity = store.loadOrCreateIdentity();

    let clockMs = Date.parse('2026-12-13T00:00:00Z');
    const emittedEvents = [];
    const execCalls = [];

    const engine = new SetupEngine({
      store,
      identity,
      platform: 'win32',
      arch: 'x64',
      hostName: 'workstation-01',
      homeDir: fakeHome,
      nodeVersion: 'v26.1.0',
      nowMs: () => clockMs,
      lanIpsImpl: () => ['192.168.1.50'],
      detectElevationImpl: async () => false,
      probePortImpl: async () => false,
      probeOverlayImpl: async () => ({
        available: false,
        reason: 'backend_not_running',
        probeDurationMs: 12,
        peers: [],
      }),
      fetchImpl: async (url) => {
        const u = String(url);
        if (u.endsWith('/health') || u.endsWith('/.well-known/ag-broker-jwks.json')) {
          return new Response(JSON.stringify({ ok: true, keys: [] }), { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
      execFileImpl: async (file, args) => {
        execCalls.push({ file, args: [...args] });
        if (file === 'git') return { ok: true, exitCode: 0, stdout: 'git version 2.48.0', stderr: '' };
        if (file === 'agy') return { ok: true, exitCode: 0, stdout: 'agy 2.0.1', stderr: '' };
        if (file === 'tailscale') return { ok: false, exitCode: 1, stdout: '', stderr: 'not found', notFound: true };
        if (file === 'pwsh' && args.some((a) => a.includes('Get-NetFirewallRule'))) {
          return { ok: true, exitCode: 0, stdout: '', stderr: '' };
        }
        if (file === 'pwsh' && args.some((a) => a.includes('-Verb RunAs'))) {
          return { ok: true, exitCode: 0, stdout: '', stderr: '' };
        }
        return { ok: true, exitCode: 0, stdout: '', stderr: '' };
      },
      emitEvent: (type, payload) => emittedEvents.push({ type, payload }),
    });

    // 1. Read-only preflight across all 4 modes ('ssh' removed in v5.0.0)
    const status = await engine.getSetupStatus();
    assert.equal(status.cards.length, 4);
    assert.deepEqual(
      status.cards.map((c) => c.mode),
      ['core', 'relay', 'lan_mtls', 'overlay'],
    );
    assert.equal(status.cards.some((c) => c.mode === 'ssh'), false);
    assert.deepEqual(status.detectedEndpoints.lanIps, ['192.168.1.50']);

    // 2. Plan core + relay + lan_mtls
    const plan = await engine.planSetup({
      modes: ['core', 'relay', 'lan_mtls'],
      options: {
        brokerUrl: 'https://broker.radux.test',
        httpsPort: 8443,
        tlsMode: 'mtls',
      },
    });
    assert.match(plan.planHash, /^[a-f0-9]{64}$/);
    assert.ok(plan.pendingUserSteps >= 4);
    assert.equal(plan.hasAdminSteps, true);
    assert.equal(plan.adminScriptShell, 'pwsh');
    assert.ok(plan.adminScript.includes('New-NetFirewallRule'));
    assert.ok(plan.adminScript.includes('8443'));

    // 3. Fail-closed on missing or mismatched planHash
    await assert.rejects(() => engine.applySetup({ planHash: '' }), /Missing planHash/i);
    await assert.rejects(() => engine.applySetup({ planHash: '0'.repeat(64) }), /Invalid or expired planHash/i);

    // 4. Apply WITHOUT OS elevation -> user steps succeed, admin firewall step marked needs_elevation
    const job1 = await engine.applySetup({
      planHash: plan.planHash,
      includeAdminElevation: false,
    });
    assert.equal(job1.status, 'partial_needs_elevation');
    assert.ok(job1.adminScript?.includes('8443'));
    assert.equal(existsSync(join(dir, 'host-identity.json')), true);
    assert.equal(existsSync(join(dir, 'host-policy.json')), true);
    const starterPolicy = JSON.parse(readFileSync(join(dir, 'host-policy.json'), 'utf8'));
    assert.deepEqual(starterPolicy.hardDenyPathGlobs, ['**/.env']);
    assert.equal(
      starterPolicy.hardDenyPathGlobs.some((g) => /\.ssh|id_rsa|id_ed25519/.test(g)),
      false,
    );
    assert.equal(existsSync(join(dir, 'daemon-config.json')), true);
    assert.equal(existsSync(join(dir, 'certs', 'ca.crt')), true);
    assert.equal(existsSync(join(dir, 'certs', 'ca.key')), true);
    assert.equal(existsSync(join(dir, 'certs', 'host.crt')), true);
    assert.equal(existsSync(join(dir, 'certs', 'host.key')), true);

    // Verify canonical HostDaemon TLS fields written to daemon-config.json (tlsCert/tlsKey/tlsCa/overlayTlsMode)
    const daemonCfg = JSON.parse(readFileSync(join(dir, 'daemon-config.json'), 'utf8'));
    assert.equal(daemonCfg.httpsPort, 8443);
    assert.equal(daemonCfg.overlayTlsMode, 'mtls');
    assert.equal(daemonCfg.tlsCert, join(dir, 'certs', 'host.crt'));
    assert.equal(daemonCfg.tlsKey, join(dir, 'certs', 'host.key'));
    assert.equal(daemonCfg.tlsCa, join(dir, 'certs', 'ca.crt'));
    assert.equal(daemonCfg.tlsCertPath, undefined);
    assert.equal(daemonCfg.tlsKeyPath, undefined);
    assert.equal(daemonCfg.tlsCaPath, undefined);
    assert.equal(daemonCfg.httpsTlsMode, undefined);

    // Verify generated certs are valid CA-signed mTLS certs with LAN IP SAN!
    const certInfo = inspectX509Cert(readFileSync(join(dir, 'certs', 'host.crt'), 'utf8'), {
      caCertPem: readFileSync(join(dir, 'certs', 'ca.crt'), 'utf8'),
      nowMs: clockMs,
    });
    assert.equal(certInfo.issuedByCa, true);
    assert.ok(certInfo.ipAddresses.includes('192.168.1.50'));

    // Verify broker config persisted cleanly
    const hubCfg = store.loadHubConfig();
    assert.equal(hubCfg.defaultBrokerUrl, 'https://broker.radux.test');

    // Verify getSetupJob returns stored job & events emitted
    assert.equal(engine.getSetupJob(job1.jobId).status, 'partial_needs_elevation');
    assert.ok(emittedEvents.some((e) => e.type === 'setup.step_started'));
    assert.ok(emittedEvents.some((e) => e.type === 'setup.step_completed'));
    assert.ok(emittedEvents.some((e) => e.type === 'setup.completed'));

    // 5. Re-plan & test expired planHash fail-closed (>5m)
    const plan2 = await engine.planSetup({ modes: ['lan_mtls'], options: { httpsPort: 8443 } });
    clockMs += 6 * 60_000;
    await assert.rejects(() => engine.applySetup({ planHash: plan2.planHash }), /expired planHash/i);

    // 6. Fresh plan WITH includeAdminElevation=true -> launches native OS RunAs consent & completes!
    const plan3 = await engine.planSetup({ modes: ['lan_mtls'], options: { httpsPort: 8443 } });
    const job3 = await engine.applySetup({
      planHash: plan3.planHash,
      includeAdminElevation: true,
    });
    assert.equal(job3.status, 'completed');
    assert.ok(execCalls.some((c) => c.file === 'pwsh' && c.args.some((a) => a.includes('-Verb RunAs'))));
  });

  it('scrubs private keys, GitHub PATs, Tailscale keys, and Bearer tokens from setup logs', () => {
    const raw = [
      '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----',
      'token=ghp_1234567890abcdefghij1234567890',
      'auth=Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig',
      'key=tskey-auth-k1234567890ABCDEF',
      'brokerSessionHandle: "super-secret-handle-value"',
    ].join('\n');
    const scrubbed = scrubSetupLogText(raw);
    assert.equal(scrubbed.includes('MIIEvQIBADANBgkqhkiG9w0'), false);
    assert.equal(scrubbed.includes('ghp_1234567890'), false);
    assert.equal(scrubbed.includes('eyJhbGciOiJIUzI1NiJ9'), false);
    assert.equal(scrubbed.includes('tskey-auth-k1234567890'), false);
    assert.equal(scrubbed.includes('super-secret-handle-value'), false);
  });

  it('enforces Local Hub IPC privilege matrix: blocks mcp_agent on allowlist gaps including Stage 4.5 admin/config/subscribe routes while aligning sidecar_ui with hardened human UI parity', async () => {
    const dir = makeTempDir('ag-ipc-perms-');
    const store = new LocalHubStore(dir);
    const service = new LocalHubService({ store, enableAutoUpdateTimer: false });
    const running = await startHubIpcServer({ service });
    let agentClient;
    let sidecarClient;

    try {
      agentClient = await connectLocalIpcClient({
        endpointPath: running.descriptor.pipeOrSocket,
        bootToken: running.descriptor.agentBootToken ?? running.descriptor.bootToken,
        clientKind: 'mcp_agent',
      });
      sidecarClient = await connectLocalIpcClient({
        endpointPath: running.descriptor.pipeOrSocket,
        bootToken: running.descriptor.bootToken,
        clientKind: 'sidecar_ui',
      });

      // Verify agentBootToken cannot self-assert clientKind="human_cli"
      await assert.rejects(
        () =>
          connectLocalIpcClient({
            endpointPath: running.descriptor.pipeOrSocket,
            bootToken: running.descriptor.agentBootToken,
            clientKind: 'human_cli',
          }),
        /Unauthorized/i,
      );
      // mcp_agent MUST be strictly blocked from ALL setup, update, auth, config, admin, subscribe, and upgrade mutations
      for (const method of [
        'hub/getOverview',
        'hub/pollEvents',
        'hub/readAudit',
        'hub/getAuthStatus',
        'hub/discoverHosts',
        'hub/getTurboStepUpStatus',
        'hub/getSwarmWorkstreams',
        'hub/getSessionStream',
        'hub/watchSwarmBoard',
        'hub/getHealthAlerts',
        'hub/listHostDrivers',
        'hub/resolveApproval',
        'hub/pairHost',
        'hub/removeHost',
        'hub/manageLease',
        'hub/getSetupStatus',
        'hub/planSetup',
        'hub/applySetup',
        'hub/getSetupJob',
        'hub/getUpdateStatus',
        'hub/checkUpdates',
        'hub/applyUpdate',
        'hub/rollbackUpdate',
        'hub/setUpdateConfig',
        'hub/login',
        'hub/logout',
        'hub/enrollHost',
        'hub/pairDiscoveredHost',
        'hub/promotePeer',
        'hub/revokePeer',
        'hub/updateAllowedIdentities',
        'hub/setTransportOrder',
        'hub/subscribeEvents',
        'hub/unsubscribeEvents',
        'hub/getHubConfig',
        'hub/updateHubConfig',
        'hub/updateKnownHost',
        'hub/getHostConfig',
        'hub/updateHostPolicy',
        'hub/updateHostDaemonConfig',
        'hub/reloadOrRestartHost',
        'hub/getHostDiagnostics',
        'hub/getHostDaemonLogs',
        'hub/updateSessionControl',
        'hub/getSessionQueue',
        'hub/cancelQueuedTurn',
        'hub/getSessionHistory',
        'hub/runFleetUpgrade',
        'hub/getFleetUpgradeStatus',
      ]) {
        await assert.rejects(
          () => agentClient.request(method, {}),
          /Forbidden.*cannot be invoked by an LLM agent/i,
          `Expected mcp_agent to be blocked from ${method}`,
        );
      }

      // mcp_agent still retains hub/pushEphemeralBranch in its explicit agent allowlist (fails on missing host, not Forbidden)
      await assert.rejects(
        () => agentClient.request('hub/pushEphemeralBranch', { hostId: 'missing-host', sessionId: 'sess-1' }),
        /Unknown hostId/i,
      );

      // sidecar_ui aligns with hardened human UI parity across update, auth, config, subscriptions, and policy routes
      const updSnap = await sidecarClient.request('hub/getUpdateStatus', {});
      assert.equal(updSnap.currentVersion, service.hubVersion);
      const logoutRes = await sidecarClient.request('hub/logout', {});
      assert.equal(logoutRes.status, 'signed_out');

      const hubCfg = await sidecarClient.request('hub/getHubConfig', {});
      assert.ok(hubCfg.configPath.endsWith('hub-config.json'));
      const updatedCfg = await sidecarClient.request('hub/updateHubConfig', {
        patch: { failbackProbeIntervalMs: 12_000 },
      });
      assert.equal(updatedCfg.ok, true);
      assert.equal(updatedCfg.config.failbackProbeIntervalMs, 12_000);

      const subRes = await sidecarClient.request('hub/subscribeEvents', {});
      assert.equal(subRes.subscribed, true);
      const unsubRes = await sidecarClient.request('hub/unsubscribeEvents', {});
      assert.equal(unsubRes.unsubscribed, true);

      const idRes = await sidecarClient.request('hub/updateAllowedIdentities', {
        hostId: 'host-test',
        addAllowedIdentity: 'operator@example.com',
      });
      assert.equal(idRes.ok, true);

      const revokeRes = await sidecarClient.request('hub/revokePeer', { hostId: 'missing-host' });
      assert.equal(revokeRes.revoked, true);

      // Previously sidecar-blocked routes reject only with domain validation errors, NEVER IPC Forbidden
      for (const [method, params] of [
        ['hub/enrollHost', {}],
        ['hub/pairDiscoveredHost', { hostId: 'missing-host' }],
        ['hub/promotePeer', { action: 'challenge', hostId: 'missing-host' }],
        ['hub/setTransportOrder', { hostId: 'missing-host', transportOrder: 'default' }],
        ['hub/pushEphemeralBranch', { hostId: 'missing-host', sessionId: 'sess-1' }],
      ]) {
        await assert.rejects(
          () => sidecarClient.request(method, params),
          (err) => err instanceof Error && !/Forbidden/i.test(err.message),
          `Expected sidecar_ui NOT to be Forbidden by IPC gating on ${method}`,
        );
      }
    } finally {
      agentClient?.close();
      sidecarClient?.close();
      await running.close();
      await service.stop();
    }
  });

  it('blocks agent shells from CLI setup apply & update apply while permitting doctor and setup --dry-run', async () => {
    const dir = makeTempDir('ag-cli-setup-priv-');
    mkdirSync(dir, { recursive: true });

    const agentEnv = { ...process.env, ANTIGRAVITY_CONVERSATION_ID: 'conv-agent-123' };

    // Read-only `doctor --json` succeeds even in non-TTY agent shell
    const docRes = await runCli(['doctor', 'core', '--json', `--config-dir=${dir}`], {
      env: agentEnv,
      isTTY: false,
    });
    assert.equal(docRes.exitCode, 0, docRes.stderr);
    const docJson = JSON.parse(docRes.stdout);
    assert.equal(docJson.cards.length, 1);
    assert.equal(docJson.cards[0].mode, 'core');

    // Read-only `setup core --dry-run --json` succeeds
    const dryRes = await runCli(['setup', 'core', '--dry-run', '--json', `--config-dir=${dir}`], {
      env: agentEnv,
      isTTY: false,
    });
    assert.equal(dryRes.exitCode, 0, dryRes.stderr);
    const dryJson = JSON.parse(dryRes.stdout);
    assert.match(dryJson.planHash, /^[a-f0-9]{64}$/);

    // Privileged `setup core` (without --dry-run) MUST be rejected in agent shell
    const blockedSetup = await runCli(['setup', 'core', `--config-dir=${dir}`], {
      env: agentEnv,
      isTTY: false,
    });
    assert.equal(blockedSetup.exitCode, 1);
    assert.match(blockedSetup.stderr, /human|privilege|blocked|agent/i);

    // Privileged `update apply` MUST be rejected in agent shell
    const blockedUpdate = await runCli(['update', 'apply', `--config-dir=${dir}`], {
      env: agentEnv,
      isTTY: false,
    });
    assert.equal(blockedUpdate.exitCode, 1);
    assert.match(blockedUpdate.stderr, /human|privilege|blocked|agent/i);
  });

  it('enforces planHash TOCTOU lock, canonical TLS probing, Windows spaced UAC quoting, relay enrollment.enabled override, and admin error scrubbing', async () => {
    // Use a directory path WITH SPACES to verify Windows Start-Process -File quoting!
    const baseDir = makeTempDir('ag-setup-audit-');
    const dir = join(baseDir, 'Folder With Spaces');
    mkdirSync(dir, { recursive: true });
    const store = new LocalHubStore(dir);
    const identity = store.loadOrCreateIdentity();

    // Seed host-policy.json with enrollment.enabled === false to verify relay.configure_broker flips it to true
    writeFileSync(
      join(dir, 'host-policy.json'),
      JSON.stringify(
        {
          schemaVersion: 2,
          defaultMode: 'bridged',
          enrollment: {
            enabled: false,
            allowedIdentities: ['alice@example.com'],
            autoEnrollMaxMode: 'sandbox_auto',
            turboRequiresStepUp: false,
            trustedBrokers: [],
          },
        },
        null,
        2,
      ),
    );

    const execCalls = [];
    let failElevatedWithSecret = false;
    const engine = new SetupEngine({
      store,
      identity,
      platform: 'win32',
      arch: 'x64',
      hostname: 'audit-host',
      nodeVersion: '26.0.0',
      lanIpsImpl: () => ['192.168.50.10'],
      detectElevationImpl: async () => false,
      probePortImpl: async () => false,
      fetchImpl: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
      execFileImpl: async (file, args) => {
        execCalls.push({ file, args });
        if (file === 'pwsh' && args.some((a) => a.includes('-Verb RunAs'))) {
          if (failElevatedWithSecret) {
            return {
              ok: false,
              exitCode: 1,
              stdout: '',
              stderr: 'Fatal error with token ghp_1234567890abcdefghij1234567890 and Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig',
            };
          }
          return { ok: true, exitCode: 0, stdout: 'OK', stderr: '' };
        }
        return { ok: false, exitCode: 1, stdout: '', stderr: '' };
      },
    });

    // 1. Plan with safe options, then attempt TOCTOU option mutation on applySetup -> MUST fail closed
    const plan = await engine.planSetup({
      modes: ['relay', 'lan_mtls'],
      options: { brokerUrl: 'https://broker.audit.test', httpsPort: 8443, unrestrictedTurbo: false },
    });
    await assert.rejects(
      () =>
        engine.applySetup({
          planHash: plan.planHash,
          options: {
            brokerUrl: 'https://broker.audit.test',
            httpsPort: 8443,
            unrestrictedTurbo: true,
            confirmTurbo: true,
          },
        }),
      /options changed after plan preview/i,
    );

    // 1b. Planning unrestrictedTurbo without confirmTurbo MUST reject applySetup fail-closed
    const turboPlan = await engine.planSetup({
      modes: ['core'],
      options: { unrestrictedTurbo: true },
    });
    await assert.rejects(
      () =>
        engine.applySetup({
          planHash: turboPlan.planHash,
        }),
      /confirmTurbo=true/i,
    );

    // 2. Apply with matching planHash & includeAdminElevation=true -> verify spaced path quoting + scrubbed error!
    failElevatedWithSecret = true;
    const failedJob = await engine.applySetup({
      planHash: plan.planHash,
      includeAdminElevation: true,
    });
    assert.equal(failedJob.status, 'failed');
    const runAsCall = execCalls.find((c) => c.file === 'pwsh' && c.args.some((a) => a.includes('-Verb RunAs')));
    assert.ok(runAsCall, 'Expected Windows UAC Start-Process -Verb RunAs call');
    const cmdArg = runAsCall.args[runAsCall.args.length - 1];
    assert.ok(
      cmdArg.includes(`'"${join(dir, 'tmp', `setup-admin-${failedJob.jobId}.ps1`)}"'`),
      `Expected spaced scriptPath to be double-quoted inside single-quoted PowerShell literal, got: ${cmdArg}`,
    );
    const failedAdminStep = failedJob.steps.find((s) => s.scope === 'admin' && s.status === 'failed');
    assert.ok(failedAdminStep?.error, 'Expected failed admin step error');
    assert.equal(failedAdminStep.error.includes('ghp_1234567890'), false, 'Admin step error must scrub GitHub PAT');
    assert.equal(failedAdminStep.error.includes('eyJhbGciOiJIUzI1NiJ9'), false, 'Admin step error must scrub Bearer token');
    assert.equal((failedJob.error ?? '').includes('ghp_1234567890'), false, 'Top-level job error must scrub GitHub PAT');

    // 3. Verify relay.configure_broker flipped enrollment.enabled to true while preserving allowedIdentities
    const updatedPolicy = JSON.parse(readFileSync(join(dir, 'host-policy.json'), 'utf8'));
    assert.equal(updatedPolicy.enrollment.enabled, true);
    assert.equal(updatedPolicy.enrollment.turboRequiresStepUp, true);
    assert.deepEqual(updatedPolicy.enrollment.allowedIdentities, ['alice@example.com']);

    // 4. Verify #probeLanMtlsCard & re-plan recognize canonical tlsCert/tlsKey/tlsCa fields cleanly
    const postStatus = await engine.getSetupStatus({ modes: ['lan_mtls'] });
    const lanCard = postStatus.cards.find((c) => c.mode === 'lan_mtls');
    assert.equal(lanCard?.checks.find((c) => c.id === 'lan_mtls.ca_cert')?.status, 'pass');
    assert.equal(lanCard?.checks.find((c) => c.id === 'lan_mtls.host_cert')?.status, 'pass');
    const replan = await engine.planSetup({ modes: ['lan_mtls'], options: { httpsPort: 8443 } });
    assert.equal(
      replan.steps.find((s) => s.stepId === 'lan_mtls.configure_daemon_tls')?.alreadySatisfied,
      true,
    );
  });

  it('probes Windows Firewall with 8000ms timeout & two-stage DisplayName/PortFilter query', async () => {
    const dir = makeTempDir('ag-fw-probe-');
    const store = new LocalHubStore(dir);
    const identity = store.loadOrCreateIdentity();
    const calls = [];
    const engine = new SetupEngine({
      store,
      identity,
      platform: 'win32',
      arch: 'x64',
      hostname: 'fw-host',
      nodeVersion: '26.0.0',
      probePortImpl: async () => true,
      execFileImpl: async (file, args, execOpts) => {
        calls.push({ file, args: [...args], execOpts });
        if (file === 'pwsh' && args.some((a) => a.includes('Get-NetFirewallRule'))) {
          return { ok: true, exitCode: 0, stdout: 'AntiGravity-Remote-HTTPS-mTLS-In-TCP\n', stderr: '' };
        }
        return { ok: true, exitCode: 0, stdout: '', stderr: '' };
      },
    });
    const status = await engine.getSetupStatus({ modes: ['lan_mtls'] });
    const fwCheck = status.cards[0].checks.find((c) => c.id === 'lan_mtls.firewall');
    assert.equal(fwCheck?.status, 'pass');
    assert.match(fwCheck?.detail ?? '', /AntiGravity-Remote-HTTPS-mTLS-In-TCP/);
    const pwshCall = calls.find((c) => c.file === 'pwsh' && c.args.some((a) => a.includes('Get-NetFirewallPortFilter')));
    assert.ok(pwshCall, 'Expected two-stage Get-NetFirewallRule / Get-NetFirewallPortFilter probe');
    assert.equal(pwshCall.execOpts?.timeoutMs, 8000);
  });

  it('falls back to Windows PowerShell (powershell) when pwsh is not installed for elevation and firewall probes', async () => {
    const dir = makeTempDir('ag-ps5-fallback-');
    const store = new LocalHubStore(dir);
    const identity = store.loadOrCreateIdentity();
    const calls = [];
    const engine = new SetupEngine({
      store,
      identity,
      platform: 'win32',
      arch: 'x64',
      hostName: 'win-no-pwsh',
      lanIpsImpl: () => ['10.0.0.2'],
      probePortImpl: async () => true,
      execFileImpl: async (file, args) => {
        calls.push({ file, args: [...args] });
        if (file === 'pwsh') {
          return { ok: false, exitCode: 1, stdout: '', stderr: 'spawn pwsh ENOENT', notFound: true };
        }
        if (file === 'powershell' && args.some((a) => a.includes('WindowsBuiltInRole]::Administrator'))) {
          return { ok: true, exitCode: 0, stdout: 'True\r\n', stderr: '' };
        }
        if (file === 'powershell' && args.some((a) => a.includes('Get-NetFirewallRule'))) {
          return { ok: true, exitCode: 0, stdout: 'AntiGravity-Remote-HTTPS-mTLS-In-TCP\r\n', stderr: '' };
        }
        return { ok: true, exitCode: 0, stdout: '', stderr: '' };
      },
    });
    const status = await engine.getSetupStatus({ modes: ['lan_mtls'] });
    assert.equal(status.isElevated, true);
    const fwCheck = status.cards[0].checks.find((c) => c.id === 'lan_mtls.firewall');
    assert.equal(fwCheck?.status, 'pass');
    assert.match(fwCheck?.detail ?? '', /AntiGravity-Remote-HTTPS-mTLS-In-TCP/);
    assert.ok(calls.some((c) => c.file === 'powershell' && c.args.some((a) => a.includes('WindowsBuiltInRole]::Administrator'))));
    assert.ok(calls.some((c) => c.file === 'powershell' && c.args.some((a) => a.includes('Get-NetFirewallRule'))));
  });

  it('probes listHosts in parallel and falls back to cachedCard when a peer hangs past hostProbeTimeoutMs', async () => {
    const dir = makeTempDir('ag-listhosts-parallel-');
    const store = new LocalHubStore(dir);
    const fastKp = generateEd25519KeyPair();
    const slowKp = generateEd25519KeyPair();

    const makeCard = (kp, name) =>
      signHostCard(
        {
          schemaVersion: 1,
          hostId: kp.hostId,
          displayName: name,
          publicKeyPem: kp.publicKeyPem,
          daemonVersion: '3.1.0',
          resources: {
            platform: 'win32',
            arch: 'x64',
            cpuCount: 8,
            memoryBytes: 16 * 1024 ** 3,
            freeMemoryBytes: 8 * 1024 ** 3,
          },
          drivers: [],
          transports: [{ kind: 'https-mtls', endpoint: `https://${name}.test:8443` }],
          workspaces: [],
          maxAllowedMode: 'turbo',
          activeSessions: 0,
          pendingCreations: 0,
          issuedAt: new Date().toISOString(),
        },
        kp.privateKeyPem,
      );

    const fastCard = makeCard(fastKp, 'FAST-HOST');
    const slowCard = makeCard(slowKp, 'SLOW-HOST');

    store.saveKnownHosts([
      {
        hostId: slowKp.hostId,
        displayName: 'SLOW-HOST',
        publicKeyPem: slowKp.publicKeyPem,
        transport: { kind: 'https-mtls', endpoint: 'https://slow.test:8443' },
        pairedAt: new Date().toISOString(),
        cachedCard: slowCard,
      },
      {
        hostId: fastKp.hostId,
        displayName: 'FAST-HOST',
        publicKeyPem: fastKp.publicKeyPem,
        transport: { kind: 'https-mtls', endpoint: 'https://fast.test:8443' },
        pairedAt: new Date().toISOString(),
        cachedCard: fastCard,
      },
    ]);

    const service = new LocalHubService({
      store,
      enableAutoUpdateTimer: false,
      hostProbeTimeoutMs: 60,
      transportFactory: (cfg) => ({
        kind: cfg.kind,
        async connect() {
          if (cfg.endpoint.includes('slow.test')) {
            return await new Promise(() => {});
          }
          return fastCard;
        },
        async disconnect() {},
        isConnected() {
          return !cfg.endpoint.includes('slow.test');
        },
        async subscribeEvents() {
          return () => {};
        },
        async invoke() {
          throw new Error('unused');
        },
      }),
    });

    try {
      const started = performance.now();
      const overview = await service.getOverview({ includeOffline: true });
      const elapsedMs = performance.now() - started;
      assert.equal(overview.hosts.length, 2, 'Expected both fast and slow cached hosts');
      assert.ok(elapsedMs < 1500, `Expected bounded parallel probe < 1500ms, took ${elapsedMs}ms`);
      assert.equal(overview.transportStatus?.[fastKp.hostId]?.connected, true);
      assert.equal(overview.transportStatus?.[slowKp.hostId]?.connected, false);
    } finally {
      await service.stop();
    }
  });
});
