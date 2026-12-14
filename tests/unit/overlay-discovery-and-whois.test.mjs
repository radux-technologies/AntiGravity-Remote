import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  generateEd25519KeyPair,
  OverlayWhoisAttestationSchema,
} from '../../packages/protocol/dist/index.js';
import {
  buildSshAttachArgs,
  clearOverlayProbeCache,
  isOverlayUnavailableError,
  isTailnetIp,
  isTailnetIpv4,
  OverlayHttpsTransportAdapter,
  OverlayUnavailableError,
  probeOverlayAvailability,
  probeWindowsOverlayStatus,
  queryTailscaleCli,
  resolveWindowsTailscaleCliPath as resolveTransportWindowsTailscaleCliPath,
  SshStdioTransportAdapter,
  WINDOWS_TAILSCALE_CLI as TRANSPORT_WINDOWS_TAILSCALE_CLI,
} from '../../packages/transport/dist/index.js';
import {
  ensureOverlaySelfSignedCert,
  formatWhoisAddr,
  isWindowsPipeImpersonationOrAuthError,
  OverlayWhoisVerifier,
  probeLocalOverlaySelf,
  queryCliStatus,
  queryCliWhois,
  queryWindowsLocalApiWithCliFallback,
  resolveWindowsTailscaleCliPath as resolveDaemonWindowsTailscaleCliPath,
  WINDOWS_TAILSCALE_CLI as DAEMON_WINDOWS_TAILSCALE_CLI,
} from '../../packages/host-daemon/dist/index.js';

const tempDirs = [];
function makeTmpDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const d of tempDirs) {
    rmSync(d, { recursive: true, force: true });
  }
});

function makeMockSocketPath(tag) {
  const id = randomBytes(6).toString('hex');
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\ag-test-${tag}-${process.pid}-${id}`;
  }
  const dir = makeTmpDir(`ag-sock-${tag}-`);
  return join(dir, 'tailscaled.sock');
}

async function startMockLocalApiServer(handler) {
  const socketPath = makeMockSocketPath('localapi');
  const server = createHttpServer((req, res) => {
    handler(req, res);
  });
  await new Promise((resolvePromise, rejectPromise) => {
    server.once('error', rejectPromise);
    server.listen(socketPath, () => {
      server.removeListener('error', rejectPromise);
      resolvePromise();
    });
  });
  return {
    socketPath,
    async close() {
      await new Promise((r) => server.close(() => r()));
    },
  };
}

describe('Plan 3 Unit: Overlay Fast-Probe, Discovery, CIDR Validation & Brokerless /whois Verifier', () => {
  it('validates Tailnet IPv4 (100.64.0.0/10), IPv4-mapped IPv6, and Tailnet IPv6 ULA (fd7a:115c:a1e0::/48) strictly', () => {
    assert.equal(isTailnetIpv4('100.64.0.1'), true);
    assert.equal(isTailnetIpv4('100.100.1.2'), true);
    assert.equal(isTailnetIpv4('100.127.255.254'), true);

    assert.equal(isTailnetIpv4('100.63.255.255'), false);
    assert.equal(isTailnetIpv4('100.128.0.0'), false);
    assert.equal(isTailnetIpv4('192.0.2.10'), false);
    assert.equal(isTailnetIpv4('192.168.1.1'), false);
    assert.equal(isTailnetIpv4('127.0.0.1'), false);
    assert.equal(isTailnetIpv4('100.64.0.'), false);
    assert.equal(isTailnetIpv4('not-an-ip'), false);

    assert.equal(isTailnetIp('100.64.0.1'), true);
    assert.equal(isTailnetIp('100.127.255.254'), true);
    assert.equal(isTailnetIp('::ffff:100.100.1.2'), true);
    assert.equal(isTailnetIp('::FFFF:100.64.0.5'), true);
    assert.equal(isTailnetIp('fd7a:115c:a1e0::1'), true);
    assert.equal(isTailnetIp('[fd7a:115c:a1e0::5]'), true);

    assert.equal(isTailnetIp('192.0.2.10'), false);
    assert.equal(isTailnetIp('::ffff:192.0.2.10'), false);
    assert.equal(isTailnetIp('8.8.8.8'), false);
    assert.equal(isTailnetIp('127.0.0.1'), false);
    assert.equal(isTailnetIp('2001:db8::1'), false);
    assert.equal(isTailnetIp('fd7a:115c:a1e1::1'), false);
    assert.equal(isTailnetIp('fd7a:115c:a1e0:not-valid'), false);
    assert.equal(isTailnetIp(''), false);
  });

  it('formats IPv4, IPv4-mapped IPv6, and pure IPv6 addresses cleanly for /localapi/v0/whois?addr=', () => {
    assert.equal(formatWhoisAddr('100.64.0.5', 54321), '100.64.0.5:54321');
    assert.equal(formatWhoisAddr('::ffff:100.64.0.5', 54321), '100.64.0.5:54321');
    assert.equal(formatWhoisAddr('fd7a:115c:a1e0::5', 54321), '[fd7a:115c:a1e0::5]:54321');
    assert.equal(formatWhoisAddr('[fd7a:115c:a1e0::5]', 54321), '[fd7a:115c:a1e0::5]:54321');

    assert.throws(() => formatWhoisAddr('100.64.0.5', 0), /Invalid remotePort/);
    assert.throws(() => formatWhoisAddr('100.64.0.5', 70000), /Invalid remotePort/);
    assert.throws(() => formatWhoisAddr('not-an-ip', 54321), /Invalid remoteIp/);
  });

  it('fast-skips in <25ms (typically <2ms) with zero subprocess spawn when LocalAPI socket/pipe is absent', async () => {
    clearOverlayProbeCache();
    const nonexistent = makeMockSocketPath('nonexistent');

    const res = await probeOverlayAvailability({
      socketPath: nonexistent,
      timeoutMs: 50,
      bypassCache: true,
    });
    assert.equal(res.available, false);
    assert.equal(res.reason, 'socket_absent');
    assert.deepEqual(res.peers, []);
    assert.ok(
      res.probeDurationMs < 25,
      `Expected <25ms fast-skip on absent socket/pipe, got ${res.probeDurationMs.toFixed(2)}ms`,
    );

    // Cached negative probe returns immediately
    const t0 = performance.now();
    const cached = await probeOverlayAvailability({ socketPath: nonexistent });
    const cachedElapsed = performance.now() - t0;
    assert.equal(cached.available, false);
    assert.equal(cached.reason, 'socket_absent');
    assert.ok(cachedElapsed < 5, `Expected instant cached negative hit, got ${cachedElapsed.toFixed(2)}ms`);

    // OverlayHttpsTransportAdapter fast-skips & throws fastSkip OverlayUnavailableError
    const hostKp = generateEd25519KeyPair();
    const peerKp = generateEd25519KeyPair();
    const overlayAdapter = new OverlayHttpsTransportAdapter(
      {
        hostId: hostKp.hostId,
        publicKeyPem: hostKp.publicKeyPem,
        kind: 'overlay-https',
        endpoint: 'https://100.64.0.10:8443',
        tlsMode: 'pinned-pop',
        certFingerprintSha256: 'a'.repeat(64),
        localIdentity: peerKp,
      },
      { socketPath: nonexistent, timeoutMs: 50 },
    );
    assert.equal(await overlayAdapter.isAvailable(), false);
    await assert.rejects(
      () => overlayAdapter.connect(),
      (err) => {
        assert.ok(err instanceof OverlayUnavailableError);
        assert.equal(isOverlayUnavailableError(err), true);
        assert.equal(err.fastSkip, true);
        assert.equal(err.reason, 'socket_absent');
        return true;
      },
    );

    // Overlay-aware SshStdioTransportAdapter fast-skips when overlayOnly or Tailnet IP without tailscaled
    const sshOverlayOnly = new SshStdioTransportAdapter(
      {
        hostId: hostKp.hostId,
        publicKeyPem: hostKp.publicKeyPem,
        kind: 'ssh-stdio',
        endpoint: '',
        overlayDnsName: 'server-01.tailnet.example.internal',
        overlayOnly: true,
      },
      { socketPath: nonexistent, timeoutMs: 50 },
    );
    assert.equal(await sshOverlayOnly.isAvailable(), false);
    await assert.rejects(() => sshOverlayOnly.connect(), OverlayUnavailableError);

    const sshTailnetIp = new SshStdioTransportAdapter(
      {
        hostId: hostKp.hostId,
        publicKeyPem: hostKp.publicKeyPem,
        kind: 'ssh-stdio',
        endpoint: 'ops@100.64.0.22',
      },
      { socketPath: nonexistent, timeoutMs: 50 },
    );
    assert.equal(await sshTailnetIp.isAvailable(), false);
    await assert.rejects(() => sshTailnetIp.connect(), OverlayUnavailableError);

    // Verify buildSshAttachArgs uses overlayDnsName fallback and NEVER passes ControlMaster
    const built = buildSshAttachArgs({
      hostId: hostKp.hostId,
      publicKeyPem: hostKp.publicKeyPem,
      kind: 'ssh-stdio',
      endpoint: '',
      overlayDnsName: 'server-01.tailnet.example.internal',
      remoteShell: 'win-pwsh',
    });
    assert.equal(built.binary, 'ssh');
    assert.ok(built.args.includes('-T'));
    assert.ok(built.args.includes('BatchMode=yes'));
    assert.ok(built.args.includes('server-01.tailnet.example.internal'));
    assert.equal(
      built.args.some((a) => /ControlMaster/i.test(a)),
      false,
      'Must NEVER include ControlMaster (breaks OpenSSH_for_Windows)',
    );
  });

  it('parses /localapi/v0/status fixtures over a real named pipe / Unix socket (Stopped, Self offline, Running mixed peers)', async () => {
    clearOverlayProbeCache();
    let mode = 'stopped';
    const mock = await startMockLocalApiServer((req, res) => {
      assert.equal(req.headers.host, 'local-tailscaled.sock');
      if (req.url === '/localapi/v0/status') {
        let body;
        if (mode === 'stopped') {
          body = { BackendState: 'Stopped', Self: { Online: false }, Peer: {} };
        } else if (mode === 'self_offline') {
          body = {
            BackendState: 'Running',
            Self: { ID: 'n-self', HostName: 'laptop', DNSName: 'laptop.tailnet.internal.', Online: false },
            Peer: {},
          };
        } else {
          body = {
            BackendState: 'Running',
            MagicDNSSuffix: 'tailnet.example.internal.',
            CurrentTailnet: { Name: 'example-headscale', MagicDNSSuffix: 'tailnet.example.internal' },
            User: {
              '1001': { ID: 1001, LoginName: 'Alice@Example.com', DisplayName: 'Alice' },
              '9999': { ID: 9999, LoginName: 'tagged-devices', DisplayName: 'Tagged Devices' },
            },
            Self: {
              ID: 'n-self-001',
              HostName: 'WORKSTATION-01',
              DNSName: 'workstation-01.tailnet.example.internal.',
              TailscaleIPs: ['100.64.0.10', 'fd7a:115c:a1e0::10'],
              OS: 'windows',
              Online: true,
              UserID: 1001,
              KeyExpiry: '2027-06-01T00:00:00Z',
            },
            Peer: {
              'nodekey:dc1': {
                ID: 'n-dc1-002',
                HostName: 'SERVER-01',
                DNSName: 'server-01.tailnet.example.internal.',
                TailscaleIPs: ['100.64.0.2', 'fd7a:115c:a1e0::2'],
                OS: 'windows',
                Online: true,
                CurAddr: '192.0.2.2:41641',
                Relay: 'ord',
                Tags: ['tag:ag-host'],
                UserID: 9999,
                KeyExpiry: '0001-01-01T00:00:00Z',
              },
              'nodekey:lap1': {
                ID: 'n-lap1-003',
                HostName: 'LAPTOP-01',
                DNSName: 'laptop-01.tailnet.example.internal.',
                TailscaleIPs: ['100.64.0.3'],
                OS: 'windows',
                Online: false,
                Relay: 'ag-embedded-derp',
                UserID: 1001,
              },
            },
          };
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(body));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    try {
      const stopped = await probeOverlayAvailability({ socketPath: mock.socketPath, bypassCache: true });
      assert.equal(stopped.available, false);
      assert.equal(stopped.reason, 'backend_not_running');

      mode = 'self_offline';
      const selfOff = await probeOverlayAvailability({ socketPath: mock.socketPath, bypassCache: true });
      assert.equal(selfOff.available, false);
      assert.equal(selfOff.reason, 'self_offline');

      mode = 'running';
      const running = await probeOverlayAvailability({ socketPath: mock.socketPath, bypassCache: true });
      assert.equal(running.available, true);
      assert.equal(running.backendState, 'Running');
      assert.equal(running.magicDnsSuffix, 'tailnet.example.internal');
      assert.equal(running.tailnetName, 'example-headscale');
      assert.equal(running.self?.overlayNodeStableId, 'n-self-001');
      assert.equal(running.self?.dnsName, 'workstation-01.tailnet.example.internal');
      assert.equal(running.self?.ownerLoginName, 'alice@example.com');
      assert.equal(running.self?.isTagged, false);

      assert.equal(running.peers.length, 2);
      const dc1 = running.peers.find((p) => p.hostName === 'SERVER-01');
      assert.ok(dc1);
      assert.equal(dc1.online, true);
      assert.equal(dc1.isTagged, true);
      assert.equal(dc1.ownerLoginName, undefined, 'Tagged peer MUST NOT expose an email ownerLoginName');
      assert.deepEqual(dc1.tags, ['tag:ag-host']);
      assert.equal(dc1.directAddr, '192.0.2.2:41641');
      assert.equal(dc1.derpRelay, 'ord');
      assert.equal(dc1.keyExpiry, undefined, 'Go zero-time KeyExpiry must normalize to undefined');

      const lap1 = running.peers.find((p) => p.hostName === 'LAPTOP-01');
      assert.ok(lap1);
      assert.equal(lap1.online, false);
      assert.equal(lap1.ownerLoginName, 'alice@example.com');
      assert.equal(lap1.derpRelay, 'ag-embedded-derp');

      // Verify OverlayHttpsTransportAdapter peer-offline & non-Tailnet IP guards
      const hostKp = generateEd25519KeyPair();
      const peerKp = generateEd25519KeyPair();
      const offlineAdapter = new OverlayHttpsTransportAdapter(
        {
          hostId: hostKp.hostId,
          publicKeyPem: hostKp.publicKeyPem,
          kind: 'overlay-https',
          endpoint: 'https://100.64.0.3:8443',
          tlsMode: 'pinned-pop',
          certFingerprintSha256: 'b'.repeat(64),
          localIdentity: peerKp,
        },
        { socketPath: mock.socketPath },
      );
      assert.equal(await offlineAdapter.isAvailable(), false);

      const nonTailnetAdapter = new OverlayHttpsTransportAdapter(
        {
          hostId: hostKp.hostId,
          publicKeyPem: hostKp.publicKeyPem,
          kind: 'overlay-https',
          endpoint: 'https://192.0.2.10:8443',
          tlsMode: 'pinned-pop',
          certFingerprintSha256: 'b'.repeat(64),
          localIdentity: peerKp,
        },
        { socketPath: mock.socketPath },
      );
      assert.equal(await nonTailnetAdapter.isAvailable(), false);

      const onlineAdapter = new OverlayHttpsTransportAdapter(
        {
          hostId: hostKp.hostId,
          publicKeyPem: hostKp.publicKeyPem,
          kind: 'overlay-https',
          endpoint: 'https://server-01.tailnet.example.internal:8443',
          tlsMode: 'pinned-pop',
          certFingerprintSha256: 'b'.repeat(64),
          localIdentity: peerKp,
        },
        { socketPath: mock.socketPath },
      );
      assert.equal(await onlineAdapter.isAvailable(), true);

      // Verify host-daemon probeLocalOverlaySelf against same mock pipe/socket
      const selfStatus = await probeLocalOverlaySelf({ socketPath: mock.socketPath });
      assert.ok(selfStatus);
      assert.equal(selfStatus.available, true);
      assert.equal(selfStatus.overlayNodeStableId, 'n-self-001');
      assert.equal(selfStatus.dnsName, 'workstation-01.tailnet.example.internal');
      assert.deepEqual(selfStatus.tailscaleIps, ['100.64.0.10', 'fd7a:115c:a1e0::10']);
    } finally {
      await mock.close();
    }
  });

  it('verifies OverlayWhoisVerifier: user-owned attestation, tagged-devices fail-closed, unauthorized/expired rejection & addr formatting', async () => {
    const requestedAddrs = [];
    let fixture = null;

    const mock = await startMockLocalApiServer((req, res) => {
      const u = new URL(req.url, 'http://local-tailscaled.sock');
      if (u.pathname === '/localapi/v0/whois') {
        requestedAddrs.push(u.searchParams.get('addr'));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(fixture));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    try {
      const taggedRejections = [];
      const verifier = new OverlayWhoisVerifier({
        socketPath: mock.socketPath,
        onTaggedDeviceRejected: (ident, peerId) => {
          taggedRejections.push({ stableId: ident.overlayNodeStableId, tags: ident.tags, peerId });
        },
      });
      const peerKp = generateEd25519KeyPair();

      // 1. Non-Tailnet socket returns null immediately without querying LocalAPI
      const nonTailnet = await verifier.verify('192.0.2.10', 55000, peerKp.hostId, peerKp.publicKeyPem);
      assert.equal(nonTailnet, null);
      assert.equal(requestedAddrs.length, 0);

      // 2. User-owned workstation (IPv4-mapped IPv6) -> valid Plan 1 OverlayWhoisAttestation
      fixture = {
        Node: {
          ID: 42,
          StableID: 'n-alice-ws-42',
          Name: 'alice-laptop.tailnet.example.internal.',
          MachineAuthorized: true,
          KeyExpiry: new Date(Date.now() + 86_400_000).toISOString(),
          Tags: [],
        },
        UserProfile: {
          ID: 1001,
          LoginName: 'Alice@Example.com',
          DisplayName: 'Alice',
        },
      };
      const att = await verifier.verify('::ffff:100.64.0.5', 54321, peerKp.hostId, peerKp.publicKeyPem);
      assert.ok(att);
      assert.equal(requestedAddrs[0], '100.64.0.5:54321');
      assert.equal(OverlayWhoisAttestationSchema.safeParse(att).success, true);
      assert.equal(att.provider, 'overlay-whois');
      assert.equal(att.deviceHostId, peerKp.hostId);
      assert.equal(att.overlayNodeStableId, 'n-alice-ws-42');
      assert.equal(att.overlayIp, '100.64.0.5');
      assert.equal(att.principal.iss, 'overlay-whois');
      assert.equal(att.principal.email, 'alice@example.com');
      assert.equal(att.principal.hd, 'example.com');
      assert.equal(att.principal.emailVerified, true);
      assert.equal(att.verifiedByLocalApi, true);

      // 3. Pure IPv6 formatting + connection-scoped WeakMap cache hit
      const fakeSocket = {};
      const v6Id1 = await verifier.resolveRemotePeer('fd7a:115c:a1e0::5', 54322, fakeSocket);
      assert.equal(v6Id1?.overlayNodeStableId, 'n-alice-ws-42');
      assert.equal(requestedAddrs[1], '[fd7a:115c:a1e0::5]:54322');
      const v6Id2 = await verifier.resolveRemotePeer('fd7a:115c:a1e0::5', 54322, fakeSocket);
      assert.equal(v6Id2?.overlayNodeStableId, 'n-alice-ws-42');
      assert.equal(requestedAddrs.length, 2, 'WeakMap connection cache should avoid redundant LocalAPI query');

      // 4. CRITICAL: `tagged-devices` MUST fail closed (returns null, NEVER email-auto-enrolls!)
      fixture = {
        Node: {
          ID: 77,
          StableID: 'n-dc1-tagged-77',
          Name: 'server-01.tailnet.example.internal.',
          MachineAuthorized: true,
          KeyExpiry: '0001-01-01T00:00:00Z',
          Tags: ['tag:ag-host'],
        },
        UserProfile: {
          ID: 9999,
          LoginName: 'tagged-devices',
          DisplayName: 'Tagged Devices',
        },
      };
      const taggedIdentity = await verifier.resolveRemotePeer('100.64.0.77', 50001);
      assert.ok(taggedIdentity);
      assert.equal(taggedIdentity.isTagged, true);
      assert.equal(taggedIdentity.email, undefined);
      assert.equal(taggedIdentity.domain, undefined);
      assert.deepEqual(taggedIdentity.tags, ['tag:ag-host']);

      const taggedAtt = await verifier.verify('100.64.0.77', 50001, peerKp.hostId, peerKp.publicKeyPem);
      assert.equal(taggedAtt, null, 'tagged-devices MUST fail closed and return null');
      assert.equal(taggedRejections.length, 1);
      assert.equal(taggedRejections[0].stableId, 'n-dc1-tagged-77');

      // 5. Even if Node.Tags is non-empty AND LoginName looks like an email, STILL fail closed!
      fixture = {
        Node: {
          ID: 78,
          StableID: 'n-hybrid-tag-78',
          Name: 'srv.tailnet.example.internal.',
          MachineAuthorized: true,
          Tags: ['tag:ag-host'],
        },
        UserProfile: {
          ID: 1001,
          LoginName: 'alice@example.com',
        },
      };
      const hybridTagAtt = await verifier.verify('100.64.0.78', 50002, peerKp.hostId, peerKp.publicKeyPem);
      assert.equal(hybridTagAtt, null, 'Non-empty Node.Tags MUST fail closed even if LoginName contains email');

      // 6. Unauthorized node (`MachineAuthorized: false`) throws fail-closed
      fixture = {
        Node: {
          ID: 88,
          StableID: 'n-unauth-88',
          Name: 'rogue.tailnet.example.internal.',
          MachineAuthorized: false,
          Tags: [],
        },
        UserProfile: {
          ID: 1001,
          LoginName: 'alice@example.com',
        },
      };
      await assert.rejects(
        () => verifier.verify('100.64.0.88', 50003, peerKp.hostId, peerKp.publicKeyPem),
        /not MachineAuthorized/i,
      );

      // 7. Expired WireGuard node key (`KeyExpiry` in the past) throws fail-closed
      fixture = {
        Node: {
          ID: 89,
          StableID: 'n-expired-89',
          Name: 'old-laptop.tailnet.example.internal.',
          MachineAuthorized: true,
          KeyExpiry: new Date(Date.now() - 60_000).toISOString(),
          Tags: [],
        },
        UserProfile: {
          ID: 1001,
          LoginName: 'alice@example.com',
        },
      };
      await assert.rejects(
        () => verifier.verify('100.64.0.89', 50004, peerKp.hostId, peerKp.publicKeyPem),
        /expired/i,
      );
    } finally {
      await mock.close();
    }
  });

  it('auto-generates and reuses a valid 1-year self-signed ECDSA P-256 overlay TLS cert with owner-only ACLs', () => {
    const dir = makeTmpDir('ag-overlay-cert-');
    const first = ensureOverlaySelfSignedCert(dir, {
      commonName: 'server-01.tailnet.example.internal',
      dnsNames: ['server-01.tailnet.example.internal'],
      ipAddresses: ['100.64.0.2', 'fd7a:115c:a1e0::2'],
    });
    assert.equal(first.generated, true);
    assert.equal(existsSync(first.certPath), true);
    assert.equal(existsSync(first.keyPath), true);
    assert.match(first.certFingerprintSha256, /^[a-f0-9]{64}$/);

    const x509 = new X509Certificate(first.certPem);
    assert.ok(x509.subject.includes('CN=server-01.tailnet.example.internal'));
    assert.ok(x509.subjectAltName?.includes('DNS:server-01.tailnet.example.internal'));
    assert.ok(x509.subjectAltName?.includes('IP Address:100.64.0.2'));
    assert.ok(x509.subjectAltName?.includes('IP Address:FD7A:115C:A1E0:0:0:0:0:2') || x509.subjectAltName?.toLowerCase().includes('fd7a:115c:a1e0'));
    const validityMs = Date.parse(x509.validTo) - Date.parse(x509.validFrom);
    assert.ok(validityMs > 360 * 86_400_000 && validityMs < 370 * 86_400_000);

    // Second call reuses existing valid cert without regenerating
    const second = ensureOverlaySelfSignedCert(dir);
    assert.equal(second.generated, false);
    assert.equal(second.certFingerprintSha256, first.certFingerprintSha256);
  });

  it('resolves WINDOWS_TAILSCALE_CLI with explicit override and %ProgramFiles% fallback across host-daemon & transport', () => {
    const expectedDefault = 'C:\\Program Files\\Tailscale\\tailscale.exe';
    assert.equal(DAEMON_WINDOWS_TAILSCALE_CLI, expectedDefault);
    assert.equal(TRANSPORT_WINDOWS_TAILSCALE_CLI, expectedDefault);

    // Explicit override always wins
    assert.equal(resolveDaemonWindowsTailscaleCliPath('/custom/tailscale'), '/custom/tailscale');
    assert.equal(resolveTransportWindowsTailscaleCliPath('/custom/tailscale'), '/custom/tailscale');

    // %ProgramFiles%\Tailscale\tailscale.exe resolves when present on disk
    const pfRoot = makeTmpDir('ag-win-pf-');
    const tsDir = join(pfRoot, 'Tailscale');
    mkdirSync(tsDir, { recursive: true });
    const tsExe = join(tsDir, 'tailscale.exe');
    writeFileSync(tsExe, '', 'utf8');

    assert.equal(
      resolveDaemonWindowsTailscaleCliPath(undefined, { ProgramFiles: pfRoot }),
      tsExe,
    );
    assert.equal(
      resolveTransportWindowsTailscaleCliPath(undefined, { ProgramFiles: pfRoot }),
      tsExe,
    );

    // Missing %ProgramFiles% binary falls back to WINDOWS_TAILSCALE_CLI constant
    const emptyPf = makeTmpDir('ag-win-pf-empty-');
    assert.equal(
      resolveDaemonWindowsTailscaleCliPath(undefined, { ProgramFiles: emptyPf }),
      expectedDefault,
    );
    assert.equal(
      resolveTransportWindowsTailscaleCliPath(undefined, { ProgramFiles: emptyPf }),
      expectedDefault,
    );
  });

  it('Windows named-pipe HTTP 401 impersonation falls back cleanly to CLI status/whois, while ENOENT never spawns CLI', async () => {
    const impersonationBody =
      'authentication failed: Unable to impersonate using a named pipe until data has been read from that pipe.\n';

    // 1. Mock LocalAPI pipe/socket returning HTTP 401 impersonation error
    let statusCodeToSend = 401;
    let bodyToSend = impersonationBody;
    const mock401 = await startMockLocalApiServer((_req, res) => {
      res.writeHead(statusCodeToSend, { 'Content-Type': 'text/plain' });
      res.end(bodyToSend);
    });

    try {
      // 1a. Transport probeWindowsOverlayStatus falls back to CLI on HTTP 401 with >=2000ms CLI timeout
      const statusCalls = [];
      const statusFixture = {
        BackendState: 'Running',
        MagicDNSSuffix: 'tailnet.example.internal.',
        CurrentTailnet: { Name: 'hs-test', MagicDNSSuffix: 'tailnet.example.internal' },
        User: { '1': { ID: 1, LoginName: 'Owner@Example.com', DisplayName: 'Owner' } },
        Self: {
          ID: '3',
          HostName: 'WORKSTATION-01',
          DNSName: 'workstation-01.tailnet.example.internal.',
          TailscaleIPs: ['100.64.0.3', 'fd7a:115c:a1e0::3'],
          OS: 'windows',
          Online: true,
          UserID: 1,
        },
        Peer: {
          'nodekey:peer1': {
            ID: '1',
            HostName: 'LAPTOP-01',
            DNSName: 'laptop-01.tailnet.example.internal.',
            TailscaleIPs: ['100.64.0.1'],
            OS: 'windows',
            Online: true,
            Tags: ['tag:ag-host'],
            UserID: 1,
          },
        },
      };

      const probed = await probeWindowsOverlayStatus({
        pipePath: mock401.socketPath,
        timeoutMs: 50,
        cliBinaryPath: 'C:\\Custom\\Tailscale\\tailscale.exe',
        cliExists: (p) => p === 'C:\\Custom\\Tailscale\\tailscale.exe',
        cliExecFile: async (file, args, options) => {
          statusCalls.push({ file, args: [...args], options });
          return JSON.stringify(statusFixture);
        },
      });

      assert.equal(probed.usedCliFallback, true);
      assert.equal(probed.result.available, true);
      assert.equal(probed.result.backendState, 'Running');
      assert.equal(probed.result.self?.overlayNodeStableId, '3');
      assert.equal(probed.result.self?.dnsName, 'workstation-01.tailnet.example.internal');
      assert.equal(probed.result.self?.ownerLoginName, 'owner@example.com');
      assert.equal(probed.result.peers.length, 1);
      assert.equal(probed.result.peers[0]?.hostName, 'LAPTOP-01');
      assert.equal(statusCalls.length, 1);
      assert.equal(statusCalls[0].file, 'C:\\Custom\\Tailscale\\tailscale.exe');
      assert.deepEqual(statusCalls[0].args, ['status', '--json']);
      assert.equal(statusCalls[0].options.shell, false);
      assert.equal(statusCalls[0].options.windowsHide, true);
      assert.ok(statusCalls[0].options.timeout >= 2_000);

      // 1b. When HTTP 401 occurs but CLI binary does not exist, zero subprocess spawn
      let missingCliSpawned = 0;
      const probedNoCli = await probeWindowsOverlayStatus({
        pipePath: mock401.socketPath,
        timeoutMs: 50,
        cliBinaryPath: 'C:\\Missing\\tailscale.exe',
        cliExists: () => false,
        cliExecFile: async () => {
          missingCliSpawned += 1;
          return '{}';
        },
      });
      assert.equal(probedNoCli.usedCliFallback, false);
      assert.equal(probedNoCli.result.available, false);
      assert.equal(probedNoCli.result.reason, 'backend_not_running');
      assert.equal(missingCliSpawned, 0);

      // 1c. Host-daemon queryWindowsLocalApiWithCliFallback falls back to queryCliWhois & queryCliStatus on HTTP 401
      const whoisCalls = [];
      const whoisFixture = {
        Node: {
          ID: 3,
          StableID: '3',
          Name: 'workstation-01.tailnet.example.internal.',
          MachineAuthorized: true,
          Tags: [],
        },
        UserProfile: {
          ID: 1,
          LoginName: 'owner@example.com',
          DisplayName: 'Owner',
        },
      };

      const whoisJson = await queryWindowsLocalApiWithCliFallback({
        pipePath: mock401.socketPath,
        apiPath: '/localapi/v0/whois?addr=100.64.0.3%3A54321',
        socketTimeoutMs: 200,
        cliBinaryPath: 'C:\\Custom\\Tailscale\\tailscale.exe',
        cliExists: () => true,
        cliFallback: (cliBin, cliTimeoutMs) =>
          queryCliWhois(cliBin, '100.64.0.3:54321', cliTimeoutMs, async (file, args, options) => {
            whoisCalls.push({ file, args: [...args], options });
            return JSON.stringify(whoisFixture);
          }),
      });
      assert.deepEqual(whoisJson, whoisFixture);
      assert.equal(whoisCalls.length, 1);
      assert.deepEqual(whoisCalls[0].args, ['whois', '--json', '100.64.0.3:54321']);
      assert.equal(whoisCalls[0].options.shell, false);
      assert.equal(whoisCalls[0].options.windowsHide, true);
      assert.equal(whoisCalls[0].options.maxBuffer, 1024 * 1024);
      assert.ok(whoisCalls[0].options.timeout >= 2_000);

      const daemonStatusCalls = [];
      const daemonStatusJson = await queryWindowsLocalApiWithCliFallback({
        pipePath: mock401.socketPath,
        apiPath: '/localapi/v0/status',
        socketTimeoutMs: 200,
        cliBinaryPath: 'C:\\Custom\\Tailscale\\tailscale.exe',
        cliExists: () => true,
        cliFallback: (cliBin, cliTimeoutMs) =>
          queryCliStatus(cliBin, cliTimeoutMs, async (file, args, options) => {
            daemonStatusCalls.push({ file, args: [...args], options });
            return JSON.stringify(statusFixture);
          }),
      });
      assert.equal(daemonStatusJson.BackendState, 'Running');
      assert.equal(daemonStatusCalls.length, 1);
      assert.deepEqual(daemonStatusCalls[0].args, ['status', '--json']);
      assert.equal(daemonStatusCalls[0].options.shell, false);
      assert.equal(daemonStatusCalls[0].options.windowsHide, true);
      assert.equal(daemonStatusCalls[0].options.maxBuffer, 1024 * 1024);
      assert.ok(daemonStatusCalls[0].options.timeout >= 2_000);

      // 1d. HTTP 404 (e.g. peer not found) MUST NOT trigger Windows CLI fallback
      statusCodeToSend = 404;
      bodyToSend = 'no match for IP:port';
      let fallbackOn404 = 0;
      await assert.rejects(
        () =>
          queryWindowsLocalApiWithCliFallback({
            pipePath: mock401.socketPath,
            apiPath: '/localapi/v0/whois?addr=100.64.0.99%3A54321',
            socketTimeoutMs: 200,
            cliExists: () => true,
            cliFallback: async () => {
              fallbackOn404 += 1;
              return {};
            },
          }),
        /LocalAPI HTTP 404/,
      );
      assert.equal(fallbackOn404, 0);
    } finally {
      await mock401.close();
    }

    // 2. ENOENT / socket_absent MUST fast-fail with ZERO CLI existsSync or subprocess spawn!
    const nonexistentPipe = makeMockSocketPath('win-absent');
    let transportCliChecked = 0;
    let transportCliSpawned = 0;
    const absentProbe = await probeWindowsOverlayStatus({
      pipePath: nonexistentPipe,
      timeoutMs: 50,
      cliExists: () => {
        transportCliChecked += 1;
        return true;
      },
      cliExecFile: async () => {
        transportCliSpawned += 1;
        return '{}';
      },
    });
    assert.equal(absentProbe.usedCliFallback, false);
    assert.equal(absentProbe.result.available, false);
    assert.equal(absentProbe.result.reason, 'socket_absent');
    assert.equal(transportCliChecked, 0, 'ENOENT must NOT probe CLI binary existence');
    assert.equal(transportCliSpawned, 0, 'ENOENT must NOT spawn any CLI subprocess');
    assert.ok(
      absentProbe.result.probeDurationMs < 25,
      `Expected <25ms zero-spawn ENOENT fast-fail, got ${absentProbe.result.probeDurationMs.toFixed(2)}ms`,
    );

    let daemonCliChecked = 0;
    let daemonCliSpawned = 0;
    await assert.rejects(
      () =>
        queryWindowsLocalApiWithCliFallback({
          pipePath: nonexistentPipe,
          apiPath: '/localapi/v0/whois?addr=100.64.0.3%3A443',
          socketTimeoutMs: 200,
          cliExists: () => {
            daemonCliChecked += 1;
            return true;
          },
          cliFallback: async () => {
            daemonCliSpawned += 1;
            return {};
          },
        }),
      (err) => {
        assert.equal(isWindowsPipeImpersonationOrAuthError(err), false);
        return true;
      },
    );
    assert.equal(daemonCliChecked, 0, 'ENOENT must NOT probe CLI binary existence');
    assert.equal(daemonCliSpawned, 0, 'ENOENT must NOT spawn any CLI subprocess');

    // 3. queryTailscaleCli handles timeout cleanly
    const timedOut = await queryTailscaleCli('tailscale.exe', 150, async () => {
      const err = new Error('timed out');
      err.code = 'ETIMEDOUT';
      throw err;
    });
    assert.equal(timedOut.ok, false);
    assert.equal(timedOut.reason, 'probe_timeout');
  });

  it('STRICT_WHOIS_ADDR_RE rejects malformed or shell-injection addresses fail-closed before spawning CLI', async () => {
    let spawned = 0;
    const fakeExec = async (_file, args) => {
      spawned += 1;
      return JSON.stringify({ ok: true, addr: args[2] });
    };

    // Valid IPv4:port and bracketed IPv6:port succeed
    const v4 = await queryCliWhois('tailscale.exe', '100.64.0.1:8443', 2000, fakeExec);
    assert.deepEqual(v4, { ok: true, addr: '100.64.0.1:8443' });
    const v6 = await queryCliWhois('tailscale.exe', '[fd7a:115c:a1e0::1]:8443', 2000, fakeExec);
    assert.deepEqual(v6, { ok: true, addr: '[fd7a:115c:a1e0::1]:8443' });
    assert.equal(spawned, 2);

    // Every malformed / injection / bare-IP address MUST be rejected fail-closed with zero spawn
    const badAddrs = [
      '',
      '100.64.0.1',
      'fd7a:115c:a1e0::1',
      'fd7a:115c:a1e0::1:8443',
      '--help',
      '-v',
      '100.64.0.1:8443; whoami',
      '100.64.0.1:8443 && calc.exe',
      '100.64.0.1:8443|id',
      '$(whoami):8443',
      '100.64.0.1:abc',
      '100.64.0.1:123456',
      '100.64.0.1:8443\n--evil',
      ' 100.64.0.1:8443',
    ];
    for (const bad of badAddrs) {
      await assert.rejects(
        () => queryCliWhois('tailscale.exe', bad, 2000, fakeExec),
        /Rejected unsafe whois address/,
        `Expected STRICT_WHOIS_ADDR_RE to reject "${bad}"`,
      );
    }
    assert.equal(spawned, 2, 'Malformed whois addresses must NEVER invoke execFile');
  });
});
