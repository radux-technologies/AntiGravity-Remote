import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  deriveDesiredFirewallRules,
  FIREWALL_RULE_GROUP,
  FirewallManager,
  generateDetachedHostRestartScript,
  LEGACY_GRPC_FIREWALL_RULE_NAME,
  TAILNET_REMOTE_ADDRESSES,
  TAILNET_V4_MASKED,
  TAILNET_V6_CIDR,
} from '../../packages/host-daemon/dist/index.js';

describe('FirewallManager & Host Restart Script (v9.0.0)', () => {
  it('derives LAN (Private,Domain) and Tailnet-scoped rules on Windows', () => {
    const rules = deriveDesiredFirewallRules(
      {
        httpsPort: 8443,
        grpcEnabled: true,
        grpcPort: 8444,
        overlayEnabled: true,
      },
      { platform: 'win32' },
    );
    assert.equal(rules.length, 6);
    const lan = rules.filter((r) => r.scope === 'lan');
    const tailnet = rules.filter((r) => r.scope === 'tailnet');
    assert.equal(lan.length, 3);
    assert.equal(tailnet.length, 3);
    assert.deepEqual(lan[0]?.profiles, ['Private', 'Domain']);
    assert.deepEqual(tailnet[0]?.profiles, ['Public']);
    assert.equal(tailnet[0]?.remoteAddresses, TAILNET_REMOTE_ADDRESSES);
    assert.ok(rules.some((r) => r.service === 'https' && r.port === 8443 && r.protocol === 'TCP'));
    assert.ok(rules.some((r) => r.service === 'grpc' && r.port === 8444 && r.protocol === 'TCP'));
    assert.ok(rules.some((r) => r.service === 'wireguard' && r.port === 41641 && r.protocol === 'UDP'));
  });

  it('reconciles Windows firewall rules idempotently and removes legacy/stale rules', async () => {
    const desired = deriveDesiredFirewallRules(
      { httpsPort: 8443, grpcEnabled: true, grpcPort: 8444, overlayEnabled: false, firewallIncludeWireGuard: false },
      { platform: 'win32' },
    );
    assert.equal(desired.length, 4);

    // 1. Existing rules include legacy unscoped gRPC rule + wrong-port HTTPS rule
    const calls = [];
    const manager = new FirewallManager({
      platform: 'win32',
      getConfig: () => ({
        httpsPort: 8443,
        grpcEnabled: true,
        grpcPort: 8444,
        overlayEnabled: false,
        firewallIncludeWireGuard: false,
      }),
      execFileImpl: async (_file, args) => {
        calls.push(args);
        const cmd = args[args.length - 1] ?? '';
        if (cmd.includes('Get-NetFirewallRule -Group')) {
          return {
            ok: true,
            exitCode: 0,
            stdout: JSON.stringify({
              available: true,
              rules: [
                {
                  Name: LEGACY_GRPC_FIREWALL_RULE_NAME,
                  DisplayName: LEGACY_GRPC_FIREWALL_RULE_NAME,
                  Enabled: 'True',
                  Action: 'Allow',
                  Direction: 'Inbound',
                  Profile: 'Any',
                  Group: '',
                  Protocol: 'TCP',
                  LocalPort: '8444',
                  RemoteAddress: ['Any'],
                },
                {
                  Name: `${FIREWALL_RULE_GROUP}-HTTPS-In-TCP-LAN`,
                  DisplayName: `${FIREWALL_RULE_GROUP}-HTTPS-In-TCP-LAN`,
                  Enabled: 'True',
                  Action: 'Allow',
                  Direction: 'Inbound',
                  Profile: 'Private, Domain',
                  Group: FIREWALL_RULE_GROUP,
                  Protocol: 'TCP',
                  LocalPort: '9443', // stale port -> must be replaced
                  RemoteAddress: ['Any'],
                },
              ],
            }),
            stderr: '',
          };
        }
        return { ok: true, exitCode: 0, stdout: '{"reconciled":true}', stderr: '' };
      },
    });

    const res = await manager.reconcile();
    assert.equal(res.ok, true);
    assert.equal(res.changed, true);
    assert.equal(res.status.status, 'ok');
    assert.equal(res.addedRules.length, 4);
    assert.ok(res.removedRules.includes(LEGACY_GRPC_FIREWALL_RULE_NAME));
    assert.ok(res.removedRules.includes(`${FIREWALL_RULE_GROUP}-HTTPS-In-TCP-LAN`));
    const applyScript = calls[1]?.[calls[1].length - 1] ?? '';
    assert.ok(applyScript.includes(`-Name '${FIREWALL_RULE_GROUP}-HTTPS-In-TCP-LAN'`));
    assert.ok(applyScript.includes("-RemoteAddress '100.64.0.0/10','fd7a:115c:a1e0::/48'"));
    assert.ok(applyScript.includes('Remove-NetFirewallRule'));

    // 2. When NetSecurity returns masked Tailnet CIDR (100.64.0.0/255.192.0.0), idempotent no-op
    const idempotentCalls = [];
    const okRules = desired.map((d) => ({
      Name: d.name,
      DisplayName: d.name,
      Enabled: 'True',
      Action: 'Allow',
      Direction: 'Inbound',
      Profile: d.scope === 'lan' ? 'Private, Domain' : 'Public',
      Group: FIREWALL_RULE_GROUP,
      Protocol: d.protocol,
      LocalPort: String(d.port),
      RemoteAddress: d.scope === 'tailnet' ? [TAILNET_V4_MASKED, TAILNET_V6_CIDR] : ['Any'],
    }));
    const idempotentMgr = new FirewallManager({
      platform: 'win32',
      getConfig: () => ({
        httpsPort: 8443,
        grpcEnabled: true,
        grpcPort: 8444,
        overlayEnabled: false,
        firewallIncludeWireGuard: false,
      }),
      execFileImpl: async (_file, args) => {
        idempotentCalls.push(args);
        return {
          ok: true,
          exitCode: 0,
          stdout: JSON.stringify({ available: true, rules: okRules }),
          stderr: '',
        };
      },
    });
    const res2 = await idempotentMgr.reconcile();
    assert.equal(res2.ok, true);
    assert.equal(res2.changed, false);
    assert.equal(res2.status.status, 'ok');
    assert.equal(idempotentCalls.length, 1);
  });

  it('reports elevation_required gracefully on non-elevated Windows apply', async () => {
    const manager = new FirewallManager({
      platform: 'win32',
      getConfig: () => ({ httpsPort: 8443 }),
      execFileImpl: async (_file, args) => {
        const cmd = args[args.length - 1] ?? '';
        if (cmd.includes('Get-NetFirewallRule -Group')) {
          return { ok: true, exitCode: 0, stdout: JSON.stringify({ available: true, rules: [] }), stderr: '' };
        }
        return {
          ok: false,
          exitCode: 1,
          stdout: '',
          stderr: 'New-NetFirewallRule : Access is denied.',
          accessDenied: true,
        };
      },
    });
    const res = await manager.reconcile();
    assert.equal(res.ok, false);
    assert.equal(res.status.status, 'elevation_required');
    assert.equal(res.status.elevated, false);
    assert.match(res.status.commandHint ?? '', /New-NetFirewallRule/);
  });

  it('handles Linux ufw/firewalld/inactive and macOS socketfilterfw', async () => {
    // Linux inactive firewall -> not_required
    const linuxNone = new FirewallManager({
      platform: 'linux',
      getConfig: () => ({ httpsPort: 8443 }),
      isRoot: () => false,
      execFileImpl: async () => ({ ok: false, exitCode: 1, stdout: '', stderr: 'not found', notFound: true }),
    });
    assert.equal((await linuxNone.reconcile()).status.status, 'not_required');

    // Linux active ufw non-root with missing rule -> elevation_required
    const ufwNonRoot = new FirewallManager({
      platform: 'linux',
      getConfig: () => ({ httpsPort: 8443 }),
      isRoot: () => false,
      execFileImpl: async (file) =>
        file === 'ufw'
          ? { ok: true, exitCode: 0, stdout: 'Status: active\n', stderr: '' }
          : { ok: false, exitCode: 1, stdout: '', stderr: '', notFound: true },
    });
    const ufwNonRootRes = await ufwNonRoot.reconcile();
    assert.equal(ufwNonRootRes.ok, false);
    assert.equal(ufwNonRootRes.status.status, 'elevation_required');

    // Linux firewalld root -> adds port and reloads
    const fwCalls = [];
    const fwRoot = new FirewallManager({
      platform: 'linux',
      getConfig: () => ({ httpsPort: 8443, overlayEnabled: true }),
      isRoot: () => true,
      execFileImpl: async (file, args) => {
        fwCalls.push([file, ...args]);
        if (file === 'ufw') return { ok: false, exitCode: 1, stdout: '', stderr: '', notFound: true };
        if (args[0] === '--state') return { ok: true, exitCode: 0, stdout: 'running\n', stderr: '' };
        if (args[0] === '--list-ports') return { ok: true, exitCode: 0, stdout: '', stderr: '' };
        return { ok: true, exitCode: 0, stdout: 'success\n', stderr: '' };
      },
    });
    const fwRes = await fwRoot.reconcile();
    assert.equal(fwRes.ok, true);
    assert.equal(fwRes.changed, true);
    assert.ok(fwCalls.some((c) => c.includes('--add-port=8443/tcp')));
    assert.ok(fwCalls.some((c) => c.includes('--add-port=41641/udp')));
    assert.ok(fwCalls.some((c) => c.includes('--reload')));

    // macOS disabled -> not_required
    const macOff = new FirewallManager({
      platform: 'darwin',
      getConfig: () => ({ httpsPort: 8443 }),
      isRoot: () => false,
      execFileImpl: async () => ({
        ok: true,
        exitCode: 0,
        stdout: 'Firewall is disabled. (State = 0)\n',
        stderr: '',
      }),
    });
    assert.equal((await macOff.reconcile()).status.status, 'not_required');
  });

  it('removes Windows GUID-named legacy rules while rejecting unsafe names', async () => {
    const desired = deriveDesiredFirewallRules(
      { httpsPort: 8443, grpcEnabled: true, grpcPort: 8444, overlayEnabled: false, firewallIncludeWireGuard: false },
      { platform: 'win32' },
    );
    const guidName = '{a6be55c7-8d51-49e6-b24a-cd7f5d970ca7}';
    const unsafeName = "bad';calc;'";
    const calls = [];
    const manager = new FirewallManager({
      platform: 'win32',
      getConfig: () => ({
        httpsPort: 8443,
        grpcEnabled: true,
        grpcPort: 8444,
        overlayEnabled: false,
        firewallIncludeWireGuard: false,
      }),
      execFileImpl: async (_file, args) => {
        calls.push(args);
        const cmd = args[args.length - 1] ?? '';
        if (cmd.includes('Get-NetFirewallRule -Group')) {
          return {
            ok: true,
            exitCode: 0,
            stdout: JSON.stringify({
              available: true,
              rules: [
                ...desired.map((d) => ({
                  Name: d.name,
                  DisplayName: d.name,
                  Enabled: 'True',
                  Action: 'Allow',
                  Direction: 'Inbound',
                  Profile: d.scope === 'lan' ? 'Private, Domain' : 'Public',
                  Group: FIREWALL_RULE_GROUP,
                  Protocol: d.protocol,
                  LocalPort: String(d.port),
                  RemoteAddress: d.scope === 'tailnet' ? [TAILNET_V4_MASKED, TAILNET_V6_CIDR] : ['Any'],
                })),
                {
                  Name: guidName,
                  DisplayName: LEGACY_GRPC_FIREWALL_RULE_NAME,
                  Enabled: 'True',
                  Action: 'Allow',
                  Direction: 'Inbound',
                  Profile: 'Any',
                  Group: '',
                  Protocol: 'TCP',
                  LocalPort: '8444',
                  RemoteAddress: ['Any'],
                },
                {
                  Name: unsafeName,
                  DisplayName: unsafeName,
                  Enabled: 'True',
                  Action: 'Allow',
                  Direction: 'Inbound',
                  Profile: 'Any',
                  Group: FIREWALL_RULE_GROUP,
                  Protocol: 'TCP',
                  LocalPort: '9999',
                  RemoteAddress: ['Any'],
                },
              ],
            }),
            stderr: '',
          };
        }
        return { ok: true, exitCode: 0, stdout: '{"reconciled":true}', stderr: '' };
      },
    });

    const res = await manager.reconcile();
    assert.equal(res.ok, true);
    assert.equal(res.changed, true);
    assert.deepEqual(res.removedRules, [guidName]);
    assert.equal(res.status.status, 'missing');
    assert.deepEqual(res.status.staleRules, [unsafeName]);
    const applyScript = calls[1]?.[calls[1].length - 1] ?? '';
    assert.ok(applyScript.includes(`$_.Name -eq '${guidName}'`));
    assert.equal(applyScript.includes('calc'), false);
  });

  it('restart script prefers registered AntiGravityRemoteHost task even when serviceStatus was foreground', () => {
    const script = generateDetachedHostRestartScript({
      dataDir: 'C:\\data',
      hostScriptPath: 'C:\\bin\\antigravity-remote-host.mjs',
      serviceStatus: 'foreground',
      parentPid: 12345,
    });
    assert.ok(script.includes("execFileSync('schtasks.exe', ['/Query', '/TN', 'AntiGravityRemoteHost']"));
    assert.ok(script.includes("execFileSync('schtasks.exe', ['/Run', '/TN', 'AntiGravityRemoteHost']"));
    assert.ok(script.includes('shell: false'));
  });

  it('caches getStatus within maxAgeMs, refreshes in background if stale, and ignores error cache entries', async () => {
    let clockMs = 1_000;
    let execCount = 0;
    let returnError = false;
    const desired = deriveDesiredFirewallRules({ httpsPort: 8443 }, { platform: 'win32' });
    const okRules = desired.map((d) => ({
      Name: d.name,
      DisplayName: d.name,
      Enabled: 'True',
      Action: 'Allow',
      Direction: 'Inbound',
      Profile: d.scope === 'lan' ? 'Private, Domain' : 'Public',
      Group: FIREWALL_RULE_GROUP,
      Protocol: d.protocol,
      LocalPort: String(d.port),
      RemoteAddress: d.scope === 'tailnet' ? [TAILNET_V4_MASKED, TAILNET_V6_CIDR] : ['Any'],
    }));

    const manager = new FirewallManager({
      platform: 'win32',
      now: () => clockMs,
      getConfig: () => ({ httpsPort: 8443 }),
      execFileImpl: async () => {
        execCount += 1;
        if (returnError) {
          return { ok: false, exitCode: 1, stdout: '', stderr: 'NetSecurity transient failure' };
        }
        return { ok: true, exitCode: 0, stdout: JSON.stringify({ available: true, rules: okRules }), stderr: '' };
      },
    });

    // Initial live probe primes cache
    const s1 = await manager.getStatus({ maxAgeMs: 60_000 });
    assert.equal(s1.status, 'ok');
    assert.equal(execCount, 1);

    // Within TTL -> returns cached without spawning process
    clockMs += 30_000;
    const s2 = await manager.getStatus({ maxAgeMs: 60_000 });
    assert.equal(s2.status, 'ok');
    assert.equal(execCount, 1);

    // Without maxAgeMs -> executes live query
    const sLive = await manager.getStatus();
    assert.equal(sLive.status, 'ok');
    assert.equal(execCount, 2);

    // Past TTL with backgroundRefreshIfStale -> returns stale cache immediately and refreshes in background
    clockMs += 65_000;
    const sStale = await manager.getStatus({ maxAgeMs: 60_000, backgroundRefreshIfStale: true });
    assert.equal(sStale.status, 'ok');
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(execCount, 3);

    // Error status must NOT be marked fresh for maxAgeMs hits
    returnError = true;
    clockMs += 10_000;
    const sErr = await manager.getStatus();
    assert.equal(sErr.status, 'error');
    assert.equal(execCount, 4);

    returnError = false;
    const sAfterErr = await manager.getStatus({ maxAgeMs: 60_000 });
    assert.equal(sAfterErr.status, 'ok');
    assert.equal(execCount, 5);
  });

  it('coalesces concurrent default-scope dryRun getStatus/reconcile calls into one execution', async () => {
    let execCount = 0;
    let releaseQuery;
    const desired = deriveDesiredFirewallRules({ httpsPort: 8443 }, { platform: 'win32' });
    const okRules = desired.map((d) => ({
      Name: d.name,
      DisplayName: d.name,
      Enabled: 'True',
      Action: 'Allow',
      Direction: 'Inbound',
      Profile: d.scope === 'lan' ? 'Private, Domain' : 'Public',
      Group: FIREWALL_RULE_GROUP,
      Protocol: d.protocol,
      LocalPort: String(d.port),
      RemoteAddress: d.scope === 'tailnet' ? [TAILNET_V4_MASKED, TAILNET_V6_CIDR] : ['Any'],
    }));

    const manager = new FirewallManager({
      platform: 'win32',
      getConfig: () => ({ httpsPort: 8443 }),
      execFileImpl: async () => {
        execCount += 1;
        await new Promise((r) => {
          releaseQuery = r;
        });
        return { ok: true, exitCode: 0, stdout: JSON.stringify({ available: true, rules: okRules }), stderr: '' };
      },
    });

    const p1 = manager.reconcile({ dryRun: true });
    const p2 = manager.getStatus();
    const p3 = manager.getStatus({ maxAgeMs: 60_000 });
    assert.equal(execCount, 1);
    releaseQuery();
    const [r1, s2, s3] = await Promise.all([p1, p2, p3]);
    assert.equal(r1.status.status, 'ok');
    assert.equal(s2.status, 'ok');
    assert.equal(s3.status, 'ok');
    assert.equal(execCount, 1);
  });
});
