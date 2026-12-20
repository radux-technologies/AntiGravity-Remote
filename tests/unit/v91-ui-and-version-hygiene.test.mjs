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
