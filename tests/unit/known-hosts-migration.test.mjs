import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  createCapabilityLease,
  DEFAULT_TRANSPORT_ORDER,
  generateEd25519KeyPair,
  signHostCard,
} from '../../packages/protocol/dist/index.js';
import { LocalHubStore } from '../../packages/local-hub/dist/index.js';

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

describe('LocalHubStore Non-Destructive known-hosts.json Schema v1 -> v2 & R1 SSH Removal Migration', () => {
  it('atomically creates known-hosts.v1.bak.json and pre-ssh-removal backup, strips ssh-stdio & SSH fields, preserves valid fleet fields, and keeps leases.json & identity untouched', () => {
    const dir = makeTmpDir('ag-kh-migration-');
    const store = new LocalHubStore(dir);
    const localIdentity = store.loadOrCreateIdentity();

    const winPc1 = generateEd25519KeyPair();
    const lnvLap1 = generateEd25519KeyPair();
    const dc1 = generateEd25519KeyPair();

    // Seed existing permanent turbo leases (must NEVER be dropped or altered by migration)
    const permLease = createCapabilityLease({
      issuerPublicKeyPem: localIdentity.publicKeyPem,
      issuerPrivateKeyPem: localIdentity.privateKeyPem,
      subjectHostId: dc1.hostId,
      humanAuthorized: true,
      allowedWorkspaces: ['*'],
      allowedIsolations: ['worktree', 'folder', 'none'],
      maxMode: 'turbo',
      maxDepth: 0,
      maxMessagesPerHour: 0,
      maxArtifactBytes: 0,
      permanent: true,
    });
    store.saveLeases([permLease]);

    // Real-world v1 known-hosts.json fixture modeled on a multi-host enterprise LAN fleet
    const v1Fixture = {
      schemaVersion: 1,
      hosts: [
        {
          hostId: winPc1.hostId,
          displayName: 'WORKSTATION-01',
          publicKeyPem: winPc1.publicKeyPem,
          transport: {
            kind: 'https-mtls',
            endpoint: 'https://192.0.2.11:8443',
            certFingerprintSha256: 'a'.repeat(64),
          },
          fallbackTransports: [
            {
              kind: 'ssh-stdio',
              endpoint: 'workstation-01',
              sshAlias: 'workstation-01',
              remoteShell: 'win-pwsh',
            },
          ],
          defaultMode: 'turbo',
          pairedAt: '2026-02-01T10:00:00.000Z',
        },
        {
          hostId: lnvLap1.hostId,
          displayName: 'LAPTOP-01',
          publicKeyPem: lnvLap1.publicKeyPem,
          transport: {
            kind: 'https-mtls',
            endpoint: 'https://192.0.2.12:8443',
            certFingerprintSha256: 'b'.repeat(64),
          },
          fallbackTransports: [
            {
              kind: 'ssh-stdio',
              endpoint: 'laptop-01',
              sshAlias: 'laptop-01',
              remoteShell: 'win-pwsh',
            },
          ],
          defaultMode: 'turbo',
          pairedAt: '2026-02-01T10:05:00.000Z',
        },
        {
          hostId: dc1.hostId,
          displayName: 'SERVER-01',
          publicKeyPem: dc1.publicKeyPem,
          transport: {
            kind: 'https-mtls',
            endpoint: 'https://192.0.2.10:8443',
            certFingerprintSha256: 'c'.repeat(64),
          },
          fallbackTransports: [
            {
              kind: 'ssh-stdio',
              endpoint: 'server-01',
              sshAlias: 'server-01',
              remoteShell: 'win-pwsh',
            },
          ],
          defaultMode: 'turbo',
          pairedAt: '2026-02-01T10:10:00.000Z',
        },
      ],
    };

    const v1RawJson = JSON.stringify(v1Fixture, null, 2) + '\n';
    writeFileSync(store.knownHostsPath, v1RawJson, 'utf8');
    assert.equal(existsSync(store.knownHostsBackupPath), false);

    // First load triggers atomic v1 -> v2 migration + exact backup
    const migrated = store.loadKnownHosts();
    assert.equal(migrated.length, 3);

    // 1. Atomic v1 backup AND pre-ssh-removal backup exist and match exact v1 bytes
    assert.equal(existsSync(store.knownHostsBackupPath), true);
    assert.equal(readFileSync(store.knownHostsBackupPath, 'utf8'), v1RawJson);
    const preSshBackups = readdirSync(dir).filter(
      (f) => f.startsWith('known-hosts.pre-ssh-removal.') && f.endsWith('.bak.json'),
    );
    assert.equal(preSshBackups.length, 1);
    assert.equal(readFileSync(join(dir, preSshBackups[0]), 'utf8'), v1RawJson);

    // 2. Disk known-hosts.json is now schemaVersion: 2 with no ssh-stdio or legacy SSH keys
    const onDiskRaw = readFileSync(store.knownHostsPath, 'utf8');
    assert.equal(onDiskRaw.includes('ssh-stdio'), false);
    assert.equal(onDiskRaw.includes('sshAlias'), false);
    assert.equal(onDiskRaw.includes('remoteShell'), false);
    const onDiskV2 = JSON.parse(onDiskRaw);
    assert.equal(onDiskV2.schemaVersion, 2);
    assert.equal(onDiskV2.hosts.length, 3);

    // 3. Verify lossless preservation of every critical non-SSH field on every host
    const dcEntry = migrated.find((h) => h.hostId === dc1.hostId);
    assert.ok(dcEntry);
    assert.equal(dcEntry.displayName, 'SERVER-01');
    assert.equal(dcEntry.publicKeyPem, dc1.publicKeyPem);
    assert.equal(dcEntry.defaultMode, 'turbo');
    assert.equal(dcEntry.pairedAt, '2026-02-01T10:10:00.000Z');
    assert.equal(dcEntry.transport.kind, 'https-mtls');
    assert.equal(dcEntry.transport.endpoint, 'https://192.0.2.10:8443');
    assert.equal(dcEntry.transport.certFingerprintSha256, 'c'.repeat(64));
    assert.equal(dcEntry.fallbackTransports, undefined);
    assert.equal(dcEntry.transports?.length, 1);
    assert.deepEqual(dcEntry.transportOrder, [...DEFAULT_TRANSPORT_ORDER]);

    // 4. Subsequent loads are idempotent and never overwrite or duplicate backups
    const diskSnapshotAfterFirstLoad = readFileSync(store.knownHostsPath, 'utf8');
    const secondLoad = store.loadKnownHosts();
    assert.equal(secondLoad.length, 3);
    assert.equal(readFileSync(store.knownHostsPath, 'utf8'), diskSnapshotAfterFirstLoad);
    assert.equal(readFileSync(store.knownHostsBackupPath, 'utf8'), v1RawJson);
    assert.equal(
      readdirSync(dir).filter(
        (f) => f.startsWith('known-hosts.pre-ssh-removal.') && f.endsWith('.bak.json'),
      ).length,
      1,
    );

    // 5. Existing permanent turbo lease & local Ed25519 identity remain intact
    const leasesAfter = store.loadLeases();
    assert.equal(leasesAfter.length, 1);
    assert.equal(leasesAfter[0].leaseId, permLease.leaseId);
    assert.equal(leasesAfter[0].expiresAt, null);
    assert.equal(leasesAfter[0].maxMode, 'turbo');
    const identityAfter = store.loadOrCreateIdentity();
    assert.equal(identityAfter.hostId, localIdentity.hostId);
    assert.equal(identityAfter.publicKeyPem, localIdentity.publicKeyPem);
  });

  it('promotes the first remaining transport on v2 entries whose primary transport is ssh-stdio and strips legacy SSH keys', () => {
    const dir = makeTmpDir('ag-kh-promote-');
    const store = new LocalHubStore(dir);
    const kp = generateEd25519KeyPair();

    const v2Fixture = {
      schemaVersion: 2,
      hosts: [
        {
          hostId: kp.hostId,
          displayName: 'PRIMARY-SSH-HOST',
          publicKeyPem: kp.publicKeyPem,
          sshAlias: 'legacy-top-alias',
          remoteShell: 'posix',
          remoteNodePath: '/usr/bin/node',
          remoteHostScript: '/opt/host.mjs',
          transport: {
            kind: 'ssh-stdio',
            endpoint: 'ops@primary-ssh.local',
            sshAlias: 'primary-ssh',
            remoteShell: 'posix',
          },
          transports: [
            { kind: 'ssh-stdio', endpoint: 'ops@primary-ssh.local', sshAlias: 'primary-ssh' },
            {
              kind: 'overlay-https',
              endpoint: 'https://100.64.0.55:8443',
              sshAlias: 'stray-key',
            },
          ],
          fallbackTransports: [
            { kind: 'https-mtls', endpoint: 'https://192.0.2.55:8443', remoteShell: 'posix' },
          ],
          transportOrder: ['ssh-stdio', 'overlay-https', 'https-mtls'],
          pairedAt: '2026-06-01T00:00:00.000Z',
        },
      ],
    };
    const raw = JSON.stringify(v2Fixture, null, 2) + '\n';
    writeFileSync(store.knownHostsPath, raw, 'utf8');

    const hosts = store.loadKnownHosts();
    assert.equal(hosts.length, 1);
    const entry = hosts[0];
    assert.equal(entry.transport.kind, 'overlay-https');
    assert.equal(entry.transport.endpoint, 'https://100.64.0.55:8443');
    assert.deepEqual(
      entry.transports.map((t) => t.kind),
      ['overlay-https', 'https-mtls'],
    );
    assert.deepEqual(entry.transportOrder, ['overlay-https', 'https-mtls']);

    // Already v2 -> only pre-ssh-removal backup is written, no v1 backup and no quarantine file
    assert.equal(existsSync(store.knownHostsBackupPath), false);
    const files = readdirSync(dir);
    const preBackups = files.filter(
      (f) => f.startsWith('known-hosts.pre-ssh-removal.') && f.endsWith('.bak.json'),
    );
    assert.equal(preBackups.length, 1);
    assert.equal(readFileSync(join(dir, preBackups[0]), 'utf8'), raw);
    assert.equal(
      files.some((f) => f.startsWith('known-hosts.ssh-only-quarantine.')),
      false,
    );

    const diskText = readFileSync(store.knownHostsPath, 'utf8');
    for (const forbidden of ['ssh-stdio', 'sshAlias', 'remoteShell', 'remoteNodePath', 'remoteHostScript']) {
      assert.equal(diskText.includes(forbidden), false, `Expected ${forbidden} stripped from disk`);
    }
  });

  it('drops cachedCard when it references ssh-stdio while preserving cachedCard without ssh-stdio', () => {
    const dir = makeTmpDir('ag-kh-cached-card-');
    const store = new LocalHubStore(dir);
    const staleKp = generateEd25519KeyPair();
    const diagKp = generateEd25519KeyPair();
    const cleanKp = generateEd25519KeyPair();
    const nowIso = '2026-06-01T00:00:00.000Z';

    const makeCard = (kp, extra) =>
      signHostCard(
        {
          schemaVersion: 1,
          hostId: kp.hostId,
          displayName: 'card-host',
          publicKeyPem: kp.publicKeyPem,
          daemonVersion: '4.9.0',
          resources: {
            platform: 'linux',
            arch: 'x64',
            cpuCount: 4,
            memoryBytes: 8 * 1024 ** 3,
            freeMemoryBytes: 4 * 1024 ** 3,
          },
          drivers: [],
          transports: [{ kind: 'https-mtls', endpoint: 'https://192.0.2.20:8443' }],
          workspaces: [],
          maxAllowedMode: 'sandbox_auto',
          activeSessions: 0,
          pendingCreations: 0,
          issuedAt: nowIso,
          ...extra,
        },
        kp.privateKeyPem,
      );

    const v2Fixture = {
      schemaVersion: 2,
      hosts: [
        {
          hostId: staleKp.hostId,
          displayName: 'STALE-CARD-TRANSPORT',
          publicKeyPem: staleKp.publicKeyPem,
          transport: { kind: 'https-mtls', endpoint: 'https://192.0.2.21:8443' },
          pairedAt: nowIso,
          cachedCard: makeCard(staleKp, {
            transports: [
              { kind: 'https-mtls', endpoint: 'https://192.0.2.21:8443' },
              { kind: 'ssh-stdio', endpoint: 'stale-box' },
            ],
          }),
        },
        {
          hostId: diagKp.hostId,
          displayName: 'STALE-CARD-DIAG',
          publicKeyPem: diagKp.publicKeyPem,
          transport: { kind: 'https-mtls', endpoint: 'https://192.0.2.22:8443' },
          pairedAt: nowIso,
          cachedCard: makeCard(diagKp, {
            transportDiagnostics: [{ transport: 'ssh-stdio', healthy: false }],
          }),
        },
        {
          hostId: cleanKp.hostId,
          displayName: 'CLEAN-CARD',
          publicKeyPem: cleanKp.publicKeyPem,
          transport: { kind: 'https-mtls', endpoint: 'https://192.0.2.23:8443' },
          pairedAt: nowIso,
          cachedCard: makeCard(cleanKp, {}),
        },
      ],
    };
    writeFileSync(store.knownHostsPath, JSON.stringify(v2Fixture, null, 2) + '\n', 'utf8');

    const hosts = store.loadKnownHosts();
    assert.equal(hosts.length, 3);
    assert.equal(hosts.find((h) => h.hostId === staleKp.hostId)?.cachedCard, undefined);
    assert.equal(hosts.find((h) => h.hostId === diagKp.hostId)?.cachedCard, undefined);
    assert.ok(hosts.find((h) => h.hostId === cleanKp.hostId)?.cachedCard);
  });

  it('quarantines SSH-only entries into known-hosts.ssh-only-quarantine.<ts>.json while keeping non-SSH hosts', () => {
    const dir = makeTmpDir('ag-kh-quarantine-');
    const store = new LocalHubStore(dir);
    const sshOnlyKp = generateEd25519KeyPair();
    const dualKp = generateEd25519KeyPair();

    const sshOnlyRaw = {
      hostId: sshOnlyKp.hostId,
      displayName: 'SSH-ONLY-BOX',
      publicKeyPem: sshOnlyKp.publicKeyPem,
      transport: { kind: 'ssh-stdio', endpoint: 'ops@ssh-only.local', sshAlias: 'ssh-only' },
      pairedAt: '2026-06-01T00:00:00.000Z',
    };
    const v2Fixture = {
      schemaVersion: 2,
      hosts: [
        sshOnlyRaw,
        {
          hostId: dualKp.hostId,
          displayName: 'DUAL-BOX',
          publicKeyPem: dualKp.publicKeyPem,
          transport: { kind: 'ssh-stdio', endpoint: 'ops@dual.local' },
          fallbackTransports: [{ kind: 'relay-wss-e2ee', endpoint: 'wss://broker.example/v1/relay/ws' }],
          pairedAt: '2026-06-01T00:00:00.000Z',
        },
      ],
    };
    writeFileSync(store.knownHostsPath, JSON.stringify(v2Fixture, null, 2) + '\n', 'utf8');

    const hosts = store.loadKnownHosts();
    assert.equal(hosts.length, 1);
    assert.equal(hosts[0].hostId, dualKp.hostId);
    assert.equal(hosts[0].transport.kind, 'relay-wss-e2ee');

    const quarantineFiles = readdirSync(dir).filter(
      (f) => f.startsWith('known-hosts.ssh-only-quarantine.') && f.endsWith('.json'),
    );
    assert.equal(quarantineFiles.length, 1);
    const quarantineDoc = JSON.parse(readFileSync(join(dir, quarantineFiles[0]), 'utf8'));
    assert.equal(quarantineDoc.schemaVersion, 1);
    assert.equal(typeof quarantineDoc.quarantinedAt, 'string');
    assert.equal(typeof quarantineDoc.reason, 'string');
    assert.match(quarantineDoc.reason, /ssh-stdio/);
    assert.deepEqual(quarantineDoc.hosts, [sshOnlyRaw]);
  });
});
