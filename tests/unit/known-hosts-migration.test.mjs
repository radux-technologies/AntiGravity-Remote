import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  createCapabilityLease,
  DEFAULT_TRANSPORT_ORDER,
  generateEd25519KeyPair,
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

describe('LocalHubStore Non-Destructive known-hosts.json Schema v1 -> v2 Migration', () => {
  it('atomically creates known-hosts.v1.bak.json, preserves all RDX fleet fields losslessly, and keeps leases.json & identity untouched', () => {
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

    // 1. Atomic v1 backup exists and matches exact v1 bytes
    assert.equal(existsSync(store.knownHostsBackupPath), true);
    assert.equal(readFileSync(store.knownHostsBackupPath, 'utf8'), v1RawJson);

    // 2. Disk known-hosts.json is now schemaVersion: 2
    const onDiskV2 = JSON.parse(readFileSync(store.knownHostsPath, 'utf8'));
    assert.equal(onDiskV2.schemaVersion, 2);
    assert.equal(onDiskV2.hosts.length, 3);

    // 3. Verify lossless preservation of every critical field on every host
    const dcEntry = migrated.find((h) => h.hostId === dc1.hostId);
    assert.ok(dcEntry);
    assert.equal(dcEntry.displayName, 'SERVER-01');
    assert.equal(dcEntry.publicKeyPem, dc1.publicKeyPem);
    assert.equal(dcEntry.defaultMode, 'turbo');
    assert.equal(dcEntry.pairedAt, '2026-02-01T10:10:00.000Z');
    assert.equal(dcEntry.transport.kind, 'https-mtls');
    assert.equal(dcEntry.transport.endpoint, 'https://192.0.2.10:8443');
    assert.equal(dcEntry.transport.certFingerprintSha256, 'c'.repeat(64));
    assert.equal(dcEntry.fallbackTransports?.length, 1);
    assert.equal(dcEntry.fallbackTransports?.[0]?.sshAlias, 'server-01');
    assert.equal(dcEntry.fallbackTransports?.[0]?.remoteShell, 'win-pwsh');
    assert.equal(dcEntry.transports?.length, 2);
    assert.deepEqual(dcEntry.transportOrder, [...DEFAULT_TRANSPORT_ORDER]);

    // 4. Subsequent loads are idempotent and never overwrite the v1 backup
    const diskSnapshotAfterFirstLoad = readFileSync(store.knownHostsPath, 'utf8');
    const secondLoad = store.loadKnownHosts();
    assert.equal(secondLoad.length, 3);
    assert.equal(readFileSync(store.knownHostsPath, 'utf8'), diskSnapshotAfterFirstLoad);
    assert.equal(readFileSync(store.knownHostsBackupPath, 'utf8'), v1RawJson);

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
});
