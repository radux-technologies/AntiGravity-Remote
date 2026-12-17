import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  createCapabilityLease,
  DEFAULT_TRANSPORT_ORDER,
  generateEd25519KeyPair,
  KnownHostEntrySchema,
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

describe('LocalHubStore Non-Destructive known-hosts.json Schema v1 -> v2 Migration & Strict R2 Rejection', () => {
  it('atomically creates known-hosts.v1.bak.json, preserves all valid fleet fields & fallbacks, and keeps leases.json & identity untouched', () => {
    const dir = makeTmpDir('ag-kh-migration-');
    const store = new LocalHubStore(dir);
    const localIdentity = store.loadOrCreateIdentity();

    const winPc1 = generateEd25519KeyPair();
    const lnvLap1 = generateEd25519KeyPair();
    const dc1 = generateEd25519KeyPair();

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
              kind: 'relay-wss-e2ee',
              endpoint: 'wss://relay.example/v1/relay/ws?hostId=' + winPc1.hostId,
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
              kind: 'overlay-https',
              endpoint: 'https://server-01.tailnet.internal:8443',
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

    const migrated = store.loadKnownHosts();
    assert.equal(migrated.length, 3);

    assert.equal(existsSync(store.knownHostsBackupPath), true);
    assert.equal(readFileSync(store.knownHostsBackupPath, 'utf8'), v1RawJson);

    const onDiskV2 = JSON.parse(readFileSync(store.knownHostsPath, 'utf8'));
    assert.equal(onDiskV2.schemaVersion, 2);
    assert.equal(onDiskV2.hosts.length, 3);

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
    assert.equal(dcEntry.fallbackTransports?.[0].kind, 'overlay-https');
    assert.equal(dcEntry.transports?.length, 2);
    assert.deepEqual(dcEntry.transportOrder, [...DEFAULT_TRANSPORT_ORDER]);

    // Subsequent loads are idempotent
    const diskSnapshotAfterFirstLoad = readFileSync(store.knownHostsPath, 'utf8');
    const secondLoad = store.loadKnownHosts();
    assert.equal(secondLoad.length, 3);
    assert.equal(readFileSync(store.knownHostsPath, 'utf8'), diskSnapshotAfterFirstLoad);
    assert.equal(readFileSync(store.knownHostsBackupPath, 'utf8'), v1RawJson);

    // Leases & identity untouched
    const leasesAfter = store.loadLeases();
    assert.equal(leasesAfter.length, 1);
    assert.equal(leasesAfter[0].leaseId, permLease.leaseId);
    const identityAfter = store.loadOrCreateIdentity();
    assert.equal(identityAfter.hostId, localIdentity.hostId);
  });

  it('strictly rejects ssh-stdio entries and legacy SSH keys in R2 without creating migration/quarantine files, while still preserving valid sibling entries', () => {
    const dir = makeTmpDir('ag-kh-r2-strict-');
    const store = new LocalHubStore(dir);
    const legacyKp = generateEd25519KeyPair();
    const staleCardKp = generateEd25519KeyPair();
    const validKp = generateEd25519KeyPair();
    const nowIso = '2026-06-01T00:00:00.000Z';

    const legacyEntry = {
      hostId: legacyKp.hostId,
      displayName: 'LEGACY-SSH',
      publicKeyPem: legacyKp.publicKeyPem,
      transport: { kind: 'ssh-stdio', endpoint: 'ops@legacy.local' },
      pairedAt: nowIso,
    };
    assert.equal(KnownHostEntrySchema.safeParse(legacyEntry).success, false);

    const legacyKeyEntry = {
      hostId: validKp.hostId,
      displayName: 'LEGACY-KEY',
      publicKeyPem: validKp.publicKeyPem,
      transport: { kind: 'https-mtls', endpoint: 'https://192.0.2.1:8443', sshAlias: 'legacy' },
      pairedAt: nowIso,
    };
    assert.equal(KnownHostEntrySchema.safeParse(legacyKeyEntry).success, false);

    const staleCard = signHostCard(
      {
        schemaVersion: 1,
        hostId: staleCardKp.hostId,
        displayName: 'STALE-CARD',
        publicKeyPem: staleCardKp.publicKeyPem,
        daemonVersion: '4.9.0',
        resources: {
          platform: 'linux',
          arch: 'x64',
          cpuCount: 4,
          memoryBytes: 8 * 1024 ** 3,
          freeMemoryBytes: 4 * 1024 ** 3,
        },
        drivers: [],
        transports: [
          { kind: 'https-mtls', endpoint: 'https://192.0.2.21:8443' },
          { kind: 'ssh-stdio', endpoint: 'stale-box' },
        ],
        workspaces: [],
        maxAllowedMode: 'sandbox_auto',
        activeSessions: 0,
        pendingCreations: 0,
        issuedAt: nowIso,
      },
      staleCardKp.privateKeyPem,
    );

    const v2Fixture = {
      schemaVersion: 2,
      hosts: [
        legacyEntry,
        {
          hostId: staleCardKp.hostId,
          displayName: 'STALE-CARD',
          publicKeyPem: staleCardKp.publicKeyPem,
          transport: { kind: 'https-mtls', endpoint: 'https://192.0.2.21:8443' },
          pairedAt: nowIso,
          cachedCard: staleCard,
        },
        {
          hostId: validKp.hostId,
          displayName: 'VALID-BOX',
          publicKeyPem: validKp.publicKeyPem,
          transport: { kind: 'https-mtls', endpoint: 'https://192.0.2.22:8443' },
          pairedAt: nowIso,
        },
      ],
    };
    writeFileSync(store.knownHostsPath, JSON.stringify(v2Fixture, null, 2) + '\n', 'utf8');

    const loaded = store.loadKnownHosts();
    assert.deepEqual(
      loaded.map((h) => h.hostId),
      [staleCardKp.hostId, validKp.hostId],
    );
    assert.equal(loaded[0].cachedCard, undefined);

    const files = readdirSync(dir);
    assert.equal(
      files.some((f) => f.startsWith('known-hosts.pre-ssh-removal.') || f.startsWith('known-hosts.ssh-only-quarantine.')),
      false,
    );
  });
});
