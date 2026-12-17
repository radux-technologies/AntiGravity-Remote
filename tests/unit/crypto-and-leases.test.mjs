import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { createConnection } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  AgentToolInputSchemas,
  attenuateCapabilityLease,
  canonicalJson,
  connectLocalIpcClient,
  createAutoEnrolledLease,
  createCapabilityLease,
  createLocalIpcServer,
  createPairingToken,
  decodePairingToken,
  DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC,
  deriveHostId,
  deriveIpcEndpointPath,
  encodeNdjsonLine,
  encodePairingToken,
  generateEd25519KeyPair,
  hardenOwnerOnlyAcl,
  hashLease,
  KnownHostEntrySchema,
  MAX_FINITE_LEASE_TTL_SEC,
  probeIpcEndpoint,
  signApprovalDecision,
  signHostCard,
  UiToolInputSchemas,
  verifyApprovalDecision,
  verifyCapabilityLease,
  verifyHostCard,
  verifyPairingToken,
  writeFileAtomic,
} from '../../packages/protocol/dist/index.js';

const tempDirs = [];
function makeTmpDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe('Ed25519 identity, canonical JSON, HostCard & PairingToken', () => {
  it('canonicalJson produces identical output regardless of key order', () => {
    const a = { b: 2, a: 1, nested: { z: true, m: [3, { y: 'y', x: 'x' }] }, ignored: undefined };
    const b = { nested: { m: [3, { x: 'x', y: 'y' }], z: true }, a: 1, b: 2 };
    assert.equal(canonicalJson(a), canonicalJson(b));
  });

  it('signs and verifies HostCard and rejects tampering or wrong pinned key', () => {
    const kp = generateEd25519KeyPair();
    const other = generateEd25519KeyPair();
    assert.equal(kp.hostId, deriveHostId(kp.publicKeyPem));
    assert.match(kp.hostId, /^[a-f0-9]{16}$/);

    const card = signHostCard(
      {
        schemaVersion: 1,
        hostId: kp.hostId,
        displayName: 'build-box-01',
        publicKeyPem: kp.publicKeyPem,
        daemonVersion: '1.0.0',
        resources: {
          platform: 'linux',
          arch: 'x64',
          cpuCount: 16,
          memoryBytes: 32 * 1024 ** 3,
          freeMemoryBytes: 20 * 1024 ** 3,
        },
        drivers: [
          {
            kind: 'agy-acp',
            version: '1.5.23',
            available: true,
            capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
          },
        ],
        transports: [{ kind: 'https-mtls', endpoint: 'https://build-box-01.local:8443' }],
        workspaces: [],
        maxAllowedMode: 'sandbox_auto',
        activeSessions: 0,
        pendingCreations: 0,
        issuedAt: new Date().toISOString(),
      },
      kp.privateKeyPem,
    );

    const okRes = verifyHostCard(card);
    assert.equal(okRes.valid, true);
    assert.equal(okRes.strippedSshStdio, undefined);
    assert.equal(verifyHostCard(card, kp.publicKeyPem).valid, true);
    assert.equal(verifyHostCard(card, other.publicKeyPem).valid, false);

    const tampered = { ...card, displayName: 'evil-box' };
    assert.equal(verifyHostCard(tampered).valid, false);
  });

  it('verifyHostCard R1 verify-then-strip tolerates signed legacy ssh-stdio entries and rejects tampered, wrong-key, malformed, or unknown transports', () => {
    const kp = generateEd25519KeyPair();
    const other = generateEd25519KeyPair();
    const nowIso = new Date().toISOString();
    const baseCard = {
      schemaVersion: 1,
      hostId: kp.hostId,
      displayName: 'legacy-peer-01',
      publicKeyPem: kp.publicKeyPem,
      daemonVersion: '4.9.0',
      resources: {
        platform: 'linux',
        arch: 'x64',
        cpuCount: 8,
        memoryBytes: 16 * 1024 ** 3,
        freeMemoryBytes: 8 * 1024 ** 3,
      },
      drivers: [],
      workspaces: [],
      maxAllowedMode: 'sandbox_auto',
      activeSessions: 0,
      pendingCreations: 0,
      issuedAt: nowIso,
    };

    // 1. Valid legacy card with ssh-stdio in transports[] and transportDiagnostics[]
    const legacyCard = signHostCard(
      {
        ...baseCard,
        transports: [
          { kind: 'https-mtls', endpoint: 'https://legacy-peer-01.local:8443' },
          { kind: 'ssh-stdio', endpoint: 'ops@legacy-peer-01.local' },
        ],
        transportDiagnostics: [
          { transport: 'https-mtls', healthy: true, rttMs: 12 },
          { transport: 'ssh-stdio', healthy: false, lastError: 'deprecated' },
        ],
      },
      kp.privateKeyPem,
    );
    const verified = verifyHostCard(legacyCard, kp.publicKeyPem);
    assert.equal(verified.valid, true);
    assert.equal(verified.strippedSshStdio, true);
    assert.deepEqual(verified.card?.transports, [
      { kind: 'https-mtls', endpoint: 'https://legacy-peer-01.local:8443' },
    ]);
    assert.deepEqual(verified.card?.transportDiagnostics, [
      { transport: 'https-mtls', healthy: true, rttMs: 12 },
    ]);

    // Wrong pinned key fails
    assert.equal(verifyHostCard(legacyCard, other.publicKeyPem).valid, false);

    // 2. Tampered legacy card fails (both non-transport field and ssh-stdio endpoint covered by original signature)
    assert.equal(verifyHostCard({ ...legacyCard, displayName: 'spoofed' }, kp.publicKeyPem).valid, false);
    assert.equal(
      verifyHostCard(
        {
          ...legacyCard,
          transports: [
            { kind: 'https-mtls', endpoint: 'https://legacy-peer-01.local:8443' },
            { kind: 'ssh-stdio', endpoint: 'attacker@evil.local' },
          ],
        },
        kp.publicKeyPem,
      ).valid,
      false,
    );

    // 3. Malformed ssh-stdio entries fail even when validly signed
    for (const badEntry of [
      { kind: 'ssh-stdio', endpoint: '' },
      { kind: 'ssh-stdio' },
      { kind: 'ssh-stdio', endpoint: 12345 },
      { kind: 'ssh-stdio', endpoint: null },
    ]) {
      const malformedCard = signHostCard(
        { ...baseCard, transports: [badEntry] },
        kp.privateKeyPem,
      );
      const res = verifyHostCard(malformedCard, kp.publicKeyPem);
      assert.equal(res.valid, false, `Expected malformed entry ${JSON.stringify(badEntry)} to fail`);
    }

    // 4. Unknown transport kind fails even when validly signed (alone or alongside ssh-stdio)
    const unknownCard = signHostCard(
      {
        ...baseCard,
        transports: [{ kind: 'telnet-raw', endpoint: 'legacy-peer-01:23' }],
      },
      kp.privateKeyPem,
    );
    assert.equal(verifyHostCard(unknownCard, kp.publicKeyPem).valid, false);

    const mixedUnknownCard = signHostCard(
      {
        ...baseCard,
        transports: [
          { kind: 'ssh-stdio', endpoint: 'legacy-peer-01' },
          { kind: 'ftp-legacy', endpoint: 'ftp://legacy-peer-01' },
        ],
      },
      kp.privateKeyPem,
    );
    assert.equal(verifyHostCard(mixedUnknownCard, kp.publicKeyPem).valid, false);
  });

  it('creates, encodes, decodes, verifies PairingToken and rejects expiry/tampering', () => {
    const kp = generateEd25519KeyPair();
    const now = Date.now();
    const token = createPairingToken({
      displayName: 'gpu-node',
      publicKeyPem: kp.publicKeyPem,
      privateKeyPem: kp.privateKeyPem,
      endpoints: [{ kind: 'https-mtls', endpoint: 'https://10.0.0.12:8443' }],
      ttlSec: 300,
      nowMs: now,
    });

    const encoded = encodePairingToken(token);
    assert.ok(encoded.startsWith('agrp1.'));
    const decoded = decodePairingToken(encoded);
    assert.equal(verifyPairingToken(decoded, now + 60_000).valid, true);
    assert.equal(verifyPairingToken(decoded, now + 301_000).valid, false);

    const tampered = { ...decoded, displayName: 'spoofed' };
    assert.equal(verifyPairingToken(tampered, now + 1000).valid, false);
  });
});

describe('CapabilityLease verification & strict attenuation', () => {
  it('enforces humanAuthorized=true for turbo leases and rejects tampering/expiry', () => {
    const issuer = generateEd25519KeyPair();
    const target = generateEd25519KeyPair();
    const now = Date.now();

    assert.throws(
      () =>
        createCapabilityLease({
          issuerPublicKeyPem: issuer.publicKeyPem,
          issuerPrivateKeyPem: issuer.privateKeyPem,
          subjectHostId: target.hostId,
          humanAuthorized: false,
          allowedWorkspaces: ['app'],
          maxMode: 'turbo',
          nowMs: now,
        }),
      /humanAuthorized=true/,
    );

    const lease = createCapabilityLease({
      issuerPublicKeyPem: issuer.publicKeyPem,
      issuerPrivateKeyPem: issuer.privateKeyPem,
      subjectHostId: target.hostId,
      humanAuthorized: true,
      allowedWorkspaces: ['app', 'lib'],
      allowedIsolations: ['worktree', 'folder'],
      maxMode: 'turbo',
      maxDepth: 6,
      maxMessagesPerHour: 80,
      maxArtifactBytes: 2 * 1024 * 1024,
      ttlSec: 900,
      nowMs: now,
    });

    assert.equal(
      verifyCapabilityLease(lease, {
        expectedSubjectHostId: target.hostId,
        expectedIssuerPublicKeyPem: issuer.publicKeyPem,
        nowMs: now + 10_000,
      }).valid,
      true,
    );
    assert.equal(
      verifyCapabilityLease(lease, { expectedSubjectHostId: 'deadbeefdeadbeef', nowMs: now }).valid,
      false,
    );
    assert.equal(verifyCapabilityLease(lease, { nowMs: now + 901_000 }).valid, false);
  });

  it('attenuates leases cleanly with parentLeaseHash and rejects every widening vector', () => {
    const rootKp = generateEd25519KeyPair();
    const hopKp = generateEd25519KeyPair();
    const targetKp = generateEd25519KeyPair();
    const now = Date.now();

    const parent = createCapabilityLease({
      issuerPublicKeyPem: rootKp.publicKeyPem,
      issuerPrivateKeyPem: rootKp.privateKeyPem,
      subjectHostId: targetKp.hostId,
      humanAuthorized: false,
      allowedWorkspaces: ['repo-a', 'repo-b'],
      allowedIsolations: ['worktree'],
      maxMode: 'sandbox_auto',
      maxDepth: 5,
      maxMessagesPerHour: 100,
      maxArtifactBytes: 2 * 1024 * 1024,
      ttlSec: 3600,
      nowMs: now,
    });

    const child = attenuateCapabilityLease(
      parent,
      {
        allowedWorkspaces: ['repo-a'],
        allowedIsolations: ['worktree'],
        maxMode: 'bridged',
        maxDepth: 3,
        maxMessagesPerHour: 40,
        maxArtifactBytes: 512 * 1024,
        expiresAt: new Date(now + 1800_000).toISOString(),
        nowMs: now + 1000,
      },
      hopKp,
    );

    assert.equal(child.parentLeaseHash, hashLease(parent));
    assert.equal(verifyCapabilityLease(child, { nowMs: now + 2000 }).valid, true);

    // Every widening attempt MUST throw
    assert.throws(
      () => attenuateCapabilityLease(parent, { allowedWorkspaces: ['repo-c'], nowMs: now + 1000 }, hopKp),
      /workspace/,
    );
    assert.throws(
      () => attenuateCapabilityLease(parent, { allowedIsolations: ['folder'], nowMs: now + 1000 }, hopKp),
      /isolation/,
    );
    assert.throws(
      () => attenuateCapabilityLease(parent, { maxMode: 'turbo', nowMs: now + 1000 }, hopKp),
      /maxMode/,
    );
    assert.throws(
      () => attenuateCapabilityLease(parent, { maxDepth: 6, nowMs: now + 1000 }, hopKp),
      /maxDepth/,
    );
    assert.throws(
      () => attenuateCapabilityLease(parent, { maxMessagesPerHour: 101, nowMs: now + 1000 }, hopKp),
      /maxMessagesPerHour/,
    );
    assert.throws(
      () => attenuateCapabilityLease(parent, { maxArtifactBytes: 4 * 1024 * 1024, nowMs: now + 1000 }, hopKp),
      /maxArtifactBytes/,
    );
    assert.throws(
      () =>
        attenuateCapabilityLease(
          parent,
          { expiresAt: new Date(now + 7200_000).toISOString(), nowMs: now + 1000 },
          hopKp,
        ),
      /expiresAt/,
    );
    assert.throws(
      () => attenuateCapabilityLease(parent, { humanAuthorized: true, nowMs: now + 1000 }, hopKp),
      /humanAuthorized/,
    );
  });

  it('signs and verifies human ApprovalDecision receipts', () => {
    const kp = generateEd25519KeyPair();
    const dec = signApprovalDecision(
      {
        schemaVersion: 1,
        approvalId: 'apr_123',
        hostId: '0123456789abcdef',
        sessionId: 'sess_1',
        decision: 'approve',
        optionId: 'allow_once',
        actor: 'human_cli',
        signerHostId: kp.hostId,
        signerPublicKeyPem: kp.publicKeyPem,
        decidedAt: new Date().toISOString(),
      },
      kp.privateKeyPem,
    );
    assert.equal(verifyApprovalDecision(dec, kp.publicKeyPem).valid, true);
    assert.equal(verifyApprovalDecision({ ...dec, decision: 'deny' }, kp.publicKeyPem).valid, false);
  });

  it('supports permanent non-expiring leases (expiresAt: null) across all modes and prevents finite->permanent widening', () => {
    const issuer = generateEd25519KeyPair();
    const hop = generateEd25519KeyPair();
    const target = generateEd25519KeyPair();
    const now = Date.now();
    const centuryLater = now + 100 * 365 * 24 * 60 * 60 * 1000;

    // Permanent via ttlSec: 0 and permanent: true across all 3 modes
    const permBridged = createCapabilityLease({
      issuerPublicKeyPem: issuer.publicKeyPem,
      issuerPrivateKeyPem: issuer.privateKeyPem,
      subjectHostId: target.hostId,
      humanAuthorized: false,
      allowedWorkspaces: ['*'],
      allowedIsolations: ['worktree', 'folder', 'none'],
      maxMode: 'bridged',
      ttlSec: 0,
      nowMs: now,
    });
    assert.equal(permBridged.expiresAt, null);
    assert.equal(verifyCapabilityLease(permBridged, { nowMs: centuryLater }).valid, true);

    const permSandbox = createCapabilityLease({
      issuerPublicKeyPem: issuer.publicKeyPem,
      issuerPrivateKeyPem: issuer.privateKeyPem,
      subjectHostId: target.hostId,
      humanAuthorized: false,
      allowedWorkspaces: ['*'],
      allowedIsolations: ['worktree', 'folder', 'none'],
      maxMode: 'sandbox_auto',
      permanent: true,
      nowMs: now,
    });
    assert.equal(permSandbox.expiresAt, null);
    assert.equal(verifyCapabilityLease(permSandbox, { nowMs: centuryLater }).valid, true);

    const permTurbo = createCapabilityLease({
      issuerPublicKeyPem: issuer.publicKeyPem,
      issuerPrivateKeyPem: issuer.privateKeyPem,
      subjectHostId: target.hostId,
      humanAuthorized: true,
      allowedWorkspaces: ['*'],
      allowedIsolations: ['worktree', 'folder', 'none'],
      maxMode: 'turbo',
      maxDepth: 0,
      maxMessagesPerHour: 0,
      maxArtifactBytes: 0,
      permanent: true,
      nowMs: now,
    });
    assert.equal(permTurbo.expiresAt, null);
    assert.equal(permTurbo.maxDepth, 0);
    assert.equal(permTurbo.maxMessagesPerHour, 0);
    assert.equal(permTurbo.maxArtifactBytes, 0);
    assert.equal(
      verifyCapabilityLease(permTurbo, {
        expectedSubjectHostId: target.hostId,
        expectedIssuerPublicKeyPem: issuer.publicKeyPem,
        nowMs: centuryLater,
      }).valid,
      true,
    );

    // Tampering expiresAt invalidates signature
    assert.equal(verifyCapabilityLease({ ...permTurbo, expiresAt: new Date(centuryLater).toISOString() }, { nowMs: now }).valid, false);

    // Permanent parent can attenuate to permanent OR finite, and wildcard workspace -> specific workspace, and 0 caps -> finite caps
    const childPerm = attenuateCapabilityLease(
      permTurbo,
      { allowedWorkspaces: ['repo-a'], maxMode: 'sandbox_auto', nowMs: now + 1000 },
      hop,
    );
    assert.equal(childPerm.expiresAt, null);
    assert.equal(childPerm.maxDepth, 0);
    assert.equal(childPerm.maxMessagesPerHour, 0);
    assert.equal(childPerm.maxArtifactBytes, 0);
    assert.equal(verifyCapabilityLease(childPerm, { nowMs: centuryLater }).valid, true);

    const childFinite = attenuateCapabilityLease(
      permTurbo,
      {
        allowedWorkspaces: ['repo-a'],
        maxDepth: 4,
        maxMessagesPerHour: 50,
        maxArtifactBytes: 64 * 1024,
        expiresAt: new Date(now + 3600_000).toISOString(),
        nowMs: now + 1000,
      },
      hop,
    );
    assert.notEqual(childFinite.expiresAt, null);
    assert.equal(childFinite.maxDepth, 4);
    assert.equal(verifyCapabilityLease(childFinite, { nowMs: now + 2000 }).valid, true);
    assert.equal(verifyCapabilityLease(childFinite, { nowMs: now + 3700_000 }).valid, false);

    // Finite parent CANNOT widen back to permanent (null) or unlimited (0) caps!
    assert.throws(
      () => attenuateCapabilityLease(childFinite, { expiresAt: null, nowMs: now + 2000 }, hop),
      /permanent|expiresAt/i,
    );
    assert.throws(
      () => attenuateCapabilityLease(childFinite, { maxDepth: 0, nowMs: now + 2000 }, hop),
      /maxDepth|unlimited/i,
    );
    assert.throws(
      () => attenuateCapabilityLease(childFinite, { maxMessagesPerHour: 0, nowMs: now + 2000 }, hop),
      /maxMessagesPerHour|unlimited/i,
    );
    assert.throws(
      () => attenuateCapabilityLease(childFinite, { maxArtifactBytes: 0, nowMs: now + 2000 }, hop),
      /maxArtifactBytes|unlimited/i,
    );

    // Finite maxDepth > 10 is still rejected (only 0 is unlimited)
    assert.throws(
      () =>
        createCapabilityLease({
          issuerPublicKeyPem: issuer.publicKeyPem,
          issuerPrivateKeyPem: issuer.privateKeyPem,
          subjectHostId: target.hostId,
          humanAuthorized: false,
          allowedWorkspaces: ['*'],
          maxMode: 'bridged',
          maxDepth: 11,
        }),
      /maxDepth/i,
    );
  });

  it('supports 1-year (31_536_000s) finite leases, createAutoEnrolledLease, attenuation, and rejects ttlSec > 31_536_000', () => {
    const issuer = generateEd25519KeyPair();
    const hop = generateEd25519KeyPair();
    const target = generateEd25519KeyPair();
    const now = Date.UTC(2026, 0, 1, 0, 0, 0);

    assert.equal(DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC, 31_536_000);
    assert.equal(MAX_FINITE_LEASE_TTL_SEC, 31_536_000);

    // Mint 1-year finite lease and verify across 364 days + expiry after 365 days
    const oneYearLease = createCapabilityLease({
      issuerPublicKeyPem: issuer.publicKeyPem,
      issuerPrivateKeyPem: issuer.privateKeyPem,
      subjectHostId: target.hostId,
      humanAuthorized: false,
      allowedWorkspaces: ['repo-a', 'repo-b'],
      allowedIsolations: ['worktree', 'folder'],
      maxMode: 'sandbox_auto',
      ttlSec: MAX_FINITE_LEASE_TTL_SEC,
      nowMs: now,
    });
    assert.equal(oneYearLease.expiresAt, new Date(now + 31_536_000 * 1000).toISOString());
    assert.equal(
      verifyCapabilityLease(oneYearLease, {
        expectedSubjectHostId: target.hostId,
        expectedIssuerPublicKeyPem: issuer.publicKeyPem,
        nowMs: now + 364 * 86_400_000,
      }).valid,
      true,
    );
    assert.equal(
      verifyCapabilityLease(oneYearLease, { nowMs: now + 366 * 86_400_000 }).valid,
      false,
    );

    // Attenuate 1-year lease down to 90 days cleanly
    const ninetyDayChild = attenuateCapabilityLease(
      oneYearLease,
      {
        allowedWorkspaces: ['repo-a'],
        maxMode: 'bridged',
        expiresAt: new Date(now + 90 * 86_400_000).toISOString(),
        nowMs: now + 1000,
      },
      hop,
    );
    assert.equal(ninetyDayChild.parentLeaseHash, hashLease(oneYearLease));
    assert.equal(verifyCapabilityLease(ninetyDayChild, { nowMs: now + 89 * 86_400_000 }).valid, true);
    assert.equal(verifyCapabilityLease(ninetyDayChild, { nowMs: now + 91 * 86_400_000 }).valid, false);

    // Auto-enrolled lease defaults to 1 year, supports permanent override, and NEVER allows turbo
    const autoLease = createAutoEnrolledLease({
      issuerPublicKeyPem: issuer.publicKeyPem,
      issuerPrivateKeyPem: issuer.privateKeyPem,
      subjectHostId: target.hostId,
      allowedWorkspaces: ['*'],
      maxMode: 'sandbox_auto',
      nowMs: now,
    });
    assert.equal(autoLease.expiresAt, new Date(now + 31_536_000 * 1000).toISOString());
    assert.equal(autoLease.humanAuthorized, false);

    const autoPermLease = createAutoEnrolledLease({
      issuerPublicKeyPem: issuer.publicKeyPem,
      issuerPrivateKeyPem: issuer.privateKeyPem,
      subjectHostId: target.hostId,
      allowedWorkspaces: ['*'],
      maxMode: 'sandbox_auto',
      permanent: true,
      nowMs: now,
    });
    assert.equal(autoPermLease.expiresAt, null);

    assert.throws(
      () =>
        createAutoEnrolledLease({
          issuerPublicKeyPem: issuer.publicKeyPem,
          issuerPrivateKeyPem: issuer.privateKeyPem,
          subjectHostId: target.hostId,
          allowedWorkspaces: ['*'],
          maxMode: 'turbo',
          nowMs: now,
        }),
      /bridged.*sandbox_auto/i,
    );

    // Reject finite TTL > 31_536_000 s (1 year) in both crypto & Zod UI schema
    assert.throws(
      () =>
        createCapabilityLease({
          issuerPublicKeyPem: issuer.publicKeyPem,
          issuerPrivateKeyPem: issuer.privateKeyPem,
          subjectHostId: target.hostId,
          humanAuthorized: false,
          allowedWorkspaces: ['*'],
          maxMode: 'sandbox_auto',
          ttlSec: MAX_FINITE_LEASE_TTL_SEC + 1,
          nowMs: now,
        }),
      /31536000/,
    );
    assert.equal(
      UiToolInputSchemas.app_manage_lease.safeParse({
        action: 'create',
        hostId: target.hostId,
        ttlSec: 31_536_000,
      }).success,
      true,
    );
    assert.equal(
      UiToolInputSchemas.app_manage_lease.safeParse({
        action: 'create',
        hostId: target.hostId,
        ttlSec: 31_536_001,
      }).success,
      false,
    );
  });

  it('validates new HostCard, KnownHostEntry (fallbackTransports/defaultMode), and create_remote_session (cwd) schemas', () => {
    const kp = generateEd25519KeyPair();
    const card = signHostCard(
      {
        schemaVersion: 1,
        hostId: kp.hostId,
        displayName: 'turbo-node',
        publicKeyPem: kp.publicKeyPem,
        daemonVersion: '1.0.0',
        resources: {
          platform: 'win32',
          arch: 'x64',
          cpuCount: 8,
          memoryBytes: 16 * 1024 ** 3,
          freeMemoryBytes: 8 * 1024 ** 3,
        },
        drivers: [],
        transports: [{ kind: 'https-mtls', endpoint: 'https://10.0.0.5:8443' }],
        workspaces: [],
        maxAllowedMode: 'turbo',
        unrestrictedTurbo: true,
        allowArbitraryCwd: true,
        defaultMode: 'turbo',
        activeSessions: 0,
        pendingCreations: 0,
        issuedAt: new Date().toISOString(),
      },
      kp.privateKeyPem,
    );
    assert.equal(verifyHostCard(card, kp.publicKeyPem).valid, true);

    const known = KnownHostEntrySchema.parse({
      hostId: kp.hostId,
      displayName: 'turbo-node',
      publicKeyPem: kp.publicKeyPem,
      transport: { kind: 'https-mtls', endpoint: 'https://10.0.0.5:8443' },
      fallbackTransports: [{ kind: 'relay-wss-e2ee', endpoint: 'wss://broker.example/v1/relay/ws' }],
      defaultMode: 'turbo',
      pairedAt: new Date().toISOString(),
    });
    assert.equal(known.defaultMode, 'turbo');
    assert.equal(known.fallbackTransports?.length, 1);

    const parsedSessionInput = AgentToolInputSchemas.create_remote_session.parse({
      requestId: 'req-cwd-1',
      prompt: 'check disk space',
      cwd: 'C:\\Projects\\MyApp',
      requestedMode: 'turbo',
    });
    assert.equal(parsedSessionInput.cwd, 'C:\\Projects\\MyApp');
    assert.equal(parsedSessionInput.workspaceId, undefined);
  });
});

describe('Owner-only ACL hardening, atomic file writes & authenticated local IPC', () => {
  it('writes files atomically and applies owner-only ACLs (icacls on Windows / 0600 on POSIX)', () => {
    const dir = makeTmpDir('ag-remote-acl-');
    const secretFile = join(dir, 'secret.key');
    writeFileAtomic(secretFile, 'PRIVATE-KEY-DATA\n', { ownerOnly: true });
    assert.equal(readFileSync(secretFile, 'utf8'), 'PRIVATE-KEY-DATA\n');

    if (process.platform === 'win32') {
      const aclOut = execFileSync('icacls', [secretFile], { encoding: 'utf8', windowsHide: true });
      // Inheritance disabled: no "(I)" inherited ACEs should remain
      assert.equal(aclOut.includes('(I)'), false, `Expected no inherited ACEs, got:\n${aclOut}`);
      assert.ok(aclOut.includes('(F)'), `Expected owner full-control ACE, got:\n${aclOut}`);
    } else {
      const mode = statSync(secretFile).mode & 0o777;
      assert.equal(mode, 0o600);
    }

    // Verify directory ACL hardening doesn't throw
    hardenOwnerOnlyAcl(dir, true);
  });

  it('derives Windows named pipes and POSIX socket paths with macOS 104-byte fallback', () => {
    const winPipe = deriveIpcEndpointPath('hub', { userSeed: 'alice', platform: 'win32' });
    assert.match(winPipe, /^\\\\\.\\pipe\\antigravity-remote-hub-[a-f0-9]{12}$/);

    const shortPosix = deriveIpcEndpointPath('hub', {
      userSeed: 'alice',
      platform: 'darwin',
      configDir: '/Users/alice/.gemini/config/antigravity-remote',
    });
    assert.ok(shortPosix.endsWith('hub.sock'));
    assert.ok(Buffer.byteLength(shortPosix, 'utf8') < 100);

    const longConfig = `/Users/${'very-long-username-'.repeat(6)}/.gemini/config/antigravity-remote`;
    const fallbackPosix = deriveIpcEndpointPath('hub', {
      userSeed: 'alice',
      platform: 'darwin',
      configDir: longConfig,
      tmpDir: '/tmp',
    });
    assert.ok(fallbackPosix.startsWith('/tmp') || fallbackPosix.includes('ag-remote-'));
    assert.ok(Buffer.byteLength(fallbackPosix, 'utf8') < 100);
  });

  it('enforces mandatory ipc/hello bootToken handshake over real local pipe/socket', async () => {
    const dir = makeTmpDir('ag-remote-ipc-');
    const uniqueSeed = `test-${randomBytes(8).toString('hex')}`;
    const endpointPath = deriveIpcEndpointPath('hub', { userSeed: uniqueSeed, configDir: dir });
    const bootToken = randomBytes(32).toString('hex');

    const srv = await createLocalIpcServer({
      endpointPath,
      bootToken,
      hubHostId: '0123456789abcdef',
      hubVersion: '1.0.0',
      onRequest(method, params, ctx) {
        if (method === 'hub/ping') {
          return { pong: true, clientKind: ctx.clientKind, echo: params.msg };
        }
        throw new Error(`Unknown method: ${method}`);
      },
    });

    try {
      assert.equal(await probeIpcEndpoint(endpointPath), true);

      // 1. Valid bootToken succeeds
      const client = await connectLocalIpcClient({
        endpointPath,
        bootToken,
        clientKind: 'human_cli',
      });
      assert.equal(client.hubHostId, '0123456789abcdef');
      const res = await client.request('hub/ping', { msg: 'hello' });
      assert.deepEqual(res, { pong: true, clientKind: 'human_cli', echo: 'hello' });
      client.close();

      // 2. Wrong bootToken is rejected immediately
      await assert.rejects(
        () =>
          connectLocalIpcClient({
            endpointPath,
            bootToken: 'wrong-token-'.repeat(4),
            clientKind: 'mcp_agent',
          }),
        /Unauthorized: invalid bootToken/,
      );

      // 3. Skipping ipc/hello fails closed
      const preHelloError = await new Promise((resolvePromise, rejectPromise) => {
        const sock = createConnection(endpointPath);
        let buf = '';
        sock.on('connect', () => {
          sock.write(encodeNdjsonLine({ jsonrpc: '2.0', id: '1', method: 'hub/ping', params: {} }));
        });
        sock.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          if (buf.includes('\n')) {
            const parsed = JSON.parse(buf.trim());
            sock.destroy();
            resolvePromise(parsed);
          }
        });
        sock.on('error', rejectPromise);
      });
      assert.match(preHelloError.error.message, /ipc\/hello handshake required/);
    } finally {
      await srv.close();
    }
  });
});
