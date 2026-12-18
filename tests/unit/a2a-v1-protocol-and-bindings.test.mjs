import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  UnsupportedOperationError,
  VersionNotSupportedError,
} from '@a2a-js/sdk/errors';
import * as protocolExports from '../../packages/protocol/dist/index.js';
import {
  AG_A2A_EXT,
  DEFAULT_A2A_GRPC_PORT,
  generateEd25519KeyPair,
  HostCardSchema,
  InboundA2aConfigSchema,
  signFleetAgentCard,
  signFleetAgentCardJson,
  verifyFleetAgentCard,
} from '../../packages/protocol/dist/index.js';
import { buildFleetAgentCard } from '../../packages/host-daemon/dist/index.js';
import {
  A2aHttpError,
  AgentCardVerificationError,
  extractHostCardFromAgentCard,
  isA2aUnsupportedError,
  selectPreferredA2aBinding,
} from '../../packages/transport/dist/index.js';
import { LocalHubStore, SetupEngine } from '../../packages/local-hub/dist/index.js';

const __dirname = fileURLToPath(new URL('.', import.meta.url));
const REPO_ROOT = resolve(__dirname, '..', '..');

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

function walkSourceFiles(dir, skipDirs = new Set(['node_modules', '.git', 'dist'])) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, ent.name);
    if (ent.isDirectory()) {
      if (skipDirs.has(ent.name)) continue;
      out.push(...walkSourceFiles(full, skipDirs));
    } else if (ent.isFile() && /\.(?:ts|tsx|js|mjs|cjs)$/.test(ent.name)) {
      out.push(full);
    }
  }
  return out;
}

function makeSampleCard(kp, telemetry) {
  return buildFleetAgentCard({
    hostId: kp.hostId,
    displayName: 'worker-alpha',
    daemonVersion: '5.1.0',
    origin: 'https://worker-alpha.local:8443',
    grpcOrigin: 'https://worker-alpha.local:8444',
    restEnabled: true,
    config: InboundA2aConfigSchema.parse({
      enabled: true,
      authModes: ['fleet_pop_mtls', 'bearer_token'],
      skills: [
        {
          id: 'review',
          name: 'Review',
          description: 'Reviews diffs',
          workspaceId: 'ws-1',
          isolationMode: 'folder',
          maxAllowedMode: 'sandbox_auto',
        },
      ],
    }),
    ...(telemetry !== undefined ? { telemetry } : {}),
  });
}

function makeTelemetry(kp, overrides = {}) {
  return {
    hostId: kp.hostId,
    displayName: 'worker-alpha',
    publicKeyPem: kp.publicKeyPem,
    daemonVersion: '5.1.0',
    resources: {
      platform: 'linux',
      arch: 'x64',
      cpuCount: 8,
      memoryBytes: 16 * 1024 ** 3,
      freeMemoryBytes: 8 * 1024 ** 3,
    },
    workspaces: [],
    drivers: [],
    transports: [],
    policies: { maxAllowedMode: 'sandbox_auto' },
    load: { activeSessions: 2, pendingCreations: 1 },
    issuedAt: '2026-12-17T00:00:00.000Z',
    ...overrides,
  };
}

function makeSetupEngine(dir, fakeHome, opts = {}) {
  const store = new LocalHubStore(dir);
  const identity = store.loadOrCreateIdentity();
  const listeningPorts = new Set(opts.listeningPorts ?? []);
  const allowedFirewallPorts = new Set(opts.allowedFirewallPorts ?? []);
  return new SetupEngine({
    store,
    identity,
    platform: 'win32',
    arch: 'x64',
    hostName: 'worker-alpha',
    homeDir: fakeHome,
    nodeVersion: 'v26.1.0',
    nowMs: () => Date.parse('2026-12-17T00:00:00Z'),
    lanIpsImpl: () => ['192.168.1.25'],
    detectElevationImpl: async () => false,
    probePortImpl: async (_host, port) => listeningPorts.has(port),
    probeOverlayImpl: async () => ({
      available: true,
      backend: 'tailscale',
      selfIp: '100.64.0.10',
      selfDnsName: 'worker-alpha.tail.ts.net',
      probeDurationMs: 5,
      peers: [],
    }),
    fetchImpl: async () => new Response(JSON.stringify({ ok: true, keys: [] }), { status: 200 }),
    execFileImpl: async (file, args) => {
      if (file === 'git') return { ok: true, exitCode: 0, stdout: 'git version 2.48.0', stderr: '' };
      if (file === 'agy') return { ok: true, exitCode: 0, stdout: 'agy 2.0.1', stderr: '' };
      if (file === 'pwsh' && args.some((a) => a.includes('Get-NetFirewallRule'))) {
        const joined = args.join(' ');
        for (const p of allowedFirewallPorts) {
          if (joined.includes(String(p))) {
            return { ok: true, exitCode: 0, stdout: `AntiGravity Remote (${p})`, stderr: '' };
          }
        }
        return { ok: true, exitCode: 0, stdout: '', stderr: '' };
      }
      return { ok: true, exitCode: 0, stdout: '', stderr: '' };
    },
  });
}

describe('A2A v1.0 Protocol, JWS Signing, Bindings, SetupEngine & Strict Source Purity', () => {
  it('signs and verifies JWS EdDSA AgentCards, preserves securitySchemes, and rejects tampering, wrong key, wrong kid, and alg confusion', async () => {
    const kp = generateEd25519KeyPair();
    const otherKp = generateEd25519KeyPair();
    const card = makeSampleCard(kp);

    // 1. signFleetAgentCard returns TS AgentCard preserving securitySchemes
    const signedTs = await signFleetAgentCard(card, kp.privateKeyPem, kp.hostId);
    assert.equal(signedTs.securitySchemes.fleetPopMtls.scheme.$case, 'mtlsSecurityScheme');
    assert.equal(signedTs.securitySchemes.bearerAuth.scheme.$case, 'httpAuthSecurityScheme');
    assert.equal(signedTs.signatures.length, 1);

    const header = JSON.parse(Buffer.from(signedTs.signatures[0].protected, 'base64url').toString('utf8'));
    assert.equal(header.alg, 'EdDSA');
    assert.equal(header.kid, kp.hostId);
    assert.equal(header.typ, 'a2a-agent-card+jwt');

    const okTs = await verifyFleetAgentCard(signedTs, kp.publicKeyPem, kp.hostId);
    assert.deepEqual(okTs, { valid: true, kid: kp.hostId });

    // 2. signFleetAgentCardJson returns wire-format ProtoJSON preserving securitySchemes
    const signedJson = await signFleetAgentCardJson(card, kp.privateKeyPem, kp.hostId);
    assert.ok(signedJson.securitySchemes.fleetPopMtls.mtlsSecurityScheme);
    assert.ok(signedJson.securitySchemes.bearerAuth.httpAuthSecurityScheme);

    const okJson = await verifyFleetAgentCard(signedJson, kp.publicKeyPem, kp.hostId);
    assert.deepEqual(okJson, { valid: true, kid: kp.hostId });

    // 3. Rejects tampered payload (name, interface URL, and securitySchemes)
    const tamperedName = { ...signedJson, name: 'Tampered Host' };
    assert.equal((await verifyFleetAgentCard(tamperedName, kp.publicKeyPem, kp.hostId)).valid, false);

    const tamperedIface = {
      ...signedJson,
      supportedInterfaces: [
        { ...signedJson.supportedInterfaces[0], url: 'https://evil.example:8443/a2a' },
      ],
    };
    assert.equal((await verifyFleetAgentCard(tamperedIface, kp.publicKeyPem, kp.hostId)).valid, false);

    const tamperedSchemes = { ...signedJson, securitySchemes: {} };
    assert.equal((await verifyFleetAgentCard(tamperedSchemes, kp.publicKeyPem, kp.hostId)).valid, false);

    // 4. Rejects wrong public key
    assert.equal((await verifyFleetAgentCard(signedJson, otherKp.publicKeyPem)).valid, false);

    // 5. Rejects wrong kid (expectedHostId mismatch)
    const wrongKid = await verifyFleetAgentCard(signedJson, kp.publicKeyPem, otherKp.hostId);
    assert.equal(wrongKid.valid, false);
    assert.match(wrongKid.reason ?? '', /kid/i);

    // 6. Rejects non-EdDSA alg confusion & invalid typ
    for (const badHeader of [
      { alg: 'none', kid: kp.hostId, typ: 'a2a-agent-card+jwt' },
      { alg: 'HS256', kid: kp.hostId, typ: 'a2a-agent-card+jwt' },
      { alg: 'RS256', kid: kp.hostId, typ: 'a2a-agent-card+jwt' },
      { alg: 'EdDSA', kid: kp.hostId, typ: 'text/plain' },
    ]) {
      const confused = {
        ...signedJson,
        signatures: [
          {
            ...signedJson.signatures[0],
            protected: Buffer.from(JSON.stringify(badHeader), 'utf8').toString('base64url'),
          },
        ],
      };
      const res = await verifyFleetAgentCard(confused, kp.publicKeyPem, kp.hostId);
      assert.equal(res.valid, false, `Expected rejection for header ${JSON.stringify(badHeader)}`);
      assert.match(res.reason ?? '', /unsupported alg or typ/i);
    }

    // 7. Rejects unsigned card
    const unsigned = { ...signedJson, signatures: [] };
    assert.equal((await verifyFleetAgentCard(unsigned, kp.publicKeyPem, kp.hostId)).valid, false);
  });

  it('extractHostCardFromAgentCard projects HOST_TELEMETRY flat metadata and returns null when publicKeyPem or resources are missing', async () => {
    const kp = generateEd25519KeyPair();
    const telemetry = makeTelemetry(kp);
    const signedJson = await signFleetAgentCardJson(makeSampleCard(kp, telemetry), kp.privateKeyPem, kp.hostId);

    const extracted = extractHostCardFromAgentCard(signedJson);
    assert.ok(extracted, 'Expected valid HostCard extraction');
    const validated = HostCardSchema.parse(extracted);
    assert.equal(validated.schemaVersion, 1);
    assert.equal(validated.hostId, kp.hostId);
    assert.equal(validated.displayName, 'worker-alpha');
    assert.equal(validated.publicKeyPem, kp.publicKeyPem);
    assert.deepEqual(validated.resources, telemetry.resources);
    assert.equal(validated.maxAllowedMode, 'sandbox_auto');
    assert.equal(validated.activeSessions, 2);
    assert.equal(validated.pendingCreations, 1);
    assert.equal(validated.signature, signedJson.signatures[0].signature);

    // Unsigned AgentCard omits signature on projected HostCard, and HostCardSchema accepts both unsigned & legacy signature strings
    const unsignedJson = { ...signedJson, signatures: [] };
    const extractedUnsigned = extractHostCardFromAgentCard(unsignedJson);
    assert.ok(extractedUnsigned, 'Expected valid HostCard extraction from unsigned AgentCard');
    assert.equal(Object.prototype.hasOwnProperty.call(extractedUnsigned, 'signature'), false);
    assert.equal(extractedUnsigned.signature, undefined);
    assert.equal(HostCardSchema.safeParse(extractedUnsigned).success, true);

    const legacySigned = HostCardSchema.parse({
      ...extractedUnsigned,
      signature: 'legacy-ed25519-signature-placeholder',
    });
    assert.equal(legacySigned.signature, 'legacy-ed25519-signature-placeholder');

    // Legacy HostCard signing helpers are removed from @ag-remote/protocol
    assert.equal('signHostCard' in protocolExports, false);
    assert.equal('verifyHostCard' in protocolExports, false);

    // Missing publicKeyPem -> null (unless fallbackPublicKeyPem is supplied)
    const noKeyTelemetry = makeTelemetry(kp);
    delete noKeyTelemetry.publicKeyPem;
    const noKeyCard = await signFleetAgentCardJson(makeSampleCard(kp, noKeyTelemetry), kp.privateKeyPem, kp.hostId);
    assert.equal(extractHostCardFromAgentCard(noKeyCard), null);
    const withFallback = extractHostCardFromAgentCard(noKeyCard, kp.publicKeyPem);
    assert.ok(withFallback);
    assert.equal(withFallback.publicKeyPem, kp.publicKeyPem.trim());

    // Missing resources -> null
    const noResTelemetry = makeTelemetry(kp);
    delete noResTelemetry.resources;
    const noResCard = await signFleetAgentCardJson(makeSampleCard(kp, noResTelemetry), kp.privateKeyPem, kp.hostId);
    assert.equal(extractHostCardFromAgentCard(noResCard), null);

    // Minimal card (no telemetry params) -> null
    const minimalCard = await signFleetAgentCardJson(makeSampleCard(kp), kp.privateKeyPem, kp.hostId);
    assert.equal(extractHostCardFromAgentCard(minimalCard), null);
  });

  it('classifies isA2aUnsupportedError accurately (true for unsupported/missing endpoints, false for auth, verification, terminal-task, and 404 Task not found)', () => {
    // True cases
    assert.equal(isA2aUnsupportedError({ statusCode: 404, message: 'Not Found' }), true);
    assert.equal(isA2aUnsupportedError({ statusCode: 405, message: 'Method Not Allowed' }), true);
    assert.equal(isA2aUnsupportedError({ statusCode: 501, message: 'Not Implemented' }), true);
    assert.equal(isA2aUnsupportedError(new A2aHttpError(404, 'Not Found', 'Not Found', 'SendMessage')), true);
    assert.equal(isA2aUnsupportedError(new A2aHttpError(405, 'Method Not Allowed', '', 'SendMessage')), true);
    assert.equal(isA2aUnsupportedError(new A2aHttpError(501, 'Not Implemented', '', 'SendMessage')), true);
    assert.equal(isA2aUnsupportedError({ code: -32601, message: 'Method not found' }), true);
    assert.equal(isA2aUnsupportedError({ code: -32009, message: 'Version not supported' }), true);
    assert.equal(isA2aUnsupportedError(new VersionNotSupportedError('Version 1.0 not supported')), true);
    assert.equal(isA2aUnsupportedError(new UnsupportedOperationError('Unsupported operation')), true);
    assert.equal(isA2aUnsupportedError(new Error('Method not found')), true);
    assert.equal(isA2aUnsupportedError(new Error('wrapped', { cause: { code: -32601 } })), true);

    // False cases
    assert.equal(isA2aUnsupportedError(new AgentCardVerificationError('host-1', 'bad signature')), false);
    assert.equal(isA2aUnsupportedError(new Error('UNTRUSTED_PEER: peer is not trusted')), false);
    assert.equal(isA2aUnsupportedError(new Error('Authentication required.')), false);
    assert.equal(isA2aUnsupportedError(new Error('Forbidden: requires fleet_pop_mtls authentication.')), false);
    assert.equal(
      isA2aUnsupportedError(new Error('Task "t-1" is in a terminal state and cannot accept new messages.')),
      false,
    );
    assert.equal(isA2aUnsupportedError({ statusCode: 404, message: 'Task not found' }), false);
    assert.equal(
      isA2aUnsupportedError(Object.assign(new Error('Task not found: t-99'), { statusCode: 404 })),
      false,
    );
    assert.equal(isA2aUnsupportedError({ statusCode: 401, message: 'Unauthorized' }), false);
    assert.equal(isA2aUnsupportedError({ statusCode: 403, message: 'Forbidden' }), false);
    assert.equal(isA2aUnsupportedError({ statusCode: 429, message: 'Too Many Requests' }), false);
    assert.equal(isA2aUnsupportedError({ statusCode: 500, message: 'Internal Server Error' }), false);
    assert.equal(isA2aUnsupportedError(null), false);
    assert.equal(isA2aUnsupportedError(undefined), false);
  });

  it('selectPreferredA2aBinding respects preferredBindings and ignores 0.x protocol versions', () => {
    const fullCard = {
      supportedInterfaces: [
        { url: 'https://h:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' },
        { url: 'https://h:8443/v1', protocolBinding: 'HTTP+JSON', protocolVersion: '1.0' },
        { url: 'https://h:8444', protocolBinding: 'GRPC', protocolVersion: '1.0' },
      ],
    };

    assert.equal(selectPreferredA2aBinding(fullCard), 'JSONRPC');
    assert.equal(selectPreferredA2aBinding(fullCard, ['GRPC', 'HTTP+JSON']), 'GRPC');
    assert.equal(selectPreferredA2aBinding(fullCard, ['HTTP+JSON', 'JSONRPC']), 'HTTP+JSON');

    // Ignores 0.x versions even when preferred or listed first
    const mixedCard = {
      supportedInterfaces: [
        { url: 'https://h:8444', protocolBinding: 'GRPC', protocolVersion: '0.3' },
        { url: 'https://h:8443/v1', protocolBinding: 'HTTP+JSON', protocolVersion: '0.9' },
        { url: 'https://h:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' },
      ],
    };
    assert.equal(selectPreferredA2aBinding(mixedCard, ['GRPC', 'HTTP+JSON']), 'JSONRPC');
    assert.equal(selectPreferredA2aBinding(mixedCard), 'JSONRPC');

    // Empty / legacy-only defaults to JSONRPC
    assert.equal(selectPreferredA2aBinding({ supportedInterfaces: [] }), 'JSONRPC');
    assert.equal(
      selectPreferredA2aBinding({
        supportedInterfaces: [{ url: 'https://h:8444', protocolBinding: 'GRPC', protocolVersion: '0.3' }],
      }),
      'JSONRPC',
    );
  });

  it('SetupEngine includes non-blocking TCP 8444 gRPC checks only when grpcEnabled is true', async () => {
    assert.equal(DEFAULT_A2A_GRPC_PORT, 8444);

    // 1. Omitted grpcEnabled -> absent
    const dirOmitted = makeTmpDir('ag-setup-nogrpc-');
    const homeOmitted = makeTmpDir('ag-home-nogrpc-');
    writeFileSync(join(dirOmitted, 'daemon-config.json'), JSON.stringify({ httpsPort: 8443 }), 'utf8');
    const statusOmitted = await makeSetupEngine(dirOmitted, homeOmitted).getSetupStatus({
      modes: ['lan_mtls', 'overlay'],
    });
    for (const card of statusOmitted.cards) {
      assert.equal(card.checks.some((c) => c.id.includes('grpc')), false, `Unexpected gRPC check in ${card.mode}`);
    }

    // 2. Explicit grpcEnabled: false -> absent
    writeFileSync(
      join(dirOmitted, 'daemon-config.json'),
      JSON.stringify({ httpsPort: 8443, grpcEnabled: false }),
      'utf8',
    );
    const statusFalse = await makeSetupEngine(dirOmitted, homeOmitted).getSetupStatus({
      modes: ['lan_mtls', 'overlay'],
    });
    for (const card of statusFalse.cards) {
      assert.equal(card.checks.some((c) => c.id.includes('grpc')), false);
    }

    // 3. grpcEnabled: true when port closed & firewall missing -> present with 'warn' (never 'fail')
    writeFileSync(
      join(dirOmitted, 'daemon-config.json'),
      JSON.stringify({ httpsPort: 8443, grpcEnabled: true }),
      'utf8',
    );
    const statusWarn = await makeSetupEngine(dirOmitted, homeOmitted).getSetupStatus({
      modes: ['lan_mtls', 'overlay'],
    });
    for (const mode of ['lan_mtls', 'overlay']) {
      const card = statusWarn.cards.find((c) => c.mode === mode);
      const portCheck = card.checks.find((c) => c.id === `${mode}.grpc_port`);
      const fwCheck = card.checks.find((c) => c.id === `${mode}.grpc_firewall`);
      assert.ok(portCheck, `Missing ${mode}.grpc_port`);
      assert.ok(fwCheck, `Missing ${mode}.grpc_firewall`);
      assert.ok(portCheck.label.includes('8444'));
      assert.ok(fwCheck.label.includes('8444'));
      assert.equal(portCheck.status, 'warn');
      assert.equal(fwCheck.status, 'warn');
      assert.notEqual(portCheck.status, 'fail');
      assert.notEqual(fwCheck.status, 'fail');
    }

    // 4. grpcEnabled: true when port listening & firewall allows -> present with 'pass'
    const statusPass = await makeSetupEngine(dirOmitted, homeOmitted, {
      listeningPorts: [8444],
      allowedFirewallPorts: [8444],
    }).getSetupStatus({ modes: ['lan_mtls', 'overlay'] });
    for (const mode of ['lan_mtls', 'overlay']) {
      const card = statusPass.cards.find((c) => c.mode === mode);
      assert.equal(card.checks.find((c) => c.id === `${mode}.grpc_port`).status, 'pass');
      assert.equal(card.checks.find((c) => c.id === `${mode}.grpc_firewall`).status, 'pass');
    }

    // 5. Nested inboundA2a.grpcEnabled with custom grpcPort
    writeFileSync(
      join(dirOmitted, 'daemon-config.json'),
      JSON.stringify({ httpsPort: 8443, inboundA2a: { grpcEnabled: true, grpcPort: 9444 } }),
      'utf8',
    );
    const statusCustom = await makeSetupEngine(dirOmitted, homeOmitted, {
      listeningPorts: [9444],
    }).getSetupStatus({ modes: ['lan_mtls'] });
    const lanCard = statusCustom.cards.find((c) => c.mode === 'lan_mtls');
    const customPortCheck = lanCard.checks.find((c) => c.id === 'lan_mtls.grpc_port');
    assert.ok(customPortCheck && customPortCheck.label.includes('9444'));
    assert.equal(customPortCheck.status, 'pass');
  });

  it('contains zero compat/v0_3 or legacyCompat references across @ag-remote/* source files', () => {
    const forbiddenRe = /compat\/v0_3|\blegacyCompat\b/;
    const files = walkSourceFiles(join(REPO_ROOT, 'packages'));
    assert.ok(files.length > 0, 'Expected @ag-remote/* source files under packages/');

    const hits = [];
    for (const file of files) {
      const content = readFileSync(file, 'utf8');
      const match = content.match(forbiddenRe);
      if (match) {
        hits.push(`${relative(REPO_ROOT, file)}: "${match[0]}"`);
      }
    }
    assert.deepEqual(hits, [], `Found forbidden v0.3 compatibility references:\n${hits.join('\n')}`);
  });
});
