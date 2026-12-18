#!/usr/bin/env node
/**
 * Deterministic README media generator for Remote Fleet (`antigravity-remote`).
 *
 * Launches an ephemeral loopback fixture server that serves the real compiled
 * Sidecar Cockpit (`plugins/antigravity-remote/sidecars/fleet_board`) and
 * MCP App (`plugins/antigravity-remote/mcp/remote_hub/dist/fleet.html`) with
 * curated, zero-PII, 100% model-agnostic fleet fixtures, drives headless
 * Chromium over CDP, and exports adaptive Dark/Light PNGs plus palette-tuned
 * GIFs into `docs/media/`.
 *
 * Flags:
 *   --help, -h            Show usage information and exit
 *   --serve-only          Start the fixture + gallery server on 127.0.0.1 and wait
 *   --port <port>         Optional port for --serve-only (defaults to 0 / random)
 *   --out-dir <path>      Output directory (defaults to docs/media)
 */
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateSync } from 'node:zlib';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const REPO_ROOT = resolve(__dirname, '..');
const PLUGIN_ROOT = join(REPO_ROOT, 'plugins', 'antigravity-remote');
const SIDECAR_DIR = join(PLUGIN_ROOT, 'sidecars', 'fleet_board');
const MCP_APP_HTML_PATH = join(PLUGIN_ROOT, 'mcp', 'remote_hub', 'dist', 'fleet.html');
const DEFAULT_OUT_DIR = join(REPO_ROOT, 'docs', 'media');

const SIDECAR_TOKEN = 'fixture-sidecar-token-0123456789abcdef';
const FIXTURE_UI_NONCE = 'fixture-ui-nonce-v9';
const PLUGIN_VERSION = JSON.parse(
  readFileSync(join(PLUGIN_ROOT, 'plugin.json'), 'utf8'),
).version;

function isoMinutesAgo(mins) {
  return new Date(Date.now() - mins * 60_000).toISOString();
}

function isoMinutesFromNow(mins) {
  return new Date(Date.now() + mins * 60_000).toISOString();
}

function isoDaysFromNow(days) {
  return new Date(Date.now() + days * 86_400_000).toISOString();
}

function makeFakePem(label) {
  const b64 = createHash('sha256').update(label).digest('base64');
  return `-----BEGIN PUBLIC KEY-----\n${b64}\n-----END PUBLIC KEY-----`;
}

function makeFakeHash(label) {
  return createHash('sha256').update(label).digest('hex');
}

function createFixtureStore() {
  const hosts = [
    {
      schemaVersion: 1,
      hostId: 'host-win-01',
      displayName: 'dev-win-workstation',
      publicKeyPem: makeFakePem('host-win-01'),
      daemonVersion: PLUGIN_VERSION,
      resources: {
        platform: 'win32',
        arch: 'x64',
        cpuCount: 16,
        memoryBytes: 64 * 1024 ** 3,
        freeMemoryBytes: 38 * 1024 ** 3,
        gpuSummary: 'RTX 4090 24 GiB',
      },
      drivers: [
        {
          kind: 'agy-acp',
          version: PLUGIN_VERSION,
          available: true,
          capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
          details: 'Sandboxed / unrestricted ACP runtime',
        },
        {
          kind: 'ahp-v1.1',
          version: '1.1.0',
          available: true,
          capabilities: ['steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
          profiles: [{ id: 'vscode-host', label: 'VS Code Host' }],
        },
        {
          kind: 'a2a-v1.0',
          version: '1.0.0',
          available: true,
          capabilities: ['cancel', 'diffs'],
          profiles: [{ id: 'release-bot', label: 'Release QA A2A' }],
        },
      ],
      transports: [
        {
          kind: 'overlay-https',
          endpoint: 'https://dev-win-workstation.mesh.example:8443',
          tlsMode: 'pinned-pop',
          overlayNodeStableId: 'node-win-01',
          overlayDnsName: 'dev-win-workstation.mesh.example',
        },
        {
          kind: 'relay-wss-e2ee',
          endpoint: 'wss://relay-34-73-10-20.sslip.io/v1/relay/connect',
          brokerUrl: 'https://ag-remote-broker-demo-ue.a.run.app',
        },
        {
          kind: 'https-mtls',
          endpoint: 'https://10.20.4.12:8443',
          tlsMode: 'mtls',
        },
      ],
      workspaces: [
        {
          id: 'acme-platform',
          rootPath: 'C:/Workspaces/acme-platform',
          isGitRepo: true,
          defaultBranch: 'main',
          allowedIsolations: ['worktree', 'folder'],
          maxAllowedMode: 'turbo',
          allowTurbo: true,
          allowArtifactRead: true,
          allowContextStage: true,
          allowEphemeralBranchPush: true,
          allowedPushRemote: 'origin',
          allowedDrivers: ['agy-acp', 'ahp-v1.1', 'a2a-v1.0'],
        },
        {
          id: 'kernel-bench',
          rootPath: 'C:/Workspaces/kernel-bench',
          isGitRepo: true,
          defaultBranch: 'main',
          allowedIsolations: ['worktree'],
          maxAllowedMode: 'sandbox_auto',
          allowTurbo: false,
          allowArtifactRead: true,
          allowContextStage: false,
          allowedDrivers: ['agy-acp'],
        },
      ],
      maxAllowedMode: 'turbo',
      unrestrictedTurbo: true,
      allowArbitraryCwd: true,
      defaultMode: 'turbo',
      enrollmentEnabled: true,
      ownerEmail: 'alex.dev@example.com',
      turboRequiresStepUp: false,
      inboundA2a: {
        enabled: true,
        publicAgentCard: false,
        authModes: ['fleet_pop_mtls'],
        skillCount: 2,
      },
      activeSessions: 1,
      pendingCreations: 0,
      cpuPercent: 28.4,
      diskTotalBytes: 2000 * 1024 ** 3,
      diskFreeBytes: 1120 * 1024 ** 3,
      daemonUptimeSec: 86_400 * 4 + 3_720,
      daemonPid: 14_280,
      serviceStatus: 'service',
      remoteAdminStatus: 'operational',
      transportDiagnostics: [
        {
          transport: 'overlay-https',
          healthy: true,
          rttMs: 4,
          lastSuccessAt: isoMinutesAgo(1),
        },
        {
          transport: 'relay-wss-e2ee',
          healthy: true,
          rttMs: 26,
          lastSuccessAt: isoMinutesAgo(5),
        },
        {
          transport: 'https-mtls',
          healthy: true,
          rttMs: 2,
          lastSuccessAt: isoMinutesAgo(12),
        },
      ],
      issuedAt: isoMinutesAgo(1),
      signature: 'sig-host-win-01',
    },
    {
      schemaVersion: 1,
      hostId: 'host-lin-02',
      displayName: 'build-linux-gpu',
      publicKeyPem: makeFakePem('host-lin-02'),
      daemonVersion: PLUGIN_VERSION,
      resources: {
        platform: 'linux',
        arch: 'x64',
        cpuCount: 32,
        memoryBytes: 128 * 1024 ** 3,
        freeMemoryBytes: 86 * 1024 ** 3,
        gpuSummary: 'Dual L4 48 GiB',
      },
      drivers: [
        {
          kind: 'agy-acp',
          version: PLUGIN_VERSION,
          available: true,
          capabilities: ['fork', 'steer', 'cancel', 'diffs', 'sandbox'],
        },
        {
          kind: 'agy-sdk',
          version: PLUGIN_VERSION,
          available: true,
          capabilities: ['fork', 'cancel', 'diffs', 'sandbox'],
          profiles: [
            { id: 'local-coder', label: 'Local Compatible Runtime', backend: 'local-compat' },
            { id: 'vertex-runner', label: 'Vertex Pipeline', backend: 'vertex' },
          ],
        },
        {
          kind: 'a2a-v1.0',
          version: '1.0.0',
          available: true,
          capabilities: ['cancel', 'diffs'],
          profiles: [{ id: 'ci-verifier', label: 'CI Verification Agent' }],
        },
      ],
      transports: [
        {
          kind: 'relay-wss-e2ee',
          endpoint: 'wss://relay-34-73-10-20.sslip.io/v1/relay/connect',
          brokerUrl: 'https://ag-remote-broker-demo-ue.a.run.app',
        },
      ],
      workspaces: [
        {
          id: 'acme-platform',
          rootPath: '/srv/workspaces/acme-platform',
          isGitRepo: true,
          defaultBranch: 'main',
          allowedIsolations: ['worktree'],
          maxAllowedMode: 'sandbox_auto',
          allowTurbo: false,
          allowArtifactRead: true,
          allowContextStage: true,
          allowedDrivers: ['agy-acp', 'agy-sdk', 'a2a-v1.0'],
        },
        {
          id: 'ml-pipeline',
          rootPath: '/srv/workspaces/ml-pipeline',
          isGitRepo: true,
          defaultBranch: 'main',
          allowedIsolations: ['worktree', 'folder'],
          maxAllowedMode: 'sandbox_auto',
          allowTurbo: false,
          allowArtifactRead: true,
          allowContextStage: true,
          allowedDrivers: ['agy-acp', 'agy-sdk'],
        },
      ],
      maxAllowedMode: 'sandbox_auto',
      defaultMode: 'sandbox_auto',
      enrollmentEnabled: true,
      ownerEmail: 'alex.dev@example.com',
      turboRequiresStepUp: true,
      activeSessions: 1,
      pendingCreations: 0,
      cpuPercent: 41.2,
      diskTotalBytes: 4000 * 1024 ** 3,
      diskFreeBytes: 2450 * 1024 ** 3,
      daemonUptimeSec: 86_400 * 11 + 1_440,
      daemonPid: 9_842,
      serviceStatus: 'service',
      remoteAdminStatus: 'disabled',
      transportDiagnostics: [
        {
          transport: 'relay-wss-e2ee',
          healthy: true,
          rttMs: 28,
          lastSuccessAt: isoMinutesAgo(1),
        },
      ],
      issuedAt: isoMinutesAgo(1),
      signature: 'sig-host-lin-02',
    },
    {
      schemaVersion: 1,
      hostId: 'host-mac-03',
      displayName: 'mac-arm64-runner',
      publicKeyPem: makeFakePem('host-mac-03'),
      daemonVersion: PLUGIN_VERSION,
      resources: {
        platform: 'darwin',
        arch: 'arm64',
        cpuCount: 12,
        memoryBytes: 36 * 1024 ** 3,
        freeMemoryBytes: 21 * 1024 ** 3,
      },
      drivers: [
        {
          kind: 'agy-acp',
          version: PLUGIN_VERSION,
          available: true,
          capabilities: ['fork', 'steer', 'cancel', 'diffs', 'sandbox'],
        },
        {
          kind: 'ahp-v1.1',
          version: '1.1.0',
          available: true,
          capabilities: ['steer', 'cancel', 'diffs', 'sandbox'],
          profiles: [{ id: 'xcode-verifier', label: 'Apple Build Host' }],
        },
      ],
      transports: [
        {
          kind: 'https-mtls',
          endpoint: 'https://10.20.4.35:8443',
          tlsMode: 'mtls',
        },
        {
          kind: 'overlay-https',
          endpoint: 'https://mac-arm64-runner.mesh.example:8443',
          tlsMode: 'mtls',
          overlayNodeStableId: 'node-mac-03',
        },
      ],
      workspaces: [
        {
          id: 'mobile-kit',
          rootPath: '/Users/alex/src/mobile-kit',
          isGitRepo: true,
          defaultBranch: 'main',
          allowedIsolations: ['worktree'],
          maxAllowedMode: 'bridged',
          allowTurbo: false,
          allowArtifactRead: true,
          allowContextStage: true,
          allowedDrivers: ['agy-acp', 'ahp-v1.1'],
        },
      ],
      maxAllowedMode: 'bridged',
      defaultMode: 'bridged',
      enrollmentEnabled: true,
      ownerEmail: 'alex.dev@example.com',
      turboRequiresStepUp: false,
      activeSessions: 1,
      pendingCreations: 0,
      cpuPercent: 16.8,
      diskTotalBytes: 1000 * 1024 ** 3,
      diskFreeBytes: 620 * 1024 ** 3,
      daemonUptimeSec: 86_400 * 2 + 5_100,
      daemonPid: 4_118,
      serviceStatus: 'service',
      remoteAdminStatus: 'disabled',
      transportDiagnostics: [
        {
          transport: 'https-mtls',
          healthy: true,
          rttMs: 2,
          lastSuccessAt: isoMinutesAgo(1),
        },
        {
          transport: 'overlay-https',
          healthy: true,
          rttMs: 7,
          lastSuccessAt: isoMinutesAgo(8),
        },
      ],
      issuedAt: isoMinutesAgo(1),
      signature: 'sig-host-mac-03',
    },
  ];

  const transportStatus = {
    'host-win-01': {
      activeKind: 'overlay-https',
      primaryKind: 'overlay-https',
      fallbackKinds: ['relay-wss-e2ee', 'https-mtls'],
      availableKinds: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
      transportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
      defaultMode: 'turbo',
      connected: true,
    },
    'host-lin-02': {
      activeKind: 'relay-wss-e2ee',
      primaryKind: 'relay-wss-e2ee',
      fallbackKinds: [],
      availableKinds: ['relay-wss-e2ee'],
      transportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
      defaultMode: 'sandbox_auto',
      connected: true,
    },
    'host-mac-03': {
      activeKind: 'https-mtls',
      primaryKind: 'https-mtls',
      fallbackKinds: ['overlay-https'],
      availableKinds: ['https-mtls', 'overlay-https'],
      transportOrder: ['https-mtls', 'overlay-https', 'relay-wss-e2ee'],
      defaultMode: 'bridged',
      connected: true,
    },
  };

  const transportSummaryByHostId = {
    'host-win-01': {
      activeTransport: 'overlay-https',
      availableTransports: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
      transportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
      identityProvider: 'google-oidc-broker',
      ownerEmail: 'alex.dev@example.com',
      ownerHd: 'example.com',
      overlayNodeStableId: 'node-win-01',
      stepUpRequiredForTurbo: false,
    },
    'host-lin-02': {
      activeTransport: 'relay-wss-e2ee',
      availableTransports: ['relay-wss-e2ee'],
      transportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
      identityProvider: 'google-oidc-broker',
      ownerEmail: 'alex.dev@example.com',
      ownerHd: 'example.com',
      autoEnrolledMode: 'sandbox_auto',
      stepUpRequiredForTurbo: true,
    },
    'host-mac-03': {
      activeTransport: 'https-mtls',
      availableTransports: ['https-mtls', 'overlay-https'],
      transportOrder: ['https-mtls', 'overlay-https', 'relay-wss-e2ee'],
      identityProvider: 'overlay-whois',
      ownerEmail: 'alex.dev@example.com',
      overlayNodeStableId: 'node-mac-03',
      autoEnrolledMode: 'bridged',
      stepUpRequiredForTurbo: false,
    },
  };

  const pendingApprovals = [
    {
      approvalId: 'appr-7f2a9c',
      hostId: 'host-mac-03',
      sessionId: 'sess-mac-audit',
      turnId: 'turn-mac-04',
      kind: 'tool_permission',
      sourceAgent: 'primary',
      toolName: 'run_command',
      toolSummary: 'Push verified ephemeral branch refs/heads/swarm/swarm-release-qa/mac-verifier',
      argumentsPreview:
        'git push origin HEAD:refs/heads/swarm/swarm-release-qa/mac-verifier --porcelain',
      affectedPaths: ['src/ios/TransportBridge.swift', 'Tests/TransportBridgeTests.swift'],
      reasonForEscalation: 'sandbox_auto_escalation',
      options: [
        { optionId: 'allow_once', label: 'Allow Once', kind: 'allow_once' },
        { optionId: 'reject_once', label: 'Deny', kind: 'reject_once' },
      ],
      createdAt: isoMinutesAgo(2),
      expiresAt: isoMinutesFromNow(14),
      status: 'pending',
    },
  ];

  const sessions = [
    {
      sessionId: 'sess-win-failover',
      driverKind: 'agy-acp',
      driverSessionId: 'acp-win-881',
      hostId: 'host-win-01',
      workspaceId: 'acme-platform',
      workspacePath: 'C:/Workspaces/acme-platform/.worktrees/win-builder',
      isolationMode: 'worktree',
      worktreeBranch: 'swarm/swarm-release-qa/win-builder',
      swarmContext: {
        swarmId: 'swarm-release-qa',
        threadId: 'thread-transport',
        workerName: 'win-builder',
        role: 'Transport & Build Worker',
        councilMode: 'council-build',
        distributedBoard: 'auto',
        channels: ['main', 'build'],
      },
      landingMode: 'patch',
      effectiveMode: 'turbo',
      notInherited: [],
      lifecycle: 'running',
      origin: { conversationId: 'conv-local-coord', hostId: 'local-hub', depth: 0, onComplete: 'notify_origin' },
      delegationChain: [
        { hostId: 'host-win-01', sessionId: 'sess-win-failover', agentName: 'win-builder', depth: 1, effectiveMode: 'turbo' },
      ],
      lastEventSeq: 48,
      activeTurnId: 'turn-win-09',
      queuedCount: 1,
      queuedTurnCount: 1,
      inputNeeded: [],
      model: 'frontier-reasoning',
      agentName: 'win-builder',
      supportsSteer: true,
      supportsFork: true,
      supportsModelSwitch: true,
      supportsModeSwitch: true,
      supportedModes: ['bridged', 'sandbox_auto', 'turbo'],
      latestSnapshot: {
        turnId: 'turn-win-09',
        status: 'running',
        text: 'Updated MultiTransportAdapter backoff and verified 14 failover unit assertions on Windows.',
        truncated: false,
        modifiedFiles: ['src/transport/failover.ts', 'tests/transport-failover.test.ts'],
        updatedAt: isoMinutesAgo(1),
      },
      createdAt: isoMinutesAgo(14),
      updatedAt: isoMinutesAgo(1),
    },
    {
      sessionId: 'sess-lin-sdk',
      driverKind: 'agy-sdk',
      driverProfile: 'local-coder',
      driverSessionId: 'sdk-lin-412',
      hostId: 'host-lin-02',
      workspaceId: 'acme-platform',
      workspacePath: '/srv/workspaces/acme-platform/.worktrees/linux-tester',
      isolationMode: 'worktree',
      worktreeBranch: 'swarm/swarm-release-qa/linux-tester',
      swarmContext: {
        swarmId: 'swarm-release-qa',
        threadId: 'thread-verification',
        workerName: 'linux-tester',
        role: 'Integration Test Suite',
        councilMode: 'council-build',
        distributedBoard: 'broker',
        channels: ['main', 'verify'],
      },
      landingMode: 'patch',
      effectiveMode: 'sandbox_auto',
      notInherited: ['turbo (auto-enrolled peer requires SAS step-up)'],
      lifecycle: 'completed',
      origin: { conversationId: 'conv-local-coord', hostId: 'local-hub', depth: 0, onComplete: 'notify_origin' },
      delegationChain: [
        { hostId: 'host-lin-02', sessionId: 'sess-lin-sdk', agentName: 'linux-tester', depth: 1, effectiveMode: 'sandbox_auto' },
      ],
      lastEventSeq: 32,
      queuedCount: 0,
      inputNeeded: [],
      model: 'local-coder',
      agentName: 'linux-tester',
      supportsSteer: false,
      supportsFork: true,
      supportsModelSwitch: false,
      supportsModeSwitch: false,
      latestSnapshot: {
        turnId: 'turn-lin-03',
        status: 'completed',
        text: 'Full Linux integration matrix passed (42/42 tests green in isolated worktree).',
        truncated: false,
        modifiedFiles: ['tests/integration/linux-matrix.test.ts'],
        updatedAt: isoMinutesAgo(3),
      },
      createdAt: isoMinutesAgo(13),
      updatedAt: isoMinutesAgo(3),
    },
    {
      sessionId: 'sess-mac-audit',
      driverKind: 'ahp-v1.1',
      driverProfile: 'xcode-verifier',
      driverSessionId: 'ahp-mac-204',
      hostId: 'host-mac-03',
      workspaceId: 'mobile-kit',
      workspacePath: '/Users/alex/src/mobile-kit/.worktrees/mac-verifier',
      isolationMode: 'worktree',
      worktreeBranch: 'swarm/swarm-release-qa/mac-verifier',
      swarmContext: {
        swarmId: 'swarm-release-qa',
        threadId: 'thread-verification',
        workerName: 'mac-verifier',
        role: 'macOS Signing & Build Check',
        councilMode: 'council-build',
        distributedBoard: 'auto',
        channels: ['main', 'verify'],
      },
      landingMode: 'ephemeral_branch',
      effectiveMode: 'bridged',
      notInherited: ['sandbox_auto (clamped to mac-arm64-runner hostPolicy bridged)'],
      lifecycle: 'needs_input',
      origin: { conversationId: 'conv-local-coord', hostId: 'local-hub', depth: 0, onComplete: 'notify_origin' },
      delegationChain: [
        { hostId: 'host-mac-03', sessionId: 'sess-mac-audit', agentName: 'mac-verifier', depth: 1, effectiveMode: 'bridged' },
      ],
      lastEventSeq: 21,
      activeTurnId: 'turn-mac-04',
      queuedCount: 0,
      inputNeeded: [pendingApprovals[0]],
      model: 'fast-coder',
      agentName: 'mac-verifier',
      supportsSteer: true,
      supportsFork: false,
      supportsModelSwitch: true,
      supportsModeSwitch: false,
      latestSnapshot: {
        turnId: 'turn-mac-04',
        status: 'needs_input',
        text: 'Apple TransportBridge test suite passed; awaiting human Allow to push ephemeral branch.',
        truncated: false,
        modifiedFiles: ['src/ios/TransportBridge.swift', 'Tests/TransportBridgeTests.swift'],
        updatedAt: isoMinutesAgo(2),
      },
      createdAt: isoMinutesAgo(11),
      updatedAt: isoMinutesAgo(2),
    },
  ];

  const sessionStreams = {
    'sess-win-failover': [
      {
        eventSeq: 41,
        timestamp: isoMinutesAgo(4),
        type: 'turn.delta',
        turnId: 'turn-win-09',
        channel: 'thought',
        text: 'Checking eventSeq cursor continuity when switching from overlay-https to relay-wss-e2ee under simulated packet loss...',
      },
      {
        eventSeq: 42,
        timestamp: isoMinutesAgo(3),
        type: 'turn.tool_call',
        turnId: 'turn-win-09',
        toolName: 'run_tests',
        toolStatus: 'completed',
        sourceAgent: 'subagent',
        subagentId: 'transport-qa-sub1',
        summary: 'Ran 14/14 MultiTransportAdapter cursor failover assertions (0 failed)',
        text: 'Command: npm run test:unit -- tests/unit/failover.test.mjs -> exit 0',
      },
      {
        eventSeq: 43,
        timestamp: isoMinutesAgo(2),
        type: 'turn.diff',
        turnId: 'turn-win-09',
        path: 'src/transport/failover.ts',
        summary: 'Preserve monotonic eventSeq cursor across overlay-https -> relay-wss-e2ee switch',
        diff: [
          '--- a/src/transport/failover.ts',
          '+++ b/src/transport/failover.ts',
          '@@ -42,8 +42,10 @@ export async function reconnectTransport(',
          '   const nextKind = pickNextHealthyTransport(order, failedSet);',
          '-  const cursor = resetOnSwitch ? 0 : state.lastEventSeq;',
          '+  // Preserve exact lossless eventSeq cursor across all 3 transport hops',
          '+  const cursor = Math.max(0, state.lastEventSeq);',
          '   await adapter.subscribe({',
          '     hostId: target.hostId,',
          '     afterEventSeq: cursor,',
          '+    preserveStreamOrder: true,',
          '   });',
          '   return { activeKind: nextKind, resumedFromSeq: cursor };',
          ' }',
        ].join('\n'),
      },
      {
        eventSeq: 44,
        timestamp: isoMinutesAgo(1),
        type: 'turn.delta',
        turnId: 'turn-win-09',
        channel: 'message',
        text: 'Lossless cursor continuity patch is ready for export_remote_patch verification; running final typecheck before packaging.',
      },
    ],
    'sess-lin-sdk': [
      {
        eventSeq: 30,
        timestamp: isoMinutesAgo(5),
        type: 'turn.tool_call',
        turnId: 'turn-lin-03',
        toolName: 'pytest_matrix',
        toolStatus: 'completed',
        summary: 'Verified Python AGY SDK local-compat worker isolation & clean process tree reap',
      },
      {
        eventSeq: 31,
        timestamp: isoMinutesAgo(4),
        type: 'turn.diff',
        turnId: 'turn-lin-03',
        path: 'tests/integration/linux-matrix.test.ts',
        diff: [
          '--- a/tests/integration/linux-matrix.test.ts',
          '+++ b/tests/integration/linux-matrix.test.ts',
          '@@ -18,4 +18,5 @@ describe("AGY SDK linux matrix", () => {',
          '   assert.equal(result.reapedChildren, 0);',
          '+  assert.equal(result.secretScrubCount, 0);',
          ' });',
        ].join('\n'),
      },
      {
        eventSeq: 32,
        timestamp: isoMinutesAgo(3),
        type: 'turn.completed',
        turnId: 'turn-lin-03',
        summary: 'All 42 Linux integration assertions passed.',
      },
    ],
    'sess-mac-audit': [
      {
        eventSeq: 18,
        timestamp: isoMinutesAgo(5),
        type: 'turn.delta',
        turnId: 'turn-mac-04',
        channel: 'thought',
        text: 'Preparing Swift TransportBridge test patch for ephemeral swarm branch handoff...',
      },
      {
        eventSeq: 19,
        timestamp: isoMinutesAgo(4),
        type: 'turn.diff',
        turnId: 'turn-mac-04',
        path: 'src/ios/TransportBridge.swift',
        diff: [
          '--- a/src/ios/TransportBridge.swift',
          '+++ b/src/ios/TransportBridge.swift',
          '@@ -24,6 +24,7 @@ final class TransportBridge {',
          '   func verifyPinnedFingerprint(_ sha256: String) -> Bool {',
          '+    guard sha256.count == 64 else { return false }',
          '     return pinnedFingerprints.contains(sha256.lowercased())',
          '   }',
          ' }',
        ].join('\n'),
      },
      {
        eventSeq: 20,
        timestamp: isoMinutesAgo(3),
        type: 'turn.tool_call',
        turnId: 'turn-mac-04',
        toolName: 'swift_test',
        toolStatus: 'completed',
        summary: 'TransportBridgeTests passed (19/19 checks)',
      },
      {
        eventSeq: 21,
        timestamp: isoMinutesAgo(2),
        type: 'approval.requested',
        turnId: 'turn-mac-04',
        toolName: 'run_command',
        summary: 'Push verified ephemeral branch refs/heads/swarm/swarm-release-qa/mac-verifier',
      },
    ],
  };

  const sessionQueues = {
    'sess-win-failover': [
      {
        turnId: 'turn-win-10',
        requestId: 'req-win-q10',
        queuedAt: isoMinutesAgo(1),
        promptPreview: 'Run npm run test:packaging and prepare export_remote_patch bundle.',
        position: 1,
        mode: 'queue',
        actor: 'human_sidecar',
      },
    ],
  };

  const swarmWorkstreams = [
    {
      swarmId: 'swarm-release-qa',
      title: 'Cross-Host Release QA & Failover Verification',
      councilMode: 'council-build',
      source: 'correlated',
      hostCount: 3,
      activeWorkerCount: 2,
      pendingApprovalCount: 1,
      threads: [
        {
          threadId: 'thread-transport',
          title: 'Transport Failover & Build',
          status: 'active',
          note: 'Windows + Local Coordinator',
          workers: [
            {
              workerName: 'coordinator',
              role: 'Release Coordinator',
              location: 'local',
              ownerLabel: 'coordinator@local',
              conversationId: 'conv-local-coord',
              threadId: 'thread-transport',
              status: 'working',
              pendingApprovals: 0,
              updatedAt: isoMinutesAgo(1),
            },
            {
              workerName: 'win-builder',
              role: 'Transport & Build',
              location: 'remote',
              hostId: 'host-win-01',
              hostDisplayName: 'dev-win-workstation',
              ownerLabel: 'win-builder@dev-win-workstation',
              sessionId: 'sess-win-failover',
              threadId: 'thread-transport',
              driverKind: 'agy-acp',
              status: 'working',
              lifecycle: 'running',
              activeTransport: 'overlay-https',
              pendingApprovals: 0,
              landingMode: 'patch',
              landingStatus: 'patch_ready',
              worktreeBranch: 'swarm/swarm-release-qa/win-builder',
              updatedAt: isoMinutesAgo(1),
            },
          ],
        },
        {
          threadId: 'thread-verification',
          title: 'Multi-OS Verification & Sign-Off',
          status: 'blocked',
          note: 'Linux passed · macOS awaiting approval',
          workers: [
            {
              workerName: 'linux-tester',
              role: 'Integration Matrix',
              location: 'remote',
              hostId: 'host-lin-02',
              hostDisplayName: 'build-linux-gpu',
              ownerLabel: 'linux-tester@build-linux-gpu',
              sessionId: 'sess-lin-sdk',
              threadId: 'thread-verification',
              driverKind: 'agy-sdk',
              driverProfile: 'local-coder',
              status: 'completed',
              lifecycle: 'completed',
              activeTransport: 'relay-wss-e2ee',
              pendingApprovals: 0,
              landingMode: 'patch',
              landingStatus: 'patch_ready',
              worktreeBranch: 'swarm/swarm-release-qa/linux-tester',
              updatedAt: isoMinutesAgo(3),
            },
            {
              workerName: 'mac-verifier',
              role: 'Apple Build Check',
              location: 'remote',
              hostId: 'host-mac-03',
              hostDisplayName: 'mac-arm64-runner',
              ownerLabel: 'mac-verifier@mac-arm64-runner',
              sessionId: 'sess-mac-audit',
              threadId: 'thread-verification',
              driverKind: 'ahp-v1.1',
              driverProfile: 'xcode-verifier',
              status: 'needs_input',
              lifecycle: 'needs_input',
              activeTransport: 'https-mtls',
              pendingApprovals: 1,
              landingMode: 'ephemeral_branch',
              landingStatus: 'active',
              worktreeBranch: 'swarm/swarm-release-qa/mac-verifier',
              updatedAt: isoMinutesAgo(2),
            },
          ],
        },
      ],
      workers: [],
      delegationEdges: [
        {
          parentSessionId: 'sess-win-failover',
          parentHostId: 'host-win-01',
          childSessionId: 'sess-lin-sdk',
          childHostId: 'host-lin-02',
          hopDepth: 2,
          effectiveMode: 'sandbox_auto',
        },
      ],
      localBoardPosts: [
        {
          seq: 1,
          agent: 'coordinator',
          channel: 'main',
          text: 'Started cross-host verification fan-out across Windows, Linux, and macOS hosts.',
          time: isoMinutesAgo(12),
        },
      ],
      distributedBoard: {
        backend: 'broker',
        endpointUrl: 'https://relay-34-73-10-20.sslip.io/v1/swarm/swarm-release-qa',
        headSeq: 4,
        posts: [
          {
            seq: 2,
            clientPostId: 'post-02',
            senderHostId: 'host-win-01',
            senderWorker: 'win-builder',
            channel: 'build',
            wakeTargets: ['@linux-tester'],
            text: '@linux-tester Transport failover patch committed; run integration matrix on your worktree.',
            time: isoMinutesAgo(6),
            createdAt: isoMinutesAgo(6),
            backend: 'broker',
          },
          {
            seq: 3,
            clientPostId: 'post-03',
            senderHostId: 'host-lin-02',
            senderWorker: 'linux-tester',
            channel: 'verify',
            wakeTargets: ['@all'],
            text: 'Linux integration matrix passed (42/42). Patch ready for coordinator review.',
            time: isoMinutesAgo(3),
            createdAt: isoMinutesAgo(3),
            backend: 'broker',
          },
          {
            seq: 4,
            clientPostId: 'post-04',
            senderHostId: 'host-mac-03',
            senderWorker: 'mac-verifier',
            channel: 'verify',
            wakeTargets: ['@coordinator'],
            text: 'Apple TransportBridgeTests passed (19/19); awaiting human approval to push ephemeral branch.',
            time: isoMinutesAgo(2),
            createdAt: isoMinutesAgo(2),
            backend: 'broker',
          },
        ],
      },
      updatedAt: isoMinutesAgo(1),
    },
  ];
  swarmWorkstreams[0].workers = swarmWorkstreams[0].threads.flatMap((t) => t.workers);

  const leases = [
    {
      schemaVersion: 1,
      leaseId: 'lease-win-perm',
      issuerHostId: 'host-win-01',
      issuerPublicKeyPem: makeFakePem('host-win-01'),
      subjectHostId: 'host-win-01',
      humanAuthorized: true,
      allowedWorkspaces: ['*'],
      allowedIsolations: ['worktree', 'folder', 'none'],
      maxMode: 'turbo',
      maxDepth: 0,
      maxMessagesPerHour: 0,
      maxArtifactBytes: 0,
      issuedAt: isoMinutesAgo(400),
      expiresAt: null,
      signature: 'sig-lease-win',
    },
    {
      schemaVersion: 1,
      leaseId: 'lease-lin-1y',
      issuerHostId: 'host-lin-02',
      issuerPublicKeyPem: makeFakePem('host-lin-02'),
      subjectHostId: 'host-lin-02',
      humanAuthorized: true,
      allowedWorkspaces: ['acme-platform', 'ml-pipeline'],
      allowedIsolations: ['worktree'],
      maxMode: 'sandbox_auto',
      maxDepth: 4,
      maxMessagesPerHour: 120,
      maxArtifactBytes: 2 * 1024 * 1024,
      issuedAt: isoMinutesAgo(180),
      expiresAt: isoDaysFromNow(364),
      signature: 'sig-lease-lin',
    },
    {
      schemaVersion: 1,
      leaseId: 'lease-mac-1y',
      issuerHostId: 'host-mac-03',
      issuerPublicKeyPem: makeFakePem('host-mac-03'),
      subjectHostId: 'host-mac-03',
      humanAuthorized: true,
      allowedWorkspaces: ['mobile-kit'],
      allowedIsolations: ['worktree'],
      maxMode: 'bridged',
      maxDepth: 3,
      maxMessagesPerHour: 60,
      maxArtifactBytes: 1024 * 1024,
      issuedAt: isoMinutesAgo(90),
      expiresAt: isoDaysFromNow(364),
      signature: 'sig-lease-mac',
    },
  ];

  const auditEntries = [
    {
      seq: 108,
      timestamp: isoMinutesAgo(2),
      hostId: 'host-mac-03',
      sessionId: 'sess-mac-audit',
      event: 'approval.requested',
      effectiveMode: 'bridged',
      decision: 'pending',
      actor: 'ahp-v1.1',
      details: { tool: 'run_command', reason: 'sandbox_auto_escalation' },
      prevHash: makeFakeHash('audit-107'),
      entryHash: makeFakeHash('audit-108'),
    },
    {
      seq: 107,
      timestamp: isoMinutesAgo(4),
      hostId: 'host-lin-02',
      sessionId: 'sess-lin-sdk',
      event: 'session.turn_completed',
      effectiveMode: 'sandbox_auto',
      decision: 'completed',
      actor: 'agy-sdk:local-coder',
      details: { modifiedFiles: 1, durationMs: 18420 },
      prevHash: makeFakeHash('audit-106'),
      entryHash: makeFakeHash('audit-107'),
    },
    {
      seq: 106,
      timestamp: isoMinutesAgo(8),
      hostId: 'host-win-01',
      sessionId: 'sess-win-failover',
      event: 'transport.failover_verified',
      effectiveMode: 'turbo',
      decision: 'allow',
      actor: 'human_sidecar',
      details: { transport: 'overlay-https', rttMs: 4 },
      prevHash: makeFakeHash('audit-105'),
      entryHash: makeFakeHash('audit-106'),
    },
    {
      seq: 105,
      timestamp: isoMinutesAgo(15),
      hostId: 'host-win-01',
      event: 'host.sas_promoted',
      effectiveMode: 'turbo',
      decision: 'promoted',
      actor: 'human_cli',
      details: { sasDigits: '482917', permanent: true },
      prevHash: makeFakeHash('audit-104'),
      entryHash: makeFakeHash('audit-105'),
    },
  ];

  const discoveredHosts = [
    {
      hostId: 'host-edge-04',
      displayName: 'edge-linux-arm64',
      publicKeyPem: makeFakePem('host-edge-04'),
      ownerEmail: 'alex.dev@example.com',
      ownerHd: 'example.com',
      source: 'both',
      identityProvider: 'google-oidc-broker',
      availableTransports: ['overlay-https', 'relay-wss-e2ee'],
      autoEnrollMaxMode: 'sandbox_auto',
      alreadyPaired: false,
      enrollmentStatus: 'discovered',
      stepUpRequiredForTurbo: true,
      lastSeenAt: isoMinutesAgo(1),
    },
    {
      hostId: 'host-win-01',
      displayName: 'dev-win-workstation',
      ownerEmail: 'alex.dev@example.com',
      ownerHd: 'example.com',
      source: 'both',
      identityProvider: 'google-oidc-broker',
      availableTransports: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
      autoEnrollMaxMode: 'sandbox_auto',
      alreadyPaired: true,
      enrollmentStatus: 'trusted_turbo',
      stepUpRequiredForTurbo: false,
      lastSeenAt: isoMinutesAgo(1),
    },
  ];

  const authStatus = {
    signedIn: true,
    hostId: 'local-workstation',
    email: 'alex.dev@example.com',
    sub: 'google-sub-demo-001',
    hd: 'example.com',
    brokerUrl: 'https://ag-remote-broker-demo-ue.a.run.app',
    signedInAt: isoMinutesAgo(600),
    expiresAt: isoDaysFromNow(28),
    identityProvider: 'google-oidc-broker',
    overlayAvailable: true,
    overlayIdentity: 'alex.dev@mesh.example',
    overlayNodeStableId: 'node-local-00',
  };

  const setupStatus = {
    checkedAt: isoMinutesAgo(1),
    platform: 'win32',
    arch: 'x64',
    hostname: 'local-workstation',
    configDir: '~/.gemini/config/antigravity-remote',
    hostId: 'local-workstation',
    isElevated: false,
    overallStatus: 'needs_config',
    detectedEndpoints: {
      brokerUrl: 'https://ag-remote-broker-demo-ue.a.run.app',
      lanIps: ['10.20.4.10'],
      httpsPort: 8443,
      overlayIp: '100.64.0.10',
      overlayDnsName: 'local-workstation.mesh.example',
    },
    cards: [
      {
        mode: 'core',
        title: 'Core Runtime & Hub Pipe',
        description: 'Node.js 26 Active LTS, plugin bundle parity, and authenticated Local Hub IPC.',
        status: 'ready',
        ready: true,
        summary: `Node v26.15.0 · Plugin v${PLUGIN_VERSION} · Local Hub online`,
        checks: [
          { id: 'node', label: 'Node.js >= 26.0.0', status: 'pass', detail: 'v26.15.0', fixable: false },
          { id: 'hub', label: 'Local Hub Named Pipe', status: 'pass', detail: 'Healthy', fixable: false },
        ],
        missingPrereqs: [],
        canAutoConfigure: true,
        requiresAdminForFullSetup: false,
      },
      {
        mode: 'relay',
        title: 'GCP Split-Origin E2EE Relay & OIDC',
        description: 'Zero-port outbound WebSocket relay with X25519 + AES-256-GCM encryption.',
        status: 'ready',
        ready: true,
        summary: 'Signed in via Google OIDC · E2EE Relay healthy (26 ms)',
        checks: [
          { id: 'oidc', label: 'Broker Attestation', status: 'pass', detail: '28d remaining', fixable: false },
          { id: 'wss', label: 'Relay WSS Handshake', status: 'pass', detail: 'Connected', fixable: false },
        ],
        missingPrereqs: [],
        canAutoConfigure: true,
        requiresAdminForFullSetup: false,
      },
      {
        mode: 'lan_mtls',
        title: 'Direct LAN mTLS (TCP 8443)',
        description: 'Mutual-auth TLS 1.3 transport with SHA-256 certificate pinning.',
        status: 'ready',
        ready: true,
        summary: 'Certificates provisioned · Port 8443 reachable',
        checks: [
          { id: 'cert', label: 'Host mTLS Keypair', status: 'pass', detail: 'Ed25519 + ECDSA P-256', fixable: false },
          { id: 'fw', label: 'Firewall Rule (8443)', status: 'pass', detail: 'Allow inbound LAN', fixable: true, requiresAdmin: true },
        ],
        missingPrereqs: [],
        canAutoConfigure: true,
        requiresAdminForFullSetup: true,
      },
      {
        mode: 'overlay',
        title: 'Mesh Overlay (Headscale / Tailscale)',
        description: 'Direct WireGuard LAN/WAN transport with Whois/PoP verification.',
        status: 'needs_config',
        ready: false,
        summary: 'Overlay node online; local HTTPS service bind pending activation',
        checks: [
          { id: 'mesh', label: 'Overlay Node Status', status: 'pass', detail: '100.64.0.10 online', fixable: false },
          { id: 'bind', label: 'Overlay HTTPS Listener', status: 'warn', detail: 'Enable in daemon-config', fixable: true },
        ],
        missingPrereqs: [],
        canAutoConfigure: true,
        requiresAdminForFullSetup: false,
      },
    ],
  };

  const updateStatus = {
    currentVersion: PLUGIN_VERSION,
    latestVersion: PLUGIN_VERSION,
    updateAvailable: false,
    state: 'up_to_date',
    repo: 'radux-technologies/AntiGravity-Remote',
    authSource: 'gh_cli',
    lastCheckedAt: isoMinutesAgo(15),
    nextCheckAt: isoMinutesFromNow(705),
    config: {
      repo: 'radux-technologies/AntiGravity-Remote',
      channel: 'stable',
      autoCheck: true,
      autoApply: false,
      checkIntervalMinutes: 720,
      autoRefreshMcp: true,
      autoRestartOnStalePlugin: true,
      updatePlugin: true,
      updateHostDaemon: true,
      updateCli: true,
      hasCustomToken: false,
    },
    rollbackAvailable: true,
    rollbackVersion: '6.0.0',
    reloadRequired: false,
    fleetUpgradeCommand: 'antigravity-remote hosts upgrade',
  };

  let eventCounter = 100;
  const sseClients = new Set();
  const sseTickets = new Set();
  const eventHistory = [];

  const emitEvent = (ev) => {
    eventCounter += 1;
    const envelope = {
      eventSeq: eventCounter,
      eventId: `ev-${eventCounter}`,
      timestamp: new Date().toISOString(),
      ...ev,
    };
    eventHistory.push(envelope);
    const frame = `id: ${envelope.eventId}\nevent: ${envelope.type}\ndata: ${JSON.stringify(envelope)}\n\n`;
    for (const res of sseClients) {
      if (!res.writableEnded) {
        res.write(frame);
      }
    }
    return envelope;
  };

  let hubSyncEnabled = true;
  let hubSyncRevision = 14;
  const fixtureFirewallByHostId = new Map([
    [
      'host-win-01',
      {
        platform: 'win32',
        backend: 'windows_netsecurity',
        status: 'missing',
        autoManageFirewall: true,
        elevated: false,
        rules: [
          {
            name: 'AntiGravity-Remote-HTTPS-In-TCP-LAN',
            service: 'https',
            protocol: 'TCP',
            port: 8443,
            scope: 'lan',
            present: true,
            profiles: ['Private', 'Domain'],
          },
          {
            name: 'AntiGravity-Remote-gRPC-In-TCP-LAN',
            service: 'grpc',
            protocol: 'TCP',
            port: 8444,
            scope: 'lan',
            present: false,
            profiles: ['Private', 'Domain'],
          },
        ],
        commandHint: 'antigravity-remote host firewall sync',
      },
    ],
  ]);
  let hubConfigState = {
    defaultMode: 'bridged',
    defaultBrokerUrl: authStatus.brokerUrl,
    failbackProbeIntervalMs: 30_000,
    defaultTransportOrder: ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
    mirrorToDesktopConversations: 'off',
    agentControlPolicy: 'standard',
    autoRolloutHubId: 'local-workstation',
  };
  const headscaleNodes = [
    {
      id: '1',
      name: 'local-workstation',
      givenName: 'local-workstation',
      ipAddresses: ['100.64.0.10'],
      user: { id: '1', name: 'alex' },
      online: true,
      lastSeen: isoMinutesAgo(0),
      expiry: null,
    },
    {
      id: '2',
      name: 'dev-win-workstation',
      givenName: 'dev-win-workstation',
      ipAddresses: ['100.64.0.11'],
      user: { id: '1', name: 'alex' },
      online: true,
      lastSeen: isoMinutesAgo(1),
      expiry: isoDaysFromNow(180),
    },
  ];
  const headscaleRoutes = [
    {
      id: '10',
      prefix: '10.20.4.0/24',
      advertised: true,
      enabled: true,
      isPrimary: true,
      node: headscaleNodes[0],
    },
  ];
  const headscalePreauthKeys = [
    {
      id: '101',
      prefix: 'hskey-a1b2',
      user: 'alex',
      reusable: true,
      ephemeral: false,
      used: false,
      expiration: isoDaysFromNow(7),
      createdAt: isoMinutesAgo(300),
      aclTags: ['tag:fleet-host'],
    },
  ];
  const buildMetricsBuckets = (range, sourceFilter) => {
    const count = range === '1h' ? 12 : range === '24h' ? 24 : 28;
    const stepMs = range === '1h' ? 300_000 : range === '24h' ? 3_600_000 : 21_600_000;
    const nowMs = Date.now();
    const out = [];
    for (let i = count - 1; i >= 0; i -= 1) {
      const bucketStartMs = Math.floor((nowMs - i * stepMs) / 300_000) * 300_000;
      if (!sourceFilter || sourceFilter === 'local-workstation') {
        out.push({
          sourceKind: 'local_hub',
          sourceId: 'local-workstation',
          bucketStartMs,
          metrics: {
            ipcRequests: 40 + ((i * 7) % 35),
            ipcErrors: i % 9 === 0 ? 1 : 0,
            rpcLatencyAvgMs: 14 + ((i * 3) % 12),
            rpcLatencyP95Ms: 38 + ((i * 5) % 24),
            relayRttAvgMs: 24 + (i % 8),
            directRttAvgMs: 4 + (i % 3),
            transportFailovers: i === 5 ? 1 : 0,
            sessionsCreated: i % 4 === 0 ? 2 : 1,
            sessionsCompleted: i % 3 === 0 ? 1 : 0,
            sessionsFailed: 0,
          },
        });
      }
      if (!sourceFilter || sourceFilter === 'relay-us-east') {
        out.push({
          sourceKind: 'relay',
          sourceId: 'relay-us-east',
          bucketStartMs,
          metrics: {
            framesRelayed: 220 + ((i * 29) % 180),
            bytesRelayed: 140_000 + ((i * 19_000) % 120_000),
            ticketRejects: i === 11 ? 1 : 0,
            activeHosts: 3,
            activeCallers: 2,
          },
        });
      }
    }
    return out;
  };
  const remoteRevocations = [];
  const hostStatusById = {
    'host-win-01': 'online',
    'host-lin-02': 'online',
    'host-mac-03': 'online',
  };
  const a2aBindingByHostId = {
    'host-win-01': 'HTTP+JSON',
    'host-lin-02': 'GRPC',
  };
  const agentCardsByHostId = {
    'host-win-01': {
      name: 'dev-win-workstation',
      protocolVersion: '1.0',
      skills: [
        { id: 'build-verify', name: 'Build & Verify', description: 'Run workspace build and unit test suite.' },
      ],
      signatures: [{ protected: 'eyJhbGciOiJFZERTQSJ9', signature: 'fixture-sig' }],
    },
  };

  const getFleetSnapshot = () => ({
    localHostId: 'local-workstation',
    hosts,
    hostStatusById,
    sessions,
    pendingApprovals: pendingApprovals.filter((a) => a.status === 'pending'),
    transportStatus,
    transportSummaryByHostId,
    a2aBindingByHostId,
    agentCardsByHostId,
    authStatus,
    healthAlerts: [],
    swarmWorkstreams,
    cursors: {
      'host-win-01': 48,
      'host-lin-02': 32,
      'host-mac-03': 21,
    },
  });

  const handleAction = (name, args = {}) => {
    switch (name) {
      case 'app_get_fleet_state':
        return getFleetSnapshot();
      case 'app_poll_events': {
        return {
          events: [],
          cursors: getFleetSnapshot().cursors,
          pendingApprovals: pendingApprovals.filter((a) => a.status === 'pending'),
        };
      }
      case 'app_manage_lease':
        return { leases };
      case 'app_read_audit_tail': {
        const hostFilter = typeof args.hostId === 'string' ? args.hostId : '';
        return {
          entries: hostFilter ? auditEntries.filter((e) => e.hostId === hostFilter) : auditEntries,
        };
      }
      case 'app_auth_status':
        return authStatus;
      case 'app_discover_hosts':
        return {
          hosts: discoveredHosts,
          brokerUrl: authStatus.brokerUrl,
          overlayAvailable: true,
        };
      case 'app_promote_peer_turbo': {
        const hostId = args.hostId || 'host-lin-02';
        if (args.action === 'challenge') {
          return {
            status: 'challenge_issued',
            hostId,
            peerHostId: hostId,
            challengeId: 'sas-chal-482917',
            sasDigits: '482917',
            sasCodeDisplay: '482-917',
            sasWordsDisplay: 'amber cedar falcon',
            sasFormatted: '482-917 (amber cedar falcon)',
            expiresAt: isoMinutesFromNow(5),
            cliFallbackCommand: `antigravity-remote host promote-peer ${hostId} --mode turbo --sas 482917 --challenge sas-chal-482917`,
          };
        }
        return {
          status: 'promoted',
          hostId,
          peerHostId: hostId,
          turboPromotedAt: new Date().toISOString(),
        };
      }
      case 'app_get_swarm_workstreams':
        return {
          swarms: swarmWorkstreams,
          updatedAt: new Date().toISOString(),
        };
      case 'app_get_session_stream': {
        const sid = args.sessionId || 'sess-win-failover';
        const entries = sessionStreams[sid] ?? [];
        const afterSeq = typeof args.afterEventSeq === 'number' ? args.afterEventSeq : 0;
        const filtered = entries.filter((e) => e.eventSeq > afterSeq);
        return {
          sessionId: sid,
          hostId: sessions.find((s) => s.sessionId === sid)?.hostId ?? 'host-win-01',
          entries: filtered,
          lastEventSeq: entries[entries.length - 1]?.eventSeq ?? afterSeq,
          truncated: false,
        };
      }
      case 'app_get_setup_status':
        return setupStatus;
      case 'app_plan_setup':
        return {
          planId: 'plan-overlay-01',
          planHash: 'a94f3c2e1b8d47109c3a',
          createdAt: new Date().toISOString(),
          expiresAt: isoMinutesFromNow(10),
          modes: args.modes ?? ['overlay'],
          steps: [
            {
              stepId: 'overlay-bind',
              mode: 'overlay',
              title: 'Enable Overlay HTTPS Listener in daemon-config.json',
              description: 'Binds HostDaemon TLS listener to local overlay IP 100.64.0.10:8443.',
              scope: 'user',
              alreadySatisfied: false,
              commandPreview: 'Edit daemon-config.json locally on the host and restart AntiGravityRemoteHost.',
              filesTouched: ['~/.gemini/config/antigravity-remote/daemon-config.json'],
              requiresRestart: true,
            },
          ],
          pendingUserSteps: 1,
          pendingAdminSteps: 0,
          hasAdminSteps: false,
          warnings: [],
        };
      case 'app_get_update_status':
      case 'app_check_updates':
        return updateStatus;
      case 'app_resolve_approval': {
        const idx = pendingApprovals.findIndex((a) => a.approvalId === args.approvalId);
        if (idx >= 0) {
          const appr = pendingApprovals[idx];
          pendingApprovals[idx] = {
            ...appr,
            status: args.decision === 'approve' ? 'approved' : 'denied',
          };
          const sess = sessions.find((s) => s.sessionId === appr.sessionId);
          if (sess) {
            sess.lifecycle = args.decision === 'approve' ? 'running' : 'idle';
            sess.inputNeeded = [];
            sess.lastEventSeq += 3;
            sess.updatedAt = new Date().toISOString();
            sess.ephemeralBranch = {
              branchName: 'refs/heads/swarm/swarm-release-qa/mac-verifier',
              commitSha: '9d4c2a1b',
              remoteName: 'origin',
            };
          }
          const macWorker = swarmWorkstreams[0].threads[1].workers.find(
            (w) => w.sessionId === appr.sessionId,
          );
          if (macWorker) {
            macWorker.pendingApprovals = 0;
            macWorker.status = 'completed';
            macWorker.lifecycle = 'completed';
            macWorker.landingStatus = 'branch_pushed';
          }
          swarmWorkstreams[0].pendingApprovalCount = 0;

          const resolvedEntry = {
            eventSeq: 22,
            timestamp: new Date().toISOString(),
            type: 'approval.resolved',
            turnId: appr.turnId,
            toolStatus: args.decision === 'approve' ? 'approved' : 'denied',
            summary: `Human ${args.decision} (${appr.approvalId}) via Sidecar Cockpit`,
          };
          const deltaEntry = {
            eventSeq: 23,
            timestamp: new Date().toISOString(),
            type: 'turn.delta',
            turnId: appr.turnId,
            channel: 'message',
            text: 'Pushed verified ephemeral branch refs/heads/swarm/swarm-release-qa/mac-verifier (commit 9d4c2a1b). Ready for independent review.',
          };
          sessionStreams[appr.sessionId] = [
            ...(sessionStreams[appr.sessionId] ?? []),
            resolvedEntry,
            deltaEntry,
          ];
          emitEvent({
            hostId: appr.hostId,
            sessionId: appr.sessionId,
            turnId: appr.turnId,
            type: 'approval.resolved',
            payload: { approvalId: appr.approvalId, decision: args.decision },
          });
          emitEvent({
            hostId: appr.hostId,
            sessionId: appr.sessionId,
            turnId: appr.turnId,
            type: 'turn.delta',
            payload: { channel: 'message', text: deltaEntry.text },
          });
          return {
            resolved: true,
            approvalId: appr.approvalId,
            status: args.decision === 'approve' ? 'approved' : 'denied',
          };
        }
        return { resolved: true, approvalId: args.approvalId ?? '', status: 'approved' };
      }
      case 'app_get_session_queue': {
        const sid = args.sessionId || 'sess-win-failover';
        return { sessionId: sid, queue: sessionQueues[sid] ?? [] };
      }
      case 'app_get_host_diagnostics': {
        const hid = args.hostId || 'host-win-01';
        const h = hosts.find((x) => x.hostId === hid) ?? hosts[0];
        return {
          hostId: h.hostId,
          displayName: h.displayName,
          daemonVersion: PLUGIN_VERSION,
          capturedAt: new Date().toISOString(),
          uptimeSec: h.daemonUptimeSec,
          pid: h.daemonPid,
          serviceStatus: h.serviceStatus,
          remoteAdminStatus: h.remoteAdminStatus,
          platform: h.resources.platform,
          arch: h.resources.arch,
          cpuCount: h.resources.cpuCount,
          cpuPercent: h.cpuPercent,
          memoryBytes: h.resources.memoryBytes,
          freeMemoryBytes: h.resources.freeMemoryBytes,
          diskTotalBytes: h.diskTotalBytes,
          diskFreeBytes: h.diskFreeBytes,
          activeSessions: h.activeSessions,
          pendingCreations: h.pendingCreations,
          transportDiagnostics: h.transportDiagnostics,
          firewallStatus: fixtureFirewallByHostId.get(h.hostId) ?? {
            platform: h.resources.platform,
            backend: h.resources.platform === 'win32' ? 'windows_netsecurity' : h.resources.platform === 'darwin' ? 'macos_alf' : 'ufw',
            status: 'ok',
            autoManageFirewall: true,
            elevated: true,
            rules: [
              {
                name: 'AntiGravity-Remote-HTTPS-In-TCP-LAN',
                service: 'https',
                protocol: 'TCP',
                port: 8443,
                scope: 'lan',
                present: true,
              },
              {
                name: 'AntiGravity-Remote-gRPC-In-TCP-LAN',
                service: 'grpc',
                protocol: 'TCP',
                port: 8444,
                scope: 'lan',
                present: true,
              },
            ],
          },
          drivers: h.drivers,
          recentErrorCount: 0,
        };
      }
      case 'app_get_host_daemon_logs': {
        const hid = args.hostId || 'host-win-01';
        return {
          entries: [
            {
              seq: 401,
              timestamp: isoMinutesAgo(6),
              level: 'info',
              source: 'overlay-https',
              hostId: hid,
              message: 'Verified Ed25519 PoP session handshake from local-workstation (4 ms RTT)',
            },
            {
              seq: 402,
              timestamp: isoMinutesAgo(3),
              level: 'info',
              source: 'agy-acp',
              hostId: hid,
              sessionId: 'sess-win-failover',
              message: 'Isolated git worktree swarm/swarm-release-qa/win-builder synced cleanly',
            },
            {
              seq: 403,
              timestamp: isoMinutesAgo(1),
              level: 'info',
              source: 'swarm-board',
              hostId: hid,
              message: 'Posted E2EE swarm update #2 to #build (HKDF-SHA256 + AES-256-GCM)',
            },
          ],
        };
      }
      case 'app_get_host_config': {
        const hid = args.hostId || 'host-win-01';
        const h = hosts.find((x) => x.hostId === hid) ?? hosts[0];
        return {
          hostId: h.hostId,
          remoteAdminStatus: h.remoteAdminStatus ?? 'operational',
          configHash: makeFakeHash(`cfg-${h.hostId}`).slice(0, 24),
          capturedAt: new Date().toISOString(),
          hostPolicy: {
            schemaVersion: 1,
            hostId: h.hostId,
            maxAllowedMode: h.maxAllowedMode,
            allowTurbo: h.maxAllowedMode === 'turbo',
            unrestrictedTurbo: Boolean(h.unrestrictedTurbo),
            allowArbitraryCwd: Boolean(h.allowArbitraryCwd),
            allowEphemeralBranchPush: true,
            defaultDriver: 'agy-acp',
            allowedDrivers: h.drivers.map((d) => d.kind),
            maxConcurrentSessions: 0,
            maxDepth: 0,
            rateLimitMessagesPerHour: 0,
            approvalTimeoutSec: 900,
            maxSnapshotBytes: 0,
            maxPatchBytes: 0,
            maxStageBytes: 0,
            hardDenyPathGlobs: ['**/.env*'],
            hardDenyCommandRegexes: [],
            sandboxAutoEscalateRegexes: ['git\\s+push'],
            workspaces: h.workspaces,
            trustedPeers: [],
          },
          daemonConfig: {
            httpsPort: 8443,
            overlayEnabled: true,
            overlayTlsMode: 'pinned-pop',
            relay: { enabled: true, brokerUrl: authStatus.brokerUrl },
            inboundA2a: h.inboundA2a ?? { enabled: false },
          },
        };
      }
      case 'app_run_fleet_upgrade': {
        return {
          jobId: 'upg-800-rolling',
          status: 'completed',
          dryRun: Boolean(args.dryRun),
          aborted: false,
          startedAt: isoMinutesAgo(1),
          finishedAt: new Date().toISOString(),
          targetVersion: PLUGIN_VERSION,
          hosts: [
            {
              orderIndex: 0,
              hostId: 'host-win-01',
              displayName: 'dev-win-workstation',
              role: 'remote',
              platform: 'win32',
              isLocal: false,
              status: 'upgraded',
              previousVersion: '6.0.0',
              daemonVersion: PLUGIN_VERSION,
              sha256Verified: true,
              probeHealthy: true,
              detail: 'SHA-256 verified & health probe green',
            },
            {
              orderIndex: 1,
              hostId: 'host-lin-02',
              displayName: 'build-linux-gpu',
              role: 'remote',
              platform: 'linux',
              isLocal: false,
              status: 'upgraded',
              previousVersion: '6.0.0',
              daemonVersion: PLUGIN_VERSION,
              sha256Verified: true,
              probeHealthy: true,
              detail: 'systemd unit restarted cleanly',
            },
            {
              orderIndex: 2,
              hostId: 'host-mac-03',
              displayName: 'mac-arm64-runner',
              role: 'remote',
              platform: 'darwin',
              isLocal: false,
              status: 'upgraded',
              previousVersion: '6.0.0',
              daemonVersion: PLUGIN_VERSION,
              sha256Verified: true,
              probeHealthy: true,
              detail: 'launchd agent verified',
            },
          ],
        };
      }
      case 'app_list_host_drivers': {
        const h = hosts.find((x) => x.hostId === args.hostId) ?? hosts[0];
        return { drivers: h.drivers };
      }
      case 'app_get_hub_config':
        return {
          configPath: '~/.gemini/config/antigravity-remote/hub-config.json',
          config: { ...hubConfigState },
        };
      case 'app_update_hub_config': {
        const patch = args.patch && typeof args.patch === 'object' ? args.patch : {};
        hubConfigState = { ...hubConfigState, ...patch };
        if (patch.defaultBrokerUrl === '') delete hubConfigState.defaultBrokerUrl;
        return { ok: true, config: { ...hubConfigState }, updatedFields: Object.keys(patch) };
      }
      case 'app_update_host_policy_ui':
        return {
          ok: true,
          hostId: args.hostId,
          transportOrder: Array.isArray(args.transportOrder)
            ? args.transportOrder
            : ['overlay-https', 'relay-wss-e2ee', 'https-mtls'],
          allowedIdentities: Array.isArray(args.allowedIdentities)
            ? args.allowedIdentities
            : ['alex.dev@example.com'],
        };
      case 'app_update_host_policy': {
        const hid = args.hostId || 'host-win-01';
        return {
          policy: handleAction('app_get_host_config', { hostId: hid }).hostPolicy,
          hotReloaded: true,
          restartRequired: false,
          diffSummary: Object.keys(args.patch ?? {}),
          configHash: makeFakeHash(`cfg-${hid}-next`).slice(0, 24),
        };
      }
      case 'app_update_host_daemon_config': {
        const hid = args.hostId || 'host-win-01';
        return {
          config: handleAction('app_get_host_config', { hostId: hid }).daemonConfig,
          restartRequired: false,
          diffSummary: Object.keys(args.patch ?? {}),
          configHash: makeFakeHash(`cfg-${hid}-next`).slice(0, 24),
        };
      }
      case 'app_update_known_host': {
        const h = hosts.find((x) => x.hostId === args.hostId) ?? hosts[0];
        return { ok: true, host: { hostId: h.hostId, displayName: h.displayName }, updatedFields: Object.keys(args.patch ?? {}) };
      }
      case 'app_get_agent_card': {
        const hid = args.hostId || 'host-win-01';
        const card = agentCardsByHostId[hid] ?? {
          name: hid,
          protocolVersion: '1.0',
          skills: [],
          signatures: [{ protected: 'eyJhbGciOiJFZERTQSJ9', signature: 'fixture-sig' }],
        };
        return {
          hostId: hid,
          agentCard: card,
          verified: true,
          verifiedKid: `ed25519-${hid}`,
          binding: a2aBindingByHostId[hid] ?? 'HTTP+JSON',
          fetchedAt: new Date().toISOString(),
        };
      }
      case 'app_discover_swarms':
        return {
          swarms: swarmWorkstreams,
          discoveredCount: swarmWorkstreams.length,
        };
      case 'app_send_session_message':
      case 'app_post_swarm_message': {
        if (args.swarmBoard || name === 'app_post_swarm_message') {
          const swarmId = args.swarmBoard?.swarmId ?? args.swarmId ?? swarmWorkstreams[0]?.swarmId;
          const sw = swarmWorkstreams.find((s) => s.swarmId === swarmId);
          const nextSeq = (sw?.distributedBoard?.headSeq ?? 0) + 1;
          if (sw?.distributedBoard) {
            sw.distributedBoard.headSeq = nextSeq;
            sw.distributedBoard.posts.push({
              seq: nextSeq,
              senderWorker: 'operator',
              senderHostId: 'local-workstation',
              verifiedActor: 'human_sidecar',
              channel: args.swarmBoard?.channel ?? args.channel ?? 'main',
              wakeTargets: [],
              text: String(args.message ?? ''),
              time: new Date().toISOString(),
              createdAt: new Date().toISOString(),
            });
          }
          return {
            ok: true,
            status: 'delivered',
            queuedCount: 0,
            seq: nextSeq,
            sessionId: args.sessionId ?? '',
          };
        }
        return {
          ok: true,
          status: 'accepted',
          queuedCount: 1,
          sessionId: args.sessionId ?? 'sess-win-failover',
        };
      }
      case 'app_get_session_history': {
        const sid = args.sessionId || 'sess-win-failover';
        const beforeSeq = typeof args.beforeSeq === 'number' ? args.beforeSeq : 100;
        const events = [
          {
            eventSeq: Math.max(1, beforeSeq - 2),
            eventId: `hist-${sid}-1`,
            type: 'turn.started',
            timestamp: isoMinutesAgo(18),
            hostId: 'host-win-01',
            sessionId: sid,
            payload: {},
          },
          {
            eventSeq: Math.max(2, beforeSeq - 1),
            eventId: `hist-${sid}-2`,
            type: 'turn.completed',
            timestamp: isoMinutesAgo(15),
            hostId: 'host-win-01',
            sessionId: sid,
            payload: {},
          },
        ];
        return { events, hasMore: false, oldestSeq: events[0].eventSeq, newestSeq: events[1].eventSeq };
      }
      case 'app_export_patch':
      case 'app_export_remote_patch':
        return {
          patch: 'diff --git a/src/index.ts b/src/index.ts\n--- a/src/index.ts\n+++ b/src/index.ts\n@@ -1 +1 @@\n-export const ok = false;\n+export const ok = true;\n',
          changedFiles: ['src/index.ts'],
          bytes: 126,
          truncated: false,
        };
      case 'app_fetch_artifact':
        return {
          relativePath: String(args.relativePath ?? 'README.md'),
          content: '// Fixture artifact preview\nexport const ok = true;\n',
          bytes: 51,
          truncated: false,
        };
      case 'app_push_ephemeral_branch':
        return {
          branchName: 'refs/heads/swarm/fixture/worker-1',
          commitSha: '9d4c2a1b8e7f6051',
          remoteName: 'origin',
        };
      case 'app_handoff_to_chat':
        return {
          ok: true,
          conversationId: 'conv-handoff-01',
          prompt: `Handoff: ${args.title ?? 'session'}`,
          fallbackToHostSendMessage: false,
        };
      case 'app_check_updates':
        updateStatus.lastCheckedAt = new Date().toISOString();
        return { ...updateStatus };
      case 'app_update_config':
        updateStatus.config = { ...updateStatus.config, ...args };
        return { ...updateStatus, hasGithubToken: Boolean(updateStatus.config.hasCustomToken) };
      case 'app_rollback_update':
        return {
          ok: true,
          restoredVersion: updateStatus.rollbackVersion,
          previousVersion: PLUGIN_VERSION,
          reloadRequired: true,
          mcpRefreshed: true,
          message: `Restored backup v${updateStatus.rollbackVersion} (fixture).`,
        };
      case 'app_apply_setup':
        return {
          jobId: 'setup-job-fixture-1',
          planId: 'plan-fixture',
          planHash: String(args.planHash ?? 'hash'),
          modes: ['core'],
          status: 'completed',
          startedAt: new Date().toISOString(),
          completedAt: new Date().toISOString(),
          includeAdminElevation: Boolean(args.includeAdminElevation),
          steps: [],
          logs: [{ seq: 1, timestamp: new Date().toISOString(), level: 'info', message: 'Fixture setup applied cleanly.' }],
          requiresRestart: false,
        };
      case 'app_get_setup_job':
        return handleAction('app_apply_setup', { planHash: 'hash' });
      case 'app_create_session':
        return {
          sessionId: `sess-new-${Date.now().toString(36)}`,
          hostId: args.hostId || 'host-win-01',
          lifecycle: 'running',
        };
      case 'app_update_session_control':
        return { applied: true, message: 'Applied live control (fixture).' };
      case 'app_get_hub_diagnostics':
        return {
          pid: 18420,
          uptimeSec: 14_820,
          startedAtMs: Date.now() - 14_820_000,
          version: PLUGIN_VERSION,
          nodeVersion: process.version,
          memoryRssBytes: 98 * 1024 * 1024,
          heapUsedBytes: 42 * 1024 * 1024,
          pipePath: '\\\\.\\pipe\\antigravity-remote-hub',
          connectedIpcClients: 3,
          ipcClientsByKind: { mcp: 1, sidecar: 1, daemon: 1 },
          sseSubscribers: 1,
          activeAdapters: 3,
          inMemoryCounts: {
            hosts: hosts.length,
            sessions: sessions.length,
            pendingApprovals: pendingApprovals.filter((a) => a.status === 'pending').length,
            swarms: swarmWorkstreams.length,
            events: 142,
          },
          localDaemonAttached: true,
          syncStatus: {
            enabled: hubSyncEnabled,
            revision: hubSyncRevision,
            lastSyncedAtMs: Date.now() - 90_000,
            conflict: false,
            brokerUrl: authStatus.brokerUrl,
          },
          autoRolloutFleet: true,
          agentControlPolicy: hubConfigState.agentControlPolicy,
          peerHubs: [
            {
              hostId: 'host-mac-03',
              label: 'mac-arm64-runner',
              localHubStatus: {
                running: true,
                pid: 4120,
                version: PLUGIN_VERSION,
                uptimeSec: 9_400,
                autoRolloutFleet: false,
                syncEnabled: true,
                syncRevision: hubSyncRevision,
              },
            },
          ],
          competingAutoRolloutHubs: [],
        };
      case 'app_get_hub_logs': {
        const count = Math.min(1000, Math.max(1, Number(args.lines) || 200));
        return {
          ok: true,
          path: '~/.gemini/config/antigravity-remote/local-hub.log',
          truncated: false,
          lines: [
            `${isoMinutesAgo(10)} [INFO] Local Hub v${PLUGIN_VERSION} started (PID 18420)`,
            `${isoMinutesAgo(6)} [INFO] Attached local HostDaemon and 3 remote peers`,
            `${isoMinutesAgo(2)} [INFO] E2EE hub-state sync complete (revision ${hubSyncRevision})`,
          ].slice(-count),
        };
      }
      case 'app_hub_lifecycle':
        return {
          ok: true,
          action: args.action === 'stop' ? 'stop' : 'restart',
          scheduled: true,
          message: `Fixture Local Hub ${args.action ?? 'restart'} scheduled.`,
        };
      case 'app_hub_sync_now':
        hubSyncRevision += 1;
        return {
          ok: true,
          revision: hubSyncRevision,
          updatedAtMs: Date.now(),
          status: 'synced',
          conflict: false,
        };
      case 'app_hub_set_sync_enabled':
        hubSyncEnabled = Boolean(args.enabled);
        return { ok: true, syncEnabled: hubSyncEnabled };
      case 'app_get_remote_hub_status':
        return {
          ok: true,
          configured: true,
          brokerUrl: authStatus.brokerUrl,
          brokerRttMs: 28,
          relayRttMs: 24,
          status: {
            ok: true,
            broker: {
              service: 'ag-remote-broker',
              channel: 'stable',
              version: PLUGIN_VERSION,
              activeKeyId: 'kms-ed25519-2026-01',
              relayOrigin: 'wss://ag-remote-relay-demo-ue.a.run.app',
              uptimeSec: 432_100,
              startedAtMs: Date.now() - 432_100_000,
              memoryRssBytes: 112 * 1024 * 1024,
              allowedEmails: ['alex.dev@example.com'],
              allowedDomains: ['example.com'],
              timestamp: new Date().toISOString(),
            },
            jwksKeys: [
              { kid: 'kms-ed25519-2026-01', kty: 'OKP', crv: 'Ed25519', active: true, status: 'active' },
              { kid: 'kms-ed25519-2025-12', kty: 'OKP', crv: 'Ed25519', active: false, status: 'retiring' },
            ],
            counts: {
              registeredHosts: hosts.length,
              onlineHosts: 2,
              staleHosts: 1,
              attestedDevices: 4,
              swarmRegistry: swarmWorkstreams.length,
              swarmBoards: swarmWorkstreams.length,
              revocations: remoteRevocations.length,
              pendingOauthSessions: 0,
            },
            hosts: hosts.map((h, idx) => ({
              hostId: h.hostId,
              label: h.displayName,
              ownerEmail: 'alex.dev@example.com',
              lastSeenAtMs: Date.now() - idx * 120_000,
              online: idx < 2,
              connectedAtMs: idx < 2 ? Date.now() - (idx + 1) * 3_600_000 : undefined,
              callerCount: idx === 0 ? 2 : idx === 1 ? 1 : 0,
              a2aVersion: '1.0',
              version: PLUGIN_VERSION,
            })),
            relay: {
              ok: true,
              service: 'ag-remote-relay',
              channel: 'stable',
              version: PLUGIN_VERSION,
              relayOrigin: 'wss://ag-remote-relay-demo-ue.a.run.app',
              uptimeSec: 432_100,
              startedAtMs: Date.now() - 432_100_000,
              memoryRssBytes: 76 * 1024 * 1024,
              heapUsedBytes: 31 * 1024 * 1024,
              maxCallersPerHost: 16,
              counters: {
                framesRelayed: 48_920,
                bytesRelayed: 62_400_000,
                hostConnects: 42,
                callerConnects: 118,
                ticketRejects: 1,
                ticketReplays: 0,
                authErrors: 0,
              },
              hosts: [
                { hostId: 'host-win-01', connectedAtMs: Date.now() - 3_600_000, lastActivityAtMs: Date.now() - 2_000, callerCount: 2, framesRelayed: 28_100, bytesRelayed: 41_200_000 },
                { hostId: 'host-lin-02', connectedAtMs: Date.now() - 7_200_000, lastActivityAtMs: Date.now() - 12_000, callerCount: 1, framesRelayed: 20_820, bytesRelayed: 21_200_000 },
              ],
              swarmSocketsByScope: {
                [createHash('sha256').update('swarm-release-qa').digest('hex')]: 3,
              },
              activeHosts: 2,
              activeCallers: 3,
              activeSwarmSockets: 3,
              timestamp: new Date().toISOString(),
            },
            headscaleConfigured: true,
            headscaleUrl: 'https://hs.mesh.example',
            revocations: remoteRevocations,
          },
        };
      case 'app_get_hub_metrics': {
        const range = ['1h', '24h', '7d', '14d'].includes(args.range) ? args.range : '24h';
        const sourceId = typeof args.sourceId === 'string' && args.sourceId ? args.sourceId : undefined;
        return {
          ok: true,
          range,
          bucketMs: 300_000,
          buckets: buildMetricsBuckets(range, sourceId),
          liveBucket: null,
        };
      }
      case 'app_remote_relay_disconnect':
        return { ok: true, hostId: args.hostId, disconnected: true };
      case 'app_remote_deregister_host':
        return { ok: true, hostId: args.hostId, deregistered: true };
      case 'app_remote_remove_revocation':
        return { ok: true, targetId: args.targetId, removed: true };
      case 'app_remote_prune_swarm':
        return { ok: true, swarmId: args.swarmId, pruned: true };
      case 'app_get_headscale_overview':
        return {
          ok: true,
          configured: true,
          headscaleUrl: 'https://hs.mesh.example',
          healthy: true,
          nodes: headscaleNodes,
          users: [{ id: '1', name: 'alex', displayName: 'Alex Dev' }],
          routes: headscaleRoutes,
          preauthKeys: headscalePreauthKeys,
          apiKeys: [{ id: '1', prefix: 'hsapi-9f8e', expiration: isoDaysFromNow(90), lastSeen: isoMinutesAgo(2) }],
          policy: { acls: [{ action: 'accept', src: ['alex'], dst: ['*:*'] }] },
        };
      case 'app_headscale_node_action':
        return { ok: true, nodeId: args.nodeId, action: args.action };
      case 'app_headscale_route_action': {
        const r = headscaleRoutes.find((x) => String(x.id) === String(args.routeId));
        if (r) r.enabled = args.action === 'enable';
        return { ok: true, routeId: args.routeId, enabled: args.action === 'enable' };
      }
      case 'app_headscale_create_preauth_key': {
        const created = {
          id: String(100 + headscalePreauthKeys.length + 1),
          prefix: 'hskey-new1',
          key: `hskey-fixture-${randomBytes(12).toString('hex')}`,
          user: String(args.user ?? 'alex'),
          reusable: Boolean(args.reusable),
          ephemeral: Boolean(args.ephemeral),
          used: false,
          expiration: args.expiration ?? isoDaysFromNow(1),
          aclTags: Array.isArray(args.aclTags) ? args.aclTags : [],
        };
        headscalePreauthKeys.push({ ...created, key: undefined });
        return { ok: true, preAuthKey: created };
      }
      case 'app_headscale_expire_preauth_key':
        return { ok: true, expired: true };
      case 'app_get_mcp_runtime_status':
        return {
          currentVersion: PLUGIN_VERSION,
          installedPluginVersion: PLUGIN_VERSION,
          latestVersion: PLUGIN_VERSION,
          staleClientCount: 0,
          reloadRequired: false,
          autoRefreshMcp: true,
          autoRestartOnStalePlugin: true,
          lsBridgeCount: 1,
          lastRefreshAt: isoMinutesAgo(2),
          lastRefreshOk: true,
          lastRefreshMessage: 'Refreshed antigravity-remote_hub on 1/1 Language Server window(s).',
          connectedClients: [
            {
              clientId: 'mcp-1',
              kind: 'mcp_app_ui',
              clientVersion: PLUGIN_VERSION,
              hasLsBridge: true,
              connectedAt: isoMinutesAgo(10),
            },
          ],
        };
      case 'app_reconcile_host_firewall': {
        const hid = args.hostId || 'host-win-01';
        const h = hosts.find((x) => x.hostId === hid) ?? hosts[0];
        const current = fixtureFirewallByHostId.get(hid) ?? {
          platform: h.resources.platform,
          backend: h.resources.platform === 'win32' ? 'windows_netsecurity' : h.resources.platform === 'darwin' ? 'macos_alf' : 'ufw',
          status: 'ok',
          autoManageFirewall: true,
          elevated: true,
          rules: [],
        };
        const missingNames = current.rules.filter((r) => !r.present).map((r) => r.name);
        if (args.dryRun) {
          return {
            ok: true,
            hostId: hid,
            changed: missingNames.length > 0,
            dryRun: true,
            addedRules: missingNames,
            removedRules: [],
            status: current,
          };
        }
        const reconciled = {
          ...current,
          status: 'ok',
          rules: current.rules.map((r) => ({ ...r, present: true })),
          lastReconciledAt: new Date().toISOString(),
        };
        fixtureFirewallByHostId.set(hid, reconciled);
        return {
          ok: true,
          hostId: hid,
          changed: missingNames.length > 0,
          dryRun: false,
          addedRules: missingNames,
          removedRules: [],
          status: reconciled,
        };
      }
      default:
        return { ok: true };
    }
  };

  return {
    hosts,
    handleAction,
    emitEvent,
    sseClients,
    sseTickets,
  };
}

function buildPreloadJs() {
  return `(function() {
  var params = new URLSearchParams(window.location.search);
  var token = params.get('token') || '${SIDECAR_TOKEN}';
  if (params.has('token') && window.history && typeof window.history.replaceState === 'function') {
    params.delete('token');
    var rem = params.toString();
    var cleanUrl = window.location.pathname + (rem ? '?' + rem : '') + window.location.hash;
    try { window.history.replaceState(null, '', cleanUrl); } catch (e) {}
  }
  window.sidecar = {
    conversationId: 'conv-local-coord',
    fetch: function(url, options) {
      var opts = options || {};
      var headers = new Headers(opts.headers || {});
      if (token) headers.set('X-Sidecar-Token', token);
      if (opts.method && opts.method.toUpperCase() !== 'GET' && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
      }
      return fetch(url, Object.assign({}, opts, { headers: headers }));
    },
    getWorkspaceUris: function() { return Promise.resolve(['file:///Workspaces/acme-platform']); },
    onWorkspaceChange: function() { return function() {}; },
    ui: {
      toggleAuxPane: function() { return Promise.resolve(true); },
      toggleConversation: function() { return Promise.resolve(true); },
      closeConversation: function() { return Promise.resolve(true); },
      addArtifactComment: function() { return Promise.resolve(true); },
      replaceArtifactComment: function() { return Promise.resolve(true); },
      removeArtifactComment: function() { return Promise.resolve(true); },
      onArtifactCommentRemoved: function() { return function() {}; },
      setTabTitle: function() {}
    }
  };
})();
`;
}

function buildMcpHostHtml(theme, tab, mode = 'aux_pane') {
  const isGlobal = mode === 'global';
  const isInline = mode === 'inline';
  const styleVars =
    theme === 'dark'
      ? {
          '--color-background-primary': '#070708',
          '--color-background-secondary': '#131317',
          '--color-background-tertiary': 'rgba(255, 255, 255, 0.075)',
          '--color-text-primary': '#ffffff',
          '--color-text-secondary': '#bcbdc6',
          '--color-text-tertiary': '#87888f',
          '--color-border-primary': 'rgba(255, 255, 255, 0.10)',
          '--color-border-secondary': 'rgba(255, 255, 255, 0.11)',
          '--color-ring-primary': '#2f71e3',
          '--font-sans': 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
        }
      : {
          '--color-background-primary': '#ffffff',
          '--color-background-secondary': '#f8f9fa',
          '--color-background-tertiary': 'rgba(10, 10, 12, 0.06)',
          '--color-text-primary': '#0a0a0c',
          '--color-text-secondary': '#3f3f46',
          '--color-text-tertiary': '#71717a',
          '--color-border-primary': 'rgba(10, 10, 12, 0.10)',
          '--color-border-secondary': 'rgba(10, 10, 12, 0.11)',
          '--color-ring-primary': '#2f75c3',
          '--font-sans': 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
        };
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Antigravity 2.0 MCP App Host Bridge</title>
  <style>
    html, body {
      margin: 0;
      padding: 0;
      width: 100%;
      height: 100%;
      overflow: hidden;
      background: ${theme === 'dark' ? '#070708' : '#ffffff'};
    }
    iframe {
      border: 0;
      width: 100%;
      height: 100%;
      display: block;
    }
  </style>
</head>
<body>
  <script>
    (function() {
      var targetTheme = ${JSON.stringify(theme)};
      var targetTab = ${JSON.stringify(tab)};
      var isGlobal = ${JSON.stringify(isGlobal)};
      var isInline = ${JSON.stringify(isInline)};
      var hostStyleVars = ${JSON.stringify(styleVars)};
      var frame = null;

      window.addEventListener('message', function(event) {
        var msg = event.data;
        if (!msg || msg.jsonrpc !== '2.0') return;
        var win = frame && frame.contentWindow ? frame.contentWindow : event.source;
        if (!win) return;

        if (msg.method === 'ui/initialize') {
          var hostCapabilities = {
            serverTools: { listChanged: false },
            openLinks: {}
          };
          if (!isGlobal) {
            hostCapabilities.message = {};
            hostCapabilities.updateModelContext = {};
          }
          var containerDimensions = isGlobal
            ? { width: window.innerWidth || 1280, height: window.innerHeight || 880 }
            : isInline
              ? { width: window.innerWidth || 680, maxHeight: 600 }
              : { width: window.innerWidth || 680, height: window.innerHeight || 880 };
          win.postMessage({
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              protocolVersion: '2026-01-26',
              hostInfo: { name: 'Antigravity', version: '2.0.0' },
              hostCapabilities: hostCapabilities,
              hostContext: {
                theme: targetTheme,
                displayMode: 'inline',
                platform: 'web',
                containerDimensions: containerDimensions,
                styles: { variables: hostStyleVars }
              }
            }
          }, '*');
          return;
        }

        if (msg.method === 'ui/notifications/initialized') {
          win.postMessage({
            jsonrpc: '2.0',
            method: 'ui/notifications/tool-input',
            params: { arguments: { tab: targetTab } }
          }, '*');
          win.postMessage({
            jsonrpc: '2.0',
            method: 'ui/notifications/tool-result',
            params: {
              content: [{ type: 'text', text: 'Remote Fleet initialized.' }],
              structuredContent: { initialTab: targetTab }
            }
          }, '*');
          return;
        }

        if (msg.method === 'tools/call') {
          var toolName = msg.params && msg.params.name;
          var toolArgs = (msg.params && msg.params.arguments) || {};
          // Match Antigravity 2.0 host bridge behavior: params._meta is stripped intentionally
          fetch('/api/mcp-tool', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: toolName, arguments: toolArgs })
          })
            .then(function(r) {
              return r.json().then(function(data) {
                return { ok: r.ok, status: r.status, data: data };
              });
            })
            .then(function(res) {
              if (!res.ok || (res.data && res.data.error)) {
                win.postMessage({
                  jsonrpc: '2.0',
                  id: msg.id,
                  error: (res.data && res.data.error) || { code: -32000, message: 'HTTP ' + res.status }
                }, '*');
                return;
              }
              win.postMessage({
                jsonrpc: '2.0',
                id: msg.id,
                result: {
                  content: [{ type: 'text', text: JSON.stringify(res.data) }],
                  structuredContent: res.data
                }
              }, '*');
            })
            .catch(function(err) {
              win.postMessage({
                jsonrpc: '2.0',
                id: msg.id,
                result: {
                  isError: true,
                  content: [{ type: 'text', text: String(err) }]
                }
              }, '*');
            });
          return;
        }

        if (msg.id !== undefined) {
          win.postMessage({ jsonrpc: '2.0', id: msg.id, result: {} }, '*');
        }
      });

      frame = document.createElement('iframe');
      frame.id = 'mcp-app-frame';
      frame.src = '/fleet.html';
      document.body.appendChild(frame);
    })();
  </script>
</body>
</html>`;
}

function buildGalleryHtml(outDir) {
  const files = [
    'fleet-cockpit-tour.gif',
    'approval-session-flow.gif',
    'fleet-overview-dark.png',
    'fleet-overview-light.png',
    'swarm-topology-dark.png',
    'swarm-topology-light.png',
    'session-diff-cockpit-dark.png',
    'session-diff-cockpit-light.png',
    'mcp-app-aux-pane-dark.png',
    'mcp-app-aux-pane-light.png',
    'setup-discovery-dark.png',
    'setup-discovery-light.png',
  ].filter((f) => existsSync(join(outDir, f)));
  const cards = files
    .map(
      (f) => `<figure style="border:1px solid #2a2a32;border-radius:10px;padding:12px;background:#131317;margin:0">
        <figcaption style="font:600 13px/1.4 system-ui;color:#fff;margin-bottom:8px">${f}</figcaption>
        <img src="/media/${f}" alt="${f}" style="max-width:100%;height:auto;border-radius:6px;display:block"/>
      </figure>`,
    )
    .join('\n');
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"/><title>Remote Fleet Media Gallery</title></head>
<body style="background:#070708;color:#fff;font-family:system-ui;padding:20px;margin:0">
<h1 style="margin-top:0">Remote Fleet v${PLUGIN_VERSION} Captured Media</h1>
<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(480px,1fr));gap:16px">${cards}</div>
</body></html>`;
}

async function readJsonBody(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  return JSON.parse(raw);
}

function sendJson(res, status, data, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(JSON.stringify(data));
}

async function startFixtureServer(opts = {}) {
  const store = createFixtureStore();
  const outDir = opts.outDir ?? DEFAULT_OUT_DIR;
  const sidecarIndex = readFileSync(join(SIDECAR_DIR, 'index.html'), 'utf8');
  const sidecarAppJs = readFileSync(join(SIDECAR_DIR, 'app.js'), 'utf8');
  const sidecarCss = readFileSync(join(SIDECAR_DIR, 'styles.css'), 'utf8');
  const mcpFleetHtml = readFileSync(MCP_APP_HTML_PATH, 'utf8');

  let port = opts.port ?? 0;

  const server = createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? '/', `http://127.0.0.1:${port || 80}`);
      const pathname = url.pathname;
      const method = (req.method ?? 'GET').toUpperCase();

      if (pathname === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(sidecarIndex);
        return;
      }
      if (pathname === '/preload.js') {
        res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
        res.end(buildPreloadJs());
        return;
      }
      if (pathname === '/app.js') {
        res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
        res.end(sidecarAppJs);
        return;
      }
      if (pathname === '/styles.css') {
        res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8' });
        res.end(sidecarCss);
        return;
      }
      if (pathname === '/fleet.html') {
        const cleanedHtml = mcpFleetHtml.replace(/<meta\s+name=["']ag-ui-nonce["'][^>]*>/i, '');
        const nonceMeta = `<meta name="ag-ui-nonce" content="${FIXTURE_UI_NONCE}">`;
        const withNonce = cleanedHtml.includes('</head>')
          ? cleanedHtml.replace('</head>', `${nonceMeta}\n</head>`)
          : `${nonceMeta}\n${cleanedHtml}`;
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(withNonce);
        return;
      }
      if (pathname === '/mcp-host.html') {
        const theme = url.searchParams.get('theme') === 'light' ? 'light' : 'dark';
        const tab = url.searchParams.get('tab') || 'fleet';
        const rawMode = url.searchParams.get('mode') || 'aux_pane';
        const mode = rawMode === 'global' || rawMode === 'inline' ? rawMode : 'aux_pane';
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(buildMcpHostHtml(theme, tab, mode));
        return;
      }
      if (pathname === '/gallery') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(buildGalleryHtml(outDir));
        return;
      }
      if (pathname.startsWith('/media/')) {
        const name = pathname.slice('/media/'.length);
        if (/^[a-z0-9._-]+$/i.test(name) && existsSync(join(outDir, name))) {
          const ext = name.endsWith('.gif') ? 'image/gif' : 'image/png';
          res.writeHead(200, { 'Content-Type': ext });
          res.end(readFileSync(join(outDir, name)));
          return;
        }
        sendJson(res, 404, { error: 'Media file not found' });
        return;
      }

      if (pathname === '/api/mcp-tool' && method === 'POST') {
        const body = await readJsonBody(req);
        const toolName = typeof body.name === 'string' ? body.name : '';
        const rawArgs =
          body.arguments && typeof body.arguments === 'object' && !Array.isArray(body.arguments)
            ? body.arguments
            : {};
        if (toolName.startsWith('app_') && rawArgs._uiSessionNonce !== FIXTURE_UI_NONCE) {
          sendJson(res, 401, {
            error: {
              code: -32001,
              message: 'Invalid or missing MCP App UI session nonce; reload the UI resource.',
            },
          });
          return;
        }
        const { _uiSessionNonce: _dropNonce, ...cleanArgs } = rawArgs;
        const result = store.handleAction(toolName, cleanArgs);
        sendJson(res, 200, result);
        return;
      }

      if (pathname === '/api/events/ticket' && method === 'POST') {
        const ticket = randomBytes(16).toString('hex');
        store.sseTickets.add(ticket);
        sendJson(res, 200, { ticket, expiresAt: isoMinutesFromNow(5) });
        return;
      }

      if (pathname === '/api/events' && method === 'GET') {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        res.write('retry: 3000\n: connected\n\n');
        store.sseClients.add(res);
        req.on('close', () => store.sseClients.delete(res));
        return;
      }

      if (pathname === '/api/snapshot' || pathname === '/api/state') {
        const snap = store.handleAction('app_get_fleet_state');
        const etag = `"${createHash('sha256').update(JSON.stringify(snap)).digest('hex').slice(0, 16)}"`;
        if (url.searchParams.has('since')) {
          sendJson(res, 200, { ...snap, etag, events: [] }, { ETag: etag });
          return;
        }
        sendJson(res, 200, snap, { ETag: etag });
        return;
      }

      if (pathname === '/api/swarm') {
        sendJson(res, 200, store.handleAction('app_get_swarm_workstreams'));
        return;
      }

      const streamMatch = /^\/api\/sessions\/([^/]+)\/stream$/.exec(pathname);
      if (streamMatch) {
        const afterSeq = url.searchParams.get('afterEventSeq');
        sendJson(
          res,
          200,
          store.handleAction('app_get_session_stream', {
            sessionId: decodeURIComponent(streamMatch[1]),
            ...(afterSeq ? { afterEventSeq: Number.parseInt(afterSeq, 10) } : {}),
          }),
        );
        return;
      }

      const queueMatch = /^\/api\/sessions\/([^/]+)\/queue$/.exec(pathname);
      if (queueMatch) {
        sendJson(
          res,
          200,
          store.handleAction('app_get_session_queue', {
            sessionId: decodeURIComponent(queueMatch[1]),
          }),
        );
        return;
      }

      if (pathname === '/api/audit') {
        const hostId = url.searchParams.get('hostId') || undefined;
        sendJson(res, 200, store.handleAction('app_read_audit_tail', { hostId }));
        return;
      }

      if (pathname === '/api/auth/status') {
        sendJson(res, 200, store.handleAction('app_auth_status'));
        return;
      }

      if (pathname === '/api/setup/status') {
        sendJson(res, 200, store.handleAction('app_get_setup_status'));
        return;
      }

      if (pathname === '/api/setup/plan' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_plan_setup', body));
        return;
      }

      if (pathname === '/api/updates/status') {
        const status = store.handleAction('app_get_update_status');
        sendJson(res, 200, { ...status, hasGithubToken: false });
        return;
      }
      if (pathname === '/api/updates/config') {
        if (method === 'POST') {
          const body = await readJsonBody(req);
          sendJson(res, 200, store.handleAction('app_update_config', body));
          return;
        }
        const status = store.handleAction('app_get_update_status');
        sendJson(res, 200, { ...status, hasGithubToken: false });
        return;
      }
      if (pathname === '/api/updates/check' && method === 'POST') {
        sendJson(res, 200, store.handleAction('app_check_updates'));
        return;
      }
      if (pathname === '/api/updates/rollback' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_rollback_update', body));
        return;
      }
      if (pathname === '/api/setup/apply' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_apply_setup', body));
        return;
      }
      const setupJobMatch = /^\/api\/setup\/jobs\/([^/]+)$/.exec(pathname);
      if (setupJobMatch) {
        sendJson(res, 200, store.handleAction('app_get_setup_job', { jobId: decodeURIComponent(setupJobMatch[1]) }));
        return;
      }

      if (pathname === '/api/updates/fleet-upgrade' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_run_fleet_upgrade', body));
        return;
      }

      if (pathname === '/api/ag2/health') {
        sendJson(res, 200, {
          available: true,
          pluginFound: true,
          dir: 'antigravity-remote',
          name: 'antigravity-remote',
          displayName: 'Remote Fleet',
          version: PLUGIN_VERSION,
          disabled: false,
          isGlobal: true,
          customizationUri: 'customization://antigravity-remote',
          mcpServers: [{ serverName: 'antigravity-remote_hub', command: 'node' }],
          sidecars: [{ sidecarId: 'antigravity-remote/fleet_board', displayName: 'Remote Fleet' }],
          drift: {
            staleFiles: [],
            workspaceVersion: PLUGIN_VERSION,
            installedVersion: PLUGIN_VERSION,
            syncRecommended: false,
          },
        });
        return;
      }

      const diagMatch = /^\/api\/hosts\/([^/]+)\/diagnostics$/.exec(pathname);
      if (diagMatch) {
        sendJson(
          res,
          200,
          store.handleAction('app_get_host_diagnostics', {
            hostId: decodeURIComponent(diagMatch[1]),
          }),
        );
        return;
      }

      const logsMatch = /^\/api\/hosts\/([^/]+)\/logs$/.exec(pathname);
      if (logsMatch) {
        sendJson(
          res,
          200,
          store.handleAction('app_get_host_daemon_logs', {
            hostId: decodeURIComponent(logsMatch[1]),
          }),
        );
        return;
      }

      const cfgMatch = /^\/api\/hosts\/([^/]+)\/config$/.exec(pathname);
      if (cfgMatch) {
        sendJson(
          res,
          200,
          store.handleAction('app_get_host_config', {
            hostId: decodeURIComponent(cfgMatch[1]),
          }),
        );
        return;
      }

      if (pathname === '/api/config/hub') {
        if (method === 'POST') {
          const body = await readJsonBody(req);
          sendJson(res, 200, store.handleAction('app_update_hub_config', body));
          return;
        }
        sendJson(res, 200, store.handleAction('app_get_hub_config'));
        return;
      }

      if (pathname === '/api/actions/manage-lease' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_manage_lease', body));
        return;
      }

      if (pathname === '/api/actions/discover-hosts' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_discover_hosts', body));
        return;
      }

      if (pathname === '/api/actions/promote-peer' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_promote_peer_turbo', body));
        return;
      }

      if (pathname === '/api/actions/resolve-approval' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_resolve_approval', body));
        return;
      }

      if (pathname === '/api/actions/refresh-host-drivers' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_list_host_drivers', body));
        return;
      }

      if (pathname === '/api/actions/set-transport-order' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_update_host_policy_ui', body));
        return;
      }
      if (pathname === '/api/actions/update-allowed-identities' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_update_host_policy_ui', body));
        return;
      }
      if (pathname === '/api/actions/discover-swarms' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_discover_swarms', body));
        return;
      }
      if (pathname === '/api/actions/handoff-chat' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_handoff_to_chat', body));
        return;
      }
      if (pathname === '/api/actions/enroll-host' && method === 'POST') {
        sendJson(res, 200, { registered: true, hostId: 'local-workstation' });
        return;
      }
      if (pathname === '/api/actions/remove-host' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, { removed: true, hostId: body.hostId ?? '' });
        return;
      }
      if (pathname === '/api/config/known-host' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_update_known_host', body));
        return;
      }
      if (pathname === '/api/ag2/refresh-mcp' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, {
          ok: true,
          serverName: body.serverName || 'antigravity-remote_hub',
          refreshedAt: new Date().toISOString(),
        });
        return;
      }
      if (pathname === '/api/ag2/nudge-coordinator' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, {
          ok: true,
          conversationId: body.conversationId || 'conv-local-coord',
          deliveredMessage: body.message || '',
          sentAt: new Date().toISOString(),
        });
        return;
      }
      if (pathname === '/api/sessions/create' && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, store.handleAction('app_create_session', body));
        return;
      }
      const swarmPostMatch = /^\/api\/swarm\/([^/]+)\/post$/.exec(pathname);
      if (swarmPostMatch && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(
          res,
          200,
          store.handleAction('app_send_session_message', {
            message: body.message,
            swarmBoard: { swarmId: decodeURIComponent(swarmPostMatch[1]), channel: body.channel },
          }),
        );
        return;
      }
      const sessHistMatch = /^\/api\/sessions\/([^/]+)\/history$/.exec(pathname);
      if (sessHistMatch) {
        const beforeSeq = url.searchParams.get('beforeSeq');
        sendJson(
          res,
          200,
          store.handleAction('app_get_session_history', {
            sessionId: decodeURIComponent(sessHistMatch[1]),
            ...(beforeSeq ? { beforeSeq: Number.parseInt(beforeSeq, 10) } : {}),
          }),
        );
        return;
      }
      const sessExportMatch = /^\/api\/sessions\/([^/]+)\/export-patch$/.exec(pathname);
      if (sessExportMatch && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(
          res,
          200,
          store.handleAction('app_export_patch', { sessionId: decodeURIComponent(sessExportMatch[1]), ...body }),
        );
        return;
      }
      const sessArtMatch = /^\/api\/sessions\/([^/]+)\/artifacts$/.exec(pathname);
      if (sessArtMatch) {
        sendJson(
          res,
          200,
          store.handleAction('app_fetch_artifact', {
            sessionId: decodeURIComponent(sessArtMatch[1]),
            relativePath: url.searchParams.get('relativePath') || 'README.md',
          }),
        );
        return;
      }
      const sessMsgMatch = /^\/api\/sessions\/([^/]+)\/message$/.exec(pathname);
      if (sessMsgMatch && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(
          res,
          200,
          store.handleAction('app_send_session_message', { sessionId: decodeURIComponent(sessMsgMatch[1]), ...body }),
        );
        return;
      }
      const sessCtrlMatch = /^\/api\/sessions\/([^/]+)\/control$/.exec(pathname);
      if (sessCtrlMatch && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(
          res,
          200,
          store.handleAction('app_update_session_control', { sessionId: decodeURIComponent(sessCtrlMatch[1]), ...body }),
        );
        return;
      }
      const sessPushMatch = /^\/api\/sessions\/([^/]+)\/push-ephemeral-branch$/.exec(pathname);
      if (sessPushMatch && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(
          res,
          200,
          store.handleAction('app_push_ephemeral_branch', { sessionId: decodeURIComponent(sessPushMatch[1]), ...body }),
        );
        return;
      }
      const hostPolicyMatch = /^\/api\/hosts\/([^/]+)\/policy$/.exec(pathname);
      if (hostPolicyMatch && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(
          res,
          200,
          store.handleAction('app_update_host_policy', { hostId: decodeURIComponent(hostPolicyMatch[1]), ...body }),
        );
        return;
      }
      const hostDaemonMatch = /^\/api\/hosts\/([^/]+)\/daemon-config$/.exec(pathname);
      if (hostDaemonMatch && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(
          res,
          200,
          store.handleAction('app_update_host_daemon_config', { hostId: decodeURIComponent(hostDaemonMatch[1]), ...body }),
        );
        return;
      }
      const hostCardMatch = /^\/api\/hosts\/([^/]+)\/agent-card$/.exec(pathname);
      if (hostCardMatch && method === 'GET') {
        sendJson(
          res,
          200,
          store.handleAction('app_get_agent_card', {
            hostId: decodeURIComponent(hostCardMatch[1]),
            refresh: url.searchParams.get('refresh') === 'true',
          }),
        );
        return;
      }

      const hostFirewallMatch = /^\/api\/hosts\/([^/]+)\/reconcile-firewall$/.exec(pathname);
      if (hostFirewallMatch && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(
          res,
          200,
          store.handleAction('app_reconcile_host_firewall', {
            hostId: decodeURIComponent(hostFirewallMatch[1]),
            ...body,
          }),
        );
        return;
      }

      // v8.0 Hub Management Dashboard routes
      if (pathname === '/api/hub/diagnostics' && method === 'GET') {
        sendJson(res, 200, store.handleAction('app_get_hub_diagnostics'));
        return;
      }
      if (pathname === '/api/hub/mcp-runtime' && method === 'GET') {
        sendJson(res, 200, store.handleAction('app_get_mcp_runtime_status'));
        return;
      }
      if (pathname === '/api/hub/logs' && method === 'GET') {
        const lines = url.searchParams.get('lines');
        sendJson(res, 200, store.handleAction('app_get_hub_logs', lines ? { lines: Number.parseInt(lines, 10) } : {}));
        return;
      }
      if (pathname === '/api/hub/lifecycle' && method === 'POST') {
        sendJson(res, 200, store.handleAction('app_hub_lifecycle', await readJsonBody(req)));
        return;
      }
      if (pathname === '/api/hub/sync' && method === 'POST') {
        sendJson(res, 200, store.handleAction('app_hub_sync_now', await readJsonBody(req)));
        return;
      }
      if (pathname === '/api/hub/sync-enabled' && method === 'POST') {
        sendJson(res, 200, store.handleAction('app_hub_set_sync_enabled', await readJsonBody(req)));
        return;
      }
      if (pathname === '/api/hub/remote-status' && method === 'GET') {
        sendJson(res, 200, store.handleAction('app_get_remote_hub_status'));
        return;
      }
      if (pathname === '/api/hub/metrics' && method === 'GET') {
        sendJson(
          res,
          200,
          store.handleAction('app_get_hub_metrics', {
            range: url.searchParams.get('range') || '24h',
            sourceId: url.searchParams.get('sourceId') || undefined,
          }),
        );
        return;
      }
      if (pathname === '/api/hub/remote/disconnect' && method === 'POST') {
        sendJson(res, 200, store.handleAction('app_remote_relay_disconnect', await readJsonBody(req)));
        return;
      }
      const remoteHostDelMatch = /^\/api\/hub\/remote\/hosts\/([^/]+)$/.exec(pathname);
      if (remoteHostDelMatch && method === 'DELETE') {
        sendJson(res, 200, store.handleAction('app_remote_deregister_host', { hostId: decodeURIComponent(remoteHostDelMatch[1]) }));
        return;
      }
      if (pathname === '/api/hub/remote/revocations/remove' && method === 'POST') {
        sendJson(res, 200, store.handleAction('app_remote_remove_revocation', await readJsonBody(req)));
        return;
      }
      if (pathname === '/api/hub/remote/swarms/prune' && method === 'POST') {
        sendJson(res, 200, store.handleAction('app_remote_prune_swarm', await readJsonBody(req)));
        return;
      }
      if (pathname === '/api/hub/headscale/overview' && method === 'GET') {
        sendJson(res, 200, store.handleAction('app_get_headscale_overview'));
        return;
      }
      const hsNodeMatch = /^\/api\/hub\/headscale\/nodes\/([^/]+)\/(expire|delete)$/.exec(pathname);
      if (hsNodeMatch && method === 'POST') {
        sendJson(res, 200, store.handleAction('app_headscale_node_action', { nodeId: decodeURIComponent(hsNodeMatch[1]), action: hsNodeMatch[2] }));
        return;
      }
      const hsRouteMatch = /^\/api\/hub\/headscale\/routes\/([^/]+)\/(enable|disable)$/.exec(pathname);
      if (hsRouteMatch && method === 'POST') {
        sendJson(res, 200, store.handleAction('app_headscale_route_action', { routeId: decodeURIComponent(hsRouteMatch[1]), action: hsRouteMatch[2] }));
        return;
      }
      if (pathname === '/api/hub/headscale/preauthkeys' && method === 'POST') {
        sendJson(res, 200, store.handleAction('app_headscale_create_preauth_key', await readJsonBody(req)));
        return;
      }
      if (pathname === '/api/hub/headscale/preauthkeys/expire' && method === 'POST') {
        sendJson(res, 200, store.handleAction('app_headscale_expire_preauth_key', await readJsonBody(req)));
        return;
      }

      sendJson(res, 404, { error: `Unhandled fixture route: ${pathname}` });
    })().catch((err) => {
      sendJson(res, 500, { error: String(err) });
    });
  });

  await new Promise((resolvePromise) => {
    server.listen(port, '127.0.0.1', () => {
      port = server.address().port;
      resolvePromise();
    });
  });

  return {
    port,
    baseUrl: `http://127.0.0.1:${port}`,
    store,
    close: () =>
      new Promise((resolvePromise) => {
        for (const c of store.sseClients) c.end();
        server.close(() => resolvePromise());
      }),
  };
}

function findChromiumBinary() {
  const candidates = [
    join(process.env.LOCALAPPDATA || '', 'ms-playwright', 'chromium-1255', 'chrome-win64', 'chrome.exe'),
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ];
  for (const p of candidates) {
    if (p && existsSync(p)) return p;
  }
  throw new Error('Could not find Chromium / Chrome / Edge binary for headless capture.');
}

class CdpClient {
  #ws;
  #nextId = 1;
  #pending = new Map();

  constructor(wsUrl) {
    this.#ws = new WebSocket(wsUrl);
  }

  async connect() {
    await new Promise((resolvePromise, rejectPromise) => {
      this.#ws.addEventListener('open', () => resolvePromise(), { once: true });
      this.#ws.addEventListener('error', (err) => rejectPromise(err), { once: true });
    });
    this.#ws.addEventListener('message', (ev) => {
      const data = JSON.parse(String(ev.data));
      if (data.id && this.#pending.has(data.id)) {
        const { resolve: res, reject: rej } = this.#pending.get(data.id);
        this.#pending.delete(data.id);
        if (data.error) rej(new Error(data.error.message || JSON.stringify(data.error)));
        else res(data.result);
      }
    });
  }

  send(method, params = {}, sessionId = undefined) {
    const id = this.#nextId++;
    const payload = { id, method, params, ...(sessionId ? { sessionId } : {}) };
    return new Promise((resolvePromise, rejectPromise) => {
      this.#pending.set(id, { resolve: resolvePromise, reject: rejectPromise });
      this.#ws.send(JSON.stringify(payload));
    });
  }

  close() {
    this.#ws.close();
  }
}

async function launchBrowser() {
  const bin = findChromiumBinary();
  const userDataDir = mkdtempSync(join(tmpdir(), 'ag-remote-cdp-'));
  const proc = spawn(
    bin,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      '--disable-extensions',
      '--disable-component-extensions-with-background-pages',
      '--disable-default-apps',
      '--no-proxy-server',
      '--disable-background-timer-throttling',
      '--disable-renderer-backgrounding',
      '--remote-debugging-port=0',
      `--user-data-dir=${userDataDir}`,
      'about:blank',
    ],
    { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true },
  );

  const wsUrl = await new Promise((resolvePromise, rejectPromise) => {
    let buf = '';
    const timer = setTimeout(() => rejectPromise(new Error(`Browser CDP timeout: ${buf}`)), 15_000);
    const onData = (chunk) => {
      buf += chunk.toString('utf8');
      const m = /DevTools listening on (ws:\/\/[^\s]+)/.exec(buf);
      if (m) {
        clearTimeout(timer);
        resolvePromise(m[1]);
      }
    };
    proc.stderr.on('data', onData);
    proc.stdout.on('data', onData);
    proc.once('exit', (code) => {
      clearTimeout(timer);
      rejectPromise(new Error(`Browser exited early (${code}): ${buf}`));
    });
  });

  const cdp = new CdpClient(wsUrl);
  await cdp.connect();

  return {
    cdp,
    async newPage({ width, height, deviceScaleFactor = 2 }) {
      const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
      const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
      await cdp.send('Page.enable', {}, sessionId);
      await cdp.send('Runtime.enable', {}, sessionId);
      await cdp.send(
        'Emulation.setDeviceMetricsOverride',
        { width, height, deviceScaleFactor, mobile: false },
        sessionId,
      );

      const evalJs = async (expression) => {
        const res = await cdp.send(
          'Runtime.evaluate',
          { expression, awaitPromise: true, returnByValue: true },
          sessionId,
        );
        if (res.exceptionDetails) {
          throw new Error(
            res.exceptionDetails.exception?.description || res.exceptionDetails.text || 'Eval error',
          );
        }
        return res.result?.value;
      };

      const waitFor = async (predicateExpr, timeoutMs = 10_000) => {
        const start = Date.now();
        while (Date.now() - start < timeoutMs) {
          const ok = await evalJs(`Boolean(${predicateExpr})`);
          if (ok) return;
          await new Promise((r) => setTimeout(r, 80));
        }
        throw new Error(`Timed out waiting for: ${predicateExpr}`);
      };

      const navigate = async (url) => {
        await cdp.send('Page.navigate', { url }, sessionId);
        await waitFor('document.readyState === "complete"');
        await evalJs(
          'Promise.race([document.fonts ? document.fonts.ready : Promise.resolve(), new Promise(r => setTimeout(r, 1200))])',
        );
      };

      const screenshot = async (filePath) => {
        const { data } = await cdp.send(
          'Page.captureScreenshot',
          { format: 'png', fromSurface: true },
          sessionId,
        );
        writeFileSync(filePath, Buffer.from(data, 'base64'));
      };

      const close = async () => {
        await cdp.send('Target.closeTarget', { targetId });
      };

      return { evalJs, waitFor, navigate, screenshot, close };
    },
    async close() {
      cdp.close();
      proc.kill();
      await new Promise((r) => setTimeout(r, 250));
      rmSync(userDataDir, { recursive: true, force: true });
    },
  };
}

function decodePngRgb(pngBuf) {
  const sig = [137, 80, 78, 71, 13, 10, 26, 10];
  for (let i = 0; i < 8; i++) {
    if (pngBuf[i] !== sig[i]) {
      throw new Error('Invalid PNG signature in captured frame');
    }
  }
  let width = 0;
  let height = 0;
  let colorType = 0;
  const idatChunks = [];
  let off = 8;
  while (off + 8 <= pngBuf.length) {
    const len = pngBuf.readUInt32BE(off);
    const type = pngBuf.toString('ascii', off + 4, off + 8);
    const dataStart = off + 8;
    const dataEnd = dataStart + len;
    if (type === 'IHDR') {
      width = pngBuf.readUInt32BE(dataStart);
      height = pngBuf.readUInt32BE(dataStart + 4);
      const bitDepth = pngBuf[dataStart + 8];
      colorType = pngBuf[dataStart + 9];
      const compression = pngBuf[dataStart + 10];
      const filterMethod = pngBuf[dataStart + 11];
      const interlace = pngBuf[dataStart + 12];
      if (bitDepth !== 8 || (colorType !== 2 && colorType !== 6) || compression !== 0 || filterMethod !== 0 || interlace !== 0) {
        throw new Error(`Unsupported PNG format: depth=${bitDepth} colorType=${colorType} interlace=${interlace}`);
      }
    } else if (type === 'IDAT') {
      idatChunks.push(pngBuf.subarray(dataStart, dataEnd));
    } else if (type === 'IEND') {
      break;
    }
    off = dataEnd + 4;
  }

  const bpp = colorType === 6 ? 4 : 3;
  const stride = width * bpp;
  const raw = inflateSync(Buffer.concat(idatChunks));
  const unfiltered = new Uint8Array(height * stride);

  for (let y = 0; y < height; y++) {
    const inRow = y * (stride + 1);
    const filter = raw[inRow];
    const inStart = inRow + 1;
    const outStart = y * stride;
    for (let x = 0; x < stride; x++) {
      const val = raw[inStart + x];
      const a = x >= bpp ? unfiltered[outStart + x - bpp] : 0;
      const b = y > 0 ? unfiltered[outStart - stride + x] : 0;
      const c = x >= bpp && y > 0 ? unfiltered[outStart - stride + x - bpp] : 0;
      let recon = val;
      if (filter === 1) recon = (val + a) & 0xff;
      else if (filter === 2) recon = (val + b) & 0xff;
      else if (filter === 3) recon = (val + ((a + b) >> 1)) & 0xff;
      else if (filter === 4) {
        const p = a + b - c;
        const pa = Math.abs(p - a);
        const pb = Math.abs(p - b);
        const pc = Math.abs(p - c);
        const pr = pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
        recon = (val + pr) & 0xff;
      }
      unfiltered[outStart + x] = recon;
    }
  }

  if (bpp === 3) return { width, height, rgb: unfiltered };
  const rgb = new Uint8Array(width * height * 3);
  for (let i = 0, j = 0; i < unfiltered.length; i += 4, j += 3) {
    rgb[j] = unfiltered[i];
    rgb[j + 1] = unfiltered[i + 1];
    rgb[j + 2] = unfiltered[i + 2];
  }
  return { width, height, rgb };
}

function quantizeFrame256(rgb, width, height) {
  const pixelCount = width * height;
  const counts = new Int32Array(262144);
  const sumR = new Uint32Array(262144);
  const sumG = new Uint32Array(262144);
  const sumB = new Uint32Array(262144);
  const bins = [];

  for (let i = 0, p = 0; i < pixelCount; i++, p += 3) {
    const r = rgb[p];
    const g = rgb[p + 1];
    const b = rgb[p + 2];
    const key = ((r >> 2) << 12) | ((g >> 2) << 6) | (b >> 2);
    if (counts[key] === 0) bins.push(key);
    counts[key]++;
    sumR[key] += r;
    sumG[key] += g;
    sumB[key] += b;
  }

  function makeBox(list) {
    let minR = 63, maxR = 0, minG = 63, maxG = 0, minB = 63, maxB = 0;
    let weight = 0;
    for (let i = 0; i < list.length; i++) {
      const k = list[i];
      const r6 = k >> 12;
      const g6 = (k >> 6) & 63;
      const b6 = k & 63;
      if (r6 < minR) minR = r6;
      if (r6 > maxR) maxR = r6;
      if (g6 < minG) minG = g6;
      if (g6 > maxG) maxG = g6;
      if (b6 < minB) minB = b6;
      if (b6 > maxB) maxB = b6;
      weight += counts[k];
    }
    const rSpan = maxR - minR;
    const gSpan = maxG - minG;
    const bSpan = maxB - minB;
    const axis = rSpan >= gSpan && rSpan >= bSpan ? 0 : gSpan >= bSpan ? 1 : 2;
    const maxSpan = Math.max(rSpan, gSpan, bSpan);
    return { list, weight, axis, maxSpan };
  }

  const boxes = [makeBox(bins)];
  while (boxes.length < 256) {
    let bestIdx = -1;
    let bestScore = -1;
    for (let i = 0; i < boxes.length; i++) {
      const bx = boxes[i];
      if (bx.list.length > 1 && bx.maxSpan > 0) {
        const score = bx.maxSpan * Math.log2(bx.weight + 1);
        if (score > bestScore) {
          bestScore = score;
          bestIdx = i;
        }
      }
    }
    if (bestIdx === -1) break;
    const target = boxes.splice(bestIdx, 1)[0];
    const axis = target.axis;
    target.list.sort((a, b) => {
      const ca = axis === 0 ? a >> 12 : axis === 1 ? (a >> 6) & 63 : a & 63;
      const cb = axis === 0 ? b >> 12 : axis === 1 ? (b >> 6) & 63 : b & 63;
      return ca - cb;
    });
    const half = target.weight / 2;
    let acc = 0;
    let splitAt = 1;
    for (let i = 0; i < target.list.length - 1; i++) {
      acc += counts[target.list[i]];
      splitAt = i + 1;
      if (acc >= half) break;
    }
    boxes.push(makeBox(target.list.slice(0, splitAt)));
    boxes.push(makeBox(target.list.slice(splitAt)));
  }

  const numColors = boxes.length;
  const palette = new Uint8Array(256 * 3);
  const boxRgb = new Int32Array(numColors * 3);
  for (let i = 0; i < numColors; i++) {
    const list = boxes[i].list;
    let sr = 0, sg = 0, sb = 0, wt = 0;
    for (let j = 0; j < list.length; j++) {
      const k = list[j];
      sr += sumR[k];
      sg += sumG[k];
      sb += sumB[k];
      wt += counts[k];
    }
    const r = wt > 0 ? Math.round(sr / wt) : 0;
    const g = wt > 0 ? Math.round(sg / wt) : 0;
    const b = wt > 0 ? Math.round(sb / wt) : 0;
    palette[i * 3] = r;
    palette[i * 3 + 1] = g;
    palette[i * 3 + 2] = b;
    boxRgb[i * 3] = r;
    boxRgb[i * 3 + 1] = g;
    boxRgb[i * 3 + 2] = b;
  }

  const binToIndex = new Uint8Array(262144);
  if (bins.length * numColors <= 8_000_000) {
    for (let i = 0; i < bins.length; i++) {
      const k = bins[i];
      const wt = counts[k];
      const r = sumR[k] / wt;
      const g = sumG[k] / wt;
      const b = sumB[k] / wt;
      let bestC = 0;
      let bestD = Infinity;
      for (let c = 0; c < numColors; c++) {
        const dr = r - boxRgb[c * 3];
        const dg = g - boxRgb[c * 3 + 1];
        const db = b - boxRgb[c * 3 + 2];
        const d = dr * dr + dg * dg + db * db;
        if (d < bestD) {
          bestD = d;
          bestC = c;
        }
      }
      binToIndex[k] = bestC;
    }
  } else {
    for (let c = 0; c < numColors; c++) {
      for (const k of boxes[c].list) binToIndex[k] = c;
    }
  }

  const indices = new Uint8Array(pixelCount);
  for (let i = 0, p = 0; i < pixelCount; i++, p += 3) {
    const key = ((rgb[p] >> 2) << 12) | ((rgb[p + 1] >> 2) << 6) | (rgb[p + 2] >> 2);
    indices[i] = binToIndex[key];
  }
  return { palette, indices };
}

function lzwEncodeGif8(indices) {
  const HT_SIZE = 16384;
  const HT_MASK = HT_SIZE - 1;
  const htKeys = new Int32Array(HT_SIZE);
  const htVals = new Uint16Array(HT_SIZE);
  const bytes = [];
  let bitBuf = 0;
  let bitCount = 0;

  const writeBits = (code, size) => {
    bitBuf |= code << bitCount;
    bitCount += size;
    while (bitCount >= 8) {
      bytes.push(bitBuf & 0xff);
      bitBuf >>>= 8;
      bitCount -= 8;
    }
  };

  htKeys.fill(-1);
  let nextCode = 258;
  let codeSize = 9;
  writeBits(256, codeSize);

  let prefix = indices[0];
  for (let i = 1; i < indices.length; i++) {
    const k = indices[i];
    const key = (prefix << 8) | k;
    let slot = (Math.imul(key + 1, 2654435761) >>> 18) & HT_MASK;
    let found = -1;
    while (htKeys[slot] !== -1) {
      if (htKeys[slot] === key) {
        found = htVals[slot];
        break;
      }
      slot = (slot + 1) & HT_MASK;
    }
    if (found !== -1) {
      prefix = found;
    } else {
      writeBits(prefix, codeSize);
      if (nextCode < 4096) {
        const entry = nextCode++;
        htKeys[slot] = key;
        htVals[slot] = entry;
        if (entry === (1 << codeSize) && codeSize < 12) {
          codeSize++;
        }
      } else {
        writeBits(256, codeSize);
        htKeys.fill(-1);
        nextCode = 258;
        codeSize = 9;
      }
      prefix = k;
    }
  }
  writeBits(prefix, codeSize);
  writeBits(257, codeSize);
  if (bitCount > 0) bytes.push(bitBuf & 0xff);

  const subBlocks = [0x08];
  for (let off = 0; off < bytes.length; off += 255) {
    const end = Math.min(off + 255, bytes.length);
    subBlocks.push(end - off);
    for (let j = off; j < end; j++) subBlocks.push(bytes[j]);
  }
  subBlocks.push(0x00);
  return Buffer.from(subBlocks);
}

function encodeAnimatedGif(frameSpecs, outGifPath) {
  const decoded = frameSpecs.map((spec) => ({
    ...decodePngRgb(readFileSync(spec.path)),
    duration: spec.duration,
  }));
  const width = decoded[0].width;
  const height = decoded[0].height;
  const chunks = [];

  const header = Buffer.alloc(13);
  header.write('GIF89a', 0, 'ascii');
  header.writeUInt16LE(width, 6);
  header.writeUInt16LE(height, 8);
  header[10] = 0x70;
  header[11] = 0x00;
  header[12] = 0x00;
  chunks.push(header);

  chunks.push(
    Buffer.from([
      0x21, 0xff, 0x0b,
      0x4e, 0x45, 0x54, 0x53, 0x43, 0x41, 0x50, 0x45, 0x32, 0x2e, 0x30,
      0x03, 0x01, 0x00, 0x00, 0x00,
    ]),
  );

  for (const frame of decoded) {
    const delayCs = Math.max(10, Math.round(frame.duration * 100));
    chunks.push(
      Buffer.from([0x21, 0xf9, 0x04, 0x04, delayCs & 0xff, (delayCs >> 8) & 0xff, 0x00, 0x00]),
    );

    const imgDesc = Buffer.alloc(10);
    imgDesc[0] = 0x2c;
    imgDesc.writeUInt16LE(0, 1);
    imgDesc.writeUInt16LE(0, 3);
    imgDesc.writeUInt16LE(frame.width, 5);
    imgDesc.writeUInt16LE(frame.height, 7);
    imgDesc[9] = 0x87;
    chunks.push(imgDesc);

    const { palette, indices } = quantizeFrame256(frame.rgb, frame.width, frame.height);
    chunks.push(Buffer.from(palette));
    chunks.push(lzwEncodeGif8(indices));
  }

  chunks.push(Buffer.from([0x3b]));
  writeFileSync(outGifPath, Buffer.concat(chunks));
}

async function cleanForCapture(page) {
  await page.evalJs(`(() => {
    const cleanDoc = (doc) => {
      if (!doc) return;
      doc.querySelectorAll('.agr-toast').forEach((t) => t.remove());
      if (doc.head && !doc.head.querySelector('style[data-clean-capture]')) {
        const st = doc.createElement('style');
        st.setAttribute('data-clean-capture', 'true');
        st.textContent = 'html > :not(head):not(body) { display: none !important; opacity: 0 !important; visibility: hidden !important; pointer-events: none !important; width: 0 !important; height: 0 !important; }';
        doc.head.appendChild(st);
      }
      for (const el of [...(doc.documentElement?.children || [])]) {
        if (!['HEAD', 'BODY'].includes(el.tagName)) {
          el.style.setProperty('display', 'none', 'important');
          el.style.setProperty('opacity', '0', 'important');
          el.style.setProperty('visibility', 'hidden', 'important');
          el.remove();
        }
      }
    };
    cleanDoc(document);
    const frame = document.getElementById('mcp-app-frame');
    if (frame && frame.contentDocument) cleanDoc(frame.contentDocument);
  })()`);
}

async function captureAllMedia(outDir) {
  mkdirSync(outDir, { recursive: true });
  const srv = await startFixtureServer({ outDir });
  const browser = await launchBrowser();
  const gifScratch = mkdtempSync(join(tmpdir(), 'ag-gif-frames-'));

  try {
    // 1. Static Screenshots (Dark & Light) across Sidecar Cockpit (1360px @ 2x)
    for (const theme of ['dark', 'light']) {
      // 1a. Fleet Overview + Telemetry
      {
        const page = await browser.newPage({ width: 1360, height: 960, deviceScaleFactor: 2 });
        await page.navigate(`${srv.baseUrl}/?token=${SIDECAR_TOKEN}&tab=fleet&theme=${theme}`);
        await page.waitFor(`document.querySelector('[data-action="cockpit-load-diagnostics"]') && document.querySelectorAll('.agr-drv-pill').length >= 4`);
        await page.evalJs(`document.querySelector('[data-action="cockpit-load-diagnostics"]').click()`);
        await page.waitFor(`document.querySelector('[data-cockpit-daemon-logs="true"]')`);
        await cleanForCapture(page);
        await page.screenshot(join(outDir, `fleet-overview-${theme}.png`));
        await page.close();
      }

      // 1b. Swarm Workstreams, Pure-DOM SVG Topology & E2EE Board
      {
        const page = await browser.newPage({ width: 1360, height: 1180, deviceScaleFactor: 2 });
        await page.navigate(`${srv.baseUrl}/?token=${SIDECAR_TOKEN}&tab=swarm&theme=${theme}`);
        await page.waitFor(`document.querySelector('[data-cockpit-topology-svg="true"]') && document.querySelectorAll('.agr-swarm-worker-row').length >= 3`);
        await page.evalJs(`(() => {
          const det = document.querySelector('details[data-distributed-board]');
          if (det) det.open = false;
          window.scrollTo(0, 0);
        })()`);
        await cleanForCapture(page);
        await page.screenshot(join(outDir, `swarm-topology-${theme}.png`));
        await page.close();
      }

      // 1c. Live Session Cockpit & Monospace Diff Drawer
      {
        const page = await browser.newPage({ width: 1360, height: 1040, deviceScaleFactor: 2 });
        await page.navigate(`${srv.baseUrl}/?token=${SIDECAR_TOKEN}&tab=sessions&sessionId=sess-win-failover&theme=${theme}`);
        await page.waitFor(`document.querySelector('.agr-diff-block') && document.querySelector('[data-cockpit-sessions="true"]')`);
        await page.evalJs(`(() => {
          const vp = document.querySelector('[data-stream-viewport]');
          if (vp) vp.scrollTop = vp.scrollHeight;
          window.scrollTo(0, 120);
        })()`);
        await new Promise((r) => setTimeout(r, 150));
        await cleanForCapture(page);
        await page.screenshot(join(outDir, `session-diff-cockpit-${theme}.png`));
        await page.close();
      }

      // 1d. Setup, Rolling Fleet Upgrade & AG2 Platform Inspector
      {
        const page = await browser.newPage({ width: 1360, height: 1400, deviceScaleFactor: 2 });
        await page.navigate(`${srv.baseUrl}/?token=${SIDECAR_TOKEN}&tab=setup&theme=${theme}`);
        await page.waitFor(`document.querySelector('[data-setup-cards-grid="true"]') && document.querySelector('[data-action="cockpit-ag2-health"]')`);
        await page.evalJs(`document.querySelector('[data-action="cockpit-ag2-health"]').click()`);
        await page.evalJs(`document.querySelector('[data-action="cockpit-fleet-upgrade-dry"]').click()`);
        await page.waitFor(`document.querySelector('[data-cockpit-setup="true"] table')`);
        await page.evalJs(`window.scrollTo(0, 0)`);
        await new Promise((r) => setTimeout(r, 150));
        await cleanForCapture(page);
        await page.screenshot(join(outDir, `setup-discovery-${theme}.png`));
        await page.close();
      }

      // 1e. Real MCP App Aux Pane Parity (680x880 @ 2x) with Discover Fleet open
      {
        const page = await browser.newPage({ width: 680, height: 880, deviceScaleFactor: 2 });
        await page.navigate(`${srv.baseUrl}/mcp-host.html?tab=fleet&theme=${theme}`);
        await page.waitFor(`(() => {
          const fr = document.getElementById('mcp-app-frame');
          const d = fr && fr.contentDocument;
          return d && d.querySelector('[data-action="open-discover"]') && d.querySelectorAll('.agr-drv-pill').length >= 3;
        })()`);
        await page.evalJs(`document.getElementById('mcp-app-frame').contentDocument.querySelector('[data-action="open-discover"]').click()`);
        await page.waitFor(`(() => {
          const d = document.getElementById('mcp-app-frame').contentDocument;
          return d && d.querySelector('[data-action="pair-discovered-sandbox"]');
        })()`);
        await cleanForCapture(page);
        await page.screenshot(join(outDir, `mcp-app-aux-pane-${theme}.png`));
        await page.close();
      }
    }

    // 2. Hero GIF: Full Remote Fleet Cockpit Walkthrough (Onyx Dark, 1120x740)
    {
      const page = await browser.newPage({ width: 1120, height: 740, deviceScaleFactor: 1 });
      const frames = [];
      const snapFrame = async (name, duration) => {
        await cleanForCapture(page);
        const p = join(gifScratch, `${name}.png`);
        await page.screenshot(p);
        frames.push({ path: p, duration });
      };

      await page.navigate(`${srv.baseUrl}/?token=${SIDECAR_TOKEN}&tab=fleet&theme=dark`);
      await page.waitFor(`document.querySelector('[data-action="open-discover"]') && document.querySelectorAll('.agr-drv-pill').length >= 4`);
      await snapFrame('tour-01-fleet', 1.6);

      // Open Discover Fleet
      await page.evalJs(`document.querySelector('[data-action="open-discover"]').click()`);
      await page.waitFor(`document.querySelector('[data-action="pair-discovered-sandbox"]')`);
      await new Promise((r) => setTimeout(r, 150));
      await snapFrame('tour-02-discover', 1.4);

      // Open SAS Turbo Step-Up Modal on build-linux-gpu
      await page.evalJs(`document.querySelector('[data-action="open-sas-step-up"]').click()`);
      await page.waitFor(`document.querySelector('[data-sas-code]')`);
      await new Promise((r) => setTimeout(r, 150));
      await snapFrame('tour-03-sas', 1.6);

      // Switch to Swarm tab -> Topology Graph + E2EE Board
      await page.evalJs(`document.getElementById('agr-tab-swarm').click()`);
      await page.waitFor(`document.querySelector('[data-cockpit-topology-svg="true"]')`);
      await new Promise((r) => setTimeout(r, 180));
      await snapFrame('tour-04-swarm-top', 1.5);

      await page.evalJs(`window.scrollTo(0, 320)`);
      await new Promise((r) => setTimeout(r, 180));
      await snapFrame('tour-05-swarm-board', 1.4);

      // Switch to Sessions tab -> Live Diffs & Queue/Steer
      await page.evalJs(`window.scrollTo(0, 0); document.getElementById('agr-tab-sessions').click()`);
      await page.waitFor(`document.querySelector('.agr-diff-block')`);
      await page.evalJs(`(() => {
        const vp = document.querySelector('[data-stream-viewport]');
        if (vp) vp.scrollTop = vp.scrollHeight;
        window.scrollTo(0, 120);
      })()`);
      await new Promise((r) => setTimeout(r, 180));
      await snapFrame('tour-06-session-diff', 1.7);

      // Switch to Setup tab -> Readiness Cards
      await page.evalJs(`window.scrollTo(0, 0); document.getElementById('agr-tab-setup').click()`);
      await page.waitFor(`document.querySelector('[data-setup-cards-grid="true"]')`);
      await new Promise((r) => setTimeout(r, 180));
      await snapFrame('tour-07-setup', 1.3);

      // Live Onyx Light Theme Toggle on Fleet Tab
      await page.evalJs(`window.scrollTo(0, 0); document.getElementById('agr-tab-fleet').click()`);
      await page.waitFor(`document.querySelector('[data-action="toggle-theme"]')`);
      await page.evalJs(`document.querySelector('[data-action="toggle-theme"]').click()`);
      await new Promise((r) => setTimeout(r, 220));
      await snapFrame('tour-08-light-theme', 1.2);

      // Toggle back cleanly to Onyx Dark before loop restarts
      await page.evalJs(`document.querySelector('[data-action="toggle-theme"]').click()`);
      await new Promise((r) => setTimeout(r, 180));
      await snapFrame('tour-09-dark-return', 0.9);

      encodeAnimatedGif(frames, join(outDir, 'fleet-cockpit-tour.gif'));
      await page.close();
    }

    // 3. Workflow GIF: Sovereign Approvals -> Allow -> Live Resumed Session Stream (Onyx Dark, 1120x740)
    {
      const page = await browser.newPage({ width: 1120, height: 740, deviceScaleFactor: 1 });
      const frames = [];
      const snapFrame = async (name, duration) => {
        await cleanForCapture(page);
        const p = join(gifScratch, `${name}.png`);
        await page.screenshot(p);
        frames.push({ path: p, duration });
      };

      await page.navigate(`${srv.baseUrl}/?token=${SIDECAR_TOKEN}&tab=approvals&theme=dark`);
      await page.waitFor(`document.querySelector('.agr-btn-approve')`);
      await snapFrame('appr-01-queue', 1.8);

      // Focus Allow button so keyboard/focus ring highlights action clearly
      await page.evalJs(`document.querySelector('.agr-btn-approve').focus()`);
      await new Promise((r) => setTimeout(r, 120));
      await snapFrame('appr-02-focus', 0.9);

      // Click Allow -> stateful approval resolved + SSE emitted
      await page.evalJs(`document.querySelector('.agr-btn-approve').click()`);
      await page.waitFor(`document.querySelector('.agr-empty-title')`);
      await new Promise((r) => setTimeout(r, 180));
      await snapFrame('appr-03-resolved', 1.4);

      // Transition to Sessions tab focused on sess-mac-audit to show resumed live stream
      await page.evalJs(`(() => {
        document.getElementById('agr-tab-sessions').click();
      })()`);
      await page.waitFor(`document.querySelector('.agr-split-list .agr-card-interactive')`);
      await page.evalJs(`(() => {
        const cards = [...document.querySelectorAll('.agr-split-list .agr-card-interactive')];
        const mac = cards.find(c => c.textContent.includes('sess-mac-audit'));
        if (mac) mac.click();
      })()`);
      await page.waitFor(`(() => {
        const vp = document.querySelector('[data-stream-viewport]');
        return vp && vp.textContent.includes('9d4c2a1b');
      })()`);
      await page.evalJs(`(() => {
        const vp = document.querySelector('[data-stream-viewport]');
        if (vp) vp.scrollTop = vp.scrollHeight;
        window.scrollTo(0, 110);
      })()`);
      await new Promise((r) => setTimeout(r, 200));
      await snapFrame('appr-04-session-resumed', 2.2);

      encodeAnimatedGif(frames, join(outDir, 'approval-session-flow.gif'));
      await page.close();
    }

    // 4. Chromium self-check: confirm all 12 assets decode cleanly and both GIFs measure 1120x740
    {
      const page = await browser.newPage({ width: 1200, height: 900, deviceScaleFactor: 1 });
      await page.navigate(`${srv.baseUrl}/gallery`);
      await page.waitFor(`(() => {
        const imgs = [...document.querySelectorAll('img')];
        return imgs.length === 12 && imgs.every((img) => img.complete && img.naturalWidth > 0);
      })()`);
      const dims = await page.evalJs(`[...document.querySelectorAll('img')].map((img) => ({
        alt: img.alt,
        w: img.naturalWidth,
        h: img.naturalHeight,
      }))`);
      for (const d of dims) {
        if (d.alt.endsWith('.gif') && (d.w !== 1120 || d.h !== 740)) {
          throw new Error(`GIF ${d.alt} decoded to ${d.w}x${d.h}, expected 1120x740`);
        }
      }
      await page.close();
    }

    const generated = [
      'fleet-cockpit-tour.gif',
      'approval-session-flow.gif',
      'fleet-overview-dark.png',
      'fleet-overview-light.png',
      'swarm-topology-dark.png',
      'swarm-topology-light.png',
      'session-diff-cockpit-dark.png',
      'session-diff-cockpit-light.png',
      'mcp-app-aux-pane-dark.png',
      'mcp-app-aux-pane-light.png',
      'setup-discovery-dark.png',
      'setup-discovery-light.png',
    ];
    for (const f of generated) {
      const p = join(outDir, f);
      const kb = (statSync(p).size / 1024).toFixed(1);
      process.stdout.write(`[capture-readme-media] ${f} (${kb} KiB)\n`);
    }
  } finally {
    await browser.close();
    await srv.close();
    rmSync(gifScratch, { recursive: true, force: true });
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes('--help') || args.includes('-h')) {
    process.stdout.write(
      [
        'Usage: node scripts/capture-readme-media.mjs [options]',
        '',
        'Options:',
        '  --help, -h         Show this help message and exit',
        '  --serve-only       Start the fixture + gallery server on 127.0.0.1 and wait',
        '  --port <port>      Port for --serve-only (default: 0 / random)',
        '  --out-dir <path>   Output directory for generated media (default: docs/media)',
        '',
        'Query params on /mcp-host.html: ?tab=fleet|hub|swarm|...&theme=dark|light&mode=aux_pane|global|inline',
      ].join('\n') + '\n',
    );
    return;
  }
  const serveOnly = args.includes('--serve-only');
  const outIdx = args.indexOf('--out-dir');
  const outDir = resolve(outIdx >= 0 && args[outIdx + 1] ? args[outIdx + 1] : DEFAULT_OUT_DIR);
  const portIdx = args.indexOf('--port');
  const port = portIdx >= 0 && args[portIdx + 1] ? Number.parseInt(args[portIdx + 1], 10) : 0;

  if (serveOnly) {
    const srv = await startFixtureServer({ port, outDir });
    process.stdout.write(`[capture-readme-media] Serving fixture preview at ${srv.baseUrl}\n`);
    process.stdout.write(`  Sidecar Cockpit: ${srv.baseUrl}/?token=${SIDECAR_TOKEN}&tab=fleet&theme=dark\n`);
    process.stdout.write(`  MCP App Bridge:  ${srv.baseUrl}/mcp-host.html?tab=fleet&theme=dark\n`);
    process.stdout.write(`  Media Gallery:   ${srv.baseUrl}/gallery\n`);
    await new Promise((resolvePromise) => {
      process.on('SIGINT', resolvePromise);
      process.on('SIGTERM', resolvePromise);
    });
    await srv.close();
    return;
  }

  await captureAllMedia(outDir);
}

main().catch((err) => {
  console.error('[capture-readme-media] FAILED:', err);
  process.exit(1);
});
