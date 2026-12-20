import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { generateKeyPairSync, sign as cryptoSign, X509Certificate } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { createConnection } from 'node:net';

import {
  AG_A2A_EXT,
  createCapabilityLease,
  createPairingToken,
  decodePairingToken,
  encodeNdjsonLine,
  encodePairingToken,
  generateEd25519KeyPair,
  HostCardSchema,
  isProcessAlive,
  NdjsonFramer,
  signApprovalDecision,
  signHttpPopHeaders,
  verifyFleetAgentCard,
  verifyPairingToken,
} from '../../packages/protocol/dist/index.js';
import {
  AgyAcpDriver,
  buildAgyAcpSpawnArgs,
  cleanupWorktree,
  exportWorktreePatch,
  inspectWorktree,
  PHASE2_DRIVER_DESCRIPTORS,
  createDisabledDriverPlaceholder,
  prepareSessionWorktree,
  reapProcessTree,
} from '../../packages/drivers/dist/index.js';
import {
  A2aServer,
  computeCertFingerprintSha256,
  createDefaultHostPolicy,
  createHostHttpsServer,
  HostDaemon,
  initHostDataDir,
  loadDaemonConfig,
  loadHostPolicy,
  parseLastEventId,
  readHostEndpointDescriptor,
  runHostDaemonCli,
  verifyAuditChain,
} from '../../packages/host-daemon/dist/index.js';

// ---------------------------------------------------------------------------
// Realistic Zero-Dependency Mock `agy acp` Stdio Child Process
// ---------------------------------------------------------------------------

const MOCK_ACP_SCRIPT = `
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

const argv = process.argv.slice(2);
const supportsSteer = !argv.includes('--no-steer');
const customModesArg = argv.find((a) => a.startsWith('--modes='));
const availableModes = customModesArg
  ? customModesArg.slice('--modes='.length).split(',').filter(Boolean).map((id) => ({ id, name: id }))
  : [{ id: 'dynamic_plan', name: 'Plan' }, { id: 'dynamic_build', name: 'Build' }];

const sessions = new Map();
const pendingClientRpcs = new Map();
const activeTurnCancels = new Map();
let nextServerRpcId = 1000;
let seqCounter = 0;

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + '\\n');
}

function sendServerRpc(method, params) {
  return new Promise((resolve, reject) => {
    const id = nextServerRpcId++;
    pendingClientRpcs.set(id, { resolve, reject });
    send({ jsonrpc: '2.0', id, method, params });
  });
}

function sleepWithCancel(ms, sessionId) {
  return new Promise((resolve) => {
    let done = false;
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      activeTurnCancels.delete(sessionId);
      resolve({ cancelled: false });
    }, ms);
    activeTurnCancels.set(sessionId, () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      activeTurnCancels.delete(sessionId);
      resolve({ cancelled: true });
    });
  });
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try {
    msg = JSON.parse(trimmed);
  } catch {
    return;
  }

  // Response to our server-initiated session/request_permission RPC
  if (msg.id !== undefined && !msg.method) {
    const pending = pendingClientRpcs.get(msg.id);
    if (pending) {
      pendingClientRpcs.delete(msg.id);
      if (msg.error) pending.reject(new Error(msg.error.message || 'rpc error'));
      else pending.resolve(msg.result);
    }
    return;
  }

  const { id, method, params = {} } = msg;

  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: 1,
        agentInfo: { name: 'mock-agy-acp', version: '2.0.0-mock' },
        agentCapabilities: {
          loadSession: true,
          modes: availableModes,
          promptCapabilities: { steer: supportsSteer },
          sessionCapabilities: { fork: true, resume: true, steer: supportsSteer },
        },
      },
    });
    return;
  }

  if (method === 'session/new') {
    const sessionId = 'acp-sess-' + (++seqCounter);
    sessions.set(sessionId, {
      sessionId,
      cwd: params.cwd || process.cwd(),
      history: [],
      spawnArgv: argv,
    });
    send({
      jsonrpc: '2.0',
      id,
      result: {
        sessionId,
        modes: { availableModes },
        capabilities: { steer: supportsSteer, fork: true },
      },
    });
    return;
  }

  if (method === 'session/fork') {
    const parent = sessions.get(params.sessionId);
    const sessionId = 'acp-fork-' + (++seqCounter);
    sessions.set(sessionId, {
      sessionId,
      cwd: params.cwd || parent?.cwd || process.cwd(),
      history: parent ? [...parent.history] : [],
      forkedFrom: params.sessionId,
      spawnArgv: argv,
    });
    send({
      jsonrpc: '2.0',
      id,
      result: {
        sessionId,
        modes: { availableModes },
        capabilities: { steer: supportsSteer, fork: true },
      },
    });
    return;
  }

  if (method === 'session/load' || method === 'session/resume') {
    const sessionId = params.sessionId || ('acp-load-' + (++seqCounter));
    if (!sessions.has(sessionId)) {
      sessions.set(sessionId, { sessionId, cwd: params.cwd || process.cwd(), history: [], spawnArgv: argv });
    }
    send({
      jsonrpc: '2.0',
      id,
      result: { sessionId, modes: { availableModes }, capabilities: { steer: supportsSteer, fork: true } },
    });
    return;
  }

  if (method === 'session/cancel') {
    const cancelFn = activeTurnCancels.get(params.sessionId);
    if (cancelFn) cancelFn();
    return;
  }

  if (method === 'session/prompt') {
    const sessionId = params.sessionId;
    const turnId = params.turnId;
    const sess = sessions.get(sessionId);
    const promptText = Array.isArray(params.prompt)
      ? params.prompt.map((p) => p.text || '').join('')
      : String(params.prompt || '');

    if (sess) sess.history.push(promptText);

    // Handle directive-driven mock behaviors
    if (promptText.startsWith('SLOW:')) {
      const ms = Number.parseInt(promptText.slice('SLOW:'.length), 10) || 400;
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'working...' } },
        },
      });
      const waitRes = await sleepWithCancel(ms, sessionId);
      if (waitRes.cancelled) {
        send({ jsonrpc: '2.0', id, result: { stopReason: 'cancelled' } });
        return;
      }
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'done:' + promptText } },
        },
      });
      send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
      return;
    }

    if (promptText.startsWith('PERM:')) {
      const spec = JSON.parse(promptText.slice('PERM:'.length));
      const permRes = await sendServerRpc('session/request_permission', {
        sessionId,
        turnId,
        kind: spec.kind || 'tool_permission',
        sourceAgent: spec.sourceAgent || 'primary',
        toolCall: {
          toolCallId: 'tc-1',
          toolName: spec.toolName || 'run_command',
          title: spec.title || spec.toolName || 'Execute tool',
          rawInput: spec.rawInput || {},
          locations: spec.locations || [],
        },
        options: [
          { optionId: 'opt_allow', name: 'Allow once', kind: 'allow_once' },
          { optionId: 'opt_reject', name: 'Reject once', kind: 'reject_once' },
        ],
      });
      const outcome = permRes?.outcome;
      const allowed = outcome?.outcome === 'selected' && outcome?.optionId === 'opt_allow';
      if (allowed && spec.writeFile && sess) {
        writeFileSync(join(sess.cwd, spec.writeFile.name), spec.writeFile.content, 'utf8');
        send({
          jsonrpc: '2.0',
          method: 'session/update',
          params: {
            sessionId,
            turnId,
            update: { sessionUpdate: 'diff', path: spec.writeFile.name, diff: '+' + spec.writeFile.content },
          },
        });
      }
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'agent_message_chunk',
            content: {
              type: 'text',
              text: allowed ? 'PERM_ALLOWED:' + (spec.toolName || 'tool') : 'PERM_DENIED:' + (outcome?.outcome || 'rejected'),
            },
          },
        },
      });
      send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
      return;
    }

    // Default echo + tool_call + diff + fork history check
    send({
      jsonrpc: '2.0',
      method: 'session/update',
      params: {
        sessionId,
        turnId,
        update: {
          sessionUpdate: 'tool_call',
          toolCallId: 'tc-echo',
          toolName: 'inspect_workspace',
          title: 'Inspect workspace',
          status: 'completed',
        },
      },
    });
    const steerTag = params.steer ? '[STEER]' : '';
    const historyTag = promptText === 'HISTORY' && sess ? 'HIST=' + sess.history.join('|') : '';
    const argvTag = promptText === 'ARGV' ? 'ARGV=' + JSON.stringify(argv) : '';
    const replyText = historyTag || argvTag || (steerTag + 'ECHO:' + promptText);
    send({
      jsonrpc: '2.0',
      method: 'session/update',
      params: {
        sessionId,
        turnId,
        update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: replyText } },
      },
    });
    send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
  }
});
`;

// ---------------------------------------------------------------------------
// Pure-Node Zero-Dependency X.509 v3 ECDSA P-256 Certificate Generator (For mTLS Tests)
// ---------------------------------------------------------------------------

function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLen(buf.length), buf]);
}

function derSeq(items) {
  return derTag(0x30, items);
}
function derSet(items) {
  return derTag(0x31, items);
}
function derCtx(num, item, constructed = true) {
  return derTag((constructed ? 0xa0 : 0x80) | num, item);
}
function derInt(numOrBuf) {
  let buf = Buffer.isBuffer(numOrBuf)
    ? numOrBuf
    : Buffer.from(numOrBuf.toString(16).padStart(numOrBuf.toString(16).length % 2 ? numOrBuf.toString(16).length + 1 : 2, '0'), 'hex');
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf]);
  return derTag(0x02, buf);
}
function derBitString(buf) {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}
function derOctet(buf) {
  return derTag(0x04, buf);
}
function derUtf8(str) {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}
function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    const enc = [val & 0x7f];
    val >>= 7;
    while (val > 0) {
      enc.unshift((val & 0x7f) | 0x80);
      val >>= 7;
    }
    out.push(...enc);
  }
  return derTag(0x06, Buffer.from(out));
}
function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const s =
    pad(date.getUTCFullYear() % 100) +
    pad(date.getUTCMonth() + 1) +
    pad(date.getUTCDate()) +
    pad(date.getUTCHours()) +
    pad(date.getUTCMinutes()) +
    pad(date.getUTCSeconds()) +
    'Z';
  return derTag(0x17, Buffer.from(s, 'ascii'));
}
function derName(cn) {
  return derSeq([derSet([derSeq([derOid('2.5.4.3'), derUtf8(cn)])])]);
}
function derToPem(der, label) {
  const b64 = der.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

function createEcdsaCert({ cn, issuerCn, issuerPrivateKey, serial, isCa, sanLoopback }) {
  const kp = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = kp.publicKey.export({ type: 'spki', format: 'der' });
  const signKey = issuerPrivateKey ?? kp.privateKey;
  const algId = derSeq([derOid('1.2.840.10045.4.3.2')]); // ecdsa-with-SHA256

  const now = new Date();
  const notBefore = new Date(now.getTime() - 60_000);
  const notAfter = new Date(now.getTime() + 24 * 60 * 60 * 1000);

  const extensions = [];
  if (isCa) {
    // basicConstraints CA:TRUE + keyUsage keyCertSign
    extensions.push(
      derSeq([
        derOid('2.5.29.19'),
        Buffer.from([0x01, 0x01, 0xff]), // critical: true
        derOctet(derSeq([Buffer.from([0x01, 0x01, 0xff])])),
      ]),
    );
    extensions.push(
      derSeq([
        derOid('2.5.29.15'),
        Buffer.from([0x01, 0x01, 0xff]),
        derOctet(derTag(0x03, Buffer.from([0x01, 0x06]))),
      ]),
    );
  } else {
    extensions.push(
      derSeq([
        derOid('2.5.29.19'),
        derOctet(derSeq([])),
      ]),
    );
  }

  if (sanLoopback) {
    // subjectAltName: DNS:localhost, IP:127.0.0.1
    const dnsName = derCtx(2, Buffer.from('localhost', 'ascii'), false);
    const ipAddr = derCtx(7, Buffer.from([127, 0, 0, 1]), false);
    extensions.push(derSeq([derOid('2.5.29.17'), derOctet(derSeq([dnsName, ipAddr]))]));
  }

  const tbs = derSeq([
    derCtx(0, derInt(2)), // v3
    derInt(serial),
    algId,
    derName(issuerCn ?? cn),
    derSeq([derUtcTime(notBefore), derUtcTime(notAfter)]),
    derName(cn),
    spkiDer,
    derCtx(3, derSeq(extensions)),
  ]);

  const sig = cryptoSign('sha256', tbs, signKey);
  const certDer = derSeq([tbs, algId, derBitString(sig)]);
  const certPem = derToPem(certDer, 'CERTIFICATE');
  const keyPem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const fp256 = new X509Certificate(certPem).fingerprint256.replace(/:/g, '').toLowerCase();

  return { certPem, keyPem, privateKey: kp.privateKey, fingerprint256: fp256 };
}

function generateTestMtlsPki() {
  const ca = createEcdsaCert({ cn: 'AG-Test-CA', serial: 1, isCa: true, sanLoopback: false });
  const server = createEcdsaCert({
    cn: 'localhost',
    issuerCn: 'AG-Test-CA',
    issuerPrivateKey: ca.privateKey,
    serial: 2,
    isCa: false,
    sanLoopback: true,
  });
  const client = createEcdsaCert({
    cn: 'AG-Test-Client',
    issuerCn: 'AG-Test-CA',
    issuerPrivateKey: ca.privateKey,
    serial: 3,
    isCa: false,
    sanLoopback: false,
  });
  const untrustedCa = createEcdsaCert({ cn: 'Untrusted-CA', serial: 10, isCa: true, sanLoopback: false });
  const untrustedClient = createEcdsaCert({
    cn: 'Evil-Client',
    issuerCn: 'Untrusted-CA',
    issuerPrivateKey: untrustedCa.privateKey,
    serial: 11,
    isCa: false,
    sanLoopback: false,
  });
  return { ca, server, client, untrustedClient };
}

// ---------------------------------------------------------------------------
// Test Helpers
// ---------------------------------------------------------------------------

function initTempGitRepo(dirPath) {
  mkdirSync(dirPath, { recursive: true });
  execFileSync('git', ['-C', dirPath, 'init', '-b', 'main'], { stdio: 'pipe', windowsHide: true });
  execFileSync('git', ['-C', dirPath, 'config', 'user.email', 'test@example.local'], { stdio: 'pipe', windowsHide: true });
  execFileSync('git', ['-C', dirPath, 'config', 'user.name', 'AG Test'], { stdio: 'pipe', windowsHide: true });
  writeFileSync(join(dirPath, 'README.md'), '# Sample Repo\nline 2\n', 'utf8');
  mkdirSync(join(dirPath, 'src'), { recursive: true });
  writeFileSync(join(dirPath, 'src', 'app.txt'), 'hello world\n', 'utf8');
  execFileSync('git', ['-C', dirPath, 'add', '.'], { stdio: 'pipe', windowsHide: true });
  execFileSync('git', ['-C', dirPath, 'commit', '-m', 'initial commit'], { stdio: 'pipe', windowsHide: true });
}

function waitForEvent(eventsOrEmitter, predicate, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      unsub?.();
      reject(new Error(`Timed out after ${timeoutMs}ms waiting for event`));
    }, timeoutMs);
    timer.unref();

    const unsub = eventsOrEmitter.onEvent((ev) => {
      if (predicate(ev)) {
        clearTimeout(timer);
        unsub();
        resolve(ev);
      }
    });
  });
}

// ---------------------------------------------------------------------------
// Test Suites
// ---------------------------------------------------------------------------

let rootTmp;
let mockAcpPath;
let gitRepoDir;
let nonGitDir;

before(() => {
  rootTmp = mkdtempSync(join(tmpdir(), 'ag-remote-1b-test-'));
  mockAcpPath = join(rootTmp, 'mock-acp.mjs');
  writeFileSync(mockAcpPath, MOCK_ACP_SCRIPT, 'utf8');

  gitRepoDir = join(rootTmp, 'sample-git-repo');
  initTempGitRepo(gitRepoDir);

  nonGitDir = join(rootTmp, 'plain-folder');
  mkdirSync(nonGitDir, { recursive: true });
  writeFileSync(join(nonGitDir, 'notes.txt'), 'not a git repo\n', 'utf8');
});

after(() => {
  if (rootTmp && existsSync(rootTmp)) {
    rmSync(rootTmp, { recursive: true, force: true });
  }
});

describe('1. AgyAcpDriver security invariants, lifecycle, steer/FIFO, fork, cancel & reaper', () => {
  it('enforces buildAgyAcpSpawnArgs security invariants (never --dangerously-skip-permissions; default --sandbox)', () => {
    const defaultArgs = buildAgyAcpSpawnArgs({ agyBinary: 'agy', sandbox: true });
    assert.deepEqual(defaultArgs, ['acp', '--process-per-session', '--sandbox']);
    assert.ok(!defaultArgs.includes('--dangerously-skip-permissions'));

    const unsandboxedArgs = buildAgyAcpSpawnArgs({ agyBinary: 'agy', sandbox: false });
    assert.deepEqual(unsandboxedArgs, ['acp', '--process-per-session']);
    assert.ok(!unsandboxedArgs.includes('--sandbox'));
    assert.ok(!unsandboxedArgs.includes('--dangerously-skip-permissions'));

    assert.throws(
      () =>
        buildAgyAcpSpawnArgs({
          agyBinary: 'agy',
          extraArgs: ['--dangerously-skip-permissions'],
          sandbox: true,
        }),
      /strictly forbidden/i,
    );

    // Constrained unsandboxed turbo (unrestrictedTurbo !== true) STILL forbids --dangerously-skip-permissions!
    assert.throws(
      () =>
        buildAgyAcpSpawnArgs({
          agyBinary: 'agy',
          extraArgs: ['--dangerously-skip-permissions'],
          sandbox: false,
          unrestrictedTurbo: false,
        }),
      /strictly forbidden/i,
    );

    // Full Unrestricted Turbo (unrestrictedTurbo: true AND sandbox: false) omits --sandbox AND passes --dangerously-skip-permissions!
    const unrestrictedArgs = buildAgyAcpSpawnArgs({
      agyBinary: 'agy',
      sandbox: false,
      unrestrictedTurbo: true,
    });
    assert.deepEqual(unrestrictedArgs, [
      'acp',
      '--process-per-session',
      '--dangerously-skip-permissions',
    ]);
    assert.ok(!unrestrictedArgs.includes('--sandbox'));

    // When sandbox !== false, even unrestrictedTurbo: true keeps --sandbox and omits --dangerously-skip-permissions
    const sandboxedFlagArgs = buildAgyAcpSpawnArgs({
      agyBinary: 'agy',
      sandbox: true,
      unrestrictedTurbo: true,
    });
    assert.deepEqual(sandboxedFlagArgs, ['acp', '--process-per-session', '--sandbox']);

    // Flag injection via agentName or additionalDirs is rejected
    assert.throws(
      () =>
        buildAgyAcpSpawnArgs({
          agyBinary: 'agy',
          agentName: '--dangerously-skip-permissions',
          sandbox: true,
        }),
      /leading dash|Invalid agentName/i,
    );
    assert.throws(
      () =>
        buildAgyAcpSpawnArgs({
          agyBinary: 'agy',
          additionalDirs: ['--dangerously-skip-permissions'],
          sandbox: true,
        }),
      /leading dash|Invalid additionalDir/i,
    );
  });

  it('supports session/new, dynamic capabilities, streaming deltas, session/fork, session/cancel, and Phase-2 stubs', async () => {
    const driver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath, '--modes=custom_alpha,custom_beta'],
      reapGraceMs: 250,
    });
    await driver.start();

    try {
      const health = await driver.healthCheck();
      assert.equal(health.ok, true);

      const s1 = await driver.createSession({
        sessionId: 's1',
        cwd: nonGitDir,
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
      });

      // Modes read dynamically from mock ACP (never hardcoded)
      assert.deepEqual(s1.supportedModes, ['custom_alpha', 'custom_beta']);
      assert.equal(s1.supportsSteer, true);
      assert.equal(s1.supportsFork, true);

      // Verify --sandbox was passed and --dangerously-skip-permissions was NOT
      const spawnArgs = driver.getSessionSpawnArgs(s1.driverSessionId);
      assert.ok(spawnArgs?.includes('--sandbox'));
      assert.ok(!spawnArgs?.includes('--dangerously-skip-permissions'));

      // Run initial turn & verify delta + tool_call + completion
      const events = [];
      const unsub = driver.onEvent((ev) => events.push(ev));
      const completedP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.driverSessionId === s1.driverSessionId,
      );
      const sendRes = await driver.sendPrompt({
        driverSessionId: s1.driverSessionId,
        turnId: 't1',
        prompt: 'hello acp',
      });
      assert.equal(sendRes.status, 'sent');
      const doneEv = await completedP;
      assert.equal(doneEv.text, 'ECHO:hello acp');
      assert.ok(events.some((e) => e.type === 'turn.tool_call'));

      // Fork session from live s1 and verify parent history carried over
      const s2 = await driver.createSession({
        sessionId: 's2',
        cwd: nonGitDir,
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
        forkFromDriverSessionId: s1.driverSessionId,
      });
      assert.notEqual(s2.driverSessionId, s1.driverSessionId);

      const forkDoneP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.driverSessionId === s2.driverSessionId,
      );
      await driver.sendPrompt({
        driverSessionId: s2.driverSessionId,
        turnId: 't-fork',
        prompt: 'HISTORY',
      });
      const forkDone = await forkDoneP;
      assert.match(forkDone.text, /hello acp/);

      // Cancel in-flight turn on s1
      const cancelP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.cancelled' && ev.driverSessionId === s1.driverSessionId,
      );
      await driver.sendPrompt({
        driverSessionId: s1.driverSessionId,
        turnId: 't-slow',
        prompt: 'SLOW:5000',
      });
      await driver.cancelTurn(s1.driverSessionId, 'user requested');
      const cancelledEv = await cancelP;
      assert.equal(cancelledEv.turnId, 't-slow');

      // Disposing s1 must NOT kill forked s2 (shared ACP process ref-counting)
      await driver.disposeSession(s1.driverSessionId);
      const s2AfterP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.driverSessionId === s2.driverSessionId && ev.turnId === 't-after',
      );
      await driver.sendPrompt({
        driverSessionId: s2.driverSessionId,
        turnId: 't-after',
        prompt: 'still alive',
      });
      const s2After = await s2AfterP;
      assert.equal(s2After.text, 'ECHO:still alive');

      unsub();
      await driver.disposeSession(s2.driverSessionId);
    } finally {
      await driver.stop();
    }

    // Verify disabled-driver placeholder descriptors & factories
    assert.equal(PHASE2_DRIVER_DESCRIPTORS.length, 3);
    const ahpStub = createDisabledDriverPlaceholder('ahp-v1.1');
    assert.equal((await ahpStub.healthCheck()).ok, false);
    await assert.rejects(() =>
      ahpStub.createSession({
        sessionId: 'x',
        cwd: nonGitDir,
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
      }),
    );
  });

  it('supports mid-turn steer when advertised AND fails closed with STEER_UNSUPPORTED (requiring explicit queue) when unsupported', async () => {
    // 1. Driver WITH steer capability
    const steerDriver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath],
      reapGraceMs: 250,
    });
    await steerDriver.start();
    try {
      const sess = await steerDriver.createSession({
        sessionId: 's-steer',
        cwd: nonGitDir,
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
      });
      assert.equal(sess.supportsSteer, true);

      const firstDone = waitForEvent(
        steerDriver,
        (e) => e.type === 'turn.completed' && e.turnId === 't1',
      );
      const steerDone = waitForEvent(
        steerDriver,
        (e) => e.type === 'turn.completed' && e.turnId === 't2-steer',
      );

      await steerDriver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't1',
        prompt: 'SLOW:300',
      });
      const steerRes = await steerDriver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't2-steer',
        prompt: 'adjust course',
        steer: true,
      });
      assert.equal(steerRes.status, 'sent');
      assert.equal(steerRes.queuedCount, 0);

      const steerEv = await steerDone;
      assert.equal(steerEv.text, '[STEER]ECHO:adjust course');
      await firstDone;
    } finally {
      await steerDriver.stop();
    }

    // 2. Driver WITHOUT steer capability -> fail-closed STEER_UNSUPPORTED on steer:true; explicit mode:'queue' queues cleanly
    const noSteerDriver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath, '--no-steer'],
      reapGraceMs: 250,
    });
    await noSteerDriver.start();
    try {
      const sess = await noSteerDriver.createSession({
        sessionId: 's-nosteer',
        cwd: nonGitDir,
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
      });
      assert.equal(sess.supportsSteer, false);

      const completionOrder = [];
      noSteerDriver.onEvent((e) => {
        if (e.type === 'turn.completed') completionOrder.push(e.turnId);
      });
      const secondDone = waitForEvent(
        noSteerDriver,
        (e) => e.type === 'turn.completed' && e.turnId === 't2-fifo',
      );

      const r1 = await noSteerDriver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't1-slow',
        prompt: 'SLOW:250',
      });
      assert.equal(r1.status, 'sent');

      // Request steer: true -> MUST fail closed with STEER_UNSUPPORTED without queueing!
      await assert.rejects(
        () =>
          noSteerDriver.sendPrompt({
            driverSessionId: sess.driverSessionId,
            turnId: 't2-rejected-steer',
            prompt: 'should fail closed',
            steer: true,
            mode: 'steer',
          }),
        (err) =>
          err instanceof Error &&
          err.code === 'STEER_UNSUPPORTED' &&
          /STEER_UNSUPPORTED/i.test(err.message),
      );
      assert.deepEqual(noSteerDriver.getTurnQueue(sess.driverSessionId), []);

      // Explicit mode: 'queue' (steer: false) queues cleanly in FIFO order!
      const r2 = await noSteerDriver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't2-fifo',
        prompt: 'queued follow-up',
        steer: false,
        mode: 'queue',
      });
      assert.equal(r2.status, 'queued');
      assert.equal(r2.queuedCount, 1);

      const ev2 = await secondDone;
      assert.equal(ev2.text, 'ECHO:queued follow-up');
      assert.deepEqual(completionOrder, ['t1-slow', 't2-fifo']);
    } finally {
      await noSteerDriver.stop();
    }
  });

  it('reapProcessTree forcefully reaps an unresponsive child process across OSes', async () => {
    const sleeper = spawn(process.execPath, ['-e', 'setInterval(() => {}, 10000);'], {
      stdio: 'ignore',
      windowsHide: true,
      detached: process.platform !== 'win32',
    });
    assert.ok(sleeper.pid && isProcessAlive(sleeper.pid));

    let cancelCalled = false;
    const res = await reapProcessTree({
      pid: sleeper.pid,
      graceMs: 120,
      sendCancel: () => {
        cancelCalled = true;
      },
    });
    assert.equal(cancelCalled, true);
    assert.equal(res.killed, true);

    // Confirm OS actually terminated the process
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(isProcessAlive(sleeper.pid), false);
  });
});

describe('2. Git Worktree isolation & fail-closed guarantees', () => {
  it('fails closed when isolationMode="worktree" is requested on a non-Git workspace (never downgrades)', () => {
    const nonGitWs = {
      id: 'plain',
      rootPath: nonGitDir,
      isGitRepo: false,
      allowedIsolations: ['worktree', 'folder'],
      maxAllowedMode: 'bridged',
      allowTurbo: false,
      allowArtifactRead: true,
      allowContextStage: false,
    };

    assert.throws(
      () =>
        prepareSessionWorktree({
          workspace: nonGitWs,
          isolationMode: 'worktree',
          sessionId: 'sess-fail-closed',
          worktreesBaseDir: join(rootTmp, 'wt-fail'),
        }),
      /isGitRepo=false|Fail-closed worktree error/i,
    );
  });

  it('creates, inspects, and cleanly removes an isolated Git worktree', () => {
    const gitWs = {
      id: 'repo-wt',
      rootPath: gitRepoDir,
      isGitRepo: true,
      defaultBranch: 'main',
      allowedIsolations: ['worktree', 'folder'],
      maxAllowedMode: 'sandbox_auto',
      allowTurbo: false,
      allowArtifactRead: true,
      allowContextStage: true,
    };

    const handle = prepareSessionWorktree({
      workspace: gitWs,
      isolationMode: 'worktree',
      sessionId: 'sess-wt-1',
      worktreesBaseDir: join(rootTmp, 'wt-good'),
    });

    assert.equal(handle.isManagedWorktree, true);
    assert.equal(handle.branch, 'ag-remote/sess-wt-1');
    assert.ok(existsSync(join(handle.workingDir, 'README.md')));

    writeFileSync(join(handle.workingDir, 'README.md'), '# Modified\n', 'utf8');
    const info = inspectWorktree(handle.workingDir);
    assert.equal(info.branch, 'ag-remote/sess-wt-1');
    assert.equal(info.isClean, false);
    assert.ok(info.dirtyFiles.includes('README.md'));

    const removed = cleanupWorktree(handle, { removeBranch: true });
    assert.equal(removed, true);
    assert.equal(existsSync(handle.workingDir), false);
  });
});

describe('3. HostDaemon 3-tier permission interception, hard-deny & hash-chained audit log', () => {
  it('enforces bridged, sandbox_auto, and turbo modes with Ed25519 approval checks, hard-deny, and verifiable audit chain', async () => {
    const dataDir = join(rootTmp, 'daemon-perms');
    const peerKp = generateEd25519KeyPair();
    const { identity } = initHostDataDir(dataDir, { displayName: 'perm-host' });

    const workspace = {
      id: 'ws-git',
      rootPath: gitRepoDir,
      isGitRepo: true,
      defaultBranch: 'main',
      allowedIsolations: ['worktree', 'folder'],
      maxAllowedMode: 'turbo',
      allowTurbo: true,
      allowArtifactRead: true,
      allowContextStage: true,
    };

    const basePolicy = createDefaultHostPolicy(
      identity.hostId,
      [workspace],
      [
        {
          peerHostId: peerKp.hostId,
          label: 'orchestrator',
          publicKeyPem: peerKp.publicKeyPem,
          maxAllowedMode: 'turbo',
          allowedWorkspaces: ['ws-git'],
        },
      ],
    );

    // Start with allowTurbo: false to verify turbo rejection first!
    const policy = {
      ...basePolicy,
      maxAllowedMode: 'turbo',
      allowTurbo: false,
      allowUnsandboxedTurbo: false,
      hardDenyPathGlobs: [...basePolicy.hardDenyPathGlobs, '**/top-secret/*.key'],
      hardDenyCommandRegexes: [...basePolicy.hardDenyCommandRegexes, '\\bdrop\\s+table\\b'],
    };

    const driver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath],
      reapGraceMs: 250,
    });

    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy,
      driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    try {
      // --- A. BRIDGED MODE: primary + subagent permission blocks until human-signed approval/resolve ---
      const bridgedLease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: identity.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['ws-git'],
        allowedIsolations: ['worktree', 'folder'],
        maxMode: 'bridged',
      });

      const approvalReqP = waitForEvent(daemon, (e) => e.type === 'approval.requested');
      const bridgedPrompt =
        'PERM:' +
        JSON.stringify({
          toolName: 'run_command',
          title: 'Run tests via subagent',
          sourceAgent: 'subagent',
          rawInput: { commandLine: 'npm test' },
        });

      const createdBridged = await daemon.handleRpc('session/create', {
        requestId: 'req-bridged-1',
        lease: bridgedLease,
        callerMode: 'bridged',
        prompt: bridgedPrompt,
        workspaceId: 'ws-git',
        isolationMode: 'worktree',
        origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
      });

      assert.equal(createdBridged.effectiveMode, 'bridged');
      const approvalEv = await approvalReqP;
      const approval = approvalEv.payload.approval;
      assert.equal(approval.sourceAgent, 'subagent');
      assert.equal(approval.reasonForEscalation, 'bridged_mode');

      const stateWhileBlocked = await daemon.handleRpc('session/get', {
        sessionId: createdBridged.session.sessionId,
      });
      assert.equal(stateWhileBlocked.lifecycle, 'needs_input');
      assert.equal(stateWhileBlocked.inputNeeded.length, 1);

      // Idempotency replay returns identical result; mutated payload throws conflict!
      const replayRes = await daemon.handleRpc('session/create', {
        requestId: 'req-bridged-1',
        lease: bridgedLease,
        callerMode: 'bridged',
        prompt: bridgedPrompt,
        workspaceId: 'ws-git',
        isolationMode: 'worktree',
        origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
      });
      assert.equal(replayRes.session.sessionId, createdBridged.session.sessionId);

      await assert.rejects(
        () =>
          daemon.handleRpc('session/create', {
            requestId: 'req-bridged-1',
            lease: bridgedLease,
            callerMode: 'bridged',
            prompt: 'MUTATED PROMPT',
            workspaceId: 'ws-git',
            isolationMode: 'worktree',
            origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
            delegationChain: [],
          }),
        /differs from original|Idempotency conflict/i,
      );

      // Reject forged non-human actor ('llm')
      await assert.rejects(() =>
        daemon.handleRpc('approval/resolve', {
          decision: {
            schemaVersion: 1,
            approvalId: approval.approvalId,
            hostId: identity.hostId,
            sessionId: createdBridged.session.sessionId,
            decision: 'approve',
            actor: 'llm',
            signerHostId: peerKp.hostId,
            signerPublicKeyPem: peerKp.publicKeyPem,
            decidedAt: new Date().toISOString(),
            signature: 'invalid-sig-000000000000',
          },
        }),
      );

      // Human-signed Ed25519 approval resumes the blocked ACP turn!
      const bridgedDoneP = waitForEvent(
        daemon,
        (e) => e.type === 'turn.completed' && e.sessionId === createdBridged.session.sessionId,
      );
      const signedApprove = signApprovalDecision(
        {
          schemaVersion: 1,
          approvalId: approval.approvalId,
          hostId: identity.hostId,
          sessionId: createdBridged.session.sessionId,
          decision: 'approve',
          actor: 'human_mcp_app',
          signerHostId: peerKp.hostId,
          signerPublicKeyPem: peerKp.publicKeyPem,
          decidedAt: new Date().toISOString(),
        },
        peerKp.privateKeyPem,
      );
      const resolved = await daemon.handleRpc('approval/resolve', { decision: signedApprove });
      assert.equal(resolved.resolved, true);
      assert.equal(resolved.status, 'approved');

      const bridgedDone = await bridgedDoneP;
      assert.equal(bridgedDone.payload.snapshot.text, 'PERM_ALLOWED:run_command');
      await daemon.handleRpc('session/dispose', {
        sessionId: createdBridged.session.sessionId,
        removeWorktree: true,
      });

      // --- B. SANDBOX_AUTO MODE: in-worktree auto-allows; git push & outside-worktree escalate ---
      const sandboxLease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: identity.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['ws-git'],
        allowedIsolations: ['worktree', 'folder'],
        maxMode: 'sandbox_auto',
      });

      const inJailDoneP = waitForEvent(daemon, (e) => e.type === 'turn.completed');
      const sbSess = await daemon.handleRpc('session/create', {
        requestId: 'req-sb-1',
        lease: sandboxLease,
        callerMode: 'sandbox_auto',
        prompt:
          'PERM:' +
          JSON.stringify({
            toolName: 'edit_file',
            title: 'Edit file in worktree',
            locations: [{ path: 'src/app.txt' }],
          }),
        workspaceId: 'ws-git',
        isolationMode: 'worktree',
        origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
      });
      assert.equal(sbSess.effectiveMode, 'sandbox_auto');
      const inJailDone = await inJailDoneP;
      assert.equal(inJailDone.payload.snapshot.text, 'PERM_ALLOWED:edit_file');

      // git push must escalate to ask_human in sandbox_auto!
      const pushEscP = waitForEvent(
        daemon,
        (e) => e.type === 'approval.requested' && e.sessionId === sbSess.session.sessionId,
      );
      const pushDoneP = waitForEvent(
        daemon,
        (e) =>
          e.type === 'turn.completed' &&
          e.sessionId === sbSess.session.sessionId &&
          e.payload.snapshot.text.startsWith('PERM_'),
      );
      await daemon.handleRpc('session/message', {
        requestId: 'req-sb-push',
        lease: sandboxLease,
        sessionId: sbSess.session.sessionId,
        message:
          'PERM:' +
          JSON.stringify({
            toolName: 'run_command',
            title: 'Git push',
            rawInput: { commandLine: 'git push origin main' },
          }),
        mode: 'queue',
      });
      const pushApproval = (await pushEscP).payload.approval;
      assert.equal(pushApproval.reasonForEscalation, 'sandbox_auto_escalation');

      // Human denies git push
      const signedDeny = signApprovalDecision(
        {
          schemaVersion: 1,
          approvalId: pushApproval.approvalId,
          hostId: identity.hostId,
          sessionId: sbSess.session.sessionId,
          decision: 'deny',
          reason: 'No remote push allowed',
          actor: 'human_cli',
          signerHostId: peerKp.hostId,
          signerPublicKeyPem: peerKp.publicKeyPem,
          decidedAt: new Date().toISOString(),
        },
        peerKp.privateKeyPem,
      );
      await daemon.handleRpc('approval/resolve', { decision: signedDeny });
      const pushDone = await pushDoneP;
      assert.match(pushDone.payload.snapshot.text, /^PERM_DENIED/);

      // Outside-worktree write also escalates in sandbox_auto!
      const outsideEscP = waitForEvent(
        daemon,
        (e) => e.type === 'approval.requested' && e.sessionId === sbSess.session.sessionId,
      );
      await daemon.handleRpc('session/message', {
        requestId: 'req-sb-outside',
        lease: sandboxLease,
        sessionId: sbSess.session.sessionId,
        message:
          'PERM:' +
          JSON.stringify({
            toolName: 'write_file',
            title: 'Write outside worktree',
            locations: [{ path: join(tmpdir(), 'outside-target.txt') }],
          }),
        mode: 'queue',
      });
      const outsideApproval = (await outsideEscP).payload.approval;
      assert.equal(outsideApproval.reasonForEscalation, 'sandbox_auto_escalation');
      await daemon.handleRpc('session/dispose', {
        sessionId: sbSess.session.sessionId,
        removeWorktree: true,
      });

      // --- C. TURBO MODE: rejected without allowTurbo=true; when enabled, hardDeny* STILL blocks & audit chain verifies ---
      const turboLease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: identity.hostId,
        humanAuthorized: true,
        allowedWorkspaces: ['ws-git'],
        allowedIsolations: ['worktree', 'folder'],
        maxMode: 'turbo',
      });

      // Currently policy.allowTurbo === false -> MUST throw!
      await assert.rejects(
        () =>
          daemon.handleRpc('session/create', {
            requestId: 'req-turbo-fail',
            lease: turboLease,
            callerMode: 'turbo',
            requestedMode: 'turbo',
            prompt: 'hi',
            workspaceId: 'ws-git',
            isolationMode: 'worktree',
            origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
            delegationChain: [],
          }),
        /allowTurbo/i,
      );

      // Enable allowTurbo: true (still allowUnsandboxedTurbo: false -> --sandbox MUST stay ON!)
      daemon.policyEngine.reloadPolicy({ ...policy, allowTurbo: true, allowUnsandboxedTurbo: false });

      const turboCmdDoneP = waitForEvent(daemon, (e) => e.type === 'turn.completed');
      const turboSess = await daemon.handleRpc('session/create', {
        requestId: 'req-turbo-ok',
        lease: turboLease,
        callerMode: 'turbo',
        requestedMode: 'turbo',
        prompt:
          'PERM:' +
          JSON.stringify({
            toolName: 'run_command',
            title: 'Push in turbo',
            rawInput: { commandLine: 'git push origin feature/t' },
          }),
        workspaceId: 'ws-git',
        isolationMode: 'worktree',
        origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
      });
      assert.equal(turboSess.effectiveMode, 'turbo');
      const turboCmdDone = await turboCmdDoneP;
      assert.equal(turboCmdDone.payload.snapshot.text, 'PERM_ALLOWED:run_command');

      // Verify ACP process still has --sandbox and NEVER --dangerously-skip-permissions!
      const turboArgv = driver.getSessionSpawnArgs(turboSess.session.driverSessionId);
      assert.ok(turboArgv?.includes('--sandbox'));
      assert.ok(!turboArgv?.includes('--dangerously-skip-permissions'));

      // hardDenyPathGlobs MUST STILL BLOCK even in turbo!
      const hardDenyPathDoneP = waitForEvent(
        daemon,
        (e) =>
          e.type === 'turn.completed' &&
          e.sessionId === turboSess.session.sessionId &&
          e.payload.snapshot.text.startsWith('PERM_DENIED'),
      );
      await daemon.handleRpc('session/message', {
        requestId: 'req-turbo-deny-path',
        lease: turboLease,
        sessionId: turboSess.session.sessionId,
        message:
          'PERM:' +
          JSON.stringify({
            toolName: 'write_file',
            title: 'Tamper global config',
            locations: [{ path: 'C:/Users/alice/.gemini/config/config.json' }],
          }),
        mode: 'queue',
      });
      const hardDenyPathDone = await hardDenyPathDoneP;
      assert.match(hardDenyPathDone.payload.snapshot.text, /^PERM_DENIED/);

      // hardDenyCommandRegexes MUST STILL BLOCK even in turbo!
      const hardDenyCmdDoneP = waitForEvent(
        daemon,
        (e) =>
          e.type === 'turn.completed' &&
          e.sessionId === turboSess.session.sessionId &&
          e.turnId !== hardDenyPathDone.turnId,
      );
      await daemon.handleRpc('session/message', {
        requestId: 'req-turbo-deny-cmd',
        lease: turboLease,
        sessionId: turboSess.session.sessionId,
        message:
          'PERM:' +
          JSON.stringify({
            toolName: 'run_command',
            title: 'Drop table',
            rawInput: { commandLine: 'psql -c "DROP TABLE users"' },
          }),
        mode: 'queue',
      });
      const hardDenyCmdDone = await hardDenyCmdDoneP;
      assert.match(hardDenyCmdDone.payload.snapshot.text, /^PERM_DENIED/);

      // Now explicitly opt into allowUnsandboxedTurbo: true and verify ONLY then is --sandbox omitted (still NEVER --dangerously-skip-permissions!)
      daemon.policyEngine.reloadPolicy({ ...policy, allowTurbo: true, allowUnsandboxedTurbo: true });
      const unsandboxedSess = await daemon.handleRpc('session/create', {
        requestId: 'req-turbo-unsandboxed',
        lease: turboLease,
        callerMode: 'turbo',
        requestedMode: 'turbo',
        prompt: 'ARGV',
        workspaceId: 'ws-git',
        isolationMode: 'worktree',
        origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
      });
      const unsandboxedArgv = driver.getSessionSpawnArgs(unsandboxedSess.session.driverSessionId);
      assert.ok(!unsandboxedArgv?.includes('--sandbox'));
      assert.ok(!unsandboxedArgv?.includes('--dangerously-skip-permissions'));

      await daemon.handleRpc('session/dispose', {
        sessionId: turboSess.session.sessionId,
        removeWorktree: true,
      });
      await daemon.handleRpc('session/dispose', {
        sessionId: unsandboxedSess.session.sessionId,
        removeWorktree: true,
      });

      // Verify SHA-256 hash-chained audit JSONL integrity!
      const auditTail = await daemon.handleRpc('audit/tail', { limit: 100 });
      assert.ok(auditTail.entries.length >= 10);
      assert.ok(
        auditTail.entries.some(
          (e) => e.event === 'permission.evaluated' && e.effectiveMode === 'turbo' && e.decision === 'deny',
        ),
      );
      assert.ok(
        auditTail.entries.some(
          (e) => e.event === 'permission.evaluated' && e.effectiveMode === 'turbo' && e.decision === 'allow',
        ),
      );

      const chainCheck = daemon.auditLog.verifyChain();
      assert.equal(chainCheck.valid, true);
      assert.ok(chainCheck.checkedEntries >= 10);

      // Verify tamper detection on a modified copy of the audit file
      const auditFiles = readdirSync(daemon.auditLog.auditDir).filter((f) => f.endsWith('.jsonl'));
      assert.ok(auditFiles.length >= 1);
      const tamperedCopy = join(rootTmp, 'tampered-audit.jsonl');
      copyFileSync(join(daemon.auditLog.auditDir, auditFiles[0]), tamperedCopy);
      const tamperedText = readFileSync(tamperedCopy, 'utf8').replace('"deny"', '"allow"');
      writeFileSync(tamperedCopy, tamperedText, 'utf8');
      const tamperResult = verifyAuditChain(tamperedCopy);
      assert.equal(tamperResult.valid, false);
      assert.match(tamperResult.firstError?.reason ?? '', /tamper/i);
    } finally {
      await daemon.stop();
    }
  });
});

describe('4. Path-jailed artifacts (exportPatch, fetchArtifact, stageContext)', () => {
  it('exports bounded git diff --binary patches, serves byte-ranged files, and stages bounded context under .ag-remote-staged/', async () => {
    const dataDir = join(rootTmp, 'daemon-artifacts');
    const peerKp = generateEd25519KeyPair();
    const { identity } = initHostDataDir(dataDir, { displayName: 'artifact-host' });

    const workspace = {
      id: 'ws-art',
      rootPath: gitRepoDir,
      isGitRepo: true,
      defaultBranch: 'main',
      allowedIsolations: ['worktree'],
      maxAllowedMode: 'sandbox_auto',
      allowTurbo: false,
      allowArtifactRead: true,
      allowContextStage: true,
    };

    const policy = {
      ...createDefaultHostPolicy(
        identity.hostId,
        [workspace],
        [
          {
            peerHostId: peerKp.hostId,
            label: 'orch',
            publicKeyPem: peerKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-art'],
          },
        ],
      ),
      maxAllowedMode: 'sandbox_auto',
      maxStageBytes: 4096,
    };

    const driver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath],
      reapGraceMs: 250,
    });
    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy,
      driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    try {
      const lease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: identity.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['ws-art'],
        allowedIsolations: ['worktree'],
        maxMode: 'sandbox_auto',
      });

      const doneP = waitForEvent(daemon, (e) => e.type === 'turn.completed');
      const created = await daemon.handleRpc('session/create', {
        requestId: 'req-art-1',
        lease,
        callerMode: 'sandbox_auto',
        prompt:
          'PERM:' +
          JSON.stringify({
            toolName: 'write_file',
            title: 'Write generated file',
            locations: [{ path: 'src/generated.txt' }],
            writeFile: { name: 'src/generated.txt', content: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n' },
          }),
        workspaceId: 'ws-art',
        isolationMode: 'worktree',
        origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
      });
      await doneP;

      const sessionId = created.session.sessionId;
      const worktreeDir = created.session.workspacePath;
      // Also modify a tracked file in the worktree
      writeFileSync(join(worktreeDir, 'README.md'), '# Sample Repo\nline 2\nline 3 added\n', 'utf8');

      // 1. stageContext writes strictly into <worktree>/.ag-remote-staged/
      const staged = await daemon.handleRpc('artifact/stage', {
        sessionId,
        files: [
          { relativePath: 'brief/spec.txt', content: 'Context data for remote session' },
        ],
      });
      assert.deepEqual(staged.stagedPaths, ['.ag-remote-staged/brief/spec.txt']);
      assert.ok(existsSync(join(worktreeDir, '.ag-remote-staged', 'brief', 'spec.txt')));

      // Reject traversal out of .ag-remote-staged/ and reject oversized staging
      await assert.rejects(
        () =>
          daemon.handleRpc('artifact/stage', {
            sessionId,
            files: [{ relativePath: '../escape.txt', content: 'evil' }],
          }),
        /traversal/i,
      );
      await assert.rejects(
        () =>
          daemon.handleRpc('artifact/stage', {
            sessionId,
            files: [{ relativePath: 'huge.txt', content: 'x'.repeat(5000) }],
          }),
        /exceeds limit/i,
      );

      // 2. exportPatch includes tracked + untracked changes and excludes .ag-remote-staged/
      const patchRes = await daemon.handleRpc('artifact/exportPatch', { sessionId });
      assert.equal(patchRes.truncated, false);
      assert.ok(patchRes.changedFiles.includes('README.md'));
      assert.ok(patchRes.changedFiles.includes('src/generated.txt'));
      assert.ok(!patchRes.changedFiles.some((f) => f.includes('.ag-remote-staged')));
      assert.match(patchRes.patch, /line 3 added/);
      assert.match(patchRes.patch, /ABCDEFGHIJKLMNOPQRSTUVWXYZ/);

      // Truncated patch test with small maxBytes (1024)
      writeFileSync(join(worktreeDir, 'big-change.txt'), 'A'.repeat(4000) + '\n', 'utf8');
      const truncPatch = await daemon.handleRpc('artifact/exportPatch', {
        sessionId,
        maxBytes: 1024,
      });
      assert.equal(truncPatch.truncated, true);
      assert.ok(truncPatch.bytes <= 1024);

      // 3. fetchArtifact byte-ranged reads + path-jail enforcement
      const chunk1 = await daemon.handleRpc('artifact/fetch', {
        sessionId,
        relativePath: 'src/generated.txt',
        offset: 0,
        length: 10,
      });
      assert.equal(chunk1.content, 'ABCDEFGHIJ');
      assert.equal(chunk1.encoding, 'utf8');
      assert.equal(chunk1.bytesRead, 10);
      assert.equal(chunk1.eof, false);

      const chunk2 = await daemon.handleRpc('artifact/fetch', {
        sessionId,
        relativePath: 'src/generated.txt',
        offset: 10,
        length: 100,
      });
      assert.equal(chunk2.content, 'KLMNOPQRSTUVWXYZ0123456789\n');
      assert.equal(chunk2.eof, true);

      // Reject path traversal & absolute paths
      await assert.rejects(
        () =>
          daemon.handleRpc('artifact/fetch', {
            sessionId,
            relativePath: '../../etc/passwd',
          }),
        /traversal/i,
      );

      await daemon.handleRpc('session/dispose', { sessionId, removeWorktree: true });
    } finally {
      await daemon.stop();
    }
  });
});

describe('5. Persistent HostDaemon + local attach IPC reconnect & eventSeq replay', () => {
  it('survives local attach IPC disconnect mid-turn and replays all missed events on reconnect', async () => {
    const dataDir = join(rootTmp, 'daemon-attach');
    const peerKp = generateEd25519KeyPair();
    const { identity } = initHostDataDir(dataDir, { displayName: 'attach-host' });

    const workspace = {
      id: 'ws-plain',
      rootPath: nonGitDir,
      isGitRepo: false,
      allowedIsolations: ['folder'],
      maxAllowedMode: 'sandbox_auto',
      allowTurbo: false,
      allowArtifactRead: true,
      allowContextStage: false,
    };
    const policy = {
      ...createDefaultHostPolicy(
        identity.hostId,
        [workspace],
        [
          {
            peerHostId: peerKp.hostId,
            label: 'hub',
            publicKeyPem: peerKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-plain'],
          },
        ],
      ),
      maxAllowedMode: 'sandbox_auto',
    };

    const driver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath],
      reapGraceMs: 250,
    });
    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy,
      driver,
      ipcUserSeed: `test-attach-${process.pid}-${Date.now()}`,
      enableLocalAttachIpc: true,
    });
    const a2a = new A2aServer({ daemon, taskDbPath: ':memory:', restEnabled: false, grpcEnabled: false });
    daemon.attachA2aServer(a2a);
    await daemon.start();

    try {
      const lease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: identity.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['ws-plain'],
        allowedIsolations: ['folder'],
        maxMode: 'sandbox_auto',
      });

      // Helper to talk NDJSON over HostDaemon's authenticated local attach IPC socket
      async function openAttachClient() {
        const desc = readHostEndpointDescriptor(dataDir);
        assert.ok(desc, 'Expected HostDaemon endpoint descriptor to exist');
        const socket = createConnection(desc.pipeOrSocket);
        await new Promise((resolve, reject) => {
          socket.once('connect', resolve);
          socket.once('error', reject);
        });
        const framer = new NdjsonFramer();
        const pending = new Map();
        const pushedEvents = [];
        const pushListeners = new Set();

        socket.on('data', (chunk) => {
          for (const frame of framer.push(chunk)) {
            if (frame.method === 'events/push') {
              pushedEvents.push(frame.params);
              for (const fn of pushListeners) fn(frame.params);
            } else if (frame.id !== undefined && pending.has(frame.id)) {
              const p = pending.get(frame.id);
              pending.delete(frame.id);
              if (frame.error) p.reject(new Error(frame.error.message));
              else p.resolve(frame.result);
            }
          }
        });

        let nextId = 1;
        const rpc = (method, params = {}, headers = undefined) =>
          new Promise((resolve, reject) => {
            const id = `c-${nextId++}`;
            pending.set(id, { resolve, reject });
            socket.write(
              encodeNdjsonLine({
                jsonrpc: '2.0',
                id,
                method,
                params,
                ...(headers ? { headers } : {}),
              }),
            );
          });

        const hello = await rpc('attach/hello', { bootToken: desc.bootToken });
        assert.equal(hello.ok, true);

        return {
          pushedEvents,
          onPush(fn) {
            pushListeners.add(fn);
            return () => pushListeners.delete(fn);
          },
          rpc,
          async disconnect() {
            if (socket.destroyed) return;
            await new Promise((resolve) => {
              socket.once('close', resolve);
              socket.end();
            });
          },
        };
      }

      // Attach Client #1: verify JWS-signed AgentCard, subscribe, start slow in-flight turn
      const client1 = await openAttachClient();
      const agentCard = await client1.rpc('GetExtendedAgentCard', { tenant: '' });
      const cardVerify = await verifyFleetAgentCard(agentCard, identity.publicKeyPem, identity.hostId);
      assert.equal(cardVerify.valid, true, cardVerify.reason);
      assert.equal(cardVerify.kid, identity.hostId);

      await client1.rpc('events/subscribe', { afterEventSeq: 0 });
      const createdRes = await client1.rpc(
        'SendMessage',
        {
          message: {
            messageId: 'req-survive-1',
            role: 'ROLE_USER',
            parts: [{ text: 'SLOW:350' }],
            extensions: [AG_A2A_EXT.WORKSPACE_ISOLATION],
          },
          metadata: {
            [AG_A2A_EXT.WORKSPACE_ISOLATION]: {
              action: 'create_session',
              requestId: 'req-survive-1',
              lease,
              callerMode: 'sandbox_auto',
              prompt: 'SLOW:350',
              workspaceId: 'ws-plain',
              isolationMode: 'folder',
              origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
              delegationChain: [],
            },
          },
        },
        { 'A2A-Extensions': AG_A2A_EXT.WORKSPACE_ISOLATION },
      );
      const created = createdRes.task?.metadata?.[AG_A2A_EXT.WORKSPACE_ISOLATION];
      const sessionId = created?.session?.sessionId;
      assert.ok(sessionId, 'Expected sessionId from A2A SendMessage(create_session)');

      // Wait until at least session.created / turn.started arrived on client1
      await new Promise((resolve) => {
        if (client1.pushedEvents.some((e) => e.type === 'turn.started')) {
          resolve();
          return;
        }
        const unsub = client1.onPush((ev) => {
          if (ev.type === 'turn.started') {
            unsub();
            resolve();
          }
        });
      });

      const lastSeqBeforeDrop = client1.pushedEvents.reduce(
        (max, e) => Math.max(max, e.eventSeq),
        0,
      );
      assert.ok(lastSeqBeforeDrop > 0);

      // SIMULATE LOCAL ATTACH IPC DROP while the remote turn is STILL running!
      await client1.disconnect();

      // Wait for the in-flight turn to finish inside the still-running HostDaemon
      await new Promise((r) => setTimeout(r, 500));

      // Attach Client #2: reconnect and replay missed eventSeq!
      const client2 = await openAttachClient();
      const subRes = await client2.rpc('events/subscribe', { afterEventSeq: lastSeqBeforeDrop });
      assert.equal(subRes.subscribed, true);
      assert.ok(subRes.currentSeq > lastSeqBeforeDrop);

      await new Promise((resolve) => {
        if (client2.pushedEvents.some((e) => e.type === 'turn.completed')) {
          resolve();
          return;
        }
        const unsub = client2.onPush((ev) => {
          if (ev.type === 'turn.completed') {
            unsub();
            resolve();
          }
        });
      });

      assert.ok(client2.pushedEvents.every((e) => e.eventSeq > lastSeqBeforeDrop));
      assert.ok(client2.pushedEvents.some((e) => e.type === 'turn.completed' && e.sessionId === sessionId));

      const finalTask = await client2.rpc(
        'GetTask',
        { id: sessionId },
        { 'A2A-Extensions': AG_A2A_EXT.SESSION_CONTROL },
      );
      const finalState = finalTask.metadata?.[AG_A2A_EXT.SESSION_CONTROL];
      assert.equal(finalState.lifecycle, 'completed');
      assert.match(finalState.latestSnapshot?.text ?? '', /done:SLOW:350/);

      await client2.rpc(
        'ag.session/dispose',
        { sessionId },
        { 'A2A-Extensions': AG_A2A_EXT.SESSION_CONTROL },
      );
      await client2.disconnect();
    } finally {
      daemon.attachA2aServer(null);
      await a2a.close();
      await daemon.stop();
    }
  });
});

describe('6. Loopback TLS 1.3 https-mtls server (POST /a2a + GET /events SSE Last-Event-ID replay)', () => {
  it('enforces mTLS + optional lease header, rejects removed POST /rpc with 404, dispatches POST /a2a, and replays SSE events via Last-Event-ID', async () => {
    const pki = generateTestMtlsPki();
    const dataDir = join(rootTmp, 'daemon-https');
    const peerKp = generateEd25519KeyPair();
    const { identity } = initHostDataDir(dataDir, { displayName: 'mtls-host' });

    const workspace = {
      id: 'ws-mtls',
      rootPath: nonGitDir,
      isGitRepo: false,
      allowedIsolations: ['folder'],
      maxAllowedMode: 'sandbox_auto',
      allowTurbo: false,
      allowArtifactRead: true,
      allowContextStage: false,
    };
    const policy = {
      ...createDefaultHostPolicy(
        identity.hostId,
        [workspace],
        [
          {
            peerHostId: peerKp.hostId,
            label: 'mtls-hub',
            publicKeyPem: peerKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-mtls'],
          },
        ],
      ),
      maxAllowedMode: 'sandbox_auto',
    };

    const driver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath],
      reapGraceMs: 250,
    });
    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy,
      driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const httpsServer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: pki.server.certPem,
      key: pki.server.keyPem,
      ca: pki.ca.certPem,
      allowedClientCertFingerprints: [pki.client.fingerprint256],
      keepaliveIntervalMs: 200,
    });
    const addr = await httpsServer.start();

    try {
      const lease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: identity.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['ws-mtls'],
        allowedIsolations: ['folder'],
        maxMode: 'sandbox_auto',
      });
      const encodedLease = Buffer.from(JSON.stringify(lease), 'utf8').toString('base64url');

      function mtlsRpc(bodyObj, opts = {}) {
        return new Promise((resolve, reject) => {
          const reqPath = opts.path ?? '/a2a';
          const payload = JSON.stringify(bodyObj);
          const popHeaders = opts.omitPop
            ? {}
            : signHttpPopHeaders({
                method: 'POST',
                pathAndQuery: reqPath,
                targetHostId: identity.hostId,
                peerHostId: peerKp.hostId,
                privateKeyPem: peerKp.privateKeyPem,
                body: payload,
              });
          const req = httpsRequest(
            {
              host: '127.0.0.1',
              port: addr.port,
              path: reqPath,
              method: 'POST',
              ca: pki.ca.certPem,
              cert: opts.cert ?? pki.client.certPem,
              key: opts.key ?? pki.client.keyPem,
              minVersion: 'TLSv1.3',
              headers: {
                'Content-Type': 'application/json',
                'Content-Length': Buffer.byteLength(payload),
                'A2A-Version': '1.0',
                ...popHeaders,
                ...(opts.extraHeaders ?? {}),
                ...(opts.leaseHeader !== undefined ? { 'X-AG-Lease': opts.leaseHeader } : {}),
              },
            },
            (res) => {
              let raw = '';
              res.on('data', (c) => (raw += c.toString('utf8')));
              res.on('end', () => {
                resolve({ statusCode: res.statusCode, body: JSON.parse(raw) });
              });
            },
          );
          req.on('error', reject);
          req.write(payload);
          req.end();
        });
      }

      // 1. Untrusted client cert MUST fail TLS mTLS handshake
      await assert.rejects(() =>
        mtlsRpc(
          { jsonrpc: '2.0', id: 1, method: 'GetExtendedAgentCard', params: {} },
          { cert: pki.untrustedClient.certPem, key: pki.untrustedClient.keyPem },
        ),
      );

      // 1.5 Missing Ed25519 PoP headers on mTLS MUST return HTTP 401 under hardened default requirePopOnMtls=true
      const missingPopResp = await mtlsRpc(
        { jsonrpc: '2.0', id: 1.5, method: 'GetExtendedAgentCard', params: {} },
        { omitPop: true, extraHeaders: { 'X-AG-Peer-Id': peerKp.hostId } },
      );
      assert.equal(missingPopResp.statusCode, 401);

      // 1.6 Removed legacy POST /rpc returns HTTP 404 for authenticated requests
      const legacyRpcResp = await mtlsRpc(
        { jsonrpc: '2.0', id: 1.6, method: 'host/card', params: {} },
        { path: '/rpc', leaseHeader: encodedLease },
      );
      assert.equal(legacyRpcResp.statusCode, 404);

      // 2. Invalid X-AG-Lease header MUST return HTTP 403
      const badLeaseResp = await mtlsRpc(
        { jsonrpc: '2.0', id: 2, method: 'GetExtendedAgentCard', params: {} },
        { leaseHeader: Buffer.from('{"invalid":true}').toString('base64url') },
      );
      assert.equal(badLeaseResp.statusCode, 403);

      // 3. Valid mTLS + valid X-AG-Lease POST /a2a succeeds and returns a JWS-signed AgentCard
      const cardResp = await mtlsRpc(
        { jsonrpc: '2.0', id: 3, method: 'GetExtendedAgentCard', params: {} },
        { leaseHeader: encodedLease },
      );
      assert.equal(cardResp.statusCode, 200);
      assert.equal(
        (await verifyFleetAgentCard(cardResp.body.result, identity.publicKeyPem, identity.hostId)).valid,
        true,
      );

      // Capture baseline seq before creating a session
      const baselineSeq = daemon.currentEventSeq;
      const doneP = waitForEvent(daemon, (e) => e.type === 'turn.completed');
      const createResp = await mtlsRpc(
        {
          jsonrpc: '2.0',
          id: 4,
          method: 'SendMessage',
          params: {
            message: {
              messageId: 'req-mtls-1',
              role: 'ROLE_USER',
              parts: [{ text: 'hello over mtls' }],
              extensions: [AG_A2A_EXT.WORKSPACE_ISOLATION],
            },
            metadata: {
              [AG_A2A_EXT.WORKSPACE_ISOLATION]: {
                action: 'create_session',
                requestId: 'req-mtls-1',
                lease,
                callerMode: 'sandbox_auto',
                prompt: 'hello over mtls',
                workspaceId: 'ws-mtls',
                isolationMode: 'folder',
                origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
                delegationChain: [],
              },
            },
          },
        },
        {
          leaseHeader: encodedLease,
          extraHeaders: { 'A2A-Extensions': AG_A2A_EXT.WORKSPACE_ISOLATION },
        },
      );
      assert.equal(createResp.statusCode, 200);
      assert.ok(createResp.body.result?.task?.metadata?.[AG_A2A_EXT.WORKSPACE_ISOLATION]?.session?.sessionId);
      await doneP;

      // 4. Legacy GET /events is removed (returns 404); parseLastEventId remains intact for swarm boards
      assert.equal(parseLastEventId(`${identity.hostId}:${baselineSeq}`), baselineSeq);
      const legacyEventsStatus = await new Promise((resolve, reject) => {
        const req = httpsRequest(
          {
            host: '127.0.0.1',
            port: addr.port,
            path: '/events',
            method: 'GET',
            ca: pki.ca.certPem,
            cert: pki.client.certPem,
            key: pki.client.keyPem,
            minVersion: 'TLSv1.3',
            headers: {
              'X-AG-Lease': encodedLease,
              ...signHttpPopHeaders({
                method: 'GET',
                pathAndQuery: '/events',
                targetHostId: identity.hostId,
                peerHostId: peerKp.hostId,
                privateKeyPem: peerKp.privateKeyPem,
              }),
            },
          },
          (res) => {
            res.resume();
            resolve(res.statusCode);
          },
        );
        req.on('error', reject);
        req.end();
      });
      assert.equal(legacyEventsStatus, 404);

      // 4b. POST /a2a ag.events/subscribe replays all events after baselineSeq + sends : keepalive
      const sseBody = JSON.stringify({
        jsonrpc: '2.0',
        id: 'ev-sub-1',
        method: 'ag.events/subscribe',
        params: { afterEventSeq: baselineSeq },
      });
      const sseResult = await new Promise((resolve, reject) => {
        const events = [];
        let sawKeepalive = false;
        let buf = '';

        const req = httpsRequest(
          {
            host: '127.0.0.1',
            port: addr.port,
            path: '/a2a',
            method: 'POST',
            ca: pki.ca.certPem,
            cert: pki.client.certPem,
            key: pki.client.keyPem,
            minVersion: 'TLSv1.3',
            headers: {
              'Content-Type': 'application/json',
              Accept: 'text/event-stream',
              'A2A-Version': '1.0',
              'A2A-Extensions': AG_A2A_EXT.SWARM,
              'X-AG-Lease': encodedLease,
              ...signHttpPopHeaders({
                method: 'POST',
                pathAndQuery: '/a2a',
                targetHostId: identity.hostId,
                peerHostId: peerKp.hostId,
                privateKeyPem: peerKp.privateKeyPem,
                body: sseBody,
              }),
            },
          },
          (res) => {
            assert.equal(res.statusCode, 200);
            assert.match(String(res.headers['content-type']), /text\/event-stream/i);
            res.on('data', (chunk) => {
              buf += chunk.toString('utf8');
              const blocks = buf.split('\n\n');
              buf = blocks.pop() ?? '';
              for (const block of blocks) {
                if (block.trim() === ': keepalive') {
                  sawKeepalive = true;
                  continue;
                }
                const dataLine = block.split('\n').find((l) => l.startsWith('data: '));
                if (dataLine) {
                  const frame = JSON.parse(dataLine.slice('data: '.length));
                  const env = frame?.result?.envelope ?? frame?.envelope;
                  if (env) events.push(env);
                }
              }
              if (sawKeepalive && events.some((e) => e.type === 'turn.completed')) {
                req.destroy();
                resolve({ events, sawKeepalive });
              }
            });
          },
        );
        req.on('error', (err) => {
          if (sawKeepalive && events.some((e) => e.type === 'turn.completed')) return;
          reject(err);
        });
        req.end(sseBody);
      });

      assert.equal(sseResult.sawKeepalive, true);
      assert.ok(sseResult.events.length >= 2);
      assert.ok(sseResult.events.every((e) => e.eventSeq > baselineSeq));
      assert.ok(sseResult.events.some((e) => e.type === 'turn.completed'));

      // 5. Verify pairing token helper round-trip
      const pt = createPairingToken({
        displayName: identity.displayName,
        publicKeyPem: identity.publicKeyPem,
        privateKeyPem: identity.privateKeyPem,
        endpoints: [{ kind: 'https-mtls', endpoint: httpsServer.url, certFingerprintSha256: pki.server.fingerprint256 }],
        ttlSec: 300,
      });
      const decodedPt = decodePairingToken(encodePairingToken(pt));
      assert.equal(verifyPairingToken(decodedPt).valid, true);
    } finally {
      await httpsServer.stop();
      await daemon.stop();
    }
  });
});

describe('7. Rate limiting & CLI init / pair-token hardening', () => {
  it('enforces per-session sliding-window message rate limits and initializes hardened starter host-policy.json', async () => {
    const cliDataDir = join(rootTmp, 'daemon-cli-init');
    const code = await runHostDaemonCli(
      [
        'init',
        '--data-dir',
        cliDataDir,
        '--name',
        'starter-host',
        '--workspace',
        `repo=${gitRepoDir}`,
        '--json',
      ],
      { env: {}, isTTY: false },
    );
    assert.equal(code, 0);

    const starterPolicy = loadHostPolicy(join(cliDataDir, 'host-policy.json'));
    assert.equal(starterPolicy.maxAllowedMode, 'bridged');
    assert.equal(starterPolicy.allowTurbo, false);
    assert.equal(starterPolicy.workspaces.length, 1);
    assert.equal(starterPolicy.workspaces[0].isGitRepo, true);

    // Rate limiter test (limit = 2 messages / 60m)
    const peerKp = generateEd25519KeyPair();
    const { identity } = initHostDataDir(cliDataDir);
    const tightPolicy = {
      ...starterPolicy,
      maxAllowedMode: 'sandbox_auto',
      rateLimitMessagesPerHour: 2,
      workspaces: [{ ...starterPolicy.workspaces[0], maxAllowedMode: 'sandbox_auto' }],
      trustedPeers: [
        {
          peerHostId: peerKp.hostId,
          label: 'rate-peer',
          publicKeyPem: peerKp.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['repo'],
        },
      ],
    };

    const driver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath],
      reapGraceMs: 250,
    });
    const daemon = new HostDaemon({
      dataDir: cliDataDir,
      identity,
      policy: tightPolicy,
      driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    try {
      const lease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: identity.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['repo'],
        allowedIsolations: ['folder'],
        maxMode: 'sandbox_auto',
        maxMessagesPerHour: 2,
      });

      const created = await daemon.handleRpc('session/create', {
        requestId: 'rl-create',
        lease,
        callerMode: 'sandbox_auto',
        prompt: 'init',
        workspaceId: 'repo',
        isolationMode: 'folder',
        origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
      });
      const sid = created.session.sessionId;

      await daemon.handleRpc('session/message', {
        requestId: 'rl-m1',
        lease,
        sessionId: sid,
        message: 'msg 1',
        mode: 'queue',
      });
      await daemon.handleRpc('session/message', {
        requestId: 'rl-m2',
        lease,
        sessionId: sid,
        message: 'msg 2',
        mode: 'queue',
      });
      await assert.rejects(
        () =>
          daemon.handleRpc('session/message', {
            requestId: 'rl-m3',
            lease,
            sessionId: sid,
            message: 'msg 3 should be rate limited',
            mode: 'queue',
          }),
        /Rate limit exceeded/i,
      );

      await daemon.handleRpc('session/dispose', { sessionId: sid });
    } finally {
      await daemon.stop();
    }
  });
});

describe('8. Full Unrestricted Turbo, arbitrary cwd, 0 unlimited caps, auditEnabled=false, init --unrestricted-turbo & trust-peer', () => {
  it('initializes unrestricted-turbo policy, idempotently manages trustedPeers via trust-peer CLI, and loads daemon-config.json', async () => {
    const turboDir = join(rootTmp, 'cli-unrestricted-turbo');
    const code = await runHostDaemonCli(
      [
        'init',
        '--unrestricted-turbo',
        '--data-dir',
        turboDir,
        '--name',
        'turbo-box',
        '--json',
      ],
      { env: {}, isTTY: true },
    );
    assert.equal(code, 0);

    const policy = loadHostPolicy(join(turboDir, 'host-policy.json'));
    assert.equal(policy.maxAllowedMode, 'turbo');
    assert.equal(policy.allowTurbo, true);
    assert.equal(policy.allowUnsandboxedTurbo, true);
    assert.equal(policy.unrestrictedTurbo, true);
    assert.equal(policy.allowArbitraryCwd, true);
    assert.equal(policy.defaultMode, 'turbo');
    assert.equal(policy.auditEnabled, true);
    assert.equal(policy.maxConcurrentSessions, 0);
    assert.equal(policy.maxDepth, 0);
    assert.equal(policy.rateLimitMessagesPerHour, 0);
    assert.equal(policy.maxSnapshotBytes, 0);
    assert.equal(policy.maxPatchBytes, 0);
    assert.equal(policy.maxStageBytes, 0);
    assert.deepEqual(policy.hardDenyPathGlobs, []);
    assert.deepEqual(policy.hardDenyCommandRegexes, []);

    // trust-peer CLI adds a peer cleanly and updates idempotently without duplicating
    const peerKp = generateEd25519KeyPair();
    const pubFile = join(rootTmp, 'peer-key.pub');
    writeFileSync(pubFile, peerKp.publicKeyPem, 'utf8');

    const trustCode1 = await runHostDaemonCli(
      [
        'trust-peer',
        '--data-dir',
        turboDir,
        '--peer-id',
        peerKp.hostId,
        '--label',
        'workstation-alpha',
        '--pubkey-file',
        pubFile,
        '--mode',
        'turbo',
        '--workspaces',
        '*',
        '--json',
      ],
      { env: {}, isTTY: true },
    );
    assert.equal(trustCode1, 0);

    let updatedPolicy = loadHostPolicy(join(turboDir, 'host-policy.json'));
    assert.equal(updatedPolicy.trustedPeers.length, 1);
    assert.equal(updatedPolicy.trustedPeers[0].peerHostId, peerKp.hostId);
    assert.equal(updatedPolicy.trustedPeers[0].label, 'workstation-alpha');
    assert.equal(updatedPolicy.trustedPeers[0].maxAllowedMode, 'turbo');
    assert.deepEqual(updatedPolicy.trustedPeers[0].allowedWorkspaces, ['*']);

    // Idempotent second call updates label/mode in place (no duplicate entry)
    const trustCode2 = await runHostDaemonCli(
      [
        'trust-peer',
        '--data-dir',
        turboDir,
        '--peer-id',
        peerKp.hostId,
        '--label',
        'workstation-renamed',
        '--pubkey-file',
        pubFile,
        '--mode',
        'sandbox_auto',
        '--workspaces',
        '*,repo-a',
        '--json',
      ],
      { env: {}, isTTY: true },
    );
    assert.equal(trustCode2, 0);

    updatedPolicy = loadHostPolicy(join(turboDir, 'host-policy.json'));
    assert.equal(updatedPolicy.trustedPeers.length, 1);
    assert.equal(updatedPolicy.trustedPeers[0].label, 'workstation-renamed');
    assert.equal(updatedPolicy.trustedPeers[0].maxAllowedMode, 'sandbox_auto');
    assert.deepEqual(updatedPolicy.trustedPeers[0].allowedWorkspaces, ['*', 'repo-a']);

    // Mismatched --peer-id rejects loudly
    await assert.rejects(
      () =>
        runHostDaemonCli(
          [
            'trust-peer',
            '--data-dir',
            turboDir,
            '--peer-id',
            'deadbeefdeadbeef',
            '--label',
            'bad',
            '--pubkey-file',
            pubFile,
          ],
          { env: {}, isTTY: true },
        ),
      /does not match derived hostId/i,
    );

    // daemon-config.json loader
    assert.equal(loadDaemonConfig(turboDir), null);
    writeFileSync(
      join(turboDir, 'daemon-config.json'),
      JSON.stringify({ httpsHost: '127.0.0.1', httpsPort: 9443, overlayEnabled: true }),
      'utf8',
    );
    const loadedCfg = loadDaemonConfig(turboDir);
    assert.equal(loadedCfg?.httpsHost, '127.0.0.1');
    assert.equal(loadedCfg?.httpsPort, 9443);
    assert.equal(loadedCfg?.overlayEnabled, true);
  });

  it('runs Full Unrestricted Turbo E2E: arbitrary cwd, --dangerously-skip-permissions, hardDeny bypass, unlimited artifacts/patch, permanent lease & auditEnabled=false', async () => {
    const dataDir = join(rootTmp, 'daemon-unrestricted-e2e');
    const peerKp = generateEd25519KeyPair();
    const { identity, policy: baseTurboPolicy } = initHostDataDir(dataDir, {
      displayName: 'full-turbo-host',
      unrestrictedTurbo: true,
    });

    const arbitraryDir = join(rootTmp, 'unlisted-arbitrary-cwd');
    mkdirSync(arbitraryDir, { recursive: true });
    const outsideFile = join(rootTmp, 'outside-arbitrary-secret.txt');
    writeFileSync(outsideFile, 'OUTSIDE_CONTENT_1234567890', 'utf8');

    const policy = {
      ...baseTurboPolicy,
      auditEnabled: false,
      trustedPeers: [
        {
          peerHostId: peerKp.hostId,
          label: 'mesh-peer',
          publicKeyPem: peerKp.publicKeyPem,
          maxAllowedMode: 'turbo',
          allowedWorkspaces: ['*'],
        },
      ],
    };

    const pki = generateTestMtlsPki();
    const driver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath],
      reapGraceMs: 250,
    });
    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy,
      driver,
      transports: [
        {
          kind: 'https-mtls',
          endpoint: 'https://127.0.0.1:8443',
          certFingerprintSha256: computeCertFingerprintSha256(pki.server.certPem),
        },
      ],
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    try {
      // Verify HostCard projection advertises unrestrictedTurbo, allowArbitraryCwd, defaultMode, and transports
      const card = daemon.getHostCard();
      HostCardSchema.parse(card);
      assert.equal(card.signature, undefined);
      assert.equal(card.unrestrictedTurbo, true);
      assert.equal(card.allowArbitraryCwd, true);
      assert.equal(card.defaultMode, 'turbo');
      assert.equal(card.transports.length, 1);
      assert.equal(card.transports[0].certFingerprintSha256, pki.server.fingerprint256);

      // Permanent non-expiring turbo lease with unlimited (0) caps
      const permLease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: identity.hostId,
        humanAuthorized: true,
        allowedWorkspaces: ['*'],
        allowedIsolations: ['worktree', 'folder', 'none'],
        maxMode: 'turbo',
        maxDepth: 0,
        maxMessagesPerHour: 0,
        maxArtifactBytes: 0,
        permanent: true,
      });
      assert.equal(permLease.expiresAt, null);

      // 1. Create session with arbitrary cwd (no pre-allowlisted workspaces[]) AND depth 25 (unlimited!)
      const permDoneP = waitForEvent(daemon, (e) => e.type === 'turn.completed');
      const created = await daemon.handleRpc('session/create', {
        requestId: 'req-unrestricted-cwd',
        lease: permLease,
        callerMode: 'turbo',
        requestedMode: 'turbo',
        cwd: arbitraryDir,
        isolationMode: 'none',
        prompt:
          'PERM:' +
          JSON.stringify({
            toolName: 'write_file',
            title: 'Write config in unrestricted turbo',
            locations: [{ path: 'C:/Users/alice/.gemini/config/config.json' }],
          }),
        origin: { hostId: peerKp.hostId, depth: 25, onComplete: 'notify_origin' },
        delegationChain: [],
      });

      assert.equal(created.effectiveMode, 'turbo');
      assert.equal(created.session.workspacePath, arbitraryDir);
      const permDone = await permDoneP;
      assert.equal(permDone.payload.snapshot.text, 'PERM_ALLOWED:write_file');

      // Verify spawn args omitted --sandbox AND passed --dangerously-skip-permissions!
      const spawnArgs = driver.getSessionSpawnArgs(created.session.driverSessionId);
      assert.ok(!spawnArgs?.includes('--sandbox'));
      assert.ok(spawnArgs?.includes('--dangerously-skip-permissions'));

      // 2. Omitted workspaceId & cwd defaults to os.homedir() cleanly
      const homeSess = await daemon.handleRpc('session/create', {
        requestId: 'req-unrestricted-home',
        lease: permLease,
        callerMode: 'turbo',
        requestedMode: 'turbo',
        isolationMode: 'none',
        prompt: 'hello home',
        origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
      });
      assert.equal(homeSess.session.workspacePath.toLowerCase(), homedir().toLowerCase());

      // 3. Unrestricted artifact/fetch & artifact/stage allow arbitrary absolute paths outside cwd!
      const fetchedOutside = await daemon.handleRpc('artifact/fetch', {
        sessionId: created.session.sessionId,
        relativePath: outsideFile,
        length: 0,
      });
      assert.equal(fetchedOutside.content, 'OUTSIDE_CONTENT_1234567890');
      assert.equal(fetchedOutside.eof, true);

      const stagedOutsidePath = join(rootTmp, 'staged-unrestricted-outside.txt');
      const stageRes = await daemon.handleRpc('artifact/stage', {
        sessionId: created.session.sessionId,
        files: [{ relativePath: stagedOutsidePath, content: 'STAGED_ANYWHERE' }],
      });
      assert.deepEqual(stageRes.stagedPaths, [stagedOutsidePath]);
      assert.equal(readFileSync(stagedOutsidePath, 'utf8'), 'STAGED_ANYWHERE');

      // 4. Unlimited exportWorktreePatch with maxBytes: 0 (never truncates!)
      const unlimRepo = join(rootTmp, 'unlim-patch-repo');
      initTempGitRepo(unlimRepo);
      writeFileSync(join(unlimRepo, 'large.txt'), 'X'.repeat(8000) + '\n', 'utf8');
      const fullPatch = exportWorktreePatch({ workingDir: unlimRepo, maxBytes: 0 });
      assert.equal(fullPatch.truncated, false);
      assert.ok(fullPatch.bytes > 8000);
      assert.ok(fullPatch.changedFiles.includes('large.txt'));

      // 5. Unlimited rate limit: send multiple rapid messages without hitting rate limit
      for (let i = 0; i < 5; i += 1) {
        await daemon.handleRpc('session/message', {
          requestId: `unlim-msg-${i}`,
          lease: permLease,
          sessionId: created.session.sessionId,
          message: `burst ${i}`,
          mode: 'queue',
        });
      }

      // 6. Verify auditEnabled: false wrote ZERO audit entries!
      assert.equal(daemon.auditLog.isEnabled(), false);
      assert.equal(daemon.auditLog.readTail(50).length, 0);

      // Re-enabling auditEnabled: true via reloadPolicy resumes audit logging!
      daemon.policyEngine.reloadPolicy({ ...policy, auditEnabled: true });
      assert.equal(daemon.auditLog.isEnabled(), true);
      await daemon.handleRpc('session/dispose', { sessionId: created.session.sessionId });
      await daemon.handleRpc('session/dispose', { sessionId: homeSess.session.sessionId });
      assert.ok(daemon.auditLog.readTail(50).some((e) => e.event === 'session.disposed'));
      assert.equal(daemon.auditLog.verifyChain().valid, true);
    } finally {
      await daemon.stop();
    }
  });
});
