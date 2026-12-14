import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  DEFAULT_TRANSPORT_ORDER,
  generateEd25519KeyPair,
  signHostCard,
} from '../../packages/protocol/dist/index.js';
import {
  BrokerQuotaExhaustedError,
  buildSshAttachArgs,
  createTransportAdapter,
  getRegisteredTransportKinds,
  HttpsMtlsTransportAdapter,
  isFastSkipTransportError,
  MultiTransportAdapter,
  OverlayHttpsTransportAdapter,
  QuotaExhaustedTransportError,
  quoteRemoteArg,
  registerTransportAdapterFactory,
  RemoteRpcError,
  UnavailableTransportAdapter,
  unregisterTransportAdapterFactory,
} from '../../packages/transport/dist/index.js';

function makeHostCard(kp) {
  return signHostCard(
    {
      schemaVersion: 1,
      hostId: kp.hostId,
      displayName: 'multi-transport-host',
      publicKeyPem: kp.publicKeyPem,
      daemonVersion: '1.0.0',
      resources: {
        platform: 'linux',
        arch: 'x64',
        cpuCount: 8,
        memoryBytes: 16 * 1024 ** 3,
        freeMemoryBytes: 8 * 1024 ** 3,
      },
      drivers: [],
      transports: [
        { kind: 'overlay-https', endpoint: 'https://100.64.0.10:8443' },
        { kind: 'relay-wss-e2ee', endpoint: 'wss://broker.example/v1/relay/ws' },
        { kind: 'https-mtls', endpoint: 'https://192.0.2.10:8443' },
        { kind: 'ssh-stdio', endpoint: 'host-ssh' },
      ],
      workspaces: [],
      maxAllowedMode: 'sandbox_auto',
      activeSessions: 0,
      pendingCreations: 0,
      issuedAt: new Date().toISOString(),
    },
    kp.privateKeyPem,
  );
}

class OverlayUnavailableError extends Error {
  constructor(message = 'tailscaled socket absent') {
    super(message);
    this.name = 'OverlayUnavailableError';
    this.fastSkip = true;
  }
}

class MockEventBus {
  constructor(hostId) {
    this.hostId = hostId;
    this.events = [];
    this.listeners = new Set();
    this.seq = 0;
  }

  emit(type = 'turn.delta', payload = {}) {
    this.seq += 1;
    const ev = {
      eventSeq: this.seq,
      eventId: `${this.hostId}:${this.seq}`,
      hostId: this.hostId,
      type,
      timestamp: new Date().toISOString(),
      payload,
    };
    this.events.push(ev);
    for (const fn of this.listeners) fn(ev);
    return ev;
  }
}

function createMockTransport(kind, hostCard, bus, behavior = {}) {
  let connected = false;
  let connectCalls = 0;
  let invokeCalls = 0;
  let available = behavior.available ?? true;
  let connectError = behavior.connectError ?? null;
  let invokeError = behavior.invokeError ?? null;
  let lastEventSeq = 0;
  const activeUnsubs = new Set();

  return {
    kind,
    hostId: hostCard.hostId,
    get connectCalls() {
      return connectCalls;
    },
    get invokeCalls() {
      return invokeCalls;
    },
    setAvailable(v) {
      available = v;
    },
    setConnectError(err) {
      connectError = err;
    },
    setInvokeError(err) {
      invokeError = err;
    },
    async isAvailable() {
      if (typeof behavior.isAvailableFn === 'function') {
        return behavior.isAvailableFn();
      }
      return available;
    },
    async connect() {
      connectCalls += 1;
      if (connectError) {
        throw typeof connectError === 'function' ? connectError(connectCalls) : connectError;
      }
      connected = true;
      return hostCard;
    },
    async disconnect() {
      connected = false;
      for (const fn of activeUnsubs) fn();
      activeUnsubs.clear();
    },
    isConnected() {
      return connected;
    },
    getLastEventSeq() {
      return lastEventSeq;
    },
    getActiveTransportKind() {
      return kind;
    },
    async invoke(req) {
      invokeCalls += 1;
      if (invokeError) {
        throw typeof invokeError === 'function' ? invokeError(invokeCalls, req) : invokeError;
      }
      return { ok: true, via: kind, method: req.method };
    },
    async subscribeEvents(afterEventSeq, onEvent) {
      // Replay buffered events > afterEventSeq (plus intentionally include one duplicate at afterEventSeq to verify dedup!)
      for (const ev of bus.events) {
        if (ev.eventSeq >= Math.max(1, afterEventSeq)) {
          if (ev.eventSeq > lastEventSeq) lastEventSeq = ev.eventSeq;
          onEvent(ev);
        }
      }
      const listener = (ev) => {
        if (!connected) return;
        if (ev.eventSeq > lastEventSeq) lastEventSeq = ev.eventSeq;
        onEvent(ev);
      };
      bus.listeners.add(listener);
      const unsub = () => {
        bus.listeners.delete(listener);
        activeUnsubs.delete(unsub);
      };
      activeUnsubs.add(unsub);
      return unsub;
    },
  };
}

describe('MultiTransportAdapter: N-transport ordering, fast-skip, eventSeq continuity & failback', () => {
  const hostKp = generateEd25519KeyPair();
  const card = makeHostCard(hostKp);

  it('sorts candidates by DEFAULT_TRANSPORT_ORDER and performs <5ms pre-probe isAvailable() fast-skip', async () => {
    const bus = new MockEventBus(hostKp.hostId);
    const ssh = createMockTransport('ssh-stdio', card, bus);
    const https = createMockTransport('https-mtls', card, bus);
    const relay = createMockTransport('relay-wss-e2ee', card, bus);
    const overlay = createMockTransport('overlay-https', card, bus, { available: false });

    // Pass adapters intentionally out-of-order
    const mta = new MultiTransportAdapter([ssh, https, relay, overlay], {
      failbackProbeIntervalMs: 0,
    });
    assert.deepEqual(mta.getTransportOrder(), DEFAULT_TRANSPORT_ORDER);

    const t0 = performance.now();
    const resCard = await mta.connect();
    const elapsedMs = performance.now() - t0;

    assert.equal(resCard.hostId, hostKp.hostId);
    assert.equal(mta.getActiveTransportKind(), 'relay-wss-e2ee');
    assert.equal(overlay.connectCalls, 0, 'Unavailable overlay-https must be skipped BEFORE connect()');
    assert.equal(relay.connectCalls, 1);
    assert.ok(elapsedMs < 50, `Expected fast-skip connect well under 50ms, took ${elapsedMs.toFixed(2)}ms`);

    await mta.disconnect();
  });

  it('handles connect-time and invoke-time fastSkip errors (OverlayUnavailableError & BrokerQuotaExhaustedError) without retries', async () => {
    assert.equal(isFastSkipTransportError(new BrokerQuotaExhaustedError('quota', { statusCode: 429 })), true);
    assert.equal(isFastSkipTransportError(new QuotaExhaustedTransportError('quota', { statusCode: 503 })), true);
    assert.equal(isFastSkipTransportError(new OverlayUnavailableError()), true);
    assert.equal(isFastSkipTransportError(new Error('normal error')), false);

    const bus = new MockEventBus(hostKp.hostId);
    const overlay = createMockTransport('overlay-https', card, bus, {
      connectError: new OverlayUnavailableError('tailscaled offline'),
    });
    const relay = createMockTransport('relay-wss-e2ee', card, bus, {
      connectError: new BrokerQuotaExhaustedError('Daily free tier quota exhausted', {
        statusCode: 429,
        retryAfterSec: 900,
      }),
    });
    const https = createMockTransport('https-mtls', card, bus);
    const ssh = createMockTransport('ssh-stdio', card, bus);

    const mta = new MultiTransportAdapter([overlay, relay, https, ssh], {
      retryThreshold: 3,
      failbackProbeIntervalMs: 0,
    });

    await mta.connect();
    assert.equal(mta.getActiveTransportKind(), 'https-mtls');
    assert.equal(overlay.connectCalls, 1);
    assert.equal(relay.connectCalls, 1);
    assert.equal(mta.isRelayQuotaExhausted(), true);

    // Mid-session invoke-time fastSkip on https-mtls skips retryThreshold=3 and jumps directly to ssh-stdio!
    https.setInvokeError(new BrokerQuotaExhaustedError('instant fast-skip', { statusCode: 429 }));
    const res = await mta.invoke({ method: 'session/list', params: {}, requestId: 'r-1' });
    assert.deepEqual(res, { ok: true, via: 'ssh-stdio', method: 'session/list' });
    assert.equal(https.invokeCalls, 1, 'fastSkip invoke error must NOT retry on failing adapter');
    assert.equal(mta.getActiveTransportKind(), 'ssh-stdio');

    await mta.disconnect();
  });

  it('respects per-host transportOrder override and NEVER fails over on RemoteRpcError', async () => {
    const bus = new MockEventBus(hostKp.hostId);
    const overlay = createMockTransport('overlay-https', card, bus);
    const relay = createMockTransport('relay-wss-e2ee', card, bus);
    const https = createMockTransport('https-mtls', card, bus);
    const ssh = createMockTransport('ssh-stdio', card, bus);

    const customOrder = ['https-mtls', 'ssh-stdio', 'relay-wss-e2ee', 'overlay-https'];
    const mta = new MultiTransportAdapter([overlay, relay, https, ssh], {
      transportOrder: customOrder,
      retryThreshold: 1,
      failbackProbeIntervalMs: 0,
    });

    await mta.connect();
    assert.equal(mta.getActiveTransportKind(), 'https-mtls');
    assert.deepEqual(mta.getTransportOrder(), customOrder);

    // RemoteRpcError is a valid daemon policy/app error and MUST NOT fail over
    https.setInvokeError(new RemoteRpcError('TURBO_STEP_UP_REQUIRED', -32000));
    await assert.rejects(
      () => mta.invoke({ method: 'session/create', params: {}, requestId: 'r-rpc-err' }),
      /TURBO_STEP_UP_REQUIRED/,
    );
    assert.equal(mta.getActiveTransportKind(), 'https-mtls');
    assert.equal(ssh.connectCalls, 0);

    await mta.disconnect();
  });

  it('preserves lossless eventSeq cursor replay (0 dropped, 0 duplicated) across 3 consecutive transport switches', async () => {
    const bus = new MockEventBus(hostKp.hostId);
    const overlay = createMockTransport('overlay-https', card, bus);
    const relay = createMockTransport('relay-wss-e2ee', card, bus);
    const https = createMockTransport('https-mtls', card, bus);
    const ssh = createMockTransport('ssh-stdio', card, bus);

    const failovers = [];
    const mta = new MultiTransportAdapter([overlay, relay, https, ssh], {
      retryThreshold: 1,
      failbackProbeIntervalMs: 0,
      onFailover: (ev) => failovers.push(ev),
    });

    const received = [];
    await mta.connect();
    const unsub = await mta.subscribeEvents(0, (ev) => received.push(ev.eventSeq));
    assert.equal(mta.getActiveTransportKind(), 'overlay-https');

    // Emit events 1..2 on overlay-https
    bus.emit('turn.delta');
    bus.emit('turn.delta');

    // Switch 1: overlay-https -> relay-wss-e2ee (with event 3 emitted during outage!)
    overlay.setInvokeError(new OverlayUnavailableError());
    overlay.setAvailable(false);
    bus.emit('turn.delta'); // seq 3 emitted right before switch
    await mta.invoke({ method: 'session/list', params: {}, requestId: 'sw-1' });
    assert.equal(mta.getActiveTransportKind(), 'relay-wss-e2ee');
    bus.emit('turn.delta'); // seq 4 live on relay

    // Switch 2: relay-wss-e2ee -> https-mtls
    relay.setInvokeError(new BrokerQuotaExhaustedError('quota', { statusCode: 429 }));
    relay.setConnectError(new BrokerQuotaExhaustedError('quota', { statusCode: 429 }));
    bus.emit('turn.delta'); // seq 5
    await mta.invoke({ method: 'session/list', params: {}, requestId: 'sw-2' });
    assert.equal(mta.getActiveTransportKind(), 'https-mtls');
    bus.emit('turn.delta'); // seq 6

    // Switch 3: https-mtls -> ssh-stdio
    https.setInvokeError(new Error('LAN disconnected'));
    https.setConnectError(new Error('LAN disconnected'));
    bus.emit('turn.delta'); // seq 7
    await mta.invoke({ method: 'session/list', params: {}, requestId: 'sw-3' });
    assert.equal(mta.getActiveTransportKind(), 'ssh-stdio');
    bus.emit('turn.delta'); // seq 8

    unsub();
    await mta.disconnect();

    assert.deepEqual(received, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert.equal(failovers.length, 3);
    assert.deepEqual(
      failovers.map((f) => `${f.fromKind}->${f.toKind}`),
      [
        'overlay-https->relay-wss-e2ee',
        'relay-wss-e2ee->https-mtls',
        'https-mtls->ssh-stdio',
      ],
    );
  });

  it('promotes back to higher-priority transport after 2-probe hysteresis without dropping/duplicating events', async () => {
    const bus = new MockEventBus(hostKp.hostId);
    const overlay = createMockTransport('overlay-https', card, bus, { available: false });
    const ssh = createMockTransport('ssh-stdio', card, bus);

    const events = [];
    const failovers = [];
    const mta = new MultiTransportAdapter([overlay, ssh], {
      failbackProbeIntervalMs: 0, // driven deterministically via probeHigherPriorityTransportsOnce
      failbackHysteresisCount: 2,
      onFailover: (ev) => failovers.push(ev),
    });

    await mta.connect();
    assert.equal(mta.getActiveTransportKind(), 'ssh-stdio');
    const unsub = await mta.subscribeEvents(0, (ev) => events.push(ev.eventSeq));
    bus.emit('turn.delta'); // seq 1
    bus.emit('turn.delta'); // seq 2

    // Overlay comes back online
    overlay.setAvailable(true);

    // Probe 1: healthy, but hysteresis requires 2 consecutive healthy probes -> stays on ssh-stdio
    const promoted1 = await mta.probeHigherPriorityTransportsOnce();
    assert.equal(promoted1, false);
    assert.equal(mta.getActiveTransportKind(), 'ssh-stdio');

    bus.emit('turn.delta'); // seq 3 on ssh-stdio

    // Probe 2: second consecutive healthy probe -> promotes back to overlay-https!
    const promoted2 = await mta.probeHigherPriorityTransportsOnce();
    assert.equal(promoted2, true);
    assert.equal(mta.getActiveTransportKind(), 'overlay-https');
    assert.ok(failovers.some((f) => f.fromKind === 'ssh-stdio' && f.toKind === 'overlay-https' && f.isFailback === true));

    bus.emit('turn.delta'); // seq 4 on promoted overlay-https
    unsub();
    await mta.disconnect();

    assert.deepEqual(events, [1, 2, 3, 4]);
  });

  it('supports pluggable registerTransportAdapterFactory() and UnavailableTransportAdapter fast-skip for unregistered kinds', async () => {
    const kindsBefore = getRegisteredTransportKinds();
    assert.ok(kindsBefore.includes('https-mtls'));
    assert.ok(kindsBefore.includes('ssh-stdio'));
    assert.ok(kindsBefore.includes('relay-wss-e2ee'));

    // Unregistered transport kind resolves to UnavailableTransportAdapter (isAvailable() === false)
    const customKind = 'unregistered-test-transport';
    const unreg = createTransportAdapter({
      hostId: hostKp.hostId,
      publicKeyPem: hostKp.publicKeyPem,
      kind: customKind,
      endpoint: 'https://unregistered.example',
    });
    assert.ok(unreg instanceof UnavailableTransportAdapter);
    assert.equal(await unreg.isAvailable(), false);

    // Register a custom factory and verify createTransportAdapter routes to it while fast-skipping unauthenticated relay
    const bus = new MockEventBus(hostKp.hostId);
    const mockCustom = createMockTransport(customKind, card, bus);
    registerTransportAdapterFactory(customKind, () => mockCustom);
    try {
      const adapter = createTransportAdapter({
        hostId: hostKp.hostId,
        publicKeyPem: hostKp.publicKeyPem,
        kind: 'relay-wss-e2ee',
        endpoint: 'wss://broker.example/v1/relay/ws',
        transportOrder: ['relay-wss-e2ee', customKind],
        candidateTransports: [
          {
            hostId: hostKp.hostId,
            publicKeyPem: hostKp.publicKeyPem,
            kind: customKind,
            endpoint: 'https://100.64.0.10:8443',
          },
        ],
        failbackProbeIntervalMs: 0,
      });
      assert.ok(adapter instanceof MultiTransportAdapter);
      await adapter.connect();
      assert.equal(adapter.getActiveTransportKind(), customKind);
      await adapter.disconnect();
    } finally {
      unregisterTransportAdapterFactory(customKind);
    }
  });

  it('honors candidate availabilityProbeTimeoutMs for CLI-fallback overlay probes unless fastSkipProbeMs is explicitly set', async () => {
    const bus = new MockEventBus(hostKp.hostId);
    const slowOverlay = {
      ...createMockTransport('overlay-https', card, bus, {
        isAvailableFn: async () => {
          await new Promise((resolve) => setTimeout(resolve, 90));
          return true;
        },
      }),
      availabilityProbeTimeoutMs: 500,
    };
    const https = createMockTransport('https-mtls', card, bus);

    // Without explicit fastSkipProbeMs, MultiTransportAdapter honors candidate.availabilityProbeTimeoutMs
    const mtaDefault = new MultiTransportAdapter([slowOverlay, https], {
      failbackProbeIntervalMs: 0,
    });
    await mtaDefault.connect();
    assert.equal(mtaDefault.getActiveTransportKind(), 'overlay-https');
    await mtaDefault.disconnect();

    // With explicit fastSkipProbeMs smaller than the probe latency, explicit cap still wins
    const slowOverlay2 = {
      ...createMockTransport('overlay-https', card, bus, {
        isAvailableFn: async () => {
          await new Promise((resolve) => setTimeout(resolve, 90));
          return true;
        },
      }),
      availabilityProbeTimeoutMs: 500,
    };
    const https2 = createMockTransport('https-mtls', card, bus);
    const mtaCapped = new MultiTransportAdapter([slowOverlay2, https2], {
      failbackProbeIntervalMs: 0,
      fastSkipProbeMs: 20,
    });
    await mtaCapped.connect();
    assert.equal(mtaCapped.getActiveTransportKind(), 'https-mtls');
    await mtaCapped.disconnect();

    // Verify OverlayHttpsTransportAdapter sets availabilityProbeTimeoutMs for CLI fallback & omits when socketPath is explicit
    const cliOverlay = new OverlayHttpsTransportAdapter(
      {
        hostId: hostKp.hostId,
        publicKeyPem: hostKp.publicKeyPem,
        kind: 'overlay-https',
        endpoint: 'https://peer.tailnet.example.internal:8443',
      },
      { cliBinaryPath: '/fake/tailscale' },
    );
    assert.equal(cliOverlay.availabilityProbeTimeoutMs, 2_500);

    const sockOverlay = new OverlayHttpsTransportAdapter(
      {
        hostId: hostKp.hostId,
        publicKeyPem: hostKp.publicKeyPem,
        kind: 'overlay-https',
        endpoint: 'https://peer.tailnet.example.internal:8443',
      },
      { socketPath: '/tmp/fake-tailscaled.sock' },
    );
    assert.equal(sockOverlay.availabilityProbeTimeoutMs, undefined);
  });

  it('rejects malformed TLS fingerprint pins, non-loopback http endpoints, and SSH argument/quoting injections', () => {
    assert.throws(
      () =>
        new HttpsMtlsTransportAdapter({
          hostId: hostKp.hostId,
          publicKeyPem: hostKp.publicKeyPem,
          kind: 'https-mtls',
          endpoint: 'https://peer.example.com:8443',
          tlsMode: 'pinned-pop',
          certFingerprintSha256: ':::',
        }),
      /fingerprint/i,
    );

    assert.throws(
      () =>
        new HttpsMtlsTransportAdapter({
          hostId: hostKp.hostId,
          publicKeyPem: hostKp.publicKeyPem,
          kind: 'https-mtls',
          endpoint: 'http://peer.example.com:8443',
        }),
      /loopback/i,
    );

    assert.throws(
      () =>
        buildSshAttachArgs({
          hostId: hostKp.hostId,
          publicKeyPem: hostKp.publicKeyPem,
          kind: 'ssh-stdio',
          endpoint: '-oProxyCommand=calc.exe',
        }),
      /Unsafe SSH|Invalid or unsafe SSH target/i,
    );

    assert.throws(() => quoteRemoteArg('C:\\node.exe & calc', 'win-cmd'), /metacharacters/i);
    assert.throws(() => quoteRemoteArg('C:\\Program Files\\\u2018test', 'win-pwsh'), /Unicode/i);
  });
});
