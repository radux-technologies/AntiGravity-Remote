import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import {
  encodeNdjsonLine,
  EventEnvelopeSchema,
  NdjsonFramer,
  verifyHostCard,
  type EventEnvelope,
  type HostCard,
} from '@ag-remote/protocol';
import {
  computeBackoffDelay,
  RemoteRpcError,
  type HostConnectionConfig,
  type TransportAdapter,
  type TransportEventSub,
  type TransportRequest,
} from './adapter.js';
import {
  isTailnetIp,
  normalizeOverlayIp,
  probeOverlayAvailability,
  type OverlayProbeOptions,
} from './overlay-discovery.js';
import { OverlayUnavailableError } from './overlay-https-adapter.js';

const MAX_STDERR_TAIL_CHARS = 2048;

interface PendingCall {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

const SAFE_SSH_TARGET_RE = /^[A-Za-z0-9[][A-Za-z0-9._:@[\]-]{0,254}$/;

export function quoteRemoteArg(arg: string, shell: 'posix' | 'win-cmd' | 'win-pwsh'): string {
  if (/[\0\r\n]/.test(arg)) {
    throw new Error('Remote SSH argument contains forbidden control characters.');
  }
  if (shell === 'posix') {
    if (arg.startsWith('~/')) {
      const rest = arg.slice(2).replace(/(["\\$`])/g, '\\$1');
      return `"$HOME/${rest}"`;
    }
    return `'${arg.replace(/'/g, `'\\''`)}'`;
  }
  if (shell === 'win-pwsh') {
    if (/[\u0085\u2013-\u2015\u2018-\u201f\u2028\u2029]/.test(arg)) {
      throw new Error('PowerShell argument contains forbidden Unicode quote/dash/newline character.');
    }
    return `'${arg.replace(/'/g, "''")}'`;
  }
  // win-cmd: forbid double-quote breakout, delayed/env expansion, and cmd metacharacters
  if (/["%!&|<>^]/.test(arg) || arg.endsWith('\\')) {
    throw new Error('Windows cmd.exe argument contains forbidden metacharacters.');
  }
  return `"${arg}"`;
}

function extractSshTargetHost(rawTarget: string): string {
  const trimmed = rawTarget.trim();
  if (!trimmed) return '';
  const atIdx = trimmed.lastIndexOf('@');
  const hostPart = atIdx >= 0 ? trimmed.slice(atIdx + 1) : trimmed;
  if (hostPart.startsWith('[')) {
    const closeIdx = hostPart.indexOf(']');
    if (closeIdx > 1) return hostPart.slice(1, closeIdx);
  }
  // If single colon (host:port), strip port; keep raw IPv6 addresses intact
  const firstColon = hostPart.indexOf(':');
  const lastColon = hostPart.lastIndexOf(':');
  if (firstColon > 0 && firstColon === lastColon) {
    return hostPart.slice(0, firstColon);
  }
  return hostPart;
}

export function buildSshAttachArgs(config: HostConnectionConfig): {
  readonly binary: string;
  readonly args: string[];
} {
  if (config.customCommand && config.customCommand.length > 0) {
    const [binary, ...rest] = config.customCommand;
    return { binary: binary!, args: rest };
  }

  const binary = config.sshBinary || 'ssh';
  const target = (config.sshAlias || config.endpoint || config.overlayDnsName || '').trim();
  if (!SAFE_SSH_TARGET_RE.test(target)) {
    throw new Error(`Invalid or unsafe SSH target "${target.slice(0, 64)}".`);
  }
  const remoteShell = config.remoteShell ?? 'posix';
  const remoteNode = config.remoteNodePath || 'node';

  let quotedScript: string;
  if (config.remoteHostScript) {
    quotedScript = quoteRemoteArg(config.remoteHostScript, remoteShell);
  } else if (remoteShell === 'win-pwsh') {
    quotedScript = '"$HOME\\.gemini\\config\\antigravity-remote\\bin\\antigravity-remote-host.mjs"';
  } else if (remoteShell === 'win-cmd') {
    quotedScript = '"%USERPROFILE%\\.gemini\\config\\antigravity-remote\\bin\\antigravity-remote-host.mjs"';
  } else {
    quotedScript = quoteRemoteArg(
      '~/.gemini/config/antigravity-remote/antigravity-remote-host.mjs',
      remoteShell,
    );
  }

  const quotedNode = quoteRemoteArg(remoteNode, remoteShell);
  const cmdParts = [quotedNode, quotedScript, '--attach-stdio'];
  const remoteCmd =
    remoteShell === 'win-pwsh' ? `& ${cmdParts.join(' ')}` : cmdParts.join(' ');

  // NEVER pass `-o ControlMaster` on win32 (unsupported by OpenSSH_for_Windows)
  const args = [
    '-T',
    '-o',
    'BatchMode=yes',
    '-o',
    'ClearAllForwardings=yes',
    '-o',
    'ForwardAgent=no',
    '-o',
    'ServerAliveInterval=15',
    '-o',
    'ServerAliveCountMax=3',
    '-o',
    'ConnectTimeout=15',
    '--',
    target,
    remoteCmd,
  ];

  return { binary, args };
}

/**
 * Persistent stdio-over-SSH transport attaching to the remote Host Daemon (`--attach-stdio`).
 * Dropping the SSH process NEVER kills remote sessions; reconnect automatically replays missed `eventSeq`.
 */
export class SshStdioTransportAdapter implements TransportAdapter {
  readonly kind = 'ssh-stdio' as const;
  readonly hostId: string;

  readonly #config: HostConnectionConfig;
  readonly #overlayProbeOpts: OverlayProbeOptions;
  readonly #pending = new Map<string, PendingCall>();
  readonly #subs = new Set<TransportEventSub>();
  #child: ChildProcessWithoutNullStreams | null = null;
  #framer = new NdjsonFramer();
  #connected = false;
  #closed = false;
  #reconnectAttempt = 0;
  #reconnectTimer: NodeJS.Timeout | null = null;
  #heartbeatTimer: NodeJS.Timeout | null = null;
  #lastEventSeq = 0;
  #lastCard: HostCard | null = null;
  #stderrTail = '';

  constructor(config: HostConnectionConfig, overlayProbeOpts: OverlayProbeOptions = {}) {
    this.#config = config;
    this.#overlayProbeOpts = overlayProbeOpts;
    this.hostId = config.hostId;
  }

  #requiresOverlayProbe(): boolean {
    if (this.#config.customCommand && this.#config.customCommand.length > 0) {
      return this.#config.overlayOnly === true;
    }
    if (this.#config.overlayOnly === true) {
      return true;
    }
    const target =
      this.#config.sshAlias || this.#config.endpoint || this.#config.overlayDnsName || '';
    const host = extractSshTargetHost(target);
    return host.length > 0 && isTailnetIp(host);
  }

  async #checkOverlayForSsh(): Promise<
    | { readonly ok: true; readonly probeMs: number }
    | { readonly ok: false; readonly reason: string; readonly probeMs: number }
  > {
    if (!this.#requiresOverlayProbe()) {
      return { ok: true, probeMs: 0 };
    }
    const probe = await probeOverlayAvailability({
      ...this.#overlayProbeOpts,
      timeoutMs: this.#overlayProbeOpts.timeoutMs ?? this.#config.fastSkipProbeMs ?? 50,
    });
    if (!probe.available) {
      return {
        ok: false,
        reason: probe.reason ?? 'unavailable',
        probeMs: probe.probeDurationMs,
      };
    }

    const rawTarget =
      this.#config.sshAlias || this.#config.endpoint || this.#config.overlayDnsName || '';
    const host = normalizeOverlayIp(extractSshTargetHost(rawTarget));
    const normOverlayDns = this.#config.overlayDnsName
      ? this.#config.overlayDnsName.trim().replace(/\.+$/, '').toLowerCase()
      : undefined;
    const matchedPeer = probe.peers.find(
      (p) =>
        (this.#config.overlayNodeStableId !== undefined &&
          p.overlayNodeStableId === this.#config.overlayNodeStableId) ||
        (p.dnsName.length > 0 && p.dnsName === host) ||
        (normOverlayDns !== undefined && p.dnsName.length > 0 && p.dnsName === normOverlayDns) ||
        p.tailscaleIps.some((ip) => normalizeOverlayIp(ip) === host),
    );
    if (matchedPeer && !matchedPeer.online) {
      return {
        ok: false,
        reason: `peer_offline:${matchedPeer.hostName || matchedPeer.overlayNodeStableId}`,
        probeMs: probe.probeDurationMs,
      };
    }
    return { ok: true, probeMs: probe.probeDurationMs };
  }

  get availabilityProbeTimeoutMs(): number | undefined {
    if (
      this.#requiresOverlayProbe() &&
      this.#overlayProbeOpts.socketPath === undefined &&
      (process.platform === 'win32' ||
        process.platform === 'darwin' ||
        this.#overlayProbeOpts.cliBinaryPath !== undefined)
    ) {
      return 2_500;
    }
    return undefined;
  }

  async isAvailable(): Promise<boolean> {
    const check = await this.#checkOverlayForSsh();
    return check.ok;
  }

  getActiveTransportKind(): 'ssh-stdio' {
    return this.kind;
  }

  getRecentStderr(): string {
    return this.#stderrTail;
  }

  isConnected(): boolean {
    return this.#connected;
  }

  getLastEventSeq(): number {
    return this.#lastEventSeq;
  }

  async connect(): Promise<HostCard> {
    this.#closed = false;
    if (this.#connected && this.#lastCard) {
      return this.#lastCard;
    }

    const overlayCheck = await this.#checkOverlayForSsh();
    if (!overlayCheck.ok) {
      throw new OverlayUnavailableError(this.hostId, overlayCheck.reason, overlayCheck.probeMs);
    }

    this.#spawnChild();
    const card = await this.invoke<HostCard>({
      method: 'host/card',
      params: {},
      requestId: randomUUID(),
      timeoutMs: this.#config.connectTimeoutMs ?? 15_000,
    });

    const verified = verifyHostCard(card, this.#config.publicKeyPem);
    if (!verified.valid) {
      await this.disconnect();
      throw new Error(`Remote HostCard verification failed for ${this.hostId}: ${verified.reason}`);
    }

    this.#connected = true;
    this.#reconnectAttempt = 0;
    this.#lastCard = card;
    this.#startHeartbeat();
    await this.#resubscribeAll();
    return card;
  }

  async disconnect(): Promise<void> {
    this.#closed = true;
    this.#connected = false;
    if (this.#reconnectTimer) {
      clearTimeout(this.#reconnectTimer);
      this.#reconnectTimer = null;
    }
    if (this.#heartbeatTimer) {
      clearInterval(this.#heartbeatTimer);
      this.#heartbeatTimer = null;
    }
    this.#failPending('SSH transport disconnected.');
    if (this.#child) {
      const proc = this.#child;
      this.#child = null;
      try {
        proc.stdin.end();
      } catch {
        // ignore
      }
      proc.kill();
    }
  }

  async invoke<TResult = unknown>(req: TransportRequest): Promise<TResult> {
    if (this.#closed) {
      throw new Error(`Transport for ${this.hostId} is closed.`);
    }
    if (!this.#child) {
      this.#spawnChild();
    }
    const child = this.#child;
    if (!child || child.killed || !child.stdin.writable) {
      throw new Error(`SSH stdio process is not writable for host ${this.hostId}.`);
    }

    const id = req.requestId || randomUUID();
    const timeoutMs = req.timeoutMs ?? 30_000;

    return new Promise<TResult>((resolvePromise, rejectPromise) => {
      const timer = setTimeout(() => {
        this.#pending.delete(id);
        rejectPromise(new Error(`RPC "${req.method}" timed out after ${timeoutMs}ms on ${this.hostId}`));
      }, timeoutMs);
      timer.unref();

      this.#pending.set(id, {
        resolve: resolvePromise as (v: unknown) => void,
        reject: rejectPromise,
        timer,
      });

      const payload: Record<string, unknown> = {
        ...req.params,
        ...(req.lease ? { lease: req.lease } : {}),
        requestId: id,
      };
      const line = encodeNdjsonLine({
        jsonrpc: '2.0',
        id,
        method: req.method,
        params: payload,
      });
      child.stdin.write(line);
    });
  }

  async subscribeEvents(
    afterEventSeq: number,
    onEvent: (ev: EventEnvelope) => void,
    onGap?: (oldestAvailableSeq: number) => void,
  ): Promise<() => void> {
    const sub: TransportEventSub = {
      afterEventSeq: Math.max(0, afterEventSeq),
      onEvent,
      onGap,
    };
    this.#subs.add(sub);

    if (this.#connected) {
      await this.#activateSub(sub);
    }

    return () => {
      this.#subs.delete(sub);
    };
  }

  #spawnChild(): void {
    if (this.#child && !this.#child.killed) return;
    this.#framer.reset();
    const { binary, args } = buildSshAttachArgs(this.#config);
    const proc = spawn(binary, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });
    this.#child = proc;

    proc.stdout.on('data', (chunk: Buffer) => {
      let messages: unknown[];
      try {
        messages = this.#framer.push(chunk);
      } catch (err) {
        this.#failPending(err instanceof Error ? err.message : 'NDJSON frame error');
        proc.kill();
        return;
      }
      for (const raw of messages) {
        this.#handleIncoming(raw);
      }
    });

    proc.stderr.on('data', (chunk: Buffer) => {
      // Benign stderr output (such as Windows PowerShell profile Set-PSReadLineOption warnings)
      // MUST NEVER interrupt an active NDJSON stdio session. Drain continuously and retain only
      // a bounded diagnostic tail in case the SSH process exits unexpectedly.
      const text = chunk.toString('utf8');
      this.#stderrTail = (this.#stderrTail + text).slice(-MAX_STDERR_TAIL_CHARS);
    });

    const onDrop = (reason: string) => {
      if (this.#child === proc) {
        this.#child = null;
      }
      this.#connected = false;
      this.#failPending(reason);
      if (!this.#closed) {
        this.#config.onTransportDrop?.(reason);
        this.#scheduleReconnect();
      }
    };

    proc.once('error', (err) => onDrop(`SSH process error: ${err.message}`));
    proc.once('exit', (code, signal) => onDrop(`SSH process exited (code=${code}, signal=${signal})`));
  }

  #handleIncoming(raw: unknown): void {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return;
    const msg = raw as Record<string, unknown>;

    // Notification from Host Daemon (event push or gap)
    if (typeof msg['method'] === 'string' && msg['id'] === undefined) {
      const method = msg['method'];
      const params = (msg['params'] ?? {}) as Record<string, unknown>;
      if (method === 'events/push') {
        const parsed = EventEnvelopeSchema.safeParse(params);
        if (!parsed.success) return;
        const ev = parsed.data as EventEnvelope;
        if (ev.eventSeq > this.#lastEventSeq) {
          this.#lastEventSeq = ev.eventSeq;
        }
        for (const sub of this.#subs) {
          if (ev.eventSeq > sub.afterEventSeq) {
            sub.afterEventSeq = ev.eventSeq;
            sub.onEvent(ev);
          }
        }
      } else if (method === 'events/gap') {
        const oldest = typeof params['oldestAvailableSeq'] === 'number' ? params['oldestAvailableSeq'] : 0;
        for (const sub of this.#subs) {
          sub.onGap?.(oldest);
        }
      }
      return;
    }

    // Response to pending JSON-RPC call
    const id = typeof msg['id'] === 'string' ? msg['id'] : null;
    if (!id) return;
    const pending = this.#pending.get(id);
    if (!pending) return;
    clearTimeout(pending.timer);
    this.#pending.delete(id);

    const errObj = msg['error'] as { code?: number; message?: string } | undefined;
    if (errObj) {
      pending.reject(new RemoteRpcError(errObj.message || 'Remote RPC error', errObj.code));
    } else {
      pending.resolve(msg['result']);
    }
  }

  async #activateSub(sub: TransportEventSub): Promise<void> {
    const res = await this.invoke<{ subscribed: true; currentSeq: number; oldestAvailableSeq: number }>({
      method: 'events/subscribe',
      params: { afterEventSeq: sub.afterEventSeq },
      requestId: randomUUID(),
      timeoutMs: 10_000,
    });
    if (res.oldestAvailableSeq > 0 && sub.afterEventSeq > 0 && sub.afterEventSeq < res.oldestAvailableSeq - 1) {
      sub.onGap?.(res.oldestAvailableSeq);
    }
  }

  async #resubscribeAll(): Promise<void> {
    for (const sub of this.#subs) {
      try {
        await this.#activateSub(sub);
      } catch {
        // will retry on next reconnect cycle
      }
    }
  }

  #startHeartbeat(): void {
    if (this.#heartbeatTimer) clearInterval(this.#heartbeatTimer);
    this.#heartbeatTimer = setInterval(() => {
      if (!this.#connected || this.#closed) return;
      void this.invoke({
        method: 'host/card',
        params: {},
        requestId: randomUUID(),
        timeoutMs: 10_000,
      }).catch(() => {
        if (this.#child) this.#child.kill();
      });
    }, 30_000);
    this.#heartbeatTimer.unref();
  }

  #scheduleReconnect(): void {
    if (this.#reconnectTimer || this.#closed) return;
    const delay = computeBackoffDelay(this.#reconnectAttempt);
    this.#reconnectAttempt += 1;
    this.#reconnectTimer = setTimeout(() => {
      this.#reconnectTimer = null;
      if (this.#closed) return;
      void this.connect().catch(() => {
        if (!this.#closed) this.#scheduleReconnect();
      });
    }, delay);
    this.#reconnectTimer.unref();
  }

  #failPending(reason: string): void {
    for (const [id, entry] of this.#pending.entries()) {
      clearTimeout(entry.timer);
      this.#pending.delete(id);
      entry.reject(new Error(reason));
    }
  }
}
