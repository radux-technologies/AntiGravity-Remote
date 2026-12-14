import { execFile } from 'node:child_process';
import {
  appendFileSync,
  existsSync,
  readdirSync,
  readFileSync,
  renameSync,
  statfsSync,
  statSync,
} from 'node:fs';
import { cpus } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import {
  ensureOwnerOnlyDir,
  hardenOwnerOnlyAcl,
  type DaemonLogEntry,
  type DaemonLogLevel,
} from '@ag-remote/protocol';

const execFileAsync = promisify(execFile);

const GPU_CACHE_TTL_MS = 5 * 60 * 1000;
const GPU_PROBE_TIMEOUT_MS = 3_000;
const GPU_SUMMARY_MAX_CHARS = 160;
const CPU_CACHE_TTL_MS = 5_000;
const DEFAULT_LOG_RING_CAPACITY = 500;
const MAX_DAEMON_LOG_TAIL_LIMIT = 200;
const MAX_LOG_FILE_BYTES = 2 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Secret Redaction
// ---------------------------------------------------------------------------

/**
 * Scrubs private keys, OAuth/bearer/API tokens, JWTs, Tailscale keys, and config secrets
 * before buffering or returning daemon log entries or diagnostics text.
 */
export function redactSecrets(input: string, extraSecrets: readonly string[] = []): string {
  let out = input;

  for (const secret of extraSecrets) {
    if (typeof secret === 'string' && secret.length >= 6) {
      out = out.split(secret).join('[REDACTED]');
    }
  }

  // PEM private key blocks
  out = out.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    '[REDACTED_PRIVATE_KEY]',
  );
    // Bearer / Basic / Authorization tokens
    out = out.replace(/(\bAuthorization\s*:\s*(?:Bearer|Basic)\s+)[^\s"',;]+/gi, '$1[REDACTED]');
    out = out.replace(/(\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{8,}/gi, '$1[REDACTED]');
    out = out.replace(/(\b(?:Cookie|Set-Cookie)\s*:\s*)[^\r\n]+/gi, '$1[REDACTED]');
    // OAuth / GitHub / Google / Pulumi / Tailscale / AntiGravity signed tokens / JWTs
    out = out.replace(/\bya29\.[A-Za-z0-9._-]+/g, '[REDACTED_OAUTH]');
    out = out.replace(/\b1\/\/[A-Za-z0-9._-]+/g, '[REDACTED_REFRESH]');
    out = out.replace(/\bAIza[A-Za-z0-9_-]{16,}/g, '[REDACTED_API_KEY]');
    out = out.replace(/\bgh[pousr]_[A-Za-z0-9]{10,}/g, '[REDACTED_GH_TOKEN]');
    out = out.replace(/\bgithub_pat_[A-Za-z0-9_]{16,}/g, '[REDACTED_GH_PAT]');
    out = out.replace(/\bpul-[A-Za-z0-9_-]{12,}/g, '[REDACTED_PULUMI_TOKEN]');
    out = out.replace(/\bsk-[A-Za-z0-9_-]{16,}/g, '[REDACTED_API_KEY]');
    out = out.replace(/\btskey-[A-Za-z0-9-]+/gi, '[REDACTED_TS_KEY]');
    out = out.replace(/\b(?:agrp1|agrt1|agst1|agdt1)\.[A-Za-z0-9._=-]+/g, '[REDACTED_AG_TOKEN]');
    out = out.replace(
      /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
      '[REDACTED_JWT]',
    );
    // JSON-quoted sensitive keys
    out = out.replace(
      /("(?:tlsKey|ipcSeed|bootToken|agentBootToken|uiToken|csrfToken|boardKeyB64u|brokerSessionHandle|githubToken|googleClientSecret|cloudflareApiToken|accessToken|refreshToken|apiKey|privateKeyPem|privateKey|clientSecret|secret|password|token)"\s*:\s*")[^"]+(")/gi,
      '$1[REDACTED]$2',
    );
    // Query / env / CLI key=value assignments (quoted whitespace & unquoted)
    out = out.replace(
      /(\b(?:tlsKey|ipcSeed|bootToken|agentBootToken|uiToken|csrfToken|boardKeyB64u|brokerSessionHandle|github_token|GOOGLE_CLIENT_SECRET|CLOUDFLARE_API_TOKEN|access_token|refresh_token|api_key|apikey|client_secret|secret|password|token)\s*[=:]\s*)(?:"[^"\r\n]+"|'[^'\r\n]+'|[^\s"',;&]+)/gi,
      '$1[REDACTED]',
    );

  return out;
}

function redactUnknownValue(
  value: unknown,
  extraSecrets: readonly string[],
  depth = 0,
): unknown {
  if (depth > 6) return '[TRUNCATED]';
  if (typeof value === 'string') {
    return redactSecrets(value, extraSecrets);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactUnknownValue(item, extraSecrets, depth + 1));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (
        /^(?:tlsKey|ipcSeed|bootToken|agentBootToken|uiToken|csrfToken|boardKeyB64u|brokerSessionHandle|githubToken|googleClientSecret|cloudflareApiToken|accessToken|refreshToken|apiKey|privateKeyPem|privateKey|clientSecret|authorization|cookie|secret|password)$/i.test(
          key,
        )
      ) {
        out[key] = '[REDACTED]';
      } else {
        out[key] = redactUnknownValue(val, extraSecrets, depth + 1);
      }
    }
    return out;
  }
  return value;
}

// ---------------------------------------------------------------------------
// OS Telemetry Probes (cached, zero-dep, shell: false, timeout-guarded)
// ---------------------------------------------------------------------------

interface CachedGpuEntry {
  readonly value: string | undefined;
  readonly expiresAtMs: number;
}

let cachedGpu: CachedGpuEntry | null = null;
let inFlightGpuProbe: Promise<string | undefined> | null = null;

function clampSummary(raw: string): string | undefined {
  const cleaned = raw.replace(/\s+/g, ' ').trim();
  if (!cleaned) return undefined;
  return cleaned.length <= GPU_SUMMARY_MAX_CHARS
    ? cleaned
    : `${cleaned.slice(0, GPU_SUMMARY_MAX_CHARS - 1)}…`;
}

async function execSafe(cmd: string, args: readonly string[]): Promise<string | null> {
  try {
    const { stdout } = await execFileAsync(cmd, [...args], {
      shell: false,
      windowsHide: true,
      timeout: GPU_PROBE_TIMEOUT_MS,
      maxBuffer: 64 * 1024,
      encoding: 'utf8',
    });
    const trimmed = stdout.trim();
    return trimmed.length > 0 ? trimmed : null;
  } catch {
    return null;
  }
}

async function detectGpuSummaryUncached(platform: NodeJS.Platform): Promise<string | undefined> {
  if (platform === 'win32' || platform === 'linux') {
    const nvidia = await execSafe('nvidia-smi', [
      '--query-gpu=name,memory.total',
      '--format=csv,noheader',
    ]);
    if (nvidia) {
      const lines = nvidia
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.length > 0);
      if (lines.length > 0) {
        return clampSummary(lines.join('; '));
      }
    }
  }

  if (platform === 'win32') {
    const psScript =
      'Get-CimInstance Win32_VideoController | Select-Object -ExpandProperty Name';
    const psOut =
      (await execSafe('pwsh', ['-NoProfile', '-NonInteractive', '-Command', psScript])) ??
      (await execSafe('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psScript]));
    if (psOut) {
      const unique = [
        ...new Set(
          psOut
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter((l) => l.length > 0),
        ),
      ];
      if (unique.length > 0) {
        return clampSummary(unique.join(', '));
      }
    }
    return undefined;
  }

  if (platform === 'linux') {
    try {
      const entries = readdirSync('/sys/class/drm');
      const drivers: string[] = [];
      for (const entry of entries) {
        if (!/^card\d+$/.test(entry)) continue;
        const ueventPath = `/sys/class/drm/${entry}/device/uevent`;
        if (!existsSync(ueventPath)) continue;
        const content = readFileSync(ueventPath, 'utf8');
        const driverMatch = /^DRIVER=(.+)$/m.exec(content);
        const pciIdMatch = /^PCI_ID=(.+)$/m.exec(content);
        if (driverMatch?.[1]) {
          const label = pciIdMatch?.[1]
            ? `${driverMatch[1].trim()} (${pciIdMatch[1].trim()})`
            : driverMatch[1].trim();
          drivers.push(label);
        }
      }
      if (drivers.length > 0) {
        return clampSummary([...new Set(drivers)].join(', '));
      }
    } catch {
      // ignore missing /sys/class/drm
    }
    return undefined;
  }

  if (platform === 'darwin') {
    const sp = await execSafe('system_profiler', ['SPDisplaysDataType']);
    if (sp) {
      const models: string[] = [];
      for (const line of sp.split(/\r?\n/)) {
        const m = /^\s*(?:Chipset Model|VRAM[^:]*)\s*:\s*(.+)$/.exec(line);
        if (m?.[1]) {
          models.push(m[1].trim());
        }
      }
      if (models.length > 0) {
        return clampSummary(models.join(', '));
      }
    }
    return undefined;
  }

  return undefined;
}

/**
 * Probes host GPU hardware using safe, shell-free, timeout-guarded platform commands.
 * Results are cached for 5 minutes to avoid repeated subprocess overhead.
 */
export async function probeGpuSummary(opts?: {
  readonly platform?: NodeJS.Platform | undefined;
  readonly forceRefresh?: boolean | undefined;
}): Promise<string | undefined> {
  const now = Date.now();
  if (!opts?.forceRefresh && cachedGpu && now < cachedGpu.expiresAtMs) {
    return cachedGpu.value;
  }
  if (!opts?.forceRefresh && inFlightGpuProbe) {
    return inFlightGpuProbe;
  }

  const platform = opts?.platform ?? process.platform;
  const run = detectGpuSummaryUncached(platform)
    .then((value) => {
      cachedGpu = { value, expiresAtMs: Date.now() + GPU_CACHE_TTL_MS };
      return value;
    })
    .catch(() => {
      cachedGpu = { value: undefined, expiresAtMs: Date.now() + GPU_CACHE_TTL_MS };
      return undefined;
    })
    .finally(() => {
      if (inFlightGpuProbe === run) {
        inFlightGpuProbe = null;
      }
    });

  inFlightGpuProbe = run;
  return run;
}

interface CpuTotalsSample {
  readonly idle: number;
  readonly total: number;
  readonly sampledAtMs: number;
}

let prevCpuSample: CpuTotalsSample | null = null;
let cachedCpuPercent: { readonly value: number; readonly expiresAtMs: number } | null = null;

function readCpuTotals(): { readonly idle: number; readonly total: number } {
  const cores = cpus();
  let idle = 0;
  let total = 0;
  for (const core of cores) {
    const t = core.times;
    idle += t.idle;
    total += t.user + t.nice + t.sys + t.idle + t.irq;
  }
  return { idle, total };
}

/**
 * Non-blocking host CPU utilization probe over `os.cpus()` tick totals, cached for 5 seconds.
 */
export function probeCpuPercent(nowMs: number = Date.now()): number {
  if (cachedCpuPercent && nowMs < cachedCpuPercent.expiresAtMs) {
    return cachedCpuPercent.value;
  }

  const current = readCpuTotals();
  let percent = 0;

  if (prevCpuSample && current.total > prevCpuSample.total) {
    const deltaTotal = current.total - prevCpuSample.total;
    const deltaIdle = Math.max(0, current.idle - prevCpuSample.idle);
    percent = ((deltaTotal - deltaIdle) / deltaTotal) * 100;
  } else if (current.total > 0) {
    percent = ((current.total - current.idle) / current.total) * 100;
  }

  const rounded = Math.min(100, Math.max(0, Math.round(percent * 10) / 10));
  prevCpuSample = { idle: current.idle, total: current.total, sampledAtMs: nowMs };
  cachedCpuPercent = { value: rounded, expiresAtMs: nowMs + CPU_CACHE_TTL_MS };
  return rounded;
}

/**
 * Probes filesystem total and available bytes using Node 26 `fs.statfsSync`.
 */
export function probeDiskSpace(dataDir: string): {
  readonly diskTotalBytes?: number | undefined;
  readonly diskFreeBytes?: number | undefined;
} {
  try {
    let target = resolve(dataDir);
    while (!existsSync(target)) {
      const parent = dirname(target);
      if (parent === target) return {};
      target = parent;
    }
    const stats = statfsSync(target);
    const bsize = Number(stats.bsize);
    const blocks = Number(stats.blocks);
    const bavail = Number(stats.bavail ?? stats.bfree);
    if (!Number.isFinite(bsize) || bsize <= 0 || !Number.isFinite(blocks) || blocks < 0) {
      return {};
    }
    const diskTotalBytes = Math.max(0, Math.floor(blocks * bsize));
    const diskFreeBytes = Number.isFinite(bavail)
      ? Math.max(0, Math.floor(bavail * bsize))
      : undefined;
    return {
      diskTotalBytes,
      ...(diskFreeBytes !== undefined ? { diskFreeBytes } : {}),
    };
  } catch {
    return {};
  }
}

export function resetTelemetryProbeCachesForTests(): void {
  cachedGpu = null;
  inFlightGpuProbe = null;
  prevCpuSample = null;
  cachedCpuPercent = null;
}

// ---------------------------------------------------------------------------
// Daemon Runtime Log Ring Buffer + Rotating JSONL
// ---------------------------------------------------------------------------

export interface DaemonLogRingBufferOptions {
  readonly dataDir?: string | undefined;
  readonly capacity?: number | undefined;
  readonly maxFileBytes?: number | undefined;
  readonly extraSecrets?: readonly string[] | undefined;
}

export interface AppendDaemonLogInput {
  readonly level: DaemonLogLevel;
  readonly source?: string | undefined;
  readonly message: string;
  readonly sessionId?: string | undefined;
  readonly hostId?: string | undefined;
  readonly details?: Record<string, unknown> | undefined;
  readonly timestamp?: string | undefined;
}

/**
 * Bounded in-memory log ring (`500` entries default) backed by rotating `daemon-runtime.jsonl`,
 * scrubbing every entry through `redactSecrets()` before storing or returning.
 */
export class DaemonLogRingBuffer {
  readonly #capacity: number;
  readonly #maxFileBytes: number;
  readonly #logFilePath: string | null;
  readonly #backupFilePath: string | null;
  readonly #extraSecrets: readonly string[];
  readonly #entries: DaemonLogEntry[] = [];
  #nextSeq = 1;

  constructor(opts: DaemonLogRingBufferOptions = {}) {
    this.#capacity = Math.max(10, opts.capacity ?? DEFAULT_LOG_RING_CAPACITY);
    this.#maxFileBytes = Math.max(16 * 1024, opts.maxFileBytes ?? MAX_LOG_FILE_BYTES);
    this.#extraSecrets = [...(opts.extraSecrets ?? [])];
    if (opts.dataDir) {
      ensureOwnerOnlyDir(opts.dataDir);
      this.#logFilePath = join(opts.dataDir, 'daemon-runtime.jsonl');
      this.#backupFilePath = join(opts.dataDir, 'daemon-runtime.jsonl.1');
      this.#loadFromDisk();
    } else {
      this.#logFilePath = null;
      this.#backupFilePath = null;
    }
  }

  #loadFromDisk(): void {
    if (!this.#logFilePath || !existsSync(this.#logFilePath)) return;
    try {
      const raw = readFileSync(this.#logFilePath, 'utf8');
      const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
      const tail = lines.slice(-this.#capacity);
      for (const line of tail) {
        try {
          const parsed = JSON.parse(line) as Partial<DaemonLogEntry>;
          if (typeof parsed.message !== 'string' || typeof parsed.timestamp !== 'string') {
            continue;
          }
          const seq =
            typeof parsed.seq === 'number' && Number.isInteger(parsed.seq) && parsed.seq > 0
              ? parsed.seq
              : this.#nextSeq;
          if (seq >= this.#nextSeq) {
            this.#nextSeq = seq + 1;
          }
          const level: DaemonLogLevel =
            parsed.level === 'debug' ||
            parsed.level === 'info' ||
            parsed.level === 'warn' ||
            parsed.level === 'error'
              ? parsed.level
              : 'info';
          const sanitized: DaemonLogEntry = {
            seq,
            timestamp: parsed.timestamp,
            level,
            ...(typeof parsed.source === 'string'
              ? { source: redactSecrets(parsed.source, this.#extraSecrets) }
              : {}),
            message: redactSecrets(parsed.message, this.#extraSecrets),
            ...(typeof parsed.sessionId === 'string' ? { sessionId: parsed.sessionId } : {}),
            ...(typeof parsed.hostId === 'string' ? { hostId: parsed.hostId } : {}),
            ...(parsed.details && typeof parsed.details === 'object'
              ? {
                  details: redactUnknownValue(
                    parsed.details,
                    this.#extraSecrets,
                  ) as Record<string, unknown>,
                }
              : {}),
          };
          this.#entries.push(sanitized);
        } catch {
          // ignore malformed line
        }
      }
      if (this.#entries.length > this.#capacity) {
        this.#entries.splice(0, this.#entries.length - this.#capacity);
      }
    } catch {
      // ignore disk read failure
    }
  }

  append(input: AppendDaemonLogInput): DaemonLogEntry {
    const seq = this.#nextSeq++;
    const entry: DaemonLogEntry = {
      seq,
      timestamp: input.timestamp ?? new Date().toISOString(),
      level: input.level,
      ...(input.source !== undefined
        ? { source: redactSecrets(input.source, this.#extraSecrets) }
        : {}),
      message: redactSecrets(input.message, this.#extraSecrets),
      ...(input.sessionId !== undefined ? { sessionId: input.sessionId } : {}),
      ...(input.hostId !== undefined ? { hostId: input.hostId } : {}),
      ...(input.details !== undefined
        ? {
            details: redactUnknownValue(
              input.details,
              this.#extraSecrets,
            ) as Record<string, unknown>,
          }
        : {}),
    };

    this.#entries.push(entry);
    if (this.#entries.length > this.#capacity) {
      this.#entries.splice(0, this.#entries.length - this.#capacity);
    }

    this.#appendToDisk(entry);
    return entry;
  }

  #appendToDisk(entry: DaemonLogEntry): void {
    if (!this.#logFilePath || !this.#backupFilePath) return;
    try {
      if (existsSync(this.#logFilePath)) {
        const size = statSync(this.#logFilePath).size;
        if (size >= this.#maxFileBytes) {
          renameSync(this.#logFilePath, this.#backupFilePath);
          hardenOwnerOnlyAcl(this.#backupFilePath, false);
        }
      }
      const existed = existsSync(this.#logFilePath);
      appendFileSync(this.#logFilePath, `${JSON.stringify(entry)}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
      if (!existed) {
        hardenOwnerOnlyAcl(this.#logFilePath, false);
      }
    } catch {
      // logging must never crash daemon operations
    }
  }

  info(
    source: string,
    message: string,
    extra?: Omit<AppendDaemonLogInput, 'level' | 'source' | 'message'>,
  ): DaemonLogEntry {
    return this.append({ level: 'info', source, message, ...extra });
  }

  warn(
    source: string,
    message: string,
    extra?: Omit<AppendDaemonLogInput, 'level' | 'source' | 'message'>,
  ): DaemonLogEntry {
    return this.append({ level: 'warn', source, message, ...extra });
  }

  error(
    source: string,
    message: string,
    extra?: Omit<AppendDaemonLogInput, 'level' | 'source' | 'message'>,
  ): DaemonLogEntry {
    return this.append({ level: 'error', source, message, ...extra });
  }

  debug(
    source: string,
    message: string,
    extra?: Omit<AppendDaemonLogInput, 'level' | 'source' | 'message'>,
  ): DaemonLogEntry {
    return this.append({ level: 'debug', source, message, ...extra });
  }

  readTail(limit = 100): DaemonLogEntry[] {
    const normalized =
      typeof limit === 'number' && Number.isFinite(limit)
        ? Math.max(1, Math.min(MAX_DAEMON_LOG_TAIL_LIMIT, Math.floor(limit)))
        : 100;
    return this.#entries.slice(-normalized).map((entry) => ({
      ...entry,
      message: redactSecrets(entry.message, this.#extraSecrets),
      ...(entry.source !== undefined
        ? { source: redactSecrets(entry.source, this.#extraSecrets) }
        : {}),
      ...(entry.details !== undefined
        ? {
            details: redactUnknownValue(
              entry.details,
              this.#extraSecrets,
            ) as Record<string, unknown>,
          }
        : {}),
    }));
  }

  countRecentErrors(windowMs = 15 * 60 * 1000, nowMs: number = Date.now()): number {
    const cutoffMs = nowMs - Math.max(0, windowMs);
    let count = 0;
    for (let i = this.#entries.length - 1; i >= 0; i -= 1) {
      const entry = this.#entries[i]!;
      const ts = Date.parse(entry.timestamp);
      if (Number.isFinite(ts) && ts < cutoffMs) break;
      if (entry.level === 'error') {
        count += 1;
      }
    }
    return count;
  }
}
