import {
  appendFileSync,
  closeSync,
  existsSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  statSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import {
  canonicalJson,
  ensureOwnerOnlyDir,
  hardenOwnerOnlyAcl,
  sha256Hex,
  type AuditLogEntry,
  type PermissionMode,
} from '@ag-remote/protocol';

export const AUDIT_GENESIS_HASH = '0'.repeat(64);
const DAILY_AUDIT_FILE_RE = /^\d{4}-\d{2}-\d{2}\.jsonl$/;

export interface AuditEntryInput {
  readonly sessionId?: string | undefined;
  readonly event: string;
  readonly effectiveMode?: PermissionMode | undefined;
  readonly decision?: string | undefined;
  readonly actor?: string | undefined;
  readonly details?: Record<string, unknown> | undefined;
  readonly timestamp?: string | undefined;
}

export type UnsignedAuditEntry = Omit<AuditLogEntry, 'entryHash'>;

export function computeAuditEntryHash(unsigned: UnsignedAuditEntry): string {
  return sha256Hex(canonicalJson(unsigned));
}

export interface AuditChainVerificationError {
  readonly file: string;
  readonly line: number;
  readonly reason: string;
}

export interface AuditChainVerificationResult {
  readonly valid: boolean;
  readonly checkedFiles: number;
  readonly checkedEntries: number;
  readonly firstError?: AuditChainVerificationError | undefined;
}

function utcDateStamp(isoTimestamp: string): string {
  return isoTimestamp.slice(0, 10);
}

function verifySingleAuditFile(filePath: string): {
  valid: boolean;
  checkedEntries: number;
  firstError?: AuditChainVerificationError | undefined;
} {
  const raw = readFileSync(filePath, 'utf8');
  const lines = raw.split(/\r?\n/);
  let expectedPrevHash = AUDIT_GENESIS_HASH;
  let expectedSeq = 1;
  let checkedEntries = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]?.trim() ?? '';
    if (!line) continue;

    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch (err) {
      return {
        valid: false,
        checkedEntries,
        firstError: {
          file: filePath,
          line: i + 1,
          reason: `Malformed JSON: ${err instanceof Error ? err.message : String(err)}`,
        },
      };
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        valid: false,
        checkedEntries,
        firstError: { file: filePath, line: i + 1, reason: 'Entry is not a JSON object.' },
      };
    }

    const entry = parsed as AuditLogEntry;
    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        checkedEntries,
        firstError: {
          file: filePath,
          line: i + 1,
          reason: `Sequence mismatch: expected ${expectedSeq}, got ${String(entry.seq)}.`,
        },
      };
    }

    if (entry.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        checkedEntries,
        firstError: {
          file: filePath,
          line: i + 1,
          reason: `prevHash mismatch: expected ${expectedPrevHash}, got ${String(entry.prevHash)}.`,
        },
      };
    }

    const { entryHash, ...unsigned } = entry;
    const recomputed = computeAuditEntryHash(unsigned);
    if (typeof entryHash !== 'string' || entryHash !== recomputed) {
      return {
        valid: false,
        checkedEntries,
        firstError: {
          file: filePath,
          line: i + 1,
          reason: `entryHash tamper detected: expected ${recomputed}, got ${String(entryHash)}.`,
        },
      };
    }

    expectedPrevHash = entryHash;
    expectedSeq += 1;
    checkedEntries += 1;
  }

  return { valid: true, checkedEntries };
}

/**
 * Verifies the SHA-256 hash chain for either a single `.jsonl` audit file
 * or an entire `<dataDir>/audit/` directory.
 */
export function verifyAuditChain(auditDirOrFile: string): AuditChainVerificationResult {
  const abs = resolve(auditDirOrFile);
  if (!existsSync(abs)) {
    return { valid: true, checkedFiles: 0, checkedEntries: 0 };
  }

  const st = statSync(abs);
  if (st.isFile()) {
    const res = verifySingleAuditFile(abs);
    return {
      valid: res.valid,
      checkedFiles: 1,
      checkedEntries: res.checkedEntries,
      ...(res.firstError !== undefined ? { firstError: res.firstError } : {}),
    };
  }

  const files = readdirSync(abs)
    .filter((f) => DAILY_AUDIT_FILE_RE.test(f))
    .sort();

  let totalEntries = 0;
  let checkedFiles = 0;
  for (const fname of files) {
    const full = join(abs, fname);
    const res = verifySingleAuditFile(full);
    checkedFiles += 1;
    totalEntries += res.checkedEntries;
    if (!res.valid) {
      return {
        valid: false,
        checkedFiles,
        checkedEntries: totalEntries,
        ...(res.firstError !== undefined ? { firstError: res.firstError } : {}),
      };
    }
  }

  return {
    valid: true,
    checkedFiles,
    checkedEntries: totalEntries,
  };
}

function readTailLinesFromFile(
  filePath: string,
  maxLines: number,
  maxBytes = 2 * 1024 * 1024,
): string[] {
  const st = statSync(filePath);
  if (!st.isFile() || st.size === 0) return [];
  const totalToRead = Math.min(st.size, maxBytes);
  const startOffset = st.size - totalToRead;
  const fd = openSync(filePath, 'r');
  try {
    const buf = Buffer.allocUnsafe(totalToRead);
    let bytesRead = 0;
    while (bytesRead < totalToRead) {
      const n = readSync(fd, buf, bytesRead, totalToRead - bytesRead, startOffset + bytesRead);
      if (n <= 0) break;
      bytesRead += n;
    }
    let text = buf.subarray(0, bytesRead).toString('utf8');
    if (startOffset > 0) {
      // Drop potentially split leading line when starting mid-file
      const firstNl = text.indexOf('\n');
      text = firstNl >= 0 ? text.slice(firstNl + 1) : '';
    }
    const nonEmpty = text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    return nonEmpty.slice(-maxLines);
  } finally {
    closeSync(fd);
  }
}

export function readAuditTail(auditDir: string, limit = 100): AuditLogEntry[] {
  const clampedLimit = Math.max(1, Math.min(500, Math.floor(limit)));
  const abs = resolve(auditDir);
  if (!existsSync(abs)) return [];

  const files = readdirSync(abs)
    .filter((f) => DAILY_AUDIT_FILE_RE.test(f))
    .sort()
    .reverse();

  const collected: AuditLogEntry[] = [];
  for (const fname of files) {
    if (collected.length >= clampedLimit) break;
    const remaining = clampedLimit - collected.length;
    const lines = readTailLinesFromFile(join(abs, fname), remaining + 8);
    for (let i = lines.length - 1; i >= 0; i -= 1) {
      const line = lines[i];
      if (!line) continue;
      try {
        collected.push(JSON.parse(line) as AuditLogEntry);
      } catch {
        // skip corrupt trailing partial line when tailing; verifyAuditChain catches corruption
      }
      if (collected.length >= clampedLimit) break;
    }
  }

  return collected.reverse();
}

export interface AuditLogOptions {
  readonly enabled?: boolean | undefined;
}

/**
 * Append-only SHA-256 hash-chained JSONL audit log stored under `<dataDir>/audit/YYYY-MM-DD.jsonl`.
 * Can be disabled via `enabled: false` (defaults to `true`).
 */
export class AuditLog {
  readonly auditDir: string;
  readonly #hostId: string;
  #enabled: boolean;
  #dirPrepared = false;
  #currentDay: string | null = null;
  #lastSeq = 0;
  #lastHash = AUDIT_GENESIS_HASH;

  constructor(dataDir: string, hostId: string, opts: AuditLogOptions = {}) {
    this.auditDir = join(resolve(dataDir), 'audit');
    this.#hostId = hostId;
    this.#enabled = opts.enabled !== false;
    if (this.#enabled) {
      ensureOwnerOnlyDir(this.auditDir);
      this.#dirPrepared = true;
    }
  }

  isEnabled(): boolean {
    return this.#enabled;
  }

  setEnabled(enabled: boolean): void {
    this.#enabled = enabled;
    if (this.#enabled && !this.#dirPrepared) {
      ensureOwnerOnlyDir(this.auditDir);
      this.#dirPrepared = true;
    }
  }

  #syncDayState(dayStamp: string): string {
    if (!this.#dirPrepared) {
      ensureOwnerOnlyDir(this.auditDir);
      this.#dirPrepared = true;
    }
    const filePath = join(this.auditDir, `${dayStamp}.jsonl`);
    if (this.#currentDay === dayStamp) {
      return filePath;
    }

    this.#currentDay = dayStamp;
    this.#lastSeq = 0;
    this.#lastHash = AUDIT_GENESIS_HASH;

    if (existsSync(filePath)) {
      const lines = readTailLinesFromFile(filePath, 16, 256 * 1024);
      for (let i = lines.length - 1; i >= 0; i -= 1) {
        const line = lines[i];
        if (!line) continue;
        try {
          const last = JSON.parse(line) as Partial<AuditLogEntry>;
          if (typeof last.seq === 'number' && typeof last.entryHash === 'string') {
            this.#lastSeq = last.seq;
            this.#lastHash = last.entryHash;
            break;
          }
        } catch {
          // Skip a partial/corrupt trailing line after crash and continue backward to the last intact entry
          continue;
        }
      }
    }

    return filePath;
  }

  append(input: AuditEntryInput): AuditLogEntry {
    const timestamp = input.timestamp ?? new Date().toISOString();

    if (!this.#enabled) {
      const unsigned: UnsignedAuditEntry = {
        seq: 0,
        timestamp,
        hostId: this.#hostId,
        ...(input.sessionId !== undefined ? { sessionId: input.sessionId } : {}),
        event: input.event,
        ...(input.effectiveMode !== undefined ? { effectiveMode: input.effectiveMode } : {}),
        ...(input.decision !== undefined ? { decision: input.decision } : {}),
        ...(input.actor !== undefined ? { actor: input.actor } : {}),
        details: input.details ?? {},
        prevHash: AUDIT_GENESIS_HASH,
      };
      return {
        ...unsigned,
        entryHash: computeAuditEntryHash(unsigned),
      };
    }

    const dayStamp = utcDateStamp(timestamp);
    const filePath = this.#syncDayState(dayStamp);
    const isNewFile = !existsSync(filePath);

    const seq = this.#lastSeq + 1;
    const prevHash = this.#lastHash;

    const unsigned: UnsignedAuditEntry = {
      seq,
      timestamp,
      hostId: this.#hostId,
      ...(input.sessionId !== undefined ? { sessionId: input.sessionId } : {}),
      event: input.event,
      ...(input.effectiveMode !== undefined ? { effectiveMode: input.effectiveMode } : {}),
      ...(input.decision !== undefined ? { decision: input.decision } : {}),
      ...(input.actor !== undefined ? { actor: input.actor } : {}),
      details: input.details ?? {},
      prevHash,
    };

    const entryHash = computeAuditEntryHash(unsigned);
    const entry: AuditLogEntry = {
      ...unsigned,
      entryHash,
    };

    appendFileSync(filePath, `${JSON.stringify(entry)}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    if (isNewFile) {
      hardenOwnerOnlyAcl(filePath, false);
    }

    this.#lastSeq = seq;
    this.#lastHash = entryHash;
    return entry;
  }

  readTail(limit = 100): AuditLogEntry[] {
    return readAuditTail(this.auditDir, limit);
  }

  verifyChain(filePath?: string): AuditChainVerificationResult {
    return verifyAuditChain(filePath ?? this.auditDir);
  }
}
