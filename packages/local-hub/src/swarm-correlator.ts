import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  openSync,
  readdirSync,
  readSync,
  realpathSync,
  statSync,
  watch,
  type FSWatcher,
} from 'node:fs';
import { homedir, hostname } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import type {
  EventEnvelope,
  LandingMode,
  RemoteBoardViewerDoc,
  RemoteBoardViewerMember,
  RemoteBoardViewerMessage,
  RemoteSessionState,
  SessionStreamEntry,
  SessionStreamEntryType,
  SwarmBoardSummarySnapshot,
  SwarmCouncilMode,
  SwarmDelegationEdge,
  SwarmLandingStatus,
  SwarmLocalBoardPost,
  SwarmLocalChannelSummary,
  SwarmRegistryEntry,
  SwarmWorkstreamSnapshot,
  SwarmWorkstreamThread,
  SwarmWorkstreamWorker,
  TransportKind,
} from '@ag-remote/protocol';

export const MAX_SWARM_JSON_BYTES = 64 * 1024; // 64 KiB hard cap per JSON file
export const MAX_SWARM_BOARD_TAIL_BYTES = 64 * 1024; // 64 KiB tail window for board.jsonl viewer messages
export const MAX_SWARM_BOARD_SCAN_BYTES = 8 * 1024 * 1024; // 8 MiB hard cap for bounded chunked completion scan
export const DEFAULT_STALE_LOCAL_WORKING_MS = 24 * 60 * 60 * 1000; // 24h guard for abandoned local wake_mode='working'
export const MAX_LOCAL_BOARD_POSTS = 200; // Bounded snapshot tail of board.jsonl posts
const MAX_SWARM_BOARD_SCAN_LINE_BYTES = 64 * 1024; // 64 KiB per-line carry cap during streaming/tail scan
const BOARD_SCAN_CHUNK_BYTES = 64 * 1024; // 64 KiB fixed chunk size for streaming board scan
const MAX_INCREMENTAL_READ_PER_TICK_BYTES = 512 * 1024; // 512 KiB/tick incremental read cap
const MAX_BOARD_MSG_TEXT_CHARS = 4096;
const MAX_BOARD_TAIL_CACHE = 64;
const MAX_WATCHED_SIGNATURES = 128;
const MAX_DEBOUNCE_TIMERS = 64;
const WATCH_POLL_COALESCE_MS = 150;
export const DEFAULT_SWARM_WATCH_DEBOUNCE_MS = 250;
export const DEFAULT_SWARM_WATCH_POLL_INTERVAL_MS = 2000;
export const DEFAULT_SESSION_STREAM_MAX_ENTRIES = 500;
export const DEFAULT_SESSION_STREAM_MAX_BYTES = 512 * 1024; // 512 KiB per active session

export type LocalBoardMemberOutcome = 'done' | 'failed';

export interface LocalBoardMemberOutcomeRecord {
  readonly seq: number;
  readonly outcome: LocalBoardMemberOutcome;
}

// Strictly disjoint character classes (@, identifier, separator) guarantee O(N) linear matching (zero ReDoS).
const BOARD_DONE_POST_RE =
  /^\s*(?:@[a-zA-Z0-9._-]+[,;:\s]+)*(?:\*\*|\*|`|_)?\[done\](?:\*\*|\*|`|_)?(?=$|[\s:,.–—\-!])/i;
const BOARD_FAILED_POST_RE =
  /^\s*(?:@[a-zA-Z0-9._-]+[,;:\s]+)*(?:\*\*|\*|`|_)?\[(?:failed|error|aborted)\](?:\*\*|\*|`|_)?(?=$|[\s:,.–—\-!])/i;

const SWARM_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const V1_REALM_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const V1_ACTOR_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}(?:@[A-Za-z0-9][A-Za-z0-9_.-]{0,63})?$/;
const V1_LEAF_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;

function openReadOnlyNoFollow(fileReal: string): number {
  const flags =
    constants.O_RDONLY |
    (process.platform !== 'win32' && typeof constants.O_NOFOLLOW === 'number'
      ? constants.O_NOFOLLOW
      : 0);
  return openSync(fileReal, flags);
}

function setBoundedMapEntry<K, V>(
  map: Map<K, V>,
  key: K,
  value: V,
  maxSize: number,
  onEvict?: (evictedValue: V) => void,
): void {
  if (!map.has(key)) {
    while (map.size >= maxSize) {
      const oldest = map.keys().next().value;
      if (oldest === undefined) break;
      const evicted = map.get(oldest);
      map.delete(oldest);
      if (evicted !== undefined) onEvict?.(evicted);
    }
  }
  map.set(key, value);
}

export type SwarmContainmentErrorCode =
  | 'INVALID_SWARM_ID'
  | 'PATH_TRAVERSAL'
  | 'SYMLINK_ESCAPE'
  | 'FILE_TOO_LARGE'
  | 'NOT_A_FILE';

export class SwarmContainmentError extends Error {
  readonly code: SwarmContainmentErrorCode;

  constructor(code: SwarmContainmentErrorCode, message: string) {
    super(message);
    this.name = 'SwarmContainmentError';
    this.code = code;
  }
}

/**
 * Validates a local swarmId: either a flat UUID/safe-ID segment (`<= 64` chars)
 * or a remote-qualified `v1/<realm>/<actor>/<leaf>` path (`<= 128` chars) matching builtin `swarm_board`.
 * Strictly forbids `..`, `\`, `:`, NUL bytes, whitespace, leading `-`/`.`, or trailing `.`/`.lock`.
 */
export function validateSwarmId(swarmId: string): boolean {
  if (typeof swarmId !== 'string') return false;
  if (swarmId.length === 0 || swarmId.length > 128) return false;
  if (
    swarmId.includes('\0') ||
    swarmId.includes('\\') ||
    swarmId.includes('..') ||
    swarmId.includes(':') ||
    /\s/.test(swarmId)
  ) {
    return false;
  }
  if (swarmId.endsWith('/') || swarmId.endsWith('.') || swarmId.endsWith('.lock')) {
    return false;
  }
  if (!swarmId.includes('/')) {
    return swarmId.length <= 64 && SWARM_ID_RE.test(swarmId);
  }
  const parts = swarmId.split('/');
  if (parts.length !== 4 || parts[0] !== 'v1') return false;
  const [, realm, actor, leaf] = parts;
  if (!realm || !actor || !leaf) return false;
  if (actor.endsWith('.') || actor.endsWith('.lock')) return false;
  return V1_REALM_RE.test(realm) && V1_ACTOR_RE.test(actor) && V1_LEAF_RE.test(leaf);
}

export function assertValidSwarmId(swarmId: string): string {
  if (!validateSwarmId(swarmId)) {
    throw new SwarmContainmentError(
      'INVALID_SWARM_ID',
      `Invalid swarmId "${String(swarmId)}": must match safe UUID/ID segment without path separators or traversal.`,
    );
  }
  return swarmId;
}

export interface ResolveBrainDirsOptions {
  readonly brainDirs?: readonly string[] | undefined;
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly homeDir?: string | undefined;
}

/**
 * Resolves Antigravity `brain/` roots strictly read-only.
 * Honors explicit injectable `brainDirs` first (for isolated unit tests), then
 * `ANTIGRAVITY_SIDECAR_APP_DATA_DIR`, `ANTIGRAVITY_EXECUTABLE_DATA_DIR`,
 * and falls back to `~/.gemini/antigravity/brain`.
 */
export function resolveBrainDirs(opts: ResolveBrainDirsOptions = {}): string[] {
  if (opts.brainDirs !== undefined) {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const dir of opts.brainDirs) {
      const trimmed = dir.trim();
      if (!trimmed) continue;
      const abs = resolve(trimmed);
      const key = process.platform === 'win32' ? abs.toLowerCase() : abs;
      if (!seen.has(key)) {
        seen.add(key);
        out.push(abs);
      }
    }
    return out;
  }

  const env = opts.env ?? process.env;
  const home = opts.homeDir ?? homedir();
  const candidates: string[] = [];

  const sidecarAppData = env['ANTIGRAVITY_SIDECAR_APP_DATA_DIR']?.trim();
  if (sidecarAppData) {
    candidates.push(join(resolve(sidecarAppData), 'brain'));
  }

  const execDataDir = env['ANTIGRAVITY_EXECUTABLE_DATA_DIR']?.trim();
  if (execDataDir) {
    const resolvedExec = resolve(execDataDir);
    // Antigravity sets ANTIGRAVITY_EXECUTABLE_DATA_DIR to
    // `<appData>/sidecar_data/<plugin>/<sidecar>/data` for plugin sidecars.
    // Walk up past `sidecar_data` (matching native swarm_board) when present;
    // otherwise treat the path directly as an app-data root.
    let appDataRoot: string | null = null;
    for (let d = resolvedExec; d !== dirname(d); d = dirname(d)) {
      const leaf = process.platform === 'win32' ? basename(d).toLowerCase() : basename(d);
      if (leaf === 'sidecar_data') {
        appDataRoot = dirname(d);
        break;
      }
    }
    candidates.push(join(appDataRoot ?? resolvedExec, 'brain'));
  }

  if (candidates.length === 0) {
    candidates.push(join(resolve(home), '.gemini', 'antigravity', 'brain'));
  }

  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const c of candidates) {
    const key = process.platform === 'win32' ? c.toLowerCase() : c;
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(c);
    }
  }
  return deduped;
}

function isPathStrictlyInside(baseReal: string, targetReal: string): boolean {
  const baseNorm = process.platform === 'win32' ? baseReal.toLowerCase() : baseReal;
  const targetNorm = process.platform === 'win32' ? targetReal.toLowerCase() : targetReal;
  const rel = relative(baseNorm, targetNorm);
  if (!rel || rel === '.') return false;
  if (
    rel === '..' ||
    rel.startsWith(`..${sep}`) ||
    rel.startsWith('../') ||
    rel.startsWith('..\\')
  ) {
    return false;
  }
  if (isAbsolute(rel)) return false;
  return true;
}

function readBoundedFileUtf8(fileReal: string, maxBytes: number): { text: string; mtimeIso: string } {
  const fd = openReadOnlyNoFollow(fileReal);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new SwarmContainmentError(
        'NOT_A_FILE',
        `Swarm artifact path is not a regular file: ${fileReal}`,
      );
    }
    if (st.size > maxBytes) {
      throw new SwarmContainmentError(
        'FILE_TOO_LARGE',
        `Swarm JSON file exceeds ${maxBytes} byte limit (${st.size} bytes).`,
      );
    }
    const buf = Buffer.allocUnsafe(Math.min(st.size, maxBytes) + 1);
    let total = 0;
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, total);
      if (n <= 0) break;
      total += n;
      if (total > maxBytes) {
        throw new SwarmContainmentError(
          'FILE_TOO_LARGE',
          `Swarm JSON file exceeded ${maxBytes} byte cap during read.`,
        );
      }
    }
    return {
      text: buf.subarray(0, total).toString('utf8'),
      mtimeIso: st.mtime.toISOString(),
    };
  } finally {
    closeSync(fd);
  }
}

function readTailUtf8(fileReal: string, maxBytes: number): { text: string; truncated: boolean } {
  const fd = openReadOnlyNoFollow(fileReal);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new SwarmContainmentError(
        'NOT_A_FILE',
        `Swarm board path is not a regular file: ${fileReal}`,
      );
    }
    const startOffset = st.size > maxBytes ? st.size - maxBytes : 0;
    const toRead = st.size - startOffset;
    if (toRead <= 0) {
      return { text: '', truncated: false };
    }
    const buf = Buffer.allocUnsafe(toRead);
    let total = 0;
    while (total < toRead) {
      const n = readSync(fd, buf, total, toRead - total, startOffset + total);
      if (n <= 0) break;
      total += n;
    }
    return {
      text: buf.subarray(0, total).toString('utf8'),
      truncated: startOffset > 0,
    };
  } finally {
    closeSync(fd);
  }
}

/**
 * Strictly read-only bounded reader for a single JSON file inside
 * `<brainDir>/<swarmId>/.system_generated/swarm/<fileName>`.
 *
 * Enforces:
 * - `swarmId` validation (rejects `..`, `/`, `\`, etc.)
 * - `realpathSync` containment strictly inside `realpathSync(brainDir)`
 * - regular-file check and hard `maxBytes` cap (default 64 KiB)
 */
function resolveContainedSwarmSubdir(
  brainDir: string,
  swarmId: string,
): { readonly brainReal: string; readonly swarmDirReal: string } | null {
  assertValidSwarmId(swarmId);
  if (!existsSync(brainDir)) return null;

  const brainReal = realpathSync(brainDir);
  const segments = swarmId.split('/');
  let cursor = brainReal;
  for (const segment of segments) {
    cursor = join(cursor, segment);
    if (!existsSync(cursor)) return null;
    const cursorReal = realpathSync(cursor);
    if (!isPathStrictlyInside(brainReal, cursorReal)) {
      throw new SwarmContainmentError(
        'SYMLINK_ESCAPE',
        `Security refusal: swarm directory for "${swarmId}" escapes brain root.`,
      );
    }
    cursor = cursorReal;
  }

  const swarmDir = join(cursor, '.system_generated', 'swarm');
  if (!existsSync(swarmDir)) return null;
  const swarmDirReal = realpathSync(swarmDir);
  if (!isPathStrictlyInside(brainReal, swarmDirReal)) {
    throw new SwarmContainmentError(
      'SYMLINK_ESCAPE',
      `Security refusal: .system_generated/swarm for "${swarmId}" escapes brain root.`,
    );
  }
  return { brainReal, swarmDirReal };
}

export function readContainedSwarmJson(
  brainDir: string,
  swarmId: string,
  fileName: 'plan.json' | 'members.json',
  maxBytes: number = MAX_SWARM_JSON_BYTES,
): { readonly data: Record<string, unknown>; readonly mtimeIso: string } | null {
  const contained = resolveContainedSwarmSubdir(brainDir, swarmId);
  if (!contained) return null;
  const { brainReal, swarmDirReal } = contained;

  const targetPath = join(swarmDirReal, fileName);
  if (!existsSync(targetPath)) return null;
  const targetReal = realpathSync(targetPath);
  if (
    !isPathStrictlyInside(brainReal, targetReal) ||
    !isPathStrictlyInside(swarmDirReal, targetReal)
  ) {
    throw new SwarmContainmentError(
      'SYMLINK_ESCAPE',
      `Security refusal: "${fileName}" for swarm "${swarmId}" escapes swarm/brain root.`,
    );
  }

  const { text, mtimeIso } = readBoundedFileUtf8(targetReal, maxBytes);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new Error(
      `Malformed JSON in ${fileName} for swarm "${swarmId}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Expected JSON object in ${fileName} for swarm "${swarmId}".`);
  }
  return { data: parsed as Record<string, unknown>, mtimeIso };
}

export interface LocalPlanThreadRaw {
  readonly id: string;
  readonly title: string;
  readonly status?: 'queued' | 'active' | 'blocked' | 'review' | 'done' | 'failed' | undefined;
  readonly note?: string | undefined;
  readonly tasks: readonly string[];
}

export interface LocalPlanData {
  readonly title?: string | undefined;
  readonly line?: string | undefined;
  readonly tasks: Readonly<Record<string, string>>;
  readonly threads: readonly LocalPlanThreadRaw[];
}

export interface LocalMembersData {
  readonly title?: string | undefined;
  readonly members: Readonly<Record<string, Record<string, unknown>>>;
}

export interface LocalSwarmReadResult {
  readonly swarmId: string;
  readonly brainDir: string;
  readonly plan: LocalPlanData | null;
  readonly members: LocalMembersData | null;
  readonly boardMessages: readonly RemoteBoardViewerMessage[];
  readonly localBoardPosts: readonly SwarmLocalBoardPost[];
  readonly localChannels: readonly SwarmLocalChannelSummary[];
  readonly boardHeadSeq: number;
  readonly boardMemberOutcomes: Readonly<Record<string, LocalBoardMemberOutcomeRecord>>;
  readonly hasBoardFile: boolean;
  readonly updatedAt: string;
}

const VALID_THREAD_STATUSES = new Set([
  'queued',
  'active',
  'blocked',
  'review',
  'done',
  'failed',
]);

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isSafeRecordKey(key: string): boolean {
  return key.length > 0 && !FORBIDDEN_PROTO_KEYS.has(key);
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

function asNonEmptyString(value: unknown, maxLen = 256): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  return trimmed.length > maxLen ? trimmed.slice(0, maxLen) : trimmed;
}

function normalizeIsoTimestamp(value: unknown, fallbackIso: string): string {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed.length >= 10 && trimmed.length <= 64) {
      return trimmed;
    }
  }
  return fallbackIso;
}

function parsePlanJson(raw: Record<string, unknown>): LocalPlanData {
  const goal = asRecord(raw['goal']);
  const title = asNonEmptyString(goal?.['title'] ?? raw['title'], 256);
  const line = asNonEmptyString(goal?.['line'] ?? raw['line'], 512);

  const tasks: Record<string, string> = {};
  const rawTasks = asRecord(raw['tasks']);
  if (rawTasks) {
    for (const [k, v] of Object.entries(rawTasks)) {
      const trimmedKey = k.trim();
      const desc = asNonEmptyString(v, 512);
      if (isSafeRecordKey(trimmedKey) && desc) {
        tasks[trimmedKey] = desc;
      }
    }
  }

  const threads: LocalPlanThreadRaw[] = [];
  const rawThreads = Array.isArray(raw['threads']) ? raw['threads'] : [];
  for (let idx = 0; idx < rawThreads.length; idx += 1) {
    const item = asRecord(rawThreads[idx]);
    if (!item) continue;
    const id = asNonEmptyString(item['id'] ?? item['threadId'], 128) ?? `thread-${idx + 1}`;
    const tTitle = asNonEmptyString(item['title'], 256) ?? id;
    const rawStatus = asNonEmptyString(item['status'] ?? item['state'], 32);
    const status =
      rawStatus && VALID_THREAD_STATUSES.has(rawStatus)
        ? (rawStatus as LocalPlanThreadRaw['status'])
        : undefined;
    const note = asNonEmptyString(item['note'] ?? item['goal'], 1024);

    const taskCandidates =
      Array.isArray(item['tasks'])
        ? item['tasks']
        : Array.isArray(item['owners'])
          ? item['owners']
          : Array.isArray(item['workers'])
            ? item['workers']
            : Array.isArray(item['members'])
              ? item['members']
              : [];
    const threadTasks: string[] = [];
    for (const entry of taskCandidates) {
      const name = asNonEmptyString(entry, 128);
      if (name && !threadTasks.includes(name)) {
        threadTasks.push(name);
      }
    }

    threads.push({
      id,
      title: tTitle,
      ...(status !== undefined ? { status } : {}),
      ...(note !== undefined ? { note } : {}),
      tasks: threadTasks,
    });
  }

  return {
    ...(title !== undefined ? { title } : {}),
    ...(line !== undefined ? { line } : {}),
    tasks,
    threads,
  };
}

function parseMembersJson(raw: Record<string, unknown>): LocalMembersData {
  const title = asNonEmptyString(raw['title'], 256);
  const rawMembers = asRecord(raw['members']) ?? {};
  const members: Record<string, Record<string, unknown>> = {};
  for (const [name, val] of Object.entries(rawMembers)) {
    const trimmedName = name.trim();
    const rec = asRecord(val);
    if (isSafeRecordKey(trimmedName) && rec) {
      members[trimmedName] = rec;
    }
  }
  return {
    ...(title !== undefined ? { title } : {}),
    members,
  };
}

function recordBoardMemberOutcome(
  outcomesByAgent: Map<string, LocalBoardMemberOutcomeRecord>,
  seq: number,
  agent: string,
  msgText: string,
): void {
  if (!isSafeRecordKey(agent)) return;
  const prev = outcomesByAgent.get(agent);
  if (prev && seq < prev.seq) return;
  if (BOARD_DONE_POST_RE.test(msgText)) {
    outcomesByAgent.set(agent, { seq, outcome: 'done' });
  } else if (BOARD_FAILED_POST_RE.test(msgText)) {
    outcomesByAgent.set(agent, { seq, outcome: 'failed' });
  }
}

function scanBoardMemberOutcomesChunked(
  boardReal: string,
  maxScanBytes: number = MAX_SWARM_BOARD_SCAN_BYTES,
): {
  readonly memberOutcomes: Readonly<Record<string, LocalBoardMemberOutcomeRecord>>;
  readonly headSeq: number;
} {
  const outcomesByAgent = new Map<string, LocalBoardMemberOutcomeRecord>();
  let headSeq = 0;
  const fd = openReadOnlyNoFollow(boardReal);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new SwarmContainmentError(
        'NOT_A_FILE',
        `Swarm board path is not a regular file: ${boardReal}`,
      );
    }
    if (st.size <= 0) return { memberOutcomes: {}, headSeq: 0 };

    const startOffset = st.size > maxScanBytes ? st.size - maxScanBytes : 0;
    let dropFirstPartialLine = startOffset > 0;
    let position = startOffset;
    const endOffset = st.size;
    const chunkBuf = Buffer.allocUnsafe(BOARD_SCAN_CHUNK_BYTES);
    const decoder = new StringDecoder('utf8');
    let carry = '';
    let droppingOversizedLine = false;

    const processLine = (rawLine: string): void => {
      if (dropFirstPartialLine) {
        dropFirstPartialLine = false;
        return;
      }
      const trimmed = rawLine.trim();
      if (!trimmed) return;
      try {
        const obj = asRecord(JSON.parse(trimmed));
        if (!obj) return;
        const seq = obj['seq'];
        const agent = asNonEmptyString(obj['agent'], 128);
        const rawText = typeof obj['text'] === 'string' ? obj['text'] : undefined;
        const msgText = rawText !== undefined ? rawText.slice(0, MAX_BOARD_MSG_TEXT_CHARS) : undefined;
        if (
          typeof seq !== 'number' ||
          !Number.isInteger(seq) ||
          seq < 0 ||
          !agent ||
          msgText === undefined
        ) {
          return;
        }
        if (seq > headSeq) headSeq = seq;
        recordBoardMemberOutcome(outcomesByAgent, seq, agent, msgText);
      } catch {
        // skip malformed NDJSON line
      }
    };

    while (position < endOffset) {
      const toRead = Math.min(BOARD_SCAN_CHUNK_BYTES, endOffset - position);
      const bytesRead = readSync(fd, chunkBuf, 0, toRead, position);
      if (bytesRead <= 0) break;
      position += bytesRead;
      const textChunk = decoder.write(chunkBuf.subarray(0, bytesRead));
      let cursor = 0;
      while (cursor < textChunk.length) {
        const nlIdx = textChunk.indexOf('\n', cursor);
        if (nlIdx < 0) {
          const piece = textChunk.slice(cursor);
          if (!droppingOversizedLine) {
            if (carry.length + piece.length > MAX_SWARM_BOARD_SCAN_LINE_BYTES) {
              carry = '';
              droppingOversizedLine = true;
            } else {
              carry += piece;
            }
          }
          break;
        }
        const piece = textChunk.slice(cursor, nlIdx);
        cursor = nlIdx + 1;
        if (droppingOversizedLine) {
          droppingOversizedLine = false;
          carry = '';
          dropFirstPartialLine = false;
          continue;
        }
        if (carry.length + piece.length > MAX_SWARM_BOARD_SCAN_LINE_BYTES) {
          carry = '';
          dropFirstPartialLine = false;
          continue;
        }
        const line = carry + piece;
        carry = '';
        processLine(line);
      }
    }

    const trailing = decoder.end();
    if (!droppingOversizedLine && carry.length + trailing.length <= MAX_SWARM_BOARD_SCAN_LINE_BYTES) {
      const finalLine = carry + trailing;
      if (finalLine.length > 0) {
        processLine(finalLine);
      }
    }
  } finally {
    closeSync(fd);
  }

  const out: Record<string, LocalBoardMemberOutcomeRecord> = {};
  for (const [agent, info] of outcomesByAgent.entries()) {
    out[agent] = info;
  }
  return { memberOutcomes: out, headSeq };
}

interface BoardChannelAccum {
  readonly name: string;
  topic?: string | undefined;
  archived?: boolean | undefined;
  readonly agents: Set<string>;
}

function normalizeChannelName(raw: unknown): string | undefined {
  const s = asNonEmptyString(raw, 128);
  if (!s) return undefined;
  const stripped = s.startsWith('#') ? s.slice(1).trim() : s;
  return stripped.length > 0 ? stripped : undefined;
}

function sanitizeControlRecord(raw: unknown): Record<string, unknown> | undefined {
  const obj = asRecord(raw);
  if (!obj) return undefined;
  const out: Record<string, unknown> = {};
  let count = 0;
  for (const [k, v] of Object.entries(obj)) {
    if (!isSafeRecordKey(k)) continue;
    if (count >= 16) break;
    if (
      typeof v === 'string' ||
      typeof v === 'number' ||
      typeof v === 'boolean' ||
      v === null
    ) {
      out[k] = typeof v === 'string' && v.length > 1024 ? v.slice(0, 1024) : v;
      count += 1;
    }
  }
  return count > 0 ? out : undefined;
}

function parseBoardPostObject(
  obj: Record<string, unknown>,
  fallbackTime: string,
): SwarmLocalBoardPost | null {
  const seq = obj['seq'];
  const agent = asNonEmptyString(obj['agent'], 128);
  const rawText = typeof obj['text'] === 'string' ? obj['text'] : undefined;
  const msgText = rawText !== undefined ? rawText.slice(0, MAX_BOARD_MSG_TEXT_CHARS) : undefined;
  if (
    typeof seq !== 'number' ||
    !Number.isInteger(seq) ||
    seq < 0 ||
    !agent ||
    msgText === undefined
  ) {
    return null;
  }
  const time = normalizeIsoTimestamp(obj['time'], fallbackTime);
  const channel = normalizeChannelName(obj['channel']);
  const control = sanitizeControlRecord(obj['control']);
  return {
    seq,
    agent,
    text: msgText,
    time,
    ...(channel !== undefined ? { channel } : {}),
    ...(control !== undefined ? { control } : {}),
  };
}

function applyPostToChannelMap(
  channelMap: Map<string, BoardChannelAccum>,
  post: SwarmLocalBoardPost,
): void {
  const ensureChannel = (name: string): BoardChannelAccum => {
    let entry = channelMap.get(name);
    if (!entry) {
      entry = { name, agents: new Set<string>() };
      channelMap.set(name, entry);
    }
    return entry;
  };

  if (post.control) {
    const op = asNonEmptyString(post.control['op'], 32);
    const ctrlChannel = normalizeChannelName(post.control['channel'] ?? post.channel);
    if (ctrlChannel) {
      const entry = ensureChannel(ctrlChannel);
      if (op === 'create') {
        const topic = asNonEmptyString(post.control['topic'], 1024);
        if (topic !== undefined) entry.topic = topic;
        entry.archived = false;
        entry.agents.add(post.agent);
      } else if (op === 'archive') {
        entry.archived = true;
      } else if (op === 'unarchive') {
        entry.archived = false;
      } else if (op === 'topic') {
        const topic = asNonEmptyString(post.control['topic'], 1024);
        if (topic !== undefined) entry.topic = topic;
      }
      return;
    }
  }

  const channelName = post.channel ?? 'general';
  const entry = ensureChannel(channelName);
  entry.agents.add(post.agent);
}

function finalizeChannels(
  channelMap: Map<string, BoardChannelAccum>,
): SwarmLocalChannelSummary[] {
  const out: SwarmLocalChannelSummary[] = [];
  for (const entry of channelMap.values()) {
    out.push({
      name: entry.name,
      ...(entry.topic !== undefined ? { topic: entry.topic } : {}),
      ...(entry.archived !== undefined ? { archived: entry.archived } : {}),
      memberCount: entry.agents.size,
    });
  }
  out.sort((a, b) => {
    if (a.name === 'general' && b.name !== 'general') return -1;
    if (b.name === 'general' && a.name !== 'general') return 1;
    return a.name.localeCompare(b.name);
  });
  return out;
}

function toViewerMessage(post: SwarmLocalBoardPost): RemoteBoardViewerMessage {
  return {
    seq: post.seq,
    agent: post.agent,
    text: post.text,
    time: post.time,
    ...(post.channel !== undefined ? { channel: post.channel } : {}),
  };
}

function readContainedBoardMessages(
  brainDir: string,
  swarmId: string,
  maxTailBytes: number = MAX_SWARM_BOARD_TAIL_BYTES,
  maxScanBytes: number = MAX_SWARM_BOARD_SCAN_BYTES,
): {
  readonly messages: RemoteBoardViewerMessage[];
  readonly localBoardPosts: SwarmLocalBoardPost[];
  readonly localChannels: SwarmLocalChannelSummary[];
  readonly headSeq: number;
  readonly memberOutcomes: Readonly<Record<string, LocalBoardMemberOutcomeRecord>>;
  readonly exists: boolean;
  readonly mtimeIso?: string | undefined;
} {
  const contained = resolveContainedSwarmSubdir(brainDir, swarmId);
  if (!contained) {
    return {
      messages: [],
      localBoardPosts: [],
      localChannels: [],
      headSeq: 0,
      memberOutcomes: {},
      exists: false,
    };
  }
  const { brainReal, swarmDirReal } = contained;

  const boardPath = join(swarmDirReal, 'board.jsonl');
  if (!existsSync(boardPath)) {
    return {
      messages: [],
      localBoardPosts: [],
      localChannels: [],
      headSeq: 0,
      memberOutcomes: {},
      exists: false,
    };
  }
  const boardReal = realpathSync(boardPath);
  if (
    !isPathStrictlyInside(brainReal, boardReal) ||
    !isPathStrictlyInside(swarmDirReal, boardReal)
  ) {
    throw new SwarmContainmentError(
      'SYMLINK_ESCAPE',
      `Security refusal: board.jsonl for swarm "${swarmId}" escapes swarm/brain root.`,
    );
  }

  const st = statSync(boardReal);
  const { text, truncated } = readTailUtf8(boardReal, maxTailBytes);
  const rawLines = text.split(/\r?\n/);
  // If we sliced into the middle of the file, drop the likely-incomplete first line.
  const startIdx = truncated && rawLines.length > 1 ? 1 : 0;
  const fallbackTime = st.mtime.toISOString();
  const parsedPosts: SwarmLocalBoardPost[] = [];
  const channelMap = new Map<string, BoardChannelAccum>();

  for (let i = startIdx; i < rawLines.length; i += 1) {
    const line = rawLines[i]!.trim();
    if (!line || Buffer.byteLength(line, 'utf8') > MAX_SWARM_BOARD_SCAN_LINE_BYTES) continue;
    try {
      const obj = asRecord(JSON.parse(line));
      if (!obj) continue;
      const post = parseBoardPostObject(obj, fallbackTime);
      if (!post) continue;
      parsedPosts.push(post);
      applyPostToChannelMap(channelMap, post);
    } catch {
      // skip malformed NDJSON line
    }
  }

  parsedPosts.sort((a, b) => a.seq - b.seq);
  const boundedPosts =
    parsedPosts.length > MAX_LOCAL_BOARD_POSTS
      ? parsedPosts.slice(-MAX_LOCAL_BOARD_POSTS)
      : parsedPosts;
  const messages: RemoteBoardViewerMessage[] = boundedPosts.map(toViewerMessage);
  let headSeq = boundedPosts.reduce((max, m) => (m.seq > max ? m.seq : max), 0);

  let memberOutcomes: Readonly<Record<string, LocalBoardMemberOutcomeRecord>>;
  if (truncated) {
    const scanned = scanBoardMemberOutcomesChunked(boardReal, maxScanBytes);
    memberOutcomes = scanned.memberOutcomes;
    if (scanned.headSeq > headSeq) headSeq = scanned.headSeq;
  } else {
    const outcomesByAgent = new Map<string, LocalBoardMemberOutcomeRecord>();
    for (const msg of boundedPosts) {
      recordBoardMemberOutcome(outcomesByAgent, msg.seq, msg.agent, msg.text);
    }
    const out: Record<string, LocalBoardMemberOutcomeRecord> = {};
    for (const [agent, info] of outcomesByAgent.entries()) {
      out[agent] = info;
    }
    memberOutcomes = out;
  }

  return {
    messages,
    localBoardPosts: boundedPosts,
    localChannels: finalizeChannels(channelMap),
    headSeq,
    memberOutcomes,
    exists: true,
    mtimeIso: fallbackTime,
  };
}

/**
 * Reads local Antigravity swarm metadata (`plan.json`, `members.json`, and optional `board.jsonl`)
 * strictly read-only with path/symlink/size containment.
 */
export function readLocalSwarmData(
  swarmId: string,
  opts: ResolveBrainDirsOptions & { readonly maxJsonBytes?: number | undefined } = {},
): LocalSwarmReadResult | null {
  assertValidSwarmId(swarmId);
  const maxBytes = opts.maxJsonBytes ?? MAX_SWARM_JSON_BYTES;
  const brainDirs = resolveBrainDirs(opts);

  for (const brainDir of brainDirs) {
    if (!existsSync(brainDir)) continue;
    const planRaw = readContainedSwarmJson(brainDir, swarmId, 'plan.json', maxBytes);
    const membersRaw = readContainedSwarmJson(brainDir, swarmId, 'members.json', maxBytes);
    const board = readContainedBoardMessages(brainDir, swarmId, MAX_SWARM_BOARD_TAIL_BYTES);

    if (!planRaw && !membersRaw && !board.exists) {
      continue;
    }

    const timestamps = [planRaw?.mtimeIso, membersRaw?.mtimeIso, board.mtimeIso].filter(
      (t): t is string => typeof t === 'string' && t.length > 0,
    );
    timestamps.sort();
    const updatedAt = timestamps[timestamps.length - 1] ?? new Date().toISOString();

    return {
      swarmId,
      brainDir,
      plan: planRaw ? parsePlanJson(planRaw.data) : null,
      members: membersRaw ? parseMembersJson(membersRaw.data) : null,
      boardMessages: board.messages,
      localBoardPosts: board.localBoardPosts,
      localChannels: board.localChannels,
      boardHeadSeq: board.headSeq,
      boardMemberOutcomes: board.memberOutcomes,
      hasBoardFile: board.exists,
      updatedAt,
    };
  }

  return null;
}

/**
 * Discovers valid local swarm IDs (both flat `<uuid>` and `v1/<realm>/<actor>/<leaf>`)
 * present under `brainDirs` (strictly read-only, skipping invalid/escaped dirs).
 */
export function discoverLocalSwarmIds(opts: ResolveBrainDirsOptions = {}): string[] {
  const brainDirs = resolveBrainDirs(opts);
  const found = new Set<string>();

  const hasValidSwarmDir = (brainReal: string, candidateReal: string): boolean => {
    const swarmDir = join(candidateReal, '.system_generated', 'swarm');
    if (!existsSync(swarmDir)) return false;
    const swarmDirReal = realpathSync(swarmDir);
    if (!isPathStrictlyInside(brainReal, swarmDirReal)) return false;
    return (
      existsSync(join(swarmDirReal, 'members.json')) ||
      existsSync(join(swarmDirReal, 'plan.json')) ||
      existsSync(join(swarmDirReal, 'board.jsonl'))
    );
  };

  for (const brainDir of brainDirs) {
    if (!existsSync(brainDir)) continue;
    let brainReal: string;
    try {
      brainReal = realpathSync(brainDir);
    } catch {
      continue;
    }

    let entries;
    try {
      entries = readdirSync(brainReal, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const ent of entries) {
      if (!ent.isDirectory() && !ent.isSymbolicLink()) continue;

      if (ent.name === 'v1') {
        try {
          const v1Real = realpathSync(join(brainReal, 'v1'));
          if (!isPathStrictlyInside(brainReal, v1Real)) continue;
          const realms = readdirSync(v1Real, { withFileTypes: true });
          for (const realmEnt of realms) {
            if (!realmEnt.isDirectory() && !realmEnt.isSymbolicLink()) continue;
            if (!V1_REALM_RE.test(realmEnt.name)) continue;
            try {
              const realmReal = realpathSync(join(v1Real, realmEnt.name));
              if (!isPathStrictlyInside(brainReal, realmReal)) continue;
              const actors = readdirSync(realmReal, { withFileTypes: true });
              for (const actorEnt of actors) {
                if (!actorEnt.isDirectory() && !actorEnt.isSymbolicLink()) continue;
                if (!V1_ACTOR_RE.test(actorEnt.name)) continue;
                try {
                  const actorReal = realpathSync(join(realmReal, actorEnt.name));
                  if (!isPathStrictlyInside(brainReal, actorReal)) continue;
                  const leaves = readdirSync(actorReal, { withFileTypes: true });
                  for (const leafEnt of leaves) {
                    if (!leafEnt.isDirectory() && !leafEnt.isSymbolicLink()) continue;
                    const fullId = `v1/${realmEnt.name}/${actorEnt.name}/${leafEnt.name}`;
                    if (!validateSwarmId(fullId)) continue;
                    try {
                      const leafReal = realpathSync(join(actorReal, leafEnt.name));
                      if (!isPathStrictlyInside(brainReal, leafReal)) continue;
                      if (hasValidSwarmDir(brainReal, leafReal)) {
                        found.add(fullId);
                      }
                    } catch {
                      // skip unreadable or broken symlink entries
                    }
                  }
                } catch {
                  // skip unreadable v1 actor subtree
                }
              }
            } catch {
              // skip unreadable v1 realm subtree
            }
          }
        } catch {
          // skip unreadable v1 subtree
        }
        continue;
      }

      if (!validateSwarmId(ent.name)) continue;
      try {
        const candidateReal = realpathSync(join(brainReal, ent.name));
        if (!isPathStrictlyInside(brainReal, candidateReal)) continue;
        if (hasValidSwarmDir(brainReal, candidateReal)) {
          found.add(ent.name);
        }
      } catch {
        // skip unreadable or broken symlink entries
      }
    }
  }

  return [...found].sort();
}

// ---------------------------------------------------------------------------
// Bounded Per-Session Live Stream Ring Buffer (<= 500 entries, <= 512 KiB)
// ---------------------------------------------------------------------------

const STREAM_ENTRY_TYPES = new Set<SessionStreamEntryType>([
  'turn.delta',
  'turn.tool_call',
  'turn.diff',
  'turn.started',
  'turn.completed',
  'turn.failed',
  'turn.cancelled',
  'approval.requested',
  'approval.resolved',
]);

export function eventEnvelopeToStreamEntry(ev: EventEnvelope): SessionStreamEntry | null {
  if (!ev.sessionId) return null;
  if (!STREAM_ENTRY_TYPES.has(ev.type as SessionStreamEntryType)) return null;

  const type = ev.type as SessionStreamEntryType;
  const payload = asRecord(ev.payload) ?? {};
  const turnId =
    asNonEmptyString(ev.turnId, 128) ?? asNonEmptyString(payload['turnId'], 128);

  const base: {
    eventSeq: number;
    timestamp: string;
    type: SessionStreamEntryType;
    turnId?: string;
    channel?: 'thought' | 'message';
    text?: string;
    toolName?: string;
    toolStatus?: string;
    sourceAgent?: 'primary' | 'subagent';
    subagentId?: string;
    summary?: string;
    path?: string;
    diff?: string;
  } = {
    eventSeq: ev.eventSeq,
    timestamp: ev.timestamp,
    type,
    ...(turnId !== undefined ? { turnId } : {}),
  };

  switch (type) {
    case 'turn.delta': {
      const ch = payload['channel'];
      if (ch === 'thought' || ch === 'message') {
        base.channel = ch;
      }
      if (typeof payload['text'] === 'string') {
        base.text = payload['text'];
      }
      break;
    }
    case 'turn.tool_call': {
      const toolName = asNonEmptyString(payload['toolName'], 128);
      const toolStatus = asNonEmptyString(payload['status'] ?? payload['toolStatus'], 64);
      const summary = asNonEmptyString(payload['summary'], 1024);
      const subagentId = asNonEmptyString(payload['subagentId'], 128);
      const sourceAgent =
        payload['sourceAgent'] === 'subagent' || subagentId !== undefined
          ? 'subagent'
          : payload['sourceAgent'] === 'primary'
            ? 'primary'
            : undefined;
      if (toolName !== undefined) base.toolName = toolName;
      if (toolStatus !== undefined) base.toolStatus = toolStatus;
      if (sourceAgent !== undefined) base.sourceAgent = sourceAgent;
      if (subagentId !== undefined) base.subagentId = subagentId;
      if (summary !== undefined) base.summary = summary;
      break;
    }
    case 'turn.diff': {
      const filePath = asNonEmptyString(payload['path'], 4096);
      if (filePath !== undefined) base.path = filePath;
      if (typeof payload['diff'] === 'string') base.diff = payload['diff'];
      break;
    }
    case 'turn.started':
      break;
    case 'turn.completed': {
      const stopReason = asNonEmptyString(payload['stopReason'], 1024);
      if (stopReason !== undefined) base.summary = stopReason;
      const snap = asRecord(payload['snapshot']);
      const text =
        typeof payload['text'] === 'string'
          ? payload['text']
          : typeof snap?.['text'] === 'string'
            ? snap['text']
            : undefined;
      if (text !== undefined && text.length > 0) {
        base.text = text.length > 4096 ? `${text.slice(0, 4096)}...` : text;
      }
      break;
    }
    case 'turn.failed': {
      const errMsg = asNonEmptyString(payload['error'], 1024);
      if (errMsg !== undefined) base.summary = errMsg;
      break;
    }
    case 'turn.cancelled': {
      const reason = asNonEmptyString(payload['reason'], 1024);
      if (reason !== undefined) base.summary = reason;
      break;
    }
    case 'approval.requested':
    case 'approval.resolved': {
      const apr = asRecord(payload['approval']);
      const toolName = asNonEmptyString(apr?.['toolName'] ?? payload['toolName'], 128);
      const toolStatus = asNonEmptyString(apr?.['status'] ?? payload['status'], 64);
      const summary = asNonEmptyString(apr?.['toolSummary'] ?? payload['summary'], 1024);
      if (toolName !== undefined) base.toolName = toolName;
      if (toolStatus !== undefined) base.toolStatus = toolStatus;
      if (summary !== undefined) base.summary = summary;
      break;
    }
  }

  return base;
}

export interface SessionStreamRingBufferOptions {
  readonly maxEntries?: number | undefined;
  readonly maxBytes?: number | undefined;
}

interface BufferedStreamItem {
  readonly entry: SessionStreamEntry;
  readonly bytes: number;
}

function clampSingleEntryToBudget(
  entry: SessionStreamEntry,
  maxBytes: number,
): { readonly entry: SessionStreamEntry; readonly bytes: number; readonly clamped: boolean } {
  const initialBytes = Buffer.byteLength(JSON.stringify(entry), 'utf8');
  if (initialBytes <= maxBytes) {
    return { entry, bytes: initialBytes, clamped: false };
  }

  // Overhead without large `text` / `diff` payloads
  const skeleton: SessionStreamEntry = {
    eventSeq: entry.eventSeq,
    timestamp: entry.timestamp,
    type: entry.type,
    ...(entry.turnId !== undefined ? { turnId: entry.turnId } : {}),
    ...(entry.channel !== undefined ? { channel: entry.channel } : {}),
    ...(entry.toolName !== undefined ? { toolName: entry.toolName } : {}),
    ...(entry.toolStatus !== undefined ? { toolStatus: entry.toolStatus } : {}),
    ...(entry.sourceAgent !== undefined ? { sourceAgent: entry.sourceAgent } : {}),
    ...(entry.subagentId !== undefined ? { subagentId: entry.subagentId } : {}),
    ...(entry.summary !== undefined ? { summary: entry.summary.slice(0, 256) } : {}),
    ...(entry.path !== undefined ? { path: entry.path } : {}),
  };
  const skeletonBytes = Buffer.byteLength(JSON.stringify(skeleton), 'utf8');
  const budget = Math.max(64, maxBytes - skeletonBytes - 64);

  const sliceUtf8 = (raw: string, byteLimit: number): string => {
    const buf = Buffer.from(raw, 'utf8');
    if (buf.length <= byteLimit) return raw;
    // Conservative half-budget in case JSON escaping expands characters
    const safeLimit = Math.max(32, Math.floor(byteLimit / 2));
    return `${buf.subarray(0, safeLimit).toString('utf8')}\n...[truncated]`;
  };

  let next: SessionStreamEntry = {
    ...skeleton,
    ...(entry.text !== undefined ? { text: sliceUtf8(entry.text, budget) } : {}),
    ...(entry.diff !== undefined ? { diff: sliceUtf8(entry.diff, budget) } : {}),
  };
  let nextBytes = Buffer.byteLength(JSON.stringify(next), 'utf8');
  if (nextBytes > maxBytes) {
    next = skeleton;
    nextBytes = skeletonBytes;
  }
  return { entry: next, bytes: nextBytes, clamped: true };
}

/**
 * Bounded per-session live event stream ring buffer enforcing both entry-count
 * (`maxEntries`, default 500) and serialized byte-size (`maxBytes`, default 512 KiB) caps.
 */
export class SessionStreamRingBuffer {
  readonly maxEntries: number;
  readonly maxBytes: number;

  readonly #items: BufferedStreamItem[] = [];
  #totalBytes = 0;
  #lastEventSeq = 0;
  #evictedCount = 0;
  #entryClamped = false;

  constructor(opts: SessionStreamRingBufferOptions = {}) {
    this.maxEntries = Math.max(1, opts.maxEntries ?? DEFAULT_SESSION_STREAM_MAX_ENTRIES);
    this.maxBytes = Math.max(512, opts.maxBytes ?? DEFAULT_SESSION_STREAM_MAX_BYTES);
  }

  get size(): number {
    return this.#items.length;
  }

  get totalBytes(): number {
    return this.#totalBytes;
  }

  get lastEventSeq(): number {
    return this.#lastEventSeq;
  }

  get evictedCount(): number {
    return this.#evictedCount;
  }

  push(entry: SessionStreamEntry): void {
    const { entry: bounded, bytes, clamped } = clampSingleEntryToBudget(entry, this.maxBytes);
    if (clamped) {
      this.#entryClamped = true;
    }

    this.#items.push({ entry: bounded, bytes });
    this.#totalBytes += bytes;
    if (bounded.eventSeq > this.#lastEventSeq) {
      this.#lastEventSeq = bounded.eventSeq;
    }

    while (
      this.#items.length > this.maxEntries ||
      (this.#items.length > 1 && this.#totalBytes > this.maxBytes)
    ) {
      const removed = this.#items.shift();
      if (!removed) break;
      this.#totalBytes = Math.max(0, this.#totalBytes - removed.bytes);
      this.#evictedCount += 1;
    }
  }

  read(
    afterEventSeq = 0,
    limit = 200,
  ): {
    readonly entries: SessionStreamEntry[];
    readonly lastEventSeq: number;
    readonly truncated: boolean;
  } {
    const effectiveAfter = Math.max(0, Math.floor(afterEventSeq));
    const effectiveLimit = Math.max(1, Math.min(500, Math.floor(limit)));
    const matched = this.#items
      .filter((item) => item.entry.eventSeq > effectiveAfter)
      .map((item) => item.entry);

    const sliced = matched.slice(0, effectiveLimit);
    const oldestRetained = this.#items[0]?.entry.eventSeq ?? 0;
    const missedDueToEviction =
      this.#evictedCount > 0 &&
      (oldestRetained === 0 || effectiveAfter < oldestRetained - 1);
    const truncated =
      missedDueToEviction || matched.length > effectiveLimit || this.#entryClamped;

    return {
      entries: sliced,
      lastEventSeq: this.#lastEventSeq,
      truncated,
    };
  }

  clear(): void {
    this.#items.length = 0;
    this.#totalBytes = 0;
  }
}

// ---------------------------------------------------------------------------
// SwarmWorkstreamSnapshot & RemoteBoardViewerDoc Correlation
// ---------------------------------------------------------------------------

export interface SwarmCorrelatorOptions extends ResolveBrainDirsOptions {
  readonly localHostId?: string | undefined;
  readonly localDisplayName?: string | undefined;
  readonly maxJsonBytes?: number | undefined;
  /** Threshold after which an unchanged local `wake_mode: 'working'` member is treated as stale (default 24h; 0 disables). */
  readonly staleWorkingMs?: number | undefined;
  /** Optional clock provider for deterministic unit tests (defaults to `Date.now`). */
  readonly nowMs?: (() => number) | undefined;
  /** Optional callback invoked (debounced) when local brain swarm files change. Starts watching automatically when provided. */
  readonly onLocalSwarmChanged?: ((swarmId: string) => void) | undefined;
  /** Debounce window in milliseconds for coalescing local `fs.watch` updates (default 250ms). */
  readonly watchDebounceMs?: number | undefined;
  /** Fallback poll interval in milliseconds when `fs.watch` rejects or lacks recursive support (default 2000ms; 0 disables). */
  readonly watchPollIntervalMs?: number | undefined;
}

export interface SwarmCorrelationInput {
  readonly sessions: readonly RemoteSessionState[];
  readonly hostDisplayNames?: ReadonlyMap<string, string> | undefined;
  readonly activeTransports?: ReadonlyMap<string, TransportKind | null> | undefined;
  readonly remoteMessagesBySwarmId?: ReadonlyMap<string, readonly RemoteBoardViewerMessage[]> | undefined;
  readonly distributedBoardsBySwarmId?: ReadonlyMap<string, SwarmBoardSummarySnapshot> | undefined;
  readonly registryEntriesBySwarmId?: ReadonlyMap<string, SwarmRegistryEntry> | undefined;
  readonly swarmId?: string | undefined;
  readonly includeDisposed?: boolean | undefined;
}

function mapRemoteWorkerStatus(
  session: RemoteSessionState,
  pendingApprovals: number,
): SwarmWorkstreamWorker['status'] {
  if (session.lifecycle === 'disposed') return 'disposed';
  if (session.lifecycle === 'failed') return 'failed';
  if (session.lifecycle === 'needs_input' || pendingApprovals > 0) return 'needs_input';
  if (session.lifecycle === 'completed') return 'completed';
  if (session.lifecycle === 'idle') return 'waiting';
  return 'working';
}

function mapRemoteLandingStatus(session: RemoteSessionState): SwarmLandingStatus {
  if (session.lifecycle === 'disposed') return 'disposed';
  if (session.lifecycle === 'failed') return 'failed';
  if (session.ephemeralBranch) return 'branch_pushed';
  if (
    session.lifecycle === 'completed' ||
    (session.lifecycle === 'idle' && session.latestSnapshot?.status === 'completed')
  ) {
    return 'patch_ready';
  }
  return 'active';
}

interface MapLocalMemberStatusContext {
  readonly boardOutcome?: LocalBoardMemberOutcomeRecord | undefined;
  readonly boardHeadSeq: number;
  readonly swarmUpdatedAtIso: string;
  readonly nowMs: number;
  readonly staleWorkingMs: number;
}

function mapLocalMemberStatus(
  member: Record<string, unknown>,
  ctx: MapLocalMemberStatusContext,
): SwarmWorkstreamWorker['status'] {
  const killed =
    member['killed'] === true ||
    member['phase'] === 'KILLED' ||
    member['desired_state'] === 'KILLED';
  if (killed) {
    return ctx.boardOutcome?.outcome === 'done' ? 'completed' : 'killed';
  }
  if (member['wake_mode'] === 'working') {
    const lastNudgedSeq =
      typeof member['last_nudged_seq'] === 'number' &&
      Number.isInteger(member['last_nudged_seq'])
        ? member['last_nudged_seq']
        : 0;
    // (a) Member's own [done] post sits at board head and no newer nudge woke it
    if (
      ctx.boardOutcome?.outcome === 'done' &&
      ctx.boardHeadSeq > 0 &&
      ctx.boardOutcome.seq >= ctx.boardHeadSeq &&
      lastNudgedSeq <= ctx.boardOutcome.seq
    ) {
      return 'completed';
    }
    // (b) Stale wake_mode === 'working' guard for abandoned/crashed local swarms (>24h without updates)
    const memberUpdatedIso = asNonEmptyString(member['updated_at'], 64) ?? ctx.swarmUpdatedAtIso;
    const updatedMs = Date.parse(memberUpdatedIso);
    if (
      ctx.staleWorkingMs > 0 &&
      Number.isFinite(updatedMs) &&
      ctx.nowMs - updatedMs > ctx.staleWorkingMs
    ) {
      return ctx.boardOutcome?.outcome === 'done' ? 'completed' : 'waiting';
    }
    return 'working';
  }
  return 'waiting';
}

function isTerminalWorkerStatus(status: SwarmWorkstreamWorker['status']): boolean {
  return status === 'completed' || status === 'disposed' || status === 'killed';
}

function isPassiveLocalSwarmRole(worker: SwarmWorkstreamWorker): boolean {
  if (worker.location !== 'local') return false;
  return (
    worker.role === 'coordinator' ||
    worker.workerName === 'coordinator' ||
    worker.workerName === 'monitor'
  );
}

function deriveThreadStatus(
  explicitStatus: LocalPlanThreadRaw['status'],
  workers: readonly SwarmWorkstreamWorker[],
  swarmState?: { readonly hasActiveWorkers: boolean; readonly hasTerminalWorkers: boolean },
): SwarmWorkstreamThread['status'] {
  if (explicitStatus) return explicitStatus;
  if (workers.length === 0) return 'queued';
  if (workers.some((w) => w.status === 'failed')) return 'failed';
  if (workers.some((w) => w.status === 'needs_input' || w.pendingApprovals > 0)) return 'blocked';
  if (workers.some((w) => w.status === 'working')) return 'active';
  if (
    workers.some(
      (w) => w.landingStatus === 'patch_ready' || w.landingStatus === 'branch_pushed',
    )
  ) {
    return 'review';
  }
  if (workers.every((w) => isTerminalWorkerStatus(w.status))) {
    return 'done';
  }
  const nonPassiveWorkers = workers.filter((w) => !isPassiveLocalSwarmRole(w));
  if (
    nonPassiveWorkers.length > 0 &&
    nonPassiveWorkers.every((w) => isTerminalWorkerStatus(w.status))
  ) {
    return 'done';
  }
  if (
    nonPassiveWorkers.length === 0 &&
    swarmState &&
    !swarmState.hasActiveWorkers &&
    swarmState.hasTerminalWorkers
  ) {
    return 'done';
  }
  return 'queued';
}

function mapRemotePhase(lifecycle: RemoteSessionState['lifecycle']): string {
  switch (lifecycle) {
    case 'disposed':
      return 'KILLED';
    case 'failed':
      return 'FAILED';
    case 'completed':
      return 'COMPLETED';
    case 'needs_input':
      return 'NEEDS_INPUT';
    case 'idle':
      return 'WAITING';
    default:
      return 'RUNNING';
  }
}

interface BoardTailState {
  readonly boardReal: string;
  readonly ino: number;
  mtimeMs: number;
  offset: number;
  remainder: string;
  decoder: StringDecoder;
  posts: SwarmLocalBoardPost[];
  headSeq: number;
  readonly outcomesByAgent: Map<string, LocalBoardMemberOutcomeRecord>;
  readonly channelMap: Map<string, BoardChannelAccum>;
}

function extractSwarmIdFromWatchFilename(filename: string | Buffer | null | undefined): string | null {
  if (!filename) return null;
  const raw = (Buffer.isBuffer(filename) ? filename.toString('utf8') : filename)
    .replace(/\\/g, '/')
    .replace(/^\/+/, '');
  if (!raw) return null;
  const parts = raw.split('/').filter((p) => p.length > 0);
  if (parts.length === 0) return null;

  if (parts[0] === 'v1') {
    if (parts.length < 4) return null;
    if (parts.length > 4 && parts[4] !== '.system_generated') return null;
    const candidate = `${parts[0]}/${parts[1]}/${parts[2]}/${parts[3]}`;
    return validateSwarmId(candidate) ? candidate : null;
  }

  if (parts.length > 1 && parts[1] !== '.system_generated') return null;
  const flat = parts[0]!;
  return validateSwarmId(flat) ? flat : null;
}

export class SwarmCorrelator {
  readonly #opts: SwarmCorrelatorOptions;
  readonly #boardTailCache = new Map<string, BoardTailState>();
  readonly #watchCallbacks = new Set<(swarmId: string) => void>();
  readonly #watchers: FSWatcher[] = [];
  readonly #debounceTimers = new Map<string, ReturnType<typeof setTimeout>>();
  readonly #watchedSignatures = new Map<string, string>();
  #fallbackPollTimer: ReturnType<typeof setInterval> | null = null;
  #watching = false;

  constructor(opts: SwarmCorrelatorOptions = {}) {
    this.#opts = opts;
    if (opts.onLocalSwarmChanged) {
      this.startWatch(opts.onLocalSwarmChanged);
    }
  }

  get localDisplayName(): string {
    return this.#opts.localDisplayName?.trim() || hostname() || 'local';
  }

  get localHostId(): string | undefined {
    return this.#opts.localHostId;
  }

  startWatch(onChanged?: (swarmId: string) => void): void {
    if (onChanged) {
      this.#watchCallbacks.add(onChanged);
    }
    if (this.#watching) return;
    this.#watching = true;
    this.#refreshKnownSignatures();

    const brainDirs = resolveBrainDirs({
      brainDirs: this.#opts.brainDirs,
      env: this.#opts.env,
      homeDir: this.#opts.homeDir,
    });

    let needFallbackPoll = false;
    for (const brainDir of brainDirs) {
      if (!existsSync(brainDir)) {
        needFallbackPoll = true;
        continue;
      }
      let brainReal: string;
      try {
        brainReal = realpathSync(brainDir);
      } catch {
        needFallbackPoll = true;
        continue;
      }

      try {
        const watcher = watch(brainReal, { persistent: false, recursive: true }, (_eventType, filename) => {
          const swarmId = extractSwarmIdFromWatchFilename(filename);
          if (swarmId) {
            this.#scheduleLocalSwarmChange(swarmId);
          } else {
            this.#scheduleCoalescedPoll();
          }
        });
        watcher.unref?.();
        watcher.on('error', () => {
          try {
            watcher.close();
          } catch {
            // ignore close error on broken watcher
          }
          this.#ensureFallbackPoll();
        });
        this.#watchers.push(watcher);
      } catch {
        needFallbackPoll = true;
        try {
          const shallowWatcher = watch(brainReal, { persistent: false }, () => {
            this.#scheduleCoalescedPoll();
          });
          shallowWatcher.unref?.();
          shallowWatcher.on('error', () => {
            try {
              shallowWatcher.close();
            } catch {
              // ignore close error on broken watcher
            }
            this.#ensureFallbackPoll();
          });
          this.#watchers.push(shallowWatcher);
        } catch {
          // OneDrive / restricted filesystem watch failure; rely on fallback poll.
        }
      }
    }

    if (needFallbackPoll) {
      this.#ensureFallbackPoll();
    }
  }

  stopWatch(): void {
    this.#watching = false;
    if (this.#fallbackPollTimer) {
      clearInterval(this.#fallbackPollTimer);
      this.#fallbackPollTimer = null;
    }
    for (const timer of this.#debounceTimers.values()) {
      clearTimeout(timer);
    }
    this.#debounceTimers.clear();
    while (this.#watchers.length > 0) {
      const w = this.#watchers.pop()!;
      try {
        w.close();
      } catch {
        // ignore close errors
      }
    }
  }

  close(): void {
    this.stopWatch();
    this.#watchCallbacks.clear();
    this.#boardTailCache.clear();
    this.#watchedSignatures.clear();
  }

  #scheduleLocalSwarmChange(swarmId: string): void {
    if (!this.#watching || !validateSwarmId(swarmId)) return;
    const debounceMs = Math.max(0, this.#opts.watchDebounceMs ?? DEFAULT_SWARM_WATCH_DEBOUNCE_MS);
    const existing = this.#debounceTimers.get(swarmId);
    if (existing) clearTimeout(existing);

    const timer = setTimeout(() => {
      this.#debounceTimers.delete(swarmId);
      if (!this.#watching) return;
      this.#refreshSignatureForSwarm(swarmId);
      for (const cb of [...this.#watchCallbacks]) {
        try {
          cb(swarmId);
        } catch {
          // Keep watcher notifications isolated from caller errors.
        }
      }
    }, debounceMs);
    timer.unref?.();
    setBoundedMapEntry(this.#debounceTimers, swarmId, timer, MAX_DEBOUNCE_TIMERS, (evicted) => {
      clearTimeout(evicted);
    });
  }

  #scheduleCoalescedPoll(): void {
    const key = '__poll__';
    if (this.#debounceTimers.has(key)) return;
    const timer = setTimeout(() => {
      this.#debounceTimers.delete(key);
      if (!this.#watching) return;
      this.#pollForLocalSwarmChanges();
    }, WATCH_POLL_COALESCE_MS);
    timer.unref?.();
    setBoundedMapEntry(this.#debounceTimers, key, timer, MAX_DEBOUNCE_TIMERS, (evicted) => {
      clearTimeout(evicted);
    });
  }

  #ensureFallbackPoll(): void {
    if (!this.#watching || this.#fallbackPollTimer) return;
    const intervalMs = this.#opts.watchPollIntervalMs ?? DEFAULT_SWARM_WATCH_POLL_INTERVAL_MS;
    if (intervalMs <= 0) return;
    this.#fallbackPollTimer = setInterval(() => {
      this.#pollForLocalSwarmChanges();
    }, intervalMs);
    this.#fallbackPollTimer.unref?.();
  }

  #computeSwarmSignature(swarmId: string): string | null {
    const brainDirs = resolveBrainDirs({
      brainDirs: this.#opts.brainDirs,
      env: this.#opts.env,
      homeDir: this.#opts.homeDir,
    });
    for (const brainDir of brainDirs) {
      try {
        const contained = resolveContainedSwarmSubdir(brainDir, swarmId);
        if (!contained) continue;
        const statTag = (name: string): string => {
          const p = join(contained.swarmDirReal, name);
          if (!existsSync(p)) return '0:0';
          const realP = realpathSync(p);
          if (!isPathStrictlyInside(contained.swarmDirReal, realP)) return 'escaped';
          const st = statSync(realP);
          return `${st.size}:${Math.trunc(st.mtimeMs)}`;
        };
        return `${statTag('board.jsonl')}|${statTag('members.json')}|${statTag('plan.json')}`;
      } catch {
        // skip escaped/unreadable
      }
    }
    return null;
  }

  #refreshSignatureForSwarm(swarmId: string): void {
    const sig = this.#computeSwarmSignature(swarmId);
    if (sig === null) {
      this.#watchedSignatures.delete(swarmId);
    } else {
      setBoundedMapEntry(this.#watchedSignatures, swarmId, sig, MAX_WATCHED_SIGNATURES);
    }
  }

  #refreshKnownSignatures(): void {
    const ids = discoverLocalSwarmIds({
      brainDirs: this.#opts.brainDirs,
      env: this.#opts.env,
      homeDir: this.#opts.homeDir,
    });
    for (const swarmId of ids) {
      this.#refreshSignatureForSwarm(swarmId);
    }
  }

  #pollForLocalSwarmChanges(): void {
    if (!this.#watching) return;
    const ids = discoverLocalSwarmIds({
      brainDirs: this.#opts.brainDirs,
      env: this.#opts.env,
      homeDir: this.#opts.homeDir,
    });
    for (const swarmId of ids) {
      const nextSig = this.#computeSwarmSignature(swarmId);
      const prevSig = this.#watchedSignatures.get(swarmId);
      if (nextSig !== null && nextSig !== prevSig) {
        this.#watchedSignatures.set(swarmId, nextSig);
        this.#scheduleLocalSwarmChange(swarmId);
      }
    }
  }

  #readBoardTailIncremental(
    brainDir: string,
    swarmId: string,
  ): {
    readonly messages: RemoteBoardViewerMessage[];
    readonly localBoardPosts: SwarmLocalBoardPost[];
    readonly localChannels: SwarmLocalChannelSummary[];
    readonly headSeq: number;
    readonly memberOutcomes: Readonly<Record<string, LocalBoardMemberOutcomeRecord>>;
    readonly exists: boolean;
    readonly mtimeIso?: string | undefined;
  } {
    const contained = resolveContainedSwarmSubdir(brainDir, swarmId);
    if (!contained) {
      return {
        messages: [],
        localBoardPosts: [],
        localChannels: [],
        headSeq: 0,
        memberOutcomes: {},
        exists: false,
      };
    }
    const { brainReal, swarmDirReal } = contained;
    const boardPath = join(swarmDirReal, 'board.jsonl');
    if (!existsSync(boardPath)) {
      return {
        messages: [],
        localBoardPosts: [],
        localChannels: [],
        headSeq: 0,
        memberOutcomes: {},
        exists: false,
      };
    }
    const boardReal = realpathSync(boardPath);
    if (
      !isPathStrictlyInside(brainReal, boardReal) ||
      !isPathStrictlyInside(swarmDirReal, boardReal)
    ) {
      throw new SwarmContainmentError(
        'SYMLINK_ESCAPE',
        `Security refusal: board.jsonl for swarm "${swarmId}" escapes swarm/brain root.`,
      );
    }

    const st = statSync(boardReal);
    if (!st.isFile()) {
      throw new SwarmContainmentError(
        'NOT_A_FILE',
        `Refusing to read non-regular board.jsonl for swarm "${swarmId}".`,
      );
    }

    const fallbackTime = st.mtime.toISOString();
    const currentIno = Number(st.ino);
    const existing = this.#boardTailCache.get(boardReal);

    const needsReset =
      !existing ||
      existing.ino !== currentIno ||
      st.size < existing.offset ||
      (st.size === existing.offset && st.mtimeMs !== existing.mtimeMs);

    if (
      existing &&
      !needsReset &&
      st.size === existing.offset &&
      st.mtimeMs === existing.mtimeMs
    ) {
      const outcomesOut: Record<string, LocalBoardMemberOutcomeRecord> = {};
      for (const [agent, rec] of existing.outcomesByAgent.entries()) {
        outcomesOut[agent] = rec;
      }
      return {
        messages: existing.posts.map(toViewerMessage),
        localBoardPosts: [...existing.posts],
        localChannels: finalizeChannels(existing.channelMap),
        headSeq: existing.headSeq,
        memberOutcomes: outcomesOut,
        exists: true,
        mtimeIso: fallbackTime,
      };
    }

    const state: BoardTailState = needsReset
      ? {
          boardReal,
          ino: currentIno,
          mtimeMs: st.mtimeMs,
          offset: 0,
          remainder: '',
          decoder: new StringDecoder('utf8'),
          posts: [],
          headSeq: 0,
          outcomesByAgent: new Map<string, LocalBoardMemberOutcomeRecord>(),
          channelMap: new Map<string, BoardChannelAccum>(),
        }
      : existing;

    if (needsReset && st.size > MAX_SWARM_BOARD_SCAN_BYTES) {
      state.offset = Math.max(0, st.size - MAX_SWARM_BOARD_SCAN_BYTES);
    }

    const fd = openReadOnlyNoFollow(boardReal);
    try {
      const fst = fstatSync(fd);
      if (!fst.isFile()) {
        throw new SwarmContainmentError(
          'NOT_A_FILE',
          `Refusing to read non-regular board.jsonl for swarm "${swarmId}".`,
        );
      }

      const fileSize = fst.size;
      const readLimit = Math.min(fileSize, state.offset + MAX_INCREMENTAL_READ_PER_TICK_BYTES);
      const chunkBuf = Buffer.allocUnsafe(BOARD_SCAN_CHUNK_BYTES);
      let cursor = state.offset;
      let dropLeadingPartial = needsReset && state.offset > 0;
      let carryBuf = state.remainder ? Buffer.from(state.remainder, 'utf8') : Buffer.alloc(0);

      const processLineBuf = (lineRaw: Buffer): void => {
        if (lineRaw.length === 0) return;
        if (lineRaw.length > MAX_SWARM_BOARD_SCAN_LINE_BYTES) return;
        const trimmed = lineRaw.toString('utf8').trim();
        if (!trimmed) return;
        try {
          const obj = asRecord(JSON.parse(trimmed));
          if (!obj) return;
          const post = parseBoardPostObject(obj, fallbackTime);
          if (!post) return;
          if (post.seq > state.headSeq) state.headSeq = post.seq;
          recordBoardMemberOutcome(state.outcomesByAgent, post.seq, post.agent, post.text);
          applyPostToChannelMap(state.channelMap, post);
          state.posts.push(post);
          if (state.posts.length > MAX_LOCAL_BOARD_POSTS) {
            state.posts.splice(0, state.posts.length - MAX_LOCAL_BOARD_POSTS);
          }
        } catch {
          // ignore malformed line
        }
      };

      while (cursor < readLimit) {
        const toRead = Math.min(BOARD_SCAN_CHUNK_BYTES, readLimit - cursor);
        const bytesRead = readSync(fd, chunkBuf, 0, toRead, cursor);
        if (bytesRead <= 0) break;
        const slice = chunkBuf.subarray(0, bytesRead);
        let searchFrom = 0;
        let lineStart = 0;

        while (searchFrom < bytesRead) {
          const nlIdx = slice.indexOf(0x0a, searchFrom);
          if (nlIdx < 0) break;
          const part = slice.subarray(lineStart, nlIdx);
          const fullLine = carryBuf.length > 0 ? Buffer.concat([carryBuf, part]) : part;
          carryBuf = Buffer.alloc(0);
          if (dropLeadingPartial) {
            dropLeadingPartial = false;
          } else {
            const cleanLine =
              fullLine.length > 0 && fullLine[fullLine.length - 1] === 0x0d
                ? fullLine.subarray(0, fullLine.length - 1)
                : fullLine;
            processLineBuf(cleanLine);
          }
          state.offset = cursor + nlIdx + 1;
          lineStart = nlIdx + 1;
          searchFrom = nlIdx + 1;
        }

        if (lineStart < bytesRead) {
          const leftover = slice.subarray(lineStart);
          const combined = carryBuf.length > 0 ? Buffer.concat([carryBuf, leftover]) : Buffer.from(leftover);
          if (combined.length > MAX_SWARM_BOARD_SCAN_LINE_BYTES) {
            // Line exceeds 64 KiB cap — discard overflow and advance past current bytes safely.
            carryBuf = Buffer.alloc(0);
            state.offset = cursor + bytesRead;
            dropLeadingPartial = true;
          } else {
            carryBuf = combined;
          }
        }
        cursor += bytesRead;
      }

      // If EOF contains a complete JSON line without a trailing newline, consume & emit it immediately;
      // otherwise leave offset right after the last '\n' so the in-progress line completes cleanly on next append.
      if (carryBuf.length > 0 && !dropLeadingPartial && readLimit === fileSize) {
        const trimmedEof = carryBuf.toString('utf8').trim();
        if (trimmedEof.length > 0) {
          try {
            const obj = asRecord(JSON.parse(trimmedEof));
            const post = obj ? parseBoardPostObject(obj, fallbackTime) : null;
            if (post) {
              processLineBuf(carryBuf);
              state.offset = fileSize;
              carryBuf = Buffer.alloc(0);
            }
          } catch {
            // incomplete trailing JSON line; leave state.offset after last '\n'
          }
        }
      }

      state.remainder = '';
      state.mtimeMs = fst.mtimeMs;
    } finally {
      closeSync(fd);
    }

    state.posts.sort((a, b) => a.seq - b.seq);
    if (state.posts.length > MAX_LOCAL_BOARD_POSTS) {
      state.posts.splice(0, state.posts.length - MAX_LOCAL_BOARD_POSTS);
    }
    setBoundedMapEntry(this.#boardTailCache, boardReal, state, MAX_BOARD_TAIL_CACHE);

    const outcomesOut: Record<string, LocalBoardMemberOutcomeRecord> = {};
    for (const [agent, rec] of state.outcomesByAgent.entries()) {
      outcomesOut[agent] = rec;
    }

    return {
      messages: state.posts.map(toViewerMessage),
      localBoardPosts: [...state.posts],
      localChannels: finalizeChannels(state.channelMap),
      headSeq: state.headSeq,
      memberOutcomes: outcomesOut,
      exists: true,
      mtimeIso: fallbackTime,
    };
  }

  readLocalSwarm(swarmId: string): LocalSwarmReadResult | null {
    assertValidSwarmId(swarmId);
    const maxBytes = this.#opts.maxJsonBytes ?? MAX_SWARM_JSON_BYTES;
    const brainDirs = resolveBrainDirs({
      brainDirs: this.#opts.brainDirs,
      env: this.#opts.env,
      homeDir: this.#opts.homeDir,
    });

    for (const brainDir of brainDirs) {
      if (!existsSync(brainDir)) continue;
      const planRaw = readContainedSwarmJson(brainDir, swarmId, 'plan.json', maxBytes);
      const membersRaw = readContainedSwarmJson(brainDir, swarmId, 'members.json', maxBytes);
      const board = this.#readBoardTailIncremental(brainDir, swarmId);
      if (!planRaw && !membersRaw && !board.exists) {
        continue;
      }

      const timestamps = [planRaw?.mtimeIso, membersRaw?.mtimeIso, board.mtimeIso].filter(
        (t): t is string => typeof t === 'string' && t.length > 0,
      );
      timestamps.sort();
      const updatedAt = timestamps[timestamps.length - 1] ?? new Date().toISOString();

      return {
        swarmId,
        brainDir,
        plan: planRaw ? parsePlanJson(planRaw.data) : null,
        members: membersRaw ? parseMembersJson(membersRaw.data) : null,
        boardMessages: board.messages,
        localBoardPosts: board.localBoardPosts,
        localChannels: board.localChannels,
        boardHeadSeq: board.headSeq,
        boardMemberOutcomes: board.memberOutcomes,
        hasBoardFile: board.exists,
        updatedAt,
      };
    }

    return null;
  }

  /**
   * Correlates local Antigravity `.system_generated/swarm/{plan.json,members.json}`
   * with active/recent remote sessions tagged with `swarmContext`.
   */
  correlateWorkstreams(input: SwarmCorrelationInput): SwarmWorkstreamSnapshot[] {
    const includeDisposed = input.includeDisposed === true;
    const remoteBySwarm = new Map<string, RemoteSessionState[]>();

    for (const sess of input.sessions) {
      const ctx = sess.swarmContext;
      if (!ctx?.swarmId || !validateSwarmId(ctx.swarmId)) continue;
      if (!includeDisposed && sess.lifecycle === 'disposed') continue;
      const list = remoteBySwarm.get(ctx.swarmId) ?? [];
      list.push(sess);
      remoteBySwarm.set(ctx.swarmId, list);
    }

    let targetSwarmIds: string[];
    const explicitRequest = input.swarmId !== undefined;
    if (explicitRequest) {
      assertValidSwarmId(input.swarmId!);
      targetSwarmIds = [input.swarmId!];
    } else {
      const localIds = discoverLocalSwarmIds({
        brainDirs: this.#opts.brainDirs,
        env: this.#opts.env,
        homeDir: this.#opts.homeDir,
      });
      targetSwarmIds = [
        ...new Set([
          ...localIds,
          ...remoteBySwarm.keys(),
          ...(input.distributedBoardsBySwarmId?.keys() ?? []),
          ...(input.registryEntriesBySwarmId?.keys() ?? []),
        ]),
      ].sort();
    }

    const snapshots: SwarmWorkstreamSnapshot[] = [];

    for (const swarmId of targetSwarmIds) {
      let local: LocalSwarmReadResult | null = null;
      try {
        local = this.readLocalSwarm(swarmId);
      } catch (err) {
        if (explicitRequest) {
          throw err;
        }
        // During fleet-wide discovery, skip malformed/oversized/escaped local swarm dirs safely
        local = null;
      }

      const remoteSessions = remoteBySwarm.get(swarmId) ?? [];
      const distBoard = input.distributedBoardsBySwarmId?.get(swarmId);
      const regEntry = input.registryEntriesBySwarmId?.get(swarmId);
      if (!local && remoteSessions.length === 0 && !distBoard && !regEntry) {
        continue;
      }

      const snapshot = this.#buildWorkstreamSnapshot(swarmId, local, remoteSessions, input);
      snapshots.push(snapshot);
    }

    snapshots.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt) || a.swarmId.localeCompare(b.swarmId));
    return snapshots;
  }

  #buildWorkstreamSnapshot(
    swarmId: string,
    local: LocalSwarmReadResult | null,
    remoteSessions: readonly RemoteSessionState[],
    input: SwarmCorrelationInput,
  ): SwarmWorkstreamSnapshot {
    const nowIso = new Date().toISOString();
    const localLabel = this.localDisplayName;
    const planThreads = local?.plan?.threads ?? [];

    const threadIdByTask = new Map<string, string>();
    for (const t of planThreads) {
      for (const taskName of t.tasks) {
        if (!threadIdByTask.has(taskName)) {
          threadIdByTask.set(taskName, t.id);
        }
      }
    }

    const workers: SwarmWorkstreamWorker[] = [];
    const timestamps: string[] = [];
    if (local?.updatedAt) timestamps.push(local.updatedAt);

    // 1. Local members from members.json
    const currentNowMs = this.#opts.nowMs ? this.#opts.nowMs() : Date.now();
    const staleWorkingMs = this.#opts.staleWorkingMs ?? DEFAULT_STALE_LOCAL_WORKING_MS;
    if (local?.members) {
      for (const [memberName, memberRec] of Object.entries(local.members.members)) {
        const status = mapLocalMemberStatus(memberRec, {
          boardOutcome: local.boardMemberOutcomes[memberName],
          boardHeadSeq: local.boardHeadSeq,
          swarmUpdatedAtIso: local.updatedAt,
          nowMs: currentNowMs,
          staleWorkingMs,
        });
        const role = asNonEmptyString(memberRec['role'], 64);
        const convId = asNonEmptyString(memberRec['conversation_id'], 128);
        const updatedAt = normalizeIsoTimestamp(memberRec['updated_at'], local.updatedAt);
        const threadId = threadIdByTask.get(memberName);
        timestamps.push(updatedAt);

        workers.push({
          workerName: memberName,
          ...(role !== undefined ? { role } : {}),
          location: 'local',
          ...(this.localHostId !== undefined ? { hostId: this.localHostId } : {}),
          hostDisplayName: localLabel,
          ownerLabel: `${memberName}@${localLabel}`,
          ...(convId !== undefined ? { conversationId: convId } : {}),
          ...(threadId !== undefined ? { threadId } : {}),
          status,
          pendingApprovals: 0,
          updatedAt,
        });
      }
    }

    // 2. Remote sessions tagged with swarmContext
    const councilModes = new Set<SwarmCouncilMode>();
    const remoteHostIds = new Set<string>();
    for (const sess of remoteSessions) {
      const ctx = sess.swarmContext!;
      if (ctx.councilMode) councilModes.add(ctx.councilMode);
      remoteHostIds.add(sess.hostId);
      const hostDisplayName =
        input.hostDisplayNames?.get(sess.hostId) ?? sess.hostId;
      const pendingApprovals = sess.inputNeeded.filter((a) => a.status === 'pending').length;
      const activeTransport = input.activeTransports?.has(sess.hostId)
        ? (input.activeTransports.get(sess.hostId) ?? null)
        : undefined;
      const threadId = ctx.threadId ?? threadIdByTask.get(ctx.workerName);
      const landingMode: LandingMode = sess.landingMode ?? 'patch';
      const landingStatus = mapRemoteLandingStatus(sess);
      const updatedAt = normalizeIsoTimestamp(sess.updatedAt, nowIso);
      timestamps.push(updatedAt);

      workers.push({
        workerName: ctx.workerName,
        role: ctx.role ?? 'remote-worker',
        location: 'remote',
        hostId: sess.hostId,
        hostDisplayName,
        ownerLabel: `${ctx.workerName}@${hostDisplayName}`,
        sessionId: sess.sessionId,
        ...(threadId !== undefined ? { threadId } : {}),
        status: mapRemoteWorkerStatus(sess, pendingApprovals),
        lifecycle: sess.lifecycle,
        ...(activeTransport !== undefined ? { activeTransport } : {}),
        pendingApprovals,
        landingMode,
        landingStatus,
        ...(sess.worktreeBranch !== undefined ? { worktreeBranch: sess.worktreeBranch } : {}),
        ...(sess.ephemeralBranch !== undefined ? { ephemeralBranch: sess.ephemeralBranch } : {}),
        updatedAt,
      });
    }

    // 3. Group workers into outcome threads
    const threadWorkers = new Map<string, SwarmWorkstreamWorker[]>();
    const threadMeta = new Map<
      string,
      { title: string; status?: LocalPlanThreadRaw['status'] | undefined; note?: string | undefined }
    >();
    const threadOrder: string[] = [];

    for (const pt of planThreads) {
      threadMeta.set(pt.id, {
        title: pt.title,
        status: pt.status,
        note: pt.note,
      });
      threadWorkers.set(pt.id, []);
      threadOrder.push(pt.id);
    }

    const unassigned: SwarmWorkstreamWorker[] = [];
    for (const w of workers) {
      if (w.threadId) {
        if (!threadMeta.has(w.threadId)) {
          threadMeta.set(w.threadId, { title: w.threadId });
          threadWorkers.set(w.threadId, []);
          threadOrder.push(w.threadId);
        }
        threadWorkers.get(w.threadId)!.push(w);
      } else {
        unassigned.push(w);
      }
    }

    const activeWorkerCount = workers.filter(
      (w) => w.status === 'working' || w.status === 'needs_input',
    ).length;
    const swarmThreadContext = {
      hasActiveWorkers: activeWorkerCount > 0,
      hasTerminalWorkers: workers.some((w) => isTerminalWorkerStatus(w.status)),
    };

    const threads: SwarmWorkstreamThread[] = threadOrder.map((tid) => {
      const meta = threadMeta.get(tid)!;
      const list = threadWorkers.get(tid) ?? [];
      return {
        threadId: tid,
        title: meta.title,
        status: deriveThreadStatus(meta.status, list, swarmThreadContext),
        ...(meta.note !== undefined ? { note: meta.note } : {}),
        workers: list,
      };
    });

    if (unassigned.length > 0) {
      threads.push({
        threadId: threads.length === 0 ? 'default' : 'unassigned',
        title: threads.length === 0 ? 'Swarm Workstream' : 'Unassigned Workstream',
        status: deriveThreadStatus(undefined, unassigned, swarmThreadContext),
        workers: unassigned,
      });
    }

    const hasLocal = Boolean(local?.plan || local?.members || local?.hasBoardFile);
    const hasRemote = remoteSessions.length > 0;
    const source: SwarmWorkstreamSnapshot['source'] =
      hasLocal && hasRemote ? 'correlated' : hasLocal ? 'local_only' : 'remote_only';

    const distributedBoard = input.distributedBoardsBySwarmId?.get(swarmId);
    const registryEntry = input.registryEntriesBySwarmId?.get(swarmId);

    const title =
      local?.members?.title ??
      local?.plan?.title ??
      registryEntry?.title ??
      `Swarm ${swarmId.slice(0, 12)}`;

    const councilMode: SwarmCouncilMode | undefined = councilModes.has('orchestrate')
      ? 'orchestrate'
      : councilModes.has('council-build')
        ? 'council-build'
        : councilModes.has('swarm')
          ? 'swarm'
          : undefined;

    const hostCount = (hasLocal ? 1 : 0) + remoteHostIds.size;
    const pendingApprovalCount = workers.reduce((sum, w) => sum + w.pendingApprovals, 0);

    const lastDistributedPostIso =
      distributedBoard?.posts[distributedBoard.posts.length - 1]?.createdAt;
    if (lastDistributedPostIso) {
      timestamps.push(lastDistributedPostIso);
    }
    if (registryEntry?.updatedAt) {
      timestamps.push(registryEntry.updatedAt);
    }
    timestamps.sort();
    const updatedAt = timestamps[timestamps.length - 1] ?? nowIso;

    const delegationEdges: SwarmDelegationEdge[] = [];
    const seenEdges = new Set<string>();
    const addEdge = (edge: SwarmDelegationEdge): void => {
      const key = `${edge.parentSessionId ?? ''}\0${edge.parentHostId ?? ''}\0${edge.childSessionId}\0${edge.childHostId}\0${edge.hopDepth}`;
      if (seenEdges.has(key)) return;
      seenEdges.add(key);
      delegationEdges.push(edge);
    };

    for (const sess of remoteSessions) {
      const chain = sess.delegationChain ?? [];
      const hopDepth = Math.max(sess.origin?.depth ?? 0, chain.length);
      if (chain.length > 0) {
        for (let i = 0; i + 1 < chain.length; i += 1) {
          const parent = chain[i]!;
          const child = chain[i + 1]!;
          addEdge({
            parentSessionId: parent.sessionId,
            parentHostId: parent.hostId,
            childSessionId: child.sessionId,
            childHostId: child.hostId,
            hopDepth: child.depth,
            effectiveMode: child.effectiveMode,
          });
        }
        const lastHop = chain[chain.length - 1]!;
        if (lastHop.sessionId !== sess.sessionId || lastHop.hostId !== sess.hostId) {
          addEdge({
            parentSessionId: lastHop.sessionId,
            parentHostId: lastHop.hostId,
            childSessionId: sess.sessionId,
            childHostId: sess.hostId,
            hopDepth,
            effectiveMode: sess.effectiveMode,
          });
        } else if (chain.length === 1 && sess.origin?.conversationId) {
          const parentSess = sess.origin.conversationId;
          if (parentSess && parentSess !== sess.sessionId) {
            addEdge({
              parentSessionId: parentSess,
              parentHostId: sess.origin.hostId,
              childSessionId: sess.sessionId,
              childHostId: sess.hostId,
              hopDepth,
              effectiveMode: sess.effectiveMode,
            });
          }
        }
      } else if (hopDepth > 0 || sess.origin?.conversationId) {
        const parentSess = sess.origin?.conversationId;
        addEdge({
          ...(parentSess !== undefined ? { parentSessionId: parentSess } : {}),
          ...(sess.origin?.hostId !== undefined ? { parentHostId: sess.origin.hostId } : {}),
          childSessionId: sess.sessionId,
          childHostId: sess.hostId,
          hopDepth,
          effectiveMode: sess.effectiveMode,
        });
      }
    }

    const localBoardPosts =
      local && local.localBoardPosts.length > 0 ? local.localBoardPosts : undefined;
    const localChannels =
      local && local.localChannels.length > 0 ? local.localChannels : undefined;

    return {
      swarmId,
      title,
      ...(councilMode !== undefined ? { councilMode } : {}),
      source,
      hostCount,
      activeWorkerCount,
      pendingApprovalCount,
      threads,
      workers,
      ...(distributedBoard !== undefined ? { distributedBoard } : {}),
      ...(localBoardPosts !== undefined ? { localBoardPosts } : {}),
      ...(localChannels !== undefined ? { localChannels } : {}),
      ...(delegationEdges.length > 0 ? { delegationEdges } : {}),
      updatedAt,
    };
  }

  /**
   * Builds a builtin `swarm_board`-compatible `RemoteBoardViewerDoc` snapshot or delta.
   */
  buildRemoteBoardViewerDoc(
    params: {
      readonly swarmId: string;
      readonly since?: number | undefined;
      readonly rosterOnly?: boolean | undefined;
    },
    input: Omit<SwarmCorrelationInput, 'swarmId'>,
  ): RemoteBoardViewerDoc {
    const swarmId = assertValidSwarmId(params.swarmId);
    const since = Math.max(0, Math.floor(params.since ?? 0));
    const rosterOnly = params.rosterOnly === true;
    const nowIso = new Date().toISOString();
    const localLabel = this.localDisplayName;
    const localNodeId = this.localHostId ?? 'local';

    const local = this.readLocalSwarm(swarmId);
    const remoteSessions = input.sessions.filter(
      (s) => s.swarmContext?.swarmId === swarmId,
    );

    const members: Record<string, RemoteBoardViewerMember> = {};

    // 1. Local members from members.json
    if (local?.members) {
      for (const [rawName, raw] of Object.entries(local.members.members)) {
        const name = rawName.trim();
        if (!isSafeRecordKey(name)) continue;
        const convId = asNonEmptyString(raw['conversation_id'], 256);
        const role = asNonEmptyString(raw['role'], 64);
        const model = asNonEmptyString(raw['model'], 128);
        const appliedModel = asNonEmptyString(raw['applied_model'], 128);
        const desiredModel = asNonEmptyString(raw['desired_model'], 128);
        const wakeMode = asNonEmptyString(raw['wake_mode'], 64);
        const phase =
          asNonEmptyString(raw['phase'], 64) ??
          (raw['killed'] === true ? 'KILLED' : 'RUNNING');
        const desiredState = asNonEmptyString(raw['desired_state'], 64);
        const updatedAt = normalizeIsoTimestamp(raw['updated_at'], local.updatedAt);

        const intOrUndefined = (val: unknown): number | undefined =>
          typeof val === 'number' && Number.isInteger(val) && val >= 0 ? val : undefined;

        const waitSince = intOrUndefined(raw['wait_since']);
        const lastReadSeq = intOrUndefined(raw['last_read_seq']);
        const lastNudgedSeq = intOrUndefined(raw['last_nudged_seq']);
        const lastParkBlockedSeq = intOrUndefined(raw['last_park_blocked_seq']);

        members[name] = {
          ...(convId !== undefined ? { conversation_id: convId } : {}),
          ...(role !== undefined ? { role } : {}),
          ...(model !== undefined ? { model } : {}),
          ...(appliedModel !== undefined ? { applied_model: appliedModel } : {}),
          ...(desiredModel !== undefined ? { desired_model: desiredModel } : {}),
          ...(wakeMode !== undefined ? { wake_mode: wakeMode } : {}),
          ...(waitSince !== undefined ? { wait_since: waitSince } : {}),
          ...(lastReadSeq !== undefined ? { last_read_seq: lastReadSeq } : {}),
          ...(lastNudgedSeq !== undefined ? { last_nudged_seq: lastNudgedSeq } : {}),
          ...(lastParkBlockedSeq !== undefined ? { last_park_blocked_seq: lastParkBlockedSeq } : {}),
          ...(typeof raw['killed'] === 'boolean' ? { killed: raw['killed'] } : {}),
          phase,
          ...(desiredState !== undefined ? { desired_state: desiredState } : {}),
          node_id: localNodeId,
          owner_kind: 'AGENT',
          owner_label: `${name}@${localLabel}`,
          updated_at: updatedAt,
        };
      }
    }

    // 2. Remote sessions tagged with this swarmId
    for (const sess of remoteSessions) {
      const ctx = sess.swarmContext!;
      const hostDisplayName =
        input.hostDisplayNames?.get(sess.hostId) ?? sess.hostId;
      const baseKey = ctx.workerName.trim();
      if (!isSafeRecordKey(baseKey)) continue;
      let memberKey = baseKey;
      if (Object.prototype.hasOwnProperty.call(members, memberKey)) {
        memberKey = `${baseKey}@${hostDisplayName}`;
        if (Object.prototype.hasOwnProperty.call(members, memberKey)) {
          memberKey = `${baseKey}@${hostDisplayName}-${sess.sessionId.slice(0, 8)}`;
        }
      }
      if (!isSafeRecordKey(memberKey)) continue;

      const killed = sess.lifecycle === 'disposed';
      const wakeMode =
        sess.lifecycle === 'running' || sess.lifecycle === 'creating'
          ? 'working'
          : 'mentions';

      members[memberKey] = {
        conversation_id: sess.sessionId,
        role: ctx.role ?? 'worker',
        wake_mode: wakeMode,
        killed,
        phase: mapRemotePhase(sess.lifecycle),
        desired_state: killed ? 'KILLED' : 'RUNNING',
        node_id: sess.hostId,
        owner_kind: 'AGENT',
        owner_label: `${ctx.workerName}@${hostDisplayName}`,
        updated_at: normalizeIsoTimestamp(sess.updatedAt, nowIso),
      };
    }

    // 3. Board messages: prefer distributed E2EE board posts merged with local board.jsonl (deduplicated)
    const distBoard = input.distributedBoardsBySwarmId?.get(swarmId);
    let allMessages: readonly RemoteBoardViewerMessage[];
    if (distBoard && distBoard.posts.length > 0) {
      const merged: RemoteBoardViewerMessage[] = distBoard.posts.map((p) => {
        const hostName = input.hostDisplayNames?.get(p.senderHostId) ?? p.senderHostId.slice(0, 8);
        return {
          seq: p.seq,
          agent: `${p.senderWorker}@${hostName}`,
          text: p.text,
          time: p.time,
          ...(p.channel ? { channel: p.channel } : {}),
        };
      });
      allMessages = merged;
    } else if (local && local.hasBoardFile) {
      allMessages = local.boardMessages;
    } else {
      allMessages = input.remoteMessagesBySwarmId?.get(swarmId) ?? [];
    }

    const head = allMessages.reduce((max, m) => (m.seq > max ? m.seq : max), 0);
    const messages = rosterOnly
      ? []
      : allMessages.filter((m) => m.seq > since);

    const title =
      local?.members?.title ??
      local?.plan?.title ??
      `Swarm ${swarmId.slice(0, 12)}`;

    return {
      version: 1,
      swarm_id: swarmId,
      title,
      head,
      since,
      members,
      messages,
    };
  }
}
