import { existsSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  ensureOwnerOnlyDir,
  writeFileAtomic,
  type RemoteSessionState,
  type SessionLifecycle,
} from '@ag-remote/protocol';

export const DEFAULT_SESSION_HISTORY_MAX_ENTRIES = 500;
export const DEFAULT_SESSION_HISTORY_MAX_LINE_BYTES = 16 * 1024;

export interface SessionHistoryRecord {
  readonly schemaVersion: 1;
  readonly creatorPeerHostId: string;
  readonly session: RemoteSessionState;
}

export interface SessionHistoryListFilter {
  readonly workspaceId?: string | undefined;
  readonly status?: SessionLifecycle | undefined;
  readonly swarmId?: string | undefined;
}

function truncateUtf8(text: string, maxBytes: number): { readonly text: string; readonly truncated: boolean } {
  if (maxBytes <= 0) return { text: '', truncated: Buffer.byteLength(text, 'utf8') > 0 };
  const buf = Buffer.from(text, 'utf8');
  if (buf.byteLength <= maxBytes) {
    return { text, truncated: false };
  }
  const suffix = '\n...[truncated]';
  const suffixBytes = Buffer.byteLength(suffix, 'utf8');
  const keepBytes = Math.max(0, maxBytes - suffixBytes);
  let slice = buf.subarray(0, keepBytes).toString('utf8');
  if (slice.endsWith('\uFFFD')) {
    slice = slice.slice(0, -1);
  }
  return { text: `${slice}${suffix}`, truncated: true };
}

function compactSessionHistoryRecord(
  creatorPeerHostId: string,
  rawSession: RemoteSessionState,
  maxLineBytes: number,
): SessionHistoryRecord {
  const baseSession: RemoteSessionState = {
    ...rawSession,
    inputNeeded: [],
    persistedHistory: true,
    ...(rawSession.latestSnapshot !== undefined
      ? {
          latestSnapshot: {
            ...rawSession.latestSnapshot,
            modifiedFiles: rawSession.latestSnapshot.modifiedFiles.slice(0, 64),
          },
        }
      : {}),
  };

  const makeRecord = (session: RemoteSessionState): SessionHistoryRecord => ({
    schemaVersion: 1,
    creatorPeerHostId,
    session,
  });

  let candidate = makeRecord(baseSession);
  if (Buffer.byteLength(JSON.stringify(candidate), 'utf8') <= maxLineBytes) {
    return candidate;
  }

  if (baseSession.latestSnapshot !== undefined) {
    const budget = Math.max(512, Math.floor(maxLineBytes / 2));
    const shrunk = truncateUtf8(baseSession.latestSnapshot.text, budget);
    candidate = makeRecord({
      ...baseSession,
      latestSnapshot: {
        ...baseSession.latestSnapshot,
        text: shrunk.text,
        truncated: baseSession.latestSnapshot.truncated || shrunk.truncated,
        modifiedFiles: baseSession.latestSnapshot.modifiedFiles.slice(0, 16),
      },
    });
    if (Buffer.byteLength(JSON.stringify(candidate), 'utf8') <= maxLineBytes) {
      return candidate;
    }

    candidate = makeRecord({
      ...baseSession,
      latestSnapshot: {
        ...baseSession.latestSnapshot,
        text: '',
        truncated: true,
        modifiedFiles: [],
      },
    });
    if (Buffer.byteLength(JSON.stringify(candidate), 'utf8') <= maxLineBytes) {
      return candidate;
    }
  }

  // Last-resort compaction when delegationChain or swarmContext metadata is large.
  return makeRecord({
    sessionId: baseSession.sessionId,
    driverKind: baseSession.driverKind,
    ...(baseSession.driverProfile !== undefined ? { driverProfile: baseSession.driverProfile } : {}),
    driverSessionId: baseSession.driverSessionId,
    hostId: baseSession.hostId,
    ...(baseSession.workspaceId !== undefined ? { workspaceId: baseSession.workspaceId } : {}),
    ...(baseSession.workspacePath !== undefined ? { workspacePath: baseSession.workspacePath } : {}),
    isolationMode: baseSession.isolationMode,
    ...(baseSession.worktreeBranch !== undefined ? { worktreeBranch: baseSession.worktreeBranch } : {}),
    ...(baseSession.swarmContext !== undefined ? { swarmContext: baseSession.swarmContext } : {}),
    ...(baseSession.landingMode !== undefined ? { landingMode: baseSession.landingMode } : {}),
    effectiveMode: baseSession.effectiveMode,
    notInherited: baseSession.notInherited,
    lifecycle: baseSession.lifecycle,
    origin: baseSession.origin,
    delegationChain: baseSession.delegationChain.slice(-4),
    lastEventSeq: baseSession.lastEventSeq,
    queuedCount: 0,
    inputNeeded: [],
    persistedHistory: true,
    createdAt: baseSession.createdAt,
    updatedAt: baseSession.updatedAt,
  });
}

export class SessionHistoryStore {
  readonly filePath: string;
  readonly #maxEntries: number;
  readonly #maxLineBytes: number;
  readonly #records = new Map<string, SessionHistoryRecord>();

  constructor(
    filePath: string,
    opts?: { readonly maxEntries?: number | undefined; readonly maxLineBytes?: number | undefined },
  ) {
    this.filePath = filePath;
    this.#maxEntries = Math.max(1, opts?.maxEntries ?? DEFAULT_SESSION_HISTORY_MAX_ENTRIES);
    this.#maxLineBytes = Math.max(2048, opts?.maxLineBytes ?? DEFAULT_SESSION_HISTORY_MAX_LINE_BYTES);
    this.#loadFromDisk();
  }

  #loadFromDisk(): void {
    if (!existsSync(this.filePath)) return;
    try {
      const raw = readFileSync(this.filePath, 'utf8');
      for (const line of raw.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const parsed = JSON.parse(trimmed) as Partial<SessionHistoryRecord>;
          if (
            parsed?.schemaVersion === 1 &&
            typeof parsed.creatorPeerHostId === 'string' &&
            parsed.session &&
            typeof parsed.session.sessionId === 'string'
          ) {
            const sid = parsed.session.sessionId;
            if (this.#records.has(sid)) {
              this.#records.delete(sid);
            }
            this.#records.set(sid, {
              schemaVersion: 1,
              creatorPeerHostId: parsed.creatorPeerHostId,
              session: {
                ...parsed.session,
                persistedHistory: true,
              },
            });
          }
        } catch {
          // Ignore malformed tail line
        }
      }
      this.#trimToCap();
    } catch {
      // Non-fatal if history file is temporarily unreadable
    }
  }

  #trimToCap(): void {
    while (this.#records.size > this.#maxEntries) {
      const oldestKey = this.#records.keys().next().value;
      if (oldestKey === undefined) break;
      this.#records.delete(oldestKey);
    }
  }

  #persist(): void {
    ensureOwnerOnlyDir(dirname(this.filePath));
    const lines = [...this.#records.values()].map((entry) => JSON.stringify(entry));
    const content = lines.length > 0 ? `${lines.join('\n')}\n` : '';
    writeFileAtomic(this.filePath, content, { ownerOnly: true });
  }

  record(creatorPeerHostId: string, session: RemoteSessionState): void {
    const compacted = compactSessionHistoryRecord(creatorPeerHostId, session, this.#maxLineBytes);
    if (this.#records.has(session.sessionId)) {
      this.#records.delete(session.sessionId);
    }
    this.#records.set(session.sessionId, compacted);
    this.#trimToCap();
    this.#persist();
  }

  get(sessionId: string): SessionHistoryRecord | undefined {
    const found = this.#records.get(sessionId);
    if (!found) return undefined;
    return {
      schemaVersion: 1,
      creatorPeerHostId: found.creatorPeerHostId,
      session: {
        ...found.session,
        persistedHistory: true,
      },
    };
  }

  list(filter?: SessionHistoryListFilter): SessionHistoryRecord[] {
    const out: SessionHistoryRecord[] = [];
    const values = [...this.#records.values()].reverse();
    for (const item of values) {
      const s = item.session;
      if (filter?.workspaceId && s.workspaceId !== filter.workspaceId) continue;
      if (filter?.status && s.lifecycle !== filter.status) continue;
      if (filter?.swarmId && s.swarmContext?.swarmId !== filter.swarmId) continue;
      out.push({
        schemaVersion: 1,
        creatorPeerHostId: item.creatorPeerHostId,
        session: {
          ...s,
          persistedHistory: true,
        },
      });
    }
    return out;
  }
}
