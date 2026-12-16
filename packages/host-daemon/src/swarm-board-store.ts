import { existsSync, lstatSync, readdirSync, readFileSync, unlinkSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  ensureOwnerOnlyDir,
  SWARM_BOARD_DEFAULT_TTL_MS,
  SWARM_BOARD_MAX_CIPHERTEXT_BYTES,
  SWARM_BOARD_MAX_RETAINED_POSTS,
  SWARM_BOARD_MAX_WAKE_TARGETS,
  SwarmBoardEncryptedEntrySchema,
  SwarmBoardMemberRecordSchema,
  SwarmBoardPostSubmitSchema,
  SwarmIdSchema,
  SwarmRegistryEntrySchema,
  writeFileAtomic,
  type SwarmBoardEncryptedEntry,
  type SwarmBoardMemberRecord,
  type SwarmBoardPostSubmit,
  type SwarmRegistryEntry,
  type WrappedSwarmBoardKey,
} from '@ag-remote/protocol';

const SWARM_REGISTRY_MAX_ENTRIES = 256;
const SWARM_REGISTRY_META_SUFFIX = '.meta.json';
const FORBIDDEN_WRAPPED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export type SwarmBoardStoreListener = (entry: SwarmBoardEncryptedEntry) => void;

interface SwarmBoardMemoryState {
  readonly swarmId: string;
  nextSeq: number;
  readonly entries: SwarmBoardEncryptedEntry[];
  readonly byClientPostId: Map<string, SwarmBoardEncryptedEntry>;
  readonly members: Map<string, SwarmBoardMemberRecord>;
  readonly listeners: Set<SwarmBoardStoreListener>;
}

const MAX_STORE_FILE_BYTES = 16 * 1024 * 1024; // 16 MiB defensive read ceiling
const MAX_BOARD_MEMBERS = 256;
const MAX_SWARM_BOARDS = 64;

/**
 * Overlay Peer-Hosted E2EE Distributed Swarm Board store persisted under
 * `<dataDir>/swarm-boards/<swarmId>.jsonl` with owner-only ACLs.
 *
 * Implements the exact same zero-knowledge E2EE board contract as the GCP `SwarmBoard` gateway
 * so fleets can coordinate autonomously over Overlay/LAN HTTPS even when the broker is
 * offline or quota-exhausted.
 */
export class SwarmBoardStore {
  readonly boardsDir: string;
  readonly #boards = new Map<string, SwarmBoardMemoryState>();

  constructor(boardsDir: string) {
    this.boardsDir = resolve(boardsDir);
  }

  #validateSwarmId(raw: string): string {
    const parsed = SwarmIdSchema.safeParse(raw);
    if (!parsed.success) {
      throw new Error(`Invalid swarmId "${raw}": ${parsed.error.message}`);
    }
    return parsed.data;
  }

  #filePathFor(swarmId: string): string {
    const safeId = this.#validateSwarmId(swarmId);
    return join(this.boardsDir, `${safeId}.jsonl`);
  }

  #loadBoardIfExists(rawSwarmId: string): SwarmBoardMemoryState | null {
    const swarmId = this.#validateSwarmId(rawSwarmId);
    const existing = this.#boards.get(swarmId);
    if (existing) return existing;
    const filePath = this.#filePathFor(swarmId);
    if (!existsSync(filePath)) return null;
    return this.#getOrLoadBoard(swarmId);
  }

  #getOrLoadBoard(rawSwarmId: string): SwarmBoardMemoryState {
    const swarmId = this.#validateSwarmId(rawSwarmId);
    const existing = this.#boards.get(swarmId);
    if (existing) return existing;
    if (this.#boards.size >= MAX_SWARM_BOARDS) {
      throw new Error(`Swarm board capacity limit reached (max ${MAX_SWARM_BOARDS} active boards).`);
    }

    const state: SwarmBoardMemoryState = {
      swarmId,
      nextSeq: 1,
      entries: [],
      byClientPostId: new Map(),
      members: new Map(),
      listeners: new Set(),
    };

    const filePath = this.#filePathFor(swarmId);
    if (existsSync(filePath)) {
      try {
        const st = lstatSync(filePath);
        if (st.isFile() && !st.isSymbolicLink() && st.size <= MAX_STORE_FILE_BYTES) {
          const text = readFileSync(filePath, 'utf8');
          for (const line of text.split(/\r?\n/)) {
            const trimmed = line.trim();
            if (!trimmed) continue;
            try {
              const parsed = SwarmBoardEncryptedEntrySchema.safeParse(JSON.parse(trimmed));
              if (!parsed.success) continue;
              const entry = parsed.data;
              const dedupeKey = `${entry.senderHostId}:${entry.clientPostId}`;
              if (!state.byClientPostId.has(dedupeKey)) {
                state.entries.push(entry);
                state.byClientPostId.set(dedupeKey, entry);
                if (entry.seq >= state.nextSeq) {
                  state.nextSeq = entry.seq + 1;
                }
              }
            } catch {
              // ignore malformed line
            }
          }
          if (state.entries.length > SWARM_BOARD_MAX_RETAINED_POSTS) {
            const dropped = state.entries.splice(
              0,
              state.entries.length - SWARM_BOARD_MAX_RETAINED_POSTS,
            );
            for (const d of dropped) {
              state.byClientPostId.delete(`${d.senderHostId}:${d.clientPostId}`);
            }
          }
        }
      } catch {
        // ignore unreadable store file on initial load
      }
    }

    this.#boards.set(swarmId, state);
    return state;
  }

  #persist(state: SwarmBoardMemoryState): void {
    ensureOwnerOnlyDir(this.boardsDir);
    const filePath = this.#filePathFor(state.swarmId);
    const content =
      state.entries.map((e) => JSON.stringify(e)).join('\n') +
      (state.entries.length > 0 ? '\n' : '');
    writeFileAtomic(filePath, content, { ownerOnly: true });
  }

  appendPost(
    rawSwarmId: string,
    rawSubmit: SwarmBoardPostSubmit,
  ): { readonly entry: SwarmBoardEncryptedEntry; readonly duplicate: boolean } {
    const submit = SwarmBoardPostSubmitSchema.parse(rawSubmit);
    const ivBytes = Buffer.from(submit.ivB64u, 'base64url');
    if (ivBytes.byteLength !== 12) {
      throw new Error(`Invalid swarm board IV length: expected 12 bytes, got ${ivBytes.byteLength}.`);
    }
    const ctBytes = Buffer.from(submit.ciphertextB64u, 'base64url');
    if (ctBytes.byteLength <= 16 || ctBytes.byteLength > SWARM_BOARD_MAX_CIPHERTEXT_BYTES) {
      throw new Error(
        `Swarm board ciphertext out of bounds (${ctBytes.byteLength} bytes; max ${SWARM_BOARD_MAX_CIPHERTEXT_BYTES}).`,
      );
    }
    if (submit.wakeTargets.length > SWARM_BOARD_MAX_WAKE_TARGETS) {
      throw new Error(`Too many wakeTargets (max ${SWARM_BOARD_MAX_WAKE_TARGETS}).`);
    }

    const state = this.#getOrLoadBoard(rawSwarmId);
    const dedupeKey = `${submit.senderHostId}:${submit.clientPostId}`;
    const dup = state.byClientPostId.get(dedupeKey);
    if (dup) {
      return { entry: dup, duplicate: true };
    }

    const entry: SwarmBoardEncryptedEntry = {
      seq: state.nextSeq,
      clientPostId: submit.clientPostId,
      senderHostId: submit.senderHostId,
      senderWorker: submit.senderWorker,
      channel: submit.channel,
      wakeTargets: [...submit.wakeTargets],
      ivB64u: submit.ivB64u,
      ciphertextB64u: submit.ciphertextB64u,
      createdAt: new Date().toISOString(),
    };
    state.nextSeq += 1;
    state.entries.push(entry);
    state.byClientPostId.set(dedupeKey, entry);

    if (state.entries.length > SWARM_BOARD_MAX_RETAINED_POSTS) {
      const dropped = state.entries.splice(
        0,
        state.entries.length - SWARM_BOARD_MAX_RETAINED_POSTS,
      );
      for (const d of dropped) {
        state.byClientPostId.delete(`${d.senderHostId}:${d.clientPostId}`);
      }
    }

    this.#persist(state);

    for (const listener of state.listeners) {
      try {
        listener(entry);
      } catch {
        // isolate subscriber errors
      }
    }

    return { entry, duplicate: false };
  }

  listPosts(
    rawSwarmId: string,
    since = 0,
    limit = 200,
  ): { readonly swarmId: string; readonly headSeq: number; readonly posts: SwarmBoardEncryptedEntry[] } {
    const swarmId = this.#validateSwarmId(rawSwarmId);
    const state = this.#loadBoardIfExists(swarmId);
    if (!state) {
      return { swarmId, headSeq: 0, posts: [] };
    }
    const safeSince = Math.max(0, Math.floor(since));
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    const headSeq = state.entries.length > 0 ? state.entries[state.entries.length - 1]!.seq : 0;
    const posts = state.entries.filter((e) => e.seq > safeSince).slice(0, safeLimit);
    return {
      swarmId: state.swarmId,
      headSeq,
      posts,
    };
  }

  upsertMember(rawSwarmId: string, rawMember: SwarmBoardMemberRecord): SwarmBoardMemberRecord {
    const member = SwarmBoardMemberRecordSchema.parse(rawMember);
    const state = this.#getOrLoadBoard(rawSwarmId);
    const key = `${member.hostId}:${member.workerName}`;
    state.members.set(key, member);
    if (state.members.size > MAX_BOARD_MEMBERS) {
      const oldestKey = state.members.keys().next().value;
      if (oldestKey !== undefined) state.members.delete(oldestKey);
    }
    return member;
  }

  listMembers(rawSwarmId: string): SwarmBoardMemberRecord[] {
    const swarmId = this.#validateSwarmId(rawSwarmId);
    const state = this.#loadBoardIfExists(swarmId);
    if (!state) return [];
    return [...state.members.values()].sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }

  subscribe(rawSwarmId: string, listener: SwarmBoardStoreListener): () => void {
    const state = this.#getOrLoadBoard(rawSwarmId);
    state.listeners.add(listener);
    return () => {
      state.listeners.delete(listener);
    };
  }

  #metaFilePathFor(swarmId: string): string {
    const path = resolve(this.boardsDir, `${swarmId}${SWARM_REGISTRY_META_SUFFIX}`);
    const base = resolve(this.boardsDir);
    if (!path.startsWith(base)) {
      throw new Error(`Invalid swarm metadata path for "${swarmId}".`);
    }
    return path;
  }

  #loadMetaEntryIfExists(swarmId: string): SwarmRegistryEntry | null {
    const metaPath = this.#metaFilePathFor(swarmId);
    if (!existsSync(metaPath)) return null;
    try {
      const stat = lstatSync(metaPath);
      if (stat.isSymbolicLink() || !stat.isFile()) return null;
      const parsed = SwarmRegistryEntrySchema.safeParse(JSON.parse(readFileSync(metaPath, 'utf8')));
      return parsed.success ? (parsed.data as SwarmRegistryEntry) : null;
    } catch {
      return null;
    }
  }

  #isRegistryEntryExpired(entry: SwarmRegistryEntry, nowMs: number): boolean {
    const updatedMs = Date.parse(entry.updatedAt);
    if (!Number.isFinite(updatedMs)) return false;
    return nowMs - updatedMs > SWARM_BOARD_DEFAULT_TTL_MS;
  }

  upsertRegistryEntry(rawEntry: SwarmRegistryEntry): SwarmRegistryEntry {
    const incoming = SwarmRegistryEntrySchema.parse(rawEntry) as SwarmRegistryEntry;
    const swarmId = this.#validateSwarmId(incoming.swarmId);
    const nowMs = Date.now();
    const existing = this.#loadMetaEntryIfExists(swarmId);

    let merged: SwarmRegistryEntry = {
      ...incoming,
      swarmId,
      updatedAt: new Date(
        Math.max(
          Date.parse(incoming.updatedAt) || 0,
          existing ? Date.parse(existing.updatedAt) || 0 : 0,
          nowMs,
        ),
      ).toISOString(),
    };

    if (existing && !this.#isRegistryEntryExpired(existing, nowMs)) {
      const channels = [...new Set([...existing.channels, ...incoming.channels])].slice(0, 16);
      const participantHostIds = [
        ...new Set([...existing.participantHostIds, ...incoming.participantHostIds]),
      ].slice(0, 128);
      const wrappedKeys: Record<string, WrappedSwarmBoardKey> = Object.create(null) as Record<
        string,
        WrappedSwarmBoardKey
      >;
      for (const [k, v] of Object.entries(existing.wrappedKeys)) {
        if (!FORBIDDEN_WRAPPED_KEYS.has(k)) wrappedKeys[k] = v;
      }
      for (const [k, v] of Object.entries(incoming.wrappedKeys)) {
        if (!FORBIDDEN_WRAPPED_KEYS.has(k)) wrappedKeys[k] = v;
      }
      const wrappedEntries = Object.entries(wrappedKeys).slice(0, 64);
      const boundedWrapped: Record<string, WrappedSwarmBoardKey> = Object.create(null) as Record<
        string,
        WrappedSwarmBoardKey
      >;
      for (const [k, v] of wrappedEntries) {
        boundedWrapped[k] = v;
      }

      const headSeq =
        existing.headSeq !== undefined || incoming.headSeq !== undefined
          ? Math.max(existing.headSeq ?? 0, incoming.headSeq ?? 0)
          : undefined;

      const resolvedTitle = incoming.title ?? existing.title;
      const resolvedTargetHostId = incoming.targetHostId ?? existing.targetHostId;
      const resolvedFingerprint =
        incoming.certFingerprintSha256 ?? existing.certFingerprintSha256;
      const resolvedTlsMode = incoming.tlsMode ?? existing.tlsMode;

      merged = SwarmRegistryEntrySchema.parse({
        schemaVersion: 1,
        swarmId,
        ...(resolvedTitle !== undefined ? { title: resolvedTitle } : {}),
        creatorHostId: existing.creatorHostId,
        backend: incoming.backend,
        endpointUrl: incoming.endpointUrl,
        ...(resolvedTargetHostId !== undefined ? { targetHostId: resolvedTargetHostId } : {}),
        ...(resolvedFingerprint !== undefined
          ? { certFingerprintSha256: resolvedFingerprint }
          : {}),
        ...(resolvedTlsMode !== undefined ? { tlsMode: resolvedTlsMode } : {}),
        channels,
        participantHostIds,
        wrappedKeys: boundedWrapped,
        ...(headSeq !== undefined ? { headSeq } : {}),
        createdAt: existing.createdAt,
        updatedAt: merged.updatedAt,
      }) as SwarmRegistryEntry;
    }

    ensureOwnerOnlyDir(this.boardsDir);
    const metaPath = this.#metaFilePathFor(swarmId);
    writeFileAtomic(metaPath, `${JSON.stringify(merged, null, 2)}\n`, { ownerOnly: true });

    // Enforce bounded active count (evicting expired and oldest entries beyond 256).
    const active = this.listRegistryEntries();
    if (active.length > SWARM_REGISTRY_MAX_ENTRIES) {
      for (const overflowEntry of active.slice(SWARM_REGISTRY_MAX_ENTRIES)) {
        try {
          unlinkSync(this.#metaFilePathFor(overflowEntry.swarmId));
        } catch {
          // ignore best-effort eviction
        }
      }
    }

    return merged;
  }

  listRegistryEntries(): SwarmRegistryEntry[] {
    if (!existsSync(this.boardsDir)) return [];
    const nowMs = Date.now();
    const entries: SwarmRegistryEntry[] = [];
    for (const fileName of readdirSync(this.boardsDir)) {
      if (!fileName.endsWith(SWARM_REGISTRY_META_SUFFIX)) continue;
      const swarmId = fileName.slice(0, -SWARM_REGISTRY_META_SUFFIX.length);
      if (!SwarmIdSchema.safeParse(swarmId).success) continue;
      const loaded = this.#loadMetaEntryIfExists(swarmId);
      if (!loaded) continue;
      if (this.#isRegistryEntryExpired(loaded, nowMs)) {
        try {
          unlinkSync(this.#metaFilePathFor(swarmId));
        } catch {
          // ignore cleanup
        }
        continue;
      }
      entries.push(loaded);
    }
    return entries.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }
}
