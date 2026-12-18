import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync, type SQLInputValue, type StatementSync } from 'node:sqlite';
import {
  PUSH_NOTIFICATION_TABLE,
  TASK_TABLE,
  type PushNotificationConfigRow,
  type TaskRow,
} from '@a2a-js/sdk/server/database';
import { ensureOwnerOnlyDir, hardenOwnerOnlyAcl } from '@ag-remote/protocol';
import {
  CompiledQuery,
  Kysely,
  SqliteAdapter,
  SqliteIntrospector,
  SqliteQueryCompiler,
  type DatabaseConnection,
  type DatabaseIntrospector,
  type Dialect,
  type DialectAdapter,
  type Driver,
  type QueryCompiler,
  type QueryResult,
  type TransactionSettings,
} from 'kysely';

export interface A2aTaskDatabase {
  [TASK_TABLE]: TaskRow;
  [PUSH_NOTIFICATION_TABLE]: PushNotificationConfigRow;
}

export interface NodeSqliteDialectConfig {
  readonly database: DatabaseSync | (() => DatabaseSync | Promise<DatabaseSync>);
  readonly onCreateConnection?: ((connection: DatabaseConnection) => Promise<void>) | undefined;
  readonly mutex?: ConnectionMutex | undefined;
}

export interface PruneTerminalTasksOptions {
  readonly maxStoredTasks: number;
  readonly retentionDays: number;
  readonly nowMs?: number | undefined;
}

export interface ReconcileOrphanedTasksOptions {
  readonly isLiveTask: (row: {
    readonly id: string;
    readonly contextId: string;
    readonly metadata: string | null;
  }) => boolean;
  readonly reason: string;
  readonly nowMs?: number | undefined;
}

export interface A2aSqliteDatabaseHandle {
  readonly db: Kysely<A2aTaskDatabase>;
  readonly rawDb: DatabaseSync;
  runExclusive<T>(fn: () => T | Promise<T>): Promise<T>;
  pruneTerminalTasks(opts: PruneTerminalTasksOptions): Promise<number>;
  reconcileOrphanedTasks(opts: ReconcileOrphanedTasksOptions): Promise<number>;
  close(): Promise<void>;
}

const TERMINAL_TASK_STATES = [
  'TASK_STATE_COMPLETED',
  'TASK_STATE_FAILED',
  'TASK_STATE_CANCELED',
  'TASK_STATE_REJECTED',
] as const;

/**
 * Exact idempotent SQLite schema matching `@a2a-js/sdk@1.3.0` `DatabaseTaskStore`
 * (the legacy `push_notification_configs` table is retained for backwards schema compatibility;
 * push notifications are unconditionally disabled at the server layer).
 */
export const A2A_SQLITE_SCHEMA_DDL = `
create table if not exists "tasks" (
  "tenant" varchar(255) collate binary not null,
  "owner" varchar(255) collate binary not null,
  "id" varchar(36) collate binary not null,
  "context_id" varchar(36) collate binary not null,
  "status_last_updated" bigint not null,
  "status_state" varchar(255) collate binary,
  "status" text,
  "artifacts" text,
  "history" text,
  "metadata" text,
  "protocol_version" varchar(255),
  constraint "tasks_pkey" primary key ("tenant", "owner", "id")
);
create index if not exists "tasks_scope_updated_idx" on "tasks" ("tenant", "owner", "status_last_updated", "id");
create index if not exists "tasks_scope_context_updated_idx" on "tasks" ("tenant", "owner", "context_id", "status_last_updated", "id");

create table if not exists "push_notification_configs" (
  "tenant" varchar(255) collate binary not null,
  "owner" varchar(255) collate binary not null,
  "task_id" varchar(36) collate binary not null,
  "config_id" varchar(36) collate binary not null,
  "config_data" text,
  "protocol_version" varchar(255),
  constraint "push_notification_configs_pkey" primary key ("tenant", "owner", "task_id", "config_id")
);
`;

function normalizeSqlParams(params: readonly unknown[]): SQLInputValue[] {
  const out: SQLInputValue[] = new Array(params.length);
  for (let i = 0; i < params.length; i += 1) {
    const value = params[i];
    if (value === undefined || value === null) {
      out[i] = null;
    } else if (typeof value === 'boolean') {
      out[i] = value ? 1 : 0;
    } else if (
      typeof value === 'number' ||
      typeof value === 'bigint' ||
      typeof value === 'string'
    ) {
      out[i] = value;
    } else if (ArrayBuffer.isView(value)) {
      out[i] =
        value.buffer instanceof ArrayBuffer
          ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
          : Uint8Array.from(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
    } else if (value instanceof ArrayBuffer) {
      out[i] = new Uint8Array(value);
    } else if (value instanceof Date) {
      out[i] = value.toISOString();
    } else {
      out[i] = JSON.stringify(value);
    }
  }
  return out;
}

export class ConnectionMutex {
  #locked = false;
  readonly #waiters: Array<() => void> = [];

  async acquire(): Promise<void> {
    if (!this.#locked) {
      this.#locked = true;
      return;
    }
    await new Promise<void>((resolve) => {
      this.#waiters.push(resolve);
    });
  }

  release(): void {
    const next = this.#waiters.shift();
    if (next) {
      next();
    } else {
      this.#locked = false;
    }
  }
}

class NodeSqliteConnection implements DatabaseConnection {
  readonly #db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.#db = db;
  }

  async executeQuery<R>(compiledQuery: CompiledQuery): Promise<QueryResult<R>> {
    const stmt: StatementSync = this.#db.prepare(compiledQuery.sql);
    const params = normalizeSqlParams(compiledQuery.parameters);
    if (stmt.columns().length > 0) {
      const rawRows = stmt.all(...params);
      const rows = rawRows.map((row) => ({ ...row }) as R);
      return { rows };
    }
    const info = stmt.run(...params);
    return {
      rows: [],
      numAffectedRows: BigInt(info.changes),
      insertId: BigInt(info.lastInsertRowid),
    };
  }

  async *streamQuery<R>(
    compiledQuery: CompiledQuery,
    chunkSize = 1,
  ): AsyncIterableIterator<QueryResult<R>> {
    const stmt: StatementSync = this.#db.prepare(compiledQuery.sql);
    if (stmt.columns().length === 0) {
      throw new Error('node:sqlite dialect only supports streaming for queries returning rows.');
    }
    const params = normalizeSqlParams(compiledQuery.parameters);
    const batchSize = Number.isInteger(chunkSize) && chunkSize > 0 ? chunkSize : 1;
    let batch: R[] = [];
    for (const row of stmt.iterate(...params)) {
      batch.push({ ...row } as R);
      if (batch.length >= batchSize) {
        yield { rows: batch };
        batch = [];
      }
    }
    if (batch.length > 0) {
      yield { rows: batch };
    }
  }
}

class NodeSqliteDriver implements Driver {
  readonly #config: NodeSqliteDialectConfig;
  readonly #mutex: ConnectionMutex;
  #db: DatabaseSync | undefined;
  #connection: NodeSqliteConnection | undefined;
  #destroyed = false;

  constructor(config: NodeSqliteDialectConfig) {
    this.#config = config;
    this.#mutex = config.mutex ?? new ConnectionMutex();
  }

  async init(): Promise<void> {
    if (this.#connection) return;
    this.#db =
      typeof this.#config.database === 'function'
        ? await this.#config.database()
        : this.#config.database;
    this.#connection = new NodeSqliteConnection(this.#db);
    if (this.#config.onCreateConnection) {
      await this.#config.onCreateConnection(this.#connection);
    }
  }

  async acquireConnection(): Promise<DatabaseConnection> {
    await this.#mutex.acquire();
    try {
      if (!this.#connection) {
        await this.init();
      }
      if (!this.#connection) {
        throw new Error('NodeSqliteDriver failed to initialize database connection.');
      }
      return this.#connection;
    } catch (err) {
      this.#mutex.release();
      throw err;
    }
  }

  async beginTransaction(
    connection: DatabaseConnection,
    _settings: TransactionSettings,
  ): Promise<void> {
    await connection.executeQuery(CompiledQuery.raw('begin'));
  }

  async commitTransaction(connection: DatabaseConnection): Promise<void> {
    if (this.#db?.isTransaction) {
      await connection.executeQuery(CompiledQuery.raw('commit'));
    }
  }

  async rollbackTransaction(connection: DatabaseConnection): Promise<void> {
    if (this.#db?.isTransaction) {
      await connection.executeQuery(CompiledQuery.raw('rollback'));
    }
  }

  async releaseConnection(_connection: DatabaseConnection): Promise<void> {
    this.#mutex.release();
  }

  async destroy(): Promise<void> {
    if (this.#destroyed) return;
    this.#destroyed = true;
    await this.#mutex.acquire();
    try {
      if (this.#db?.isOpen) {
        this.#db.close();
      }
    } finally {
      this.#connection = undefined;
      this.#mutex.release();
    }
  }
}

/**
 * Lightweight Kysely dialect over Node 26's built-in `node:sqlite` (`DatabaseSync`),
 * avoiding native addons so single-file `.mjs` bundles remain zero-`node_modules`.
 * Returns `SqliteIntrospector` so `@a2a-js/sdk/server/database` detects SQLite.
 */
export class NodeSqliteDialect implements Dialect {
  readonly #config: NodeSqliteDialectConfig;

  constructor(config: NodeSqliteDialectConfig) {
    this.#config = config;
  }

  createDriver(): Driver {
    return new NodeSqliteDriver(this.#config);
  }

  createQueryCompiler(): QueryCompiler {
    return new SqliteQueryCompiler();
  }

  createAdapter(): DialectAdapter {
    return new SqliteAdapter();
  }

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  createIntrospector(db: Kysely<any>): DatabaseIntrospector {
    return new SqliteIntrospector(db);
  }
}

function isInMemorySqlitePath(dbPath: string): boolean {
  return dbPath === ':memory:' || dbPath.startsWith('file::memory:');
}

/**
 * Opens (or creates) an A2A v1.0 SQLite task store backed by Node's built-in `node:sqlite`,
 * configures WAL + busy timeout + foreign keys, runs the idempotent SDK DDL, applies
 * owner-only file permissions for on-disk databases, and returns a Kysely handle with
 * terminal-task retention pruning.
 */
export function createA2aSqliteDatabase(dbPath: string): A2aSqliteDatabaseHandle {
  const inMemory = isInMemorySqlitePath(dbPath);
  if (!inMemory) {
    ensureOwnerOnlyDir(dirname(dbPath));
  }

  const rawDb = new DatabaseSync(dbPath, {
    enableForeignKeyConstraints: true,
    timeout: 5000,
  });

  try {
    rawDb.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
    rawDb.exec(A2A_SQLITE_SCHEMA_DDL);
  } catch (err) {
    if (rawDb.isOpen) {
      rawDb.close();
    }
    throw err;
  }

  if (!inMemory) {
    if (existsSync(dbPath)) {
      hardenOwnerOnlyAcl(dbPath, false);
    }
    for (const suffix of ['-wal', '-shm']) {
      const sidecar = `${dbPath}${suffix}`;
      if (existsSync(sidecar)) {
        try {
          hardenOwnerOnlyAcl(sidecar, false);
        } catch {
          // Best-effort WAL sidecar ACL hardening
        }
      }
    }
  }

  const mutex = new ConnectionMutex();
  const runExclusive = async <T>(fn: () => T | Promise<T>): Promise<T> => {
    await mutex.acquire();
    try {
      return await fn();
    } finally {
      mutex.release();
    }
  };

  const db = new Kysely<A2aTaskDatabase>({
    dialect: new NodeSqliteDialect({ database: rawDb, mutex }),
  });

  const pruneByAgeStmt = rawDb.prepare(
    'DELETE FROM "tasks" WHERE "status_state" IN (?, ?, ?, ?) AND "status_last_updated" < ?',
  );
  const pruneByCountStmt = rawDb.prepare(
    `DELETE FROM "tasks" WHERE rowid IN (
      SELECT rowid FROM "tasks"
      WHERE "status_state" IN (?, ?, ?, ?)
      ORDER BY "status_last_updated" DESC, "id" DESC
      LIMIT -1 OFFSET ?
    )`,
  );
  const pruneOrphanPushStmt = rawDb.prepare(
    `DELETE FROM "push_notification_configs"
     WHERE NOT EXISTS (
       SELECT 1 FROM "tasks" t
       WHERE t."tenant" = "push_notification_configs"."tenant"
         AND t."owner" = "push_notification_configs"."owner"
         AND t."id" = "push_notification_configs"."task_id"
     )`,
  );

  const selectActiveTasksStmt = rawDb.prepare(
    `SELECT rowid, "id", "context_id", "metadata" FROM "tasks"
     WHERE "status_state" IN ('TASK_STATE_WORKING', 'TASK_STATE_INPUT_REQUIRED')`,
  );
  const markTaskFailedStmt = rawDb.prepare(
    `UPDATE "tasks"
     SET "status_state" = 'TASK_STATE_FAILED',
         "status_last_updated" = ?,
         "status" = ?
     WHERE rowid = ?`,
  );

  let closed = false;

  const pruneTerminalTasks = (opts: PruneTerminalTasksOptions): Promise<number> =>
    runExclusive(() => {
      if (closed || !rawDb.isOpen) return 0;
      const nowMs = opts.nowMs ?? Date.now();
      const retentionDays = Math.max(1, opts.retentionDays);
      const maxStoredTasks = Math.max(0, Math.floor(opts.maxStoredTasks));
      const cutoffMs = nowMs - retentionDays * 86_400_000;

      const ageRes = pruneByAgeStmt.run(
        TERMINAL_TASK_STATES[0],
        TERMINAL_TASK_STATES[1],
        TERMINAL_TASK_STATES[2],
        TERMINAL_TASK_STATES[3],
        cutoffMs,
      );
      const countRes = pruneByCountStmt.run(
        TERMINAL_TASK_STATES[0],
        TERMINAL_TASK_STATES[1],
        TERMINAL_TASK_STATES[2],
        TERMINAL_TASK_STATES[3],
        maxStoredTasks,
      );
      const totalDeleted = Number(ageRes.changes) + Number(countRes.changes);
      if (totalDeleted > 0) {
        pruneOrphanPushStmt.run();
      }
      return totalDeleted;
    });

  const reconcileOrphanedTasks = (opts: ReconcileOrphanedTasksOptions): Promise<number> =>
    runExclusive(() => {
      if (closed || !rawDb.isOpen) return 0;
      const nowMs = opts.nowMs ?? Date.now();
      const timestamp = new Date(nowMs).toISOString();
      const rows = selectActiveTasksStmt.all() as Array<{
        rowid: number | bigint;
        id: string;
        context_id: string;
        metadata: string | null;
      }>;
      let updated = 0;
      for (const row of rows) {
        if (
          opts.isLiveTask({
            id: row.id,
            contextId: row.context_id,
            metadata: typeof row.metadata === 'string' ? row.metadata : null,
          })
        ) {
          continue;
        }
        const statusJson = JSON.stringify({
          state: 'TASK_STATE_FAILED',
          timestamp,
          message: {
            messageId: randomUUID(),
            role: 'ROLE_AGENT',
            parts: [{ text: opts.reason }],
            taskId: row.id,
            contextId: row.context_id,
          },
        });
        const res = markTaskFailedStmt.run(nowMs, statusJson, row.rowid);
        updated += Number(res.changes);
      }
      return updated;
    });

  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    await db.destroy();
    if (rawDb.isOpen) {
      rawDb.close();
    }
  };

  return {
    db,
    rawDb,
    runExclusive,
    pruneTerminalTasks,
    reconcileOrphanedTasks,
    close,
  };
}
