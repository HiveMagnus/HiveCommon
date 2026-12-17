/**
 * The SQLite storage boundary the suite products share, over `@photostructure/sqlite` (an
 * optional peer dependency). That native module bundles its own SQLite, so the patched version a
 * product runs does not depend on the host's Node.js release.
 *
 * - `SqliteDatabase` refuses to open on an embedded SQLite below the suite's floor
 *   (`SQLITE_MINIMUM_VERSION`), opens an existing file without creating it (`fileMustExist`),
 *   and puts the SQLite code name (`SQLITE_BUSY`, `SQLITE_CONSTRAINT` …) on errors as
 *   `code`, so busy/locked retries and constraint checks keep working.
 * - Prepared statements can be reused per connection (`statementCacheSize`), and BLOB columns
 *   can be read as Buffers (`blobsAsBuffers`) for code written against Buffers.
 * - `immediateTransaction()` runs a write transaction on any connection with `exec()`,
 *   `node:sqlite` included.
 *
 * Node only. The driver loads when the first `SqliteDatabase` opens; the rest of the module
 * works without it.
 */
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import type { DatabaseSync, StatementSync, enhance } from '@photostructure/sqlite';

type Driver = typeof import('@photostructure/sqlite');
let driver: Driver | undefined;

/**
 * The driver, loaded on first use, so `immediateTransaction()` and the version check work
 * without the optional peer installed.
 */
function sqliteDriver(): Driver {
  if (!driver) {
    try {
      driver = createRequire(import.meta.url)('@photostructure/sqlite') as Driver;
    } catch (error) {
      throw new Error('SqliteDatabase needs the optional peer dependency @photostructure/sqlite', { cause: error });
    }
  }
  return driver;
}

/** The oldest embedded SQLite release the suite accepts. */
export const SQLITE_MINIMUM_VERSION = '3.54.1';

const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

function versionParts(version: string): [number, number, number] | undefined {
  const match = SEMVER.exec(version);
  return match ? [Number(match[1]), Number(match[2]), Number(match[3])] : undefined;
}

/**
 * Throw unless `version` (as `sqlite_version()` reports it) is `minimum` or later. A version that
 * is not plain `major.minor.patch` cannot be verified and is refused too.
 */
export function assertPatchedSqliteVersion(version: unknown, minimum: string = SQLITE_MINIMUM_VERSION): void {
  const floor = versionParts(minimum);
  if (!floor) throw new TypeError('The minimum SQLite version must be major.minor.patch');
  const parts = typeof version === 'string' ? versionParts(version) : undefined;
  if (!parts) throw new Error('Cannot verify embedded SQLite version');
  for (let index = 0; index < 3; index++) {
    const [have, need] = [parts[index] as number, floor[index] as number];
    if (have > need) return;
    if (have < need) throw new Error(`Embedded SQLite ${minimum} or later is required`);
  }
}

/** Run a driver call, copying the SQLite code name onto the error as `code`. */
function sqliteOperation<T>(action: () => T): T {
  try {
    return action();
  } catch (error) {
    if (error instanceof Error && 'sqliteCodeName' in error && typeof error.sqliteCodeName === 'string') {
      // Keep the native numeric details; `code` is what retry and constraint checks read.
      Object.assign(error, { code: error.sqliteCodeName });
    }
    throw error;
  }
}

/** A row with every Uint8Array column (a BLOB) copied into a Buffer. */
function bufferRow(row: unknown): unknown {
  if (row === undefined || row === null || typeof row !== 'object') return row;
  return Object.fromEntries(Object.entries(row).map(([key, value]: [string, unknown]) =>
    [key, value instanceof Uint8Array && !Buffer.isBuffer(value) ? Buffer.from(value) : value]));
}

export interface SqliteDatabaseOptions {
  /** Open read-only. */
  readonly readonly?: boolean;
  /** Refuse to create the file: open an existing on-disk database only (never `:memory:`). */
  readonly fileMustExist?: boolean;
  /** How long a call waits on a locked database, in milliseconds. Default 5000. */
  readonly timeout?: number;
  /**
   * Keep up to this many prepared statements per connection and hand the same one out for the
   * same SQL, the least recently used dropped first. Preparing usually costs several times
   * more than running a small query. Default 0: every `prepare()` prepares anew. While a cached
   * statement is shared, `iterate()` runs on a statement of its own, so a half-read iterator is
   * never reset by another call.
   */
  readonly statementCacheSize?: number;
  /** Return BLOB columns as Buffers rather than Uint8Arrays. Default false. */
  readonly blobsAsBuffers?: boolean;
}

/** A prepared statement. Every call goes through the error-code mapping. */
export class SqliteStatement {
  readonly #statement: StatementSync;
  readonly #row: ((row: unknown) => unknown) | undefined;
  readonly #iterationStatement: () => StatementSync;

  /** @internal Created by `SqliteDatabase.prepare()`. */
  constructor(statement: StatementSync, row: ((row: unknown) => unknown) | undefined, iterationStatement?: () => StatementSync) {
    this.#statement = statement;
    this.#row = row;
    this.#iterationStatement = iterationStatement ?? (() => statement);
  }

  /** The SQL this statement was prepared from. */
  get sql(): string { return this.#statement.sourceSQL; }

  run(...parameters: unknown[]): ReturnType<StatementSync['run']> {
    return sqliteOperation(() => this.#statement.run(...parameters));
  }

  get(...parameters: unknown[]): unknown {
    const row: unknown = sqliteOperation(() => this.#statement.get(...parameters));
    return this.#row ? this.#row(row) : row;
  }

  all(...parameters: unknown[]): unknown[] {
    const rows: unknown[] = sqliteOperation(() => this.#statement.all(...parameters));
    return this.#row ? rows.map(this.#row) : rows;
  }

  *iterate(...parameters: unknown[]): IterableIterator<unknown> {
    const statement = this.#iterationStatement();
    const rows: IterableIterator<unknown> = statement.iterate(...parameters);
    if (!this.#row) {
      yield* rows;
      return;
    }
    for (const row of rows) yield this.#row(row);
  }
}

/**
 * One SQLite connection. Keep a transaction on the connection that began it; `transaction()`
 * wraps a function in BEGIN/COMMIT (ROLLBACK on a throw) and nests with savepoints.
 */
export class SqliteDatabase {
  readonly #database: ReturnType<typeof enhance<DatabaseSync>>;
  readonly #statements = new Map<string, SqliteStatement>();
  readonly #cacheSize: number;
  readonly #row: ((row: unknown) => unknown) | undefined;

  constructor(path: string, options: SqliteDatabaseOptions = {}) {
    const cacheSize = options.statementCacheSize ?? 0;
    if (!(Number.isInteger(cacheSize) && cacheSize >= 0)) throw new TypeError('statementCacheSize must be 0 or a positive integer');
    this.#cacheSize = cacheSize;
    this.#row = options.blobsAsBuffers ? bufferRow : undefined;
    let location: string | URL = path;
    if (options.fileMustExist) {
      if (path === ':memory:') throw new Error('An existing on-disk database is required');
      const uri = pathToFileURL(path);
      uri.searchParams.set('mode', options.readonly ? 'ro' : 'rw');
      location = uri;
    }
    const sqlite = sqliteDriver();
    this.#database = sqlite.enhance(new sqlite.DatabaseSync(location, {
      readOnly: options.readonly ?? false,
      timeout: options.timeout ?? 5000,
    }));
    try {
      const row: unknown = this.#database.prepare('SELECT sqlite_version() AS version').get();
      assertPatchedSqliteVersion(row !== null && typeof row === 'object' && 'version' in row ? row.version : undefined);
    } catch (error) {
      this.#database.close();
      throw error;
    }
  }

  get inTransaction(): boolean { return this.#database.isTransaction; }
  get open(): boolean { return this.#database.isOpen; }

  prepare(sql: string): SqliteStatement {
    if (this.#cacheSize === 0) return new SqliteStatement(sqliteOperation(() => this.#database.prepare(sql)), this.#row);
    let statement = this.#statements.get(sql);
    if (statement) {
      // Move it to the most recently used end.
      this.#statements.delete(sql);
    } else {
      statement = new SqliteStatement(sqliteOperation(() => this.#database.prepare(sql)), this.#row,
        () => sqliteOperation(() => this.#database.prepare(sql)));
      if (this.#statements.size >= this.#cacheSize) this.#statements.delete(this.#statements.keys().next().value as string);
    }
    this.#statements.set(sql, statement);
    return statement;
  }

  exec(sql: string): this {
    sqliteOperation(() => this.#database.exec(sql));
    return this;
  }

  pragma(sql: string, options?: { simple?: boolean }): unknown {
    return sqliteOperation(() => this.#database.pragma(sql, options));
  }

  transaction<F extends (...args: never[]) => unknown>(fn: F) {
    return this.#database.transaction(fn);
  }

  /** Copy the database to `destination` with SQLite's online backup. */
  async backup(destination: string): Promise<void> {
    await sqliteDriver().backup(this.#database, destination);
  }

  /** The whole database as bytes. */
  serialize(): Buffer {
    return Buffer.from(this.#database.serialize());
  }

  close(): void {
    this.#statements.clear();
    if (this.#database.isOpen) this.#database.close();
  }
}

/**
 * Run `work` in one write transaction (`BEGIN IMMEDIATE`, so the write lock is taken up front
 * and a busy database fails at the start rather than at the first write); a throw rolls
 * everything back and is rethrown. Works on any connection with `exec()`: `SqliteDatabase` or
 * `node:sqlite`'s `DatabaseSync`. Not reentrant: SQLite refuses a BEGIN inside a transaction.
 */
export function immediateTransaction<T>(db: { exec(sql: string): unknown }, work: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = work();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}
