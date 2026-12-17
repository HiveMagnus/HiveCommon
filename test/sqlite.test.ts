import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync as NodeDatabaseSync } from 'node:sqlite';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { assertPatchedSqliteVersion, immediateTransaction, SQLITE_MINIMUM_VERSION, SqliteDatabase } from '../src/sqlite/index.js';

let directory: string;
const open: SqliteDatabase[] = [];
const database = (path = ':memory:', options: ConstructorParameters<typeof SqliteDatabase>[1] = {}): SqliteDatabase => {
  const db = new SqliteDatabase(path, options);
  open.push(db);
  return db;
};

beforeEach(() => { directory = mkdtempSync(join(tmpdir(), 'hive-common-sqlite-')); });
afterEach(() => {
  for (const db of open.splice(0)) db.close();
  rmSync(directory, { recursive: true, force: true });
});

describe('assertPatchedSqliteVersion', () => {
  it('accepts the floor and anything later', () => {
    for (const version of [SQLITE_MINIMUM_VERSION, '3.54.2', '3.55.0', '4.0.0']) expect(() => assertPatchedSqliteVersion(version)).not.toThrow();
  });

  it('refuses older and unverifiable versions with the established messages', () => {
    for (const version of ['3.54.0', '3.53.9', '2.99.99']) expect(() => assertPatchedSqliteVersion(version)).toThrow('Embedded SQLite 3.54.1 or later is required');
    for (const version of [undefined, null, 3.54, '3.54', '3.54.1-beta', '03.54.1', ' 3.54.1']) expect(() => assertPatchedSqliteVersion(version)).toThrow('Cannot verify embedded SQLite version');
  });

  it('takes another floor', () => {
    expect(() => assertPatchedSqliteVersion('3.54.1', '3.55.0')).toThrow('Embedded SQLite 3.55.0 or later is required');
    expect(() => assertPatchedSqliteVersion('3.55.0', '3.55.0')).not.toThrow();
    expect(() => assertPatchedSqliteVersion('3.55.0', 'latest')).toThrow(TypeError);
  });
});

describe('SqliteDatabase', () => {
  it('runs statements and reports transaction state', () => {
    const db = database();
    db.exec('CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, data BLOB)');
    expect(db.open).toBe(true);
    expect(db.prepare('INSERT INTO items (name) VALUES (?)').run('first').changes).toBe(1);
    expect(db.prepare('SELECT name FROM items WHERE id = ?').get(1)).toEqual({ name: 'first' });
    expect(db.prepare('SELECT name FROM items').all()).toEqual([{ name: 'first' }]);
    expect([...db.prepare('SELECT name FROM items').iterate()]).toEqual([{ name: 'first' }]);
    expect(db.prepare('SELECT name FROM items').sql).toBe('SELECT name FROM items');
    expect(db.pragma('user_version', { simple: true })).toBe(0);
    const insertTwo = db.transaction(() => {
      expect(db.inTransaction).toBe(true);
      db.prepare('INSERT INTO items (name) VALUES (?)').run('second');
      db.prepare('INSERT INTO items (name) VALUES (?)').run('third');
    });
    insertTwo();
    expect(db.inTransaction).toBe(false);
    expect(db.prepare('SELECT COUNT(*) AS count FROM items').get()).toEqual({ count: 3 });
    db.close();
    expect(db.open).toBe(false);
    db.close();
  });

  it('puts the SQLite code name on errors as code', () => {
    const db = database();
    db.exec('CREATE TABLE items (name TEXT UNIQUE)');
    db.prepare('INSERT INTO items VALUES (?)').run('same');
    expect(() => db.prepare('INSERT INTO items VALUES (?)').run('same')).toThrow(expect.objectContaining({ code: 'SQLITE_CONSTRAINT' }));
    expect(() => db.exec('NOT SQL')).toThrow(expect.objectContaining({ code: 'SQLITE_ERROR' }));
    expect(() => db.prepare('SELECT * FROM missing')).toThrow(expect.objectContaining({ code: 'SQLITE_ERROR' }));
  });

  it('opens only an existing file when fileMustExist is set', () => {
    const path = join(directory, 'store.db');
    expect(() => database(path, { fileMustExist: true })).toThrow();
    expect(() => database(':memory:', { fileMustExist: true })).toThrow('An existing on-disk database is required');
    database(path).exec('CREATE TABLE items (name TEXT)').prepare('INSERT INTO items VALUES (?)').run('kept');
    const reader = database(path, { readonly: true, fileMustExist: true });
    expect(reader.prepare('SELECT name FROM items').all()).toEqual([{ name: 'kept' }]);
    expect(() => reader.exec("INSERT INTO items VALUES ('refused')")).toThrow(expect.objectContaining({ code: 'SQLITE_READONLY' }));
    const writer = database(path, { fileMustExist: true });
    writer.prepare('INSERT INTO items VALUES (?)').run('added');
    expect(writer.prepare('SELECT COUNT(*) AS count FROM items').get()).toEqual({ count: 2 });
  });

  it('reads BLOBs as Uint8Arrays, or as Buffers when asked', () => {
    const plain = database();
    plain.exec('CREATE TABLE blobs (data BLOB)').prepare('INSERT INTO blobs VALUES (?)').run(Buffer.from('bytes'));
    const row = plain.prepare('SELECT data FROM blobs').get() as { data: Uint8Array };
    expect(row.data).toBeInstanceOf(Uint8Array);
    expect(Buffer.isBuffer(row.data)).toBe(false);

    const buffers = database(':memory:', { blobsAsBuffers: true });
    buffers.exec('CREATE TABLE blobs (data BLOB, name TEXT)').prepare('INSERT INTO blobs VALUES (?, ?)').run(Buffer.from('bytes'), 'n');
    for (const result of [
      buffers.prepare('SELECT data, name FROM blobs').get(),
      ...buffers.prepare('SELECT data, name FROM blobs').all(),
      ...buffers.prepare('SELECT data, name FROM blobs').iterate(),
    ] as Array<{ data: Buffer; name: string }>) {
      expect(Buffer.isBuffer(result.data)).toBe(true);
      expect(result.data.toString()).toBe('bytes');
      expect(result.name).toBe('n');
    }
    expect(buffers.prepare('SELECT data FROM blobs WHERE name = ?').get('missing')).toBeUndefined();
  });

  it('prepares anew on every call by default', () => {
    const db = database();
    expect(db.prepare('SELECT 1 AS one')).not.toBe(db.prepare('SELECT 1 AS one'));
  });

  it('reuses statements up to statementCacheSize, the least recently used dropped first', () => {
    const db = database(':memory:', { statementCacheSize: 2 });
    const a = db.prepare('SELECT 1 AS one');
    const b = db.prepare('SELECT 2 AS two');
    expect(db.prepare('SELECT 1 AS one')).toBe(a);
    db.prepare('SELECT 3 AS three'); // drops b, the least recently used
    expect(db.prepare('SELECT 1 AS one')).toBe(a);
    expect(db.prepare('SELECT 2 AS two')).not.toBe(b);
    expect(() => database(':memory:', { statementCacheSize: -1 })).toThrow(TypeError);
    expect(() => database(':memory:', { statementCacheSize: 1.5 })).toThrow(TypeError);
  });

  it('keeps cached statements correct across failures and schema changes', () => {
    const db = database(':memory:', { statementCacheSize: 10 });
    db.exec('CREATE TABLE items (name TEXT UNIQUE)');
    const insert = 'INSERT INTO items VALUES (?)';
    db.prepare(insert).run('one');
    expect(() => db.prepare(insert).run('one')).toThrow(expect.objectContaining({ code: 'SQLITE_CONSTRAINT' }));
    db.prepare(insert).run('two');
    expect(db.prepare('SELECT * FROM items ORDER BY name').all()).toEqual([{ name: 'one' }, { name: 'two' }]);
    db.exec("ALTER TABLE items ADD COLUMN extra TEXT DEFAULT 'x'");
    expect(db.prepare('SELECT * FROM items ORDER BY name').all()).toEqual([{ name: 'one', extra: 'x' }, { name: 'two', extra: 'x' }]);
  });

  it('does not reset a half-read iterator when a cached statement is reused', () => {
    const db = database(':memory:', { statementCacheSize: 10 });
    db.exec('CREATE TABLE items (n INTEGER)');
    for (let n = 1; n <= 3; n++) db.prepare('INSERT INTO items VALUES (?)').run(n);
    const sql = 'SELECT n FROM items ORDER BY n';
    const iterator = db.prepare(sql).iterate();
    expect(iterator.next().value).toEqual({ n: 1 });
    expect(db.prepare(sql).all()).toHaveLength(3);
    expect(db.prepare(sql).get()).toEqual({ n: 1 });
    expect([...iterator]).toEqual([{ n: 2 }, { n: 3 }]);
  });

  it('backs up and serializes the database', async () => {
    const db = database(join(directory, 'source.db'));
    db.exec('CREATE TABLE items (name TEXT)').prepare('INSERT INTO items VALUES (?)').run('kept');
    const copy = join(directory, 'copy.db');
    await db.backup(copy);
    expect(database(copy, { readonly: true, fileMustExist: true }).prepare('SELECT name FROM items').all()).toEqual([{ name: 'kept' }]);
    const bytes = db.serialize();
    expect(Buffer.isBuffer(bytes)).toBe(true);
    expect(bytes.subarray(0, 15).toString()).toBe('SQLite format 3');
  });
});

describe('immediateTransaction', () => {
  it('commits the work and returns its result', () => {
    const db = database();
    db.exec('CREATE TABLE items (name TEXT)');
    expect(immediateTransaction(db, () => {
      expect(db.inTransaction).toBe(true);
      db.prepare('INSERT INTO items VALUES (?)').run('kept');
      return 'done';
    })).toBe('done');
    expect(db.inTransaction).toBe(false);
    expect(db.prepare('SELECT COUNT(*) AS count FROM items').get()).toEqual({ count: 1 });
  });

  it('rolls everything back on a throw and rethrows it', () => {
    const db = database();
    db.exec('CREATE TABLE items (name TEXT)');
    const failure = new Error('stop');
    expect(() => immediateTransaction(db, () => {
      db.prepare('INSERT INTO items VALUES (?)').run('dropped');
      throw failure;
    })).toThrow(failure);
    expect(db.inTransaction).toBe(false);
    expect(db.prepare('SELECT COUNT(*) AS count FROM items').get()).toEqual({ count: 0 });
  });

  it('works on a node:sqlite connection', () => {
    const db = new NodeDatabaseSync(':memory:');
    try {
      db.exec('CREATE TABLE items (name TEXT)');
      immediateTransaction(db, () => db.prepare('INSERT INTO items VALUES (?)').run('kept'));
      expect(() => immediateTransaction(db, () => { db.prepare('INSERT INTO items VALUES (?)').run('dropped'); throw new Error('stop'); })).toThrow('stop');
      expect(db.prepare('SELECT name FROM items').all()).toEqual([{ name: 'kept' }]);
    } finally {
      db.close();
    }
  });
});
