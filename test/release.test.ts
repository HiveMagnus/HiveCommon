import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { maintenanceActive, metadata, satisfies, schemaCommit, schemaPlan, withLock, withMigrationBackup, writeJson } from '../src/release/index.js';

let root: string;
beforeEach(() => { root = mkdtempSync(join(tmpdir(), 'hive-common-release-')); });
afterEach(() => rmSync(root, { recursive: true, force: true }));

it('reports product metadata and keeps managed maintenance separate from standalone traffic', () => {
  const file = join(root, 'package.json');
  writeJson(file, { version: '2.14.0', hiveRelease: { version: '1.2.2' } });
  expect(metadata(root)).toEqual({ version: '2.14.0', release: '2.14.0', protocol: 1 });
  writeJson(file, {});
  expect(() => metadata(root)).toThrow('version');
  writeJson(join(root, 'run', 'maintenance.json'), {});
  for (const path of ['/health', '/api/v1/health/live', '/v1/health/ready', '/api/hive/upgrades/status'])
    expect(maintenanceActive(path, root, true)).toBe(false);
  expect(maintenanceActive('/v1/memories', root, true)).toBe(true);
  expect(maintenanceActive('/v1/memories', root, false)).toBe(false);
});

it('preserves historical marker identity, compatible rollbacks and strict reader floors', () => {
  const state = join(root, 'schema.json');
  expect(schemaPlan(state, 'a', '2.0.0')).toEqual({ pending: ['a'] });
  expect(readdirSync(root)).toEqual([]);
  schemaCommit(state, 'a', '1.2.2', '^1.0.3');
  expect(schemaPlan(state, 'a', '2.0.0')).toEqual({ pending: [] });
  expect(schemaPlan(state, 'b', '2.0.0')).toEqual({ pending: ['b'] });
  schemaCommit(state, 'b', '2.1.0', '^1.0.3 || ^2.0.0');
  expect(schemaPlan(state, 'a', '1.0.3')).toEqual({ pending: [] });
  expect(() => schemaPlan(state, 'a', '1.0.2')).toThrow('newer code');
  expect(() => schemaCommit(state, 'c', '2.1.0', '^1.0.3')).toThrow('cannot read');
  expect(statSync(state).mode & 0o777).toBe(0o600);
  expect(satisfies('v0.14.0', '^0.13.1')).toBe(false);
  expect(() => satisfies('1.0.0-rc.1', '^1.0.0')).toThrow();
  writeFileSync(state, '{}');
  expect(() => schemaPlan(state, 'b', '2.1.0')).toThrow('marker');
});

it('preserves the destination and cleans a staged write on failed replacement', () => {
  const destination = join(root, 'existing');
  mkdirSync(destination);
  writeFileSync(join(destination, 'original'), 'original');
  expect(() => writeJson(destination, { changed: true })).toThrow();
  expect(readFileSync(join(destination, 'original'), 'utf8')).toBe('original');
  expect(readdirSync(root)).toEqual(['existing']);
});

it.runIf(process.platform === 'linux')('serializes the complete migration and never applies without a completed backup', async () => {
  const lock = join(root, 'migration.lock');
  const apply = vi.fn(async () => 'done');
  const backup = vi.fn(async () => ({ completed: false }));
  const options = { lock, pending: () => true, backup, apply };
  await withMigrationBackup({ ...options, pending: () => false });
  expect(backup).not.toHaveBeenCalled();
  await expect(withMigrationBackup(options)).rejects.toThrow('backup did not complete');
  backup.mockRejectedValueOnce(new Error('disk full'));
  await expect(withMigrationBackup(options)).rejects.toThrow('disk full');
  expect(apply).not.toHaveBeenCalled();
  backup.mockImplementationOnce(async () => {
    await expect(withLock(lock, async () => {})).rejects.toThrow('holds the lock');
    return { completed: true };
  });
  expect(await withMigrationBackup(options)).toBe('done');
  expect(apply).toHaveBeenCalledTimes(1);
});

it.runIf(process.platform === 'linux')('requires a positive backup receipt before applying', async () => {
  const apply = vi.fn(async () => {});
  const invalid = { completed: 'false' } as unknown as { completed: boolean };
  await expect(withMigrationBackup({
    lock: join(root, 'migration.lock'), pending: () => true, backup: async () => invalid, apply,
  })).rejects.toThrow('backup did not complete');
  expect(apply).not.toHaveBeenCalled();
});

it('accepts exact, minimum and bounded pre-1.0 readers and rejects ambiguous versions', () => {
  expect(satisfies('1.2.3', '1.2.3')).toBe(true);
  expect(satisfies('1.2.4', '1.2.3')).toBe(false);
  expect(satisfies('1.2.3', '>=1.2.3')).toBe(true);
  expect(satisfies('1.2.2', '>=1.2.3')).toBe(false);
  expect(satisfies('0.2.4', '^0.2.3')).toBe(true);
  expect(satisfies('0.0.3', '^0.0.3')).toBe(true);
  expect(satisfies('0.0.4', '^0.0.3')).toBe(false);
  expect(() => satisfies('1.2.3', '*')).toThrow('Unsupported compatibility range');
  expect(() => satisfies('1.2.9007199254740992', '>=1.0.0')).toThrow('unsafe integer');
  expect(() => satisfies('1.2.3', '^1.02.0')).toThrow('stable exact version');
});

it('refuses malformed inputs before replacing any durable state', () => {
  const file = join(root, 'package.json');
  expect(maintenanceActive('/admin', root, true)).toBe(false);
  for (const invalid of [null, 4, { version: 1 }, { version: '01.1.0' }]) {
    writeJson(file, invalid);
    expect(() => metadata(root)).toThrow('invalid product version');
  }
  for (const invalid of [null, false, { checksum: 4 }, { checksum: 'a' }, { checksum: 'a', version: 1 },
    { checksum: 'a', version: '1.0.0' }, { checksum: 'a', version: '1.0.0', readableBy: 0 }]) {
    writeJson(file, invalid);
    expect(() => schemaPlan(file, 'a', '1.0.0')).toThrow('Invalid storage marker');
  }
  const before = readFileSync(file);
  expect(() => writeJson(file, undefined)).toThrow('JSON value');
  expect(() => writeJson(join(file, 'nested', 'state.json'), {})).toThrow();
  expect(readFileSync(file)).toEqual(before);
});

it.runIf(process.platform === 'linux')('refuses to run without flock and leaves the lock available after failures', async () => {
  const lock = join(root, 'migration.lock');
  const task = vi.fn(async () => 'done');
  vi.stubEnv('PATH', root);
  try {
    await expect(withLock(lock, task)).rejects.toThrow('flock is required');
    expect(task).not.toHaveBeenCalled();
  } finally {
    vi.unstubAllEnvs();
  }
  await expect(withLock(lock, async () => { throw new Error('apply failed'); })).rejects.toThrow('apply failed');
  expect(await withLock(lock, task)).toBe('done');
});
