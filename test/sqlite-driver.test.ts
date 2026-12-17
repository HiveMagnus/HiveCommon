import { afterEach, describe, expect, it, vi } from 'vitest';

// The driver is loaded through createRequire on first use; these tests replace it.
let load: () => unknown;
vi.mock('node:module', async importOriginal => ({
  ...await importOriginal<typeof import('node:module')>(),
  createRequire: () => () => load(),
}));

async function freshModule(): Promise<typeof import('../src/sqlite/index.js')> {
  vi.resetModules();
  return import('../src/sqlite/index.js');
}

afterEach(() => { vi.resetModules(); });

describe('SqliteDatabase driver loading', () => {
  it('names the missing optional peer and keeps the loader error as the cause', async () => {
    const missing = Object.assign(new Error('Cannot find module'), { code: 'MODULE_NOT_FOUND' });
    load = () => { throw missing; };
    const { SqliteDatabase, immediateTransaction } = await freshModule();
    expect(() => new SqliteDatabase(':memory:')).toThrow(expect.objectContaining({
      message: 'SqliteDatabase needs the optional peer dependency @photostructure/sqlite',
      cause: missing,
    }));
    // The rest of the module works without the driver.
    const exec = vi.fn();
    expect(immediateTransaction({ exec }, () => 1)).toBe(1);
    expect(exec.mock.calls).toEqual([['BEGIN IMMEDIATE'], ['COMMIT']]);
  });

  it('closes the connection when the embedded SQLite is too old', async () => {
    const close = vi.fn();
    load = () => ({
      DatabaseSync: class { constructor(readonly location: unknown, readonly options: unknown) {} },
      enhance: () => ({ prepare: () => ({ get: () => ({ version: '3.53.0' }) }), close, isOpen: true }),
    });
    const { SqliteDatabase } = await freshModule();
    expect(() => new SqliteDatabase(':memory:')).toThrow('Embedded SQLite 3.54.1 or later is required');
    expect(close).toHaveBeenCalledOnce();
  });
});
