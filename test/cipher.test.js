// Fork-specific: SQLite3MultipleCiphers on top of the JavaScript VFS layer,
// plus the bundled FTS5 tokenizers.
import * as Comlink from 'comlink';
import { TestContext } from './TestContext.js';

const VFS_NAME = 'multipleciphers-demo';
const KEY_SQL = `PRAGMA key='correct horse battery staple'`;
const ROWS = 2000;

const CONFIGS = [
  { build: 'default', config: 'AccessHandlePoolVFS' },
  { build: 'asyncify', config: 'IDBBatchAtomicVFS' },
  { build: 'jspi', config: 'IDBBatchAtomicVFS' },
];

const supportsJSPI = await TestContext.supportsJSPI();

async function query(sqlite3, db, sql) {
  const rows = [];
  await sqlite3.exec(db, sql, Comlink.proxy(row => { rows.push(row); }));
  return rows;
}

describe('cipher', function() {
  for (const { build, config } of CONFIGS) {
    if (build === 'jspi' && !supportsJSPI) continue;

    describe(`${config} ${build}`, function() {
      const context = new TestContext({ build, config });
      // One worker at a time: AccessHandlePoolVFS holds its files exclusively.
      let proxy;
      async function connect(extras) {
        if (proxy) await context.destroy(proxy);
        proxy = await context.create(extras);
        return proxy;
      }

      afterEach(async function() {
        if (proxy) await context.destroy(proxy);
        proxy = null;
      });

      it('should persist an encrypted database', async function() {
        const a = await connect();
        let db = await a.sqlite3.open_v2('enc.db', undefined, VFS_NAME);
        await a.sqlite3.exec(db, KEY_SQL);
        await a.sqlite3.exec(db, `
          CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT);
          BEGIN;
          WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ${ROWS})
            INSERT INTO t SELECT i, hex(randomblob(64)) FROM n;
          COMMIT;
          UPDATE t SET body = 'updated' WHERE id % 7 = 0;
        `);
        expect(await query(a.sqlite3, db, 'SELECT count(*) FROM t')).toEqual([[ROWS]]);
        await a.sqlite3.close(db);

        // Right key in a fresh worker.
        const b = await connect({ reset: false });
        db = await b.sqlite3.open_v2('enc.db', undefined, VFS_NAME);
        await b.sqlite3.exec(db, KEY_SQL);
        // Applications set this on every open; it must not fail later on.
        await b.sqlite3.exec(db, 'PRAGMA page_size = 8192');
        expect(await query(b.sqlite3, db, 'SELECT count(*) FROM t')).toEqual([[ROWS]]);
        expect(await query(b.sqlite3, db, 'PRAGMA integrity_check')).toEqual([['ok']]);
        await b.sqlite3.close(db);

        // No key, and the VFS without the cipher shim, must both fail.
        const c = await connect({ reset: false });
        db = await c.sqlite3.open_v2('enc.db', undefined, VFS_NAME);
        await expectAsync(query(c.sqlite3, db, 'SELECT count(*) FROM t')).toBeRejected();
        await c.sqlite3.close(db);

        db = await c.sqlite3.open_v2('enc.db', undefined, 'demo');
        await expectAsync(query(c.sqlite3, db, 'SELECT count(*) FROM t')).toBeRejected();
        await c.sqlite3.close(db);
      });

      // The VFSs here have no shared memory, so WAL must be refused unless
      // locking_mode is already exclusive. A database that slips into WAL
      // crashes in the cipher shim's xShmMap the next time it is opened.
      it('should reopen after requesting WAL before exclusive locking', async function() {
        const setup = `
          ${KEY_SQL};
          PRAGMA journal_mode = WAL;
          PRAGMA locking_mode = exclusive;`;
        const a = await connect();
        let db = await a.sqlite3.open_v2('wal.db', undefined, VFS_NAME);
        await a.sqlite3.exec(db, setup);
        await a.sqlite3.exec(db, `CREATE TABLE t(x); INSERT INTO t VALUES (1); UPDATE t SET x = 2;`);

        // No close: the worker is terminated, as on a page reload.
        const b = await connect({ reset: false });
        db = await b.sqlite3.open_v2('wal.db', undefined, VFS_NAME);
        await b.sqlite3.exec(db, setup);
        expect(await query(b.sqlite3, db, 'PRAGMA journal_mode')).not.toEqual([['wal']]);
        expect(await query(b.sqlite3, db, 'SELECT x FROM t')).toEqual([[2]]);
        await b.sqlite3.close(db);
      });

      it('should delete the file system', async function() {
        const a = await connect();
        let db = await a.sqlite3.open_v2('gone.db', undefined, VFS_NAME);
        await a.sqlite3.exec(db, `${KEY_SQL}; CREATE TABLE t(x); INSERT INTO t VALUES (1);`);
        await a.sqlite3.close(db);
        await a.vfs.close();
        await a.vfs.delete();

        const b = await connect({ reset: false });
        db = await b.sqlite3.open_v2('gone.db', undefined, VFS_NAME);
        await b.sqlite3.exec(db, KEY_SQL);
        expect(await query(b.sqlite3, db, 'SELECT count(*) FROM sqlite_schema')).toEqual([[0]]);
        await b.sqlite3.close(db);
      });

      it('should provide the FTS5 tokenizers', async function() {
        const a = await connect();
        const db = await a.sqlite3.open_v2('fts.db', undefined, VFS_NAME);
        await a.sqlite3.exec(db, KEY_SQL);
        await a.sqlite3.register_extensions(db);
        await a.sqlite3.exec(db, `
          CREATE VIRTUAL TABLE f USING fts5(body, tokenize='html better_trigram');
          INSERT INTO f VALUES ('<p class="needle">hello <b>wonderful</b> world</p>');
        `);
        expect(await query(a.sqlite3, db, `SELECT count(*) FROM f WHERE f MATCH 'onderf'`)).toEqual([[1]]);
        expect(await query(a.sqlite3, db, `SELECT count(*) FROM f WHERE f MATCH 'needle'`)).toEqual([[0]]);
        expect(await a.sqlite3.last_insert_rowid(db)).toEqual(1);
        await a.sqlite3.close(db);
      });
    });
  }
});

// SQLite reads 'now' from the VFS's xCurrentTime / xCurrentTimeInt64, which
// the JavaScript VFSs do not define.
describe('current time', function() {
  const TIME_CONFIGS = [
    ...CONFIGS,
    { build: 'default', config: 'MemoryVFS' },
  ];
  const TIME_QUERIES = [
    ["SELECT datetime('now')", v => Date.parse(`${v.replace(' ', 'T')}Z`)],
    ["SELECT julianday('now')", v => (v - 2440587.5) * 86400000],
    ["SELECT strftime('%s', 'now')", v => Number(v) * 1000],
  ];
  const TOLERANCE_MS = 5000;

  for (const { build, config } of TIME_CONFIGS) {
    if (build === 'jspi' && !supportsJSPI) continue;

    for (const vfsName of [VFS_NAME, 'demo']) {
      describe(`${config} ${build} ${vfsName}`, function() {
        const context = new TestContext({ build, config });
        let proxy;

        afterEach(async function() {
          if (proxy) await context.destroy(proxy);
          proxy = null;
        });

        for (const [sql, toMillis] of TIME_QUERIES) {
          it(`should evaluate ${sql}`, async function() {
            proxy = await context.create();
            const db = await proxy.sqlite3.open_v2('time.db', undefined, vfsName);
            const rows = await query(proxy.sqlite3, db, sql);
            await proxy.sqlite3.close(db);
            expect(Math.abs(toMillis(rows[0][0]) - Date.now())).toBeLessThan(TOLERANCE_MS);
          });
        }
      });
    }

    describe(`${config} ${build} sleep`, function() {
      const context = new TestContext({ build, config });
      let proxy;

      afterEach(async function() {
        if (proxy) await context.destroy(proxy);
        proxy = null;
      });

      // sqlite3_sleep() goes through the default VFS's xSleep.
      it('should sleep', async function() {
        proxy = await context.create();
        const slept = await proxy.module.ccall('sqlite3_sleep', 'number', ['number'], [10]);
        expect(slept).toBeGreaterThan(0);
      });
    });
  }
});
