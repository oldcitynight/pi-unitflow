// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 18 SQLite Live External-Write
 * Staleness Hardening (OpenCode R14 #5 cross-pollination + Pi R18 probe):
 *   - Open read-only `win32` `WorkflowDatabase` detects external POSIX writes via
 *     SQLite `PRAGMA data_version` and atomically refreshes `temp.key_map`, `temp`
 *     views, `hasMetaTable`, `hasTombstonesTable`, `hasOriginColumn`, and collision
 *     checks (`WORKFLOW_STORAGE_KEY_COLLISION`) across `withReadSnapshot`, `read`,
 *     `info`, `list`, `listFilesWithSizes`, `hasVirtualDirectory`, `isTombstoned`,
 *     `readStream`, `q(...)`, pre-prepared cached `q(...)` statements, and `prepare(...)`.
 *   - Preserves `win32_paths_migrated` / `legacy_paths_migrated` invariants
 *     (Pi R15 #2, Pi R16 #6, Pi R17 #3) and never spuriously bumps `db.generation`.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'

import { WorkflowDatabase } from '../adapter/workflow-database.mjs'
import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'

function createTempWorkspace(prefix = 'pi-r18-') {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  const projectRoot = path.join(root, 'project')
  const storageRoot = path.join(root, 'storage')
  const directory = path.join(storageRoot, 'workflow')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  return {
    root,
    projectRoot,
    storageRoot,
    directory,
    cleanup() {
      try { fs.rmSync(root, { recursive: true, force: true }) } catch {}
    },
  }
}

// =============================================================================
// 1. Open read-only win32 reader maps newly inserted POSIX backslash keys
//    (`reports\invoice.txt` -> `reports/invoice.txt`, streams, tombstones, history)
// =============================================================================

test('Pi R18 #1: open read-only win32 WorkflowDatabase & storage adapter immediately map newly inserted POSIX backslash files, streams, state_history, and tombstones without bumping generation', async t => {
  for (const seedExistingBackslash of [false, true]) {
    const ws = createTempWorkspace(`pi-r18-1-${seedExistingBackslash ? 'existing' : 'clean'}-`)
    t.after(ws.cleanup)

    // Seed via PiStorageAdapter so both `.workflow-storage-v1` marker and `workflow.sqlite`
    // binding are properly initialized for testing BOTH direct WorkflowDatabase and PiStorageAdapter.
    const seedAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', platform: process.platform })
    const binding = seedAdapter._storage.db.binding
    seedAdapter._storage.db.put('readme.txt', 'hello', { revision: 1 })
    await seedAdapter.close()
    if (seedExistingBackslash) {
      const seedPosixDb = new WorkflowDatabase(ws.directory, binding, { readOnly: false, platform: 'linux' })
      seedPosixDb.put('existing\\note.txt', 'seeded-bs', { revision: 1 })
      seedPosixDb.close()
    }

    // Confirm clean writable reopen does not spuriously bump db.generation
    const cleanRwCheck = new WorkflowDatabase(ws.directory, binding, { readOnly: false, platform: 'linux' })
    assert.equal(cleanRwCheck.generation, 0, 'clean writable open MUST keep generation === 0')
    cleanRwCheck.close()

    const roWin = new WorkflowDatabase(ws.directory, binding, { readOnly: true, platform: 'win32' })
    const roAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true, platform: 'win32' })
    let posixWriter = null
    try {
      assert.equal(roWin.generation, 0)
      assert.equal(roWin.read('readme.txt').toString(), 'hello')
      assert.equal(roWin.info('reports/invoice.txt'), undefined)

      // Pre-prepare a cached statement BEFORE the POSIX writer inserts `reports\invoice.txt`
      const cachedQuery = roWin.q('SELECT name FROM files WHERE name = ?')
      const cachedAllQuery = roWin.q('SELECT name FROM files ORDER BY name')
      assert.deepEqual(cachedQuery.all('reports/invoice.txt'), [])

      // Concurrent POSIX writer inserts literal backslash file, stream, and tombstone
      posixWriter = new WorkflowDatabase(ws.directory, binding, { readOnly: false, platform: 'linux' })
      posixWriter.put('reports\\invoice.txt', 'invoice-v1', { revision: 1 })
      posixWriter.appendStream('logs\\run.log', 0, Buffer.from('stream-payload'))
      posixWriter.tombstone('trash\\old.txt')
      posixWriter.close()
      posixWriter = null

      // Open win32 reader MUST immediately see `reports/invoice.txt` across ALL read APIs!
      assert.equal(roWin.read('reports/invoice.txt').toString(), 'invoice-v1')
      assert.equal(roWin.read('reports\\invoice.txt').toString(), 'invoice-v1')
      assert.ok(roWin.info('reports/invoice.txt'))
      assert.equal(roWin.hasVirtualDirectory('reports'), true)
      assert.deepEqual(roWin.list('reports'), ['invoice.txt'])
      const rootEntries = roWin.list('.')
      assert.ok(rootEntries.includes('reports'), `root list must include virtual dir 'reports', got: ${JSON.stringify(rootEntries)}`)
      assert.ok(!rootEntries.includes('reports\\invoice.txt'), 'root list must NOT expose raw backslash key reports\\invoice.txt')
      assert.deepEqual(
        roWin.listFilesWithSizes('reports').map(r => ({ name: r.name, size: r.size })),
        [{ name: 'reports/invoice.txt', size: Buffer.byteLength('invoice-v1') }],
      )
      assert.deepEqual(
        roWin.q("SELECT name FROM files WHERE name = 'reports/invoice.txt'").all().map(r => r.name),
        ['reports/invoice.txt'],
      )
      assert.deepEqual(
        roWin.prepare('SELECT name FROM files WHERE name = ?').all('reports/invoice.txt').map(r => r.name),
        ['reports/invoice.txt'],
      )
      assert.deepEqual(
        cachedQuery.all('reports/invoice.txt').map(r => r.name),
        ['reports/invoice.txt'],
        'pre-prepared cached statement MUST see refreshed temp.files mapping',
      )
      assert.ok(
        cachedAllQuery.all().map(r => r.name).includes('reports/invoice.txt'),
        'pre-prepared full scan MUST see mapped reports/invoice.txt',
      )
      assert.equal(roWin.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('reports/invoice.txt').n, 1)
      assert.equal(roWin.readStream('logs/run.log').toString(), 'stream-payload')
      assert.equal(roWin.isTombstoned('trash/old.txt'), true)
      assert.equal(roWin.generation, 0, 'read-only refreshes MUST NEVER bump db.generation')

      // StorageAdapter blobs & evidence APIs on an open read-only win32 adapter also see it!
      assert.equal(roAdapter.blobs.exists('reports/invoice.txt'), true)
      assert.equal(roAdapter.blobs.readText('reports/invoice.txt'), 'invoice-v1')
      assert.equal(roAdapter.blobs.stat('reports/invoice.txt')?.size, Buffer.byteLength('invoice-v1'))
      assert.deepEqual(roAdapter.blobs.list('reports'), ['invoice.txt'])
      assert.equal(roAdapter.evidence.readText('ledger', 'reports/invoice.txt'), 'invoice-v1')

      // Even if existing backslash row was seeded, it remains intact alongside the new one
      if (seedExistingBackslash) {
        assert.equal(roWin.read('existing/note.txt').toString(), 'seeded-bs')
      }
    } finally {
      posixWriter?.close()
      await roAdapter.close()
      roWin.close()
    }
  }
})

// =============================================================================
// 2. Open read-only win32 reader raises WORKFLOW_STORAGE_KEY_COLLISION when a
//    POSIX writer later adds `reports/invoice.txt` alongside `reports\invoice.txt`
//    (plus stream & state_history collisions and clean recovery)
// =============================================================================

test('Pi R18 #2: open read-only win32 reader raises WORKFLOW_STORAGE_KEY_COLLISION across all read methods including q()/prepare() when POSIX writer later adds a colliding forward-slash twin, and recovers after deletion', async t => {
  // Part A: `files` collision (`reports\invoice.txt` + `reports/invoice.txt`)
  {
    const ws = createTempWorkspace('pi-r18-2a-')
    t.after(ws.cleanup)

    const seedAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', platform: process.platform })
    const binding = seedAdapter._storage.db.binding
    await seedAdapter.close()
    const seedPosixDb = new WorkflowDatabase(ws.directory, binding, { readOnly: false, platform: 'linux' })
    seedPosixDb.put('reports\\invoice.txt', 'backslash-bytes')
    seedPosixDb.close()

    const roWin = new WorkflowDatabase(ws.directory, binding, { readOnly: true, platform: 'win32' })
    const roAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true, platform: 'win32' })
    let posixWriter = null
    try {
      assert.equal(roWin.read('reports/invoice.txt').toString(), 'backslash-bytes')
      const cachedStmt = roWin.q("SELECT name, doc FROM files WHERE name = 'reports/invoice.txt'")
      assert.equal(cachedStmt.all().length, 1)

      // POSIX writer adds distinct forward-slash twin `reports/invoice.txt` while roWin is open!
      posixWriter = new WorkflowDatabase(ws.directory, binding, { readOnly: false, platform: 'linux' })
      posixWriter.put('reports/invoice.txt', 'slash-bytes')

      // Fresh win32 reader rejects with WORKFLOW_STORAGE_KEY_COLLISION
      assert.throws(
        () => new WorkflowDatabase(ws.directory, binding, { readOnly: true, platform: 'win32' }),
        { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
      )

      // Open win32 reader MUST ALSO raise WORKFLOW_STORAGE_KEY_COLLISION on EVERY read path
      // (and keep raising on repeated calls — never silently returning duplicate rows or stale bytes!)
      for (const [label, fn] of [
        ['read', () => roWin.read('reports/invoice.txt')],
        ['info', () => roWin.info('reports/invoice.txt')],
        ['list', () => roWin.list('reports')],
        ['listFilesWithSizes', () => roWin.listFilesWithSizes('reports')],
        ['hasVirtualDirectory', () => roWin.hasVirtualDirectory('reports')],
        ['isTombstoned', () => roWin.isTombstoned('reports/invoice.txt')],
        ['readFileRange', () => roWin.readFileRange('reports/invoice.txt', 0, 5)],
        ['q().all()', () => roWin.q("SELECT name, doc FROM files WHERE name = 'reports/invoice.txt'").all()],
        ['q().get()', () => roWin.q("SELECT name, doc FROM files WHERE name = 'reports/invoice.txt'").get()],
        ['cachedStmt.all()', () => cachedStmt.all()],
        ['prepare().all()', () => roWin.prepare("SELECT name, doc FROM files WHERE name = 'reports/invoice.txt'").all()],
        ['withReadSnapshot', () => roWin.withReadSnapshot(() => roWin.info('reports/invoice.txt'))],
        ['adapter.blobs.exists', () => roAdapter.blobs.exists('reports/invoice.txt')],
        ['adapter.blobs.readText', () => roAdapter.blobs.readText('reports/invoice.txt')],
        ['adapter.blobs.list', () => roAdapter.blobs.list('reports')],
      ]) {
        assert.throws(
          fn,
          { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
          `open win32 ${label} MUST throw WORKFLOW_STORAGE_KEY_COLLISION while both reports\\invoice.txt and reports/invoice.txt exist`,
        )
      }

      // Now POSIX writer resolves collision by deleting `reports\invoice.txt` -> clean recovery!
      posixWriter.remove('reports\\invoice.txt')
      assert.equal(roWin.read('reports/invoice.txt').toString(), 'slash-bytes')
      assert.equal(roWin.q("SELECT name, doc FROM files WHERE name = 'reports/invoice.txt'").all().length, 1)
      assert.equal(cachedStmt.all().length, 1)
      assert.equal(roAdapter.blobs.readText('reports/invoice.txt'), 'slash-bytes')
      assert.equal(roWin.generation, 0)
    } finally {
      posixWriter?.close()
      await roAdapter.close()
      roWin.close()
    }
  }

  // Part B: `streams` collision (`logs\run.log` + `logs/run.log`) and `state_history` collision
  {
    const ws = createTempWorkspace('pi-r18-2b-')
    t.after(ws.cleanup)

    const seed = new WorkflowDatabase(ws.directory, 'fixture-r18-2b', { create: true, platform: 'linux' })
    seed.appendStream('logs\\run.log', 0, Buffer.from('bs-log'))
    seed.close()

    const roWin = new WorkflowDatabase(ws.directory, 'fixture-r18-2b', { readOnly: true, platform: 'win32' })
    let posixWriter = null
    try {
      assert.equal(roWin.readStream('logs/run.log').toString(), 'bs-log')

      posixWriter = new WorkflowDatabase(ws.directory, 'fixture-r18-2b', { readOnly: false, platform: 'linux' })
      posixWriter.appendStream('logs/run.log', 0, Buffer.from('slash-log'))

      assert.throws(() => roWin.readStream('logs/run.log'), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
      assert.throws(
        () => roWin.q("SELECT name, size FROM streams WHERE name = 'logs/run.log'").all(),
        { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
      )
    } finally {
      posixWriter?.close()
      roWin.close()
    }
  }

  // Part C: `state_history` collision introduced after open (even when `files` row was deleted)
  {
    const ws = createTempWorkspace('pi-r18-2c-')
    t.after(ws.cleanup)

    const seed = new WorkflowDatabase(ws.directory, 'fixture-r18-2c', { create: true, platform: 'linux' })
    seed.put('audit\\entry.txt', 'v1-bs', { revision: 1 })
    seed.remove('audit\\entry.txt')
    seed.close()

    const roWin = new WorkflowDatabase(ws.directory, 'fixture-r18-2c', { readOnly: true, platform: 'win32' })
    let posixWriter = null
    try {
      assert.equal(roWin.q("SELECT count(*) AS n FROM state_history WHERE series = 'audit/entry.txt'").get().n, 1)

      posixWriter = new WorkflowDatabase(ws.directory, 'fixture-r18-2c', { readOnly: false, platform: 'linux' })
      posixWriter.put('audit/entry.txt', 'v1-slash', { revision: 1 })

      assert.throws(
        () => roWin.q("SELECT series, ordinal FROM state_history WHERE series = 'audit/entry.txt'").all(),
        { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
      )
      assert.throws(() => roWin.read('audit/entry.txt'), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
    } finally {
      posixWriter?.close()
      roWin.close()
    }
  }
})

// =============================================================================
// 3. Open read-only win32 reader detects POSIX migration `legacy\draft -> legacy/draft`
//    + fresh literal `legacy\draft` as WORKFLOW_STORAGE_KEY_COLLISION (NEVER duplicate
//    rows!), and cleanly recovers after writer deletes `legacy/draft`
// =============================================================================

test('Pi R18 #3: open read-only win32 reader raises WORKFLOW_STORAGE_KEY_COLLISION when POSIX migrates legacy\\draft -> legacy/draft AND inserts fresh literal legacy\\draft, then recovers cleanly after legacy/draft deletion', t => {
  for (const dropMetaBeforeOpen of [true, false]) {
    const ws = createTempWorkspace(`pi-r18-3-${dropMetaBeforeOpen ? 'nometa' : 'meta'}-`)
    t.after(ws.cleanup)

    const seed = new WorkflowDatabase(ws.directory, 'fixture-r18-3', { create: true, platform: 'linux' })
    seed.put('Q1\\actual.txt', 'q1-original')
    seed.put('legacy/draft', 'legacy-original')
    seed.close()

    // Convert `legacy/draft` into a genuine legacy Windows row (`parent='legacy'`, `name='legacy\draft'`)
    const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    raw.exec('PRAGMA foreign_keys=OFF')
    raw.prepare("UPDATE files SET name='legacy\\draft', parent='legacy' WHERE name='legacy/draft'").run()
    if (dropMetaBeforeOpen) {
      raw.exec('DROP TABLE meta')
    }
    raw.close()

    const roWin = new WorkflowDatabase(ws.directory, 'fixture-r18-3', { readOnly: true, platform: 'win32' })
    let posixWriter = null
    try {
      // Pre-migration: roWin maps BOTH rows cleanly with exactly 1 row each
      assert.equal(roWin.read('Q1/actual.txt').toString(), 'q1-original')
      assert.equal(roWin.read('legacy/draft').toString(), 'legacy-original')
      assert.equal(roWin.q("SELECT name, doc FROM files WHERE name = 'legacy/draft'").all().length, 1)

      // POSIX writer opens: auto-migrates ONLY `legacy\draft -> legacy/draft`
      // (bumping `legacy_paths_migrated='1'`, leaving `win32_paths_migrated` absent!)
      // AND writes a fresh POSIX literal `legacy\draft`!
      posixWriter = new WorkflowDatabase(ws.directory, 'fixture-r18-3', { readOnly: false, platform: 'linux' })
      assert.equal(posixWriter.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value, '1')
      assert.equal(posixWriter.q("SELECT value FROM main.meta WHERE key='win32_paths_migrated'").get(), undefined)
      posixWriter.put('legacy\\draft', 'fresh-posix-literal')

      // Confirm fresh win32 opener also sees WORKFLOW_STORAGE_KEY_COLLISION
      assert.throws(
        () => new WorkflowDatabase(ws.directory, 'fixture-r18-3', { readOnly: true, platform: 'win32' }),
        { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
      )

      // Still-open roWin MUST raise WORKFLOW_STORAGE_KEY_COLLISION (NEVER return 2 duplicate rows or stale data!)
      assert.throws(
        () => roWin.q("SELECT name, doc FROM files WHERE name = 'legacy/draft'").all(),
        { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
        `dropMeta=${dropMetaBeforeOpen}: SELECT on colliding legacy/draft MUST throw WORKFLOW_STORAGE_KEY_COLLISION, never return duplicate rows`,
      )
      assert.throws(() => roWin.read('legacy/draft'), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
      assert.throws(() => roWin.info('legacy/draft'), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
      assert.throws(() => roWin.list('legacy'), { code: 'WORKFLOW_STORAGE_KEY_COLLISION' })
      assert.throws(
        () => roWin.prepare("SELECT name, doc FROM files WHERE name = 'legacy/draft'").all(),
        { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
      )

      // Now POSIX writer deletes `legacy/draft` -> ONLY fresh literal `legacy\draft` remains!
      posixWriter.remove('legacy/draft')

      // Still-open roWin MUST recover cleanly and map `legacy\draft -> legacy/draft` with EXACTLY 1 row!
      const recoveredRows = roWin.q("SELECT name, doc FROM files WHERE name = 'legacy/draft'").all()
      assert.equal(recoveredRows.length, 1, 'recovered query MUST return exactly 1 row with zero duplicates')
      assert.equal(roWin.read('legacy/draft').toString(), 'fresh-posix-literal')
      assert.deepEqual(roWin.list('legacy'), ['draft'])
      assert.equal(roWin.read('Q1/actual.txt').toString(), 'q1-original')
      assert.deepEqual(roWin.list('Q1'), ['actual.txt'])

      // Deleting ALL remaining backslash rows drops temp views cleanly without stale remnants
      posixWriter.remove('legacy\\draft')
      posixWriter.remove('Q1\\actual.txt')
      assert.equal(roWin.info('legacy/draft'), undefined)
      assert.equal(roWin.info('Q1/actual.txt'), undefined)
      assert.deepEqual(roWin.list('.'), [])
      assert.equal(roWin.generation, 0)
    } finally {
      posixWriter?.close()
      roWin.close()
    }
  }
})

// =============================================================================
// 4. Positive controls: Pi R17 #3 (`Q1\actual.txt` preserved across POSIX meta
//    creation & unrelated `legacy\draft` migration, invalidated on `win32`
//    migration) AND POSIX Pi R15 #2 (`case\entry.txt` stops remapping)
// =============================================================================

test('Pi R18 #4 (Positive Controls): Pi R17 #3 win32_paths_migrated invariance and Pi R15 #2 POSIX legacy_paths_migrated invalidation stay 100% intact', t => {
  // Control A: Pi R17 #3 — win32 reader keeps Q1\actual.txt mapped across POSIX meta creation
  // and unrelated legacy\draft migration, and invalidates after win32 migration
  {
    const ws = createTempWorkspace('pi-r18-4a-')
    t.after(ws.cleanup)

    const seed = new WorkflowDatabase(ws.directory, 'fixture-r18-4a', { create: true, platform: 'linux' })
    seed.put('Q1\\actual.txt', 'q1-original', { revision: 1 })
    seed.put('legacy/draft', 'legacy-bytes', { revision: 1 })
    seed.close()

    const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    raw.exec('PRAGMA foreign_keys=OFF')
    raw.prepare("UPDATE files SET name='legacy\\draft', parent='legacy' WHERE name='legacy/draft'").run()
    raw.prepare("UPDATE state_history SET series='legacy\\draft' WHERE series='legacy/draft'").run()
    raw.exec('DROP TABLE meta')
    raw.close()

    const roWin = new WorkflowDatabase(ws.directory, 'fixture-r18-4a', { readOnly: true, platform: 'win32' })
    let posixWriter = null
    let winWriter = null
    try {
      assert.equal(roWin.read('Q1/actual.txt').toString(), 'q1-original')
      assert.equal(roWin.read('legacy/draft').toString(), 'legacy-bytes')

      // POSIX writer creates `main.meta` AND migrates ONLY unrelated `legacy\draft`
      posixWriter = new WorkflowDatabase(ws.directory, 'fixture-r18-4a', { readOnly: false, platform: 'linux' })
      posixWriter.close()
      posixWriter = null

      // Unchanged Q1\actual.txt MUST STILL map cleanly on roWin!
      assert.equal(roWin.read('Q1/actual.txt').toString(), 'q1-original')
      assert.deepEqual(roWin.list('Q1'), ['actual.txt'])
      assert.equal(roWin.read('legacy/draft').toString(), 'legacy-bytes')
      assert.equal(roWin.hasMetaTable, true)

      // Actual win32 writer migrates Q1\actual.txt -> Q1/actual.txt (stamping win32_paths_migrated='1'),
      // then POSIX replaces Q1/actual.txt with fresh literal Q1\actual.txt
      winWriter = new WorkflowDatabase(ws.directory, 'fixture-r18-4a', { readOnly: false, platform: 'win32' })
      assert.equal(winWriter.q("SELECT value FROM main.meta WHERE key='win32_paths_migrated'").get()?.value, '1')
      winWriter.close()
      winWriter = null

      posixWriter = new WorkflowDatabase(ws.directory, 'fixture-r18-4a', { readOnly: false, platform: 'linux' })
      posixWriter.remove('Q1/actual.txt')
      posixWriter.put('Q1\\actual.txt', 'post-win32-mig')
      posixWriter.close()
      posixWriter = null

      // Still-open roWin MUST have auto-invalidated its pre-win32-migration key_map!
      assert.equal(roWin.info('Q1/actual.txt'), undefined)
    } finally {
      winWriter?.close()
      posixWriter?.close()
      roWin.close()
    }
  }

  // Control B: Pi R15 #2 — POSIX read-only reader stops remapping `case\entry.txt` once POSIX writer migrates
  if (process.platform !== 'win32') {
    const ws = createTempWorkspace('pi-r18-4b-')
    t.after(ws.cleanup)

    const seed = new WorkflowDatabase(ws.directory, 'fixture-r18-4b', { create: true, platform: 'linux' })
    seed.put('case/entry.txt', 'legacy-bytes', { revision: 1 })
    seed.close()

    const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    raw.exec('PRAGMA foreign_keys=OFF')
    raw.prepare("UPDATE files SET name='case\\entry.txt', parent='case' WHERE name='case/entry.txt'").run()
    raw.prepare("UPDATE state_history SET series='case\\entry.txt' WHERE series='case/entry.txt'").run()
    raw.close()

    const roPosix = new WorkflowDatabase(ws.directory, 'fixture-r18-4b', { readOnly: true, platform: 'linux' })
    let wPosix = null
    try {
      assert.equal(roPosix.read('case/entry.txt').toString(), 'legacy-bytes')
      wPosix = new WorkflowDatabase(ws.directory, 'fixture-r18-4b', { readOnly: false, platform: 'linux' })
      wPosix.remove('case/entry.txt')
      wPosix.put('case\\entry.txt', 'fresh-posix-literal', { revision: 1 })

      assert.equal(roPosix.info('case/entry.txt'), undefined)
      assert.equal(roPosix.read('case\\entry.txt').toString(), 'fresh-posix-literal')
    } finally {
      wPosix?.close()
      roPosix.close()
    }
  }
})

// =============================================================================
// 5. Open read-only win32 reader on legacy 5-column pre-origin / pre-meta /
//    pre-tombstones DB dynamically picks up ALTER TABLE origin, meta,
//    blob_tombstones, and newly inserted POSIX backslash rows cleanly
// =============================================================================

test('Pi R18 #5: open read-only win32 reader on pre-origin, pre-meta, pre-tombstones DB dynamically refreshes hasOriginColumn, hasMetaTable, hasTombstonesTable, and temp views after concurrent POSIX schema upgrade + backslash writes', t => {
  const ws = createTempWorkspace('pi-r18-5-')
  t.after(ws.cleanup)

  const seed = new WorkflowDatabase(ws.directory, 'fixture-r18-5', { create: true, platform: 'linux' })
  seed.put('base.txt', 'base-body')
  seed.close()

  const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
  raw.exec('PRAGMA foreign_keys=OFF')
  raw.exec(`
    CREATE TABLE files_old(
      name TEXT PRIMARY KEY,
      parent TEXT NOT NULL,
      doc INTEGER NOT NULL REFERENCES documents(id),
      generation INTEGER NOT NULL,
      updated INTEGER NOT NULL
    ) WITHOUT ROWID;
    INSERT INTO files_old(name, parent, doc, generation, updated)
      SELECT name, parent, doc, generation, updated FROM files;
    DROP TABLE files;
    ALTER TABLE files_old RENAME TO files;
    CREATE INDEX file_directory ON files(parent, name);
    DROP TABLE meta;
    DROP TABLE blob_tombstones;
  `)
  raw.close()

  const roWin = new WorkflowDatabase(ws.directory, 'fixture-r18-5', { readOnly: true, platform: 'win32' })
  let posixWriter = null
  try {
    assert.equal(roWin.hasOriginColumn, false)
    assert.equal(roWin.hasMetaTable, false)
    assert.equal(roWin.hasTombstonesTable, false)
    assert.equal(roWin.read('base.txt').toString(), 'base-body')

    // Concurrent POSIX writer upgrades schema (adds `origin`, `meta`, `blob_tombstones`)
    // AND writes a new literal backslash file + backslash tombstone!
    posixWriter = new WorkflowDatabase(ws.directory, 'fixture-r18-5', { readOnly: false, platform: 'linux' })
    posixWriter.put('reports\\invoice.txt', 'upgraded-invoice')
    posixWriter.tombstone('reports\\deleted.txt')
    posixWriter.close()
    posixWriter = null

    // Open win32 reader dynamically refreshes everything on first read with ZERO SQL errors!
    assert.equal(roWin.read('reports/invoice.txt').toString(), 'upgraded-invoice')
    assert.equal(roWin.hasOriginColumn, true)
    assert.equal(roWin.hasMetaTable, true)
    assert.equal(roWin.hasTombstonesTable, true)
    assert.ok(roWin.info('reports/invoice.txt', { publicOnly: true }))
    assert.deepEqual(roWin.list('reports', { publicOnly: true }), ['invoice.txt'])
    assert.equal(roWin.isTombstoned('reports/deleted.txt'), true)
    assert.equal(roWin.generation, 0)
  } finally {
    posixWriter?.close()
    roWin.close()
  }
})

// =============================================================================
// 6. DSH R17 #3 (P1) — Markerless POSIX DB with ONLY valid POSIX backslash
//    `files` rows (`Q1\actual.txt`, `parent='.'`) — alone OR alongside
//    `Q1/actual.txt` (`parent='Q1'`) — never remaps/renames or throws collision
// =============================================================================

test('DSH R17 #3 (P1): markerless POSIX DB with valid POSIX backslash files (Q1\\actual.txt, parent=.) alone OR alongside Q1/actual.txt (parent=Q1) never remaps/renames or throws WORKFLOW_STORAGE_KEY_COLLISION across read-only and writable opens', async t => {
  if (process.platform === 'win32') return

  for (const platform of ['linux', 'darwin']) {
    for (const dropMeta of [true, false]) {
      // Part A: ONLY `Q1\actual.txt` (`parent='.'`), zero legacy rows, zero backslash streams
      {
        const ws = createTempWorkspace(`pi-r18-dsh17-3a-${platform}-${dropMeta ? 'drop' : 'empty'}-`)
        t.after(ws.cleanup)

        const seed = new WorkflowDatabase(ws.directory, 'fixture-dsh17-3a', { create: true, platform })
        seed.put('Q1\\actual.txt', 'posix-only-backslash', { revision: 1 })
        seed.close()

        const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
        const seededRow = raw.prepare("SELECT name, parent FROM files WHERE name='Q1\\actual.txt'").get()
        assert.deepEqual({ ...seededRow }, { name: 'Q1\\actual.txt', parent: '.' })
        if (dropMeta) raw.exec('DROP TABLE meta')
        else raw.exec('DELETE FROM meta')
        raw.close()

        for (const readOnly of [true, false]) {
          const reopened = new WorkflowDatabase(ws.directory, 'fixture-dsh17-3a', { readOnly, platform })
          try {
            assert.equal(
              reopened.read('Q1\\actual.txt').toString(),
              'posix-only-backslash',
              `${platform}/dropMeta=${dropMeta}/readOnly=${readOnly}: Q1\\actual.txt MUST stay verbatim`,
            )
            assert.equal(
              reopened.info('Q1/actual.txt'),
              undefined,
              `${platform}/dropMeta=${dropMeta}/readOnly=${readOnly}: Q1\\actual.txt MUST NOT be remapped to Q1/actual.txt`,
            )
            assert.deepEqual(reopened.list('.'), ['Q1\\actual.txt'])
            assert.equal(reopened.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('Q1\\actual.txt').n, 1)
            assert.equal(reopened.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('Q1/actual.txt').n, 0)
            assert.equal(reopened.generation, 0)
          } finally {
            reopened.close()
          }
        }
      }

      // Part B: BOTH `Q1\actual.txt` (`parent='.'`) AND `Q1/actual.txt` (`parent='Q1'`) in markerless POSIX DB
      {
        const ws = createTempWorkspace(`pi-r18-dsh17-3b-${platform}-${dropMeta ? 'drop' : 'empty'}-`)
        t.after(ws.cleanup)

        const seedAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', platform })
        const binding = seedAdapter._storage.db.binding
        seedAdapter._storage.db.put('Q1\\actual.txt', 'posix-bs-bytes', { revision: 1 })
        seedAdapter._storage.db.put('Q1/actual.txt', 'posix-slash-bytes', { revision: 1 })
        await seedAdapter.close()

        const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
        assert.equal(raw.prepare("SELECT parent FROM files WHERE name='Q1\\actual.txt'").get()?.parent, '.')
        assert.equal(raw.prepare("SELECT parent FROM files WHERE name='Q1/actual.txt'").get()?.parent, 'Q1')
        if (dropMeta) raw.exec('DROP TABLE meta')
        else raw.exec('DELETE FROM meta')
        raw.close()

        for (const readOnly of [true, false]) {
          const reopened = new WorkflowDatabase(ws.directory, binding, { readOnly, platform })
          try {
            assert.equal(reopened.read('Q1\\actual.txt').toString(), 'posix-bs-bytes')
            assert.equal(reopened.read('Q1/actual.txt').toString(), 'posix-slash-bytes')
            assert.equal(reopened.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('Q1\\actual.txt').n, 1)
            assert.equal(reopened.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('Q1/actual.txt').n, 1)
            assert.equal(reopened.generation, 0)
          } finally {
            reopened.close()
          }

          const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly, platform })
          try {
            assert.equal(adapter.blobs.readText('Q1\\actual.txt'), 'posix-bs-bytes')
            assert.equal(adapter.blobs.readText('Q1/actual.txt'), 'posix-slash-bytes')
            assert.equal(adapter.evidence.readText('ledger', 'Q1\\actual.txt'), 'posix-bs-bytes')
            assert.equal(adapter.evidence.readText('ledger', 'Q1/actual.txt'), 'posix-slash-bytes')
            assert.equal(adapter.evidence.same('ledger', 'Q1\\actual.txt', 'Q1/actual.txt'), false)
          } finally {
            await adapter.close()
          }
        }
      }
    }
  }
})

// =============================================================================
// 7. DSH R17 #4 (P1) — Mixed markerless POSIX DB tombstone redirection:
//    legacy\draft (parent='legacy') + Q1\actual.txt (parent='.') + deletion
//    tombstone Q1\gone (no files row) with physical disk files at BOTH Q1\gone
//    and Q1/gone MUST NOT redirect tombstone Q1\gone -> Q1/gone!
// =============================================================================

test('DSH R17 #4 (P1): mixed markerless POSIX DB with legacy\\draft (parent=legacy), Q1\\actual.txt (parent=.), and deletion tombstone Q1\\gone keeps physical Q1\\gone hidden and physical Q1/gone live across read-only and writable opens', async t => {
  if (process.platform === 'win32') return

  const sha256Hex = s => createHash('sha256').update(s).digest('hex')

  for (const dropMeta of [true, false]) {
    const ws = createTempWorkspace(`pi-r18-dsh17-4-${dropMeta ? 'drop' : 'empty'}-`)
    t.after(ws.cleanup)

    // Seed adapter so `.workflow-storage-v1` and `workflow.sqlite` binding are valid
    const seedAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', platform: 'linux' })
    const binding = seedAdapter._storage.db.binding
    seedAdapter._storage.db.put('legacy/draft', 'legacy-draft-bytes', { revision: 1 })
    seedAdapter._storage.db.put('Q1\\actual.txt', 'q1-actual-bytes', { revision: 1 })
    seedAdapter._storage.db.put('Q1\\gone', 'deleted-bs-bytes', { revision: 1 })
    seedAdapter._storage.db.remove('Q1\\gone')
    seedAdapter._storage.db.tombstone('Q1\\gone')
    await seedAdapter.close()

    // Plant physical disk entries at BOTH literal `Q1\gone` (should remain HIDDEN by tombstone)
    // and nested `Q1/gone` (live physical file that MUST remain readable!)
    const shadowBackslashBytes = 'physical-shadow-Q1-backslash-gone'
    const liveSlashBytes = 'live-physical-Q1-slash-gone'
    fs.writeFileSync(path.join(ws.directory, 'Q1\\gone'), shadowBackslashBytes, { mode: 0o600 })
    fs.mkdirSync(path.join(ws.directory, 'Q1'), { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(ws.directory, 'Q1', 'gone'), liveSlashBytes, { mode: 0o600 })

    // Turn `legacy/draft` into genuine legacy Windows row (`parent='legacy'`, `name='legacy\draft'`)
    // and strip `meta` to simulate a markerless mixed POSIX DB!
    const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    raw.exec('PRAGMA foreign_keys=OFF')
    raw.prepare("UPDATE files SET name='legacy\\draft', parent='legacy' WHERE name='legacy/draft'").run()
    raw.prepare("UPDATE state_history SET series='legacy\\draft' WHERE series='legacy/draft'").run()
    if (dropMeta) raw.exec('DROP TABLE meta')
    else raw.exec('DELETE FROM meta')
    raw.close()

    // Phase 1: Read-only open BEFORE writable migration (and keep open across writable migration!)
    const roAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true, platform: 'linux' })
    let rwAdapter = null
    let roAfter = null
    try {
      // Read-only view: legacy\draft migrated, Q1\actual.txt intact, Q1\gone stays tombstoned, Q1/gone stays live!
      assert.equal(roAdapter.blobs.readText('legacy/draft'), 'legacy-draft-bytes')
      assert.equal(roAdapter.blobs.exists('legacy\\draft'), false)
      assert.equal(roAdapter.blobs.readText('Q1\\actual.txt'), 'q1-actual-bytes')
      assert.equal(roAdapter._storage.db.isTombstoned('Q1\\gone'), true, 'read-only MUST keep Q1\\gone tombstoned')
      assert.equal(roAdapter._storage.db.isTombstoned('Q1/gone'), false, 'read-only MUST NOT redirect tombstone to Q1/gone')
      assert.equal(roAdapter.blobs.exists('Q1\\gone'), false, 'tombstoned physical shadow Q1\\gone MUST NOT be resurrected')
      assert.throws(() => roAdapter.blobs.readText('Q1\\gone'), { code: 'ENOENT' })
      assert.equal(roAdapter.blobs.exists('Q1/gone'), true, 'live physical file Q1/gone MUST remain visible')
      assert.equal(roAdapter.blobs.readText('Q1/gone'), liveSlashBytes)
      assert.equal(
        roAdapter.evidence.current('ledger', { ref: 'Q1\\gone', sha256: sha256Hex(shadowBackslashBytes) }).status,
        'MISSING',
      )
      assert.equal(roAdapter.evidence.readText('ledger', 'Q1/gone'), liveSlashBytes)
      assert.equal(
        roAdapter.evidence.verify('ledger', { ref: 'Q1/gone', sha256: sha256Hex(liveSlashBytes) }).sha256,
        sha256Hex(liveSlashBytes),
      )

      // Phase 2: Writable POSIX open migrates ONLY `legacy\draft -> legacy/draft` and stamps `posix_literal_keys='1'`
      rwAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: false, platform: 'linux' })
      assert.equal(
        rwAdapter._storage.db.q("SELECT value FROM main.meta WHERE key='posix_literal_keys'").get()?.value,
        '1',
        'writable migration on mixed markerless POSIX DB MUST durably stamp meta(posix_literal_keys, 1)',
      )
      assert.equal(rwAdapter.blobs.readText('legacy/draft'), 'legacy-draft-bytes')
      assert.equal(rwAdapter.blobs.exists('legacy\\draft'), false)
      assert.equal(rwAdapter.blobs.readText('Q1\\actual.txt'), 'q1-actual-bytes')
      assert.equal(rwAdapter._storage.db.isTombstoned('Q1\\gone'), true, 'writable migration MUST preserve tombstone Q1\\gone')
      assert.equal(rwAdapter._storage.db.isTombstoned('Q1/gone'), false, 'writable migration MUST NOT redirect tombstone to Q1/gone')
      assert.equal(rwAdapter.blobs.exists('Q1\\gone'), false)
      assert.throws(() => rwAdapter.blobs.readText('Q1\\gone'), { code: 'ENOENT' })
      assert.equal(rwAdapter.blobs.exists('Q1/gone'), true)
      assert.equal(rwAdapter.blobs.readText('Q1/gone'), liveSlashBytes)
      assert.equal(rwAdapter.evidence.readText('ledger', 'Q1/gone'), liveSlashBytes)
      assert.equal(
        rwAdapter.evidence.current('ledger', { ref: 'Q1\\gone', sha256: sha256Hex(shadowBackslashBytes) }).status,
        'MISSING',
      )

      // Phase 3: Still-open roAdapter refreshes cleanly after writable migration and matches 100%
      assert.equal(roAdapter._storage.db.isTombstoned('Q1\\gone'), true)
      assert.equal(roAdapter._storage.db.isTombstoned('Q1/gone'), false)
      assert.equal(roAdapter.blobs.exists('Q1\\gone'), false)
      assert.equal(roAdapter.blobs.readText('Q1/gone'), liveSlashBytes)
      assert.equal(roAdapter.blobs.readText('Q1\\actual.txt'), 'q1-actual-bytes')
      assert.equal(roAdapter.blobs.readText('legacy/draft'), 'legacy-draft-bytes')

      // Phase 4: Fresh read-only WorkflowDatabase check directly against main.blob_tombstones
      roAfter = new WorkflowDatabase(ws.directory, binding, { readOnly: true, platform: 'linux' })
      assert.deepEqual(
        roAfter.q('SELECT name FROM main.blob_tombstones ORDER BY name').all().map(r => r.name),
        ['Q1\\gone'],
      )
    } finally {
      roAfter?.close()
      await rwAdapter?.close()
      await roAdapter.close()
    }
  }
})
