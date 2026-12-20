// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { Worker } from 'node:worker_threads'
import { DatabaseSync } from 'node:sqlite'
import { digest } from 'unitflow-core/graph'
import { MemoryFlowJournalStore } from 'unitflow-core'
import { createTempWorkspace } from './fixtures.mjs'
import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createPiBlobStore } from '../adapter/blob-store.mjs'
import { WorkflowDatabase, sha256 } from '../adapter/workflow-database.mjs'
import {
  isReservedPhysicalStorageKey,
  legacyWitnessBindings,
  openWorkflowStorage,
  witnessBinding,
} from '../adapter/workflow-io.mjs'
import {
  artifactCurrentIdentity,
  artifactProof,
  readArtifactIdentity,
} from '../adapter/artifacts.mjs'
import { backupWorkflow, restoreWorkflow } from '../adapter/workflow-backup.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { publishExclusiveFile, renameNoReplacePosix } from '../platform/fs.mjs'

function __ufWinSafeRm(target) {
  if (process.platform !== 'win32') {
    fs.rmSync(target, { recursive: true, force: true })
    return
  }
  const removeNow = () => {
    const walk = dir => {
      try { fs.chmodSync(dir, 0o700) } catch {}
      let entries = []
      try { entries = fs.readdirSync(dir, { withFileTypes: true }) } catch { return }
      for (const e of entries) {
        if (e.isSymbolicLink()) continue
        const p = path.join(dir, e.name)
        if (e.isDirectory()) walk(p)
        else { try { fs.chmodSync(p, 0o600) } catch {} }
      }
    }
    const st = fs.lstatSync(target, { throwIfNoEntry: false })
    if (st && !st.isSymbolicLink()) {
      if (st.isDirectory()) walk(target)
      else { try { fs.chmodSync(target, 0o600) } catch {} }
    }
    fs.rmSync(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })
  }
  try {
    removeNow()
  } catch (err) {
    if (err && (err.code === 'EPERM' || err.code === 'EBUSY')) {
      setTimeout(() => { try { removeNow() } catch {} }, 25).unref()
      process.once('exit', () => { try { removeNow() } catch {} })
      return
    }
    throw err
  }
}


function mkTempDir(t, prefix = 'pi-astra-r3-') {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => __ufWinSafeRm(dir))
  return dir
}

async function flushMicrotasks() {
  await new Promise(resolve => setImmediate(resolve))
  await new Promise(resolve => setTimeout(resolve, 15))
}

function makeGraphDoc(revision, payload = 'v' + revision) {
  const body = {
    revision,
    payload,
    graph: { state: { active: null } },
    contexts: { bindings: [] },
    reports: [],
  }
  return { ...body, checksum: digest(body) }
}

function graphValidators() {
  return {
    validate(doc) {
      if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || doc.revision < 1) {
        throw Object.assign(new Error('INVALID_DOC'), { code: 'INVALID_DOC' })
      }
      const { checksum, ...body } = doc
      if (checksum !== digest(body)) {
        throw Object.assign(new Error('INVALID_CHECKSUM'), { code: 'INVALID_CHECKSUM' })
      }
      return doc
    },
    validateUpdate(prev, next) {
      if (next.revision !== (prev?.revision ?? 0) + 1) {
        throw Object.assign(new Error('BAD_REVISION'), { code: 'BAD_REVISION' })
      }
    },
  }
}

function makePinnedImageFixture(seedChar = 'M') {
  const pngPrefix = Buffer.from('89504e470d0a1a0a', 'hex')
  const raw = Buffer.concat([pngPrefix, Buffer.alloc(6144, seedChar.charCodeAt(0))])
  const encoded = raw.toString('base64')
  const doc = Buffer.from(JSON.stringify({
    messages: [{ role: 'user', content: `data:image/png;base64,${encoded}` }],
  }))
  return { raw, sha: sha256(raw), doc }
}

function makeInMemoryGraphFactory(backing, platform = process.platform) {
  const pathApi = platform === 'win32' ? path.win32 : path
  return config => {
    const file = pathApi.join(config.directory, config.fileName ?? 'dynamic-context.json')
    const key = platform === 'win32' ? file.toLowerCase() : file
    return {
      projectRoot: config.projectRoot,
      directory: config.directory,
      file,
      read() {
        const raw = backing.get(key)
        if (!raw) return null
        const parsed = JSON.parse(raw)
        const doc = config.codec ? config.codec.decode(parsed) : parsed
        config.validator(doc)
        return structuredClone(doc)
      },
      compareAndSwap(expected, update) {
        const prev = this.read()
        if ((prev?.revision ?? 0) !== expected) {
          throw Object.assign(new Error('CAS_CONFLICT'), { code: 'CAS_CONFLICT' })
        }
        const next = update(prev ? structuredClone(prev) : null)
        config.validator(next)
        config.updateValidator(prev, next)
        backing.set(key, JSON.stringify(config.codec ? config.codec.encode(next) : next))
        return structuredClone(next)
      },
      compareAndSwapPrepared(expected, update, prepare, finalize) {
        const prev = this.read()
        if ((prev?.revision ?? 0) !== expected) {
          throw Object.assign(new Error('CAS_CONFLICT'), { code: 'CAS_CONFLICT' })
        }
        const next = update(prev ? structuredClone(prev) : null)
        config.validator(next)
        config.updateValidator(prev, next)
        prepare?.(prev ? structuredClone(prev) : null, structuredClone(next))
        backing.set(key, JSON.stringify(config.codec ? config.codec.encode(next) : next))
        const committed = structuredClone(next)
        finalize?.(structuredClone(committed))
        return committed
      },
    }
  }
}

// =============================================================================
// #1 (P1), #2 (P1) & DSH R6 #9: Files-mode blobs.tx() 3-phase rollback ordering,
// store-wide mutation lease isolation, and pre-mutation journaling on sync EIO
// =============================================================================

test('#1 & DSH R6 #9: files-mode rollback removes new files & dirs deepest-first before restoring pre-image file, and rolls back after post-rename sync EIO', t => {
  const dir = mkTempDir(t, 'pi-r3-1-')
  const blobs = createPiBlobStore({ directory: dir }, null)

  // #1: file 'a' -> delete 'a' -> write 'a/b' & 'a/sub/c' -> abort!
  blobs.writeBytes('a', Buffer.from('original'))
  fs.chmodSync(path.join(dir, 'a'), 0o600)

  assert.throws(() => {
    blobs.tx(() => {
      blobs.delete('a')
      blobs.writeBytes('a/b', Buffer.from('child-b'))
      blobs.writeBytes('a/sub/c', Buffer.from('child-c'))
      assert.equal(blobs.readText('a/b'), 'child-b')
      assert.equal(blobs.readText('a/sub/c'), 'child-c')
      throw Object.assign(new Error('ABORT_FILE_TO_DIR'), { code: 'ABORT_FILE_TO_DIR' })
    })
  }, { code: 'ABORT_FILE_TO_DIR' })

  const st = fs.lstatSync(path.join(dir, 'a'))
  assert.equal(st.isFile(), true, 'a must be restored as a regular file, not left as an empty directory')
  assert.equal(blobs.readText('a'), 'original')
  assert.equal(blobs.exists('a/b'), false)
  assert.equal(blobs.exists('a/sub/c'), false)

  // DSH R6 #9: post-rename / post-unlink directory fsync EIO MUST still roll back to pre-image
  // (POSIX directory fsync path; Windows uses MoveFileExW MOVEFILE_WRITE_THROUGH).
  if (process.platform !== 'win32') {
    blobs.writeBytes('durable.txt', Buffer.from('before-eio'))
    const origFsyncSync = fs.fsyncSync
    const origRenameSync = fs.renameSync
    let sawRename = false
    let injectedEio = false
    t.mock.method(fs, 'renameSync', (from, to) => {
      const res = origRenameSync(from, to)
      if (String(to) === path.join(dir, 'durable.txt')) sawRename = true
      return res
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (sawRename && !injectedEio) {
        injectedEio = true
        throw Object.assign(new Error('EIO: simulated directory sync failure'), { code: 'EIO' })
      }
      return origFsyncSync(fd)
    })

    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes('durable.txt', Buffer.from('after-error'))
      })
    }, { code: 'EIO' })
    t.mock.restoreAll()

    assert.equal(sawRename, true)
    assert.equal(injectedEio, true)
    assert.equal(blobs.readText('durable.txt'), 'before-eio', 'post-rename sync EIO must still roll back to pre-image')

    // DSH R6 #9 on delete: post-unlink directory fsync EIO MUST still restore deleted file!
    const origUnlinkSync = fs.unlinkSync
    let sawUnlink = false
    let injectedDeleteEio = false
    t.mock.method(fs, 'unlinkSync', target => {
      const res = origUnlinkSync(target)
      if (String(target) === path.join(dir, 'durable.txt')) sawUnlink = true
      return res
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (sawUnlink && !injectedDeleteEio) {
        injectedDeleteEio = true
        throw Object.assign(new Error('EIO: simulated post-unlink dir sync failure'), { code: 'EIO' })
      }
      return origFsyncSync(fd)
    })
    assert.throws(() => {
      blobs.tx(() => {
        blobs.delete('durable.txt')
      })
    }, { code: 'EIO' })
    t.mock.restoreAll()
    assert.equal(sawUnlink, true)
    assert.equal(injectedDeleteEio, true)
    assert.equal(blobs.readText('durable.txt'), 'before-eio', 'post-unlink sync EIO must restore deleted pre-image')
  }
})

test('#2: files-mode store-wide .blobs-tx.lock isolates concurrent store instances (same-process AND cross-worker) and is reserved', async t => {
  assert.equal(isReservedPhysicalStorageKey('.blobs-tx.lock'), true)
  assert.equal(isReservedPhysicalStorageKey('.blobs-tx.lock.owner'), true)
  assert.equal(isReservedPhysicalStorageKey('.blobs-tx.lock/sub'), true)

  const dir = mkTempDir(t, 'pi-r3-2-')
  const storeA = createPiBlobStore({ directory: dir }, null)
  const storeB = createPiBlobStore({ directory: dir }, null)

  storeA.writeBytes('shared.txt', Buffer.from('before'))

  // 1) Same-process isolation: while Store A holds blobs.tx(), Store B CANNOT observe
  //    uncommitted bytes OR interleave a write/delete before Store A rolls back!
  assert.throws(() => {
    storeA.tx(() => {
      storeA.writeBytes('shared.txt', Buffer.from('A uncommitted'))
      assert.equal(storeA.readText('shared.txt'), 'A uncommitted')

      assert.throws(() => storeB.readText('shared.txt'), { code: 'EBUSY' })
      assert.throws(() => storeB.exists('shared.txt'), { code: 'EBUSY' })
      assert.throws(() => storeB.stat('shared.txt'), { code: 'EBUSY' })
      assert.throws(() => storeB.list(), { code: 'EBUSY' })
      assert.throws(() => storeB.writeBytes('shared.txt', Buffer.from('B committed')), { code: 'EBUSY' })
      assert.throws(() => storeB.delete('shared.txt'), { code: 'EBUSY' })
      assert.throws(() => storeB.tx(() => {}), { code: 'EBUSY' })

      throw new Error('ABORT_A')
    })
  }, /ABORT_A/)

  // After A rolls back and releases the lease, B observes 'before' and commits cleanly!
  assert.equal(storeB.readText('shared.txt'), 'before')
  storeB.writeBytes('shared.txt', Buffer.from('B committed'))
  assert.equal(storeA.readText('shared.txt'), 'B committed')
  assert.equal(storeB.list().includes('.blobs-tx.lock'), false)
  assert.throws(() => storeA.writeBytes('.blobs-tx.lock', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

  // 2) Cross-worker isolation: Worker A writes inside blobs.tx(), holds lock 120ms, then aborts;
  //    Worker B attempts to read & write concurrently -> B waits until A's rollback finishes,
  //    NEVER observes A's uncommitted value, and B's commit is NEVER overwritten by A's rollback!
  const sab = new SharedArrayBuffer(16)
  const ctrl = new Int32Array(sab)
  const blobStoreUrl = new URL('../adapter/blob-store.mjs', import.meta.url).href

  const workerA = new Worker(
    `
    import { workerData, parentPort } from 'node:worker_threads';
    import { createPiBlobStore } from ${JSON.stringify(blobStoreUrl)};
    const ctrl = new Int32Array(workerData.sab);
    const waitBuf = new Int32Array(new SharedArrayBuffer(4));
    const store = createPiBlobStore({ directory: workerData.dir }, null);
    let threw = false;
    try {
      store.tx(() => {
        store.writeBytes('shared.txt', Buffer.from('A_UNCOMMITTED'));
        Atomics.store(ctrl, 0, 1);
        Atomics.notify(ctrl, 0);
        Atomics.wait(waitBuf, 0, 0, 150);
        throw new Error('WORKER_A_ABORT');
      });
    } catch (err) {
      threw = err.message === 'WORKER_A_ABORT';
    }
    parentPort.postMessage({ threw });
    `,
    { eval: true, workerData: { dir, sab } },
  )

  const workerB = new Worker(
    `
    import { workerData, parentPort } from 'node:worker_threads';
    import { createPiBlobStore } from ${JSON.stringify(blobStoreUrl)};
    const ctrl = new Int32Array(workerData.sab);
    Atomics.wait(ctrl, 0, 0, 5000);
    const store = createPiBlobStore({ directory: workerData.dir }, null);
    const observedBeforeWrite = store.readText('shared.txt');
    store.writeBytes('shared.txt', Buffer.from('B_COMMITTED_CROSS_WORKER'));
    const observedAfterWrite = store.readText('shared.txt');
    parentPort.postMessage({ observedBeforeWrite, observedAfterWrite });
    `,
    { eval: true, workerData: { dir, sab } },
  )

  const [resA, resB] = await Promise.all([
    new Promise((resolve, reject) => {
      workerA.once('message', resolve)
      workerA.once('error', reject)
    }),
    new Promise((resolve, reject) => {
      workerB.once('message', resolve)
      workerB.once('error', reject)
    }),
  ])
  await Promise.all([workerA.terminate(), workerB.terminate()])

  assert.equal(resA.threw, true)
  assert.equal(resB.observedBeforeWrite, 'B committed', 'Worker B must NEVER observe Worker A uncommitted bytes')
  assert.equal(resB.observedAfterWrite, 'B_COMMITTED_CROSS_WORKER')
  assert.equal(storeA.readText('shared.txt'), 'B_COMMITTED_CROSS_WORKER', 'Worker A rollback must NEVER overwrite Worker B commit')
})

// =============================================================================
// #3 (P1): Public blob writes/deletes MUST NOT invalidate files-mode ledgers
// =============================================================================

test('#3: public blobs refuse to overwrite, delete, or expose default and named files-mode ledgers', async t => {
  const ws = createTempWorkspace('pi-r3-3-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const { validate, validateUpdate } = graphValidators()
  const defaultLedger = adapter.openLedger({ validate, validateUpdate })
  const firstLedger = adapter.openLedger({ validate, validateUpdate, fileName: 'first.json' })

  defaultLedger.compareAndSwap(0, () => makeGraphDoc(1, 'default-v1'))
  firstLedger.compareAndSwap(0, () => makeGraphDoc(1, 'first-v1'))
  assert.equal(defaultLedger.inspect().presence.state, 'READY')
  assert.equal(firstLedger.inspect().presence.state, 'READY')

  for (const key of ['dynamic-context.json', 'task-graph.json', 'first.json', 'FIRST.JSON', 'first.json/child']) {
    assert.throws(
      () => adapter.blobs.writeBytes(key, Buffer.from('corrupt-blob')),
      { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
      `files-mode blobs.writeBytes('${key}') must be rejected`,
    )
    assert.throws(
      () => adapter.blobs.delete(key),
      { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
      `files-mode blobs.delete('${key}') must be rejected`,
    )
  }

  // Ordinary public blobs still work and ledgers remain READY & hidden from blobs.list()
  adapter.blobs.writeBytes('ordinary.txt', Buffer.from('hello'))
  assert.deepEqual(adapter.blobs.list(), ['ordinary.txt'])
  assert.equal(adapter.blobs.usageBytes(), 5)
  assert.equal(defaultLedger.inspect().presence.state, 'READY')
  assert.equal(firstLedger.inspect().presence.state, 'READY')
  assert.equal(defaultLedger.read().payload, 'default-v1')
  assert.equal(firstLedger.read().payload, 'first-v1')
})

// =============================================================================
// #4 (P1) & DSH R6 #12: SQLite files.origin column, immediate legacy migration,
// read-only hiding, and identical bytes in named ledger vs public graph/state
// =============================================================================

test('#4 & DSH R6 #12: SQLite origin column hides & migrates legacy ledgers immediately (including read-only DBs) and isolates identical-bytes named ledger vs public graph/state', async t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A: Pre-upgrade SQLite DB (WITHOUT origin column) containing legacy graph/state & graph/witness
  {
    const ws = createTempWorkspace('pi-r3-4a-')
    let adapter = null
    t.after(async () => { try { await adapter?.close() } finally { ws.cleanup() } })
    const storageInit = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
    const binding = storageInit.binding
    storageInit.close()

    // Strip `origin` column to simulate an actual pre-R3 upgraded DB on disk!
    const rawDb = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    rawDb.exec(`
      PRAGMA foreign_keys=OFF;
      CREATE TABLE files_old(name TEXT PRIMARY KEY, parent TEXT NOT NULL, doc INTEGER NOT NULL REFERENCES documents,
        generation INTEGER NOT NULL, updated INTEGER NOT NULL) WITHOUT ROWID;
      DROP TABLE files;
      ALTER TABLE files_old RENAME TO files;
      CREATE INDEX file_directory ON files(parent,name);
      CREATE INDEX files_doc ON files(doc);
      PRAGMA foreign_keys=ON;
    `)
    rawDb.close()

    // Seed legacy ledger rows without origin column via raw SQL + WorkflowDatabase helper
    const doc1 = makeGraphDoc(1, 'upgraded-legacy-v1')
    const wBinding = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const witnessBody = {
      revision: 1,
      binding: wBinding,
      phase: 'COMMITTED',
      digestVersion: 2,
      committed: doc1,
      candidateChecksum: digest(doc1),
    }
    const witnessDoc = { ...witnessBody, checksum: digest(witnessBody) }

    // Write rows using a fresh temp DB to populate valid chunks/layouts, or via a raw pre-upgrade DB:
    const seedDb = new WorkflowDatabase(ws.directory, binding)
    // Re-strip origin column AFTER putting legacy rows so on-disk DB has NO origin column!
    seedDb.put('graph/state', Buffer.from(JSON.stringify(doc1) + '\n'), { kind: 'graph', revision: 1 })
    seedDb.put('graph/witness', Buffer.from(JSON.stringify(witnessDoc) + '\n'), { kind: 'witness' })
    seedDb.close()

    const stripDb = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    stripDb.exec(`
      PRAGMA foreign_keys=OFF;
      CREATE TABLE files_old(name TEXT PRIMARY KEY, parent TEXT NOT NULL, doc INTEGER NOT NULL REFERENCES documents,
        generation INTEGER NOT NULL, updated INTEGER NOT NULL) WITHOUT ROWID;
      INSERT INTO files_old SELECT name, parent, doc, generation, updated FROM files;
      DROP TABLE files;
      ALTER TABLE files_old RENAME TO files;
      CREATE INDEX file_directory ON files(parent,name);
      CREATE INDEX files_doc ON files(doc);
      PRAGMA foreign_keys=ON;
    `)
    stripDb.close()

    // 1) Read-only open on pre-upgrade DB MUST hide legacy_ledger rows from ALL public blobs APIs!
    const roDb = new WorkflowDatabase(ws.directory, binding, { readOnly: true })
    try {
      const roBlobs = createPiBlobStore({ directory: ws.directory }, roDb)
      assert.equal(roBlobs.exists('graph/state'), false)
      assert.equal(roBlobs.exists('graph/witness'), false)
      assert.equal(roBlobs.exists('graph'), false)
      assert.deepEqual(roBlobs.list(), [])
      assert.deepEqual(roBlobs.list('graph'), [])
      assert.equal(roBlobs.stat('graph/state'), null)
      assert.throws(() => roBlobs.readBytes('graph/state'), { code: 'ENOENT' })
      assert.equal(roBlobs.usageBytes(), 0)
    } finally {
      roDb.close()
    }

    // 2) Writable open IMMEDIATELY migrates legacy rows to .workflow-ledger/{state,witness}!
    adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    const ledger = adapter.openLedger({ validate, validateUpdate })

    assert.equal(ledger.inspect().presence.state, 'READY')
    assert.equal(ledger.read().payload, 'upgraded-legacy-v1')
    // BEFORE ANY CAS: blobs.list('graph') MUST NOT expose legacy state/witness!
    assert.deepEqual(adapter.blobs.list('graph'), [])
    assert.equal(adapter.blobs.exists('graph/state'), false)
    // Public write to graph/state BEFORE first CAS MUST NOT corrupt or lose the ledger!
    adapter.blobs.writeBytes('graph/state', Buffer.from('public-blob-bytes'))
    assert.equal(adapter.blobs.readText('graph/state'), 'public-blob-bytes')
    assert.equal(ledger.inspect().presence.state, 'READY')
    assert.equal(ledger.read().payload, 'upgraded-legacy-v1')
  }

  // Part B (DSH R6 #12): Identical bytes in named ledger 'second.json' AND public blob 'graph/state'
  // MUST NOT disable or affect the untouched default ledger!
  {
    const ws = createTempWorkspace('pi-r3-4b-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const secondLedger = adapter.openLedger({ validate, validateUpdate, fileName: 'second.json' })
    const doc = makeGraphDoc(1, 'identical-bytes-test')
    secondLedger.compareAndSwap(0, () => doc)
    assert.equal(secondLedger.inspect().presence.state, 'READY')

    // Write the EXACT SAME serialized JSON bytes to public key 'graph/state'
    const identicalBytes = Buffer.from(JSON.stringify(doc) + '\n')
    adapter.blobs.writeBytes('graph/state', identicalBytes)
    assert.equal(adapter.blobs.readText('graph/state'), identicalBytes.toString('utf8'))

    // Untouched default ledger MUST remain NEVER_CREATED (NOT COMMIT_WITNESS_MISSING!)
    const defaultLedger = adapter.openLedger({ validate, validateUpdate })
    assert.equal(defaultLedger.inspect().presence.state, 'NEVER_CREATED')
    assert.equal(defaultLedger.read(), null)
    assert.equal(secondLedger.inspect().presence.state, 'READY')
    assert.equal(secondLedger.read().payload, 'identical-bytes-test')
  }
})

// =============================================================================
// #5 (P1) & DSH R6 #11: Wrap tx.db.createTagStore() + walk full ancestor chain
// on nested savepoint async-tx fence (WorkflowDatabase & SqliteFlowJournalStore)
// =============================================================================

test('#5 & DSH R6 #11: tx.db.createTagStore() is fenced after async abort/commit and nested savepoint continuations cannot escape outer async-tx fence', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  const dir = mkTempDir(t, 'pi-r3-5-')
  const db = new WorkflowDatabase(dir, 'bind-r3-5', { create: true })
  t.after(() => db.close())
  db.db.exec('CREATE TABLE IF NOT EXISTS tag_rows(v TEXT PRIMARY KEY)')

  // #5: Tag store obtained via tx.db.createTagStore() (and its .run / .get / .all / .iterate / .db)
  //     MUST all throw WORKFLOW_STORAGE_ASYNC_TRANSACTION after rejected async tx!
  let leakedTagStore = null
  let leakedRunTag = null
  let leakedTagDb = null
  let leakedTagIter = null
  assert.throws(() => {
    db.transaction(tx => {
      leakedTagStore = tx.db.createTagStore()
      leakedRunTag = leakedTagStore.run
      leakedTagDb = leakedTagStore.db
      leakedTagStore.run`INSERT INTO tag_rows(v) VALUES(${'inside-abort'})`
      leakedTagIter = leakedTagStore.iterate`SELECT v FROM tag_rows`
      return Promise.resolve()
    })
  }, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })

  assert.throws(() => leakedTagStore.run`INSERT INTO tag_rows(v) VALUES(${'after abort'})`, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => leakedRunTag`INSERT INTO tag_rows(v) VALUES(${'after abort saved'})`, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => leakedTagStore.all`SELECT v FROM tag_rows`, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => leakedTagStore.get`SELECT v FROM tag_rows`, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => leakedTagIter.next(), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => leakedTagStore.db, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => leakedTagDb.exec("INSERT INTO tag_rows(v) VALUES('via-tag-db')"), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.deepEqual(db.q('SELECT v FROM tag_rows').all(), [])

  // Tag store obtained in COMMITTED tx throws WORKFLOW_STORAGE_TRANSACTION_CLOSED afterward
  let committedTag = null
  db.transaction(tx => {
    committedTag = tx.db.createTagStore()
    committedTag.run`INSERT INTO tag_rows(v) VALUES(${'committed-tag'})`
  })
  assert.throws(() => committedTag.run`INSERT INTO tag_rows(v) VALUES(${'late-commit'})`, { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })
  assert.deepEqual(db.q('SELECT v FROM tag_rows').all().map(r => r.v), ['committed-tag'])

  // DSH R6 #11 (WorkflowDatabase): successful inner savepoint queues microtask; outer returns it!
  let nestedDbErr = null
  let innerLeakedStmt = null
  let innerLeakedTag = null
  assert.throws(() => {
    db.transaction(outer => {
      let pending
      outer.transaction(inner => {
        innerLeakedStmt = inner.q('INSERT INTO tag_rows(v) VALUES(?)')
        innerLeakedTag = inner.db.createTagStore()
        pending = Promise.resolve().then(() => {
          try {
            db.put('escaped-nested.txt', Buffer.from('bad'))
          } catch (err) {
            nestedDbErr = err
          }
        })
      })
      return pending
    })
  }, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })

  assert.throws(() => innerLeakedStmt.run('late-inner-stmt'), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => innerLeakedTag.run`INSERT INTO tag_rows(v) VALUES(${'late-inner-tag'})`, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  await flushMicrotasks()
  assert.equal(nestedDbErr?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
  assert.equal(db.info('escaped-nested.txt'), undefined)

  // DSH R6 #11 (SqliteFlowJournalStore standalone AND shared): successful inner savepoint queues write; outer returns promise!
  for (const mode of ['standalone', 'shared']) {
    const jDir = mkTempDir(t, `pi-r3-5-j-${mode}-`)
    const jDb = mode === 'shared' ? new WorkflowDatabase(jDir, `bind-r3-5j-${mode}`, { create: true }) : null
    const journal = mode === 'shared'
      ? new SqliteFlowJournalStore({ workflowDatabase: jDb })
      : new SqliteFlowJournalStore({ directory: jDir })
    t.after(() => { journal.close(); jDb?.close() })

    let escapedErr = null
    assert.throws(() => {
      journal.tx(outer => {
        let pending
        outer.tx(() => {
          pending = Promise.resolve().then(() => {
            try {
              journal.setOwner('escaped-scope', 'bad', 1)
            } catch (err) {
              escapedErr = err
            }
          })
        })
        return pending
      })
    }, { code: 'FLOW_ASYNC_TRANSACTION' })

    await flushMicrotasks()
    assert.equal(escapedErr?.code, 'FLOW_ASYNC_TRANSACTION', `nested savepoint continuation must be fenced (${mode})`)
    assert.equal(journal.getOwner('escaped-scope'), undefined)
  }

  assert.deepEqual(unhandled, [])
})

// =============================================================================
// #6 (P1), #7 (P1) & OpenCode R4 #7: Retained-generation media pin check,
// post-rename directorySync EIO segment preservation, & transient EIO handling
// =============================================================================

test('#6, #7 & OpenCode R4 #7: backup checks ALL retained generations pins, never deletes published segments after manifest rename EIO, and never evicts healthy priors on transient EIO', t => {
  // Part A (#6): G1 healthy (no media), G2 needs pin P (missing!), G3 has no media ->
  //              G3 capture MUST fail closed and NOT evict healthy G1!
  {
    const dir = mkTempDir(t, 'pi-r3-6-')
    const mediaDir = mkTempDir(t, 'pi-r3-6-media-')
    const img = makePinnedImageFixture('G')
    const src = path.join(mediaDir, img.sha)
    fs.writeFileSync(src, img.raw)

    const db = new WorkflowDatabase(dir, 'bind-r3-6', {
      create: true,
      mediaLookup: sha => (sha === img.sha ? src : null),
    })
    t.after(() => db.close())

    // G1: healthy, no media pin
    db.put('state.txt', Buffer.from('gen1-healthy'))
    const g1 = backupWorkflow(db)

    // G2: requires media pin P
    db.put('photo.json', img.doc)
    const g2 = backupWorkflow(db)

    // Remove live reference in DB for G3 AND delete physical pin P so G2 is now unrestorable!
    db.remove('photo.json')
    db.put('state.txt', Buffer.from('gen3-no-media'))
    fs.unlinkSync(path.join(dir, 'media-pins', img.sha))

    assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_PIN_MISSING' })

    const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'recovery', 'manifest.json'), 'utf8')).content
    assert.deepEqual(
      manifest.generations.map(g => g.id),
      [g2.generation, g1.generation],
      'manifest MUST NOT evict healthy G1 when retained G2 is missing media pin',
    )

    // Healthy G1 still restores cleanly!
    const restoreDir = mkTempDir(t, 'pi-r3-6-restore-')
    restoreWorkflow(path.join(dir, 'recovery'), path.join(restoreDir, 'workflow.sqlite'), g1.generation)
    const restored = new WorkflowDatabase(restoreDir, 'bind-r3-6', { readOnly: true })
    try {
      assert.equal(restored.read('state.txt').toString(), 'gen1-healthy')
    } finally {
      restored.close()
    }
  }

  // Part B (#7): Post-rename directorySync EIO in capture AND compaction MUST NOT delete published segments!
  if (process.platform !== 'win32') {
    const dir = mkTempDir(t, 'pi-r3-7-')
    const db = new WorkflowDatabase(dir, 'bind-r3-7', { create: true })
    t.after(() => db.close())

    db.put('blob.bin', Buffer.alloc(80 * 1024, 0x31))
    backupWorkflow(db)

    // Inject EIO on directory fsync immediately after manifest.json rename in capture()
    db.put('blob.bin', Buffer.alloc(80 * 1024, 0x32))
    const recoveryDir = path.join(dir, 'recovery')
    const manifestPath = path.join(recoveryDir, 'manifest.json')
    const origRenameSync = fs.renameSync
    const origFsyncSync = fs.fsyncSync
    let renamedManifest = false
    let injectedCaptureEio = false
    t.mock.method(fs, 'renameSync', (from, to) => {
      const res = origRenameSync(from, to)
      if (String(to) === manifestPath) renamedManifest = true
      return res
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (renamedManifest && !injectedCaptureEio) {
        injectedCaptureEio = true
        throw Object.assign(new Error('EIO: post-manifest-rename dir sync'), { code: 'EIO' })
      }
      return origFsyncSync(fd)
    })
    assert.throws(() => backupWorkflow(db), { code: 'EIO' })
    t.mock.restoreAll()
    assert.equal(renamedManifest, true)
    assert.equal(injectedCaptureEio, true)

    // The newly visible manifest.json MUST still have every segment intact and restore cleanly!
    const restoreDir = mkTempDir(t, 'pi-r3-7-restore-cap-')
    restoreWorkflow(recoveryDir, path.join(restoreDir, 'workflow.sqlite'))
    const restored = new WorkflowDatabase(restoreDir, 'bind-r3-7', { readOnly: true })
    try {
      assert.equal(restored.read('blob.bin').equals(Buffer.alloc(80 * 1024, 0x32)), true)
    } finally {
      restored.close()
    }

    // Same post-rename directorySync EIO during compaction!
    const mBefore = JSON.parse(fs.readFileSync(manifestPath, 'utf8')).content
    const targetPart = Object.values(mBefore.objects)[0].part
    fs.appendFileSync(path.join(recoveryDir, targetPart), Buffer.alloc(128, 0xee))
    db.put('blob.bin', Buffer.alloc(80 * 1024, 0x33))
    let manifestRenames = 0
    let injectedCompactEio = false
    t.mock.method(fs, 'renameSync', (from, to) => {
      const res = origRenameSync(from, to)
      if (String(to) === manifestPath) manifestRenames++
      return res
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      // 2nd manifest rename is the compaction manifest publish!
      if (manifestRenames >= 2 && !injectedCompactEio) {
        injectedCompactEio = true
        throw Object.assign(new Error('EIO: post-compaction-rename dir sync'), { code: 'EIO' })
      }
      return origFsyncSync(fd)
    })
    assert.throws(() => backupWorkflow(db), { code: 'EIO' })
    t.mock.restoreAll()
    assert.ok(manifestRenames >= 2, 'compaction publish must have run')
    assert.equal(injectedCompactEio, true)

    const restoreCompactDir = mkTempDir(t, 'pi-r3-7-restore-cmp-')
    restoreWorkflow(recoveryDir, path.join(restoreCompactDir, 'workflow.sqlite'))
    const restoredCmp = new WorkflowDatabase(restoreCompactDir, 'bind-r3-7', { readOnly: true })
    try {
      assert.equal(restoredCmp.read('blob.bin').equals(Buffer.alloc(80 * 1024, 0x33)), true)
    } finally {
      restoredCmp.close()
    }
  }

  // Part C (OpenCode R4 #7): Transient EIO during prior-generation verification MUST rethrow
  //                          EIO and NEVER evict healthy G1!
  {
    const dir = mkTempDir(t, 'pi-r3-r4-7-')
    const db = new WorkflowDatabase(dir, 'bind-r4-7', { create: true })
    t.after(() => db.close())

    db.put('payload.bin', Buffer.alloc(96 * 1024, 0x51))
    const g1 = backupWorkflow(db)
    const recoveryDir = path.join(dir, 'recovery')
    const manifestPath = path.join(recoveryDir, 'manifest.json')
    const g1Parts = new Set(Object.values(JSON.parse(fs.readFileSync(manifestPath, 'utf8')).content.objects).map(o => o.part))

    db.put('payload.bin', Buffer.alloc(96 * 1024, 0x52))
    const origOpenSync = fs.openSync
    let injectedTransientEio = false
    t.mock.method(fs, 'openSync', (file, flags, mode) => {
      const base = path.basename(String(file))
      if (!injectedTransientEio && g1Parts.has(base)) {
        injectedTransientEio = true
        throw Object.assign(new Error('EIO: transient read error on prior segment'), { code: 'EIO' })
      }
      return origOpenSync(file, flags, mode)
    })

    assert.throws(() => backupWorkflow(db), { code: 'EIO' })
    t.mock.restoreAll()
    assert.equal(injectedTransientEio, true)

    // G1 MUST STILL BE IN MANIFEST (NOT evicted!)
    const manifestAfter = JSON.parse(fs.readFileSync(manifestPath, 'utf8')).content
    assert.deepEqual(manifestAfter.generations.map(g => g.id), [g1.generation])

    // Once transient EIO clears, G2 capture succeeds and retains BOTH G2 and G1!
    const g2 = backupWorkflow(db)
    assert.equal(g2.retained, 2)
  }
})

// =============================================================================
// #8 (P1) & #10 (P2): Kernel-atomic non-replacing exclusive publish
// (Tier 1 linkSync, Tier 2 renameat2(RENAME_NOREPLACE), Tier 3 fail closed ENOTSUP)
// =============================================================================

test('#8 & #10: exclusive blob write and restore use kernel-atomic renameat2(RENAME_NOREPLACE) with zero partial visibility and fail closed with ENOTSUP if unsupported', t => {
  // 1) #8: With hard links unavailable, an independent `wx` file created between lstat and
  //    publish MUST NOT be overwritten by PiBlobStore exclusive write!
  const dir = mkTempDir(t, 'pi-r3-8-')
  const blobs = createPiBlobStore({ directory: dir }, null)
  const target = path.join(dir, 'contested.txt')

  const origLinkSync = fs.linkSync
  let independentCreated = false
  t.mock.method(fs, 'linkSync', (from, to) => {
    if (String(to) === target) {
      if (!independentCreated) {
        independentCreated = true
        // Independent non-cooperating writer creates target with O_CREAT|O_EXCL right here!
        const fd = fs.openSync(target, 'wx', 0o600)
        try { fs.writeFileSync(fd, 'from-independent-wx') } finally { fs.closeSync(fd) }
      }
      throw Object.assign(new Error('ENOTSUP: hard links unsupported'), { code: 'ENOTSUP' })
    }
    return origLinkSync(from, to)
  })

  assert.throws(
    () => blobs.writeBytes('contested.txt', Buffer.from('from-pi-adapter'), { exclusive: true }),
    { code: 'EEXIST' },
  )
  t.mock.restoreAll()
  assert.equal(independentCreated, true)
  assert.equal(fs.readFileSync(target, 'utf8'), 'from-independent-wx', 'independent wx file must NEVER be replaced')

  // 2) #10: No-hard-link restore NEVER opens dest for writing or exposes 0-byte/partial database!
  const srcDir = mkTempDir(t, 'pi-r3-10-src-')
  const db = new WorkflowDatabase(srcDir, 'bind-r3-10', { create: true })
  t.after(() => db.close())
  db.put('large.bin', Buffer.alloc(160 * 1024, 0x77))
  const gen = backupWorkflow(db)

  const dstDir = mkTempDir(t, 'pi-r3-10-dst-')
  const destDb = path.join(dstDir, 'workflow.sqlite')
  const origOpenSync = fs.openSync
  const destOpenModes = []
  t.mock.method(fs, 'linkSync', (from, to) => {
    if (String(to) === destDb) {
      throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' })
    }
    return origLinkSync(from, to)
  })
  t.mock.method(fs, 'openSync', (file, flags, mode) => {
    if (String(file) === destDb) {
      destOpenModes.push(flags)
    }
    return origOpenSync(file, flags, mode)
  })

  assert.equal(restoreWorkflow(path.join(srcDir, 'recovery'), destDb, gen.generation), gen.generation)
  t.mock.restoreAll()
  assert.deepEqual(destOpenModes, [], 'no-hard-link restore must NEVER open destDb for byte-by-byte copying')
  const verified = new WorkflowDatabase(dstDir, 'bind-r3-10', { readOnly: true })
  try {
    assert.equal(verified.read('large.bin').equals(Buffer.alloc(160 * 1024, 0x77)), true)
  } finally {
    verified.close()
  }

  // 3) Tier 2 direct verification of real renameNoReplacePosix (POSIX only) + Tier 3 fail-closed ENOTSUP!
  const pubDir = mkTempDir(t, 'pi-r3-10-pub-')
  if (process.platform !== 'win32') {
    const stagedA = path.join(pubDir, '.staged-a')
    const finalA = path.join(pubDir, 'final-a')
    fs.writeFileSync(stagedA, Buffer.alloc(150_000, 0x41), { mode: 0o600 })
    renameNoReplacePosix(stagedA, finalA)
    assert.equal(fs.existsSync(stagedA), false)
    assert.equal(fs.lstatSync(finalA).size, 150_000)

    const stagedB = path.join(pubDir, '.staged-b')
    fs.writeFileSync(stagedB, Buffer.from('must-not-overwrite'), { mode: 0o600 })
    assert.throws(() => renameNoReplacePosix(stagedB, finalA), { code: 'EEXIST' })
    assert.equal(fs.lstatSync(finalA).size, 150_000)
  }

  // Tier 3: both link AND renameNoReplace return ENOTSUP -> fails closed with ENOTSUP and unlinks staged file!
  const stagedC = path.join(pubDir, '.staged-c')
  const finalC = path.join(pubDir, 'final-c')
  fs.writeFileSync(stagedC, Buffer.from('never-partial'), { mode: 0o600 })
  assert.throws(
    () => publishExclusiveFile(stagedC, finalC, {
      link: () => { throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' }) },
      renameNoReplace: () => { throw Object.assign(new Error('ENOSYS'), { code: 'ENOSYS' }) },
    }),
    { code: 'ENOTSUP' },
  )
  assert.equal(fs.existsSync(stagedC), false, 'Tier 3 fail-closed must unlink staged temp file')
  assert.equal(fs.existsSync(finalC), false, 'Tier 3 fail-closed must NEVER create partial destination')
})

// =============================================================================
// #11 (P2) & OpenCode R4 #2: Named ledger 'witness.json' + legacy Windows binding upgrade
// =============================================================================

test('#11: valid ledger name witness.json does not alias its own witness in SQLite or files mode', async t => {
  const { validate, validateUpdate } = graphValidators()

  for (const mode of ['sqlite', 'files']) {
    const ws = createTempWorkspace(`pi-r3-11-${mode}-`)
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const witnessNamed = adapter.openLedger({ validate, validateUpdate, fileName: 'witness.json' })
    const defaultLedger = adapter.openLedger({ validate, validateUpdate })
    assert.equal(witnessNamed.inspect().presence.state, 'NEVER_CREATED')

    const v1 = witnessNamed.compareAndSwap(0, () => makeGraphDoc(1, 'named-witness-json-v1'))
    assert.equal(v1.revision, 1)
    assert.equal(witnessNamed.inspect().presence.state, 'READY')
    assert.equal(witnessNamed.read().payload, 'named-witness-json-v1')

    const v2 = witnessNamed.compareAndSwap(1, () => makeGraphDoc(2, 'named-witness-json-v2'))
    assert.equal(v2.revision, 2)
    assert.equal(witnessNamed.read().payload, 'named-witness-json-v2')
    assert.equal(defaultLedger.inspect().presence.state, 'NEVER_CREATED')

    if (mode === 'sqlite') {
      adapter.blobs.writeBytes('witness.json', Buffer.from('public-witness-blob'))
      assert.equal(adapter.blobs.readText('witness.json'), 'public-witness-blob')
      assert.equal(witnessNamed.inspect().presence.state, 'READY')
    } else {
      assert.throws(
        () => adapter.blobs.writeBytes('witness.json', Buffer.from('corrupt')),
        { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
      )
    }
  }
})

test('OpenCode R4 #2: pre-upgrade Windows raw-case ledger binding opens as READY and migrates to normalized binding on commit', () => {
  const { validate, validateUpdate } = graphValidators()
  const projectRoot = 'C:\\Data'
  const directory = 'C:\\Data\\Work'
  const fileName = 'dynamic-context.json'
  const fullFile = 'C:\\Data\\Work\\dynamic-context.json'

  const normalized = witnessBinding(projectRoot, directory, fullFile, 'win32')
  const legacyFull = digest({ projectRoot, directory, file: fullFile })
  const legacyBase = digest({ projectRoot, directory, file: fileName })
  const legacyList = legacyWitnessBindings(projectRoot, directory, fullFile, 'win32')
  assert.ok(legacyList.includes(legacyFull))
  assert.ok(legacyList.includes(legacyBase))
  assert.notEqual(legacyFull, normalized)
  assert.notEqual(legacyBase, normalized)

  // Test BOTH pre-upgrade legacy binding forms (raw-case full path AND raw-case basename)
  for (const legacyBind of [legacyFull, legacyBase]) {
    const backing = new Map()
    const factory = makeInMemoryGraphFactory(backing, 'win32')
    const doc1 = makeGraphDoc(1, 'pre-upgrade-win')
    const witnessBody = {
      revision: 1,
      binding: legacyBind,
      phase: 'COMMITTED',
      digestVersion: 2,
      committed: doc1,
      candidateChecksum: digest(doc1),
    }
    const legacyWitness = { ...witnessBody, checksum: digest(witnessBody) }

    // Seed pre-upgrade state + legacy-binding witness
    backing.set(fullFile.toLowerCase(), JSON.stringify(doc1))
    backing.set(
      path.win32.join(projectRoot, '.pi', 'workflow-witnesses-v1', legacyBind, 'witness.json').toLowerCase(),
      JSON.stringify(legacyWitness),
    )

    // Upgraded TrackedGraphStore MUST open as READY (NOT NEVER_CREATED!)
    const store = new TrackedGraphStore(
      {
        projectRoot,
        directory,
        fileName,
        platform: 'win32',
        codec: null,
        validator: validate,
        updateValidator: validateUpdate,
      },
      factory,
    )
    assert.equal(store.inspect().presence.state, 'READY')
    assert.equal(store.read().payload, 'pre-upgrade-win')

    // Next commit migrates witness into normalized binding directory!
    const doc2 = store.compareAndSwap(1, () => makeGraphDoc(2, 'migrated-win-v2'))
    assert.equal(doc2.revision, 2)
    const normalizedWitnessKey = path.win32
      .join(projectRoot, '.pi', 'workflow-witnesses-v1', normalized, 'witness.json')
      .toLowerCase()
    assert.ok(backing.has(normalizedWitnessKey), 'commit must migrate witness to normalized binding')
    assert.equal(JSON.parse(backing.get(normalizedWitnessKey)).binding, normalized)

    // Reopening with lowercase path spelling now reads normalized witness directly and reports READY!
    const reopenedLower = new TrackedGraphStore(
      {
        projectRoot: 'c:\\data',
        directory: 'c:\\data\\work',
        fileName,
        platform: 'win32',
        codec: null,
        validator: validate,
        updateValidator: validateUpdate,
      },
      factory,
    )
    assert.equal(reopenedLower.inspect().presence.state, 'READY')
    assert.equal(reopenedLower.read().payload, 'migrated-win-v2')
  }
})

// =============================================================================
// #12 (P2), #13 (P2) & DSH R6 #17: Exact MemoryFlowJournalStore parity for
// listStepsOrdered & findInvocationByField / findLatestInvocationWithField
// =============================================================================

test('#12, #13 & DSH R6 #17: SqliteFlowJournalStore matches MemoryFlowJournalStore on step ordering, parts.length, and arbitrary JSON field names', t => {
  for (const mode of ['standalone', 'shared']) {
    const dir = mkTempDir(t, `pi-r3-12-13-${mode}-`)
    const wfDb = mode === 'shared' ? new WorkflowDatabase(dir, `bind-r3-12-${mode}`, { create: true }) : null
    const journal = mode === 'shared'
      ? new SqliteFlowJournalStore({ workflowDatabase: wfDb })
      : new SqliteFlowJournalStore({ directory: dir })
    t.after(() => { journal.close(); wfDb?.close() })

    const mem = new MemoryFlowJournalStore()

    // #12: Exact comparator parity for signed, leading-zero, and mixed-case keys
    const keys = ['B', 'a', '10', '02', '-1']
    for (const k of keys) {
      journal.startStep('inv-order', k, sha256(k))
      mem.startStep('inv-order', k, sha256(k))
    }
    assert.deepEqual(
      journal.listStepsOrdered('inv-order').map(r => r.k),
      ['-1', '02', '10', 'a', 'B'],
    )
    assert.deepEqual(
      journal.listStepsOrdered('inv-order').map(r => r.k),
      mem.listStepsOrdered('inv-order').map(r => r.k),
      `step ordering mismatch vs Core (${mode})`,
    )

    // #13 & DSH R6 #17: parts.length, space-containing keys, Unicode keys, prototype rejection
    const invs = [
      {
        id: 'inv-1',
        hook: 'runUnit',
        scope: 's1',
        profile: 'p1',
        status: 'running',
        parts: ['a', 'b'],
        fields: { 'display name': 'Review', '状态': '活跃' },
      },
      {
        id: 'inv-2',
        hook: 'runUnit',
        scope: 's1',
        profile: 'p1',
        status: 'running',
        parts: ['only'],
        fields: { 'display name': 'Draft', optional: null },
      },
    ]
    for (const inv of invs) {
      journal.bindInvocation(inv, {})
      mem.bindInvocation(inv, {})
    }

    const queries = [
      ['parts.length', 2],
      ['parts.length', 1],
      ['parts.0', 'a'],
      ['parts.0', 'only'],
      ['fields.display name', 'Review'],
      ['fields.display name', 'Draft'],
      ['fields.状态', '活跃'],
      ['fields.optional', null],
      ['fields.optional', undefined],
      ['fields.missing key', undefined],
    ]
    for (const [field, val] of queries) {
      assert.equal(
        journal.findInvocationByField('runUnit', 's1', field, val)?.id,
        mem.findInvocationByField('runUnit', 's1', field, val)?.id,
        `findInvocationByField mismatch for ${field}=${String(val)} (${mode})`,
      )
    }

    for (const field of ['parts.length', 'fields.display name', 'fields.状态', 'fields.optional']) {
      assert.equal(
        journal.findLatestInvocationWithField('runUnit', 's1', field)?.id,
        mem.findLatestInvocationWithField('runUnit', 's1', field)?.id,
        `findLatestInvocationWithField mismatch for ${field} (${mode})`,
      )
    }

    // Prototype chain properties and non-string fields MUST be rejected;
    // empty JSON member segments match MemoryFlowJournalStore verbatim (R4 #16).
    assert.throws(() => journal.findInvocationByField('runUnit', 's1', '__proto__.polluted', true), { code: 'FLOW_INVALID_FIELD' })
    assert.throws(() => journal.findInvocationByField('runUnit', 's1', 'constructor.name', 'Object'), { code: 'FLOW_INVALID_FIELD' })
    assert.throws(() => journal.findInvocationByField('runUnit', 's1', 'prototype.x', 1), { code: 'FLOW_INVALID_FIELD' })
    assert.throws(() => journal.findInvocationByField('runUnit', 's1', null, 1), { code: 'FLOW_INVALID_FIELD' })
    assert.equal(journal.findInvocationByField('runUnit', 's1', '', 1), mem.findInvocationByField('runUnit', 's1', '', 1))
    assert.equal(journal.findInvocationByField('runUnit', 's1', 'a..b', 1), mem.findInvocationByField('runUnit', 's1', 'a..b', 1))
    assert.equal(journal.findInvocationByField('runUnit', 's1', 'parts.toString', Array.prototype.toString), undefined)
  }
})

// =============================================================================
// #14 (P2): Regular file named `native-sessions` MUST NOT select legacy storage
// =============================================================================

test('#14: regular file named native-sessions selects SQLite on auto and succeeds on explicit sqlite, while non-empty directory selects legacy files mode', t => {
  const ws = createTempWorkspace('pi-r3-14-')
  t.after(ws.cleanup)

  // 1) Regular file named 'native-sessions' -> auto chooses SQLite
  const autoDir = path.join(ws.storageRoot, 'regular-file-auto')
  fs.mkdirSync(autoDir, { recursive: true })
  fs.writeFileSync(path.join(autoDir, 'native-sessions'), 'just-a-file')
  const autoStorage = openWorkflowStorage({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: autoDir,
    storageFormat: 'auto',
  })
  assert.ok(autoStorage, 'regular file native-sessions must not force files mode on auto')
  autoStorage.close()

  // 2) Regular file named 'native-sessions' -> explicit sqlite succeeds (no FORMAT_CONFLICT)
  const explicitDir = path.join(ws.storageRoot, 'regular-file-sqlite')
  fs.mkdirSync(explicitDir, { recursive: true })
  fs.writeFileSync(path.join(explicitDir, 'native-sessions'), 'just-a-file')
  const explicitStorage = openWorkflowStorage({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: explicitDir,
    storageFormat: 'sqlite',
  })
  assert.ok(explicitStorage, 'regular file native-sessions must not conflict with explicit sqlite')
  explicitStorage.close()

  // 3) Empty directory named 'native-sessions' -> auto chooses SQLite
  const emptyDir = path.join(ws.storageRoot, 'empty-dir-auto')
  fs.mkdirSync(path.join(emptyDir, 'native-sessions'), { recursive: true })
  const emptyStorage = openWorkflowStorage({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: emptyDir,
    storageFormat: 'auto',
  })
  assert.ok(emptyStorage, 'empty native-sessions dir must not force legacy files mode')
  emptyStorage.close()

  // 4) Non-empty directory named 'native-sessions' -> preserves legacy files mode
  const legacyDir = path.join(ws.storageRoot, 'nonempty-dir-legacy')
  fs.mkdirSync(path.join(legacyDir, 'native-sessions'), { recursive: true })
  fs.writeFileSync(path.join(legacyDir, 'native-sessions', 's1.jsonl'), '{}')
  assert.equal(
    openWorkflowStorage({
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: legacyDir,
      storageFormat: 'auto',
    }),
    null,
  )
  assert.throws(
    () => openWorkflowStorage({
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: legacyDir,
      storageFormat: 'sqlite',
    }),
    { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
  )
})

// =============================================================================
// DSH R6 #3, DSH R6 #10 & OpenCode R4 #9:
// - Evidence port rejects tombstoned artifact even when physical shadow survives EBUSY
// - SQLite mode never creates physical parent dirs on writeBytes (abort leaves no EISDIR)
// - Retry physical cleanup on already-tombstoned key (delete & writeBytes child)
// =============================================================================

test('DSH R6 #3, #10 & OpenCode R4 #9: evidence honors tombstones, SQLite never creates physical parent dirs, and tombstoned shadows retry cleanup', async t => {
  const ws = createTempWorkspace('pi-r3-dsh-r4-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  // DSH R6 #10: Aborted SQLite blob tx writing 'scratch/part' leaves NO physical 'scratch' dir!
  assert.throws(() => {
    adapter.blobs.tx(() => {
      adapter.blobs.writeBytes('scratch/part', Buffer.from('rolled-back'))
      assert.equal(fs.existsSync(path.join(ws.directory, 'scratch')), false, 'SQLite mode must not create physical parent dir')
      throw new Error('ABORT_SCRATCH')
    })
  }, /ABORT_SCRATCH/)
  assert.equal(fs.existsSync(path.join(ws.directory, 'scratch')), false)
  assert.equal(adapter.blobs.exists('scratch'), false)
  adapter.blobs.writeBytes('scratch', Buffer.from('now-a-blob'))
  assert.equal(adapter.blobs.readText('scratch'), 'now-a-blob')

  // Nested SQLite artifact without physical parent dir still verifies cleanly via evidence port!
  const nestedBytes = Buffer.from('nested-virtual-evidence')
  const nestedWrite = adapter.blobs.writeBytes('virtual-dir/sub/report.txt', nestedBytes)
  assert.equal(fs.existsSync(path.join(ws.directory, 'virtual-dir')), false)
  const nestedProof = adapter.evidence.verify('ledger', { ref: 'virtual-dir/sub/report.txt', sha256: nestedWrite.sha256 })
  assert.equal(nestedProof.sha256, nestedWrite.sha256)
  assert.equal(
    adapter.evidence.current('ledger', { ref: 'virtual-dir/sub/report.txt', sha256: nestedWrite.sha256 }).status,
    'UNCHANGED',
  )

  // DSH R6 #3: Evidence port MUST reject tombstoned artifact even when EBUSY left physical shadow on disk!
  const deletedPath = path.join(ws.directory, 'tombstoned-evidence.txt')
  const evidenceBytes = Buffer.from('secret-evidence-bytes')
  const evidenceSha = sha256(evidenceBytes)
  fs.writeFileSync(deletedPath, evidenceBytes, { mode: 0o600 })
  assert.equal(adapter.evidence.current('ledger', { ref: 'tombstoned-evidence.txt', sha256: evidenceSha }).status, 'UNCHANGED')

  const origUnlinkSync = fs.unlinkSync
  t.mock.method(fs, 'unlinkSync', target => {
    if (String(target) === deletedPath) {
      throw Object.assign(new Error('EBUSY: locked shadow'), { code: 'EBUSY' })
    }
    return origUnlinkSync(target)
  })
  assert.throws(() => adapter.blobs.delete('tombstoned-evidence.txt'), { code: 'EBUSY' })
  t.mock.restoreAll()

  assert.equal(fs.existsSync(deletedPath), true, 'physical shadow survived EBUSY')
  assert.equal(adapter.blobs.exists('tombstoned-evidence.txt'), false)
  assert.equal(
    adapter.evidence.current('ledger', { ref: 'tombstoned-evidence.txt', sha256: evidenceSha }).status,
    'MISSING',
    'evidence.current() must report MISSING for tombstoned artifact',
  )
  assert.throws(
    () => adapter.evidence.verify('ledger', { ref: 'tombstoned-evidence.txt', sha256: evidenceSha }),
    { code: 'ENOENT' },
  )
  assert.throws(
    () => readArtifactIdentity(ws.directory, { ref: 'tombstoned-evidence.txt', sha256: evidenceSha }),
    { code: 'ENOENT' },
  )
  assert.throws(
    () => artifactProof(ws.directory, { ref: 'tombstoned-evidence.txt', sha256: evidenceSha }),
    { code: 'ENOENT' },
  )
  assert.equal(
    artifactCurrentIdentity(ws.directory, { ref: 'tombstoned-evidence.txt', sha256: evidenceSha }).status,
    'MISSING',
  )

  // OpenCode R4 #9a: Calling delete() again on already-tombstoned key once EBUSY clears unlinks surviving shadow!
  adapter.blobs.delete('tombstoned-evidence.txt')
  assert.equal(fs.existsSync(deletedPath), false, 'retrying delete() on tombstoned key must unlink surviving physical file')

  // OpenCode R4 #9b: writeBytes('ancestor/child', ...) encountering tombstoned physical regular file 'ancestor'
  //                  retries physical unlink once EBUSY clears and succeeds!
  const ancestorPath = path.join(ws.directory, 'tomb-ancestor')
  fs.writeFileSync(ancestorPath, 'old-regular-file', { mode: 0o600 })
  t.mock.method(fs, 'unlinkSync', target => {
    if (String(target) === ancestorPath) {
      throw Object.assign(new Error('EBUSY: ancestor locked'), { code: 'EBUSY' })
    }
    return origUnlinkSync(target)
  })
  assert.throws(() => adapter.blobs.delete('tomb-ancestor'), { code: 'EBUSY' })
  assert.equal(fs.existsSync(ancestorPath), true)

  // While still EBUSY, writing 'tomb-ancestor/child' fails with ENOTDIR
  assert.throws(
    () => adapter.blobs.writeBytes('tomb-ancestor/child', Buffer.from('nope')),
    { code: 'ENOTDIR' },
  )
  t.mock.restoreAll()

  // Once EBUSY clears, writing 'tomb-ancestor/child' unlinks dead tombstoned ancestor and succeeds!
  adapter.blobs.writeBytes('tomb-ancestor/child', Buffer.from('child-after-retry'))
  assert.equal(fs.existsSync(ancestorPath), false, 'tombstoned physical ancestor must be unlinked on child write retry')
  assert.equal(adapter.blobs.readText('tomb-ancestor/child'), 'child-after-retry')
})
