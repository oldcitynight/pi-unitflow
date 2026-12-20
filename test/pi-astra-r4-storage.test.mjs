// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 4 Storage, Backup, Ledger,
 * Artifacts & Journal Fixes (Pi R4 #1–#8, #10–#16, #22 + OpenCode R5 #1, #2,
 * #5, #7, #9, #11, #12, #13, #15 + DSH R7 #2, #8, #9, #10, #11, #20).
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { Worker } from 'node:worker_threads'
import { digest } from 'unitflow-core/graph'
import { MemoryFlowJournalStore } from 'unitflow-core/engine/workflow/memory-journal-store.mjs'

import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createPiBlobStore } from '../adapter/blob-store.mjs'
import { WorkflowDatabase, sha256 } from '../adapter/workflow-database.mjs'
import {
  legacyStorageBindings,
  legacyWitnessBindings,
  openWorkflowStorage,
  storageBinding,
  witnessBinding,
} from '../adapter/workflow-io.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import { backupWorkflow, restoreWorkflow } from '../adapter/workflow-backup.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { readArtifactIdentity } from '../adapter/artifacts.mjs'
import { publishExclusiveFile } from '../platform/fs.mjs'
import { FileGraphStore, isReservedLedgerFile } from '../platform/store.mjs'

function createTempWorkspace(prefix = 'pi-r4-storage-') {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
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

function graphValidators() {
  return {
    validate(doc) {
      if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || doc.revision < 1) {
        throw Object.assign(new Error('INVALID_DOC'), { code: 'INVALID_DOC' })
      }
    },
    validateUpdate(prev, next) {
      if (next.revision !== (prev?.revision ?? 0) + 1) {
        throw Object.assign(new Error('BAD_REV'), { code: 'BAD_REV' })
      }
    },
  }
}

function makeGraphDoc(revision, payload = 'ok') {
  return { revision, payload }
}

function makePinnedImagePayload(seedChar = 'A') {
  const pngPrefix = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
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

function stripOriginColumn(sqliteFile) {
  const rawDb = new DatabaseSync(sqliteFile)
  try {
    rawDb.exec(`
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
  } finally {
    rawDb.close()
  }
}

// =============================================================================
// 1. Pi R4 #1, #2, #10 & OpenCode R5 #7 & DSH R7 #2, #20 — Files-Mode blobs.tx()
// =============================================================================

test('R4 #1: losing exclusive files-mode tx NEVER unlinks independent wx winner while still rolling back its own published writes', t => {
  const ws = createTempWorkspace('pi-r4-1-')
  t.after(ws.cleanup)
  const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
  const raceFile = path.join(ws.directory, 'race-winner.txt')
  const ownFile = path.join(ws.directory, 'own-tx-file.txt')

  // Case A: independent wx creator wins right before linkSync -> tx receives EEXIST
  //         and rollback MUST leave winner's bytes intact while cleaning ownFile!
  const origLinkSync = fs.linkSync
  let raced = false
  t.mock.method(fs, 'linkSync', (src, dst) => {
    if (!raced && String(dst) === raceFile) {
      raced = true
      const fd = fs.openSync(raceFile, 'wx', 0o600)
      try { fs.writeFileSync(fd, 'INDEPENDENT_WINNER') } finally { fs.closeSync(fd) }
    }
    return origLinkSync(src, dst)
  })

  assert.throws(
    () => blobs.tx(tx => {
      tx.writeBytes('own-tx-file.txt', Buffer.from('rolled-back-own'))
      tx.writeBytes('race-winner.txt', Buffer.from('loser-tx-bytes'), { exclusive: true })
    }),
    { code: 'EEXIST' },
  )
  t.mock.restoreAll()

  assert.equal(raced, true, 'independent wx winner must have raced before linkSync')
  assert.equal(fs.existsSync(ownFile), false, 'tx own newly created file must be unlinked on rollback')
  assert.equal(fs.existsSync(raceFile), true, 'independent wx winner MUST survive losing tx rollback')
  assert.equal(fs.readFileSync(raceFile, 'utf8'), 'INDEPENDENT_WINNER')

  // Case B: exclusive write DOES succeed on linkSync, then post-link syncDir throws EIO ->
  //         onPublished already fired, so rollback MUST unlink our published file!
  //         (POSIX directory fsync path; Windows uses MoveFileExW MOVEFILE_WRITE_THROUGH).
  if (process.platform !== 'win32') {
    const publishedThenEio = path.join(ws.directory, 'published-then-eio.txt')
    const origFsyncSync = fs.fsyncSync
    let linkedTarget = false
    let injectedSyncEio = false
    t.mock.method(fs, 'linkSync', (src, dst) => {
      const res = origLinkSync(src, dst)
      if (String(dst) === publishedThenEio) linkedTarget = true
      return res
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (linkedTarget && !injectedSyncEio) {
        injectedSyncEio = true
        throw Object.assign(new Error('EIO: post-link dir sync failure'), { code: 'EIO' })
      }
      return origFsyncSync(fd)
    })

    assert.throws(
      () => blobs.tx(tx => {
        tx.writeBytes('published-then-eio.txt', Buffer.from('must-be-rolled-back'), { exclusive: true })
      }),
      { code: 'EIO' },
    )
    t.mock.restoreAll()

    assert.equal(injectedSyncEio, true)
    assert.equal(fs.existsSync(publishedThenEio), false, 'published exclusive file must be unlinked when post-link sync fails')
  }
})

test('R4 #2 & DSH R7 #20: files-mode reads acquire .blobs-tx.lock (zero dirty reads) and support idle read-only EACCES stores', async t => {
  const ws = createTempWorkspace('pi-r4-2-')
  t.after(ws.cleanup)
  const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
  blobs.writeBytes('doc.txt', Buffer.from('before'))

  // Part A: Single-thread interleaved check — while blobs.readText runs, it holds
  //         .blobs-tx.lock AND activeFilesTxOwners so a second store cannot inject a write!
  const otherStore = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
  const origReadFileSync = fs.readFileSync
  let intercepted = false
  let writerBlockedCode = null
  t.mock.method(fs, 'readFileSync', (...args) => {
    if (!intercepted && typeof args[0] === 'number') {
      intercepted = true
      try {
        otherStore.tx(tx => {
          tx.writeBytes('doc.txt', Buffer.from('tentative'))
          throw new Error('ABORT')
        })
      } catch (err) {
        writerBlockedCode = err?.code ?? err?.message
      }
    }
    return origReadFileSync(...args)
  })
  const observed = blobs.readText('doc.txt')
  t.mock.restoreAll()
  assert.equal(intercepted, true)
  assert.equal(writerBlockedCode, 'EBUSY', 'concurrent writer must be fenced while files-mode reader holds lease')
  assert.equal(observed, 'before', 'reader must never observe uncommitted tentative bytes')

  // Part B: Cross-worker race — worker runs a tx writing tentative bytes, sleeping,
  //         then aborting; main-thread reader waits on .blobs-tx.lock and observes ONLY 'before'!
  const readyBuf = new Int32Array(new SharedArrayBuffer(4))
  const workerCode = `
    const { workerData, parentPort } = require('node:worker_threads')
    const { pathToFileURL } = require('node:url')
    ;(async () => {
      const { createPiBlobStore } = await import(workerData.blobStoreUrl)
      const store = createPiBlobStore({ directory: workerData.directory })
      const ready = new Int32Array(workerData.readySab)
      try {
        store.tx(tx => {
          tx.writeBytes('doc.txt', Buffer.from('tentative-from-worker'))
          Atomics.store(ready, 0, 1)
          Atomics.notify(ready, 0, 1)
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 120)
          throw new Error('WORKER_ABORT')
        })
      } catch (e) {
        parentPort.postMessage({ aborted: e.message === 'WORKER_ABORT' })
      }
    })()
  `
  const worker = new Worker(workerCode, {
    eval: true,
    workerData: {
      blobStoreUrl: new URL('../adapter/blob-store.mjs', import.meta.url).href,
      directory: ws.directory,
      readySab: readyBuf.buffer,
    },
  })
  const donePromise = new Promise((resolve, reject) => {
    worker.once('message', resolve)
    worker.once('error', reject)
  })
  // Wait until worker has written tentative bytes INSIDE its active tx
  Atomics.wait(readyBuf, 0, 0, 5000)
  assert.equal(Atomics.load(readyBuf, 0), 1)
  // Now read concurrently — MUST wait for rollback and return 'before', NEVER 'tentative-from-worker'!
  assert.equal(blobs.readText('doc.txt'), 'before')
  assert.equal(blobs.exists('doc.txt'), true)
  assert.equal(blobs.stat('doc.txt')?.size, 6)
  assert.deepEqual(blobs.list(), ['doc.txt'])
  const msg = await donePromise
  assert.equal(msg.aborted, true)
  await worker.terminate()

  // Part C (DSH R7 #20): Read-only (0o500) idle files-mode store still permits reads,
  //         while rejecting reads with EBUSY if .blobs-tx.lock.owner is present!
  const roDir = path.join(ws.storageRoot, 'ro-store')
  fs.mkdirSync(roDir, { recursive: true, mode: 0o700 })
  fs.writeFileSync(path.join(roDir, 'item.txt'), 'readonly-ok', { mode: 0o600 })
  fs.chmodSync(roDir, 0o500)
  t.after(() => { try { fs.chmodSync(roDir, 0o700) } catch {} })

  const roBlobs = createPiBlobStore({ directory: roDir, storageRoot: ws.storageRoot })
  if (process.platform !== 'win32' && process.getuid?.() !== 0) {
    assert.equal(roBlobs.readText('item.txt'), 'readonly-ok')
    assert.equal(roBlobs.exists('item.txt'), true)
    assert.deepEqual(roBlobs.list(), ['item.txt'])
    // Simulate active writer sentinel on read-only dir -> must reject EBUSY!
    fs.chmodSync(roDir, 0o700)
    fs.writeFileSync(path.join(roDir, '.blobs-tx.lock.owner'), '{"active":true}', { mode: 0o600 })
    fs.chmodSync(roDir, 0o500)
    assert.throws(() => roBlobs.readText('item.txt'), { code: 'EBUSY' })
    fs.chmodSync(roDir, 0o700)
    fs.unlinkSync(path.join(roDir, '.blobs-tx.lock.owner'))
  }
})

test('R4 #10, OpenCode R5 #7 & DSH R7 #2: files-mode rollback preserves exact POSIX modes under umask 0077, aggregates rollback errors, and deduplicates case aliases', t => {
  const ws = createTempWorkspace('pi-r4-10-')
  t.after(ws.cleanup)
  const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

  // Part A (R4 #10): Exact POSIX mode restoration under restrictive umask 0o077
  const file644 = path.join(ws.directory, 'config.txt')
  const file755 = path.join(ws.directory, 'script.sh')
  fs.writeFileSync(file644, 'orig-644')
  fs.chmodSync(file644, 0o644)
  fs.writeFileSync(file755, '#!/bin/sh\n')
  fs.chmodSync(file755, 0o755)

  const prevUmask = process.umask(0o077)
  try {
    assert.throws(
      () => blobs.tx(tx => {
        tx.writeBytes('config.txt', Buffer.from('mutated-644'))
        tx.delete('script.sh')
        throw new Error('ROLLBACK_MODES')
      }),
      /ROLLBACK_MODES/,
    )
    if (process.platform !== 'win32') assert.equal(process.umask(), 0o077, 'process.umask must be restored after rollback')
  } finally {
    process.umask(prevUmask)
  }
  assert.equal(fs.readFileSync(file644, 'utf8'), 'orig-644')
  if (process.platform !== 'win32') assert.equal(fs.statSync(file644).mode & 0o777, 0o644, '0644 mode must survive rollback under umask 0077')
  assert.equal(fs.readFileSync(file755, 'utf8'), '#!/bin/sh\n')
  if (process.platform !== 'win32') assert.equal(fs.statSync(file755).mode & 0o777, 0o755, '0755 mode must survive rollback under umask 0077')

  // Part B (OpenCode R5 #7): EIO during rollback throws AggregateError([origError, rollbackError])
  const stuckFile = path.join(ws.directory, 'stuck-uncommitted.txt')
  const otherNew = path.join(ws.directory, 'other-uncommitted.txt')
  const origUnlinkSync = fs.unlinkSync
  let failStuckUnlink = false
  t.mock.method(fs, 'unlinkSync', target => {
    if (failStuckUnlink && String(target) === stuckFile) {
      throw Object.assign(new Error('EIO: rollback unlink failed'), { code: 'EIO' })
    }
    return origUnlinkSync(target)
  })

  let caught = null
  try {
    blobs.tx(tx => {
      tx.writeBytes('stuck-uncommitted.txt', Buffer.from('uncommitted'))
      tx.writeBytes('other-uncommitted.txt', Buffer.from('also-uncommitted'))
      failStuckUnlink = true
      throw Object.assign(new Error('TX_CALLBACK_FAILED'), { code: 'TX_CALLBACK_FAILED' })
    })
  } catch (err) {
    caught = err
  } finally {
    t.mock.restoreAll()
  }
  assert.ok(caught instanceof AggregateError, `expected AggregateError, got ${caught?.name}: ${caught?.message}`)
  assert.equal(caught.errors.length, 2)
  assert.equal(caught.errors[0].code, 'TX_CALLBACK_FAILED')
  assert.equal(caught.errors[1].code, 'EIO')
  assert.equal(fs.existsSync(otherNew), false, 'remaining rollback entries must still be cleaned up')
  // Clean up stuckFile for next sub-test
  fs.unlinkSync(stuckFile)

  // Part C (DSH R7 #2): Case-alias rollback on case-insensitive volume
  // Simulate a case-insensitive filesystem where 'Receipt' and 'receipt' map to the same entry & (dev, ino)
  const ciDir = path.join(ws.storageRoot, 'ci-volume')
  fs.mkdirSync(ciDir, { recursive: true, mode: 0o700 })
  const ciBlobs = createPiBlobStore({ directory: ciDir, storageRoot: ws.storageRoot })
  const upperPath = path.join(ciDir, 'Receipt')
  const lowerPath = path.join(ciDir, 'receipt')
  const mapAlias = p => (String(p) === lowerPath ? upperPath : p)
  const origLstat = fs.lstatSync
  const origOpen = fs.openSync
  const origRename = fs.renameSync
  const origRealpath = fs.realpathSync
  t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapAlias(p), opts))
  t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapAlias(p), flags, mode))
  t.mock.method(fs, 'renameSync', (from, to) => origRename(mapAlias(from), mapAlias(to)))
  t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(mapAlias(p), opts))
  t.mock.method(fs, 'unlinkSync', p => origUnlinkSync(mapAlias(p)))

  assert.throws(
    () => ciBlobs.tx(tx => {
      tx.writeBytes('Receipt', Buffer.from('first-uncommitted'))
      tx.writeBytes('receipt', Buffer.from('second-uncommitted'))
      throw new Error('ABORT_CASE_ALIAS')
    }),
    /ABORT_CASE_ALIAS/,
  )
  t.mock.restoreAll()
  assert.equal(fs.existsSync(upperPath), false, 'case-aliased write must NOT survive rollback via bogus second pre-image')
  assert.equal(fs.existsSync(lowerPath), false)
})

// =============================================================================
// 2. Pi R4 #3, #4, #5, #12, #13 — Cross-Process Bulletproof Named Ledgers
// =============================================================================

test('R4 #3, #4, #5, #12, #13: named files-mode ledgers serialize with .blobs-tx.lock, fail closed on manifest errors, detect pre-upgrade witnesses, reject reserved names, and block evidence reads', async t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A (R4 #3): Concurrent first.json commit between pre-lock blob validation and
  //         acquiring .blobs-tx.lock MUST be caught by post-lock re-check!
  {
    const ws = createTempWorkspace('pi-r4-3-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
    let racedCommit = false
    const origOpenSync = fs.openSync
    const blobsLockPath = path.join(ws.directory, '.blobs-tx.lock')
    let committedLedger = null
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      if (!racedCommit && String(target) === blobsLockPath) {
        racedCommit = true
        t.mock.restoreAll()
        // First commit of first.json reaches READY right after blob pre-validation
        // and right before blob acquires .blobs-tx.lock!
        committedLedger = adapter.openLedger({ validate, validateUpdate, fileName: 'first.json' })
        committedLedger.compareAndSwap(0, () => makeGraphDoc(1, 'committed-first'))
        assert.equal(committedLedger.inspect().presence.state, 'READY')
      }
      return origOpenSync(target, flags, mode)
    })

    assert.throws(
      () => blobs.writeBytes('first.json', Buffer.from('public-overwrite-attempt')),
      { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
    )
    t.mock.restoreAll()
    assert.equal(racedCommit, true)
    assert.equal(committedLedger.inspect().presence.state, 'READY')
    assert.equal(committedLedger.read().payload, 'committed-first')
    // Also verify .workflow-ledgers.json persisted first.json
    const manifest = JSON.parse(fs.readFileSync(path.join(ws.directory, '.workflow-ledgers.json'), 'utf8'))
    assert.ok(manifest.includes('first.json'))
  }

  // Part B (R4 #4): EIO / SyntaxError / ELOOP reading .workflow-ledgers.json MUST fail closed!
  {
    const ws = createTempWorkspace('pi-r4-4-')
    t.after(ws.cleanup)
    // Seed ledger file + .workflow-ledgers.json directly on disk (fresh lookup, not in memory Set)
    const ledgerFile = path.join(ws.directory, 'first.json')
    const manifestPath = path.join(ws.directory, '.workflow-ledgers.json')
    fs.writeFileSync(ledgerFile, JSON.stringify(makeGraphDoc(1, 'sacred')) + '\n', { mode: 0o600 })
    fs.writeFileSync(manifestPath, JSON.stringify(['first.json']) + '\n', { mode: 0o600 })

    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

    // B1: Injected EIO on reading .workflow-ledgers.json -> lookup MUST throw EIO (NOT overwrite!)
    const origOpenSync = fs.openSync
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      if (String(target) === manifestPath) {
        throw Object.assign(new Error('EIO: manifest read failed'), { code: 'EIO' })
      }
      return origOpenSync(target, flags, mode)
    })
    assert.throws(() => blobs.writeBytes('first.json', Buffer.from('corrupt')), { code: 'EIO' })
    assert.throws(() => isReservedLedgerFile(ws.directory, 'first.json', ws.storageRoot), { code: 'EIO' })

    // B2: Persistence path MUST ALSO fail closed on EIO instead of wiping manifest to ['second.json']!
    const secondStore = new FileGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'second.json',
      validator: validate,
      updateValidator: validateUpdate,
    })
    assert.throws(() => secondStore.compareAndSwap(0, () => makeGraphDoc(1, 'second')), { code: 'EIO' })
    t.mock.restoreAll()

    assert.equal(JSON.parse(fs.readFileSync(ledgerFile, 'utf8')).payload, 'sacred')
    assert.deepEqual(JSON.parse(fs.readFileSync(manifestPath, 'utf8')), ['first.json'])

    // B3: Corrupt JSON (SyntaxError) -> MUST fail closed!
    const wsCorrupt = createTempWorkspace('pi-r4-4-corrupt-')
    t.after(wsCorrupt.cleanup)
    fs.writeFileSync(path.join(wsCorrupt.directory, '.workflow-ledgers.json'), '{not-json', { mode: 0o600 })
    assert.throws(() => isReservedLedgerFile(wsCorrupt.directory, 'first.json', wsCorrupt.storageRoot), SyntaxError)

    // B4: Symlink at .workflow-ledgers.json -> MUST fail closed (ELOOP)!
    const wsSym = createTempWorkspace('pi-r4-4-sym-')
    t.after(wsSym.cleanup)
    const decoy = path.join(wsSym.root, 'decoy.json')
    fs.writeFileSync(decoy, '[]')
    fs.symlinkSync(decoy, path.join(wsSym.directory, '.workflow-ledgers.json'))
    assert.throws(() => isReservedLedgerFile(wsSym.directory, 'first.json', wsSym.storageRoot), { code: 'ELOOP' })
  }

  // Part C (R4 #5): Pre-upgrade named ledger (second.json + witness, NO .workflow-ledgers.json)
  //         MUST be hidden from blobs.list and blocked from read/write/delete AND evidence!
  {
    const ws = createTempWorkspace('pi-r4-5-')
    const doc = makeGraphDoc(1, 'pre-upgrade-second')
    const secondPath = path.join(ws.directory, 'second.json')
    fs.writeFileSync(secondPath, JSON.stringify(doc) + '\n', { mode: 0o600 })
    const b = witnessBinding(ws.storageRoot, ws.directory, 'second.json')
    const witnessDir = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', b)
    fs.mkdirSync(witnessDir, { recursive: true, mode: 0o700 })
    const wBody = {
      revision: 1,
      binding: b,
      phase: 'COMMITTED',
      digestVersion: 2,
      committed: doc,
      candidateChecksum: digest(doc),
    }
    fs.writeFileSync(
      path.join(witnessDir, 'witness.json'),
      JSON.stringify({ ...wBody, checksum: digest(wBody) }) + '\n',
      { mode: 0o600 },
    )
    assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-ledgers.json')), false)

    // Fresh adapter (never called openLedger for second.json!)
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    assert.deepEqual(adapter.blobs.list(), [], 'pre-upgrade named ledger MUST be hidden from blobs.list()')
    assert.throws(() => adapter.blobs.readBytes('second.json'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.writeBytes('second.json', Buffer.from('overwrite')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.delete('second.json'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.evidence.readText('ledger', 'second.json'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(
      () => adapter.evidence.verify('ledger', { ref: 'second.json', sha256: sha256(fs.readFileSync(secondPath)) }),
      { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
    )
    assert.throws(
      () => adapter.evidence.current('ledger', { ref: 'second.json', sha256: sha256(fs.readFileSync(secondPath)) }),
      { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
    )
    const ledger = adapter.openLedger({ validate, validateUpdate, fileName: 'second.json' })
    assert.equal(ledger.inspect().presence.state, 'READY')
    assert.equal(ledger.read().payload, 'pre-upgrade-second')
  }

  // Part D (R4 #12): Reject reserved storage filenames in FileGraphStore & openLedger()
  {
    const ws = createTempWorkspace('pi-r4-12-')
    const reservedNames = [
      'workflow.sqlite',
      'flow-journal.sqlite',
      'workflow.sqlite-wal',
      'flow-journal.sqlite-shm',
      'custom.lock',
      'recovery',
      'media-pins',
      '.blobs-tx.lock',
      '.workflow-ledgers.json',
      '.empty-mask',
      'sub/ledger.json',
      'sub\\ledger.json',
      '..',
      'a..b.json',
    ]
    for (const mode of ['files', 'sqlite']) {
      const modeWs = createTempWorkspace(`pi-r4-12-${mode}-`)
      const adapter = createPiStorageAdapter({ ...modeWs, storageFormat: mode })
      t.after(async () => { try { await adapter.close() } finally { modeWs.cleanup() } })
      for (const badName of reservedNames) {
        assert.throws(
          () => adapter.openLedger({ validate, validateUpdate, fileName: badName }),
          { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
          `openLedger({ fileName: ${JSON.stringify(badName)} }) must reject in ${mode} mode`,
        )
      }
    }
    ws.cleanup()
  }

  // Part E (R4 #13): Evidence port blocks committed named files-mode ledger ('audit.json')
  {
    const ws = createTempWorkspace('pi-r4-13-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const audit = adapter.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
    audit.compareAndSwap(0, () => makeGraphDoc(1, 'confidential-audit'))
    assert.equal(audit.inspect().presence.state, 'READY')

    const rawSha = sha256(fs.readFileSync(path.join(ws.directory, 'audit.json')))
    assert.throws(() => adapter.blobs.readText('audit.json'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.evidence.readText('ledger', 'audit.json'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.evidence.verify('ledger', { ref: 'audit.json', sha256: rawSha }), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.evidence.current('ledger', { ref: 'audit.json', sha256: rawSha }), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.equal(adapter.evidence.same('ledger', 'audit.json', 'audit.json'), false)

    // Public note in same ledger directory still works normally!
    const written = adapter.blobs.writeBytes('public-note.txt', Buffer.from('visible'))
    assert.equal(adapter.evidence.readText('ledger', 'public-note.txt'), 'visible')
    assert.equal(adapter.evidence.verify('ledger', { ref: 'public-note.txt', sha256: written.sha256 }).sha256, written.sha256)
  }
})

// =============================================================================
// 3. Pi R4 #6 & OpenCode R5 #1, #11, #12, #13 & DSH R7 #11 — SQLite Migration & Tx
// =============================================================================

test('R4 #6 & OpenCode R5 #1, #12: pre-origin SQLite preserves public graph/state sharing doc with named ledger, repairs legacy backslashes first, and handles concurrent origin migration', async t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A (R4 #6): Pre-origin SQLite DB where public 'graph/state' shares deduplicated
  //         doc ID with '.workflow-ledger/named/second.json/state' (NO default ledger!)
  {
    const ws = createTempWorkspace('pi-r4-6-')
    let adapter2 = null
    t.after(async () => { try { await adapter2?.close() } finally { ws.cleanup() } })
    const adapter1 = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    const second = adapter1.openLedger({ validate, validateUpdate, fileName: 'second.json' })
    const doc = makeGraphDoc(1, 'shared-bytes-doc')
    second.compareAndSwap(0, () => doc)
    const exactBytes = Buffer.from(JSON.stringify(doc) + '\n')
    adapter1.blobs.writeBytes('graph/state', exactBytes)
    await adapter1.close()

    const sqliteFile = path.join(ws.directory, 'workflow.sqlite')
    const binding = storageBinding(ws.storageRoot, ws.directory)
    // Strip `origin` column to create exact pre-origin schema with shared doc ID!
    stripOriginColumn(sqliteFile)

    // Verify read-only open classifies public 'graph/state' as 'public' (NOT legacy_ledger!)
    const roDb = new WorkflowDatabase(ws.directory, binding, { readOnly: true })
    try {
      const roBlobs = createPiBlobStore({ directory: ws.directory }, roDb)
      assert.equal(roBlobs.exists('graph/state'), true)
      assert.equal(roBlobs.readText('graph/state'), exactBytes.toString('utf8'))
    } finally {
      roDb.close()
    }

    // Verify writable migration keeps public 'graph/state' intact and leaves default ledger NEVER_CREATED!
    adapter2 = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    assert.equal(adapter2.blobs.exists('graph/state'), true, 'public graph/state must NOT be stolen by migration')
    assert.equal(adapter2.blobs.readText('graph/state'), exactBytes.toString('utf8'))
    const defaultLedger = adapter2.openLedger({ validate, validateUpdate })
    assert.equal(defaultLedger.inspect().presence.state, 'NEVER_CREATED')
    const reopenedSecond = adapter2.openLedger({ validate, validateUpdate, fileName: 'second.json' })
    assert.equal(reopenedSecond.inspect().presence.state, 'READY')
    assert.equal(reopenedSecond.read().payload, 'shared-bytes-doc')
  }

  // Part B (OpenCode R5 #1): Pre-origin SQLite DB with legacy backslash keys `graph\state` & `graph\witness`
  {
    const ws = createTempWorkspace('pi-r4-oc1-')
    let adapter = null
    t.after(async () => { try { await adapter?.close() } finally { ws.cleanup() } })
    const initAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    await initAdapter.close()

    const binding = storageBinding(ws.storageRoot, ws.directory)
    const sqliteFile = path.join(ws.directory, 'workflow.sqlite')
    const doc1 = makeGraphDoc(1, 'backslash-legacy-ledger')
    const wBinding = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const wBody = {
      revision: 1,
      binding: wBinding,
      phase: 'COMMITTED',
      digestVersion: 2,
      committed: doc1,
      candidateChecksum: digest(doc1),
    }
    const wDoc = { ...wBody, checksum: digest(wBody) }

    const seedDb = new WorkflowDatabase(ws.directory, binding)
    seedDb.put('graph/state', Buffer.from(JSON.stringify(doc1) + '\n'), { kind: 'graph', revision: 1 })
    seedDb.put('graph/witness', Buffer.from(JSON.stringify(wDoc) + '\n'), { kind: 'witness' })
    seedDb.close()

    // Convert paths to legacy backslashes AND strip `origin` column
    const rawDb = new DatabaseSync(sqliteFile)
    try {
      rawDb.exec(`
        PRAGMA foreign_keys=OFF;
        UPDATE files SET name='graph\\state', parent='graph' WHERE name='graph/state';
        UPDATE files SET name='graph\\witness', parent='graph' WHERE name='graph/witness';
        PRAGMA foreign_keys=ON;
      `)
    } finally {
      rawDb.close()
    }
    stripOriginColumn(sqliteFile)

    // Read-only open must hide the backslash legacy ledger from public blobs
    const roDb = new WorkflowDatabase(ws.directory, binding, { readOnly: true })
    try {
      const roBlobs = createPiBlobStore({ directory: ws.directory }, roDb)
      assert.equal(roBlobs.exists('graph/state'), false)
      assert.deepEqual(roBlobs.list(), [])
    } finally {
      roDb.close()
    }

    // Writable open must repair backslashes FIRST, then migrate to .workflow-ledger/* -> READY!
    adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    const ledger = adapter.openLedger({ validate, validateUpdate })
    assert.equal(ledger.inspect().presence.state, 'READY')
    assert.equal(ledger.read().payload, 'backslash-legacy-ledger')
    assert.deepEqual(adapter.blobs.list(), [])
  }

  // Part C (OpenCode R5 #12): Two concurrent first openers racing `ALTER TABLE files ADD COLUMN origin`
  {
    const ws = createTempWorkspace('pi-r4-oc12-')
    t.after(ws.cleanup)
    const initAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    await initAdapter.close()
    const binding = storageBinding(ws.storageRoot, ws.directory)
    const sqliteFile = path.join(ws.directory, 'workflow.sqlite')
    stripOriginColumn(sqliteFile)

    // Simulate Opener B having detected hasOriginColumn = false, then Opener A completing
    // migration BEFORE Opener B acquires BEGIN IMMEDIATE in ensureOriginColumnAndMigrate().
    const dbA = new WorkflowDatabase(ws.directory, binding)
    try {
      assert.equal(dbA.hasOriginColumn, true)
      // Force dbA's flag back to false and invoke ensureOriginColumnAndMigrate() — must be idempotent!
      dbA.hasOriginColumn = false
      assert.doesNotThrow(() => dbA.ensureOriginColumnAndMigrate())
      assert.equal(dbA.hasOriginColumn, true)
    } finally {
      dbA.close()
    }
  }
})

test('OpenCode R5 #11, #13 & DSH R7 #11: SQLite physical-to-virtual dir conversion in one tx, zero leaked DB handle on startup failure, and blocked tx.db.close()', async t => {
  // Part A (OpenCode R5 #11): blobs.tx(() => { blobs.delete('prior'); blobs.writeBytes('prior/child', ...) })
  {
    const ws = createTempWorkspace('pi-r4-oc11-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const priorPath = path.join(ws.directory, 'prior')
    fs.writeFileSync(priorPath, 'legacy-physical-file', { mode: 0o600 })

    // 1) Rollback preserves physical 'prior' intact and rolls back virtual 'prior/child'
    assert.throws(
      () => adapter.blobs.tx(() => {
        adapter.blobs.delete('prior')
        adapter.blobs.writeBytes('prior/child', Buffer.from('temp-child'), { exclusive: true })
        adapter.blobs.writeBytes('prior/nested/leaf', Buffer.from('temp-leaf'))
        assert.equal(adapter.blobs.readText('prior/child'), 'temp-child')
        assert.equal(adapter.blobs.readText('prior/nested/leaf'), 'temp-leaf')
        throw new Error('ROLLBACK_PRIOR')
      }),
      /ROLLBACK_PRIOR/,
    )
    assert.equal(fs.readFileSync(priorPath, 'utf8'), 'legacy-physical-file')
    assert.equal(adapter.blobs.exists('prior/child'), false)
    assert.equal(adapter.blobs.readText('prior'), 'legacy-physical-file')

    // 2) Commit succeeds without ENOTDIR and unlinks physical 'prior' on commit!
    adapter.blobs.tx(() => {
      adapter.blobs.delete('prior')
      adapter.blobs.writeBytes('prior/child', Buffer.from('committed-child'), { exclusive: true })
      adapter.blobs.writeBytes('prior/nested/leaf', Buffer.from('committed-leaf'))
    })
    assert.equal(fs.existsSync(priorPath), false, 'physical prior must be unlinked on commit')
    assert.equal(adapter.blobs.readText('prior/child'), 'committed-child')
    assert.equal(adapter.blobs.readText('prior/nested/leaf'), 'committed-leaf')
    assert.equal(adapter.blobs.stat('prior')?.isDirectory, true)
  }

  // Part B (OpenCode R5 #13): Error in sampleInitialBackupWatermark() MUST close DatabaseSync!
  {
    const ws = createTempWorkspace('pi-r4-oc13-')
    t.after(ws.cleanup)
    const init = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
    init.close()

    let observedClose = 0
    const origClose = DatabaseSync.prototype.close
    const origChangeWatermark = WorkflowDatabase.prototype.changeWatermark
    t.mock.method(DatabaseSync.prototype, 'close', function (...args) {
      observedClose++
      return origClose.apply(this, args)
    })
    t.mock.method(WorkflowDatabase.prototype, 'changeWatermark', () => {
      throw Object.assign(new Error('EIO: initial watermark failure'), { code: 'EIO' })
    })

    assert.throws(
      () => openWorkflowStorage({ ...ws, storageFormat: 'sqlite' }),
      { code: 'EIO' },
    )
    t.mock.restoreAll()
    assert.equal(observedClose, 1, 'DatabaseSync.close() must be called when startup fails after selectDatabase()')

    // Store must still open cleanly afterward (no leaked instance registry entry!)
    const reopened = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
    assert.ok(reopened)
    reopened.close()
  }

  // Part C (DSH R7 #11): tx.db.close() / tx.db.open() / tx.close() blocked inside & after async tx!
  {
    const ws = createTempWorkspace('pi-r4-r711-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const db = adapter._storage.db
    let leakedTxDb = null
    let leakedCloseFn = null

    // 1) Inside an active tx, calling tx.db.close(), tx.db.open(), or tx.close() is forbidden
    db.transaction(tx => {
      leakedTxDb = tx.db
      leakedCloseFn = tx.db.close
      assert.throws(() => tx.db.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => tx.db.open(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
      assert.throws(() => tx.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    })
    // 2) After commit, leaked tx.db.close() throws TRANSACTION_CLOSED and DB stays open!
    assert.throws(() => leakedTxDb.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })
    assert.throws(() => leakedCloseFn(), { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })
    assert.equal(db.db.isOpen, true)

    // 3) Rejected async tx attempting tx.db.close() in delayed microtask MUST fail and leave DB open!
    let asyncTxDb = null
    assert.throws(
      () => db.transaction(tx => {
        asyncTxDb = tx.db
        return Promise.resolve()
      }),
      { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
    )
    assert.throws(() => asyncTxDb.close(), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
    assert.equal(db.db.isOpen, true)

    // 4) Journal tx.close() is also blocked!
    const journal = adapter.openJournal()
    journal.tx(tx => {
      assert.throws(() => tx.close(), { code: 'FLOW_ASYNC_TRANSACTION' })
    })
    assert.equal(db.db.isOpen, true)
  }
})

// =============================================================================
// 4. Pi R4 #14 & OpenCode R5 #2, #5 — Legacy Windows Upgrade & Downgrade Prevention
// =============================================================================

test('R4 #14 & OpenCode R5 #2, #5: raw-case Windows storage markers open & upgrade, case-changed first reopen finds legacy witness, and migrated legacy witness NEVER authorizes downgrade', t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A (OpenCode R5 #5): Raw-case Windows storageBinding accepted & upgraded in .workflow-storage-v1 and workflow.sqlite
  {
    const winRaw = sha256(JSON.stringify(['C:\\Data', 'C:\\Data\\Work']))
    const winNorm = storageBinding('C:\\Data', 'C:\\Data\\Work', 'win32')
    assert.ok(winRaw.startsWith('854fe4590731'))
    assert.ok(winNorm.startsWith('ac093bf92e0f'))
    assert.ok(legacyStorageBindings('C:\\Data', 'C:\\Data\\Work', 'win32').includes(winRaw))

    // End-to-end real disk + SQLite test using uppercase temp directory with platform: 'win32'
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'PiWinCase-'))
    t.after(() => { try { fs.rmSync(root, { recursive: true, force: true }) } catch {} })
    const storageRoot = path.join(root, 'Data')
    const directory = path.join(storageRoot, 'Work')
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 })

    const rawBinding = sha256(JSON.stringify([storageRoot, directory]))
    const normBinding = storageBinding(storageRoot, directory, 'win32')
    assert.notEqual(rawBinding, normBinding)
    assert.ok(legacyStorageBindings(storageRoot, directory, 'win32').includes(rawBinding))

    // Seed pre-upgrade DB & .workflow-storage-v1 marker with RAW-case binding!
    const seed = new WorkflowDatabase(directory, rawBinding, { create: true })
    seed.put('note.txt', Buffer.from('win-legacy-data'), { publicBlob: true })
    seed.close()
    fs.writeFileSync(path.join(directory, '.workflow-storage-v1'), rawBinding + '\n', { mode: 0o600 })

    // Reopen with platform: 'win32' -> MUST accept rawBinding, open cleanly, and upgrade both!
    const handle = openWorkflowStorage({
      projectRoot: storageRoot,
      storageRoot,
      directory,
      storageFormat: 'sqlite',
      platform: 'win32',
    })
    try {
      assert.equal(handle.binding, normBinding)
      assert.equal(handle.db.read('note.txt').toString('utf8'), 'win-legacy-data')
      assert.equal(handle.db.q('SELECT binding FROM instance WHERE id=1').get().binding, normBinding)
      assert.equal(fs.readFileSync(path.join(directory, '.workflow-storage-v1'), 'utf8'), normBinding + '\n')
    } finally {
      handle.close()
    }
  }

  // Part B (R4 #14): Case-changed FIRST Windows reopen ('c:\data\work' vs sealed 'C:\Data\Work')
  {
    const sealedRoot = 'C:\\Data'
    const sealedDir = 'C:\\Data\\Work'
    const sealedFile = 'C:\\Data\\Work\\dynamic-context.json'
    const legacyBind = digest({ projectRoot: sealedRoot, directory: sealedDir, file: sealedFile })

    // Both via realpath AND via readdir component walking!
    const mockRealpath = p => {
      const lower = String(p).toLowerCase()
      if (lower === 'c:\\data') return 'C:\\Data'
      if (lower === 'c:\\data\\work') return 'C:\\Data\\Work'
      if (lower === 'c:\\data\\work\\dynamic-context.json') return 'C:\\Data\\Work\\dynamic-context.json'
      throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
    }
    const mockReaddir = dir => {
      const lower = String(dir).toLowerCase()
      if (lower === 'c:\\') return ['Data']
      if (lower === 'c:\\data') return ['Work']
      if (lower === 'c:\\data\\work') return ['dynamic-context.json']
      throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
    }

    assert.ok(
      legacyWitnessBindings('c:\\data', 'c:\\data\\work', 'c:\\data\\work\\dynamic-context.json', 'win32', { realpath: mockRealpath }).includes(legacyBind),
      'realpath on-disk casing must recover C:\\Data\\Work legacy witness binding',
    )
    assert.ok(
      legacyWitnessBindings('c:\\data', 'c:\\data\\work', 'c:\\data\\work\\dynamic-context.json', 'win32', { realpath: () => { throw new Error('no-realpath') }, readdir: mockReaddir }).includes(legacyBind),
      'readdir component walking must recover C:\\Data\\Work legacy witness binding',
    )

    const backing = new Map()
    const factory = makeInMemoryGraphFactory(backing, 'win32')
    const doc1 = makeGraphDoc(1, 'sealed-title-case')
    const wBody = {
      revision: 1,
      binding: legacyBind,
      phase: 'COMMITTED',
      digestVersion: 2,
      committed: doc1,
      candidateChecksum: digest(doc1),
    }
    backing.set(sealedFile.toLowerCase(), JSON.stringify(doc1))
    backing.set(
      path.win32.join(sealedRoot, '.pi', 'workflow-witnesses-v1', legacyBind, 'witness.json').toLowerCase(),
      JSON.stringify({ ...wBody, checksum: digest(wBody) }),
    )

    // FIRST reopen uses DIFFERENT case spelling 'c:\data\work'!
    const store = new TrackedGraphStore(
      {
        projectRoot: 'c:\\data',
        directory: 'c:\\data\\work',
        fileName: 'dynamic-context.json',
        platform: 'win32',
        realpath: mockRealpath,
        readdir: mockReaddir,
        codec: null,
        validator: validate,
        updateValidator: validateUpdate,
      },
      factory,
    )
    assert.equal(store.inspect().presence.state, 'READY', 'first case-changed Windows reopen MUST return READY (not COMMIT_WITNESS_MISSING)')
    assert.equal(store.read().payload, 'sealed-title-case')
  }

  // Part C (OpenCode R5 #2): Migrated legacy witness MUST NOT authorize downgrade rev 2 -> rev 1!
  {
    // C1: In-memory fixture (exact Codex counterexample — canonical witness deleted while rev 2 graph is intact!)
    const projectRoot = 'C:\\Data'
    const directory = 'C:\\Data\\Work'
    const fullFile = 'C:\\Data\\Work\\dynamic-context.json'
    const legacyBind = digest({ projectRoot, directory, file: fullFile })
    const normalized = witnessBinding(projectRoot, directory, fullFile, 'win32')

    const backing = new Map()
    const factory = makeInMemoryGraphFactory(backing, 'win32')
    const doc1 = makeGraphDoc(1, 'rev-1-legacy')
    const w1Body = {
      revision: 1,
      binding: legacyBind,
      phase: 'COMMITTED',
      digestVersion: 2,
      committed: doc1,
      candidateChecksum: digest(doc1),
    }
    const w1 = { ...w1Body, checksum: digest(w1Body) }
    backing.set(fullFile.toLowerCase(), JSON.stringify(doc1))
    backing.set(
      path.win32.join(projectRoot, '.pi', 'workflow-witnesses-v1', legacyBind, 'witness.json').toLowerCase(),
      JSON.stringify(w1),
    )

    const store = new TrackedGraphStore(
      { projectRoot, directory, fileName: 'dynamic-context.json', platform: 'win32', codec: null, validator: validate, updateValidator: validateUpdate },
      factory,
    )
    assert.equal(store.inspect().presence.state, 'READY')
    store.compareAndSwap(1, () => makeGraphDoc(2, 'rev-2-live'))
    assert.equal(store.read().revision, 2)

    // Delete ONLY the canonical witness while leaving rev-2 live graph + old legacy rev-1 witness!
    const canonicalKey = path.win32.join(projectRoot, '.pi', 'workflow-witnesses-v1', normalized, 'witness.json').toLowerCase()
    assert.ok(backing.delete(canonicalKey))

    const reopened = new TrackedGraphStore(
      { projectRoot, directory, fileName: 'dynamic-context.json', platform: 'win32', codec: null, validator: validate, updateValidator: validateUpdate },
      factory,
    )
    const inspection = reopened.inspect()
    assert.equal(inspection.presence.state, 'COMMIT_WITNESS_MISSING', 'stale legacy rev-1 witness MUST NOT classify intact rev-2 graph as GRAPH_WITNESS_CONFLICT')
    const plan = reopened.recoveryPlan(inspection)
    assert.equal(plan.canRestore, false, 'recoveryPlan MUST NOT offer stale legacy rev-1 downgrade')
    assert.throws(() => reopened.restore(w1.checksum), { code: 'GRAPH_RECOVERY_WITNESS_CHANGED' })
    assert.equal(JSON.parse(backing.get(fullFile.toLowerCase())).revision, 2, 'live rev-2 graph must stay untouched')

    // C2: Real filesystem retirement — committing rev 2 removes the old legacy witness dir on disk!
    const ws = createTempWorkspace('pi-r4-oc2-disk-')
    t.after(ws.cleanup)
    const fullDiskFile = path.join(ws.directory, 'dynamic-context.json')
    const diskLegacyBind = digest({ projectRoot: ws.storageRoot, directory: ws.directory, file: fullDiskFile })
    const diskNormBind = witnessBinding(ws.storageRoot, ws.directory, fullDiskFile)
    assert.notEqual(diskLegacyBind, diskNormBind)

    fs.writeFileSync(fullDiskFile, JSON.stringify(doc1) + '\n', { mode: 0o600 })
    const legacyDiskDir = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', diskLegacyBind)
    fs.mkdirSync(legacyDiskDir, { recursive: true, mode: 0o700 })
    const diskW1Body = {
      revision: 1,
      binding: diskLegacyBind,
      phase: 'COMMITTED',
      digestVersion: 2,
      committed: doc1,
      candidateChecksum: digest(doc1),
    }
    fs.writeFileSync(
      path.join(legacyDiskDir, 'witness.json'),
      JSON.stringify({ ...diskW1Body, checksum: digest(diskW1Body) }) + '\n',
      { mode: 0o600 },
    )

    const diskStore = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    assert.equal(diskStore.inspect().presence.state, 'READY')
    diskStore.compareAndSwap(1, () => makeGraphDoc(2, 'disk-rev-2'))
    assert.equal(
      fs.existsSync(path.join(legacyDiskDir, 'witness.json')),
      false,
      'legacy witness file MUST be retired immediately after canonical witness commits',
    )
    assert.equal(fs.existsSync(legacyDiskDir), false, 'legacy witness directory must be removed')
  }
})

// =============================================================================
// 5. Pi R4 #7, #8, #11 & OpenCode R5 #9 & DSH R7 #8, #9 — Backup & Restore
// =============================================================================

test('R4 #7, #8, #11 & OpenCode R5 #9 & DSH R7 #8, #9: manifest never uses existsSync, legacy missing pins verified, short read loops, onPublished fires before unlink, EBUSY unlink & ENOSPC compaction cleaned up', async t => {
  // Part A (R4 #7): manifest() NEVER uses existsSync; fails closed on EIO/SyntaxError and
  //         throws WORKFLOW_BACKUP_MANIFEST_MISSING if ENOENT while part-* segments exist!
  {
    const ws = createTempWorkspace('pi-r4-7-')
    const storage = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
    t.after(() => { try { storage.close() } finally { ws.cleanup() } })

    storage.db.put('g1.txt', Buffer.from('gen-1-data'), { publicBlob: true })
    const g1 = backupWorkflow(storage.db)
    storage.db.put('g2.txt', Buffer.from('gen-2-data'), { publicBlob: true })
    backupWorkflow(storage.db)

    const recoveryDir = path.join(ws.directory, 'recovery')
    const manifestPath = path.join(recoveryDir, 'manifest.json')
    const partsBefore = fs.readdirSync(recoveryDir).filter(f => f.startsWith('part-'))
    assert.ok(partsBefore.length >= 1)

    // A1: False-negative fs.existsSync(manifestPath) MUST NOT erase backup history!
    const origExistsSync = fs.existsSync
    t.mock.method(fs, 'existsSync', target => {
      if (String(target) === manifestPath) return false
      return origExistsSync(target)
    })
    storage.db.put('g3.txt', Buffer.from('gen-3-data'), { publicBlob: true })
    const g3 = backupWorkflow(storage.db)
    t.mock.restoreAll()
    assert.equal(g3.retained, 2, 'false-negative existsSync must not wipe prior generation history')

    // A2: Injected EIO on reading manifest.json -> MUST throw EIO and leave ALL segments intact!
    const partsAfterG3 = fs.readdirSync(recoveryDir).filter(f => f.startsWith('part-'))
    const origReadFileSync = fs.readFileSync
    t.mock.method(fs, 'readFileSync', (target, opts) => {
      if (String(target) === manifestPath) {
        throw Object.assign(new Error('EIO: manifest read'), { code: 'EIO' })
      }
      return origReadFileSync(target, opts)
    })
    assert.throws(() => backupWorkflow(storage.db), { code: 'EIO' })
    t.mock.restoreAll()
    assert.deepEqual(
      fs.readdirSync(recoveryDir).filter(f => f.startsWith('part-')).sort(),
      partsAfterG3.sort(),
      'EIO reading manifest.json must NOT delete any existing segment',
    )

    // A3: Missing manifest.json (ENOENT) while part-* segments exist -> WORKFLOW_BACKUP_MANIFEST_MISSING!
    const savedManifest = fs.readFileSync(manifestPath)
    fs.unlinkSync(manifestPath)
    assert.throws(() => backupWorkflow(storage.db), { code: 'WORKFLOW_BACKUP_MANIFEST_MISSING' })
    assert.deepEqual(
      fs.readdirSync(recoveryDir).filter(f => f.startsWith('part-')).sort(),
      partsAfterG3.sort(),
      'ENOENT manifest with orphan segments must NOT delete segments',
    )
    fs.writeFileSync(manifestPath, savedManifest, { mode: 0o600 })
    assert.ok(g1.generation)
  }

  // Part B (R4 #8): Legacy generation omitting `pins` with a missing required media pin
  //         MUST fail verification instead of evicting healthy G1!
  {
    const ws = createTempWorkspace('pi-r4-8-')
    let db = null
    t.after(() => { try { db?.close() } finally { ws.cleanup() } })
    const img2 = makePinnedImagePayload('B')
    const img3 = makePinnedImagePayload('C')
    const mediaDir = path.join(ws.root, 'media')
    fs.mkdirSync(mediaDir, { recursive: true, mode: 0o700 })
    const src2 = path.join(mediaDir, 'img2.png')
    const src3 = path.join(mediaDir, 'img3.png')
    fs.writeFileSync(src2, img2.raw, { mode: 0o600 })
    fs.writeFileSync(src3, img3.raw, { mode: 0o600 })

    const binding = storageBinding(ws.storageRoot, ws.directory)
    db = new WorkflowDatabase(ws.directory, binding, {
      create: true,
      mediaLookup: (sha) => (sha === img2.sha ? src2 : sha === img3.sha ? src3 : null),
    })

    // G1 (healthy, no media pins)
    db.put('step1.json', Buffer.from('{"step":1}'), { publicBlob: true })
    const g1 = backupWorkflow(db)

    // G2 (has pinned media img2)
    db.put('step2.json', img2.doc, { publicBlob: true })
    const g2 = backupWorkflow(db)

    // Strip `pins` from G2 in manifest.json to simulate a legacy manifest generation!
    const recoveryDir = path.join(ws.directory, 'recovery')
    const manifestPath = path.join(recoveryDir, 'manifest.json')
    const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
    const g2Entry = parsed.content.generations.find(g => g.id === g2.generation)
    delete g2Entry.pins
    fs.writeFileSync(
      manifestPath,
      JSON.stringify({ content: parsed.content, checksum: sha256(JSON.stringify(parsed.content)) }),
      { mode: 0o600 },
    )

    // Update DB to img3 (no longer references img2) and delete img2's physical pin!
    db.remove('step2.json')
    db.put('step3.json', img3.doc, { publicBlob: true })
    fs.unlinkSync(path.join(ws.directory, 'media-pins', img2.sha))

    // Capturing G3 MUST derive G2's required pin from G2's snapshot, detect img2 is missing,
    // and FAIL CLOSED rather than evicting healthy G1!
    assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_PIN_MISSING' })
    const afterManifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')).content
    assert.ok(
      afterManifest.generations.some(g => g.id === g1.generation),
      'healthy G1 MUST NOT be evicted when legacy G2 is missing a required media pin',
    )
  }

  // Part C (OpenCode R5 #9): Short read in readBlock() loops to completion instead of WORKFLOW_BACKUP_TRUNCATED!
  {
    const ws = createTempWorkspace('pi-r4-oc9-')
    const storage = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
    t.after(() => { try { storage.close() } finally { ws.cleanup() } })
    storage.db.put('payload.bin', Buffer.alloc(16384, 0x42), { publicBlob: true })
    const g1 = backupWorkflow(storage.db)

    const origReadSync = fs.readSync
    let forcedShortReads = 0
    t.mock.method(fs, 'readSync', (fd, buffer, offset, length, position) => {
      if (position !== null && length > 17 && forcedShortReads < 4) {
        forcedShortReads++
        return origReadSync(fd, buffer, offset, 7, position)
      }
      return origReadSync(fd, buffer, offset, length, position)
    })

    const restoreDir = path.join(ws.root, 'restored-short-read')
    fs.mkdirSync(restoreDir, { recursive: true, mode: 0o700 })
    const restoredId = restoreWorkflow(path.join(ws.directory, 'recovery'), path.join(restoreDir, 'workflow.sqlite'), g1.generation)
    t.mock.restoreAll()
    assert.equal(restoredId, g1.generation)
    assert.ok(forcedShortReads >= 1, 'short read path must have been exercised')
  }

  // Part D (R4 #11 & DSH R7 #8): publishExclusiveFile invokes onPublished BEFORE unlink(from),
  //         retries EBUSY on unlink, and restoreLocked cleans up staged temp regardless of published!
  {
    const ws = createTempWorkspace('pi-r4-11-')
    const storage = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
    t.after(() => { try { storage.close() } finally { ws.cleanup() } })

    storage.db.put('attempt_test/nested/record.json', Buffer.from('{"ok":true}'), { publicBlob: true })
    const g1 = backupWorkflow(storage.db)

    // D1: EIO on unlinkSync(temp) AFTER linkSync -> onPublished already fired -> record dirs survive!
    const destDir1 = path.join(ws.root, 'restore-eio')
    fs.mkdirSync(destDir1, { recursive: true, mode: 0o700 })
    const destDb1 = path.join(destDir1, 'workflow.sqlite')
    const origUnlinkSync = fs.unlinkSync
    let eioCount = 0
    t.mock.method(fs, 'unlinkSync', target => {
      if (String(target).includes('.restore-') && eioCount === 0) {
        eioCount++
        throw Object.assign(new Error('EIO: temp unlink failed'), { code: 'EIO' })
      }
      return origUnlinkSync(target)
    })
    assert.throws(
      () => restoreWorkflow(path.join(ws.directory, 'recovery'), destDb1, g1.generation),
      { code: 'EIO' },
    )
    t.mock.restoreAll()
    assert.equal(eioCount, 1)
    assert.equal(fs.existsSync(destDb1), true, 'workflow.sqlite was published via linkSync')
    assert.equal(fs.statSync(destDb1).nlink, 1, 'finally must unlink staged temp so workflow.sqlite is not left with nlink === 2')
    assert.equal(
      fs.existsSync(path.join(destDir1, 'attempt_test', 'nested')),
      true,
      'record directories for already-published workflow.sqlite MUST NOT be removed',
    )

    // D2: Direct publishExclusiveFile EBUSY retry on staged unlink succeeds with nlink === 1!
    const staged = path.join(ws.root, 'staged.tmp')
    const target = path.join(ws.root, 'published.bin')
    fs.writeFileSync(staged, 'exact-bytes')
    let busyCount = 0
    let onPubCalledBeforeUnlink = false
    let unlinkCalled = false
    publishExclusiveFile(staged, target, {
      onPublished: () => {
        onPubCalledBeforeUnlink = !unlinkCalled
      },
      unlink: p => {
        unlinkCalled = true
        if (busyCount < 2) {
          busyCount++
          throw Object.assign(new Error('EBUSY'), { code: 'EBUSY' })
        }
        return fs.unlinkSync(p)
      },
    })
    assert.equal(onPubCalledBeforeUnlink, true, 'onPublished MUST fire immediately after linkSync before unlink')
    assert.equal(busyCount, 2)
    assert.equal(fs.existsSync(staged), false)
    assert.equal(fs.statSync(target).nlink, 1)
  }

  // Part E (DSH R7 #9): Compaction hitting ENOSPC on first segment write MUST NOT leak partial segment!
  {
    const ws = createTempWorkspace('pi-r4-r79-')
    const storage = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
    t.after(() => { try { storage.close() } finally { ws.cleanup() } })

    // Create a stable large blob (retained across G1, G2, G3 -> keeps G1's part alive)
    // AND a mutable large blob (evicted with G1 -> leaves dead bytes in G1's part -> triggers compaction!).
    const stable = Buffer.alloc(128 * 1024)
    for (let i = 0; i < stable.length; i++) stable[i] = (i * 31 + 7) & 0xff
    const transient1 = Buffer.alloc(128 * 1024)
    for (let i = 0; i < transient1.length; i++) transient1[i] = (i * 17 + 3) & 0xff
    const transient2 = Buffer.alloc(128 * 1024)
    for (let i = 0; i < transient2.length; i++) transient2[i] = (i * 23 + 11) & 0xff

    storage.db.put('stable.bin', stable, { publicBlob: true })
    storage.db.put('mutable.bin', transient1, { publicBlob: true })
    backupWorkflow(storage.db)
    storage.db.put('mutable.bin', transient2, { publicBlob: true })
    backupWorkflow(storage.db)
    storage.db.remove('mutable.bin')
    storage.db.put('step3.txt', Buffer.from('trigger-evict-g1'), { publicBlob: true })

    const recoveryDir = path.join(ws.directory, 'recovery')
    const origOpenSync = fs.openSync
    const origWriteFileSync = fs.writeFileSync
    const origFsyncSync = fs.fsyncSync
    const partFds = new Set()
    let manifestRenamedCount = 0
    let injectedEnospc = false
    const origRenameSync = fs.renameSync

    t.mock.method(fs, 'renameSync', (from, to) => {
      const res = origRenameSync(from, to)
      if (String(to) === path.join(recoveryDir, 'manifest.json')) manifestRenamedCount++
      return res
    })
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpenSync(target, flags, mode)
      if (manifestRenamedCount >= 1 && String(target).includes(`${path.sep}part-`) && flags === 'wx') {
        partFds.add(fd)
      }
      return fd
    })
    t.mock.method(fs, 'writeFileSync', (target, data, opts) => {
      if (typeof target === 'number' && partFds.has(target) && !injectedEnospc) {
        injectedEnospc = true
        throw Object.assign(new Error('ENOSPC: compaction disk full'), { code: 'ENOSPC' })
      }
      return origWriteFileSync(target, data, opts)
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (partFds.has(fd)) {
        throw Object.assign(new Error('ENOSPC: fsync on full disk'), { code: 'ENOSPC' })
      }
      return origFsyncSync(fd)
    })

    // Trigger G3 capture -> publishes G3 manifest, then starts compaction -> ENOSPC!
    let compactionErr = null
    try {
      backupWorkflow(storage.db)
    } catch (err) {
      compactionErr = err
    } finally {
      t.mock.restoreAll()
    }
    assert.equal(injectedEnospc, true, 'compaction ENOSPC path MUST have executed')
    assert.equal(compactionErr?.code, 'ENOSPC')
    const manifestNow = JSON.parse(fs.readFileSync(path.join(recoveryDir, 'manifest.json'), 'utf8')).content
    const referencedParts = new Set(Object.values(manifestNow.objects).map(o => o.part))
    const actualParts = fs.readdirSync(recoveryDir).filter(f => f.startsWith('part-'))
    for (const p of actualParts) {
      assert.ok(referencedParts.has(p), `partial compaction segment ${p} MUST NOT leak after ENOSPC`)
    }
  }
})

// =============================================================================
// 6. Pi R4 #15, #16 & OpenCode R5 #15 — 100.0% MemoryFlowJournalStore Parity
// =============================================================================

test('R4 #15, #16 & OpenCode R5 #15: SqliteFlowJournalStore matches MemoryFlowJournalStore on copyStep rowid order, listStepsOrdered, and empty JSON member segments', async t => {
  const ws = createTempWorkspace('pi-r4-journal-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const standaloneDir = path.join(ws.root, 'standalone-journal')
  const standalone = new SqliteFlowJournalStore({ directory: standaloneDir })
  t.after(() => standalone.close())

  const shared = adapter.openJournal()

  for (const [mode, journal] of [['shared', shared], ['standalone', standalone]]) {
    const mem = new MemoryFlowJournalStore()

    // Part A (R4 #15): copyStep overwriting composed 'é' (\u00e9) preserves original insertion
    //         order relative to equally-collating decomposed 'e\u0301'!
    const composed = '\u00e9'
    const decomposed = 'e\u0301'
    assert.equal(composed.localeCompare(decomposed), 0, 'precondition: keys collate equally')
    for (const store of [mem, journal]) {
      store.startStep('inv-copy', composed, 'h1')
      store.startStep('inv-copy', decomposed, 'h2')
      store.copyStep('inv-copy', { k: composed, hash: 'h1-new', phase: 'done', value: { v: 1 } })
    }
    assert.deepEqual(
      journal.listStepsOrdered('inv-copy').map(s => s.k),
      mem.listStepsOrdered('inv-copy').map(s => s.k),
      `copyStep must preserve original rowid insertion order (${mode})`,
    )
    assert.deepEqual(
      journal.listStepKeys('inv-copy'),
      mem.listStepKeys('inv-copy'),
      `listStepKeys must preserve insertion order (${mode})`,
    )

    // Part B (OpenCode R5 #15): listStepsOrdered on ["2", "10", "1x"] matches Core verbatim!
    for (const store of [mem, journal]) {
      store.startStep('inv-order', '2', 'h')
      store.startStep('inv-order', '10', 'h')
      store.startStep('inv-order', '1x', 'h')
    }
    assert.deepEqual(
      journal.listStepsOrdered('inv-order').map(s => s.k),
      mem.listStepsOrdered('inv-order').map(s => s.k),
      `listStepsOrdered(["2","10","1x"]) must match Core (${mode})`,
    )
    assert.deepEqual(journal.listStepsOrdered('inv-order').map(s => s.k), ['2', '10', '1x'])

    // Part C (R4 #16 & OpenCode R5 #14): Empty JSON member segments ("data.", "event..stage", "")
    const invA = {
      id: 'inv-empty-1',
      hook: 'runUnit',
      scope: 's1',
      profile: 'p1',
      status: 'running',
      data: { '': 'ok' },
    }
    const invB = {
      id: 'inv-empty-2',
      hook: 'runUnit',
      scope: 's1',
      profile: 'p1',
      status: 'running',
      event: { '': { stage: 4 } },
    }
    const invC = {
      id: 'inv-empty-3',
      hook: 'runUnit',
      scope: 's1',
      profile: 'p1',
      status: 'running',
      '': 'root-empty-val',
    }
    for (const store of [mem, journal]) {
      store.bindInvocation(invA, { p: 1 })
      store.bindInvocation(invB, { p: 1 })
      store.bindInvocation(invC, { p: 1 })
    }

    assert.equal(journal.findInvocationByField('runUnit', 's1', 'data.', 'ok')?.id, 'inv-empty-1')
    assert.equal(
      journal.findInvocationByField('runUnit', 's1', 'data.', 'ok')?.id,
      mem.findInvocationByField('runUnit', 's1', 'data.', 'ok')?.id,
    )
    assert.equal(journal.findLatestInvocationWithField('runUnit', 's1', 'data.')?.id, 'inv-empty-1')
    assert.equal(
      journal.findLatestInvocationWithField('runUnit', 's1', 'data.')?.id,
      mem.findLatestInvocationWithField('runUnit', 's1', 'data.')?.id,
    )

    assert.equal(journal.findInvocationByField('runUnit', 's1', 'event..stage', 4)?.id, 'inv-empty-2')
    assert.equal(
      journal.findInvocationByField('runUnit', 's1', 'event..stage', 4)?.id,
      mem.findInvocationByField('runUnit', 's1', 'event..stage', 4)?.id,
    )
    assert.equal(journal.findLatestInvocationWithField('runUnit', 's1', 'event..stage')?.id, 'inv-empty-2')

    assert.equal(journal.findInvocationByField('runUnit', 's1', '', 'root-empty-val')?.id, 'inv-empty-3')
    assert.equal(
      journal.findInvocationByField('runUnit', 's1', '', 'root-empty-val')?.id,
      mem.findInvocationByField('runUnit', 's1', '', 'root-empty-val')?.id,
    )
    assert.equal(journal.findLatestInvocationWithField('runUnit', 's1', '')?.id, 'inv-empty-3')

    // Prototype-pollution & non-string guards still enforced
    assert.throws(() => journal.findInvocationByField('runUnit', 's1', '__proto__.x', 1), { code: 'FLOW_INVALID_FIELD' })
    assert.throws(() => journal.findInvocationByField('runUnit', 's1', 'constructor.name', 'Object'), { code: 'FLOW_INVALID_FIELD' })
    assert.throws(() => journal.findInvocationByField('runUnit', 's1', 'prototype.x', 1), { code: 'FLOW_INVALID_FIELD' })
    assert.throws(() => journal.findInvocationByField('runUnit', 's1', 123, 1), { code: 'FLOW_INVALID_FIELD' })
  }
})

// =============================================================================
// 7. Pi R4 #22 & DSH R7 #10 — Uniform Artifact Policy & Tombstoned 2-Link Shadow
// =============================================================================

test('R4 #22 & DSH R7 #10: SQLite artifact verification enforces .gguf policy identically to files mode AND evidence.current honors tombstones on 2-link shadows', async t => {
  // Part A (R4 #22): weights.gguf & WEIGHTS.GGUF rejected in BOTH files AND sqlite modes!
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`pi-r4-22-${mode}-`)
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const bytes = Buffer.from('GGUF-fake-model-weights')
    for (const name of ['weights.gguf', 'subdir/MODEL.GGUF']) {
      const written = adapter.blobs.writeBytes(name, bytes)
      assert.throws(
        () => adapter.evidence.verify('ledger', { ref: name, sha256: written.sha256 }),
        { code: 'MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT' },
        `evidence.verify must reject ${name} in ${mode} mode`,
      )
      assert.throws(
        () => adapter.evidence.current('ledger', { ref: name, sha256: written.sha256 }),
        { code: 'MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT' },
        `evidence.current must reject ${name} in ${mode} mode`,
      )
      assert.throws(
        () => readArtifactIdentity(ws.directory, { ref: name, sha256: written.sha256 }),
        { code: 'MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT' },
        `readArtifactIdentity must reject ${name} in ${mode} mode`,
      )
    }
  }

  // Part B (DSH R7 #10): evidence.current('ledger', ref) on tombstoned 2-link shadow
  //         returns { status: 'MISSING' } instead of WORKSPACE_FILE_TYPE_DENIED!
  {
    const ws = createTempWorkspace('pi-r4-r710-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const shadowPath = path.join(ws.directory, 'hardlinked-shadow.txt')
    const externalLink = path.join(ws.root, 'external-hardlink.txt')
    const data = Buffer.from('shadow-bytes')
    const sha = sha256(data)
    fs.writeFileSync(shadowPath, data, { mode: 0o600 })
    fs.linkSync(shadowPath, externalLink)
    assert.equal(fs.lstatSync(shadowPath).nlink, 2)

    // Delete via blobs.delete() while unlinkSync throws EBUSY -> tombstone committed, 2-link shadow survives!
    const origUnlinkSync = fs.unlinkSync
    t.mock.method(fs, 'unlinkSync', target => {
      if (String(target) === shadowPath) {
        throw Object.assign(new Error('EBUSY: locked 2-link shadow'), { code: 'EBUSY' })
      }
      return origUnlinkSync(target)
    })
    assert.throws(() => adapter.blobs.delete('hardlinked-shadow.txt'), { code: 'EBUSY' })
    t.mock.restoreAll()

    assert.equal(fs.lstatSync(shadowPath).nlink, 2, '2-link shadow still sits on disk')
    const cur = adapter.evidence.current('ledger', { ref: 'hardlinked-shadow.txt', sha256: sha })
    assert.equal(cur.status, 'MISSING', 'evidence.current must honor tombstone BEFORE inspecting 2-link shadow nlink')
    assert.throws(
      () => adapter.evidence.verify('ledger', { ref: 'hardlinked-shadow.txt', sha256: sha }),
      { code: 'ENOENT' },
    )
  }
})
