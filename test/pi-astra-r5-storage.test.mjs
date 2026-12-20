// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 5 Storage, Ledger, Evidence,
 * Backup & Journal Fixes (#3, #4, #5, #6, #7, #8, #9, #10, #11, #12-blob, #13, #16)
 * plus cross-pollinated DSH R8 (#1, #4, #6, #7, #8, #10, #11, #12, #13) and
 * OpenCode R6 (#1, #3, #6, #7, #8, #9, #11, #12, #13) invariants.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { Worker } from 'node:worker_threads'
import { digest } from 'unitflow-core/graph'

import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createPiBlobStore } from '../adapter/blob-store.mjs'
import {
  WorkflowDatabase,
  reconcileStrandedRestoreHardLinks,
  sha256,
} from '../adapter/workflow-database.mjs'
import {
  admitWorkflowRelease,
  isReservedPhysicalStorageKey,
  legacyStorageBindings,
  legacyWitnessBindings,
  openWorkflowStorage,
  storageBinding,
  witnessBinding,
} from '../adapter/workflow-io.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import { backupWorkflow, restoreWorkflow } from '../adapter/workflow-backup.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  FileGraphStore,
  isReservedLedgerFile,
  isReservedLedgerFileName,
  readBlobsTxEpoch,
} from '../platform/store.mjs'

function createTempWorkspace(prefix = 'pi-r5-storage-') {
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
// 1. P1 #3 — First named-ledger commit MUST NOT overwrite acknowledged exclusive blob
// =============================================================================

test('R5 #3: first named-ledger CAS NEVER overwrites an acknowledged exclusive public blob write (two independent registries)', async t => {
  const ws = createTempWorkspace('pi-r5-3-')
  const adapterA = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapterA.close() } finally { ws.cleanup() } })

  const { validate, validateUpdate } = graphValidators()
  const namedLedger = adapterA.openLedger({ validate, validateUpdate, fileName: 'first.json' })

  // Spin up an independent worker thread (separate process-local registry!) that
  // waits for our signal inside ledger's `update()` callback, performs an
  // acknowledged exclusive public blob write to 'first.json', and signals done.
  const syncSab = new SharedArrayBuffer(16)
  const syncArr = new Int32Array(syncSab) // [0]=go, [1]=done, [2]=ok
  const workerCode = `
    const { workerData, parentPort } = require('node:worker_threads')
    ;(async () => {
      const { createPiBlobStore } = await import(workerData.blobStoreUrl)
      const blobsB = createPiBlobStore({ directory: workerData.directory, storageRoot: workerData.storageRoot })
      const sync = new Int32Array(workerData.syncSab)
      Atomics.wait(sync, 0, 0, 10000)
      try {
        const res = blobsB.writeBytes('first.json', Buffer.from('public-winner'), { exclusive: true })
        Atomics.store(sync, 2, res?.sha256 ? 1 : 0)
        parentPort.postMessage({ ok: true, sha256: res.sha256 })
      } catch (err) {
        Atomics.store(sync, 2, -1)
        parentPort.postMessage({ ok: false, code: err?.code, message: err?.message })
      } finally {
        Atomics.store(sync, 1, 1)
        Atomics.notify(sync, 1, 1)
      }
    })()
  `
  const worker = new Worker(workerCode, {
    eval: true,
    workerData: {
      blobStoreUrl: new URL('../adapter/blob-store.mjs', import.meta.url).href,
      directory: ws.directory,
      storageRoot: ws.storageRoot,
      syncSab,
    },
  })
  const workerMsgPromise = new Promise((resolve, reject) => {
    worker.once('message', resolve)
    worker.once('error', reject)
  })

  // Named ledger CAS reads absent target (existing === null); during `update()`,
  // worker B writes 'first.json' exclusively and succeeds. Ledger MUST fail with
  // CAS_CONFLICT and NOT persist '.workflow-ledgers.json' or overwrite 'public-winner'!
  assert.throws(
    () => namedLedger.compareAndSwap(0, prev => {
      assert.equal(prev, null)
      Atomics.store(syncArr, 0, 1)
      Atomics.notify(syncArr, 0, 1)
      Atomics.wait(syncArr, 1, 0, 10000)
      return makeGraphDoc(1, 'ledger-loser')
    }),
    { code: 'CAS_CONFLICT' },
  )

  const workerMsg = await workerMsgPromise
  await worker.terminate()
  assert.equal(workerMsg.ok, true, `independent exclusive blob write must succeed: ${JSON.stringify(workerMsg)}`)
  assert.equal(fs.readFileSync(path.join(ws.directory, 'first.json'), 'utf8'), 'public-winner')
  assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-ledgers.json')), false, 'losing ledger must NOT persist reservation')
  // Public winner remains fully readable via blobs!
  assert.equal(adapterA.blobs.readText('first.json'), 'public-winner')

  // Part B: Existing ledger CAS ALSO re-verifies pre-image inside .blobs-tx.lock!
  const ws2 = createTempWorkspace('pi-r5-3b-')
  t.after(ws2.cleanup)
  const store2 = new FileGraphStore({
    projectRoot: ws2.storageRoot,
    directory: ws2.directory,
    fileName: 'second.json',
    validator: validate,
    updateValidator: validateUpdate,
  })
  store2.compareAndSwap(0, () => makeGraphDoc(1, 'v1'))
  // Mutate target bytes on disk during update() callback -> MUST reject CAS_CONFLICT!
  assert.throws(
    () => store2.compareAndSwap(1, prev => {
      assert.equal(prev.revision, 1)
      fs.writeFileSync(path.join(ws2.directory, 'second.json'), JSON.stringify(makeGraphDoc(1, 'external-mut')) + '\n')
      return makeGraphDoc(2, 'v2-stale')
    }),
    { code: 'CAS_CONFLICT' },
  )
  assert.equal(JSON.parse(fs.readFileSync(path.join(ws2.directory, 'second.json'), 'utf8')).payload, 'external-mut')
})

// =============================================================================
// 2. P1 #4 — Read-only (EROFS/EACCES) ABA prevention via .blobs-tx.epoch seqlock
// =============================================================================

test('R5 #4: read-only (EROFS) blob reader NEVER returns aborted bytes via ABA during concurrent writer rollback', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const ws = createTempWorkspace('pi-r5-4-')
  t.after(ws.cleanup)

  const writer = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
  const roReader = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

  // Verify .blobs-tx.epoch is strictly reserved across blob & ledger layers
  assert.equal(isReservedPhysicalStorageKey(BLOBS_TX_EPOCH_FILE), true)
  assert.equal(isReservedPhysicalStorageKey('.blobs-tx.epoch-abc.tmp'), true)
  assert.equal(isReservedLedgerFileName(BLOBS_TX_EPOCH_FILE), true)
  assert.throws(() => writer.writeBytes(BLOBS_TX_EPOCH_FILE, Buffer.from('tamper')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

  writer.writeBytes('doc.txt', Buffer.from('stable'))
  const epochAfterSeed = readBlobsTxEpoch(ws.directory)
  assert.ok(epochAfterSeed && epochAfterSeed.seq >= 2 && epochAfterSeed.seq % 2 === 0, 'epoch must be even after idle write')
  assert.deepEqual(writer.list(), ['doc.txt'], '.blobs-tx.epoch must be hidden from blobs.list()')

  // Simulate EROFS read-only view on `.blobs-tx.lock` AND inject the exact ABA race:
  // Reader passes initial epochBefore + .owner check -> inside reader's open of doc.txt,
  // writer starts a tx (epoch odd), writes 'tentative', reader reads 'tentative', writer
  // rolls back to 'stable' (epoch even, .owner removed!) BEFORE reader's post-check!
  const lockPath = path.join(ws.directory, '.blobs-tx.lock')
  const docPath = path.join(ws.directory, 'doc.txt')
  const origOpenSync = fs.openSync
  const origReadFileSync = fs.readFileSync
  let readerOpenAttempts = 0
  let abaTriggered = false
  let allowWriterOpen = false
  let pendingWriterRollback = null

  t.mock.method(fs, 'openSync', (target, flags, mode) => {
    if (!allowWriterOpen && String(target) === lockPath) {
      throw Object.assign(new Error('EROFS: read-only file system'), { code: 'EROFS' })
    }
    if (!allowWriterOpen && String(target) === docPath) {
      readerOpenAttempts++
      if (readerOpenAttempts === 1) {
        // Writer starts tx AFTER reader's epochBefore check and writes 'tentative'!
        abaTriggered = true
        allowWriterOpen = true
        try {
          // Run writer tx up to right after writing tentative bytes, leaving rollback ready
          const tentativeFd = (() => {
            let capturedFd
            try {
              writer.tx(tx => {
                tx.writeBytes('doc.txt', Buffer.from('tentative'))
                // While writer holds tx (epoch is ODD!), reader opens the tentative inode!
                const curEpoch = readBlobsTxEpoch(ws.directory)
                assert.equal(curEpoch.seq % 2, 1, 'epoch MUST be odd while writer tx is active')
                capturedFd = origOpenSync(target, flags, mode)
                // Now writer aborts & rolls back to 'stable' AND removes .owner + sets epoch EVEN!
                throw new Error('WRITER_ABORT_ABA')
              })
            } catch (err) {
              assert.equal(err.message, 'WRITER_ABORT_ABA')
            }
            return capturedFd
          })()
          return tentativeFd
        } finally {
          allowWriterOpen = false
        }
      }
    }
    return origOpenSync(target, flags, mode)
  })

  // Reader MUST catch the epoch bump (2 -> 4) even though .owner is already gone,
  // discard the 'tentative' bytes it read on attempt 1, retry, and return 'stable'!
  const observed = roReader.readText('doc.txt')
  t.mock.restoreAll()

  assert.equal(abaTriggered, true, 'ABA race must have been injected')
  assert.equal(readerOpenAttempts, 2, 'seqlock must discard ABA read and retry cleanly')
  assert.equal(observed, 'stable', 'read-only reader MUST NEVER return aborted tentative bytes')
  assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0)

  // Part B: If epoch is stuck ODD with no live writer (e.g. crashed writer mid-tx), EROFS reader fails closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION (Pi R13 #7)!
  fs.writeFileSync(path.join(ws.directory, BLOBS_TX_EPOCH_FILE), JSON.stringify({ seq: 99, txId: 'crashed-tx' }) + '\n')
  t.mock.method(fs, 'openSync', (target, flags, mode) => {
    if (String(target) === lockPath) {
      throw Object.assign(new Error('EROFS: read-only file system'), { code: 'EROFS' })
    }
    return origOpenSync(target, flags, mode)
  })
  assert.throws(() => roReader.readText('doc.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  t.mock.restoreAll()
  assert.equal(origReadFileSync(docPath, 'utf8'), 'stable')
})

// =============================================================================
// 3. P1 #5 — Evidence port (current/verify/readText) read-fenced in files mode
// =============================================================================

test('R5 #5: evidence.current and evidence.verify honor files-mode read isolation (same-process AND cross-worker)', async t => {
  const ws = createTempWorkspace('pi-r5-5-')
  const adapterA = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  const adapterB = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => {
    try { await adapterA.close() } finally {
      try { await adapterB.close() } finally { ws.cleanup() }
    }
  })

  const stable = adapterA.blobs.writeBytes('report.txt', Buffer.from('stable-committed'))
  const tentativeBytes = Buffer.from('tentative-aborted')
  const tentativeSha = sha256(tentativeBytes)

  // Part A: Same-process active blob tx -> adapter B's blobs AND evidence MUST throw EBUSY!
  assert.throws(
    () => adapterA.blobs.tx(tx => {
      tx.writeBytes('report.txt', tentativeBytes)
      assert.throws(() => adapterB.blobs.readBytes('report.txt'), { code: 'EBUSY' })
      assert.throws(
        () => adapterB.evidence.current('ledger', { ref: 'report.txt', sha256: tentativeSha }),
        { code: 'EBUSY' },
      )
      assert.throws(
        () => adapterB.evidence.verify('ledger', { ref: 'report.txt', sha256: tentativeSha }),
        { code: 'EBUSY' },
      )
      assert.throws(
        () => adapterB.evidence.readText('ledger', 'report.txt'),
        { code: 'EBUSY' },
      )
      throw new Error('ROLLBACK_EVIDENCE_TEST')
    }),
    /ROLLBACK_EVIDENCE_TEST/,
  )
  assert.equal(adapterB.evidence.current('ledger', { ref: 'report.txt', sha256: stable.sha256 }).status, 'UNCHANGED')
  assert.equal(adapterB.evidence.verify('ledger', { ref: 'report.txt', sha256: stable.sha256 }).sha256, stable.sha256)

  // Part B: Cross-worker active blob tx -> main thread evidence waits for rollback and NEVER observes tentative!
  const readySab = new SharedArrayBuffer(4)
  const ready = new Int32Array(readySab)
  const workerCode = `
    const { workerData, parentPort } = require('node:worker_threads')
    ;(async () => {
      const { createPiBlobStore } = await import(workerData.blobStoreUrl)
      const blobs = createPiBlobStore({ directory: workerData.directory, storageRoot: workerData.storageRoot })
      const ready = new Int32Array(workerData.readySab)
      try {
        blobs.tx(tx => {
          tx.writeBytes('report.txt', Buffer.from('tentative-aborted'))
          Atomics.store(ready, 0, 1)
          Atomics.notify(ready, 0, 1)
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 120)
          throw new Error('WORKER_EVIDENCE_ABORT')
        })
      } catch (err) {
        parentPort.postMessage({ aborted: err.message === 'WORKER_EVIDENCE_ABORT' })
      }
    })()
  `
  const worker = new Worker(workerCode, {
    eval: true,
    workerData: {
      blobStoreUrl: new URL('../adapter/blob-store.mjs', import.meta.url).href,
      directory: ws.directory,
      storageRoot: ws.storageRoot,
      readySab,
    },
  })
  const donePromise = new Promise((resolve, reject) => {
    worker.once('message', resolve)
    worker.once('error', reject)
  })
  Atomics.wait(ready, 0, 0, 5000)
  assert.equal(Atomics.load(ready, 0), 1)

  const cur = adapterB.evidence.current('ledger', { ref: 'report.txt', sha256: tentativeSha })
  assert.equal(cur.status, 'CHANGED', 'evidence.current must NEVER report UNCHANGED for aborted tentative bytes')
  assert.equal(cur.currentSha256, stable.sha256)
  assert.throws(
    () => adapterB.evidence.verify('ledger', { ref: 'report.txt', sha256: tentativeSha }),
    { code: 'ARTIFACT_CHANGED_OR_HASH_MISMATCH' },
  )
  const msg = await donePromise
  assert.equal(msg.aborted, true)
  await worker.terminate()
})

// =============================================================================
// 4. P1 #6 — Catching EEXIST then ordinary replace restores winner on rollback
// =============================================================================

test('R5 #6: catching EEXIST inside tx then doing ordinary replace re-captures winner pre-image so abort restores winner', t => {
  const ws = createTempWorkspace('pi-r5-6-')
  t.after(ws.cleanup)
  const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
  const target = path.join(ws.directory, 'contested.txt')

  const origLinkSync = fs.linkSync
  let injectedWinner = false
  t.mock.method(fs, 'linkSync', (src, dst) => {
    if (!injectedWinner && String(dst) === target) {
      injectedWinner = true
      const fd = fs.openSync(target, 'wx', 0o640)
      try {
        fs.writeFileSync(fd, 'INDEPENDENT_WINNER_PAYLOAD')
        fs.fchmodSync(fd, 0o640)
      } finally {
        fs.closeSync(fd)
      }
    }
    return origLinkSync(src, dst)
  })

  assert.throws(
    () => blobs.tx(tx => {
      // 1) Exclusive write loses race at publish time -> catches EEXIST
      let caughtEexist = false
      try {
        tx.writeBytes('contested.txt', Buffer.from('exclusive-loser'), { exclusive: true })
      } catch (err) {
        if (err?.code === 'EEXIST') caughtEexist = true
        else throw err
      }
      assert.equal(caughtEexist, true)
      // 2) Ordinary replacement MUST capture the winner's actual bytes/mode as pre-image!
      tx.writeBytes('contested.txt', Buffer.from('tx-replacement-bytes'))
      assert.equal(tx.readText('contested.txt'), 'tx-replacement-bytes')
      // 3) Abort transaction!
      throw new Error('ABORT_AFTER_CAUGHT_EEXIST')
    }),
    /ABORT_AFTER_CAUGHT_EEXIST/,
  )
  t.mock.restoreAll()

  assert.equal(injectedWinner, true)
  assert.equal(fs.existsSync(target), true, 'independent winner MUST NOT be unlinked on rollback')
  assert.equal(fs.readFileSync(target, 'utf8'), 'INDEPENDENT_WINNER_PAYLOAD')
  if (process.platform !== 'win32') assert.equal(fs.statSync(target).mode & 0o777, 0o640)
})

// =============================================================================
// 5. P1 #7 + DSH R8 #1 + OC R6 #6 — Nested rollback on case-insensitive vs case-sensitive volumes
// =============================================================================

test('R5 #7, DSH R8 #1 & OC R6 #6: nested delete rollback never resurrects uncommitted alias on CI volume AND restores both distinct files on CS volume', t => {
  // Part A (R5 #7): Case-insensitive volume — outer creates 'Receipt', nested child
  //         commits delete('receipt'), outer aborts -> uncommitted bytes MUST NOT resurrect!
  {
    const ws = createTempWorkspace('pi-r5-7-ci-')
    t.after(ws.cleanup)
    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
    const upperPath = path.join(ws.directory, 'Receipt')
    const lowerPath = path.join(ws.directory, 'receipt')
    const mapAlias = p => (String(p) === lowerPath ? upperPath : p)
    const origLstat = fs.lstatSync
    const origOpen = fs.openSync
    const origRename = fs.renameSync
    const origRealpath = fs.realpathSync
    const origUnlink = fs.unlinkSync
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapAlias(p), opts))
    t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapAlias(p), flags, mode))
    t.mock.method(fs, 'renameSync', (from, to) => origRename(mapAlias(from), mapAlias(to)))
    t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(mapAlias(p), opts))
    t.mock.method(fs, 'unlinkSync', p => origUnlink(mapAlias(p)))

    assert.throws(
      () => blobs.tx(outer => {
        outer.writeBytes('Receipt', Buffer.from('outer-uncommitted'))
        outer.tx(child => {
          child.delete('receipt')
        })
        assert.equal(origLstat(upperPath, { throwIfNoEntry: false }), undefined)
        throw new Error('ABORT_OUTER_CI_NEW')
      }),
      /ABORT_OUTER_CI_NEW/,
    )
    t.mock.restoreAll()
    assert.equal(fs.existsSync(upperPath), false, 'outer uncommitted blob MUST NOT resurrect after nested alias delete')
    assert.equal(fs.existsSync(lowerPath), false)

    // Also test pre-existing file: Receipt='INITIAL' -> outer overwrites -> child deletes 'receipt' -> outer aborts -> 'INITIAL'
    fs.writeFileSync(upperPath, 'INITIAL', { mode: 0o600 })
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapAlias(p), opts))
    t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapAlias(p), flags, mode))
    t.mock.method(fs, 'renameSync', (from, to) => origRename(mapAlias(from), mapAlias(to)))
    t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(mapAlias(p), opts))
    t.mock.method(fs, 'unlinkSync', p => origUnlink(mapAlias(p)))

    assert.throws(
      () => blobs.tx(outer => {
        outer.writeBytes('Receipt', Buffer.from('OUTER_MODIFIED'))
        outer.tx(child => {
          child.delete('receipt')
        })
        throw new Error('ABORT_OUTER_CI_EXISTING')
      }),
      /ABORT_OUTER_CI_EXISTING/,
    )
    t.mock.restoreAll()
    assert.equal(fs.readFileSync(upperPath, 'utf8'), 'INITIAL', 'outer rollback must restore original pre-image, not outer modified bytes')
  }

  // Part B (DSH R8 #1 & OC R6 #6): Case-sensitive volume — Receipt='upper' & receipt='lower'
  //         outer deletes 'Receipt', nested child commits delete('receipt'), outer aborts ->
  //         BOTH 'Receipt' and 'receipt' MUST be restored!
  {
    const ws = createTempWorkspace('pi-r5-7-cs-')
    t.after(ws.cleanup)
    const upperPath = path.join(ws.directory, 'Receipt')
    const lowerPath = path.join(ws.directory, 'receipt')
    fs.writeFileSync(upperPath, 'upper', { mode: 0o600 })
    fs.writeFileSync(lowerPath, 'lower', { mode: 0o600 })
    const stU = fs.lstatSync(upperPath, { bigint: true })
    const stL = fs.lstatSync(lowerPath, { bigint: true })
    if (stU.ino !== stL.ino) {
      const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
      assert.throws(
        () => blobs.tx(outer => {
          outer.delete('Receipt')
          outer.tx(child => {
            child.delete('receipt')
          })
          throw new Error('ABORT_OUTER_CS')
        }),
        /ABORT_OUTER_CS/,
      )
      assert.equal(fs.readFileSync(upperPath, 'utf8'), 'upper', 'Receipt must be restored on case-sensitive FS')
      assert.equal(fs.readFileSync(lowerPath, 'utf8'), 'lower', 'receipt must ALSO be restored on case-sensitive FS')
    }
  }
})

// =============================================================================
// 6. P1 #8 & #9 — Pre-origin SQLite witness migration (EIO fail-closed & shared doc copy.json)
// =============================================================================

test('R5 #8 & #9: pre-origin SQLite aborts cleanly on EIO reading graph/witness AND migrates genuine graph/witness even when public copy.json shares its doc ID', async t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A (R5 #8): Transient EIO inside db.range() while inspecting graph/witness
  //         MUST abort migration (rollback ALTER TABLE) instead of committing origin='public'!
  {
    const ws = createTempWorkspace('pi-r5-8-')
    let reopened = null
    t.after(async () => { try { await reopened?.close() } finally { ws.cleanup() } })
    const init = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    await init.close()

    const binding = storageBinding(ws.storageRoot, ws.directory)
    const sqliteFile = path.join(ws.directory, 'workflow.sqlite')
    const doc1 = makeGraphDoc(1, 'eio-protected-legacy')
    const wBind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const wBody = {
      revision: 1,
      binding: wBind,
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
    stripOriginColumn(sqliteFile)

    let injectedEio = false
    const origRange = WorkflowDatabase.prototype.range
    t.mock.method(WorkflowDatabase.prototype, 'range', function (...args) {
      if (!injectedEio) {
        injectedEio = true
        throw Object.assign(new Error('EIO: transient storage read error on graph/witness'), { code: 'EIO' })
      }
      return origRange.apply(this, args)
    })

    assert.throws(
      () => new WorkflowDatabase(ws.directory, binding),
      { code: 'EIO' },
    )
    t.mock.restoreAll()
    assert.equal(injectedEio, true)

    // Verify `origin` column was rolled back (NOT committed as 'public'!)
    const rawCheck = new DatabaseSync(sqliteFile, { readOnly: true })
    try {
      const cols = rawCheck.prepare('PRAGMA table_info(files)').all().map(c => c.name)
      assert.equal(cols.includes('origin'), false, 'failed migration must roll back ALTER TABLE files ADD COLUMN origin')
    } finally {
      rawCheck.close()
    }

    // Reopen cleanly after EIO clears -> migrates properly to READY!
    reopened = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    const ledger = reopened.openLedger({ validate, validateUpdate })
    assert.equal(ledger.inspect().presence.state, 'READY')
    assert.equal(ledger.read().payload, 'eio-protected-legacy')
    assert.deepEqual(reopened.blobs.list(), [])
  }

  // Part B (R5 #9): Public 'copy.json' sharing deduplicated doc ID with genuine 'graph/witness'
  //         (and 'copy-state.json' sharing 'graph/state') MUST NOT block migrating the legacy ledger!
  {
    const ws = createTempWorkspace('pi-r5-9-')
    let reopened = null
    t.after(async () => { try { await reopened?.close() } finally { ws.cleanup() } })
    const init = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    await init.close()

    const binding = storageBinding(ws.storageRoot, ws.directory)
    const sqliteFile = path.join(ws.directory, 'workflow.sqlite')
    const doc1 = makeGraphDoc(1, 'shared-doc-legacy-ledger')
    const wBind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const wBody = {
      revision: 1,
      binding: wBind,
      phase: 'COMMITTED',
      digestVersion: 2,
      committed: doc1,
      candidateChecksum: digest(doc1),
    }
    const wDoc = { ...wBody, checksum: digest(wBody) }
    const stateBytes = Buffer.from(JSON.stringify(doc1) + '\n')
    const witnessBytes = Buffer.from(JSON.stringify(wDoc) + '\n')

    const seedDb = new WorkflowDatabase(ws.directory, binding)
    seedDb.put('graph/state', stateBytes, { kind: 'graph', revision: 1 })
    seedDb.put('graph/witness', witnessBytes, { kind: 'witness' })
    // Public copies with IDENTICAL bytes -> SQLite deduplicates to the exact same `doc` IDs!
    seedDb.put('copy.json', witnessBytes, { publicBlob: true })
    seedDb.put('copy-state.json', stateBytes, { publicBlob: true })
    assert.equal(seedDb.info('copy.json').doc, seedDb.info('graph/witness').doc, 'precondition: deduplicated witness doc ID')
    assert.equal(seedDb.info('copy-state.json').doc, seedDb.info('graph/state').doc, 'precondition: deduplicated state doc ID')
    seedDb.close()
    stripOriginColumn(sqliteFile)

    reopened = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    const ledger = reopened.openLedger({ validate, validateUpdate })
    assert.equal(ledger.inspect().presence.state, 'READY', 'genuine legacy graph/witness MUST migrate despite copy.json sharing doc ID')
    assert.equal(ledger.read().payload, 'shared-doc-legacy-ledger')
    // Public copies survive intact while legacy ledger rows are hidden from blobs!
    assert.deepEqual(reopened.blobs.list(), ['copy-state.json', 'copy.json'])
    assert.equal(reopened.blobs.readText('copy.json'), witnessBytes.toString('utf8'))
    assert.equal(reopened.blobs.readText('copy-state.json'), stateBytes.toString('utf8'))
  }
})

// =============================================================================
// 7. P1 #10 — Backup retention preserves healthy legacy generation on transient SQLITE_IOERR
// =============================================================================

test('R5 #10: backup retention aborts cleanly on transient SQLITE_IOERR (errcode=10) during legacy pin derivation without evicting healthy G1', t => {
  const ws = createTempWorkspace('pi-r5-10-')
  const storage = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
  t.after(() => { try { storage.close() } finally { ws.cleanup() } })

  // Capture G1 and strip its `pins` field to simulate a healthy legacy manifest generation!
  storage.db.put('step1.json', Buffer.from('{"step":1}'), { publicBlob: true })
  const g1 = backupWorkflow(storage.db)

  const recoveryDir = path.join(ws.directory, 'recovery')
  const manifestPath = path.join(recoveryDir, 'manifest.json')
  const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
  delete parsed.content.generations[0].pins
  fs.writeFileSync(
    manifestPath,
    JSON.stringify({ content: parsed.content, checksum: sha256(JSON.stringify(parsed.content)) }),
    { mode: 0o600 },
  )

  storage.db.put('step2.json', Buffer.from('{"step":2}'), { publicBlob: true })

  // Inject transient SQLITE_IOERR (primary errcode=10 and extended SQLITE_IOERR_READ=266)
  // during legacy pin derivation (`SELECT DISTINCT i.sha, i.pin, i.size FROM images ...`).
  for (const errcode of [10, 266]) {
    const origPrepare = DatabaseSync.prototype.prepare
    let injected = false
    t.mock.method(DatabaseSync.prototype, 'prepare', function (sql, ...rest) {
      if (!injected && String(sql).includes('FROM images i JOIN layout_images l') && this.location?.()?.includes('.verify-legacy-')) {
        injected = true
        throw Object.assign(new Error('disk I/O error'), { code: 'ERR_SQLITE_ERROR', errcode })
      }
      return origPrepare.call(this, sql, ...rest)
    })

    assert.throws(
      () => backupWorkflow(storage.db),
      err => err?.code === 'ERR_SQLITE_ERROR' && err?.errcode === errcode,
      `transient SQLITE_IOERR (${errcode}) must propagate unmodified, not map to WORKFLOW_BACKUP_BLOCK_CHANGED`,
    )
    t.mock.restoreAll()
    assert.equal(injected, true)

    // Healthy legacy G1 MUST still be present in manifest.json!
    const afterManifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')).content
    assert.equal(afterManifest.generations.length, 1)
    assert.equal(afterManifest.generations[0].id, g1.generation)
  }

  // After transient I/O error clears, G2 capture succeeds and retains BOTH G2 and G1!
  const g2 = backupWorkflow(storage.db)
  assert.equal(g2.retained, 2)
})

// =============================================================================
// 8. P2 #11 & OC R6 #8, #9 — Legacy Windows third spelling, mixed-case & external identity cleanup
// =============================================================================

test('R5 #11 & OC R6 #8, #9: Windows binding discovery finds third spelling C:\\DATA\\WORK, mixed-case (C:\\Data, c:\\data\\work), and cleans leftover legacy external identities', t => {
  const { validate, validateUpdate } = graphValidators()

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

  // Part A (R5 #11): Created as C:\DATA\WORK, disk says C:\Data\Work, caller passes c:\data\work!
  const thirdStorageHash = sha256(JSON.stringify(['C:\\DATA', 'C:\\DATA\\WORK']))
  const thirdWitnessHash = sha256(JSON.stringify({
    directory: 'C:\\DATA\\WORK',
    file: 'C:\\DATA\\WORK\\dynamic-context.json',
    projectRoot: 'C:\\DATA',
  }))
  const thirdWitnessShortHash = sha256(JSON.stringify({
    directory: 'C:\\DATA\\WORK',
    file: 'dynamic-context.json',
    projectRoot: 'C:\\DATA',
  }))

  const storageBindings = legacyStorageBindings('c:\\data', 'c:\\data\\work', 'win32', { realpath: mockRealpath, readdir: mockReaddir })
  assert.ok(storageBindings.includes(thirdStorageHash), 'third spelling C:\\DATA\\WORK storage hash must be discovered')

  const witnessBindings = legacyWitnessBindings('c:\\data', 'c:\\data\\work', 'c:\\data\\work\\dynamic-context.json', 'win32', { realpath: mockRealpath, readdir: mockReaddir })
  assert.ok(witnessBindings.includes(thirdWitnessHash), 'third spelling C:\\DATA\\WORK full-file witness hash must be discovered')
  assert.ok(witnessBindings.includes(thirdWitnessShortHash), 'third spelling C:\\DATA\\WORK basename witness hash must be discovered')

  // End-to-end TrackedGraphStore reopen on third spelling -> READY!
  const backing = new Map()
  const factory = makeInMemoryGraphFactory(backing, 'win32')
  const doc1 = makeGraphDoc(1, 'third-spelling-data')
  const wBody = {
    revision: 1,
    binding: thirdWitnessHash,
    phase: 'COMMITTED',
    digestVersion: 2,
    committed: doc1,
    candidateChecksum: digest(doc1),
  }
  backing.set('c:\\data\\work\\dynamic-context.json', JSON.stringify(doc1))
  backing.set(
    path.win32.join('c:\\data', '.pi', 'workflow-witnesses-v1', thirdWitnessHash, 'witness.json').toLowerCase(),
    JSON.stringify({ ...wBody, checksum: digest(wBody) }),
  )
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
  assert.equal(store.inspect().presence.state, 'READY')
  assert.equal(store.read().payload, 'third-spelling-data')

  // Part B (OC R6 #8): Mixed-case Windows binding (C:\Data, c:\data\work)
  const mixedStorageHash = sha256(JSON.stringify(['C:\\Data', 'c:\\data\\work']))
  const mixedWitnessHash = sha256(JSON.stringify({
    directory: 'c:\\data\\work',
    file: 'dynamic-context.json',
    projectRoot: 'C:\\Data',
  }))
  assert.ok(storageBindings.includes(mixedStorageHash), 'mixed-case (C:\\Data, c:\\data\\work) storage binding must be discovered')
  assert.ok(witnessBindings.includes(mixedWitnessHash), 'mixed-case (C:\\Data, c:\\data\\work) witness binding must be discovered')

  // Part C (OC R6 #9): Interrupted Windows upgrade left BOTH canonical AND legacy external identities ->
  //         next writable open MUST clean up leftover legacy external identity!
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'PiWinExtClean-'))
  t.after(() => { try { fs.rmSync(root, { recursive: true, force: true }) } catch {} })
  const storageRoot = path.join(root, 'Data')
  const directory = path.join(storageRoot, 'Work')
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })

  const rawBinding = sha256(JSON.stringify([storageRoot, directory]))
  const normBinding = storageBinding(storageRoot, directory, 'win32')
  assert.notEqual(rawBinding, normBinding)

  const handle1 = openWorkflowStorage({ projectRoot: storageRoot, storageRoot, directory, storageFormat: 'sqlite', platform: 'win32' })
  handle1.close()
  const canonicalIdPath = path.join(storageRoot, '.pi', 'workflow-sqlite-v1', normBinding)
  const leftoverLegacyIdPath = path.join(storageRoot, '.pi', 'workflow-sqlite-v1', rawBinding)
  assert.equal(fs.existsSync(canonicalIdPath), true)
  // Simulate crash that left legacy external identity alongside canonical external identity
  fs.writeFileSync(leftoverLegacyIdPath, rawBinding + '\n', { mode: 0o600 })

  const handle2 = openWorkflowStorage({ projectRoot: storageRoot, storageRoot, directory, storageFormat: 'sqlite', platform: 'win32' })
  try {
    assert.equal(fs.existsSync(canonicalIdPath), true)
    assert.equal(fs.existsSync(leftoverLegacyIdPath), false, 'leftover legacy external identity MUST be cleaned up even when canonical identity already exists')
  } finally {
    handle2.close()
  }
})

// =============================================================================
// 9. P2 #12-blob, #13 & OC R6 #11 — Special POSIX mode bits (02755, 0000) & zero process.umask mutation
// =============================================================================

test('R5 #12-blob, #13 & OC R6 #11: blob rollback preserves 02755 special bits and 0000 mode with ZERO process.umask() calls (worker-thread safe)', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  const ws = createTempWorkspace('pi-r5-12-13-')
  t.after(ws.cleanup)
  const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

  const specialFile = path.join(ws.directory, 'setgid-tool.sh')
  fs.writeFileSync(specialFile, '#!/bin/sh\necho hi\n')
  fs.chmodSync(specialFile, 0o2755)
  const initialSpecialMode = fs.statSync(specialFile).mode & 0o7777

  const prevUmask = process.umask(0o077)
  // Spawn a concurrent worker thread polling process.umask() while rollback runs!
  const stopSab = new SharedArrayBuffer(8)
  const stopArr = new Int32Array(stopSab) // [0]=stop, [1]=sawWrongUmask
  const workerCode = `
    const { workerData, parentPort } = require('node:worker_threads')
    const stop = new Int32Array(workerData.stopSab)
    let checks = 0
    while (Atomics.load(stop, 0) === 0) {
      const cur = process.umask()
      if (cur !== 0o077) {
        Atomics.store(stop, 1, cur === 0 ? 9999 : cur)
      }
      checks++
    }
    parentPort.postMessage({ checks, sawWrongUmask: Atomics.load(stop, 1) })
  `
  const worker = new Worker(workerCode, { eval: true, workerData: { stopSab } })
  const workerDone = new Promise((resolve, reject) => {
    worker.once('message', resolve)
    worker.once('error', reject)
  })

  // Also spy on process.umask in main thread: rollback MUST NEVER call process.umask!
  let umaskCallsDuringRollback = 0
  const origUmask = process.umask
  t.mock.method(process, 'umask', (...args) => {
    umaskCallsDuringRollback++
    return origUmask.apply(process, args)
  })

  try {
    for (let i = 0; i < 8; i++) {
      assert.throws(
        () => blobs.tx(tx => {
          tx.writeBytes('setgid-tool.sh', Buffer.from(`mutated-${i}`))
          throw new Error('ROLLBACK_SPECIAL_MODE')
        }),
        /ROLLBACK_SPECIAL_MODE/,
      )
    }
  } finally {
    t.mock.restoreAll()
    Atomics.store(stopArr, 0, 1)
    const workerRes = await workerDone
    await worker.terminate()
    process.umask(prevUmask)
    assert.equal(workerRes.sawWrongUmask, 0, `worker thread observed mutated process.umask: ${workerRes.sawWrongUmask}`)
  }

  assert.equal(umaskCallsDuringRollback, 0, 'rollback MUST NEVER call process.umask()')
  assert.equal(fs.readFileSync(specialFile, 'utf8'), '#!/bin/sh\necho hi\n')
  assert.equal(fs.statSync(specialFile).mode & 0o7777, initialSpecialMode, 'special POSIX mode bits (e.g. 02755) must survive rollback under umask 0077')

  // Part B (OC R6 #11): Explicit 0o0000 mode preserved (not turned into 0o600 via `|| 0o600`)!
  const zeroFile = path.join(ws.directory, 'zero-mode.bin')
  fs.writeFileSync(zeroFile, 'zero-orig', { mode: 0o600 })
  const origFstatSync = fs.fstatSync
  const origFchmodSync = fs.fchmodSync
  let fchmodCapturedMode = null
  let fakedZeroCapture = false
  t.mock.method(fs, 'fstatSync', (fd, opts) => {
    const st = origFstatSync(fd, opts)
    if (!fakedZeroCapture && opts?.bigint && st.isFile() && st.size === 9n) {
      fakedZeroCapture = true
      return new Proxy(st, {
        get(target, prop) {
          if (prop === 'mode') return (target.mode & ~0o7777n) // 0o0000 permission bits!
          const v = Reflect.get(target, prop, target)
          return typeof v === 'function' ? v.bind(target) : v
        },
      })
    }
    return st
  })
  const fchmodCapturedModes = []
  t.mock.method(fs, 'fchmodSync', (fd, mode) => {
    fchmodCapturedModes.push(mode)
    return origFchmodSync(fd, mode)
  })
  assert.throws(
    () => blobs.tx(tx => {
      tx.writeBytes('zero-mode.bin', Buffer.from('overwritten'))
      throw new Error('ROLLBACK_ZERO_MODE')
    }),
    /ROLLBACK_ZERO_MODE/,
  )
  t.mock.restoreAll()
  assert.equal(fakedZeroCapture, true)
  assert.equal(fchmodCapturedModes.includes(0), true, '0o0000 mode must be restored as 0 via fchmodSync, NEVER coerced to 0o600')
  assert.equal(fs.statSync(zeroFile).mode & 0o7777, 0, 'zero-mode.bin must retain exact 0o0000 permissions on disk after rollback')
  fs.chmodSync(zeroFile, 0o600)
  assert.equal(fs.readFileSync(zeroFile, 'utf8'), 'zero-orig')
})

// =============================================================================
// 10. P2 #16 & OC R6 #13 — Standalone SqliteFlowJournalStore closes DB on schema / sidecar failure
// =============================================================================

test('R5 #16 & OC R6 #13: standalone SqliteFlowJournalStore closes owned DatabaseSync on SCHEMA_SQL failure AND sidecar lstat EIO', t => {
  // Part A (R5 #16): SCHEMA_SQL failure closes owned DB (isOpen === false)
  {
    const ws = createTempWorkspace('pi-r5-16a-')
    t.after(ws.cleanup)
    const journalDir = path.join(ws.root, 'journal-schema-fail')

    let openedDb = null
    const origExec = DatabaseSync.prototype.exec
    t.mock.method(DatabaseSync.prototype, 'exec', function (sql) {
      if (String(sql).includes('CREATE TABLE IF NOT EXISTS flow_invocation')) {
        openedDb = this
        throw Object.assign(new Error('EIO: schema init failure'), { code: 'EIO' })
      }
      return origExec.call(this, sql)
    })

    assert.throws(
      () => new SqliteFlowJournalStore({ directory: journalDir }),
      { code: 'EIO' },
    )
    t.mock.restoreAll()
    assert.ok(openedDb, 'standalone constructor must have opened a DatabaseSync')
    assert.equal(openedDb.isOpen, false, 'owned DatabaseSync MUST be closed when SCHEMA_SQL throws')
  }

  // Part B (R5 #16): Explicit ownsDb: true with caller-supplied db closes it on SCHEMA_SQL failure
  {
    const memDb = new DatabaseSync(':memory:')
    const origExec = memDb.exec.bind(memDb)
    memDb.exec = sql => {
      if (String(sql).includes('flow_invocation')) {
        throw Object.assign(new Error('SCHEMA_BOOM'), { code: 'SCHEMA_BOOM' })
      }
      return origExec(sql)
    }
    assert.throws(
      () => new SqliteFlowJournalStore({ db: memDb, ownsDb: true }),
      { code: 'SCHEMA_BOOM' },
    )
    assert.equal(memDb.isOpen, false, 'ownsDb: true must close db on SCHEMA_SQL failure')
  }

  // Part C (OC R6 #13): Sidecar fs.lstatSync EIO in openStandaloneJournalDb closes owned DB!
  {
    const ws = createTempWorkspace('pi-r5-16c-')
    t.after(ws.cleanup)
    const journalDir = path.join(ws.root, 'journal-sidecar-eio')

    let openedDb = null
    const origExec = DatabaseSync.prototype.exec
    const origLstat = fs.lstatSync
    t.mock.method(DatabaseSync.prototype, 'exec', function (sql) {
      if (String(sql).includes('journal_mode=WAL')) openedDb = this
      return origExec.call(this, sql)
    })
    t.mock.method(fs, 'lstatSync', (target, opts) => {
      if (String(target).endsWith('flow-journal.sqlite-wal')) {
        throw Object.assign(new Error('EIO: sidecar lstat'), { code: 'EIO' })
      }
      return origLstat(target, opts)
    })

    assert.throws(
      () => new SqliteFlowJournalStore({ directory: journalDir }),
      { code: 'EIO' },
    )
    t.mock.restoreAll()
    assert.ok(openedDb)
    assert.equal(openedDb.isOpen, false, 'owned DatabaseSync MUST be closed when sidecar lstatSync throws EIO')
  }
})

// =============================================================================
// 11. DSH R8 #4 — Legacy Windows marker migration re-reads inside .workflow-open.lock
// =============================================================================

test('DSH R8 #4: legacy Windows marker migration re-reads .workflow-storage-v1 inside .workflow-open.lock and NEVER downgrades concurrent 1.1.0 release to 1.0.0', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'PiWinMarkerRace-'))
  t.after(() => { try { fs.rmSync(root, { recursive: true, force: true }) } catch {} })
  const storageRoot = path.join(root, 'Data')
  const directory = path.join(storageRoot, 'Work')
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })

  const rawBinding = sha256(JSON.stringify([storageRoot, directory]))
  const normBinding = storageBinding(storageRoot, directory, 'win32')
  assert.notEqual(rawBinding, normBinding)

  const markerPath = path.join(directory, '.workflow-storage-v1')
  const rel100 = { workflowCompatibilityEpoch: 1, pluginVersions: { 'unitflow-core': '1.0.0' } }
  const rel110 = { workflowCompatibilityEpoch: 1, pluginVersions: { 'unitflow-core': '1.1.0' } }
  // Seed legacy files-mode release marker (rawBinding + 1.0.0)
  fs.writeFileSync(
    markerPath,
    'files-compatibility-v1\n' + JSON.stringify({ binding: rawBinding, release: rel100 }) + '\n',
    { mode: 0o600 },
  )

  // Intercept acquisition of `.workflow-open.lock` during openWorkflowStorage:
  // right before openWorkflowStorage enters the lock to upgrade rawBinding -> normBinding,
  // a concurrent admitWorkflowRelease() commits 1.1.0!
  const openLockPath = path.join(directory, '.workflow-open.lock')
  const origLstat = fs.lstatSync
  let racedAdmit = false
  t.mock.method(fs, 'lstatSync', (target, opts) => {
    if (!racedAdmit && String(target) === openLockPath) {
      racedAdmit = true
      t.mock.restoreAll()
      admitWorkflowRelease({ projectRoot: storageRoot, storageRoot, directory, platform: 'win32' }, null, rel110)
    }
    return origLstat(target, opts)
  })

  const res = openWorkflowStorage({ projectRoot: storageRoot, storageRoot, directory, storageFormat: 'auto', platform: 'win32' })
  t.mock.restoreAll()
  assert.equal(res, null)
  assert.equal(racedAdmit, true)

  const finalBody = fs.readFileSync(markerPath, 'utf8')
  const finalParsed = JSON.parse(finalBody.slice('files-compatibility-v1\n'.length))
  assert.equal(finalParsed.binding, normBinding)
  assert.deepEqual(finalParsed.release, rel110, 'concurrent 1.1.0 release MUST NOT be downgraded to stale pre-lock 1.0.0!')
})

// =============================================================================
// 12. DSH R8 #6 — Stranded .restore-* hard link reconciliation without weakening nlink security
// =============================================================================

test('DSH R8 #6: stranded .restore-* nlink===2 hard link heals cleanly on reopen once EBUSY clears, while external attacker hard link is STILL rejected', t => {
  const ws = createTempWorkspace('pi-r5-r8-6-')
  const storage = openWorkflowStorage({ ...ws, storageFormat: 'sqlite' })
  t.after(() => { try { storage.close() } finally { ws.cleanup() } })

  storage.db.put('important.txt', Buffer.from('restorable-data'), { publicBlob: true })
  const g1 = backupWorkflow(storage.db)

  const restoreDir = path.join(ws.root, 'restore-ebusy')
  fs.mkdirSync(restoreDir, { recursive: true, mode: 0o700 })
  const destDb = path.join(restoreDir, 'workflow.sqlite')

  // Simulate persistent EBUSY on ALL unlinkSync(.restore-*) attempts during restore!
  const origUnlink = fs.unlinkSync
  let strandedTemp = null
  t.mock.method(fs, 'unlinkSync', target => {
    const s = String(target)
    if (s.includes(`${path.sep}.restore-`)) {
      if (!s.endsWith('-wal') && !s.endsWith('-shm') && !s.endsWith('-journal')) {
        strandedTemp ??= s
      }
      throw Object.assign(new Error('EBUSY: persistent lock on restore staging file'), { code: 'EBUSY' })
    }
    return origUnlink(target)
  })

  assert.throws(
    () => restoreWorkflow(path.join(ws.directory, 'recovery'), destDb, g1.generation),
    { code: 'EBUSY' },
  )
  t.mock.restoreAll()

  assert.ok(strandedTemp && fs.existsSync(strandedTemp), 'stranded .restore-* temp exists after persistent EBUSY')
  assert.equal(fs.statSync(destDb).nlink, 2, 'workflow.sqlite is stranded at nlink === 2')

  // Now EBUSY has cleared -> opening WorkflowDatabase reconciles ONLY the matching .restore-* link!
  const restoredDb = new WorkflowDatabase(restoreDir, storage.binding)
  try {
    assert.equal(restoredDb.read('important.txt').toString('utf8'), 'restorable-data')
    assert.equal(fs.existsSync(strandedTemp), false, 'stranded .restore-* file must be unlinked')
    assert.equal(fs.statSync(destDb).nlink, 1, 'workflow.sqlite must heal back to nlink === 1')
  } finally {
    restoredDb.close()
  }

  // Security check: an unrelated attacker hard link MUST NOT be unlinked and MUST STILL fail!
  const attackerLink = path.join(restoreDir, 'attacker-hardlink.db')
  fs.linkSync(destDb, attackerLink)
  assert.equal(fs.statSync(destDb).nlink, 2)
  assert.equal(reconcileStrandedRestoreHardLinks(restoreDir, destDb), false)
  assert.equal(fs.existsSync(attackerLink), true)
  assert.throws(() => new WorkflowDatabase(restoreDir, storage.binding), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
})

// =============================================================================
// 13. DSH R8 #7, #8 & OC R6 #7 — Ledger persistence ordering (ENOSPC), *.sqlite* parity, CI Linux alias
// =============================================================================

test('DSH R8 #7, #8 & OC R6 #7: ENOSPC staging manifest leaves no stale process-local reservation, *.sqlite3 rejected, and CI-aliased AUDIT.JSON blocked', async t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A (DSH R8 #7): ENOSPC writing .workflow-ledgers-*.tmp leaves ZERO stale in-memory reservation!
  {
    const ws = createTempWorkspace('pi-r5-r8-7-')
    t.after(ws.cleanup)
    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

    const ledgerStore = new FileGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'ephemeral.json',
      validator: validate,
      updateValidator: validateUpdate,
    })
    const origWriteFileSync = fs.writeFileSync
    const origOpenSync = fs.openSync
    const manifestTmpFds = new Set()
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpenSync(target, flags, mode)
      if (String(target).includes('.workflow-ledgers-')) manifestTmpFds.add(fd)
      return fd
    })
    t.mock.method(fs, 'writeFileSync', (target, data, opts) => {
      if (typeof target === 'number' && manifestTmpFds.has(target)) {
        throw Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' })
      }
      return origWriteFileSync(target, data, opts)
    })

    assert.throws(() => ledgerStore.compareAndSwap(0, () => makeGraphDoc(1, 'never-persisted')), { code: 'ENOSPC' })
    t.mock.restoreAll()

    assert.equal(fs.existsSync(path.join(ws.directory, 'ephemeral.json')), false)
    assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-ledgers.json')), false)
    assert.equal(isReservedLedgerFile(ws.directory, 'ephemeral.json', ws.storageRoot), false, 'ENOSPC must leave NO stale process-local reservation')
    blobs.writeBytes('ephemeral.json', Buffer.from('public-ok'))
    assert.equal(blobs.readText('ephemeral.json'), 'public-ok')
  }

  // Part B (DSH R8 #8): cache.sqlite3 / all *.sqlite* rejected identically in ledger & physical layers
  {
    const ws = createTempWorkspace('pi-r5-r8-8-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })
    for (const bad of ['cache.sqlite3', 'state.sqlite', 'foo.sqlite3-wal', 'bar.sqlite-shm']) {
      assert.equal(isReservedLedgerFileName(bad), true, `${bad} must be reserved ledger filename`)
      assert.equal(isReservedPhysicalStorageKey(bad), true, `${bad} must be reserved physical storage key`)
      assert.throws(() => adapter.openLedger({ validate, validateUpdate, fileName: bad }), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    }
  }

  // Part C (OC R6 #7): Case-insensitive Linux alias AUDIT.JSON blocked when audit.json committed
  {
    const ws = createTempWorkspace('pi-r5-oc-7-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })
    const audit = adapter.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
    audit.compareAndSwap(0, () => makeGraphDoc(1, 'audit-data'))

    // Simulate case-folding Linux alias where 'AUDIT.JSON' and 'audit.json' have same (dev, ino)
    const lowerAudit = path.join(ws.directory, 'audit.json')
    const upperAudit = path.join(ws.directory, 'AUDIT.JSON')
    const origLstat = fs.lstatSync
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(String(p) === upperAudit ? lowerAudit : p, opts))
    assert.equal(isReservedLedgerFile(ws.directory, 'AUDIT.JSON', ws.storageRoot), true)
    assert.throws(() => adapter.blobs.writeBytes('AUDIT.JSON', Buffer.from('overwrite')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    t.mock.restoreAll()
  }
})

// =============================================================================
// 14. DSH R8 #10 & #11 — SQLite evidence under tombstoned physical parent + `{}` options parity
// =============================================================================

test('DSH R8 #10 & #11: SQLite evidence verifies prior/child under EBUSY-surviving tombstoned physical parent AND honors empty `{}` options', async t => {
  const ws = createTempWorkspace('pi-r5-r8-10-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const priorPath = path.join(ws.directory, 'prior')
  fs.writeFileSync(priorPath, 'physical-file-prior', { mode: 0o600 })

  // Commit deletion of 'prior' + creation of 'prior/child' while post-commit unlink(prior) throws EBUSY!
  const origUnlink = fs.unlinkSync
  let blockedUnlink = false
  t.mock.method(fs, 'unlinkSync', target => {
    if (String(target) === priorPath) {
      blockedUnlink = true
      throw Object.assign(new Error('EBUSY: locked physical prior'), { code: 'EBUSY' })
    }
    return origUnlink(target)
  })
  let childRef = null
  assert.throws(
    () => adapter.blobs.tx(() => {
      adapter.blobs.delete('prior')
      childRef = adapter.blobs.writeBytes('prior/child', Buffer.from('virtual-child-bytes'))
    }),
    { code: 'EBUSY' },
  )
  t.mock.restoreAll()
  assert.equal(blockedUnlink, true)
  assert.equal(fs.existsSync(priorPath), true, 'physical regular file `prior` still sits on disk after EBUSY')
  assert.equal(adapter.blobs.readText('prior/child'), 'virtual-child-bytes')

  // evidence.verify, evidence.current, and evidence.readText MUST work for prior/child
  // AND `{}` / `{ maxBytes: undefined }` options MUST NOT throw ARTIFACT_BYTE_POLICY_INVALID!
  const proof1 = adapter.evidence.verify('ledger', { ref: 'prior/child', sha256: childRef.sha256 }, undefined, {})
  assert.equal(proof1.sha256, childRef.sha256)
  const proof2 = adapter.evidence.verify('ledger', { ref: 'prior/child', sha256: childRef.sha256 }, undefined, { maxBytes: undefined })
  assert.equal(proof2.sha256, childRef.sha256)
  const cur = adapter.evidence.current('ledger', { ref: 'prior/child', sha256: childRef.sha256 }, undefined, {})
  assert.equal(cur.status, 'UNCHANGED')
  const missingCur = adapter.evidence.current('ledger', { ref: 'prior/missing', sha256: childRef.sha256 }, undefined, {})
  assert.equal(missingCur.status, 'MISSING')
  assert.equal(adapter.evidence.readText('ledger', 'prior/child'), 'virtual-child-bytes')
  assert.throws(
    () => adapter.evidence.verify('ledger', { ref: 'prior/child', sha256: childRef.sha256 }, undefined, { maxBytes: 0 }),
    { code: 'ARTIFACT_BYTE_POLICY_INVALID' },
  )
})

// =============================================================================
// 15. DSH R8 #12, #13 & OC R6 #12 — Proxy valueOf / Symbol.dispose & journal tx close()
// =============================================================================

test('DSH R8 #12, #13 & OC R6 #12: guarded DB proxies block valueOf() and Symbol.dispose escapes AND journal blocks tx.close() / journal.close() in tx', async t => {
  const ws = createTempWorkspace('pi-r5-r8-12-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const db = adapter._storage.db
  db.transaction(tx => {
    assert.equal(tx.valueOf(), tx, 'tx.valueOf() must return proxy, NEVER raw WorkflowDatabase')
    assert.equal(tx.db.valueOf(), tx.db, 'tx.db.valueOf() must return proxy, NEVER raw DatabaseSync')
    assert.throws(() => tx.db.valueOf().close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => tx.valueOf().close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => tx.valueOf().db.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => tx.db[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => tx.db[Symbol.asyncDispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => tx[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => tx[Symbol.asyncDispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    const stmt = tx.prepare('SELECT 1 AS n')
    assert.equal(stmt.valueOf(), stmt)
    assert.throws(() => stmt[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
  })
  assert.equal(db.db.isOpen, true, 'DB must remain open after blocked proxy escapes')

  // Standalone & shared journal transaction close() guards
  const standaloneDir = path.join(ws.root, 'standalone-j')
  const standalone = new SqliteFlowJournalStore({ directory: standaloneDir })
  t.after(() => standalone.close())
  const shared = adapter.openJournal()

  for (const journal of [shared, standalone]) {
    journal.tx(tx => {
      assert.equal(tx.valueOf(), tx)
      assert.throws(() => tx.close(), { code: 'FLOW_ASYNC_TRANSACTION' })
      assert.throws(() => tx.valueOf().close(), { code: 'FLOW_ASYNC_TRANSACTION' })
      assert.throws(() => tx[Symbol.dispose](), { code: 'FLOW_ASYNC_TRANSACTION' })
      assert.throws(() => tx[Symbol.asyncDispose](), { code: 'FLOW_ASYNC_TRANSACTION' })
      assert.throws(() => journal.close(), { code: 'FLOW_ASYNC_TRANSACTION' })
    })
  }
  assert.equal(db.db.isOpen, true)
})

// =============================================================================
// 16. OC R6 #1 & #3 — Transient EIO in graph-presence.mjs & auto-storage named witness discovery
// =============================================================================

test('OC R6 #1 & #3: transient EIO in graph-presence never authorizes downgrade AND auto-storage stays in files mode when named witness survives', async t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A (OC R6 #1): Transient EIO reading live rev-2 graph propagates EIO from
  //         inspect(), recoveryPlan(), AND restore() — NEVER downgrading rev 2 -> rev 1!
  {
    const ws = createTempWorkspace('pi-r5-oc-1-')
    t.after(ws.cleanup)
    const store = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    store.compareAndSwap(0, () => makeGraphDoc(1, 'rev-1'))
    const rev1WitnessChecksum = store.inspect().presence.witnessChecksum
    store.compareAndSwap(1, () => makeGraphDoc(2, 'rev-2-live'))
    const rev2WitnessChecksum = store.inspect().presence.witnessChecksum
    assert.ok(rev1WitnessChecksum && rev2WitnessChecksum)

    const graphFile = path.join(ws.directory, 'dynamic-context.json')
    const origOpen = fs.openSync
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      if (String(target) === graphFile) {
        throw Object.assign(new Error('EIO: transient read error on live graph'), { code: 'EIO' })
      }
      return origOpen(target, flags, mode)
    })

    assert.throws(() => store.inspect(), { code: 'EIO' })
    assert.throws(() => store.recoveryPlan(), { code: 'EIO' })
    assert.throws(() => store.restore(rev2WitnessChecksum), { code: 'EIO' })
    t.mock.restoreAll()

    assert.equal(store.inspect().presence.state, 'READY')
    assert.equal(store.read().revision, 2)
    assert.equal(store.read().payload, 'rev-2-live')
  }

  // Part B (OC R6 #3): Lost workflow dir with surviving named-ledger witness stays in files mode under storageFormat='auto'!
  {
    const ws = createTempWorkspace('pi-r5-oc-3-')
    t.after(ws.cleanup)
    const adapter1 = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const audit = adapter1.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
    audit.compareAndSwap(0, () => makeGraphDoc(1, 'recoverable-named-ledger'))
    await adapter1.close()

    // Wipe the entire workflow directory (losing audit.json & .workflow-ledgers.json!),
    // leaving ONLY `<storageRoot>/.pi/workflow-witnesses-v1/<hash>/witness.json`!
    fs.rmSync(ws.directory, { recursive: true, force: true })
    fs.mkdirSync(ws.directory, { recursive: true, mode: 0o700 })
    assert.deepEqual(fs.readdirSync(ws.directory), [])

    // Opening with storageFormat='auto' MUST discover the named witness and stay in files mode (return null)!
    const selected = openWorkflowStorage({ ...ws, storageFormat: 'auto' })
    assert.equal(selected, null, 'surviving named witness must keep storageFormat=auto in files mode')
    assert.equal(fs.existsSync(path.join(ws.directory, 'workflow.sqlite')), false)

    // And the named ledger is cleanly detected as BOTH_GRAPHS_LOST and restorable!
    const adapter2 = createPiStorageAdapter({ ...ws, storageFormat: 'auto' })
    t.after(async () => { await adapter2.close() })
    const audit2 = adapter2.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
    const plan = audit2.recoveryPlan()
    assert.equal(plan.state, 'BOTH_GRAPHS_LOST')
    assert.equal(plan.canRestore, true)
    const restored = audit2.restore(plan.expectedWitnessChecksum)
    assert.equal(restored.restored, true)
    assert.equal(audit2.read().payload, 'recoverable-named-ledger')
  }
})
