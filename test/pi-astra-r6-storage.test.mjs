// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 6 Storage, Seqlock, Witness,
 * Per-Directory Case-Sensitivity, and Journal-Close Fixes (#1, #2, #3, #4, #5, #8, #12)
 * plus cross-pollinated DSH Round 9 (#3, #7, #9, #17) and OpenCode Round 7 (#1, #2, #4, #8, #10) invariants.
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
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import { sha256 } from '../adapter/workflow-database.mjs'
import {
  directoryBinding,
  legacyWitnessBindings,
  openWorkflowStorage,
  witnessBinding,
} from '../adapter/workflow-io.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  FileGraphStore,
  isReservedLedgerFile,
  readBlobsTxEpoch,
} from '../platform/store.mjs'

function createTempWorkspace(prefix = 'pi-r6-storage-') {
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

// =============================================================================
// 1. P1 #1 — Losing named-ledger CAS vs exclusive blob AND pre-publish ENOSPC
// =============================================================================

test('R6 #1A: losing named-ledger compareAndSwapPrepared NEVER leaves PREPARED witness that makes exclusive public blob winner unreadable', async t => {
  const { validate, validateUpdate } = graphValidators()

  // Subcase 1: Concurrent worker writes exclusive public blob before .blobs-tx.lock is acquired
  {
    const ws = createTempWorkspace('pi-r6-1a-worker-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const namedLedger = adapter.openLedger({ validate, validateUpdate, fileName: 'contested.json' })
    const witnessBind = witnessBinding(ws.storageRoot, ws.directory, 'contested.json')
    const witnessFile = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', witnessBind, 'witness.json')
    const scopeFile = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', witnessBind, 'scope.json')

    const syncSab = new SharedArrayBuffer(16)
    const syncArr = new Int32Array(syncSab)
    const workerCode = `
      const { workerData, parentPort } = require('node:worker_threads')
      ;(async () => {
        const { createPiBlobStore } = await import(workerData.blobStoreUrl)
        const blobs = createPiBlobStore({ directory: workerData.directory, storageRoot: workerData.storageRoot })
        const sync = new Int32Array(workerData.syncSab)
        Atomics.wait(sync, 0, 0, 10000)
        try {
          const res = blobs.writeBytes('contested.json', Buffer.from('exclusive-public-winner'), { exclusive: true })
          parentPort.postMessage({ ok: true, sha256: res.sha256 })
        } catch (err) {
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
    const workerDone = new Promise((resolve, reject) => {
      worker.once('message', resolve)
      worker.once('error', reject)
    })

    let prepareCallbackCalled = false
    assert.throws(
      () => namedLedger.compareAndSwapPrepared(
        0,
        prev => {
          assert.equal(prev, null)
          Atomics.store(syncArr, 0, 1)
          Atomics.notify(syncArr, 0, 1)
          Atomics.wait(syncArr, 1, 0, 10000)
          return makeGraphDoc(1, 'ledger-loser')
        },
        () => { prepareCallbackCalled = true },
      ),
      { code: 'CAS_CONFLICT' },
    )
    const workerRes = await workerDone
    await worker.terminate()

    assert.equal(workerRes.ok, true, `exclusive public blob write must succeed: ${JSON.stringify(workerRes)}`)
    assert.equal(prepareCallbackCalled, false, 'prepare() must NOT run after exclusive blob already won')
    assert.equal(fs.existsSync(witnessFile), false, 'losing ledger MUST NOT leave PREPARED witness behind')
    assert.equal(fs.existsSync(scopeFile), false, 'losing ledger MUST NOT leave witness scope.json behind')
    assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-ledgers.json')), false)
    assert.equal(isReservedLedgerFile(ws.directory, 'contested.json', ws.storageRoot), false)
    // Winner remains 100% readable through public blobs (NEVER WORKFLOW_STORAGE_RESERVED_PATH)!
    assert.equal(adapter.blobs.readText('contested.json'), 'exclusive-public-winner')
  }

  // Subcase 2: Even if an external raw writer creates target AFTER prepare() wrote
  //            the rev-1 PREPARED witness and BEFORE publishExclusiveFile,
  //            onPrePublishAbort cleans up the rev-1 PREPARED witness so winner stays readable!
  {
    const ws = createTempWorkspace('pi-r6-1a-late-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const namedLedger = adapter.openLedger({ validate, validateUpdate, fileName: 'late-race.json' })
    const targetPath = path.join(ws.directory, 'late-race.json')
    const witnessBind = witnessBinding(ws.storageRoot, ws.directory, 'late-race.json')
    const witnessFile = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', witnessBind, 'witness.json')
    const scopeFile = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', witnessBind, 'scope.json')

    const origLinkSync = fs.linkSync
    let injectedLateWinner = false
    t.mock.method(fs, 'linkSync', (src, dst) => {
      if (!injectedLateWinner && String(dst) === targetPath) {
        injectedLateWinner = true
        // At this point prepare() ALREADY wrote witness.json!
        assert.equal(fs.existsSync(witnessFile), true, 'precondition: PREPARED witness exists before publish')
        fs.writeFileSync(targetPath, 'late-external-winner', { mode: 0o600 })
      }
      return origLinkSync(src, dst)
    })

    assert.throws(
      () => namedLedger.compareAndSwapPrepared(0, () => makeGraphDoc(1, 'loser'), () => {}),
      { code: 'CAS_CONFLICT' },
    )
    t.mock.restoreAll()

    assert.equal(injectedLateWinner, true)
    assert.equal(fs.existsSync(witnessFile), false, 'onPrePublishAbort must remove rev-1 PREPARED witness on EEXIST')
    assert.equal(fs.existsSync(scopeFile), false, 'onPrePublishAbort must remove scope.json on EEXIST')
    assert.equal(isReservedLedgerFile(ws.directory, 'late-race.json', ws.storageRoot), false)
    assert.equal(adapter.blobs.readText('late-race.json'), 'late-external-winner')
  }
})

test('R6 #1B: ENOSPC before manifest staging OR post-PREPARED pre-publish ENOSPC NEVER strands first-ever ledger at COMMIT_REQUIRES_RECONCILIATION', async t => {
  const { validate, validateUpdate } = graphValidators()

  // Subcase 1: ENOSPC during .workflow-ledgers-*.tmp staging on first-ever named ledger
  {
    const ws = createTempWorkspace('pi-r6-1b-manifest-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const ledger = adapter.openLedger({ validate, validateUpdate, fileName: 'fresh.json' })
    const witnessBind = witnessBinding(ws.storageRoot, ws.directory, 'fresh.json')
    const witnessFile = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', witnessBind, 'witness.json')

    const origOpen = fs.openSync
    const origWrite = fs.writeFileSync
    const manifestTmpFds = new Set()
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpen(target, flags, mode)
      if (String(target).includes('.workflow-ledgers-')) manifestTmpFds.add(fd)
      return fd
    })
    t.mock.method(fs, 'writeFileSync', (target, data, opts) => {
      if (typeof target === 'number' && manifestTmpFds.has(target)) {
        throw Object.assign(new Error('ENOSPC: no space left staging ledger manifest'), { code: 'ENOSPC' })
      }
      return origWrite(target, data, opts)
    })

    assert.throws(() => ledger.compareAndSwap(0, () => makeGraphDoc(1, 'never-committed')), { code: 'ENOSPC' })
    t.mock.restoreAll()

    assert.equal(fs.existsSync(witnessFile), false, 'pre-manifest ENOSPC must leave NO PREPARED witness')
    assert.equal(ledger.inspect().presence.state, 'NEVER_CREATED', 'must stay NEVER_CREATED, not COMMIT_REQUIRES_RECONCILIATION')

    // Reopen fresh adapter after disk space frees up -> commits cleanly!
    const adapter2 = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { await adapter2.close() })
    const ledger2 = adapter2.openLedger({ validate, validateUpdate, fileName: 'fresh.json' })
    assert.equal(ledger2.inspect().presence.state, 'NEVER_CREATED')
    const committed = ledger2.compareAndSwap(0, () => makeGraphDoc(1, 'recovered-after-enospc'))
    assert.equal(committed.payload, 'recovered-after-enospc')
    assert.equal(ledger2.inspect().presence.state, 'READY')
  }

  // Subcase 2: ENOSPC AFTER prepare() wrote rev-1 PREPARED witness (during beginBlobsTxEpoch)
  //            on first-ever default ledger -> onPrePublishAbort removes rev-1 PREPARED witness!
  {
    const ws = createTempWorkspace('pi-r6-1b-epoch-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const ledger = adapter.openLedger({ validate, validateUpdate })
    const witnessBind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const witnessFile = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', witnessBind, 'witness.json')

    const origOpen = fs.openSync
    let witnessExistedAtEnospc = false
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      if (String(target).includes('.blobs-tx.epoch-')) {
        witnessExistedAtEnospc = fs.existsSync(witnessFile)
        throw Object.assign(new Error('ENOSPC: no space left writing epoch'), { code: 'ENOSPC' })
      }
      return origOpen(target, flags, mode)
    })

    assert.throws(() => ledger.compareAndSwap(0, () => makeGraphDoc(1, 'first-enospc')), { code: 'ENOSPC' })
    t.mock.restoreAll()

    assert.equal(witnessExistedAtEnospc, true, 'precondition: PREPARED witness was written before epoch ENOSPC')
    assert.equal(fs.existsSync(witnessFile), false, 'onPrePublishAbort must remove rev-1 PREPARED witness when target unpublished')
    assert.equal(ledger.inspect().presence.state, 'NEVER_CREATED')
    // Same live ledger handle can still commit immediately once space returns (witness.directoryIdentity intact)!
    const committed = ledger.compareAndSwap(0, () => makeGraphDoc(1, 'live-handle-retry-ok'))
    assert.equal(committed.payload, 'live-handle-retry-ok')
    assert.equal(ledger.inspect().presence.state, 'READY')
  }

  // Subcase 3: Post-publish failure (AFTER targetPublished === true!) MUST KEEP PREPARED witness for reconciliation!
  {
    const ws = createTempWorkspace('pi-r6-1b-postpub-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const ledger = adapter.openLedger({ validate, validateUpdate, fileName: 'published.json' })
    const origRename = fs.renameSync
    let failedManifestRename = false
    t.mock.method(fs, 'renameSync', (from, to) => {
      if (!failedManifestRename && String(to).endsWith('.workflow-ledgers.json')) {
        failedManifestRename = true
        throw Object.assign(new Error('ENOSPC: manifest rename after publish'), { code: 'ENOSPC' })
      }
      return origRename(from, to)
    })

    assert.throws(() => ledger.compareAndSwap(0, () => makeGraphDoc(1, 'already-published')), { code: 'ENOSPC' })
    t.mock.restoreAll()

    assert.equal(failedManifestRename, true)
    // Target WAS published -> witness MUST remain and reconcile cleanly to READY!
    assert.equal(ledger.inspect().presence.state, 'READY')
    assert.equal(ledger.read().payload, 'already-published')
  }
})

// =============================================================================
// 2. P1 #2 & DSH R9 P1 #3 — Failed rollback keeps epoch ODD; all readers & writers fail closed
// =============================================================================

test('R6 #2 & DSH R9 P1 #3: failed rollback keeps .blobs-tx.epoch ODD so read-only readers, writable readers, and standalone writers ALL fail closed instead of certifying draft bytes', async t => {
  const { validate, validateUpdate } = graphValidators()
  const ws = createTempWorkspace('pi-r6-2-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const writer = adapter.blobs
  const roReader = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
  const rwReader = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
  const ledger = adapter.openLedger({ validate, validateUpdate })

  writer.writeBytes('doc.txt', Buffer.from('old'))
  const initialEpoch = readBlobsTxEpoch(ws.directory)
  assert.ok(initialEpoch && initialEpoch.seq % 2 === 0, 'precondition: even epoch after clean seed')

  // Inject ENOSPC on the rollback restore write (after tx writes 'draft' and throws)
  const origWriteFileSync = fs.writeFileSync
  let failRollbackRestore = false
  t.mock.method(fs, 'writeFileSync', (target, data, opts) => {
    if (failRollbackRestore && typeof target === 'number' && Buffer.isBuffer(data) && data.toString('utf8') === 'old') {
      throw Object.assign(new Error('ENOSPC: rollback restore failed'), { code: 'ENOSPC' })
    }
    return origWriteFileSync(target, data, opts)
  })

  assert.throws(
    () => writer.tx(tx => {
      tx.writeBytes('doc.txt', Buffer.from('draft'))
      failRollbackRestore = true
      throw new Error('TX_ABORT_BEFORE_ENOSPC_ROLLBACK')
    }),
    err => err instanceof AggregateError && err.errors.some(e => e?.code === 'ENOSPC'),
  )
  t.mock.restoreAll()

  // Uncommitted 'draft' is stranded on disk, and `.blobs-tx.epoch` MUST REMAIN ODD!
  assert.equal(fs.readFileSync(path.join(ws.directory, 'doc.txt'), 'utf8'), 'draft')
  const strandedEpoch = readBlobsTxEpoch(ws.directory)
  assert.ok(strandedEpoch, 'epoch file must exist')
  assert.equal(strandedEpoch.seq % 2, 1, `failed rollback MUST keep epoch ODD, got seq=${strandedEpoch.seq}`)
  assert.equal(strandedEpoch.state, 'rollback_failed')

  // 1) Read-only (EROFS) reader MUST fail closed immediately with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION (Pi R13 #7; NEVER return 'draft'!)
  const lockPath = path.join(ws.directory, '.blobs-tx.lock')
  const origOpenSync = fs.openSync
  t.mock.method(fs, 'openSync', (target, flags, mode) => {
    if (String(target) === lockPath) {
      throw Object.assign(new Error('EROFS: read-only file system'), { code: 'EROFS' })
    }
    return origOpenSync(target, flags, mode)
  })
  assert.throws(() => roReader.readText('doc.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  t.mock.restoreAll()

  // 2) Writable reader MUST fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION (NEVER return 'draft'!)
  assert.throws(() => rwReader.readText('doc.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => rwReader.exists('doc.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  assert.throws(() => adapter.evidence.readText('ledger', 'doc.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })

  // 3) Unrelated standalone writable mutator AND ledger commit MUST ALSO fail closed
  //    and NEVER advance the stranded odd epoch to even!
  assert.throws(
    () => writer.writeBytes('unrelated.txt', Buffer.from('should-fail')),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
  )
  assert.throws(
    () => writer.tx(tx => tx.writeBytes('unrelated2.txt', Buffer.from('nope'))),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
  )
  assert.throws(
    () => ledger.compareAndSwap(0, () => makeGraphDoc(1, 'blocked-by-odd-epoch')),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
  )
  assert.equal(fs.existsSync(path.join(ws.directory, 'unrelated.txt')), false)
  assert.equal(readBlobsTxEpoch(ws.directory).seq, strandedEpoch.seq, 'epoch MUST remain ODD after rejected writes')

  // 4) Even if global ENOSPC also prevented writing state='rollback_failed', epoch STILL remains ODD!
  const ws2 = createTempWorkspace('pi-r6-2-global-enospc-')
  t.after(ws2.cleanup)
  const writer2 = createPiBlobStore({ directory: ws2.directory, storageRoot: ws2.storageRoot })
  writer2.writeBytes('doc.txt', Buffer.from('old'))
  let globalEnospc = false
  const origOpen2 = fs.openSync
  t.mock.method(fs, 'openSync', (target, flags, mode) => {
    if (globalEnospc && (String(target).includes('.tmp-') || String(target).includes('.blobs-tx.epoch-'))) {
      throw Object.assign(new Error('ENOSPC: disk completely full'), { code: 'ENOSPC' })
    }
    return origOpen2(target, flags, mode)
  })
  assert.throws(
    () => writer2.tx(tx => {
      tx.writeBytes('doc.txt', Buffer.from('draft'))
      globalEnospc = true
      throw new Error('ABORT_GLOBAL_ENOSPC')
    }),
    err => err instanceof AggregateError,
  )
  t.mock.restoreAll()
  assert.equal(readBlobsTxEpoch(ws2.directory).seq % 2, 1, 'epoch MUST remain ODD even under global ENOSPC')
  assert.throws(() => writer2.readText('doc.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
})

// =============================================================================
// 3. P1 #3 & P1 #4 — Hard-linked entries on CS FS & CI root with CS child dir
// =============================================================================

test('R6 #3: rollback on case-sensitive FS NEVER merges hard-linked directory entries (report & REPORT both restored to old)', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const ws = createTempWorkspace('pi-r6-3-')
  t.after(ws.cleanup)

  const lowerPath = path.join(ws.directory, 'report')
  const upperPath = path.join(ws.directory, 'REPORT')
  fs.writeFileSync(lowerPath, 'old', { mode: 0o600 })
  try {
    fs.linkSync(lowerPath, upperPath)
  } catch (err) {
    if (err?.code === 'EEXIST') {
      // Case-insensitive host filesystem — skip hard-link-collision precondition cleanly only if impossible.
      assert.fail('Test requires a case-sensitive temp directory')
    }
    throw err
  }
  const stLower = fs.lstatSync(lowerPath, { bigint: true })
  const stUpper = fs.lstatSync(upperPath, { bigint: true })
  assert.equal(stLower.ino, stUpper.ino, 'precondition: report and REPORT share the exact same inode')
  assert.equal(stLower.nlink, 2n, 'precondition: nlink === 2')

  const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

  // Replace report -> "A", REPORT -> "B", then abort -> BOTH MUST restore to "old"!
  assert.throws(
    () => blobs.tx(tx => {
      tx.writeBytes('report', Buffer.from('A'))
      tx.writeBytes('REPORT', Buffer.from('B'))
      assert.equal(tx.readText('report'), 'A')
      assert.equal(tx.readText('REPORT'), 'B')
      throw new Error('ABORT_HARDLINK_REPLACE')
    }),
    /ABORT_HARDLINK_REPLACE/,
  )
  assert.equal(fs.readFileSync(lowerPath, 'utf8'), 'old', 'report MUST be restored to old')
  assert.equal(fs.readFileSync(upperPath, 'utf8'), 'old', 'REPORT MUST ALSO be restored to old (not left as B!)')

  // Also test nested delete of hard-linked entries: outer deletes report, child deletes REPORT, outer aborts -> BOTH restored!
  fs.unlinkSync(upperPath)
  fs.linkSync(lowerPath, upperPath)
  assert.equal(fs.lstatSync(lowerPath, { bigint: true }).ino, fs.lstatSync(upperPath, { bigint: true }).ino)

  assert.throws(
    () => blobs.tx(outer => {
      outer.delete('report')
      outer.tx(child => {
        child.delete('REPORT')
      })
      throw new Error('ABORT_HARDLINK_DELETE')
    }),
    /ABORT_HARDLINK_DELETE/,
  )
  assert.equal(fs.readFileSync(lowerPath, 'utf8'), 'old', 'deleted hard-link report MUST be restored')
  assert.equal(fs.readFileSync(upperPath, 'utf8'), 'old', 'deleted hard-link REPORT MUST ALSO be restored')
})

test('R6 #4: per-parent-directory case sensitivity isolates CI root from CS child dir (sub/a & sub/A BOTH restored) AND CS root from CI child dir', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  // Part A: Case-insensitive ROOT with case-sensitive CHILD dir `sub` containing `a` and `A`
  {
    const ws = createTempWorkspace('pi-r6-4a-')
    t.after(ws.cleanup)

    const subDir = path.join(ws.directory, 'sub')
    fs.mkdirSync(subDir, { mode: 0o700 })
    const lowerA = path.join(subDir, 'a')
    const upperA = path.join(subDir, 'A')
    fs.writeFileSync(lowerA, 'lower-a', { mode: 0o600 })
    fs.writeFileSync(upperA, 'upper-A', { mode: 0o600 })
    assert.notEqual(
      fs.lstatSync(lowerA, { bigint: true }).ino,
      fs.lstatSync(upperA, { bigint: true }).ino,
      'precondition: sub/a and sub/A have distinct inodes in CS child dir',
    )

    // Simulate case-insensitive ROOT directory (folding any direct child of ws.directory
    // such as `.BLOBS-TX.LOCK` -> `.blobs-tx.lock` and `SUB` -> `sub`), while leaving
    // `ws.directory/sub` completely case-sensitive!
    const rootLock = path.join(ws.directory, '.blobs-tx.lock')
    const origLstat = fs.lstatSync
    const mapRootOnly = p => {
      const s = String(p)
      if (path.dirname(s) === ws.directory) {
        const base = path.basename(s)
        if (base.toLowerCase() === '.blobs-tx.lock') return rootLock
        if (base.toLowerCase() === 'sub') return subDir
      }
      return p
    }
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapRootOnly(p), opts))

    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
    assert.throws(
      () => blobs.tx(outer => {
        outer.delete('sub/a')
        outer.tx(child => {
          child.delete('sub/A')
        })
        assert.equal(fs.existsSync(lowerA), false)
        assert.equal(fs.existsSync(upperA), false)
        throw new Error('ABORT_CI_ROOT_CS_CHILD')
      }),
      /ABORT_CI_ROOT_CS_CHILD/,
    )
    t.mock.restoreAll()

    assert.equal(fs.readFileSync(lowerA, 'utf8'), 'lower-a', 'sub/a MUST be restored')
    assert.equal(fs.readFileSync(upperA, 'utf8'), 'upper-A', 'sub/A MUST ALSO be restored despite CI root!')
  }

  // Part B: Case-sensitive ROOT with case-insensitive CHILD dir `ci` (outer writes ci/Receipt,
  //         nested deletes ci/receipt, outer aborts -> uncommitted ci/Receipt MUST NOT resurrect!)
  {
    const ws = createTempWorkspace('pi-r6-4b-')
    t.after(ws.cleanup)

    const ciDir = path.join(ws.directory, 'ci')
    fs.mkdirSync(ciDir, { mode: 0o700 })
    const upperReceipt = path.join(ciDir, 'Receipt')
    const lowerReceipt = path.join(ciDir, 'receipt')
    const mapCiChild = p => (String(p) === lowerReceipt ? upperReceipt : p)

    const origLstat = fs.lstatSync
    const origOpen = fs.openSync
    const origRename = fs.renameSync
    const origRealpath = fs.realpathSync
    const origUnlink = fs.unlinkSync
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapCiChild(p), opts))
    t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapCiChild(p), flags, mode))
    t.mock.method(fs, 'renameSync', (from, to) => origRename(mapCiChild(from), mapCiChild(to)))
    t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(mapCiChild(p), opts))
    t.mock.method(fs, 'unlinkSync', p => origUnlink(mapCiChild(p)))

    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
    assert.throws(
      () => blobs.tx(outer => {
        outer.writeBytes('ci/Receipt', Buffer.from('outer-uncommitted'))
        outer.tx(child => {
          child.delete('ci/receipt')
        })
        throw new Error('ABORT_CS_ROOT_CI_CHILD')
      }),
      /ABORT_CS_ROOT_CI_CHILD/,
    )
    t.mock.restoreAll()

    assert.equal(fs.existsSync(upperReceipt), false, 'CI child dir alias must NOT resurrect uncommitted bytes')
    assert.equal(fs.existsSync(lowerReceipt), false)
  }
})

// =============================================================================
// 4. P1 #5 & P2 #8 — Witness enumeration EIO propagation & sibling session isolation
// =============================================================================

test('R6 #5: 3x EIO on witness-dir enumeration aborts auto-open without creating SQLite or marker, and healthy reopen still recovers audit.json', async t => {
  const { validate, validateUpdate } = graphValidators()
  const ws = createTempWorkspace('pi-r6-5-')
  t.after(ws.cleanup)

  const adapter1 = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  const audit1 = adapter1.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
  audit1.compareAndSwap(0, () => makeGraphDoc(1, 'eio-surviving-audit'))
  await adapter1.close()

  // Wipe workflow directory and recreate empty, leaving only witness + scope.json under storageRoot!
  fs.rmSync(ws.directory, { recursive: true, force: true })
  fs.mkdirSync(ws.directory, { recursive: true, mode: 0o700 })
  assert.deepEqual(fs.readdirSync(ws.directory), [])

  const witnessRoot = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1')
  const origReaddirSync = fs.readdirSync
  let eioInjected = 0
  t.mock.method(fs, 'readdirSync', (target, opts) => {
    if (String(target) === witnessRoot && eioInjected < 3) {
      eioInjected++
      throw Object.assign(new Error(`EIO: witness dir enumeration failed #${eioInjected}`), { code: 'EIO' })
    }
    return origReaddirSync(target, opts)
  })

  for (let i = 1; i <= 3; i++) {
    assert.throws(
      () => openWorkflowStorage({ ...ws, storageFormat: 'auto' }),
      { code: 'EIO' },
      `attempt ${i}: EIO during witness enumeration MUST propagate, never select SQLite`,
    )
    assert.equal(fs.existsSync(path.join(ws.directory, 'workflow.sqlite')), false, `attempt ${i}: no workflow.sqlite`)
    assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-storage-v1')), false, `attempt ${i}: no SQLite marker`)
    assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-init-v1')), false, `attempt ${i}: no init staging dir`)
  }
  t.mock.restoreAll()
  assert.equal(eioInjected, 3)

  // Also verify EIO on lstatSync(witnessRoot) propagates without creating SQLite!
  const origLstatSync = fs.lstatSync
  let lstatEio = false
  t.mock.method(fs, 'lstatSync', (target, opts) => {
    if (!lstatEio && String(target) === witnessRoot) {
      lstatEio = true
      throw Object.assign(new Error('EIO: lstat witnessRoot'), { code: 'EIO' })
    }
    return origLstatSync(target, opts)
  })
  assert.throws(() => openWorkflowStorage({ ...ws, storageFormat: 'auto' }), { code: 'EIO' })
  t.mock.restoreAll()
  assert.equal(lstatEio, true)
  assert.equal(fs.existsSync(path.join(ws.directory, 'workflow.sqlite')), false)

  // Healthy reopen after EIO clears -> stays in files mode and recovers audit.json cleanly!
  const selected = openWorkflowStorage({ ...ws, storageFormat: 'auto' })
  assert.equal(selected, null, 'healthy reopen must detect audit.json witness and stay in files mode')

  const adapter2 = createPiStorageAdapter({ ...ws, storageFormat: 'auto' })
  t.after(async () => { await adapter2.close() })
  const audit2 = adapter2.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
  const plan = audit2.recoveryPlan()
  assert.equal(plan.state, 'BOTH_GRAPHS_LOST')
  assert.equal(plan.canRestore, true)
  const restored = audit2.restore(plan.expectedWitnessChecksum)
  assert.equal(restored.restored, true)
  assert.equal(audit2.read().payload, 'eio-surviving-audit')
})

test('R6 #8: Session A named ledger witness NEVER hijacks sibling Session B (auto OR explicit sqlite) while Session A wiped dir still recovers', async t => {
  const { validate, validateUpdate } = graphValidators()
  const ws = createTempWorkspace('pi-r6-8-')
  t.after(ws.cleanup)

  const sessionA = path.join(ws.storageRoot, 'session-a')
  const sessionB = path.join(ws.storageRoot, 'session-b')
  const sessionC = path.join(ws.storageRoot, 'session-c')
  const sessionD = path.join(ws.storageRoot, 'session-d')
  for (const dir of [sessionA, sessionB, sessionC, sessionD]) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  }

  // Session A commits named ledger `audit.json` in files mode
  const adapterA1 = createPiStorageAdapter({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: sessionA,
    storageFormat: 'files',
  })
  const auditA1 = adapterA1.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
  auditA1.compareAndSwap(0, () => makeGraphDoc(1, 'session-a-secret'))
  await adapterA1.close()

  // Verify scope.json was written alongside witness.json without altering witness.json schema
  const bindA = witnessBinding(ws.storageRoot, sessionA, 'audit.json')
  const scopePathA = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', bindA, 'scope.json')
  const scopeDoc = JSON.parse(fs.readFileSync(scopePathA, 'utf8'))
  assert.equal(scopeDoc.version, 1)
  assert.equal(scopeDoc.directoryBinding, directoryBinding(sessionA))

  // Empty sibling Session B under storageFormat='auto' MUST select SQLite (NOT files!)
  const adapterB = createPiStorageAdapter({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: sessionB,
    storageFormat: 'auto',
  })
  t.after(async () => { await adapterB.close() })
  assert.equal(JSON.parse(adapterB.identity()).storageFormat, 'sqlite', 'empty sibling Session B under auto MUST select sqlite')
  assert.equal(fs.existsSync(path.join(sessionB, 'workflow.sqlite')), true)

  // Empty sibling Session C under explicit storageFormat='sqlite' MUST succeed (NO WORKFLOW_STORAGE_FORMAT_CONFLICT!)
  const adapterC = createPiStorageAdapter({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: sessionC,
    storageFormat: 'sqlite',
  })
  t.after(async () => { await adapterC.close() })
  assert.equal(JSON.parse(adapterC.identity()).storageFormat, 'sqlite')
  assert.equal(fs.existsSync(path.join(sessionC, 'workflow.sqlite')), true)

  // Wipe Session A directory -> Session A STILL stays in files mode under 'auto' AND recovers audit.json!
  fs.rmSync(sessionA, { recursive: true, force: true })
  fs.mkdirSync(sessionA, { recursive: true, mode: 0o700 })
  assert.throws(
    () => openWorkflowStorage({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: sessionA, storageFormat: 'sqlite' }),
    { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
  )
  const adapterA2 = createPiStorageAdapter({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: sessionA,
    storageFormat: 'auto',
  })
  t.after(async () => { await adapterA2.close() })
  assert.equal(JSON.parse(adapterA2.identity()).storageFormat, 'files', 'wiped Session A must stay in files mode')
  const auditA2 = adapterA2.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
  const planA = auditA2.recoveryPlan()
  assert.equal(planA.state, 'BOTH_GRAPHS_LOST')
  assert.equal(planA.canRestore, true)
  auditA2.restore(planA.expectedWitnessChecksum)
  assert.equal(auditA2.read().payload, 'session-a-secret')

  // Even for a pre-upgrade Session A witness WITHOUT scope.json, empty sibling Session D MUST NOT be hijacked!
  fs.unlinkSync(scopePathA)
  const adapterD = createPiStorageAdapter({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: sessionD,
    storageFormat: 'auto',
  })
  t.after(async () => { await adapterD.close() })
  assert.equal(JSON.parse(adapterD.identity()).storageFormat, 'sqlite', 'pre-upgrade sibling witness without scope.json must NOT hijack Session D')
})

// =============================================================================
// 5. P2 #12 — Rejected journal.close() inside journal.tx() stays tracked in openedJournals
// =============================================================================

test('R6 #12: rejected journal.close() inside journal.tx() leaves journal in openedJournals so adapter.close() closes owned SQLite DB', async t => {
  const ws = createTempWorkspace('pi-r6-12-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  // Capture the owned standalone flow-journal.sqlite DatabaseSync instance
  let ownedJournalDb = null
  const origExec = DatabaseSync.prototype.exec
  t.mock.method(DatabaseSync.prototype, 'exec', function (sql) {
    if (!ownedJournalDb && String(sql).includes('CREATE TABLE IF NOT EXISTS flow_invocation')) {
      ownedJournalDb = this
    }
    return origExec.call(this, sql)
  })
  const journal = adapter.openJournal()
  t.mock.restoreAll()

  assert.ok(ownedJournalDb, 'standalone files-mode journal must open an owned DatabaseSync')
  assert.equal(ownedJournalDb.isOpen, true)

  // Calling journal.close() inside journal.tx() rejects with FLOW_ASYNC_TRANSACTION
  // and MUST NOT remove `journal` from `openedJournals`!
  journal.tx(() => {
    assert.throws(() => journal.close(), { code: 'FLOW_ASYNC_TRANSACTION' })
  })
  assert.equal(ownedJournalDb.isOpen, true, 'journal DB must still be open after rejected close inside tx')

  // Closing the adapter MUST close the still-live owned journal DB!
  await adapter.close()
  assert.equal(ownedJournalDb.isOpen, false, 'adapter.close() MUST close journal whose earlier in-tx close() was rejected')
})

// =============================================================================
// 6. DSH R9 P2 #7 — First-time directory creation read isolation in #withFilesReadFence
// =============================================================================

test('DSH R9 P2 #7: #withFilesReadFence NEVER returns uncommitted draft bytes when workflow dir is created concurrently during first read', t => {
  const ws = createTempWorkspace('pi-r6-r9-7-')
  t.after(ws.cleanup)

  const missingDir = path.join(ws.storageRoot, 'not-yet-created')
  assert.equal(fs.existsSync(missingDir), false)

  const readerBlobs = createPiBlobStore({ directory: missingDir, storageRoot: ws.storageRoot })
  const writerBlobs = createPiBlobStore({ directory: missingDir, storageRoot: ws.storageRoot })

  // Simulate concurrent creation of `missingDir` + active tx writing uncommitted 'draft'
  // right after initial lstatSync(missingDir) saw ENOENT!
  let callbackCalls = 0
  let sawDraftSpeculatively = false
  const observed = readerBlobs.withReadIsolation(() => {
    callbackCalls++
    if (callbackCalls === 1) {
      let draftDuringTx = null
      try {
        writerBlobs.tx(tx => {
          tx.writeBytes('doc.txt', Buffer.from('uncommitted-draft'))
          draftDuringTx = fs.readFileSync(path.join(missingDir, 'doc.txt'), 'utf8')
          throw new Error('ABORT_FIRST_DIR_CREATE')
        })
      } catch (err) {
        assert.equal(err.message, 'ABORT_FIRST_DIR_CREATE')
      }
      sawDraftSpeculatively = draftDuringTx === 'uncommitted-draft'
      return draftDuringTx
    }
    return fs.existsSync(path.join(missingDir, 'doc.txt'))
      ? fs.readFileSync(path.join(missingDir, 'doc.txt'), 'utf8')
      : null
  })

  assert.equal(sawDraftSpeculatively, true, 'precondition: attempt 1 observed speculative draft while dir appeared concurrently')
  assert.equal(callbackCalls, 2, 'read fence must discard speculative read once missingDir appeared and re-run under lock')
  assert.equal(observed, null, 'read fence MUST NEVER return uncommitted draft bytes from concurrent first-time dir creation')
})

// =============================================================================
// 7. DSH R9 P2 #9 — Reentrant compareAndSwapPrepared same-thread read context
// =============================================================================

test('DSH R9 P2 #9: compareAndSwapPrepared allows same-adapter evidence.verify & blobs.readBytes without self-deadlock while fencing other adapters with EBUSY', async t => {
  const { validate, validateUpdate } = graphValidators()
  const ws = createTempWorkspace('pi-r6-r9-9-')
  const adapterA = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  const adapterB = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => {
    try { await adapterA.close() } finally {
      try { await adapterB.close() } finally { ws.cleanup() }
    }
  })

  const seeded = adapterA.blobs.writeBytes('evidence.txt', Buffer.from('verified-proof'))
  const ledgerA = adapterA.openLedger({ validate, validateUpdate })

  const startedAt = Date.now()
  let verifiedSha = null
  let sameAdapterText = null
  let otherAdapterReadBlocked = false
  let otherAdapterEvidenceBlocked = false
  let sameAdapterWriteBlocked = false

  const committed = ledgerA.compareAndSwapPrepared(
    0,
    () => makeGraphDoc(1, 'with-verified-evidence'),
    () => {
      // Same-adapter reads inside prepareCommit MUST succeed immediately (ZERO self-deadlock!)
      const proof = adapterA.evidence.verify('ledger', { ref: 'evidence.txt', sha256: seeded.sha256 })
      verifiedSha = proof.sha256
      sameAdapterText = adapterA.blobs.readText('evidence.txt')

      // Different adapter on the same thread MUST be fenced immediately with EBUSY!
      try {
        adapterB.blobs.readText('evidence.txt')
      } catch (err) {
        otherAdapterReadBlocked = err?.code === 'EBUSY'
      }
      try {
        adapterB.evidence.verify('ledger', { ref: 'evidence.txt', sha256: seeded.sha256 })
      } catch (err) {
        otherAdapterEvidenceBlocked = err?.code === 'EBUSY'
      }
      // Same-adapter mutation inside prepareCommit MUST NOT self-deadlock for 5s either (fails fast EBUSY)
      try {
        adapterA.blobs.writeBytes('no-write-in-prepare.txt', Buffer.from('nope'))
      } catch (err) {
        sameAdapterWriteBlocked = err?.code === 'EBUSY'
      }
    },
  )

  const elapsedMs = Date.now() - startedAt
  assert.equal(committed.payload, 'with-verified-evidence')
  assert.equal(verifiedSha, seeded.sha256)
  assert.equal(sameAdapterText, 'verified-proof')
  assert.equal(otherAdapterReadBlocked, true, 'different adapter blobs.readText must be fenced with EBUSY')
  assert.equal(otherAdapterEvidenceBlocked, true, 'different adapter evidence.verify must be fenced with EBUSY')
  assert.equal(sameAdapterWriteBlocked, true, 'write during ledger commit must fail fast EBUSY without 5s spin')
  assert.ok(elapsedMs < 3000, `reentrant prepareCommit must not self-deadlock on 5s lease timeout (took ${elapsedMs}ms)`)
  assert.equal(ledgerA.inspect().presence.state, 'READY')
})

// =============================================================================
// 8. DSH R9 P2 #17 — Sidecar chmodSync EIO in openStandaloneJournalDb closes DB
// =============================================================================

test('DSH R9 P2 #17: sidecar chmodSync EIO in openStandaloneJournalDb propagates error and closes owned DatabaseSync (while ENOENT is tolerated)', t => {
  // Part A: EIO on flow-journal.sqlite-wal chmodSync propagates EIO and closes owned DB
  {
    const ws = createTempWorkspace('pi-r6-r9-17a-')
    t.after(ws.cleanup)
    const journalDir = path.join(ws.root, 'journal-chmod-eio')

    let openedDb = null
    const origExec = DatabaseSync.prototype.exec
    const origChmod = fs.chmodSync
    t.mock.method(DatabaseSync.prototype, 'exec', function (sql) {
      if (String(sql).includes('journal_mode=WAL')) openedDb = this
      return origExec.call(this, sql)
    })
    t.mock.method(fs, 'chmodSync', (target, mode) => {
      if (openedDb && (String(target).endsWith('flow-journal.sqlite-wal') || String(target).endsWith('flow-journal.sqlite-shm') || String(target).endsWith('flow-journal.sqlite'))) {
        throw Object.assign(new Error('EIO: chmod sidecar failed'), { code: 'EIO' })
      }
      return origChmod(target, mode)
    })

    assert.throws(
      () => new SqliteFlowJournalStore({ directory: journalDir }),
      { code: 'EIO' },
    )
    t.mock.restoreAll()
    assert.ok(openedDb, 'standalone constructor must have opened DatabaseSync before chmodSync')
    assert.equal(openedDb.isOpen, false, 'owned DatabaseSync MUST be closed when sidecar chmodSync throws EIO')
  }

  // Part B: ENOENT on transient -wal/-shm sidecar chmodSync is still tolerated cleanly
  {
    const ws = createTempWorkspace('pi-r6-r9-17b-')
    t.after(ws.cleanup)
    const journalDir = path.join(ws.root, 'journal-chmod-enoent')

    const origChmod = fs.chmodSync
    t.mock.method(fs, 'chmodSync', (target, mode) => {
      if (String(target).endsWith('-wal') || String(target).endsWith('-shm')) {
        throw Object.assign(new Error('ENOENT: sidecar checkpointed away'), { code: 'ENOENT' })
      }
      return origChmod(target, mode)
    })
    const journal = new SqliteFlowJournalStore({ directory: journalDir })
    t.mock.restoreAll()
    t.after(() => journal.close())
    assert.equal(journal.getInvocation('missing'), undefined)
  }
})

// =============================================================================
// 9. OC R7 P1 #1 — Present `null` witness/graph file or row MUST NOT return NEVER_CREATED
// =============================================================================

test('OC R7 P1 #1: present witness.json or graph file/row containing `null` fails validation instead of returning NEVER_CREATED', async t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A: Files mode — present witness.json containing `null` -> WITNESS_INVALID (NOT NEVER_CREATED!)
  {
    const ws = createTempWorkspace('pi-r6-oc7-1-files-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const ledger = adapter.openLedger({ validate, validateUpdate })
    const wBind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const witnessFile = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', wBind, 'witness.json')
    fs.writeFileSync(witnessFile, 'null\n', { mode: 0o600 })

    const inspected = ledger.inspect()
    assert.equal(inspected.presence.state, 'WITNESS_INVALID', 'present null witness.json MUST fail validation, NEVER NEVER_CREATED')
    assert.throws(() => ledger.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })

    // Also test present graph file containing `null` with absent witness -> UNVERIFIED_GRAPH_DATA (NOT NEVER_CREATED!)
    fs.unlinkSync(witnessFile)
    fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), 'null\n', { mode: 0o600 })
    const inspectedGraph = ledger.inspect()
    assert.equal(inspectedGraph.presence.state, 'UNVERIFIED_GRAPH_DATA', 'present null graph file MUST fail validation, NEVER NEVER_CREATED')
  }

  // Part B: SQLite mode — present `.workflow-ledger/witness` row containing `null` -> WITNESS_INVALID!
  {
    const ws = createTempWorkspace('pi-r6-oc7-1-sqlite-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const ledger = adapter.openLedger({ validate, validateUpdate })
    adapter._storage.db.put('.workflow-ledger/witness', Buffer.from('null\n'), {
      internal: true,
      origin: 'ledger',
      kind: 'witness',
    })
    const inspected = ledger.inspect()
    assert.equal(inspected.presence.state, 'WITNESS_INVALID', 'present null SQLite witness row MUST fail validation')
    assert.throws(() => ledger.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })
  }
})

// =============================================================================
// 10. OC R7 P1 #2 — Highest verified revision across ALL legacy Windows witnesses
// =============================================================================

test('OC R7 P1 #2: TrackedGraphStore scans ALL legacy Windows witness aliases, picks highest verified revision (COMMITTED on tie), and rejects equal conflicting highest revisions', () => {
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
  const makeFactory = backing => config => {
    const file = path.win32.join(config.directory, config.fileName ?? 'dynamic-context.json')
    const key = file.toLowerCase()
    return {
      projectRoot: config.projectRoot,
      directory: config.directory,
      file,
      read() {
        const raw = backing.get(key)
        if (!raw) return null
        const doc = JSON.parse(raw)
        config.validator(doc)
        return structuredClone(doc)
      },
      compareAndSwap(expected, update) {
        const prev = this.read()
        if ((prev?.revision ?? 0) !== expected) throw Object.assign(new Error('CAS_CONFLICT'), { code: 'CAS_CONFLICT' })
        const next = update(prev ? structuredClone(prev) : null)
        config.validator(next)
        config.updateValidator(prev, next)
        backing.set(key, JSON.stringify(next))
        return structuredClone(next)
      },
    }
  }
  const sealWitness = (binding, revision, phase, committed, candidateChecksum) => {
    const body = { revision, binding, phase, digestVersion: 2, committed, candidateChecksum }
    return JSON.stringify({ ...body, checksum: digest(body) })
  }

  const legacyList = legacyWitnessBindings('c:\\data', 'c:\\data\\work', 'c:\\data\\work\\dynamic-context.json', 'win32', {
    realpath: mockRealpath,
    readdir: mockReaddir,
  })
  assert.ok(legacyList.length >= 2, 'precondition: multiple legacy Windows witness bindings')
  const earlierAlias = legacyList[0]
  const laterAlias = legacyList[legacyList.length - 1]
  const witnessKeyFor = b => path.win32.join('c:\\data', '.pi', 'workflow-witnesses-v1', b, 'witness.json').toLowerCase()

  // Case A: Earlier legacy alias has stale rev 1, later legacy alias has rev 3 -> MUST pick rev 3!
  {
    const backing = new Map()
    const doc1 = makeGraphDoc(1, 'stale-v1')
    const doc3 = makeGraphDoc(3, 'latest-v3')
    backing.set('c:\\data\\work\\dynamic-context.json', JSON.stringify(doc3))
    backing.set(witnessKeyFor(earlierAlias), sealWitness(earlierAlias, 2, 'COMMITTED', doc1, digest(doc1)))
    backing.set(witnessKeyFor(laterAlias), sealWitness(laterAlias, 6, 'COMMITTED', doc3, digest(doc3)))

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
      makeFactory(backing),
    )
    const inspected = store.inspect()
    assert.equal(inspected.presence.state, 'READY', 'must select higher-revision rev 3 witness from later legacy alias')
    assert.equal(inspected.state.payload, 'latest-v3')
  }

  // Case B: Tie on revision — earlier alias has PREPARED rev 2, later alias has COMMITTED rev 2 -> prefers COMMITTED!
  {
    const backing = new Map()
    const doc1 = makeGraphDoc(1, 'tie-v1')
    const doc2 = makeGraphDoc(2, 'pending-v2')
    backing.set('c:\\data\\work\\dynamic-context.json', JSON.stringify(doc1))
    backing.set(witnessKeyFor(earlierAlias), sealWitness(earlierAlias, 2, 'PREPARED', doc1, digest(doc2)))
    backing.set(witnessKeyFor(laterAlias), sealWitness(laterAlias, 2, 'COMMITTED', doc1, digest(doc1)))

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
      makeFactory(backing),
    )
    const inspected = store.inspect()
    assert.equal(inspected.presence.state, 'READY', 'must prefer COMMITTED witness on equal revision tie')
    assert.equal(inspected.witness.phase, 'COMMITTED')
  }

  // Case C: Equal highest revision with CONFLICTING committed states -> GRAPH_WITNESS_CONFLICT!
  {
    const backing = new Map()
    const doc2A = makeGraphDoc(2, 'branch-A')
    const doc2B = makeGraphDoc(2, 'branch-B')
    backing.set('c:\\data\\work\\dynamic-context.json', JSON.stringify(doc2A))
    backing.set(witnessKeyFor(earlierAlias), sealWitness(earlierAlias, 4, 'COMMITTED', doc2A, digest(doc2A)))
    backing.set(witnessKeyFor(laterAlias), sealWitness(laterAlias, 4, 'COMMITTED', doc2B, digest(doc2B)))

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
      makeFactory(backing),
    )
    const inspected = store.inspect()
    assert.equal(inspected.presence.state, 'GRAPH_WITNESS_CONFLICT')
    assert.equal(inspected.presence.code, 'GRAPH_WITNESS_CONFLICT')
    assert.throws(() => store.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })
  }
})

// =============================================================================
// 11. OC R7 P1 #4 & P2 #10 — Component-by-component dir case sensitivity & O_EXCL probe safety
// =============================================================================

test('OC R7 P1 #4 & P2 #10: Jobs/item vs jobs/item under CS root NEVER collide even when both Jobs/ and jobs/ are CI, AND O_EXCL probe EEXIST never unlinks pre-existing file', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  // Part A (OC R7 P1 #4): Case-sensitive root has TWO distinct dirs `Jobs/` and `jobs/`,
  //         BOTH of which are case-insensitive children (`Jobs/Item` === `Jobs/item`, `jobs/Item` === `jobs/item`)!
  {
    const ws = createTempWorkspace('pi-r6-oc7-4-')
    t.after(ws.cleanup)

    const upperDir = path.join(ws.directory, 'Jobs')
    const lowerDir = path.join(ws.directory, 'jobs')
    fs.mkdirSync(upperDir, { mode: 0o700 })
    fs.mkdirSync(lowerDir, { mode: 0o700 })
    const upperItem = path.join(upperDir, 'item')
    const lowerItem = path.join(lowerDir, 'item')
    fs.writeFileSync(upperItem, 'UPPER-JOBS-OLD', { mode: 0o600 })
    fs.writeFileSync(lowerItem, 'LOWER-JOBS-OLD', { mode: 0o600 })
    assert.notEqual(
      fs.lstatSync(upperDir, { bigint: true }).ino,
      fs.lstatSync(lowerDir, { bigint: true }).ino,
      'precondition: Jobs/ and jobs/ are two distinct directories under CS root',
    )

    // Mock BOTH Jobs/ and jobs/ as case-insensitive for their children (Item -> item),
    // while keeping root ws.directory strictly case-sensitive!
    const mapChildCi = p => {
      const s = String(p)
      if (path.dirname(s) === upperDir && path.basename(s).toLowerCase() === 'item') return upperItem
      if (path.dirname(s) === lowerDir && path.basename(s).toLowerCase() === 'item') return lowerItem
      return p
    }
    const origLstat = fs.lstatSync
    const origOpen = fs.openSync
    const origRename = fs.renameSync
    const origRealpath = fs.realpathSync
    const origUnlink = fs.unlinkSync
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapChildCi(p), opts))
    t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapChildCi(p), flags, mode))
    t.mock.method(fs, 'renameSync', (from, to) => origRename(mapChildCi(from), mapChildCi(to)))
    t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(mapChildCi(p), opts))
    t.mock.method(fs, 'unlinkSync', p => origUnlink(mapChildCi(p)))

    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
    assert.throws(
      () => blobs.tx(outer => {
        outer.writeBytes('Jobs/item', Buffer.from('UPPER-NEW'))
        outer.writeBytes('jobs/item', Buffer.from('LOWER-NEW'))
        // Within Jobs/ (CI child), nested delete of 'Jobs/Item' aliases 'Jobs/item' (NOT 'jobs/item')!
        outer.tx(child => {
          child.delete('Jobs/Item')
        })
        assert.equal(origLstat(upperItem, { throwIfNoEntry: false }), undefined)
        assert.equal(fs.readFileSync(lowerItem, 'utf8'), 'LOWER-NEW')
        throw new Error('ABORT_COMPONENT_CS_ROOT_CI_CHILDREN')
      }),
      /ABORT_COMPONENT_CS_ROOT_CI_CHILDREN/,
    )
    t.mock.restoreAll()

    assert.equal(fs.readFileSync(upperItem, 'utf8'), 'UPPER-JOBS-OLD', 'Jobs/item MUST restore to UPPER-JOBS-OLD')
    assert.equal(fs.readFileSync(lowerItem, 'utf8'), 'LOWER-JOBS-OLD', 'jobs/item MUST independently restore to LOWER-JOBS-OLD')
  }

  // Part B (OC R7 P2 #10): If O_CREAT | O_EXCL temp probe throws EEXIST on an empty dir,
  //         `finally` MUST NOT unlink the pre-existing colliding file!
  {
    const ws = createTempWorkspace('pi-r6-oc7-10-')
    t.after(ws.cleanup)

    const emptySub = path.join(ws.directory, '123')
    fs.mkdirSync(emptySub, { mode: 0o700 })
    // Seed a digits-only file '1' (no ASCII letters -> forces Step 3 temp probe!)
    fs.writeFileSync(path.join(emptySub, '1'), 'digits-only', { mode: 0o600 })

    const origOpen = fs.openSync
    const origUnlink = fs.unlinkSync
    let probeEexistHit = false
    let unlinkedProbeAfterEexist = false
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      if (String(target).includes('.tmp-caseprobe-')) {
        probeEexistHit = true
        throw Object.assign(new Error(`EEXIST: file already exists, open '${target}'`), { code: 'EEXIST' })
      }
      return origOpen(target, flags, mode)
    })
    t.mock.method(fs, 'unlinkSync', target => {
      if (String(target).includes('.tmp-caseprobe-')) {
        unlinkedProbeAfterEexist = true
      }
      return origUnlink(target)
    })

    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
    assert.throws(
      () => blobs.tx(tx => {
        tx.writeBytes('123/1', Buffer.from('updated'))
        throw new Error('ABORT_PROBE_EEXIST')
      }),
      /ABORT_PROBE_EEXIST/,
    )
    t.mock.restoreAll()

    assert.equal(probeEexistHit, true, 'precondition: temp caseprobe hit EEXIST')
    assert.equal(unlinkedProbeAfterEexist, false, 'O_EXCL EEXIST probe MUST NEVER unlink the colliding path')
    assert.equal(fs.readFileSync(path.join(emptySub, '1'), 'utf8'), 'digits-only')
  }
})

// =============================================================================
// 12. OC R7 P2 #8 — Cached StatementSync proxy blocks close / Symbol.dispose / Symbol.asyncDispose
// =============================================================================

test('OC R7 P2 #8: cached StatementSync proxies block close(), Symbol.dispose, and Symbol.asyncDispose without finalizing cached native statements', async t => {
  const ws = createTempWorkspace('pi-r6-oc7-8-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const db = adapter._storage.db
  // Outside transaction: cached statement from db.q()
  const cachedStmt = db.q('SELECT 1 AS ok')
  assert.equal(cachedStmt.get().ok, 1)
  assert.throws(() => cachedStmt.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
  assert.throws(() => cachedStmt[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
  assert.throws(() => cachedStmt[Symbol.asyncDispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
  // Cached statement remains completely usable!
  assert.equal(db.q('SELECT 1 AS ok').get().ok, 1)

  // Inside transaction: both tx.q() and tx.prepare() block close / dispose / asyncDispose!
  db.transaction(tx => {
    const txCached = tx.q('SELECT 1 AS ok')
    const txPrepared = tx.prepare('SELECT 2 AS two')
    assert.throws(() => txCached.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => txCached[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => txCached[Symbol.asyncDispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => txPrepared.close(), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => txPrepared[Symbol.dispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.throws(() => txPrepared[Symbol.asyncDispose](), { code: 'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN' })
    assert.equal(txCached.get().ok, 1)
    assert.equal(txPrepared.get().two, 2)
  })
  assert.equal(db.q('SELECT 1 AS ok').get().ok, 1)
})
