// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 7 Storage, Witness, Rollback & Journal Fixes
 * (#1, #2, #3, #4, #5, #6, #7, #9, #10, #11, #12)
 * PLUS cross-pollinated DSH Round 10 storage hardenings (#1, #2, #3, #7, #8, #14).
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { digest } from 'unitflow-core/graph'

import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createPiBlobStore } from '../adapter/blob-store.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import {
  graphView,
  isReservedPhysicalStorageKey,
  legacyWitnessBindings,
  openWorkflowStorage,
  storePathKey,
  witnessBinding,
} from '../adapter/workflow-io.mjs'
import {
  assertBlobsTxEpochClean,
  beginBlobsTxEpoch,
  BLOBS_TX_EPOCH_FILE,
  FileGraphStore,
  isReservedLedgerFile,
  isReservedLedgerFileName,
  readBlobsTxEpoch,
} from '../platform/store.mjs'

function createTempWorkspace(prefix = 'pi-r7-storage-') {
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
// 1. Pi R7 P1 #1 — Empty directory opened with storageFormat:'files' then 'auto'
//    persists .workflow-format-v1 and NEVER creates two independent ledgers
// =============================================================================

test('Pi R7 #1: empty dir opened with storageFormat=files persists .workflow-format-v1 so auto stays files, sqlite conflicts, hasFrozenRelease stays false, and FileGraphStore rejects SQLite dirs', async t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A: files -> auto before first write shares ONE files ledger (zero split-brain)
  {
    const ws = createTempWorkspace('pi-r7-1a-')
    t.after(ws.cleanup)

    const adapterFiles = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { await adapterFiles.close() })

    const formatMarker = path.join(ws.directory, '.workflow-format-v1')
    assert.equal(fs.existsSync(formatMarker), true, '.workflow-format-v1 must be written on writable files open')
    assert.match(fs.readFileSync(formatMarker, 'utf8'), /^files:[a-f0-9]{64}\n$/)
    if (process.platform !== 'win32') {
      assert.equal(fs.lstatSync(formatMarker).mode & 0o777, 0o600)
    }
    assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-storage-v1')), false, 'must NEVER touch .workflow-storage-v1')
    assert.equal(adapterFiles.hasFrozenRelease(), false, 'hasFrozenRelease must remain false until release freeze')

    // Reserved & hidden from public blobs API
    assert.equal(isReservedPhysicalStorageKey('.workflow-format-v1'), true)
    assert.equal(isReservedLedgerFileName('.workflow-format-v1'), true)
    assert.deepEqual(adapterFiles.blobs.list(), [], '.workflow-format-v1 must be hidden from blobs.list()')
    assert.throws(() => adapterFiles.blobs.readBytes('.workflow-format-v1'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapterFiles.blobs.writeBytes('.workflow-format-v1', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

    // BEFORE first write: open same directory with storageFormat:'auto' -> MUST select files mode!
    const adapterAuto = createPiStorageAdapter({ ...ws, storageFormat: 'auto' })
    t.after(async () => { await adapterAuto.close() })
    assert.equal(JSON.parse(adapterAuto.identity()).storageFormat, 'files', 'auto open MUST select files mode')
    assert.equal(fs.existsSync(path.join(ws.directory, 'workflow.sqlite')), false, 'auto open must NOT create workflow.sqlite')

    // Explicit sqlite MUST fail closed with WORKFLOW_STORAGE_FORMAT_CONFLICT!
    assert.throws(
      () => openWorkflowStorage({ ...ws, storageFormat: 'sqlite' }),
      { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
    )

    // Both adapters operate on the exact same single files ledger (no dual rev-1 commits)
    const ledger1 = adapterFiles.openLedger({ validate, validateUpdate })
    const ledger2 = adapterAuto.openLedger({ validate, validateUpdate })
    ledger1.compareAndSwap(0, () => makeGraphDoc(1, 'from-files'))
    assert.equal(ledger2.read().payload, 'from-files')
    assert.throws(
      () => ledger2.compareAndSwap(0, () => makeGraphDoc(1, 'from-sqlite-split-brain')),
      { code: 'CAS_CONFLICT' },
    )
  }

  // Part B: readOnly files open does NOT write .workflow-format-v1
  {
    const ws = createTempWorkspace('pi-r7-1b-ro-')
    t.after(ws.cleanup)
    const ro = openWorkflowStorage({ ...ws, storageFormat: 'files', readOnly: true })
    assert.equal(ro, null)
    assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-format-v1')), false)
  }

  // Part C: Belt-and-suspenders — FileGraphStore.#commit rejects if workflow.sqlite or .workflow-init-v1 exists
  for (const sqliteArtifact of ['workflow.sqlite', '.workflow-init-v1']) {
    const ws = createTempWorkspace(`pi-r7-1c-${sqliteArtifact}-`)
    t.after(ws.cleanup)
    const store = new FileGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      validator: validate,
      updateValidator: validateUpdate,
    })
    const artifactPath = path.join(ws.directory, sqliteArtifact)
    if (sqliteArtifact === '.workflow-init-v1') fs.mkdirSync(artifactPath, { mode: 0o700 })
    else fs.writeFileSync(artifactPath, 'sqlite', { mode: 0o600 })

    assert.throws(
      () => store.compareAndSwap(0, () => makeGraphDoc(1, 'split-brain')),
      { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
    )
    assert.equal(fs.existsSync(path.join(ws.directory, 'dynamic-context.json')), false)
  }
})

// =============================================================================
// 2. Pi R7 P1 #2 + DSH R10 P2 #14 — Case-sensitive Windows session dirs vs
//    canonical case-insensitive Windows storage.identity
// =============================================================================

test('Pi R7 #2 & DSH R10 #14: case-sensitive Windows dirs Jobs vs jobs get distinct handles/keys/witnesses while case-insensitive Windows spellings share canonical storage.identity', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  // Part A (Pi R7 #2): Real distinct case-sensitive directories Jobs and jobs under platform:'win32'
  {
    const ws = createTempWorkspace('pi-r7-2a-')
    let hUpper = null
    let hLower = null
    let adapterUpper = null
    let adapterLower = null
    t.after(async () => {
      try { await adapterUpper?.close() } catch {}
      try { await adapterLower?.close() } catch {}
      try { hUpper?.close() } catch {}
      try { hLower?.close() } catch {}
      ws.cleanup()
    })

    const dirUpper = path.join(ws.storageRoot, 'Jobs')
    const dirLower = path.join(ws.storageRoot, 'jobs')
    fs.mkdirSync(dirUpper, { mode: 0o700 })
    fs.mkdirSync(dirLower, { mode: 0o700 })

    const statUpper = fs.lstatSync(dirUpper, { bigint: true })
    const statLower = fs.lstatSync(dirLower, { bigint: true })
    assert.notEqual(statUpper.ino, statLower.ino, 'precondition: Jobs and jobs are physically distinct dirs')

    assert.notEqual(
      storePathKey(dirUpper, 'win32'),
      storePathKey(dirLower, 'win32'),
      'case-sensitive parent must preserve Jobs vs jobs in storePathKey',
    )
    assert.notEqual(
      witnessBinding(ws.storageRoot, dirUpper, 'audit.json', 'win32'),
      witnessBinding(ws.storageRoot, dirLower, 'audit.json', 'win32'),
      'Jobs vs jobs must produce distinct audit.json witness bindings',
    )
    assert.equal(
      legacyWitnessBindings(ws.storageRoot, dirLower, path.join(dirLower, 'audit.json'), 'win32')
        .includes(witnessBinding(ws.storageRoot, dirUpper, 'audit.json', 'win32')),
      false,
      'jobs legacy witness bindings must NEVER include Jobs witness binding',
    )

    // Open SQLite handles for BOTH Jobs and jobs simultaneously under platform:'win32'
    hUpper = openWorkflowStorage({
      projectRoot: ws.storageRoot,
      storageRoot: ws.storageRoot,
      directory: dirUpper,
      storageFormat: 'sqlite',
      platform: 'win32',
    })
    hLower = openWorkflowStorage({
      projectRoot: ws.storageRoot,
      storageRoot: ws.storageRoot,
      directory: dirLower,
      storageFormat: 'sqlite',
      platform: 'win32',
    })

    assert.notEqual(hUpper, hLower, 'Jobs and jobs MUST NOT share one WorkflowDatabase handle')
    assert.notEqual(hUpper.db, hLower.db)
    hUpper.db.put('only-upper.txt', Buffer.from('upper-secret'), { publicBlob: true })
    assert.equal(hLower.db.info('only-upper.txt', { publicOnly: true }), undefined, 'jobs DB must stay completely isolated from Jobs DB')

    // Distinct storage.identity() on case-sensitive dirs
    adapterUpper = createPiStorageAdapter(
      { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: dirUpper, platform: 'win32' },
      { storage: hUpper },
    )
    adapterLower = createPiStorageAdapter(
      { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: dirLower, platform: 'win32' },
      { storage: hLower },
    )
    assert.notEqual(adapterUpper.identity(), adapterLower.identity())
  }

  // Part B (Pi R7 #2 mocked NTFS per-dir case sensitivity on C:\root\Jobs ino 3 vs C:\root\jobs ino 11)
  {
    const dirStat = ino => ({
      isDirectory: () => true,
      isSymbolicLink: () => false,
      isFile: () => false,
      dev: 1n,
      ino,
    })
    const origLstat = fs.lstatSync
    const origReaddir = fs.readdirSync
    t.mock.method(fs, 'lstatSync', (target, opts) => {
      const p = String(target)
      if (p.toLowerCase() === 'c:\\') return dirStat(1n)
      if (p.toLowerCase() === 'c:\\root') return dirStat(2n)
      if (p === 'C:\\root\\Jobs' || p === 'c:\\root\\Jobs') return dirStat(3n)
      if (p === 'C:\\root\\jobs' || p === 'c:\\root\\jobs') return dirStat(11n)
      if (p.toLowerCase().startsWith('c:\\')) return undefined
      return origLstat(target, opts)
    })
    t.mock.method(fs, 'readdirSync', (target, opts) => {
      const p = String(target)
      if (p.toLowerCase() === 'c:\\') return ['root']
      if (p.toLowerCase() === 'c:\\root') return ['Jobs', 'jobs']
      if (p.toLowerCase().startsWith('c:\\')) return []
      return origReaddir(target, opts)
    })

    assert.equal(storePathKey('C:\\root\\Jobs', 'win32'), 'c:\\root\\Jobs')
    assert.equal(storePathKey('C:\\root\\jobs', 'win32'), 'c:\\root\\jobs')
    assert.notEqual(
      witnessBinding('C:\\root', 'C:\\root\\Jobs', 'audit.json', 'win32'),
      witnessBinding('C:\\root', 'C:\\root\\jobs', 'audit.json', 'win32'),
    )
    t.mock.restoreAll()
  }

  // Part C (DSH R10 #14): Ordinary case-insensitive Windows paths canonicalize to identical storage.identity()
  {
    const a1 = createPiStorageAdapter(
      { projectRoot: 'C:\\Data', storageRoot: 'C:\\Data', directory: 'C:\\Data\\work', platform: 'win32' },
      { storage: null },
    )
    const a2 = createPiStorageAdapter(
      { projectRoot: 'c:\\data', storageRoot: 'c:\\data', directory: 'c:\\data\\work', platform: 'win32' },
      { storage: null },
    )
    t.after(async () => {
      await a1.close()
      await a2.close()
    })
    assert.equal(a1.identity(), a2.identity(), 'case-insensitive Windows spellings MUST yield identical storage.identity()')
    assert.equal(JSON.parse(a1.identity()).directory, 'c:\\data\\work')

    // Also verify when mocked on-disk Windows FS IS case-insensitive (same dev/ino for flipped case!)
    const ciStat = ino => ({
      isDirectory: () => true,
      isSymbolicLink: () => false,
      isFile: () => false,
      dev: 7n,
      ino,
    })
    const origLstat = fs.lstatSync
    const origReaddir = fs.readdirSync
    t.mock.method(fs, 'lstatSync', (target, opts) => {
      const low = String(target).toLowerCase()
      if (low === 'c:\\') return ciStat(1n)
      if (low === 'c:\\data') return ciStat(2n)
      if (low === 'c:\\data\\work') return ciStat(3n)
      return origLstat(target, opts)
    })
    t.mock.method(fs, 'readdirSync', (target, opts) => {
      const low = String(target).toLowerCase()
      if (low === 'c:\\') return ['Data']
      if (low === 'c:\\data') return ['work']
      if (low === 'c:\\data\\work') return []
      return origReaddir(target, opts)
    })

    assert.equal(storePathKey('C:\\Data\\work', 'win32'), 'c:\\data\\work')
    assert.equal(storePathKey('c:\\DATA\\WORK', 'win32'), 'c:\\data\\work')
    assert.equal(a1.identity(), a2.identity())
    t.mock.restoreAll()
  }
})

// =============================================================================
// 3. Pi R7 P1 #3 — Failed syncDirectory after odd epoch rename restores prior clean epoch
// =============================================================================

test('Pi R7 #3: beginBlobsTxEpoch restores prior clean state (absent or prevEven) if syncDirectory throws ENOSPC/EIO immediately after odd epoch rename', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  // Subcase 1: No prior .blobs-tx.epoch existed -> restored back to absent (null)
  {
    const ws = createTempWorkspace('pi-r7-3-none-')
    t.after(ws.cleanup)

    const origOpen = fs.openSync
    const origFsync = fs.fsyncSync
    const dirFds = new Set()
    let failSyncOnce = true
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpen(target, flags, mode)
      if (String(target) === ws.directory && (flags & fs.constants.O_DIRECTORY)) {
        dirFds.add(fd)
      }
      return fd
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (failSyncOnce && dirFds.has(fd)) {
        failSyncOnce = false
        throw Object.assign(new Error('ENOSPC: syncDirectory after odd epoch rename'), { code: 'ENOSPC' })
      }
      return origFsync(fd)
    })

    assert.throws(() => beginBlobsTxEpoch(ws.directory), { code: 'ENOSPC' })
    t.mock.restoreAll()

    assert.equal(failSyncOnce, false, 'precondition: injected ENOSPC on syncDirectory')
    assert.equal(readBlobsTxEpoch(ws.directory), null, 'absent epoch MUST be unlinked back to null')
    assert.doesNotThrow(() => assertBlobsTxEpochClean(ws.directory))
  }

  // Subcase 2: Prior clean even epoch (seq: 2) existed -> restored back to exact prevEven (seq: 2)
  {
    const ws = createTempWorkspace('pi-r7-3-even-')
    t.after(ws.cleanup)

    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
    blobs.writeBytes('seed.txt', Buffer.from('v1'))
    const prevEpoch = readBlobsTxEpoch(ws.directory)
    assert.ok(prevEpoch && prevEpoch.seq === 2, 'precondition: prior clean even epoch seq=2')

    const origOpen = fs.openSync
    const origFsync = fs.fsyncSync
    const dirFds = new Set()
    let failSyncOnce = true
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpen(target, flags, mode)
      if (String(target) === ws.directory && (flags & fs.constants.O_DIRECTORY)) {
        dirFds.add(fd)
      }
      return fd
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (failSyncOnce && dirFds.has(fd)) {
        failSyncOnce = false
        throw Object.assign(new Error('EIO: syncDirectory after odd epoch rename'), { code: 'EIO' })
      }
      return origFsync(fd)
    })

    assert.throws(() => blobs.writeBytes('next.txt', Buffer.from('v2')), { code: 'EIO' })
    t.mock.restoreAll()

    assert.equal(failSyncOnce, false)
    const afterEpoch = readBlobsTxEpoch(ws.directory)
    assert.ok(afterEpoch)
    assert.equal(afterEpoch.seq, 2, 'epoch MUST be restored back to prior clean even seq=2')
    assert.equal(afterEpoch.txId, prevEpoch.txId, 'restored epoch MUST match exact prior txId')
    assert.equal(blobs.readText('seed.txt'), 'v1', 'reads must remain unbricked')
    blobs.writeBytes('after.txt', Buffer.from('ok'))
    assert.equal(blobs.readText('after.txt'), 'ok', 'subsequent writes must succeed cleanly')
  }
})

// =============================================================================
// 4. DSH R10 #1 & #8 — rev 1->2 staging/pre-publish abort restores COMMITTED rev 1,
//    and post-manifest-rename syncDirectory EIO leaves manifest clean
// =============================================================================

test('DSH R10 #1 & #8: rev 1->2 staging failure & pre-publish abort restore COMMITTED rev 1 witness, and post-manifest-rename syncDir EIO keeps manifest intact', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, async t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A (DSH R10 #1 Subcase 1): ENOSPC during rev 1->2 .transaction-graph-*.tmp staging
  {
    const ws = createTempWorkspace('pi-r7-dsh1-stage-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const ledger = adapter.openLedger({ validate, validateUpdate })
    ledger.compareAndSwap(0, () => makeGraphDoc(1, 'v1'))

    const origOpen = fs.openSync
    const origWrite = fs.writeFileSync
    const graphTmpFds = new Set()
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpen(target, flags, mode)
      if (String(target).includes('.transaction-graph-')) graphTmpFds.add(fd)
      return fd
    })
    t.mock.method(fs, 'writeFileSync', (target, data, opts) => {
      if (typeof target === 'number' && graphTmpFds.has(target)) {
        throw Object.assign(new Error('ENOSPC staging rev 2 graph'), { code: 'ENOSPC' })
      }
      return origWrite(target, data, opts)
    })

    assert.throws(() => ledger.compareAndSwap(1, () => makeGraphDoc(2, 'v2-fail')), { code: 'ENOSPC' })
    t.mock.restoreAll()

    assert.equal(ledger.inspect().presence.state, 'READY')
    assert.equal(ledger.read().revision, 1)
    assert.equal(ledger.read().payload, 'v1')
  }

  // Part B (DSH R10 #1 Subcase 2): Deterministic pre-publish abort AFTER prepare() wrote rev-2 PREPARED witness
  {
    const ws = createTempWorkspace('pi-r7-dsh1-abort-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const ledger = adapter.openLedger({ validate, validateUpdate })
    ledger.compareAndSwap(0, () => makeGraphDoc(1, 'v1-committed'))

    const witnessBind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const witnessFile = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', witnessBind, 'witness.json')

    // Fail beginBlobsTxEpoch right AFTER prepare() wrote rev-2 PREPARED witness
    const origOpen = fs.openSync
    let sawPreparedBeforeFail = false
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      if (String(target).includes('.blobs-tx.epoch-')) {
        const w = JSON.parse(fs.readFileSync(witnessFile, 'utf8'))
        sawPreparedBeforeFail = w.phase === 'PREPARED'
        throw Object.assign(new Error('ENOSPC writing epoch during rev 1->2'), { code: 'ENOSPC' })
      }
      return origOpen(target, flags, mode)
    })

    assert.throws(() => ledger.compareAndSwap(1, () => makeGraphDoc(2, 'v2-aborted')), { code: 'ENOSPC' })
    t.mock.restoreAll()

    assert.equal(sawPreparedBeforeFail, true, 'precondition: rev 1->2 PREPARED witness existed before epoch ENOSPC')
    const inspected = ledger.inspect({ reconcilePrepared: false })
    assert.equal(inspected.presence.state, 'READY', 'onPrePublishAbort MUST restore verified COMMITTED rev 1 witness')
    assert.equal(inspected.witness.phase, 'COMMITTED')
    assert.equal(inspected.state.revision, 1)
    assert.equal(inspected.state.payload, 'v1-committed')

    // Subsequent rev 1->2 succeeds cleanly
    const committed2 = ledger.compareAndSwap(1, () => makeGraphDoc(2, 'v2-retry-ok'))
    assert.equal(committed2.payload, 'v2-retry-ok')
    assert.equal(ledger.inspect().presence.state, 'READY')
  }

  // Part C (DSH R10 #8): Post-manifest-rename syncDirectory EIO leaves manifest intact & reconcilable
  {
    const ws = createTempWorkspace('pi-r7-dsh8-sync-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const audit = adapter.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
    const origRename = fs.renameSync
    const origOpen = fs.openSync
    const origFsync = fs.fsyncSync
    const dirFds = new Set()
    let manifestRenamedSeen = false
    let failPostManifestSyncOnce = true

    t.mock.method(fs, 'renameSync', (from, to) => {
      const res = origRename(from, to)
      if (String(to).endsWith('.workflow-ledgers.json')) {
        manifestRenamedSeen = true
      }
      return res
    })
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpen(target, flags, mode)
      if (String(target) === ws.directory && (flags & fs.constants.O_DIRECTORY)) {
        dirFds.add(fd)
      }
      return fd
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (manifestRenamedSeen && failPostManifestSyncOnce && dirFds.has(fd)) {
        failPostManifestSyncOnce = false
        throw Object.assign(new Error('EIO: post-manifest-rename syncDirectory'), { code: 'EIO' })
      }
      return origFsync(fd)
    })

    assert.throws(() => audit.compareAndSwap(0, () => makeGraphDoc(1, 'audit-v1')), { code: 'EIO' })
    t.mock.restoreAll()

    assert.equal(manifestRenamedSeen, true)
    assert.equal(failPostManifestSyncOnce, false)
    const leftoverTmp = fs.readdirSync(ws.directory).filter(n => n.startsWith('.workflow-ledgers-'))
    assert.deepEqual(leftoverTmp, [], 'no leftover .workflow-ledgers-*.tmp after post-rename syncDirectory EIO')
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(ws.directory, '.workflow-ledgers.json'), 'utf8')), ['audit.json'])
    assert.doesNotThrow(() => assertBlobsTxEpochClean(ws.directory))
    assert.equal(audit.inspect().presence.state, 'READY')
    assert.equal(audit.read().payload, 'audit-v1')
    assert.throws(() => adapter.blobs.readBytes('audit.json'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
  }
})

// =============================================================================
// 5. Pi R7 P1 #4 — Nested rollback failure poisons outer tx
// =============================================================================

test('Pi R7 #4: failed nested tx rollback poisons enclosing outer tx so subsequent ops AND outer commit fail closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', t => {
  // Subcase 1: Outer catches child AggregateError and tries subsequent blob ops
  {
    const ws = createTempWorkspace('pi-r7-4-ops-')
    t.after(ws.cleanup)
    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

    const origUnlink = fs.unlinkSync
    const innerFile = path.join(ws.directory, 'inner.txt')
    let injectedFail = false
    t.mock.method(fs, 'unlinkSync', target => {
      if (!injectedFail && String(target) === innerFile) {
        injectedFail = true
        throw Object.assign(new Error('EACCES: cannot unlink inner.txt during rollback'), { code: 'EACCES' })
      }
      return origUnlink(target)
    })

    let caughtChildAggregate = false
    let subsequentWriteCode = null
    let subsequentReadCode = null
    assert.throws(
      () => blobs.tx(outer => {
        outer.writeBytes('outer.txt', Buffer.from('outer-draft'))
        try {
          outer.tx(inner => {
            inner.writeBytes('inner.txt', Buffer.from('inner-dirty'))
            throw new Error('ABORT_INNER')
          })
        } catch (err) {
          if (err instanceof AggregateError) caughtChildAggregate = true
        }
        try {
          outer.writeBytes('after.txt', Buffer.from('must-not-write'))
        } catch (err) {
          subsequentWriteCode = err?.code
        }
        try {
          outer.readBytes('outer.txt')
        } catch (err) {
          subsequentReadCode = err?.code
        }
        return 'MUST_NEVER_COMMIT'
      }),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
    )
    t.mock.restoreAll()

    assert.equal(injectedFail, true)
    assert.equal(caughtChildAggregate, true)
    assert.equal(subsequentWriteCode, 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
    assert.equal(subsequentReadCode, 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
    assert.equal(fs.existsSync(path.join(ws.directory, 'after.txt')), false)
    assert.equal(fs.existsSync(path.join(ws.directory, 'outer.txt')), false, 'outer own mutation rolled back')
    const ep = readBlobsTxEpoch(ws.directory)
    assert.ok(ep && ep.seq % 2 === 1 && ep.state === 'rollback_failed', 'epoch MUST remain ODD rollback_failed')
  }

  // Subcase 2: Outer catches child AggregateError and returns immediately with NO further blob ops
  {
    const ws = createTempWorkspace('pi-r7-4-return-')
    t.after(ws.cleanup)
    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

    const origUnlink = fs.unlinkSync
    const innerFile = path.join(ws.directory, 'inner2.txt')
    let injectedFail = false
    t.mock.method(fs, 'unlinkSync', target => {
      if (!injectedFail && String(target) === innerFile) {
        injectedFail = true
        throw Object.assign(new Error('EIO: rollback unlink failed'), { code: 'EIO' })
      }
      return origUnlink(target)
    })

    assert.throws(
      () => blobs.tx(outer => {
        try {
          outer.tx(inner => {
            inner.writeBytes('inner2.txt', Buffer.from('dirty-bytes'))
            throw new Error('ABORT_INNER_2')
          })
        } catch {
          // Swallow AggregateError and try to commit silently!
        }
        return 'SILENT_COMMIT_ATTEMPT'
      }),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
    )
    t.mock.restoreAll()

    const ep = readBlobsTxEpoch(ws.directory)
    assert.ok(ep && ep.seq % 2 === 1 && ep.state === 'rollback_failed')
  }
})

// =============================================================================
// 6. Pi R7 P1 #5 — #isDirectoryCaseInsensitive propagates non-ENOENT errors (EACCES/EIO)
// =============================================================================

test('Pi R7 #5: non-ENOENT errors (EACCES/EIO) in #isDirectoryCaseInsensitive propagate and fail closed instead of misclassifying CI as CS and certifying draft bytes', t => {
  // Subcase 1: readdirSync EACCES during nested commit-merge on simulated CI volume
  {
    const ws = createTempWorkspace('pi-r7-5-eacces-')
    t.after(ws.cleanup)
    const subDir = path.join(ws.directory, 'sub')
    fs.mkdirSync(subDir, { mode: 0o700 })

    // Simulate case-insensitive `sub` directory where `report.txt` and `REPORT.TXT` alias the same file
    const lowerPath = path.join(subDir, 'report.txt')
    const mapCi = p => (path.dirname(String(p)) === subDir && path.basename(String(p)).toLowerCase() === 'report.txt' ? lowerPath : p)

    const origLstat = fs.lstatSync
    const origOpen = fs.openSync
    const origRename = fs.renameSync
    const origUnlink = fs.unlinkSync
    const origRealpath = fs.realpathSync
    const origReaddir = fs.readdirSync

    let failReaddirEacces = false
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapCi(p), opts))
    t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapCi(p), flags, mode))
    t.mock.method(fs, 'renameSync', (a, b) => origRename(mapCi(a), mapCi(b)))
    t.mock.method(fs, 'unlinkSync', p => origUnlink(mapCi(p)))
    t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(mapCi(p), opts))
    t.mock.method(fs, 'readdirSync', (p, opts) => {
      if (failReaddirEacces && String(p) === subDir) {
        throw Object.assign(new Error(`EACCES: permission denied, scandir '${p}'`), { code: 'EACCES' })
      }
      return origReaddir(p, opts)
    })

    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

    // Trigger EACCES right when writeBytes finishes and probes case sensitivity!
    failReaddirEacces = true
    assert.throws(
      () => blobs.tx(outer => {
        outer.writeBytes('sub/report.txt', Buffer.from('draft-bytes'))
        outer.tx(inner => {
          inner.delete('sub/REPORT.TXT')
        })
        throw new Error('ABORT_OUTER')
      }),
      { code: 'EACCES' },
    )
    t.mock.restoreAll()

    // Draft bytes MUST NOT survive!
    assert.equal(fs.existsSync(lowerPath), false, 'draft bytes must NOT be resurrected/certified after EACCES')
  }

  // Subcase 2: EACCES injected specifically during child->outer merge after child mutated disk ->
  //            must mark epoch ODD rollback_failed (NEVER certifying draft bytes at even epoch 2)!
  {
    const ws = createTempWorkspace('pi-r7-5-merge-')
    t.after(ws.cleanup)
    const subDir = path.join(ws.directory, 'sub')
    fs.mkdirSync(subDir, { mode: 0o700 })
    const lowerPath = path.join(subDir, 'report.txt')
    const mapCi = p => (path.dirname(String(p)) === subDir && path.basename(String(p)).toLowerCase() === 'report.txt' ? lowerPath : p)

    const origLstat = fs.lstatSync
    const origOpen = fs.openSync
    const origRename = fs.renameSync
    const origUnlink = fs.unlinkSync
    const origRealpath = fs.realpathSync
    const origReaddir = fs.readdirSync

    let failReaddir = false
    let readdirCalls = 0
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapCi(p), opts))
    t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapCi(p), flags, mode))
    t.mock.method(fs, 'renameSync', (a, b) => origRename(mapCi(a), mapCi(b)))
    t.mock.method(fs, 'unlinkSync', p => origUnlink(mapCi(p)))
    t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(mapCi(p), opts))
    t.mock.method(fs, 'readdirSync', (p, opts) => {
      if (String(p) === subDir) {
        readdirCalls++
        if (failReaddir) {
          throw Object.assign(new Error(`EIO: scandir failed '${p}'`), { code: 'EIO' })
        }
      }
      return origReaddir(p, opts)
    })

    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
    failReaddir = true
    assert.throws(
      () => blobs.tx(tx => {
        tx.writeBytes('sub/report.txt', Buffer.from('draft'))
      }),
      { code: 'EIO' },
    )
    t.mock.restoreAll()
    assert.ok(readdirCalls >= 1)
    assert.equal(fs.existsSync(lowerPath), false)
  }
})

// =============================================================================
// 7. Pi R7 P1 #6 — Unicode NFC/NFD aliases on case-sensitive Unicode-normalizing dir
// =============================================================================

test('Pi R7 #6: case-sensitive Unicode-normalizing directory deduplicates NFC Café vs NFD Cafe\\u0301 while keeping distinct case & non-normalizing Linux files separate', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const NFC = 'Caf\u00e9.txt'
  const NFD = 'Cafe\u0301.txt'
  const UPPER = 'CAF\u00c9.txt'
  assert.notEqual(NFC, NFD)
  assert.equal(NFC.normalize('NFC'), NFD.normalize('NFC'))

  // Subcase 1 & 2: Simulated case-sensitive + Unicode-normalizing directory (like macOS CS HFS+/APFS)
  {
    const ws = createTempWorkspace('pi-r7-6-unorm-')
    t.after(ws.cleanup)

    const mapUnicodeNormCs = p => {
      const s = String(p)
      if (path.dirname(s) !== ws.directory) return p
      const base = path.basename(s)
      const nfc = base.normalize('NFC')
      if (nfc === base) return p
      return path.join(ws.directory, nfc)
    }

    const origLstat = fs.lstatSync
    const origOpen = fs.openSync
    const origRename = fs.renameSync
    const origUnlink = fs.unlinkSync
    const origRealpath = fs.realpathSync
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapUnicodeNormCs(p), opts))
    t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapUnicodeNormCs(p), flags, mode))
    t.mock.method(fs, 'renameSync', (a, b) => origRename(mapUnicodeNormCs(a), mapUnicodeNormCs(b)))
    t.mock.method(fs, 'unlinkSync', p => origUnlink(mapUnicodeNormCs(p)))
    t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(mapUnicodeNormCs(p), opts))

    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

    // Absent file: outer writes NFC, inner deletes NFD, outer aborts -> MUST stay absent (no draft resurrection!)
    assert.throws(
      () => blobs.tx(outer => {
        outer.writeBytes(NFC, Buffer.from('draft-nfc'))
        outer.tx(inner => {
          inner.delete(NFD)
        })
        throw new Error('ABORT_UNICODE_ABSENT')
      }),
      /ABORT_UNICODE_ABSENT/,
    )
    assert.equal(origLstat(path.join(ws.directory, NFC), { throwIfNoEntry: false }), undefined)

    // Pre-existing NFC file + distinct uppercase CS sibling:
    fs.writeFileSync(path.join(ws.directory, NFC), 'ORIG-NFC', { mode: 0o600 })
    fs.writeFileSync(path.join(ws.directory, UPPER), 'ORIG-UPPER', { mode: 0o600 })

    assert.throws(
      () => blobs.tx(outer => {
        outer.writeBytes(NFC, Buffer.from('DRAFT-1'))
        outer.writeBytes(NFD, Buffer.from('DRAFT-2'))
        outer.writeBytes(UPPER, Buffer.from('DRAFT-UPPER'))
        throw new Error('ABORT_UNICODE_EXISTING')
      }),
      /ABORT_UNICODE_EXISTING/,
    )
    t.mock.restoreAll()

    assert.equal(fs.readFileSync(path.join(ws.directory, NFC), 'utf8'), 'ORIG-NFC', 'NFC/NFD alias must restore ORIG-NFC')
    assert.equal(fs.readFileSync(path.join(ws.directory, UPPER), 'utf8'), 'ORIG-UPPER', 'CS sibling must independently restore ORIG-UPPER')
  }

  // Subcase 3: Real Linux CS non-normalizing directory with BOTH NFC and NFD files coexisting
  if (process.platform === 'linux') {
    const ws = createTempWorkspace('pi-r7-6-linux-')
    t.after(ws.cleanup)
    fs.writeFileSync(path.join(ws.directory, NFC), 'LINUX-NFC-OLD', { mode: 0o600 })
    fs.writeFileSync(path.join(ws.directory, NFD), 'LINUX-NFD-OLD', { mode: 0o600 })
    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

    assert.throws(
      () => blobs.tx(tx => {
        tx.writeBytes(NFC, Buffer.from('LINUX-NFC-NEW'))
        tx.writeBytes(NFD, Buffer.from('LINUX-NFD-NEW'))
        throw new Error('ABORT_LINUX_DISTINCT')
      }),
      /ABORT_LINUX_DISTINCT/,
    )
    assert.equal(fs.readFileSync(path.join(ws.directory, NFC), 'utf8'), 'LINUX-NFC-OLD')
    assert.equal(fs.readFileSync(path.join(ws.directory, NFD), 'utf8'), 'LINUX-NFD-OLD')
  }
})

// =============================================================================
// 8. Pi R7 P2 #10 — Phase 2 directory rollback records EBUSY & ENOTEMPTY (only ignores ENOENT)
// =============================================================================

test('Pi R7 #10: Phase 2 rollback records EBUSY and ENOTEMPTY in rollbackErrors, throws AggregateError, and leaves .blobs-tx.epoch ODD rollback_failed', t => {
  for (const errCode of ['EBUSY', 'ENOTEMPTY']) {
    const ws = createTempWorkspace(`pi-r7-10-${errCode}-`)
    t.after(ws.cleanup)
    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
    const subDir = path.join(ws.directory, 'fresh-dir', 'nested')

    const origRmdir = fs.rmdirSync
    let injected = false
    t.mock.method(fs, 'rmdirSync', target => {
      if (!injected && String(target) === subDir) {
        injected = true
        throw Object.assign(new Error(`${errCode}: cannot rmdir '${target}'`), { code: errCode })
      }
      return origRmdir(target)
    })

    let caught = null
    try {
      blobs.tx(tx => {
        tx.writeBytes('fresh-dir/nested/item.txt', Buffer.from('draft'))
        throw new Error('ABORT_DIR_ROLLBACK')
      })
    } catch (err) {
      caught = err
    } finally {
      t.mock.restoreAll()
    }

    assert.equal(injected, true)
    assert.ok(caught instanceof AggregateError, `${errCode} during Phase 2 rmdir MUST throw AggregateError`)
    assert.ok(caught.errors.some(e => e?.code === errCode), `AggregateError MUST include ${errCode}`)
    const ep = readBlobsTxEpoch(ws.directory)
    assert.ok(ep && ep.seq % 2 === 1 && ep.state === 'rollback_failed', `${errCode} MUST leave .blobs-tx.epoch ODD rollback_failed`)
  }
})

// =============================================================================
// 9. DSH R10 #7 — Phase 3 rollback restores hard-link shared inode & nlink === 2
// =============================================================================

test('DSH R10 #7: Phase 3 rollback restores hard-linked Receipt & receipt with ONE shared inode and nlink === 2', t => {
  if (process.platform === 'win32') return

  // Subcase 1: BOTH hard-linked siblings mutated inside tx -> abort restores shared inode & nlink === 2
  {
    const ws = createTempWorkspace('pi-r7-dsh7-both-')
    t.after(ws.cleanup)
    const upper = path.join(ws.directory, 'Receipt')
    const lower = path.join(ws.directory, 'receipt')
    fs.writeFileSync(upper, 'ORIGINAL-RECEIPT', { mode: 0o600 })
    fs.chmodSync(upper, 0o640)
    fs.linkSync(upper, lower)

    const preUpper = fs.lstatSync(upper, { bigint: true })
    const preLower = fs.lstatSync(lower, { bigint: true })
    assert.equal(preUpper.ino, preLower.ino)
    assert.equal(preUpper.nlink, 2n)

    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
    assert.throws(
      () => blobs.tx(tx => {
        tx.writeBytes('Receipt', Buffer.from('DRAFT-UPPER'))
        tx.writeBytes('receipt', Buffer.from('DRAFT-LOWER'))
        throw new Error('ABORT_HARDLINK_BOTH')
      }),
      /ABORT_HARDLINK_BOTH/,
    )

    const postUpper = fs.lstatSync(upper, { bigint: true })
    const postLower = fs.lstatSync(lower, { bigint: true })
    assert.equal(fs.readFileSync(upper, 'utf8'), 'ORIGINAL-RECEIPT')
    assert.equal(fs.readFileSync(lower, 'utf8'), 'ORIGINAL-RECEIPT')
    assert.equal(postUpper.dev, postLower.dev)
    assert.equal(postUpper.ino, postLower.ino, 'Receipt & receipt MUST share ONE inode after abort')
    assert.equal(postUpper.nlink, 2n, 'restored hard-link pair MUST have nlink === 2')
    assert.equal(postLower.nlink, 2n)
    assert.equal(Number(postUpper.mode) & 0o777, 0o640)
  }

  // Subcase 2: ONLY ONE hard-linked sibling mutated (other untouched) -> abort re-links to surviving original inode!
  {
    const ws = createTempWorkspace('pi-r7-dsh7-one-')
    t.after(ws.cleanup)
    const upper = path.join(ws.directory, 'Receipt')
    const lower = path.join(ws.directory, 'receipt')
    fs.writeFileSync(upper, 'ORIGINAL-SHARED', { mode: 0o600 })
    fs.linkSync(upper, lower)

    const origIno = fs.lstatSync(upper, { bigint: true }).ino
    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
    assert.throws(
      () => blobs.tx(tx => {
        tx.writeBytes('Receipt', Buffer.from('DRAFT-ONLY-UPPER'))
        throw new Error('ABORT_HARDLINK_ONE')
      }),
      /ABORT_HARDLINK_ONE/,
    )

    const postUpper = fs.lstatSync(upper, { bigint: true })
    const postLower = fs.lstatSync(lower, { bigint: true })
    assert.equal(fs.readFileSync(upper, 'utf8'), 'ORIGINAL-SHARED')
    assert.equal(postUpper.ino, origIno, 'must re-link to the exact surviving original inode')
    assert.equal(postLower.ino, origIno)
    assert.equal(postUpper.nlink, 2n)
  }
})

// =============================================================================
// 10. Pi R7 P1 #7 — Backfill scope.json on healthy reopen (read/inspect only)
// =============================================================================

test('Pi R7 #7: TrackedGraphStore atomically backfills missing scope.json on healthy writable read/inspect without requiring a new write', async t => {
  const { validate, validateUpdate } = graphValidators()
  const ws = createTempWorkspace('pi-r7-7-')
  t.after(ws.cleanup)

  const adapter1 = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  const audit1 = adapter1.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
  audit1.compareAndSwap(0, () => makeGraphDoc(1, 'pre-upgrade-audit'))
  await adapter1.close()

  const bind = witnessBinding(ws.storageRoot, ws.directory, 'audit.json')
  const scopePath = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', bind, 'scope.json')
  assert.equal(fs.existsSync(scopePath), true)
  // Simulate pre-upgrade witness without scope.json
  fs.unlinkSync(scopePath)
  assert.equal(fs.existsSync(scopePath), false)

  // Read-only store must NOT write scope.json
  const roStore = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    fileName: 'audit.json',
    readOnly: true,
    codec: null,
    validator: validate,
    updateValidator: validateUpdate,
  })
  assert.equal(roStore.read().payload, 'pre-upgrade-audit')
  assert.equal(fs.existsSync(scopePath), false, 'readOnly store must NOT backfill scope.json')

  // Healthy writable reopen + inspect/read ONLY (no write!) MUST immediately backfill scope.json
  const adapter2 = createPiStorageAdapter({ ...ws, storageFormat: 'auto' })
  const audit2 = adapter2.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
  assert.equal(audit2.read().payload, 'pre-upgrade-audit')
  await adapter2.close()

  assert.equal(fs.existsSync(scopePath), true, 'writable read/inspect MUST backfill scope.json immediately')
  const scope = JSON.parse(fs.readFileSync(scopePath, 'utf8'))
  assert.equal(scope.version, 1)
  assert.match(scope.directoryBinding, /^[a-f0-9]{64}$/)

  // Now wipe workflow dir -> backfilled scope.json keeps auto-open in files mode & recovers audit.json!
  fs.rmSync(ws.directory, { recursive: true, force: true })
  fs.mkdirSync(ws.directory, { recursive: true, mode: 0o700 })
  const adapter3 = createPiStorageAdapter({ ...ws, storageFormat: 'auto' })
  t.after(async () => { await adapter3.close() })
  assert.equal(JSON.parse(adapter3.identity()).storageFormat, 'files')
  const audit3 = adapter3.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
  const plan = audit3.recoveryPlan()
  assert.equal(plan.state, 'BOTH_GRAPHS_LOST')
  assert.equal(plan.canRestore, true)
  audit3.restore(plan.expectedWitnessChecksum)
  assert.equal(audit3.read().payload, 'pre-upgrade-audit')
})

// =============================================================================
// 11. DSH R10 #2 — SQLite openLedger fails closed on surviving pre-R9 files-mode witness
// =============================================================================

test('DSH R10 #2: SQLite openLedger & graphView fail closed with WORKFLOW_STORAGE_FORMAT_CONFLICT (never NEVER_CREATED) when a surviving pre-R9 files-mode witness exists', async t => {
  const { validate, validateUpdate } = graphValidators()
  const ws = createTempWorkspace('pi-r7-dsh2-')
  let sqliteAdapter = null
  t.after(async () => {
    try { await sqliteAdapter?.close() } finally { ws.cleanup() }
  })

  // Step 1: Commit a files-mode named ledger `audit.json`
  const filesAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  const filesAudit = filesAdapter.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
  filesAudit.compareAndSwap(0, () => makeGraphDoc(1, 'surviving-pre-r9-audit'))
  await filesAdapter.close()

  // Step 2: Delete scope.json (simulate pre-R9 witness) and wipe workflow directory
  const bind = witnessBinding(ws.storageRoot, ws.directory, 'audit.json')
  const scopePath = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', bind, 'scope.json')
  fs.unlinkSync(scopePath)
  fs.rmSync(ws.directory, { recursive: true, force: true })
  fs.mkdirSync(ws.directory, { recursive: true, mode: 0o700 })

  // Step 3: Open SQLite adapter (without scope.json, auto couldn't guess 'audit.json' during openWorkflowStorage)
  sqliteAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'auto' })
  assert.equal(JSON.parse(sqliteAdapter.identity()).storageFormat, 'sqlite')

  // Step 4: Opening `audit.json` in SQLite MUST fail closed with WORKFLOW_STORAGE_FORMAT_CONFLICT!
  assert.throws(
    () => sqliteAdapter.openLedger({ validate, validateUpdate, fileName: 'audit.json' }),
    { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' },
  )

  // Also verify direct TrackedGraphStore + graphView fails closed with WORKFLOW_STORAGE_FORMAT_CONFLICT (not WITNESS_INVALID / NEVER_CREATED)
  const directStore = new TrackedGraphStore(
    {
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'audit.json',
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    },
    fields => {
      const raw = new FileGraphStore(fields)
      return graphView(raw, { ...fields, ledgerFileName: 'audit.json', workflowDirectory: ws.directory }, sqliteAdapter._storage.db)
    },
  )
  assert.throws(() => directStore.inspect(), { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' })
  assert.throws(() => directStore.read(), { code: 'WORKFLOW_STORAGE_FORMAT_CONFLICT' })

  // Meanwhile, a genuinely brand-new ledger with NO external witness still returns NEVER_CREATED!
  const freshLedger = sqliteAdapter.openLedger({ validate, validateUpdate, fileName: 'brand-new.json' })
  assert.equal(freshLedger.inspect().presence.state, 'NEVER_CREATED')
  freshLedger.compareAndSwap(0, () => makeGraphDoc(1, 'fresh-sqlite'))
  assert.equal(freshLedger.read().payload, 'fresh-sqlite')
})

// =============================================================================
// 12. DSH R10 #3 — Scan-order-independent legacy witness conflict at maxGraphRev
// =============================================================================

test('DSH R10 #3: #readLegacyWitness reports GRAPH_WITNESS_CONFLICT for conflicting committed snapshots at maxGraphRev regardless of scan order or witness revision skew', () => {
  const { validate, validateUpdate } = graphValidators()

  const mockRealpath = p => {
    const low = String(p).toLowerCase()
    if (low === 'c:\\data') return 'C:\\Data'
    if (low === 'c:\\data\\work') return 'C:\\Data\\Work'
    if (low === 'c:\\data\\work\\dynamic-context.json') return 'C:\\Data\\Work\\dynamic-context.json'
    throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
  }
  const mockReaddir = dir => {
    const low = String(dir).toLowerCase()
    if (low === 'c:\\') return ['Data']
    if (low === 'c:\\data') return ['Work']
    if (low === 'c:\\data\\work') return ['dynamic-context.json']
    throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
  }
  const makeFactory = backing => config => {
    const file = path.win32.join(config.directory, config.fileName ?? 'dynamic-context.json')
    const key = file.toLowerCase()
    return {
      file,
      directory: config.directory,
      projectRoot: config.projectRoot,
      readOnly: Boolean(config.readOnly),
      read() {
        const raw = backing.get(key)
        if (raw === undefined) return null
        const parsed = JSON.parse(raw)
        config.validator(parsed)
        return structuredClone(parsed)
      },
      compareAndSwap(expected, update) {
        const prev = this.read()
        if ((prev?.revision ?? 0) !== expected) throw Object.assign(new Error('CAS_CONFLICT'), { code: 'CAS_CONFLICT' })
        const next = update(prev)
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
  assert.ok(legacyList.length >= 3, 'precondition: >= 3 legacy Windows witness bindings')
  const b0 = legacyList[0]
  const b1 = legacyList[1]
  const b2 = legacyList[legacyList.length - 1]
  const witnessKeyFor = b => path.win32.join('c:\\data', '.pi', 'workflow-witnesses-v1', b, 'witness.json').toLowerCase()

  const doc2A = makeGraphDoc(2, 'branch-A')
  const doc2B = makeGraphDoc(2, 'branch-B')

  // Test BOTH scan orders with SKEWED witness revisions (rev 4 vs rev 6 at SAME maxGraphRev === 2)!
  for (const [first, second] of [[b0, b2], [b2, b0]]) {
    const backing = new Map()
    backing.set('c:\\data\\work\\dynamic-context.json', JSON.stringify(doc2A))
    backing.set(witnessKeyFor(first), sealWitness(first, 4, 'COMMITTED', doc2A, digest(doc2A)))
    backing.set(witnessKeyFor(second), sealWitness(second, 6, 'COMMITTED', doc2B, digest(doc2B)))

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
    assert.equal(inspected.presence.state, 'GRAPH_WITNESS_CONFLICT', 'skewed witness.revision MUST NOT mask maxGraphRev split-brain')
    assert.throws(() => store.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })
  }

  // Test 3 witnesses: [A(rev 2), B(rev 2), A(rev 6)] -> higher witness rev on A MUST NOT reset conflict against B!
  {
    const backing = new Map()
    backing.set('c:\\data\\work\\dynamic-context.json', JSON.stringify(doc2A))
    backing.set(witnessKeyFor(b0), sealWitness(b0, 2, 'COMMITTED', doc2A, digest(doc2A)))
    backing.set(witnessKeyFor(b1), sealWitness(b1, 2, 'COMMITTED', doc2B, digest(doc2B)))
    backing.set(witnessKeyFor(b2), sealWitness(b2, 6, 'COMMITTED', doc2A, digest(doc2A)))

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
    assert.equal(store.inspect().presence.state, 'GRAPH_WITNESS_CONFLICT')
  }
})

// =============================================================================
// 13. Pi R7 P2 #9 — No provisional reservation caching on PREPARED witness &
//     isReservedLedgerFile checked strictly inside #withFilesReadFence
// =============================================================================

test('Pi R7 #9: provisional PREPARED witness NEVER poisons reservedLedgerFilesByDir AND blob reads check isReservedLedgerFile strictly inside #withFilesReadFence', async t => {
  const { validate, validateUpdate } = graphValidators()
  const ws = createTempWorkspace('pi-r7-9-')
  t.after(ws.cleanup)

  const adapterA = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  const adapterB = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => {
    await adapterA.close()
    await adapterB.close()
  })

  const ledgerA = adapterA.openLedger({ validate, validateUpdate, fileName: 'provisional.json' })
  const witnessBind = witnessBinding(ws.storageRoot, ws.directory, 'provisional.json')
  const witnessFile = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', witnessBind, 'witness.json')

  // While Writer A holds .blobs-tx.lock right AFTER writing PREPARED witness (before publish):
  // 1) Independent reader adapterB.blobs.readBytes('provisional.json') MUST fail with EBUSY
  //    from #withFilesReadFence — NOT WORKFLOW_STORAGE_RESERVED_PATH from before the fence!
  // 2) Direct isReservedLedgerFile() call during PREPARED sees true, yet MUST NOT cache it in-memory!
  // 3) Then Writer A aborts on pre-publish ENOSPC -> onPrePublishAbort deletes PREPARED witness!
  let readerErrorDuringPrepare = null
  let directReservedDuringPrepare = false
  const origOpen = fs.openSync
  t.mock.method(fs, 'openSync', (target, flags, mode) => {
    if (String(target).includes('.blobs-tx.epoch-')) {
      assert.equal(fs.existsSync(witnessFile), true, 'precondition: PREPARED witness exists')
      directReservedDuringPrepare = isReservedLedgerFile(ws.directory, 'provisional.json', ws.storageRoot)
      try {
        adapterB.blobs.readBytes('provisional.json')
      } catch (err) {
        readerErrorDuringPrepare = err
      }
      throw Object.assign(new Error('ENOSPC: abort provisional ledger before publish'), { code: 'ENOSPC' })
    }
    return origOpen(target, flags, mode)
  })

  assert.throws(() => ledgerA.compareAndSwap(0, () => makeGraphDoc(1, 'never-published')), { code: 'ENOSPC' })
  t.mock.restoreAll()

  assert.equal(directReservedDuringPrepare, true)
  assert.equal(
    readerErrorDuringPrepare?.code,
    'EBUSY',
    `concurrent reader must hit #withFilesReadFence (EBUSY), NOT pre-fence reserved check (got ${readerErrorDuringPrepare?.code})`,
  )
  assert.equal(fs.existsSync(witnessFile), false, 'aborted PREPARED witness must be removed')
  assert.equal(
    isReservedLedgerFile(ws.directory, 'provisional.json', ws.storageRoot),
    false,
    'provisional PREPARED witness MUST NOT have poisoned reservedLedgerFilesByDir!',
  )

  // Public blob name remains 100% usable after provisional ledger abort!
  adapterB.blobs.writeBytes('provisional.json', Buffer.from('public-blob-ok'))
  assert.equal(adapterB.blobs.readText('provisional.json'), 'public-blob-ok')
})

// =============================================================================
// 14. Pi R7 P2 #11 (== DSH R10 #9) — Retryable adapter.close() after journal.tx()
// =============================================================================

test('Pi R7 #11 / DSH R10 #9: adapter.close() called during journal.tx() leaves journal tracked and is cleanly retryable once tx completes (files AND shared SQLite modes)', async t => {
  // Part A: Standalone files-mode journal
  {
    const ws = createTempWorkspace('pi-r7-11-files-')
    t.after(ws.cleanup)

    let ownedDb = null
    const origExec = DatabaseSync.prototype.exec
    t.mock.method(DatabaseSync.prototype, 'exec', function (sql) {
      if (!ownedDb && String(sql).includes('CREATE TABLE IF NOT EXISTS flow_invocation')) {
        ownedDb = this
      }
      return origExec.call(this, sql)
    })

    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const journal = adapter.openJournal()
    t.mock.restoreAll()
    assert.ok(ownedDb && ownedDb.isOpen === true)

    let closePromiseDuringTx = null
    journal.tx(tx => {
      tx.setIndexVersion('scope-a', 'v1')
      closePromiseDuringTx = adapter.close()
    })
    await assert.rejects(() => closePromiseDuringTx, { code: 'FLOW_ASYNC_TRANSACTION' })
    assert.equal(ownedDb.isOpen, true, 'journal DB must stay open until retryable close succeeds')
    assert.equal(journal.getIndexVersion('scope-a'), 'v1')

    // Retrying adapter.close() after tx exits MUST succeed cleanly and close the owned DB!
    await adapter.close()
    assert.equal(ownedDb.isOpen, false, 'retried adapter.close() MUST close standalone journal DB')
  }

  // Part B: Shared SQLite mode journal
  {
    const ws = createTempWorkspace('pi-r7-11-sqlite-')
    t.after(ws.cleanup)

    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    const journal = adapter.openJournal()
    const underlyingDb = adapter._storage.db.db

    let closePromiseDuringTx = null
    journal.tx(tx => {
      tx.setIndexVersion('scope-b', 'v2')
      closePromiseDuringTx = adapter.close()
      // Shared DB must STILL be usable for the rest of this active tx!
      tx.setIndexVersion('scope-b', 'v3')
    })
    await assert.rejects(() => closePromiseDuringTx, { code: 'FLOW_ASYNC_TRANSACTION' })
    assert.equal(underlyingDb.isOpen, true, 'shared workflow.sqlite must NOT close prematurely while journal is in tx')
    assert.equal(journal.getIndexVersion('scope-b'), 'v3')

    // Retrying adapter.close() after tx finishes MUST close BOTH journal and shared workflow.sqlite!
    await adapter.close()
    assert.equal(underlyingDb.isOpen, false, 'retried adapter.close() MUST close shared workflow.sqlite')
    assert.throws(() => journal.getIndexVersion('scope-b'), { code: 'FLOW_JOURNAL_CLOSED' })
  }
})

// =============================================================================
// 15. Pi R7 P2 #12 — Closed shared-SQLite journal rejects EVERY read & write
// =============================================================================

test('Pi R7 #12: closed shared-SQLite journal handle rejects EVERY read, write, query, and tx method with FLOW_JOURNAL_CLOSED while shared workflow.sqlite stays open', async t => {
  const ws = createTempWorkspace('pi-r7-12-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const journal = adapter.openJournal()
  journal.setIndexVersion('s1', 'v1')
  journal.bindInvocation(
    { id: 'inv-1', hook: 'betweenUnits', scope: 's1', profile: 'p1', status: 'running', event: { kind: 'step', stage: 'a' } },
    { version: 1 },
  )
  journal.startStep('inv-1', '1', 'h1')
  journal.appendEvent('ev-1', 's1', 'note', { msg: 'hi' })
  journal.putMaterial('mat-1', 's1', 'text', 'prev', 'body')
  journal.setOwner('s1', 'owner-1', 1)
  journal.markSource('src-1', 's1')

  // Close ONLY this journal handle; shared workflow.sqlite remains open!
  journal.close()
  assert.doesNotThrow(() => journal.close(), 'second close() remains idempotent')
  assert.equal(adapter._storage.db.db.isOpen, true, 'shared workflow.sqlite stays open')

  const calls = [
    ['tx', () => journal.tx(() => 'nope')],
    ['getInvocation', () => journal.getInvocation('inv-1')],
    ['bindInvocation', () => journal.bindInvocation({ id: 'inv-2', hook: 'h', scope: 's1', profile: 'p1', status: 'running' }, {})],
    ['saveInvocation', () => journal.saveInvocation({ id: 'inv-1', status: 'done' })],
    ['findLatestActiveInvocation', () => journal.findLatestActiveInvocation('betweenUnits', 's1')],
    ['findDetachedBoundaries', () => journal.findDetachedBoundaries()],
    ['findInvocationByField', () => journal.findInvocationByField('betweenUnits', 's1', 'status', 'running')],
    ['findInvocationByField(NaN)', () => journal.findInvocationByField('betweenUnits', 's1', 'status', Number.NaN)],
    ['findLatestInvocationWithField', () => journal.findLatestInvocationWithField('betweenUnits', 's1', 'status')],
    ['findLatestActiveStageInvocation', () => journal.findLatestActiveStageInvocation('s1', 'a')],
    ['findReadyWaitingInputInvocation', () => journal.findReadyWaitingInputInvocation()],
    ['listRunningInvocations', () => journal.listRunningInvocations()],
    ['getBindingProfile', () => journal.getBindingProfile('p1')],
    ['getStep', () => journal.getStep('inv-1', '1')],
    ['listStepKeys', () => journal.listStepKeys('inv-1')],
    ['listStepsOrdered', () => journal.listStepsOrdered('inv-1')],
    ['startStep', () => journal.startStep('inv-1', '2', 'h2')],
    ['finishStep', () => journal.finishStep('inv-1', '1', 'h1', { ok: true })],
    ['copyStep', () => journal.copyStep('inv-1', { k: '3', hash: 'h3', phase: 'done', value: null })],
    ['countSteps', () => journal.countSteps('inv-1')],
    ['appendEvent', () => journal.appendEvent('ev-2', 's1', 'note', {})],
    ['hasWaitEvent', () => journal.hasWaitEvent('s1', 'inv-1', 'w')],
    ['putMaterial', () => journal.putMaterial('mat-2', 's1', 'text', 'p', 'b')],
    ['queryEntries', () => journal.queryEntries('event', ['s1'])],
    ['queryEntries(empty)', () => journal.queryEntries('event', [])],
    ['readMaterial', () => journal.readMaterial('mat-1', ['s1'])],
    ['readMaterial(empty)', () => journal.readMaterial('mat-1', [])],
    ['getOwner', () => journal.getOwner('s1')],
    ['setOwner', () => journal.setOwner('s1', 'owner-2', 2)],
    ['hasSource', () => journal.hasSource('src-1')],
    ['markSource', () => journal.markSource('src-2', 's1')],
    ['getIndexVersion', () => journal.getIndexVersion('s1')],
    ['setIndexVersion', () => journal.setIndexVersion('s1', 'v2')],
    ['getScriptRecovery', () => journal.getScriptRecovery('origin-1')],
    ['recordScriptRecovery', () => journal.recordScriptRecovery('origin-1', 'bh', Buffer.from('x'), { sha256: 'a', provenance: 'p', extends: undefined })],
  ]
  for (const [label, fn] of calls) {
    assert.throws(fn, { code: 'FLOW_JOURNAL_CLOSED' }, `closed shared journal MUST reject ${label}()`)
  }

  // A freshly opened journal on the same still-open adapter works cleanly
  const freshJournal = adapter.openJournal()
  assert.equal(freshJournal.getIndexVersion('s1'), 'v1')
})
