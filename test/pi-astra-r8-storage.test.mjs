// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 8 Storage, Witness, Rollback,
 * Lifecycle & Windows Case-Sensitivity Fixes (#1, #2, #3, #4, #5, #8, #9, #10,
 * #11, #12, #13) PLUS cross-pollinated OpenCode R8 (#2, #4, #5, #6, #7) and
 * DSH R11 (#6).
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { digest } from 'unitflow-core/graph'

import { createPiHost } from '../adapter/pi-host.mjs'
import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createPiBlobStore } from '../adapter/blob-store.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import {
  isReservedPhysicalStorageKey,
  openWorkflowStorage,
  storageBinding,
  storePathKey,
  witnessBinding,
} from '../adapter/workflow-io.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  FileGraphStore,
  getActiveLedgerBlobsLockState,
  isReservedLedgerFile,
  isReservedLedgerFileName,
  ledgerDirKey,
  readBlobsTxEpoch,
  registerReservedLedgerFile,
} from '../platform/store.mjs'
import { pathContains, withinWorkspace } from '../platform/fs.mjs'

function createTempWorkspace(prefix = 'pi-r8-storage-') {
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

function sealWitness(binding, revision, phase, committed, candidateChecksum) {
  const body = {
    revision,
    binding,
    phase,
    digestVersion: 2,
    committed,
    candidateChecksum,
  }
  return { ...body, checksum: digest(body) }
}

function writeWitnessFile(storageRoot, binding, witnessObj) {
  const dir = path.join(storageRoot, '.pi', 'workflow-witnesses-v1', binding)
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  const file = path.join(dir, 'witness.json')
  fs.writeFileSync(file, JSON.stringify(witnessObj) + '\n', { mode: 0o600 })
  return { dir, file }
}

// =============================================================================
// 1. Pi R8 #1 (P1) — Inspection NEVER deletes the legacy witness that proves
//    the current live graph or has a higher revision than canonical
// =============================================================================

test('Pi R8 #1: inspect() reads live graph before legacy cleanup, NEVER deletes higher/matching legacy rev-2 witness, and NEVER proposes downgrading rev-2 to rev-1', t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A: Exact counterexample — live rev-2 graph + canonical rev-1 COMMITTED + legacy rev-2 COMMITTED
  {
    const ws = createTempWorkspace('pi-r8-1a-')
    t.after(ws.cleanup)

    const fullFile = path.join(ws.directory, 'dynamic-context.json')
    const canonicalBind = witnessBinding(ws.storageRoot, ws.directory, fullFile)
    const legacyBind = digest({ projectRoot: ws.storageRoot, directory: ws.directory, file: fullFile })
    assert.notEqual(legacyBind, canonicalBind)

    const doc1 = makeGraphDoc(1, 'stale-v1')
    const doc2 = makeGraphDoc(2, 'live-v2')
    fs.writeFileSync(fullFile, JSON.stringify(doc2) + '\n', { mode: 0o600 })

    const canonicalW1 = sealWitness(canonicalBind, 2, 'COMMITTED', doc1, digest(doc1))
    const legacyW2 = sealWitness(legacyBind, 4, 'COMMITTED', doc2, digest(doc2))
    writeWitnessFile(ws.storageRoot, canonicalBind, canonicalW1)
    const legacyLoc = writeWitnessFile(ws.storageRoot, legacyBind, legacyW2)

    // 1) Read-only inspect preserves legacy rev-2 witness and returns READY at rev-2
    const roStore = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      readOnly: true,
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    const roInspected = roStore.inspect()
    assert.equal(fs.existsSync(legacyLoc.file), true, 'readOnly inspect MUST NOT delete legacy rev-2 witness')
    assert.equal(roInspected.presence.state, 'READY')
    assert.equal(roInspected.presence.revision, 2)
    assert.equal(roInspected.state.payload, 'live-v2')

    // 2) Writable inspect ALSO preserves legacy rev-2 witness, returns READY rev-2, never downgrades to rev-1
    const rwStore = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    const rwInspected = rwStore.inspect()
    assert.equal(fs.existsSync(legacyLoc.file), true, 'writable inspect MUST NOT delete legacy rev-2 witness proving live graph')
    assert.equal(rwInspected.presence.state, 'READY')
    assert.equal(rwInspected.presence.revision, 2)
    const plan = rwStore.recoveryPlan(rwInspected)
    assert.equal(plan.recoveryRequired, false)
    assert.notEqual(plan.restoreRevision, 1, 'recoveryPlan MUST NEVER propose downgrading rev-2 to rev-1')
    assert.throws(
      () => rwStore.restore(canonicalW1.checksum),
      { code: 'GRAPH_RECOVERY_WITNESS_CHANGED' },
      'restore with stale canonical rev-1 checksum MUST be rejected',
    )
    assert.equal(JSON.parse(fs.readFileSync(fullFile, 'utf8')).revision, 2, 'live rev-2 graph must remain intact')

    // 3) Committing rev-3 advances canonical witness past rev-2 and ONLY THEN retires legacy rev-2
    rwStore.compareAndSwap(2, () => makeGraphDoc(3, 'promoted-v3'))
    assert.equal(rwStore.read().revision, 3)
    assert.equal(fs.existsSync(legacyLoc.file), false, 'legacy rev-2 may be retired once canonical commits rev-3')
  }

  // Part B: Missing live graph + stale canonical rev-1 + higher legacy rev-2 -> restores rev-2 (NEVER rev-1!)
  {
    const ws = createTempWorkspace('pi-r8-1b-')
    t.after(ws.cleanup)

    const fullFile = path.join(ws.directory, 'dynamic-context.json')
    const canonicalBind = witnessBinding(ws.storageRoot, ws.directory, fullFile)
    const legacyBind = digest({ projectRoot: ws.storageRoot, directory: ws.directory, file: fullFile })

    const doc1 = makeGraphDoc(1, 'stale-v1')
    const doc2 = makeGraphDoc(2, 'recoverable-v2')
    writeWitnessFile(ws.storageRoot, canonicalBind, sealWitness(canonicalBind, 2, 'COMMITTED', doc1, digest(doc1)))
    const legacyW2 = sealWitness(legacyBind, 4, 'COMMITTED', doc2, digest(doc2))
    const legacyLoc = writeWitnessFile(ws.storageRoot, legacyBind, legacyW2)

    const store = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    const plan = store.recoveryPlan()
    assert.equal(fs.existsSync(legacyLoc.file), true, 'inspect/recoveryPlan MUST NOT delete higher-rev legacy witness')
    assert.equal(plan.state, 'BOTH_GRAPHS_LOST')
    assert.equal(plan.canRestore, true)
    assert.equal(plan.restoreRevision, 2, 'recoveryPlan MUST propose restoring rev-2, NOT rev-1')
    assert.equal(plan.expectedWitnessChecksum, legacyW2.checksum)

    const restored = store.restore(plan.expectedWitnessChecksum)
    assert.equal(restored.restored, true)
    assert.equal(restored.revision, 2)
    assert.equal(store.read().payload, 'recoverable-v2')
  }

  // Part C: Live rev-2 graph + canonical rev-1 COMMITTED + legacy PREPARED proving rev-2
  {
    const ws = createTempWorkspace('pi-r8-1c-')
    t.after(ws.cleanup)

    const fullFile = path.join(ws.directory, 'dynamic-context.json')
    const canonicalBind = witnessBinding(ws.storageRoot, ws.directory, fullFile)
    const legacyBind = digest({ projectRoot: ws.storageRoot, directory: ws.directory, file: fullFile })

    const doc1 = makeGraphDoc(1, 'v1')
    const doc2 = makeGraphDoc(2, 'prepared-v2')
    fs.writeFileSync(fullFile, JSON.stringify(doc2) + '\n', { mode: 0o600 })

    writeWitnessFile(ws.storageRoot, canonicalBind, sealWitness(canonicalBind, 2, 'COMMITTED', doc1, digest(doc1)))
    const legacyPrep = sealWitness(legacyBind, 3, 'PREPARED', doc1, digest(doc2))
    const legacyLoc = writeWitnessFile(ws.storageRoot, legacyBind, legacyPrep)

    // Read-only inspect keeps legacy PREPARED intact and refuses downgrade
    const roStore = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      readOnly: true,
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    const roRes = roStore.inspect()
    assert.equal(fs.existsSync(legacyLoc.file), true, 'readOnly inspect MUST keep legacy PREPARED witness')
    assert.equal(roRes.presence.state, 'COMMIT_REQUIRES_RECONCILIATION')
    assert.equal(roStore.recoveryPlan(roRes).canRestore, false)

    // Writable inspect reconciles PREPARED -> canonical rev-2 COMMITTED
    const rwStore = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    const rwRes = rwStore.inspect()
    assert.equal(rwRes.presence.state, 'READY')
    assert.equal(rwRes.presence.revision, 2)
    assert.equal(rwRes.witness.binding, canonicalBind)
    assert.equal(rwRes.witness.phase, 'COMMITTED')
  }

  // Part D: Stale legacy rev-1 alongside canonical rev-2 COMMITTED matching live rev-2 -> safely retired
  {
    const ws = createTempWorkspace('pi-r8-1d-')
    t.after(ws.cleanup)

    const fullFile = path.join(ws.directory, 'dynamic-context.json')
    const canonicalBind = witnessBinding(ws.storageRoot, ws.directory, fullFile)
    const legacyBind = digest({ projectRoot: ws.storageRoot, directory: ws.directory, file: fullFile })

    const doc1 = makeGraphDoc(1, 'old-v1')
    const doc2 = makeGraphDoc(2, 'current-v2')
    fs.writeFileSync(fullFile, JSON.stringify(doc2) + '\n', { mode: 0o600 })
    writeWitnessFile(ws.storageRoot, canonicalBind, sealWitness(canonicalBind, 4, 'COMMITTED', doc2, digest(doc2)))
    const legacyLoc = writeWitnessFile(ws.storageRoot, legacyBind, sealWitness(legacyBind, 2, 'COMMITTED', doc1, digest(doc1)))

    const rwStore = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    assert.equal(rwStore.inspect().presence.state, 'READY')
    assert.equal(fs.existsSync(legacyLoc.file), false, 'superseded stale legacy rev-1 witness is safely retired after READY')
  }
})

// =============================================================================
// 2. Pi R8 #2 (P1) — Single pre-publication EIO after PREPARED witness rename
//    restores healthy rev-1 READY instead of stranding witness at PREPARED
// =============================================================================

test('Pi R8 #2: single EIO on witness syncDirectory immediately after PREPARED witness rename triggers onPrePublishAbort and restores rev-1 READY', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, async t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A: rev 1 -> rev 2 pre-publish witness syncDirectory EIO
  {
    const ws = createTempWorkspace('pi-r8-2a-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const ledger = adapter.openLedger({ validate, validateUpdate })
    ledger.compareAndSwap(0, () => makeGraphDoc(1, 'healthy-v1'))
    assert.equal(ledger.read().payload, 'healthy-v1')

    const bind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const witnessDir = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', bind)
    const witnessFile = path.join(witnessDir, 'witness.json')

    const origRename = fs.renameSync
    const origOpen = fs.openSync
    const origFsync = fs.fsyncSync
    let witnessRenamed = false
    let syncEioInjected = false
    let syncDirFd = null

    t.mock.method(fs, 'renameSync', (from, to) => {
      const res = origRename(from, to)
      if (String(to) === witnessFile && !witnessRenamed) {
        witnessRenamed = true
      }
      return res
    })
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpen(target, flags, mode)
      if (witnessRenamed && !syncEioInjected && String(target) === witnessDir) {
        syncDirFd = fd
      }
      return fd
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (syncDirFd !== null && fd === syncDirFd && !syncEioInjected) {
        syncEioInjected = true
        syncDirFd = null
        throw Object.assign(new Error('EIO: witness directory fsync failed after PREPARED rename'), { code: 'EIO' })
      }
      return origFsync(fd)
    })

    assert.throws(
      () => ledger.compareAndSwap(1, () => makeGraphDoc(2, 'aborted-v2')),
      { code: 'EIO' },
    )
    t.mock.restoreAll()
    assert.equal(witnessRenamed, true, 'PREPARED witness rename must have executed')
    assert.equal(syncEioInjected, true, 'single witness syncDirectory EIO must have fired')

    // Reopen fresh and verify healthy rev-1 READY (NOT stranded at COMMIT_REQUIRES_RECONCILIATION!)
    const fresh = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    const inspected = fresh.inspect({ reconcilePrepared: false })
    assert.equal(inspected.presence.state, 'READY', 'healthy rev-1 ledger MUST NOT be stranded at PREPARED after single syncDirectory EIO')
    assert.equal(inspected.witness.phase, 'COMMITTED')
    assert.equal(inspected.state.revision, 1)
    assert.equal(inspected.state.payload, 'healthy-v1')

    // Subsequent normal write succeeds cleanly
    fresh.compareAndSwap(1, () => makeGraphDoc(2, 'recovered-v2'))
    assert.equal(fresh.read().payload, 'recovered-v2')
  }

  // Part B: 0 -> 1 first-ever commit pre-publish witness syncDirectory EIO cleanly aborts to NEVER_CREATED
  {
    const ws = createTempWorkspace('pi-r8-2b-')
    t.after(ws.cleanup)

    const store = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    const bind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const witnessDir = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', bind)
    const witnessFile = path.join(witnessDir, 'witness.json')

    const origRename = fs.renameSync
    const origOpen = fs.openSync
    const origFsync = fs.fsyncSync
    let witnessRenamed = false
    let syncEioInjected = false
    let syncDirFd = null

    t.mock.method(fs, 'renameSync', (from, to) => {
      const res = origRename(from, to)
      if (String(to) === witnessFile && !witnessRenamed) witnessRenamed = true
      return res
    })
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpen(target, flags, mode)
      if (witnessRenamed && !syncEioInjected && String(target) === witnessDir) syncDirFd = fd
      return fd
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (syncDirFd !== null && fd === syncDirFd && !syncEioInjected) {
        syncEioInjected = true
        syncDirFd = null
        throw Object.assign(new Error('EIO: first PREPARED witness dir fsync failed'), { code: 'EIO' })
      }
      return origFsync(fd)
    })

    assert.throws(() => store.compareAndSwap(0, () => makeGraphDoc(1, 'first')), { code: 'EIO' })
    t.mock.restoreAll()
    assert.equal(syncEioInjected, true)
    assert.equal(store.inspect({ reconcilePrepared: false }).presence.state, 'NEVER_CREATED')
    assert.equal(fs.existsSync(witnessFile), false)
  }
})

// =============================================================================
// 3. Pi R8 #3 (P1) — openWorkflowStorage({ readOnly: true }) NEVER creates dirs,
//    SQLite, markers, or locks; opens SQLite read-only; segregates instance cache
// =============================================================================

test('Pi R8 #3: openWorkflowStorage({ readOnly: true }) never mutates disk on empty/absent store, opens SQLite strictly read-only, and segregates writer/reader cache', t => {
  // Part A: Absent directory — readOnly:true MUST NEVER mkdirSync!
  {
    const ws = createTempWorkspace('pi-r8-3a-')
    t.after(ws.cleanup)
    const absentDir = path.join(ws.storageRoot, 'never-created-dir')
    assert.equal(fs.existsSync(absentDir), false)

    assert.equal(
      openWorkflowStorage({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: absentDir, storageFormat: 'files', readOnly: true }),
      null,
    )
    assert.equal(fs.existsSync(absentDir), false, 'readOnly files open MUST NOT create absent directory')

    assert.equal(
      openWorkflowStorage({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: absentDir, storageFormat: 'auto', readOnly: true }),
      null,
    )
    assert.equal(fs.existsSync(absentDir), false, 'readOnly auto open MUST NOT create absent directory')

    assert.throws(
      () => openWorkflowStorage({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: absentDir, storageFormat: 'sqlite', readOnly: true }),
      { code: 'WORKFLOW_STORAGE_DATABASE_MISSING' },
    )
    assert.equal(fs.existsSync(absentDir), false, 'readOnly sqlite open on absent dir MUST NOT create directory')
  }

  // Part B: Empty existing directory + auto + readOnly:true creates ZERO files/SQLite/markers/locks
  {
    const ws = createTempWorkspace('pi-r8-3b-')
    t.after(ws.cleanup)
    assert.deepEqual(fs.readdirSync(ws.directory), [])

    const handle = openWorkflowStorage({ ...ws, storageFormat: 'auto', readOnly: true })
    assert.equal(handle, null, 'readOnly auto open on empty store must return null without creating SQLite')
    assert.deepEqual(fs.readdirSync(ws.directory), [], 'readOnly auto open MUST create ZERO files')
    assert.equal(fs.existsSync(path.join(ws.storageRoot, '.pi')), false, 'readOnly open MUST NOT create external identity dir')
  }

  // Part C: Existing SQLite store — writer & reader handles strictly segregated in cache
  {
    const ws = createTempWorkspace('pi-r8-3c-')
    let writer = null
    let reader = null
    let reader2 = null
    t.after(() => {
      try { reader2?.close() } catch {}
      try { reader?.close() } catch {}
      try { writer?.close() } catch {}
      ws.cleanup()
    })

    writer = openWorkflowStorage({ ...ws, storageFormat: 'sqlite', readOnly: false })
    assert.equal(writer.readOnly, false)
    assert.equal(writer.db.readOnly, false)
    writer.db.put('hello.txt', Buffer.from('world'), { publicBlob: true })

    // While writer is open and cached in instances, readOnly:true MUST NOT receive the writer!
    reader = openWorkflowStorage({ ...ws, storageFormat: 'auto', readOnly: true })
    assert.ok(reader, 'readOnly open on existing SQLite store must return read-only handle')
    assert.notEqual(reader, writer, 'instance cache MUST NEVER return cached writer to readOnly caller')
    assert.equal(reader.readOnly, true)
    assert.equal(reader.db.readOnly, true)

    // Reader can read committed data
    const info = reader.db.info('hello.txt', { publicOnly: true })
    assert.ok(info)
    assert.equal(reader.db.range(info).toString('utf8'), 'world')

    // Reader rejects ALL writes (WorkflowDatabase API, raw SQLite statements, backup)
    assert.throws(() => reader.db.put('evil.txt', Buffer.from('x'), { publicBlob: true }), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => reader.db.remove('hello.txt', { publicOnly: true }), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => reader.db.transaction(() => {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => reader.db.db.exec("INSERT INTO blob_tombstones(name) VALUES('x')"), /readonly/i)
    assert.throws(() => reader.backup(), { code: 'WORKFLOW_STORAGE_READ_ONLY' })

    // Closing writer and opening reader FIRST, then writer -> writer MUST NOT receive cached reader!
    writer.close()
    writer = null
    reader2 = openWorkflowStorage({ ...ws, storageFormat: 'sqlite', readOnly: true })
    assert.equal(reader2, reader, 'second readOnly open shares readOnly cache entry')

    writer = openWorkflowStorage({ ...ws, storageFormat: 'sqlite', readOnly: false })
    assert.notEqual(writer, reader, 'writable open MUST NOT receive cached readOnly handle')
    assert.equal(writer.readOnly, false)
    assert.equal(writer.db.readOnly, false)
    writer.db.put('second.txt', Buffer.from('ok'), { publicBlob: true })
    assert.ok(reader.db.info('second.txt', { publicOnly: true }))
  }
})

// =============================================================================
// 4. Pi R8 #4 (P1) — Read-only files ledger NEVER rewrites witness, NEVER
//    promotes PREPARED -> COMMITTED, and rejects restore()/compareAndSwap()
// =============================================================================

test('Pi R8 #4: read-only files TrackedGraphStore propagates readOnly to witness, never promotes PREPARED, never creates witness dir, and rejects restore/CAS/writeWitness', async t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A: PREPARED witness matching live graph -> readOnly inspect MUST NOT promote to COMMITTED
  {
    const ws = createTempWorkspace('pi-r8-4a-')
    t.after(ws.cleanup)

    const doc1 = makeGraphDoc(1, 'live-prepared-v1')
    fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), JSON.stringify(doc1) + '\n', { mode: 0o600 })
    const bind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const preparedW = sealWitness(bind, 1, 'PREPARED', null, digest(doc1))
    const { file: witnessFile } = writeWitnessFile(ws.storageRoot, bind, preparedW)

    const roStore = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      readOnly: true,
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    assert.equal(roStore.readOnly, true)
    assert.equal(roStore.witness.readOnly, true, 'primary witness store MUST inherit readOnly: true')

    const inspected = roStore.inspect({ reconcilePrepared: true })
    assert.equal(inspected.presence.state, 'COMMIT_REQUIRES_RECONCILIATION')
    assert.equal(JSON.parse(fs.readFileSync(witnessFile, 'utf8')).phase, 'PREPARED', 'readOnly inspect MUST NOT promote PREPARED to COMMITTED')
    assert.throws(() => roStore.compareAndSwap(0, () => doc1), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => roStore.writeWitness(preparedW, 'COMMITTED', doc1, digest(doc1)), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
  }

  // Part B: Deleted live graph + COMMITTED witness -> readOnly restore() MUST reject with WORKFLOW_STORAGE_READ_ONLY
  {
    const ws = createTempWorkspace('pi-r8-4b-')
    t.after(ws.cleanup)

    const writer = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    writer.compareAndSwap(0, () => makeGraphDoc(1, 'committed-v1'))
    const graphFile = path.join(ws.directory, 'dynamic-context.json')
    fs.unlinkSync(graphFile)

    const roAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
    t.after(async () => { await roAdapter.close() })
    const roLedger = roAdapter.openLedger({ validate, validateUpdate })
    const plan = roLedger.recoveryPlan()
    assert.equal(plan.state, 'BOTH_GRAPHS_LOST')
    assert.equal(plan.canRestore, true)

    assert.throws(
      () => roLedger.restore(plan.expectedWitnessChecksum),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
      'readOnly ledger.restore() MUST reject without recreating graph file',
    )
    assert.equal(fs.existsSync(graphFile), false, 'deleted graph file MUST remain absent after rejected readOnly restore()')
  }

  // Part C: Read-only TrackedGraphStore when primary witness directory does not exist yet
  {
    const ws = createTempWorkspace('pi-r8-4c-')
    t.after(ws.cleanup)
    const witnessRoot = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1')
    assert.equal(fs.existsSync(witnessRoot), false)

    const roStore = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      readOnly: true,
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    assert.equal(fs.existsSync(witnessRoot), false, 'readOnly TrackedGraphStore MUST NOT create witness directory')
    assert.equal(roStore.inspect().presence.state, 'NEVER_CREATED')
    assert.throws(() => roStore.compareAndSwap(0, () => makeGraphDoc(1)), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
  }
})

// =============================================================================
// 5. Pi R8 #5 (P1) — Files-mode recovery quarantines displaced damaged ledger
//    outside public blob namespace AND reserves damaged-graph-* / .damaged-graph-*
// =============================================================================

test('Pi R8 #5: files-mode restore() moves displaced damaged ledger into private witness dir (never public blob root) and hides/reserves damaged-graph-*', async t => {
  const { validate, validateUpdate } = graphValidators()
  const ws = createTempWorkspace('pi-r8-5-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const audit = adapter.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
  audit.compareAndSwap(0, () => makeGraphDoc(1, 'good-audit'))
  adapter.blobs.writeBytes('public.txt', Buffer.from('hello'))

  // Corrupt named ledger
  const auditFile = path.join(ws.directory, 'audit.json')
  fs.writeFileSync(auditFile, '{corrupt-audit-json', { mode: 0o600 })

  const plan = audit.recoveryPlan()
  assert.equal(plan.state, 'INVALID_AFTER_COMMIT')
  assert.equal(plan.canRestore, true)
  const restored = audit.restore(plan.expectedWitnessChecksum)
  assert.equal(restored.restored, true)
  assert.equal(audit.read().payload, 'good-audit')

  // Displaced file MUST be preserved inside private witness directory, NOT in ws.directory!
  assert.ok(restored.preservedDamagedFile, 'restore must return preservedDamagedFile path')
  assert.equal(fs.existsSync(restored.preservedDamagedFile), true)
  assert.equal(fs.readFileSync(restored.preservedDamagedFile, 'utf8'), '{corrupt-audit-json')
  assert.equal(
    pathContains(ws.directory, restored.preservedDamagedFile),
    false,
    'displaced damaged ledger MUST NOT be stored inside the public blob root',
  )
  assert.equal(
    pathContains(path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1'), restored.preservedDamagedFile),
    true,
    'displaced damaged ledger MUST reside in private witness directory',
  )
  assert.deepEqual(adapter.blobs.list(''), ['public.txt'], 'blobs.list() MUST NOT expose displaced damaged ledger')

  // Belt-and-suspenders: even if a legacy `damaged-graph-*` or `.damaged-graph-*` exists in ws.directory,
  // it is strictly reserved and hidden from public blobs & evidence!
  const legacyDamagedName = 'damaged-graph-11111111-2222-3333-4444-555555555555.json'
  const hiddenDamagedName = '.damaged-graph-11111111-2222-3333-4444-555555555555.json'
  fs.writeFileSync(path.join(ws.directory, legacyDamagedName), '{"secret":true}', { mode: 0o600 })
  fs.writeFileSync(path.join(ws.directory, hiddenDamagedName), '{"secret":true}', { mode: 0o600 })

  assert.equal(isReservedPhysicalStorageKey(legacyDamagedName), true)
  assert.equal(isReservedPhysicalStorageKey(hiddenDamagedName), true)
  assert.equal(isReservedLedgerFileName(legacyDamagedName), true)
  assert.equal(isReservedLedgerFileName(hiddenDamagedName), true)
  assert.deepEqual(adapter.blobs.list(''), ['public.txt'], 'planted damaged-graph-* files must be hidden from blobs.list()')
  for (const name of [legacyDamagedName, hiddenDamagedName]) {
    assert.throws(() => adapter.blobs.readText(name), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.writeBytes(name, Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.blobs.delete(name), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => adapter.evidence.readText('ledger', name), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
  }
})

// =============================================================================
// 6. Pi R8 #8 (P2) + DSH R11 #6 + OC R8 #4 — Hard-link rollback subdirectory
//    traversal, nested hard-link sharing, and rollback scan EIO poisoning
// =============================================================================

test('Pi R8 #8, DSH R11 #6 & OC R8 #4: hard-link rollback descends into sub/keep, shares one inode across nested tx aborts, and poisons odd epoch on rollback readdirSync EIO', t => {
  // Part A (Pi R8 #8): sub/A and sub/keep/B hard-linked -> shallow scan of `sub` MUST NOT block BFS descent into `sub/keep`!
  {
    const ws = createTempWorkspace('pi-r8-8a-')
    t.after(ws.cleanup)
    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

    fs.mkdirSync(path.join(ws.directory, 'sub', 'keep'), { recursive: true, mode: 0o700 })
    const fileA = path.join(ws.directory, 'sub', 'A')
    const fileB = path.join(ws.directory, 'sub', 'keep', 'B')
    fs.writeFileSync(fileA, 'shared-payload', { mode: 0o600 })
    fs.linkSync(fileA, fileB)
    const origStat = fs.lstatSync(fileA, { bigint: true })
    assert.equal(origStat.nlink, 2n)

    assert.throws(
      () => blobs.tx(tx => {
        tx.writeBytes('sub/A', Buffer.from('mutated-A'))
        throw new Error('ABORT_SUB_A')
      }),
      /ABORT_SUB_A/,
    )

    const afterA = fs.lstatSync(fileA, { bigint: true })
    const afterB = fs.lstatSync(fileB, { bigint: true })
    assert.equal(fs.readFileSync(fileA, 'utf8'), 'shared-payload')
    assert.equal(afterA.dev, afterB.dev)
    assert.equal(afterA.ino, afterB.ino, 'sub/A rollback MUST re-link to surviving sibling sub/keep/B')
    assert.equal(afterA.nlink, 2n)
  }

  // Part B (DSH R11 #6): Nested tx abort restoring `b` + outer abort restoring `a` share ONE inode (nlink === 2)
  {
    const ws = createTempWorkspace('pi-r8-dsh11-6-')
    t.after(ws.cleanup)
    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

    const fileA = path.join(ws.directory, 'a.txt')
    const fileB = path.join(ws.directory, 'b.txt')
    fs.writeFileSync(fileA, 'nested-shared-data', { mode: 0o600 })
    fs.linkSync(fileA, fileB)
    assert.equal(fs.lstatSync(fileA, { bigint: true }).nlink, 2n)

    assert.throws(
      () => blobs.tx(outer => {
        // Outer mutates `a` -> original inode now has nlink === 1 (only `b` remains)
        outer.writeBytes('a.txt', Buffer.from('outer-draft-a'))
        assert.throws(
          () => outer.tx(inner => {
            // Inner mutates `b` -> original inode now has ZERO links on disk!
            inner.writeBytes('b.txt', Buffer.from('inner-draft-b'))
            throw new Error('INNER_ABORT')
          }),
          /INNER_ABORT/,
        )
        // Outer caught inner abort, then outer ALSO aborts!
        throw new Error('OUTER_ABORT')
      }),
      /OUTER_ABORT/,
    )

    const statA = fs.lstatSync(fileA, { bigint: true })
    const statB = fs.lstatSync(fileB, { bigint: true })
    assert.equal(fs.readFileSync(fileA, 'utf8'), 'nested-shared-data')
    assert.equal(fs.readFileSync(fileB, 'utf8'), 'nested-shared-data')
    assert.equal(statA.dev, statB.dev)
    assert.equal(statA.ino, statB.ino, 'nested inner abort (b) + outer abort (a) MUST share ONE restored inode')
    assert.equal(statA.nlink, 2n)
  }

  // Part C (OC R8 #4): readdirSync EIO during hard-link rollback scan poisons rollback and keeps .blobs-tx.epoch ODD!
  {
    const ws = createTempWorkspace('pi-r8-oc8-4-')
    t.after(ws.cleanup)
    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

    fs.mkdirSync(path.join(ws.directory, 'sub', 'keep'), { recursive: true, mode: 0o700 })
    const fileA = path.join(ws.directory, 'sub', 'A')
    const fileB = path.join(ws.directory, 'sub', 'keep', 'B')
    const keepDir = path.join(ws.directory, 'sub', 'keep')
    fs.writeFileSync(fileA, 'keep-linked', { mode: 0o600 })
    fs.linkSync(fileA, fileB)

    const origLinkSync = fs.linkSync
    t.mock.method(fs, 'linkSync', (src, dst) => {
      if (String(dst).includes('.blobs-tx.pins-')) {
        throw Object.assign(new Error('ENOTSUP: pin unavailable, force fallback scan'), { code: 'ENOTSUP' })
      }
      return origLinkSync(src, dst)
    })

    const origReaddir = fs.readdirSync
    let injectScanEio = false
    t.mock.method(fs, 'readdirSync', (target, opts) => {
      if (injectScanEio && path.resolve(String(target)) === path.resolve(keepDir)) {
        throw Object.assign(new Error('EIO: readdir failed during rollback scan'), { code: 'EIO' })
      }
      return origReaddir(target, opts)
    })

    assert.throws(
      () => blobs.tx(tx => {
        tx.writeBytes('sub/A', Buffer.from('draft-A'))
        injectScanEio = true
        throw new Error('TX_TRIGGER_SCAN_EIO')
      }),
      err => err instanceof AggregateError && err.errors.some(e => e?.code === 'EIO'),
    )
    t.mock.restoreAll()

    const epoch = readBlobsTxEpoch(ws.directory)
    assert.ok(epoch, '.blobs-tx.epoch must exist')
    assert.equal(epoch.seq % 2, 1, 'rollback scan EIO MUST keep .blobs-tx.epoch ODD (never publish clean even epoch!)')
    assert.equal(epoch.state, 'rollback_failed')
    assert.throws(() => blobs.readText('sub/A'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  }
})

// =============================================================================
// 7. Pi R8 #9 (P2) & #10 (P2) — createPiHost close retry cache &
//    openJournal() / handles rejected during async shutdown
// =============================================================================

test('Pi R8 #9 & #10: createPiHost.storage.close() clears rejected cache for retry after journal.tx(), AND storage adapter rejects openJournal/openLedger/blobs during shutdown', async t => {
  // Part A (Pi R8 #9): createPiHost close retry in BOTH files and sqlite modes
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`pi-r8-9-${mode}-`)
    const host = createPiHost({ ...ws, storageFormat: mode })
    t.after(async () => { try { await host.storage.close() } finally { ws.cleanup() } })

    const journal = host.storage.openJournal()
    let rejectedClosePromise = null
    journal.tx(tx => {
      tx.setIndexVersion('r8-9-scope', 'v1')
      rejectedClosePromise = host.storage.close()
      // Active tx must remain usable after rejected close()!
      tx.setIndexVersion('r8-9-scope', 'v2')
    })

    await assert.rejects(rejectedClosePromise, { code: 'FLOW_ASYNC_TRANSACTION' })
    assert.equal(journal.getIndexVersion('r8-9-scope'), 'v2')

    // Retrying host.storage.close() AFTER journal.tx() completes MUST genuinely shut down!
    await host.storage.close()
    assert.throws(() => journal.getIndexVersion('r8-9-scope'), { code: 'FLOW_JOURNAL_CLOSED' })
    assert.throws(() => host.storage.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
  }

  // Part B (Pi R8 #10): openJournal(), openLedger(), blobs, evidence, acquireLease rejected while close() is awaiting flushBackup
  {
    const ws = createTempWorkspace('pi-r8-10-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    let releaseFlush
    const flushBlocked = new Promise(resolve => { releaseFlush = resolve })
    let flushEnteredResolve
    const flushEntered = new Promise(resolve => { flushEnteredResolve = resolve })
    const origFlush = adapter._storage.flushBackup.bind(adapter._storage)
    adapter._storage.flushBackup = async () => {
      flushEnteredResolve()
      await flushBlocked
      return origFlush()
    }

    const closePromise = adapter.close()
    await flushEntered

    const { validate, validateUpdate } = graphValidators()
    assert.throws(() => adapter.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.openLedger({ validate, validateUpdate }), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.writeBytes('k.txt', Buffer.from('x')), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.blobs.readBytes('k.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.evidence.same('ledger', 'k.txt', 'k.txt'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    await assert.rejects(() => adapter.acquireLease(), { code: 'WORKFLOW_STORAGE_CLOSED' })

    releaseFlush()
    await closePromise

    // Post-close also rejects cleanly
    assert.throws(() => adapter.openJournal(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => adapter.openLedger({ validate, validateUpdate }), { code: 'WORKFLOW_STORAGE_CLOSED' })
    // Idempotent close resolves
    await adapter.close()
  }
})

// =============================================================================
// 8. Pi R8 #11 (P2) — evidence.same('ledger', ...) honors files-mode read fence,
//    fails closed on odd epoch, and never observes uncommitted reservation
// =============================================================================

test('Pi R8 #11: evidence.same("ledger", ...) runs inside files-mode read fence, fails closed on odd epoch, and serializes provisional ledger reservations', async t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A: Stranded ODD .blobs-tx.epoch -> evidence.same('ledger', ...) MUST throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
  {
    const ws = createTempWorkspace('pi-r8-11a-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    adapter.blobs.writeBytes('doc.txt', Buffer.from('ok'))
    assert.equal(adapter.evidence.same('ledger', 'doc.txt', 'doc.txt'), true)
    assert.equal(adapter.evidence.same('unknown', 'doc.txt', 'doc.txt'), false)

    // Plant stranded odd epoch
    fs.writeFileSync(
      path.join(ws.directory, BLOBS_TX_EPOCH_FILE),
      JSON.stringify({ seq: 3, txId: 'stranded', state: 'rollback_failed' }) + '\n',
      { mode: 0o600 },
    )
    assert.throws(
      () => adapter.evidence.same('ledger', 'doc.txt', 'doc.txt'),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
      'evidence.same("ledger", ...) MUST fail closed on stranded ODD epoch',
    )
  }

  // Part B: In-flight / failed provisional named-ledger reservation
  {
    const ws = createTempWorkspace('pi-r8-11b-')
    const adapterA = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const adapterB = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => {
      try { await adapterA.close() } finally {
        try { await adapterB.close() } finally { ws.cleanup() }
      }
    })

    const auditA = adapterA.openLedger({ validate, validateUpdate, fileName: 'audit.json' })
    let sawDuringInFlight = null

    assert.throws(
      () => auditA.compareAndSwapPrepared(
        0,
        () => makeGraphDoc(1, 'provisional'),
        () => {
          // Adapter A holds .blobs-tx.lock -> Adapter B's evidence.same MUST fail with EBUSY (serialized!)
          try {
            adapterB.evidence.same('ledger', 'audit.json', 'audit.json')
            sawDuringInFlight = 'OBSERVED_WITHOUT_FENCE'
          } catch (error) {
            sawDuringInFlight = error.code
          }
          throw Object.assign(new Error('ABORT_PREPARE'), { code: 'ABORT_PREPARE' })
        },
      ),
      { code: 'ABORT_PREPARE' },
    )
    assert.equal(sawDuringInFlight, 'EBUSY', 'concurrent adapter evidence.same MUST be fenced with EBUSY during in-flight ledger commit')
    // After failed provisional creation, audit.json is NOT reserved -> same(x, x) === true!
    assert.equal(adapterB.evidence.same('ledger', 'audit.json', 'audit.json'), true)

    // After genuine commit, audit.json IS reserved -> same(x, x) === false!
    auditA.compareAndSwap(0, () => makeGraphDoc(1, 'committed-audit'))
    assert.equal(adapterB.evidence.same('ledger', 'audit.json', 'audit.json'), false)
  }
})

// =============================================================================
// 9. Pi R8 #12 (P2) — pathContains / withinWorkspace / createPiHost distinguish
//    case-sensitive NTFS siblings (C:/Data/Jobs vs C:/Data/jobs)
// =============================================================================

test('Pi R8 #12: pathContains, withinWorkspace, and createPiHost distinguish case-sensitive Windows siblings Jobs vs jobs', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  // Part A: Real distinct CS sibling directories with platform:'win32' + createPiHost
  {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r8-12a-'))
    t.after(() => { try { fs.rmSync(base, { recursive: true, force: true }) } catch {} })

    const jobsUpper = path.join(base, 'Jobs')
    const jobsLower = path.join(base, 'jobs')
    fs.mkdirSync(jobsUpper, { mode: 0o700 })
    fs.mkdirSync(jobsLower, { mode: 0o700 })
    fs.writeFileSync(path.join(jobsLower, 'secret.txt'), 'sibling-data')

    assert.equal(pathContains(jobsUpper, jobsLower, 'win32'), false)
    assert.equal(pathContains(jobsUpper, path.join(jobsLower, 'secret.txt'), 'win32'), false)
    assert.equal(withinWorkspace(jobsUpper, path.join(jobsLower, 'secret.txt'), 'win32'), false)
    assert.equal(pathContains(jobsUpper, path.join(jobsUpper, 'inside.txt'), 'win32'), true)
    assert.equal(withinWorkspace(jobsUpper, path.join(jobsUpper, 'inside.txt'), 'win32'), true)

    // createPiHost with directory=Jobs and projectRoot=jobs MUST NOT falsely throw PRIVATE_STORE_CONTAINS_WORKSPACE!
    const host = createPiHost({
      projectRoot: jobsLower,
      storageRoot: base,
      directory: jobsUpper,
      storageFormat: 'files',
      platform: 'win32',
    })
    await host.storage.close()
  }

  // Part B: Mocked Windows drive paths C:\Data\Jobs vs C:\Data\jobs (CS vs CI)
  {
    const makeStat = (dev, ino, isDir = true) => ({
      dev: BigInt(dev),
      ino: BigInt(ino),
      isDirectory: () => isDir,
      isSymbolicLink: () => false,
      isFile: () => !isDir,
    })

    // B1: Case-sensitive NTFS — distinct (dev, ino)
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    t.mock.method(fs, 'lstatSync', (target, opts) => {
      const s = String(target)
      if (s === 'C:\\Data\\Jobs') return makeStat(1, 100)
      if (s === 'C:\\Data\\jobs') return makeStat(1, 200)
      return origLstat(target, opts)
    })
    t.mock.method(fs, 'statSync', (target, opts) => {
      const s = String(target)
      if (s === 'C:\\Data\\Jobs') return makeStat(1, 100)
      if (s === 'C:\\Data\\jobs') return makeStat(1, 200)
      return origStat(target, opts)
    })

    assert.equal(pathContains('C:/Data/Jobs', 'C:/Data/jobs', 'win32'), false)
    assert.equal(pathContains('C:/Data/Jobs', 'C:/Data/jobs/file.txt', 'win32'), false)
    assert.equal(withinWorkspace('C:/Data/Jobs', 'C:/Data/jobs/file.txt', 'win32'), false)
    t.mock.restoreAll()

    // B2: Case-insensitive NTFS — identical (dev, ino) -> STILL returns true
    t.mock.method(fs, 'lstatSync', (target, opts) => {
      const s = String(target)
      if (s === 'C:\\Data\\Jobs' || s === 'C:\\Data\\jobs') return makeStat(1, 100)
      return origLstat(target, opts)
    })
    t.mock.method(fs, 'statSync', (target, opts) => {
      const s = String(target)
      if (s === 'C:\\Data\\Jobs' || s === 'C:\\Data\\jobs') return makeStat(1, 100)
      return origStat(target, opts)
    })

    assert.equal(pathContains('C:/Data/Jobs', 'C:/Data/jobs/file.txt', 'win32'), true)
    assert.equal(withinWorkspace('C:/Data/Jobs', 'C:/Data/jobs/file.txt', 'win32'), true)
    t.mock.restoreAll()
  }
})

// =============================================================================
// 10. Pi R8 #13 (P2) — Transient Windows case-probe EIO/EACCES/EPERM propagates
//     instead of silently changing durable storePathKey() / identity()
// =============================================================================

test('Pi R8 #13: transient Windows case-probe EIO/EACCES/EPERM propagates from storePathKey, storageBinding, witnessBinding, ledgerDirKey, and adapter.identity()', async t => {
  const makeStat = (dev, ino) => ({
    dev: BigInt(dev),
    ino: BigInt(ino),
    isDirectory: () => true,
    isSymbolicLink: () => false,
    isFile: () => false,
  })

  const origLstat = fs.lstatSync
  const origReaddir = fs.readdirSync

  // Baseline CI Windows dir: C:\Data\Work and C:\Data\wORK resolve to same inode -> 'c:\data\work'
  let injectedCode = null
  t.mock.method(fs, 'lstatSync', (target, opts) => {
    const s = String(target)
    if (s === 'C:\\' || s === 'C:\\Data') return makeStat(1, 10)
    if (s === 'C:\\Data\\Work') return makeStat(1, 20)
    if (s === 'C:\\Data\\wORK') {
      if (injectedCode) {
        throw Object.assign(new Error(`${injectedCode}: transient probe error`), { code: injectedCode })
      }
      return makeStat(1, 20)
    }
    if (s === 'C:\\dATA') return makeStat(1, 10)
    return origLstat(target, opts)
  })
  t.mock.method(fs, 'readdirSync', (target, opts) => {
    const s = String(target)
    if (s === 'C:\\') return ['Data']
    if (s === 'C:\\Data') return ['Work']
    return origReaddir(target, opts)
  })

  const baselineKey = storePathKey('C:\\Data\\Work', 'win32')
  assert.equal(baselineKey, 'c:\\data\\work')

  for (const code of ['EIO', 'EACCES', 'EPERM']) {
    injectedCode = code
    assert.throws(() => storePathKey('C:\\Data\\Work', 'win32'), { code })
    assert.throws(() => storageBinding('C:\\Data', 'C:\\Data\\Work', 'win32'), { code })
    assert.throws(() => witnessBinding('C:\\Data', 'C:\\Data\\Work', 'dynamic-context.json', 'win32'), { code })
  }

  // Also test ledgerDirKey when probe lstatSync throws EIO
  injectedCode = null
  t.mock.restoreAll()

  const ws = createTempWorkspace('pi-r8-13-adapter-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files', platform: 'win32' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })
  const baseId = adapter.identity()
  assert.ok(baseId)

  const origLstat2 = fs.lstatSync
  t.mock.method(fs, 'lstatSync', (target, opts) => {
    if (String(target).includes('wORKFLOW') || String(target).includes('WORKFLOW')) {
      throw Object.assign(new Error('EIO: transient lstat failure'), { code: 'EIO' })
    }
    return origLstat2(target, opts)
  })
  assert.throws(() => adapter.identity(), { code: 'EIO' })
  // Also verify ledgerDirKey propagates EIO on both direct dir stat AND zero-inode segment probe!
  assert.throws(() => ledgerDirKey(path.join(ws.storageRoot, 'wORKFLOW'), 'win32'), { code: 'EIO' })
  t.mock.restoreAll()
  assert.equal(adapter.identity(), baseId, 'identity MUST remain identical once transient EIO clears')
})

// =============================================================================
// 11. Proactive Cross-Pollinations from OpenCode R8 (#2, #5, #6, #7)
// =============================================================================

test('OC R8 #2: auto open ignores ephemeral .unitflow-probe-* AND stamps .workflow-format-v1 when selecting files mode so two writable auto opens never split-brain', t => {
  // Part A: Ephemeral .unitflow-probe-* does NOT trick auto into files mode
  {
    const ws = createTempWorkspace('pi-r8-oc2-probe-')
    let handle = null
    t.after(() => { try { handle?.close() } finally { ws.cleanup() } })

    fs.mkdirSync(path.join(ws.directory, '.unitflow-probe-ephemeral-dir'), { mode: 0o700 })
    fs.writeFileSync(path.join(ws.directory, '.unitflow-probe-ephemeral-file'), 'probe', { mode: 0o600 })

    handle = openWorkflowStorage({ ...ws, storageFormat: 'auto' })
    assert.ok(handle, 'auto open MUST ignore ephemeral .unitflow-probe-* and select SQLite cleanly')
    assert.equal(fs.existsSync(path.join(ws.directory, 'workflow.sqlite')), true)
  }

  // Part B: Writable auto selecting files mode (via transient legacy artifact) stamps .workflow-format-v1
  {
    const ws = createTempWorkspace('pi-r8-oc2-stamp-')
    t.after(ws.cleanup)

    const lockFile = path.join(ws.directory, '.direct-execution.lock')
    fs.writeFileSync(lockFile, '', { mode: 0o600 })

    const first = openWorkflowStorage({ ...ws, storageFormat: 'auto' })
    assert.equal(first, null, 'first auto open sees legacy artifact and selects files mode')
    assert.equal(
      fs.existsSync(path.join(ws.directory, '.workflow-format-v1')),
      true,
      'writable auto selecting files mode MUST stamp .workflow-format-v1',
    )

    // Even after the transient legacy entry disappears, a second writable auto open MUST stay in files mode!
    fs.unlinkSync(lockFile)
    const second = openWorkflowStorage({ ...ws, storageFormat: 'auto' })
    assert.equal(second, null, 'second auto open MUST stay in files mode instead of creating workflow.sqlite')
    assert.equal(fs.existsSync(path.join(ws.directory, 'workflow.sqlite')), false)
  }
})

test('OC R8 #5: NTFS-like case-insensitive + non-Unicode-normalizing directory keeps NFC Café and NFD Cafe\\u0301 distinct during tx rollback', t => {
  const ws = createTempWorkspace('pi-r8-oc5-ntfs-')
  t.after(ws.cleanup)
  const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

  const nfcName = 'Caf\u00e9' // NFC: U+00E9
  const nfdName = 'Cafe\u0301' // NFD: 'e' + U+0301
  const nfcUpper = 'CAF\u00c9' // NFC uppercase — aliases nfcName on CI NTFS!
  const nfcPath = path.join(ws.directory, nfcName)
  const nfdPath = path.join(ws.directory, nfdName)
  const nfdDiskPath = process.platform === 'darwin' ? path.join(ws.directory, 'Cafe__U0301__') : nfdPath
  fs.writeFileSync(nfcPath, 'orig-nfc', { mode: 0o600 })
  fs.writeFileSync(nfdDiskPath, 'orig-nfd', { mode: 0o600 })

  // Mock NTFS-like case-insensitive (NFC case-variants map to nfcPath, NFD case-variants map to nfdDiskPath)
  // WITHOUT Unicode normalization (NFC !== NFD remain completely distinct files on disk!).
  const mapNtfs = target => {
    const str = String(target)
    if (path.resolve(path.dirname(str)) === path.resolve(ws.directory)) {
      const base = path.basename(str)
      if (base.toLowerCase() === nfcName.toLowerCase()) return nfcPath
      if (base.toLowerCase() === nfdName.toLowerCase()) return nfdDiskPath
    }
    return target
  }
  const origLstat = fs.lstatSync
  const origStat = fs.statSync
  const origOpen = fs.openSync
  const origRename = fs.renameSync
  const origUnlink = fs.unlinkSync
  const origLink = fs.linkSync
  const origRealpath = fs.realpathSync
  const origReaddir = fs.readdirSync
  t.mock.method(fs, 'lstatSync', (target, opts) => origLstat(mapNtfs(target), opts))
  t.mock.method(fs, 'statSync', (target, opts) => origStat(mapNtfs(target), opts))
  t.mock.method(fs, 'openSync', (target, flags, mode) => origOpen(mapNtfs(target), flags, mode))
  t.mock.method(fs, 'renameSync', (from, to) => origRename(mapNtfs(from), mapNtfs(to)))
  t.mock.method(fs, 'unlinkSync', target => origUnlink(mapNtfs(target)))
  t.mock.method(fs, 'linkSync', (from, to) => origLink(mapNtfs(from), mapNtfs(to)))
  t.mock.method(fs, 'realpathSync', (target, opts) => origRealpath(mapNtfs(target), opts))
  t.mock.method(fs, 'readdirSync', (target, opts) => {
    const res = origReaddir(mapNtfs(target), opts)
    if (process.platform !== 'darwin' || !Array.isArray(res)) return res
    return res.map(e => (typeof e === 'string'
      ? (e === 'Cafe__U0301__' ? nfdName : e)
      : (e.name === 'Cafe__U0301__' ? Object.create(e, { name: { value: nfdName, enumerable: true } }) : e)))
  })

  assert.throws(
    () => blobs.tx(tx => {
      tx.writeBytes(nfcName, Buffer.from('draft-nfc-1'))
      tx.writeBytes(nfdName, Buffer.from('draft-nfd-1'))
      // Uppercase NFC alias should fold to nfcName, NOT overwrite nfdName's pre-image
      tx.writeBytes(nfcUpper, Buffer.from('draft-nfc-upper'))
      throw new Error('ABORT_NTFS_UNICODE')
    }),
    /ABORT_NTFS_UNICODE/,
  )
  t.mock.restoreAll()

  assert.equal(fs.readFileSync(nfcPath, 'utf8'), 'orig-nfc', 'NFC Café MUST restore to orig-nfc')
  assert.equal(fs.readFileSync(nfdDiskPath, 'utf8'), 'orig-nfd', 'NFD Cafe\\u0301 MUST NOT alias NFC Café and MUST restore to orig-nfd')
})

test('OC R8 #6: CS parent + CI child sibling stores Jobs and jobs fold strictly by parent sensitivity and NEVER cross-apply reentrant exemptions or reservations', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  // Part A: Zero-inode Windows simulation where parent C:\Data is CS while BOTH C:\Data\Jobs and C:\Data\jobs are CI children!
  {
    const makeZeroInoDir = () => ({
      dev: 0n,
      ino: 0n,
      isDirectory: () => true,
      isSymbolicLink: () => false,
      isFile: () => false,
    })
    const makeCiFile = ino => ({
      dev: 1n,
      ino: BigInt(ino),
      isDirectory: () => false,
      isSymbolicLink: () => false,
      isFile: () => true,
    })
    const origLstat = fs.lstatSync
    const origLinkSync = fs.linkSync
    t.mock.method(fs, 'linkSync', (src, dst) => {
      if (String(dst).includes('.blobs-tx.pins-')) {
        throw Object.assign(new Error('ENOTSUP: pin unavailable, force fallback scan'), { code: 'ENOTSUP' })
      }
      return origLinkSync(src, dst)
    })

    const origReaddir = fs.readdirSync
    t.mock.method(fs, 'lstatSync', (target, opts) => {
      const s = String(target)
      if (s === 'C:\\' || s === 'C:\\Data' || s === 'C:\\Data\\Jobs' || s === 'C:\\Data\\jobs') {
        return makeZeroInoDir()
      }
      // Inside Jobs/ and jobs/, children ARE case-insensitive (Item === iTEM)!
      if (s === 'C:\\Data\\Jobs\\Item' || s === 'C:\\Data\\Jobs\\iTEM') return makeCiFile(501)
      if (s === 'C:\\Data\\jobs\\Item' || s === 'C:\\Data\\jobs\\iTEM') return makeCiFile(502)
      return origLstat(target, opts)
    })
    t.mock.method(fs, 'readdirSync', (target, opts) => {
      const s = String(target)
      if (s === 'C:\\') return ['Data']
      if (s === 'C:\\Data') return ['Jobs', 'jobs']
      if (s === 'C:\\Data\\Jobs') return ['Item']
      if (s === 'C:\\Data\\jobs') return ['Item']
      return origReaddir(target, opts)
    })

    const keyUpper = ledgerDirKey('C:\\Data\\Jobs', 'win32')
    const keyLower = ledgerDirKey('C:\\Data\\jobs', 'win32')
    assert.notEqual(
      keyUpper,
      keyLower,
      'CS parent + CI child siblings Jobs and jobs MUST produce distinct ledgerDirKeys (never folded by child CI!)',
    )
    t.mock.restoreAll()
  }

  // Part B: Real sibling stores Jobs and jobs — reservations and active ledger lock state NEVER leak across siblings!
  {
    const { validate, validateUpdate } = graphValidators()
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r8-oc6-real-'))
    t.after(() => { try { fs.rmSync(base, { recursive: true, force: true }) } catch {} })

    const jobsUpper = path.join(base, 'Jobs')
    const jobsLower = path.join(base, 'jobs')
    fs.mkdirSync(jobsUpper, { mode: 0o700 })
    fs.mkdirSync(jobsLower, { mode: 0o700 })

    // Register named ledger in Jobs -> MUST NOT reserve audit.json in jobs!
    registerReservedLedgerFile(jobsUpper, 'oc6-isolated-audit.json', 'win32')
    assert.equal(isReservedLedgerFile(jobsUpper, 'oc6-isolated-audit.json', base, 'win32'), true)
    assert.equal(isReservedLedgerFile(jobsLower, 'oc6-isolated-audit.json', base, 'win32'), false)

    // Active ledger commit lock in Jobs -> MUST NOT grant reentrant exemption (or EBUSY) to jobs!
    const sharedOwner = Symbol('shared-owner')
    const storeUpper = new FileGraphStore({
      projectRoot: base,
      directory: jobsUpper,
      fileName: 'dynamic-context.json',
      ownerToken: sharedOwner,
      platform: 'win32',
      validator: validate,
      updateValidator: validateUpdate,
    })
    let upperLockStateDuringCommit = null
    let lowerLockStateDuringCommit = null
    storeUpper.compareAndSwapPrepared(
      0,
      () => makeGraphDoc(1, 'upper-v1'),
      () => {
        upperLockStateDuringCommit = getActiveLedgerBlobsLockState(jobsUpper, sharedOwner, 'win32')
        lowerLockStateDuringCommit = getActiveLedgerBlobsLockState(jobsLower, sharedOwner, 'win32')
      },
    )
    assert.equal(upperLockStateDuringCommit, 'same_owner')
    assert.equal(lowerLockStateDuringCommit, 'none', 'Jobs active ledger lock MUST NEVER cross-apply reentrant exemption to sibling jobs')
  }
})

test('OC R8 #7: files-mode TrackedGraphStore.restore() fails closed with WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION when .blobs-tx.epoch is stranded ODD', async t => {
  const { validate, validateUpdate } = graphValidators()
  const ws = createTempWorkspace('pi-r8-oc7-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const ledger = adapter.openLedger({ validate, validateUpdate })
  ledger.compareAndSwap(0, () => makeGraphDoc(1, 'committed-v1'))
  const graphFile = path.join(ws.directory, 'dynamic-context.json')
  fs.unlinkSync(graphFile)

  const plan = ledger.recoveryPlan()
  assert.equal(plan.state, 'BOTH_GRAPHS_LOST')
  assert.equal(plan.canRestore, true)

  // Strand .blobs-tx.epoch at ODD sequence number
  const epochFile = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
  fs.writeFileSync(
    epochFile,
    JSON.stringify({ seq: 5, txId: 'crashed-tx', state: 'rollback_failed' }) + '\n',
    { mode: 0o600 },
  )

  assert.throws(
    () => ledger.restore(plan.expectedWitnessChecksum),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
    'files-mode restore() MUST fail closed when .blobs-tx.epoch is stranded ODD',
  )
  assert.equal(fs.existsSync(graphFile), false, 'restored graph MUST NOT be published over stranded ODD blob epoch')
  assert.equal(readBlobsTxEpoch(ws.directory).seq, 5, 'stranded ODD epoch MUST remain ODD')

  // Once epoch is clean EVEN, restore() succeeds cleanly
  fs.writeFileSync(
    epochFile,
    JSON.stringify({ seq: 6, txId: 'crashed-tx' }) + '\n',
    { mode: 0o600 },
  )
  const restored = ledger.restore(plan.expectedWitnessChecksum)
  assert.equal(restored.restored, true)
  assert.equal(restored.revision, 1)
  assert.equal(ledger.read().payload, 'committed-v1')
  assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0, 'epoch MUST be clean EVEN after successful restore()')
})
