// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 9 Storage, Witness, Containment,
 * Rollback & Lifecycle Fixes (#1, #2, #3, #4, #5, #6, #10, #11, #12, #13, #14,
 * #15, #18) PLUS cross-pollinated DSH R12 #5 (zero lockfiles on read-only ops).
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { digest } from 'unitflow-core/graph'
import { installedGraphRelease } from 'unitflow-core/compatibility'

import { createPiHost } from '../adapter/pi-host.mjs'
import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createWorkspace } from '../adapter/workspace.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import {
  openWorkflowStorage,
  storageBinding,
  storePathKey,
  witnessBinding,
} from '../adapter/workflow-io.mjs'
import { WorkflowDatabase } from '../adapter/workflow-database.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  isReservedLedgerFile,
  ledgerDirKey,
  readBlobsTxEpoch,
} from '../platform/store.mjs'
import { realProjectPath } from '../platform/evidence.mjs'
import {
  canonicalDirKey,
  pathContains,
  probeParentDirCaseSensitive,
  withinWorkspace,
} from '../platform/fs.mjs'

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


function createTempWorkspace(prefix = 'pi-r9-storage-') {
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

function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex')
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

// =============================================================================
// 1. Pi R9 #1 (P1) + DSH R12 #5 — Files-mode readOnly: true blocks ALL blob &
//    journal mutations AND creates ZERO lockfiles on read-only / checkOnly ops
// =============================================================================

test('Pi R9 #1 + DSH R12 #5: files-mode readOnly adapter rejects all blob/journal writes and creates ZERO lockfiles or sidecars on read-only ops', async t => {
  const installed = installedGraphRelease()

  // Part A: Empty workflow directory with readOnly: true adapter
  {
    const ws = createTempWorkspace('pi-r9-1a-')
    const ro = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
    t.after(async () => { try { await ro.close() } finally { ws.cleanup() } })

    // Read-only blob operations MUST NOT create .blobs-tx.lock or .blobs-tx.epoch
    assert.equal(ro.blobs.exists('sample.txt'), false)
    assert.deepEqual(ro.blobs.list(), [])
    assert.equal(ro.blobs.stat('sample.txt'), null)
    assert.throws(() => ro.blobs.readText('sample.txt'), { code: 'ENOENT' })
    assert.equal(ro.blobs.usageBytes(), 0)

    // Mutating blob operations MUST fail closed with WORKFLOW_STORAGE_READ_ONLY
    assert.throws(
      () => ro.blobs.writeBytes('sample.txt', Buffer.from('illegal')),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    assert.throws(
      () => ro.blobs.writeJson('sample.json', { bad: true }),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    assert.throws(
      () => ro.blobs.delete('sample.txt'),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    assert.throws(
      () => ro.blobs.tx(() => {}),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )

    // openJournal() on empty read-only files dir MUST NOT create flow-journal.sqlite
    const journal = ro.openJournal()
    assert.equal(fs.existsSync(path.join(ws.directory, 'flow-journal.sqlite')), false)
    assert.equal(journal.getIndexVersion('s'), undefined)
    assert.deepEqual(journal.listStepsOrdered('inv-1'), [])
    assert.equal(journal.countSteps('inv-1'), 0)
    assert.deepEqual(journal.queryEntries('event', ['s']), { rows: [], cursor: 0, through: 0 })
    assert.throws(() => journal.setIndexVersion('s', 'v1'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => journal.tx(() => {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    journal.close()

    // admitRelease({ checkOnly: true }) & admitRelease() MUST NOT create .workflow-open.lock
    assert.doesNotThrow(() => ro.admitRelease(installed, { checkOnly: true }))
    assert.throws(() => ro.admitRelease(installed), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    await assert.rejects(() => ro.acquireLease(), { code: 'WORKFLOW_STORAGE_READ_ONLY' })

    // Directory MUST remain 100% empty — ZERO files or lockfiles created!
    assert.deepEqual(fs.readdirSync(ws.directory), [])
  }

  // Part B: Populated files-mode directory opened readOnly: true — reads succeed
  // cleanly with ZERO .blobs-tx.lock / .workflow-open.lock created!
  {
    const ws = createTempWorkspace('pi-r9-1b-')
    t.after(ws.cleanup)

    const writer = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    writer.blobs.writeBytes('hello.txt', Buffer.from('world'))
    const wj = writer.openJournal()
    wj.setIndexVersion('scope-a', 'v1')
    await writer.close()

    // Remove any existing lockfiles so we can verify readOnly NEVER recreates them
    for (const lockName of ['.blobs-tx.lock', '.blobs-tx.lock.owner', '.workflow-open.lock']) {
      try { fs.unlinkSync(path.join(ws.directory, lockName)) } catch {}
    }

    const ro = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
    t.after(async () => { await ro.close() })

    assert.equal(ro.blobs.exists('hello.txt'), true)
    assert.equal(ro.blobs.readText('hello.txt'), 'world')
    assert.equal(ro.blobs.stat('hello.txt')?.size, 5)
    assert.deepEqual(ro.blobs.list(), ['hello.txt'])

    const rj = ro.openJournal()
    assert.equal(rj.getIndexVersion('scope-a'), 'v1')
    assert.throws(() => rj.setIndexVersion('scope-a', 'v2'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    rj.close()

    assert.doesNotThrow(() => ro.admitRelease(installed, { checkOnly: true }))
    assert.equal(fs.existsSync(path.join(ws.directory, '.blobs-tx.lock')), false, 'readOnly blob ops MUST NOT create .blobs-tx.lock')
    assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-open.lock')), false, 'checkOnly admitRelease MUST NOT create .workflow-open.lock')

    // Writable files-mode admitRelease({ checkOnly: true }) ALSO creates ZERO .workflow-open.lock
    const rw2 = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { await rw2.close() })
    try { fs.unlinkSync(path.join(ws.directory, '.workflow-open.lock')) } catch {}
    assert.doesNotThrow(() => rw2.admitRelease(installed, { checkOnly: true }))
    assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-open.lock')), false, 'writable checkOnly admitRelease MUST NOT create .workflow-open.lock')
  }
})

// =============================================================================
// 2. Pi R9 #2 (P1) — SQLite path lookup NEVER crosses reader/writer connection
//    boundary (blobs.writeBytes, evidence.readText/current/verify, blobs.*)
// =============================================================================

test('Pi R9 #2: read-only SQLite adapter uses strictly its own query_only connection and never writes through or reads uncommitted data from concurrent writer', async t => {
  const ws = createTempWorkspace('pi-r9-2-')
  const writer = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  const reader = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true })
  t.after(async () => {
    try { await reader.close() } finally {
      try { await writer.close() } finally { ws.cleanup() }
    }
  })

  assert.notEqual(reader._storage.db, writer._storage.db, 'reader and writer MUST have distinct WorkflowDatabase handles')
  assert.equal(reader._storage.db.readOnly, true)

  // Seed committed baseline blob
  writer.blobs.writeBytes('existing.txt', Buffer.from('committed-v1'))
  const v1Sha = sha256Hex('committed-v1')
  assert.equal(reader.blobs.readText('existing.txt'), 'committed-v1')
  assert.equal(reader.evidence.readText('ledger', 'existing.txt'), 'committed-v1')

  // 1) Reader MUST reject writes with WORKFLOW_STORAGE_READ_ONLY (never writing via global writer registry!)
  assert.throws(
    () => reader.blobs.writeBytes('leaked.txt', Buffer.from('should-never-exist')),
    { code: 'WORKFLOW_STORAGE_READ_ONLY' },
  )
  assert.equal(writer.blobs.exists('leaked.txt'), false)

  // 2) While writer holds an uncommitted (soon-to-roll-back) transaction, reader MUST NOT
  //    observe writer's uncommitted writes via evidence.* OR blobs.*!
  const ROLLBACK = new Error('INTENTIONAL_ROLLBACK')
  let checkedInsideTx = false
  assert.throws(() => {
    writer._storage.db.transaction(() => {
      writer.blobs.writeBytes('tentative.txt', Buffer.from('uncommitted-new'))
      writer.blobs.writeBytes('existing.txt', Buffer.from('uncommitted-v2'))

      // Writer itself sees its own tentative writes inside the tx
      assert.equal(writer.blobs.readText('tentative.txt'), 'uncommitted-new')
      assert.equal(writer.evidence.readText('ledger', 'tentative.txt'), 'uncommitted-new')
      assert.equal(writer.evidence.readText('ledger', 'existing.txt'), 'uncommitted-v2')

      // Reader MUST read strictly through its own query_only=1 connection!
      assert.throws(() => reader.evidence.readText('ledger', 'tentative.txt'), { code: 'ENOENT' })
      assert.equal(reader.evidence.readText('ledger', 'existing.txt'), 'committed-v1')
      assert.equal(reader.blobs.exists('tentative.txt'), false)
      assert.equal(reader.blobs.stat('tentative.txt'), null)
      assert.deepEqual(reader.blobs.list(), ['existing.txt'])
      assert.throws(() => reader.blobs.readText('tentative.txt'), { code: 'ENOENT' })
      assert.equal(reader.blobs.readText('existing.txt'), 'committed-v1')
      assert.equal(
        reader.evidence.current('ledger', { ref: 'tentative.txt', sha256: sha256Hex('uncommitted-new') }).status,
        'MISSING',
      )
      assert.equal(
        reader.evidence.verify('ledger', { ref: 'existing.txt', sha256: v1Sha }).sha256,
        v1Sha,
      )
      checkedInsideTx = true
      throw ROLLBACK
    })
  }, err => err === ROLLBACK)

  assert.equal(checkedInsideTx, true)
  assert.equal(writer.blobs.exists('tentative.txt'), false)
  assert.equal(reader.evidence.readText('ledger', 'existing.txt'), 'committed-v1')
})

// =============================================================================
// 3. Pi R9 #3 (P1) — Stale canonical witness NEVER authorizes a graph downgrade
// =============================================================================

test('Pi R9 #3: reinstating a stale sealed rev-1 canonical witness over live rev-2 graph NEVER returns canRestore: true or downgrades rev-2 to rev-1', async t => {
  const { validate, validateUpdate } = graphValidators()

  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`pi-r9-3-${mode}-`)
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const ledger = adapter.openLedger({ validate, validateUpdate, codec: null })
    const doc1 = makeGraphDoc(1, 'v1')
    const doc2 = makeGraphDoc(2, 'v2')
    ledger.compareAndSwap(0, () => doc1)

    // Capture the genuine sealed rev-1 canonical witness right after rev 1 commit
    const bind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const witnessDir = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', bind)
    const witnessFile = path.join(witnessDir, 'witness.json')
    const savedRev1WitnessRaw = mode === 'files'
      ? fs.readFileSync(witnessFile, 'utf8')
      : adapter._storage.db.read('.workflow-ledger/witness').toString('utf8')
    const savedRev1Witness = JSON.parse(savedRev1WitnessRaw)
    assert.equal(savedRev1Witness.phase, 'COMMITTED')
    assert.equal(savedRev1Witness.committed.revision, 1)

    // Advance normally to rev 2 -> READY(2)
    ledger.compareAndSwap(1, () => doc2)
    assert.equal(ledger.inspect().presence.state, 'READY')
    assert.equal(ledger.read().revision, 2)

    // Reinstate ONLY the genuine sealed rev-1 canonical witness over active rev-2!
    if (mode === 'files') {
      fs.writeFileSync(witnessFile, savedRev1WitnessRaw, { mode: 0o600 })
    } else {
      adapter._storage.db.put('.workflow-ledger/witness', Buffer.from(savedRev1WitnessRaw), {
        internal: true,
        origin: 'ledger',
        kind: 'witness',
      })
    }

    const inspected = ledger.inspect()
    assert.equal(inspected.presence.state, 'COMMIT_WITNESS_MISSING', `stale canonical witness must not classify rev-2 as restorable (${mode})`)

    const plan = ledger.recoveryPlan(inspected)
    assert.equal(plan.recoveryRequired, true)
    assert.equal(plan.canRestore, false, `recoveryPlan MUST return canRestore: false on stale canonical witness (${mode})`)
    assert.equal(plan.restoreRevision, undefined)
    assert.equal(plan.expectedWitnessChecksum, undefined)

    // Even a synthetic inspection carrying the stale canonical witness MUST NOT authorize downgrade
    const syntheticPlan = ledger.recoveryPlan({
      witness: savedRev1Witness,
      state: doc2,
      presence: { state: 'GRAPH_WITNESS_CONFLICT', previouslyCommitted: true },
    })
    assert.equal(syntheticPlan.canRestore, false, `synthetic plan with stale canonical witness MUST refuse downgrade (${mode})`)

    // Attempting restore(rev1Witness.checksum) MUST refuse to downgrade rev-2!
    assert.throws(
      () => ledger.restore(savedRev1Witness.checksum),
      err => ['GRAPH_RECOVERY_WITNESS_CHANGED', 'GRAPH_RECOVERY_DOWNGRADE_FORBIDDEN'].includes(err?.code),
    )

    // Live rev-2 graph MUST remain completely intact and NOT quarantined
    if (mode === 'files') {
      const liveDoc = JSON.parse(fs.readFileSync(path.join(ws.directory, 'dynamic-context.json'), 'utf8'))
      assert.equal(liveDoc.revision, 2)
      assert.equal(liveDoc.payload, 'v2')
      const damagedFiles = fs.readdirSync(witnessDir).filter(f => f.startsWith('damaged-graph-'))
      assert.deepEqual(damagedFiles, [])
    } else {
      const liveDoc = JSON.parse(adapter._storage.db.read('.workflow-ledger/state').toString('utf8'))
      assert.equal(liveDoc.revision, 2)
      assert.equal(liveDoc.payload, 'v2')
    }
  }
})

// =============================================================================
// 4. Pi R9 #4 (P1) — Files-mode restore() checks stranded odd .blobs-tx.epoch
//    FIRST before mutating scope.json or promoting PREPARED -> COMMITTED
// =============================================================================

test('Pi R9 #4: files-mode restore() fails closed on stranded odd .blobs-tx.epoch BEFORE writing scope.json or promoting PREPARED witness', t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A: READY rev-1 missing scope.json + stranded odd epoch 3 (rollback_failed)
  {
    const ws = createTempWorkspace('pi-r9-4a-')
    t.after(ws.cleanup)

    const store = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    store.compareAndSwap(0, () => makeGraphDoc(1, 'v1'))
    const bind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const witnessDir = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', bind)
    const witnessFile = path.join(witnessDir, 'witness.json')
    const scopeFile = path.join(witnessDir, 'scope.json')
    const w1 = JSON.parse(fs.readFileSync(witnessFile, 'utf8'))

    // Delete scope.json and strand .blobs-tx.epoch at odd seq=3 rollback_failed
    fs.unlinkSync(scopeFile)
    assert.equal(fs.existsSync(scopeFile), false)
    fs.writeFileSync(
      path.join(ws.directory, BLOBS_TX_EPOCH_FILE),
      JSON.stringify({ seq: 3, txId: 'stranded-4a', state: 'rollback_failed' }) + '\n',
      { mode: 0o600 },
    )

    assert.throws(
      () => store.restore(w1.checksum),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
    )
    assert.equal(fs.existsSync(scopeFile), false, 'restore() MUST NOT create scope.json when .blobs-tx.epoch is stranded ODD')
    const epochAfter = readBlobsTxEpoch(ws.directory)
    assert.equal(epochAfter?.seq, 3)
    assert.equal(epochAfter?.state, 'rollback_failed')
  }

  // Part B: PREPARED witness matching live rev-2 + stranded odd epoch 3 (rollback_failed)
  {
    const ws = createTempWorkspace('pi-r9-4b-')
    t.after(ws.cleanup)

    const bind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const witnessDir = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', bind)
    const witnessFile = path.join(witnessDir, 'witness.json')
    const scopeFile = path.join(witnessDir, 'scope.json')
    fs.mkdirSync(witnessDir, { recursive: true, mode: 0o700 })

    const doc1 = makeGraphDoc(1, 'v1')
    const doc2 = makeGraphDoc(2, 'v2-live')
    fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), JSON.stringify(doc2) + '\n', { mode: 0o600 })
    const prepared = sealWitness(bind, 3, 'PREPARED', doc1, digest(doc2))
    fs.writeFileSync(witnessFile, JSON.stringify(prepared) + '\n', { mode: 0o600 })
    fs.writeFileSync(
      path.join(ws.directory, BLOBS_TX_EPOCH_FILE),
      JSON.stringify({ seq: 3, txId: 'stranded-4b', state: 'rollback_failed' }) + '\n',
      { mode: 0o600 },
    )

    const store = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })

    assert.throws(
      () => store.restore(prepared.checksum),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
    )
    const witnessAfter = JSON.parse(fs.readFileSync(witnessFile, 'utf8'))
    assert.equal(witnessAfter.phase, 'PREPARED', 'restore() MUST NOT promote PREPARED -> COMMITTED when epoch is stranded ODD')
    assert.equal(witnessAfter.checksum, prepared.checksum)
    assert.equal(fs.existsSync(scopeFile), false, 'restore() MUST NOT backfill scope.json when epoch is stranded ODD')
  }
})

// =============================================================================
// 5. Pi R9 #5 (P1) — Quarantine directory-sync failure (EIO) never leaves live
//    ledger absent under a clean even epoch
// =============================================================================

test('Pi R9 #5: EIO on syncDirectory(witnessDir) after quarantine rename rolls back live ledger OR marks .blobs-tx.epoch ODD rollback_failed', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A: One-shot EIO on syncDirectory(witnessDir) immediately after quarantine rename
  // -> rollback restores live ledger back from quarantine with clean EVEN epoch!
  {
    const ws = createTempWorkspace('pi-r9-5a-')
    t.after(ws.cleanup)

    const store = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    store.compareAndSwap(0, () => makeGraphDoc(1, 'good-v1'))
    const liveFile = path.join(ws.directory, 'dynamic-context.json')
    const corruptPayload = '{not-valid-json'
    fs.writeFileSync(liveFile, corruptPayload, { mode: 0o600 })

    const plan = store.recoveryPlan()
    assert.equal(plan.canRestore, true)

    const bind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const witnessDir = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', bind)

    const origRename = fs.renameSync
    const origOpen = fs.openSync
    const origFsync = fs.fsyncSync
    let quarantineRenamed = false
    let syncEioFired = false
    let witnessSyncFd = null

    t.mock.method(fs, 'renameSync', (from, to) => {
      const res = origRename(from, to)
      if (String(from) === liveFile && String(to).startsWith(witnessDir)) {
        quarantineRenamed = true
      }
      return res
    })
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpen(target, flags, mode)
      if (quarantineRenamed && !syncEioFired && String(target) === witnessDir) {
        witnessSyncFd = fd
      }
      return fd
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (witnessSyncFd !== null && fd === witnessSyncFd && !syncEioFired) {
        syncEioFired = true
        witnessSyncFd = null
        throw Object.assign(new Error('EIO: quarantine witness dir fsync failed'), { code: 'EIO' })
      }
      return origFsync(fd)
    })

    assert.throws(() => store.restore(plan.expectedWitnessChecksum), { code: 'EIO' })
    t.mock.restoreAll()

    assert.equal(quarantineRenamed, true)
    assert.equal(syncEioFired, true)
    // Live ledger MUST have been rolled back from quarantine!
    assert.equal(fs.existsSync(liveFile), true, 'one-shot EIO rollback MUST restore displaced live ledger')
    assert.equal(fs.readFileSync(liveFile, 'utf8'), corruptPayload)
    const strandedQuarantine = fs.readdirSync(witnessDir).filter(f => f.startsWith('damaged-graph-'))
    assert.deepEqual(strandedQuarantine, [], 'quarantine dir must be empty after rollback')
    const ep = readBlobsTxEpoch(ws.directory)
    assert.ok(ep && ep.seq % 2 === 0, 'clean rollback restoring live ledger closes epoch EVEN')

    // Subsequent retry succeeds cleanly
    const restored = store.restore(plan.expectedWitnessChecksum)
    assert.equal(restored.restored, true)
    assert.equal(store.read().payload, 'good-v1')
  }

  // Part B: Persistent EIO on witnessDir sync (so rollback sync ALSO fails -> live ledger cannot be certified clean!)
  // AND Part B2: rollback rename itself fails leaving live ledger absent -> epoch MUST stay ODD rollback_failed!
  {
    const ws = createTempWorkspace('pi-r9-5b-')
    t.after(ws.cleanup)

    const store = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    store.compareAndSwap(0, () => makeGraphDoc(1, 'good-v1'))
    const liveFile = path.join(ws.directory, 'dynamic-context.json')
    fs.writeFileSync(liveFile, '{corrupt', { mode: 0o600 })

    const plan = store.recoveryPlan()
    const bind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const witnessDir = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', bind)

    const origRename = fs.renameSync
    const origOpen = fs.openSync
    const origFsync = fs.fsyncSync
    let quarantineRenamed = false
    let witnessSyncFd = null

    t.mock.method(fs, 'renameSync', (from, to) => {
      if (quarantineRenamed && String(to) === liveFile && String(from).startsWith(witnessDir)) {
        throw Object.assign(new Error('EIO: rollback rename failed'), { code: 'EIO' })
      }
      const res = origRename(from, to)
      if (String(from) === liveFile && String(to).startsWith(witnessDir)) {
        quarantineRenamed = true
      }
      return res
    })
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpen(target, flags, mode)
      if (quarantineRenamed && String(target) === witnessDir) {
        witnessSyncFd = fd
      }
      return fd
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (witnessSyncFd !== null && fd === witnessSyncFd) {
        witnessSyncFd = null
        throw Object.assign(new Error('EIO: quarantine witness dir fsync failed'), { code: 'EIO' })
      }
      return origFsync(fd)
    })

    assert.throws(() => store.restore(plan.expectedWitnessChecksum), { code: 'EIO' })
    t.mock.restoreAll()

    // Live ledger is absent and quarantine file remains -> epoch MUST stay ODD rollback_failed!
    assert.equal(fs.existsSync(liveFile), false)
    const quarantined = fs.readdirSync(witnessDir).filter(f => f.startsWith('damaged-graph-'))
    assert.equal(quarantined.length, 1)
    const ep = readBlobsTxEpoch(ws.directory)
    assert.ok(ep && ep.seq % 2 === 1, `absent live ledger MUST leave .blobs-tx.epoch ODD, got seq=${ep?.seq}`)
    assert.equal(ep.state, 'rollback_failed')
  }
})

// =============================================================================
// 6. Pi R9 #6 (P1) & #18 (P2) — Workspace containment Windows CS siblings
//    AND macOS Unicode NFC/NFD normalization in pathContains / withinWorkspace
// =============================================================================

test('Pi R9 #6 & #18: workspace/realProjectPath reject Windows CS sibling Jobs vs jobs AND darwin pathContains/withinWorkspace honor NFC/NFD with (dev, ino) safety', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  // Part A (Pi R9 #6): Case-sensitive Windows siblings C:\Data\Jobs vs C:\Data\jobs
  {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r9-6-win-'))
    t.after(() => __ufWinSafeRm(base))

    const jobsUpper = path.join(base, 'Jobs')
    const jobsLower = path.join(base, 'jobs')
    fs.mkdirSync(jobsUpper, { mode: 0o700 })
    fs.mkdirSync(jobsLower, { mode: 0o700 })
    fs.writeFileSync(path.join(jobsUpper, 'inside.txt'), 'ok-inside\n')
    fs.writeFileSync(path.join(jobsLower, 'secret.txt'), 'sibling-secret\n')

    const upperReal = fs.realpathSync(jobsUpper)
    const lowerReal = fs.realpathSync(jobsLower)
    assert.notEqual(fs.lstatSync(upperReal).ino, fs.lstatSync(lowerReal).ino)

    // 1) realProjectPath with platform: 'win32' MUST reject CS sibling!
    assert.throws(
      () => realProjectPath(upperReal, path.join(lowerReal, 'secret.txt'), {
        directory: false,
        allowMissing: true,
        platform: 'win32',
      }),
      { code: 'PATH_OUTSIDE_OWN_PROJECT' },
    )
    // Inside upperReal works
    assert.equal(
      realProjectPath(upperReal, path.join(upperReal, 'inside.txt'), { directory: false, platform: 'win32' }),
      path.join(upperReal, 'inside.txt'),
    )

    // 2) createWorkspace with platform: 'win32' MUST reject CS sibling!
    const ws = createWorkspace({
      projectRoot: upperReal,
      directory: path.join(upperReal, '.pi', 'wf'),
      platform: 'win32',
    })
    assert.throws(
      () => ws.resolvePublicPath(path.join(lowerReal, 'secret.txt')),
      { code: 'WORKSPACE_PATH_OUTSIDE_PROJECT' },
    )
    assert.throws(
      () => ws.readTextPage(path.join(lowerReal, 'secret.txt')),
      { code: 'WORKSPACE_PATH_OUTSIDE_PROJECT' },
    )
    assert.equal(ws.readTextPage('inside.txt').text, 'ok-inside\n')

    // 3) Synthetic C:\Data\Jobs vs C:\Data\jobs with mocked (dev, ino)
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const fakeDirStat = (ino) => ({
      dev: 1n,
      ino,
      isDirectory: () => true,
      isFile: () => false,
      isSymbolicLink: () => false,
    })
    t.mock.method(fs, 'lstatSync', (p, opts) => {
      const s = String(p)
      if (s === 'C:\\Data\\Jobs') return fakeDirStat(101n)
      if (s === 'C:\\Data\\jobs') return fakeDirStat(202n)
      if (s === 'C:\\Data\\JOBS') return fakeDirStat(101n) // CI alias to Jobs
      if (s === 'C:\\Data\\Jobs\\ok.txt' || s === 'C:\\Data\\JOBS\\ok.txt') return undefined
      if (s === 'C:\\Data\\jobs\\secret.txt') return undefined
      return origLstat(p, opts)
    })
    t.mock.method(fs, 'statSync', (p, opts) => {
      const s = String(p)
      if (s === 'C:\\Data\\Jobs' || s === 'C:\\Data\\JOBS') return fakeDirStat(101n)
      if (s === 'C:\\Data\\jobs') return fakeDirStat(202n)
      return origStat(p, opts)
    })
    assert.throws(
      () => realProjectPath('C:\\Data\\Jobs', 'C:\\Data\\jobs\\secret.txt', {
        directory: false,
        allowMissing: true,
        platform: 'win32',
      }),
      { code: 'PATH_OUTSIDE_OWN_PROJECT' },
    )
    t.mock.restoreAll()
  }

  // Part B (Pi R9 #18): macOS (darwin) Unicode NFC vs NFD in pathContains & withinWorkspace
  {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r9-18-darwin-'))
    t.after(() => __ufWinSafeRm(base))

    const nfcDir = path.join(base, 'Caf\u00e9')
    const nfdDir = path.join(base, 'Cafe\u0301')
    const nfdTarget = path.join(nfdDir, 'sub', 'file.txt')

    // 1) Neither directory exists yet under empty darwin parent -> Unicode-normalizing default recognizes containment
    assert.equal(pathContains(nfcDir, nfdTarget, 'darwin'), true)

    // 2) Two DISTINCT physical directories (NFC vs NFD with different dev/ino) -> REJECTED!
    fs.mkdirSync(nfcDir, { mode: 0o700 })
    let apfsNormalized = false
    try {
      fs.mkdirSync(nfdDir, { mode: 0o700 })
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err
      apfsNormalized = true
    }
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    if (apfsNormalized) {
      const nfdBacking = path.join(base, 'Cafe-nfd-backing')
      fs.mkdirSync(nfdBacking, { mode: 0o700 })
      t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(String(p) === nfdDir ? nfdBacking : p, opts))
      t.mock.method(fs, 'statSync', (p, opts) => origStat(String(p) === nfdDir ? nfdBacking : p, opts))
    }
    assert.notEqual(fs.lstatSync(nfcDir).ino, fs.lstatSync(nfdDir).ino)
    assert.equal(pathContains(nfcDir, nfdTarget, 'darwin'), false)
    assert.equal(withinWorkspace(nfcDir, nfdTarget, 'darwin'), false)
    if (apfsNormalized) t.mock.restoreAll()

    // 3) Only NFC exists on disk and NFD is ENOENT (non-normalizing FS) -> REJECTED!
    if (apfsNormalized) {
      t.mock.method(fs, 'lstatSync', (p, opts) => {
        if (String(p) === nfdDir) {
          if (opts?.throwIfNoEntry === false) return undefined
          throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
        }
        return origLstat(p, opts)
      })
      t.mock.method(fs, 'statSync', (p, opts) => {
        if (String(p) === nfdDir) {
          if (opts?.throwIfNoEntry === false) return undefined
          throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
        }
        return origStat(p, opts)
      })
    } else {
      fs.rmdirSync(nfdDir)
    }
    assert.equal(pathContains(nfcDir, nfdTarget, 'darwin'), false)
    assert.equal(withinWorkspace(nfcDir, nfdTarget, 'darwin'), false)
    if (apfsNormalized) t.mock.restoreAll()

    // 4) APFS/HFS+ behavior: NFC and NFD share the EXACT SAME physical (dev, ino) -> ACCEPTED!
    const nfcStat = fs.lstatSync(nfcDir, { bigint: true })
    t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (String(p) === nfdDir) return origLstat(nfcDir, opts)
      return origLstat(p, opts)
    })
    t.mock.method(fs, 'statSync', (p, opts) => {
      if (String(p) === nfdDir) return origStat(nfcDir, opts)
      return origStat(p, opts)
    })
    assert.equal(pathContains(nfcDir, nfdTarget, 'darwin'), true, 'APFS/HFS+ matching (dev, ino) NFC/NFD MUST be contained')
    assert.equal(withinWorkspace(nfcDir, nfdTarget, 'darwin'), true, 'APFS/HFS+ matching (dev, ino) NFC/NFD MUST pass withinWorkspace')
    assert.equal(nfcStat.ino, fs.statSync(nfdDir, { bigint: true }).ino)
    t.mock.restoreAll()

    // 5) Non-normalizing parent dir (containing 'naïve' with no 'nai\u0308ve' alias) + absent NFC/NFD targets -> REJECTED!
    fs.rmdirSync(nfcDir)
    fs.writeFileSync(path.join(base, 'na\u00efve.txt'), 'x')
    if (apfsNormalized) {
      const nfdNaive = path.join(base, 'nai\u0308ve.txt')
      t.mock.method(fs, 'lstatSync', (p, opts) => {
        if (String(p) === nfdNaive) {
          if (opts?.throwIfNoEntry === false) return undefined
          throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
        }
        return origLstat(p, opts)
      })
    }
    try {
      assert.equal(pathContains(nfcDir, nfdTarget, 'darwin'), false)
    } finally {
      if (apfsNormalized) t.mock.restoreAll()
    }
  }
})

// =============================================================================
// 7. Pi R9 #10 (P2) — Hard-link rollback preserves shared inode beyond 256 dirs
// =============================================================================

test('Pi R9 #10: hard-link rollback scans past 256 directories and preserves shared inode + nlink===2 for A and d269/B', async t => {
  const ws = createTempWorkspace('pi-r9-10-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  for (let i = 0; i < 270; i++) {
    fs.mkdirSync(path.join(ws.directory, `d${String(i).padStart(3, '0')}`), { mode: 0o700 })
  }

  const fileA = path.join(ws.directory, 'A')
  const fileB = path.join(ws.directory, 'd269', 'B')
  adapter.blobs.writeBytes('A', Buffer.from('shared-inode-payload'))
  fs.linkSync(fileA, fileB)

  const beforeA = fs.lstatSync(fileA, { bigint: true })
  const beforeB = fs.lstatSync(fileB, { bigint: true })
  assert.equal(beforeA.ino, beforeB.ino)
  assert.equal(beforeA.nlink, 2n)

  const ABORT = new Error('ABORT_OVERWRITE_A')
  assert.throws(() => {
    adapter.blobs.tx(tx => {
      tx.writeBytes('A', Buffer.from('draft-detached'))
      throw ABORT
    })
  }, err => err === ABORT)

  const afterA = fs.lstatSync(fileA, { bigint: true })
  const afterB = fs.lstatSync(fileB, { bigint: true })
  assert.equal(afterA.ino, afterB.ino, 'rollback MUST restore A onto the exact same inode as d269/B beyond 256 dirs')
  assert.equal(afterA.ino, beforeB.ino)
  assert.equal(afterA.nlink, 2n)
  assert.equal(afterB.nlink, 2n)
  assert.equal(adapter.blobs.readText('A'), 'shared-inode-payload')
  const ep = readBlobsTxEpoch(ws.directory)
  assert.ok(ep && ep.seq % 2 === 0)
})

// =============================================================================
// 8. Pi R9 #11 (P2) — Read-only SQLite ledger does NOT depend on empty physical
//    witness directory
// =============================================================================

test('Pi R9 #11: read-only SQLite ledger returns READY even when external physical witness directory is absent/removed', async t => {
  const { validate, validateUpdate } = graphValidators()
  const ws = createTempWorkspace('pi-r9-11-')
  t.after(ws.cleanup)

  const writer = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  const wLedger = writer.openLedger({ validate, validateUpdate, codec: null })
  wLedger.compareAndSwap(0, () => makeGraphDoc(1, 'sqlite-v1'))
  wLedger.close()
  await writer.close()

  // Remove the entire external .pi/workflow-witnesses-v1 directory (if present or pre-created)
  const witnessRoot = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1')
  fs.rmSync(witnessRoot, { recursive: true, force: true })
  assert.equal(fs.existsSync(witnessRoot), false)

  // Read-only SQLite ledger MUST report READY (NEVER COMMIT_WITNESS_MISSING!)
  const reader = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true })
  t.after(async () => { await reader.close() })
  const rLedger = reader.openLedger({ validate, validateUpdate, codec: null })
  const inspected = rLedger.inspect()
  assert.equal(inspected.presence.state, 'READY')
  assert.equal(inspected.presence.revision, 1)
  assert.equal(rLedger.read().payload, 'sqlite-v1')
  assert.throws(
    () => rLedger.compareAndSwap(1, () => makeGraphDoc(2, 'forbidden')),
    { code: 'WORKFLOW_STORAGE_READ_ONLY' },
  )
  assert.equal(fs.existsSync(witnessRoot), false, 'read-only SQLite ledger MUST NOT create physical witness dir')
  rLedger.close()
})

// =============================================================================
// 9. Pi R9 #12 (P2) — Read-only SQLite clients can open initialized AND
//    uninitialized journals for reading without running write DDL
// =============================================================================

test('Pi R9 #12: read-only SQLite adapter opens initialized and uninitialized journals cleanly without write DDL', async t => {
  // Part A: Initialized SQLite journal
  {
    const ws = createTempWorkspace('pi-r9-12a-')
    t.after(ws.cleanup)

    const writer = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    const wj = writer.openJournal()
    wj.setIndexVersion('main', 'v42')
    wj.bindInvocation({ id: 'inv-1', hook: 'betweenUnits', scope: 'main', profile: 'p1', status: 'running' }, { ver: 1 })
    wj.startStep('inv-1', '1', 'h1')
    wj.finishStep('inv-1', '1', 'h1', { ok: true })
    wj.appendEvent('ev-1', 'main', 'note', { msg: 'hi' })
    wj.close()
    await writer.close()

    const reader = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true })
    t.after(async () => { await reader.close() })

    const rj = reader.openJournal()
    assert.equal(rj.getIndexVersion('main'), 'v42')
    assert.equal(rj.getInvocation('inv-1')?.status, 'running')
    assert.deepEqual(rj.listStepsOrdered('inv-1'), [{ k: '1', hash: 'h1', phase: 'done', value: { ok: true } }])
    assert.equal(rj.queryEntries('event', ['main']).rows.length, 1)

    // All writes and tx() MUST throw WORKFLOW_STORAGE_READ_ONLY
    assert.throws(() => rj.setIndexVersion('main', 'v99'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => rj.tx(() => {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    rj.close()
  }

  // Part B: Existing SQLite workflow DB where journal tables have NOT been created yet
  {
    const ws = createTempWorkspace('pi-r9-12b-')
    t.after(ws.cleanup)

    const writer = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    writer.blobs.writeBytes('note.txt', Buffer.from('hello'))
    await writer.close()

    const reader = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true })
    t.after(async () => { await reader.close() })

    const rj = reader.openJournal()
    assert.equal(rj.getIndexVersion('main'), undefined)
    assert.equal(rj.getInvocation('inv-1'), undefined)
    assert.deepEqual(rj.listStepsOrdered('inv-1'), [])
    assert.equal(rj.countSteps('inv-1'), 0)
    assert.equal(rj.hasSource('src-1'), false)
    assert.deepEqual(rj.queryEntries('event', ['main']), { rows: [], cursor: 0, through: 0 })
    assert.throws(() => rj.setIndexVersion('main', 'v1'), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.throws(() => rj.tx(() => {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    rj.close()
  }
})

// =============================================================================
// 10. Pi R9 #13 (P2) — Outstanding ledger throws WORKFLOW_STORAGE_CLOSED after
//     ledger.close() OR storage.close() (files AND SQLite)
// =============================================================================

test('Pi R9 #13: ledger handle rejects all reads/writes after ledger.close() OR storage.close() in files and sqlite modes', async t => {
  const { validate, validateUpdate } = graphValidators()

  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`pi-r9-13-${mode}-`)
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const ledgerA = adapter.openLedger({ validate, validateUpdate, codec: null })
    const ledgerB = adapter.openLedger({ validate, validateUpdate, codec: null })
    ledgerA.compareAndSwap(0, () => makeGraphDoc(1, 'v1'))
    const checksum = ledgerA.inspect().witness.checksum

    // Closing ledgerA MUST block ALL methods on ledgerA while leaving ledgerB alive
    ledgerA.close()
    assert.throws(() => ledgerA.read(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledgerA.inspect(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledgerA.recoveryPlan(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledgerA.compareAndSwap(1, () => makeGraphDoc(2, 'nope')), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledgerA.compareAndSwapPrepared(1, () => makeGraphDoc(2, 'nope'), () => {}), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledgerA.restore(checksum), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.doesNotThrow(() => ledgerA.close()) // idempotent close

    // ledgerB is still usable until storage.close()
    assert.equal(ledgerB.read().revision, 1)

    // Closing storage MUST block ALL methods on outstanding ledgerB
    await adapter.close()
    assert.throws(() => ledgerB.read(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledgerB.inspect(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledgerB.recoveryPlan(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledgerB.compareAndSwap(1, () => makeGraphDoc(2, 'nope2')), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledgerB.compareAndSwapPrepared(1, () => makeGraphDoc(2, 'nope2'), () => {}), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => ledgerB.restore(checksum), { code: 'WORKFLOW_STORAGE_CLOSED' })
  }
})

// =============================================================================
// 11. Pi R9 #14 (P2) — Session journal (host.session) NEVER reopens after
//     successful host.storage.close()
// =============================================================================

test('Pi R9 #14: host.session permanently rejects all operations and lazy DB reopen with WORKFLOW_STORAGE_CLOSED after host.storage.close()', async t => {
  // Part A: Session DB already opened before close
  {
    const ws = createTempWorkspace('pi-r9-14a-')
    t.after(ws.cleanup)

    const host = createPiHost({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory, storageFormat: 'sqlite' })
    host.session.appendRecord('s1', 'entry', { n: 1 })
    assert.equal(host.session.listRecords('s1', 'entry').length, 1)

    await host.storage.close()

    assert.throws(() => host.session.appendRecord('s1', 'entry', { n: 2 }), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.listRecords('s1', 'entry'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.recordGuidanceAlias('s1', { alias: 'x' }), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.history('s1'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.userMessages('s1'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.commandArgs('s1', 'c1'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    await assert.rejects(() => host.session.flush(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    await assert.rejects(() => host.ui.publishText('s1', 'hello'), { code: 'WORKFLOW_STORAGE_CLOSED' })
  }

  // Part B: Session DB NEVER opened before close -> MUST NOT lazily create pi-session.sqlite!
  {
    const ws = createTempWorkspace('pi-r9-14b-')
    t.after(ws.cleanup)

    const host = createPiHost({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory, storageFormat: 'files' })
    const sessionDbPath = path.join(ws.directory, 'pi-session.sqlite')
    assert.equal(fs.existsSync(sessionDbPath), false)

    await host.storage.close()

    assert.throws(() => host.session.appendRecord('s1', 'entry', { n: 1 }), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.listRecords('s1', 'entry'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.history('s1'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.equal(fs.existsSync(sessionDbPath), false, 'closed host.session MUST NOT lazily create pi-session.sqlite')
  }
})

// =============================================================================
// 12. Pi R9 #15 (P2) — Two active journals in nested transactions throwing
//     AggregateError keep ports (host.session) alive and close cleanly on retry
// =============================================================================

test('Pi R9 #15: two active SQLite journals throwing AggregateError([FLOW_ASYNC_TRANSACTION, FLOW_ASYNC_TRANSACTION]) keep host.session alive until retry succeeds', async t => {
  // Part A (Exact Pi R9 #15 counterexample): two shared SQLite journal handles in nested tx()
  {
    const ws = createTempWorkspace('pi-r9-15-sqlite-')
    t.after(ws.cleanup)

    const host = createPiHost({
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      storageFormat: 'sqlite',
    })

    const j1 = host.storage.openJournal()
    const j2 = host.storage.openJournal()
    host.session.appendRecord('s1', 'entry', { step: 1 })
    assert.equal(host.session.listRecords('s1', 'entry').length, 1)

    let failedClosePromise
    j1.tx(() => {
      j2.tx(() => {
        failedClosePromise = host.storage.close()
      })
    })

    await assert.rejects(
      () => failedClosePromise,
      err => (
        err instanceof AggregateError
        && err.errors.length === 2
        && err.errors.every(e => e?.code === 'FLOW_ASYNC_TRANSACTION')
      ),
      'expected AggregateError of two FLOW_ASYNC_TRANSACTION errors',
    )

    // Session ports MUST STILL BE ALIVE after the retryable AggregateError close rejection!
    assert.equal(host.session.listRecords('s1', 'entry').length, 1, 'session MUST stay open after retryable AggregateError')
    host.session.appendRecord('s1', 'entry', { step: 2 })
    assert.equal(host.session.listRecords('s1', 'entry').length, 2)

    // Now that both transactions have completed, retrying host.storage.close() closes everything cleanly!
    await host.storage.close()
    assert.throws(() => host.session.listRecords('s1', 'entry'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.appendRecord('s1', 'entry', { step: 3 }), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => j1.getIndexVersion('s'), { code: 'FLOW_JOURNAL_CLOSED' })
    assert.throws(() => j2.getIndexVersion('s'), { code: 'FLOW_JOURNAL_CLOSED' })
  }

  // Part B: Files mode with active journal in tx() ALSO keeps session alive until retry succeeds
  {
    const ws = createTempWorkspace('pi-r9-15-files-')
    t.after(ws.cleanup)

    const host = createPiHost({
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
      storageFormat: 'files',
    })

    const j1 = host.storage.openJournal()
    host.session.appendRecord('s1', 'entry', { step: 1 })

    let failedClosePromise
    j1.tx(() => {
      failedClosePromise = host.storage.close()
    })

    await assert.rejects(() => failedClosePromise, { code: 'FLOW_ASYNC_TRANSACTION' })
    assert.equal(host.session.listRecords('s1', 'entry').length, 1)
    host.session.appendRecord('s1', 'entry', { step: 2 })
    assert.equal(host.session.listRecords('s1', 'entry').length, 2)

    await host.storage.close()
    assert.throws(() => host.session.listRecords('s1', 'entry'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => j1.getIndexVersion('s'), { code: 'FLOW_JOURNAL_CLOSED' })
  }
})

// =============================================================================
// 13. OC R9 #2 (P1) — Failed .workflow-format-v1 stamp (EACCES/EIO/ENOSPC) MUST
//     propagate and NEVER admit an unstamped writable files handle
// =============================================================================

test('OC R9 #2: failed .workflow-format-v1 stamp (EACCES/EIO/ENOSPC) on writable auto/files open propagates and never returns unstamped files handle', t => {
  for (const errCode of ['EACCES', 'EIO', 'ENOSPC']) {
    for (const storageFormat of ['auto', 'files']) {
      const ws = createTempWorkspace(`pi-r9-oc2-${storageFormat}-${errCode}-`)
      t.after(ws.cleanup)

      if (storageFormat === 'auto') {
        // Legacy artifact causes `auto` to select files mode and attempt to stamp `.workflow-format-v1`
        fs.writeFileSync(path.join(ws.directory, '.transaction-graph.lock'), '', { mode: 0o600 })
      }

      const origOpenSync = fs.openSync
      t.mock.method(fs, 'openSync', (target, flags, mode) => {
        if (String(target).includes('.workflow-format-')) {
          throw Object.assign(new Error(`${errCode}: format stamp write failed`), { code: errCode })
        }
        return origOpenSync(target, flags, mode)
      })

      assert.throws(
        () => openWorkflowStorage({
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          directory: ws.directory,
          storageFormat,
        }),
        { code: errCode },
        `writable ${storageFormat} open MUST propagate ${errCode} when stamping .workflow-format-v1 fails`,
      )
      t.mock.restoreAll()

      assert.equal(fs.existsSync(path.join(ws.directory, '.workflow-format-v1')), false)
      const strayTmps = fs.readdirSync(ws.directory).filter(n => n.startsWith('.workflow-format-'))
      assert.deepEqual(strayTmps, [])
    }
  }
})

// =============================================================================
// 14. OC R9 #3 (P1) & OC R9 #8 (P2) — Hard-link pinning prevents inode reuse AND
//     preserves outside-blob-root surviving hard links (nlink === 2), with
//     fail-closed fallback if pin creation fails
// =============================================================================

test('OC R9 #3 & #8: hard-link pinning preserves outside-root hard links (nlink===2), prevents inode reuse on abort, and fails closed if pin cannot be created', async t => {
  // Part A (OC R9 #8): Surviving hard link OUTSIDE the blob root (`nlink === 2`)
  {
    const ws = createTempWorkspace('pi-r9-oc8-')
    const outsideDir = path.join(ws.root, 'outside')
    fs.mkdirSync(outsideDir, { recursive: true, mode: 0o700 })
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const insideA = path.join(ws.directory, 'A')
    const outsideB = path.join(outsideDir, 'B')
    adapter.blobs.writeBytes('A', Buffer.from('external-linked-payload'))
    fs.linkSync(insideA, outsideB)

    const beforeA = fs.lstatSync(insideA, { bigint: true })
    const beforeB = fs.lstatSync(outsideB, { bigint: true })
    assert.equal(beforeA.ino, beforeB.ino)
    assert.equal(beforeA.nlink, 2n)

    const ABORT = new Error('ABORT_EXTERNAL_LINK')
    assert.throws(() => {
      adapter.blobs.tx(tx => {
        tx.writeBytes('A', Buffer.from('draft-overwrite'))
        // Pin dir MUST be completely invisible to blobs.list() and reserved!
        assert.equal(tx.list().some(name => name.startsWith('.blobs-tx')), false)
        const pinDirs = fs.readdirSync(ws.directory).filter(n => n.startsWith('.blobs-tx.pins-'))
        assert.equal(pinDirs.length, 1, 'active tx must hold private hard-link pin dir')
        assert.throws(() => tx.readText(`${pinDirs[0]}/pin-1`), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
        throw ABORT
      })
    }, err => err === ABORT)

    const afterA = fs.lstatSync(insideA, { bigint: true })
    const afterB = fs.lstatSync(outsideB, { bigint: true })
    assert.equal(afterA.ino, beforeB.ino, 'A MUST be restored onto the exact same inode as outside-root B')
    assert.equal(afterA.ino, afterB.ino)
    assert.equal(afterA.nlink, 2n)
    assert.equal(afterB.nlink, 2n)
    assert.equal(adapter.blobs.readText('A'), 'external-linked-payload')
    assert.deepEqual(fs.readdirSync(ws.directory).filter(n => n.startsWith('.blobs-tx.pins-')), [])
    const ep = readBlobsTxEpoch(ws.directory)
    assert.ok(ep && ep.seq % 2 === 0)
  }

  // Part B (OC R9 #3): Overwriting BOTH linked siblings + writing new file cannot reuse pinned original inode
  {
    const ws = createTempWorkspace('pi-r9-oc3-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const fileA = path.join(ws.directory, 'A')
    const fileB = path.join(ws.directory, 'B')
    adapter.blobs.writeBytes('A', Buffer.from('orig-pair'))
    fs.linkSync(fileA, fileB)
    const origIno = fs.lstatSync(fileA, { bigint: true }).ino
    assert.equal(fs.lstatSync(fileB, { bigint: true }).nlink, 2n)

    const ABORT = new Error('ABORT_REUSE_CHECK')
    let outerB2Ino = null
    assert.throws(() => {
      adapter.blobs.tx(outer => {
        outer.writeBytes('A', Buffer.from('draft-A'))
        outer.writeBytes('B', Buffer.from('draft-B'))
        outer.writeBytes('OUTER-B-2', Buffer.from('brand-new'))
        outerB2Ino = fs.lstatSync(path.join(ws.directory, 'OUTER-B-2'), { bigint: true }).ino
        assert.notEqual(outerB2Ino, origIno, 'pinned original inode MUST NOT be recycled into OUTER-B-2')
        throw ABORT
      })
    }, err => err === ABORT)

    assert.equal(fs.existsSync(path.join(ws.directory, 'OUTER-B-2')), false)
    const afterA = fs.lstatSync(fileA, { bigint: true })
    const afterB = fs.lstatSync(fileB, { bigint: true })
    assert.equal(afterA.ino, origIno, 'A MUST be restored onto exact original inode')
    assert.equal(afterB.ino, origIno, 'B MUST be restored onto exact original inode')
    assert.equal(afterA.nlink, 2n)
    assert.equal(afterB.nlink, 2n)
    assert.equal(adapter.blobs.readText('A'), 'orig-pair')
    assert.deepEqual(fs.readdirSync(ws.directory).filter(n => n.startsWith('.blobs-tx.pins-')), [])
    const ep = readBlobsTxEpoch(ws.directory)
    assert.ok(ep && ep.seq % 2 === 0)
  }

  // Part C (Defense-in-depth fallback): Outside-root hard link when pin linkSync fails with EMLINK
  // MUST fail closed with ODD rollback_failed epoch instead of silently detaching to nlink===1!
  {
    const ws = createTempWorkspace('pi-r9-oc8-fallback-')
    const outsideDir = path.join(ws.root, 'outside')
    fs.mkdirSync(outsideDir, { recursive: true, mode: 0o700 })
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const insideA = path.join(ws.directory, 'A')
    const outsideB = path.join(outsideDir, 'B')
    adapter.blobs.writeBytes('A', Buffer.from('external-unpinned'))
    fs.linkSync(insideA, outsideB)

    const origLinkSync = fs.linkSync
    t.mock.method(fs, 'linkSync', (src, dst) => {
      if (String(dst).includes('.blobs-tx.pins-')) {
        throw Object.assign(new Error('EMLINK: too many links for pin'), { code: 'EMLINK' })
      }
      return origLinkSync(src, dst)
    })

    assert.throws(
      () => adapter.blobs.tx(tx => {
        tx.writeBytes('A', Buffer.from('draft-no-pin'))
        throw new Error('ABORT_NO_PIN')
      }),
      err => (
        err instanceof AggregateError
        && err.errors.some(e => e?.code === 'WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE')
      ),
    )
    t.mock.restoreAll()

    const ep = readBlobsTxEpoch(ws.directory)
    assert.ok(ep && ep.seq % 2 === 1, 'unrestorable external hard-link MUST keep .blobs-tx.epoch ODD')
    assert.equal(ep.state, 'rollback_failed')
  }
})

// =============================================================================
// 15. OC R9 #5 (P2) — Read-only SQLite open MUST NOT delete .restore-* files
// =============================================================================

test('OC R9 #5: read-only SQLite open never deletes or unlinks .restore-<uuid> recovery files', async t => {
  const ws = createTempWorkspace('pi-r9-oc5-')
  t.after(ws.cleanup)

  const writer = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  writer.blobs.writeBytes('seed.txt', Buffer.from('hello'))
  await writer.close()

  const dbPath = path.join(ws.directory, 'workflow.sqlite')
  const binding = storageBinding(ws.storageRoot, ws.directory)

  // Part A: Standalone .restore-<uuid> file alongside workflow.sqlite -> read-only open succeeds & preserves it
  const standaloneRestore = path.join(ws.directory, '.restore-11111111-1111-4111-8111-111111111111')
  fs.writeFileSync(standaloneRestore, 'staged-recovery', { mode: 0o600 })
  const ro1 = openWorkflowStorage({ ...ws, storageFormat: 'sqlite', readOnly: true })
  assert.ok(ro1)
  ro1.close()
  assert.equal(fs.existsSync(standaloneRestore), true, 'readOnly open MUST NOT delete standalone .restore-* file')
  fs.unlinkSync(standaloneRestore)

  // Part B: Hard-linked .restore-<uuid> pointing to workflow.sqlite -> read-only open rejects unsafe nlink===2 WITHOUT unlinking .restore-*!
  const linkedRestore = path.join(ws.directory, '.restore-22222222-2222-4222-8222-222222222222')
  fs.linkSync(dbPath, linkedRestore)
  assert.equal(fs.lstatSync(dbPath, { bigint: true }).nlink, 2n)

  assert.throws(
    () => new WorkflowDatabase(ws.directory, binding, { readOnly: true }),
    { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
  )
  assert.equal(fs.existsSync(linkedRestore), true, 'readOnly WorkflowDatabase open MUST NOT unlink .restore-* hard link')
  assert.equal(fs.lstatSync(dbPath, { bigint: true }).nlink, 2n)
  fs.unlinkSync(linkedRestore)
})

// =============================================================================
// 16. OC R9 #7 (P2) — Read-only blob lookup performs ZERO O_CREAT / unlinkSync
//     case-probe writes in an empty directory
// =============================================================================

test('OC R9 #7: read-only blob lookups (exists/stat/list/readText/usageBytes) perform ZERO O_CREAT or unlinkSync probe writes in an empty directory', async t => {
  const ws = createTempWorkspace('pi-r9-oc7-')
  const ro = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
  t.after(async () => { try { await ro.close() } finally { ws.cleanup() } })

  const origOpenSync = fs.openSync
  const origUnlinkSync = fs.unlinkSync
  const createCalls = []
  const unlinkCalls = []
  t.mock.method(fs, 'openSync', (target, flags, mode) => {
    if (typeof flags === 'number' && (flags & fs.constants.O_CREAT)) {
      createCalls.push(String(target))
    }
    return origOpenSync(target, flags, mode)
  })
  t.mock.method(fs, 'unlinkSync', target => {
    unlinkCalls.push(String(target))
    return origUnlinkSync(target)
  })

  assert.equal(ro.blobs.exists('plain.txt'), false)
  assert.equal(ro.blobs.stat('plain.txt'), null)
  assert.deepEqual(ro.blobs.list(), [])
  assert.equal(ro.blobs.usageBytes(), 0)
  assert.throws(() => ro.blobs.readText('plain.txt'), { code: 'ENOENT' })
  assert.equal(isReservedLedgerFile(ws.directory, 'plain.txt', ws.storageRoot), false)

  t.mock.restoreAll()
  assert.deepEqual(createCalls, [], 'read-only blob lookup MUST perform ZERO O_CREAT probe writes')
  assert.deepEqual(unlinkCalls, [], 'read-only blob lookup MUST perform ZERO unlinkSync calls')
  assert.deepEqual(fs.readdirSync(ws.directory), [])
})

// =============================================================================
// 17. OC R9 #11 (P2) — Pure ASCII case flipping never expands 'ß' to 'SS',
//     avoiding false CS classification of NTFS dir with Straße.txt / 123ß
// =============================================================================

test('OC R9 #11: case probing flips strictly pure ASCII A-Z<->a-z and never expands ß to SS on NTFS-like CI directories', t => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r9-oc11-'))
  t.after(() => __ufWinSafeRm(base))

  // Subtest A: Directory with Straße.txt on NTFS-like simple ASCII case-folding FS
  const dirA = path.join(base, 'dirA')
  fs.mkdirSync(dirA, { mode: 0o700 })
  const strassePath = path.join(dirA, 'Stra\u00dfe.txt')
  fs.writeFileSync(strassePath, 'ntfs-data', { mode: 0o600 })

  // Subtest B: Directory with ONLY '123ß' (no ASCII letters!)
  const dirB = path.join(base, 'dirB')
  fs.mkdirSync(dirB, { mode: 0o700 })
  const betaPath = path.join(dirB, '123\u00df')
  fs.writeFileSync(betaPath, 'beta-only', { mode: 0o600 })

  // NTFS simple 1-to-1 case-insensitive lookup: ASCII letters fold, 'ß' does NOT match 'SS'!
  const asciiLower = s => s.replace(/[A-Z]/g, ch => String.fromCharCode(ch.charCodeAt(0) + 32))
  const origLstat = fs.lstatSync
  const probedPaths = []
  t.mock.method(fs, 'lstatSync', (target, opts) => {
    const s = String(target)
    probedPaths.push(s)
    const dir = path.dirname(s)
    const name = path.basename(s)
    if (dir === dirA && asciiLower(name) === 'stra\u00dfe.txt') {
      return origLstat(strassePath, opts)
    }
    if (dir === dirB && asciiLower(name) === '123\u00df') {
      return origLstat(betaPath, opts)
    }
    return origLstat(target, opts)
  })

  // Both NTFS-like directories MUST classify as case-insensitive (false), NEVER case-sensitive (true)!
  assert.equal(
    probeParentDirCaseSensitive(dirA, ['Stra\u00dfe.txt'], { defaultCaseSensitive: false }),
    false,
    'NTFS-like dir with Straße.txt MUST be classified case-insensitive',
  )
  assert.equal(
    probeParentDirCaseSensitive(dirB, ['123\u00df'], { defaultCaseSensitive: false }),
    false,
    'NTFS-like dir with 123ß MUST NOT expand ß->SS and misclassify as case-sensitive',
  )
  t.mock.restoreAll()

  assert.equal(
    probedPaths.some(p => p.includes('SS')),
    false,
    `case probe MUST NEVER expand 'ß' to 'SS', saw: ${probedPaths.filter(p => p.includes('SS')).join(', ')}`,
  )
})

// =============================================================================
// 18. OC R9 #12 (P2) — Distinct POSIX directories `finance\weekly` and
//     `finance/weekly` NEVER collide in canonical keys, bindings, or containment
// =============================================================================

test('OC R9 #12: POSIX directories finance\\weekly and finance/weekly stay distinct in canonicalDirKey, ledgerDirKey, storePathKey, bindings, and pathContains', t => {
  const isWin = process.platform === 'win32'
  const base = isWin ? '/tmp/pi-r9-oc12-posix' : fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r9-oc12-'))
  if (!isWin) t.after(() => __ufWinSafeRm(base))

  const backslashDir = path.posix.join(base, 'finance\\weekly')
  const slashDir = path.posix.join(base, 'finance', 'weekly')

  // 1) Before directories exist on disk (lexical fallback path) — linux AND darwin!
  for (const plat of ['linux', 'darwin']) {
    assert.notEqual(
      canonicalDirKey(backslashDir, plat),
      canonicalDirKey(slashDir, plat),
      `absent POSIX finance\\weekly vs finance/weekly MUST NOT collide in canonicalDirKey (${plat})`,
    )
    assert.notEqual(
      ledgerDirKey(backslashDir, plat),
      ledgerDirKey(slashDir, plat),
      `absent POSIX finance\\weekly vs finance/weekly MUST NOT collide in ledgerDirKey (${plat})`,
    )
    assert.notEqual(storePathKey(backslashDir, plat), storePathKey(slashDir, plat))
    assert.notEqual(storageBinding(base, backslashDir, plat), storageBinding(base, slashDir, plat))
    assert.notEqual(
      witnessBinding(base, backslashDir, 'dynamic-context.json', plat),
      witnessBinding(base, slashDir, 'dynamic-context.json', plat),
    )
    assert.equal(pathContains(backslashDir, slashDir, plat), false)
    assert.equal(pathContains(slashDir, backslashDir, plat), false)
  }

  // 2) After BOTH real POSIX directories exist on disk (different inodes; POSIX-only since Windows treats `\` as separator)
  if (isWin) return
  fs.mkdirSync(backslashDir, { recursive: true, mode: 0o700 })
  fs.mkdirSync(slashDir, { recursive: true, mode: 0o700 })
  assert.notEqual(fs.lstatSync(backslashDir).ino, fs.lstatSync(slashDir).ino)
  for (const plat of ['linux', 'darwin']) {
    assert.notEqual(canonicalDirKey(backslashDir, plat), canonicalDirKey(slashDir, plat))
    assert.notEqual(ledgerDirKey(backslashDir, plat), ledgerDirKey(slashDir, plat))
    assert.equal(pathContains(backslashDir, slashDir, plat), false)
    assert.equal(withinWorkspace(backslashDir, slashDir, plat), false)
  }
})
