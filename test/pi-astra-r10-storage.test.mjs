// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 10 Storage, Witness, Containment,
 * Session Read-Only, Post-Commit Cleanup & SQLite Sidecar Fixes
 * (#1, #2, #3, #4, #5, #10, #11, #15).
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { digest } from 'unitflow-core/graph'
import { installedGraphRelease } from 'unitflow-core/compatibility'

import { createPiHost } from '../adapter/pi-host.mjs'
import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createPiBlobStore } from '../adapter/blob-store.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import { openWorkflowStorage, witnessBinding, workflowLocation } from '../adapter/workflow-io.mjs'
import { openPrivateDatabase } from '../adapter/workflow-database.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import {
  BLOBS_TX_EPOCH_FILE,
  FileGraphStore,
  readBlobsTxEpoch,
} from '../platform/store.mjs'
import { artifactProof, readArtifactIdentity, realProjectPath } from '../platform/evidence.mjs'
import { relativeWithin } from '../platform/fs.mjs'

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


function createTempWorkspace(prefix = 'pi-r10-storage-') {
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
// 1. Pi R10 #1 (P1) — Read-only files handle MUST NEVER expose an SQLite
//    writer's uncommitted names, stats, bytes, or evidence
// =============================================================================

test('Pi R10 #1: read-only files handle never leaks uncommitted (or committed) SQLite rows from global writer registry', async t => {
  const ws = createTempWorkspace('pi-r10-1-')
  // Open an unstamped dir with auto + readOnly: true -> resolves to files mode
  const roFiles = createPiStorageAdapter({ ...ws, storageFormat: 'auto', readOnly: true })
  const rwSqlite = createPiStorageAdapter({ ...ws, storageFormat: 'auto' })
  // Also create a standalone read-only PiBlobStore without explicit filesMode
  const standaloneRo = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot, readOnly: true })
  t.after(async () => {
    try { await roFiles.close() } finally {
      try { await rwSqlite.close() } finally { ws.cleanup() }
    }
  })

  assert.equal(roFiles._storage, null, 'precondition: roFiles opened unstamped dir in files mode')
  assert.ok(rwSqlite._storage?.db, 'precondition: rwSqlite initialized SQLite mode')

  let sawExistsInTx = null
  let sawListInTx = null
  let sawStatInTx = null
  let sawUsageInTx = null
  let sawReadErrInTx = null
  let sawRangeErrInTx = null
  let sawEvidenceCurrentInTx = null
  let sawEvidenceReadErrInTx = null
  let sawStandaloneExistsInTx = null
  let sawStandaloneListInTx = null
  let sawStandaloneStatInTx = null

  assert.throws(
    () => rwSqlite.blobs.tx(() => {
      rwSqlite.blobs.writeBytes('draft.txt', Buffer.from('uncommitted-secret'))
      // Sanity check: the SQLite writer itself sees its own uncommitted draft
      assert.equal(rwSqlite.blobs.exists('draft.txt'), true)
      assert.deepEqual(rwSqlite.blobs.list(), ['draft.txt'])

      // The read-only files handle MUST NOT observe ANY uncommitted SQLite rows!
      sawExistsInTx = roFiles.blobs.exists('draft.txt')
      sawListInTx = roFiles.blobs.list()
      sawStatInTx = roFiles.blobs.stat('draft.txt')
      sawUsageInTx = roFiles.blobs.usageBytes()
      try { roFiles.blobs.readText('draft.txt') } catch (e) { sawReadErrInTx = e?.code }
      try { roFiles.blobs.readRange('draft.txt', 0, 4) } catch (e) { sawRangeErrInTx = e?.code }
      sawEvidenceCurrentInTx = roFiles.evidence.current('ledger', {
        ref: 'draft.txt',
        sha256: sha256Hex('uncommitted-secret'),
      })
      try { roFiles.evidence.readText('ledger', 'draft.txt') } catch (e) { sawEvidenceReadErrInTx = e?.code }

      // Standalone read-only PiBlobStore MUST ALSO never consult writable instances registry
      sawStandaloneExistsInTx = standaloneRo.exists('draft.txt')
      sawStandaloneListInTx = standaloneRo.list()
      sawStandaloneStatInTx = standaloneRo.stat('draft.txt')

      throw new Error('ROLLBACK_DRAFT_TX')
    }),
    { message: 'ROLLBACK_DRAFT_TX' },
  )

  assert.equal(sawExistsInTx, false, 'roFiles.blobs.exists must return false during SQLite tx')
  assert.deepEqual(sawListInTx, [], 'roFiles.blobs.list must return [] during SQLite tx')
  assert.equal(sawStatInTx, null, 'roFiles.blobs.stat must return null during SQLite tx')
  assert.equal(sawUsageInTx, 0, 'roFiles.blobs.usageBytes must return 0 during SQLite tx')
  assert.equal(sawReadErrInTx, 'ENOENT', 'roFiles.blobs.readText must throw ENOENT during SQLite tx')
  assert.equal(sawRangeErrInTx, 'ENOENT', 'roFiles.blobs.readRange must throw ENOENT during SQLite tx')
  assert.equal(sawEvidenceCurrentInTx?.status, 'MISSING', 'roFiles.evidence.current must report MISSING during SQLite tx')
  assert.equal(sawEvidenceReadErrInTx, 'ENOENT', 'roFiles.evidence.readText must throw ENOENT during SQLite tx')
  assert.equal(sawStandaloneExistsInTx, false)
  assert.deepEqual(sawStandaloneListInTx, [])
  assert.equal(sawStandaloneStatInTx, null)

  // After rollback: still absent
  assert.equal(roFiles.blobs.exists('draft.txt'), false)
  assert.deepEqual(roFiles.blobs.list(), [])

  // Even after rwSqlite commits a row AND a separate roSqlite handle populates readOnlyInstances,
  // roFiles (bound to explicit files mode) MUST remain strictly filesystem-backed!
  rwSqlite.blobs.writeBytes('committed.txt', Buffer.from('sqlite-only'))
  const roSqlite = createPiStorageAdapter({ ...ws, storageFormat: 'auto', readOnly: true })
  t.after(async () => { await roSqlite.close() })
  assert.equal(roSqlite.blobs.readText('committed.txt'), 'sqlite-only')
  assert.equal(roFiles.blobs.exists('committed.txt'), false)
  assert.deepEqual(roFiles.blobs.list(), [])
  assert.equal(roFiles.blobs.stat('committed.txt'), null)
  assert.throws(() => roFiles.blobs.readText('committed.txt'), { code: 'ENOENT' })
  assert.equal(
    roFiles.evidence.current('ledger', { ref: 'committed.txt', sha256: sha256Hex('sqlite-only') }).status,
    'MISSING',
  )
})

// =============================================================================
// 2. Pi R10 #2 (P1) — inspect() AND recoveryPlan() fail closed on stranded odd
//    .blobs-tx.epoch BEFORE mutating PREPARED -> COMMITTED or creating scope.json
// =============================================================================

test('Pi R10 #2: files-mode inspect(), recoveryPlan(), read(), and presence() fail closed on stranded odd .blobs-tx.epoch without mutating witness or scope.json', async t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A: Exact counterexample — epoch 3 rollback_failed + PREPARED witness matching live graph
  {
    const ws = createTempWorkspace('pi-r10-2a-')
    t.after(ws.cleanup)

    const bind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const witnessDir = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', bind)
    const witnessFile = path.join(witnessDir, 'witness.json')
    const scopeFile = path.join(witnessDir, 'scope.json')
    fs.mkdirSync(witnessDir, { recursive: true, mode: 0o700 })

    const doc1 = makeGraphDoc(1, 'v1')
    const doc2 = makeGraphDoc(2, 'v2-unverified')
    fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), JSON.stringify(doc2) + '\n', { mode: 0o600 })
    const prepared = sealWitness(bind, 3, 'PREPARED', doc1, digest(doc2))
    fs.writeFileSync(witnessFile, JSON.stringify(prepared) + '\n', { mode: 0o600 })
    fs.writeFileSync(
      path.join(ws.directory, BLOBS_TX_EPOCH_FILE),
      JSON.stringify({ seq: 3, txId: 'stranded-rollback-failed', state: 'rollback_failed' }) + '\n',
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

    assert.throws(() => store.restore(prepared.checksum), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => store.recoveryPlan(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => store.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => store.read(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => store.presence(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })

    // Witness MUST remain untouched PREPARED and scope.json MUST remain absent!
    const witnessAfter = JSON.parse(fs.readFileSync(witnessFile, 'utf8'))
    assert.equal(witnessAfter.phase, 'PREPARED', 'recoveryPlan()/inspect() MUST NOT promote PREPARED -> COMMITTED')
    assert.equal(witnessAfter.checksum, prepared.checksum)
    assert.equal(fs.existsSync(scopeFile), false, 'recoveryPlan()/inspect() MUST NOT create scope.json')
    const ep = readBlobsTxEpoch(ws.directory)
    assert.equal(ep?.seq, 3)
    assert.equal(ep?.state, 'rollback_failed')
  }

  // Part B: Stranded odd epoch WITHOUT rollback_failed (crashed / unclosed foreign writer)
  //         + missing scope.json on COMMITTED witness + cached inspection argument
  {
    const ws = createTempWorkspace('pi-r10-2b-')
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
    const cachedInspection = store.inspect()
    assert.equal(cachedInspection.presence.state, 'READY')

    const bind = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const scopeFile = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', bind, 'scope.json')
    fs.unlinkSync(scopeFile)

    // Simulate unclosed foreign writer leaving odd epoch seq=5 (even with a stale .owner sentinel)
    fs.writeFileSync(
      path.join(ws.directory, BLOBS_TX_EPOCH_FILE),
      JSON.stringify({ seq: 5, txId: 'foreign-unclosed' }) + '\n',
      { mode: 0o600 },
    )
    fs.writeFileSync(path.join(ws.directory, '.blobs-tx.lock.owner'), 'stale-foreign\n', { mode: 0o600 })

    assert.throws(() => store.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => store.recoveryPlan(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => store.recoveryPlan(cachedInspection), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => store.read(cachedInspection), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.equal(fs.existsSync(scopeFile), false, 'scope.json MUST stay absent on stranded odd epoch')

    // Read-only TrackedGraphStore also fails closed with ZERO lockfile creation
    const roStore = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      codec: null,
      readOnly: true,
      validator: validate,
      updateValidator: validateUpdate,
    })
    assert.throws(() => roStore.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
    assert.throws(() => roStore.recoveryPlan(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  }

  // Part C: Reentrant same-thread read exemption inside compareAndSwapPrepared's prepare() callback
  {
    const ws = createTempWorkspace('pi-r10-2c-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const seeded = adapter.blobs.writeBytes('proof.txt', Buffer.from('verified-bytes'))
    const ledger = adapter.openLedger({ validate, validateUpdate, codec: null })
    ledger.compareAndSwap(0, () => makeGraphDoc(1, 'v1'))

    let inspectedInPrepare = null
    let planInPrepare = null
    let readInPrepare = null
    let blobInPrepare = null
    let proofShaInPrepare = null

    const committed = ledger.compareAndSwapPrepared(
      1,
      () => makeGraphDoc(2, 'v2'),
      () => {
        inspectedInPrepare = ledger.inspect()
        planInPrepare = ledger.recoveryPlan()
        readInPrepare = ledger.read()
        blobInPrepare = adapter.blobs.readText('proof.txt')
        proofShaInPrepare = adapter.evidence.verify('ledger', {
          ref: 'proof.txt',
          sha256: seeded.sha256,
        }).sha256
      },
    )

    assert.equal(committed.revision, 2)
    assert.equal(inspectedInPrepare?.presence?.state, 'READY')
    assert.equal(planInPrepare?.state, 'READY')
    assert.equal(readInPrepare?.revision, 1)
    assert.equal(blobInPrepare, 'verified-bytes')
    assert.equal(proofShaInPrepare, seeded.sha256)
    assert.equal(ledger.inspect().presence.state, 'READY')
  }
})

// =============================================================================
// 3. Pi R10 #3 (P1) — POSIX ledger evidence.verify() and evidence.readText()
//    select the exact same file when path contains literal `\`
// =============================================================================

test('Pi R10 #3: on POSIX, ledger evidence.verify/current/same/readText and blobs preserve literal backslash and never conflate finance\\weekly/total.txt with finance/weekly/total.txt', { skip: process.platform === 'win32' }, async t => {
  // Part A: Files mode — exact counterexample
  {
    const ws = createTempWorkspace('pi-r10-3a-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const bsDir = path.join(ws.directory, 'finance\\weekly')
    const slashDir = path.join(ws.directory, 'finance', 'weekly')
    fs.mkdirSync(bsDir, { recursive: true, mode: 0o700 })
    fs.mkdirSync(slashDir, { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(bsDir, 'total.txt'), 'one', { mode: 0o600 })
    fs.writeFileSync(path.join(slashDir, 'total.txt'), 'two', { mode: 0o600 })

    const refBs = { ref: 'finance\\weekly/total.txt', sha256: sha256Hex('one') }
    const refSlash = { ref: 'finance/weekly/total.txt', sha256: sha256Hex('two') }

    const proofBs = adapter.evidence.verify('ledger', refBs)
    assert.equal(proofBs.sha256, sha256Hex('one'))
    assert.equal(
      adapter.evidence.readText('ledger', refBs),
      'one',
      'evidence.readText MUST read the exact same literal-backslash file that evidence.verify proved',
    )
    assert.equal(adapter.evidence.current('ledger', refBs).status, 'UNCHANGED')

    const proofSlash = adapter.evidence.verify('ledger', refSlash)
    assert.equal(proofSlash.sha256, sha256Hex('two'))
    assert.equal(adapter.evidence.readText('ledger', refSlash), 'two')
    assert.equal(adapter.evidence.current('ledger', refSlash).status, 'UNCHANGED')

    assert.equal(adapter.evidence.same('ledger', refBs, refSlash), false)
    assert.equal(adapter.evidence.same('ledger', refBs, 'finance\\weekly/total.txt'), true)

    // BlobStore operations on POSIX files mode also keep literal `\` distinct from `/`
    assert.equal(adapter.blobs.readText('finance\\weekly/total.txt'), 'one')
    assert.equal(adapter.blobs.readText('finance/weekly/total.txt'), 'two')
    const written = adapter.blobs.writeBytes('literal\\dir/item.txt', Buffer.from('bs-content'))
    assert.equal(written.ref, path.join(ws.directory, 'literal\\dir', 'item.txt'))
    assert.equal(adapter.blobs.refFor('literal\\dir/item.txt'), written.ref)
    assert.equal(adapter.blobs.keyFromRef(written.ref), 'literal\\dir/item.txt')
    assert.equal(adapter.blobs.readText('literal\\dir/item.txt'), 'bs-content')
    assert.equal(adapter.blobs.exists('literal/dir/item.txt'), false)
  }

  // Part B: SQLite mode — verify() and readText() also agree consistently
  {
    const ws = createTempWorkspace('pi-r10-3b-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const bsDir = path.join(ws.directory, 'finance\\weekly')
    fs.mkdirSync(bsDir, { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(bsDir, 'total.txt'), 'one', { mode: 0o600 })

    // Neither in SQLite -> both verify() and readText() read physical 'one'
    const refOne = { ref: 'finance\\weekly/total.txt', sha256: sha256Hex('one') }
    assert.equal(adapter.evidence.verify('ledger', refOne).sha256, sha256Hex('one'))
    assert.equal(adapter.evidence.readText('ledger', refOne), 'one')

    // Once 'finance/weekly/total.txt' is written to SQLite, POSIX preserves literal `\`
    // so 'finance\\weekly/total.txt' stays distinct ('one') while 'finance/weekly/total.txt' is 'two' (OC R11 #1)
    adapter.blobs.writeBytes('finance/weekly/total.txt', Buffer.from('two'))
    const refSlash = { ref: 'finance/weekly/total.txt', sha256: sha256Hex('two') }
    assert.equal(adapter.evidence.verify('ledger', refSlash).sha256, sha256Hex('two'))
    assert.equal(adapter.evidence.readText('ledger', refSlash), 'two')
    assert.equal(adapter.evidence.verify('ledger', refOne).sha256, sha256Hex('one'))
    assert.equal(adapter.evidence.readText('ledger', refOne), 'one')
    assert.equal(adapter.evidence.same('ledger', refOne, refSlash), false)
  }
})

// =============================================================================
// 4. Pi R10 #4 (P1) — Read-only host NEVER creates/writes pi-session.sqlite,
//    and openPrivateDatabase(..., { readOnly: true }) genuinely opens read-only
// =============================================================================

test('Pi R10 #4: openPrivateDatabase({ readOnly: true }) opens strictly read-only, and readOnly PiHost never creates or mutates pi-session.sqlite', async t => {
  // Part A: Direct openPrivateDatabase(..., { readOnly: true })
  {
    const ws = createTempWorkspace('pi-r10-4a-')
    t.after(ws.cleanup)

    const missingDirDb = path.join(ws.directory, 'nonexistent-sub', 'test.sqlite')
    assert.throws(() => openPrivateDatabase(missingDirDb, { readOnly: true }), { code: 'ENOENT' })
    assert.equal(fs.existsSync(path.dirname(missingDirDb)), false, 'readOnly openPrivateDatabase must not mkdir')

    const missingDb = path.join(ws.directory, 'missing.sqlite')
    assert.throws(() => openPrivateDatabase(missingDb, { readOnly: true }), { code: 'ENOENT' })
    assert.equal(fs.existsSync(missingDb), false, 'readOnly openPrivateDatabase must not create DB file')

    // Create a populated DB, then open with readOnly: true
    const realDbPath = path.join(ws.directory, 'real.sqlite')
    const rw = openPrivateDatabase(realDbPath)
    rw.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, val TEXT); INSERT INTO t VALUES(1, 'ok')")
    rw.close()

    const ro = openPrivateDatabase(realDbPath, { readOnly: true })
    t.after(() => ro.close())
    assert.equal(ro.prepare('SELECT val FROM t WHERE id=1').get()?.val, 'ok')
    assert.throws(
      () => ro.exec("INSERT INTO t VALUES(2, 'illegal')"),
      /readonly|read-only/i,
      'readOnly openPrivateDatabase MUST reject writes',
    )
    assert.throws(
      () => ro.exec('CREATE TABLE illegal(x INT)'),
      /readonly|read-only/i,
      'readOnly openPrivateDatabase MUST reject DDL',
    )
  }

  // Part B: Read-only createPiHost on empty directory (exact counterexample)
  {
    const ws = createTempWorkspace('pi-r10-4b-')
    const roHost = createPiHost({ ...ws, storageFormat: 'files', readOnly: true })
    t.after(async () => { try { await roHost.storage.close() } finally { ws.cleanup() } })

    const sessionFile = path.join(ws.directory, 'pi-session.sqlite')
    assert.deepEqual(roHost.session.listRecords('s1', 'event'), [])
    assert.deepEqual(roHost.session.history('s1'), [])
    assert.deepEqual(roHost.session.userMessages('s1'), [])
    assert.equal(roHost.session.commandArgs('s1', 'cmd-1'), null)
    assert.equal(fs.existsSync(sessionFile), false, 'listRecords/history on readOnly host MUST NOT create pi-session.sqlite')

    assert.throws(
      () => roHost.session.appendRecord('s1', 'event', { seq: 1 }),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    assert.throws(
      () => roHost.session.recordGuidanceAlias('s1', { alias: 'a1' }),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    await assert.rejects(
      () => roHost.ui.publishText('s1', 'blocked publication', {}),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    assert.equal(fs.existsSync(sessionFile), false, 'rejected writes MUST NOT create pi-session.sqlite')
    assert.deepEqual(fs.readdirSync(ws.directory), [], 'readOnly host directory MUST stay completely empty')
  }

  // Part C: Read-only createPiHost reading an existing populated pi-session.sqlite
  {
    const ws = createTempWorkspace('pi-r10-4c-')
    t.after(ws.cleanup)

    const rwHost = createPiHost({ ...ws, storageFormat: 'files' })
    rwHost.session.appendRecord('s1', 'event', { msg: 'first' })
    rwHost.session.appendRecord('s1', 'event', { msg: 'second' })
    await rwHost.storage.close()

    const roHost = createPiHost({ ...ws, storageFormat: 'files', readOnly: true })
    t.after(async () => { await roHost.storage.close() })

    const rows = roHost.session.listRecords('s1', 'event')
    assert.deepEqual(rows, [
      { seq: 1, data: { msg: 'first' } },
      { seq: 2, data: { msg: 'second' } },
    ])
    assert.throws(
      () => roHost.session.appendRecord('s1', 'event', { msg: 'third' }),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    assert.equal(roHost.session.listRecords('s1', 'event').length, 2)
  }

  // Part D: Read-only host reading a pre-existing empty SQLite file (no `records` table) without DDL
  {
    const ws = createTempWorkspace('pi-r10-4d-')
    t.after(ws.cleanup)

    const sessionFile = path.join(ws.directory, 'pi-session.sqlite')
    const emptyDb = new DatabaseSync(sessionFile)
    emptyDb.exec('CREATE TABLE other(x INT)')
    emptyDb.close()
    fs.chmodSync(sessionFile, 0o600)

    const roHost = createPiHost({ ...ws, storageFormat: 'files', readOnly: true })
    t.after(async () => { await roHost.storage.close() })
    assert.deepEqual(roHost.session.listRecords('s1', 'event'), [])
  }
})

// =============================================================================
// 5. Pi R10 #5 (P1) — Windows storage admission & FileGraphStore reject
//    case-sensitive sibling (C:\Data\Jobs vs C:\Data\jobs\run)
// =============================================================================

test('Pi R10 #5: Windows openWorkflowStorage and FileGraphStore reject case-sensitive sibling C:\\Data\\Jobs vs C:\\Data\\jobs\\run and keep checked === retained path', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A: Mocked Windows NTFS case-sensitive siblings C:\Data\Jobs vs C:\Data\jobs\run (exact counterexample)
  {
    const makeDirStat = (ino, bigint) => ({
      dev: bigint ? 7n : 7,
      ino: bigint ? BigInt(ino) : ino,
      nlink: bigint ? 1n : 1,
      size: bigint ? 0n : 0,
      isDirectory: () => true,
      isFile: () => false,
      isSymbolicLink: () => false,
    })

    const statTable = new Map([
      ['C:\\Data', 10],
      ['C:\\Data\\Jobs', 100],
      ['C:\\Data\\jobs', 200],
      ['C:\\Data\\jobs\\run', 201],
    ])

    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const origRealpath = fs.realpathSync
    const origReaddir = fs.readdirSync
    const origMkdir = fs.mkdirSync
    const mkdirCalls = []

    t.mock.method(fs, 'lstatSync', (p, opts) => {
      const s = String(p)
      if (s.startsWith('C:\\')) {
        const ino = statTable.get(s)
        if (ino !== undefined) return makeDirStat(ino, Boolean(opts?.bigint))
        if (opts?.throwIfNoEntry === false) return undefined
        throw Object.assign(new Error(`ENOENT: ${s}`), { code: 'ENOENT' })
      }
      return origLstat(p, opts)
    })
    t.mock.method(fs, 'statSync', (p, opts) => {
      const s = String(p)
      if (s.startsWith('C:\\')) {
        const ino = statTable.get(s)
        if (ino !== undefined) return makeDirStat(ino, Boolean(opts?.bigint))
        if (opts?.throwIfNoEntry === false) return undefined
        throw Object.assign(new Error(`ENOENT: ${s}`), { code: 'ENOENT' })
      }
      return origStat(p, opts)
    })
    t.mock.method(fs, 'realpathSync', (p, opts) => {
      const s = String(p)
      if (s.startsWith('C:\\')) {
        if (statTable.has(s)) return s
        throw Object.assign(new Error(`ENOENT: ${s}`), { code: 'ENOENT' })
      }
      return origRealpath(p, opts)
    })
    t.mock.method(fs, 'readdirSync', (p, opts) => {
      const s = String(p)
      if (s === 'C:\\Data') return ['Jobs', 'jobs']
      if (s.startsWith('C:\\')) return []
      return origReaddir(p, opts)
    })
    t.mock.method(fs, 'mkdirSync', (p, opts) => {
      const s = String(p)
      if (s.startsWith('C:\\')) {
        mkdirCalls.push(s)
        return undefined
      }
      return origMkdir(p, opts)
    })

    assert.equal(relativeWithin('C:\\Data\\Jobs', 'C:\\Data\\jobs\\run', 'win32'), null)
    assert.throws(
      () => openWorkflowStorage({
        storageRoot: 'C:\\Data\\Jobs',
        directory: 'C:\\Data\\jobs\\run',
        storageFormat: 'files',
        platform: 'win32',
      }),
      { code: 'STORE_OUTSIDE_PROJECT' },
    )
    assert.throws(
      () => openWorkflowStorage({
        storageRoot: 'C:\\Data\\Jobs',
        directory: 'C:\\Data\\jobs\\run',
        storageFormat: 'files',
        platform: 'win32',
        readOnly: true,
      }),
      { code: 'STORE_OUTSIDE_PROJECT' },
    )
    assert.throws(
      () => new FileGraphStore({
        projectRoot: 'C:\\Data\\Jobs',
        directory: 'C:\\Data\\jobs\\run',
        platform: 'win32',
        validator: validate,
        updateValidator: validateUpdate,
      }),
      { code: 'STORE_OUTSIDE_PROJECT' },
    )
    assert.deepEqual(mkdirCalls, [], 'rejected case-sensitive sibling MUST NOT call mkdirSync')

    // Now test genuine Windows CI alias: C:\Data\Jobs and C:\Data\jobs share SAME (dev, ino)
    statTable.set('C:\\Data\\jobs', 100)
    statTable.set('C:\\Data\\Jobs\\run', 201)
    assert.deepEqual(
      relativeWithin('C:\\Data\\Jobs', 'C:\\Data\\jobs\\run', 'win32'),
      { segments: ['run'], posix: 'run', native: 'run' },
    )
    const ciStore = new FileGraphStore({
      projectRoot: 'C:\\Data\\Jobs',
      directory: 'C:\\Data\\jobs\\run',
      platform: 'win32',
      readOnly: true,
      validator: validate,
      updateValidator: validateUpdate,
    })
    assert.equal(
      ciStore.directory,
      'C:\\Data\\Jobs\\run',
      'FileGraphStore MUST retain the exact checked canonical path under projectRoot',
    )
    t.mock.restoreAll()
  }

  // Part B: Real on-disk POSIX case-sensitive sibling directories with platform: 'win32'
  if (process.platform === 'linux') {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r10-5b-'))
    t.after(() => __ufWinSafeRm(base))
    const jobsUpper = path.join(base, 'Jobs')
    const jobsLower = path.join(base, 'jobs')
    const lowerRun = path.join(jobsLower, 'run')
    fs.mkdirSync(jobsUpper, { mode: 0o700 })
    fs.mkdirSync(lowerRun, { recursive: true, mode: 0o700 })

    assert.throws(
      () => openWorkflowStorage({
        storageRoot: jobsUpper,
        directory: lowerRun,
        storageFormat: 'files',
        platform: 'win32',
      }),
      { code: 'STORE_OUTSIDE_PROJECT' },
    )
    assert.throws(
      () => new FileGraphStore({
        projectRoot: jobsUpper,
        directory: lowerRun,
        platform: 'win32',
        validator: validate,
        updateValidator: validateUpdate,
      }),
      { code: 'STORE_OUTSIDE_PROJECT' },
    )
    assert.equal(fs.existsSync(path.join(jobsUpper, 'run')), false, 'Jobs/run must NOT have been created')
  }
})

// =============================================================================
// 6. Pi R10 #10 (P2) — Post-commit pin cleanup EIO NEVER reports tx failure
//    after commit
// =============================================================================

test('Pi R10 #10: post-commit pin cleanup EIO never fails an already-committed files-mode blobs.tx() and stale pins are swept on next write', t => {
  const ws = createTempWorkspace('pi-r10-10-')
  t.after(ws.cleanup)

  const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
  blobs.writeBytes('a.txt', Buffer.from('v1'))
  // Create a hard-link sibling so blobs.tx() creates a `.blobs-tx.pins-*` pre-image pin
  fs.linkSync(path.join(ws.directory, 'a.txt'), path.join(ws.directory, 'b.txt'))
  assert.equal(fs.lstatSync(path.join(ws.directory, 'a.txt')).nlink, 2)

  // Inject ONE EIO during post-commit pin removal
  const origUnlink = fs.unlinkSync
  let injectedEio = false
  t.mock.method(fs, 'unlinkSync', target => {
    if (!injectedEio && String(target).includes('.blobs-tx.pins-')) {
      injectedEio = true
      throw Object.assign(new Error('EIO: simulated post-commit pin unlink failure'), { code: 'EIO' })
    }
    return origUnlink(target)
  })

  const txResult = blobs.tx(tx => {
    tx.writeBytes('a.txt', Buffer.from('v2-committed'))
    return 'COMMITTED_OK'
  })
  t.mock.restoreAll()

  assert.equal(injectedEio, true, 'precondition: EIO was actually injected during pin cleanup')
  assert.equal(txResult, 'COMMITTED_OK', 'committed blobs.tx() MUST return normally despite post-commit pin cleanup EIO')
  assert.equal(blobs.readText('a.txt'), 'v2-committed')
  assert.equal(blobs.readText('b.txt'), 'v1')

  const epoch = readBlobsTxEpoch(ws.directory)
  assert.ok(epoch && epoch.seq % 2 === 0 && !epoch.state, `epoch must close cleanly even, got seq=${epoch?.seq} state=${epoch?.state}`)

  // Leftover pin dir is hidden from public blob namespace
  assert.deepEqual(blobs.list(), ['a.txt', 'b.txt'])

  // Next clean-epoch writable operation sweeps the leftover `.blobs-tx.pins-*` dir automatically
  blobs.writeBytes('c.txt', Buffer.from('sweep'))
  const remainingPinDirs = fs.readdirSync(ws.directory).filter(n => n.startsWith('.blobs-tx.pins-'))
  assert.deepEqual(remainingPinDirs, [], 'next clean-epoch write MUST sweep leftover pin directories')
})

// =============================================================================
// 7. Pi R10 #11 (P2) — macOS ledger evidence accepts physically verified
//    Unicode NFD alias (Café vs Cafe\u0301) while rejecting distinct NFD siblings
// =============================================================================

test('Pi R10 #11: macOS ledger evidence accepts physically verified Unicode NFD alias (Café vs Cafe\\u0301) and rejects distinct siblings', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r10-11-'))
  const projectRoot = path.join(root, 'project')
  const storageRoot = path.join(root, 'storage')
  const nfcDir = path.join(storageRoot, 'Caf\u00e9')
  const nfdDir = path.join(storageRoot, 'Cafe\u0301')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(nfcDir, { recursive: true, mode: 0o700 })

  const adapter = createPiStorageAdapter({
    projectRoot,
    storageRoot,
    directory: nfcDir,
    storageFormat: 'files',
    platform: 'darwin',
  })
  t.after(async () => {
    try { await adapter.close() } finally { fs.rmSync(root, { recursive: true, force: true }) }
  })

  const seeded = adapter.blobs.writeBytes('note.txt', Buffer.from('cafe-evidence'))
  const nfcFile = path.join(nfcDir, 'note.txt')
  const nfdFile = path.join(nfdDir, 'note.txt')

  // Part A: Same-device, same-inode macOS APFS/HFS+ model (NFC Café === NFD Cafe\u0301)
  {
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const mapNfd = p => (String(p) === nfdDir ? nfcDir : (String(p).startsWith(nfdDir + '/') ? nfcDir + String(p).slice(nfdDir.length) : p))
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapNfd(p), opts))
    t.mock.method(fs, 'statSync', (p, opts) => origStat(mapNfd(p), opts))

    // NFC works
    assert.equal(adapter.evidence.readText('ledger', nfcFile), 'cafe-evidence')
    assert.equal(adapter.evidence.verify('ledger', { ref: nfcFile, sha256: seeded.sha256 }).sha256, seeded.sha256)

    // NFD alias MUST ALSO succeed (previously failed with INVALID_EVIDENCE_PATH at storage-adapter.mjs:112)
    assert.equal(adapter.evidence.readText('ledger', nfdFile), 'cafe-evidence')
    assert.equal(adapter.evidence.verify('ledger', { ref: nfdFile, sha256: seeded.sha256 }).sha256, seeded.sha256)
    assert.equal(adapter.evidence.current('ledger', { ref: nfdFile, sha256: seeded.sha256 }).status, 'UNCHANGED')
    assert.equal(adapter.evidence.same('ledger', nfcFile, nfdFile), true)

    // Reserved ledger files accessed via NFD alias MUST STILL be rejected!
    assert.throws(
      () => adapter.evidence.readText('ledger', path.join(nfdDir, 'dynamic-context.json')),
      { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
    )
    t.mock.restoreAll()
  }

  // Part B: Two physically distinct directories (non-normalizing FS) -> NFD sibling MUST be rejected!
  {
    let apfsNormalized = false
    try {
      fs.mkdirSync(nfdDir, { mode: 0o700 })
      fs.writeFileSync(nfdFile, 'sibling-secret', { mode: 0o600 })
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err
      apfsNormalized = true
    }
    if (apfsNormalized) {
      const nfdBacking = path.join(storageRoot, 'Cafe-nfd-backing')
      const nfdBackingFile = path.join(nfdBacking, 'note.txt')
      fs.mkdirSync(nfdBacking, { mode: 0o700 })
      fs.writeFileSync(nfdBackingFile, 'sibling-secret', { mode: 0o600 })
      const toBacking = p => (typeof p === 'string'
        ? (p === nfdDir ? nfdBacking : (p.startsWith(nfdDir + '/') ? nfdBacking + p.slice(nfdDir.length) : p))
        : p)
      const fromBacking = p => (typeof p === 'string'
        ? (p === nfdBacking ? nfdDir : (p.startsWith(nfdBacking + '/') ? nfdDir + p.slice(nfdBacking.length) : p))
        : p)
      const origLstat = fs.lstatSync
      const origStat = fs.statSync
      const origOpen = fs.openSync
      const origReadFile = fs.readFileSync
      const origRealpath = fs.realpathSync
      const origRealpathNative = origRealpath.native
      t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(toBacking(p), opts))
      t.mock.method(fs, 'statSync', (p, opts) => origStat(toBacking(p), opts))
      t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(toBacking(p), flags, mode))
      t.mock.method(fs, 'readFileSync', (p, opts) => origReadFile(typeof p === 'string' ? toBacking(p) : p, opts))
      t.mock.method(fs, 'realpathSync', (p, opts) => fromBacking(origRealpath(toBacking(p), opts)))
      t.mock.method(origRealpath, 'native', (p, opts) => fromBacking(origRealpathNative(toBacking(p), opts)))
    }
    try {
      assert.throws(
        () => adapter.evidence.readText('ledger', nfdFile),
        { message: 'INVALID_EVIDENCE_PATH' },
      )
      assert.throws(
        () => adapter.evidence.verify('ledger', { ref: nfdFile, sha256: sha256Hex('sibling-secret') }),
        { message: 'INVALID_EVIDENCE_PATH' },
      )
      assert.equal(adapter.evidence.same('ledger', nfcFile, nfdFile), false)
    } finally {
      if (apfsNormalized) t.mock.restoreAll()
    }
  }
})

// =============================================================================
// 8. Pi R10 #15 (P2) — Reading an initialized files-mode journal
//    (flow-journal.sqlite) in a writable directory creates ZERO -wal/-shm sidecars
// =============================================================================

test('Pi R10 #15: reading a cleanly closed files-mode flow-journal.sqlite with readOnly: true creates ZERO -wal, -shm, or lock sidecars while preserving concurrent WAL', async t => {
  // Part A: Clean writer close -> readOnly reader in writable directory leaves ZERO sidecars!
  {
    const ws = createTempWorkspace('pi-r10-15a-')
    t.after(ws.cleanup)

    const writer = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const wJournal = writer.openJournal()
    wJournal.setIndexVersion('scope-a', 'v42')
    wJournal.close()
    await writer.close()

    // Remove the writer's own init lockfile so we verify the readOnly reader creates ZERO lockfiles OR sidecars
    const initLock = path.join(ws.directory, '.workflow-open.lock')
    if (fs.existsSync(initLock)) fs.unlinkSync(initLock)

    const entriesAfterWriterClose = fs.readdirSync(ws.directory).sort()
    assert.ok(entriesAfterWriterClose.includes('flow-journal.sqlite'))
    assert.equal(entriesAfterWriterClose.some(n => n.endsWith('-wal') || n.endsWith('-shm') || n.endsWith('-journal')), false)

    const reader = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
    const roJournal = reader.openJournal()
    assert.equal(roJournal.getIndexVersion('scope-a'), 'v42')

    // Even WHILE roJournal is open in a writable directory: ZERO -wal, -shm, or lockfiles!
    const entriesWhileOpen = fs.readdirSync(ws.directory).sort()
    assert.deepEqual(
      entriesWhileOpen,
      entriesAfterWriterClose,
      `readOnly journal read MUST NOT create ANY files, sidecars, or lockfiles, got: ${JSON.stringify(entriesWhileOpen)}`,
    )
    assert.equal(
      entriesWhileOpen.some(n =>
        n.endsWith('-wal')
        || n.endsWith('-shm')
        || n.endsWith('-journal')
        || n.includes('.blobs-tx.lock')
        || n.includes('.workflow-open.lock')),
      false,
      `readOnly journal read MUST NOT create sidecars or lockfiles, got: ${JSON.stringify(entriesWhileOpen)}`,
    )

    // While roJournal stays open (idle), a new writer can still open, write, and close cleanly,
    // and roJournal observes the updated value!
    const writer2 = new SqliteFlowJournalStore({ directory: ws.directory })
    writer2.setIndexVersion('scope-a', 'v43')
    writer2.close()
    assert.equal(roJournal.getIndexVersion('scope-a'), 'v43')

    roJournal.close()
    await reader.close()

    const entriesAfterReaderClose = fs.readdirSync(ws.directory).sort()
    assert.equal(
      entriesAfterReaderClose.some(n =>
        n.endsWith('-wal')
        || n.endsWith('-shm')
        || n.endsWith('-journal')
        || n.includes('.blobs-tx.lock')
        || n.includes('.workflow-open.lock')),
      false,
      `after close MUST have ZERO sidecars/lockfiles, got: ${JSON.stringify(entriesAfterReaderClose)}`,
    )
  }

  // Part B: Two concurrent writable SqliteFlowJournalStore instances preserve WAL concurrency without stalling
  {
    const ws = createTempWorkspace('pi-r10-15b-')
    t.after(ws.cleanup)

    const j1 = new SqliteFlowJournalStore({ directory: ws.directory })
    const j2 = new SqliteFlowJournalStore({ directory: ws.directory })
    j1.setIndexVersion('s1', 'from-j1')
    j2.setIndexVersion('s2', 'from-j2')

    const t0 = Date.now()
    j1.close()
    const closeElapsed = Date.now() - t0
    assert.ok(closeElapsed < 2000, `closing j1 while j2 is live must not stall on busy_timeout (took ${closeElapsed}ms)`)

    // j2 still operates cleanly and resets header to DELETE when it closes as last writer
    j2.setIndexVersion('s3', 'from-j2-after-j1-close')
    j2.close()

    const ro = new SqliteFlowJournalStore({ directory: ws.directory, readOnly: true })
    assert.equal(ro.getIndexVersion('s1'), 'from-j1')
    assert.equal(ro.getIndexVersion('s2'), 'from-j2')
    assert.equal(ro.getIndexVersion('s3'), 'from-j2-after-j1-close')
    const files = fs.readdirSync(ws.directory)
    assert.equal(files.some(n => n.endsWith('-wal') || n.endsWith('-shm') || n.endsWith('-journal')), false)
    ro.close()
  }
})

// =============================================================================
// 9. DSH R13 #3 (P1) — Two transient ESTALE/ETIMEDOUT reads NEVER permit a
//    stale rev-1 witness to downgrade a valid rev-2 ledger
// =============================================================================

test('DSH R13 #3: two transient ESTALE or ETIMEDOUT reads on live rev-2 ledger propagate error and never permit stale rev-1 witness downgrade', t => {
  const { validate, validateUpdate } = graphValidators()

  for (const transientCode of ['ESTALE', 'ETIMEDOUT']) {
    const ws = createTempWorkspace(`pi-r10-dsh13-3-${transientCode.toLowerCase()}-`)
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
    const witnessFile = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', bind, 'witness.json')
    const rev1WitnessRaw = fs.readFileSync(witnessFile, 'utf8')
    const rev1Witness = JSON.parse(rev1WitnessRaw)

    store.compareAndSwap(1, () => makeGraphDoc(2, 'v2-live'))
    // Reinstate stale sealed rev-1 witness while live graph is valid rev-2
    fs.writeFileSync(witnessFile, rev1WitnessRaw, { mode: 0o600 })

    const liveGraphFile = path.join(ws.directory, 'dynamic-context.json')
    const origOpen = fs.openSync
    let injectedRemaining = 2
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      if (injectedRemaining > 0 && path.resolve(String(target)) === path.resolve(liveGraphFile)) {
        injectedRemaining--
        throw Object.assign(new Error(`${transientCode}: transient read error`), { code: transientCode })
      }
      return origOpen(target, flags, mode)
    })

    // First transient read during recoveryPlan() MUST throw transientCode (NEVER return canRestore: true!)
    assert.throws(() => store.recoveryPlan(), { code: transientCode })
    // Second transient read during restore(rev1Witness.checksum) MUST throw transientCode (NEVER downgrade rev-2 to rev-1!)
    assert.throws(() => store.restore(rev1Witness.checksum), { code: transientCode })
    t.mock.restoreAll()

    // Live graph MUST still be intact rev-2, and subsequent healthy restore MUST fail with GRAPH_RECOVERY_DOWNGRADE_FORBIDDEN
    const liveAfter = JSON.parse(fs.readFileSync(liveGraphFile, 'utf8'))
    assert.equal(liveAfter.revision, 2)
    assert.equal(liveAfter.payload, 'v2-live')
    assert.equal(store.recoveryPlan().canRestore, false)
    assert.throws(
      () => store.restore(rev1Witness.checksum),
      err => ['GRAPH_RECOVERY_WITNESS_CHANGED', 'GRAPH_RECOVERY_DOWNGRADE_FORBIDDEN'].includes(err?.code),
    )
  }
})

// =============================================================================
// 10. DSH R13 #4 / OC R10 #2 (P1) — Stale-pin sweeper strictly validates RFC4122
//     UUID dir name AND pre-inspects ALL children before unlinking anything
// =============================================================================

test('DSH R13 #4 / OC R10 #2: #sweepStalePinDirs() preserves .blobs-tx.pins-notes/summary.txt and mixed/non-pin UUID dirs while sweeping genuine stale pin dirs', t => {
  const ws = createTempWorkspace('pi-r10-dsh13-4-')
  t.after(ws.cleanup)

  const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })

  // 1) Non-UUID user dir `.blobs-tx.pins-notes/summary.txt`
  const notesDir = path.join(ws.directory, '.blobs-tx.pins-notes')
  fs.mkdirSync(notesDir, { mode: 0o700 })
  fs.writeFileSync(path.join(notesDir, 'summary.txt'), 'keep-me-notes', { mode: 0o600 })

  // 2) Fake 36-char hex/dash dir (NOT RFC4122 hyphenated UUID!)
  const fakeHexDir = path.join(ws.directory, '.blobs-tx.pins-' + 'a'.repeat(36))
  fs.mkdirSync(fakeHexDir, { mode: 0o700 })
  fs.writeFileSync(path.join(fakeHexDir, 'pin-1'), 'keep-me-non-uuid', { mode: 0o600 })

  // 3) Valid RFC4122 UUID dir containing BOTH `pin-1` AND user file `summary.txt` -> MUST leave ENTIRE dir untouched!
  const mixedUuidDir = path.join(ws.directory, '.blobs-tx.pins-11111111-2222-4333-8444-555555555555')
  fs.mkdirSync(mixedUuidDir, { mode: 0o700 })
  fs.writeFileSync(path.join(mixedUuidDir, 'pin-1'), 'pin-alongside-user-file', { mode: 0o600 })
  fs.writeFileSync(path.join(mixedUuidDir, 'summary.txt'), 'keep-me-mixed', { mode: 0o600 })

  // 4) Valid RFC4122 UUID dir containing a subdirectory named `pin-1` -> MUST leave untouched!
  const subDirUuid = path.join(ws.directory, '.blobs-tx.pins-22222222-3333-4444-8555-666666666666')
  fs.mkdirSync(path.join(subDirUuid, 'pin-1'), { recursive: true, mode: 0o700 })

  // 5) Genuine stale RFC4122 UUID pin dir containing ONLY regular `pin-1` and `pin-2` -> MUST be swept!
  const genuineStaleDir = path.join(ws.directory, '.blobs-tx.pins-abcdef01-2345-4678-9abc-def012345678')
  fs.mkdirSync(genuineStaleDir, { mode: 0o700 })
  fs.writeFileSync(path.join(genuineStaleDir, 'pin-1'), 'stale-pin-1', { mode: 0o600 })
  fs.writeFileSync(path.join(genuineStaleDir, 'pin-2'), 'stale-pin-2', { mode: 0o600 })

  // Trigger #sweepStalePinDirs() via clean-epoch writable operation
  blobs.writeBytes('trigger.txt', Buffer.from('ok'))

  assert.equal(fs.readFileSync(path.join(notesDir, 'summary.txt'), 'utf8'), 'keep-me-notes')
  assert.equal(fs.readFileSync(path.join(fakeHexDir, 'pin-1'), 'utf8'), 'keep-me-non-uuid')
  assert.equal(fs.readFileSync(path.join(mixedUuidDir, 'pin-1'), 'utf8'), 'pin-alongside-user-file')
  assert.equal(fs.readFileSync(path.join(mixedUuidDir, 'summary.txt'), 'utf8'), 'keep-me-mixed')
  assert.equal(fs.existsSync(path.join(subDirUuid, 'pin-1')), true)
  assert.equal(fs.existsSync(genuineStaleDir), false, 'genuine stale RFC4122 UUID pin dir MUST be swept')
})

// =============================================================================
// 11. DSH R13 #7 & OC R10 #7 (P2) — Private pin rollback takes priority over
//     unrelated EACCES scan AND verifies exact pin byte equality (AAAA -> BBBB)
// =============================================================================

test('DSH R13 #7 & OC R10 #7: hard-link rollback checks private pin BEFORE scanning dirs (immune to unrelated EACCES) and fails closed on same-length in-place byte mutation (AAAA -> BBBB)', t => {
  // Part A (OC R10 #7): Valid private pin recovers hard-link inode without scanning unrelated EACCES subdir
  {
    const ws = createTempWorkspace('pi-r10-oc10-7-')
    t.after(ws.cleanup)

    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
    const fileA = path.join(ws.directory, 'a.txt')
    const outsideFile = path.join(ws.root, 'outside-link.txt')
    const lockedDir = path.join(ws.directory, 'unrelated-locked')
    fs.mkdirSync(lockedDir, { mode: 0o700 })
    fs.writeFileSync(fileA, 'AAAA', { mode: 0o600 })
    fs.linkSync(fileA, outsideFile)
    const beforeIno = fs.lstatSync(fileA, { bigint: true }).ino

    const origReaddir = fs.readdirSync
    let scanTouchedLockedDir = false
    t.mock.method(fs, 'readdirSync', (target, opts) => {
      if (path.resolve(String(target)) === path.resolve(lockedDir)) {
        scanTouchedLockedDir = true
        throw Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' })
      }
      return origReaddir(target, opts)
    })

    const ABORT = new Error('ABORT_WITH_PIN')
    assert.throws(() => {
      blobs.tx(tx => {
        tx.writeBytes('a.txt', Buffer.from('draft-replace'))
        throw ABORT
      })
    }, err => err === ABORT)
    t.mock.restoreAll()

    assert.equal(scanTouchedLockedDir, false, 'rollback MUST use verified private pin WITHOUT scanning unrelated dirs')
    const afterStat = fs.lstatSync(fileA, { bigint: true })
    assert.equal(afterStat.ino, beforeIno, 'a.txt MUST relink to original shared inode via private pin')
    assert.equal(afterStat.nlink, 2n)
    assert.equal(blobs.readText('a.txt'), 'AAAA')
    const ep = readBlobsTxEpoch(ws.directory)
    assert.ok(ep && ep.seq % 2 === 0 && !ep.state)
  }

  // Part B (DSH R13 #7): Outside writer mutates shared inode in-place preserving exact length (`AAAA` -> `BBBB`)
  {
    const ws = createTempWorkspace('pi-r10-dsh13-7-')
    t.after(ws.cleanup)

    const blobs = createPiBlobStore({ directory: ws.directory, storageRoot: ws.storageRoot })
    const fileA = path.join(ws.directory, 'a.txt')
    const outsideFile = path.join(ws.root, 'outside-link.txt')
    fs.writeFileSync(fileA, 'AAAA', { mode: 0o600 })
    fs.linkSync(fileA, outsideFile)

    assert.throws(
      () => blobs.tx(tx => {
        tx.writeBytes('a.txt', Buffer.from('draft-replace'))
        // Mutate the shared inode IN-PLACE (exact same length 4 bytes: AAAA -> BBBB)
        const fd = fs.openSync(outsideFile, 'r+')
        try {
          fs.writeSync(fd, Buffer.from('BBBB'), 0, 4, 0)
        } finally {
          fs.closeSync(fd)
        }
        throw new Error('ABORT_AFTER_INPLACE_TAMPER')
      }),
      err => err instanceof AggregateError
        && err.errors.some(e => e?.code === 'WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE'),
    )

    const ep = readBlobsTxEpoch(ws.directory)
    assert.ok(ep && ep.seq % 2 === 1 && ep.state === 'rollback_failed', 'same-length pin tamper MUST fail closed with odd rollback_failed epoch')
    assert.throws(() => blobs.readText('a.txt'), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })
  }
})

// =============================================================================
// 12. DSH R13 #9 (P2) — Call-level admitRelease(release, { readOnly: true })
//     on a WRITABLE files (and SQLite) adapter never creates lock/marker
// =============================================================================

test('DSH R13 #9: call-level admitRelease(installed, { readOnly: true }) on writable files and sqlite adapters rejects un-admitted release without mutating disk', async t => {
  const installed = installedGraphRelease()

  // Part A: Writable files-mode adapter
  {
    const ws = createTempWorkspace('pi-r10-dsh13-9-files-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const initLock = path.join(ws.directory, '.workflow-open.lock')
    if (fs.existsSync(initLock)) fs.unlinkSync(initLock)
    const beforeFiles = fs.readdirSync(ws.directory).sort()

    assert.throws(
      () => adapter.admitRelease(installed, { readOnly: true }),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    assert.deepEqual(
      fs.readdirSync(ws.directory).sort(),
      beforeFiles,
      'call-level readOnly: true admitRelease MUST NOT create .workflow-open.lock or .workflow-storage-v1',
    )

    // After normal writable admitRelease, call-level readOnly: true succeeds as a no-op
    adapter.admitRelease(installed)
    assert.doesNotThrow(() => adapter.admitRelease(installed, { readOnly: true }))
  }

  // Part B: Writable SQLite adapter
  {
    const ws = createTempWorkspace('pi-r10-dsh13-9-sqlite-')
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    assert.throws(
      () => adapter.admitRelease(installed, { readOnly: true }),
      { code: 'WORKFLOW_STORAGE_READ_ONLY' },
    )
    assert.equal(adapter.hasFrozenRelease(), false)

    adapter.admitRelease(installed)
    assert.equal(adapter.hasFrozenRelease(), true)
    assert.doesNotThrow(() => adapter.admitRelease(installed, { readOnly: true }))
  }
})

// =============================================================================
// 13. DSH R13 #10 / OC R10 #8 (P2) — SQLite workflowLocation() & platform/evidence.mjs
//     accept physically verified macOS Unicode NFD alias (Cafe\u0301)
// =============================================================================

test('DSH R13 #10 / OC R10 #8: SQLite workflowLocation() (explicit & registry) and platform/evidence.mjs resolve verified macOS Unicode NFD alias (Café vs Cafe\\u0301)', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r10-dsh13-10-'))
  const projectRoot = path.join(root, 'project')
  const storageRoot = path.join(root, 'storage')
  const nfcDir = path.join(storageRoot, 'Caf\u00e9')
  const nfdDir = path.join(storageRoot, 'Cafe\u0301')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(nfcDir, { recursive: true, mode: 0o700 })

  const adapter = createPiStorageAdapter({
    projectRoot,
    storageRoot,
    directory: nfcDir,
    storageFormat: 'sqlite',
    platform: 'darwin',
  })
  t.after(async () => {
    try { await adapter.close() } finally { fs.rmSync(root, { recursive: true, force: true }) }
  })

  const seeded = adapter.blobs.writeBytes('note.txt', Buffer.from('sqlite-cafe-nfd'))
  const physicalPath = path.join(nfcDir, 'phys.txt')
  fs.writeFileSync(physicalPath, 'physical-cafe-nfd', { mode: 0o600 })
  const nfdVirtual = path.join(nfdDir, 'note.txt')
  const nfdPhysical = path.join(nfdDir, 'phys.txt')

  // Part A: Same-device, same-inode macOS APFS/HFS+ model
  {
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const mapNfd = p => (
      String(p) === nfdDir
        ? nfcDir
        : (String(p).startsWith(nfdDir + '/') ? nfcDir + String(p).slice(nfdDir.length) : p)
    )
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapNfd(p), opts))
    t.mock.method(fs, 'statSync', (p, opts) => origStat(mapNfd(p), opts))

    // 1) workflowLocation explicit-db branch
    const locExplicit = workflowLocation(nfdVirtual, { platform: 'darwin', db: adapter._storage.db })
    assert.ok(locExplicit, 'workflowLocation explicit-db branch MUST resolve verified macOS NFD alias')
    assert.equal(locExplicit.name, 'note.txt')
    assert.equal(locExplicit.file, path.join(nfcDir, 'note.txt'))

    // 2) workflowLocation registry branch
    const locRegistry = workflowLocation(nfdVirtual, { platform: 'darwin' })
    assert.ok(locRegistry, 'workflowLocation registry branch MUST resolve verified macOS NFD alias')
    assert.equal(locRegistry.name, 'note.txt')
    assert.equal(locRegistry.file, path.join(nfcDir, 'note.txt'))

    // 3) SQLite adapter evidence.verify & evidence.readText via NFD path
    assert.equal(adapter.evidence.readText('ledger', nfdVirtual), 'sqlite-cafe-nfd')
    assert.equal(
      adapter.evidence.verify('ledger', { ref: nfdVirtual, sha256: seeded.sha256 }).sha256,
      seeded.sha256,
    )

    // 4) platform/evidence.mjs directly (realProjectPath, readArtifactIdentity, artifactProof)
    assert.equal(
      realProjectPath(nfcDir, nfdPhysical, { directory: false, platform: 'darwin' }),
      physicalPath,
    )
    const id = readArtifactIdentity(nfcDir, { ref: nfdPhysical }, undefined, { platform: 'darwin' })
    assert.equal(id.sha256, sha256Hex('physical-cafe-nfd'))
    assert.equal(
      artifactProof(nfcDir, { ref: nfdPhysical, sha256: sha256Hex('physical-cafe-nfd') }, undefined, { platform: 'darwin' }).sha256,
      sha256Hex('physical-cafe-nfd'),
    )
    t.mock.restoreAll()
  }

  // Part B: Distinct non-normalizing NFD sibling MUST be rejected in BOTH workflowLocation and platform/evidence.mjs
  {
    let apfsNormalized = false
    try {
      fs.mkdirSync(nfdDir, { mode: 0o700 })
      fs.writeFileSync(nfdPhysical, 'distinct-sibling', { mode: 0o600 })
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err
      apfsNormalized = true
    }
    if (apfsNormalized) {
      const nfdBacking = path.join(storageRoot, 'Cafe-nfd-backing')
      const nfdBackingPhysical = path.join(nfdBacking, 'physical.txt')
      fs.mkdirSync(nfdBacking, { mode: 0o700 })
      fs.writeFileSync(nfdBackingPhysical, 'distinct-sibling', { mode: 0o600 })
      const toBacking = p => (typeof p === 'string'
        ? (p === nfdDir ? nfdBacking : (p.startsWith(nfdDir + '/') ? nfdBacking + p.slice(nfdDir.length) : p))
        : p)
      const fromBacking = p => (typeof p === 'string'
        ? (p === nfdBacking ? nfdDir : (p.startsWith(nfdBacking + '/') ? nfdDir + p.slice(nfdBacking.length) : p))
        : p)
      const origLstat = fs.lstatSync
      const origStat = fs.statSync
      const origRealpath = fs.realpathSync
      const origRealpathNative = origRealpath.native
      t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(toBacking(p), opts))
      t.mock.method(fs, 'statSync', (p, opts) => origStat(toBacking(p), opts))
      t.mock.method(fs, 'realpathSync', (p, opts) => fromBacking(origRealpath(toBacking(p), opts)))
      t.mock.method(origRealpath, 'native', (p, opts) => fromBacking(origRealpathNative(toBacking(p), opts)))
    }
    try {
      assert.equal(workflowLocation(nfdVirtual, { platform: 'darwin', db: adapter._storage.db }), undefined)
      assert.equal(workflowLocation(nfdVirtual, { platform: 'darwin' }), undefined)
      assert.throws(
        () => realProjectPath(nfcDir, nfdPhysical, { directory: false, platform: 'darwin' }),
        { code: 'PATH_OUTSIDE_OWN_PROJECT' },
      )
    } finally {
      if (apfsNormalized) t.mock.restoreAll()
    }
  }
})

// =============================================================================
// 14. OC R10 #10, #11 & #18 (P2) — Read-only createPiHost absent storageRoot,
//     closed session/UI callbacks, and cleanly-closed workflow.sqlite zero sidecars
// =============================================================================

test('OC R10 #10, #11 & #18: readOnly createPiHost never creates absent storageRoot, closed session/UI callbacks all reject, and cleanly-closed workflow.sqlite creates ZERO -wal/-shm on readOnly read', async t => {
  // Part A (OC R10 #10): createPiHost({ readOnly: true }) with absent storageRoot MUST NOT mkdirSync
  {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r10-oc10-10-'))
    const projectRoot = path.join(root, 'project')
    const absentStorageRoot = path.join(root, 'never-created-storage-root')
    const absentDir = path.join(absentStorageRoot, 'wf')
    fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })

    const host = createPiHost({
      projectRoot,
      storageRoot: absentStorageRoot,
      directory: absentDir,
      storageFormat: 'auto',
      readOnly: true,
    })
    t.after(async () => {
      try { await host.storage.close() } finally { fs.rmSync(root, { recursive: true, force: true }) }
    })

    assert.equal(fs.existsSync(absentStorageRoot), false, 'readOnly createPiHost MUST NOT mkdirSync absent storageRoot')
    assert.equal(fs.existsSync(absentDir), false, 'readOnly createPiHost MUST NOT mkdirSync absent directory')
    assert.deepEqual(host.storage.blobs.list(), [])
    assert.deepEqual(host.session.listRecords('s1', 'event'), [])
    assert.throws(() => host.session.appendRecord('s1', 'event', {}), { code: 'WORKFLOW_STORAGE_READ_ONLY' })
    assert.equal(fs.existsSync(absentStorageRoot), false)
  }

  // Part B (OC R10 #11): ALL exported session & UI callbacks reject with WORKFLOW_STORAGE_CLOSED after close()
  {
    const ws = createTempWorkspace('pi-r10-oc10-11-')
    t.after(ws.cleanup)

    let askCalled = false
    let notifyCalled = false
    let cancelCalled = false
    const host = createPiHost(
      { ...ws, storageFormat: 'files' },
      {
        askUser: async () => { askCalled = true; return 'yes' },
        notify: () => { notifyCalled = true },
        cancelActive: () => { cancelCalled = true },
      },
    )
    await host.storage.close()

    assert.throws(() => host.session.listRecords('s1', 'event'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.appendRecord('s1', 'event', {}), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.recordGuidanceAlias('s1', {}), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.history('s1'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.userMessages('s1'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.commandArgs('s1', 'c1'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.authority('s1'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.authorityHash('s1'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.isController('s1'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.cancelActive(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.session.isPlanOnly('s1'), { code: 'WORKFLOW_STORAGE_CLOSED' })
    await assert.rejects(() => host.session.flush(), { code: 'WORKFLOW_STORAGE_CLOSED' })
    await assert.rejects(() => host.session.askUser('s1', { question: 'hi' }), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.throws(() => host.ui.notify({ type: 'info' }), { code: 'WORKFLOW_STORAGE_CLOSED' })
    await assert.rejects(() => host.ui.publishText('s1', 'txt', {}), { code: 'WORKFLOW_STORAGE_CLOSED' })
    assert.equal(askCalled, false)
    assert.equal(notifyCalled, false)
    assert.equal(cancelCalled, false)
  }

  // Part C (OC R10 #18): Reading a cleanly-closed workflow.sqlite via readOnly: true adapter in writable dir creates ZERO -wal/-shm
  {
    const ws = createTempWorkspace('pi-r10-oc10-18-')
    t.after(ws.cleanup)

    const writer = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
    writer.blobs.writeBytes('doc.txt', Buffer.from('wal-clean-value'))
    const j = writer.openJournal()
    j.setIndexVersion('s1', 'v9')
    j.close()
    await writer.close()

    const initLock = path.join(ws.directory, '.workflow-open.lock')
    if (fs.existsSync(initLock)) fs.unlinkSync(initLock)
    const before = fs.readdirSync(ws.directory).sort()
    assert.ok(before.includes('workflow.sqlite'))
    assert.equal(before.some(n => n.endsWith('-wal') || n.endsWith('-shm') || n.endsWith('-journal')), false)

    const reader = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true })
    assert.equal(reader.blobs.readText('doc.txt'), 'wal-clean-value')
    const rj = reader.openJournal()
    assert.equal(rj.getIndexVersion('s1'), 'v9')

    const duringRead = fs.readdirSync(ws.directory).sort()
    assert.deepEqual(
      duringRead,
      before,
      `readOnly SQLite read MUST NOT create -wal/-shm/lock sidecars, got: ${JSON.stringify(duringRead)}`,
    )
    rj.close()
    await reader.close()
  }
})
