// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 14 Storage, Evidence, SQLite,
 * Extension & Session Fixes (#2, #6, #7, #8, #9, #10), plus proactive
 * DSH Round 15 (#7, #8) and OpenCode Round 12 (#1, #2, #3, #5, #6, #7)
 * cross-pollinations.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'

import { digest } from 'unitflow-core/graph'
import { PLANNING_HISTORY_RECORD, preActivationHistory, preparePlanningHistory } from 'unitflow-core/engine/runtime/planning-history.mjs'
import { acquireFileLease } from '../platform/lease.mjs'
import { BLOBS_TX_EPOCH_FILE, FileGraphStore, readBlobsTxEpoch } from '../platform/store.mjs'
import { createPiBlobStore, exclusivePublishLockPath } from '../adapter/blob-store.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import { WorkflowDatabase } from '../adapter/workflow-database.mjs'
import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createSessionPorts, piSessionServices } from '../adapter/session-adapter.mjs'
import { install } from '../adapter/extension.mjs'
import { startMockSseServer } from './fixtures.mjs'

function createTempWorkspace(prefix = 'pi-r14-') {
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

function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex')
}

function makeGraphDoc(revision, tag = 'v' + revision) {
  const body = { revision, tag, graph: { state: { plan: { nodes: [] } } } }
  return { ...body, checksum: digest(body) }
}

const validateGraph = doc => {
  if (!doc || !Number.isSafeInteger(doc.revision) || doc.revision < 1) {
    throw new Error('INVALID_GRAPH_DOC')
  }
}

const validateGraphUpdate = (before, after) => {
  if (after.revision !== (before?.revision ?? 0) + 1) {
    throw new Error('INVALID_GRAPH_REVISION')
  }
}

// =============================================================================
// 1. Pi R14 #2 (P1) — Darwin ledger evidence MUST NEVER verify wrong bytes
//    (`SQL` vs physical `disk` shadow)
// =============================================================================

test('Pi R14 #2 (P1): Darwin SQLite ledger evidence checks exact SQLite key first and verifies physical disk shadow bytes for lowercase ref without realpath case hijack', async t => {
  if (process.platform === 'win32') return

  const ws = createTempWorkspace('pi-r14-2-')
  t.after(ws.cleanup)

  // Seed physical workspace file + SQLite ledger with 'Report.txt' -> 'SQL'
  // AND physical disk shadow 'Report.txt' -> 'disk'.
  fs.writeFileSync(path.join(ws.projectRoot, 'Report.txt'), 'workspace-bytes', { mode: 0o600 })

  const setupAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', platform: 'darwin' })
  setupAdapter.blobs.writeBytes('Report.txt', Buffer.from('SQL'))
  await setupAdapter.close()

  // Place surviving physical shadow file 'Report.txt' -> 'disk' in the SQLite ledger dir
  const physicalShadow = path.join(ws.directory, 'Report.txt')
  fs.writeFileSync(physicalShadow, 'disk', { mode: 0o600 })

  // Mock a case-insensitive Darwin APFS volume where realpathSync canonicalizes
  // 'report.txt' / 'REPORT.txt' -> 'Report.txt' and lstat/stat/open resolve CI.
  const mapDarwinCi = rawPath => {
    if (typeof rawPath !== 'string') return rawPath
    const mapUnder = (base, canonicalNames) => {
      if (!rawPath.startsWith(base + '/')) return null
      const rel = rawPath.slice(base.length + 1)
      const parts = rel.split('/')
      const mapped = parts.map(part => canonicalNames.get(part.normalize('NFC').toLowerCase()) ?? part)
      return base + '/' + mapped.join('/')
    }
    const table = new Map([['report.txt', 'Report.txt']])
    return mapUnder(ws.projectRoot, table) ?? mapUnder(ws.directory, table) ?? rawPath
  }

  const origLstat = fs.lstatSync
  const origStat = fs.statSync
  const origRealpath = fs.realpathSync
  const origOpen = fs.openSync
  const origReadFile = fs.readFileSync
  const origReaddir = fs.readdirSync

  const origRealpathNative = origRealpath.native
  t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapDarwinCi(p), opts))
  t.mock.method(fs, 'statSync', (p, opts) => origStat(mapDarwinCi(p), opts))
  t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapDarwinCi(p), flags, mode))
  t.mock.method(fs, 'readFileSync', (p, opts) => origReadFile(typeof p === 'string' ? mapDarwinCi(p) : p, opts))
  t.mock.method(fs, 'readdirSync', (p, opts) => origReaddir(mapDarwinCi(p), opts))
  t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(mapDarwinCi(p), opts))
  t.mock.method(origRealpath, 'native', (p, opts) => origRealpathNative(mapDarwinCi(p), opts))

  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', platform: 'darwin' })
  try {
    const shaSql = sha256Hex('SQL')
    const shaDisk = sha256Hex('disk')

    // Uppercase 'Report.txt' hits SQLite -> 'SQL'
    assert.equal(adapter.blobs.readText('Report.txt'), 'SQL')
    assert.equal(adapter.evidence.readText('ledger', 'Report.txt'), 'SQL')
    assert.equal(
      adapter.evidence.verify('ledger', { ref: 'Report.txt', sha256: shaSql }).sha256,
      shaSql,
    )
    assert.throws(
      () => adapter.evidence.verify('ledger', { ref: 'Report.txt', sha256: shaDisk }),
      { code: 'ARTIFACT_CHANGED_OR_HASH_MISMATCH' },
    )
    assert.equal(
      adapter.evidence.current('ledger', { ref: 'Report.txt', sha256: shaSql }).status,
      'UNCHANGED',
    )

    // Lowercase 'report.txt' misses SQLite exact key -> falls back to physical disk -> 'disk'!
    assert.equal(adapter.blobs.readText('report.txt'), 'disk')
    assert.equal(
      adapter.evidence.readText('ledger', 'report.txt'),
      'disk',
      'evidence.readText("ledger", "report.txt") MUST match blobs.readText("report.txt") === "disk"',
    )
    assert.equal(
      adapter.evidence.verify('ledger', { ref: 'report.txt', sha256: shaDisk }).sha256,
      shaDisk,
      'evidence.verify("ledger", "report.txt", sha256("disk")) MUST pass',
    )
    assert.throws(
      () => adapter.evidence.verify('ledger', { ref: 'report.txt', sha256: shaSql }),
      { code: 'ARTIFACT_CHANGED_OR_HASH_MISMATCH' },
      'evidence.verify("ledger", "report.txt", sha256("SQL")) MUST fail',
    )
    assert.equal(
      adapter.evidence.current('ledger', { ref: 'report.txt', sha256: shaDisk }).status,
      'UNCHANGED',
    )
    assert.equal(
      adapter.evidence.current('ledger', { ref: 'report.txt', sha256: shaSql }).status,
      'CHANGED',
    )

    // evidence.same('ledger', 'Report.txt', 'report.txt') MUST return false (SQLite vs disk!)
    assert.equal(adapter.evidence.same('ledger', 'Report.txt', 'report.txt'), false)
    assert.equal(adapter.evidence.same('ledger', 'report.txt', 'Report.txt'), false)
    assert.equal(adapter.evidence.same('ledger', 'Report.txt', 'Report.txt'), true)
    // Two non-SQLite physical spellings of the same disk shadow match on CI Darwin!
    assert.equal(adapter.evidence.same('ledger', 'report.txt', 'REPORT.txt'), true)

    // Tombstoned SQLite key MUST return MISSING/ENOENT while lowercase un-tombstoned ref stays distinct
    adapter._storage.db.remove('Report.txt', { publicOnly: true })
    adapter._storage.db.tombstone('Report.txt')
    assert.equal(
      adapter.evidence.current('ledger', { ref: 'Report.txt', sha256: shaSql }).status,
      'MISSING',
    )
    assert.throws(() => adapter.evidence.verify('ledger', { ref: 'Report.txt', sha256: shaSql }), { code: 'ENOENT' })
    assert.throws(() => adapter.evidence.readText('ledger', 'Report.txt'), { code: 'ENOENT' })
    assert.equal(adapter.evidence.same('ledger', 'Report.txt', 'report.txt'), false)

    // Positive control: workspace scope Darwin CI equivalence STILL returns true!
    assert.equal(adapter.evidence.same('workspace', 'Report.txt', 'report.txt'), true)
  } finally {
    await adapter.close()
    t.mock.restoreAll()
  }

  // Positive control: files-mode ledger Darwin CI equivalence STILL returns true!
  {
    const wsFiles = createTempWorkspace('pi-r14-2-files-')
    t.after(wsFiles.cleanup)
    fs.writeFileSync(path.join(wsFiles.directory, 'Report.txt'), 'files-ledger', { mode: 0o600 })
    const mapFiles = p => (typeof p === 'string' && p === path.join(wsFiles.directory, 'report.txt')
      ? path.join(wsFiles.directory, 'Report.txt')
      : p)
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapFiles(p), opts))
    t.mock.method(fs, 'statSync', (p, opts) => origStat(mapFiles(p), opts))
    t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapFiles(p), flags, mode))
    t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(mapFiles(p), opts))
    t.mock.method(origRealpath, 'native', (p, opts) => origRealpathNative(mapFiles(p), opts))
    const filesAdapter = createPiStorageAdapter({ ...wsFiles, storageFormat: 'files', platform: 'darwin' })
    try {
      assert.equal(filesAdapter.evidence.same('ledger', 'Report.txt', 'report.txt'), true)
    } finally {
      await filesAdapter.close()
      t.mock.restoreAll()
    }
  }
})

// =============================================================================
// 2. Pi R14 #6 (P2) — Retain & retry ALL files-mode leases on transient
//    release() EIO (per-key publish + ledger blob lease + ledger CAS lease)
// =============================================================================

test('Pi R14 #6 (P2): files-mode per-key publish lease, ledger blob lease, and ledger CAS lease retain & retry pending release across transient EIO on wx backend', async t => {
  // Part A: Per-key exclusive publish lease (.exclusive-publish-*.lock.owner)
  {
    const ws = createTempWorkspace('pi-r14-6a-')
    t.after(ws.cleanup)

    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const targetFull = path.join(ws.directory, 'doc.txt')
    const publishSentinel = exclusivePublishLockPath(targetFull, ws.directory) + '.owner'
    const origExistsSync = fs.existsSync
    const origUnlinkSync = fs.unlinkSync

    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    let failCount = 2
    t.mock.method(fs, 'unlinkSync', target => {
      if (target === publishSentinel && failCount > 0) {
        failCount--
        throw Object.assign(new Error('EIO: per-key publish sentinel unlink failed'), { code: 'EIO' })
      }
      return origUnlinkSync(target)
    })

    assert.throws(() => adapter.blobs.writeBytes('doc.txt', Buffer.from('v1')), { code: 'EIO' })
    assert.equal(fs.existsSync(publishSentinel), true)
    assert.equal(adapter.blobs.hasPendingLeaseRelease(), true)
    assert.equal(adapter._hasUnclosedResources(), true)

    // While EIO persists, next write fails fast with EIO (NOT 5s EBUSY) and retains lease!
    const tPersist = Date.now()
    assert.throws(() => adapter.blobs.writeBytes('doc.txt', Buffer.from('v2')), { code: 'EIO' })
    assert.ok(Date.now() - tPersist < 1500, 'persistent EIO must fail fast, not wait 5s for EBUSY')
    assert.equal(adapter.blobs.hasPendingLeaseRelease(), true)

    // Now EIO cleared: next write drains pending per-key publish lease and succeeds immediately!
    const tRecover = Date.now()
    adapter.blobs.writeBytes('doc.txt', Buffer.from('v2'))
    assert.ok(Date.now() - tRecover < 1500)
    assert.equal(adapter.blobs.hasPendingLeaseRelease(), false)
    assert.equal(adapter._hasUnclosedResources(), false)
    assert.equal(fs.existsSync(publishSentinel), false)
    assert.equal(adapter.blobs.readText('doc.txt'), 'v2')

    // Also verify close() retries pending per-key publish lease until cleared
    failCount = 2
    assert.throws(() => adapter.blobs.writeBytes('doc.txt', Buffer.from('v3')), { code: 'EIO' })
    assert.equal(adapter._hasUnclosedResources(), true)
    await assert.rejects(() => adapter.close(), { code: 'EIO' })
    assert.equal(adapter._hasUnclosedResources(), true)
    await adapter.close()
    assert.equal(adapter._hasUnclosedResources(), false)
    assert.equal(fs.existsSync(publishSentinel), false)

    t.mock.restoreAll()
  }

  // Part B: Ledger blob lease (.blobs-tx.lock.owner) in FileGraphStore.#commit()
  {
    const ws = createTempWorkspace('pi-r14-6b-')
    t.after(ws.cleanup)

    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const ledger = adapter.openLedger({ validate: validateGraph, validateUpdate: validateGraphUpdate, codec: null })
    const blobsSentinel = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExistsSync = fs.existsSync
    const origUnlinkSync = fs.unlinkSync

    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    let failCount = 2
    t.mock.method(fs, 'unlinkSync', target => {
      if (target === blobsSentinel && failCount > 0) {
        failCount--
        throw Object.assign(new Error('EIO: ledger blobs sentinel unlink failed'), { code: 'EIO' })
      }
      return origUnlinkSync(target)
    })

    assert.throws(() => ledger.compareAndSwap(0, () => makeGraphDoc(1)), { code: 'EIO' })
    assert.equal(fs.existsSync(blobsSentinel), true)
    assert.equal(adapter._hasUnclosedResources(), true)

    // Persistent EIO fails fast on next ledger CAS without 5s EBUSY
    const tPersist = Date.now()
    assert.throws(() => ledger.compareAndSwap(1, () => makeGraphDoc(2)), { code: 'EIO' })
    assert.ok(Date.now() - tPersist < 1500)
    assert.equal(adapter._hasUnclosedResources(), true)

    // Cleared EIO: same-adapter blobs.writeBytes() drains pending ledger blob lease cleanly!
    const tRecover = Date.now()
    adapter.blobs.writeBytes('after-ledger-eio.txt', Buffer.from('ok'))
    assert.ok(Date.now() - tRecover < 1500)
    assert.equal(adapter._hasUnclosedResources(), false)
    assert.equal(fs.existsSync(blobsSentinel), false)

    // Next ledger CAS also succeeds cleanly; then test close() draining ledger blob lease
    failCount = 2
    assert.throws(() => ledger.compareAndSwap(1, () => makeGraphDoc(2)), { code: 'EIO' })
    assert.equal(adapter._hasUnclosedResources(), true)
    await assert.rejects(() => adapter.close(), { code: 'EIO' })
    assert.equal(adapter._hasUnclosedResources(), true)
    await adapter.close()
    assert.equal(adapter._hasUnclosedResources(), false)
    assert.equal(fs.existsSync(blobsSentinel), false)

    t.mock.restoreAll()
  }

  // Part C: Ledger CAS lease (.transaction-graph.lock.owner) — BOTH standalone FileGraphStore AND adapter
  {
    const ws = createTempWorkspace('pi-r14-6c-')
    t.after(ws.cleanup)

    const casSentinel = path.join(ws.directory, '.transaction-graph.lock.owner')
    const origExistsSync = fs.existsSync
    const origUnlinkSync = fs.unlinkSync

    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    let failCount = 2
    t.mock.method(fs, 'unlinkSync', target => {
      if (target === casSentinel && failCount > 0) {
        failCount--
        throw Object.assign(new Error('EIO: CAS lock sentinel unlink failed'), { code: 'EIO' })
      }
      return origUnlinkSync(target)
    })

    // Standalone FileGraphStore
    const rawStore = new FileGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      fileName: 'dynamic-context.json',
      validator: validateGraph,
      updateValidator: validateGraphUpdate,
    })
    assert.throws(() => rawStore.compareAndSwap(0, () => makeGraphDoc(1)), { code: 'EIO' })
    assert.equal(rawStore.hasPendingLeaseRelease(), true)
    assert.equal(fs.existsSync(casSentinel), true)

    // Second attempt while EIO persists fails fast with EIO (NOT CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL!)
    assert.throws(() => rawStore.compareAndSwap(1, () => makeGraphDoc(2)), { code: 'EIO' })
    assert.equal(rawStore.hasPendingLeaseRelease(), true)

    // Cleared EIO: next CAS drains pending CAS lease and commits rev 2 cleanly!
    const committed = rawStore.compareAndSwap(1, () => makeGraphDoc(2))
    assert.equal(committed.revision, 2)
    assert.equal(rawStore.hasPendingLeaseRelease(), false)
    assert.equal(fs.existsSync(casSentinel), false)

    // Adapter-owned ledger CAS lease retry via adapter.close()
    const wsAdapter = createTempWorkspace('pi-r14-6c-adapter-')
    t.after(wsAdapter.cleanup)
    const adapterCasSentinel = path.join(wsAdapter.directory, '.transaction-graph.lock.owner')
    t.mock.restoreAll()
    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })
    failCount = 2
    t.mock.method(fs, 'unlinkSync', target => {
      if (target === adapterCasSentinel && failCount > 0) {
        failCount--
        throw Object.assign(new Error('EIO: adapter CAS lock sentinel unlink failed'), { code: 'EIO' })
      }
      return origUnlinkSync(target)
    })
    const adapter = createPiStorageAdapter({ ...wsAdapter, storageFormat: 'files' })
    const ledger = adapter.openLedger({ validate: validateGraph, validateUpdate: validateGraphUpdate, codec: null })
    assert.throws(() => ledger.compareAndSwap(0, () => makeGraphDoc(1)), { code: 'EIO' })
    assert.equal(adapter._hasUnclosedResources(), true)
    assert.equal(fs.existsSync(adapterCasSentinel), true)

    await assert.rejects(() => adapter.close(), { code: 'EIO' })
    assert.equal(adapter._hasUnclosedResources(), true)
    await adapter.close()
    assert.equal(adapter._hasUnclosedResources(), false)
    assert.equal(fs.existsSync(adapterCasSentinel), false)

    t.mock.restoreAll()
  }
})

// =============================================================================
// 3. Pi R14 #7 (P2) — Dead writer's surviving `.blobs-tx.lock.owner` sentinel
//    must NOT block read-only access to an already-committed EVEN epoch
// =============================================================================

test('Pi R14 #7 (P2): dead writer surviving .blobs-tx.lock.owner sentinel on committed EVEN epoch 2 allows immediate read-only access while live writer still throws EBUSY', async t => {
  const ws = createTempWorkspace('pi-r14-7-')
  t.after(ws.cleanup)

  const rw = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  rw.blobs.writeBytes('committed.txt', Buffer.from('committed-payload'))
  await rw.close()

  const lockPath = path.join(ws.directory, '.blobs-tx.lock')
  const sentinelPath = lockPath + '.owner'
  const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)

  // Confirm committed EVEN epoch 2 on disk
  const epoch = readBlobsTxEpoch(ws.directory)
  assert.equal(epoch.seq, 2)

  // Craft a valid DEAD-PID .blobs-tx.lock.owner sentinel (simulating writer death
  // right after publishing even epoch 2 before unlinking its owner sentinel)
  const tempLease = acquireFileLease(lockPath, { nativeLock: false })
  const payload = JSON.parse(fs.readFileSync(sentinelPath, 'utf8'))
  tempLease.release()
  if (fs.existsSync(lockPath)) fs.unlinkSync(lockPath)

  fs.writeFileSync(
    sentinelPath,
    JSON.stringify({ ...payload, pid: 2147483647, token: '11111111-2222-4333-8444-555555555555' }),
    { mode: 0o600 },
  )

  const ro = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
  t.after(() => ro.close())

  // Read-only access MUST succeed immediately without creating .blobs-tx.lock!
  const tStart = Date.now()
  assert.equal(ro.blobs.readText('committed.txt'), 'committed-payload')
  assert.equal(ro.blobs.exists('committed.txt'), true)
  assert.deepEqual(ro.blobs.list(''), ['committed.txt'])
  assert.equal(ro.evidence.readText('ledger', 'committed.txt'), 'committed-payload')
  assert.ok(Date.now() - tStart < 150, 'read-only read on committed even epoch + dead sentinel must return immediately')
  assert.equal(fs.existsSync(lockPath), false, 'read-only read must NEVER create .blobs-tx.lock')
  assert.equal(fs.existsSync(epochPath), true)

  fs.unlinkSync(sentinelPath)

  // Positive control: LIVE writer holding .blobs-tx.lock on even epoch 2 MUST still throw EBUSY!
  const liveLease = acquireFileLease(lockPath, { nativeLock: false })
  try {
    assert.throws(() => ro.blobs.readText('committed.txt'), { code: 'EBUSY' })
  } finally {
    liveLease.release()
  }
})

// =============================================================================
// 4. Pi R14 #8 (P2) — Pre-R13 POSIX stream-only DBs lacking meta('posix_literal_keys')
//    must NOT rename `finance\weekly` to `finance/weekly` on reopen
// =============================================================================

test('Pi R14 #8 (P2): pre-R13 POSIX stream-only and state_history-only DBs lacking meta(posix_literal_keys) preserve finance\\weekly verbatim across read-only and writable reopens', t => {
  if (process.platform === 'win32') return

  // Part A: Markerless pre-R13 POSIX stream-only DB with ONLY 'finance\weekly'
  {
    const ws = createTempWorkspace('pi-r14-8a-')
    t.after(ws.cleanup)

    const db = new WorkflowDatabase(ws.directory, 'fixture-r14-8a', { create: true, platform: 'linux' })
    db.appendStream('finance\\weekly', 0, Buffer.from('pre-r13-bs-stream'))
    db.close()

    // Simulate pre-R13 DB: drop `meta` table entirely!
    const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    raw.exec('DROP TABLE meta')
    raw.close()

    for (const readOnly of [true, false]) {
      const reopened = new WorkflowDatabase(ws.directory, 'fixture-r14-8a', { readOnly, platform: 'linux' })
      try {
        assert.equal(reopened.readStream('finance\\weekly').toString(), 'pre-r13-bs-stream')
        assert.equal(reopened.readStream('finance/weekly').toString(), '')
      } finally {
        reopened.close()
      }
    }
  }

  // Part B: Markerless pre-R13 POSIX stream-only DB with BOTH 'finance\weekly' AND 'finance/weekly'
  {
    const ws = createTempWorkspace('pi-r14-8b-')
    t.after(ws.cleanup)

    const db = new WorkflowDatabase(ws.directory, 'fixture-r14-8b', { create: true, platform: 'darwin' })
    db.appendStream('finance\\weekly', 0, Buffer.from('bs-stream-data'))
    db.appendStream('finance/weekly', 0, Buffer.from('slash-stream-data'))
    db.close()

    const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    raw.exec('DELETE FROM meta')
    raw.close()

    for (const readOnly of [true, false]) {
      const reopened = new WorkflowDatabase(ws.directory, 'fixture-r14-8b', { readOnly, platform: 'darwin' })
      try {
        assert.equal(reopened.readStream('finance\\weekly').toString(), 'bs-stream-data')
        assert.equal(reopened.readStream('finance/weekly').toString(), 'slash-stream-data')
      } finally {
        reopened.close()
      }
    }
  }

  // Part C: Markerless pre-R13 POSIX state_history-only DB (deleted files row) with BOTH spellings
  {
    const ws = createTempWorkspace('pi-r14-8c-')
    t.after(ws.cleanup)

    const db = new WorkflowDatabase(ws.directory, 'fixture-r14-8c', { create: true, platform: 'linux' })
    db.put('finance\\weekly', 'hist-bs', { revision: 1 })
    db.remove('finance\\weekly')
    db.put('finance/weekly', 'hist-slash', { revision: 1 })
    db.close()

    const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    raw.exec('DROP TABLE meta')
    raw.close()

    for (const readOnly of [true, false]) {
      const reopened = new WorkflowDatabase(ws.directory, 'fixture-r14-8c', { readOnly, platform: 'linux' })
      try {
        assert.equal(reopened.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('finance\\weekly').n, 1)
        assert.equal(reopened.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('finance/weekly').n, 1)
      } finally {
        reopened.close()
      }
    }
  }
})

// =============================================================================
// 5. Pi R14 #9 (P2) — Pi's normal engine/orchestrator wiring supplies
//    activation commandId to Core's preparePlanningHistory()
// =============================================================================

test('Pi R14 #9 (P2): Pi normal extension wiring supplies activation commandId to Core preparePlanningHistory() so only pre-activation messages are archived', async t => {
  const ws = createTempWorkspace('pi-r14-9-')
  const server = await startMockSseServer(() => ({ text: 'Waiting for plan.' }))
  t.after(async () => { await server.close(); ws.cleanup() })

  const sid = 'sess-r14-9'
  const hooks = new Map()
  const controls = new Map()
  const commands = new Map()
  const entries = []
  let leaf = null
  const append = entry => {
    const row = { id: String(entries.length + 1), parentId: leaf, ...entry }
    entries.push(row)
    leaf = row.id
    return leaf
  }
  const manager = {
    getSessionId: () => sid,
    getEntries: () => entries,
    getBranch() {
      const branch = []
      let id = leaf
      while (id) {
        const row = entries.find(e => e.id === id)
        branch.unshift(row)
        id = row.parentId
      }
      return branch
    },
  }
  let appendedAfter = false
  const ctx = {
    cwd: ws.projectRoot,
    sessionManager: manager,
    hasUI: true,
    ui: {
      select(_question, labels) {
        return labels[0]
      },
    },
    model: {
      provider: 'local',
      id: 'model',
      api: 'openai-completions',
      baseUrl: server.endpoint.replace('/chat/completions', ''),
    },
    modelRegistry: { getApiKeyAndHeaders: () => ({ ok: true }) },
  }
  const pi = {
    on: (name, fn) => hooks.set(name, fn),
    registerTool: def => controls.set(def.name, def),
    registerCommand: (name, def) => commands.set(name, def),
    getActiveTools: () => ['read', 'write', 'edit', 'bash'],
    appendEntry(customType, data) {
      const id = append({ type: 'custom', customType, data })
      // Immediately after the activation command C is appended to Pi's transcript,
      // simulate a post-activation message 'after' arriving before planning archives history!
      if (customType === 'pi-unitflow:task' && !appendedAfter) {
        appendedAfter = true
        append({
          type: 'message',
          timestamp: '2026-01-01T00:00:03.000Z',
          message: { role: 'assistant', content: [{ type: 'text', text: 'after-activation-message' }] },
        })
      }
      return id
    },
    sendMessage() {},
  }

  await install(
    pi,
    { VERSION: '1.10.0', getAgentDir: () => ws.storageRoot },
    { config: { storageRoot: ws.storageRoot, storageFormat: 'files' } },
  )
  t.after(() => hooks.get('session_shutdown')?.({}, ctx))

  // Pre-activation transcript entry: 'before'
  append({
    type: 'message',
    timestamp: '2026-01-01T00:00:01.000Z',
    message: { role: 'user', content: 'before-activation-requirement' },
  })

  // Run normal Pi `/task-graph Activate C` command end-to-end!
  await commands.get('task-graph').handler('Activate C task', ctx)

  const workflowDir = path.join(ws.storageRoot, digest(ws.projectRoot), digest(sid))
  const sessionDb = new DatabaseSync(path.join(workflowDir, 'pi-session.sqlite'), { readOnly: true })
  try {
    const historyRecords = sessionDb
      .prepare('SELECT data FROM records WHERE sid=? AND kind=? ORDER BY seq')
      .all(sid, PLANNING_HISTORY_RECORD)
      .map(r => JSON.parse(r.data))
    assert.ok(historyRecords.length >= 1, 'Core preparePlanningHistory() must archive a planning history snapshot')
    const descriptor = historyRecords.at(-1)
    const snapshotFile = path.join(workflowDir, 'planning-history', `${descriptor.sha256}.json`)
    const snapshot = JSON.parse(fs.readFileSync(snapshotFile, 'utf8'))

    // ONLY 'before' is archived; activation command C AND 'after' MUST be excluded!
    assert.deepEqual(
      snapshot.records.map(r => ({ kind: r.kind, text: r.text })),
      [{ kind: 'user', text: 'before-activation-requirement' }],
      'preparePlanningHistory() via normal Pi wiring MUST archive ONLY pre-activation messages strictly before command C',
    )
  } finally {
    sessionDb.close()
  }
})

// =============================================================================
// 6. Pi R14 #10 (P2) — SQLite command recovery merges chronologically by
//    timestamp instead of prepending every recovered command before every message
// =============================================================================

test('Pi R14 #10 (P2): SQLite command recovery merges chronologically by timestamp so history(sid, C) slices strictly before C returning ["before"]', t => {
  const ws = createTempWorkspace('pi-r14-10-')
  t.after(ws.cleanup)

  const sid = 'sess-r14-10'
  // Live transcript lost command C while surviving entries ['before', 'after'] carry timestamps
  const entries = [
    {
      id: 'u-before-1',
      timestamp: '2026-06-01T10:00:01.000Z',
      type: 'message',
      message: { role: 'user', content: 'before-one' },
    },
    {
      id: 'u-before-2',
      timestamp: '2026-06-01T10:00:01.000Z',
      type: 'message',
      message: { role: 'user', content: 'before-two-tied' },
    },
    {
      id: 'a-after',
      timestamp: '2026-06-01T10:00:03.000Z',
      type: 'message',
      message: { role: 'assistant', content: [{ type: 'text', text: 'after-reply' }] },
    },
  ]
  const manager = {
    getSessionId: () => sid,
    getEntries: () => entries,
    getBranch: () => entries,
  }
  const ctx = { cwd: ws.projectRoot, sessionManager: manager, abort() {} }
  const ports = createSessionPorts(
    { directory: ws.directory },
    piSessionServices({ getActiveTools: () => ['read'] }, {}, () => ctx),
  )
  t.after(() => ports.close())

  // Record command C in SQLite at t=2 (strictly between 'before' at t=1 and 'after' at t=3)
  ports.session.appendRecord(sid, 'command', {
    id: 'cmd-C',
    args: 'activate-command-C',
    timestamp: '2026-06-01T10:00:02.000Z',
  })

  // Full merged history places C strictly between ['before-one', 'before-two-tied'] and ['after-reply']
  const full = ports.session.history(sid)
  assert.deepEqual(
    full.map(r => ({ text: r.text, seq: r.seq, commandId: r.commandId ?? null })),
    [
      { text: 'before-one', seq: 1, commandId: null },
      { text: 'before-two-tied', seq: 2, commandId: null },
      { text: 'activate-command-C', seq: 3, commandId: 'cmd-C' },
      { text: 'after-reply', seq: 4, commandId: null },
    ],
  )

  // history(sid, 'cmd-C') slices strictly before C -> ['before-one', 'before-two-tied']!
  const pre = ports.session.history(sid, 'cmd-C')
  assert.deepEqual(pre.map(r => r.text), ['before-one', 'before-two-tied'])

  // Core's preActivationHistory(full, 'cmd-C') also slices strictly before C!
  const corePre = preActivationHistory(full, 'cmd-C')
  assert.deepEqual(corePre.records.map(r => r.text), ['before-one', 'before-two-tied'])

  // Untimestamped fallback still works cleanly (prepends recovered command when timestamps are absent)
  const wsNoTs = createTempWorkspace('pi-r14-10-nots-')
  t.after(wsNoTs.cleanup)
  const noTsEntries = [
    { id: 'u1', type: 'message', message: { role: 'user', content: 'plain-msg' } },
  ]
  const noTsMgr = { getSessionId: () => 'sid-nots', getEntries: () => noTsEntries, getBranch: () => noTsEntries }
  const portsNoTs = createSessionPorts(
    { directory: wsNoTs.directory },
    piSessionServices({ getActiveTools: () => ['read'] }, {}, () => ({ cwd: wsNoTs.projectRoot, sessionManager: noTsMgr, abort() {} })),
  )
  t.after(() => portsNoTs.close())
  portsNoTs.session.appendRecord('sid-nots', 'command', { id: 'cmd-nots', args: 'recover-fallback' })
  assert.deepEqual(portsNoTs.session.history('sid-nots').map(r => r.text), ['recover-fallback', 'plain-msg'])
})

// =============================================================================
// 7. DSH R15 #7 (P2) — SQLite legacy migration keeps display_index FKs intact
//    (ZERO SQLite error 787 FOREIGN KEY constraint failed)
// =============================================================================

test('DSH R15 #7 (P2): SQLite legacy migration migrates files.name and referencing display_index.name together without FK error 787 on both win32 and POSIX', t => {
  const id = '11111111-2222-4333-8444-555555555555'
  const canonicalName = `execution-view-v1/${id}.json`
  const legacyName = `execution-view-v1\\${id}.json`

  for (const [platform, parentVal] of [
    ['win32', '.'],
    ['win32', 'execution-view-v1'],
    ['linux', 'execution-view-v1'],
    ['linux', '.'],
  ]) {
    if (process.platform === 'win32' && platform === 'linux') continue
    const ws = createTempWorkspace(`pi-r14-dsh15-7-${platform}-`)
    t.after(ws.cleanup)

    const db = new WorkflowDatabase(ws.directory, 'fixture-fk', { create: true, platform })
    db.put(canonicalName, JSON.stringify({ id, sequence: 1, revision: 1, key: 'k1', state: 'ok' }))
    db.close()

    const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    raw.exec('PRAGMA foreign_keys=OFF')
    raw.prepare('UPDATE files SET name=?, parent=? WHERE name=?').run(legacyName, parentVal, canonicalName)
    raw.prepare('UPDATE display_index SET name=? WHERE name=?').run(legacyName, canonicalName)
    raw.close()

    for (const readOnly of [true, false]) {
      const reopened = new WorkflowDatabase(ws.directory, 'fixture-fk', { readOnly, platform })
      try {
        const fileRows = reopened.q('SELECT name, parent FROM files').all()
        const displayRows = reopened.q('SELECT name, id FROM display_index').all()
        assert.deepEqual(fileRows.map(r => ({ name: r.name, parent: r.parent })), [{ name: canonicalName, parent: 'execution-view-v1' }])
        assert.deepEqual(displayRows.map(r => ({ name: r.name, id: r.id })), [{ name: canonicalName, id }])
        if (!readOnly) {
          assert.deepEqual(reopened.q('PRAGMA foreign_key_check').all(), [])
        }
      } finally {
        reopened.close()
      }
    }
  }
})

// =============================================================================
// 8. DSH R15 #8 (P2) — evidence.same() on win32 must NOT climb out of an
//    existing empty case-sensitive directory Box to its case-insensitive parent
// =============================================================================

test('DSH R15 #8 (P2): evidence.same() on win32 does not climb out of existing empty case-sensitive Box to its CI parent while still matching existing files via (dev, ino)', async t => {
  if (process.platform === 'win32') return

  const ws = createTempWorkspace('pi-r14-dsh15-8-')
  t.after(ws.cleanup)

  // Parent projectRoot is case-insensitive (Parent.txt <-> parent.txt),
  // while Box is an existing EMPTY case-sensitive directory inside projectRoot!
  const parentFile = path.join(ws.projectRoot, 'Parent.txt')
  const boxDir = path.join(ws.projectRoot, 'Box')
  fs.writeFileSync(parentFile, 'parent-ci', { mode: 0o600 })
  fs.mkdirSync(boxDir, { mode: 0o700 })

  const origLstat = fs.lstatSync
  const origStat = fs.statSync
  const origRealpath = fs.realpathSync
  const origReaddir = fs.readdirSync

  // Simulate: projectRoot is CI (Parent.txt <-> parent.txt, Box <-> box),
  // Box is CS (NO case folding inside Box!).
  const mapMixedWin = p => {
    if (typeof p !== 'string') return p
    if (p === path.join(ws.projectRoot, 'parent.txt')) return parentFile
    if (p === path.join(ws.projectRoot, 'box')) return boxDir
    if (p.startsWith(path.join(ws.projectRoot, 'box') + '/')) {
      return boxDir + p.slice(path.join(ws.projectRoot, 'box').length)
    }
    return p
  }

  t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapMixedWin(p), opts))
  t.mock.method(fs, 'statSync', (p, opts) => origStat(mapMixedWin(p), opts))
  t.mock.method(fs, 'realpathSync', (p, opts) => {
    const mapped = mapMixedWin(p)
    const resolved = origRealpath(mapped, opts)
    return mapped !== p && typeof p === 'string' ? path.posix.resolve(p) : resolved
  })
  t.mock.method(fs, 'readdirSync', (p, opts) => origReaddir(mapMixedWin(p), opts))

  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files', platform: 'win32' })
  try {
    // Empty CS Box inside CI parent: missing Box/Report.txt vs Box/report.txt MUST return false!
    assert.equal(
      adapter.evidence.same('workspace', 'Box/Report.txt', 'Box/report.txt'),
      false,
      'must NOT climb out of empty Box to borrow parent CI flag',
    )
    // Exact identical name inside Box still returns true (including Box vs box parent CI match!)
    assert.equal(adapter.evidence.same('workspace', 'Box/Report.txt', 'Box/Report.txt'), true)
    assert.equal(adapter.evidence.same('workspace', 'Box/Report.txt', 'box/Report.txt'), true)
    assert.equal(adapter.evidence.same('workspace', 'Box/Report.txt', 'box/report.txt'), false)
    // Parent directory itself IS proven CI via Parent.txt <-> parent.txt
    assert.equal(adapter.evidence.same('workspace', 'Parent.txt', 'parent.txt'), true)
  } finally {
    await adapter.close()
    t.mock.restoreAll()
  }

  // Positive control: existing single-link file inside a CI Box matches via (dev, ino)!
  {
    const ciBoxReport = path.join(boxDir, 'Report.txt')
    fs.writeFileSync(ciBoxReport, 'ci-box-file', { mode: 0o600 })
    const mapCiBox = p => (typeof p === 'string' && p === path.join(boxDir, 'report.txt') ? ciBoxReport : mapMixedWin(p))
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapCiBox(p), opts))
    t.mock.method(fs, 'statSync', (p, opts) => origStat(mapCiBox(p), opts))
    t.mock.method(fs, 'realpathSync', (p, opts) => {
      const mapped = mapCiBox(p)
      const resolved = origRealpath(mapped, opts)
      return mapped !== p && typeof p === 'string' ? path.posix.resolve(p) : resolved
    })
    t.mock.method(fs, 'readdirSync', (p, opts) => origReaddir(mapCiBox(p), opts))

    const adapterCi = createPiStorageAdapter({ ...ws, storageFormat: 'files', platform: 'win32' })
    try {
      assert.equal(adapterCi.evidence.same('workspace', 'Box/Report.txt', 'Box/report.txt'), true)
    } finally {
      await adapterCi.close()
      t.mock.restoreAll()
    }
  }
})

// =============================================================================
// 9. OC R12 #1, #2, #3, #5, #6, #7 — Proactive Cross-Pollinations
// =============================================================================

test('OC R12 #2 (P1): transient EIO on even-epoch endBlobsTxEpoch keeps .blobs-tx.lock held and retries publishing even epoch before releasing lease on close() / next tx()', async t => {
  const ws = createTempWorkspace('pi-r14-oc12-2-')
  t.after(ws.cleanup)

  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  const ro = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
  t.after(() => ro.close())

  const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
  const sentinelPath = path.join(ws.directory, '.blobs-tx.lock.owner')
  const origExistsSync = fs.existsSync
  const origRenameSync = fs.renameSync

  t.mock.method(fs, 'existsSync', target => {
    if (typeof target === 'string' && target.endsWith('/flock')) return false
    return origExistsSync(target)
  })

  // Fail ONLY the EVEN-epoch rename (the 2nd rename to .blobs-tx.epoch: 1st is odd=1, 2nd is even=2!)
  let epochRenames = 0
  let failEvenCount = 2
  t.mock.method(fs, 'renameSync', (from, to) => {
    if (to === epochPath) {
      epochRenames++
      if (epochRenames >= 2 && failEvenCount > 0) {
        failEvenCount--
        throw Object.assign(new Error('EIO: simulated even-epoch rename failure'), { code: 'EIO' })
      }
    }
    return origRenameSync(from, to)
  })

  // Write commits blob on disk, hits EIO publishing even epoch 2 -> MUST NOT release .blobs-tx.lock!
  assert.throws(() => adapter.blobs.writeBytes('safe.txt', Buffer.from('v1')), { code: 'EIO' })
  assert.equal(fs.existsSync(sentinelPath), true, '.blobs-tx.lock MUST stay held while epoch is still odd!')
  assert.equal(readBlobsTxEpoch(ws.directory).seq, 1, 'epoch is still odd until retry succeeds')
  assert.equal(adapter.blobs.hasPendingLeaseRelease(), true)
  assert.equal(adapter._hasUnclosedResources(), true)

  // Read-only observer sees EBUSY (live writer holds lock), NEVER stranded WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
  assert.throws(() => ro.blobs.readText('safe.txt'), { code: 'EBUSY' })

  // First close() hits the 2nd simulated EIO -> keeps lock held AND stays retryable
  await assert.rejects(() => adapter.close(), { code: 'EIO' })
  assert.equal(fs.existsSync(sentinelPath), true)
  assert.equal(readBlobsTxEpoch(ws.directory).seq, 1)
  assert.equal(adapter._hasUnclosedResources(), true)

  // Second close() after EIO clears -> publishes even epoch 2 FIRST, then releases .blobs-tx.lock!
  await adapter.close()
  assert.equal(adapter._hasUnclosedResources(), false)
  assert.equal(fs.existsSync(sentinelPath), false)
  assert.equal(readBlobsTxEpoch(ws.directory).seq, 2)
  assert.equal(ro.blobs.readText('safe.txt'), 'v1')

  t.mock.restoreAll()
})

test('OC R12 #3 (P2): Writer A -> Writer B odd-epoch handoff (seq 1 -> seq 3) in TrackedGraphStore.inspect() reports WORKFLOW_STORAGE_BUSY, never WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', t => {
  const ws = createTempWorkspace('pi-r14-oc12-3-')
  t.after(ws.cleanup)

  const store = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    fileName: 'dynamic-context.json',
    codec: null,
    validator: validateGraph,
    updateValidator: validateGraphUpdate,
  })
  store.compareAndSwap(0, () => makeGraphDoc(1))

  const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
  const writeEpoch = (seq, txId) => {
    fs.writeFileSync(epochPath, JSON.stringify({ seq, txId }) + '\n', { mode: 0o600 })
  }

  // Simulate Writer A -> Writer B handoff: every time inspect() reads .blobs-tx.epoch,
  // a different writer advances the odd epoch (1 -> 3 -> 5 -> ...) during the tiny gap
  // between Writer A releasing the lock and Writer B acquiring it.
  let seqCounter = 1
  writeEpoch(seqCounter, 'writer-1')
  const origOpenSync = fs.openSync
  const writeEpochRaw = (seq, txId) => {
    const fd = origOpenSync(epochPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC, 0o600)
    try {
      fs.writeFileSync(fd, JSON.stringify({ seq, txId }) + '\n')
    } finally {
      fs.closeSync(fd)
    }
  }
  t.mock.method(fs, 'openSync', (target, flags, mode) => {
    const isRead = typeof flags === 'number'
      && !(flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT))
    if (target === epochPath && isRead) {
      const fd = origOpenSync(target, flags, mode)
      seqCounter += 2
      writeEpochRaw(seqCounter, `writer-${seqCounter}`)
      return fd
    }
    return origOpenSync(target, flags, mode)
  })

  assert.throws(
    () => store.inspect(),
    { code: 'WORKFLOW_STORAGE_BUSY' },
    'advancing odd epochs across Writer A -> Writer B handoff MUST report WORKFLOW_STORAGE_BUSY, not WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
  )
  t.mock.restoreAll()

  // Positive control: genuinely stranded odd epoch (same seq & txId, no live writer) STILL throws WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
  writeEpoch(99, 'crashed-writer')
  assert.throws(
    () => store.inspect(),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
  )
})

test('OC R12 #5 (P2): writable blob reader (readText / withReadIsolation) retains pending .blobs-tx.lock lease on transient release() EIO so close() recovers cleanly', async t => {
  const ws = createTempWorkspace('pi-r14-oc12-5-')
  t.after(ws.cleanup)

  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  adapter.blobs.writeBytes('item.txt', Buffer.from('hello'))

  const sentinelFile = path.join(ws.directory, '.blobs-tx.lock.owner')
  const origExistsSync = fs.existsSync
  const origUnlinkSync = fs.unlinkSync

  t.mock.method(fs, 'existsSync', target => {
    if (typeof target === 'string' && target.endsWith('/flock')) return false
    return origExistsSync(target)
  })

  let failOnce = 1
  t.mock.method(fs, 'unlinkSync', target => {
    if (target === sentinelFile && failOnce > 0) {
      failOnce--
      throw Object.assign(new Error('EIO: writable read fence release failed'), { code: 'EIO' })
    }
    return origUnlinkSync(target)
  })

  assert.throws(() => adapter.blobs.withReadIsolation(() => adapter.blobs.readText('item.txt')), { code: 'EIO' })
  assert.equal(adapter.blobs.hasPendingLeaseRelease(), true)
  assert.equal(adapter._hasUnclosedResources(), true)
  assert.equal(fs.existsSync(sentinelFile), true)

  // close() retries releasing the retained read-fence lease and succeeds cleanly!
  await adapter.close()
  assert.equal(adapter.blobs.hasPendingLeaseRelease(), false)
  assert.equal(adapter._hasUnclosedResources(), false)
  assert.equal(fs.existsSync(sentinelFile), false)

  t.mock.restoreAll()
})

test('OC R12 #6 (P2): legacy Windows SQLite migration on POSIX (proven via files.parent) also migrates blob_tombstones in both read-only and writable modes', t => {
  if (process.platform === 'win32') return

  const ws = createTempWorkspace('pi-r14-oc12-6-')
  t.after(ws.cleanup)

  const db = new WorkflowDatabase(ws.directory, 'fixture-tombstone-mig', { create: true, platform: 'win32' })
  db.put('docs/active.txt', 'hello')
  db.tombstone('docs/draft.txt')
  db.close()

  // Simulate legacy Windows DB with backslash keys in files (parent='docs') AND blob_tombstones
  const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
  raw.prepare("UPDATE files SET name='docs\\active.txt', parent='docs' WHERE name='docs/active.txt'").run()
  raw.prepare("UPDATE blob_tombstones SET name='docs\\draft.txt' WHERE name='docs/draft.txt'").run()
  raw.close()

  // Read-only open on POSIX migrates BOTH files AND blob_tombstones via TEMP views!
  const ro = new WorkflowDatabase(ws.directory, 'fixture-tombstone-mig', { readOnly: true, platform: 'linux' })
  try {
    assert.equal(ro.read('docs/active.txt').toString(), 'hello')
    assert.equal(ro.isTombstoned('docs/draft.txt'), true, 'read-only POSIX reopen MUST see migrated tombstone docs/draft.txt')
  } finally {
    ro.close()
  }

  // Writable open on POSIX permanently migrates BOTH files AND blob_tombstones!
  const rw = new WorkflowDatabase(ws.directory, 'fixture-tombstone-mig', { readOnly: false, platform: 'linux' })
  try {
    assert.equal(rw.read('docs/active.txt').toString(), 'hello')
    assert.equal(rw.isTombstoned('docs/draft.txt'), true, 'writable POSIX reopen MUST migrate tombstone docs\\draft.txt -> docs/draft.txt')
    assert.equal(rw.isTombstoned('docs\\draft.txt'), false)
  } finally {
    rw.close()
  }
})

test('OC R12 #7 (P2): writable Darwin adapter evidence.* never creates .unitflow-probe-* or .tmp-caseprobe-* files', async t => {
  if (process.platform === 'win32') return

  const ws = createTempWorkspace('pi-r14-oc12-7-')
  t.after(ws.cleanup)

  const wsFile = path.join(ws.projectRoot, 'Note.txt')
  fs.writeFileSync(wsFile, 'note-body', { mode: 0o600 })

  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files', platform: 'darwin' })
  t.after(() => adapter.close())
  adapter.blobs.writeBytes('Ledger.txt', Buffer.from('ledger-body'))

  const createdFiles = []
  const origOpenSync = fs.openSync
  const origMkdirSync = fs.mkdirSync
  const origMkdtempSync = fs.mkdtempSync
  t.mock.method(fs, 'openSync', (p, flags, mode) => {
    const isCreate = (typeof flags === 'number' && Boolean(flags & fs.constants.O_CREAT))
      || (typeof flags === 'string' && (flags.includes('w') || flags.includes('a') || flags.includes('x')))
    if (isCreate) createdFiles.push(String(p))
    return origOpenSync(p, flags, mode)
  })
  t.mock.method(fs, 'mkdirSync', (p, opts) => {
    createdFiles.push(String(p))
    return origMkdirSync(p, opts)
  })
  t.mock.method(fs, 'mkdtempSync', (p, opts) => {
    createdFiles.push(String(p))
    return origMkdtempSync(p, opts)
  })

  assert.equal(adapter.evidence.same('workspace', 'Note.txt', 'Note.txt'), true)
  assert.equal(adapter.evidence.same('workspace', 'Note.txt', 'note.txt'), false)
  assert.equal(adapter.evidence.readText('workspace', 'Note.txt'), 'note-body')
  assert.equal(adapter.evidence.verify('workspace', { ref: 'Note.txt', sha256: sha256Hex('note-body') }).sha256, sha256Hex('note-body'))
  assert.equal(adapter.evidence.current('workspace', { ref: 'Note.txt', sha256: sha256Hex('note-body') }).status, 'UNCHANGED')
  assert.equal(adapter.evidence.same('ledger', 'Ledger.txt', 'Ledger.txt'), true)
  assert.equal(adapter.evidence.readText('ledger', 'Ledger.txt'), 'ledger-body')

  const probeCreations = createdFiles.filter(p =>
    p.includes('.unitflow-probe-') || p.includes('.tmp-caseprobe-') || p.includes('.tmp-uprobe-')
    || p.startsWith(ws.projectRoot + '/'),
  )
  assert.deepEqual(probeCreations, [], 'evidence.* must NEVER create probe files or mutate workspace even on a writable Darwin adapter')

  t.mock.restoreAll()
})

test('OC R12 #1 (P1): repairLegacyPaths() reads meta(posix_literal_keys) and tables inside one atomic SQLite snapshot in both read-only and writable modes', t => {
  if (process.platform === 'win32') return

  const ws = createTempWorkspace('pi-r14-oc12-1-')
  t.after(ws.cleanup)

  const writer = new WorkflowDatabase(ws.directory, 'fixture-atomic-meta', { create: true, platform: 'linux' })
  writer.put('docs/readme.txt', 'hello')
  writer.close()

  // Remove meta table to simulate a pre-meta DB while a concurrent writer adds
  // a POSIX literal-backslash file + meta('posix_literal_keys')='1'.
  const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
  raw.exec('DROP TABLE meta')
  raw.close()

  const concurrentWriter = new WorkflowDatabase(ws.directory, 'fixture-atomic-meta', { readOnly: false, platform: 'linux' })
  try {
    concurrentWriter.appendStream('finance\\weekly', 0, Buffer.from('concurrent-bs-stream'))
    // Both read-only and writable openers inspect meta + tables atomically inside
    // a single transaction snapshot and preserve 'finance\weekly' verbatim!
    for (const readOnly of [true, false]) {
      const opener = new WorkflowDatabase(ws.directory, 'fixture-atomic-meta', { readOnly, platform: 'linux' })
      try {
        assert.equal(opener.readStream('finance\\weekly').toString(), 'concurrent-bs-stream')
        assert.equal(opener.readStream('finance/weekly').toString(), '')
      } finally {
        opener.close()
      }
    }
  } finally {
    concurrentWriter.close()
  }
})

test('OC R12 #2 (P1) ledger path: FileGraphStore.#commit() hitting transient EIO on endBlobsTxEpoch keeps .blobs-tx.lock held and finishes even epoch on close()', async t => {
  const ws = createTempWorkspace('pi-r14-oc12-2-ledger-')
  t.after(ws.cleanup)

  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  const ro = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
  t.after(() => ro.close())
  const ledger = adapter.openLedger({ validate: validateGraph, validateUpdate: validateGraphUpdate, codec: null })

  const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
  const sentinelPath = path.join(ws.directory, '.blobs-tx.lock.owner')
  const origExistsSync = fs.existsSync
  const origRenameSync = fs.renameSync

  t.mock.method(fs, 'existsSync', target => {
    if (typeof target === 'string' && target.endsWith('/flock')) return false
    return origExistsSync(target)
  })

  let epochRenames = 0
  let failEvenCount = 1
  t.mock.method(fs, 'renameSync', (from, to) => {
    if (to === epochPath) {
      epochRenames++
      if (epochRenames >= 2 && failEvenCount > 0) {
        failEvenCount--
        throw Object.assign(new Error('EIO: ledger even-epoch rename failed'), { code: 'EIO' })
      }
    }
    return origRenameSync(from, to)
  })

  assert.throws(() => ledger.compareAndSwap(0, () => makeGraphDoc(1)), { code: 'EIO' })
  assert.equal(fs.existsSync(sentinelPath), true, '.blobs-tx.lock MUST remain held while epoch is still odd')
  assert.equal(readBlobsTxEpoch(ws.directory).seq, 1)
  assert.equal(adapter._hasUnclosedResources(), true)
  assert.throws(() => ro.blobs.list(''), { code: 'EBUSY' })

  await adapter.close()
  assert.equal(adapter._hasUnclosedResources(), false)
  assert.equal(fs.existsSync(sentinelPath), false)
  assert.equal(readBlobsTxEpoch(ws.directory).seq, 2)
  assert.deepEqual(ro.blobs.list(''), [])

  t.mock.restoreAll()
})
