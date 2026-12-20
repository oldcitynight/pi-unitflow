// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 15 Storage, Evidence, SQLite,
 * Graph, Extension & Session Fixes (#1 P1, #2 P1, #3 P1, #7 P2, #8 P2, #9 P2,
 * #10 P2, #11 P2).
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'

import { digest } from 'unitflow-core/graph'
import { PLANNING_HISTORY_RECORD, preActivationHistory } from 'unitflow-core/engine/runtime/planning-history.mjs'
import { BLOBS_TX_EPOCH_FILE, readBlobsTxEpoch } from '../platform/store.mjs'
import { artifactProof as platformArtifactProof } from '../platform/evidence.mjs'
import { WorkflowDatabase } from '../adapter/workflow-database.mjs'
import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createSessionPorts, piSessionServices } from '../adapter/session-adapter.mjs'
import { install } from '../adapter/extension.mjs'
import { startMockSseServer } from './fixtures.mjs'

function createTempWorkspace(prefix = 'pi-r15-') {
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
// 1. Pi R15 #1 (P1) — Physical fallback ledger proof MUST return the
//    un-canonicalized caller path (`readme.md`), NEVER `README.md`
// =============================================================================

test('Pi R15 #1 (P1): Darwin SQLite ledger physical fallback verify() and current() preserve caller path (readme.md) so Core supervision readText(proof.path) & same() stay on physical disk bytes', async t => {
  if (process.platform === 'win32') return

  const ws = createTempWorkspace('pi-r15-1-')
  t.after(ws.cleanup)

  const sqlBytes = 'SQLite-canonical-README-bytes'
  const diskBytes = 'Physical-disk-shadow-readme-bytes'
  const nestedSqlBytes = 'SQLite-nested-bytes'
  const nestedDiskBytes = 'Physical-nested-bytes'
  const shaSql = sha256Hex(sqlBytes)
  const shaDisk = sha256Hex(diskBytes)
  const shaNestedDisk = sha256Hex(nestedDiskBytes)

  // Workspace file for positive-control Darwin canonicalization test
  fs.writeFileSync(path.join(ws.projectRoot, 'README.md'), 'workspace-readme', { mode: 0o600 })

  // Seed SQLite ledger with uppercase 'README.md' and 'SUBDIR/README.md'
  const setupAdapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', platform: 'darwin' })
  setupAdapter.blobs.writeBytes('README.md', Buffer.from(sqlBytes))
  setupAdapter.blobs.writeBytes('SUBDIR/README.md', Buffer.from(nestedSqlBytes))
  await setupAdapter.close()

  // Place surviving physical disk shadow files with DIFFERENT bytes
  fs.writeFileSync(path.join(ws.directory, 'README.md'), diskBytes, { mode: 0o600 })
  fs.mkdirSync(path.join(ws.directory, 'SUBDIR'), { recursive: true, mode: 0o700 })
  fs.writeFileSync(path.join(ws.directory, 'SUBDIR', 'README.md'), nestedDiskBytes, { mode: 0o600 })

  // Mock a case-insensitive Darwin APFS volume where realpathSync canonicalizes
  // lowercase segments -> on-disk uppercase 'README.md' / 'SUBDIR/README.md'.
  const table = new Map([
    ['readme.md', 'README.md'],
    ['subdir', 'SUBDIR'],
  ])
  const mapDarwinCi = rawPath => {
    if (typeof rawPath !== 'string') return rawPath
    const mapUnder = base => {
      if (!rawPath.startsWith(base + '/')) return null
      const rel = rawPath.slice(base.length + 1)
      const mapped = rel.split('/').map(part => table.get(part.normalize('NFC').toLowerCase()) ?? part)
      return base + '/' + mapped.join('/')
    }
    return mapUnder(ws.projectRoot) ?? mapUnder(ws.directory) ?? rawPath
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
    // Core supervision-runtime.mjs:146-148 exact sequence on lowercase 'readme.md'
    const proof = adapter.evidence.verify('ledger', { ref: 'readme.md', sha256: shaDisk })
    assert.equal(proof.sha256, shaDisk)
    assert.equal(
      proof.path,
      path.join(ws.directory, 'readme.md'),
      'physical fallback proof.path MUST preserve caller spelling readme.md, NEVER canonicalize to README.md',
    )
    const followUpRef = proof?.ref ?? proof?.path ?? 'readme.md'
    const followUpText = adapter.evidence.readText('ledger', followUpRef)
    assert.equal(
      followUpText,
      diskBytes,
      'evidence.readText("ledger", proof.path) MUST return the EXACT SAME physical disk bytes (NOT SQLite README.md!)',
    )
    assert.equal(sha256Hex(followUpText), proof.sha256)
    assert.equal(
      adapter.evidence.same('ledger', 'readme.md', proof.path),
      true,
      'evidence.same("ledger", "readme.md", proof.path) MUST return true',
    )
    assert.equal(
      adapter.evidence.same('ledger', 'README.md', proof.path),
      false,
      'proof.path MUST NOT alias the distinct SQLite README.md row',
    )
    const reVerified = adapter.evidence.verify('ledger', { ref: proof.path, sha256: shaDisk })
    assert.equal(reVerified.sha256, shaDisk)
    assert.equal(reVerified.path, proof.path)

    // evidence.current() must ALSO return un-canonicalized path on physical fallback
    const cur = adapter.evidence.current('ledger', { ref: 'readme.md', sha256: shaDisk })
    assert.equal(cur.status, 'UNCHANGED')
    assert.equal(cur.ref, path.join(ws.directory, 'readme.md'))
    assert.equal(adapter.evidence.readText('ledger', cur.ref), diskBytes)
    assert.equal(adapter.evidence.same('ledger', 'readme.md', cur.ref), true)

    // Nested directory case difference ('SubDir/readme.md' vs SQLite 'SUBDIR/README.md')
    const nestedProof = adapter.evidence.verify('ledger', { ref: 'SubDir/readme.md', sha256: shaNestedDisk })
    assert.equal(nestedProof.path, path.join(ws.directory, 'SubDir', 'readme.md'))
    assert.equal(adapter.evidence.readText('ledger', nestedProof.path), nestedDiskBytes)
    assert.equal(adapter.evidence.same('ledger', 'SubDir/readme.md', nestedProof.path), true)
    assert.equal(adapter.evidence.same('ledger', 'SUBDIR/README.md', nestedProof.path), false)

    // Uppercase 'README.md' still serves SQLite bytes cleanly
    const sqlProof = adapter.evidence.verify('ledger', { ref: 'README.md', sha256: shaSql })
    assert.equal(sqlProof.path, path.join(ws.directory, 'README.md'))
    assert.equal(adapter.evidence.readText('ledger', sqlProof.path), sqlBytes)
    assert.equal(adapter.evidence.same('ledger', 'README.md', sqlProof.path), true)

    // Direct platform/evidence.mjs artifactProof honors canonicalizeCase: false vs default true
    const rawNoCanon = platformArtifactProof(
      ws.directory,
      { ref: 'readme.md', sha256: shaDisk },
      undefined,
      { platform: 'darwin', canonicalizeCase: false },
    )
    assert.equal(rawNoCanon.path, path.join(ws.directory, 'readme.md'))
    const rawCanon = platformArtifactProof(
      ws.directory,
      { ref: 'readme.md', sha256: shaDisk },
      undefined,
      { platform: 'darwin' },
    )
    assert.equal(rawCanon.path, path.join(ws.directory, 'README.md'))

    // Positive control: workspace scope still canonicalizes Darwin case as expected
    const wsProof = adapter.evidence.verify('workspace', { ref: 'readme.md', sha256: sha256Hex('workspace-readme') })
    assert.equal(wsProof.path, path.join(ws.projectRoot, 'README.md'))
  } finally {
    await adapter.close()
    t.mock.restoreAll()
  }
})

// =============================================================================
// 2. Pi R15 #2 (P1) — Open read-only SQLite TEMP VIEW immediately stops
//    applying stale key_map after another connection migrates the database
// =============================================================================

test('Pi R15 #2 (P1): open read-only SQLite TEMP VIEW immediately stops applying stale key_map after concurrent writer migrates legacy DB (both with and without pre-existing main.meta)', t => {
  if (process.platform === 'win32') return

  for (const dropMetaBeforeOpen of [false, true]) {
    const ws = createTempWorkspace(`pi-r15-2-${dropMetaBeforeOpen ? 'nometa' : 'meta'}-`)
    t.after(ws.cleanup)

    const displayUuid = '22222222-3333-4444-8555-666666666666'
    const canonicalDisplay = `execution-view-v1/${displayUuid}.json`
    const legacyDisplay = `execution-view-v1\\${displayUuid}.json`

    // Seed a legacy Windows-migrated DB with backslash keys across all 6 tables
    const seed = new WorkflowDatabase(ws.directory, 'fixture-r15-2', { create: true, platform: 'linux' })
    seed.put('case/entry.txt', 'legacy-bytes', { revision: 1 })
    seed.put(canonicalDisplay, JSON.stringify({ id: displayUuid, sequence: 1, revision: 1, key: 'k1', state: 'ok' }))
    seed.appendStream('case/log', 0, Buffer.from('legacy-stream'))
    seed.tombstone('case/dead.txt')
    seed.close()

    const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    raw.exec('PRAGMA foreign_keys=OFF')
    raw.prepare("UPDATE files SET name='case\\entry.txt', parent='case' WHERE name='case/entry.txt'").run()
    raw.prepare("UPDATE state_history SET series='case\\entry.txt' WHERE series='case/entry.txt'").run()
    raw.prepare('UPDATE files SET name=?, parent=? WHERE name=?').run(legacyDisplay, 'execution-view-v1', canonicalDisplay)
    raw.prepare('UPDATE display_index SET name=? WHERE name=?').run(legacyDisplay, canonicalDisplay)
    raw.prepare("UPDATE streams SET name='case\\log' WHERE name='case/log'").run()
    raw.prepare("UPDATE stream_parts SET name='case\\log' WHERE name='case/log'").run()
    raw.prepare("UPDATE blob_tombstones SET name='case\\dead.txt' WHERE name='case/dead.txt'").run()
    if (dropMetaBeforeOpen) {
      raw.exec('DROP TABLE meta')
    }
    raw.close()

    // Connection R opens read-only BEFORE W migrates -> creates guarded TEMP VIEWs
    const connR = new WorkflowDatabase(ws.directory, 'fixture-r15-2', { readOnly: true, platform: 'linux' })
    let connW = null
    try {
      // Pre-migration: R sees remapped forward-slash legacy keys
      assert.equal(connR.read('case/entry.txt').toString(), 'legacy-bytes')
      assert.equal(connR.info('case\\entry.txt'), undefined)
      assert.equal(connR.readStream('case/log').toString(), 'legacy-stream')
      assert.equal(connR.isTombstoned('case/dead.txt'), true)
      assert.equal(connR.q('SELECT count(*) AS n FROM display_index WHERE name=?').get(canonicalDisplay).n, 1)

      // Connection W opens writable -> migrates legacy rows AND stamps meta('legacy_paths_migrated', '1')
      // atomically inside the SAME BEGIN IMMEDIATE transaction!
      connW = new WorkflowDatabase(ws.directory, 'fixture-r15-2', { readOnly: false, platform: 'linux' })
      assert.equal(
        connW.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value,
        '1',
        'writable repairLegacyPaths() MUST stamp meta(legacy_paths_migrated, 1)',
      )

      // W now writes a brand-new POSIX literal-backslash file 'case\entry.txt',
      // deletes migrated 'case/entry.txt', writes new literal-backslash stream
      // 'case\log' (deleting 'case/log'), and swaps tombstones.
      connW.put('case\\entry.txt', 'new literal', { revision: 1 })
      connW.remove('case/entry.txt')
      connW.appendStream('case\\log', 0, Buffer.from('new-literal-stream'))
      connW.clearTombstone('case/dead.txt')
      connW.tombstone('case\\dead.txt')

      // Verify W's view
      assert.equal(connW.info('case/entry.txt'), undefined)
      assert.equal(connW.read('case\\entry.txt').toString(), 'new literal')
      assert.equal(connW.readStream('case\\log').toString(), 'new-literal-stream')
      assert.equal(connW.isTombstoned('case/dead.txt'), false)
      assert.equal(connW.isTombstoned('case\\dead.txt'), true)

      // Connection R (STILL OPEN, NEVER REOPENED!) MUST IMMEDIATELY stop applying
      // stale key_map and match W 100%!
      assert.equal(
        connR.info('case/entry.txt'),
        undefined,
        'R must NOT remap W newly committed case\\entry.txt into deleted case/entry.txt',
      )
      assert.equal(
        connR.read('case\\entry.txt').toString(),
        'new literal',
        'R must immediately read W newly committed POSIX literal key case\\entry.txt',
      )
      assert.ok(connR.list('.').includes('case\\entry.txt'))
      assert.ok(!connR.list('.').includes('case'))
      assert.equal(connR.readStream('case\\log').toString(), 'new-literal-stream')
      assert.equal(connR.readStream('case/log').toString(), 'legacy-stream')
      assert.equal(connR.isTombstoned('case/dead.txt'), false)
      assert.equal(connR.isTombstoned('case\\dead.txt'), true)
      assert.equal(connR.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('case\\entry.txt').n, 1)
      assert.equal(connR.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('case/entry.txt').n, 1)
    } finally {
      connW?.close()
      connR.close()
    }
  }
})

// =============================================================================
// 3. Pi R15 #3 (P1) & #7 (P2) — graph-presence.mjs restore() pending even-epoch
//    repair AND blob/graph lease release registry
// =============================================================================

test('Pi R15 #3 (P1): restore() hitting transient EIO on endBlobsTxEpoch() keeps .blobs-tx.lock held and finishes even epoch on same-adapter retry or close()', async t => {
  // Part A: EIO on endBlobsTxEpoch() after restore publishes dynamic-context.json
  {
    const ws = createTempWorkspace('pi-r15-3a-')
    t.after(ws.cleanup)

    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const ro = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
    t.after(() => ro.close())
    const ledger = adapter.openLedger({ validate: validateGraph, validateUpdate: validateGraphUpdate, codec: null })

    ledger.compareAndSwap(0, () => makeGraphDoc(1))
    const plan = ledger.recoveryPlan()
    const expectedWitnessChecksum = plan.expectedWitnessChecksum

    // Corrupt dynamic-context.json so restore() must publish & quarantine
    fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), '{corrupted', { mode: 0o600 })

    const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
    const blobsSentinel = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExistsSync = fs.existsSync
    const origRenameSync = fs.renameSync

    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    // Previous CAS bumped epoch to seq=2. restore() will write odd seq=3 (1st rename)
    // and then try even seq=4 (2nd rename) -> inject 2 EIO failures on even epoch rename!
    let epochRenames = 0
    let failEvenCount = 2
    t.mock.method(fs, 'renameSync', (from, to) => {
      if (to === epochPath) {
        epochRenames++
        if (epochRenames >= 2 && failEvenCount > 0) {
          failEvenCount--
          throw Object.assign(new Error('EIO: restore even-epoch rename failed'), { code: 'EIO' })
        }
      }
      return origRenameSync(from, to)
    })

    assert.throws(() => ledger.restore(expectedWitnessChecksum), { code: 'EIO' })
    // CRITICAL: .blobs-tx.lock MUST STILL BE HELD while .blobs-tx.epoch is odd!
    assert.equal(fs.existsSync(blobsSentinel), true, '.blobs-tx.lock MUST NOT be released while epoch is odd')
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 3)
    assert.equal(adapter._hasUnclosedResources(), true)
    // External read-only reader sees transient EBUSY (NOT permanently bricked WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!)
    assert.throws(() => ro.blobs.list(''), { code: 'EBUSY' })

    // While EIO persists, close() fails fast with EIO and retains pending lease + odd epoch
    await assert.rejects(() => adapter.close(), { code: 'EIO' })
    assert.equal(fs.existsSync(blobsSentinel), true)
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 3)
    assert.equal(adapter._hasUnclosedResources(), true)

    // EIO cleared: adapter.close() drains pending even-epoch repair and releases .blobs-tx.lock!
    await adapter.close()
    assert.equal(adapter._hasUnclosedResources(), false)
    assert.equal(fs.existsSync(blobsSentinel), false)
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 4)
    assert.deepEqual(ro.blobs.list(''), [])

    t.mock.restoreAll()
  }

  // Part B: Same-adapter restore() / read() retry after restore() even-epoch EIO
  {
    const ws = createTempWorkspace('pi-r15-3b-')
    t.after(ws.cleanup)

    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const ledger = adapter.openLedger({ validate: validateGraph, validateUpdate: validateGraphUpdate, codec: null })

    ledger.compareAndSwap(0, () => makeGraphDoc(1))
    const expectedWitnessChecksum = ledger.recoveryPlan().expectedWitnessChecksum
    fs.unlinkSync(path.join(ws.directory, 'dynamic-context.json'))

    const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
    const blobsSentinel = path.join(ws.directory, '.blobs-tx.lock.owner')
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
          throw Object.assign(new Error('EIO: restore even-epoch rename failed'), { code: 'EIO' })
        }
      }
      return origRenameSync(from, to)
    })

    assert.throws(() => ledger.restore(expectedWitnessChecksum), { code: 'EIO' })
    assert.equal(fs.existsSync(blobsSentinel), true)
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 3)

    // EIO cleared: same-adapter restore() immediately drains pending even-epoch repair and succeeds!
    const retryResult = ledger.restore(expectedWitnessChecksum)
    assert.equal(retryResult.restored, false)
    assert.equal(retryResult.revision, 1)
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 4)
    assert.equal(fs.existsSync(blobsSentinel), false)
    assert.equal(adapter._hasUnclosedResources(), false)
    await adapter.close()

    t.mock.restoreAll()
  }
})

test('Pi R15 #7 (P2): restore() hitting transient EIO on blobsLease.release() and graph lease.release() retains both in pendingLeaseReleases and drains cleanly on retry or close()', async t => {
  // Part A: blobsLease.release() EIO during restore()
  {
    const ws = createTempWorkspace('pi-r15-7a-')
    t.after(ws.cleanup)

    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const ledger = adapter.openLedger({ validate: validateGraph, validateUpdate: validateGraphUpdate, codec: null })
    ledger.compareAndSwap(0, () => makeGraphDoc(1))
    const expectedWitnessChecksum = ledger.recoveryPlan().expectedWitnessChecksum
    fs.unlinkSync(path.join(ws.directory, 'dynamic-context.json'))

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
        throw Object.assign(new Error('EIO: restore blobsLease.release failed'), { code: 'EIO' })
      }
      return origUnlinkSync(target)
    })

    assert.throws(() => ledger.restore(expectedWitnessChecksum), { code: 'EIO' })
    assert.equal(fs.existsSync(blobsSentinel), true)
    assert.equal(adapter._hasUnclosedResources(), true)

    // Persistent EIO fails fast on close() and keeps lease tracked
    await assert.rejects(() => adapter.close(), { code: 'EIO' })
    assert.equal(adapter._hasUnclosedResources(), true)
    assert.equal(fs.existsSync(blobsSentinel), true)

    // Cleared EIO: close() drains pending blobsLease cleanly!
    await adapter.close()
    assert.equal(adapter._hasUnclosedResources(), false)
    assert.equal(fs.existsSync(blobsSentinel), false)

    t.mock.restoreAll()
  }

  // Part B: graph lease.release() (.transaction-graph.lock.owner) EIO during restore()
  {
    const ws = createTempWorkspace('pi-r15-7b-')
    t.after(ws.cleanup)

    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const ledger = adapter.openLedger({ validate: validateGraph, validateUpdate: validateGraphUpdate, codec: null })
    ledger.compareAndSwap(0, () => makeGraphDoc(1))
    const expectedWitnessChecksum = ledger.recoveryPlan().expectedWitnessChecksum
    fs.unlinkSync(path.join(ws.directory, 'dynamic-context.json'))

    const graphSentinel = path.join(ws.directory, '.transaction-graph.lock.owner')
    const origExistsSync = fs.existsSync
    const origUnlinkSync = fs.unlinkSync

    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    let failCount = 2
    t.mock.method(fs, 'unlinkSync', target => {
      if (target === graphSentinel && failCount > 0) {
        failCount--
        throw Object.assign(new Error('EIO: restore graph lease.release failed'), { code: 'EIO' })
      }
      return origUnlinkSync(target)
    })

    assert.throws(() => ledger.restore(expectedWitnessChecksum), { code: 'EIO' })
    assert.equal(fs.existsSync(graphSentinel), true)
    assert.equal(adapter._hasUnclosedResources(), true)

    // Persistent EIO fails fast on next CAS without CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL
    assert.throws(() => ledger.compareAndSwap(1, () => makeGraphDoc(2)), { code: 'EIO' })
    assert.equal(adapter._hasUnclosedResources(), true)

    // Cleared EIO: same-adapter CAS drains graph lease and commits rev 2 cleanly!
    const committed = ledger.compareAndSwap(1, () => makeGraphDoc(2))
    assert.equal(committed.revision, 2)
    assert.equal(fs.existsSync(graphSentinel), false)
    assert.equal(adapter._hasUnclosedResources(), false)
    await adapter.close()

    t.mock.restoreAll()
  }
})

// =============================================================================
// 4. Pi R15 #8 (P2) — Same-adapter compareAndSwapPrepared / compareAndSwap /
//    restore / writable read / inspect retry drains pendingLeaseReleases BEFORE
//    this.read() or #checkFilesEpochClean()
// =============================================================================

test('Pi R15 #8 (P2): same-adapter compareAndSwapPrepared(), compareAndSwap(), writable read(), inspect(), and restore() immediately drain pending even-epoch repair instead of hitting WORKFLOW_STORAGE_BUSY', async t => {
  const triggerEpochEio = async (ws, tRef) => {
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const ro = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
    tRef.after(() => ro.close())
    const ledger = adapter.openLedger({ validate: validateGraph, validateUpdate: validateGraphUpdate, codec: null })

    const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
    const blobsSentinel = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExistsSync = fs.existsSync
    const origRenameSync = fs.renameSync

    tRef.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    let epochRenames = 0
    let failEven = 1
    tRef.mock.method(fs, 'renameSync', (from, to) => {
      if (to === epochPath) {
        epochRenames++
        if (epochRenames >= 2 && failEven > 0) {
          failEven--
          throw Object.assign(new Error('EIO: even epoch failed'), { code: 'EIO' })
        }
      }
      return origRenameSync(from, to)
    })

    assert.throws(() => ledger.compareAndSwap(0, () => makeGraphDoc(1)), { code: 'EIO' })
    assert.equal(readBlobsTxEpoch(ws.directory).seq, 1)
    assert.equal(fs.existsSync(blobsSentinel), true)
    assert.equal(adapter._hasUnclosedResources(), true)
    // External read-only ledger still sees WORKFLOW_STORAGE_BUSY while pending
    const roLedger = ro.openLedger({ validate: validateGraph, validateUpdate: validateGraphUpdate, codec: null, readOnly: true })
    assert.throws(() => roLedger.read(), { code: 'WORKFLOW_STORAGE_BUSY' })
    return { adapter, ro, ledger, roLedger, blobsSentinel }
  }

  // Case 1: Same-adapter compareAndSwapPrepared() retry
  {
    const ws = createTempWorkspace('pi-r15-8-casp-')
    t.after(ws.cleanup)
    const { adapter, ledger, roLedger, blobsSentinel } = await triggerEpochEio(ws, t)
    try {
      let preparedCalled = false
      const next = ledger.compareAndSwapPrepared(1, () => makeGraphDoc(2), () => { preparedCalled = true })
      assert.equal(next.revision, 2)
      assert.equal(preparedCalled, true)
      assert.equal(fs.existsSync(blobsSentinel), false)
      assert.equal(adapter._hasUnclosedResources(), false)
      assert.equal(readBlobsTxEpoch(ws.directory).seq % 2, 0)
      assert.equal(roLedger.read().revision, 2)
    } finally {
      await adapter.close()
      t.mock.restoreAll()
    }
  }

  // Case 2: Same-adapter writable read() retry
  {
    const ws = createTempWorkspace('pi-r15-8-read-')
    t.after(ws.cleanup)
    const { adapter, ledger, roLedger, blobsSentinel } = await triggerEpochEio(ws, t)
    try {
      const doc = ledger.read()
      assert.equal(doc.revision, 1)
      assert.equal(fs.existsSync(blobsSentinel), false)
      assert.equal(adapter._hasUnclosedResources(), false)
      assert.equal(readBlobsTxEpoch(ws.directory).seq, 2)
      assert.equal(roLedger.read().revision, 1)
    } finally {
      await adapter.close()
      t.mock.restoreAll()
    }
  }

  // Case 3: Same-adapter writable inspect() retry
  {
    const ws = createTempWorkspace('pi-r15-8-inspect-')
    t.after(ws.cleanup)
    const { adapter, ledger, roLedger, blobsSentinel } = await triggerEpochEio(ws, t)
    try {
      const inspected = ledger.inspect()
      assert.equal(inspected.presence.state, 'READY')
      assert.equal(inspected.state.revision, 1)
      assert.equal(fs.existsSync(blobsSentinel), false)
      assert.equal(adapter._hasUnclosedResources(), false)
      assert.equal(readBlobsTxEpoch(ws.directory).seq, 2)
      assert.equal(roLedger.read().revision, 1)
    } finally {
      await adapter.close()
      t.mock.restoreAll()
    }
  }
})

// =============================================================================
// 5. Pi R15 #9 (P2) — Identical content deduplication in state_history must NOT
//    fake Windows provenance in pre-R13 POSIX DBs
// =============================================================================

test('Pi R15 #9 (P2): pre-R13 POSIX DB with identical content bytes under finance\\weekly (removed from files) and finance/weekly reopens cleanly without WORKFLOW_STORAGE_KEY_COLLISION', t => {
  if (process.platform === 'win32') return

  for (const platform of ['linux', 'darwin']) {
    for (const dropMeta of [true, false]) {
      const ws = createTempWorkspace(`pi-r15-9-${platform}-${dropMeta ? 'drop' : 'empty'}-`)
      t.after(ws.cleanup)

      const identicalBytes = 'identical-weekly-finance-payload'
      const db = new WorkflowDatabase(ws.directory, 'fixture-r15-9', { create: true, platform })
      db.put('finance\\weekly', identicalBytes, { revision: 1 })
      db.remove('finance\\weekly')
      db.put('finance/weekly', identicalBytes, { revision: 1 })
      db.close()

      // Confirm both state_history series share the EXACT SAME deduplicated doc id,
      // and strip meta('posix_literal_keys') to simulate a pre-R13 POSIX DB.
      const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
      const rows = raw.prepare('SELECT series, ordinal, rev, doc FROM state_history ORDER BY series').all()
      assert.equal(rows.length, 2)
      assert.equal(rows[0].doc, rows[1].doc, 'precondition: identical bytes share one deduplicated doc id')
      assert.equal(rows[0].rev, rows[1].rev, 'precondition: both series are at rev 1')
      if (dropMeta) raw.exec('DROP TABLE meta')
      else raw.exec('DELETE FROM meta')
      raw.close()

      // Both read-only and writable reopens MUST succeed and preserve BOTH series!
      for (const readOnly of [true, false]) {
        const reopened = new WorkflowDatabase(ws.directory, 'fixture-r15-9', { readOnly, platform })
        try {
          assert.equal(reopened.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('finance\\weekly').n, 1)
          assert.equal(reopened.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('finance/weekly').n, 1)
          assert.equal(reopened.read('finance/weekly').toString(), identicalBytes)
          assert.equal(reopened.info('finance\\weekly'), undefined)
        } finally {
          reopened.close()
        }
      }
    }
  }
})

// =============================================================================
// 6. Pi R15 #10 (P2) — Never latch activationCommandId before durable
//    appendRecord commits (SQLITE_BUSY retry on slash command handler)
// =============================================================================

test('Pi R15 #10 (P2): failed appendRecord (SQLITE_BUSY) never latches activationCommandId so retry commits and supplies its real committed commandId to Core', async t => {
  const ws = createTempWorkspace('pi-r15-10-')
  const server = await startMockSseServer(() => ({ text: 'Waiting for plan.' }))
  t.after(async () => { await server.close(); ws.cleanup() })

  const sid = 'sess-r15-10'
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
  let appendedAfter = false
  const pi = {
    on: (name, fn) => hooks.set(name, fn),
    registerTool: def => controls.set(def.name, def),
    registerCommand: (name, def) => commands.set(name, def),
    getActiveTools: () => ['read', 'write', 'edit', 'bash'],
    appendEntry(customType, data) {
      const id = append({ type: 'custom', customType, data })
      if (customType === 'pi-unitflow:task' && !appendedAfter) {
        appendedAfter = true
        append({
          type: 'message',
          timestamp: '2026-01-01T00:00:05.000Z',
          message: { role: 'assistant', content: [{ type: 'text', text: 'after-retry-message' }] },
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

  // Pre-activation transcript entry
  append({
    type: 'message',
    timestamp: '2026-01-01T00:00:01.000Z',
    message: { role: 'user', content: 'pre-activation-requirement' },
  })

  // Inject SQLITE_BUSY on the FIRST durable command INSERT into pi-session.sqlite!
  let failCommandInsert = true
  let failedGhostCommandId = null
  const origPrepare = DatabaseSync.prototype.prepare
  t.mock.method(DatabaseSync.prototype, 'prepare', function (sql) {
    const stmt = origPrepare.call(this, sql)
    if (typeof sql === 'string' && sql.includes('INSERT INTO records(sid,kind,data)')) {
      const origRun = stmt.run.bind(stmt)
      stmt.run = (...args) => {
        if (args[1] === 'command' && failCommandInsert) {
          failCommandInsert = false
          try { failedGhostCommandId = JSON.parse(args[2])?.id ?? null } catch {}
          throw Object.assign(new Error('database is locked'), { code: 'ERR_SQLITE_ERROR', errcode: 5 })
        }
        return origRun(...args)
      }
    }
    return stmt
  })

  // First slash command attempt fails with SQLITE_BUSY
  await assert.rejects(
    () => commands.get('task-graph').handler('Build deliverable', ctx),
    error => error?.code === 'ERR_SQLITE_ERROR' && error?.errcode === 5,
  )
  assert.ok(failedGhostCommandId, 'precondition: captured the failed first attempt ghost commandId')
  assert.equal(
    entries.filter(e => e.type === 'custom' && e.customType === 'pi-unitflow:task').length,
    0,
    'failed first attempt must not write pi-unitflow:task marker',
  )

  // Retry succeeds and commits a fresh commandId
  await commands.get('task-graph').handler('Build deliverable', ctx)

  const taskEntries = entries.filter(e => e.type === 'custom' && e.customType === 'pi-unitflow:task')
  assert.equal(taskEntries.length, 1)
  const committedCommandId = taskEntries[0].data.commandId
  assert.ok(committedCommandId)
  assert.notEqual(committedCommandId, failedGhostCommandId)

  const workflowDir = path.join(ws.storageRoot, digest(ws.projectRoot), digest(sid))
  const sessionDb = new DatabaseSync(path.join(workflowDir, 'pi-session.sqlite'), { readOnly: true })
  try {
    const cmdRows = sessionDb
      .prepare("SELECT data FROM records WHERE sid=? AND kind='command' ORDER BY seq")
      .all(sid)
      .map(r => JSON.parse(r.data))
    assert.equal(cmdRows.length, 1)
    assert.equal(cmdRows[0].id, committedCommandId)

    // Verify Core's archived planning history used the COMMITTED commandId (NOT failedGhostCommandId!)
    const historyRecords = sessionDb
      .prepare('SELECT data FROM records WHERE sid=? AND kind=? ORDER BY seq')
      .all(sid, PLANNING_HISTORY_RECORD)
      .map(r => JSON.parse(r.data))
    assert.ok(historyRecords.length >= 1)
    const descriptor = historyRecords.at(-1)
    const snapshotFile = path.join(workflowDir, 'planning-history', `${descriptor.sha256}.json`)
    const snapshot = JSON.parse(fs.readFileSync(snapshotFile, 'utf8'))
    assert.deepEqual(
      snapshot.records.map(r => ({ kind: r.kind, text: r.text })),
      [{ kind: 'user', text: 'pre-activation-requirement' }],
      'Core preparePlanningHistory() MUST slice strictly before the retry committed commandId, excluding both task and after-retry-message',
    )

    // Verify lifecycle record also holds committedCommandId (NOT failedGhostCommandId)
    const allRecords = sessionDb
      .prepare('SELECT kind, data FROM records WHERE sid=? ORDER BY seq')
      .all(sid)
      .map(r => ({ kind: r.kind, data: JSON.parse(r.data) }))
    const mentionsGhost = allRecords.some(r => JSON.stringify(r.data).includes(failedGhostCommandId))
    assert.equal(mentionsGhost, false, 'failed ghost commandId MUST NEVER appear in any durable SQLite record')
  } finally {
    sessionDb.close()
    t.mock.restoreAll()
  }
})

// =============================================================================
// 7. Pi R15 #11 (P2) — Anchor recovered commands on surviving receipt transcript
//    position when timestamps tie (and order surviving entries before recovered
//    commands on same-ms ties without a receipt anchor)
// =============================================================================

test('Pi R15 #11 (P2): recovered command anchors on surviving receipt transcript position (by seq or commandId) even on same-millisecond ties, and tie-breaks surviving entries before recovered commands without a receipt', t => {
  const sameMs = '2026-06-01T10:00:01.000Z'

  // Part A: Exact reported scenario: ['before', receipt(seq: 7, parent: before), 'after']
  // with task marker missing and ALL entries sharing the exact same millisecond!
  {
    const ws = createTempWorkspace('pi-r15-11a-')
    t.after(ws.cleanup)
    const sid = 'sess-r15-11a'

    // Seed SQLite records table with command 'C' at exact seq = 7
    const sessionDbPath = path.join(ws.directory, 'pi-session.sqlite')
    const raw = new DatabaseSync(sessionDbPath)
    raw.exec(`
      CREATE TABLE records(seq INTEGER PRIMARY KEY, sid TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL);
      CREATE INDEX session_kind ON records(sid, kind, seq);
    `)
    raw.prepare('INSERT INTO records(seq, sid, kind, data) VALUES(?,?,?,?)').run(
      7,
      sid,
      'command',
      JSON.stringify({ id: 'C', args: 'task-C', timestamp: sameMs }),
    )
    raw.close()

    const entries = [
      { id: 'e-before', parentId: null, timestamp: sameMs, type: 'message', message: { role: 'user', content: 'before' } },
      { id: 'e-rcpt', parentId: 'e-before', timestamp: sameMs, type: 'custom', customType: 'pi-unitflow:receipt', data: { sessionId: sid, kind: 'command', seq: 7 } },
      { id: 'e-after', parentId: 'e-rcpt', timestamp: sameMs, type: 'message', message: { role: 'user', content: 'after' } },
    ]
    const manager = {
      getSessionId: () => sid,
      getEntries: () => entries,
      getBranch: () => entries,
    }
    const ports = createSessionPorts(
      { directory: ws.directory },
      piSessionServices({ getActiveTools: () => ['read'] }, {}, () => ({ cwd: ws.projectRoot, sessionManager: manager, abort() {} })),
    )
    t.after(() => ports.close())

    const full = ports.session.history(sid)
    assert.deepEqual(
      full.map(r => ({ text: r.text, seq: r.seq, commandId: r.commandId ?? null })),
      [
        { text: 'before', seq: 1, commandId: null },
        { text: 'task-C', seq: 2, commandId: 'C' },
        { text: 'after', seq: 3, commandId: null },
      ],
      'receipt(seq: 7) MUST anchor recovered command strictly between before and after even when timestamps tie',
    )
    assert.deepEqual(ports.session.history(sid, 'C').map(r => r.text), ['before'])
    assert.deepEqual(preActivationHistory(full, 'C').records.map(r => r.text), ['before'])
  }

  // Part B: Receipt referencing command by commandId (even with NO timestamps at all!)
  {
    const ws = createTempWorkspace('pi-r15-11b-')
    t.after(ws.cleanup)
    const sid = 'sess-r15-11b'

    const entries = [
      { id: 'e1', parentId: null, type: 'message', message: { role: 'user', content: 'before-nots' } },
      { id: 'e2', parentId: 'e1', type: 'custom', customType: 'pi-unitflow:receipt', data: { sessionId: sid, kind: 'command', commandId: 'C-by-id' } },
      { id: 'e3', parentId: 'e2', type: 'message', message: { role: 'user', content: 'after-nots' } },
    ]
    const manager = { getSessionId: () => sid, getEntries: () => entries, getBranch: () => entries }
    const ports = createSessionPorts(
      { directory: ws.directory },
      piSessionServices({ getActiveTools: () => ['read'] }, {}, () => ({ cwd: ws.projectRoot, sessionManager: manager, abort() {} })),
    )
    t.after(() => ports.close())

    ports.session.appendRecord(sid, 'command', { id: 'C-by-id', args: 'task-by-id' })
    const full = ports.session.history(sid)
    assert.deepEqual(full.map(r => r.text), ['before-nots', 'task-by-id', 'after-nots'])
    assert.deepEqual(ports.session.history(sid, 'C-by-id').map(r => r.text), ['before-nots'])
  }

  // Part C: Same-millisecond timestamp tie WITHOUT a surviving receipt anchor
  // orders surviving transcript entry 'before' BEFORE recovered command 'C-tie'
  {
    const ws = createTempWorkspace('pi-r15-11c-')
    t.after(ws.cleanup)
    const sid = 'sess-r15-11c'

    const entries = [
      { id: 'e-before', parentId: null, timestamp: sameMs, type: 'message', message: { role: 'user', content: 'before-tied' } },
      { id: 'e-after', parentId: 'e-before', timestamp: '2026-06-01T10:00:02.000Z', type: 'message', message: { role: 'assistant', content: [{ type: 'text', text: 'after-later' }] } },
    ]
    const manager = { getSessionId: () => sid, getEntries: () => entries, getBranch: () => entries }
    const ports = createSessionPorts(
      { directory: ws.directory },
      piSessionServices({ getActiveTools: () => ['read'] }, {}, () => ({ cwd: ws.projectRoot, sessionManager: manager, abort() {} })),
    )
    t.after(() => ports.close())

    ports.session.appendRecord(sid, 'command', { id: 'C-tie', args: 'task-tied', timestamp: sameMs })
    const full = ports.session.history(sid)
    assert.deepEqual(
      full.map(r => ({ text: r.text, seq: r.seq, commandId: r.commandId ?? null })),
      [
        { text: 'before-tied', seq: 1, commandId: null },
        { text: 'task-tied', seq: 2, commandId: 'C-tie' },
        { text: 'after-later', seq: 3, commandId: null },
      ],
    )
    assert.deepEqual(ports.session.history(sid, 'C-tie').map(r => r.text), ['before-tied'])
  }
})
