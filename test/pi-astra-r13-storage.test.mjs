// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 13 Storage, Lease, Evidence,
 * SQLite, Session & Pre-Activation History Fixes (#6, #7, #8, #9, #10, #11)
 * plus DSH Round 14 #6 (`ESTALE` transient error propagation in backupWorkflow).
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'

import { preActivationHistory } from 'unitflow-core/engine/runtime/planning-history.mjs'
import { acquireFileLease } from '../platform/lease.mjs'
import { BLOBS_TX_EPOCH_FILE } from '../platform/store.mjs'
import { realProjectPath } from '../platform/evidence.mjs'
import { createPiBlobStore } from '../adapter/blob-store.mjs'
import { WorkflowDatabase } from '../adapter/workflow-database.mjs'
import { backupWorkflow } from '../adapter/workflow-backup.mjs'
import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createPiHost } from '../adapter/pi-host.mjs'
import { createSessionPorts, piSessionServices } from '../adapter/session-adapter.mjs'
import { historyRows, sessionBranch } from '../compat/pi-shims.mjs'

function createTempWorkspace(prefix = 'pi-r13-') {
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

// =============================================================================
// 1. Pi R13 #6 (P2) — PiBlobStore.tx() retains lease reference across transient
//    EIO during release() so the next tx() / close() retries release cleanly
//    and never times out with EBUSY
// =============================================================================

test('Pi R13 #6: PiBlobStore.tx() retains pending lease across transient EIO on .blobs-tx.lock.owner unlink so next tx() and close() recover immediately', async t => {
  // Part A: wx backend (flock unavailable) — transient EIO on unlink leaves sentinel
  // owned by current live PID; next tx() MUST retry releasing the pending lease first
  // and succeed immediately instead of hanging ~5s and throwing EBUSY.
  {
    const ws = createTempWorkspace('pi-r13-6a-')
    t.after(ws.cleanup)

    const blobs = createPiBlobStore({
      directory: ws.directory,
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      filesMode: true,
    })
    const otherBlobs = createPiBlobStore({
      directory: ws.directory,
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      filesMode: true,
    })

    const sentinelFile = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExistsSync = fs.existsSync
    const origUnlinkSync = fs.unlinkSync

    // Force wx lease backend (no flock) so a leaked sentinel with our live PID
    // would genuinely deadlock acquisition with EBUSY if the lease ref were lost.
    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    let failUnlinkCount = 2
    t.mock.method(fs, 'unlinkSync', target => {
      if (target === sentinelFile && failUnlinkCount > 0) {
        failUnlinkCount--
        throw Object.assign(new Error('EIO: simulated transient unlink failure'), { code: 'EIO' })
      }
      return origUnlinkSync(target)
    })

    // First tx(): commits blob 'a.txt', advances epoch to even, then fails releasing .owner with EIO.
    assert.throws(
      () => blobs.tx(tx => { tx.writeBytes('a.txt', Buffer.from('alpha')) }),
      { code: 'EIO' },
    )
    assert.equal(fs.existsSync(sentinelFile), true, '.blobs-tx.lock.owner must survive failed unlink')
    assert.equal(blobs.hasPendingLeaseRelease(), true, 'store must retain pending lease release')

    // Another store instance in the same process sees EBUSY while pending release is active.
    assert.throws(
      () => otherBlobs.exists('a.txt'),
      { code: 'EBUSY' },
      'another store instance must see EBUSY while prior lease sentinel is still pending release',
    )

    // Second tx() while EIO STILL persists: retries pending release, fails fast with EIO (NOT 5s EBUSY!),
    // and keeps the pending release reference intact.
    const tPersistStart = Date.now()
    assert.throws(
      () => blobs.tx(tx => { tx.writeBytes('b.txt', Buffer.from('beta')) }),
      { code: 'EIO' },
    )
    assert.ok(Date.now() - tPersistStart < 3500, 'persistent EIO retry must fail fast, not wait 5s for EBUSY')
    assert.equal(blobs.hasPendingLeaseRelease(), true)
    assert.equal(failUnlinkCount, 0)

    // Now EIO has cleared: third tx() retries releasing pending lease FIRST and succeeds immediately!
    const tRecoverStart = Date.now()
    blobs.tx(tx => { tx.writeBytes('b.txt', Buffer.from('beta')) })
    assert.ok(Date.now() - tRecoverStart < 3500, 'recovered tx() must succeed immediately without 5s EBUSY wait')

    assert.equal(blobs.hasPendingLeaseRelease(), false)
    assert.equal(fs.existsSync(sentinelFile), false, '.blobs-tx.lock.owner must be cleaned up')
    assert.equal(blobs.readText('a.txt'), 'alpha')
    assert.equal(blobs.readText('b.txt'), 'beta')
    assert.equal(otherBlobs.readText('b.txt'), 'beta')

    t.mock.restoreAll()
  }

  // Part B: storageAdapter.close() retries releasing pending blob tx lease cleanly
  {
    const ws = createTempWorkspace('pi-r13-6b-')
    t.after(ws.cleanup)

    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const sentinelFile = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExistsSync = fs.existsSync
    const origUnlinkSync = fs.unlinkSync

    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    let failUnlinkCount = 2
    t.mock.method(fs, 'unlinkSync', target => {
      if (target === sentinelFile && failUnlinkCount > 0) {
        failUnlinkCount--
        throw Object.assign(new Error('EIO: transient sentinel unlink error'), { code: 'EIO' })
      }
      return origUnlinkSync(target)
    })

    assert.throws(
      () => adapter.blobs.tx(tx => { tx.writeBytes('close-test.txt', Buffer.from('v1')) }),
      { code: 'EIO' },
    )
    assert.equal(adapter._hasUnclosedResources(), true)

    // First close() hits the remaining EIO and stays retryable (does NOT permanently swallow the pending lease).
    await assert.rejects(() => adapter.close(), { code: 'EIO' })
    assert.equal(adapter._hasUnclosedResources(), true)
    assert.equal(fs.existsSync(sentinelFile), true)

    // Second close() after EIO clears unlinks sentinel and completes cleanly.
    await adapter.close()
    assert.equal(adapter._hasUnclosedResources(), false)
    assert.equal(fs.existsSync(sentinelFile), false)

    t.mock.restoreAll()
  }
})

// =============================================================================
// 2. Pi R13 #7 (P2) — Read-only blob access immediately throws
//    WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION on recorded `rollback_failed` or
//    stranded odd epoch (never EBUSY after 8 retries), while active live writer
//    still throws EBUSY
// =============================================================================

test('Pi R13 #7: read-only blob access reports rollback_failed and stranded odd epoch immediately as WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION while live writer stays EBUSY', async t => {
  const ws = createTempWorkspace('pi-r13-7-')
  t.after(ws.cleanup)

  const rw = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  rw.blobs.writeBytes('seed.txt', Buffer.from('seeded'))
  await rw.close()

  const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
  const lockPath = path.join(ws.directory, '.blobs-tx.lock')
  const sentinelPath = lockPath + '.owner'
  if (fs.existsSync(lockPath)) fs.unlinkSync(lockPath)

  const ro = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
  t.after(() => ro.close())

  // Case A: Odd epoch explicitly marked state === 'rollback_failed' with NO live owner
  fs.writeFileSync(
    epochPath,
    JSON.stringify({ seq: 3, txId: '11111111-2222-4333-8444-555555555555', state: 'rollback_failed' }) + '\n',
    { mode: 0o600 },
  )

  const startMs = Date.now()
  for (const [label, fn] of [
    ['exists', () => ro.blobs.exists('seed.txt')],
    ['readBytes', () => ro.blobs.readBytes('seed.txt')],
    ['stat', () => ro.blobs.stat('seed.txt')],
    ['list', () => ro.blobs.list('')],
    ['usageBytes', () => ro.blobs.usageBytes('')],
    ['evidence.same', () => ro.evidence.same('ledger', 'seed.txt', 'seed.txt')],
  ]) {
    assert.throws(
      fn,
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
      `read-only ${label}() on rollback_failed MUST throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION`,
    )
  }
  assert.ok(Date.now() - startMs < 150, 'rollback_failed read-only rejection must be immediate (no 8-retry backoff)')
  assert.equal(fs.existsSync(lockPath), false, 'read-only access must NEVER create .blobs-tx.lock')

  // Case B: Stranded odd epoch (no state: 'rollback_failed') with NO live owner (absent sentinel)
  fs.writeFileSync(
    epochPath,
    JSON.stringify({ seq: 5, txId: '22222222-2222-4333-8444-555555555555' }) + '\n',
    { mode: 0o600 },
  )
  const startStrandedMs = Date.now()
  assert.throws(
    () => ro.blobs.exists('seed.txt'),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
    'read-only exists() on stranded odd epoch with no lock owner MUST throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
  )
  assert.ok(Date.now() - startStrandedMs < 150, 'stranded odd epoch rejection must be immediate')

  // Case C: Stranded odd epoch with DEAD PID owner sentinel -> STILL WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
  const liveLease = acquireFileLease(lockPath, { nativeLock: false })
  const liveOwnerPayload = JSON.parse(fs.readFileSync(sentinelPath, 'utf8'))
  liveLease.release()

  fs.writeFileSync(
    sentinelPath,
    JSON.stringify({
      ...liveOwnerPayload,
      pid: 2147483647,
      token: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
    }),
    { mode: 0o600 },
  )
  assert.throws(
    () => ro.blobs.readBytes('seed.txt'),
    { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
    'stranded odd epoch with dead PID sentinel MUST throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
  )
  fs.unlinkSync(sentinelPath)

  // Case D: Positive control — genuine LIVE writer holding .blobs-tx.lock during active odd epoch
  // (WITHOUT rollback_failed) MUST report EBUSY, while rollback_failed even under a live lock
  // MUST STILL immediately report WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
  const activeWriterLease = acquireFileLease(lockPath, { nativeLock: false })
  try {
    fs.writeFileSync(
      epochPath,
      JSON.stringify({ seq: 7, txId: '33333333-2222-4333-8444-555555555555' }) + '\n',
      { mode: 0o600 },
    )
    assert.throws(
      () => ro.blobs.exists('seed.txt'),
      { code: 'EBUSY' },
      'active live writer mid-tx MUST report EBUSY',
    )

    fs.writeFileSync(
      epochPath,
      JSON.stringify({ seq: 7, txId: '33333333-2222-4333-8444-555555555555', state: 'rollback_failed' }) + '\n',
      { mode: 0o600 },
    )
    assert.throws(
      () => ro.blobs.exists('seed.txt'),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
      'recorded rollback_failed MUST ALWAYS throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION immediately',
    )
  } finally {
    activeWriterLease.release()
  }

  // Case E: Real PiBlobStore.tx() rollback failure marks rollback_failed -> read-only blobs.exists()
  // immediately reports WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION (no EBUSY).
  {
    const wsReal = createTempWorkspace('pi-r13-7e-')
    t.after(wsReal.cleanup)
    const writer = createPiStorageAdapter({ ...wsReal, storageFormat: 'files' })
    t.after(() => writer.close())
    const reader = createPiStorageAdapter({ ...wsReal, storageFormat: 'files', readOnly: true })
    t.after(() => reader.close())

    const draftFile = path.join(wsReal.directory, 'draft.txt')
    const origUnlinkSync = fs.unlinkSync
    t.mock.method(fs, 'unlinkSync', target => {
      if (target === draftFile) {
        throw Object.assign(new Error('EIO: rollback unlink failed'), { code: 'EIO' })
      }
      return origUnlinkSync(target)
    })

    assert.throws(
      () => writer.blobs.tx(tx => {
        tx.writeBytes('draft.txt', Buffer.from('uncommitted-draft'))
        throw new Error('TRIGGER_ROLLBACK')
      }),
      err => err instanceof AggregateError,
    )
    t.mock.restoreAll()

    const tRealStart = Date.now()
    assert.throws(
      () => reader.blobs.exists('draft.txt'),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
    )
    assert.throws(
      () => reader.blobs.readBytes('draft.txt'),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
    )
    assert.ok(Date.now() - tRealStart < 150)
  }
})

// =============================================================================
// 3. Pi R13 #8 (P2) — SQLite preserves valid POSIX stream names containing `\`
//    across both read-only and writable reopens (including alongside `/` twin)
// =============================================================================

test('Pi R13 #8: SQLite preserves literal backslash POSIX stream names (finance\\weekly) and coexisting finance/weekly across read-only and writable reopens', t => {
  if (process.platform === 'win32') return

  // Part A: Stream-only DB (NO `files` rows) with ONLY `finance\weekly`
  {
    const ws = createTempWorkspace('pi-r13-8a-')
    t.after(ws.cleanup)

    const db = new WorkflowDatabase(ws.directory, 'fixture-stream-a', { create: true, platform: 'linux' })
    db.appendStream('finance\\weekly', 0, Buffer.from('bs-only-payload'))
    db.close()

    for (const readOnly of [true, false]) {
      const reopened = new WorkflowDatabase(ws.directory, 'fixture-stream-a', { readOnly, platform: 'linux' })
      try {
        assert.equal(
          reopened.readStream('finance\\weekly').toString(),
          'bs-only-payload',
          `readOnly=${readOnly}: literal backslash stream must NOT be reinterpreted as finance/weekly`,
        )
        assert.equal(
          reopened.readStream('finance/weekly').toString(),
          '',
          `readOnly=${readOnly}: slash sibling must remain empty`,
        )
      } finally {
        reopened.close()
      }
    }
  }

  // Part B: Stream-only DB with BOTH `finance\weekly` AND `finance/weekly` — ZERO WORKFLOW_STORAGE_KEY_COLLISION
  {
    const ws = createTempWorkspace('pi-r13-8b-')
    t.after(ws.cleanup)

    const db = new WorkflowDatabase(ws.directory, 'fixture-stream-b', { create: true, platform: 'darwin' })
    db.appendStream('finance\\weekly', 0, Buffer.from('backslash-stream'))
    db.appendStream('finance/weekly', 0, Buffer.from('slash-stream'))
    db.close()

    for (const readOnly of [true, false]) {
      const reopened = new WorkflowDatabase(ws.directory, 'fixture-stream-b', { readOnly, platform: 'darwin' })
      try {
        assert.equal(reopened.readStream('finance\\weekly').toString(), 'backslash-stream')
        assert.equal(reopened.readStream('finance/weekly').toString(), 'slash-stream')
        if (!readOnly) {
          reopened.appendStream('finance\\weekly', Buffer.byteLength('backslash-stream'), Buffer.from('-v2'))
          assert.equal(reopened.readStream('finance\\weekly').toString(), 'backslash-stream-v2')
        }
      } finally {
        reopened.close()
      }
    }
  }

  // Part C: Removed `files` entry leaving `state_history` series with `\` + `/` twin
  {
    const ws = createTempWorkspace('pi-r13-8c-')
    t.after(ws.cleanup)

    const db = new WorkflowDatabase(ws.directory, 'fixture-hist-c', { create: true, platform: 'linux' })
    db.put('finance\\weekly', 'v1-bs', { revision: 1 })
    db.remove('finance\\weekly')
    db.put('finance/weekly', 'v1-slash', { revision: 1 })
    db.close()

    for (const readOnly of [true, false]) {
      const reopened = new WorkflowDatabase(ws.directory, 'fixture-hist-c', { readOnly, platform: 'linux' })
      try {
        assert.equal(reopened.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('finance\\weekly').n, 1)
        assert.equal(reopened.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('finance/weekly').n, 1)
      } finally {
        reopened.close()
      }
    }
  }

  // Part D: Positive control — win32 still migrates/collides legacy backslash streams cleanly
  {
    const ws = createTempWorkspace('pi-r13-8d-')
    t.after(ws.cleanup)

    const db = new WorkflowDatabase(ws.directory, 'fixture-win-d', { create: true, platform: 'win32' })
    db.appendStream('finance/weekly', 0, Buffer.from('slash'))
    db.close()

    const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    raw.prepare("INSERT INTO streams(name, size) VALUES('finance\\weekly', 0)").run()
    raw.close()

    for (const readOnly of [true, false]) {
      assert.throws(
        () => new WorkflowDatabase(ws.directory, 'fixture-win-d', { readOnly, platform: 'win32' }),
        { code: 'WORKFLOW_STORAGE_KEY_COLLISION' },
      )
    }
  }
})

// =============================================================================
// 4. Pi R13 #9 (P2) — evidence.same() recognizes two Darwin case-insensitive
//    (and Unicode-normalizing) spellings of the same physical file in BOTH
//    workspace and ledger scopes while keeping case-sensitive siblings distinct
// =============================================================================

test('Pi R13 #9: evidence.same() treats Darwin case-insensitive spellings (Report.txt vs report.txt) with identical (dev, ino) as equal in workspace & ledger scopes while rejecting distinct CS siblings', async t => {
  if (process.platform === 'win32') return

  const ws = createTempWorkspace('pi-r13-9-')
  t.after(ws.cleanup)

  const wsReport = path.join(ws.projectRoot, 'Report.txt')
  const wsSubDir = path.join(ws.projectRoot, 'Sub')
  const wsSubReport = path.join(wsSubDir, 'Report.txt')
  const wsCafeNfc = path.join(ws.projectRoot, 'Caf\u00e9.txt')
  fs.writeFileSync(wsReport, 'workspace report\n', { mode: 0o600 })
  fs.mkdirSync(wsSubDir, { mode: 0o700 })
  fs.writeFileSync(wsSubReport, 'nested workspace report\n', { mode: 0o600 })
  fs.writeFileSync(wsCafeNfc, 'cafe report\n', { mode: 0o600 })

  const ledgerReport = path.join(ws.directory, 'Report.txt')
  const ledgerSubDir = path.join(ws.directory, 'Sub')
  const ledgerSubReport = path.join(ledgerSubDir, 'Report.txt')
  fs.writeFileSync(ledgerReport, 'ledger report\n', { mode: 0o600 })
  fs.mkdirSync(ledgerSubDir, { mode: 0o700 })
  fs.writeFileSync(ledgerSubReport, 'nested ledger report\n', { mode: 0o600 })

  // Helper simulating a case-insensitive + Unicode-normalizing Darwin APFS volume
  const mapDarwinCi = rawPath => {
    if (typeof rawPath !== 'string') return rawPath
    const mapUnder = (base, canonicalNames) => {
      if (!rawPath.startsWith(base + '/')) return null
      const rel = rawPath.slice(base.length + 1)
      const parts = rel.split('/')
      const mapped = parts.map(part => {
        const key = part.normalize('NFC').toLowerCase()
        return canonicalNames.get(key) ?? part
      })
      return base + '/' + mapped.join('/')
    }
    const table = new Map([
      ['report.txt', 'Report.txt'],
      ['sub', 'Sub'],
      ['caf\u00e9.txt', 'Caf\u00e9.txt'],
    ])
    return mapUnder(ws.projectRoot, table) ?? mapUnder(ws.directory, table) ?? rawPath
  }

  // Part A: Model where fs.realpathSync returns canonical on-disk spelling (F_GETPATH / realpathSync.native)
  // AND Part B: Model where fs.realpathSync preserves caller's spelling (Node.js JS realpathSync on macOS!)
  for (const realpathCanonicalizes of [true, false]) {
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const origRealpath = fs.realpathSync
    const origOpen = fs.openSync
    const origReaddir = fs.readdirSync

    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapDarwinCi(p), opts))
    t.mock.method(fs, 'statSync', (p, opts) => origStat(mapDarwinCi(p), opts))
    t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapDarwinCi(p), flags, mode))
    t.mock.method(fs, 'readdirSync', (p, opts) => origReaddir(mapDarwinCi(p), opts))
    const origRealpathNative = origRealpath.native
    const mockRealpath = (p, opts) => {
      const mapped = mapDarwinCi(p)
      const resolved = origRealpath(mapped, opts)
      return realpathCanonicalizes ? resolved : (typeof p === 'string' ? path.posix.resolve(p) : resolved)
    }
    t.mock.method(fs, 'realpathSync', mockRealpath)
    t.mock.method(origRealpath, 'native', (p, opts) => {
      const mapped = mapDarwinCi(p)
      const resolved = origRealpathNative(mapped, opts)
      return realpathCanonicalizes ? resolved : (typeof p === 'string' ? path.posix.resolve(p) : resolved)
    })

    const adapter = createPiStorageAdapter({
      ...ws,
      storageFormat: 'files',
      platform: 'darwin',
    })
    try {
      // Same (dev, ino) across both spellings
      const stUpper = fs.lstatSync(wsReport, { bigint: true })
      const stLower = fs.lstatSync(path.join(ws.projectRoot, 'report.txt'), { bigint: true })
      assert.equal(stUpper.dev, stLower.dev)
      assert.equal(stUpper.ino, stLower.ino)

      // Workspace scope: relative, absolute, nested, wrapped ref, and NFC/NFD
      assert.equal(adapter.evidence.same('workspace', 'Report.txt', 'report.txt'), true)
      assert.equal(adapter.evidence.same('workspace', 'report.txt', 'Report.txt'), true)
      assert.equal(
        adapter.evidence.same('workspace', wsReport, path.join(ws.projectRoot, 'report.txt')),
        true,
      )
      assert.equal(
        adapter.evidence.same('workspace', { kind: 'artifact', ref: 'Report.txt', sha256: sha256Hex('workspace report\n') }, 'report.txt'),
        true,
      )
      assert.equal(adapter.evidence.same('workspace', 'Sub/Report.txt', 'sub/report.txt'), true)
      assert.equal(adapter.evidence.same('workspace', 'Caf\u00e9.txt', 'Cafe\u0301.txt'), true)

      // Ledger scope (files mode): relative, absolute, nested
      assert.equal(adapter.evidence.same('ledger', 'Report.txt', 'report.txt'), true)
      assert.equal(adapter.evidence.same('ledger', 'report.txt', 'Report.txt'), true)
      assert.equal(
        adapter.evidence.same('ledger', ledgerReport, path.join(ws.directory, 'report.txt')),
        true,
      )
      assert.equal(adapter.evidence.same('ledger', 'Sub/Report.txt', 'sub/report.txt'), true)

      // Direct realProjectPath canonicalizes when realpath returns on-disk spelling
      if (realpathCanonicalizes) {
        assert.equal(
          realProjectPath(ws.projectRoot, path.join(ws.projectRoot, 'report.txt'), { directory: false, platform: 'darwin' }),
          wsReport,
        )
      }

      // Reserved ledger files accessed with mixed case MUST STILL return false!
      assert.equal(adapter.evidence.same('ledger', 'Dynamic-Context.json', 'dynamic-context.json'), false)
    } finally {
      await adapter.close()
      t.mock.restoreAll()
    }
  }

  // Part C: Case-SENSITIVE Darwin volume (two distinct files with different inodes) -> MUST return false!
  {
    const wsLower = path.join(ws.projectRoot, 'report.txt')
    const ledgerLower = path.join(ws.directory, 'report.txt')
    fs.writeFileSync(wsLower, 'different workspace file\n', { mode: 0o600 })
    fs.writeFileSync(ledgerLower, 'different ledger file\n', { mode: 0o600 })
    assert.notEqual(fs.lstatSync(wsReport).ino, fs.lstatSync(wsLower).ino)
    assert.notEqual(fs.lstatSync(ledgerReport).ino, fs.lstatSync(ledgerLower).ino)

    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files', platform: 'darwin' })
    try {
      assert.equal(adapter.evidence.same('workspace', 'Report.txt', 'report.txt'), false)
      assert.equal(adapter.evidence.same('ledger', 'Report.txt', 'report.txt'), false)
    } finally {
      await adapter.close()
    }
  }

  // Part D: SQLite virtual ledger blobs on Darwin stay distinct by exact SQLite key!
  {
    const wsSql = createTempWorkspace('pi-r13-9-sql-')
    t.after(wsSql.cleanup)

    const adapter = createPiStorageAdapter({ ...wsSql, storageFormat: 'sqlite', platform: 'darwin' })
    try {
      adapter.blobs.writeBytes('Report.txt', Buffer.from('upper'))
      adapter.blobs.writeBytes('report.txt', Buffer.from('lower'))
      assert.equal(adapter.evidence.same('ledger', 'Report.txt', 'report.txt'), false)
      assert.equal(adapter.evidence.same('ledger', 'Report.txt', 'Report.txt'), true)
    } finally {
      await adapter.close()
    }
  }
})

// =============================================================================
// 5. Pi R13 #10 (P2) — appendRecord() NEVER writes a foreign receipt into the
//    active Pi transcript (including across context switch) & sessionBranch()
//    strictly isolates branch selection by sessionId
// =============================================================================

test('Pi R13 #10: appendRecord() never writes foreign receipts into active or switched Pi transcript and sessionBranch() ignores foreign session receipts', async t => {
  const ws = createTempWorkspace('pi-r13-10-')
  t.after(ws.cleanup)

  const entriesA = []
  const entriesB = []
  const makeManager = (sid, entries) => ({
    getSessionId: () => sid,
    getEntries: () => entries,
    getBranch: () => entries,
    appendCustomEntry(customType, data) {
      entries.push({ id: `${sid}-e${entries.length + 1}`, parentId: entries.at(-1)?.id ?? null, type: 'custom', customType, data })
    },
  })

  const managerA = makeManager('session-A', entriesA)
  const managerB = makeManager('session-B', entriesB)
  let currentManager = managerA

  const ctx = {
    cwd: ws.projectRoot,
    hasUI: false,
    get sessionManager() { return currentManager },
    abort() {},
  }
  const pi = {
    getActiveTools: () => ['read', 'write'],
    appendEntry(customType, data) {
      currentManager.appendCustomEntry(customType, data)
    },
    sendMessage(msg) {
      currentManager.getEntries().push({ id: `msg-${currentManager.getEntries().length + 1}`, type: 'custom', ...msg })
    },
  }

  const servicesA = piSessionServices(pi, {}, () => ctx)
  const hostA = createPiHost({ ...ws, storageFormat: 'files' }, {
    ...servicesA,
    appendReceipt: receipt => servicesA.appendReceipt({ ...receipt, branch: 'tree:branch-A' }),
  })
  t.after(() => hostA.storage.close())

  // 1) With session A active, appendRecord('session-B', ...) MUST NOT append a receipt into A's transcript!
  hostA.session.appendRecord('session-B', 'command', { id: 'cmd-B', args: 'Foreign B task' })
  assert.equal(entriesA.length, 0, 'session A transcript MUST NOT receive a receipt for session B')
  assert.equal(hostA.session.listRecords('session-B', 'command').length, 1, 'session B SQLite record is still stored')

  // Direct servicesA.appendReceipt with foreign sessionId is ALSO rejected!
  servicesA.appendReceipt({ sessionId: 'session-B', branch: 'tree:branch-B', kind: 'command', seq: 99 })
  assert.equal(entriesA.length, 0, 'servicesA.appendReceipt MUST ignore foreign sessionId')

  // Same-session appendRecord('session-A', ...) DOES write A's receipt into A's transcript.
  hostA.session.appendRecord('session-A', 'command', { id: 'cmd-A', args: 'Own A task' })
  assert.equal(entriesA.length, 1)
  assert.equal(entriesA[0].customType, 'pi-unitflow:receipt')
  assert.equal(entriesA[0].data.sessionId, 'session-A')
  assert.equal(entriesA[0].data.branch, 'tree:branch-A')
  assert.equal(sessionBranch(managerA), 'tree:branch-A')
  assert.equal(sessionBranch(managerA, 'session-A'), 'tree:branch-A')
  assert.equal(sessionBranch(managerA, 'session-B'), null, 'sessionBranch(managerA, "session-B") MUST NOT return A branch key')

  // 2) Context-switch probe: switch live Pi context from A to B while hostA/servicesA are still bound to A.
  currentManager = managerB
  hostA.session.appendRecord('session-A', 'command', { id: 'cmd-A-after-switch', args: 'Stale A write' })
  hostA.session.appendRecord('session-B', 'command', { id: 'cmd-B-via-A', args: 'Wrong handle B write' })
  servicesA.appendReceipt({ sessionId: 'session-A', branch: 'tree:branch-A', kind: 'command', seq: 2 })
  await hostA.ui.publishText('session-A', 'Stale report from A', { stage: 'stale' })

  assert.equal(entriesB.length, 0, 'switched session B transcript MUST receive ZERO receipts or messages from service bound to A')
  assert.equal(sessionBranch(managerB), null)
  assert.equal(sessionBranch(managerB, 'session-B'), null)

  // 3) Even if B's transcript is contaminated with a foreign receipt carrying sessionId: 'session-A',
  //    sessionBranch(managerB) and sessionBranch(managerB, 'session-B') MUST ignore it!
  entriesB.push({
    id: 'contaminated-1',
    parentId: null,
    type: 'custom',
    customType: 'pi-unitflow:receipt',
    data: { sessionId: 'session-A', branch: 'tree:branch-A', kind: 'command', seq: 1 },
  })
  assert.equal(sessionBranch(managerB), null, 'sessionBranch(managerB) MUST NOT select session A branch key')
  assert.equal(sessionBranch(managerB, 'session-B'), null)

  // Once session B has its own receipt, sessionBranch(managerB) selects ONLY session B's branch key.
  entriesB.push({
    id: 'own-b-1',
    parentId: 'contaminated-1',
    type: 'custom',
    customType: 'pi-unitflow:receipt',
    data: { sessionId: 'session-B', branch: 'tree:branch-B', kind: 'command', seq: 1 },
  })
  assert.equal(sessionBranch(managerB), 'tree:branch-B')
  assert.equal(sessionBranch(managerB, 'session-B'), 'tree:branch-B')
})

// =============================================================================
// 6. Pi R13 #11 (P2) — Pre-activation history excludes the activation command
//    and all messages after it (both via host.session.history(sid, commandId)
//    and via Core's preActivationHistory())
// =============================================================================

test('Pi R13 #11: pre-activation history excludes activation command cmd-A and later assistant/user messages in Core preActivationHistory() and session.history(sid, commandId)', async t => {
  const ws = createTempWorkspace('pi-r13-11-')
  t.after(ws.cleanup)

  const entries = [
    { id: 'u-before', type: 'message', message: { role: 'user', content: 'Pre-activation user requirement' } },
    {
      id: 't-cmd-a',
      type: 'custom',
      customType: 'pi-unitflow:task',
      data: { commandId: 'cmd-A', content: [{ type: 'text', text: 'Activate workflow A' }] },
    },
    { id: 'a-after', type: 'message', message: { role: 'assistant', content: [{ type: 'text', text: 'Post-activation assistant reply' }] } },
    { id: 'u-after', type: 'message', message: { role: 'user', content: 'Post-activation follow-up' } },
  ]
  const manager = {
    getSessionId: () => 'sess-preact',
    getEntries: () => entries,
    getBranch: () => entries,
  }
  const ctx = { cwd: ws.projectRoot, sessionManager: manager, abort() {} }
  const host = createPiHost(
    { ...ws, storageFormat: 'files' },
    piSessionServices({ getActiveTools: () => ['read'] }, {}, () => ctx),
  )
  t.after(() => host.storage.close())

  // 1) Direct historyRows() emits command/run metadata so Core preActivationHistory() finds cmd-A cutoff!
  const directRows = historyRows(manager)
  const fromDirect = preActivationHistory(directRows, 'cmd-A')
  assert.deepEqual(
    fromDirect.records.map(r => ({ kind: r.kind, text: r.text })),
    [{ kind: 'user', text: 'Pre-activation user requirement' }],
    'preActivationHistory(historyRows(manager), "cmd-A") MUST return ONLY messages strictly before cmd-A',
  )

  // 2) host.session.history('sess-preact', 'cmd-A') honors commandId directly (root-entry.mjs path)
  const slicedHistory = host.session.history('sess-preact', 'cmd-A')
  assert.equal(slicedHistory.length, 1)
  assert.equal(slicedHistory[0].text, 'Pre-activation user requirement')

  // 3) Core preparePlanningHistory path: preActivationHistory(host.session.history(sid, commandId), commandId)
  const fromAdapterWithCmd = preActivationHistory(slicedHistory, 'cmd-A')
  assert.deepEqual(
    fromAdapterWithCmd.records.map(r => ({ kind: r.kind, text: r.text })),
    [{ kind: 'user', text: 'Pre-activation user requirement' }],
  )

  // 4) Even without passing commandId to history(), Core preActivationHistory(host.session.history(sid), 'cmd-A')
  //    MUST STILL cut off at cmd-A and exclude cmd-A and later assistant/user messages!
  const fullHistory = host.session.history('sess-preact')
  const fromAdapterWithoutCmd = preActivationHistory(fullHistory, 'cmd-A')
  assert.deepEqual(
    fromAdapterWithoutCmd.records.map(r => ({ kind: r.kind, text: r.text })),
    [{ kind: 'user', text: 'Pre-activation user requirement' }],
  )

  // 5) userMessages() still includes the slash task row with top-level string `text`
  const userMsgs = host.session.userMessages('sess-preact')
  assert.deepEqual(
    userMsgs.map(r => r.text),
    ['Pre-activation user requirement', 'Activate workflow A', 'Post-activation follow-up'],
  )

  // 6) Edge case: activation command at index 0 (no messages before cmd-first) -> empty pre-activation history!
  const firstOnlyEntries = [
    {
      id: 't-first',
      type: 'custom',
      customType: 'pi-unitflow:task',
      data: { commandId: 'cmd-first', content: [{ type: 'text', text: 'First command' }] },
    },
    { id: 'a-late', type: 'message', message: { role: 'assistant', content: [{ type: 'text', text: 'Later reply' }] } },
  ]
  const firstMgr = {
    getSessionId: () => 'sess-first',
    getEntries: () => firstOnlyEntries,
    getBranch: () => firstOnlyEntries,
  }
  const portsFirst = createSessionPorts(
    { directory: ws.directory },
    piSessionServices({ getActiveTools: () => ['read'] }, {}, () => ({ cwd: ws.projectRoot, sessionManager: firstMgr, abort() {} })),
  )
  t.after(() => portsFirst.close())
  assert.deepEqual(portsFirst.session.history('sess-first', 'cmd-first'), [])
  assert.deepEqual(preActivationHistory(portsFirst.session.history('sess-first', 'cmd-first'), 'cmd-first').records, [])
  assert.deepEqual(preActivationHistory(portsFirst.session.history('sess-first'), 'cmd-first').records, [])
})

// =============================================================================
// 7. DSH R14 #6 Addendum — ESTALE during backupWorkflow() verification or
//    segment reuse MUST propagate as ESTALE (never WORKFLOW_BACKUP_BLOCK_CHANGED
//    and never silently rewriting/deleting a healthy existing segment)
// =============================================================================

test('DSH R14 #6: ESTALE during backupWorkflow() segment verification or reuse propagates ESTALE without rewriting/deleting healthy segments', t => {
  const ws = createTempWorkspace('pi-r13-dsh14-6-')
  t.after(ws.cleanup)

  const db = new WorkflowDatabase(ws.directory, 'fixture-backup-estale', { create: true })
  t.after(() => db.close())

  db.put('doc/one.txt', 'alpha-'.repeat(4000), { revision: 1 })
  const gen1 = backupWorkflow(db)
  assert.equal(gen1.retained, 1)

  const recoveryDir = path.join(ws.directory, 'recovery')
  const manifestPath = path.join(recoveryDir, 'manifest.json')
  const manifestBefore = fs.readFileSync(manifestPath, 'utf8')
  const partsBefore = fs.readdirSync(recoveryDir).filter(f => f.startsWith('part-')).sort()
  assert.equal(partsBefore.length, 1)
  const originalPartPath = path.join(recoveryDir, partsBefore[0])
  const originalPartStat = fs.lstatSync(originalPartPath, { bigint: true })

  // Part A: Inject ESTALE while reusing an existing healthy segment during a second backupWorkflow()
  {
    const origOpenSync = fs.openSync
    let injected = false
    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      if (!injected && String(target) === originalPartPath) {
        injected = true
        throw Object.assign(new Error(`ESTALE: stale NFS handle '${target}'`), { code: 'ESTALE' })
      }
      return origOpenSync(target, flags, mode)
    })

    assert.throws(
      () => backupWorkflow(db),
      { code: 'ESTALE' },
      'ESTALE during segment reuse MUST propagate ESTALE (never rewrite/replace segment or throw WORKFLOW_BACKUP_BLOCK_CHANGED)',
    )
    t.mock.restoreAll()
    assert.equal(injected, true)

    // Original healthy segment and manifest MUST remain untouched!
    assert.deepEqual(fs.readdirSync(recoveryDir).filter(f => f.startsWith('part-')).sort(), partsBefore)
    const afterStat = fs.lstatSync(originalPartPath, { bigint: true })
    assert.equal(afterStat.dev, originalPartStat.dev)
    assert.equal(afterStat.ino, originalPartStat.ino)
    assert.equal(fs.readFileSync(manifestPath, 'utf8'), manifestBefore)
  }

  // Part B: Mutate DB and inject ESTALE while verifying the prior healthy generation's segment
  {
    db.put('doc/two.txt', 'beta-'.repeat(4000), { revision: 1 })
    const origReadSync = fs.readSync
    let readHits = 0
    let injected = false
    t.mock.method(fs, 'readSync', (fd, buffer, offset, length, position) => {
      const st = fs.fstatSync(fd, { bigint: true })
      if (st.dev === originalPartStat.dev && st.ino === originalPartStat.ino) {
        readHits++
        // Let block reuse/base checks run or fail directly on verification read of original part
        if (!injected && readHits >= 2) {
          injected = true
          throw Object.assign(new Error('ESTALE: stale NFS handle during verify'), { code: 'ESTALE' })
        }
      }
      return origReadSync(fd, buffer, offset, length, position)
    })

    assert.throws(
      () => backupWorkflow(db),
      { code: 'ESTALE' },
      'ESTALE during healthy segment verification MUST propagate ESTALE (never WORKFLOW_BACKUP_BLOCK_CHANGED or prior eviction)',
    )
    t.mock.restoreAll()
    assert.equal(injected, true)

    // Healthy original segment & manifest STILL untouched, no orphan parts leaked!
    assert.deepEqual(fs.readdirSync(recoveryDir).filter(f => f.startsWith('part-')).sort(), partsBefore)
    assert.equal(fs.readFileSync(manifestPath, 'utf8'), manifestBefore)
  }

  // Part C: Once ESTALE clears, backupWorkflow() succeeds cleanly and retains BOTH generations!
  const gen2 = backupWorkflow(db)
  assert.equal(gen2.retained, 2)
})
