// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 16 Storage, Graph, SQLite,
 * Extension, Session & Tools Fixes (#1 P1, #2 P1, #4 P2, #6 P2, #7 P2, #8 P2,
 * #12 P2) + DSH Round 16 Addendum (#5 P1, #8 P2).
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'

import { digest } from 'unitflow-core/graph'
import { PLANNING_HISTORY_RECORD, preActivationHistory } from 'unitflow-core/engine/runtime/planning-history.mjs'
import { BLOBS_TX_EPOCH_FILE, readBlobsTxEpoch } from '../platform/store.mjs'
import { WorkflowDatabase } from '../adapter/workflow-database.mjs'
import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createSessionPorts, piSessionServices } from '../adapter/session-adapter.mjs'
import { createTools } from '../adapter/tools-adapter.mjs'
import { createWorkspace } from '../adapter/workspace.mjs'
import { install } from '../adapter/extension.mjs'
import { startMockSseServer } from './fixtures.mjs'

function createTempWorkspace(prefix = 'pi-r16-') {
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
// 1. Pi R16 #1 (P1) — beginBlobsTxEpoch() rollback failure attaches
//    strandedEpochToken so restore(), FileGraphStore.#commit(), and PiBlobStore
//    keep .blobs-tx.lock held with a pending repair callback
// =============================================================================

test('Pi R16 #1 (P1): beginBlobsTxEpoch post-rename syncDirectory + rollback failure retains .blobs-tx.lock with pending rollbackStrandedBeginEpoch across restore(), compareAndSwap(), and PiBlobStore', { skip: process.platform === 'win32' ? 'POSIX directory fsync (syncDirectory) is a documented no-op on Win32 (MoveFileExW WRITE_THROUGH)' : false }, async t => {
  // Part A: TrackedGraphStore.restore() -> close() and retry recovery
  for (const recoverVia of ['close', 'retry']) {
    const ws = createTempWorkspace(`pi-r16-1a-${recoverVia}-`)
    t.after(ws.cleanup)

    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const ro = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
    t.after(async () => {
      await ro.close()
      try { await adapter.close() } catch {}
    })

    const ledger = adapter.openLedger({ validate: validateGraph, validateUpdate: validateGraphUpdate, codec: null })
    ledger.compareAndSwap(0, () => makeGraphDoc(1))
    const prevEpoch = readBlobsTxEpoch(ws.directory)
    assert.equal(prevEpoch?.seq, 2, 'precondition: clean even epoch seq=2')

    const expectedWitnessChecksum = ledger.recoveryPlan().expectedWitnessChecksum
    fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), '{corrupted', { mode: 0o600 })

    const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
    const blobsSentinel = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExistsSync = fs.existsSync
    const origOpenSync = fs.openSync
    const origFsyncSync = fs.fsyncSync
    const origRenameSync = fs.renameSync

    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    const dirFds = new Set()
    let oddRenamed = false
    let failSyncAfterOdd = true
    let failRollbackRenameCount = 2

    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpenSync(target, flags, mode)
      if (String(target) === ws.directory && (flags & fs.constants.O_DIRECTORY)) {
        dirFds.add(fd)
      }
      return fd
    })
    t.mock.method(fs, 'renameSync', (from, to) => {
      if (to === epochPath) {
        if (!oddRenamed) {
          oddRenamed = true
          return origRenameSync(from, to)
        }
        if (failRollbackRenameCount > 0) {
          failRollbackRenameCount--
          throw Object.assign(new Error('EIO: rollback rename to prevEven failed'), { code: 'EIO' })
        }
      }
      return origRenameSync(from, to)
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (oddRenamed && failSyncAfterOdd && dirFds.has(fd)) {
        failSyncAfterOdd = false
        throw Object.assign(new Error('EIO: syncDirectory after odd epoch rename failed'), { code: 'EIO' })
      }
      return origFsyncSync(fd)
    })

    let thrown = null
    try {
      ledger.restore(expectedWitnessChecksum)
    } catch (error) {
      thrown = error
    }
    assert.equal(thrown?.code, 'EIO')
    assert.ok(thrown?.strandedEpochToken, 'beginBlobsTxEpoch rollback failure MUST attach strandedEpochToken')
    assert.equal(thrown.strandedEpochToken.seq, 3)
    assert.equal(thrown.strandedEpochToken.finished, false)

    // CRITICAL: .blobs-tx.lock MUST remain held while epoch seq=3 is stranded on disk!
    assert.equal(fs.existsSync(blobsSentinel), true, '.blobs-tx.lock MUST remain held when beginBlobsTxEpoch rollback fails')
    assert.equal(readBlobsTxEpoch(ws.directory)?.seq, 3)
    assert.equal(adapter._hasUnclosedResources(), true)
    assert.throws(() => ro.blobs.list(''), { code: 'EBUSY' })

    // While rollback fault still persists (failRollbackRenameCount=1), close() MUST fail and keep lock held!
    await assert.rejects(() => adapter.close(), { code: 'EIO' })
    assert.equal(fs.existsSync(blobsSentinel), true)
    assert.equal(readBlobsTxEpoch(ws.directory)?.seq, 3)
    assert.equal(adapter._hasUnclosedResources(), true)

    // Both faults now cleared!
    assert.equal(failRollbackRenameCount, 0)
    if (recoverVia === 'close') {
      await adapter.close()
      assert.equal(adapter._hasUnclosedResources(), false)
      assert.equal(fs.existsSync(blobsSentinel), false)
      const restoredEpoch = readBlobsTxEpoch(ws.directory)
      assert.equal(restoredEpoch?.seq, 2, 'close() MUST restore exact prior even epoch seq=2')
      assert.equal(restoredEpoch?.txId, prevEpoch.txId)
      assert.deepEqual(ro.blobs.list(''), [])
    } else {
      // Retry restore() on the same adapter drains rollback -> seq=2 -> runs fresh restore cleanly to seq=4!
      const res = ledger.restore(expectedWitnessChecksum)
      assert.equal(res.restored, true)
      assert.equal(res.revision, 1)
      assert.equal(readBlobsTxEpoch(ws.directory)?.seq, 4)
      assert.equal(fs.existsSync(blobsSentinel), false)
      assert.equal(adapter._hasUnclosedResources(), false)
      await adapter.close()
    }

    t.mock.restoreAll()
  }

  // Part B: FileGraphStore.#commit() (ledger.compareAndSwap)
  {
    const ws = createTempWorkspace('pi-r16-1b-cas-')
    t.after(ws.cleanup)

    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const ro = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
    t.after(async () => {
      await ro.close()
      try { await adapter.close() } catch {}
    })

    const ledger = adapter.openLedger({ validate: validateGraph, validateUpdate: validateGraphUpdate, codec: null })
    ledger.compareAndSwap(0, () => makeGraphDoc(1))
    const prevEpoch = readBlobsTxEpoch(ws.directory)
    assert.equal(prevEpoch?.seq, 2)

    const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
    const blobsSentinel = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExistsSync = fs.existsSync
    const origOpenSync = fs.openSync
    const origFsyncSync = fs.fsyncSync
    const origRenameSync = fs.renameSync

    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    const dirFds = new Set()
    let oddRenamed = false
    let failSyncAfterOdd = true
    let failRollbackRename = true

    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpenSync(target, flags, mode)
      if (String(target) === ws.directory && (flags & fs.constants.O_DIRECTORY)) {
        dirFds.add(fd)
      }
      return fd
    })
    t.mock.method(fs, 'renameSync', (from, to) => {
      if (to === epochPath) {
        if (!oddRenamed) {
          oddRenamed = true
          return origRenameSync(from, to)
        }
        if (failRollbackRename) {
          failRollbackRename = false
          throw Object.assign(new Error('EIO: CAS begin rollback rename failed'), { code: 'EIO' })
        }
      }
      return origRenameSync(from, to)
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (oddRenamed && failSyncAfterOdd && dirFds.has(fd)) {
        failSyncAfterOdd = false
        throw Object.assign(new Error('EIO: CAS syncDirectory after odd epoch rename failed'), { code: 'EIO' })
      }
      return origFsyncSync(fd)
    })

    assert.throws(() => ledger.compareAndSwap(1, () => makeGraphDoc(2)), { code: 'EIO' })
    assert.equal(fs.existsSync(blobsSentinel), true)
    assert.equal(readBlobsTxEpoch(ws.directory)?.seq, 3)
    assert.equal(adapter._hasUnclosedResources(), true)
    assert.throws(() => ro.blobs.list(''), { code: 'EBUSY' })

    // Faults cleared -> next CAS drains pending rollback (restoring seq=2) and commits rev-2 (seq=4)!
    const committed = ledger.compareAndSwap(1, () => makeGraphDoc(2))
    assert.equal(committed.revision, 2)
    assert.equal(readBlobsTxEpoch(ws.directory)?.seq, 4)
    assert.equal(fs.existsSync(blobsSentinel), false)
    assert.equal(adapter._hasUnclosedResources(), false)
    await adapter.close()

    t.mock.restoreAll()
  }

  // Part C: PiBlobStore.writeBytes() (prior even seq=2) and PiBlobStore.tx() (prior null epoch)
  {
    const ws = createTempWorkspace('pi-r16-1c-blobs-')
    t.after(ws.cleanup)

    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const ro = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
    t.after(async () => {
      await ro.close()
      try { await adapter.close() } catch {}
    })

    adapter.blobs.writeBytes('seed.txt', Buffer.from('v1'))
    const prevEpoch = readBlobsTxEpoch(ws.directory)
    assert.equal(prevEpoch?.seq, 2)

    const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
    const blobsSentinel = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExistsSync = fs.existsSync
    const origOpenSync = fs.openSync
    const origFsyncSync = fs.fsyncSync
    const origRenameSync = fs.renameSync

    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    const dirFds = new Set()
    let oddRenamed = false
    let failSyncAfterOdd = true
    let failRollbackRename = true

    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpenSync(target, flags, mode)
      if (String(target) === ws.directory && (flags & fs.constants.O_DIRECTORY)) {
        dirFds.add(fd)
      }
      return fd
    })
    t.mock.method(fs, 'renameSync', (from, to) => {
      if (to === epochPath) {
        if (!oddRenamed) {
          oddRenamed = true
          return origRenameSync(from, to)
        }
        if (failRollbackRename) {
          failRollbackRename = false
          throw Object.assign(new Error('EIO: blobs begin rollback rename failed'), { code: 'EIO' })
        }
      }
      return origRenameSync(from, to)
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (oddRenamed && failSyncAfterOdd && dirFds.has(fd)) {
        failSyncAfterOdd = false
        throw Object.assign(new Error('EIO: blobs syncDirectory after odd epoch rename failed'), { code: 'EIO' })
      }
      return origFsyncSync(fd)
    })

    assert.throws(() => adapter.blobs.writeBytes('next.txt', Buffer.from('v2')), { code: 'EIO' })
    assert.equal(fs.existsSync(blobsSentinel), true)
    assert.equal(readBlobsTxEpoch(ws.directory)?.seq, 3)
    assert.equal(adapter._hasUnclosedResources(), true)
    assert.throws(() => ro.blobs.list(''), { code: 'EBUSY' })

    // Faults cleared -> adapter.close() restores exact seq=2 and releases lock!
    await adapter.close()
    assert.equal(adapter._hasUnclosedResources(), false)
    assert.equal(fs.existsSync(blobsSentinel), false)
    const restoredEpoch = readBlobsTxEpoch(ws.directory)
    assert.equal(restoredEpoch?.seq, 2)
    assert.equal(restoredEpoch?.txId, prevEpoch.txId)
    assert.equal(ro.blobs.readText('seed.txt'), 'v1')
    assert.equal(ro.blobs.exists('next.txt'), false)

    t.mock.restoreAll()
  }

  // Part C2: PiBlobStore.tx() with NO prior epoch (null) -> rollback unlink EIO -> close() unlinks back to null
  {
    const ws = createTempWorkspace('pi-r16-1c2-txnull-')
    t.after(ws.cleanup)

    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    const ro = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
    t.after(async () => {
      await ro.close()
      try { await adapter.close() } catch {}
    })

    assert.equal(readBlobsTxEpoch(ws.directory), null)
    const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
    const blobsSentinel = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExistsSync = fs.existsSync
    const origOpenSync = fs.openSync
    const origFsyncSync = fs.fsyncSync
    const origRenameSync = fs.renameSync
    const origUnlinkSync = fs.unlinkSync

    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    const dirFds = new Set()
    let oddRenamed = false
    let failSyncAfterOdd = true
    let failRollbackUnlink = true

    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpenSync(target, flags, mode)
      if (String(target) === ws.directory && (flags & fs.constants.O_DIRECTORY)) {
        dirFds.add(fd)
      }
      return fd
    })
    t.mock.method(fs, 'renameSync', (from, to) => {
      if (to === epochPath && !oddRenamed) {
        oddRenamed = true
      }
      return origRenameSync(from, to)
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (oddRenamed && failSyncAfterOdd && dirFds.has(fd)) {
        failSyncAfterOdd = false
        throw Object.assign(new Error('EIO: tx syncDirectory after odd epoch rename failed'), { code: 'EIO' })
      }
      return origFsyncSync(fd)
    })
    t.mock.method(fs, 'unlinkSync', target => {
      if (target === epochPath && failRollbackUnlink) {
        failRollbackUnlink = false
        throw Object.assign(new Error('EIO: tx rollback unlink failed'), { code: 'EIO' })
      }
      return origUnlinkSync(target)
    })

    assert.throws(() => adapter.blobs.tx(() => {
      adapter.blobs.writeBytes('first.txt', Buffer.from('abc'))
    }), { code: 'EIO' })
    assert.equal(fs.existsSync(blobsSentinel), true)
    assert.equal(readBlobsTxEpoch(ws.directory)?.seq, 1)
    assert.equal(adapter._hasUnclosedResources(), true)
    assert.throws(() => ro.blobs.list(''), { code: 'EBUSY' })

    // Faults cleared -> close() restores epoch back to absent (null) and releases lock!
    await adapter.close()
    assert.equal(adapter._hasUnclosedResources(), false)
    assert.equal(fs.existsSync(blobsSentinel), false)
    assert.equal(readBlobsTxEpoch(ws.directory), null)
    assert.deepEqual(ro.blobs.list(''), [])

    t.mock.restoreAll()
  }
})

// =============================================================================
// 2. Pi R16 #2 (P1) — Already-open read-only SQLite reader dynamically detects
//    newly created blob_tombstones table
// =============================================================================

test('Pi R16 #2 (P1): already-open read-only SQLite reader dynamically detects newly created blob_tombstones table and hides tombstoned physical shadows', async t => {
  const ws = createTempWorkspace('pi-r16-2-')
  t.after(ws.cleanup)

  // Create SQLite storage with 'memo.txt' in both SQLite and as a physical shadow on disk
  const seed = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  seed.blobs.writeBytes('memo.txt', Buffer.from('secret-memo'))
  await seed.close()

  const memoDiskPath = path.join(ws.directory, 'memo.txt')
  fs.writeFileSync(memoDiskPath, 'secret-memo', { mode: 0o600 })

  // Drop blob_tombstones to simulate an older SQLite DB opened before tombstones existed
  const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
  raw.exec('DROP TABLE blob_tombstones')
  raw.close()

  // Open read-only adapter BEFORE blob_tombstones table exists!
  const ro = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly: true })
  let writer = null
  try {
    assert.equal(ro._storage.db.hasTombstonesTable, false, 'precondition: older DB lacks blob_tombstones')
    assert.equal(ro.blobs.exists('memo.txt'), true)
    const shaMemo = createHash('sha256').update('secret-memo').digest('hex')
    const proof = ro.evidence.verify('ledger', { ref: 'memo.txt', sha256: shaMemo })
    assert.equal(proof.sha256, shaMemo)
    const beforeCurrent = ro.evidence.current('ledger', { ref: 'memo.txt', sha256: shaMemo })
    assert.equal(beforeCurrent.status, 'UNCHANGED')

    // Now a writer opens writable (creating blob_tombstones) and deletes 'memo.txt',
    // hitting EBUSY on physical unlink so the physical shadow stays on disk!
    writer = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })

    const origUnlinkSync = fs.unlinkSync
    t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(memoDiskPath)) {
        throw Object.assign(new Error('EBUSY: physical shadow locked'), { code: 'EBUSY' })
      }
      return origUnlinkSync(target)
    })
    assert.throws(() => writer.blobs.delete('memo.txt'), { code: 'EBUSY' })
    t.mock.restoreAll()

    // Physical shadow is STILL on disk, while tombstone was committed in SQLite!
    assert.equal(fs.existsSync(memoDiskPath), true, 'precondition: physical shadow survived EBUSY unlink')

    // Already-open read-only adapter (NEVER reopened!) MUST dynamically detect blob_tombstones!
    assert.equal(ro.blobs.exists('memo.txt'), false, 'open read-only reader MUST see newly created tombstone -> exists() === false')
    assert.deepEqual(ro.blobs.list(''), [], 'open read-only reader MUST hide tombstoned shadow from list()')
    assert.throws(() => ro.blobs.readText('memo.txt'), { code: 'ENOENT' })
    const afterCurrent = ro.evidence.current('ledger', { ref: 'memo.txt', sha256: shaMemo })
    assert.equal(afterCurrent.status, 'MISSING', 'open read-only evidence.current() MUST report MISSING')
    assert.equal(ro._storage.db.hasTombstonesTable, true)
  } finally {
    t.mock.restoreAll()
    await writer?.close()
    await ro.close()
  }
})

// =============================================================================
// 3. Pi R16 #4 (P2) — Extension shutdown must NOT discard current when
//    engine.close() fails
// =============================================================================

test('Pi R16 #4 (P2): extension shutdown retains current when engine.close() fails with EIO so retry shutdown or next command drains pending .owner lease cleanly', async t => {
  for (const mode of ['retry-shutdown', 'next-command']) {
    const ws = createTempWorkspace(`pi-r16-4-${mode}-`)
    const server = await startMockSseServer(() => ({ text: 'Waiting for plan.' }))
    t.after(async () => { await server.close(); ws.cleanup() })

    const sid = `sess-r16-4-${mode}`
    const hooks = new Map()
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
      getBranch: () => entries,
    }
    const ctx = {
      cwd: ws.projectRoot,
      sessionManager: manager,
      hasUI: true,
      ui: {
        select: (_q, labels) => labels[0],
        notify() {},
        setWidget() {},
        setStatus() {},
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
      registerTool() {},
      registerCommand: (name, def) => commands.set(name, def),
      getActiveTools: () => ['read', 'write', 'edit', 'bash'],
      appendEntry: (customType, data) => append({ type: 'custom', customType, data }),
      sendMessage() {},
    }

    await install(
      pi,
      { VERSION: '1.10.0', getAgentDir: () => ws.storageRoot },
      { config: { storageRoot: ws.storageRoot, storageFormat: 'files' } },
    )
    t.after(() => hooks.get('session_shutdown')?.({}, ctx))

    const workflowDir = path.join(ws.storageRoot, digest(ws.projectRoot), digest(sid))
    const blobsOwner = path.join(workflowDir, '.blobs-tx.lock.owner')
    const origExistsSync = fs.existsSync
    const origUnlinkSync = fs.unlinkSync

    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    // First command succeeds and leaves current open.
    await commands.get('task-graph').handler('status', ctx)

    // Inject EIO on .blobs-tx.lock.owner unlink during next operation + first 2 shutdown attempts:
    // 1st EIO fails release() inside command (recording .blobs-tx.lock in pendingLeaseReleases)
    // 2nd EIO fails 1st session_shutdown()
    // 3rd EIO fails 2nd session_shutdown() (only in retry-shutdown mode)
    let failOwnerUnlinkCount = mode === 'retry-shutdown' ? 3 : 2
    t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(blobsOwner) && failOwnerUnlinkCount > 0) {
        failOwnerUnlinkCount--
        throw Object.assign(new Error('EIO: .blobs-tx.lock.owner unlink failed'), { code: 'EIO' })
      }
      return origUnlinkSync(target)
    })

    // Trigger a read/status that acquires & fails to release .blobs-tx.lock.owner (records pending lease)
    await assert.rejects(() => commands.get('task-graph').handler('status', ctx), { code: 'EIO' })
    assert.equal(fs.existsSync(blobsOwner), true, 'precondition: .blobs-tx.lock.owner remains held in pendingLeaseReleases')

    // 1st shutdown fails with EIO -> MUST NOT discard `current`!
    await assert.rejects(() => hooks.get('session_shutdown')({}, ctx), { code: 'EIO' })
    assert.equal(fs.existsSync(blobsOwner), true, '.owner MUST remain on disk after failed shutdown')

    if (mode === 'retry-shutdown') {
      // 2nd shutdown while EIO STILL active -> MUST STILL retry & reject with EIO (NOT return undefined!)
      await assert.rejects(() => hooks.get('session_shutdown')({}, ctx), { code: 'EIO' })
      assert.equal(fs.existsSync(blobsOwner), true)

      // EIO cleared -> 3rd shutdown retries storage.close(), unlinks .owner, and clears current!
      assert.equal(failOwnerUnlinkCount, 0)
      await hooks.get('session_shutdown')({}, ctx)
      assert.equal(fs.existsSync(blobsOwner), false, 'retry shutdown MUST unlink .owner')

      // Next command opens cleanly with ZERO EBUSY!
      await commands.get('task-graph').handler('status', ctx)
    } else {
      // EIO cleared -> running next command directly drains failed shutdown first, unlinks .owner, and succeeds!
      assert.equal(failOwnerUnlinkCount, 0)
      await commands.get('task-graph').handler('status', ctx)
      assert.equal(fs.existsSync(blobsOwner), false)
    }

    t.mock.restoreAll()
  }
})

// =============================================================================
// 4. Pi R16 #6 (P2) — Monotonic legacy_paths_migrated generation counter
// =============================================================================

test('Pi R16 #6 (P2): monotonic legacy_paths_migrated generation lets new Windows read-only opener map subsequent Linux backslash rows AND auto-invalidate when a writer bumps gen 1 -> 2 -> 3', t => {
  const ws = createTempWorkspace('pi-r16-6-')
  t.after(ws.cleanup)

  // Step 1: Write 'one\memo' in Linux mode
  let db = new WorkflowDatabase(ws.directory, 'fixture-r16-6', { create: true, platform: 'linux' })
  db.put('one\\memo', 'v1', { revision: 1 })
  db.close()

  // Step 2: Reopen writable in Windows mode -> migrates 'one\memo' -> 'one/memo', stamps gen='1'
  db = new WorkflowDatabase(ws.directory, 'fixture-r16-6', { readOnly: false, platform: 'win32' })
  assert.equal(db.read('one/memo').toString(), 'v1')
  assert.equal(db.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value, '1')
  db.close()

  // Step 3: Reopen writable in Linux mode -> write 'two\memo' (gen is still '1')
  db = new WorkflowDatabase(ws.directory, 'fixture-r16-6', { readOnly: false, platform: 'linux' })
  db.put('two\\memo', 'v2', { revision: 1 })
  db.close()

  // Step 4: Reopen READ-ONLY in Windows mode -> MUST map 'two\memo' -> 'two/memo' using gen='1' guard!
  const ro1 = new WorkflowDatabase(ws.directory, 'fixture-r16-6', { readOnly: true, platform: 'win32' })
  let winW1 = null
  let linW = null
  let ro2 = null
  let winW2 = null
  try {
    assert.equal(ro1.read('one/memo').toString(), 'v1')
    assert.equal(ro1.read('two/memo').toString(), 'v2', 'Windows read-only opener at gen=1 MUST map newly added two\\memo -> two/memo')
    assert.deepEqual(ro1.list('two'), ['memo'])

    // Step 5: Concurrent Windows writer migrates 'two\memo' -> 'two/memo' and bumps gen '1' -> '2'!
    winW1 = new WorkflowDatabase(ws.directory, 'fixture-r16-6', { readOnly: false, platform: 'win32' })
    assert.equal(winW1.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value, '2')
    assert.equal(winW1.read('two/memo').toString(), 'v2')
    winW1.close()
    winW1 = null

    // Step 6: Linux writer removes 'two/memo', writes fresh literal 'two\memo' -> 'v2-posix',
    // and writes a third backslash file 'three\memo' -> 'v3'
    linW = new WorkflowDatabase(ws.directory, 'fixture-r16-6', { readOnly: false, platform: 'linux' })
    linW.remove('two/memo')
    linW.put('two\\memo', 'v2-posix')
    linW.put('three\\memo', 'v3', { revision: 1 })
    linW.close()
    linW = null

    // Still-open ro1 (captured gen='1') MUST have auto-invalidated its stale key_map!
    assert.equal(ro1.info('two/memo'), undefined, 'ro1 MUST auto-invalidate stale gen=1 key_map after writer bumped gen -> 2')

    // Step 7: Brand-new Windows read-only opener ro2 (captured gen='2') maps new 'two\memo' & 'three\memo'
    ro2 = new WorkflowDatabase(ws.directory, 'fixture-r16-6', { readOnly: true, platform: 'win32' })
    assert.equal(ro2.read('two/memo').toString(), 'v2-posix')
    assert.equal(ro2.read('three/memo').toString(), 'v3')

    // Windows writer bumps gen '2' -> '3'
    winW2 = new WorkflowDatabase(ws.directory, 'fixture-r16-6', { readOnly: false, platform: 'win32' })
    assert.equal(winW2.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value, '3')
    assert.equal(winW2.read('three/memo').toString(), 'v3')
    winW2.close()
    winW2 = null
  } finally {
    winW2?.close()
    ro2?.close()
    linW?.close()
    winW1?.close()
    ro1.close()
  }
})

// =============================================================================
// 5. Pi R16 #7 (P2) — Avoid duplicating durable SQLite command row when
//    pi.appendEntry('pi-unitflow:task', ...) fails AFTER commit
// =============================================================================

test('Pi R16 #7 (P2): retrying /task-graph after pi.appendEntry(pi-unitflow:task) throws EIO reuses the already-committed SQLite command row without creating duplicates', async t => {
  const ws = createTempWorkspace('pi-r16-7-')
  const server = await startMockSseServer(() => ({ text: 'Waiting for plan.' }))
  t.after(async () => { await server.close(); ws.cleanup() })

  const sid = 'sess-r16-7'
  const hooks = new Map()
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
    getBranch: () => entries,
  }
  const ctx = {
    cwd: ws.projectRoot,
    sessionManager: manager,
    hasUI: true,
    ui: {
      select: (_q, labels) => labels[0],
      notify() {},
      setWidget() {},
      setStatus() {},
    },
    model: {
      provider: 'local',
      id: 'model',
      api: 'openai-completions',
      baseUrl: server.endpoint.replace('/chat/completions', ''),
    },
    modelRegistry: { getApiKeyAndHeaders: () => ({ ok: true }) },
  }

  let failTaskAppendCount = 2
  const pi = {
    on: (name, fn) => hooks.set(name, fn),
    registerTool() {},
    registerCommand: (name, def) => commands.set(name, def),
    getActiveTools: () => ['read', 'write', 'edit', 'bash'],
    appendEntry(customType, data) {
      if (customType === 'pi-unitflow:task' && failTaskAppendCount > 0) {
        failTaskAppendCount--
        throw Object.assign(new Error('EIO: transcript task append failed'), { code: 'EIO' })
      }
      return append({ type: 'custom', customType, data })
    },
    sendMessage() {},
  }

  await install(
    pi,
    { VERSION: '1.10.0', getAgentDir: () => ws.storageRoot },
    { config: { storageRoot: ws.storageRoot, storageFormat: 'files' } },
  )
  t.after(() => hooks.get('session_shutdown')?.({}, ctx))

  const workflowDir = path.join(ws.storageRoot, digest(ws.projectRoot), digest(sid))
  const readCommandRows = () => {
    const db = new DatabaseSync(path.join(workflowDir, 'pi-session.sqlite'), { readOnly: true })
    try {
      return db.prepare("SELECT seq, data FROM records WHERE sid=? AND kind='command' ORDER BY seq")
        .all(sid)
        .map(r => ({ seq: r.seq, data: JSON.parse(r.data) }))
    } finally {
      db.close()
    }
  }

  // Attempt 1: appendRecord commits SQLite row, then pi.appendEntry('pi-unitflow:task') throws EIO
  await assert.rejects(() => commands.get('task-graph').handler('Build widget', ctx), { code: 'EIO' })
  const rowsAfterAttempt1 = readCommandRows()
  assert.equal(rowsAfterAttempt1.length, 1, 'attempt 1 commits exactly 1 durable SQLite command row')
  const firstCommandId = rowsAfterAttempt1[0].data.id
  assert.equal(entries.filter(e => e.customType === 'pi-unitflow:task').length, 0)

  // Attempt 2: still EIO on pi.appendEntry -> MUST NOT insert a second SQLite command row!
  await assert.rejects(() => commands.get('task-graph').handler('Build widget', ctx), { code: 'EIO' })
  const rowsAfterAttempt2 = readCommandRows()
  assert.equal(rowsAfterAttempt2.length, 1, 'attempt 2 MUST NOT duplicate durable SQLite command row')
  assert.equal(rowsAfterAttempt2[0].data.id, firstCommandId)
  assert.equal(entries.filter(e => e.customType === 'pi-unitflow:task').length, 0)

  // Attempt 3: EIO cleared -> succeeds, STILL only 1 durable SQLite command row, task entry carries exact same commandId!
  assert.equal(failTaskAppendCount, 0)
  await commands.get('task-graph').handler('Build widget', ctx)

  const rowsAfterAttempt3 = readCommandRows()
  assert.equal(rowsAfterAttempt3.length, 1, 'successful retry MUST keep exactly 1 durable SQLite command row')
  assert.equal(rowsAfterAttempt3[0].data.id, firstCommandId)

  const taskEntries = entries.filter(e => e.customType === 'pi-unitflow:task')
  assert.equal(taskEntries.length, 1)
  assert.equal(taskEntries[0].data.commandId, firstCommandId)
})

// =============================================================================
// 6. Pi R16 #8 (P2) — Key fork command recovery receipts by (branch, seq)
// =============================================================================

test('Pi R16 #8 (P2): fork command recovery keys receipts by (branch, seq) so parent receipt (branch: null, seq: 1) never hijacks fork receipt (branch: tree:fork, seq: 1)', async t => {
  const sameMs = '2026-06-01T10:00:01.000Z'

  // Part A: Explicit services.branch AND derived sessionBranch(manager, sid)
  for (const passExplicitBranch of [true, false]) {
    const ws = createTempWorkspace(`pi-r16-8-${passExplicitBranch ? 'explicit' : 'derived'}-`)
    t.after(ws.cleanup)
    const sid = 'sess-r16-8'

    // Fork's SQLite DB restarts seq at 1
    const raw = new DatabaseSync(path.join(ws.directory, 'pi-session.sqlite'))
    raw.exec(`
      CREATE TABLE records(seq INTEGER PRIMARY KEY, sid TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL);
      CREATE INDEX session_kind ON records(sid, kind, seq);
    `)
    raw.prepare('INSERT INTO records(seq, sid, kind, data) VALUES(?,?,?,?)').run(
      1,
      sid,
      'command',
      JSON.stringify({ id: 'fork-cmd-1', args: 'Fork task', timestamp: sameMs }),
    )
    raw.close()

    const entries = [
      { id: 'e1', parentId: null, timestamp: sameMs, type: 'message', message: { role: 'user', content: 'parent-before' } },
      { id: 'e2', parentId: 'e1', timestamp: sameMs, type: 'custom', customType: 'pi-unitflow:receipt', data: { sessionId: sid, branch: null, kind: 'command', seq: 1 } },
      { id: 'e3', parentId: 'e2', timestamp: sameMs, type: 'message', message: { role: 'user', content: 'branch-before' } },
      { id: 'e4', parentId: 'e3', timestamp: sameMs, type: 'custom', customType: 'pi-unitflow:receipt', data: { sessionId: sid, branch: 'tree:fork', kind: 'command', seq: 1 } },
      { id: 'e5', parentId: 'e4', timestamp: sameMs, type: 'message', message: { role: 'user', content: 'branch-after' } },
    ]
    const manager = {
      getSessionId: () => sid,
      getEntries: () => entries,
      getBranch: () => entries,
    }
    const baseServices = piSessionServices(
      { getActiveTools: () => ['read'] },
      {},
      () => ({ cwd: ws.projectRoot, sessionManager: manager, abort() {} }),
    )
    const ports = createSessionPorts(
      { directory: ws.directory },
      passExplicitBranch ? { ...baseServices, branch: 'tree:fork' } : baseServices,
    )
    t.after(() => ports.close())

    const full = ports.session.history(sid)
    assert.deepEqual(
      full.map(r => ({ text: r.text, commandId: r.commandId ?? null })),
      [
        { text: 'parent-before', commandId: null },
        { text: 'branch-before', commandId: null },
        { text: 'Fork task', commandId: 'fork-cmd-1' },
        { text: 'branch-after', commandId: null },
      ],
      'fork command seq=1 MUST anchor on (branch: tree:fork, seq: 1), NOT parent (branch: null, seq: 1)',
    )
    assert.deepEqual(
      ports.session.history(sid, 'fork-cmd-1').map(r => r.text),
      ['parent-before', 'branch-before'],
    )
    assert.deepEqual(
      preActivationHistory(full, 'fork-cmd-1').records.map(r => r.text),
      ['parent-before', 'branch-before'],
      'Core preActivationHistory() MUST include BOTH parent-before AND branch-before',
    )
  }

  // Part B: On a fork WITHOUT a fork receipt yet, parent receipt (branch: null, seq: 1) MUST NOT anchor fork command!
  {
    const ws = createTempWorkspace('pi-r16-8b-')
    t.after(ws.cleanup)
    const sid = 'sess-r16-8b'

    const raw = new DatabaseSync(path.join(ws.directory, 'pi-session.sqlite'))
    raw.exec(`
      CREATE TABLE records(seq INTEGER PRIMARY KEY, sid TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL);
      CREATE INDEX session_kind ON records(sid, kind, seq);
    `)
    raw.prepare('INSERT INTO records(seq, sid, kind, data) VALUES(?,?,?,?)').run(
      1,
      sid,
      'command',
      JSON.stringify({ id: 'fork-cmd-noscpt', args: 'Fork no-receipt task', timestamp: '2026-06-01T10:00:05.000Z' }),
    )
    raw.close()

    const entries = [
      { id: 'e1', parentId: null, timestamp: '2026-06-01T10:00:01.000Z', type: 'message', message: { role: 'user', content: 'parent-before' } },
      { id: 'e2', parentId: 'e1', timestamp: '2026-06-01T10:00:02.000Z', type: 'custom', customType: 'pi-unitflow:receipt', data: { sessionId: sid, branch: null, kind: 'command', seq: 1 } },
      { id: 'e3', parentId: 'e2', timestamp: '2026-06-01T10:00:03.000Z', type: 'message', message: { role: 'user', content: 'branch-before' } },
    ]
    const manager = { getSessionId: () => sid, getEntries: () => entries, getBranch: () => entries }
    const baseServices = piSessionServices(
      { getActiveTools: () => ['read'] },
      {},
      () => ({ cwd: ws.projectRoot, sessionManager: manager, abort() {} }),
    )
    const ports = createSessionPorts({ directory: ws.directory }, { ...baseServices, branch: 'tree:fork' })
    t.after(() => ports.close())

    const full = ports.session.history(sid)
    assert.deepEqual(
      preActivationHistory(full, 'fork-cmd-noscpt').records.map(r => r.text),
      ['parent-before', 'branch-before'],
    )
  }

  // Part C: Full extension.mjs end-to-end fork command recovery (pi-unitflow:task missing on fork!)
  {
    const ws = createTempWorkspace('pi-r16-8c-ext-')
    const server = await startMockSseServer(() => ({ text: 'Waiting for plan.' }))
    t.after(async () => { await server.close(); ws.cleanup() })

    const sid = 'sess-r16-8c'
    const forkBranch = 'tree:fork-e2e'
    const hooks = new Map()
    const commands = new Map()
    const entries = [
      { id: '1', parentId: null, timestamp: sameMs, type: 'message', message: { role: 'user', content: 'parent-before' } },
      { id: '2', parentId: '1', timestamp: sameMs, type: 'custom', customType: 'pi-unitflow:receipt', data: { sessionId: sid, branch: null, kind: 'command', seq: 1 } },
      { id: '3', parentId: '2', timestamp: sameMs, type: 'message', message: { role: 'user', content: 'branch-before' } },
      { id: '4', parentId: '3', timestamp: sameMs, type: 'custom', customType: 'pi-unitflow:receipt', data: { sessionId: sid, branch: forkBranch, kind: 'command', seq: 1 } },
    ]
    let leaf = '4'
    const append = entry => {
      const row = { id: String(entries.length + 1), parentId: leaf, timestamp: sameMs, ...entry }
      entries.push(row)
      leaf = row.id
      return leaf
    }
    const manager = {
      getSessionId: () => sid,
      getEntries: () => entries,
      getBranch: () => entries,
    }
    const ctx = {
      cwd: ws.projectRoot,
      sessionManager: manager,
      hasUI: true,
      ui: {
        select: (_q, labels) => labels[0],
        notify() {},
        setWidget() {},
        setStatus() {},
      },
      model: {
        provider: 'local',
        id: 'model',
        api: 'openai-completions',
        baseUrl: server.endpoint.replace('/chat/completions', ''),
      },
      modelRegistry: { getApiKeyAndHeaders: () => ({ ok: true }) },
    }

    // Pre-seed fork branch's pi-session.sqlite with seq=1 command (simulating lost pi-unitflow:task!)
    const forkDir = path.join(ws.storageRoot, digest(ws.projectRoot), digest([sid, forkBranch]))
    fs.mkdirSync(forkDir, { recursive: true, mode: 0o700 })
    const raw = new DatabaseSync(path.join(forkDir, 'pi-session.sqlite'))
    raw.exec(`
      CREATE TABLE records(seq INTEGER PRIMARY KEY, sid TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL);
      CREATE INDEX session_kind ON records(sid, kind, seq);
    `)
    raw.prepare('INSERT INTO records(seq, sid, kind, data) VALUES(?,?,?,?)').run(
      1,
      sid,
      'command',
      JSON.stringify({ id: 'fork-e2e-cmd', args: 'Fork e2e task', timestamp: sameMs }),
    )
    raw.close()

    const pi = {
      on: (name, fn) => hooks.set(name, fn),
      registerTool() {},
      registerCommand: (name, def) => commands.set(name, def),
      getActiveTools: () => ['read', 'write', 'edit', 'bash'],
      appendEntry: (customType, data) => append({ type: 'custom', customType, data }),
      sendMessage() {},
    }

    await install(
      pi,
      { VERSION: '1.10.0', getAgentDir: () => ws.storageRoot },
      { config: { storageRoot: ws.storageRoot, storageFormat: 'files' } },
    )
    try {
      await commands.get('task-graph').handler('start', ctx)
      const sessionDb = new DatabaseSync(path.join(forkDir, 'pi-session.sqlite'), { readOnly: true })
      try {
        const historyRecords = sessionDb
          .prepare('SELECT data FROM records WHERE sid=? AND kind=? ORDER BY seq')
          .all(sid, PLANNING_HISTORY_RECORD)
          .map(r => JSON.parse(r.data))
        assert.ok(historyRecords.length >= 1, 'Core must archive planning history for forked branch')
        const descriptor = historyRecords.at(-1)
        const snapshot = JSON.parse(
          fs.readFileSync(path.join(forkDir, 'planning-history', `${descriptor.sha256}.json`), 'utf8'),
        )
        assert.deepEqual(
          snapshot.records.map(r => r.text),
          ['parent-before', 'branch-before'],
          'extension.mjs fork branch planning history MUST include BOTH parent-before and branch-before',
        )
      } finally {
        sessionDb.close()
      }
    } finally {
      await hooks.get('session_shutdown')?.({}, ctx)
    }
  }
})

// =============================================================================
// 7. Pi R16 #12 (P2) — Headless edit overlapping match detection
// =============================================================================

test('Pi R16 #12 (P2): headless edit detects overlapping matches (aa in aaa, abab in ababab) as multiple locations', async t => {
  const ws = createTempWorkspace('pi-r16-12-')
  t.after(ws.cleanup)

  const fileA = path.join(ws.projectRoot, 'aaa.txt')
  const fileB = path.join(ws.projectRoot, 'ababab.txt')
  const fileC = path.join(ws.projectRoot, 'unique.txt')
  fs.writeFileSync(fileA, 'aaa', { mode: 0o600 })
  fs.writeFileSync(fileB, 'ababab', { mode: 0o600 })
  fs.writeFileSync(fileC, 'baa', { mode: 0o600 })

  // Headless mode (no services.sdk)
  const cfg = { projectRoot: ws.projectRoot, directory: ws.directory }
  const workspace = createWorkspace(cfg)
  const tools = createTools(cfg, workspace, {
    sessionId: 'sess-r16-12',
    authority: () => ({ sessionId: 'sess-r16-12', projectRoot: ws.projectRoot, activeTools: ['read', 'write', 'edit'] }),
  })
  const scope = await tools.createExecutionScope({
    sessionId: 'sess-r16-12',
    allowedTools: ['read', 'write', 'edit'],
  })
  t.after(() => scope.dispose())

  // Overlapping 'aa' in 'aaa' -> MUST reject as multiple locations!
  const resA = await scope.executeTool({
    name: 'edit',
    args: { path: 'aaa.txt', edits: [{ oldText: 'aa', newText: 'X' }] },
  })
  assert.equal(resA.isError, true)
  assert.match(resA.content, /oldText matched multiple locations/)
  assert.equal(fs.readFileSync(fileA, 'utf8'), 'aaa', 'file MUST remain unchanged on ambiguous overlapping edit')

  // Overlapping 'abab' in 'ababab' -> MUST reject as multiple locations!
  const resB = await scope.executeTool({
    name: 'edit',
    args: { path: 'ababab.txt', edits: [{ oldText: 'abab', newText: 'Z' }] },
  })
  assert.equal(resB.isError, true)
  assert.match(resB.content, /oldText matched multiple locations/)
  assert.equal(fs.readFileSync(fileB, 'utf8'), 'ababab')

  // Unique match 'aa' in 'baa' -> succeeds cleanly!
  const resC = await scope.executeTool({
    name: 'edit',
    args: { path: 'unique.txt', edits: [{ oldText: 'aa', newText: 'bb' }] },
  })
  assert.equal(resC.isError, false)
  assert.equal(fs.readFileSync(fileC, 'utf8'), 'bbb')
})

// =============================================================================
// 8. DSH R16 #5 (P1 Addendum) — Per-row POSIX vs legacy Windows files migration
//    in markerless SQLite DB
// =============================================================================

test('DSH R16 #5 (P1): markerless POSIX SQLite DB with BOTH legacy Windows row (legacy\\draft, parent=legacy) and valid POSIX literal row (Q1\\actual.txt, parent=.) migrates ONLY legacy\\draft with zero collision against Q1/actual.txt', t => {
  if (process.platform === 'win32') return

  const ws = createTempWorkspace('pi-r16-dsh5-')
  t.after(ws.cleanup)

  const seed = new WorkflowDatabase(ws.directory, 'fixture-r16-dsh5', { create: true, platform: 'linux' })
  seed.put('legacy/draft', 'win-legacy-bytes', { revision: 1 })
  seed.put('Q1\\actual.txt', 'posix-backslash-bytes', { revision: 1 })
  seed.put('Q1/actual.txt', 'posix-slash-bytes', { revision: 1 })
  seed.close()

  // Turn 'legacy/draft' into a genuine legacy Windows row (parent='legacy', name='legacy\draft')
  // and DROP meta table to simulate a markerless pre-R13 SQLite DB!
  const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
  raw.exec('PRAGMA foreign_keys=OFF')
  raw.prepare("UPDATE files SET name='legacy\\draft', parent='legacy' WHERE name='legacy/draft'").run()
  raw.prepare("UPDATE state_history SET series='legacy\\draft' WHERE series='legacy/draft'").run()
  raw.exec('DROP TABLE meta')
  raw.close()

  for (const readOnly of [true, false]) {
    const db = new WorkflowDatabase(ws.directory, 'fixture-r16-dsh5', { readOnly, platform: 'linux' })
    try {
      assert.equal(db.read('legacy/draft').toString(), 'win-legacy-bytes')
      assert.equal(db.info('legacy\\draft'), undefined, 'legacy Windows row MUST be migrated to legacy/draft')
      assert.equal(db.read('Q1\\actual.txt').toString(), 'posix-backslash-bytes', 'valid POSIX literal row MUST survive untouched')
      assert.equal(db.read('Q1/actual.txt').toString(), 'posix-slash-bytes', 'forward-slash twin MUST survive without WORKFLOW_STORAGE_KEY_COLLISION')
      assert.equal(db.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('legacy/draft').n, 1)
      assert.equal(db.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('Q1\\actual.txt').n, 1)
      assert.equal(db.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('Q1/actual.txt').n, 1)
    } finally {
      db.close()
    }
  }
})

// =============================================================================
// 9. DSH R16 #8 (P2 Addendum) — Foreign host liveness in .blobs-tx.lock.owner
// =============================================================================

test('DSH R16 #8 (P2): foreign-host .blobs-tx.lock.owner with different boot ID is treated as live (EBUSY / WORKFLOW_STORAGE_BUSY), never dead WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', async t => {
  const ws = createTempWorkspace('pi-r16-dsh8-')
  t.after(ws.cleanup)

  const writer = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  writer.blobs.writeBytes('committed.txt', Buffer.from('ok'))
  const ledger = writer.openLedger({ validate: validateGraph, validateUpdate: validateGraphUpdate, codec: null })
  ledger.compareAndSwap(0, () => makeGraphDoc(1))
  await writer.close()

  const ro = createPiStorageAdapter({ ...ws, storageFormat: 'files', readOnly: true })
  t.after(() => ro.close())
  const roLedger = ro.openLedger({ validate: validateGraph, validateUpdate: validateGraphUpdate, codec: null })

  const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
  const ownerSentinel = path.join(ws.directory, '.blobs-tx.lock.owner')

  // Plant odd epoch seq=3
  fs.writeFileSync(epochPath, JSON.stringify({ seq: 3, txId: 'foreign-active-tx' }) + '\n', { mode: 0o600 })

  // Case 1: Foreign host WITH distinct machine ID AND distinct boot ID -> LIVE -> EBUSY / WORKFLOW_STORAGE_BUSY
  fs.writeFileSync(ownerSentinel, JSON.stringify({
    token: randomUUID(),
    pid: 99999999,
    host: 'remote-worker.example.invalid',
    machine: '00000000000000000000000000000001',
    boot: '11111111-2222-4333-8444-555555555555',
    backend: 'wx',
    acquiredAt: Date.now(),
  }) + '\n', { mode: 0o600 })

  assert.throws(() => ro.blobs.list(''), { code: 'EBUSY' })
  assert.throws(() => roLedger.read(), { code: 'WORKFLOW_STORAGE_BUSY' })

  // Case 2: Foreign host WITHOUT machine field AND distinct boot ID -> LIVE -> EBUSY / WORKFLOW_STORAGE_BUSY
  fs.writeFileSync(ownerSentinel, JSON.stringify({
    token: randomUUID(),
    pid: 99999999,
    host: 'remote-mac.example.invalid',
    boot: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
    backend: 'wx',
    acquiredAt: Date.now(),
  }) + '\n', { mode: 0o600 })

  assert.throws(() => ro.blobs.list(''), { code: 'EBUSY' })
  assert.throws(() => roLedger.read(), { code: 'WORKFLOW_STORAGE_BUSY' })

  // Case 3 (Control): Local host with different boot ID (local reboot) -> DEAD -> WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
  let localBoot = null
  try { localBoot = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim() } catch {}
  if (localBoot) {
    fs.writeFileSync(ownerSentinel, JSON.stringify({
      token: randomUUID(),
      pid: process.pid,
      host: os.hostname(),
      boot: 'ffffffff-ffff-4fff-8fff-ffffffffffff',
      backend: 'wx',
      acquiredAt: Date.now(),
    }) + '\n', { mode: 0o600 })

    assert.throws(
      () => ro.blobs.list(''),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
      'same host with prior boot ID MUST still fail closed as stranded odd epoch',
    )
  }
})

// =============================================================================
// 10. OC R13 #3 (P2 Addendum) — Concurrent ALTER TABLE main.files ADD COLUMN
//     origin must NOT mismatch a 5-column read-only temp.files view
// =============================================================================

test('OC R13 #3 (P2): read-only open checks effective PRAGMA table_info(files) so concurrent ALTER TABLE main.files ADD COLUMN origin after 5-column temp.files creation never fails with no such column: f.origin', t => {
  const ws = createTempWorkspace('pi-r16-ocr13-3-')
  t.after(ws.cleanup)

  // Seed a legacy 5-column `files` table (pre-origin) with a backslash Windows row
  const seed = new WorkflowDatabase(ws.directory, 'fixture-ocr13-3', { create: true, platform: 'linux' })
  seed.put('sub/memo.txt', 'hello-origin', { revision: 1 })
  seed.close()

  const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
  raw.exec('PRAGMA foreign_keys=OFF')
  raw.exec(`
    CREATE TABLE files_old(
      name TEXT PRIMARY KEY,
      parent TEXT NOT NULL,
      doc INTEGER NOT NULL REFERENCES documents(id),
      generation INTEGER NOT NULL,
      updated INTEGER NOT NULL
    ) WITHOUT ROWID;
    INSERT INTO files_old(name, parent, doc, generation, updated)
      SELECT 'sub\\memo.txt', 'sub', doc, generation, updated FROM files WHERE name='sub/memo.txt';
    DROP TABLE files;
    ALTER TABLE files_old RENAME TO files;
    CREATE INDEX files_parent ON files(parent, name);
    UPDATE state_history SET series='sub\\memo.txt' WHERE series='sub/memo.txt';
    DROP TABLE meta;
  `)
  raw.close()

  // Intercept `CREATE TEMP VIEW files` on the read-only connection: immediately AFTER
  // the 5-column `temp.files` view is created (and BEFORE `this.hasOriginColumn` runs!),
  // simulate a concurrent writer adding the 6th `origin` column to `main.files`!
  let concurrentAlterRan = false
  const origExec = DatabaseSync.prototype.exec
  t.mock.method(DatabaseSync.prototype, 'exec', function (sql) {
    const res = origExec.call(this, sql)
    if (!concurrentAlterRan && typeof sql === 'string' && sql.startsWith('CREATE TEMP VIEW files AS ')) {
      concurrentAlterRan = true
      const writer = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
      try {
        writer.exec("ALTER TABLE files ADD COLUMN origin TEXT NOT NULL DEFAULT 'public'")
      } finally {
        writer.close()
      }
    }
    return res
  })

  const ro = new WorkflowDatabase(ws.directory, 'fixture-ocr13-3', { readOnly: true, platform: 'win32' })
  t.mock.restoreAll()
  try {
    assert.equal(concurrentAlterRan, true, 'precondition: concurrent ALTER TABLE main.files ADD COLUMN origin fired after temp.files view creation')
    assert.equal(ro.hasOriginColumn, false, 'hasOriginColumn MUST reflect effective 5-column temp.files view, NOT 6-column main.files')
    // Must NOT throw `no such column: f.origin`!
    assert.ok(ro.info('sub/memo.txt', { publicOnly: true }), 'ro.info({ publicOnly: true }) MUST succeed without no such column: f.origin')
    assert.equal(ro.read('sub/memo.txt').toString(), 'hello-origin')
    assert.deepEqual(ro.list('sub', { publicOnly: true }), ['memo.txt'])
  } finally {
    ro.close()
  }
})

// =============================================================================
// 11. OC R13 #5 (P2 Addendum) — Writable ledger.read(cachedInspection) drains
//     pending lease/epoch releases even when an inspection object is passed
// =============================================================================

test('OC R13 #5 (P2): writable ledger.read(cachedInspection) drains pending .blobs-tx.lock epoch repair at the very top of read()', { skip: process.platform === 'win32' ? 'Requires POSIX O_DIRECTORY directory fsync EIO injection (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  const ws = createTempWorkspace('pi-r16-ocr13-5-')
  t.after(ws.cleanup)

  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  try {
    const ledger = adapter.openLedger({ validate: validateGraph, validateUpdate: validateGraphUpdate, codec: null })
    ledger.compareAndSwap(0, () => makeGraphDoc(1))
    const cachedInspection = ledger.inspect()

    const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
    const blobsSentinel = path.join(ws.directory, '.blobs-tx.lock.owner')
    const origExistsSync = fs.existsSync
    const origOpenSync = fs.openSync
    const origFsyncSync = fs.fsyncSync
    const origRenameSync = fs.renameSync

    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    const dirFds = new Set()
    let oddRenamed = false
    let failSyncAfterOdd = true
    let failRollbackRename = true

    t.mock.method(fs, 'openSync', (target, flags, mode) => {
      const fd = origOpenSync(target, flags, mode)
      if (String(target) === ws.directory && (flags & fs.constants.O_DIRECTORY)) {
        dirFds.add(fd)
      }
      return fd
    })
    t.mock.method(fs, 'renameSync', (from, to) => {
      if (to === epochPath) {
        if (!oddRenamed) {
          oddRenamed = true
          return origRenameSync(from, to)
        }
        if (failRollbackRename) {
          failRollbackRename = false
          throw Object.assign(new Error('EIO: rollback rename failed'), { code: 'EIO' })
        }
      }
      return origRenameSync(from, to)
    })
    t.mock.method(fs, 'fsyncSync', fd => {
      if (oddRenamed && failSyncAfterOdd && dirFds.has(fd)) {
        failSyncAfterOdd = false
        throw Object.assign(new Error('EIO: syncDirectory failed'), { code: 'EIO' })
      }
      return origFsyncSync(fd)
    })

    // Trigger pending stranded-begin-epoch repair on .blobs-tx.lock
    assert.throws(() => ledger.compareAndSwap(1, () => makeGraphDoc(2)), { code: 'EIO' })
    assert.equal(fs.existsSync(blobsSentinel), true)
    assert.equal(readBlobsTxEpoch(ws.directory)?.seq, 3)
    assert.equal(adapter._hasUnclosedResources(), true)

    // Faults cleared: passing cachedInspection into ledger.read(cachedInspection)
    // MUST STILL drain the pending epoch rollback and release .blobs-tx.lock!
    const doc = ledger.read(cachedInspection)
    assert.equal(doc?.revision, 1)
    assert.equal(readBlobsTxEpoch(ws.directory)?.seq, 2)
    assert.equal(fs.existsSync(blobsSentinel), false)
    assert.equal(adapter._hasUnclosedResources(), false)
  } finally {
    t.mock.restoreAll()
    await adapter.close()
  }
})
