// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 11 Storage, Lease, Seqlock,
 * Read-Only UnitFlowCore, Physical Containment, Darwin NFC/NFD Identity, and
 * POSIX Literal-Backslash Reservation Fixes (#1, #7, #8, #9, #10, #11).
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { UnitFlowCore } from 'unitflow-core'

import { acquireFileLease } from '../platform/lease.mjs'
import { relativeWithin } from '../platform/fs.mjs'
import {
  FileGraphStore,
  isReservedLedgerFile,
} from '../platform/store.mjs'
import { createPiHost } from '../adapter/pi-host.mjs'
import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createPiBlobStore } from '../adapter/blob-store.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import {
  alternateStorageBindings,
  isReservedPhysicalStorageKey,
  legacyStorageBindings,
  openWorkflowStorage,
  storageBinding,
  storePathKey,
} from '../adapter/workflow-io.mjs'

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


function createTempWorkspace(prefix = 'pi-r11-storage-') {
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

// =============================================================================
// 1. Pi R11 #1 (P1) — Transient read error (EIO/ESTALE/...) NEVER makes a live
//    wx lease eligible for removal
// =============================================================================

test('Pi R11 #1: transient OS/FS read errors (EIO, ESTALE, EACCES, EBUSY, etc.) never classify a live wx lease as incomplete or unlink it', t => {
  const ws = createTempWorkspace('pi-r11-1-')
  t.after(ws.cleanup)

  const leaseFile = path.join(ws.directory, '.direct-execution.lock')
  const sentinelFile = leaseFile + '.owner'
  const liveLease = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 20 })
  t.after(() => { try { liveLease.release() } catch {} })

  // Age sentinel mtime far beyond incompleteGraceMs so that any false
  // `incomplete` classification would immediately trigger reclamation & unlink!
  const past = new Date(Date.now() - 120_000)
  fs.utimesSync(sentinelFile, past, past)
  const originalStat = fs.lstatSync(sentinelFile, { bigint: true })
  const originalBody = fs.readFileSync(sentinelFile, 'utf8')

  const transientCodes = ['EIO', 'ESTALE', 'EACCES', 'EPERM', 'EBUSY', 'EMFILE', 'ENFILE', 'ENOMEM', 'EAGAIN', 'ETIMEDOUT']
  const origReadFileSync = fs.readFileSync

  for (const code of transientCodes) {
    t.mock.method(fs, 'readFileSync', (target, opts) => {
      if (typeof target === 'number') {
        try {
          const st = fs.fstatSync(target, { bigint: true })
          if (st.dev === originalStat.dev && st.ino === originalStat.ino) {
            throw Object.assign(new Error(`${code}: simulated transient read error`), { code })
          }
        } catch (err) {
          if (err?.code === code) throw err
        }
      }
      return origReadFileSync(target, opts)
    })

    assert.throws(
      () => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 20 }),
      { code },
      `transient ${code} during owner-record read MUST propagate and not classify as incomplete`,
    )
    t.mock.restoreAll()

    // Live wx lease sentinel MUST remain intact on the exact same inode!
    const afterStat = fs.lstatSync(sentinelFile, { bigint: true })
    assert.equal(afterStat.dev, originalStat.dev, `sentinel dev must be unchanged after ${code}`)
    assert.equal(afterStat.ino, originalStat.ino, `sentinel ino must be unchanged after ${code}`)
    assert.equal(fs.readFileSync(sentinelFile, 'utf8'), originalBody, `sentinel bytes must be unchanged after ${code}`)
    assert.doesNotThrow(() => liveLease.check(), `live wx lease check() must still succeed after ${code}`)
    assert.throws(
      () => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 20 }),
      { code: 'DIRECT_EXECUTION_LEASE_HELD' },
      `live wx lease must still block contenders after ${code}`,
    )
  }

  liveLease.release()

  // Positive control: genuinely deterministic empty (0-byte) and truncated JSON
  // sentinels aged past incompleteGraceMs ARE still reclaimed properly.
  for (const corruptPayload of ['', '{"token":']) {
    const corruptLock = path.join(ws.directory, `.corrupt-${corruptPayload.length}.lock`)
    const corruptSentinel = corruptLock + '.owner'
    fs.writeFileSync(corruptSentinel, corruptPayload, { mode: 0o600 })
    fs.utimesSync(corruptSentinel, past, past)

    const reclaimed = acquireFileLease(corruptLock, { nativeLock: false, incompleteGraceMs: 20 })
    try {
      assert.doesNotThrow(() => reclaimed.check())
    } finally {
      reclaimed.release()
    }
  }

  // Also verify transient EIO on the SECOND read inside incomplete-reaper
  // re-verification does NOT unlink the sentinel.
  {
    const raceLock = path.join(ws.directory, '.race-reap.lock')
    const raceSentinel = raceLock + '.owner'
    fs.writeFileSync(raceSentinel, '', { mode: 0o600 })
    fs.utimesSync(raceSentinel, past, past)
    const raceStat = fs.lstatSync(raceSentinel, { bigint: true })

    let readsOnTarget = 0
    t.mock.method(fs, 'readFileSync', (target, opts) => {
      if (typeof target === 'number') {
        try {
          const st = fs.fstatSync(target, { bigint: true })
          if (st.dev === raceStat.dev && st.ino === raceStat.ino) {
            readsOnTarget++
            if (readsOnTarget === 2) {
              throw Object.assign(new Error('ESTALE: transient error on reaper re-check'), { code: 'ESTALE' })
            }
          }
        } catch (err) {
          if (err?.code === 'ESTALE') throw err
        }
      }
      return origReadFileSync(target, opts)
    })

    assert.throws(
      () => acquireFileLease(raceLock, { nativeLock: false, incompleteGraceMs: 20 }),
      { code: 'ESTALE' },
    )
    t.mock.restoreAll()
    assert.equal(readsOnTarget, 2)
    assert.equal(fs.existsSync(raceSentinel), true, 'ESTALE on reaper re-check MUST NOT unlink sentinel')
  }
})

// =============================================================================
// 2. Pi R11 #7 (P2) — Read-only inspect() / read() throw WORKFLOW_STORAGE_BUSY
//    on torn 5th seqlock observation instead of returning COMMIT_WITNESS_MISSING
// =============================================================================

test('Pi R11 #7: read-only inspect() and read() throw WORKFLOW_STORAGE_BUSY on 5 consecutive torn seqlock observations instead of COMMIT_WITNESS_MISSING / GRAPH_RECOVERY_REQUIRED', t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A: Exact counterexample — 5 concurrent updates during read-only files-mode inspect() & read()
  {
    const ws = createTempWorkspace('pi-r11-7a-')
    t.after(ws.cleanup)

    const writer = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    writer.compareAndSwap(0, () => makeGraphDoc(1, 'v1'))

    const reader = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      codec: null,
      readOnly: true,
      validator: validate,
      updateValidator: validateUpdate,
    })
    const origRawRead = reader.raw.read.bind(reader.raw)
    let rev = 1
    let injectedCommits = 0
    reader.raw.read = () => {
      // Advance writer AFTER reader already observed prior epoch & witness -> torn observation!
      writer.compareAndSwap(rev, () => makeGraphDoc(rev + 1, `v${rev + 1}`))
      rev++
      injectedCommits++
      return origRawRead()
    }

    assert.throws(
      () => reader.inspect(),
      err => err?.code === 'WORKFLOW_STORAGE_BUSY',
      'exhausted read-only inspect() MUST throw WORKFLOW_STORAGE_BUSY (never return torn COMMIT_WITNESS_MISSING)',
    )
    assert.equal(injectedCommits, 5, 'all 5 seqlock attempts should have executed before throwing WORKFLOW_STORAGE_BUSY')

    injectedCommits = 0
    assert.throws(
      () => reader.read(),
      err => err?.code === 'WORKFLOW_STORAGE_BUSY',
      'exhausted read-only read() MUST throw WORKFLOW_STORAGE_BUSY (never GRAPH_RECOVERY_REQUIRED)',
    )
    assert.equal(injectedCommits, 5)

    // Once concurrent writes pause, read-only inspect() and read() immediately observe READY
    reader.raw.read = origRawRead
    const clean = reader.inspect()
    assert.equal(clean.presence.state, 'READY')
    assert.equal(clean.state.revision, rev)
    assert.equal(reader.read().revision, rev)
  }

  // Part B: Exhaustion purely via witnessChanged (no epoch file / custom store) also throws WORKFLOW_STORAGE_BUSY
  {
    const ws = createTempWorkspace('pi-r11-7b-')
    t.after(ws.cleanup)

    const writer = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    writer.compareAndSwap(0, () => makeGraphDoc(1, 'v1'))

    const epochFile = path.join(ws.directory, '.blobs-tx.epoch')
    const reader = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      codec: null,
      readOnly: true,
      validator: validate,
      updateValidator: validateUpdate,
    })
    const origRawRead = reader.raw.read.bind(reader.raw)
    let rev = 1
    let calls = 0
    reader.raw.read = () => {
      writer.compareAndSwap(rev, () => makeGraphDoc(rev + 1, `v${rev + 1}`))
      rev++
      calls++
      // Remove epoch so preEpoch === postEpoch === null and ONLY witnessChanged() detects the torn read
      try { fs.unlinkSync(epochFile) } catch {}
      return origRawRead()
    }
    try { fs.unlinkSync(epochFile) } catch {}

    assert.throws(
      () => reader.inspect(),
      { code: 'WORKFLOW_STORAGE_BUSY' },
      'witnessChanged exhaustion on 5th observation MUST throw WORKFLOW_STORAGE_BUSY',
    )
    assert.equal(calls, 5)

    // Positive control: genuine idle stale witness (no concurrent change) STILL reports COMMIT_WITNESS_MISSING
    reader.raw.read = origRawRead
    const liveDoc = reader.read()
    const nextDoc = makeGraphDoc(liveDoc.revision + 1, 'unwitnessed-newer')
    fs.writeFileSync(reader.file, JSON.stringify(nextDoc) + '\n', { mode: 0o600 })
    const staleRes = reader.inspect()
    assert.equal(staleRes.presence.state, 'COMMIT_WITNESS_MISSING')
    assert.throws(() => reader.read(), { code: 'GRAPH_RECOVERY_REQUIRED' })
  }
})

// =============================================================================
// 3. Pi R11 #8 (P2) — UnitFlowCore constructs and inspects a never-created
//    workflow cleanly through a read-only Pi host (absent workflow dir)
// =============================================================================

test('Pi R11 #8: UnitFlowCore constructs and inspects a never-created workflow cleanly through a read-only Pi host without ENOENT or disk writes', async t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A: Exact counterexample — existing storageRoot, absent workflow dir, storageFormat: 'auto', readOnly: true
  {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r11-8a-'))
    t.after(() => __ufWinSafeRm(root))
    const projectRoot = path.join(root, 'project')
    const storageRoot = path.join(root, 'storage')
    const workflowDir = path.join(storageRoot, 'workflow')
    fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
    fs.mkdirSync(storageRoot, { recursive: true, mode: 0o700 })
    assert.equal(fs.existsSync(workflowDir), false, 'precondition: workflow dir is absent')

    const host = createPiHost({
      projectRoot,
      storageRoot,
      directory: workflowDir,
      storageFormat: 'auto',
      readOnly: true,
    })
    t.after(async () => { await host.storage.close() })

    const core = new UnitFlowCore({
      projectRoot,
      storageRoot,
      directory: workflowDir,
      host,
    })

    const inspection = core.store.inspect()
    assert.equal(inspection.state, null)
    assert.deepEqual(inspection.presence, { state: 'NEVER_CREATED', previouslyCommitted: false })
    assert.equal(core.read(), null)
    assert.equal(core.status(), null)

    const plan = core.store.recoveryPlan()
    assert.equal(plan.state, 'NEVER_CREATED')
    assert.equal(plan.recoveryRequired, false)
    assert.equal(plan.canRestore, false)

    // ZERO directories or files created on disk
    assert.equal(fs.existsSync(workflowDir), false, 'read-only UnitFlowCore MUST NOT create workflow directory')
    assert.equal(fs.existsSync(path.join(storageRoot, '.pi')), false, 'read-only UnitFlowCore MUST NOT create .pi directory')
    assert.deepEqual(fs.readdirSync(storageRoot), [], 'storageRoot MUST stay completely empty')
  }

  // Part B: Nested absent workflow dir AND absent storageRoot itself
  {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r11-8b-'))
    t.after(() => __ufWinSafeRm(root))
    const projectRoot = path.join(root, 'project')
    const missingStorageRoot = path.join(root, 'absent-storage')
    const nestedWorkflow = path.join(missingStorageRoot, 'nested', 'deep', 'workflow')
    fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })

    const host = createPiHost({
      projectRoot,
      storageRoot: missingStorageRoot,
      directory: nestedWorkflow,
      storageFormat: 'auto',
      readOnly: true,
    })
    t.after(async () => { await host.storage.close() })

    const core = new UnitFlowCore({
      projectRoot,
      storageRoot: missingStorageRoot,
      directory: nestedWorkflow,
      host,
    })
    assert.equal(core.store.inspect().presence.state, 'NEVER_CREATED')
    assert.equal(core.read(), null)
    assert.equal(fs.existsSync(missingStorageRoot), false, 'absent storageRoot MUST stay absent')
  }

  // Part C: Read-only FileGraphStore transitions cleanly from NEVER_CREATED -> READY when workflow is created later
  {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r11-8c-'))
    t.after(() => __ufWinSafeRm(root))
    const storageRoot = path.join(root, 'storage')
    const workflowDir = path.join(storageRoot, 'workflow')
    fs.mkdirSync(storageRoot, { recursive: true, mode: 0o700 })

    const roTracked = new TrackedGraphStore({
      projectRoot: storageRoot,
      directory: workflowDir,
      codec: null,
      readOnly: true,
      validator: validate,
      updateValidator: validateUpdate,
    })
    assert.equal(roTracked.inspect().presence.state, 'NEVER_CREATED')
    assert.equal(roTracked.read(), null)
    assert.equal(fs.existsSync(workflowDir), false)

    // Writable store now creates the directory and commits rev 1
    const rwTracked = new TrackedGraphStore({
      projectRoot: storageRoot,
      directory: workflowDir,
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    rwTracked.compareAndSwap(0, () => makeGraphDoc(1, 'created-later'))

    // Existing read-only handle observes READY rev 1 cleanly!
    const after = roTracked.inspect()
    assert.equal(after.presence.state, 'READY')
    assert.equal(after.state.revision, 1)
    assert.equal(after.state.payload, 'created-later')
    assert.throws(
      () => roTracked.raw.compareAndSwap(1, () => makeGraphDoc(2)),
      { code: 'READ_ONLY_TRANSACTION_STORE' },
    )
  }

  // Part D: Fail-closed on symlinks, dangling symlinks, and non-directory ancestors when readOnly: true
  if (process.platform !== 'win32') {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r11-8d-'))
    t.after(() => __ufWinSafeRm(root))
    const storageRoot = path.join(root, 'storage')
    const outsideDir = path.join(root, 'outside')
    fs.mkdirSync(storageRoot, { recursive: true, mode: 0o700 })
    fs.mkdirSync(outsideDir, { recursive: true, mode: 0o700 })

    // 1) Symlink intermediate ancestor
    const symInter = path.join(storageRoot, 'sym-inter')
    fs.symlinkSync(outsideDir, symInter)
    assert.throws(
      () => new FileGraphStore({
        projectRoot: storageRoot,
        directory: path.join(symInter, 'missing-wf'),
        readOnly: true,
        validator: validate,
        updateValidator: validateUpdate,
      }),
      { code: 'STORE_SYMLINK_OR_NOT_DIRECTORY' },
    )

    // 2) Regular file intermediate ancestor
    const fileInter = path.join(storageRoot, 'regular-file')
    fs.writeFileSync(fileInter, 'not-a-dir', { mode: 0o600 })
    assert.throws(
      () => new FileGraphStore({
        projectRoot: storageRoot,
        directory: path.join(fileInter, 'missing-wf'),
        readOnly: true,
        validator: validate,
        updateValidator: validateUpdate,
      }),
      { code: 'STORE_SYMLINK_OR_NOT_DIRECTORY' },
    )

    // 3) Dangling symlink at target directory
    const dangling = path.join(storageRoot, 'dangling-wf')
    fs.symlinkSync(path.join(root, 'does-not-exist'), dangling)
    assert.throws(
      () => new FileGraphStore({
        projectRoot: storageRoot,
        directory: dangling,
        readOnly: true,
        validator: validate,
        updateValidator: validateUpdate,
      }),
      { code: 'STORE_SYMLINK_OR_NOT_DIRECTORY' },
    )

    // 4) Symlink ancestor above absent storageRoot
    const symParent = path.join(root, 'sym-parent')
    fs.symlinkSync(outsideDir, symParent)
    assert.throws(
      () => new FileGraphStore({
        projectRoot: path.join(symParent, 'missing-root'),
        directory: path.join(symParent, 'missing-root', 'wf'),
        readOnly: true,
        validator: validate,
        updateValidator: validateUpdate,
      }),
      { code: 'INVALID_PROJECT_ROOT' },
    )
  }
})

// =============================================================================
// 4. Pi R11 #9 (P2) — blobs.keyFromRef() routes through relativeWithin()
// =============================================================================

test('Pi R11 #9: PiBlobStore.keyFromRef() enforces physical containment via relativeWithin() on Darwin NFC/NFD, Windows CS siblings, and POSIX literal backslash', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  // Part A: Darwin NFC/NFD same-inode APFS model vs distinct siblings
  {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r11-9a-'))
    t.after(() => __ufWinSafeRm(root))
    const storageRoot = path.join(root, 'storage')
    const nfcDir = path.join(storageRoot, 'Caf\u00e9')
    const nfdDir = path.join(storageRoot, 'Cafe\u0301')
    fs.mkdirSync(nfcDir, { recursive: true, mode: 0o700 })

    const blobs = createPiBlobStore({
      directory: nfcDir,
      storageRoot,
      platform: 'darwin',
      filesMode: true,
    })
    const nfdNote = path.join(nfdDir, 'note.txt')

    // Same-inode APFS/HFS+ model: NFC Café === NFD Cafe\u0301
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const mapNfd = p => (String(p) === nfdDir ? nfcDir : (String(p).startsWith(nfdDir + '/') ? nfcDir + String(p).slice(nfdDir.length) : p))
    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapNfd(p), opts))
    t.mock.method(fs, 'statSync', (p, opts) => origStat(mapNfd(p), opts))

    assert.equal(relativeWithin(nfcDir, nfdNote, 'darwin')?.posix, 'note.txt')
    assert.equal(
      blobs.keyFromRef(nfdNote),
      'note.txt',
      'Darwin NFC/NFD same-inode alias MUST return "note.txt" from keyFromRef()',
    )
    assert.equal(blobs.keyFromRef(nfdDir), '', 'Darwin NFC/NFD root alias MUST return ""')
    assert.equal(
      blobs.keyFromRef(path.join(nfdDir, 'dynamic-context.json')),
      null,
      'reserved ledger file accessed through NFD alias MUST return null',
    )
    t.mock.restoreAll()

    // Distinct non-normalizing siblings: NFD MUST return null!
    let apfsNormalized = false
    try {
      fs.mkdirSync(nfdDir, { mode: 0o700 })
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err
      apfsNormalized = true
    }
    if (apfsNormalized) {
      const nfdBacking = path.join(storageRoot, 'Cafe-nfd-backing')
      fs.mkdirSync(nfdBacking, { mode: 0o700 })
      const toBacking = p => (typeof p === 'string'
        ? (p === nfdDir ? nfdBacking : (p.startsWith(nfdDir + '/') ? nfdBacking + p.slice(nfdDir.length) : p))
        : p)
      t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(toBacking(p), opts))
      t.mock.method(fs, 'statSync', (p, opts) => origStat(toBacking(p), opts))
    }
    try {
      assert.equal(relativeWithin(nfcDir, nfdNote, 'darwin'), null)
      assert.equal(
        blobs.keyFromRef(nfdNote),
        null,
        'distinct non-normalizing NFD sibling MUST return null from keyFromRef()',
      )
    } finally {
      if (apfsNormalized) t.mock.restoreAll()
    }
  }

  // Part B: Windows CS siblings (C:\Data\Jobs vs C:\Data\jobs\note.txt) vs CI alias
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
    ])
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const origReaddir = fs.readdirSync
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
    t.mock.method(fs, 'readdirSync', (p, opts) => {
      const s = String(p)
      if (s === 'C:\\Data') return ['Jobs', 'jobs']
      if (s.startsWith('C:\\')) return []
      return origReaddir(p, opts)
    })

    const winBlobs = createPiBlobStore({
      directory: 'C:\\Data\\Jobs',
      storageRoot: 'C:\\Data',
      platform: 'win32',
      filesMode: true,
    })

    // Exact counterexample: CS sibling C:\Data\jobs\note.txt MUST return null!
    assert.equal(winBlobs.keyFromRef('C:\\Data\\Jobs\\note.txt'), 'note.txt')
    assert.equal(
      winBlobs.keyFromRef('C:\\Data\\jobs\\note.txt'),
      null,
      'Windows CS sibling C:\\Data\\jobs\\note.txt under C:\\Data\\Jobs MUST return null',
    )
    assert.equal(winBlobs.keyFromRef('\\\\?\\C:\\Data\\Jobs\\sub\\item.txt'), 'sub/item.txt')

    // Genuine Windows CI alias (same inode): C:\Data\jobs\note.txt returns 'note.txt'
    statTable.set('C:\\Data\\jobs', 100)
    assert.equal(winBlobs.keyFromRef('C:\\Data\\jobs\\note.txt'), 'note.txt')
    t.mock.restoreAll()
  }

  // Part C: POSIX files-mode preserves literal backslash in keyFromRef() (Pi R10 #3)
  if (process.platform !== 'win32') {
    const ws = createTempWorkspace('pi-r11-9c-')
    t.after(ws.cleanup)
    const blobs = createPiBlobStore({
      directory: ws.directory,
      storageRoot: ws.storageRoot,
      platform: 'linux',
      filesMode: true,
    })
    const literalRef = path.join(ws.directory, 'finance\\weekly', 'total.txt')
    assert.equal(blobs.keyFromRef(literalRef), 'finance\\weekly/total.txt')
    const singleBsRef = path.join(ws.directory, 'backups\\weekly.txt')
    assert.equal(blobs.keyFromRef(singleBsRef), 'backups\\weekly.txt')
  }
})

// =============================================================================
// 5. Pi R11 #10 (P2) — Existing Darwin files store opens cleanly under both
//    NFC and NFD spellings of the same (dev, ino) directory
// =============================================================================

test('Pi R11 #10: existing Darwin files store accepts both NFC and NFD spellings of the same (dev, ino) directory with identical binding and rejects distinct siblings', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r11-10-'))
  t.after(() => __ufWinSafeRm(root))
  const projectRoot = path.join(root, 'project')
  const storageRoot = path.join(root, 'storage')
  const nfcDir = path.join(storageRoot, 'Caf\u00e9')
  const nfdDir = path.join(storageRoot, 'Cafe\u0301')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(nfcDir, { recursive: true, mode: 0o700 })

  // Part A: Same-inode APFS/HFS+ model (NFC Café === NFD Cafe\u0301)
  {
    const mapNfd = p => {
      if (typeof p !== 'string') return p
      if (p === nfdDir) return nfcDir
      if (p.startsWith(nfdDir + '/')) return nfcDir + p.slice(nfdDir.length)
      return p
    }
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const origReadFile = fs.readFileSync
    const origOpen = fs.openSync
    const origMkdir = fs.mkdirSync
    const origRename = fs.renameSync
    const origUnlink = fs.unlinkSync
    const origReaddir = fs.readdirSync
    const origRealpath = fs.realpathSync

    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapNfd(p), opts))
    t.mock.method(fs, 'statSync', (p, opts) => origStat(mapNfd(p), opts))
    t.mock.method(fs, 'readFileSync', (p, opts) => origReadFile(mapNfd(p), opts))
    t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapNfd(p), flags, mode))
    t.mock.method(fs, 'mkdirSync', (p, opts) => origMkdir(mapNfd(p), opts))
    t.mock.method(fs, 'renameSync', (a, b) => origRename(mapNfd(a), mapNfd(b)))
    t.mock.method(fs, 'unlinkSync', p => origUnlink(mapNfd(p)))
    t.mock.method(fs, 'readdirSync', (p, opts) => origReaddir(mapNfd(p), opts))
    t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(mapNfd(p), opts))

    // Canonical storePathKey & storageBinding MUST match across NFC and NFD!
    assert.equal(storePathKey(nfcDir, 'darwin'), storePathKey(nfdDir, 'darwin'))
    assert.equal(
      storageBinding(storageRoot, nfcDir, 'darwin'),
      storageBinding(storageRoot, nfdDir, 'darwin'),
    )

    // Create/stamp files store under NFC spelling
    const openedNfc = openWorkflowStorage({
      projectRoot,
      storageRoot,
      directory: nfcDir,
      storageFormat: 'files',
      platform: 'darwin',
    })
    assert.equal(openedNfc, null)
    const formatMarkerPath = path.join(nfcDir, '.workflow-format-v1')
    assert.equal(fs.existsSync(formatMarkerPath), true)
    const canonicalMarker = origReadFile(formatMarkerPath, 'utf8')

    // Reopen SAME store under NFD spelling in files, auto, and readOnly modes!
    assert.equal(
      openWorkflowStorage({ projectRoot, storageRoot, directory: nfdDir, storageFormat: 'files', platform: 'darwin' }),
      null,
      'Darwin files store MUST open cleanly under NFD spelling',
    )
    assert.equal(
      openWorkflowStorage({ projectRoot, storageRoot, directory: nfdDir, storageFormat: 'auto', platform: 'darwin' }),
      null,
      'Darwin auto store MUST open cleanly under NFD spelling',
    )
    assert.equal(
      openWorkflowStorage({ projectRoot, storageRoot, directory: nfdDir, storageFormat: 'auto', platform: 'darwin', readOnly: true }),
      null,
      'Darwin readOnly auto store MUST open cleanly under NFD spelling',
    )

    // Storage adapter identity() MUST also be identical across NFC and NFD
    const adapterNfc = createPiStorageAdapter({ projectRoot, storageRoot, directory: nfcDir, storageFormat: 'files', platform: 'darwin', readOnly: true })
    const adapterNfd = createPiStorageAdapter({ projectRoot, storageRoot, directory: nfdDir, storageFormat: 'files', platform: 'darwin', readOnly: true })
    assert.equal(adapterNfc.identity(), adapterNfd.identity())
    await adapterNfc.close()
    await adapterNfd.close()

    // Part B: Pre-existing legacy Darwin marker carrying raw NFD binding!
    const rawNfdBinding = sha256Hex(JSON.stringify([storageRoot, nfdDir]))
    assert.notEqual(rawNfdBinding, storageBinding(storageRoot, nfcDir, 'darwin'))
    assert.ok(
      alternateStorageBindings(storageRoot, nfcDir, 'darwin').includes(rawNfdBinding),
      'alternateStorageBindings MUST include same-inode NFD binding on darwin',
    )
    assert.ok(
      legacyStorageBindings(storageRoot, nfcDir, 'darwin').includes(rawNfdBinding),
      'legacyStorageBindings MUST include same-inode NFD binding on darwin',
    )
    fs.writeFileSync(formatMarkerPath, `files:${rawNfdBinding}\n`, { mode: 0o600 })

    // Read-only open accepts legacy NFD marker without mutating disk
    assert.equal(
      openWorkflowStorage({ projectRoot, storageRoot, directory: nfcDir, storageFormat: 'files', platform: 'darwin', readOnly: true }),
      null,
    )
    assert.equal(origReadFile(formatMarkerPath, 'utf8'), `files:${rawNfdBinding}\n`)

    // Writable open accepts legacy NFD marker AND upgrades it to canonical NFC binding
    assert.equal(
      openWorkflowStorage({ projectRoot, storageRoot, directory: nfcDir, storageFormat: 'files', platform: 'darwin' }),
      null,
    )
    assert.equal(origReadFile(formatMarkerPath, 'utf8'), canonicalMarker)

    t.mock.restoreAll()
  }

  // Part C: Non-normalizing volume with TWO DISTINCT directories (different inodes)
  // MUST STILL reject cross-directory marker reuse with WORKFLOW_STORAGE_IDENTITY_MISMATCH!
  {
    let apfsNormalized = false
    try {
      fs.mkdirSync(nfdDir, { mode: 0o700 })
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err
      apfsNormalized = true
    }
    if (apfsNormalized) {
      const nfdBacking = path.join(storageRoot, 'Cafe-nfd-backing')
      fs.mkdirSync(nfdBacking, { mode: 0o700 })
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
      const origCopyFile = fs.copyFileSync
      const origReaddir = fs.readdirSync
      const origRealpath = fs.realpathSync
      const origRealpathNative = origRealpath.native
      t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(toBacking(p), opts))
      t.mock.method(fs, 'statSync', (p, opts) => origStat(toBacking(p), opts))
      t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(toBacking(p), flags, mode))
      t.mock.method(fs, 'readFileSync', (p, opts) => origReadFile(typeof p === 'string' ? toBacking(p) : p, opts))
      t.mock.method(fs, 'copyFileSync', (src, dst, mode) => origCopyFile(toBacking(src), toBacking(dst), mode))
      t.mock.method(fs, 'readdirSync', (p, opts) => origReaddir(toBacking(p), opts))
      t.mock.method(fs, 'realpathSync', (p, opts) => fromBacking(origRealpath(toBacking(p), opts)))
      t.mock.method(origRealpath, 'native', (p, opts) => fromBacking(origRealpathNative(toBacking(p), opts)))
    }
    try {
      assert.notEqual(fs.lstatSync(nfcDir).ino, fs.lstatSync(nfdDir).ino)
      assert.notEqual(storePathKey(nfcDir, 'darwin'), storePathKey(nfdDir, 'darwin'))
      assert.notEqual(
        storageBinding(storageRoot, nfcDir, 'darwin'),
        storageBinding(storageRoot, nfdDir, 'darwin'),
      )
      assert.equal(
        alternateStorageBindings(storageRoot, nfdDir, 'darwin').includes(storageBinding(storageRoot, nfcDir, 'darwin')),
        false,
        'distinct non-normalizing siblings MUST NOT accept each other in alternateStorageBindings',
      )

      // Copy NFC directory's marker into distinct NFD directory -> MUST reject!
      fs.copyFileSync(path.join(nfcDir, '.workflow-format-v1'), path.join(nfdDir, '.workflow-format-v1'))
      assert.throws(
        () => openWorkflowStorage({
          projectRoot,
          storageRoot,
          directory: nfdDir,
          storageFormat: 'files',
          platform: 'darwin',
          readOnly: true,
        }),
        { code: 'WORKFLOW_STORAGE_IDENTITY_MISMATCH' },
      )
    } finally {
      if (apfsNormalized) t.mock.restoreAll()
    }
  }
})

// =============================================================================
// 6. Pi R11 #11 (P2) — POSIX files-mode reservation predicates do NOT treat
//    literal `\` as a directory separator
// =============================================================================

test('Pi R11 #11: POSIX files-mode reservation predicates allow literal-backslash basenames like backups\\weekly.txt and dynamic-context.json\\notes.txt while still rejecting / and win32 \\', async t => {
  const ws = createTempWorkspace('pi-r11-11-')
  t.after(ws.cleanup)

  // Part A: Direct predicate assertions across linux, darwin, and win32
  for (const posixPlat of ['linux', 'darwin']) {
    assert.equal(isReservedPhysicalStorageKey('backups\\weekly.txt', posixPlat), false)
    assert.equal(isReservedPhysicalStorageKey('dynamic-context.json\\notes.txt', posixPlat), false)
    assert.equal(isReservedPhysicalStorageKey('recovery\\report.txt', posixPlat), false)
    assert.equal(isReservedPhysicalStorageKey('media-pins\\clip.png', posixPlat), false)
    assert.equal(isReservedPhysicalStorageKey('backups/weekly.txt', posixPlat), true)
    assert.equal(isReservedPhysicalStorageKey('backups', posixPlat), true)
    assert.equal(isReservedPhysicalStorageKey('sub\\evil.sqlite', posixPlat), true)

    assert.equal(isReservedLedgerFile(ws.directory, 'dynamic-context.json\\notes.txt', ws.storageRoot, posixPlat), false)
    assert.equal(isReservedLedgerFile(ws.directory, 'task-graph.json\\notes.txt', ws.storageRoot, posixPlat), false)
    assert.equal(isReservedLedgerFile(ws.directory, 'dynamic-context.json/notes.txt', ws.storageRoot, posixPlat), true)
    assert.equal(isReservedLedgerFile(ws.directory, 'dynamic-context.json', ws.storageRoot, posixPlat), true)
  }

  // On win32, backslash IS a directory separator -> MUST remain reserved!
  assert.equal(isReservedPhysicalStorageKey('backups\\weekly.txt', 'win32'), true)
  assert.equal(isReservedPhysicalStorageKey('recovery\\report.txt', 'win32'), true)
  assert.equal(isReservedLedgerFile(ws.directory, 'dynamic-context.json\\notes.txt', ws.storageRoot, 'win32'), true)
  assert.equal(isReservedLedgerFile(ws.directory, 'task-graph.json\\notes.txt', ws.storageRoot, 'win32'), true)

  // Part B: End-to-end POSIX files-mode storage adapter (exact counterexample)
  if (process.platform !== 'win32') {
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
    t.after(async () => { await adapter.close() })

    for (const key of ['finance\\weekly.txt', 'backups\\weekly.txt', 'dynamic-context.json\\notes.txt']) {
      const expectedRef = path.join(ws.directory, key)
      assert.equal(adapter.blobs.refFor(key), expectedRef, `refFor(${key}) must succeed on POSIX files mode`)
      assert.equal(adapter.blobs.keyFromRef(expectedRef), key)

      const content = `payload-for-${key}`
      const written = adapter.blobs.writeBytes(key, Buffer.from(content))
      assert.equal(written.ref, expectedRef)
      assert.equal(adapter.blobs.exists(key), true)
      assert.equal(adapter.blobs.readText(key), content)
      assert.ok(adapter.blobs.stat(key)?.size === Buffer.byteLength(content))

      // Ledger evidence verify/current/readText MUST also accept literal-backslash single basenames
      const proof = adapter.evidence.verify('ledger', { ref: key, sha256: written.sha256 })
      assert.equal(proof.sha256, written.sha256)
      assert.equal(adapter.evidence.current('ledger', { ref: key, sha256: written.sha256 }).status, 'UNCHANGED')
      assert.equal(adapter.evidence.readText('ledger', key), content)
    }

    const listed = adapter.blobs.list()
    assert.deepEqual(listed, ['backups\\weekly.txt', 'dynamic-context.json\\notes.txt', 'finance\\weekly.txt'])
    assert.ok(adapter.blobs.usageBytes() > 0)

    // Delete works cleanly
    adapter.blobs.delete('backups\\weekly.txt')
    assert.equal(adapter.blobs.exists('backups\\weekly.txt'), false)

    // Real `/` reserved paths STILL throw WORKFLOW_STORAGE_RESERVED_PATH!
    for (const bad of ['backups/weekly.txt', 'backups', 'dynamic-context.json', 'dynamic-context.json/notes.txt', 'sub\\db.sqlite']) {
      assert.throws(() => adapter.blobs.refFor(bad), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => adapter.blobs.writeBytes(bad, Buffer.from('nope')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => adapter.evidence.readText('ledger', bad), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    }
  }

  // Part C: Windows files-mode PiBlobStore STILL rejects `\`-separated reserved paths
  {
    const winBlobs = createPiBlobStore({
      directory: ws.directory,
      storageRoot: ws.storageRoot,
      platform: 'win32',
      filesMode: true,
    })
    assert.throws(() => winBlobs.refFor('backups\\weekly.txt'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    assert.throws(() => winBlobs.refFor('dynamic-context.json\\notes.txt'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
  }
})
