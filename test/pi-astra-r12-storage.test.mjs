// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 12 Storage, Lease, Epoch,
 * Windows Reparse, Darwin Case+Unicode Identity, and SessionPort Fixes
 * (#5, #6, #7, #8, #10, #11, #12).
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import Module from 'node:module'
import { createHash } from 'node:crypto'
import { UnitFlowEngine } from 'unitflow-core'

import { acquireFileLease } from '../platform/lease.mjs'
import { assertDirectoryChain, assertNoReparse, canonicalDirKey, logicalKey, openNoFollow } from '../platform/fs.mjs'
import { realProjectPath } from '../platform/evidence.mjs'
import { BLOBS_TX_EPOCH_FILE, FileGraphStore, readBlobsTxEpoch } from '../platform/store.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import {
  alternateStorageBindings,
  legacyStorageBindings,
  legacyWitnessBindings,
  openWorkflowStorage,
  storageBinding,
  storePathKey,
  witnessBinding,
} from '../adapter/workflow-io.mjs'
import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createPiHost } from '../adapter/pi-host.mjs'
import { createSessionPorts, piSessionServices } from '../adapter/session-adapter.mjs'
import { historyRows } from '../compat/pi-shims.mjs'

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


function createTempWorkspace(prefix = 'pi-r12-') {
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
// 1. Pi R12 #5 (P2) — Transient EIO during wx lease release() must NOT block
//    reacquisition after retrying release()
// =============================================================================

test('Pi R12 #5: transient EIO during wx lease release() allows retry release() to remove .owner and immediately reacquire', t => {
  // Part A: Exact counterexample — EIO while reading .owner inside cleanup() during release()
  {
    const ws = createTempWorkspace('pi-r12-5a-')
    t.after(ws.cleanup)

    const leaseFile = path.join(ws.directory, '.direct-execution.lock')
    const sentinelFile = leaseFile + '.owner'
    const lease = acquireFileLease(leaseFile, { nativeLock: false })
    const sentinelStat = fs.lstatSync(sentinelFile, { bigint: true })

    const origReadFileSync = fs.readFileSync
    let injected = false
    t.mock.method(fs, 'readFileSync', (target, opts) => {
      if (!injected && typeof target === 'number') {
        const st = fs.fstatSync(target, { bigint: true })
        if (st.dev === sentinelStat.dev && st.ino === sentinelStat.ino) {
          injected = true
          throw Object.assign(new Error('EIO: simulated transient read error during release'), { code: 'EIO' })
        }
      }
      return origReadFileSync(target, opts)
    })

    // First release() hits EIO reading .owner; sentinel remains on disk.
    assert.throws(() => lease.release(), { code: 'EIO' })
    t.mock.restoreAll()
    assert.equal(injected, true)
    assert.equal(fs.existsSync(sentinelFile), true, '.owner must still exist after failed first release')

    // Retrying release() MUST re-open .owner read-only, verify token, and unlink .owner!
    assert.doesNotThrow(() => lease.release(), 'retrying release() after transient EIO must succeed')
    assert.equal(fs.existsSync(sentinelFile), false, 'retrying release() must remove .owner sentinel')

    // Third release() is an idempotent no-op.
    assert.doesNotThrow(() => lease.release())

    // Fresh wx acquisition immediately succeeds (never stuck on DIRECT_EXECUTION_LEASE_HELD).
    const fresh = acquireFileLease(leaseFile, { nativeLock: false })
    try {
      assert.doesNotThrow(() => fresh.check())
    } finally {
      fresh.release()
    }
  }

  // Part B: Transient EIO during unlinkSync(.owner) -> retry release() removes .owner cleanly
  {
    const ws = createTempWorkspace('pi-r12-5b-')
    t.after(ws.cleanup)

    const leaseFile = path.join(ws.directory, '.unlink-retry.lock')
    const sentinelFile = leaseFile + '.owner'
    const lease = acquireFileLease(leaseFile, { nativeLock: false })

    const origUnlinkSync = fs.unlinkSync
    let failOnce = true
    t.mock.method(fs, 'unlinkSync', target => {
      if (failOnce && target === sentinelFile) {
        failOnce = false
        throw Object.assign(new Error('EIO: simulated unlink error'), { code: 'EIO' })
      }
      return origUnlinkSync(target)
    })

    assert.throws(() => lease.release(), { code: 'EIO' })
    t.mock.restoreAll()
    assert.equal(fs.existsSync(sentinelFile), true)

    assert.doesNotThrow(() => lease.release())
    assert.equal(fs.existsSync(sentinelFile), false)

    const fresh = acquireFileLease(leaseFile, { nativeLock: false })
    fresh.release()
  }

  // Part C: If another owner replaced .owner before retry release(), retry MUST NOT unlink foreign sentinel
  {
    const ws = createTempWorkspace('pi-r12-5c-')
    t.after(ws.cleanup)

    const leaseFile = path.join(ws.directory, '.foreign-token.lock')
    const sentinelFile = leaseFile + '.owner'
    const lease = acquireFileLease(leaseFile, { nativeLock: false })
    const origUnlinkSync = fs.unlinkSync
    let failOnce = true
    t.mock.method(fs, 'unlinkSync', target => {
      if (failOnce && target === sentinelFile) {
        failOnce = false
        throw Object.assign(new Error('EIO: transient unlink failure'), { code: 'EIO' })
      }
      return origUnlinkSync(target)
    })
    assert.throws(() => lease.release(), { code: 'EIO' })
    t.mock.restoreAll()

    // Replace sentinel with a different owner's token
    const foreignPayload = JSON.stringify({
      host: os.hostname(),
      pid: process.pid,
      token: '11111111-2222-4333-8444-555555555555',
      acquiredAt: Date.now(),
      backend: 'wx',
    })
    fs.writeFileSync(sentinelFile, foreignPayload, { mode: 0o600 })

    // Retry release() sees foreign token -> does NOT unlink foreign sentinel and marks itself released!
    assert.doesNotThrow(() => lease.release())
    assert.equal(fs.existsSync(sentinelFile), true, 'retry release() must NEVER unlink another owner token')
    assert.equal(fs.readFileSync(sentinelFile, 'utf8'), foreignPayload)
  }
})

// =============================================================================
// 2. Pi R12 #6 (P2) — Graph inspect() reports confirmed live writer exceeding
//    wait budget as WORKFLOW_STORAGE_BUSY instead of WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
// =============================================================================

test('Pi R12 #6: TrackedGraphStore.inspect() reports confirmed live writer during odd epoch as WORKFLOW_STORAGE_BUSY and still reports stranded/rollback_failed as WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', t => {
  const { validate, validateUpdate } = graphValidators()

  // Part A: Confirmed live writer via in-process lock registry (other_owner) throughout odd epoch
  {
    const ws = createTempWorkspace('pi-r12-6a-')
    t.after(ws.cleanup)

    const writer = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      codec: null,
      ownerToken: Symbol('writer'),
      validator: validate,
      updateValidator: validateUpdate,
    })
    writer.compareAndSwap(0, () => makeGraphDoc(1, 'v1'))

    const otherReader = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      codec: null,
      readOnly: true,
      ownerToken: Symbol('other-reader'),
      validator: validate,
      updateValidator: validateUpdate,
    })

    // Inside writer's prepare() callback, FileGraphStore.#commit holds `.blobs-tx.lock`
    // and registered writer's ownerToken in activeLedgerBlobsLocks (`other_owner` for otherReader).
    // Simulate an odd epoch written while this live writer is active and stays active past the wait budget.
    let inspectErr = null
    let readErr = null
    let planErr = null
    const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
    writer.compareAndSwapPrepared(
      1,
      () => makeGraphDoc(2, 'v2'),
      () => {
        const priorEpoch = fs.readFileSync(epochPath, 'utf8')
        fs.writeFileSync(epochPath, JSON.stringify({ seq: 3, txId: 'active-live-tx' }) + '\n', { mode: 0o600 })
        try {
          try { otherReader.inspect() } catch (e) { inspectErr = e }
          try { otherReader.read() } catch (e) { readErr = e }
          try { otherReader.recoveryPlan() } catch (e) { planErr = e }
        } finally {
          fs.writeFileSync(epochPath, priorEpoch, { mode: 0o600 })
        }
      },
    )

    assert.equal(inspectErr?.code, 'WORKFLOW_STORAGE_BUSY', 'inspect() under confirmed other_owner MUST throw WORKFLOW_STORAGE_BUSY')
    assert.equal(readErr?.code, 'WORKFLOW_STORAGE_BUSY', 'read() under confirmed other_owner MUST throw WORKFLOW_STORAGE_BUSY')
    assert.equal(planErr?.code, 'WORKFLOW_STORAGE_BUSY', 'recoveryPlan() under confirmed other_owner MUST throw WORKFLOW_STORAGE_BUSY')
    // Once writer finishes, reader succeeds cleanly.
    assert.equal(otherReader.inspect().presence.state, 'READY')
    assert.equal(otherReader.read().revision, 2)
  }

  // Part B: Confirmed live writer holding `.blobs-tx.lock` directly (external process / blobs.tx model)
  {
    const ws = createTempWorkspace('pi-r12-6b-')
    t.after(ws.cleanup)

    const store = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      codec: null,
      validator: validate,
      updateValidator: validateUpdate,
    })
    store.compareAndSwap(0, () => makeGraphDoc(1, 'v1'))

    const lockPath = path.join(ws.directory, '.blobs-tx.lock')
    const epochPath = path.join(ws.directory, BLOBS_TX_EPOCH_FILE)
    const liveBlobsLease = acquireFileLease(lockPath, { nativeLock: false })
    const liveOwnerRecord = JSON.parse(fs.readFileSync(lockPath + '.owner', 'utf8'))
    try {
      fs.writeFileSync(epochPath, JSON.stringify({ seq: 5, txId: 'live-process-tx' }) + '\n', { mode: 0o600 })
      assert.throws(
        () => store.inspect(),
        { code: 'WORKFLOW_STORAGE_BUSY' },
        'inspect() with live `.blobs-tx.lock` owner during odd epoch MUST throw WORKFLOW_STORAGE_BUSY',
      )

      // Even with a live lock holder, rollback_failed MUST STILL throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION!
      fs.writeFileSync(
        epochPath,
        JSON.stringify({ seq: 5, txId: 'live-rollback-failed', state: 'rollback_failed' }) + '\n',
        { mode: 0o600 },
      )
      assert.throws(
        () => store.inspect(),
        { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
        'rollback_failed MUST ALWAYS throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION even if lock is held',
      )
    } finally {
      liveBlobsLease.release()
    }

    // Part C: Genuinely stranded odd epoch (no lock holder / dead PID / corrupt sentinel) MUST throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION
    fs.writeFileSync(epochPath, JSON.stringify({ seq: 7, txId: 'stranded-dead' }) + '\n', { mode: 0o600 })
    assert.throws(() => store.inspect(), { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' })

    fs.writeFileSync(
      lockPath + '.owner',
      JSON.stringify({
        ...liveOwnerRecord,
        pid: 2147483647,
        token: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      }),
      { mode: 0o600 },
    )
    assert.throws(
      () => store.inspect(),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION' },
      'odd epoch with dead PID lock sentinel MUST throw WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
    )
  }
})

// =============================================================================
// 3. Pi R12 #7 (P2) — Never-created Windows files store fails read-only
//    inspection with ENOENT -> NEVER_CREATED instead of ELOOP
// =============================================================================

test('Pi R12 #7: never-created Windows files store propagates ENOENT (never ELOOP) from GetFileAttributesW and inspects as NEVER_CREATED while still rejecting junctions with ELOOP', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, t => {
  const { validate, validateUpdate } = graphValidators()

  const origPlatformDesc = Object.getOwnPropertyDescriptor(process, 'platform')
  const origModuleLoad = Module._load
  let attrHandler = () => 0xffffffff
  let lastErrorHandler = () => 3 // ERROR_PATH_NOT_FOUND

  Object.defineProperty(process, 'platform', { value: 'win32', configurable: true })
  Module._load = function (request, parent, isMain) {
    if (request === 'koffi') {
      return {
        load(dll) {
          assert.equal(dll, 'kernel32.dll')
          return {
            func(sig) {
              if (sig.includes('GetFileAttributesW')) return target => attrHandler(target)
              if (sig.includes('GetLastError')) return () => lastErrorHandler()
              throw new Error('Unexpected Win32 FFI signature: ' + sig)
            },
          }
        },
      }
    }
    return origModuleLoad.call(this, request, parent, isMain)
  }

  t.after(() => {
    Module._load = origModuleLoad
    if (origPlatformDesc) Object.defineProperty(process, 'platform', origPlatformDesc)
    t.mock.restoreAll()
  })

  const makeDirStat = (ino, bigint) => ({
    dev: bigint ? 9n : 9,
    ino: bigint ? BigInt(ino) : ino,
    nlink: bigint ? 1n : 1,
    size: bigint ? 0n : 0,
    isDirectory: () => true,
    isFile: () => false,
    isSymbolicLink: () => false,
  })
  const existingDirs = new Map([
    ['C:\\', 1],
    ['C:\\Store', 10],
  ])
  const attrTable = new Map([
    ['\\\\?\\C:\\', 0x16],
    ['\\\\?\\C:\\Store', 0x10],
  ])
  attrHandler = target => {
    if (attrTable.has(target)) return attrTable.get(target)
    return 0xffffffff
  }

  const origLstat = fs.lstatSync
  const origStat = fs.statSync
  const origReaddir = fs.readdirSync
  const origRealpathNative = fs.realpathSync.native
  t.mock.method(fs, 'lstatSync', (p, opts) => {
    const s = String(p)
    if (s.startsWith('C:\\') || s.startsWith('\\\\?\\C:\\')) {
      const norm = s.replace(/^\\\\\?\\/, '')
      const ino = existingDirs.get(norm)
      if (ino !== undefined) return makeDirStat(ino, Boolean(opts?.bigint))
      if (opts?.throwIfNoEntry === false) return undefined
      throw Object.assign(new Error(`ENOENT: ${s}`), { code: 'ENOENT' })
    }
    return origLstat(p, opts)
  })
  t.mock.method(fs, 'statSync', (p, opts) => {
    const s = String(p)
    if (s.startsWith('C:\\') || s.startsWith('\\\\?\\C:\\')) {
      const norm = s.replace(/^\\\\\?\\/, '')
      const ino = existingDirs.get(norm)
      if (ino !== undefined) return makeDirStat(ino, Boolean(opts?.bigint))
      if (opts?.throwIfNoEntry === false) return undefined
      throw Object.assign(new Error(`ENOENT: ${s}`), { code: 'ENOENT' })
    }
    return origStat(p, opts)
  })
  t.mock.method(fs, 'readdirSync', (p, opts) => {
    const s = String(p)
    if (s === 'C:\\') return ['Store']
    if (s === 'C:\\Store') return []
    if (s.startsWith('C:\\')) throw Object.assign(new Error(`ENOENT: ${s}`), { code: 'ENOENT' })
    return origReaddir(p, opts)
  })
  t.mock.method(fs.realpathSync, 'native', (p, opts) => {
    const s = String(p)
    if (s.startsWith('C:\\')) {
      if (existingDirs.has(s)) return s
      throw Object.assign(new Error(`ENOENT: ${s}`), { code: 'ENOENT' })
    }
    return origRealpathNative(p, opts)
  })

  // 1) With Win32 GetLastError() === 3 (ERROR_PATH_NOT_FOUND): absent C:\Store\Missing throws ENOENT, NOT ELOOP!
  assert.throws(() => assertDirectoryChain('C:\\Store\\Missing'), { code: 'ENOENT' })
  assert.throws(
    () => openNoFollow('C:\\Store\\Missing\\.blobs-tx.epoch', fs.constants.O_RDONLY),
    { code: 'ENOENT' },
  )
  assert.equal(readBlobsTxEpoch('C:\\Store\\Missing'), null)

  // 2) Full read-only TrackedGraphStore inspection on never-created C:\Store\Missing -> NEVER_CREATED!
  const roStore = new TrackedGraphStore({
    projectRoot: 'C:\\Store',
    directory: 'C:\\Store\\Missing',
    platform: 'win32',
    codec: null,
    readOnly: true,
    validator: validate,
    updateValidator: validateUpdate,
  })
  const inspected = roStore.inspect()
  assert.equal(inspected.state, null)
  assert.deepEqual(inspected.presence, { state: 'NEVER_CREATED', previouslyCommitted: false })
  assert.equal(roStore.read(), null)

  // 3) Even when GetLastError() returns 0 (unmapped), lstatSync fallback still maps absent path to ENOENT (never ELOOP)
  lastErrorHandler = () => 0
  assert.throws(() => assertDirectoryChain('C:\\Store\\Missing'), { code: 'ENOENT' })
  assert.equal(readBlobsTxEpoch('C:\\Store\\Missing'), null)
  assert.equal(roStore.inspect().presence.state, 'NEVER_CREATED')

  // 4) ERROR_ACCESS_DENIED (5) maps to EACCES, never ELOOP
  lastErrorHandler = () => 5
  assert.throws(() => assertNoReparse('C:\\Store\\Denied'), { code: 'EACCES' })

  // 5) Positive security control: genuine FILE_ATTRIBUTE_REPARSE_POINT (0x400) on existing ancestor STILL throws ELOOP!
  lastErrorHandler = () => 3
  attrTable.set('\\\\?\\C:\\Store', 0x410)
  assert.throws(() => assertNoReparse('C:\\Store'), { code: 'ELOOP' })
  assert.throws(() => assertDirectoryChain('C:\\Store\\Missing'), { code: 'ELOOP' })
  assert.throws(() => readBlobsTxEpoch('C:\\Store\\Missing'), { code: 'ELOOP' })
})

// =============================================================================
// 4. Pi R12 #8 (P2) — Case aliases of one Darwin directory (adapter vs Adapter,
//    same (dev, ino)) produce identical storePathKey, storage.identity(), and
//    workflowId (while distinct CS APFS dirs stay distinct)
// =============================================================================

test('Pi R12 #8: Darwin case aliases of one (dev, ino) directory (adapter vs Adapter) yield identical storePathKey, storage.identity(), bindings, and workflowId while CS siblings stay distinct', { skip: process.platform === 'win32' ? 'Requires case-sensitive POSIX/APFS filesystem, POSIX umask, or uninitialized koffi mock (covered on ubuntu-latest & macos-latest)' : false }, async t => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r12-8-')))
  t.after(() => __ufWinSafeRm(root))
  const projectRoot = path.join(root, 'project')
  const storageRoot = path.join(root, 'storage')
  const lowerDir = path.join(storageRoot, 'adapter')
  const upperDir = path.join(storageRoot, 'Adapter')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(lowerDir, { recursive: true, mode: 0o700 })

  // Part A: Case-insensitive Darwin APFS model (same (dev, ino) for adapter and Adapter)
  {
    const mapDarwinCi = p => {
      if (typeof p !== 'string') return p
      const prefix = storageRoot + '/'
      if (!p.startsWith(prefix)) return p
      const rest = p.slice(prefix.length)
      const slash = rest.indexOf('/')
      const first = slash === -1 ? rest : rest.slice(0, slash)
      const tail = slash === -1 ? '' : rest.slice(slash)
      if (first.toLowerCase() === 'adapter') return lowerDir + tail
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

    t.mock.method(fs, 'lstatSync', (p, opts) => origLstat(mapDarwinCi(p), opts))
    t.mock.method(fs, 'statSync', (p, opts) => origStat(mapDarwinCi(p), opts))
    t.mock.method(fs, 'readFileSync', (p, opts) => origReadFile(mapDarwinCi(p), opts))
    t.mock.method(fs, 'openSync', (p, flags, mode) => origOpen(mapDarwinCi(p), flags, mode))
    t.mock.method(fs, 'mkdirSync', (p, opts) => origMkdir(mapDarwinCi(p), opts))
    t.mock.method(fs, 'renameSync', (a, b) => origRename(mapDarwinCi(a), mapDarwinCi(b)))
    t.mock.method(fs, 'unlinkSync', p => origUnlink(mapDarwinCi(p)))
    t.mock.method(fs, 'readdirSync', (p, opts) => origReaddir(mapDarwinCi(p), opts))
    t.mock.method(fs, 'realpathSync', (p, opts) => origRealpath(mapDarwinCi(p), opts))

    // Exact same storePathKey, canonicalDirKey, storageBinding, witnessBinding!
    assert.equal(storePathKey(lowerDir, 'darwin'), storePathKey(upperDir, 'darwin'))
    assert.equal(canonicalDirKey(lowerDir, 'darwin'), canonicalDirKey(upperDir, 'darwin'))
    assert.equal(
      storageBinding(storageRoot, lowerDir, 'darwin'),
      storageBinding(storageRoot, upperDir, 'darwin'),
    )
    assert.equal(
      witnessBinding(storageRoot, lowerDir, 'dynamic-context.json', 'darwin'),
      witnessBinding(storageRoot, upperDir, 'dynamic-context.json', 'darwin'),
    )

    // Files store created via `adapter` reopens cleanly via `Adapter` with IDENTICAL storage.identity() and workflowId!
    const hostLower = createPiHost({
      projectRoot,
      storageRoot,
      directory: lowerDir,
      storageFormat: 'files',
      platform: 'darwin',
    })
    const hostUpper = createPiHost({
      projectRoot,
      storageRoot,
      directory: upperDir,
      storageFormat: 'files',
      platform: 'darwin',
      readOnly: true,
    })
    try {
      assert.equal(
        hostLower.storage.identity(),
        hostUpper.storage.identity(),
        'Darwin CI APFS aliases adapter vs Adapter MUST produce identical storage.identity()',
      )
      const engineLower = new UnitFlowEngine({
        host: hostLower,
        config: {
          projectRoot,
          storageRoot,
          directory: lowerDir,
          provider: 'mock',
          model: 'mock',
          transport: 'direct',
          direct: { durable: true, runtime: { modules: ['state'] } },
        },
      })
      const engineUpper = new UnitFlowEngine({
        host: hostUpper,
        config: {
          projectRoot,
          storageRoot,
          directory: upperDir,
          provider: 'mock',
          model: 'mock',
          transport: 'direct',
          direct: { durable: true, runtime: { modules: ['state'] } },
        },
      })
      try {
        assert.equal(
          engineLower.workflowId,
          engineUpper.workflowId,
          'Core workflowId MUST match across Darwin CI APFS case aliases',
        )
      } finally {
        await engineUpper.close()
        await engineLower.close()
      }
    } finally {
      await hostUpper.storage.close()
      await hostLower.storage.close()
    }

    // Pre-existing legacy Darwin marker carrying raw `Adapter` binding is accepted & upgraded!
    const rawUpperBinding = sha256Hex(JSON.stringify([storageRoot, upperDir]))
    assert.ok(
      legacyStorageBindings(storageRoot, lowerDir, 'darwin').includes(rawUpperBinding),
      'legacyStorageBindings must include verified same-(dev, ino) case alias on darwin',
    )
    assert.ok(
      alternateStorageBindings(storageRoot, lowerDir, 'darwin').includes(rawUpperBinding),
      'alternateStorageBindings must include verified same-(dev, ino) case alias on darwin',
    )
    const rawUpperWitness = sha256Hex(JSON.stringify({
      directory: upperDir,
      file: 'dynamic-context.json',
      projectRoot: storageRoot,
    }))
    assert.ok(
      legacyWitnessBindings(storageRoot, lowerDir, path.join(lowerDir, 'dynamic-context.json'), 'darwin').includes(rawUpperWitness),
      'legacyWitnessBindings must include verified same-(dev, ino) case alias on darwin',
    )

    const formatMarker = path.join(lowerDir, '.workflow-format-v1')
    fs.writeFileSync(formatMarker, `files:${rawUpperBinding}\n`, { mode: 0o600 })
    assert.equal(
      openWorkflowStorage({ projectRoot, storageRoot, directory: lowerDir, storageFormat: 'files', platform: 'darwin', readOnly: true }),
      null,
    )
    assert.equal(
      openWorkflowStorage({ projectRoot, storageRoot, directory: lowerDir, storageFormat: 'files', platform: 'darwin' }),
      null,
    )
    assert.equal(origReadFile(formatMarker, 'utf8'), `files:${storageBinding(storageRoot, lowerDir, 'darwin')}\n`)

    t.mock.restoreAll()
  }

  // Part B: Case-SENSITIVE Darwin APFS — distinct `adapter` and `Adapter` directories (different inodes) MUST stay distinct!
  {
    fs.mkdirSync(upperDir, { mode: 0o700 })
    assert.notEqual(fs.lstatSync(lowerDir).ino, fs.lstatSync(upperDir).ino)

    assert.notEqual(storePathKey(lowerDir, 'darwin'), storePathKey(upperDir, 'darwin'))
    assert.notEqual(
      storageBinding(storageRoot, lowerDir, 'darwin'),
      storageBinding(storageRoot, upperDir, 'darwin'),
    )
    assert.equal(
      alternateStorageBindings(storageRoot, upperDir, 'darwin').includes(storageBinding(storageRoot, lowerDir, 'darwin')),
      false,
      'distinct case-sensitive APFS siblings MUST NOT cross-accept bindings',
    )

    const adapterLower = createPiStorageAdapter({ projectRoot, storageRoot, directory: lowerDir, storageFormat: 'files', platform: 'darwin', readOnly: true })
    const adapterUpper = createPiStorageAdapter({ projectRoot, storageRoot, directory: upperDir, storageFormat: 'files', platform: 'darwin', readOnly: true })
    try {
      assert.notEqual(adapterLower.identity(), adapterUpper.identity())
    } finally {
      await adapterLower.close()
      await adapterUpper.close()
    }

    // Copying lowerDir's marker into distinct upperDir MUST reject with WORKFLOW_STORAGE_IDENTITY_MISMATCH!
    fs.copyFileSync(path.join(lowerDir, '.workflow-format-v1'), path.join(upperDir, '.workflow-format-v1'))
    assert.throws(
      () => openWorkflowStorage({ projectRoot, storageRoot, directory: upperDir, storageFormat: 'files', platform: 'darwin', readOnly: true }),
      { code: 'WORKFLOW_STORAGE_IDENTITY_MISMATCH' },
    )
  }
})

// =============================================================================
// 5. Pi R12 #10 (P2) — Session operations check active/bound sessionId and
//    NEVER leak or act on the wrong Pi session
// =============================================================================

test('Pi R12 #10: session.history/userMessages/authority/isController/isPlanOnly/cancelActive/askUser refuse to act on or leak active session A when called for session B', async t => {
  const ws = createTempWorkspace('pi-r12-10-')
  t.after(ws.cleanup)

  let activeSid = 'session-A'
  let abortCalls = 0
  let promptCalls = 0
  const entries = [
    { id: 'm1', type: 'message', message: { role: 'user', content: 'Secret task for session A' } },
    { id: 'm2', type: 'message', message: { role: 'assistant', content: [{ type: 'text', text: 'Reply for A' }] } },
  ]
  const ctx = {
    cwd: ws.projectRoot,
    hasUI: true,
    sessionManager: {
      getSessionId: () => activeSid,
      getEntries: () => entries,
      getBranch: () => entries,
    },
    ui: {
      input: async () => { promptCalls++; return 'user-input-A' },
      notify() {},
    },
    abort() { abortCalls++ },
  }
  const pi = {
    getActiveTools: () => ['read', 'write'],
    appendEntry() {},
    sendMessage() {},
  }
  const services = piSessionServices(pi, {}, () => ctx, { isPlanOnly: () => true })
  const host = createPiHost({ ...ws, storageFormat: 'files' }, services)
  t.after(() => host.storage.close())

  // Calling with mismatched session 'session-B' MUST NOT return A's data or invoke A's callbacks!
  assert.deepEqual(host.session.history('session-B'), [])
  assert.deepEqual(host.session.userMessages('session-B'), [])
  assert.equal(host.session.authority('session-B'), null)
  assert.notEqual(host.session.authorityHash('session-B'), host.session.authorityHash('session-A'))
  assert.equal(host.session.isController('session-B'), false)
  assert.equal(host.session.isPlanOnly('session-B'), false)
  assert.equal(host.session.cancelActive('session-B'), false)
  assert.equal(abortCalls, 0, 'cancelActive("session-B") MUST NOT invoke session A abort callback')
  assert.equal(await host.session.askUser('session-B', { question: 'Proceed?' }), null)
  assert.equal(promptCalls, 0, 'askUser("session-B") MUST NOT prompt session A UI')

  // If session B has its own separately stored command record in SQLite, history('session-B')
  // returns ONLY session B's record and NEVER session A's messages!
  host.session.appendRecord('session-B', 'command', { id: 'cmd-b1', args: 'Task stored for B only' })
  const historyB = host.session.history('session-B')
  assert.equal(historyB.length, 1)
  assert.equal(historyB[0].id, 'cmd-b1')
  assert.equal(historyB[0].text, 'Task stored for B only')
  assert.ok(!historyB.some(r => JSON.stringify(r).includes('Secret task for session A')))
  const userMsgsB = host.session.userMessages('session-B')
  assert.equal(userMsgsB.length, 1)
  assert.equal(userMsgsB[0].text, 'Task stored for B only')

  // Matching session 'session-A' works completely as expected!
  const historyA = host.session.history('session-A')
  assert.equal(historyA.length, 2)
  assert.equal(historyA[0].text, 'Secret task for session A')
  assert.equal(host.session.authority('session-A')?.sessionId, 'session-A')
  assert.equal(host.session.isController('session-A'), true)
  assert.equal(host.session.isPlanOnly('session-A'), true)
  assert.equal(host.session.cancelActive('session-A'), true)
  assert.equal(abortCalls, 1)
  assert.equal(await host.session.askUser('session-A', { question: 'Proceed?' }), 'user-input-A')
  assert.equal(promptCalls, 1)

  // If Pi's live context switches away from 'session-A' to 'session-C', stale 'session-A' host stops acting on it!
  activeSid = 'session-C'
  assert.deepEqual(host.session.history('session-A'), [])
  assert.equal(host.session.authority('session-A'), null)
  assert.equal(host.session.isController('session-A'), false)
  assert.equal(host.session.isPlanOnly('session-A'), false)
  assert.equal(host.session.cancelActive('session-A'), false)
  assert.equal(abortCalls, 1, 'switched live session MUST NOT be aborted through stale session-A handle')
})

// =============================================================================
// 6. Pi R12 #11 (P2) — session.userMessages() ALWAYS includes required top-level
//    `text` property matching UnitFlowCore/protocol.d.ts:226
// =============================================================================

test('Pi R12 #11: session.userMessages() and historyRows() include required top-level string `text` on every user row', async t => {
  const ws = createTempWorkspace('pi-r12-11-')
  t.after(ws.cleanup)

  const entries = [
    { id: 'u1', type: 'message', message: { role: 'user', content: 'Plain string task' } },
    {
      id: 'u2',
      type: 'message',
      message: {
        role: 'user',
        content: [
          { type: 'text', text: 'First paragraph' },
          { type: 'image', data: 'abc' },
          { type: 'text', text: 'Second paragraph' },
        ],
      },
    },
    {
      id: 't1',
      type: 'custom',
      customType: 'pi-unitflow:task',
      data: { commandId: 'cmd-in-transcript', content: [{ type: 'text', text: 'Slash task text' }] },
    },
    { id: 'a1', type: 'message', message: { role: 'assistant', content: [{ type: 'text', text: 'Assistant reply' }] } },
  ]
  const manager = {
    getSessionId: () => 'sess-11',
    getEntries: () => entries,
    getBranch: () => entries,
  }

  // Direct historyRows() check
  const directRows = historyRows(manager)
  assert.equal(directRows[0].text, 'Plain string task')
  assert.equal(directRows[1].text, 'First paragraph\nSecond paragraph')
  assert.equal(directRows[2].text, 'Slash task text')
  assert.equal(directRows[3].text, 'Assistant reply')

  // Through createPiHost + piSessionServices + recovered SQLite command
  const ctx = { cwd: ws.projectRoot, sessionManager: manager, abort() {} }
  const host = createPiHost(
    { ...ws, storageFormat: 'files' },
    piSessionServices({ getActiveTools: () => ['read'] }, {}, () => ctx),
  )
  t.after(() => host.storage.close())

  host.session.appendRecord('sess-11', 'command', { id: 'cmd-ephemeral', args: 'Recovered ephemeral command' })
  const userMsgs = host.session.userMessages('sess-11')
  assert.equal(userMsgs.length, 4)
  for (const row of userMsgs) {
    assert.equal(typeof row.id, 'string', 'every userMessages row must have string id')
    assert.equal(typeof row.text, 'string', 'every userMessages row must have required top-level string text')
  }
  assert.deepEqual(
    userMsgs.map(r => r.text),
    ['Recovered ephemeral command', 'Plain string task', 'First paragraph\nSecond paragraph', 'Slash task text'],
  )

  // Also works when a custom services.history returns user rows omitting top-level `text`
  const customPorts = createSessionPorts(
    { directory: ws.directory },
    {
      sessionId: 'custom-s',
      authority: () => ({ sessionId: 'custom-s', planMode: false }),
      history: () => [{
        seq: 1,
        id: 'c1',
        kind: 'user',
        role: 'user',
        source: { kind: 'user' },
        content: [{ type: 'text', text: 'Synthesized from content parts' }],
      }],
    },
  )
  t.after(() => customPorts.close())
  const customMsgs = customPorts.session.userMessages('custom-s')
  assert.equal(customMsgs.length, 1)
  assert.equal(customMsgs[0].text, 'Synthesized from content parts')
})

// =============================================================================
// 7. Pi R12 #12 (P2) — session.commandArgs() returns null (never undefined)
//    for a missing command matching UnitFlowCore/protocol.d.ts:227
// =============================================================================

test('Pi R12 #12: session.commandArgs() returns null (never undefined) when command is absent and preserves string args when present', async t => {
  const ws = createTempWorkspace('pi-r12-12-')
  t.after(ws.cleanup)

  // Read-only host with absent pi-session.sqlite returns null without creating DB file
  const roHost = createPiHost({ ...ws, storageFormat: 'files', readOnly: true })
  t.after(() => roHost.storage.close())
  assert.strictEqual(roHost.session.commandArgs('sess-a', 'missing-cmd'), null)
  assert.equal(fs.existsSync(path.join(ws.directory, 'pi-session.sqlite')), false)

  // Writable host: missing returns null, present string returns exact string (including empty string), wrong session returns null
  const rwHost = createPiHost({ ...ws, storageFormat: 'files' })
  t.after(() => rwHost.storage.close())
  assert.strictEqual(rwHost.session.commandArgs('sess-a', 'missing-cmd'), null)

  rwHost.session.appendRecord('sess-a', 'command', { id: 'cmd-1', args: 'Build release' })
  rwHost.session.appendRecord('sess-a', 'command', { id: 'cmd-empty', args: '' })
  rwHost.session.appendRecord('sess-a', 'command', { id: 'cmd-no-args' })

  assert.strictEqual(rwHost.session.commandArgs('sess-a', 'cmd-1'), 'Build release')
  assert.strictEqual(rwHost.session.commandArgs('sess-a', 'cmd-empty'), '')
  assert.strictEqual(rwHost.session.commandArgs('sess-a', 'cmd-no-args'), null)
  assert.strictEqual(rwHost.session.commandArgs('sess-a', 'cmd-unknown'), null)
  assert.strictEqual(rwHost.session.commandArgs('sess-b', 'cmd-1'), null)
})

// =============================================================================
// 8. OC R11 #1 (P1) — SQLite logicalKey preserves literal `\` on POSIX so
//    finance\weekly/report.txt and finance/weekly/report.txt store as two rows
// =============================================================================

test('OC R11 #1: SQLite logicalKey, WorkflowDatabase, and PiBlobStore preserve literal backslash on POSIX while normalizing on win32', async t => {
  // Direct logicalKey() checks
  assert.equal(logicalKey('finance\\weekly/report.txt', 'linux'), 'finance\\weekly/report.txt')
  assert.equal(logicalKey('finance\\weekly/report.txt', 'darwin'), 'finance\\weekly/report.txt')
  assert.equal(logicalKey('finance\\weekly/report.txt', 'win32'), 'finance/weekly/report.txt')

  if (process.platform === 'win32') return

  const ws = createTempWorkspace('pi-r12-oc11-1-')
  t.after(ws.cleanup)

  const bsKey = 'finance\\weekly/report.txt'
  const slashKey = 'finance/weekly/report.txt'

  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  try {
    const w1 = adapter.blobs.writeBytes(bsKey, Buffer.from('backslash-payload'))
    const w2 = adapter.blobs.writeBytes(slashKey, Buffer.from('slash-payload'))
    assert.notEqual(w1.sha256, w2.sha256)
    assert.equal(adapter.blobs.readText(bsKey), 'backslash-payload')
    assert.equal(adapter.blobs.readText(slashKey), 'slash-payload')
    assert.deepEqual(adapter.blobs.list().sort(), ['finance', 'finance\\weekly'].sort())
    assert.deepEqual(adapter.blobs.list('finance\\weekly'), ['report.txt'])
    assert.deepEqual(adapter.blobs.list('finance/weekly'), ['report.txt'])
    assert.equal(adapter.evidence.same('ledger', bsKey, slashKey), false)
    assert.equal(adapter.evidence.readText('ledger', bsKey), 'backslash-payload')
    assert.equal(adapter.evidence.readText('ledger', slashKey), 'slash-payload')
    assert.equal(adapter.evidence.verify('ledger', { ref: bsKey, sha256: w1.sha256 }).sha256, w1.sha256)
    assert.equal(adapter.evidence.verify('ledger', { ref: slashKey, sha256: w2.sha256 }).sha256, w2.sha256)
  } finally {
    await adapter.close()
  }

  // Reopen BOTH read-only AND writable: genuine POSIX backslash row survives without WORKFLOW_STORAGE_KEY_COLLISION!
  for (const readOnly of [true, false]) {
    const reopened = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite', readOnly })
    try {
      assert.equal(reopened.blobs.readText(bsKey), 'backslash-payload')
      assert.equal(reopened.blobs.readText(slashKey), 'slash-payload')
      assert.deepEqual(reopened.blobs.list().sort(), ['finance', 'finance\\weekly'].sort())
      assert.deepEqual(reopened.blobs.list('finance\\weekly'), ['report.txt'])
      assert.deepEqual(reopened.blobs.list('finance/weekly'), ['report.txt'])
    } finally {
      await reopened.close()
    }
  }
})

// =============================================================================
// 9. OC R11 #6 (P2) — evidence.same propagates OS/FS/storage errors instead of
//    silently converting ESTALE/ETIMEDOUT/EACCES/ELOOP/etc. into false
// =============================================================================

test('OC R11 #6: evidence.same propagates ESTALE, ETIMEDOUT, EACCES, EPERM, ELOOP, EIO, and EBUSY while returning false for deterministic invalid/outside paths', async t => {
  const ws = createTempWorkspace('pi-r12-oc11-6-')
  t.after(ws.cleanup)

  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(() => adapter.close())
  adapter.blobs.writeBytes('note.txt', Buffer.from('ok'))
  fs.writeFileSync(path.join(ws.projectRoot, 'ws.txt'), 'ok', { mode: 0o600 })

  // Deterministic invalid/escape/reserved cases still return false
  assert.equal(adapter.evidence.same('ledger', '../outside', '../outside'), false)
  assert.equal(adapter.evidence.same('ledger', 'dynamic-context.json', 'dynamic-context.json'), false)
  assert.equal(adapter.evidence.same('ledger', 'note.txt', 'other.txt'), false)
  assert.equal(adapter.evidence.same('ledger', 'note.txt', 'note.txt'), true)

  const origLstat = fs.lstatSync
  for (const code of ['ESTALE', 'ETIMEDOUT', 'EACCES', 'EPERM', 'EIO', 'EBUSY', 'EMFILE', 'ENOMEM', 'EAGAIN', 'ELOOP']) {
    t.mock.method(fs, 'lstatSync', (p, opts) => {
      if (String(p).endsWith('note.txt')) {
        throw Object.assign(new Error(`${code}: simulated OS failure`), { code })
      }
      return origLstat(p, opts)
    })
    assert.throws(
      () => adapter.evidence.same('ledger', 'note.txt', 'note.txt'),
      { code },
      `evidence.same MUST propagate ${code} instead of converting it to false`,
    )
    t.mock.restoreAll()
  }
})

// =============================================================================
// 10. OC R11 #7 (P2) — evidence.current('ledger', ref) returns { status: 'MISSING' }
//     on a never-created read-only ledger instead of throwing ENOENT
// =============================================================================

test('OC R11 #7: evidence.current("ledger", ref) returns MISSING on a never-created read-only ledger without creating directories while still rejecting symlinks and transient errors', async t => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r12-oc11-7-')))
  t.after(() => __ufWinSafeRm(root))

  const projectRoot = path.join(root, 'project')
  const storageRoot = path.join(root, 'storage')
  const missingLedgerDir = path.join(storageRoot, 'never-created-workflow')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(storageRoot, { recursive: true, mode: 0o700 })

  const roAdapter = createPiStorageAdapter({
    projectRoot,
    storageRoot,
    directory: missingLedgerDir,
    storageFormat: 'auto',
    readOnly: true,
  })
  t.after(() => roAdapter.close())

  const expectedSha = sha256Hex('future-notes')
  const current = roAdapter.evidence.current('ledger', {
    ref: 'absent-subfolder/notes.txt',
    sha256: expectedSha,
  })
  assert.deepEqual(current, {
    ref: 'absent-subfolder/notes.txt',
    acceptedSha256: expectedSha,
    currentSha256: null,
    status: 'MISSING',
  })
  assert.equal(
    roAdapter.evidence.same('ledger', 'absent-subfolder/notes.txt', 'absent-subfolder/notes.txt'),
    true,
  )
  assert.equal(fs.existsSync(missingLedgerDir), false, 'read-only evidence.current MUST NOT create absent ledger dir')

  // Escape & reserved paths STILL reject
  assert.throws(
    () => roAdapter.evidence.current('ledger', { ref: '../escape.txt', sha256: expectedSha }),
    { message: 'INVALID_EVIDENCE_PATH' },
  )
  assert.throws(
    () => roAdapter.evidence.current('ledger', { ref: 'dynamic-context.json', sha256: expectedSha }),
    { code: 'WORKFLOW_STORAGE_RESERVED_PATH' },
  )

  // Transient EACCES/EIO on ancestor MUST propagate (never return MISSING)
  const origLstat = fs.lstatSync
  t.mock.method(fs, 'lstatSync', (p, opts) => {
    if (String(p) === storageRoot) {
      throw Object.assign(new Error('EACCES: simulated permission error'), { code: 'EACCES' })
    }
    return origLstat(p, opts)
  })
  assert.throws(
    () => roAdapter.evidence.current('ledger', { ref: 'absent-subfolder/notes.txt', sha256: expectedSha }),
    { code: 'EACCES' },
  )
  t.mock.restoreAll()

  // Symlink ancestor beneath absent ledger STILL rejects at construction AND on TOCTOU swap!
  if (process.platform !== 'win32') {
    const outsideDir = path.join(root, 'outside')
    fs.mkdirSync(outsideDir, { recursive: true, mode: 0o700 })
    const symDir = path.join(storageRoot, 'sym-ancestor')
    fs.symlinkSync(outsideDir, symDir)
    assert.throws(
      () => createPiStorageAdapter({
        projectRoot,
        storageRoot,
        directory: path.join(symDir, 'never-created-under-sym'),
        storageFormat: 'auto',
        readOnly: true,
      }),
      { code: 'INVALID_STORE_DIRECTORY' },
    )
    // TOCTOU: replace absent ledger path with a symlink after opening read-only adapter
    const toctouDir = path.join(storageRoot, 'toctou-ledger')
    const toctouAdapter = createPiStorageAdapter({
      projectRoot,
      storageRoot,
      directory: toctouDir,
      storageFormat: 'auto',
      readOnly: true,
    })
    t.after(() => toctouAdapter.close())
    fs.symlinkSync(outsideDir, toctouDir)
    assert.throws(
      () => toctouAdapter.evidence.current('ledger', { ref: 'absent-subfolder/notes.txt', sha256: expectedSha }),
      { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
    )
    // Direct platform/evidence.mjs realProjectPath also rejects symlink ancestor above absent root
    assert.throws(
      () => realProjectPath(
        path.join(symDir, 'never-created-under-sym'),
        path.join(symDir, 'never-created-under-sym', 'absent-subfolder', 'notes.txt'),
        { directory: false, allowMissing: true },
      ),
      { code: 'PROJECT_SYMLINK_REJECTED' },
    )
  }
})

// =============================================================================
// 11. OC R11 #8 (P2) — Strict RFC 4122 UUIDv4 regex on stale-pin sweeper
// =============================================================================

test('OC R11 #8: #sweepStalePinDirs() preserves non-UUIDv4 .blobs-tx.pins-* dirs while sweeping genuine RFC 4122 UUIDv4 stale pin dirs', async t => {
  const ws = createTempWorkspace('pi-r12-oc11-8-')
  t.after(ws.cleanup)

  const badVersionAndVariant = path.join(ws.directory, '.blobs-tx.pins-12345678-1234-f123-7123-123456789abc')
  const badVersionOnly = path.join(ws.directory, '.blobs-tx.pins-12345678-1234-1123-8123-123456789abc')
  const badVariantOnly = path.join(ws.directory, '.blobs-tx.pins-12345678-1234-4123-c123-123456789abc')
  const validUuidV4 = path.join(ws.directory, '.blobs-tx.pins-12345678-1234-4123-9123-123456789abc')

  for (const dir of [badVersionAndVariant, badVersionOnly, badVariantOnly, validUuidV4]) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(dir, 'pin-1'), 'data', { mode: 0o600 })
  }

  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'files' })
  t.after(() => adapter.close())
  // Trigger a clean-epoch writable operation to invoke #sweepStalePinDirs()
  adapter.blobs.writeBytes('trigger.txt', Buffer.from('go'))

  // All 3 non-UUIDv4 directories MUST be preserved untouched!
  assert.equal(fs.existsSync(path.join(badVersionAndVariant, 'pin-1')), true, 'non-UUIDv4 (version f, variant 7) MUST NOT be swept')
  assert.equal(fs.existsSync(path.join(badVersionOnly, 'pin-1')), true, 'non-UUIDv4 (version 1) MUST NOT be swept')
  assert.equal(fs.existsSync(path.join(badVariantOnly, 'pin-1')), true, 'non-UUIDv4 (variant c) MUST NOT be swept')

  // Genuine RFC 4122 UUIDv4 stale pin dir IS swept cleanly!
  assert.equal(fs.existsSync(validUuidV4), false, 'genuine RFC 4122 UUIDv4 stale pin dir MUST be swept')
})
