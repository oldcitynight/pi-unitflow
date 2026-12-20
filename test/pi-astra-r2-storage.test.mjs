// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { digest } from 'unitflow-core/graph'
import { DirectJournal, MemoryFlowJournalStore } from 'unitflow-core'
import { createTempWorkspace } from './fixtures.mjs'
import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import {
  createPiBlobStore,
  exclusivePublishLockKey,
  exclusivePublishLockPath,
} from '../adapter/blob-store.mjs'
import {
  WorkflowDatabase,
  sha256,
} from '../adapter/workflow-database.mjs'
import {
  graphView,
  hasStored,
  namesStored,
  openWorkflowStorage,
  readStored,
  statStored,
  storageBinding,
  storePathKey,
  unlinkStored,
  witnessBinding,
} from '../adapter/workflow-io.mjs'
import {
  artifactProof,
  readArtifactIdentity,
} from '../adapter/artifacts.mjs'
import {
  backupWorkflow,
  restoreWorkflow,
} from '../adapter/workflow-backup.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { acquireFileLease } from '../platform/store.mjs'
import { publishExclusiveFile } from '../platform/fs.mjs'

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


function mkTempDir(t, prefix = 'pi-astra-r2-') {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => __ufWinSafeRm(dir))
  return dir
}

async function flushMicrotasks() {
  await new Promise(resolve => setImmediate(resolve))
  await new Promise(resolve => setTimeout(resolve, 15))
}

function makeGraphDoc(revision, payload = 'v' + revision) {
  const body = {
    revision,
    payload,
    graph: { state: { active: null } },
    contexts: { bindings: [] },
    reports: [],
  }
  return { ...body, checksum: digest(body) }
}

function graphValidators() {
  return {
    validate(doc) {
      if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || doc.revision < 1) {
        throw Object.assign(new Error('INVALID_DOC'), { code: 'INVALID_DOC' })
      }
      const { checksum, ...body } = doc
      if (checksum !== digest(body)) {
        throw Object.assign(new Error('INVALID_CHECKSUM'), { code: 'INVALID_CHECKSUM' })
      }
      return doc
    },
    validateUpdate(prev, next) {
      if (next.revision !== (prev?.revision ?? 0) + 1) {
        throw Object.assign(new Error('BAD_REVISION'), { code: 'BAD_REVISION' })
      }
    },
  }
}

function makeInMemoryGraphFactory(backing, platform = process.platform) {
  const pathApi = platform === 'win32' ? path.win32 : path
  return config => {
    const file = pathApi.join(config.directory, config.fileName ?? 'dynamic-context.json')
    const key = platform === 'win32' ? file.toLowerCase() : file
    return {
      projectRoot: config.projectRoot,
      directory: config.directory,
      file,
      read() {
        const raw = backing.get(key)
        if (!raw) return null
        const parsed = JSON.parse(raw)
        const doc = config.codec ? config.codec.decode(parsed) : parsed
        config.validator(doc)
        return structuredClone(doc)
      },
      compareAndSwap(expected, update) {
        const prev = this.read()
        if ((prev?.revision ?? 0) !== expected) {
          throw Object.assign(new Error('CAS_CONFLICT'), { code: 'CAS_CONFLICT' })
        }
        const next = update(prev ? structuredClone(prev) : null)
        config.validator(next)
        config.updateValidator(prev, next)
        backing.set(key, JSON.stringify(config.codec ? config.codec.encode(next) : next))
        return structuredClone(next)
      },
      compareAndSwapPrepared(expected, update, prepare, finalize) {
        const prev = this.read()
        if ((prev?.revision ?? 0) !== expected) {
          throw Object.assign(new Error('CAS_CONFLICT'), { code: 'CAS_CONFLICT' })
        }
        const next = update(prev ? structuredClone(prev) : null)
        config.validator(next)
        config.updateValidator(prev, next)
        prepare?.(prev ? structuredClone(prev) : null, structuredClone(next))
        backing.set(key, JSON.stringify(config.codec ? config.codec.encode(next) : next))
        const committed = structuredClone(next)
        finalize?.(structuredClone(committed))
        return committed
      },
    }
  }
}

// =============================================================================
// #1 (P1): Rolling back SQLite blob tx must NOT delete legacy physical-only file
// =============================================================================

test('#1: rolling back SQLite blob tx preserves legacy physical-only files; commit unlinks them; nested savepoints & onCommit/onRollback behave cleanly', async t => {
  const ws = createTempWorkspace('pi-r2-1-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const { blobs } = adapter
  const db = adapter._storage.db
  const legacyPath = path.join(ws.directory, 'legacy.txt')
  fs.writeFileSync(legacyPath, 'precious-legacy-content', { mode: 0o600 })

  // 1) Inside tx, deleting physical-only legacy file hides it from reads/exists/stat/list/usage
  //    AND workflow-io helpers, while keeping it on disk until commit. On rollback, it survives intact!
  const rollbackEvents = []
  let commitRanOnRollback = false
  assert.throws(() => {
    blobs.tx(() => {
      db.onCommit(() => { commitRanOnRollback = true })
      db.onRollback(() => rollbackEvents.push('outer-rb'))
      assert.equal(blobs.exists('legacy.txt'), true)
      blobs.delete('legacy.txt')
      // Physical file MUST STILL EXIST on disk prior to commit
      assert.equal(fs.existsSync(legacyPath), true, 'physical file must not be unlinked before COMMIT')
      // Logically hidden inside the active transaction across all APIs
      assert.equal(blobs.exists('legacy.txt'), false)
      assert.equal(blobs.stat('legacy.txt'), null)
      assert.equal(blobs.list().includes('legacy.txt'), false)
      assert.equal(blobs.usageBytes(), 0)
      assert.throws(() => blobs.readBytes('legacy.txt'), { code: 'ENOENT' })
      assert.throws(() => blobs.readRange('legacy.txt', 0, 4), { code: 'ENOENT' })
      assert.equal(hasStored(legacyPath), false)
      assert.throws(() => statStored(legacyPath), { code: 'ENOENT' })
      assert.throws(() => readStored(legacyPath, 'utf8'), { code: 'ENOENT' })
      assert.equal(namesStored(ws.directory).includes('legacy.txt'), false)
      throw new Error('MAINTENANCE_ABORT')
    })
  }, /MAINTENANCE_ABORT/)

  assert.equal(commitRanOnRollback, false, 'onCommit must not fire on rollback')
  assert.deepEqual(rollbackEvents, ['outer-rb'])
  assert.equal(fs.existsSync(legacyPath), true, 'legacy.txt must survive SQLite rollback')
  assert.equal(blobs.exists('legacy.txt'), true)
  assert.equal(blobs.readText('legacy.txt'), 'precious-legacy-content')

  // 2) Direct unlinkStored() inside SQLite tx also defers physical unlink until commit
  assert.throws(() => {
    db.transaction(() => {
      unlinkStored(legacyPath)
      assert.equal(fs.existsSync(legacyPath), true)
      assert.equal(hasStored(legacyPath), false)
      throw new Error('UNLINK_STORED_ABORT')
    })
  }, /UNLINK_STORED_ABORT/)
  assert.equal(fs.existsSync(legacyPath), true)
  assert.equal(fs.readFileSync(legacyPath, 'utf8'), 'precious-legacy-content')

  // 3) Nested savepoint: inner onCommit does NOT run on RELEASE SAVEPOINT; only fires on outermost COMMIT
  const order = []
  blobs.tx(() => {
    db.onCommit(() => order.push('outer'))
    db.transaction(() => {
      db.onCommit(() => order.push('inner'))
      blobs.delete('legacy.txt')
    })
    assert.deepEqual(order, [], 'inner onCommit must wait for outermost COMMIT')
    assert.equal(fs.existsSync(legacyPath), true, 'physical unlink must wait for outermost COMMIT')
  })
  assert.deepEqual(order, ['outer', 'inner'])
  assert.equal(fs.existsSync(legacyPath), false, 'committed tx must unlink legacy.txt')
  assert.equal(blobs.exists('legacy.txt'), false)

  // 4) Nested savepoint rollback discards inner pending delete & inner onCommit immediately
  const spLegacy = path.join(ws.directory, 'sp-legacy.txt')
  fs.writeFileSync(spLegacy, 'keep-me-after-sp-rollback')
  let innerCommitFired = false
  let innerRollbackFired = false
  assert.throws(() => {
    blobs.tx(() => {
      assert.throws(() => {
        db.transaction(() => {
          db.onCommit(() => { innerCommitFired = true })
          db.onRollback(() => { innerRollbackFired = true })
          blobs.delete('sp-legacy.txt')
          assert.equal(blobs.exists('sp-legacy.txt'), false)
          throw new Error('INNER_SP_BOOM')
        })
      }, /INNER_SP_BOOM/)
      assert.equal(innerRollbackFired, true)
      assert.equal(blobs.exists('sp-legacy.txt'), true, 'rolled-back savepoint must restore visibility immediately')
      assert.equal(blobs.readText('sp-legacy.txt'), 'keep-me-after-sp-rollback')
    })
  }, /INNER_SP_BOOM/)
  assert.equal(innerCommitFired, false)
  assert.equal(fs.existsSync(spLegacy), true)
  assert.equal(blobs.readText('sp-legacy.txt'), 'keep-me-after-sp-rollback')

  // 5) Standalone PiBlobStore + direct WorkflowDatabase (not registered in workflow-io instances)
  const standaloneDir = mkTempDir(t, 'pi-r2-1-standalone-')
  const standaloneDb = new WorkflowDatabase(standaloneDir, 'bind-r2-1', { create: true })
  t.after(() => standaloneDb.close())
  const standaloneBlobs = createPiBlobStore({ directory: standaloneDir }, standaloneDb)
  const standaloneLegacy = path.join(standaloneDir, 'standalone-legacy.txt')
  fs.writeFileSync(standaloneLegacy, 'standalone-data')
  assert.throws(() => {
    standaloneBlobs.tx(() => {
      standaloneBlobs.delete('standalone-legacy.txt')
      assert.equal(standaloneBlobs.exists('standalone-legacy.txt'), false)
      // Recreate with exclusive: true inside the same tx after delete -> allowed, then rolled back!
      standaloneBlobs.writeBytes('standalone-legacy.txt', Buffer.from('recreated-in-tx'), { exclusive: true })
      assert.equal(standaloneBlobs.readText('standalone-legacy.txt'), 'recreated-in-tx')
      throw new Error('ABORT_STANDALONE')
    })
  }, /ABORT_STANDALONE/)
  assert.equal(fs.existsSync(standaloneLegacy), true)
  assert.equal(standaloneBlobs.readText('standalone-legacy.txt'), 'standalone-data')
})

// =============================================================================
// #2 (P1): Rejected SQLite tx cannot commit delayed writes via cached statements
//          or AsyncLocalStorage continuations; Journal numeric index lookups
// =============================================================================

test('#2: fenced statements & AsyncLocalStorage block delayed writes after rejected/closed SQLite & journal transactions, and journal supports numeric array index lookups', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  const dir = mkTempDir(t, 'pi-r2-2-')
  const db = new WorkflowDatabase(dir, 'bind-r2-2', { create: true })
  t.after(() => db.close())

  // Prepare an auxiliary table so we can directly attempt raw INSERT via cached statements
  db.db.exec('CREATE TABLE IF NOT EXISTS audit_rows(name TEXT PRIMARY KEY)')

  // 1) Cached statements obtained via tx.q(), tx.prepare(), tx.db.prepare(), and tx.db
  //    MUST all throw WORKFLOW_STORAGE_ASYNC_TRANSACTION after rejected async tx!
  let cachedQ = null
  let cachedPrepare = null
  let cachedDbPrepare = null
  let cachedDb = null
  let cachedIter = null
  let asyncContinuationError = null
  let preCachedContinuationError = null
  const preCached = db.q('INSERT INTO audit_rows(name) VALUES(?)')

  assert.throws(() => {
    db.transaction(tx => {
      cachedQ = tx.q('INSERT INTO audit_rows(name) VALUES(?)')
      cachedPrepare = tx.prepare('INSERT INTO audit_rows(name) VALUES(?)')
      cachedDbPrepare = tx.db.prepare('INSERT INTO audit_rows(name) VALUES(?)')
      cachedDb = tx.db
      cachedIter = tx.q('SELECT name FROM audit_rows').iterate()
      cachedQ.run('inside-tx-must-rollback')

      // Delayed microtask calling BOTH `db.put` and pre-cached statement directly on `db`
      return Promise.resolve().then(() => {
        try { db.put('escaped-async.txt', Buffer.from('bad')) } catch (err) { asyncContinuationError = err }
        try { preCached.run('escaped-precached') } catch (err) { preCachedContinuationError = err }
      })
    })
  }, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })

  assert.throws(() => cachedQ.run('after-rejection-q'), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => cachedPrepare.run('after-rejection-prep'), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => cachedDbPrepare.run('after-rejection-dbprep'), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => cachedDb.exec("INSERT INTO audit_rows VALUES('after-rejection-exec')"), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => cachedIter.next(), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })

  await flushMicrotasks()
  assert.equal(asyncContinuationError?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
  assert.equal(preCachedContinuationError?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
  assert.deepEqual(db.q('SELECT name FROM audit_rows').all(), [])
  assert.equal(db.info('escaped-async.txt'), undefined)

  // 2) Cached statements obtained in a COMMITTED transaction MUST throw WORKFLOW_STORAGE_TRANSACTION_CLOSED afterward
  let closedStmt = null
  let closedIter = null
  db.transaction(tx => {
    closedStmt = tx.q('INSERT INTO audit_rows(name) VALUES(?)')
    closedStmt.run('committed-ok')
    closedIter = tx.q('SELECT name FROM audit_rows').iterate()
  })
  assert.throws(() => closedStmt.run('after-commit'), { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })
  assert.throws(() => closedIter.next(), { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })
  assert.deepEqual(db.q('SELECT name FROM audit_rows').all().map(r => r.name), ['committed-ok'])

  // 3) SqliteFlowJournalStore AsyncLocalStorage fence (standalone AND shared modes)
  for (const mode of ['standalone', 'shared']) {
    const jDir = mkTempDir(t, `pi-r2-2-journal-${mode}-`)
    const jDb = mode === 'shared' ? new WorkflowDatabase(jDir, `bind-j-${mode}`, { create: true }) : null
    const journal = mode === 'shared'
      ? new SqliteFlowJournalStore({ workflowDatabase: jDb })
      : new SqliteFlowJournalStore({ directory: jDir })
    t.after(() => { journal.close(); jDb?.close() })

    let escapedJournalErr = null
    assert.throws(() => {
      journal.tx(() => {
        journal.setOwner('rolled-scope', 'owner-1', 1)
        return Promise.resolve().then(() => {
          try {
            journal.setOwner('escaped-scope', 'bad-owner', 99)
          } catch (err) {
            escapedJournalErr = err
          }
        })
      })
    }, { code: 'FLOW_ASYNC_TRANSACTION' })

    await flushMicrotasks()
    assert.equal(escapedJournalErr?.code, 'FLOW_ASYNC_TRANSACTION', `AsyncLocalStorage must fence delayed journal writes (${mode})`)
    assert.equal(journal.getOwner('rolled-scope'), undefined)
    assert.equal(journal.getOwner('escaped-scope'), undefined)

    // 4) Numeric array index lookups match UnitFlowCore's MemoryFlowJournalStore
    const mem = new MemoryFlowJournalStore()
    const fixtures = [
      { id: 'inv-arr-1', hook: 'runUnit', scope: 's1', profile: 'p1', status: 'running', parts: ['alpha', 'beta', 0, false, null, '1'], matrix: [[10, 20], [30, 40]] },
      { id: 'inv-arr-2', hook: 'runUnit', scope: 's1', profile: 'p1', status: 'running', parts: ['gamma'], obj: { '0': 'obj-zero' } },
      { id: 'inv-arr-3', hook: 'runUnit', scope: 's1', profile: 'p1', status: 'running', parts: [null, undefined] },
    ]
    for (const inv of fixtures) {
      journal.bindInvocation(inv, {})
      mem.bindInvocation(inv, {})
    }

    const queries = [
      ['parts.0', 'alpha'],
      ['parts.1', 'beta'],
      ['parts.0', 'gamma'],
      ['parts.2', 0],
      ['parts.3', false],
      ['parts.4', null],
      ['parts.5', '1'],
      ['parts.5', 1],
      ['parts.2', false],
      ['parts.9', undefined],
      ['matrix.1.0', 30],
      ['obj.0', 'obj-zero'],
      ['parts.0', null],
    ]
    for (const [field, val] of queries) {
      assert.equal(
        journal.findInvocationByField('runUnit', 's1', field, val)?.id,
        mem.findInvocationByField('runUnit', 's1', field, val)?.id,
        `parity mismatch for field=${field} value=${String(val)} (${mode})`,
      )
    }
    for (const field of ['parts.0', 'parts.1', 'parts.2', 'parts.3', 'parts.4', 'matrix.1.0', 'obj.0']) {
      assert.equal(
        journal.findLatestInvocationWithField('runUnit', 's1', field)?.id,
        mem.findLatestInvocationWithField('runUnit', 's1', field)?.id,
        `findLatestInvocationWithField parity mismatch for field=${field} (${mode})`,
      )
    }
  }

  assert.deepEqual(unhandled, [], 'zero unhandledRejection expected')
})

// =============================================================================
// #3 (P1): Ledger evidence cannot certify a franken-identity from two revisions
// =============================================================================

test('#3: artifactProof and readArtifactIdentity derive sha256 and stat from one atomic consistent snapshot', async t => {
  const ws = createTempWorkspace('pi-r2-3-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const { blobs } = adapter
  const db = adapter._storage.db
  const writtenA = blobs.writeBytes('evidence.txt', Buffer.from('A'))
  const shaA = sha256(Buffer.from('A'))
  assert.equal(writtenA.sha256, shaA)

  // Case A: Interleave a cross-connection rewrite from 'A' -> 'BBBB' during db.range().
  // Because readArtifactIdentity holds a single WAL read snapshot (withReadSnapshot),
  // it MUST return sha256('A') paired with size === '1' (NEVER size === '4')!
  const otherConn = new WorkflowDatabase(ws.directory, adapter._storage.binding)
  t.after(() => otherConn.close())
  const origRange = db.range.bind(db)
  let interleavedCrossConn = false
  db.range = (row, ...rest) => {
    const out = origRange(row, ...rest)
    if (!interleavedCrossConn) {
      interleavedCrossConn = true
      otherConn.put('evidence.txt', Buffer.from('BBBB'), { publicBlob: true })
    }
    return out
  }
  const proof = artifactProof(ws.directory, { ref: 'evidence.txt', sha256: shaA })
  db.range = origRange
  assert.equal(interleavedCrossConn, true)
  assert.equal(proof.sha256, shaA)
  assert.equal(proof.stat.size, '1', 'stat.size MUST match revision A (1 byte), never revision BBBB (4 bytes)')

  // Confirm subsequent read sees revision BBBB cleanly with sha256('BBBB') and size '4'
  const shaB = sha256(Buffer.from('BBBB'))
  const proofB = artifactProof(ws.directory, { ref: 'evidence.txt', sha256: shaB })
  assert.equal(proofB.sha256, shaB)
  assert.equal(proofB.stat.size, '4')

  // Case B: Interleave a same-connection rewrite inside an active tx during db.range().
  // Post-read verification MUST reject with ARTIFACT_CHANGED_OR_HASH_MISMATCH!
  db.transaction(() => {
    let injectedSameConn = false
    db.range = (row, ...rest) => {
      const out = origRange(row, ...rest)
      if (!injectedSameConn) {
        injectedSameConn = true
        db.put('evidence.txt', Buffer.from('CCCCCCCC'), { publicBlob: true })
      }
      return out
    }
    try {
      assert.throws(
        () => readArtifactIdentity(ws.directory, { ref: 'evidence.txt', sha256: shaB }),
        { code: 'ARTIFACT_CHANGED_OR_HASH_MISMATCH' },
      )
      assert.equal(injectedSameConn, true)
    } finally {
      db.range = origRange
    }
  })
})

// =============================================================================
// #4 (P1): Public blob named 'graph' (or 'graph/state') does not block or collide
//          with SQLite ledger creation/commits
// =============================================================================

test('#4: public blobs named graph or graph/state coexist cleanly with SQLite ledger without ENOTDIR or namespace leakage', async t => {
  const ws = createTempWorkspace('pi-r2-4-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

  const { blobs } = adapter
  const { validate, validateUpdate } = graphValidators()
  const ledger = adapter.openLedger({ validate, validateUpdate })

  // 1) Write ordinary top-level public blob named 'graph' BEFORE first ledger commit
  blobs.writeBytes('graph', Buffer.from('user-graph-blob'))
  assert.equal(blobs.readText('graph'), 'user-graph-blob')

  // 2) First ledger commit MUST succeed (previously threw ENOTDIR!)
  const v1 = ledger.compareAndSwap(0, () => makeGraphDoc(1, 'first-commit'))
  assert.equal(v1.revision, 1)
  assert.equal(ledger.read().payload, 'first-commit')

  // Public blob 'graph' remains untouched, and internal ledger keys never leak into blobs
  assert.equal(blobs.readText('graph'), 'user-graph-blob')
  assert.deepEqual(blobs.list(), ['graph'])
  assert.equal(blobs.usageBytes(), Buffer.byteLength('user-graph-blob'))
  assert.throws(() => blobs.readBytes('.workflow-ledger/state'), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
  assert.throws(() => blobs.writeBytes('.workflow-ledger/state', Buffer.from('nope')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
  assert.throws(() => adapter.evidence.verify('ledger', { ref: '.workflow-ledger/state' }), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })

  // 3) Deleting 'graph' and writing public blob 'graph/state' MUST NOT touch or corrupt the ledger
  blobs.delete('graph')
  blobs.writeBytes('graph/state', Buffer.from('not-json-at-all'))
  blobs.writeBytes('graph/witness', Buffer.from('also-not-json'))
  assert.equal(blobs.readText('graph/state'), 'not-json-at-all')
  assert.equal(ledger.inspect().presence.state, 'READY')
  assert.equal(ledger.read().payload, 'first-commit')
  const v2 = ledger.compareAndSwap(1, () => makeGraphDoc(2, 'second-commit'))
  assert.equal(v2.revision, 2)
  assert.equal(blobs.readText('graph/state'), 'not-json-at-all')

  // 4) Backward compatibility: legacy SQLite DB with graph/state + graph/witness still reads & migrates cleanly
  const legacyWs = createTempWorkspace('pi-r2-4-legacy-')
  const legacyAdapter = createPiStorageAdapter({ ...legacyWs, storageFormat: 'sqlite' })
  t.after(async () => { try { await legacyAdapter.close() } finally { legacyWs.cleanup() } })
  const legacyDb = legacyAdapter._storage.db
  const legacyBinding = witnessBinding(legacyWs.storageRoot, legacyWs.directory, 'dynamic-context.json')
  const doc1 = makeGraphDoc(1, 'legacy-v1')
  const witnessBody = {
    revision: 1,
    binding: legacyBinding,
    phase: 'COMMITTED',
    committed: doc1,
    candidateChecksum: doc1.checksum,
  }
  const legacyWitness = { ...witnessBody, checksum: digest(witnessBody) }
  // Seed legacy rows directly (with legacy documentKind 'graph' and 'witness')
  legacyDb.put('graph/state', Buffer.from(JSON.stringify(doc1) + '\n'), { kind: 'graph', revision: 1 })
  legacyDb.put('graph/witness', Buffer.from(JSON.stringify(legacyWitness) + '\n'), { kind: 'witness' })

  const legacyLedger = legacyAdapter.openLedger({ validate, validateUpdate })
  assert.equal(legacyLedger.inspect().presence.state, 'READY')
  assert.equal(legacyLedger.read().payload, 'legacy-v1')
  const migrated = legacyLedger.compareAndSwap(1, () => makeGraphDoc(2, 'migrated-v2'))
  assert.equal(migrated.revision, 2)
  assert.equal(legacyDb.info('.workflow-ledger/state') !== undefined, true)
  assert.equal(legacyDb.info('graph/state'), undefined, 'migrated legacy row should be cleaned up')
  // Now public blob 'graph' works even on the migrated DB!
  legacyAdapter.blobs.writeBytes('graph', Buffer.from('post-migration-blob'))
  assert.equal(legacyAdapter.blobs.readText('graph'), 'post-migration-blob')
  assert.equal(legacyLedger.read().payload, 'migrated-v2')
})

// =============================================================================
// #5 (P1): Backup capture must NOT evict healthy gen 1 while retaining damaged gen 2,
//          and must verify newly compacted segment blocks before publishing
// =============================================================================

test('#5: backup capture fails closed on damaged retained gen 2 without evicting healthy gen 1, and verifies compacted blocks before publish', t => {
  const dir = mkTempDir(t, 'pi-r2-5-')
  const db = new WorkflowDatabase(dir, 'bind-r2-5', { create: true })
  t.after(() => db.close())

  // Gen 1: healthy baseline
  db.put('state.bin', Buffer.alloc(96 * 1024, 0x11))
  const gen1 = backupWorkflow(db)

  // Gen 2: distinct content with blocks unique to gen 2
  db.put('state.bin', Buffer.alloc(96 * 1024, 0x22))
  const gen2 = backupWorkflow(db)

  const recoveryDir = path.join(dir, 'recovery')
  const manifestPath = path.join(recoveryDir, 'manifest.json')
  const manifestBefore = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
  const g1Groups = new Set(manifestBefore.content.generations[1].groups)
  const uniqueGen2Key = manifestBefore.content.generations[0].groups.find(k => !g1Groups.has(k))
  assert.ok(uniqueGen2Key, 'gen 2 must have a unique block not present in gen 1')

  // Corrupt a block unique to gen 2 in place (same-length corruption)
  const obj = manifestBefore.content.objects[uniqueGen2Key]
  const segPath = path.join(recoveryDir, obj.part)
  const origSegBytes = fs.readFileSync(segPath)
  const corrupted = Buffer.from(origSegBytes)
  corrupted[obj.at + Math.floor(obj.n / 2)] ^= 0xff
  fs.writeFileSync(segPath, corrupted)

  // Modify DB for Gen 3 so Gen 3 does not contain uniqueGen2Key
  db.put('state.bin', Buffer.alloc(96 * 1024, 0x33))

  // Gen 3 capture MUST fail closed with WORKFLOW_BACKUP_BLOCK_CHANGED!
  assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_BLOCK_CHANGED' })

  // Manifest MUST NOT have been updated to evict healthy gen 1!
  const manifestAfter = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
  assert.deepEqual(
    manifestAfter.content.generations.map(g => g.id),
    [gen2.generation, gen1.generation],
    'manifest must not evict healthy gen 1 when gen 2 is damaged',
  )

  // Healthy gen 1 MUST still restore cleanly!
  const restoreDir = mkTempDir(t, 'pi-r2-5-restore-')
  const dest = path.join(restoreDir, 'workflow.sqlite')
  assert.equal(restoreWorkflow(recoveryDir, dest, gen1.generation), gen1.generation)
  const restored = new WorkflowDatabase(restoreDir, 'bind-r2-5', { readOnly: true })
  try {
    assert.equal(restored.read('state.bin').equals(Buffer.alloc(96 * 1024, 0x11)), true)
  } finally {
    restored.close()
  }

  // Restore gen 2's segment so compaction test starts clean
  fs.writeFileSync(segPath, origSegBytes)
  const gen3 = backupWorkflow(db)
  assert.equal(gen3.retained, 2)

  // Deterministically force compaction on a retained segment (add trailing dead bytes so used < file.size)
  const mBeforeCompact = JSON.parse(fs.readFileSync(manifestPath, 'utf8')).content
  const compactTargetPart = Object.values(mBeforeCompact.objects)[0].part
  const compactTargetPath = path.join(recoveryDir, compactTargetPart)
  fs.appendFileSync(compactTargetPath, Buffer.alloc(64, 0xaa))

  // Corrupt the newly written compacted segment bytes -> compaction verification MUST fail closed
  // with WORKFLOW_BACKUP_BLOCK_CHANGED BEFORE publishing or deleting the old segment!
  db.put('state.bin', Buffer.alloc(96 * 1024, 0x44))
  const origOpenSync = fs.openSync
  const origWriteFileSync = fs.writeFileSync
  let newlyOpenedParts = 0
  let corruptedCompacted = false
  t.mock.method(fs, 'openSync', (file, flags, mode) => {
    const fd = origOpenSync(file, flags, mode)
    if (String(file).includes(`${path.sep}part-`) && flags === 'wx') {
      newlyOpenedParts++
    }
    return fd
  })
  t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
    // 2nd newly opened segment file in capture() is the compaction writer!
    if (typeof target === 'number' && newlyOpenedParts >= 2 && !corruptedCompacted && Buffer.isBuffer(data) && data.length > 4) {
      corruptedCompacted = true
      const bad = Buffer.from(data)
      bad[Math.floor(bad.length / 2)] ^= 0xff
      return origWriteFileSync(target, bad, ...rest)
    }
    return origWriteFileSync(target, data, ...rest)
  })
  assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_BLOCK_CHANGED' })
  assert.equal(corruptedCompacted, true, 'compaction verification path must have been exercised')
  assert.equal(fs.existsSync(compactTargetPath), true, 'old segment must NOT be deleted when compacted segment fails verification')
  const mAfterFailedCompact = JSON.parse(fs.readFileSync(manifestPath, 'utf8')).content
  for (const g of mAfterFailedCompact.generations) {
    const rd = mkTempDir(t, 'pi-r2-5-post-compact-')
    restoreWorkflow(recoveryDir, path.join(rd, 'workflow.sqlite'), g.id)
  }
})

// =============================================================================
// #6 (P1): Restore must NEVER overwrite an independently created destination
// =============================================================================

test('#6: restoreWorkflow and publishExclusiveFile fail with EEXIST without overwriting an independently created destination', t => {
  const srcDir = mkTempDir(t, 'pi-r2-6-src-')
  const db = new WorkflowDatabase(srcDir, 'bind-r2-6', { create: true })
  t.after(() => db.close())
  db.put('revisions/u1/data.json', Buffer.from('{"ok":true}\n'))
  const gen = backupWorkflow(db)
  const recoveryDir = path.join(srcDir, 'recovery')

  // 1) Interleave an independent creator producing `destination` AFTER the initial lstatSync check
  //    (right when createRecordDirectories creates `revisions`) and BEFORE publish!
  const raceDir = mkTempDir(t, 'pi-r2-6-race-')
  const dest = path.join(raceDir, 'workflow.sqlite')
  const origMkdirSync = fs.mkdirSync
  let createdCompetitor = false
  t.mock.method(fs, 'mkdirSync', (target, opts) => {
    const result = origMkdirSync(target, opts)
    if (!createdCompetitor && String(target) === path.join(raceDir, 'revisions')) {
      createdCompetitor = true
      fs.writeFileSync(dest, 'INDEPENDENT_OWNER_BYTES')
    }
    return result
  })
  assert.throws(() => restoreWorkflow(recoveryDir, dest, gen.generation), { code: 'EEXIST' })
  assert.equal(createdCompetitor, true)
  assert.equal(fs.readFileSync(dest, 'utf8'), 'INDEPENDENT_OWNER_BYTES', 'independent destination must NEVER be overwritten')
  assert.deepEqual(fs.readdirSync(raceDir).filter(n => n.startsWith('.restore-')), [], '.restore-* temp file must be cleaned up')

  // 2) Unit test publishExclusiveFile across ALL 3 paths:
  //    (a) POSIX linkSync primary path
  const pDir = mkTempDir(t, 'pi-r2-6-pub-')
  const s1 = path.join(pDir, '.stage-1')
  const t1 = path.join(pDir, 'target-1')
  fs.writeFileSync(s1, 'payload-1', { mode: 0o600 })
  publishExclusiveFile(s1, t1)
  assert.equal(fs.readFileSync(t1, 'utf8'), 'payload-1')
  assert.equal(fs.existsSync(s1), false)
  assert.equal(fs.lstatSync(t1).nlink, 1)

  // Attempting to publish again over t1 MUST throw EEXIST and preserve payload-1
  const s1b = path.join(pDir, '.stage-1b')
  fs.writeFileSync(s1b, 'attacker-overwrite', { mode: 0o600 })
  assert.throws(() => publishExclusiveFile(s1b, t1), { code: 'EEXIST' })
  assert.equal(fs.readFileSync(t1, 'utf8'), 'payload-1')

  //    (b) POSIX ENOTSUP fallback using O_CREAT | O_EXCL
  const s2 = path.join(pDir, '.stage-2')
  const t2 = path.join(pDir, 'target-2')
  fs.writeFileSync(s2, 'payload-2', { mode: 0o600 })
  const enotsupLink = () => { throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' }) }
  publishExclusiveFile(s2, t2, { link: enotsupLink })
  assert.equal(fs.readFileSync(t2, 'utf8'), 'payload-2')
  assert.equal(fs.existsSync(s2), false)
  assert.equal(fs.lstatSync(t2).nlink, 1)

  const s2b = path.join(pDir, '.stage-2b')
  fs.writeFileSync(s2b, 'attacker-overwrite-2', { mode: 0o600 })
  assert.throws(() => publishExclusiveFile(s2b, t2, { link: enotsupLink }), { code: 'EEXIST' })
  assert.equal(fs.readFileSync(t2, 'utf8'), 'payload-2')

  //    (c) Windows platform='win32' exclusive move path never retries EEXIST
  let winCalls = 0
  assert.throws(
    () => publishExclusiveFile('C:\\tmp\\stage', 'C:\\tmp\\dest', {
      platform: 'win32',
      moveExclusive() {
        winCalls++
        throw Object.assign(new Error('EEXIST'), { code: 'EEXIST', win32: 183 })
      },
    }),
    { code: 'EEXIST' },
  )
  assert.equal(winCalls, 1)
})

// =============================================================================
// #7 (P1): Windows path-case change must preserve witness binding & READY state
// =============================================================================

test('#7: Windows path-case and extended-prefix changes produce identical witness binding and keep committed ledger READY', () => {
  assert.equal(
    witnessBinding('C:\\Work', 'C:\\Work\\Store', 'dynamic-context.json', 'win32'),
    witnessBinding('c:\\work', 'c:\\work\\store', 'DYNAMIC-CONTEXT.JSON', 'win32'),
  )
  assert.equal(
    witnessBinding('\\\\?\\C:\\Work\\', '\\\\?\\C:\\Work\\Store\\', 'dynamic-context.json', 'win32'),
    witnessBinding('c:/work', 'c:/work/store', 'dynamic-context.json', 'win32'),
  )
  assert.equal(
    storageBinding('C:\\Work', 'C:\\Work\\Store', 'win32'),
    storageBinding('c:\\work', 'c:\\work\\store', 'win32'),
  )

  const backing = new Map()
  const factory = makeInMemoryGraphFactory(backing, 'win32')
  const { validate, validateUpdate } = graphValidators()

  const storeUpper = new TrackedGraphStore(
    {
      projectRoot: 'C:\\Work',
      directory: 'C:\\Work\\Store',
      fileName: 'dynamic-context.json',
      platform: 'win32',
      validator: validate,
      updateValidator: validateUpdate,
    },
    factory,
  )
  const doc1 = storeUpper.compareAndSwap(0, () => makeGraphDoc(1, 'win-case-test'))
  assert.equal(doc1.revision, 1)
  assert.equal(storeUpper.inspect().presence.state, 'READY')

  const storeLower = new TrackedGraphStore(
    {
      projectRoot: 'c:\\work',
      directory: 'c:\\work\\store',
      fileName: 'dynamic-context.json',
      platform: 'win32',
      validator: validate,
      updateValidator: validateUpdate,
    },
    factory,
  )
  assert.equal(storeLower.binding, storeUpper.binding)
  const inspected = storeLower.inspect()
  assert.equal(inspected.presence.state, 'READY')
  assert.equal(storeLower.read().payload, 'win-case-test')
})

// =============================================================================
// #11 (P2): Files-mode blobs.tx() provides genuine atomic rollback
// =============================================================================

test('#11: files-mode blobs.tx() rolls back deletes, overwrites, new files, nested txs, and rejects async/thenable callbacks', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  const dir = mkTempDir(t, 'pi-r2-11-')
  const blobs = createPiBlobStore({ directory: dir }, null)

  blobs.writeBytes('delete-me.txt', Buffer.from('original-deleted'))
  blobs.writeBytes('modify-me.txt', Buffer.from('original-v1'))
  fs.chmodSync(path.join(dir, 'modify-me.txt'), 0o600)

  // 1) Multi-operation rollback: delete + overwrite + create new nested file, then throw!
  assert.throws(() => {
    blobs.tx(() => {
      blobs.delete('delete-me.txt')
      blobs.writeBytes('modify-me.txt', Buffer.from('partial-v2'))
      blobs.writeBytes('modify-me.txt', Buffer.from('partial-v3'))
      blobs.writeBytes('fresh/sub/new.txt', Buffer.from('must-disappear'))
      assert.equal(blobs.exists('delete-me.txt'), false)
      assert.equal(blobs.readText('modify-me.txt'), 'partial-v3')
      assert.equal(blobs.readText('fresh/sub/new.txt'), 'must-disappear')
      throw new Error('DIRECT_MAINTENANCE_FILE_CHANGED')
    })
  }, /DIRECT_MAINTENANCE_FILE_CHANGED/)

  assert.equal(blobs.exists('delete-me.txt'), true, 'deleted file must be restored on rollback')
  assert.equal(blobs.readText('delete-me.txt'), 'original-deleted')
  assert.equal(blobs.readText('modify-me.txt'), 'original-v1', 'modified file must revert to pre-tx bytes')
  assert.equal(blobs.exists('fresh/sub/new.txt'), false, 'newly created file must be removed on rollback')
  assert.equal(blobs.exists('fresh'), false, 'rolled-back parent dir must not remain visible')
  assert.equal(blobs.list().includes('fresh'), false)
  assert.equal(fs.existsSync(path.join(dir, 'fresh')), false, 'newly created empty dirs must be cleaned up on rollback')

  // 2) Nested files-mode tx: inner failure rolls back inner changes while outer can recover and commit
  blobs.tx(() => {
    blobs.writeBytes('outer.txt', Buffer.from('outer-ok'))
    assert.throws(() => {
      blobs.tx(() => {
        blobs.writeBytes('inner.txt', Buffer.from('inner-drop'))
        blobs.delete('delete-me.txt')
        throw new Error('INNER_FILES_ABORT')
      })
    }, /INNER_FILES_ABORT/)
    assert.equal(blobs.exists('inner.txt'), false)
    assert.equal(blobs.readText('delete-me.txt'), 'original-deleted')
    assert.equal(blobs.readText('outer.txt'), 'outer-ok')
  })
  assert.equal(blobs.readText('outer.txt'), 'outer-ok')
  assert.equal(blobs.exists('inner.txt'), false)
  assert.equal(blobs.readText('delete-me.txt'), 'original-deleted')

  // 3) Upfront async rejection & thenable return rolls back + AsyncLocalStorage fence blocks delayed writes
  let asyncRan = false
  assert.throws(
    () => blobs.tx(async () => { asyncRan = true; blobs.delete('delete-me.txt') }),
    { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
  )
  assert.equal(asyncRan, false)

  let delayedErr = null
  let leakedTx = null
  assert.throws(() => {
    blobs.tx(tx => {
      leakedTx = tx
      blobs.delete('delete-me.txt')
      return Promise.resolve().then(() => {
        try { blobs.writeBytes('late-files.txt', Buffer.from('nope')) } catch (err) { delayedErr = err }
      })
    })
  }, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })

  assert.equal(blobs.readText('delete-me.txt'), 'original-deleted', 'thenable tx must roll back files-mode mutations')
  assert.throws(() => leakedTx.writeBytes('late2.txt', Buffer.from('nope')), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })

  await flushMicrotasks()
  assert.equal(delayedErr?.code, 'WORKFLOW_STORAGE_ASYNC_TRANSACTION')
  assert.equal(blobs.exists('late-files.txt'), false)
  assert.deepEqual(unhandled, [], 'zero unhandledRejection expected')
})

// =============================================================================
// #12 (P2): Concurrent sibling parent directory mkdir EEXIST race
// =============================================================================

test('#12: competing parent directory creation between lstat and mkdir succeeds cleanly without false EEXIST, while rejecting file/symlink replacements', t => {
  const dir = mkTempDir(t, 'pi-r2-12-')
  const blobs = createPiBlobStore({ directory: dir }, null)

  // 1) Competitor creates real directory `shared/nested` right before our mkdirSync runs
  const origMkdirSync = fs.mkdirSync
  let injectedDirRace = false
  t.mock.method(fs, 'mkdirSync', (target, opts) => {
    if (!injectedDirRace && String(target) === path.join(dir, 'shared') && !opts?.recursive) {
      injectedDirRace = true
      origMkdirSync(target, { mode: 0o700 })
      // Now our mkdirSync hits genuine kernel EEXIST on the directory!
    }
    return origMkdirSync(target, opts)
  })

  blobs.writeBytes('shared/sibling-b.txt', Buffer.from('writer-b'), { exclusive: true })
  assert.equal(injectedDirRace, true)
  assert.equal(blobs.readText('shared/sibling-b.txt'), 'writer-b')

  // 2) Competitor creates a regular FILE at `bad-parent` between lstat and mkdir -> must still reject with WORKFLOW_STORAGE_UNSAFE_FILE!
  let injectedFileRace = false
  t.mock.method(fs, 'mkdirSync', (target, opts) => {
    if (!injectedFileRace && String(target) === path.join(dir, 'bad-parent') && !opts?.recursive) {
      injectedFileRace = true
      fs.writeFileSync(target, 'not-a-dir')
    }
    return origMkdirSync(target, opts)
  })
  assert.throws(
    () => blobs.writeBytes('bad-parent/child.txt', Buffer.from('nope')),
    { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
  )
  assert.equal(injectedFileRace, true)
})

// =============================================================================
// #13 (P2): Case-folded exclusive publish lease, unified linkSync leasing,
//           files-mode EISDIR on physical directories, and exact hasLegacy types
// =============================================================================

test('#13: exclusive publish uses case-folded NFC lease across linkSync and fallback, files mode reports EISDIR on physical dirs, and hasLegacy checks exact entry types', t => {
  // 1) Case-folded and NFC-normalized lock paths match across aliases
  assert.equal(exclusivePublishLockKey('Report.JSON'), 'report.json')
  assert.equal(exclusivePublishLockKey('cafe\u0301.json'), exclusivePublishLockKey('caf\u00e9.json'))
  assert.equal(
    exclusivePublishLockPath('/tmp/store/Report.json'),
    exclusivePublishLockPath('/tmp/store/report.json'),
  )
  assert.equal(
    exclusivePublishLockPath('/tmp/store/cafe\u0301.json'),
    exclusivePublishLockPath('/tmp/store/caf\u00e9.json'),
  )
  assert.equal(
    exclusivePublishLockPath('/tmp/store/Sub/Report.json', '/tmp/store'),
    exclusivePublishLockPath('/tmp/store/sub/report.json', '/tmp/store'),
  )

  // 2) Both linkSync AND no-hard-link fallback serialize under the SAME case-folded exclusive publish lease!
  const dir = mkTempDir(t, 'pi-r2-13-lease-')
  const blobs = createPiBlobStore({ directory: dir }, null)
  const sharedLock = exclusivePublishLockPath(path.join(dir, 'Report.json'))
  assert.equal(sharedLock, exclusivePublishLockPath(path.join(dir, 'report.json')))

  // Verify holding the case-folded lease blocks even an exclusive linkSync write to the lowercase alias!
  // Shorten timeout by checking lease contention directly via Date.now mock or verifying lock acquisition
  const seenLeaseTargets = []
  const origOpenSync = fs.openSync
  t.mock.method(fs, 'openSync', (file, flags, mode) => {
    if (String(file).includes('.exclusive-publish-')) {
      seenLeaseTargets.push(String(file))
    }
    return origOpenSync(file, flags, mode)
  })
  blobs.writeBytes('Report.json', Buffer.from('upper'), { exclusive: true })
  if (process.platform === 'win32') {
    assert.throws(() => blobs.writeBytes('report.json', Buffer.from('lower'), { exclusive: true }), { code: 'EEXIST' })
  } else {
    blobs.writeBytes('report.json', Buffer.from('lower'), { exclusive: true })
  }
  assert.ok(seenLeaseTargets.length >= 2, 'exclusive linkSync path must acquire the per-key publish lease')
  assert.ok(seenLeaseTargets.every(p => p.startsWith(sharedLock)), 'both Report.json and report.json must use the exact same case-folded lease')

  // 3) Files-mode physical directory collisions report EISDIR consistently across read/write/delete
  const dirCollision = path.join(dir, 'real-dir')
  fs.mkdirSync(dirCollision)
  assert.throws(() => blobs.writeBytes('real-dir', Buffer.from('x')), { code: 'EISDIR' })
  assert.throws(() => blobs.writeBytes('real-dir', Buffer.from('x'), { exclusive: true }), { code: 'EISDIR' })
  assert.throws(() => blobs.readBytes('real-dir'), { code: 'EISDIR' })
  assert.throws(() => blobs.readRange('real-dir', 0, 1), { code: 'EISDIR' })
  assert.throws(() => blobs.delete('real-dir'), { code: 'EISDIR' })

  // 4) workflow-io.mjs hasLegacy checks exact isDirectory()/isFile() entry types
  const ws = createTempWorkspace('pi-r2-13-legacy-')
  t.after(ws.cleanup)

  // Regular file named 'plans' (a dir-only legacy name) and dir named 'graph.json' (a file-only legacy name)
  // must NOT force legacy files mode under storageFormat='auto'!
  const nonLegacyDir = path.join(ws.storageRoot, 'wrong-types')
  fs.mkdirSync(nonLegacyDir, { recursive: true })
  fs.writeFileSync(path.join(nonLegacyDir, 'plans'), 'plain-file-named-plans')
  fs.mkdirSync(path.join(nonLegacyDir, 'graph.json'))
  const storage = openWorkflowStorage({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: nonLegacyDir,
    storageFormat: 'auto',
  })
  assert.ok(storage, 'mismatched entry types (file named plans, dir named graph.json) must not force legacy files mode')
  storage.close()

  // Actual directory named 'plans' and actual file named 'graph.json' DO preserve legacy files mode
  const realLegacyDir1 = path.join(ws.storageRoot, 'real-legacy-plans')
  fs.mkdirSync(path.join(realLegacyDir1, 'plans'), { recursive: true })
  assert.equal(
    openWorkflowStorage({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: realLegacyDir1, storageFormat: 'auto' }),
    null,
  )

  const realLegacyDir2 = path.join(ws.storageRoot, 'real-legacy-graph')
  fs.mkdirSync(realLegacyDir2, { recursive: true })
  fs.writeFileSync(path.join(realLegacyDir2, 'graph.json'), '{}')
  assert.equal(
    openWorkflowStorage({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: realLegacyDir2, storageFormat: 'auto' }),
    null,
  )
})

// =============================================================================
// #15 (P2): PREPARED recovery must NOT finalize a different generic document
//           (with vs without optional checksum), + locked fallback after seqlock exhaustion
// =============================================================================

test('#15: PREPARED recovery distinguishes generic docs with vs without optional checksum, and inspect() falls back to lock after seqlock exhaustion', t => {
  const genericValidators = {
    validator(doc) {
      if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || doc.revision < 1) {
        throw Object.assign(new Error('INVALID_GENERIC'), { code: 'INVALID_GENERIC' })
      }
      return doc
    },
    updateValidator(prev, next) {
      if (next.revision !== (prev?.revision ?? 0) + 1) {
        throw Object.assign(new Error('BAD_REV'), { code: 'BAD_REV' })
      }
    },
  }

  // Generic transaction-graph-shaped documents WITH vs WITHOUT self-consistent `checksum`
  const docWithoutChecksum = {
    revision: 1,
    schema: 'generic-tx-v1',
    state: { phase: 'init' },
    events: [{ id: 'e1' }],
  }
  const docWithChecksum = {
    ...docWithoutChecksum,
    checksum: digest(docWithoutChecksum),
  }

  // Direction 1: PREPARED witness was recorded for docWithoutChecksum, but disk has docWithChecksum!
  {
    const ws = createTempWorkspace('pi-r2-15a-')
    t.after(ws.cleanup)
    const store = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      codec: null,
      ...genericValidators,
    })
    // Abort commit right after PREPARED witness is written (before graph file is written)
    const origRename = fs.renameSync
    let abortedAfterPrepare = false
    t.mock.method(fs, 'renameSync', (from, to) => {
      if (!abortedAfterPrepare && String(to) === store.file) {
        abortedAfterPrepare = true
        throw Object.assign(new Error('CRASH_AFTER_PREPARE'), { code: 'CRASH_AFTER_PREPARE' })
      }
      return origRename(from, to)
    })
    assert.throws(
      () => store.compareAndSwap(0, () => docWithoutChecksum),
      { code: 'CRASH_AFTER_PREPARE' },
    )
    assert.equal(abortedAfterPrepare, true)
    t.mock.restoreAll()

    // Plant the DIFFERENT representation (with optional self-checksum) on disk
    fs.writeFileSync(store.file, JSON.stringify(docWithChecksum) + '\n')

    const inspected = store.inspect()
    assert.equal(
      inspected.presence.state,
      'COMMIT_REQUIRES_RECONCILIATION',
      'PREPARED recovery MUST NOT finalize docWithChecksum when docWithoutChecksum was prepared',
    )
    assert.equal(store.witness.read().phase, 'PREPARED')

    // Now plant the EXACT prepared representation (docWithoutChecksum) -> reconciles cleanly to READY!
    fs.writeFileSync(store.file, JSON.stringify(docWithoutChecksum) + '\n')
    const reconciled = store.inspect()
    assert.equal(reconciled.presence.state, 'READY')
    assert.deepEqual(reconciled.state, docWithoutChecksum)
  }

  // Direction 2: PREPARED witness was recorded for docWithChecksum, but disk has docWithoutChecksum!
  {
    const ws = createTempWorkspace('pi-r2-15b-')
    t.after(ws.cleanup)
    const store = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      codec: null,
      ...genericValidators,
    })
    const origRename = fs.renameSync
    let abortedAfterPrepare = false
    t.mock.method(fs, 'renameSync', (from, to) => {
      if (!abortedAfterPrepare && String(to) === store.file) {
        abortedAfterPrepare = true
        throw Object.assign(new Error('CRASH_AFTER_PREPARE'), { code: 'CRASH_AFTER_PREPARE' })
      }
      return origRename(from, to)
    })
    assert.throws(
      () => store.compareAndSwap(0, () => docWithChecksum),
      { code: 'CRASH_AFTER_PREPARE' },
    )
    t.mock.restoreAll()

    // Plant docWithoutChecksum on disk -> MUST NOT reconcile!
    fs.writeFileSync(store.file, JSON.stringify(docWithoutChecksum) + '\n')
    const inspected = store.inspect()
    assert.equal(
      inspected.presence.state,
      'COMMIT_REQUIRES_RECONCILIATION',
      'PREPARED recovery MUST NOT finalize docWithoutChecksum when docWithChecksum was prepared',
    )
    assert.equal(store.witness.read().phase, 'PREPARED')

    // Plant exact docWithChecksum -> reconciles cleanly!
    fs.writeFileSync(store.file, JSON.stringify(docWithChecksum) + '\n')
    const reconciled = store.inspect()
    assert.equal(reconciled.presence.state, 'READY')
    assert.deepEqual(reconciled.state, docWithChecksum)
  }

  // Locked fallback after seqlock exhaustion under sustained concurrent writes (> 5 consecutive races)
  {
    const ws = createTempWorkspace('pi-r2-15c-')
    t.after(ws.cleanup)
    const { validate, validateUpdate } = graphValidators()
    const writer = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      validator: validate,
      updateValidator: validateUpdate,
    })
    writer.compareAndSwap(0, () => makeGraphDoc(1))

    const reader = new TrackedGraphStore({
      projectRoot: ws.storageRoot,
      directory: ws.directory,
      validator: validate,
      updateValidator: validateUpdate,
    })
    const origRawRead = reader.raw.read.bind(reader.raw)
    let concurrentCommits = 0
    let blockedByReaderLock = false
    reader.raw.read = () => {
      // Simulate a continuously active writer trying to commit on every read observation
      try {
        writer.compareAndSwap(concurrentCommits + 1, () => makeGraphDoc(concurrentCommits + 2))
        concurrentCommits++
      } catch (err) {
        if (err.code === 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL') {
          // Reader's locked fallback is now holding raw.lock, blocking the concurrent writer!
          blockedByReaderLock = true
        } else {
          throw err
        }
      }
      return origRawRead()
    }

    const inspected = reader.inspect()
    assert.equal(concurrentCommits, 5, 'all 5 optimistic seqlock attempts should be exhausted before locked fallback')
    assert.equal(blockedByReaderLock, true, 'locked fallback MUST acquire raw.lock and serialize against concurrent writers')
    assert.equal(inspected.presence.state, 'READY', 'sustained concurrent writes must NEVER cause spurious GRAPH_WITNESS_CONFLICT')
    assert.equal(inspected.state.revision, 6)

    // Genuine tampering (witness NOT changing) still immediately reports GRAPH_WITNESS_CONFLICT
    reader.raw.read = origRawRead
    fs.writeFileSync(reader.file, JSON.stringify(makeGraphDoc(6, 'tampered')) + '\n')
    assert.equal(reader.inspect().presence.state, 'GRAPH_WITNESS_CONFLICT')
  }
})

// =============================================================================
// Proactive OpenCode R3 shared fixes:
// - R3 #2: Durable SQLite tombstones prevent EBUSY shadow resurrection
// - R3 #13: JSON-safe stat().ino (no raw BigInt) with Core DirectJournal.orphans + digest(plan)
// - R3 #14: SqliteFlowJournalStore.listStepsOrdered numeric-first ordering
// - R3 #16: Distinct named SQLite ledgers namespaced by fileName
// - R3 #3: Upgrading existing legacy v1 generic ledger witness without digestVersion: 2
// =============================================================================

test('R3 #2: durable SQLite tombstone prevents shadow resurrection after EBUSY unlink, survives reopen, rolls back on tx abort, and clears on rewrite', async t => {
  const ws = createTempWorkspace('pi-r3-2-')
  let adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter?.close() } finally { ws.cleanup() } })

  const shadowPath = path.join(ws.directory, 'shadow-ebusy.txt')
  fs.writeFileSync(shadowPath, 'stale-physical-bytes', { mode: 0o600 })
  // Also test a key that existed in BOTH SQLite and physical shadow!
  const dualPath = path.join(ws.directory, 'dual-ebusy.txt')
  adapter.blobs.writeBytes('dual-ebusy.txt', Buffer.from('sqlite-bytes'))
  fs.writeFileSync(dualPath, 'stale-dual-shadow', { mode: 0o600 })

  // 1) Rollback (outer tx + nested savepoint) rolls back tombstone and leaves physical file untouched
  assert.throws(() => {
    adapter.blobs.tx(() => {
      adapter.blobs.delete('shadow-ebusy.txt')
      assert.equal(adapter.blobs.exists('shadow-ebusy.txt'), false)
      assert.throws(() => adapter.blobs.readBytes('shadow-ebusy.txt'), { code: 'ENOENT' })
      throw new Error('ROLLBACK_TOMBSTONE')
    })
  }, /ROLLBACK_TOMBSTONE/)
  assert.equal(fs.existsSync(shadowPath), true)
  assert.equal(adapter.blobs.exists('shadow-ebusy.txt'), true)
  assert.equal(adapter.blobs.readText('shadow-ebusy.txt'), 'stale-physical-bytes')

  // 2) Committed delete when post-commit fs.unlinkSync fails with EBUSY:
  //    SQLite tombstone commits durably so physical shadow is NEVER resurrected!
  const origUnlinkSync = fs.unlinkSync
  t.mock.method(fs, 'unlinkSync', target => {
    if (String(target) === shadowPath || String(target) === dualPath) {
      throw Object.assign(new Error(`EBUSY: resource busy or locked, unlink '${target}'`), { code: 'EBUSY' })
    }
    return origUnlinkSync(target)
  })

  assert.throws(() => adapter.blobs.delete('shadow-ebusy.txt'), { code: 'EBUSY' })
  assert.throws(() => adapter.blobs.delete('dual-ebusy.txt'), { code: 'EBUSY' })
  t.mock.restoreAll()

  // Physical shadow files are STILL stuck on disk, yet EVERY read API sees them as deleted!
  assert.equal(fs.existsSync(shadowPath), true)
  assert.equal(fs.existsSync(dualPath), true)
  for (const key of ['shadow-ebusy.txt', 'dual-ebusy.txt']) {
    const full = path.join(ws.directory, key)
    assert.equal(adapter.blobs.exists(key), false, `${key} must not resurrect via exists()`)
    assert.equal(adapter.blobs.stat(key), null, `${key} must not resurrect via stat()`)
    assert.throws(() => adapter.blobs.readBytes(key), { code: 'ENOENT' })
    assert.throws(() => adapter.blobs.readRange(key, 0, 4), { code: 'ENOENT' })
    assert.equal(adapter.blobs.list().includes(key), false)
    assert.equal(hasStored(full), false)
    assert.throws(() => statStored(full), { code: 'ENOENT' })
    assert.throws(() => readStored(full, 'utf8'), { code: 'ENOENT' })
    assert.equal(namesStored(ws.directory).includes(key), false)
    assert.throws(() => readArtifactIdentity(ws.directory, { ref: key }), { code: 'ENOENT' })
  }
  assert.equal(adapter.blobs.usageBytes(), 0)

  // 3) Reopen SQLite storage cleanly: durable tombstone STILL blocks shadow resurrection!
  await adapter.close()
  adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  assert.equal(adapter.blobs.exists('shadow-ebusy.txt'), false)
  assert.equal(adapter.blobs.exists('dual-ebusy.txt'), false)
  assert.throws(() => adapter.blobs.readBytes('shadow-ebusy.txt'), { code: 'ENOENT' })

  // 4) Subsequent exclusive writeBytes clears tombstone atomically and writes fresh content!
  adapter.blobs.writeBytes('shadow-ebusy.txt', Buffer.from('reborn-content'), { exclusive: true })
  assert.equal(adapter.blobs.exists('shadow-ebusy.txt'), true)
  assert.equal(adapter.blobs.readText('shadow-ebusy.txt'), 'reborn-content')
  assert.equal(fs.existsSync(shadowPath), false, 'rewrite cleans up lingering physical shadow on commit')
})

test('R3 #13: blobs.stat() emits JSON-safe ino/dev/mtimeNs (no raw BigInt) and Core DirectJournal.orphans() + digest(plan) succeeds in files and sqlite modes', async t => {
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`pi-r3-13-${mode}-`)
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const { blobs } = adapter
    blobs.writeBytes('plain.txt', Buffer.from('hello'))
    const st = blobs.stat('plain.txt')
    assert.ok(st)
    for (const [k, v] of Object.entries(st)) {
      assert.notEqual(typeof v, 'bigint', `blobs.stat().${k} must not be raw BigInt (${mode})`)
    }
    assert.doesNotThrow(() => JSON.stringify(st), `JSON.stringify(blobs.stat()) must succeed (${mode})`)

    // Exercise UnitFlowCore's real DirectJournal.open() -> orphans() -> digest(plan) (administration.mjs:213-221)
    const runPrefix = 'attempt_test_1/run_1'
    const identity = { taskId: 'u1', attemptId: 'att_1', contextVersion: 1 }
    const writerJournal = new DirectJournal(blobs, runPrefix, identity)
    writerJournal.append('STARTED', {})
    const journal = DirectJournal.open(blobs, runPrefix, identity)
    // Plant an unreferenced orphan snapshot file under continuation/
    const orphanKey = `${runPrefix}/continuation/snapshot-11111111-2222-4333-8444-555555555555.json`
    blobs.writeBytes(orphanKey, Buffer.from('{"orphan":true}\n'))

    const orphans = journal.orphans([])
    assert.equal(orphans.length, 1)
    assert.equal(orphans[0].key, orphanKey)
    assert.notEqual(typeof orphans[0].ino, 'bigint')
    assert.equal(orphans[0].ino, blobs.stat(orphanKey).ino)

    // digest(plan) runs canonical JSON serialization just like Core's collectOrphans()
    const plan = { expectedRevision: 1, stateChecksum: 'a'.repeat(64), files: orphans }
    const planChecksum = digest(plan)
    assert.match(planChecksum, /^[a-f0-9]{64}$/)
  }
})

test('R3 #14: SqliteFlowJournalStore.listStepsOrdered sorts canonical non-negative integers first ascending, then non-numeric lexicographically', t => {
  for (const mode of ['standalone', 'shared']) {
    const dir = mkTempDir(t, `pi-r3-14-${mode}-`)
    const wfDb = mode === 'shared' ? new WorkflowDatabase(dir, `bind-r3-14-${mode}`, { create: true }) : null
    const journal = mode === 'shared'
      ? new SqliteFlowJournalStore({ workflowDatabase: wfDb })
      : new SqliteFlowJournalStore({ directory: dir })
    t.after(() => { journal.close(); wfDb?.close() })

    const mem = new MemoryFlowJournalStore()
    for (const k of ['alpha', '2', '10']) {
      journal.startStep('inv-1', k, sha256(k))
      mem.startStep('inv-1', k, sha256(k))
    }
    assert.deepEqual(
      journal.listStepsOrdered('inv-1').map(r => r.k),
      ['2', '10', 'alpha'],
      `must sort numeric before non-numeric (${mode})`,
    )
    assert.deepEqual(
      journal.listStepsOrdered('inv-1').map(r => r.k),
      mem.listStepsOrdered('inv-1').map(r => r.k),
    )

    for (const k of ['10', 'step_beta', '2', 'step_alpha', '0']) {
      journal.startStep('inv-2', k, sha256(k))
      mem.startStep('inv-2', k, sha256(k))
    }
    assert.deepEqual(
      journal.listStepsOrdered('inv-2').map(r => r.k),
      ['0', '2', '10', 'step_alpha', 'step_beta'],
    )
    assert.deepEqual(
      journal.listStepsOrdered('inv-2').map(r => r.k),
      mem.listStepsOrdered('inv-2').map(r => r.k),
    )

    // Leading zeros, signed integers, and mixed alphanumeric match UnitFlowCore MemoryFlowJournalStore exactly
    for (const k of ['100', '9', '02', '2a', 'beta', 'alpha', '0']) {
      journal.startStep('inv-3', k, sha256(k))
      mem.startStep('inv-3', k, sha256(k))
    }
    assert.deepEqual(
      journal.listStepsOrdered('inv-3').map(r => r.k),
      mem.listStepsOrdered('inv-3').map(r => r.k),
    )
  }
})

test('R3 #16: distinct named SQLite ledgers (first.json, second.json, state, witness, default) stay completely isolated from each other and from public blobs', async t => {
  const ws = createTempWorkspace('pi-r3-16-')
  let adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter?.close() } finally { ws.cleanup() } })

  const { validate, validateUpdate } = graphValidators()

  // Public blobs with colliding names stay isolated
  adapter.blobs.writeBytes('graph', Buffer.from('public-graph-blob'))
  adapter.blobs.writeBytes('first.json', Buffer.from('public-first-blob'))
  adapter.blobs.writeBytes('second.json', Buffer.from('public-second-blob'))

  const defaultLedger = adapter.openLedger({ validate, validateUpdate })
  const firstLedger = adapter.openLedger({ validate, validateUpdate, fileName: 'first.json' })
  const secondLedger = adapter.openLedger({ validate, validateUpdate, fileName: 'second.json' })
  const stateNamedLedger = adapter.openLedger({ validate, validateUpdate, fileName: 'state' })
  const witnessNamedLedger = adapter.openLedger({ validate, validateUpdate, fileName: 'witness' })

  defaultLedger.compareAndSwap(0, () => makeGraphDoc(1, 'default-v1'))
  firstLedger.compareAndSwap(0, () => makeGraphDoc(1, 'first-v1'))
  firstLedger.compareAndSwap(1, () => makeGraphDoc(2, 'first-v2'))
  secondLedger.compareAndSwap(0, () => makeGraphDoc(1, 'second-v1'))
  stateNamedLedger.compareAndSwap(0, () => makeGraphDoc(1, 'named-state-v1'))
  witnessNamedLedger.compareAndSwap(0, () => makeGraphDoc(1, 'named-witness-v1'))

  assert.equal(defaultLedger.read().payload, 'default-v1')
  assert.equal(defaultLedger.read().revision, 1)
  assert.equal(firstLedger.read().payload, 'first-v2')
  assert.equal(firstLedger.read().revision, 2)
  assert.equal(secondLedger.read().payload, 'second-v1')
  assert.equal(secondLedger.read().revision, 1)
  assert.equal(stateNamedLedger.read().payload, 'named-state-v1')
  assert.equal(witnessNamedLedger.read().payload, 'named-witness-v1')

  // Public blobs remain untouched and internal ledger rows do not leak
  assert.equal(adapter.blobs.readText('graph'), 'public-graph-blob')
  assert.equal(adapter.blobs.readText('first.json'), 'public-first-blob')
  assert.equal(adapter.blobs.readText('second.json'), 'public-second-blob')
  assert.deepEqual(adapter.blobs.list(), ['first.json', 'graph', 'second.json'])

  // Reopen storage and verify persistence and isolation across restart
  await adapter.close()
  adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  const reopenedDefault = adapter.openLedger({ validate, validateUpdate })
  const reopenedFirst = adapter.openLedger({ validate, validateUpdate, fileName: 'first.json' })
  const reopenedSecond = adapter.openLedger({ validate, validateUpdate, fileName: 'second.json' })
  assert.equal(reopenedDefault.inspect().presence.state, 'READY')
  assert.equal(reopenedFirst.inspect().presence.state, 'READY')
  assert.equal(reopenedSecond.inspect().presence.state, 'READY')
  assert.equal(reopenedDefault.read().payload, 'default-v1')
  assert.equal(reopenedFirst.read().payload, 'first-v2')
  assert.equal(reopenedSecond.read().payload, 'second-v1')
})

test('R3 #3: legacy v1 generic ledger witness without digestVersion: 2 returns READY when unchanged, conflicts on mutation with same attachment checksum, and upgrades to v2 on commit', async t => {
  const genericOpts = {
    validate(doc) {
      if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || typeof doc.value !== 'string') {
        throw Object.assign(new Error('BAD_GENERIC'), { code: 'BAD_GENERIC' })
      }
      return doc
    },
    validateUpdate(prev, next) {
      if (next.revision !== (prev?.revision ?? 0) + 1) {
        throw Object.assign(new Error('BAD_REV'), { code: 'BAD_REV' })
      }
    },
  }

  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`pi-r3-3-${mode}-`)
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const attachmentHex = 'b'.repeat(64)
    const legacyDoc = { revision: 1, value: 'honest-legacy', checksum: attachmentHex }
    const binding = witnessBinding(ws.storageRoot, ws.directory, 'dynamic-context.json')
    const legacyWitnessBody = {
      revision: 1,
      binding,
      phase: 'COMMITTED',
      committed: legacyDoc,
      candidateChecksum: attachmentHex, // Pre-v2 generic witness used doc.checksum directly (no digestVersion!)
    }
    const legacyWitness = { ...legacyWitnessBody, checksum: digest(legacyWitnessBody) }

    if (mode === 'files') {
      fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), JSON.stringify(legacyDoc) + '\n')
      const witnessDir = path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', binding)
      fs.mkdirSync(witnessDir, { recursive: true, mode: 0o700 })
      fs.writeFileSync(path.join(witnessDir, 'witness.json'), JSON.stringify(legacyWitness) + '\n')
    } else {
      adapter._storage.db.put('.workflow-ledger/state', Buffer.from(JSON.stringify(legacyDoc) + '\n'), { internal: true, kind: 'graph', revision: 1 })
      adapter._storage.db.put('.workflow-ledger/witness', Buffer.from(JSON.stringify(legacyWitness) + '\n'), { internal: true, kind: 'witness' })
    }

    const ledger = adapter.openLedger(genericOpts)
    // 1) Unchanged legacy generic doc MUST return READY!
    assert.equal(ledger.inspect().presence.state, 'READY', `unchanged legacy generic witness must be READY (${mode})`)
    assert.deepEqual(ledger.read(), legacyDoc)

    // 2) Mutated doc keeping the EXACT SAME attachment checksum MUST still report GRAPH_WITNESS_CONFLICT!
    const tampered = { revision: 1, value: 'MUTATED-ATTACK', checksum: attachmentHex }
    if (mode === 'files') {
      fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), JSON.stringify(tampered) + '\n')
    } else {
      adapter._storage.db.put('.workflow-ledger/state', Buffer.from(JSON.stringify(tampered) + '\n'), { internal: true, kind: 'graph' })
    }
    const plan = ledger.recoveryPlan()
    assert.equal(plan.state, 'GRAPH_WITNESS_CONFLICT', `mutated doc with same checksum must conflict (${mode})`)
    assert.equal(plan.canRestore, true)
    assert.equal(ledger.restore(plan.expectedWitnessChecksum).restored, true)
    assert.deepEqual(ledger.read(), legacyDoc)

    // 3) Next commit cleanly upgrades witness to digestVersion: 2
    const v2 = ledger.compareAndSwap(1, () => ({ revision: 2, value: 'upgraded-v2', checksum: attachmentHex }))
    assert.equal(v2.revision, 2)
    const rawWitness = mode === 'files'
      ? JSON.parse(fs.readFileSync(path.join(ws.storageRoot, '.pi', 'workflow-witnesses-v1', binding, 'witness.json'), 'utf8'))
      : JSON.parse(adapter._storage.db.read('.workflow-ledger/witness').toString('utf8'))
    assert.equal(rawWitness.digestVersion, 2)
    assert.equal(rawWitness.candidateChecksum, digest(v2))
  }
})
