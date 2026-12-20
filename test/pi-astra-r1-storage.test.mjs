// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { DatabaseSync } from 'node:sqlite'
import { crc32 } from 'node:zlib'
import { digest } from 'unitflow-core/graph'
import { createTempWorkspace } from './fixtures.mjs'
import { createPiHost } from '../adapter/pi-host.mjs'
import { createPiStorageAdapter } from '../adapter/storage-adapter.mjs'
import { createPiBlobStore } from '../adapter/blob-store.mjs'
import { SqliteFlowJournalStore } from '../adapter/sqlite-journal-store.mjs'
import { TrackedGraphStore } from '../adapter/graph-presence.mjs'
import { acquireFileLease } from '../platform/store.mjs'
import { openNoFollow } from '../platform/fs.mjs'
import {
  WorkflowDatabase,
  openReadOnlySqlite,
  sha256,
} from '../adapter/workflow-database.mjs'
import {
  backupWorkflow,
  restoreWorkflow,
} from '../adapter/workflow-backup.mjs'
import {
  isReservedPhysicalStorageKey,
  namesStored,
  openWorkflowStorage,
  readStored,
  statStored,
  storageBinding,
  storePathKey,
  unlinkStored,
  workflowLocation,
  writeStored,
} from '../adapter/workflow-io.mjs'
import {
  zipInventoryBuffer,
  zipInventoryFile,
} from '../adapter/zip-stream.mjs'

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


function mkTempDir(t, prefix = 'pi-astra-r1-') {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  t.after(() => __ufWinSafeRm(dir))
  return dir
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

function makePinnedImageFixture(seedChar = 'A') {
  const pngPrefix = Buffer.from('89504e470d0a1a0a', 'hex')
  const raw = Buffer.concat([pngPrefix, Buffer.alloc(6144, seedChar.charCodeAt(0))])
  const encoded = raw.toString('base64')
  const doc = Buffer.from(JSON.stringify({
    messages: [{ role: 'user', content: `data:image/png;base64,${encoded}` }],
  }))
  return { raw, sha: sha256(raw), doc }
}

/** Build a minimal valid stored (method 0) ZIP32 archive buffer from entries. */
function buildZip(entries) {
  const locals = []
  const centrals = []
  let offset = 0
  for (const entry of entries) {
    const nameBytes = Buffer.isBuffer(entry.name) ? entry.name : Buffer.from(entry.name, 'utf8')
    const data = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data ?? '', 'utf8')
    const flags = entry.flags ?? (nameBytes.some(b => b > 127) ? 2048 : 0)
    const crc = data.length ? crc32(data) >>> 0 : 0
    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(flags, 6)
    local.writeUInt16LE(0, 8) // method 0 = store
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(data.length, 18)
    local.writeUInt32LE(data.length, 22)
    local.writeUInt16LE(nameBytes.length, 26)
    local.writeUInt16LE(0, 28)
    locals.push(local, nameBytes, data)

    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(flags, 8)
    central.writeUInt16LE(0, 10)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(data.length, 20)
    central.writeUInt32LE(data.length, 24)
    central.writeUInt16LE(nameBytes.length, 28)
    central.writeUInt16LE(0, 30)
    central.writeUInt16LE(0, 32)
    central.writeUInt32LE(offset, 42)
    centrals.push(central, nameBytes)

    offset += local.length + nameBytes.length + data.length
  }
  const centralBuf = Buffer.concat(centrals)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(centralBuf.length, 12)
  eocd.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, centralBuf, eocd])
}

async function flushUnhandledRejections() {
  await new Promise(resolve => setImmediate(resolve))
  await new Promise(resolve => setTimeout(resolve, 15))
}

// =============================================================================
// P1 #1: Reserved physical storage keys, ledger evidence isolation, Windows
// normalization, narrowed hasLegacy, non-resurrection, prefix collisions on ALL
// SQLite writes, and single-owner fd close on directory rejection
// =============================================================================

test('P1 #1a: logical blobs and ledger evidence reject reserved physical storage files while permitting Pi route/managed keys', async t => {
  const reservedKeys = [
    'workflow.sqlite',
    'workflow.sqlite-wal',
    'workflow.sqlite-shm',
    'workflow.sqlite-journal',
    'flow-journal.sqlite',
    'flow-journal.sqlite-wal',
    'pi-session.sqlite',
    'pi-session.sqlite-wal',
    'nested/custom.sqlite',
    '.workflow-storage-v1',
    '.workflow-open.lock',
    '.workflow-custom.lease',
    '.workflow-file-release-pending',
    '.direct-execution.lock',
    '.direct-execution.lock.owner',
    '.transaction-graph.lock',
    '.transaction-graph-1234.tmp',
    '.exclusive-publish-abcdef0123456789.lock',
    'sub/.exclusive-publish-abcdef0123456789.lock',
    '.unitflow-windows-grants',
    '.unitflow-windows-grants/a',
    '.unitflow-launcher-cache',
    '.unitflow-windows-launcher',
    '.unitflow-probe-1234',
    '.unitflow-bookmarks/read-write.bookmark',
    '.private-empty',
    '.empty-mask',
    'media-pins/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    'backups/gen-1',
    'recovery/manifest.json',
    '.restore-1234',
    'sub/.tmp-1-abcd',
  ]

  for (const key of reservedKeys) {
    assert.equal(isReservedPhysicalStorageKey(key), true, `expected reserved key: ${key}`)
  }
  // Pi intentionally writes pi-model-route.json and pi-managed.json through storage.blobs!
  assert.equal(isReservedPhysicalStorageKey('pi-model-route.json'), false)
  assert.equal(isReservedPhysicalStorageKey('pi-managed.json'), false)

  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`pi-r1-1a-${mode}-`)
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    // Create physical internal files in the store directory
    fs.writeFileSync(path.join(ws.directory, 'pi-session.sqlite'), 'internal-session-db')
    fs.writeFileSync(path.join(ws.directory, '.empty-mask'), '')
    fs.writeFileSync(path.join(ws.directory, '.direct-execution.lock'), '')
    fs.mkdirSync(path.join(ws.directory, 'backups'), { recursive: true })
    fs.writeFileSync(path.join(ws.directory, 'backups', 'gen-1.json'), '{}')
    if (mode === 'sqlite') {
      // Create a genuine recovery manifest via backup so recovery/manifest.json exists and stays valid for close()
      adapter.blobs.writeJson('pi-model-route.json', { model: 'm1', provider: 'p1' }, { exclusive: true })
      adapter.blobs.writeJson('pi-managed.json', true)
      adapter._storage.backup()
    } else {
      fs.mkdirSync(path.join(ws.directory, 'recovery'), { recursive: true })
      fs.writeFileSync(path.join(ws.directory, 'recovery', 'manifest.json'), '{}')
      adapter.blobs.writeJson('pi-model-route.json', { model: 'm1', provider: 'p1' }, { exclusive: true })
      adapter.blobs.writeJson('pi-managed.json', true)
    }

    // Legitimate Pi blobs must remain writable/readable
    assert.equal(adapter.blobs.readJson('pi-model-route.json').model, 'm1')
    assert.equal(adapter.blobs.readJson('pi-managed.json'), true)

    // Reserved physical keys must be rejected across blobs AND ledger evidence
    for (const key of ['workflow.sqlite', 'pi-session.sqlite', 'flow-journal.sqlite', '.empty-mask', '.direct-execution.lock', 'recovery/manifest.json', 'backups/gen-1.json']) {
      assert.throws(() => adapter.blobs.exists(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => adapter.blobs.stat(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => adapter.blobs.readBytes(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => adapter.blobs.writeBytes(key, Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => adapter.blobs.delete(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => adapter.blobs.refFor(key), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.equal(adapter.blobs.keyFromRef(key), null)
      assert.equal(adapter.blobs.keyFromRef(path.join(ws.directory, ...key.split('/'))), null)

      assert.throws(() => adapter.evidence.verify('ledger', { ref: key }), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => adapter.evidence.current('ledger', { ref: key }), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => adapter.evidence.readText('ledger', { ref: key }), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
    }

    // list() and usageBytes() must exclude physical reserved files
    const listed = adapter.blobs.list()
    assert.ok(listed.includes('pi-model-route.json'))
    assert.ok(listed.includes('pi-managed.json'))
    for (const hidden of ['workflow.sqlite', 'pi-session.sqlite', '.empty-mask', '.direct-execution.lock', 'recovery']) {
      assert.equal(listed.includes(hidden), false, `reserved entry ${hidden} leaked into list()`)
    }

    const expectedBytes = adapter.blobs.readBytes('pi-model-route.json').byteLength + adapter.blobs.readBytes('pi-managed.json').byteLength
    assert.equal(adapter.blobs.usageBytes(), expectedBytes)

    // SQLite direct workflow-io helpers must also enforce reserved keys
    if (mode === 'sqlite') {
      assert.throws(() => readStored(path.join(ws.directory, 'pi-session.sqlite')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => writeStored(path.join(ws.directory, '.empty-mask'), Buffer.from('x')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => statStored(path.join(ws.directory, 'workflow.sqlite')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      assert.throws(() => unlinkStored(path.join(ws.directory, 'pi-session.sqlite')), { code: 'WORKFLOW_STORAGE_RESERVED_PATH' })
      const names = namesStored(ws.directory)
      assert.equal(names.includes('workflow.sqlite'), false)
      assert.equal(names.includes('pi-session.sqlite'), false)
      assert.equal(names.includes('.empty-mask'), false)
    }
  }
})

test('P1 #1b: Windows path normalization, canonical workflowLocation symlink rejection, and narrowed hasLegacy', t => {
  assert.equal(
    storePathKey('\\\\?\\C:\\Users\\Alice\\Store\\', 'win32'),
    storePathKey('c:/users/alice/store', 'win32'),
  )
  assert.equal(
    storageBinding('\\\\?\\C:\\Root', 'C:/Root/Sub', 'win32'),
    storageBinding('c:\\root', 'c:\\root\\sub\\', 'win32'),
  )

  const ws = createTempWorkspace('pi-r1-1b-')
  t.after(ws.cleanup)

  // Unrelated README.txt must NOT force legacy files mode under storageFormat='auto'
  const cleanDir = path.join(ws.storageRoot, 'clean-with-readme')
  fs.mkdirSync(cleanDir, { recursive: true })
  fs.writeFileSync(path.join(cleanDir, 'README.txt'), 'not a legacy workflow file')
  const storage = openWorkflowStorage({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: cleanDir, storageFormat: 'auto' })
  assert.ok(storage, 'README.txt must not block SQLite auto-selection')
  try {
    // Symlink component inside workflowLocation must throw WORKFLOW_STORAGE_UNSAFE_FILE
    const outside = mkTempDir(t, 'pi-r1-1b-outside-')
    fs.writeFileSync(path.join(outside, 'secret.txt'), 'nope')
    const linkDir = path.join(cleanDir, 'escape-link')
    fs.symlinkSync(outside, linkDir)
    assert.throws(
      () => workflowLocation(path.join(linkDir, 'secret.txt')),
      { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
    )
    // Dot-dot component traversing through a symlink must also be rejected (pass raw unnormalized path)
    assert.throws(
      () => workflowLocation(linkDir + path.sep + '..' + path.sep + 'ok.txt'),
      { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
    )
  } finally {
    storage.close()
  }

  // Genuine legacy Pi artifacts (.empty-mask, pi-session.sqlite, pi-managed.json) keep files mode
  for (const artifact of ['.empty-mask', 'pi-session.sqlite', 'pi-managed.json', 'pi-model-route.json']) {
    const legacyDir = path.join(ws.storageRoot, 'legacy-' + artifact.replace(/[^a-z0-9]/gi, '_'))
    fs.mkdirSync(legacyDir, { recursive: true })
    fs.writeFileSync(path.join(legacyDir, artifact), '')
    assert.equal(
      openWorkflowStorage({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: legacyDir, storageFormat: 'auto' }),
      null,
      `legacy artifact ${artifact} must preserve file-store mode`,
    )
  }
})

test('P1 #1c: SQLite exclusive physical absence, non-resurrection on replace/delete (including tx), ALL-write prefix collisions, and single-owner fd close on dir', async t => {
  const ws = createTempWorkspace('pi-r1-1c-')
  const adapter = createPiStorageAdapter({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })
  const { blobs } = adapter
  const db = adapter._storage.db

  // 1) Physical regular file blocks exclusive: true in SQLite mode
  const shadowPath = path.join(ws.directory, 'shadow.txt')
  fs.writeFileSync(shadowPath, 'old-physical')
  assert.throws(
    () => blobs.writeBytes('shadow.txt', Buffer.from('new-sqlite'), { exclusive: true }),
    { code: 'EEXIST' },
  )
  assert.throws(
    () => db.put('shadow.txt', Buffer.from('new-sqlite'), { exclusive: true }),
    { code: 'EEXIST' },
  )

  // 2) Non-exclusive write replaces and unlinks shadowed physical file so delete() does NOT resurrect it
  blobs.writeBytes('shadow.txt', Buffer.from('new-sqlite'))
  assert.equal(blobs.readText('shadow.txt'), 'new-sqlite')
  assert.equal(fs.existsSync(shadowPath), false, 'shadowed physical file must be removed')
  blobs.delete('shadow.txt')
  assert.equal(blobs.exists('shadow.txt'), false, 'deleted key must not resurrect old physical file')

  // 3) Transactional replace: rollback preserves physical file; commit removes physical file
  const txShadow = path.join(ws.directory, 'tx-shadow.txt')
  fs.writeFileSync(txShadow, 'orig-tx')
  assert.throws(() => {
    blobs.tx(() => {
      blobs.writeBytes('tx-shadow.txt', Buffer.from('rolled-back'))
      throw new Error('ABORT_TX')
    })
  }, /ABORT_TX/)
  assert.equal(fs.existsSync(txShadow), true, 'rolled-back tx must preserve physical file')
  assert.equal(blobs.readText('tx-shadow.txt'), 'orig-tx')

  blobs.tx(() => {
    blobs.writeBytes('tx-shadow.txt', Buffer.from('committed-tx'))
  })
  assert.equal(fs.existsSync(txShadow), false, 'committed tx must unlink shadowed physical file')
  blobs.delete('tx-shadow.txt')
  assert.equal(blobs.exists('tx-shadow.txt'), false)

  // 4) File/directory prefix collisions rejected on ALL SQLite writes (non-exclusive AND exclusive!)
  blobs.writeBytes('folder/item.txt', Buffer.from('child'))
  assert.throws(() => blobs.writeBytes('folder', Buffer.from('clash')), { code: 'EISDIR' })
  assert.throws(() => blobs.writeBytes('folder', Buffer.from('clash'), { exclusive: true }), { code: 'EEXIST' })
  assert.throws(() => db.put('folder', Buffer.from('clash')), { code: 'EISDIR' })

  blobs.writeBytes('leaf', Buffer.from('file'))
  assert.throws(() => blobs.writeBytes('leaf/nested.txt', Buffer.from('clash')), { code: 'ENOTDIR' })
  assert.throws(() => blobs.writeBytes('leaf/nested.txt', Buffer.from('clash'), { exclusive: true }), { code: 'ENOTDIR' })
  assert.throws(() => db.put('leaf/nested.txt', Buffer.from('clash')), { code: 'ENOTDIR' })
  assert.equal(fs.existsSync(path.join(ws.directory, 'leaf')), false, 'rejected nested write must not create stray physical directory')

  // Physical directory collides with logical file write (non-exclusive AND exclusive)
  fs.mkdirSync(path.join(ws.directory, 'phys-dir'))
  assert.throws(() => blobs.writeBytes('phys-dir', Buffer.from('clash')), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  assert.throws(() => blobs.writeBytes('phys-dir', Buffer.from('clash'), { exclusive: true }), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  assert.throws(() => db.put('phys-dir', Buffer.from('clash')), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })

  // Physical regular file collides with child logical path (non-exclusive AND exclusive)
  fs.writeFileSync(path.join(ws.directory, 'phys-file'), 'plain')
  assert.throws(() => blobs.writeBytes('phys-file/child', Buffer.from('clash')), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  assert.throws(() => db.put('phys-file/child', Buffer.from('clash')), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })

  // 5) Single-owner fd close when openNoFollow / blobs.readBytes rejects a directory
  const origOpen = fs.openSync
  const origClose = fs.closeSync
  const openFds = new Set()
  let doubleCloseCount = 0
  t.mock.method(fs, 'openSync', (...args) => {
    const fd = origOpen(...args)
    openFds.add(fd)
    return fd
  })
  t.mock.method(fs, 'closeSync', fd => {
    if (!openFds.delete(fd)) doubleCloseCount++
    return origClose(fd)
  })
  assert.throws(() => openNoFollow(path.join(ws.directory, 'phys-dir'), fs.constants.O_RDONLY), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  assert.throws(() => blobs.readBytes('phys-dir'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
  assert.equal(doubleCloseCount, 0, 'no fd may be double-closed')
  assert.equal(openFds.size, 0, 'every opened fd must be closed cleanly')
})

// =============================================================================
// P1 #2: Prepared CAS validation order, async thenable rejection, generic v1
// ledgers (no trusting arbitrary 64-hex doc.checksum!), and ledger.read({})
// =============================================================================

test('P1 #2a: prepared CAS runs prepare strictly after validation and rejects async thenables with zero unhandledRejection', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`pi-r1-2a-${mode}-`)
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const { validate, validateUpdate } = graphValidators()
    const ledger = adapter.openLedger({ validate, validateUpdate })

    let prepareCalled = false
    assert.throws(
      () => ledger.compareAndSwapPrepared(0, () => ({ revision: 1, checksum: 'bad' }), () => { prepareCalled = true }),
      { code: 'INVALID_CHECKSUM' },
    )
    assert.equal(prepareCalled, false)

    assert.throws(
      () => ledger.compareAndSwapPrepared(0, () => makeGraphDoc(99), () => { prepareCalled = true }),
      { code: 'BAD_REVISION' },
    )
    assert.equal(prepareCalled, false)

    assert.throws(
      () => ledger.compareAndSwapPrepared(0, async () => { throw new Error('ASYNC_UPDATE_BOOM') }, () => { prepareCalled = true }),
      { code: 'ASYNC_STORE_UPDATE_FORBIDDEN' },
    )
    assert.equal(prepareCalled, false)

    assert.throws(
      () => ledger.compareAndSwapPrepared(0, () => makeGraphDoc(1), async () => { throw new Error('ASYNC_PREPARE_BOOM') }),
      { code: 'ASYNC_STORE_COMMIT_PREPARATION' },
    )
    assert.equal(ledger.read(), null)

    const order = []
    const ledger2 = adapter.openLedger({
      validate(doc) { order.push('validate'); return validate(doc) },
      validateUpdate(prev, next) { order.push('validateUpdate'); return validateUpdate(prev, next) },
    })
    const committed = ledger2.compareAndSwapPrepared(
      0,
      () => { order.push('update'); return makeGraphDoc(1) },
      (prev, next) => {
        order.push('prepare')
        assert.equal(prev, null)
        assert.equal(next.revision, 1)
      },
    )
    assert.equal(committed.revision, 1)
    assert.deepEqual(order.slice(0, 4), ['update', 'validate', 'validateUpdate', 'prepare'])
  }

  await flushUnhandledRejections()
  assert.deepEqual(unhandled, [], 'zero unhandledRejection expected')
})

test('P1 #2b: generic v1 ledger supports read({})/recoveryPlan({}) and NEVER trusts arbitrary 64-hex doc.checksum on non-graph documents', async t => {
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`pi-r1-2b-${mode}-`)
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })

    const ledger = adapter.openLedger({
      validate(doc) {
        if (!doc || typeof doc !== 'object' || !Number.isSafeInteger(doc.revision) || typeof doc.value !== 'string') {
          throw Object.assign(new Error('BAD_GENERIC_DOC'), { code: 'BAD_GENERIC_DOC' })
        }
        return doc
      },
      validateUpdate(prev, next) {
        if (next.revision !== (prev?.revision ?? 0) + 1) {
          throw Object.assign(new Error('BAD_GENERIC_REV'), { code: 'BAD_GENERIC_REV' })
        }
      },
    })

    // read({}) and recoveryPlan({}) must treat {} as options, NOT as an inspection result!
    assert.equal(ledger.read(), null)
    assert.equal(ledger.read({}), null)
    assert.equal(ledger.read({ reconcilePrepared: false }), null)
    assert.equal(ledger.read(ledger.inspect()), null)
    assert.equal(ledger.recoveryPlan({}).state, 'NEVER_CREATED')

    // Generic document WITH an arbitrary 64-hex `checksum` field and custom `storageFormat`
    const fakeHex = 'a'.repeat(64)
    const v1 = ledger.compareAndSwap(0, () => ({ revision: 1, value: 'honest', checksum: fakeHex, storageFormat: 'custom-v1' }))
    assert.deepEqual(v1, { revision: 1, value: 'honest', checksum: fakeHex, storageFormat: 'custom-v1' })
    assert.deepEqual(ledger.read({}), v1)

    // Tamper `value` while keeping the EXACT same 64-hex `checksum` field!
    // Must detect GRAPH_WITNESS_CONFLICT because canonical digest(doc) is used for non-graph docs!
    const tampered = { revision: 1, value: 'TAMPERED', checksum: fakeHex, storageFormat: 'custom-v1' }
    if (mode === 'files') {
      fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), JSON.stringify(tampered) + '\n')
    } else {
      adapter._storage.db.put('graph/state', Buffer.from(JSON.stringify(tampered) + '\n'))
    }
    const plan = ledger.recoveryPlan({})
    assert.equal(plan.state, 'GRAPH_WITNESS_CONFLICT', `tampered non-graph doc with identical 64-hex checksum must conflict (${mode})`)
    assert.equal(plan.canRestore, true)
    assert.throws(() => ledger.read({}), { code: 'GRAPH_RECOVERY_REQUIRED' })

    const restored = ledger.restore(plan.expectedWitnessChecksum)
    assert.equal(restored.restored, true)
    assert.equal(restored.revision, 1)
    assert.deepEqual(ledger.read({}), v1)

    // Also test generic doc WITHOUT checksum -> adding a spoofed self-consistent checksum field on disk must conflict!
    const v2 = ledger.compareAndSwap(1, () => ({ revision: 2, value: 'plain' }))
    const spoofed = { ...v2, checksum: digest(v2) }
    if (mode === 'files') {
      fs.writeFileSync(path.join(ws.directory, 'dynamic-context.json'), JSON.stringify(spoofed) + '\n')
    } else {
      adapter._storage.db.put('graph/state', Buffer.from(JSON.stringify(spoofed) + '\n'))
    }
    assert.equal(ledger.inspect().presence.state, 'GRAPH_WITNESS_CONFLICT')
  }
})

// =============================================================================
// P1 #3: Files-mode graph CAS holds lease through finalize, reconciles
// CAS_CONFLICT & witness busy contention, and retries seqlock reads in inspect()
// =============================================================================

test('P1 #3: files-mode TrackedGraphStore holds graph lease through finalization, reconciles CAS_CONFLICT/busy, and uses seqlock retry in inspect()', t => {
  const ws = createTempWorkspace('pi-r1-3-')
  t.after(ws.cleanup)
  const { validate, validateUpdate } = graphValidators()

  const storeA = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    validator: validate,
    updateValidator: validateUpdate,
  })
  const origWitnessCas = storeA.witness.compareAndSwap.bind(storeA.witness)
  let witnessCalls = 0
  let leaseHeldDuringFinalize = false
  storeA.witness.compareAndSwap = (expectedRev, fn) => {
    witnessCalls++
    if (witnessCalls === 2) {
      // Graph lock MUST still be held during witness finalization!
      assert.throws(() => acquireFileLease(storeA.raw.lock, { busy: 'LOCK_HELD' }), { code: 'LOCK_HELD' })
      leaseHeldDuringFinalize = true
      // Concurrent observer reconciles PREPARED -> COMMITTED first -> writer hits CAS_CONFLICT and succeeds idempotently!
      const observer = new TrackedGraphStore({
        projectRoot: ws.storageRoot,
        directory: ws.directory,
        validator: validate,
        updateValidator: validateUpdate,
      })
      assert.equal(observer.inspect().presence.state, 'READY')
    }
    return origWitnessCas(expectedRev, fn)
  }
  const doc1 = storeA.compareAndSwap(0, () => makeGraphDoc(1))
  assert.equal(doc1.revision, 1)
  assert.equal(leaseHeldDuringFinalize, true)
  assert.equal(storeA.read().revision, 1)

  // Transient CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL on finalization retries and succeeds
  let busyInjected = 0
  storeA.witness.compareAndSwap = (expectedRev, fn) => {
    if (expectedRev === 3 && busyInjected < 2) {
      busyInjected++
      throw Object.assign(new Error('CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL'), { code: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL' })
    }
    return origWitnessCas(expectedRev, fn)
  }
  const doc2 = storeA.compareAndSwap(1, () => makeGraphDoc(2))
  assert.equal(doc2.revision, 2)
  assert.equal(busyInjected, 2)
  storeA.witness.compareAndSwap = origWitnessCas

  // Optimistic seqlock retry in #inspect(): simulate a concurrent commit occurring
  // between witness.read() and raw.read() so the first observation sees rev-2 witness
  // paired with rev-3 state; seqlock detects witnessChanged and retries to READY(3)!
  const reader = new TrackedGraphStore({
    projectRoot: ws.storageRoot,
    directory: ws.directory,
    validator: validate,
    updateValidator: validateUpdate,
  })
  const origRawRead = reader.raw.read.bind(reader.raw)
  let injectedRace = false
  reader.raw.read = () => {
    if (!injectedRace) {
      injectedRace = true
      storeA.compareAndSwap(2, () => makeGraphDoc(3))
    }
    return origRawRead()
  }
  const inspected = reader.inspect()
  assert.equal(injectedRace, true)
  assert.equal(inspected.presence.state, 'READY')
  assert.equal(inspected.state.revision, 3)

  // Genuine tampering (witness NOT changing) still immediately reports GRAPH_WITNESS_CONFLICT
  fs.writeFileSync(reader.file, JSON.stringify(makeGraphDoc(3, 'tampered')) + '\n')
  assert.equal(reader.inspect().presence.state, 'GRAPH_WITNESS_CONFLICT')
})

// =============================================================================
// P1 #4: Cross-process backupAtBoundary() watermark & atomic initial watermark
// =============================================================================

test('P1 #4: backupAtBoundary() detects cross-process SQLite writes via changeWatermark() and samples initial watermark atomically', async t => {
  const ws = createTempWorkspace('pi-r1-4-')
  const storage = openWorkflowStorage({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory, storageFormat: 'sqlite' })
  t.after(() => { try { storage.close() } finally { ws.cleanup() } })

  // Initially empty DB -> backupAtBoundary() is a no-op
  assert.equal(await storage.backupAtBoundary(), undefined)
  const wmBefore = storage.db.changeWatermark()

  // Another process writes directly into workflow.sqlite
  const workerScript = `
    import { WorkflowDatabase } from ${JSON.stringify(new URL('../adapter/workflow-database.mjs', import.meta.url).href)};
    const db = new WorkflowDatabase(process.argv[1], process.argv[2]);
    try { db.put('cross-proc.txt', Buffer.from('from-other-process')); } finally { db.close(); }
  `
  execFileSync(process.execPath, ['--input-type=module', '-e', workerScript, ws.directory, storage.binding])

  // Process A's local db.generation is still 0, but changeWatermark() MUST advance!
  assert.equal(storage.db.generation, 0)
  assert.notEqual(storage.db.changeWatermark(), wmBefore)

  const captured = await storage.backupAtBoundary()
  assert.ok(captured && captured.generation, 'backupAtBoundary() must capture cross-process commit')

  // Verify the restored backup actually contains the cross-process file!
  const restoreDir = mkTempDir(t, 'pi-r1-4-restore-')
  const dest = path.join(restoreDir, 'workflow.sqlite')
  restoreWorkflow(path.join(ws.directory, 'recovery'), dest, captured.generation)
  const restored = new WorkflowDatabase(restoreDir, storage.binding, { readOnly: true })
  try {
    assert.equal(restored.read('cross-proc.txt').toString(), 'from-other-process')
  } finally {
    restored.close()
  }
})

// =============================================================================
// P1 #5: Rollback pin unlink BEFORE ROLLBACK, upfront async transaction
// rejection, nested SAVEPOINT, and guarded tx proxy
// =============================================================================

test('P1 #5: WorkflowDatabase unlinks newPins BEFORE ROLLBACK while holding BEGIN IMMEDIATE, rejects async callbacks upfront, uses SAVEPOINT, and guards tx proxy', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  const dir = mkTempDir(t, 'pi-r1-5-')
  const mediaDir = mkTempDir(t, 'pi-r1-5-media-')
  const img1 = makePinnedImageFixture('P')
  const img2 = makePinnedImageFixture('Q')
  const src1 = path.join(mediaDir, img1.sha)
  const src2 = path.join(mediaDir, img2.sha)
  fs.writeFileSync(src1, img1.raw)
  fs.writeFileSync(src2, img2.raw)

  const db = new WorkflowDatabase(dir, 'bind-5', {
    create: true,
    mediaLookup: sha => (sha === img1.sha ? src1 : sha === img2.sha ? src2 : null),
  })
  t.after(() => db.close())

  // 1) Pin unlinked BEFORE ROLLBACK executes
  const pin1Path = path.join(dir, 'media-pins', img1.sha)
  let pinPresentAtRollback = null
  const origExec = db.db.exec.bind(db.db)
  db.db.exec = sql => {
    if (sql === 'ROLLBACK') {
      pinPresentAtRollback = fs.existsSync(pin1Path)
    }
    return origExec(sql)
  }
  assert.throws(() => {
    db.transaction(tx => {
      tx.put('doc1.json', img1.doc)
      assert.equal(fs.existsSync(pin1Path), true, 'pin must exist before rollback')
      throw new Error('FORCE_ROLLBACK')
    })
  }, /FORCE_ROLLBACK/)
  db.db.exec = origExec
  assert.equal(pinPresentAtRollback, false, 'newPins MUST be unlinked BEFORE ROLLBACK while holding BEGIN IMMEDIATE')
  assert.equal(fs.existsSync(pin1Path), false)

  // 2) Nested SAVEPOINT rollback unlinks only inner pins while preserving outer tx rows & outer pins
  const pin2Path = path.join(dir, 'media-pins', img2.sha)
  assert.throws(() => {
    db.transaction(tx => {
      tx.put('outer.json', img1.doc)
      assert.throws(() => {
        tx.transaction(inner => {
          inner.put('inner.json', img2.doc)
          assert.equal(fs.existsSync(pin2Path), true)
          throw new Error('INNER_FAIL')
        })
      }, /INNER_FAIL/)
      assert.equal(fs.existsSync(pin2Path), false, 'inner pin must be unlinked on savepoint rollback')
      assert.equal(fs.existsSync(pin1Path), true, 'outer pin must remain intact')
      assert.equal(tx.info('inner.json'), undefined, 'inner row must be rolled back by savepoint')
    })
  }, /INNER_FAIL/) // outer propagates rollbackReason cleanly

  // 3) Upfront AsyncFunction / AsyncGeneratorFunction rejection BEFORE callback body executes
  let ranAsync = false
  assert.throws(
    () => db.transaction(async () => { ranAsync = true; db.put('nope.txt', '1') }),
    { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
  )
  assert.equal(ranAsync, false, 'AsyncFunction body must never execute')

  let ranAsyncGen = false
  assert.throws(
    () => db.transaction(async function* () { ranAsyncGen = true; yield 1 }),
    { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
  )
  assert.equal(ranAsyncGen, false, 'AsyncGeneratorFunction body must never execute')

  // 4) Non-async wrapper returning a rejected Promise rolls back + zero unhandledRejection + guarded tx proxy blocks delayed writes
  let capturedTx = null
  assert.throws(
    () => db.transaction(tx => {
      capturedTx = tx
      tx.put('temp.txt', 'must-rollback')
      return Promise.reject(new Error('DELAYED_REJECTION'))
    }),
    { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' },
  )
  assert.equal(db.info('temp.txt'), undefined, 'thenable tx must roll back')
  assert.throws(() => capturedTx.put('late.txt', 'x'), { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })
  assert.throws(() => capturedTx.db, { code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION' })

  // 5) Guarded tx proxy also rejects post-commit use
  let committedTx = null
  db.transaction(tx => {
    committedTx = tx
    tx.put('ok.txt', 'good')
  })
  assert.throws(() => committedTx.put('after.txt', 'x'), { code: 'WORKFLOW_STORAGE_TRANSACTION_CLOSED' })

  await flushUnhandledRejections()
  assert.deepEqual(unhandled, [], 'zero unhandledRejection expected')
})

// =============================================================================
// P1 #6, #7 & P2 #19: Pin verification/repair, inline fallback, capture
// orphan pruning + corrupt retained block self-heal + pin verification,
// CRITICAL legacy missing-pins restore derivation, FIFO safety, destination
// sidecar checks, and single-owner restore fd close on EIO
// =============================================================================

test('P1 #6: pin() reuse and intern() fast path verify/repair pins, fall back inline on EXDEV/ENOTSUP/null, and readFileRange is atomic', t => {
  const dir = mkTempDir(t, 'pi-r1-6-')
  const mediaDir = mkTempDir(t, 'pi-r1-6-media-')
  const img = makePinnedImageFixture('R')
  const src = path.join(mediaDir, img.sha)
  fs.writeFileSync(src, img.raw)

  let lookupSource = src
  const db = new WorkflowDatabase(dir, 'bind-6', {
    create: true,
    mediaLookup: sha => (sha === img.sha ? lookupSource : null),
  })
  t.after(() => db.close())

  // Initial write pins the image
  db.put('doc-a.json', img.doc)
  const pinFile = path.join(dir, 'media-pins', img.sha)
  assert.equal(fs.existsSync(pinFile), true)
  assert.equal(db.readFileRange('doc-a.json', 0, undefined).equals(img.doc), true)

  // Delete physical pin -> intern() fast path (same exact doc) repairs from mediaLookup!
  fs.unlinkSync(pinFile)
  db.put('doc-b.json', img.doc)
  assert.equal(fs.existsSync(pinFile), true, 'intern() fast path must repair missing pin from mediaLookup')
  assert.equal(db.read('doc-b.json').equals(img.doc), true)

  // Corrupt physical pin -> intern() fast path and pin() reuse MUST reject with WORKFLOW_STORAGE_PIN_CONTENT_CHANGED
  fs.writeFileSync(pinFile, Buffer.alloc(img.raw.length, 0x58))
  assert.throws(() => db.put('doc-c.json', img.doc), { code: 'WORKFLOW_STORAGE_PIN_CONTENT_CHANGED' })
  const variantDoc = Buffer.from(JSON.stringify({ extra: 'variant', messages: [{ role: 'user', content: `data:image/png;base64,${img.raw.toString('base64')}` }] }))
  assert.throws(() => db.put('doc-d.json', variantDoc), { code: 'WORKFLOW_STORAGE_PIN_CONTENT_CHANGED' })

  // Delete physical pin & make mediaLookup unavailable -> intern() fast path re-materializes spans inline so readers succeed!
  fs.unlinkSync(pinFile)
  lookupSource = null
  db.put('doc-inline.json', img.doc)
  assert.equal(fs.existsSync(pinFile), false)
  assert.equal(db.read('doc-inline.json').equals(img.doc), true, 're-materialized inline doc must read cleanly without pin')

  // Simulate ENOTSUP on fs.linkSync during fresh pin -> clean inline fallback!
  const img2 = makePinnedImageFixture('S')
  const src2 = path.join(mediaDir, img2.sha)
  fs.writeFileSync(src2, img2.raw)
  db.mediaLookup = sha => (sha === img2.sha ? src2 : null)
  const origLink = fs.linkSync
  t.mock.method(fs, 'linkSync', (from, to) => {
    if (String(to).includes(img2.sha)) throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' })
    return origLink(from, to)
  })
  db.put('doc-notsup.json', img2.doc)
  assert.equal(db.read('doc-notsup.json').equals(img2.doc), true)
})

test('P1 #6, #7 & P2 #19: capture verifies pins & self-heals corrupt blocks; legacy missing-pins restore derives & verifies pins from snapshot DB; FIFO never hangs; EIO close is single-owner', t => {
  const dir = mkTempDir(t, 'pi-r1-7-')
  const mediaDir = mkTempDir(t, 'pi-r1-7-media-')
  const imgLive = makePinnedImageFixture('L')
  const imgOrphan = makePinnedImageFixture('O')
  const srcLive = path.join(mediaDir, imgLive.sha)
  const srcOrphan = path.join(mediaDir, imgOrphan.sha)
  fs.writeFileSync(srcLive, imgLive.raw)
  fs.writeFileSync(srcOrphan, imgOrphan.raw)

  const db = new WorkflowDatabase(dir, 'bind-7', {
    create: true,
    mediaLookup: sha => (sha === imgLive.sha ? srcLive : sha === imgOrphan.sha ? srcOrphan : null),
  })
  t.after(() => db.close())

  db.put('revisions/unit/live.json', imgLive.doc)
  db.put('temp-orphan.json', imgOrphan.doc)
  db.remove('temp-orphan.json') // leaves orphan images row until pruned!

  // 1) Healthy capture prunes orphan images row in snapshot and verifies live pin
  const gen1 = backupWorkflow(db)
  const recoveryDir = path.join(dir, 'recovery')
  const livePin = path.join(dir, 'media-pins', imgLive.sha)

  // 2) Capture rejects missing, corrupted, symlinked, and FIFO pins without evicting healthy generation!
  fs.unlinkSync(livePin)
  assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_PIN_MISSING' })

  fs.writeFileSync(livePin, Buffer.alloc(imgLive.raw.length, 0x42))
  assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_PIN_CHANGED' })

  fs.unlinkSync(livePin)
  fs.symlinkSync(srcLive, livePin)
  assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_BACKUP_PIN_CHANGED' })
  fs.unlinkSync(livePin)

  if (process.platform !== 'win32') {
    execFileSync('mkfifo', [livePin])
    const t0 = Date.now()
    assert.throws(() => backupWorkflow(db), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    assert.ok(Date.now() - t0 < 1000, 'capture on FIFO pin must reject immediately without hanging')
    fs.unlinkSync(livePin)
  }

  // Restore healthy pin
  fs.linkSync(srcLive, livePin)

  // 3) Corrupt a retained segment block on disk -> next capture self-heals it!
  const manifestPath = path.join(recoveryDir, 'manifest.json')
  const mBefore = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
  const firstObj = Object.values(mBefore.content.objects)[0]
  const segFile = path.join(recoveryDir, firstObj.part)
  const segBytes = fs.readFileSync(segFile)
  segBytes[firstObj.at] ^= 0xff
  fs.writeFileSync(segFile, segBytes)

  const gen2 = backupWorkflow(db)
  const healRestoreDir = mkTempDir(t, 'pi-r1-7-heal-')
  fs.mkdirSync(path.join(healRestoreDir, 'media-pins'), { recursive: true })
  fs.copyFileSync(livePin, path.join(healRestoreDir, 'media-pins', imgLive.sha))
  restoreWorkflow(recoveryDir, path.join(healRestoreDir, 'workflow.sqlite'), gen2.generation)
  const healedDb = new WorkflowDatabase(healRestoreDir, 'bind-7', { readOnly: true })
  try {
    assert.equal(healedDb.read('revisions/unit/live.json').equals(imgLive.doc), true)
    // Orphan image row must NOT exist in restored snapshot
    assert.equal(healedDb.q('SELECT count(*) AS n FROM images').get().n, 1)
  } finally {
    healedDb.close()
  }

  // 4) CRITICAL Pi #7: Legacy manifest generation WITHOUT `pins` array (`g.pins === undefined`),
  // whose snapshot DB has BOTH a reachable pinned image AND an unreachable orphan `images` row!
  const legacyDir = mkTempDir(t, 'pi-r1-7-legacy-src-')
  const legacyDb = new WorkflowDatabase(legacyDir, 'bind-legacy', {
    create: true,
    mediaLookup: sha => (sha === imgLive.sha ? srcLive : sha === imgOrphan.sha ? srcOrphan : null),
  })
  legacyDb.put('live.json', imgLive.doc)
  legacyDb.put('orphan.json', imgOrphan.doc)
  legacyDb.remove('orphan.json')
  legacyDb.close()
  // Build a legacy recovery generation directly from raw legacyDb file (which STILL has the orphan images row!)
  // and OMIT the `pins` property on the generation entry!
  const legacySnapshotBytes = fs.readFileSync(path.join(legacyDir, 'workflow.sqlite'))
  const legacyRecovery = mkTempDir(t, 'pi-r1-7-legacy-rec-')
  const partName = 'part-11111111-2222-4333-8444-555555555555'
  const groups = []
  const objects = {}
  let offset = 0
  const partChunks = []
  for (let i = 0; i < legacySnapshotBytes.length; i += 64 * 1024) {
    const chunk = legacySnapshotBytes.subarray(i, Math.min(legacySnapshotBytes.length, i + 64 * 1024))
    const key = sha256(chunk)
    groups.push(key)
    if (!objects[key]) {
      objects[key] = { part: partName, at: offset, n: chunk.length, codec: 0 }
      partChunks.push(chunk)
      offset += chunk.length
    }
  }
  fs.writeFileSync(path.join(legacyRecovery, partName), Buffer.concat(partChunks))
  const legacyContent = {
    version: 1,
    generations: [{
      id: 'legacy-no-pins-gen',
      sha: sha256(legacySnapshotBytes),
      bytes: legacySnapshotBytes.length,
      groups,
      // INTENTIONALLY NO `pins` PROPERTY!
    }],
    objects,
  }
  fs.writeFileSync(
    path.join(legacyRecovery, 'manifest.json'),
    JSON.stringify({ content: legacyContent, checksum: sha256(JSON.stringify(legacyContent)) }),
  )

  // 4a) Legacy missing-pins restore with MISSING physical live pin -> MUST REJECT (ENOENT) and NOT publish!
  const legMissingDir = mkTempDir(t, 'pi-r1-7-leg-missing-')
  const legMissingDest = path.join(legMissingDir, 'workflow.sqlite')
  assert.throws(() => restoreWorkflow(legacyRecovery, legMissingDest, 'legacy-no-pins-gen'), { code: 'ENOENT' })
  assert.equal(fs.existsSync(legMissingDest), false)

  // 4b) Legacy missing-pins restore with CORRUPTED physical live pin -> MUST REJECT (WORKFLOW_STORAGE_PIN_CONTENT_CHANGED) and NOT publish!
  const legCorruptDir = mkTempDir(t, 'pi-r1-7-leg-corrupt-')
  fs.mkdirSync(path.join(legCorruptDir, 'media-pins'), { recursive: true })
  fs.writeFileSync(path.join(legCorruptDir, 'media-pins', imgLive.sha), Buffer.alloc(imgLive.raw.length, 0x33))
  const legCorruptDest = path.join(legCorruptDir, 'workflow.sqlite')
  assert.throws(() => restoreWorkflow(legacyRecovery, legCorruptDest, 'legacy-no-pins-gen'), { code: 'WORKFLOW_STORAGE_PIN_CONTENT_CHANGED' })
  assert.equal(fs.existsSync(legCorruptDest), false)

  // 4c) Legacy missing-pins restore with FIFO live pin -> MUST REJECT immediately (WORKFLOW_STORAGE_UNSAFE_FILE) without hanging!
  if (process.platform !== 'win32') {
    const legFifoDir = mkTempDir(t, 'pi-r1-7-leg-fifo-')
    fs.mkdirSync(path.join(legFifoDir, 'media-pins'), { recursive: true })
    execFileSync('mkfifo', [path.join(legFifoDir, 'media-pins', imgLive.sha)])
    const t0 = Date.now()
    assert.throws(
      () => restoreWorkflow(legacyRecovery, path.join(legFifoDir, 'workflow.sqlite'), 'legacy-no-pins-gen'),
      { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' },
    )
    assert.ok(Date.now() - t0 < 1000, 'legacy restore on FIFO pin must not hang')
    assert.equal(fs.existsSync(path.join(legFifoDir, 'workflow.sqlite')), false)
  }

  // 4d) Legacy missing-pins restore with VALID physical live pin (and NO orphan pin!) -> SUCCEEDS, prunes orphan row, publishes with nlink===1!
  const legOkDir = mkTempDir(t, 'pi-r1-7-leg-ok-')
  fs.mkdirSync(path.join(legOkDir, 'media-pins'), { recursive: true })
  fs.copyFileSync(srcLive, path.join(legOkDir, 'media-pins', imgLive.sha))
  const legOkDest = path.join(legOkDir, 'workflow.sqlite')
  assert.equal(restoreWorkflow(legacyRecovery, legOkDest, 'legacy-no-pins-gen'), 'legacy-no-pins-gen')
  assert.equal(fs.lstatSync(legOkDest).nlink, 1)
  const verifiedLegacy = new WorkflowDatabase(legOkDir, 'bind-legacy', { readOnly: true })
  try {
    assert.equal(verifiedLegacy.read('live.json').equals(imgLive.doc), true)
    assert.equal(verifiedLegacy.q('SELECT count(*) AS n FROM images').get().n, 1, 'unreachable orphan row must be pruned on legacy restore')
  } finally {
    verifiedLegacy.close()
  }

  // 5) Modern manifest explicitly claiming `pins: []` when DB references a pin -> MUST REJECT with WORKFLOW_BACKUP_MANIFEST_INVALID!
  const badModernRecovery = mkTempDir(t, 'pi-r1-7-bad-modern-')
  fs.copyFileSync(path.join(legacyRecovery, partName), path.join(badModernRecovery, partName))
  const badModernContent = {
    version: 1,
    generations: [{ ...legacyContent.generations[0], id: 'modern-empty-pins', pins: [] }],
    objects,
  }
  fs.writeFileSync(
    path.join(badModernRecovery, 'manifest.json'),
    JSON.stringify({ content: badModernContent, checksum: sha256(JSON.stringify(badModernContent)) }),
  )
  const badModernDir = mkTempDir(t, 'pi-r1-7-bad-modern-dest-')
  assert.throws(
    () => restoreWorkflow(badModernRecovery, path.join(badModernDir, 'workflow.sqlite'), 'modern-empty-pins'),
    { code: 'WORKFLOW_BACKUP_MANIFEST_INVALID' },
  )

  // 6) Destination sidecars (-wal, -shm, -journal, .lock) rejected with WORKFLOW_STORAGE_UNSAFE_FILE
  for (const suffix of ['-wal', '-shm', '-journal', '.lock']) {
    const sideDir = mkTempDir(t, 'pi-r1-7-sidecar-')
    fs.mkdirSync(path.join(sideDir, 'media-pins'), { recursive: true })
    fs.copyFileSync(srcLive, path.join(sideDir, 'media-pins', imgLive.sha))
    const dest = path.join(sideDir, 'workflow.sqlite')
    fs.writeFileSync(dest + suffix, 'stray-sidecar')
    assert.throws(() => restoreWorkflow(recoveryDir, dest, gen2.generation), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    assert.equal(fs.existsSync(dest), false)
    assert.equal(fs.existsSync(path.join(sideDir, 'revisions')), false, 'must not create record dirs on sidecar rejection')
  }

  // 7) P2 #19: Single-owner fd close on EIO during restore — NEVER double-closes AND cleans up .restore-* temp file!
  const eioDir = mkTempDir(t, 'pi-r1-19-eio-')
  fs.mkdirSync(path.join(eioDir, 'media-pins'), { recursive: true })
  fs.copyFileSync(srcLive, path.join(eioDir, 'media-pins', imgLive.sha))
  const origOpen = fs.openSync
  const origClose = fs.closeSync
  let trackedRestoreFd = null
  let restoreCloseCalls = 0
  t.mock.method(fs, 'openSync', (file, ...args) => {
    const fd = origOpen(file, ...args)
    if (String(file).includes('.restore-')) trackedRestoreFd = fd
    return fd
  })
  t.mock.method(fs, 'closeSync', fd => {
    if (trackedRestoreFd !== null && fd === trackedRestoreFd) {
      restoreCloseCalls++
      origClose(fd)
      throw Object.assign(new Error('EIO: simulated close failure'), { code: 'EIO' })
    }
    return origClose(fd)
  })
  assert.throws(
    () => restoreWorkflow(recoveryDir, path.join(eioDir, 'workflow.sqlite'), gen2.generation),
    { code: 'EIO' },
  )
  assert.equal(restoreCloseCalls, 1, 'restore fd must be closed ONCE even when closeSync throws EIO')
  const strayRestore = fs.readdirSync(eioDir).filter(name => name.startsWith('.restore-'))
  assert.deepEqual(strayRestore, [], '.restore-* temp file must be cleaned up after EIO')
})

// =============================================================================
// P2 #16: Read-only SQLite immutable=1 policy
// =============================================================================

test('P2 #16: openReadOnlySqlite stays on mode=ro even without sidecars and on EACCES; immutable=1 requires explicit opt-in', t => {
  const dir = mkTempDir(t, 'pi-r1-16-')
  const dbFile = path.join(dir, 'workflow.sqlite')
  const writer = new WorkflowDatabase(dir, 'bind-16', { create: true })
  writer.put('k1', 'v1')
  writer.close()

  // Ensure no -wal / -shm sidecars remain after clean close
  assert.equal(fs.existsSync(dbFile + '-wal'), false)
  assert.equal(fs.existsSync(dbFile + '-shm'), false)

  // Default readOnly open stays on mode=ro (NOT immutable=1), so it observes subsequent WAL writes!
  const reader = new WorkflowDatabase(dir, 'bind-16', { readOnly: true })
  t.after(() => reader.close())
  assert.equal(reader.read('k1').toString(), 'v1')

  const writer2 = new WorkflowDatabase(dir, 'bind-16')
  t.after(() => writer2.close())
  writer2.put('k2', 'v2-live-wal')
  assert.equal(reader.read('k2').toString(), 'v2-live-wal', 'mode=ro reader must observe live WAL updates')

  // Explicit { immutable: true } opens an isolated read-only snapshot cleanly
  const snapDir = mkTempDir(t, 'pi-r1-16-snap-')
  const snapFile = path.join(snapDir, 'workflow.sqlite')
  const isolatedWriter = new WorkflowDatabase(snapDir, 'bind-16-snap', { create: true })
  isolatedWriter.put('snap', 'ok')
  isolatedWriter.close()

  const roImmutable = openReadOnlySqlite(snapFile, { immutable: true })
  try {
    assert.equal(roImmutable.prepare('SELECT count(*) AS n FROM files').get().n, 1)
  } finally {
    roImmutable.close()
  }

  // When directory & file are read-only (0o555/0o444) and DB is in WAL mode, default mode=ro MUST NOT silently fall back to immutable=1!
  if (process.platform !== 'win32' && typeof process.getuid === 'function' && process.getuid() !== 0) {
    fs.chmodSync(snapFile, 0o444)
    fs.chmodSync(snapDir, 0o555)
    try {
      assert.throws(() => openReadOnlySqlite(snapFile), 'mode=ro on unwritable WAL dir must fail rather than silently enabling immutable=1')
      const explicit = openReadOnlySqlite(snapFile, { immutable: true })
      try {
        assert.equal(explicit.prepare('SELECT count(*) AS n FROM files').get().n, 1)
      } finally {
        explicit.close()
      }
    } finally {
      try { fs.chmodSync(snapDir, 0o700) } catch {}
      try { fs.chmodSync(snapFile, 0o600) } catch {}
    }
  }
})

// =============================================================================
// P2 #17: Concurrent storage.close() & pi-host.mjs single-flight close
// =============================================================================

test('P2 #17: concurrent storage.close() and pi-host.mjs close() are single-flight and return identical settlement/rejection', async t => {
  // Part A: storage-adapter.mjs single-flight close()
  const wsA = createTempWorkspace('pi-r1-17a-')
  const adapter = createPiStorageAdapter({ ...wsA, storageFormat: 'sqlite' })
  t.after(() => wsA.cleanup())

  const journal = adapter.openJournal()
  let journalCloseCount = 0
  const origJournalClose = journal.close.bind(journal)
  journal.close = () => { journalCloseCount++; return origJournalClose() }

  let releaseFlush
  let flushCount = 0
  let closeCount = 0
  const underlying = adapter._storage
  const origUnderlyingClose = underlying.close.bind(underlying)
  underlying.flushBackup = () => {
    flushCount++
    return new Promise((_, reject) => {
      releaseFlush = () => reject(Object.assign(new Error('FLUSH_FAILED'), { code: 'FLUSH_FAILED' }))
    })
  }
  underlying.close = () => { closeCount++; return origUnderlyingClose() }

  const p1 = adapter.close()
  const p2 = adapter.close()
  assert.equal(p1, p2, 'concurrent storage.close() must return identical single-flight promise')
  releaseFlush()
  const [r1, r2] = await Promise.allSettled([p1, p2])
  assert.equal(r1.status, 'rejected')
  assert.equal(r2.status, 'rejected')
  assert.equal(r1.reason.code, 'FLUSH_FAILED')
  assert.equal(r2.reason.code, 'FLUSH_FAILED')
  assert.equal(flushCount, 1)
  assert.equal(closeCount, 1)
  assert.equal(journalCloseCount, 1)
  await assert.rejects(() => adapter.close(), { code: 'FLUSH_FAILED' })

  // Part B: pi-host.mjs wrapper single-flight close()
  const wsB = createTempWorkspace('pi-r1-17b-')
  t.after(wsB.cleanup)
  const host = createPiHost({ ...wsB, storageFormat: 'sqlite' })
  let hostFlushCount = 0
  let releaseHostFlush
  host.storage._storage.flushBackup = () => {
    hostFlushCount++
    return new Promise(resolve => { releaseHostFlush = resolve })
  }
  const hp1 = host.storage.close()
  const hp2 = host.storage.close()
  assert.equal(hp1, hp2, 'concurrent host.storage.close() must return identical single-flight promise')
  releaseHostFlush()
  await Promise.all([hp1, hp2])
  assert.equal(hostFlushCount, 1)
  await host.storage.close()
  assert.equal(hostFlushCount, 1)
})

// =============================================================================
// P2 #18, #20, #21: Exclusive blob writes without hard links, `..notes`, and
// past-EOF readRange clamping
// =============================================================================

test('P2 #18, #20, #21: no-hard-link exclusive POSIX blob writes, ..notes filenames, and past-EOF readRange clamping', async t => {
  // #18: Files mode exclusive publish fallback when linkSync throws ENOTSUP
  const dir = mkTempDir(t, 'pi-r1-18-')
  const blobsFiles = createPiBlobStore({ directory: dir }, null)
  const origLink = fs.linkSync
  t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(new Error('ENOTSUP: hard links unsupported'), { code: 'ENOTSUP' })
  })
  blobsFiles.writeBytes('excl.txt', Buffer.from('first'), { exclusive: true })
  assert.equal(blobsFiles.readText('excl.txt'), 'first')
  assert.throws(() => blobsFiles.writeBytes('excl.txt', Buffer.from('second'), { exclusive: true }), { code: 'EEXIST' })
  assert.equal(blobsFiles.readText('excl.txt'), 'first')
  // Ordinary replacement write still works under the same publish lease
  blobsFiles.writeBytes('excl.txt', Buffer.from('updated'))
  assert.equal(blobsFiles.readText('excl.txt'), 'updated')
  fs.linkSync = origLink

  // #20 & #21 across BOTH files and sqlite modes
  for (const mode of ['files', 'sqlite']) {
    const ws = createTempWorkspace(`pi-r1-20-21-${mode}-`)
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: mode })
    t.after(async () => { try { await adapter.close() } finally { ws.cleanup() } })
    const { blobs } = adapter

    // #20: `..notes` and `sub/..notes` allowed, while `../escape` is rejected
    blobs.writeBytes('..notes', Buffer.from('hello world'))
    blobs.writeBytes('sub/..notes', Buffer.from('nested dots'))
    assert.equal(blobs.exists('..notes'), true)
    assert.equal(blobs.readText('..notes'), 'hello world')
    assert.equal(blobs.readText('sub/..notes'), 'nested dots')
    assert.equal(blobs.stat('..notes').size, 11)
    assert.ok(blobs.list().includes('..notes'))
    assert.equal(blobs.keyFromRef(path.join(ws.directory, '..notes')), '..notes')
    assert.throws(() => blobs.writeBytes('../escape.txt', Buffer.from('x')), { code: 'BLOB_KEY_ESCAPE' })
    assert.equal(blobs.keyFromRef(path.join(ws.directory, '..', 'outside.txt')), null)

    // #21: past-EOF readRange clamps cleanly to empty Uint8Array(0)
    assert.equal(blobs.readRange('..notes', 11).byteLength, 0)
    assert.equal(blobs.readRange('..notes', 999).byteLength, 0)
    assert.equal(blobs.readRange('..notes', 999, 2000).byteLength, 0)
    assert.equal(blobs.readRange('..notes', Infinity).byteLength, 0)
    assert.equal(Buffer.from(blobs.readRange('..notes', 6, 999)).toString(), 'world')
    assert.equal(Buffer.from(blobs.readRange('..notes', 6, Infinity)).toString(), 'world')

    blobs.delete('..notes')
    assert.equal(blobs.exists('..notes'), false)
  }
})

// =============================================================================
// P2 #23 & #24: SQLite journal strict json_type matching & async tx rejection
// =============================================================================

test('P2 #23 & #24: SqliteFlowJournalStore enforces strict json_type (including undefined missing fields) and upfront async tx rejection with SAVEPOINT & guarded proxy', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  for (const mode of ['standalone', 'shared']) {
    const ws = createTempWorkspace(`pi-r1-23-24-${mode}-`)
    const adapter = createPiStorageAdapter({ ...ws, storageFormat: mode === 'shared' ? 'sqlite' : 'files' })
    const journal = adapter.openJournal()
    t.after(async () => { try { journal.close(); await adapter.close() } finally { ws.cleanup() } })

    const makeInv = (id, extra) => ({
      id,
      hook: 'onUserInput',
      scope: 'main',
      profile: 'p1',
      status: 'running',
      ...extra,
    })

    journal.bindInvocation(makeInv('inv-missing', {}), {})
    journal.bindInvocation(makeInv('inv-null', { flag: null }), {})
    journal.bindInvocation(makeInv('inv-false', { flag: false }), {})
    journal.bindInvocation(makeInv('inv-true', { flag: true }), {})
    journal.bindInvocation(makeInv('inv-zero', { flag: 0 }), {})
    journal.bindInvocation(makeInv('inv-one', { flag: 1 }), {})
    journal.bindInvocation(makeInv('inv-real', { flag: 1.5 }), {})
    journal.bindInvocation(makeInv('inv-str1', { flag: '1' }), {})
    journal.bindInvocation(makeInv('inv-strtrue', { flag: 'true' }), {})

    // #23: Strict json_type matching across every JS type including undefined!
    assert.equal(journal.findInvocationByField('onUserInput', 'main', 'flag', undefined)?.id, 'inv-missing')
    assert.equal(journal.findInvocationByField('onUserInput', 'main', 'flag', null)?.id, 'inv-null')
    assert.equal(journal.findInvocationByField('onUserInput', 'main', 'flag', false)?.id, 'inv-false')
    assert.equal(journal.findInvocationByField('onUserInput', 'main', 'flag', true)?.id, 'inv-true')
    assert.equal(journal.findInvocationByField('onUserInput', 'main', 'flag', 0)?.id, 'inv-zero')
    assert.equal(journal.findInvocationByField('onUserInput', 'main', 'flag', 1)?.id, 'inv-one')
    assert.equal(journal.findInvocationByField('onUserInput', 'main', 'flag', 1.5)?.id, 'inv-real')
    assert.equal(journal.findInvocationByField('onUserInput', 'main', 'flag', '1')?.id, 'inv-str1')
    assert.equal(journal.findInvocationByField('onUserInput', 'main', 'flag', 'true')?.id, 'inv-strtrue')
    assert.equal(journal.findInvocationByField('onUserInput', 'main', 'flag', NaN), undefined)
    assert.equal(journal.findInvocationByField('onUserInput', 'main', 'flag', Infinity), undefined)

    // #24: Upfront AsyncFunction rejection BEFORE body runs
    let asyncRan = false
    assert.throws(
      () => journal.tx(async () => { asyncRan = true; journal.setOwner('s', 'o', 1) }),
      { code: 'FLOW_ASYNC_TRANSACTION' },
    )
    assert.equal(asyncRan, false)
    assert.equal(journal.getOwner('s'), undefined)

    // Thenable return rolls back + zero unhandledRejection + guarded tx proxy blocks delayed writes
    let escapedTx = null
    assert.throws(
      () => journal.tx(tx => {
        escapedTx = tx
        tx.setOwner('rolled', 'o', 1)
        return Promise.reject(new Error('JOURNAL_ASYNC_BOOM'))
      }),
      { code: 'FLOW_ASYNC_TRANSACTION' },
    )
    assert.equal(journal.getOwner('rolled'), undefined)
    assert.throws(() => escapedTx.setOwner('late', 'o', 2), { code: 'FLOW_ASYNC_TRANSACTION' })

    // Nested SAVEPOINT rollback
    if (mode === 'shared') {
      assert.throws(() => {
        journal.tx(outer => {
          outer.setOwner('keep-me', 'owner1', 1)
          assert.throws(() => {
            outer.tx(inner => {
              inner.setOwner('drop-me', 'owner2', 2)
              throw new Error('INNER_SP_FAIL')
            })
          }, /INNER_SP_FAIL/)
          assert.equal(outer.getOwner('drop-me'), undefined)
          assert.equal(outer.getOwner('keep-me')?.owner, 'owner1')
        })
      }, /INNER_SP_FAIL/)
      assert.equal(journal.getOwner('drop-me'), undefined)
    } else {
      journal.tx(outer => {
        outer.setOwner('keep-me', 'owner1', 1)
        assert.throws(() => {
          outer.tx(inner => {
            inner.setOwner('drop-me', 'owner2', 2)
            throw new Error('INNER_SP_FAIL')
          })
        }, /INNER_SP_FAIL/)
        assert.equal(outer.getOwner('drop-me'), undefined)
        assert.equal(outer.getOwner('keep-me')?.owner, 'owner1')
      })
      assert.equal(journal.getOwner('keep-me')?.owner, 'owner1')
      assert.equal(journal.getOwner('drop-me'), undefined)
    }
  }

  // Verify standalone nested savepoint allows outer commit after catching inner error
  const standaloneDir = mkTempDir(t, 'pi-r1-24-sp-')
  const standalone = new SqliteFlowJournalStore({ directory: standaloneDir })
  t.after(() => standalone.close())
  standalone.tx(outer => {
    outer.setOwner('outer-kept', 'a', 1)
    assert.throws(() => {
      outer.tx(inner => {
        inner.setOwner('inner-reverted', 'b', 2)
        throw new Error('REVERT_INNER')
      })
    }, /REVERT_INNER/)
  })
  assert.equal(standalone.getOwner('outer-kept')?.owner, 'a')
  assert.equal(standalone.getOwner('inner-reverted'), undefined)

  await flushUnhandledRejections()
  assert.deepEqual(unhandled, [], 'zero unhandledRejection expected')
})

// =============================================================================
// P2 #25 & #26: ZIP prefix collisions & UTF-8 BOM preservation
// =============================================================================

test('P2 #25 & #26: ZIP rejects file/directory prefix & empty-segment collisions and preserves UTF-8 BOM in member names', async t => {
  const dir = mkTempDir(t, 'pi-r1-25-26-')

  async function inspectBoth(buf) {
    const rBuf = await zipInventoryBuffer(buf)
    const file = path.join(dir, 'test-' + Math.random().toString(16).slice(2) + '.zip')
    fs.writeFileSync(file, buf)
    const fd = fs.openSync(file, 'r')
    try {
      const rFile = await zipInventoryFile(fd, buf.length)
      assert.deepEqual(rFile, rBuf)
      return rBuf
    } finally {
      fs.closeSync(fd)
    }
  }

  async function assertBothReject(buf, label) {
    await assert.rejects(() => zipInventoryBuffer(buf), { code: 'DELIVERY_EVIDENCE_INVALID' }, `buffer: ${label}`)
    const file = path.join(dir, 'bad-' + Math.random().toString(16).slice(2) + '.zip')
    fs.writeFileSync(file, buf)
    const fd = fs.openSync(file, 'r')
    try {
      await assert.rejects(() => zipInventoryFile(fd, buf.length), { code: 'DELIVERY_EVIDENCE_INVALID' }, `file: ${label}`)
    } finally {
      fs.closeSync(fd)
    }
  }

  // #25: Prefix collisions and empty segments
  await assertBothReject(buildZip([{ name: 'report', data: 'a' }, { name: 'report/a.txt', data: 'b' }]), 'file then child')
  await assertBothReject(buildZip([{ name: 'report/a.txt', data: 'b' }, { name: 'report', data: 'a' }]), 'child then file')
  await assertBothReject(buildZip([{ name: 'report/', data: '' }, { name: 'report', data: 'a' }]), 'dir then file')
  await assertBothReject(buildZip([{ name: 'report', data: 'a' }, { name: 'report/', data: '' }]), 'file then dir')
  await assertBothReject(buildZip([{ name: 'x//y', data: 'a' }, { name: 'x/y', data: 'b' }]), 'double slash collision')
  await assertBothReject(buildZip([{ name: 'dir//', data: '' }]), 'trailing double slash')

  // Valid nested directory + file succeeds
  const validEntries = await inspectBoth(buildZip([
    { name: 'report/', data: '' },
    { name: 'report/a.txt', data: 'hello' },
  ]))
  assert.equal(validEntries.length, 2)
  assert.equal(validEntries[0].kind, 'directory')
  assert.equal(validEntries[1].path, 'report/a.txt')

  // #26: UTF-8 BOM preserved verbatim (`ignoreBOM: true`), never stripped into collision with plain name
  const bomName = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('notes.txt', 'utf8')])
  const bomEntries = await inspectBoth(buildZip([
    { name: 'notes.txt', data: 'plain' },
    { name: bomName, data: 'with-bom', flags: 2048 },
  ]))
  assert.deepEqual(bomEntries.map(e => e.path), ['notes.txt', '\uFEFFnotes.txt'])
  assert.notEqual(bomEntries[0].sha256, bomEntries[1].sha256)
})
