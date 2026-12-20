// SPDX-License-Identifier: GPL-3.0-only
import { documentKind, childSpans } from './workflow-format.mjs'
import { AsyncLocalStorage } from 'node:async_hooks'
import { DatabaseSync } from 'node:sqlite'
import { createHash } from 'node:crypto'
import { zstdCompressSync, zstdDecompressSync } from 'node:zlib'
import { digest } from 'unitflow-core/graph'
import { unitWitnessCodec } from 'unitflow-core/engine/unit-storage.mjs'
import { isRealPath, openNoFollow, assertNoReparse, assertDirectoryChain, logicalKey as canonicalKey, ordinaryPath, syncDirectory } from '../platform/fs.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const txAsyncStorage = new AsyncLocalStorage()

export const sha256 = (data) => createHash('sha256').update(data).digest('hex')
export function storageError(code) {
  throw Object.assign(new Error(code), { code })
}
export function sqliteLockContention(error) {
  const code = Number.isInteger(error?.errcode) ? error.errcode & 255 : null
  return code === 5 || code === 6
}
const word = new Uint32Array(256)
let seed = 11711
for (let i = 0; i < word.length; i++) {
  seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0
  word[i] = seed
}
const schema = `
CREATE TABLE instance(id INTEGER PRIMARY KEY CHECK(id=1), binding TEXT NOT NULL);
CREATE TABLE chunks(id INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE, codec INTEGER NOT NULL, data BLOB NOT NULL);
CREATE TABLE layouts(id INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE, entries BLOB NOT NULL);
CREATE TABLE documents(id INTEGER PRIMARY KEY, sha TEXT NOT NULL UNIQUE, size INTEGER NOT NULL);
CREATE TABLE spans(doc INTEGER NOT NULL REFERENCES documents ON DELETE CASCADE, at INTEGER NOT NULL,
  layout INTEGER NOT NULL REFERENCES layouts, PRIMARY KEY(doc,at)) WITHOUT ROWID;
CREATE INDEX spans_layout ON spans(layout);
CREATE TABLE members(layout INTEGER NOT NULL REFERENCES layouts ON DELETE CASCADE, chunk INTEGER NOT NULL REFERENCES chunks,
 PRIMARY KEY(layout,chunk)) WITHOUT ROWID;
CREATE INDEX members_chunk ON members(chunk);
CREATE TABLE nested(layout INTEGER NOT NULL REFERENCES layouts ON DELETE CASCADE, child INTEGER NOT NULL REFERENCES documents,
 PRIMARY KEY(layout,child)) WITHOUT ROWID;
CREATE INDEX nested_child ON nested(child);
CREATE TABLE versions(kind TEXT NOT NULL,doc INTEGER NOT NULL REFERENCES documents ON DELETE CASCADE,PRIMARY KEY(kind,doc)) WITHOUT ROWID;
CREATE TABLE files(name TEXT PRIMARY KEY, parent TEXT NOT NULL, doc INTEGER NOT NULL REFERENCES documents,
  generation INTEGER NOT NULL, updated INTEGER NOT NULL, origin TEXT NOT NULL DEFAULT 'public') WITHOUT ROWID;
CREATE INDEX file_directory ON files(parent,name);
CREATE TABLE display_index(name TEXT PRIMARY KEY REFERENCES files(name) ON DELETE CASCADE,id TEXT NOT NULL UNIQUE,
 recorded_key TEXT NOT NULL,seq INTEGER NOT NULL,rev INTEGER NOT NULL,state TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX display_seq ON display_index(seq);
CREATE INDEX display_rev ON display_index(rev);
CREATE INDEX display_key ON display_index(recorded_key,seq);
CREATE INDEX display_state ON display_index(state);
CREATE TABLE state_history(series TEXT NOT NULL, ordinal INTEGER NOT NULL, rev INTEGER NOT NULL, doc INTEGER NOT NULL REFERENCES documents,
  PRIMARY KEY(series,ordinal)) WITHOUT ROWID;
CREATE INDEX history_revision ON state_history(series,rev,ordinal);
CREATE INDEX files_doc ON files(doc); CREATE INDEX history_doc ON state_history(doc);
CREATE TABLE streams(name TEXT PRIMARY KEY,size INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE stream_parts(name TEXT NOT NULL REFERENCES streams, at INTEGER NOT NULL, doc INTEGER NOT NULL REFERENCES documents,
 PRIMARY KEY(name,at)) WITHOUT ROWID;
CREATE INDEX stream_doc ON stream_parts(doc);
CREATE TABLE images(id INTEGER PRIMARY KEY, sha TEXT NOT NULL UNIQUE, size INTEGER NOT NULL, pin TEXT NOT NULL);
CREATE TABLE layout_images(layout INTEGER NOT NULL REFERENCES layouts ON DELETE CASCADE, image INTEGER NOT NULL REFERENCES images,
 PRIMARY KEY(layout,image)) WITHOUT ROWID;
CREATE INDEX layout_images_image ON layout_images(image);
CREATE TABLE blob_tombstones(name TEXT PRIMARY KEY) WITHOUT ROWID;
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
PRAGMA application_id=1146308663; PRAGMA user_version=1;
`
const RESTORE_STAGING_NAME = /^\.restore-[a-f0-9-]{36}$/

// If a previous restore published `destination` via hard link and hit persistent
// EBUSY unlinking its `.restore-<uuid>` staging file, heal ONLY matching
// `.restore-<uuid>` hard links in `directory` without relaxing general hard-link checks.
export function reconcileStrandedRestoreHardLinks(directory, destination) {
  if (typeof directory !== 'string' || !directory || typeof destination !== 'string' || !destination) return false
  let destStat
  try {
    destStat = fs.lstatSync(destination, { throwIfNoEntry: false, bigint: true })
  } catch {
    return false
  }
  if (!destStat || destStat.isSymbolicLink() || !destStat.isFile() || destStat.nlink <= 1n) return false
  if (!isRealPath(directory)) return false
  let entries
  try {
    entries = fs.readdirSync(directory)
  } catch {
    return false
  }
  let removed = false
  for (const name of entries) {
    if (!RESTORE_STAGING_NAME.test(name)) continue
    const candidate = path.join(directory, name)
    if (path.resolve(candidate) === path.resolve(destination)) continue
    let st
    try {
      st = fs.lstatSync(candidate, { throwIfNoEntry: false, bigint: true })
    } catch {
      continue
    }
    if (!st || st.isSymbolicLink() || !st.isFile()) continue
    if (st.dev === destStat.dev && st.ino === destStat.ino) {
      try {
        fs.unlinkSync(candidate)
        removed = true
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error
      }
    }
  }
  if (removed) {
    try { syncDirectory(directory) } catch {}
  }
  return removed
}

export function privateFile(file, options, unsafe = 'WORKFLOW_STORAGE_UNSAFE_FILE') {
  const stat = fs.lstatSync(file, options)
  assertNoReparse(file)
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== (options?.bigint ? 1n : 1))
    storageError(unsafe)
  return stat
}
// Only SQLite opens an existing database or guard. Even a brief raw-fd
// inspection can release another connection's POSIX locks in this process.
export function openPrivateDatabase(file, { empty = false, unsafe, readOnly = false } = {}) {
  const isReadOnly = Boolean(readOnly)
  if (isReadOnly) {
    const dir = path.dirname(file)
    const dirStat = fs.lstatSync(dir, { throwIfNoEntry: false })
    if (!dirStat) {
      throw Object.assign(new Error(`ENOENT: no such file or directory, open '${file}'`), { code: 'ENOENT' })
    }
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      storageError(unsafe ?? 'WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    assertDirectoryChain(dir)
    const prior = fs.lstatSync(file, { throwIfNoEntry: false, bigint: true })
    if (!prior) {
      throw Object.assign(new Error(`ENOENT: no such file or directory, open '${file}'`), { code: 'ENOENT' })
    }
    const verify = () => {
      const current = privateFile(file, { bigint: true }, unsafe)
      if (!same(prior, current)) storageError('WORKFLOW_STORAGE_IDENTITY_CHANGED')
      if (empty && current.size !== 0n) storageError('WORKFLOW_STORAGE_INVALID_LOCK')
    }
    verify()
    for (const suffix of ['-wal', '-shm', '-journal']) {
      if (fs.lstatSync(file + suffix, { throwIfNoEntry: false })) {
        privateFile(file + suffix, undefined, unsafe)
      }
    }
    const db = openReadOnlySqlite(file)
    try {
      verify()
      return db
    } catch (error) {
      try { db.close() } catch {}
      throw error
    }
  }
  assertDirectoryChain(path.dirname(file))
  if (!empty) reconcileStrandedRestoreHardLinks(path.dirname(file), file)
  const prior = fs.lstatSync(file, { throwIfNoEntry: false, bigint: true })
  function verify() {
    const current = privateFile(file, { bigint: true }, unsafe)
    if (prior && !same(prior, current)) storageError('WORKFLOW_STORAGE_IDENTITY_CHANGED')
    if (empty && current.size !== 0n) storageError('WORKFLOW_STORAGE_INVALID_LOCK')
  }
  if (prior) verify()
  const sqliteTarget = process.platform === 'win32' && typeof file === 'string' && file.length >= 240 && !file.startsWith('\\\\?\\')
    ? path.win32.toNamespacedPath(file) : file
  const db = new DatabaseSync(sqliteTarget)
  try {
    verify()
    if (!prior) fs.chmodSync(file, 0o600)
    return db
  } catch (error) { db.close(); throw error }
}
// SQLite supplies cross-process, crash-released advisory locking through an
// empty guard file. It stays zero bytes: no schema, journal or business data.
export function withStorageLock(file, shared, timeoutMs, busyCode, operation) {
  const guard = openPrivateDatabase(file, { empty: true })
  try {
    guard.exec('PRAGMA busy_timeout=' + timeoutMs)
    try {
      guard.exec('PRAGMA journal_mode=MEMORY')
      guard.exec(shared ? 'BEGIN' : 'BEGIN EXCLUSIVE')
      guard.prepare('PRAGMA schema_version').get()
    } catch (error) {
      if (sqliteLockContention(error)) storageError(busyCode)
      throw error
    }
    return operation()
  } finally {
    try {
      if (guard.isTransaction) guard.exec('ROLLBACK')
    } finally {
      guard.close()
    }
  }
}
const minChunkBytes = 2048
const maxChunkBytes = 32768
const addressedChildren = new Set(['message', 'tools', 'system', 'graph'])

// Pack small structural fields with their parent, but keep addressable descendants
// even when the enclosing request, message list or checkpoint fits on one page.
function* storedChildren(bytes, kind, pageBytes, offset = 0) {
  for (const { start, end, kind: childKind } of childSpans(bytes, kind)) {
    if (end - start >= pageBytes || addressedChildren.has(childKind))
      yield { start: offset + start, end: offset + end, kind: childKind }
    else
      yield* storedChildren(bytes.subarray(start, end), childKind, pageBytes, offset + start)
  }
}
function* textPieces(bytes) {
  let begin = 0,
    hash = 0
  for (let i = 0; i < bytes.length; i++) {
    hash = ((hash << 1) + word[bytes[i]]) >>> 0
    const length = i + 1 - begin
    if (length < minChunkBytes || ((hash & 8191) !== 0 && length < maxChunkBytes)) continue
    yield bytes.subarray(begin, i + 1)
    begin = i + 1
    hash = 0
  }
  if (begin !== bytes.length) yield bytes.subarray(begin)
}
const is64 = (c) =>
  (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 43 || c === 47 || c === 61
const same = (a, b) => a.dev === b.dev && a.ino === b.ino

function toSqlitePath(file) {
  if (process.platform === 'win32' && typeof file === 'string' && file.length >= 240 && !file.startsWith('\\\\?\\')) {
    return path.win32.toNamespacedPath(file)
  }
  return file
}

// Never infer immutable=1 from filesystem errors (including EACCES/EPERM/EROFS):
// even a read-only bind mount can expose a database written concurrently via a
// writable mount. Reserve immutable=1 strictly for explicit caller opt-in on an
// owned, isolated snapshot file.
export function openReadOnlySqlite(file, { immutable = false, busyTimeoutMs = 1500 } = {}) {
  const isLongWin32 = process.platform === 'win32' && typeof file === 'string' && file.length >= 240
  const uri = pathToFileURL(file)
  if (immutable) {
    uri.search = isLongWin32 ? 'mode=ro&immutable=1&vfs=win32-longpath' : 'mode=ro&immutable=1'
    let db
    try {
      db = new DatabaseSync(uri.href, { readOnly: true })
    } catch (error) {
      const primary = Number.isInteger(error?.errcode) ? error.errcode & 255 : null
      if (isLongWin32 && (primary === 14 || primary === 10)) {
        db = new DatabaseSync(toSqlitePath(file), { readOnly: true })
      } else {
        throw error
      }
    }
    try {
      db.exec('PRAGMA query_only=ON; PRAGMA trusted_schema=OFF')
      return db
    } catch (error) {
      db.close()
      throw error
    }
  }
  let db = null
  try {
    if (isLongWin32) {
      db = new DatabaseSync(toSqlitePath(file), { readOnly: true })
    } else {
      uri.search = 'mode=ro'
      db = new DatabaseSync(uri.href, { readOnly: true })
    }
    db.exec(`PRAGMA busy_timeout=${busyTimeoutMs}; PRAGMA query_only=ON; PRAGMA trusted_schema=OFF`)
    // Probe schema_version so read-only-media WAL init failures surface immediately.
    db.prepare('PRAGMA schema_version').get()
    return db
  } catch (error) {
    try { db?.close() } catch {}
    throw error
  }
}

function isAsyncCallable(fn) {
  if (typeof fn !== 'function') return false
  const tag = Object.prototype.toString.call(fn)
  return tag === '[object AsyncFunction]' || tag === '[object AsyncGeneratorFunction]'
}

function flushPostCommitUnlinks(unlinks) {
  if (!unlinks?.length) return
  const seen = new Set()
  for (const item of unlinks) {
    const file = typeof item === 'string' ? item : item?.file
    if (!file || seen.has(file)) continue
    seen.add(file)
    try {
      const st = fs.lstatSync(file, { throwIfNoEntry: false })
      if (!st || st.isSymbolicLink() || !st.isFile()) continue
      fs.unlinkSync(file)
      try { syncDirectory(path.dirname(file)) } catch {}
    } catch (error) {
      if (error.code !== 'ENOENT') throw error
    }
  }
}

/** A logical document is an ordered sequence of shared layouts. Each layout holds
 * (object id, rendered length, encoding) tuples; positive object ids refer to chunks.
 * Negative ids pin verified native media. Image range reads align to 4:3 boundaries. */
export class WorkflowDatabase {
  constructor(directory, binding, { create = false, readOnly = false, immutable = false, mediaLookup, acceptedBindings = null, defaultWitnessBindings = null, platform = process.platform } = {}) {
    this.directory = directory
    this.binding = binding
    this.platform = platform ?? process.platform
    this.defaultWitnessBindings = defaultWitnessBindings ? new Set(defaultWitnessBindings) : null
    this.file = path.join(directory, 'workflow.sqlite')
    this.readOnly = Boolean(readOnly)
    if (this.readOnly && create) storageError('WORKFLOW_STORAGE_READ_ONLY')
    if (!isRealPath(directory)) storageError('WORKFLOW_STORAGE_DIRECTORY_CHANGED')
    assertDirectoryChain(directory)
    this.directoryIdentity = fs.statSync(directory, { bigint: true })
    this.generation = 0
    this.writeGeneration = 0
    this.savepointSeq = 0
    this.postCommitUnlinks = []
    this.postCommitCallbacks = []
    this.postRollbackCallbacks = []
    this.pendingPhysicalDeletes = new Map()
    this.fencedStatements = new WeakMap()
    this.mediaLookup = mediaLookup
    this.verifiedPins = new Map()
    this.shortHashes = new Map()
    this.shortHashBytes = 0
    this._readViewInitialized = false
    this._syncingReadOnlyViews = false
    this._readViewDataVersion = null
    this._txTempSyncedDv = null
    this._initialWin32MigrationGen = null
    this._initialLegacyMigrationGen = null
    this._initialHadMetaTable = false
    this._hasTempKeyMapViews = false
    this._dataVersionStmt = null
    if (create) fs.closeSync(fs.openSync(this.file, 'wx', 0o600))
    if (!this.readOnly) reconcileStrandedRestoreHardLinks(this.directory, this.file)
    this.identity = privateFile(this.file, { bigint: true })
    for (const suffix of ['-wal', '-shm', '-journal']) {
      if (fs.lstatSync(this.file + suffix, { throwIfNoEntry: false })) privateFile(this.file + suffix)
    }
    if (this.readOnly) {
      this.db = openReadOnlySqlite(this.file, { immutable })
    } else {
      const sqliteMainFile = process.platform === 'win32' && typeof this.file === 'string' && this.file.length >= 240 && !this.file.startsWith('\\\\?\\')
        ? path.win32.toNamespacedPath(this.file) : this.file
      this.db = new DatabaseSync(sqliteMainFile)
    }
    this.statements = new Map()
    try {
      if (this.readOnly) {
        this.db.exec('PRAGMA query_only=ON; PRAGMA trusted_schema=OFF')
      } else {
        this.db.exec('PRAGMA busy_timeout=1500; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF')
        if (create)
          this.transaction(() => {
            this.db.exec(schema)
            this.q('INSERT INTO instance VALUES(1,?)').run(binding)
          })
      }
      const storedBinding = this.q('SELECT binding FROM instance WHERE id=1').get()?.binding
      const allowedBindings = acceptedBindings ? new Set([binding, ...acceptedBindings]) : new Set([binding])
      if (
        this.q('PRAGMA application_id').get().application_id !== 1146308663 ||
        ![1, 2].includes(this.q('PRAGMA user_version').get().user_version) ||
        !allowedBindings.has(storedBinding)
      )
        storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
      if (!this.readOnly) {
        this.db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=512')
        if (storedBinding !== binding) {
          this.transaction(() => {
            this.q('UPDATE instance SET binding=? WHERE id=1 AND binding=?').run(binding, storedBinding)
          })
        }
      }
      this.pageBytes = this.q('PRAGMA page_size').get().page_size
      this._hasMetaTable = Boolean(
        this.q("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='meta' LIMIT 1").get()
      )
      this._hasTombstonesTable = Boolean(
        this.q("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='blob_tombstones' LIMIT 1").get()
      )
      this.repairLegacyPaths()
      // Inspect the effective `files` relation (`temp.files` if a read-only TEMP VIEW
      // was built above, otherwise `main.files`) so a concurrent `ALTER TABLE main.files
      // ADD COLUMN origin` can never mismatch a 5-column `temp.files` view.
      this.hasOriginColumn = this.db.prepare('PRAGMA table_info(files)').all().some((c) => c.name === 'origin')
      if (!this.readOnly) {
        // Older writers hashed even a single 12-byte layout. Index just those
        // legacy keys so a byte-for-byte lookup can reuse them on an upgraded DB.
        this.db.exec(`CREATE INDEX IF NOT EXISTS layouts_compact_legacy ON layouts(entries)
          WHERE length(hash)=32 AND length(entries)<32`)
        this.db.exec('CREATE TABLE IF NOT EXISTS blob_tombstones(name TEXT PRIMARY KEY) WITHOUT ROWID')
        this.hasTombstonesTable = true
        this.db.exec('CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
        this.hasMetaTable = true
        this.ensureOriginColumnAndMigrate()
      }
      this._readViewInitialized = true
    } catch (error) {
      try { this.db.close() } catch {}
      throw error
    }
  }
  get hasMetaTable() {
    return this.#ensureMetaTableDetected()
  }
  set hasMetaTable(value) {
    this._hasMetaTable = Boolean(value)
  }
  get hasTombstonesTable() {
    return this.#ensureTombstonesTableDetected()
  }
  set hasTombstonesTable(value) {
    this._hasTombstonesTable = Boolean(value)
  }
  #ensureMetaTableDetected() {
    if (this._hasMetaTable) return true
    if (!this.db?.isOpen) return false
    const exists = Boolean(
      this.db.prepare("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='meta' LIMIT 1").get()
    )
    if (exists) this._hasMetaTable = true
    return exists
  }
  #hasPosixLiteralKeys() {
    if (!this.#ensureMetaTableDetected()) return false
    return this.q("SELECT value FROM main.meta WHERE key='posix_literal_keys'").get()?.value === '1'
  }
  #recordPosixLiteralKeysIfNeeded(name) {
    if (this.platform === 'win32' || typeof name !== 'string' || !name.includes('\\')) return
    if (!this.#ensureMetaTableDetected()) {
      this.onRollback(() => { this.hasMetaTable = false })
      this.db.exec('CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
      this.hasMetaTable = true
    }
    this.q("INSERT OR IGNORE INTO meta(key,value) VALUES('posix_literal_keys','1')").run()
  }
  #readDataVersion() {
    this._dataVersionStmt ??= this.db.prepare('PRAGMA data_version')
    return this._dataVersionStmt.get().data_version
  }
  #collectLegacyRows() {
    const baseKeys = [['files', 'name'], ['display_index', 'name'], ['state_history', 'series'],
      ['streams', 'name'], ['stream_parts', 'name']]
    const isWin32 = this.platform === 'win32'
    const LEGACY_WINDOWS_DISPLAY_KEY_RE = /^execution-view-v1\\[a-f0-9-]{36}\.json$/
    const hasMeta = Boolean(
      this.db.prepare("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='meta' LIMIT 1").get()
    )
    const hasPosixLiteralMeta = !isWin32 && hasMeta
      && this.db.prepare("SELECT value FROM main.meta WHERE key='posix_literal_keys'").get()?.value === '1'
    const legacyMigrationGen = hasMeta
      ? (this.db.prepare("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value ?? null)
      : null
    const win32MigrationGen = hasMeta
      ? (this.db.prepare("SELECT value FROM main.meta WHERE key='win32_paths_migrated'").get()?.value ?? null)
      : null
    const hasTombstones = Boolean(
      this.db.prepare("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='blob_tombstones' LIMIT 1").get()
    )
    const keys = hasTombstones ? [...baseKeys, ['blob_tombstones', 'name']] : baseKeys
    const genuinePosixBackslashFiles = new Set()
    const legacyWindowsBackslashFiles = new Set()
    if (!isWin32) {
      for (const row of this.db.prepare('SELECT name, parent FROM main.files WHERE instr(name,char(92))>0').all()) {
        if (row.parent === path.posix.dirname(row.name)) {
          genuinePosixBackslashFiles.add(row.name)
        } else {
          legacyWindowsBackslashFiles.add(row.name)
        }
      }
      // POSIX put() only ever inserts forward-slash `execution-view-v1/<uuid>.json`
      // into display_index; any backslash display_index entry has legacy Windows
      // provenance and must migrate together with its referenced `files` row so
      // the `display_index(name) REFERENCES files(name)` FK stays intact.
      for (const row of this.db.prepare('SELECT name FROM main.display_index WHERE instr(name,char(92))>0').all()) {
        if (LEGACY_WINDOWS_DISPLAY_KEY_RE.test(row.name)) {
          legacyWindowsBackslashFiles.add(row.name)
          genuinePosixBackslashFiles.delete(row.name)
        }
      }
    }
    const perTable = new Map()
    let anyLegacy = false
    const filesCandidates = this.db.prepare('SELECT DISTINCT name AS old FROM main.files WHERE instr(name,char(92))>0').all().map(r => r.old)
    const filesLegacy = isWin32
      ? filesCandidates
      : filesCandidates.filter(old => legacyWindowsBackslashFiles.has(old))
    const filesLegacySet = new Set(filesLegacy)
    perTable.set('files', filesLegacy)
    if (filesLegacy.length > 0) anyLegacy = true

    // display_index.name REFERENCES files(name): strictly migrate the exact
    // same keys as `files` so SQLite FK constraint 787 can never fire.
    const displayCandidates = this.db.prepare('SELECT DISTINCT name AS old FROM main.display_index WHERE instr(name,char(92))>0').all().map(r => r.old)
    const displayLegacy = isWin32
      ? displayCandidates
      : displayCandidates.filter(old => filesLegacySet.has(old))
    perTable.set('display_index', displayLegacy)
    if (displayLegacy.length > 0) anyLegacy = true

    const isSplitLegacyHistory = old => {
      if (genuinePosixBackslashFiles.has(old)) return false
      const target = canonicalKey(old, 'win32')
      if (target === old) return false
      const minOld = this.db.prepare('SELECT min(ordinal) AS m FROM main.state_history WHERE series=?').get(old)?.m
      if (!Number.isSafeInteger(minOld) || minOld <= 1) return false
      return Boolean(
        this.db.prepare('SELECT 1 FROM main.state_history WHERE series=? AND ordinal<? LIMIT 1').get(target, minOld)
      )
    }
    const hasPosixLiteralProvenance = hasPosixLiteralMeta || genuinePosixBackslashFiles.size > 0
    const historyCandidates = this.db.prepare('SELECT DISTINCT series AS old FROM main.state_history WHERE instr(series,char(92))>0').all().map(r => r.old)
    let historyLegacy
    if (isWin32) {
      historyLegacy = historyCandidates
    } else if (hasPosixLiteralProvenance) {
      // Mixed POSIX + legacy DB (even without meta.posix_literal_keys): migrate
      // ONLY state_history rows belonging to migrated legacy files or genuine
      // split legacy series, never touching unrelated POSIX literal-backslash series.
      historyLegacy = historyCandidates.filter(old => filesLegacySet.has(old) || isSplitLegacyHistory(old))
    } else if (filesLegacySet.size > 0) {
      historyLegacy = historyCandidates.filter(old => !genuinePosixBackslashFiles.has(old))
    } else {
      // Never infer Windows provenance from shared `doc` content deduplication:
      // two distinct POSIX keys (`finance\weekly` and `finance/weekly`) can
      // legitimately store identical bytes. Only a split series whose ordinal
      // sequence does not start at 1 (impossible for an independent POSIX
      // series, which always starts at ordinal=1) while its forward-slash twin
      // holds preceding ordinal(s) represents a split legacy collision.
      historyLegacy = historyCandidates.filter(isSplitLegacyHistory)
    }
    perTable.set('state_history', historyLegacy)
    if (historyLegacy.length > 0) anyLegacy = true

    // streams & stream_parts have no `parent` column: on POSIX only migrate
    // when genuine legacy Windows provenance exists in `files` and the DB has
    // no POSIX literal-backslash provenance. Keep stream_parts strictly in sync
    // with streams (FK stream_parts.name REFERENCES streams(name)).
    const streamCandidates = this.db.prepare('SELECT DISTINCT name AS old FROM main.streams WHERE instr(name,char(92))>0').all().map(r => r.old)
    const streamsLegacy = isWin32
      ? streamCandidates
      : (!hasPosixLiteralProvenance && filesLegacySet.size > 0 ? streamCandidates : [])
    const streamsLegacySet = new Set(streamsLegacy)
    perTable.set('streams', streamsLegacy)
    if (streamsLegacy.length > 0) anyLegacy = true

    const streamPartCandidates = this.db.prepare('SELECT DISTINCT name AS old FROM main.stream_parts WHERE instr(name,char(92))>0').all().map(r => r.old)
    const streamPartsLegacy = isWin32
      ? streamPartCandidates
      : streamPartCandidates.filter(old => streamsLegacySet.has(old))
    perTable.set('stream_parts', streamPartsLegacy)
    if (streamPartsLegacy.length > 0) anyLegacy = true

    if (hasTombstones) {
      const tombstoneCandidates = this.db.prepare('SELECT DISTINCT name AS old FROM main.blob_tombstones WHERE instr(name,char(92))>0').all().map(r => r.old)
      const tombstonesLegacy = isWin32
        ? tombstoneCandidates
        : (!hasPosixLiteralProvenance && filesLegacySet.size > 0
            ? tombstoneCandidates.filter(old => !genuinePosixBackslashFiles.has(old))
            : (filesLegacySet.size > 0 ? tombstoneCandidates.filter(old => filesLegacySet.has(old)) : []))
      perTable.set('blob_tombstones', tombstonesLegacy)
      if (tombstonesLegacy.length > 0) anyLegacy = true
    }
    return {
      keys,
      perTable,
      anyLegacy,
      hasMeta,
      hasTombstones,
      legacyMigrationGen,
      win32MigrationGen,
      hasPosixLiteralFiles: genuinePosixBackslashFiles.size > 0,
    }
  }
  #checkLegacyCollisions(keys, perTable) {
    for (const [table, column] of keys) {
      if (table === 'blob_tombstones') continue
      const legacyRows = perTable.get(table) ?? []
      if (!legacyRows.length) continue
      const seenTargets = new Set()
      for (const old of legacyRows) {
        const target = canonicalKey(old, 'win32')
        if (seenTargets.has(target)) storageError('WORKFLOW_STORAGE_KEY_COLLISION')
        seenTargets.add(target)
        if (target !== old && this.db.prepare(`SELECT 1 FROM main.${table} WHERE ${column}=? LIMIT 1`).get(target)) {
          storageError('WORKFLOW_STORAGE_KEY_COLLISION')
        }
      }
    }
  }
  #isReadOnlyKeyMapInvalidated(snapshot) {
    if (this.platform === 'win32') {
      return snapshot.win32MigrationGen !== this._initialWin32MigrationGen
    }
    if (!this._initialHadMetaTable && snapshot.hasMeta) return true
    return snapshot.legacyMigrationGen !== this._initialLegacyMigrationGen
  }
  #dropReadOnlyTempViews() {
    if (!this._hasTempKeyMapViews) return false
    const allTables = ['files', 'display_index', 'state_history', 'streams', 'stream_parts', 'blob_tombstones']
    this.db.exec('PRAGMA query_only=OFF; PRAGMA temp_store=MEMORY')
    try {
      for (const table of allTables) {
        this.db.exec(`DROP VIEW IF EXISTS temp.${table}`)
      }
      this.db.exec('DROP TABLE IF EXISTS temp.key_map')
      this._hasTempKeyMapViews = false
      this.statements.clear()
    } finally {
      this.db.exec('PRAGMA query_only=ON')
    }
    return true
  }
  #applyReadOnlyTempViews(snapshot) {
    // Dry-run conversion and offline inspection must see the same namespace.
    // The main DB was opened SQLITE_OPEN_READONLY; TEMP views live in memory.
    // Dynamically guard every `key_map` join against live `main` migration
    // generation:
    // - On POSIX (`!isWin32`): guard against `legacy_paths_migrated` (or `meta`
    //   creation on pre-meta DBs) so remapping stops immediately once a writer
    //   migrates legacy Windows rows and writes fresh POSIX literal keys.
    // - On Windows (`isWin32`): guard ONLY against `win32_paths_migrated`, so
    //   a POSIX writer merely opening/creating `main.meta` or migrating an
    //   unrelated legacy row never disables remapping for unchanged POSIX
    //   backslash rows (`Q1\actual.txt` -> `Q1/actual.txt`), while a Windows
    //   writer bumping `win32_paths_migrated` still auto-invalidates stale maps.
    const isWin32 = this.platform === 'win32'
    let keyMapActiveGuard = null
    if (isWin32) {
      if (!snapshot.hasMeta) {
        keyMapActiveGuard = null
      } else if (this._initialWin32MigrationGen === null) {
        keyMapActiveGuard = "NOT EXISTS (SELECT 1 FROM main.meta WHERE key='win32_paths_migrated')"
      } else {
        const escapedWin32Gen = String(this._initialWin32MigrationGen).replace(/'/g, "''")
        keyMapActiveGuard = `EXISTS (SELECT 1 FROM main.meta WHERE key='win32_paths_migrated' AND value='${escapedWin32Gen}')`
      }
    } else if (!this._initialHadMetaTable && !snapshot.hasMeta) {
      keyMapActiveGuard = "NOT EXISTS (SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='meta')"
    } else if (this._initialLegacyMigrationGen === null) {
      keyMapActiveGuard = "NOT EXISTS (SELECT 1 FROM main.meta WHERE key='legacy_paths_migrated')"
    } else {
      const escapedGen = String(this._initialLegacyMigrationGen).replace(/'/g, "''")
      keyMapActiveGuard = `EXISTS (SELECT 1 FROM main.meta WHERE key='legacy_paths_migrated' AND value='${escapedGen}')`
    }
    const guardClause = keyMapActiveGuard ? ` AND ${keyMapActiveGuard}` : ''
    const allTables = ['files', 'display_index', 'state_history', 'streams', 'stream_parts', 'blob_tombstones']
    this.db.exec('PRAGMA query_only=OFF; PRAGMA temp_store=MEMORY')
    try {
      for (const table of allTables) {
        this.db.exec(`DROP VIEW IF EXISTS temp.${table}`)
      }
      this.db.exec('CREATE TEMP TABLE IF NOT EXISTS key_map(tbl TEXT NOT NULL, old TEXT NOT NULL, name TEXT NOT NULL, parent TEXT NOT NULL, PRIMARY KEY(tbl, old))')
      this.db.exec('DELETE FROM temp.key_map')
      const insertKeyMap = this.db.prepare('INSERT OR IGNORE INTO temp.key_map VALUES(?,?,?,?)')
      for (const [table, column] of snapshot.keys) {
        for (const old of snapshot.perTable.get(table) ?? []) {
          const name = canonicalKey(old, 'win32')
          insertKeyMap.run(table, old, name, path.posix.dirname(name))
        }
        if (table === 'blob_tombstones') {
          this.db.exec(
            `CREATE TEMP VIEW blob_tombstones AS SELECT DISTINCT coalesce(m.name,t.name) AS name FROM main.blob_tombstones t LEFT JOIN temp.key_map m ON m.tbl='blob_tombstones' AND m.old=t.name${guardClause}`
          )
          continue
        }
        const columns = this.db.prepare(`PRAGMA main.table_info(${table})`).all()
        const fields = columns.map(c => c.name === column ? `coalesce(m.name,t.${column}) AS ${column}` :
          c.name === 'parent' ? 'coalesce(m.parent,t.parent) AS parent' : 't.' + c.name)
        this.db.exec(`CREATE TEMP VIEW ${table} AS SELECT ${fields.join(',')} FROM main.${table} t LEFT JOIN temp.key_map m ON m.tbl='${table}' AND m.old=t.${column}${guardClause}`)
      }
      this._hasTempKeyMapViews = true
      this.statements.clear()
    } finally {
      this.db.exec('PRAGMA query_only=ON')
    }
    return true
  }
  #syncReadOnlyViews({ inSnapshot = false } = {}) {
    if (!this.readOnly || !this._readViewInitialized || this._syncingReadOnlyViews || !this.db?.isOpen) {
      return false
    }
    this._syncingReadOnlyViews = true
    try {
      const alreadyInTx = Boolean(this.db.isTransaction)
      if (!alreadyInTx) this._txTempSyncedDv = null
      const currentDv = this.#readDataVersion()
      if (currentDv === this._readViewDataVersion || (alreadyInTx && currentDv === this._txTempSyncedDv)) {
        return false
      }
      const prevDv = this._readViewDataVersion
      const prevHasTempViews = this._hasTempKeyMapViews
      const prevHasOrigin = this.hasOriginColumn
      const prevHasMeta = this._hasMetaTable
      const prevHasTombstones = this._hasTombstonesTable
      let startedTx = false
      if (!alreadyInTx) {
        this.db.exec('BEGIN')
        startedTx = true
      }
      let tempMutated = false
      try {
        const snapshotDv = startedTx ? this.#readDataVersion() : currentDv
        if (startedTx && snapshotDv === this._readViewDataVersion) {
          this.db.exec('ROLLBACK')
          startedTx = false
          return false
        }
        const collected = this.#collectLegacyRows()
        if (this.#isReadOnlyKeyMapInvalidated(collected)) {
          tempMutated = this.#dropReadOnlyTempViews()
        } else if (collected.anyLegacy) {
          this.#checkLegacyCollisions(collected.keys, collected.perTable)
          tempMutated = this.#applyReadOnlyTempViews(collected)
        } else {
          tempMutated = this.#dropReadOnlyTempViews()
        }
        this._hasMetaTable = collected.hasMeta
        this._hasTombstonesTable = collected.hasTombstones
        const nextHasOrigin = this.db.prepare('PRAGMA table_info(files)').all().some((c) => c.name === 'origin')
        if (nextHasOrigin !== this.hasOriginColumn) {
          this.hasOriginColumn = nextHasOrigin
          this.statements.clear()
        }
        if (startedTx) {
          if (tempMutated) {
            this.db.exec('COMMIT')
          } else {
            this.db.exec('ROLLBACK')
          }
          startedTx = false
          this._readViewDataVersion = snapshotDv
          return false
        }
        if (inSnapshot) {
          // Caller (`withReadSnapshot`) owns the transaction and will COMMIT when
          // `tempMutated === true` (or restore `prevDv` if COMMIT fails).
          this._readViewDataVersion = snapshotDv
        } else if (!tempMutated) {
          this._readViewDataVersion = snapshotDv
        } else {
          // Raw external BEGIN outside `withReadSnapshot`: remember sync only for
          // this transaction without advancing committed `_readViewDataVersion`.
          this._txTempSyncedDv = snapshotDv
        }
        return tempMutated
      } catch (error) {
        if (startedTx && this.db.isTransaction) {
          try { this.db.exec('ROLLBACK') } catch {}
        }
        this._readViewDataVersion = prevDv
        this._hasTempKeyMapViews = prevHasTempViews
        this.hasOriginColumn = prevHasOrigin
        this._hasMetaTable = prevHasMeta
        this._hasTombstonesTable = prevHasTombstones
        this.statements?.clear()
        throw error
      }
    } finally {
      this._syncingReadOnlyViews = false
    }
  }
  repairLegacyPaths() {
    // Repair legacy Windows-separator keys atomically in one transaction snapshot.
    // On POSIX (platform !== 'win32'), preserve genuine literal-backslash keys
    // (including pre-R13 stream-only / state_history-only DBs lacking meta.posix_literal_keys)
    // and ONLY migrate legacy Windows-separator rows when there is genuine legacy
    // Windows provenance (e.g. `files.parent !== path.posix.dirname(name)` or
    // legacy `display_index` `execution-view-v1\...` entries), keeping FK-linked
    // tables (`display_index -> files`, `stream_parts -> streams`) strictly in sync
    // and migrating `blob_tombstones` alongside migrated legacy Windows DBs.
    const isWin32 = this.platform === 'win32'
    if (this.readOnly) {
      // Capture `PRAGMA data_version`, `meta`, legacy rows, and collision checks
      // inside ONE single atomic SQLite read snapshot so a concurrent writer
      // cannot race between reading meta and scanning tables.
      const snapshot = this.withReadSnapshot(() => {
        const dataVersion = this.#readDataVersion()
        const collected = this.#collectLegacyRows()
        this._hasMetaTable = collected.hasMeta
        this._hasTombstonesTable = collected.hasTombstones
        this._initialWin32MigrationGen = collected.win32MigrationGen
        this._initialLegacyMigrationGen = collected.legacyMigrationGen
        this._initialHadMetaTable = collected.hasMeta
        this._readViewDataVersion = dataVersion
        if (collected.anyLegacy) {
          this.#checkLegacyCollisions(collected.keys, collected.perTable)
        }
        return collected
      })
      if (!snapshot.anyLegacy) return
      this.#applyReadOnlyTempViews(snapshot)
      return
    }
    const initial = this.withReadSnapshot(() => this.#collectLegacyRows())
    this._hasMetaTable = initial.hasMeta
    this._hasTombstonesTable = initial.hasTombstones
    if (!initial.anyLegacy) return
    this.transaction(() => {
      const collected = this.#collectLegacyRows()
      const { keys, perTable, anyLegacy, hasMeta, hasTombstones, legacyMigrationGen, win32MigrationGen } = collected
      this._hasMetaTable = hasMeta
      this._hasTombstonesTable = hasTombstones
      if (!anyLegacy) return
      this.#checkLegacyCollisions(keys, perTable)
      this.db.exec('PRAGMA defer_foreign_keys=ON')
      for (const [table, column] of keys) {
        for (const old of perTable.get(table) ?? []) {
          const key = canonicalKey(old, 'win32')
          if (table === 'files') {
            this.q('UPDATE files SET name=?,parent=? WHERE name=?').run(key, path.posix.dirname(key), old)
          } else if (table === 'blob_tombstones') {
            this.q('INSERT OR IGNORE INTO blob_tombstones(name) VALUES(?)').run(key)
            if (key !== old) this.q('DELETE FROM blob_tombstones WHERE name=?').run(old)
          } else {
            this.q(`UPDATE ${table} SET ${column}=? WHERE ${column}=?`).run(key, old)
          }
        }
      }
      const hadMetaBefore = hasMeta
      if (!hadMetaBefore) {
        this.onRollback(() => { this.hasMetaTable = hadMetaBefore })
      }
      this.db.exec('CREATE TABLE IF NOT EXISTS main.meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID')
      this.hasMetaTable = true
      if (!isWin32 && collected.hasPosixLiteralFiles) {
        this.q("INSERT OR IGNORE INTO main.meta(key,value) VALUES('posix_literal_keys','1')").run()
      }
      const parsedGen = legacyMigrationGen === null ? 0 : Number.parseInt(legacyMigrationGen, 10)
      const nextGen = legacyMigrationGen === null
        ? '1'
        : String((Number.isSafeInteger(parsedGen) && parsedGen >= 1 ? parsedGen : 1) + 1)
      this.q("INSERT OR REPLACE INTO main.meta(key,value) VALUES('legacy_paths_migrated',?)").run(nextGen)
      if (isWin32) {
        const parsedWin32Gen = win32MigrationGen === null ? 0 : Number.parseInt(win32MigrationGen, 10)
        const nextWin32Gen = win32MigrationGen === null
          ? '1'
          : String((Number.isSafeInteger(parsedWin32Gen) && parsedWin32Gen >= 1 ? parsedWin32Gen : 1) + 1)
        this.q("INSERT OR REPLACE INTO main.meta(key,value) VALUES('win32_paths_migrated',?)").run(nextWin32Gen)
      }
    })
  }
  #resolveDefaultWitnessBindings() {
    if (this.defaultWitnessBindings) return this.defaultWitnessBindings
    if (typeof this.directory !== 'string' || !this.directory || typeof this.binding !== 'string') return null
    const resolvedDir = path.resolve(this.directory)
    const winNormDir = process.platform === 'win32'
      ? ordinaryPath(path.win32.resolve(ordinaryPath(resolvedDir, 'win32')), 'win32').toLowerCase()
      : resolvedDir
    let cursor = resolvedDir
    while (true) {
      const parent = path.dirname(cursor)
      if (parent === cursor) break
      cursor = parent
      const winNormRoot = process.platform === 'win32'
        ? ordinaryPath(path.win32.resolve(ordinaryPath(cursor, 'win32')), 'win32').toLowerCase()
        : cursor
      const candidateStorageBindings = [
        sha256(JSON.stringify([winNormRoot, winNormDir])),
        sha256(JSON.stringify([cursor, resolvedDir])),
      ]
      if (candidateStorageBindings.includes(this.binding)) {
        const bindings = new Set([
          sha256(JSON.stringify({
            directory: winNormDir,
            file: 'dynamic-context.json',
            projectRoot: winNormRoot,
          })),
          sha256(JSON.stringify({
            directory: resolvedDir,
            file: 'dynamic-context.json',
            projectRoot: cursor,
          })),
          sha256(JSON.stringify({
            directory: resolvedDir,
            file: path.join(resolvedDir, 'dynamic-context.json'),
            projectRoot: cursor,
          })),
        ])
        this.defaultWitnessBindings = bindings
        return bindings
      }
    }
    return null
  }
  #classifyPreOriginGraphRows() {
    const hasModernDefault = Boolean(
      this.q("SELECT 1 FROM files WHERE name IN ('.workflow-ledger/state','.workflow-ledger/witness') LIMIT 1").get()
    )
    if (hasModernDefault) {
      return { stateIsLegacyLedger: false, witnessIsLegacyLedger: false }
    }
    const hasAnyModernLedger = Boolean(
      this.q("SELECT 1 FROM files WHERE name LIKE '.workflow-ledger/%' LIMIT 1").get()
    )
    let witnessIsLegacyLedger = false
    const graphWitnessRow = this.q(
      "SELECT f.doc, d.size, d.sha FROM files f JOIN documents d ON d.id=f.doc WHERE f.name='graph/witness'"
    ).get()
    if (
      graphWitnessRow
      && this.q("SELECT 1 FROM versions WHERE kind='witness' AND doc=? LIMIT 1").get(graphWitnessRow.doc)
    ) {
      // Inspect & verify graph/witness cryptographic seal + binding FIRST —
      // BEFORE checking whether another filename (like public `copy.json`) shares
      // its deduplicated doc ID. NEVER swallow storage / SQLite / OS I/O errors
      // (EIO, ERR_SQLITE_ERROR, EBUSY, etc.) — only catch SyntaxError from JSON.parse!
      const rawWitnessBytes = this.range(graphWitnessRow)
      let parsed = null
      try {
        parsed = JSON.parse(rawWitnessBytes.toString('utf8'))
      } catch (error) {
        if (!(error instanceof SyntaxError)) throw error
      }
      const looksLikeWitness = Boolean(
        parsed
        && typeof parsed === 'object'
        && !Array.isArray(parsed)
        && ['PREPARED', 'COMMITTED'].includes(parsed.phase)
        && Number.isSafeInteger(parsed.revision)
        && parsed.revision >= 1
        && typeof parsed.binding === 'string'
        && /^[a-f0-9]{64}$/.test(parsed.binding)
        && typeof parsed.candidateChecksum === 'string'
        && /^[a-f0-9]{64}$/.test(parsed.candidateChecksum)
        && typeof parsed.checksum === 'string'
        && /^[a-f0-9]{64}$/.test(parsed.checksum)
      )
      if (looksLikeWitness) {
        let sealValid = false
        const { checksum, ...rawBody } = parsed
        if (digest(rawBody) === checksum) {
          sealValid = true
        } else if (
          parsed.committed
          && typeof parsed.committed === 'object'
          && Object.hasOwn(parsed.committed, 'storageFormat')
        ) {
          try {
            const decoded = unitWitnessCodec.decode(parsed)
            const { checksum: decodedChecksum, ...decodedBody } = decoded
            if (digest(decodedBody) === decodedChecksum) sealValid = true
          } catch {}
        }
        if (sealValid) {
          const expectedBindings = this.#resolveDefaultWitnessBindings()
          if (expectedBindings) {
            witnessIsLegacyLedger = expectedBindings.has(parsed.binding)
          } else {
            const sharedWithLedgerRow = Boolean(
              this.q("SELECT 1 FROM files WHERE doc=? AND name LIKE '.workflow-ledger/%' LIMIT 1").get(graphWitnessRow.doc)
            )
            witnessIsLegacyLedger = !sharedWithLedgerRow
          }
        }
      }
    }
    let stateIsLegacyLedger = false
    const graphStateRow = this.q("SELECT f.doc FROM files f WHERE f.name='graph/state'").get()
    if (graphStateRow) {
      if (witnessIsLegacyLedger) {
        stateIsLegacyLedger = true
      } else if (
        !hasAnyModernLedger
        && this.q("SELECT 1 FROM versions WHERE kind='graph' AND doc=? LIMIT 1").get(graphStateRow.doc)
      ) {
        const sharedWithOtherRow = Boolean(
          this.q("SELECT 1 FROM files WHERE doc=? AND name<>'graph/state' LIMIT 1").get(graphStateRow.doc)
        )
        stateIsLegacyLedger = !sharedWithOtherRow
      }
    }
    return { stateIsLegacyLedger, witnessIsLegacyLedger }
  }
  ensureOriginColumnAndMigrate() {
    if (this.readOnly) return
    if (!this.hasOriginColumn) {
      try {
        this.transaction(() => {
          // Re-check schema INSIDE BEGIN IMMEDIATE so two concurrent first openers
          // never race on ALTER TABLE files ADD COLUMN origin.
          const alreadyHasOrigin = this.q('PRAGMA main.table_info(files)').all().some((c) => c.name === 'origin')
          if (alreadyHasOrigin) {
            this.statements.clear()
            this.hasOriginColumn = true
            return
          }
          try {
            this.db.exec("ALTER TABLE files ADD COLUMN origin TEXT NOT NULL DEFAULT 'public'")
          } catch (error) {
            if (!/duplicate column name:\s*origin/i.test(String(error?.message ?? ''))) throw error
            this.statements.clear()
            this.hasOriginColumn = true
            return
          }
          this.statements.clear()
          this.hasOriginColumn = true
          this.db.exec("UPDATE files SET origin='ledger' WHERE name LIKE '.workflow-ledger/%'")
          const { stateIsLegacyLedger, witnessIsLegacyLedger } = this.#classifyPreOriginGraphRows()
          if (stateIsLegacyLedger) {
            this.q("UPDATE files SET origin='legacy_ledger' WHERE name='graph/state'").run()
          }
          if (witnessIsLegacyLedger) {
            this.q("UPDATE files SET origin='legacy_ledger' WHERE name='graph/witness'").run()
          }
        })
      } catch (error) {
        this.hasOriginColumn = false
        this.statements.clear()
        throw error
      }
    }
    this.migrateLegacyLedgerRows()
  }
  migrateLegacyLedgerRows() {
    if (this.readOnly || !this.hasOriginColumn) return false
    const legacyRows = this.q(
      "SELECT name, doc FROM files WHERE name IN ('graph/state','graph/witness') AND origin='legacy_ledger'"
    ).all()
    if (!legacyRows.length) return false
    return this.transaction(() => {
      let migrated = false
      for (const row of legacyRows) {
        const target = row.name === 'graph/state' ? '.workflow-ledger/state' : '.workflow-ledger/witness'
        const existingTarget = this.q('SELECT 1 FROM files WHERE name=?').get(target)
        if (existingTarget) {
          const cur = this.info(row.name)
          if (cur && cur.origin === 'legacy_ledger') {
            this.q("DELETE FROM files WHERE name=? AND origin='legacy_ledger'").run(row.name)
            this.release(cur.doc)
            this.writeGeneration++
            migrated = true
          }
        } else {
          const res = this.q(
            "UPDATE files SET name=?, parent='.workflow-ledger', origin='ledger' WHERE name=? AND origin='legacy_ledger'"
          ).run(target, row.name)
          if (Number(res?.changes ?? 0) > 0) {
            this.writeGeneration++
            migrated = true
          }
        }
      }
      return migrated
    })
  }
  effectiveOrigin(name, row) {
    if (!row) return null
    if (this.hasOriginColumn && typeof row.origin === 'string') return row.origin
    const key = canonicalKey(name, this.platform)
    if (key.startsWith('.workflow-ledger/')) return 'ledger'
    if (key === 'graph/state' || key === 'graph/witness') {
      const { stateIsLegacyLedger, witnessIsLegacyLedger } = this.#classifyPreOriginGraphRows()
      if (key === 'graph/state' && stateIsLegacyLedger) return 'legacy_ledger'
      if (key === 'graph/witness' && witnessIsLegacyLedger) return 'legacy_ledger'
    }
    return 'public'
  }
  check() {
    if (
      !same(this.identity, privateFile(this.file, { bigint: true })) ||
      !same(this.directoryIdentity, fs.lstatSync(this.directory, { bigint: true }))
    )
      storageError('WORKFLOW_STORAGE_IDENTITY_CHANGED')
  }
  #assertScopeUsable(scope = null) {
    let sawClosed = false
    for (let s = scope; s; s = s.parent) {
      if (s.db === this) {
        if (s.aborted) storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
        if (!s.active) sawClosed = true
      }
    }
    let activeForThis = null
    for (let frame = txAsyncStorage.getStore(); frame; frame = frame.parent) {
      if (frame.db === this) {
        if (frame.aborted) storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
        if (!frame.active) sawClosed = true
        else activeForThis ??= frame
      }
    }
    if (sawClosed) storageError('WORKFLOW_STORAGE_TRANSACTION_CLOSED')
    return activeForThis
  }
  #findAsyncTxScope() {
    return this.#assertScopeUsable(null)
  }
  #assertAsyncTxFence() {
    this.#assertScopeUsable(null)
  }
  #rawStatement(sql) {
    if (this.readOnly) this.#syncReadOnlyViews()
    this.statements ??= new Map()
    let statement = this.statements.get(sql)
    if (!statement) this.statements.set(sql, (statement = this.db.prepare(sql)))
    return statement
  }
  #wrapStatement(statement, scope) {
    if (!scope) {
      this.fencedStatements ??= new WeakMap()
      const cached = this.fencedStatements.get(statement)
      if (cached) return cached
    }
    const assertFence = () => {
      this.#assertScopeUsable(scope)
    }
    const syncReadOnly = () => {
      if (this.readOnly) this.#syncReadOnlyViews()
    }
    const wrapped = new Proxy(statement, {
      get: (target, prop) => {
        if (prop === 'valueOf') {
          return () => {
            assertFence()
            return wrapped
          }
        }
        if (prop === 'close' || prop === Symbol.dispose || prop === Symbol.asyncDispose) {
          return () => {
            assertFence()
            storageError('WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN')
          }
        }
        const val = Reflect.get(target, prop, target)
        if (typeof val !== 'function') return val
        if (prop === 'iterate') {
          return (...args) => {
            assertFence()
            syncReadOnly()
            const iter = val.apply(target, args)
            return {
              [Symbol.iterator]() { return this },
              next(...a) { assertFence(); return iter.next(...a) },
              return(...a) {
                assertFence()
                return typeof iter.return === 'function' ? iter.return(...a) : { done: true, value: undefined }
              },
              throw(...a) {
                assertFence()
                return typeof iter.throw === 'function' ? iter.throw(...a) : { done: true, value: undefined }
              },
            }
          }
        }
        if (prop === 'get' || prop === 'all') {
          return (...args) => {
            assertFence()
            if (this.readOnly && this._readViewInitialized && !this._syncingReadOnlyViews && !this.db.isTransaction) {
              return this.withReadSnapshot(() => val.apply(target, args))
            }
            syncReadOnly()
            const result = val.apply(target, args)
            return result === target ? wrapped : result
          }
        }
        if (prop === 'run') {
          return (...args) => {
            assertFence()
            syncReadOnly()
            const result = val.apply(target, args)
            return result === target ? wrapped : result
          }
        }
        return (...args) => {
          assertFence()
          const result = val.apply(target, args)
          return result === target ? wrapped : result
        }
      },
    })
    if (!scope) this.fencedStatements.set(statement, wrapped)
    return wrapped
  }
  #wrapTagStore(tagStore, scope) {
    const assertFence = () => {
      this.#assertScopeUsable(scope)
    }
    const wrapped = new Proxy(tagStore, {
      get: (target, prop) => {
        assertFence()
        if (prop === 'valueOf') {
          return () => {
            assertFence()
            return wrapped
          }
        }
        if (prop === 'close' || prop === Symbol.dispose || prop === Symbol.asyncDispose) {
          return () => {
            assertFence()
            storageError('WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN')
          }
        }
        if (prop === 'db') return this.#wrapDbHandle(scope)
        const val = Reflect.get(target, prop, target)
        if (typeof val !== 'function') return val
        if (prop === 'iterate') {
          return (...args) => {
            assertFence()
            const iter = val.apply(target, args)
            return {
              [Symbol.iterator]() { return this },
              next(...a) { assertFence(); return iter.next(...a) },
              return(...a) {
                assertFence()
                return typeof iter.return === 'function' ? iter.return(...a) : { done: true, value: undefined }
              },
              throw(...a) {
                assertFence()
                return typeof iter.throw === 'function' ? iter.throw(...a) : { done: true, value: undefined }
              },
            }
          }
        }
        return (...args) => {
          assertFence()
          const result = val.apply(target, args)
          return result === target ? wrapped : result
        }
      },
    })
    return wrapped
  }
  #wrapSession(session, scope) {
    const assertFence = () => {
      this.#assertScopeUsable(scope)
    }
    const wrapped = new Proxy(session, {
      get: (target, prop) => {
        assertFence()
        if (prop === 'valueOf') {
          return () => {
            assertFence()
            return wrapped
          }
        }
        if (prop === 'close' || prop === Symbol.dispose || prop === Symbol.asyncDispose) {
          return () => {
            assertFence()
            storageError('WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN')
          }
        }
        const val = Reflect.get(target, prop, target)
        if (typeof val !== 'function') return val
        return (...args) => {
          assertFence()
          const result = val.apply(target, args)
          return result === target ? wrapped : result
        }
      },
    })
    return wrapped
  }
  #wrapDbHandle(scope) {
    const assertFence = () => {
      this.#assertScopeUsable(scope)
    }
    const wrapped = new Proxy(this.db, {
      get: (target, prop) => {
        assertFence()
        if (prop === 'close' || prop === 'open' || prop === Symbol.dispose || prop === Symbol.asyncDispose) {
          return () => {
            assertFence()
            storageError('WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN')
          }
        }
        if (prop === 'valueOf') {
          return () => {
            assertFence()
            return wrapped
          }
        }
        const val = Reflect.get(target, prop, target)
        if (typeof val !== 'function') return val
        if (prop === 'prepare') {
          return (...args) => {
            assertFence()
            return this.#wrapStatement(val.apply(target, args), scope)
          }
        }
        if (prop === 'createTagStore') {
          return (...args) => {
            assertFence()
            return this.#wrapTagStore(val.apply(target, args), scope)
          }
        }
        if (prop === 'createSession') {
          return (...args) => {
            assertFence()
            return this.#wrapSession(val.apply(target, args), scope)
          }
        }
        return (...args) => {
          assertFence()
          const result = val.apply(target, args)
          return result === target ? wrapped : result
        }
      },
    })
    return wrapped
  }
  q(sql) {
    const activeScope = this.#findAsyncTxScope()
    return this.#wrapStatement(this.#rawStatement(sql), activeScope)
  }
  prepare(sql) {
    const activeScope = this.#findAsyncTxScope()
    if (this.readOnly) this.#syncReadOnlyViews()
    return this.#wrapStatement(this.db.prepare(sql), activeScope)
  }
  onCommit(fn) {
    if (typeof fn !== 'function') throw new TypeError('onCommit callback must be a function')
    this.#assertAsyncTxFence()
    if (!this.inTransaction) {
      fn()
      return
    }
    this.postCommitCallbacks ??= []
    this.postCommitCallbacks.push(fn)
  }
  onRollback(fn) {
    if (typeof fn !== 'function') throw new TypeError('onRollback callback must be a function')
    this.#assertAsyncTxFence()
    if (!this.inTransaction) return
    this.postRollbackCallbacks ??= []
    this.postRollbackCallbacks.push(fn)
  }
  markPendingPhysicalDelete(name, file) {
    if (!this.inTransaction) return
    this.pendingPhysicalDeletes ??= new Map()
    this.pendingPhysicalDeletes.set(canonicalKey(name, this.platform), file)
  }
  clearPendingPhysicalDelete(name) {
    if (!this.pendingPhysicalDeletes?.size) return
    this.pendingPhysicalDeletes.delete(canonicalKey(name, this.platform))
  }
  isPendingPhysicalDelete(name) {
    if (!this.inTransaction || !this.pendingPhysicalDeletes?.size) return false
    return this.pendingPhysicalDeletes.has(canonicalKey(name, this.platform))
  }
  #ensureTombstonesTableDetected() {
    if (this._hasTombstonesTable) return true
    if (!this.db?.isOpen) return false
    const exists = Boolean(
      this.db.prepare("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='blob_tombstones' LIMIT 1").get()
    )
    if (exists) this._hasTombstonesTable = true
    return exists
  }
  isTombstoned(name) {
    const key = canonicalKey(name, this.platform)
    return this.withReadSnapshot(() => {
      if (!this.#ensureTombstonesTableDetected()) return false
      return Boolean(this.q('SELECT 1 FROM blob_tombstones WHERE name=?').get(key))
    })
  }
  tombstone(name) {
    name = canonicalKey(name, this.platform)
    this.transaction(() => {
      if (!this.#ensureTombstonesTableDetected()) {
        this.onRollback(() => { this.hasTombstonesTable = false })
        this.db.exec('CREATE TABLE IF NOT EXISTS blob_tombstones(name TEXT PRIMARY KEY) WITHOUT ROWID')
        this.hasTombstonesTable = true
      }
      const res = this.q('INSERT OR IGNORE INTO blob_tombstones(name) VALUES(?)').run(name)
      this.#recordPosixLiteralKeysIfNeeded(name)
      if (Number(res?.changes ?? 0) > 0) this.writeGeneration++
    })
  }
  clearTombstone(name) {
    if (!this.#ensureTombstonesTableDetected()) return
    const res = this.q('DELETE FROM blob_tombstones WHERE name=?').run(canonicalKey(name, this.platform))
    if (Number(res?.changes ?? 0) > 0) this.writeGeneration++
  }
  changeWatermark() {
    const dataVersion = this.q('PRAGMA data_version').get().data_version
    const schemaVersion = this.q('PRAGMA schema_version').get().schema_version
    const userVersion = this.q('PRAGMA user_version').get().user_version
    return `${dataVersion}:${this.generation}:${schemaVersion}:${userVersion}`
  }
  #createTransactionScope(scope) {
    const wrapped = new Proxy(this, {
      get(target, prop) {
        if (prop === 'close' || prop === Symbol.dispose || prop === Symbol.asyncDispose) {
          return () => {
            target.#assertScopeUsable(scope)
            storageError('WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN')
          }
        }
        if (prop === 'valueOf') {
          return () => {
            target.#assertScopeUsable(scope)
            return wrapped
          }
        }
        if (prop === 'db') {
          target.#assertScopeUsable(scope)
          return (scope.wrappedDb ??= target.#wrapDbHandle(scope))
        }
        if (prop === 'q') {
          return (...args) => {
            target.#assertScopeUsable(scope)
            return target.#wrapStatement(target.#rawStatement(...args), scope)
          }
        }
        if (prop === 'prepare') {
          return (...args) => {
            target.#assertScopeUsable(scope)
            if (target.readOnly) target.#syncReadOnlyViews()
            return target.#wrapStatement(target.db.prepare(...args), scope)
          }
        }
        const value = Reflect.get(target, prop, target)
        if (typeof value !== 'function') {
          return value
        }
        return (...args) => {
          target.#assertScopeUsable(scope)
          const result = value.apply(target, args)
          return result === target ? wrapped : result
        }
      },
    })
    return wrapped
  }
  withReadSnapshot(operation) {
    this.#assertAsyncTxFence()
    if (this.inTransaction || this.db.isTransaction) {
      if (this.readOnly) this.#syncReadOnlyViews()
      return operation()
    }
    this.db.exec('BEGIN')
    const prevDv = this._readViewDataVersion
    const prevHasOrigin = this.hasOriginColumn
    const prevHasMeta = this._hasMetaTable
    const prevHasTombstones = this._hasTombstonesTable
    let commitTemp = false
    try {
      if (this.readOnly) {
        commitTemp = this.#syncReadOnlyViews({ inSnapshot: true })
      }
      return operation()
    } finally {
      if (this.db.isTransaction) {
        if (commitTemp) {
          try {
            this.db.exec('COMMIT')
          } catch {
            this._readViewDataVersion = prevDv
            this._hasTempKeyMapViews = true
            this.hasOriginColumn = prevHasOrigin
            this._hasMetaTable = prevHasMeta
            this._hasTombstonesTable = prevHasTombstones
            this.statements?.clear()
            if (this.db.isTransaction) {
              try { this.db.exec('ROLLBACK') } catch {}
            }
          }
        } else {
          this.db.exec('ROLLBACK')
        }
      } else if (commitTemp) {
        this._readViewDataVersion = prevDv
        this._hasTempKeyMapViews = true
        this.statements?.clear()
      }
    }
  }
  transaction(operation) {
    this.#assertAsyncTxFence()
    if (this.readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
    if (isAsyncCallable(operation)) {
      const error = Object.assign(new Error('WORKFLOW_STORAGE_ASYNC_TRANSACTION'), {
        code: 'WORKFLOW_STORAGE_ASYNC_TRANSACTION',
      })
      if (this.inTransaction) this.rollbackReason ??= error
      throw error
    }
    this.newPins ??= []
    this.postCommitUnlinks ??= []
    this.postCommitCallbacks ??= []
    this.postRollbackCallbacks ??= []
    this.pendingPhysicalDeletes ??= new Map()
    if (this.inTransaction) {
      const savepoint = `wf_sp_${++this.savepointSeq}`
      const priorPinCount = this.newPins.length
      const priorUnlinkCount = this.postCommitUnlinks.length
      const priorCommitCallbackCount = this.postCommitCallbacks.length
      const priorRollbackCallbackCount = this.postRollbackCallbacks.length
      const priorPendingDeletes = new Map(this.pendingPhysicalDeletes)
      const scope = { db: this, active: true, aborted: false, parent: txAsyncStorage.getStore() ?? null }
      const tx = this.#createTransactionScope(scope)
      this.db.exec(`SAVEPOINT ${savepoint}`)
      try {
        const value = txAsyncStorage.run(scope, () => operation(tx))
        if (value && typeof value.then === 'function') {
          scope.aborted = true
          scope.active = false
          try { value.then(() => {}, () => {}) } catch {}
          storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
        }
        this.db.exec(`RELEASE SAVEPOINT ${savepoint}`)
        return value
      } catch (error) {
        scope.active = false
        this.postCommitUnlinks.splice(priorUnlinkCount)
        this.postCommitCallbacks.splice(priorCommitCallbackCount)
        const innerRollbacks = this.postRollbackCallbacks.splice(priorRollbackCallbackCount)
        this.pendingPhysicalDeletes = priorPendingDeletes
        try {
          if (this.db.isTransaction && this.newPins.length > priorPinCount) {
            const addedPins = this.newPins.splice(priorPinCount)
            for (const pin of new Set(addedPins)) {
              if (!this.newPins.includes(pin)) {
                try { fs.rmSync(pin, { force: true }) } catch {}
              }
            }
            try { syncDirectory(path.join(this.directory, 'media-pins')) } catch {}
          }
        } finally {
          if (this.db.isTransaction) {
            try {
              this.db.exec(`ROLLBACK TO SAVEPOINT ${savepoint}; RELEASE SAVEPOINT ${savepoint}`)
            } catch {}
          }
          for (let i = innerRollbacks.length - 1; i >= 0; i--) {
            try { innerRollbacks[i](error) } catch {}
          }
        }
        this.rollbackReason ??= error
        throw error
      } finally {
        scope.active = false
      }
    }
    this.check()
    const scope = { db: this, active: true, aborted: false, parent: txAsyncStorage.getStore() ?? null }
    const tx = this.#createTransactionScope(scope)
    this.db.exec('BEGIN IMMEDIATE')
    this.inTransaction = true
    this.rollbackReason = null
    this.newPins = []
    this.postCommitUnlinks = []
    this.postCommitCallbacks = []
    this.postRollbackCallbacks = []
    this.pendingPhysicalDeletes = new Map()
    this.savepointSeq = 0
    let committedUnlinks = null
    let committedCallbacks = null
    try {
      const value = txAsyncStorage.run(scope, () => operation(tx))
      if (value && typeof value.then === 'function') {
        scope.aborted = true
        scope.active = false
        try { value.then(() => {}, () => {}) } catch {}
        storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
      }
      if (this.rollbackReason) throw this.rollbackReason
      this.db.exec('COMMIT')
      this.generation++
      committedUnlinks = this.postCommitUnlinks
      committedCallbacks = this.postCommitCallbacks
      this.postCommitUnlinks = []
      this.postCommitCallbacks = []
      this.postRollbackCallbacks = []
      this.pendingPhysicalDeletes = new Map()
      return value
    } catch (error) {
      scope.active = false
      const rolledBackCallbacks = this.postRollbackCallbacks
      // Unlink pins freshly created by this transaction ONLY while still holding
      // SQLite's BEGIN IMMEDIATE writer lock (before ROLLBACK). Otherwise a second
      // writer could acquire BEGIN IMMEDIATE, adopt the link, commit, and then lose
      // its committed pin to our delayed unlink.
      try {
        if (this.db.isTransaction && this.newPins.length) {
          for (const pin of new Set(this.newPins)) {
            try { fs.rmSync(pin, { force: true }) } catch {}
          }
          try { syncDirectory(path.join(this.directory, 'media-pins')) } catch {}
        }
      } finally {
        this.newPins = []
        this.postCommitUnlinks = []
        this.postCommitCallbacks = []
        this.postRollbackCallbacks = []
        this.pendingPhysicalDeletes = new Map()
        this.writeGeneration++
        if (this.db.isTransaction) this.db.exec('ROLLBACK')
        for (let i = rolledBackCallbacks.length - 1; i >= 0; i--) {
          try { rolledBackCallbacks[i](error) } catch {}
        }
      }
      throw error
    } finally {
      scope.active = false
      this.newPins = []
      this.postCommitUnlinks = []
      this.postCommitCallbacks = []
      this.postRollbackCallbacks = []
      this.pendingPhysicalDeletes = new Map()
      this.savepointSeq = 0
      this.inTransaction = false
      let postCommitError = null
      if (committedUnlinks?.length) {
        try {
          flushPostCommitUnlinks(committedUnlinks)
        } catch (err) {
          postCommitError ??= err
        }
      }
      if (committedCallbacks?.length) {
        for (const callback of committedCallbacks) {
          try {
            callback()
          } catch (err) {
            postCommitError ??= err
          }
        }
      }
      if (postCommitError) throw postCommitError
    }
  }
  contentHash(bytes) {
    // Reuse only exact byte values. Every integrity check still compares the current bytes with the expected digest.
    if (bytes.length > 8192) return sha256(bytes)
    const key = bytes.toString('latin1')
    const known = this.shortHashes.get(key)
    if (known) return known
    while (this.shortHashes.size >= 2048 || this.shortHashBytes + key.length > 1024 * 1024) {
      const oldest = this.shortHashes.keys().next().value
      this.shortHashBytes -= oldest.length
      this.shortHashes.delete(oldest)
    }
    const digest = sha256(bytes)
    this.shortHashes.set(key, digest)
    this.shortHashBytes += key.length
    return digest
  }
  chunk(bytes, knownSha) {
    const hash = Buffer.from(knownSha ?? this.contentHash(bytes), 'hex')
    const old = this.q('SELECT id FROM chunks WHERE hash=?').get(hash)
    if (old) return old.id
    const compressed = bytes.length >= 256 ? zstdCompressSync(bytes) : bytes
    const codec = compressed.length < bytes.length ? 1 : 0
    return Number(
      this.q('INSERT INTO chunks(hash,codec,data) VALUES(?,?,?)').run(hash, codec, codec ? compressed : bytes)
        .lastInsertRowid
    )
  }
  *pieces(bytes, knownSha) {
    // Both Messages blocks (source.data) and Chat Completions use canonical
    // image bytes. Magic prefixes also occur inside nested JSON strings.
    const magic = /data:image\/[a-zA-Z0-9.+-]+;base64,|iVBORw0KGg|\/9j\/|R0lGOD|UklGR/g
    const text = bytes.length >= 4096 ? bytes.toString('latin1') : ''
    let start = 0,
      match
    while ((match = magic.exec(text))) {
      const explicit = match[0].startsWith('data:')
      const body = explicit ? magic.lastIndex : match.index
      if (!explicit && body && is64(bytes[body - 1])) continue
      let end = body
      while (end < bytes.length && is64(bytes[end])) end++
      if (end - body < 4096 || (end - body) % 4) continue
      const encoded = text.slice(body, end),
        raw = Buffer.from(encoded, 'base64')
      if (raw.toString('base64') !== encoded) continue
      magic.lastIndex = end
      for (const piece of textPieces(bytes.subarray(start, body))) yield [this.chunk(piece), piece.length, 0]
      const id = this.pin(raw)
      if (id) yield [-id, encoded.length, 1]
      else
        for (let i = 0; i < raw.length; i += 49152) {
          const piece = raw.subarray(i, i + 49152)
          yield [this.chunk(piece), Math.ceil(piece.length / 3) * 4, 1]
        }
      start = end
    }
    if (knownSha && start === 0 && bytes.length && bytes.length <= maxChunkBytes) {
      yield [this.chunk(bytes, knownSha), bytes.length, 0]
      return
    }
    for (const piece of textPieces(bytes.subarray(start))) yield [this.chunk(piece), piece.length, 0]
  }
  verifyPinFile(dir, target, raw, { sync = false } = {}) {
    if (!isRealPath(dir)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
    let fd = openNoFollow(target, sync && process.platform === 'win32' ? fs.constants.O_RDWR : fs.constants.O_RDONLY)
    try {
      if (!isRealPath(target)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
      const info = fs.fstatSync(fd)
      if (!info.isFile() || info.size !== raw.length || !fs.readFileSync(fd).equals(raw))
        storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
      if (sync) fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
  }
  verifyPinBySha(dir, target, expectedSha, expectedSize, { sync = false } = {}) {
    if (!isRealPath(dir)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
    let fd = openNoFollow(target, sync && process.platform === 'win32' ? fs.constants.O_RDWR : fs.constants.O_RDONLY)
    try {
      if (!isRealPath(target)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
      const info = fs.fstatSync(fd)
      if (!info.isFile() || info.size !== expectedSize || sha256(fs.readFileSync(fd)) !== expectedSha)
        storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
      if (sync) fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
  }
  linkAndVerifyPin(dir, source, target, raw) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    if (!isRealPath(dir)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
    try {
      fs.linkSync(source, target)
      this.newPins.push(target)
    } catch (error) {
      if (['EXDEV', 'ENOENT', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EPERM'].includes(error.code)) return null
      if (error.code !== 'EEXIST') throw error
    }
    this.verifyPinFile(dir, target, raw, { sync: true })
    this.verifiedPins.delete(path.basename(target))
    syncDirectory(dir)
    return true
  }
  linkAndVerifyPinBySha(dir, source, target, expectedSha, expectedSize) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    if (!isRealPath(dir)) storageError('WORKFLOW_STORAGE_UNSAFE_PIN')
    try {
      fs.linkSync(source, target)
      this.newPins.push(target)
    } catch (error) {
      if (['EXDEV', 'ENOENT', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EPERM'].includes(error.code)) return null
      if (error.code !== 'EEXIST') throw error
    }
    this.verifyPinBySha(dir, target, expectedSha, expectedSize, { sync: true })
    this.verifiedPins.delete(path.basename(target))
    syncDirectory(dir)
    return true
  }
  ensureDocumentPins(docId) {
    const images = this.q(`
      WITH RECURSIVE tree(doc) AS (
        SELECT ?
        UNION
        SELECT n.child FROM tree t
        JOIN spans s ON s.doc = t.doc
        JOIN nested n ON n.layout = s.layout
      )
      SELECT DISTINCT i.id, i.sha, i.size, i.pin
      FROM tree t
      JOIN spans s ON s.doc = t.doc
      JOIN layout_images li ON li.layout = s.layout
      JOIN images i ON i.id = li.image
    `).all(docId)
    if (!images.length) return true
    const dir = path.join(this.directory, 'media-pins')
    let allPinned = true
    for (const image of images) {
      if (image.pin !== image.sha) storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
      const target = path.join(dir, image.pin)
      try {
        this.verifyPinBySha(dir, target, image.sha, image.size)
        continue
      } catch (error) {
        if (error.code !== 'ENOENT') throw error
      }
      const source = this.mediaLookup ? this.mediaLookup(image.sha, image.size) : null
      if (!source || !this.linkAndVerifyPinBySha(dir, source, target, image.sha, image.size)) {
        allPinned = false
      }
    }
    return allPinned
  }
  pin(raw) {
    if (!this.mediaLookup) return null
    const sha = sha256(raw)
    const dir = path.join(this.directory, 'media-pins')
    const known = this.q('SELECT id, size, pin FROM images WHERE sha=?').get(sha)
    if (known) {
      if (known.size !== raw.length || known.pin !== sha) {
        storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
      }
      const target = path.join(dir, known.pin)
      try {
        this.verifyPinFile(dir, target, raw)
        return known.id
      } catch (error) {
        if (error.code !== 'ENOENT') throw error
      }
      const source = this.mediaLookup(sha, raw.length)
      if (!source) return null
      if (!this.linkAndVerifyPin(dir, source, target, raw)) return null
      return known.id
    }
    const source = this.mediaLookup(sha, raw.length)
    if (!source) return null
    const target = path.join(dir, sha)
    if (!this.linkAndVerifyPin(dir, source, target, raw)) return null
    return Number(
      this.q('INSERT INTO images(sha,size,pin) VALUES(?,?,?)').run(sha, raw.length, sha).lastInsertRowid
    )
  }
  *documentPieces(bytes, kind, sha) {
    const spans = storedChildren(bytes, kind, this.pageBytes)
    let pos = 0
    for (const { start, end, kind: childKind } of spans) {
      if (start > pos) yield* this.pieces(bytes.subarray(pos, start))
      const child = this.intern(bytes.subarray(start, end), childKind)
      yield [child.id, end - start, 2]
      pos = end
    }
    if (pos < bytes.length) yield* this.pieces(bytes.subarray(pos), pos === 0 ? sha : undefined)
  }
  populateSpans(doc, bytes, kind, sha) {
    let entries = [],
      at = 0
    const flush = () => {
      if (!entries.length) return
      const data = Buffer.allocUnsafe(entries.length * 12)
      let count = 0
      for (const [index, [id, length, codec]] of entries.entries()) {
        data.writeInt32LE(id, index * 12)
        data.writeUInt32LE(length, index * 12 + 4)
        data.writeUInt32LE(codec, index * 12 + 8)
        count += length
      }
      // An ordered tuple sequence shorter than a SHA-256 key is already an
      // exact, collision-free key. The old 32-byte namespace stays disjoint.
      const compact = data.length < 32
      const hash = compact ? data : Buffer.from(this.contentHash(data), 'hex')
      const existing = compact
        ? this.q(`SELECT id FROM layouts
            WHERE hash=? OR (length(hash)=32 AND length(entries)<32 AND entries=?) LIMIT 1`).get(data, data)
        : this.q('SELECT id FROM layouts WHERE hash=?').get(hash)
      const id =
        existing?.id ??
        Number(this.q('INSERT INTO layouts(hash,entries) VALUES(?,?)').run(hash, data).lastInsertRowid)
      if (!existing)
        for (const chunk of new Set(
          entries.filter((item) => item[2] !== 2 && item[0] > 0).map((item) => item[0])
        ))
          this.q('INSERT INTO members VALUES(?,?)').run(id, chunk)
      if (!existing)
        for (const child of new Set(entries.filter((item) => item[2] === 2).map((item) => item[0])))
          this.q('INSERT INTO nested VALUES(?,?)').run(id, child)
      if (!existing)
        for (const image of new Set(entries.filter((item) => item[0] < 0).map((item) => -item[0])))
          this.q('INSERT INTO layout_images VALUES(?,?)').run(id, image)
      this.q('INSERT INTO spans(doc,at,layout) VALUES(?,?,?)').run(doc, at, id)
      at += count
      entries = []
    }
    for (const piece of this.documentPieces(bytes, kind, sha)) {
      entries.push(piece)
      if (
        entries.length >= 96 ||
        (entries.length >= 12 && ((Math.imul(piece[0], 2654435761) >>> 21) & 31) === 0)
      )
        flush()
    }
    flush()
  }
  intern(bytes, kind) {
    const sha = this.contentHash(bytes),
      old = this.q('SELECT id,size FROM documents WHERE sha=?').get(sha)
    if (old) {
      if (old.size !== bytes.length) storageError('WORKFLOW_STORAGE_CONTENT_CHANGED')
      if (kind) this.q('INSERT OR IGNORE INTO versions VALUES(?,?)').run(kind, old.id)
      // Verify/repair every image pin reachable from this existing document
      // (including nested children). If any missing pin cannot be re-linked,
      // re-materialize the document's spans inline so readers never hit ENOENT.
      if (!this.ensureDocumentPins(old.id)) {
        const oldLayouts = this.q('SELECT DISTINCT layout FROM spans WHERE doc=?').all(old.id)
        this.q('DELETE FROM spans WHERE doc=?').run(old.id)
        this.populateSpans(old.id, bytes, kind, sha)
        this.releaseUnreferencedLayouts(oldLayouts)
      }
      return { id: old.id, sha, size: old.size }
    }
    const doc = Number(
      this.q('INSERT INTO documents(sha,size) VALUES(?,?)').run(sha, bytes.length).lastInsertRowid
    )
    if (kind) this.q('INSERT INTO versions VALUES(?,?)').run(kind, doc)
    this.populateSpans(doc, bytes, kind, sha)
    return { id: doc, sha, size: bytes.length }
  }
  put(name, data, { exclusive = false, expected, revision, kind, publicBlob = false, internal = false, origin } = {}) {
    name = canonicalKey(name, this.platform)
    const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data)
    return this.transaction(() => {
      if (publicBlob && (name === 'graph' || name === 'graph/state' || name === 'graph/witness')) {
        // Move any pre-existing legacy ledger rows into `.workflow-ledger/` before
        // checking public collisions or inserting a public blob under `graph/*`.
        this.migrateLegacyLedgerRows()
      }
      let rowOrigin
      if (publicBlob) {
        rowOrigin = 'public'
      } else if (internal) {
        rowOrigin = origin ?? (name.startsWith('.workflow-ledger/') ? 'ledger' : 'public')
      } else if (name === 'graph/state' || name === 'graph/witness') {
        const internalAlias = name === 'graph/state' ? '.workflow-ledger/state' : '.workflow-ledger/witness'
        if (this.info(internalAlias)) {
          name = internalAlias
          internal = true
          kind ??= name.endsWith('/witness') ? 'witness' : 'graph'
          rowOrigin = 'ledger'
        } else {
          rowOrigin = origin ?? 'legacy_ledger'
        }
      } else {
        rowOrigin = origin ?? 'public'
      }
      const parts = name.split('/')
      const old = this.info(name, { publicOnly: publicBlob })
      if (exclusive && old) storageError('EEXIST')
      // Reject file/directory prefix collisions on ALL SQLite writes (both exclusive and non-exclusive).
      if (this.hasVirtualDirectory(name, { publicOnly: publicBlob })) {
        storageError(exclusive ? 'EEXIST' : 'EISDIR')
      }
      for (let i = 1; i < parts.length; i++) {
        const ancestor = parts.slice(0, i).join('/')
        if (this.info(ancestor, { publicOnly: publicBlob })) {
          storageError('ENOTDIR')
        }
      }
      if (!internal) {
        let cursor = this.directory
        let physicalAbsent = false
        for (let i = 0; i < parts.length - 1; i++) {
          cursor = path.join(cursor, parts[i])
          const ancestorKey = parts.slice(0, i + 1).join('/')
          let st = fs.lstatSync(cursor, { throwIfNoEntry: false })
          if (!st) {
            physicalAbsent = true
            break
          }
          if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          if (!st.isDirectory()) {
            if (st.isFile() && this.isPendingPhysicalDelete(ancestorKey)) {
              // Pending unlink in this uncommitted tx: treat physical ancestor as
              // logically absent (do not lstat beneath it with ENOTDIR); commit
              // unlinks the physical file and rollback preserves it intact.
              physicalAbsent = true
              break
            } else if (st.isFile() && this.isTombstoned(ancestorKey)) {
              // Committed tombstone with surviving shadow file (e.g. earlier EBUSY):
              // retry physical unlink before failing with ENOTDIR.
              try {
                fs.unlinkSync(cursor)
                try { syncDirectory(path.dirname(cursor)) } catch {}
              } catch (unlinkErr) {
                if (unlinkErr.code !== 'ENOENT') storageError('ENOTDIR')
              }
              st = fs.lstatSync(cursor, { throwIfNoEntry: false })
              if (!st) {
                physicalAbsent = true
                break
              }
            }
            if (st && !st.isDirectory()) {
              storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
            }
          }
        }
        if (!physicalAbsent) {
          const physicalPath = path.join(cursor, parts[parts.length - 1])
          const physical = fs.lstatSync(physicalPath, { throwIfNoEntry: false })
          if (physical) {
            if (physical.isSymbolicLink() || !physical.isFile()) {
              storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
            }
            if (exclusive && !this.isPendingPhysicalDelete(name) && !this.isTombstoned(name)) storageError('EEXIST')
          }
        }
      }
      if (expected !== undefined && (old?.sha ?? null) !== expected) storageError('CAS_CONFLICT')
      const docKind = kind !== undefined
        ? kind
        : (publicBlob && (name === 'graph/state' || name === 'graph/witness') ? undefined : documentKind(name))
      const doc = this.intern(bytes, docKind)
      if (old?.sha !== doc.sha || (this.hasOriginColumn && old?.origin !== rowOrigin)) {
        if (this.hasOriginColumn) {
          this.q(
            `INSERT INTO files(name,parent,doc,generation,updated,origin) VALUES(?,?,?,?,?,?)
          ON CONFLICT(name) DO UPDATE SET doc=excluded.doc,generation=excluded.generation,updated=excluded.updated,origin=excluded.origin`
          ).run(name, path.posix.dirname(name), doc.id, (old?.generation ?? 0) + 1, Date.now(), rowOrigin)
        } else {
          this.q(
            `INSERT INTO files VALUES(?,?,?,?,?)
          ON CONFLICT(name) DO UPDATE SET doc=excluded.doc,generation=excluded.generation,updated=excluded.updated`
          ).run(name, path.posix.dirname(name), doc.id, (old?.generation ?? 0) + 1, Date.now())
        }
      }
      this.clearTombstone(name)
      this.#recordPosixLiteralKeysIfNeeded(name)
      if (old?.sha !== doc.sha && /^execution-view-v1\/[a-f0-9-]{36}\.json$/.test(name)) {
        const row = JSON.parse(bytes)
        if (
          row.id + '.json' !== path.posix.basename(name) ||
          !Number.isSafeInteger(row.sequence) ||
          !Number.isSafeInteger(row.revision) ||
          typeof row.key !== 'string' ||
          typeof row.state !== 'string'
        )
          storageError('INVALID_DISPLAY_RECORD')
        this.q(
          `INSERT INTO display_index VALUES(?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET rev=excluded.rev,state=excluded.state`
        ).run(name, row.id, row.key, row.sequence, row.revision, row.state)
      }
      // A supervision-only commit legitimately keeps the graph revision. Its
      // durable ordinal still advances and both exact states remain queryable.
      if (revision !== undefined && old?.sha !== doc.sha)
        this.q(
          'INSERT INTO state_history SELECT ?,coalesce(max(ordinal),0)+1,?,? FROM state_history WHERE series=?'
        ).run(name, revision, doc.id, name)
      if (old && old.doc !== doc.id) this.release(old.doc)
      this.writeGeneration++
      return { sha: doc.sha, size: bytes.length }
    })
  }
  info(name, { publicOnly = false } = {}) {
    const key = canonicalKey(name, this.platform)
    return this.withReadSnapshot(() => {
      const row = this.hasOriginColumn
        ? this.q(
          'SELECT f.doc,f.generation,f.updated,f.origin,d.sha,d.size FROM files f JOIN documents d ON d.id=f.doc WHERE f.name=?'
        ).get(key)
        : this.q(
          'SELECT f.doc,f.generation,f.updated,d.sha,d.size FROM files f JOIN documents d ON d.id=f.doc WHERE f.name=?'
        ).get(key)
      if (!row) return undefined
      if (publicOnly && this.effectiveOrigin(key, row) !== 'public') return undefined
      return row
    })
  }
  hasVirtualDirectory(prefix, { publicOnly = false } = {}) {
    const norm = canonicalKey(prefix, this.platform)
    return this.withReadSnapshot(() => {
      if (publicOnly && this.hasOriginColumn) {
        return Boolean(
          this.q("SELECT 1 FROM files WHERE origin='public' AND (parent = ? OR (parent >= ? AND parent < ?)) LIMIT 1")
            .get(norm, norm + '/', norm + '0')
        )
      }
      if (!publicOnly) {
        return Boolean(
          this.q('SELECT 1 FROM files WHERE parent = ? OR (parent >= ? AND parent < ?) LIMIT 1')
            .get(norm, norm + '/', norm + '0')
        )
      }
      for (const row of this.q('SELECT name, doc FROM files WHERE parent = ? OR (parent >= ? AND parent < ?)').iterate(norm, norm + '/', norm + '0')) {
        if (this.effectiveOrigin(row.name, row) === 'public') return true
      }
      return false
    })
  }
  listFilesWithSizes(prefix = '', { publicOnly = false } = {}) {
    const norm = prefix ? canonicalKey(prefix, this.platform) : ''
    return this.withReadSnapshot(() => {
      const originClause = publicOnly && this.hasOriginColumn ? "f.origin='public' AND " : ''
      const selectCols = this.hasOriginColumn ? 'f.name, f.doc, f.origin, d.size' : 'f.name, f.doc, d.size'
      const rows = norm
        ? this.q(
          `SELECT ${selectCols} FROM files f JOIN documents d ON d.id = f.doc
           WHERE ${originClause}(f.name = ? OR (f.name >= ? AND f.name < ?))`
        ).all(norm, norm + '/', norm + '0')
        : this.q(
          publicOnly && this.hasOriginColumn
            ? `SELECT ${selectCols} FROM files f JOIN documents d ON d.id = f.doc WHERE f.origin='public'`
            : `SELECT ${selectCols} FROM files f JOIN documents d ON d.id = f.doc`
        ).all()
      if (!publicOnly || this.hasOriginColumn) return rows
      return rows.filter((row) => this.effectiveOrigin(row.name, row) === 'public')
    })
  }
  list(directory, { publicOnly = false } = {}) {
    const root = directory === '.' ? '' : canonicalKey(directory, this.platform) + '/'
    const prefixEnd = root ? root.slice(0, -1) + '0' : null
    return this.withReadSnapshot(() => {
      if (publicOnly && this.hasOriginColumn) {
        const rows = root
          ? this.q("SELECT name FROM files WHERE origin='public' AND name>=? AND name<? ORDER BY name").iterate(root, prefixEnd)
          : this.q("SELECT name FROM files WHERE origin='public' ORDER BY name").iterate()
        return [...new Set(Array.from(rows, (row) => row.name.slice(root.length).split('/', 1)[0]))]
      }
      const rows = root
        ? this.q('SELECT name, doc FROM files WHERE name>=? AND name<? ORDER BY name').iterate(root, prefixEnd)
        : this.q('SELECT name, doc FROM files ORDER BY name').iterate()
      const names = new Set()
      for (const row of rows) {
        if (publicOnly && this.effectiveOrigin(row.name, row) !== 'public') continue
        names.add(row.name.slice(root.length).split('/', 1)[0])
      }
      return [...names]
    })
  }
  read(name, start = 0, length, metrics) {
    return this.withReadSnapshot(() => {
      const row = this.info(name)
      if (!row) storageError('ENOENT')
      return this.range(row, start, length, metrics)
    })
  }
  readFileRange(name, start = 0, end = undefined, metrics, { publicOnly = false } = {}) {
    return this.withReadSnapshot(() => {
      const info = this.info(name, { publicOnly })
      if (!info) return null
      if (start === Infinity) return Buffer.alloc(0)
      if (!Number.isSafeInteger(start) || start < 0) storageError('WORKFLOW_STORAGE_RANGE')
      if (end !== undefined && end !== Infinity && (!Number.isSafeInteger(end) || end < 0)) {
        storageError('WORKFLOW_STORAGE_RANGE')
      }
      if (start >= info.size) return Buffer.alloc(0)
      const clampedEnd = end === undefined || end === Infinity ? info.size : Math.min(info.size, end)
      const length = Math.max(0, clampedEnd - start)
      if (length === 0) return Buffer.alloc(0)
      return this.range(info, start, length, metrics)
    })
  }
  range(row, start = 0, length = row.size - start, metrics, verify = true) {
    if (
      !Number.isSafeInteger(start) ||
      !Number.isSafeInteger(length) ||
      start < 0 ||
      length < 0 ||
      start > row.size
    )
      storageError('WORKFLOW_STORAGE_RANGE')
    const end = Math.min(row.size, start + length)
    if (start === end) return Buffer.alloc(0)
    const full = verify && start === 0 && end === row.size
    return this.withReadSnapshot(() => {
      const base = this.q('SELECT max(at) AS at FROM spans WHERE doc=? AND at<=?').get(row.doc, start)?.at
      if (base === null || base === undefined) storageError('WORKFLOW_STORAGE_CONTENT_MISSING')
      const result = []
      for (const span of this.q(
        'SELECT s.at,l.entries FROM spans s JOIN layouts l ON l.id=s.layout WHERE s.doc=? AND s.at>=? AND s.at<? ORDER BY s.at'
      ).all(row.doc, base, end)) {
        const list = Buffer.from(span.entries)
        let cursor = span.at
        for (let i = 0; i < list.length && cursor < end; i += 12) {
          const id = list.readInt32LE(i),
            size = list.readUInt32LE(i + 4),
            encoded = list.readUInt32LE(i + 8)
          const low = Math.max(0, start - cursor),
            high = Math.min(size, end - cursor)
          cursor += size
          if (low >= high) continue
          let piece
          if (encoded === 2) {
            const child = this.q('SELECT id AS doc,size,sha FROM documents WHERE id=?').get(id)
            if (!child || child.size !== size) storageError('WORKFLOW_STORAGE_CONTENT_MISSING')
            piece = this.range(child, low, high - low, metrics, verify && !full)
          } else if (id < 0) {
            const image = this.q('SELECT pin,size FROM images WHERE id=?').get(-id)
            const from = Math.floor(low / 4) * 3,
              to = Math.min(image.size, Math.ceil(high / 4) * 3)
            let fd = openNoFollow(
              path.join(this.directory, 'media-pins', image.pin),
              fs.constants.O_RDONLY
            )
            try {
              const stat = fs.fstatSync(fd, { bigint: true }),
                signature = [stat.dev, stat.ino, stat.size, stat.ctimeNs, stat.mtimeNs].join(':')
              if (this.verifiedPins.get(image.pin) !== signature) {
                if (sha256(fs.readFileSync(fd)) !== image.pin)
                  storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
                this.verifiedPins.set(image.pin, signature)
                if (metrics) metrics.verifiedBytes = (metrics.verifiedBytes ?? 0) + Number(stat.size)
              }
              const info = fs.fstatSync(fd),
                bytes = Buffer.alloc(to - from)
              if (!info.isFile() || info.size !== image.size) {
                storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
              }
              let readOffset = 0
              while (readOffset < bytes.length) {
                const n = fs.readSync(fd, bytes, readOffset, bytes.length - readOffset, from + readOffset)
                if (n === 0) storageError('WORKFLOW_STORAGE_PIN_CONTENT_CHANGED')
                readOffset += n
              }
              piece = Buffer.from(bytes.toString('base64').slice(low % 4, (low % 4) + high - low))
              if (metrics) metrics.decodedBytes += bytes.length
            } finally {
              const cur = fd
              fd = null
              fs.closeSync(cur)
            }
          } else {
            const blob = this.q('SELECT codec,data,hash FROM chunks WHERE id=?').get(id)
            if (!blob) storageError('WORKFLOW_STORAGE_CONTENT_MISSING')
            const raw = blob.codec ? zstdDecompressSync(blob.data) : Buffer.from(blob.data)
            if (verify && !full && !Buffer.from(blob.hash).equals(Buffer.from(this.contentHash(raw), 'hex')))
              storageError('WORKFLOW_STORAGE_CONTENT_CHANGED')
            if (metrics) metrics.decodedBytes += raw.length
            piece = encoded ? Buffer.from(raw.toString('base64').slice(low, high)) : raw.subarray(low, high)
          }
          result.push(piece)
        }
      }
      const data = Buffer.concat(result)
      if (data.length !== end - start || (full && this.contentHash(data) !== row.sha))
        storageError('WORKFLOW_STORAGE_CONTENT_CHANGED')
      return data
    })
  }
  releaseUnreferencedLayouts(layouts) {
    for (const { layout } of layouts) {
      if (this.q('SELECT 1 FROM spans WHERE layout=? LIMIT 1').get(layout)) continue
      const chunks = this.q('SELECT chunk FROM members WHERE layout=?').all(layout)
      const children = this.q('SELECT child FROM nested WHERE layout=?').all(layout)
      this.q('DELETE FROM layouts WHERE id=?').run(layout)
      for (const { child } of children) this.release(child)
      for (const { chunk } of chunks)
        this.q('DELETE FROM chunks WHERE id=? AND NOT EXISTS(SELECT 1 FROM members WHERE chunk=?)').run(
          chunk,
          chunk
        )
    }
  }
  release(doc) {
    if (
      this.q('SELECT 1 FROM nested WHERE child=? LIMIT 1').get(doc) ||
      this.q('SELECT 1 FROM stream_parts WHERE doc=? LIMIT 1').get(doc) ||
      this.q('SELECT 1 FROM files WHERE doc=? LIMIT 1').get(doc) ||
      this.q('SELECT 1 FROM state_history WHERE doc=? LIMIT 1').get(doc)
    )
      return
    const layouts = this.q('SELECT DISTINCT layout FROM spans WHERE doc=?').all(doc)
    this.q('DELETE FROM documents WHERE id=?').run(doc)
    this.releaseUnreferencedLayouts(layouts)
  }
  appendStream(name, offset, bytes) {
    name = canonicalKey(name, this.platform)
    return this.transaction(() => {
      const inserted = this.q('INSERT OR IGNORE INTO streams VALUES(?,0)').run(name)
      const current = this.q('SELECT size FROM streams WHERE name=?').get(name)
      if (current.size !== offset) storageError('WORKFLOW_STREAM_OFFSET_CONFLICT')
      this.#recordPosixLiteralKeysIfNeeded(name)
      if (!bytes.length) {
        if (inserted.changes > 0) this.writeGeneration++
        return
      }
      const doc = this.intern(bytes)
      this.q('INSERT INTO stream_parts VALUES(?,?,?)').run(name, offset, doc.id)
      this.q('UPDATE streams SET size=? WHERE name=?').run(offset + bytes.length, name)
      this.writeGeneration++
    })
  }
  readStream(name, start = 0, length) {
    name = canonicalKey(name, this.platform)
    return this.withReadSnapshot(() => {
      const size = this.q('SELECT size FROM streams WHERE name=?').get(name)?.size ?? 0
      const end = Math.min(size, start + (length ?? size))
      if (start >= end) return Buffer.alloc(0)
      const base = this.q('SELECT max(at) AS at FROM stream_parts WHERE name=? AND at<=?').get(name, start).at
      const pieces = []
      for (const row of this.q(
        'SELECT p.at,p.doc,d.size,d.sha FROM stream_parts p JOIN documents d ON d.id=p.doc WHERE p.name=? AND p.at>=? AND p.at<? ORDER BY p.at'
      ).iterate(name, base, end)) {
        const lo = Math.max(0, start - row.at),
          hi = Math.min(row.size, end - row.at)
        pieces.push(this.range(row, lo, hi - lo))
      }
      return Buffer.concat(pieces)
    })
  }
  remove(name, { publicOnly = false } = {}) {
    name = canonicalKey(name, this.platform)
    this.transaction(() => {
      const row = this.info(name, { publicOnly })
      if (row) {
        this.q('DELETE FROM files WHERE name=?').run(name)
        this.release(row.doc)
        this.writeGeneration++
      }
    })
  }
  close() {
    this._dataVersionStmt = null
    this.db.close()
  }
}
