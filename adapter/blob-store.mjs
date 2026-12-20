// SPDX-License-Identifier: GPL-3.0-only
/**
 * Pi Host Protocol v1 BlobStore implementation.
 *
 * Anchored at config.directory and works seamlessly over BOTH:
 * - workflow.sqlite (via workflow-io.mjs / WorkflowDatabase)
 * - POSIX private files mode (O_NOFOLLOW, 0o600/0o700, atomic temp+fsync+rename,
 *   symlink-escape rejection via realpathSync)
 */
import { openNoFollow, syncDirectory as syncDir, atomicRename, isWindowsDevice, ordinaryPath, publishExclusiveFile, relativeWithin } from '../platform/fs.mjs'
import { acquireFileLease, isFileLeaseHeldByLiveOwner } from '../platform/lease.mjs'
import {
  assertBlobsTxEpochClean,
  beginBlobsTxEpoch,
  blobsTxEpochEquals,
  checkActiveLedgerBlobsLock,
  createPendingLeaseRegistry,
  endBlobsTxEpoch,
  getActiveLedgerBlobsLockState,
  isReservedLedgerFile,
  ledgerDirKey,
  markBlobsTxEpochRollbackFailed,
  readBlobsTxEpoch,
  rollbackStrandedBeginEpoch,
} from '../platform/store.mjs'
import { AsyncLocalStorage } from 'node:async_hooks'
import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import {
  hasStored,
  isReservedPhysicalStorageKey,
  namesStored,
  readStored,
  statStored,
  storePathKey,
  unlinkStored,
  workflowLocation,
  writeStored,
} from './workflow-io.mjs'
import { storageError } from './workflow-database.mjs'

const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8')
const filesTxAsyncStorage = new AsyncLocalStorage()
const activeFilesTxOwners = new Map()
const PIN_DIR_NAME_RE = /^\.blobs-tx\.pins-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const PIN_FILE_NAME_RE = /^pin-\d+$/

function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

function isOutsideRoot(rel) {
  return rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)
}

function normalizeKey(raw, { allowEmpty = false, normalizeBackslash = process.platform === 'win32' } = {}) {
  if (typeof raw !== 'string') storageError('BLOB_KEY_INVALID')
  const normalized = normalizeBackslash ? raw.replaceAll('\\', '/') : raw
  const trimmed = normalized.replace(/^\/+|\/+$/g, '')
  if (!trimmed) {
    if (allowEmpty) return ''
    storageError('BLOB_KEY_INVALID')
  }
  const parts = trimmed.split('/')
  for (const part of parts) {
    if (!part || isWindowsDevice(part) || part.includes(':') || part === '.' || part === '..' || part.includes('\0')) {
      storageError('BLOB_KEY_ESCAPE')
    }
  }
  return parts.join('/')
}

function ensurePrivateDirectoryChain(rootDir, targetDir, createdDirs = null) {
  fs.mkdirSync(rootDir, { recursive: true, mode: 0o700 })
  const rootReal = fs.realpathSync(rootDir)
  const rel = path.relative(rootDir, targetDir)
  if (isOutsideRoot(rel)) storageError('BLOB_KEY_ESCAPE')
  let cursor = rootDir
  let realCursor = rootReal
  for (const segment of rel ? rel.split(path.sep) : []) {
    cursor = path.join(cursor, segment)
    let st = fs.lstatSync(cursor, { throwIfNoEntry: false })
    if (!st) {
      let created = false
      try {
        fs.mkdirSync(cursor, { mode: 0o700 })
        created = true
      } catch (error) {
        if (error.code !== 'EEXIST') throw error
      }
      if (created) {
        createdDirs?.push(cursor)
        syncDir(path.dirname(cursor))
      }
      st = fs.lstatSync(cursor, { throwIfNoEntry: false })
      if (!st) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    const nextReal = fs.realpathSync(cursor)
    const expectedNext = path.join(realCursor, segment)
    if (nextReal !== expectedNext) {
      const sameParent = path.dirname(nextReal) === realCursor
      const stNext = sameParent ? fs.lstatSync(nextReal, { throwIfNoEntry: false, bigint: true }) : null
      const stCur = sameParent ? fs.lstatSync(cursor, { throwIfNoEntry: false, bigint: true }) : null
      const sameInode = Boolean(stNext && stCur && stNext.dev === stCur.dev && stNext.ino === stCur.ino)
      if (!sameInode || exclusivePublishLockKey(path.basename(nextReal)) !== exclusivePublishLockKey(segment)) {
        storageError('BLOB_KEY_ESCAPE')
      }
    }
    realCursor = nextReal
  }
  return rootReal
}

function verifyNoSymlinkEscape(rootDir, fullPath, { allowMissingLeaf = false, allowRegularFileAncestor = false, db = null, retryTombstonedAncestors = false } = {}) {
  const rootReal = fs.existsSync(rootDir) ? fs.realpathSync(rootDir) : path.resolve(rootDir)
  const rel = path.relative(rootDir, fullPath)
  if (isOutsideRoot(rel)) storageError('BLOB_KEY_ESCAPE')
  if (!rel) return rootReal
  const segments = rel.split(path.sep)
  let cursor = rootDir
  for (let i = 0; i < segments.length; i++) {
    cursor = path.join(cursor, segments[i])
    const isLeaf = i === segments.length - 1
    let st = fs.lstatSync(cursor, { throwIfNoEntry: false })
    if (!st) {
      if (allowMissingLeaf) return rootReal
      return rootReal
    }
    if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (!isLeaf && !st.isDirectory()) {
      if (allowRegularFileAncestor && st.isFile()) {
        return rootReal
      }
      if (db && st.isFile()) {
        const ancestorRel = segments.slice(0, i + 1).join('/')
        if (db.isPendingPhysicalDelete?.(ancestorRel)) {
          return rootReal
        }
        if (db.isTombstoned?.(ancestorRel)) {
          if (retryTombstonedAncestors) {
            try {
              unlinkPhysicalRegularFileIfPresent(rootDir, cursor, ancestorRel, false)
            } catch {
              storageError('ENOTDIR')
            }
            st = fs.lstatSync(cursor, { throwIfNoEntry: false })
            if (!st) return rootReal
            if (!st.isDirectory()) storageError('ENOTDIR')
          } else {
            return rootReal
          }
        }
      }
      if (!st.isDirectory()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    const real = fs.realpathSync(cursor)
    const expectedPrefix = rootReal + path.sep
    if (real !== rootReal && !real.startsWith(expectedPrefix)) {
      storageError('BLOB_KEY_ESCAPE')
    }
  }
  return rootReal
}

function openPinnedReadFd(fullPath) {
  let fd = openNoFollow(fullPath, fs.constants.O_RDONLY)
  try {
    const stat = fs.fstatSync(fd)
    if (!stat.isFile()) {
      storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    const owned = fd
    fd = null
    return { fd: owned, stat }
  } finally {
    if (fd !== null) {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
  }
}

function acquireExclusivePublishLease(lockPath, timeoutMs = 5000, pendingLeases = null) {
  pendingLeases?.drain?.(lockPath)
  const deadline = Date.now() + timeoutMs
  const waitBuf = new Int32Array(new SharedArrayBuffer(4))
  for (let attempt = 0; ; attempt++) {
    try {
      return acquireFileLease(lockPath, {
        busy: 'EBUSY',
        invalid: 'LOCK_OWNERSHIP_CHANGED',
        unavailable: 'DIRECT_EXECUTION_LEASE_UNAVAILABLE',
      })
    } catch (err) {
      if (err?.code !== 'EBUSY') throw err
      if (Date.now() >= deadline) {
        throw Object.assign(new Error(`EBUSY: exclusive blob publish lock busy: ${lockPath}`), { code: 'EBUSY' })
      }
      Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
    }
  }
}

export function exclusivePublishLockKey(nameOrRelPath) {
  return String(nameOrRelPath).replaceAll('\\', '/').normalize('NFC').toLowerCase()
}

export function exclusivePublishLockPath(fullPath, rootDir = null) {
  if (rootDir) {
    const rel = path.relative(rootDir, fullPath)
    if (rel && !isOutsideRoot(rel)) {
      const folded = exclusivePublishLockKey(rel.split(path.sep).join('/'))
      return path.join(
        rootDir,
        `.exclusive-publish-${sha256Hex(Buffer.from(folded, 'utf8')).slice(0, 16)}.lock`,
      )
    }
  }
  const folded = exclusivePublishLockKey(path.basename(fullPath))
  return path.join(
    path.dirname(fullPath),
    `.exclusive-publish-${sha256Hex(Buffer.from(folded, 'utf8')).slice(0, 16)}.lock`,
  )
}

function unlinkPhysicalRegularFileIfPresent(
  rootDir,
  fullPath,
  normKey,
  isFilesMode = false,
  { projectRoot = null, onUnlinked = null, platform = process.platform } = {},
) {
  const reservedOpts = { platform, normalizeBackslash: platform === 'win32' }
  if (!normKey || isReservedPhysicalStorageKey(normKey, reservedOpts) || (isFilesMode && isReservedLedgerFile(rootDir, normKey, projectRoot, platform))) {
    storageError('WORKFLOW_STORAGE_RESERVED_PATH')
  }
  verifyNoSymlinkEscape(rootDir, fullPath, { allowMissingLeaf: true })
  let st
  try {
    st = fs.lstatSync(fullPath, { throwIfNoEntry: false })
  } catch (error) {
    if (error.code === 'ENOTDIR') return false
    throw error
  }
  if (!st) return false
  if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  if (!st.isFile()) return false
  try {
    fs.unlinkSync(fullPath)
    onUnlinked?.()
    syncDir(path.dirname(fullPath))
    return true
  } catch (error) {
    if (error.code === 'ENOENT') return false
    throw error
  }
}

function writeAtomicPosixFile(
  rootDir,
  fullPath,
  buf,
  { exclusive = false, mode = 0o600, exactMode = false, createdDirs = null, onPublished = null, pendingLeases = null } = {},
) {
  const parent = path.dirname(fullPath)
  ensurePrivateDirectoryChain(rootDir, parent, createdDirs)
  const existing = fs.lstatSync(fullPath, { throwIfNoEntry: false })
  if (existing) {
    if (existing.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (existing.isDirectory()) storageError('EISDIR')
    if (!existing.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (exclusive) {
      const error = Object.assign(new Error(`EEXIST: blob already exists: ${fullPath}`), { code: 'EEXIST' })
      throw error
    }
  }
  const desiredMode = exactMode ? (mode & 0o7777) : (mode & 0o777)
  const tmp = path.join(parent, `.tmp-${process.pid}-${randomUUID()}`)
  // Always open staged file at 0o600 when exactMode is requested and apply exact
  // permissions via fchmodSync AFTER writing bytes and BEFORE fsyncSync — never
  // mutating process-wide process.umask() (worker-thread safe) AND preserving full
  // POSIX special mode bits (0o2755, 0o1755, 0o4755, etc.)!
  let fd = openNoFollow(
    tmp,
    fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY,
    exactMode ? 0o600 : desiredMode,
  )
  let tmpRemoved = false
  let stagedIdentity = null
  try {
    try {
      fs.writeFileSync(fd, buf)
      if (exactMode && process.platform !== 'win32') {
        try {
          fs.fchmodSync(fd, desiredMode)
        } catch (chmodErr) {
          if (['ENOTSUP', 'ENOSYS', 'EOPNOTSUPP'].includes(chmodErr?.code)) {
            fs.chmodSync(tmp, desiredMode)
          } else {
            throw chmodErr
          }
        }
      }
      fs.fsyncSync(fd)
      const st = fs.fstatSync(fd, { bigint: true })
      stagedIdentity = { dev: st.dev, ino: st.ino }
    } finally {
      const cur = fd
      fd = null
      fs.closeSync(cur)
    }
    // Unify ALL POSIX publishes (both exclusive publish AND ordinary replace)
    // under the same case-folded per-key lease so case-folded aliases on case-insensitive
    // volumes serialize cleanly and never bypass exclusive-create semantics.
    const lockPath = exclusivePublishLockPath(fullPath, rootDir)
    const lease = acquireExclusivePublishLease(lockPath, 5000, pendingLeases)
    try {
      lease.check()
      verifyNoSymlinkEscape(rootDir, fullPath, { allowMissingLeaf: true })
      const current = fs.lstatSync(fullPath, { throwIfNoEntry: false })
      if (current) {
        if (current.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (current.isDirectory()) storageError('EISDIR')
        if (!current.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (exclusive) {
          throw Object.assign(new Error(`EEXIST: blob already exists: ${fullPath}`), { code: 'EEXIST' })
        }
      }
      if (exclusive) {
        // Kernel-atomic non-replacing exclusive publish: Tier 1 linkSync, Tier 2
        // renameat2(RENAME_NOREPLACE) / renamex_np(RENAME_EXCL), Tier 3 fail closed
        // with ENOTSUP. NEVER uses replace-existing renameSync!
        try {
          publishExclusiveFile(tmp, fullPath, {
            onPublished: () => {
              onPublished?.(stagedIdentity)
            },
          })
          tmpRemoved = true
        } catch (pubError) {
          if (pubError.code === 'EEXIST') {
            throw Object.assign(new Error(`EEXIST: blob already exists: ${fullPath}`), { code: 'EEXIST' })
          }
          throw pubError
        }
        return
      }
      lease.check()
      atomicRename(tmp, fullPath)
      tmpRemoved = true
      onPublished?.(stagedIdentity)
      syncDir(parent)
    } finally {
      try {
        lease.release()
      } catch (releaseError) {
        pendingLeases?.record?.(lockPath, lease)
        throw releaseError
      }
    }
  } finally {
    if (fd !== null) {
      const cur = fd
      fd = null
      try { fs.closeSync(cur) } catch {}
    }
    if (!tmpRemoved) {
      try { fs.unlinkSync(tmp) } catch {}
    }
  }
}

function restoreHardLinkAtomic(rootDir, sourcePath, destPath, { pendingLeases = null } = {}) {
  const parent = path.dirname(destPath)
  ensurePrivateDirectoryChain(rootDir, parent, null)
  const tmpLink = path.join(parent, `.tmp-link-${process.pid}-${randomUUID()}`)
  let renamed = false
  let linkCreated = false
  try {
    fs.linkSync(sourcePath, tmpLink)
    linkCreated = true
    const lockPath = exclusivePublishLockPath(destPath, rootDir)
    const lease = acquireExclusivePublishLease(lockPath, 5000, pendingLeases)
    try {
      lease.check()
      verifyNoSymlinkEscape(rootDir, destPath, { allowMissingLeaf: true })
      const current = fs.lstatSync(destPath, { throwIfNoEntry: false })
      if (current) {
        if (current.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (current.isDirectory()) storageError('EISDIR')
        if (!current.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      }
      atomicRename(tmpLink, destPath)
      renamed = true
      syncDir(parent)
    } finally {
      try {
        lease.release()
      } catch (releaseError) {
        pendingLeases?.record?.(lockPath, lease)
        throw releaseError
      }
    }
  } finally {
    if (linkCreated && !renamed) {
      try { fs.unlinkSync(tmpLink) } catch {}
    }
  }
}

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER)

function jsonSafeStatInt(value) {
  if (value === undefined || value === null) return undefined
  if (typeof value === 'bigint') {
    return value >= -MAX_SAFE_BIGINT && value <= MAX_SAFE_BIGINT ? Number(value) : value.toString()
  }
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) ? value : String(value)
  }
  return value
}

function isHiddenPhysicalInDb(db, name) {
  return Boolean(db?.isPendingPhysicalDelete?.(name) || db?.isTombstoned?.(name))
}

function normalizeStat(raw) {
  if (!raw) return null
  const isDir = typeof raw.isDirectory === 'function' ? raw.isDirectory() : Boolean(raw.isDirectory)
  const isSym = typeof raw.isSymbolicLink === 'function' ? raw.isSymbolicLink() : Boolean(raw.isSymbolicLink)
  return {
    size: Number(raw.size ?? 0),
    mtimeMs: raw.mtimeMs !== undefined ? Number(raw.mtimeMs) : undefined,
    mtimeNs: jsonSafeStatInt(raw.mtimeNs),
    ctimeNs: jsonSafeStatInt(raw.ctimeNs),
    dev: jsonSafeStatInt(raw.dev),
    ino: jsonSafeStatInt(raw.ino),
    nlink: raw.nlink !== undefined ? Number(raw.nlink) : 1,
    isDirectory: isDir,
    isSymbolicLink: isSym,
  }
}

function flipAsciiCase(str) {
  let out = ''
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i)
    if (code >= 65 && code <= 90) out += String.fromCharCode(code + 32)
    else if (code >= 97 && code <= 122) out += String.fromCharCode(code - 32)
    else out += str[i]
  }
  return out
}

function toAsciiLower(str) {
  let out = ''
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i)
    out += (code >= 65 && code <= 90) ? String.fromCharCode(code + 32) : str[i]
  }
  return out
}

function toAsciiUpper(str) {
  let out = ''
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i)
    out += (code >= 97 && code <= 122) ? String.fromCharCode(code - 32) : str[i]
  }
  return out
}

export class PiBlobStore {
  #rootDir
  #projectRoot
  #ownerToken = null
  #platform = process.platform
  #assertOpen = null
  #readOnly = false
  #explicitFilesMode = false
  #storage
  #filesTxStack = []
  #filesTxLease = null
  #filesTxLeaseDepth = 0
  #filesTxOwnerKey = null
  #filesTxEpochToken = null
  #filesTxStrandedEpochToken = null
  #filesTxRollbackFailed = false
  #pendingLeases = null
  #filesTxDirCaseCache = null
  #filesTxDirUnicodeCache = null
  #filesReadFenceDepth = 0

  constructor(config, storage = null) {
    const dir = typeof config === 'string' ? config : config?.directory
    if (typeof dir !== 'string' || !dir.trim()) storageError('BLOB_ROOT_REQUIRED')
    this.#platform = (typeof config === 'object' && config !== null && typeof config.platform === 'string')
      ? config.platform
      : process.platform
    const resolveConfigured = raw => {
      if (this.#platform === 'win32' && (process.platform === 'win32' || !raw.startsWith('/'))) {
        return ordinaryPath(path.win32.resolve(ordinaryPath(raw, 'win32')), 'win32')
      }
      return path.resolve(raw)
    }
    this.#rootDir = resolveConfigured(dir)
    const rawRoot = typeof config === 'object' && config !== null
      ? (config.storageRoot ?? config.projectRoot ?? null)
      : null
    this.#projectRoot = typeof rawRoot === 'string' && rawRoot.trim() ? resolveConfigured(rawRoot) : null
    this.#ownerToken = (typeof config === 'object' && config !== null && config.ownerToken !== undefined)
      ? config.ownerToken
      : null
    this.#assertOpen = (typeof config === 'object' && config !== null && typeof config.assertOpen === 'function')
      ? config.assertOpen
      : null
    this.#storage = storage ?? null
    this.#readOnly = Boolean(
      (typeof config === 'object' && config !== null && config.readOnly)
      || this.#storage?.readOnly
      || this.#storage?.db?.readOnly
    )
    this.#explicitFilesMode = Boolean(
      typeof config === 'object' && config !== null && config.filesMode && !this.#storage
    )
    this.#pendingLeases = (typeof config === 'object' && config !== null && config.pendingLeaseReleases)
      ? config.pendingLeaseReleases
      : createPendingLeaseRegistry()
  }

  #isReadOnly(db = null) {
    return Boolean(this.#readOnly || db?.readOnly)
  }

  get directory() {
    return this.#rootDir
  }

  #assertFilesTxFence(explicitFrame = null) {
    this.#assertOpen?.()
    if (this.#filesTxRollbackFailed) {
      storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
    }
    let sawClosed = false
    for (let f = explicitFrame; f; f = f.parent) {
      if (f.store === this) {
        if (f.poisoned) storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
        if (f.aborted) storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
        if (!f.active) sawClosed = true
      }
    }
    for (let frame = filesTxAsyncStorage.getStore(); frame; frame = frame.parent) {
      if (frame.store === this) {
        if (frame.poisoned) storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
        if (frame.aborted) storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
        if (!frame.active) sawClosed = true
      }
    }
    if (sawClosed) storageError('WORKFLOW_STORAGE_TRANSACTION_CLOSED')
  }

  #activeFilesTxFrame() {
    this.#assertFilesTxFence()
    return this.#filesTxStack.length ? this.#filesTxStack[this.#filesTxStack.length - 1] : null
  }

  #canonicalRootKey() {
    return ledgerDirKey(this.#rootDir, this.#platform)
  }

  #blobsTxLockPath() {
    return path.join(this.#rootDir, '.blobs-tx.lock')
  }

  #drainPendingTxLeaseRelease() {
    this.#pendingLeases.drain(this.#blobsTxLockPath())
  }

  hasPendingLeaseRelease() {
    return this.#pendingLeases.has()
  }

  close() {
    this.#pendingLeases.drainAll()
  }

  #acquireFilesTxLease({ createRoot = true } = {}) {
    if (this.#filesTxLeaseDepth > 0) {
      this.#filesTxLease.check()
      this.#filesTxLeaseDepth++
      return
    }
    this.#drainPendingTxLeaseRelease()
    if (createRoot) {
      fs.mkdirSync(this.#rootDir, { recursive: true, mode: 0o700 })
    }
    const rootStat = fs.lstatSync(this.#rootDir)
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
      storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    const rootKey = this.#canonicalRootKey()
    const currentOwner = activeFilesTxOwners.get(rootKey)
    if (currentOwner && currentOwner !== this) {
      throw Object.assign(
        new Error(`EBUSY: files-mode blob transaction lease held for '${this.#rootDir}'`),
        { code: 'EBUSY' },
      )
    }
    if (getActiveLedgerBlobsLockState(this.#rootDir, this.#ownerToken, this.#platform) !== 'none') {
      throw Object.assign(
        new Error(`EBUSY: files-mode ledger commit holds blob lease for '${this.#rootDir}'`),
        { code: 'EBUSY' },
      )
    }
    const lockPath = this.#blobsTxLockPath()
    const lease = acquireExclusivePublishLease(lockPath, 5000, this.#pendingLeases)
    activeFilesTxOwners.set(rootKey, this)
    try {
      // Fail closed on any stranded odd `.blobs-tx.epoch` (crash or failed
      // rollback) for BOTH writable readers AND writable mutators.
      assertBlobsTxEpochClean(this.#rootDir)
      if (createRoot && !this.#readOnly) {
        this.#sweepStalePinDirs()
      }
    } catch (error) {
      let released = false
      try {
        lease.release()
        released = true
      } catch {
        this.#pendingLeases.record(lockPath, lease, {
          onReleased: () => {
            if (activeFilesTxOwners.get(rootKey) === this) {
              activeFilesTxOwners.delete(rootKey)
            }
          },
        })
      }
      if (released && activeFilesTxOwners.get(rootKey) === this) {
        activeFilesTxOwners.delete(rootKey)
      }
      throw error
    }
    this.#filesTxLease = lease
    this.#filesTxLeaseDepth = 1
    this.#filesTxOwnerKey = rootKey
    this.#filesTxEpochToken = null
    this.#filesTxStrandedEpochToken = null
    this.#filesTxRollbackFailed = false
    this.#filesTxDirCaseCache = new Map()
    this.#filesTxDirUnicodeCache = new Map()
  }

  #ensureFilesTxEpochStarted() {
    if (this.#filesTxStrandedEpochToken) {
      rollbackStrandedBeginEpoch(this.#rootDir, this.#filesTxStrandedEpochToken, this.#filesTxLease)
      this.#filesTxStrandedEpochToken = null
    }
    if (!this.#filesTxEpochToken) {
      try {
        this.#filesTxEpochToken = beginBlobsTxEpoch(this.#rootDir, this.#filesTxLease)
      } catch (error) {
        if (error?.strandedEpochToken) {
          this.#filesTxStrandedEpochToken = error.strandedEpochToken
        }
        throw error
      }
    }
  }

  #releaseFilesTxLease({ hasPriorError = false } = {}) {
    if (this.#filesTxLeaseDepth <= 0) return
    this.#filesTxLeaseDepth--
    if (this.#filesTxLeaseDepth > 0) return
    const lease = this.#filesTxLease
    const ownerKey = this.#filesTxOwnerKey
    const epochToken = this.#filesTxEpochToken
    const strandedEpochToken = this.#filesTxStrandedEpochToken
    const rollbackFailed = this.#filesTxRollbackFailed
    const lockPath = this.#blobsTxLockPath()
    const clearOwner = () => {
      if (ownerKey && activeFilesTxOwners.get(ownerKey) === this) {
        activeFilesTxOwners.delete(ownerKey)
      }
    }
    this.#filesTxLease = null
    this.#filesTxOwnerKey = null
    this.#filesTxEpochToken = null
    this.#filesTxStrandedEpochToken = null
    this.#filesTxRollbackFailed = false
    this.#filesTxDirCaseCache = null
    this.#filesTxDirUnicodeCache = null
    let holdLeaseForEpochRetry = false
    try {
      if (strandedEpochToken) {
        if (!hasPriorError) {
          try {
            rollbackStrandedBeginEpoch(this.#rootDir, strandedEpochToken, lease)
          } catch (rollbackError) {
            if (lease) {
              holdLeaseForEpochRetry = true
              this.#pendingLeases.record(lockPath, lease, {
                beforeRelease: () => rollbackStrandedBeginEpoch(this.#rootDir, strandedEpochToken, lease),
                onReleased: clearOwner,
              })
            }
            throw rollbackError
          }
        } else if (lease) {
          holdLeaseForEpochRetry = true
          this.#pendingLeases.record(lockPath, lease, {
            beforeRelease: () => rollbackStrandedBeginEpoch(this.#rootDir, strandedEpochToken, lease),
            onReleased: clearOwner,
          })
        }
      } else if (epochToken) {
        if (rollbackFailed) {
          // NEVER advance `.blobs-tx.epoch` to an EVEN sequence number when
          // rollback failed! Keep `seq` ODD so all readers and subsequent
          // writers fail closed instead of certifying uncommitted draft bytes.
          try {
            markBlobsTxEpochRollbackFailed(this.#rootDir, epochToken, lease)
          } catch {}
        } else {
          try {
            endBlobsTxEpoch(this.#rootDir, epochToken, lease)
          } catch (epochError) {
            if (lease) {
              // Keep `.blobs-tx.lock` held until publishing the EVEN epoch succeeds
              // so no reader/writer falsely sees a stranded odd epoch!
              holdLeaseForEpochRetry = true
              this.#pendingLeases.record(lockPath, lease, {
                beforeRelease: () => endBlobsTxEpoch(this.#rootDir, epochToken, lease),
                onReleased: clearOwner,
              })
            }
            if (!hasPriorError) throw epochError
          }
        }
      }
    } finally {
      if (!holdLeaseForEpochRetry) {
        let releaseSucceeded = false
        try {
          if (lease) {
            lease.release()
          }
          releaseSucceeded = true
        } catch (releaseError) {
          if (lease) {
            this.#pendingLeases.record(lockPath, lease, { onReleased: clearOwner })
          }
          throw releaseError
        } finally {
          if (releaseSucceeded) {
            clearOwner()
          }
        }
      }
    }
  }

  #runFilesSeqlockRead(rootKey, ownerSentinel, fn) {
    // Lock-free filesystem Seqlock using `.blobs-tx.epoch` + `.blobs-tx.lock.owner`
    // + same-process owner check. Any concurrent writer (commit OR rollback!)
    // advances the epoch odd -> even so ABA dirty reads are mathematically
    // impossible, and read-only operations NEVER create `.blobs-tx.lock`.
    const MAX_SEQLOCK_ATTEMPTS = 8
    const lockPath = this.#blobsTxLockPath()
    const hasLiveWriter = () => Boolean(
      activeFilesTxOwners.get(rootKey)
      || getActiveLedgerBlobsLockState(this.#rootDir, this.#ownerToken, this.#platform) === 'other_owner'
      || isFileLeaseHeldByLiveOwner(lockPath)
    )
    const isSentinelBlockingForNullEpoch = () => {
      const st = fs.lstatSync(ownerSentinel, { throwIfNoEntry: false })
      if (!st) return false
      if (isFileLeaseHeldByLiveOwner(lockPath)) return true
      if (st.isSymbolicLink() || !st.isFile() || st.size > 4096) return true
      let fd
      try {
        fd = openNoFollow(ownerSentinel, fs.constants.O_RDONLY)
      } catch (error) {
        if (error?.code === 'ENOENT') return false
        if (error?.code === 'ELOOP') return true
        throw error
      }
      let raw
      try {
        raw = fs.readFileSync(fd, 'utf8')
      } finally {
        fs.closeSync(fd)
      }
      let parsed
      try {
        parsed = JSON.parse(raw)
      } catch {
        return true
      }
      const validOwnerSchema = Boolean(
        parsed
        && typeof parsed === 'object'
        && !Array.isArray(parsed)
        && typeof parsed.token === 'string'
        && parsed.token.length > 0
        && Number.isSafeInteger(parsed.pid)
        && parsed.pid >= 1
        && typeof parsed.host === 'string'
        && parsed.host.length > 0
      )
      return !validOwnerSchema
    }
    const isWriterBlocking = epoch => {
      if (
        activeFilesTxOwners.get(rootKey)
        || getActiveLedgerBlobsLockState(this.#rootDir, this.#ownerToken, this.#platform) === 'other_owner'
      ) {
        return true
      }
      // On an already-committed EVEN epoch, only a LIVE writer blocks reads;
      // a dead writer's surviving `.blobs-tx.lock.owner` sentinel must NOT block
      // read-only access to committed bytes.
      if (epoch !== null && epoch.seq % 2 === 0) {
        return isFileLeaseHeldByLiveOwner(lockPath)
      }
      return isSentinelBlockingForNullEpoch()
    }
    const assertNotStrandedOddEpoch = epoch => {
      if (epoch === null || epoch.seq % 2 === 0) return
      if (epoch.state === 'rollback_failed') {
        throw Object.assign(
          new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: rollback failed at blobs tx epoch seq=${epoch.seq} in '${this.#rootDir}'`),
          { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', epoch },
        )
      }
      if (!hasLiveWriter()) {
        const confirm = readBlobsTxEpoch(this.#rootDir)
        if (confirm !== null && confirm.seq % 2 !== 0 && blobsTxEpochEquals(epoch, confirm)) {
          throw Object.assign(
            new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: stranded odd blobs tx epoch seq=${confirm.seq} in '${this.#rootDir}'`),
            { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', epoch: confirm },
          )
        }
      }
    }
    let waitBuf = null
    for (let attempt = 0; attempt < MAX_SEQLOCK_ATTEMPTS; attempt++) {
      if (attempt > 0) {
        waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
        Atomics.wait(waitBuf, 0, 0, Math.min(25, 5 * attempt))
      }
      const epochBefore = readBlobsTxEpoch(this.#rootDir)
      assertNotStrandedOddEpoch(epochBefore)
      if (
        (epochBefore !== null && epochBefore.seq % 2 !== 0)
        || isWriterBlocking(epochBefore)
      ) {
        continue
      }
      let result
      let readError
      let hasReadError = false
      this.#filesReadFenceDepth++
      try {
        result = fn()
      } catch (err) {
        readError = err
        hasReadError = true
      } finally {
        this.#filesReadFenceDepth--
      }
      const epochAfter = readBlobsTxEpoch(this.#rootDir)
      const consistent = (
        blobsTxEpochEquals(epochBefore, epochAfter)
        && (epochAfter === null || epochAfter.seq % 2 === 0)
        && !isWriterBlocking(epochAfter)
      )
      if (!consistent) {
        assertNotStrandedOddEpoch(epochAfter)
        continue
      }
      if (hasReadError) throw readError
      return result
    }
    assertNotStrandedOddEpoch(readBlobsTxEpoch(this.#rootDir))
    throw Object.assign(
      new Error(`EBUSY: files-mode blob transaction active or raced during read for '${this.#rootDir}'`),
      { code: 'EBUSY' },
    )
  }

  #withFilesReadFence(db, fn, onMissingRoot = null) {
    if (db || this.#filesTxLeaseDepth > 0 || this.#filesReadFenceDepth > 0) return fn()
    this.#drainPendingTxLeaseRelease()
    const ledgerLockState = getActiveLedgerBlobsLockState(this.#rootDir, this.#ownerToken, this.#platform)
    if (ledgerLockState === 'same_owner') {
      checkActiveLedgerBlobsLock(this.#rootDir, this.#ownerToken, this.#platform)
      this.#filesReadFenceDepth++
      try {
        return fn()
      } finally {
        this.#filesReadFenceDepth--
      }
    }
    if (ledgerLockState === 'other_owner') {
      throw Object.assign(
        new Error(`EBUSY: files-mode ledger commit active for '${this.#rootDir}'`),
        { code: 'EBUSY' },
      )
    }
    const MAX_MISSING_ROOT_RETRIES = 8
    for (let missingAttempt = 0; missingAttempt < MAX_MISSING_ROOT_RETRIES; missingAttempt++) {
      const rootKey = this.#canonicalRootKey()
      const currentOwner = activeFilesTxOwners.get(rootKey)
      if (currentOwner && currentOwner !== this) {
        throw Object.assign(
          new Error(`EBUSY: files-mode blob transaction active for '${this.#rootDir}'`),
          { code: 'EBUSY' },
        )
      }
      const rootStat = fs.lstatSync(this.#rootDir, { throwIfNoEntry: false })
      if (!rootStat) {
        let result
        let readError
        let hasReadError = false
        this.#filesReadFenceDepth++
        try {
          result = onMissingRoot ? onMissingRoot() : fn()
        } catch (err) {
          readError = err
          hasReadError = true
        } finally {
          this.#filesReadFenceDepth--
        }
        // Re-verify `this.#rootDir` stayed absent across the read; if it
        // appeared concurrently, discard the speculative read and loop into
        // full `.blobs-tx.lock` / seqlock isolation.
        const afterStat = fs.lstatSync(this.#rootDir, { throwIfNoEntry: false })
        const afterOwner = activeFilesTxOwners.get(this.#canonicalRootKey())
        if (!afterStat && !afterOwner) {
          if (hasReadError) throw readError
          return result
        }
        continue
      }
      if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
        storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      }
      const ownerSentinel = path.join(this.#rootDir, '.blobs-tx.lock.owner')
      if (this.#readOnly) {
        return this.#runFilesSeqlockRead(rootKey, ownerSentinel, fn)
      }
      try {
        this.#acquireFilesTxLease({ createRoot: false })
      } catch (error) {
        if (error?.code === 'ENOENT') continue
        if (!['EACCES', 'EPERM', 'EROFS'].includes(error?.code)) throw error
        return this.#runFilesSeqlockRead(rootKey, ownerSentinel, fn)
      }
      try {
        return fn()
      } finally {
        this.#releaseFilesTxLease()
      }
    }
    throw Object.assign(
      new Error(`EBUSY: files-mode blob directory state changed concurrently during read for '${this.#rootDir}'`),
      { code: 'EBUSY' },
    )
  }

  withReadIsolation(fn) {
    if (typeof fn !== 'function') throw new TypeError('withReadIsolation callback must be a function')
    this.#assertFilesTxFence()
    const db = this.#db()
    if (db) {
      return typeof db.withReadSnapshot === 'function' ? db.withReadSnapshot(fn) : fn()
    }
    return this.#withFilesReadFence(null, fn)
  }

  #isDirectoryCaseInsensitive(parentDir, hintNames = [], { readOnly = false } = {}) {
    let dirStat
    try {
      dirStat = fs.lstatSync(parentDir, { throwIfNoEntry: false, bigint: true })
    } catch (error) {
      if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false
      throw error
    }
    if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) return false
    const cache = this.#filesTxDirCaseCache
    const cacheKey = (
      dirStat.dev !== undefined
      && dirStat.ino !== undefined
      && (dirStat.ino !== 0n || dirStat.dev !== 0n)
    )
      ? `ino:${dirStat.dev}:${dirStat.ino}`
      : `path:${parentDir}`
    const cached = cache?.get(cacheKey)
    if (typeof cached === 'boolean') return cached

    let entries
    try {
      entries = fs.readdirSync(parentDir)
    } catch (error) {
      if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false
      throw error
    }

    // Step 1: If any two distinct directory entries fold to the same `.toLowerCase()`
    // name (WITHOUT `.normalize('NFC')`, so NTFS-like CI + distinct NFC/NFD directories
    // are NOT falsely classified as case-sensitive!), this directory is PROVEN
    // case-sensitive — 100% immune to hard-link false positives!
    const foldedMap = new Map()
    const entrySet = new Set(entries)
    for (const entry of entries) {
      const folded = entry.toLowerCase()
      const prev = foldedMap.get(folded)
      if (prev !== undefined && prev !== entry) {
        cache?.set(cacheKey, false)
        return false
      }
      foldedMap.set(folded, entry)
    }

    // Step 2: Order existing pure-ASCII cased entries for probing: hint-matching entries
    // first, then non-hidden cased entries, then hidden cased entries. Match strictly by
    // `.toLowerCase()` (WITHOUT `.normalize('NFC')`) and flip ONLY pure ASCII A-Z <-> a-z
    // (NEVER calling `.toUpperCase()` on non-ASCII chars like 'ß' -> 'SS'!).
    const hintFoldedSet = new Set()
    for (const h of hintNames) {
      if (typeof h === 'string' && h) hintFoldedSet.add(h.toLowerCase())
    }
    const hintEntries = []
    const visibleCased = []
    const hiddenCased = []
    for (const entry of entries) {
      const isCased = flipAsciiCase(entry) !== entry
      if (hintFoldedSet.has(entry.toLowerCase()) && isCased) {
        hintEntries.push(entry)
      } else if (isCased) {
        if (entry.startsWith('.')) hiddenCased.push(entry)
        else visibleCased.push(entry)
      }
    }
    const probeCandidates = [...hintEntries, ...visibleCased, ...hiddenCased]

    for (const entry of probeCandidates) {
      const variants = []
      const seenVariants = new Set([entry])
      const addVariant = v => {
        if (typeof v === 'string' && v && !seenVariants.has(v) && !entrySet.has(v)) {
          seenVariants.add(v)
          variants.push(v)
        }
      }
      const entryLower = entry.toLowerCase()
      for (const h of hintNames) {
        if (typeof h === 'string' && h && h.toLowerCase() === entryLower) {
          addVariant(h)
        }
      }
      addVariant(flipAsciiCase(entry))
      addVariant(toAsciiLower(entry))
      addVariant(toAsciiUpper(entry))
      if (variants.length === 0) continue

      let entryStat
      try {
        entryStat = fs.lstatSync(path.join(parentDir, entry), { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') continue
        throw error
      }
      if (!entryStat) continue

      for (const variant of variants) {
        let variantStat
        try {
          variantStat = fs.lstatSync(path.join(parentDir, variant), { throwIfNoEntry: false, bigint: true })
        } catch (error) {
          if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') continue
          throw error
        }
        if (variantStat && variantStat.dev === entryStat.dev && variantStat.ino === entryStat.ino) {
          cache?.set(cacheKey, true)
          return true
        }
      }
      cache?.set(cacheKey, false)
      return false
    }

    // Step 3: Empty or non-ASCII-cased directory — ONLY probe with an exclusive temp
    // file when actively inside a writable transaction (`!readOnly && !this.#readOnly &&
    // this.#filesTxStack.length > 0`). Read-only and non-tx reads perform ZERO probe writes!
    if (!readOnly && !this.#readOnly && this.#filesTxLeaseDepth > 0 && this.#filesTxStack.length > 0) {
      const probeBase = `.tmp-caseprobe-${process.pid}-${randomUUID()}`
      const probeLower = path.join(parentDir, `${probeBase}a`)
      const probeUpper = path.join(parentDir, `${probeBase}A`)
      let probeFd
      let probeCreated = false
      try {
        probeFd = openNoFollow(
          probeLower,
          fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY,
          0o600,
        )
        probeCreated = true
        const lowerStat = fs.fstatSync(probeFd, { bigint: true })
        fs.closeSync(probeFd)
        probeFd = undefined
        const upperStat = fs.lstatSync(probeUpper, { throwIfNoEntry: false, bigint: true })
        const isCi = Boolean(upperStat && upperStat.dev === lowerStat.dev && upperStat.ino === lowerStat.ino)
        cache?.set(cacheKey, isCi)
        return isCi
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR' || error?.code === 'EEXIST') {
          return false
        }
        throw error
      } finally {
        if (probeFd !== undefined) {
          try { fs.closeSync(probeFd) } catch {}
        }
        if (probeCreated) {
          try { fs.unlinkSync(probeLower) } catch {}
        }
      }
    }
    return false
  }

  #isDirectoryUnicodeNormalizing(parentDir, hintNames = [], { readOnly = false } = {}) {
    let dirStat
    try {
      dirStat = fs.lstatSync(parentDir, { throwIfNoEntry: false, bigint: true })
    } catch (error) {
      if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false
      throw error
    }
    if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) return false
    const cache = this.#filesTxDirUnicodeCache
    const cacheKey = (
      dirStat.dev !== undefined
      && dirStat.ino !== undefined
      && (dirStat.ino !== 0n || dirStat.dev !== 0n)
    )
      ? `ino:${dirStat.dev}:${dirStat.ino}`
      : `path:${parentDir}`
    const cached = cache?.get(cacheKey)
    if (typeof cached === 'boolean') return cached

    let entries
    try {
      entries = fs.readdirSync(parentDir)
    } catch (error) {
      if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false
      throw error
    }

    // Step 1: If any two distinct entries normalize to the same NFC string,
    // the directory keeps NFC and NFD distinct (NOT Unicode-normalizing).
    const nfcMap = new Map()
    for (const entry of entries) {
      const nfc = entry.normalize('NFC')
      const prev = nfcMap.get(nfc)
      if (prev !== undefined && prev !== entry) {
        cache?.set(cacheKey, false)
        return false
      }
      nfcMap.set(nfc, entry)
    }

    // Step 2: Probe existing entries where NFC !== NFD (hint-matching first).
    const hintNfcSet = new Set()
    for (const h of hintNames) {
      if (typeof h === 'string' && h) hintNfcSet.add(h.normalize('NFC'))
    }
    const hintEntries = []
    const otherDecomposable = []
    for (const entry of entries) {
      const nfc = entry.normalize('NFC')
      const nfd = entry.normalize('NFD')
      if (nfc === nfd) continue
      if (hintNfcSet.has(nfc)) hintEntries.push(entry)
      else otherDecomposable.push(entry)
    }
    for (const entry of [...hintEntries, ...otherDecomposable]) {
      let entryStat
      try {
        entryStat = fs.lstatSync(path.join(parentDir, entry), { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') continue
        throw error
      }
      if (!entryStat) continue
      const nfc = entry.normalize('NFC')
      const nfd = entry.normalize('NFD')
      let nfcStat
      try {
        nfcStat = nfc === entry
          ? entryStat
          : fs.lstatSync(path.join(parentDir, nfc), { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') {
          cache?.set(cacheKey, false)
          return false
        }
        throw error
      }
      if (!nfcStat) {
        cache?.set(cacheKey, false)
        return false
      }
      let nfdStat
      try {
        nfdStat = nfd === entry
          ? entryStat
          : fs.lstatSync(path.join(parentDir, nfd), { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') {
          cache?.set(cacheKey, false)
          return false
        }
        throw error
      }
      const isNorm = Boolean(nfdStat && nfdStat.dev === nfcStat.dev && nfdStat.ino === nfcStat.ino)
      cache?.set(cacheKey, isNorm)
      return isNorm
    }

    // Step 3: No decomposable entry on disk yet — probe with an exclusive temp file ONLY when inside a writable tx.
    if (!readOnly && !this.#readOnly && this.#filesTxLeaseDepth > 0 && this.#filesTxStack.length > 0) {
      const probeBase = `.tmp-uprobe-${process.pid}-${randomUUID()}-`
      const probeNfc = path.join(parentDir, `${probeBase}\u00e9`)
      const probeNfd = path.join(parentDir, `${probeBase}e\u0301`)
      let probeFd
      let probeCreated = false
      try {
        probeFd = openNoFollow(
          probeNfc,
          fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY,
          0o600,
        )
        probeCreated = true
        const nfcStat = fs.fstatSync(probeFd, { bigint: true })
        fs.closeSync(probeFd)
        probeFd = undefined
        const nfdStat = fs.lstatSync(probeNfd, { throwIfNoEntry: false, bigint: true })
        const isNorm = Boolean(nfdStat && nfdStat.dev === nfcStat.dev && nfdStat.ino === nfcStat.ino)
        cache?.set(cacheKey, isNorm)
        return isNorm
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR' || error?.code === 'EEXIST') {
          return false
        }
        throw error
      } finally {
        if (probeFd !== undefined) {
          try { fs.closeSync(probeFd) } catch {}
        }
        if (probeCreated) {
          try { fs.unlinkSync(probeNfc) } catch {}
        }
      }
    }
    return false
  }

  #probeAncestorsCaseSensitivity(norm) {
    if (!norm) return
    const parts = norm.split('/')
    for (let i = parts.length - 1; i >= 0; i--) {
      const parentDir = i === 0 ? this.#rootDir : path.join(this.#rootDir, ...parts.slice(0, i))
      const seg = parts[i]
      this.#isDirectoryCaseInsensitive(parentDir, [seg])
      if (/[^\x00-\x7f]/.test(seg) || seg.normalize('NFC') !== seg.normalize('NFD')) {
        this.#isDirectoryUnicodeNormalizing(parentDir, [seg])
      }
    }
  }

  #pathsAliasInFilesMode(relA, relB) {
    if (relA === relB) return true
    const partsA = relA.split('/')
    const partsB = relB.split('/')
    if (partsA.length !== partsB.length) return false
    let cursor = this.#rootDir
    for (let i = 0; i < partsA.length; i++) {
      const segA = partsA[i]
      const segB = partsB[i]
      if (segA === segB) {
        cursor = path.join(cursor, segA)
        continue
      }
      if (exclusivePublishLockKey(segA) !== exclusivePublishLockKey(segB)) {
        return false
      }
      // Probe case-insensitivity and Unicode-normalization INDEPENDENTLY even
      // when the directory IS case-insensitive, applying `.toLowerCase()` ONLY if
      // case-insensitive and `.normalize('NFC')` ONLY if Unicode-normalizing.
      const isCaseInsensitive = this.#isDirectoryCaseInsensitive(cursor, [segA, segB])
      const needsUnicodeProbe = (
        /[^\x00-\x7f]/.test(segA)
        || /[^\x00-\x7f]/.test(segB)
        || segA.normalize('NFC') !== segA.normalize('NFD')
        || segB.normalize('NFC') !== segB.normalize('NFD')
      )
      const isUnicodeNormalizing = needsUnicodeProbe
        ? this.#isDirectoryUnicodeNormalizing(cursor, [segA, segB])
        : false
      const normA = isUnicodeNormalizing ? segA.normalize('NFC') : segA
      const normB = isUnicodeNormalizing ? segB.normalize('NFC') : segB
      const foldedA = isCaseInsensitive ? normA.toLowerCase() : normA
      const foldedB = isCaseInsensitive ? normB.toLowerCase() : normB
      if (foldedA !== foldedB) {
        return false
      }
      const nextA = path.join(cursor, segA)
      let next = nextA
      try {
        if (!fs.lstatSync(nextA, { throwIfNoEntry: false })) {
          const nextB = path.join(cursor, segB)
          if (fs.lstatSync(nextB, { throwIfNoEntry: false })) next = nextB
        }
      } catch (error) {
        if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
      }
      cursor = next
    }
    return true
  }

  #findAliasedPreImage(frame, norm, foldedKey) {
    const list = frame.foldedPreImages.get(foldedKey)
    if (!list?.length) return null
    for (const priorSnap of list) {
      if (!priorSnap.mutated) continue
      // NEVER merge two distinct path keys solely by historical (dev, ino)
      // because hard links on a case-sensitive directory share an inode while
      // being two independent directory entries!
      if (this.#pathsAliasInFilesMode(norm, priorSnap.norm)) {
        return priorSnap
      }
    }
    return null
  }

  #removePreImage(frame, snap) {
    if (!frame || !snap) return
    if (frame.preImages.get(snap.norm) === snap) {
      frame.preImages.delete(snap.norm)
    }
    const list = frame.foldedPreImages.get(snap.foldedKey)
    if (list) {
      const idx = list.indexOf(snap)
      if (idx !== -1) list.splice(idx, 1)
      if (list.length === 0) frame.foldedPreImages.delete(snap.foldedKey)
    }
  }

  #registerPreImage(frame, norm, foldedKey, snap) {
    snap.foldedKey = foldedKey
    frame.preImages.set(norm, snap)
    let list = frame.foldedPreImages.get(foldedKey)
    if (!list) {
      list = []
      frame.foldedPreImages.set(foldedKey, list)
    }
    list.push(snap)
    return snap
  }

  #captureFilesPreImage(frame, norm, full) {
    if (!frame) return null
    const existing = frame.preImages.get(norm)
    if (existing) {
      if (existing.mutated) return { snap: existing, created: false }
      // Never reuse an unmutated pre-image (e.g. from a failed exclusive write
      // that lost a race and caught EEXIST) — re-capture fresh from disk!
      this.#removePreImage(frame, existing)
    }
    let st
    try {
      st = fs.lstatSync(full, { throwIfNoEntry: false, bigint: true })
    } catch (error) {
      if (error.code === 'ENOTDIR') return null
      throw error
    }
    if (st) {
      this.#probeAncestorsCaseSensitivity(norm)
    }
    const foldedKey = exclusivePublishLockKey(norm)
    const aliased = this.#findAliasedPreImage(frame, norm, foldedKey)
    if (aliased) return { snap: aliased, created: false }
    if (!st) {
      const snap = this.#registerPreImage(frame, norm, foldedKey, {
        norm,
        foldedKey,
        full,
        existed: false,
        dev: null,
        ino: null,
        currentDev: null,
        currentIno: null,
        mutated: false,
      })
      return { snap, created: true }
    }
    if (st.isSymbolicLink() || !st.isFile()) return null
    const { fd } = openPinnedReadFd(full)
    try {
      const statBig = fs.fstatSync(fd, { bigint: true })
      const bytes = Buffer.from(fs.readFileSync(fd))
      const mode = typeof statBig.mode === 'bigint' ? (Number(statBig.mode) & 0o7777) : 0o600
      const snap = this.#registerPreImage(frame, norm, foldedKey, {
        norm,
        foldedKey,
        full,
        existed: true,
        bytes,
        mode,
        dev: statBig.dev,
        ino: statBig.ino,
        nlink: statBig.nlink,
        currentDev: statBig.dev,
        currentIno: statBig.ino,
        mutated: false,
      })
      return { snap, created: true }
    } finally {
      fs.closeSync(fd)
    }
  }

  #inspectRestoredHardLinkAnchor(anchor, preSnap) {
    if (!anchor || typeof anchor.path !== 'string') return 'missing'
    let st
    try {
      st = fs.lstatSync(anchor.path, { throwIfNoEntry: false, bigint: true })
    } catch (error) {
      if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return 'missing'
      throw error
    }
    if (!st || st.isSymbolicLink() || !st.isFile()) return 'missing'
    if (st.dev !== anchor.dev || st.ino !== anchor.ino) return 'missing'
    if (st.size !== BigInt(preSnap.bytes.length)) return 'tampered'
    let opened
    try {
      opened = openPinnedReadFd(anchor.path)
    } catch (error) {
      if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return 'missing'
      throw error
    }
    try {
      const statBig = fs.fstatSync(opened.fd, { bigint: true })
      if (statBig.dev !== anchor.dev || statBig.ino !== anchor.ino) return 'missing'
      const curMode = typeof statBig.mode === 'bigint' ? (Number(statBig.mode) & 0o7777) : 0o600
      if (preSnap.mode !== undefined && curMode !== preSnap.mode) return 'tampered'
      const currentBytes = fs.readFileSync(opened.fd)
      return Buffer.compare(currentBytes, preSnap.bytes) === 0 ? 'ok' : 'tampered'
    } catch (error) {
      if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return 'missing'
      throw error
    } finally {
      fs.closeSync(opened.fd)
    }
  }

  #verifyRestoredHardLinkAnchor(anchor, preSnap) {
    return this.#inspectRestoredHardLinkAnchor(anchor, preSnap) === 'ok'
  }

  #canonicalOriginalKey(txContext, dev, ino) {
    let key = `${dev}:${ino}`
    if (!txContext?.restoredInodeToOriginalKey) return key
    const seen = new Set()
    while (txContext.restoredInodeToOriginalKey.has(key) && !seen.has(key)) {
      seen.add(key)
      key = txContext.restoredInodeToOriginalKey.get(key)
    }
    return key
  }

  #ensureHardLinkPin(frame, snap) {
    const txContext = frame?.txContext
    if (
      !txContext
      || !snap?.existed
      || snap.dev === null || snap.dev === undefined
      || snap.ino === null || snap.ino === undefined
      || typeof snap.nlink !== 'bigint'
      || snap.nlink <= 1n
    ) {
      return null
    }
    const origKey = this.#canonicalOriginalKey(txContext, snap.dev, snap.ino)
    txContext.hardLinkedOrigKeys?.add(origKey)
    const existing = txContext.pinsByOriginalInode?.get(origKey)
    if (existing) return existing

    const pinDir = txContext.pinDir ?? path.join(this.#rootDir, `.blobs-tx.pins-${txContext.txId}`)
    if (!txContext.pinDir) {
      try {
        fs.mkdirSync(pinDir, { mode: 0o700 })
      } catch (error) {
        if (error?.code !== 'EEXIST') {
          if (['EPERM', 'EACCES', 'EROFS', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS'].includes(error?.code)) return null
          throw error
        }
      }
      txContext.pinDir = pinDir
    }
    const pinPath = path.join(pinDir, `pin-${++txContext.pinSeq}`)
    try {
      fs.linkSync(snap.full, pinPath)
      const st = fs.lstatSync(pinPath, { throwIfNoEntry: false, bigint: true })
      if (!st || st.isSymbolicLink() || !st.isFile() || st.dev !== snap.dev || st.ino !== snap.ino) {
        try { fs.unlinkSync(pinPath) } catch {}
        return null
      }
      const record = {
        path: pinPath,
        dev: snap.dev,
        ino: snap.ino,
        bytes: snap.bytes,
        mode: snap.mode,
      }
      txContext.pinsByOriginalInode.set(origKey, record)
      return record
    } catch (error) {
      try { fs.unlinkSync(pinPath) } catch {}
      if (['EMLINK', 'EPERM', 'EACCES', 'EXDEV', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'ENOENT'].includes(error?.code)) {
        return null
      }
      throw error
    }
  }

  #cleanupTxPins(txContext) {
    const errors = []
    if (!txContext) return errors
    if (txContext.pinsByOriginalInode?.size) {
      for (const pin of txContext.pinsByOriginalInode.values()) {
        try {
          fs.unlinkSync(pin.path)
        } catch (error) {
          if (error?.code !== 'ENOENT') errors.push(error)
        }
      }
      txContext.pinsByOriginalInode.clear()
    }
    const pinDir = txContext.pinDir
    txContext.pinDir = null
    if (pinDir) {
      let hasForeignChild = false
      try {
        const entries = fs.readdirSync(pinDir)
        for (const name of entries) {
          if (!PIN_FILE_NAME_RE.test(name)) {
            hasForeignChild = true
            continue
          }
          const childPath = path.join(pinDir, name)
          const cst = fs.lstatSync(childPath, { throwIfNoEntry: false })
          if (!cst || cst.isSymbolicLink() || !cst.isFile()) {
            hasForeignChild = true
            continue
          }
          try {
            fs.unlinkSync(childPath)
          } catch (error) {
            if (error?.code !== 'ENOENT') errors.push(error)
          }
        }
      } catch (error) {
        if (error?.code !== 'ENOENT') errors.push(error)
      }
      if (!hasForeignChild) {
        try {
          fs.rmdirSync(pinDir)
          syncDir(this.#rootDir)
        } catch (error) {
          if (error?.code !== 'ENOENT') errors.push(error)
        }
      }
    }
    return errors
  }

  #sweepStalePinDirs() {
    let entries
    try {
      entries = fs.readdirSync(this.#rootDir)
    } catch (error) {
      if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return
      throw error
    }
    let sweptAny = false
    for (const name of entries) {
      if (!PIN_DIR_NAME_RE.test(name)) continue
      const dirPath = path.join(this.#rootDir, name)
      let st
      try {
        st = fs.lstatSync(dirPath, { throwIfNoEntry: false })
      } catch {
        continue
      }
      if (!st || st.isSymbolicLink() || !st.isDirectory()) continue
      try {
        const children = fs.readdirSync(dirPath)
        // Pre-inspect ALL children BEFORE unlinking anything: if ANY child is not
        // a regular non-symlink file matching /^pin-\d+$/ (e.g. user file, subdir,
        // or symlink), leave the entire directory untouched!
        const validatedPins = []
        let safeToSweep = true
        for (const child of children) {
          if (!PIN_FILE_NAME_RE.test(child)) {
            safeToSweep = false
            break
          }
          const childPath = path.join(dirPath, child)
          const cst = fs.lstatSync(childPath, { throwIfNoEntry: false })
          if (!cst || cst.isSymbolicLink() || !cst.isFile()) {
            safeToSweep = false
            break
          }
          validatedPins.push(childPath)
        }
        if (!safeToSweep) continue
        for (const childPath of validatedPins) {
          try {
            fs.unlinkSync(childPath)
          } catch (error) {
            if (error?.code !== 'ENOENT') throw error
          }
        }
        fs.rmdirSync(dirPath)
        sweptAny = true
      } catch {}
    }
    if (sweptAny) {
      try { syncDir(this.#rootDir) } catch {}
    }
  }

  #findSurvivingHardLinkSource(preSnap, hintDirs = [], publishedInodes = null) {
    if (preSnap.dev === null || preSnap.dev === undefined || preSnap.ino === null || preSnap.ino === undefined) {
      return null
    }
    const matchesPreImage = candidatePath => {
      let st
      try {
        st = fs.lstatSync(candidatePath, { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false
        throw error
      }
      if (!st || st.isSymbolicLink() || !st.isFile()) return false
      if (st.dev !== preSnap.dev || st.ino !== preSnap.ino) return false
      if (publishedInodes?.has(`${st.dev}:${st.ino}`)) return false
      if (st.size !== BigInt(preSnap.bytes.length)) return false
      let opened
      try {
        opened = openPinnedReadFd(candidatePath)
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false
        throw error
      }
      try {
        const statBig = fs.fstatSync(opened.fd, { bigint: true })
        if (statBig.dev !== preSnap.dev || statBig.ino !== preSnap.ino) return false
        if (publishedInodes?.has(`${statBig.dev}:${statBig.ino}`)) return false
        const curMode = typeof statBig.mode === 'bigint' ? (Number(statBig.mode) & 0o7777) : 0o600
        if (preSnap.mode !== undefined && curMode !== preSnap.mode) return false
        const currentBytes = fs.readFileSync(opened.fd)
        return currentBytes.equals(preSnap.bytes)
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false
        throw error
      } finally {
        fs.closeSync(opened.fd)
      }
    }

    // Separate shallow-scanned directories (direct files checked) from deep-queued
    // directories (subdirectories traversed in BFS) so the initial shallow scan of
    // a hint dir like `sub` NEVER blocks fallback BFS from descending into `sub/keep`!
    const shallowScanned = new Set()
    const scanSingleDir = dirPath => {
      if (shallowScanned.has(dirPath)) return null
      shallowScanned.add(dirPath)
      let entries
      try {
        entries = fs.readdirSync(dirPath)
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return null
        throw error
      }
      for (const name of entries) {
        const candidate = path.join(dirPath, name)
        const rel = path.relative(this.#rootDir, candidate).split(path.sep).join('/')
        if (rel && isReservedPhysicalStorageKey(rel, this.#platform)) continue
        if (matchesPreImage(candidate)) return candidate
      }
      return null
    }

    // Fast path: check immediate parent directories of the hard-link group first.
    for (const dir of hintDirs) {
      const hit = scanSingleDir(dir)
      if (hit) return hit
    }

    // Fallback: full cycle-safe deep BFS under hintDirs + this.#rootDir for cross-directory hard links.
    const deepQueued = new Set()
    const deepVisitedInodes = new Set()
    const queue = []
    const enqueueDir = (dirPath, preStat = null) => {
      if (typeof dirPath !== 'string' || !dirPath) return
      const resolved = path.resolve(dirPath)
      const rel = path.relative(this.#rootDir, resolved)
      if (rel && isOutsideRoot(rel)) return
      if (deepQueued.has(resolved)) return
      let st = preStat
      if (!st) {
        try {
          st = fs.lstatSync(resolved, { throwIfNoEntry: false, bigint: true })
        } catch (error) {
          if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return
          throw error
        }
      }
      if (!st || !st.isDirectory() || st.isSymbolicLink()) return
      if (st.dev !== undefined && st.ino !== undefined && (st.dev !== 0n || st.ino !== 0n)) {
        const inoKey = `${st.dev}:${st.ino}`
        if (deepVisitedInodes.has(inoKey)) return
        deepVisitedInodes.add(inoKey)
      }
      deepQueued.add(resolved)
      queue.push(resolved)
    }
    for (const dir of hintDirs) enqueueDir(dir)
    enqueueDir(this.#rootDir)

    let head = 0
    while (head < queue.length) {
      const curDir = queue[head++]
      const hit = scanSingleDir(curDir)
      if (hit) return hit
      let entries
      try {
        entries = fs.readdirSync(curDir)
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') continue
        throw error
      }
      for (const name of entries) {
        const child = path.join(curDir, name)
        const rel = path.relative(this.#rootDir, child).split(path.sep).join('/')
        if (rel && isReservedPhysicalStorageKey(rel, this.#platform)) continue
        let st
        try {
          st = fs.lstatSync(child, { throwIfNoEntry: false, bigint: true })
        } catch (error) {
          if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') continue
          throw error
        }
        if (st && st.isDirectory() && !st.isSymbolicLink()) {
          enqueueDir(child, st)
        }
      }
    }
    return null
  }

  #rollbackFilesTxFrame(frame) {
    const entries = [...frame.preImages.entries()].reverse()
    const rollbackErrors = []
    const txContext = frame.txContext ?? {
      pinsByOriginalInode: new Map(),
      hardLinkedOrigKeys: new Set(),
      publishedInodes: new Set(),
      restoredHardLinks: new Map(),
      restoredInodeToOriginalKey: new Map(),
    }
    const canonicalOriginalKey = (dev, ino) => this.#canonicalOriginalKey(txContext, dev, ino)
    const recordRestoredInode = (snap, restoredId) => {
      if (
        !restoredId
        || snap.dev === null || snap.dev === undefined
        || snap.ino === null || snap.ino === undefined
      ) {
        return
      }
      const origKey = canonicalOriginalKey(snap.dev, snap.ino)
      const newKey = `${restoredId.dev}:${restoredId.ino}`
      if (newKey !== origKey) {
        txContext.restoredInodeToOriginalKey.set(newKey, origKey)
      }
      txContext.restoredHardLinks.set(origKey, {
        path: snap.full,
        dev: restoredId.dev,
        ino: restoredId.ino,
        bytes: snap.bytes,
        mode: snap.mode,
      })
    }
    // Phase 1: remove newly created files (ONLY those actually published by this tx!)
    // first so any newly created directories become empty before Phase 2 removes them.
    for (const [norm, snap] of entries) {
      if (!snap.existed && snap.mutated) {
        try {
          unlinkPhysicalRegularFileIfPresent(this.#rootDir, snap.full, norm, true, {
            projectRoot: this.#projectRoot,
            platform: this.#platform,
          })
        } catch (error) {
          if (error?.code !== 'ENOENT') rollbackErrors.push(error)
        }
      }
    }
    // Phase 2: remove newly created directories deepest-first so a directory that
    // replaced a pre-existing regular file is gone before Phase 3 restores it.
    // Ignore ONLY ENOENT; record EBUSY, ENOTEMPTY, EACCES, EIO, etc. as rollback failures!
    const uniqueDirs = [...new Set(frame.createdDirs)].sort((a, b) => {
      const depthDiff = b.split(path.sep).length - a.split(path.sep).length
      if (depthDiff !== 0) return depthDiff
      return b.length - a.length
    })
    for (const dirPath of uniqueDirs) {
      try {
        fs.rmdirSync(dirPath)
        syncDir(path.dirname(dirPath))
      } catch (error) {
        if (error?.code !== 'ENOENT') {
          rollbackErrors.push(error)
        }
      }
    }
    // Phase 3: restore original pre-image regular files and exact POSIX modes,
    // preserving shared hard-link inodes across sibling entries (DSH R10 #7 &
    // DSH R11 #6 nested tx frames).
    const byOriginalInode = new Map()
    const regularRestores = []
    for (const [, snap] of entries) {
      if (!snap.existed || !snap.mutated) continue
      if (snap.dev !== null && snap.dev !== undefined && snap.ino !== null && snap.ino !== undefined) {
        const groupKey = canonicalOriginalKey(snap.dev, snap.ino)
        let group = byOriginalInode.get(groupKey)
        if (!group) {
          group = []
          byOriginalInode.set(groupKey, group)
        }
        group.push(snap)
      } else {
        regularRestores.push(snap)
      }
    }
    const hardLinkGroups = []
    for (const [groupKey, group] of byOriginalInode.entries()) {
      if (
        group.length > 1
        || group.some(s => typeof s.nlink === 'bigint' && s.nlink > 1n)
        || txContext.restoredHardLinks.has(groupKey)
        || txContext.pinsByOriginalInode?.has(groupKey)
        || txContext.hardLinkedOrigKeys?.has(groupKey)
      ) {
        hardLinkGroups.push({ groupKey, group })
      } else {
        regularRestores.push(group[0])
      }
    }
    for (const snap of regularRestores) {
      try {
        let restoredId = null
        writeAtomicPosixFile(this.#rootDir, snap.full, snap.bytes, {
          exclusive: false,
          mode: snap.mode ?? 0o600,
          exactMode: true,
          onPublished: id => { restoredId = id },
          pendingLeases: this.#pendingLeases,
        })
        recordRestoredInode(snap, restoredId)
      } catch (error) {
        rollbackErrors.push(error)
      }
    }
    for (const { groupKey, group } of hardLinkGroups) {
      try {
        const hintDirs = [...new Set(group.map(s => path.dirname(s.full)))]
        let anchorPath = null
        let anchorFromPin = false
        let pinnedAnchor = null
        const recordedAnchor = txContext.restoredHardLinks.get(groupKey)
        if (recordedAnchor && this.#verifyRestoredHardLinkAnchor(recordedAnchor, group[0])) {
          anchorPath = recordedAnchor.path
        }
        if (!anchorPath) {
          // Check private pin FIRST before scanning directories (OC R10 #7) so an
          // unrelated unreadable (`EACCES`) subdirectory cannot defeat rollback when
          // a verified private pin exists, and fail closed if the pinned shared inode
          // was mutated in-place preserving size (`AAAA` -> `BBBB`, DSH R13 #7).
          const pinned = txContext.pinsByOriginalInode?.get(groupKey)
          if (pinned) {
            const pinState = this.#inspectRestoredHardLinkAnchor(pinned, group[0])
            if (pinState === 'ok') {
              anchorPath = pinned.path
              anchorFromPin = true
              pinnedAnchor = pinned
            } else if (pinState === 'tampered') {
              rollbackErrors.push(
                Object.assign(
                  new Error(`WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE: pinned inode bytes changed in-place for '${group[0].norm}'`),
                  { code: 'WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE' },
                ),
              )
              continue
            }
          }
        }
        if (!anchorPath) {
          anchorPath = this.#findSurvivingHardLinkSource(group[0], hintDirs, txContext.publishedInodes)
        }
        if (!anchorPath) {
          const maxNlink = group.reduce(
            (m, s) => (typeof s.nlink === 'bigint' && s.nlink > m ? s.nlink : m),
            1n,
          )
          // Defense-in-depth: if an unmutated surviving hard link existed outside this
          // group (e.g. outside the blob root) and neither a pin nor an in-root source
          // is available, fail closed with an ODD rollback_failed epoch rather than
          // silently writing a detached nlink===1 copy under a clean even epoch!
          if (BigInt(group.length) < maxNlink) {
            rollbackErrors.push(
              Object.assign(
                new Error(`WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE: cannot preserve hard-link inode for '${group[0].norm}'`),
                { code: 'WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE' },
              ),
            )
            continue
          }
        }
        for (const snap of group) {
          try {
            if (!anchorPath) {
              let restoredId = null
              writeAtomicPosixFile(this.#rootDir, snap.full, snap.bytes, {
                exclusive: false,
                mode: snap.mode ?? 0o600,
                exactMode: true,
                onPublished: id => { restoredId = id },
                pendingLeases: this.#pendingLeases,
              })
              anchorPath = snap.full
              recordRestoredInode(snap, restoredId)
            } else if (path.resolve(anchorPath) !== path.resolve(snap.full)) {
              restoreHardLinkAtomic(this.#rootDir, anchorPath, snap.full, { pendingLeases: this.#pendingLeases })
              if (anchorFromPin) {
                if (this.#inspectRestoredHardLinkAnchor(pinnedAnchor, snap) !== 'ok') {
                  throw Object.assign(
                    new Error(`WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE: pinned inode bytes changed during restore for '${snap.norm}'`),
                    { code: 'WORKFLOW_STORAGE_HARDLINK_ROLLBACK_UNAVAILABLE' },
                  )
                }
                recordRestoredInode(snap, { dev: snap.dev, ino: snap.ino })
              }
            }
          } catch (error) {
            rollbackErrors.push(error)
          }
        }
      } catch (error) {
        rollbackErrors.push(error)
      }
    }
    return rollbackErrors
  }

  #db() {
    if (this.#storage && typeof this.#storage.put === 'function' && typeof this.#storage.info === 'function') {
      return this.#storage
    }
    if (this.#storage?.db && typeof this.#storage.db.put === 'function' && typeof this.#storage.db.info === 'function') {
      return this.#storage.db
    }
    if (this.#explicitFilesMode) return null
    const loc = workflowLocation(path.join(this.#rootDir, '.probe'), { readOnlyOnly: this.#readOnly })
    return loc?.db ?? null
  }

  #isReservedKey(norm, db = this.#db()) {
    if (!norm) return false
    const normalizeBackslash = this.#platform === 'win32'
    if (isReservedPhysicalStorageKey(norm, { platform: this.#platform, normalizeBackslash })) return true
    if (!db && isReservedLedgerFile(this.#rootDir, norm, this.#projectRoot, this.#platform)) return true
    return false
  }

  #pathApiForRoot() {
    const useWin32Api = this.#platform === 'win32'
      && (process.platform === 'win32' || !this.#rootDir.startsWith('/'))
    return { useWin32Api, pathApi: useWin32Api ? path.win32 : path }
  }

  #fullPath(key, opts, db = this.#db()) {
    const normalizeBackslash = this.#platform === 'win32'
    const norm = normalizeKey(key, { ...opts, normalizeBackslash })
    // Pure static check only: NEVER check `isReservedLedgerFile()` outside
    // `#withFilesReadFence` / `#acquireFilesTxLease` so concurrent provisional
    // PREPARED witnesses are strictly serialized by the files read/tx fence.
    if (norm && isReservedPhysicalStorageKey(norm, { platform: this.#platform, normalizeBackslash })) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    const { pathApi } = this.#pathApiForRoot()
    const full = norm ? pathApi.join(this.#rootDir, ...norm.split('/')) : this.#rootDir
    return { norm, full }
  }

  refFor(key) {
    const db = this.#db()
    const norm = normalizeKey(key, { allowEmpty: true, normalizeBackslash: this.#platform === 'win32' })
    if (norm && this.#isReservedKey(norm, db)) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    const { pathApi } = this.#pathApiForRoot()
    return norm ? pathApi.join(this.#rootDir, ...norm.split('/')) : this.#rootDir
  }

  keyFromRef(ref) {
    if (typeof ref !== 'string' || !ref.trim() || ref.includes('\0')) return null
    const db = this.#db()
    const normalizeBackslash = this.#platform === 'win32'
    const { useWin32Api, pathApi } = this.#pathApiForRoot()
    const normRef = useWin32Api ? ordinaryPath(ref, 'win32') : ref
    if (!pathApi.isAbsolute(normRef)) {
      try {
        const norm = normalizeKey(ref, { allowEmpty: true, normalizeBackslash })
        if (norm && this.#isReservedKey(norm, db)) return null
        return norm
      } catch {
        return null
      }
    }
    const refPath = useWin32Api
      ? ordinaryPath(pathApi.resolve(normRef), 'win32')
      : pathApi.resolve(normRef)
    const rel = relativeWithin(this.directory, refPath, this.#platform)
    if (!rel) return null
    if (rel.segments.length === 0) return ''
    try {
      const norm = normalizeKey(rel.posix, { allowEmpty: true, normalizeBackslash })
      if (norm && this.#isReservedKey(norm, db)) return null
      return norm
    } catch {
      return null
    }
  }

  exists(key) {
    this.#assertFilesTxFence()
    const db = this.#db()
    const { norm, full } = this.#fullPath(key, { allowEmpty: true }, db)
    if (!norm) return fs.existsSync(this.#rootDir)
    return this.#withFilesReadFence(db, () => {
      if (!db && norm && this.#isReservedKey(norm, null)) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true, allowRegularFileAncestor: true, db })
      if (db) {
        if (db.info(norm, { publicOnly: true })) return true
        const hasVirtualDir = typeof db.hasVirtualDirectory === 'function'
          ? db.hasVirtualDirectory(norm, { publicOnly: true })
          : Boolean(
            db.q('SELECT 1 FROM files WHERE parent = ? OR (parent >= ? AND parent < ?) LIMIT 1')
              .get(norm, norm + '/', norm + '0')
          )
        if (hasVirtualDir) return true
        if (isHiddenPhysicalInDb(db, norm)) return false
        return hasStored(full, { db })
      }
      if (this.#explicitFilesMode) {
        return fs.existsSync(full)
      }
      return hasStored(full, this.#readOnly ? { readOnlyOnly: true } : undefined)
    }, () => {
      if (!db && norm && this.#isReservedKey(norm, null)) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      return false
    })
  }

  stat(key) {
    this.#assertFilesTxFence()
    const db = this.#db()
    const { norm, full } = this.#fullPath(key, { allowEmpty: true }, db)
    return this.#withFilesReadFence(db, () => {
      if (!db && norm && this.#isReservedKey(norm, null)) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true, db })
      if (!norm) {
        const st = fs.lstatSync(this.#rootDir, { throwIfNoEntry: false })
        return st ? normalizeStat(st) : null
      }
      if (db) {
        const info = db.info(norm, { publicOnly: true })
        if (info) {
          const ns = BigInt(info.updated) * 1000000n + BigInt(info.generation)
          return {
            size: Number(info.size),
            mtimeMs: Number(info.updated),
            mtimeNs: jsonSafeStatInt(ns),
            ctimeNs: jsonSafeStatInt(ns),
            dev: 0,
            ino: jsonSafeStatInt(info.doc),
            nlink: 1,
            isDirectory: false,
            isSymbolicLink: false,
          }
        }
        const checkVirtualDir = () => (
          typeof db.hasVirtualDirectory === 'function'
            ? db.hasVirtualDirectory(norm, { publicOnly: true })
            : Boolean(
              db.q('SELECT 1 FROM files WHERE parent = ? OR (parent >= ? AND parent < ?) LIMIT 1')
                .get(norm, norm + '/', norm + '0')
            )
        )
        if (isHiddenPhysicalInDb(db, norm)) {
          if (checkVirtualDir()) {
            return { size: 0, isDirectory: true, isSymbolicLink: false, nlink: 1 }
          }
          return null
        }
      }
      try {
        const st = db
          ? statStored(full, { bigint: true, db })
          : (this.#explicitFilesMode
            ? fs.lstatSync(full, { bigint: true })
            : statStored(full, this.#readOnly ? { bigint: true, readOnlyOnly: true } : { bigint: true }))
        if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        return normalizeStat(st)
      } catch (error) {
        if (error.code !== 'ENOENT') throw error
      }
      if (db) {
        const hasVirtualDir = typeof db.hasVirtualDirectory === 'function'
          ? db.hasVirtualDirectory(norm, { publicOnly: true })
          : Boolean(
            db.q('SELECT 1 FROM files WHERE parent = ? OR (parent >= ? AND parent < ?) LIMIT 1')
              .get(norm, norm + '/', norm + '0')
          )
        if (hasVirtualDir) {
          return { size: 0, isDirectory: true, isSymbolicLink: false, nlink: 1 }
        }
      }
      return null
    }, () => {
      if (!db && norm && this.#isReservedKey(norm, null)) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      return null
    })
  }

  list(prefix = '') {
    this.#assertFilesTxFence()
    const db = this.#db()
    const { norm, full } = this.#fullPath(prefix, { allowEmpty: true }, db)
    return this.#withFilesReadFence(db, () => {
      if (!db && norm && this.#isReservedKey(norm, null)) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true, db })
      const names = new Set()
      if (db) {
        const parentKey = norm || '.'
        for (const name of db.list(parentKey, { publicOnly: true })) {
          const childKey = norm ? `${norm}/${name}` : name
          if (!this.#isReservedKey(childKey, db)) names.add(name)
        }
      }
      if (fs.existsSync(full)) {
        const st = fs.lstatSync(full)
        if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (st.isDirectory()) {
          const rawNames = db
            ? namesStored(full, { db })
            : (this.#explicitFilesMode
              ? fs.readdirSync(full)
              : namesStored(full, this.#readOnly ? { readOnlyOnly: true } : undefined))
          for (const name of rawNames) {
            const childKey = norm ? `${norm}/${name}` : name
            if (this.#isReservedKey(childKey, db)) continue
            if (isHiddenPhysicalInDb(db, childKey) && !db.info(childKey, { publicOnly: true })) continue
            names.add(name)
          }
        }
      }
      return [...names].sort()
    }, () => {
      if (!db && norm && this.#isReservedKey(norm, null)) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      return []
    })
  }

  readBytes(key) {
    this.#assertFilesTxFence()
    const db = this.#db()
    const { norm, full } = this.#fullPath(key, undefined, db)
    return this.#withFilesReadFence(db, () => {
      if (!db && norm && this.#isReservedKey(norm, null)) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      verifyNoSymlinkEscape(this.#rootDir, full, { db })
      let loc = null
      if (db) {
        const bytes = typeof db.readFileRange === 'function'
          ? db.readFileRange(norm, 0, undefined, undefined, { publicOnly: true })
          : (() => {
              const info = db.info(norm, { publicOnly: true })
              return info ? db.range(info) : null
            })()
        if (bytes !== null) {
          return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
        }
        if (isHiddenPhysicalInDb(db, norm)) {
          throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
        }
      } else if (!this.#explicitFilesMode) {
        loc = workflowLocation(full, { readOnlyOnly: this.#readOnly })
        if (loc) {
          const bytes = typeof loc.db.readFileRange === 'function'
            ? loc.db.readFileRange(loc.name, 0, undefined, undefined, { publicOnly: true })
            : (() => {
                const info = loc.db.info(loc.name, { publicOnly: true })
                return info ? loc.db.range(info) : null
              })()
          if (bytes !== null) {
            return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
          }
          if (isHiddenPhysicalInDb(loc.db, loc.name)) {
            throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
          }
        }
      }
      if (!db && !loc) {
        const leafStat = fs.lstatSync(full, { throwIfNoEntry: false })
        if (leafStat?.isDirectory()) storageError('EISDIR')
      }
      const { fd } = openPinnedReadFd(full)
      try {
        const buf = fs.readFileSync(fd)
        return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
      } finally {
        fs.closeSync(fd)
      }
    }, () => {
      if (!db && norm && this.#isReservedKey(norm, null)) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
    })
  }

  readText(key) {
    return decoder.decode(this.readBytes(key))
  }

  readJson(key) {
    return JSON.parse(this.readText(key))
  }

  readRange(key, start = 0, end = undefined) {
    this.#assertFilesTxFence()
    const rawStart = start === undefined || start === null ? 0 : Number(start)
    const from = rawStart === Infinity ? Infinity : (Number.isFinite(rawStart) ? Math.max(0, Math.trunc(rawStart)) : 0)
    const rawEnd = end === undefined || end === null ? undefined : Number(end)
    const to = rawEnd === undefined || rawEnd === Infinity
      ? undefined
      : (Number.isNaN(rawEnd) ? from : Math.max(from, Math.trunc(rawEnd)))
    const db = this.#db()
    const { norm, full } = this.#fullPath(key, undefined, db)
    return this.#withFilesReadFence(db, () => {
      if (!db && norm && this.#isReservedKey(norm, null)) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      verifyNoSymlinkEscape(this.#rootDir, full, { db })
      let loc = null
      if (db) {
        const bytes = typeof db.readFileRange === 'function'
          ? db.readFileRange(norm, from, to, undefined, { publicOnly: true })
          : (() => {
              const info = db.info(norm, { publicOnly: true })
              if (!info) return null
              if (from >= info.size) return Buffer.alloc(0)
              const clampedEnd = to === undefined ? info.size : Math.min(info.size, to)
              const length = Math.max(0, clampedEnd - from)
              return length === 0 ? Buffer.alloc(0) : db.range(info, from, length)
            })()
        if (bytes !== null) {
          return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
        }
        if (isHiddenPhysicalInDb(db, norm)) {
          throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
        }
      } else if (!this.#explicitFilesMode) {
        loc = workflowLocation(full, { readOnlyOnly: this.#readOnly })
        if (loc) {
          const bytes = typeof loc.db.readFileRange === 'function'
            ? loc.db.readFileRange(loc.name, from, to, undefined, { publicOnly: true })
            : (() => {
                const info = loc.db.info(loc.name, { publicOnly: true })
                if (!info) return null
                if (from >= info.size) return Buffer.alloc(0)
                const clampedEnd = to === undefined ? info.size : Math.min(info.size, to)
                const length = Math.max(0, clampedEnd - from)
                return length === 0 ? Buffer.alloc(0) : loc.db.range(info, from, length)
              })()
          if (bytes !== null) {
            return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
          }
          if (isHiddenPhysicalInDb(loc.db, loc.name)) {
            throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
          }
        }
      }
      if (!db && !loc) {
        const leafStat = fs.lstatSync(full, { throwIfNoEntry: false })
        if (leafStat?.isDirectory()) storageError('EISDIR')
      }
      const { fd, stat } = openPinnedReadFd(full)
      try {
        if (from >= stat.size) return new Uint8Array(0)
        const clampedEnd = to === undefined ? stat.size : Math.min(stat.size, to)
        const length = Math.max(0, clampedEnd - from)
        if (length === 0) return new Uint8Array(0)
        const buf = Buffer.allocUnsafe(length)
        let offset = 0
        while (offset < length) {
          const n = fs.readSync(fd, buf, offset, length - offset, from + offset)
          if (n <= 0) break
          offset += n
        }
        return new Uint8Array(buf.buffer, buf.byteOffset, offset)
      } finally {
        fs.closeSync(fd)
      }
    }, () => {
      if (!db && norm && this.#isReservedKey(norm, null)) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      throw Object.assign(new Error(`ENOENT: no such file or directory, open '${full}'`), { code: 'ENOENT' })
    })
  }

  writeBytes(key, bytes, options = {}) {
    this.#assertFilesTxFence()
    const db = this.#db()
    if (this.#isReadOnly(db)) storageError('WORKFLOW_STORAGE_READ_ONLY')
    const { norm, full } = this.#fullPath(key, undefined, db)
    const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes)
    const exclusive = Boolean(options.exclusive && !options.replace)
    const loc = (db || this.#explicitFilesMode) ? null : workflowLocation(full, { readOnlyOnly: this.#readOnly })
    const activeDb = db ?? loc?.db ?? null
    if (this.#isReadOnly(activeDb)) storageError('WORKFLOW_STORAGE_READ_ONLY')
    if (activeDb) {
      if (typeof activeDb.q === 'function') {
        if (exclusive && activeDb.info(norm, { publicOnly: true })) {
          throw Object.assign(new Error(`EEXIST: blob already exists: ${full}`), { code: 'EEXIST' })
        }
        const parts = norm.split('/')
        const hasVirtualDir = typeof activeDb.hasVirtualDirectory === 'function'
          ? activeDb.hasVirtualDirectory(norm, { publicOnly: true })
          : Boolean(
            activeDb.q('SELECT 1 FROM files WHERE parent = ? OR (parent >= ? AND parent < ?) LIMIT 1')
              .get(norm, norm + '/', norm + '0')
          )
        if (hasVirtualDir) {
          if (exclusive) throw Object.assign(new Error(`EEXIST: blob already exists: ${full}`), { code: 'EEXIST' })
          storageError('EISDIR')
        }
        for (let i = 1; i < parts.length; i++) {
          const ancestor = parts.slice(0, i).join('/')
          if (activeDb.info(ancestor, { publicOnly: true })) {
            storageError('ENOTDIR')
          }
        }
      }
      // SQLite mode MUST NOT create physical directories on disk (virtual namespace only).
      verifyNoSymlinkEscape(this.#rootDir, full, {
        allowMissingLeaf: true,
        db: activeDb,
        retryTombstonedAncestors: true,
      })
      if (activeDb.directory) {
        const written = writeStored(full, buf, { exclusive, db: activeDb })
        if (written) {
          return { kind: 'artifact', ref: written.ref, sha256: written.sha256 }
        }
      }
      const runPut = () => {
        const wasDeleted = isHiddenPhysicalInDb(activeDb, norm)
        let physical
        try {
          physical = fs.lstatSync(full, { throwIfNoEntry: false })
        } catch (error) {
          if (error.code === 'ENOTDIR') {
            const parts = norm.split('/')
            const hasHiddenAncestor = parts.slice(0, -1).some((_, idx) =>
              isHiddenPhysicalInDb(activeDb, parts.slice(0, idx + 1).join('/')),
            )
            if (!hasHiddenAncestor) throw error
            physical = null
          } else {
            throw error
          }
        }
        if (physical) {
          if (physical.isSymbolicLink() || !physical.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          if (exclusive && !wasDeleted) {
            throw Object.assign(new Error(`EEXIST: blob already exists: ${full}`), { code: 'EEXIST' })
          }
        }
        const putResult = activeDb.put(norm, buf, { exclusive, publicBlob: true })
        if (!exclusive || wasDeleted) {
          activeDb.markPendingPhysicalDelete?.(norm, full)
          if (typeof activeDb.onCommit === 'function') {
            activeDb.onCommit(() => unlinkPhysicalRegularFileIfPresent(this.#rootDir, full, norm, false))
          } else if (Array.isArray(activeDb.postCommitUnlinks)) {
            activeDb.postCommitUnlinks.push({ file: full, name: norm })
          }
        }
        return putResult
      }
      const result = typeof activeDb.transaction === 'function' ? activeDb.transaction(runPut) : runPut()
      if (typeof activeDb.transaction !== 'function' && !activeDb.inTransaction && !exclusive) {
        unlinkPhysicalRegularFileIfPresent(this.#rootDir, full, norm, false)
      }
      return { kind: 'artifact', ref: full, sha256: result.sha }
    }
    // Files mode: hold store-wide mutation lease across reservation re-check,
    // pre-image journaling, parent directory creation, and atomic publish so
    // concurrent instances or named ledger commits cannot race past validation.
    this.#acquireFilesTxLease()
    let hasWriteError = false
    let captured = null
    let frame = null
    try {
      if (this.#isReservedKey(norm, null)) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      frame = this.#activeFilesTxFrame()
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true })
      let existing
      try {
        existing = fs.lstatSync(full, { throwIfNoEntry: false })
      } catch (error) {
        if (error.code === 'ENOTDIR') storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        throw error
      }
      if (existing) {
        if (existing.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (existing.isDirectory()) storageError('EISDIR')
        if (!existing.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (exclusive) {
          throw Object.assign(new Error(`EEXIST: blob already exists: ${full}`), { code: 'EEXIST' })
        }
      }
      // Record pre-image BEFORE creating parent directories or publishing, and
      // mark `mutated = true` ONLY INSIDE `onPublished` (after linkSync /
      // renameat2 / atomicRename actually succeeds) so a losing exclusive tx
      // NEVER unlinks an independent winning writer's file.
      captured = frame ? this.#captureFilesPreImage(frame, norm, full) : null
      const snap = captured?.snap ?? null
      // Advance files-mode seqlock epoch to ODD before the first filesystem mutation.
      this.#ensureFilesTxEpochStarted()
      if (snap) {
        this.#ensureHardLinkPin(frame, snap)
      }
      ensurePrivateDirectoryChain(this.#rootDir, path.dirname(full), frame?.createdDirs ?? null)
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true })
      writeAtomicPosixFile(this.#rootDir, full, buf, {
        exclusive,
        createdDirs: frame?.createdDirs ?? null,
        pendingLeases: this.#pendingLeases,
        onPublished: publishedIdentity => {
          if (publishedIdentity && frame?.txContext && publishedIdentity.dev !== undefined && publishedIdentity.ino !== undefined) {
            frame.txContext.publishedInodes?.add(`${publishedIdentity.dev}:${publishedIdentity.ino}`)
          }
          if (snap) {
            snap.mutated = true
            snap.currentDev = publishedIdentity?.dev ?? null
            snap.currentIno = publishedIdentity?.ino ?? null
          }
        },
      })
      if (snap) {
        this.#probeAncestorsCaseSensitivity(norm)
      }
      return { kind: 'artifact', ref: full, sha256: sha256Hex(buf) }
    } catch (error) {
      hasWriteError = true
      throw error
    } finally {
      if (frame && captured?.created && !captured.snap.mutated) {
        this.#removePreImage(frame, captured.snap)
      }
      this.#releaseFilesTxLease({ hasPriorError: hasWriteError })
    }
  }

  writeJson(key, value, options = {}) {
    const bytes = encoder.encode(JSON.stringify(value) + '\n')
    return this.writeBytes(key, bytes, options)
  }

  delete(key) {
    this.#assertFilesTxFence()
    const db = this.#db()
    if (this.#isReadOnly(db)) storageError('WORKFLOW_STORAGE_READ_ONLY')
    const { norm, full } = this.#fullPath(key, undefined, db)
    if (db) {
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true, db })
      let physical
      try {
        physical = fs.lstatSync(full, { throwIfNoEntry: false })
      } catch (error) {
        if (error.code !== 'ENOTDIR') throw error
        physical = null
      }
      if (physical?.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (physical && !physical.isFile()) {
        storageError(physical.isDirectory() ? 'EISDIR' : 'WORKFLOW_STORAGE_UNSAFE_FILE')
      }
      const runDelete = () => {
        const hasRow = Boolean(db.info(norm, { publicOnly: true }))
        if (hasRow) {
          db.remove(norm, { publicOnly: true })
        }
        const alreadyHidden = isHiddenPhysicalInDb(db, norm)
        if (hasRow || (physical && !alreadyHidden)) {
          db.tombstone?.(norm)
          db.markPendingPhysicalDelete?.(norm, full)
        }
        // Even if the key was ALREADY tombstoned (e.g. a previous unlink threw
        // EBUSY), still schedule physical cleanup on commit so retries succeed
        // once the file lock clears.
        if (hasRow || physical) {
          if (typeof db.onCommit === 'function') {
            db.onCommit(() => unlinkPhysicalRegularFileIfPresent(this.#rootDir, full, norm, false))
          } else if (Array.isArray(db.postCommitUnlinks)) {
            db.postCommitUnlinks.push({ file: full, name: norm })
          }
        }
      }
      if (typeof db.transaction === 'function') {
        db.transaction(runDelete)
      } else {
        runDelete()
        if (!db.inTransaction) {
          unlinkPhysicalRegularFileIfPresent(this.#rootDir, full, norm, false)
        }
      }
      return
    }
    this.#acquireFilesTxLease()
    let hasDeleteError = false
    let captured = null
    let frame = null
    try {
      if (this.#isReservedKey(norm, null)) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true })
      let physical
      try {
        physical = fs.lstatSync(full, { throwIfNoEntry: false })
      } catch (error) {
        if (error.code === 'ENOTDIR') return
        throw error
      }
      if (physical) {
        if (physical.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (physical.isDirectory()) storageError('EISDIR')
        if (!physical.isFile()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      }
      frame = this.#activeFilesTxFrame()
      captured = frame && physical ? this.#captureFilesPreImage(frame, norm, full) : null
      const snap = captured?.snap ?? null
      if (physical) {
        this.#ensureFilesTxEpochStarted()
        if (snap) {
          this.#ensureHardLinkPin(frame, snap)
        }
        unlinkPhysicalRegularFileIfPresent(this.#rootDir, full, norm, true, {
          projectRoot: this.#projectRoot,
          platform: this.#platform,
          onUnlinked: () => {
            if (snap) {
              snap.mutated = true
              snap.currentDev = null
              snap.currentIno = null
            }
          },
        })
      }
    } catch (error) {
      hasDeleteError = true
      throw error
    } finally {
      if (frame && captured?.created && !captured.snap.mutated) {
        this.#removePreImage(frame, captured.snap)
      }
      this.#releaseFilesTxLease({ hasPriorError: hasDeleteError })
    }
  }

  usageBytes(prefix = '') {
    this.#assertFilesTxFence()
    const db = this.#db()
    const { norm, full } = this.#fullPath(prefix, { allowEmpty: true }, db)
    return this.#withFilesReadFence(db, () => {
      if (!db && norm && this.#isReservedKey(norm, null)) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      verifyNoSymlinkEscape(this.#rootDir, full, { allowMissingLeaf: true, db })
      let total = 0
      const seenKeys = new Set()
      if (db) {
        const rows = typeof db.listFilesWithSizes === 'function'
          ? db.listFilesWithSizes(norm, { publicOnly: true })
          : (norm
            ? db.q(
              `SELECT f.name, d.size FROM files f JOIN documents d ON d.id = f.doc
               WHERE f.name = ? OR (f.name >= ? AND f.name < ?)`,
            ).all(norm, norm + '/', norm + '0')
            : db.q('SELECT f.name, d.size FROM files f JOIN documents d ON d.id = f.doc').all())
        for (const row of rows) {
          if (norm && row.name !== norm && !row.name.startsWith(norm + '/')) continue
          if (this.#isReservedKey(row.name, db)) continue
          seenKeys.add(row.name)
          total += Number(row.size ?? 0)
        }
      }
      const walkDisk = (dirPath, relPrefix) => {
        if (relPrefix && this.#isReservedKey(relPrefix, db)) return
        const st = fs.lstatSync(dirPath, { throwIfNoEntry: false })
        if (!st) return
        if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
        if (st.isFile()) {
          if (isHiddenPhysicalInDb(db, relPrefix)) return
          if (!seenKeys.has(relPrefix)) total += st.size
          return
        }
        if (!st.isDirectory()) return
        for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
          const childFull = path.join(dirPath, entry.name)
          const childRel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name
          if (this.#isReservedKey(childRel, db)) continue
          const childStat = fs.lstatSync(childFull, { throwIfNoEntry: false })
          if (!childStat) continue
          if (childStat.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
          if (childStat.isDirectory()) walkDisk(childFull, childRel)
          else if (childStat.isFile() && !seenKeys.has(childRel) && !isHiddenPhysicalInDb(db, childRel)) {
            total += childStat.size
          }
        }
      }
      walkDisk(full, norm)
      return total
    }, () => {
      if (!db && norm && this.#isReservedKey(norm, null)) {
        storageError('WORKFLOW_STORAGE_RESERVED_PATH')
      }
      return 0
    })
  }

  generation() {
    this.#assertFilesTxFence()
    const db = this.#db()
    if (!db) return null
    const dataVersion = db.q('PRAGMA data_version').get()?.data_version ?? 0
    const totalChanges = db.q('SELECT total_changes() AS n').get()?.n ?? 0
    const writeGen = Number.isSafeInteger(db.writeGeneration) ? db.writeGeneration : db.generation
    return `${dataVersion}:${totalChanges}:${writeGen}`
  }

  tx(fn) {
    this.#assertOpen?.()
    const db = this.#db()
    if (this.#isReadOnly(db)) storageError('WORKFLOW_STORAGE_READ_ONLY')
    const tag = typeof fn === 'function' ? Object.prototype.toString.call(fn) : ''
    if (tag === '[object AsyncFunction]' || tag === '[object AsyncGeneratorFunction]') {
      storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
    }
    if (db && typeof db.transaction === 'function') {
      return db.transaction(fn)
    }
    this.#assertFilesTxFence()
    this.#acquireFilesTxLease()
    let hasOuterTxError = false
    try {
      const outerFrame = this.#filesTxStack.length ? this.#filesTxStack[this.#filesTxStack.length - 1] : null
      const frame = {
        store: this,
        active: true,
        aborted: false,
        poisoned: false,
        parent: filesTxAsyncStorage.getStore() ?? null,
        txContext: outerFrame?.txContext ?? {
          txId: randomUUID().toLowerCase(),
          pinDir: null,
          pinSeq: 0,
          pinsByOriginalInode: new Map(),
          hardLinkedOrigKeys: new Set(),
          publishedInodes: new Set(),
          restoredHardLinks: new Map(),
          restoredInodeToOriginalKey: new Map(),
        },
        preImages: new Map(),
        foldedPreImages: new Map(),
        createdDirs: [],
      }
      const txProxy = new Proxy(this, {
        get: (target, prop) => {
          if (prop === 'valueOf') {
            return () => {
              target.#assertFilesTxFence(frame)
              return txProxy
            }
          }
          const value = Reflect.get(target, prop, target)
          if (typeof value !== 'function') return value
          return (...args) => {
            target.#assertFilesTxFence(frame)
            const result = value.apply(target, args)
            return result === target ? txProxy : result
          }
        },
      })
      this.#filesTxStack.push(frame)
      let committed = false
      let txError = null
      let hasTxError = false
      try {
        const res = filesTxAsyncStorage.run(frame, () => fn(txProxy))
        if (res && typeof res.then === 'function') {
          frame.aborted = true
          frame.active = false
          try { res.then(() => {}, () => {}) } catch {}
          storageError('WORKFLOW_STORAGE_ASYNC_TRANSACTION')
        }
        if (this.#filesTxRollbackFailed || frame.poisoned) {
          storageError('WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION')
        }
        committed = true
        return res
      } catch (error) {
        txError = error
        hasTxError = true
        hasOuterTxError = true
        throw error
      } finally {
        frame.active = false
        const popped = this.#filesTxStack.pop()
        if (committed) {
          const outer = this.#filesTxStack.length ? this.#filesTxStack[this.#filesTxStack.length - 1] : null
          if (outer && popped) {
            try {
              const mergePlan = []
              for (const [k, snap] of popped.preImages) {
                if (!snap.mutated) continue
                const existingOuter = outer.preImages.get(k)
                const foldedKey = exclusivePublishLockKey(k)
                const aliasedOuter = (!existingOuter || !existingOuter.mutated)
                  ? this.#findAliasedPreImage(outer, k, foldedKey)
                  : null
                mergePlan.push({ k, snap, existingOuter, foldedKey, aliasedOuter })
              }
              for (const { k, snap, existingOuter, foldedKey, aliasedOuter } of mergePlan) {
                if (existingOuter) {
                  if (!existingOuter.mutated) {
                    this.#removePreImage(outer, existingOuter)
                  } else {
                    existingOuter.mutated = true
                    existingOuter.currentDev = snap.currentDev ?? null
                    existingOuter.currentIno = snap.currentIno ?? null
                    continue
                  }
                }
                if (aliasedOuter) {
                  aliasedOuter.mutated = true
                  aliasedOuter.currentDev = snap.currentDev ?? null
                  aliasedOuter.currentIno = snap.currentIno ?? null
                } else {
                  this.#registerPreImage(outer, k, foldedKey, snap)
                }
              }
              outer.createdDirs.push(...popped.createdDirs)
            } catch (mergeError) {
              this.#filesTxRollbackFailed = true
              hasOuterTxError = true
              for (const enclosing of this.#filesTxStack) {
                enclosing.poisoned = true
              }
              throw mergeError
            }
          } else if (!outer && popped) {
            // Mutations are already durably committed on disk. Post-commit pin
            // cleanup is strictly best-effort so transient EIO never reports
            // transaction failure after commit (any leftover `.blobs-tx.pins-*`
            // directory is hidden/reserved and swept on the next clean-epoch write).
            try {
              this.#cleanupTxPins(popped.txContext)
            } catch {}
          }
        } else if (popped) {
          const rollbackErrors = this.#rollbackFilesTxFrame(popped)
          if (this.#filesTxStack.length === 0 && rollbackErrors.length === 0) {
            rollbackErrors.push(...this.#cleanupTxPins(popped.txContext))
          }
          if (rollbackErrors.length > 0) {
            this.#filesTxRollbackFailed = true
            hasOuterTxError = true
            for (const enclosing of this.#filesTxStack) {
              enclosing.poisoned = true
            }
            const allErrors = hasTxError ? [txError, ...rollbackErrors] : rollbackErrors
            throw new AggregateError(
              allErrors,
              `Files-mode blob transaction rollback failed: ${allErrors.map(e => e?.message ?? String(e)).join('; ')}`,
            )
          }
        }
      }
    } catch (error) {
      hasOuterTxError = true
      throw error
    } finally {
      this.#releaseFilesTxLease({ hasPriorError: hasOuterTxError })
    }
  }
}

export function createPiBlobStore(config, storage = null) {
  return new PiBlobStore(config, storage)
}
