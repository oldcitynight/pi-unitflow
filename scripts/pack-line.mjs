// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { fileURLToPath } from 'node:url'
import { execFileSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { gunzipSync } from 'node:zlib'
import assert from 'node:assert/strict'
import manifest from '../package.json' with { type: 'json' }
import lines from '../compat/lines.json' with { type: 'json' }
import { compatibility, peerPackageForLine } from '../compat/pi-shims.mjs'
import { acquireFileLease } from '../platform/lease.mjs'
import { atomicRename, syncDirectory } from '../platform/fs.mjs'

const root = fileURLToPath(new URL('../', import.meta.url))
const json = (dir, name, data) => {
  const filePath = path.join(dir, name)
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2) + '\n', { mode: 0o644 })
  if (process.platform !== 'win32') {
    fs.chmodSync(filePath, 0o644)
  }
}
const sum = bytes => createHash('sha256').update(bytes).digest('hex')
const sum512 = bytes => createHash('sha512').update(bytes).digest('hex')
const measureBytes = bytes => ({ size: bytes.length, sha256: sum(bytes), sha512: sum512(bytes) })
const ARCHIVE_PREFIX = manifest.name.replace(/^@/, '').replace('/', '-') + '-'
const archiveName = row => ARCHIVE_PREFIX + row.packageVersion + '.tgz'
const sleepBuffer = new Int32Array(new SharedArrayBuffer(4))

const TX_MANIFEST = '.pack-tx.json'
const TX_EPOCH = '.pack-tx.epoch'
const STAGE_PREFIX = '.pack-stage-'
const STAGING_ALT_PREFIX = '.pack-staging-'
const BACKUP_PREFIX = '.pack-backup-'
const LOCK_NAME = '.pack-manifest.lock'
const LOCK_OWNER_NAME = LOCK_NAME + '.owner'
const COMPAT_NAME = 'PI-COMPATIBILITY.json'
const SUMS_NAME = 'SHA256SUMS.json'
const SHA256_RE = /^[0-9a-f]{64}$/
const SHA512_RE = /^[0-9a-f]{128}$/
const SAFE_TX_ID_RE = /^[A-Za-z0-9._-]+$/
const STAGE_DIR_RE = /^\.pack-stag(?:e|ing)-[A-Za-z0-9._-]+$/
const BACKUP_DIR_RE = /^\.pack-backup-[A-Za-z0-9._-]+$/
const ORPHAN_STAGE_DIR_RE = /^\.pack-stag(?:e|ing)-(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})$/i
const ORPHAN_BACKUP_DIR_RE = /^\.pack-backup-(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})$/i
const ORPHAN_TX_INIT_RE = /^\.pack-tx\.(?:json\.staging|epoch\.heal)\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const READ_ONLY_LOCK_ERRORS = new Set(['EROFS', 'EACCES', 'EPERM'])
const READ_ONLY_SEQLOCK_ATTEMPTS = 5
const MAX_TAR_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
const CORE_LINE_FIELDS = ['minor', 'minimum', 'verified', 'era', 'patches', 'peer']
const ALL_LINE_FIELDS = [
  ...CORE_LINE_FIELDS,
  'packageName',
  'piAiPackage',
  'piAi',
  'declarationChanges',
  'features',
  'integrity',
  'protocol',
  'platforms',
]
const KNOWN_EMBEDDED_COMPAT_FIELDS = new Set([
  'slot',
  'packageVersion',
  'archive',
  ...ALL_LINE_FIELDS,
  'piRange',
  'range',
  'hostRange',
  'versions',
  'line',
])
const OUTER_COMPAT_ONLY_FIELDS = new Set([
  'size',
  'sha256',
  'sha512',
  'archive',
  'piRange',
  'range',
  'versions',
  // Synthetic generation/marker fields used by existing pack WAL/seqlock regression harnesses.
  'gen',
  'generation',
  'marker',
  'v',
])

function expectedPeerRange(line) {
  const ranges = []
  for (const patch of line.patches) {
    if (ranges.at(-1)?.end === patch - 1) ranges.at(-1).end = patch
    else ranges.push({ start: patch, end: patch })
  }
  return ranges.map(({ start, end }) =>
    start === end ? line.minor + '.' + start : '>=' + line.minor + '.' + start + ' <=' + line.minor + '.' + end).join(' || ')
}

function deepEqualJson(a, b) {
  if (Object.is(a, b)) return true
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false
  if (Array.isArray(a) !== Array.isArray(b)) return false
  if (Array.isArray(a)) {
    if (a.length !== b.length) return false
    for (let i = 0; i < a.length; i++) {
      if (!deepEqualJson(a[i], b[i])) return false
    }
    return true
  }
  const keysA = Object.keys(a)
  const keysB = Object.keys(b)
  if (keysA.length !== keysB.length) return false
  for (const key of keysA) {
    if (!Object.hasOwn(b, key) || !deepEqualJson(a[key], b[key])) return false
  }
  return true
}

function isSafeTargetName(name) {
  return typeof name === 'string' &&
    name.length > 0 &&
    name !== '.' &&
    name !== '..' &&
    !name.includes('/') &&
    !name.includes('\\') &&
    !name.includes('\0') &&
    path.basename(name) === name &&
    name !== TX_MANIFEST &&
    name !== TX_EPOCH &&
    !name.startsWith(LOCK_NAME) &&
    !name.startsWith(STAGE_PREFIX) &&
    !name.startsWith(STAGING_ALT_PREFIX) &&
    !name.startsWith(BACKUP_PREFIX)
}

function lstatOrNull(filePath) {
  try {
    return fs.lstatSync(filePath)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

function statOrNull(filePath) {
  try {
    return fs.statSync(filePath)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

function lstatBigIntOrNull(filePath) {
  try {
    return fs.lstatSync(filePath, { bigint: true })
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

function statBigIntOrNull(filePath) {
  try {
    return fs.statSync(filePath, { bigint: true })
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

function inodeKey(st) {
  if (!st || st.dev == null || st.ino == null) return null
  return String(st.dev) + ':' + String(st.ino)
}

function sameInode(a, b) {
  const ka = inodeKey(a)
  return ka !== null && ka === inodeKey(b)
}

function swapCase(name) {
  let out = ''
  for (let i = 0; i < name.length; i++) {
    const ch = name[i]
    const lower = ch.toLowerCase()
    const upper = ch.toUpperCase()
    if (ch !== lower) out += lower
    else if (ch !== upper) out += upper
    else out += ch
  }
  return out
}

function foldCase(name) {
  return name.toLowerCase()
}

function isRegularFile(filePath) {
  const st = statOrNull(filePath)
  return Boolean(st?.isFile())
}

function canonicalizePath(targetPath) {
  const abs = path.resolve(targetPath)
  const missing = []
  let cur = abs
  while (true) {
    try {
      const real = fs.realpathSync(cur)
      return missing.length ? path.join(real, ...missing) : real
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error
      const parent = path.dirname(cur)
      if (parent === cur) return abs
      missing.unshift(path.basename(cur))
      cur = parent
    }
  }
}

// Probe per-directory case-insensitivity purely via read-only readdirSync + lstatSync
// on alternate-cased filenames (never assuming OS name alone and never mutating disk).
function isDirectoryCaseInsensitive(dir, cache = new Map()) {
  const canonicalDir = canonicalizePath(dir)
  if (cache.has(canonicalDir)) return cache.get(canonicalDir)

  let entries
  try {
    entries = fs.readdirSync(canonicalDir)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') {
      const parent = path.dirname(canonicalDir)
      const result = parent !== canonicalDir ? isDirectoryCaseInsensitive(parent, cache) : false
      cache.set(canonicalDir, result)
      return result
    }
    if (error?.code === 'EACCES' || error?.code === 'EPERM') {
      cache.set(canonicalDir, false)
      return false
    }
    throw error
  }

  const entrySet = new Set(entries)
  const foldedSeen = new Map()
  for (const entry of entries) {
    const folded = foldCase(entry)
    const prev = foldedSeen.get(folded)
    if (prev !== undefined && prev !== entry) {
      cache.set(canonicalDir, false)
      return false
    }
    foldedSeen.set(folded, entry)
  }

  const casedEntries = entries
    .filter(name => swapCase(name) !== name)
    .sort((a, b) => Number(a.startsWith('.')) - Number(b.startsWith('.')))

  let probed = false
  for (const entry of casedEntries.slice(0, 64)) {
    const origStat = lstatBigIntOrNull(path.join(canonicalDir, entry))
    if (origStat === null) continue
    const candidates = new Set([swapCase(entry), entry.toUpperCase(), entry.toLowerCase()])
    candidates.delete(entry)
    for (const altName of candidates) {
      if (entrySet.has(altName)) continue
      probed = true
      const altStat = lstatBigIntOrNull(path.join(canonicalDir, altName))
      if (altStat !== null && sameInode(origStat, altStat)) {
        cache.set(canonicalDir, true)
        return true
      }
    }
  }

  if (!probed) {
    const parent = path.dirname(canonicalDir)
    if (parent !== canonicalDir) {
      const curStat = statBigIntOrNull(canonicalDir)
      const parentStat = statBigIntOrNull(parent)
      if (curStat && parentStat && String(curStat.dev) === String(parentStat.dev)) {
        const result = isDirectoryCaseInsensitive(parent, cache)
        cache.set(canonicalDir, result)
        return result
      }
    }
  }

  cache.set(canonicalDir, false)
  return false
}

function isSameDirectory(dirA, dirB, statB, ciCache) {
  if (dirA === dirB) return true
  const statA = statBigIntOrNull(dirA)
  if (sameInode(statA, statB)) return true
  const parentA = path.dirname(dirA)
  const parentB = path.dirname(dirB)
  if (parentA === dirA || parentB === dirB) {
    return dirA === dirB || (isDirectoryCaseInsensitive(dirB, ciCache) && foldCase(dirA) === foldCase(dirB))
  }
  if (foldCase(path.basename(dirA)) !== foldCase(path.basename(dirB))) return false
  const parentBStat = statBigIntOrNull(parentB)
  return isSameDirectory(parentA, parentB, parentBStat, ciCache) && isDirectoryCaseInsensitive(parentB, ciCache)
}

function buildSymlinkAliasContext(out, mutatedNames, realOut = fs.realpathSync(out)) {
  const realOutStat = statBigIntOrNull(realOut)
  const mutatedRealPaths = new Map()
  const mutatedFoldedNames = new Map()
  const mutatedInodes = new Map()
  for (const name of mutatedNames) {
    const fullPath = path.join(realOut, name)
    mutatedRealPaths.set(fullPath, name)
    const folded = foldCase(name)
    if (!mutatedFoldedNames.has(folded)) mutatedFoldedNames.set(folded, name)
    const lst = lstatBigIntOrNull(fullPath)
    if (lst !== null) {
      const lkey = inodeKey(lst)
      if (lkey !== null && !mutatedInodes.has(lkey)) mutatedInodes.set(lkey, name)
      if (lst.isSymbolicLink()) {
        try {
          const st = statBigIntOrNull(fullPath)
          const skey = inodeKey(st)
          if (skey !== null && !mutatedInodes.has(skey)) mutatedInodes.set(skey, name)
        } catch (error) {
          if (error?.code !== 'ELOOP') throw error
        }
      }
    }
  }
  return {
    realOut,
    realOutStat,
    mutatedRealPaths,
    mutatedFoldedNames,
    mutatedInodes,
    ciCache: new Map(),
  }
}

// Walk a retained symlink archive hop-by-hop and fail closed if ANY hop OR final
// target aliases a path mutated by this publication (incoming archives, manifests,
// WAL, or lock files) by ANY of:
//   1. Exact canonical path equality;
//   2. Case-folded path equality when the containing directory is case-insensitive;
//   3. Physical (dev, ino) equality on any hop or the resolved final target.
function assertNoSymlinkTargetAlias(out, file, aliasCtx) {
  const throwConflict = targetName => {
    throw Object.assign(
      new Error('PACK_SYMLINK_ALIAS_CONFLICT: retained symlink archive ' + file + ' aliases incoming target ' + targetName),
      { code: 'PACK_SYMLINK_ALIAS_CONFLICT', file, target: targetName },
    )
  }
  const checkCandidate = (candidatePath, candidateParent, candidateBase) => {
    if (aliasCtx.mutatedRealPaths.has(candidatePath)) {
      throwConflict(aliasCtx.mutatedRealPaths.get(candidatePath))
    }
    if (isSameDirectory(candidateParent, aliasCtx.realOut, aliasCtx.realOutStat, aliasCtx.ciCache)) {
      const exactInOut = aliasCtx.mutatedRealPaths.get(path.join(aliasCtx.realOut, candidateBase))
      if (exactInOut !== undefined) {
        throwConflict(exactInOut)
      }
      const folded = foldCase(candidateBase)
      if (
        aliasCtx.mutatedFoldedNames.has(folded) &&
        (isDirectoryCaseInsensitive(aliasCtx.realOut, aliasCtx.ciCache) ||
          isDirectoryCaseInsensitive(candidateParent, aliasCtx.ciCache))
      ) {
        throwConflict(aliasCtx.mutatedFoldedNames.get(folded))
      }
    }
    const hopLstat = lstatBigIntOrNull(candidatePath)
    const hopLkey = inodeKey(hopLstat)
    if (hopLkey !== null && aliasCtx.mutatedInodes.has(hopLkey)) {
      throwConflict(aliasCtx.mutatedInodes.get(hopLkey))
    }
  }

  let current = path.join(aliasCtx.realOut, file)
  checkCandidate(current, aliasCtx.realOut, file)
  for (let hop = 0; hop < 40; hop++) {
    const st = lstatBigIntOrNull(current)
    if (st === null) return
    if (!st.isSymbolicLink()) {
      const finalStat = statBigIntOrNull(current)
      const finalKey = inodeKey(finalStat)
      if (finalKey !== null && aliasCtx.mutatedInodes.has(finalKey)) {
        throwConflict(aliasCtx.mutatedInodes.get(finalKey))
      }
      return
    }
    const linkTarget = fs.readlinkSync(current)
    const nextRaw = path.resolve(path.dirname(current), linkTarget)
    const nextParent = canonicalizePath(path.dirname(nextRaw))
    const nextBase = path.basename(nextRaw)
    const nextCanonical = path.join(nextParent, nextBase)
    checkCandidate(nextCanonical, nextParent, nextBase)
    current = nextCanonical
  }
  throw Object.assign(new Error('ELOOP: too many symbolic links encountered: ' + file), { code: 'ELOOP', file })
}

function unlinkIfPresent(filePath) {
  try {
    fs.unlinkSync(filePath)
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error
  }
}

// Write a new file exclusively ('wx') inside a private WAL stage/backup directory
// and fsync it before closing. Never truncates or opens an existing target with 'w'.
function writeNewFileSynced(dir, name, bytes, mode = 0o644) {
  const targetMode = typeof mode === 'number' ? (mode & 0o7777) : 0o644
  const filePath = path.join(dir, name)
  const fd = fs.openSync(filePath, 'wx', targetMode)
  try {
    fs.writeFileSync(fd, bytes)
    if (process.platform !== 'win32') {
      fs.fchmodSync(fd, targetMode)
    }
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
}

// Atomically publish or restore a regular file via temp file ('wx') + fsync + rename.
// Never opens an existing published target with truncating 'w' (safe under ENOSPC).
// On POSIX, always applies fchmodSync(fd, ...) before fsyncSync so restrictive caller
// umasks (e.g. 0400 stripping owner-read, 0111, 0077) can never create unreadable temp,
// WAL, epoch, manifest, or archive files — and never mutates process.umask(). When
// exactMode is requested, preserves full 0o7777 special bits (setuid/setgid/sticky).
function writeFileAtomic(dir, name, bytes, { mode = 0o644, exactMode = false, stageDir = dir, onRenamed = null } = {}) {
  const targetMode = typeof mode === 'number' ? (mode & 0o7777) : 0o644
  const openMode = (exactMode && process.platform !== 'win32') ? 0o600 : (targetMode & 0o777)
  const staged = path.join(stageDir, '.' + name + '.' + randomUUID() + '.tmp')
  const targetPath = path.join(dir, name)
  const fd = fs.openSync(staged, 'wx', openMode)
  let renamed = false
  try {
    try {
      fs.writeFileSync(fd, bytes)
      if (process.platform !== 'win32') {
        fs.fchmodSync(fd, exactMode ? targetMode : (targetMode & 0o777))
      }
      fs.fsyncSync(fd)
    } finally {
      fs.closeSync(fd)
    }
    atomicRename(staged, targetPath)
    renamed = true
    if (typeof onRenamed === 'function') {
      onRenamed()
    }
    if (exactMode && process.platform !== 'win32') {
      const st = fs.lstatSync(targetPath)
      if (st.isFile() && (st.mode & 0o7777) !== targetMode) {
        fs.chmodSync(targetPath, targetMode)
      }
    }
  } finally {
    if (!renamed) {
      try { fs.rmSync(staged, { force: true }) } catch {}
    }
  }
}

// Atomically restore a pre-existing symlink entry via temp symlink + rename.
function writeSymlinkAtomic(dir, name, linkTarget, { stageDir = dir } = {}) {
  const targetPath = path.join(dir, name)
  const staged = path.join(stageDir, '.' + name + '.' + randomUUID() + '.sym.tmp')
  let renamed = false
  try {
    fs.symlinkSync(linkTarget, staged)
    atomicRename(staged, targetPath)
    renamed = true
  } finally {
    if (!renamed) {
      try { fs.rmSync(staged, { force: true }) } catch {}
    }
  }
}

// Pending-release pack lock registry (keyed by resolved canonical lock path).
// When `lease.release()` throws a transient fault (such as EIO while unlinking
// `.pack-manifest.lock.owner` on the `wx` backend), retaining the lease handle
// and draining it before the next acquisition prevents stranding the sentinel
// and permanently wedging subsequent calls with `PACK_MANIFEST_BUSY`.
const pendingPackLeaseReleases = new Map()

function resolvePackLockKey(lockPath) {
  try {
    return canonicalizePath(lockPath)
  } catch {
    return path.resolve(lockPath)
  }
}

function retainPendingPackLease(lockKey, lease) {
  let pending = pendingPackLeaseReleases.get(lockKey)
  if (!pending) {
    pending = new Set()
    pendingPackLeaseReleases.set(lockKey, pending)
  }
  pending.add(lease)
}

function drainPendingPackLeases(lockPath, fallbackKey = null) {
  const keys = new Set([resolvePackLockKey(lockPath), path.resolve(lockPath)])
  if (fallbackKey) keys.add(fallbackKey)
  let firstError = null
  for (const key of keys) {
    const pending = pendingPackLeaseReleases.get(key)
    if (!pending || pending.size === 0) continue
    for (const lease of [...pending]) {
      try {
        lease.release()
        pending.delete(lease)
      } catch (error) {
        if (error?.code === 'LOCK_OWNERSHIP_CHANGED') {
          pending.delete(lease)
        }
        if (firstError === null) firstError = error
      }
    }
    if (pending.size === 0) {
      pendingPackLeaseReleases.delete(key)
    }
  }
  if (firstError !== null) {
    throw firstError
  }
}

function releasePackLease(lockKey, lease) {
  try {
    lease.release()
    const pending = pendingPackLeaseReleases.get(lockKey)
    if (pending) {
      pending.delete(lease)
      if (pending.size === 0) pendingPackLeaseReleases.delete(lockKey)
    }
  } catch (error) {
    if (error?.code !== 'LOCK_OWNERSHIP_CHANGED') {
      retainPendingPackLease(lockKey, lease)
    }
    throw error
  }
}

function acquirePackLease(lockPath, timeoutMs = 30000) {
  const lockKey = resolvePackLockKey(lockPath)
  const deadline = Date.now() + timeoutMs
  for (let attempt = 0; ; attempt++) {
    drainPendingPackLeases(lockPath, lockKey)
    try {
      const lease = acquireFileLease(lockPath, { busy: 'PACK_MANIFEST_BUSY' })
      lease.lockKey = lockKey
      return lease
    } catch (error) {
      if (error?.code !== 'PACK_MANIFEST_BUSY' || Date.now() >= deadline) throw error
      const waitMs = Math.min(100, 10 * 2 ** Math.min(attempt, 4))
      Atomics.wait(sleepBuffer, 0, 0, Math.min(waitMs, Math.max(1, deadline - Date.now())))
    }
  }
}

function walCorruptError(message, extra = {}) {
  return Object.assign(new Error('PACK_WAL_CORRUPT: ' + message), {
    code: 'PACK_WAL_CORRUPT',
    ...extra,
  })
}

function assertSafeWalDirPath(out, dirName, pattern, label) {
  if (typeof dirName !== 'string' || !pattern.test(dirName)) {
    throw walCorruptError('Invalid ' + label)
  }
  const outResolved = path.resolve(out)
  const dirPath = path.resolve(outResolved, dirName)
  if (path.dirname(dirPath) !== outResolved || path.basename(dirPath) !== dirName) {
    throw walCorruptError(label + ' escapes output directory')
  }
  const st = lstatOrNull(dirPath)
  if (st !== null) {
    if (!st.isDirectory()) {
      throw walCorruptError(label + ' must be a real directory: ' + dirName)
    }
    const realOut = fs.realpathSync(outResolved)
    const realDir = fs.realpathSync(dirPath)
    if (path.dirname(realDir) !== realOut || path.basename(realDir) !== dirName) {
      throw walCorruptError(label + ' resolves outside output directory: ' + dirName)
    }
  }
  return { dirPath, exists: st !== null }
}

function mkdirWithMode(dirPath, mode) {
  fs.mkdirSync(dirPath, { mode })
  if (process.platform !== 'win32') {
    fs.chmodSync(dirPath, mode)
  }
}

function makeAccessibleTempDir(prefix, mode = 0o700) {
  const dirPath = fs.mkdtempSync(prefix)
  if (process.platform !== 'win32') {
    fs.chmodSync(dirPath, mode)
  }
  return dirPath
}

function mkdirRecursiveWithMode(dirPath, mode = 0o755) {
  const resolved = path.resolve(dirPath)
  const missing = []
  let cur = resolved
  while (true) {
    const st = lstatOrNull(cur)
    if (st !== null) {
      if (st.isDirectory()) break
      if (st.isSymbolicLink()) {
        const targetStat = statOrNull(cur)
        if (targetStat?.isDirectory()) break
      }
      throw Object.assign(new Error('EEXIST: path exists and is not a directory: ' + cur), { code: 'EEXIST', path: cur })
    }
    const parent = path.dirname(cur)
    if (parent === cur) break
    missing.unshift(cur)
    cur = parent
  }
  for (const dir of missing) {
    try {
      mkdirWithMode(dir, mode)
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error
      const st = statOrNull(dir)
      if (!st?.isDirectory()) throw error
    }
  }
}

function ensureWalStageDir(out, stageDirName) {
  const { dirPath, exists } = assertSafeWalDirPath(out, stageDirName, STAGE_DIR_RE, 'stageDir')
  if (!exists) {
    mkdirWithMode(dirPath, 0o700)
    assertSafeWalDirPath(out, stageDirName, STAGE_DIR_RE, 'stageDir')
  }
  return dirPath
}

function safeRemoveWalDir(out, dirName, pattern, label) {
  const { dirPath, exists } = assertSafeWalDirPath(out, dirName, pattern, label)
  if (exists) {
    fs.rmSync(dirPath, { recursive: true, force: true })
    if (lstatOrNull(dirPath) !== null) {
      throw Object.assign(
        new Error('EBUSY: WAL ' + label + ' still present after removal: ' + dirName),
        { code: 'EBUSY', file: dirName },
      )
    }
  }
}

// Atomically publish the initial WAL record BEFORE creating stageDir or backupDir
// using a dedicated non-.tmp staging file (.pack-tx.json.staging.<uuid>) so a crash
// at any point before WAL publication can never leave untracked stage/backup dirs
// and orphan recovery sweeps any incomplete staging file cleanly.
function writeInitialTxJournal(out, txRecord) {
  const bytes = Buffer.from(JSON.stringify(txRecord, null, 2) + '\n', 'utf8')
  const staged = path.join(out, TX_MANIFEST + '.staging.' + randomUUID())
  const targetPath = path.join(out, TX_MANIFEST)
  const fd = fs.openSync(staged, 'wx', 0o600)
  let renamed = false
  try {
    try {
      fs.writeFileSync(fd, bytes)
      if (process.platform !== 'win32') {
        fs.fchmodSync(fd, 0o600)
      }
      fs.fsyncSync(fd)
    } finally {
      fs.closeSync(fd)
    }
    atomicRename(staged, targetPath)
    renamed = true
  } finally {
    if (!renamed) {
      try { fs.rmSync(staged, { force: true }) } catch {}
    }
  }
  syncDirectory(out)
}

function writeTxJournal(out, txRecord) {
  const stageDir = ensureWalStageDir(out, txRecord.stageDir)
  const bytes = Buffer.from(JSON.stringify(txRecord, null, 2) + '\n', 'utf8')
  writeFileAtomic(out, TX_MANIFEST, bytes, { stageDir })
  syncDirectory(out)
}

function validateTxRecord(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw walCorruptError('Transaction journal must be a JSON object')
  }
  if (raw.version !== 1) {
    throw walCorruptError('Unsupported WAL version: ' + raw.version)
  }
  if (typeof raw.txId !== 'string' || raw.txId === '.' || raw.txId === '..' || !SAFE_TX_ID_RE.test(raw.txId)) {
    throw walCorruptError('Invalid txId')
  }
  if (!['STAGING', 'PREPARING', 'COMMITTING', 'COMMITTED', 'ABORTING', 'ABORTED'].includes(raw.phase)) {
    throw walCorruptError('Invalid WAL phase: ' + raw.phase)
  }
  if (raw.stageDir !== undefined && raw.stagingDir !== undefined && raw.stageDir !== raw.stagingDir) {
    throw walCorruptError('Contradictory stageDir and stagingDir')
  }
  const resolvedStageDir = raw.stageDir ?? (raw.phase === 'STAGING' ? raw.stagingDir : undefined)
  const validStageDir =
    typeof resolvedStageDir === 'string' &&
    STAGE_DIR_RE.test(resolvedStageDir) &&
    (resolvedStageDir === STAGE_PREFIX + raw.txId ||
      (raw.phase === 'STAGING' && resolvedStageDir === STAGING_ALT_PREFIX + raw.txId))
  if (!validStageDir) {
    throw walCorruptError('Invalid stageDir')
  }
  if (raw.stageDir === undefined) {
    raw.stageDir = resolvedStageDir
  }
  if (typeof raw.backupDir !== 'string' || !BACKUP_DIR_RE.test(raw.backupDir) || raw.backupDir !== BACKUP_PREFIX + raw.txId) {
    throw walCorruptError('Invalid backupDir')
  }
  if (!Array.isArray(raw.targets) || (raw.phase !== 'STAGING' && raw.targets.length === 0)) {
    throw walCorruptError('WAL targets must be a non-empty array')
  }
  const seenTargets = new Set()
  const seenFoldedTargets = new Set()
  for (const entry of raw.targets) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw walCorruptError('Invalid target entry')
    }
    const foldedName = typeof entry.name === 'string' ? foldCase(entry.name) : ''
    if (!isSafeTargetName(entry.name) || seenTargets.has(entry.name) || seenFoldedTargets.has(foldedName)) {
      throw walCorruptError('Invalid or duplicate target name: ' + entry.name)
    }
    seenTargets.add(entry.name)
    seenFoldedTargets.add(foldedName)
    if (typeof entry.expectedSha256 !== 'string' || !SHA256_RE.test(entry.expectedSha256)) {
      throw walCorruptError('Invalid expectedSha256 for ' + entry.name)
    }
    if (entry.expectedSize !== undefined && (!Number.isSafeInteger(entry.expectedSize) || entry.expectedSize < 0)) {
      throw walCorruptError('Invalid expectedSize for ' + entry.name)
    }
    if (entry.expectedSha512 !== undefined && (typeof entry.expectedSha512 !== 'string' || !SHA512_RE.test(entry.expectedSha512))) {
      throw walCorruptError('Invalid expectedSha512 for ' + entry.name)
    }
    if (!Object.hasOwn(entry, 'preImage')) {
      throw walCorruptError('Missing preImage for ' + entry.name)
    }
    const pre = entry.preImage
    if (!pre || typeof pre !== 'object' || Array.isArray(pre) || !Object.hasOwn(pre, 'kind')) {
      throw walCorruptError('Missing preImage for ' + entry.name)
    }
    if (pre.kind === 'absent') {
      continue
    }
    if (pre.kind === 'symlink') {
      if (typeof pre.target !== 'string' || pre.target.length === 0 || pre.target.includes('\0')) {
        throw walCorruptError('Invalid symlink preImage target for ' + entry.name)
      }
      continue
    }
    if (pre.kind === 'file') {
      if (typeof pre.sha256 !== 'string' || !SHA256_RE.test(pre.sha256)) {
        throw walCorruptError('Invalid file preImage sha256 for ' + entry.name)
      }
      if (!Number.isSafeInteger(pre.size) || pre.size < 0) {
        throw walCorruptError('Invalid file preImage size for ' + entry.name)
      }
      if (pre.sha512 !== undefined && (typeof pre.sha512 !== 'string' || !SHA512_RE.test(pre.sha512))) {
        throw walCorruptError('Invalid file preImage sha512 for ' + entry.name)
      }
      if (!isSafeTargetName(pre.backupFile)) {
        throw walCorruptError('Invalid file preImage backupFile for ' + entry.name)
      }
      if (pre.mode !== undefined && (!Number.isInteger(pre.mode) || pre.mode < 0 || pre.mode > 0o7777)) {
        throw walCorruptError('Invalid file preImage mode for ' + entry.name)
      }
      continue
    }
    throw walCorruptError('Unknown preImage kind for ' + entry.name + ': ' + pre.kind)
  }
  return raw
}

function bytesMatchExpected(bytes, expected) {
  const actual = measureBytes(bytes)
  if (actual.sha256 !== expected.expectedSha256) return false
  if (expected.expectedSize !== undefined && actual.size !== expected.expectedSize) return false
  if (expected.expectedSha512 !== undefined && actual.sha512 !== expected.expectedSha512) return false
  return true
}

function bytesMatchPreImage(bytes, pre) {
  const actual = measureBytes(bytes)
  if (actual.size !== pre.size) return false
  if (actual.sha256 !== pre.sha256) return false
  if (pre.sha512 !== undefined && actual.sha512 !== pre.sha512) return false
  return true
}

function snapshotPreImage(targetPath, name) {
  const st = lstatOrNull(targetPath)
  if (st === null) {
    return { kind: 'absent' }
  }
  if (st.isSymbolicLink()) {
    return { kind: 'symlink', target: fs.readlinkSync(targetPath) }
  }
  if (st.isFile()) {
    const bytes = fs.readFileSync(targetPath)
    const digest = measureBytes(bytes)
    return {
      kind: 'file',
      bytes,
      size: digest.size,
      sha256: digest.sha256,
      sha512: digest.sha512,
      mode: st.mode & 0o7777,
    }
  }
  throw Object.assign(
    new Error('PACK_UNSUPPORTED_TARGET_TYPE: ' + name),
    { code: 'PACK_UNSUPPORTED_TARGET_TYPE', file: name },
  )
}

function readPriorManifestBytes(out, name, preImage) {
  if (preImage.kind === 'absent') return null
  if (preImage.kind === 'file') return preImage.bytes
  // Symlink pre-image: follow link to read prior manifest content if target exists.
  const targetPath = path.join(out, name)
  const st = statOrNull(targetPath)
  if (st === null) return null
  if (!st.isFile()) {
    throw Object.assign(
      new Error('PACK_UNSUPPORTED_TARGET_TYPE: ' + name),
      { code: 'PACK_UNSUPPORTED_TARGET_TYPE', file: name },
    )
  }
  return fs.readFileSync(targetPath)
}

function stampReceiptDigests(receipt, digest) {
  if (!Object.hasOwn(receipt, 'size') && !Object.hasOwn(receipt, 'sha256') && !Object.hasOwn(receipt, 'sha512')) {
    return receipt
  }
  const updated = { ...receipt }
  if (Object.hasOwn(updated, 'size')) updated.size = digest.size
  if (Object.hasOwn(updated, 'sha256')) updated.sha256 = digest.sha256
  if (Object.hasOwn(updated, 'sha512')) updated.sha512 = digest.sha512
  return updated
}

function matchesPreImage(out, entry) {
  const targetPath = path.join(out, entry.name)
  const current = lstatOrNull(targetPath)
  const pre = entry.preImage
  if (pre.kind === 'absent') {
    return current === null
  }
  if (pre.kind === 'symlink') {
    return Boolean(current?.isSymbolicLink() && fs.readlinkSync(targetPath) === pre.target)
  }
  if (!current?.isFile()) return false
  const currentBytes = fs.readFileSync(targetPath)
  if (!bytesMatchPreImage(currentBytes, pre)) return false
  if (process.platform !== 'win32' && typeof pre.mode === 'number' && (current.mode & 0o7777) !== (pre.mode & 0o7777)) {
    return false
  }
  return true
}

// Verify EVERY WAL-listed backup file's regular-file status, byte length, and SHA-256/SHA-512
// BEFORE mutating any target in out/. Fails closed with PACK_WAL_CORRUPT if any existing
// backup is corrupted or any needed backup is missing.
function verifyRollbackBackups(out, backupDir, targets) {
  const verifiedBackups = new Map()
  for (const entry of targets) {
    const pre = entry.preImage
    if (pre.kind !== 'file') continue
    const needsRestore = !matchesPreImage(out, entry)
    const backupPath = path.join(backupDir, pre.backupFile)
    const backupStat = lstatOrNull(backupPath)
    if (backupStat === null) {
      if (needsRestore) {
        throw walCorruptError('Missing backup pre-image: ' + pre.backupFile)
      }
      continue
    }
    if (!backupStat.isFile()) {
      throw walCorruptError('Non-regular backup pre-image: ' + pre.backupFile)
    }
    const backupBytes = fs.readFileSync(backupPath)
    if (!bytesMatchPreImage(backupBytes, pre)) {
      throw walCorruptError('Corrupted backup pre-image checksum or size: ' + pre.backupFile)
    }
    verifiedBackups.set(entry.name, backupBytes)
  }
  return verifiedBackups
}

function restorePreImage(out, backupDir, entry, stageDir, verifiedBackups = null) {
  if (matchesPreImage(out, entry)) return
  const targetPath = path.join(out, entry.name)
  const pre = entry.preImage
  if (!pre || typeof pre !== 'object') {
    throw walCorruptError('Missing preImage for ' + entry.name)
  }
  if (pre.kind === 'absent') {
    unlinkIfPresent(targetPath)
    return
  }
  if (pre.kind === 'symlink') {
    writeSymlinkAtomic(out, entry.name, pre.target, { stageDir })
    return
  }
  if (pre.kind !== 'file') {
    throw walCorruptError('Unknown preImage kind for ' + entry.name + ': ' + pre.kind)
  }
  let backupBytes = verifiedBackups?.get(entry.name)
  if (backupBytes === undefined) {
    const backupPath = path.join(backupDir, pre.backupFile)
    const backupStat = lstatOrNull(backupPath)
    if (!backupStat?.isFile()) {
      throw walCorruptError('Missing or non-regular backup pre-image: ' + pre.backupFile)
    }
    backupBytes = fs.readFileSync(backupPath)
  }
  if (!bytesMatchPreImage(backupBytes, pre)) {
    throw walCorruptError('Corrupted backup pre-image checksum or size: ' + pre.backupFile)
  }
  writeFileAtomic(out, entry.name, backupBytes, {
    mode: typeof pre.mode === 'number' ? pre.mode : 0o644,
    exactMode: typeof pre.mode === 'number',
    stageDir,
  })
}

function readEpochSnapshot(outDir) {
  const epochPath = path.join(outDir, TX_EPOCH)
  const st = lstatBigIntOrNull(epochPath)
  if (st === null) {
    return { present: false, seq: 0, txId: null, stat: null, raw: null, race: false }
  }
  if (!st.isFile()) {
    throw walCorruptError('Epoch file is not a regular file: ' + TX_EPOCH)
  }
  let raw
  try {
    raw = fs.readFileSync(epochPath, 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT') {
      return { present: false, seq: 0, txId: null, stat: null, raw: null, race: true }
    }
    throw error
  }
  const stAfter = lstatBigIntOrNull(epochPath)
  if (stAfter === null || !sameInode(st, stAfter)) {
    return { present: true, seq: 0, txId: null, stat: stAfter, raw, race: true }
  }
  let parsed
  try {
    parsed = JSON.parse(raw)
  } catch (error) {
    if (error instanceof SyntaxError) {
      throw walCorruptError('Malformed epoch JSON in ' + TX_EPOCH, { cause: error })
    }
    throw error
  }
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    !Number.isSafeInteger(parsed.seq) ||
    parsed.seq < 0 ||
    typeof parsed.txId !== 'string' ||
    parsed.txId === '.' ||
    parsed.txId === '..' ||
    !SAFE_TX_ID_RE.test(parsed.txId)
  ) {
    throw walCorruptError('Invalid epoch payload in ' + TX_EPOCH)
  }
  return { present: true, seq: parsed.seq, txId: parsed.txId, stat: st, raw, race: false }
}

function sameEpochSnapshot(a, b) {
  if (!a || !b || a.race || b.race) return false
  if (a.present !== b.present) return false
  if (!a.present) return true
  return (
    sameInode(a.stat, b.stat) &&
    a.seq === b.seq &&
    a.txId === b.txId &&
    a.raw === b.raw
  )
}

function writeEpochAtomic(out, seq, txId, stageDir, { sync = true, onRenamed = null } = {}) {
  const bytes = Buffer.from(JSON.stringify({ seq, txId }) + '\n', 'utf8')
  writeFileAtomic(out, TX_EPOCH, bytes, { stageDir, onRenamed })
  if (sync) syncDirectory(out)
}

function enterPublishEpoch(out, txId, stageDir, { onRenamed = null } = {}) {
  const current = readEpochSnapshot(out)
  if (current.present && current.seq % 2 === 1 && current.txId === txId) {
    if (typeof onRenamed === 'function') onRenamed()
    return current.seq
  }
  const oddSeq = current.present
    ? (current.seq % 2 === 0 ? current.seq + 1 : current.seq + 2)
    : 1
  writeEpochAtomic(out, oddSeq, txId, stageDir, { sync: true, onRenamed })
  return oddSeq
}

function exitPublishEpochIfOdd(out, tx, { sync = false } = {}) {
  const current = readEpochSnapshot(out)
  if (!current.present || current.seq % 2 === 0) {
    return current.seq
  }
  const stageDir = ensureWalStageDir(out, tx.stageDir)
  const evenSeq = current.seq + 1
  writeEpochAtomic(out, evenSeq, tx.txId, stageDir, { sync })
  return evenSeq
}

function healOrphanOddEpochUnlocked(out) {
  const current = readEpochSnapshot(out)
  if (!current.present || current.seq % 2 === 0) {
    return false
  }
  const staged = path.join(out, TX_EPOCH + '.heal.' + randomUUID())
  const targetPath = path.join(out, TX_EPOCH)
  const payload = Buffer.from(JSON.stringify({ seq: current.seq + 1, txId: current.txId }) + '\n', 'utf8')
  const fd = fs.openSync(staged, 'wx', 0o644)
  let renamed = false
  try {
    try {
      fs.writeFileSync(fd, payload)
      if (process.platform !== 'win32') {
        fs.fchmodSync(fd, 0o644)
      }
      fs.fsyncSync(fd)
    } finally {
      fs.closeSync(fd)
    }
    atomicRename(staged, targetPath)
    renamed = true
  } finally {
    if (!renamed) {
      try { fs.rmSync(staged, { force: true }) } catch {}
    }
  }
  syncDirectory(out)
  return true
}

// While holding the exclusive pack lock with no active WAL referencing them,
// sweep ONLY UUID-scoped untracked orphan publisher stage/staging/backup dirs
// and pre-rename initial WAL staging files (never symlinks, never unrelated user
// dirs like .pack-backup-before-upgrade or .pack-stage-user-draft), then sync out/.
function sweepOrphanWalArtifactsUnlocked(out, lease) {
  lease.check()
  const outResolved = path.resolve(out)
  const realOut = fs.realpathSync(outResolved)
  const entries = fs.readdirSync(outResolved)
  let cleaned = 0
  for (const name of entries) {
    const isOrphanDir = ORPHAN_STAGE_DIR_RE.test(name) || ORPHAN_BACKUP_DIR_RE.test(name)
    const isOrphanInitFile = ORPHAN_TX_INIT_RE.test(name)
    if (!isOrphanDir && !isOrphanInitFile) continue
    const fullPath = path.join(outResolved, name)
    const st = lstatOrNull(fullPath)
    if (st === null || st.isSymbolicLink()) continue
    if (isOrphanDir) {
      if (!st.isDirectory()) continue
      const realEntry = fs.realpathSync(fullPath)
      if (path.dirname(realEntry) !== realOut || path.basename(realEntry) !== name) continue
      lease.check()
      fs.rmSync(fullPath, { recursive: true, force: true })
      if (lstatOrNull(fullPath) !== null) {
        throw Object.assign(
          new Error('EBUSY: orphan WAL directory still present after removal: ' + name),
          { code: 'EBUSY', file: name },
        )
      }
      cleaned++
    } else if (isOrphanInitFile) {
      if (!st.isFile()) continue
      lease.check()
      unlinkIfPresent(fullPath)
      cleaned++
    }
  }
  if (cleaned > 0) {
    syncDirectory(outResolved)
  }
  return cleaned
}

function cleanupFinalizedWal(out, tx) {
  // Strictly enforce commit-cleanup ordering:
  //   1. Remove WAL-recorded backupDir (verifying it is completely gone).
  //   2. If .pack-tx.epoch is still odd (active publication/recovery), atomically
  //      advance it to the next even seq (using stageDir so no loose .tmp is left
  //      in out/), then remove stageDir and fsync out/ (durably persisting BOTH
  //      the even epoch and WAL dir removal). If removing either directory fails
  //      (e.g. EBUSY / EIO), leave .pack-tx.json intact in its terminal phase so
  //      next recovery retries cleanly.
  //   3. ONLY AFTER backupDir and stageDir are completely gone and synced, unlink
  //      .pack-tx.json and fsync out/.
  safeRemoveWalDir(out, tx.backupDir, BACKUP_DIR_RE, 'backupDir')
  exitPublishEpochIfOdd(out, tx, { sync: false })
  safeRemoveWalDir(out, tx.stageDir, STAGE_DIR_RE, 'stageDir')
  syncDirectory(out)
  unlinkIfPresent(path.join(out, TX_MANIFEST))
  syncDirectory(out)
}

function inspectRollForwardPlan(out, tx) {
  if (tx.phase !== 'COMMITTING') return null
  const { dirPath: stageDir } = assertSafeWalDirPath(out, tx.stageDir, STAGE_DIR_RE, 'stageDir')
  const plan = []
  for (const entry of tx.targets) {
    const stagedPath = path.join(stageDir, entry.name)
    const targetPath = path.join(out, entry.name)
    const stagedStat = lstatOrNull(stagedPath)
    if (stagedStat !== null) {
      if (!stagedStat.isFile()) return null
      const stagedBytes = fs.readFileSync(stagedPath)
      if (!bytesMatchExpected(stagedBytes, entry)) return null
      plan.push({ entry, action: 'rename', stagedPath, targetPath })
      continue
    }
    const targetStat = lstatOrNull(targetPath)
    if (targetStat === null || !targetStat.isFile()) return null
    const targetBytes = fs.readFileSync(targetPath)
    if (!bytesMatchExpected(targetBytes, entry)) return null
    plan.push({ entry, action: 'already-published', stagedPath, targetPath })
  }
  return plan
}

function rollForwardTransaction(out, tx, plan, lease) {
  lease.check()
  const stageDir = ensureWalStageDir(out, tx.stageDir)
  enterPublishEpoch(out, tx.txId, stageDir)
  for (const step of plan) {
    if (step.action === 'rename') {
      atomicRename(step.stagedPath, step.targetPath)
    }
  }
  syncDirectory(out)
  for (const entry of tx.targets) {
    const targetPath = path.join(out, entry.name)
    const st = lstatOrNull(targetPath)
    if (!st?.isFile()) {
      throw walCorruptError('Roll-forward target missing or non-regular file: ' + entry.name)
    }
    const bytes = fs.readFileSync(targetPath)
    if (!bytesMatchExpected(bytes, entry)) {
      throw walCorruptError('Roll-forward target checksum mismatch: ' + entry.name)
    }
  }
  lease.check()
  tx.phase = 'COMMITTED'
  writeTxJournal(out, tx)
  cleanupFinalizedWal(out, tx)
}

function rollbackTransaction(out, tx, lease) {
  const { dirPath: backupDir } = assertSafeWalDirPath(out, tx.backupDir, BACKUP_DIR_RE, 'backupDir')
  const verifiedBackups = verifyRollbackBackups(out, backupDir, tx.targets)
  const stageDir = ensureWalStageDir(out, tx.stageDir)
  lease.check()
  enterPublishEpoch(out, tx.txId, stageDir)
  for (let i = tx.targets.length - 1; i >= 0; i--) {
    lease.check()
    restorePreImage(out, backupDir, tx.targets[i], stageDir, verifiedBackups)
  }
  syncDirectory(out)
  for (const entry of tx.targets) {
    if (!matchesPreImage(out, entry)) {
      throw walCorruptError('Rollback post-verification failed for ' + entry.name)
    }
  }
  lease.check()
  tx.phase = 'ABORTED'
  writeTxJournal(out, tx)
  cleanupFinalizedWal(out, tx)
}

function recoverPackPublicationUnlocked(out, lease) {
  lease.check()
  const txPath = path.join(out, TX_MANIFEST)
  const txStat = lstatOrNull(txPath)
  if (txStat === null) {
    // Holding the exclusive pack lock with no active WAL: heal any stranded odd
    // epoch and sweep ONLY UUID-scoped untracked orphan publisher stage/staging/
    // backup dirs (preserving all unrelated user files/dirs).
    const healedEpoch = healOrphanOddEpochUnlocked(out)
    const cleanedOrphans = sweepOrphanWalArtifactsUnlocked(out, lease)
    if (cleanedOrphans > 0 || healedEpoch) {
      return {
        recovered: true,
        action: healedEpoch && cleanedOrphans === 0 ? 'heal-epoch' : 'clean-orphans',
        cleanedOrphans,
      }
    }
    return {
      recovered: false,
      action: 'none',
      cleanedOrphans: 0,
    }
  }
  if (!txStat.isFile()) {
    throw walCorruptError('Transaction journal is not a regular file')
  }
  let rawTx
  try {
    rawTx = JSON.parse(fs.readFileSync(txPath, 'utf8'))
  } catch (error) {
    if (error instanceof SyntaxError) {
      throw walCorruptError('Transaction journal is malformed JSON', { cause: error })
    }
    throw error
  }
  const tx = validateTxRecord(rawTx)
  if (tx.phase === 'COMMITTED') {
    // DSH R10 P1 #6: Guarantee the COMMITTED WAL entry is durable on disk via
    // syncDirectory(out) BEFORE removing backupDir/stageDir, then finish
    // idempotent WAL cleanup ONLY (NEVER rolling back targets).
    lease.check()
    syncDirectory(out)
    cleanupFinalizedWal(out, tx)
    const cleanedOrphans = sweepOrphanWalArtifactsUnlocked(out, lease)
    return {
      recovered: true,
      action: 'finalize-commit',
      txId: tx.txId,
      targets: tx.targets.map(t => t.name),
      cleanedOrphans,
    }
  }
  if (tx.phase === 'STAGING' || tx.phase === 'PREPARING' || tx.phase === 'ABORTED') {
    // STAGING/PREPARING never mutated targets; ABORTED already restored and verified all pre-images.
    lease.check()
    if (tx.phase === 'ABORTED') {
      syncDirectory(out)
    }
    cleanupFinalizedWal(out, tx)
    const cleanedOrphans = sweepOrphanWalArtifactsUnlocked(out, lease)
    return {
      recovered: true,
      action: 'roll-back',
      txId: tx.txId,
      targets: tx.targets.map(t => t.name),
      cleanedOrphans,
    }
  }
  const rollForwardPlan = inspectRollForwardPlan(out, tx)
  if (rollForwardPlan !== null) {
    rollForwardTransaction(out, tx, rollForwardPlan, lease)
    const cleanedOrphans = sweepOrphanWalArtifactsUnlocked(out, lease)
    return {
      recovered: true,
      action: 'roll-forward',
      txId: tx.txId,
      targets: tx.targets.map(t => t.name),
      cleanedOrphans,
    }
  }
  rollbackTransaction(out, tx, lease)
  const cleanedOrphans = sweepOrphanWalArtifactsUnlocked(out, lease)
  return {
    recovered: true,
    action: 'roll-back',
    txId: tx.txId,
    targets: tx.targets.map(t => t.name),
    cleanedOrphans,
  }
}

function checkReadOnlyCleanState(outDir, lockError) {
  const txStat = lstatOrNull(path.join(outDir, TX_MANIFEST))
  if (txStat !== null) {
    return Object.assign(
      new Error(lockError.code + ': cannot recover pending WAL ' + TX_MANIFEST + ' on read-only pack directory: ' + outDir),
      { code: lockError.code, walPresent: true, cause: lockError },
    )
  }
  const ownerStat = lstatOrNull(path.join(outDir, LOCK_OWNER_NAME))
  if (ownerStat !== null) {
    return Object.assign(
      new Error('PACK_LOCK_BUSY: active pack publication lock owner present in ' + outDir),
      { code: 'PACK_LOCK_BUSY', cause: lockError },
    )
  }
  return null
}

function assertReadOnlyClean(outDir, lockError) {
  const err = checkReadOnlyCleanState(outDir, lockError)
  if (err !== null) throw err
  const epoch = readEpochSnapshot(outDir)
  if (epoch.race || (epoch.present && epoch.seq % 2 !== 0)) {
    throw Object.assign(
      new Error('PACK_LOCK_BUSY: active pack publication epoch (' + epoch.seq + ') in ' + outDir),
      { code: 'PACK_LOCK_BUSY', cause: lockError },
    )
  }
}

function sameManifestIdentity(a, b) {
  if (a === null && b === null) return true
  if (a === null || b === null) return false
  if (!sameInode(a, b)) return false
  if (a.size !== b.size) return false
  if (a.mtimeNs !== undefined && b.mtimeNs !== undefined) {
    if (a.mtimeNs !== b.mtimeNs) return false
  } else if (a.mtimeMs !== b.mtimeMs) {
    return false
  }
  if (a.ctimeNs !== undefined && b.ctimeNs !== undefined) {
    if (a.ctimeNs !== b.ctimeNs) return false
  } else if (a.ctimeMs !== b.ctimeMs) {
    return false
  }
  return true
}

function validateCompatibilityRowBase(row, { requireSlotBinding = true, errorCode = 'PACK_INTEGRITY_MISMATCH' } = {}) {
  if (!row || typeof row !== 'object' || Array.isArray(row)) {
    throw Object.assign(
      new Error(errorCode + ': invalid compatibility row'),
      { code: errorCode },
    )
  }
  if (!Object.hasOwn(row, 'slot') || !Number.isInteger(row.slot) || row.slot < 0) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: invalid compatibility slot: ' + row.slot),
      { code: 'PACK_INTEGRITY_MISMATCH', field: 'slot', slot: row.slot },
    )
  }
  if (!Object.hasOwn(row, 'packageVersion') || typeof row.packageVersion !== 'string' || row.packageVersion.length === 0) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: invalid compatibility packageVersion'),
      { code: 'PACK_INTEGRITY_MISMATCH', field: 'packageVersion', slot: row.slot },
    )
  }
  const file = archiveName(row)
  if (!isSafeTargetName(file)) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: unsafe compatibility archive name: ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
    )
  }
  if (Object.hasOwn(row, 'archive') && row.archive !== file) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: compatibility archive mismatch for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
    )
  }
  if (requireSlotBinding) {
    assertSlotBoundArchiveName(row, file)
  }
  return file
}

function formatSlotVersion(baseVersion, slot, { channel = null, rev = null } = {}) {
  const m = /^(\d+\.\d+\.\d+)-(rc|release)([1-9]\d*)$/.exec(String(baseVersion))
  if (m) {
    const resolvedChannel = channel ?? m[2]
    const resolvedRev = rev ?? Number(m[3])
    if ((resolvedChannel !== 'rc' && resolvedChannel !== 'release') || !Number.isInteger(resolvedRev) || resolvedRev < 1) {
      throw new Error('INVALID_SLOT_VERSION_OPTIONS: ' + JSON.stringify({ channel: resolvedChannel, rev: resolvedRev }))
    }
    return `${m[1]}-${resolvedChannel}${resolvedRev}${slot}`
  }
  const stem = String(baseVersion).replace(/-(?:rc|release)\.?\d+$/, '')
  const resolvedChannel = channel ?? 'rc'
  const resolvedRev = rev ?? 1
  return `${stem}-${resolvedChannel}${resolvedRev}${slot}`
}

function assertSlotBoundArchiveName(row, file) {
  const clusterMatch = /^(\d+\.\d+\.\d+)-(rc|release)([1-9]\d*)([0-9])$/.exec(row.packageVersion)
  const lineMatch = /^[^\s/\\]+\.line\.(\d+)$/.exec(row.packageVersion)
  const validCluster = Boolean(
    clusterMatch
    && Number(clusterMatch[4]) === row.slot
    && file === ARCHIVE_PREFIX + row.packageVersion + '.tgz',
  )
  const validLegacy = Boolean(
    lineMatch
    && Number(lineMatch[1]) === row.slot
    && file.startsWith(ARCHIVE_PREFIX)
    && file.endsWith('.line.' + row.slot + '.tgz'),
  )
  if (!validCluster && !validLegacy) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: archive filename is not bound to slot ' + row.slot + ': ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
    )
  }
}

function validateCompatibilityRowMetadata(row, file, { isEmbedded = false } = {}) {
  const line = lines[row.slot]
  if (!line || line.slot !== row.slot) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: unknown compatibility slot ' + row.slot + ' for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'slot' },
    )
  }
  const expectedPeer = expectedPeerRange(line)
  const expectedVersions = line.patches.map(p => line.minor + '.' + p)
  const failField = field => {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: compatibility ' + field + ' mismatch for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field },
    )
  }
  if (Object.hasOwn(row, 'minor') && row.minor !== line.minor) failField('minor')
  if (Object.hasOwn(row, 'minimum') && row.minimum !== line.minimum) failField('minimum')
  if (Object.hasOwn(row, 'verified') && row.verified !== line.verified) failField('verified')
  if (Object.hasOwn(row, 'era') && row.era !== line.era) failField('era')
  if (Object.hasOwn(row, 'packageName') && row.packageName !== line.packageName) failField('packageName')
  if (Object.hasOwn(row, 'piAiPackage') && row.piAiPackage !== line.piAiPackage) failField('piAiPackage')
  if (Object.hasOwn(row, 'piAi') && row.piAi !== line.piAi) failField('piAi')
  if (Object.hasOwn(row, 'peer') && row.peer !== expectedPeer) failField('peer')
  if (Object.hasOwn(row, 'patches') && !deepEqualJson(row.patches, line.patches)) failField('patches')
  if (Object.hasOwn(row, 'declarationChanges') && !deepEqualJson(row.declarationChanges, line.declarationChanges)) failField('declarationChanges')
  if (Object.hasOwn(row, 'features') && !deepEqualJson(row.features, line.features)) failField('features')
  if (Object.hasOwn(row, 'integrity') && !deepEqualJson(row.integrity, line.integrity)) failField('integrity')
  if (Object.hasOwn(row, 'protocol') && !deepEqualJson(row.protocol, { major: 1, minor: 0 })) failField('protocol')
  if (Object.hasOwn(row, 'platforms') && !deepEqualJson(row.platforms, manifest.os)) failField('platforms')
  if (Object.hasOwn(row, 'piRange') && row.piRange !== expectedPeer) failField('piRange')
  if (Object.hasOwn(row, 'range') && row.range !== expectedPeer) failField('range')
  if (Object.hasOwn(row, 'hostRange') && row.hostRange !== expectedPeer) failField('hostRange')
  if (Object.hasOwn(row, 'versions') && !deepEqualJson(row.versions, expectedVersions)) failField('versions')
  if (Object.hasOwn(row, 'line') && row.line !== line.slot && row.line !== line.minor && row.line !== String(line.slot)) {
    failField('line')
  }

  for (const key of Object.keys(row)) {
    if (KNOWN_EMBEDDED_COMPAT_FIELDS.has(key)) continue
    if (!isEmbedded && OUTER_COMPAT_ONLY_FIELDS.has(key)) continue
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: unexpected compatibility field ' + key + ' for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: key },
    )
  }

  for (const field of ALL_LINE_FIELDS) {
    if (!Object.hasOwn(row, field) || row[field] === undefined) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: missing required compatibility field ' + field + ' for ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field },
      )
    }
  }
}

function validatePublishedManifestConsistency(compatibility, sums, outDirLabel = '') {
  if (!Array.isArray(compatibility) || !sums || typeof sums !== 'object' || Array.isArray(sums)) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: malformed manifest JSON' + (outDirLabel ? ' in ' + outDirLabel : '')),
      { code: 'PACK_INTEGRITY_MISMATCH' },
    )
  }
  if (compatibility.length === 0 || Object.keys(sums).length === 0) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: published pack contains zero verified archives' + (outDirLabel ? ' in ' + outDirLabel : '')),
      { code: 'PACK_INTEGRITY_MISMATCH' },
    )
  }
  const seenSlots = new Set()
  const seenArchives = new Set()
  for (const row of compatibility) {
    const file = validateCompatibilityRowBase(row, { requireSlotBinding: false })
    if (seenSlots.has(row.slot)) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: duplicate compatibility slot: ' + row.slot),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'slot' },
      )
    }
    seenSlots.add(row.slot)
    if (seenArchives.has(file)) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: duplicate compatibility archive: ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
      )
    }
    seenArchives.add(file)
    assertSlotBoundArchiveName(row, file)
    if (!Object.hasOwn(sums, file)) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: compatibility entry missing from SHA256SUMS.json: ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file },
      )
    }
    validateCompatibilityRowMetadata(row, file)
  }
  const sumKeys = Object.keys(sums)
  if (sumKeys.length !== seenArchives.size) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: archive set mismatch between PI-COMPATIBILITY.json and SHA256SUMS.json'),
      { code: 'PACK_INTEGRITY_MISMATCH' },
    )
  }
  for (const file of sumKeys) {
    if (!seenArchives.has(file)) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: SHA256SUMS.json entry missing from PI-COMPATIBILITY.json: ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file },
      )
    }
  }
}

function parseTarOctal(buf, start, end, file, fieldName) {
  if (buf[start] & 0x80) {
    if ((buf[start] & 0x40) !== 0) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: negative GNU tar ' + fieldName + ' in ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
      )
    }
    let val = 0n
    for (let i = start; i < end; i++) {
      const byte = i === start ? (buf[i] & 0x7f) : buf[i]
      val = (val << 8n) | BigInt(byte)
    }
    if (val > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: tar ' + fieldName + ' overflow in ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
      )
    }
    return Number(val)
  }
  const raw = buf.subarray(start, end).toString('ascii').replace(/\0.*$/, '').trim()
  if (raw.length === 0) return 0
  if (!/^[0-7]+$/.test(raw)) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: invalid tar ' + fieldName + ' in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
    )
  }
  const value = Number.parseInt(raw, 8)
  if (!Number.isSafeInteger(value) || value < 0) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: invalid tar ' + fieldName + ' in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
    )
  }
  return value
}

function readTarString(buf, start, end) {
  let nul = buf.indexOf(0, start)
  if (nul === -1 || nul > end) nul = end
  return buf.subarray(start, nul).toString('utf8')
}

function parsePaxRecords(data, file) {
  const out = {}
  let pos = 0
  while (pos < data.length) {
    const space = data.indexOf(0x20, pos)
    if (space === -1) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: corrupt PAX header in ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
      )
    }
    const lenStr = data.subarray(pos, space).toString('ascii')
    if (!/^[1-9][0-9]*$/.test(lenStr)) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: invalid PAX record length in ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
      )
    }
    const len = Number.parseInt(lenStr, 10)
    if (len <= space - pos + 1 || pos + len > data.length || data[pos + len - 1] !== 0x0a) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: truncated PAX record in ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
      )
    }
    const record = data.subarray(space + 1, pos + len - 1).toString('utf8')
    const eq = record.indexOf('=')
    if (eq > 0) {
      out[record.slice(0, eq)] = record.slice(eq + 1)
    }
    pos += len
  }
  return out
}

function normalizeTarEntryPath(rawPath, file, { allowTrailingSlash = false } = {}) {
  const rejectPath = () => Object.assign(
    new Error('PACK_INTEGRITY_MISMATCH: unsafe or non-canonical tar entry path in ' + file + ': ' + String(rawPath)),
    { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
  )
  if (typeof rawPath !== 'string' || rawPath.length === 0 || rawPath.includes('\0') || rawPath.includes('\\')) {
    throw rejectPath()
  }
  const trimmed = allowTrailingSlash && rawPath.endsWith('/') ? rawPath.slice(0, -1) : rawPath
  if (
    trimmed.length === 0 ||
    trimmed.startsWith('/') ||
    trimmed.endsWith('/') ||
    trimmed.includes('//') ||
    trimmed.includes('/./') ||
    trimmed.endsWith('/.') ||
    trimmed === '.' ||
    trimmed === '..'
  ) {
    throw rejectPath()
  }
  const stripped = trimmed.startsWith('./') ? trimmed.slice(2) : trimmed
  if (
    stripped.length === 0 ||
    stripped.startsWith('/') ||
    stripped.startsWith('./') ||
    stripped.split('/').some(seg => seg === '' || seg === '.' || seg === '..')
  ) {
    throw rejectPath()
  }
  const normalized = path.posix.normalize(stripped)
  if (
    normalized.length === 0 ||
    normalized === '.' ||
    normalized === '..' ||
    normalized.startsWith('/') ||
    normalized.startsWith('../') ||
    normalized !== stripped
  ) {
    throw rejectPath()
  }
  return normalized
}

function foldTarEntryPath(cleanPath) {
  return cleanPath.normalize('NFC').toLowerCase().normalize('NFC')
}

function createTarPathTracker(file, scopeLabel) {
  const seenPaths = new Set()
  const seenFoldedPaths = new Set()
  const nonDirEntries = new Set()
  const foldedNonDirEntries = new Set()
  const dirEntries = new Set()
  const foldedDirEntries = new Map()
  const prefix = scopeLabel ? scopeLabel + ' ' : ''

  return {
    seenPaths,
    record(trackedPath, typeflag, originalEntryPath) {
      const foldedPath = foldTarEntryPath(trackedPath)
      if (seenPaths.has(trackedPath)) {
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: duplicate ' + prefix + 'tar entry path in ' + file + ': ' + trackedPath),
          { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive', entry: originalEntryPath },
        )
      }
      if (seenFoldedPaths.has(foldedPath)) {
        throw Object.assign(
          new Error(
            'PACK_INTEGRITY_MISMATCH: case/normalization-colliding ' +
            prefix +
            'tar entry path in ' +
            file +
            ': ' +
            trackedPath,
          ),
          { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive', entry: originalEntryPath },
        )
      }
      seenPaths.add(trackedPath)
      seenFoldedPaths.add(foldedPath)
      let slashIdx = trackedPath.indexOf('/')
      while (slashIdx !== -1) {
        const ancestor = trackedPath.slice(0, slashIdx)
        const foldedAncestor = foldTarEntryPath(ancestor)
        if (nonDirEntries.has(ancestor) || foldedNonDirEntries.has(foldedAncestor)) {
          throw Object.assign(
            new Error(
              'PACK_INTEGRITY_MISMATCH: ' +
              prefix +
              'tar entry collides with non-directory ancestor ' +
              ancestor +
              ' in ' +
              file +
              ': ' +
              trackedPath,
            ),
            { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive', entry: originalEntryPath },
          )
        }
        const existingDirSpelling = foldedDirEntries.get(foldedAncestor)
        if (existingDirSpelling !== undefined && existingDirSpelling !== ancestor) {
          throw Object.assign(
            new Error(
              'PACK_INTEGRITY_MISMATCH: ' +
              prefix +
              'tar ancestor directory ' +
              ancestor +
              ' collides case/normalization-insensitively with ' +
              existingDirSpelling +
              ' in ' +
              file +
              ': ' +
              trackedPath,
            ),
            { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive', entry: originalEntryPath },
          )
        }
        dirEntries.add(ancestor)
        foldedDirEntries.set(foldedAncestor, ancestor)
        slashIdx = trackedPath.indexOf('/', slashIdx + 1)
      }
      if (typeflag === '5') {
        if (nonDirEntries.has(trackedPath) || foldedNonDirEntries.has(foldedPath)) {
          throw Object.assign(
            new Error(
              'PACK_INTEGRITY_MISMATCH: ' +
              prefix +
              'tar directory entry collides with non-directory member in ' +
              file +
              ': ' +
              trackedPath,
            ),
            { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive', entry: originalEntryPath },
          )
        }
        const existingDirSpelling = foldedDirEntries.get(foldedPath)
        if (existingDirSpelling !== undefined && existingDirSpelling !== trackedPath) {
          throw Object.assign(
            new Error(
              'PACK_INTEGRITY_MISMATCH: ' +
              prefix +
              'tar directory entry ' +
              trackedPath +
              ' collides case/normalization-insensitively with ' +
              existingDirSpelling +
              ' in ' +
              file,
            ),
            { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive', entry: originalEntryPath },
          )
        }
        dirEntries.add(trackedPath)
        foldedDirEntries.set(foldedPath, trackedPath)
      } else {
        if (dirEntries.has(trackedPath) || foldedDirEntries.has(foldedPath)) {
          throw Object.assign(
            new Error(
              'PACK_INTEGRITY_MISMATCH: ' +
              prefix +
              'tar non-directory entry collides with ancestor directory in ' +
              file +
              ': ' +
              trackedPath,
            ),
            { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive', entry: originalEntryPath },
          )
        }
        nonDirEntries.add(trackedPath)
        foldedNonDirEntries.add(foldedPath)
      }
    },
  }
}

function parseTarArchiveEntries(tarBytes, file) {
  if (!Buffer.isBuffer(tarBytes) || tarBytes.length < 1024 || tarBytes.length % 512 !== 0) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: invalid tar stream length for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
    )
  }
  const entries = new Map()
  const fullTracker = createTarPathTracker(file, '')
  const strippedTracker = createTarPathTracker(file, 'npm-stripped (strip: 1)')
  const regularFiles = new Set()
  const targetNames = new Set(['package/package.json', 'package/' + COMPAT_NAME])
  let offset = 0
  let zeroBlockCount = 0
  let entryCount = 0
  let paxGlobal = {}
  let paxNext = null
  let gnuLongName = null

  // Scan EVERY member through EOF (never breaking out early once manifests are read),
  // validating header checksums, sizes, zero padding, canonical unique paths,
  // npm strip:1 collision freedom, mandatory package/ root prefix, and
  // >= 2 consecutive 512-byte all-zero EOF blocks with strictly zero trailing bytes.
  while (offset + 512 <= tarBytes.length) {
    const hdr = tarBytes.subarray(offset, offset + 512)
    let allZero = true
    for (let i = 0; i < 512; i++) {
      if (hdr[i] !== 0) {
        allZero = false
        break
      }
    }
    if (allZero) {
      zeroBlockCount++
      offset += 512
      continue
    }
    if (zeroBlockCount > 0) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: non-zero tar block after EOF marker in ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
      )
    }
    const chksumRaw = hdr.subarray(148, 156).toString('ascii').replace(/\0.*$/, '').trim()
    if (!/^[0-7]+$/.test(chksumRaw)) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: invalid tar header checksum in ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
      )
    }
    const expectedChksum = Number.parseInt(chksumRaw, 8)
    let unsignedSum = 0
    let signedSum = 0
    for (let i = 0; i < 512; i++) {
      const b = (i >= 148 && i < 156) ? 32 : hdr[i]
      unsignedSum += b
      signedSum += b < 128 ? b : b - 256
    }
    if (expectedChksum !== unsignedSum && expectedChksum !== signedSum) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: tar header checksum mismatch in ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
      )
    }

    const typeflag = hdr[156] === 0 ? '0' : String.fromCharCode(hdr[156])
    let size = parseTarOctal(hdr, 124, 136, file, 'size')
    const effectivePax = paxNext ? { ...paxGlobal, ...paxNext } : paxGlobal
    if (typeflag !== 'x' && typeflag !== 'g' && typeflag !== 'L' && typeof effectivePax.size === 'string') {
      if (!/^[0-9]+$/.test(effectivePax.size)) {
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: invalid PAX size in ' + file),
          { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
        )
      }
      size = Number.parseInt(effectivePax.size, 10)
      if (!Number.isSafeInteger(size) || size < 0) {
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: invalid PAX size in ' + file),
          { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
        )
      }
    }
    const dataStart = offset + 512
    const paddedSize = Math.ceil(size / 512) * 512
    if (!Number.isSafeInteger(paddedSize) || paddedSize < size || dataStart + paddedSize > tarBytes.length) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: truncated tar entry in ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
      )
    }
    for (let i = dataStart + size; i < dataStart + paddedSize; i++) {
      if (tarBytes[i] !== 0) {
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: non-zero tar entry padding in ' + file),
          { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
        )
      }
    }
    const body = tarBytes.subarray(dataStart, dataStart + size)
    offset = dataStart + paddedSize

    if (typeflag === 'x') {
      paxNext = parsePaxRecords(body, file)
      continue
    }
    if (typeflag === 'g') {
      paxGlobal = { ...paxGlobal, ...parsePaxRecords(body, file) }
      continue
    }
    if (typeflag === 'L') {
      gnuLongName = body.toString('utf8').replace(/\0+$/, '')
      continue
    }

    let entryPath
    if (typeof effectivePax.path === 'string' && effectivePax.path.length > 0) {
      entryPath = effectivePax.path
    } else if (gnuLongName !== null) {
      entryPath = gnuLongName
    } else {
      const name = readTarString(hdr, 0, 100)
      const prefix = readTarString(hdr, 345, 500)
      entryPath = prefix ? prefix + '/' + name : name
    }
    paxNext = null
    gnuLongName = null

    const cleanPath = normalizeTarEntryPath(entryPath, file, { allowTrailingSlash: typeflag === '5' })
    fullTracker.record(cleanPath, typeflag, cleanPath)
    const firstSlash = cleanPath.indexOf('/')
    if (firstSlash !== -1) {
      const strippedPath = cleanPath.slice(firstSlash + 1)
      strippedTracker.record(strippedPath, typeflag, cleanPath)
    }
    const isValidPackageRootEntry =
      cleanPath.startsWith('package/') || (cleanPath === 'package' && typeflag === '5')
    if (!isValidPackageRootEntry) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: tar entry outside package/ root in ' + file + ': ' + cleanPath),
        { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive', entry: cleanPath },
      )
    }
    if (typeflag === '0') {
      regularFiles.add(cleanPath)
    }
    entryCount++

    if (targetNames.has(cleanPath)) {
      if (typeflag !== '0') {
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: embedded manifest is not a regular file in ' + file + ': ' + cleanPath),
          { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
        )
      }
      entries.set(cleanPath, Buffer.from(body))
    }
  }

  if (entryCount === 0 || zeroBlockCount < 2 || offset !== tarBytes.length || paxNext !== null || gnuLongName !== null) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: corrupt, truncated, or missing EOF zero blocks in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
    )
  }
  return { entries, regularFiles, seenPaths: fullTracker.seenPaths }
}

const NODE_EXPORT_ENCODED_SEP_RE = /%2f|%5c/i
const NODE_INVALID_EXPORT_TARGET_SEGMENT_RE =
  /(^|\\|\/)((\.|%2e)(\.|%2e)?|(n|%6e|%4e)(o|%6f|%4f)(d|%64|%44)(e|%65|%45)(_|%5f)(m|%6d|%4d)(o|%6f|%4f)(d|%64|%44)(u|%75|%55)(l|%6c|%4c)(e|%65|%45)(s|%73|%53))(\\|\/|$)/i
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/
const NODE_JS_MODULE_EXTENSIONS = new Set(['.mjs', '.js', '.cjs'])
const NODE_SUBPATH_LOADABLE_EXTENSIONS = new Set(['.mjs', '.js', '.cjs', '.json'])

function isArrayIndexKey(key) {
  // Exact Node 24 isArrayIndex (lib/internal/modules/esm/resolve.js):
  // rejects any key whose canonical JS number string equals key and lies in [0, 0xFFFFFFFF),
  // including integers "0".."4294967294", decimals like "0.5"/"1.5", and canonical
  // scientific notation like "1e-7"/"5e-324", while allowing "4294967295", "00", "-1",
  // "+1", "1e5", "0.0", "1.0", "Infinity", "NaN".
  const keyNum = +key
  if (`${keyNum}` !== key) return false
  return keyNum >= 0 && keyNum < 0xffffffff
}

function isInvalidDecodedExportSegment(seg) {
  return seg === '' || seg === '.' || seg === '..' || seg.toLowerCase() === 'node_modules'
}

function decodeExportPercent(raw, rejectEntry) {
  if (NODE_EXPORT_ENCODED_SEP_RE.test(raw)) {
    throw rejectEntry()
  }
  let decoded
  try {
    decoded = decodeURIComponent(raw)
  } catch {
    throw rejectEntry()
  }
  if (decoded.includes('\0') || decoded.includes('\\') || CONTROL_CHAR_RE.test(decoded)) {
    throw rejectEntry()
  }
  return decoded
}

function assertJsModuleExtension(targetPath, file, slot, fieldLabel) {
  const ext = path.posix.extname(targetPath)
  if (!NODE_JS_MODULE_EXTENSIONS.has(ext)) {
    throw Object.assign(
      new Error(
        'PACK_INTEGRITY_MISMATCH: unloadable ' +
        fieldLabel +
        ' entry point extension (' +
        (ext || 'none') +
        ') in ' +
        file +
        ': ' +
        targetPath,
      ),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive', entry: targetPath },
    )
  }
}

function isLoadableExportExtension(subpath, targetPath) {
  const ext = path.posix.extname(targetPath)
  if (subpath === '.') {
    return NODE_JS_MODULE_EXTENSIONS.has(ext)
  }
  if (subpath.endsWith('.json')) {
    return ext === '.json'
  }
  return NODE_SUBPATH_LOADABLE_EXTENSIONS.has(ext)
}

function isValidPatternMatch(subpath, patternMatch) {
  if (
    typeof patternMatch !== 'string' ||
    patternMatch.length === 0 ||
    patternMatch.includes('\0') ||
    patternMatch.includes('\\') ||
    CONTROL_CHAR_RE.test(patternMatch)
  ) {
    return false
  }
  if (
    patternMatch.split('/').some(
      seg => seg === '.' || seg === '..' || seg.toLowerCase() === 'node_modules',
    )
  ) {
    return false
  }
  const reconstructedSubpath = subpath.replace('*', () => patternMatch)
  if (reconstructedSubpath.includes('//')) {
    return false
  }
  const subRel = reconstructedSubpath.startsWith('./')
    ? reconstructedSubpath.slice(2)
    : reconstructedSubpath
  if (subRel.split('/').some(seg => seg === '.' || seg === '..')) {
    return false
  }
  return true
}

function encodePatternMatchForSubpath(patternMatch) {
  return patternMatch
    .replace(/%/g, '%25')
    .replace(/#/g, '%23')
    .replace(/\?/g, '%3F')
}

const TRAILING_PARTIAL_PERCENT_RE = /(%[0-9a-fA-F]?)$/
const LEADING_UTF8_CONT_BYTE_RE = /^%([89aAbB][0-9a-fA-F])/
const HEX_DIGIT_RE = /^[0-9a-fA-F]$/
const SAFE_QUERY_CHAR_POOL = '1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-~'

function hexByteVariants(byte, { withPercent = true } = {}) {
  const hex = byte.toString(16).padStart(2, '0')
  const hi = hex[0]
  const lo = hex[1]
  const prefix = withPercent ? '%' : ''
  const out = []
  const seen = new Set()
  for (const h of [hi.toLowerCase(), hi.toUpperCase()]) {
    for (const l of [lo.toLowerCase(), lo.toUpperCase()]) {
      const enc = prefix + h + l
      if (!seen.has(enc)) {
        seen.add(enc)
        out.push(enc)
      }
    }
  }
  return out
}

function hexNibbleVariants(nibble) {
  const h = (nibble & 0x0f).toString(16)
  const lower = h.toLowerCase()
  const upper = h.toUpperCase()
  return lower === upper ? [lower] : [lower, upper]
}

function isValidUtf8Prefix(bytes) {
  if (!Array.isArray(bytes) || bytes.length < 1 || bytes.length > 3) return false
  const b0 = bytes[0]
  if (b0 >= 0xc2 && b0 <= 0xdf) {
    return bytes.length === 1
  }
  if (b0 >= 0xe0 && b0 <= 0xef) {
    if (bytes.length === 1) return true
    if (bytes.length !== 2) return false
    const b1 = bytes[1]
    if (b0 === 0xe0) return b1 >= 0xa0 && b1 <= 0xbf
    if (b0 === 0xed) return b1 >= 0x80 && b1 <= 0x9f
    return b1 >= 0x80 && b1 <= 0xbf
  }
  if (b0 >= 0xf0 && b0 <= 0xf4) {
    if (bytes.length === 1) return true
    const b1 = bytes[1]
    const b1Ok = b0 === 0xf0
      ? (b1 >= 0x90 && b1 <= 0xbf)
      : b0 === 0xf4
        ? (b1 >= 0x80 && b1 <= 0x8f)
        : (b1 >= 0x80 && b1 <= 0xbf)
    if (!b1Ok) return false
    if (bytes.length === 2) return true
    const b2 = bytes[2]
    return b2 >= 0x80 && b2 <= 0xbf
  }
  return false
}

function parsePatternRawPart(rawPart, { allowLeading = false, allowTrailing = false } = {}, rejectEntry) {
  if (NODE_EXPORT_ENCODED_SEP_RE.test(rawPart)) {
    throw rejectEntry()
  }
  let work = rawPart
  const leadingContBytes = []
  if (allowLeading) {
    while (leadingContBytes.length < 3) {
      const m = LEADING_UTF8_CONT_BYTE_RE.exec(work)
      if (!m) break
      leadingContBytes.push(Number.parseInt(m[1], 16))
      work = work.slice(3)
    }
  }
  let partialHex = ''
  let completeLeadBytes = []
  if (allowTrailing) {
    const partialMatch = TRAILING_PARTIAL_PERCENT_RE.exec(work)
    if (partialMatch) {
      partialHex = partialMatch[1]
      work = work.slice(0, work.length - partialHex.length)
    }
    let decodedDirectly = false
    try {
      decodeURIComponent(work)
      decodedDirectly = true
    } catch {
      decodedDirectly = false
    }
    if (!decodedDirectly) {
      let matched = false
      for (let k = 1; k <= 3; k++) {
        if (work.length < 3 * k) break
        const tailStr = work.slice(work.length - 3 * k)
        const bytes = []
        let allHex = true
        for (let j = 0; j < k; j++) {
          const slice = tailStr.slice(j * 3, j * 3 + 3)
          if (slice[0] !== '%' || !HEX_DIGIT_RE.test(slice[1]) || !HEX_DIGIT_RE.test(slice[2])) {
            allHex = false
            break
          }
          bytes.push(Number.parseInt(slice.slice(1), 16))
        }
        if (!allHex || !isValidUtf8Prefix(bytes)) continue
        const candidateInterior = work.slice(0, work.length - 3 * k)
        try {
          decodeURIComponent(candidateInterior)
          completeLeadBytes = bytes
          work = candidateInterior
          matched = true
          break
        } catch {
          // continue trying larger k
        }
      }
      if (!matched) {
        throw rejectEntry()
      }
    }
  }
  const interiorDecoded = decodeExportPercent(work, rejectEntry)
  const hasBoundarySplit =
    leadingContBytes.length > 0 ||
    completeLeadBytes.length > 0 ||
    partialHex.length > 0
  return {
    raw: rawPart,
    interiorRaw: work,
    interiorDecoded,
    leadingContBytes,
    completeLeadBytes,
    partialHex,
    hasBoundarySplit,
  }
}

function createSpellingDag() {
  return { nodes: [[]] }
}

function appendDagChoices(dag, labels) {
  const u = dag.nodes.length - 1
  const next = u + 1
  dag.nodes.push([])
  for (const label of labels) {
    dag.nodes[u].push({ to: next, label })
  }
}

function appendNormalStringToDag(dag, str) {
  // Node 24 rejects %2f/%5c in module specifiers, so '/' cannot be percent-encoded.
  // Literal '%', '#', '?' must remain percent-encoded so URL parsing preserves the
  // decoded filename character rather than starting a percent escape, fragment, or query.
  // For multi-byte UTF-8 codepoints, allow EITHER the literal character OR EVERY
  // independent per-byte upper/lower hex-case combination (e.g. %C3%a9, %c3%A9).
  for (const ch of str) {
    if (ch === '/') {
      appendDagChoices(dag, ['/'])
      continue
    }
    if (ch === '%') {
      appendDagChoices(dag, ['%25'])
      continue
    }
    if (ch === '#') {
      appendDagChoices(dag, ['%23'])
      continue
    }
    if (ch === '?') {
      appendDagChoices(dag, ['%3f', '%3F'])
      continue
    }
    const bytes = Buffer.from(ch, 'utf8')
    if (bytes.length === 1) {
      appendDagChoices(dag, [ch, ...hexByteVariants(bytes[0], { withPercent: true })])
      continue
    }
    const u = dag.nodes.length - 1
    const endNode = u + bytes.length
    for (let j = 0; j < bytes.length; j++) {
      dag.nodes.push([])
    }
    dag.nodes[u].push({ to: endNode, label: ch })
    for (let j = 0; j < bytes.length; j++) {
      const from = u + j
      const to = u + j + 1
      for (const enc of hexByteVariants(bytes[j], { withPercent: true })) {
        dag.nodes[from].push({ to, label: enc })
      }
    }
  }
}

function splitTrailingIncompleteUtf8(buf) {
  if (buf.length === 0) return { cleanStr: '', trailingBytes: [] }
  // Scan back at most 3 bytes to detect an incomplete UTF-8 lead/continuation tail
  // (e.g. [0xC3] left after stripping a suffix's leading continuation byte [0xA9]).
  for (let trim = 0; trim <= Math.min(3, buf.length); trim++) {
    const splitPos = buf.length - trim
    if (trim > 0) {
      const tail = Array.from(buf.subarray(splitPos))
      if (!isValidUtf8Prefix(tail)) continue
    }
    const head = buf.subarray(0, splitPos)
    // Verify `head` is valid complete UTF-8 by round-tripping through Buffer.from.
    const headStr = head.toString('utf8')
    if (Buffer.from(headStr, 'utf8').equals(head)) {
      return {
        cleanStr: headStr,
        trailingBytes: trim > 0 ? Array.from(buf.subarray(splitPos)) : [],
      }
    }
  }
  return null
}

function isDisallowedCompletedPercentByte(byte) {
  return byte === 0x2f || byte === 0x5c || byte < 0x20 || byte === 0x7f
}

function buildPrefixConstrainedDag(prefixMeta, remBytes, { splitLowNibble = null } = {}) {
  const { completeLeadBytes, partialHex } = prefixMeta
  if (remBytes.length < completeLeadBytes.length) return null
  for (let i = 0; i < completeLeadBytes.length; i++) {
    if (remBytes[i] !== completeLeadBytes[i]) return null
  }
  const dag = createSpellingDag()
  let offset = completeLeadBytes.length

  if (partialHex === '%') {
    if (offset >= remBytes.length) return null
    const byte = remBytes[offset]
    if (isDisallowedCompletedPercentByte(byte)) return null
    if (splitLowNibble !== null) {
      if ((byte & 0x0f) !== splitLowNibble) return null
      if (offset + 1 !== remBytes.length) return null
      appendDagChoices(dag, hexNibbleVariants(byte >> 4))
      return dag
    }
    appendDagChoices(dag, hexByteVariants(byte, { withPercent: false }))
    offset += 1
  } else if (partialHex.length === 2) {
    if (offset >= remBytes.length) return null
    const byte = remBytes[offset]
    if (isDisallowedCompletedPercentByte(byte)) return null
    const expectedHi = Number.parseInt(partialHex[1], 16)
    if ((byte >> 4) !== expectedHi) return null
    appendDagChoices(dag, hexNibbleVariants(byte & 0x0f))
    offset += 1
  } else if (completeLeadBytes.length > 0) {
    if (offset >= remBytes.length || (remBytes[offset] & 0xc0) !== 0x80) return null
  }

  // Emit any immediately-following UTF-8 continuation bytes as percent-encoded bytes
  // so we land on a clean UTF-8 codepoint boundary for the remaining characters.
  while (offset < remBytes.length && (remBytes[offset] & 0xc0) === 0x80) {
    appendDagChoices(dag, hexByteVariants(remBytes[offset], { withPercent: true }))
    offset += 1
  }

  const tailSplit = splitTrailingIncompleteUtf8(remBytes.subarray(offset))
  if (!tailSplit) return null
  appendNormalStringToDag(dag, tailSplit.cleanStr)
  for (const leadByte of tailSplit.trailingBytes) {
    appendDagChoices(dag, hexByteVariants(leadByte, { withPercent: true }))
  }
  return dag
}

const PACKAGE_BASE_URL = new URL('file:///package/')

function verifySubstitutedPatternTarget(
  rawTarget,
  patternMatch,
  expectedRelPath,
  subpath,
  { allowQuery = false } = {},
) {
  if (
    typeof rawTarget !== 'string' ||
    !rawTarget.startsWith('./') ||
    typeof patternMatch !== 'string' ||
    patternMatch.length === 0 ||
    patternMatch.includes('\\') ||
    NODE_INVALID_EXPORT_TARGET_SEGMENT_RE.test(patternMatch)
  ) {
    return false
  }
  if (!allowQuery && (patternMatch.includes('?') || patternMatch.includes('#'))) {
    return false
  }
  // Exact Node 24 PACKAGE_TARGET_RESOLVE + finalizeResolution order:
  // 1) invalidSegmentRegEx checked above on raw patternMatch BEFORE substitution / URL parsing;
  // 2) target.replaceAll('*', patternMatch);
  // 3) WHATWG new URL(substituted, packageJSONUrl) strips trailing [\x00-\x20] and all
  //    [\t\n\r], resolves #fragment / ?query / pathname, and enforces package containment;
  // 4) finalizeResolution rejects /%2f|%5c/i in resolved.pathname and decodes UTF-8.
  const substituted = rawTarget.replaceAll('*', () => patternMatch)
  let resolvedUrl
  try {
    resolvedUrl = new URL(substituted, PACKAGE_BASE_URL)
  } catch {
    return false
  }
  if (!resolvedUrl.href.startsWith(PACKAGE_BASE_URL.href)) {
    return false
  }
  if (NODE_EXPORT_ENCODED_SEP_RE.test(resolvedUrl.pathname)) {
    return false
  }
  const rawRelPathname = resolvedUrl.pathname.slice('/package/'.length)
  let decoded
  try {
    decoded = decodeURIComponent(rawRelPathname)
  } catch {
    return false
  }
  if (decoded.includes('\0') || decoded.includes('\\')) {
    return false
  }
  if (decoded !== expectedRelPath) {
    return false
  }
  if (
    decoded.length === 0 ||
    decoded.startsWith('/') ||
    decoded.endsWith('/') ||
    decoded.includes('//') ||
    decoded.split('/').some(seg => seg === '' || seg === '.' || seg === '..')
  ) {
    return false
  }
  return path.posix.normalize(decoded) === decoded
}

function extractExportBlockers(exportsField, sortedPatternKeys, subpath) {
  const starIdx = subpath.indexOf('*')
  const keyPrefix = subpath.slice(0, starIdx)
  const keySuffix = subpath.slice(starIdx + 1)
  const exactBlockers = new Set()
  for (const key of Object.keys(exportsField)) {
    if (key.includes('*') || key.endsWith('/')) continue
    if (
      key.startsWith(keyPrefix) &&
      key.endsWith(keySuffix) &&
      key.length > keyPrefix.length + keySuffix.length
    ) {
      exactBlockers.add(key.slice(keyPrefix.length, key.length - keySuffix.length))
    }
  }
  const patternBlockers = []
  const selfIdx = sortedPatternKeys.indexOf(subpath)
  const limit = selfIdx === -1 ? sortedPatternKeys.length : selfIdx
  for (let i = 0; i < limit; i++) {
    const qKey = sortedPatternKeys[i]
    const qStar = qKey.indexOf('*')
    if (qStar === -1) continue
    const qPrefix = qKey.slice(0, qStar)
    const qSuffix = qKey.slice(qStar + 1)
    if (!qPrefix.startsWith(keyPrefix)) continue
    const reqPrefix = qPrefix.slice(keyPrefix.length)
    if (qSuffix.length > keySuffix.length) {
      if (!qSuffix.endsWith(keySuffix)) continue
      const reqSuffix = qSuffix.slice(0, qSuffix.length - keySuffix.length)
      const minLen = reqPrefix.length + reqSuffix.length + 1
      patternBlockers.push({ reqPrefix, reqSuffix, minLen })
    } else {
      if (!keySuffix.endsWith(qSuffix)) continue
      const rawMinLen = Math.max(1, reqPrefix.length + (qSuffix.length - keySuffix.length) + 1)
      // When qSuffix is shorter than keySuffix, reqPrefix may spill across the
      // end of patternMatch into keySuffix; enumerate the finite set of exact
      // proper-prefix matches directly into exactBlockers.
      for (let len = rawMinLen; len < reqPrefix.length; len++) {
        const spill = reqPrefix.slice(len)
        if (keySuffix.startsWith(spill)) {
          exactBlockers.add(reqPrefix.slice(0, len))
        }
      }
      const minLen = Math.max(rawMinLen, reqPrefix.length)
      patternBlockers.push({ reqPrefix, reqSuffix: '', minLen })
    }
  }
  return { keyPrefix, keySuffix, exactBlockers, patternBlockers }
}

function buildPrefixTrie(patternBlockers) {
  const nodes = [{ children: new Map(), ownBlockers: [], matchedBlockers: [], canonicalDeadNode: 0 }]
  for (let bi = 0; bi < patternBlockers.length; bi++) {
    const pre = patternBlockers[bi].reqPrefix
    let cur = 0
    for (let i = 0; i < pre.length; i++) {
      const ch = pre[i]
      let next = nodes[cur].children.get(ch)
      if (next === undefined) {
        next = nodes.length
        nodes.push({ children: new Map(), ownBlockers: [], matchedBlockers: [], canonicalDeadNode: 0 })
        nodes[cur].children.set(ch, next)
      }
      cur = next
    }
    nodes[cur].ownBlockers.push(bi)
  }
  const stack = [[0, [], 0]]
  while (stack.length > 0) {
    const [u, inherited, inheritedDeadNode] = stack.pop()
    const hasOwn = nodes[u].ownBlockers.length > 0
    const combined = hasOwn ? [...inherited, ...nodes[u].ownBlockers] : inherited
    const canonicalDeadNode = hasOwn ? u : inheritedDeadNode
    nodes[u].matchedBlockers = combined
    nodes[u].canonicalDeadNode = canonicalDeadNode
    for (const child of nodes[u].children.values()) {
      stack.push([child, combined, canonicalDeadNode])
    }
  }
  return nodes
}

function advancePrefixTrieState(pTrie, pState, str) {
  if ((pState & 1) === 1) return pState
  let node = pState >> 1
  for (let i = 0; i < str.length; i++) {
    const next = pTrie[node].children.get(str[i])
    if (next === undefined) return (pTrie[node].canonicalDeadNode << 1) | 1
    node = next
  }
  return node << 1
}

function buildAhoCorasickSuffix(patternBlockers) {
  const nodes = [{ children: new Map(), fail: 0, matchedSuffixes: new Set() }]
  let maxSuffixLen = 0
  for (const b of patternBlockers) {
    if (!b.reqSuffix) continue
    if (b.reqSuffix.length > maxSuffixLen) maxSuffixLen = b.reqSuffix.length
    let cur = 0
    for (let i = 0; i < b.reqSuffix.length; i++) {
      const ch = b.reqSuffix[i]
      let next = nodes[cur].children.get(ch)
      if (next === undefined) {
        next = nodes.length
        nodes.push({ children: new Map(), fail: 0, matchedSuffixes: new Set() })
        nodes[cur].children.set(ch, next)
      }
      cur = next
    }
    nodes[cur].matchedSuffixes.add(b.reqSuffix)
  }
  const queue = []
  for (const child of nodes[0].children.values()) {
    nodes[child].fail = 0
    queue.push(child)
  }
  for (let qi = 0; qi < queue.length; qi++) {
    const u = queue[qi]
    for (const [ch, v] of nodes[u].children.entries()) {
      let f = nodes[u].fail
      while (f !== 0 && !nodes[f].children.has(ch)) {
        f = nodes[f].fail
      }
      nodes[v].fail = nodes[f].children.get(ch) ?? 0
      for (const suf of nodes[nodes[v].fail].matchedSuffixes) {
        nodes[v].matchedSuffixes.add(suf)
      }
      queue.push(v)
    }
  }
  return { nodes, maxSuffixLen }
}

function advanceAhoCorasickState(acNodes, acState, str) {
  let s = acState
  for (let i = 0; i < str.length; i++) {
    const ch = str[i]
    while (s !== 0 && !acNodes[s].children.has(ch)) {
      s = acNodes[s].fail
    }
    s = acNodes[s].children.get(ch) ?? 0
  }
  return s
}

function isStringBlockedByPatterns(str, patternBlockers) {
  for (const b of patternBlockers) {
    if (
      str.length >= b.minLen &&
      (b.reqPrefix.length === 0 || str.startsWith(b.reqPrefix)) &&
      (b.reqSuffix.length === 0 || str.endsWith(b.reqSuffix))
    ) {
      return true
    }
  }
  return false
}

function isStringInDag(dag, str) {
  const N = dag.nodes.length - 1
  let u = 0
  let pos = 0
  while (u < N) {
    let matched = null
    for (const edge of dag.nodes[u]) {
      if (str.startsWith(edge.label, pos)) {
        matched = edge
        break
      }
    }
    if (matched === null) return false
    pos += matched.label.length
    u = matched.to
  }
  return pos === str.length
}

function pickSafeQueryChar(forbiddenChars) {
  for (let i = 0; i < SAFE_QUERY_CHAR_POOL.length; i++) {
    const ch = SAFE_QUERY_CHAR_POOL[i]
    if (!forbiddenChars.has(ch)) return ch
  }
  for (let cp = 0x0100; ; cp++) {
    const ch = String.fromCodePoint(cp)
    if (!forbiddenChars.has(ch)) return ch
  }
}

// Exact, complete, unbounded finite-DAG witness solver (ZERO visit cap):
// Counts pattern-unblocked paths in the product DAG `(dagNode, prefixState,
// suffixAcState, clampedLen)` capped at `validExact.length + 1`, then extracts
// a concrete unblocked witness via deterministic pigeonhole descent and
// verifies it against `verifyMatch`.
function findUnblockedWitnessInDag(dag, blockers, verifyMatch) {
  const N = dag.nodes.length - 1
  if (N <= 0) return null
  const { exactBlockers, patternBlockers } = blockers

  const minRemLen = new Array(N + 1).fill(Infinity)
  minRemLen[N] = 0
  for (let u = N - 1; u >= 0; u--) {
    let best = Infinity
    for (const edge of dag.nodes[u]) {
      const cand = edge.label.length + minRemLen[edge.to]
      if (cand < best) best = cand
    }
    minRemLen[u] = best
  }
  if (!Number.isFinite(minRemLen[0]) || minRemLen[0] === 0) return null
  const minPathLen = minRemLen[0]

  let lengthCap = 0
  for (const b of patternBlockers) {
    if (b.minLen > minPathLen && b.minLen > lengthCap) {
      lengthCap = b.minLen
    }
  }

  const pTrie = buildPrefixTrie(patternBlockers)
  const { nodes: acNodes, maxSuffixLen } = buildAhoCorasickSuffix(patternBlockers)

  const validExact = []
  for (const x of exactBlockers) {
    if (!isStringBlockedByPatterns(x, patternBlockers) && isStringInDag(dag, x)) {
      validExact.push(x)
    }
  }
  const countCap = validExact.length + 1

  const isPrunedByPurePrefix = (dagNode, pState, clampedLen) => {
    const matched = pTrie[pState >> 1].matchedBlockers
    if (matched.length === 0) return false
    const guaranteedLen = (lengthCap > 0 ? clampedLen : minPathLen) + minRemLen[dagNode]
    for (let i = 0; i < matched.length; i++) {
      const b = patternBlockers[matched[i]]
      if (b.reqSuffix.length === 0 && guaranteedLen >= b.minLen) {
        return true
      }
    }
    return false
  }

  const isAcceptBlocked = (pState, acState, clampedLen) => {
    const matched = pTrie[pState >> 1].matchedBlockers
    if (matched.length === 0) return false
    const matchedSuf = acNodes[acState].matchedSuffixes
    for (let i = 0; i < matched.length; i++) {
      const b = patternBlockers[matched[i]]
      if (lengthCap > 0 && clampedLen < b.minLen) continue
      if (b.reqSuffix.length === 0 || matchedSuf.has(b.reqSuffix)) {
        return true
      }
    }
    return false
  }

  const layers = Array.from({ length: N + 1 }, () => new Map())
  if (isPrunedByPurePrefix(0, 0, 0)) return null
  const startState = { dagNode: 0, pState: 0, acState: 0, clampedLen: 0, edges: [], count: 0 }
  layers[0].set('0:0:0', startState)

  for (let u = 0; u < N; u++) {
    const layer = layers[u]
    if (layer.size === 0) continue
    const dagEdges = dag.nodes[u]
    for (const state of layer.values()) {
      for (let ei = 0; ei < dagEdges.length; ei++) {
        const { to, label } = dagEdges[ei]
        const nextP = advancePrefixTrieState(pTrie, state.pState, label)
        const nextLen = lengthCap > 0 ? Math.min(lengthCap, state.clampedLen + label.length) : 0
        if (isPrunedByPurePrefix(to, nextP, nextLen)) continue
        const nextAc =
          maxSuffixLen > 0 && minRemLen[to] < maxSuffixLen
            ? advanceAhoCorasickState(acNodes, state.acState, label)
            : 0
        const key = nextP + ':' + nextAc + ':' + nextLen
        let nextState = layers[to].get(key)
        if (!nextState) {
          nextState = { dagNode: to, pState: nextP, acState: nextAc, clampedLen: nextLen, edges: [], count: 0 }
          layers[to].set(key, nextState)
        }
        state.edges.push({ toState: nextState, label })
      }
    }
  }

  for (const state of layers[N].values()) {
    state.count = isAcceptBlocked(state.pState, state.acState, state.clampedLen) ? 0 : 1
  }
  for (let u = N - 1; u >= 0; u--) {
    for (const state of layers[u].values()) {
      let total = 0
      for (let ei = 0; ei < state.edges.length; ei++) {
        total += state.edges[ei].toState.count
        if (total >= countCap) {
          total = countCap
          break
        }
      }
      state.count = total
    }
  }

  if (startState.count <= validExact.length) return null

  let cur = startState
  let activeExact = validExact
  let pos = 0
  let out = ''
  while (cur.dagNode < N) {
    let advanced = false
    for (let ei = 0; ei < cur.edges.length; ei++) {
      const { toState, label } = cur.edges[ei]
      if (toState.count === 0) continue
      let subExact
      if (activeExact.length === 0) {
        subExact = activeExact
      } else {
        subExact = []
        for (let xi = 0; xi < activeExact.length; xi++) {
          const x = activeExact[xi]
          if (x.startsWith(label, pos)) subExact.push(x)
        }
      }
      if (toState.count > subExact.length) {
        out += label
        pos += label.length
        cur = toState
        activeExact = subExact
        advanced = true
        break
      }
    }
    if (!advanced) return null
  }
  return verifyMatch(out) ? out : null
}

const ANYWHERE_IGNORABLE_CHARS = ['\t', '\n', '\r']
const TRAILING_STRIP_ORDER = [
  ' ',
  '\t',
  '\n',
  '\r',
  ...Array.from({ length: 32 }, (_, i) => String.fromCharCode(i)).filter(
    ch => ch !== '\t' && ch !== '\n' && ch !== '\r' && ch !== '\0',
  ),
  '\0',
]

function buildCharDag(dag) {
  const N = dag.nodes.length - 1
  if (N <= 0) {
    return {
      nodes: [[]],
      segIdx: [0],
      isBadSegment: [false],
      minRemLen: [0],
      hasAnyBadSegment: false,
    }
  }
  const sample = sampleFirstPathFromDag(dag)
  const rawSegs = sample !== null ? sample.split('/') : ['']
  const isBadSegment = rawSegs.map(seg => NODE_INVALID_EXPORT_TARGET_SEGMENT_RE.test(seg))
  const hasAnyBadSegment = isBadSegment.some(Boolean)

  // Build per-(u, to) prefix-merged tries so every forward edge is 1 codepoint
  // (keeping UTF-16 surrogate pairs intact) and all outgoing labels per node
  // remain deduplicated and deterministic.
  const perNodeTries = Array.from({ length: N }, () => ({
    directEdges: [], // { toOrig, label }
    interNodes: [], // each entry: { edges: Map<label, { interIdx?, toOrig? }> }
    rootToInter: new Map(), // label -> interIdx (only for multi-char labels)
  }))

  for (let u = 0; u < N; u++) {
    const byTarget = new Map()
    for (const edge of dag.nodes[u]) {
      const chars = Array.from(edge.label)
      if (chars.length === 0) continue
      let list = byTarget.get(edge.to)
      if (!list) {
        list = []
        byTarget.set(edge.to, list)
      }
      list.push(chars)
    }
    const info = perNodeTries[u]
    const seenDirect = new Set()
    for (const [toOrig, charsList] of byTarget.entries()) {
      // Prefix-merge all multi-char paths sharing this (u, toOrig).
      const localRoot = new Map() // label -> interIdx
      for (const chars of charsList) {
        if (chars.length === 1) {
          const key = toOrig + ':' + chars[0]
          if (!seenDirect.has(key)) {
            seenDirect.add(key)
            info.directEdges.push({ toOrig, label: chars[0] })
          }
          continue
        }
        let curMap = localRoot
        let curInter = -1
        for (let i = 0; i < chars.length - 1; i++) {
          const ch = chars[i]
          let nextInter
          if (curInter === -1) {
            nextInter = curMap.get(ch)
            if (nextInter === undefined) {
              nextInter = info.interNodes.length
              info.interNodes.push({ edges: new Map() })
              curMap.set(ch, nextInter)
              info.rootToInter.set(toOrig + ':' + ch, { label: ch, interIdx: nextInter })
            }
          } else {
            const existing = info.interNodes[curInter].edges.get(ch)
            if (existing && existing.interIdx !== undefined) {
              nextInter = existing.interIdx
            } else {
              nextInter = info.interNodes.length
              info.interNodes.push({ edges: new Map() })
              info.interNodes[curInter].edges.set(ch, { interIdx: nextInter })
            }
          }
          curInter = nextInter
        }
        const lastCh = chars[chars.length - 1]
        const leafKey = 'T:' + toOrig + ':' + lastCh
        if (!info.interNodes[curInter].edges.has(leafKey)) {
          info.interNodes[curInter].edges.set(leafKey, { label: lastCh, toOrig })
        }
      }
    }
  }

  const origId = new Array(N + 1)
  origId[0] = 0
  for (let u = 0; u < N; u++) {
    origId[u + 1] = origId[u] + 1 + perNodeTries[u].interNodes.length
  }
  const M = origId[N]
  const nodes = Array.from({ length: M + 1 }, () => [])

  for (let u = 0; u < N; u++) {
    const base = origId[u]
    const info = perNodeTries[u]
    for (const { toOrig, label } of info.directEdges) {
      nodes[base].push({ to: origId[toOrig], label })
    }
    for (const { label, interIdx } of info.rootToInter.values()) {
      nodes[base].push({ to: base + 1 + interIdx, label })
    }
    for (let ii = 0; ii < info.interNodes.length; ii++) {
      const fromId = base + 1 + ii
      for (const [k, edge] of info.interNodes[ii].edges.entries()) {
        if (edge.toOrig !== undefined) {
          nodes[fromId].push({ to: origId[edge.toOrig], label: edge.label })
        } else {
          nodes[fromId].push({ to: base + 1 + edge.interIdx, label: k })
        }
      }
    }
  }

  const minRemLen = new Array(M + 1).fill(Infinity)
  minRemLen[M] = 0
  for (let u = M - 1; u >= 0; u--) {
    let best = Infinity
    for (const edge of nodes[u]) {
      const cand = edge.label.length + minRemLen[edge.to]
      if (cand < best) best = cand
    }
    minRemLen[u] = best
  }

  const segIdx = new Array(M + 1).fill(0)
  for (let u = 0; u < M; u++) {
    for (const edge of nodes[u]) {
      segIdx[edge.to] = segIdx[u] + (edge.label === '/' ? 1 : 0)
    }
  }

  return { nodes, segIdx, isBadSegment, minRemLen, hasAnyBadSegment }
}

function selectTrailingStripAlphabet(pTrie, acNodes, exactBlockers) {
  const used = new Set(ANYWHERE_IGNORABLE_CHARS)
  const recordIfStrip = ch => {
    const code = ch.charCodeAt(0)
    if (code <= 0x20) used.add(ch)
  }
  for (let i = 0; i < pTrie.length; i++) {
    for (const ch of pTrie[i].children.keys()) recordIfStrip(ch)
  }
  for (let i = 0; i < acNodes.length; i++) {
    for (const ch of acNodes[i].children.keys()) recordIfStrip(ch)
  }
  for (const x of exactBlockers) {
    for (let i = 0; i < x.length; i++) recordIfStrip(x[i])
  }
  const chosen = []
  let addedFresh = false
  for (const ch of TRAILING_STRIP_ORDER) {
    if (used.has(ch)) {
      chosen.push(ch)
    } else if (!addedFresh) {
      chosen.push(ch)
      addedFresh = true
    }
  }
  return chosen
}

// Exact, complete, unbounded cyclic product-automaton witness solver for WHATWG URL
// ignorable characters matching Node 24.22.2:
//   - ASCII tab/LF/CR (\t, \n, \r) stripped from ANY position in the URL (self-loops
//     at every character-level DAG node 0..M);
//   - All 33 trailing C0 controls + U+0020 space (0x00..0x20) stripped at the end of
//     the URL when allowTrailingStrip is true (equivalence-reduced self-loops at M);
//   - 1-bit segOk tracking exact Node 24 invalidSegmentRegEx vs new URL() ordering.
// Uses Kahn's topological sort on the co-accessible trim automaton:
//   - Cyclic trim automaton => infinite language => extract cycle v, return first
//     unblocked u + v^k + w (k <= |exactBlockers|) by pigeonhole principle;
//   - Acyclic trim automaton => finite language => exact bottom-up DP + pigeonhole
//     descent (or deduplicated DFS if a literal filename char collides with \t/\n/\r).
function findUnblockedIgnorableWitnessInDag(
  dag,
  blockers,
  verifyMatch,
  { allowTrailingStrip = false } = {},
) {
  const charDag = buildCharDag(dag)
  const M = charDag.nodes.length - 1
  if (!Number.isFinite(charDag.minRemLen[0])) return null
  const minPathLen = charDag.minRemLen[0]
  const { exactBlockers, patternBlockers } = blockers

  let maxMinLen = 1
  for (const b of patternBlockers) {
    if (b.minLen > maxMinLen) {
      maxMinLen = b.minLen
    }
  }
  const startSlack = Math.max(0, maxMinLen - minPathLen)

  const pTrie = buildPrefixTrie(patternBlockers)
  const { nodes: acNodes, maxSuffixLen } = buildAhoCorasickSuffix(patternBlockers)

  const nodeMLoopChars = allowTrailingStrip
    ? selectTrailingStripAlphabet(pTrie, acNodes, exactBlockers)
    : ANYWHERE_IGNORABLE_CHARS

  const isPrunedByPurePrefix = (pState, slack) => {
    const matched = pTrie[pState >> 1].matchedBlockers
    if (matched.length === 0) return false
    const guaranteedLen = maxMinLen - slack
    for (let i = 0; i < matched.length; i++) {
      const b = patternBlockers[matched[i]]
      if (b.reqSuffix.length === 0 && guaranteedLen >= b.minLen) {
        return true
      }
    }
    return false
  }

  const isAcceptBlocked = (pState, acState, slack) => {
    const effectiveLen = maxMinLen - slack
    if (effectiveLen === 0) return true
    const matched = pTrie[pState >> 1].matchedBlockers
    if (matched.length === 0) return false
    const matchedSuf = acNodes[acState].matchedSuffixes
    for (let i = 0; i < matched.length; i++) {
      const b = patternBlockers[matched[i]]
      if (effectiveLen < b.minLen) continue
      if (b.reqSuffix.length === 0 || matchedSuf.has(b.reqSuffix)) {
        return true
      }
    }
    return false
  }

  const startSegOk = charDag.isBadSegment[0] ? 0 : 1
  if (isPrunedByPurePrefix(0, startSlack)) return null

  const stateMap = new Map()
  const allStates = []
  const getOrCreateState = (u, pState, acState, slack, segOk, parentFrom, parentLabel, dist) => {
    const key = u + ':' + pState + ':' + acState + ':' + slack + ':' + segOk
    let st = stateMap.get(key)
    if (!st) {
      st = {
        id: allStates.length,
        u,
        pState,
        acState,
        slack,
        segOk,
        edges: [],
        revEdges: [],
        isAccept: false,
        distFromStart: dist,
        parentFromStart: parentFrom ? { from: parentFrom, label: parentLabel } : null,
        distToAccept: Infinity,
        nextToAccept: null,
        inTrim: false,
        count: 0,
      }
      stateMap.set(key, st)
      allStates.push(st)
      return { state: st, created: true }
    }
    return { state: st, created: false }
  }

  const startState = getOrCreateState(0, 0, 0, startSlack, startSegOk, null, '', 0).state
  const bfsQueue = [startState]

  for (let qi = 0; qi < bfsQueue.length; qi++) {
    const state = bfsQueue[qi]
    const tryTransition = (nextU, label, nextSegOk) => {
      const nextP = advancePrefixTrieState(pTrie, state.pState, label)
      const delta = label.length + charDag.minRemLen[nextU] - charDag.minRemLen[state.u]
      const nextSlack = state.slack > delta ? state.slack - delta : 0
      if (isPrunedByPurePrefix(nextP, nextSlack)) return
      const nextAc =
        maxSuffixLen > 0 && charDag.minRemLen[nextU] < maxSuffixLen
          ? advanceAhoCorasickState(acNodes, state.acState, label)
          : 0
      const { state: nextState, created } = getOrCreateState(
        nextU,
        nextP,
        nextAc,
        nextSlack,
        nextSegOk,
        state,
        label,
        state.distFromStart + 1,
      )
      state.edges.push({ toState: nextState, label })
      nextState.revEdges.push({ fromState: state, label })
      if (created) bfsQueue.push(nextState)
    }

    const forwardEdges = charDag.nodes[state.u]
    for (let ei = 0; ei < forwardEdges.length; ei++) {
      const { to, label } = forwardEdges[ei]
      let nextSegOk = state.segOk
      if (label === '/') {
        if (state.segOk === 0) continue
        nextSegOk = charDag.isBadSegment[charDag.segIdx[to]] ? 0 : 1
      }
      tryTransition(to, label, nextSegOk)
    }

    const loops = state.u === M ? nodeMLoopChars : ANYWHERE_IGNORABLE_CHARS
    for (let li = 0; li < loops.length; li++) {
      tryTransition(state.u, loops[li], 1)
    }
  }

  const revQueue = []
  for (let i = 0; i < allStates.length; i++) {
    const st = allStates[i]
    if (st.u === M && st.segOk === 1 && !isAcceptBlocked(st.pState, st.acState, st.slack)) {
      st.isAccept = true
      st.distToAccept = 0
      revQueue.push(st)
    }
  }
  for (let qi = 0; qi < revQueue.length; qi++) {
    const st = revQueue[qi]
    for (let ei = 0; ei < st.revEdges.length; ei++) {
      const { fromState, label } = st.revEdges[ei]
      if (fromState.distToAccept === Infinity) {
        fromState.distToAccept = st.distToAccept + 1
        fromState.nextToAccept = { to: st, label }
        revQueue.push(fromState)
      }
    }
  }
  if (startState.distToAccept === Infinity) return null

  const trimStates = []
  for (let i = 0; i < allStates.length; i++) {
    if (allStates[i].distToAccept < Infinity) {
      allStates[i].inTrim = true
      trimStates.push(allStates[i])
    }
  }

  const buildSuffixToAccept = st => {
    const parts = []
    let cur = st
    while (!cur.isAccept && cur.nextToAccept) {
      parts.push(cur.nextToAccept.label)
      cur = cur.nextToAccept.to
    }
    return parts.join('')
  }
  const buildPrefixFromStart = st => {
    const parts = []
    let cur = st
    while (cur.parentFromStart) {
      parts.push(cur.parentFromStart.label)
      cur = cur.parentFromStart.from
    }
    parts.reverse()
    return parts.join('')
  }

  // Fast shortest-path check before cycle/DP extraction.
  const shortest = buildSuffixToAccept(startState)
  if (!exactBlockers.has(shortest) && verifyMatch(shortest)) {
    return shortest
  }

  // Kahn's topological sort on P_trim.
  const inDeg = new Map()
  for (let i = 0; i < trimStates.length; i++) {
    inDeg.set(trimStates[i], 0)
  }
  for (let i = 0; i < trimStates.length; i++) {
    const st = trimStates[i]
    for (let ei = 0; ei < st.edges.length; ei++) {
      const to = st.edges[ei].toState
      if (to.inTrim) inDeg.set(to, inDeg.get(to) + 1)
    }
  }
  const topoOrder = []
  for (const [st, deg] of inDeg.entries()) {
    if (deg === 0) topoOrder.push(st)
  }
  for (let qi = 0; qi < topoOrder.length; qi++) {
    const st = topoOrder[qi]
    for (let ei = 0; ei < st.edges.length; ei++) {
      const to = st.edges[ei].toState
      if (!to.inTrim) continue
      const nd = inDeg.get(to) - 1
      inDeg.set(to, nd)
      if (nd === 0) topoOrder.push(to)
    }
  }

  // Case II: P_trim contains a directed cycle => infinite language!
  if (topoOrder.length < trimStates.length) {
    const inTopo = new Set(topoOrder)
    const inRemaining = new Set()
    let bestSeed = null
    let bestScore = Infinity
    for (let i = 0; i < trimStates.length; i++) {
      const st = trimStates[i]
      if (!inTopo.has(st)) {
        inRemaining.add(st)
        const score = st.distFromStart + st.distToAccept
        if (score < bestScore) {
          bestScore = score
          bestSeed = st
        }
      }
    }
    // Every state in inRemaining has in-degree >= 1 within inRemaining;
    // walking backwards along revEdges MUST hit a cycle in <= |inRemaining| steps.
    const seenAt = new Map()
    const backLabels = []
    let cur = bestSeed
    while (!seenAt.has(cur)) {
      seenAt.set(cur, backLabels.length)
      let prevEdge = null
      for (let ei = 0; ei < cur.revEdges.length; ei++) {
        if (inRemaining.has(cur.revEdges[ei].fromState)) {
          prevEdge = cur.revEdges[ei]
          break
        }
      }
      if (prevEdge === null) break
      backLabels.push(prevEdge.label)
      cur = prevEdge.fromState
    }
    const cycleStartIdx = seenAt.get(cur)
    if (cycleStartIdx !== undefined && backLabels.length > cycleStartIdx) {
      const cycleParts = backLabels.slice(cycleStartIdx).reverse()
      const cycleStr = cycleParts.join('')
      const prefixStr = buildPrefixFromStart(cur)
      const suffixStr = buildSuffixToAccept(cur)
      for (let k = 0; k <= exactBlockers.size; k++) {
        const cand = prefixStr + cycleStr.repeat(k) + suffixStr
        if (!exactBlockers.has(cand) && verifyMatch(cand)) {
          return cand
        }
      }
    }
    return null
  }

  // Case I: P_trim is acyclic => finite language!
  let isDeterministic = true
  for (let i = 0; i < trimStates.length; i++) {
    const st = trimStates[i]
    const seenLabels = new Set()
    for (let ei = 0; ei < st.edges.length; ei++) {
      const e = st.edges[ei]
      if (!e.toState.inTrim) continue
      if (seenLabels.has(e.label)) {
        isDeterministic = false
        break
      }
      seenLabels.add(e.label)
    }
    if (!isDeterministic) break
  }

  if (isDeterministic) {
    const validExact = []
    for (const x of exactBlockers) {
      let cur = startState
      let pos = 0
      let ok = true
      while (pos < x.length) {
        let next = null
        for (let ei = 0; ei < cur.edges.length; ei++) {
          const e = cur.edges[ei]
          if (e.toState.inTrim && x.startsWith(e.label, pos)) {
            next = e
            break
          }
        }
        if (next === null) {
          ok = false
          break
        }
        pos += next.label.length
        cur = next.toState
      }
      if (ok && cur.isAccept) validExact.push(x)
    }
    const countCap = validExact.length + 1
    for (let i = topoOrder.length - 1; i >= 0; i--) {
      const st = topoOrder[i]
      let total = st.isAccept ? 1 : 0
      for (let ei = 0; ei < st.edges.length; ei++) {
        const to = st.edges[ei].toState
        if (!to.inTrim) continue
        total += to.count
        if (total >= countCap) {
          total = countCap
          break
        }
      }
      st.count = total
    }
    if (startState.count <= validExact.length) return null

    let cur = startState
    let activeExact = validExact
    let pos = 0
    let out = ''
    while (true) {
      if (cur.isAccept) {
        let exactHit = false
        for (let xi = 0; xi < activeExact.length; xi++) {
          if (activeExact[xi].length === pos) {
            exactHit = true
            break
          }
        }
        if (!exactHit) {
          return verifyMatch(out) ? out : null
        }
      }
      const remExact = activeExact.length === 0 ? activeExact : activeExact.filter(x => x.length > pos)
      let advanced = false
      for (let ei = 0; ei < cur.edges.length; ei++) {
        const { toState, label } = cur.edges[ei]
        if (!toState.inTrim || toState.count === 0) continue
        const subExact =
          remExact.length === 0 ? remExact : remExact.filter(x => x.startsWith(label, pos))
        if (toState.count > subExact.length) {
          out += label
          pos += label.length
          cur = toState
          activeExact = subExact
          advanced = true
          break
        }
      }
      if (!advanced) return null
    }
  }

  // Fallback for rare nondeterministic acyclic P_trim (only if a tar filename
  // literally contained raw \t/\n/\r): enumerate distinct accepted strings up to
  // exactBlockers.size + 1 via iterative DFS.
  const seenAccepted = new Set()
  const stack = [{ state: startState, str: '' }]
  while (stack.length > 0) {
    const { state, str } = stack.pop()
    if (state.isAccept && !seenAccepted.has(str)) {
      seenAccepted.add(str)
      if (!exactBlockers.has(str) && verifyMatch(str)) {
        return str
      }
      if (seenAccepted.size > exactBlockers.size) return null
    }
    for (let ei = state.edges.length - 1; ei >= 0; ei--) {
      const e = state.edges[ei]
      if (e.toState.inTrim) {
        stack.push({ state: e.toState, str: str + e.label })
      }
    }
  }
  return null
}

function constructSafeQueryTail(body, sep, exactBlockers, patternBlockers, purePrefixBlockers, verifyMatch) {
  const prefix = body + sep
  for (const quickTail of ['1', '2', '3']) {
    const quick = prefix + quickTail
    if (!exactBlockers.has(quick) && !isStringBlockedByPatterns(quick, patternBlockers) && verifyMatch(quick)) {
      return quick
    }
  }
  const forbiddenFirst = new Set()
  for (const b of purePrefixBlockers) {
    if (b.reqPrefix.length > prefix.length && b.reqPrefix.startsWith(prefix)) {
      forbiddenFirst.add(b.reqPrefix[prefix.length])
    }
  }
  const cStart = pickSafeQueryChar(forbiddenFirst)
  const forbiddenLast = new Set()
  for (const b of patternBlockers) {
    if (b.reqSuffix.length > 0) {
      forbiddenLast.add(b.reqSuffix[b.reqSuffix.length - 1])
    }
  }
  const cEnd = pickSafeQueryChar(forbiddenLast)
  for (let k = 0; k <= exactBlockers.size + 2; k++) {
    const mid = k === 0 ? '' : String(k - 1)
    const cand = prefix + cStart + mid + cEnd
    if (!exactBlockers.has(cand) && !isStringBlockedByPatterns(cand, patternBlockers) && verifyMatch(cand)) {
      return cand
    }
  }
  return null
}

// Exact, complete infinite-family query/fragment witness solver (Mode 2):
// Finds any DAG spelling `body` + `sep ∈ {'?', '#'}` avoiding all pure prefix
// blockers, then constructs a concrete unblocked `body + sep + tail` via
// pigeonhole avoidance of longer prefix blockers, all suffix blockers, and all
// finite exact blockers; if all infinite tails are blocked, checks bare
// `body + '?'` / `body + '#'` via Solver B.
function findUnblockedQueryWitness(dag, blockers, verifyMatch) {
  const N = dag.nodes.length - 1
  const { exactBlockers, patternBlockers } = blockers
  const purePrefixBlockers = patternBlockers.filter(b => b.reqSuffix.length === 0)
  const pureTrie = buildPrefixTrie(purePrefixBlockers)

  const isPureBlocked = pState => pureTrie[pState >> 1].matchedBlockers.length > 0
  const constructWithTail = (body, sep) =>
    constructSafeQueryTail(body, sep, exactBlockers, patternBlockers, purePrefixBlockers, verifyMatch)

  const failedStates = new Set()
  const parts = []

  const finishFromSafe = (startNode, pState) => {
    const startLen = parts.length
    let u = startNode
    while (u < N) {
      const edges = dag.nodes[u]
      if (edges.length === 0) {
        parts.length = startLen
        return null
      }
      parts.push(edges[0].label)
      u = edges[0].to
    }
    const body = parts.join('')
    parts.length = startLen
    for (const sep of ['?', '#']) {
      const afterSep = advancePrefixTrieState(pureTrie, pState, sep)
      if (isPureBlocked(afterSep)) continue
      const witness = constructWithTail(body, sep)
      if (witness !== null) return witness
    }
    return null
  }

  const dfs = (u, pState) => {
    if (isPureBlocked(pState)) return null
    if (u === N) {
      const body = parts.join('')
      for (const sep of ['?', '#']) {
        const afterSep = advancePrefixTrieState(pureTrie, pState, sep)
        if (isPureBlocked(afterSep)) continue
        const witness = constructWithTail(body, sep)
        if (witness !== null) return witness
      }
      return null
    }
    if ((pState & 1) === 1) {
      return finishFromSafe(u, pState)
    }
    const key = u + ':' + pState
    if (failedStates.has(key)) return null
    const edges = dag.nodes[u]
    for (let ei = 0; ei < edges.length; ei++) {
      const { to, label } = edges[ei]
      const nextP = advancePrefixTrieState(pureTrie, pState, label)
      if (isPureBlocked(nextP)) continue
      parts.push(label)
      const found = dfs(to, nextP)
      parts.pop()
      if (found !== null) return found
    }
    failedStates.add(key)
    return null
  }

  const infiniteWitness = dfs(0, 0)
  if (infiniteWitness !== null) return infiniteWitness

  // Fallback for bare '?' / '#' (empty query/fragment tail) when e.g. `./p/?*` and
  // `./p/#*` block every non-empty tail while `./p/?` or `./p/#` remains reachable.
  const bareDag = {
    nodes: [
      ...dag.nodes.slice(0, N),
      [
        { to: N + 1, label: '?' },
        { to: N + 1, label: '#' },
      ],
      [],
    ],
  }
  return findUnblockedWitnessInDag(bareDag, blockers, verifyMatch)
}

// Mode 2 slow path with WHATWG URL \t/\n/\r stripping anywhere inside `body`
// (including breaking invalid segments like `..` or `node_modules` and bypassing
// pure-prefix blockers before `?`/`#`), plus bare `?`/`#` fallback.
function findUnblockedIgnorableQueryWitness(dag, blockers, verifyMatch) {
  const charDag = buildCharDag(dag)
  const M = charDag.nodes.length - 1
  const { exactBlockers, patternBlockers } = blockers
  const purePrefixBlockers = patternBlockers.filter(b => b.reqSuffix.length === 0)
  const pureTrie = buildPrefixTrie(purePrefixBlockers)
  const isPureBlocked = pState => pureTrie[pState >> 1].matchedBlockers.length > 0

  const startSegOk = charDag.isBadSegment[0] ? 0 : 1
  if (!isPureBlocked(0)) {
    const visited = new Set(['0:0:' + startSegOk])
    const queue = [{ u: 0, pState: 0, segOk: startSegOk, parent: null, label: '' }]

    const reconstruct = node => {
      const out = []
      let cur = node
      while (cur.parent !== null) {
        out.push(cur.label)
        cur = cur.parent
      }
      out.reverse()
      return out.join('')
    }

    for (let qi = 0; qi < queue.length; qi++) {
      const cur = queue[qi]
      if (cur.u === M && cur.segOk === 1) {
        const body = reconstruct(cur)
        for (const sep of ['?', '#']) {
          const afterSep = advancePrefixTrieState(pureTrie, cur.pState, sep)
          if (isPureBlocked(afterSep)) continue
          const witness = constructSafeQueryTail(
            body,
            sep,
            exactBlockers,
            patternBlockers,
            purePrefixBlockers,
            verifyMatch,
          )
          if (witness !== null) return witness
        }
      }

      const enqueue = (nextU, label, nextSegOk) => {
        const nextP = advancePrefixTrieState(pureTrie, cur.pState, label)
        if (isPureBlocked(nextP)) return
        const key = nextU + ':' + nextP + ':' + nextSegOk
        if (visited.has(key)) return
        visited.add(key)
        queue.push({ u: nextU, pState: nextP, segOk: nextSegOk, parent: cur, label })
      }

      const forwardEdges = charDag.nodes[cur.u]
      for (let ei = 0; ei < forwardEdges.length; ei++) {
        const { to, label } = forwardEdges[ei]
        let nextSegOk = cur.segOk
        if (label === '/') {
          if (cur.segOk === 0) continue
          nextSegOk = charDag.isBadSegment[charDag.segIdx[to]] ? 0 : 1
        }
        enqueue(to, label, nextSegOk)
      }
      for (let li = 0; li < ANYWHERE_IGNORABLE_CHARS.length; li++) {
        enqueue(cur.u, ANYWHERE_IGNORABLE_CHARS[li], 1)
      }
    }
  }

  const N = dag.nodes.length - 1
  const bareDag = {
    nodes: [
      ...dag.nodes.slice(0, N),
      [
        { to: N + 1, label: '?' },
        { to: N + 1, label: '#' },
      ],
      [],
    ],
  }
  return findUnblockedIgnorableWitnessInDag(bareDag, blockers, verifyMatch, { allowTrailingStrip: false })
}

function makeSpellingTester(exportsField, sortedPatternKeys, subpath, conditions, file, slot) {
  const starIdx = subpath.indexOf('*')
  const keyPrefix = subpath.slice(0, starIdx)
  const keySuffix = subpath.slice(starIdx + 1)
  return matchStr => {
    const rawSubpath = keyPrefix + matchStr + keySuffix
    const lookup = resolveExportsSubpathKey(
      exportsField,
      sortedPatternKeys,
      rawSubpath,
      conditions,
      file,
      slot,
    )
    return (
      lookup !== null &&
      lookup.matchedKey === subpath &&
      Boolean(lookup.resolved) &&
      lookup.resolved.kind === 'pattern'
    )
  }
}

function patternKeyCompare(keyA, keyB) {
  // Exact Node 24 PATTERN_KEY_COMPARE (lib/internal/modules/esm/resolve.js).
  const aPatternIndex = keyA.indexOf('*')
  const bPatternIndex = keyB.indexOf('*')
  const baseLenA = aPatternIndex === -1 ? keyA.length : aPatternIndex + 1
  const baseLenB = bPatternIndex === -1 ? keyB.length : bPatternIndex + 1
  if (baseLenA > baseLenB) return -1
  if (baseLenB > baseLenA) return 1
  if (aPatternIndex === -1) return 1
  if (bPatternIndex === -1) return -1
  if (keyA.length > keyB.length) return -1
  if (keyB.length > keyA.length) return 1
  return 0
}

function resolveExportsSubpathKey(exportsMap, sortedPatternKeys, matchSubpath, conditions, file, slot) {
  // Exact Node 24 PACKAGE_EXPORTS_RESOLVE precedence:
  // 1) Direct exact subpath match (only when key has no '*' and no trailing '/').
  if (
    Object.hasOwn(exportsMap, matchSubpath) &&
    !matchSubpath.includes('*') &&
    !matchSubpath.endsWith('/')
  ) {
    const resolved = resolveExportTargetForConditions(
      exportsMap[matchSubpath],
      conditions,
      file,
      slot,
      'exports',
      { allowWildcardPattern: false },
    )
    return { matchedKey: matchSubpath, patternMatch: null, resolved }
  }
  // 2) Pattern key match in PATTERN_KEY_COMPARE order. The first matching key
  //    owns the request (even if it resolves to null or undefined).
  for (const expansionKey of sortedPatternKeys) {
    const patternIndex = expansionKey.indexOf('*')
    if (patternIndex === -1) continue
    if (matchSubpath.length < expansionKey.length) continue
    const patternBase = expansionKey.slice(0, patternIndex)
    if (!matchSubpath.startsWith(patternBase)) continue
    const patternTrailer = expansionKey.slice(patternIndex + 1)
    if (patternTrailer.length > 0 && !matchSubpath.endsWith(patternTrailer)) continue
    const patternMatch = matchSubpath.slice(
      patternBase.length,
      matchSubpath.length - patternTrailer.length,
    )
    const resolved = resolveExportTargetForConditions(
      exportsMap[expansionKey],
      conditions,
      file,
      slot,
      'exports',
      { allowWildcardPattern: true },
    )
    return { matchedKey: expansionKey, patternMatch, resolved }
  }
  return null
}

const ALL_HEX_CHARS = '0123456789abcdefABCDEF'

function intersectStringSets(current, next) {
  if (current === null) return [...next]
  const nextSet = new Set(next)
  return current.filter(item => nextSet.has(item))
}

function sampleFirstPathFromDag(dag) {
  const N = dag.nodes.length - 1
  if (N <= 0) return ''
  let out = ''
  let u = 0
  while (u < N) {
    const edge = dag.nodes[u][0]
    if (!edge) return null
    out += edge.label
    u = edge.to
  }
  return out
}

function breakBadSegmentsForSample(sample) {
  return sample
    .split('/')
    .map(seg => (NODE_INVALID_EXPORT_TARGET_SEGMENT_RE.test(seg) ? '\t' + seg : seg))
    .join('/')
}

// Exact, unbounded, linear-time multi-star intersection DAG builder for post-substitution
// percent-decoding targets (Pi R17 #6, #7, #8 + Pi R18 adjacent/bare-% seams).
// Computes the exact common tail byte length from relBytes in O(1) (no hardcoded cap),
// aligns all star slots simultaneously, intersects the per-slot leading hex constraints
// (and optional trailing '%'/'%H' constraints including adjacent ** and *H* seams) across
// EVERY '*' occurrence, and emits the full per-byte spelling DAG so both the fast-path
// and ignorable-char solvers search every valid interior spelling completely.
function buildAlignedPatternDag(
  subpath,
  rawTarget,
  rawParts,
  effectiveParsedParts,
  relPath,
  relBytes,
  { stolenBytesAfterStar = null, trailLowNibbles = null, trailStealsNextHead = null } = {},
) {
  const starCount = rawParts.length - 1
  const hasTrailPct1 = stolenBytesAfterStar !== null
  const hasTrailPct2 = trailLowNibbles !== null
  const anyTrailStealsNextHead =
    hasTrailPct2 && Array.isArray(trailStealsNextHead) && trailStealsNextHead.some(Boolean)

  const staticPartsBytes = effectiveParsedParts.map((p, i) => {
    const chunks = []
    if (hasTrailPct1 && i > 0 && stolenBytesAfterStar[i - 1] !== null) {
      chunks.push(Buffer.from([stolenBytesAfterStar[i - 1]]))
    }
    if (p.leadingContBytes.length > 0) chunks.push(Buffer.from(p.leadingContBytes))
    if (p.interiorDecoded.length > 0) chunks.push(Buffer.from(p.interiorDecoded, 'utf8'))
    if (p.completeLeadBytes.length > 0) chunks.push(Buffer.from(p.completeLeadBytes))
    return chunks.length === 1 ? chunks[0] : Buffer.concat(chunks)
  })

  let hasPct1 = false
  let hasPct2 = false
  for (let j = 0; j < starCount; j++) {
    const ph = effectiveParsedParts[j].partialHex
    if (ph === '%') hasPct1 = true
    else if (ph.length === 2) hasPct2 = true
  }
  const forcedHexChars = hasPct1 ? 2 : hasPct2 || anyTrailStealsNextHead ? 1 : 0
  const headBytes = new Array(starCount)
  let totalHeadBytes = 0
  for (let j = 0; j < starCount; j++) {
    const ph = effectiveParsedParts[j].partialHex
    let hb = 0
    if (hasTrailPct2 && j > 0 && trailStealsNextHead?.[j - 1]) {
      hb = forcedHexChars - 1
    } else if (forcedHexChars === 2) {
      hb = ph === '%' ? 1 : 2
    } else if (forcedHexChars === 1) {
      hb = 1
    }
    headBytes[j] = hb
    totalHeadBytes += hb
  }

  let totalStaticLen = 0
  for (let i = 0; i <= starCount; i++) totalStaticLen += staticPartsBytes[i].length
  const trailEndBytePerStar = hasTrailPct2 ? 1 : 0
  const remForTail = relBytes.length - totalStaticLen - totalHeadBytes - starCount * trailEndBytePerStar
  const minTailLen = forcedHexChars === 0 && !hasTrailPct1 && !hasTrailPct2 ? 1 : 0
  if (remForTail < 0 || remForTail % starCount !== 0) return null
  const tailLen = remForTail / starCount
  if (tailLen < minTailLen) return null
  // 1-char hex matches (forcedHexChars === 1, tailLen === 0, no trailing partial) are
  // already covered exhaustively by the single-char split-hex branch in buildDirectMatchDagsForFile.
  if (forcedHexChars === 1 && tailLen === 0 && !hasTrailPct1 && !hasTrailPct2) return null

  let pos = 0
  const slotHeadSlices = []
  const slotEndBytes = []
  let commonTail = null

  for (let i = 0; i <= starCount; i++) {
    const sb = staticPartsBytes[i]
    if (pos + sb.length > relBytes.length || !relBytes.subarray(pos, pos + sb.length).equals(sb)) {
      return null
    }
    pos += sb.length
    if (i < starCount) {
      const hb = headBytes[i]
      slotHeadSlices.push(relBytes.subarray(pos, pos + hb))
      pos += hb
      const tailSlice = relBytes.subarray(pos, pos + tailLen)
      pos += tailLen
      if (commonTail === null) {
        commonTail = tailSlice
      } else if (!tailSlice.equals(commonTail)) {
        return null
      }
      if (hasTrailPct2) {
        slotEndBytes.push(relBytes[pos])
        pos += 1
      }
    }
  }
  if (pos !== relBytes.length) return null

  let validHeads = null
  if (forcedHexChars === 2) {
    for (let j = 0; j < starCount; j++) {
      const ph = effectiveParsedParts[j].partialHex
      const hs = slotHeadSlices[j]
      let cands
      if (hasTrailPct2 && j > 0 && trailStealsNextHead?.[j - 1]) {
        const ebPrev = slotEndBytes[j - 1]
        if (isDisallowedCompletedPercentByte(ebPrev)) return null
        const c1 = String.fromCharCode(hs[0])
        if (!HEX_DIGIT_RE.test(c1)) return null
        cands = hexNibbleVariants(ebPrev & 0x0f).map(c0 => c0 + c1)
      } else if (ph === '%') {
        const b = hs[0]
        if (isDisallowedCompletedPercentByte(b)) return null
        cands = hexByteVariants(b, { withPercent: false })
      } else if (ph.length === 2) {
        const b0 = hs[0]
        const b1 = hs[1]
        const expectedHi = Number.parseInt(ph[1], 16)
        if (isDisallowedCompletedPercentByte(b0) || (b0 >> 4) !== expectedHi) return null
        const c1 = String.fromCharCode(b1)
        if (!HEX_DIGIT_RE.test(c1)) return null
        cands = hexNibbleVariants(b0 & 0x0f).map(c0 => c0 + c1)
      } else {
        const c0 = String.fromCharCode(hs[0])
        const c1 = String.fromCharCode(hs[1])
        if (!HEX_DIGIT_RE.test(c0) || !HEX_DIGIT_RE.test(c1)) return null
        cands = [c0 + c1]
      }
      validHeads = intersectStringSets(validHeads, cands)
      if (validHeads.length === 0) return null
    }
  } else if (forcedHexChars === 1) {
    for (let j = 0; j < starCount; j++) {
      const ph = effectiveParsedParts[j].partialHex
      const hs = slotHeadSlices[j]
      let cands
      if (hasTrailPct2 && j > 0 && trailStealsNextHead?.[j - 1]) {
        const ebPrev = slotEndBytes[j - 1]
        if (isDisallowedCompletedPercentByte(ebPrev)) return null
        cands = hexNibbleVariants(ebPrev & 0x0f)
      } else if (ph.length === 2) {
        const b0 = hs[0]
        const expectedHi = Number.parseInt(ph[1], 16)
        if (isDisallowedCompletedPercentByte(b0) || (b0 >> 4) !== expectedHi) return null
        cands = hexNibbleVariants(b0 & 0x0f)
      } else {
        const c0 = String.fromCharCode(hs[0])
        if (!HEX_DIGIT_RE.test(c0)) return null
        cands = [c0]
      }
      validHeads = intersectStringSets(validHeads, cands)
      if (validHeads.length === 0) return null
    }
  }

  let validTrailPct2 = null
  if (hasTrailPct2) {
    for (let j = 0; j < starCount; j++) {
      const eb = slotEndBytes[j]
      if (isDisallowedCompletedPercentByte(eb)) return null
      if (!trailStealsNextHead?.[j] && (eb & 0x0f) !== trailLowNibbles[j]) return null
      const cands = hexNibbleVariants(eb >> 4).map(h => '%' + h)
      validTrailPct2 = intersectStringSets(validTrailPct2, cands)
      if (validTrailPct2.length === 0) return null
    }
  }

  const dag = createSpellingDag()
  if (validHeads !== null) {
    appendDagChoices(dag, validHeads)
  }
  let offset = 0
  while (offset < commonTail.length && (commonTail[offset] & 0xc0) === 0x80) {
    appendDagChoices(dag, hexByteVariants(commonTail[offset], { withPercent: true }))
    offset += 1
  }
  const tailSplit = splitTrailingIncompleteUtf8(commonTail.subarray(offset))
  if (!tailSplit) return null
  appendNormalStringToDag(dag, tailSplit.cleanStr)
  for (const leadByte of tailSplit.trailingBytes) {
    appendDagChoices(dag, hexByteVariants(leadByte, { withPercent: true }))
  }
  if (hasTrailPct1) {
    appendDagChoices(dag, ['%'])
  } else if (hasTrailPct2) {
    appendDagChoices(dag, validTrailPct2)
  }

  if (dag.nodes.length <= 1) return null
  const sample = sampleFirstPathFromDag(dag)
  if (
    sample === null ||
    !verifySubstitutedPatternTarget(rawTarget, breakBadSegmentsForSample(sample), relPath, subpath, {
      allowQuery: false,
    })
  ) {
    return null
  }
  return dag
}

function buildDirectMatchDagsForFile(subpath, resolved, relPath) {
  const rawTarget = resolved.rawTarget
  const rawParts = resolved.rawPatternParts
  const parsedParts = resolved.parsedPatternParts
  const starCount = resolved.starCount
  if (starCount <= 0) return []
  if (resolved.hasMalformedPostStarPercent || resolved.hasPostStarEmptyOrTrailingSlash) {
    return []
  }

  const dags = []

  // Empty-base match (""): Node 24 forbids empty patternMatch "", BUT WHATWG URL
  // ignorable chars (e.g. "\t", "\n", "\r", or trailing 0x00..0x20 when target ends
  // in '*') can satisfy non-empty patternMatch while stripping down to "".
  if (verifySubstitutedPatternTarget(rawTarget, '\t', relPath, subpath, { allowQuery: false })) {
    dags.push(createSpellingDag())
  }

  const canTrailPct = rawParts
    .slice(1)
    .every(
      (part, idx) =>
        (part.length >= 1 && HEX_DIGIT_RE.test(part[0])) ||
        (part.length === 0 && idx + 1 < starCount),
    )

  if (!resolved.hasBoundarySplitPercent) {
    const parts = resolved.patternParts
    let literalLen = 0
    for (const part of parts) literalLen += part.length
    const firstPart = parts[0]
    const lastPart = parts[parts.length - 1]
    const rem = relPath.length - literalLen
    if (
      rem > 0 &&
      rem % starCount === 0 &&
      (firstPart.length === 0 || relPath.startsWith(firstPart)) &&
      (lastPart.length === 0 || relPath.endsWith(lastPart))
    ) {
      const matchLen = rem / starCount
      const patternMatch = relPath.slice(firstPart.length, firstPart.length + matchLen)
      if (parts.join(patternMatch) === relPath) {
        const dag = createSpellingDag()
        appendNormalStringToDag(dag, patternMatch)
        dags.push(dag)
      }
    }
    if (!canTrailPct) {
      return dags
    }
  }

  const prefixMeta = parsedParts[0]
  if (prefixMeta.interiorDecoded.length > 0 && !relPath.startsWith(prefixMeta.interiorDecoded)) {
    return dags
  }

  // Branch A: Exhaustive 1-character hex completion across ALL starCount >= 1 targets
  // (e.g. "./mods/%*1.mjs" -> "3", "./api/%*6*.mjs" -> "7", "./adapter/arti%**acts.mjs" -> "6",
  // "./adapter/%***6.mjs" -> "6", "./api/%c2%*1/%c2%*1.mjs" -> "a" / "A", "./mods/item-%3*.mjs" -> "1").
  const hasAnyTrailingPartial = rawParts
    .slice(0, starCount)
    .some(part => TRAILING_PARTIAL_PERCENT_RE.test(part))
  if (hasAnyTrailingPartial) {
    const singleHexMatches = []
    for (let i = 0; i < ALL_HEX_CHARS.length; i++) {
      const ch = ALL_HEX_CHARS[i]
      if (verifySubstitutedPatternTarget(rawTarget, ch, relPath, subpath, { allowQuery: false })) {
        singleHexMatches.push(ch)
      }
    }
    if (singleHexMatches.length > 0) {
      const singleDag = createSpellingDag()
      appendDagChoices(singleDag, singleHexMatches)
      dags.push(singleDag)
    }
  }

  const relBytes = Buffer.from(relPath, 'utf8')

  // Branch B: Exact unbounded multi-star alignment + per-slot head intersection DAG
  // (handles any path length > 256 bytes, bare-% middle separators "./mods/*%*.mjs",
  // and every interior spelling in mixed contexts).
  if (resolved.hasBoundarySplitPercent) {
    const alignedDag = buildAlignedPatternDag(subpath, rawTarget, rawParts, parsedParts, relPath, relBytes)
    if (alignedDag !== null) {
      dags.push(alignedDag)
    }
  }

  // Branch C: Pattern match ending with '%' or '%<hex>' completing leading hex digit(s)
  // in every static part after '*' — including adjacent '**' and single-hex '*H*' seams
  // (e.g. "./api/*61.mjs" -> "%", "./api/*1.mjs" -> "%6", "./api/%**66.mjs" -> "66%",
  // "./api/**66.mjs" -> "66%", "./api/**6.mjs" -> "6%6", "./api/%**6.mjs" -> "66%6").
  if (canTrailPct) {
    const rejectDummy = () => new Error('invalid')
    {
      const stolenBytes = []
      const strippedParsed = [prefixMeta]
      let okTrail1 = true
      for (let i = 1; i <= starCount; i++) {
        const part = rawParts[i]
        if (part.length >= 2 && HEX_DIGIT_RE.test(part[0]) && HEX_DIGIT_RE.test(part[1])) {
          const byte = Number.parseInt(part.slice(0, 2), 16)
          if (isDisallowedCompletedPercentByte(byte)) {
            okTrail1 = false
            break
          }
          stolenBytes.push(byte)
          try {
            strippedParsed.push(
              parsePatternRawPart(
                part.slice(2),
                { allowLeading: true, allowTrailing: i < starCount },
                rejectDummy,
              ),
            )
          } catch {
            okTrail1 = false
            break
          }
        } else if (part.length === 1 && HEX_DIGIT_RE.test(part[0]) && i < starCount) {
          stolenBytes.push(null)
          strippedParsed.push({
            raw: '%' + part,
            interiorRaw: '',
            interiorDecoded: '',
            leadingContBytes: [],
            completeLeadBytes: [],
            partialHex: '%' + part,
            hasBoundarySplit: true,
          })
        } else if (part.length === 0 && i < starCount) {
          stolenBytes.push(null)
          strippedParsed.push({
            raw: '%',
            interiorRaw: '',
            interiorDecoded: '',
            leadingContBytes: [],
            completeLeadBytes: [],
            partialHex: '%',
            hasBoundarySplit: true,
          })
        } else {
          okTrail1 = false
          break
        }
      }
      if (okTrail1) {
        const dag = buildAlignedPatternDag(subpath, rawTarget, rawParts, strippedParsed, relPath, relBytes, {
          stolenBytesAfterStar: stolenBytes,
        })
        if (dag !== null) dags.push(dag)
      }
    }

    {
      const lowNibbles = []
      const stealsNextHead = []
      const strippedParsed = [prefixMeta]
      let okTrail2 = true
      for (let i = 1; i <= starCount; i++) {
        const part = rawParts[i]
        if (part.length >= 1 && HEX_DIGIT_RE.test(part[0])) {
          lowNibbles.push(Number.parseInt(part[0], 16))
          stealsNextHead.push(false)
          try {
            strippedParsed.push(
              parsePatternRawPart(
                part.slice(1),
                { allowLeading: true, allowTrailing: i < starCount },
                rejectDummy,
              ),
            )
          } catch {
            okTrail2 = false
            break
          }
        } else if (part.length === 0 && i < starCount) {
          lowNibbles.push(null)
          stealsNextHead.push(true)
          strippedParsed.push({
            raw: '',
            interiorRaw: '',
            interiorDecoded: '',
            leadingContBytes: [],
            completeLeadBytes: [],
            partialHex: '',
            hasBoundarySplit: false,
          })
        } else {
          okTrail2 = false
          break
        }
      }
      if (okTrail2) {
        const dag = buildAlignedPatternDag(subpath, rawTarget, rawParts, strippedParsed, relPath, relBytes, {
          trailLowNibbles: lowNibbles,
          trailStealsNextHead: stealsNextHead,
        })
        if (dag !== null) dags.push(dag)
      }
    }
  }

  return dags
}

function buildQueryTruncatedDagForFile(subpath, resolved, relPath) {
  const rawTarget = resolved.rawTarget
  const prefixMeta = resolved.parsedPatternParts[0]
  if (prefixMeta.interiorDecoded.length > 0 && !relPath.startsWith(prefixMeta.interiorDecoded)) {
    return null
  }
  const restStr = relPath.slice(prefixMeta.interiorDecoded.length)
  if (!prefixMeta.hasBoundarySplit) {
    // Allow restStr === '' (e.g. "./p/*": "./index.mjs*" with package/index.mjs -> "./p/?v=1")
    // and bad segments in restStr that WHATWG URL \t/\n/\r stripping can break!
    const dag = createSpellingDag()
    appendNormalStringToDag(dag, restStr)
    const sample = breakBadSegmentsForSample(encodePatternMatchForSubpath(restStr)) + '?1'
    if (!verifySubstitutedPatternTarget(rawTarget, sample, relPath, subpath, { allowQuery: true })) {
      return null
    }
    return dag
  }
  const remBytes = Buffer.from(restStr, 'utf8')
  const dag = buildPrefixConstrainedDag(prefixMeta, remBytes)
  if (dag === null) return null
  const sampleBody = sampleFirstPathFromDag(dag)
  if (sampleBody === null) return null
  const safeSample = breakBadSegmentsForSample(sampleBody) + '?1'
  if (!verifySubstitutedPatternTarget(rawTarget, safeSample, relPath, subpath, { allowQuery: true })) {
    return null
  }
  return dag
}

function findReachablePatternRegularFiles(
  exportsField,
  sortedPatternKeys,
  subpath,
  resolved,
  regularFiles,
  conditions,
  file,
  slot,
) {
  const rawTarget = resolved.rawTarget
  const rawParts = resolved.rawPatternParts
  if (!Array.isArray(rawParts) || rawParts.length < 2) {
    return { reachableFiles: [], hadCandidate: false }
  }
  const blockers = extractExportBlockers(exportsField, sortedPatternKeys, subpath)
  const testSpelling = makeSpellingTester(exportsField, sortedPatternKeys, subpath, conditions, file, slot)

  // Determine exact Node 24 trailing 0x00..0x20 strippability:
  // - Non-empty match: single '*' at the very end of rawTarget (with only optional trailing
  //   [\x00-\x20] after it and NO '?' or '#' after it).
  // - Empty-base match (""): ALL parts after the first '*' are empty/[\x00-\x20] and NO '?'/'#'.
  const canTrailingStripNonEmpty =
    !resolved.hasQueryOrHash &&
    resolved.starCount === 1 &&
    rawParts[rawParts.length - 1] === ''
  const canTrailingStripEmptyBase =
    !resolved.hasQueryOrHash &&
    rawParts.slice(1).every(p => /^[\x00-\x20]*$/.test(p))

  const loadableCandidates = []
  for (const candidate of regularFiles) {
    if (!candidate.startsWith('package/')) continue
    if (!isLoadableExportExtension(subpath, candidate)) continue
    const relPath = candidate.slice('package/'.length)
    if (relPath.split('/').some(seg => seg === '' || seg === '.' || seg === '..')) continue
    loadableCandidates.push({ candidate, relPath })
  }

  let hadCandidate = false
  const cachedDirect = []

  // Pass 1A (Mode 1 Fast Path): Direct printable regular-file matches.
  const directReachable = []
  for (const { candidate, relPath } of loadableCandidates) {
    const dags = buildDirectMatchDagsForFile(subpath, resolved, relPath)
    if (dags.length === 0) continue
    hadCandidate = true
    cachedDirect.push({ candidate, relPath, dags })
    const verifyDirect = matchStr =>
      testSpelling(matchStr) &&
      verifySubstitutedPatternTarget(rawTarget, matchStr, relPath, subpath, { allowQuery: false })
    for (const dag of dags) {
      if (findUnblockedWitnessInDag(dag, blockers, verifyDirect) !== null) {
        directReachable.push(candidate)
        break
      }
    }
  }
  if (directReachable.length > 0) {
    return { reachableFiles: directReachable, hadCandidate: true }
  }

  // Pass 1B (Mode 2 Fast Path): Printable query/fragment-truncated regular-file matches
  // (including post-star malformed '%', trailing '/', and '//').
  const cachedQuery = []
  const queryReachable = []
  for (const { candidate, relPath } of loadableCandidates) {
    const dag = buildQueryTruncatedDagForFile(subpath, resolved, relPath)
    if (dag === null) continue
    hadCandidate = true
    cachedQuery.push({ candidate, relPath, dag })
    const verifyQuery = matchStr =>
      testSpelling(matchStr) &&
      verifySubstitutedPatternTarget(rawTarget, matchStr, relPath, subpath, { allowQuery: true })
    if (findUnblockedQueryWitness(dag, blockers, verifyQuery) !== null) {
      queryReachable.push(candidate)
    }
  }
  if (queryReachable.length > 0) {
    return { reachableFiles: queryReachable, hadCandidate: true }
  }

  // Pass 2A (Mode 1 Ignorable-Char Automaton): WHATWG URL \t/\n/\r stripping anywhere
  // and trailing 0x00..0x20 stripping when target permits.
  const ignorableDirectReachable = []
  for (const { candidate, relPath, dags } of cachedDirect) {
    const verifyDirect = matchStr =>
      testSpelling(matchStr) &&
      verifySubstitutedPatternTarget(rawTarget, matchStr, relPath, subpath, { allowQuery: false })
    for (const dag of dags) {
      const allowTrailingStrip =
        dag.nodes.length <= 1 ? canTrailingStripEmptyBase : canTrailingStripNonEmpty
      if (
        findUnblockedIgnorableWitnessInDag(dag, blockers, verifyDirect, { allowTrailingStrip }) !==
        null
      ) {
        ignorableDirectReachable.push(candidate)
        break
      }
    }
  }
  if (ignorableDirectReachable.length > 0) {
    return { reachableFiles: ignorableDirectReachable, hadCandidate: true }
  }

  // Pass 2B (Mode 2 Ignorable-Char Automaton): WHATWG URL \t/\n/\r stripping inside
  // query/fragment-truncated body before '?' / '#'.
  const ignorableQueryReachable = []
  for (const { candidate, relPath, dag } of cachedQuery) {
    const verifyQuery = matchStr =>
      testSpelling(matchStr) &&
      verifySubstitutedPatternTarget(rawTarget, matchStr, relPath, subpath, { allowQuery: true })
    if (findUnblockedIgnorableQueryWitness(dag, blockers, verifyQuery) !== null) {
      ignorableQueryReachable.push(candidate)
    }
  }
  return { reachableFiles: ignorableQueryReachable, hadCandidate }
}

function canPatternSuffixHaveLoadableExtension(suffixAfterLastStar, allowedExts) {
  if (suffixAfterLastStar.includes('/')) {
    const finalSeg = suffixAfterLastStar.slice(suffixAfterLastStar.lastIndexOf('/') + 1)
    return allowedExts.includes(path.posix.extname(finalSeg))
  }
  const dotIdx = suffixAfterLastStar.lastIndexOf('.')
  if (dotIdx !== -1) {
    const fixedExt = suffixAfterLastStar.slice(dotIdx)
    return allowedExts.includes(fixedExt)
  }
  // Wildcard '*' is inside or completing the final extension (e.g. evidence.*js,
  // file.*, index.m*). A matched path can end in ext iff ext.slice(1) ends with
  // the static suffix after the last '*'.
  return allowedExts.some(ext => ext.slice(1).endsWith(suffixAfterLastStar))
}

function assertLoadableExportTarget(subpath, resolved, file, slot) {
  const isRoot = subpath === '.'
  const isJsonSubpath = !isRoot && subpath.endsWith('.json')

  if (resolved.kind === 'concrete') {
    if (!isLoadableExportExtension(subpath, resolved.target)) {
      const ext = path.posix.extname(resolved.target)
      throw Object.assign(
        new Error(
          'PACK_INTEGRITY_MISMATCH: unloadable exports ' +
          JSON.stringify(subpath) +
          ' target extension (' +
          (ext || 'none') +
          ') in ' +
          file +
          ': ' +
          resolved.target,
        ),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive', entry: resolved.target },
      )
    }
    return
  }

  if (resolved.kind === 'pattern') {
    const parts = Array.isArray(resolved.patternParts) ? resolved.patternParts : null
    const suffixAfterLastStar = parts
      ? parts[parts.length - 1]
      : (() => {
          const lastStarIdx = resolved.target.lastIndexOf('*')
          return lastStarIdx === -1 ? '' : resolved.target.slice(lastStarIdx + 1)
        })()
    const allowedExts = isJsonSubpath ? ['.json'] : [...NODE_SUBPATH_LOADABLE_EXTENSIONS]
    if (!canPatternSuffixHaveLoadableExtension(suffixAfterLastStar, allowedExts)) {
      const reportedExt = suffixAfterLastStar.includes('/')
        ? path.posix.extname(suffixAfterLastStar.slice(suffixAfterLastStar.lastIndexOf('/') + 1))
        : suffixAfterLastStar.includes('.')
          ? suffixAfterLastStar.slice(suffixAfterLastStar.lastIndexOf('.'))
          : suffixAfterLastStar
      throw Object.assign(
        new Error(
          'PACK_INTEGRITY_MISMATCH: unloadable exports pattern ' +
          JSON.stringify(subpath) +
          ' target extension (' +
          (reportedExt || 'none') +
          ') in ' +
          file +
          ': ' +
          resolved.target,
        ),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive', entry: resolved.target },
      )
    }
  }
}

function resolveDeclaredEntryPath(
  rawTarget,
  file,
  slot,
  fieldLabel,
  { requireDotSlash = false, allowWildcardPattern = false, allowLiteralAsterisk = false, returnPattern = false } = {},
) {
  const rejectEntry = () => Object.assign(
    new Error('PACK_INTEGRITY_MISMATCH: invalid ' + fieldLabel + ' entry target in ' + file + ': ' + String(rawTarget)),
    { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive' },
  )
  if (typeof rawTarget !== 'string' || rawTarget.length === 0) {
    throw rejectEntry()
  }
  let pathnameTarget = rawTarget
  let hasQueryOrHash = false
  if (requireDotSlash) {
    if (
      !rawTarget.startsWith('./') ||
      NODE_INVALID_EXPORT_TARGET_SEGMENT_RE.test(rawTarget.slice(2))
    ) {
      throw rejectEntry()
    }
    // Match Node 24 WHATWG URL target resolution:
    // 1) Trim raw trailing ASCII C0 control / space ([\x00-\x20]) from the full
    //    URL string before splitting #fragment and ?query (so "./index.mjs "
    //    resolves to index.mjs, while "./index.mjs ?rev=1" keeps its pathname
    //    space and "./index.mjs%20" still decodes to literal "index.mjs ").
    // 2) Strip #fragment first, then ?query, validating and percent-decoding
    //    only the URL pathname portion (so a backslash confined to ?query or
    //    #fragment without invalid segments matches Node 24, while any backslash
    //    in the pathname is strictly rejected).
    let urlTarget = rawTarget.replace(/[\x00-\x20]+$/, '')
    const hashIdx = urlTarget.indexOf('#')
    if (hashIdx !== -1) {
      hasQueryOrHash = true
      urlTarget = urlTarget.slice(0, hashIdx)
    }
    const queryIdx = urlTarget.indexOf('?')
    if (queryIdx !== -1) {
      hasQueryOrHash = true
      urlTarget = urlTarget.slice(0, queryIdx)
    }
    pathnameTarget = urlTarget
    if (
      pathnameTarget.includes('\0') ||
      pathnameTarget.includes('\\') ||
      CONTROL_CHAR_RE.test(pathnameTarget) ||
      pathnameTarget.endsWith(' ')
    ) {
      throw rejectEntry()
    }
  } else {
    if (
      rawTarget.includes('\0') ||
      rawTarget.includes('\\') ||
      CONTROL_CHAR_RE.test(rawTarget)
    ) {
      throw rejectEntry()
    }
  }
  if (
    pathnameTarget.startsWith('/') ||
    pathnameTarget.includes('/./') ||
    pathnameTarget.endsWith('/.') ||
    pathnameTarget === '.' ||
    pathnameTarget === '..'
  ) {
    throw rejectEntry()
  }
  const stripped = pathnameTarget.startsWith('./') ? pathnameTarget.slice(2) : pathnameTarget
  if (
    stripped.length === 0 ||
    stripped.startsWith('/') ||
    stripped.startsWith('./') ||
    stripped.split('/').some(seg => seg === '.' || seg === '..')
  ) {
    throw rejectEntry()
  }
  if (stripped.includes('*') && !allowLiteralAsterisk) {
    if (!allowWildcardPattern) {
      throw rejectEntry()
    }
    // Strictly reject trailing '/' or '//' BEFORE the first '*' (and on non-exports fields),
    // while allowing trailing '/' and '//' strictly AFTER the first '*' on exports pattern
    // targets so Mode 2 query/fragment truncation (e.g. "./compat/*/" and
    // "./compat/*//unused.mjs" -> "./n/pi-shims.mjs?1") matches Node 24.22.2!
    const firstStarIdx = stripped.indexOf('*')
    const beforeFirstStar = stripped.slice(0, firstStarIdx)
    const afterFirstStar = stripped.slice(firstStarIdx + 1)
    if (
      beforeFirstStar.includes('//') ||
      beforeFirstStar.split('/').slice(0, -1).some(seg => seg === '' || seg === '.' || seg === '..')
    ) {
      throw rejectEntry()
    }
    const hasPostStarEmptyOrTrailingSlash =
      stripped.endsWith('/') || afterFirstStar.includes('//')
    if (hasPostStarEmptyOrTrailingSlash && !requireDotSlash) {
      throw rejectEntry()
    }
    // Node 24 PACKAGE_TARGET_RESOLVE substitutes every '*' in a pattern target
    // with the same non-empty patternMatch via target.replaceAll('*', () => patternMatch)
    // BEFORE URL percent-decoding. Allow partial '%'/'%<hex>'/UTF-8 lead escapes
    // directly adjacent to '*' to be completed post-substitution while strictly
    // rejecting malformed percent escapes or %2f/%5c BEFORE the first '*' and
    // invalid fixed segments. A malformed percent escape (or %2f/%5c), trailing '/',
    // or '//' strictly AFTER the first '*' prevents Mode 1 (direct pathname match),
    // NOT Mode 2 query/fragment-truncated matching.
    const rawParts = stripped.split('*')
    let hasMalformedPostStarPercent = false
    const parsedParts = rawParts.map((part, idx) => {
      if (!requireDotSlash) {
        return {
          raw: part,
          interiorRaw: part,
          interiorDecoded: part,
          leadingContBytes: [],
          completeLeadBytes: [],
          partialHex: '',
          hasBoundarySplit: false,
        }
      }
      if (idx === 0) {
        return parsePatternRawPart(
          part,
          { allowLeading: false, allowTrailing: true },
          rejectEntry,
        )
      }
      try {
        return parsePatternRawPart(
          part,
          { allowLeading: true, allowTrailing: idx < rawParts.length - 1 },
          rejectEntry,
        )
      } catch {
        hasMalformedPostStarPercent = true
        return null
      }
    })
    const hasBoundarySplitPercent = parsedParts.some(p => p !== null && p.hasBoundarySplit)
    const hasPostStarMode2Only = hasMalformedPostStarPercent || hasPostStarEmptyOrTrailingSlash
    const decodedParts =
      hasBoundarySplitPercent || hasPostStarMode2Only
        ? null
        : parsedParts.map(p => p.interiorDecoded)
    // Reject fixed (wildcard-free) invalid segments such as '.', '..', or
    // 'node_modules' (including percent-encoded forms), but do NOT substitute ""
    // for '*': hidden-directory wildcard targets like "./.*/index.mjs" resolve
    // legitimately to ".generated/index.mjs" when matched with a non-empty match.
    // When a post-star suffix contains malformed percent escapes or trailing '/' / '//',
    // still validate all fixed segments strictly before the first '*'
    // (NODE_INVALID_EXPORT_TARGET_SEGMENT_RE above already rejected '.', '..',
    // '%2e', and 'node_modules' segments everywhere).
    const fixedSegmentsToDecode = hasPostStarMode2Only
      ? rawParts[0].split('/').slice(0, -1)
      : stripped.split('/').filter(rawSeg => !rawSeg.includes('*'))
    for (const rawSeg of fixedSegmentsToDecode) {
      const decodedSeg = requireDotSlash ? decodeExportPercent(rawSeg, rejectEntry) : rawSeg
      if (
        requireDotSlash
          ? isInvalidDecodedExportSegment(decodedSeg)
          : (decodedSeg === '' || decodedSeg === '.' || decodedSeg === '..')
      ) {
        throw rejectEntry()
      }
    }
    const sample = hasPostStarMode2Only
      ? parsedParts[0].interiorDecoded + 'x'
      : parsedParts.map(p => p.interiorDecoded).join('x')
    if (
      sample.length === 0 ||
      sample.startsWith('/') ||
      sample.endsWith('/') ||
      sample.includes('//') ||
      sample.split('/').some(seg =>
        requireDotSlash
          ? isInvalidDecodedExportSegment(seg)
          : (seg === '' || seg === '.' || seg === '..'),
      )
    ) {
      throw rejectEntry()
    }
    const normalizedSample = path.posix.normalize(sample)
    if (
      normalizedSample.length === 0 ||
      normalizedSample === '.' ||
      normalizedSample === '..' ||
      normalizedSample.startsWith('/') ||
      normalizedSample.startsWith('../') ||
      normalizedSample !== sample
    ) {
      throw rejectEntry()
    }
    return returnPattern
      ? {
          kind: 'pattern',
          target:
            'package/' +
            (hasBoundarySplitPercent || hasPostStarMode2Only ? stripped : decodedParts.join('*')),
          rawTarget,
          hasQueryOrHash,
          patternParts: decodedParts,
          rawPatternParts: rawParts,
          parsedPatternParts: parsedParts,
          hasBoundarySplitPercent,
          hasMalformedPostStarPercent,
          hasPostStarEmptyOrTrailingSlash,
          starCount: rawParts.length - 1,
        }
      : null
  }
  if (
    pathnameTarget.endsWith('/') ||
    pathnameTarget.includes('//') ||
    stripped.split('/').some(seg => seg === '')
  ) {
    throw rejectEntry()
  }
  const effective = requireDotSlash ? decodeExportPercent(stripped, rejectEntry) : stripped
  if (
    effective.length === 0 ||
    effective.startsWith('/') ||
    effective.endsWith('/') ||
    effective.includes('//') ||
    effective.split('/').some(seg =>
      requireDotSlash
        ? isInvalidDecodedExportSegment(seg)
        : (seg === '' || seg === '.' || seg === '..'),
    )
  ) {
    throw rejectEntry()
  }
  const normalized = path.posix.normalize(effective)
  if (
    normalized.length === 0 ||
    normalized === '.' ||
    normalized === '..' ||
    normalized.startsWith('/') ||
    normalized.startsWith('../') ||
    normalized !== effective
  ) {
    throw rejectEntry()
  }
  const concrete = 'package/' + normalized
  return returnPattern ? { kind: 'concrete', target: concrete } : concrete
}

function collectExportEntryTargets(
  node,
  outTargets,
  file,
  slot,
  fieldLabel,
  { allowWildcardPattern = false, allowSubpathKeys = true } = {},
) {
  if (node === null) return
  if (typeof node === 'string') {
    const resolved = resolveDeclaredEntryPath(node, file, slot, fieldLabel, {
      requireDotSlash: true,
      allowWildcardPattern,
      allowLiteralAsterisk: !allowWildcardPattern,
    })
    if (resolved !== null) outTargets.add(resolved)
    return
  }
  if (Array.isArray(node)) {
    for (const item of node) {
      collectExportEntryTargets(item, outTargets, file, slot, fieldLabel, {
        allowWildcardPattern,
        allowSubpathKeys: false,
      })
    }
    return
  }
  if (node && typeof node === 'object') {
    let hasSubpathKey = false
    let hasConditionKey = false
    for (const [key, value] of Object.entries(node)) {
      const isSubpathKey = key.startsWith('.')
      if (key.length === 0 || (!isSubpathKey && key.includes('\0')) || key.includes('\\')) {
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: invalid ' + fieldLabel + ' key in ' + file + ': ' + key),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive' },
        )
      }
      if (isSubpathKey) {
        if (!allowSubpathKeys) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: nested subpath key in ' + fieldLabel + ' in ' + file + ': ' + key),
            { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive' },
          )
        }
        hasSubpathKey = true
      } else {
        if (isArrayIndexKey(key)) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: numeric condition key in ' + fieldLabel + ' in ' + file + ': ' + key),
            { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive' },
          )
        }
        hasConditionKey = true
      }
      if (hasSubpathKey && hasConditionKey) {
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: mixed subpath and condition keys in ' + fieldLabel + ' in ' + file),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive' },
        )
      }
      let childAllowWildcard = allowWildcardPattern
      if (isSubpathKey) {
        if (
          (key !== '.' && !key.startsWith('./')) ||
          key.includes('//') ||
          key.includes('/./') ||
          key.endsWith('/.') ||
          key.split('/').some(seg => seg === '..')
        ) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: invalid ' + fieldLabel + ' subpath key in ' + file + ': ' + key),
            { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive' },
          )
        }
        const firstStar = key.indexOf('*')
        if (firstStar !== -1 && firstStar !== key.lastIndexOf('*')) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: invalid ' + fieldLabel + ' pattern key in ' + file + ': ' + key),
            { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive' },
          )
        }
        // Node 24 PACKAGE_EXPORTS_RESOLVE removed deprecated trailing-slash subpath folder
        // mappings: any non-pattern export key ending with '/' is unreachable/unimportable
        // (even when mapped to null, where it does not even block matching imports).
        if (firstStar === -1 && key.endsWith('/')) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: deprecated trailing-slash ' + fieldLabel + ' subpath key in ' + file + ': ' + key),
            { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive' },
          )
        }
        childAllowWildcard = firstStar !== -1
      }
      collectExportEntryTargets(value, outTargets, file, slot, fieldLabel, {
        allowWildcardPattern: childAllowWildcard,
        allowSubpathKeys: false,
      })
    }
    return
  }
  throw Object.assign(
    new Error('PACK_INTEGRITY_MISMATCH: invalid ' + fieldLabel + ' value in ' + file),
    { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive' },
  )
}

// Default active ESM runtime conditions in Node 24 (lib/internal/modules/esm/utils.js):
// ['node', 'import', 'node-addons', 'module-sync'] plus always-matched 'default'.
const NODE_ESM_RUNTIME_CONDITIONS = new Set(['node', 'import', 'node-addons', 'module-sync', 'default'])

function resolveExportTargetForConditions(
  node,
  conditions,
  file,
  slot,
  fieldLabel,
  { allowWildcardPattern = false } = {},
) {
  // Matches Node.js PACKAGE_TARGET_RESOLVE 3-state semantics:
  // - undefined: no active condition matched (enclosing condition object continues to later keys)
  // - null: explicitly blocked or empty/null-exhausted fallback array (enclosing condition object
  //   stops immediately and returns null; only an enclosing fallback array continues to later items)
  // - { kind: 'concrete' | 'pattern', target }: resolved entry target (URL percent-decoded)
  if (node === null) return null
  if (typeof node === 'string') {
    return resolveDeclaredEntryPath(node, file, slot, fieldLabel, {
      requireDotSlash: true,
      allowWildcardPattern,
      allowLiteralAsterisk: !allowWildcardPattern,
      returnPattern: true,
    })
  }
  if (Array.isArray(node)) {
    if (node.length === 0) return null
    let lastResult = undefined
    for (const item of node) {
      const res = resolveExportTargetForConditions(item, conditions, file, slot, fieldLabel, {
        allowWildcardPattern,
      })
      if (res === undefined) continue
      if (res === null) {
        lastResult = null
        continue
      }
      return res
    }
    return lastResult
  }
  if (node && typeof node === 'object') {
    for (const cond of Object.keys(node)) {
      if (isArrayIndexKey(cond)) {
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: numeric condition key in ' + fieldLabel + ' in ' + file + ': ' + cond),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive' },
        )
      }
    }
    for (const [cond, value] of Object.entries(node)) {
      if (!conditions.has(cond)) continue
      const res = resolveExportTargetForConditions(value, conditions, file, slot, fieldLabel, {
        allowWildcardPattern,
      })
      if (res !== undefined) return res
    }
    return undefined
  }
  return null
}

function verifyRuntimeExportsResolvable(exportsField, regularFiles, file, slot) {
  const resolvedExports = new Map()
  let sortedPatternKeys = []
  const failUnloadable = subpath => Object.assign(
    new Error(
      'PACK_INTEGRITY_MISMATCH: exports subpath ' +
      JSON.stringify(subpath) +
      ' is not loadable under Node ESM runtime conditions in ' +
      file,
    ),
    { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive' },
  )

  const checkSubpathTarget = (subpath, targetNode, { allowNull = false } = {}) => {
    const allowWildcardPattern = subpath.includes('*')
    if (subpath !== '.' && !allowWildcardPattern && subpath.endsWith('/')) {
      throw failUnloadable(subpath)
    }
    if (targetNode === null) {
      if (allowNull) return
      throw failUnloadable(subpath)
    }
    const resolved = resolveExportTargetForConditions(
      targetNode,
      NODE_ESM_RUNTIME_CONDITIONS,
      file,
      slot,
      'exports',
      { allowWildcardPattern },
    )
    if (resolved === undefined || resolved === null) {
      throw failUnloadable(subpath)
    }
    if (resolved.kind === 'concrete') {
      if (!regularFiles.has(resolved.target)) {
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: archive missing declared entry point ' + resolved.target + ' in ' + file),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive', entry: resolved.target },
        )
      }
      assertLoadableExportTarget(subpath, resolved, file, slot)
    }
    if (resolved.kind === 'pattern') {
      const { reachableFiles, hadCandidate } = findReachablePatternRegularFiles(
        exportsField,
        sortedPatternKeys,
        subpath,
        resolved,
        regularFiles,
        NODE_ESM_RUNTIME_CONDITIONS,
        file,
        slot,
      )
      if (reachableFiles.length === 0) {
        if (
          !hadCandidate &&
          !resolved.hasBoundarySplitPercent &&
          !resolved.hasMalformedPostStarPercent &&
          !resolved.hasPostStarEmptyOrTrailingSlash
        ) {
          assertLoadableExportTarget(subpath, resolved, file, slot)
        }
        const reason = hadCandidate
          ? 'all matching regular files for wildcard exports pattern ' +
            JSON.stringify(subpath) +
            ' -> ' +
            resolved.target +
            ' are shadowed or blocked in exports'
          : 'archive missing matching regular file for wildcard exports pattern ' +
            JSON.stringify(subpath) +
            ' -> ' +
            resolved.target
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: ' + reason + ' in ' + file),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive', entry: resolved.target },
        )
      }
      resolved.matchedFiles = reachableFiles
    }
    resolvedExports.set(subpath, resolved)
  }

  if (exportsField === null || typeof exportsField === 'string' || Array.isArray(exportsField)) {
    checkSubpathTarget('.', exportsField, { allowNull: false })
    return resolvedExports
  }
  if (!exportsField || typeof exportsField !== 'object') {
    throw failUnloadable('.')
  }
  const keys = Object.keys(exportsField)
  if (keys.length === 0) {
    throw failUnloadable('.')
  }
  const isSubpathMap = keys.some(key => key.startsWith('.'))
  if (!isSubpathMap) {
    checkSubpathTarget('.', exportsField, { allowNull: false })
    return resolvedExports
  }
  if (!Object.hasOwn(exportsField, '.')) {
    throw failUnloadable('.')
  }
  sortedPatternKeys = keys.filter(key => key.includes('*')).sort(patternKeyCompare)
  checkSubpathTarget('.', exportsField['.'], { allowNull: false })
  for (const [subpath, targetNode] of Object.entries(exportsField)) {
    if (subpath === '.') continue
    checkSubpathTarget(subpath, targetNode, { allowNull: true })
  }
  return resolvedExports
}

function verifyDeclaredEntryPoints(embeddedPkg, regularFiles, row, file) {
  const required = new Set()
  if (embeddedPkg.main !== undefined) {
    const mainTarget = resolveDeclaredEntryPath(embeddedPkg.main, file, row.slot, 'main', {
      requireDotSlash: false,
      allowWildcardPattern: false,
    })
    assertJsModuleExtension(mainTarget, file, row.slot, 'main')
    required.add(mainTarget)
  }
  if (embeddedPkg.module !== undefined) {
    const moduleTarget = resolveDeclaredEntryPath(embeddedPkg.module, file, row.slot, 'module', {
      requireDotSlash: false,
      allowWildcardPattern: false,
    })
    assertJsModuleExtension(moduleTarget, file, row.slot, 'module')
    required.add(moduleTarget)
  }
  if (!Object.hasOwn(embeddedPkg, 'exports') || embeddedPkg.exports === undefined) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: missing exports field in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
    )
  }
  collectExportEntryTargets(embeddedPkg.exports, required, file, row.slot, 'exports', {
    allowWildcardPattern: false,
    allowSubpathKeys: true,
  })
  if (embeddedPkg.bin !== undefined) {
    if (typeof embeddedPkg.bin === 'string') {
      required.add(resolveDeclaredEntryPath(embeddedPkg.bin, file, row.slot, 'bin', {
        requireDotSlash: false,
        allowWildcardPattern: false,
      }))
    } else if (embeddedPkg.bin && typeof embeddedPkg.bin === 'object' && !Array.isArray(embeddedPkg.bin)) {
      for (const [binName, target] of Object.entries(embeddedPkg.bin)) {
        if (
          typeof binName !== 'string' ||
          binName.length === 0 ||
          binName === '.' ||
          binName === '..' ||
          binName.includes('/') ||
          binName.includes('\\') ||
          binName.includes('\0')
        ) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: invalid bin command name in ' + file + ': ' + String(binName)),
            { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
          )
        }
        required.add(resolveDeclaredEntryPath(target, file, row.slot, 'bin', {
          requireDotSlash: false,
          allowWildcardPattern: false,
        }))
      }
    } else {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: invalid bin field in ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
      )
    }
  }
  if (!embeddedPkg.pi || typeof embeddedPkg.pi !== 'object' || Array.isArray(embeddedPkg.pi)) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: missing or invalid pi field in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
    )
  }
  if (typeof embeddedPkg.pi.extensions === 'string') {
    const extTarget = resolveDeclaredEntryPath(embeddedPkg.pi.extensions, file, row.slot, 'pi.extensions', {
      requireDotSlash: false,
      allowWildcardPattern: false,
    })
    assertJsModuleExtension(extTarget, file, row.slot, 'pi.extensions')
    required.add(extTarget)
  } else if (Array.isArray(embeddedPkg.pi.extensions) && embeddedPkg.pi.extensions.length > 0) {
    for (const rawExtTarget of embeddedPkg.pi.extensions) {
      const extTarget = resolveDeclaredEntryPath(rawExtTarget, file, row.slot, 'pi.extensions', {
        requireDotSlash: false,
        allowWildcardPattern: false,
      })
      assertJsModuleExtension(extTarget, file, row.slot, 'pi.extensions')
      required.add(extTarget)
    }
  } else {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: missing or invalid pi.extensions field in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
    )
  }
  for (const target of required) {
    if (!regularFiles.has(target)) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: archive missing declared entry point ' + target + ' in ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive', entry: target },
      )
    }
  }
  const resolvedExports = verifyRuntimeExportsResolvable(embeddedPkg.exports, regularFiles, file, row.slot)
  return { required, resolvedExports }
}

function collectExtractedRegularFiles(unpackedDir, prefix = '', out = new Set()) {
  for (const entry of fs.readdirSync(unpackedDir, { withFileTypes: true })) {
    const fullPath = path.join(unpackedDir, entry.name)
    const relPosix = prefix ? prefix + '/' + entry.name : entry.name
    const st = fs.lstatSync(fullPath)
    if (st.isDirectory()) {
      collectExtractedRegularFiles(fullPath, relPosix, out)
    } else if (st.isFile()) {
      out.add('package/' + relPosix)
    }
  }
  return out
}

function assertExtractedRegularFile(unpackedDir, target, file, slot) {
  if (typeof target !== 'string' || !target.startsWith('package/')) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: invalid extracted entry target ' + String(target) + ' in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive', entry: target },
    )
  }
  const relPosix = target.slice('package/'.length)
  const relSegments = relPosix.split('/')
  if (
    relPosix.length === 0 ||
    relPosix.includes('\0') ||
    relPosix.includes('\\') ||
    relSegments.some(seg => seg === '' || seg === '.' || seg === '..')
  ) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: unsafe extracted entry target ' + target + ' in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive', entry: target },
    )
  }
  const resolvedRoot = path.resolve(unpackedDir)
  const diskPath = path.resolve(resolvedRoot, ...relSegments)
  const relBack = path.relative(resolvedRoot, diskPath)
  if (!relBack || relBack === '..' || relBack.startsWith('..' + path.sep) || path.isAbsolute(relBack)) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: extracted entry escapes package root: ' + target + ' in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive', entry: target },
    )
  }
  const st = lstatOrNull(diskPath)
  if (!st || !st.isFile()) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: extracted package missing declared regular file ' + target + ' in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot, field: 'archive', entry: target },
    )
  }
}

export function verifyExtractedPackageEntries(unpackedDir, pkg, row = null, file = 'package') {
  const initialSlot = row?.slot ?? pkg?.piSlot ?? 0
  const rootStat = lstatOrNull(unpackedDir)
  if (!rootStat || !rootStat.isDirectory()) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: extracted package root is not a directory in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: initialSlot, field: 'archive' },
    )
  }
  let effectivePkg = pkg
  if (effectivePkg === undefined) {
    assertExtractedRegularFile(unpackedDir, 'package/package.json', file, initialSlot)
    try {
      effectivePkg = JSON.parse(fs.readFileSync(path.join(unpackedDir, 'package.json'), 'utf8'))
    } catch (error) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: malformed extracted package.json in ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot: initialSlot, field: 'archive', cause: error },
      )
    }
  }
  if (!effectivePkg || typeof effectivePkg !== 'object' || Array.isArray(effectivePkg)) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: extracted package.json must be an object in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: initialSlot, field: 'archive' },
    )
  }
  const slot = row?.slot ?? effectivePkg.piSlot ?? 0
  const regularFiles = collectExtractedRegularFiles(unpackedDir)
  const { required, resolvedExports } = verifyDeclaredEntryPoints(effectivePkg, regularFiles, { slot }, file)
  const checkedTargets = new Set(required)
  for (const resolved of resolvedExports.values()) {
    if (resolved?.kind === 'concrete' && typeof resolved.target === 'string') {
      checkedTargets.add(resolved.target)
    } else if (resolved?.kind === 'pattern' && Array.isArray(resolved.matchedFiles)) {
      for (const matched of resolved.matchedFiles) {
        checkedTargets.add(matched)
      }
    }
  }
  for (const target of checkedTargets) {
    assertExtractedRegularFile(unpackedDir, target, file, slot)
  }
  return { regularFiles, required, resolvedExports }
}

function verifyArchivePackage(bytes, row, file) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 2 || bytes[0] !== 0x1f || bytes[1] !== 0x8b) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: archive is not a valid gzip stream: ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
    )
  }
  let tarBytes
  try {
    tarBytes = gunzipSync(bytes, { maxOutputLength: MAX_TAR_UNCOMPRESSED_BYTES })
  } catch (error) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: failed to gunzip archive ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive', cause: error },
    )
  }
  const { entries, regularFiles } = parseTarArchiveEntries(tarBytes, file)
  const pkgBytes = entries.get('package/package.json')
  const compatBytes = entries.get('package/' + COMPAT_NAME)
  if (!pkgBytes || !compatBytes) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: archive missing package/package.json or package/' + COMPAT_NAME + ': ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
    )
  }
  let embeddedPkg, embeddedCompat
  try {
    embeddedPkg = JSON.parse(pkgBytes.toString('utf8'))
    embeddedCompat = JSON.parse(compatBytes.toString('utf8'))
  } catch (error) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: malformed embedded manifest JSON in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive', cause: error },
    )
  }
  if (!embeddedPkg || typeof embeddedPkg !== 'object' || Array.isArray(embeddedPkg)) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: embedded package/package.json must be an object in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
    )
  }
  if (!embeddedCompat || typeof embeddedCompat !== 'object' || Array.isArray(embeddedCompat)) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: embedded package/' + COMPAT_NAME + ' must be an object in ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
    )
  }
  if (embeddedPkg.name !== manifest.name) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: embedded package.json name mismatch for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
    )
  }
  if (embeddedPkg.version !== row.packageVersion) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: embedded package.json version mismatch for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'packageVersion' },
    )
  }
  if (!Object.hasOwn(embeddedPkg, 'piSlot') || embeddedPkg.piSlot !== row.slot) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: embedded package.json piSlot missing or mismatch for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'slot' },
    )
  }
  const line = lines[row.slot]
  const expectedPeer = expectedPeerRange(line)
  const expectedPeerPkg = peerPackageForLine(line)
  if (
    !embeddedPkg.peerDependencies ||
    typeof embeddedPkg.peerDependencies !== 'object' ||
    Array.isArray(embeddedPkg.peerDependencies) ||
    !Object.hasOwn(embeddedPkg.peerDependencies, expectedPeerPkg) ||
    embeddedPkg.peerDependencies[expectedPeerPkg] !== expectedPeer
  ) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: embedded package.json peerDependencies missing or mismatch for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'peer' },
    )
  }
  if (!Object.hasOwn(embeddedPkg, 'os') || !deepEqualJson(embeddedPkg.os, manifest.os)) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: embedded package.json os missing or mismatch for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'platforms' },
    )
  }
  if (
    manifest.engines &&
    typeof manifest.engines === 'object' &&
    Object.hasOwn(manifest.engines, 'node') &&
    (
      !embeddedPkg.engines ||
      typeof embeddedPkg.engines !== 'object' ||
      Array.isArray(embeddedPkg.engines) ||
      !Object.hasOwn(embeddedPkg.engines, 'node') ||
      embeddedPkg.engines.node !== manifest.engines.node
    )
  ) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: embedded package.json engines.node missing or mismatch for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'engines' },
    )
  }
  if (manifest.type !== undefined && embeddedPkg.type !== manifest.type) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: embedded package.json type missing or mismatch for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
    )
  }
  verifyDeclaredEntryPoints(embeddedPkg, regularFiles, row, file)

  if (!Object.hasOwn(embeddedCompat, 'slot') || embeddedCompat.slot !== row.slot) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: embedded ' + COMPAT_NAME + ' slot mismatch for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'slot' },
    )
  }
  if (!Object.hasOwn(embeddedCompat, 'packageVersion') || embeddedCompat.packageVersion !== row.packageVersion) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: embedded ' + COMPAT_NAME + ' packageVersion mismatch for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'packageVersion' },
    )
  }
  if (Object.hasOwn(embeddedCompat, 'archive') && embeddedCompat.archive !== file) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: embedded ' + COMPAT_NAME + ' archive mismatch for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'archive' },
    )
  }
  validateCompatibilityRowMetadata(embeddedCompat, file, { isEmbedded: true })

  // Canonical recursive deep comparison between embedded PI-COMPATIBILITY.json and
  // outer published catalog row in BOTH directions (no omitted keys or unexpected extras).
  for (const key of Object.keys(embeddedCompat)) {
    if (!Object.hasOwn(row, key) || !deepEqualJson(embeddedCompat[key], row[key])) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: embedded ' + COMPAT_NAME + ' field ' + key + ' mismatch for ' + file),
        { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: key },
      )
    }
  }
  for (const key of Object.keys(row)) {
    if (Object.hasOwn(embeddedCompat, key)) continue
    if (OUTER_COMPAT_ONLY_FIELDS.has(key)) continue
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: outer ' + COMPAT_NAME + ' field ' + key + ' missing from embedded archive for ' + file),
      { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: key },
    )
  }

  return { pkg: embeddedPkg, compatibility: embeddedCompat }
}

function readAndVerifyPublishedPack(outDir, { verify = true } = {}) {
  const compatPath = path.join(outDir, COMPAT_NAME)
  const sumsPath = path.join(outDir, SUMS_NAME)
  const compatStat = statOrNull(compatPath)
  const sumsStat = statOrNull(sumsPath)
  if (compatStat === null || sumsStat === null) {
    if (verify === false && compatStat === null && sumsStat === null) {
      return { compatibility: [], sums: {}, archives: {}, verified: false }
    }
    throw Object.assign(
      new Error('PACK_MANIFEST_MISSING: missing published manifest in ' + outDir),
      { code: 'PACK_MANIFEST_MISSING' },
    )
  }
  if (!compatStat.isFile() || !sumsStat.isFile()) {
    throw Object.assign(
      new Error('PACK_INCONSISTENT: non-regular manifest in ' + outDir),
      { code: 'PACK_INCONSISTENT' },
    )
  }
  let compatibility, sums
  try {
    compatibility = JSON.parse(fs.readFileSync(compatPath, 'utf8'))
    sums = JSON.parse(fs.readFileSync(sumsPath, 'utf8'))
  } catch (error) {
    if (error instanceof SyntaxError) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: invalid manifest JSON in ' + outDir),
        { code: 'PACK_INTEGRITY_MISMATCH', cause: error },
      )
    }
    throw error
  }
  if (!Array.isArray(compatibility) || !sums || typeof sums !== 'object' || Array.isArray(sums)) {
    throw Object.assign(
      new Error('PACK_INTEGRITY_MISMATCH: malformed manifest JSON in ' + outDir),
      { code: 'PACK_INTEGRITY_MISMATCH' },
    )
  }
  const archives = {}
  if (verify !== false) {
    validatePublishedManifestConsistency(compatibility, sums, outDir)
    for (const [file, expectedSha256] of Object.entries(sums)) {
      if (!isSafeTargetName(file) || typeof expectedSha256 !== 'string' || !SHA256_RE.test(expectedSha256)) {
        throw Object.assign(
          new Error('PACK_INCONSISTENT: invalid SHA256SUMS.json entry: ' + file),
          { code: 'PACK_INCONSISTENT', file },
        )
      }
      const filePath = path.join(outDir, file)
      if (!isRegularFile(filePath)) {
        throw Object.assign(
          new Error('PACK_INCONSISTENT: archive missing or non-regular file: ' + file),
          { code: 'PACK_INCONSISTENT', file },
        )
      }
      const bytes = fs.readFileSync(filePath)
      const digest = measureBytes(bytes)
      if (digest.sha256 !== expectedSha256) {
        throw Object.assign(
          new Error('PACK_CHECKSUM_MISMATCH: ' + file),
          { code: 'PACK_CHECKSUM_MISMATCH', file, expected: expectedSha256, actual: digest.sha256 },
        )
      }
      archives[file] = {
        path: filePath,
        size: digest.size,
        sha256: digest.sha256,
        sha512: digest.sha512,
        bytes,
      }
    }
    for (const row of compatibility) {
      const file = archiveName(row)
      const measured = archives[file]
      if (row.size !== undefined) {
        if (!Number.isSafeInteger(row.size) || row.size < 0 || row.size !== measured.size) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: compatibility size mismatch for ' + file),
            { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'size', expected: row.size, actual: measured.size },
          )
        }
      }
      if (row.sha256 !== undefined) {
        if (typeof row.sha256 !== 'string' || row.sha256 !== measured.sha256 || row.sha256 !== sums[file]) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: compatibility sha256 mismatch for ' + file),
            { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'sha256', expected: row.sha256, actual: measured.sha256 },
          )
        }
      }
      if (row.sha512 !== undefined) {
        if (typeof row.sha512 !== 'string' || row.sha512 !== measured.sha512) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: compatibility sha512 mismatch for ' + file),
            { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'sha512', expected: row.sha512, actual: measured.sha512 },
          )
        }
      }
      measured.embedded = verifyArchivePackage(measured.bytes, row, file)
    }
  } else {
    for (const row of compatibility) {
      const file = validateCompatibilityRowBase(row, { requireSlotBinding: false, errorCode: 'PACK_INCONSISTENT' })
      if (!Object.hasOwn(sums, file)) {
        throw Object.assign(
          new Error('PACK_INCONSISTENT: compatibility entry missing from SHA256SUMS.json: ' + file),
          { code: 'PACK_INCONSISTENT', file },
        )
      }
    }
  }
  return { compatibility, sums, archives, verified: verify !== false }
}

/**
 * Deterministically recover any interrupted pack publication in `outDir` under
 * `.pack-manifest.lock`.
 *
 * NOTE ON CONCURRENCY & CRASH RECOVERY:
 * POSIX and Windows filesystems cannot atomically rename multiple sibling files
 * (tarballs + PI-COMPATIBILITY.json + SHA256SUMS.json) in a single syscall for
 * uncoordinated raw `fs.readFileSync` readers. Cooperating readers MUST use
 * `readPublishedPack(outDir)` (which coordinates via `.pack-manifest.lock` and
 * runs `recoverPackPublication(outDir)`) so they never observe a mixed generation,
 * while a hard process crash (e.g. `SIGKILL`) at ANY instruction during publication
 * recovers deterministically via the durable `.pack-tx.json` WAL (finishing cleanup
 * on `COMMITTED`, rolling forward on `COMMITTING` with all staged/published digests
 * verified, or rolling back from verified `.pack-backup-<txId>/` otherwise).
 */
export function recoverPackPublication(outDir, { lockTimeoutMs = 30000 } = {}) {
  const outStat = lstatOrNull(outDir)
  if (outStat === null) {
    return { recovered: false, action: 'none', cleanedOrphans: 0 }
  }
  if (!outStat.isDirectory()) {
    throw Object.assign(new Error('ENOTDIR: pack output path is not a directory: ' + outDir), { code: 'ENOTDIR' })
  }
  let lease
  try {
    lease = acquirePackLease(path.join(outDir, LOCK_NAME), lockTimeoutMs)
  } catch (error) {
    if (!READ_ONLY_LOCK_ERRORS.has(error?.code)) throw error
    assertReadOnlyClean(outDir, error)
    return { recovered: false, action: 'none', cleanedOrphans: 0 }
  }
  try {
    return recoverPackPublicationUnlocked(outDir, lease)
  } finally {
    releasePackLease(lease.lockKey, lease)
  }
}

/**
 * Lock-coordinated reader for a published pack directory.
 * Acquires `.pack-manifest.lock`, runs `recoverPackPublication(outDir)` to finish
 * or roll back any interrupted WAL transaction, verifies `PI-COMPATIBILITY.json`,
 * `SHA256SUMS.json`, and every archive digest against the live bytes read under
 * the lock, and returns a self-consistent `{ compatibility, sums, archives, verified }` snapshot.
 */
export function readPublishedPack(outDir, { lockTimeoutMs = 30000, verify = true } = {}) {
  const outStat = lstatOrNull(outDir)
  if (outStat === null) {
    throw Object.assign(new Error('ENOENT: pack output directory does not exist: ' + outDir), { code: 'ENOENT' })
  }
  if (!outStat.isDirectory()) {
    throw Object.assign(new Error('ENOTDIR: pack output path is not a directory: ' + outDir), { code: 'ENOTDIR' })
  }
  let lease
  try {
    lease = acquirePackLease(path.join(outDir, LOCK_NAME), lockTimeoutMs)
  } catch (error) {
    if (!READ_ONLY_LOCK_ERRORS.has(error?.code)) throw error
    let lastRetryError = null
    const compatPath = path.join(outDir, COMPAT_NAME)
    const sumsPath = path.join(outDir, SUMS_NAME)
    for (let attempt = 0; attempt < READ_ONLY_SEQLOCK_ATTEMPTS; attempt++) {
      if (attempt > 0) {
        Atomics.wait(sleepBuffer, 0, 0, Math.min(40, 5 * 2 ** (attempt - 1)))
      }
      const preClean = checkReadOnlyCleanState(outDir, error)
      if (preClean !== null) {
        lastRetryError = preClean
        continue
      }
      const epochBefore = readEpochSnapshot(outDir)
      if (epochBefore.race || (epochBefore.present && epochBefore.seq % 2 !== 0)) {
        lastRetryError = Object.assign(
          new Error('PACK_LOCK_BUSY: active pack publication epoch (' + epochBefore.seq + ') in ' + outDir),
          { code: 'PACK_LOCK_BUSY', cause: error },
        )
        continue
      }
      const compatBefore = statBigIntOrNull(compatPath)
      const sumsBefore = statBigIntOrNull(sumsPath)
      let result
      try {
        result = readAndVerifyPublishedPack(outDir, { verify })
      } catch (readError) {
        const postClean = checkReadOnlyCleanState(outDir, error)
        const compatAfter = statBigIntOrNull(compatPath)
        const sumsAfter = statBigIntOrNull(sumsPath)
        const epochAfter = readEpochSnapshot(outDir)
        const epochChanged =
          epochAfter.race ||
          !sameEpochSnapshot(epochBefore, epochAfter) ||
          (epochAfter.present && epochAfter.seq % 2 !== 0)
        const manifestChanged =
          !sameManifestIdentity(compatBefore, compatAfter) ||
          !sameManifestIdentity(sumsBefore, sumsAfter)
        if (postClean !== null || epochChanged) {
          lastRetryError = postClean ?? Object.assign(
            new Error('PACK_LOCK_BUSY: concurrent pack publication detected during read-only verification in ' + outDir),
            { code: 'PACK_LOCK_BUSY', cause: readError },
          )
          continue
        }
        if (manifestChanged) {
          throw Object.assign(
            new Error('PACK_LOCK_BUSY: published manifests changed during read-only verification in ' + outDir),
            { code: 'PACK_LOCK_BUSY', cause: readError },
          )
        }
        throw readError
      }
      const postClean = checkReadOnlyCleanState(outDir, error)
      const compatAfter = statBigIntOrNull(compatPath)
      const sumsAfter = statBigIntOrNull(sumsPath)
      const epochAfter = readEpochSnapshot(outDir)
      const epochChanged =
        epochAfter.race ||
        !sameEpochSnapshot(epochBefore, epochAfter) ||
        (epochAfter.present && epochAfter.seq % 2 !== 0)
      const manifestChanged =
        !sameManifestIdentity(compatBefore, compatAfter) ||
        !sameManifestIdentity(sumsBefore, sumsAfter)
      if (postClean !== null || epochChanged) {
        lastRetryError = postClean ?? Object.assign(
          new Error('PACK_LOCK_BUSY: pack publication epoch changed during read-only verification in ' + outDir),
          { code: 'PACK_LOCK_BUSY', cause: error },
        )
        continue
      }
      if (manifestChanged) {
        throw Object.assign(
          new Error('PACK_LOCK_BUSY: published manifests changed during read-only verification in ' + outDir),
          { code: 'PACK_LOCK_BUSY', cause: error },
        )
      }
      return result
    }
    throw lastRetryError ?? Object.assign(
      new Error('PACK_LOCK_BUSY: unable to obtain consistent read-only pack snapshot in ' + outDir),
      { code: 'PACK_LOCK_BUSY', cause: error },
    )
  }
  try {
    recoverPackPublicationUnlocked(outDir, lease)
    lease.check()
    const result = readAndVerifyPublishedPack(outDir, { verify })
    lease.check()
    return result
  } finally {
    releasePackLease(lease.lockKey, lease)
  }
}

export function publishPackArtifacts(out, temp, sums, admitted, { lockTimeoutMs = 30000 } = {}) {
  mkdirRecursiveWithMode(out, 0o755)
  const lease = acquirePackLease(path.join(out, LOCK_NAME), lockTimeoutMs)
  try {
    // Deterministically recover any crashed prior publication before inspecting out/.
    recoverPackPublicationUnlocked(out, lease)
    lease.check()

    if (!sums || typeof sums !== 'object' || Array.isArray(sums) || !Array.isArray(admitted)) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: invalid publishPackArtifacts arguments'),
        { code: 'PACK_INTEGRITY_MISMATCH' },
      )
    }
    const incomingFiles = Object.keys(sums)
    if (incomingFiles.length === 0 || admitted.length === 0) {
      throw Object.assign(
        new Error('PACK_INTEGRITY_MISMATCH: cannot publish zero archives'),
        { code: 'PACK_INTEGRITY_MISMATCH' },
      )
    }
    const stagedArchives = new Map()
    for (const file of incomingFiles) {
      assert.ok(isSafeTargetName(file), 'Invalid staged archive filename: ' + file)
      // Always compute fresh size, sha256, and sha512 directly from the ACTUAL
      // staged archive bytes being published — never trust caller-supplied digests.
      const bytes = fs.readFileSync(path.join(temp, file))
      const digest = measureBytes(bytes)
      assert.equal(digest.sha256, sums[file], 'Staged archive checksum mismatch for ' + file)
      stagedArchives.set(file, { bytes, ...digest })
    }
    const incomingSeenSlots = new Set()
    const incomingSeenArchives = new Set()
    for (const receipt of admitted) {
      const file = validateCompatibilityRowBase(receipt, { requireSlotBinding: false })
      if (incomingSeenSlots.has(receipt.slot)) {
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: duplicate incoming compatibility slot: ' + receipt.slot),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot: receipt.slot, field: 'slot' },
        )
      }
      incomingSeenSlots.add(receipt.slot)
      if (incomingSeenArchives.has(file)) {
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: duplicate incoming compatibility archive: ' + file),
          { code: 'PACK_INTEGRITY_MISMATCH', file, slot: receipt.slot, field: 'archive' },
        )
      }
      incomingSeenArchives.add(file)
      assertSlotBoundArchiveName(receipt, file)
      assert.ok(stagedArchives.has(file), 'Incoming receipt archive missing from staged archives: ' + file)
      validateCompatibilityRowMetadata(receipt, file)
      verifyArchivePackage(stagedArchives.get(file).bytes, receipt, file)
    }
    if (incomingSeenArchives.size !== stagedArchives.size) {
      for (const file of stagedArchives.keys()) {
        if (!incomingSeenArchives.has(file)) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: staged archive missing from incoming compatibility receipts: ' + file),
            { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'archive' },
          )
        }
      }
    }

    const targets = [...new Set([...incomingFiles, COMPAT_NAME, SUMS_NAME])]
    const preImages = new Map()
    for (const name of targets) {
      preImages.set(name, snapshotPreImage(path.join(out, name), name))
    }

    const mergedAdmitted = new Map()
    const mergedSums = new Map()
    const archiveDigests = new Map()
    const preservedCache = new Map()
    const incomingSlots = new Set(admitted.map(receipt => receipt.slot))
    const stagedFolded = new Set([...stagedArchives.keys()].map(foldCase))
    const replacedSlotArchives = new Set()
    const realOut = fs.realpathSync(out)
    const aliasCtx = buildSymlinkAliasContext(
      out,
      [...targets, TX_MANIFEST, TX_EPOCH, LOCK_NAME, LOCK_OWNER_NAME],
      realOut,
    )
    const readPreservedArchive = (file, { allowReplacedCaseAlias = false } = {}) => {
      if (preservedCache.has(file)) return preservedCache.get(file)
      const filePath = path.join(out, file)
      const lst = lstatOrNull(filePath)
      if (lst?.isSymbolicLink()) {
        assertNoSymlinkTargetAlias(out, file, aliasCtx)
      } else if (!allowReplacedCaseAlias) {
        const canonicalSelf = path.join(realOut, file)
        if (
          aliasCtx.mutatedRealPaths.has(canonicalSelf) ||
          (aliasCtx.mutatedFoldedNames.has(foldCase(file)) && isDirectoryCaseInsensitive(realOut, aliasCtx.ciCache))
        ) {
          const targetName = aliasCtx.mutatedRealPaths.get(canonicalSelf) ?? aliasCtx.mutatedFoldedNames.get(foldCase(file))
          throw Object.assign(
            new Error('PACK_SYMLINK_ALIAS_CONFLICT: retained archive ' + file + ' aliases incoming target ' + targetName),
            { code: 'PACK_SYMLINK_ALIAS_CONFLICT', file, target: targetName },
          )
        }
      }
      // isRegularFile returns false ONLY on ENOENT (or non-regular file) and rethrows
      // EIO/EACCES/ELOOP so transient filesystem errors propagate verbatim.
      // Fail closed with PACK_ARCHIVE_MISSING instead of silently dropping an admitted slot.
      if (!isRegularFile(filePath)) {
        throw Object.assign(
          new Error('PACK_ARCHIVE_MISSING: retained archive missing or non-regular file: ' + file),
          { code: 'PACK_ARCHIVE_MISSING', file },
        )
      }
      const bytes = fs.readFileSync(filePath)
      const digest = measureBytes(bytes)
      const measured = { bytes, ...digest }
      preservedCache.set(file, measured)
      return measured
    }

    const verifyRetainedArchiveDigest = (file, measured, row, existingSums) => {
      if (existingSums === null) {
        throw Object.assign(
          new Error('PACK_MANIFEST_MISSING: cannot verify retained archive without existing ' + SUMS_NAME + ': ' + file),
          { code: 'PACK_MANIFEST_MISSING', file },
        )
      }
      if (!Object.hasOwn(existingSums, file)) {
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: retained archive missing from existing ' + SUMS_NAME + ': ' + file),
          { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'sha256' },
        )
      }
      const expectedSum = existingSums[file]
      if (typeof expectedSum !== 'string' || !SHA256_RE.test(expectedSum) || measured.sha256 !== expectedSum) {
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: retained archive checksum mismatch against existing ' + SUMS_NAME + ' for ' + file),
          { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'sha256', expected: expectedSum, actual: measured.sha256 },
        )
      }
      if (row) {
        if (row.size !== undefined) {
          if (!Number.isSafeInteger(row.size) || row.size < 0 || row.size !== measured.size) {
            throw Object.assign(
              new Error('PACK_INTEGRITY_MISMATCH: retained archive size mismatch against existing ' + COMPAT_NAME + ' for ' + file),
              { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'size', expected: row.size, actual: measured.size },
            )
          }
        }
        if (row.sha256 !== undefined) {
          if (typeof row.sha256 !== 'string' || row.sha256 !== measured.sha256) {
            throw Object.assign(
              new Error('PACK_INTEGRITY_MISMATCH: retained archive sha256 mismatch against existing ' + COMPAT_NAME + ' for ' + file),
              { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'sha256', expected: row.sha256, actual: measured.sha256 },
            )
          }
        }
        if (row.sha512 !== undefined) {
          if (typeof row.sha512 !== 'string' || row.sha512 !== measured.sha512) {
            throw Object.assign(
              new Error('PACK_INTEGRITY_MISMATCH: retained archive sha512 mismatch against existing ' + COMPAT_NAME + ' for ' + file),
              { code: 'PACK_INTEGRITY_MISMATCH', file, field: 'sha512', expected: row.sha512, actual: measured.sha512 },
            )
          }
        }
      }
    }

    const priorCompatBytes = readPriorManifestBytes(out, COMPAT_NAME, preImages.get(COMPAT_NAME))
    let priorCompat = null
    if (priorCompatBytes !== null) {
      priorCompat = JSON.parse(priorCompatBytes.toString('utf8'))
      assert.ok(Array.isArray(priorCompat), 'Existing PI-COMPATIBILITY.json must be an array')
    }
    const priorSumsBytes = readPriorManifestBytes(out, SUMS_NAME, preImages.get(SUMS_NAME))
    let priorSums = null
    if (priorSumsBytes !== null) {
      priorSums = JSON.parse(priorSumsBytes.toString('utf8'))
      assert.ok(priorSums && typeof priorSums === 'object' && !Array.isArray(priorSums), 'Existing SHA256SUMS.json must be an object')
    }

    if (priorCompat !== null) {
      const priorSeenSlots = new Set()
      for (const row of priorCompat) {
        const file = validateCompatibilityRowBase(row, { requireSlotBinding: false })
        if (priorSeenSlots.has(row.slot)) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: duplicate existing compatibility slot: ' + row.slot),
            { code: 'PACK_INTEGRITY_MISMATCH', file, slot: row.slot, field: 'slot' },
          )
        }
        priorSeenSlots.add(row.slot)
        if (stagedArchives.has(file)) {
          mergedAdmitted.set(row.slot, row)
        } else if (incomingSlots.has(row.slot)) {
          replacedSlotArchives.add(file)
          mergedAdmitted.set(row.slot, row)
        } else {
          const preserved = readPreservedArchive(file)
          verifyRetainedArchiveDigest(file, preserved, row, priorSums)
          assertSlotBoundArchiveName(row, file)
          validateCompatibilityRowMetadata(row, file)
          verifyArchivePackage(preserved.bytes, row, file)
          mergedAdmitted.set(row.slot, stampReceiptDigests(row, preserved))
          mergedSums.set(file, preserved.sha256)
          archiveDigests.set(file, { size: preserved.size, sha256: preserved.sha256, sha512: preserved.sha512 })
        }
      }
    }
    const preservedFromSums = []
    if (priorSums !== null) {
      for (const file of Object.keys(priorSums)) {
        if (stagedArchives.has(file) || replacedSlotArchives.has(file)) continue
        assert.ok(isSafeTargetName(file), 'Invalid existing SHA256SUMS.json filename: ' + file)
        const preserved = readPreservedArchive(file)
        verifyRetainedArchiveDigest(file, preserved, null, priorSums)
        preservedFromSums.push(file)
        mergedSums.set(file, preserved.sha256)
        archiveDigests.set(file, { size: preserved.size, sha256: preserved.sha256, sha512: preserved.sha512 })
      }
    }
    if (priorCompatBytes === null) {
      if (preservedFromSums.length > 0) {
        throw Object.assign(
          new Error('PACK_MANIFEST_MISSING: cannot perform partial repack when ' + COMPAT_NAME + ' is missing and unselected archives exist in ' + out),
          { code: 'PACK_MANIFEST_MISSING', files: preservedFromSums },
        )
      }
      const prefixFolded = foldCase(ARCHIVE_PREFIX)
      const dirIsCI = isDirectoryCaseInsensitive(realOut, aliasCtx.ciCache)
      const unselectedOnDisk = []
      for (const entry of fs.readdirSync(out)) {
        const folded = foldCase(entry)
        if (!folded.startsWith(prefixFolded) || !folded.endsWith('.tgz')) continue
        if (stagedArchives.has(entry) || (dirIsCI && stagedFolded.has(folded))) continue
        const st = lstatOrNull(path.join(out, entry))
        if (st !== null && (st.isFile() || st.isSymbolicLink())) {
          unselectedOnDisk.push(entry)
        }
      }
      if (unselectedOnDisk.length > 0) {
        throw Object.assign(
          new Error('PACK_MANIFEST_MISSING: cannot perform partial repack when ' + COMPAT_NAME + ' is missing and unselected archives exist in ' + out),
          { code: 'PACK_MANIFEST_MISSING', files: unselectedOnDisk },
        )
      }
    }
    for (const receipt of admitted) {
      const prior = mergedAdmitted.get(receipt.slot)
      const newArchive = archiveName(receipt)
      if (prior) {
        const oldArchive = archiveName(prior)
        if (oldArchive !== newArchive) {
          mergedSums.delete(oldArchive)
          archiveDigests.delete(oldArchive)
        }
      }
      const incoming = stagedArchives.get(newArchive)
      mergedAdmitted.set(receipt.slot, stampReceiptDigests(receipt, incoming))
    }
    for (const [slot, row] of mergedAdmitted) {
      const file = archiveName(row)
      if (mergedSums.has(file) || stagedArchives.has(file)) continue
      const preserved = readPreservedArchive(file)
      verifyRetainedArchiveDigest(file, preserved, row, priorSums)
      assertSlotBoundArchiveName(row, file)
      validateCompatibilityRowMetadata(row, file)
      verifyArchivePackage(preserved.bytes, row, file)
      mergedAdmitted.set(slot, stampReceiptDigests(row, preserved))
      mergedSums.set(file, preserved.sha256)
      archiveDigests.set(file, { size: preserved.size, sha256: preserved.sha256, sha512: preserved.sha512 })
    }
    for (const [file, { size, sha256, sha512 }] of stagedArchives) {
      mergedSums.set(file, sha256)
      archiveDigests.set(file, { size, sha256, sha512 })
    }
    const admittedArchiveSet = new Set([...mergedAdmitted.values()].map(archiveName))
    for (const file of mergedSums.keys()) {
      if (!admittedArchiveSet.has(file)) {
        throw Object.assign(
          new Error('PACK_INTEGRITY_MISMATCH: unselected SHA256SUMS.json archive missing from ' + COMPAT_NAME + ': ' + file),
          { code: 'PACK_INTEGRITY_MISMATCH', file },
        )
      }
    }

    const finalAdmitted = [...mergedAdmitted.values()].sort((a, b) => a.slot - b.slot)
    const finalSums = Object.fromEntries([...mergedSums.entries()].sort(([a], [b]) => a.localeCompare(b)))
    const finalArchives = Object.fromEntries([...archiveDigests.entries()].sort(([a], [b]) => a.localeCompare(b)))
    // Pi R7 #14: Validate the exact merged generation with the SAME manifest/row
    // validator used by readPublishedPack() BEFORE writing any WAL or mutating out/.
    validatePublishedManifestConsistency(finalAdmitted, finalSums, out)
    const compatBytes = Buffer.from(JSON.stringify(finalAdmitted, null, 2) + '\n')
    const sumsBytes = Buffer.from(JSON.stringify(finalSums, null, 2) + '\n')

    const stagePayload = new Map()
    for (const [file, { bytes }] of stagedArchives) stagePayload.set(file, bytes)
    stagePayload.set(COMPAT_NAME, compatBytes)
    stagePayload.set(SUMS_NAME, sumsBytes)

    const txId = randomUUID()
    const stageDirName = STAGE_PREFIX + txId
    const backupDirName = BACKUP_PREFIX + txId
    const stageDir = path.join(out, stageDirName)
    const backupDir = path.join(out, backupDirName)

    const txTargets = targets.map(name => {
      const stagedBytes = stagePayload.get(name)
      const expected = measureBytes(stagedBytes)
      const pre = preImages.get(name)
      const serializedPre = pre.kind === 'file'
        ? {
            kind: 'file',
            size: pre.size,
            sha256: pre.sha256,
            sha512: pre.sha512,
            backupFile: name,
            mode: pre.mode,
          }
        : pre.kind === 'symlink'
          ? { kind: 'symlink', target: pre.target }
          : { kind: 'absent' }
      return {
        name,
        expectedSize: expected.size,
        expectedSha256: expected.sha256,
        expectedSha512: expected.sha512,
        preImage: serializedPre,
      }
    })

    const txRecord = {
      version: 1,
      txId,
      phase: 'PREPARING',
      stageDir: stageDirName,
      backupDir: backupDirName,
      targets: txTargets,
    }

    let epochOpened = false
    let commitStarted = false
    let commitFinalized = false
    try {
      // 1. Publish durable PREPARING WAL naming stageDir & backupDir BEFORE creating
      //    or populating either directory so a crash before/during staging or backup
      //    can never leave untracked staging/backup directories.
      lease.check()
      writeInitialTxJournal(out, txRecord)

      // 2. Create tx-scoped stageDir & backupDir and persist pre-image backups and
      //    staged incoming targets into durable WAL dirs.
      mkdirWithMode(stageDir, 0o700)
      mkdirWithMode(backupDir, 0o700)
      for (const name of targets) {
        const pre = preImages.get(name)
        if (pre.kind === 'file') {
          writeNewFileSynced(backupDir, name, pre.bytes, 0o600)
        }
      }
      syncDirectory(backupDir)

      for (const name of targets) {
        writeNewFileSynced(stageDir, name, stagePayload.get(name), 0o644)
      }
      syncDirectory(stageDir)
      syncDirectory(out)

      // 3. Fence lease, then atomically advance durable WAL to COMMITTING and mark
      //    seqlock .pack-tx.epoch to ODD BEFORE any target rename so read-only readers
      //    defeat ABA even under verify: false. Set epochOpened immediately via onRenamed
      //    BEFORE syncDirectory(out) so post-rename syncDirectory EIO still rolls back
      //    .pack-tx.epoch to even instead of stranding it odd.
      lease.check()
      txRecord.phase = 'COMMITTING'
      writeTxJournal(out, txRecord)
      lease.check()
      enterPublishEpoch(out, txId, stageDir, {
        onRenamed: () => { epochOpened = true },
      })

      // 4. Rename staged files from .pack-stage-<txId>/ into out/ and fsync out/.
      commitStarted = true
      for (const entry of txTargets) {
        atomicRename(path.join(stageDir, entry.name), path.join(out, entry.name))
      }
      syncDirectory(out)

      // 5. Commit point: fence lease and mark commitFinalized BEFORE writing COMMITTED
      //    or removing any backup/stage/WAL artifact so no post-commit cleanup error can
      //    ever trigger rollback or write an ABORTING WAL.
      lease.check()
      commitFinalized = true
      txRecord.phase = 'COMMITTED'
      writeTxJournal(out, txRecord)

      // 6. Post-commit idempotent cleanup: remove backupDir -> advance .pack-tx.epoch EVEN
      //    -> remove stageDir -> sync -> unlink WAL -> sync.
      cleanupFinalizedWal(out, txRecord)
      return { sums: finalSums, admitted: finalAdmitted, archives: finalArchives }
    } catch (error) {
      if (commitFinalized) {
        // Publication is durably committed and synced in out/.
        // NEVER roll back published targets or write an ABORTING WAL on cleanup errors.
        // If cleanup failed before unlinking .pack-tx.json, the WAL stays COMMITTED so
        // recoverPackPublication() finishes idempotent cleanup safely.
        throw error
      }
      if (!commitStarted) {
        // Zero targets in out/ were mutated; clean up WAL journal and staging/backup dirs if safe.
        if (error?.code !== 'LOCK_OWNERSHIP_CHANGED') {
          let cleaned = false
          try {
            cleanupFinalizedWal(out, txRecord)
            cleaned = true
          } catch {}
          if (!cleaned && epochOpened) {
            try {
              exitPublishEpochIfOdd(out, txRecord, { sync: true })
            } catch {}
          }
        }
        throw error
      }
      if (error?.code === 'LOCK_OWNERSHIP_CHANGED') {
        // Lock ownership was lost — leave .pack-tx.json intact for the current
        // lock holder's recoverPackPublication(out) rather than mutating unlocked.
        throw error
      }
      const rollbackErrors = []
      // Transition WAL to ABORTING before mutating targets back so even a SIGKILL
      // mid-rollback finishes rolling back deterministically on restart.
      try {
        txRecord.phase = 'ABORTING'
        writeTxJournal(out, txRecord)
      } catch (abortError) {
        rollbackErrors.push(abortError)
      }
      let verifiedBackups = null
      try {
        assertSafeWalDirPath(out, backupDirName, BACKUP_DIR_RE, 'backupDir')
        verifiedBackups = verifyRollbackBackups(out, backupDir, txTargets)
      } catch (verifyError) {
        rollbackErrors.push(verifyError)
      }
      if (verifiedBackups !== null) {
        let rollbackStageDir = null
        try {
          rollbackStageDir = ensureWalStageDir(out, stageDirName)
        } catch (stageError) {
          rollbackErrors.push(stageError)
        }
        if (rollbackStageDir !== null) {
          for (let i = txTargets.length - 1; i >= 0; i--) {
            try {
              restorePreImage(out, backupDir, txTargets[i], rollbackStageDir, verifiedBackups)
            } catch (rbError) {
              rollbackErrors.push(rbError)
            }
          }
          try { syncDirectory(out) } catch (rbError) { rollbackErrors.push(rbError) }
        }
      }
      if (rollbackErrors.length === 0) {
        try {
          for (const entry of txTargets) {
            if (!matchesPreImage(out, entry)) {
              throw walCorruptError('Rollback post-verification failed for ' + entry.name)
            }
          }
          txRecord.phase = 'ABORTED'
          writeTxJournal(out, txRecord)
          cleanupFinalizedWal(out, txRecord)
        } catch (rbError) {
          rollbackErrors.push(rbError)
        }
      }
      // If rollbackErrors.length > 0 (e.g., persistent ENOSPC or corrupted backup during rollback),
      // keep .pack-tx.json + .pack-backup-<txId>/ intact on disk for future recovery.
      if (rollbackErrors.length && error && typeof error === 'object') {
        try { error.rollbackErrors = rollbackErrors } catch {}
      }
      throw error
    }
  } finally { releasePackLease(lease.lockKey, lease) }
}
function extractTarballSync(tarballPath, destDir) {
  const tar = gunzipSync(fs.readFileSync(tarballPath))
  let offset = 0
  let paxGlobal = {}
  let paxNext = null
  let gnuLongName = null
  const parsePax = (buf) => {
    const out = {}
    let p = 0
    while (p < buf.length) {
      const sp = buf.indexOf(0x20, p)
      if (sp === -1) break
      const len = Number.parseInt(buf.subarray(p, sp).toString('ascii'), 10)
      if (!Number.isSafeInteger(len) || len <= sp - p + 1 || p + len > buf.length) break
      const rec = buf.subarray(sp + 1, p + len - 1).toString('utf8')
      const eq = rec.indexOf('=')
      if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1)
      p += len
    }
    return out
  }
  const ensureDir = (segments) => {
    let cur = destDir
    for (const seg of segments) {
      cur = path.join(cur, seg)
      if (!fs.existsSync(cur)) {
        fs.mkdirSync(cur, { mode: 0o755 })
        if (process.platform !== 'win32') fs.chmodSync(cur, 0o755)
      }
    }
    return cur
  }
  while (offset + 512 <= tar.length) {
    const hdr = tar.subarray(offset, offset + 512)
    let allZero = true
    for (let i = 0; i < 512; i++) { if (hdr[i] !== 0) { allZero = false; break } }
    if (allZero) break
    const typeFlag = String.fromCharCode(hdr[156])
    const pax = paxNext ? { ...paxGlobal, ...paxNext } : paxGlobal
    let size
    if (typeFlag !== 'x' && typeFlag !== 'g' && pax.size != null && /^\d+$/.test(pax.size)) {
      size = Number.parseInt(pax.size, 10)
    } else if ((hdr[124] & 0x80) !== 0) {
      let n = 0n
      for (let i = 125; i < 136; i++) n = (n << 8n) | BigInt(hdr[i])
      size = Number(n)
    } else {
      const rawSize = hdr.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim()
      size = rawSize ? Number.parseInt(rawSize, 8) : 0
    }
    const rawMode = hdr.subarray(100, 108).toString('ascii').replace(/\0.*$/, '').trim()
    const mode = rawMode ? Number.parseInt(rawMode, 8) : 0o644
    const dataStart = offset + 512
    const content = tar.subarray(dataStart, dataStart + size)
    offset = dataStart + Math.ceil(size / 512) * 512
    if (typeFlag === 'x') { paxNext = parsePax(content); continue }
    if (typeFlag === 'g') { paxGlobal = { ...paxGlobal, ...parsePax(content) }; continue }
    if (typeFlag === 'L') { gnuLongName = content.toString('utf8').replace(/\0+$/, ''); continue }
    if (typeFlag === 'K') { continue }
    const rawName = hdr.subarray(0, 100).toString('utf8').replace(/\0.*$/, '')
    const rawPrefix = hdr.subarray(345, 500).toString('utf8').replace(/\0.*$/, '')
    const entryPath = pax.path ?? gnuLongName ?? (rawPrefix ? `${rawPrefix}/${rawName}` : rawName)
    paxNext = null
    gnuLongName = null
    if (entryPath.startsWith('/') || entryPath.startsWith('\\')) throw new Error('Unsafe absolute tar entry: ' + entryPath)
    const segments = entryPath.replace(/\\/g, '/').split('/').filter(s => s && s !== '.')
    if (segments.some(s => s === '..')) throw new Error('Unsafe tar traversal entry: ' + entryPath)
    if (!segments.length) continue
    if (typeFlag === '5') {
      ensureDir(segments)
    } else if (typeFlag === '0' || typeFlag === '\0') {
      const parentDir = ensureDir(segments.slice(0, -1))
      const target = path.join(parentDir, segments[segments.length - 1])
      fs.writeFileSync(target, content)
      if (process.platform !== 'win32') fs.chmodSync(target, (mode & 0o7777) || 0o644)
    }
  }
}

function walk(dir, prefix = '') {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const name = path.posix.join(prefix, entry.name)
    return entry.isDirectory() ? walk(path.join(dir, entry.name), name) : [name]
  }).sort()
}
function normalizeStagePermissions(stageDir) {
  if (process.platform === 'win32') return
  fs.chmodSync(stageDir, 0o755)
  for (const entry of fs.readdirSync(stageDir, { withFileTypes: true })) {
    const fullPath = path.join(stageDir, entry.name)
    const st = fs.lstatSync(fullPath)
    if (st.isDirectory()) {
      normalizeStagePermissions(fullPath)
    } else if (st.isFile()) {
      fs.chmodSync(fullPath, (st.mode & 0o100) ? 0o755 : 0o644)
    }
  }
}
function copyStageTree(src, dst) {
  const st = fs.lstatSync(src)
  if (st.isDirectory()) {
    mkdirWithMode(dst, 0o755)
    for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
      copyStageTree(path.join(src, entry.name), path.join(dst, entry.name))
    }
    return
  }
  if (st.isSymbolicLink()) {
    mkdirRecursiveWithMode(path.dirname(dst), 0o755)
    fs.symlinkSync(fs.readlinkSync(src), dst)
    return
  }
  mkdirRecursiveWithMode(path.dirname(dst), 0o755)
  fs.copyFileSync(src, dst)
  if (process.platform !== 'win32') {
    fs.chmodSync(dst, (st.mode & 0o100) ? 0o755 : 0o644)
  }
}
function execWithStandardUmask(cmd, args, options) {
  if (process.platform !== 'win32') {
    return execFileSync('/bin/sh', ['-c', 'umask 022 && exec "$@"', '--', cmd, ...args], options)
  }
  return execFileSync(cmd, args, options)
}
function pack(stage, output, cacheDir = null) {
  const args = ['pack', '--ignore-scripts', '--offline', '--json', '--pack-destination', output]
  if (cacheDir) args.push('--cache', cacheDir)
  // npm_execpath is present under npm scripts. Node installations on Windows
  // also ship npm-cli.js next to node.exe.
  const npmCli = process.env.npm_execpath ?? (process.platform === 'win32'
    ? path.join(path.dirname(process.execPath), 'node_modules/npm/bin/npm-cli.js') : null)
  const cmd = npmCli ? process.execPath : 'npm'
  const cmdArgs = npmCli ? [npmCli, ...args] : args
  return JSON.parse(execWithStandardUmask(cmd, cmdArgs, { cwd: stage, encoding: 'utf8' }))[0]
}
export function packLines(slots, { out, check = false, lockTimeoutMs = 30000, channel = null, rev = null } = {}) {
  assert.deepEqual(lines.map(row => row.slot), Array.from({ length: 10 }, (_, i) => i))
  if (check && out !== undefined && out !== null && lstatOrNull(out) === null) {
    throw Object.assign(
      new Error('PACK_MANIFEST_MISSING: pack output directory does not exist: ' + out),
      { code: 'PACK_MANIFEST_MISSING', path: out },
    )
  }
  const temp = makeAccessibleTempDir(path.join(os.tmpdir(), 'pi-packs-'), 0o700)
  const npmCache = path.join(temp, '.npm-cache')
  mkdirWithMode(npmCache, 0o700)
  const sums = {}, admitted = []
  const builtBySlot = new Map()
  try {
    for (const slot of slots) {
      const line = lines[slot]
      assert.ok(line && slot === line.slot, 'Unknown slot ' + slot)
      const stage = path.join(temp, String(slot))
      mkdirWithMode(stage, 0o755)
      const pkg = structuredClone(manifest)
      pkg.piSlot = slot
      pkg.version = formatSlotVersion(manifest.version, slot, { channel, rev })
      const peerPkg = peerPackageForLine(line)
      pkg.peerDependencies = { [peerPkg]: expectedPeerRange(line) }
      for (const file of pkg.files.filter(file => file !== 'PI-COMPATIBILITY.json')) {
        copyStageTree(path.join(root, file), path.join(stage, file))
      }
      const uiCandidates = [
        process.env.UNITFLOW_UI_DIR,
        path.resolve(root, '../unitflow-ui'),
        path.join(root, 'node_modules', 'unitflow-ui'),
      ].filter(Boolean)
      const uiSrc = uiCandidates.find(c => fs.existsSync(path.join(c, 'server', 'companion-web-server.mjs')))
      if (uiSrc) {
        const uiDst = path.join(stage, 'vendor', 'unitflow-ui')
        for (const rel of ['package.json', 'LICENSE', 'index.mjs', 'tokens', 'core', 'adapters', 'web', 'server']) {
          const s = path.join(uiSrc, rel)
          if (fs.existsSync(s)) copyStageTree(s, path.join(uiDst, rel))
        }
        if (!pkg.files.includes('vendor')) pkg.files.push('vendor')
      }
      delete pkg.scripts
      json(stage, 'package.json', pkg)
      const receipt = { ...line, packageVersion: pkg.version, peer: pkg.peerDependencies[peerPkg],
        protocol: { major: 1, minor: 0 }, platforms: pkg.os }
      json(stage, 'PI-COMPATIBILITY.json', receipt)
      normalizeStagePermissions(stage)
      if (process.platform !== 'win32') {
        fs.chmodSync(path.join(stage, 'package.json'), 0o644)
        fs.chmodSync(path.join(stage, COMPAT_NAME), 0o644)
      }
      for (const patch of line.patches) assert.equal(compatibility(line.minor + '.' + patch).slot, slot)
      const result = pack(stage, temp, npmCache)
      const tarball = path.join(temp, result.filename)
      if (process.platform !== 'win32') {
        fs.chmodSync(tarball, 0o644)
      }
      const extract = makeAccessibleTempDir(path.join(temp, 'verify-'), 0o700)
      extractTarballSync(tarball, extract)
      const unpacked = path.join(extract, 'package')
      assert.deepEqual(walk(unpacked), walk(stage))
      for (const file of walk(stage)) assert.equal(sum(fs.readFileSync(path.join(unpacked, file))), sum(fs.readFileSync(path.join(stage, file))), file)
      verifyExtractedPackageEntries(unpacked, pkg, receipt, result.filename)
      const tarballBytes = fs.readFileSync(tarball)
      verifyArchivePackage(tarballBytes, receipt, result.filename)
      const digest = measureBytes(tarballBytes)
      sums[result.filename] = digest.sha256
      admitted.push(receipt)
      builtBySlot.set(slot, { slot, file: result.filename, pkg, receipt, digest })
      console.log('Validated slot ' + slot + ' (' + line.minimum + ' through ' + line.verified + ')')
    }
    if (!check) {
      return publishPackArtifacts(out, temp, sums, admitted, { lockTimeoutMs })
    }
    if (out !== undefined && out !== null) {
      if (lstatOrNull(out) === null) {
        throw Object.assign(
          new Error('PACK_MANIFEST_MISSING: pack output directory does not exist: ' + out),
          { code: 'PACK_MANIFEST_MISSING', path: out },
        )
      }
      const published = readPublishedPack(out, { lockTimeoutMs, verify: true })
      const publishedBySlot = new Map(published.compatibility.map(row => [row.slot, row]))
      for (const [slot, built] of builtBySlot) {
        const pubRow = publishedBySlot.get(slot)
        if (!pubRow) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: published pack is missing requested slot ' + slot + ' in ' + out),
            { code: 'PACK_INTEGRITY_MISMATCH', slot, file: built.file, field: 'slot' },
          )
        }
        const pubFile = archiveName(pubRow)
        if (pubFile !== built.file || pubRow.packageVersion !== built.receipt.packageVersion) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: published archive version mismatch for slot ' + slot + ': expected ' + built.file + ', got ' + pubFile),
            { code: 'PACK_INTEGRITY_MISMATCH', slot, file: built.file, field: 'packageVersion' },
          )
        }
        const pubArchive = published.archives[built.file]
        if (
          !pubArchive ||
          published.sums[built.file] !== built.digest.sha256 ||
          pubArchive.sha256 !== built.digest.sha256 ||
          pubArchive.size !== built.digest.size ||
          pubArchive.sha512 !== built.digest.sha512
        ) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: published archive checksum mismatch against freshly validated slot ' + slot + ' (' + built.file + ')'),
            {
              code: 'PACK_INTEGRITY_MISMATCH',
              slot,
              file: built.file,
              field: 'sha256',
              expected: built.digest.sha256,
              actual: pubArchive?.sha256 ?? published.sums[built.file],
            },
          )
        }
        if (
          !pubArchive.embedded ||
          pubArchive.embedded.pkg.name !== built.pkg.name ||
          pubArchive.embedded.pkg.version !== built.pkg.version ||
          pubArchive.embedded.pkg.piSlot !== slot ||
          !deepEqualJson(pubArchive.embedded.compatibility, built.receipt)
        ) {
          throw Object.assign(
            new Error('PACK_INTEGRITY_MISMATCH: published archive embedded manifest mismatch for slot ' + slot + ' (' + built.file + ')'),
            { code: 'PACK_INTEGRITY_MISMATCH', slot, file: built.file, field: 'archive' },
          )
        }
        for (const field of ALL_LINE_FIELDS) {
          if (!deepEqualJson(pubRow[field], built.receipt[field])) {
            throw Object.assign(
              new Error('PACK_INTEGRITY_MISMATCH: published ' + COMPAT_NAME + ' field ' + field + ' mismatch for slot ' + slot),
              { code: 'PACK_INTEGRITY_MISMATCH', slot, file: built.file, field },
            )
          }
        }
      }
    }
    return { sums, admitted }
  } finally { fs.rmSync(temp, { recursive: true, force: true }) }
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2)
  let slots, out = path.join(root, 'dist'), check = false, channel = null, rev = null
  while (args.length) {
    const key = args.shift()
    if (key === '--check') check = true
    else if (key === '--all' && !slots) slots = lines.map(row => row.slot)
    else if (key === '--out') out = path.resolve(args.shift())
    else if (key === '--channel') channel = args.shift()
    else if (key === '--rev') rev = Number(args.shift())
    else if (key === '--slots' && !slots) {
      slots = []
      while (args.length && !args[0].startsWith('--')) slots.push(...args.shift().split(',').map(value => {
        assert.match(value, /^[0-9]$/); return Number(value)
      }))
    } else throw Error('Invalid pack option: ' + key)
  }
  assert.ok(slots?.length && new Set(slots).size === slots.length, 'Use --all or --slots 0,9')
  packLines(slots, { out, check, channel, rev })
}
