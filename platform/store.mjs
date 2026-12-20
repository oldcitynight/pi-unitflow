// SPDX-License-Identifier: GPL-3.0-only
import {
  isRealPath,
  openNoFollow,
  syncDirectory,
  atomicRename,
  ordinaryPath,
  publishExclusiveFile,
  canonicalDirKey,
  probeParentDirCaseSensitive,
  probeParentDirUnicodeNormalizing,
  relativeWithin,
  resolveProbePathContext,
} from './fs.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { acquireFileLease, isFileLeaseHeldByLiveOwner } from './lease.mjs'
export { acquireFileLease, isFileLeaseHeldByLiveOwner } from './lease.mjs'
import { GraphError, copy } from 'unitflow-core/graph'

const reject = (code, message = code) => { throw new GraphError(code, message) }
const sameFile = (a, b) => a.dev === b.dev && a.ino === b.ino
const DEFAULT_RESERVED_LEDGER_FILES = new Set(['dynamic-context.json', 'task-graph.json'])
const RESERVED_LEDGER_MANIFEST = '.workflow-ledgers.json'
export const BLOBS_TX_EPOCH_FILE = '.blobs-tx.epoch'
const RESERVED_LEDGER_EXACT_NAMES = new Set([
  'recovery',
  'media-pins',
  'backups',
  '.blobs-tx.lock',
  '.blobs-tx.epoch',
  '.workflow-ledgers.json',
  '.empty-mask',
  '.private-empty',
  '.workflow-storage-v1',
  '.workflow-format-v1',
  '.workflow-file-release-pending',
  '.workflow-init-v1',
  '.workflow-ledger',
  '.unitflow-bookmarks',
  '.unitflow-windows-grants',
  '.unitflow-launcher-cache',
])
const reservedLedgerFilesByDir = new Map()
const activeLedgerBlobsLocks = new Map()

export function getActiveLedgerBlobsLockState(directory, ownerToken = null, platform = process.platform) {
  if (typeof directory !== 'string' || !directory || activeLedgerBlobsLocks.size === 0) return 'none'
  const stack = activeLedgerBlobsLocks.get(ledgerDirKey(directory, platform))
  if (!stack || stack.length === 0) return 'none'
  const top = stack[stack.length - 1]
  if (top.ownerToken !== null && ownerToken !== null) {
    return top.ownerToken === ownerToken ? 'same_owner' : 'other_owner'
  }
  if (top.ownerToken === null && ownerToken === null) {
    return 'same_owner'
  }
  return 'other_owner'
}

export function checkActiveLedgerBlobsLock(directory, ownerToken = null, platform = process.platform) {
  if (typeof directory !== 'string' || !directory || activeLedgerBlobsLocks.size === 0) return
  const stack = activeLedgerBlobsLocks.get(ledgerDirKey(directory, platform))
  if (!stack || stack.length === 0) return
  const top = stack[stack.length - 1]
  const sameOwner = (
    (top.ownerToken !== null && ownerToken !== null && top.ownerToken === ownerToken)
    || (top.ownerToken === null && ownerToken === null)
  )
  if (sameOwner) top.lease?.check?.()
}

function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex')
}

export function isReservedLedgerFileName(fileName) {
  if (typeof fileName !== 'string' || !fileName) return false
  if (fileName.includes('/') || fileName.includes('\\') || fileName.includes('\0') || fileName.includes('..')) {
    return true
  }
  const lower = fileName.toLowerCase()
  if (RESERVED_LEDGER_EXACT_NAMES.has(lower)) return true
  if (lower.includes('.sqlite')) return true
  if (lower.endsWith('.lock') || lower.includes('.lock.')) return true
  if (lower.endsWith('.lease') || lower.includes('.lease.')) return true
  if (
    lower.startsWith('.workflow-')
    || lower.startsWith('.unitflow-')
    || lower.startsWith('.blobs-tx.')
    || lower.startsWith('.blobs-tx-')
    || lower.startsWith('.empty-mask')
    || lower.startsWith('.private-empty')
    || lower.startsWith('.restore-')
    || lower.startsWith('.tmp-')
    || lower.startsWith('.convert-')
    || lower.startsWith('.manifest-')
    || lower.startsWith('.snapshot-')
    || lower.startsWith('.pending-')
    || lower.startsWith('.exclusive-publish')
    || lower.startsWith('.transaction-graph')
    || lower.startsWith('.direct-execution')
    || lower.startsWith('.backup.')
    || lower.startsWith('damaged-graph-')
    || lower.startsWith('.damaged-graph-')
  ) {
    return true
  }
  return false
}

export function ledgerDirKey(directory, platform = process.platform) {
  return canonicalDirKey(directory, platform)
}

export function registerReservedLedgerFile(directory, fileName, platform = process.platform) {
  if (typeof directory !== 'string' || !directory || typeof fileName !== 'string' || !fileName) return
  const base = path.basename(fileName).toLowerCase()
  if (!base || base === '.' || base === '..') return
  const key = ledgerDirKey(directory, platform)
  let names = reservedLedgerFilesByDir.get(key)
  if (!names) {
    names = new Set()
    reservedLedgerFilesByDir.set(key, names)
  }
  names.add(base)
}

function joinStorePath(directory, name) {
  const useWin32 = process.platform === 'win32'
    || (typeof directory === 'string' && !directory.startsWith('/') && /^[a-zA-Z]:[\\/]|^\\\\/.test(directory))
  return useWin32 ? path.win32.join(directory, name) : path.join(directory, name)
}

function readPersistedLedgerFiles(directory) {
  const manifestPath = joinStorePath(directory, RESERVED_LEDGER_MANIFEST)
  let fd
  try {
    fd = openNoFollow(manifestPath, fs.constants.O_RDONLY)
  } catch (error) {
    if (error?.code === 'ENOENT') return new Set()
    throw error
  }
  let raw
  try {
    raw = fs.readFileSync(fd, 'utf8')
  } finally {
    fs.closeSync(fd)
  }
  const parsed = JSON.parse(raw)
  if (!Array.isArray(parsed) || parsed.some(item => typeof item !== 'string' || !item)) {
    reject('WORKFLOW_LEDGER_MANIFEST_INVALID')
  }
  return new Set(parsed.map(item => item.toLowerCase()))
}

export function readBlobsTxEpoch(directory) {
  const epochPath = joinStorePath(directory, BLOBS_TX_EPOCH_FILE)
  let fd
  try {
    fd = openNoFollow(epochPath, fs.constants.O_RDONLY)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
  try {
    const stat = fs.fstatSync(fd, { bigint: true })
    if (!stat.isFile()) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    }
    const raw = fs.readFileSync(fd, 'utf8')
    let parsed
    try {
      parsed = JSON.parse(raw)
    } catch {
      throw Object.assign(new Error('WORKFLOW_STORAGE_EPOCH_INVALID'), { code: 'WORKFLOW_STORAGE_EPOCH_INVALID' })
    }
    if (
      !parsed
      || typeof parsed !== 'object'
      || Array.isArray(parsed)
      || !Number.isSafeInteger(parsed.seq)
      || parsed.seq < 0
      || typeof parsed.txId !== 'string'
      || !parsed.txId
    ) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_EPOCH_INVALID'), { code: 'WORKFLOW_STORAGE_EPOCH_INVALID' })
    }
    return {
      seq: parsed.seq,
      txId: parsed.txId,
      ...(typeof parsed.state === 'string' ? { state: parsed.state } : {}),
      raw,
      dev: stat.dev,
      ino: stat.ino,
    }
  } finally {
    fs.closeSync(fd)
  }
}

export function blobsTxEpochEquals(a, b) {
  if (a === null && b === null) return true
  if (a === null || b === null) return false
  return a.seq === b.seq && a.txId === b.txId && a.raw === b.raw && a.dev === b.dev && a.ino === b.ino
}

export function assertBlobsTxEpochClean(directory) {
  const current = readBlobsTxEpoch(directory)
  if (current !== null && current.seq % 2 !== 0) {
    throw Object.assign(
      new Error(`WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION: stranded odd blobs tx epoch seq=${current.seq} in '${directory}'`),
      { code: 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION', epoch: current },
    )
  }
  return current
}

function writeBlobsTxEpoch(directory, seq, txId, lease = null, extra = null, { onRenamed = null } = {}) {
  const epochPath = path.join(directory, BLOBS_TX_EPOCH_FILE)
  const tempPath = path.join(directory, '.blobs-tx.epoch-' + randomUUID() + '.tmp')
  let fd = openNoFollow(tempPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
  let renamed = false
  try {
    try {
      const payload = extra ? { seq, txId, ...extra } : { seq, txId }
      fs.writeFileSync(fd, JSON.stringify(payload) + '\n')
      fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = undefined
      fs.closeSync(cur)
    }
    lease?.check?.()
    atomicRename(tempPath, epochPath)
    renamed = true
    onRenamed?.()
    syncDirectory(directory)
  } finally {
    if (fd !== undefined) {
      const cur = fd
      fd = undefined
      try { fs.closeSync(cur) } catch {}
    }
    if (!renamed) {
      try { fs.unlinkSync(tempPath) } catch {}
    }
  }
}

function restoreCleanBlobsTxEpoch(directory, previous, lease = null) {
  const epochPath = path.join(directory, BLOBS_TX_EPOCH_FILE)
  if (previous === null) {
    lease?.check?.()
    try {
      fs.unlinkSync(epochPath)
    } catch (unlinkErr) {
      if (unlinkErr?.code !== 'ENOENT') throw unlinkErr
    }
    syncDirectory(directory)
    return
  }
  const restoreTmp = path.join(directory, '.blobs-tx.epoch-' + randomUUID() + '.tmp')
  let fd = openNoFollow(restoreTmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
  let renamed = false
  try {
    try {
      fs.writeFileSync(fd, previous.raw)
      fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = undefined
      fs.closeSync(cur)
    }
    lease?.check?.()
    atomicRename(restoreTmp, epochPath)
    renamed = true
    syncDirectory(directory)
  } finally {
    if (fd !== undefined) {
      const cur = fd
      fd = undefined
      try { fs.closeSync(cur) } catch {}
    }
    if (!renamed) {
      try { fs.unlinkSync(restoreTmp) } catch {}
    }
  }
}

export function rollbackStrandedBeginEpoch(directory, token, lease = null) {
  if (!token || token.finished) return
  restoreCleanBlobsTxEpoch(directory, token.prevEpoch ?? null, lease)
  token.finished = true
}

export function beginBlobsTxEpoch(directory, lease = null) {
  const current = assertBlobsTxEpochClean(directory)
  const prevSeq = current?.seq ?? 0
  const oddSeq = prevSeq + 1
  const txId = randomUUID()
  let renamed = false
  try {
    writeBlobsTxEpoch(directory, oddSeq, txId, lease, null, {
      onRenamed: () => { renamed = true },
    })
  } catch (error) {
    if (renamed) {
      // No mutation has occurred yet; restore `.blobs-tx.epoch` back to its prior
      // clean state (absent or prior even seq) before rethrowing. If restoring the
      // prior clean state ALSO fails, attach an unfinished strandedEpochToken onto
      // the thrown error so lock-holding callers keep `.blobs-tx.lock` held and
      // register a deferred repair callback instead of stranding an odd epoch!
      try {
        restoreCleanBlobsTxEpoch(directory, current, lease)
      } catch (rollbackError) {
        if (error && typeof error === 'object') {
          const strandedEpochToken = {
            seq: oddSeq,
            oddSeq,
            evenSeq: oddSeq + 1,
            txId,
            prevEpoch: current,
            rollbackError,
            finished: false,
            restorePreviousEpoch: (retryLease = lease) =>
              rollbackStrandedBeginEpoch(directory, strandedEpochToken, retryLease),
          }
          try {
            error.strandedEpochToken = strandedEpochToken
          } catch {}
        }
      }
    }
    throw error
  }
  return { oddSeq, evenSeq: oddSeq + 1, txId }
}

export function endBlobsTxEpoch(directory, token, lease = null) {
  if (!token || token.finished) return
  writeBlobsTxEpoch(directory, token.evenSeq, token.txId, lease)
  token.finished = true
}

export function markBlobsTxEpochRollbackFailed(directory, token, lease = null) {
  if (!token) return
  writeBlobsTxEpoch(directory, token.oddSeq, token.txId, lease, { state: 'rollback_failed' })
}

export function createPendingLeaseRegistry() {
  const pending = new Map()
  const keyOf = lockPath => path.resolve(lockPath)
  return {
    record(lockPath, lease, options = null) {
      if (!lockPath || !lease) return
      const onReleased = typeof options === 'function' ? options : (options?.onReleased ?? null)
      const beforeRelease = typeof options === 'object' && options !== null ? (options.beforeRelease ?? null) : null
      pending.set(keyOf(lockPath), { lease, onReleased, beforeRelease })
    },
    has(lockPath = null) {
      if (lockPath === null || lockPath === undefined) return pending.size > 0
      return pending.has(keyOf(lockPath))
    },
    drain(lockPath) {
      if (!lockPath) return
      const key = keyOf(lockPath)
      const entry = pending.get(key)
      if (!entry) return
      if (entry.beforeRelease) {
        entry.beforeRelease()
        entry.beforeRelease = null
      }
      entry.lease.release()
      pending.delete(key)
      entry.onReleased?.()
    },
    drainAll() {
      const errors = []
      for (const [key, entry] of [...pending.entries()]) {
        try {
          if (entry.beforeRelease) {
            entry.beforeRelease()
            entry.beforeRelease = null
          }
          entry.lease.release()
          pending.delete(key)
          entry.onReleased?.()
        } catch (error) {
          errors.push(error)
        }
      }
      if (errors.length === 1) throw errors[0]
      if (errors.length > 1) {
        throw new AggregateError(errors, errors.map(error => error?.message ?? String(error)).join('; '))
      }
    },
  }
}

export function acquireBlobsTxLeaseForLedger(directory, timeoutMs = 5000, pendingLeases = null) {
  const lockPath = path.join(directory, '.blobs-tx.lock')
  pendingLeases?.drain?.(lockPath)
  const deadline = Date.now() + timeoutMs
  let waitBuf = null
  for (let attempt = 0; ; attempt++) {
    try {
      return acquireFileLease(lockPath, {
        busy: 'EBUSY',
        invalid: 'LOCK_OWNERSHIP_CHANGED',
        unavailable: 'CAS_LOCK_UNAVAILABLE',
      })
    } catch (error) {
      if (error?.code !== 'EBUSY') throw error
      if (Date.now() >= deadline) {
        throw Object.assign(new Error(`EBUSY: blob tx lock busy during ledger registration: ${lockPath}`), { code: 'EBUSY' })
      }
      waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
      Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
    }
  }
}

function stageReservedLedgerManifest(directory, fileName) {
  const lower = path.basename(fileName).toLowerCase()
  if (!lower || DEFAULT_RESERVED_LEDGER_FILES.has(lower)) return null
  const existing = readPersistedLedgerFiles(directory)
  if (existing.has(lower)) return null
  existing.add(lower)
  const manifestPath = path.join(directory, RESERVED_LEDGER_MANIFEST)
  const tempPath = path.join(directory, '.workflow-ledgers-' + randomUUID() + '.tmp')
  let fd = openNoFollow(tempPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
  try {
    try {
      fs.writeFileSync(fd, JSON.stringify([...existing].sort()) + '\n')
      fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = undefined
      fs.closeSync(cur)
    }
    return { tempPath, manifestPath, lower }
  } catch (error) {
    if (fd !== undefined) {
      const cur = fd
      fd = undefined
      try { fs.closeSync(cur) } catch {}
    }
    try { fs.unlinkSync(tempPath) } catch {}
    throw error
  }
}

function normalizeWinPathCaseAware(rawPath) {
  const ctx = resolveProbePathContext(rawPath, 'win32')
  const flags = []
  let probeCursor = ctx.probeRoot
  for (const seg of ctx.segments) {
    flags.push(probeParentDirCaseSensitive(probeCursor, [seg], { joinFn: ctx.joinFn, defaultCaseSensitive: false }))
    probeCursor = ctx.joinFn(probeCursor, seg)
  }
  const outSegments = ctx.segments.map((seg, i) => (flags[i] ? seg : seg.toLowerCase()))
  const normalized = ctx.parsed.root ? (ctx.parsed.root.toLowerCase() + outSegments.join('\\')) : ctx.resolved.toLowerCase()
  return { ctx, flags, normalized }
}

function caseAwareWinVariants(rawPath) {
  const { ctx, flags, normalized } = normalizeWinPathCaseAware(rawPath)
  const variants = new Set([ctx.ord, ctx.resolved, normalized])
  if (ctx.parsed.root) {
    const lowerSegs = ctx.segments.map((seg, i) => (flags[i] ? seg : seg.toLowerCase()))
    const upperSegs = ctx.segments.map((seg, i) => (flags[i] ? seg : seg.toUpperCase()))
    variants.add(ctx.parsed.root.toLowerCase() + lowerSegs.join('\\'))
    variants.add(ctx.parsed.root.toUpperCase() + lowerSegs.join('\\'))
    variants.add(ctx.parsed.root.toLowerCase() + upperSegs.join('\\'))
    variants.add(ctx.parsed.root.toUpperCase() + upperSegs.join('\\'))
  }
  for (const val of [...variants]) {
    if (/^[a-zA-Z]:/.test(val)) {
      variants.add(val[0].toUpperCase() + val.slice(1))
      variants.add(val[0].toLowerCase() + val.slice(1))
    }
  }
  return variants
}

function normalizeDarwinPathAware(rawPath) {
  const ctx = resolveProbePathContext(rawPath, 'darwin')
  const csFlags = []
  const unicodeFlags = []
  let probeCursor = ctx.probeRoot
  const outSegments = []
  for (const seg of ctx.segments) {
    const isCs = probeParentDirCaseSensitive(probeCursor, [seg], { joinFn: ctx.joinFn, defaultCaseSensitive: false })
    const needsUnicode = /[^\x00-\x7f]/.test(seg) || seg.normalize('NFC') !== seg.normalize('NFD')
    const isUnorm = needsUnicode
      ? probeParentDirUnicodeNormalizing(probeCursor, [seg], { joinFn: ctx.joinFn, defaultNormalizing: true })
      : false
    csFlags.push(isCs)
    unicodeFlags.push(isUnorm)
    let folded = isUnorm ? seg.normalize('NFC') : seg
    if (!isCs) folded = folded.toLowerCase()
    outSegments.push(folded)
    let nextProbe = ctx.joinFn(probeCursor, seg)
    if (folded !== seg) {
      try {
        if (!fs.lstatSync(nextProbe, { throwIfNoEntry: false }) && fs.lstatSync(ctx.joinFn(probeCursor, folded), { throwIfNoEntry: false })) {
          nextProbe = ctx.joinFn(probeCursor, folded)
        }
      } catch (error) {
        if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
      }
    }
    probeCursor = nextProbe
  }
  const rootPrefix = ctx.parsed.root || '/'
  const normalized = outSegments.length ? rootPrefix + outSegments.join('/') : rootPrefix
  return { ctx, csFlags, unicodeFlags, normalized }
}

function caseAndUnicodeAwareDarwinVariants(rawPath) {
  const { ctx, csFlags, unicodeFlags, normalized } = normalizeDarwinPathAware(rawPath)
  const rootPrefix = ctx.parsed.root || '/'
  const variants = new Set([rawPath, ctx.resolved])
  let targetStat = null
  try {
    targetStat = fs.lstatSync(ctx.resolved, { throwIfNoEntry: false, bigint: true })
  } catch (error) {
    if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
  }
  const addVerified = cand => {
    if (!cand || variants.has(cand)) return
    if (targetStat && targetStat.dev !== undefined && targetStat.ino !== undefined) {
      let candStat = null
      try {
        candStat = fs.lstatSync(cand, { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
      }
      if (!candStat || !sameFile(targetStat, candStat)) return
    }
    variants.add(cand)
  }
  addVerified(normalized)
  const foldSeg = (seg, i, { unicodeMode, caseMode }) => {
    let val = unicodeFlags[i]
      ? (unicodeMode === 'nfd' ? seg.normalize('NFD') : seg.normalize('NFC'))
      : seg
    if (!csFlags[i]) {
      if (caseMode === 'lower') val = val.toLowerCase()
      else if (caseMode === 'upper') val = val.toUpperCase()
    }
    return val
  }
  for (const unicodeMode of ['nfc', 'nfd']) {
    for (const caseMode of ['preserve', 'lower', 'upper']) {
      const segs = ctx.segments.map((seg, i) => foldSeg(seg, i, { unicodeMode, caseMode }))
      addVerified(segs.length ? rootPrefix + segs.join('/') : rootPrefix)
    }
  }
  return variants
}

function witnessBindingHash(projectRoot, directory, file, platform = process.platform) {
  const pathApi = platform === 'win32' ? path.win32 : path
  let normRoot
  let normDir
  let normFile
  if (platform === 'win32') {
    normRoot = normalizeWinPathCaseAware(projectRoot).normalized
    const dirInfo = normalizeWinPathCaseAware(directory)
    normDir = dirInfo.normalized
    const baseName = pathApi.basename(ordinaryPath(file, 'win32'))
    const dirIsCs = probeParentDirCaseSensitive(dirInfo.ctx.probePath, [baseName], {
      joinFn: dirInfo.ctx.joinFn,
      defaultCaseSensitive: false,
    })
    normFile = dirIsCs ? baseName : baseName.toLowerCase()
  } else if (platform === 'darwin') {
    normRoot = normalizeDarwinPathAware(projectRoot).normalized
    const dirInfo = normalizeDarwinPathAware(directory)
    normDir = dirInfo.normalized
    const baseName = path.posix.basename(file)
    const dirIsCs = probeParentDirCaseSensitive(dirInfo.ctx.probePath, [baseName], {
      joinFn: dirInfo.ctx.joinFn,
      defaultCaseSensitive: false,
    })
    const needsUnicode = /[^\x00-\x7f]/.test(baseName) || baseName.normalize('NFC') !== baseName.normalize('NFD')
    const dirIsUnorm = needsUnicode
      ? probeParentDirUnicodeNormalizing(dirInfo.ctx.probePath, [baseName], {
          joinFn: dirInfo.ctx.joinFn,
          defaultNormalizing: true,
        })
      : false
    let foldedBase = dirIsUnorm ? baseName.normalize('NFC') : baseName
    if (!dirIsCs) foldedBase = foldedBase.toLowerCase()
    normFile = foldedBase
  } else {
    normRoot = pathApi.resolve(projectRoot)
    normDir = pathApi.resolve(directory)
    normFile = pathApi.basename(file)
  }
  return sha256Hex(JSON.stringify({
    directory: normDir,
    file: normFile,
    projectRoot: normRoot,
  }))
}

function candidateWitnessHashes(projectRoot, directory, candidateFile, platform = process.platform) {
  const hashes = new Set()
  const pathApi = platform === 'win32' ? path.win32 : path
  const rootVariants = new Set([projectRoot, pathApi.resolve(projectRoot)])
  const dirVariants = new Set([directory, pathApi.resolve(directory)])
  try { rootVariants.add(fs.realpathSync(projectRoot)) } catch (err) {
    if (err?.code !== 'ENOENT' && err?.code !== 'ENOTDIR') throw err
  }
  try { dirVariants.add(fs.realpathSync(directory)) } catch (err) {
    if (err?.code !== 'ENOENT' && err?.code !== 'ENOTDIR') throw err
  }
  if (platform === 'win32') {
    for (const set of [rootVariants, dirVariants]) {
      for (const val of [...set]) {
        for (const variant of caseAwareWinVariants(val)) {
          set.add(variant)
        }
      }
    }
  } else if (platform === 'darwin') {
    for (const set of [rootVariants, dirVariants]) {
      for (const val of [...set]) {
        for (const variant of caseAndUnicodeAwareDarwinVariants(val)) {
          set.add(variant)
        }
      }
    }
  }
  const fileVariants = new Set([candidateFile, candidateFile.toLowerCase(), candidateFile.toUpperCase()])
  for (const r of rootVariants) {
    for (const d of dirVariants) {
      for (const f of fileVariants) {
        hashes.add(witnessBindingHash(r, d, f, platform))
        hashes.add(sha256Hex(JSON.stringify({ directory: d, file: pathApi.basename(f), projectRoot: r })))
        hashes.add(sha256Hex(JSON.stringify({ directory: d, file: pathApi.join(d, pathApi.basename(f)), projectRoot: r })))
      }
    }
  }
  return hashes
}

function hasWitnessForLedgerFile(directory, rawCandidate, projectRoot = null, platform = process.platform) {
  const roots = new Map()
  const addRoot = (rootPath, explicit) => {
    if (typeof rootPath !== 'string' || !rootPath) return
    const resolved = path.resolve(rootPath)
    if (!roots.has(resolved)) roots.set(resolved, explicit)
    try {
      const real = fs.realpathSync(resolved)
      if (!roots.has(real)) roots.set(real, explicit)
    } catch (err) {
      if (err?.code !== 'ENOENT' && err?.code !== 'ENOTDIR') throw err
    }
  }
  if (typeof projectRoot === 'string' && projectRoot) {
    addRoot(projectRoot, true)
  }
  const walkAncestors = startDir => {
    let cursor = path.resolve(startDir)
    while (true) {
      const parent = path.dirname(cursor)
      if (parent === cursor) break
      cursor = parent
      if (!roots.has(cursor)) roots.set(cursor, false)
    }
  }
  walkAncestors(directory)
  try {
    const realDir = fs.realpathSync(directory)
    if (realDir !== path.resolve(directory)) walkAncestors(realDir)
  } catch (err) {
    if (err?.code !== 'ENOENT' && err?.code !== 'ENOTDIR') throw err
  }

  for (const [rootDir, explicit] of roots) {
    const witnessRoot = path.join(rootDir, '.pi', 'workflow-witnesses-v1')
    let rootStat
    try {
      rootStat = fs.lstatSync(witnessRoot, { throwIfNoEntry: false })
    } catch (error) {
      if (!explicit && ['ENOENT', 'ENOTDIR', 'EACCES', 'EPERM'].includes(error?.code)) continue
      throw error
    }
    if (!rootStat || !rootStat.isDirectory()) continue
    for (const hash of candidateWitnessHashes(rootDir, directory, rawCandidate, platform)) {
      const witnessFile = path.join(witnessRoot, hash, 'witness.json')
      const st = fs.lstatSync(witnessFile, { throwIfNoEntry: false })
      if (st) return true
    }
  }
  return false
}

export function isReservedLedgerFile(directory, relativeKey, projectRoot = null, platform = process.platform) {
  if (typeof relativeKey !== 'string' || !relativeKey) return false
  const norm = (platform === 'win32' ? relativeKey.replaceAll('\\', '/') : relativeKey).replace(/^\/+|\/+$/g, '')
  if (!norm) return false
  const rawFirst = norm.split('/', 1)[0]
  const first = rawFirst.toLowerCase()
  if (DEFAULT_RESERVED_LEDGER_FILES.has(first)) return true
  if (typeof directory !== 'string' || !directory) return false
  const inMem = reservedLedgerFilesByDir.get(ledgerDirKey(directory, platform))
  if (inMem?.has(first)) return true
  const persisted = readPersistedLedgerFiles(directory)
  if (persisted.has(first)) {
    registerReservedLedgerFile(directory, first, platform)
    return true
  }
  if (hasWitnessForLedgerFile(directory, rawFirst, projectRoot, platform)) {
    // Do NOT permanently cache witness-only hits in `reservedLedgerFilesByDir`:
    // a provisional PREPARED witness that aborts before publish must never
    // poison a public name for the lifetime of the process.
    return true
  }
  // On case-folding / NFC-normalizing filesystems (including Linux CI mounts),
  // also verify by kernel (dev, ino) that the candidate entry does not alias
  // any reserved ledger file on disk.
  let candidateStat = null
  try {
    candidateStat = fs.lstatSync(path.join(directory, rawFirst), { throwIfNoEntry: false, bigint: true })
  } catch (error) {
    if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
  }
  if (candidateStat && candidateStat.dev !== undefined && candidateStat.ino !== undefined) {
    const knownReserved = new Set([...DEFAULT_RESERVED_LEDGER_FILES, ...(inMem ?? []), ...persisted])
    for (const ledgerName of knownReserved) {
      let ledgerStat = null
      try {
        ledgerStat = fs.lstatSync(path.join(directory, ledgerName), { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
      }
      if (ledgerStat && sameFile(candidateStat, ledgerStat)) {
        return true
      }
    }
  }
  return false
}
function checkRevision(expectedRevision, previous) {
  if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0) reject('INVALID_REVISION')
  if ((previous?.revision ?? 0) !== expectedRevision) reject('CAS_CONFLICT')
}
function regularFileSnapshot(file) {
  let fd
  try { fd = openNoFollow(file, fs.constants.O_RDONLY) }
  catch (error) { if (error.code === 'ENOENT') return null; throw error }
  try {
    const before = fs.fstatSync(fd, { bigint: true })
    if (!before.isFile() || before.size < 1) reject('INVALID_STORE_FILE')
    const buffer = Buffer.alloc(Number(before.size) + 1)
    let count = 0
    while (count < buffer.length) {
      const read = fs.readSync(fd, buffer, count, buffer.length - count, null)
      if (!read) break
      count += read
    }
    const after = fs.fstatSync(fd, { bigint: true })
    if (!sameFile(before, after) || BigInt(count) !== before.size || after.size !== BigInt(count) || before.mtimeNs !== after.mtimeNs)
      reject('STORE_CHANGED_DURING_READ')
    return { bytes: buffer.subarray(0, count), stat: before }
  } finally { fs.closeSync(fd) }
}
function verifyPreImageMatches(file, preSnapshot) {
  if (!preSnapshot) {
    const existing = fs.lstatSync(file, { throwIfNoEntry: false })
    if (existing) reject('CAS_CONFLICT')
    return
  }
  const current = regularFileSnapshot(file)
  if (
    !current
    || !sameFile(current.stat, preSnapshot.stat)
    || current.stat.mtimeNs !== preSnapshot.stat.mtimeNs
    || !current.bytes.equals(preSnapshot.bytes)
  ) {
    reject('CAS_CONFLICT')
  }
}
export class FileGraphStore {
  #validatedRead = null
  #pathApi = path
  #pendingLeases = null
  #verifyDeepestExistingAncestor(targetPath, rejectCode) {
    const pathApi = this.#pathApi
    let ancestor = pathApi.dirname(targetPath)
    while (true) {
      let ast
      try {
        ast = fs.lstatSync(ancestor, { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (error?.code === 'ENOTDIR') reject(rejectCode)
        throw error
      }
      if (ast) {
        if (ast.isSymbolicLink() || !ast.isDirectory() || !isRealPath(ancestor, this.platform)) {
          reject(rejectCode)
        }
        return { ancestor, stat: ast }
      }
      const parent = pathApi.dirname(ancestor)
      if (parent === ancestor) reject(rejectCode)
      ancestor = parent
    }
  }
  constructor({ projectRoot, directory, fileName = 'dynamic-context.json',
    codec, validator, updateValidator, readOnly = false, reuseValidatedReads = false, isWitness = false, ownerToken = null, platform = process.platform, pendingLeaseReleases = null }) {
    if (typeof fileName === 'string' && isReservedLedgerFileName(fileName)) reject('WORKFLOW_STORAGE_RESERVED_PATH')
    if (!/^[a-z][a-z0-9.-]{0,63}$/.test(fileName) || typeof validator !== 'function' || typeof updateValidator !== 'function') reject('INVALID_STORE_POLICY')
    this.validator = validator; this.updateValidator = updateValidator
    this.codec = codec
    this.readOnly = Boolean(readOnly)
    this.reuseValidatedReads = reuseValidatedReads
    this.isWitness = Boolean(isWitness)
    this.ownerToken = ownerToken ?? null
    this.platform = platform ?? process.platform
    this.#pendingLeases = pendingLeaseReleases ?? createPendingLeaseRegistry()
    const useWin32Api = this.platform === 'win32'
      && (process.platform === 'win32' || (typeof projectRoot === 'string' && !projectRoot.startsWith('/')))
    const pathApi = useWin32Api ? path.win32 : path
    this.#pathApi = pathApi
    const normRoot = typeof projectRoot === 'string' && useWin32Api ? ordinaryPath(projectRoot, 'win32') : projectRoot
    const normDir = typeof directory === 'string' && useWin32Api ? ordinaryPath(directory, 'win32') : directory
    if (typeof normRoot !== 'string' || typeof normDir !== 'string'
        || !pathApi.isAbsolute(normRoot) || !pathApi.isAbsolute(normDir)) reject('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
    this.projectRoot = useWin32Api ? ordinaryPath(pathApi.resolve(normRoot), 'win32') : pathApi.resolve(normRoot)
    const suppliedDirectory = useWin32Api ? ordinaryPath(pathApi.resolve(normDir), 'win32') : pathApi.resolve(normDir)
    let rootStat = null
    if (this.readOnly) {
      try {
        rootStat = fs.lstatSync(this.projectRoot, { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (error?.code === 'ENOTDIR') reject('INVALID_PROJECT_ROOT')
        throw error
      }
    }
    if (this.readOnly && !rootStat) {
      this.#verifyDeepestExistingAncestor(this.projectRoot, 'INVALID_PROJECT_ROOT')
      const rel = relativeWithin(this.projectRoot, suppliedDirectory, this.platform)
      if (!rel || !rel.segments.length) reject('STORE_OUTSIDE_PROJECT')
      let suppliedExists = false
      try {
        suppliedExists = Boolean(fs.lstatSync(suppliedDirectory, { throwIfNoEntry: false }))
      } catch (error) {
        if (error?.code === 'ENOTDIR') reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
        throw error
      }
      if (suppliedExists) reject('STORE_OUTSIDE_PROJECT')
      this.directory = pathApi.join(this.projectRoot, ...rel.segments)
      this.rootIdentity = null
      this.directoryIdentity = null
      this.file = pathApi.join(this.directory, fileName)
      this.lock = pathApi.join(this.directory, '.transaction-graph.lock')
      this.checkDirectory()
      return
    }
    if (!isRealPath(this.projectRoot, this.platform) || !fs.lstatSync(this.projectRoot, { bigint: true }).isDirectory()) reject('INVALID_PROJECT_ROOT')
    const rel = relativeWithin(this.projectRoot, suppliedDirectory, this.platform)
    if (!rel || !rel.segments.length) reject('STORE_OUTSIDE_PROJECT')
    let cursor = this.projectRoot
    let directoryMissing = false
    for (const component of rel.segments) {
      cursor = pathApi.join(cursor, component)
      if (!this.readOnly) {
        try { fs.mkdirSync(cursor, { mode: 0o700 }); syncDirectory(pathApi.dirname(cursor)) }
        catch (error) { if (error.code !== 'EEXIST') throw error }
        const info = fs.lstatSync(cursor)
        if (info.isSymbolicLink() || !info.isDirectory()) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
      } else {
        const info = fs.lstatSync(cursor, { throwIfNoEntry: false })
        if (!info) {
          const deepestExisting = pathApi.dirname(cursor)
          if (!isRealPath(deepestExisting, this.platform)) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
          let suppliedExists = false
          try {
            suppliedExists = Boolean(fs.lstatSync(suppliedDirectory, { throwIfNoEntry: false }))
          } catch (error) {
            if (error?.code === 'ENOTDIR') reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
            throw error
          }
          if (suppliedExists) reject('STORE_OUTSIDE_PROJECT')
          directoryMissing = true
          break
        }
        if (info.isSymbolicLink() || !info.isDirectory()) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
      }
    }
    if (directoryMissing) {
      this.directory = pathApi.join(this.projectRoot, ...rel.segments)
      this.rootIdentity = fs.lstatSync(this.projectRoot, { bigint: true })
      this.directoryIdentity = null
    } else {
      const checkedIdentity = fs.lstatSync(cursor, { bigint: true })
      const suppliedIdentity = fs.lstatSync(suppliedDirectory, { throwIfNoEntry: false, bigint: true })
      if (
        !suppliedIdentity
        || suppliedIdentity.isSymbolicLink()
        || !suppliedIdentity.isDirectory()
        || !sameFile(checkedIdentity, suppliedIdentity)
      ) {
        reject('STORE_OUTSIDE_PROJECT')
      }
      // Retain the exact verified path under projectRoot so the checked path and
      // retained path can never diverge (e.g. Windows case-sensitive siblings).
      this.directory = cursor
      this.rootIdentity = fs.lstatSync(this.projectRoot, { bigint: true })
      this.directoryIdentity = checkedIdentity
    }
    this.file = pathApi.join(this.directory, fileName)
    this.lock = pathApi.join(this.directory, '.transaction-graph.lock')
    this.checkDirectory()
  }
  checkDirectory() {
    const pathApi = this.#pathApi
    if (this.readOnly && this.directoryIdentity === null) {
      let root
      try {
        root = fs.lstatSync(this.projectRoot, { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (error?.code === 'ENOTDIR') reject('STORE_DIRECTORY_IDENTITY_CHANGED')
        throw error
      }
      if (!root) {
        if (this.rootIdentity !== null) reject('STORE_DIRECTORY_IDENTITY_CHANGED')
        this.#verifyDeepestExistingAncestor(this.projectRoot, 'STORE_DIRECTORY_IDENTITY_CHANGED')
        const rel = relativeWithin(this.projectRoot, this.directory, this.platform)
        if (!rel || !rel.segments.length) reject('STORE_OUTSIDE_PROJECT')
        return { exists: false }
      }
      if (
        (this.rootIdentity !== null && !sameFile(root, this.rootIdentity))
        || !root.isDirectory()
        || root.isSymbolicLink()
        || !isRealPath(this.projectRoot, this.platform)
      ) {
        reject('STORE_DIRECTORY_IDENTITY_CHANGED')
      }
      const rel = relativeWithin(this.projectRoot, this.directory, this.platform)
      if (!rel || !rel.segments.length) reject('STORE_OUTSIDE_PROJECT')
      let cursor = this.projectRoot
      for (const part of rel.segments) {
        cursor = pathApi.join(cursor, part)
        const info = fs.lstatSync(cursor, { throwIfNoEntry: false })
        if (!info) {
          const deepestExisting = pathApi.dirname(cursor)
          if (!isRealPath(deepestExisting, this.platform)) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
          return { exists: false }
        }
        if (info.isSymbolicLink() || !info.isDirectory()) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
      }
      const checkedIdentity = fs.lstatSync(cursor, { bigint: true })
      if (!checkedIdentity.isDirectory() || checkedIdentity.isSymbolicLink() || !isRealPath(cursor, this.platform)) {
        reject('STORE_DIRECTORY_IDENTITY_CHANGED')
      }
      this.rootIdentity = root
      this.directoryIdentity = checkedIdentity
      return { exists: true }
    }
    const root = fs.lstatSync(this.projectRoot, { bigint: true }), directory = fs.lstatSync(this.directory, { bigint: true })
    if (!sameFile(root, this.rootIdentity) || !sameFile(directory, this.directoryIdentity)
        || !root.isDirectory() || !directory.isDirectory() || directory.isSymbolicLink()
        || !isRealPath(this.projectRoot, this.platform) || !isRealPath(this.directory, this.platform))
      reject('STORE_DIRECTORY_IDENTITY_CHANGED')
    const rel = relativeWithin(this.projectRoot, this.directory, this.platform)
    if (!rel || !rel.segments.length) reject('STORE_OUTSIDE_PROJECT')
    let cursor = this.projectRoot
    for (const part of rel.segments) {
      cursor = pathApi.join(cursor, part)
      const info = fs.lstatSync(cursor)
      if (info.isSymbolicLink() || !info.isDirectory()) reject('STORE_SYMLINK_OR_NOT_DIRECTORY')
    }
    const checkedIdentity = fs.lstatSync(cursor, { bigint: true })
    if (!sameFile(checkedIdentity, this.directoryIdentity)) reject('STORE_DIRECTORY_IDENTITY_CHANGED')
    return { exists: true }
  }
  #readWithSnapshot() {
    const dirState = this.checkDirectory()
    if (dirState && dirState.exists === false) {
      this.#validatedRead = null
      return { document: null, snapshot: null }
    }
    const snapshot = regularFileSnapshot(this.file)
    this.checkDirectory()
    if (!snapshot) { this.#validatedRead = null; return { document: null, snapshot: null } }
    const bytes = snapshot.bytes
    const stored = JSON.parse(bytes.toString('utf8'))
    const document = this.codec ? this.codec.decode(stored) : stored
    // Only content-dependent validators may opt in. Always read the current
    // bytes through the secure store, and never return a shared parsed object.
    // Always validate whenever the file EXISTS — even if decoded value is null/falsy!
    const hash = this.reuseValidatedReads ? createHash('sha256').update(bytes).digest('hex') : null
    if (!hash || this.#validatedRead?.hash !== hash || this.#validatedRead.validator !== this.validator) {
      this.validator(document)
      this.#validatedRead = hash ? { hash, validator: this.validator } : null
    }
    return { document, snapshot }
  }
  read() {
    if (!this.readOnly && !this.isWitness) {
      this.#pendingLeases.drain(path.join(this.directory, '.blobs-tx.lock'))
    }
    return this.#readWithSnapshot().document
  }
  compareAndSwap(expectedRevision, update, options) {
    if (options !== undefined && (typeof options !== 'object' || options === null)) {
      reject('INVALID_STORE_COMMIT_PREPARATION')
    }
    const onRenamed = options?.onRenamed
    if (onRenamed !== undefined && typeof onRenamed !== 'function') {
      reject('INVALID_STORE_COMMIT_PREPARATION')
    }
    return this.#commit(expectedRevision, update, undefined, undefined, null, onRenamed ?? null)
  }
  // An extension can durably prepare its own commit record after the generic
  // compare-and-swap has checked both the candidate and its transition, and
  // optionally finalize it while still holding the exclusive graph lease.
  compareAndSwapPrepared(expectedRevision, update, prepare, finalize, options) {
    if (typeof prepare !== 'function') reject('INVALID_STORE_COMMIT_PREPARATION')
    if (finalize !== undefined && typeof finalize !== 'function') reject('INVALID_STORE_COMMIT_FINALIZATION')
    if (options !== undefined && (typeof options !== 'object' || options === null)) {
      reject('INVALID_STORE_COMMIT_PREPARATION')
    }
    const onPrePublishAbort = options?.onPrePublishAbort
    if (onPrePublishAbort !== undefined && typeof onPrePublishAbort !== 'function') {
      reject('INVALID_STORE_COMMIT_PREPARATION')
    }
    const onRenamed = options?.onRenamed
    if (onRenamed !== undefined && typeof onRenamed !== 'function') {
      reject('INVALID_STORE_COMMIT_PREPARATION')
    }
    return this.#commit(expectedRevision, update, prepare, finalize, onPrePublishAbort ?? null, onRenamed ?? null)
  }
  hasPendingLeaseRelease() {
    return this.#pendingLeases.has()
  }
  close() {
    this.#pendingLeases.drainAll()
  }
  #commit(expectedRevision, update, prepare, finalize, onPrePublishAbort = null, onRenamed = null) {
    if (this.readOnly) reject('READ_ONLY_TRANSACTION_STORE')
    this.checkDirectory()
    this.#pendingLeases.drain(this.lock)
    const lease = acquireFileLease(this.lock, { busy: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
      invalid: 'LOCK_OWNERSHIP_CHANGED', unavailable: 'CAS_LOCK_UNAVAILABLE' })
    let temporary = null, temporaryIdentity = null
    try {
      const { document: previous, snapshot: preSnapshot } = this.#readWithSnapshot()
      checkRevision(expectedRevision, previous)
      const next = update(previous ? copy(previous) : null)
      if (next && typeof next.then === 'function') {
        try { next.then(() => {}, () => {}) } catch {}
        reject('ASYNC_STORE_UPDATE_FORBIDDEN')
      }
      this.validator(next)
      this.updateValidator(previous, next)
      const content = JSON.stringify(this.codec ? this.codec.encode(next) : next) + '\n'
      if (!this.isWitness) {
        const baseName = path.basename(this.file)
        const blobsLockPath = path.join(this.directory, '.blobs-tx.lock')
        const blobsLease = acquireBlobsTxLeaseForLedger(this.directory, 5000, this.#pendingLeases)
        const dirKey = ledgerDirKey(this.directory, this.platform)
        let lockStack = activeLedgerBlobsLocks.get(dirKey)
        if (!lockStack) {
          lockStack = []
          activeLedgerBlobsLocks.set(dirKey, lockStack)
        }
        const lockEntry = { ownerToken: this.ownerToken, lease: blobsLease }
        lockStack.push(lockEntry)
        let stagedManifest = null
        let manifestRenamed = false
        let epochToken = null
        let strandedEpochToken = null
        let primaryError = null
        let preparedAttempted = false
        let publishAttempted = false
        let targetPublished = false
        try {
          this.checkDirectory()
          lease.check()
          blobsLease.check()
          // Belt-and-suspenders split-brain guard: NEVER commit a files-mode ledger
          // into a directory that has workflow.sqlite or .workflow-init-v1.
          if (
            fs.lstatSync(path.join(this.directory, 'workflow.sqlite'), { throwIfNoEntry: false })
            || fs.lstatSync(path.join(this.directory, '.workflow-init-v1'), { throwIfNoEntry: false })
          ) {
            reject('WORKFLOW_STORAGE_FORMAT_CONFLICT')
          }
          // Fail closed on any stranded odd `.blobs-tx.epoch` before staging or
          // writing any PREPARED witness.
          assertBlobsTxEpochClean(this.directory)
          // Verify pre-image INSIDE `.blobs-tx.lock` BEFORE staging or calling
          // `prepare()` (which writes the PREPARED witness!) so a concurrent
          // exclusive public blob winner triggers CAS_CONFLICT with ZERO witness
          // side effects.
          verifyPreImageMatches(this.file, preSnapshot)
          // Stage temporary graph file and reserved-ledger manifest BEFORE
          // calling `prepare()` so pre-publish ENOSPC never strands a PREPARED
          // witness behind.
          temporary = path.join(this.directory, '.transaction-graph-' + randomUUID() + '.tmp')
          let fd = openNoFollow(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
          try {
            temporaryIdentity = fs.fstatSync(fd, { bigint: true })
            fs.writeFileSync(fd, content)
            fs.fsyncSync(fd)
          } finally {
            const cur = fd
            fd = null
            fs.closeSync(cur)
          }
          stagedManifest = stageReservedLedgerManifest(this.directory, baseName)
          this.checkDirectory()
          lease.check()
          blobsLease.check()
          if (prepare) {
            preparedAttempted = true
            const prepared = prepare(previous ? copy(previous) : null, copy(next))
            if (prepared && typeof prepared.then === 'function') {
              try { prepared.then(() => {}, () => {}) } catch {}
              reject('ASYNC_STORE_COMMIT_PREPARATION')
            }
          }
          epochToken = beginBlobsTxEpoch(this.directory, blobsLease)
          this.checkDirectory()
          lease.check()
          blobsLease.check()
          if (
            fs.lstatSync(path.join(this.directory, 'workflow.sqlite'), { throwIfNoEntry: false })
            || fs.lstatSync(path.join(this.directory, '.workflow-init-v1'), { throwIfNoEntry: false })
          ) {
            reject('WORKFLOW_STORAGE_FORMAT_CONFLICT')
          }
          publishAttempted = true
          if (!preSnapshot && !DEFAULT_RESERVED_LEDGER_FILES.has(baseName.toLowerCase())) {
            try {
              publishExclusiveFile(temporary, this.file, {
                onPublished: () => {
                  targetPublished = true
                  onRenamed?.(copy(next))
                },
              })
              temporary = null
            } catch (pubError) {
              if (pubError?.code === 'EEXIST') reject('CAS_CONFLICT')
              throw pubError
            }
          } else {
            // One rename commits plan, state and events together; no separate stale snapshot.
            atomicRename(temporary, this.file)
            targetPublished = true
            temporary = null
            onRenamed?.(copy(next))
            syncDirectory(this.directory)
          }
          if (stagedManifest) {
            blobsLease.check()
            atomicRename(stagedManifest.tempPath, stagedManifest.manifestPath)
            manifestRenamed = true
            syncDirectory(this.directory)
          }
          // Register in-memory ONLY AFTER durable persistence succeeds!
          registerReservedLedgerFile(this.directory, baseName, this.platform)
        } catch (error) {
          primaryError = error
          if (error?.strandedEpochToken) {
            strandedEpochToken = error.strandedEpochToken
          }
          const deterministicNoPublish = !publishAttempted
            || ['CAS_CONFLICT', 'EEXIST', 'ENOSPC', 'EROFS', 'EACCES', 'EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EINVAL'].includes(error?.code)
          if (!targetPublished && preparedAttempted && deterministicNoPublish && onPrePublishAbort) {
            try { onPrePublishAbort() } catch {}
          }
          throw error
        } finally {
          const idx = lockStack.lastIndexOf(lockEntry)
          if (idx !== -1) lockStack.splice(idx, 1)
          if (lockStack.length === 0 && activeLedgerBlobsLocks.get(dirKey) === lockStack) {
            activeLedgerBlobsLocks.delete(dirKey)
          }
          let epochFinished = true
          try {
            if (stagedManifest && !manifestRenamed) {
              try { fs.unlinkSync(stagedManifest.tempPath) } catch {}
            }
            if (strandedEpochToken) {
              epochFinished = false
              this.#pendingLeases.record(blobsLockPath, blobsLease, {
                beforeRelease: () => rollbackStrandedBeginEpoch(this.directory, strandedEpochToken, blobsLease),
              })
            } else if (epochToken) {
              epochFinished = false
              try {
                endBlobsTxEpoch(this.directory, epochToken, blobsLease)
                epochFinished = true
              } catch (epochError) {
                this.#pendingLeases.record(blobsLockPath, blobsLease, {
                  beforeRelease: () => endBlobsTxEpoch(this.directory, epochToken, blobsLease),
                })
                if (!primaryError) throw epochError
              }
            }
          } finally {
            if (epochFinished) {
              try {
                blobsLease.release()
              } catch (releaseError) {
                this.#pendingLeases.record(blobsLockPath, blobsLease)
                throw releaseError
              }
            }
          }
        }
      } else {
        if (prepare) {
          const prepared = prepare(previous ? copy(previous) : null, copy(next))
          if (prepared && typeof prepared.then === 'function') {
            try { prepared.then(() => {}, () => {}) } catch {}
            reject('ASYNC_STORE_COMMIT_PREPARATION')
          }
        }
        temporary = path.join(this.directory, '.transaction-graph-' + randomUUID() + '.tmp')
        let fd = openNoFollow(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
        try {
          temporaryIdentity = fs.fstatSync(fd, { bigint: true })
          fs.writeFileSync(fd, content)
          fs.fsyncSync(fd)
        } finally {
          const cur = fd
          fd = null
          fs.closeSync(cur)
        }
        this.checkDirectory()
        lease.check()
        // Witness store in isolated witness directory.
        atomicRename(temporary, this.file); temporary = null
        onRenamed?.(copy(next))
        syncDirectory(this.directory)
      }
      const committed = copy(next)
      if (finalize) {
        const finalized = finalize(copy(committed))
        if (finalized && typeof finalized.then === 'function') {
          try { finalized.then(() => {}, () => {}) } catch {}
          reject('ASYNC_STORE_COMMIT_FINALIZATION')
        }
      }
      return committed
    } finally {
      try {
        if (temporary && temporaryIdentity) {
          try { if (sameFile(temporaryIdentity, fs.lstatSync(temporary, { bigint: true }))) fs.unlinkSync(temporary) }
          catch (error) { if (error.code !== 'ENOENT') throw error }
        }
      } finally {
        try {
          lease.release()
        } catch (releaseError) {
          this.#pendingLeases.record(this.lock, lease)
          throw releaseError
        }
      }
    }
  }
}
