// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { terminalEnvironment, windowsCommandLine } from '../terminal.mjs'
import { assertDirectoryChain, assertNoReparse, openNoFollow, pathContains } from '../fs.mjs'
import { spawnProcess } from '../process.mjs'

export function validateWorkspaceLinks(workspace, denied) {
  const links = new Map()
  const pending = [workspace]
  while (pending.length) {
    const target = pending.pop()
    const stat = fs.lstatSync(target, { bigint: true })
    if (stat.isSymbolicLink()) {
      const real = fs.realpathSync(target)
      if (!pathContains(workspace, real) || denied.some(root => pathContains(root, real)))
        throw Error('Workspace link resolves outside the workspace or into a private path')
      continue // The normal directory walk visits the target without following cycles.
    }
    assertNoReparse(target)
    if (stat.isDirectory()) {
      for (const name of fs.readdirSync(target)) pending.push(path.join(target, name))
    } else if (!stat.isFile()) throw Error('Workspace contains a non-regular file')
    else if (stat.nlink > 1n) {
      const id = stat.dev + ':' + stat.ino
      const isPrivate = denied.some(root => pathContains(root, target))
      const record = links.get(id) ?? { count: 0n, total: stat.nlink, private: isPrivate }
      if (record.private !== isPrivate) throw Error('Workspace hardlink crosses a private path')
      record.count++
      links.set(id, record)
    }
  }
  for (const { count, total } of links.values()) {
    if (count !== total) throw Error('Workspace hardlink has an alias outside the workspace')
  }
}

// Win32 CreateProcessW caps lpCommandLine at 32,767 UTF-16 code units
// INCLUDING the terminating NUL ('\0'), so the maximum admissible command
// text length is 32,766 UTF-16 code units.
export const WINDOWS_MAX_COMMAND_LINE = 32766
export const MAX_STAGED_PAYLOAD_BYTES = 16 * 1024 * 1024

function assertStagedPayloadSize(byteLength) {
  if (!Number.isSafeInteger(byteLength) || byteLength < 0 || byteLength > MAX_STAGED_PAYLOAD_BYTES) {
    throw Object.assign(
      Error('Staged Windows launcher payload exceeds maximum size of 16 MiB (' + byteLength + ' bytes)'),
      { code: 'EFBIG' },
    )
  }
}

const INNER_BIN_MAGIC = Buffer.from('UFWL1BIN', 'ascii')
const INNER_PS_MAGIC = 'UFWL1PS'
const OUTER_PAYLOAD_MARKER = 'v1'
const STRICT_UUID = '[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
const STRICT_UUID_EXACT = new RegExp('^' + STRICT_UUID + '$')
const OUTER_PAYLOAD_BASENAME = new RegExp('^outer-payload-' + STRICT_UUID + '\\.json$')
const INNER_BIN_BASENAME = new RegExp('^payload-' + STRICT_UUID + '\\.bin$')
const INNER_PS_BASENAME = new RegExp('^payload-' + STRICT_UUID + '\\.json$')
const CANCEL_SIGNAL_BASENAME = new RegExp('^cancel-' + STRICT_UUID + '\\.sig$')
const CANCEL_NONCE_HEX = /^[0-9a-f]{64}$/

export function encodeLauncherPayloadBuffer({ policy, program, commandLine, cwd }) {
  const parts = [INNER_BIN_MAGIC]
  const writeInt = value => { const b = Buffer.allocUnsafe(4); b.writeInt32LE(value, 0); parts.push(b) }
  const writeUtf8 = value => { const raw = Buffer.from(String(value), 'utf8'); writeInt(raw.length); parts.push(raw) }
  const writeArray = values => { writeInt(values.length); for (const item of values) writeUtf8(item) }
  writeInt(1)
  writeUtf8(policy.tier)
  writeUtf8(policy.workspace)
  parts.push(Buffer.from([policy.readOnly ? 1 : 0]))
  writeArray(policy.privateRoots ?? [])
  writeUtf8(program)
  writeUtf8(commandLine)
  writeUtf8(cwd)
  writeUtf8(policy.stateDirectory)
  writeArray(policy.readPaths ?? [])
  return Buffer.concat(parts)
}

export function encodeLauncherPayload(spec) {
  return encodeLauncherPayloadBuffer(spec).toString('base64')
}

export function findDotNetCompiler(systemRoot, exists = file => Boolean(fs.statSync(file, { throwIfNoEntry: false })?.isFile())) {
  if (!systemRoot) return null
  const api = systemRoot.startsWith('/') ? path.posix : path.win32
  for (const dir of ['Framework64', 'Framework']) {
    const candidate = api.join(systemRoot, 'Microsoft.NET', dir, 'v4.0.30319', 'csc.exe')
    if (exists(candidate)) return candidate
  }
  return null
}

function ensureLauncherCache(stateDirectory) {
  const cache = path.join(stateDirectory, '.unitflow-launcher-cache')
  fs.mkdirSync(cache, { recursive: true })
  assertDirectoryChain(cache)
  assertNoReparse(cache)
  return cache
}

const SHA256_HEX = /^[0-9a-f]{64}$/
const stagedPayloadIdentities = new Map()
const pendingCleanupPayloads = new Map()
const DEFAULT_CLEANUP_RETRY_ATTEMPTS = 4
const DEFAULT_CLEANUP_RETRY_DELAY_MS = 25
let exitCleanupRegistered = false

function onProcessExitCleanup() {
  exitCleanupRegistered = false
  retryPendingStagedPayloadCleanups()
}

function ensureExitCleanupHook() {
  if (exitCleanupRegistered) return
  exitCleanupRegistered = true
  process.once('exit', onProcessExitCleanup)
}

function disarmExitCleanupHookIfIdle() {
  if (pendingCleanupPayloads.size === 0 && exitCleanupRegistered) {
    process.off('exit', onProcessExitCleanup)
    exitCleanupRegistered = false
  }
}

function isValidStagedIdentity(identity) {
  return Boolean(
    identity &&
    typeof identity.dev === 'bigint' &&
    typeof identity.ino === 'bigint' &&
    typeof identity.size === 'bigint' &&
    identity.size >= 0n &&
    typeof identity.sha256 === 'string' &&
    SHA256_HEX.test(identity.sha256),
  )
}

function recordStagedPayloadIdentity(file, identity) {
  if (!isValidStagedIdentity(identity)) return null
  if (stagedPayloadIdentities.size > 256) {
    for (const key of stagedPayloadIdentities.keys()) {
      if (pendingCleanupPayloads.has(key)) continue
      try {
        if (!fs.lstatSync(key, { throwIfNoEntry: false })) stagedPayloadIdentities.delete(key)
      } catch {}
    }
    for (const key of stagedPayloadIdentities.keys()) {
      if (stagedPayloadIdentities.size <= 256) break
      if (pendingCleanupPayloads.has(key)) continue
      stagedPayloadIdentities.delete(key)
    }
  }
  const frozen = Object.freeze({
    dev: identity.dev,
    ino: identity.ino,
    size: identity.size,
    sha256: identity.sha256,
  })
  stagedPayloadIdentities.set(path.resolve(file), frozen)
  return frozen
}

export function getStagedPayloadIdentity(payloadFile) {
  if (typeof payloadFile !== 'string' || !payloadFile) return null
  return stagedPayloadIdentities.get(path.resolve(payloadFile)) ?? null
}

export function forgetStagedPayloadIdentity(payloadFile) {
  if (typeof payloadFile !== 'string' || !payloadFile) return
  const resolved = path.resolve(payloadFile)
  stagedPayloadIdentities.delete(resolved)
  pendingCleanupPayloads.delete(resolved)
  disarmExitCleanupHookIfIdle()
}

export function retainPendingStagedPayloadCleanup(payloadFile, identity, kind = 'outer') {
  if (typeof payloadFile !== 'string' || !payloadFile) return false
  const validPath = kind === 'outer'
    ? isStagedOuterPayloadPath(payloadFile)
    : kind === 'inner'
      ? isStagedInnerPayloadPath(payloadFile)
      : kind === 'cancel'
        ? isStagedCancelSignalPath(payloadFile)
        : (isStagedOuterPayloadPath(payloadFile) || isStagedInnerPayloadPath(payloadFile) || isStagedCancelSignalPath(payloadFile))
  if (!validPath) return false
  const frozen = recordStagedPayloadIdentity(payloadFile, identity)
  if (!frozen) return false
  const resolved = path.resolve(payloadFile)
  if (pendingCleanupPayloads.size > 256 && !pendingCleanupPayloads.has(resolved)) {
    for (const key of pendingCleanupPayloads.keys()) {
      try {
        if (!fs.lstatSync(key, { throwIfNoEntry: false })) {
          pendingCleanupPayloads.delete(key)
          stagedPayloadIdentities.delete(key)
        }
      } catch {}
    }
  }
  pendingCleanupPayloads.set(resolved, { file: resolved, identity: frozen, kind })
  ensureExitCleanupHook()
  return true
}

export function retryPendingStagedPayloadCleanups({ exclude } = {}) {
  const excluded = typeof exclude === 'string' && exclude ? path.resolve(exclude) : null
  let deleted = 0
  let missing = 0
  let mismatch = 0
  let remaining = 0
  for (const [resolved, entry] of [...pendingCleanupPayloads.entries()]) {
    if (excluded && resolved === excluded) {
      remaining++
      continue
    }
    const outcome = cleanupStagedPayloadFile(entry.file, entry.identity, { kind: entry.kind })
    if (outcome.status === 'retry') {
      remaining++
    } else {
      pendingCleanupPayloads.delete(resolved)
      forgetStagedPayloadIdentity(entry.file)
      if (outcome.status === 'deleted') deleted++
      else if (outcome.status === 'missing') missing++
      else mismatch++
    }
  }
  disarmExitCleanupHookIfIdle()
  return { deleted, missing, mismatch, remaining }
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

async function cleanupStagedPayloadWithRetry(payloadFile, expectedIdentity, {
  kind,
  retryAttempts = DEFAULT_CLEANUP_RETRY_ATTEMPTS,
  retryDelayMs = DEFAULT_CLEANUP_RETRY_DELAY_MS,
} = {}) {
  const maxRetries = Number.isInteger(retryAttempts) && retryAttempts >= 0
    ? Math.min(retryAttempts, 32)
    : DEFAULT_CLEANUP_RETRY_ATTEMPTS
  const delayMs = Number.isFinite(retryDelayMs) && retryDelayMs >= 0
    ? Math.min(retryDelayMs, 5000)
    : DEFAULT_CLEANUP_RETRY_DELAY_MS
  let outcome = cleanupStagedPayloadFile(payloadFile, expectedIdentity, { kind })
  for (let attempt = 0; outcome.status === 'retry' && attempt < maxRetries; attempt++) {
    if (delayMs > 0) await sleep(delayMs)
    outcome = cleanupStagedPayloadFile(payloadFile, expectedIdentity, { kind })
  }
  if (outcome.status === 'retry') {
    retainPendingStagedPayloadCleanup(payloadFile, expectedIdentity, kind)
  } else {
    forgetStagedPayloadIdentity(payloadFile)
  }
  return outcome
}

function hashExactBoundedFd(fd, expectedSizeBigInt) {
  if (expectedSizeBigInt < 0n || expectedSizeBigInt > BigInt(Number.MAX_SAFE_INTEGER)) {
    return { ok: false }
  }
  const expectedSize = Number(expectedSizeBigInt)
  const hash = createHash('sha256')
  const chunk = Buffer.allocUnsafe(Math.min(65536, Math.max(1, expectedSize + 1)))
  let totalRead = 0
  while (totalRead <= expectedSize) {
    const remainingPlusOne = (expectedSize + 1) - totalRead
    const toRead = Math.min(chunk.length, remainingPlusOne)
    const n = fs.readSync(fd, chunk, 0, toRead, null)
    if (n === 0) break
    totalRead += n
    if (totalRead > expectedSize) {
      return { ok: false }
    }
    hash.update(chunk.subarray(0, n))
  }
  if (totalRead !== expectedSize) {
    return { ok: false }
  }
  return { ok: true, sha256: hash.digest('hex') }
}

function writeAllSync(fd, bytes) {
  let offset = 0
  while (offset < bytes.length) {
    const written = fs.writeSync(fd, bytes, offset, bytes.length - offset)
    if (written <= 0) {
      throw Object.assign(Error('Short write staging Windows launcher payload'), { code: 'EIO' })
    }
    offset += written
  }
}

function writeExclusiveStagedPayloadFile(file, bytes, { kind, onStaged }) {
  assertStagedPayloadSize(bytes.length)
  const expectedSha256 = createHash('sha256').update(bytes).digest('hex')
  const openFlags = fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW ?? 0)
  let fd = null
  let initialDevIno = null
  let wroteAll = false
  let stagedIdentity = null
  let created = false
  try {
    fd = fs.openSync(file, openFlags, 0o600)
    created = true
    // Capture (dev, ino) via fstatSync on the freshly created O_CREAT|O_EXCL fd
    // BEFORE writing so even a post-write fstatSync EIO still has an exact
    // identity for strict cleanup, and NEVER swallow fstatSync errors.
    const preStat = fs.fstatSync(fd, { bigint: true })
    if (!preStat || !preStat.isFile() || preStat.nlink !== 1n || preStat.size !== 0n) {
      throw Object.assign(Error('Failed to verify newly created staged Windows launcher payload'), { code: 'EIO' })
    }
    initialDevIno = Object.freeze({ dev: preStat.dev, ino: preStat.ino })
    writeAllSync(fd, bytes)
    wroteAll = true
    const st = fs.fstatSync(fd, { bigint: true })
    if (!st || !st.isFile() || st.nlink !== 1n ||
        st.dev !== initialDevIno.dev || st.ino !== initialDevIno.ino ||
        st.size !== BigInt(bytes.length)) {
      throw Object.assign(Error('Failed to verify staged Windows launcher payload identity'), { code: 'EIO' })
    }
    stagedIdentity = Object.freeze({
      dev: st.dev,
      ino: st.ino,
      size: st.size,
      sha256: expectedSha256,
    })
    const closingFd = fd
    fd = null
    fs.closeSync(closingFd)
    assertNoReparse(file)
  } catch (err) {
    let cleanupIdentity = stagedIdentity
    if (fd !== null) {
      if (!cleanupIdentity) {
        try {
          const partialStat = fs.fstatSync(fd, { bigint: true })
          if (partialStat && partialStat.isFile() && partialStat.nlink === 1n &&
              partialStat.size >= 0n && partialStat.size <= BigInt(bytes.length)) {
            const partialSha256 = partialStat.size === BigInt(bytes.length)
              ? expectedSha256
              : createHash('sha256').update(bytes.subarray(0, Number(partialStat.size))).digest('hex')
            cleanupIdentity = Object.freeze({
              dev: partialStat.dev,
              ino: partialStat.ino,
              size: partialStat.size,
              sha256: partialSha256,
            })
          }
        } catch {}
      }
      if (!cleanupIdentity && wroteAll && initialDevIno) {
        cleanupIdentity = Object.freeze({
          dev: initialDevIno.dev,
          ino: initialDevIno.ino,
          size: BigInt(bytes.length),
          sha256: expectedSha256,
        })
      }
      const closingFd = fd
      fd = null
      try { fs.closeSync(closingFd) } catch {}
    }
    // NEVER perform an unchecked pathname unlink in staging error cleanup:
    // remove ONLY via strict (dev, ino, size, sha256) identity verification so
    // an independently created replacement file can never be deleted.
    if (created && cleanupIdentity) {
      const outcome = cleanupStagedPayloadFile(file, cleanupIdentity, { kind })
      if (outcome.status === 'retry') {
        retainPendingStagedPayloadCleanup(file, cleanupIdentity, kind)
      }
    }
    throw err
  }
  const identity = recordStagedPayloadIdentity(file, stagedIdentity)
  if (!identity) {
    throw Object.assign(Error('Failed to record staged Windows launcher payload identity'), { code: 'EIO' })
  }
  onStaged?.(file, identity)
  return file
}

export function cleanupStagedPayloadFile(payloadFile, expectedIdentity, { kind } = {}) {
  const validPath = kind === 'outer'
    ? isStagedOuterPayloadPath(payloadFile)
    : kind === 'inner'
      ? isStagedInnerPayloadPath(payloadFile)
      : kind === 'cancel'
        ? isStagedCancelSignalPath(payloadFile)
        : (isStagedOuterPayloadPath(payloadFile) || isStagedInnerPayloadPath(payloadFile) || isStagedCancelSignalPath(payloadFile))
  if (!validPath) return { status: 'mismatch', removed: false }
  if (!isValidStagedIdentity(expectedIdentity)) return { status: 'mismatch', removed: false }

  let pre
  try {
    pre = fs.lstatSync(payloadFile, { throwIfNoEntry: false, bigint: true })
  } catch (err) {
    if (err?.code === 'ENOENT') {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'missing', removed: false }
    }
    if (err?.code === 'ELOOP' || err?.code === 'ENOTDIR') {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'mismatch', removed: false }
    }
    return { status: 'retry', removed: false, error: err }
  }
  if (!pre) {
    forgetStagedPayloadIdentity(payloadFile)
    return { status: 'missing', removed: false }
  }
  if (pre.isSymbolicLink() || !pre.isFile() || pre.nlink !== 1n ||
      pre.dev !== expectedIdentity.dev || pre.ino !== expectedIdentity.ino || pre.size !== expectedIdentity.size) {
    forgetStagedPayloadIdentity(payloadFile)
    return { status: 'mismatch', removed: false }
  }

  let fd = null
  let verified = false
  try {
    fd = openNoFollow(payloadFile, fs.constants.O_RDONLY)
    const st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile() || st.nlink !== 1n ||
        st.dev !== expectedIdentity.dev || st.ino !== expectedIdentity.ino || st.size !== expectedIdentity.size) {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'mismatch', removed: false }
    }
    const readResult = hashExactBoundedFd(fd, expectedIdentity.size)
    if (!readResult.ok || readResult.sha256 !== expectedIdentity.sha256) {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'mismatch', removed: false }
    }
    // Re-verify pathname binding while STILL holding the pinned fd open so
    // an atomic swap during the read cannot cause unlinking a replacement.
    const post = fs.lstatSync(payloadFile, { throwIfNoEntry: false, bigint: true })
    if (!post) {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'missing', removed: false }
    }
    if (post.isSymbolicLink() || !post.isFile() || post.nlink !== 1n ||
        post.dev !== st.dev || post.ino !== st.ino || post.size !== st.size) {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'mismatch', removed: false }
    }
    verified = true
    if (process.platform !== 'win32') {
      // Unlink while fd is STILL open on POSIX so the inode cannot be freed or
      // recycled between content verification and unlink.
      fs.unlinkSync(payloadFile)
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'deleted', removed: true }
    }
  } catch (err) {
    if (err?.code === 'ENOENT') {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'missing', removed: false }
    }
    if (err?.code === 'ELOOP' || err?.code === 'WORKFLOW_STORAGE_UNSAFE_FILE' ||
        err?.code === 'EISDIR' || err?.code === 'ENOTDIR') {
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'mismatch', removed: false }
    }
    return { status: 'retry', removed: false, error: err }
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd) } catch {}
    }
  }

  if (verified && process.platform === 'win32') {
    try {
      const postClose = fs.lstatSync(payloadFile, { throwIfNoEntry: false, bigint: true })
      if (!postClose) {
        forgetStagedPayloadIdentity(payloadFile)
        return { status: 'missing', removed: false }
      }
      if (postClose.isSymbolicLink() || !postClose.isFile() || postClose.nlink !== 1n ||
          postClose.dev !== expectedIdentity.dev || postClose.ino !== expectedIdentity.ino || postClose.size !== expectedIdentity.size) {
        forgetStagedPayloadIdentity(payloadFile)
        return { status: 'mismatch', removed: false }
      }
      fs.unlinkSync(payloadFile)
      forgetStagedPayloadIdentity(payloadFile)
      return { status: 'deleted', removed: true }
    } catch (err) {
      if (err?.code === 'ENOENT') {
        forgetStagedPayloadIdentity(payloadFile)
        return { status: 'missing', removed: false }
      }
      if (err?.code === 'ELOOP' || err?.code === 'ENOTDIR') {
        forgetStagedPayloadIdentity(payloadFile)
        return { status: 'mismatch', removed: false }
      }
      return { status: 'retry', removed: false, error: err }
    }
  }
  forgetStagedPayloadIdentity(payloadFile)
  return { status: 'mismatch', removed: false }
}

export function writeLauncherPayloadFile({ stateDirectory, content, extension = 'bin', onStaged }) {
  if (extension !== 'bin' && extension !== 'json') throw Error('Unsupported launcher payload extension')
  let bytes
  if (Buffer.isBuffer(content)) {
    assertStagedPayloadSize(content.length)
    bytes = content
  } else {
    const raw = String(content)
    assertStagedPayloadSize(Buffer.byteLength(raw, 'utf8'))
    bytes = Buffer.from(raw, 'utf8')
  }
  retryPendingStagedPayloadCleanups()
  const cache = ensureLauncherCache(stateDirectory)
  const file = path.join(cache, 'payload-' + randomUUID() + '.' + extension)
  return writeExclusiveStagedPayloadFile(file, bytes, { kind: 'inner', onStaged })
}

export function isStagedOuterPayloadPath(payloadFile) {
  if (typeof payloadFile !== 'string' || !payloadFile) return false
  const resolved = path.resolve(payloadFile)
  return path.basename(path.dirname(resolved)) === '.unitflow-launcher-cache' &&
    OUTER_PAYLOAD_BASENAME.test(path.basename(resolved))
}

export function isStagedInnerPayloadPath(payloadFile, extension) {
  if (typeof payloadFile !== 'string' || !payloadFile) return false
  const resolved = path.resolve(payloadFile)
  if (path.basename(path.dirname(resolved)) !== '.unitflow-launcher-cache') return false
  const base = path.basename(resolved)
  if (extension === 'bin') return INNER_BIN_BASENAME.test(base)
  if (extension === 'json') return INNER_PS_BASENAME.test(base)
  return INNER_BIN_BASENAME.test(base) || INNER_PS_BASENAME.test(base)
}

export function isValidCancelNonce(nonce) {
  return typeof nonce === 'string' && CANCEL_NONCE_HEX.test(nonce)
}

export function isStagedCancelSignalPath(cancelFile, stateDirectory) {
  if (typeof cancelFile !== 'string' || !cancelFile) return false
  const resolved = path.resolve(cancelFile)
  const parent = path.dirname(resolved)
  if (path.basename(parent) !== '.unitflow-launcher-cache') return false
  if (!CANCEL_SIGNAL_BASENAME.test(path.basename(resolved))) return false
  if (typeof stateDirectory === 'string' && stateDirectory) {
    const expectedParent = path.resolve(stateDirectory, '.unitflow-launcher-cache')
    const equalPath = (a, b) => process.platform === 'win32'
      ? a.toLowerCase() === b.toLowerCase()
      : a === b
    if (!equalPath(parent, expectedParent)) {
      try {
        if (!equalPath(fs.realpathSync(parent), fs.realpathSync(expectedParent))) return false
      } catch {
        return false
      }
    }
  }
  return true
}

export function stageWindowsCancelSignal({ stateDirectory, cancelId, nonce, onStaged }) {
  if (typeof stateDirectory !== 'string' || !stateDirectory) {
    throw Error('Windows cancel signal requires a stateDirectory')
  }
  if (typeof cancelId !== 'string' || !STRICT_UUID_EXACT.test(cancelId)) {
    throw Error('Windows cancel signal requires a strict lowercase UUID')
  }
  if (!isValidCancelNonce(nonce)) {
    throw Error('Windows cancel signal requires a 64-char lowercase hex nonce')
  }
  retryPendingStagedPayloadCleanups()
  const cache = ensureLauncherCache(stateDirectory)
  const file = path.join(cache, 'cancel-' + cancelId + '.sig')
  return writeExclusiveStagedPayloadFile(file, Buffer.from(nonce, 'ascii'), { kind: 'cancel', onStaged })
}

export function isWindowsCancelSignalPresent(cancelFile, expectedNonce, stateDirectory) {
  if (!isValidCancelNonce(expectedNonce) || !isStagedCancelSignalPath(cancelFile, stateDirectory)) {
    return false
  }
  let pre
  try {
    pre = fs.lstatSync(cancelFile, { throwIfNoEntry: false, bigint: true })
  } catch {
    return false
  }
  if (!pre || pre.isSymbolicLink() || !pre.isFile() || pre.nlink !== 1n || pre.size !== 64n) {
    return false
  }
  let fd = null
  try {
    assertDirectoryChain(path.dirname(cancelFile))
    assertNoReparse(cancelFile)
    fd = openNoFollow(cancelFile, fs.constants.O_RDONLY)
    const st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile() || st.nlink !== 1n || st.dev !== pre.dev || st.ino !== pre.ino || st.size !== 64n) {
      return false
    }
    const raw = Buffer.allocUnsafe(64)
    let offset = 0
    while (offset < 64) {
      const n = fs.readSync(fd, raw, offset, 64 - offset, null)
      if (n <= 0) return false
      offset += n
    }
    const expected = Buffer.from(expectedNonce, 'ascii')
    return timingSafeEqual(raw, expected)
  } catch {
    return false
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd) } catch {}
    }
  }
}

export function stageWindowsOuterPayload(spec, argv, { onStaged } = {}) {
  if (!spec?.stateDirectory || pathContains(spec.workspace, spec.stateDirectory, 'win32'))
    throw Error('Windows ACL recovery requires private storage outside the workspace')
  if (!Array.isArray(argv) || !argv.length)
    throw Error('Windows launcher requires a non-empty command vector')
  const json = JSON.stringify({
    __unitflowStagedPayload: OUTER_PAYLOAD_MARKER,
    version: 1,
    spec,
    argv,
  })
  assertStagedPayloadSize(Buffer.byteLength(json, 'utf8'))
  const bytes = Buffer.from(json, 'utf8')
  retryPendingStagedPayloadCleanups()
  const cache = ensureLauncherCache(spec.stateDirectory)
  const file = path.join(cache, 'outer-payload-' + randomUUID() + '.json')
  return writeExclusiveStagedPayloadFile(file, bytes, { kind: 'outer', onStaged })
}

export function readWindowsOuterPayload(payloadFile, onValidated) {
  if (typeof payloadFile !== 'string' || !payloadFile) throw Error('Invalid outer launcher payload file')
  assertDirectoryChain(path.dirname(payloadFile))
  assertNoReparse(payloadFile)
  const pre = fs.lstatSync(payloadFile, { bigint: true })
  if (pre.isSymbolicLink() || !pre.isFile() || pre.nlink !== 1n) throw Error('Invalid outer launcher payload file')
  if (!isStagedOuterPayloadPath(payloadFile)) throw Error('Outer launcher payload file is not in launcher cache')
  const fd = openNoFollow(payloadFile, fs.constants.O_RDONLY)
  let raw, st, sha256
  try {
    st = fs.fstatSync(fd, { bigint: true })
    if (!st.isFile() || st.nlink !== 1n || st.dev !== pre.dev || st.ino !== pre.ino) {
      throw Error('Invalid outer launcher payload file')
    }
    const rawBuf = fs.readFileSync(fd)
    sha256 = createHash('sha256').update(rawBuf).digest('hex')
    raw = rawBuf.toString('utf8')
  } finally {
    fs.closeSync(fd)
  }
  const parsed = JSON.parse(raw)
  if (!parsed || typeof parsed !== 'object' ||
      parsed.__unitflowStagedPayload !== OUTER_PAYLOAD_MARKER ||
      parsed.version !== 1 || !parsed.spec || typeof parsed.spec !== 'object' ||
      !Array.isArray(parsed.argv) || !parsed.argv.length) {
    throw Error('Invalid outer launcher payload content')
  }
  const post = fs.lstatSync(payloadFile, { bigint: true })
  if (post.isSymbolicLink() || post.dev !== st.dev || post.ino !== st.ino) {
    throw Error('Outer launcher payload file changed during validation')
  }
  const identity = Object.freeze({ dev: st.dev, ino: st.ino, size: st.size, sha256 })
  onValidated?.(identity)
  return { policy: parsed.spec, argv: parsed.argv }
}

export function ensureCompiledLauncher({ sourcePath, stateDirectory, compiler, compile }) {
  const hash = createHash('sha256').update(fs.readFileSync(sourcePath)).digest('hex')
  const cache = ensureLauncherCache(stateDirectory)
  const exe = path.join(cache, hash + '.exe')
  if (!fs.existsSync(exe)) {
    const pending = path.join(cache, randomUUID() + '.exe')
    try {
      if (compile) {
        compile(compiler, sourcePath, pending)
      } else {
        const result = spawnSync(compiler, ['/nologo', '/target:exe', '/out:' + pending, sourcePath], {
          encoding: 'utf8', timeout: 30000, windowsHide: true,
        })
        if (result.status !== 0) {
          throw Error('WindowsLauncher compilation failed: ' + (result.error?.message || result.stderr?.trim() || result.stdout?.trim() || 'exit ' + result.status))
        }
      }
      try { fs.renameSync(pending, exe) }
      catch (error) { if (!fs.existsSync(exe)) throw error }
    } finally {
      try { fs.rmSync(pending, { force: true }) } catch {}
    }
  }
  assertNoReparse(exe)
  return exe
}

// Never invoke `-File windows.ps1`: default Windows clients set ExecutionPolicy
// to Restricted and refuse unsigned script files. Prefer direct native csc.exe
// compilation above, and use `-ExecutionPolicy Bypass -EncodedCommand` as the
// PowerShell fallback with explicit GPO / ConstrainedLanguageMode diagnostics.
// Pass staged paths strictly via child environment variables (immediately
// cleared before launching the workload) so the encoded bootstrap command is
// constant-size (< 2,048 UTF-16 code units) even for arbitrary long Unicode
// paths. NEVER delete the staged payload in PowerShell before full structural
// decoding; delegate staged file reading, full JSON + binary UFWL1BIN parsing,
// and identity-bound handle-pinned deletion (SetFileInformationByHandle with
// FileDispositionInfo) strictly to [UnitFlow.WindowsLauncher]::RunStagedPs($p).
export function buildPowerShellFallbackCommand(powershell, payloadFileB64, sourcePath, onEnv) {
  if (typeof payloadFileB64 !== 'string' || !payloadFileB64 || !/^[A-Za-z0-9+/=]+$/.test(payloadFileB64)) {
    throw Error('Invalid base64 launcher payload path')
  }
  const payloadPath = Buffer.from(payloadFileB64, 'base64').toString('utf8')
  if (!payloadPath || payloadPath.includes('\0')) throw Error('Invalid base64 launcher payload path')
  if (sourcePath !== undefined && (typeof sourcePath !== 'string' || !sourcePath || sourcePath.includes('\0'))) {
    throw Error('Invalid launcher source path')
  }
  const launchEnv = {
    UNITFLOW_WIN_PAYLOAD: payloadPath,
    ...(sourcePath ? { UNITFLOW_WIN_CS: sourcePath } : {}),
  }
  onEnv?.(launchEnv)
  const script = sourcePath ? [
    "$ErrorActionPreference='Stop';$f=[IO.File];",
    'trap{[Console]::Error.WriteLine("unitflow sandbox: $_");exit 125};',
    "if($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage'){throw 'GPO'};",
    '$p=$env:UNITFLOW_WIN_PAYLOAD;ri env:UNITFLOW_WIN_PAYLOAD;$s=$env:UNITFLOW_WIN_CS;ri env:UNITFLOW_WIN_CS;',
    "if($s -cnotmatch '[\\\\/]WindowsLauncher\\.cs\\z' -or ($f::GetAttributes($s) -band 1040)){throw 'Bad'};",
    'Add-Type ($f::ReadAllText($s));exit [UnitFlow.WindowsLauncher]::RunStagedPs($p)',
  ].join('') : [
    "$ErrorActionPreference='Stop';$f=[IO.File];",
    'trap{[Console]::Error.WriteLine("unitflow sandbox: $_");exit 125};',
    "if($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage'){throw 'GPO'};",
    '$p=$env:UNITFLOW_WIN_PAYLOAD;ri env:UNITFLOW_WIN_PAYLOAD;',
    "filter q($b){if($f::GetAttributes($_) -band $b){throw 1}};",
    "if($p -cnotmatch '[\\\\/]\\.unitflow-launcher-cache[\\\\/]payload-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\.json\\z'){throw 1};",
    '$p|q 1040;(Split-Path $p)|q 1024;$c=$f::ReadAllText($p)|ConvertFrom-Json;',
    "if($c.m -cne 'UFWL1PS' -or !$c.b -or $c.s -cnotmatch '[\\\\/]WindowsLauncher\\.cs\\z'){throw 1};",
    '$c.s|q 1040;Add-Type ($f::ReadAllText($c.s));exit [UnitFlow.WindowsLauncher]::RunStagedPs($p)',
  ].join('')
  const vec = [powershell, '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
    '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')]
  if (windowsCommandLine(vec).length >= 2048) {
    throw Error('Windows PowerShell fallback command exceeds 2048-character bound')
  }
  Object.defineProperty(vec, 'env', { value: launchEnv, enumerable: false })
  return vec
}

function lookupEnvCaseInsensitive(vars, names) {
  for (const name of names) {
    if (vars[name] !== undefined) return vars[name]
  }
  const lower = names.map(name => name.toLowerCase())
  for (const [key, value] of Object.entries(vars)) {
    if (value !== undefined && lower.includes(key.toLowerCase())) return value
  }
  return undefined
}

/**
 * Canonical Windows PowerShell executable resolver shared across confinement
 * probing (`platform/probe.mjs`), native Windows launcher fallback
 * (`platform/native/windows.mjs`), and host shell adapters (e.g.
 * `adapter/pi-operations.mjs`).
 *
 * Precedence:
 * 1. If `preferPwsh` is true (default): `pwsh.exe` in absolute `PATH` entries,
 *    then `%SystemRoot%\System32\pwsh.exe`.
 * 2. Inbox Windows PowerShell: `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`.
 * 3. `powershell.exe` in absolute `PATH` entries.
 * 4. Fallback to the inbox Windows PowerShell path if none exist.
 *
 * Relative `PATH` entries are ignored to prevent CWD binary hijacking.
 */
export function resolveWindowsPowerShell(env = process.env, {
  exists = file => { try { return fs.statSync(file).isFile() } catch { return false } },
  preferPwsh = true,
} = {}) {
  const vars = env ?? {}
  const systemRoot = lookupEnvCaseInsensitive(vars, ['SystemRoot', 'SYSTEMROOT', 'windir', 'WINDIR']) ?? 'C:\\Windows'
  const posix = systemRoot.startsWith('/')
  const api = posix ? path.posix : path.win32
  const delimiter = posix ? path.posix.delimiter : path.win32.delimiter
  const rawPath = String(lookupEnvCaseInsensitive(vars, ['PATH', 'Path', 'path']) ?? '')
  const pathEntries = rawPath
    .split(delimiter)
    .map(entry => entry.trim().replace(/^"|"$/g, ''))
    .filter(entry => entry && api.isAbsolute(entry))
  const system32 = api.join(systemRoot, 'System32')
  const inbox = api.join(system32, 'WindowsPowerShell', 'v1.0', 'powershell.exe')
  if (preferPwsh) {
    const pwshDirs = [...new Set([...pathEntries, system32])]
    const pwsh = pwshDirs.map(dir => api.join(dir, 'pwsh.exe')).find(candidate => exists(candidate))
    if (pwsh) return pwsh
  }
  if (exists(inbox)) return inbox
  const onPath = pathEntries.map(dir => api.join(dir, 'powershell.exe')).find(candidate => exists(candidate))
  return onPath ?? inbox
}

/**
 * Unwrap Windows package-manager shim stubs (Chocolatey `bin\<name>.exe` and
 * Scoop `shims\<name>.exe` + `<name>.shim`) to their real `.exe` target so
 * AppContainer/LPAC launches grant read access to the real binary's runtime
 * directory rather than only the shim directory. Pure filesystem inspection;
 * never executes any binary and never escapes the package manager root.
 */
export function resolveWindowsPackageShim(candidate) {
  if (typeof candidate !== 'string' || !candidate) return candidate
  const isPosix = candidate.startsWith('/')
  const api = isPosix ? path.posix : path.win32
  const containsPlatform = isPosix ? 'linux' : 'win32'
  if (api.extname(candidate).toLowerCase() !== '.exe') return candidate
  const dir = api.dirname(candidate)
  const base = api.basename(candidate)
  const dirName = api.basename(dir).toLowerCase()

  try {
    // 1) Scoop shim: <scoopRoot>\shims\<name>.exe with sibling <name>.shim
    if (dirName === 'shims') {
      const scoopRoot = api.dirname(dir)
      const realScoopRoot = fs.realpathSync(scoopRoot)
      const shimFile = api.join(dir, base.slice(0, -4) + '.shim')
      const shimStat = fs.lstatSync(shimFile, { throwIfNoEntry: false })
      if (shimStat && !shimStat.isSymbolicLink() && shimStat.isFile() && shimStat.size > 0 && shimStat.size <= 16384) {
        const text = fs.readFileSync(shimFile, 'utf8')
        const match = text.match(/^\s*path\s*=\s*(.+?)\s*$/im)
        if (match) {
          let rawTarget = match[1].trim()
          if ((rawTarget.startsWith('"') && rawTarget.endsWith('"')) || (rawTarget.startsWith("'") && rawTarget.endsWith("'"))) {
            rawTarget = rawTarget.slice(1, -1)
          }
          if (rawTarget && api.isAbsolute(rawTarget) && api.extname(rawTarget).toLowerCase() === '.exe') {
            const targetStat = fs.statSync(rawTarget, { throwIfNoEntry: false })
            if (targetStat?.isFile()) {
              const realTarget = fs.realpathSync(rawTarget)
              if (pathContains(realScoopRoot, realTarget, containsPlatform)) return realTarget
            }
          }
        }
      }
      return candidate
    }

    // 2) Chocolatey shim: <chocoRoot>\bin\<name>.exe -> <chocoRoot>\lib\...\<name>.exe
    const chocoRoot = api.dirname(dir)
    if (dirName === 'bin' && api.basename(chocoRoot).toLowerCase() === 'chocolatey') {
      const libDir = api.join(chocoRoot, 'lib')
      const libStat = fs.lstatSync(libDir, { throwIfNoEntry: false })
      if (!libStat || libStat.isSymbolicLink() || !libStat.isDirectory()) return candidate
      const realLibDir = fs.realpathSync(libDir)
      const baseLower = base.toLowerCase()

      const acceptChocoTarget = targetPath => {
        if (!targetPath || api.extname(targetPath).toLowerCase() !== '.exe') return null
        if (api.basename(targetPath).toLowerCase() !== baseLower) return null
        const st = fs.statSync(targetPath, { throwIfNoEntry: false })
        if (!st?.isFile()) return null
        const realTarget = fs.realpathSync(targetPath)
        if (!pathContains(realLibDir, realTarget, containsPlatform)) return null
        return realTarget
      }

      // 2a) Extract embedded relative (`..\lib\...\<name>.exe`, including Chocolatey
      //     ShimGen's double-backslash `..\\lib\...`), bare (`lib\...\<name>.exe`), or
      //     absolute (`<chocoRoot>\lib\...\<name>.exe`) target directly from shimgen stub,
      //     scanning both even and odd UTF-16LE byte alignments plus Latin-1.
      const candStat = fs.lstatSync(candidate, { throwIfNoEntry: false })
      if (candStat && !candStat.isSymbolicLink() && candStat.isFile() && candStat.size > 0 && candStat.size <= 2 * 1024 * 1024) {
        const buf = fs.readFileSync(candidate)
        const escapeRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
        const escapedBase = escapeRe(base)
        const relPattern = new RegExp('\\.\\.[\\\\/]+lib[\\\\/]+[^<>"|?*:;\\x00-\\x1f]+?[\\\\/]+' + escapedBase, 'gi')
        const bareLibPattern = new RegExp('(?<![A-Za-z0-9_.-])lib[\\\\/]+[^<>"|?*:;\\x00-\\x1f]+?[\\\\/]+' + escapedBase, 'gi')
        const absLibPatterns = [...new Set([libDir, realLibDir])].map(root => {
          const escapedRoot = escapeRe(root).replace(/\\\\|\//g, '[\\\\/]+')
          return new RegExp(escapedRoot + '[\\\\/]+[^<>"|?*:;\\x00-\\x1f]+?[\\\\/]+' + escapedBase, 'gi')
        })
        const decodedViews = [buf.toString('utf16le')]
        if (buf.length > 1) decodedViews.push(buf.subarray(1).toString('utf16le'))
        decodedViews.push(buf.toString('latin1'))
        for (const decoded of decodedViews) {
          for (const m of decoded.matchAll(relPattern)) {
            const normalizedRel = m[0].replace(/[\\/]+/g, api.sep)
            const resolved = api.resolve(dir, normalizedRel)
            const accepted = acceptChocoTarget(resolved)
            if (accepted) return accepted
          }
          for (const absPattern of absLibPatterns) {
            for (const m of decoded.matchAll(absPattern)) {
              const normalizedAbs = m[0].replace(/[\\/]+/g, api.sep)
              const accepted = acceptChocoTarget(normalizedAbs)
              if (accepted) return accepted
            }
          }
          for (const m of decoded.matchAll(bareLibPattern)) {
            const normalizedBare = m[0].replace(/[\\/]+/g, api.sep)
            const resolved = api.resolve(chocoRoot, normalizedBare)
            const accepted = acceptChocoTarget(resolved)
            if (accepted) return accepted
          }
        }
      }

      // 2b) Bounded non-symlink fallback scan under <chocoRoot>\lib (depth <= 4).
      //     Accept ONLY a strictly unique match after COMPLETE enumeration (never
      //     accept on truncated entry budget, depth truncation, symlink skip, or
      //     unreadable subdirectory error).
      const queue = [{ dir: realLibDir, depth: 0 }]
      const matches = new Set()
      let visited = 0
      const maxEntries = 2000
      let incomplete = false
      while (queue.length > 0 && !incomplete) {
        const current = queue.shift()
        let entries
        try {
          entries = fs.readdirSync(current.dir, { withFileTypes: true })
        } catch {
          incomplete = true
          break
        }
        entries.sort((a, b) => a.name.localeCompare(b.name))
        for (const entry of entries) {
          if (++visited > maxEntries) {
            incomplete = true
            break
          }
          if (entry.isSymbolicLink()) {
            incomplete = true
            break
          }
          const full = api.join(current.dir, entry.name)
          if (entry.isFile() && entry.name.toLowerCase() === baseLower) {
            const accepted = acceptChocoTarget(full)
            if (accepted) {
              matches.add(accepted)
              if (matches.size > 1) return candidate
            }
          } else if (entry.isDirectory()) {
            if (current.depth < 4) {
              queue.push({ dir: full, depth: current.depth + 1 })
            } else {
              incomplete = true
              break
            }
          }
        }
      }
      if (!incomplete && queue.length === 0 && matches.size === 1) return [...matches][0]
    }
  } catch {}
  return candidate
}

export function resolveWindowsLauncherCommand({ policy, program, commandLine, cwd, systemRoot,
  env,
  sourcePath = fileURLToPath(new URL('./WindowsLauncher.cs', import.meta.url)),
  findCompiler = findDotNetCompiler, compile, onPayloadFile, onEnv }) {
  const compiler = findCompiler(systemRoot)
  if (compiler) {
    const exe = ensureCompiledLauncher({ sourcePath, stateDirectory: policy.stateDirectory, compiler, compile })
    let stagedIdentity = null
    const payloadFile = writeLauncherPayloadFile({
      stateDirectory: policy.stateDirectory,
      content: encodeLauncherPayloadBuffer({ policy, program, commandLine, cwd }),
      extension: 'bin',
      onStaged: (_file, identity) => { stagedIdentity = identity },
    })
    onPayloadFile?.(payloadFile, stagedIdentity)
    return [exe, '--payload-file', payloadFile]
  }
  // WindowsLauncher.cs compiles against .NET Framework APIs via Add-Type, so
  // prefer Windows PowerShell 5.1 (powershell.exe) over .NET Core pwsh.exe.
  const powershell = resolveWindowsPowerShell({ ...(env ?? {}), SystemRoot: systemRoot }, { preferPwsh: false })
  let stagedIdentity = null
  const payloadFile = writeLauncherPayloadFile({
    stateDirectory: policy.stateDirectory,
    content: JSON.stringify({
      m: INNER_PS_MAGIC,
      s: sourcePath,
      policy, program, commandLine, cwd, sourcePath,
      b: encodeLauncherPayload({ policy, program, commandLine, cwd }),
    }),
    extension: 'json',
    onStaged: (_file, identity) => { stagedIdentity = identity },
  })
  onPayloadFile?.(payloadFile, stagedIdentity)
  return buildPowerShellFallbackCommand(powershell, Buffer.from(payloadFile, 'utf8').toString('base64'), sourcePath, onEnv)
}

export async function runStagedWindowsLauncher({
  launchVector,
  env,
  payloadFile = null,
  payloadIdentity,
  spawn = spawnProcess,
  retryAttempts = DEFAULT_CLEANUP_RETRY_ATTEMPTS,
  retryDelayMs = DEFAULT_CLEANUP_RETRY_DELAY_MS,
}) {
  retryPendingStagedPayloadCleanups({ exclude: payloadFile })
  let launched = false
  let exitCode = 125
  try {
    const child = spawn(launchVector, { env, stdio: 'inherit' })
    exitCode = await new Promise((resolve, reject) => {
      child.once('spawn', () => { launched = true })
      child.once('error', reject)
      child.once('close', code => {
        launched = true
        resolve(code ?? 125)
      })
    })
    return exitCode
  } finally {
    if (payloadFile) {
      const identity = payloadIdentity === undefined ? getStagedPayloadIdentity(payloadFile) : payloadIdentity
      // If the native launcher actually launched and exited 0, it already
      // consumed the staged payload via SetFileInformationByHandle. Otherwise
      // (spawn threw before launch, or launcher exited non-zero before
      // consuming — e.g. PowerShell GPO), remove ONLY if O_RDONLY | O_NOFOLLOW
      // proves regular file, nlink === 1n, matching (dev, ino, size), AND exact
      // SHA-256 content match so a replacement file can never be deleted!
      // On transient EBUSY/EPERM/EACCES, perform bounded retries and retain the
      // verified identity in pendingCleanupPayloads if still busy so a later
      // retryPendingStagedPayloadCleanups() or exit hook can clean it up.
      if (!launched || exitCode !== 0) {
        await cleanupStagedPayloadWithRetry(payloadFile, identity, {
          kind: 'inner',
          retryAttempts,
          retryDelayMs,
        })
      } else {
        forgetStagedPayloadIdentity(payloadFile)
      }
    }
    retryPendingStagedPayloadCleanups({ exclude: payloadFile })
  }
}

async function main() {
  const rawArgs = process.argv.slice(2)
  const rawCancelFile = process.env.UNITFLOW_WIN_CANCEL_FILE
  const rawCancelNonce = process.env.UNITFLOW_WIN_CANCEL_NONCE
  let outerPayloadFile = null
  let outerPayloadOwned = false
  let outerPayloadIdentity = null
  let policy, argv
  try {
    if (rawArgs[0] === '--payload-file') {
      if (rawArgs.length !== 2 || !rawArgs[1]) throw Error('Expected --payload-file <path>')
      outerPayloadFile = rawArgs[1]
      ;({ policy, argv } = readWindowsOuterPayload(outerPayloadFile, identity => {
        outerPayloadOwned = true
        outerPayloadIdentity = identity ?? null
      }))
      if (outerPayloadOwned) {
        const outcome = await cleanupStagedPayloadWithRetry(outerPayloadFile, outerPayloadIdentity, { kind: 'outer' })
        if (outcome.status !== 'retry') outerPayloadOwned = false
      }
    } else {
      const [encoded, ...rest] = rawArgs
      policy = JSON.parse(encoded)
      argv = rest
    }
    if (!policy.stateDirectory || pathContains(policy.workspace, policy.stateDirectory, 'win32'))
      throw Error('Windows ACL recovery requires private storage outside the workspace')
    if (policy.absentDirectories?.length)
      throw Object.assign(Error('Windows ACL sandbox cannot protect absent declared private directories: ' + policy.absentDirectories.join(', ')), {
        code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE',
      })
    assertDirectoryChain(policy.stateDirectory)
    const cancelChannel = (isValidCancelNonce(rawCancelNonce) && isStagedCancelSignalPath(rawCancelFile, policy.stateDirectory))
      ? { file: path.resolve(rawCancelFile), nonce: rawCancelNonce }
      : null
    if (cancelChannel && isWindowsCancelSignalPresent(cancelChannel.file, cancelChannel.nonce, policy.stateDirectory)) {
      process.exitCode = 0
      return
    }
    if (!policy.privateRoots.includes(policy.stateDirectory)) policy.privateRoots.push(policy.stateDirectory)
    const env = terminalEnvironment(process.env, policy.credentialEnvironment)
    const system = path.join(env.SystemRoot, 'System32')
    const roots = [system, ...(env.PATH ?? '').split(';').filter(p => path.isAbsolute(p))]
    const names = path.extname(argv[0]) ? [argv[0]] : [argv[0] + '.exe']
    const candidate = names.flatMap(name => path.isAbsolute(name) ? [name] : roots.map(dir => path.join(dir, name)))
      .find(p => fs.statSync(p, { throwIfNoEntry: false })?.isFile())
    if (!candidate || path.extname(candidate).toLowerCase() !== '.exe') throw Error('Windows executable unavailable')
    const program = fs.realpathSync(resolveWindowsPackageShim(candidate))
    validateWorkspaceLinks(policy.workspace, policy.privateRoots)
    const configuredReads = [...(policy.readPaths ?? []), ...(policy.executablePath ? [policy.executablePath] : [])]
    const reads = new Set(configuredReads.map(p => fs.realpathSync(p)))
    const runtime = path.dirname(program)
    if ((policy.tier === 'appcontainer-lpac-job' || policy.tier === 'restricted-token-acl-job') && !pathContains(system, runtime) && !pathContains(policy.workspace, runtime)) {
      if (policy.privateRoots.some(root => pathContains(runtime, root))) throw Error('Executable runtime overlaps private paths')
      reads.add(runtime)
    }
    if ([program, ...reads].some(p => policy.privateRoots.some(root => pathContains(root, p))))
      throw Error('Executable or read grant is private')
    policy.readPaths = [...reads].filter(p => !pathContains(policy.workspace, p))
    let payloadFile = null
    let payloadIdentity = null
    let launchEnv = {}
    let handedOff = false
    try {
      const commandLine = windowsCommandLine([program, ...argv.slice(1)])
      if (commandLine.length > WINDOWS_MAX_COMMAND_LINE) {
        throw Object.assign(
          Error('WINDOWS_COMMAND_TOO_LONG: Windows command exceeds 32,766-character CreateProcessW text limit (32,767 including terminating NUL)'),
          { code: 'WINDOWS_COMMAND_TOO_LONG' },
        )
      }
      const launchVector = resolveWindowsLauncherCommand({
        policy, program, commandLine,
        cwd: process.cwd(), systemRoot: env.SystemRoot, env,
        onPayloadFile: (file, identity) => { payloadFile = file; payloadIdentity = identity ?? null },
        onEnv: extra => { launchEnv = { ...launchEnv, ...extra } },
      })
      handedOff = true
      const childEnv = {
        ...env,
        ...launchEnv,
        ...(cancelChannel ? {
          UNITFLOW_WIN_CANCEL_FILE: cancelChannel.file,
          UNITFLOW_WIN_CANCEL_NONCE: cancelChannel.nonce,
        } : {}),
      }
      if (policy.tier === 'appcontainer-lpac-job') {
        if (childEnv.DOTNET_EnableDiagnostics === undefined) childEnv.DOTNET_EnableDiagnostics = '0'
        if (childEnv.COMPlus_EnableDiagnostics === undefined) childEnv.COMPlus_EnableDiagnostics = '0'
        if (childEnv.POWERSHELL_TELEMETRY_OPTOUT === undefined) childEnv.POWERSHELL_TELEMETRY_OPTOUT = '1'
        if (childEnv.POWERSHELL_UPDATECHECK === undefined) childEnv.POWERSHELL_UPDATECHECK = 'Off'
      }
      process.exitCode = await runStagedWindowsLauncher({
        launchVector,
        env: childEnv,
        payloadFile,
        payloadIdentity,
      })
    } finally {
      if (!handedOff && payloadFile) {
        await cleanupStagedPayloadWithRetry(payloadFile, payloadIdentity, { kind: 'inner' })
      }
    }
  } finally {
    if (outerPayloadOwned && outerPayloadFile) {
      await cleanupStagedPayloadWithRetry(outerPayloadFile, outerPayloadIdentity, { kind: 'outer' })
    }
  }
}

if (process.argv[1] && path.relative(process.argv[1], fileURLToPath(import.meta.url)) === '') {
  main().catch(error => { console.error('unitflow sandbox:', error.message); process.exitCode = 125 })
}
