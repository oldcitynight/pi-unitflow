// SPDX-License-Identifier: GPL-3.0-only
import { unitSnapshotCodec, unitWitnessCodec } from 'unitflow-core/engine/unit-storage.mjs'
import { openNoFollow, syncDirectory as sync, atomicRename } from '../platform/fs.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { digest, copy, GraphError } from 'unitflow-core/graph'
import {
  acquireBlobsTxLeaseForLedger,
  acquireFileLease,
  assertBlobsTxEpochClean,
  beginBlobsTxEpoch,
  blobsTxEpochEquals,
  checkActiveLedgerBlobsLock,
  createPendingLeaseRegistry,
  endBlobsTxEpoch,
  FileGraphStore,
  getActiveLedgerBlobsLockState,
  isFileLeaseHeldByLiveOwner,
  markBlobsTxEpochRollbackFailed,
  readBlobsTxEpoch,
  rollbackStrandedBeginEpoch,
} from '../platform/store.mjs'
import { directoryBinding, legacyDirectoryBindings, legacyWitnessBindings, witnessBinding } from './workflow-io.mjs'

const fail = (code, presence) => { const error = new GraphError(code); error.presence = presence; throw error }
const RETRYABLE_WITNESS_BUSY = new Set(['CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL', 'DIRECT_EXECUTION_LEASE_HELD'])
const TRANSIENT_IO_ERROR_CODES = new Set([
  'EIO',
  'EBUSY',
  'EMFILE',
  'ENFILE',
  'EACCES',
  'EPERM',
  'ENOMEM',
  'ETXTBSY',
  'ESTALE',
  'EAGAIN',
  'EWOULDBLOCK',
  'ENOSPC',
  'EROFS',
  'ETIMEDOUT',
  'EINTR',
  'EREMOTEIO',
  'ENETDOWN',
  'ENETUNREACH',
  'EHOSTDOWN',
  'EHOSTUNREACH',
  'ENODEV',
  'ENXIO',
])
const TRANSIENT_SQLITE_PRIMARY_CODES = new Set([3, 5, 6, 7, 8, 9, 10, 13, 14, 15])
function isTransientIoError(error) {
  if (!error) return false
  if (typeof error.code === 'string' && TRANSIENT_IO_ERROR_CODES.has(error.code)) return true
  if (error.code === 'ERR_SQLITE_ERROR' && Number.isInteger(error.errcode)) {
    return TRANSIENT_SQLITE_PRIMARY_CODES.has(error.errcode & 0xff)
  }
  return false
}
const WITNESS_FINALIZE_WAIT_MS = 5000
const SHA256_HEX = /^[a-f0-9]{64}$/
const seal = value => ({ ...value, checksum: digest(value) })

const isLegacyWitnessCandidateMatch = (value, expected) => {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  if (typeof value.checksum !== 'string' || !SHA256_HEX.test(value.checksum) || value.checksum !== expected) return false
  return true
}

// Always digest the full canonical document structure (including key presence and
// exact values of any optional `checksum` field) so two distinct representations
// can never produce the same witness digest during PREPARED or COMMITTED checks.
const documentChecksum = value => {
  if (!value || typeof value !== 'object') return null
  return digest(value)
}

const isInspectionResult = value =>
  Boolean(value && typeof value === 'object' && value.presence && typeof value.presence.state === 'string')

const graphRevOf = w => (Number.isSafeInteger(w?.committed?.revision) ? w.committed.revision : 0)
const phaseRankOf = w => (w?.phase === 'COMMITTED' ? 1 : 0)
const committedSemanticKey = w => (
  w?.committed
    ? `${documentChecksum(w.committed)}:${Object.hasOwn(w.committed, 'checksum') ? '1' : '0'}`
    : null
)
const witnessProvesLiveState = (w, state) => {
  if (!w || !state) return false
  if (w.phase === 'COMMITTED' && w.committed) {
    return documentChecksum(state) === documentChecksum(w.committed)
      && Object.hasOwn(state, 'checksum') === Object.hasOwn(w.committed, 'checksum')
  }
  if (w.phase === 'PREPARED') {
    return documentChecksum(state) === w.candidateChecksum
  }
  return false
}

/** The extension's independent commit witness survives loss of its graph file.
 * The base supplies the same generic CAS store for both durable documents.
 * A PREPARED receipt is uncertainty, never proof that no graph existed.
 */
export class TrackedGraphStore {
  #verifiedWitnessState = null
  #pathApi = path
  #platform = process.platform
  #realpath = undefined
  #readdir = undefined
  #factory = null
  #ledgerFileName = 'dynamic-context.json'
  #witnessCodec = null
  #witnessValidator = null
  #witnessUpdateValidator = null
  #witnessFactoryConfig = null
  #primaryWitnessStore = null
  #legacyWitnessCache = new Map()
  #legacyWitnessesRetired = false
  #pendingLeases = null

  constructor(options, factory = config => new FileGraphStore(config)) {
    const platform = options.platform ?? process.platform
    const pathApi = platform === 'win32' ? path.win32 : path
    this.#pathApi = pathApi
    this.#platform = platform
    this.#realpath = options.realpath
    this.#readdir = options.readdir
    this.#factory = factory
    this.#pendingLeases = options.pendingLeaseReleases ?? createPendingLeaseRegistry()
    const rawCodec = options.codec === undefined ? unitSnapshotCodec : options.codec
    const witnessCodec = rawCodec
      ? (rawCodec === unitSnapshotCodec
        ? unitWitnessCodec
        : {
            encode(value) { return value?.committed ? { ...value, committed: rawCodec.encode(value.committed) } : value },
            decode(value) { return value?.committed ? { ...value, committed: rawCodec.decode(value.committed) } : value },
          })
      : null
    this.codec = rawCodec ?? null
    this.#witnessCodec = witnessCodec ?? null
    const requestedFileName = options.fileName ?? 'dynamic-context.json'
    this.raw = factory({
      ...options,
      isWitness: false,
      ledgerFileName: requestedFileName,
      codec: rawCodec ?? undefined,
      reuseValidatedReads: true,
      pendingLeaseReleases: this.#pendingLeases,
    })
    for (const key of ['file', 'directory', 'projectRoot']) this[key] = this.raw[key]
    this.validate = options.validator; this.checkUpdate = options.updateValidator
    this.binding = witnessBinding(this.projectRoot, this.directory, this.file, platform)
    this.legacyBindings = legacyWitnessBindings(this.projectRoot, this.directory, this.file, platform, {
      realpath: options.realpath,
      readdir: options.readdir,
    })
    const acceptedBindings = new Set([this.binding, ...this.legacyBindings])
    const ledgerFileName = options.fileName ?? pathApi.basename(this.file)
    this.#ledgerFileName = ledgerFileName
    this.#witnessValidator = value => {
      if (!value || !Number.isSafeInteger(value.revision) || value.revision < 1 || !acceptedBindings.has(value.binding)
          || !['PREPARED', 'COMMITTED'].includes(value.phase)) fail('GRAPH_WITNESS_INVALID')
      if (value.digestVersion !== undefined && value.digestVersion !== 2) fail('GRAPH_WITNESS_INVALID')
      const { checksum, ...body } = value
      if (checksum !== digest(body) || !SHA256_HEX.test(value.candidateChecksum)) fail('GRAPH_WITNESS_INVALID')
      if (value.committed && value.committed !== this.#verifiedWitnessState) this.validate(value.committed)
      if (value.phase === 'COMMITTED') {
        const exactMatch = documentChecksum(value.committed) === value.candidateChecksum
        // Pre-v2 witnesses (without digestVersion: 2) recorded `committed.checksum` for both
        // UnitFlow snapshots and generic v1 documents. Outer seal verification above guarantees
        // `value.committed` is untampered; inspect() still checks full `digest(state) === digest(committed)`.
        const legacyMatch = value.digestVersion === undefined
          && isLegacyWitnessCandidateMatch(value.committed, value.candidateChecksum)
        if (!exactMatch && !legacyMatch) fail('GRAPH_WITNESS_INVALID')
      }
    }
    this.#witnessUpdateValidator = (before, after) => {
      if (after.revision !== (before?.revision ?? 0) + 1) fail('GRAPH_WITNESS_REVISION')
    }
    this.readOnly = Boolean(options.readOnly || this.raw.readOnly || this.raw.db?.readOnly)
    this.#witnessFactoryConfig = {
      projectRoot: this.projectRoot,
      directory: pathApi.join(this.projectRoot, '.pi', 'workflow-witnesses-v1', this.binding),
      workflowDirectory: this.directory,
      platform,
      fileName: 'witness.json',
      ledgerFileName,
      isWitness: true,
      readOnly: this.readOnly,
      codec: witnessCodec ?? undefined,
      reuseValidatedReads: true,
      validator: this.#witnessValidator,
      updateValidator: this.#witnessUpdateValidator,
      pendingLeaseReleases: this.#pendingLeases,
    }
    if (this.readOnly) {
      try {
        this.#primaryWitnessStore = factory(this.#witnessFactoryConfig)
        this.witness = this.#primaryWitnessStore
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error
        this.#primaryWitnessStore = null
        this.witness = {
          readOnly: true,
          directory: this.#witnessFactoryConfig.directory,
          file: pathApi.join(this.#witnessFactoryConfig.directory, 'witness.json'),
          read: () => this.#readPrimaryWitness(),
          compareAndSwap: () => fail('WORKFLOW_STORAGE_READ_ONLY'),
          compareAndSwapPrepared: () => fail('WORKFLOW_STORAGE_READ_ONLY'),
        }
      }
    } else {
      this.#primaryWitnessStore = factory(this.#witnessFactoryConfig)
      this.witness = this.#primaryWitnessStore
    }
  }
  #readPrimaryWitness() {
    if (!this.#primaryWitnessStore) {
      if (!this.readOnly) return null
      try {
        this.#primaryWitnessStore = this.#factory(this.#witnessFactoryConfig)
        this.witness = this.#primaryWitnessStore
      } catch (error) {
        if (error?.code === 'ENOENT') return null
        throw error
      }
    }
    return this.#primaryWitnessStore.read()
  }
  #getLegacyWitnessStore(legacyBinding) {
    let store = this.#legacyWitnessCache.get(legacyBinding)
    if (!store) {
      const legacyDir = this.#pathApi.join(this.projectRoot, '.pi', 'workflow-witnesses-v1', legacyBinding)
      try {
        store = this.#factory({
          projectRoot: this.projectRoot,
          directory: legacyDir,
          workflowDirectory: this.directory,
          platform: this.#platform,
          fileName: 'witness.json',
          ledgerFileName: this.#ledgerFileName,
          isWitness: true,
          readOnly: true,
          codec: this.#witnessCodec ?? undefined,
          reuseValidatedReads: true,
          validator: this.#witnessValidator,
          updateValidator: this.#witnessUpdateValidator,
        })
        this.#legacyWitnessCache.set(legacyBinding, store)
      } catch (error) {
        if (error?.code === 'ENOENT') return null
        throw error
      }
    }
    return store
  }
  #readAllLegacyWitnesses() {
    if (this.raw.db || !this.legacyBindings.length) return []
    const validWitnesses = []
    for (const legacyBinding of this.legacyBindings) {
      if (legacyBinding === this.binding) continue
      const store = this.#getLegacyWitnessStore(legacyBinding)
      if (!store) continue
      let found
      try {
        found = store.read()
      } catch (error) {
        if (error?.code === 'ENOENT') {
          this.#legacyWitnessCache.delete(legacyBinding)
          continue
        }
        throw error
      }
      if (found) validWitnesses.push(found)
    }
    return validWitnesses
  }
  #readAllWitnesses() {
    const primary = this.#readPrimaryWitness()
    const legacy = this.#readAllLegacyWitnesses()
    return { primary, legacy }
  }
  #selectBestWitness(primary, legacyWitnesses, state = null) {
    const allWitnesses = []
    if (primary) allWitnesses.push(primary)
    if (Array.isArray(legacyWitnesses)) {
      for (const w of legacyWitnesses) {
        if (w) allWitnesses.push(w)
      }
    }
    if (allWitnesses.length === 0) return null

    let maxGraphRev = -1
    for (const w of allWitnesses) {
      const r = graphRevOf(w)
      if (r > maxGraphRev) maxGraphRev = r
    }
    const atMaxGraphRev = allWitnesses.filter(w => graphRevOf(w) === maxGraphRev)

    // Scan-order-independent conflict check: if valid witnesses at maxGraphRev
    // disagree on their semantic committed snapshot digest, ALWAYS fail closed.
    const committedDigests = new Set()
    for (const w of atMaxGraphRev) {
      const key = committedSemanticKey(w)
      if (key !== null) committedDigests.add(key)
    }
    if (committedDigests.size > 1) {
      fail('GRAPH_WITNESS_CONFLICT', {
        state: 'GRAPH_WITNESS_CONFLICT',
        previouslyCommitted: true,
      })
    }

    // If live `state` matches a PREPARED witness at maxGraphRev while NO COMMITTED
    // witness at maxGraphRev matches `state` (e.g. legacy PREPARED for rev+1 alongside
    // stale canonical COMMITTED at rev), prefer the PREPARED witness proving `state`!
    if (state) {
      const hasCommittedMatch = atMaxGraphRev.some(
        w => w.phase === 'COMMITTED' && witnessProvesLiveState(w, state),
      )
      if (!hasCommittedMatch) {
        const preparedMatches = atMaxGraphRev.filter(
          w => w.phase === 'PREPARED' && witnessProvesLiveState(w, state),
        )
        if (preparedMatches.length > 0) {
          const primaryPrepared = preparedMatches.find(w => w.binding === this.binding)
          if (primaryPrepared) return primaryPrepared
          let bestPrep = preparedMatches[0]
          for (const w of preparedMatches) {
            if (w.revision > bestPrep.revision) bestPrep = w
          }
          return bestPrep
        }
      }
    }

    // If canonical `primary` is at maxGraphRev and COMMITTED and all witnesses at
    // maxGraphRev are COMMITTED (with matching committed snapshot already verified
    // above), prefer canonical `primary`.
    if (
      primary
      && graphRevOf(primary) === maxGraphRev
      && primary.phase === 'COMMITTED'
      && atMaxGraphRev.every(w => w.phase === 'COMMITTED')
    ) {
      return primary
    }

    let best = null
    for (const w of atMaxGraphRev) {
      if (!best) {
        best = w
        continue
      }
      const rDiff = w.revision - best.revision
      if (
        rDiff > 0
        || (rDiff === 0 && phaseRankOf(w) > phaseRankOf(best))
        || (rDiff === 0 && phaseRankOf(w) === phaseRankOf(best) && w.binding === this.binding && best.binding !== this.binding)
      ) {
        best = w
      }
    }
    const atBestRank = atMaxGraphRev.filter(
      w => w.revision === best.revision && phaseRankOf(w) === phaseRankOf(best),
    )
    const candidateDigests = new Set(atBestRank.map(w => w.candidateChecksum))
    if (candidateDigests.size > 1) {
      fail('GRAPH_WITNESS_CONFLICT', {
        state: 'GRAPH_WITNESS_CONFLICT',
        previouslyCommitted: Boolean(best.committed),
      })
    }
    return best
  }
  #isStaleWitnessDowngrade(witness, state) {
    if (!witness) return false
    if (!state || !witness.committed) return false
    if (!Number.isSafeInteger(state.revision) || !Number.isSafeInteger(witness.committed.revision)) return false
    if (witness.committed.revision >= state.revision) return false
    // Permit genuine PREPARED reconciliation when candidateChecksum matches live state.
    if (witness.phase === 'PREPARED' && documentChecksum(state) === witness.candidateChecksum) return false
    return true
  }
  #canSafelyRetireLegacyWitness(canonicalWitness, legacyWitness, liveState) {
    if (!canonicalWitness || canonicalWitness.binding !== this.binding || canonicalWitness.phase !== 'COMMITTED' || !canonicalWitness.committed) {
      return false
    }
    if (liveState && !witnessProvesLiveState(canonicalWitness, liveState)) {
      return false
    }
    if (!legacyWitness) return true
    // NEVER delete a legacy witness that proves the current live graph.
    if (liveState && witnessProvesLiveState(legacyWitness, liveState)) {
      return false
    }
    const canonicalRev = graphRevOf(canonicalWitness)
    const legacyRev = graphRevOf(legacyWitness)
    // NEVER delete a legacy witness whose revision is higher than canonical.
    if (legacyRev > canonicalRev) return false
    if (legacyRev === canonicalRev) {
      // NEVER delete a PREPARED or conflicting legacy witness at equal revision.
      if (legacyWitness.phase !== 'COMMITTED') return false
      if (committedSemanticKey(legacyWitness) !== committedSemanticKey(canonicalWitness)) return false
    }
    return true
  }
  #retireLegacyWitnesses(canonicalWitness = null, liveState = null) {
    if (this.raw.db || this.readOnly || this.raw.readOnly || this.witness?.readOnly || !this.legacyBindings.length) return
    if (
      !canonicalWitness
      || canonicalWitness.binding !== this.binding
      || canonicalWitness.phase !== 'COMMITTED'
      || !canonicalWitness.committed
    ) {
      return
    }
    if (liveState && !witnessProvesLiveState(canonicalWitness, liveState)) {
      return
    }
    const witnessRoot = this.#pathApi.join(this.projectRoot, '.pi', 'workflow-witnesses-v1')
    let anyRemoved = false
    let anyRetained = false
    for (const legacyBinding of this.legacyBindings) {
      if (legacyBinding === this.binding) continue
      const legacyDir = this.#pathApi.join(witnessRoot, legacyBinding)
      const legacyFile = this.#pathApi.join(legacyDir, 'witness.json')
      let st
      try {
        st = fs.lstatSync(legacyFile, { throwIfNoEntry: false })
      } catch {
        anyRetained = true
        continue
      }
      if (st) {
        let legacyWitness = null
        try {
          const store = this.#getLegacyWitnessStore(legacyBinding)
          legacyWitness = store ? store.read() : null
        } catch {
          // Unreadable/invalid legacy witness: never silently destroy evidence.
          anyRetained = true
          continue
        }
        if (!this.#canSafelyRetireLegacyWitness(canonicalWitness, legacyWitness, liveState)) {
          anyRetained = true
          continue
        }
      }
      const cachedStore = this.#legacyWitnessCache.get(legacyBinding)
      if (typeof cachedStore?.retire === 'function') {
        try { cachedStore.retire() } catch {}
      }
      this.#legacyWitnessCache.delete(legacyBinding)
      if (st && st.isFile() && !st.isSymbolicLink()) {
        try { fs.unlinkSync(legacyFile); anyRemoved = true } catch {}
      }
      for (const sidecar of ['scope.json', '.transaction-graph.lock', '.transaction-graph.lock.owner']) {
        try { fs.unlinkSync(this.#pathApi.join(legacyDir, sidecar)) } catch {}
      }
      try {
        fs.rmdirSync(legacyDir)
        anyRemoved = true
      } catch {}
    }
    if (anyRemoved) {
      try { sync(witnessRoot) } catch {}
    }
    if (!anyRetained) {
      this.#legacyWitnessesRetired = true
    }
  }
  #writeWitnessScopeToDir(targetDir, checkDirFn = null) {
    if (this.raw.db || this.readOnly || this.raw.readOnly || this.witness?.readOnly || !(this.witness instanceof FileGraphStore)) return
    checkDirFn?.()
    const scopePath = this.#pathApi.join(targetDir, 'scope.json')
    const dirBinding = directoryBinding(this.directory, this.#platform)
    const legacyDirBindings = legacyDirectoryBindings(this.directory, this.#platform, {
      realpath: this.#realpath,
      readdir: this.#readdir,
    })
    const payload = JSON.stringify({
      version: 1,
      directoryBinding: dirBinding,
      legacyDirectoryBindings: legacyDirBindings,
    }) + '\n'
    const tempPath = this.#pathApi.join(targetDir, '.scope-' + randomUUID() + '.tmp')
    let fd = openNoFollow(tempPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
    let renamed = false
    try {
      try {
        fs.writeFileSync(fd, payload)
        fs.fsyncSync(fd)
      } finally {
        const cur = fd
        fd = undefined
        fs.closeSync(cur)
      }
      checkDirFn?.()
      atomicRename(tempPath, scopePath)
      renamed = true
      sync(targetDir)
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
  #writeWitnessScope() {
    this.#writeWitnessScopeToDir(this.witness.directory, () => this.witness.checkDirectory())
  }
  #ensureWitnessScopeBackfilled(witness) {
    if (
      this.raw.db
      || this.readOnly
      || this.raw.readOnly
      || this.witness?.readOnly
      || !(this.witness instanceof FileGraphStore)
      || !witness
      || witness.phase !== 'COMMITTED'
    ) {
      return
    }
    const isPrimary = witness.binding === this.binding
    const targetDir = isPrimary
      ? this.witness.directory
      : this.#pathApi.join(this.projectRoot, '.pi', 'workflow-witnesses-v1', witness.binding)
    const scopePath = this.#pathApi.join(targetDir, 'scope.json')
    const st = fs.lstatSync(scopePath, { throwIfNoEntry: false })
    if (st) return
    try {
      this.#writeWitnessScopeToDir(targetDir, isPrimary ? () => this.witness.checkDirectory() : null)
    } catch (error) {
      if (!['EROFS', 'EACCES', 'EPERM'].includes(error?.code)) throw error
    }
  }
  #restorePriorCommittedWitness(beforeState, expectedPrepared) {
    if (
      this.raw.db
      || this.readOnly
      || this.raw.readOnly
      || this.witness?.readOnly
      || !(this.witness instanceof FileGraphStore)
      || !beforeState
      || !expectedPrepared
    ) {
      return
    }
    this.witness.checkDirectory()
    const currentWitness = this.witness.read()
    if (
      !currentWitness
      || currentWitness.binding !== this.binding
      || currentWitness.phase !== 'PREPARED'
      || currentWitness.revision !== expectedPrepared.revision
      || currentWitness.checksum !== expectedPrepared.checksum
    ) {
      return
    }
    const liveState = this.raw.read()
    const beforeChecksum = documentChecksum(beforeState)
    if (!liveState || documentChecksum(liveState) !== beforeChecksum) {
      return
    }
    this.#recordWitness(expectedPrepared, 'COMMITTED', beforeState, beforeChecksum, true)
  }
  #abortFirstPreparedWitness(expectedCandidateChecksum, expectedPrepared) {
    if (
      this.raw.db
      || this.readOnly
      || this.raw.readOnly
      || this.witness?.readOnly
      || !(this.witness instanceof FileGraphStore)
      || !expectedCandidateChecksum
    ) {
      return
    }
    this.witness.checkDirectory()
    this.#pendingLeases.drain(this.witness.lock)
    const witnessLease = acquireFileLease(this.witness.lock, {
      busy: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
      invalid: 'LOCK_OWNERSHIP_CHANGED',
      unavailable: 'CAS_LOCK_UNAVAILABLE',
    })
    try {
      const current = this.witness.read()
      if (
        !current
        || current.revision !== 1
        || current.binding !== this.binding
        || current.phase !== 'PREPARED'
        || current.committed !== null
        || current.candidateChecksum !== expectedCandidateChecksum
        || (expectedPrepared && current.checksum !== expectedPrepared.checksum)
      ) {
        return
      }
      const wStat = fs.lstatSync(this.witness.file, { throwIfNoEntry: false })
      if (wStat && wStat.isFile() && !wStat.isSymbolicLink()) {
        try { fs.unlinkSync(this.witness.file) } catch (err) { if (err?.code !== 'ENOENT') throw err }
      }
      const scopePath = this.#pathApi.join(this.witness.directory, 'scope.json')
      const sStat = fs.lstatSync(scopePath, { throwIfNoEntry: false })
      if (sStat && sStat.isFile() && !sStat.isSymbolicLink()) {
        try { fs.unlinkSync(scopePath) } catch (err) { if (err?.code !== 'ENOENT') throw err }
      }
      try { sync(this.witness.directory) } catch {}
    } finally {
      try {
        witnessLease.release()
      } catch (releaseError) {
        this.#pendingLeases.record(this.witness.lock, witnessLease)
        throw releaseError
      }
    }
  }
  // Pure read-only witness observation: NEVER deletes legacy witnesses or writes scope.json!
  #readWitness(state = null) {
    const { primary, legacy } = this.#readAllWitnesses()
    return this.#selectBestWitness(primary, legacy, state)
  }
  writeWitness(previous, phase, committed, candidateChecksum) {
    return this.#recordWitness(previous, phase, committed, candidateChecksum, false)
  }
  #recordWitness(previous, phase, committed, candidateChecksum, alreadyValidated, { onRenamed = null } = {}) {
    if (this.readOnly || this.raw.readOnly || this.witness?.readOnly || this.raw.db?.readOnly) {
      fail('WORKFLOW_STORAGE_READ_ONLY')
    }
    const snapshot = committed ? copy(committed) : null
    // When migrating a files-mode witness from a legacy binding directory into
    // the normalized binding directory, start at rev 1 if absent, or advance from
    // an older non-conflicting stale canonical witness if present.
    const isLegacyMigration = Boolean(!this.raw.db && previous && previous.binding !== this.binding)
    let expectedRev = previous?.revision ?? 0
    if (isLegacyMigration) {
      const existingPrimary = this.#readPrimaryWitness()
      if (existingPrimary) {
        const primaryGraphRev = graphRevOf(existingPrimary)
        const prevGraphRev = graphRevOf(previous)
        if (primaryGraphRev > prevGraphRev) fail('CAS_CONFLICT')
        if (
          primaryGraphRev === prevGraphRev
          && existingPrimary.committed
          && previous.committed
          && committedSemanticKey(existingPrimary) !== committedSemanticKey(previous)
        ) {
          fail('GRAPH_WITNESS_CONFLICT', { state: 'GRAPH_WITNESS_CONFLICT', previouslyCommitted: true })
        }
        expectedRev = existingPrimary.revision
      } else {
        expectedRev = 0
      }
    }
    this.#writeWitnessScope()
    // This exemption applies only to this exact object inside the synchronous
    // CAS. Witnesses loaded from disk still go through the normal verifier.
    if (alreadyValidated) this.#verifiedWitnessState = snapshot
    try {
      const casOptions = onRenamed ? { onRenamed } : undefined
      return this.witness.compareAndSwap(
        expectedRev,
        () => seal({
          revision: expectedRev + 1,
          binding: this.binding,
          phase,
          digestVersion: 2,
          committed: snapshot,
          candidateChecksum,
        }),
        casOptions,
      )
    } catch (error) {
      if (expectedRev === 0 && this.witness instanceof FileGraphStore && !this.raw.db && !this.readOnly && !this.raw.readOnly) {
        try {
          if (!fs.lstatSync(this.witness.file, { throwIfNoEntry: false })) {
            fs.unlinkSync(this.#pathApi.join(this.witness.directory, 'scope.json'))
          }
        } catch {}
      }
      throw error
    } finally { this.#verifiedWitnessState = null }
  }
  #finalizeCommittedWitness(prepared, committed, alreadyValidated, { allowPreparedSuccessor = false } = {}) {
    if (this.readOnly || this.raw.readOnly || this.witness?.readOnly || this.raw.db?.readOnly) {
      fail('WORKFLOW_STORAGE_READ_ONLY')
    }
    const committedChecksum = documentChecksum(committed)
    const migratedFromLegacy = Boolean(!this.raw.db && prepared.binding !== this.binding)
    const isReconciled = current => {
      if (!current || !current.committed) return false
      const currentChecksum = documentChecksum(current.committed)
      if (
        migratedFromLegacy
        && current.binding === this.binding
        && current.phase === 'COMMITTED'
        && current.revision >= 1
        && current.candidateChecksum === committedChecksum
        && currentChecksum === committedChecksum
        && current.committed.revision === committed.revision
      ) {
        return true
      }
      if (
        current.phase === 'COMMITTED'
        && current.revision === prepared.revision + 1
        && current.candidateChecksum === committedChecksum
        && currentChecksum === committedChecksum
        && current.committed.revision === committed.revision
      ) {
        return true
      }
      if (
        current.phase === 'COMMITTED'
        && current.revision > prepared.revision + 1
        && Number.isSafeInteger(current.committed.revision)
        && Number.isSafeInteger(committed.revision)
        && current.committed.revision > committed.revision
      ) {
        return true
      }
      if (
        allowPreparedSuccessor
        && current.phase === 'PREPARED'
        && current.revision > prepared.revision + 1
        && Number.isSafeInteger(current.committed.revision)
        && Number.isSafeInteger(committed.revision)
        && (
          current.committed.revision > committed.revision
          || (current.committed.revision === committed.revision && currentChecksum === committedChecksum)
        )
      ) {
        return true
      }
      return false
    }
    const safeReadWitness = () => {
      try {
        return this.#readWitness(committed)
      } catch (readError) {
        if (readError?.code === 'STORE_CHANGED_DURING_READ') return null
        throw readError
      }
    }
    const deadline = Date.now() + WITNESS_FINALIZE_WAIT_MS
    let waitBuf = null
    for (let attempt = 0; ; attempt++) {
      if (attempt > 0) {
        const current = safeReadWitness()
        if (isReconciled(current)) {
          if (current.binding === this.binding && current.phase === 'COMMITTED') {
            this.#retireLegacyWitnesses(current, committed)
          }
          return current
        }
      }
      try {
        const committedWitness = this.#recordWitness(prepared, 'COMMITTED', committed, committedChecksum, alreadyValidated)
        if (committedWitness?.binding === this.binding && committedWitness.phase === 'COMMITTED') {
          this.#retireLegacyWitnesses(committedWitness, committed)
        }
        return committedWitness
      } catch (error) {
        if (error?.code === 'CAS_CONFLICT') {
          const current = safeReadWitness()
          if (isReconciled(current)) {
            if (current.binding === this.binding && current.phase === 'COMMITTED') {
              this.#retireLegacyWitnesses(current, committed)
            }
            return current
          }
          if (current === null && Date.now() < deadline) {
            waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
            Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
            continue
          }
          throw error
        }
        if (RETRYABLE_WITNESS_BUSY.has(error?.code)) {
          const current = safeReadWitness()
          if (isReconciled(current)) {
            if (current.binding === this.binding && current.phase === 'COMMITTED') {
              this.#retireLegacyWitnesses(current, committed)
            }
            return current
          }
          if (Date.now() >= deadline) throw error
          waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
          Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (attempt + 1)))
          continue
        }
        throw error
      }
    }
  }
  #isFilesMode() {
    return !this.raw.db && this.raw instanceof FileGraphStore
  }
  #drainPendingLeases() {
    if (!this.#isFilesMode() || this.readOnly || this.raw.readOnly) return
    const blobsLockPath = this.#pathApi.join(this.directory, '.blobs-tx.lock')
    this.#pendingLeases.drain(blobsLockPath)
    if (typeof this.raw.lock === 'string' && this.raw.lock) {
      this.#pendingLeases.drain(this.raw.lock)
    }
    if (typeof this.witness?.lock === 'string' && this.witness.lock) {
      this.#pendingLeases.drain(this.witness.lock)
    }
  }
  hasPendingLeaseRelease() {
    return this.#pendingLeases.has()
  }
  close() {
    this.#pendingLeases.drainAll()
  }
  #checkFilesEpochClean({ waitForActiveWriter = true } = {}) {
    if (!this.#isFilesMode()) return null
    const ledgerLockState = getActiveLedgerBlobsLockState(this.directory, this.raw.ownerToken, this.#platform)
    if (ledgerLockState === 'same_owner') {
      // Reentrant same-thread read inside compareAndSwapPrepared's prepare()
      // callback: outer FileGraphStore.#commit already holds `.blobs-tx.lock`
      // and verified the epoch clean before calling prepare().
      checkActiveLedgerBlobsLock(this.directory, this.raw.ownerToken, this.#platform)
      return assertBlobsTxEpochClean(this.directory)
    }
    const lockPath = this.#pathApi.join(this.directory, '.blobs-tx.lock')
    const isLiveWriterActive = () => (
      getActiveLedgerBlobsLockState(this.directory, this.raw.ownerToken, this.#platform) === 'other_owner'
      || isFileLeaseHeldByLiveOwner(lockPath)
    )
    const maxAttempts = waitForActiveWriter ? 8 : 1
    let waitBuf = null
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const epoch = readBlobsTxEpoch(this.directory)
      if (epoch === null || epoch.seq % 2 === 0) {
        return epoch
      }
      if (epoch.state === 'rollback_failed') {
        assertBlobsTxEpochClean(this.directory)
      }
      if (!isLiveWriterActive()) {
        const confirm = readBlobsTxEpoch(this.directory)
        if (confirm === null || confirm.seq % 2 === 0) {
          return confirm
        }
        if (confirm.state === 'rollback_failed' || blobsTxEpochEquals(epoch, confirm)) {
          assertBlobsTxEpochClean(this.directory)
        }
      }
      if (attempt + 1 < maxAttempts) {
        waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
        Atomics.wait(waitBuf, 0, 0, Math.min(25, 5 * (attempt + 1)))
      }
    }
    const finalEpoch = readBlobsTxEpoch(this.directory)
    if (finalEpoch === null || finalEpoch.seq % 2 === 0) {
      return finalEpoch
    }
    if (finalEpoch.state === 'rollback_failed') {
      return assertBlobsTxEpochClean(this.directory)
    }
    if (isLiveWriterActive()) {
      fail('WORKFLOW_STORAGE_BUSY')
    }
    const confirmFinal = readBlobsTxEpoch(this.directory)
    if (confirmFinal === null || confirmFinal.seq % 2 === 0) {
      return confirmFinal
    }
    if (confirmFinal.state !== 'rollback_failed' && !blobsTxEpochEquals(finalEpoch, confirmFinal)) {
      fail('WORKFLOW_STORAGE_BUSY')
    }
    return assertBlobsTxEpochClean(this.directory)
  }
  inspect(options) {
    this.#drainPendingLeases()
    return this.#inspect({ reconcilePrepared: options?.reconcilePrepared ?? true })
  }
  #inspect({ reconcilePrepared = true, readState = () => this.raw.read(), allowLockedFallback = true, mutateWitness = true } = {}) {
    this.#drainPendingLeases()
    this.#checkFilesEpochClean()
    const MAX_INSPECT_ATTEMPTS = 5
    const witnessKey = w => (w ? `${w.binding}:${w.revision}:${w.phase}:${w.checksum}` : 'NULL')
    const witnessChanged = (priorWitness, state = null) => {
      try {
        const latest = this.#readWitness(state)
        return witnessKey(latest) !== witnessKey(priorWitness)
      } catch (error) {
        if (isTransientIoError(error)) throw error
        if (error?.code === 'STORE_CHANGED_DURING_READ') return true
        return false
      }
    }
    const readObservation = () => {
      const readPair = () => {
        let primary, legacy, witness, witnessError, state, readError
        try {
          const all = this.#readAllWitnesses()
          primary = all.primary
          legacy = all.legacy
        } catch (error) {
          witnessError = error
        }
        if (!witnessError) {
          try { state = readState() } catch (error) { readError = error }
          try {
            witness = this.#selectBestWitness(primary, legacy, readError ? null : state)
          } catch (error) {
            witnessError = error
          }
        }
        return { witness, witnessError, state, readError }
      }
      const db = this.raw.db
      if (db && !db.inTransaction && typeof db.withReadSnapshot === 'function') {
        return db.withReadSnapshot(readPair)
      }
      return readPair()
    }

    const canLock = Boolean(
      allowLockedFallback
      && !this.raw.db
      && !this.readOnly
      && !this.raw.readOnly
      && typeof this.raw.lock === 'string'
      && this.raw.lock.length > 0,
    )

    const isFatalStorageError = error => (
      isTransientIoError(error)
      || error?.code === 'WORKFLOW_STORAGE_FORMAT_CONFLICT'
      || error?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION'
      || error?.code === 'WORKFLOW_STORAGE_EPOCH_INVALID'
      || error?.code === 'WORKFLOW_STORAGE_BUSY'
    )

    const runInspectionLoop = (maxAttempts, signalContentionOnExhaust) => {
      const handleContention = () => {
        if (signalContentionOnExhaust) return { contended: true }
        fail('WORKFLOW_STORAGE_BUSY')
      }
      for (let attempt = 0; attempt < maxAttempts; attempt++) {
        const canRetry = attempt + 1 < maxAttempts
        const epochBefore = this.#checkFilesEpochClean()
        let { witness, witnessError, state, readError } = readObservation()
        if (this.#isFilesMode()) {
          const epochAfter = readBlobsTxEpoch(this.directory)
          if (epochAfter !== null && epochAfter.seq % 2 !== 0) {
            if (epochAfter.state === 'rollback_failed') {
              assertBlobsTxEpochClean(this.directory)
            }
            if (canRetry) continue
            this.#checkFilesEpochClean({ waitForActiveWriter: false })
          }
          if (!blobsTxEpochEquals(epochBefore, epochAfter)) {
            if (canRetry) continue
            if (witnessError && isFatalStorageError(witnessError)) throw witnessError
            if (readError && isFatalStorageError(readError)) throw readError
            return handleContention()
          }
        }
        if (witnessError) {
          if (isFatalStorageError(witnessError)) throw witnessError
          if (witnessError?.code === 'STORE_CHANGED_DURING_READ') {
            if (canRetry) continue
            return handleContention()
          }
          if (witnessError?.code === 'GRAPH_WITNESS_CONFLICT') {
            return {
              presence: {
                state: 'GRAPH_WITNESS_CONFLICT',
                previouslyCommitted: witnessError.presence?.previouslyCommitted ?? true,
                code: 'GRAPH_WITNESS_CONFLICT',
              },
            }
          }
          return { presence: { state: 'WITNESS_INVALID', previouslyCommitted: null, code: witnessError.code ?? witnessError.name } }
        }
        const prior = Boolean(witness?.committed)
        if (readError) {
          if (isFatalStorageError(readError)) throw readError
          if (readError?.code === 'STORE_CHANGED_DURING_READ' || witnessChanged(witness)) {
            if (canRetry) continue
            return handleContention()
          }
          let kind = prior ? 'INVALID_AFTER_COMMIT' : 'UNVERIFIED_GRAPH_DATA'
          // This observation classifies damage only; it never authorizes a commit.
          let fd
          try {
            fd = openNoFollow(this.file, fs.constants.O_RDONLY)
            if (fs.fstatSync(fd).isFile()) {
              const raw = JSON.parse(fs.readFileSync(fd, 'utf8'))
              if (prior && !raw.graph && raw.contexts) kind = 'TASK_GRAPH_LOST'
              if (prior && raw.graph && !raw.contexts) kind = 'CONTEXT_GRAPH_LOST'
            }
          } catch (error) {
            if (isFatalStorageError(error)) throw error
          } finally {
            if (fd !== undefined) {
              const cur = fd
              fd = undefined
              try { fs.closeSync(cur) } catch {}
            }
          }
          return { witness, presence: { state: kind, previouslyCommitted: prior, code: readError.code ?? readError.name } }
        }
        if (!witness) {
          if (state && witnessChanged(witness, state)) {
            if (canRetry) continue
            return handleContention()
          }
          return { state, presence: { state: state ? 'COMMIT_WITNESS_MISSING' : 'NEVER_CREATED', previouslyCommitted: state ? null : false } }
        }
        if (this.#isStaleWitnessDowngrade(witness, state)) {
          if (witnessChanged(witness, state)) {
            if (canRetry) continue
            return handleContention()
          }
          // A stale witness (canonical OR legacy) with revision < live graph revision MUST NEVER
          // classify an intact newer graph as recoverable to an older revision or authorize a downgrade.
          return { state, presence: { state: 'COMMIT_WITNESS_MISSING', previouslyCommitted: true, revision: state.revision } }
        }
        if (witness.phase === 'PREPARED') {
          if (!this.readOnly && mutateWitness && reconcilePrepared && state && documentChecksum(state) === witness.candidateChecksum) {
            // Re-verify `.blobs-tx.epoch` is clean immediately before promoting
            // PREPARED -> COMMITTED or writing scope.json.
            this.#checkFilesEpochClean()
            // The atomic graph publication is observable and matches its intent.
            witness = this.#finalizeCommittedWitness(witness, state, false)
            if (witness.phase !== 'COMMITTED') {
              if (canRetry) continue
              return handleContention()
            }
            if (!state || documentChecksum(state) !== documentChecksum(witness.committed)) {
              if (canRetry) continue
              return handleContention()
            }
          } else {
            if (witnessChanged(witness, state)) {
              if (canRetry) continue
              return handleContention()
            }
            return { witness, state, presence: { state: 'COMMIT_REQUIRES_RECONCILIATION', previouslyCommitted: prior } }
          }
        }
        if (!state) {
          if (witnessChanged(witness)) {
            if (canRetry) continue
            return handleContention()
          }
          return {
            witness,
            presence: {
              state: 'BOTH_GRAPHS_LOST',
              previouslyCommitted: true,
              lastRevision: witness.committed.revision,
              witnessChecksum: witness.checksum,
            },
          }
        }
        if (
          documentChecksum(state) !== documentChecksum(witness.committed)
          || Object.hasOwn(state, 'checksum') !== Object.hasOwn(witness.committed, 'checksum')
        ) {
          if (witnessChanged(witness, state)) {
            if (canRetry) continue
            return handleContention()
          }
          return { witness, state, presence: { state: 'GRAPH_WITNESS_CONFLICT', previouslyCommitted: true } }
        }
        if (!this.readOnly && mutateWitness) {
          this.#checkFilesEpochClean()
          this.#ensureWitnessScopeBackfilled(witness)
          if (witness.binding === this.binding && witness.phase === 'COMMITTED' && !this.#legacyWitnessesRetired) {
            this.#retireLegacyWitnesses(witness, state)
          }
        }
        return { witness, state, presence: { state: 'READY', previouslyCommitted: true, revision: state.revision, witnessChecksum: witness.checksum } }
      }
      return handleContention()
    }

    const optimistic = runInspectionLoop(MAX_INSPECT_ATTEMPTS, canLock)
    if (!optimistic?.contended) return optimistic

    // Seqlock exhausted under sustained concurrent writes: fall back to acquiring the
    // graph lock (same lock order as writers: raw.lock -> witness.lock) so readers
    // observe one consistent committed pair instead of spurious GRAPH_WITNESS_CONFLICT.
    let lease = null
    const deadline = Date.now() + WITNESS_FINALIZE_WAIT_MS
    let waitBuf = null
    for (let lockAttempt = 0; ; lockAttempt++) {
      try {
        lease = acquireFileLease(this.raw.lock, {
          busy: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
          invalid: 'LOCK_OWNERSHIP_CHANGED',
          unavailable: 'CAS_LOCK_UNAVAILABLE',
        })
        break
      } catch (lockError) {
        if (RETRYABLE_WITNESS_BUSY.has(lockError?.code) && Date.now() < deadline) {
          waitBuf ??= new Int32Array(new SharedArrayBuffer(4))
          Atomics.wait(waitBuf, 0, 0, Math.min(50, 5 * (lockAttempt + 1)))
          continue
        }
        if (RETRYABLE_WITNESS_BUSY.has(lockError?.code) || lockError?.code === 'CAS_LOCK_UNAVAILABLE') {
          fail('WORKFLOW_STORAGE_BUSY')
        }
        throw lockError
      }
    }
    try {
      return runInspectionLoop(3, false)
    } finally {
      try {
        lease.release()
      } catch (releaseError) {
        this.#pendingLeases.record(this.raw.lock, lease)
        throw releaseError
      }
    }
  }
  presence() { return this.inspect().presence }
  read(input) {
    this.#drainPendingLeases()
    this.#checkFilesEpochClean()
    const result = isInspectionResult(input)
      ? input
      : this.inspect(input && typeof input === 'object' ? input : undefined)
    if (!['NEVER_CREATED', 'READY'].includes(result.presence.state)) fail('GRAPH_RECOVERY_REQUIRED', result.presence)
    return result.state ?? null
  }
  compareAndSwap(expectedRevision, update) {
    if (this.readOnly || this.raw.readOnly || this.witness?.readOnly || this.raw.db?.readOnly) {
      fail('WORKFLOW_STORAGE_READ_ONLY')
    }
    this.#drainPendingLeases()
    return this.compareAndSwapPrepared(expectedRevision, update)
  }
  compareAndSwapPrepared(expectedRevision, update, prepareCommit) {
    if (this.readOnly || this.raw.readOnly || this.witness?.readOnly || this.raw.db?.readOnly) {
      fail('WORKFLOW_STORAGE_READ_ONLY')
    }
    if (prepareCommit !== undefined && typeof prepareCommit !== 'function') fail('INVALID_STORE_COMMIT_PREPARATION')
    const db = this.raw.db
    if (db && !db.inTransaction) return db.transaction(() => this.compareAndSwapPrepared(expectedRevision, update, prepareCommit))
    this.#drainPendingLeases()
    this.read()
    let witness
    let prepared
    let preparedCandidateChecksum = null
    let beforeState = null
    const inspectAndUpdate = previous => {
      const before = this.#inspect({ readState: () => previous, allowLockedFallback: false })
      if (!['NEVER_CREATED', 'READY'].includes(before.presence.state)) fail('GRAPH_RECOVERY_REQUIRED', before.presence)
      witness = before.witness ?? null
      beforeState = previous ?? null
      return update(previous)
    }
    const prepare = (previous, candidate) => {
      if (prepareCommit) {
        const result = prepareCommit(previous ? copy(previous) : null, copy(candidate))
        if (result && typeof result.then === 'function') {
          try { result.then(() => {}, () => {}) } catch {}
          fail('ASYNC_STORE_COMMIT_PREPARATION')
        }
      }
      preparedCandidateChecksum = documentChecksum(candidate)
      prepared = this.#recordWitness(witness, 'PREPARED', previous, preparedCandidateChecksum, true, {
        onRenamed: renamedWitness => { prepared = renamedWitness },
      })
    }
    let finalized = false
    const finalize = committed => {
      if (finalized) return
      finalized = true
      this.#finalizeCommittedWitness(prepared, committed, true, { allowPreparedSuccessor: true })
    }
    const onPrePublishAbort = () => {
      if (finalized || !preparedCandidateChecksum) return
      if (beforeState === null && witness === null) {
        this.#abortFirstPreparedWitness(preparedCandidateChecksum, prepared)
      } else if (beforeState !== null && witness !== null && witness.phase === 'COMMITTED' && prepared) {
        this.#restorePriorCommittedWitness(beforeState, prepared)
      }
    }
    let next
    if (typeof this.raw.compareAndSwapPrepared === 'function') {
      next = this.raw.compareAndSwapPrepared(expectedRevision, inspectAndUpdate, prepare, finalize, { onPrePublishAbort })
    } else next = this.raw.compareAndSwap(expectedRevision, previous => {
      const candidate = inspectAndUpdate(previous)
      if (candidate && typeof candidate.then === 'function') {
        try { candidate.then(() => {}, () => {}) } catch {}
        fail('ASYNC_STORE_UPDATE_FORBIDDEN')
      }
      this.validate(candidate); this.checkUpdate(previous, candidate)

      prepare(previous, candidate)
      return candidate
    })
    if (!finalized) finalize(next)
    return next
  }
  recoveryPlan(input) {
    this.#drainPendingLeases()
    this.#checkFilesEpochClean()
    const { witness, state, presence } = isInspectionResult(input)
      ? input
      : this.inspect(input && typeof input === 'object' ? input : undefined)
    const allowRestore = witness?.phase === 'COMMITTED'
      && Boolean(witness.committed)
      && !this.#isStaleWitnessDowngrade(witness, state)
    return {
      ...presence,
      recoveryRequired: !['READY', 'NEVER_CREATED'].includes(presence.state),
      canRestore: allowRestore,
      ...(allowRestore ? {
        expectedWitnessChecksum: witness.checksum,
        restoreRevision: witness.committed.revision,
        activeAttemptPreserved: Boolean(witness.committed?.graph?.state?.active),
      } : {}),
      instruction: 'Never create a replacement graph or downgrade a previously committed workflow because files are missing. Restore an exact verified snapshot or investigate; restoration does not resume execution or clear an active/unknown attempt.',
    }
  }
  #quarantineDamagedFile({ onMoved = null } = {}) {
    const stat = fs.lstatSync(this.file)
    if (!stat.isFile() || stat.isSymbolicLink()) fail('GRAPH_RECOVERY_UNSAFE_TARGET')
    const quarantineName = 'damaged-graph-' + randomUUID() + '.json'
    if (this.witness instanceof FileGraphStore && typeof this.witness.directory === 'string') {
      this.witness.checkDirectory()
      const dest = this.#pathApi.join(this.witness.directory, quarantineName)
      try {
        atomicRename(this.file, dest)
        onMoved?.(dest)
        sync(this.witness.directory)
        return { path: dest, moved: true }
      } catch (error) {
        if (error?.code !== 'EXDEV') throw error
        // Cross-device fallback: atomically copy into private witness directory
        // without touching the public blob namespace.
        const srcFd = openNoFollow(this.file, fs.constants.O_RDONLY)
        let rawBytes
        try {
          rawBytes = fs.readFileSync(srcFd)
        } finally {
          fs.closeSync(srcFd)
        }
        const qTmp = this.#pathApi.join(this.witness.directory, '.damaged-tmp-' + randomUUID() + '.tmp')
        let qFd = openNoFollow(qTmp, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600)
        let qRenamed = false
        try {
          try {
            fs.writeFileSync(qFd, rawBytes)
            fs.fsyncSync(qFd)
          } finally {
            const cur = qFd
            qFd = undefined
            fs.closeSync(cur)
          }
          atomicRename(qTmp, dest)
          qRenamed = true
          sync(this.witness.directory)
        } finally {
          if (qFd !== undefined) {
            const cur = qFd
            qFd = undefined
            try { fs.closeSync(cur) } catch {}
          }
          if (!qRenamed) {
            try { fs.unlinkSync(qTmp) } catch {}
          }
        }
        return { path: dest, moved: false }
      }
    }
    const fallbackDest = path.join(this.directory, '.' + quarantineName)
    atomicRename(this.file, fallbackDest)
    onMoved?.(fallbackDest)
    return { path: fallbackDest, moved: true }
  }
  restore(expectedWitnessChecksum) {
    if (this.readOnly || this.raw.readOnly || this.witness?.readOnly || this.raw.db?.readOnly) {
      fail('WORKFLOW_STORAGE_READ_ONLY')
    }
    if (this.raw.restoreCommitted) {
      const before = this.inspect(), witness = before.witness
      if (!witness || witness.phase !== 'COMMITTED' || witness.checksum !== expectedWitnessChecksum) fail('GRAPH_RECOVERY_WITNESS_CHANGED')
      if (this.#isStaleWitnessDowngrade(witness, before.state)) fail('GRAPH_RECOVERY_DOWNGRADE_FORBIDDEN', before.presence)
      this.validate(witness.committed)
      if (before.presence.state === 'READY') return { restored: false, revision: witness.committed.revision }
      return this.raw.db.transaction(() => {
        const latest = this.#inspect({ reconcilePrepared: false, allowLockedFallback: false, mutateWitness: false })
        const latestWitness = latest.witness
        if (!latestWitness || latestWitness.phase !== 'COMMITTED' || latestWitness.checksum !== expectedWitnessChecksum) {
          fail('GRAPH_RECOVERY_WITNESS_CHANGED')
        }
        if (this.#isStaleWitnessDowngrade(latestWitness, latest.state)) {
          fail('GRAPH_RECOVERY_DOWNGRADE_FORBIDDEN', latest.presence)
        }
        this.raw.restoreCommitted(latestWitness.committed)
        const restored = this.read()
        return { restored: true, revision: restored.revision, activeAttemptPreserved: Boolean(restored?.graph?.state?.active), executionResumed: false }
      })
    }
    if (!(this.raw instanceof FileGraphStore)) {
      const before = this.#inspect({ reconcilePrepared: false, allowLockedFallback: false, mutateWitness: false })
      const witness = before.witness
      if (!witness || witness.phase !== 'COMMITTED' || witness.checksum !== expectedWitnessChecksum) fail('GRAPH_RECOVERY_WITNESS_CHANGED')
      if (this.#isStaleWitnessDowngrade(witness, before.state)) fail('GRAPH_RECOVERY_DOWNGRADE_FORBIDDEN', before.presence)
      this.validate(witness.committed)
      if (before.presence.state === 'READY') return { restored: false, revision: witness.committed.revision }
    }
    // Files mode: drain any pending lease/epoch repairs, acquire locks, and
    // verify `.blobs-tx.epoch` is clean FIRST — BEFORE running ANY inspect() or
    // touching `scope.json` / witness files!
    this.raw.checkDirectory()
    this.#drainPendingLeases()
    const blobsLockPath = this.#pathApi.join(this.directory, '.blobs-tx.lock')
    const lease = acquireFileLease(this.raw.lock, { busy: 'CAS_LOCK_BUSY_NO_AUTOMATIC_STEAL',
      invalid: 'LOCK_OWNERSHIP_CHANGED', unavailable: 'CAS_LOCK_UNAVAILABLE' })
    const temporary = path.join(this.directory, '.restore-' + randomUUID() + '.tmp')
    let damaged
    let displaced = false
    let renamed = false
    let blobsLease = null
    let epochToken = null
    let strandedEpochToken = null
    let alreadyReadyRevision = null
    let primaryError = null
    try {
      blobsLease = acquireBlobsTxLeaseForLedger(this.directory, 5000, this.#pendingLeases)
      this.raw.checkDirectory()
      lease.check()
      blobsLease.check()
      if (
        fs.lstatSync(path.join(this.directory, 'workflow.sqlite'), { throwIfNoEntry: false })
        || fs.lstatSync(path.join(this.directory, '.workflow-init-v1'), { throwIfNoEntry: false })
      ) {
        fail('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      }
      // Fail closed BEFORE any witness inspection, scope backfill, staging, or publish
      // if `.blobs-tx.epoch` is stranded ODD.
      assertBlobsTxEpochClean(this.directory)
      const before = this.#inspect({ reconcilePrepared: false, allowLockedFallback: false, mutateWitness: false })
      const witness = before.witness
      if (!witness || witness.phase !== 'COMMITTED' || witness.checksum !== expectedWitnessChecksum) fail('GRAPH_RECOVERY_WITNESS_CHANGED')
      if (this.#isStaleWitnessDowngrade(witness, before.state)) fail('GRAPH_RECOVERY_DOWNGRADE_FORBIDDEN', before.presence)
      this.validate(witness.committed)
      if (before.presence.state === 'READY') {
        alreadyReadyRevision = witness.committed.revision
      } else {
        let fd = openNoFollow(temporary, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600)
        try {
          fs.writeFileSync(fd, JSON.stringify(this.codec ? this.codec.encode(witness.committed) : witness.committed) + '\n')
          fs.fsyncSync(fd)
        } finally {
          const cur = fd
          fd = undefined
          fs.closeSync(cur)
        }
        this.raw.checkDirectory()
        lease.check()
        blobsLease.check()
        epochToken = beginBlobsTxEpoch(this.directory, blobsLease)
        if (fs.lstatSync(this.file, { throwIfNoEntry: false })) {
          const q = this.#quarantineDamagedFile({
            onMoved: dest => {
              damaged = dest
              displaced = true
            },
          })
          damaged = q.path
          displaced = q.moved
        }
        atomicRename(temporary, this.file)
        renamed = true
        sync(this.directory)
      }
    } catch (error) {
      primaryError = error
      if (error?.strandedEpochToken) {
        strandedEpochToken = error.strandedEpochToken
      }
      throw error
    } finally {
      try {
        let epochFinished = true
        try {
          if (!renamed) {
            try {
              fs.unlinkSync(temporary)
            } catch (unlinkErr) {
              if (unlinkErr?.code !== 'ENOENT' && !primaryError) {
                primaryError = unlinkErr
              }
            }
          }
          if (strandedEpochToken && blobsLease) {
            epochFinished = false
            this.#pendingLeases.record(blobsLockPath, blobsLease, {
              beforeRelease: () => rollbackStrandedBeginEpoch(this.directory, strandedEpochToken, blobsLease),
            })
          } else if (epochToken && blobsLease) {
            epochFinished = false
            if (displaced && !renamed) {
              let rollbackSucceeded = false
              if (damaged) {
                try {
                  if (!fs.lstatSync(this.file, { throwIfNoEntry: false })) {
                    atomicRename(damaged, this.file)
                    sync(this.directory)
                    sync(this.#pathApi.dirname(damaged))
                    if (
                      fs.lstatSync(this.file, { throwIfNoEntry: false })
                      && !fs.lstatSync(damaged, { throwIfNoEntry: false })
                    ) {
                      rollbackSucceeded = true
                    }
                  }
                } catch {
                  rollbackSucceeded = false
                }
              }
              if (rollbackSucceeded) {
                try {
                  endBlobsTxEpoch(this.directory, epochToken, blobsLease)
                  epochFinished = true
                } catch (epochError) {
                  this.#pendingLeases.record(blobsLockPath, blobsLease, {
                    beforeRelease: () => endBlobsTxEpoch(this.directory, epochToken, blobsLease),
                  })
                  if (!primaryError) throw epochError
                }
              } else {
                try {
                  markBlobsTxEpochRollbackFailed(this.directory, epochToken, blobsLease)
                  epochFinished = true
                } catch (markError) {
                  this.#pendingLeases.record(blobsLockPath, blobsLease, {
                    beforeRelease: () => markBlobsTxEpochRollbackFailed(this.directory, epochToken, blobsLease),
                  })
                  if (!primaryError) throw markError
                }
              }
            } else {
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
          }
        } finally {
          if (blobsLease && epochFinished) {
            try {
              blobsLease.release()
            } catch (releaseError) {
              this.#pendingLeases.record(blobsLockPath, blobsLease)
              throw releaseError
            }
          }
        }
      } finally {
        try {
          lease.release()
        } catch (releaseError) {
          this.#pendingLeases.record(this.raw.lock, lease)
          throw releaseError
        }
      }
    }
    if (alreadyReadyRevision !== null) {
      return { restored: false, revision: alreadyReadyRevision }
    }
    const restored = this.read()
    return {
      restored: true,
      revision: restored.revision,
      activeAttemptPreserved: Boolean(restored?.graph?.state?.active),
      ...(damaged ? { preservedDamagedFile: damaged } : {}),
      executionResumed: false,
    }
  }
}
