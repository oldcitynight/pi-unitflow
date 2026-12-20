// SPDX-License-Identifier: GPL-3.0-only
/**
 * Pi Host Protocol v1 StoragePort implementation.
 *
 * Bridges UnitFlowCore's StoragePort onto the adapter's TrackedGraphStore,
 * FileGraphStore, workflow.sqlite / files storage, SQLite FlowJournalStore,
 * PiBlobStore, artifact evidence verifier, and cross-platform exclusive leases.
 */
import fs from 'node:fs'
import path from 'node:path'
import { digest, GraphError } from 'unitflow-core/graph'
import { fail } from 'unitflow-core/engine/core.mjs'
import {
  admitWorkflowRelease,
  assertNoExternalFilesWitnessForSqliteLedger,
  graphView,
  hasFrozenWorkflow,
  isReservedPhysicalStorageKey,
  openWorkflowStorage,
  readStored,
  statFromInfo,
  storePathKey,
  withFilesStorageScope,
  withWorkflowDatabaseScope,
} from './workflow-io.mjs'
import {
  isRealPath,
  logicalKey,
  ordinaryPath,
  pathContains,
  probeParentDirCaseSensitive,
  relativeWithin,
  resolveProbePathContext,
} from '../platform/fs.mjs'
import { sha256, storageError } from './workflow-database.mjs'
import { TrackedGraphStore } from './graph-presence.mjs'
import { acquireFileLease, createPendingLeaseRegistry, FileGraphStore, isReservedLedgerFile } from '../platform/store.mjs'
import {
  artifactCurrentIdentity,
  artifactProof,
  realProjectPath,
} from './artifacts.mjs'
import { createPiBlobStore } from './blob-store.mjs'
import { createWorkspace } from './workspace.mjs'
import { SqliteFlowJournalStore } from './sqlite-journal-store.mjs'

const DETERMINISTIC_EVIDENCE_SAME_FALSE_CODES = new Set([
  'ENOENT',
  'ENOTDIR',
  'INVALID_EVIDENCE_PATH',
  'ABSOLUTE_PROJECT_PATH_REQUIRED',
  'PATH_OUTSIDE_OWN_PROJECT',
  'PROJECT_SYMLINK_REJECTED',
  'PROJECT_PATH_TYPE_OR_IDENTITY',
  'WORKSPACE_PATH_OUTSIDE_PROJECT',
  'WORKSPACE_PRIVATE_PATH_DENIED',
  'WORKSPACE_FILE_TYPE_DENIED',
  'WORKFLOW_STORAGE_RESERVED_PATH',
  'WORKFLOW_STORAGE_INVALID_KEY',
])

function sanitizeScopeKey(scopeKey) {
  const cleaned = String(scopeKey ?? 'workflow').replace(/[^a-zA-Z0-9_.-]/g, '_')
  return cleaned || 'workflow'
}

function hasHiddenPhysicalAncestorInDb(db, key) {
  if (!db || typeof key !== 'string' || !key) return false
  const parts = key.split('/')
  for (let i = 1; i < parts.length; i++) {
    const ancestor = parts.slice(0, i).join('/')
    if (db.isTombstoned?.(ancestor) || db.isPendingPhysicalDelete?.(ancestor)) return true
  }
  return false
}

function sameWin32EvidencePaths(pathA, pathB) {
  if (pathA === pathB) return true
  const ctxA = resolveProbePathContext(pathA, 'win32')
  const ctxB = resolveProbePathContext(pathB, 'win32')
  if (ctxA.parsed.root.toLowerCase() !== ctxB.parsed.root.toLowerCase()) return false
  if (ctxA.segments.length !== ctxB.segments.length) return false
  let cursorA = ctxA.probeRoot
  let cursorB = ctxB.probeRoot
  const lstatOptional = p => {
    try {
      return fs.lstatSync(p, { throwIfNoEntry: false, bigint: true })
    } catch (error) {
      if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return undefined
      throw error
    }
  }
  for (let i = 0; i < ctxA.segments.length; i++) {
    const segA = ctxA.segments[i]
    const segB = ctxB.segments[i]
    const nextA = ctxA.joinFn(cursorA, segA)
    const nextB = ctxB.joinFn(cursorB, segB)
    if (segA !== segB) {
      if (segA.toLowerCase() !== segB.toLowerCase()) return false
      const statA = lstatOptional(nextA)
      const statB = lstatOptional(nextB)
      if (statA && statB) {
        if (
          statA.dev === undefined || statA.ino === undefined
          || statB.dev === undefined || statB.ino === undefined
          || statA.dev !== statB.dev || statA.ino !== statB.ino
        ) {
          return false
        }
      } else if (statA || statB) {
        return false
      } else {
        // On win32, every existing directory has its own independent case-sensitivity
        // flag. Probe ONLY the immediate parent directory with defaultCaseSensitive: true
        // so an existing empty (or caseless) directory never climbs to a CI parent.
        const parentIsCs = probeParentDirCaseSensitive(cursorA, [segA, segB], {
          joinFn: ctxA.joinFn,
          defaultCaseSensitive: true,
        })
        if (parentIsCs) return false
      }
    }
    cursorA = nextA
    cursorB = nextB
  }
  return true
}

export function createPiStorageAdapter(config, options = {}) {
  const platform = options.platform ?? config.platform ?? process.platform
  const rawProjectRoot = config.projectRoot
  const rawStorageRoot = config.storageRoot ?? config.projectRoot
  const rawDirectory = config.directory
  const resolveConfiguredPath = raw => {
    if (platform === 'win32' && process.platform !== 'win32' && typeof raw === 'string' && !raw.startsWith('/')) {
      return ordinaryPath(path.win32.resolve(ordinaryPath(raw, 'win32')), 'win32')
    }
    return path.resolve(raw)
  }
  const projectRoot = resolveConfiguredPath(rawProjectRoot)
  const storageRoot = resolveConfiguredPath(rawStorageRoot)
  const directory = resolveConfiguredPath(rawDirectory)
  const storageFormat = config.storageFormat ?? 'auto'
  const readOnly = Boolean(options.readOnly ?? config.readOnly ?? false)

  const ownedStorage = options.storage === undefined
  const storage = options.storage !== undefined
    ? options.storage
    : openWorkflowStorage({ projectRoot, storageRoot, directory, storageFormat, platform, readOnly })
  const effectiveReadOnly = Boolean(readOnly || storage?.readOnly || storage?.db?.readOnly)

  const ownerToken = Symbol('pi-storage-adapter')
  const pendingLeaseReleases = createPendingLeaseRegistry()
  const trackedStores = new Set()
  const openedJournals = new Set()
  let closingPromise = null
  let closing = false
  let closed = false
  let storageClosed = false

  function assertOpen() {
    if (closing || closed) storageError('WORKFLOW_STORAGE_CLOSED')
  }

  const blobs = createPiBlobStore(
    {
      directory,
      projectRoot,
      storageRoot,
      ownerToken,
      platform,
      assertOpen,
      readOnly: effectiveReadOnly,
      filesMode: !storage,
      pendingLeaseReleases,
    },
    storage,
  )

  let fallbackWorkspace
  const workspace = () => options.workspace ?? (fallbackWorkspace ??= createWorkspace({ ...config, platform }))
  function scopeRoot(scope) {
    if (scope === 'workspace') return projectRoot
    if (scope === 'ledger') return directory
    throw new Error('UNKNOWN_EVIDENCE_SCOPE')
  }

  function isReservedLedgerEvidenceKey(rel) {
    const normalizeBackslash = platform === 'win32'
    if (isReservedPhysicalStorageKey(rel, { platform, normalizeBackslash })) return true
    if (!storage?.db && isReservedLedgerFile(directory, rel, storageRoot, platform)) return true
    return false
  }

  function validateSqliteLedgerAncestors(baseRoot, segments, db, pathApi) {
    const rootSt = fs.lstatSync(baseRoot, { throwIfNoEntry: false })
    if (rootSt) {
      if (rootSt.isSymbolicLink()) throw new GraphError('PROJECT_SYMLINK_REJECTED')
      if (!rootSt.isDirectory() || !isRealPath(baseRoot, platform)) {
        throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
      }
    }
    let cursor = baseRoot
    for (let i = 0; i < segments.length - 1; i++) {
      cursor = pathApi.join(cursor, segments[i])
      let st
      try {
        st = fs.lstatSync(cursor, { throwIfNoEntry: false })
      } catch (error) {
        if (error?.code === 'ENOTDIR') throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
        throw error
      }
      if (!st) return
      if (st.isSymbolicLink()) throw new GraphError('PROJECT_SYMLINK_REJECTED')
      if (st.isDirectory()) {
        if (!isRealPath(cursor, platform)) throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
        continue
      }
      if (st.isFile()) {
        const ancestorKey = segments.slice(0, i + 1).join('/')
        if (db.isTombstoned?.(ancestorKey) || db.isPendingPhysicalDelete?.(ancestorKey)) {
          return
        }
      }
      throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
    }
  }

  function resolveSqliteLedgerRef(ref) {
    const root = directory
    const requested = ref?.ref ?? ref
    if (typeof requested !== 'string' || !requested.trim() || requested.includes('\0')) {
      throw new Error('INVALID_EVIDENCE_PATH')
    }
    const useWin32Api = platform === 'win32'
      && (process.platform === 'win32' || (!root.startsWith('/') && !requested.startsWith('/')))
    const pathApi = useWin32Api ? path.win32 : path
    const resolved = useWin32Api
      ? ordinaryPath(pathApi.resolve(ordinaryPath(root, 'win32'), ordinaryPath(requested, 'win32')), 'win32')
      : path.resolve(root, requested)
    const rootStat = fs.lstatSync(root, { throwIfNoEntry: false })
    const realRoot = rootStat ? fs.realpathSync(root) : root
    const relFromRoot = relativeWithin(root, resolved, platform)
    const relFromReal = realRoot !== root ? relativeWithin(realRoot, resolved, platform) : relFromRoot
    const candidate = (relFromRoot && relFromRoot.segments.length > 0)
      ? { baseRoot: root, rel: relFromRoot }
      : (relFromReal && relFromReal.segments.length > 0 ? { baseRoot: realRoot, rel: relFromReal } : null)
    if (!candidate) throw new Error('INVALID_EVIDENCE_PATH')
    const candidateRel = candidate.rel.posix
    if (isReservedLedgerEvidenceKey(candidateRel)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    const exactKey = logicalKey(candidateRel, platform)
    const canonicalResolved = pathApi.join(candidate.baseRoot, ...candidate.rel.segments)
    const db = storage.db
    // Check SQLite FIRST using the exact UN-CANONICALIZED logical key so a
    // physical shadow on a case-insensitive Darwin volume can never redirect a
    // lowercase ref (`report.txt` -> disk) onto an uppercase SQLite row (`Report.txt` -> SQL).
    const info = db.info(exactKey, { publicOnly: true })
    if (info) {
      validateSqliteLedgerAncestors(candidate.baseRoot, candidate.rel.segments, db, pathApi)
      return { kind: 'sqlite', key: exactKey, file: canonicalResolved, info }
    }
    if (
      db.isTombstoned?.(exactKey)
      || db.isPendingPhysicalDelete?.(exactKey)
      || hasHiddenPhysicalAncestorInDb(db, exactKey)
    ) {
      validateSqliteLedgerAncestors(candidate.baseRoot, candidate.rel.segments, db, pathApi)
      return { kind: 'tombstone', key: exactKey, file: canonicalResolved }
    }
    // Absent from SQLite and not tombstoned: validate containment/symlinks/singleLink
    // WITHOUT rewriting case via Darwin realpathSync so downstream reads/verifications
    // stay strictly on the physical disk fallback matching blobs.readText().
    const real = realProjectPath(candidate.baseRoot, canonicalResolved, {
      directory: false,
      allowMissing: true,
      singleLink: true,
      platform,
      canonicalizeCase: false,
    })
    const finalRelObj = relativeWithin(realRoot, real, platform)
    if (
      !finalRelObj
      || finalRelObj.segments.length === 0
      || isReservedLedgerEvidenceKey(finalRelObj.posix)
    ) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    const stat = fs.lstatSync(real, { throwIfNoEntry: false, bigint: true })
    if (stat) {
      return { kind: 'physical', key: exactKey, file: real, stat }
    }
    return { kind: 'missing', key: exactKey, file: real }
  }

  function readSqliteArtifactIdentity(entry, ref, signal, artifactOptions = {}) {
    const maxBytes = artifactOptions?.maxBytes === undefined ? null : artifactOptions.maxBytes
    if (maxBytes !== null && (!Number.isSafeInteger(maxBytes) || maxBytes < 1)) {
      throw new GraphError('ARTIFACT_BYTE_POLICY_INVALID')
    }
    signal?.throwIfAborted()
    if (entry.file.toLowerCase().endsWith('.gguf')) {
      throw new GraphError('MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT')
    }
    if (maxBytes !== null && entry.info.size > maxBytes) {
      throw new GraphError('ARTIFACT_BYTE_LIMIT')
    }
    const db = storage.db
    const bytes = db.range(entry.info)
    if (!Buffer.isBuffer(bytes) || bytes.length !== entry.info.size || sha256(bytes) !== entry.info.sha) {
      storageError('WORKFLOW_STORAGE_CONTENT_CHANGED')
    }
    const current = db.info(entry.key, { publicOnly: true })
    if (
      !current
      || current.doc !== entry.info.doc
      || current.sha !== entry.info.sha
      || current.size !== entry.info.size
      || current.generation !== entry.info.generation
      || current.updated !== entry.info.updated
    ) {
      throw new GraphError('ARTIFACT_CHANGED_OR_HASH_MISMATCH', {
        path: '/sha256',
        item: ref.ref,
        expected: entry.info.sha,
        observed: current?.sha ?? null,
      })
    }
    const meta = statFromInfo(entry.info, { bigint: true })
    return {
      kind: 'artifact',
      refDigest: digest(ref),
      path: entry.file,
      sha256: entry.info.sha,
      stat: Object.fromEntries(['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'].map(key => [key, String(meta[key])])),
    }
  }

  function evidencePath(scope, ref) {
    const root = scopeRoot(scope)
    const requested = ref?.ref ?? ref
    if (typeof requested !== 'string' || !requested.trim() || requested.includes('\0')) throw new Error('INVALID_EVIDENCE_PATH')
    if (scope === 'workspace') return workspace().resolvePublicPath(requested, { fileOnly: true })
    if (storage?.db) return resolveSqliteLedgerRef(ref).file
    const useWin32Api = platform === 'win32'
      && (process.platform === 'win32' || (!root.startsWith('/') && !requested.startsWith('/')))
    const pathApi = useWin32Api ? path.win32 : path
    const resolved = useWin32Api
      ? ordinaryPath(pathApi.resolve(ordinaryPath(root, 'win32'), ordinaryPath(requested, 'win32')), 'win32')
      : path.resolve(root, requested)
    const rootStat = fs.lstatSync(root, { throwIfNoEntry: false })
    const realRoot = rootStat ? fs.realpathSync(root) : root
    const relFromRoot = relativeWithin(root, resolved, platform)
    const relFromReal = realRoot !== root ? relativeWithin(realRoot, resolved, platform) : relFromRoot
    const candidate = (relFromRoot && relFromRoot.segments.length > 0)
      ? { baseRoot: root, rel: relFromRoot }
      : (relFromReal && relFromReal.segments.length > 0 ? { baseRoot: realRoot, rel: relFromReal } : null)
    if (!candidate) throw new Error('INVALID_EVIDENCE_PATH')
    const candidateRel = candidate.rel.posix
    if (isReservedLedgerEvidenceKey(candidateRel)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    const canonicalResolved = pathApi.join(candidate.baseRoot, ...candidate.rel.segments)
    const real = realProjectPath(candidate.baseRoot, canonicalResolved, { directory: false, allowMissing: true, singleLink: true, platform })
    const finalRelObj = relativeWithin(realRoot, real, platform)
    if (
      !finalRelObj
      || finalRelObj.segments.length === 0
      || isReservedLedgerEvidenceKey(finalRelObj.posix)
    ) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    return real
  }

  const withLedgerReadIsolation = (scope, fn) => {
    if (scope === 'ledger' && storage?.db) {
      return withWorkflowDatabaseScope(storage.db, () => (
        typeof storage.db.withReadSnapshot === 'function'
          ? storage.db.withReadSnapshot(fn)
          : fn()
      ), platform)
    }
    if (scope === 'ledger' && !storage?.db) {
      const run = () => (
        typeof blobs.withReadIsolation === 'function'
          ? blobs.withReadIsolation(fn)
          : fn()
      )
      return withFilesStorageScope(run)
    }
    return fn()
  }

  function sameEvidencePaths(scope, pathA, pathB) {
    if (pathA === pathB) return true
    if (platform === 'linux') return false
    if (platform === 'win32') return sameWin32EvidencePaths(pathA, pathB)
    return pathContains(pathA, pathB, platform) && pathContains(pathB, pathA, platform)
  }

  function sameSqliteLedgerSources(srcA, srcB) {
    if (srcA.kind !== srcB.kind) return false
    if (srcA.kind === 'sqlite' || srcA.kind === 'tombstone' || srcA.kind === 'missing') {
      return srcA.key === srcB.key
    }
    // Both absent/untombstoned in SQLite and both resolve to physical disk files.
    if (srcA.key === srcB.key) return true
    if (platform === 'linux') return false
    if (
      srcA.stat.dev === undefined || srcA.stat.ino === undefined
      || srcB.stat.dev === undefined || srcB.stat.ino === undefined
      || srcA.stat.dev !== srcB.stat.dev || srcA.stat.ino !== srcB.stat.ino
    ) {
      return false
    }
    if (platform === 'win32') return sameWin32EvidencePaths(srcA.file, srcB.file)
    return pathContains(srcA.file, srcB.file, platform) && pathContains(srcB.file, srcA.file, platform)
  }

  const evidence = {
    verify(scope, ref, signal, artifactOptions) {
      assertOpen()
      return withLedgerReadIsolation(scope, () => {
        if (scope === 'ledger' && storage?.db) {
          const resolved = resolveSqliteLedgerRef(ref)
          if (!ref?.sha256) throw new GraphError('ARTIFACT_SHA_REQUIRED')
          if (resolved.kind === 'sqlite') {
            const identity = readSqliteArtifactIdentity(resolved, ref, signal, artifactOptions)
            if (ref.sha256 !== identity.sha256) {
              throw new GraphError('ARTIFACT_CHANGED_OR_HASH_MISMATCH', {
                path: '/sha256',
                item: resolved.file,
                expected: ref.sha256,
                observed: identity.sha256,
              })
            }
            return { ...identity, refDigest: digest(ref) }
          }
          if (resolved.kind === 'tombstone') {
            throw Object.assign(new Error(`ENOENT: no such file or directory, open '${resolved.file}'`), { code: 'ENOENT' })
          }
          const proof = artifactProof(scopeRoot(scope), { ...ref, ref: resolved.file }, signal, { ...artifactOptions, platform, canonicalizeCase: false })
          return { ...proof, refDigest: digest(ref) }
        }
        const file = evidencePath(scope, ref)
        const proof = artifactProof(scopeRoot(scope), { ...ref, ref: file }, signal, { ...artifactOptions, platform })
        return { ...proof, refDigest: digest(ref) }
      })
    },
    current(scope, ref, signal, artifactOptions) {
      assertOpen()
      return withLedgerReadIsolation(scope, () => {
        if (scope === 'ledger' && storage?.db) {
          const resolved = resolveSqliteLedgerRef(ref)
          if (!ref?.sha256) throw new GraphError('ARTIFACT_SHA_REQUIRED')
          if (resolved.kind === 'sqlite') {
            const identity = readSqliteArtifactIdentity(resolved, ref, signal, artifactOptions)
            return {
              ref: identity.path,
              acceptedSha256: ref.sha256,
              currentSha256: identity.sha256,
              status: identity.sha256 === ref.sha256 ? 'UNCHANGED' : 'CHANGED',
              stat: identity.stat,
            }
          }
          if (resolved.kind === 'tombstone') {
            return { ref: ref.ref, acceptedSha256: ref.sha256, currentSha256: null, status: 'MISSING' }
          }
          const identity = artifactCurrentIdentity(scopeRoot(scope), { ...ref, ref: resolved.file }, signal, { ...artifactOptions, platform, canonicalizeCase: false })
          return identity.status === 'MISSING' ? { ...identity, ref: ref.ref } : identity
        }
        const file = evidencePath(scope, ref)
        const identity = artifactCurrentIdentity(scopeRoot(scope), { ...ref, ref: file }, signal, { ...artifactOptions, platform })
        return identity.status === 'MISSING' ? { ...identity, ref: ref.ref } : identity
      })
    },
    same(scope, a, b) {
      assertOpen()
      if (scope !== 'workspace' && scope !== 'ledger') return false
      return withLedgerReadIsolation(scope, () => {
        if (scope === 'ledger' && storage?.db) {
          let srcA
          let srcB
          try {
            srcA = resolveSqliteLedgerRef(a)
            srcB = resolveSqliteLedgerRef(b)
          } catch (error) {
            const code = error?.code ?? error?.message
            if (typeof code === 'string' && DETERMINISTIC_EVIDENCE_SAME_FALSE_CODES.has(code)) {
              return false
            }
            throw error
          }
          return sameSqliteLedgerSources(srcA, srcB)
        }
        let pathA
        let pathB
        try {
          pathA = evidencePath(scope, a)
          pathB = evidencePath(scope, b)
        } catch (error) {
          const code = error?.code ?? error?.message
          if (typeof code === 'string' && DETERMINISTIC_EVIDENCE_SAME_FALSE_CODES.has(code)) {
            return false
          }
          throw error
        }
        return sameEvidencePaths(scope, pathA, pathB)
      })
    },
    readText(scope, ref) {
      assertOpen()
      return withLedgerReadIsolation(scope, () => {
        if (scope === 'ledger' && storage?.db) {
          const resolved = resolveSqliteLedgerRef(ref)
          if (resolved.kind === 'sqlite') {
            const bytes = storage.db.range(resolved.info)
            return bytes.toString('utf8')
          }
          if (resolved.kind === 'tombstone') {
            throw Object.assign(new Error(`ENOENT: no such file or directory, open '${resolved.file}'`), { code: 'ENOENT' })
          }
          return readStored(resolved.file, 'utf8', { db: storage.db, platform })
        }
        const file = evidencePath(scope, ref)
        if (scope === 'ledger') {
          const realRoot = fs.existsSync(directory) ? fs.realpathSync(directory) : directory
          const relObj = relativeWithin(realRoot, file, platform) ?? relativeWithin(directory, file, platform)
          if (!relObj || !relObj.segments.length) throw new Error('INVALID_EVIDENCE_PATH')
          return blobs.readText(relObj.posix)
        }
        const page = workspace().readTextPage(file, { limit: 16 * 1024 * 1024 })
        if (page.text === undefined || page.next !== null) throw new Error('EVIDENCE_TEXT_UNAVAILABLE')
        return page.text
      })
    },
  }

  return {
    get _storage() {
      return storage
    },

    _hasUnclosedResources() {
      return openedJournals.size > 0
        || (Boolean(storage && ownedStorage) && !storageClosed)
        || Boolean(blobs.hasPendingLeaseRelease?.())
        || pendingLeaseReleases.has()
    },

    identity() {
      const mode = storage ? 'sqlite' : 'files'
      return JSON.stringify({
        projectRoot: storePathKey(rawProjectRoot, platform),
        storageRoot: storePathKey(rawStorageRoot, platform),
        directory: storePathKey(rawDirectory, platform),
        storageFormat: mode,
      })
    },

    openLedger({ validate, validateUpdate, codec = null, fileName = 'dynamic-context.json', readOnly: ledgerReadOnly = false } = {}) {
      assertOpen()
      const useReadOnly = Boolean(effectiveReadOnly || ledgerReadOnly)
      if (storage?.db) {
        assertNoExternalFilesWitnessForSqliteLedger(storage.db, storageRoot, directory, fileName, platform)
      }
      const factory = fields => {
        if (storage?.db && fields.isWitness) {
          const resolvedRoot = resolveConfiguredPath(fields.projectRoot)
          const resolvedDir = resolveConfiguredPath(fields.directory)
          const rel = relativeWithin(resolvedRoot, resolvedDir, platform)
          if (!rel || !rel.segments.length) {
            storageError('STORE_OUTSIDE_PROJECT')
          }
          const rawDesc = {
            projectRoot: resolvedRoot,
            directory: resolvedDir,
            file: path.join(resolvedDir, fields.fileName ?? 'witness.json'),
            readOnly: Boolean(fields.readOnly || storage.db.readOnly),
          }
          return graphView(
            rawDesc,
            { ...fields, ledgerFileName: fields.ledgerFileName ?? fileName, workflowDirectory: directory, platform },
            storage.db,
          )
        }
        const raw = new FileGraphStore({ ...fields, ownerToken, platform, pendingLeaseReleases })
        return storage?.db
          ? graphView(
              raw,
              { ...fields, ledgerFileName: fields.ledgerFileName ?? fileName, workflowDirectory: directory, platform },
              storage.db,
            )
          : raw
      }
      const store = new TrackedGraphStore(
        {
          projectRoot: storageRoot,
          directory,
          fileName,
          platform,
          readOnly: useReadOnly,
          codec,
          validator: validate,
          updateValidator: validateUpdate,
          pendingLeaseReleases,
        },
        factory,
      )
      let ledgerClosed = false
      const assertLedgerOpen = () => {
        if (ledgerClosed) storageError('WORKFLOW_STORAGE_CLOSED')
        assertOpen()
      }
      const handle = {
        read(readOptions) {
          assertLedgerOpen()
          return store.read(readOptions)
        },
        compareAndSwap(expectedRevision, update) {
          assertLedgerOpen()
          return store.compareAndSwap(expectedRevision, update)
        },
        compareAndSwapPrepared(expectedRevision, update, prepare) {
          assertLedgerOpen()
          if (prepare !== undefined && typeof prepare !== 'function') {
            fail('INVALID_STORE_COMMIT_PREPARATION')
          }
          return store.compareAndSwapPrepared(expectedRevision, update, prepare)
        },
        inspect(inspectOptions) {
          assertLedgerOpen()
          return store.inspect(inspectOptions)
        },
        recoveryPlan(inspection) {
          assertLedgerOpen()
          return store.recoveryPlan(inspection)
        },
        restore(expectedWitnessChecksum) {
          assertLedgerOpen()
          return store.restore(expectedWitnessChecksum)
        },
        close() {
          ledgerClosed = true
          trackedStores.delete(handle)
        },
      }
      trackedStores.add(handle)
      return handle
    },

    openJournal() {
      assertOpen()
      const journal = storage?.db
        ? new SqliteFlowJournalStore({ workflowDatabase: storage.db, readOnly: effectiveReadOnly })
        : new SqliteFlowJournalStore({ directory, readOnly: effectiveReadOnly })
      openedJournals.add(journal)
      const originalClose = journal.close.bind(journal)
      journal.close = (...args) => {
        const result = originalClose(...args)
        openedJournals.delete(journal)
        return result
      }
      return journal
    },

    blobs,
    evidence,

    async acquireLease(scopeKey = 'workflow', leaseOptions = {}) {
      assertOpen()
      if (effectiveReadOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
      fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
      const configuredWorkflowId = options.workflowId ?? config.interop?.workflowId ?? config.workflowId ?? null
      const derivedRawId = `workflow_${digest(config.directory).slice(0, 40)}`
      const derivedResolvedId = `workflow_${digest(directory).slice(0, 40)}`
      const derivedCanonicalId = `workflow_${digest(storePathKey(rawDirectory, platform)).slice(0, 40)}`
      const isPrimaryWorkflowScope = scopeKey === 'workflow'
        || scopeKey === undefined
        || scopeKey === null
        || (configuredWorkflowId !== null && scopeKey === configuredWorkflowId)
        || scopeKey === derivedRawId
        || scopeKey === derivedResolvedId
        || scopeKey === derivedCanonicalId
        || (typeof scopeKey === 'string' && configuredWorkflowId === null && /^workflow_[a-z0-9_-]+$/.test(scopeKey))
      const leaseName = leaseOptions.fileName
        ?? (isPrimaryWorkflowScope
          ? '.direct-execution.lock'
          : `.workflow-${sanitizeScopeKey(scopeKey)}.lease`)
      if (typeof leaseName !== 'string' || !/^[.a-zA-Z0-9_-]+$/.test(leaseName) || ['.', '..'].includes(leaseName))
        fail('INVALID_EXECUTION_LEASE_NAME')
      const leaseFile = path.join(directory, leaseName)
      return acquireFileLease(leaseFile, {
        busy: leaseOptions.busy ?? 'DIRECT_EXECUTION_LEASE_HELD',
        invalid: leaseOptions.invalid ?? 'LOCK_OWNERSHIP_CHANGED',
        unavailable: leaseOptions.unavailable ?? 'DIRECT_EXECUTION_LEASE_UNAVAILABLE',
      })
    },

    admitRelease(installed, admitOptions = {}) {
      assertOpen()
      return admitWorkflowRelease(
        { projectRoot, storageRoot, directory, platform },
        storage,
        installed,
        { ...admitOptions, readOnly: Boolean(effectiveReadOnly || admitOptions?.readOnly) },
      )
    },

    hasFrozenRelease() {
      assertOpen()
      return hasFrozenWorkflow({ directory }, storage)
    },

    async backupAtBoundary(_reason) {
      assertOpen()
      if (effectiveReadOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
      if (!storage) return
      return storage.backupAtBoundary()
    },

    async flushBackup() {
      assertOpen()
      if (!storage) return
      return storage.flushBackup()
    },

    close() {
      if (closingPromise) return closingPromise
      if (closed) return Promise.resolve()
      closing = true
      let clearCache = false
      let promise
      promise = (async () => {
        const errors = []
        const failedJournals = new Set()
        const drainJournals = () => {
          while (true) {
            const pending = [...openedJournals].filter(j => !failedJournals.has(j))
            if (pending.length === 0) break
            let closedAny = false
            for (const journal of pending) {
              if (!openedJournals.has(journal)) continue
              try {
                journal.close()
                openedJournals.delete(journal)
                closedAny = true
              } catch (error) {
                failedJournals.add(journal)
                errors.push(error)
              }
            }
            if (!closedAny) break
          }
        }
        drainJournals()
        if (openedJournals.size === 0 && storage && ownedStorage && !storageClosed) {
          let flushError = null
          try {
            await storage.flushBackup()
          } catch (error) {
            flushError = error
          } finally {
            drainJournals()
            if (openedJournals.size === 0 && !storageClosed) {
              try {
                storage.close()
                storageClosed = true
              } catch (closeError) {
                errors.push(closeError)
              }
            }
          }
          if (flushError) errors.unshift(flushError)
        }
        drainJournals()
        if (typeof blobs.close === 'function') {
          try {
            blobs.close()
          } catch (blobCloseError) {
            errors.push(blobCloseError)
          }
        }
        const hasOpenResources = openedJournals.size > 0
          || (Boolean(storage && ownedStorage) && !storageClosed)
          || Boolean(blobs.hasPendingLeaseRelease?.())
          || pendingLeaseReleases.has()
        if (errors.length === 0 && !hasOpenResources) {
          trackedStores.clear()
          closing = false
          closed = true
          return
        }
        // If open journals or owned storage remain unclosed (e.g. close() called
        // during an active journal.tx()), reset `closing` and clear `closingPromise`
        // so retrying close() after the transaction completes cleanly closes everything.
        if (hasOpenResources) {
          closing = false
          clearCache = true
          if (promise !== undefined && closingPromise === promise) closingPromise = null
        } else {
          trackedStores.clear()
          closing = false
          closed = true
        }
        if (errors.length === 1) throw errors[0]
        throw new AggregateError(errors, errors.map(error => error?.message ?? String(error)).join('; '))
      })()
      if (!clearCache) {
        closingPromise = promise
      }
      return promise
    },
  }
}
