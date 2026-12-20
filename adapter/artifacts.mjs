// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { digest, GraphError } from 'unitflow-core/graph'
import { isRealPath } from '../platform/fs.mjs'
import { readArtifactIdentity as readIdentity, realProjectPath as realPath } from '../platform/evidence.mjs'
import { storedEntry, statFromInfo, workflowLocation } from './workflow-io.mjs'
import { sha256, storageError } from './workflow-database.mjs'

function isHiddenPhysicalKey(db, name) {
  return Boolean(db?.isPendingPhysicalDelete?.(name) || db?.isTombstoned?.(name))
}

function hasHiddenPhysicalAncestor(db, name) {
  if (!db || typeof name !== 'string' || !name) return false
  const parts = name.split('/')
  for (let i = 1; i < parts.length; i++) {
    if (isHiddenPhysicalKey(db, parts.slice(0, i).join('/'))) return true
  }
  return false
}

function realVirtualProjectPath(root, requested, loc) {
  const realRoot = realPath(root, root, { directory: true })
  const resolvedRequested = path.resolve(requested)
  const relFromRoot = path.relative(realRoot, resolvedRequested)
  if (!relFromRoot || relFromRoot === '..' || relFromRoot.startsWith('..' + path.sep) || path.isAbsolute(relFromRoot)) {
    throw new GraphError('PATH_OUTSIDE_OWN_PROJECT')
  }
  const parts = relFromRoot.split(path.sep)
  let dbDirReal = loc.db.directory
  try { dbDirReal = fs.realpathSync(loc.db.directory) } catch {}
  let cursor = realRoot
  for (let i = 0; i < parts.length - 1; i++) {
    cursor = path.join(cursor, parts[i])
    let st
    try {
      st = fs.lstatSync(cursor, { throwIfNoEntry: false })
    } catch (error) {
      if (error?.code === 'ENOTDIR') throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
      throw error
    }
    if (!st) {
      return path.join(realRoot, ...parts)
    }
    if (st.isSymbolicLink()) {
      throw new GraphError('PROJECT_SYMLINK_REJECTED')
    }
    if (st.isDirectory()) {
      if (!isRealPath(cursor)) throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
      continue
    }
    if (st.isFile()) {
      const relToDb = path.relative(dbDirReal, cursor)
      if (relToDb && relToDb !== '..' && !relToDb.startsWith('..' + path.sep) && !path.isAbsolute(relToDb)) {
        const ancestorKey = relToDb.split(path.sep).join('/')
        if (isHiddenPhysicalKey(loc.db, ancestorKey)) {
          // Physical regular file is logically deleted (tombstoned or pending unlink
          // in SQLite); its logical descendants live purely in SQLite virtual storage.
          return path.join(realRoot, ...parts)
        }
      }
    }
    throw new GraphError('PROJECT_PATH_TYPE_OR_IDENTITY')
  }
  return path.join(realRoot, ...parts)
}

export function realProjectPath(root, requested, options) {
  if (options?.directory === false) {
    const loc = workflowLocation(requested)
    if (loc) {
      if (storedEntry(requested)) {
        return realVirtualProjectPath(root, requested, loc)
      }
      if (isHiddenPhysicalKey(loc.db, loc.name) || hasHiddenPhysicalAncestor(loc.db, loc.name)) {
        // Honor SQLite tombstones/pending deletes BEFORE touching any surviving
        // physical shadow file (even when allowMissing: true, e.g. evidence.current
        // on a tombstoned 2-link shadow or under a tombstoned physical parent!).
        if (options?.allowMissing) {
          return realVirtualProjectPath(root, requested, loc)
        }
        throw Object.assign(new Error(`ENOENT: no such file or directory, open '${requested}'`), { code: 'ENOENT' })
      }
    }
  }
  return realPath(root, requested, options)
}

export function readArtifactIdentity(root, ref, signal, options = {}) {
  const opts = options ?? {}
  const maxBytes = opts.maxBytes === undefined ? null : opts.maxBytes
  if (maxBytes !== null && (!Number.isSafeInteger(maxBytes) || maxBytes < 1)) {
    throw new GraphError('ARTIFACT_BYTE_POLICY_INVALID')
  }
  const file = path.resolve(root, ref.ref)
  const loc = workflowLocation(file)
  if (loc) {
    const snapshotIdentity = loc.db.withReadSnapshot(() => {
      if (loc.db.isTombstoned?.(loc.name)) {
        throw Object.assign(new Error(`ENOENT: no such file or directory, open '${file}'`), { code: 'ENOENT' })
      }
      const entry = storedEntry(file)
      if (!entry) {
        if (isHiddenPhysicalKey(loc.db, loc.name) || hasHiddenPhysicalAncestor(loc.db, loc.name)) {
          throw Object.assign(new Error(`ENOENT: no such file or directory, open '${file}'`), { code: 'ENOENT' })
        }
        return null
      }
      signal?.throwIfAborted()
      const resolvedFile = realProjectPath(root, file, { directory: false })
      if (resolvedFile.toLowerCase().endsWith('.gguf')) {
        throw new GraphError('MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT')
      }
      if (maxBytes !== null && entry.info.size > maxBytes) {
        throw new GraphError('ARTIFACT_BYTE_LIMIT')
      }
      // Verify the backing bytes, including external media, and derive metadata
      // from the exact same atomic SQLite snapshot revision.
      const bytes = entry.db.range(entry.info)
      if (!Buffer.isBuffer(bytes) || bytes.length !== entry.info.size || sha256(bytes) !== entry.info.sha) {
        storageError('WORKFLOW_STORAGE_CONTENT_CHANGED')
      }
      const current = entry.db.info(entry.name, { publicOnly: true })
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
        path: file,
        sha256: entry.info.sha,
        stat: Object.fromEntries(['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'].map(key => [key, String(meta[key])])),
      }
    })
    if (snapshotIdentity) return snapshotIdentity
  }
  return readIdentity(root, ref, signal, { ...opts, maxBytes })
}

export function artifactProof(root, ref, signal, options = {}) {
  if (!ref.sha256) throw new GraphError('ARTIFACT_SHA_REQUIRED')
  const identity = readArtifactIdentity(root, ref, signal, options)
  if (ref.sha256 !== identity.sha256) {
    throw new GraphError('ARTIFACT_CHANGED_OR_HASH_MISMATCH', {
      path: '/sha256',
      item: ref.ref,
      expected: ref.sha256,
      observed: identity.sha256,
    })
  }
  return identity
}

export function artifactCurrentIdentity(root, ref, signal, options = {}) {
  if (!ref.sha256) throw new GraphError('ARTIFACT_SHA_REQUIRED')
  try {
    const id = readArtifactIdentity(root, ref, signal, options)
    return {
      ref: id.path,
      acceptedSha256: ref.sha256,
      currentSha256: id.sha256,
      status: id.sha256 === ref.sha256 ? 'UNCHANGED' : 'CHANGED',
      stat: id.stat,
    }
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
    return { ref: ref.ref, acceptedSha256: ref.sha256, currentSha256: null, status: 'MISSING' }
  }
}
