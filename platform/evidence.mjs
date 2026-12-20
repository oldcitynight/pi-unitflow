// SPDX-License-Identifier: GPL-3.0-only
import {
  workspacePath,
  ordinaryPath,
  isRealPath,
  openNoFollow,
  relativeWithin,
} from './fs.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { digest, GraphError } from 'unitflow-core/graph'


const fail = (code, detail = code) => { throw new GraphError(code, detail) }
export function realProjectPath(root, requested, { directory = true, allowMissing = false, singleLink = false, platform = process.platform, canonicalizeCase = true } = {}) {
  const useWin32Api = platform === 'win32'
    && (process.platform === 'win32' || (typeof requested === 'string' && !requested.startsWith('/')))
  const pathApi = useWin32Api ? path.win32 : path
  const normalizedRequested = typeof requested === 'string' && useWin32Api ? ordinaryPath(requested, 'win32') : requested
  if (typeof normalizedRequested !== 'string' || !pathApi.isAbsolute(normalizedRequested)) fail('ABSOLUTE_PROJECT_PATH_REQUIRED')
  const rawRoot = useWin32Api ? ordinaryPath(root, 'win32') : root
  root = workspacePath(rawRoot)
  const rawResolved = pathApi.resolve(normalizedRequested)
  const resolvedValue = workspacePath(rawResolved)
  const rel = relativeWithin(root, resolvedValue, platform)
  if (!rel) fail('PATH_OUTSIDE_OWN_PROJECT')
  let relParts = rel.segments
  if (!canonicalizeCase) {
    const rawRel = relativeWithin(root, rawResolved, platform)
      ?? (rawRoot !== root ? relativeWithin(rawRoot, rawResolved, platform) : null)
    if (
      rawRel
      && rawRel.segments.length === relParts.length
      && rawRel.segments.every((seg, i) => seg.toLowerCase() === relParts[i].toLowerCase())
    ) {
      relParts = rawRel.segments
    }
  }
  const canonicalValue = relParts.length ? pathApi.join(root, ...relParts) : root
  let cursor = root
  for (const part of relParts) {
    cursor = pathApi.join(cursor, part)
    const entry = fs.lstatSync(cursor, { throwIfNoEntry: !allowMissing })
    if (!entry) {
      let ancestor = pathApi.dirname(cursor)
      while (true) {
        let ast
        try {
          ast = fs.lstatSync(ancestor, { throwIfNoEntry: false })
        } catch (error) {
          if (error?.code === 'ENOTDIR') fail('PROJECT_PATH_TYPE_OR_IDENTITY')
          throw error
        }
        if (ast) {
          if (ast.isSymbolicLink()) fail('PROJECT_SYMLINK_REJECTED')
          if (!ast.isDirectory() || !isRealPath(ancestor, platform)) fail('PROJECT_PATH_TYPE_OR_IDENTITY')
          return canonicalValue
        }
        const nextParent = pathApi.dirname(ancestor)
        if (nextParent === ancestor) fail('PROJECT_PATH_TYPE_OR_IDENTITY')
        ancestor = nextParent
      }
    }
    if (entry.isSymbolicLink()) fail('PROJECT_SYMLINK_REJECTED')
  }
  const info = fs.lstatSync(canonicalValue)
  if (singleLink && info.nlink !== 1) fail('WORKSPACE_FILE_TYPE_DENIED')
  if (!isRealPath(canonicalValue, platform) || (directory ? !info.isDirectory() : !info.isFile())) fail('PROJECT_PATH_TYPE_OR_IDENTITY')
  if (platform === 'darwin' && canonicalizeCase) {
    const real = process.platform === 'darwin'
      ? fs.realpathSync.native(canonicalValue)
      : fs.realpathSync(canonicalValue)
    if (real !== canonicalValue) {
      const realRel = relativeWithin(root, real, platform)
      if (realRel) {
        const curStat = fs.lstatSync(canonicalValue, { bigint: true })
        const realStat = fs.lstatSync(real, { bigint: true })
        if (curStat.dev === realStat.dev && curStat.ino === realStat.ino) {
          return realRel.segments.length ? pathApi.join(root, ...realRel.segments) : root
        }
      }
    }
  }
  return canonicalValue
}
export function artifactProof(projectRoot, ref, signal, { maxBytes = null, platform = process.platform, canonicalizeCase = true } = {}) {
  if (!ref.sha256) fail('ARTIFACT_SHA_REQUIRED')
  const identity = readArtifactIdentity(projectRoot, ref, signal, { maxBytes, platform, canonicalizeCase })
  if (identity.sha256 !== ref.sha256) fail('ARTIFACT_CHANGED_OR_HASH_MISMATCH', { path: '/sha256', item: ref.ref, reason: 'The declared SHA-256 differs from current file bytes.', expected: ref.sha256, observed: identity.sha256, repair: 'Check the existing evidence and the intended file identity; do not fabricate a hash or silently change the acceptance criterion.' })
  return identity
}
/** Observation of a historically verified deliverable, never current acceptance. */
export function artifactCurrentIdentity(projectRoot, ref, signal, options) {
  if (!ref.sha256) fail('ARTIFACT_SHA_REQUIRED')
  try {
    const identity = readArtifactIdentity(projectRoot, ref, signal, options)
    return { ref: identity.path, acceptedSha256: ref.sha256, currentSha256: identity.sha256,
      status: identity.sha256 === ref.sha256 ? 'UNCHANGED' : 'CHANGED', stat: identity.stat }
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
    return { ref: ref.ref, acceptedSha256: ref.sha256, currentSha256: null, status: 'MISSING' }
  }
}
/** Host-only current-byte identity, without an asserted prior hash or acceptance. */
export function readArtifactIdentity(projectRoot, ref, signal, { maxBytes = null, platform = process.platform, canonicalizeCase = true } = {}) {
  if (maxBytes !== null && (!Number.isSafeInteger(maxBytes) || maxBytes < 1)) fail('ARTIFACT_BYTE_POLICY_INVALID')
  const useWin32Api = platform === 'win32'
    && (process.platform === 'win32' || (typeof projectRoot === 'string' && !projectRoot.startsWith('/')))
  const pathApi = useWin32Api ? path.win32 : path
  const rawRef = useWin32Api && typeof ref.ref === 'string' ? ordinaryPath(ref.ref, 'win32') : ref.ref
  const rawRoot = useWin32Api && typeof projectRoot === 'string' ? ordinaryPath(projectRoot, 'win32') : projectRoot
  const requested = pathApi.isAbsolute(rawRef) ? rawRef : pathApi.resolve(rawRoot, rawRef)
  const file = realProjectPath(projectRoot, requested, { directory: false, platform, canonicalizeCase })
  if (file.toLowerCase().endsWith('.gguf')) fail('MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT')
  const fd = openNoFollow(file, fs.constants.O_RDONLY)
  try {
    const before = fs.fstatSync(fd, { bigint: true })
    if (!before.isFile() || before.nlink !== 1n || maxBytes !== null && before.size > BigInt(maxBytes)) fail('ARTIFACT_BYTE_LIMIT')
    const hash = createHash('sha256'), buffer = Buffer.alloc(65536)
    let total = 0n
    while (true) {
      signal?.throwIfAborted()
      const bytes = fs.readSync(fd, buffer, 0, buffer.length, null)
      if (!bytes) break
      total += BigInt(bytes); if (total > before.size) fail('ARTIFACT_GREW_DURING_READ')
      hash.update(buffer.subarray(0, bytes))
    }
    const after = fs.fstatSync(fd, { bigint: true }), outside = fs.lstatSync(file, { bigint: true })
    const keys = ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs']
    if (total !== before.size || keys.some(key => before[key] !== after[key] || before[key] !== outside[key])
        || !isRealPath(file, platform)) fail('ARTIFACT_CHANGED_OR_HASH_MISMATCH')
    return { kind: 'artifact', refDigest: digest(ref), path: file, sha256: hash.digest('hex'),
      stat: Object.fromEntries(keys.map(key => [key, String(before[key])])) }
  } finally { fs.closeSync(fd) }
}

