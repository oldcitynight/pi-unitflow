// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { credentialFiles } from '../platform/credentials.mjs'
import { pathContains, resolveExistingAncestor } from '../platform/fs.mjs'

const strictPrivateName = name => /^(?:\.git|\.pi|\.agents|credentials|secrets|\.env.*|pi\.jsonc?|credentials\.json|auth\.json|tokens?\.json)$/i.test(name)
  || /\.(?:key|pem|p12)$/i.test(name)
// Repository mode protects VCS metadata, agent/pi config, env secrets,
// and standard credential JSON files without masking legitimate source/vendor
// packages named `credentials`/`secrets` or repository `*.pem`/`*.key` test fixtures.
const repositoryPrivateName = name => /^(?:\.git|\.pi|\.agents|\.env.*|pi\.jsonc?|credentials\.json|auth\.json|tokens?\.json)$/i.test(name)
const comparisonKey = file => process.platform === 'linux' ? file : file.toLowerCase()
const unresolved = error => ['ENOENT', 'ENOTDIR', 'ELOOP'].includes(error.code)

function aliases(file, base) {
  const lexical = base ? path.resolve(base, file) : path.resolve(file)
  try { return [lexical, resolveExistingAncestor(lexical)] }
  catch (error) {
    if (unresolved(error)) return [lexical]
    throw error
  }
}

function canonicalRoot(file, base) {
  const lexical = base ? path.resolve(base, file) : path.resolve(file)
  try { return resolveExistingAncestor(lexical) }
  catch (error) {
    if (unresolved(error)) return lexical
    throw error
  }
}

// Take a fresh inventory for each operation. A private symlink can point at
// a public-looking filename and configured roots can move between invocations.
export function workspacePrivacy(config, { runtime, subprocess = false } = {}) {
  const privacyMode = runtime?.privacyMode ?? config.direct?.runtime?.privacyMode ?? 'strict'
  const privateName = privacyMode === 'repository' ? repositoryPrivateName : strictPrivateName
  const root = fs.realpathSync(config.projectRoot)
  const storage = config.storageRoot && resolveExistingAncestor(config.storageRoot)
  const configuredPrivateRoots = [
    ...(config.direct?.runtime?.privateReadRoots ?? []),
    ...(runtime?.privateReadRoots ?? []),
  ].filter(Boolean).map(file => path.resolve(root, file))
  const declaredRoots = [...new Set([
    config.directory,
    ...(config.credentials?.homes ?? []),
    ...configuredPrivateRoots,
    ...(storage && storage !== root && !pathContains(storage, root) ? [storage] : []),
  ].filter(Boolean).map(file => canonicalRoot(file)))]
  const roots = [...new Set([
    config.directory,
    ...(config.credentials?.homes ?? []),
    ...configuredPrivateRoots,
  ].filter(Boolean).flatMap(file => aliases(file)))]
  // A store above the project has an explicit workspace carve-out in the sandbox.
  if (storage && storage !== root && !pathContains(storage, root)) roots.push(storage)
  const credentials = credentialFiles(config.credentials)
  const keys = [...new Set(credentials.flatMap(file => aliases(file)).map(comparisonKey))]
  const locations = credentials.filter(file => !pathContains(root, file))
  const directories = new Set(), privateFiles = new Set(), linkedTargets = []
  const declaredDirectories = new Set(), existingDeclared = new Set(), absentCandidates = new Set()
  for (const dir of declaredRoots) {
    let real, stat
    try {
      real = fs.realpathSync(dir)
      stat = fs.lstatSync(real)
    } catch (error) {
      if (unresolved(error)) {
        declaredDirectories.add(dir)
        absentCandidates.add(dir)
        continue
      }
      throw error
    }
    if (stat.isDirectory()) {
      declaredDirectories.add(real)
      existingDeclared.add(real)
    }
  }
  function configured(file) {
    const value = comparisonKey(file)
    return roots.some(dir => pathContains(dir, file)) || keys.some(key => value === key || value.startsWith(key + '.'))
  }
  function exclude(file, link = false) {
    let real, stat
    try {
      real = fs.realpathSync(file)
      stat = fs.lstatSync(real)
    } catch (error) {
      if (unresolved(error)) return
      throw error
    }
    // A back-link has no independent subtree. The walk already protects the
    // ancestor's real entries; following the cycle would mask the workspace.
    if (link && stat.isDirectory() && pathContains(real, file)) return
    if (link) linkedTargets.push(real)
    if (stat.isDirectory()) directories.add(real)
    else privateFiles.add(real)
  }
  if (subprocess) {
    for (const file of [...roots, ...(storage && storage !== root ? [storage] : []), ...locations.map(file => path.dirname(file)), ...credentials]) exclude(file)
  }
  const pending = [root]
  while (pending.length) {
    const dir = pending.pop()
    let entries
    try { entries = fs.readdirSync(dir, { withFileTypes: true }) }
    catch (error) {
      if (error.code === 'ENOENT') continue
      if (!['EACCES', 'EPERM'].includes(error.code)) throw error
      directories.add(dir)
      continue
    }
    for (const entry of entries) {
      if (!subprocess && !entry.isSymbolicLink() && !entry.isDirectory()) continue
      const file = path.join(dir, entry.name)
      if (privateName(entry.name) || configured(file)) {
        if (subprocess || entry.isSymbolicLink()) exclude(file, entry.isSymbolicLink())
      } else if (entry.isDirectory()) pending.push(file)
      else if (subprocess && entry.isFile() && fs.lstatSync(file, { throwIfNoEntry: false })?.nlink > 1) privateFiles.add(file)
    }
  }
  const existingPrivateDirs = [...new Set([...directories, ...existingDeclared])]
  const coveredByExisting = candidate => existingPrivateDirs.some(dir =>
    pathContains(dir, candidate) && !(pathContains(dir, root) && pathContains(root, candidate)))
  const hasExistingPrivateNamedAncestor = candidate => {
    if (!pathContains(root, candidate)) return false
    let cur = path.dirname(candidate)
    while (pathContains(root, cur) && cur !== root) {
      if (privateName(path.basename(cur)) && fs.lstatSync(cur, { throwIfNoEntry: false })?.isDirectory()) return true
      cur = path.dirname(cur)
    }
    return false
  }
  const absentDirectories = [...absentCandidates].filter(dir => !coveredByExisting(dir) && !hasExistingPrivateNamedAncestor(dir))
  return {
    isPrivate(file) {
      return path.relative(root, file).split(path.sep).some(privateName) || configured(file)
        || linkedTargets.some(real => pathContains(real, file))
    },
    directories: [...directories],
    declaredDirectories: [...declaredDirectories],
    absentDirectories,
    privateFiles: [...privateFiles],
    locations,
  }
}
