// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'

export function isWindowsDevice(part) {
  return /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:[ .:]|$)/i.test(part)
}

export function logicalKey(raw, platform = process.platform) {
  const key = typeof raw === 'string' && (platform === 'win32' ? raw.replaceAll('\\', '/') : raw)
  if (!key || key.split('/').some(p => !p || p === '.' || p === '..' ||
    /[\0:]/.test(p) || isWindowsDevice(p))) {
    throw Object.assign(Error('WORKFLOW_STORAGE_INVALID_KEY'), { code: 'WORKFLOW_STORAGE_INVALID_KEY' })
  }
  return key
}

// Normalize only the DOS-drive and UNC forms of the extended namespace.
export function ordinaryPath(value, platform = process.platform) {
  if (platform !== 'win32') return value
  return value.replaceAll('/', '\\').replace(/^\\\\\?\\UNC\\/i, '\\\\').replace(/^\\\\\?\\(?=[A-Z]:\\)/i, '')
}

export function isRealPath(file, platform = process.platform) {
  if (process.platform !== 'win32') {
    const real = fs.realpathSync(file)
    if (real === file) return true
    if (platform === 'darwin') {
      const resolved = path.posix.resolve(file)
      if (resolved !== file) return false
      const parsed = path.posix.parse(resolved)
      const segs = resolved.slice(parsed.root.length).split('/').filter(Boolean)
      let cursor = parsed.root || '/'
      for (const seg of segs) {
        cursor = path.posix.join(cursor, seg)
        const st = fs.lstatSync(cursor)
        if (st.isSymbolicLink()) return false
      }
      if (!pathContains(real, resolved, 'darwin') || !pathContains(resolved, real, 'darwin')) return false
      const a = fs.lstatSync(resolved, { bigint: true })
      const b = fs.lstatSync(real, { bigint: true })
      return a.dev === b.dev && a.ino === b.ino
    }
    return false
  }
  // A native realpath may expand an 8.3 component or change case. Verify
  // the chain before accepting aliases, then compare full-width file IDs.
  assertDirectoryChain(file)
  const real = fs.realpathSync.native(file)
  const a = fs.lstatSync(file, { bigint: true }), b = fs.lstatSync(real, { bigint: true })
  return a.dev === b.dev && a.ino === b.ino
}

// Expand existing Windows components before applying workspace/private-root
// policy, including for a missing descendant beneath an 8.3 directory alias.
export function workspacePath(file) {
  if (process.platform !== 'win32') return file
  const missing = []
  let current = ordinaryPath(file)
  while (!fs.lstatSync(current, { throwIfNoEntry: false })) {
    const parent = path.dirname(current)
    if (parent === current) return ordinaryPath(file)
    missing.unshift(path.basename(current))
    current = parent
  }
  assertDirectoryChain(current)
  return path.join(ordinaryPath(fs.realpathSync.native(current)), ...missing)
}

export function resolveExistingAncestor(file) {
  const absolute = path.resolve(file)
  try { return ordinaryPath(fs.realpathSync.native(absolute)) }
  catch (error) {
    const parent = path.dirname(absolute)
    if (error.code !== 'ENOENT' || parent === absolute) throw error
    return path.join(resolveExistingAncestor(parent), path.basename(absolute))
  }
}

function isNoEntryError(error, targetPath = '') {
  if (!error) return false
  if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return true
  return process.platform === 'win32' && error.code === 'UNKNOWN' && typeof targetPath === 'string' && /^\\\\/.test(targetPath)
}

function flipAsciiCase(str) {
  let out = ''
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i)
    if (c >= 65 && c <= 90) out += String.fromCharCode(c + 32)
    else if (c >= 97 && c <= 122) out += String.fromCharCode(c - 32)
    else out += str[i]
  }
  return out
}

// Flip strictly pure ASCII A-Z <-> a-z; NEVER call .toUpperCase() on non-ASCII
// characters like 'ß' (which expands 1 char -> 'SS' and fails NTFS simple case matching).
function caseFlipVariant(str) {
  return flipAsciiCase(str)
}

function flipFirstAsciiCase(str) {
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i)
    if (c >= 65 && c <= 90) {
      return str.slice(0, i) + String.fromCharCode(c + 32) + str.slice(i + 1)
    }
    if (c >= 97 && c <= 122) {
      return str.slice(0, i) + String.fromCharCode(c - 32) + str.slice(i + 1)
    }
  }
  return str
}

function asciiLower(str) {
  let out = ''
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i)
    out += (c >= 65 && c <= 90) ? String.fromCharCode(c + 32) : str[i]
  }
  return out
}

function asciiUpper(str) {
  let out = ''
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i)
    out += (c >= 97 && c <= 122) ? String.fromCharCode(c - 32) : str[i]
  }
  return out
}

function caseProbeVariants(seg, entries) {
  const out = []
  const seen = new Set([seg])
  const add = cand => {
    if (typeof cand === 'string' && cand && !seen.has(cand)) {
      seen.add(cand)
      out.push(cand)
    }
  }
  if (Array.isArray(entries)) {
    const segLower = seg.toLowerCase()
    for (const e of entries) {
      if (typeof e === 'string' && e !== seg && e.toLowerCase() === segLower) {
        add(e)
      }
    }
  }
  add(caseFlipVariant(seg))
  add(flipFirstAsciiCase(seg))
  add(asciiLower(seg))
  add(asciiUpper(seg))
  return out
}

export function resolveProbePathContext(rawPath, platform = process.platform) {
  if (platform === 'win32') {
    const ord = ordinaryPath(rawPath, 'win32')
    const resolved = ordinaryPath(path.win32.resolve(ord), 'win32')
    const parsed = path.win32.parse(resolved)
    const probeAsPosix = process.platform !== 'win32' && parsed.root === '\\'
    const tail = parsed.root ? resolved.slice(parsed.root.length) : resolved
    const segments = tail ? tail.split('\\').filter(Boolean) : []
    const joinFn = probeAsPosix ? path.posix.join : path.win32.join
    const probeRoot = probeAsPosix ? '/' : parsed.root
    const probePath = segments.length ? joinFn(probeRoot, ...segments) : probeRoot
    return { ord, resolved, parsed, segments, probeAsPosix, joinFn, probeRoot, probePath }
  }
  const resolved = path.posix.resolve(rawPath)
  const parsed = path.posix.parse(resolved)
  const tail = parsed.root ? resolved.slice(parsed.root.length) : resolved
  const segments = tail ? tail.split('/').filter(Boolean) : []
  const probeRoot = parsed.root || '/'
  return {
    ord: rawPath,
    resolved,
    parsed,
    segments,
    probeAsPosix: true,
    joinFn: path.posix.join,
    probeRoot,
    probePath: resolved,
  }
}

// Probe ONLY `parentProbeDir` for case sensitivity (never a child dir!).
// ONLY interprets ENOENT/ENOTDIR as absent; ALWAYS propagates EIO/EACCES/EPERM/etc.
export function probeParentDirCaseSensitive(
  parentProbeDir,
  hintSegs = [],
  { joinFn = path.join, defaultCaseSensitive = false } = {},
) {
  if (typeof parentProbeDir !== 'string' || !parentProbeDir) return defaultCaseSensitive
  let parentStat
  try {
    parentStat = fs.lstatSync(parentProbeDir, { throwIfNoEntry: false })
  } catch (error) {
    if (isNoEntryError(error)) return defaultCaseSensitive
    throw error
  }
  if (!parentStat || !parentStat.isDirectory() || parentStat.isSymbolicLink()) return defaultCaseSensitive

  let entries = null
  try {
    entries = fs.readdirSync(parentProbeDir)
  } catch (error) {
    if (!isNoEntryError(error)) throw error
  }

  // Fold strictly by `.toLowerCase()` (WITHOUT `.normalize('NFC')`) so NTFS-like
  // CI + distinct NFC/NFD directories are NOT misclassified as case-sensitive.
  if (Array.isArray(entries)) {
    const seenLower = new Map()
    for (const entry of entries) {
      if (typeof entry !== 'string') continue
      const lower = entry.toLowerCase()
      const prev = seenLower.get(lower)
      if (prev !== undefined && prev !== entry) {
        return true
      }
      seenLower.set(lower, entry)
    }
  }

  const hints = Array.isArray(hintSegs) ? hintSegs : (hintSegs ? [hintSegs] : [])
  for (const seg of hints) {
    if (typeof seg !== 'string' || !seg) continue
    let segStat
    try {
      segStat = fs.lstatSync(joinFn(parentProbeDir, seg), { throwIfNoEntry: false, bigint: true })
    } catch (error) {
      if (!isNoEntryError(error)) throw error
      segStat = undefined
    }
    if (segStat) {
      const candidates = caseProbeVariants(seg, entries)
      if (candidates.length > 0) {
        for (const cand of candidates) {
          let flipStat
          try {
            flipStat = fs.lstatSync(joinFn(parentProbeDir, cand), { throwIfNoEntry: false, bigint: true })
          } catch (error) {
            if (!isNoEntryError(error)) throw error
            flipStat = undefined
          }
          if (!flipStat) continue
          if (
            segStat.dev !== undefined && segStat.ino !== undefined
            && flipStat.dev !== undefined && flipStat.ino !== undefined
            && (flipStat.dev !== segStat.dev || flipStat.ino !== segStat.ino)
          ) {
            return true
          }
          return false
        }
        return true
      }
    } else if (Array.isArray(entries)) {
      const segLower = seg.toLowerCase()
      if (entries.some(e => typeof e === 'string' && e.toLowerCase() === segLower && e !== seg)) {
        return true
      }
    }
  }

  if (Array.isArray(entries)) {
    for (const entry of entries) {
      if (typeof entry !== 'string') continue
      const candidates = caseProbeVariants(entry, entries)
      if (candidates.length === 0) continue
      let entryStat
      try {
        entryStat = fs.lstatSync(joinFn(parentProbeDir, entry), { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (!isNoEntryError(error)) throw error
        continue
      }
      if (!entryStat) continue
      for (const cand of candidates) {
        let flipStat
        try {
          flipStat = fs.lstatSync(joinFn(parentProbeDir, cand), { throwIfNoEntry: false, bigint: true })
        } catch (error) {
          if (!isNoEntryError(error)) throw error
          flipStat = undefined
        }
        if (!flipStat) continue
        if (
          entryStat.dev !== undefined && entryStat.ino !== undefined
          && flipStat.dev !== undefined && flipStat.ino !== undefined
          && (flipStat.dev !== entryStat.dev || flipStat.ino !== entryStat.ino)
        ) {
          return true
        }
        return false
      }
      return true
    }
  }

  return defaultCaseSensitive
}

// Probe ONLY `parentProbeDir` for Unicode normalization independently of case sensitivity.
// ONLY interprets ENOENT/ENOTDIR as absent; ALWAYS propagates EIO/EACCES/EPERM/etc.
export function probeParentDirUnicodeNormalizing(
  parentProbeDir,
  hintSegs = [],
  { joinFn = path.join, defaultNormalizing = false } = {},
) {
  if (typeof parentProbeDir !== 'string' || !parentProbeDir) return defaultNormalizing
  let parentStat
  try {
    parentStat = fs.lstatSync(parentProbeDir, { throwIfNoEntry: false })
  } catch (error) {
    if (isNoEntryError(error)) return defaultNormalizing
    throw error
  }
  if (!parentStat || !parentStat.isDirectory() || parentStat.isSymbolicLink()) return defaultNormalizing

  let entries = null
  try {
    entries = fs.readdirSync(parentProbeDir)
  } catch (error) {
    if (!isNoEntryError(error)) throw error
  }

  if (Array.isArray(entries)) {
    const seenNfc = new Map()
    for (const entry of entries) {
      if (typeof entry !== 'string') continue
      const nfc = entry.normalize('NFC')
      const prev = seenNfc.get(nfc)
      if (prev !== undefined && prev !== entry) {
        return false
      }
      seenNfc.set(nfc, entry)
    }
  }

  const hints = Array.isArray(hintSegs) ? hintSegs : (hintSegs ? [hintSegs] : [])
  const hintNfcSet = new Set()
  for (const h of hints) {
    if (typeof h !== 'string' || !h) continue
    const nfc = h.normalize('NFC')
    const nfd = h.normalize('NFD')
    hintNfcSet.add(nfc)
    if (nfc === nfd) continue
    let nfcStat
    let nfdStat
    try {
      nfcStat = fs.lstatSync(joinFn(parentProbeDir, nfc), { throwIfNoEntry: false, bigint: true })
    } catch (error) {
      if (!isNoEntryError(error)) throw error
      nfcStat = undefined
    }
    try {
      nfdStat = fs.lstatSync(joinFn(parentProbeDir, nfd), { throwIfNoEntry: false, bigint: true })
    } catch (error) {
      if (!isNoEntryError(error)) throw error
      nfdStat = undefined
    }
    if (nfcStat && nfdStat) {
      return Boolean(
        nfcStat.dev !== undefined && nfcStat.ino !== undefined
        && nfdStat.dev !== undefined && nfdStat.ino !== undefined
        && nfcStat.dev === nfdStat.dev && nfcStat.ino === nfdStat.ino
      )
    }
    if (nfcStat || nfdStat) {
      return false
    }
  }
  const candidates = []
  const others = []
  if (Array.isArray(entries)) {
    for (const entry of entries) {
      if (typeof entry !== 'string') continue
      const nfc = entry.normalize('NFC')
      const nfd = entry.normalize('NFD')
      if (nfc === nfd) continue
      if (hintNfcSet.has(nfc)) candidates.push(entry)
      else others.push(entry)
    }
  }
  for (const entry of [...candidates, ...others]) {
    let entryStat
    try {
      entryStat = fs.lstatSync(joinFn(parentProbeDir, entry), { throwIfNoEntry: false, bigint: true })
    } catch (error) {
      if (!isNoEntryError(error)) throw error
      continue
    }
    if (!entryStat) continue
    const nfc = entry.normalize('NFC')
    const nfd = entry.normalize('NFD')
    const otherForm = entry === nfc ? nfd : nfc
    let otherStat
    try {
      otherStat = fs.lstatSync(joinFn(parentProbeDir, otherForm), { throwIfNoEntry: false, bigint: true })
    } catch (error) {
      if (!isNoEntryError(error)) throw error
      otherStat = undefined
    }
    if (!otherStat) return false
    return Boolean(
      entryStat.dev !== undefined && entryStat.ino !== undefined
      && otherStat.dev !== undefined && otherStat.ino !== undefined
      && otherStat.dev === entryStat.dev && otherStat.ino === entryStat.ino
    )
  }

  return defaultNormalizing
}

// Canonical per-directory identity key for lock tables, reentrant exemptions, and
// reservation registries. Uses physical (dev, ino) when present, and falls back to
// per-segment folding using EACH segment's OWN parent directory sensitivity/normalization
// (never folding a segment with its own child directory's sensitivity).
export function canonicalDirKey(directory, platform = process.platform) {
  const ctx = resolveProbePathContext(directory, platform)
  let probeTarget = ctx.probePath
  try {
    probeTarget = fs.realpathSync(ctx.probePath)
  } catch (error) {
    if (!isNoEntryError(error)) throw error
  }
  let st
  try {
    st = fs.lstatSync(probeTarget, { throwIfNoEntry: false, bigint: true })
  } catch (error) {
    if (!isNoEntryError(error)) throw error
    st = undefined
  }
  if (
    st
    && st.dev !== undefined
    && st.ino !== undefined
    && ((st.dev !== 0n && st.dev !== 0) || (st.ino !== 0n && st.ino !== 0))
  ) {
    return `ino:${st.dev}:${st.ino}`
  }

  const fallbackCtx = probeTarget !== ctx.probePath
    ? resolveProbePathContext(probeTarget, platform)
    : ctx
  const outSegments = []
  let probeCursor = fallbackCtx.probeRoot
  for (const seg of fallbackCtx.segments) {
    const isCs = probeParentDirCaseSensitive(probeCursor, [seg], {
      joinFn: fallbackCtx.joinFn,
      defaultCaseSensitive: platform === 'linux',
    })
    const needsUnicode = /[^\x00-\x7f]/.test(seg) || seg.normalize('NFC') !== seg.normalize('NFD')
    const isUnorm = needsUnicode
      ? probeParentDirUnicodeNormalizing(probeCursor, [seg], {
          joinFn: fallbackCtx.joinFn,
          defaultNormalizing: platform === 'darwin',
        })
      : false
    let folded = isUnorm ? seg.normalize('NFC') : seg
    if (!isCs) folded = folded.toLowerCase()
    outSegments.push(folded)
    let nextProbe = fallbackCtx.joinFn(probeCursor, seg)
    if (folded !== seg) {
      try {
        if (
          !fs.lstatSync(nextProbe, { throwIfNoEntry: false })
          && fs.lstatSync(fallbackCtx.joinFn(probeCursor, folded), { throwIfNoEntry: false })
        ) {
          nextProbe = fallbackCtx.joinFn(probeCursor, folded)
        }
      } catch (error) {
        if (!isNoEntryError(error)) throw error
      }
    }
    probeCursor = nextProbe
  }
  const sep = platform === 'win32' ? '\\' : '/'
  const rootPrefix = platform === 'win32'
    ? (fallbackCtx.parsed.root ? fallbackCtx.parsed.root.toLowerCase() : '')
    : (fallbackCtx.parsed.root || '/')
  return `path:${rootPrefix}${outSegments.join(sep)}`
}

function exactPrefixMatch(rootCtx, targetCtx, platform) {
  if (rootCtx.segments.length > targetCtx.segments.length) return false
  if (platform === 'win32') {
    if (rootCtx.parsed.root.toLowerCase() !== targetCtx.parsed.root.toLowerCase()) return false
  } else if (rootCtx.parsed.root !== targetCtx.parsed.root) {
    return false
  }
  for (let i = 0; i < rootCtx.segments.length; i++) {
    if (rootCtx.segments[i] !== targetCtx.segments[i]) return false
  }
  return true
}

export function pathContains(root, target, platform = process.platform) {
  const api = platform === 'win32' ? path.win32 : path.posix
  const resolvedRoot = api.resolve(ordinaryPath(root, platform))
  const resolvedTarget = api.resolve(ordinaryPath(target, platform))
  if (platform === 'linux') {
    return resolvedTarget === resolvedRoot
      || resolvedTarget.startsWith(resolvedRoot.endsWith(api.sep) ? resolvedRoot : resolvedRoot + api.sep)
  }
  const fold = platform === 'darwin'
    ? value => value.normalize('NFC').toLowerCase()
    : value => value.toLowerCase()
  const foldedRoot = fold(resolvedRoot)
  const foldedTarget = fold(resolvedTarget)
  const foldedContained = foldedTarget === foldedRoot
    || foldedTarget.startsWith(foldedRoot.endsWith(api.sep) ? foldedRoot : foldedRoot + api.sep)
  if (!foldedContained) return false

  const rootCtx = resolveProbePathContext(resolvedRoot, platform)
  const targetCtx = resolveProbePathContext(resolvedTarget, platform)
  if (exactPrefixMatch(rootCtx, targetCtx, platform)) return true
  if (rootCtx.segments.length > targetCtx.segments.length) return false

  // Folded containment succeeded while exact lexical containment failed:
  // probe every differing segment against its OWN parent directory AND
  // verify physical (dev, ino) identity so case-sensitive NTFS/APFS siblings
  // (e.g. C:\Data\Jobs vs C:\Data\jobs) and distinct non-normalizing NFC/NFD
  // directories are NEVER conflated, while APFS/HFS+ NFC/NFD aliases ARE recognized.
  let cursorR = rootCtx.probeRoot
  let cursorT = targetCtx.probeRoot
  for (let i = 0; i < rootCtx.segments.length; i++) {
    const segR = rootCtx.segments[i]
    const segT = targetCtx.segments[i]
    if (segR !== segT) {
      if (fold(segR) !== fold(segT)) return false
      const nextR = rootCtx.joinFn(cursorR, segR)
      const nextT = targetCtx.joinFn(cursorT, segT)
      let statR
      let statT
      try {
        statR = fs.lstatSync(nextR, { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (!isNoEntryError(error, nextR)) throw error
        statR = undefined
      }
      try {
        statT = fs.lstatSync(nextT, { throwIfNoEntry: false, bigint: true })
      } catch (error) {
        if (!isNoEntryError(error, nextT)) throw error
        statT = undefined
      }
      if (statR && statT) {
        if (
          statR.dev !== undefined && statR.ino !== undefined
          && statT.dev !== undefined && statT.ino !== undefined
          && (statR.dev !== statT.dev || statR.ino !== statT.ino)
        ) {
          return false
        }
      } else if (statR || statT) {
        return false
      } else if (!(platform !== process.platform && cursorR === '/')) {
        const caseDiffers = platform === 'darwin'
          ? segR.normalize('NFC') !== segT.normalize('NFC')
          : true
        const unicodeDiffers = platform === 'darwin'
          && segR.toLowerCase() !== segT.toLowerCase()
        if (caseDiffers) {
          const parentIsCs = probeParentDirCaseSensitive(cursorR, [segR, segT], {
            joinFn: rootCtx.joinFn,
            defaultCaseSensitive: false,
          })
          if (parentIsCs) return false
        }
        if (unicodeDiffers) {
          const parentIsUnorm = probeParentDirUnicodeNormalizing(cursorR, [segR, segT], {
            joinFn: rootCtx.joinFn,
            defaultNormalizing: true,
          })
          if (!parentIsUnorm) return false
        }
      }
    }
    cursorR = rootCtx.joinFn(cursorR, segR)
    cursorT = targetCtx.joinFn(cursorT, segT)
  }
  return true
}

// Grants on case-sensitive APFS and per-directory case-sensitive NTFS must not
// admit a case-variant sibling. Use on-disk (dev, ino) identity whenever folded
// and exact lexical containment disagree on darwin or win32.
export function withinWorkspace(root, target, platform = process.platform) {
  if (!pathContains(root, target, platform)) return false
  if (platform === 'linux') return true
  const rootCtx = resolveProbePathContext(root, platform)
  const targetCtx = resolveProbePathContext(target, platform)
  if (exactPrefixMatch(rootCtx, targetCtx, platform)) return true
  if (rootCtx.segments.length > targetCtx.segments.length) return false
  const prefixSegs = targetCtx.segments.slice(0, rootCtx.segments.length)
  const prefixProbe = prefixSegs.length ? targetCtx.joinFn(targetCtx.probeRoot, ...prefixSegs) : targetCtx.probeRoot
  let a
  let b
  try {
    a = fs.statSync(rootCtx.probePath, { throwIfNoEntry: false, bigint: true })
  } catch (error) {
    if (!isNoEntryError(error)) throw error
    a = undefined
  }
  try {
    b = fs.statSync(prefixProbe, { throwIfNoEntry: false, bigint: true })
  } catch (error) {
    if (!isNoEntryError(error)) throw error
    b = undefined
  }
  return Boolean(
    a && b
    && a.dev !== undefined && a.ino !== undefined
    && b.dev !== undefined && b.ino !== undefined
    && a.dev === b.dev && a.ino === b.ino
  )
}

/**
 * Derive the relative path segments from `root` to `target` ONLY AFTER verifying
 * hardened containment (`pathContains` + physical `(dev, ino)` `withinWorkspace`
 * when `platform !== 'linux'`).
 *
 * Returns `null` when `target` is NOT contained within `root` (including Windows
 * case-sensitive siblings such as `C:\Data\Jobs` vs `C:\Data\jobs\run` and distinct
 * non-normalizing NFC/NFD directories).
 * Returns `{ segments, posix, native }` when `target` IS contained within `root`
 * (with `segments: []`, `posix: ''`, `native: ''` when `target` equals/aliases `root`).
 */
export function relativeWithin(root, target, platform = process.platform) {
  if (typeof root !== 'string' || typeof target !== 'string' || !root || !target) return null
  if (!pathContains(root, target, platform)) return null
  if (platform !== 'linux' && !withinWorkspace(root, target, platform)) return null
  const rootCtx = resolveProbePathContext(root, platform)
  const targetCtx = resolveProbePathContext(target, platform)
  if (rootCtx.segments.length > targetCtx.segments.length) return null
  const segments = targetCtx.segments.slice(rootCtx.segments.length)
  const sep = platform === 'win32' ? '\\' : '/'
  return {
    segments,
    posix: segments.join('/'),
    native: segments.join(sep),
  }
}

const WIN32_ATTR_ERROR_CODES = {
  2: 'ENOENT',    // ERROR_FILE_NOT_FOUND
  3: 'ENOENT',    // ERROR_PATH_NOT_FOUND
  5: 'EACCES',    // ERROR_ACCESS_DENIED
  15: 'ENOENT',   // ERROR_INVALID_DRIVE
  21: 'EIO',      // ERROR_NOT_READY
  32: 'EBUSY',    // ERROR_SHARING_VIOLATION
  33: 'EBUSY',    // ERROR_LOCK_VIOLATION
  53: 'ENOENT',   // ERROR_BAD_NETPATH
  67: 'ENOENT',   // ERROR_BAD_NET_NAME
  123: 'ENOENT',  // ERROR_INVALID_NAME
  161: 'ENOENT',  // ERROR_BAD_PATHNAME
  267: 'ENOTDIR', // ERROR_DIRECTORY
}

let attributes
let attributesLastError
export function assertNoReparse(file) {
  if (process.platform !== 'win32') return
  // Junctions and symlinks are visible to lstat. Other reparse tags require
  // FILE_ATTRIBUTE_REPARSE_POINT, which Node's Stats does not expose.
  if (!attributes) {
    const koffi = createRequire(import.meta.url)('koffi')
    const kernel = koffi.load('kernel32.dll')
    attributes = kernel.func('uint32_t __stdcall GetFileAttributesW(str16 path)')
    try {
      const fn = kernel.func('uint32_t __stdcall GetLastError()')
      if (typeof fn === 'function') attributesLastError = fn
    } catch {}
  }
  const namespaced = path.win32.toNamespacedPath(ordinaryPath(file, 'win32'))
  const bits = attributes(namespaced)
  if (bits !== 0xffffffff) {
    if (bits & 0x400) throw Object.assign(Error('Unverified Windows path'), { code: 'ELOOP' })
    return
  }
  // INVALID_FILE_ATTRIBUTES (0xffffffff): keep GetLastError() adjacent to
  // GetFileAttributesW so koffi preserves Win32 LastErrorValue. NEVER map an
  // absent path (ENOENT/ENOTDIR) or generic OS error to ELOOP.
  const win32 = attributesLastError ? attributesLastError() : 0
  const mappedCode = WIN32_ATTR_ERROR_CODES[win32]
  if (mappedCode) {
    throw Object.assign(
      Error(`${mappedCode}: GetFileAttributesW failed (${win32}) for '${file}'`),
      { code: mappedCode, win32 },
    )
  }
  const stat = fs.lstatSync(file, { throwIfNoEntry: false })
  if (!stat) {
    throw Object.assign(
      Error(`ENOENT: no such file or directory, GetFileAttributesW '${file}'`),
      { code: 'ENOENT', ...(win32 ? { win32 } : {}) },
    )
  }
  if (stat.isSymbolicLink()) {
    throw Object.assign(Error('Unverified Windows path'), { code: 'ELOOP' })
  }
  throw Object.assign(
    Error(`EIO: GetFileAttributesW failed (${win32}) for '${file}'`),
    { code: 'EIO', ...(win32 ? { win32 } : {}) },
  )
}

export function assertDirectoryChain(directory) {
  if (process.platform !== 'win32') return
  const ancestors = []
  let ancestor = path.win32.resolve(ordinaryPath(directory, 'win32'))
  while (true) {
    ancestors.push(ancestor)
    const parent = path.win32.dirname(ancestor)
    if (parent === ancestor) break
    ancestor = parent
  }
  // Verify top-down (root -> leaf) so any existing reparse-point ancestor
  // fails closed with ELOOP before an absent descendant reports ENOENT.
  for (let i = ancestors.length - 1; i >= 0; i--) {
    assertNoReparse(ancestors[i])
  }
}

// On Windows use this only in an ACL-protected directory. Node does not expose
// FILE_FLAG_OPEN_REPARSE_POINT. Pin the opened regular file before using it.
export function openNoFollow(file, flags, mode = 0o600) {
  if (process.platform !== 'win32') {
    const isWrite = Boolean(flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT))
    if (!isWrite) {
      const prior = fs.lstatSync(file, { throwIfNoEntry: false })
      if (prior) {
        if (prior.isSymbolicLink()) {
          throw Object.assign(new Error(`ELOOP: too many symbolic links encountered, open '${file}'`), { code: 'ELOOP' })
        }
        if (!prior.isFile() && !prior.isDirectory()) {
          throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
        }
      }
    }
    const openFlags = flags | fs.constants.O_NOFOLLOW | (fs.constants.O_NONBLOCK ?? 0)
    let fd = fs.openSync(file, openFlags, mode)
    try {
      const stat = fs.fstatSync(fd)
      if (!stat.isFile()) {
        throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
      }
      const owned = fd
      fd = null
      return owned
    } finally {
      if (fd !== null) {
        const cur = fd
        fd = null
        try { fs.closeSync(cur) } catch {}
      }
    }
  }
  const reject = () => { throw Object.assign(Error('Unsafe file or reparse point'), { code: 'ELOOP' }) }
  const prior = fs.lstatSync(file, { throwIfNoEntry: false, bigint: true })
  assertDirectoryChain(path.win32.dirname(ordinaryPath(file, 'win32')))
  if (prior) {
    assertNoReparse(file)
    if (prior.isSymbolicLink()) reject()
    if (!prior.isFile()) {
      throw Object.assign(new Error('WORKFLOW_STORAGE_UNSAFE_FILE'), { code: 'WORKFLOW_STORAGE_UNSAFE_FILE' })
    }
  }
  if (flags & fs.constants.O_TRUNC) throw new Error('Truncate only after pinning the file')
  let fd = fs.openSync(file, flags, mode)
  try {
    assertNoReparse(file)
    const opened = fs.fstatSync(fd, { bigint: true }), current = fs.lstatSync(file, { bigint: true })
    if (!current.isFile() || opened.ino !== current.ino || opened.dev !== current.dev ||
        (prior && (prior.ino !== opened.ino || prior.dev !== opened.dev)) ||
        !isRealPath(file)) reject()
    const owned = fd
    fd = null
    return owned
  } finally {
    if (fd !== null) {
      const cur = fd
      fd = null
      try { fs.closeSync(cur) } catch {}
    }
  }
}

const HOST_IS_WIN32 = process.platform === 'win32'

export function syncDirectory(dir) {
  // Win32 Node exposes FlushFileBuffers for files, but cannot open directory handles.
  if (HOST_IS_WIN32 || process.platform === 'win32') return
  const fd = fs.openSync(dir, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW)
  try { fs.fsyncSync(fd) } finally { fs.closeSync(fd) }
}

let moveWithError
let moveExclusiveWithError
const WIN32_MOVE_ERROR_CODES = { 2: 'ENOENT', 3: 'ENOENT', 5: 'EACCES', 17: 'EXDEV', 32: 'EBUSY', 33: 'EBUSY', 80: 'EEXIST', 183: 'EEXIST' }

function loadWindowsMoveFile() {
  const kernel = createRequire(import.meta.url)('koffi').load('kernel32.dll')
  const moveFile = kernel.func('int __stdcall MoveFileExW(str16 source, str16 dest, uint32_t flags)')
  const lastError = kernel.func('uint32_t __stdcall GetLastError()')
  // Koffi saves the Win32 LastErrorValue on native return and restores it
  // on the next synchronous FFI call. Keep those calls adjacent.
  return (source, dest, flags) => moveFile(source, dest, flags) ? null : lastError()
}

function windowsRename(from, to) {
  if (!moveWithError) {
    const move = loadWindowsMoveFile()
    // MOVEFILE_REPLACE_EXISTING (0x1) | MOVEFILE_WRITE_THROUGH (0x8).
    // Write-through supplies the Windows durability boundary in lieu of POSIX directory fsync.
    moveWithError = (source, dest) => move(source, dest, 9)
  }
  const win32 = moveWithError(path.toNamespacedPath(from), path.toNamespacedPath(to))
  if (win32 !== null) {
    const code = WIN32_MOVE_ERROR_CODES[win32] ?? 'EIO'
    throw Object.assign(Error('MoveFileExW failed (' + win32 + ')'), { code, win32 })
  }
}

function windowsMoveExclusive(from, to) {
  if (!moveExclusiveWithError) {
    const move = loadWindowsMoveFile()
    // MOVEFILE_WRITE_THROUGH (0x8) WITHOUT MOVEFILE_REPLACE_EXISTING:
    // atomically fails with ERROR_ALREADY_EXISTS / ERROR_FILE_EXISTS if dest exists.
    moveExclusiveWithError = (source, dest) => move(source, dest, 8)
  }
  const win32 = moveExclusiveWithError(path.toNamespacedPath(from), path.toNamespacedPath(to))
  if (win32 !== null) {
    const code = WIN32_MOVE_ERROR_CODES[win32] ?? 'EIO'
    throw Object.assign(Error('MoveFileExW exclusive failed (' + win32 + ')'), { code, win32 })
  }
}

const ORIGINAL_RENAME_SYNC = fs.renameSync

function isTestMockedFsFn(current, original) {
  return current !== original && (
    typeof current?.mock === 'object'
    || Boolean(process.env.NODE_TEST_CONTEXT)
  )
}

export function atomicRename(from, to, { platform = process.platform,
  rename = (process.platform === 'win32' && !isTestMockedFsFn(fs.renameSync, ORIGINAL_RENAME_SYNC)) ? windowsRename : fs.renameSync } = {}) {
  for (let attempt = 0; ; attempt++) {
    try { return rename(from, to) } catch (error) {
      if (platform !== 'win32' || attempt >= 5 || !['EPERM', 'EBUSY', 'EACCES'].includes(error.code)) throw error
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * 2 ** attempt)
    }
  }
}

const LINUX_SYS_RENAMEAT2 = {
  x64: 316,
  arm64: 276,
  ia32: 353,
  arm: 382,
  riscv64: 276,
  ppc64: 357,
  s390x: 347,
  loong64: 276,
}

const LINUX_ERRNO_MAP = {
  1: 'EPERM',
  2: 'ENOENT',
  5: 'EIO',
  13: 'EACCES',
  17: 'EEXIST',
  18: 'EXDEV',
  20: 'ENOTDIR',
  21: 'EISDIR',
  22: 'EINVAL',
  28: 'ENOSPC',
  30: 'EROFS',
  38: 'ENOSYS',
  40: 'ELOOP',
  95: 'ENOTSUP',
}

const DARWIN_ERRNO_MAP = {
  1: 'EPERM',
  2: 'ENOENT',
  5: 'EIO',
  13: 'EACCES',
  17: 'EEXIST',
  18: 'EXDEV',
  20: 'ENOTDIR',
  21: 'EISDIR',
  22: 'EINVAL',
  28: 'ENOSPC',
  30: 'EROFS',
  45: 'ENOTSUP',
  62: 'ELOOP',
  78: 'ENOSYS',
}

const LINUX_RENAMEAT2_PY = [
  'import ctypes, errno, os, sys',
  'libc = ctypes.CDLL(None, use_errno=True)',
  'src = os.fsencode(sys.argv[1])',
  'dst = os.fsencode(sys.argv[2])',
  'nr = int(sys.argv[3])',
  'AT_FDCWD = -100',
  'RENAME_NOREPLACE = 1',
  'if hasattr(libc, "renameat2"):',
  '    fn = libc.renameat2',
  '    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]',
  '    fn.restype = ctypes.c_int',
  '    rc = fn(AT_FDCWD, src, AT_FDCWD, dst, RENAME_NOREPLACE)',
  'else:',
  '    if nr < 0:',
  '        sys.stdout.write(str(errno.ENOSYS))',
  '        sys.exit(2)',
  '    fn = libc.syscall',
  '    fn.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]',
  '    fn.restype = ctypes.c_long',
  '    rc = fn(nr, AT_FDCWD, src, AT_FDCWD, dst, RENAME_NOREPLACE)',
  'if rc == 0:',
  '    sys.exit(0)',
  'sys.stdout.write(str(ctypes.get_errno()))',
  'sys.exit(2)',
].join('\n')

const DARWIN_RENAMEX_NP_PY = [
  'import ctypes, errno, os, sys',
  'libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)',
  'src = os.fsencode(sys.argv[1])',
  'dst = os.fsencode(sys.argv[2])',
  'RENAME_EXCL = 4',
  'if not hasattr(libc, "renamex_np"):',
  '    sys.stdout.write(str(errno.ENOSYS))',
  '    sys.exit(2)',
  'fn = libc.renamex_np',
  'fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]',
  'fn.restype = ctypes.c_int',
  'rc = fn(src, dst, RENAME_EXCL)',
  'if rc == 0:',
  '    sys.exit(0)',
  'sys.stdout.write(str(ctypes.get_errno()))',
  'sys.exit(2)',
].join('\n')

function resolvePythonExecutable(python) {
  if (typeof python === 'string' && python) return python
  for (const candidate of ['/usr/bin/python3', '/opt/homebrew/bin/python3', '/usr/local/bin/python3']) {
    if (fs.existsSync(candidate)) return candidate
  }
  return null
}

/**
 * Perform a kernel-atomic non-replacing rename (`renameat2(RENAME_NOREPLACE)` on
 * Linux, `renamex_np(RENAME_EXCL)` on macOS). Fails closed with `ENOTSUP` when
 * unavailable rather than ever overwriting an existing destination or exposing
 * a partial copy.
 */
export function renameNoReplacePosix(from, to, {
  platform = process.platform,
  arch = process.arch,
  python,
} = {}) {
  const exe = resolvePythonExecutable(python)
  if (!exe) {
    throw Object.assign(new Error(`ENOTSUP: atomic non-replacing rename unavailable for '${to}'`), { code: 'ENOTSUP' })
  }
  let args
  let errnoMap
  if (platform === 'linux') {
    const nr = LINUX_SYS_RENAMEAT2[arch] ?? -1
    args = ['-IS', '-c', LINUX_RENAMEAT2_PY, from, to, String(nr)]
    errnoMap = LINUX_ERRNO_MAP
  } else if (platform === 'darwin') {
    args = ['-IS', '-c', DARWIN_RENAMEX_NP_PY, from, to]
    errnoMap = DARWIN_ERRNO_MAP
  } else {
    throw Object.assign(new Error(`ENOTSUP: atomic non-replacing rename unsupported on ${platform}`), { code: 'ENOTSUP' })
  }
  const result = spawnSync(exe, args, {
    encoding: 'utf8',
    timeout: 15000,
    windowsHide: true,
  })
  if (result.error) {
    throw Object.assign(
      new Error(`ENOTSUP: atomic non-replacing rename failed to launch helper (${result.error.code ?? result.error.message})`),
      { code: 'ENOTSUP', cause: result.error },
    )
  }
  if (result.status === 0) return
  if (result.status === 2) {
    const errNum = Number.parseInt(String(result.stdout ?? '').trim(), 10)
    const code = errnoMap[errNum] ?? 'ENOTSUP'
    throw Object.assign(new Error(`${code}: atomic non-replacing rename failed (errno ${errNum})`), { code, errno: errNum })
  }
  throw Object.assign(
    new Error(`ENOTSUP: atomic non-replacing rename helper exited with status ${result.status}`),
    { code: 'ENOTSUP' },
  )
}

/**
 * Atomically publish a staged file `from` to `to` ONLY if `to` does not already exist.
 * Never overwrites an independently created destination and never exposes partial bytes
 * at `to`.
 *
 * Tier 1 (POSIX): hard-link `link(from, to)` -> `unlink(from)` -> `syncDirectory`.
 * Tier 2 (Linux/Darwin when hard links are unavailable): kernel-atomic
 *   `renameat2(..., RENAME_NOREPLACE)` / `renamex_np(..., RENAME_EXCL)` -> `syncDirectory`.
 * Tier 3: fail closed with `ENOTSUP` (cleaning up `from`) — never copy byte-by-byte
 *   into `to` and never call replace-existing `renameSync`.
 */
const ORIGINAL_LINK_SYNC = fs.linkSync
const ORIGINAL_UNLINK_SYNC = fs.unlinkSync

export function publishExclusiveFile(from, to, {
  platform = process.platform,
  arch = process.arch,
  link: explicitLink,
  unlink: explicitUnlink,
  moveExclusive = windowsMoveExclusive,
  renameNoReplace,
  syncDir = syncDirectory,
  onPublished,
} = {}) {
  const link = explicitLink ?? fs.linkSync
  const unlink = explicitUnlink ?? fs.unlinkSync
  const runWin32MoveExclusive = () => {
    for (let attempt = 0; ; attempt++) {
      try {
        moveExclusive(from, to)
        onPublished?.()
        return
      } catch (error) {
        if (attempt >= 5 || !['EPERM', 'EBUSY', 'EACCES'].includes(error.code)) throw error
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * 2 ** attempt)
      }
    }
  }
  if (
    platform === 'win32'
    && explicitLink === undefined
    && explicitUnlink === undefined
    && !isTestMockedFsFn(link, ORIGINAL_LINK_SYNC)
    && !isTestMockedFsFn(unlink, ORIGINAL_UNLINK_SYNC)
  ) {
    runWin32MoveExclusive()
    return
  }
  const doRenameNoReplace = renameNoReplace ?? (platform === 'win32'
    ? () => { runWin32MoveExclusive() }
    : ((src, dst) => renameNoReplacePosix(src, dst, { platform, arch })))
  try {
    link(from, to)
  } catch (error) {
    if (error.code === 'EEXIST') throw error
    if (!['EXDEV', 'EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS'].includes(error.code)) throw error
    if (platform === 'win32' && !renameNoReplace) {
      runWin32MoveExclusive()
      return
    }
    // Tier 2: kernel-atomic non-replacing rename (RENAME_NOREPLACE / RENAME_EXCL).
    try {
      doRenameNoReplace(from, to)
    } catch (renameError) {
      if (renameError.code === 'EEXIST') throw renameError
      if (['ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EINVAL'].includes(renameError.code)) {
        // Tier 3: fail closed — remove staged temp file and NEVER expose partial
        // bytes at `to` or replace an independently created destination.
        try { unlink(from) } catch (unlinkError) {
          if (unlinkError.code !== 'ENOENT') throw unlinkError
        }
        throw Object.assign(
          new Error(`ENOTSUP: atomic non-replacing exclusive publish unsupported for '${to}'`),
          { code: 'ENOTSUP', cause: renameError },
        )
      }
      throw renameError
    }
    onPublished?.()
    syncDir(path.dirname(to))
    return
  }
  // Destination `to` is now atomically visible via hard link. Signal publication
  // IMMEDIATELY before unlinking `from` or syncing the directory so callers never
  // treat an already-visible destination as unpublished if cleanup/sync fails.
  onPublished?.()
  let lastUnlinkError = null
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      unlink(from)
      lastUnlinkError = null
      break
    } catch (unlinkError) {
      if (unlinkError.code === 'ENOENT') {
        lastUnlinkError = null
        break
      }
      lastUnlinkError = unlinkError
      if (!['EBUSY', 'EPERM', 'EACCES'].includes(unlinkError.code) || attempt >= 4) break
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * 2 ** attempt)
    }
  }
  if (lastUnlinkError) throw lastUnlinkError
  syncDir(path.dirname(to))
}
