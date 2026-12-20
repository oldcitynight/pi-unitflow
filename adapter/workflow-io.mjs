// SPDX-License-Identifier: GPL-3.0-only
import { needsReleaseUpdate } from 'unitflow-core/compatibility'
import { AsyncLocalStorage } from 'node:async_hooks'
import { Worker } from 'node:worker_threads'
import { setTimeout as delay } from 'node:timers/promises'
import {
  isRealPath,
  openNoFollow,
  syncDirectory as syncDir,
  atomicRename,
  logicalKey,
  ordinaryPath,
  pathContains,
  probeParentDirCaseSensitive,
  probeParentDirUnicodeNormalizing,
  relativeWithin,
  resolveProbePathContext,
  withinWorkspace,
} from '../platform/fs.mjs'
import { isReservedLedgerFile } from '../platform/store.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { WorkflowDatabase, privateFile, sha256, storageError, withStorageLock } from './workflow-database.mjs'
import { backupWorkflow } from './workflow-backup.mjs'
import { isManagedRecord } from './workflow-record-paths.mjs'

const instances = new Map()
const readOnlyInstances = new Map()
const scopedWorkflowDbStorage = new AsyncLocalStorage()
const markerName = '.workflow-storage-v1'
const formatMarkerName = '.workflow-format-v1'

export function withWorkflowDatabaseScope(db, fn, platform = db?.platform) {
  if (!db) return fn()
  return scopedWorkflowDbStorage.run({ db, platform }, fn)
}

export function withFilesStorageScope(fn) {
  return scopedWorkflowDbStorage.run({ filesMode: true }, fn)
}

function resolveWindowsProbeContext(dir) {
  return resolveProbePathContext(dir, 'win32')
}

function isWindowsParentDirCaseSensitive(parentProbeDir, seg, joinFn) {
  return probeParentDirCaseSensitive(parentProbeDir, seg ? [seg] : [], {
    joinFn,
    defaultCaseSensitive: false,
  })
}

function windowsPathSegmentCsFlags(resolved) {
  const ctx = resolveWindowsProbeContext(resolved)
  const flags = []
  let probeCursor = ctx.probeRoot
  for (const seg of ctx.segments) {
    const isCs = isWindowsParentDirCaseSensitive(probeCursor, seg, ctx.joinFn)
    flags.push(isCs)
    probeCursor = ctx.joinFn(probeCursor, seg)
  }
  return { ...ctx, csFlags: flags }
}

function directoryFileIdentity(directory) {
  if (typeof directory !== 'string' || !directory) return null
  try {
    const st = fs.lstatSync(directory, { throwIfNoEntry: false, bigint: true })
    if (
      st
      && st.dev !== undefined
      && st.ino !== undefined
      && ((st.dev !== 0n && st.dev !== 0) || (st.ino !== 0n && st.ino !== 0))
    ) {
      return `${st.dev}:${st.ino}`
    }
  } catch (error) {
    if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
  }
  return null
}

const MAX_DARWIN_COMBINATIONS = 32

function flipFirstAscii(str) {
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i)
    if (c >= 65 && c <= 90) return str.slice(0, i) + String.fromCharCode(c + 32) + str.slice(i + 1)
    if (c >= 97 && c <= 122) return str.slice(0, i) + String.fromCharCode(c - 32) + str.slice(i + 1)
  }
  return str
}

function foldDarwinSegment(seg, isCs, isUnorm) {
  let folded = isUnorm ? seg.normalize('NFC') : seg
  if (!isCs) folded = folded.toLowerCase()
  return folded
}

function darwinPathSegmentInfo(rawPath) {
  const ctx = resolveProbePathContext(rawPath, 'darwin')
  const csFlags = []
  const unicodeFlags = []
  const outSegments = []
  let probeCursor = ctx.probeRoot
  for (const seg of ctx.segments) {
    const isCs = probeParentDirCaseSensitive(probeCursor, [seg], {
      joinFn: ctx.joinFn,
      defaultCaseSensitive: false,
    })
    const needsUnicode = /[^\x00-\x7f]/.test(seg) || seg.normalize('NFC') !== seg.normalize('NFD')
    const isUnorm = needsUnicode
      ? probeParentDirUnicodeNormalizing(probeCursor, [seg], {
          joinFn: ctx.joinFn,
          defaultNormalizing: true,
        })
      : false
    csFlags.push(isCs)
    unicodeFlags.push(isUnorm)
    const folded = foldDarwinSegment(seg, isCs, isUnorm)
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
  return { ...ctx, csFlags, unicodeFlags, normalized }
}

function darwinPathVariants(rawPath, { realpath, readdir } = {}) {
  const info = darwinPathSegmentInfo(rawPath)
  const rootPrefix = info.parsed.root || '/'
  const targetId = directoryFileIdentity(info.resolved)
  const candidates = new Set([rawPath, info.resolved])
  const coreSet = new Set([rawPath, info.resolved])
  const addIfSameIdentity = (candidate, isCore = false) => {
    if (typeof candidate !== 'string' || !candidate) return false
    if (candidate === rawPath || candidate === info.resolved) {
      candidates.add(candidate)
      if (isCore) coreSet.add(candidate)
      return true
    }
    if (targetId !== null) {
      if (directoryFileIdentity(candidate) === targetId) {
        candidates.add(candidate)
        if (isCore) coreSet.add(candidate)
        return true
      }
      return false
    }
    candidates.add(candidate)
    if (isCore) coreSet.add(candidate)
    return true
  }
  addIfSameIdentity(info.normalized, true)

  const diskPaths = []
  const realpathFn = realpath ?? fs.realpathSync
  try {
    const real = realpathFn(info.resolved)
    if (typeof real === 'string' && real) {
      if (addIfSameIdentity(real, true)) diskPaths.push(real)
    }
  } catch {}

  // Recover exact on-disk casing/Unicode spelling segment by segment via readdirSync.
  const readdirFn = readdir ?? fs.readdirSync
  try {
    let cursor = rootPrefix
    const diskSegs = []
    let matched = true
    for (let i = 0; i < info.segments.length; i++) {
      const seg = info.segments[i]
      let entries
      try {
        entries = readdirFn(cursor)
      } catch {
        matched = false
        break
      }
      const isCs = info.csFlags[i]
      const isUnorm = info.unicodeFlags[i]
      const expected = foldDarwinSegment(seg, isCs, isUnorm)
      const exactHit = entries.find(e => e === seg)
      const hit = exactHit ?? entries.find(e => typeof e === 'string' && foldDarwinSegment(e, isCs, isUnorm) === expected)
      if (!hit) {
        matched = false
        break
      }
      diskSegs.push(hit)
      cursor = cursor.endsWith('/') ? cursor + hit : cursor + '/' + hit
    }
    if (matched && diskSegs.length === info.segments.length) {
      const diskPath = diskSegs.length ? rootPrefix + diskSegs.join('/') : rootPrefix
      if (addIfSameIdentity(diskPath, true)) diskPaths.push(diskPath)
    }
  } catch {}

  const transformSeg = (seg, i, { unicodeMode, caseMode }) => {
    let val = info.unicodeFlags[i]
      ? (unicodeMode === 'nfd' ? seg.normalize('NFD') : seg.normalize('NFC'))
      : seg
    if (!info.csFlags[i]) {
      if (caseMode === 'lower') val = val.toLowerCase()
      else if (caseMode === 'upper') val = val.toUpperCase()
    }
    return val
  }
  const allNfcSegs = info.segments.map((seg, i) => transformSeg(seg, i, { unicodeMode: 'nfc', caseMode: 'preserve' }))
  const allNfdSegs = info.segments.map((seg, i) => transformSeg(seg, i, { unicodeMode: 'nfd', caseMode: 'preserve' }))
  for (const unicodeMode of ['nfc', 'nfd']) {
    for (const caseMode of ['preserve', 'lower', 'upper']) {
      const segs = info.segments.map((seg, i) => transformSeg(seg, i, { unicodeMode, caseMode }))
      addIfSameIdentity(segs.length ? rootPrefix + segs.join('/') : rootPrefix, true)
    }
  }
  for (const dp of diskPaths) {
    const dpCtx = resolveProbePathContext(dp, 'darwin')
    if (dpCtx.segments.length === info.segments.length) {
      for (const unicodeMode of ['nfc', 'nfd']) {
        for (const caseMode of ['preserve', 'lower', 'upper']) {
          const segs = dpCtx.segments.map((seg, i) => transformSeg(seg, i, { unicodeMode, caseMode }))
          addIfSameIdentity(segs.length ? rootPrefix + segs.join('/') : rootPrefix, true)
        }
      }
    }
  }

  const diskSegChoices = info.segments.map(() => [])
  for (const dp of diskPaths) {
    const dpCtx = resolveProbePathContext(dp, 'darwin')
    if (dpCtx.segments.length === info.segments.length) {
      for (let i = 0; i < dpCtx.segments.length; i++) {
        diskSegChoices[i].push(dpCtx.segments[i])
      }
    }
  }
  const perSegChoices = info.segments.map((seg, i) => {
    const set = new Set([seg, ...diskSegChoices[i]])
    if (info.unicodeFlags[i]) {
      for (const s of [...set]) {
        set.add(s.normalize('NFC'))
        set.add(s.normalize('NFD'))
      }
    }
    if (!info.csFlags[i]) {
      for (const s of [...set]) {
        set.add(s.toLowerCase())
        set.add(s.toUpperCase())
        set.add(flipFirstAscii(s))
      }
      if (info.unicodeFlags[i]) {
        for (const s of [...set]) {
          set.add(s.normalize('NFC'))
          set.add(s.normalize('NFD'))
        }
      }
    }
    return [...set]
  })
  let totalCartesian = 1
  for (const choices of perSegChoices) {
    totalCartesian *= choices.length
    if (totalCartesian > MAX_DARWIN_COMBINATIONS) break
  }
  if (totalCartesian > 1 && totalCartesian <= MAX_DARWIN_COMBINATIONS) {
    const emit = (idx, acc) => {
      if (idx === perSegChoices.length) {
        addIfSameIdentity(rootPrefix + acc.join('/'))
        return
      }
      for (const choice of perSegChoices[idx]) {
        acc.push(choice)
        emit(idx + 1, acc)
        acc.pop()
      }
    }
    emit(0, [])
  } else if (totalCartesian > MAX_DARWIN_COMBINATIONS) {
    const allLowerSegs = info.segments.map((seg, i) => transformSeg(seg, i, { unicodeMode: 'nfc', caseMode: 'lower' }))
    for (let i = 0; i < perSegChoices.length; i++) {
      if (perSegChoices[i].length <= 1) continue
      for (const choice of perSegChoices[i]) {
        const fromCaller = [...info.segments]
        fromCaller[i] = choice
        addIfSameIdentity(rootPrefix + fromCaller.join('/'))
        const fromNfc = [...allNfcSegs]
        fromNfc[i] = choice
        addIfSameIdentity(rootPrefix + fromNfc.join('/'))
        const fromNfd = [...allNfdSegs]
        fromNfd[i] = choice
        addIfSameIdentity(rootPrefix + fromNfd.join('/'))
        const fromLower = [...allLowerSegs]
        fromLower[i] = choice
        addIfSameIdentity(rootPrefix + fromLower.join('/'))
      }
    }
  }
  return { all: [...candidates], core: [...coreSet], info }
}

function pairDarwinRootAndDir(root, directory, opts = {}) {
  const rootInfo = darwinPathVariants(root, opts)
  const dirInfo = darwinPathVariants(directory, opts)
  const pairs = []
  const seen = new Set()
  const addPair = (r, d) => {
    const key = `${r}\0${d}`
    if (!seen.has(key)) {
      seen.add(key)
      pairs.push([r, d])
    }
  }
  addPair(root, directory)
  for (const r of rootInfo.core) {
    for (const d of dirInfo.core) {
      addPair(r, d)
    }
  }
  const rootNorm = rootInfo.info.normalized.endsWith('/') && rootInfo.info.normalized !== '/'
    ? rootInfo.info.normalized.slice(0, -1)
    : rootInfo.info.normalized
  const rootPrefix = rootNorm === '/' ? '/' : rootNorm + '/'
  const dirIsChild = dirInfo.info.normalized.startsWith(rootPrefix)
  if (dirIsChild) {
    const rootSegLen = rootInfo.info.segments.length
    for (const d of dirInfo.all) {
      const dCtx = resolveProbePathContext(d, 'darwin')
      const dRootPrefix = dCtx.parsed.root || '/'
      const matchingRoot = rootSegLen > 0
        ? dRootPrefix + dCtx.segments.slice(0, rootSegLen).join('/')
        : dRootPrefix
      addPair(matchingRoot, d)
      for (const r of rootInfo.core) addPair(r, d)
    }
    const relTails = new Set()
    for (const d of dirInfo.all) {
      const dCtx = resolveProbePathContext(d, 'darwin')
      relTails.add(dCtx.segments.slice(rootSegLen).join('/'))
    }
    for (const r of rootInfo.all) {
      const rClean = r.endsWith('/') && r !== '/' ? r.slice(0, -1) : r
      for (const tail of relTails) {
        addPair(r, tail ? `${rClean === '/' ? '' : rClean}/${tail}` : r)
      }
    }
  } else {
    for (const r of rootInfo.all) {
      for (const d of dirInfo.core) addPair(r, d)
    }
    for (const r of rootInfo.core) {
      for (const d of dirInfo.all) addPair(r, d)
    }
  }
  return pairs
}

export function storePathKey(dir, platform = process.platform) {
  if (platform === 'win32') {
    const { resolved, parsed, segments, csFlags } = windowsPathSegmentCsFlags(dir)
    if (!parsed.root) return resolved.toLowerCase()
    const outSegments = segments.map((seg, i) => (csFlags[i] ? seg : seg.toLowerCase()))
    return parsed.root.toLowerCase() + outSegments.join('\\')
  }
  if (platform === 'darwin') {
    return darwinPathSegmentInfo(dir).normalized
  }
  return path.posix.resolve(dir)
}
export function storageBinding(root, directory, platform = process.platform) {
  const normalizedRoot = (platform === 'win32' || platform === 'darwin') ? storePathKey(root, platform) : root
  const normalizedDirectory = (platform === 'win32' || platform === 'darwin') ? storePathKey(directory, platform) : directory
  return sha256(JSON.stringify([normalizedRoot, normalizedDirectory]))
}

const MAX_WIN_CASE_COMBINATIONS = 32

function addDriveCaseVariants(set, value) {
  if (typeof value !== 'string' || !value) return
  set.add(value)
  if (/^[a-zA-Z]:/.test(value)) {
    set.add(value[0].toUpperCase() + value.slice(1))
    set.add(value[0].toLowerCase() + value.slice(1))
  }
}

function caseAwareTransform(winPath, csFlags, mode) {
  const parsed = path.win32.parse(winPath)
  if (!parsed.root) return mode === 'upper' ? winPath.toUpperCase() : winPath.toLowerCase()
  const root = mode === 'upper' ? parsed.root.toUpperCase() : parsed.root.toLowerCase()
  const segs = winPath.slice(parsed.root.length).split('\\').filter(Boolean)
  const mapped = segs.map((seg, i) => {
    if (csFlags && csFlags[i]) return seg
    return mode === 'upper' ? seg.toUpperCase() : seg.toLowerCase()
  })
  return root + mapped.join('\\')
}

function coreWindowsCaseVariants(resolved, diskMatches = [], csFlags = null) {
  const core = new Set()
  const hasCs = Boolean(csFlags && csFlags.some(Boolean))
  const addVariantsFor = value => {
    addDriveCaseVariants(core, value)
    if (hasCs) {
      addDriveCaseVariants(core, caseAwareTransform(value, csFlags, 'lower'))
      addDriveCaseVariants(core, caseAwareTransform(value, csFlags, 'upper'))
    } else {
      addDriveCaseVariants(core, value.toLowerCase())
      addDriveCaseVariants(core, value.toUpperCase())
    }
  }
  addVariantsFor(resolved)
  for (const diskPath of diskMatches) {
    addVariantsFor(diskPath)
  }
  return [...core]
}

function expandCaseCombinations(callerPath, diskPath = null, csFlags = null) {
  const results = new Set()
  const hasCs = Boolean(csFlags && csFlags.some(Boolean))
  const add = value => addDriveCaseVariants(results, value)
  add(callerPath)
  add(hasCs ? caseAwareTransform(callerPath, csFlags, 'lower') : callerPath.toLowerCase())
  add(hasCs ? caseAwareTransform(callerPath, csFlags, 'upper') : callerPath.toUpperCase())
  if (diskPath) {
    add(diskPath)
    add(hasCs ? caseAwareTransform(diskPath, csFlags, 'lower') : diskPath.toLowerCase())
    add(hasCs ? caseAwareTransform(diskPath, csFlags, 'upper') : diskPath.toUpperCase())
  }
  const parsedA = path.win32.parse(callerPath)
  if (!parsedA.root) return [...results]
  const segsA = callerPath.slice(parsedA.root.length).split('\\').filter(Boolean)
  let segsB = segsA
  let rootB = parsedA.root
  if (diskPath) {
    const parsedB = path.win32.parse(diskPath)
    if (parsedB.root) {
      const candidateB = diskPath.slice(parsedB.root.length).split('\\').filter(Boolean)
      if (
        candidateB.length === segsA.length
        && candidateB.every((seg, i) => (csFlags && csFlags[i] ? seg === segsA[i] : seg.toLowerCase() === segsA[i].toLowerCase()))
      ) {
        segsB = candidateB
        rootB = parsedB.root
      }
    }
  }
  const rootChoices = [...new Set([
    parsedA.root,
    rootB,
    parsedA.root.toUpperCase(),
    parsedA.root.toLowerCase(),
  ])]
  const segsLower = segsA.map((s, i) => (csFlags && csFlags[i] ? s : s.toLowerCase()))
  const segsUpper = segsA.map((s, i) => (csFlags && csFlags[i] ? s : s.toUpperCase()))
  const perSegChoices = segsA.map((segA, i) => (
    csFlags && csFlags[i]
      ? [segA]
      : [...new Set([segA, segsB[i], segsLower[i], segsUpper[i]])]
  ))

  let totalCartesian = rootChoices.length
  for (const choices of perSegChoices) {
    totalCartesian *= choices.length
    if (totalCartesian > MAX_WIN_CASE_COMBINATIONS) break
  }
  if (totalCartesian <= MAX_WIN_CASE_COMBINATIONS) {
    const emit = (r, idx, acc) => {
      if (idx === perSegChoices.length) {
        results.add(r + acc.join('\\'))
        return
      }
      for (const choice of perSegChoices[idx]) {
        acc.push(choice)
        emit(r, idx + 1, acc)
        acc.pop()
      }
    }
    for (const r of rootChoices) emit(r, 0, [])
    return [...results]
  }

  // Deep paths (>32 Cartesian combos): emit all-caller, all-disk, all-lower,
  // all-upper, prefix-splits where caller/disk differ, and leaf/parent flips.
  for (const r of rootChoices) {
    results.add(r + segsA.join('\\'))
    results.add(r + segsB.join('\\'))
    results.add(r + segsLower.join('\\'))
    results.add(r + segsUpper.join('\\'))
  }
  const primaryRoot = rootB.toUpperCase()
  for (let split = Math.max(1, segsA.length - 2); split < segsA.length; split++) {
    add(primaryRoot + [...segsB.slice(0, split), ...segsUpper.slice(split)].join('\\'))
    add(primaryRoot + [...segsB.slice(0, split), ...segsLower.slice(split)].join('\\'))
    add(primaryRoot + [...segsUpper.slice(0, split), ...segsB.slice(split)].join('\\'))
    add(primaryRoot + [...segsLower.slice(0, split), ...segsB.slice(split)].join('\\'))
    add(primaryRoot + [...segsA.slice(0, split), ...segsB.slice(split)].join('\\'))
    add(primaryRoot + [...segsB.slice(0, split), ...segsA.slice(split)].join('\\'))
  }
  for (let i = Math.max(0, segsA.length - 2); i < segsA.length; i++) {
    for (const choice of perSegChoices[i]) {
      const fromB = [...segsB]
      fromB[i] = choice
      add(primaryRoot + fromB.join('\\'))
      const fromA = [...segsA]
      fromA[i] = choice
      add(primaryRoot + fromA.join('\\'))
    }
  }
  return [...results]
}

function resolveWindowsOnDiskCaseDetails(rawPath, { realpath, readdir } = {}) {
  const candidates = new Set()
  const add = value => {
    if (typeof value === 'string' && value) candidates.add(value)
  }
  add(rawPath)
  const { ord, resolved, parsed, segments, csFlags } = windowsPathSegmentCsFlags(rawPath)
  const hasCs = csFlags.some(Boolean)
  add(ord)
  add(resolved)
  add(hasCs ? caseAwareTransform(resolved, csFlags, 'lower') : resolved.toLowerCase())
  add(hasCs ? caseAwareTransform(resolved, csFlags, 'upper') : resolved.toUpperCase())
  const expectedFolded = storePathKey(resolved, 'win32')
  const diskMatches = []

  // 1) Try native realpath (on Windows OR injected/mocked fs.realpathSync.native).
  const realpathFn = realpath ?? (typeof fs.realpathSync?.native === 'function' ? fs.realpathSync.native : null)
  if (realpathFn) {
    for (const input of new Set([ord, resolved])) {
      try {
        const nativeReal = ordinaryPath(realpathFn(input), 'win32')
        if (storePathKey(nativeReal, 'win32') === expectedFolded) {
          add(nativeReal)
          diskMatches.push(nativeReal)
        }
      } catch {}
    }
  }

  // 2) Walk directory entries via readdirSync to recover exact on-disk casing
  //    of each path segment (works on real Windows AND case-insensitive mocks).
  const readdirFn = readdir ?? fs.readdirSync
  try {
    if (parsed.root) {
      let cursor = parsed.root
      let matched = true
      for (let i = 0; i < segments.length; i++) {
        const seg = segments[i]
        let entries
        try {
          entries = readdirFn(cursor)
        } catch {
          matched = false
          break
        }
        const lowerSeg = seg.toLowerCase()
        const exactHit = entries.find(e => e === seg)
        const hit = exactHit ?? (csFlags[i] ? undefined : entries.find(e => typeof e === 'string' && e.toLowerCase() === lowerSeg))
        if (!hit) {
          matched = false
          break
        }
        cursor = cursor.endsWith('\\') ? cursor + hit : cursor + '\\' + hit
      }
      if (matched && storePathKey(cursor, 'win32') === expectedFolded) {
        add(cursor)
        diskMatches.push(cursor)
      }
    }
  } catch {}

  if (diskMatches.length > 0) {
    for (const diskPath of diskMatches) {
      for (const combo of expandCaseCombinations(resolved, diskPath, csFlags)) {
        add(combo)
      }
    }
  } else {
    for (const combo of expandCaseCombinations(resolved, null, csFlags)) {
      add(combo)
    }
  }

  // 3) Include both uppercase and lowercase DOS drive-letter variants (C:\ vs c:\).
  for (const val of [...candidates]) {
    addDriveCaseVariants(candidates, val)
  }
  const core = coreWindowsCaseVariants(resolved, diskMatches, csFlags)
  return { all: [...candidates], core, resolved }
}

function resolveWindowsOnDiskCase(rawPath, opts = {}) {
  return resolveWindowsOnDiskCaseDetails(rawPath, opts).all
}

function pairWindowsRootAndDir(root, directory, opts = {}) {
  const rootInfo = resolveWindowsOnDiskCaseDetails(root, opts)
  const dirInfo = resolveWindowsOnDiskCaseDetails(directory, opts)
  const pairs = []
  const seen = new Set()
  const addPair = (r, d) => {
    const key = `${r}\0${d}`
    if (!seen.has(key)) {
      seen.add(key)
      pairs.push([r, d])
    }
  }
  addPair(root, directory)
  const rootLowerPrefix = (rootInfo.resolved.endsWith('\\') ? rootInfo.resolved.slice(0, -1) : rootInfo.resolved).toLowerCase() + '\\'
  const dirIsChild = dirInfo.resolved.toLowerCase().startsWith(rootLowerPrefix)
  // 1) Cross-product of core variants (caller, disk, all-lower, all-upper × drive case)
  //    covers mixed-case pairs like (C:\Data, c:\data\work) and third-spelling (C:\DATA, C:\DATA\WORK).
  for (const r of rootInfo.core) {
    for (const d of dirInfo.core) {
      addPair(r, d)
      if (dirIsChild) {
        const rClean = r.endsWith('\\') ? r.slice(0, -1) : r
        addPair(r, rClean + d.slice(rClean.length))
      }
    }
  }
  // 2) Coherent prefix pairs across ALL expanded segment combinations (stays O(|dirs|) instead of O(|roots|*|dirs|)!).
  if (dirIsChild) {
    const rootLen = (rootInfo.resolved.endsWith('\\') ? rootInfo.resolved.slice(0, -1) : rootInfo.resolved).length
    for (const d of dirInfo.all) {
      const matchingRoot = d.slice(0, rootLen)
      addPair(matchingRoot, d)
      for (const r of rootInfo.core) {
        addPair(r, d)
      }
    }
    const relTails = new Set()
    for (const d of dirInfo.all) {
      relTails.add(d.slice(rootLen))
    }
    for (const r of rootInfo.all) {
      const rClean = r.endsWith('\\') ? r.slice(0, -1) : r
      for (const tail of relTails) {
        addPair(r, rClean + tail)
      }
    }
  } else {
    for (const r of rootInfo.all) {
      for (const d of dirInfo.core) addPair(r, d)
    }
    for (const r of rootInfo.core) {
      for (const d of dirInfo.all) addPair(r, d)
    }
  }
  return pairs
}

export function legacyStorageBindings(root, directory, platform = process.platform, opts = {}) {
  if (platform === 'win32') {
    const normalized = storageBinding(root, directory, 'win32')
    const hashes = new Set()
    for (const [r, d] of pairWindowsRootAndDir(root, directory, opts)) {
      hashes.add(sha256(JSON.stringify([r, d])))
    }
    hashes.delete(normalized)
    return [...hashes]
  }
  if (platform === 'darwin') {
    const normalized = storageBinding(root, directory, 'darwin')
    const hashes = new Set()
    for (const [r, d] of pairDarwinRootAndDir(root, directory, opts)) {
      hashes.add(sha256(JSON.stringify([r, d])))
    }
    hashes.delete(normalized)
    return [...hashes]
  }
  return []
}
export { legacyStorageBindings as alternateStorageBindings }

export function witnessBinding(projectRoot, directory, file = 'dynamic-context.json', platform = process.platform) {
  const normalizedProjectRoot = storePathKey(projectRoot, platform)
  const normalizedDirectory = storePathKey(directory, platform)
  let normalizedFile
  if (platform === 'win32') {
    const baseName = path.win32.basename(ordinaryPath(file, 'win32'))
    const dirProbe = resolveWindowsProbeContext(directory)
    const dirIsCs = isWindowsParentDirCaseSensitive(dirProbe.probePath, baseName, dirProbe.joinFn)
    normalizedFile = dirIsCs ? baseName : baseName.toLowerCase()
  } else if (platform === 'darwin') {
    const baseName = path.posix.basename(file)
    const dirProbe = resolveProbePathContext(directory, 'darwin')
    const dirIsCs = probeParentDirCaseSensitive(dirProbe.probePath, [baseName], {
      joinFn: dirProbe.joinFn,
      defaultCaseSensitive: false,
    })
    const needsUnicode = /[^\x00-\x7f]/.test(baseName) || baseName.normalize('NFC') !== baseName.normalize('NFD')
    const dirIsUnorm = needsUnicode
      ? probeParentDirUnicodeNormalizing(dirProbe.probePath, [baseName], {
          joinFn: dirProbe.joinFn,
          defaultNormalizing: true,
        })
      : false
    normalizedFile = foldDarwinSegment(baseName, dirIsCs, dirIsUnorm)
  } else {
    normalizedFile = path.basename(file)
  }
  return sha256(JSON.stringify({
    directory: normalizedDirectory,
    file: normalizedFile,
    projectRoot: normalizedProjectRoot,
  }))
}
export function legacyWitnessBindings(projectRoot, directory, file = 'dynamic-context.json', platform = process.platform, opts = {}) {
  const normalized = witnessBinding(projectRoot, directory, file, platform)
  const pathApi = platform === 'win32' ? path.win32 : path
  const hashes = new Set()
  hashes.add(sha256(JSON.stringify({
    directory,
    file: pathApi.basename(file),
    projectRoot,
  })))
  hashes.add(sha256(JSON.stringify({
    directory,
    file,
    projectRoot,
  })))
  if (platform === 'win32') {
    const ordFile = ordinaryPath(file, 'win32')
    const baseName = path.win32.basename(ordFile)
    const dirProbe = resolveWindowsProbeContext(directory)
    const dirIsCs = isWindowsParentDirCaseSensitive(dirProbe.probePath, baseName, dirProbe.joinFn)
    const fileBases = dirIsCs
      ? new Set([baseName])
      : new Set([baseName, baseName.toLowerCase(), baseName.toUpperCase()])
    if (!dirIsCs) {
      const fullFileCandidate = path.win32.isAbsolute(ordFile)
        ? ordFile
        : path.win32.join(ordinaryPath(directory, 'win32'), baseName)
      for (const diskFile of resolveWindowsOnDiskCase(fullFileCandidate, opts)) {
        fileBases.add(path.win32.basename(diskFile))
      }
    }
    for (const [r, d] of pairWindowsRootAndDir(projectRoot, directory, opts)) {
      for (const fb of fileBases) {
        hashes.add(sha256(JSON.stringify({ directory: d, file: fb, projectRoot: r })))
        hashes.add(sha256(JSON.stringify({ directory: d, file: path.win32.join(d, fb), projectRoot: r })))
      }
    }
  } else if (platform === 'darwin') {
    const baseName = path.posix.basename(file)
    const dirProbe = resolveProbePathContext(directory, 'darwin')
    const dirIsCs = probeParentDirCaseSensitive(dirProbe.probePath, [baseName], {
      joinFn: dirProbe.joinFn,
      defaultCaseSensitive: false,
    })
    const fileBases = new Set([baseName])
    if (!dirIsCs) {
      fileBases.add(baseName.toLowerCase())
      fileBases.add(baseName.toUpperCase())
    }
    const needsUnicode = /[^\x00-\x7f]/.test(baseName) || baseName.normalize('NFC') !== baseName.normalize('NFD')
    if (needsUnicode) {
      const dirIsUnorm = probeParentDirUnicodeNormalizing(dirProbe.probePath, [baseName], {
        joinFn: dirProbe.joinFn,
        defaultNormalizing: true,
      })
      if (dirIsUnorm) {
        for (const fb of [...fileBases]) {
          fileBases.add(fb.normalize('NFC'))
          fileBases.add(fb.normalize('NFD'))
        }
      }
    }
    for (const [r, d] of pairDarwinRootAndDir(projectRoot, directory, opts)) {
      for (const fb of fileBases) {
        hashes.add(sha256(JSON.stringify({ directory: d, file: fb, projectRoot: r })))
        hashes.add(sha256(JSON.stringify({ directory: d, file: path.posix.join(d, fb), projectRoot: r })))
      }
    }
  }
  hashes.delete(normalized)
  return [...hashes]
}

export function directoryBinding(directory, platform = process.platform) {
  return sha256(storePathKey(directory, platform))
}

export function legacyDirectoryBindings(directory, platform = process.platform, opts = {}) {
  const canonical = directoryBinding(directory, platform)
  const hashes = new Set()
  if (typeof directory === 'string' && directory) {
    hashes.add(sha256(directory))
    if (platform === 'win32') {
      for (const candidate of resolveWindowsOnDiskCase(directory, opts)) {
        hashes.add(sha256(candidate))
      }
    } else if (platform === 'darwin') {
      for (const candidate of darwinPathVariants(directory, opts).all) {
        hashes.add(sha256(candidate))
      }
    } else {
      try {
        hashes.add(sha256(fs.realpathSync(directory)))
      } catch {}
    }
  }
  hashes.delete(canonical)
  return [...hashes]
}
function checkDir(root, directory, { readOnly = false, platform = process.platform } = {}) {
  const useWin32Api = platform === 'win32'
    && (process.platform === 'win32' || (typeof root === 'string' && !root.startsWith('/')))
  const pathApi = useWin32Api ? path.win32 : path
  const normRoot = typeof root === 'string'
    ? (useWin32Api ? ordinaryPath(root, 'win32') : root)
    : root
  const normDir = typeof directory === 'string'
    ? (useWin32Api ? ordinaryPath(directory, 'win32') : directory)
    : directory
  if (
    typeof normRoot !== 'string'
    || typeof normDir !== 'string'
    || !pathApi.isAbsolute(normRoot)
    || !pathApi.isAbsolute(normDir)
  ) {
    storageError('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
  }
  const resolvedRoot = useWin32Api ? ordinaryPath(pathApi.resolve(normRoot), 'win32') : pathApi.resolve(normRoot)
  const resolvedDir = useWin32Api ? ordinaryPath(pathApi.resolve(normDir), 'win32') : pathApi.resolve(normDir)
  const rootStat = readOnly ? fs.lstatSync(resolvedRoot, { throwIfNoEntry: false }) : undefined
  if (readOnly && !rootStat) {
    // Absent read-only storageRoot: verify the deepest existing ancestor is a
    // real non-symlink directory and NEVER create storageRoot on disk.
    let ancestor = pathApi.dirname(resolvedRoot)
    while (true) {
      const ast = fs.lstatSync(ancestor, { throwIfNoEntry: false })
      if (ast) {
        if (ast.isSymbolicLink() || !ast.isDirectory() || !isRealPath(ancestor, platform)) {
          storageError('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
        }
        break
      }
      const parent = pathApi.dirname(ancestor)
      if (parent === ancestor) storageError('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
      ancestor = parent
    }
    const rel = relativeWithin(resolvedRoot, resolvedDir, platform)
    if (!rel || !rel.segments.length) storageError('STORE_OUTSIDE_PROJECT')
    if (fs.lstatSync(resolvedDir, { throwIfNoEntry: false })) {
      storageError('STORE_OUTSIDE_PROJECT')
    }
    return { exists: false, directory: pathApi.join(resolvedRoot, ...rel.segments) }
  }
  if (!isRealPath(root, platform)) {
    storageError('EXPLICIT_ABSOLUTE_STORE_ROOT_REQUIRED')
  }
  const rel = relativeWithin(resolvedRoot, resolvedDir, platform)
  if (!rel || !rel.segments.length)
    storageError('STORE_OUTSIDE_PROJECT')
  let current = resolvedRoot
  for (const part of rel.segments) {
    current = pathApi.join(current, part)
    if (readOnly) {
      const st = fs.lstatSync(current, { throwIfNoEntry: false })
      if (!st) {
        if (fs.lstatSync(resolvedDir, { throwIfNoEntry: false })) {
          storageError('STORE_OUTSIDE_PROJECT')
        }
        return { exists: false, directory: pathApi.join(resolvedRoot, ...rel.segments) }
      }
      if (st.isSymbolicLink() || !st.isDirectory()) storageError('INVALID_STORE_DIRECTORY')
      continue
    }
    try {
      fs.mkdirSync(current, { mode: 0o700 })
      syncDir(pathApi.dirname(current))
    } catch (error) {
      if (error.code !== 'EEXIST') throw error
    }
    const st = fs.lstatSync(current)
    if (st.isSymbolicLink() || !st.isDirectory()) storageError('INVALID_STORE_DIRECTORY')
  }
  const canonicalStat = fs.lstatSync(current, { bigint: true })
  const suppliedStat = fs.lstatSync(resolvedDir, { throwIfNoEntry: false, bigint: true })
  if (
    !suppliedStat
    || suppliedStat.isSymbolicLink()
    || !suppliedStat.isDirectory()
    || canonicalStat.dev !== suppliedStat.dev
    || canonicalStat.ino !== suppliedStat.ino
  ) {
    storageError('STORE_OUTSIDE_PROJECT')
  }
  return { exists: true, directory: current }
}
const exists = (file) => Boolean(fs.lstatSync(file, { throwIfNoEntry: false }))

// Prior file-store readers expect a bare SQLite binding in this marker and reject the
// tagged form. A pre-epoch reader therefore cannot silently resume a frozen file graph.
const fileReleaseTag = 'files-compatibility-v1\n'
function fileRelease(marker, binding, acceptedBindings = null) {
  privateFile(marker)
  const body = fs.readFileSync(marker, 'utf8')
  const allowed = acceptedBindings ? new Set([binding, ...acceptedBindings]) : new Set([binding])
  if (body === binding + '\n') return { release: null, matchedBinding: binding, isLegacy: false }
  if (body.endsWith('\n') && allowed.has(body.slice(0, -1))) {
    return { release: null, matchedBinding: body.slice(0, -1), isLegacy: true }
  }
  if (!body.startsWith(fileReleaseTag)) storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
  const value = JSON.parse(body.slice(fileReleaseTag.length))
  if (!allowed.has(value?.binding) || !value.release) storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
  return { release: value.release, matchedBinding: value.binding, isLegacy: value.binding !== binding }
}

function writeStorageMarker(directory, content) {
  const marker = path.join(directory, markerName)
  const pending = path.join(directory, '.workflow-file-release-pending')
  if (exists(pending)) { privateFile(pending); fs.unlinkSync(pending) }
  let fd = fs.openSync(pending, 'wx', 0o600)
  let renamed = false
  try {
    try {
      fs.writeFileSync(fd, content)
      fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = undefined
      fs.closeSync(cur)
    }
    atomicRename(pending, marker)
    renamed = true
    syncDir(directory)
  } finally {
    if (fd !== undefined) {
      const cur = fd
      fd = undefined
      try { fs.closeSync(cur) } catch {}
    }
    if (!renamed) {
      try { fs.unlinkSync(pending) } catch {}
    }
  }
}

const filesFormatPrefix = 'files:'
function readFilesFormatMarker(formatMarker, binding, acceptedBindings = null) {
  privateFile(formatMarker)
  const body = fs.readFileSync(formatMarker, 'utf8')
  if (!body.startsWith(filesFormatPrefix) || !body.endsWith('\n')) {
    storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
  }
  const storedBinding = body.slice(filesFormatPrefix.length, -1)
  const allowed = acceptedBindings ? new Set([binding, ...acceptedBindings]) : new Set([binding])
  if (!allowed.has(storedBinding)) {
    storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
  }
  return { matchedBinding: storedBinding, isLegacy: storedBinding !== binding }
}

function writeFilesFormatMarker(directory, binding) {
  const formatMarker = path.join(directory, formatMarkerName)
  const tempPath = path.join(directory, '.workflow-format-' + randomUUID() + '.tmp')
  let fd = openNoFollow(tempPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
  let renamed = false
  try {
    try {
      fs.writeFileSync(fd, `${filesFormatPrefix}${binding}\n`)
      fs.fsyncSync(fd)
    } finally {
      const cur = fd
      fd = undefined
      fs.closeSync(cur)
    }
    atomicRename(tempPath, formatMarker)
    renamed = true
    syncDir(directory)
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

export function hasExternalFilesWitness(storageRoot, directory, fileName = 'dynamic-context.json', platform = process.platform) {
  if (typeof storageRoot !== 'string' || !storageRoot || typeof directory !== 'string' || !directory) return false
  const pathApi = platform === 'win32' ? path.win32 : path
  const baseName = pathApi.basename(String(fileName || 'dynamic-context.json'))
  const fullFile = pathApi.join(directory, baseName)
  const bindings = new Set([
    witnessBinding(storageRoot, directory, baseName, platform),
    ...legacyWitnessBindings(storageRoot, directory, fullFile, platform),
  ])
  for (const b of bindings) {
    const witnessFile = path.join(storageRoot, '.pi', 'workflow-witnesses-v1', b, 'witness.json')
    const st = fs.lstatSync(witnessFile, { throwIfNoEntry: false })
    if (st) return true
  }
  return false
}

export function assertNoExternalFilesWitnessForSqliteLedger(
  db,
  storageRoot,
  directory,
  fileName = 'dynamic-context.json',
  platform = process.platform,
) {
  if (!db) return
  db.check()
  const ledgerFileName = String(fileName || 'dynamic-context.json')
  const isDefaultLedger = ledgerFileName === 'dynamic-context.json'
  let stateName
  let witnessName
  if (isDefaultLedger) {
    stateName = '.workflow-ledger/state'
    witnessName = '.workflow-ledger/witness'
  } else {
    const rawEncoded = encodeURIComponent(ledgerFileName)
    const safeSegment = rawEncoded && rawEncoded !== '.' && rawEncoded !== '..'
      && !rawEncoded.includes('/') && !rawEncoded.includes('\\')
      ? rawEncoded
      : sha256(ledgerFileName)
    stateName = `.workflow-ledger/named/${safeSegment}/state`
    witnessName = `.workflow-ledger/named/${safeSegment}/witness`
  }
  const hasModernRow = name => {
    const row = db.info(name)
    return Boolean(row && (!db.hasOriginColumn || row.origin === 'ledger'))
  }
  const hasLegacyRow = name => {
    if (!isDefaultLedger) return false
    const row = db.info(name)
    return Boolean(row && db.effectiveOrigin(name, row) === 'legacy_ledger')
  }
  if (
    hasModernRow(stateName)
    || hasModernRow(witnessName)
    || hasLegacyRow('graph/state')
    || hasLegacyRow('graph/witness')
  ) {
    return
  }
  if (hasExternalFilesWitness(storageRoot, directory, ledgerFileName, platform)) {
    storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
  }
}

export function hasFrozenWorkflow({ directory }, storage) {
  return storage ? storage.db.q('PRAGMA user_version').get().user_version === 2 : exists(path.join(directory, markerName))
}

export function admitWorkflowRelease({ projectRoot, storageRoot = projectRoot, directory, platform = process.platform }, storage, installed, { checkOnly = false, beforeFirstFreeze, readOnly = false } = {}) {
  const isReadOnly = Boolean(readOnly || storage?.readOnly || storage?.db?.readOnly)
  if (storage) {
    const db = storage.db
    db.check()
    const read = () => {
      if (db.q('PRAGMA user_version').get().user_version === 1) return undefined
      const value = db.q('SELECT workflow_release AS release FROM instance WHERE id=1').get()?.release
      if (!value) storageError('WORKFLOW_FROZEN_RELEASE_MISSING')
      return JSON.parse(value)
    }
    if (!needsReleaseUpdate(read(), installed) || checkOnly) return
    if (isReadOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
    // Recheck under the writer lock. The schema flag also fences pre-epoch readers.
    return db.transaction(() => {
      const saved = read()
      if (!needsReleaseUpdate(saved, installed)) return
      if (!saved) {
        beforeFirstFreeze?.()
        db.db.exec('ALTER TABLE instance ADD COLUMN workflow_release TEXT; PRAGMA user_version=2')
      }
      db.q('UPDATE instance SET workflow_release=? WHERE id=1').run(JSON.stringify(installed))
    })
  }
  const marker = path.join(directory, markerName)
  const binding = storageBinding(storageRoot, directory, platform)
  const acceptedBindings = new Set([binding, ...legacyStorageBindings(storageRoot, directory, platform)])
  // Lock-free read-only inspection when checkOnly or readOnly: NEVER create
  // `.workflow-open.lock` or mutate disk on read-only / check-only operations!
  if (checkOnly || isReadOnly) {
    const dirExists = exists(directory)
    if (dirExists) {
      if (exists(path.join(directory, 'workflow.sqlite')) || exists(path.join(directory, '.workflow-init-v1'))) {
        storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      }
    }
    const markerInfo = dirExists && exists(marker) ? fileRelease(marker, binding, acceptedBindings) : null
    const saved = markerInfo ? markerInfo.release : undefined
    if (saved === null) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
    const needsUpdate = needsReleaseUpdate(saved, installed)
    if (checkOnly) return
    if (!needsUpdate && !markerInfo?.isLegacy) return
    storageError('WORKFLOW_STORAGE_READ_ONLY')
  }
  return withStorageLock(path.join(directory, '.workflow-open.lock'), false, 3000, 'WORKFLOW_STORAGE_INITIALIZATION_BUSY', () => {
    const markerInfo = exists(marker) ? fileRelease(marker, binding, acceptedBindings) : null
    const saved = markerInfo ? markerInfo.release : undefined
    if (saved === null || exists(path.join(directory, 'workflow.sqlite')) || exists(path.join(directory, '.workflow-init-v1')))
      storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
    if (!needsReleaseUpdate(saved, installed) && !markerInfo?.isLegacy) return
    if (!saved) beforeFirstFreeze?.()
    writeStorageMarker(directory, fileReleaseTag + JSON.stringify({ binding, release: installed }) + '\n')
  })
}

const LEGACY_WORKFLOW_FILES = new Set([
  'dynamic-context.json',
  'transaction-graph.json',
  'graph.json',
  'lifecycle.json',
  'ledger.json',
  'planning-rules.json',
  'blockage-control.json',
  'pi-managed.json',
  'pi-model-route.json',
  '.workflow-file-release-pending',
])

const LEGACY_WORKFLOW_DIRS = new Set([
  'revisions',
  'execution-view-v1',
  'planning-history',
  'context-material',
  'flow-proposals',
  'suspensions',
  'directory-snapshots',
  'blockage',
  'attempts',
  'plans',
  'runs',
])

function isLegacyArtifactEntry(name, st) {
  if (!st) return false
  if (LEGACY_WORKFLOW_FILES.has(name)) return st.isFile()
  if (LEGACY_WORKFLOW_DIRS.has(name)) return st.isDirectory()
  if (name.startsWith('attempt_')) return st.isDirectory()
  if (/^unit-rules-[a-f0-9]{48}\.json$/.test(name)) return st.isFile()
  if (/^\.?damaged-graph-[a-f0-9-]{36}\.json$/.test(name)) return st.isFile()
  if (name === 'flow-journal.sqlite' || name.startsWith('flow-journal.sqlite-')) return st.isFile()
  if (name === 'pi-session.sqlite' || name.startsWith('pi-session.sqlite-')) return st.isFile()
  if (name.startsWith('.private-empty') || name.startsWith('.empty-mask')) {
    return st.isFile() || st.isDirectory()
  }
  if (name.startsWith('.blobs-tx.pins-') || name.startsWith('.blobs-tx-pins-')) {
    return st.isDirectory()
  }
  if (
    name.startsWith('.direct-execution.lock')
    || name.startsWith('.transaction-graph.lock')
    || name.startsWith('.blobs-tx.')
    || name.startsWith('.blobs-tx-')
    || name === formatMarkerName
    || name.startsWith('.workflow-format-')
    || name === '.workflow-ledgers.json'
    || name.startsWith('.workflow-ledgers-')
    || /^\.transaction-graph-.*\.tmp$/.test(name)
    || /^\.workflow(?:-.*)?\.lease(?:\.|$)/.test(name)
    || name.startsWith('.exclusive-publish')
  ) {
    return st.isFile()
  }
  return false
}

function selectDatabase(directory, storageRoot, storageFormat, binding, { platform = process.platform, acceptedBindings = null, readOnly = false, dirExists = true } = {}) {
  const marker = path.join(directory, markerName)
  const formatMarker = path.join(directory, formatMarkerName)
  const file = path.join(directory, 'workflow.sqlite')
  const staging = path.join(directory, '.workflow-init-v1')
  const bindingSet = acceptedBindings ?? new Set([binding, ...legacyStorageBindings(storageRoot, directory, platform)])
  const graphBinding = witnessBinding(storageRoot, directory, 'dynamic-context.json', platform)
  const legacyGraphBindings = legacyWitnessBindings(storageRoot, directory, path.join(directory, 'dynamic-context.json'), platform)
  const defaultWitnessBindings = [graphBinding, ...legacyGraphBindings]
  const options = { acceptedBindings: bindingSet, defaultWitnessBindings, readOnly: Boolean(readOnly), platform }
  function upgradeLegacyMarker(expectRelease, alreadyLocked) {
    const runUpgrade = () => {
      // Always re-read .workflow-storage-v1 fresh INSIDE .workflow-open.lock so
      // a concurrent admitWorkflowRelease() (e.g. 1.1.0) is NEVER downgraded to
      // a stale pre-lock release (e.g. 1.0.0)!
      const fresh = fileRelease(marker, binding, bindingSet)
      if (expectRelease) {
        if (!fresh.release || exists(file) || exists(staging)) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        if (!fresh.isLegacy) return
        writeStorageMarker(directory, fileReleaseTag + JSON.stringify({ binding, release: fresh.release }) + '\n')
      } else {
        if (fresh.release) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        if (!fresh.isLegacy) return
        writeStorageMarker(directory, binding + '\n')
      }
    }
    if (alreadyLocked) {
      runUpgrade()
      return
    }
    withStorageLock(
      path.join(directory, '.workflow-open.lock'),
      false,
      3000,
      'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
      runUpgrade,
    )
  }
  function openFilesFormatMarked({ alreadyLocked = false } = {}) {
    if (storageFormat === 'sqlite' || exists(file) || exists(staging)) {
      storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
    }
    const fm = readFilesFormatMarker(formatMarker, binding, bindingSet)
    if (fm.isLegacy && !readOnly) {
      const runUpgrade = () => {
        if (exists(file) || exists(staging)) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        if (!exists(formatMarker)) return
        const fresh = readFilesFormatMarker(formatMarker, binding, bindingSet)
        if (!fresh.isLegacy) return
        writeFilesFormatMarker(directory, binding)
      }
      if (alreadyLocked) runUpgrade()
      else withStorageLock(path.join(directory, '.workflow-open.lock'), false, 3000, 'WORKFLOW_STORAGE_INITIALIZATION_BUSY', runUpgrade)
    }
    return null
  }
  function openMarked({ alreadyLocked = false } = {}) {
    const markerInfo = fileRelease(marker, binding, bindingSet)
    if (markerInfo.release) {
      if (storageFormat === 'sqlite' || exists(file) || exists(staging)) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      if (markerInfo.isLegacy && !readOnly) {
        upgradeLegacyMarker(true, alreadyLocked)
      }
      return null
    }
    if (exists(formatMarker)) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
    if (!exists(file)) storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
    if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
    const db = new WorkflowDatabase(directory, binding, options)
    if (markerInfo.isLegacy && !readOnly) {
      try {
        upgradeLegacyMarker(false, alreadyLocked)
      } catch (error) {
        try { db.close() } catch {}
        throw error
      }
    }
    return db
  }
  if (exists(marker) && !exists(staging)) return openMarked({ alreadyLocked: false })
  if (exists(formatMarker) && !exists(staging)) return openFilesFormatMarked({ alreadyLocked: false })
  const defaultWitnessSet = new Set(defaultWitnessBindings)
  const witnessCandidates = defaultWitnessBindings.map(
    b => path.join(storageRoot, '.pi/workflow-witnesses-v1', b, 'witness.json')
  )
  function hasAnyFilesWitness() {
    for (const w of witnessCandidates) {
      const wStat = fs.lstatSync(w, { throwIfNoEntry: false })
      if (wStat && wStat.isFile() && !wStat.isSymbolicLink()) return true
    }
    const witnessRoot = path.join(storageRoot, '.pi', 'workflow-witnesses-v1')
    let rootStat
    try {
      rootStat = fs.lstatSync(witnessRoot, { throwIfNoEntry: false })
    } catch (error) {
      if (error?.code === 'ENOENT') return false
      throw error
    }
    if (!rootStat || rootStat.isSymbolicLink() || !rootStat.isDirectory()) return false
    let entries
    try {
      entries = fs.readdirSync(witnessRoot)
    } catch (error) {
      if (error?.code === 'ENOENT') return false
      throw error
    }
    const myDirBindings = new Set([
      directoryBinding(directory, platform),
      ...legacyDirectoryBindings(directory, platform),
    ])
    let preUpgradeHashes = null
    const getPreUpgradeHashes = () => {
      if (preUpgradeHashes) return preUpgradeHashes
      preUpgradeHashes = new Set(defaultWitnessBindings)
      const fileNames = new Set([
        ...LEGACY_WORKFLOW_FILES,
        'task-graph.json',
      ])
      const manifestPath = path.join(directory, '.workflow-ledgers.json')
      let mFd
      try {
        mFd = openNoFollow(manifestPath, fs.constants.O_RDONLY)
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error
      }
      if (mFd !== undefined) {
        try {
          const parsed = JSON.parse(fs.readFileSync(mFd, 'utf8'))
          if (Array.isArray(parsed)) {
            for (const item of parsed) {
              if (typeof item === 'string' && item) fileNames.add(item)
            }
          }
        } finally {
          fs.closeSync(mFd)
        }
      }
      if (dirExists) {
        let dirEntries = []
        try {
          dirEntries = fs.readdirSync(directory)
        } catch (error) {
          if (error?.code !== 'ENOENT') throw error
        }
        for (const name of dirEntries) {
          const st = fs.lstatSync(path.join(directory, name), { throwIfNoEntry: false })
          if (st && st.isFile() && !st.isSymbolicLink()) fileNames.add(name)
        }
      }
      for (const fileName of fileNames) {
        preUpgradeHashes.add(witnessBinding(storageRoot, directory, fileName, platform))
        for (const lb of legacyWitnessBindings(storageRoot, directory, path.join(directory, fileName), platform)) {
          preUpgradeHashes.add(lb)
        }
      }
      return preUpgradeHashes
    }
    for (const entry of entries) {
      if (!/^[a-f0-9]{64}$/.test(entry)) continue
      const subDir = path.join(witnessRoot, entry)
      const subStat = fs.lstatSync(subDir, { throwIfNoEntry: false })
      if (!subStat || subStat.isSymbolicLink() || !subStat.isDirectory()) continue
      const witnessFile = path.join(subDir, 'witness.json')
      const wStat = fs.lstatSync(witnessFile, { throwIfNoEntry: false })
      if (!wStat || !wStat.isFile() || wStat.isSymbolicLink()) continue

      if (defaultWitnessSet.has(entry)) return true

      const scopeFile = path.join(subDir, 'scope.json')
      let scopeFd
      try {
        scopeFd = openNoFollow(scopeFile, fs.constants.O_RDONLY)
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error
      }
      if (scopeFd !== undefined) {
        let rawScope
        try {
          rawScope = fs.readFileSync(scopeFd, 'utf8')
        } finally {
          fs.closeSync(scopeFd)
        }
        let parsedScope
        try {
          parsedScope = JSON.parse(rawScope)
        } catch {
          storageError('WORKFLOW_WITNESS_SCOPE_INVALID')
        }
        if (
          !parsedScope
          || typeof parsedScope !== 'object'
          || Array.isArray(parsedScope)
          || parsedScope.version !== 1
          || typeof parsedScope.directoryBinding !== 'string'
          || !/^[a-f0-9]{64}$/.test(parsedScope.directoryBinding)
          || (
            parsedScope.legacyDirectoryBindings !== undefined
            && (
              !Array.isArray(parsedScope.legacyDirectoryBindings)
              || parsedScope.legacyDirectoryBindings.some(b => typeof b !== 'string' || !/^[a-f0-9]{64}$/.test(b))
            )
          )
        ) {
          storageError('WORKFLOW_WITNESS_SCOPE_INVALID')
        }
        if (
          myDirBindings.has(parsedScope.directoryBinding)
          || (parsedScope.legacyDirectoryBindings?.some(b => myDirBindings.has(b)) ?? false)
        ) {
          return true
        }
        continue
      }

      if (getPreUpgradeHashes().has(entry)) return true
    }
    return false
  }
  function hasLegacy() {
    if (hasAnyFilesWitness()) return true
    if (!dirExists) return false
    let entries
    try {
      entries = fs.readdirSync(directory)
    } catch (error) {
      if (error?.code === 'ENOENT') return false
      throw error
    }
    // Recognize only genuine legacy workflow records, directories, leases,
    // and pre-upgrade named ledgers with witnesses — never arbitrary unrelated
    // files or ephemeral `.unitflow-probe-*` entries.
    return entries.some(name => {
      const entryPath = path.join(directory, name)
      const st = fs.lstatSync(entryPath, { throwIfNoEntry: false })
      if (!st) return false
      if (name === 'native-sessions') {
        return st.isDirectory() && fs.readdirSync(entryPath).length > 0
      }
      if (isLegacyArtifactEntry(name, st)) return true
      if (st.isFile() && isReservedLedgerFile(directory, name, storageRoot, platform)) return true
      return false
    })
  }
  if (readOnly) {
    if (!dirExists) {
      if (hasAnyFilesWitness()) {
        if (storageFormat === 'sqlite') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        return null
      }
      if (storageFormat === 'sqlite') storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
      return null
    }
    const staged = exists(staging)
    if (staged && !fs.lstatSync(staging).isDirectory()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (staged) {
      if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
    }
    if (exists(marker)) return openMarked({ alreadyLocked: false })
    if (exists(formatMarker)) return openFilesFormatMarked({ alreadyLocked: false })
    if (exists(file)) {
      if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
    }
    if (storageFormat === 'files') return null
    if (hasLegacy()) {
      if (storageFormat === 'sqlite') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      return null
    }
    if (storageFormat === 'sqlite') storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
    return null
  }
  if (!exists(file) && !exists(staging) && !exists(marker)) {
    if (storageFormat === 'sqlite' && hasLegacy()) {
      storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
    }
  }
  // Two processes may mount a conversation at once. The lock releases on process exit.
  return withStorageLock(
    path.join(directory, '.workflow-open.lock'),
    false,
    3000,
    'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
    () => {
      const staged = exists(staging)
      if (staged && !fs.lstatSync(staging).isDirectory()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (!exists(marker) && exists(file) && !staged) {
        if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
        storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
      }
      if (exists(marker) && !staged) return openMarked({ alreadyLocked: true })
      if (exists(formatMarker) && !staged) return openFilesFormatMarked({ alreadyLocked: true })
      if (!exists(marker) && !staged) {
        if (storageFormat === 'files') {
          if (exists(file) || exists(staging)) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
          if (!exists(formatMarker)) {
            writeFilesFormatMarker(directory, binding)
          }
          return null
        }
        if (hasLegacy()) {
          if (storageFormat === 'sqlite') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
          if (!exists(formatMarker)) {
            writeFilesFormatMarker(directory, binding)
          }
          return null
        }
      }
      if (storageFormat === 'files' || exists(formatMarker)) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      if (!staged) {
        fs.mkdirSync(staging, { mode: 0o700 })
        syncDir(directory)
      }
      // Only the unpublished files produced by this exact initialization protocol can be discarded.
      const pending = path.join(staging, 'binding')
      for (const name of fs.readdirSync(staging)) {
        if (
          ![
            'binding',
            'workflow.sqlite',
            'workflow.sqlite-wal',
            'workflow.sqlite-shm',
            'workflow.sqlite-journal'
          ].includes(name)
        )
          storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
        privateFile(path.join(staging, name))
      }
      if (!exists(marker)) {
        if (exists(file)) {
          // The main DB is already visible. Verify its identity before repairing the unpublished marker.
          const pendingBody = exists(pending) ? fs.readFileSync(pending, 'utf8') : null
          const pendingValid = Boolean(
            pendingBody && pendingBody.endsWith('\n') && bindingSet.has(pendingBody.slice(0, -1))
          )
          if (!pendingValid)
            storageError('WORKFLOW_STORAGE_INITIALIZATION_INCOMPLETE')
          const check = new WorkflowDatabase(directory, binding, options)
          try {
            // Checked and upgraded if legacy.
          } finally {
            check.close()
          }
          if (pendingBody !== binding + '\n') {
            fs.unlinkSync(pending)
            let pf = fs.openSync(pending, 'wx', 0o600)
            try {
              fs.writeFileSync(pf, binding + '\n')
              fs.fsyncSync(pf)
            } finally {
              const cur = pf
              pf = undefined
              fs.closeSync(cur)
            }
          }
        } else {
          if (hasLegacy()) storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
          for (const name of fs.readdirSync(staging)) fs.unlinkSync(path.join(staging, name))
          let pf = fs.openSync(pending, 'wx', 0o600)
          try {
            fs.writeFileSync(pf, binding + '\n')
            fs.fsyncSync(pf)
          } finally {
            const cur = pf
            pf = undefined
            fs.closeSync(cur)
          }
          const prepared = new WorkflowDatabase(staging, binding, { create: true, platform })
          try {
            // Created schema cleanly.
          } finally {
            prepared.close()
          }
          syncDir(staging)
          atomicRename(path.join(staging, 'workflow.sqlite'), file)
          syncDir(directory)
        }
        atomicRename(pending, marker)
        syncDir(directory)
      }
      const db = openMarked({ alreadyLocked: true })
      try {
        fs.rmdirSync(staging)
        syncDir(directory)
        return db
      } catch (error) {
        try { db.close() } catch {}
        throw error
      }
    }
  )
}

function externalIdentity(storageRoot, binding) {
  return path.join(storageRoot, '.pi', 'workflow-sqlite-v1', binding)
}
function verifyIdentityFile(file, binding) {
  if (!isRealPath(file)) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  privateFile(file)
  if (fs.readFileSync(file, 'utf8') !== binding + '\n') storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
}
function ensureExternalIdentity(storageRoot, directory, file, binding, platform = process.platform) {
  if (exists(file)) {
    verifyIdentityFile(file, binding)
    return
  }
  const parent = path.dirname(file)
  checkDir(storageRoot, parent, { platform })
  withStorageLock(
    path.join(directory, '.workflow-open.lock'),
    false,
    3000,
    'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
    () => {
      if (exists(file)) {
        verifyIdentityFile(file, binding)
        return
      }
      const pending = path.join(parent, '.pending-' + binding)
      if (exists(pending)) {
        privateFile(pending)
        fs.unlinkSync(pending)
      }
      let fd = fs.openSync(pending, 'wx', 0o600)
      try {
        fs.writeFileSync(fd, binding + '\n')
        fs.fsyncSync(fd)
      } finally {
        const cur = fd
        fd = undefined
        fs.closeSync(cur)
      }
      atomicRename(pending, file)
      syncDir(parent)
    }
  )
}
function retireLegacyExternalIdentities(storageRoot, directory, legacyBindings) {
  if (!legacyBindings?.length) return
  const existingLegacy = legacyBindings.filter(b => exists(externalIdentity(storageRoot, b)))
  if (!existingLegacy.length) return
  withStorageLock(
    path.join(directory, '.workflow-open.lock'),
    false,
    3000,
    'WORKFLOW_STORAGE_INITIALIZATION_BUSY',
    () => {
      let anyRemoved = false
      let parentDir = null
      for (const legacyB of existingLegacy) {
        const legacyId = externalIdentity(storageRoot, legacyB)
        if (!exists(legacyId)) continue
        verifyIdentityFile(legacyId, legacyB)
        try {
          fs.unlinkSync(legacyId)
          anyRemoved = true
          parentDir ??= path.dirname(legacyId)
        } catch (error) {
          if (error?.code !== 'ENOENT') throw error
        }
      }
      if (anyRemoved && parentDir) {
        try { syncDir(parentDir) } catch {}
      }
    },
  )
}

export function openWorkflowStorage({
  projectRoot,
  storageRoot = projectRoot,
  directory,
  storageFormat = 'auto',
  platform = process.platform,
  readOnly = false,
}) {
  const isReadOnly = Boolean(readOnly)
  const { exists: dirExists, directory: verifiedDirectory } = checkDir(storageRoot, directory, { readOnly: isReadOnly, platform })
  directory = verifiedDirectory
  const binding = storageBinding(storageRoot, directory, platform)
  const legacyBindings = legacyStorageBindings(storageRoot, directory, platform)
  const acceptedBindings = new Set([binding, ...legacyBindings])
  const pathKey = storePathKey(directory, platform)
  const dirIdentity = dirExists ? directoryFileIdentity(directory) : null
  const registryKey = dirIdentity ? `${pathKey}\0${dirIdentity}` : pathKey
  const existingWritable = instances.get(registryKey)
  if (existingWritable && (!existingWritable.dirIdentity || !dirIdentity || existingWritable.dirIdentity === dirIdentity)) {
    if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
    if (existingWritable.binding !== binding) storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
    if (!isReadOnly) {
      existingWritable.db.check()
      existingWritable.users++
      return existingWritable
    }
  }
  if (isReadOnly) {
    const existingReadOnly = readOnlyInstances.get(registryKey)
    if (existingReadOnly && (!existingReadOnly.dirIdentity || !dirIdentity || existingReadOnly.dirIdentity === dirIdentity)) {
      if (storageFormat === 'files') storageError('WORKFLOW_STORAGE_FORMAT_CONFLICT')
      if (existingReadOnly.binding !== binding) storageError('WORKFLOW_STORAGE_IDENTITY_MISMATCH')
      existingReadOnly.db.check()
      existingReadOnly.users++
      return existingReadOnly
    }
  }
  const identity = externalIdentity(storageRoot, binding)
  const knownIdentity = exists(identity)
  if (knownIdentity) {
    verifyIdentityFile(identity, binding)
    if (!dirExists || !exists(path.join(directory, 'workflow.sqlite'))) storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
    if (!exists(path.join(directory, markerName))) storageError('WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING')
  } else {
    for (const legacyB of legacyBindings) {
      const legacyId = externalIdentity(storageRoot, legacyB)
      if (exists(legacyId)) {
        verifyIdentityFile(legacyId, legacyB)
        if (!dirExists || !exists(path.join(directory, 'workflow.sqlite'))) storageError('WORKFLOW_STORAGE_DATABASE_MISSING')
        if (!exists(path.join(directory, markerName))) storageError('WORKFLOW_STORAGE_IDENTITY_MARKER_MISSING')
        break
      }
    }
  }
  const db = selectDatabase(directory, storageRoot, storageFormat, binding, {
    platform,
    acceptedBindings,
    readOnly: isReadOnly,
    dirExists,
  })
  if (!db) return null
  db.platform = platform
  try {
    if (!isReadOnly) {
      if (!knownIdentity) ensureExternalIdentity(storageRoot, directory, identity, binding, platform)
      if (legacyBindings.length) retireLegacyExternalIdentities(storageRoot, directory, legacyBindings)
    }
    if (isReadOnly) {
      const roHandle = {
        db,
        binding,
        directory: path.resolve(directory),
        dirIdentity,
        readOnly: true,
        users: 1,
        backup: () => {
          storageError('WORKFLOW_STORAGE_READ_ONLY')
        },
        async backupAtBoundary() {
          storageError('WORKFLOW_STORAGE_READ_ONLY')
        },
        async flushBackup() {},
        close() {
          if (--this.users === 0) {
            if (readOnlyInstances.get(registryKey) === roHandle) {
              readOnlyInstances.delete(registryKey)
            }
            db.close()
          }
        },
      }
      readOnlyInstances.set(registryKey, roHandle)
      return roHandle
    }
    function hasDurableRecords() {
      if (
        db.q('SELECT 1 FROM files LIMIT 1').get()
        || db.q('SELECT 1 FROM streams LIMIT 1').get()
        || db.q('SELECT 1 FROM state_history LIMIT 1').get()
        || (db.hasTombstonesTable && db.q('SELECT 1 FROM blob_tombstones LIMIT 1').get())
        || db.q('PRAGMA user_version').get().user_version === 2
      ) {
        return true
      }
      const flowTables = db.q("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'flow_%'").all()
      for (const { name } of flowTables) {
        if (/^flow_[a-z_]+$/.test(name) && db.q(`SELECT 1 FROM "${name}" LIMIT 1`).get()) return true
      }
      return false
    }
    function sampleInitialBackupWatermark() {
      db.db.exec('BEGIN')
      try {
        // Acquire a single consistent WAL read snapshot so changeWatermark() and
        // hasDurableRecords() observe the exact same commit boundary.
        db.q('SELECT 1 FROM instance LIMIT 1').get()
        const wm = db.changeWatermark()
        return hasDurableRecords() ? null : wm
      } finally {
        if (db.db.isTransaction) db.db.exec('ROLLBACK')
      }
    }
    let current,
      backedUp = sampleInitialBackupWatermark()
    const retryable = error => ['WORKFLOW_BACKUP_CHECKPOINT_BUSY', 'WORKFLOW_BACKUP_SNAPSHOT_CHANGED'].includes(error.code)
    function capture(closing) {
      return new Promise((resolve, reject) => {
        const worker = new Worker(new URL('./workflow-backup-worker.mjs', import.meta.url), {
          workerData: { directory, binding, closing }, execArgv: []
        })
        let result
        worker.once('message', value => { result = value })
        worker.once('error', reject)
        worker.once('exit', code => {
          if (code || !result || result.error)
            reject(Object.assign(Error(result?.message ?? 'Backup worker exited'), { code: result?.error ?? 'WORKFLOW_BACKUP_FAILED' }))
          else resolve(result.result)
        })
      })
    }
    async function drain(closing) {
      let result, retries = 0
      while (backedUp !== db.changeWatermark()) {
        const target = db.changeWatermark()
        try {
          result = await capture(closing)
          backedUp = target
          retries = 0
        } catch (error) {
          if (!retryable(error) || ++retries >= 4) throw error
          await delay(20 * retries)
        }
      }
      return result
    }
    const handle = {
      db,
      binding,
      directory: path.resolve(directory),
      dirIdentity,
      readOnly: false,
      users: 1,
      backup: () => {
        const target = db.changeWatermark()
        const result = backupWorkflow(db)
        backedUp = target
        return result
      },
      async backupAtBoundary() {
        let result
        while (current || backedUp !== db.changeWatermark()) {
          current ??= drain().finally(() => { current = null })
          result = await current
        }
        return result
      },
      async flushBackup() {
        // A background pass may have used its retries during active graph writes.
        // Retry under the longer SQLite wait once the caller has drained its work.
        try { await current } catch (error) { if (!retryable(error)) throw error }
        while (current || backedUp !== db.changeWatermark()) {
          current ??= drain(true).finally(() => { current = null })
          await current
        }
      },
      close() {
        if (--this.users === 0) {
          instances.delete(registryKey)
          if (!db.readOnly) {
            try {
              if (!db.inTransaction && !db.db.isTransaction) {
                db.db.exec('PRAGMA busy_timeout=0')
                db.db.exec('PRAGMA wal_checkpoint(TRUNCATE)')
                db.db.exec('PRAGMA journal_mode=DELETE')
              }
            } catch {}
          }
          db.close()
        }
      }
    }
    instances.set(registryKey, handle)
    return handle
  } catch (error) {
    try { db.close() } catch {}
    throw error
  }
}

const RESERVED_STORAGE_ROOTS = new Set([
  'media-pins',
  'recovery',
  'backups',
  '.workflow-init-v1',
  '.workflow-format-v1',
  '.workflow-ledger',
  '.blobs-tx.lock',
  '.blobs-tx.epoch',
  '.unitflow-bookmarks',
  '.unitflow-windows-grants',
  '.unitflow-launcher-cache',
])

const RESERVED_STORAGE_FILES = new Set([
  '.workflow-storage-v1',
  '.workflow-format-v1',
  '.workflow-file-release-pending',
  '.workflow-ledgers.json',
  '.private-empty',
  '.empty-mask',
])

export function isReservedPhysicalStorageKey(rawKey, platformOrOptions = process.platform) {
  if (typeof rawKey !== 'string') return false
  const normalizeBackslash = typeof platformOrOptions === 'object' && platformOrOptions !== null
    ? (typeof platformOrOptions.normalizeBackslash === 'boolean'
        ? platformOrOptions.normalizeBackslash
        : (platformOrOptions.platform ?? process.platform) === 'win32')
    : platformOrOptions === 'win32'
  const norm = (normalizeBackslash ? rawKey.replaceAll('\\', '/') : rawKey).replace(/^\/+|\/+$/g, '')
  if (!norm) return false
  const parts = norm.split('/')
  const first = parts[0].toLowerCase()
  if (
    RESERVED_STORAGE_ROOTS.has(first)
    || first.startsWith('.unitflow-probe-')
    || first.startsWith('.unitflow-launcher-cache-')
    || first.startsWith('.unitflow-windows-launcher')
    || first.startsWith('.unitflow-windows-grants')
  ) {
    return true
  }
  if (
    RESERVED_STORAGE_FILES.has(first)
    || first.startsWith('.private-empty')
    || first.startsWith('.empty-mask')
    || first.startsWith('.workflow-open.lock')
    || first.startsWith('.workflow-format-')
    || first.startsWith('.workflow-backup')
    || first.startsWith('.workflow-ledgers-')
    || first.startsWith('.direct-execution.lock')
    || first.startsWith('.transaction-graph.lock')
    || first.startsWith('.blobs-tx.')
    || first.startsWith('.blobs-tx-')
    || /^\.transaction-graph-.*\.tmp$/.test(first)
    || /^\.workflow(?:-.*)?\.lease(?:\.|$)/.test(first)
    || first.startsWith('.restore-')
    || first.startsWith('.backup.lock')
    || first.startsWith('damaged-graph-')
    || first.startsWith('.damaged-graph-')
  ) {
    return true
  }
  for (const rawPart of parts) {
    const part = rawPart.toLowerCase()
    if (part.includes('.sqlite')) return true
    if (/^\.(?:tmp-|convert-.*\.tmp$|manifest-|snapshot-|pending-|backup\.lock|exclusive-publish|restore-)/.test(part)) return true
  }
  return false
}

export function assertLogicalStorageKey(rawKey, platformOrOptions = process.platform) {
  if (isReservedPhysicalStorageKey(rawKey, platformOrOptions)) storageError('WORKFLOW_STORAGE_RESERVED_PATH')
  return rawKey
}

function assertNoSymlinkPathComponents(rootDir, rawFile, resolvedFile, pathApi = path, platform = process.platform) {
  const relObj = relativeWithin(rootDir, resolvedFile, platform)
  const parts = relObj?.segments.length
    ? relObj.segments
    : (() => {
        const rel = pathApi.relative(rootDir, resolvedFile)
        if (!rel || rel === '..' || rel.startsWith('..' + pathApi.sep) || pathApi.isAbsolute(rel)) return null
        return rel.split(pathApi.sep)
      })()
  if (parts) {
    let cursor = rootDir
    for (const part of parts) {
      cursor = pathApi.join(cursor, part)
      let st
      try {
        st = fs.lstatSync(cursor, { throwIfNoEntry: false })
      } catch (error) {
        if (error.code === 'ENOTDIR') break
        throw error
      }
      if (!st) break
      if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (!st.isDirectory()) break
    }
  }
  const sameResolved = platform === 'win32'
    ? rawFile.toLowerCase() === resolvedFile.toLowerCase()
    : rawFile === resolvedFile
  if (!sameResolved) {
    const prefix = rootDir.endsWith(pathApi.sep) ? rootDir : rootDir + pathApi.sep
    const matchesPrefix = platform === 'win32'
      ? rawFile.toLowerCase().startsWith(prefix.toLowerCase())
      : rawFile.startsWith(prefix)
    let cursor
    let rest
    if (matchesPrefix) {
      cursor = rootDir
      rest = rawFile.slice(prefix.length)
    } else {
      const parsedRoot = pathApi.parse(rawFile).root
      cursor = parsedRoot
      rest = rawFile.slice(parsedRoot.length)
    }
    const splitRe = platform === 'win32' ? /[\\/]+/ : /\/+/
    for (const seg of rest.split(splitRe)) {
      if (!seg || seg === '.') continue
      if (seg === '..') {
        cursor = pathApi.dirname(cursor)
        continue
      }
      cursor = pathApi.join(cursor, seg)
      let st
      try {
        st = fs.lstatSync(cursor, { throwIfNoEntry: false })
      } catch (error) {
        if (error.code === 'ENOTDIR') break
        throw error
      }
      if (st?.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (st && !st.isDirectory()) break
    }
  }
}

export function workflowLocation(file, { platform, registry = instances, db: explicitDb = null, readOnlyOnly = false } = {}) {
  const scope = explicitDb ? null : scopedWorkflowDbStorage.getStore()
  if (!explicitDb && scope?.filesMode) return
  const scopedDb = scope?.db ?? null
  const boundDb = explicitDb ?? scopedDb
  const effectivePlatform = platform ?? explicitDb?.platform ?? scope?.platform ?? scopedDb?.platform ?? process.platform
  const effectiveReadOnlyOnly = Boolean(readOnlyOnly || (scopedDb && scopedDb.readOnly))
  const activeRegistry = effectiveReadOnlyOnly ? readOnlyInstances : registry
  const fallbackRegistry = !effectiveReadOnlyOnly && registry === instances ? readOnlyInstances : null
  if (typeof file !== 'string' || (!boundDb && !activeRegistry.size && !(fallbackRegistry?.size)) || file.includes('\0'))
    return
  const pathApi = effectivePlatform === 'win32' ? path.win32 : path
  const normalizedInput = effectivePlatform === 'win32' ? ordinaryPath(file, 'win32') : file
  if (!pathApi.isAbsolute(normalizedInput)) return
  const resolved = effectivePlatform === 'win32'
    ? ordinaryPath(pathApi.resolve(normalizedInput), 'win32')
    : pathApi.resolve(normalizedInput)
  const checkSymlinks = effectivePlatform === process.platform
  const boundDir = boundDb?.directory
    ? (effectivePlatform === 'win32' ? ordinaryPath(pathApi.resolve(ordinaryPath(boundDb.directory, 'win32')), 'win32') : pathApi.resolve(boundDb.directory))
    : null
  const boundKey = boundDir ? storePathKey(boundDir, effectivePlatform) : null
  const boundProbe = (boundDir && effectivePlatform === 'win32' && process.platform !== 'win32' && boundDir.startsWith('\\'))
    ? boundDir.replaceAll('\\', '/')
    : boundDir
  const boundId = boundProbe ? directoryFileIdentity(boundProbe) : null
  const isPhysicalAliasOf = (canonicalDir, candidateDir, canonicalId, candidateId) => {
    if (effectivePlatform === 'linux') return false
    if (!canonicalDir || !candidateDir || !canonicalId || !candidateId || canonicalId !== candidateId) return false
    if (!pathContains(canonicalDir, candidateDir, effectivePlatform) || !withinWorkspace(canonicalDir, candidateDir, effectivePlatform)) {
      return false
    }
    const rel = relativeWithin(canonicalDir, candidateDir, effectivePlatform)
    return Boolean(rel && rel.segments.length === 0)
  }
  const resolveRelativeAndFile = (rootDir, canonicalizeFile) => {
    const relObj = relativeWithin(rootDir, resolved, effectivePlatform)
    if (relObj && relObj.segments.length > 0) {
      return {
        rel: relObj.native,
        canonicalFile: canonicalizeFile ? pathApi.join(rootDir, ...relObj.segments) : resolved,
      }
    }
    const rel = pathApi.relative(rootDir, resolved)
    return {
      rel,
      canonicalFile: canonicalizeFile ? pathApi.join(rootDir, rel) : resolved,
    }
  }
  const lookupIn = (map, parentKey, parentId, parentDir) => {
    if (!map || !map.size) return undefined
    let hit = parentId ? map.get(`${parentKey}\0${parentId}`) : undefined
    if (!hit) {
      const plainHit = map.get(parentKey)
      if (plainHit && (!plainHit.dirIdentity || !parentId || plainHit.dirIdentity === parentId)) {
        hit = plainHit
      }
    }
    if (!hit && parentId && effectivePlatform !== 'linux') {
      for (const candidate of map.values()) {
        if (isPhysicalAliasOf(candidate.directory, parentDir, candidate.dirIdentity, parentId)) {
          hit = candidate
          break
        }
      }
    }
    return hit
  }
  let parent = pathApi.dirname(resolved)
  while (parent !== pathApi.dirname(parent)) {
    const parentKey = storePathKey(parent, effectivePlatform)
    const parentProbe = (effectivePlatform === 'win32' && process.platform !== 'win32' && parent.startsWith('\\'))
      ? parent.replaceAll('\\', '/')
      : parent
    const parentId = directoryFileIdentity(parentProbe)
    const matchesBound = Boolean(
      boundDb
      && boundKey
      && (
        (parentKey === boundKey && (!boundId || !parentId || boundId === parentId))
        || isPhysicalAliasOf(boundDir, parent, boundId, parentId)
      )
    )
    if (matchesBound) {
      if (checkSymlinks) {
        assertNoSymlinkPathComponents(boundDir, normalizedInput, resolved, pathApi, effectivePlatform)
      }
      const { rel, canonicalFile } = resolveRelativeAndFile(boundDir, effectivePlatform !== 'linux')
      return { db: boundDb, name: logicalKey(rel, effectivePlatform), file: canonicalFile }
    }
    if (!explicitDb) {
      const hit = lookupIn(activeRegistry, parentKey, parentId, parent) ?? lookupIn(fallbackRegistry, parentKey, parentId, parent)
      if (hit) {
        const rootDir = hit.directory ?? parent
        if (checkSymlinks) {
          assertNoSymlinkPathComponents(rootDir, normalizedInput, resolved, pathApi, effectivePlatform)
        }
        const { rel, canonicalFile } = resolveRelativeAndFile(rootDir, Boolean(hit.directory && effectivePlatform !== 'linux'))
        return { db: hit.db, name: logicalKey(rel, effectivePlatform), file: canonicalFile }
      }
    }
    parent = pathApi.dirname(parent)
  }
}
function isHiddenPhysical(db, name) {
  return Boolean(db.isPendingPhysicalDelete?.(name) || db.isTombstoned?.(name))
}
function locationLookupOptions(options) {
  if (!options) return undefined
  const out = {}
  if (options.db) out.db = options.db
  if (options.readOnlyOnly) out.readOnlyOnly = true
  if (options.platform) out.platform = options.platform
  return (out.db || out.readOnlyOnly || out.platform) ? out : undefined
}
function record(file, options) {
  const entry = workflowLocation(file, locationLookupOptions(options))
  if (!entry) return
  assertLogicalStorageKey(entry.name, entry.db?.platform ?? process.platform)
  const info = entry.db.info(entry.name, { publicOnly: true })
  if (!info && !isHiddenPhysical(entry.db, entry.name) && isManagedRecord(entry.name) && exists(entry.file)) {
    storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
  }
  return info && { ...entry, info }
}
function unlinkShadowedPhysicalFile(file, name, platform = process.platform) {
  assertLogicalStorageKey(name, platform)
  let st
  try {
    st = fs.lstatSync(file, { throwIfNoEntry: false })
  } catch (error) {
    if (error.code === 'ENOTDIR') return
    throw error
  }
  if (!st) return
  if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
  if (!st.isFile()) return
  try {
    fs.unlinkSync(file)
    syncDir(path.dirname(file))
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
  }
}
export function statFromInfo(info, opts) {
  const convert = opts?.bigint ? BigInt : Number
  const ino = convert(info.doc)
  const stamp = convert(info.updated)
  const ns = BigInt(info.updated) * 1000000n + BigInt(info.generation)
  return {
    dev: convert(0),
    ino,
    size: convert(info.size),
    nlink: convert(1),
    mtimeMs: stamp,
    ctimeMs: stamp,
    mtimeNs: ns,
    ctimeNs: ns,
    isFile: () => true,
    isSymbolicLink: () => false,
    isDirectory: () => false
  }
}
export function writeStored(file, bytes, options) {
  const entry = workflowLocation(file, options?.db ? { db: options.db } : undefined)
  if (!entry) return null
  if (entry.db.readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
  const dbPlatform = entry.db?.platform ?? process.platform
  assertLogicalStorageKey(entry.name, dbPlatform)
  entry.db.check()
  const parts = entry.name.split('/')
  let cursor = entry.db.directory
  for (let i = 0; i < parts.length - 1; i++) {
    cursor = path.join(cursor, parts[i])
    const ancestorKey = parts.slice(0, i + 1).join('/')
    let st = fs.lstatSync(cursor, { throwIfNoEntry: false })
    if (!st) break
    if (st.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    if (!st.isDirectory()) {
      if (st.isFile() && entry.db.isPendingPhysicalDelete?.(ancestorKey)) {
        break
      }
      if (st.isFile() && entry.db.isTombstoned?.(ancestorKey)) {
        try {
          unlinkShadowedPhysicalFile(cursor, ancestorKey, dbPlatform)
        } catch {
          storageError('ENOTDIR')
        }
        st = fs.lstatSync(cursor, { throwIfNoEntry: false })
        if (!st) break
      }
      if (!st.isDirectory()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
    }
    if (!isRealPath(cursor, dbPlatform)) storageError('WORKFLOW_STORAGE_DIRECTORY_CHANGED')
  }
  const exclusive = Boolean(options?.exclusive)
  const wasDeleted = isHiddenPhysical(entry.db, entry.name)
  const result = entry.db.transaction(() => {
    const putResult = entry.db.put(entry.name, bytes, { ...options, publicBlob: true })
    if (!exclusive || wasDeleted) {
      entry.db.markPendingPhysicalDelete?.(entry.name, entry.file)
      if (typeof entry.db.onCommit === 'function') {
        entry.db.onCommit(() => unlinkShadowedPhysicalFile(entry.file, entry.name, dbPlatform))
      } else if (Array.isArray(entry.db.postCommitUnlinks)) {
        entry.db.postCommitUnlinks.push({ file: entry.file, name: entry.name })
      }
    }
    return putResult
  })
  return { ref: entry.file, sha256: result.sha }
}
export function readStored(file, encoding, options) {
  const entry = workflowLocation(file, locationLookupOptions(options))
  if (entry) {
    assertLogicalStorageKey(entry.name, entry.db?.platform ?? process.platform)
    const bytes = entry.db.readFileRange(entry.name, 0, undefined, undefined, { publicOnly: true })
    if (bytes !== null) return encoding ? bytes.toString(encoding) : bytes
    if (isHiddenPhysical(entry.db, entry.name)) {
      throw Object.assign(new Error(`ENOENT: no such file or directory, open '${entry.file}'`), { code: 'ENOENT' })
    }
    if (isManagedRecord(entry.name) && exists(entry.file)) storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
  }
  return fs.readFileSync(file, encoding)
}
export function hasStored(file, options) {
  const entry = workflowLocation(file, locationLookupOptions(options))
  if (entry) {
    assertLogicalStorageKey(entry.name, entry.db?.platform ?? process.platform)
    if (entry.db.info(entry.name, { publicOnly: true })) return true
    if (isHiddenPhysical(entry.db, entry.name)) return false
    if (isManagedRecord(entry.name) && exists(entry.file)) storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
    return fs.existsSync(entry.file)
  }
  return fs.existsSync(file)
}
export function statStored(file, opts) {
  const entry = workflowLocation(file, locationLookupOptions(opts))
  if (entry) {
    assertLogicalStorageKey(entry.name, entry.db?.platform ?? process.platform)
    const info = entry.db.info(entry.name, { publicOnly: true })
    if (info) return statFromInfo(info, opts)
    if (isHiddenPhysical(entry.db, entry.name)) {
      throw Object.assign(new Error(`ENOENT: no such file or directory, lstat '${entry.file}'`), { code: 'ENOENT' })
    }
    if (isManagedRecord(entry.name) && exists(entry.file)) storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
    return fs.lstatSync(entry.file, opts)
  }
  return fs.lstatSync(file, opts)
}
export function namesStored(dir, options) {
  const probe = typeof dir === 'string' && dir
    ? (dir.endsWith(path.sep) || dir.endsWith('/') ? dir + 'lookup' : dir + path.sep + 'lookup')
    : ''
  const entry = workflowLocation(probe, locationLookupOptions(options))
  if (entry) {
    const dbPlatform = options?.platform ?? entry.db?.platform ?? process.platform
    const reservedOpts = { platform: dbPlatform, normalizeBackslash: dbPlatform === 'win32' }
    const parent = path.posix.dirname(entry.name)
    if (parent !== '.' && isReservedPhysicalStorageKey(parent, reservedOpts)) {
      storageError('WORKFLOW_STORAGE_RESERVED_PATH')
    }
    const prefix = parent === '.' ? '' : parent + '/'
    const targetDir = path.dirname(entry.file)
    const native = fs.existsSync(targetDir)
      ? fs.readdirSync(targetDir).filter(name => {
          const childKey = prefix + name
          return !isReservedPhysicalStorageKey(childKey, reservedOpts) && !isHiddenPhysical(entry.db, childKey)
        })
      : []
    const logical = entry.db.list(parent, { publicOnly: true }).filter(name => !isReservedPhysicalStorageKey(prefix + name, reservedOpts))
    return [...new Set([...native, ...logical])]
  }
  return fs.readdirSync(dir)
}
export function unlinkStored(file, options) {
  const entry = workflowLocation(file, options?.db ? { db: options.db } : undefined)
  if (entry) {
    if (entry.db.readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
    const dbPlatform = entry.db?.platform ?? process.platform
    assertLogicalStorageKey(entry.name, dbPlatform)
    entry.db.transaction(() => {
      const info = entry.db.info(entry.name, { publicOnly: true })
      const st = fs.lstatSync(entry.file, { throwIfNoEntry: false })
      if (st?.isSymbolicLink()) storageError('WORKFLOW_STORAGE_UNSAFE_FILE')
      if (info) {
        entry.db.remove(entry.name, { publicOnly: true })
        entry.db.tombstone?.(entry.name)
        entry.db.markPendingPhysicalDelete?.(entry.name, entry.file)
        if (typeof entry.db.onCommit === 'function') {
          entry.db.onCommit(() => unlinkShadowedPhysicalFile(entry.file, entry.name, dbPlatform))
        } else if (Array.isArray(entry.db.postCommitUnlinks)) {
          entry.db.postCommitUnlinks.push({ file: entry.file, name: entry.name })
        }
        return
      }
      if (isHiddenPhysical(entry.db, entry.name)) {
        throw Object.assign(new Error(`ENOENT: no such file or directory, unlink '${entry.file}'`), { code: 'ENOENT' })
      }
      if (isManagedRecord(entry.name) && exists(entry.file)) storageError('WORKFLOW_STORAGE_UNTRACKED_FILE')
      if (!st) {
        throw Object.assign(new Error(`ENOENT: no such file or directory, unlink '${entry.file}'`), { code: 'ENOENT' })
      }
      if (st.isDirectory()) storageError('EISDIR')
      entry.db.tombstone?.(entry.name)
      entry.db.markPendingPhysicalDelete?.(entry.name, entry.file)
      if (typeof entry.db.onCommit === 'function') {
        entry.db.onCommit(() => unlinkShadowedPhysicalFile(entry.file, entry.name, dbPlatform))
      } else if (Array.isArray(entry.db.postCommitUnlinks)) {
        entry.db.postCommitUnlinks.push({ file: entry.file, name: entry.name })
      }
    })
    return
  }
  return fs.unlinkSync(file)
}
export function storedEntry(file, options) {
  return record(file, options)
}

// The base graph plugin supplies path and policy validation. This adapter retains
// its synchronous CAS contract and stores the witness and graph in one transaction.
export function graphView(raw, options, db) {
  const witness = typeof options.isWitness === 'boolean'
    ? options.isWitness
    : (options.fileName === 'witness.json' && options.ledgerFileName !== 'witness.json')
  const ledgerFileName = witness
    ? (options.ledgerFileName ?? 'dynamic-context.json')
    : (options.ledgerFileName ?? options.fileName ?? path.basename(raw.file ?? 'dynamic-context.json'))
  const isDefaultLedger = ledgerFileName === 'dynamic-context.json'
  let internalName
  let otherInternalName
  let legacyName = null
  if (isDefaultLedger) {
    internalName = witness ? '.workflow-ledger/witness' : '.workflow-ledger/state'
    otherInternalName = witness ? '.workflow-ledger/state' : '.workflow-ledger/witness'
    legacyName = witness ? 'graph/witness' : 'graph/state'
    if (!db.readOnly && typeof db.migrateLegacyLedgerRows === 'function') {
      db.migrateLegacyLedgerRows()
    }
  } else {
    const rawEncoded = encodeURIComponent(String(ledgerFileName))
    const safeSegment = rawEncoded && rawEncoded !== '.' && rawEncoded !== '..'
      && !rawEncoded.includes('/') && !rawEncoded.includes('\\')
      ? rawEncoded
      : sha256(String(ledgerFileName))
    internalName = witness
      ? `.workflow-ledger/named/${safeSegment}/witness`
      : `.workflow-ledger/named/${safeSegment}/state`
    otherInternalName = witness
      ? `.workflow-ledger/named/${safeSegment}/state`
      : `.workflow-ledger/named/${safeSegment}/witness`
  }
  const kind = witness ? 'witness' : 'graph'
  const workflowDirectory = options.workflowDirectory ?? (witness ? null : raw.directory)
  const viewPlatform = options.platform ?? process.platform
  let cache
  function resolveLedgerRow() {
    const modern = db.info(internalName)
    if (modern && (!db.hasOriginColumn || modern.origin === 'ledger')) {
      return { name: internalName, row: modern, legacy: false }
    }
    if (legacyName && !db.info(otherInternalName)) {
      const legacy = db.info(legacyName)
      if (legacy && db.effectiveOrigin(legacyName, legacy) === 'legacy_ledger') {
        return { name: legacyName, row: legacy, legacy: true }
      }
    }
    return null
  }
  const viewReadOnly = Boolean(options.readOnly || raw.readOnly || db.readOnly)
  const view = {
    file: raw.file,
    directory: raw.directory,

    projectRoot: raw.projectRoot,
    readOnly: viewReadOnly,
    db,
    read() {
      db.check()
      return db.withReadSnapshot(() => {
        const resolved = resolveLedgerRow()
        if (!resolved) {
          if (workflowDirectory) {
            assertNoExternalFilesWitnessForSqliteLedger(db, raw.projectRoot, workflowDirectory, ledgerFileName, viewPlatform)
          }
          return null
        }
        const { row } = resolved

        const version = db.q('PRAGMA data_version').get().data_version
        if (!cache || cache.doc !== row.doc || cache.sha !== row.sha || cache.version !== version) {
          const stored = JSON.parse(db.range(row))
          const value = options.codec ? options.codec.decode(stored) : stored
          options.validator(value)
          cache = { doc: row.doc, sha: row.sha, version, value }
        }
        return structuredClone(cache.value)
      })
    },
    compareAndSwap(expected, update) {
      return this.compareAndSwapPrepared(expected, update)
    },
    compareAndSwapPrepared(expected, update, prepare, finalize) {
      if (db.readOnly || viewReadOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
      if (prepare !== undefined && typeof prepare !== 'function') {
        storageError('INVALID_STORE_COMMIT_PREPARATION')
      }
      if (finalize !== undefined && typeof finalize !== 'function') {
        storageError('INVALID_STORE_COMMIT_FINALIZATION')
      }
      return db.transaction(() => {
        const priorResolved = resolveLedgerRow()
        const previous = this.read()
        if (!Number.isSafeInteger(expected) || expected < 0) storageError('INVALID_REVISION')
        if ((previous?.revision ?? 0) !== expected) storageError('CAS_CONFLICT')
        const next = update(previous ? structuredClone(previous) : null)
        if (next && typeof next.then === 'function') {
          try { next.then(() => {}, () => {}) } catch {}
          storageError('ASYNC_STORE_UPDATE_FORBIDDEN')
        }
        options.validator(next)
        options.updateValidator(previous, next)
        const bytes = Buffer.from(JSON.stringify(options.codec ? options.codec.encode(next) : next) + '\n')

        if (prepare) {
          const prepared = prepare(previous ? structuredClone(previous) : null, structuredClone(next))
          if (prepared && typeof prepared.then === 'function') {
            try { prepared.then(() => {}, () => {}) } catch {}
            storageError('ASYNC_STORE_COMMIT_PREPARATION')
          }
        }
        db.put(internalName, bytes, {
          internal: true,
          origin: 'ledger',
          kind,
          ...(!witness && Number.isSafeInteger(next?.revision) ? { revision: next.revision } : {}),
        })
        if (priorResolved?.legacy) {
          db.remove(legacyName)
        }
        cache = null
        const committed = structuredClone(next)
        if (finalize) {
          const finalized = finalize(structuredClone(committed))
          if (finalized && typeof finalized.then === 'function') {
            try { finalized.then(() => {}, () => {}) } catch {}
            storageError('ASYNC_STORE_COMMIT_FINALIZATION')
          }
        }
        return committed
      })
    },
    restoreCommitted(state) {
      if (db.readOnly || viewReadOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
      options.validator(state)
      const bytes = Buffer.from(JSON.stringify(options.codec ? options.codec.encode(state) : state) + '\n')

      db.transaction(() => {
        const priorResolved = resolveLedgerRow()
        db.put(internalName, bytes, { internal: true, origin: 'ledger', kind })
        if (priorResolved?.legacy) {
          db.remove(legacyName)
        }
      })
      cache = null
    }
  }
  return view
}
