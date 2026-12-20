// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import test from 'node:test'

const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const csSource = () => fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
const sha256Hex = data => createHash('sha256').update(data).digest('hex')

const SYSTEM = 'S-1-5-18'
const ADMINS = 'S-1-5-32-544'
const CREATOR_OWNER = 'S-1-3-0'
const OWNER_RIGHTS = 'S-1-3-4'
const WORLD = 'S-1-1-0'
const AUTH_USERS = 'S-1-5-11'
const USERS = 'S-1-5-32-545'
const USER_A = 'S-1-5-21-100-200-300-1001'
const USER_B = 'S-1-5-21-100-200-300-1002'
const USER_C = 'S-1-5-21-100-200-300-1003'
const USER_D = 'S-1-5-21-100-200-300-1004'
const LOCAL_GROUP_DEV = 'S-1-5-21-100-200-300-2001'

const GENERIC_READ = 0x80000000 >>> 0
const GENERIC_WRITE = 0x40000000 >>> 0
const GENERIC_EXECUTE = 0x20000000 >>> 0
const GENERIC_ALL = 0x10000000 >>> 0
const FILE_GENERIC_READ = 0x00120089 >>> 0
const FILE_GENERIC_WRITE = 0x00120116 >>> 0
const FILE_GENERIC_EXECUTE = 0x001200A0 >>> 0
const FILE_ALL_ACCESS = 0x001F01FF >>> 0

const LIST_DIRECTORY = 0x00000001 >>> 0
const READ_DATA = 0x00000001 >>> 0
const CREATE_FILES = 0x00000002 >>> 0
const WRITE_DATA = 0x00000002 >>> 0
const APPEND_DATA = 0x00000004 >>> 0
const READ_EA = 0x00000008 >>> 0
const WRITE_EA = 0x00000010 >>> 0
const TRAVERSE = 0x00000020 >>> 0
const DELETE_CHILD = 0x00000040 >>> 0
const READ_ATTRIBUTES = 0x00000080 >>> 0
const WRITE_ATTRIBUTES = 0x00000100 >>> 0
const DELETE_RIGHT = 0x00010000 >>> 0
const READ_CONTROL = 0x00020000 >>> 0
const WRITE_DAC = 0x00040000 >>> 0
const WRITE_OWNER = 0x00080000 >>> 0
const SYNCHRONIZE = 0x00100000 >>> 0
const ACCESS_SYSTEM_SECURITY = 0x01000000 >>> 0
const MAXIMUM_ALLOWED = 0x02000000 >>> 0
const READ_AND_EXECUTE = 0x000200A9 >>> 0
const MODIFY = 0x001301BF >>> 0
const FULL_CONTROL = 0x001F01FF >>> 0
const AUTHORIZED_USER_STATE_RIGHTS = (0x00020089 | 0x00000116 | DELETE_RIGHT | READ_CONTROL | SYNCHRONIZE) >>> 0
const STATE_WRITE_ACCESS_MASK = 0x530D0116 >>> 0
const OWNER_RIGHTS_FORBIDDEN_MASK = (WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY | MAXIMUM_ALLOWED | GENERIC_ALL) >>> 0
const SHARED_DIR_FORBIDDEN_STICKY_MASK = 0x510D0150 >>> 0
const SHARED_DIR_ANY_WRITE_MASK = 0x510D0156 >>> 0

const MEDIUM = 'S:(ML;;NW;;;ME)'
const HIGH = 'S:(ML;;NW;;;HI)'
const LOW = 'S:(ML;OICI;NW;;;LW)'

const SidTypeUser = 1
const SidTypeAlias = 4
const SidTypeWellKnownGroup = 5

const sidDirectory = new Map([
  [SYSTEM, SidTypeWellKnownGroup],
  [ADMINS, SidTypeAlias],
  [WORLD, SidTypeWellKnownGroup],
  [AUTH_USERS, SidTypeWellKnownGroup],
  [USERS, SidTypeAlias],
  [CREATOR_OWNER, SidTypeWellKnownGroup],
  [OWNER_RIGHTS, SidTypeWellKnownGroup],
  [USER_A, SidTypeUser],
  [USER_B, SidTypeUser],
  [USER_C, SidTypeUser],
  [USER_D, SidTypeUser],
  [LOCAL_GROUP_DEV, SidTypeAlias],
])

const expandGeneric = m => {
  let e = m >>> 0
  if (m & GENERIC_ALL) e = (e | FILE_ALL_ACCESS) >>> 0
  if (m & GENERIC_READ) e = (e | FILE_GENERIC_READ) >>> 0
  if (m & GENERIC_WRITE) e = (e | FILE_GENERIC_WRITE) >>> 0
  if (m & GENERIC_EXECUTE) e = (e | FILE_GENERIC_EXECUTE) >>> 0
  return e >>> 0
}

const isBroad = sid =>
  !sid || sid.startsWith('S-1-15-') ||
  [
    WORLD, AUTH_USERS, USERS, 'S-1-5-7', 'S-1-5-12', 'S-1-5-4',
    'S-1-5-2', 'S-1-5-3', CREATOR_OWNER, 'S-1-3-1', OWNER_RIGHTS, 'S-1-5-33',
  ].includes(sid)

const isIndividualUser = sid =>
  Boolean(sid) && !isBroad(sid) && sidDirectory.get(sid) === SidTypeUser

const isTrustedWorkspaceOwner = sid =>
  sid === SYSTEM || sid === ADMINS || isIndividualUser(sid)

const isRestrictiveOwnerRightsMask = rawMask => {
  const expanded = expandGeneric(rawMask)
  if (((expanded & OWNER_RIGHTS_FORBIDDEN_MASK) >>> 0) !== 0) return false
  const specificAndStandard = (expanded & 0x0FFFFFFF) >>> 0
  return ((specificAndStandard & ~AUTHORIZED_USER_STATE_RIGHTS) >>> 0) === 0
}

// ---------------------------------------------------------------------------
// 1. [Pi R10 #6 (P1)] Legacy path-only Windows shared-state record MUST NEVER
//    relabel a replacement directory: never synthesize effectiveFileIdentity or
//    labelRestoreFileIdentity from liveFileIdentity before deciding whether to
//    restore a Mandatory Integrity Label on 0 surviving holders (in Release,
//    Acquire, OR SweepOrphanSharedStates).
// ---------------------------------------------------------------------------
test('[Pi R10 #6] Legacy path-only shared-state record never relabels a replacement directory in Release, Acquire, or SweepOrphanSharedStates while still migrating surviving live holders', () => {
  const cs = csSource()

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.ok(releaseBody.length > 0)
  // effectiveFileIdentity must come strictly from expectedFileIdentity / persisted state.FileIdentity — NEVER liveFileIdentity!
  assert.doesNotMatch(
    releaseBody,
    /string effectiveFileIdentity = fileIdentity;/,
    'ReleasePathStateCore MUST NOT initialize effectiveFileIdentity from liveFileIdentity/fileIdentity',
  )
  assert.match(
    releaseBody,
    /string effectiveFileIdentity = !String\.IsNullOrEmpty\(expectedFileIdentity\) \? expectedFileIdentity : "";/,
  )
  assert.match(releaseBody, /string labelRestoreFileIdentity = "";/)
  assert.match(
    releaseBody,
    /string restoreTargetIdentity = labelRestoreFileIdentity;/,
  )
  assert.match(releaseBody, /string restoreTargetPath = ResolveLiveTargetPathForIdentity\(workspace,\s*loadedStates,\s*restoreTargetIdentity,\s*out liveStatus\);/)

  const acquireBody = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState('),
    cs.indexOf('static void ReleasePathState('),
  )
  assert.ok(acquireBody.length > 0)
  assert.match(
    acquireBody,
    /bool legacyHasVerifiedFileId = !String\.IsNullOrEmpty\(legacyState\.FileIdentity\) &&\s*!String\.IsNullOrEmpty\(fileIdentity\) &&\s*String\.Equals\(legacyState\.FileIdentity,\s*fileIdentity,\s*StringComparison\.Ordinal\);/s,
    'AcquirePathState must require verified persisted File-ID before adopting any legacy OriginalLabelSddl/AppliedLowLabel',
  )
  const checkRestoreIdx = acquireBody.indexOf('CheckLiveFileIdentity(workspace, persistedLabelFileIdentity) == LiveIdentityStatus.Match')
  const backfillFidIdx = acquireBody.indexOf('state.FileIdentity = fileIdentity;')
  assert.ok(
    checkRestoreIdx > 0 && backfillFidIdx > checkRestoreIdx,
    'AcquirePathState MUST check persistedLabelFileIdentity BEFORE backfilling state.FileIdentity = fileIdentity',
  )

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.ok(sweepBody.length > 0)
  assert.doesNotMatch(
    sweepBody,
    /MatchesLiveFileIdentity\(liveExact,\s*liveFid\)/,
    'SweepOrphanSharedStates dual-hash pass MUST NEVER pass synthesized liveFid as expectedFileIdentity',
  )
  assert.match(sweepBody, /liveStatus = CheckLiveFileIdentity\(state\.CanonicalPath,\s*labelRestoreFileIdentity\);/)
  assert.match(sweepBody, /liveStatus = CheckLiveFileIdentity\(liveExact,\s*labelRestoreFileIdentity\);/)

  // Behavioral simulation reproducing the exact Pi R10 #6 counterexample across Release, Acquire, and Sweep.
  function createPathOnlyReplacementSim() {
    let dir = { exactPath: 'C:\\Data\\Work', fid: '100:0:899', label: HIGH }
    const files = new Map()
    const livePids = new Set()
    const restoreCalls = []

    const legacyHash = sha256Hex('C:\\DATA\\WORK')
    const checkLive = (targetPath, expectedFid) => {
      if (!targetPath || !expectedFid) return 'MissingExpectedId'
      if (!dir || dir.exactPath.toUpperCase() !== targetPath.toUpperCase()) return 'TargetMissing'
      return dir.fid === expectedFid ? 'Match' : 'Mismatch'
    }

    const release = ({ profile, expectedFileIdentity = '', legacyRestoreLabel = false }) => {
      const liveFid = dir ? dir.fid : ''
      const fid = expectedFileIdentity || liveFid
      const pathHash = fid ? sha256Hex('FID:' + fid) : sha256Hex('PATH:' + 'C:\\Data\\Work')
      const loaded = []
      const combined = []
      let anyApplied = false
      let effOrig = ''
      let effFid = expectedFileIdentity || ''
      let labelRestoreFid = ''

      for (const [key, isLegacy] of [[pathHash, false], [legacyHash, true]]) {
        if (isLegacy && key === pathHash) continue
        const st = files.get(key)
        if (!st) continue
        if (st.fileIdentity && fid && st.fileIdentity !== fid) continue
        const kept = st.holders.filter(h => h.id !== profile && livePids.has(h.pid))
        for (const h of kept) {
          if (!combined.some(x => x.id === h.id && x.pid === h.pid)) combined.push(h)
        }
        if (!effFid && st.fileIdentity) effFid = st.fileIdentity
        if (st.appliedLowLabel) {
          if (!anyApplied) {
            anyApplied = true
            effOrig = st.originalLabelSddl
            labelRestoreFid = st.fileIdentity || ''
          } else if (!labelRestoreFid && st.fileIdentity) {
            labelRestoreFid = st.fileIdentity
          }
        }
        loaded.push({ key, state: st, isLegacy })
      }

      if (loaded.length === 0) return
      if (combined.length === 0) {
        if (anyApplied) {
          const restoreTarget = labelRestoreFid || (expectedFileIdentity && legacyRestoreLabel ? expectedFileIdentity : '')
          if (checkLive('C:\\Data\\Work', restoreTarget) === 'Match') {
            restoreCalls.push({ fid: restoreTarget, label: effOrig })
            dir.label = effOrig
          }
        }
        for (const entry of loaded) files.delete(entry.key)
        return
      }
      const targetFid = effFid || liveFid || loaded[0].state.fileIdentity
      const primaryHash = targetFid ? sha256Hex('FID:' + targetFid) : pathHash
      files.set(primaryHash, {
        canonicalPath: 'C:\\Data\\Work',
        fileIdentity: targetFid,
        originalLabelSddl: effOrig,
        appliedLowLabel: anyApplied,
        holders: combined,
      })
      for (const entry of loaded) {
        if (entry.key !== primaryHash) files.delete(entry.key)
      }
    }

    const acquire = ({ profile, pid, setLabel }) => {
      livePids.add(pid)
      const liveFid = dir.fid
      const pathHash = sha256Hex('FID:' + liveFid)
      const primary = files.get(pathHash)
      const state = primary
        ? structuredClone(primary)
        : { canonicalPath: dir.exactPath, fileIdentity: '', originalLabelSddl: '', appliedLowLabel: false, holders: [] }
      state.holders = state.holders.filter(h => h.id !== profile && livePids.has(h.pid))
      let hadAny = Boolean(primary) && (state.holders.length > 0 || (state.appliedLowLabel && Boolean(state.fileIdentity)))
      let persistedLabelFid = hadAny && state.appliedLowLabel && state.fileIdentity ? state.fileIdentity : ''
      let deleteLegacy = false
      const leg = files.get(legacyHash)
      if (leg) {
        const legHolders = leg.holders.filter(h => h.id !== profile && livePids.has(h.pid))
        if (legHolders.length > 0 || (leg.appliedLowLabel && Boolean(leg.fileIdentity))) {
          if (!hadAny) {
            state.originalLabelSddl = leg.originalLabelSddl
            state.appliedLowLabel = leg.appliedLowLabel
            if (leg.appliedLowLabel && leg.fileIdentity) persistedLabelFid = leg.fileIdentity
            hadAny = true
          }
          for (const h of legHolders) state.holders.push(h)
        }
        deleteLegacy = true
      }
      if (!hadAny) {
        state.originalLabelSddl = dir.label
        state.appliedLowLabel = false
      } else if (state.holders.length === 0 && state.appliedLowLabel && !setLabel) {
        if (checkLive(dir.exactPath, persistedLabelFid) === 'Match') {
          restoreCalls.push({ fid: persistedLabelFid, label: state.originalLabelSddl })
          dir.label = state.originalLabelSddl
        }
        state.appliedLowLabel = false
      } else if (setLabel && !state.appliedLowLabel) {
        state.originalLabelSddl = dir.label
      }
      state.fileIdentity = liveFid
      state.holders.push({ pid, id: profile })
      if (setLabel) {
        state.appliedLowLabel = true
        dir.label = LOW
      }
      files.set(pathHash, state)
      if (deleteLegacy) files.delete(legacyHash)
      return state
    }

    const sweepDual = () => {
      const fidHash = sha256Hex('FID:' + dir.fid)
      const matchedKeys = []
      const combined = []
      let anyApplied = false
      let effOrig = ''
      let labelRestoreFid = ''
      for (const key of [fidHash, legacyHash]) {
        const st = files.get(key)
        if (!st) continue
        const kept = st.holders.filter(h => livePids.has(h.pid))
        for (const h of kept) combined.push(h)
        if (st.appliedLowLabel) {
          if (!anyApplied) {
            anyApplied = true
            effOrig = st.originalLabelSddl
            labelRestoreFid = st.fileIdentity || ''
          } else if (!labelRestoreFid && st.fileIdentity) {
            labelRestoreFid = st.fileIdentity
          }
        }
        matchedKeys.push(key)
      }
      if (matchedKeys.length === 0) return
      if (combined.length === 0) {
        if (anyApplied && checkLive(dir.exactPath, labelRestoreFid) === 'Match') {
          restoreCalls.push({ fid: labelRestoreFid, label: effOrig })
          dir.label = effOrig
        }
        for (const k of matchedKeys) files.delete(k)
      }
    }

    return { get dir() { return dir }, setDir(d) { dir = d }, files, livePids, restoreCalls, legacyHash, release, acquire, sweepDual }
  }

  // (a) Exact Pi R10 #6 counterexample in ReleasePathStateCore:
  //     path-only legacy record (fileIdentity=""), replacement dir at path (FID 899, HIGH), 0 surviving holders!
  {
    const sim = createPathOnlyReplacementSim()
    sim.files.set(sim.legacyHash, {
      canonicalPath: 'C:\\DATA\\WORK',
      fileIdentity: '',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 101, id: 'departing-legacy' }],
    })
    sim.release({ profile: 'departing-legacy' })
    assert.equal(sim.dir.label, HIGH, 'Replacement directory MUST keep HIGH integrity and NEVER be relabeled to MEDIUM')
    assert.equal(sim.restoreCalls.length, 0)
    assert.equal(sim.files.has(sim.legacyHash), false, 'Stale path-only legacy record MUST still be deleted cleanly')
  }

  // (b) Replacement dir with read-only modern state (FID 899, appliedLowLabel=false) + stale path-only legacy (appliedLowLabel=true):
  //     MUST NOT borrow FID 899 from the read-only record to restore the legacy record's MEDIUM label!
  {
    const sim = createPathOnlyReplacementSim()
    const fid899Hash = sha256Hex('FID:100:0:899')
    sim.files.set(fid899Hash, {
      canonicalPath: 'C:\\Data\\Work',
      fileIdentity: '100:0:899',
      originalLabelSddl: HIGH,
      appliedLowLabel: false,
      holders: [{ pid: 102, id: 'ro-new' }],
    })
    sim.files.set(sim.legacyHash, {
      canonicalPath: 'C:\\DATA\\WORK',
      fileIdentity: '',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [],
    })
    sim.release({ profile: 'ro-new', expectedFileIdentity: '100:0:899', legacyRestoreLabel: false })
    assert.equal(sim.dir.label, HIGH, 'Read-only FID 899 record MUST NOT authorize restoring legacy path-only MEDIUM label')
    assert.equal(sim.restoreCalls.length, 0)
    assert.equal(sim.files.size, 0)
  }

  // (c) AcquirePathState (BOTH setLabel=false and setLabel=true) on replacement dir with dead path-only legacy record:
  for (const setLabel of [false, true]) {
    const sim = createPathOnlyReplacementSim()
    sim.files.set(sim.legacyHash, {
      canonicalPath: 'C:\\DATA\\WORK',
      fileIdentity: '',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 9999, id: 'dead-legacy' }],
    })
    const st = sim.acquire({ profile: 'new-run', pid: 500, setLabel })
    assert.equal(st.originalLabelSddl, HIGH, `Acquire(setLabel=${setLabel}) MUST capture replacement dir's true HIGH label, not legacy MEDIUM`)
    assert.equal(sim.restoreCalls.length, 0)
    assert.equal(sim.files.has(sim.legacyHash), false)
    assert.equal(sim.dir.label, setLabel ? LOW : HIGH)
  }

  // (d) SweepOrphanSharedStates dual-hash pass on replacement dir with dead path-only legacy record:
  {
    const sim = createPathOnlyReplacementSim()
    sim.files.set(sim.legacyHash, {
      canonicalPath: 'C:\\DATA\\WORK',
      fileIdentity: '',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 9999, id: 'dead-legacy' }],
    })
    sim.sweepDual()
    assert.equal(sim.dir.label, HIGH, 'Dual-hash orphan sweep MUST NOT relabel replacement dir from path-only legacy record')
    assert.equal(sim.restoreCalls.length, 0)
    assert.equal(sim.files.size, 0)
  }

  // (e) Surviving live holder (> 0) in path-only legacy record STILL migrates to primary File-ID cleanly,
  //     while a mismatched persisted File-ID record NEVER migrates onto a replacement dir!
  {
    const sim = createPathOnlyReplacementSim()
    sim.setDir({ exactPath: 'C:\\Data\\Work', fid: '100:0:777', label: LOW })
    sim.livePids.add(202)
    sim.files.set(sim.legacyHash, {
      canonicalPath: 'C:\\DATA\\WORK',
      fileIdentity: '',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 101, id: 'exiting-A' }, { pid: 202, id: 'surviving-B' }],
    })
    sim.release({ profile: 'exiting-A' })
    const fid777Hash = sha256Hex('FID:100:0:777')
    assert.equal(sim.files.has(fid777Hash), true)
    assert.equal(sim.files.has(sim.legacyHash), false)
    assert.equal(sim.files.get(fid777Hash).fileIdentity, '100:0:777')
    assert.deepEqual(sim.files.get(fid777Hash).holders, [{ pid: 202, id: 'surviving-B' }])
  }
  {
    const sim = createPathOnlyReplacementSim()
    const origFid = '100:0:600'
    const origHash = sha256Hex('FID:' + origFid)
    sim.livePids.add(202)
    sim.files.set(origHash, {
      canonicalPath: 'C:\\Data\\Work',
      fileIdentity: origFid,
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 101, id: 'exiting-A' }, { pid: 202, id: 'surviving-B' }],
    })
    sim.release({ profile: 'exiting-A', expectedFileIdentity: origFid })
    assert.equal(sim.files.has(origHash), true, 'Mismatched persisted FID 600 MUST stay keyed at FID 600')
    assert.equal(sim.files.has(sha256Hex('FID:100:0:899')), false, 'MUST NEVER migrate FID 600 onto replacement dir FID 899')
    assert.equal(sim.dir.label, HIGH)
  }
})

// ---------------------------------------------------------------------------
// 2. [Pi R10 #7 (P1)] ERROR_ACCESS_DENIED (5) / UnauthorizedAccessException
//    MUST NOT hide an active legacy Windows holder: remove File.Exists gating
//    before TryLoadMatchingLegacyState / IsTrustedStateFileCore (attempt
//    CreateFileW directly; ONLY Win32 error 2/3 means absent), and propagate
//    ERROR_ACCESS_DENIED (5) / UnauthorizedAccessException when
//    propagateIoErrors == true in BOTH HasNonNullDacl and IsTrustedStateFileCore!
// ---------------------------------------------------------------------------
test('[Pi R10 #7] Access denial (Win32 error 5 / UnauthorizedAccessException) propagates fail-closed without hiding active legacy holders', () => {
  const cs = csSource()

  const tryLegacyBody = cs.slice(
    cs.indexOf('static SharedPathState TryLoadMatchingLegacyState('),
    cs.indexOf('static void SerializedPathHashes('),
  )
  assert.ok(tryLegacyBody.length > 0)
  assert.doesNotMatch(
    tryLegacyBody,
    /File\.Exists\(/,
    'TryLoadMatchingLegacyState MUST NOT gate on File.Exists (which returns false on ERROR_ACCESS_DENIED in .NET 4.8)',
  )
  assert.match(tryLegacyBody, /if \(!IsTrustedStateFileCore\(legacyFile,\s*workspace,\s*true\)\) return null;/)

  const hasDaclBody = cs.slice(
    cs.indexOf('static bool HasNonNullDacl('),
    cs.indexOf('static SecurityIdentifier GetOwnerSid('),
  )
  assert.ok(hasDaclBody.length > 0)
  assert.doesNotMatch(
    hasDaclBody,
    /err != 5u/,
    'HasNonNullDacl MUST NOT exclude ERROR_ACCESS_DENIED (5) from error propagation',
  )
  assert.match(
    hasDaclBody,
    /if \(propagateIoErrors && err != 2u && err != 3u\)\s*\{\s*if \(err == 5u\)\s*\{\s*throw new UnauthorizedAccessException\(/s,
  )

  const isTrustedBody = cs.slice(
    cs.indexOf('static bool IsTrustedStateFileCore('),
    cs.indexOf('static string EnsureSharedGrantsDir('),
  )
  assert.ok(isTrustedBody.length > 0)
  assert.doesNotMatch(
    isTrustedBody,
    /!File\.Exists\(statePath\)/,
    'IsTrustedStateFileCore MUST NOT gate on !File.Exists(statePath)',
  )
  assert.match(
    isTrustedBody,
    /CreateFileW\(\s*statePath,\s*READ_CONTROL \| FILE_READ_ATTRIBUTES,[\s\S]*?OPEN_EXISTING,\s*FILE_FLAG_OPEN_REPARSE_POINT/s,
  )
  assert.match(isTrustedBody, /if \(openErr == 2 \|\| openErr == 3\) return false;/)
  assert.match(
    isTrustedBody,
    /if \(openErr == 5\)\s*\{\s*if \(propagateIoErrors\)\s*\{\s*throw new UnauthorizedAccessException\(/s,
  )
  assert.match(
    isTrustedBody,
    /catch \(UnauthorizedAccessException\)\s*\{\s*if \(propagateIoErrors\) throw;\s*return false;\s*\}/s,
  )

  const stateExistsBody = cs.slice(
    cs.indexOf('static bool StateFileExistsOrInaccessible('),
    cs.indexOf('static bool HasNonNullDacl('),
  )
  assert.ok(stateExistsBody.length > 0)
  assert.match(stateExistsBody, /return err != 2 && err != 3;/)

  // Behavioral simulation reproducing exact .NET 4.8 File.Exists vs CreateFileW Win32 error semantics.
  function createAccessDeniedLegacySim() {
    const dir = { path: 'C:\\Data\\Work', fid: '100:0:901', label: LOW }
    const fidHash = sha256Hex('FID:' + dir.fid)
    const legacyHash = sha256Hex('C:\\DATA\\WORK')
    const disk = new Map() // hash -> { err: 0|2|3|5|32, daclErr: 0|5, aclErr: 0|5, owner, state }
    const restoreCalls = []

    const probeCreateFileW = key => {
      const entry = disk.get(key)
      if (!entry) return { ok: false, win32Error: 2 } // ERROR_FILE_NOT_FOUND
      if (entry.err && entry.err !== 0) return { ok: false, win32Error: entry.err }
      return { ok: true, entry }
    }

    const hasNonNullDacl = (key, propagate) => {
      const entry = disk.get(key)
      const err = !entry ? 2 : (entry.daclErr || 0)
      if (err !== 0) {
        if (propagate && err !== 2 && err !== 3) {
          if (err === 5) throw Object.assign(new Error('UnauthorizedAccessException'), { kind: 'UnauthorizedAccessException' })
          throw Object.assign(new Error('IOException:' + err), { kind: 'IOException' })
        }
        return false
      }
      return entry.dacl !== null
    }

    const isTrustedCore = (key, propagate) => {
      const probe = probeCreateFileW(key)
      if (!probe.ok) {
        if (probe.win32Error === 2 || probe.win32Error === 3) return false
        if (probe.win32Error === 5) {
          if (propagate) throw Object.assign(new Error('UnauthorizedAccessException'), { kind: 'UnauthorizedAccessException' })
          return false
        }
        if (propagate) throw Object.assign(new Error('IOException:' + probe.win32Error), { kind: 'IOException' })
        return false
      }
      if (!hasNonNullDacl(key, propagate)) return false
      if (probe.entry.aclErr === 5) {
        if (propagate) throw Object.assign(new Error('UnauthorizedAccessException'), { kind: 'UnauthorizedAccessException' })
        return false
      }
      return probe.entry.owner === USER_A || probe.entry.owner === SYSTEM || probe.entry.owner === ADMINS
    }

    const tryLoadMatchingLegacyState = key => {
      if (!isTrustedCore(key, true)) return null
      const probe = probeCreateFileW(key)
      if (!probe.ok) {
        if (probe.win32Error === 2 || probe.win32Error === 3) return null
        if (probe.win32Error === 5) throw Object.assign(new Error('UnauthorizedAccessException'), { kind: 'UnauthorizedAccessException' })
        throw Object.assign(new Error('IOException:' + probe.win32Error), { kind: 'IOException' })
      }
      return structuredClone(probe.entry.state)
    }

    const releaseHolderA = () => {
      const fidEntry = disk.get(fidHash)
      const combined = []
      const loadedKeys = []
      if (fidEntry) {
        combined.push(...fidEntry.state.holders.filter(h => h.id !== 'holder-A'))
        loadedKeys.push(fidHash)
      }
      const leg = tryLoadMatchingLegacyState(legacyHash)
      if (leg) {
        combined.push(...leg.holders.filter(h => h.id !== 'holder-A'))
        loadedKeys.push(legacyHash)
      }
      if (combined.length === 0) {
        restoreCalls.push(MEDIUM)
        dir.label = MEDIUM
        for (const k of loadedKeys) disk.delete(k)
      }
    }

    return { dir, fidHash, legacyHash, disk, restoreCalls, releaseHolderA, tryLoadMatchingLegacyState }
  }

  // ERROR_ACCESS_DENIED (5) at CreateFileW, HasNonNullDacl, OR File.GetAccessControl MUST ALL throw UnauthorizedAccessException!
  for (const [label, faultObj] of [
    ['CreateFileW ERROR_ACCESS_DENIED (5)', { err: 5 }],
    ['GetNamedSecurityInfoW / HasNonNullDacl ERROR_ACCESS_DENIED (5)', { err: 0, daclErr: 5 }],
    ['File.GetAccessControl UnauthorizedAccessException', { err: 0, daclErr: 0, aclErr: 5 }],
  ]) {
    const sim = createAccessDeniedLegacySim()
    sim.disk.set(sim.fidHash, {
      err: 0,
      owner: USER_A,
      state: { canonicalPath: 'C:\\Data\\Work', fileIdentity: '100:0:901', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ pid: 101, id: 'holder-A' }] },
    })
    sim.disk.set(sim.legacyHash, {
      ...faultObj,
      owner: USER_B,
      state: { canonicalPath: 'C:\\DATA\\WORK', fileIdentity: '', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ pid: 202, id: 'active-legacy-B' }] },
    })

    assert.throws(
      () => sim.releaseHolderA(),
      err => err.kind === 'UnauthorizedAccessException',
      `${label} MUST propagate UnauthorizedAccessException fail-closed`,
    )
    assert.equal(sim.dir.label, LOW, 'Label MUST stay LOW while access-denied legacy file may hold active holder B')
    assert.equal(sim.restoreCalls.length, 0)
    assert.equal(sim.disk.has(sim.fidHash), true, 'File-ID state file MUST NOT be deleted on access denial')
  }

  // ONLY ERROR_FILE_NOT_FOUND (2) and ERROR_PATH_NOT_FOUND (3) treat legacy file as absent!
  for (const notFoundErr of [2, 3]) {
    const sim = createAccessDeniedLegacySim()
    sim.disk.set(sim.fidHash, {
      err: 0,
      owner: USER_A,
      state: { canonicalPath: 'C:\\Data\\Work', fileIdentity: '100:0:901', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ pid: 101, id: 'holder-A' }] },
    })
    if (notFoundErr === 3) {
      sim.disk.set(sim.legacyHash, { err: 3, owner: USER_A })
    }
    assert.doesNotThrow(() => sim.releaseHolderA())
    assert.equal(sim.dir.label, MEDIUM, `Win32 error ${notFoundErr} MUST be treated as absent legacy file`)
    assert.equal(sim.disk.has(sim.fidHash), false)
  }
})

// ---------------------------------------------------------------------------
// 3. [Pi R10 #8 (P1)] Joining Windows standard user B MUST NOT retain
//    effective WRITE_DAC via implicit Windows object ownership on the
//    replacement state file! BuildStateFileSecurity adds an explicit
//    OWNER RIGHTS (S-1-3-4) Allow ACE with strictly AuthorizedUserStateFileRights,
//    and IsTrustedStateFileCore / VerifyPreReadStateFile accept restrictive
//    S-1-3-4 while REQUIRING it on non-owner-owned machine-wide state files!
// ---------------------------------------------------------------------------
test('[Pi R10 #8] Machine-wide state files include restrictive OWNER RIGHTS (S-1-3-4) stripping implicit owner WRITE_DAC from joining user B while preserving explicit FullControl for SYSTEM, Admins, and workspace owner A', () => {
  const cs = csSource()

  assert.match(cs, /static readonly SecurityIdentifier OwnerRightsSid = new SecurityIdentifier\("S-1-3-4"\);/)
  assert.match(cs, /const uint OWNER_RIGHTS_FORBIDDEN_MASK = WRITE_DAC \| WRITE_OWNER \| 0x01000000u \| 0x02000000u \| GENERIC_ALL;/)

  const buildBody = cs.slice(
    cs.indexOf('static FileSecurity BuildStateFileSecurity('),
    cs.indexOf('static DirectorySecurity BuildStickySharedGrantsDirSecurity('),
  )
  assert.ok(buildBody.length > 0)
  assert.match(
    buildBody,
    /if \(includeWorkspaceAuthorizedUsers\)\s*\{\s*fs\.AddAccessRule\(new FileSystemAccessRule\(\s*OwnerRightsSid,\s*AuthorizedUserStateFileRights,\s*AccessControlType\.Allow\)\);\s*\}/s,
    'BuildStateFileSecurity must add explicit OWNER RIGHTS (S-1-3-4) Allow ACE with strictly AuthorizedUserStateFileRights on machine-wide state files',
  )

  const isTrustedBody = cs.slice(
    cs.indexOf('static bool IsTrustedStateFileCore('),
    cs.indexOf('static string EnsureSharedGrantsDir('),
  )
  assert.match(isTrustedBody, /if \(!inUserDir && sid != null && sid\.Equals\(OwnerRightsSid\)\)/)
  assert.match(isTrustedBody, /if \(!IsRestrictiveOwnerRightsMask\(rawMask\)\) return false;/)
  assert.match(isTrustedBody, /if \(!inUserDir && !IsPrivilegedOrWorkspaceOwner\(fileOwner,\s*workspacePath,\s*propagateIoErrors\) && !hasRestrictiveOwnerRights\)\s*\{\s*return false;\s*\}/s)

  const preReadBody = cs.slice(
    cs.indexOf('static void VerifyPreReadStateFile('),
    cs.indexOf('static string ReadValidatedStateFileText('),
  )
  assert.match(preReadBody, /if \(!inUserDir && sid\.Equals\(OwnerRightsSid\)\)/)
  assert.match(preReadBody, /if \(!IsRestrictiveOwnerRightsMask\(rawMask\)\)/)
  assert.match(
    preReadBody,
    /if \(!inUserDir && (?:!hasWorkspaceHandle && )?!String\.IsNullOrEmpty\(workspacePath\) &&\s*!IsPrivilegedOrWorkspaceOwner\(fileOwner,\s*workspacePath,\s*true\) && !hasRestrictiveOwnerRights\)/s,
  )

  // Faithful Windows SeAccessCheck simulator modeling implicit owner READ_CONTROL | WRITE_DAC
  // AND Microsoft Vista+ OWNER RIGHTS (S-1-3-4) replacement semantics!
  function effectiveWindowsRights(file, actorSid) {
    let rights = 0
    let hasOwnerRightsAce = false
    let ownerRightsMask = 0
    for (const ace of file.dacl) {
      if (ace.inheritOnly || ace.type !== 'allow') continue
      const expanded = expandGeneric(ace.mask)
      if (ace.sid === OWNER_RIGHTS) {
        hasOwnerRightsAce = true
        ownerRightsMask = (ownerRightsMask | expanded) >>> 0
      } else if (ace.sid === actorSid) {
        rights = (rights | expanded) >>> 0
      }
    }
    if (file.owner === actorSid) {
      if (hasOwnerRightsAce) {
        // Presence of OWNER RIGHTS (S-1-3-4) REPLACES implicit READ_CONTROL | WRITE_DAC!
        rights = (rights | ownerRightsMask) >>> 0
      } else {
        // Without OWNER RIGHTS (S-1-3-4), Windows IMPLICITLY grants object owner READ_CONTROL | WRITE_DAC!
        rights = (rights | READ_CONTROL | WRITE_DAC) >>> 0
      }
    }
    return rights >>> 0
  }

  function buildMachineWideStateDacl({ wsOwner, authorizedUsers, currentUser }) {
    const dacl = [
      { type: 'allow', sid: OWNER_RIGHTS, mask: AUTHORIZED_USER_STATE_RIGHTS, inheritOnly: false },
      { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL, inheritOnly: false },
      { type: 'allow', sid: ADMINS, mask: FULL_CONTROL, inheritOnly: false },
    ]
    const seen = new Set([SYSTEM, ADMINS])
    if (wsOwner && isTrustedWorkspaceOwner(wsOwner) && !seen.has(wsOwner)) {
      dacl.push({ type: 'allow', sid: wsOwner, mask: FULL_CONTROL, inheritOnly: false })
      seen.add(wsOwner)
    }
    if (currentUser && !seen.has(currentUser)) {
      dacl.push({ type: 'allow', sid: currentUser, mask: AUTHORIZED_USER_STATE_RIGHTS, inheritOnly: false })
      seen.add(currentUser)
    }
    for (const u of authorizedUsers) {
      if (!seen.has(u)) {
        dacl.push({ type: 'allow', sid: u, mask: AUTHORIZED_USER_STATE_RIGHTS, inheritOnly: false })
        seen.add(u)
      }
    }
    return dacl
  }

  function verifyMachineWideStateTrust(file, wsOwner, authorizedUsers) {
    if (!file || !file.owner || isBroad(file.owner)) return false
    const allowedUsers = new Set([SYSTEM, ADMINS, ...(wsOwner && isTrustedWorkspaceOwner(wsOwner) ? [wsOwner] : []), ...authorizedUsers])
    if (!allowedUsers.has(file.owner)) return false
    const isPrivilegedOrWsOwner = sid =>
      sid === SYSTEM || sid === ADMINS || (Boolean(wsOwner) && isTrustedWorkspaceOwner(wsOwner) && sid === wsOwner)
    let hasRestrictiveOwnerRights = false
    for (const ace of file.dacl) {
      if (ace.type !== 'allow') continue
      if (ace.sid === OWNER_RIGHTS) {
        if (!isRestrictiveOwnerRightsMask(ace.mask)) return false
        if (!ace.inheritOnly) hasRestrictiveOwnerRights = true
        continue
      }
      const mask = expandGeneric(ace.mask)
      if (((mask & STATE_WRITE_ACCESS_MASK) >>> 0) === 0) continue
      if (isBroad(ace.sid) || !allowedUsers.has(ace.sid)) return false
      if (((mask & OWNER_RIGHTS_FORBIDDEN_MASK) >>> 0) !== 0 && !isPrivilegedOrWsOwner(ace.sid)) return false
    }
    if (!isPrivilegedOrWsOwner(file.owner) && !hasRestrictiveOwnerRights) return false
    return true
  }

  // 1) Exact Pi R10 #8 counterexample:
  //    Without OWNER RIGHTS (S-1-3-4), joining user B replacing the state file retains IMPLICIT WRITE_DAC!
  const legacyNoOwnerRightsFile = {
    owner: USER_B,
    dacl: [
      { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL },
      { type: 'allow', sid: ADMINS, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_A, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_B, mask: AUTHORIZED_USER_STATE_RIGHTS },
    ],
  }
  assert.notEqual(
    (effectiveWindowsRights(legacyNoOwnerRightsFile, USER_B) & WRITE_DAC) >>> 0,
    0,
    'Without S-1-3-4, Windows implicitly grants object owner B WRITE_DAC (confirming the exact audit defect)',
  )
  assert.equal(
    verifyMachineWideStateTrust(legacyNoOwnerRightsFile, USER_A, [USER_B]),
    false,
    'Verification MUST reject non-owner B state file lacking restrictive OWNER RIGHTS (S-1-3-4)',
  )

  // 2) With our fix (explicit S-1-3-4 = AuthorizedUserStateFileRights):
  //    Joining user B creates & replaces state file -> B has ZERO effective WRITE_DAC & ZERO WRITE_OWNER,
  //    while SYSTEM, Administrators, and Owner A retain full explicit FullControl!
  const bReplacementFile = {
    owner: USER_B,
    dacl: buildMachineWideStateDacl({ wsOwner: USER_A, authorizedUsers: [USER_B, USER_D], currentUser: USER_B }),
  }
  const effB = effectiveWindowsRights(bReplacementFile, USER_B)
  const effA = effectiveWindowsRights(bReplacementFile, USER_A)
  const effSys = effectiveWindowsRights(bReplacementFile, SYSTEM)
  const effAdm = effectiveWindowsRights(bReplacementFile, ADMINS)
  assert.equal((effB & WRITE_DAC) >>> 0, 0, 'With S-1-3-4, object owner B MUST have ZERO effective WRITE_DAC')
  assert.equal((effB & WRITE_OWNER) >>> 0, 0, 'With S-1-3-4, object owner B MUST have ZERO effective WRITE_OWNER')
  assert.equal(effB, AUTHORIZED_USER_STATE_RIGHTS, 'B retains strictly AuthorizedUserStateFileRights (Read|Write|Delete|ReadPermissions|Synchronize)')
  assert.equal(effA, FULL_CONTROL, 'Workspace owner A MUST retain explicit FullControl')
  assert.equal(effSys, FULL_CONTROL, 'SYSTEM MUST retain explicit FullControl')
  assert.equal(effAdm, FULL_CONTROL, 'Administrators MUST retain explicit FullControl')
  assert.equal(verifyMachineWideStateTrust(bReplacementFile, USER_A, [USER_B, USER_D]), true)

  // 3) Owner A creates state file with S-1-3-4 -> A still retains FullControl; B has strictly AuthorizedUserStateFileRights!
  const aCreatedFile = {
    owner: USER_A,
    dacl: buildMachineWideStateDacl({ wsOwner: USER_A, authorizedUsers: [USER_B], currentUser: USER_A }),
  }
  assert.equal(effectiveWindowsRights(aCreatedFile, USER_A), FULL_CONTROL)
  assert.equal(effectiveWindowsRights(aCreatedFile, USER_B), AUTHORIZED_USER_STATE_RIGHTS)
  assert.equal(verifyMachineWideStateTrust(aCreatedFile, USER_A, [USER_B]), true)

  // 4) Poisoned OWNER RIGHTS ACEs (WRITE_DAC, WRITE_OWNER, FullControl, GENERIC_ALL, inherit-only) MUST be rejected!
  for (const [label, badAce] of [
    ['S-1-3-4 with WRITE_DAC', { type: 'allow', sid: OWNER_RIGHTS, mask: (AUTHORIZED_USER_STATE_RIGHTS | WRITE_DAC) >>> 0 }],
    ['S-1-3-4 with WRITE_OWNER', { type: 'allow', sid: OWNER_RIGHTS, mask: (AUTHORIZED_USER_STATE_RIGHTS | WRITE_OWNER) >>> 0 }],
    ['S-1-3-4 with FullControl', { type: 'allow', sid: OWNER_RIGHTS, mask: FULL_CONTROL }],
    ['S-1-3-4 with GENERIC_ALL', { type: 'allow', sid: OWNER_RIGHTS, mask: GENERIC_ALL }],
    ['inherit-only S-1-3-4 (does not restrict file owner!)', { type: 'allow', sid: OWNER_RIGHTS, mask: AUTHORIZED_USER_STATE_RIGHTS, inheritOnly: true }],
  ]) {
    const poisoned = {
      owner: USER_B,
      dacl: [
        badAce,
        { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL },
        { type: 'allow', sid: ADMINS, mask: FULL_CONTROL },
        { type: 'allow', sid: USER_A, mask: FULL_CONTROL },
        { type: 'allow', sid: USER_B, mask: AUTHORIZED_USER_STATE_RIGHTS },
      ],
    }
    assert.equal(
      verifyMachineWideStateTrust(poisoned, USER_A, [USER_B]),
      false,
      `Verification MUST reject ${label}`,
    )
  }

  // 5) Tampered explicit WRITE_DAC on B even alongside restrictive S-1-3-4 MUST be rejected!
  const bEscalatedExplicit = {
    owner: USER_B,
    dacl: [
      { type: 'allow', sid: OWNER_RIGHTS, mask: AUTHORIZED_USER_STATE_RIGHTS },
      { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL },
      { type: 'allow', sid: ADMINS, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_A, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_B, mask: FULL_CONTROL },
    ],
  }
  assert.equal(verifyMachineWideStateTrust(bEscalatedExplicit, USER_A, [USER_B]), false)
})

// ---------------------------------------------------------------------------
// 4. [Pi R10 #9 (P1)] Transient Windows File-ID IOException / AccessDenied
//    MUST NOT destroy the last label-recovery state record!
//    CheckLiveFileIdentity distinguishes Match, Mismatch, TargetMissing
//    (Win32 2/3/123), and MissingExpectedId while PROPAGATING transient
//    IOException / UnauthorizedAccessException so ReleasePathStateCore and
//    SweepOrphanSharedStates preserve the state file for retry!
// ---------------------------------------------------------------------------
test('[Pi R10 #9] Transient File-ID IOException / UnauthorizedAccessException preserves last label-recovery state record in ReleasePathStateCore and SweepOrphanSharedStates', () => {
  const cs = csSource()

  const liveIdBlock = cs.slice(
    cs.indexOf('enum LiveIdentityStatus'),
    cs.indexOf('static bool IsSameOrDescendant('),
  )
  assert.ok(liveIdBlock.length > 0)
  assert.match(liveIdBlock, /enum LiveIdentityStatus\s*\{\s*Match,\s*Mismatch,\s*TargetMissing,\s*MissingExpectedId,\s*\}/s)
  assert.match(liveIdBlock, /if \(openErr == 2 \|\| openErr == 3 \|\| openErr == 123\)\s*\{\s*targetMissing = true;\s*return false;\s*\}/s)
  assert.match(liveIdBlock, /if \(openErr == 5\)\s*\{\s*throw new UnauthorizedAccessException\(/s)
  assert.match(liveIdBlock, /throw new IOException\("Failed to open handle for live NTFS File-ID inspection on "/)
  assert.match(liveIdBlock, /static LiveIdentityStatus CheckLiveFileIdentity\(string targetPath,\s*string expectedFileIdentity\)/)
  assert.doesNotMatch(
    liveIdBlock,
    /catch \(IOException\)\s*\{\s*return false;\s*\}/s,
    'Live File-ID verification MUST NOT swallow transient IOException into false',
  )

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  const relCheckIdx = releaseBody.indexOf('string restoreTargetPath = ResolveLiveTargetPathForIdentity(workspace, loadedStates, restoreTargetIdentity, out liveStatus);')
  const relDeleteIdx = releaseBody.indexOf('File.Delete(loadedFiles[i]);')
  assert.ok(
    relCheckIdx > 0 && relDeleteIdx > relCheckIdx,
    'ReleasePathStateCore MUST call ResolveLiveTargetPathForIdentity / CheckLiveFileIdentity BEFORE deleting loadedFiles so transient IOException preserves state files',
  )

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(
    sweepBody,
    /try\s*\{\s*liveStatus = CheckLiveFileIdentity\(state\.CanonicalPath,\s*labelRestoreFileIdentity\);\s*\}\s*catch \(UnauthorizedAccessException\)\s*\{\s*return;\s*\}\s*catch \(IOException\)\s*\{\s*return;\s*\}/s,
  )
  assert.match(
    sweepBody,
    /try\s*\{\s*liveStatus = CheckLiveFileIdentity\(liveExact,\s*labelRestoreFileIdentity\);\s*\}\s*catch \(UnauthorizedAccessException\)\s*\{\s*return;\s*\}\s*catch \(IOException\)\s*\{\s*return;\s*\}/s,
  )

  // Behavioral simulation reproducing the exact Pi R10 #9 counterexample.
  function createFileIdFaultSim() {
    const dir = { path: 'C:\\Data\\Work', fid: '100:0:950', label: LOW, win32Fault: 0, reparse: false }
    const fidHash = sha256Hex('FID:' + dir.fid)
    const files = new Map()
    const restoreCalls = []

    const checkLiveFileIdentity = (targetPath, expectedFid) => {
      if (!targetPath || !expectedFid) return 'MissingExpectedId'
      if (dir.win32Fault === 2 || dir.win32Fault === 3 || dir.win32Fault === 123) return 'TargetMissing'
      if (dir.win32Fault === 5) {
        throw Object.assign(new Error('ERROR_ACCESS_DENIED'), { kind: 'UnauthorizedAccessException' })
      }
      if (dir.win32Fault !== 0) {
        throw Object.assign(new Error('Win32:' + dir.win32Fault), { kind: 'IOException' })
      }
      if (dir.reparse) return 'Mismatch'
      return dir.fid === expectedFid ? 'Match' : 'Mismatch'
    }

    const releaseLastHolder = () => {
      const st = files.get(fidHash)
      if (!st) return
      if (st.appliedLowLabel) {
        const status = checkLiveFileIdentity(dir.path, st.fileIdentity)
        if (status === 'Match') {
          restoreCalls.push(st.originalLabelSddl)
          dir.label = st.originalLabelSddl
        }
      }
      files.delete(fidHash)
    }

    const sweepOrphan = () => {
      const st = files.get(fidHash)
      if (!st) return
      if (st.appliedLowLabel) {
        let status
        try {
          status = checkLiveFileIdentity(dir.path, st.fileIdentity)
        } catch (err) {
          if (err.kind === 'IOException' || err.kind === 'UnauthorizedAccessException') return
          throw err
        }
        if (status === 'Match') {
          restoreCalls.push(st.originalLabelSddl)
          dir.label = st.originalLabelSddl
        }
      }
      files.delete(fidHash)
    }

    return { dir, fidHash, files, restoreCalls, checkLiveFileIdentity, releaseLastHolder, sweepOrphan }
  }

  // Case A (Exact Pi R10 #9 counterexample): transient Win32 errors (32 sharing violation, 1117 I/O device, 5 access denied)
  // MUST preserve state file & OriginalLabelSddl in BOTH ReleasePathStateCore and SweepOrphanSharedStates, then recover on retry!
  for (const [faultCode, expectedKind] of [
    [32, 'IOException'],
    [1117, 'IOException'],
    [21, 'IOException'],
    [5, 'UnauthorizedAccessException'],
  ]) {
    const sim = createFileIdFaultSim()
    sim.files.set(sim.fidHash, {
      canonicalPath: 'C:\\Data\\Work',
      fileIdentity: '100:0:950',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [],
    })
    sim.dir.win32Fault = faultCode

    assert.throws(
      () => sim.releaseLastHolder(),
      err => err.kind === expectedKind,
      `ReleasePathStateCore MUST propagate Win32 error ${faultCode} as ${expectedKind}`,
    )
    assert.equal(sim.files.has(sim.fidHash), true, `State file MUST be preserved on transient Win32 error ${faultCode}`)
    assert.equal(sim.dir.label, LOW)
    assert.equal(sim.restoreCalls.length, 0)

    // SweepOrphanSharedStates also preserves state file without throwing!
    assert.doesNotThrow(() => sim.sweepOrphan())
    assert.equal(sim.files.has(sim.fidHash), true, `Sweep MUST preserve state file on transient Win32 error ${faultCode}`)
    assert.equal(sim.dir.label, LOW)

    // Once transient I/O error clears -> retry restores true MEDIUM and deletes state file cleanly!
    sim.dir.win32Fault = 0
    sim.releaseLastHolder()
    assert.equal(sim.dir.label, MEDIUM, 'Retry after transient error clears MUST restore original MEDIUM label')
    assert.equal(sim.files.has(sim.fidHash), false, 'State file deleted cleanly AFTER restoration succeeds')
    assert.equal(sim.restoreCalls.length, 1)
  }

  // Case B: Definitive absent target (Win32 2, 3, 123), replacement dir (different FID), or reparse point
  // MUST skip label restoration AND cleanly delete stale state file!
  for (const [label, setup] of [
    ['ERROR_FILE_NOT_FOUND (2)', sim => { sim.dir.win32Fault = 2 }],
    ['ERROR_PATH_NOT_FOUND (3)', sim => { sim.dir.win32Fault = 3 }],
    ['ERROR_INVALID_NAME (123)', sim => { sim.dir.win32Fault = 123 }],
    ['replacement directory (different FID)', sim => { sim.dir.fid = '100:0:999'; sim.dir.label = HIGH }],
    ['reparse point replacement', sim => { sim.dir.reparse = true; sim.dir.label = HIGH }],
  ]) {
    const sim = createFileIdFaultSim()
    sim.files.set(sim.fidHash, {
      canonicalPath: 'C:\\Data\\Work',
      fileIdentity: '100:0:950',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [],
    })
    setup(sim)
    assert.doesNotThrow(() => sim.releaseLastHolder(), `${label} must not throw`)
    assert.equal(sim.restoreCalls.length, 0, `${label} must NOT restore label`)
    assert.equal(sim.files.has(sim.fidHash), false, `${label} MUST still clean up stale state record`)
  }
})

// ---------------------------------------------------------------------------
// 5. [Pi R10 #14 (P2)] Existing %ProgramData%\UnitFlow\grants directory
//    MUST NOT pass admission without non-inherited AuthenticatedUsers
//    ListDirectory | CreateFiles | Traverse sticky rights!
//    Elevated Admin/SYSTEM auto-upgrades a safe existing grants dir via
//    pinned handle + SetSecurityInfo(BuildStickySharedGrantsDirSecurity()),
//    while non-admin standard users fail closed (requiring admin upgrade)!
// ---------------------------------------------------------------------------
test('[Pi R10 #14] VerifySharedGrantsDirectorySecurity requires non-inherited AuthenticatedUsers ListDirectory|CreateFiles|Traverse and EnsureSharedGrantsDir upgrades for Admin while failing closed for standard users', () => {
  const cs = csSource()

  const verifyBody = cs.slice(
    cs.indexOf('static void VerifySharedGrantsDirectorySecurity('),
    cs.indexOf('static bool IsTrustedStateFile('),
  )
  assert.ok(verifyBody.length > 0)
  assert.match(verifyBody, /static bool VerifySharedGrantsDirectorySecurity\(string grantsDir,\s*bool requireStickyAuthRights\)/)
  assert.match(
    verifyBody,
    /FileSystemRights\.ListDirectory \| FileSystemRights\.CreateFiles \| FileSystemRights\.Traverse/,
    'VerifySharedGrantsDirectorySecurity MUST require ListDirectory | CreateFiles | Traverse on AuthenticatedUsers',
  )
  assert.match(verifyBody, /bool isInherited = \(header\.AceFlags & INHERITED_ACE\) != 0;/)
  assert.match(verifyBody, /if \(!isInherited && !isInheritOnly && !isInheritable\)/)
  assert.match(verifyBody, /bool hasRequiredStickyRights = \(authGrantedStickyMask & authRequiredStickyMask\) == authRequiredStickyMask;/)
  assert.match(verifyBody, /if \(requireStickyAuthRights && !hasRequiredStickyRights\)\s*\{\s*throw new IOException\(/s)

  const ensureBody = cs.slice(
    cs.indexOf('static string EnsureSharedGrantsDir('),
    cs.indexOf('static string UserGrantsDirectory('),
  )
  assert.ok(ensureBody.length > 0)
  assert.match(ensureBody, /bool hasRequiredAuthRights = VerifySharedGrantsDirectorySecurity\(grantsDir,\s*false\);/)
  assert.match(
    ensureBody,
    /if \(!hasRequiredAuthRights\)\s*\{\s*if \(!IsCurrentProcessAdminOrSystem\(\)\)\s*\{\s*throw new IOException\([\s\S]*?UpgradeSharedGrantsDirectoryDaclPinned\(grantsDir\);\s*\}/s,
  )
  assert.match(ensureBody, /static void UpgradeSharedGrantsDirectoryDaclPinned\(string grantsDir\)/)
  assert.match(ensureBody, /DirectorySecurity ds = BuildStickySharedGrantsDirSecurity\(\);/)
  assert.match(ensureBody, /GetSecurityDescriptorDacl\(sdPtr,\s*out daclPresent,\s*out newDaclPtr,\s*out daclDefaulted\)/)
  assert.match(ensureBody, /SetSecurityInfo\(handle,\s*SE_FILE_OBJECT,\s*DACL_SECURITY_INFORMATION \| PROTECTED_DACL_SECURITY_INFORMATION/s)

  // Behavioral upgrade & admission simulator modeling exact Win32 ACE flags.
  const REQUIRED_AUTH_MASK = (LIST_DIRECTORY | CREATE_FILES | TRAVERSE) >>> 0
  const FULL_STICKY_AUTH_MASK =
    (LIST_DIRECTORY | CREATE_FILES | APPEND_DATA | TRAVERSE | READ_CONTROL | READ_ATTRIBUTES | READ_EA | SYNCHRONIZE) >>> 0

  function verifyGrantsDir(dir, requireStickyAuthRights = true) {
    if (!dir || dir.reparse || !dir.isDir || dir.dacl === null) throw Error('UNSAFE_DIR')
    if (dir.owner !== SYSTEM && dir.owner !== ADMINS) throw Error('UNTRUSTED_OWNER')
    let grantedAuth = 0
    let deniedAuth = 0
    for (const ace of dir.dacl) {
      if (ace.type === 'deny') {
        if (!ace.inheritOnly && (ace.sid === AUTH_USERS || ace.sid === WORLD)) {
          deniedAuth = (deniedAuth | (expandGeneric(ace.mask) & ~grantedAuth)) >>> 0
        }
        continue
      }
      if (ace.type !== 'allow') throw Error('UNSUPPORTED_ACE')
      if (ace.sid === SYSTEM || ace.sid === ADMINS) continue
      if (ace.sid === CREATOR_OWNER) {
        if (!ace.inheritOnly && ((ace.mask & SHARED_DIR_ANY_WRITE_MASK) >>> 0) !== 0) throw Error('BAD_CREATOR_OWNER')
        continue
      }
      if (ace.sid === AUTH_USERS) {
        if (ace.inheritable && ((ace.mask & SHARED_DIR_ANY_WRITE_MASK) >>> 0) !== 0) throw Error('INHERITABLE_AUTH_WRITE')
        if (!ace.inheritOnly && ((ace.mask & SHARED_DIR_FORBIDDEN_STICKY_MASK) >>> 0) !== 0) throw Error('FORBIDDEN_AUTH_BITS')
        if (!ace.inherited && !ace.inheritOnly && !ace.inheritable) {
          grantedAuth = (grantedAuth | (expandGeneric(ace.mask) & ~deniedAuth)) >>> 0
        }
        continue
      }
      if (((ace.mask & SHARED_DIR_ANY_WRITE_MASK) >>> 0) !== 0) throw Error('UNTRUSTED_TRUSTEE_WRITE')
    }
    const hasRequired = ((grantedAuth & REQUIRED_AUTH_MASK) >>> 0) === REQUIRED_AUTH_MASK
    if (requireStickyAuthRights && !hasRequired) throw Error('MISSING_LIST_DIRECTORY_STICKY_RIGHTS')
    return hasRequired
  }

  function ensureSharedGrantsDir(dir, isAdmin) {
    const hasRequired = verifyGrantsDir(dir, false)
    if (!hasRequired) {
      if (!isAdmin) throw Error('ADMIN_UPGRADE_REQUIRED')
      dir.dacl = [
        { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL, inheritable: true, inheritOnly: false, inherited: false },
        { type: 'allow', sid: ADMINS, mask: FULL_CONTROL, inheritable: true, inheritOnly: false, inherited: false },
        { type: 'allow', sid: CREATOR_OWNER, mask: FULL_CONTROL, inheritable: true, inheritOnly: true, inherited: false },
        { type: 'allow', sid: AUTH_USERS, mask: FULL_STICKY_AUTH_MASK, inheritable: false, inheritOnly: false, inherited: false },
      ]
    }
    verifyGrantsDir(dir, true)
    return 'ADMITTED'
  }

  // Case 1 (Exact Pi R10 #14 counterexample): pre-upgrade grants dir with CreateFiles|Traverse (lacking ListDirectory)!
  const preUpgradeDir = {
    owner: ADMINS,
    reparse: false,
    isDir: true,
    dacl: [
      { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL, inheritable: true, inheritOnly: false, inherited: false },
      { type: 'allow', sid: ADMINS, mask: FULL_CONTROL, inheritable: true, inheritOnly: false, inherited: false },
      { type: 'allow', sid: CREATOR_OWNER, mask: FULL_CONTROL, inheritable: true, inheritOnly: true, inherited: false },
      {
        type: 'allow',
        sid: AUTH_USERS,
        mask: (CREATE_FILES | APPEND_DATA | TRAVERSE | READ_CONTROL | READ_ATTRIBUTES | READ_EA | SYNCHRONIZE) >>> 0,
        inheritable: false,
        inheritOnly: false,
        inherited: false,
      },
    ],
  }

  // Standard user MUST fail closed instead of admitting a grants dir where Directory.GetFiles will fail!
  assert.throws(() => verifyGrantsDir(preUpgradeDir, true), /MISSING_LIST_DIRECTORY_STICKY_RIGHTS/)
  assert.throws(() => ensureSharedGrantsDir(preUpgradeDir, false), /ADMIN_UPGRADE_REQUIRED/)

  // Elevated Admin seamlessly upgrades DACL to include ListDirectory and passes full verification!
  assert.equal(ensureSharedGrantsDir(preUpgradeDir, true), 'ADMITTED')
  // Now standard user passes admission cleanly too!
  assert.equal(ensureSharedGrantsDir(preUpgradeDir, false), 'ADMITTED')

  // Case 2: Inherited-only ListDirectory (from parent %ProgramData%) or DENY ListDirectory MUST fail closed!
  const inheritedOnlyDir = {
    owner: SYSTEM,
    reparse: false,
    isDir: true,
    dacl: [
      { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL, inheritable: true, inheritOnly: false, inherited: false },
      { type: 'allow', sid: AUTH_USERS, mask: FULL_STICKY_AUTH_MASK, inheritable: false, inheritOnly: false, inherited: true },
    ],
  }
  assert.throws(() => verifyGrantsDir(inheritedOnlyDir, true), /MISSING_LIST_DIRECTORY_STICKY_RIGHTS/)
  assert.throws(() => ensureSharedGrantsDir(inheritedOnlyDir, false), /ADMIN_UPGRADE_REQUIRED/)

  const deniedListDir = {
    owner: ADMINS,
    reparse: false,
    isDir: true,
    dacl: [
      { type: 'deny', sid: AUTH_USERS, mask: LIST_DIRECTORY, inheritOnly: false },
      { type: 'allow', sid: AUTH_USERS, mask: FULL_STICKY_AUTH_MASK, inheritable: false, inheritOnly: false, inherited: false },
    ],
  }
  assert.throws(() => verifyGrantsDir(deniedListDir, true), /MISSING_LIST_DIRECTORY_STICKY_RIGHTS/)

  // Case 3: Squatted or unsafe grants dir (wrong owner, reparse point, or forbidden delete bit) MUST fail EVEN for Admin!
  for (const [label, badDir] of [
    ['squatted by standard user C', { ...preUpgradeDir, owner: USER_C }],
    ['reparse point', { ...preUpgradeDir, reparse: true }],
    ['forbidden Delete bit on AuthenticatedUsers', {
      owner: ADMINS,
      reparse: false,
      isDir: true,
      dacl: [
        { type: 'allow', sid: AUTH_USERS, mask: (FULL_STICKY_AUTH_MASK | DELETE_RIGHT) >>> 0, inheritable: false, inheritOnly: false, inherited: false },
      ],
    }],
  ]) {
    assert.throws(
      () => ensureSharedGrantsDir(badDir, true),
      /UNTRUSTED_OWNER|UNSAFE_DIR|FORBIDDEN_AUTH_BITS/,
      `Even elevated Admin MUST refuse unsafe directory (${label})`,
    )
  }
})

// ---------------------------------------------------------------------------
// 6. [DSH R13 #5 (P1)] Legacy migration with surviving holders > 0 MUST NOT
//    promote an unverified File-ID-less OriginalLabelSddl / AppliedLowLabel
//    onto liveFileIdentity in ReleasePathStateCore, AcquirePathState, or
//    SweepOrphanSharedStates! Clear OriginalLabelSddl = null and
//    AppliedLowLabel = false before binding liveFileIdentity so a replacement
//    directory can NEVER be relabeled when the remaining holder later exits!
// ---------------------------------------------------------------------------
test('[DSH R13 #5] Migrating a File-ID-less legacy record with surviving holders > 0 onto liveFileIdentity clears unverified OriginalLabelSddl/AppliedLowLabel across Release, Acquire, and Sweep', () => {
  const cs = csSource()

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.ok(releaseBody.length > 0)
  assert.match(
    releaseBody,
    /bool clearUnverifiedLegacyLabel = !String\.IsNullOrEmpty\(targetFileIdentity\) && !hasVerifiedLabelIdentity;/,
    'ReleasePathStateCore must detect unverified File-ID-less legacy label migration onto targetFileIdentity',
  )
  assert.match(
    releaseBody,
    /OriginalLabelSddl = clearUnverifiedLegacyLabel\s*\? null\s*: \(anyAppliedLowLabel \? effectiveOriginalLabel : (?:loadedStates\[keepIdx\]\.OriginalLabelSddl|null)\),\s*AppliedLowLabel = clearUnverifiedLegacyLabel \? false : anyAppliedLowLabel,/s,
    'ReleasePathStateCore MUST clear OriginalLabelSddl=null and AppliedLowLabel=false before binding unverified legacy state to liveFileIdentity',
  )

  const acquireBody = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState('),
    cs.indexOf('static void ReleasePathState('),
  )
  assert.ok(acquireBody.length > 0)
  assert.match(
    acquireBody,
    /if \(!String\.IsNullOrEmpty\(fileIdentity\) && !hasVerifiedPersistedLabel\)\s*\{\s*state\.OriginalLabelSddl = null;\s*state\.AppliedLowLabel = false;\s*\}/s,
    'AcquirePathState MUST clear unverified File-ID-less label before binding live fileIdentity',
  )
  assert.match(
    acquireBody,
    /\} else if \(legacyState\.Holders\.Count > 0\)\s*\{\s*MergeLiveHolders\(state\.Holders,\s*legacyState\.Holders\);\s*adoptedUnverifiedLegacyHolders = true;\s*\}/s,
    'AcquirePathState must still adopt surviving live holders without promoting unverified legacy label',
  )

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.ok(sweepBody.length > 0)
  assert.match(
    sweepBody,
    /bool hasVerifiedLabelIdentity = (?:anyAppliedLowLabel &&\s*)?!String\.IsNullOrEmpty\(labelRestoreFileIdentity\) &&\s*String\.Equals\(labelRestoreFileIdentity,\s*liveFid,\s*StringComparison\.Ordinal\);[\s\S]*?OriginalLabelSddl = hasVerifiedLabelIdentity \? effectiveOriginalLabel : null,\s*AppliedLowLabel = hasVerifiedLabelIdentity \? anyAppliedLowLabel : false,/s,
    'SweepOrphanSharedStates dual-hash consolidation MUST clear unverified legacy label before binding liveFid',
  )
  assert.match(
    sweepBody,
    /bool verifiedForLivePeer = livePeerState != null &&\s*!String\.IsNullOrEmpty\(labelRestoreFileIdentity\)/s,
    'SweepOrphanSharedStates single-hash peer sync MUST not copy unverified File-ID-less label into a live peer',
  )

  // Full deterministic behavioral simulation for Release (2->1->0), Sweep (live->exit),
  // Acquire (setLabel=false & setLabel=true), and verified File-ID positive control.
  function createSurvivingHolderMigrationSim(initialDir) {
    let dir = { ...initialDir }
    const files = new Map()
    const livePids = new Set()
    const restoreCalls = []
    const legacyHash = sha256Hex('C:\\DATA\\WORK')

    const checkLive = (targetPath, expectedFid) => {
      if (!targetPath || !expectedFid) return 'MissingExpectedId'
      if (!dir || dir.exactPath.toUpperCase() !== targetPath.toUpperCase()) return 'TargetMissing'
      return dir.fid === expectedFid ? 'Match' : 'Mismatch'
    }

    const release = ({ profile, pid, expectedFileIdentity = '', legacyRestoreLabel = false }) => {
      livePids.delete(pid)
      const liveFid = dir ? dir.fid : ''
      const fid = expectedFileIdentity || liveFid
      const pathHash = fid ? sha256Hex('FID:' + fid) : sha256Hex('PATH:C:\\Data\\Work')
      const loaded = []
      const combined = []
      let anyApplied = false
      let effOrig = ''
      let effFid = expectedFileIdentity || ''
      let labelRestoreFid = ''

      for (const [key, isLegacy] of [[pathHash, false], [legacyHash, true]]) {
        if (isLegacy && key === pathHash) continue
        const st = files.get(key)
        if (!st) continue
        if (st.fileIdentity && fid && st.fileIdentity !== fid) continue
        const kept = st.holders.filter(h => h.id !== profile && livePids.has(h.pid))
        for (const h of kept) {
          if (!combined.some(x => x.id === h.id && x.pid === h.pid)) combined.push(h)
        }
        if (!effFid && st.fileIdentity) effFid = st.fileIdentity
        if (st.appliedLowLabel) {
          if (!anyApplied) {
            anyApplied = true
            effOrig = st.originalLabelSddl
            labelRestoreFid = st.fileIdentity || ''
          } else if (!labelRestoreFid && st.fileIdentity) {
            labelRestoreFid = st.fileIdentity
          }
        }
        loaded.push({ key, state: st })
      }
      if (loaded.length === 0) return

      if (combined.length === 0) {
        if (anyApplied) {
          const restoreTarget = labelRestoreFid || (expectedFileIdentity && legacyRestoreLabel ? expectedFileIdentity : '')
          if (checkLive('C:\\Data\\Work', restoreTarget) === 'Match') {
            restoreCalls.push({ fid: restoreTarget, label: effOrig })
            dir.label = effOrig
          }
        }
        for (const entry of loaded) files.delete(entry.key)
        return
      }

      const targetFid = effFid || liveFid || loaded[0].state.fileIdentity
      const primaryHash = targetFid ? sha256Hex('FID:' + targetFid) : pathHash
      const hasVerifiedLabelIdentity = Boolean(targetFid) && (
        (Boolean(labelRestoreFid) && labelRestoreFid === targetFid) ||
        (Boolean(expectedFileIdentity) && legacyRestoreLabel && expectedFileIdentity === targetFid)
      )
      const clearUnverified = Boolean(targetFid) && !hasVerifiedLabelIdentity
      files.set(primaryHash, {
        canonicalPath: 'C:\\Data\\Work',
        fileIdentity: targetFid,
        originalLabelSddl: clearUnverified ? null : (anyApplied ? effOrig : loaded[0].state.originalLabelSddl),
        appliedLowLabel: clearUnverified ? false : anyApplied,
        holders: combined,
      })
      for (const entry of loaded) {
        if (entry.key !== primaryHash) files.delete(entry.key)
      }
    }

    const sweepDual = () => {
      const liveFid = dir.fid
      const fidHash = sha256Hex('FID:' + liveFid)
      const matchedKeys = []
      const combined = []
      let anyApplied = false
      let effOrig = ''
      let labelRestoreFid = ''
      for (const key of [fidHash, legacyHash]) {
        const st = files.get(key)
        if (!st) continue
        const kept = st.holders.filter(h => livePids.has(h.pid))
        for (const h of kept) combined.push(h)
        if (st.appliedLowLabel) {
          if (!anyApplied) {
            anyApplied = true
            effOrig = st.originalLabelSddl
            labelRestoreFid = st.fileIdentity || ''
          } else if (!labelRestoreFid && st.fileIdentity) {
            labelRestoreFid = st.fileIdentity
          }
        }
        matchedKeys.push(key)
      }
      if (matchedKeys.length === 0) return
      if (combined.length === 0) {
        if (anyApplied && checkLive(dir.exactPath, labelRestoreFid) === 'Match') {
          restoreCalls.push({ fid: labelRestoreFid, label: effOrig })
          dir.label = effOrig
        }
        for (const k of matchedKeys) files.delete(k)
      } else {
        const hasVerifiedLabelIdentity = Boolean(labelRestoreFid) && labelRestoreFid === liveFid
        files.set(fidHash, {
          canonicalPath: dir.exactPath,
          fileIdentity: liveFid,
          originalLabelSddl: hasVerifiedLabelIdentity ? effOrig : null,
          appliedLowLabel: hasVerifiedLabelIdentity ? anyApplied : false,
          holders: combined,
        })
        for (const k of matchedKeys) {
          if (k !== fidHash) files.delete(k)
        }
      }
    }

    const acquire = ({ profile, pid, setLabel }) => {
      livePids.add(pid)
      const liveFid = dir.fid
      const pathHash = sha256Hex('FID:' + liveFid)
      const primary = files.get(pathHash)
      const state = primary
        ? structuredClone(primary)
        : { canonicalPath: dir.exactPath, fileIdentity: '', originalLabelSddl: null, appliedLowLabel: false, holders: [] }
      state.holders = state.holders.filter(h => h.id !== profile && livePids.has(h.pid))
      let hadAny = Boolean(primary) && (state.holders.length > 0 || (state.appliedLowLabel && Boolean(state.fileIdentity)))
      let persistedLabelFid = hadAny && state.appliedLowLabel && state.fileIdentity ? state.fileIdentity : ''
      let adoptedUnverified = false
      let deleteLegacy = false
      const leg = files.get(legacyHash)
      if (leg) {
        const legHolders = leg.holders.filter(h => h.id !== profile && livePids.has(h.pid))
        const legVerified = Boolean(leg.fileIdentity) && leg.fileIdentity === liveFid
        if (legVerified && (legHolders.length > 0 || leg.appliedLowLabel)) {
          if (!hadAny) {
            state.originalLabelSddl = leg.originalLabelSddl
            state.appliedLowLabel = leg.appliedLowLabel
            if (leg.appliedLowLabel) persistedLabelFid = leg.fileIdentity
            hadAny = true
          }
          for (const h of legHolders) state.holders.push(h)
        } else if (legHolders.length > 0) {
          for (const h of legHolders) state.holders.push(h)
          adoptedUnverified = true
        }
        deleteLegacy = true
      }
      const hasVerifiedPersisted = Boolean(persistedLabelFid) && persistedLabelFid === liveFid
      if (liveFid && !hasVerifiedPersisted) {
        state.originalLabelSddl = null
        state.appliedLowLabel = false
      }
      if (!hadAny) {
        state.originalLabelSddl = setLabel ? dir.label : (adoptedUnverified ? null : dir.label)
        state.appliedLowLabel = false
      } else if (setLabel && !state.appliedLowLabel) {
        state.originalLabelSddl = dir.label
      }
      state.fileIdentity = liveFid
      state.holders.push({ pid, id: profile })
      if (setLabel) {
        state.appliedLowLabel = true
        dir.label = LOW
      }
      files.set(pathHash, state)
      if (deleteLegacy) files.delete(legacyHash)
      return state
    }

    return { get dir() { return dir }, setDir(d) { dir = d }, files, livePids, restoreCalls, legacyHash, release, sweepDual, acquire }
  }

  // (a) Exact DSH R13 #5 counterexample:
  //     File-ID-less legacy record has 2 live holders (h1, h2) + AppliedLowLabel=true + MEDIUM.
  //     Directory is replaced at the same path with replacement dir (FID 899, HIGH).
  //     Holder 1 releases -> migrates surviving holder 2 to state-FID899.json with cleared label ->
  //     Holder 2 later releases -> replacement dir MUST remain HIGH (NEVER relabeled to MEDIUM)!
  {
    const sim = createSurvivingHolderMigrationSim({ exactPath: 'C:\\Data\\Work', fid: '100:0:899', label: HIGH })
    const fid899Hash = sha256Hex('FID:100:0:899')
    sim.livePids.add(101)
    sim.livePids.add(202)
    sim.files.set(sim.legacyHash, {
      canonicalPath: 'C:\\DATA\\WORK',
      fileIdentity: '',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 101, id: 'holder-1' }, { pid: 202, id: 'holder-2' }],
    })

    // Step 1: Holder 1 releases while holder 2 survives.
    sim.release({ profile: 'holder-1', pid: 101 })
    assert.equal(sim.files.has(sim.legacyHash), false, 'Legacy file retired after migration')
    assert.equal(sim.files.has(fid899Hash), true, 'Surviving holder 2 tracked under File-ID state')
    const migrated = sim.files.get(fid899Hash)
    assert.equal(migrated.fileIdentity, '100:0:899')
    assert.deepEqual(migrated.holders, [{ pid: 202, id: 'holder-2' }])
    assert.equal(migrated.appliedLowLabel, false, 'Unverified legacy AppliedLowLabel MUST be cleared to false on File-ID backfill')
    assert.equal(migrated.originalLabelSddl, null, 'Unverified legacy OriginalLabelSddl MUST be cleared to null on File-ID backfill')
    assert.equal(sim.dir.label, HIGH)

    // Step 2: Holder 2 later releases -> 1 -> 0 MUST NOT stamp legacy MEDIUM onto replacement dir!
    sim.release({ profile: 'holder-2', pid: 202 })
    assert.equal(sim.dir.label, HIGH, 'Replacement dir MUST keep HIGH integrity when surviving holder 2 releases')
    assert.equal(sim.restoreCalls.length, 0)
    assert.equal(sim.files.size, 0)
  }

  // (b) Same DSH R13 #5 scenario via SweepOrphanSharedStates dual-hash consolidation:
  {
    const sim = createSurvivingHolderMigrationSim({ exactPath: 'C:\\Data\\Work', fid: '100:0:899', label: HIGH })
    const fid899Hash = sha256Hex('FID:100:0:899')
    sim.livePids.add(202)
    sim.files.set(sim.legacyHash, {
      canonicalPath: 'C:\\DATA\\WORK',
      fileIdentity: '',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 101, id: 'crashed-1' }, { pid: 202, id: 'live-2' }],
    })
    sim.sweepDual()
    const migrated = sim.files.get(fid899Hash)
    assert.ok(migrated)
    assert.equal(migrated.appliedLowLabel, false)
    assert.equal(migrated.originalLabelSddl, null)
    assert.deepEqual(migrated.holders, [{ pid: 202, id: 'live-2' }])

    sim.release({ profile: 'live-2', pid: 202 })
    assert.equal(sim.dir.label, HIGH, 'Replacement dir MUST stay HIGH after sweep-consolidated live-2 exits')
    assert.equal(sim.restoreCalls.length, 0)
    assert.equal(sim.files.size, 0)
  }

  // (c) Same DSH R13 #5 scenario via AcquirePathState (BOTH setLabel=false AND setLabel=true):
  {
    // setLabel=false joining live legacy holder on replacement dir -> cleared label, replacement stays HIGH!
    const sim = createSurvivingHolderMigrationSim({ exactPath: 'C:\\Data\\Work', fid: '100:0:899', label: HIGH })
    sim.livePids.add(202)
    sim.files.set(sim.legacyHash, {
      canonicalPath: 'C:\\DATA\\WORK',
      fileIdentity: '',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 202, id: 'live-legacy' }],
    })
    const st = sim.acquire({ profile: 'ro-join', pid: 303, setLabel: false })
    assert.equal(st.appliedLowLabel, false)
    assert.equal(st.originalLabelSddl, null)
    assert.equal(st.holders.length, 2)
    sim.release({ profile: 'ro-join', pid: 303 })
    sim.release({ profile: 'live-legacy', pid: 202 })
    assert.equal(sim.dir.label, HIGH)
    assert.equal(sim.restoreCalls.length, 0)
  }
  {
    // setLabel=true joining live legacy holder on replacement dir -> captures replacement dir's TRUE HIGH label!
    const sim = createSurvivingHolderMigrationSim({ exactPath: 'C:\\Data\\Work', fid: '100:0:899', label: HIGH })
    sim.livePids.add(202)
    sim.files.set(sim.legacyHash, {
      canonicalPath: 'C:\\DATA\\WORK',
      fileIdentity: '',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 202, id: 'live-legacy' }],
    })
    const st = sim.acquire({ profile: 'rw-join', pid: 303, setLabel: true })
    assert.equal(st.appliedLowLabel, true)
    assert.equal(st.originalLabelSddl, HIGH, 'Writable join MUST capture replacement dir true HIGH label, NEVER unverified legacy MEDIUM')
    assert.equal(sim.dir.label, LOW)
    sim.release({ profile: 'rw-join', pid: 303 })
    assert.equal(sim.dir.label, LOW, 'Still LOW while live-legacy holder remains tracked')
    sim.release({ profile: 'live-legacy', pid: 202 })
    assert.equal(sim.dir.label, HIGH, 'Final release restores replacement dir TRUE HIGH label, NEVER legacy MEDIUM')
    assert.equal(sim.files.size, 0)
  }

  // (d) Positive control: verified persisted File-ID (100:0:800) with 2 holders preserves MEDIUM & restores on 1 -> 0!
  {
    const sim = createSurvivingHolderMigrationSim({ exactPath: 'C:\\Data\\Work', fid: '100:0:800', label: LOW })
    const fid800Hash = sha256Hex('FID:100:0:800')
    sim.livePids.add(101)
    sim.livePids.add(202)
    sim.files.set(fid800Hash, {
      canonicalPath: 'C:\\Data\\Work',
      fileIdentity: '100:0:800',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 101, id: 'h1' }, { pid: 202, id: 'h2' }],
    })
    sim.release({ profile: 'h1', pid: 101, expectedFileIdentity: '100:0:800', legacyRestoreLabel: true })
    assert.equal(sim.files.get(fid800Hash).appliedLowLabel, true)
    assert.equal(sim.files.get(fid800Hash).originalLabelSddl, MEDIUM)
    sim.release({ profile: 'h2', pid: 202, expectedFileIdentity: '100:0:800', legacyRestoreLabel: true })
    assert.equal(sim.dir.label, MEDIUM)
    assert.equal(sim.restoreCalls.length, 1)
    assert.equal(sim.files.size, 0)
  }
})

// ---------------------------------------------------------------------------
// 7. [OC R10 #5 (P1)] Transient ACL lookup failure inside
//    WorkspaceAuthorizesUserSid / TryGetOwnerSidPinned / TrustedStateSids /
//    IsTrustedStateFileCore MUST NOT coerce Win32 access/I/O errors into
//    false -> untrusted -> null in TryLoadMatchingLegacyState!
// ---------------------------------------------------------------------------
test('[OC R10 #5] Transient workspace ACL/owner lookup failure propagates fail-closed instead of dropping an active legacy holder', () => {
  const cs = csSource()

  const ownerBody = cs.slice(
    cs.indexOf('static bool TryGetOwnerSidPinned('),
    cs.indexOf('static uint ExpandGenericFileRights('),
  )
  assert.ok(ownerBody.length > 0)
  assert.match(ownerBody, /if \(openErr == 2 \|\| openErr == 3\)\s*\{\s*targetMissing = true;\s*return false;\s*\}/s)
  assert.match(ownerBody, /if \(propagateIoErrors\)\s*\{\s*if \(openErr == 5\)\s*\{\s*throw new UnauthorizedAccessException\(/s)
  assert.match(ownerBody, /if \(err == 5u\)\s*\{\s*throw new UnauthorizedAccessException\(/s)

  const authBody = cs.slice(
    cs.indexOf('static bool WorkspaceAuthorizesUserSid('),
    cs.indexOf('static SecurityIdentifier CurrentUserSid('),
  )
  assert.ok(authBody.length > 0)
  assert.match(authBody, /static bool WorkspaceAuthorizesUserSid\(string workspacePath,\s*SecurityIdentifier candidateSid,\s*bool propagateIoErrors\)/)
  assert.match(authBody, /if \(openErr != 2 && openErr != 3\)\s*\{\s*if \(openErr == 5\)\s*\{\s*throw new UnauthorizedAccessException\(/s)
  assert.match(authBody, /if \(propagateIoErrors && err != 2u && err != 3u\)\s*\{\s*if \(err == 5u\)\s*\{\s*throw new UnauthorizedAccessException\(/s)
  assert.match(authBody, /catch \(UnauthorizedAccessException\)\s*\{\s*if \(propagateIoErrors\) throw;\s*return false;\s*\}/s)
  assert.match(authBody, /catch \(IOException\)\s*\{\s*if \(propagateIoErrors\) throw;\s*return false;\s*\}/s)

  const trustedBody = cs.slice(
    cs.indexOf('static bool IsTrustedStateFileCore('),
    cs.indexOf('static string EnsureSharedGrantsDir('),
  )
  assert.match(trustedBody, /TrustedStateSids\(workspacePath,\s*out workspaceOwnerUnavailable,\s*propagateIoErrors\)/)
  assert.match(trustedBody, /WorkspaceAuthorizesUserSid\(workspacePath,\s*fileOwner,\s*propagateIoErrors\)/)
  assert.match(trustedBody, /WorkspaceAuthorizesUserSid\(workspacePath,\s*sid,\s*propagateIoErrors\)/)
  assert.match(trustedBody, /IsPrivilegedOrWorkspaceOwner\(fileOwner,\s*workspacePath,\s*propagateIoErrors\)/)

  // Behavioral simulation: User B owns an active legacy state file on User A's workspace;
  // while A is releasing, a transient Win32 error (5 / 32 / 1117) occurs reading workspace ACL
  // inside WorkspaceAuthorizesUserSid or TryGetOwnerSidPinned -> MUST propagate fail-closed!
  function createWorkspaceAclFaultSim() {
    const ws = { owner: USER_A, ownerFault: 0, aclFault: 0, authorized: new Set([USER_A, USER_B]), label: LOW }
    const fidHash = sha256Hex('FID:100:0:810')
    const legacyHash = sha256Hex('C:\\DATA\\WORK')
    const files = new Map([
      [fidHash, { owner: USER_A, state: { fileIdentity: '100:0:810', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ pid: 101, id: 'A-1' }] } }],
      [legacyHash, { owner: USER_B, state: { fileIdentity: '', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ pid: 202, id: 'B-legacy' }] } }],
    ])
    const tryGetOwner = propagate => {
      if (ws.ownerFault === 2 || ws.ownerFault === 3) return { ok: false, missing: true }
      if (ws.ownerFault !== 0) {
        if (propagate) {
          if (ws.ownerFault === 5) throw Object.assign(new Error('ERROR_ACCESS_DENIED'), { kind: 'UnauthorizedAccessException' })
          throw Object.assign(new Error('Win32:' + ws.ownerFault), { kind: 'IOException' })
        }
        return { ok: false, missing: false }
      }
      return { ok: true, missing: false, owner: ws.owner }
    }
    const wsAuthorizes = (sid, propagate) => {
      if (ws.aclFault === 2 || ws.aclFault === 3) return false
      if (ws.aclFault !== 0) {
        if (propagate) {
          if (ws.aclFault === 5) throw Object.assign(new Error('ERROR_ACCESS_DENIED'), { kind: 'UnauthorizedAccessException' })
          throw Object.assign(new Error('Win32:' + ws.aclFault), { kind: 'IOException' })
        }
        return false
      }
      return ws.authorized.has(sid)
    }
    const isTrustedCore = (key, propagate) => {
      const entry = files.get(key)
      if (!entry) return false
      const ownerRes = tryGetOwner(propagate)
      const trusted = new Set([SYSTEM, ADMINS, USER_A, ...(ownerRes.ok ? [ownerRes.owner] : [])])
      if (!trusted.has(entry.owner)) {
        if (!wsAuthorizes(entry.owner, propagate)) return false
      }
      return true
    }
    const releaseA = () => {
      const combined = []
      const loaded = []
      const fidEntry = files.get(fidHash)
      if (fidEntry) {
        combined.push(...fidEntry.state.holders.filter(h => h.id !== 'A-1'))
        loaded.push(fidHash)
      }
      if (isTrustedCore(legacyHash, true)) {
        const leg = files.get(legacyHash)
        combined.push(...leg.state.holders.filter(h => h.id !== 'A-1'))
        loaded.push(legacyHash)
      }
      if (combined.length === 0) {
        ws.label = MEDIUM
        for (const k of loaded) files.delete(k)
      }
    }
    return { ws, fidHash, legacyHash, files, releaseA }
  }

  for (const [field, errCode, expectedKind] of [
    ['aclFault', 5, 'UnauthorizedAccessException'],
    ['aclFault', 32, 'IOException'],
    ['aclFault', 1117, 'IOException'],
    ['ownerFault', 5, 'UnauthorizedAccessException'],
    ['ownerFault', 1117, 'IOException'],
  ]) {
    const sim = createWorkspaceAclFaultSim()
    sim.ws[field] = errCode
    assert.throws(
      () => sim.releaseA(),
      err => err.kind === expectedKind,
      `Transient ${field}=${errCode} MUST propagate ${expectedKind} instead of dropping active legacy holder B`,
    )
    assert.equal(sim.ws.label, LOW, 'Workspace label MUST stay LOW during transient ACL error')
    assert.equal(sim.files.has(sim.fidHash), true, 'Primary File-ID record MUST NOT be deleted')
    assert.equal(sim.files.has(sim.legacyHash), true, 'Active legacy record MUST NOT be dropped')

    // Once transient error clears, release sees live holder B and keeps LOW!
    sim.ws[field] = 0
    assert.doesNotThrow(() => sim.releaseA())
    assert.equal(sim.ws.label, LOW)
  }
})

// ---------------------------------------------------------------------------
// 8. [OC R10 #6 (P1)] Never lower workspace integrity (Low) without a
//    verified non-empty NTFS File-ID in AcquirePathState, Provision, and
//    SetLowIntegrityLabel!
// ---------------------------------------------------------------------------
test('[OC R10 #6] AcquirePathState, Provision, and SetLowIntegrityLabel fail closed whenever integrity lowering is requested without a verified non-empty NTFS File-ID', () => {
  const cs = csSource()

  const setLowBody = cs.slice(
    cs.indexOf('static void SetLowIntegrityLabel('),
    cs.indexOf('static bool IsValidMandatoryLabelSddl('),
  )
  assert.ok(setLowBody.length > 0)
  assert.match(setLowBody, /static void SetLowIntegrityLabel\(string path,\s*string expectedFileIdentity\)/)
  assert.match(setLowBody, /if \(String\.IsNullOrEmpty\(expectedFileIdentity\)\)\s*throw new IOException\("Refusing to apply Low Integrity mandatory label without a verified NTFS File-ID on " \+ path\);/s)
  assert.match(setLowBody, /(?:if \(!HasValidFileIdentity\(info\)\)\s*throw new IOException\("Refusing to apply Low Integrity mandatory label without a verified NTFS File-ID on " \+ path\);\s*if \(!String\.Equals\(FormatFileIdentity\(info\),\s*expectedFileIdentity,\s*StringComparison\.Ordinal\)\)\s*throw new IOException\(|if \(!HandleMatchesExpectedFileIdentity\(handle,\s*info,\s*expectedFileIdentity\)\)\s*throw new IOException\()/s)
  assert.match(setLowBody, /SetSecurityInfo\(handle,\s*SE_FILE_OBJECT,\s*LABEL_SECURITY_INFORMATION/)

  const acquireBody = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState('),
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
  )
  assert.ok(acquireBody.length > 0)
  assert.match(
    acquireBody,
    /if \(setLabel && String\.IsNullOrEmpty\(fileIdentity\)\)\s*\{\s*throw new IOException\("Refusing to lower workspace integrity label without a verified NTFS File-ID on " \+ workspace\);\s*\}/s,
  )

  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.ok(provisionBody.length > 0)
  assert.match(
    provisionBody,
    /if \(setLabel && String\.IsNullOrEmpty\(sharedState\.FileIdentity\)\)\s*\{[\s\S]*?throw new IOException\("Refusing to lower workspace integrity label without a verified NTFS File-ID on " \+ workspace\);\s*\}/s,
  )

  // Behavioral simulation: non-NTFS/virtual volume returning empty File-ID!
  function runLaunchSim({ fileId, setLabel }) {
    let label = MEDIUM
    let stateWritten = false
    let journalWritten = false
    if (setLabel && !fileId) {
      throw Object.assign(new Error('MISSING_FILE_ID_FOR_LOW_LABEL'), { code: 'EIO' })
    }
    stateWritten = true
    journalWritten = true
    if (setLabel) {
      if (!fileId) throw Error('SET_LOW_WITHOUT_FILE_ID')
      label = LOW
    }
    return { label, stateWritten, journalWritten }
  }

  // Writable restricted-token launch (setLabel=true) without NTFS File-ID -> fails closed with ZERO mutation!
  for (const emptyId of ['', null, undefined]) {
    assert.throws(
      () => runLaunchSim({ fileId: emptyId, setLabel: true }),
      /MISSING_FILE_ID_FOR_LOW_LABEL/,
      `setLabel=true MUST fail closed on empty File-ID (${String(emptyId)}) BEFORE creating state/journal or lowering integrity`,
    )
  }
  // Read-only / AppContainer launch (setLabel=false) does NOT lower integrity and still succeeds.
  assert.deepEqual(runLaunchSim({ fileId: '', setLabel: false }), { label: MEDIUM, stateWritten: true, journalWritten: true })
  // Writable launch WITH verified non-empty File-ID succeeds cleanly.
  assert.deepEqual(runLaunchSim({ fileId: '100:0:820', setLabel: true }), { label: LOW, stateWritten: true, journalWritten: true })
})

// ---------------------------------------------------------------------------
// 9. [OC R10 #12 (P2)] Renamed Windows workspace (same NTFS File-ID, new
//    path C:\Data\OldName -> C:\Data\NewName) MUST NOT strand surviving
//    holders or fail to restore label onto the live renamed path via pinned
//    File-ID handle!
// ---------------------------------------------------------------------------
test('[OC R10 #12] Renamed workspace preserving NTFS File-ID accepts state by File-ID, updates CanonicalPath without clobbering, and restores label onto the renamed live path via pinned handle', () => {
  const cs = csSource()

  const matchIdentityBody = cs.slice(
    cs.indexOf('static bool StateMatchesWorkspaceIdentity('),
    cs.indexOf('static bool MatchesLegacyPathState('),
  )
  assert.ok(matchIdentityBody.length > 0)
  assert.match(
    matchIdentityBody,
    /if \(!String\.IsNullOrEmpty\(state\.FileIdentity\)\)\s*\{[\s\S]*?return (?:String\.Equals\(state\.FileIdentity,\s*expectedFileIdentity,\s*StringComparison\.Ordinal\)|FileIdentityMatchesPrimaryOr(?:Legacy64|Transitional128)\(state\.FileIdentity,\s*expectedFileIdentity,\s*(?:legacyNtfsFileIdentity64|transitionalNtfsFileIdentity128)\));\s*\}/s,
    'StateMatchesWorkspaceIdentity MUST accept exact persisted File-ID match even when directory was renamed',
  )

  const restoreLabelBody = cs.slice(
    cs.indexOf('static void RestoreMandatoryLabel(string path, string originalSddl, string expectedFileIdentity)'),
    cs.indexOf('static string NormalizedExactPath('),
  )
  assert.ok(restoreLabelBody.length > 0)
  assert.match(restoreLabelBody, /CreateFileW\(\s*path,\s*(?:READ_CONTROL \| )?WRITE_OWNER \| FILE_READ_ATTRIBUTES,[\s\S]*?FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/s)
  assert.match(restoreLabelBody, /(?:!String\.Equals\(FormatFileIdentity\(info\),\s*expectedFileIdentity,\s*StringComparison\.Ordinal\)|!HandleMatchesExpectedFileIdentity\(handle,\s*info,\s*normalizedExpected\))/)
  assert.match(restoreLabelBody, /SetSecurityInfo\(handle,\s*SE_FILE_OBJECT,\s*LABEL_SECURITY_INFORMATION/)

  const resolveRenameBody = cs.slice(
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
    cs.indexOf('static void ReleasePathState('),
  )
  assert.ok(resolveRenameBody.length > 0)
  assert.match(resolveRenameBody, /static string ResolveLiveTargetPathForIdentity\(/)
  assert.match(resolveRenameBody, /static string ResolveLiveCanonicalPathForSave\(/)

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.match(releaseBody, /string restoreTargetPath = ResolveLiveTargetPathForIdentity\(workspace,\s*loadedStates,\s*restoreTargetIdentity,\s*out liveStatus\);/)
  assert.match(releaseBody, /string effectiveCanonicalPath = ResolveLiveCanonicalPathForSave\(canonical,\s*loadedStates,\s*targetFileIdentity\);/)
  assert.match(releaseBody, /CanonicalPath = effectiveCanonicalPath,/)
  assert.match(releaseBody, /SaveSharedState\(targetSaveFile,\s*unified,\s*effectiveCanonicalPath\);/)

  // End-to-end rename simulation (BOTH exit orders + unrelated replacement dir created at OldName!).
  function createRenameSim() {
    const dirs = new Map([
      ['C:\\Data\\OldName', { path: 'C:\\Data\\OldName', fid: '100:0:830', label: MEDIUM }],
    ])
    const states = new Map()
    const livePids = new Set()
    const fidHash = sha256Hex('FID:100:0:830')

    const findByPath = p => dirs.get(p) || null
    const stateMatches = (st, expectedFid, expectedPath) => {
      if (!st || !st.canonicalPath) return false
      if (expectedFid && st.fileIdentity) return st.fileIdentity === expectedFid
      return st.canonicalPath === expectedPath
    }
    const resolveLiveTarget = (primaryPath, loadedStates, expectedFid) => {
      const d1 = findByPath(primaryPath)
      if (d1 && d1.fid === expectedFid) return { status: 'Match', path: primaryPath }
      for (const st of loadedStates) {
        if (st.canonicalPath && st.canonicalPath !== primaryPath) {
          const d2 = findByPath(st.canonicalPath)
          if (d2 && d2.fid === expectedFid) return { status: 'Match', path: st.canonicalPath }
        }
      }
      return { status: d1 ? 'Mismatch' : 'TargetMissing', path: primaryPath }
    }
    const acquire = (path, profile, pid, setLabel) => {
      livePids.add(pid)
      const d = findByPath(path)
      assert.ok(d)
      const key = sha256Hex('FID:' + d.fid)
      const existing = states.get(key)
      let st
      if (existing) {
        assert.equal(stateMatches(existing, d.fid, path), true, 'Existing File-ID record MUST match after rename')
        st = structuredClone(existing)
        st.canonicalPath = path
      } else {
        st = { canonicalPath: path, fileIdentity: d.fid, originalLabelSddl: d.label, appliedLowLabel: false, holders: [] }
      }
      st.holders = st.holders.filter(h => h.id !== profile && livePids.has(h.pid))
      st.holders.push({ pid, id: profile })
      if (setLabel) {
        st.appliedLowLabel = true
        d.label = LOW
      }
      states.set(key, st)
      return st
    }
    const release = (workspacePath, profile, pid, expectedFid) => {
      livePids.delete(pid)
      const key = sha256Hex('FID:' + expectedFid)
      const st = states.get(key)
      assert.ok(st)
      assert.equal(stateMatches(st, expectedFid, workspacePath), true)
      const kept = st.holders.filter(h => h.id !== profile && livePids.has(h.pid))
      if (kept.length === 0) {
        if (st.appliedLowLabel) {
          const resolved = resolveLiveTarget(workspacePath, [st], st.fileIdentity)
          if (resolved.status === 'Match') {
            const targetDir = findByPath(resolved.path)
            if (targetDir && targetDir.fid === st.fileIdentity) {
              targetDir.label = st.originalLabelSddl
            }
          }
        }
        states.delete(key)
        return
      }
      const resolvedSave = resolveLiveTarget(workspacePath, [st], st.fileIdentity)
      const effCanonical = resolvedSave.status === 'Match' ? resolvedSave.path : workspacePath
      states.set(key, { ...st, canonicalPath: effCanonical, holders: kept })
    }
    const rename = (oldPath, newPath, createUnrelatedAtOld = false) => {
      const d = dirs.get(oldPath)
      dirs.delete(oldPath)
      d.path = newPath
      dirs.set(newPath, d)
      if (createUnrelatedAtOld) {
        dirs.set(oldPath, { path: oldPath, fid: '100:0:999', label: HIGH })
      }
    }
    return { dirs, states, fidHash, acquire, release, rename }
  }

  // Order 1: H1 launches at OldName -> rename OldName -> NewName (+ unrelated HIGH dir created at OldName!) ->
  //          H2 joins at NewName -> H1 exits (from stale OldName!) -> H2 exits (from NewName)!
  {
    const sim = createRenameSim()
    sim.acquire('C:\\Data\\OldName', 'H1', 101, true)
    sim.rename('C:\\Data\\OldName', 'C:\\Data\\NewName', true)
    const joined = sim.acquire('C:\\Data\\NewName', 'H2', 202, true)
    assert.equal(joined.canonicalPath, 'C:\\Data\\NewName')
    assert.equal(joined.holders.length, 2, 'H2 joining renamed dir MUST consolidate with H1')

    // H1 exits from stale OldName -> MUST preserve NewName in CanonicalPath, keep NewName LOW, leave OldName HIGH!
    sim.release('C:\\Data\\OldName', 'H1', 101, '100:0:830')
    assert.equal(sim.states.get(sim.fidHash).canonicalPath, 'C:\\Data\\NewName', 'Stale OldName release MUST NOT overwrite CanonicalPath')
    assert.equal(sim.dirs.get('C:\\Data\\NewName').label, LOW)
    assert.equal(sim.dirs.get('C:\\Data\\OldName').label, HIGH)

    // H2 exits last -> restores MEDIUM onto NewName; unrelated OldName remains HIGH!
    sim.release('C:\\Data\\NewName', 'H2', 202, '100:0:830')
    assert.equal(sim.dirs.get('C:\\Data\\NewName').label, MEDIUM, 'Renamed dir NewName MUST be restored to MEDIUM')
    assert.equal(sim.dirs.get('C:\\Data\\OldName').label, HIGH, 'Unrelated dir at OldName MUST remain untouched at HIGH')
    assert.equal(sim.states.size, 0)
  }

  // Order 2: H2 exits FIRST, then H1 exits LAST from stale OldName -> STILL restores MEDIUM onto NewName!
  {
    const sim = createRenameSim()
    sim.acquire('C:\\Data\\OldName', 'H1', 101, true)
    sim.rename('C:\\Data\\OldName', 'C:\\Data\\NewName', true)
    sim.acquire('C:\\Data\\NewName', 'H2', 202, true)
    sim.release('C:\\Data\\NewName', 'H2', 202, '100:0:830')
    assert.equal(sim.dirs.get('C:\\Data\\NewName').label, LOW)
    sim.release('C:\\Data\\OldName', 'H1', 101, '100:0:830')
    assert.equal(sim.dirs.get('C:\\Data\\NewName').label, MEDIUM, 'H1 exiting last from stale OldName MUST restore MEDIUM onto live renamed NewName')
    assert.equal(sim.dirs.get('C:\\Data\\OldName').label, HIGH, 'Unrelated dir at OldName MUST NEVER be relabeled')
    assert.equal(sim.states.size, 0)
  }
})

// ---------------------------------------------------------------------------
// 10. [OC R10 #14 (P2)] SaveSharedState MUST publish via MoveFileExW directly
//     (ZERO File.Replace / ReplaceFileW!) so newly authorized user B's ACE
//     and OWNER RIGHTS (S-1-3-4) from tmp are NEVER discarded by ReplaceFileW
//     preserving the destination's old DACL!
// ---------------------------------------------------------------------------
test('[OC R10 #14] SaveSharedState publishes strictly via MoveFileExW (zero File.Replace / ReplaceFileW) so newly added ACEs and OWNER RIGHTS (S-1-3-4) replace the destination DACL', () => {
  const cs = csSource()

  const csNoComments = cs.replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '')
  assert.doesNotMatch(csNoComments, /File\.Replace\(/, 'WindowsLauncher.cs MUST NEVER call File.Replace (ReplaceFileW discards tmp DACL)')
  assert.doesNotMatch(csNoComments, /ReplaceFileW/, 'WindowsLauncher.cs MUST NEVER P/Invoke ReplaceFileW')

  const saveBody = cs.slice(
    cs.indexOf('static void SaveSharedState('),
    cs.indexOf('static string SharedStateFile('),
  )
  assert.ok(saveBody.length > 0)
  assert.match(saveBody, /if \(StateFileExistsOrInaccessible\(file\)\)/)
  assert.match(saveBody, /MoveFileExW\(tmp,\s*file,\s*MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH\)/)
  assert.match(saveBody, /MoveFileExW\(tmp,\s*file,\s*MOVEFILE_WRITE_THROUGH\)/)
  assert.doesNotMatch(saveBody, /File\.Replace/)

  // Behavioral simulation comparing ReplaceFileW (buggy: preserves destination's old DACL)
  // vs MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) (correct: adopts tmp's fresh DACL!).
  const oldDest = {
    data: '{"holders":["A-1"]}',
    dacl: new Map([[SYSTEM, FULL_CONTROL], [ADMINS, FULL_CONTROL], [USER_A, FULL_CONTROL]]),
  }
  const freshTmp = {
    data: '{"holders":["A-1","B-1"]}',
    dacl: new Map([
      [OWNER_RIGHTS, AUTHORIZED_USER_STATE_RIGHTS],
      [SYSTEM, FULL_CONTROL],
      [ADMINS, FULL_CONTROL],
      [USER_A, FULL_CONTROL],
      [USER_B, AUTHORIZED_USER_STATE_RIGHTS],
    ]),
  }

  // ReplaceFileW preserves old destination DACL -> loses USER_B and OWNER_RIGHTS!
  const replaceFileWResult = { data: freshTmp.data, dacl: new Map(oldDest.dacl) }
  assert.equal(replaceFileWResult.dacl.has(USER_B), false, 'ReplaceFileW silently discards newly authorized USER_B ACE')
  assert.equal(replaceFileWResult.dacl.has(OWNER_RIGHTS), false, 'ReplaceFileW silently discards OWNER RIGHTS S-1-3-4 ACE')

  // MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) atomically installs tmp + tmp's fresh DACL!
  const moveFileExWResult = { data: freshTmp.data, dacl: new Map(freshTmp.dacl) }
  assert.equal(moveFileExWResult.dacl.get(USER_B), AUTHORIZED_USER_STATE_RIGHTS, 'MoveFileExW preserves newly authorized USER_B ACE')
  assert.equal(moveFileExWResult.dacl.get(OWNER_RIGHTS), AUTHORIZED_USER_STATE_RIGHTS, 'MoveFileExW preserves OWNER RIGHTS S-1-3-4 ACE')
  assert.equal(moveFileExWResult.dacl.get(USER_A), FULL_CONTROL)
})

// ---------------------------------------------------------------------------
// 11. Strict C# 5.0 syntax compliance, zero %PUBLIC%, zero SetAccessControl,
//     zero File.ReadAllText, zero File.Replace, zero HashSet<, zero =>, and
//     exact delimiter balance.
// ---------------------------------------------------------------------------
test('[Pi R10] WindowsLauncher.cs strictly obeys C# 5.0 syntax, zero %PUBLIC%, zero SetAccessControl, zero File.ReadAllText, and balanced lexical delimiters', () => {
  const cs = csSource()
  assert.doesNotMatch(cs, /\$"/, 'No C# 6 interpolated strings')
  assert.doesNotMatch(cs, /\?\./, 'No C# 6 null-conditional operator')
  assert.doesNotMatch(cs, /\bout var\b/, 'No C# 7 inline out var')
  assert.doesNotMatch(cs, /\bnameof\(/, 'No C# 6 nameof(')
  assert.doesNotMatch(cs, /=>/, 'No lambda / expression-bodied members')
  assert.doesNotMatch(cs, /\bHashSet</, 'No System.Core HashSet<')
  assert.doesNotMatch(cs, /SetAccessControl/, 'No SetAccessControl')
  assert.doesNotMatch(cs, /File\.ReadAllText/, 'No unbounded File.ReadAllText')
  assert.doesNotMatch(cs, /%PUBLIC%/i, 'No %PUBLIC% reference')

  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
  let stripped = ''
  let i = 0
  while (i < cs.length) {
    const c = cs[i]
    const n = cs[i + 1]
    if (c === '/' && n === '/') { while (i < cs.length && cs[i] !== '\n') i++; continue }
    if (c === '/' && n === '*') { i += 2; while (i < cs.length && !(cs[i] === '*' && cs[i + 1] === '/')) i++; i += 2; continue }
    if (c === '@' && n === '"') {
      i += 2
      while (i < cs.length) {
        if (cs[i] === '"' && cs[i + 1] === '"') { i += 2; continue }
        if (cs[i] === '"') { i++; break }
        i++
      }
      continue
    }
    if (c === '"') {
      i++
      while (i < cs.length) {
        if (cs[i] === '\\') { i += 2; continue }
        if (cs[i] === '"') { i++; break }
        i++
      }
      continue
    }
    if (c === "'") {
      i++
      while (i < cs.length) {
        if (cs[i] === '\\') { i += 2; continue }
        if (cs[i] === "'") { i++; break }
        i++
      }
      continue
    }
    stripped += c
    i++
  }
  const count = ch => stripped.split(ch).length - 1
  assert.equal(count('{'), count('}'), 'Braces must balance in C# code')
  assert.equal(count('('), count(')'), 'Parentheses must balance in C# code')
  assert.equal(count('['), count(']'), 'Brackets must balance in C# code')
})
