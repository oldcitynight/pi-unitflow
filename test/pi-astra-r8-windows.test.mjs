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
const WORLD = 'S-1-1-0'
const AUTH_USERS = 'S-1-5-11'
const USERS = 'S-1-5-32-545'
const USER_A = 'S-1-5-21-100-200-300-1001'
const USER_B = 'S-1-5-21-100-200-300-1002'
const USER_C = 'S-1-5-21-100-200-300-1003'
const USER_D = 'S-1-5-21-100-200-300-1004'
const LOCAL_GROUP_DEV = 'S-1-5-21-100-200-300-2001'
const DOMAIN_GROUP_OPS = 'S-1-5-21-100-200-300-2002'
const UNKNOWN_SID = 'S-1-5-21-999-999-999-9999'

const GENERIC_READ = 0x80000000 >>> 0
const GENERIC_WRITE = 0x40000000 >>> 0
const GENERIC_EXECUTE = 0x20000000 >>> 0
const GENERIC_ALL = 0x10000000 >>> 0
const FILE_GENERIC_READ = 0x00120089 >>> 0
const FILE_GENERIC_WRITE = 0x00120116 >>> 0
const FILE_GENERIC_EXECUTE = 0x001200A0 >>> 0
const FILE_ALL_ACCESS = 0x001F01FF >>> 0
const READ_DATA = 0x00000001 >>> 0
const WRITE_DATA = 0x00000002 >>> 0
const TRAVERSE = 0x00000020 >>> 0
const READ_ATTRIBUTES = 0x00000080 >>> 0
const DELETE_RIGHT = 0x00010000 >>> 0
const READ_CONTROL = 0x00020000 >>> 0
const WRITE_DAC = 0x00040000 >>> 0
const WRITE_OWNER = 0x00080000 >>> 0
const SYNCHRONIZE = 0x00100000 >>> 0
const READ_AND_EXECUTE = 0x000200A9 >>> 0
const MODIFY = 0x001301BF >>> 0
const FULL_CONTROL = 0x001F01FF >>> 0
const AUTHORIZED_USER_STATE_RIGHTS = (0x00020089 | 0x00000116 | DELETE_RIGHT | READ_CONTROL | SYNCHRONIZE) >>> 0
const STATE_WRITE_ACCESS_MASK = 0x530D0116 >>> 0

const SidTypeUser = 1
const SidTypeGroup = 2
const SidTypeDomain = 3
const SidTypeAlias = 4
const SidTypeWellKnownGroup = 5
const SidTypeUnknown = 8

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
    'S-1-5-2', 'S-1-5-3', CREATOR_OWNER, 'S-1-3-1', 'S-1-5-33',
  ].includes(sid)

const defaultSidDirectory = new Map([
  [SYSTEM, SidTypeWellKnownGroup],
  [ADMINS, SidTypeAlias],
  [WORLD, SidTypeWellKnownGroup],
  [AUTH_USERS, SidTypeWellKnownGroup],
  [USERS, SidTypeAlias],
  [CREATOR_OWNER, SidTypeWellKnownGroup],
  [USER_A, SidTypeUser],
  [USER_B, SidTypeUser],
  [USER_C, SidTypeUser],
  [USER_D, SidTypeUser],
  [LOCAL_GROUP_DEV, SidTypeAlias],
  [DOMAIN_GROUP_OPS, SidTypeGroup],
  // UNKNOWN_SID intentionally absent (simulates LookupAccountSidW failure)
])

function lookupSidUse(sid, directory = defaultSidDirectory) {
  if (!directory.has(sid)) return { ok: false, sidUse: 0 }
  return { ok: true, sidUse: directory.get(sid) }
}

function isIndividualUserSid(sid, directory = defaultSidDirectory) {
  if (!sid || isBroad(sid)) return false
  const res = lookupSidUse(sid, directory)
  return res.ok && res.sidUse === SidTypeUser
}

function isDifferentIndividualUserSid(aceSid, candidateSid, directory = defaultSidDirectory) {
  if (!aceSid || !candidateSid || aceSid === candidateSid) return false
  if (isBroad(aceSid)) return false
  const res = lookupSidUse(aceSid, directory)
  return res.ok && res.sidUse === SidTypeUser
}

function workspaceAuthorizesUserSid(ws, candidateSid, directory = defaultSidDirectory) {
  if (!ws || !candidateSid || isBroad(candidateSid)) return false
  if (ws.reparse || ws.unreadable) return false
  if (candidateSid === SYSTEM || candidateSid === ADMINS) return true
  if (ws.owner && candidateSid === ws.owner) return true
  if (ws.dacl === null) return false
  if (!isIndividualUserSid(candidateSid, directory)) return false
  const denyTargets = new Set([candidateSid, WORLD, AUTH_USERS, USERS])
  let granted = 0
  for (const ace of ws.dacl) {
    if (ace.inheritOnly) continue
    if (ace.type !== 'allow' && ace.type !== 'deny') return false
    const mask = expandGeneric(ace.mask)
    if (ace.type === 'deny') {
      if (((mask & (READ_AND_EXECUTE & ~granted)) >>> 0) !== 0) {
        if (denyTargets.has(ace.sid) || !isDifferentIndividualUserSid(ace.sid, candidateSid, directory)) {
          return false
        }
      }
    } else if (ace.sid === candidateSid) {
      granted = (granted | mask) >>> 0
      if (((granted & READ_AND_EXECUTE) >>> 0) === READ_AND_EXECUTE) return true
    }
  }
  return ((granted & READ_AND_EXECUTE) >>> 0) === READ_AND_EXECUTE
}

// ---------------------------------------------------------------------------
// 1. [Pi R8 #6 (P1)] WorkspaceAuthorizesUserSid MUST fail closed on ANY
//    AccessDenied ACE whose trustee SID is NOT provably a strictly different
//    individual user account (SidTypeUser via LookupAccountSidW)!
// ---------------------------------------------------------------------------
test('[Pi R8 #6] WorkspaceAuthorizesUserSid fails closed on named local/domain group, well-known, and unknown DENY ACEs while preserving strictly different SidTypeUser DENY isolation', () => {
  const cs = csSource()

  // Static verification of LookupAccountSidW P/Invoke, buffer-growth retry,
  // SidTypeUser, IsIndividualUserSid, IsDifferentIndividualUserSid, and
  // fail-closed DENY evaluation inside WorkspaceAuthorizesUserSid.
  assert.match(cs, /const int SidTypeUser = 1;/)
  assert.match(
    cs,
    /\[DllImport\("advapi32",\s*CharSet=CharSet\.Unicode,\s*SetLastError=true\)\]\s*static extern bool LookupAccountSidW\(/s,
  )

  const sidHelperBlock = cs.slice(
    cs.indexOf('static bool TryLookupSidNameUse('),
    cs.indexOf('static bool WorkspaceAuthorizesUserSid('),
  )
  assert.ok(sidHelperBlock.length > 0)
  assert.match(sidHelperBlock, /LookupAccountSidW\(null,\s*sidPtr,\s*name,\s*ref nameLen,\s*domain,\s*ref domainLen,\s*out sidUse\)/)
  assert.match(sidHelperBlock, /if \(err == 122 && nameLen > 0 && nameLen <= 4096 && domainLen > 0 && domainLen <= 4096\)/)
  assert.match(sidHelperBlock, /static bool IsIndividualUserSid\(IntPtr sidPtr\)[\s\S]*?TryLookupSidNameUse\(sidPtr,\s*out sidUse\) && sidUse == SidTypeUser/s)
  assert.match(sidHelperBlock, /static bool IsDifferentIndividualUserSid\(IntPtr aceSidPtr,\s*IntPtr candidateSidPtr\)[\s\S]*?if \(EqualSid\(aceSidPtr,\s*candidateSidPtr\)\) return false;[\s\S]*?TryLookupSidNameUse\(aceSidPtr,\s*out sidUse\) && sidUse == SidTypeUser/s)

  const authBody = cs.slice(
    cs.indexOf('static bool WorkspaceAuthorizesUserSid('),
    cs.indexOf('static SecurityIdentifier CurrentUserSid('),
  )
  assert.ok(authBody.length > 0)
  assert.match(authBody, /if \(!IsIndividualUserSid\(candidatePtr\)\) return false;/)
  assert.match(
    authBody,
    /if \(header\.AceType == ACCESS_DENIED_ACE_TYPE\)\s*\{\s*if \(\(aceMask & \(requiredMask & ~granted\)\) != 0\)\s*\{\s*if \(SidMatchesAny\(aceSid,\s*denyTargets\) \|\| !IsDifferentIndividualUserSid\(aceSid,\s*candidatePtr(?:,\s*propagateIoErrors)?\)\)\s*\{\s*return false;\s*\}/s,
  )

  // Exact Pi R8 #6 counterexample: DENY named local group (SidTypeAlias) followed
  // by direct ALLOW User B MUST return false (fail closed)!
  assert.equal(
    workspaceAuthorizesUserSid({
      owner: USER_A,
      reparse: false,
      dacl: [
        { type: 'deny', sid: LOCAL_GROUP_DEV, mask: READ_AND_EXECUTE },
        { type: 'allow', sid: USER_B, mask: FULL_CONTROL },
      ],
    }, USER_B),
    false,
    'Named local group (SidTypeAlias) DENY before direct ALLOW User B MUST fail closed',
  )

  // Named domain group (SidTypeGroup) DENY for GENERIC_READ / READ_DATA / TRAVERSE
  // followed by direct ALLOW User B MUST return false!
  for (const denyMask of [READ_AND_EXECUTE, GENERIC_READ, GENERIC_ALL, READ_DATA, TRAVERSE, READ_CONTROL]) {
    assert.equal(
      workspaceAuthorizesUserSid({
        owner: USER_A,
        reparse: false,
        dacl: [
          { type: 'deny', sid: DOMAIN_GROUP_OPS, mask: denyMask },
          { type: 'allow', sid: USER_B, mask: FULL_CONTROL },
        ],
      }, USER_B),
      false,
      `Named domain group DENY (mask 0x${denyMask.toString(16)}) before direct ALLOW User B MUST fail closed`,
    )
  }

  // Unresolvable SID (LookupAccountSidW returns false) DENY before direct ALLOW User B -> fail closed!
  assert.equal(
    workspaceAuthorizesUserSid({
      owner: USER_A,
      reparse: false,
      dacl: [
        { type: 'deny', sid: UNKNOWN_SID, mask: READ_AND_EXECUTE },
        { type: 'allow', sid: USER_B, mask: FULL_CONTROL },
      ],
    }, USER_B),
    false,
    'Unresolvable/unknown SID DENY before direct ALLOW User B MUST fail closed',
  )

  // Well-known / broad SIDs (Everyone, AuthenticatedUsers, BuiltinUsers, Admins, SYSTEM) DENY -> fail closed!
  for (const denySid of [WORLD, AUTH_USERS, USERS, ADMINS, SYSTEM, USER_B]) {
    assert.equal(
      workspaceAuthorizesUserSid({
        owner: USER_A,
        reparse: false,
        dacl: [
          { type: 'deny', sid: denySid, mask: READ_AND_EXECUTE },
          { type: 'allow', sid: USER_B, mask: FULL_CONTROL },
        ],
      }, USER_B),
      false,
      `DENY for ${denySid} before direct ALLOW User B MUST fail closed`,
    )
  }

  // Strictly different individual user (User C, SidTypeUser != User B) DENY does NOT block User B!
  assert.equal(
    workspaceAuthorizesUserSid({
      owner: USER_A,
      reparse: false,
      dacl: [
        { type: 'deny', sid: USER_C, mask: FULL_CONTROL },
        { type: 'allow', sid: USER_B, mask: MODIFY },
      ],
    }, USER_B),
    true,
    'DENY on strictly different individual user C (SidTypeUser) must NOT block explicitly authorized User B',
  )

  // Group DENY for non-overlapping write bit only (WRITE_DATA) does NOT block ReadAndExecute authorization.
  assert.equal(
    workspaceAuthorizesUserSid({
      owner: USER_A,
      reparse: false,
      dacl: [
        { type: 'deny', sid: LOCAL_GROUP_DEV, mask: WRITE_DATA },
        { type: 'allow', sid: USER_B, mask: READ_AND_EXECUTE },
      ],
    }, USER_B),
    true,
    'Group DENY restricted strictly to WRITE_DATA does not deny ReadAndExecute',
  )

  // Canonical Windows ACE order: ALLOW User B BEFORE group DENY stops once required bits are granted.
  assert.equal(
    workspaceAuthorizesUserSid({
      owner: USER_A,
      reparse: false,
      dacl: [
        { type: 'allow', sid: USER_B, mask: FULL_CONTROL },
        { type: 'deny', sid: LOCAL_GROUP_DEV, mask: FULL_CONTROL },
      ],
    }, USER_B),
    true,
    'Direct ALLOW ReadAndExecute preceding group DENY obeys Windows canonical ACL evaluation order',
  )

  // A named group SID itself is NEVER accepted as an authorized individual user candidate!
  for (const grpSid of [LOCAL_GROUP_DEV, DOMAIN_GROUP_OPS, UNKNOWN_SID]) {
    assert.equal(
      workspaceAuthorizesUserSid({
        owner: USER_A,
        reparse: false,
        dacl: [{ type: 'allow', sid: grpSid, mask: FULL_CONTROL }],
      }, grpSid),
      false,
      `Non-SidTypeUser candidate ${grpSid} must NEVER pass WorkspaceAuthorizesUserSid`,
    )
  }
})

// ---------------------------------------------------------------------------
// 2. [Pi R8 #7 (P1)] NTFS File-ID migration MUST adopt, consolidate, release,
//    and sweep legacy uppercased pathname-hash records (SHA256("C:\DATA\WORK"))
//    under canonical dual mutex ordering while rejecting case-sensitive NTFS
//    siblings ("Jobs" vs "jobs")!
// ---------------------------------------------------------------------------
test('[Pi R8 #7] NTFS File-ID migration adopts & consolidates legacy uppercased C:\\DATA\\WORK records under canonical dual mutex ordering and rejects case-sensitive siblings', () => {
  const cs = csSource()

  // Static verification of LegacyCanonicalPath, LegacyPathStateHash, PathStateHash,
  // MatchesLegacyPathState, StateMatchesPathHash, SerializedPathHashes, and dual-hash
  // inspection in AcquirePathState, ReleasePathStateCore, and SweepOrphanSharedStates.
  const identityBlock = cs.slice(
    cs.indexOf('static string TryGetNtfsFileId('),
    cs.indexOf('static bool IsSameOrDescendant('),
  )
  assert.ok(identityBlock.length > 0)
  assert.match(identityBlock, /static string LegacyCanonicalPath\(string path\)[\s\S]*?return CanonicalTargetPath\(path\)\.ToUpperInvariant\(\);/s)
  assert.match(identityBlock, /static string LegacyPathStateHash\(string path\)[\s\S]*?Sha256Hex\(legacy\)/s)
  assert.match(identityBlock, /static string PathStateHash\(string workspacePath\)/)

  const matchBlock = cs.slice(
    cs.indexOf('static bool MatchesLegacyPathState('),
    cs.indexOf('static void VerifyPreReadStateFile('),
  )
  assert.ok(matchBlock.length > 0)
  assert.match(matchBlock, /LegacyCanonicalPath\(state\.CanonicalPath\),\s*LegacyCanonicalPath\(expectedExactPath\)/)
  assert.match(matchBlock, /TryResolveWorkspaceIdentity\(state\.CanonicalPath,\s*out stateFileIdentity,\s*out stateExactPath(?:,\s*out (?:stateLegacy64|stateTransitional128))?\)/)
  assert.match(matchBlock, /if \(!resolved\) return false;/)
  assert.match(matchBlock, /String\.Equals\(LegacyPathStateHash\(liveExactPath\),\s*pathHash,\s*StringComparison\.OrdinalIgnoreCase\)/)

  const dualMutexBlock = cs.slice(
    cs.indexOf('static void SerializedPathHashes('),
    cs.indexOf('static SharedPathState AcquirePathState('),
  )
  assert.match(dualMutexBlock, /(?:String\.CompareOrdinal\(primaryHash,\s*secondaryHash\) < 0|unique\.Sort\(StringComparer\.Ordinal\))/)
  assert.match(dualMutexBlock, /(?:Serialized\("Path-" \+ first,\s*delegate \{\s*Serialized\("Path-" \+ second,\s*operation\);\s*\}\);|Serialized\("Path-" \+ sortedHashes\[index\],\s*delegate \{\s*SerializedPathHashListAt\(sortedHashes,\s*index \+ 1,\s*operation\);\s*\}\);)/s)

  const acquireBody = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState('),
    cs.indexOf('static void ReleasePathState('),
  )
  assert.match(acquireBody, /string legacyHash = LegacyPathStateHash(?:FromExactPath)?\(canonical\);/)
  assert.match(acquireBody, /SerializedPathHashes\(pathHash,\s*(?:(?:checkLegacyFid64 \? legacyFid64Hash|checkTransitionalFid128 \? transitionalFid128Hash) : null,\s*)?checkLegacy \? legacyHash : null,\s*delegate \{/)
  assert.match(acquireBody, /SharedStateFile\(peerDir,\s*legacyHash\)/)
  assert.match(acquireBody, /MatchesLegacyPathState\(legacyState,\s*fileIdentity,\s*canonical(?:,\s*(?:legacyFileIdentity64|transitionalFileIdentity128))?\)/)
  const legacyMergeIdx = acquireBody.indexOf('MergeLiveHolders(state.Holders, legacyState.Holders);')
  const saveIdx = acquireBody.indexOf('SaveSharedState(stateFile, state, workspace);')
  const deleteIdx = acquireBody.indexOf('consolidatedSecondaryFiles[i]')
  assert.ok(legacyMergeIdx > 0 && saveIdx > legacyMergeIdx && deleteIdx > saveIdx,
    'AcquirePathState must consolidate legacy holders BEFORE SaveSharedState and delete legacy file ONLY AFTER save')

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathState('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.match(releaseBody, /string legacyHash = LegacyPathStateHash(?:FromExactPath)?\(canonical\);/)
  assert.match(releaseBody, /SerializedPathHashes\(pathHash,\s*(?:(?:checkLegacyFid64 \? legacyFid64Hash|checkTransitionalFid128 \? transitionalFid128Hash) : null,\s*)?checkLegacy \? legacyHash : null,\s*delegate \{/)
  assert.match(releaseBody, /SharedStateFile\(dirs\[i\],\s*legacyHash\)/)
  assert.match(releaseBody, /MatchesLegacyPathState\(legacyState,\s*fileIdentity,\s*canonical(?:,\s*(?:legacyNtfsFileIdentity64|transitionalNtfsFileIdentity128))?\)/)

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(sweepBody, /string legacyHash = LegacyPathStateHash(?:FromExactPath)?\(liveExact\);/)
  assert.match(sweepBody, /SerializedPathHashes\(fidHash,\s*(?:(?:legacyFid64Hash|transitionalFid128Hash),\s*)?legacyHash,\s*delegate \{/)
  assert.match(sweepBody, /MatchesLegacyPathState\(legState,\s*liveFid,\s*liveExact(?:,\s*(?:liveLegacyFid64|liveTransitionalFid128))?\)/)

  // Behavioral model matching exact C# dual-hash migration & canonical lock ordering.
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const HIGH = 'S:(ML;;NW;;;HI)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  function createMigrationModel() {
    const dirs = []
    const files = new Map() // hash -> { owner, state }
    const livePids = new Set()
    const mutexOrderLog = []

    const addDir = ({ exactPath, caseSensitive = false, vol = 100, high = 0, low, label = MEDIUM, owner = USER_A }) => {
      const rec = { exactPath, caseSensitive, vol, high, low, label, owner }
      dirs.push(rec)
      return rec
    }
    const openPath = p => {
      for (const d of dirs) {
        if (d.caseSensitive ? d.exactPath === p : d.exactPath.toUpperCase() === p.toUpperCase()) return d
      }
      return null
    }
    const fidOf = d => `${d.vol}:${d.high}:${d.low}`
    const fidHashOf = d => sha256Hex('FID:' + fidOf(d))
    const legacyHashOf = p => sha256Hex(p.toUpperCase())

    function withDualLock(h1, h2, fn) {
      if (!h2 || h1 === h2) {
        mutexOrderLog.push([h1])
        return fn()
      }
      const pair = h1 < h2 ? [h1, h2] : [h2, h1]
      mutexOrderLog.push(pair)
      return fn()
    }

    function matchesLegacy(st, expectedFid, expectedExact) {
      if (!st || !st.canonicalPath) return false
      if (st.canonicalPath.toUpperCase() !== expectedExact.toUpperCase()) return false
      if (expectedFid) {
        if (st.fileIdentity) return st.fileIdentity === expectedFid
        const live = openPath(st.canonicalPath)
        if (!live) return false
        return fidOf(live) === expectedFid
      }
      return !st.fileIdentity
    }

    function stateMatchesPathHash(st, pathHash) {
      if (!st || !st.canonicalPath || !pathHash) return false
      const live = openPath(st.canonicalPath)
      if (live) {
        const liveFid = fidOf(live)
        if (sha256Hex('FID:' + liveFid) === pathHash) {
          return !st.fileIdentity || st.fileIdentity === liveFid
        }
        if (st.fileIdentity) return sha256Hex('FID:' + st.fileIdentity) === pathHash
        return legacyHashOf(live.exactPath) === pathHash || sha256Hex(live.exactPath) === pathHash
      }
      if (st.fileIdentity) return sha256Hex('FID:' + st.fileIdentity) === pathHash
      return sha256Hex('PATH:' + st.canonicalPath) === pathHash || legacyHashOf(st.canonicalPath) === pathHash
    }

    function isTrusted(entry, ws) {
      return entry && (entry.owner === SYSTEM || entry.owner === ADMINS || entry.owner === ws.owner)
    }

    function acquire(inputPath, profile, pid, setLabel) {
      livePids.add(pid)
      const live = openPath(inputPath)
      assert.ok(live)
      const fid = fidOf(live)
      const pathHash = fidHashOf(live)
      const legacyHash = legacyHashOf(live.exactPath)
      return withDualLock(pathHash, legacyHash, () => {
        const primary = files.get(pathHash)
        const state = primary
          ? structuredClone(primary.state)
          : { canonicalPath: live.exactPath, fileIdentity: fid, originalLabelSddl: '', appliedLowLabel: false, holders: [] }
        state.canonicalPath = live.exactPath
        state.fileIdentity = fid
        state.holders = state.holders.filter(h => h.id !== profile && livePids.has(h.pid))
        let hadAny = Boolean(primary) && (state.holders.length > 0 || state.appliedLowLabel)
        let retireLegacy = false
        const legacyEntry = files.get(legacyHash)
        if (legacyEntry && isTrusted(legacyEntry, live) && matchesLegacy(legacyEntry.state, fid, live.exactPath)) {
          const legHolders = legacyEntry.state.holders.filter(h => h.id !== profile && livePids.has(h.pid))
          if (legHolders.length > 0 || legacyEntry.state.appliedLowLabel) {
            if (!hadAny) {
              state.originalLabelSddl = legacyEntry.state.originalLabelSddl
              state.appliedLowLabel = legacyEntry.state.appliedLowLabel
              hadAny = true
            }
            for (const h of legHolders) {
              if (!state.holders.some(x => x.id === h.id && x.pid === h.pid)) state.holders.push(h)
            }
          }
          retireLegacy = true
        }
        if (!hadAny) {
          state.originalLabelSddl = live.label
          state.appliedLowLabel = false
        } else if (setLabel && !state.appliedLowLabel) {
          state.originalLabelSddl = live.label
        }
        state.holders.push({ pid, id: profile })
        if (setLabel) {
          state.appliedLowLabel = true
          live.label = LOW
        }
        files.set(pathHash, { owner: live.owner, state })
        if (retireLegacy) files.delete(legacyHash)
        return { pathHash, legacyHash, state }
      })
    }

    function release(inputPath, profile, pid) {
      const live = openPath(inputPath)
      assert.ok(live)
      const fid = fidOf(live)
      const pathHash = fidHashOf(live)
      const legacyHash = legacyHashOf(live.exactPath)
      livePids.delete(pid)
      return withDualLock(pathHash, legacyHash, () => {
        const matchedKeys = []
        const combinedHolders = []
        let anyApplied = false
        let effOrig = ''
        for (const [key, isLeg] of [[pathHash, false], [legacyHash, true]]) {
          const entry = files.get(key)
          if (!entry) continue
          if (isLeg && (!isTrusted(entry, live) || !matchesLegacy(entry.state, fid, live.exactPath))) continue
          const st = structuredClone(entry.state)
          st.holders = st.holders.filter(h => h.id !== profile && livePids.has(h.pid))
          for (const h of st.holders) {
            if (!combinedHolders.some(x => x.id === h.id && x.pid === h.pid)) combinedHolders.push(h)
          }
          if (st.appliedLowLabel && !anyApplied) {
            anyApplied = true
            effOrig = st.originalLabelSddl
          }
          matchedKeys.push(key)
        }
        if (matchedKeys.length === 0) return
        if (combinedHolders.length === 0) {
          if (anyApplied) live.label = effOrig
          for (const k of matchedKeys) files.delete(k)
          return
        }
        files.set(pathHash, {
          owner: live.owner,
          state: { canonicalPath: live.exactPath, fileIdentity: fid, originalLabelSddl: effOrig, appliedLowLabel: anyApplied, holders: combinedHolders },
        })
        for (const k of matchedKeys) {
          if (k !== pathHash) files.delete(k)
        }
      })
    }

    function sweep() {
      for (const [pathHash, entry] of [...files.entries()]) {
        if (!files.has(pathHash)) continue
        if (!stateMatchesPathHash(entry.state, pathHash)) continue
        const live = openPath(entry.state.canonicalPath)
        if (!live || !isTrusted(entry, live)) continue
        const fid = fidOf(live)
        const fidHash = fidHashOf(live)
        const legacyHash = legacyHashOf(live.exactPath)
        const needsDual =
          (pathHash === legacyHash && (!entry.state.fileIdentity || entry.state.fileIdentity === fid)) ||
          (pathHash === fidHash && files.has(legacyHash))
        if (needsDual) {
          withDualLock(fidHash, legacyHash, () => {
            const matchedKeys = []
            const combined = []
            let anyApplied = false
            let effOrig = ''
            for (const [k, isLeg] of [[fidHash, false], [legacyHash, true]]) {
              const e = files.get(k)
              if (!e || !isTrusted(e, live)) continue
              if (isLeg && !matchesLegacy(e.state, fid, live.exactPath)) continue
              const kept = e.state.holders.filter(h => livePids.has(h.pid))
              for (const h of kept) {
                if (!combined.some(x => x.id === h.id && x.pid === h.pid)) combined.push(h)
              }
              if (e.state.appliedLowLabel && !anyApplied) {
                anyApplied = true
                effOrig = e.state.originalLabelSddl
              }
              matchedKeys.push(k)
            }
            if (combined.length === 0) {
              if (anyApplied) live.label = effOrig
              for (const k of matchedKeys) files.delete(k)
            } else {
              files.set(fidHash, {
                owner: live.owner,
                state: { canonicalPath: live.exactPath, fileIdentity: fid, originalLabelSddl: effOrig, appliedLowLabel: anyApplied, holders: combined },
              })
              for (const k of matchedKeys) {
                if (k !== fidHash) files.delete(k)
              }
            }
          })
        }
      }
    }

    return { files, livePids, mutexOrderLog, addDir, fidHashOf, legacyHashOf, acquire, release, sweep, matchesLegacy, stateMatchesPathHash }
  }

  // Case A: Exact Pi R8 #7 repro — legacy uppercased C:\DATA\WORK record adopted by AcquirePathState!
  {
    const m = createMigrationModel()
    const work = m.addDir({ exactPath: 'C:\\Data\\Work', caseSensitive: false, low: 700, label: LOW })
    const legacyHash = m.legacyHashOf('C:\\DATA\\WORK')
    const fidHash = m.fidHashOf(work)
    m.livePids.add(1001)
    m.files.set(legacyHash, {
      owner: USER_A,
      state: {
        canonicalPath: 'C:\\DATA\\WORK',
        fileIdentity: '',
        originalLabelSddl: MEDIUM,
        appliedLowLabel: true,
        holders: [{ pid: 1001, id: 'pre-migration-holder' }],
      },
    })

    // Mixed-case on-disk spelling vs uppercased legacy filename MUST match StateMatchesPathHash!
    assert.equal(m.stateMatchesPathHash(m.files.get(legacyHash).state, legacyHash), true)

    // New launcher acquires C:\Data\Work -> adopts legacy holder + MEDIUM, writes File-ID file, retires legacy file!
    const res = m.acquire('C:\\Data\\Work', 'new-holder', 1002, true)
    assert.equal(res.state.originalLabelSddl, MEDIUM, 'MUST preserve pre-migration MEDIUM label, NEVER capture Low')
    assert.equal(res.state.holders.length, 2, 'MUST consolidate both pre-migration and new live holders')
    assert.equal(m.files.has(fidHash), true, 'New File-ID state file must exist')
    assert.equal(m.files.has(legacyHash), false, 'Legacy uppercased state file must be retired after atomic save')
    assert.deepEqual(m.mutexOrderLog[0], fidHash < legacyHash ? [fidHash, legacyHash] : [legacyHash, fidHash],
      'Dual mutexes MUST be acquired in canonical lexicographical order')

    // New holder exits while legacy holder is still alive -> stays Low!
    m.release('C:\\Data\\Work', 'new-holder', 1002)
    assert.equal(work.label, LOW)
    assert.equal(m.files.get(fidHash).state.holders.length, 1)

    // Pre-migration holder exits -> 1 -> 0 restores true MEDIUM!
    m.release('C:\\Data\\Work', 'pre-migration-holder', 1001)
    assert.equal(work.label, MEDIUM)
    assert.equal(m.files.size, 0)
  }

  // Case B: Orphan sweep cleans up crashed legacy uppercased C:\DATA\WORK record and restores MEDIUM!
  {
    const m = createMigrationModel()
    const work = m.addDir({ exactPath: 'C:\\Data\\Work', caseSensitive: false, low: 701, label: LOW })
    const legacyHash = m.legacyHashOf('C:\\DATA\\WORK')
    m.files.set(legacyHash, {
      owner: USER_A,
      state: {
        canonicalPath: 'C:\\DATA\\WORK',
        fileIdentity: '',
        originalLabelSddl: MEDIUM,
        appliedLowLabel: true,
        holders: [{ pid: 9999, id: 'crashed-legacy' }],
      },
    })
    m.sweep()
    assert.equal(work.label, MEDIUM, 'Orphan sweep MUST restore MEDIUM from crashed legacy uppercased record')
    assert.equal(m.files.size, 0, 'Orphan sweep MUST delete crashed legacy record after restoration')
  }

  // Case C: Orphan sweep visiting empty File-ID file FIRST while legacy file still has a LIVE holder
  //         consolidates into File-ID file WITHOUT prematurely restoring MEDIUM!
  {
    const m = createMigrationModel()
    const work = m.addDir({ exactPath: 'C:\\Data\\Work', caseSensitive: false, low: 702, label: LOW })
    const fidHash = m.fidHashOf(work)
    const legacyHash = m.legacyHashOf('C:\\DATA\\WORK')
    m.livePids.add(2001)
    m.files.set(fidHash, {
      owner: USER_A,
      state: { canonicalPath: 'C:\\Data\\Work', fileIdentity: '100:0:702', originalLabelSddl: LOW, appliedLowLabel: false, holders: [{ pid: 9998, id: 'dead' }] },
    })
    m.files.set(legacyHash, {
      owner: USER_A,
      state: { canonicalPath: 'C:\\DATA\\WORK', fileIdentity: '', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ pid: 2001, id: 'live-legacy' }] },
    })
    m.sweep()
    assert.equal(work.label, LOW, 'Sweep MUST NOT restore MEDIUM while live holder exists in legacy file')
    assert.equal(m.files.has(fidHash), true)
    assert.equal(m.files.has(legacyHash), false)
    assert.equal(m.files.get(fidHash).state.originalLabelSddl, MEDIUM)
    assert.equal(m.files.get(fidHash).state.holders.length, 1)
  }

  // Case D: Case-sensitive NTFS siblings ("Jobs" vs "jobs") NEVER cross-adopt legacy records!
  {
    const m = createMigrationModel()
    const upperJobs = m.addDir({ exactPath: 'C:\\Data\\Jobs', caseSensitive: true, low: 500, label: LOW })
    const lowerJobs = m.addDir({ exactPath: 'C:\\Data\\jobs', caseSensitive: true, low: 501, label: HIGH })
    const legacyHash = m.legacyHashOf('C:\\DATA\\JOBS')
    m.livePids.add(3001)
    m.files.set(legacyHash, {
      owner: USER_A,
      state: { canonicalPath: 'C:\\Data\\Jobs', fileIdentity: '', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ pid: 3001, id: 'jobs-upper' }] },
    })

    // Acquiring lowercase "jobs" MUST NOT adopt or delete uppercase "Jobs"'s legacy file!
    const rLower = m.acquire('C:\\Data\\jobs', 'jobs-lower', 3002, true)
    assert.equal(rLower.state.originalLabelSddl, HIGH)
    assert.equal(rLower.state.holders.length, 1)
    assert.equal(m.files.has(legacyHash), true, 'Sibling "jobs" MUST leave "Jobs" legacy file untouched')

    // Ambiguous uppercased "C:\DATA\JOBS" on case-sensitive NTFS fails open -> rejected!
    assert.equal(
      m.matchesLegacy({ canonicalPath: 'C:\\DATA\\JOBS', fileIdentity: '' }, '100:0:500', 'C:\\Data\\Jobs'),
      false,
      'Ambiguous uppercased path on case-sensitive NTFS must NEVER mis-attach',
    )

    // Acquiring matching uppercase "Jobs" DOES adopt & retire its own legacy record cleanly!
    const rUpper = m.acquire('C:\\Data\\Jobs', 'jobs-upper-2', 3003, true)
    assert.equal(rUpper.state.originalLabelSddl, MEDIUM)
    assert.equal(rUpper.state.holders.length, 2)
    assert.equal(m.files.has(legacyHash), false)
    assert.equal(upperJobs.label, LOW)
    assert.equal(lowerJobs.label, LOW)
  }

  // Case E: Attacker C squatting predictable legacy path-hash file cannot DoS User A's File-ID launch!
  {
    const m = createMigrationModel()
    const work = m.addDir({ exactPath: 'C:\\Data\\Work', caseSensitive: false, low: 705, label: MEDIUM, owner: USER_A })
    const legacyHash = m.legacyHashOf('C:\\DATA\\WORK')
    m.files.set(legacyHash, {
      owner: USER_C,
      state: { canonicalPath: 'C:\\DATA\\WORK', fileIdentity: '', originalLabelSddl: 'S:(ML;;NW;;;LW)', appliedLowLabel: true, holders: [{ pid: 7777, id: 'forged' }] },
    })
    const res = m.acquire('C:\\Data\\Work', 'legit-A', 4001, true)
    assert.equal(res.state.originalLabelSddl, MEDIUM)
    assert.equal(res.state.holders.length, 1)
    assert.equal(m.files.has(legacyHash), true, 'Untrusted legacy file is ignored, never adopted or clobbered')
  }
})

// ---------------------------------------------------------------------------
// 3. [Pi R8 #14 (P2)] Symmetric cross-account joining (A-first AND B-first):
//    machine-wide %ProgramData%\UnitFlow\grants state files enumerate all
//    explicitly authorized non-broad individual user SIDs (SidTypeUser) on
//    the workspace DACL and grant read/write/READ_CONTROL/delete (NO WRITE_DAC
//    and NO WRITE_OWNER, NEVER broad groups or named groups), replacing state
//    files via MoveFileExW(MOVEFILE_REPLACE_EXISTING)!
// ---------------------------------------------------------------------------
test('[Pi R8 #14] Machine-wide state files grant AuthorizedUserStateFileRights (no WRITE_DAC/WRITE_OWNER) to workspace-authorized SidTypeUser accounts so BOTH A-first and B-first cross-account joins succeed', () => {
  const cs = csSource()

  // Static verification of AuthorizedUserStateFileRights (no ChangePermissions / TakeOwnership),
  // EnumerateWorkspaceAuthorizedUserSids, BuildStateFileSecurity, BuildStateFileSecurityForSave,
  // and atomic MoveFileExW replacement in SaveSharedState.
  const constBlock = cs.slice(
    cs.indexOf('const FileSystemRights AuthorizedUserStateFileRights'),
    cs.indexOf('const int FileBasicInfo'),
  )
  assert.match(constBlock, /FileSystemRights\.Read \| FileSystemRights\.Write \| FileSystemRights\.Delete \|\s*FileSystemRights\.ReadPermissions \| FileSystemRights\.Synchronize/s)
  assert.doesNotMatch(constBlock, /ChangePermissions|TakeOwnership|FullControl|WRITE_DAC|WRITE_OWNER/)
  assert.equal((AUTHORIZED_USER_STATE_RIGHTS & WRITE_DAC) >>> 0, 0, 'AuthorizedUserStateFileRights MUST NOT grant WRITE_DAC')
  assert.equal((AUTHORIZED_USER_STATE_RIGHTS & WRITE_OWNER) >>> 0, 0, 'AuthorizedUserStateFileRights MUST NOT grant WRITE_OWNER')
  assert.equal((AUTHORIZED_USER_STATE_RIGHTS & READ_CONTROL) >>> 0, READ_CONTROL)
  assert.equal((AUTHORIZED_USER_STATE_RIGHTS & DELETE_RIGHT) >>> 0, DELETE_RIGHT)

  const enumBody = cs.slice(
    cs.indexOf('static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSids('),
    cs.indexOf('static bool WorkspaceAuthorizesUserSid('),
  )
  assert.ok(enumBody.length > 0)
  assert.match(enumBody, /if \(IsBroadUntrustedSid\(candidateSid\)\) continue;/)
  assert.match(enumBody, /if \(!IsIndividualUserSid\(aceSidPtr(?:,\s*true)?\)\) continue;/)
  assert.match(enumBody, /if \(WorkspaceAuthorizesUserSid\(workspacePath,\s*candidates\[i\](?:,\s*true)?\)\)/)

  const buildBody = cs.slice(
    cs.indexOf('static FileSecurity BuildStateFileSecurity('),
    cs.indexOf('static DirectorySecurity BuildStickySharedGrantsDirSecurity('),
  )
  assert.match(buildBody, /EnumerateWorkspaceAuthorizedUserSids\(workspacePath(?:,\s*activeTrustedSandboxSids)?\)/)
  assert.match(buildBody, /AuthorizedUserStateFileRights/)

  const saveSecBody = cs.slice(
    cs.indexOf('static FileSecurity BuildStateFileSecurityForSave('),
    cs.indexOf('static void SaveSharedState('),
  )
  assert.match(saveSecBody, /bool inUserDir = !String\.IsNullOrEmpty\(targetFile\) && IsPathInsideUserGrantsDirectory\(targetFile\);/)
  assert.match(saveSecBody, /BuildStateFileSecurity\(workspacePath,\s*!inUserDir(?:,\s*activeTrustedSandboxSids)?\)/)
  assert.match(saveSecBody, /EnumerateWorkspaceAuthorizedUserSids\(workspacePath(?:,\s*activeTrustedSandboxSids)?\)/)
  assert.match(saveSecBody, /AuthorizedUserStateFileRights/)

  const saveBody = cs.slice(
    cs.indexOf('static void SaveSharedState('),
    cs.indexOf('static string SharedStateFile('),
  )
  assert.match(saveBody, /MoveFileExW\(tmp,\s*file,\s*MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH\)/)

  // Behavioral Win32 ACL + cross-account joining simulator (enforcing actual
  // Win32 access checks for READ_CONTROL, READ_DATA, DELETE, WRITE_DAC!).
  function enumerateAuthorizedUsers(ws) {
    if (!ws || ws.reparse || ws.dacl === null) return []
    const candidates = []
    for (const ace of ws.dacl) {
      if (ace.inheritOnly || ace.type !== 'allow') continue
      if (isBroad(ace.sid) || ace.sid === SYSTEM || ace.sid === ADMINS) continue
      if (!isIndividualUserSid(ace.sid)) continue
      if (!candidates.includes(ace.sid)) candidates.push(ace.sid)
    }
    return candidates.filter(sid => workspaceAuthorizesUserSid(ws, sid))
  }

  function buildStateDacl({ ws, currentUser, inUserDir }) {
    const dacl = new Map()
    dacl.set(SYSTEM, FULL_CONTROL)
    dacl.set(ADMINS, FULL_CONTROL)
    dacl.set(currentUser, FULL_CONTROL)
    if (ws && ws.owner && !dacl.has(ws.owner)) dacl.set(ws.owner, FULL_CONTROL)
    if (!inUserDir && ws) {
      for (const peer of enumerateAuthorizedUsers(ws)) {
        if (!dacl.has(peer)) dacl.set(peer, AUTHORIZED_USER_STATE_RIGHTS)
      }
    }
    return dacl
  }

  function hasAccess(file, actor, requiredBits) {
    if (actor === SYSTEM || actor === ADMINS) return true
    const mask = file.dacl.get(actor) ?? 0
    return ((mask & requiredBits) >>> 0) === (requiredBits >>> 0)
  }

  function verifyPhase1AndPhase2({ file, ws, actor, inUserDir }) {
    // Actor needs READ_CONTROL to inspect owner + DACL!
    if (!hasAccess(file, actor, READ_CONTROL)) {
      throw Object.assign(Error('ERROR_ACCESS_DENIED reading state file security'), { code: 'EACCES' })
    }
    if (!file.owner || isBroad(file.owner)) return false
    const userDirAllowed = new Set([SYSTEM, ADMINS, actor])
    if (inUserDir && !userDirAllowed.has(file.owner)) return false
    const trusted = new Set([SYSTEM, ADMINS, actor])
    if (ws && ws.owner) trusted.add(ws.owner)
    if (!trusted.has(file.owner)) {
      if (!ws || !workspaceAuthorizesUserSid(ws, file.owner)) return false
      trusted.add(file.owner)
    }
    for (const [sid, mask] of file.dacl.entries()) {
      if (((expandGeneric(mask) & STATE_WRITE_ACCESS_MASK) >>> 0) === 0) continue
      if (isBroad(sid)) return false
      if (inUserDir && !userDirAllowed.has(sid)) return false
      if (!trusted.has(sid)) {
        if (!ws || !workspaceAuthorizesUserSid(ws, sid)) return false
        trusted.add(sid)
      }
    }
    return true
  }

  // Workspace owned by User A, authorizing B and D, plus broad Users & named DevGroup
  // (which MUST NEVER be added to the state file DACL!) and NOT authorizing C.
  const wsShared = {
    owner: USER_A,
    reparse: false,
    dacl: [
      { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL },
      { type: 'allow', sid: ADMINS, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_A, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_B, mask: MODIFY },
      { type: 'allow', sid: USER_D, mask: READ_AND_EXECUTE },
      { type: 'allow', sid: USERS, mask: READ_AND_EXECUTE },
      { type: 'allow', sid: LOCAL_GROUP_DEV, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_C, mask: READ_ATTRIBUTES }, // insufficient!
    ],
  }

  // Order 1 (Exact Pi R8 #14 repro): Owner A launches FIRST, then User B joins!
  {
    let stateFile = {
      owner: USER_A,
      dacl: buildStateDacl({ ws: wsShared, currentUser: USER_A, inUserDir: false }),
      holders: ['A-1'],
    }
    // Verify ACL contents created by Owner A:
    assert.equal(stateFile.dacl.get(USER_A), FULL_CONTROL)
    assert.equal(stateFile.dacl.get(USER_B), AUTHORIZED_USER_STATE_RIGHTS,
      'Owner A state file MUST grant authorized User B read/write/READ_CONTROL/delete')
    assert.equal(stateFile.dacl.get(USER_D), AUTHORIZED_USER_STATE_RIGHTS,
      'Owner A state file MUST grant authorized User D read/write/READ_CONTROL/delete')
    assert.equal((stateFile.dacl.get(USER_B) & (WRITE_DAC | WRITE_OWNER)) >>> 0, 0,
      'Peer authorized User B MUST NOT receive WRITE_DAC or WRITE_OWNER')
    assert.equal(stateFile.dacl.has(USER_C), false, 'Unauthorized User C must receive NO ACE')
    assert.equal(stateFile.dacl.has(USERS), false, 'Broad BuiltinUsers group must receive NO ACE')
    assert.equal(stateFile.dacl.has(LOCAL_GROUP_DEV), false, 'Named group DevGroup must receive NO ACE')

    // User B joins A-first state file: inspects security (READ_CONTROL), reads JSON (READ_DATA),
    // and replaces atomically via MoveFileExW (requires DELETE on existing file — NO WRITE_DAC)!
    assert.equal(verifyPhase1AndPhase2({ file: stateFile, ws: wsShared, actor: USER_B, inUserDir: false }), true)
    assert.equal(hasAccess(stateFile, USER_B, READ_DATA | READ_CONTROL | DELETE_RIGHT), true)
    assert.equal(hasAccess(stateFile, USER_B, WRITE_DAC), false)
    assert.equal(hasAccess(stateFile, USER_B, WRITE_OWNER), false)
    // Atomic MoveFileExW replacement by User B:
    stateFile = {
      owner: USER_B,
      dacl: buildStateDacl({ ws: wsShared, currentUser: USER_B, inUserDir: false }),
      holders: ['A-1', 'B-1'],
    }

    // User A exits while B is still running: inspects security, reads JSON, updates via MoveFileExW!
    assert.equal(verifyPhase1AndPhase2({ file: stateFile, ws: wsShared, actor: USER_A, inUserDir: false }), true)
    assert.equal(hasAccess(stateFile, USER_A, READ_DATA | READ_CONTROL | DELETE_RIGHT), true)
    stateFile = {
      owner: USER_A,
      dacl: buildStateDacl({ ws: wsShared, currentUser: USER_A, inUserDir: false }),
      holders: ['B-1'],
    }

    // User B exits last: verifies, reads, deletes state file (DELETE right present)!
    assert.equal(verifyPhase1AndPhase2({ file: stateFile, ws: wsShared, actor: USER_B, inUserDir: false }), true)
    assert.equal(hasAccess(stateFile, USER_B, DELETE_RIGHT), true)
  }

  // Order 2: User B launches FIRST, then Owner A joins (remains fully functional!).
  {
    let stateFile = {
      owner: USER_B,
      dacl: buildStateDacl({ ws: wsShared, currentUser: USER_B, inUserDir: false }),
      holders: ['B-1'],
    }
    assert.equal(verifyPhase1AndPhase2({ file: stateFile, ws: wsShared, actor: USER_A, inUserDir: false }), true)
    assert.equal(hasAccess(stateFile, USER_A, READ_DATA | READ_CONTROL | DELETE_RIGHT), true)
    assert.equal(verifyPhase1AndPhase2({ file: stateFile, ws: wsShared, actor: USER_D, inUserDir: false }), true)
    assert.equal(hasAccess(stateFile, USER_D, READ_DATA | READ_CONTROL | DELETE_RIGHT), true)
  }

  // Order 3: Admin-owned shared workspace (neither A nor B is owner) — A-first -> B joins -> D joins!
  {
    const wsAdminOwned = {
      owner: ADMINS,
      reparse: false,
      dacl: [
        { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL },
        { type: 'allow', sid: ADMINS, mask: FULL_CONTROL },
        { type: 'allow', sid: USER_A, mask: MODIFY },
        { type: 'allow', sid: USER_B, mask: MODIFY },
        { type: 'allow', sid: USER_D, mask: READ_AND_EXECUTE },
      ],
    }
    const stateFile = {
      owner: USER_A,
      dacl: buildStateDacl({ ws: wsAdminOwned, currentUser: USER_A, inUserDir: false }),
      holders: ['A-1'],
    }
    assert.equal(stateFile.dacl.get(USER_B), AUTHORIZED_USER_STATE_RIGHTS)
    assert.equal(stateFile.dacl.get(USER_D), AUTHORIZED_USER_STATE_RIGHTS)
    assert.equal(verifyPhase1AndPhase2({ file: stateFile, ws: wsAdminOwned, actor: USER_B, inUserDir: false }), true)
    assert.equal(verifyPhase1AndPhase2({ file: stateFile, ws: wsAdminOwned, actor: USER_D, inUserDir: false }), true)
  }

  // Security guard: state file granting write/delete to unauthorized User C, DevGroup, or broad group is REJECTED!
  for (const badTrustee of [USER_C, LOCAL_GROUP_DEV, USERS, AUTH_USERS, WORLD]) {
    const badDacl = buildStateDacl({ ws: wsShared, currentUser: USER_A, inUserDir: false })
    badDacl.set(badTrustee, AUTHORIZED_USER_STATE_RIGHTS)
    assert.equal(
      verifyPhase1AndPhase2({ file: { owner: USER_A, dacl: badDacl }, ws: wsShared, actor: USER_A, inUserDir: false }),
      false,
      `Phase-2 verification MUST reject state file granting write/delete to ${badTrustee}`,
    )
  }

  // Security guard: workspace with group DENY before User B ALLOW does NOT grant User B a state-file ACE!
  const wsGroupDeniedB = {
    owner: USER_A,
    reparse: false,
    dacl: [
      { type: 'deny', sid: LOCAL_GROUP_DEV, mask: READ_AND_EXECUTE },
      { type: 'allow', sid: USER_B, mask: FULL_CONTROL },
    ],
  }
  const deniedDacl = buildStateDacl({ ws: wsGroupDeniedB, currentUser: USER_A, inUserDir: false })
  assert.equal(deniedDacl.has(USER_B), false, 'Group-denied User B MUST NOT receive a state-file ACE')
})

// ---------------------------------------------------------------------------
// 4. [DSH R11 #5 (P1)] Live NTFS File-ID === state.FileIdentity MUST be
//    verified BEFORE restoring Mandatory Integrity Label in
//    RestoreSharedPathOriginals, ReleasePathStateCore, and
//    SweepOrphanSharedStates! If a replacement directory was recreated at the
//    same path, NEVER restore the old label onto it; only clean up the stale
//    state record!
// ---------------------------------------------------------------------------
test('[DSH R11 #5] RestoreSharedPathOriginals, ReleasePathState, and SweepOrphanSharedStates verify live NTFS File-ID before restoring label and only delete stale records on replacement dir', () => {
  const cs = csSource()

  const matchLiveBody = cs.slice(
    cs.indexOf('static LiveIdentityStatus CheckLiveFileIdentity('),
    cs.indexOf('static bool IsSameOrDescendant('),
  )
  assert.ok(matchLiveBody.length > 0)
  assert.match(matchLiveBody, /TryGetLiveNtfsFileIdStrict\(targetPath,(?:\s*normalizedExpected,)?\s*out liveFileId,\s*out targetMissing,\s*out isReparse\)/)
  assert.match(matchLiveBody, /String\.Equals\(liveFileId,\s*(?:expectedFileIdentity|normalizedExpected),\s*StringComparison\.Ordinal\)/)
  assert.match(matchLiveBody, /return CheckLiveFileIdentity\(targetPath,\s*expectedFileIdentity\) == LiveIdentityStatus\.Match;/)

  const restoreBody = cs.slice(
    cs.indexOf('static void RestoreSharedPathOriginals('),
    cs.indexOf('static List<PathHolder> PruneLiveHolders('),
  )
  assert.ok(restoreBody.length > 0)
  const checkIdx = restoreBody.indexOf('if (!MatchesLiveFileIdentity(targetPath, state.FileIdentity)) return;')
  const labelIdx = restoreBody.indexOf('RestoreMandatoryLabel(targetPath, state.OriginalLabelSddl, state.FileIdentity);')
  assert.ok(checkIdx > 0 && labelIdx > checkIdx,
    'RestoreSharedPathOriginals MUST verify MatchesLiveFileIdentity BEFORE RestoreMandatoryLabel')

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathState('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.match(releaseBody, /if \(legacyRestoreLabel(?: && CheckLiveFileIdentity\(workspace,\s*expectedFileIdentity\) == LiveIdentityStatus\.Match\)|\)[\s\S]*?CheckLiveFileIdentity\(workspace,\s*expectedFileIdentity\) == LiveIdentityStatus\.Match\))/s)
  assert.match(releaseBody, /string restoreTargetPath = ResolveLiveTargetPathForIdentity\(workspace,\s*loadedStates,\s*restoreTargetIdentity,\s*out liveStatus\);/)

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(sweepBody, /liveStatus = CheckLiveFileIdentity\(state\.CanonicalPath,\s*labelRestoreFileIdentity\);/)
  assert.match(sweepBody, /liveStatus = CheckLiveFileIdentity\(liveExact,\s*labelRestoreFileIdentity\);/)

  const undoBody = cs.slice(
    cs.indexOf('static void Undo('),
    cs.indexOf('static void SweepStaleJournals('),
  )
  assert.match(undoBody, /ReleasePathStateForIdentity\(primaryDir,\s*fallbackUserDir,\s*workspace,\s*id,\s*restoreLabel,\s*originalLabel,\s*expectedFileIdentity\)/)

  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.match(provisionBody, /(?:if \(!String\.IsNullOrEmpty\(sharedState\.FileIdentity\)\)\s*\{\s*writer\.Write\(sharedState\.FileIdentity\);\s*\}|writer\.Write\(sharedState\.FileIdentity != null \? sharedState\.FileIdentity : ""\);|WorkspaceFileIdentity = sharedState\.FileIdentity != null \? sharedState\.FileIdentity : "")/s)

  // Behavioral simulation for replacement directory across ALL 3 paths.
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const HIGH = 'S:(ML;;NW;;;HI)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  function createReplacementSim() {
    let dir = { path: 'C:\\Data\\Work', fid: '100:0:800', label: LOW, reparse: false }
    const states = new Map()
    const restoreCalls = []

    const matchesLive = (targetPath, expectedFid) => {
      if (!dir || dir.path !== targetPath || dir.reparse) return false
      if (!expectedFid) return false
      return dir.fid === expectedFid
    }

    const restoreOriginals = (targetPath, st) => {
      if (!st || !st.appliedLowLabel) return
      if (!matchesLive(targetPath, st.fileIdentity)) return
      restoreCalls.push({ path: targetPath, label: st.originalLabelSddl })
      dir.label = st.originalLabelSddl
    }

    const releaseForIdentity = (targetPath, profile, expectedFid) => {
      const hash = sha256Hex('FID:' + expectedFid)
      const st = states.get(hash)
      if (!st) return
      st.holders = st.holders.filter(h => h.id !== profile)
      if (st.holders.length === 0) {
        if (st.appliedLowLabel && matchesLive(targetPath, st.fileIdentity)) {
          restoreOriginals(targetPath, st)
        }
        states.delete(hash)
      }
    }

    const sweep = () => {
      for (const [hash, st] of [...states.entries()]) {
        if (st.holders.length === 0) {
          if (st.appliedLowLabel && matchesLive(st.canonicalPath, st.fileIdentity)) {
            restoreOriginals(st.canonicalPath, st)
          }
          states.delete(hash)
        }
      }
    }

    return {
      get dir() { return dir },
      replaceDir(newDir) { dir = newDir },
      states,
      restoreCalls,
      restoreOriginals,
      releaseForIdentity,
      sweep,
    }
  }

  // Case 1: Replacement directory recreated at same path (FID 800 -> FID 899, label HIGH) during Release!
  {
    const sim = createReplacementSim()
    const h800 = sha256Hex('FID:100:0:800')
    sim.states.set(h800, { canonicalPath: 'C:\\Data\\Work', fileIdentity: '100:0:800', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ id: 'p1' }] })
    sim.replaceDir({ path: 'C:\\Data\\Work', fid: '100:0:899', label: HIGH, reparse: false })

    sim.releaseForIdentity('C:\\Data\\Work', 'p1', '100:0:800')
    assert.equal(sim.dir.label, HIGH, 'ReleasePathState MUST NOT restore old label onto replacement directory')
    assert.equal(sim.restoreCalls.length, 0)
    assert.equal(sim.states.has(h800), false, 'Stale File-ID state record MUST still be cleaned up')
  }

  // Case 2: Replacement directory recreated after crash -> SweepOrphanSharedStates cleans stale record WITHOUT restoring label!
  {
    const sim = createReplacementSim()
    const h800 = sha256Hex('FID:100:0:800')
    sim.states.set(h800, { canonicalPath: 'C:\\Data\\Work', fileIdentity: '100:0:800', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [] })
    sim.replaceDir({ path: 'C:\\Data\\Work', fid: '100:0:899', label: HIGH, reparse: false })

    sim.sweep()
    assert.equal(sim.dir.label, HIGH, 'SweepOrphanSharedStates MUST NOT restore old label onto replacement directory')
    assert.equal(sim.restoreCalls.length, 0)
    assert.equal(sim.states.has(h800), false, 'SweepOrphanSharedStates MUST clean up stale record')
  }

  // Case 3: Direct RestoreSharedPathOriginals on replacement dir OR reparse point is a no-op!
  {
    const sim = createReplacementSim()
    sim.replaceDir({ path: 'C:\\Data\\Work', fid: '100:0:899', label: HIGH, reparse: false })
    sim.restoreOriginals('C:\\Data\\Work', { fileIdentity: '100:0:800', originalLabelSddl: MEDIUM, appliedLowLabel: true })
    assert.equal(sim.dir.label, HIGH)
    assert.equal(sim.restoreCalls.length, 0)

    sim.replaceDir({ path: 'C:\\Data\\Work', fid: '100:0:800', label: HIGH, reparse: true })
    sim.restoreOriginals('C:\\Data\\Work', { fileIdentity: '100:0:800', originalLabelSddl: MEDIUM, appliedLowLabel: true })
    assert.equal(sim.dir.label, HIGH, 'Reparse point at same path must never be modified')
    assert.equal(sim.restoreCalls.length, 0)
  }

  // Case 4: Same live File-ID -> restores MEDIUM and removes state cleanly!
  {
    const sim = createReplacementSim()
    const h800 = sha256Hex('FID:100:0:800')
    sim.states.set(h800, { canonicalPath: 'C:\\Data\\Work', fileIdentity: '100:0:800', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ id: 'p1' }] })
    sim.releaseForIdentity('C:\\Data\\Work', 'p1', '100:0:800')
    assert.equal(sim.dir.label, MEDIUM)
    assert.equal(sim.restoreCalls.length, 1)
    assert.equal(sim.states.size, 0)
  }
})

// ---------------------------------------------------------------------------
// 5. [DSH R11 #13 (P2)] Phase-1 pre-read trust enforces non-reparse regular
//    file, <= 1 MiB, non-NULL DACL, non-broad owner, zero broad write ACEs,
//    AND restricts %LOCALAPPDATA% strictly to {SYSTEM, Admins, currentUserSid},
//    while letting non-broad User B's %ProgramData% record reach Phase-2
//    WorkspaceAuthorizesUserSid so Owner A can sweep User B's dead holders!
// ---------------------------------------------------------------------------
test('[DSH R11 #13] Phase-1 VerifyPreReadStateFile lets authorized User B %ProgramData% record reach Phase-2 during Owner A sweep while locking %LOCALAPPDATA% to {SYSTEM, Admins, currentUserSid}', () => {
  const cs = csSource()

  const preReadBody = cs.slice(
    cs.indexOf('static void VerifyPreReadStateFile('),
    cs.indexOf('static SharedPathState LoadSharedState('),
  )
  assert.ok(preReadBody.length > 0)
  assert.match(preReadBody, /bool inUserDir = IsPathInsideUserGrantsDirectory\(statePath\);/)
  assert.match(preReadBody, /if \(inUserDir\)[\s\S]*?!fileOwner\.Equals\(systemSid\) && !fileOwner\.Equals\(adminsSid\) && !fileOwner\.Equals\(currentUserSid\)/s)
  assert.match(preReadBody, /if \(inUserDir\)[\s\S]*?!sid\.Equals\(systemSid\) && !sid\.Equals\(adminsSid\) && !sid\.Equals\(currentUserSid\)/s)

  const trustedBody = cs.slice(
    cs.indexOf('static bool IsTrustedStateFile('),
    cs.indexOf('static string EnsureSharedGrantsDir('),
  )
  assert.match(trustedBody, /bool inUserDir = IsPathInsideUserGrantsDirectory\(statePath\);/)
  assert.match(trustedBody, /if \(inUserDir && !SidInList\(fileOwner,\s*userDirAllowed\)\) return false;/)
  assert.match(trustedBody, /if \(inUserDir && !SidInList\(sid,\s*userDirAllowed\)\) return false;/)

  // Behavioral Phase-1 + Phase-2 sweep simulation.
  const wsA = {
    path: 'C:\\WorkA',
    fid: '100:0:50',
    owner: USER_A,
    reparse: false,
    dacl: [
      { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL },
      { type: 'allow', sid: ADMINS, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_A, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_B, mask: MODIFY },
    ],
  }

  function phase1Gate({ file, currentUser, inUserDir }) {
    if (file.reparse) throw Error('REPARSE')
    if (file.isDir) throw Error('IS_DIR')
    if (file.size > 1024 * 1024) throw Error('TOO_LARGE')
    if (file.dacl === null) throw Error('NULL_DACL')
    if (!file.owner || isBroad(file.owner)) throw Error('BROAD_OWNER')
    const userDirAllowed = new Set([SYSTEM, ADMINS, currentUser])
    if (inUserDir && !userDirAllowed.has(file.owner)) throw Error('USER_DIR_UNTRUSTED_OWNER')
    for (const [sid, mask] of file.dacl.entries()) {
      if (((expandGeneric(mask) & STATE_WRITE_ACCESS_MASK) >>> 0) === 0) continue
      if (isBroad(sid)) throw Error('BROAD_WRITER')
      if (inUserDir && !userDirAllowed.has(sid)) throw Error('USER_DIR_UNTRUSTED_WRITER')
    }
  }

  function phase2Trust({ file, ws, currentUser, inUserDir }) {
    const userDirAllowed = new Set([SYSTEM, ADMINS, currentUser])
    if (inUserDir && !userDirAllowed.has(file.owner)) return false
    const trusted = new Set([SYSTEM, ADMINS, currentUser, ws.owner])
    if (!trusted.has(file.owner)) {
      if (!workspaceAuthorizesUserSid(ws, file.owner)) return false
      trusted.add(file.owner)
    }
    for (const [sid, mask] of file.dacl.entries()) {
      if (((expandGeneric(mask) & STATE_WRITE_ACCESS_MASK) >>> 0) === 0) continue
      if (isBroad(sid)) return false
      if (inUserDir && !userDirAllowed.has(sid)) return false
      if (!trusted.has(sid)) {
        if (!workspaceAuthorizesUserSid(ws, sid)) return false
        trusted.add(sid)
      }
    }
    return true
  }

  const bRecordInProgramData = {
    reparse: false,
    isDir: false,
    size: 256,
    owner: USER_B,
    dacl: new Map([
      [SYSTEM, FULL_CONTROL],
      [ADMINS, FULL_CONTROL],
      [USER_A, FULL_CONTROL],
      [USER_B, FULL_CONTROL],
    ]),
  }

  // Owner A sweeping authorized User B's dead record in %ProgramData%: Phase 1 PASSES -> Phase 2 PASSES!
  assert.doesNotThrow(() => phase1Gate({ file: bRecordInProgramData, currentUser: USER_A, inUserDir: false }))
  assert.equal(phase2Trust({ file: bRecordInProgramData, ws: wsA, currentUser: USER_A, inUserDir: false }), true)

  // Unauthorized User C's record in %ProgramData%: Phase 1 defers non-broad C -> Phase 2 REJECTS!
  const cRecordInProgramData = {
    ...bRecordInProgramData,
    owner: USER_C,
    dacl: new Map([[SYSTEM, FULL_CONTROL], [ADMINS, FULL_CONTROL], [USER_C, FULL_CONTROL]]),
  }
  assert.doesNotThrow(() => phase1Gate({ file: cRecordInProgramData, currentUser: USER_A, inUserDir: false }))
  assert.equal(phase2Trust({ file: cRecordInProgramData, ws: wsA, currentUser: USER_A, inUserDir: false }), false)

  // In %LOCALAPPDATA%, even workspace-authorized User B as owner OR writer is REJECTED at Phase 1!
  assert.throws(
    () => phase1Gate({ file: bRecordInProgramData, currentUser: USER_A, inUserDir: true }),
    /USER_DIR_UNTRUSTED_OWNER/,
  )
  const aOwnedWithBWriterInLocalAppData = { ...bRecordInProgramData, owner: USER_A }
  assert.throws(
    () => phase1Gate({ file: aOwnedWithBWriterInLocalAppData, currentUser: USER_A, inUserDir: true }),
    /USER_DIR_UNTRUSTED_WRITER/,
  )
  assert.equal(
    phase2Trust({ file: aOwnedWithBWriterInLocalAppData, ws: wsA, currentUser: USER_A, inUserDir: true }),
    false,
  )

  // Strictly private record in %LOCALAPPDATA% ({SYSTEM, Admins, A}) passes both Phase 1 & Phase 2!
  const aPrivateLocal = {
    reparse: false,
    isDir: false,
    size: 128,
    owner: USER_A,
    dacl: new Map([[SYSTEM, FULL_CONTROL], [ADMINS, FULL_CONTROL], [USER_A, FULL_CONTROL]]),
  }
  assert.doesNotThrow(() => phase1Gate({ file: aPrivateLocal, currentUser: USER_A, inUserDir: true }))
  assert.equal(phase2Trust({ file: aPrivateLocal, ws: wsA, currentUser: USER_A, inUserDir: true }), true)
})

// ---------------------------------------------------------------------------
// 6. [DSH R11 #15 (P2)] IsStrictlySingleUserWorkspace gates per-user
//    %LOCALAPPDATA% fallback: permit ONLY when workspace owner === currentUser
//    AND every Allow ACE in the non-NULL DACL (ignoring inherit-only CREATOR
//    OWNER) targets ONLY {SYSTEM, Administrators, currentUserSid}!
// ---------------------------------------------------------------------------
test('[DSH R11 #15] IsStrictlySingleUserWorkspace gates per-user %LOCALAPPDATA% fallback so ALL shared/multi-user workspaces fail closed without admin %ProgramData%', () => {
  const cs = csSource()

  const singleUserBody = cs.slice(
    cs.indexOf('static bool IsStrictlySingleUserWorkspace('),
    cs.indexOf('static string SharedGrantsDirectory(string workspacePath, bool needsIntegrityLabelLock)'),
  )
  assert.ok(singleUserBody.length > 0)
  assert.match(singleUserBody, /CreateFileW\([\s\S]*?READ_CONTROL \| FILE_READ_ATTRIBUTES[\s\S]*?FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/s)
  assert.match(singleUserBody, /if \(\(fileInfo\.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT\) != 0\) return false;/)
  assert.match(singleUserBody, /GetSecurityInfo\(handle,\s*SE_FILE_OBJECT,\s*OWNER_SECURITY_INFORMATION \| DACL_SECURITY_INFORMATION/)
  assert.match(singleUserBody, /if \(!workspaceOwner\.Equals\(currentUserSid\)\) return false;/)
  assert.match(singleUserBody, /if \(daclPtr == IntPtr\.Zero\) return false;/)
  assert.match(singleUserBody, /if \(header\.AceType == ACCESS_DENIED_ACE_TYPE\) continue;/)
  assert.match(singleUserBody, /if \(header\.AceType != ACCESS_ALLOWED_ACE_TYPE \|\| header\.AceSize < 16\) return false;/)
  assert.match(singleUserBody, /acePrincipal\.IsWellKnown\(WellKnownSidType\.CreatorOwnerSid\) &&\s*\(header\.AceFlags & INHERIT_ONLY_ACE\) != 0/s)
  assert.match(singleUserBody, /acePrincipal\.IsWellKnown\(WellKnownSidType\.LocalSystemSid\) \|\|\s*acePrincipal\.IsWellKnown\(WellKnownSidType\.BuiltinAdministratorsSid\) \|\|\s*acePrincipal\.Equals\(currentUserSid\);/s)

  const sharedBody = cs.slice(
    cs.indexOf('static string SharedGrantsDirectory(string workspacePath, bool needsIntegrityLabelLock)'),
    cs.indexOf('sealed class PathHolder'),
  )
  assert.ok(sharedBody.length > 0)
  assert.match(sharedBody, /IsStrictlySingleUserWorkspace\(workspacePath,\s*currentUserSid\)/)

  // Behavioral decision matrix.
  function isStrictlySingleUserWorkspace(ws, currentUser) {
    if (!ws || !currentUser || ws.reparse || ws.owner !== currentUser || ws.dacl === null) return false
    for (const ace of ws.dacl) {
      if (ace.type === 'deny') continue
      if (ace.type !== 'allow') return false
      if (ace.sid === CREATOR_OWNER && ace.inheritOnly) continue
      if (ace.sid !== SYSTEM && ace.sid !== ADMINS && ace.sid !== currentUser) return false
    }
    return true
  }

  function selectGrantsDirectory({ adminDirPresent, ws, currentUser }) {
    if (adminDirPresent) return 'ProgramData'
    if (ws && ws.owner === currentUser && isStrictlySingleUserWorkspace(ws, currentUser)) {
      return `LocalAppData:${currentUser}`
    }
    throw Error('ADMIN_PROVISIONED_PROGRAMDATA_REQUIRED')
  }

  // Strictly single-user workspaces (with optional inherit-only CREATOR OWNER and DENY ACEs) succeed!
  for (const ws of [
    { owner: USER_A, reparse: false, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: USER_A }] },
    { owner: USER_A, reparse: false, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: USER_A }, { type: 'allow', sid: CREATOR_OWNER, inheritOnly: true }] },
    { owner: USER_A, reparse: false, dacl: [{ type: 'deny', sid: USER_B }, { type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: USER_A }] },
  ]) {
    assert.equal(selectGrantsDirectory({ adminDirPresent: false, ws, currentUser: USER_A }), `LocalAppData:${USER_A}`)
  }

  // ANY shared/multi-user workspace (even owned by currentUser A!) MUST fail closed without admin %ProgramData%!
  const nonSingleUserCases = [
    ['explicit-user-B', { owner: USER_A, reparse: false, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: USER_A }, { type: 'allow', sid: USER_B }] }],
    ['named-group', { owner: USER_A, reparse: false, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: USER_A }, { type: 'allow', sid: LOCAL_GROUP_DEV }] }],
    ['builtin-users', { owner: USER_A, reparse: false, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: USER_A }, { type: 'allow', sid: USERS }] }],
    ['authenticated-users', { owner: USER_A, reparse: false, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: USER_A }, { type: 'allow', sid: AUTH_USERS }] }],
    ['everyone', { owner: USER_A, reparse: false, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: USER_A }, { type: 'allow', sid: WORLD }] }],
    ['non-inherit-only-creator-owner', { owner: USER_A, reparse: false, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: USER_A }, { type: 'allow', sid: CREATOR_OWNER, inheritOnly: false }] }],
    ['null-dacl', { owner: USER_A, reparse: false, dacl: null }],
    ['callback-ace', { owner: USER_A, reparse: false, dacl: [{ type: 'allow', sid: USER_A }, { type: 'callback', sid: USER_A }] }],
    ['reparse-point', { owner: USER_A, reparse: true, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: USER_A }] }],
    ['different-owner', { owner: USER_B, reparse: false, dacl: [{ type: 'allow', sid: SYSTEM }, { type: 'allow', sid: ADMINS }, { type: 'allow', sid: USER_A }] }],
  ]
  for (const [label, ws] of nonSingleUserCases) {
    assert.throws(
      () => selectGrantsDirectory({ adminDirPresent: false, ws, currentUser: USER_A }),
      /ADMIN_PROVISIONED_PROGRAMDATA_REQUIRED/,
      `Non-single-user workspace (${label}) MUST fail closed without admin %ProgramData%`,
    )
    assert.equal(
      selectGrantsDirectory({ adminDirPresent: true, ws, currentUser: USER_A }),
      'ProgramData',
      `Admin-provisioned %ProgramData% MUST enable shared workspace (${label})`,
    )
  }
})

// ---------------------------------------------------------------------------
// 7. Strict C# 5.0 syntax compliance, zero %PUBLIC%, zero SetAccessControl,
//    zero HashSet<, zero =>, and exact lexical delimiter balance.
// ---------------------------------------------------------------------------
test('[Pi R8] WindowsLauncher.cs strictly obeys C# 5.0 syntax, zero %PUBLIC%, zero SetAccessControl, and balanced lexical delimiters', () => {
  const cs = csSource()
  assert.doesNotMatch(cs, /\$"/, 'No C# 6 interpolated strings')
  assert.doesNotMatch(cs, /\?\./, 'No C# 6 null-conditional operator')
  assert.doesNotMatch(cs, /\bout var\b/, 'No C# 7 inline out var')
  assert.doesNotMatch(cs, /\bnameof\(/, 'No C# 6 nameof(')
  assert.doesNotMatch(cs, /=>/, 'No lambda / expression-bodied members')
  assert.doesNotMatch(cs, /\bHashSet</, 'No System.Core HashSet<')
  assert.doesNotMatch(cs, /SetAccessControl/, 'No SetAccessControl')
  assert.doesNotMatch(cs, /%PUBLIC%/i, 'No %PUBLIC% reference')

  // Raw brace check and comment/string-stripped (), {}, [] balance check.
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
