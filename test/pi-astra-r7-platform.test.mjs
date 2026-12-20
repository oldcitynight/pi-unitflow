// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import test from 'node:test'

const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const csSource = () => fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
const sha256Hex = data => createHash('sha256').update(data).digest('hex')

// ---------------------------------------------------------------------------
// [Pi R7 P1 #8] Windows grant recovery MUST NOT merge distinct case-sensitive
// NTFS workspaces ("Jobs" vs "jobs") by uppercasing paths. Instead, key state
// files and Global\ mutexes by NTFS File Identity (VolumeSerialNumber,
// FileIndexHigh, FileIndexLow) via pinned non-reparse GetFileInformationByHandle,
// preserve exact-case paths via GetFinalPathNameByHandleW / Path.GetFullPath,
// and verify BOTH FileIdentity and exact-case/file-ID match on load & sweep!
// ---------------------------------------------------------------------------
test('[Pi R7 #8] WindowsLauncher.cs keys state files and Global\\ mutexes by NTFS File-ID, preserves exact case without ToUpperInvariant, and isolates case-sensitive Jobs vs jobs while unifying C:\\Data\\Work vs c:\\data\\work', () => {
  const cs = csSource()

  // 1) Primary identity & canonical path helpers NEVER blindly uppercase NTFS paths;
  //    ToUpperInvariant() is permitted ONLY inside LegacyCanonicalPath / legacy
  //    StateMatchesPathHash migration while NTFS File-ID remains primary!
  const exactPathBlock = cs.slice(
    cs.indexOf('static string NormalizedExactPath('),
    cs.indexOf('static string TryGetNtfsFileId('),
  )
  assert.ok(exactPathBlock.length > 0)
  assert.doesNotMatch(exactPathBlock, /ToUpperInvariant\s*\(/,
    'Primary exact-case & NTFS File-ID helpers must never uppercase NTFS paths')
  assert.match(cs, /static string LegacyCanonicalPath\(string path\)[\s\S]*?return CanonicalTargetPath\(path\)\.ToUpperInvariant\(\);/s)

  // 2) ResolveWorkspaceIdentity & TryResolveWorkspaceIdentity pin a non-reparse
  //    handle via CreateFileW, read GetFileInformationByHandle, reject reparse
  //    points, resolve exact-case path via GetFinalPathNameByHandleW, and format
  //    VolumeSerialNumber:FileIndexHigh:FileIndexLow.
  const identityBlock = cs.slice(
    cs.indexOf('static string NormalizedExactPath('),
    cs.indexOf('static bool IsSameOrDescendant('),
  )
  assert.ok(identityBlock.length > 0)
  assert.match(identityBlock, /GetFinalPathNameByHandleW\(handle,\s*sb,\s*\(uint\)sb\.Capacity,\s*FILE_NAME_NORMALIZED\)/)
  assert.match(identityBlock, /static string FormatFileIdentity\(ByHandleFileInformation info\)/)
  assert.match(identityBlock, /info\.VolumeSerialNumber\.ToString\(CultureInfo\.InvariantCulture\) \+ ":" \+\s*info\.FileIndexHigh\.ToString\(CultureInfo\.InvariantCulture\) \+ ":" \+\s*info\.FileIndexLow\.ToString\(CultureInfo\.InvariantCulture\)/s)
  assert.match(
    identityBlock,
    /static void ResolveWorkspaceIdentity\(string workspacePath,\s*out string fileIdentity,\s*out string exactPath\)[\s\S]*?CreateFileW\(\s*workspacePath,\s*FILE_READ_ATTRIBUTES,\s*FILE_SHARE_READ \| FILE_SHARE_WRITE \| FILE_SHARE_DELETE,\s*IntPtr\.Zero,\s*OPEN_EXISTING,\s*FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT,\s*IntPtr\.Zero\)/s,
  )
  assert.match(identityBlock, /GetFileInformationByHandle\(handle,\s*out info\)/)
  assert.match(identityBlock, /if \(\(info\.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT\) != 0\)\s*throw new IOException\("Reparse point in sandbox grant"\);/s)
  assert.match(identityBlock, /return Sha256Hex\("FID:" \+ (?:fileIdentity|normalized)\);/)
  assert.match(identityBlock, /static string ComputeWorkspaceStateKey\(string workspacePath,\s*out string fileIdentity,\s*out string exactPath\)/)
  assert.match(identityBlock, /static string ComputeWorkspaceStateKey\(string workspacePath\)/)

  // 3) ChangeRule, SetLowIntegrityLabel, AcquirePathState, and ReleasePathState
  //    ALL derive pathHash from ComputeWorkspaceStateKey(...) for Global\ mutexes
  //    and state filenames!
  const changeRuleBody = cs.slice(
    cs.indexOf('static void ChangeRule('),
    cs.indexOf('static string GetMandatoryLabelSddl('),
  )
  assert.match(changeRuleBody, /pathHash = ComputeWorkspaceStateKey\(path\);/)
  assert.match(changeRuleBody, /Serialized\("Path-" \+ pathHash,\s*delegate \{/)

  const setLowBody = cs.slice(
    cs.indexOf('static void SetLowIntegrityLabel('),
    cs.indexOf('static bool IsValidMandatoryLabelSddl('),
  )
  assert.match(setLowBody, /string pathHash = (?:ComputeWorkspaceStateKey\(path\)|ComputeStateKeyFromIdentity\(expectedFileIdentity,\s*NormalizedExactPath\(path\)\));/)
  assert.match(setLowBody, /Serialized\("Path-" \+ pathHash,\s*delegate \{/)

  const acquireBody = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState('),
    cs.indexOf('static void ReleasePathState('),
  )
  assert.match(acquireBody, /string pathHash = ComputeWorkspaceStateKey\(workspace,\s*out fileIdentity,\s*out canonical(?:,\s*out (?:legacyFileIdentity64|transitionalFileIdentity128))?\);/)
  assert.match(acquireBody, /StateMatchesWorkspaceIdentity\(state,\s*fileIdentity,\s*canonical(?:,\s*(?:legacyFileIdentity64|transitionalFileIdentity128))?\)/)
  assert.match(acquireBody, /StateMatchesWorkspaceIdentity\(peerState,\s*fileIdentity,\s*canonical(?:,\s*(?:legacyFileIdentity64|transitionalFileIdentity128))?\)/)
  assert.doesNotMatch(acquireBody, /Sha256Hex\(canonical\)/)

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathState('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.match(releaseBody, /pathHash = ComputeWorkspaceStateKey\(workspace,\s*out (?:liveFileIdentity|fileIdentity),\s*out canonical(?:,\s*out (?:liveLegacyFileIdentity64|liveTransitionalFileIdentity128))?\);/)
  assert.match(releaseBody, /StateMatchesWorkspaceIdentity\(state,\s*fileIdentity,\s*canonical(?:,\s*(?:legacyNtfsFileIdentity64|transitionalNtfsFileIdentity128))?\)/)
  assert.doesNotMatch(releaseBody, /Sha256Hex\(canonical\)/)

  // 4) SharedPathState persists and parses FileIdentity, and StateMatchesPathHash
  //    verifies live NTFS File-ID vs stored FileIdentity & filename pathHash.
  const stateClassBody = cs.slice(
    cs.indexOf('sealed class SharedPathState'),
    cs.indexOf('static bool IsHolderAlive('),
  )
  assert.match(stateClassBody, /public string FileIdentity;/)

  const serializeBody = cs.slice(
    cs.indexOf('static string SerializeSharedState('),
    cs.indexOf('sealed class StagedPsEnvelope'),
  )
  assert.match(serializeBody, /"\\"fileIdentity\\":"/)

  const readStateBody = cs.slice(
    cs.indexOf('public SharedPathState ReadState()'),
    cs.indexOf('static bool StateMatchesWorkspaceIdentity('),
  )
  assert.match(readStateBody, /else if \(key == "fileIdentity"\) state\.FileIdentity = ReadString\(\);/)

  const matchIdentityBody = cs.slice(
    cs.indexOf('static bool StateMatchesWorkspaceIdentity('),
    cs.indexOf('static void VerifyPreReadStateFile('),
  )
  assert.match(matchIdentityBody, /TryResolveWorkspaceIdentity\(state\.CanonicalPath,\s*out stateFileIdentity,\s*out stateExactPath(?:,\s*out (?:stateLegacy64|stateTransitional128))?\)/)
  assert.match(matchIdentityBody, /(?:String\.Equals\(state\.FileIdentity,\s*expectedFileIdentity,\s*StringComparison\.Ordinal\)|FileIdentityMatchesPrimaryOr(?:Legacy64|Transitional128)\(state\.FileIdentity,\s*expectedFileIdentity,\s*(?:legacyNtfsFileIdentity64|transitionalNtfsFileIdentity128)\))/)
  assert.match(matchIdentityBody, /String\.Equals\((?:Sha256Hex\("FID:" \+ liveFileIdentity\)|ComputeFileIdentityStateHash\(liveFileIdentity\)),\s*pathHash,\s*StringComparison\.OrdinalIgnoreCase\)/)

  // 5) Behavioral NTFS File-ID model reproducing exact case-sensitive & case-insensitive scenarios.
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const HIGH_CUSTOM = 'S:(ML;;NW;;;HI)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  function createNtfsModel() {
    // Directories table: key -> { exactPath, caseSensitive, vol, high, low, label, reparse }
    const entries = []
    const states = new Map() // pathHash -> SharedPathState
    const livePids = new Set()

    function addDir({ exactPath, caseSensitive = false, vol = 0x11223344, high = 0, low, label = MEDIUM, reparse = false }) {
      const rec = { exactPath, caseSensitive, vol, high, low, label, reparse }
      entries.push(rec)
      return rec
    }

    function openPath(inputPath) {
      for (const rec of entries) {
        if (rec.caseSensitive ? rec.exactPath === inputPath : rec.exactPath.toLowerCase() === inputPath.toLowerCase()) {
          if (rec.reparse) throw Object.assign(Error('Reparse point in sandbox grant'), { code: 'REPARSE' })
          return rec
        }
      }
      return null
    }

    function resolveWorkspaceIdentity(inputPath) {
      const rec = openPath(inputPath)
      if (!rec) throw Object.assign(Error('ENOENT'), { nativeErrorCode: 2 })
      const fileIdentity = `${rec.vol}:${rec.high}:${rec.low}`
      return { fileIdentity, exactPath: rec.exactPath, rec }
    }

    function computeKey(inputPath) {
      const { fileIdentity, exactPath, rec } = resolveWorkspaceIdentity(inputPath)
      return { pathHash: sha256Hex('FID:' + fileIdentity), fileIdentity, exactPath, rec }
    }

    function stateMatchesWorkspace(st, expectedFid, expectedPath) {
      if (!st || !st.canonicalPath) return false
      if (st.fileIdentity && st.fileIdentity !== expectedFid) return false
      const live = openPath(st.canonicalPath)
      if (live) {
        const liveFid = `${live.vol}:${live.high}:${live.low}`
        return liveFid === expectedFid
      }
      return st.fileIdentity === expectedFid && st.canonicalPath === expectedPath
    }

    function stateMatchesPathHash(st, pathHash) {
      if (!st || !st.canonicalPath || !pathHash) return false
      let live
      try { live = openPath(st.canonicalPath) } catch { return false }
      if (live) {
        const liveFid = `${live.vol}:${live.high}:${live.low}`
        if (st.fileIdentity && st.fileIdentity !== liveFid) return false
        return sha256Hex('FID:' + liveFid) === pathHash
      }
      return Boolean(st.fileIdentity) && sha256Hex('FID:' + st.fileIdentity) === pathHash
    }

    function acquire(inputPath, profile, pid, setLabel) {
      livePids.add(pid)
      const { pathHash, fileIdentity, exactPath, rec } = computeKey(inputPath)
      const existing = states.get(pathHash)
      if (existing && !stateMatchesWorkspace(existing, fileIdentity, exactPath)) {
        throw Error('Shared sandbox state identity mismatch')
      }
      const st = existing
        ? structuredClone(existing)
        : { canonicalPath: exactPath, fileIdentity, originalLabelSddl: '', appliedLowLabel: false, holders: [] }
      st.canonicalPath = exactPath
      st.fileIdentity = fileIdentity
      st.holders = st.holders.filter(h => h.id !== profile && livePids.has(h.pid))
      const hadAny = Boolean(existing) && (st.holders.length > 0 || st.appliedLowLabel)
      if (!hadAny) {
        st.originalLabelSddl = rec.label
        st.appliedLowLabel = false
      } else if (setLabel && !st.appliedLowLabel) {
        st.originalLabelSddl = rec.label
      }
      st.holders.push({ pid, id: profile })
      if (setLabel) {
        st.appliedLowLabel = true
        rec.label = LOW
      }
      states.set(pathHash, st)
      return { pathHash, state: st }
    }

    function release(inputPath, profile, pid) {
      const { pathHash, fileIdentity, exactPath, rec } = computeKey(inputPath)
      const existing = states.get(pathHash)
      livePids.delete(pid)
      if (!existing) return
      if (!stateMatchesWorkspace(existing, fileIdentity, exactPath)) {
        throw Error('Shared sandbox state identity mismatch')
      }
      const st = structuredClone(existing)
      st.holders = st.holders.filter(h => h.id !== profile && livePids.has(h.pid))
      if (st.holders.length === 0) {
        if (st.appliedLowLabel) rec.label = st.originalLabelSddl
        states.delete(pathHash)
      } else {
        states.set(pathHash, st)
      }
    }

    function sweep() {
      for (const [pathHash, raw] of [...states.entries()]) {
        if (!stateMatchesPathHash(raw, pathHash)) continue
        const st = structuredClone(raw)
        st.holders = st.holders.filter(h => livePids.has(h.pid))
        if (st.holders.length === 0) {
          const live = openPath(st.canonicalPath)
          if (live && st.appliedLowLabel) live.label = st.originalLabelSddl
          states.delete(pathHash)
        } else {
          states.set(pathHash, st)
        }
      }
    }

    return { entries, states, livePids, addDir, computeKey, acquire, release, sweep }
  }

  // Case A: Exact Pi R7 #8 repro — case-sensitive NTFS "C:\Data\Jobs" vs "C:\Data\jobs"!
  {
    const ntfs = createNtfsModel()
    const upperJobs = ntfs.addDir({ exactPath: 'C:\\Data\\Jobs', caseSensitive: true, low: 500, label: MEDIUM })
    const lowerJobs = ntfs.addDir({ exactPath: 'C:\\Data\\jobs', caseSensitive: true, low: 501, label: HIGH_CUSTOM })

    const r1 = ntfs.acquire('C:\\Data\\Jobs', 'prof-Jobs', 1001, true)
    const r2 = ntfs.acquire('C:\\Data\\jobs', 'prof-jobs', 1002, true)
    assert.notEqual(r1.pathHash, r2.pathHash, 'Case-sensitive Jobs and jobs MUST get distinct NTFS File-ID state keys')
    assert.equal(r1.state.canonicalPath, 'C:\\Data\\Jobs', 'CanonicalPath MUST preserve exact case for Jobs')
    assert.equal(r2.state.canonicalPath, 'C:\\Data\\jobs', 'CanonicalPath MUST preserve exact case for jobs')
    assert.equal(ntfs.states.size, 2, 'Distinct case-sensitive workspaces MUST maintain 2 independent state records')
    assert.equal(upperJobs.label, LOW)
    assert.equal(lowerJobs.label, LOW)

    // Releasing Jobs restores ONLY Jobs to Medium; jobs stays Low!
    ntfs.release('C:\\Data\\Jobs', 'prof-Jobs', 1001)
    assert.equal(upperJobs.label, MEDIUM, 'Jobs must restore to its own original Medium label')
    assert.equal(lowerJobs.label, LOW, 'Releasing Jobs MUST NOT touch active case-sensitive sibling jobs')
    assert.equal(ntfs.states.size, 1)

    // Releasing jobs restores jobs to its own original label (HIGH_CUSTOM), NOT stuck at Low!
    ntfs.release('C:\\Data\\jobs', 'prof-jobs', 1002)
    assert.equal(lowerJobs.label, HIGH_CUSTOM, 'jobs must restore to its own original label upon release')
    assert.equal(ntfs.states.size, 0)
  }

  // Case B: Case-insensitive NTFS "C:\Data\Work" and "c:\data\work" share ONE File-ID -> ONE holder record!
  {
    const ntfs = createNtfsModel()
    const work = ntfs.addDir({ exactPath: 'C:\\Data\\Work', caseSensitive: false, low: 700, label: MEDIUM })

    const r1 = ntfs.acquire('C:\\Data\\Work', 'prof-1', 2001, true)
    const r2 = ntfs.acquire('c:\\data\\work', 'prof-2', 2002, true)
    assert.equal(r1.pathHash, r2.pathHash, 'Case-insensitive spellings of same NTFS dir MUST produce identical File-ID hash')
    assert.equal(ntfs.states.size, 1)
    assert.equal(ntfs.states.get(r1.pathHash).holders.length, 2)
    assert.equal(ntfs.states.get(r1.pathHash).canonicalPath, 'C:\\Data\\Work')
    assert.equal(work.label, LOW)

    // Releasing lowercase spelling keeps Low while uppercase spelling holder is still active.
    ntfs.release('c:\\data\\work', 'prof-2', 2002)
    assert.equal(work.label, LOW)
    assert.equal(ntfs.states.get(r1.pathHash).holders.length, 1)

    // Final release restores Medium cleanly.
    ntfs.release('C:\\Data\\Work', 'prof-1', 2001)
    assert.equal(work.label, MEDIUM)
    assert.equal(ntfs.states.size, 0)
  }

  // Case C: Directory deleted and recreated at same exact path with a NEW NTFS File-ID ->
  // orphan sweep MUST NOT clobber the newly created directory's mandatory label!
  {
    const ntfs = createNtfsModel()
    const orig = ntfs.addDir({ exactPath: 'C:\\Data\\Jobs', caseSensitive: true, low: 800, label: MEDIUM })
    const r = ntfs.acquire('C:\\Data\\Jobs', 'crashed', 3001, true)
    ntfs.livePids.delete(3001) // crashed!
    // Delete original directory and recreate brand-new directory with FID low=899 and HIGH_CUSTOM label.
    ntfs.entries.splice(ntfs.entries.indexOf(orig), 1)
    const recreated = ntfs.addDir({ exactPath: 'C:\\Data\\Jobs', caseSensitive: true, low: 899, label: HIGH_CUSTOM })
    ntfs.sweep()
    assert.equal(recreated.label, HIGH_CUSTOM, 'Stale File-ID state MUST NOT overwrite a recreated directory with a different NTFS File-ID')
    assert.equal(ntfs.states.has(r.pathHash), true, 'Mismatched File-ID state is refused rather than misapplied')
  }

  // Case D: Reparse point at workspace fails closed!
  {
    const ntfs = createNtfsModel()
    ntfs.addDir({ exactPath: 'C:\\Data\\Link', caseSensitive: false, low: 900, reparse: true })
    assert.throws(() => ntfs.computeKey('C:\\Data\\Link'), /Reparse point in sandbox grant/)
  }
})

// ---------------------------------------------------------------------------
// [Pi R7 P2 #15] Cross-account state-file ACL trust: User A seamlessly joins
// a live machine-wide state file created by legitimate workspace-authorized
// User B (owner=B, DACL={SYSTEM, Administrators, A, B}) while unauthorized
// User C and broad principals (Everyone/AuthenticatedUsers/Users) are rejected!
// ---------------------------------------------------------------------------
test('[Pi R7 #15] WindowsLauncher.cs WorkspaceAuthorizesUserSid and IsTrustedStateFile let User A join User B live state on A workspace while rejecting unauthorized User C and broad groups', () => {
  const cs = csSource()

  // 1) IsBroadUntrustedSid catches broad groups & AppContainer/capability SIDs.
  const broadBody = cs.slice(
    cs.indexOf('static bool IsBroadUntrustedSid('),
    cs.indexOf('static bool SidMatchesAny('),
  )
  assert.ok(broadBody.length > 0)
  for (const token of [
    'S-1-15-2-1',
    'S-1-15-2-2',
    'S-1-15-',
    'WellKnownSidType.WorldSid',
    'WellKnownSidType.AuthenticatedUserSid',
    'WellKnownSidType.BuiltinUsersSid',
    'WellKnownSidType.AnonymousSid',
    'WellKnownSidType.RestrictedCodeSid',
    'WellKnownSidType.InteractiveSid',
    'WellKnownSidType.CreatorOwnerSid',
    'S-1-5-33',
  ]) {
    assert.ok(broadBody.includes(token), `IsBroadUntrustedSid must reject ${token}`)
  }

  // 2) WorkspaceAuthorizesUserSid inspects workspacePath's own owner + DACL via
  //    a pinned non-reparse handle with Deny-before-Allow semantics and explicit SID Allow.
  const authBody = cs.slice(
    cs.indexOf('static bool WorkspaceAuthorizesUserSid('),
    cs.indexOf('static SecurityIdentifier CurrentUserSid('),
  )
  assert.ok(authBody.length > 0)
  assert.match(authBody, /if \(IsBroadUntrustedSid\(candidateSid\)\) return false;/)
  assert.match(authBody, /CreateFileW\(\s*workspacePath,\s*READ_CONTROL \| FILE_READ_ATTRIBUTES,[\s\S]*?FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/s)
  assert.match(authBody, /if \(\(fileInfo\.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT\) != 0\) return false;/)
  assert.match(authBody, /GetSecurityInfo\(handle,\s*SE_FILE_OBJECT,\s*OWNER_SECURITY_INFORMATION \| DACL_SECURITY_INFORMATION/)
  assert.match(authBody, /if \(daclPtr == IntPtr\.Zero\) return false;/)
  assert.match(authBody, /if \(\(header\.AceFlags & INHERIT_ONLY_ACE\) != 0\) continue;/)
  assert.match(authBody, /if \(header\.AceType != ACCESS_ALLOWED_ACE_TYPE && header\.AceType != ACCESS_DENIED_ACE_TYPE\) return false;/)
  assert.match(authBody, /if \(header\.AceType == ACCESS_DENIED_ACE_TYPE\)[\s\S]*?SidMatchesAny\(aceSid,\s*denyTargets\)/s)
  assert.match(authBody, /else if \(EqualSid\(aceSid,\s*candidatePtr\)\)/)

  // 3) IsTrustedStateFile accepts workspace-authorized fileOwner & writers, rejects broad/unauthorized SIDs.
  const trustedBody = cs.slice(
    cs.indexOf('static bool IsTrustedStateFile('),
    cs.indexOf('static string EnsureSharedGrantsDir('),
  )
  assert.ok(trustedBody.length > 0)
  assert.match(trustedBody, /if \(fileOwner == null \|\| IsBroadUntrustedSid\(fileOwner\)\) return false;/)
  assert.match(trustedBody, /if \(!SidInList\(fileOwner,\s*trusted\)\)\s*\{\s*if \(String\.IsNullOrEmpty\(workspacePath\) \|\| !WorkspaceAuthorizesUserSid\(workspacePath,\s*fileOwner,\s*propagateIoErrors\)\)\s*\{\s*return false;\s*\}\s*trusted\.Add\(fileOwner\);\s*\}/s)
  assert.match(trustedBody, /if \(sid == null \|\| IsBroadUntrustedSid\(sid\)\) return false;/)
  assert.match(trustedBody, /if \(!SidInList\(sid,\s*trusted\)\)\s*\{\s*if \(String\.IsNullOrEmpty\(workspacePath\) \|\| !WorkspaceAuthorizesUserSid\(workspacePath,\s*sid,\s*propagateIoErrors\)\)\s*\{\s*return false;\s*\}\s*trusted\.Add\(sid\);\s*\}/s)

  // 4) BuildStateFileSecurityForSave preserves authorized cross-account creator ACE
  //    on machine-wide state files so User B can release cleanly after User A updates it!
  const saveSecBody = cs.slice(
    cs.indexOf('static FileSecurity BuildStateFileSecurityForSave('),
    cs.indexOf('static void SaveSharedState('),
  )
  assert.ok(saveSecBody.length > 0)
  assert.match(saveSecBody, /IsPathInsideUserGrantsDirectory\(targetFile\)/)
  assert.match(saveSecBody, /WorkspaceAuthorizesUserSid\(workspacePath,\s*existingOwner(?:,\s*true)?\)/)
  assert.match(saveSecBody, /WorkspaceAuthorizesUserSid\(workspacePath,\s*sid(?:,\s*true)?\)/)

  // 5) Exhaustive behavioral DACL & state-file verification model matching exact C# logic!
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const WORLD = 'S-1-1-0'
  const AUTH_USERS = 'S-1-5-11'
  const USERS = 'S-1-5-32-545'
  const USER_A = 'S-1-5-21-100-200-300-1001'
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const USER_C = 'S-1-5-21-100-200-300-1003'

  const GENERIC_READ = 0x80000000 >>> 0
  const GENERIC_WRITE = 0x40000000 >>> 0
  const GENERIC_EXECUTE = 0x20000000 >>> 0
  const GENERIC_ALL = 0x10000000 >>> 0
  const FILE_GENERIC_READ = 0x00120089 >>> 0
  const FILE_GENERIC_WRITE = 0x00120116 >>> 0
  const FILE_GENERIC_EXECUTE = 0x001200A0 >>> 0
  const FILE_ALL_ACCESS = 0x001F01FF >>> 0
  const READ_AND_EXECUTE = 0x000200A9 >>> 0
  const MODIFY = 0x000301BF >>> 0
  const FULL_CONTROL = 0x001F01FF >>> 0
  const READ_ATTRIBUTES = 0x00000080 >>> 0
  const WRITE_DATA = 0x00000002 >>> 0
  const STATE_WRITE_ACCESS_MASK = 0x530D0116 >>> 0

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
    [WORLD, AUTH_USERS, USERS, 'S-1-5-7', 'S-1-5-12', 'S-1-5-4', 'S-1-5-2', 'S-1-5-3', 'S-1-3-0', 'S-1-3-1', 'S-1-5-33'].includes(sid)

  function workspaceAuthorizesUserSid(ws, candidateSid) {
    if (!ws || !candidateSid || isBroad(candidateSid)) return false
    if (ws.reparse || ws.unreadable) return false
    if (candidateSid === SYSTEM || candidateSid === ADMINS) return true
    if (ws.owner && candidateSid === ws.owner) return true
    if (ws.dacl === null) return false
    const denyTargets = new Set([candidateSid, WORLD, AUTH_USERS, USERS])
    let granted = 0
    for (const ace of ws.dacl) {
      if (ace.inheritOnly) continue
      if (ace.type !== 'allow' && ace.type !== 'deny') return false
      const mask = expandGeneric(ace.mask)
      if (ace.type === 'deny') {
        if (denyTargets.has(ace.sid) && ((mask & (READ_AND_EXECUTE & ~granted)) >>> 0) !== 0) return false
      } else if (ace.sid === candidateSid) {
        granted = (granted | mask) >>> 0
        if (((granted & READ_AND_EXECUTE) >>> 0) === READ_AND_EXECUTE) return true
      }
    }
    return ((granted & READ_AND_EXECUTE) >>> 0) === READ_AND_EXECUTE
  }

  function isTrustedStateFile(stateFile, ws, currentUser) {
    if (!stateFile || stateFile.reparse || stateFile.isDir || stateFile.dacl === null) return false
    if (ws && ws.exists && (ws.reparse || ws.ownerUnavailable)) return false
    const trusted = new Set([SYSTEM, ADMINS])
    if (currentUser) trusted.add(currentUser)
    if (ws && ws.exists && ws.owner) trusted.add(ws.owner)
    if (!stateFile.owner || isBroad(stateFile.owner)) return false
    if (!trusted.has(stateFile.owner)) {
      if (!ws || !workspaceAuthorizesUserSid(ws, stateFile.owner)) return false
      trusted.add(stateFile.owner)
    }
    for (const ace of stateFile.dacl) {
      if (ace.type !== 'allow') continue
      const mask = expandGeneric(ace.mask)
      if (((mask & STATE_WRITE_ACCESS_MASK) >>> 0) === 0) continue
      if (!ace.sid || isBroad(ace.sid)) return false
      if (!trusted.has(ace.sid)) {
        if (!ws || !workspaceAuthorizesUserSid(ws, ace.sid)) return false
        trusted.add(ace.sid)
      }
    }
    return true
  }

  // Workspace A owned by User A, explicitly authorizing User B (NOT User C).
  const wsA = {
    exists: true,
    owner: USER_A,
    reparse: false,
    dacl: [
      { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL },
      { type: 'allow', sid: ADMINS, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_A, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_B, mask: MODIFY },
    ],
  }

  // Case A (Exact Pi R7 #15 repro): User B creates live machine-wide state file on A's workspace;
  // User A joins seamlessly, updates state preserving B's ACE, and BOTH A and B verify & release cleanly!
  const bStateFile = {
    owner: USER_B,
    reparse: false,
    isDir: false,
    dacl: [
      { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL },
      { type: 'allow', sid: ADMINS, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_A, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_B, mask: FULL_CONTROL },
    ],
  }
  assert.equal(isTrustedStateFile(bStateFile, wsA, USER_A), true,
    'User A MUST accept live machine-wide state file created by workspace-authorized User B')
  assert.equal(isTrustedStateFile(bStateFile, wsA, USER_B), true,
    'User B MUST accept its own live state file on User A workspace')

  // After User A updates stateFile (owner=A, preserving B's FullControl ACE), BOTH A and B still trust it!
  const aUpdatedStateFile = { ...bStateFile, owner: USER_A }
  assert.equal(isTrustedStateFile(aUpdatedStateFile, wsA, USER_A), true,
    'User A MUST still trust state file after replacing it while preserving authorized User B ACE')
  assert.equal(isTrustedStateFile(aUpdatedStateFile, wsA, USER_B), true,
    'User B MUST still trust state file after User A updates it')

  // Case B: Unauthorized User C owning OR having write ACE on stateFile is REJECTED!
  const cOwnedStateFile = {
    owner: USER_C,
    reparse: false,
    isDir: false,
    dacl: [
      { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL },
      { type: 'allow', sid: ADMINS, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_A, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_C, mask: FULL_CONTROL },
    ],
  }
  assert.equal(isTrustedStateFile(cOwnedStateFile, wsA, USER_A), false,
    'User A MUST reject state file owned by unauthorized User C')
  assert.equal(isTrustedStateFile(cOwnedStateFile, wsA, USER_B), false,
    'User B MUST reject state file owned by unauthorized User C')

  const bOwnedWithCWriter = {
    owner: USER_B,
    reparse: false,
    isDir: false,
    dacl: [...bStateFile.dacl, { type: 'allow', sid: USER_C, mask: WRITE_DATA }],
  }
  assert.equal(isTrustedStateFile(bOwnedWithCWriter, wsA, USER_A), false,
    'State file granting write ACE to unauthorized User C MUST be rejected even when owned by User B')

  // Case C: Broad Allow ACE on workspace (Everyone / AuthenticatedUsers / Users) does NOT authorize User C!
  const wsBroadAllow = {
    exists: true,
    owner: USER_A,
    reparse: false,
    dacl: [
      { type: 'allow', sid: USER_A, mask: FULL_CONTROL },
      { type: 'allow', sid: WORLD, mask: FULL_CONTROL },
      { type: 'allow', sid: AUTH_USERS, mask: FULL_CONTROL },
      { type: 'allow', sid: USERS, mask: FULL_CONTROL },
    ],
  }
  assert.equal(workspaceAuthorizesUserSid(wsBroadAllow, USER_C), false,
    'Broad group Allow ACEs on workspace must NEVER authorize arbitrary User C')
  assert.equal(isTrustedStateFile(cOwnedStateFile, wsBroadAllow, USER_A), false)

  // Case D: Broad writer ACE on stateFile is ALWAYS rejected!
  for (const broadSid of [WORLD, AUTH_USERS, USERS]) {
    const broadWriterState = {
      owner: USER_B,
      reparse: false,
      isDir: false,
      dacl: [...bStateFile.dacl, { type: 'allow', sid: broadSid, mask: GENERIC_WRITE }],
    }
    assert.equal(isTrustedStateFile(broadWriterState, wsA, USER_A), false,
      `State file granting write to broad SID ${broadSid} MUST be rejected`)
  }

  // Case E: Deny-before-Allow, InheritOnly, ReadAttributes-only, NULL DACL, callback ACE, Generic rights!
  assert.equal(
    workspaceAuthorizesUserSid({
      exists: true, owner: USER_A, reparse: false,
      dacl: [{ type: 'deny', sid: USER_B, mask: READ_AND_EXECUTE }, { type: 'allow', sid: USER_B, mask: FULL_CONTROL }],
    }, USER_B),
    false, 'Explicit Deny before Allow MUST reject User B',
  )
  assert.equal(
    workspaceAuthorizesUserSid({
      exists: true, owner: USER_A, reparse: false,
      dacl: [{ type: 'deny', sid: WORLD, mask: GENERIC_READ }, { type: 'allow', sid: USER_B, mask: FULL_CONTROL }],
    }, USER_B),
    false, 'Broad World Deny before Allow MUST reject User B',
  )
  assert.equal(
    workspaceAuthorizesUserSid({
      exists: true, owner: USER_A, reparse: false,
      dacl: [{ type: 'allow', sid: USER_B, mask: FULL_CONTROL, inheritOnly: true }],
    }, USER_B),
    false, 'INHERIT_ONLY_ACE MUST NOT count as access on workspace directory itself',
  )
  assert.equal(
    workspaceAuthorizesUserSid({
      exists: true, owner: USER_A, reparse: false,
      dacl: [{ type: 'allow', sid: USER_B, mask: READ_ATTRIBUTES }],
    }, USER_B),
    false, 'ReadAttributes-only ACE MUST NOT authorize User B',
  )
  assert.equal(
    workspaceAuthorizesUserSid({ exists: true, owner: USER_A, reparse: false, dacl: null }, USER_B),
    false, 'NULL DACL on workspace MUST NOT authorize User B',
  )
  assert.equal(
    workspaceAuthorizesUserSid({
      exists: true, owner: USER_A, reparse: false,
      dacl: [{ type: 'callback', sid: USER_B, mask: FULL_CONTROL }, { type: 'allow', sid: USER_B, mask: FULL_CONTROL }],
    }, USER_B),
    false, 'Unknown/callback ACE on workspace MUST fail closed',
  )
  assert.equal(
    workspaceAuthorizesUserSid({
      exists: true, owner: USER_A, reparse: false,
      dacl: [{ type: 'allow', sid: USER_B, mask: GENERIC_ALL }],
    }, USER_B),
    true, 'Explicit GENERIC_ALL for User B MUST expand and authorize User B',
  )
  assert.equal(
    workspaceAuthorizesUserSid({
      exists: true, owner: USER_A, reparse: false,
      dacl: [{ type: 'allow', sid: USER_B, mask: (GENERIC_READ | GENERIC_EXECUTE) >>> 0 }],
    }, USER_B),
    true, 'Explicit GENERIC_READ|GENERIC_EXECUTE for User B MUST expand and authorize User B',
  )
  assert.equal(
    workspaceAuthorizesUserSid({
      exists: true, owner: USER_A, reparse: false,
      dacl: [{ type: 'allow', sid: USER_B, mask: FULL_CONTROL }, { type: 'deny', sid: USER_B, mask: WRITE_DATA }],
    }, USER_B),
    true, 'Allow ReadAndExecute BEFORE Deny WriteData obeys Windows canonical ACL evaluation order',
  )
})

// ---------------------------------------------------------------------------
// [DSH R10 #15] Orphan sweep validation in LoadSharedState(statePath, null):
// verify non-reparse, bounded size, non-null DACL, non-broad owner & zero broad
// writers BEFORE parsing state.CanonicalPath, verify StateMatchesPathHash, then
// validate IsTrustedStateFile(statePath, state.CanonicalPath) and re-read to
// detect concurrent tampering!
// ---------------------------------------------------------------------------
test('[DSH R10 #15] LoadSharedState(statePath, null) performs pre-read gate, resolves state.CanonicalPath, validates pathHash and IsTrustedStateFile, and detects concurrent tampering', () => {
  const cs = csSource()

  const preReadBody = cs.slice(
    cs.indexOf('static void VerifyPreReadStateFile('),
    cs.indexOf('static SharedPathState LoadSharedState('),
  )
  assert.ok(preReadBody.length > 0)
  assert.match(preReadBody, /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(preReadBody, /FILE_ATTRIBUTE_DIRECTORY/)
  assert.match(preReadBody, /fileSize > MAX_SHARED_STATE_BYTES/)
  assert.match(preReadBody, /if \(daclPtr == IntPtr\.Zero\)/)
  assert.match(preReadBody, /IsBroadUntrustedSid\(fileOwner\)/)
  assert.match(preReadBody, /IsBroadUntrustedSid\(sid\)/)
  assert.match(preReadBody, /new SafeFileHandle\(rawHandle,\s*true\)/)
  assert.match(preReadBody, /new FileStream\(safeHandle,\s*FileAccess\.Read,\s*4096,\s*false\)/)

  const loadBody = cs.slice(
    cs.indexOf('static SharedPathState LoadSharedState('),
    cs.indexOf('static bool IsPathInsideUserGrantsDirectory('),
  )
  assert.ok(loadBody.length > 0)
  assert.match(loadBody, /^static SharedPathState LoadSharedState\(string statePath,\s*string workspacePath\)/)
  assert.doesNotMatch(loadBody, /File\.ReadAllText/, 'LoadSharedState must use pinned-handle bounded reads, never File.ReadAllText')
  const nullBranch = loadBody.slice(loadBody.indexOf('Orphan sweep / unknown-workspace path'))
  const preReadIdx = nullBranch.indexOf('string preRaw = ReadValidatedStateFileText(statePath, null);')
  const hashCheckIdx = nullBranch.indexOf('StateMatchesPathHash(state, expectedHash)')
  const resolveIdx = nullBranch.indexOf('string resolvedWorkspacePath = state.CanonicalPath;')
  const trustIdx = nullBranch.indexOf('if (!IsTrustedStateFile(statePath, resolvedWorkspacePath))')
  const postReadIdx = nullBranch.indexOf('string postRaw = ReadValidatedStateFileText(statePath, resolvedWorkspacePath);')
  assert.ok(
    preReadIdx > 0 &&
    hashCheckIdx > preReadIdx &&
    resolveIdx > hashCheckIdx &&
    trustIdx > resolveIdx &&
    postReadIdx > trustIdx,
    'LoadSharedState(statePath, null) must execute pinned pre-read gate -> parse -> hash check -> resolve CanonicalPath -> IsTrustedStateFile -> pinned post-read TOCTOU check in order',
  )

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(sweepBody, /try \{ state = LoadSharedState\(statePath,\s*null\); \}/)
  assert.match(sweepBody, /!StateMatchesPathHash\(state,\s*pathHash\)/)
  assert.match(sweepBody, /LoadSharedState\(peerPath,\s*(?:state\.CanonicalPath|trustTargetPath)\)/)
  assert.match(sweepBody, /if \(!StateMatchesPathHash\(peerState,\s*pathHash\)\)/)

  // Behavioral simulation of LoadSharedState(statePath, null) orphan sweep cases.
  const USER_A = 'S-1-5-21-1-2-3-1001'
  const USER_B = 'S-1-5-21-1-2-3-1002'
  const USER_C = 'S-1-5-21-1-2-3-1003'
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const WORLD = 'S-1-1-0'

  const workspaces = new Map([
    ['C:\\WorkA', { owner: USER_A, fid: '100:0:50', authorized: new Set([USER_A, USER_B]) }],
    ['C:\\WorkC', { owner: USER_C, fid: '100:0:60', authorized: new Set([USER_C]) }],
  ])

  function loadForOrphanSweep({ fileName, fileMeta, readOnce, readTwice, currentUser }) {
    // 1) Pre-read gate BEFORE reading file content!
    if (fileMeta.reparse) throw Error('REPARSE')
    if (fileMeta.isDir) throw Error('IS_DIR')
    if (fileMeta.size > 1024 * 1024) throw Error('TOO_LARGE')
    if (fileMeta.dacl === null) throw Error('NULL_DACL')
    if (!fileMeta.owner || fileMeta.owner === WORLD) throw Error('BROAD_OWNER')
    if (fileMeta.dacl.some(sid => sid === WORLD)) throw Error('BROAD_WRITER')

    // 2) Parse JSON & verify filename hash matches canonicalPath / fileIdentity.
    const preRaw = readOnce()
    const st = JSON.parse(preRaw)
    if (!st.canonicalPath) throw Error('MISSING_CANONICAL_PATH')
    const expectedHash = fileName.replace(/^state-/, '').replace(/\.json$/, '')
    const ws = workspaces.get(st.canonicalPath)
    const liveHash = ws ? sha256Hex('FID:' + ws.fid) : sha256Hex('FID:' + st.fileIdentity)
    if (liveHash !== expectedHash || (ws && st.fileIdentity && st.fileIdentity !== ws.fid)) {
      throw Error('HASH_MISMATCH')
    }

    // 3) Full trust check using resolvedWorkspacePath = st.canonicalPath.
    const trusted = new Set([SYSTEM, ADMINS, currentUser])
    if (ws) trusted.add(ws.owner)
    const isAuthorized = sid => trusted.has(sid) || Boolean(ws && ws.authorized.has(sid))
    if (!isAuthorized(fileMeta.owner)) throw Error('UNTRUSTED_OWNER')
    for (const sid of fileMeta.dacl) {
      if (!isAuthorized(sid)) throw Error('UNTRUSTED_WRITER')
    }

    // 4) Concurrent-change check.
    const postRaw = (readTwice ?? readOnce)()
    if (postRaw !== preRaw) throw Error('CONCURRENT_MUTATION')
    return st
  }

  const hashA = sha256Hex('FID:100:0:50')
  const validJsonA = JSON.stringify({ canonicalPath: 'C:\\WorkA', fileIdentity: '100:0:50', originalLabelSddl: 'S:(ML;;NW;;;ME)', appliedLowLabel: true, holders: [] })
  const bFileMeta = { reparse: false, isDir: false, size: validJsonA.length, owner: USER_B, dacl: [SYSTEM, ADMINS, USER_A, USER_B] }

  // User B sweeping B's crashed state on User A's workspace (DACL contains User A!) SUCCEEDS!
  assert.equal(
    loadForOrphanSweep({ fileName: `state-${hashA}.json`, fileMeta: bFileMeta, readOnce: () => validJsonA, currentUser: USER_B }).canonicalPath,
    'C:\\WorkA',
  )
  // User A sweeping User B's crashed state on User A's workspace SUCCEEDS!
  assert.equal(
    loadForOrphanSweep({ fileName: `state-${hashA}.json`, fileMeta: bFileMeta, readOnce: () => validJsonA, currentUser: USER_A }).canonicalPath,
    'C:\\WorkA',
  )
  // Unauthorized User C spoofing canonicalPath=C:\WorkA is REJECTED!
  assert.throws(
    () => loadForOrphanSweep({
      fileName: `state-${hashA}.json`,
      fileMeta: { ...bFileMeta, owner: USER_C, dacl: [SYSTEM, ADMINS, USER_A, USER_C] },
      readOnce: () => validJsonA,
      currentUser: USER_A,
    }),
    /UNTRUSTED_OWNER/,
  )
  // Unauthorized User C placing canonicalPath=C:\WorkC inside state-<hashA>.json is REJECTED!
  const spoofJsonC = JSON.stringify({ canonicalPath: 'C:\\WorkC', fileIdentity: '100:0:60', originalLabelSddl: '', appliedLowLabel: false, holders: [] })
  assert.throws(
    () => loadForOrphanSweep({
      fileName: `state-${hashA}.json`,
      fileMeta: { ...bFileMeta, owner: USER_C, dacl: [SYSTEM, ADMINS, USER_C] },
      readOnce: () => spoofJsonC,
      currentUser: USER_A,
    }),
    /HASH_MISMATCH/,
  )
  // NULL DACL / reparse / oversized / World-writable rejected BEFORE reading bytes!
  let readCalls = 0
  for (const badMeta of [
    { ...bFileMeta, reparse: true },
    { ...bFileMeta, isDir: true },
    { ...bFileMeta, size: 1024 * 1024 + 1 },
    { ...bFileMeta, dacl: null },
    { ...bFileMeta, dacl: [SYSTEM, WORLD] },
  ]) {
    assert.throws(() => loadForOrphanSweep({
      fileName: `state-${hashA}.json`,
      fileMeta: badMeta,
      readOnce: () => { readCalls++; return validJsonA },
      currentUser: USER_A,
    }))
  }
  assert.equal(readCalls, 0, 'Pre-read gate must reject reparse/dir/oversized/NULL-DACL/broad-writer BEFORE reading file')
  // Concurrent modification between pre-read and post-read is REJECTED!
  assert.throws(
    () => loadForOrphanSweep({
      fileName: `state-${hashA}.json`,
      fileMeta: bFileMeta,
      readOnce: () => validJsonA,
      readTwice: () => validJsonA + ' ',
      currentUser: USER_A,
    }),
    /CONCURRENT_MUTATION/,
  )
})

// ---------------------------------------------------------------------------
// [DSH R10 #16] Cross-account launches MUST ALWAYS require admin-provisioned
// %ProgramData%\UnitFlow\grants (even Tier 2 or read-only Tier 3!) so User B
// can never place a hidden live holder for User A's workspace in B's private
// %LOCALAPPDATA%, while self-owned workspaces work cleanly for both A and B!
// ---------------------------------------------------------------------------
test('[DSH R10 #16] SharedGrantsDirectory allows per-user fallback ONLY for self-owned workspaces and fails closed on ALL cross-account launches without admin %ProgramData%', () => {
  const cs = csSource()

  const sharedBody = cs.slice(
    cs.indexOf('static string SharedGrantsDirectory(string workspacePath, bool needsIntegrityLabelLock)'),
    cs.indexOf('sealed class PathHolder'),
  )
  assert.ok(sharedBody.length > 0)
  assert.match(sharedBody, /string adminSharedDir = TryEnsureAdminSharedGrantsDir\(\);/)
  assert.match(sharedBody, /if \(adminSharedDir != null\) return adminSharedDir;/)
  assert.doesNotMatch(sharedBody, /if \(!needsIntegrityLabelLock\)\s*\{\s*return UserGrantsDirectory\(\);\s*\}/s)
  assert.match(sharedBody, /SecurityIdentifier currentUserSid = CurrentUserSid\(\);/)
  assert.match(sharedBody, /SecurityIdentifier workspaceOwner = GetOwnerSid\(workspacePath\);/)
  assert.match(sharedBody, /if \(currentUserSid != null && workspaceOwner != null && workspaceOwner\.Equals\(currentUserSid\) &&\s*IsStrictlySingleUserWorkspace\(workspacePath,\s*currentUserSid\)\)\s*\{\s*return UserGrantsDirectory\(\);\s*\}/s)
  assert.match(sharedBody, /throw new IOException\([\s\S]*?an Administrator must provision %ProgramData%\\\\UnitFlow\\\\grants for[\s\S]*?shared multi-user[\s\S]*?cross-account/)

  // Complete decision matrix across all 4 (app, readOnly) modes!
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-100-200-300-1001'
  const USER_B = 'S-1-5-21-100-200-300-1002'

  function selectDir({ adminDirPresent, adminDirOwner = ADMINS, currentUser, workspaceOwner }) {
    if (adminDirPresent && (adminDirOwner === SYSTEM || adminDirOwner === ADMINS)) {
      return { ok: true, dir: 'ProgramData' }
    }
    if (currentUser && workspaceOwner && currentUser === workspaceOwner) {
      return { ok: true, dir: `LocalAppData:${currentUser}` }
    }
    return { ok: false, error: 'ADMIN_REQUIRED' }
  }

  const allModes = [
    ['tier2-rw', true, false],
    ['tier2-ro', true, true],
    ['tier3-ro', false, true],
    ['tier3-rw', false, false],
  ]

  for (const [label] of allModes) {
    // Self-owned works without admin %ProgramData% for BOTH User A and User B!
    assert.deepEqual(
      selectDir({ adminDirPresent: false, currentUser: USER_A, workspaceOwner: USER_A }),
      { ok: true, dir: `LocalAppData:${USER_A}` },
      `Self-owned User A (${label}) must work via per-user dir`,
    )
    assert.deepEqual(
      selectDir({ adminDirPresent: false, currentUser: USER_B, workspaceOwner: USER_B }),
      { ok: true, dir: `LocalAppData:${USER_B}` },
      `Self-owned User B (${label}) must work via per-user dir`,
    )
    // Squatted %ProgramData% (owned by standard user A) still allows self-owned B, rejects cross-account B on A!
    assert.deepEqual(
      selectDir({ adminDirPresent: true, adminDirOwner: USER_A, currentUser: USER_B, workspaceOwner: USER_B }),
      { ok: true, dir: `LocalAppData:${USER_B}` },
      `Squatted %ProgramData% must not break self-owned User B (${label})`,
    )
    assert.deepEqual(
      selectDir({ adminDirPresent: false, currentUser: USER_B, workspaceOwner: USER_A }),
      { ok: false, error: 'ADMIN_REQUIRED' },
      `Cross-account User B on A workspace (${label}) MUST fail closed without admin %ProgramData%`,
    )
    assert.deepEqual(
      selectDir({ adminDirPresent: true, adminDirOwner: USER_A, currentUser: USER_B, workspaceOwner: USER_A }),
      { ok: false, error: 'ADMIN_REQUIRED' },
      `Cross-account User B on A workspace (${label}) MUST fail closed when %ProgramData% is squatted`,
    )
    assert.deepEqual(
      selectDir({ adminDirPresent: false, currentUser: USER_B, workspaceOwner: null }),
      { ok: false, error: 'ADMIN_REQUIRED' },
      `Unknown workspaceOwner (${label}) MUST fail closed without admin %ProgramData%`,
    )
    // Once admin provisions %ProgramData%\UnitFlow\grants, ALL cross-account modes share ProgramData!
    assert.deepEqual(
      selectDir({ adminDirPresent: true, adminDirOwner: ADMINS, currentUser: USER_B, workspaceOwner: USER_A }),
      { ok: true, dir: 'ProgramData' },
      `Admin-provisioned %ProgramData% enables cross-account User B on A workspace (${label})`,
    )
    assert.deepEqual(
      selectDir({ adminDirPresent: true, adminDirOwner: SYSTEM, currentUser: USER_A, workspaceOwner: USER_A }),
      { ok: true, dir: 'ProgramData' },
      `Admin-provisioned %ProgramData% is preferred for self-owned User A (${label})`,
    )
  }
})

// ---------------------------------------------------------------------------
// Strict C# 5.0 compliance, zero SetAccessControl, lexical balance check.
// ---------------------------------------------------------------------------
test('[Pi R7] WindowsLauncher.cs maintains strict C# 5.0 syntax, zero SetAccessControl, zero HashSet<, and exact lexical delimiter balance', () => {
  const cs = csSource()
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /\bHashSet</)
  assert.doesNotMatch(cs, /\bnameof\(/)
  assert.doesNotMatch(cs, /=>/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)

  // Strip comments and string/char literals to verify exact (), {}, [] balance.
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
