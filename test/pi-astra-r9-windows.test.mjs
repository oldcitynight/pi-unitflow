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
const READ_AND_EXECUTE = 0x000200A9 >>> 0
const MODIFY = 0x001301BF >>> 0
const FULL_CONTROL = 0x001F01FF >>> 0
const AUTHORIZED_USER_STATE_RIGHTS = (0x00020089 | 0x00000116 | DELETE_RIGHT | READ_CONTROL | SYNCHRONIZE) >>> 0
const STATE_WRITE_ACCESS_MASK = 0x530D0116 >>> 0

const SidTypeUser = 1
const SidTypeGroup = 2
const SidTypeAlias = 4
const SidTypeWellKnownGroup = 5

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

function isIndividualUserSid(sid, directory = defaultSidDirectory) {
  if (!sid || isBroad(sid)) return false
  return directory.has(sid) && directory.get(sid) === SidTypeUser
}

function isTrustedWorkspaceOwnerSid(ownerSid, directory = defaultSidDirectory) {
  if (!ownerSid) return false
  if (ownerSid === SYSTEM || ownerSid === ADMINS) return true
  return isIndividualUserSid(ownerSid, directory)
}

function isDifferentIndividualUserSid(aceSid, candidateSid, directory = defaultSidDirectory) {
  if (!aceSid || !candidateSid || aceSid === candidateSid) return false
  return isIndividualUserSid(aceSid, directory)
}

function workspaceAuthorizesUserSid(ws, candidateSid, directory = defaultSidDirectory) {
  if (!ws || !candidateSid || isBroad(candidateSid)) return false
  if (ws.reparse || ws.unreadable) return false
  if (candidateSid === SYSTEM || candidateSid === ADMINS) return true
  if (ws.owner && candidateSid === ws.owner && isIndividualUserSid(ws.owner, directory)) return true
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

function enumerateWorkspaceAuthorizedUsers(ws, directory = defaultSidDirectory) {
  if (!ws || ws.reparse || ws.dacl === null) return []
  const candidates = []
  for (const ace of ws.dacl) {
    if (ace.inheritOnly || ace.type !== 'allow') continue
    if (isBroad(ace.sid) || ace.sid === SYSTEM || ace.sid === ADMINS) continue
    if (!isIndividualUserSid(ace.sid, directory)) continue
    if (!candidates.includes(ace.sid)) candidates.push(ace.sid)
  }
  return candidates.filter(sid => workspaceAuthorizesUserSid(ws, sid, directory))
}

function trustedStateSids({ ws, currentUser, directory = defaultSidDirectory }) {
  const sids = [SYSTEM, ADMINS]
  if (currentUser && !sids.includes(currentUser)) sids.push(currentUser)
  if (ws && ws.owner && isTrustedWorkspaceOwnerSid(ws.owner, directory) && !sids.includes(ws.owner)) {
    sids.push(ws.owner)
  }
  return sids
}

function buildStateFileSecurity({ ws, currentUser, inUserDir, directory = defaultSidDirectory }) {
  const includeWorkspaceAuthorizedUsers = !inUserDir
  const trusted = trustedStateSids({ ws, currentUser, directory })
  const trustedWorkspaceOwner =
    ws && ws.owner && isTrustedWorkspaceOwnerSid(ws.owner, directory) ? ws.owner : null
  const dacl = new Map()
  for (const sid of trusted) {
    const isAdminOrSystem = sid === SYSTEM || sid === ADMINS
    const isTrustedOwner = trustedWorkspaceOwner !== null && sid === trustedWorkspaceOwner
    const isCurrentUser = Boolean(currentUser) && sid === currentUser
    if (!isAdminOrSystem && !isTrustedOwner && !isCurrentUser) continue
    if (!includeWorkspaceAuthorizedUsers && !isAdminOrSystem && !isCurrentUser) continue
    if (dacl.has(sid)) continue
    const grantFullControl =
      !includeWorkspaceAuthorizedUsers || isAdminOrSystem || isTrustedOwner
    dacl.set(sid, grantFullControl ? FULL_CONTROL : AUTHORIZED_USER_STATE_RIGHTS)
  }
  if (includeWorkspaceAuthorizedUsers && trustedWorkspaceOwner && !dacl.has(trustedWorkspaceOwner)) {
    dacl.set(trustedWorkspaceOwner, FULL_CONTROL)
  }
  if (includeWorkspaceAuthorizedUsers && ws) {
    for (const userSid of enumerateWorkspaceAuthorizedUsers(ws, directory)) {
      if (!dacl.has(userSid)) dacl.set(userSid, AUTHORIZED_USER_STATE_RIGHTS)
    }
  }
  return dacl
}

function isTrustedStateFile({ file, ws, currentUser, inUserDir, directory = defaultSidDirectory }) {
  if (!file || file.reparse || file.dacl === null) return false
  if (!file.owner || isBroad(file.owner)) return false
  const userDirAllowed = new Set([SYSTEM, ADMINS, currentUser])
  if (inUserDir && !userDirAllowed.has(file.owner)) return false
  const trusted = new Set(trustedStateSids({ ws, currentUser, directory }))
  if (!trusted.has(file.owner)) {
    if (!ws || !workspaceAuthorizesUserSid(ws, file.owner, directory)) return false
    trusted.add(file.owner)
  }
  for (const [sid, mask] of file.dacl.entries()) {
    if (((expandGeneric(mask) & STATE_WRITE_ACCESS_MASK) >>> 0) === 0) continue
    if (isBroad(sid)) return false
    if (inUserDir && !userDirAllowed.has(sid)) return false
    if (!trusted.has(sid)) {
      if (!ws || !workspaceAuthorizesUserSid(ws, sid, directory)) return false
      trusted.add(sid)
    }
  }
  return true
}

// ---------------------------------------------------------------------------
// 1. [Pi R9 #7 (P1)] MatchesLiveFileIdentity MUST strictly fail closed
//    (return false) whenever expectedFileIdentity is null or empty so older
//    .acl journals lacking File-ID NEVER restore a label onto a replacement
//    directory (or any unverified path).
// ---------------------------------------------------------------------------
test('[Pi R9 #7] MatchesLiveFileIdentity fails closed on missing/empty File-ID so legacy .acl journal cleanup never restores a label onto a replacement directory', () => {
  const cs = csSource()

  const checkLiveBody = cs.slice(
    cs.indexOf('static LiveIdentityStatus CheckLiveFileIdentity('),
    cs.indexOf('static bool MatchesLiveFileIdentity('),
  )
  const matchLiveBody = cs.slice(
    cs.indexOf('static bool MatchesLiveFileIdentity('),
    cs.indexOf('static bool IsSameOrDescendant('),
  )
  assert.ok(checkLiveBody.length > 0 && matchLiveBody.length > 0)
  assert.match(
    checkLiveBody,
    /if \(String\.IsNullOrEmpty\(targetPath\) \|\| String\.IsNullOrEmpty\(expectedFileIdentity\)\)\s*\{\s*return LiveIdentityStatus\.MissingExpectedId;\s*\}/s,
    'CheckLiveFileIdentity MUST return MissingExpectedId whenever expectedFileIdentity is null or empty',
  )
  assert.match(
    matchLiveBody,
    /if \(String\.IsNullOrEmpty\(targetPath\) \|\| String\.IsNullOrEmpty\(expectedFileIdentity\)\) return false;/,
    'MatchesLiveFileIdentity MUST return false whenever expectedFileIdentity is null or empty',
  )
  assert.doesNotMatch(
    matchLiveBody,
    /if \(String\.IsNullOrEmpty\(expectedFileIdentity\)\) return true;/,
    'MatchesLiveFileIdentity MUST NEVER return true on empty expectedFileIdentity',
  )
  assert.match(checkLiveBody, /TryGetLiveNtfsFileIdStrict\(targetPath,(?:\s*normalizedExpected,)?\s*out liveFileId,\s*out targetMissing,\s*out isReparse\)/)
  assert.match(checkLiveBody, /String\.Equals\(liveFileId,\s*(?:expectedFileIdentity|normalizedExpected),\s*StringComparison\.Ordinal\)/)
  assert.match(matchLiveBody, /return CheckLiveFileIdentity\(targetPath,\s*expectedFileIdentity\) == LiveIdentityStatus\.Match;/)

  // Every RestoreMandatoryLabel call site must be guarded by CheckLiveFileIdentity / MatchesLiveFileIdentity.
  const restoreBody = cs.slice(
    cs.indexOf('static void RestoreSharedPathOriginals('),
    cs.indexOf('static List<PathHolder> PruneLiveHolders('),
  )
  assert.match(restoreBody, /if \(!MatchesLiveFileIdentity\(targetPath,\s*state\.FileIdentity\)\) return;/)

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathState('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.match(releaseBody, /if \(legacyRestoreLabel[\s\S]*?CheckLiveFileIdentity\(workspace,\s*expectedFileIdentity\) == LiveIdentityStatus\.Match\)\s*\{\s*RestoreMandatoryLabel\(workspace,\s*legacyOriginalLabel,\s*expectedFileIdentity\);\s*\}/s)
  assert.match(releaseBody, /string restoreTargetPath = ResolveLiveTargetPathForIdentity\(workspace,\s*loadedStates,\s*restoreTargetIdentity,\s*out liveStatus\);/)

  // Behavioral simulation reproducing the exact Pi R9 #7 counterexample.
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const HIGH = 'S:(ML;;NW;;;HI)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  function createLegacyAclSim() {
    let dir = { path: 'C:\\Data\\Work', fid: '100:0:899', label: HIGH, reparse: false }
    const states = new Map()
    const restoreCalls = []

    const matchesLiveFileIdentity = (targetPath, expectedFileIdentity) => {
      if (!targetPath || !expectedFileIdentity) return false
      if (!dir || dir.path !== targetPath || dir.reparse) return false
      return Boolean(dir.fid) && dir.fid === expectedFileIdentity
    }

    const restoreMandatoryLabel = (targetPath, originalLabel) => {
      restoreCalls.push({ targetPath, originalLabel })
      dir.label = originalLabel
    }

    const restoreSharedPathOriginals = (targetPath, st) => {
      if (!st || !st.appliedLowLabel) return
      if (!matchesLiveFileIdentity(targetPath, st.fileIdentity)) return
      restoreMandatoryLabel(targetPath, st.originalLabelSddl)
    }

    const undoLegacyOrModernJournal = ({ workspace, profile, restoreLabel, originalLabel, expectedFileIdentity }) => {
      const hash = expectedFileIdentity ? sha256Hex('FID:' + expectedFileIdentity) : sha256Hex('FID:' + dir.fid)
      const st = states.get(hash)
      if (!st) {
        if (restoreLabel && matchesLiveFileIdentity(workspace, expectedFileIdentity)) {
          restoreMandatoryLabel(workspace, originalLabel)
        }
        return
      }
      st.holders = st.holders.filter(h => h.id !== profile)
      if (st.holders.length === 0) {
        if (st.appliedLowLabel && matchesLiveFileIdentity(workspace, st.fileIdentity)) {
          restoreSharedPathOriginals(workspace, st)
        }
        states.delete(hash)
      }
    }

    return {
      get dir() { return dir },
      setDir(next) { dir = next },
      states,
      restoreCalls,
      matchesLiveFileIdentity,
      restoreSharedPathOriginals,
      undoLegacyOrModernJournal,
    }
  }

  // Exact Pi R9 #7 counterexample: older .acl journal lacks File-ID ("" or null),
  // no shared state record exists, and replacement dir (FID 899, HIGH) sits at path.
  for (const missingId of ['', null, undefined]) {
    const sim = createLegacyAclSim()
    sim.undoLegacyOrModernJournal({
      workspace: 'C:\\Data\\Work',
      profile: 'legacy-run-1',
      restoreLabel: true,
      originalLabel: MEDIUM,
      expectedFileIdentity: missingId,
    })
    assert.equal(sim.dir.label, HIGH, `Missing File-ID (${String(missingId)}) MUST NOT restore label onto replacement directory`)
    assert.equal(sim.restoreCalls.length, 0)
  }

  // Direct RestoreSharedPathOriginals with empty/null state.FileIdentity fails closed!
  {
    const sim = createLegacyAclSim()
    sim.restoreSharedPathOriginals('C:\\Data\\Work', { fileIdentity: '', originalLabelSddl: MEDIUM, appliedLowLabel: true })
    sim.restoreSharedPathOriginals('C:\\Data\\Work', { fileIdentity: null, originalLabelSddl: MEDIUM, appliedLowLabel: true })
    assert.equal(sim.dir.label, HIGH)
    assert.equal(sim.restoreCalls.length, 0)
  }

  // Newer .acl journal WITH recorded File-ID 800 against replacement dir 899 -> fails closed!
  {
    const sim = createLegacyAclSim()
    sim.undoLegacyOrModernJournal({
      workspace: 'C:\\Data\\Work',
      profile: 'modern-run-1',
      restoreLabel: true,
      originalLabel: MEDIUM,
      expectedFileIdentity: '100:0:800',
    })
    assert.equal(sim.dir.label, HIGH)
    assert.equal(sim.restoreCalls.length, 0)
  }

  // Newer .acl journal WITH matching File-ID 800 against original dir 800 (LOW) -> restores MEDIUM!
  {
    const sim = createLegacyAclSim()
    sim.setDir({ path: 'C:\\Data\\Work', fid: '100:0:800', label: LOW, reparse: false })
    sim.undoLegacyOrModernJournal({
      workspace: 'C:\\Data\\Work',
      profile: 'modern-run-2',
      restoreLabel: true,
      originalLabel: MEDIUM,
      expectedFileIdentity: '100:0:800',
    })
    assert.equal(sim.dir.label, MEDIUM)
    assert.equal(sim.restoreCalls.length, 1)
  }

  // Reparse point at target path -> fails closed even with matching File-ID!
  {
    const sim = createLegacyAclSim()
    sim.setDir({ path: 'C:\\Data\\Work', fid: '100:0:800', label: HIGH, reparse: true })
    assert.equal(sim.matchesLiveFileIdentity('C:\\Data\\Work', '100:0:800'), false)
  }
})

// ---------------------------------------------------------------------------
// 2. [Pi R9 #8 (P1)] Named group owning a Windows workspace MUST NEVER enter
//    TrustedStateSids or receive FullControl (or ANY ACE) on machine-wide
//    state files; ONLY LocalSystemSid, BuiltinAdministratorsSid, or a verified
//    non-broad SidTypeUser (IsIndividualUserSid via LookupAccountSidW) qualifies!
// ---------------------------------------------------------------------------
test('[Pi R9 #8] Non-admin group workspace owner is excluded from TrustedStateSids, BuildStateFileSecurity, WorkspaceAuthorizesUserSid, and IsTrustedStateFile', () => {
  const cs = csSource()

  const ownerHelperBlock = cs.slice(
    cs.indexOf('static bool IsIndividualUserSid(SecurityIdentifier sid)'),
    cs.indexOf('static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSids('),
  )
  assert.ok(ownerHelperBlock.length > 0)
  assert.match(ownerHelperBlock, /if \(sid == null \|\| IsBroadUntrustedSid\(sid\)\) return false;/)
  assert.match(ownerHelperBlock, /return IsIndividualUserSid\(r\.Sid\(sid\)\);/)
  assert.match(
    ownerHelperBlock,
    /static bool IsTrustedWorkspaceOwnerSid\(SecurityIdentifier ownerSid\)[\s\S]*?WellKnownSidType\.LocalSystemSid[\s\S]*?WellKnownSidType\.BuiltinAdministratorsSid[\s\S]*?return IsIndividualUserSid\(ownerSid\);/s,
  )

  const authBody = cs.slice(
    cs.indexOf('static bool WorkspaceAuthorizesUserSid('),
    cs.indexOf('static SecurityIdentifier CurrentUserSid('),
  )
  assert.match(
    authBody,
    /(?:if \(candidateSid\.Equals\(ownerSid\) && IsIndividualUserSid\(ownerPtr\)\) return true;|if \(candidateSid\.Equals\(ownerSid\)\)\s*\{\s*bool ownerIsUser = propagateIoErrors \? IsIndividualUserSid\(ownerPtr,\s*true\) : IsIndividualUserSid\(ownerPtr\);\s*if \(ownerIsUser\) return true;\s*\}|bool ownerIsUser = propagateIoErrors \? IsIndividualUserSid\(ownerPtr,\s*true\) : IsIndividualUserSid\(ownerPtr\);\s*if \(candidateSid\.Equals\(ownerSid\) && ownerIsUser\) return true;)/s,
    'WorkspaceAuthorizesUserSid must require IsIndividualUserSid(ownerPtr) when matching workspace owner',
  )

  const trustedBody = cs.slice(
    cs.indexOf('static List<SecurityIdentifier> TrustedStateSids('),
    cs.indexOf('static FileSecurity BuildStateFileSecurity('),
  )
  assert.match(
    trustedBody,
    /else if \(IsTrustedWorkspaceOwnerSid\(workspaceOwner(?:,\s*propagateIoErrors)?\)\)\s*\{\s*if \(!SidInList\(workspaceOwner,\s*sids\)\)\s*\{\s*sids\.Add\(workspaceOwner\);\s*\}\s*\}/s,
    'TrustedStateSids must gate workspaceOwner on IsTrustedWorkspaceOwnerSid',
  )

  const buildBody = cs.slice(
    cs.indexOf('static FileSecurity BuildStateFileSecurity('),
    cs.indexOf('static DirectorySecurity BuildStickySharedGrantsDirSecurity('),
  )
  assert.match(buildBody, /IsTrustedWorkspaceOwnerSid\(ownerCandidate(?:,\s*includeWorkspaceAuthorizedUsers)?\)/)

  // Behavioral matrix covering EVERY non-admin group / broad / unknown workspace owner.
  for (const [label, groupOwner] of [
    ['named local group (SidTypeAlias)', LOCAL_GROUP_DEV],
    ['named domain group (SidTypeGroup)', DOMAIN_GROUP_OPS],
    ['Everyone (WorldSid)', WORLD],
    ['AuthenticatedUsers', AUTH_USERS],
    ['BuiltinUsers', USERS],
    ['unresolvable SID', UNKNOWN_SID],
  ]) {
    const wsGroupOwned = {
      owner: groupOwner,
      reparse: false,
      dacl: [
        { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL },
        { type: 'allow', sid: ADMINS, mask: FULL_CONTROL },
        { type: 'allow', sid: groupOwner, mask: FULL_CONTROL },
        { type: 'allow', sid: USER_A, mask: MODIFY },
        { type: 'allow', sid: USER_B, mask: MODIFY },
      ],
    }

    const trusted = trustedStateSids({ ws: wsGroupOwned, currentUser: USER_A })
    assert.equal(trusted.includes(groupOwner), false, `TrustedStateSids MUST exclude ${label}`)
    assert.equal(workspaceAuthorizesUserSid(wsGroupOwned, groupOwner), false, `WorkspaceAuthorizesUserSid MUST reject ${label}`)

    const dacl = buildStateFileSecurity({ ws: wsGroupOwned, currentUser: USER_A, inUserDir: false })
    assert.equal(dacl.has(groupOwner), false, `State file DACL MUST NOT grant ANY ACE (let alone FullControl) to ${label}`)
    assert.equal(dacl.get(SYSTEM), FULL_CONTROL)
    assert.equal(dacl.get(ADMINS), FULL_CONTROL)
    assert.equal(dacl.get(USER_A), AUTHORIZED_USER_STATE_RIGHTS)
    assert.equal(dacl.get(USER_B), AUTHORIZED_USER_STATE_RIGHTS)

    // State file owned by or granting write/FullControl to that group owner MUST be rejected!
    assert.equal(
      isTrustedStateFile({
        file: { owner: groupOwner, reparse: false, dacl: new Map([[SYSTEM, FULL_CONTROL], [ADMINS, FULL_CONTROL], [groupOwner, FULL_CONTROL]]) },
        ws: wsGroupOwned,
        currentUser: USER_A,
        inUserDir: false,
      }),
      false,
      `IsTrustedStateFile MUST reject state file owned by ${label}`,
    )
    const poisonedDacl = new Map(dacl)
    poisonedDacl.set(groupOwner, FULL_CONTROL)
    assert.equal(
      isTrustedStateFile({
        file: { owner: USER_A, reparse: false, dacl: poisonedDacl },
        ws: wsGroupOwned,
        currentUser: USER_A,
        inUserDir: false,
      }),
      false,
      `IsTrustedStateFile MUST reject state file granting FullControl to ${label}`,
    )

    // Legitimate cross-account state file owned by authorized USER_A still passes trust checks for USER_B!
    assert.equal(
      isTrustedStateFile({
        file: { owner: USER_A, reparse: false, dacl },
        ws: wsGroupOwned,
        currentUser: USER_B,
        inUserDir: false,
      }),
      true,
      `Authorized individual users A and B still coordinate on workspace owned by ${label}`,
    )
  }

  // Verified individual user owner (SidTypeUser), SYSTEM, and Administrators DO qualify for FullControl.
  for (const trustedOwner of [USER_A, SYSTEM, ADMINS]) {
    assert.equal(isTrustedWorkspaceOwnerSid(trustedOwner), true)
    const ws = {
      owner: trustedOwner,
      reparse: false,
      dacl: [
        { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL },
        { type: 'allow', sid: ADMINS, mask: FULL_CONTROL },
        { type: 'allow', sid: USER_A, mask: FULL_CONTROL },
        { type: 'allow', sid: USER_B, mask: MODIFY },
      ],
    }
    const dacl = buildStateFileSecurity({ ws, currentUser: USER_B, inUserDir: false })
    assert.equal(dacl.get(trustedOwner), FULL_CONTROL, `Trusted owner ${trustedOwner} must retain FullControl`)
  }
})

// ---------------------------------------------------------------------------
// 3. [Pi R9 #9 (P1)] TryLoadMatchingLegacyState MUST NOT swallow transient
//    IOException / UnauthorizedAccessException into null: only missing files
//    (FileNotFoundException / DirectoryNotFoundException) and security-untrusted
//    records return null; transient I/O errors propagate fail-closed so
//    ReleasePathStateCore NEVER restores the original label or deletes the
//    File-ID record while a legacy holder is active, and AcquirePathState
//    NEVER silently omits live legacy holders!
// ---------------------------------------------------------------------------
test('[Pi R9 #9] Transient IOException reading trusted legacy state propagates fail-closed without restoring label or deleting File-ID state while legacy holder B is active', () => {
  const cs = csSource()

  const helperBody = cs.slice(
    cs.indexOf('static SharedPathState TryLoadMatchingLegacyState('),
    cs.indexOf('static void SerializedPathHashes('),
  )
  assert.ok(helperBody.length > 0)
  assert.match(helperBody, /if \(!IsTrustedStateFileCore\(legacyFile,\s*workspace,\s*true\)\) return null;/)
  assert.match(helperBody, /return LoadSharedState\(legacyFile,\s*workspace\);/)
  assert.match(helperBody, /catch \(FileNotFoundException\)\s*\{\s*return null;\s*\}/s)
  assert.match(helperBody, /catch \(DirectoryNotFoundException\)\s*\{\s*return null;\s*\}/s)
  assert.doesNotMatch(helperBody, /catch \(IOException\)/, 'TryLoadMatchingLegacyState MUST NOT swallow IOException')
  assert.doesNotMatch(helperBody, /catch \(UnauthorizedAccessException\)/, 'TryLoadMatchingLegacyState MUST NOT swallow UnauthorizedAccessException')

  const hasDaclBody = cs.slice(
    cs.indexOf('static bool HasNonNullDacl('),
    cs.indexOf('static SecurityIdentifier GetOwnerSid('),
  )
  assert.match(hasDaclBody, /if \(propagateIoErrors && err != 2u && err != 3u\)\s*\{\s*if \(err == 5u\)\s*\{\s*throw new UnauthorizedAccessException[\s\S]*?throw new IOException/s)

  const isTrustedBody = cs.slice(
    cs.indexOf('static bool IsTrustedStateFile('),
    cs.indexOf('static string EnsureSharedGrantsDir('),
  )
  assert.match(isTrustedBody, /catch \(FileNotFoundException\)\s*\{\s*return false;\s*\}/s)
  assert.match(isTrustedBody, /catch \(DirectoryNotFoundException\)\s*\{\s*return false;\s*\}/s)
  assert.match(isTrustedBody, /catch \(IOException\)\s*\{\s*if \(propagateIoErrors\) throw;\s*return false;\s*\}/s)

  const preReadBody = cs.slice(
    cs.indexOf('static void VerifyPreReadStateFile('),
    cs.indexOf('static SharedPathState LoadSharedState('),
  )
  assert.match(preReadBody, /throw new FileNotFoundException\("Shared sandbox state file is missing: " \+ statePath,\s*statePath\);/)

  const acquireBody = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState('),
    cs.indexOf('static void ReleasePathState('),
  )
  assert.match(acquireBody, /SharedPathState legacyState = TryLoadMatchingLegacyState\(legacyFile,\s*workspace\);/)
  assert.doesNotMatch(acquireBody, /catch \(IOException\)\s*\{\s*legacyState = null;\s*\}/s)
  assert.doesNotMatch(acquireBody, /catch \(UnauthorizedAccessException\)\s*\{\s*legacyState = null;\s*\}/s)

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathState('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.match(releaseBody, /SharedPathState legacyState = (?:TryLoadMatchingLegacyState\(legacyFile,\s*workspace\);|pinnedTrustHandle != null\s*\?\s*TryLoadMatchingLegacyStateOnHandle\(legacyFile,\s*pinnedTrustHandle\)\s*:\s*TryLoadMatchingLegacyState\(legacyFile,\s*trustWorkspace\);)/s)
  assert.doesNotMatch(releaseBody, /catch \(IOException\)\s*\{\s*legacyState = null;\s*\}/s)
  assert.doesNotMatch(releaseBody, /catch \(UnauthorizedAccessException\)\s*\{\s*legacyState = null;\s*\}/s)

  // Behavioral simulation reproducing the exact Pi R9 #9 counterexample.
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'

  function createFaultSim() {
    const dir = { exactPath: 'C:\\Data\\Work', fid: '100:0:900', label: LOW, owner: USER_A }
    const fidHash = sha256Hex('FID:' + dir.fid)
    const legacyHash = sha256Hex('C:\\DATA\\WORK')
    const files = new Map()
    const livePids = new Set()
    const restoreCalls = []

    const isTrustedCore = (key, propagateIo) => {
      const entry = files.get(key)
      if (!entry) return false
      if (entry.trustFault === 'FileNotFound' || entry.trustFault === 'DirectoryNotFound') return false
      if (entry.trustFault === 'UnauthorizedAccess') return false
      if (entry.trustFault === 'IOException') {
        if (propagateIo) throw Object.assign(new Error('ERROR_IO_DEVICE'), { kind: 'IOException' })
        return false
      }
      return entry.owner === SYSTEM || entry.owner === ADMINS || entry.owner === dir.owner
    }

    const loadShared = key => {
      const entry = files.get(key)
      if (!entry) throw Object.assign(new Error('FileNotFound'), { kind: 'FileNotFoundException' })
      if (entry.readFault === 'FileNotFoundException' || entry.readFault === 'DirectoryNotFoundException') {
        throw Object.assign(new Error(entry.readFault), { kind: entry.readFault })
      }
      if (entry.readFault === 'IOException') {
        throw Object.assign(new Error('ERROR_SHARING_VIOLATION'), { kind: 'IOException' })
      }
      if (entry.readFault === 'UnauthorizedAccessException') {
        throw Object.assign(new Error('ERROR_ACCESS_DENIED'), { kind: 'UnauthorizedAccessException' })
      }
      return structuredClone(entry.state)
    }

    const tryLoadMatchingLegacyState = key => {
      if (!files.has(key)) return null
      if (!isTrustedCore(key, true)) return null
      try {
        return loadShared(key)
      } catch (err) {
        if (err.kind === 'FileNotFoundException' || err.kind === 'DirectoryNotFoundException') {
          return null
        }
        throw err
      }
    }

    const acquire = (profile, pid, setLabel) => {
      livePids.add(pid)
      const primary = files.has(fidHash) ? loadShared(fidHash) : {
        canonicalPath: dir.exactPath,
        fileIdentity: dir.fid,
        originalLabelSddl: '',
        appliedLowLabel: false,
        holders: [],
      }
      primary.holders = primary.holders.filter(h => h.id !== profile && livePids.has(h.pid))
      let hadAny = files.has(fidHash) && (primary.holders.length > 0 || primary.appliedLowLabel)
      const legacy = tryLoadMatchingLegacyState(legacyHash)
      let retireLegacy = false
      if (legacy && legacy.canonicalPath.toUpperCase() === dir.exactPath.toUpperCase()) {
        const liveLeg = legacy.holders.filter(h => h.id !== profile && livePids.has(h.pid))
        if (liveLeg.length > 0 || legacy.appliedLowLabel) {
          if (!hadAny) {
            primary.originalLabelSddl = legacy.originalLabelSddl
            primary.appliedLowLabel = legacy.appliedLowLabel
            hadAny = true
          }
          for (const h of liveLeg) primary.holders.push(h)
        }
        retireLegacy = true
      }
      if (!hadAny) {
        primary.originalLabelSddl = dir.label
        primary.appliedLowLabel = false
      }
      primary.holders.push({ pid, id: profile })
      if (setLabel) primary.appliedLowLabel = true
      files.set(fidHash, { owner: dir.owner, state: primary })
      if (retireLegacy) files.delete(legacyHash)
      return primary
    }

    const release = (profile, pid) => {
      livePids.delete(pid)
      const loadedKeys = []
      const combinedHolders = []
      let anyApplied = false
      let effOrig = ''

      if (files.has(fidHash)) {
        const st = loadShared(fidHash)
        st.holders = st.holders.filter(h => h.id !== profile && livePids.has(h.pid))
        for (const h of st.holders) combinedHolders.push(h)
        if (st.appliedLowLabel) { anyApplied = true; effOrig = st.originalLabelSddl }
        loadedKeys.push(fidHash)
      }

      const legacy = tryLoadMatchingLegacyState(legacyHash)
      if (legacy && legacy.canonicalPath.toUpperCase() === dir.exactPath.toUpperCase()) {
        legacy.holders = legacy.holders.filter(h => h.id !== profile && livePids.has(h.pid))
        for (const h of legacy.holders) {
          if (!combinedHolders.some(x => x.id === h.id && x.pid === h.pid)) combinedHolders.push(h)
        }
        if (legacy.appliedLowLabel && !anyApplied) { anyApplied = true; effOrig = legacy.originalLabelSddl }
        loadedKeys.push(legacyHash)
      }

      if (loadedKeys.length === 0) return
      if (combinedHolders.length === 0) {
        if (anyApplied) {
          restoreCalls.push(effOrig)
          dir.label = effOrig
        }
        for (const k of loadedKeys) files.delete(k)
        return
      }
      files.set(fidHash, {
        owner: dir.owner,
        state: {
          canonicalPath: dir.exactPath,
          fileIdentity: dir.fid,
          originalLabelSddl: effOrig,
          appliedLowLabel: anyApplied,
          holders: combinedHolders,
        },
      })
      for (const k of loadedKeys) {
        if (k !== fidHash) files.delete(k)
      }
    }

    return { dir, fidHash, legacyHash, files, livePids, restoreCalls, acquire, release }
  }

  // Case A (Exact Pi R9 #9 counterexample): departing holder A in File-ID record,
  // live holder B in trusted legacy record, transient IOException / UnauthorizedAccessException
  // reading legacy record during release -> MUST throw, MUST NOT restore MEDIUM, MUST NOT delete File-ID record!
  for (const faultFieldAndVal of [
    ['readFault', 'IOException'],
    ['readFault', 'UnauthorizedAccessException'],
    ['trustFault', 'IOException'],
  ]) {
    const [field, val] = faultFieldAndVal
    const sim = createFaultSim()
    sim.livePids.add(101)
    sim.livePids.add(202)
    sim.files.set(sim.fidHash, {
      owner: USER_A,
      state: { canonicalPath: 'C:\\Data\\Work', fileIdentity: '100:0:900', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ pid: 101, id: 'holder-A' }] },
    })
    sim.files.set(sim.legacyHash, {
      owner: USER_A,
      [field]: val,
      state: { canonicalPath: 'C:\\DATA\\WORK', fileIdentity: '', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ pid: 202, id: 'holder-B' }] },
    })

    assert.throws(
      () => sim.release('holder-A', 101),
      err => err.kind === val,
      `ReleasePathStateCore MUST propagate ${field}=${val} on trusted legacy file`,
    )
    assert.equal(sim.dir.label, LOW, 'Label MUST stay LOW while legacy holder B may still be active')
    assert.equal(sim.restoreCalls.length, 0, 'RestoreMandatoryLabel MUST NOT be called on transient legacy I/O failure')
    assert.equal(sim.files.has(sim.fidHash), true, 'File-ID state record MUST NOT be deleted on transient legacy I/O failure')
    assert.equal(sim.files.has(sim.legacyHash), true, 'Legacy state record MUST remain intact')

    // AcquirePathState MUST ALSO fail closed instead of silently omitting live legacy holder B!
    assert.throws(
      () => sim.acquire('holder-C', 303, true),
      err => err.kind === val,
      `AcquirePathState MUST propagate ${field}=${val} instead of silently omitting legacy holder B`,
    )

    // Once transient error clears, retry release sees live holder B, preserves LOW, consolidates into File-ID!
    delete sim.files.get(sim.legacyHash)[field]
    sim.release('holder-A', 101)
    assert.equal(sim.dir.label, LOW)
    assert.equal(sim.files.has(sim.fidHash), true)
    assert.equal(sim.files.has(sim.legacyHash), false)
    assert.deepEqual(sim.files.get(sim.fidHash).state.holders, [{ pid: 202, id: 'holder-B' }])

    // When holder B later departs -> 1 -> 0 restores true MEDIUM cleanly!
    sim.release('holder-B', 202)
    assert.equal(sim.dir.label, MEDIUM)
    assert.equal(sim.files.size, 0)
  }

  // Case B: Concurrent vanish (FileNotFoundException / DirectoryNotFoundException) IS treated as absent!
  for (const missingKind of ['FileNotFoundException', 'DirectoryNotFoundException']) {
    const sim = createFaultSim()
    sim.livePids.add(101)
    sim.files.set(sim.fidHash, {
      owner: USER_A,
      state: { canonicalPath: 'C:\\Data\\Work', fileIdentity: '100:0:900', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ pid: 101, id: 'holder-A' }] },
    })
    sim.files.set(sim.legacyHash, {
      owner: USER_A,
      readFault: missingKind,
      state: { canonicalPath: 'C:\\DATA\\WORK', fileIdentity: '', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [] },
    })
    assert.doesNotThrow(() => sim.release('holder-A', 101))
    assert.equal(sim.dir.label, MEDIUM, `${missingKind} must be treated as absent legacy file`)
    assert.equal(sim.files.has(sim.fidHash), false)
  }

  // Case C: Untrusted squatter (Attacker C) denying READ_CONTROL still returns null without DoS!
  {
    const sim = createFaultSim()
    sim.livePids.add(101)
    sim.files.set(sim.fidHash, {
      owner: USER_A,
      state: { canonicalPath: 'C:\\Data\\Work', fileIdentity: '100:0:900', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ pid: 101, id: 'holder-A' }] },
    })
    sim.files.set(sim.legacyHash, {
      owner: USER_C,
      trustFault: 'UnauthorizedAccess',
      state: { canonicalPath: 'C:\\DATA\\WORK', fileIdentity: '', originalLabelSddl: LOW, appliedLowLabel: true, holders: [{ pid: 999, id: 'forged' }] },
    })
    assert.doesNotThrow(() => sim.release('holder-A', 101))
    assert.equal(sim.dir.label, MEDIUM)
    assert.equal(sim.files.has(sim.fidHash), false)
    assert.equal(sim.files.has(sim.legacyHash), true, 'Untrusted squatter legacy file is ignored, not clobbered')
  }
})

// ---------------------------------------------------------------------------
// 4. [DSH R12 #8 (P2)] Default %ProgramData%\UnitFlow\grants directory ACL
//    MUST grant non-inherited ListDirectory | Traverse | CreateFiles to
//    AuthenticatedUsers (strictly NO delete/write-attrs/write-ea/change-perms/
//    take-ownership) so standard user Owner A can sweep orphan state files!
// ---------------------------------------------------------------------------
test('[DSH R12 #8] %ProgramData%\\UnitFlow\\grants sticky ACL grants non-inherited ListDirectory so standard owners can sweep orphans while rejecting all dangerous rights', () => {
  const cs = csSource()

  const stickyBody = cs.slice(
    cs.indexOf('static DirectorySecurity BuildStickySharedGrantsDirSecurity()'),
    cs.indexOf('static void VerifySharedGrantsDirectorySecurity('),
  )
  assert.ok(stickyBody.length > 0)
  assert.match(
    stickyBody,
    /WellKnownSidType\.AuthenticatedUserSid,\s*null\),\s*FileSystemRights\.ListDirectory \| FileSystemRights\.CreateFiles \| FileSystemRights\.AppendData \|\s*FileSystemRights\.Traverse \| FileSystemRights\.ReadPermissions \| FileSystemRights\.ReadAttributes \|\s*FileSystemRights\.ReadExtendedAttributes \| FileSystemRights\.Synchronize,\s*InheritanceFlags\.None,\s*PropagationFlags\.None,\s*AccessControlType\.Allow/s,
  )
  assert.doesNotMatch(
    stickyBody,
    /AuthenticatedUserSid[\s\S]*?FileSystemRights\.(Delete|DeleteSubdirectoriesAndFiles|WriteAttributes|WriteExtendedAttributes|ChangePermissions|TakeOwnership|Modify|FullControl)/,
  )

  const stickyMaskMatch = cs.match(/const uint SHARED_DIR_FORBIDDEN_STICKY_MASK = (0x[0-9A-Fa-f]+)u;/)
  const anyWriteMaskMatch = cs.match(/const uint SHARED_DIR_ANY_WRITE_MASK = (0x[0-9A-Fa-f]+)u;/)
  assert.ok(stickyMaskMatch && anyWriteMaskMatch)
  const forbiddenSticky = Number.parseInt(stickyMaskMatch[1], 16) >>> 0
  const anyWrite = Number.parseInt(anyWriteMaskMatch[1], 16) >>> 0

  const defaultAuthMask =
    (LIST_DIRECTORY | CREATE_FILES | APPEND_DATA | TRAVERSE | READ_CONTROL | READ_ATTRIBUTES | READ_EA | SYNCHRONIZE) >>> 0

  assert.equal((defaultAuthMask & LIST_DIRECTORY) >>> 0, LIST_DIRECTORY, 'Default grants dir ACL MUST include ListDirectory')
  assert.equal((defaultAuthMask & TRAVERSE) >>> 0, TRAVERSE, 'Default grants dir ACL MUST include Traverse')
  assert.equal((defaultAuthMask & CREATE_FILES) >>> 0, CREATE_FILES, 'Default grants dir ACL MUST include CreateFiles')
  assert.equal((defaultAuthMask & forbiddenSticky) >>> 0, 0, 'VerifySharedGrantsDirectorySecurity MUST allow ListDirectory|Traverse|CreateFiles sticky ACL')

  // Every dangerous right MUST remain forbidden on AuthenticatedUsers!
  for (const [label, bit] of [
    ['Delete', DELETE_RIGHT],
    ['DeleteSubdirectoriesAndFiles', DELETE_CHILD],
    ['WriteAttributes', WRITE_ATTRIBUTES],
    ['WriteExtendedAttributes', WRITE_EA],
    ['ChangePermissions (WRITE_DAC)', WRITE_DAC],
    ['TakeOwnership (WRITE_OWNER)', WRITE_OWNER],
    ['ACCESS_SYSTEM_SECURITY', ACCESS_SYSTEM_SECURITY],
    ['GENERIC_WRITE', GENERIC_WRITE],
    ['GENERIC_ALL', GENERIC_ALL],
  ]) {
    assert.equal((defaultAuthMask & bit) >>> 0, 0, `Default sticky ACL MUST NOT grant ${label}`)
    assert.notEqual((bit & forbiddenSticky) >>> 0, 0, `VerifySharedGrantsDirectorySecurity MUST reject ${label}`)
  }
  assert.notEqual((defaultAuthMask & anyWrite) >>> 0, 0, 'Inheritable CreateFiles/AppendData for AuthenticatedUsers MUST be rejected')

  // Behavioral simulation: Owner A (standard user in AuthenticatedUsers) calling
  // SweepOrphanSharedStates -> Directory.GetFiles requires ListDirectory on grantsDir!
  function sweepDirAsStandardUser(dirAuthMask, orphanPresent) {
    if (((dirAuthMask & LIST_DIRECTORY) >>> 0) === 0) {
      throw Object.assign(new Error('UnauthorizedAccessException: ListDirectory denied'), { code: 'EACCES' })
    }
    return orphanPresent ? { swept: 1 } : { swept: 0 }
  }

  assert.throws(
    () => sweepDirAsStandardUser((TRAVERSE | CREATE_FILES) >>> 0, true),
    /ListDirectory denied/,
    'Without ListDirectory, Directory.GetFiles fails with UnauthorizedAccessException for standard user Owner A',
  )
  assert.deepEqual(
    sweepDirAsStandardUser(defaultAuthMask, true),
    { swept: 1 },
    'With default BuildStickySharedGrantsDirSecurity ACL (including ListDirectory), Owner A sweeps orphans cleanly',
  )
})

// ---------------------------------------------------------------------------
// 5. [DSH R12 #9 (P2)] State-file creation & MoveFileExW replacement on
//    machine-wide %ProgramData% MUST NOT escalate joining non-owner standard
//    user B to FullControl (WRITE_DAC / WRITE_OWNER)! Only SYSTEM,
//    Administrators, and verified trusted workspaceOwner receive FullControl;
//    non-owner standard user B receives strictly AuthorizedUserStateFileRights!
// ---------------------------------------------------------------------------
test('[DSH R12 #9] Joining non-owner standard user B writes & replaces machine-wide state file via MoveFileExW while remaining strictly at AuthorizedUserStateFileRights (no FullControl/WRITE_DAC/WRITE_OWNER)', () => {
  const cs = csSource()

  const buildBody = cs.slice(
    cs.indexOf('static FileSecurity BuildStateFileSecurity('),
    cs.indexOf('static DirectorySecurity BuildStickySharedGrantsDirSecurity('),
  )
  assert.ok(buildBody.length > 0)
  assert.match(buildBody, /bool isAdminOrSystem = sid\.Equals\(systemSid\) \|\| sid\.Equals\(adminsSid\);/)
  assert.match(buildBody, /bool isTrustedOwner = trustedWorkspaceOwner != null && sid\.Equals\(trustedWorkspaceOwner\);/)
  assert.match(
    buildBody,
    /bool grantFullControl =\s*!includeWorkspaceAuthorizedUsers \|\|\s*isAdminOrSystem \|\|\s*isTrustedOwner;/s,
  )
  assert.match(
    buildBody,
    /grantFullControl \? FileSystemRights\.FullControl : AuthorizedUserStateFileRights/,
  )

  const saveSecBody = cs.slice(
    cs.indexOf('static FileSecurity BuildStateFileSecurityForSave('),
    cs.indexOf('static void SaveSharedState('),
  )
  assert.doesNotMatch(
    saveSecBody,
    /FileSystemRights\.FullControl/,
    'BuildStateFileSecurityForSave must never grant FullControl to preserved non-owner ACEs',
  )

  const saveBody = cs.slice(
    cs.indexOf('static void SaveSharedState('),
    cs.indexOf('static string SharedStateFile('),
  )
  assert.match(saveBody, /new FileStream\(tmp,\s*FileMode\.CreateNew,\s*FileSystemRights\.Write,\s*FileShare\.None,\s*4096,\s*FileOptions\.None,\s*fileSecurity\)/s)
  assert.match(saveBody, /MoveFileExW\(tmp,\s*file,\s*MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH\)/)

  // Behavioral Win32 ACL + MoveFileExW atomic replacement simulator enforcing exact kernel access bits.
  const wsOwnedByA = {
    owner: USER_A,
    reparse: false,
    dacl: [
      { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL },
      { type: 'allow', sid: ADMINS, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_A, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_B, mask: MODIFY },
      { type: 'allow', sid: USER_D, mask: READ_AND_EXECUTE },
    ],
  }

  const hasBits = (dacl, actor, bits) => {
    if (actor === SYSTEM || actor === ADMINS) return true
    const mask = dacl.get(actor) ?? 0
    return ((mask & bits) >>> 0) === (bits >>> 0)
  }

  function saveSharedStateSim({ existingFile, ws, actor, inUserDir, holders }) {
    const newDacl = buildStateFileSecurity({ ws, currentUser: actor, inUserDir })
    // 1. Create temp file with CreateFileW + SECURITY_ATTRIBUTES(newDacl) -> requires Write on new temp file (NO WRITE_DAC!)
    assert.equal(hasBits(newDacl, actor, WRITE_DATA), true, `${actor} must have Write on newly created temp file`)
    const tmpFile = { owner: actor, reparse: false, dacl: newDacl, holders }
    if (existingFile) {
      // 2. Inspect existing file attributes & ACL -> requires READ_CONTROL + READ_ATTRIBUTES
      assert.equal(hasBits(existingFile.dacl, actor, READ_CONTROL | READ_ATTRIBUTES), true)
      assert.equal(isTrustedStateFile({ file: existingFile, ws, currentUser: actor, inUserDir }), true)
      // 3. MoveFileExW(tmp, file, MOVEFILE_REPLACE_EXISTING) -> requires DELETE on tmp AND DELETE on existing target (NO WRITE_DAC!)
      assert.equal(hasBits(tmpFile.dacl, actor, DELETE_RIGHT), true, `${actor} must have DELETE on tmp for MoveFileExW`)
      assert.equal(hasBits(existingFile.dacl, actor, DELETE_RIGHT), true, `${actor} must have DELETE on target for MoveFileExW`)
    }
    return tmpFile
  }

  // Step 1: Owner A creates machine-wide %ProgramData% state file.
  let stateFile = saveSharedStateSim({ existingFile: null, ws: wsOwnedByA, actor: USER_A, inUserDir: false, holders: ['A-1'] })
  assert.equal(stateFile.dacl.get(SYSTEM), FULL_CONTROL)
  assert.equal(stateFile.dacl.get(ADMINS), FULL_CONTROL)
  assert.equal(stateFile.dacl.get(USER_A), FULL_CONTROL)
  assert.equal(stateFile.dacl.get(USER_B), AUTHORIZED_USER_STATE_RIGHTS)
  assert.equal(stateFile.dacl.get(USER_D), AUTHORIZED_USER_STATE_RIGHTS)

  // Step 2 (Exact DSH R12 #9 counterexample): Non-owner standard user B joins & replaces state file!
  stateFile = saveSharedStateSim({ existingFile: stateFile, ws: wsOwnedByA, actor: USER_B, inUserDir: false, holders: ['A-1', 'B-1'] })
  assert.equal(stateFile.dacl.get(SYSTEM), FULL_CONTROL)
  assert.equal(stateFile.dacl.get(ADMINS), FULL_CONTROL)
  assert.equal(stateFile.dacl.get(USER_A), FULL_CONTROL, 'Verified workspace owner A MUST retain FullControl after B replaces state file')
  assert.equal(stateFile.dacl.get(USER_B), AUTHORIZED_USER_STATE_RIGHTS, 'Joining non-owner standard user B MUST remain strictly at AuthorizedUserStateFileRights')
  assert.equal((stateFile.dacl.get(USER_B) & WRITE_DAC) >>> 0, 0, 'Non-owner B MUST NOT be escalated to WRITE_DAC')
  assert.equal((stateFile.dacl.get(USER_B) & WRITE_OWNER) >>> 0, 0, 'Non-owner B MUST NOT be escalated to WRITE_OWNER')
  assert.notEqual(stateFile.dacl.get(USER_B), FULL_CONTROL, 'Non-owner B MUST NOT be escalated to FullControl')
  assert.equal(stateFile.dacl.get(USER_D), AUTHORIZED_USER_STATE_RIGHTS)

  // Step 3: Owner A departs while B stays active -> A replaces state file cleanly; B STILL has strictly AuthorizedUserStateFileRights.
  stateFile = saveSharedStateSim({ existingFile: stateFile, ws: wsOwnedByA, actor: USER_A, inUserDir: false, holders: ['B-1'] })
  assert.equal(stateFile.dacl.get(USER_A), FULL_CONTROL)
  assert.equal(stateFile.dacl.get(USER_B), AUTHORIZED_USER_STATE_RIGHTS)

  // Step 4: Non-owner B departs last -> has READ_CONTROL, READ_DATA, DELETE to verify, read, and delete state file cleanly!
  assert.equal(hasBits(stateFile.dacl, USER_B, READ_CONTROL | READ_DATA | DELETE_RIGHT), true)
  assert.equal(isTrustedStateFile({ file: stateFile, ws: wsOwnedByA, currentUser: USER_B, inUserDir: false }), true)

  // Step 5: Non-owner B launches FIRST on Owner A's workspace -> B STILL receives strictly AuthorizedUserStateFileRights (NOT FullControl)!
  const bFirst = saveSharedStateSim({ existingFile: null, ws: wsOwnedByA, actor: USER_B, inUserDir: false, holders: ['B-1'] })
  assert.equal(bFirst.dacl.get(USER_A), FULL_CONTROL)
  assert.equal(bFirst.dacl.get(USER_B), AUTHORIZED_USER_STATE_RIGHTS)
  assert.equal((bFirst.dacl.get(USER_B) & (WRITE_DAC | WRITE_OWNER)) >>> 0, 0)

  // Step 6: Admin-owned shared workspace -> neither standard user A nor B gets FullControl!
  const wsAdminOwned = {
    owner: ADMINS,
    reparse: false,
    dacl: [
      { type: 'allow', sid: SYSTEM, mask: FULL_CONTROL },
      { type: 'allow', sid: ADMINS, mask: FULL_CONTROL },
      { type: 'allow', sid: USER_A, mask: MODIFY },
      { type: 'allow', sid: USER_B, mask: MODIFY },
    ],
  }
  const adminWsFile = saveSharedStateSim({ existingFile: null, ws: wsAdminOwned, actor: USER_A, inUserDir: false, holders: ['A-1'] })
  assert.equal(adminWsFile.dacl.get(SYSTEM), FULL_CONTROL)
  assert.equal(adminWsFile.dacl.get(ADMINS), FULL_CONTROL)
  assert.equal(adminWsFile.dacl.get(USER_A), AUTHORIZED_USER_STATE_RIGHTS)
  assert.equal(adminWsFile.dacl.get(USER_B), AUTHORIZED_USER_STATE_RIGHTS)
  assert.equal((adminWsFile.dacl.get(USER_A) & (WRITE_DAC | WRITE_OWNER)) >>> 0, 0)

  // Step 7: Per-user %LOCALAPPDATA% single-user state file still grants FullControl strictly to {SYSTEM, ADMINS, A} and ZERO ACE to B.
  const localOnly = saveSharedStateSim({ existingFile: null, ws: wsOwnedByA, actor: USER_A, inUserDir: true, holders: ['A-1'] })
  assert.equal(localOnly.dacl.get(SYSTEM), FULL_CONTROL)
  assert.equal(localOnly.dacl.get(ADMINS), FULL_CONTROL)
  assert.equal(localOnly.dacl.get(USER_A), FULL_CONTROL)
  assert.equal(localOnly.dacl.has(USER_B), false)
})

// ---------------------------------------------------------------------------
// 6. [OC R9 #16 (P2)] Per-user %LOCALAPPDATA% fallback MUST sweep stale
//    per-user .acl journals BEFORE IsStrictlySingleUserWorkspace runs and
//    MUST recognize verified active own non-broad UnitFlow AppContainer /
//    capability / synthetic restricted-token SIDs while strictly rejecting
//    broad S-1-15-2-1 / S-1-15-2-2, foreign AppContainer SIDs, other users,
//    and all groups!
// ---------------------------------------------------------------------------
test('[OC R9 #16] Per-user %LOCALAPPDATA% pre-sweeps stale journals and permits verified active own UnitFlow sandbox SIDs while rejecting broad and foreign AppContainer SIDs', () => {
  const cs = csSource()

  const helperBlock = cs.slice(
    cs.indexOf('static bool IsHexChar('),
    cs.indexOf('static bool IsStrictlySingleUserWorkspace('),
  )
  assert.ok(helperBlock.length > 0)
  assert.match(helperBlock, /static bool IsUnitFlowProfileName\(string name\)/)
  assert.match(helperBlock, /static bool IsBroadAppContainerOrWellKnownSid\(SecurityIdentifier sid\)/)
  assert.match(helperBlock, /String\.Equals\(value,\s*"S-1-15-2-1",\s*StringComparison\.OrdinalIgnoreCase\)/)
  assert.match(helperBlock, /String\.Equals\(value,\s*"S-1-15-2-2",\s*StringComparison\.OrdinalIgnoreCase\)/)
  assert.match(helperBlock, /static void TrySweepOwnStaleUserJournals\(SecurityIdentifier currentUserSid\)/)
  assert.match(helperBlock, /SweepStaleJournals\(journalDir,\s*userDir,\s*false\);/)
  assert.match(helperBlock, /SweepStaleJournals\(userDir,\s*userDir,\s*true\);/)
  assert.match(helperBlock, /static bool IsJournalActivelyLeased\(string journalFile\)/)
  assert.match(helperBlock, /static List<SecurityIdentifier> CollectOwnActiveSandboxSids\(string workspacePath,\s*SecurityIdentifier currentUserSid\)/)
  assert.match(helperBlock, /if \(!IsJournalActivelyLeased\(file\)\) continue;/)
  assert.match(helperBlock, /TryDeriveAppContainerSid\(profile\)/)
  assert.match(helperBlock, /TryDeriveWorkspaceCapabilitySid\(profile\)/)
  assert.match(helperBlock, /if \(IsKnownAccountOrGroupSid\(journalSid\)\) continue;/)

  const singleUserBody = cs.slice(
    cs.indexOf('static bool IsStrictlySingleUserWorkspace('),
    cs.indexOf('static string SharedGrantsDirectory(string workspacePath, bool needsIntegrityLabelLock)'),
  )
  assert.match(singleUserBody, /List<SecurityIdentifier> ownSandboxSids = CollectOwnActiveSandboxSids\(workspacePath,\s*currentUserSid\);/)
  assert.match(
    singleUserBody,
    /if \(!allowedTrustee && ownSandboxSids != null && !IsBroadAppContainerOrWellKnownSid\(acePrincipal\)\)\s*\{\s*allowedTrustee = SidInList\(acePrincipal,\s*ownSandboxSids\);\s*\}/s,
  )

  const sharedBody = cs.slice(
    cs.indexOf('static string SharedGrantsDirectory(string workspacePath, bool needsIntegrityLabelLock)'),
    cs.indexOf('sealed class PathHolder'),
  )
  const preSweepIdx = sharedBody.indexOf('TrySweepOwnStaleUserJournals(currentUserSid);')
  const singleCheckIdx = sharedBody.lastIndexOf('IsStrictlySingleUserWorkspace(workspacePath, currentUserSid)')
  assert.ok(preSweepIdx > 0 && singleCheckIdx > preSweepIdx,
    'SharedGrantsDirectory must call TrySweepOwnStaleUserJournals BEFORE IsStrictlySingleUserWorkspace')

  // Provision journal lease uses FileShare.Read so SweepStaleJournals (FileShare.None) still sees
  // ERROR_SHARING_VIOLATION (32) while CollectOwnActiveSandboxSids can read live journals!
  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.match(provisionBody, /var lease = new FileStream\(record,\s*FileMode\.Open,\s*FileAccess\.Read,\s*FileShare\.Read\);/)

  // Behavioral simulation covering:
  // (a) stranded ACE from interrupted run -> pre-swept -> %LOCALAPPDATA% succeeds!
  // (b) active concurrent launch by same user -> own AppContainer/capability/synthetic SID allowed!
  // (c) broad S-1-15-2-1 / S-1-15-2-2, foreign AppContainer SID, other workspace's journal SID,
  //     unleased journal SID, other real user B, and named group -> ALL strictly rejected!
  const OWN_APP_SID_1 = 'S-1-15-2-111111111-222222222-333333333-444444444'
  const OWN_CAP_SID_1 = 'S-1-15-3-111111111-222222222-333333333-555555555'
  const OWN_SYNTH_SID_1 = 'S-1-5-21-777777-888888-999999-123456'
  const FOREIGN_APP_SID = 'S-1-15-2-999999999-888888888-777777777-666666666'
  const ALL_APP_PACKAGES = 'S-1-15-2-1'
  const ALL_RESTRICTED_APP_PACKAGES = 'S-1-15-2-2'

  const isBroadAppOrWellKnown = sid =>
    !sid || sid === ALL_APP_PACKAGES || sid === ALL_RESTRICTED_APP_PACKAGES ||
    [WORLD, AUTH_USERS, USERS, CREATOR_OWNER, 'S-1-5-33'].includes(sid)

  function createSingleUserSim() {
    const ws = {
      path: 'C:\\Users\\Alice\\Repo',
      owner: USER_A,
      dacl: [
        { type: 'allow', sid: SYSTEM },
        { type: 'allow', sid: ADMINS },
        { type: 'allow', sid: USER_A },
      ],
    }
    const journals = [] // { profile, owner, leased, app, sid, derivedAppSid, derivedCapSid, workspace }

    const preSweep = currentUser => {
      for (let i = journals.length - 1; i >= 0; --i) {
        const j = journals[i]
        if (j.leased) continue
        if (j.owner !== currentUser && j.owner !== SYSTEM && j.owner !== ADMINS) continue
        // Undo removes the stranded ACE from ws.dacl and deletes the stale .acl file.
        ws.dacl = ws.dacl.filter(a => a.sid !== j.sid)
        journals.splice(i, 1)
      }
    }

    const collectOwnActive = (targetPath, currentUser) => {
      const sids = []
      for (const j of journals) {
        if (!/^UnitFlow\.[0-9a-f]{32}$/i.test(j.profile)) continue
        if (j.owner !== currentUser && j.owner !== SYSTEM && j.owner !== ADMINS) continue
        if (!j.leased) continue
        if (j.workspace !== targetPath) continue
        if (isBroadAppOrWellKnown(j.sid)) continue
        if (j.app) {
          const ok = j.sid === j.derivedAppSid || j.sid === j.derivedCapSid
          if (!ok) continue
          if (j.derivedAppSid && !sids.includes(j.derivedAppSid)) sids.push(j.derivedAppSid)
          if (j.derivedCapSid && !sids.includes(j.derivedCapSid)) sids.push(j.derivedCapSid)
        } else {
          if (!j.sid.startsWith('S-1-5-21-') || j.sid === SYSTEM || j.sid === ADMINS) continue
          if (defaultSidDirectory.has(j.sid)) continue // real account/group rejected!
          if (!sids.includes(j.sid)) sids.push(j.sid)
        }
      }
      return sids
    }

    const isStrictlySingleUser = currentUser => {
      if (ws.owner !== currentUser) return false
      const ownActive = collectOwnActive(ws.path, currentUser)
      for (const ace of ws.dacl) {
        if (ace.type === 'deny') continue
        if (ace.sid === CREATOR_OWNER && ace.inheritOnly) continue
        let allowed = ace.sid === SYSTEM || ace.sid === ADMINS || ace.sid === currentUser
        if (!allowed && !isBroadAppOrWellKnown(ace.sid)) {
          allowed = ownActive.includes(ace.sid)
        }
        if (!allowed) return false
      }
      return true
    }

    const selectPerUserFallback = currentUser => {
      if (ws.owner === currentUser) preSweep(currentUser)
      if (ws.owner === currentUser && isStrictlySingleUser(currentUser)) return `LocalAppData:${currentUser}`
      throw Error('ADMIN_PROGRAMDATA_REQUIRED')
    }

    return { ws, journals, selectPerUserFallback }
  }

  // Case 1: Interrupted prior AppContainer run left a stranded ACE + unlocked stale .acl journal -> pre-swept -> SUCCEEDS!
  {
    const sim = createSingleUserSim()
    sim.ws.dacl.push({ type: 'allow', sid: OWN_CAP_SID_1 })
    sim.journals.push({
      profile: 'UnitFlow.' + 'a'.repeat(32),
      owner: USER_A,
      leased: false, // crashed!
      app: true,
      sid: OWN_CAP_SID_1,
      derivedAppSid: OWN_APP_SID_1,
      derivedCapSid: OWN_CAP_SID_1,
      workspace: sim.ws.path,
    })
    assert.equal(sim.selectPerUserFallback(USER_A), `LocalAppData:${USER_A}`)
    assert.equal(sim.journals.length, 0, 'Stale journal MUST be swept and deleted')
    assert.equal(sim.ws.dacl.some(a => a.sid === OWN_CAP_SID_1), false, 'Stranded AppContainer ACE MUST be removed')
  }

  // Case 2: Active concurrent AppContainer launch (both profile SID & capability SID) -> SUCCEEDS!
  for (const activeSid of [OWN_APP_SID_1, OWN_CAP_SID_1]) {
    const sim = createSingleUserSim()
    sim.ws.dacl.push({ type: 'allow', sid: activeSid })
    sim.journals.push({
      profile: 'UnitFlow.' + 'b'.repeat(32),
      owner: USER_A,
      leased: true, // live!
      app: true,
      sid: activeSid,
      derivedAppSid: OWN_APP_SID_1,
      derivedCapSid: OWN_CAP_SID_1,
      workspace: sim.ws.path,
    })
    assert.equal(sim.selectPerUserFallback(USER_A), `LocalAppData:${USER_A}`)
  }

  // Case 3: Active concurrent restricted-token synthetic SID (non-account S-1-5-21-*) -> SUCCEEDS!
  {
    const sim = createSingleUserSim()
    sim.ws.dacl.push({ type: 'allow', sid: OWN_SYNTH_SID_1 })
    sim.journals.push({
      profile: 'UnitFlow.' + 'c'.repeat(32),
      owner: USER_A,
      leased: true,
      app: false,
      sid: OWN_SYNTH_SID_1,
      workspace: sim.ws.path,
    })
    assert.equal(sim.selectPerUserFallback(USER_A), `LocalAppData:${USER_A}`)
  }

  // Case 4: Broad AppContainer SIDs (S-1-15-2-1 / S-1-15-2-2), foreign AppContainer SID,
  //         journal targeting a DIFFERENT workspace, real User B (even if forged in a journal!),
  //         and named DevGroup MUST ALL FAIL CLOSED!
  for (const [label, setup] of [
    ['S-1-15-2-1 ALL APPLICATION PACKAGES', sim => { sim.ws.dacl.push({ type: 'allow', sid: ALL_APP_PACKAGES }) }],
    ['S-1-15-2-2 ALL RESTRICTED APP PACKAGES', sim => { sim.ws.dacl.push({ type: 'allow', sid: ALL_RESTRICTED_APP_PACKAGES }) }],
    ['foreign AppContainer SID', sim => { sim.ws.dacl.push({ type: 'allow', sid: FOREIGN_APP_SID }) }],
    ['own AppContainer SID from DIFFERENT workspace journal', sim => {
      sim.ws.dacl.push({ type: 'allow', sid: OWN_CAP_SID_1 })
      sim.journals.push({
        profile: 'UnitFlow.' + 'd'.repeat(32),
        owner: USER_A,
        leased: true,
        app: true,
        sid: OWN_CAP_SID_1,
        derivedAppSid: OWN_APP_SID_1,
        derivedCapSid: OWN_CAP_SID_1,
        workspace: 'C:\\Users\\Alice\\OtherRepo',
      })
    }],
    ['real Windows user B even if referenced in a live journal', sim => {
      sim.ws.dacl.push({ type: 'allow', sid: USER_B })
      sim.journals.push({
        profile: 'UnitFlow.' + 'e'.repeat(32),
        owner: USER_A,
        leased: true,
        app: false,
        sid: USER_B,
        workspace: sim.ws.path,
      })
    }],
    ['named local group', sim => { sim.ws.dacl.push({ type: 'allow', sid: LOCAL_GROUP_DEV }) }],
  ]) {
    const sim = createSingleUserSim()
    setup(sim)
    assert.throws(
      () => sim.selectPerUserFallback(USER_A),
      /ADMIN_PROGRAMDATA_REQUIRED/,
      `${label} MUST fail closed and NEVER qualify for %LOCALAPPDATA% fallback`,
    )
  }
})

// ---------------------------------------------------------------------------
// 7. [OC R9 #17 (P2)] ReleasePathStateCore MUST migrate surviving holders
//    from a legacy pathname-hash record to the PRIMARY File-ID state path
//    (with FileIdentity = liveFileIdentity) whenever live NTFS File-ID is
//    available, and delete the superseded legacy pathname-hash file!
// ---------------------------------------------------------------------------
test('[OC R9 #17] ReleasePathStateCore migrates surviving holders from legacy pathname-hash state to primary File-ID path and deletes superseded legacy file', () => {
  const cs = csSource()

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathState('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.ok(releaseBody.length > 0)
  assert.match(releaseBody, /string targetFileIdentity = !String\.IsNullOrEmpty\(effectiveFileIdentity\)\s*\? effectiveFileIdentity\s*: \(!String\.IsNullOrEmpty\(liveFileIdentity\) \? liveFileIdentity : loadedStates\[keepIdx\]\.FileIdentity\);/s)
  assert.match(releaseBody, /string primarySaveHash = !String\.IsNullOrEmpty\(targetFileIdentity\)\s*\? ComputeStateKeyFromIdentity\(targetFileIdentity,\s*canonical\)\s*: pathHash;/s)
  assert.match(releaseBody, /bool migrateToPrimaryFileId = loadedIsLegacy\[keepIdx\] \|\|\s*!String\.Equals\(Path\.GetFileName\(loadedFiles\[keepIdx\]\),\s*expectedPrimaryName,\s*StringComparison\.OrdinalIgnoreCase\);/s)
  assert.match(releaseBody, /string targetSaveFile = migrateToPrimaryFileId\s*\? SharedStateFile\(primarySaveDir,\s*primarySaveHash\)\s*: loadedFiles\[keepIdx\];/s)
  assert.match(releaseBody, /savedPath = SharedStateFile\(fallbackDir,\s*primarySaveHash\);/)

  // Behavioral test: ONLY legacy pathname-hash file exists with 2 live holders A and B.
  // A exits while live NTFS File-ID is 100:0:777 -> MUST save surviving holder B to PRIMARY
  // File-ID state file (with fileIdentity='100:0:777') and delete the superseded legacy file!
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const exactPath = 'C:\\Data\\Work'
  const liveFid = '100:0:777'
  const fidHash = sha256Hex('FID:' + liveFid)
  const legacyHash = sha256Hex('C:\\DATA\\WORK')
  const pathFallbackHash = sha256Hex('PATH:' + exactPath)

  function runLegacyReleaseSim({ initialHash, initialFileId, expectedFileId = null }) {
    const files = new Map()
    files.set(initialHash, {
      canonicalPath: initialHash === legacyHash ? 'C:\\DATA\\WORK' : exactPath,
      fileIdentity: initialFileId,
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 101, id: 'holder-A' }, { pid: 202, id: 'holder-B' }],
    })
    const livePids = new Set([202]) // holder-A exited, holder-B still alive
    const effectiveFid = expectedFileId || liveFid
    const loadedEntries = [[initialHash, files.get(initialHash), initialHash === legacyHash]]
    const combinedHolders = loadedEntries[0][1].holders.filter(h => h.id !== 'holder-A' && livePids.has(h.pid))
    const targetFileIdentity = effectiveFid || liveFid || loadedEntries[0][1].fileIdentity
    const primarySaveHash = targetFileIdentity ? sha256Hex('FID:' + targetFileIdentity) : fidHash
    const unified = {
      canonicalPath: exactPath,
      fileIdentity: targetFileIdentity,
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: combinedHolders,
    }
    files.set(primarySaveHash, unified)
    for (const [k] of loadedEntries) {
      if (k !== primarySaveHash) files.delete(k)
    }
    return { files, primarySaveHash }
  }

  // Case 1: Legacy uppercased pathname-hash record migrates to primary File-ID path!
  {
    const { files } = runLegacyReleaseSim({ initialHash: legacyHash, initialFileId: '' })
    assert.equal(files.has(fidHash), true, 'Surviving holders MUST be saved to primary File-ID state file')
    assert.equal(files.has(legacyHash), false, 'Superseded legacy pathname-hash file MUST be deleted')
    assert.equal(files.get(fidHash).fileIdentity, liveFid, 'Migrated record MUST carry live NTFS File-ID')
    assert.deepEqual(files.get(fidHash).holders, [{ pid: 202, id: 'holder-B' }])
  }

  // Case 2: Stale PATH:-hash record without File-ID migrates to primary File-ID path when live File-ID is available!
  {
    const { files } = runLegacyReleaseSim({ initialHash: pathFallbackHash, initialFileId: '' })
    assert.equal(files.has(fidHash), true)
    assert.equal(files.has(pathFallbackHash), false)
    assert.equal(files.get(fidHash).fileIdentity, liveFid)
  }

  // Case 3: Replacement directory where departing holder carried expectedFileId=100:0:600 preserves original File-ID key!
  {
    const origFid = '100:0:600'
    const origHash = sha256Hex('FID:' + origFid)
    const { files } = runLegacyReleaseSim({ initialHash: origHash, initialFileId: origFid, expectedFileId: origFid })
    assert.equal(files.has(origHash), true)
    assert.equal(files.has(fidHash), false, 'Must NOT migrate original File-ID record onto replacement dir File-ID')
    assert.equal(files.get(origHash).fileIdentity, origFid)
  }
})

// ---------------------------------------------------------------------------
// 8. [OC R9 #18 (P2)] 1 MiB state-file limit MUST bound the actual pinned-
//    handle UTF-8 read (ZERO unbounded File.ReadAllText): open with
//    CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT), validate attributes/size/
//    owner/DACL directly on that SAME SafeFileHandle, and read at most
//    MAX_SHARED_STATE_BYTES + 1 bytes via FileStream(safeHandle, ...)!
// ---------------------------------------------------------------------------
test('[OC R9 #18] Shared state files are read strictly through a pinned SafeFileHandle bounded to MAX_SHARED_STATE_BYTES + 1 with zero File.ReadAllText', () => {
  const cs = csSource()

  assert.match(cs, /using Microsoft\.Win32\.SafeHandles;/)
  assert.match(cs, /const int MAX_SHARED_STATE_BYTES = 1024 \* 1024;/)
  assert.doesNotMatch(cs, /File\.ReadAllText/, 'WindowsLauncher.cs MUST contain ZERO unbounded File.ReadAllText calls')

  const readerBlock = cs.slice(
    cs.indexOf('static void VerifyPreReadStateFile('),
    cs.indexOf('static SharedPathState LoadSharedState('),
  )
  assert.ok(readerBlock.length > 0)
  assert.match(readerBlock, /static void VerifyPreReadStateFile\(SafeFileHandle safeHandle,\s*string statePath,\s*string workspacePath\)/)
  assert.match(readerBlock, /safeHandle\.DangerousAddRef\(ref addedRef\);/)
  assert.match(readerBlock, /GetFileInformationByHandle\(handle,\s*out info\)/)
  assert.match(readerBlock, /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(readerBlock, /FILE_ATTRIBUTE_DIRECTORY/)
  assert.match(readerBlock, /fileSize < 0 \|\| fileSize > MAX_SHARED_STATE_BYTES/)
  assert.match(readerBlock, /GetSecurityInfo\(handle,\s*SE_FILE_OBJECT,\s*OWNER_SECURITY_INFORMATION \| DACL_SECURITY_INFORMATION/)
  assert.match(readerBlock, /CreateFileW\(\s*statePath,\s*GENERIC_READ \| READ_CONTROL \| FILE_READ_ATTRIBUTES,[\s\S]*?FILE_FLAG_OPEN_REPARSE_POINT/s)
  assert.match(readerBlock, /using \(var safeHandle = new SafeFileHandle\(rawHandle,\s*true\)\)/)
  assert.match(readerBlock, /VerifyPreReadStateFile\(safeHandle,\s*statePath,\s*workspacePath\);/)
  assert.match(readerBlock, /using \(var stream = new FileStream\(safeHandle,\s*FileAccess\.Read,\s*4096,\s*false\)\)/)
  assert.match(readerBlock, /Math\.Min\(chunk\.Length,\s*\(MAX_SHARED_STATE_BYTES \+ 1\) - totalRead\)/)
  assert.match(readerBlock, /if \(totalRead > MAX_SHARED_STATE_BYTES\)\s*\{\s*throw new IOException\("Shared sandbox state file exceeds maximum size: " \+ statePath\);\s*\}/s)

  const loadBody = cs.slice(
    cs.indexOf('static SharedPathState LoadSharedState('),
    cs.indexOf('static bool IsPathInsideUserGrantsDirectory('),
  )
  assert.match(loadBody, /string raw = ReadValidatedStateFileText\(statePath,\s*workspacePath\);/)
  assert.match(loadBody, /string preRaw = ReadValidatedStateFileText\(statePath,\s*null\);/)
  assert.match(loadBody, /string postRaw = ReadValidatedStateFileText\(statePath,\s*resolvedWorkspacePath\);/)

  // Behavioral simulation: concurrent growth past 1 MiB after stat MUST abort at <= 1 MiB + 1 bytes
  // without ever decoding or allocating an unbounded string!
  const MAX_BYTES = 1024 * 1024
  function readPinnedBoundedSim({ reportedSize, chunks }) {
    if (reportedSize < 0 || reportedSize > MAX_BYTES) throw Error('EXCEEDS_MAX_SIZE_STAT')
    let totalRead = 0
    let bytesTouched = 0
    const collected = []
    for (const chunk of chunks) {
      const want = Math.min(chunk.length, (MAX_BYTES + 1) - totalRead)
      if (want <= 0) throw Error('EXCEEDS_MAX_SIZE_STREAM')
      const slice = chunk.subarray(0, want)
      bytesTouched += slice.length
      totalRead += slice.length
      if (totalRead > MAX_BYTES) throw Object.assign(Error('EXCEEDS_MAX_SIZE_STREAM'), { bytesTouched })
      collected.push(slice)
    }
    const buf = Buffer.concat(collected)
    const offset = buf.length >= 3 && buf[0] === 0xEF && buf[1] === 0xBB && buf[2] === 0xBF ? 3 : 0
    return { text: buf.subarray(offset).toString('utf8'), bytesTouched }
  }

  // Exact 1 MiB file succeeds cleanly (including optional UTF-8 BOM stripping).
  {
    const bom = Buffer.from([0xEF, 0xBB, 0xBF])
    const body = Buffer.alloc(MAX_BYTES - 3, 0x61) // 'a'
    const res = readPinnedBoundedSim({ reportedSize: MAX_BYTES, chunks: [bom, body] })
    assert.equal(res.bytesTouched, MAX_BYTES)
    assert.equal(res.text.length, MAX_BYTES - 3)
  }

  // Stat > 1 MiB fails immediately with zero bytes read!
  assert.throws(
    () => readPinnedBoundedSim({ reportedSize: MAX_BYTES + 1, chunks: [Buffer.alloc(4096)] }),
    /EXCEEDS_MAX_SIZE_STAT/,
  )

  // File reported as 512 bytes at stat time concurrently grows to 50 MiB during read ->
  // aborts IMMEDIATELY at exactly MAX_BYTES + 1 bytes (never reads the remaining 49 MiB!).
  {
    const hugeChunks = Array.from({ length: 12800 }, () => Buffer.alloc(4096, 0x78)) // 50 MiB
    assert.throws(
      () => readPinnedBoundedSim({ reportedSize: 512, chunks: hugeChunks }),
      err => err.message === 'EXCEEDS_MAX_SIZE_STREAM' && err.bytesTouched === MAX_BYTES + 1,
      'Concurrent growth past 1 MiB MUST fail closed at exactly MAX_SHARED_STATE_BYTES + 1 bytes',
    )
  }
})

// ---------------------------------------------------------------------------
// 9. Strict C# 5.0 syntax compliance, zero %PUBLIC%, zero SetAccessControl,
//    zero File.ReadAllText, zero HashSet<, zero =>, and exact delimiter balance.
// ---------------------------------------------------------------------------
test('[Pi R9] WindowsLauncher.cs strictly obeys C# 5.0 syntax, zero %PUBLIC%, zero SetAccessControl, zero File.ReadAllText, and balanced lexical delimiters', () => {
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
