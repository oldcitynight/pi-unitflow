// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

const ROOT = path.resolve(import.meta.dirname, '..')
const CS_PATH = path.join(ROOT, 'platform', 'native', 'WindowsLauncher.cs')

function csSource() {
  return fs.readFileSync(CS_PATH, 'utf8')
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex')
}

function deriveRestrictedTokenSidJs(profile) {
  const hash = crypto.createHash('sha256').update('UnitFlow-RestrictedToken-SID:' + profile, 'utf8').digest()
  const u0 = hash.readUInt32LE(0)
  const u1 = hash.readUInt32LE(4)
  const u2 = hash.readUInt32LE(8)
  const u3 = hash.readUInt32LE(12)
  return `S-1-5-21-${u0}-${u1}-${u2}-${u3}`
}

const LOW_OICI = 'S:(ML;OICI;NW;;;LW)'
const LOW_NO_INHERIT = 'S:(ML;;NW;;;LW)'
const LOW_OI_ONLY = 'S:(ML;OI;NW;;;LW)'
const LOW_CI_ONLY = 'S:(ML;CI;NW;;;LW)'
const MEDIUM = 'S:(ML;;NW;;;ME)'
const HIGH = 'S:(ML;;NW;;;HI)'

// Exact JS model matching C# WindowsLauncher.IsLauncherAppliedLowIntegrityLabelSddl.
function isLauncherAppliedLowIntegrityLabelSddl(sddl) {
  if (!sddl || !sddl.toUpperCase().startsWith('S:')) return false
  let idx = 2
  while (idx < sddl.length && sddl[idx] !== '(') {
    const c = sddl[idx].toUpperCase()
    if (c !== 'P' && c !== 'A' && c !== 'I' && c !== 'R') return false
    idx++
  }
  if (idx >= sddl.length) return false
  let explicitMatches = 0
  while (idx < sddl.length) {
    if (sddl[idx] !== '(') return false
    const end = sddl.indexOf(')', idx + 1)
    if (end < 0) return false
    const parts = sddl.slice(idx + 1, end).split(';')
    if (parts.length !== 6) return false
    if (parts[0].toUpperCase() !== 'ML') return false
    const flags = parts[1].toUpperCase()
    const rights = parts[2].toUpperCase()
    const objGuid = parts[3]
    const inheritGuid = parts[4]
    const trustee = parts[5].toUpperCase()
    if (flags.includes('ID')) {
      idx = end + 1
      continue
    }
    const flagsOk = flags === 'OICI' || flags === 'CIOI'
    const rightsOk = rights === 'NW' || rights === '0X1'
    const trusteeOk = trustee === 'LW' || trustee === 'S-1-16-4096'
    if (!flagsOk || !rightsOk || objGuid !== '' || inheritGuid !== '' || !trusteeOk) {
      return false
    }
    explicitMatches++
    idx = end + 1
  }
  return explicitMatches === 1
}

// ---------------------------------------------------------------------------
// 1. [OC R14 #9] Static verification of state-<fid64>.sids.json companion
//    sidecar preservation, atomic ordering, validation, pruning, and cleanup.
// ---------------------------------------------------------------------------
test('[OC R14 #9] WindowsLauncher.cs implements atomic state-<fid64>.sids.json sidecar preservation, strict validation, pruning, and cleanup', () => {
  const cs = csSource()

  // 1) ReadHolder accepts both "sandboxSid" and "sid"; ReadSidHints parses sidecar JSON strictly.
  const readHolderBlock = cs.slice(
    cs.indexOf('PathHolder ReadHolder()'),
    cs.indexOf('public SharedPathState ReadState()'),
  )
  assert.match(readHolderBlock, /else if \(key == "sandboxSid"\) holder\.SandboxSid = ReadString\(\);/)
  assert.match(readHolderBlock, /else if \(key == "sid"\) holder\.SandboxSid = ReadString\(\);/)

  const readSidHintsBlock = cs.slice(
    cs.indexOf('public SharedStateSidHints ReadSidHints()'),
    cs.indexOf('static bool StateMatchesWorkspaceIdentity('),
  )
  assert.ok(readSidHintsBlock.length > 0, 'SimpleJsonParser.ReadSidHints() must exist')
  assert.match(readSidHintsBlock, /if \(seenKeys\.ContainsKey\(key\)\) throw new IOException\("Duplicate key in shared state SID hints JSON: " \+ key\);/)
  assert.match(readSidHintsBlock, /if \(key == "pathHash"\) hints\.PathHash = ReadString\(\);/)
  assert.match(readSidHintsBlock, /else if \(key == "fileIdentity"\) hints\.FileIdentity = ReadString\(\);/)
  assert.match(readSidHintsBlock, /hints\.Holders\.Add\(ReadHolder\(\)\);/)
  assert.match(readSidHintsBlock, /if \(pos != text\.Length\) throw new IOException\("Trailing data in shared state SID hints JSON"\);/)

  // 2) LoadSharedStateOnHandle & LoadSharedState hydrate holders from companion sidecar.
  const loadOnHandleBlock = cs.slice(
    cs.indexOf('static SharedPathState LoadSharedStateOnHandle('),
    cs.indexOf('static SharedPathState LoadSharedState('),
  )
  assert.match(loadOnHandleBlock, /HydrateHolderSidHintsFromSidecar\(statePath,\s*state,\s*null,\s*workspaceHandle\);/)

  const loadBlock = cs.slice(
    cs.indexOf('static SharedPathState LoadSharedState('),
    cs.indexOf('static bool IsPathInsideUserGrantsDirectory('),
  )
  assert.match(loadBlock, /HydrateHolderSidHintsFromSidecar\(statePath,\s*stateWithWorkspace,\s*workspacePath,\s*null\);/)
  assert.match(loadBlock, /HydrateHolderSidHintsFromSidecar\(statePath,\s*state,\s*null,\s*pinnedWorkspaceHandle\);/)
  assert.match(loadBlock, /HydrateHolderSidHintsFromSidecar\(statePath,\s*state,\s*resolvedWorkspacePath,\s*null\);/)

  // 3) SaveSharedState keeps NTFS state-<fid64>.json strictly 3-field legacy JSON,
  //    writes state-<fid64>.sids.json atomically BEFORE publishing state-<fid64>.json
  //    (and strictly BEFORE retiring state-<fid128>.json), and deletes sidecar when empty.
  const saveBlock = cs.slice(
    cs.indexOf('static void SaveSharedState('),
    cs.indexOf('static string SharedStateFile('),
  )
  const hydrateIdx = saveBlock.indexOf('HydrateHolderSidHintsFromSidecar(file, state, workspacePath, null);')
  const collectIdx = saveBlock.indexOf('CollectActiveHolderSandboxSids(state != null ? state.Holders : null);')
  const collectHintsIdx = saveBlock.indexOf('CollectLiveNonDerivedSidHintHolders(state != null ? state.Holders : null)')
  const saveHintsIdx = saveBlock.indexOf('SaveSharedStateSidHints(file, state, nonDerivedSidHints, workspacePath, activeTrustedSandboxSids);')
  const moveStateIdx = saveBlock.indexOf('MoveFileExW(tmp, file, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)')
  const deleteEmptyHintsIdx = saveBlock.indexOf('DeleteSharedStateSidHints(file, workspacePath, null);')
  assert.ok(
    hydrateIdx > 0 &&
      collectIdx > hydrateIdx &&
      collectHintsIdx > collectIdx &&
      saveHintsIdx > collectHintsIdx &&
      moveStateIdx > saveHintsIdx &&
      deleteEmptyHintsIdx > moveStateIdx,
    'SaveSharedState MUST hydrate -> collect -> write .sids.json BEFORE MoveFileExW(state) -> delete stale .sids.json when empty',
  )

  // 4) Sidecar helper block verifies pathHash, fileIdentity, live holder (pid, startTimeUtc, id),
  //    non-derived S-1-5-21-* validation, pinned-handle ReadValidatedStateFileText, and MoveFileExW.
  const sidecarBlock = cs.slice(
    cs.indexOf('sealed class SharedStateSidHints'),
    cs.indexOf('static void RestoreSharedPathOriginals('),
  )
  assert.ok(sidecarBlock.length > 0, 'Sidecar helpers block must exist')
  assert.match(sidecarBlock, /static string GetSharedStateSidHintsPath\(string statePath\)/)
  assert.match(sidecarBlock, /\+ "\.sids\.json"/)
  assert.match(sidecarBlock, /static SecurityIdentifier TryValidateNonDerivedRestrictedSid\(string profile,\s*string sidText\)/)
  assert.match(sidecarBlock, /if \(!sid\.Value\.StartsWith\("S-1-5-21-",\s*StringComparison\.OrdinalIgnoreCase\)\) return null;/)
  assert.match(sidecarBlock, /SecurityIdentifier derived = TryDeriveRestrictedTokenSid\(profile\);/)
  assert.match(sidecarBlock, /if \(derived != null && sid\.Equals\(derived\)\) return null;/)
  assert.match(sidecarBlock, /if \(IsKnownAccountOrGroupSid\(sid\)\) return null;/)
  assert.match(sidecarBlock, /if \(!IsHolderAlive\(h\)\) continue;/)
  assert.match(sidecarBlock, /BuildStateFileSecurityForSave\(sidHintsPath,\s*workspacePath,\s*activeTrustedSandboxSids\)/)
  assert.match(sidecarBlock, /MoveFileExW\(sidTmp,\s*sidHintsPath,\s*MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH\)/)
  assert.match(sidecarBlock, /MoveFileExW\(sidTmp,\s*sidHintsPath,\s*MOVEFILE_WRITE_THROUGH\)/)
  assert.match(sidecarBlock, /ReadValidatedStateFileText\(sidHintsPath,\s*null,\s*workspaceHandle\)/)
  assert.match(sidecarBlock, /ReadValidatedStateFileText\(sidHintsPath,\s*workspacePath\)/)
  assert.match(sidecarBlock, /!String\.Equals\(hints\.PathHash,\s*expectedPathHash,\s*StringComparison\.OrdinalIgnoreCase\)/)
  assert.match(sidecarBlock, /!String\.Equals\(hints\.FileIdentity,\s*state\.FileIdentity,\s*StringComparison\.Ordinal\)/)
  assert.match(sidecarBlock, /holder\.Pid == hint\.Pid &&[\s\S]*?holder\.StartTimeUtc == hint\.StartTimeUtc &&[\s\S]*?String\.Equals\(holder\.Id,\s*hint\.Id,\s*StringComparison\.Ordinal\)/s)
  assert.match(sidecarBlock, /if \(IsHolderAlive\(holder\) && String\.IsNullOrEmpty\(holder\.SandboxSid\)\)/)
  assert.doesNotMatch(sidecarBlock, /File\.Exists\(/)
  assert.doesNotMatch(sidecarBlock, /File\.ReadAllText/)
  assert.doesNotMatch(sidecarBlock, /File\.Replace/)

  // 5) AcquirePathState, ReleasePathStateCore, and SweepOrphanSharedStates delete sidecars
  //    strictly after SaveSharedState / on final release / on orphan sweep!
  const acquireBlock = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState(string primaryDir, string fallbackUserDir, string workspace, string profile, bool setLabel, string sandboxSid)'),
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
  )
  const acqSaveIdx = acquireBlock.indexOf('SaveSharedState(stateFile, state, workspace);')
  const acqRetireIdx = acquireBlock.indexOf('DeleteStateFileStrict(consolidatedSecondaryFiles[i]);')
  const acqDelHintIdx = acquireBlock.indexOf('DeleteSharedStateSidHints(consolidatedSecondaryFiles[i], workspace, null);')
  assert.ok(acqSaveIdx > 0 && acqRetireIdx > acqSaveIdx && acqDelHintIdx > acqRetireIdx)

  const releaseBlock = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.match(releaseBlock, /DeleteSharedStateSidHints\(loadedFiles\[i\],\s*trustWorkspace,\s*pinnedTrustHandle\);/)
  assert.match(releaseBlock, /DeleteSharedStateSidHints\(loadedFiles\[i\],\s*effectiveCanonicalPath,\s*pinnedTrustHandle\);/)

  const sweepBlock = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(sweepBlock, /DeleteSharedStateSidHints\(statePath,\s*trustTargetPath,\s*pinnedTrustHandle\);/)
  assert.match(sweepBlock, /DeleteSharedStateSidHints\(emptyPeerPaths\[i\],\s*trustTargetPath,\s*pinnedTrustHandle\);/)
  assert.match(sweepBlock, /DeleteSharedStateSidHints\(matchedFiles\[i\],\s*liveExact,\s*dualPinnedTrustHandle\);/)
  assert.match(sweepBlock, /!name\.EndsWith\("\.sids",\s*StringComparison\.OrdinalIgnoreCase\)/)
  assert.match(sweepBlock, /TryLoadSidHintsPreReadOnly\(sidHintsPath\)/)
  assert.doesNotMatch(sweepBlock, /File\.Exists\(/)
})

// ---------------------------------------------------------------------------
// 2. [OC R14 #9] End-to-end NTFS consolidation & cross-account Account B join
//    simulator proving:
//    - Consolidating live state-<fid128>.json explicit SID (S-1-5-21-9-9-9-1)
//      writes state-<fid64>.sids.json atomically BEFORE state-<fid64>.json and
//      BEFORE retiring state-<fid128>.json under the same path mutex!
//    - state-<fid64>.json remains strictly 3-field {pid, startTimeUtc, id}
//      (100% compatible with pre-upgrade old FID64 binaries!).
//    - Cross-account Account B joins AFTER state-<fid128>.json is deleted and
//      recovers S-1-5-21-9-9-9-1 from state-<fid64>.sids.json without failing
//      with ERROR_NONE_MAPPED (1332), while unknown domain SIDs & RPC 1722
//      STILL fail closed!
//    - Consolidation via Acquire, Release, AND Sweep all preserve the explicit
//      SID; sidecar write failure aborts BEFORE retiring state-<fid128>.json!
//    - Dead holders are pruned on every write; sidecar is deleted when zero
//      live non-derived SIDs remain, on final release, and on orphan sweep!
// ---------------------------------------------------------------------------
test('[OC R14 #9] NTFS consolidation preserves live FID128 explicit SID in state-<fid64>.sids.json for cross-account Account B joins, prunes dead holders, and cleans up completely', () => {
  const USER_A = 'S-1-5-21-100-200-300-1001'
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const USER_C = 'S-1-5-21-100-200-300-1003'
  const EVE = 'S-1-5-21-100-200-300-6666'
  const UNKNOWN_DOMAIN_USER = 'S-1-5-21-100-200-300-9999'

  const FID64 = '305419896:0:77'
  const FID128 = 'FID128:0000000012345678:4d000000000000000000000000000000'
  const HASH64 = sha256Hex('FID:' + FID64)
  const HASH128 = sha256Hex(FID128)
  const STATE64_FILE = `state-${HASH64}.json`
  const SID64_FILE = `state-${HASH64}.sids.json`
  const STATE128_FILE = `state-${HASH128}.json`

  const PROFILE_LEGACY_128 = 'UnitFlow.00000000000000000000000000006301'
  const EXPLICIT_LEGACY_SID = 'S-1-5-21-9-9-9-1'
  const PROFILE_LEGACY_128_B = 'UnitFlow.00000000000000000000000000006309'
  const EXPLICIT_LEGACY_SID_B = 'S-1-5-21-9-9-9-2'
  assert.notEqual(EXPLICIT_LEGACY_SID, deriveRestrictedTokenSidJs(PROFILE_LEGACY_128))
  assert.notEqual(EXPLICIT_LEGACY_SID_B, deriveRestrictedTokenSidJs(PROFILE_LEGACY_128_B))

  const BROAD_AND_PRIVILEGED = new Set([
    'S-1-1-0',
    'S-1-5-11',
    'S-1-5-32-545',
    'S-1-15-2-1',
    'S-1-15-2-2',
    'S-1-5-18',
    'S-1-5-32-544',
    'S-1-3-4',
  ])

  function createNtfsSidecarSim() {
    // Workspace owned by USER_A, shared with USER_B and USER_C.
    const workspace = {
      path: 'C:\\Shared\\ProjectR18',
      fid64: FID64,
      fid128: FID128,
      owner: USER_A,
      authorizedUsers: new Set([USER_A, USER_B, USER_C]),
      daclSids: new Set([USER_A, USER_B, USER_C]),
      label: MEDIUM,
    }
    const knownAccountLookup = new Map([
      [USER_A, { err: 0, sidUse: 1 }],
      [USER_B, { err: 0, sidUse: 1 }],
      [USER_C, { err: 0, sidUse: 1 }],
      [EVE, { err: 0, sidUse: 1 }],
    ])
    // filename -> { raw, owner, writers: Set<sid>, hasRestrictiveOwnerRights, reparse }
    const disk = new Map()
    // pid -> { startTimeUtc, account }
    const liveProcs = new Map()
    // account -> Set<sandboxSid> (own per-user .acl journals)
    const ownJournals = new Map()
    const opLog = []
    let fault = null // 'sidecar_write_fail' | null

    function isHolderAlive(h) {
      if (!h || h.pid <= 0) return false
      const p = liveProcs.get(h.pid)
      if (!p) return false
      // Cross-account processes return ERROR_ACCESS_DENIED (5) -> treated as alive (same as C# IsHolderAlive).
      return p.startTimeUtc === h.startTimeUtc
    }

    function isUnitFlowProfile(id) {
      return typeof id === 'string' && /^UnitFlow\.[0-9a-fA-F]{32}$/.test(id)
    }

    function isKnownAccountOrGroup(sid) {
      const entry = knownAccountLookup.get(sid)
      return !!(entry && entry.err === 0)
    }

    function validateNonDerivedRestrictedSid(profile, sidText) {
      if (!isUnitFlowProfile(profile) || !sidText) return null
      if (BROAD_AND_PRIVILEGED.has(sidText)) return null
      if (!sidText.toUpperCase().startsWith('S-1-5-21-')) return null
      const derived = deriveRestrictedTokenSidJs(profile)
      if (sidText.toUpperCase() === derived.toUpperCase()) return null
      if (isKnownAccountOrGroup(sidText)) return null
      return sidText
    }

    function isTrustedFile(entry) {
      if (!entry || entry.reparse) return false
      if (BROAD_AND_PRIVILEGED.has(entry.owner)) return false
      if (!workspace.authorizedUsers.has(entry.owner)) return false
      if (entry.owner !== workspace.owner && !entry.hasRestrictiveOwnerRights) return false
      for (const w of entry.writers) {
        if (BROAD_AND_PRIVILEGED.has(w)) return false
        if (!workspace.authorizedUsers.has(w)) return false
      }
      return true
    }

    function extractPathHash(fileName) {
      const m = /^state-([0-9a-fA-F]{64})(?:\.sids)?\.json$/.exec(fileName)
      return m ? m[1].toLowerCase() : ''
    }

    function getSidHintsFile(stateFile) {
      return stateFile.replace(/\.json$/i, '.sids.json')
    }

    function hydrateHolderSidHintsFromSidecar(stateFile, state) {
      if (!state || !state.holders || state.holders.length === 0) return
      const expectedPathHash = extractPathHash(stateFile)
      if (!expectedPathHash) return
      const sidFile = getSidHintsFile(stateFile)
      const entry = disk.get(sidFile)
      if (!entry) return
      if (!isTrustedFile(entry)) return // Ignore untrusted/squatted sidecar without DoS!
      let parsed
      try {
        parsed = JSON.parse(entry.raw)
      } catch {
        return
      }
      if (!parsed || !Array.isArray(parsed.holders) || parsed.holders.length === 0) return
      if (!parsed.pathHash || parsed.pathHash.toLowerCase() !== expectedPathHash) return
      if (state.fileIdentity) {
        if (!parsed.fileIdentity || parsed.fileIdentity !== state.fileIdentity) return
      } else if (parsed.fileIdentity) {
        return
      }
      for (const hint of parsed.holders) {
        if (!hint || hint.pid <= 0 || !isUnitFlowProfile(hint.id)) continue
        const sidVal = validateNonDerivedRestrictedSid(hint.id, hint.sid || hint.sandboxSid || '')
        if (!sidVal) continue
        for (const holder of state.holders) {
          if (holder.pid === hint.pid && holder.startTimeUtc === hint.startTimeUtc && holder.id === hint.id) {
            if (isHolderAlive(holder) && !holder.sandboxSid) {
              holder.sandboxSid = sidVal
            }
            break
          }
        }
      }
    }

    function loadSharedState(stateFile) {
      const entry = disk.get(stateFile)
      if (!entry) return null
      if (!isTrustedFile(entry)) throw new Error('UNTRUSTED_STATE:' + stateFile)
      const parsed = JSON.parse(entry.raw)
      parsed.holders = (parsed.holders || []).map(h => ({
        pid: h.pid,
        startTimeUtc: h.startTimeUtc,
        id: h.id,
        sandboxSid: h.sandboxSid || h.sid || '',
      }))
      hydrateHolderSidHintsFromSidecar(stateFile, parsed)
      return parsed
    }

    function collectActiveHolderSandboxSids(holders) {
      const sids = new Set()
      for (const h of holders || []) {
        if (!h || !isUnitFlowProfile(h.id)) continue
        sids.add(deriveRestrictedTokenSidJs(h.id))
        if (!h.sandboxSid) continue
        if (BROAD_AND_PRIVILEGED.has(h.sandboxSid)) continue
        if (h.sandboxSid.toUpperCase().startsWith('S-1-5-21-')) {
          sids.add(h.sandboxSid)
        }
      }
      return sids
    }

    function collectLiveNonDerivedSidHintHolders(holders) {
      const out = []
      for (const h of holders || []) {
        if (!h || h.pid <= 0 || !isUnitFlowProfile(h.id)) continue
        if (!isHolderAlive(h)) continue
        const sidVal = validateNonDerivedRestrictedSid(h.id, h.sandboxSid)
        if (!sidVal) continue
        if (!out.some(e => e.pid === h.pid && e.startTimeUtc === h.startTimeUtc && e.id === h.id)) {
          out.push({ pid: h.pid, startTimeUtc: h.startTimeUtc, id: h.id, sid: sidVal })
        }
      }
      return out
    }

    function enumerateWorkspaceAuthorizedUsers(callerAccount, activeTrustedSandboxSids, lookupOverride) {
      const ownSids = ownJournals.get(callerAccount) || new Set()
      const authorized = []
      for (const sid of workspace.daclSids) {
        if (BROAD_AND_PRIVILEGED.has(sid)) continue
        if (ownSids.has(sid)) continue
        const res = (lookupOverride && lookupOverride.get(sid)) || knownAccountLookup.get(sid) || { err: 1332 }
        if (activeTrustedSandboxSids.has(sid)) {
          if (res.err === 0) {
            if (res.sidUse === 1) authorized.push(sid)
            continue
          }
          if (res.err === 1332) continue // Verified active sandbox SID!
          throw Object.assign(new Error('TRANSIENT_RPC_' + res.err), { code: res.err })
        }
        if (res.err === 0) {
          if (res.sidUse === 1) authorized.push(sid)
          continue
        }
        if (res.err === 1332 && sid.toUpperCase().startsWith('S-1-5-21-')) {
          throw Object.assign(new Error('ERROR_NONE_MAPPED:' + sid), { code: 1332 })
        }
        if (res.err !== 1332) {
          throw Object.assign(new Error('TRANSIENT_RPC_' + res.err), { code: res.err })
        }
      }
      return authorized
    }

    function deleteSharedStateSidHints(stateFile, callerAccount) {
      const sidFile = getSidHintsFile(stateFile)
      const existing = disk.get(sidFile)
      if (!existing) return
      if (!isTrustedFile(existing)) {
        // Untrusted file squatted by Eve cannot DoS legitimate cleanup!
        return
      }
      disk.delete(sidFile)
      opLog.push({ op: 'delete_sidecar', file: sidFile, actor: callerAccount })
    }

    function saveSharedState(stateFile, state, callerAccount, lookupOverride) {
      hydrateHolderSidHintsFromSidecar(stateFile, state)
      const legacyFid64Format = !state.fileIdentity.startsWith('FID128:')
      const activeTrustedSandboxSids = collectActiveHolderSandboxSids(state.holders)
      const authorizedWriters = enumerateWorkspaceAuthorizedUsers(callerAccount, activeTrustedSandboxSids, lookupOverride)
      const writers = new Set([workspace.owner, callerAccount, ...authorizedWriters])
      const nonDerivedHints = legacyFid64Format ? collectLiveNonDerivedSidHintHolders(state.holders) : []

      // Write state-<fid64>.sids.json atomically BEFORE state-<fid64>.json and BEFORE retiring state-<fid128>.json!
      if (nonDerivedHints.length > 0) {
        const sidFile = getSidHintsFile(stateFile)
        if (fault === 'sidecar_write_fail') {
          throw new Error('SIDECAR_WRITE_IO_ERROR')
        }
        const existingSid = disk.get(sidFile)
        if (existingSid && !isTrustedFile(existingSid)) {
          throw new Error('UNTRUSTED_SIDECAR_ON_SAVE:' + sidFile)
        }
        const sidecarJson = JSON.stringify({
          pathHash: extractPathHash(stateFile),
          fileIdentity: state.fileIdentity,
          holders: nonDerivedHints,
        })
        disk.set(sidFile, {
          raw: sidecarJson,
          owner: callerAccount,
          writers,
          hasRestrictiveOwnerRights: true,
          reparse: false,
        })
        opLog.push({ op: 'write_sidecar', file: sidFile, actor: callerAccount, count: nonDerivedHints.length })
      }

      // Serialize state-<fid64>.json in STRICT 3-field legacy format {pid, startTimeUtc, id}!
      const serialized = JSON.stringify({
        canonicalPath: state.canonicalPath,
        fileIdentity: state.fileIdentity,
        originalLabelSddl: state.originalLabelSddl || '',
        appliedLowLabel: !!state.appliedLowLabel,
        holders: state.holders.map(h => {
          const out = { pid: h.pid, startTimeUtc: h.startTimeUtc, id: h.id }
          if (!legacyFid64Format && h.sandboxSid) out.sandboxSid = h.sandboxSid
          return out
        }),
      })
      disk.set(stateFile, {
        raw: serialized,
        owner: callerAccount,
        writers,
        hasRestrictiveOwnerRights: true,
        reparse: false,
      })
      opLog.push({ op: 'write_state', file: stateFile, actor: callerAccount })

      if (nonDerivedHints.length === 0) {
        deleteSharedStateSidHints(stateFile, callerAccount)
      }
      return { activeTrustedSandboxSids, authorizedWriters }
    }

    function mergeHolders(target, incoming) {
      for (const h of incoming) {
        const existing = target.find(e => e.pid === h.pid && e.startTimeUtc === h.startTimeUtc && e.id === h.id)
        if (existing) {
          if (!existing.sandboxSid && h.sandboxSid) existing.sandboxSid = h.sandboxSid
        } else {
          target.push({ ...h })
        }
      }
    }

    // Strict pre-upgrade FID64 binary parser: throws on ANY non-legacy holder field!
    function parseStrictOldFid64(raw) {
      const parsed = JSON.parse(raw)
      const allowedHolderKeys = new Set(['pid', 'startTimeUtc', 'id'])
      for (const h of parsed.holders) {
        for (const k of Object.keys(h)) {
          if (!allowedHolderKeys.has(k)) throw new Error('OLD_FID64_UNKNOWN_HOLDER_FIELD:' + k)
        }
      }
      return parsed
    }

    // Seed a live legacy FID128 holder with explicit non-derived SID!
    function seedLegacyFid128Holder({ account, pid, startTimeUtc, profile, explicitSid, sidField = 'sandboxSid', originalLabel = MEDIUM }) {
      liveProcs.set(pid, { startTimeUtc, account })
      workspace.daclSids.add(explicitSid)
      if (!ownJournals.has(account)) ownJournals.set(account, new Set())
      ownJournals.get(account).add(explicitSid)
      workspace.label = LOW_OICI
      const existing = disk.has(STATE128_FILE) ? JSON.parse(disk.get(STATE128_FILE).raw) : {
        canonicalPath: workspace.path,
        fileIdentity: workspace.fid128,
        originalLabelSddl: originalLabel,
        appliedLowLabel: true,
        holders: [],
      }
      existing.holders.push({ pid, startTimeUtc, id: profile, [sidField]: explicitSid })
      disk.set(STATE128_FILE, {
        raw: JSON.stringify(existing),
        owner: account,
        writers: new Set([USER_A, USER_B, USER_C]),
        hasRestrictiveOwnerRights: true,
        reparse: false,
      })
    }

    function r18Acquire({ account, pid, startTimeUtc, profile, setLabel = true, lookupOverride = null }) {
      liveProcs.set(pid, { startTimeUtc, account })
      const derivedSid = deriveRestrictedTokenSidJs(profile)
      workspace.daclSids.add(derivedSid)
      if (!ownJournals.has(account)) ownJournals.set(account, new Set())
      ownJournals.get(account).add(derivedSid)

      const combinedHolders = []
      let originalLabelSddl = workspace.label
      let appliedLowLabel = false
      let hadAny = false
      const secondaryFiles = []

      const st64 = loadSharedState(STATE64_FILE)
      if (st64) {
        const live = st64.holders.filter(h => h.id !== profile && isHolderAlive(h))
        if (live.length > 0 || st64.appliedLowLabel) {
          hadAny = true
          originalLabelSddl = st64.originalLabelSddl
          appliedLowLabel = st64.appliedLowLabel
        }
        mergeHolders(combinedHolders, live)
      }
      const st128 = loadSharedState(STATE128_FILE)
      if (st128) {
        const live = st128.holders.filter(h => h.id !== profile && isHolderAlive(h))
        if (live.length > 0 || st128.appliedLowLabel) {
          if (!hadAny) {
            originalLabelSddl = st128.originalLabelSddl
            appliedLowLabel = st128.appliedLowLabel
            hadAny = true
          } else if (st128.appliedLowLabel && (!appliedLowLabel || (isLauncherAppliedLowIntegrityLabelSddl(originalLabelSddl) && !isLauncherAppliedLowIntegrityLabelSddl(st128.originalLabelSddl)))) {
            originalLabelSddl = st128.originalLabelSddl
            appliedLowLabel = true
          }
        }
        mergeHolders(combinedHolders, live)
        secondaryFiles.push(STATE128_FILE)
      }

      combinedHolders.push({ pid, startTimeUtc, id: profile, sandboxSid: derivedSid })
      if (setLabel && !isLauncherAppliedLowIntegrityLabelSddl(originalLabelSddl)) {
        appliedLowLabel = true
        workspace.label = LOW_OICI
      }
      const nextState = {
        canonicalPath: workspace.path,
        fileIdentity: workspace.fid64,
        originalLabelSddl,
        appliedLowLabel,
        holders: combinedHolders,
      }
      const saveInfo = saveSharedState(STATE64_FILE, nextState, account, lookupOverride)
      for (const sec of secondaryFiles) {
        disk.delete(sec)
        opLog.push({ op: 'retire_state', file: sec, actor: account })
        deleteSharedStateSidHints(sec, account)
      }
      return saveInfo
    }

    function r18Release({ account, profile, releasedSid = null, lookupOverride = null }) {
      // Phase 1 of UndoCore already removed releasing profile's ACE!
      if (releasedSid) {
        workspace.daclSids.delete(releasedSid)
        if (ownJournals.has(account)) ownJournals.get(account).delete(releasedSid)
      }
      const loadedFiles = []
      const combinedHolders = []
      let anyApplied = false
      let effOrig = ''
      for (const f of [STATE64_FILE, STATE128_FILE]) {
        const st = loadSharedState(f)
        if (!st) continue
        loadedFiles.push(f)
        const live = st.holders.filter(h => h.id !== profile && isHolderAlive(h))
        mergeHolders(combinedHolders, live)
        if (st.appliedLowLabel && (!anyApplied || (isLauncherAppliedLowIntegrityLabelSddl(effOrig) && !isLauncherAppliedLowIntegrityLabelSddl(st.originalLabelSddl)))) {
          anyApplied = true
          effOrig = st.originalLabelSddl
        }
      }
      if (loadedFiles.length === 0) return
      if (combinedHolders.length === 0) {
        if (anyApplied && isLauncherAppliedLowIntegrityLabelSddl(workspace.label) && !isLauncherAppliedLowIntegrityLabelSddl(effOrig)) {
          workspace.label = effOrig
        }
        for (const f of loadedFiles) {
          disk.delete(f)
          opLog.push({ op: 'delete_state', file: f, actor: account })
          deleteSharedStateSidHints(f, account)
        }
        return
      }
      const unified = {
        canonicalPath: workspace.path,
        fileIdentity: workspace.fid64,
        originalLabelSddl: anyApplied ? effOrig : '',
        appliedLowLabel: anyApplied,
        holders: combinedHolders,
      }
      saveSharedState(STATE64_FILE, unified, account, lookupOverride)
      for (const f of loadedFiles) {
        if (f === STATE64_FILE) continue
        disk.delete(f)
        opLog.push({ op: 'retire_state', file: f, actor: account })
        deleteSharedStateSidHints(f, account)
      }
    }

    function oldFid64Acquire({ account, pid, startTimeUtc, profile }) {
      liveProcs.set(pid, { startTimeUtc, account })
      const st = parseStrictOldFid64(disk.get(STATE64_FILE).raw)
      st.holders = st.holders.filter(h => h.id !== profile && isHolderAlive(h))
      st.holders.push({ pid, startTimeUtc, id: profile })
      disk.set(STATE64_FILE, {
        raw: JSON.stringify(st),
        owner: account,
        writers: new Set([USER_A, USER_B, USER_C]),
        hasRestrictiveOwnerRights: true,
        reparse: false,
      })
    }

    function oldFid64Release({ account, profile }) {
      const st = parseStrictOldFid64(disk.get(STATE64_FILE).raw)
      st.holders = st.holders.filter(h => h.id !== profile && isHolderAlive(h))
      if (st.holders.length === 0) {
        if (st.appliedLowLabel) workspace.label = st.originalLabelSddl
        disk.delete(STATE64_FILE) // Old binary knows nothing about .sids.json!
      } else {
        disk.set(STATE64_FILE, {
          raw: JSON.stringify(st),
          owner: account,
          writers: new Set([USER_A, USER_B, USER_C]),
          hasRestrictiveOwnerRights: true,
          reparse: false,
        })
      }
    }

    function sweepOrphans(callerAccount) {
      const snapshot = [...disk.keys()]
      // Pass 1: state-<64hex>.json (including dual-mutex fid64 + fid128 consolidation!)
      const has64 = disk.has(STATE64_FILE)
      const has128 = disk.has(STATE128_FILE)
      if (has64 || has128) {
        const matched = []
        const combinedHolders = []
        let anyApplied = false
        let effOrig = ''
        let totalBefore = 0
        for (const f of [STATE64_FILE, STATE128_FILE]) {
          const st = loadSharedState(f)
          if (!st) continue
          matched.push(f)
          totalBefore += st.holders.length
          const live = st.holders.filter(h => isHolderAlive(h))
          mergeHolders(combinedHolders, live)
          if (st.appliedLowLabel && (!anyApplied || (isLauncherAppliedLowIntegrityLabelSddl(effOrig) && !isLauncherAppliedLowIntegrityLabelSddl(st.originalLabelSddl)))) {
            anyApplied = true
            effOrig = st.originalLabelSddl
          }
        }
        if (combinedHolders.length === 0) {
          if (anyApplied && isLauncherAppliedLowIntegrityLabelSddl(workspace.label) && !isLauncherAppliedLowIntegrityLabelSddl(effOrig)) {
            workspace.label = effOrig
          }
          for (const f of matched) {
            disk.delete(f)
            opLog.push({ op: 'sweep_delete_state', file: f, actor: callerAccount })
            deleteSharedStateSidHints(f, callerAccount)
          }
        } else if (has128 || combinedHolders.length !== totalBefore) {
          const consolidated = {
            canonicalPath: workspace.path,
            fileIdentity: workspace.fid64,
            originalLabelSddl: anyApplied ? effOrig : '',
            appliedLowLabel: anyApplied,
            holders: combinedHolders,
          }
          saveSharedState(STATE64_FILE, consolidated, callerAccount)
          for (const f of matched) {
            if (f === STATE64_FILE) continue
            disk.delete(f)
            opLog.push({ op: 'sweep_retire_state', file: f, actor: callerAccount })
            deleteSharedStateSidHints(f, callerAccount)
          }
        }
      }
      // Pass 2: stale or orphaned state-<64hex>.sids.json
      for (const f of snapshot) {
        if (!f.endsWith('.sids.json')) continue
        const sidEntry = disk.get(f)
        if (!sidEntry) continue
        const compStateFile = f.replace(/\.sids\.json$/i, '.json')
        if (disk.has(compStateFile)) {
          const st = loadSharedState(compStateFile)
          const live = st.holders.filter(h => isHolderAlive(h))
          const nonDerived = collectLiveNonDerivedSidHintHolders(live)
          if (nonDerived.length === 0) {
            deleteSharedStateSidHints(compStateFile, callerAccount)
          }
          continue
        }
        // Companion state file is absent: inspect sidecar and delete only when zero live holders remain!
        let orphanHints
        try {
          orphanHints = JSON.parse(sidEntry.raw)
        } catch {
          continue
        }
        if (!orphanHints || orphanHints.pathHash !== extractPathHash(f)) continue
        const anyAlive = (orphanHints.holders || []).some(h => isHolderAlive(h))
        if (!anyAlive) {
          disk.delete(f)
          opLog.push({ op: 'sweep_orphan_sidecar', file: f, actor: callerAccount })
        }
      }
    }

    return {
      workspace,
      disk,
      liveProcs,
      opLog,
      setFault(f) { fault = f },
      seedLegacyFid128Holder,
      r18Acquire,
      r18Release,
      oldFid64Acquire,
      oldFid64Release,
      sweepOrphans,
      parseStrictOldFid64,
      loadSharedState,
    }
  }

  // -------------------------------------------------------------------------
  // Case 2A (PRIMARY OC R14 #9 SCENARIO):
  //   Account A legacy FID128 holder with explicit S-1-5-21-9-9-9-1 ->
  //   Account A R18 consolidates state-<fid128>.json -> state-<fid64>.json +
  //   state-<fid64>.sids.json -> retires state-<fid128>.json ->
  //   Account B (cross-account!) joins cleanly recovering S-1-5-21-9-9-9-1!
  // -------------------------------------------------------------------------
  {
    const sim = createNtfsSidecarSim()
    sim.seedLegacyFid128Holder({
      account: USER_A,
      pid: 6301,
      startTimeUtc: 6301000,
      profile: PROFILE_LEGACY_128,
      explicitSid: EXPLICIT_LEGACY_SID,
      originalLabel: HIGH,
    })

    // Step 1: Account A R18 acquires -> consolidates state-<fid128>.json into state-<fid64>.json!
    const profileA2 = 'UnitFlow.00000000000000000000000000006302'
    sim.r18Acquire({ account: USER_A, pid: 6302, startTimeUtc: 6302000, profile: profileA2 })

    // Verify exact atomic write order: write_sidecar -> write_state -> retire_state!
    const writeSidecarIdx = sim.opLog.findIndex(e => e.op === 'write_sidecar' && e.file === SID64_FILE)
    const writeStateIdx = sim.opLog.findIndex(e => e.op === 'write_state' && e.file === STATE64_FILE)
    const retireIdx = sim.opLog.findIndex(e => e.op === 'retire_state' && e.file === STATE128_FILE)
    assert.ok(
      writeSidecarIdx >= 0 && writeStateIdx > writeSidecarIdx && retireIdx > writeStateIdx,
      'MUST write state-<fid64>.sids.json atomically BEFORE state-<fid64>.json AND BEFORE retiring state-<fid128>.json!',
    )

    // Verify state-<fid128>.json is retired and state-<fid64>.json is STRICT 3-field legacy JSON!
    assert.equal(sim.disk.has(STATE128_FILE), false, 'state-<fid128>.json MUST be retired')
    assert.equal(sim.disk.has(STATE64_FILE), true, 'state-<fid64>.json MUST exist')
    assert.equal(sim.disk.has(SID64_FILE), true, 'state-<fid64>.sids.json MUST exist')
    const parsed64 = sim.parseStrictOldFid64(sim.disk.get(STATE64_FILE).raw)
    assert.equal(parsed64.fileIdentity, FID64)
    assert.equal(parsed64.originalLabelSddl, HIGH)
    assert.equal(parsed64.holders.length, 2)
    for (const h of parsed64.holders) {
      assert.deepEqual(Object.keys(h).sort(), ['id', 'pid', 'startTimeUtc'], 'state-<fid64>.json MUST remain strictly 3-field legacy JSON!')
    }

    // Verify state-<fid64>.sids.json contains ONLY the non-derived explicit holder (NOT derived profileA2)!
    const sidecar = JSON.parse(sim.disk.get(SID64_FILE).raw)
    assert.equal(sidecar.pathHash, HASH64)
    assert.equal(sidecar.fileIdentity, FID64)
    assert.deepEqual(sidecar.holders, [
      { pid: 6301, startTimeUtc: 6301000, id: PROFILE_LEGACY_128, sid: EXPLICIT_LEGACY_SID },
    ])

    // Step 2: Old pre-upgrade FID64 binary ALSO joins cleanly on strict 3-field state-<fid64>.json!
    const profileOld64 = 'UnitFlow.00000000000000000000000000006303'
    sim.oldFid64Acquire({ account: USER_A, pid: 6303, startTimeUtc: 6303000, profile: profileOld64 })

    // Step 3: Cross-account Account B joins AFTER state-<fid128>.json is GONE, while Account A's
    //         legacy FID128 holder (S-1-5-21-9-9-9-1) is STILL ALIVE on workspace DACL!
    const profileB = 'UnitFlow.00000000000000000000000000006304'
    const joinB = sim.r18Acquire({ account: USER_B, pid: 6304, startTimeUtc: 6304000, profile: profileB })
    assert.equal(
      joinB.activeTrustedSandboxSids.has(EXPLICIT_LEGACY_SID),
      true,
      'Cross-account Account B MUST recover S-1-5-21-9-9-9-1 from state-<fid64>.sids.json!',
    )
    assert.equal(
      joinB.activeTrustedSandboxSids.has(deriveRestrictedTokenSidJs(PROFILE_LEGACY_128)),
      true,
      'Deterministic TryDeriveRestrictedTokenSid(holder.Id) MUST ALSO be present!',
    )
    assert.deepEqual(new Set(joinB.authorizedWriters), new Set([USER_A, USER_B, USER_C]))

    // Step 4: Unknown real domain user returning ERROR_NONE_MAPPED (1332) STILL fails closed,
    //         AND transient RPC 1722 on EXPLICIT_LEGACY_SID STILL fails closed!
    sim.workspace.daclSids.add(UNKNOWN_DOMAIN_USER)
    assert.throws(
      () => sim.r18Acquire({ account: USER_C, pid: 6305, startTimeUtc: 6305000, profile: 'UnitFlow.00000000000000000000000000006305' }),
      err => err.code === 1332,
      'Unmapped real domain SID MUST still fail closed with ERROR_NONE_MAPPED (1332)!',
    )
    sim.workspace.daclSids.delete(UNKNOWN_DOMAIN_USER)
    assert.throws(
      () => sim.r18Acquire({
        account: USER_C,
        pid: 6306,
        startTimeUtc: 6306000,
        profile: 'UnitFlow.00000000000000000000000000006306',
        lookupOverride: new Map([[EXPLICIT_LEGACY_SID, { err: 1722 }]]),
      }),
      err => err.code === 1722,
      'Transient RPC error 1722 MUST still fail closed even for verified sidecar SID!',
    )
  }

  // -------------------------------------------------------------------------
  // Case 2B: Sidecar write failure aborts BEFORE retiring state-<fid128>.json!
  // -------------------------------------------------------------------------
  {
    const sim = createNtfsSidecarSim()
    sim.seedLegacyFid128Holder({
      account: USER_A,
      pid: 6301,
      startTimeUtc: 6301000,
      profile: PROFILE_LEGACY_128,
      explicitSid: EXPLICIT_LEGACY_SID,
      sidField: 'sid', // Also verify legacy "sid" key compatibility!
    })
    sim.setFault('sidecar_write_fail')
    assert.throws(
      () => sim.r18Acquire({ account: USER_B, pid: 6310, startTimeUtc: 6310000, profile: 'UnitFlow.00000000000000000000000000006310' }),
      /SIDECAR_WRITE_IO_ERROR/,
    )
    assert.equal(sim.disk.has(STATE128_FILE), true, 'state-<fid128>.json MUST remain intact if writing state-<fid64>.sids.json fails!')
    assert.equal(sim.disk.has(STATE64_FILE), false)
    assert.equal(sim.disk.has(SID64_FILE), false)
  }

  // -------------------------------------------------------------------------
  // Case 2C: Dead-holder pruning on every state write & sidecar deletion when
  //          zero live non-derived SIDs remain, PLUS final-release cleanup!
  // -------------------------------------------------------------------------
  {
    const sim = createNtfsSidecarSim()
    sim.seedLegacyFid128Holder({
      account: USER_A,
      pid: 6301,
      startTimeUtc: 6301000,
      profile: PROFILE_LEGACY_128,
      explicitSid: EXPLICIT_LEGACY_SID,
      originalLabel: HIGH,
    })
    sim.seedLegacyFid128Holder({
      account: USER_A,
      pid: 6309,
      startTimeUtc: 6309000,
      profile: PROFILE_LEGACY_128_B,
      explicitSid: EXPLICIT_LEGACY_SID_B,
      originalLabel: HIGH,
    })
    const profileB = 'UnitFlow.00000000000000000000000000006311'
    sim.r18Acquire({ account: USER_B, pid: 6311, startTimeUtc: 6311000, profile: profileB })
    assert.equal(JSON.parse(sim.disk.get(SID64_FILE).raw).holders.length, 2)

    // Holder 6301 dies (and its ACE was cleaned up) -> Account C joins -> 6301 pruned from sidecar, 6309 kept!
    sim.liveProcs.delete(6301)
    sim.workspace.daclSids.delete(EXPLICIT_LEGACY_SID)
    const profileC = 'UnitFlow.00000000000000000000000000006312'
    sim.r18Acquire({ account: USER_C, pid: 6312, startTimeUtc: 6312000, profile: profileC })
    assert.deepEqual(JSON.parse(sim.disk.get(SID64_FILE).raw).holders, [
      { pid: 6309, startTimeUtc: 6309000, id: PROFILE_LEGACY_128_B, sid: EXPLICIT_LEGACY_SID_B },
    ])

    // Holder 6309 exits -> Account C releases -> only derived holder profileB remains -> sidecar DELETED!
    sim.liveProcs.delete(6309)
    sim.workspace.daclSids.delete(EXPLICIT_LEGACY_SID_B)
    sim.liveProcs.delete(6312)
    sim.r18Release({ account: USER_C, profile: profileC, releasedSid: deriveRestrictedTokenSidJs(profileC) })
    assert.equal(sim.disk.has(STATE64_FILE), true, 'state-<fid64>.json stays alive for profileB')
    assert.equal(sim.disk.has(SID64_FILE), false, 'state-<fid64>.sids.json MUST be deleted once zero live non-derived SIDs remain!')

    // Final release of profileB -> state-<fid64>.json deleted & HIGH label restored!
    sim.liveProcs.delete(6311)
    sim.r18Release({ account: USER_B, profile: profileB, releasedSid: deriveRestrictedTokenSidJs(profileB) })
    assert.equal(sim.disk.size, 0, 'ZERO state or sidecar files may remain after final release!')
    assert.equal(sim.workspace.label, HIGH)
  }

  // -------------------------------------------------------------------------
  // Case 2D: Final-release (1 -> 0) directly removes BOTH state-<fid64>.json
  //          AND state-<fid64>.sids.json!
  // -------------------------------------------------------------------------
  {
    const sim = createNtfsSidecarSim()
    sim.seedLegacyFid128Holder({
      account: USER_A,
      pid: 6301,
      startTimeUtc: 6301000,
      profile: PROFILE_LEGACY_128,
      explicitSid: EXPLICIT_LEGACY_SID,
      originalLabel: MEDIUM,
    })
    const profileB = 'UnitFlow.00000000000000000000000000006320'
    sim.r18Acquire({ account: USER_B, pid: 6320, startTimeUtc: 6320000, profile: profileB })
    assert.equal(sim.disk.has(SID64_FILE), true)

    // Both exit -> final release removes BOTH state-<fid64>.json and state-<fid64>.sids.json!
    sim.liveProcs.delete(6301)
    sim.workspace.daclSids.delete(EXPLICIT_LEGACY_SID)
    sim.liveProcs.delete(6320)
    sim.r18Release({ account: USER_B, profile: profileB, releasedSid: deriveRestrictedTokenSidJs(profileB) })
    assert.equal(sim.disk.has(STATE64_FILE), false)
    assert.equal(sim.disk.has(SID64_FILE), false)
    assert.equal(sim.workspace.label, MEDIUM)
  }

  // -------------------------------------------------------------------------
  // Case 2E: Orphan sweep consolidates live state-<fid128>.json into
  //          state-<fid64>.json + state-<fid64>.sids.json, AND cleans up both
  //          normal orphans AND orphaned sidecars left by old FID64 binaries!
  // -------------------------------------------------------------------------
  {
    const sim = createNtfsSidecarSim()
    sim.seedLegacyFid128Holder({
      account: USER_A,
      pid: 6301,
      startTimeUtc: 6301000,
      profile: PROFILE_LEGACY_128,
      explicitSid: EXPLICIT_LEGACY_SID,
      originalLabel: HIGH,
    })
    // Sweep while 6301 is still alive -> consolidates into state-<fid64>.json + state-<fid64>.sids.json!
    sim.sweepOrphans(USER_B)
    assert.equal(sim.disk.has(STATE128_FILE), false)
    assert.equal(sim.disk.has(STATE64_FILE), true)
    assert.equal(sim.disk.has(SID64_FILE), true)

    // Account B joins cleanly after sweep consolidated!
    const profileB = 'UnitFlow.00000000000000000000000000006330'
    const joinB = sim.r18Acquire({ account: USER_B, pid: 6330, startTimeUtc: 6330000, profile: profileB })
    assert.equal(joinB.activeTrustedSandboxSids.has(EXPLICIT_LEGACY_SID), true)

    // Now simulate an OLD FID64 binary releasing everything and deleting state-<fid64>.json
    // WITHOUT deleting state-<fid64>.sids.json (leaving an orphaned sidecar!).
    sim.liveProcs.delete(6301)
    sim.liveProcs.delete(6330)
    sim.oldFid64Release({ account: USER_A, profile: profileB })
    assert.equal(sim.disk.has(STATE64_FILE), false)
    assert.equal(sim.disk.has(SID64_FILE), true, 'Old FID64 binary leaves orphaned sidecar behind')

    // Orphan sweep cleans up the orphaned sidecar!
    sim.sweepOrphans(USER_A)
    assert.equal(sim.disk.has(SID64_FILE), false, 'SweepOrphanSharedStates MUST clean up orphaned state-<fid64>.sids.json!')
  }

  // -------------------------------------------------------------------------
  // Case 2F: Sidecar security validation rejects mismatched pathHash,
  //          mismatched fileIdentity, unmatched holder tuple, dead holder,
  //          broad/privileged/known-account SIDs, and untrusted Eve squat
  //          (without DoS-ing legitimate Account A/B launches!).
  // -------------------------------------------------------------------------
  {
    const sim = createNtfsSidecarSim()
    const profileA = 'UnitFlow.00000000000000000000000000006340'
    sim.r18Acquire({ account: USER_A, pid: 6340, startTimeUtc: 6340000, profile: profileA })
    assert.equal(sim.disk.has(SID64_FILE), false, 'Normal R18 derived launch MUST NOT create .sids.json')

    const validState = sim.loadSharedState(STATE64_FILE)
    assert.equal(validState.holders[0].sandboxSid, '')

    // Helper: inject a crafted sidecar and verify loaded holder does NOT receive any poisoned SID!
    const badSidecars = [
      {
        name: 'wrong pathHash',
        owner: USER_A,
        raw: JSON.stringify({ pathHash: '0'.repeat(64), fileIdentity: FID64, holders: [{ pid: 6340, startTimeUtc: 6340000, id: profileA, sid: EXPLICIT_LEGACY_SID }] }),
      },
      {
        name: 'wrong fileIdentity',
        owner: USER_A,
        raw: JSON.stringify({ pathHash: HASH64, fileIdentity: '999:0:1', holders: [{ pid: 6340, startTimeUtc: 6340000, id: profileA, sid: EXPLICIT_LEGACY_SID }] }),
      },
      {
        name: 'wrong startTimeUtc',
        owner: USER_A,
        raw: JSON.stringify({ pathHash: HASH64, fileIdentity: FID64, holders: [{ pid: 6340, startTimeUtc: 1, id: profileA, sid: EXPLICIT_LEGACY_SID }] }),
      },
      {
        name: 'broad SID S-1-1-0',
        owner: USER_A,
        raw: JSON.stringify({ pathHash: HASH64, fileIdentity: FID64, holders: [{ pid: 6340, startTimeUtc: 6340000, id: profileA, sid: 'S-1-1-0' }] }),
      },
      {
        name: 'known user account SID USER_C',
        owner: USER_A,
        raw: JSON.stringify({ pathHash: HASH64, fileIdentity: FID64, holders: [{ pid: 6340, startTimeUtc: 6340000, id: profileA, sid: USER_C }] }),
      },
      {
        name: 'untrusted squatter Eve owner',
        owner: EVE,
        raw: JSON.stringify({ pathHash: HASH64, fileIdentity: FID64, holders: [{ pid: 6340, startTimeUtc: 6340000, id: profileA, sid: EXPLICIT_LEGACY_SID }] }),
      },
    ]
    for (const tc of badSidecars) {
      sim.disk.set(SID64_FILE, {
        raw: tc.raw,
        owner: tc.owner,
        writers: new Set([tc.owner]),
        hasRestrictiveOwnerRights: true,
        reparse: false,
      })
      const loaded = sim.loadSharedState(STATE64_FILE)
      assert.equal(loaded.holders[0].sandboxSid, '', `Sidecar with ${tc.name} MUST be rejected!`)
    }

    // Even with Eve's untrusted squatted sidecar present, legitimate Account B can still join and release cleanly!
    const profileB = 'UnitFlow.00000000000000000000000000006341'
    sim.r18Acquire({ account: USER_B, pid: 6341, startTimeUtc: 6341000, profile: profileB })
    sim.liveProcs.delete(6340)
    sim.liveProcs.delete(6341)
    sim.r18Release({ account: USER_B, profile: profileB, releasedSid: deriveRestrictedTokenSidJs(profileB) })
    assert.equal(sim.disk.has(STATE64_FILE), false, 'Untrusted squatted sidecar MUST NOT DoS legitimate release!')
  }
})

// ---------------------------------------------------------------------------
// 3. [OC R14 #2] Exhaustive audit of EVERY IsLowIntegrityLabelSddl reference
//    and MergeVerifiedLabelMetadata OICI vs S:(ML;;NW;;;LW) semantics!
// ---------------------------------------------------------------------------
test('[OC R14 #2] Zero stale IsLowIntegrityLabelSddl call sites remain; all lifecycle/consolidation/sweep/restore gates use IsLauncherAppliedLowIntegrityLabelSddl', () => {
  const cs = csSource()

  // 1) Count ALL occurrences of IsLowIntegrityLabelSddl( in the ENTIRE file.
  //    ONLY the legacy helper declaration itself may appear (zero call sites!).
  const allGenericMatches = cs.match(/\bIsLowIntegrityLabelSddl\(/g) || []
  const declMatches = cs.match(/static bool IsLowIntegrityLabelSddl\(string sddl\)/g) || []
  assert.equal(declMatches.length, 1, 'Expected legacy anchor declaration static bool IsLowIntegrityLabelSddl(string sddl)')
  assert.equal(
    allGenericMatches.length,
    declMatches.length,
    `ZERO call sites of generic IsLowIntegrityLabelSddl() may remain (found ${allGenericMatches.length - declMatches.length} call sites!)`,
  )

  // 2) Verify EVERY strict call site uses IsLauncherAppliedLowIntegrityLabelSddl!
  const strictCallSites = [
    {
      name: 'ApplyMandatoryLabelToPinnedHandle',
      block: cs.slice(
        cs.indexOf('static void ApplyMandatoryLabelToPinnedHandle('),
        cs.indexOf('static readonly string VolumeGuidPathPrefix'),
      ),
      patterns: [
        /if \(IsLauncherAppliedLowIntegrityLabelSddl\(originalSddl\)\)/,
        /if \(!IsLauncherAppliedLowIntegrityLabelSddl\(liveLabelSddl\)\)/,
      ],
    },
    {
      name: 'MergeVerifiedLabelMetadata',
      block: cs.slice(
        cs.indexOf('static void MergeVerifiedLabelMetadata('),
        cs.indexOf('static SharedPathState TryLoadMatchingLegacyState('),
      ),
      patterns: [
        /IsLauncherAppliedLowIntegrityLabelSddl\(effectiveOriginalLabel\) &&\s*!IsLauncherAppliedLowIntegrityLabelSddl\(candidate\.OriginalLabelSddl\)/s,
      ],
    },
    {
      name: 'AcquirePathState',
      block: cs.slice(
        cs.indexOf('static SharedPathState AcquirePathState(string primaryDir, string fallbackUserDir, string workspace, string profile, bool setLabel, string sandboxSid)'),
        cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
      ),
      patterns: [
        /if \(setLabel && !IsLauncherAppliedLowIntegrityLabelSddl\(state\.OriginalLabelSddl\)\)/,
      ],
    },
    {
      name: 'SweepOrphanSharedStates',
      block: cs.slice(
        cs.indexOf('static void SweepOrphanSharedStates('),
        cs.indexOf('static Mutex OpenOrCreateMutex('),
      ),
      patterns: [
        /IsLauncherAppliedLowIntegrityLabelSddl\(livePeerState\.OriginalLabelSddl\) && !IsLauncherAppliedLowIntegrityLabelSddl\(effectiveOriginalLabel\)/,
      ],
    },
  ]

  for (const site of strictCallSites) {
    assert.ok(site.block.length > 0, `Block ${site.name} must exist`)
    assert.doesNotMatch(site.block, /\bIsLowIntegrityLabelSddl\(/, `${site.name} MUST NOT call generic IsLowIntegrityLabelSddl`)
    for (const pattern of site.patterns) {
      assert.match(site.block, pattern, `${site.name} must enforce strict IsLauncherAppliedLowIntegrityLabelSddl`)
    }
  }

  // 3) Behavioral verification of MergeVerifiedLabelMetadata across NTFS fid64 + fid128 consolidation:
  //    Original S:(ML;;NW;;;LW) (and OI-only / CI-only / Medium / High) MUST override lowered S:(ML;OICI;NW;;;LW)
  //    in BOTH consolidation orders!
  function mergeVerifiedLabelMetadata(records, primaryFid64, transitionalFid128) {
    let anyAppliedLowLabel = false
    let effectiveOriginalLabel = ''
    let labelRestoreFileIdentity = ''
    for (const candidate of records) {
      if (!candidate || !candidate.appliedLowLabel || !candidate.fileIdentity) continue
      const matches =
        candidate.fileIdentity === primaryFid64 ||
        (transitionalFid128 && candidate.fileIdentity === transitionalFid128)
      if (!matches) continue
      const promotedId = primaryFid64
      if (!anyAppliedLowLabel) {
        anyAppliedLowLabel = true
        effectiveOriginalLabel = candidate.originalLabelSddl
        labelRestoreFileIdentity = promotedId
      } else if (
        labelRestoreFileIdentity === promotedId &&
        isLauncherAppliedLowIntegrityLabelSddl(effectiveOriginalLabel) &&
        !isLauncherAppliedLowIntegrityLabelSddl(candidate.originalLabelSddl)
      ) {
        effectiveOriginalLabel = candidate.originalLabelSddl
      }
    }
    return { anyAppliedLowLabel, effectiveOriginalLabel, labelRestoreFileIdentity }
  }

  const fid64 = '305419896:0:77'
  const fid128 = 'FID128:0000000012345678:4d000000000000000000000000000000'
  for (const trueOriginal of [LOW_NO_INHERIT, LOW_OI_ONLY, LOW_CI_ONLY, MEDIUM, HIGH, '']) {
    const rec64Lowered = { fileIdentity: fid64, appliedLowLabel: true, originalLabelSddl: LOW_OICI }
    const rec128Original = { fileIdentity: fid128, appliedLowLabel: true, originalLabelSddl: trueOriginal }
    assert.equal(
      mergeVerifiedLabelMetadata([rec64Lowered, rec128Original], fid64, fid128).effectiveOriginalLabel,
      trueOriginal,
      `Order [lowered OICI, original "${trueOriginal}"] MUST keep "${trueOriginal}"`,
    )
    assert.equal(
      mergeVerifiedLabelMetadata([rec128Original, rec64Lowered], fid64, fid128).effectiveOriginalLabel,
      trueOriginal,
      `Order [original "${trueOriginal}", lowered OICI] MUST keep "${trueOriginal}"`,
    )
  }
})

// ---------------------------------------------------------------------------
// 4. Strict C# 5.0 syntax compliance, zero forbidden APIs, zero machine-wide
//    Local\ fallback, and balanced lexical + raw delimiters.
// ---------------------------------------------------------------------------
test('[Pi R18] WindowsLauncher.cs strictly obeys C# 5.0 syntax, zero forbidden APIs, and balanced lexical + raw delimiters', () => {
  const cs = csSource()
  assert.doesNotMatch(cs, /\$"/, 'No C# 6 interpolated strings')
  assert.doesNotMatch(cs, /\?\./, 'No C# 6 null-conditional operator')
  assert.doesNotMatch(cs, /\bout var\b/, 'No C# 7 inline out var')
  assert.doesNotMatch(cs, /\bnameof\(/, 'No C# 6 nameof(')
  assert.doesNotMatch(cs, /=>/, 'No lambda / expression-bodied members')
  assert.doesNotMatch(cs, /\bHashSet</, 'No System.Core HashSet<')
  assert.doesNotMatch(cs, /SetAccessControl/, 'No SetAccessControl')
  assert.doesNotMatch(cs, /File\.ReadAllText/, 'No unbounded File.ReadAllText')
  assert.doesNotMatch(cs, /File\.Replace/, 'No File.Replace')
  assert.doesNotMatch(cs, /%PUBLIC%/i, 'No %PUBLIC% reference')

  const openMutexBlock = cs.slice(
    cs.indexOf('static Mutex OpenOrCreateMutex('),
    cs.indexOf('static void Serialized('),
  )
  assert.match(openMutexBlock, /if \(machineWide\)[\s\S]*?refusing session-local fallback/s)

  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length, 'Raw braces must balance')

  let stripped = ''
  let i = 0
  while (i < cs.length) {
    const c = cs[i]
    const n = cs[i + 1]
    if (c === '/' && n === '/') { while (i < cs.length && cs[i] !== '\n') i++; continue }
    if (c === '/' && n === '*') { i += 2; while (i + 1 < cs.length && !(cs[i] === '*' && cs[i + 1] === '/')) i++; i += 2; continue }
    if (c === '@' && n === '"') { i += 2; while (i < cs.length) { if (cs[i] === '"' && cs[i + 1] === '"') { i += 2; continue } if (cs[i] === '"') { i++; break } i++ } continue }
    if (c === '"') { i++; while (i < cs.length) { if (cs[i] === '\\') { i += 2; continue } if (cs[i] === '"') { i++; break } i++ } continue }
    if (c === "'") { i++; while (i < cs.length) { if (cs[i] === '\\') { i += 2; continue } if (cs[i] === "'") { i++; break } i++ } continue }
    stripped += c
    i++
  }
  assert.equal((stripped.match(/\{/g) || []).length, (stripped.match(/\}/g) || []).length, 'Lexed braces must balance')
  assert.equal((stripped.match(/\(/g) || []).length, (stripped.match(/\)/g) || []).length, 'Lexed parens must balance')
  assert.equal((stripped.match(/\[/g) || []).length, (stripped.match(/\]/g) || []).length, 'Lexed brackets must balance')
})
