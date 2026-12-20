// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { probeConfinement } from '../platform/probe.mjs'
import {
  cleanupStagedOuterPayloadPath,
  resolveSandbox,
  windowsLaunchSpec,
} from '../platform/sandbox.mjs'
import {
  MAX_STAGED_PAYLOAD_BYTES,
  cleanupStagedPayloadFile,
  forgetStagedPayloadIdentity,
  getStagedPayloadIdentity,
  isStagedInnerPayloadPath,
  isStagedOuterPayloadPath,
  retainPendingStagedPayloadCleanup,
  retryPendingStagedPayloadCleanups,
  stageWindowsOuterPayload,
  writeLauncherPayloadFile,
} from '../platform/native/windows.mjs'

const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const probeSource = () => fs.readFileSync(fileURLToPath(new URL('../platform/probe.mjs', import.meta.url)), 'utf8')
const sandboxSource = () => fs.readFileSync(fileURLToPath(new URL('../platform/sandbox.mjs', import.meta.url)), 'utf8')
const windowsSource = () => fs.readFileSync(native('windows.mjs'), 'utf8')
const sha256Hex = data => createHash('sha256').update(data).digest('hex')

function tempFixture(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pi-unitflow-astra-r6-')))
  t.after(() => {
    retryPendingStagedPayloadCleanups()
    fs.rmSync(base, { recursive: true, force: true })
  })
  const workspace = path.join(base, 'work')
  const state = path.join(base, 'state')
  fs.mkdirSync(workspace)
  fs.mkdirSync(state)
  return {
    base,
    workspace,
    state,
    cacheDir: path.join(state, '.unitflow-launcher-cache'),
    winPolicy: {
      platform: 'win32',
      mode: 'workspace-write',
      protect: true,
      workspace,
      probeRoot: state,
      directories: [state],
      declaredDirectories: [state],
      absentDirectories: [],
      locations: [],
      privateFiles: [],
      readPaths: [],
      excluded: [],
    },
  }
}

// ---------------------------------------------------------------------------
// [Pi R6 #7 (P1)] Windows grants state MUST NEVER split a workspace's holder
// count across %LOCALAPPDATA%\UnitFlow\grants\<SID> and
// %ProgramData%\UnitFlow\grants when an admin provisions %ProgramData% while
// a per-user writable Tier 3 launch is active!
// ---------------------------------------------------------------------------
test('[Pi R6 #7] WindowsLauncher.cs coordinates AcquirePathState, ReleasePathState, and SweepOrphanSharedStates across BOTH admin and per-user grants dirs under Global\\ path mutex', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Read-only verified admin grants probe + coordinated directory collector.
  const tryVerifiedBody = cs.slice(
    cs.indexOf('static string TryGetVerifiedAdminSharedGrantsDir()'),
    cs.indexOf('static string TryGetUserGrantsDir()'),
  )
  assert.ok(tryVerifiedBody.length > 0)
  assert.match(tryVerifiedBody, /Environment\.GetFolderPath\(Environment\.SpecialFolder\.CommonApplicationData\)/)
  assert.match(tryVerifiedBody, /if \(!(?:Directory\.Exists|StateFileExistsOrInaccessible)\(grantsDir\)\) return null;/)
  assert.match(tryVerifiedBody, /EnsureDirNotReparse\(unitFlowDir\);/)
  assert.match(tryVerifiedBody, /VerifySharedGrantsDirectorySecurity\(grantsDir\);/)
  assert.doesNotMatch(tryVerifiedBody, /Directory\.CreateDirectory/,
    'TryGetVerifiedAdminSharedGrantsDir must never create %ProgramData%\\UnitFlow\\grants as a side effect')

  const collectBody = cs.slice(
    cs.indexOf('static List<string> CollectCoordinatedGrantsDirs('),
    cs.indexOf('static bool IsLowIntegrityLabelSddl('),
  )
  assert.ok(collectBody.length > 0)
  assert.match(collectBody, /AddUniqueExistingDir\(dirs,\s*primaryDir\);/)
  assert.match(collectBody, /AddUniqueExistingDir\(dirs,\s*fallbackUserDir\);/)
  assert.match(collectBody, /AddUniqueExistingDir\(dirs,\s*TryGetVerifiedAdminSharedGrantsDir\(\)\);/)
  assert.match(collectBody, /AddUniqueExistingDir\(dirs,\s*TryGetUserGrantsDir\(\)\);/)

  // 2) AcquirePathState takes (primaryDir, fallbackUserDir, workspace, profile, setLabel),
  //    runs inside Global\ path mutex, promotes to writable admin dir if provisioned mid-flight,
  //    adopts/merges secondary state BEFORE capturing OriginalLabelSddl, writes primary atomically,
  //    and deletes consolidated secondary state file(s) ONLY AFTER SaveSharedState succeeds.
  const acquireBody = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState('),
    cs.indexOf('static void ReleasePathState('),
  )
  assert.ok(acquireBody.length > 0)
  assert.match(acquireBody, /^static SharedPathState AcquirePathState\(string primaryDir,\s*string fallbackUserDir,\s*string workspace,\s*string profile,\s*bool setLabel\)/)
  assert.match(acquireBody, /SerializedPathHashes\(pathHash,\s*(?:(?:checkLegacyFid64 \? legacyFid64Hash|checkTransitionalFid128 \? transitionalFid128Hash) : null,\s*)?checkLegacy \? legacyHash : null,\s*delegate \{/)
  assert.match(acquireBody, /string writableAdminDir = TryEnsureAdminSharedGrantsDir\(\);/)
  assert.match(acquireBody, /List<string> peerDirs = CollectCoordinatedGrantsDirs\(activeDir,\s*fallbackUserDir,\s*primaryDir\);/)
  assert.match(acquireBody, /if \(!IsTrustedStateFile(?:Core)?\(peerFile,\s*workspace(?:,\s*true)?\)\)/)
  assert.match(acquireBody, /peerState\.Holders = PruneLiveHolders\(peerState\.Holders,\s*profile\);/)
  assert.match(acquireBody, /MergeLiveHolders\(state\.Holders,\s*peerState\.Holders\);/)
  const adoptIdx = acquireBody.indexOf('MergeLiveHolders(state.Holders, peerState.Holders);')
  const captureIdx = acquireBody.indexOf('state.OriginalLabelSddl = GetMandatoryLabelSddlPinned(workspace, fileIdentity);')
  const saveIdx = acquireBody.indexOf('SaveSharedState(stateFile, state, workspace);')
  const delSecondaryIdx = acquireBody.indexOf('consolidatedSecondaryFiles[i]')
  assert.ok(
    adoptIdx > 0 && captureIdx > adoptIdx && saveIdx > captureIdx && delSecondaryIdx > saveIdx,
    'AcquirePathState MUST adopt peer state BEFORE capturing OriginalLabelSddl and delete secondary files ONLY AFTER SaveSharedState',
  )

  // 3) ReleasePathState takes (primaryDir, fallbackUserDir, workspace, profile, ...),
  //    inspects ALL coordinated directories (including newly provisioned admin dir),
  //    removes profile + prunes dead holders across ALL directories, and restores
  //    OriginalLabelSddl ONLY when combinedHolders.Count == 0.
  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathState('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.ok(releaseBody.length > 0)
  assert.match(releaseBody, /^static void ReleasePathState\(string primaryDir,\s*string fallbackUserDir,\s*string workspace,\s*string profile,\s*bool legacyRestoreLabel,\s*string legacyOriginalLabel\)/)
  assert.match(releaseBody, /SerializedPathHashes\(pathHash,\s*(?:(?:checkLegacyFid64 \? legacyFid64Hash|checkTransitionalFid128 \? transitionalFid128Hash) : null,\s*)?checkLegacy \? legacyHash : null,\s*delegate \{/)
  assert.match(releaseBody, /List<string> dirs = CollectCoordinatedGrantsDirs\(primaryDir,\s*fallbackUserDir,\s*null\);/)
  assert.match(releaseBody, /MergeLiveHolders\(combinedHolders,\s*state\.Holders\);/)
  assert.match(releaseBody, /if \(combinedHolders\.Count == 0\)/)
  assert.match(releaseBody, /RestoreSharedPathOriginals\(workspace,\s*restoredState\);/)
  const restoreIdx = releaseBody.indexOf('RestoreSharedPathOriginals(workspace, restoredState);')
  const deleteAllIdx = releaseBody.indexOf('File.Delete(loadedFiles[i]);')
  assert.ok(restoreIdx > 0 && deleteAllIdx > restoreIdx,
    'ReleasePathState must restore OriginalLabelSddl BEFORE deleting state files on 1 -> 0')

  // 4) SweepOrphanSharedStates checks ALL peer coordinated directories before
  //    restoring a label so an orphan in one dir NEVER restores Medium while a
  //    live holder exists in the other dir.
  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.ok(sweepBody.length > 0)
  assert.match(sweepBody, /List<string> peerDirs = CollectCoordinatedGrantsDirs\(directory,\s*null,\s*null\);/)
  assert.match(sweepBody, /IsTrustedStateFile\(peerPath,\s*(?:state\.CanonicalPath|trustTargetPath)\)/)
  assert.match(sweepBody, /if \(peerHasLiveHolders\)/)
  const peerLiveIdx = sweepBody.indexOf('if (peerHasLiveHolders)')
  const sweepRestoreIdx = sweepBody.indexOf('RestoreSharedPathOriginals(state.CanonicalPath, restoreState);')
  assert.ok(peerLiveIdx > 0 && sweepRestoreIdx > peerLiveIdx,
    'SweepOrphanSharedStates must short-circuit BEFORE RestoreSharedPathOriginals whenever any peer dir has live holders')

  // 5) Provision, Undo, and SweepStaleJournals thread userDirectory / fallbackUserDir cleanly.
  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.match(provisionBody, /AcquirePathState\(sharedDirectory,\s*userDirectory,\s*workspace,\s*profile,\s*setLabel(?:,\s*principal != null \? principal\.Value : null)?\);/)
  assert.match(provisionBody, /(?:Undo\(sharedDirectory,\s*userDirectory,\s*lease\);|UndoAndDeleteJournal\(sharedDirectory,\s*userDirectory,\s*record,\s*journalLease\.Stream\);)/)
  assert.match(provisionBody, /ReleasePathState\(sharedDirectory,\s*userDirectory,\s*workspace,\s*profile,\s*false,\s*""\);/)

  const undoBody = cs.slice(
    cs.indexOf('static void Undo('),
    cs.indexOf('static bool IsUnderAnyGrantedRoot('),
  )
  assert.match(undoBody, /ReleasePathState\(primaryDir,\s*fallbackUserDir,\s*workspace,\s*id,\s*restoreLabel,\s*originalLabel\);/)
  assert.match(undoBody, /string fallbackUserDir = TryGetUserGrantsDir\(\);/)
  assert.match(undoBody, /(?:Undo\(sharedDirectory,\s*fallbackUserDir,\s*stale\);|UndoAndDeleteJournal\(sharedDirectory,\s*fallbackUserDir,\s*file,\s*stale\);)/)

  // 6) Strict C# 5.0 syntax, zero SetAccessControl, zero System.Core HashSet, balanced braces.
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /\bHashSet</)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)

  // 7) Behavioral model matching the exact C# dual-directory state machine for
  //    the R6 #7 repro, reverse exit order, and peer orphan sweep races!
  const MEDIUM = 'S:(ML;;NW;;;ME)'
  const LOW = 'S:(ML;OICI;NW;;;LW)'
  const isLowSddl = s => typeof s === 'string' && (s.includes(';LW)') || s.includes(';S-1-16-4096)'))

  function createMachine() {
    const dirs = { userDir: new Map(), adminDir: null }
    let workspaceLabel = MEDIUM
    const livePids = new Set()
    const restoreLog = []

    const collectDirs = (primary, fallback) => {
      const out = []
      for (const name of [primary, fallback, dirs.adminDir ? 'adminDir' : null, 'userDir']) {
        if (name && dirs[name] && !out.includes(name)) out.push(name)
      }
      return out
    }
    const prune = (holders, excludeId) =>
      holders.filter(h => h.id !== excludeId && livePids.has(h.pid))
    const mergeHolders = (target, incoming) => {
      for (const h of incoming) {
        if (!target.some(x => x.pid === h.pid && x.id === h.id)) target.push({ ...h })
      }
    }

    function acquire(primaryDir, fallbackUserDir, ws, profile, pid, setLabel) {
      livePids.add(pid)
      let activeDir = primaryDir
      if (dirs.adminDir && activeDir !== 'adminDir') activeDir = 'adminDir'
      const existed = dirs[activeDir].has(ws)
      const state = existed
        ? structuredClone(dirs[activeDir].get(ws))
        : { canonicalPath: ws, originalLabelSddl: '', appliedLowLabel: false, holders: [] }
      state.holders = prune(state.holders, profile)
      let hadAnyState = existed && (state.holders.length > 0 || state.appliedLowLabel)
      const toDelete = []
      for (const peer of collectDirs(activeDir, fallbackUserDir)) {
        if (peer === activeDir || !dirs[peer].has(ws)) continue
        const peerState = structuredClone(dirs[peer].get(ws))
        peerState.holders = prune(peerState.holders, profile)
        if (peerState.holders.length > 0 || peerState.appliedLowLabel) {
          if (!hadAnyState) {
            state.originalLabelSddl = peerState.originalLabelSddl
            state.appliedLowLabel = peerState.appliedLowLabel
            hadAnyState = true
          } else if (peerState.appliedLowLabel) {
            if (!state.appliedLowLabel) {
              state.originalLabelSddl = peerState.originalLabelSddl
              state.appliedLowLabel = true
            } else if (isLowSddl(state.originalLabelSddl) && !isLowSddl(peerState.originalLabelSddl)) {
              state.originalLabelSddl = peerState.originalLabelSddl
            }
          }
          mergeHolders(state.holders, peerState.holders)
        }
        toDelete.push(peer)
      }
      if (!hadAnyState) {
        state.originalLabelSddl = workspaceLabel
        state.appliedLowLabel = false
      } else if (setLabel && !state.appliedLowLabel) {
        state.originalLabelSddl = workspaceLabel
      }
      state.holders.push({ pid, id: profile })
      if (setLabel) state.appliedLowLabel = true
      dirs[activeDir].set(ws, state)
      for (const peer of toDelete) dirs[peer].delete(ws)
      if (setLabel) workspaceLabel = LOW
      return state
    }

    function release(primaryDir, fallbackUserDir, ws, profile, pid) {
      const loaded = []
      const combinedHolders = []
      let anyAppliedLowLabel = false
      let effectiveOriginalLabel = ''
      for (const d of collectDirs(primaryDir, fallbackUserDir)) {
        if (!dirs[d].has(ws)) continue
        const st = structuredClone(dirs[d].get(ws))
        st.holders = prune(st.holders, profile)
        mergeHolders(combinedHolders, st.holders)
        if (st.appliedLowLabel) {
          if (!anyAppliedLowLabel) {
            anyAppliedLowLabel = true
            effectiveOriginalLabel = st.originalLabelSddl
          } else if (isLowSddl(effectiveOriginalLabel) && !isLowSddl(st.originalLabelSddl)) {
            effectiveOriginalLabel = st.originalLabelSddl
          }
        }
        loaded.push({ dir: d, state: st })
      }
      livePids.delete(pid)
      if (!loaded.length) return
      if (combinedHolders.length === 0) {
        if (anyAppliedLowLabel) {
          workspaceLabel = effectiveOriginalLabel
          restoreLog.push(effectiveOriginalLabel)
        }
        for (const item of loaded) dirs[item.dir].delete(ws)
        return
      }
      const keep = loaded.find(x => x.dir === 'adminDir') ?? loaded[0]
      dirs[keep.dir].set(ws, {
        canonicalPath: ws,
        originalLabelSddl: anyAppliedLowLabel ? effectiveOriginalLabel : keep.state.originalLabelSddl,
        appliedLowLabel: anyAppliedLowLabel,
        holders: combinedHolders,
      })
      for (const item of loaded) {
        if (item.dir !== keep.dir) dirs[item.dir].delete(ws)
      }
    }

    function sweep(dirName) {
      if (!dirs[dirName]) return
      for (const [ws, raw] of [...dirs[dirName].entries()]) {
        const state = structuredClone(raw)
        state.holders = prune(state.holders, null)
        let peerHasLive = false
        let livePeer = null
        let anyApplied = state.appliedLowLabel
        let effOrig = state.appliedLowLabel ? state.originalLabelSddl : ''
        const emptyPeers = []
        for (const peer of collectDirs(dirName, null)) {
          if (peer === dirName || !dirs[peer].has(ws)) continue
          const pst = structuredClone(dirs[peer].get(ws))
          pst.holders = prune(pst.holders, null)
          if (pst.appliedLowLabel) {
            if (!anyApplied) { anyApplied = true; effOrig = pst.originalLabelSddl }
            else if (isLowSddl(effOrig) && !isLowSddl(pst.originalLabelSddl)) effOrig = pst.originalLabelSddl
          }
          if (pst.holders.length > 0) {
            peerHasLive = true
            if (!livePeer) livePeer = { dir: peer, state: pst }
          } else {
            emptyPeers.push(peer)
          }
        }
        if (state.holders.length === 0) {
          if (peerHasLive) {
            if (state.appliedLowLabel && livePeer) {
              if (!livePeer.state.appliedLowLabel || (isLowSddl(livePeer.state.originalLabelSddl) && !isLowSddl(effOrig))) {
                livePeer.state.originalLabelSddl = effOrig
                livePeer.state.appliedLowLabel = true
                dirs[livePeer.dir].set(ws, livePeer.state)
              }
            }
            dirs[dirName].delete(ws)
          } else {
            if (anyApplied) {
              workspaceLabel = effOrig
              restoreLog.push(effOrig)
            }
            dirs[dirName].delete(ws)
            for (const p of emptyPeers) dirs[p].delete(ws)
          }
        }
      }
    }

    return {
      dirs,
      livePids,
      restoreLog,
      get label() { return workspaceLabel },
      provisionAdminDir() { dirs.adminDir = new Map() },
      acquire,
      release,
      sweep,
    }
  }

  // Case A: Exact Pi R6 #7 repro (Launch 1 exits first, Launch 2 exits second).
  {
    const m = createMachine()
    m.acquire('userDir', 'userDir', 'C:\\WORK', 'p1', 101, true)
    assert.equal(m.label, LOW)
    assert.equal(m.dirs.userDir.get('C:\\WORK').originalLabelSddl, MEDIUM)

    // Admin provisions %ProgramData%\UnitFlow\grants while Launch 1 is active!
    m.provisionAdminDir()

    // Launch 2 selects adminDir -> MUST adopt userDir state with Medium (NOT Low!) and remove userDir state.
    const st2 = m.acquire('adminDir', 'userDir', 'C:\\WORK', 'p2', 102, true)
    assert.equal(st2.originalLabelSddl, MEDIUM, 'Launch 2 must preserve Medium, NEVER overwrite with Low')
    assert.equal(st2.holders.length, 2)
    assert.equal(m.dirs.userDir.has('C:\\WORK'), false, 'Secondary userDir state must be removed after consolidation')
    assert.equal(m.dirs.adminDir.has('C:\\WORK'), true)

    // Launch 1 exits while Launch 2 is STILL active (using Launch 1's captured userDir!) -> MUST NOT restore Medium!
    m.release('userDir', 'userDir', 'C:\\WORK', 'p1', 101)
    assert.equal(m.label, LOW, 'Launch 1 exiting while Launch 2 is active must NOT restore Medium')
    assert.deepEqual(m.restoreLog, [])
    assert.equal(m.dirs.adminDir.get('C:\\WORK').holders.length, 1)

    // Launch 2 exits -> combined live holders reach 0 -> restores Medium ONCE!
    m.release('adminDir', 'userDir', 'C:\\WORK', 'p2', 102)
    assert.equal(m.label, MEDIUM, 'Final release must restore true Medium label, NEVER Low')
    assert.deepEqual(m.restoreLog, [MEDIUM])
    assert.equal(m.dirs.adminDir.has('C:\\WORK'), false)
    assert.equal(m.dirs.userDir.has('C:\\WORK'), false)
  }

  // Case B: Reverse exit order (Launch 2 exits first, Launch 1 exits second).
  {
    const m = createMachine()
    m.acquire('userDir', 'userDir', 'C:\\WORK', 'p1', 201, true)
    m.provisionAdminDir()
    m.acquire('adminDir', 'userDir', 'C:\\WORK', 'p2', 202, true)

    m.release('adminDir', 'userDir', 'C:\\WORK', 'p2', 202)
    assert.equal(m.label, LOW)
    assert.deepEqual(m.restoreLog, [])

    m.release('userDir', 'userDir', 'C:\\WORK', 'p1', 201)
    assert.equal(m.label, MEDIUM)
    assert.deepEqual(m.restoreLog, [MEDIUM])
    assert.equal(m.dirs.adminDir.has('C:\\WORK'), false)
  }

  // Case C: Orphan sweep on userDir while a live holder exists in adminDir NEVER restores prematurely
  //         and propagates Medium into adminDir if adminDir had not yet recorded Medium.
  {
    const m = createMachine()
    m.acquire('userDir', 'userDir', 'C:\\WORK', 'dead1', 301, true)
    m.livePids.delete(301) // Launch 1 crashed!
    m.provisionAdminDir()
    // Suppose a live Tier 2 (appliedLowLabel=false) holder exists in adminDir.
    m.livePids.add(302)
    m.dirs.adminDir.set('C:\\WORK', {
      canonicalPath: 'C:\\WORK',
      originalLabelSddl: LOW,
      appliedLowLabel: false,
      holders: [{ pid: 302, id: 'live2' }],
    })
    m.sweep('userDir')
    assert.equal(m.label, LOW, 'Sweep must NOT restore label while live holder exists in adminDir')
    assert.deepEqual(m.restoreLog, [])
    assert.equal(m.dirs.userDir.has('C:\\WORK'), false)
    assert.equal(m.dirs.adminDir.get('C:\\WORK').originalLabelSddl, MEDIUM)
    assert.equal(m.dirs.adminDir.get('C:\\WORK').appliedLowLabel, true)

    // When live2 finishes, true Medium label is restored!
    m.release('adminDir', 'userDir', 'C:\\WORK', 'live2', 302)
    assert.equal(m.label, MEDIUM)
    assert.deepEqual(m.restoreLog, [MEDIUM])
  }
})

// ---------------------------------------------------------------------------
// [DSH R9 #19 (P2)] TrustedStateSids(workspacePath) MUST ALWAYS include
// CurrentUserSid() alongside LocalSystemSid, BuiltinAdministratorsSid, and
// workspaceOwner so standard User B running Tier 2 or read-only Tier 3 against
// User A's workspace can always reopen and release its own state file.
// ---------------------------------------------------------------------------
test('[DSH R9 #19] WindowsLauncher.cs TrustedStateSids always includes CurrentUserSid() alongside SYSTEM, Administrators, and workspaceOwner', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  const trustedBody = cs.slice(
    cs.indexOf('static List<SecurityIdentifier> TrustedStateSids('),
    cs.indexOf('static FileSecurity BuildStateFileSecurity('),
  )
  assert.ok(trustedBody.length > 0)
  assert.match(trustedBody, /WellKnownSidType\.LocalSystemSid/)
  assert.match(trustedBody, /WellKnownSidType\.BuiltinAdministratorsSid/)
  assert.match(trustedBody, /SecurityIdentifier currentUser = CurrentUserSid\(\);/)
  assert.match(trustedBody, /if \(currentUser != null && !SidInList\(currentUser,\s*sids\)\) sids\.Add\(currentUser\);/)
  assert.match(trustedBody, /TryGetOwnerSidPinned\(workspacePath,\s*propagateIoErrors,\s*out workspaceOwner,\s*out targetMissing\)/)
  assert.match(trustedBody, /if \(!SidInList\(workspaceOwner,\s*sids\)\)\s*\{\s*sids\.Add\(workspaceOwner\);\s*\}/s)

  const buildAclBody = cs.slice(
    cs.indexOf('static FileSecurity BuildStateFileSecurity('),
    cs.indexOf('static DirectorySecurity BuildStickySharedGrantsDirSecurity('),
  )
  assert.match(buildAclBody, /List<SecurityIdentifier> trusted = TrustedStateSids\(workspacePath,\s*out unused(?:,\s*includeWorkspaceAuthorizedUsers)?\);/)

  const isTrustedBody = cs.slice(
    cs.indexOf('static bool IsTrustedStateFile('),
    cs.indexOf('static string EnsureSharedGrantsDir('),
  )
  assert.match(isTrustedBody, /List<SecurityIdentifier> trusted = TrustedStateSids\(workspacePath,\s*out workspaceOwnerUnavailable,\s*propagateIoErrors\);/)
})

// ---------------------------------------------------------------------------
// [Pi R6 #13 (P2)] Windows staging MUST NEVER swallow fstatSync EIO or return
// a staged pathname with null identity / unfired onStaged!
// ---------------------------------------------------------------------------
test('[Pi R6 #13] stageWindowsOuterPayload and writeLauncherPayloadFile rethrow fstatSync EIO, never fire onStaged, clean up strictly by pre-write identity on post-write EIO, and never call unchecked rmSync', t => {
  const fx = tempFixture(t)
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)

  // 1) Post-write fstatSync throws EIO (exact R6 #13 repro):
  //    - pre-write fstatSync captures (dev, ino)
  //    - post-write fstatSync throws EIO -> RETHROWN (never returns a path!)
  //    - onStaged NEVER fires
  //    - strict identity-bound cleanup removes the stranded file immediately
  //    - ZERO unchecked fs.rmSync calls!
  for (const kind of ['outer', 'inner-bin', 'inner-json']) {
    const origOpen = fs.openSync
    const origClose = fs.closeSync
    const origFstat = fs.fstatSync
    let createdPath = null
    let targetFd = null
    let targetFstatCalls = 0
    let onStagedCalls = 0
    let rmCalls = 0

    const openMock = t.mock.method(fs, 'openSync', (file, flags, mode) => {
      const fd = origOpen(file, flags, mode)
      if (!createdPath && typeof file === 'string' && (isStagedOuterPayloadPath(file) || isStagedInnerPayloadPath(file))) {
        createdPath = file
        targetFd = fd
      }
      return fd
    })
    const closeMock = t.mock.method(fs, 'closeSync', fd => {
      if (fd === targetFd) targetFd = null
      return origClose(fd)
    })
    const fstatMock = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      if (targetFd !== null && fd === targetFd && opts?.bigint) {
        targetFstatCalls++
        // Call 1 = pre-write fstatSync (succeeds); call 2 = post-write fstatSync (EIO!);
        // call 3 = catch partialStat fstatSync on the same writer fd (also EIO so pre-write initialDevIno fallback is exercised!).
        if (targetFstatCalls >= 2) {
          throw Object.assign(Error('EIO: post-write fstatSync I/O error'), { code: 'EIO' })
        }
      }
      return origFstat(fd, opts)
    })
    const rmMock = t.mock.method(fs, 'rmSync', () => { rmCalls++ })

    try {
      assert.throws(() => {
        if (kind === 'outer') {
          stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'r6-13'], {
            onStaged: () => { onStagedCalls++ },
          })
        } else if (kind === 'inner-bin') {
          writeLauncherPayloadFile({
            stateDirectory: fx.state,
            content: Buffer.from('UFWL1BIN_POST_FSTAT_EIO'),
            extension: 'bin',
            onStaged: () => { onStagedCalls++ },
          })
        } else {
          writeLauncherPayloadFile({
            stateDirectory: fx.state,
            content: '{"m":"UFWL1PS","eio":true}',
            extension: 'json',
            onStaged: () => { onStagedCalls++ },
          })
        }
      }, { code: 'EIO' })
    } finally {
      rmMock.mock.restore()
      fstatMock.mock.restore()
      closeMock.mock.restore()
      openMock.mock.restore()
    }

    assert.ok(createdPath, `Expected staged path created for ${kind}`)
    assert.equal(onStagedCalls, 0, `onStaged MUST NOT fire when post-write fstatSync throws EIO (${kind})`)
    assert.equal(rmCalls, 0, `Staging error cleanup MUST NEVER call unchecked fs.rmSync (${kind})`)
    assert.equal(fs.existsSync(createdPath), false,
      `Post-write fstatSync EIO MUST clean up stranded ${kind} file via pre-write (dev, ino) + expectedSha256`)
    assert.equal(getStagedPayloadIdentity(createdPath), null)
  }

  // 2) Persistent EIO on ALL post-write fstatSync calls (including inside cleanupStagedPayloadFile):
  //    staging STILL throws EIO, retains the verified identity in pendingCleanupPayloads,
  //    and once EIO clears retryPendingStagedPayloadCleanups() deletes it cleanly!
  {
    const origOpen = fs.openSync
    const origFstat = fs.fstatSync
    let createdPath = null
    let fstatCalls = 0
    let persistentEio = true
    let onStagedCalls = 0

    const openMock = t.mock.method(fs, 'openSync', (file, flags, mode) => {
      const fd = origOpen(file, flags, mode)
      if (!createdPath && typeof file === 'string' && isStagedOuterPayloadPath(file)) {
        createdPath = file
      }
      return fd
    })
    const fstatMock = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      if (opts?.bigint) {
        fstatCalls++
        if (persistentEio && fstatCalls >= 2) {
          throw Object.assign(Error('EIO: persistent post-write fstat error'), { code: 'EIO' })
        }
      }
      return origFstat(fd, opts)
    })
    try {
      assert.throws(() => {
        stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'persistent-eio'], {
          onStaged: () => { onStagedCalls++ },
        })
      }, { code: 'EIO' })
      assert.equal(onStagedCalls, 0)
      assert.ok(createdPath && fs.existsSync(createdPath))
      assert.ok(getStagedPayloadIdentity(createdPath)?.sha256,
        'Stranded file after persistent post-write EIO must be retained for strict retry cleanup')

      persistentEio = false
      assert.deepEqual(retryPendingStagedPayloadCleanups(), { deleted: 1, missing: 0, mismatch: 0, remaining: 0 })
      assert.equal(fs.existsSync(createdPath), false)
      assert.equal(getStagedPayloadIdentity(createdPath), null)
    } finally {
      fstatMock.mock.restore()
      openMock.mock.restore()
    }
  }

  // 3) Pre-write fstatSync throws persistent EIO on the newly created 0-byte file:
  //    throws EIO, never fires onStaged, closes fd cleanly, ZERO unchecked rmSync/unlinkSync!
  {
    const origOpen = fs.openSync
    const origClose = fs.closeSync
    const origFstat = fs.fstatSync
    let createdPath = null
    let openedFd = null
    let closedTargetFd = false
    let rmCalls = 0
    let unlinkCalls = 0
    let onStagedCalls = 0

    const openMock = t.mock.method(fs, 'openSync', (file, flags, mode) => {
      const fd = origOpen(file, flags, mode)
      if (!createdPath && typeof file === 'string' && isStagedOuterPayloadPath(file)) {
        createdPath = file
        openedFd = fd
      }
      return fd
    })
    const closeMock = t.mock.method(fs, 'closeSync', fd => {
      if (fd === openedFd) closedTargetFd = true
      return origClose(fd)
    })
    const fstatMock = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      if (opts?.bigint) {
        throw Object.assign(Error('EIO: pre-write fstat error'), { code: 'EIO' })
      }
      return origFstat(fd, opts)
    })
    const rmMock = t.mock.method(fs, 'rmSync', () => { rmCalls++ })
    const unlinkMock = t.mock.method(fs, 'unlinkSync', () => { unlinkCalls++ })
    try {
      assert.throws(() => {
        stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'pre-eio'], {
          onStaged: () => { onStagedCalls++ },
        })
      }, { code: 'EIO' })
    } finally {
      unlinkMock.mock.restore()
      rmMock.mock.restore()
      fstatMock.mock.restore()
      closeMock.mock.restore()
      openMock.mock.restore()
    }
    assert.equal(closedTargetFd, true, 'fd MUST be closed cleanly on pre-write fstatSync EIO')
    assert.equal(onStagedCalls, 0)
    assert.equal(rmCalls, 0, 'Pre-write fstatSync EIO without identity must NEVER call rmSync')
    assert.equal(unlinkCalls, 0, 'Pre-write fstatSync EIO without identity must NEVER call unchecked unlinkSync')
    assert.equal(getStagedPayloadIdentity(createdPath), null)
    assert.equal(fs.lstatSync(createdPath).size, 0, 'File must remain 0 bytes because EIO stopped before writing')
    fs.rmSync(createdPath, { force: true })
  }

  // 4) Static guard: writeExclusiveStagedPayloadFile never swallows post-write fstatSync errors
  //    or returns without recording a valid non-null identity.
  const src = windowsSource()
  const stagingBlock = src.slice(
    src.indexOf('function writeExclusiveStagedPayloadFile('),
    src.indexOf('export function cleanupStagedPayloadFile('),
  )
  assert.doesNotMatch(stagingBlock, /catch\s*\{\s*st\s*=\s*null\s*\}/s)
  assert.match(stagingBlock, /const preStat = fs\.fstatSync\(fd,\s*\{ bigint: true \}\)/)
  assert.match(stagingBlock, /const st = fs\.fstatSync\(fd,\s*\{ bigint: true \}\)/)
  assert.match(stagingBlock, /if \(!identity\)\s*\{\s*throw Object\.assign\(/s)
})

// ---------------------------------------------------------------------------
// [DSH R9 #18 (P2)] Enforce 16 MiB payload size cap BEFORE openSync / writing!
// ---------------------------------------------------------------------------
test('[DSH R9 #18] Windows staging enforces 16 MiB MAX_STAGED_PAYLOAD_BYTES cap BEFORE openSync with ZERO files written to disk', t => {
  const fx = tempFixture(t)
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  assert.equal(MAX_STAGED_PAYLOAD_BYTES, 16 * 1024 * 1024)

  const oversizedLen = MAX_STAGED_PAYLOAD_BYTES + 1 // 16,777,217 bytes
  const oversizedBuf = Buffer.alloc(oversizedLen, 0x41)
  const oversizedStr = 'A'.repeat(oversizedLen)

  let openCalls = 0
  const origOpen = fs.openSync
  const openMock = t.mock.method(fs, 'openSync', (...args) => {
    openCalls++
    return origOpen(...args)
  })
  try {
    assert.throws(
      () => writeLauncherPayloadFile({ stateDirectory: fx.state, content: oversizedBuf, extension: 'bin' }),
      { code: 'EFBIG' },
    )
    assert.throws(
      () => writeLauncherPayloadFile({ stateDirectory: fx.state, content: oversizedStr, extension: 'json' }),
      { code: 'EFBIG' },
    )
    assert.throws(
      () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', oversizedStr]),
      { code: 'EFBIG' },
    )
  } finally {
    openMock.mock.restore()
  }

  assert.equal(openCalls, 0, 'Oversized >16 MiB payloads MUST fail BEFORE openSync')
  assert.equal(fs.existsSync(fx.cacheDir), false, 'Oversized >16 MiB payloads MUST write ZERO files/dirs to disk')

  // Exact 16 MiB boundary succeeds cleanly and cleans up strictly by identity.
  const exactBuf = Buffer.alloc(MAX_STAGED_PAYLOAD_BYTES, 0x42)
  let exactIdentity = null
  const exactFile = writeLauncherPayloadFile({
    stateDirectory: fx.state,
    content: exactBuf,
    extension: 'bin',
    onStaged: (_f, id) => { exactIdentity = id },
  })
  assert.ok(exactIdentity && exactIdentity.size === BigInt(MAX_STAGED_PAYLOAD_BYTES))
  assert.deepEqual(cleanupStagedPayloadFile(exactFile, exactIdentity, { kind: 'inner' }), { status: 'deleted', removed: true })
  assert.equal(fs.existsSync(exactFile), false)
})

// ---------------------------------------------------------------------------
// [Pi R6 #14 (P2)] Transient outer-payload cleanup EBUSY MUST NOT be lost when
// the sandbox backend is discarded after a single close()!
// ---------------------------------------------------------------------------
test('[Pi R6 #14] backend.close() EBUSY retains outer payload in shared pendingCleanupPayloads across backend discard, drains on retryPendingStagedPayloadCleanups() or next launch, and preserves SHA-256-mismatched replacements', async t => {
  const fx = tempFixture(t)

  // 1) Exact Pi R6 #14 repro: EBUSY during backend1.close(), backend1 discarded,
  //    retryPendingStagedPayloadCleanups() cleans up stranded outer payload!
  {
    let backend1 = await resolveSandbox(fx.winPolicy, {
      probe: candidate => {
        if (candidate !== 'mxc-processcontainer') throw Error('skip')
      },
    })
    const vec1 = backend1.wrap(['cmd.exe', '/d', '/c', 'echo', 'r6-14-discard'], fx.winPolicy)
    const strandedOuter = vec1[3]
    const expectedIdentity = getStagedPayloadIdentity(strandedOuter)
    assert.ok(isStagedOuterPayloadPath(strandedOuter))
    assert.ok(expectedIdentity?.sha256)

    const origUnlink = fs.unlinkSync
    let ebusyActive = true
    let unlinkAttempts = 0
    const ebusyMock = t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(strandedOuter)) {
        unlinkAttempts++
        if (ebusyActive) {
          throw Object.assign(Error('EBUSY: resource busy or locked'), { code: 'EBUSY' })
        }
      }
      return origUnlink(target)
    })
    try {
      backend1.close()
      // Discard backend1 completely (as tools-adapter.mjs calls close() once)!
      backend1 = null

      assert.equal(unlinkAttempts, 1)
      assert.equal(fs.existsSync(strandedOuter), true)
      assert.deepEqual(getStagedPayloadIdentity(strandedOuter), expectedIdentity)

      // Still busy -> shared retry reports remaining: 1!
      assert.deepEqual(retryPendingStagedPayloadCleanups(), { deleted: 0, missing: 0, mismatch: 0, remaining: 1 })
      assert.equal(unlinkAttempts, 2)
      assert.equal(fs.existsSync(strandedOuter), true)

      // EBUSY clears -> shared retry cleans up the stranded outer payload from discarded backend1!
      ebusyActive = false
      assert.deepEqual(retryPendingStagedPayloadCleanups(), { deleted: 1, missing: 0, mismatch: 0, remaining: 0 })
      assert.equal(unlinkAttempts, 3)
      assert.equal(fs.existsSync(strandedOuter), false)
      assert.equal(getStagedPayloadIdentity(strandedOuter), null)
    } finally {
      ebusyMock.mock.restore()
    }
  }

  // 2) Next launch on a brand-new backend2 automatically flushes backend1's stranded outer payload!
  {
    let backend1 = await resolveSandbox(fx.winPolicy, {
      probe: candidate => {
        if (candidate !== 'mxc-processcontainer') throw Error('skip')
      },
    })
    const strandedOuter = backend1.wrap(['cmd.exe', '/c', 'echo', 'launch-1'], fx.winPolicy)[3]
    const origUnlink = fs.unlinkSync
    const blockOnce = t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(strandedOuter)) {
        throw Object.assign(Error('EBUSY: locked on first close'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      backend1.close()
      backend1 = null
      assert.equal(fs.existsSync(strandedOuter), true)
    } finally {
      blockOnce.mock.restore()
    }

    const backend2 = await resolveSandbox(fx.winPolicy, {
      probe: candidate => {
        if (candidate !== 'mxc-processcontainer') throw Error('skip')
      },
    })
    const vec2 = backend2.wrap(['cmd.exe', '/c', 'echo', 'launch-2'], fx.winPolicy)
    const secondOuter = vec2[3]
    assert.equal(fs.existsSync(strandedOuter), false,
      'Next launch on a fresh backend MUST flush stranded outer payload left by discarded backend')
    assert.equal(getStagedPayloadIdentity(strandedOuter), null)
    assert.equal(fs.existsSync(secondOuter), true)
    backend2.close()
    assert.equal(fs.existsSync(secondOuter), false)
    assert.deepEqual(retryPendingStagedPayloadCleanups(), { deleted: 0, missing: 0, mismatch: 0, remaining: 0 })
  }

  // 3) Replacement file (exact same size + recycled inode) at discarded backend's
  //    stranded outer payload path MUST be PRESERVED by retryPendingStagedPayloadCleanups()!
  {
    let backend = await resolveSandbox(fx.winPolicy, {
      probe: candidate => {
        if (candidate !== 'mxc-processcontainer') throw Error('skip')
      },
    })
    const strandedOuter = backend.wrap(['cmd.exe', '/c', 'echo', 'swap-after-discard'], fx.winPolicy)[3]
    const origStat = fs.lstatSync(strandedOuter, { bigint: true })
    const replacementText = 'Q'.repeat(Number(origStat.size))

    const origUnlink = fs.unlinkSync
    const origLstat = fs.lstatSync
    const origFstat = fs.fstatSync
    const blockMock = t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(strandedOuter)) {
        throw Object.assign(Error('EBUSY: busy'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      backend.close()
      backend = null
    } finally {
      blockMock.mock.restore()
    }

    fs.rmSync(strandedOuter, { force: true })
    fs.writeFileSync(strandedOuter, replacementText, { mode: 0o600 })
    const newIno = origLstat(strandedOuter, { bigint: true }).ino
    const patchStat = st => new Proxy(st, {
      get(target, prop, receiver) {
        if (prop === 'dev') return typeof target.dev === 'bigint' ? origStat.dev : Number(origStat.dev)
        if (prop === 'ino') return typeof target.ino === 'bigint' ? origStat.ino : Number(origStat.ino)
        const val = Reflect.get(target, prop, receiver)
        return typeof val === 'function' ? val.bind(target) : val
      },
    })
    const lstatMock = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const st = origLstat(p, opts)
      if (st && path.resolve(String(p)) === path.resolve(strandedOuter)) return patchStat(st)
      return st
    })
    const fstatMock = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      const st = origFstat(fd, opts)
      const ino = typeof st.ino === 'bigint' ? st.ino : BigInt(st.ino)
      if (ino === newIno) return patchStat(st)
      return st
    })
    try {
      assert.deepEqual(retryPendingStagedPayloadCleanups(), { deleted: 0, missing: 0, mismatch: 1, remaining: 0 })
    } finally {
      fstatMock.mock.restore()
      lstatMock.mock.restore()
    }
    assert.equal(fs.readFileSync(strandedOuter, 'utf8'), replacementText,
      'Shared pending cleanup MUST preserve SHA-256-mismatched replacement even under inode reuse')
    assert.equal(getStagedPayloadIdentity(strandedOuter), null)
    fs.rmSync(strandedOuter, { force: true })
  }

  // 4) Retrying backend.close() on the SAME backend after EBUSY clears deletes the file
  //    AND clears the shared pendingCleanupPayloads queue cleanly!
  {
    const backend = await resolveSandbox(fx.winPolicy, {
      probe: candidate => {
        if (candidate !== 'mxc-processcontainer') throw Error('skip')
      },
    })
    const staged = backend.wrap(['cmd.exe', '/c', 'echo', 'same-backend-retry'], fx.winPolicy)[3]
    const origUnlink = fs.unlinkSync
    let failOnce = true
    const mock = t.mock.method(fs, 'unlinkSync', target => {
      if (failOnce && path.resolve(String(target)) === path.resolve(staged)) {
        failOnce = false
        throw Object.assign(Error('EBUSY: transient'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      backend.close()
      assert.equal(fs.existsSync(staged), true)
      backend.close()
      assert.equal(fs.existsSync(staged), false)
      assert.deepEqual(retryPendingStagedPayloadCleanups(), { deleted: 0, missing: 0, mismatch: 0, remaining: 0 })
    } finally {
      mock.mock.restore()
    }
  }

  // 5) Direct validation on retainPendingStagedPayloadCleanup + structural wiring in sandbox.mjs
  //    for BOTH verifyLaunch() finally AND backend.close().
  {
    const nonStaged = path.join(fx.workspace, 'notes.txt')
    fs.writeFileSync(nonStaged, 'keep')
    const st = fs.lstatSync(nonStaged, { bigint: true })
    const fakeId = { dev: st.dev, ino: st.ino, size: st.size, sha256: sha256Hex('keep') }
    assert.equal(retainPendingStagedPayloadCleanup(nonStaged, fakeId, 'outer'), false)
    assert.equal(retainPendingStagedPayloadCleanup(path.join(fx.cacheDir, 'outer-payload-11111111-2222-4333-8444-555555555555.json'), null, 'outer'), false)
    assert.deepEqual(retryPendingStagedPayloadCleanups(), { deleted: 0, missing: 0, mismatch: 0, remaining: 0 })
    assert.equal(fs.readFileSync(nonStaged, 'utf8'), 'keep')

    const sbSrc = sandboxSource()
    const verifyBody = sbSrc.slice(sbSrc.indexOf('function verifyLaunch('), sbSrc.indexOf('async function hostBackend('))
    assert.match(verifyBody, /if \(outcome\.status === 'retry'\) retainPendingStagedPayloadCleanup\(stagedOuter\.file,\s*stagedOuter\.identity,\s*'outer'\)/)

    const resolveBody = sbSrc.slice(sbSrc.indexOf('export async function resolveSandbox('))
    const closeBody = resolveBody.slice(resolveBody.indexOf('close() {'))
    assert.match(closeBody, /else if \(outcome\.status === 'retry'\)\s*\{[\s\S]*?retainPendingStagedPayloadCleanup\(staged,\s*identity,\s*'outer'\)/)
  }
})

// ---------------------------------------------------------------------------
// [OC R7 #11 (P2)] probe.mjs MUST NOT scan argv for '--payload-file' or delete
// staged outer payloads by bare pathname; cleanup is owned strictly by the
// enclosing identity-bound onStagedOuterPayload + cleanupStagedOuterPayloadPath.
// ---------------------------------------------------------------------------
test('[OC R7 #11] probe.mjs never deletes staged payloads inferred from argv while resolveSandbox probe cleans up strictly via onStagedOuterPayload', async t => {
  const fx = tempFixture(t)

  // 1) Static guard on probe.mjs: zero '--payload-file' scanning and zero isStagedOuterPayloadPath deletion!
  const pSrc = probeSource()
  assert.doesNotMatch(pSrc, /--payload-file/)
  assert.doesNotMatch(pSrc, /isStagedOuterPayloadPath/)
  assert.doesNotMatch(pSrc, /fs\.rmSync\(vector\[3\]/)

  // 2) Live proof: an unrelated job's outer-payload-*.json referenced in a
  //    probed 4-element ['...', '...', '--payload-file', otherPayload] vector
  //    MUST survive probeConfinement intact!
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  const otherJobOuter = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'other-job'])
  const otherJobContent = fs.readFileSync(otherJobOuter, 'utf8')
  const otherJobIdentity = getStagedPayloadIdentity(otherJobOuter)
  await assert.rejects(
    probeConfinement(fx.winPolicy, () => [path.join(fx.base, 'nonexistent-bin'), 'helper.mjs', '--payload-file', otherJobOuter]),
  )
  assert.equal(fs.readFileSync(otherJobOuter, 'utf8'), otherJobContent,
    'probeConfinement MUST NEVER delete another job staged outer payload referenced in argv')
  assert.deepEqual(cleanupStagedOuterPayloadPath(otherJobOuter, otherJobIdentity), { status: 'deleted', removed: true })
  assert.equal(fs.existsSync(otherJobOuter), false)

  // 3) Static proof: resolveSandbox's default probe wires onStagedOuterPayload
  //    around probeConfinement and cleans up strictly via cleanupStagedOuterPayloadPath.
  const sbSrc = sandboxSource()
  const defaultProbeBlock = sbSrc.slice(
    sbSrc.indexOf('export async function resolveSandbox('),
    sbSrc.indexOf('const probes = []'),
  )
  assert.match(defaultProbeBlock, /onStagedOuterPayload:\s*\(file,\s*identity\) => \{\s*probeStagedOuter = \{ file,\s*identity \}\s*\}/s)
  assert.match(defaultProbeBlock, /cleanupStagedOuterPayloadPath\(probeStagedOuter\.file,\s*probeStagedOuter\.identity\)/)
  assert.match(defaultProbeBlock, /if \(outcome\.status === 'retry'\) retainPendingStagedPayloadCleanup\(probeStagedOuter\.file,\s*probeStagedOuter\.identity,\s*'outer'\)/)
})

// ---------------------------------------------------------------------------
// [OC R7 #14 (P2)] cleanupStagedPayloadFile MUST automatically forget the
// staged identity from BOTH stagedPayloadIdentities AND pendingCleanupPayloads
// on EVERY non-'retry' outcome ('deleted', 'missing', 'mismatch') so long-lived
// processes never leak identity entries!
// ---------------------------------------------------------------------------
test('[OC R7 #14] cleanupStagedPayloadFile forgets identity from stagedPayloadIdentities and pendingCleanupPayloads on deleted, missing, and mismatch while preserving on retry', t => {
  const fx = tempFixture(t)
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)

  // 1) 'deleted': identity forgotten from both maps immediately after verified unlink.
  {
    const file = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'oc-r7-14-deleted'])
    const id = getStagedPayloadIdentity(file)
    assert.ok(id?.sha256)
    assert.equal(retainPendingStagedPayloadCleanup(file, id, 'outer'), true)
    assert.deepEqual(cleanupStagedPayloadFile(file, id, { kind: 'outer' }), { status: 'deleted', removed: true })
    assert.equal(getStagedPayloadIdentity(file), null, 'deleted outcome must forget stagedPayloadIdentities entry')
    assert.deepEqual(retryPendingStagedPayloadCleanups(), { deleted: 0, missing: 0, mismatch: 0, remaining: 0 })
  }

  // 2) 'missing': identity forgotten from both maps when file was already removed.
  {
    const file = writeLauncherPayloadFile({ stateDirectory: fx.state, content: Buffer.from('UFWL1BIN_MISSING'), extension: 'bin' })
    const id = getStagedPayloadIdentity(file)
    assert.ok(id?.sha256)
    assert.equal(retainPendingStagedPayloadCleanup(file, id, 'inner'), true)
    fs.unlinkSync(file)
    assert.deepEqual(cleanupStagedPayloadFile(file, id, { kind: 'inner' }), { status: 'missing', removed: false })
    assert.equal(getStagedPayloadIdentity(file), null, 'missing outcome must forget stagedPayloadIdentities entry')
    assert.deepEqual(retryPendingStagedPayloadCleanups(), { deleted: 0, missing: 0, mismatch: 0, remaining: 0 })
  }

  // 3) 'mismatch': identity forgotten from both maps while preserving replacement file.
  {
    const file = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'oc-r7-14-mismatch'])
    const id = getStagedPayloadIdentity(file)
    assert.ok(id?.sha256)
    assert.equal(retainPendingStagedPayloadCleanup(file, id, 'outer'), true)
    fs.writeFileSync(file, 'DIFFERENT_CONTENT', { mode: 0o600 })
    assert.deepEqual(cleanupStagedPayloadFile(file, id, { kind: 'outer' }), { status: 'mismatch', removed: false })
    assert.equal(getStagedPayloadIdentity(file), null, 'mismatch outcome must forget stagedPayloadIdentities entry')
    assert.deepEqual(retryPendingStagedPayloadCleanups(), { deleted: 0, missing: 0, mismatch: 0, remaining: 0 })
    assert.equal(fs.readFileSync(file, 'utf8'), 'DIFFERENT_CONTENT')
    fs.rmSync(file, { force: true })
  }

  // 4) 'retry': identity MUST stay retained while EBUSY persists, then forgotten once cleaned.
  {
    const file = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'oc-r7-14-retry'])
    const id = getStagedPayloadIdentity(file)
    const origUnlink = fs.unlinkSync
    const blockOnce = t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(file)) {
        throw Object.assign(Error('EBUSY: transient'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      const outcome = cleanupStagedPayloadFile(file, id, { kind: 'outer' })
      assert.equal(outcome.status, 'retry')
      assert.deepEqual(getStagedPayloadIdentity(file), id, 'retry outcome must preserve stagedPayloadIdentities entry')
    } finally {
      blockOnce.mock.restore()
    }
    assert.deepEqual(cleanupStagedPayloadFile(file, id, { kind: 'outer' }), { status: 'deleted', removed: true })
    assert.equal(getStagedPayloadIdentity(file), null)
  }
})
