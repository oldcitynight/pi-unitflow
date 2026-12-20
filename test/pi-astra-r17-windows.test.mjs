// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  cleanupStagedPayloadFile,
  findDotNetCompiler,
  isStagedCancelSignalPath,
  isValidCancelNonce,
  isWindowsCancelSignalPresent,
  resolveWindowsPackageShim,
  stageWindowsCancelSignal,
} from '../platform/native/windows.mjs'

const ROOT = path.resolve(import.meta.dirname, '..')
const CS_PATH = path.join(ROOT, 'platform', 'native', 'WindowsLauncher.cs')

function csSource() {
  return fs.readFileSync(CS_PATH, 'utf8')
}

const LOW_OICI = 'S:(ML;OICI;NW;;;LW)'
const LOW_NO_INHERIT = 'S:(ML;;NW;;;LW)'
const LOW_OI_ONLY = 'S:(ML;OI;NW;;;LW)'
const LOW_CI_ONLY = 'S:(ML;CI;NW;;;LW)'
const MEDIUM = 'S:(ML;;NW;;;ME)'
const HIGH = 'S:(ML;;NW;;;HI)'
const UNTRUSTED = 'S:(ML;;NW;;;S-1-16-0)'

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

function createWorkspaceLabelSim(initialLabel) {
  const ws = { fid: '305419896:0:77', label: initialLabel }
  const sharedState = new Map() // fid -> { originalLabelSddl, appliedLowLabel, holders: Set<id> }
  const journals = new Map() // id -> { id, restoreLabel, originalLabel }
  const setSecurityInfoCalls = []
  let fault = null // 'shared_state_delete' | 'journal_delete'

  function acquirePathState(id, setLabel) {
    let st = sharedState.get(ws.fid)
    if (!st) {
      st = {
        originalLabelSddl: ws.label,
        appliedLowLabel: false,
        holders: new Set(),
      }
      sharedState.set(ws.fid, st)
    } else if (setLabel && !st.appliedLowLabel) {
      st.originalLabelSddl = ws.label
    }
    st.holders.add(id)
    if (setLabel && !isLauncherAppliedLowIntegrityLabelSddl(st.originalLabelSddl)) {
      st.appliedLowLabel = true
    }
    return {
      originalLabelSddl: st.originalLabelSddl,
      appliedLowLabel: st.appliedLowLabel,
    }
  }

  function provision(id, { setLabel = true, omitSharedState = false, forceLegacyJournal = false } = {}) {
    const acquired = omitSharedState
      ? {
          originalLabelSddl: ws.label,
          appliedLowLabel: setLabel && !isLauncherAppliedLowIntegrityLabelSddl(ws.label),
        }
      : acquirePathState(id, setLabel)
    const restoreLabel = forceLegacyJournal ? setLabel : setLabel && acquired.appliedLowLabel
    const originalLabel = restoreLabel ? acquired.originalLabelSddl : ''
    journals.set(id, { id, restoreLabel, originalLabel })
    if (setLabel) {
      // Mirrors SetLowIntegrityLabel: CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE, NW, LW
      ws.label = LOW_OICI
    }
    return acquired
  }

  function applyMandatoryLabelToPinnedHandle(originalSddl) {
    if (isLauncherAppliedLowIntegrityLabelSddl(originalSddl)) {
      return
    }
    const liveLabelSddl = ws.label
    if (!isLauncherAppliedLowIntegrityLabelSddl(liveLabelSddl)) {
      return
    }
    ws.label = originalSddl
    setSecurityInfoCalls.push({ from: liveLabelSddl, to: originalSddl })
  }

  function releasePathState(id, legacyRestoreLabel, legacyOriginalLabel) {
    const st = sharedState.get(ws.fid)
    if (!st) {
      if (legacyRestoreLabel) {
        applyMandatoryLabelToPinnedHandle(legacyOriginalLabel)
      }
      return
    }
    st.holders.delete(id)
    if (st.holders.size === 0) {
      if (st.appliedLowLabel) {
        applyMandatoryLabelToPinnedHandle(st.originalLabelSddl)
      }
      if (fault === 'shared_state_delete') {
        throw new Error('SHARED_STATE_DELETE_FAILED')
      }
      sharedState.delete(ws.fid)
    }
  }

  function undoAndDeleteJournal(id) {
    const j = journals.get(id)
    assert.ok(j, `Missing journal for ${id}`)
    releasePathState(id, j.restoreLabel, j.originalLabel)
    if (fault === 'journal_delete') {
      throw new Error('JOURNAL_DELETE_FAILED')
    }
    journals.delete(id)
  }

  return {
    ws,
    sharedState,
    journals,
    setSecurityInfoCalls,
    setFault(f) { fault = f },
    provision,
    undoAndDeleteJournal,
  }
}

// ---------------------------------------------------------------------------
// 1. [Pi R17 #4 & #5 (P2)] Static & classifier verification:
//    IsLauncherAppliedLowIntegrityLabelSddl strictly requires explicit OICI or
//    CIOI flags (rejecting empty flags, OI-only, CI-only, NP, IO, ID-only), and
//    ApplyMandatoryLabelToPinnedHandle / AcquirePathState / MergeVerifiedLabelMetadata /
//    SweepOrphanSharedStates compare against IsLauncherAppliedLowIntegrityLabelSddl
//    rather than the flag-agnostic IsLowIntegrityLabelSddl.
// ---------------------------------------------------------------------------
test('[Pi R17 #4 & #5] IsLauncherAppliedLowIntegrityLabelSddl strictly requires explicit OICI/CIOI flags and all label lifecycle gates use it', () => {
  const cs = csSource()

  // 1) SetLowIntegrityLabel explicitly applies BOTH CI and OI flags (OICI).
  const setLowBlock = cs.slice(
    cs.indexOf('static void SetLowIntegrityLabel('),
    cs.indexOf('static bool IsValidMandatoryLabelSddl('),
  )
  assert.ok(setLowBlock.length > 0)
  assert.match(
    setLowBlock,
    /AddMandatoryAce\(aclPtr,\s*ACL_REVISION,\s*CONTAINER_INHERIT_ACE \| OBJECT_INHERIT_ACE,\s*SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,\s*sidPtr\)/,
    'SetLowIntegrityLabel must apply CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE (OICI)',
  )

  // 2) IsLauncherAppliedLowIntegrityLabelSddl strictly requires OICI or CIOI ONLY.
  const matcherBlock = cs.slice(
    cs.indexOf('static bool IsLauncherAppliedLowIntegrityLabelSddl('),
    cs.indexOf('static void ApplyMandatoryLabelToPinnedHandle('),
  )
  assert.ok(matcherBlock.length > 0)
  assert.match(
    matcherBlock,
    /bool flagsOk = flags == "OICI" \|\| flags == "CIOI";/,
    'IsLauncherAppliedLowIntegrityLabelSddl MUST strictly accept ONLY OICI or CIOI flags',
  )
  assert.doesNotMatch(
    matcherBlock,
    /flags\.Length == 0/,
    'IsLauncherAppliedLowIntegrityLabelSddl MUST NOT accept empty ACE flags',
  )
  assert.match(matcherBlock, /bool rightsOk = rights == "NW" \|\| rights == "0X1";/)
  assert.match(matcherBlock, /bool trusteeOk = trustee == "LW" \|\| trustee == "S-1-16-4096";/)
  assert.match(matcherBlock, /return explicitMatches == 1;/)

  // 3) ApplyMandatoryLabelToPinnedHandle compares originalSddl AND liveLabelSddl
  //    via IsLauncherAppliedLowIntegrityLabelSddl strictly BEFORE SetSecurityInfo.
  const applyBlock = cs.slice(
    cs.indexOf('static void ApplyMandatoryLabelToPinnedHandle('),
    cs.indexOf('static readonly string VolumeGuidPathPrefix'),
  )
  assert.ok(applyBlock.length > 0)
  assert.doesNotMatch(
    applyBlock,
    /IsLowIntegrityLabelSddl\(/,
    'ApplyMandatoryLabelToPinnedHandle MUST NOT use flag-agnostic IsLowIntegrityLabelSddl',
  )
  const origCheckIdx = applyBlock.indexOf('if (IsLauncherAppliedLowIntegrityLabelSddl(originalSddl))')
  const readLiveIdx = applyBlock.indexOf('string liveLabelSddl = ReadMandatoryLabelSddlFromPinnedHandle(handle);')
  const liveCheckIdx = applyBlock.indexOf('if (!IsLauncherAppliedLowIntegrityLabelSddl(liveLabelSddl))')
  const setSecIdx = applyBlock.indexOf('SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION')
  assert.ok(
    origCheckIdx > 0 && readLiveIdx > origCheckIdx && liveCheckIdx > readLiveIdx && setSecIdx > liveCheckIdx,
    'ApplyMandatoryLabelToPinnedHandle MUST guard both originalSddl and liveLabelSddl with IsLauncherAppliedLowIntegrityLabelSddl BEFORE SetSecurityInfo',
  )

  // 4) AcquirePathState & Provision guard AppliedLowLabel / RestoreLabel via
  //    !IsLauncherAppliedLowIntegrityLabelSddl(state.OriginalLabelSddl).
  const acquireBlock = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState(string primaryDir, string fallbackUserDir, string workspace, string profile, bool setLabel, string sandboxSid)'),
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
  )
  assert.ok(acquireBlock.length > 0)
  assert.match(
    acquireBlock,
    /if \(setLabel && !IsLauncherAppliedLowIntegrityLabelSddl\(state\.OriginalLabelSddl\)\)\s*\{\s*state\.AppliedLowLabel = true;\s*\}/s,
    'AcquirePathState MUST set AppliedLowLabel strictly when setLabel && !IsLauncherAppliedLowIntegrityLabelSddl(state.OriginalLabelSddl)',
  )

  const provisionBlock = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.ok(provisionBlock.length > 0)
  assert.match(
    provisionBlock,
    /bool restoreLabel = setLabel && sharedState\.AppliedLowLabel;\s*string originalLabel = restoreLabel \? sharedState\.OriginalLabelSddl : "";/s,
    'Provision MUST record journal RestoreLabel/OriginalLabel strictly when setLabel && sharedState.AppliedLowLabel',
  )

  // 5) MergeVerifiedLabelMetadata & SweepOrphanSharedStates also prefer
  //    non-launcher-applied originals (including S:(ML;;NW;;;LW)) over S:(ML;OICI;NW;;;LW).
  const mergeBlock = cs.slice(
    cs.indexOf('static void MergeVerifiedLabelMetadata('),
    cs.indexOf('static SharedPathState TryLoadMatchingLegacyState('),
  )
  assert.match(
    mergeBlock,
    /IsLauncherAppliedLowIntegrityLabelSddl\(effectiveOriginalLabel\) &&\s*!IsLauncherAppliedLowIntegrityLabelSddl\(candidate\.OriginalLabelSddl\)/s,
    'MergeVerifiedLabelMetadata MUST use IsLauncherAppliedLowIntegrityLabelSddl so original S:(ML;;NW;;;LW) overrides lowered S:(ML;OICI;NW;;;LW)',
  )
  const sweepBlock = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(
    sweepBlock,
    /IsLauncherAppliedLowIntegrityLabelSddl\(livePeerState\.OriginalLabelSddl\) && !IsLauncherAppliedLowIntegrityLabelSddl\(effectiveOriginalLabel\)/,
    'SweepOrphanSharedStates MUST use IsLauncherAppliedLowIntegrityLabelSddl when syncing peer OriginalLabelSddl',
  )

  // 6) Exhaustive SDDL classifier truth table.
  for (const exactLauncherApplied of [
    'S:(ML;OICI;NW;;;LW)',
    'S:AI(ML;OICI;NW;;;LW)',
    'S:P(ML;OICI;NW;;;LW)',
    'S:AR(ML;OICI;NW;;;LW)',
    'S:(ML;CIOI;NW;;;LW)',
    'S:(ML;CIOI;NW;;;S-1-16-4096)',
    'S:(ML;OICI;0x1;;;LW)',
    'S:(ML;OICI;0X1;;;S-1-16-4096)',
    'S:(ML;oici;nw;;;lw)',
    'S:(ML;OICI;NW;;;LW)(ML;OICIID;NW;;;ME)',
  ]) {
    assert.equal(
      isLauncherAppliedLowIntegrityLabelSddl(exactLauncherApplied),
      true,
      `Expected ${exactLauncherApplied} to match exact launcher-applied OICI/CIOI Low`,
    )
  }

  for (const rejected of [
    '',
    'S:',
    'S:P',
    // Empty / missing inheritance flags — MUST be rejected (Pi R17 #4 & #5)!
    'S:(ML;;NW;;;LW)',
    'S:(ML;;NW;;;S-1-16-4096)',
    'S:P(ML;;NW;;;LW)',
    'S:AI(ML;;NW;;;LW)',
    // Partial or extra inheritance flags — MUST be rejected!
    'S:(ML;OI;NW;;;LW)',
    'S:(ML;CI;NW;;;LW)',
    'S:(ML;NP;NW;;;LW)',
    'S:(ML;IO;NW;;;LW)',
    'S:(ML;OICINP;NW;;;LW)',
    'S:(ML;OICIIO;NW;;;LW)',
    // Inherited-only ACEs (no explicit ACE) — MUST be rejected!
    'S:(ML;OICIID;NW;;;LW)',
    'S:(ML;ID;NW;;;LW)',
    'S:(ML;OIID;NW;;;LW)',
    'S:(ML;CIID;NW;;;LW)',
    // Different integrity levels — MUST be rejected!
    'S:(ML;;NW;;;ME)',
    'S:(ML;OICI;NW;;;ME)',
    'S:(ML;;NW;;;HI)',
    'S:(ML;OICI;NW;;;HI)',
    'S:(ML;;NW;;;SI)',
    'S:(ML;;NW;;;S-1-16-0)',
    'S:(ML;OICI;NW;;;S-1-16-0)',
    // Different mandatory label rights — MUST be rejected!
    'S:(ML;OICI;NR;;;LW)',
    'S:(ML;OICI;NX;;;LW)',
    'S:(ML;OICI;NWNR;;;LW)',
    // Duplicate explicit ACEs, GUIDs, or non-ML ACEs — MUST be rejected!
    'S:(ML;OICI;NW;;;LW)(ML;;NW;;;LW)',
    'S:(ML;OICI;NW;;;LW)(ML;OICI;NW;;;LW)',
    'S:(ML;OICI;NW;obj;;LW)',
    'S:(ML;OICI;NW;;inh;LW)',
    'S:(A;OICI;FA;;;WD)',
  ]) {
    assert.equal(
      isLauncherAppliedLowIntegrityLabelSddl(rejected),
      false,
      `Expected ${rejected} to be REJECTED by IsLauncherAppliedLowIntegrityLabelSddl`,
    )
  }
})

// ---------------------------------------------------------------------------
// 2. [Pi R17 #4 (P2)] Regression test: Workspace originally carrying non-
//    inheritable Low Integrity S:(ML;;NW;;;LW) (or OI-only / CI-only / NP /
//    NWNR / inherited-only Low) MUST be restored back verbatim after
//    provisioning applies S:(ML;OICI;NW;;;LW), while an originally exact
//    S:(ML;OICI;NW;;;LW) workspace requires zero restoration!
// ---------------------------------------------------------------------------
test('[Pi R17 #4] Originally non-inheritable S:(ML;;NW;;;LW) workspace is restored verbatim after OICI lowering while originally OICI Low skips restore', () => {
  // 4A: Primary Pi R17 #4 scenario: S:(ML;;NW;;;LW) -> S:(ML;OICI;NW;;;LW) -> restored to S:(ML;;NW;;;LW)!
  {
    const sim = createWorkspaceLabelSim(LOW_NO_INHERIT)
    const acq = sim.provision('run-non-inheritable-low')
    assert.equal(acq.appliedLowLabel, true, 'Original S:(ML;;NW;;;LW) MUST set AppliedLowLabel = true')
    assert.equal(acq.originalLabelSddl, LOW_NO_INHERIT)
    assert.equal(sim.ws.label, LOW_OICI, 'Provisioning lowers workspace to OICI Low')

    sim.undoAndDeleteJournal('run-non-inheritable-low')
    assert.equal(sim.ws.label, LOW_NO_INHERIT, 'Cleanup MUST restore exact original S:(ML;;NW;;;LW)')
    assert.deepEqual(sim.setSecurityInfoCalls, [{ from: LOW_OICI, to: LOW_NO_INHERIT }])
    assert.equal(sim.sharedState.size, 0)
    assert.equal(sim.journals.size, 0)
  }

  // 4B: All other non-OICI Low variants MUST also be restored verbatim!
  for (const originalLowVariant of [
    LOW_OI_ONLY,
    LOW_CI_ONLY,
    'S:(ML;OICINP;NW;;;LW)',
    'S:(ML;OICIIO;NW;;;LW)',
    'S:(ML;OICI;NWNR;;;LW)',
    'S:(ML;OICIID;NW;;;LW)',
    'S:P(ML;;NW;;;LW)',
  ]) {
    const sim = createWorkspaceLabelSim(originalLowVariant)
    const acq = sim.provision('run-variant')
    assert.equal(acq.appliedLowLabel, true, `Original ${originalLowVariant} MUST set AppliedLowLabel = true`)
    assert.equal(sim.ws.label, LOW_OICI)
    sim.undoAndDeleteJournal('run-variant')
    assert.equal(sim.ws.label, originalLowVariant, `Cleanup MUST restore exact ${originalLowVariant}`)
    assert.equal(sim.setSecurityInfoCalls.length, 1)
  }

  // 4C: Crash-replay idempotency after restoring S:(ML;;NW;;;LW): replay does ZERO
  //     second SetSecurityInfo calls and preserves any intervening admin change!
  {
    const sim = createWorkspaceLabelSim(LOW_NO_INHERIT)
    sim.provision('run-crash-replay')
    sim.setFault('shared_state_delete')
    assert.throws(() => sim.undoAndDeleteJournal('run-crash-replay'), /SHARED_STATE_DELETE_FAILED/)
    assert.equal(sim.ws.label, LOW_NO_INHERIT)
    assert.equal(sim.setSecurityInfoCalls.length, 1)
    assert.equal(sim.sharedState.size, 1)
    assert.equal(sim.journals.size, 1)

    // Replay with label already restored to S:(ML;;NW;;;LW) -> 0 additional SetSecurityInfo!
    sim.setFault(null)
    sim.undoAndDeleteJournal('run-crash-replay')
    assert.equal(sim.ws.label, LOW_NO_INHERIT)
    assert.equal(sim.setSecurityInfoCalls.length, 1, 'Replay MUST be strictly idempotent after restoring S:(ML;;NW;;;LW)')
    assert.equal(sim.sharedState.size, 0)
    assert.equal(sim.journals.size, 0)
  }

  // 4D: No-shared-state fallback ALSO restores original S:(ML;;NW;;;LW) verbatim!
  {
    const sim = createWorkspaceLabelSim(LOW_NO_INHERIT)
    sim.provision('run-no-shared-state', { omitSharedState: true })
    assert.equal(sim.ws.label, LOW_OICI)
    assert.equal(sim.journals.get('run-no-shared-state').restoreLabel, true)
    assert.equal(sim.journals.get('run-no-shared-state').originalLabel, LOW_NO_INHERIT)

    sim.undoAndDeleteJournal('run-no-shared-state')
    assert.equal(sim.ws.label, LOW_NO_INHERIT)
    assert.equal(sim.setSecurityInfoCalls.length, 1)
    assert.equal(sim.journals.size, 0)
  }

  // 4E: Workspace that ALREADY had exact launcher-applied OICI/CIOI Low needs ZERO
  //     restoration on both normal path and legacy force-restore journal fallback!
  for (const exactExisting of [LOW_OICI, 'S:(ML;CIOI;NW;;;S-1-16-4096)', 'S:AI(ML;OICI;NW;;;LW)']) {
    const sim = createWorkspaceLabelSim(exactExisting)
    const acq = sim.provision('run-already-oici')
    assert.equal(acq.appliedLowLabel, false, `Already-exact ${exactExisting} MUST leave AppliedLowLabel = false`)
    assert.equal(sim.journals.get('run-already-oici').restoreLabel, false)
    sim.undoAndDeleteJournal('run-already-oici')
    assert.equal(sim.setSecurityInfoCalls.length, 0)
    assert.equal(sim.sharedState.size, 0)
    assert.equal(sim.journals.size, 0)

    // Even if a pre-R17 journal had RestoreLabel=true + OriginalLabel=exactExisting:
    const legacySim = createWorkspaceLabelSim(exactExisting)
    legacySim.provision('run-legacy-oici', { omitSharedState: true, forceLegacyJournal: true })
    legacySim.undoAndDeleteJournal('run-legacy-oici')
    assert.equal(legacySim.setSecurityInfoCalls.length, 0, 'ApplyMandatoryLabelToPinnedHandle MUST still skip restoring already-OICI originalSddl')
  }

  // 4F: MergeVerifiedLabelMetadata prefers original S:(ML;;NW;;;LW) over lowered
  //     S:(ML;OICI;NW;;;LW) in BOTH merge orders!
  function mergeVerifiedLabelMetadata(records, requiredFid) {
    let anyAppliedLowLabel = false
    let effectiveOriginalLabel = ''
    let labelRestoreFileIdentity = ''
    for (const candidate of records) {
      if (!candidate || !candidate.appliedLowLabel || !candidate.fileIdentity) continue
      if (requiredFid && candidate.fileIdentity !== requiredFid) continue
      if (!anyAppliedLowLabel) {
        anyAppliedLowLabel = true
        effectiveOriginalLabel = candidate.originalLabelSddl
        labelRestoreFileIdentity = candidate.fileIdentity
      } else if (
        labelRestoreFileIdentity === candidate.fileIdentity &&
        isLauncherAppliedLowIntegrityLabelSddl(effectiveOriginalLabel) &&
        !isLauncherAppliedLowIntegrityLabelSddl(candidate.originalLabelSddl)
      ) {
        effectiveOriginalLabel = candidate.originalLabelSddl
      }
    }
    return { anyAppliedLowLabel, effectiveOriginalLabel, labelRestoreFileIdentity }
  }
  const fid = '305419896:0:77'
  const recLowered = { fileIdentity: fid, appliedLowLabel: true, originalLabelSddl: LOW_OICI }
  const recOrigNoInherit = { fileIdentity: fid, appliedLowLabel: true, originalLabelSddl: LOW_NO_INHERIT }
  assert.equal(mergeVerifiedLabelMetadata([recLowered, recOrigNoInherit], fid).effectiveOriginalLabel, LOW_NO_INHERIT)
  assert.equal(mergeVerifiedLabelMetadata([recOrigNoInherit, recLowered], fid).effectiveOriginalLabel, LOW_NO_INHERIT)
})

// ---------------------------------------------------------------------------
// 3. [Pi R17 #5 (P2)] Regression test: Admin changing live workspace label
//    from launcher-applied S:(ML;OICI;NW;;;LW) to non-inheritable S:(ML;;NW;;;LW)
//    (or OI-only, CI-only, NP, IO, ID-only, NR, Medium, High, Untrusted) MUST
//    NEVER be overwritten during cleanup or journal replay!
// ---------------------------------------------------------------------------
test('[Pi R17 #5] Cleanup NEVER overwrites intervening admin label change from S:(ML;OICI;NW;;;LW) to S:(ML;;NW;;;LW), OI-only, CI-only, or any other label', () => {
  const adminTargets = [
    LOW_NO_INHERIT,
    'S:(ML;;NW;;;S-1-16-4096)',
    LOW_OI_ONLY,
    LOW_CI_ONLY,
    'S:(ML;NP;NW;;;LW)',
    'S:(ML;IO;NW;;;LW)',
    'S:(ML;OICINP;NW;;;LW)',
    'S:(ML;OICIIO;NW;;;LW)',
    'S:(ML;OICIID;NW;;;LW)',
    'S:(ML;OICI;NWNR;;;LW)',
    MEDIUM,
    HIGH,
    UNTRUSTED,
    '',
  ]

  // 5A: Original Medium -> lowered to OICI Low -> admin changes live label -> ZERO overwrite!
  for (const adminLabel of adminTargets) {
    const sim = createWorkspaceLabelSim(MEDIUM)
    sim.provision('run-admin-change')
    assert.equal(sim.ws.label, LOW_OICI)

    // Administrator modifies the workspace label mid-run!
    sim.ws.label = adminLabel

    sim.undoAndDeleteJournal('run-admin-change')
    assert.equal(
      sim.setSecurityInfoCalls.length,
      0,
      `Cleanup MUST NOT call SetSecurityInfo when admin changed live label to "${adminLabel}"`,
    )
    assert.equal(
      sim.ws.label,
      adminLabel,
      `Admin-applied label "${adminLabel}" MUST be 100% preserved`,
    )
    assert.equal(sim.sharedState.size, 0, 'Shared state MUST still be cleanly deleted')
    assert.equal(sim.journals.size, 0, 'Journal MUST still be cleanly deleted')
  }

  // 5B: Original implicit Medium ("") -> lowered to OICI Low -> admin sets S:(ML;;NW;;;LW)
  //     -> cleanup MUST NOT clear label back to ""!
  {
    const sim = createWorkspaceLabelSim('')
    sim.provision('run-implicit-med')
    assert.equal(sim.ws.label, LOW_OICI)
    sim.ws.label = LOW_NO_INHERIT
    sim.undoAndDeleteJournal('run-implicit-med')
    assert.equal(sim.setSecurityInfoCalls.length, 0)
    assert.equal(sim.ws.label, LOW_NO_INHERIT)
    assert.equal(sim.sharedState.size, 0)
    assert.equal(sim.journals.size, 0)
  }

  // 5C: Supported no-shared-state fallback + admin sets S:(ML;;NW;;;LW) -> ZERO overwrite!
  {
    const sim = createWorkspaceLabelSim(MEDIUM)
    sim.provision('run-fallback-admin', { omitSharedState: true })
    assert.equal(sim.ws.label, LOW_OICI)
    sim.ws.label = LOW_NO_INHERIT
    sim.undoAndDeleteJournal('run-fallback-admin')
    assert.equal(sim.setSecurityInfoCalls.length, 0)
    assert.equal(sim.ws.label, LOW_NO_INHERIT)
    assert.equal(sim.journals.size, 0)
  }

  // 5D: Crash-replay after failed shared-state delete when admin sets S:(ML;;NW;;;LW)
  //     after restore -> replay MUST NOT overwrite admin's S:(ML;;NW;;;LW) with Medium!
  {
    const sim = createWorkspaceLabelSim(MEDIUM)
    sim.provision('run-replay-admin')
    sim.setFault('shared_state_delete')
    assert.throws(() => sim.undoAndDeleteJournal('run-replay-admin'), /SHARED_STATE_DELETE_FAILED/)
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.setSecurityInfoCalls.length, 1)

    // Admin intentionally sets non-inheritable Low BEFORE replay!
    sim.ws.label = LOW_NO_INHERIT

    sim.setFault(null)
    sim.undoAndDeleteJournal('run-replay-admin')
    assert.equal(sim.setSecurityInfoCalls.length, 1, 'Replay MUST NOT overwrite admin S:(ML;;NW;;;LW) with Medium!')
    assert.equal(sim.ws.label, LOW_NO_INHERIT)
    assert.equal(sim.sharedState.size, 0)
    assert.equal(sim.journals.size, 0)
  }
})

// ---------------------------------------------------------------------------
// 4. Strict C# 5.0 syntax compliance, zero forbidden APIs, and balanced
//    lexical + raw delimiters.
// ---------------------------------------------------------------------------
test('[Pi R17] WindowsLauncher.cs strictly obeys C# 5.0 syntax, zero forbidden APIs, and balanced lexical + raw delimiters', () => {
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

  // Machine-wide path mutex MUST NEVER fall back to @"Local\"!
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

test('resolveWindowsPackageShim unwraps Chocolatey shimgen & Scoop .shim safely without escaping package root', t => {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pi-win-shim-')))
  t.after(() => fs.rmSync(base, { recursive: true, force: true }))

  // 1) Chocolatey multi-version fixture: extraction MUST select the embedded target (v2)
  //    independently of fallback scan (which refuses ambiguous multi-version dirs),
  //    working across odd-byte-offset UTF-16LE AND absolute embedded paths!
  const choco = path.join(base, 'Chocolatey')
  const chocoBin = path.join(choco, 'bin')
  const chocoToolV1 = path.join(choco, 'lib', 'ripgrep', 'tools', 'ripgrep-15.0.0-x86_64-pc-windows-msvc')
  const chocoToolV2 = path.join(choco, 'lib', 'ripgrep', 'tools', 'ripgrep-16.0.0-x86_64-pc-windows-msvc')
  fs.mkdirSync(chocoBin, { recursive: true })
  fs.mkdirSync(chocoToolV1, { recursive: true })
  fs.mkdirSync(chocoToolV2, { recursive: true })
  const realRgV1 = path.join(chocoToolV1, 'rg.exe')
  const realRgV2 = path.join(chocoToolV2, 'rg.exe')
  fs.writeFileSync(realRgV1, 'MZ-real-rg-v1')
  fs.writeFileSync(realRgV2, 'MZ-real-rg-v2')

  // 1a) Odd byte offset UTF-16LE relative path -> MUST select v2 (not v1!)
  const shimRg = path.join(chocoBin, 'rg.exe')
  const oddPrefix = Buffer.from('MZ\x00\x00odd', 'latin1') // length 7 (odd!)
  assert.equal(oddPrefix.length % 2, 1)
  fs.writeFileSync(shimRg, Buffer.concat([
    oddPrefix,
    Buffer.from('..\\lib\\ripgrep\\tools\\ripgrep-16.0.0-x86_64-pc-windows-msvc\\rg.exe\0', 'utf16le'),
    Buffer.from('trailer', 'latin1'),
  ]))
  assert.equal(resolveWindowsPackageShim(shimRg), fs.realpathSync(realRgV2))

  // 1a-ii) Exact Chocolatey ShimGen v2.8 double-backslash `..\\lib\...` format -> MUST select v2
  fs.writeFileSync(shimRg, Buffer.concat([
    oddPrefix,
    Buffer.from('..\\\\lib\\ripgrep\\tools\\ripgrep-16.0.0-x86_64-pc-windows-msvc\\rg.exe\0', 'utf16le'),
    Buffer.from('trailer', 'latin1'),
  ]))
  assert.equal(resolveWindowsPackageShim(shimRg), fs.realpathSync(realRgV2))

  // 1a-iii) Bare `lib\...` target string without `..\` prefix -> MUST select v2
  fs.writeFileSync(shimRg, Buffer.concat([
    oddPrefix,
    Buffer.from('lib\\ripgrep\\tools\\ripgrep-16.0.0-x86_64-pc-windows-msvc\\rg.exe\0', 'utf16le'),
    Buffer.from('trailer', 'latin1'),
  ]))
  assert.equal(resolveWindowsPackageShim(shimRg), fs.realpathSync(realRgV2))

  // 1b) Absolute embedded path (UTF-16LE) -> MUST select v2
  fs.writeFileSync(shimRg, Buffer.concat([
    oddPrefix,
    Buffer.from(`${realRgV2}\0`, 'utf16le'),
  ]))
  assert.equal(resolveWindowsPackageShim(shimRg), fs.realpathSync(realRgV2))

  // 1c) Opaque shim with ambiguous multiple versions (v1 + v2) -> MUST NOT guess older v1, returns shim
  fs.writeFileSync(shimRg, 'MZ-opaque-ambiguous')
  assert.equal(resolveWindowsPackageShim(shimRg), shimRg)

  // 2) Chocolatey traversal attempt outside chocolatey/lib is rejected (falls back to shim)
  const evilDir = path.join(base, 'evil')
  fs.mkdirSync(evilDir, { recursive: true })
  const evilExe = path.join(evilDir, 'bad.exe')
  fs.writeFileSync(evilExe, 'MZ-evil')
  const badShim = path.join(chocoBin, 'bad.exe')
  fs.writeFileSync(badShim, Buffer.from('..\\lib\\..\\..\\evil\\bad.exe\0', 'utf16le'))
  assert.equal(resolveWindowsPackageShim(badShim), badShim)

  // 3) Chocolatey fallback bounded scan finds unambiguous unique target when stub lacks embedded string
  const fdDir = path.join(choco, 'lib', 'fd', 'tools')
  fs.mkdirSync(fdDir, { recursive: true })
  const realFd = path.join(fdDir, 'fd.exe')
  fs.writeFileSync(realFd, 'MZ-real-fd')
  const opaqueShim = path.join(chocoBin, 'fd.exe')
  fs.writeFileSync(opaqueShim, 'MZ-opaque-shim')
  assert.equal(resolveWindowsPackageShim(opaqueShim), fs.realpathSync(realFd))

  // 3b) Incomplete fallback enumeration (unreadable sibling dir) MUST fail closed to shim!
  if (process.platform !== 'win32' && typeof process.getuid === 'function' && process.getuid() !== 0) {
    const blockedDir = path.join(choco, 'lib', 'z-unreadable')
    fs.mkdirSync(blockedDir, { recursive: true })
    fs.chmodSync(blockedDir, 0o000)
    try {
      assert.equal(resolveWindowsPackageShim(opaqueShim), opaqueShim)
    } finally {
      fs.chmodSync(blockedDir, 0o700)
      fs.rmSync(blockedDir, { recursive: true, force: true })
    }
  }

  // 3c) Exhausted entry budget (>2000 entries) MUST fail closed to shim even if one match was seen!
  const floodDir = path.join(choco, 'lib', 'z-flood')
  fs.mkdirSync(floodDir, { recursive: true })
  try {
    for (let idx = 0; idx < 2010; idx++) {
      fs.writeFileSync(path.join(floodDir, `f${String(idx).padStart(4, '0')}.txt`), '')
    }
    assert.equal(resolveWindowsPackageShim(opaqueShim), opaqueShim)
  } finally {
    fs.rmSync(floodDir, { recursive: true, force: true })
  }

  // 4) Scoop .shim resolves inside scoop root and rejects escape outside scoop root
  const scoop = path.join(base, 'scoop')
  const scoopShims = path.join(scoop, 'shims')
  const scoopApp = path.join(scoop, 'apps', 'ripgrep', 'current')
  fs.mkdirSync(scoopShims, { recursive: true })
  fs.mkdirSync(scoopApp, { recursive: true })
  const scoopRealRg = path.join(scoopApp, 'rg.exe')
  fs.writeFileSync(scoopRealRg, 'MZ-scoop-rg')
  const scoopShimExe = path.join(scoopShims, 'rg.exe')
  fs.writeFileSync(scoopShimExe, 'MZ-shim')
  fs.writeFileSync(path.join(scoopShims, 'rg.shim'), `path = "${scoopRealRg}"\n`)
  assert.equal(resolveWindowsPackageShim(scoopShimExe), fs.realpathSync(scoopRealRg))

  const scoopBadExe = path.join(scoopShims, 'bad.exe')
  fs.writeFileSync(scoopBadExe, 'MZ-shim')
  fs.writeFileSync(path.join(scoopShims, 'bad.shim'), `path = "${evilExe}"\n`)
  assert.equal(resolveWindowsPackageShim(scoopBadExe), scoopBadExe)

  // 5) Regular binary outside package-manager shim dirs stays unchanged
  assert.equal(resolveWindowsPackageShim(evilExe), evilExe)
})

// ---------------------------------------------------------------------------
// 5. Graceful Windows launcher cancellation channel: staged cancel-<uuid>.sig
//    validation, nonce verification, launcher Job Object teardown, env strip,
//    and non-masking of launcher exit code 125 after output cap.
// ---------------------------------------------------------------------------
test('graceful Windows launcher cancel signal validates strict path/nonce, consumes cleanly, and tools-adapter propagates exit 125 after cap', () => {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pi-win-cancel-')))
  try {
    const stateDir = path.join(base, 'state')
    fs.mkdirSync(stateDir, { recursive: true })
    const cancelId = randomUUID()
    const nonce = randomBytes(32).toString('hex')
    const wrongNonce = randomBytes(32).toString('hex')

    assert.equal(isValidCancelNonce(nonce), true)
    assert.equal(isValidCancelNonce(nonce.toUpperCase()), false)
    assert.equal(isValidCancelNonce('short'), false)

    let stagedId = null
    const cancelFile = stageWindowsCancelSignal({
      stateDirectory: stateDir,
      cancelId,
      nonce,
      onStaged: (_file, id) => { stagedId = id },
    })
    assert.ok(stagedId && typeof stagedId.sha256 === 'string')
    assert.equal(isStagedCancelSignalPath(cancelFile, stateDir), true)
    assert.equal(isStagedCancelSignalPath(cancelFile, path.join(base, 'other')), false)
    assert.equal(isStagedCancelSignalPath(path.join(stateDir, 'cancel-' + cancelId + '.sig'), stateDir), false)

    // Wrong nonce MUST return false and never touch the cancel signal file!
    assert.equal(isWindowsCancelSignalPresent(cancelFile, wrongNonce, stateDir), false)
    assert.equal(fs.existsSync(cancelFile), true)

    // Exact nonce validates strictly read-only, leaving single-owner cleanup to cleanupStagedPayloadFile!
    assert.equal(isWindowsCancelSignalPresent(cancelFile, nonce, stateDir), true)
    assert.equal(fs.existsSync(cancelFile), true)
    assert.deepEqual(cleanupStagedPayloadFile(cancelFile, stagedId, { kind: 'cancel' }), { status: 'deleted', removed: true })
    assert.equal(fs.existsSync(cancelFile), false)
    assert.equal(isWindowsCancelSignalPresent(cancelFile, nonce, stateDir), false)

    // Static verification on WindowsLauncher.cs & tools-adapter.mjs.
    const cs = csSource()
    assert.match(cs, /static extern bool TerminateJobObject\(IntPtr job, uint exitCode\);/)
    assert.match(cs, /Environment\.SetEnvironmentVariable\("UNITFLOW_WIN_CANCEL_FILE",\s*null\);/)
    assert.match(cs, /Environment\.SetEnvironmentVariable\("UNITFLOW_WIN_CANCEL_NONCE",\s*null\);/)
    assert.match(cs, /if \(!TerminateJobObject\(job,\s*0u\)\)/)
    assert.match(cs, /uint cancelWait = WaitForSingleObject\(pi\.process,\s*5000u\);/)
    assert.match(cs, /if \(cancelled\) return 0;/)

    const toolsSrc = fs.readFileSync(path.join(ROOT, 'adapter', 'tools-adapter.mjs'), 'utf8')
    assert.match(toolsSrc, /stageWindowsCancelSignal\(/)
    assert.match(toolsSrc, /if \(code === 125 \|\| \(winCancel && \(forcedHardKill \|\| code === null\)\)\)[\s\S]*?SANDBOX_CLEANUP_FAILED/s)
  } finally {
    fs.rmSync(base, { recursive: true, force: true })
  }
})

// ---------------------------------------------------------------------------
// 5b. Executable cross-platform runConfined cancellation regression:
//     verifies graceful cancel exit 0, exit 125 (stream + EOF), signal staging
//     failure hard-kill, grace-timeout hard-kill, abnormal null exit, and POSIX
//     SIGKILL cap semantics.
// ---------------------------------------------------------------------------
test('runConfined enforces graceful Windows cancel outcomes, rejects forced hard-kill / exit 125 / null exit, and preserves POSIX cap semantics', async t => {
  let runConfined
  try {
    ;({ runConfined } = await import('../adapter/tools-adapter.mjs'))
  } catch (err) {
    if (err?.code === 'ERR_MODULE_NOT_FOUND') {
      t.skip('Skipping runConfined behavioral test without installed workspace dependencies')
      return
    }
    throw err
  }
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pi-runconfined-cancel-')))
  t.after(() => fs.rmSync(base, { recursive: true, force: true }))
  const workspace = path.join(base, 'work')
  const probeRoot = path.join(base, 'state')
  fs.mkdirSync(workspace, { recursive: true })
  fs.mkdirSync(probeRoot, { recursive: true })

  const winBackend = {
    tier: 'appcontainer-lpac-job',
    wrap: argv => argv,
  }
  const baseWinPolicy = {
    platform: 'win32',
    workspace,
    probeRoot,
    excluded: [],
  }
  const grepOpts = { grepLimit: { maxMatches: 3, trailingContext: 0, withFilename: false } }

  // 1) Graceful Windows cancel: child emits 3 matches, watches UNITFLOW_WIN_CANCEL_FILE + NONCE, exits 0 cleanly!
  {
    const script = [
      'const fs = require("node:fs");',
      'const f = process.env.UNITFLOW_WIN_CANCEL_FILE;',
      'const n = process.env.UNITFLOW_WIN_CANCEL_NONCE;',
      'if (!f || !n || n.length !== 64) process.exit(99);',
      'process.stdout.write("1:HIT\\n2:HIT\\n3:HIT\\n");',
      'const t = setInterval(() => {',
      '  try { if (fs.readFileSync(f, "utf8") === n) { clearInterval(t); process.exit(0); } } catch {}',
      '}, 10);',
    ].join('')
    const res = await runConfined(winBackend, [process.execPath, '-e', script], undefined, baseWinPolicy, undefined, 10000, undefined, () => {}, grepOpts)
    assert.equal(res.isError, false)
    assert.equal(res.value.exitCode, 0)
    assert.equal(res.content.split('\n').length, 3)
    const cacheDir = path.join(probeRoot, '.unitflow-launcher-cache')
    const leftovers = fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir).filter(x => x.startsWith('cancel-') && x.endsWith('.sig')) : []
    assert.deepEqual(leftovers, [], 'Host finally must remove cancel-*.sig cleanly')
  }

  // 2) Stream cap + launcher cleanup failure (exit 125) -> MUST throw SANDBOX_CLEANUP_FAILED with stderr detail!
  {
    const script = [
      'const fs = require("node:fs");',
      'const f = process.env.UNITFLOW_WIN_CANCEL_FILE;',
      'process.stdout.write("1:HIT\\n2:HIT\\n3:HIT\\n");',
      'const t = setInterval(() => {',
      '  if (fs.existsSync(f)) { clearInterval(t); process.stderr.write("unitflow sandbox: ACL undo failed\\n"); process.exit(125); }',
      '}, 10);',
    ].join('')
    await assert.rejects(
      () => runConfined(winBackend, [process.execPath, '-e', script], undefined, baseWinPolicy, undefined, 10000, undefined, () => {}, grepOpts),
      err => err?.code === 'SANDBOX_CLEANUP_FAILED' && /ACL undo failed/.test(err.message),
    )
  }

  // 3) EOF-triggered cap + exit 125 -> MUST throw SANDBOX_CLEANUP_FAILED!
  {
    const script = 'process.stdout.write("1:HIT\\n2:HIT\\n3:HIT"); process.stderr.write("unitflow sandbox: eof cleanup failed\\n"); process.exit(125);'
    await assert.rejects(
      () => runConfined(winBackend, [process.execPath, '-e', script], undefined, baseWinPolicy, undefined, 10000, undefined, () => {}, grepOpts),
      err => err?.code === 'SANDBOX_CLEANUP_FAILED' && /eof cleanup failed/.test(err.message),
    )
  }

  // 4) Cancel signal staging failure (probeRoot points to a regular file, so mkdir fails -> hard kill) -> MUST throw SANDBOX_CLEANUP_FAILED!
  {
    const badRoot = path.join(base, 'not-a-dir')
    fs.writeFileSync(badRoot, 'blocker')
    const script = 'process.stdout.write("1:HIT\\n2:HIT\\n3:HIT\\n"); setInterval(() => {}, 1000);'
    await assert.rejects(
      () => runConfined(winBackend, [process.execPath, '-e', script], undefined, { ...baseWinPolicy, probeRoot: badRoot }, undefined, 10000, undefined, () => {}, grepOpts),
      err => err?.code === 'SANDBOX_CLEANUP_FAILED' && /forced termination/.test(err.message),
    )
  }

  // 5) Grace timer expiration (child ignores cancel file -> hard kill after winCancelGraceMs) -> MUST throw SANDBOX_CLEANUP_FAILED!
  {
    const script = 'process.stdout.write("1:HIT\\n2:HIT\\n3:HIT\\n"); setInterval(() => {}, 1000);'
    await assert.rejects(
      () => runConfined(winBackend, [process.execPath, '-e', script], undefined, baseWinPolicy, undefined, 10000, undefined, () => {}, { ...grepOpts, winCancelGraceMs: 80 }),
      err => err?.code === 'SANDBOX_CLEANUP_FAILED' && /forced termination/.test(err.message),
    )
  }

  // 5b) Windows capped child dies abnormally (code === null on POSIX signal) -> MUST throw SANDBOX_CLEANUP_FAILED!
  if (process.platform !== 'win32') {
    const script = [
      'const fs = require("node:fs");',
      'const f = process.env.UNITFLOW_WIN_CANCEL_FILE;',
      'process.stdout.write("1:HIT\\n2:HIT\\n3:HIT\\n");',
      'const t = setInterval(() => {',
      '  if (fs.existsSync(f)) { clearInterval(t); process.kill(process.pid, "SIGKILL"); }',
      '}, 10);',
    ].join('')
    await assert.rejects(
      () => runConfined(winBackend, [process.execPath, '-e', script], undefined, baseWinPolicy, undefined, 10000, undefined, () => {}, grepOpts),
      err => err?.code === 'SANDBOX_CLEANUP_FAILED' && /terminated abnormally/.test(err.message),
    )
  }

  // 5c) Windows capped child exits with non-zero numeric codes (1, 2, 99) -> MUST return isError: true
  //     with original exitCode & capped: true (NEVER false success, NEVER misclassified as SANDBOX_CLEANUP_FAILED)!
  for (const nonzeroCode of [1, 2, 99]) {
    const script = [
      'process.stdout.write("1:HIT\\n2:HIT\\n3:HIT\\n");',
      `process.stderr.write("tool exit ${nonzeroCode}\\n");`,
      `process.exit(${nonzeroCode});`,
    ].join('')
    const res = await runConfined(winBackend, [process.execPath, '-e', script], undefined, baseWinPolicy, undefined, 10000, undefined, () => {}, grepOpts)
    assert.equal(res.isError, true, `Windows capped exit ${nonzeroCode} must be isError: true`)
    assert.equal(res.value.exitCode, nonzeroCode)
    assert.equal(res.value.capped, true)
    assert.match(res.content, new RegExp(`tool exit ${nonzeroCode}`))
  }

  // 6) POSIX cap (platform: 'linux', bwrap-seccomp): immediate SIGKILL (code === null) MUST still succeed cleanly!
  {
    const posixBackend = { tier: 'bwrap-seccomp', wrap: argv => argv }
    const script = 'process.stdout.write("1:HIT\\n2:HIT\\n3:HIT\\n"); setInterval(() => {}, 1000);'
    const res = await runConfined(posixBackend, [process.execPath, '-e', script], undefined, { platform: 'linux', workspace, probeRoot, excluded: [] }, undefined, 10000, undefined, () => {}, grepOpts)
    assert.equal(res.isError, false)
    assert.equal(res.value.exitCode, 0)
    assert.equal(res.content.split('\n').length, 3)
  }
})

// ---------------------------------------------------------------------------
// 6. Native Windows telemetry & regression:
//    (a) Live Win32 OpenFileById behavioral matrix on the actual NTFS volume
//        (self-probe on C:\, live dir, renamed dir, delete-pending dir, deleted
//        dir, deleted file, and zero object ID) printed via t.diagnostic().
//    (b) End-to-end grep limit: 3 on Windows LPAC leaves ZERO stale .acl
//        journals and ZERO leftover cancel-*.sig files, and subsequent LPAC
//        launches succeed after deleting the temp workspace!
// ---------------------------------------------------------------------------
test('native Windows NTFS OpenFileById telemetry & graceful grep-cap journal cleanup', {
  skip: process.platform !== 'win32',
}, async t => {
  const compiler = findDotNetCompiler(process.env.SystemRoot)
  assert.ok(compiler, 'Expected .NET Framework csc.exe on Windows runner')

  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pi-win-ntfs-probe-')))
  t.after(() => fs.rmSync(base, { recursive: true, force: true }))

  const probeCs = path.join(base, 'NtfsProbe.cs')
  const probeExe = path.join(base, 'NtfsProbe.exe')
  fs.writeFileSync(probeCs, [
    'using System;',
    'using System.IO;',
    'using System.Runtime.InteropServices;',
    'using System.Text;',
    'using Microsoft.Win32;',
    'class NtfsProbe {',
    '  [StructLayout(LayoutKind.Sequential)]',
    '  struct ByHandleFileInformation {',
    '    public uint FileAttributes, CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;',
    '    public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;',
    '  }',
    '  [StructLayout(LayoutKind.Sequential)]',
    '  struct FileIdInfoStruct {',
    '    public ulong VolumeSerialNumber;',
    '    public ulong FileIdLow;',
    '    public ulong FileIdHigh;',
    '  }',
    '  [StructLayout(LayoutKind.Explicit, Size=24)]',
    '  struct FILE_ID_DESCRIPTOR {',
    '    [FieldOffset(0)] public uint dwSize;',
    '    [FieldOffset(4)] public int Type;',
    '    [FieldOffset(8)] public long FileId;',
    '    [FieldOffset(8)] public ulong ExtendedFileIdLow;',
    '    [FieldOffset(16)] public ulong ExtendedFileIdHigh;',
    '  }',
    '  [StructLayout(LayoutKind.Sequential)]',
    '  struct FileDispositionInfoStruct { [MarshalAs(UnmanagedType.U1)] public bool DeleteFile; }',
    '  [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]',
    '  static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);',
    '  [DllImport("kernel32", SetLastError=true)]',
    '  static extern bool CloseHandle(IntPtr h);',
    '  [DllImport("kernel32", SetLastError=true)]',
    '  static extern bool GetFileInformationByHandle(IntPtr h, out ByHandleFileInformation info);',
    '  [DllImport("kernel32", SetLastError=true)]',
    '  static extern bool GetFileInformationByHandleEx(IntPtr h, int infoClass, out FileIdInfoStruct info, uint size);',
    '  [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]',
    '  static extern bool GetVolumeInformationByHandleW(IntPtr h, StringBuilder volName, uint volNameSize, out uint serial, out uint maxComp, out uint flags, StringBuilder fsName, uint fsNameSize);',
    '  [DllImport("kernel32", SetLastError=true)]',
    '  static extern IntPtr OpenFileById(IntPtr vol, ref FILE_ID_DESCRIPTOR desc, uint access, uint share, IntPtr sa, uint flags);',
    '  [DllImport("kernel32", SetLastError=true)]',
    '  static extern bool SetFileInformationByHandle(IntPtr h, int infoClass, ref FileDispositionInfoStruct info, uint size);',
    '  static readonly IntPtr INVALID = new IntPtr(-1);',
    '  const uint SHARE = 7u;',
    '  const uint FLAGS = 0x02200000u;',
    '  const uint ATTR = 0x80u;',
    '  const uint DACL_ACCESS = 0x00060080u;',
    '  static void FailSetup(string step, int err) {',
    '    Console.Error.WriteLine("SETUP_FAIL step=" + step + " err=" + err);',
    '    Environment.Exit(2);',
    '  }',
    '  static string ProbeId(IntPtr vol, int type, ulong lo, ulong hi, uint access) {',
    '    var d = new FILE_ID_DESCRIPTOR();',
    '    d.dwSize = (uint)Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR));',
    '    d.Type = type;',
    '    if (type == 0) { d.FileId = unchecked((long)lo); d.ExtendedFileIdHigh = 0UL; }',
    '    else { d.ExtendedFileIdLow = lo; d.ExtendedFileIdHigh = hi; }',
    '    IntPtr h = OpenFileById(vol, ref d, access, SHARE, IntPtr.Zero, FLAGS);',
    '    if (h == INVALID) return "ERR=" + Marshal.GetLastWin32Error();',
    '    try {',
    '      ByHandleFileInformation info;',
    '      bool ok = GetFileInformationByHandle(h, out info);',
    '      if (!ok) return "OPEN_OK_INFO_ERR=" + Marshal.GetLastWin32Error();',
    '      if (type == 2) {',
    '        FileIdInfoStruct got128;',
    '        if (!GetFileInformationByHandleEx(h, 18, out got128, (uint)Marshal.SizeOf(typeof(FileIdInfoStruct)))) {',
    '          return "OPEN_OK_FID128_ERR=" + Marshal.GetLastWin32Error();',
    '        }',
    '        return "OK(vol64=0x" + got128.VolumeSerialNumber.ToString("X16") +',
    '          ",id128_hi=0x" + got128.FileIdHigh.ToString("X16") +',
    '          ",id128_lo=0x" + got128.FileIdLow.ToString("X16") +',
    '          ",attr=0x" + info.FileAttributes.ToString("X") + ")";',
    '      }',
    '      ulong got64 = (((ulong)info.FileIndexHigh) << 32) | (ulong)info.FileIndexLow;',
    '      return "OK(frn=0x" + got64.ToString("X16") + ",attr=0x" + info.FileAttributes.ToString("X") + ")";',
    '    } finally { CloseHandle(h); }',
    '  }',
    '  static void Main(string[] args) {',
    '    if (args.Length >= 2 && args[0] == "--fid") {',
    '      IntPtr targetH = CreateFileW(args[1], ATTR, SHARE, IntPtr.Zero, 3u, FLAGS, IntPtr.Zero);',
    '      if (targetH == INVALID) FailSetup("fid_open", Marshal.GetLastWin32Error());',
    '      try {',
    '        ByHandleFileInformation fi;',
    '        if (!GetFileInformationByHandle(targetH, out fi)) FailSetup("fid_info", Marshal.GetLastWin32Error());',
    '        Console.WriteLine(fi.VolumeSerialNumber + ":" + fi.FileIndexHigh + ":" + fi.FileIndexLow);',
    '      } finally { CloseHandle(targetH); }',
    '      return;',
    '    }',
    '    if (args.Length >= 3 && args[0] == "--probe-fid64") {',
    '      string[] parts = args[2].Split(\':\');',
    '      if (parts.Length != 3) FailSetup("probe_fid64_args", 87);',
    '      uint pHi = UInt32.Parse(parts[1]);',
    '      uint pLo = UInt32.Parse(parts[2]);',
    '      ulong pFrn = (((ulong)pHi) << 32) | (ulong)pLo;',
    '      IntPtr pVol = CreateFileW(args[1], ATTR, SHARE, IntPtr.Zero, 3u, 0x02000000u, IntPtr.Zero);',
    '      if (pVol == INVALID) FailSetup("probe_fid64_vol", Marshal.GetLastWin32Error());',
    '      try {',
    '        Console.WriteLine("PROBE_DACL=" + ProbeId(pVol, 0, pFrn, 0UL, DACL_ACCESS));',
    '        Console.WriteLine("PROBE_ATTR=" + ProbeId(pVol, 0, pFrn, 0UL, ATTR));',
    '      } finally { CloseHandle(pVol); }',
    '      return;',
    '    }',
    '    string work = args[0];',
    '    string root = Path.GetPathRoot(work);',
    '    string build = "";',
    '    try {',
    '      using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")) {',
    '        if (k != null) build = "" + k.GetValue("ProductName") + " build=" + k.GetValue("CurrentBuildNumber") + "." + k.GetValue("UBR");',
    '      }',
    '    } catch {}',
    '    Console.WriteLine("OS=" + Environment.OSVersion + " | " + build);',
    '    IntPtr vol = CreateFileW(root, ATTR, SHARE, IntPtr.Zero, 3u, 0x02000000u, IntPtr.Zero);',
    '    if (vol == INVALID) FailSetup("open_vol", Marshal.GetLastWin32Error());',
    '    try {',
    '      var fsBuf = new StringBuilder(64);',
    '      uint vSer, maxC, vFlags;',
    '      if (!GetVolumeInformationByHandleW(vol, null, 0, out vSer, out maxC, out vFlags, fsBuf, 64)) FailSetup("vol_info", Marshal.GetLastWin32Error());',
    '      ByHandleFileInformation rInfo;',
    '      if (!GetFileInformationByHandle(vol, out rInfo)) FailSetup("root_info", Marshal.GetLastWin32Error());',
    '      ulong rootFrn = (((ulong)rInfo.FileIndexHigh) << 32) | (ulong)rInfo.FileIndexLow;',
    '      FileIdInfoStruct rFid128; int r128Err = 0;',
    '      bool hasR128 = GetFileInformationByHandleEx(vol, 18, out rFid128, (uint)Marshal.SizeOf(typeof(FileIdInfoStruct)));',
    '      if (!hasR128) r128Err = Marshal.GetLastWin32Error();',
    '      Console.WriteLine("VOL_FS=" + fsBuf);',
    '      Console.WriteLine("VOL root=" + root + " fs=" + fsBuf + " ser32=" + rInfo.VolumeSerialNumber + " ser64=" + (hasR128 ? rFid128.VolumeSerialNumber.ToString("X16") : "ERR=" + r128Err) + " rootFrn=0x" + rootFrn.ToString("X16"));',
    '      Console.WriteLine("SELF_ROOT_64_ATTR=" + ProbeId(vol, 0, rootFrn, 0UL, ATTR));',
    '      Console.WriteLine("SELF_ROOT_128_ATTR=" + (hasR128 ? ProbeId(vol, 2, rFid128.FileIdLow, rFid128.FileIdHigh, ATTR) : "SKIP_ID_ERR=" + r128Err));',
    '      Console.WriteLine("ZERO_64_ATTR=" + ProbeId(vol, 0, 0UL, 0UL, ATTR));',
    '      Console.WriteLine("ZERO_128_ATTR=" + ProbeId(vol, 2, 0UL, 0UL, ATTR));',
    '      string dirA = Path.Combine(work, "dirA"); Directory.CreateDirectory(dirA);',
    '      ulong dFrn = 0UL; FileIdInfoStruct d128 = new FileIdInfoStruct(); bool hasD128 = false; int d128Err = 0;',
    '      IntPtr dh = CreateFileW(dirA, ATTR, SHARE, IntPtr.Zero, 3u, FLAGS, IntPtr.Zero);',
    '      if (dh == INVALID) FailSetup("open_dirA", Marshal.GetLastWin32Error());',
    '      try {',
    '        ByHandleFileInformation di;',
    '        if (!GetFileInformationByHandle(dh, out di)) FailSetup("dirA_info", Marshal.GetLastWin32Error());',
    '        dFrn = (((ulong)di.FileIndexHigh) << 32) | (ulong)di.FileIndexLow;',
    '        hasD128 = GetFileInformationByHandleEx(dh, 18, out d128, (uint)Marshal.SizeOf(typeof(FileIdInfoStruct)));',
    '        if (!hasD128) d128Err = Marshal.GetLastWin32Error();',
    '      } finally { CloseHandle(dh); }',
    '      Console.WriteLine("LIVE_DIR_64_DACL=" + ProbeId(vol, 0, dFrn, 0UL, DACL_ACCESS));',
    '      Console.WriteLine("LIVE_DIR_128_DACL=" + (hasD128 ? ProbeId(vol, 2, d128.FileIdLow, d128.FileIdHigh, DACL_ACCESS) : "SKIP_ID_ERR=" + d128Err));',
    '      string dirB = Path.Combine(work, "dirB"); Directory.Move(dirA, dirB);',
    '      Console.WriteLine("RENAMED_DIR_64_DACL=" + ProbeId(vol, 0, dFrn, 0UL, DACL_ACCESS));',
    '      Console.WriteLine("RENAMED_DIR_128_DACL=" + (hasD128 ? ProbeId(vol, 2, d128.FileIdLow, d128.FileIdHigh, DACL_ACCESS) : "SKIP_ID_ERR=" + d128Err));',
    '      IntPtr hold = CreateFileW(dirB, ATTR, SHARE, IntPtr.Zero, 3u, FLAGS, IntPtr.Zero);',
    '      if (hold == INVALID) FailSetup("hold_dirB", Marshal.GetLastWin32Error());',
    '      IntPtr delH = CreateFileW(dirB, 0x00010080u, SHARE, IntPtr.Zero, 3u, FLAGS, IntPtr.Zero);',
    '      if (delH == INVALID) { int delOpenErr = Marshal.GetLastWin32Error(); CloseHandle(hold); FailSetup("del_open_dirB", delOpenErr); }',
    '      try {',
    '        var disp = new FileDispositionInfoStruct { DeleteFile = true };',
    '        bool dispOk = SetFileInformationByHandle(delH, 4, ref disp, (uint)Marshal.SizeOf(typeof(FileDispositionInfoStruct)));',
    '        int dispErr = dispOk ? 0 : Marshal.GetLastWin32Error();',
    '        Console.WriteLine("DEL_DISPOSITION_OK=" + dispOk + (dispOk ? "" : " ERR=" + dispErr));',
    '        if (!dispOk) FailSetup("set_disp_dirB", dispErr);',
    '        CloseHandle(delH); delH = INVALID;',
    '        Console.WriteLine("DELPENDING_DIR_64_DACL=" + ProbeId(vol, 0, dFrn, 0UL, DACL_ACCESS));',
    '        Console.WriteLine("DELPENDING_DIR_64_ATTR=" + ProbeId(vol, 0, dFrn, 0UL, ATTR));',
    '        Console.WriteLine("DELPENDING_DIR_128_DACL=" + (hasD128 ? ProbeId(vol, 2, d128.FileIdLow, d128.FileIdHigh, DACL_ACCESS) : "SKIP_ID_ERR=" + d128Err));',
    '        Console.WriteLine("DELPENDING_DIR_128_ATTR=" + (hasD128 ? ProbeId(vol, 2, d128.FileIdLow, d128.FileIdHigh, ATTR) : "SKIP_ID_ERR=" + d128Err));',
    '      } finally { if (delH != INVALID) CloseHandle(delH); CloseHandle(hold); }',
    '      Console.WriteLine("DELETED_DIR_EXISTS=" + Directory.Exists(dirB));',
    '      Console.WriteLine("DELETED_DIR_64_DACL=" + ProbeId(vol, 0, dFrn, 0UL, DACL_ACCESS));',
    '      Console.WriteLine("DELETED_DIR_64_ATTR=" + ProbeId(vol, 0, dFrn, 0UL, ATTR));',
    '      Console.WriteLine("DELETED_DIR_128_DACL=" + (hasD128 ? ProbeId(vol, 2, d128.FileIdLow, d128.FileIdHigh, DACL_ACCESS) : "SKIP_ID_ERR=" + d128Err));',
    '      Console.WriteLine("DELETED_DIR_128_ATTR=" + (hasD128 ? ProbeId(vol, 2, d128.FileIdLow, d128.FileIdHigh, ATTR) : "SKIP_ID_ERR=" + d128Err));',
    '      string fPath = Path.Combine(work, "f.txt"); File.WriteAllText(fPath, "hi");',
    '      ulong fFrn = 0UL; FileIdInfoStruct f128 = new FileIdInfoStruct(); bool hasF128 = false; int f128Err = 0;',
    '      IntPtr fh = CreateFileW(fPath, ATTR, SHARE, IntPtr.Zero, 3u, FLAGS, IntPtr.Zero);',
    '      if (fh == INVALID) FailSetup("open_file", Marshal.GetLastWin32Error());',
    '      try {',
    '        ByHandleFileInformation fi;',
    '        if (!GetFileInformationByHandle(fh, out fi)) FailSetup("file_info", Marshal.GetLastWin32Error());',
    '        fFrn = (((ulong)fi.FileIndexHigh) << 32) | (ulong)fi.FileIndexLow;',
    '        hasF128 = GetFileInformationByHandleEx(fh, 18, out f128, (uint)Marshal.SizeOf(typeof(FileIdInfoStruct)));',
    '        if (!hasF128) f128Err = Marshal.GetLastWin32Error();',
    '      } finally { CloseHandle(fh); }',
    '      File.Delete(fPath);',
    '      Console.WriteLine("DELETED_FILE_EXISTS=" + File.Exists(fPath));',
    '      Console.WriteLine("DELETED_FILE_64_DACL=" + ProbeId(vol, 0, fFrn, 0UL, DACL_ACCESS));',
    '      Console.WriteLine("DELETED_FILE_64_ATTR=" + ProbeId(vol, 0, fFrn, 0UL, ATTR));',
    '      Console.WriteLine("DELETED_FILE_128_DACL=" + (hasF128 ? ProbeId(vol, 2, f128.FileIdLow, f128.FileIdHigh, DACL_ACCESS) : "SKIP_ID_ERR=" + f128Err));',
    '      Console.WriteLine("DELETED_FILE_128_ATTR=" + (hasF128 ? ProbeId(vol, 2, f128.FileIdLow, f128.FileIdHigh, ATTR) : "SKIP_ID_ERR=" + f128Err));',
    '    } finally { CloseHandle(vol); }',
    '  }',
    '}',
  ].join('\r\n'))

  const comp = spawnSync(compiler, ['/nologo', '/target:exe', '/out:' + probeExe, probeCs], { encoding: 'utf8', timeout: 30000 })
  assert.equal(comp.status, 0, comp.stderr || comp.stdout)
  const run = spawnSync(probeExe, [base], { encoding: 'utf8', timeout: 30000 })
  assert.equal(run.status, 0, run.stderr || run.stdout)
  for (const line of run.stdout.split(/\r?\n/).filter(Boolean)) {
    t.diagnostic('[NTFS-PROBE] ' + line)
  }
  assert.match(run.stdout, /VOL_FS=NTFS\b/)
  assert.match(run.stdout, /SELF_ROOT_64_ATTR=OK\(/)
  assert.match(run.stdout, /SELF_ROOT_128_ATTR=OK\(vol64=0x[0-9A-F]{16},id128_hi=0x[0-9A-F]{16},id128_lo=0x[0-9A-F]{16},/)
  assert.match(run.stdout, /ZERO_64_ATTR=ERR=87\b/)
  assert.match(run.stdout, /ZERO_128_ATTR=ERR=87\b/)
  assert.match(run.stdout, /LIVE_DIR_64_DACL=OK\(/)
  assert.match(run.stdout, /LIVE_DIR_128_DACL=OK\(vol64=0x/)
  assert.match(run.stdout, /RENAMED_DIR_64_DACL=OK\(/)
  assert.match(run.stdout, /RENAMED_DIR_128_DACL=OK\(vol64=0x/)
  assert.match(run.stdout, /DEL_DISPOSITION_OK=True\b/)
  assert.match(run.stdout, /DELPENDING_DIR_64_DACL=ERR=5\b/)
  assert.match(run.stdout, /DELPENDING_DIR_64_ATTR=ERR=5\b/)
  assert.match(run.stdout, /DELPENDING_DIR_128_DACL=ERR=5\b/)
  assert.match(run.stdout, /DELPENDING_DIR_128_ATTR=ERR=5\b/)
  assert.match(run.stdout, /DELETED_DIR_EXISTS=False\b/)
  assert.match(run.stdout, /DELETED_DIR_64_DACL=ERR=87\b/)
  assert.match(run.stdout, /DELETED_DIR_64_ATTR=ERR=87\b/)
  assert.match(run.stdout, /DELETED_DIR_128_DACL=ERR=87\b/)
  assert.match(run.stdout, /DELETED_DIR_128_ATTR=ERR=87\b/)
  assert.match(run.stdout, /DELETED_FILE_EXISTS=False\b/)
  assert.match(run.stdout, /DELETED_FILE_64_DACL=ERR=87\b/)
  assert.match(run.stdout, /DELETED_FILE_64_ATTR=ERR=87\b/)
  assert.match(run.stdout, /DELETED_FILE_128_DACL=ERR=87\b/)
  assert.match(run.stdout, /DELETED_FILE_128_ATTR=ERR=87\b/)

  // (b) Live Windows LPAC grep limit: 3 regression: leaves ZERO stale .acl journals
  //     referencing proj1 in <SID>\pi or root <SID> and ZERO cancel-*.sig files, and
  //     subsequent LPAC run after deleting temp ws succeeds!
  const { createPiHost } = await import('../adapter/pi-host.mjs')
  const ws1 = path.join(base, 'ws1')
  const proj1 = path.join(ws1, 'project')
  const store1 = path.join(ws1, 'storage')
  const dir1 = path.join(store1, 'unitflow')
  fs.mkdirSync(proj1, { recursive: true })
  fs.mkdirSync(dir1, { recursive: true })
  const pad = 'P'.repeat(4096)
  for (let i = 0; i < 40; i++) {
    fs.writeFileSync(
      path.join(proj1, `m${String(i).padStart(3, '0')}.txt`),
      Array.from({ length: 4 }, (_, j) => `GRACEFUL_CAP_HIT f=${i} l=${j} ${pad}`).join('\n') + '\n',
    )
  }
  const host1 = createPiHost({ projectRoot: proj1, storageRoot: store1, directory: dir1, storageFormat: 'files' })
  const scope1 = await host1.tools.createExecutionScope({ allowedTools: ['grep'] })
  let backend1
  try {
    const res = await scope1.executeTool({ name: 'grep', args: { pattern: 'GRACEFUL_CAP_HIT', limit: 3 } })
    assert.equal(res.isError, false, res.content)
    assert.equal(res.content.split('\n').filter(Boolean).length, 3)
    backend1 = res.value?.backend
    t.diagnostic('[NTFS-PROBE] GREP_CAP_BACKEND=' + backend1)
    assert.ok(
      backend1 === 'appcontainer-lpac-job' || backend1 === 'restricted-token-acl-job',
      'Expected native Windows ACL launcher backend, got: ' + backend1,
    )
  } finally {
    scope1.dispose()
    await host1.storage.close()
  }
  const cacheDir1 = path.join(dir1, '.unitflow-launcher-cache')
  if (fs.existsSync(cacheDir1)) {
    const leftoverCancels = fs.readdirSync(cacheDir1).filter(n => n.startsWith('cancel-') && n.endsWith('.sig'))
    assert.deepEqual(leftoverCancels, [], 'No leftover cancel-*.sig files after graceful grep cap')
  }
  // Independently verify ZERO stale .acl journal files reference proj1 BEFORE deleting ws1,
  // checking BOTH producer-isolated <SID>\pi (which MUST exist!) AND root <SID>!
  const whoami = spawnSync(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'whoami.exe'), ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8', timeout: 10000 })
  assert.equal(whoami.status, 0, whoami.stderr || whoami.stdout)
  const sidMatch = whoami.stdout.match(/S-1-[0-9-]+/)
  assert.ok(sidMatch, 'Failed to resolve current user SID from whoami: ' + whoami.stdout)
  const currentUserSid = sidMatch[0]
  const expectedSidDir = process.env.LOCALAPPDATA
    ? path.join(process.env.LOCALAPPDATA, 'UnitFlow', 'grants', currentUserSid)
    : path.join(os.tmpdir(), 'UnitFlow-grants-' + currentUserSid)
  const expectedPiJournalDir = path.join(expectedSidDir, 'pi')
  assert.ok(fs.existsSync(expectedSidDir), 'Expected current-user UnitFlow grants directory to exist: ' + expectedSidDir)
  assert.ok(fs.existsSync(expectedPiJournalDir), 'Expected Pi-isolated UnitFlow journal directory to exist: ' + expectedPiJournalDir)
  const needle = Buffer.from(fs.realpathSync.native(proj1), 'utf8')
  const scanDirForNeedle = scanDir => {
    const matches = []
    for (const file of fs.readdirSync(scanDir)) {
      if (!file.endsWith('.acl')) continue
      const full = path.join(scanDir, file)
      let raw = null
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          raw = fs.readFileSync(full)
          break
        } catch (err) {
          if (err?.code === 'ENOENT') {
            raw = null
            break
          }
          if (err?.code === 'EBUSY' && attempt < 2) {
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25)
            continue
          }
          throw err
        }
      }
      if (raw && raw.includes(needle)) matches.push(full)
    }
    return matches
  }
  const stalePiMatches = scanDirForNeedle(expectedPiJournalDir)
  const staleRootMatches = scanDirForNeedle(expectedSidDir)
  t.diagnostic('[NTFS-PROBE] STALE_ACL_JOURNALS_FOR_WS1_PI=' + stalePiMatches.length + ' ROOT=' + staleRootMatches.length)
  assert.deepEqual(stalePiMatches, [], 'Graceful grep cap MUST leave zero stale .acl journals for ws1 in <SID>\\pi')
  assert.deepEqual(staleRootMatches, [], 'Graceful grep cap MUST leave zero stale .acl journals for ws1 in root <SID>')
  // Delete ws1 completely!
  fs.rmSync(ws1, { recursive: true, force: true })

  // (c) Real native Windows crash-recovery (NTFS guarded 87) + legacy root migration +
  //     mixed-producer journal isolation (OpenCode/DSH journals in <SID>\opencode,
  //     <SID>\dsh, and shared root <SID>, plus ambiguous ancient shared-prefix root
  //     .acl and foreign root UFPL2 .protect MUST remain byte-for-byte untouched!).
  const captureRealNtfsFid = targetPath => {
    const fidRun = spawnSync(probeExe, ['--fid', targetPath], { encoding: 'utf8', timeout: 15000 })
    assert.equal(fidRun.status, 0, fidRun.stderr || fidRun.stdout)
    const fid = fidRun.stdout.trim()
    assert.match(fid, /^\d+:\d+:\d+$/, 'Expected canonical NTFS 64-bit File-ID, got: ' + fid)
    return fid
  }

  const assertDeletedFidReturnsErr87 = (volRoot, fid, label) => {
    const probeRun = spawnSync(probeExe, ['--probe-fid64', volRoot, fid], { encoding: 'utf8', timeout: 15000 })
    assert.equal(probeRun.status, 0, probeRun.stderr || probeRun.stdout)
    for (const line of probeRun.stdout.split(/\r?\n/).filter(Boolean)) {
      t.diagnostic('[NTFS-PROBE] CRASH_RECOVERY_' + label + '_' + line)
    }
    assert.match(probeRun.stdout, /PROBE_DACL=ERR=87\b/, `Expected deleted ${label} OpenFileById(DACL) to return ERR=87 before recovery`)
    assert.match(probeRun.stdout, /PROBE_ATTR=ERR=87\b/, `Expected deleted ${label} OpenFileById(ATTR) to return ERR=87 before recovery`)
  }

  const crashWs = path.join(base, 'crash-ws')
  const crashSecret = path.join(crashWs, '.secret')
  const crashLegacyWs = path.join(base, 'crash-legacy-ws')
  fs.mkdirSync(crashWs, { recursive: true })
  fs.writeFileSync(crashSecret, 'stale-crash-secret')
  fs.mkdirSync(crashLegacyWs, { recursive: true })
  const crashWsReal = fs.realpathSync.native(crashWs)
  const crashSecretReal = fs.realpathSync.native(crashSecret)
  const crashLegacyWsReal = fs.realpathSync.native(crashLegacyWs)
  const crashWsFid = captureRealNtfsFid(crashWsReal)
  const crashSecretFid = captureRealNtfsFid(crashSecretReal)
  const crashLegacyWsFid = captureRealNtfsFid(crashLegacyWsReal)

  const stalePiProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const stalePiJournalPath = path.join(expectedPiJournalDir, stalePiProfile + '.acl')
  const staleLegacyPiProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const staleLegacyPiJournalPath = path.join(expectedSidDir, staleLegacyPiProfile + '.acl')

  const foreignOcSubdir = path.join(expectedSidDir, 'opencode')
  const foreignDshSubdir = path.join(expectedSidDir, 'dsh')
  const foreignOcSubdirProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const foreignOcSubdirPath = path.join(foreignOcSubdir, foreignOcSubdirProfile + '.acl')
  const foreignDshSubdirProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const foreignDshSubdirPath = path.join(foreignDshSubdir, foreignDshSubdirProfile + '.acl')
  const foreignOcRootProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const foreignOcRootPath = path.join(expectedSidDir, foreignOcRootProfile + '.acl')
  const foreignDshRootProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const foreignDshRootPath = path.join(expectedSidDir, foreignDshRootProfile + '.acl')
  const ambiguousRootProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const ambiguousRootPath = path.join(expectedSidDir, ambiguousRootProfile + '.acl')
  const foreignRootProtectProfile = 'UnitFlow.' + randomBytes(16).toString('hex')
  const foreignRootProtectPath = path.join(expectedSidDir, foreignRootProtectProfile + '.protect')

  // Register cleanup BEFORE creating any subdirectory or fixture file, attempting
  // every removal independently and surfacing all failures via AggregateError!
  const createdFixtures = []
  const createdSubdirs = []
  t.after(() => {
    const cleanupErrors = []
    for (const p of createdFixtures) {
      try {
        if (fs.existsSync(p)) {
          fs.unlinkSync(p)
        }
        assert.equal(fs.existsSync(p), false, 'Cleanup failed to remove fixture: ' + p)
      } catch (err) {
        cleanupErrors.push(err)
      }
    }
    for (const dir of createdSubdirs) {
      try {
        if (fs.existsSync(dir) && fs.readdirSync(dir).length === 0) {
          fs.rmdirSync(dir)
        }
      } catch (err) {
        cleanupErrors.push(err)
      }
    }
    if (cleanupErrors.length > 0) {
      throw new AggregateError(cleanupErrors, 'Fixture cleanup failed')
    }
  })

  if (!fs.existsSync(foreignOcSubdir)) {
    createdSubdirs.push(foreignOcSubdir)
    fs.mkdirSync(foreignOcSubdir, { recursive: true })
  }
  if (!fs.existsSync(foreignDshSubdir)) {
    createdSubdirs.push(foreignDshSubdir)
    fs.mkdirSync(foreignDshSubdir, { recursive: true })
  }

  // Write genuine Pi v6 stale crash journal in <SID>\pi (with real NTFS File-IDs for deleted dir + file).
  createdFixtures.push(stalePiJournalPath)
  fs.writeFileSync(stalePiJournalPath, encodePiAclJournalV6({
    id: stalePiProfile,
    sidValue: 'S-1-5-21-100-200-300-4001',
    app: false,
    workspace: crashWsReal,
    readOnly: true,
    deniedPaths: [crashSecretReal],
    deniedFileIds: [crashSecretFid],
    extraReadPaths: [],
    extraReadFileIds: [],
    restoreLabel: false,
    originalLabel: '',
    workspaceFileIdentity: crashWsFid,
    workspaceLabelReleased: false,
  }))

  // Write genuine affirmatively-owned legacy-root Pi v6 stale crash journal in root <SID>.
  createdFixtures.push(staleLegacyPiJournalPath)
  fs.writeFileSync(staleLegacyPiJournalPath, encodePiAclJournalV6({
    id: staleLegacyPiProfile,
    sidValue: 'S-1-5-21-100-200-300-4002',
    app: false,
    workspace: crashLegacyWsReal,
    readOnly: true,
    deniedPaths: [],
    deniedFileIds: [],
    extraReadPaths: [],
    extraReadFileIds: [],
    restoreLabel: false,
    originalLabel: '',
    workspaceFileIdentity: crashLegacyWsFid,
    workspaceLabelReleased: false,
  }))

  // Plant ALL 6 mixed-producer / ambiguous isolation fixtures!
  const foreignOcSubdirBytes = encodeOpenCodeAclJournalV6({
    id: foreignOcSubdirProfile,
    sidValue: 'S-1-5-21-100-200-300-5001',
    app: false,
    workspace: path.join(base, 'foreign-opencode-subdir-ws'),
    readOnly: true,
    deniedPaths: [],
    extraReadPaths: [],
    restoreLabel: false,
    originalLabel: '',
    skipWorkspaceAcl: false,
    nullDaclPaths: [],
    workspaceFileId: '305419896:0:777',
    deniedFileIds: [],
    extraReadFileIds: [],
    workspaceWasNullDacl: false,
    deniedWasNullDacl: [],
    extraReadWasNullDacl: [],
    workspaceLabelReleased: false,
  })
  const foreignDshSubdirBytes = encodeDshAclJournalV6({
    id: foreignDshSubdirProfile,
    sidValue: 'S-1-5-21-100-200-300-5002',
    app: false,
    workspace: path.join(base, 'foreign-dsh-subdir-ws'),
    readOnly: true,
    deniedPaths: [],
    extraReadPaths: [],
    restoreLabel: false,
    originalLabel: '',
    skipWorkspaceAcl: false,
    nullDaclPaths: [],
    workspaceFileId: '305419896:0:778',
    deniedFileIds: [],
    extraReadFileIds: [],
    nullDaclFileIds: [],
    workspaceLabelReleased: false,
  })
  const foreignOcRootBytes = encodeOpenCodeAclJournalV6({
    id: foreignOcRootProfile,
    sidValue: 'S-1-5-21-100-200-300-5003',
    app: false,
    workspace: path.join(base, 'foreign-opencode-root-ws'),
    readOnly: true,
    deniedPaths: [],
    extraReadPaths: [],
    restoreLabel: false,
    originalLabel: '',
    skipWorkspaceAcl: false,
    nullDaclPaths: [],
    workspaceFileId: '305419896:0:888',
    deniedFileIds: [],
    extraReadFileIds: [],
    workspaceWasNullDacl: false,
    deniedWasNullDacl: [],
    extraReadWasNullDacl: [],
    workspaceLabelReleased: false,
  })
  const foreignDshRootBytes = encodeDshAclJournalV6({
    id: foreignDshRootProfile,
    sidValue: 'S-1-5-21-100-200-300-5004',
    app: false,
    workspace: path.join(base, 'foreign-dsh-root-ws'),
    readOnly: true,
    deniedPaths: [],
    extraReadPaths: [],
    restoreLabel: false,
    originalLabel: '',
    skipWorkspaceAcl: false,
    nullDaclPaths: [],
    workspaceFileId: '305419896:0:889',
    deniedFileIds: [],
    extraReadFileIds: [],
    nullDaclFileIds: [],
    workspaceLabelReleased: false,
  })
  const ambiguousRootBytes = encodeAmbiguousSharedPrefixAclV3({
    id: ambiguousRootProfile,
    sidValue: 'S-1-5-21-100-200-300-5005',
    app: false,
    workspace: path.join(base, 'ambiguous-ancient-shared-prefix-ws'),
    readOnly: true,
    restoreLabel: false,
    originalLabel: '',
  })
  const foreignRootProtectBytes = encodeProtectLedgerUfpl2({
    profile: foreignRootProtectProfile,
    stateDirectory: expectedSidDir,
    entries: [{ targetPath: path.join(base, 'foreign-protected-private'), fileId: '305419896:0:999' }],
  })

  const preservedFixtures = [
    [foreignOcSubdirPath, foreignOcSubdirBytes, 'OpenCode v6 in <SID>\\opencode'],
    [foreignDshSubdirPath, foreignDshSubdirBytes, 'DSH v6 in <SID>\\dsh'],
    [foreignOcRootPath, foreignOcRootBytes, 'OpenCode v6 in shared root <SID>'],
    [foreignDshRootPath, foreignDshRootBytes, 'DSH v6 in shared root <SID>'],
    [ambiguousRootPath, ambiguousRootBytes, 'Ambiguous ancient shared-prefix v3 .acl in shared root <SID>'],
    [foreignRootProtectPath, foreignRootProtectBytes, 'Foreign UFPL2 .protect in shared root <SID>'],
  ]
  for (const [p, bytes] of preservedFixtures) {
    createdFixtures.push(p)
    fs.writeFileSync(p, bytes)
  }

  // Permanently delete crashWs and crashLegacyWs, and PROVE OpenFileById returns ERR=87
  // BEFORE launching the recovering WindowsLauncher.exe!
  fs.rmSync(crashWs, { recursive: true, force: true })
  fs.rmSync(crashLegacyWs, { recursive: true, force: true })
  assert.equal(fs.existsSync(crashWs), false)
  assert.equal(fs.existsSync(crashLegacyWs), false)
  const crashVolRoot = path.parse(crashWsReal).root
  assertDeletedFidReturnsErr87(crashVolRoot, crashWsFid, 'CRASH_WS')
  assertDeletedFidReturnsErr87(crashVolRoot, crashSecretFid, 'CRASH_SECRET')
  assertDeletedFidReturnsErr87(path.parse(crashLegacyWsReal).root, crashLegacyWsFid, 'CRASH_LEGACY_WS')

  // Now launch a fresh real LPAC grep in ws2: Pi MUST sweep & retire BOTH stale crash
  // journals (pi + affirmatively-owned legacy root), succeed cleanly, AND leave ALL 6
  // foreign/ambiguous fixtures byte-for-byte untouched!
  const ws2 = path.join(base, 'ws2')
  const proj2 = path.join(ws2, 'project')
  const store2 = path.join(ws2, 'storage')
  const dir2 = path.join(store2, 'unitflow')
  fs.mkdirSync(proj2, { recursive: true })
  fs.mkdirSync(dir2, { recursive: true })
  fs.writeFileSync(path.join(proj2, 'ok.txt'), 'AFTER_GRACEFUL_CAP_OK\n')
  const host2 = createPiHost({ projectRoot: proj2, storageRoot: store2, directory: dir2, storageFormat: 'files' })
  const scope2 = await host2.tools.createExecutionScope({ allowedTools: ['grep'] })
  try {
    const res2 = await scope2.executeTool({ name: 'grep', args: { pattern: 'AFTER_GRACEFUL_CAP_OK' } })
    assert.equal(res2.isError, false, res2.content)
    assert.match(res2.content, /AFTER_GRACEFUL_CAP_OK/)
    assert.equal(res2.value?.backend, backend1)
  } finally {
    scope2.dispose()
    await host2.storage.close()
  }

  assert.equal(fs.existsSync(stalePiJournalPath), false, 'Stale deleted-workspace Pi journal in <SID>\\pi MUST be retired via guarded NTFS 87 classifier')
  assert.equal(fs.existsSync(staleLegacyPiJournalPath), false, 'Stale deleted-workspace legacy Pi journal in root <SID> MUST be migrated & retired')
  for (const [p, beforeBytes, label] of preservedFixtures) {
    assert.equal(fs.existsSync(p), true, `${label} MUST remain untouched`)
    const afterBytes = fs.readFileSync(p)
    assert.equal(Buffer.compare(afterBytes, beforeBytes), 0, `${label} MUST be byte-for-byte unchanged`)
  }
})

// ---------------------------------------------------------------------------
// Shared binary journal encoders (Pi v6, OpenCode v6, DSH v6) used by both
// native Windows crash-recovery tests and deterministic cross-platform tests.
// ---------------------------------------------------------------------------
function encodeBinaryString(chunks, str) {
  const buf = Buffer.from(str, 'utf8')
  let len = buf.length
  const lenBytes = []
  do {
    let b = len & 0x7f
    len >>>= 7
    if (len > 0) b |= 0x80
    lenBytes.push(b)
  } while (len > 0)
  chunks.push(Buffer.from(lenBytes), buf)
}

function encodeInt32LE(chunks, n) {
  const b = Buffer.alloc(4)
  b.writeInt32LE(n, 0)
  chunks.push(b)
}

function encodePiAclJournalV6({
  id,
  sidValue,
  app = false,
  workspace,
  readOnly = true,
  deniedPaths = [],
  deniedFileIds = [],
  extraReadPaths = [],
  extraReadFileIds = [],
  restoreLabel = false,
  originalLabel = '',
  workspaceFileIdentity = '',
  workspaceLabelReleased = false,
}) {
  const chunks = []
  encodeBinaryString(chunks, id)
  encodeBinaryString(chunks, sidValue)
  chunks.push(Buffer.from([app ? 1 : 0]))
  encodeBinaryString(chunks, workspace)
  chunks.push(Buffer.from([readOnly ? 1 : 0]))
  encodeInt32LE(chunks, deniedPaths.length)
  for (const p of deniedPaths) encodeBinaryString(chunks, p)
  for (const p of extraReadPaths) encodeBinaryString(chunks, p)
  encodeBinaryString(chunks, '')
  chunks.push(Buffer.from([restoreLabel ? 1 : 0]))
  encodeBinaryString(chunks, originalLabel)
  encodeBinaryString(chunks, workspaceFileIdentity)
  encodeInt32LE(chunks, deniedFileIds.length)
  for (const fid of deniedFileIds) encodeBinaryString(chunks, fid)
  encodeInt32LE(chunks, extraReadFileIds.length)
  for (const fid of extraReadFileIds) encodeBinaryString(chunks, fid)
  chunks.push(Buffer.from([workspaceLabelReleased ? 1 : 0]))
  return Buffer.concat(chunks)
}

function encodeOpenCodeAclJournalV6({
  id,
  sidValue,
  app = false,
  workspace,
  readOnly = true,
  deniedPaths = [],
  extraReadPaths = [],
  restoreLabel = false,
  originalLabel = '',
  skipWorkspaceAcl = false,
  nullDaclPaths = [],
  workspaceFileId = '',
  deniedFileIds = [],
  extraReadFileIds = [],
  workspaceWasNullDacl = false,
  deniedWasNullDacl = [],
  extraReadWasNullDacl = [],
  workspaceLabelReleased = false,
}) {
  const chunks = []
  encodeBinaryString(chunks, id)
  encodeBinaryString(chunks, sidValue)
  chunks.push(Buffer.from([app ? 1 : 0]))
  encodeBinaryString(chunks, workspace)
  chunks.push(Buffer.from([readOnly ? 1 : 0]))
  encodeInt32LE(chunks, deniedPaths.length)
  for (const p of deniedPaths) encodeBinaryString(chunks, p)
  for (const p of extraReadPaths) encodeBinaryString(chunks, p)
  encodeBinaryString(chunks, '')
  chunks.push(Buffer.from([restoreLabel ? 1 : 0]))
  encodeBinaryString(chunks, originalLabel)
  chunks.push(Buffer.from([skipWorkspaceAcl ? 1 : 0]))
  encodeInt32LE(chunks, nullDaclPaths.length)
  for (const p of nullDaclPaths) encodeBinaryString(chunks, p)
  encodeBinaryString(chunks, workspaceFileId)
  encodeInt32LE(chunks, deniedFileIds.length)
  for (const fid of deniedFileIds) encodeBinaryString(chunks, fid)
  encodeInt32LE(chunks, extraReadFileIds.length)
  for (const fid of extraReadFileIds) encodeBinaryString(chunks, fid)
  chunks.push(Buffer.from([workspaceWasNullDacl ? 1 : 0]))
  encodeInt32LE(chunks, deniedWasNullDacl.length)
  for (const f of deniedWasNullDacl) chunks.push(Buffer.from([f ? 1 : 0]))
  encodeInt32LE(chunks, extraReadWasNullDacl.length)
  for (const f of extraReadWasNullDacl) chunks.push(Buffer.from([f ? 1 : 0]))
  chunks.push(Buffer.from([workspaceLabelReleased ? 1 : 0]))
  return Buffer.concat(chunks)
}

function encodeDshAclJournalV6({
  id,
  sidValue,
  app = false,
  workspace,
  readOnly = true,
  deniedPaths = [],
  extraReadPaths = [],
  restoreLabel = false,
  originalLabel = '',
  skipWorkspaceAcl = false,
  nullDaclPaths = [],
  workspaceFileId = '',
  deniedFileIds = [],
  extraReadFileIds = [],
  nullDaclFileIds = [],
  workspaceLabelReleased = false,
}) {
  const chunks = []
  encodeBinaryString(chunks, id)
  encodeBinaryString(chunks, sidValue)
  chunks.push(Buffer.from([app ? 1 : 0]))
  encodeBinaryString(chunks, workspace)
  chunks.push(Buffer.from([readOnly ? 1 : 0]))
  encodeInt32LE(chunks, deniedPaths.length)
  for (const p of deniedPaths) encodeBinaryString(chunks, p)
  for (const p of extraReadPaths) encodeBinaryString(chunks, p)
  encodeBinaryString(chunks, '')
  chunks.push(Buffer.from([restoreLabel ? 1 : 0]))
  encodeBinaryString(chunks, originalLabel)
  chunks.push(Buffer.from([skipWorkspaceAcl ? 1 : 0]))
  encodeInt32LE(chunks, nullDaclPaths.length)
  for (const p of nullDaclPaths) encodeBinaryString(chunks, p)
  encodeBinaryString(chunks, workspaceFileId)
  encodeInt32LE(chunks, deniedFileIds.length)
  for (const fid of deniedFileIds) encodeBinaryString(chunks, fid)
  encodeInt32LE(chunks, extraReadFileIds.length)
  for (const fid of extraReadFileIds) encodeBinaryString(chunks, fid)
  encodeInt32LE(chunks, nullDaclFileIds.length)
  for (const fid of nullDaclFileIds) encodeBinaryString(chunks, fid)
  chunks.push(Buffer.from([workspaceLabelReleased ? 1 : 0]))
  return Buffer.concat(chunks)
}

function encodeAmbiguousSharedPrefixAclV3({
  id,
  sidValue,
  app = false,
  workspace,
  readOnly = true,
  deniedPaths = [],
  extraReadPaths = [],
  restoreLabel = false,
  originalLabel = '',
}) {
  const chunks = []
  encodeBinaryString(chunks, id)
  encodeBinaryString(chunks, sidValue)
  chunks.push(Buffer.from([app ? 1 : 0]))
  encodeBinaryString(chunks, workspace)
  chunks.push(Buffer.from([readOnly ? 1 : 0]))
  encodeInt32LE(chunks, deniedPaths.length)
  for (const p of deniedPaths) encodeBinaryString(chunks, p)
  for (const p of extraReadPaths) encodeBinaryString(chunks, p)
  encodeBinaryString(chunks, '')
  chunks.push(Buffer.from([restoreLabel ? 1 : 0]))
  encodeBinaryString(chunks, originalLabel)
  return Buffer.concat(chunks)
}

function encodeProtectLedgerUfpl2({ profile, stateDirectory, entries = [] }) {
  const chunks = []
  encodeBinaryString(chunks, 'UFPL2')
  encodeInt32LE(chunks, 2)
  encodeBinaryString(chunks, profile)
  encodeBinaryString(chunks, stateDirectory)
  encodeInt32LE(chunks, entries.length)
  for (const entry of entries) {
    encodeBinaryString(chunks, entry.targetPath)
    encodeBinaryString(chunks, entry.fileId)
  }
  return Buffer.concat(chunks)
}

// ---------------------------------------------------------------------------
// 7. Scheme A deterministic cross-platform verification:
//    (A1) Zero object ID rejection (64-bit & 128-bit) while allowing 0 serial
//         with nonzero object ID.
//    (A2/A3) Guarded NTFS-only 87 classifier: self-probe, attr-only retry,
//            incomplete volume queries, fast-path inconclusive propagation,
//            strict 7-step precedence & uniqueness before Found, delete-pending
//            5 & access-denied precedence, ReFS 87 fail-closed, duplicate
//            matching volume serials (>1) fail-closed, and unique mounted NTFS
//            volume guarded 87 retirement.
//    (B/J2) Producer-isolated <SID>\pi journals, read-only schema classification
//           strictly separated from UndoCore, affirmative Pi ownership on shared
//           legacy root <SID>, no orphan .protect sweep on shared root <SID>,
//           and preservation of foreign OpenCode/DSH & ambiguous legacy files.
// ---------------------------------------------------------------------------
test('[Scheme A] Guarded NTFS-only 87 crash-recovery classifier and J2 producer-isolated journal isolation', () => {
  const cs = csSource()

  // --- Static verification of A1, A2, A3, P1-1..P1-3, P2, and J2 ---
  const hasValidBody = cs.slice(
    cs.indexOf('static bool HasValidFileIdentity('),
    cs.indexOf('static bool HasValidFileId128('),
  )
  assert.match(hasValidBody, /return info\.FileIndexHigh != 0u \|\| info\.FileIndexLow != 0u;/)
  assert.doesNotMatch(hasValidBody, /VolumeSerialNumber != 0u/)

  const tryParseBody = cs.slice(
    cs.indexOf('static bool TryParseFileIdentity('),
    cs.indexOf('static bool TryParseFileIdentity128('),
  )
  assert.match(tryParseBody, /return fileIndexHigh != 0u \|\| fileIndexLow != 0u;/)
  assert.doesNotMatch(tryParseBody, /volumeSerial != 0u/)

  const selfProbeBody = cs.slice(
    cs.indexOf('static bool TryVerifyNtfsVolumeSelfProbe('),
    cs.indexOf('static bool TryOpenObjectOnVolumeHandle('),
  )
  assert.ok(selfProbeBody.length > 0)
  assert.match(selfProbeBody, /var selfDesc = new FILE_ID_DESCRIPTOR\(\);/)
  assert.match(selfProbeBody, /selfDesc\.dwSize = \(uint\)Marshal\.SizeOf\(typeof\(FILE_ID_DESCRIPTOR\)\);/)
  assert.match(selfProbeBody, /selfDesc\.Type = ExtendedFileIdType;/)
  assert.match(selfProbeBody, /selfDesc\.Type = FileIdType;/)
  assert.match(selfProbeBody, /volInfo\.FileIndexHigh/)
  assert.match(selfProbeBody, /volFid128\.FileIdLow/)
  assert.doesNotMatch(selfProbeBody, /0x5\b/, 'Self-probe MUST use live volume root ID, NEVER hardcoded 0x5')
  assert.match(selfProbeBody, /finally\s*\{\s*CloseHandle\(selfHandle\);\s*\}/s)

  const onVolBody = cs.slice(
    cs.indexOf('static bool TryOpenObjectOnVolumeHandle('),
    cs.indexOf('static bool TryOpenPinnedDirectoryByFileIdentity('),
  )
  assert.match(
    onVolBody,
    /RecordByIdOpenDetail\("fsNameErr="[\s\S]*?outcome = VolumeByIdProbeOutcome\.InconclusiveOnMatchingVolume;/s,
    'TryGetVolumeFileSystemName failure (non-5) MUST return InconclusiveOnMatchingVolume, NEVER NotMatchingVolume',
  )
  assert.match(
    onVolBody,
    /RecordByIdOpenDetail\("fs=" \+ fsName \+ ",volFid128Err="[\s\S]*?outcome = VolumeByIdProbeOutcome\.InconclusiveOnMatchingVolume;/s,
    'NTFS 128-bit FileIdInfo failure MUST return InconclusiveOnMatchingVolume, NEVER NotMatchingVolume',
  )

  const pinnedBody = cs.slice(
    cs.indexOf('static bool TryOpenPinnedObjectByFileIdentity('),
    cs.indexOf('static bool TryResolveLivePathByFileIdentity('),
  )
  assert.ok(pinnedBody.length > 0)
  // Fast path MUST NOT early-return Found, throw matching-volume error 5, or adjudicate deletion!
  const fastPathSection = pinnedBody.slice(0, pinnedBody.indexOf('FindFirstVolumeW('))
  const fastPathCode = fastPathSection.replace(/\/\/[^\n]*/g, '')
  assert.doesNotMatch(fastPathCode, /ConfirmedDeletedOnMatchingVolume/, 'Fast path MUST NOT adjudicate deletion without full mounted-volume enumeration')
  assert.doesNotMatch(fastPathCode, /status = ByIdOpenStatus\.Found;\s*return true;/s, 'Fast path MUST NOT return Found before volume uniqueness enumeration')
  assert.match(fastPathSection, /sawFastFound = true;\s*fastHandle\.Dispose\(\);/s, 'Fast path Found MUST record sawFastFound = true and dispose fastHandle before full enumeration')
  assert.match(fastPathSection, /else if \(fastOutcome == VolumeByIdProbeOutcome\.InconclusiveOnMatchingVolume\)\s*\{[\s\S]*?sawInconclusiveOnMatchingVolume = true;/s, 'Fast path MUST propagate InconclusiveOnMatchingVolume into sawInconclusiveOnMatchingVolume')
  assert.match(fastPathSection, /if \(matchingAccessDenied == null\) matchingAccessDenied = ex;/, 'Fast path MUST capture matching-volume UnauthorizedAccessException rather than throwing early')

  // Full enumeration loop MUST NOT ignore GetVolumeInformationW failures, return Found early, or throw matching-volume error 5 mid-loop!
  const enumLoopSection = pinnedBody.slice(
    pinnedBody.indexOf('FindFirstVolumeW('),
    pinnedBody.indexOf('FindVolumeClose(findHandle);'),
  )
  assert.doesNotMatch(enumLoopSection, /status = ByIdOpenStatus\.Found;\s*return true;/s, 'Enumeration loop MUST NOT return Found before checking all mounted volumes for uniqueness')
  assert.match(enumLoopSection, /if \(foundHandle == null\)\s*\{\s*foundHandle = candidateHandle;\s*\}\s*else\s*\{\s*candidateHandle\.Dispose\(\);\s*\}/s, 'Enumeration loop MUST retain at most one foundHandle and dispose duplicates')
  assert.match(enumLoopSection, /if \(matchingAccessDenied == null\) matchingAccessDenied = ex;/, 'Enumeration loop MUST capture matching-volume UnauthorizedAccessException instead of throwing mid-loop')
  assert.match(enumLoopSection, /int vErr = Marshal\.GetLastWin32Error\(\);\s*if \(vErr == 5\)\s*\{\s*enumAccessDenied = true;\s*\}\s*else\s*\{[\s\S]*?sawInconclusiveOnMatchingVolume = true;/s, 'GetVolumeInformationW failure MUST set enumAccessDenied on 5 and sawInconclusiveOnMatchingVolume otherwise')

  assert.match(pinnedBody, /new Dictionary<string, bool>\(StringComparer\.OrdinalIgnoreCase\)/)
  assert.match(pinnedBody, /int matchingMountedVolumeCount = 0;/)
  assert.match(pinnedBody, /bool sawFastFound = false;/)
  assert.match(pinnedBody, /bool sawConfirmedDeleted = false;/)
  assert.match(pinnedBody, /bool sawGuardedNtfsDeleted = false;/)
  assert.match(pinnedBody, /bool sawInconclusiveOnMatchingVolume = false;/)
  assert.match(pinnedBody, /if \(nextErr != 18\)/)
  const postEnumSection = pinnedBody.slice(pinnedBody.indexOf('FindVolumeClose(findHandle);'))
  const idxBlocked = postEnumSection.indexOf('if (blockedReparseOnMatchingVolume)')
  const idxUnexp = postEnumSection.indexOf('if (unexpectedTargetOnMatchingVolume)')
  const idxDenied = postEnumSection.indexOf('if (matchingAccessDenied != null || fastPathAccessDenied || enumAccessDenied)')
  const idxInconc = postEnumSection.indexOf('if (sawInconclusiveOnMatchingVolume)')
  const idxFound = postEnumSection.indexOf('if (foundHandle != null && matchingMountedVolumeCount == 1)')
  const idxPromote = postEnumSection.indexOf('if (!sawFastFound && (sawConfirmedDeleted || sawGuardedNtfsDeleted) && matchingMountedVolumeCount == 1)')
  assert.ok(
    idxBlocked > 0 && idxUnexp > idxBlocked && idxDenied > idxUnexp && idxInconc > idxDenied && idxFound > idxInconc && idxPromote > idxFound,
    'Final 7-step precedence MUST be BlockedReparse > UnexpectedTarget > AccessDenied > Inconclusive > Unique Found > Unique Confirmed/Guarded Deleted > VolumeUnavailable',
  )

  const userDirBlock = cs.slice(
    cs.indexOf('static string UserGrantsDirectory()'),
    cs.indexOf('static string SharedGrantsDirectory()'),
  )
  assert.match(userDirBlock, /static string UserJournalDirectory\(string userDirectory\)/)
  assert.match(userDirBlock, /Path\.Combine\(userDirectory,\s*"pi"\)/)
  assert.match(userDirBlock, /Directory\.CreateDirectory\(dir,\s*BuildUserGrantsDirSecurity\(currentUserSid\)\)/)
  assert.match(userDirBlock, /VerifyUserGrantsDirectorySecurity\(dir\)/)

  const readJournalBlock = cs.slice(
    cs.indexOf('static AclJournalData ReadAclJournal('),
    cs.indexOf('static void Undo('),
  )
  assert.match(readJournalBlock, /if \(journal\.Position != journal\.Length\)/)
  assert.match(readJournalBlock, /ForeignJournalFormatException/)
  assert.match(readJournalBlock, /bool hasAffirmativePiSchema =\s*sawSentinel &&\s*IsStrictPiJournalFileIdentity\(expectedFileIdentity\) &&\s*hasPerEntryFileIds;/s)

  const sweepBlock = cs.slice(
    cs.indexOf('static void SweepStaleJournals('),
    cs.indexOf('sealed class PrivateProtectionState'),
  )
  const sweepOnlyBlock = sweepBlock.slice(0, sweepBlock.indexOf('static bool TryClassifyLegacyRootPiJournal('))
  const sweepOnlyCode = sweepOnlyBlock.replace(/\/\/[^\n]*/g, '')
  assert.match(sweepOnlyCode, /static void SweepStaleJournals\(string journalDir,\s*string sharedDirectory,\s*bool skipForeignFormats\)/)
  assert.match(sweepOnlyCode, /isOwnedPi = TryClassifyLegacyRootPiJournal\(stale,\s*out preParsed\);/)
  assert.doesNotMatch(
    sweepOnlyCode,
    /catch \(ForeignJournalFormatException\)/,
    'SweepStaleJournals MUST strictly separate read-only classification from UndoAndDeleteJournal and NEVER catch ForeignJournalFormatException around UndoCore execution',
  )
  assert.match(
    sweepOnlyCode,
    /if \(!skipForeignFormats\)\s*\{\s*SweepOrphanPrivateProtections\(journalDir,\s*sharedDirectory\);\s*\}/s,
    'SweepOrphanPrivateProtections MUST NEVER run on shared legacy root <SID> (skipForeignFormats == true)',
  )

  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.match(provisionBody, /string journalDirectory = UserJournalDirectory\(userDirectory\);/)
  assert.match(provisionBody, /SweepStaleJournals\(journalDirectory,\s*sharedDirectory,\s*false\);/)
  assert.match(provisionBody, /SweepStaleJournals\(userDirectory,\s*sharedDirectory,\s*true\);/)
  assert.match(provisionBody, /string record = Path\.Combine\(journalDirectory,\s*profile \+ "\.acl"\);/)
  assert.match(provisionBody, /AcquirePrivateRootProtections\(sharedDirectory,\s*journalDirectory,/)

  // --- Deterministic simulation 1: A1 Zero object ID parser & validator ---
  function hasValidFileIdentity64({ volumeSerial, fileIndexHigh, fileIndexLow }) {
    void volumeSerial
    return fileIndexHigh !== 0 || fileIndexLow !== 0
  }
  function tryParseFileIdentity(str) {
    if (!str) return null
    if (str.startsWith('FID128:')) {
      const m = /^FID128:([0-9a-fA-F]{16}):([0-9a-fA-F]{32})$/.exec(str)
      if (!m) return null
      const vol64 = BigInt('0x' + m[1])
      const buf = Buffer.from(m[2], 'hex')
      const lo = buf.readBigUInt64LE(0)
      const hi = buf.readBigUInt64LE(8)
      if (lo === 0n && hi === 0n) return null
      return { is128: true, vol64, lo, hi }
    }
    const raw = str.startsWith('FID:') ? str.slice(4) : str
    const parts = raw.split(':')
    if (parts.length !== 3 || parts.some(p => !/^\d+$/.test(p))) return null
    const [vol32, hi, lo] = parts.map(Number)
    if (hi === 0 && lo === 0) return null
    return { is128: false, vol32, hi, lo }
  }
  function isStrictPiJournalFileIdentity(str) {
    if (!str) return false
    if (str.startsWith('FID128:')) return tryParseFileIdentity(str) !== null
    if (str.startsWith('FID:')) return false
    return tryParseFileIdentity(str) !== null
  }

  assert.equal(hasValidFileIdentity64({ volumeSerial: 123456, fileIndexHigh: 0, fileIndexLow: 0 }), false, 'Zero 64-bit object ID with nonzero volume serial MUST be rejected')
  assert.equal(hasValidFileIdentity64({ volumeSerial: 0, fileIndexHigh: 0, fileIndexLow: 5 }), true, 'Zero volume serial with nonzero object ID MUST be allowed')
  assert.equal(tryParseFileIdentity('123456:0:0'), null, 'Parser MUST reject 64-bit zero object ID even when serial != 0')
  assert.equal(tryParseFileIdentity('FID:123456:0:0'), null)
  assert.ok(tryParseFileIdentity('0:0:5'), 'Parser MUST allow 0 volume serial with nonzero 64-bit object ID')
  assert.equal(tryParseFileIdentity('FID128:0123456789abcdef:00000000000000000000000000000000'), null, 'Parser MUST reject 128-bit zero object ID')
  assert.ok(tryParseFileIdentity('FID128:0000000000000000:05000000000000000000000000000000'), 'Parser MUST allow 0 volume serial with nonzero 128-bit object ID')

  // --- Deterministic simulation 2: A2/A3 + P1-1/P1-2/P2 Guarded NTFS-only 87 classifier + full volume uniqueness & 7-step precedence ---
  const FILE_READ_ATTRIBUTES = 0x80
  const WRITE_DAC_ACCESS = 0x00060080

  function simulateTryOpenPinned({
    expectedFileIdentity,
    desiredAccess = WRITE_DAC_ACCESS,
    fastPath = null, // { openVolErr?, volume? }
    mountedVolumes = [], // [{ guid, fs, serial32, serial64, volInfoErr?, openVolErr?, fsNameErr?, fid128Err?, selfProbeOk, openErr, attrRetryResult, liveObj? }]
  }) {
    const parsed = tryParseFileIdentity(expectedFileIdentity)
    if (!parsed) return { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: 0 }

    let openHandles = 0
    function allocHandle(guid) {
      openHandles++
      return { guid, disposed: false, dispose() { if (!this.disposed) { this.disposed = true; openHandles-- } } }
    }

    function volumeSerialMatches(v) {
      if (v.fsNameErr || (parsed.is128 && v.fid128Err)) return false
      if (v.fs !== 'NTFS' && v.fs !== 'ReFS') return false
      return parsed.is128 ? v.serial64 === parsed.vol64 : (v.fs === 'NTFS' && v.serial32 === parsed.vol32)
    }

    function probeVolume(v) {
      if (v.fsNameErr) {
        if (v.fsNameErr === 5) throw Object.assign(new Error('FSNAME_ACCESS_DENIED_5'), { name: 'UnauthorizedAccessException' })
        return { status: 'VolumeUnavailable', outcome: 'InconclusiveOnMatchingVolume' }
      }
      if (v.fs !== 'NTFS' && v.fs !== 'ReFS') return { status: 'VolumeUnavailable', outcome: 'NotMatchingVolume' }
      if (parsed.is128 && v.fid128Err) {
        if (v.fid128Err === 5) throw Object.assign(new Error('FID128_ACCESS_DENIED_5'), { name: 'UnauthorizedAccessException' })
        if (v.fs === 'ReFS') throw new Error('REFS_FID128_IO_' + v.fid128Err)
        return { status: 'VolumeUnavailable', outcome: 'InconclusiveOnMatchingVolume' }
      }
      const serialMatches = parsed.is128
        ? v.serial64 === parsed.vol64
        : (v.fs === 'NTFS' && v.serial32 === parsed.vol32)
      if (!serialMatches) return { status: 'VolumeUnavailable', outcome: 'NotMatchingVolume' }
      if (v.liveObj) {
        if (v.liveObj.reparse) return { status: 'BlockedReparse', outcome: 'BlockedReparse' }
        if (v.liveObj.unexpected) return { status: 'UnexpectedTarget', outcome: 'UnexpectedTarget' }
        return { status: 'Found', outcome: 'Found', handle: allocHandle(v.guid) }
      }
      if (v.openErr === 2 || v.openErr === 3) {
        return { status: 'ConfirmedDeletedOnMatchingVolume', outcome: 'ConfirmedDeletedOnMatchingVolume' }
      }
      if (v.openErr === 5) throw Object.assign(new Error('ACCESS_DENIED_5'), { name: 'UnauthorizedAccessException' })
      if (v.openErr === 87) {
        if (v.fs !== 'NTFS') return { status: 'VolumeUnavailable', outcome: 'InconclusiveOnMatchingVolume' }
        if (!v.selfProbeOk) return { status: 'VolumeUnavailable', outcome: 'InconclusiveOnMatchingVolume' }
        if (desiredAccess !== FILE_READ_ATTRIBUTES) {
          if (v.attrRetryResult === 'live') return { status: 'VolumeUnavailable', outcome: 'InconclusiveOnMatchingVolume' }
          if (v.attrRetryResult === 5) throw Object.assign(new Error('ACCESS_DENIED_ATTR_5'), { name: 'UnauthorizedAccessException' })
          if (v.attrRetryResult === 2 || v.attrRetryResult === 3) {
            return { status: 'ConfirmedDeletedOnMatchingVolume', outcome: 'ConfirmedDeletedOnMatchingVolume' }
          }
          if (v.attrRetryResult === 87) {
            return { status: 'VolumeUnavailable', outcome: 'GuardedNtfsDeletedCandidate' }
          }
          throw new Error('IO_ATTR_' + v.attrRetryResult)
        }
        return { status: 'VolumeUnavailable', outcome: 'GuardedNtfsDeletedCandidate' }
      }
      throw new Error('IO_OPEN_' + v.openErr)
    }

    let fastPathAccessDenied = false
    let sawFastFound = false
    let sawInconclusiveOnMatchingVolume = false
    let blockedReparseOnMatchingVolume = false
    let unexpectedTargetOnMatchingVolume = false
    let matchingAccessDenied = null

    if (fastPath) {
      if (fastPath.openVolErr === 5) {
        fastPathAccessDenied = true
      } else if (fastPath.volume) {
        try {
          const fastRes = probeVolume(fastPath.volume)
          if (fastRes.status === 'Found') {
            sawFastFound = true
            fastRes.handle.dispose()
          } else if (fastRes.outcome === 'BlockedReparse') {
            blockedReparseOnMatchingVolume = true
          } else if (fastRes.outcome === 'UnexpectedTarget') {
            unexpectedTargetOnMatchingVolume = true
          } else if (fastRes.outcome === 'InconclusiveOnMatchingVolume') {
            sawInconclusiveOnMatchingVolume = true
          }
        } catch (ex) {
          if (ex?.name === 'UnauthorizedAccessException') {
            if (volumeSerialMatches(fastPath.volume)) {
              if (!matchingAccessDenied) matchingAccessDenied = ex
            } else {
              fastPathAccessDenied = true
            }
          } else {
            throw ex
          }
        }
      }
    }

    const seenMatching = new Set()
    let matchingMountedVolumeCount = 0
    let sawConfirmedDeleted = false
    let sawGuardedNtfsDeleted = false
    let enumAccessDenied = false
    let foundHandle = null

    for (const v of mountedVolumes) {
      if (v.volInfoErr) {
        if (v.volInfoErr === 5) enumAccessDenied = true
        else sawInconclusiveOnMatchingVolume = true
        continue
      }
      const candidateVolume = parsed.is128
        ? (v.fs === 'NTFS' || v.fs === 'ReFS')
        : (v.fs === 'NTFS' && v.serial32 === parsed.vol32)
      if (!candidateVolume) continue
      if (v.openVolErr) {
        if (v.openVolErr === 5) enumAccessDenied = true
        else sawInconclusiveOnMatchingVolume = true
        continue
      }
      try {
        const res = probeVolume(v)
        const key = v.guid.toLowerCase()
        if (res.status === 'Found') {
          if (!seenMatching.has(key)) {
            seenMatching.add(key)
            matchingMountedVolumeCount++
          }
          if (foundHandle === null) foundHandle = res.handle
          else res.handle.dispose()
        } else if (res.outcome !== 'NotMatchingVolume') {
          if (res.outcome === 'InconclusiveOnMatchingVolume') {
            sawInconclusiveOnMatchingVolume = true
          } else {
            if (!seenMatching.has(key)) {
              seenMatching.add(key)
              matchingMountedVolumeCount++
            }
            if (res.outcome === 'BlockedReparse') blockedReparseOnMatchingVolume = true
            else if (res.outcome === 'UnexpectedTarget') unexpectedTargetOnMatchingVolume = true
            else if (res.outcome === 'ConfirmedDeletedOnMatchingVolume') sawConfirmedDeleted = true
            else if (res.outcome === 'GuardedNtfsDeletedCandidate') sawGuardedNtfsDeleted = true
          }
        }
      } catch (ex) {
        if (ex?.name === 'UnauthorizedAccessException') {
          if (volumeSerialMatches(v)) {
            const key = v.guid.toLowerCase()
            if (!seenMatching.has(key)) {
              seenMatching.add(key)
              matchingMountedVolumeCount++
            }
            if (!matchingAccessDenied) matchingAccessDenied = ex
          } else {
            enumAccessDenied = true
          }
        } else {
          if (foundHandle) foundHandle.dispose()
          throw ex
        }
      }
    }

    if (blockedReparseOnMatchingVolume) {
      if (foundHandle) foundHandle.dispose()
      return { status: 'BlockedReparse', journalRetired: false, leakedHandles: openHandles }
    }
    if (unexpectedTargetOnMatchingVolume) {
      if (foundHandle) foundHandle.dispose()
      return { status: 'UnexpectedTarget', journalRetired: false, leakedHandles: openHandles }
    }
    if (matchingAccessDenied || fastPathAccessDenied || enumAccessDenied) {
      if (foundHandle) foundHandle.dispose()
      assert.equal(openHandles, 0, 'Must dispose foundHandle before throwing UnauthorizedAccessException')
      if (matchingAccessDenied) throw matchingAccessDenied
      throw Object.assign(new Error('VOLUME_ENUM_ACCESS_DENIED'), { name: 'UnauthorizedAccessException' })
    }
    if (sawInconclusiveOnMatchingVolume) {
      if (foundHandle) foundHandle.dispose()
      return { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: openHandles }
    }
    if (foundHandle && matchingMountedVolumeCount === 1) {
      foundHandle.dispose() // caller closes returned handle
      return { status: 'Found', journalRetired: false, leakedHandles: openHandles }
    }
    if (foundHandle) foundHandle.dispose()
    if (!sawFastFound && (sawConfirmedDeleted || sawGuardedNtfsDeleted) && matchingMountedVolumeCount === 1) {
      return { status: 'ConfirmedDeletedOnMatchingVolume', journalRetired: true, leakedHandles: openHandles }
    }
    return { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: openHandles }
  }

  const fid64 = '305419896:0:12345'
  const fid128 = 'FID128:0000000012345678:39300000000000000000000000000000'

  // Case 1: Zero object ID -> VolumeUnavailable (journal preserved)
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: '305419896:0:0',
    mountedVolumes: [{ guid: '\\\\?\\Volume{a}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 87 }],
  }), { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: 0 })

  // Case 2: Failed self-probe -> VolumeUnavailable (journal preserved)
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    mountedVolumes: [{ guid: '\\\\?\\Volume{a}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: false, openErr: 87, attrRetryResult: 87 }],
  }), { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: 0 })

  // Case 3: Live attr-only retry (enum AND fast-path!) -> VolumeUnavailable (NEVER deleted, journal preserved)
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    desiredAccess: WRITE_DAC_ACCESS,
    mountedVolumes: [{ guid: '\\\\?\\Volume{a}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 'live' }],
  }), { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: 0 })
  // Astra P1-2: Fast-path live attr-only retry MUST NOT be discarded even if subsequent GUID enumeration returns 87 or 2/3!
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    desiredAccess: WRITE_DAC_ACCESS,
    fastPath: { volume: { guid: 'C:\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 'live' } },
    mountedVolumes: [{ guid: '\\\\?\\Volume{a}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 87 }],
  }), { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: 0 })

  // Case 4a/4b/4c: Delete-pending 5 & access-denied precedence over deletion
  assert.throws(() => simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    mountedVolumes: [{ guid: '\\\\?\\Volume{a}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 5 }],
  }), { name: 'UnauthorizedAccessException' })
  assert.throws(() => simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    desiredAccess: WRITE_DAC_ACCESS,
    mountedVolumes: [{ guid: '\\\\?\\Volume{a}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 5 }],
  }), { name: 'UnauthorizedAccessException' })
  assert.throws(() => simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    mountedVolumes: [
      { guid: '\\\\?\\Volume{a}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 87 },
      { guid: '\\\\?\\Volume{b}\\', fs: 'NTFS', serial32: 305419896, openVolErr: 5 },
    ],
  }), { name: 'UnauthorizedAccessException' })

  // Astra P2: BlockedReparse & UnexpectedTarget take precedence OVER matching-volume error 5!
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    fastPath: { volume: { guid: 'C:\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 5 } },
    mountedVolumes: [
      { guid: '\\\\?\\Volume{a}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 5 },
      { guid: '\\\\?\\Volume{b}\\', fs: 'NTFS', serial32: 305419896, liveObj: { reparse: true } },
    ],
  }), { status: 'BlockedReparse', journalRetired: false, leakedHandles: 0 })
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    mountedVolumes: [
      { guid: '\\\\?\\Volume{a}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 5 },
      { guid: '\\\\?\\Volume{b}\\', fs: 'NTFS', serial32: 305419896, liveObj: { unexpected: true } },
    ],
  }), { status: 'UnexpectedTarget', journalRetired: false, leakedHandles: 0 })

  // Astra P1-1: Incomplete volume inspection MUST NEVER falsely confirm deletion or Found!
  assert.throws(() => simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    mountedVolumes: [
      { guid: '\\\\?\\Volume{a}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 87 },
      { guid: '\\\\?\\Volume{mystery}\\', volInfoErr: 5 },
    ],
  }), { name: 'UnauthorizedAccessException' })
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    mountedVolumes: [
      { guid: '\\\\?\\Volume{a}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 87 },
      { guid: '\\\\?\\Volume{notready}\\', volInfoErr: 21 },
    ],
  }), { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: 0 })
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid128,
    mountedVolumes: [
      { guid: '\\\\?\\Volume{a}\\', fs: 'NTFS', serial64: 0x12345678n, selfProbeOk: true, openErr: 87, attrRetryResult: 87 },
      { guid: '\\\\?\\Volume{ntfsNoFid128}\\', fs: 'NTFS', serial64: 0x99999999n, fid128Err: 50 },
    ],
  }), { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: 0 })
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    mountedVolumes: [
      { guid: '\\\\?\\Volume{a}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 87 },
      { guid: '\\\\?\\Volume{fsErr}\\', fs: 'NTFS', serial32: 305419896, fsNameErr: 31 },
    ],
  }), { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: 0 })

  // Case 5: ReFS 87 -> fail closed (VolumeUnavailable, journal preserved)
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid128,
    mountedVolumes: [{ guid: '\\\\?\\Volume{refs}\\', fs: 'ReFS', serial64: 0x12345678n, selfProbeOk: true, openErr: 87, attrRetryResult: 87 }],
  }), { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: 0 })

  // Case 6 & Astra P2: Duplicate matching volumes (>1) MUST fail closed for BOTH Deleted AND Found (zero handle leaks)!
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    fastPath: { volume: { guid: 'C:\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 87 } },
    mountedVolumes: [
      { guid: '\\\\?\\Volume{clone1}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 87 },
      { guid: '\\\\?\\Volume{clone2}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 87 },
    ],
  }), { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: 0 })
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    fastPath: { volume: { guid: 'C:\\', fs: 'NTFS', serial32: 305419896, liveObj: {} } },
    mountedVolumes: [
      { guid: '\\\\?\\Volume{clone1}\\', fs: 'NTFS', serial32: 305419896, liveObj: {} },
      { guid: '\\\\?\\Volume{clone2}\\', fs: 'NTFS', serial32: 305419896, liveObj: {} },
    ],
  }), { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: 0 })
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    fastPath: { volume: { guid: 'C:\\', fs: 'NTFS', serial32: 305419896, liveObj: {} } },
    mountedVolumes: [
      { guid: '\\\\?\\Volume{clone1}\\', fs: 'NTFS', serial32: 305419896, liveObj: {} },
      { guid: '\\\\?\\Volume{clone2}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 87 },
    ],
  }), { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: 0 })
  // Unique matching volume returning Found -> succeeds cleanly!
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    fastPath: { volume: { guid: 'C:\\', fs: 'NTFS', serial32: 305419896, liveObj: {} } },
    mountedVolumes: [
      { guid: '\\\\?\\Volume{other}\\', fs: 'NTFS', serial32: 999999, liveObj: {} },
      { guid: '\\\\?\\Volume{unique}\\', fs: 'NTFS', serial32: 305419896, liveObj: {} },
    ],
  }), { status: 'Found', journalRetired: false, leakedHandles: 0 })

  // Astra R2 P1: Verified fast-path live Found MUST NEVER be promoted to ConfirmedDeletedOnMatchingVolume
  // if enumeration subsequently sees guarded-87, error 2, or error 3 (returns VolumeUnavailable)!
  for (const [label, enumVol] of [
    ['guarded-87', { guid: '\\\\?\\Volume{unique}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 87 }],
    ['error-2', { guid: '\\\\?\\Volume{unique}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 2 }],
    ['error-3', { guid: '\\\\?\\Volume{unique}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 3 }],
  ]) {
    assert.deepEqual(simulateTryOpenPinned({
      expectedFileIdentity: fid64,
      fastPath: { volume: { guid: 'C:\\', fs: 'NTFS', serial32: 305419896, liveObj: {} } },
      mountedVolumes: [enumVol],
    }), { status: 'VolumeUnavailable', journalRetired: false, leakedHandles: 0 }, `Fast-path Found + enumerated ${label} MUST fail closed as VolumeUnavailable`)
  }

  // Case 7: Unique mounted NTFS volume with passing self-probe + attr-only 87 (or initial FILE_READ_ATTRIBUTES 87) -> retires cleanly!
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid64,
    desiredAccess: WRITE_DAC_ACCESS,
    fastPath: { volume: { guid: 'C:\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 87 } },
    mountedVolumes: [
      { guid: '\\\\?\\Volume{other}\\', fs: 'NTFS', serial32: 999999, selfProbeOk: true, openErr: 87, attrRetryResult: 87 },
      { guid: '\\\\?\\Volume{real}\\', fs: 'NTFS', serial32: 305419896, selfProbeOk: true, openErr: 87, attrRetryResult: 87 },
    ],
  }), { status: 'ConfirmedDeletedOnMatchingVolume', journalRetired: true, leakedHandles: 0 })
  assert.deepEqual(simulateTryOpenPinned({
    expectedFileIdentity: fid128,
    desiredAccess: FILE_READ_ATTRIBUTES,
    mountedVolumes: [
      { guid: '\\\\?\\Volume{real128}\\', fs: 'NTFS', serial64: 0x12345678n, selfProbeOk: true, openErr: 87 },
    ],
  }), { status: 'ConfirmedDeletedOnMatchingVolume', journalRetired: true, leakedHandles: 0 })

  // --- Deterministic simulation 3: J2 + P1-3 affirmative Pi ownership on shared legacy root ---
  function parseStrictPiJournal(buf) {
    let pos = 0
    const readBool = () => {
      if (buf.length - pos < 1) throw Object.assign(new Error('TRUNC_BOOL'), { foreign: true })
      const b = buf[pos++]
      if (b !== 0 && b !== 1) throw Object.assign(new Error('BAD_BOOL'), { foreign: true })
      return b === 1
    }
    const readStr = () => {
      let len = 0
      let shift = 0
      while (true) {
        if (shift >= 35 || pos >= buf.length) throw Object.assign(new Error('BAD_STR_LEN'), { foreign: true })
        const b = buf[pos++]
        len |= (b & 0x7f) << shift
        if ((b & 0x80) === 0) break
        shift += 7
      }
      if (len < 0 || len > buf.length - pos || len > 65536) throw Object.assign(new Error('OOB_STR'), { foreign: true })
      const s = buf.toString('utf8', pos, pos + len)
      pos += len
      return s
    }
    const readInt32 = () => {
      if (buf.length - pos < 4) throw Object.assign(new Error('TRUNC_I32'), { foreign: true })
      const v = buf.readInt32LE(pos)
      pos += 4
      return v
    }
    const validFidOrEmpty = s => s === '' || tryParseFileIdentity(s) !== null

    const id = readStr()
    const sid = readStr()
    if (!id || !/^S-1-/.test(sid)) throw Object.assign(new Error('BAD_HEADER'), { foreign: true })
    const app = readBool()
    const workspace = readStr()
    if (!workspace) throw Object.assign(new Error('EMPTY_WS'), { foreign: true })
    const readOnly = readBool()
    const count = readInt32()
    if (count < 0 || count > 4112) throw Object.assign(new Error('BAD_COUNT'), { foreign: true })
    const deniedPaths = []
    for (let i = 0; i < count; i++) deniedPaths.push(readStr())
    const extraReadPaths = []
    let restoreLabel = false
    let originalLabel = ''
    let expectedFileIdentity = ''
    let sawSentinel = false
    let hasPerEntryFileIds = false
    while (pos < buf.length) {
      const entry = readStr()
      if (entry.length === 0) {
        sawSentinel = true
        restoreLabel = readBool()
        originalLabel = readStr()
        if (pos < buf.length) {
          expectedFileIdentity = readStr()
          if (!validFidOrEmpty(expectedFileIdentity)) throw Object.assign(new Error('BAD_WS_FID'), { foreign: true })
        }
        if (pos < buf.length) {
          const deniedIdCount = readInt32()
          if (deniedIdCount < 0 || deniedIdCount > 4112 || deniedIdCount !== deniedPaths.length) {
            throw Object.assign(new Error('BAD_DENIED_FID_COUNT'), { foreign: true })
          }
          for (let i = 0; i < deniedIdCount; i++) {
            if (!validFidOrEmpty(readStr())) throw Object.assign(new Error('BAD_DENIED_FID'), { foreign: true })
          }
          const extraReadIdCount = readInt32()
          if (extraReadIdCount < 0 || extraReadIdCount > 4112 || extraReadIdCount !== extraReadPaths.length) {
            throw Object.assign(new Error('BAD_READ_FID_COUNT'), { foreign: true })
          }
          for (let i = 0; i < extraReadIdCount; i++) {
            if (!validFidOrEmpty(readStr())) throw Object.assign(new Error('BAD_READ_FID'), { foreign: true })
          }
          hasPerEntryFileIds = true
        }
        if (pos < buf.length) readBool()
        break
      }
      extraReadPaths.push(entry)
    }
    if (pos !== buf.length) throw Object.assign(new Error('TRAILING_BYTES'), { foreign: true })
    const hasAffirmativePiSchema = sawSentinel && isStrictPiJournalFileIdentity(expectedFileIdentity) && hasPerEntryFileIds
    return { id, sid, app, workspace, readOnly, deniedPaths, extraReadPaths, restoreLabel, originalLabel, expectedFileIdentity, hasAffirmativePiSchema }
  }
  function classifyLegacyRoot(buf) {
    try {
      const parsed = parseStrictPiJournal(buf)
      return parsed.hasAffirmativePiSchema ? parsed : null
    } catch (err) {
      if (err?.foreign) return null
      throw err
    }
  }

  const piBuf = encodePiAclJournalV6({
    id: 'UnitFlow.' + 'a'.repeat(32),
    sidValue: 'S-1-5-21-1-2-3-1001',
    workspace: 'C:\\Work\\pi-proj',
    deniedPaths: ['C:\\Work\\pi-proj\\.secret'],
    deniedFileIds: ['305419896:0:99'],
    workspaceFileIdentity: '305419896:0:77',
  })
  const parsedPiRoot = classifyLegacyRoot(piBuf)
  assert.ok(parsedPiRoot, 'Affirmatively-owned Pi v6 root journal MUST be accepted for migration')
  assert.equal(parsedPiRoot.expectedFileIdentity, '305419896:0:77')

  // Ambiguous ancient shared-prefix v3 journal & empty-WorkspaceFileIdentity Pi journal MUST be preserved untouched in shared root!
  const ambiguousV3Buf = encodeAmbiguousSharedPrefixAclV3({
    id: 'UnitFlow.' + 'f'.repeat(32),
    sidValue: 'S-1-5-21-1-2-3-1006',
    workspace: 'C:\\Work\\ancient-v3',
  })
  const emptyFidPiBuf = encodePiAclJournalV6({
    id: 'UnitFlow.' + '9'.repeat(32),
    sidValue: 'S-1-5-21-1-2-3-1007',
    workspace: 'C:\\Work\\empty-fid',
    workspaceFileIdentity: '',
  })
  assert.equal(classifyLegacyRoot(ambiguousV3Buf), null, 'Ambiguous ancient shared-prefix v3 root journal MUST be preserved untouched')
  assert.equal(classifyLegacyRoot(emptyFidPiBuf), null, 'Root journal with empty WorkspaceFileIdentity MUST be preserved untouched')
  // Inside Pi's own <SID>\pi directory, parseStrictPiJournal still supports legacy v3/empty-FID records cleanly!
  assert.equal(parseStrictPiJournal(ambiguousV3Buf).workspace, 'C:\\Work\\ancient-v3')

  // Foreign OpenCode v6 (with & without empty workspaceFileId), DSH v6, and ultra-old OC/DSH v3 MUST ALL be preserved untouched!
  const ocBufNormal = encodeOpenCodeAclJournalV6({
    id: 'UnitFlow.' + 'b'.repeat(32),
    sidValue: 'S-1-5-21-1-2-3-1002',
    workspace: 'C:\\Work\\oc-proj',
    workspaceFileId: '305419896:0:88',
  })
  const ocBufEmptyIds = encodeOpenCodeAclJournalV6({
    id: 'UnitFlow.' + 'c'.repeat(32),
    sidValue: 'S-1-5-21-1-2-3-1003',
    workspace: 'C:\\Work\\oc-empty',
    workspaceFileId: '',
  })
  const dshBuf = encodeDshAclJournalV6({
    id: 'UnitFlow.' + 'd'.repeat(32),
    sidValue: 'S-1-5-21-1-2-3-1004',
    workspace: 'C:\\Work\\dsh-proj',
    workspaceFileId: '305419896:0:99',
  })
  const ocV3Chunks = []
  encodeBinaryString(ocV3Chunks, 'UnitFlow.' + 'e'.repeat(32))
  encodeBinaryString(ocV3Chunks, 'S-1-5-21-1-2-3-1005')
  ocV3Chunks.push(Buffer.from([0]))
  encodeBinaryString(ocV3Chunks, 'C:\\Work\\oc-v3')
  ocV3Chunks.push(Buffer.from([1]))
  encodeInt32LE(ocV3Chunks, 0)
  encodeBinaryString(ocV3Chunks, '')
  ocV3Chunks.push(Buffer.from([0]))
  encodeBinaryString(ocV3Chunks, '')
  ocV3Chunks.push(Buffer.from([0])) // skipWorkspaceAcl=false
  encodeInt32LE(ocV3Chunks, 0) // nullCount=0
  const ocV3Buf = Buffer.concat(ocV3Chunks)

  for (const [label, buf] of [
    ['OpenCode v6 normal', ocBufNormal],
    ['OpenCode v6 empty IDs', ocBufEmptyIds],
    ['DSH v6', dshBuf],
    ['OpenCode/DSH v3 legacy', ocV3Buf],
    ['Random corrupt bytes', Buffer.from('NOT_A_PI_JOURNAL')],
  ]) {
    assert.equal(
      classifyLegacyRoot(buf),
      null,
      `Foreign journal "${label}" MUST be classified as non-Pi and preserved untouched in shared root`,
    )
    assert.throws(
      () => parseStrictPiJournal(buf),
      err => err?.foreign === true,
      `Foreign/corrupt journal "${label}" inside Pi's own <SID>\\pi MUST fail closed`,
    )
  }
})
