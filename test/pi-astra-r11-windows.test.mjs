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

const LOW = 'S:(ML;OICI;NW;;;LW)'
const MEDIUM = 'S:(ML;;NW;;;ME)'
const HIGH = 'S:(ML;;NW;;;HI)'

function isLowSddl(sddl) {
  if (!sddl) return false
  const upper = sddl.toUpperCase()
  return upper.includes(';LW)') || upper.includes(';S-1-16-4096)')
}

// ---------------------------------------------------------------------------
// 1. [Pi R11 #2 (P1)] SetLowIntegrityLabel MUST accept expectedFileIdentity
//    from Provision/AcquirePathState and verify FormatFileIdentity(info) ==
//    expectedFileIdentity on the EXACT pinned mutation handle BEFORE calling
//    SetSecurityInfo (never lowering a swapped directory B!).
// ---------------------------------------------------------------------------
test('[Pi R11 #2] SetLowIntegrityLabel verifies expectedFileIdentity on exact pinned handle before SetSecurityInfo and rejects directory swap A -> B', () => {
  const cs = csSource()

  const setLowBody = cs.slice(
    cs.indexOf('static void SetLowIntegrityLabel('),
    cs.indexOf('static bool IsValidMandatoryLabelSddl('),
  )
  assert.ok(setLowBody.length > 0, 'SetLowIntegrityLabel must exist')
  assert.match(setLowBody, /^static void SetLowIntegrityLabel\(string path,\s*string expectedFileIdentity\)/)
  assert.doesNotMatch(setLowBody, /Directory\.Exists\(/, 'SetLowIntegrityLabel must not gate on Directory.Exists')
  assert.doesNotMatch(setLowBody, /TryGetNtfsFileId\(/, 'SetLowIntegrityLabel must verify caller-supplied expectedFileIdentity, not re-derive from pathname')
  assert.match(
    setLowBody,
    /if \(String\.IsNullOrEmpty\(expectedFileIdentity\)\)\s*throw new IOException\("Refusing to apply Low Integrity mandatory label without a verified NTFS File-ID on " \+ path\);/s,
  )
  assert.match(
    setLowBody,
    /string pathHash = ComputeStateKeyFromIdentity\(expectedFileIdentity,\s*NormalizedExactPath\(path\)\);/,
    'SetLowIntegrityLabel must serialize on the journaled expectedFileIdentity mutex',
  )
  const pinHandleIdx = setLowBody.indexOf('CreateFileW(')
  const getInfoIdx = setLowBody.indexOf('GetFileInformationByHandle(handle, out info)')
  const eqCheckIdx = setLowBody.indexOf('!HandleMatchesExpectedFileIdentity(handle, info, expectedFileIdentity)') >= 0
    ? setLowBody.indexOf('!HandleMatchesExpectedFileIdentity(handle, info, expectedFileIdentity)')
    : setLowBody.indexOf('!String.Equals(FormatFileIdentity(info), expectedFileIdentity, StringComparison.Ordinal)')
  const setSecIdx = setLowBody.indexOf('SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION')
  assert.ok(
    pinHandleIdx > 0 && getInfoIdx > pinHandleIdx && eqCheckIdx > getInfoIdx && setSecIdx > eqCheckIdx,
    'SetLowIntegrityLabel MUST pin handle -> GetFileInformationByHandle -> compare FormatFileIdentity(info) == expectedFileIdentity -> SetSecurityInfo in strict order',
  )

  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.ok(provisionBody.length > 0)
  assert.match(
    provisionBody,
    /if \(setLabel\) SetLowIntegrityLabel\(workspace,\s*sharedState\.FileIdentity\);/,
    'Provision MUST pass journaled sharedState.FileIdentity into SetLowIntegrityLabel',
  )

  // Behavioral simulation reproducing Pi R11 #2 counterexample (swap A -> B after AcquirePathState).
  function createSwapSim() {
    const dirA = { fid: '100:0:1001', label: MEDIUM }
    const dirB = { fid: '100:0:2002', label: HIGH }
    let liveAtWorkspace = dirA
    const setSecurityCalls = []

    function setLowIntegrityLabel(workspacePath, expectedFileIdentity) {
      if (!expectedFileIdentity) {
        throw Object.assign(new Error('MISSING_EXPECTED_FILE_ID'), { code: 'EIO' })
      }
      // Pin current directory at workspacePath.
      const pinned = liveAtWorkspace
      if (!pinned) {
        throw Object.assign(new Error('WORKSPACE_MISSING'), { code: 'EIO' })
      }
      if (!pinned.fid) {
        throw Object.assign(new Error('INVALID_FILE_ID'), { code: 'EIO' })
      }
      if (pinned.fid !== expectedFileIdentity) {
        throw Object.assign(new Error('FILE_ID_MISMATCH'), { code: 'EIO' })
      }
      setSecurityCalls.push({ path: workspacePath, fid: pinned.fid })
      pinned.label = LOW
    }

    return {
      dirA,
      dirB,
      setSecurityCalls,
      swapToB() { liveAtWorkspace = dirB },
      setLowIntegrityLabel,
    }
  }

  // Attack: Acquire journals File-ID A, attacker swaps path to B before SetLowIntegrityLabel.
  {
    const sim = createSwapSim()
    const journaledFid = sim.dirA.fid
    sim.swapToB()
    assert.throws(
      () => sim.setLowIntegrityLabel('C:\\Data\\Work', journaledFid),
      /FILE_ID_MISMATCH/,
      'SetLowIntegrityLabel MUST throw IOException when pinned handle File-ID B != journaled File-ID A',
    )
    assert.equal(sim.dirB.label, HIGH, 'Swapped directory B MUST NOT have its integrity label lowered')
    assert.equal(sim.dirA.label, MEDIUM, 'Original directory A remains untouched')
    assert.equal(sim.setSecurityCalls.length, 0, 'SetSecurityInfo MUST NOT be invoked on File-ID mismatch')
  }

  // Empty expectedFileIdentity fails closed.
  {
    const sim = createSwapSim()
    assert.throws(
      () => sim.setLowIntegrityLabel('C:\\Data\\Work', ''),
      /MISSING_EXPECTED_FILE_ID/,
    )
    assert.equal(sim.dirA.label, MEDIUM)
    assert.equal(sim.setSecurityCalls.length, 0)
  }

  // Positive control: unswapped directory A matches journaled File-ID A and lowers cleanly.
  {
    const sim = createSwapSim()
    sim.setLowIntegrityLabel('C:\\Data\\Work', sim.dirA.fid)
    assert.equal(sim.dirA.label, LOW)
    assert.equal(sim.setSecurityCalls.length, 1)
    assert.equal(sim.setSecurityCalls[0].fid, '100:0:1001')
  }
})

// ---------------------------------------------------------------------------
// 2. [Pi R11 #3 (P1)] Merging loaded records in ReleasePathStateCore,
//    AcquirePathState, and SweepOrphanSharedStates MUST NEVER pair a verified
//    record's File-ID F with a File-ID-less legacy record's OriginalLabelSddl
//    or AppliedLowLabel!
// ---------------------------------------------------------------------------
test('[Pi R11 #3] MergeVerifiedLabelMetadata refuses unverified File-ID-less legacy OriginalLabel and AppliedLowLabel in Release, Acquire, and Sweep', () => {
  const cs = csSource()

  const mergeHelperBody = cs.slice(
    cs.indexOf('static void MergeVerifiedLabelMetadata('),
    cs.indexOf('static SharedPathState TryLoadMatchingLegacyState('),
  )
  assert.ok(mergeHelperBody.length > 0, 'MergeVerifiedLabelMetadata helper must exist')
  assert.match(mergeHelperBody, /if \(candidate == null \|\| !candidate\.AppliedLowLabel\) return;/)
  assert.match(mergeHelperBody, /if \(String\.IsNullOrEmpty\(candidate\.FileIdentity\)\) return;/)
  assert.match(
    mergeHelperBody,
    /if \(!String\.IsNullOrEmpty\(requiredFileIdentity\)\)\s*\{\s*if \(!FileIdentityMatchesPrimaryOr(?:Legacy64|Transitional128)\(candidate\.FileIdentity,\s*requiredFileIdentity,\s*(?:legacyNtfsFileIdentity64|transitionalNtfsFileIdentity128)\)\)\s*\{\s*return;\s*\}/s,
  )
  assert.match(
    mergeHelperBody,
    /String\.Equals\(labelRestoreFileIdentity,\s*(?:candidate\.FileIdentity|promotedId),\s*StringComparison\.Ordinal\)/,
    'Upgrading Low -> non-Low OriginalLabelSddl must require identical verified FileIdentity',
  )

  const acquireBody = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState('),
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
  )
  assert.match(acquireBody, /MergeVerifiedLabelMetadata\(state,\s*fileIdentity,(?:\s*(?:legacyFileIdentity64|transitionalFileIdentity128),)?\s*ref anyAppliedLowLabel,\s*ref effectiveOriginalLabel,\s*ref persistedLabelFileIdentity\);/)
  assert.match(acquireBody, /MergeVerifiedLabelMetadata\(peerState,\s*fileIdentity,(?:\s*(?:legacyFileIdentity64|transitionalFileIdentity128),)?\s*ref anyAppliedLowLabel,\s*ref effectiveOriginalLabel,\s*ref persistedLabelFileIdentity\);/)
  assert.match(acquireBody, /MergeVerifiedLabelMetadata\(legacyState,\s*fileIdentity,(?:\s*(?:legacyFileIdentity64|transitionalFileIdentity128),)?\s*ref anyAppliedLowLabel,\s*ref effectiveOriginalLabel,\s*ref persistedLabelFileIdentity\);/)

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.match(releaseBody, /MergeVerifiedLabelMetadata\(state,\s*requiredLabelId,(?:\s*(?:legacyNtfsFileIdentity64|transitionalNtfsFileIdentity128),)?\s*ref anyAppliedLowLabel,\s*ref effectiveOriginalLabel,\s*ref labelRestoreFileIdentity\);/)
  assert.match(releaseBody, /MergeVerifiedLabelMetadata\(legacyState,\s*requiredLegacyLabelId,(?:\s*(?:legacyNtfsFileIdentity64|transitionalNtfsFileIdentity128),)?\s*ref anyAppliedLowLabel,\s*ref effectiveOriginalLabel,\s*ref labelRestoreFileIdentity\);/)
  assert.match(releaseBody, /if \(anyAppliedLowLabel && !String\.IsNullOrEmpty\(labelRestoreFileIdentity\)\)/)
  assert.match(releaseBody, /string restoreTargetIdentity = labelRestoreFileIdentity;/)

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(sweepBody, /MergeVerifiedLabelMetadata\(state,\s*state\.FileIdentity,\s*ref anyAppliedLowLabel,\s*ref effectiveOriginalLabel,\s*ref labelRestoreFileIdentity\);/)
  assert.match(sweepBody, /MergeVerifiedLabelMetadata\(peerState,\s*requiredPeerFileId,\s*ref anyAppliedLowLabel,\s*ref effectiveOriginalLabel,\s*ref labelRestoreFileIdentity\);/)
  assert.match(sweepBody, /MergeVerifiedLabelMetadata\(fidState,\s*liveFid,(?:\s*(?:liveLegacyFid64|liveTransitionalFid128),)?\s*ref anyAppliedLowLabel,\s*ref effectiveOriginalLabel,\s*ref labelRestoreFileIdentity\);/)
  assert.match(sweepBody, /MergeVerifiedLabelMetadata\(legState,\s*liveFid,(?:\s*(?:liveLegacyFid64|liveTransitionalFid128),)?\s*ref anyAppliedLowLabel,\s*ref effectiveOriginalLabel,\s*ref labelRestoreFileIdentity\);/)

  // Exact behavioral model of MergeVerifiedLabelMetadata matching C# semantics.
  function mergeVerifiedLabelMetadata(records, requiredFileIdentity) {
    const acc = { anyAppliedLowLabel: false, effectiveOriginalLabel: '', labelRestoreFileIdentity: '' }
    for (const candidate of records) {
      if (!candidate || !candidate.appliedLowLabel) continue
      if (!candidate.fileIdentity) continue
      if (requiredFileIdentity && candidate.fileIdentity !== requiredFileIdentity) continue
      if (!acc.anyAppliedLowLabel) {
        acc.anyAppliedLowLabel = true
        acc.effectiveOriginalLabel = candidate.originalLabelSddl
        acc.labelRestoreFileIdentity = candidate.fileIdentity
      } else if (
        acc.labelRestoreFileIdentity === candidate.fileIdentity &&
        isLowSddl(acc.effectiveOriginalLabel) &&
        !isLowSddl(candidate.originalLabelSddl)
      ) {
        acc.effectiveOriginalLabel = candidate.originalLabelSddl
      }
    }
    return acc
  }

  const F = '100:0:500'
  const G = '100:0:999'

  // Counterexample 1: Verified record for F has OriginalLabel=Low + path-only legacy record has OriginalLabel=Medium!
  {
    const res1 = mergeVerifiedLabelMetadata([
      { fileIdentity: F, appliedLowLabel: true, originalLabelSddl: LOW },
      { fileIdentity: '', appliedLowLabel: true, originalLabelSddl: MEDIUM },
    ], F)
    assert.deepEqual(res1, { anyAppliedLowLabel: true, effectiveOriginalLabel: LOW, labelRestoreFileIdentity: F },
      'MUST NEVER upgrade verified F Low label using File-ID-less legacy Medium label')

    // Reverse record load order (legacy first, verified second):
    const res2 = mergeVerifiedLabelMetadata([
      { fileIdentity: '', appliedLowLabel: true, originalLabelSddl: MEDIUM },
      { fileIdentity: F, appliedLowLabel: true, originalLabelSddl: LOW },
    ], F)
    assert.deepEqual(res2, { anyAppliedLowLabel: true, effectiveOriginalLabel: LOW, labelRestoreFileIdentity: F },
      'MUST NEVER pair File-ID-less legacy Medium label with subsequent verified F record')
  }

  // Counterexample 2: Verified record for F has AppliedLowLabel=false + path-only legacy record has AppliedLowLabel=true, OriginalLabel=Medium!
  {
    const res = mergeVerifiedLabelMetadata([
      { fileIdentity: F, appliedLowLabel: false, originalLabelSddl: '' },
      { fileIdentity: '', appliedLowLabel: true, originalLabelSddl: MEDIUM },
    ], F)
    assert.deepEqual(res, { anyAppliedLowLabel: false, effectiveOriginalLabel: '', labelRestoreFileIdentity: '' },
      'MUST NEVER adopt AppliedLowLabel=true or OriginalLabel=Medium from File-ID-less legacy record')
  }

  // Counterexample 3: Distinct verified File-ID G cannot donate Medium to F!
  {
    const res = mergeVerifiedLabelMetadata([
      { fileIdentity: F, appliedLowLabel: true, originalLabelSddl: LOW },
      { fileIdentity: G, appliedLowLabel: true, originalLabelSddl: MEDIUM },
    ], F)
    assert.deepEqual(res, { anyAppliedLowLabel: true, effectiveOriginalLabel: LOW, labelRestoreFileIdentity: F })
  }

  // Positive control: TWO verified records BOTH carrying FileIdentity == F safely upgrade Low -> Medium!
  {
    const res = mergeVerifiedLabelMetadata([
      { fileIdentity: F, appliedLowLabel: true, originalLabelSddl: LOW },
      { fileIdentity: F, appliedLowLabel: true, originalLabelSddl: MEDIUM },
    ], F)
    assert.deepEqual(res, { anyAppliedLowLabel: true, effectiveOriginalLabel: MEDIUM, labelRestoreFileIdentity: F })
  }
})

// ---------------------------------------------------------------------------
// 3. [Pi R11 #4 (P1)] Transient workspace identity lookup error MUST NOT hide
//    a live legacy holder in MatchesLegacyPathState / TryResolveWorkspaceIdentity!
// ---------------------------------------------------------------------------
test('[Pi R11 #4] TryResolveWorkspaceIdentity and MatchesLegacyPathState propagate transient Win32 errors fail-closed without dropping live legacy holders', () => {
  const cs = csSource()

  const tryResolveBody = cs.slice(
    cs.indexOf('static bool TryResolveWorkspaceIdentity('),
    cs.indexOf('static string ComputeStateKeyFromIdentity('),
  )
  assert.ok(tryResolveBody.length > 0)
  assert.match(tryResolveBody, /if \(openErr == 2 \|\| openErr == 3\) return false;/)
  assert.match(tryResolveBody, /if \(openErr == 5\)\s*\{\s*throw new UnauthorizedAccessException\(/s)
  assert.match(tryResolveBody, /throw new IOException\("Failed to open workspace handle for identity lookup on "/)
  assert.match(tryResolveBody, /if \(infoErr == 2 \|\| infoErr == 3\) return false;/)
  assert.match(tryResolveBody, /if \(infoErr == 5\)\s*\{\s*throw new UnauthorizedAccessException\(/s)
  assert.match(tryResolveBody, /throw new IOException\("Failed to inspect workspace file identity on "/)
  assert.doesNotMatch(tryResolveBody, /if \(handle == INVALID_HANDLE_VALUE\) return false;/)
  assert.doesNotMatch(tryResolveBody, /if \(!GetFileInformationByHandle\(handle, out info\)\) return false;/)

  const matchIdentityBody = cs.slice(
    cs.indexOf('static bool StateMatchesWorkspaceIdentity('),
    cs.indexOf('static bool MatchesLegacyPathState('),
  )
  assert.doesNotMatch(matchIdentityBody, /catch \(IOException\)\s*\{\s*return false;\s*\}/s)
  assert.doesNotMatch(matchIdentityBody, /catch \(UnauthorizedAccessException\)\s*\{\s*return false;\s*\}/s)

  const matchLegacyBody = cs.slice(
    cs.indexOf('static bool MatchesLegacyPathState('),
    cs.indexOf('static bool StateMatchesPathHash('),
  )
  assert.ok(matchLegacyBody.length > 0)
  assert.match(matchLegacyBody, /bool resolved = TryResolveWorkspaceIdentity\(state\.CanonicalPath,\s*out stateFileIdentity,\s*out stateExactPath(?:,\s*out (?:stateLegacy64|stateTransitional128))?\);/)
  assert.doesNotMatch(
    matchLegacyBody,
    /catch \(IOException\)/,
    'MatchesLegacyPathState MUST NOT catch IOException and return false',
  )
  assert.doesNotMatch(
    matchLegacyBody,
    /catch \(UnauthorizedAccessException\)/,
    'MatchesLegacyPathState MUST NOT catch UnauthorizedAccessException and return false',
  )

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(
    sweepBody,
    /try \{ legMatched = MatchesLegacyPathState\(legState,\s*liveFid,\s*liveExact(?:,\s*(?:liveLegacyFid64|liveTransitionalFid128))?\); \}\s*catch \(UnauthorizedAccessException\) \{ hasUnreadableLegacySibling = true; continue; \}\s*catch \(IOException\) \{ hasUnreadableLegacySibling = true; continue; \}/s,
    'SweepOrphanSharedStates MUST preserve legacy sibling on transient MatchesLegacyPathState failure',
  )

  // Deterministic behavioral simulation: transient error on workspace lookup while legacy holder B is alive!
  function createLegacyIdentityFaultSim() {
    let win32OpenErr = 0
    let win32InfoErr = 0
    const workspace = { exactPath: 'C:\\Data\\Jobs', fid: '100:0:700', label: LOW }
    const fidHash = sha256Hex('FID:' + workspace.fid)
    const legacyHash = sha256Hex('C:\\DATA\\JOBS')
    const files = new Map([
      [fidHash, { canonicalPath: 'C:\\Data\\Jobs', fileIdentity: workspace.fid, originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ pid: 101, id: 'H1' }] }],
      [legacyHash, { canonicalPath: 'C:\\Data\\Jobs', fileIdentity: '', originalLabelSddl: MEDIUM, appliedLowLabel: true, holders: [{ pid: 202, id: 'H2' }] }],
    ])
    const livePids = new Set([101, 202])
    const restores = []

    function tryResolveWorkspaceIdentity(p) {
      if (win32OpenErr !== 0) {
        if (win32OpenErr === 2 || win32OpenErr === 3) return { resolved: false }
        if (win32OpenErr === 5) throw Object.assign(new Error('ACCESS_DENIED'), { name: 'UnauthorizedAccessException', nativeErrorCode: 5 })
        throw Object.assign(new Error('TRANSIENT_IO_' + win32OpenErr), { name: 'IOException', nativeErrorCode: win32OpenErr })
      }
      if (win32InfoErr !== 0) {
        if (win32InfoErr === 2 || win32InfoErr === 3) return { resolved: false }
        if (win32InfoErr === 5) throw Object.assign(new Error('ACCESS_DENIED_INFO'), { name: 'UnauthorizedAccessException', nativeErrorCode: 5 })
        throw Object.assign(new Error('TRANSIENT_INFO_' + win32InfoErr), { name: 'IOException', nativeErrorCode: win32InfoErr })
      }
      if (p === 'C:\\Data\\Jobs') return { resolved: true, fileIdentity: workspace.fid, exactPath: 'C:\\Data\\Jobs' }
      if (p === 'C:\\Data\\jobs') return { resolved: true, fileIdentity: '100:0:701', exactPath: 'C:\\Data\\jobs' }
      return { resolved: false }
    }

    function matchesLegacyPathState(st, expectedFid, expectedExact) {
      if (!st || !st.canonicalPath || !expectedExact) return false
      if (expectedFid) {
        if (st.fileIdentity) {
          return st.canonicalPath.toUpperCase() === expectedExact.toUpperCase() && st.fileIdentity === expectedFid
        }
        const r = tryResolveWorkspaceIdentity(st.canonicalPath)
        if (!r.resolved) return false
        if (r.exactPath.toUpperCase() !== expectedExact.toUpperCase()) return false
        return r.fileIdentity ? r.fileIdentity === expectedFid : r.exactPath === expectedExact
      }
      return !st.fileIdentity
    }

    function releaseH1() {
      livePids.delete(101)
      const combined = []
      const fidSt = files.get(fidHash)
      if (fidSt) combined.push(...fidSt.holders.filter(h => h.id !== 'H1' && livePids.has(h.pid)))
      const legSt = files.get(legacyHash)
      if (legSt && matchesLegacyPathState(legSt, workspace.fid, workspace.exactPath)) {
        combined.push(...legSt.holders.filter(h => h.id !== 'H1' && livePids.has(h.pid)))
      }
      if (combined.length === 0) {
        workspace.label = MEDIUM
        restores.push(MEDIUM)
        files.delete(fidHash)
        files.delete(legacyHash)
      }
      return combined
    }

    return {
      workspace,
      files,
      restores,
      setOpenErr(e) { win32OpenErr = e },
      setInfoErr(e) { win32InfoErr = e },
      matchesLegacyPathState,
      releaseH1,
    }
  }

  for (const errCode of [5, 31, 32, 1117]) {
    const sim = createLegacyIdentityFaultSim()
    sim.setOpenErr(errCode)
    assert.throws(
      () => sim.releaseH1(),
      err => err.nativeErrorCode === errCode,
      `Transient CreateFileW Win32 error ${errCode} MUST propagate fail-closed`,
    )
    assert.equal(sim.workspace.label, LOW, `Workspace MUST stay LOW when error ${errCode} occurs while H2 is alive`)
    assert.equal(sim.restores.length, 0)
    assert.equal(sim.files.size, 2, 'State files MUST be preserved on transient error')
  }

  {
    const sim = createLegacyIdentityFaultSim()
    sim.setInfoErr(31)
    assert.throws(() => sim.releaseH1(), /TRANSIENT_INFO_31/)
    assert.equal(sim.workspace.label, LOW)
    assert.equal(sim.files.size, 2)
  }

  // Definitive ERROR_FILE_NOT_FOUND (2) / ERROR_PATH_NOT_FOUND (3) or distinct case-sensitive sibling returns false cleanly.
  {
    const sim = createLegacyIdentityFaultSim()
    sim.setOpenErr(2)
    assert.equal(sim.matchesLegacyPathState({ canonicalPath: 'C:\\Data\\Jobs', fileIdentity: '' }, '100:0:700', 'C:\\Data\\Jobs'), false)
    sim.setOpenErr(3)
    assert.equal(sim.matchesLegacyPathState({ canonicalPath: 'C:\\Data\\Jobs', fileIdentity: '' }, '100:0:700', 'C:\\Data\\Jobs'), false)
    sim.setOpenErr(0)
    assert.equal(sim.matchesLegacyPathState({ canonicalPath: 'C:\\Data\\jobs', fileIdentity: '' }, '100:0:700', 'C:\\Data\\Jobs'), false,
      'Distinct case-sensitive sibling "jobs" MUST return false cleanly')
    assert.equal(sim.matchesLegacyPathState({ canonicalPath: 'C:\\Data\\Jobs', fileIdentity: '' }, '100:0:700', 'C:\\Data\\Jobs'), true)
  }
})

// ---------------------------------------------------------------------------
// 4. [Pi R11 #5 (P1)] Kernel-level Win32 OpenFileById restores Medium
//    integrity onto a renamed workspace (OldName -> NewName) during a SINGLE
//    holder's lifetime without stranding Low integrity or relabeling any
//    replacement directory at OldName!
// ---------------------------------------------------------------------------
test('[Pi R11 #5] OpenFileById pins and restores renamed workspace (OldName -> NewName) during a single holder lifetime, handles deletion/replacement/errors fail-closed', () => {
  const cs = csSource()

  // 1) Verify exact Win32 P/Invokes and 24-byte FILE_ID_DESCRIPTOR layout.
  assert.match(cs, /const int FileIdType = 0;/)
  assert.match(
    cs,
    /(?:\[StructLayout\(LayoutKind\.Sequential\)\]\s*struct FILE_ID_DESCRIPTOR \{\s*public uint dwSize;\s*public int Type;\s*public long FileId;\s*public long Reserved;\s*\}|\[StructLayout\(LayoutKind\.Explicit,\s*Size = 24\)\]\s*struct FILE_ID_DESCRIPTOR \{\s*\[FieldOffset\(0\)\] public uint dwSize;\s*\[FieldOffset\(4\)\] public int Type;\s*\[FieldOffset\(8\)\] public long FileId;\s*\[FieldOffset\(8\)\] public ulong ExtendedFileIdLow;\s*\[FieldOffset\(16\)\] public ulong ExtendedFileIdHigh;\s*\})/s,
    'FILE_ID_DESCRIPTOR must match 24-byte Win32 layout (dwSize:4 + Type:4 + 16-byte FileId/ExtendedFileId union)',
  )
  assert.match(
    cs,
    /\[DllImport\("kernel32", CharSet=CharSet\.Unicode, SetLastError=true\)\]\s*static extern bool GetVolumePathNameW\(string lpszFileName, StringBuilder lpszVolumePathName, uint cchBufferLength\);/s,
  )
  assert.match(
    cs,
    /\[DllImport\("kernel32", SetLastError=true\)\]\s*static extern IntPtr OpenFileById\(IntPtr hVolumeHint, ref FILE_ID_DESCRIPTOR lpFileId, uint dwDesiredAccess,\s*uint dwShareMode, IntPtr lpSecurityAttributes, uint dwFlagsAndAttributes\);/s,
  )

  // 2) Verify TryOpenPinnedDirectoryByFileIdentity implementation & error semantics.
  const openByIdBody = cs.slice(
    cs.indexOf('static bool TryParseFileIdentity('),
    cs.indexOf('static LiveIdentityStatus CheckLiveFileIdentity('),
  )
  assert.ok(openByIdBody.length > 0)
  assert.match(openByIdBody, /static bool TryOpenPinnedDirectoryByFileIdentity\(string referencePath,\s*string expectedFileIdentity,\s*uint desiredAccess,\s*out SafeFileHandle handle\)/)
  assert.match(openByIdBody, /GetVolumePathNameW\(fullPath,\s*volumeBuf,\s*\(uint\)volumeBuf\.Capacity\)/)
  assert.match(openByIdBody, /volInfo\.VolumeSerialNumber != (?:expectedVolSerial|parsed\.VolumeSerial32)/)
  assert.match(openByIdBody, /dwSize = \(uint\)Marshal\.SizeOf\(typeof\(FILE_ID_DESCRIPTOR\)\)[,;]/)
  assert.match(openByIdBody, /Type = FileIdType[,;]/)
  assert.match(openByIdBody, /FileId = unchecked\(\(\(long\)(?:fileIndexHigh|parsed\.FileIndexHigh) << 32\) \| \(long\)(?:fileIndexLow|parsed\.FileIndexLow)\)[,;]/)
  assert.match(openByIdBody, /OpenFileById\(\s*volumeHandle,\s*ref descriptor,\s*desiredAccess,\s*FILE_SHARE_READ \| FILE_SHARE_WRITE \| FILE_SHARE_DELETE,\s*IntPtr\.Zero,\s*FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT\)/s)
  assert.match(openByIdBody, /if \(openErr == 2 \|\| openErr == 3\)\s*\{\s*status = ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume;\s*outcome = VolumeByIdProbeOutcome\.ConfirmedDeletedOnMatchingVolume;\s*return false;\s*\}/s)
  assert.match(openByIdBody, /if \(openErr == 87\)[\s\S]*?if \(!isNtfs\)[\s\S]*?TryVerifyNtfsVolumeSelfProbe\(volumeHandle,\s*volumeLabel,\s*parsed,\s*volInfo,\s*volFid128\)[\s\S]*?outcome = VolumeByIdProbeOutcome\.GuardedNtfsDeletedCandidate;/s)
  assert.match(openByIdBody, /if \(openErr == 5\)\s*\{\s*throw new UnauthorizedAccessException\(/s)
  assert.match(openByIdBody, /if \(\(info\.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT\) != 0\)\s*\{\s*status = ByIdOpenStatus\.BlockedReparse;\s*outcome = VolumeByIdProbeOutcome\.BlockedReparse;\s*return false;\s*\}/s)
  assert.match(openByIdBody, /if \((?:requireDirectory && )?\(info\.FileAttributes & FILE_ATTRIBUTE_DIRECTORY\) == 0\)\s*\{\s*status = ByIdOpenStatus\.UnexpectedTarget;\s*outcome = VolumeByIdProbeOutcome\.UnexpectedTarget;\s*return false;\s*\}/s)
  assert.match(openByIdBody, /(?:!String\.Equals\(FormatFileIdentity\(info\),\s*normalizedExpected,\s*StringComparison\.Ordinal\)|!HandleMatchesExpectedFileIdentity\(rawHandle,\s*info,\s*normalizedExpected\))/)

  // 3) Verify wiring into RestoreMandatoryLabel, CheckLiveFileIdentity, ResolveLiveTargetPathForIdentity, ReleasePathStateCore, and SweepOrphanSharedStates.
  const restoreLabelBody = cs.slice(
    cs.indexOf('static void RestoreMandatoryLabelOnHandle('),
    cs.indexOf('static string NormalizedExactPath('),
  )
  assert.match(restoreLabelBody, /TryOpenPinnedDirectoryByFileIdentity\((?:path|referencePath),\s*(?:expectedFileIdentity|normalizedExpected),\s*(?:READ_CONTROL \| )?WRITE_OWNER \| FILE_READ_ATTRIBUTES,\s*out byIdHandle(?:,\s*out byIdStatus)?\)/)
  assert.match(restoreLabelBody, /(?:ApplyMandatoryLabelToPinnedHandle\(byIdHandle\.DangerousGetHandle\(\),\s*originalSddl\)|RestoreMandatoryLabelOnHandle\(byIdHandle,\s*originalSddl,\s*normalizedExpected\))/)

  const checkLiveBody = cs.slice(
    cs.indexOf('static LiveIdentityStatus CheckLiveFileIdentity('),
    cs.indexOf('static bool MatchesLiveFileIdentity('),
  )
  assert.match(checkLiveBody, /TryOpenPinnedDirectoryByFileIdentity\(targetPath,\s*(?:expectedFileIdentity|normalizedExpected),\s*FILE_READ_ATTRIBUTES,\s*out byIdHandle(?:,\s*out byIdStatus)?\)/)

  const resolveBody = cs.slice(
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
    cs.indexOf('static void ReleasePathState('),
  )
  assert.match(resolveBody, /TryResolveLivePathByFileIdentity\(primaryPath,\s*expectedFileIdentity,\s*out byIdPath(?:,\s*out byIdStatus)?\)/)
  assert.match(resolveBody, /TryResolveLivePathByFileIdentity\(primaryCanonical,\s*targetFileIdentity,\s*out byIdPath\)/)

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.match(releaseBody, /Try(?:ResolveLivePath|OpenPinnedDirectory)ByFileIdentity\(workspace,\s*expectedFileIdentity,/)

  // 4) Verify unsigned 64-bit FileId packing arithmetic (zero sign extension on bit 31!).
  {
    const hi = 0x0001ffff >>> 0
    const lo = 0x80000005 >>> 0
    const packed = (BigInt(hi) << 32n) | BigInt(lo)
    assert.equal(packed, 0x0001ffff80000005n)
    assert.equal(Number((packed >> 32n) & 0xffffffffn), hi)
    assert.equal(Number(packed & 0xffffffffn), lo)
  }

  // 5) End-to-end single-holder rename simulation with kernel-level OpenFileById table!
  function createOpenFileByIdSim() {
    const byPath = new Map()
    const byFileId = new Map() // vol:hi:lo -> directory object on volume
    const states = new Map()
    const livePids = new Set()
    let openByIdFault = 0 // 0 = normal, 5 = ACCESS_DENIED, 31/1117 = transient IO

    function createDir(dirPath, fid, label, opts = {}) {
      const obj = { path: dirPath, fid, label, isReparse: !!opts.isReparse, isDir: opts.isDir !== false }
      byPath.set(dirPath, obj)
      if (fid) byFileId.set(fid, obj)
      return obj
    }

    function renameDir(oldPath, newPath) {
      const obj = byPath.get(oldPath)
      assert.ok(obj)
      byPath.delete(oldPath)
      obj.path = newPath
      byPath.set(newPath, obj)
    }

    function deleteDir(dirPath) {
      const obj = byPath.get(dirPath)
      if (!obj) return
      byPath.delete(dirPath)
      if (obj.fid) byFileId.delete(obj.fid)
    }

    function openFileById(expectedFid) {
      if (openByIdFault === 5) {
        throw Object.assign(new Error('OPEN_BY_ID_ACCESS_DENIED'), { name: 'UnauthorizedAccessException', nativeErrorCode: 5 })
      }
      if (openByIdFault !== 0) {
        throw Object.assign(new Error('OPEN_BY_ID_IO_' + openByIdFault), { name: 'IOException', nativeErrorCode: openByIdFault })
      }
      const obj = byFileId.get(expectedFid)
      if (!obj) {
        // NTFS returns ERROR_INVALID_PARAMETER (87) / ERROR_FILE_NOT_FOUND (2) when deleted -> TargetMissing (returns null).
        return null
      }
      if (obj.isReparse || !obj.isDir || obj.fid !== expectedFid) {
        return null
      }
      return obj
    }

    function checkLiveFileIdentity(targetPath, expectedFid, allowById = true) {
      if (!targetPath || !expectedFid) return 'MissingExpectedId'
      const atPath = byPath.get(targetPath)
      let pathStatus
      if (!atPath) pathStatus = 'TargetMissing'
      else if (atPath.isReparse || atPath.fid !== expectedFid) pathStatus = 'Mismatch'
      else return 'Match'
      if (allowById) {
        const pinned = openFileById(expectedFid)
        if (pinned) return 'Match'
      }
      return pathStatus
    }

    function restoreMandatoryLabel(targetPath, originalSddl, expectedFid) {
      const atPath = byPath.get(targetPath)
      if (atPath && !atPath.isReparse && atPath.fid === expectedFid) {
        atPath.label = originalSddl
        return true
      }
      if (expectedFid) {
        const pinned = openFileById(expectedFid)
        if (!pinned) return false
        pinned.label = originalSddl
        return true
      }
      return false
    }

    function acquireSingle(dirPath, profile, pid) {
      livePids.add(pid)
      const dir = byPath.get(dirPath)
      assert.ok(dir && dir.fid)
      const key = sha256Hex('FID:' + dir.fid)
      const st = {
        canonicalPath: dirPath,
        fileIdentity: dir.fid,
        originalLabelSddl: dir.label,
        appliedLowLabel: true,
        holders: [{ pid, id: profile }],
      }
      states.set(key, st)
      dir.label = LOW
      return st
    }

    function releaseSingle(journalWorkspace, profile, pid, expectedFid, journalOriginalLabel = MEDIUM) {
      livePids.delete(pid)
      const key = sha256Hex('FID:' + expectedFid)
      const st = states.get(key)
      if (!st) {
        // loadedFiles.Count == 0 fallback path using .acl journal!
        if (checkLiveFileIdentity(journalWorkspace, expectedFid, true) === 'Match') {
          restoreMandatoryLabel(journalWorkspace, journalOriginalLabel, expectedFid)
        }
        return
      }
      const remaining = st.holders.filter(h => h.id !== profile && livePids.has(h.pid))
      assert.equal(remaining.length, 0)
      if (st.appliedLowLabel && st.fileIdentity) {
        const status = checkLiveFileIdentity(journalWorkspace, st.fileIdentity, true)
        if (status === 'Match') {
          restoreMandatoryLabel(journalWorkspace, st.originalLabelSddl, st.fileIdentity)
        }
      }
      states.delete(key)
    }

    function sweepOrphans() {
      for (const [key, st] of Array.from(states.entries())) {
        const remaining = st.holders.filter(h => livePids.has(h.pid))
        if (remaining.length > 0) continue
        if (st.appliedLowLabel && st.fileIdentity) {
          let status
          try { status = checkLiveFileIdentity(st.canonicalPath, st.fileIdentity, true) }
          catch { continue }
          if (status === 'Match') {
            try { restoreMandatoryLabel(st.canonicalPath, st.originalLabelSddl, st.fileIdentity) }
            catch { continue }
          }
        }
        states.delete(key)
      }
    }

    return {
      byPath,
      byFileId,
      states,
      livePids,
      createDir,
      renameDir,
      deleteDir,
      setOpenByIdFault(code) { openByIdFault = code },
      acquireSingle,
      releaseSingle,
      sweepOrphans,
    }
  }

  // Case 5a: Single-holder rename OldName -> NewName (OldName now TargetMissing) -> restores Medium on NewName!
  {
    const sim = createOpenFileByIdSim()
    const dir = sim.createDir('C:\\Data\\OldName', '100:0:830', MEDIUM)
    sim.acquireSingle('C:\\Data\\OldName', 'H1', 101)
    assert.equal(dir.label, LOW)
    sim.renameDir('C:\\Data\\OldName', 'C:\\Data\\NewName')
    assert.equal(sim.byPath.has('C:\\Data\\OldName'), false)

    sim.releaseSingle('C:\\Data\\OldName', 'H1', 101, '100:0:830')
    assert.equal(dir.label, MEDIUM, 'Single-holder rename OldName -> NewName MUST restore Medium onto NewName via OpenFileById')
    assert.equal(sim.states.size, 0, 'State file deleted cleanly AFTER restoration succeeded')
  }

  // Case 5b: Single-holder rename OldName -> NewName + unrelated HIGH replacement dir B at OldName!
  {
    const sim = createOpenFileByIdSim()
    const orig = sim.createDir('C:\\Data\\OldName', '100:0:830', MEDIUM)
    sim.acquireSingle('C:\\Data\\OldName', 'H1', 101)
    sim.renameDir('C:\\Data\\OldName', 'C:\\Data\\NewName')
    const replacement = sim.createDir('C:\\Data\\OldName', '100:0:999', HIGH)

    sim.releaseSingle('C:\\Data\\OldName', 'H1', 101, '100:0:830')
    assert.equal(orig.label, MEDIUM, 'Original renamed dir NewName MUST be restored to Medium via OpenFileById')
    assert.equal(replacement.label, HIGH, 'Replacement dir B at OldName MUST NEVER be relabeled')
    assert.equal(sim.states.size, 0)
  }

  // Case 5c: Single-holder rename OldName -> NewName + junction/reparse point created at OldName!
  {
    const sim = createOpenFileByIdSim()
    const orig = sim.createDir('C:\\Data\\OldName', '100:0:830', MEDIUM)
    sim.acquireSingle('C:\\Data\\OldName', 'H1', 101)
    sim.renameDir('C:\\Data\\OldName', 'C:\\Data\\NewName')
    const junction = sim.createDir('C:\\Data\\OldName', '100:0:998', HIGH, { isReparse: true })

    sim.releaseSingle('C:\\Data\\OldName', 'H1', 101, '100:0:830')
    assert.equal(orig.label, MEDIUM, 'Original renamed dir NewName MUST be restored even when junction replaces OldName')
    assert.equal(junction.label, HIGH, 'Junction at OldName MUST NOT be modified')
    assert.equal(sim.states.size, 0)
  }

  // Case 5d: Single-holder rename OldName -> NewName followed by process crash -> SweepOrphanSharedStates restores NewName!
  {
    const sim = createOpenFileByIdSim()
    const orig = sim.createDir('C:\\Data\\OldName', '100:0:830', MEDIUM)
    sim.acquireSingle('C:\\Data\\OldName', 'H1', 101)
    sim.renameDir('C:\\Data\\OldName', 'C:\\Data\\NewName')
    sim.livePids.delete(101) // H1 crashed!

    sim.sweepOrphans()
    assert.equal(orig.label, MEDIUM, 'Orphan sweep MUST restore Medium on renamed dir NewName via OpenFileById')
    assert.equal(sim.states.size, 0)
  }

  // Case 5e: Genuinely deleted directory (OpenFileById returns ERROR_INVALID_PARAMETER=87 / ERROR_FILE_NOT_FOUND=2) -> skips restore & deletes stale state!
  {
    const sim = createOpenFileByIdSim()
    sim.createDir('C:\\Data\\OldName', '100:0:830', MEDIUM)
    sim.acquireSingle('C:\\Data\\OldName', 'H1', 101)
    sim.deleteDir('C:\\Data\\OldName')
    const replacement = sim.createDir('C:\\Data\\OldName', '100:0:999', HIGH)

    sim.releaseSingle('C:\\Data\\OldName', 'H1', 101, '100:0:830')
    assert.equal(replacement.label, HIGH, 'Replacement dir MUST NOT be touched when original File-ID was deleted')
    assert.equal(sim.states.size, 0, 'Stale recovery record cleaned up when original object was genuinely deleted')
  }

  // Case 5f: OpenFileById hits ERROR_ACCESS_DENIED (5) or transient IO error -> throws fail-closed and PRESERVES recovery state!
  for (const faultCode of [5, 31, 1117]) {
    const sim = createOpenFileByIdSim()
    const orig = sim.createDir('C:\\Data\\OldName', '100:0:830', MEDIUM)
    sim.acquireSingle('C:\\Data\\OldName', 'H1', 101)
    sim.renameDir('C:\\Data\\OldName', 'C:\\Data\\NewName')
    sim.setOpenByIdFault(faultCode)

    assert.throws(
      () => sim.releaseSingle('C:\\Data\\OldName', 'H1', 101, '100:0:830'),
      err => err.nativeErrorCode === faultCode,
      `OpenFileById error ${faultCode} MUST propagate fail-closed`,
    )
    assert.equal(sim.states.size, 1, `Recovery state record MUST be preserved on OpenFileById error ${faultCode}`)
    assert.equal(orig.label, LOW)

    // Once fault clears, retry restores Medium cleanly!
    sim.setOpenByIdFault(0)
    sim.releaseSingle('C:\\Data\\OldName', 'H1', 101, '100:0:830')
    assert.equal(orig.label, MEDIUM)
    assert.equal(sim.states.size, 0)
  }

  // Case 5g: loadedFiles.Count == 0 (.acl journal fallback) after single-holder rename -> restores Medium via OpenFileById!
  {
    const sim = createOpenFileByIdSim()
    const orig = sim.createDir('C:\\Data\\OldName', '100:0:830', MEDIUM)
    sim.acquireSingle('C:\\Data\\OldName', 'H1', 101)
    sim.states.clear() // Simulate missing state JSON, leaving only .acl journal with expectedFileIdentity!
    sim.renameDir('C:\\Data\\OldName', 'C:\\Data\\NewName')

    sim.releaseSingle('C:\\Data\\OldName', 'H1', 101, '100:0:830', MEDIUM)
    assert.equal(orig.label, MEDIUM, '.acl journal fallback MUST also restore renamed dir NewName via OpenFileById')
  }
})

// ---------------------------------------------------------------------------
// 5. [Pi R11 #6 (P1)] ChangeRule MUST NOT gate on Directory.Exists /
//    File.Exists (which return false on ERROR_ACCESS_DENIED in .NET 4.8!).
//    Return early ONLY on Win32 ERROR_FILE_NOT_FOUND (2) /
//    ERROR_PATH_NOT_FOUND (3); fail closed on ERROR_ACCESS_DENIED (5) and
//    other Win32 errors so Provision never skips Deny ACEs and Undo never
//    deletes .acl journals while ACEs remain!
// ---------------------------------------------------------------------------
test('[Pi R11 #6] ChangeRule removes Directory.Exists/File.Exists gates and fails closed on ERROR_ACCESS_DENIED (5) in Provision and Undo', () => {
  const cs = csSource()

  const changeRuleBody = cs.slice(
    cs.indexOf('static void ChangeRule('),
    cs.indexOf('static string GetMandatoryLabelSddl('),
  )
  assert.ok(changeRuleBody.length > 0)
  assert.doesNotMatch(
    changeRuleBody,
    /Directory\.Exists\(/,
    'ChangeRule MUST NOT gate on Directory.Exists (returns false on ERROR_ACCESS_DENIED)',
  )
  assert.doesNotMatch(
    changeRuleBody,
    /File\.Exists\(/,
    'ChangeRule MUST NOT gate on File.Exists (returns false on ERROR_ACCESS_DENIED)',
  )
  assert.match(changeRuleBody, /if \(w32 != null && \(w32\.NativeErrorCode == 2 \|\| w32\.NativeErrorCode == 3\)\) return;/)
  assert.match(changeRuleBody, /if \(w32 != null && w32\.NativeErrorCode == 5\)\s*throw new UnauthorizedAccessException\(/s)
  assert.match(
    changeRuleBody,
    /CreateFileW\(\s*path,\s*READ_CONTROL \| WRITE_DAC \| FILE_READ_ATTRIBUTES,[\s\S]*?FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/s,
  )
  assert.match(changeRuleBody, /if \(openErr == 2 \|\| openErr == 3\) return;/)
  assert.match(changeRuleBody, /if \(openErr == 5\)\s*throw new UnauthorizedAccessException\(/s)
  assert.match(changeRuleBody, /throw new IOException\("Failed to open pinned handle for DACL update on "/)

  // Verify Undo rethrows failure BEFORE Provision deletes the .acl journal.
  const undoBody = cs.slice(
    cs.indexOf('static void Undo('),
    cs.indexOf('static void SweepStaleJournals('),
  )
  assert.match(undoBody, /if \(failure != null\) throw failure;/)
  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.match(provisionBody, /(?:using \(lease\) \{ Undo\(sharedDirectory, userDirectory, lease\); \}\s*File\.Delete\(record\);|UndoAndDeleteJournal\(sharedDirectory,\s*userDirectory,\s*record,\s*journalLease\.Stream\);)/s)

  // Behavioral simulation comparing .NET File.Exists/Directory.Exists vs pinned CreateFileW error handling.
  function createChangeRuleSim() {
    // mode: 'ok' | 'missing2' | 'missing3' | 'denied5_attr' | 'denied5_dacl' | 'transient32' | 'reparse'
    const targets = new Map()
    const appliedRules = []
    const journals = new Set()

    function changeRule(targetPath, type, add) {
      const entry = targets.get(targetPath)
      if (!entry || entry.mode === 'missing2' || entry.mode === 'missing3') {
        return // Win32 error 2 / 3 -> genuinely absent!
      }
      if (entry.mode === 'denied5_attr' || entry.mode === 'denied5_dacl') {
        throw Object.assign(new Error('ACCESS_DENIED_5'), { name: 'UnauthorizedAccessException', nativeErrorCode: 5 })
      }
      if (entry.mode === 'transient32') {
        throw Object.assign(new Error('SHARING_VIOLATION_32'), { name: 'IOException', nativeErrorCode: 32 })
      }
      if (entry.mode === 'reparse') {
        throw Object.assign(new Error('Reparse point in sandbox grant'), { name: 'IOException' })
      }
      appliedRules.push({ targetPath, type, add })
    }

    function provisionDenied(deniedPaths, journalName) {
      journals.add(journalName)
      for (const p of deniedPaths) {
        changeRule(p, 'Deny', true)
      }
    }

    function undoAndDeleteJournal(deniedPaths, journalName) {
      let failure = null
      for (const p of deniedPaths) {
        try { changeRule(p, 'Deny', false) }
        catch (err) { if (!failure) failure = err }
      }
      if (failure) throw failure
      journals.delete(journalName)
    }

    return { targets, appliedRules, journals, changeRule, provisionDenied, undoAndDeleteJournal }
  }

  // 1) Provision MUST fail closed when an existing private root returns ERROR_ACCESS_DENIED (5)!
  for (const mode of ['denied5_attr', 'denied5_dacl']) {
    const sim = createChangeRuleSim()
    sim.targets.set('C:\\Users\\alice\\.ssh', { mode })
    assert.throws(
      () => sim.provisionDenied(['C:\\Users\\alice\\.ssh'], 'UnitFlow.p1.acl'),
      err => err.name === 'UnauthorizedAccessException' && err.nativeErrorCode === 5,
      `Provision MUST NOT skip existing denied root on ${mode}`,
    )
    assert.equal(sim.appliedRules.length, 0)
  }

  // 2) Undo MUST fail closed and PRESERVE the .acl journal when target returns ERROR_ACCESS_DENIED (5) or transient 32!
  for (const mode of ['denied5_attr', 'denied5_dacl', 'transient32']) {
    const sim = createChangeRuleSim()
    sim.journals.add('UnitFlow.p2.acl')
    sim.targets.set('C:\\Users\\alice\\.ssh', { mode })
    assert.throws(() => sim.undoAndDeleteJournal(['C:\\Users\\alice\\.ssh'], 'UnitFlow.p2.acl'))
    assert.equal(sim.journals.has('UnitFlow.p2.acl'), true, `.acl journal MUST NOT be deleted when ChangeRule fails (${mode})`)
  }

  // 3) Dangling reparse point MUST fail closed instead of returning early!
  {
    const sim = createChangeRuleSim()
    sim.targets.set('C:\\Users\\alice\\.ssh', { mode: 'reparse' })
    assert.throws(() => sim.changeRule('C:\\Users\\alice\\.ssh', 'Deny', true), /Reparse point in sandbox grant/)
  }

  // 4) Genuinely absent paths (Win32 error 2/3) return early cleanly in both Provision and Undo!
  {
    const sim = createChangeRuleSim()
    sim.targets.set('C:\\Users\\alice\\.missing2', { mode: 'missing2' })
    sim.targets.set('C:\\Users\\alice\\no-parent\\missing3', { mode: 'missing3' })
    sim.provisionDenied(['C:\\Users\\alice\\.missing2', 'C:\\Users\\alice\\no-parent\\missing3'], 'UnitFlow.p3.acl')
    sim.undoAndDeleteJournal(['C:\\Users\\alice\\.missing2', 'C:\\Users\\alice\\no-parent\\missing3'], 'UnitFlow.p3.acl')
    assert.equal(sim.journals.has('UnitFlow.p3.acl'), false)
  }
})

// ---------------------------------------------------------------------------
// 6. Strict C# 5.0 syntax compliance & exact lexical delimiter balance.
// ---------------------------------------------------------------------------
test('[Pi R11] WindowsLauncher.cs strictly obeys C# 5.0 syntax, zero forbidden APIs, and balanced lexical delimiters', () => {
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
