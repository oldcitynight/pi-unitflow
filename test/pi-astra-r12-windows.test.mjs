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

// ---------------------------------------------------------------------------
// 1. [Pi R12 #1 (P1)] AcquirePathState MUST read BOTH NTFS File-ID
//    verification AND original Mandatory Integrity Label from the EXACT SAME
//    pinned non-reparse handle (GetMandatoryLabelSddlPinned -> CreateFileW +
//    GetFileInformationByHandle + GetSecurityInfo), never pairing File-ID A
//    with pathname-read label of swapped directory B!
// ---------------------------------------------------------------------------
test('[Pi R12 #1] GetMandatoryLabelSddlPinned pins non-reparse handle for File-ID + label read and AcquirePathState never pairs File-ID A with swapped directory B label', () => {
  const cs = csSource()

  const getLabelBlock = cs.slice(
    cs.indexOf('static string GetMandatoryLabelSddl('),
    cs.indexOf('static void SetLowIntegrityLabel('),
  )
  assert.ok(getLabelBlock.length > 0, 'GetMandatoryLabelSddl / GetMandatoryLabelSddlPinned block must exist')
  assert.doesNotMatch(
    getLabelBlock,
    /GetNamedSecurityInfoW/,
    'Mandatory label inspection MUST NOT use pathname-based GetNamedSecurityInfoW',
  )
  assert.doesNotMatch(
    getLabelBlock,
    /Directory\.Exists\(|File\.Exists\(|File\.GetAttributes\(/,
    'Mandatory label inspection MUST NOT use pathname-based pre-checks',
  )
  assert.match(
    getLabelBlock,
    /static string GetMandatoryLabelSddlPinned\(string path,\s*string expectedFileIdentity\)/,
  )
  assert.match(
    getLabelBlock,
    /CreateFileW\(\s*path,\s*READ_CONTROL \| FILE_READ_ATTRIBUTES,\s*FILE_SHARE_READ \| FILE_SHARE_WRITE \| FILE_SHARE_DELETE,\s*IntPtr\.Zero,\s*OPEN_EXISTING,\s*FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT,\s*IntPtr\.Zero\)/s,
  )
  const createIdx = getLabelBlock.indexOf('CreateFileW(')
  const infoIdx = getLabelBlock.indexOf('GetFileInformationByHandle(handle, out info)')
  const reparseIdx = getLabelBlock.indexOf('(info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0')
  const dirIdx = getLabelBlock.indexOf('(info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0')
  const eqIdx = getLabelBlock.indexOf('!HandleMatchesExpectedFileIdentity(handle, info, normalizedExpected)') >= 0
    ? getLabelBlock.indexOf('!HandleMatchesExpectedFileIdentity(handle, info, normalizedExpected)')
    : getLabelBlock.indexOf('!String.Equals(FormatFileIdentity(info), normalizedExpected, StringComparison.Ordinal)')
  const secInfoIdx = getLabelBlock.indexOf('GetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION')
  const sddlIdx = getLabelBlock.indexOf('ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, LABEL_SECURITY_INFORMATION')
  assert.ok(
    createIdx > 0 &&
    infoIdx > createIdx &&
    reparseIdx > infoIdx &&
    dirIdx > reparseIdx &&
    eqIdx > dirIdx &&
    secInfoIdx > eqIdx &&
    sddlIdx > secInfoIdx,
    'GetMandatoryLabelSddlPinned MUST execute CreateFileW -> GetFileInformationByHandle -> reparse/dir/File-ID check -> GetSecurityInfo -> ConvertSecurityDescriptorToStringSecurityDescriptorW on the EXACT SAME handle',
  )

  const acquireBody = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState('),
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
  )
  assert.ok(acquireBody.length > 0)
  assert.doesNotMatch(
    acquireBody,
    /GetMandatoryLabelSddl\(/,
    'AcquirePathState MUST NOT call pathname-based GetMandatoryLabelSddl(workspace)',
  )
  const pinnedCalls = acquireBody.match(/GetMandatoryLabelSddlPinned\(workspace,\s*fileIdentity\)/g) || []
  assert.equal(
    pinnedCalls.length,
    3,
    'AcquirePathState MUST use GetMandatoryLabelSddlPinned(workspace, fileIdentity) at all 3 label-capture sites',
  )

  // Deterministic simulation reproducing Pi R12 #1 counterexample (swap A -> B
  // between File-ID lookup and label read, AND post-pin swap TOCTOU).
  function createAcquireLabelSwapSim() {
    const dirA = { fid: '100:0:1001', label: MEDIUM, isDir: true, isReparse: false }
    const dirB = { fid: '100:0:2002', label: HIGH, isDir: true, isReparse: false }
    const junction = { fid: '100:0:3003', label: HIGH, isDir: true, isReparse: true }
    let liveAtPath = dirA
    const persistedStates = new Map()

    function computeWorkspaceStateKey() {
      const pinned = liveAtPath
      if (!pinned || pinned.isReparse) throw new Error('Reparse point in sandbox grant')
      return { fid: pinned.fid, pathHash: sha256Hex('FID:' + pinned.fid) }
    }

    function getMandatoryLabelSddlPinned(expectedFid, onAfterPin) {
      // Pin single kernel handle to whatever object sits at workspace path right now.
      const pinnedHandle = liveAtPath
      if (!pinnedHandle) throw new Error('Workspace path missing')
      if (onAfterPin) onAfterPin() // Attacker swaps pathname AFTER CreateFileW pinned handle!
      // BOTH GetFileInformationByHandle AND GetSecurityInfo inspect pinnedHandle!
      if (pinnedHandle.isReparse) throw new Error('Reparse point in sandbox grant')
      if (!pinnedHandle.isDir) throw new Error('Workspace directory missing')
      if (expectedFid && pinnedHandle.fid !== expectedFid) {
        throw new Error('Workspace NTFS File-ID mismatch during mandatory label inspection')
      }
      return pinnedHandle.label
    }

    function acquirePathState(setLabel, hooks = {}) {
      const { fid, pathHash } = computeWorkspaceStateKey()
      if (hooks.afterKeyBeforeLabel) hooks.afterKeyBeforeLabel()
      const origLabel = getMandatoryLabelSddlPinned(fid, hooks.afterPinBeforeRead)
      const record = {
        fileIdentity: fid,
        originalLabelSddl: origLabel,
        appliedLowLabel: setLabel,
      }
      persistedStates.set(pathHash, record)
      return record
    }

    return {
      dirA,
      dirB,
      junction,
      persistedStates,
      swapTo(target) { liveAtPath = target },
      acquirePathState,
    }
  }

  // Attack 1: Exact Pi R12 #1 counterexample — swap workspace A -> B after File-ID capture!
  {
    const sim = createAcquireLabelSwapSim()
    assert.throws(
      () => sim.acquirePathState(true, { afterKeyBeforeLabel: () => sim.swapTo(sim.dirB) }),
      /Workspace NTFS File-ID mismatch during mandatory label inspection/,
      'Swap A -> B before label read MUST fail closed instead of pairing File-ID A with B label',
    )
    assert.equal(sim.persistedStates.size, 0, 'MUST NOT persist { FileIdentity: A, OriginalLabelSddl: label-of-B }')
  }

  // Attack 2: Swap workspace A -> junction before label read!
  {
    const sim = createAcquireLabelSwapSim()
    assert.throws(
      () => sim.acquirePathState(true, { afterKeyBeforeLabel: () => sim.swapTo(sim.junction) }),
      /Reparse point in sandbox grant/,
    )
    assert.equal(sim.persistedStates.size, 0)
  }

  // Attack 3: Post-pin TOCTOU — attacker swaps pathname A -> B AFTER CreateFileW pinned handle to A!
  {
    const sim = createAcquireLabelSwapSim()
    const state = sim.acquirePathState(true, { afterPinBeforeRead: () => sim.swapTo(sim.dirB) })
    assert.equal(state.fileIdentity, '100:0:1001')
    assert.equal(
      state.originalLabelSddl,
      MEDIUM,
      'Same pinned handle MUST read dirA label (MEDIUM), NEVER swapped dirB label (HIGH)',
    )
  }

  // Positive control: unswapped dirA captures File-ID A + MEDIUM label cleanly.
  {
    const sim = createAcquireLabelSwapSim()
    const state = sim.acquirePathState(true)
    assert.deepEqual(state, {
      fileIdentity: '100:0:1001',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
    })
  }
})

// ---------------------------------------------------------------------------
// 2. [Pi R12 #2 (P1)] Last-holder release MUST NOT delete label recovery state
//    after looking on the wrong volume when a drive letter is reassigned
//    (V -> W). Enumerate ALL mounted NTFS volumes via FindFirstVolumeW /
//    FindNextVolumeW / FindVolumeClose / GetVolumeInformationW and strictly
//    distinguish 3 outcomes: Found, ConfirmedDeletedOnMatchingVolume, and
//    VolumeUnavailable!
// ---------------------------------------------------------------------------
test('[Pi R12 #2] Volume serial enumeration + 3-state ByIdOpenStatus distinguishes Found, ConfirmedDeletedOnMatchingVolume, and VolumeUnavailable across drive reassignment V -> W', () => {
  const cs = csSource()

  // 1) Verify Win32 volume enumeration P/Invokes and VOLUME_NAME_GUID fallback.
  assert.match(cs, /const uint VOLUME_NAME_GUID = 0x1u;/)
  assert.match(
    cs,
    /\[DllImport\("kernel32", CharSet=CharSet\.Unicode, SetLastError=true\)\]\s*static extern IntPtr FindFirstVolumeW\(StringBuilder lpszVolumeName, uint cchBufferLength\);/s,
  )
  assert.match(
    cs,
    /\[DllImport\("kernel32", CharSet=CharSet\.Unicode, SetLastError=true\)\]\s*static extern bool FindNextVolumeW\(IntPtr hFindVolume, StringBuilder lpszVolumeName, uint cchBufferLength\);/s,
  )
  assert.match(
    cs,
    /\[DllImport\("kernel32", SetLastError=true\)\]\s*static extern bool FindVolumeClose\(IntPtr hFindVolume\);/s,
  )
  assert.match(
    cs,
    /\[DllImport\("kernel32", CharSet=CharSet\.Unicode, SetLastError=true\)\]\s*static extern bool GetVolumeInformationW\(string lpRootPathName, StringBuilder lpVolumeNameBuffer,\s*uint nVolumeNameSize, out uint lpVolumeSerialNumber, out uint lpMaximumComponentLength,\s*out uint lpFileSystemFlags, StringBuilder lpFileSystemNameBuffer, uint nFileSystemNameSize\);/s,
  )

  // 2) Verify 3-state ByIdOpenStatus enum & volume enumeration fallback in TryOpenPinnedDirectoryByFileIdentity.
  const openByIdBlock = cs.slice(
    cs.indexOf('enum ByIdOpenStatus'),
    cs.indexOf('static LiveIdentityStatus CheckLiveFileIdentity('),
  )
  assert.ok(openByIdBlock.length > 0)
  assert.match(
    openByIdBlock,
    /enum ByIdOpenStatus\s*\{\s*Found,\s*ConfirmedDeletedOnMatchingVolume,\s*VolumeUnavailable,(?:\s*BlockedReparse,\s*UnexpectedTarget,)?\s*\}/s,
  )
  assert.match(
    openByIdBlock,
    /static bool TryOpenPinnedDirectoryByFileIdentity\(string referencePath,\s*string expectedFileIdentity,\s*uint desiredAccess,\s*out SafeFileHandle handle,\s*out ByIdOpenStatus status\)/,
  )
  assert.match(openByIdBlock, /FindFirstVolumeW\(volNameBuf,\s*\(uint\)volNameBuf\.Capacity\)/)
  assert.match(openByIdBlock, /GetVolumeInformationW\(volGuidRoot,\s*null,\s*0,\s*out volSerial/)
  assert.match(openByIdBlock, /volSerial == (?:expectedVolSerial|parsed\.VolumeSerial32)/)
  assert.match(openByIdBlock, /FindNextVolumeW\(findHandle,\s*volNameBuf,\s*\(uint\)volNameBuf\.Capacity\)/)
  assert.match(openByIdBlock, /FindVolumeClose\(findHandle\)/)
  assert.match(openByIdBlock, /status = ByIdOpenStatus\.Found;/)
  assert.match(openByIdBlock, /status = ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume;/)
  assert.match(openByIdBlock, /status = ByIdOpenStatus\.VolumeUnavailable;/)

  // 3) Verify ALL recovery callers preserve state on VolumeUnavailable!
  const restoreLabelBody = cs.slice(
    cs.indexOf('static void RestoreMandatoryLabelOnHandle('),
    cs.indexOf('static void ApplyMandatoryLabelToPinnedHandle('),
  )
  assert.match(
    restoreLabelBody,
    /if \(byIdStatus == ByIdOpenStatus\.VolumeUnavailable\)\s*\{\s*throw new IOException\(/s,
  )

  const checkLiveBody = cs.slice(
    cs.indexOf('static LiveIdentityStatus CheckLiveFileIdentity('),
    cs.indexOf('static bool MatchesLiveFileIdentity('),
  )
  assert.match(
    checkLiveBody,
    /if \(byIdStatus == ByIdOpenStatus\.VolumeUnavailable\)\s*\{\s*throw new IOException\(/s,
  )

  const resolveBody = cs.slice(
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
    cs.indexOf('static string ResolveLiveCanonicalPathForSave('),
  )
  assert.match(
    resolveBody,
    /if \(byIdStatus == ByIdOpenStatus\.VolumeUnavailable\)\s*\{\s*throw new IOException\(/s,
    'ResolveLiveTargetPathForIdentity MUST throw IOException on VolumeUnavailable BEFORE ReleasePathStateCore deletes loadedFiles',
  )

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(
    sweepBody,
    /else if \(byIdStatus == ByIdOpenStatus\.VolumeUnavailable\)\s*\{\s*return;\s*\}/s,
    'SweepOrphanSharedStates MUST preserve orphan state file on VolumeUnavailable',
  )

  // 4) Deterministic multi-volume simulation reproducing drive reassignment V -> W.
  function createMultiVolumeSim() {
    // volumes: Map<guid, { guid, serial, fs, driveLetter: 'D:'|null, objects: Map<fid, obj> }>
    const volumes = new Map()
    const states = new Map()
    const livePids = new Set()

    function mountVolume(guid, serial, driveLetter, fsName = 'NTFS') {
      const vol = { guid, serial, fs: fsName, driveLetter, objects: new Map() }
      volumes.set(guid, vol)
      return vol
    }

    function unmountVolume(guid) {
      const vol = volumes.get(guid)
      volumes.delete(guid)
      return vol
    }

    function remountVolume(vol, newDriveLetter) {
      vol.driveLetter = newDriveLetter
      volumes.set(vol.guid, vol)
    }

    function addDir(vol, relPath, fileIndex, label) {
      const fid = `${vol.serial}:0:${fileIndex}`
      const obj = { relPath, fid, label, isDir: true, isReparse: false }
      vol.objects.set(fid, obj)
      return obj
    }

    function deleteDir(vol, fid) {
      vol.objects.delete(fid)
    }

    function findVolumeByDrive(drive) {
      for (const vol of volumes.values()) {
        if (vol.driveLetter && vol.driveLetter.toUpperCase() === drive.toUpperCase()) return vol
      }
      return null
    }

    function tryOpenOnVolume(vol, expectedFid) {
      const expectedSerial = Number(expectedFid.split(':')[0])
      if (vol.serial !== expectedSerial) return { ok: false, status: 'VolumeUnavailable' }
      const obj = vol.objects.get(expectedFid)
      if (!obj || !obj.isDir || obj.isReparse || obj.fid !== expectedFid) {
        return { ok: false, status: 'ConfirmedDeletedOnMatchingVolume' }
      }
      return { ok: true, status: 'Found', obj, vol }
    }

    function tryOpenPinnedDirectoryByFileIdentity(refPath, expectedFid) {
      const expectedSerial = Number(expectedFid.split(':')[0])
      // Fast path: check referencePath drive letter first.
      const driveMatch = /^([A-Za-z]:)/.exec(refPath || '')
      if (driveMatch) {
        const fastVol = findVolumeByDrive(driveMatch[1])
        if (fastVol) {
          const fastRes = tryOpenOnVolume(fastVol, expectedFid)
          if (fastRes.ok) return fastRes
          if (fastRes.status === 'ConfirmedDeletedOnMatchingVolume') return fastRes
        }
      }
      // Fallback: FindFirstVolumeW / FindNextVolumeW + GetVolumeInformationW serial scan!
      let confirmedDeleted = false
      for (const vol of volumes.values()) {
        if (vol.serial !== expectedSerial) continue
        if (vol.fs !== 'NTFS' && vol.fs !== 'ReFS') continue
        const res = tryOpenOnVolume(vol, expectedFid)
        if (res.ok) return res
        if (res.status === 'ConfirmedDeletedOnMatchingVolume') confirmedDeleted = true
      }
      if (confirmedDeleted) return { ok: false, status: 'ConfirmedDeletedOnMatchingVolume' }
      return { ok: false, status: 'VolumeUnavailable' }
    }

    function acquire(vol, obj, profile, pid) {
      livePids.add(pid)
      const recordedPath = (vol.driveLetter || vol.guid) + '\\' + obj.relPath
      const key = sha256Hex('FID:' + obj.fid)
      states.set(key, {
        canonicalPath: recordedPath,
        fileIdentity: obj.fid,
        originalLabelSddl: obj.label,
        appliedLowLabel: true,
        holders: [{ pid, id: profile }],
      })
      obj.label = LOW
      return { key, recordedPath }
    }

    function releaseLastHolder(recordedPath, expectedFid, profile, pid) {
      livePids.delete(pid)
      const key = sha256Hex('FID:' + expectedFid)
      const st = states.get(key)
      assert.ok(st)
      const remaining = st.holders.filter(h => h.id !== profile && livePids.has(h.pid))
      assert.equal(remaining.length, 0)
      if (st.appliedLowLabel && st.fileIdentity) {
        const res = tryOpenPinnedDirectoryByFileIdentity(recordedPath, st.fileIdentity)
        if (res.status === 'VolumeUnavailable') {
          throw Object.assign(new Error('VOLUME_UNAVAILABLE'), { code: 'EIO' })
        }
        if (res.status === 'Found') {
          res.obj.label = st.originalLabelSddl
        }
      }
      states.delete(key)
    }

    function sweepOrphans() {
      for (const [key, st] of Array.from(states.entries())) {
        const remaining = st.holders.filter(h => livePids.has(h.pid))
        if (remaining.length > 0) continue
        if (st.appliedLowLabel && st.fileIdentity) {
          const res = tryOpenPinnedDirectoryByFileIdentity(st.canonicalPath, st.fileIdentity)
          if (res.status === 'VolumeUnavailable') continue // Preserve state!
          if (res.status === 'Found') res.obj.label = st.originalLabelSddl
        }
        states.delete(key)
      }
    }

    return {
      volumes,
      states,
      livePids,
      mountVolume,
      unmountVolume,
      remountVolume,
      addDir,
      deleteDir,
      acquire,
      releaseLastHolder,
      sweepOrphans,
    }
  }

  // Case 2a (EXACT Pi R12 #2 counterexample): D: reassigned V -> W while V is unmounted!
  {
    const sim = createMultiVolumeSim()
    const volV = sim.mountVolume('\\\\?\\Volume{VVVV}', 0x11111111, 'D:')
    const dirV = sim.addDir(volV, 'Work', 42, MEDIUM)
    const { recordedPath } = sim.acquire(volV, dirV, 'H1', 101)
    assert.equal(dirV.label, LOW)

    // Dismount V, mount unrelated volume W at D: with a HIGH-integrity dir at D:\Work!
    const savedV = sim.unmountVolume('\\\\?\\Volume{VVVV}')
    const volW = sim.mountVolume('\\\\?\\Volume{WWWW}', 0x22222222, 'D:')
    const dirW = sim.addDir(volW, 'Work', 42, HIGH)

    // Last-holder release MUST fail closed (VolumeUnavailable) and PRESERVE recovery state!
    assert.throws(
      () => sim.releaseLastHolder(recordedPath, dirV.fid, 'H1', 101),
      /VOLUME_UNAVAILABLE/,
      'Release MUST throw IOException when matching volume V is unavailable',
    )
    assert.equal(sim.states.size, 1, 'Last label recovery state record MUST NOT be deleted when volume V is unavailable')
    assert.equal(dirW.label, HIGH, 'Unrelated volume W MUST NEVER be touched')
    assert.equal(dirV.label, LOW)

    // Orphan sweep while V is still unmounted MUST ALSO preserve recovery state!
    sim.sweepOrphans()
    assert.equal(sim.states.size, 1, 'Orphan sweep MUST preserve recovery state while volume V is unmounted')

    // Remount Volume V with NO drive letter (volume GUID only!) -> retry restores MEDIUM on V & deletes state!
    sim.remountVolume(savedV, null)
    sim.releaseLastHolder(recordedPath, dirV.fid, 'H1', 101)
    assert.equal(dirV.label, MEDIUM, 'Remounting volume V (even without a drive letter!) MUST restore MEDIUM via volume enumeration')
    assert.equal(dirW.label, HIGH, 'Volume W remains untouched')
    assert.equal(sim.states.size, 0, 'Recovery record deleted cleanly AFTER Volume V restoration')
  }

  // Case 2b: Drive letter reassigned D: -> E: (V still mounted at E:, W now at D:) -> immediate recovery!
  {
    const sim = createMultiVolumeSim()
    const volV = sim.mountVolume('\\\\?\\Volume{VVVV}', 0x11111111, 'D:')
    const dirV = sim.addDir(volV, 'Work', 42, MEDIUM)
    const { recordedPath } = sim.acquire(volV, dirV, 'H1', 101)

    volV.driveLetter = 'E:'
    const volW = sim.mountVolume('\\\\?\\Volume{WWWW}', 0x22222222, 'D:')
    const dirW = sim.addDir(volW, 'Work', 99, HIGH)

    sim.releaseLastHolder(recordedPath, dirV.fid, 'H1', 101)
    assert.equal(dirV.label, MEDIUM, 'Volume enumeration MUST locate V at E: and restore MEDIUM immediately')
    assert.equal(dirW.label, HIGH, 'Volume W at D: MUST NOT be modified')
    assert.equal(sim.states.size, 0)
  }

  // Case 2c: Volume V mounted at E:, original directory genuinely DELETED on V -> ConfirmedDeletedOnMatchingVolume!
  {
    const sim = createMultiVolumeSim()
    const volV = sim.mountVolume('\\\\?\\Volume{VVVV}', 0x11111111, 'D:')
    const dirV = sim.addDir(volV, 'Work', 42, MEDIUM)
    const { recordedPath } = sim.acquire(volV, dirV, 'H1', 101)

    sim.deleteDir(volV, dirV.fid)
    volV.driveLetter = 'E:'
    const volW = sim.mountVolume('\\\\?\\Volume{WWWW}', 0x22222222, 'D:')
    const dirW = sim.addDir(volW, 'Work', 42, HIGH)

    sim.releaseLastHolder(recordedPath, dirV.fid, 'H1', 101)
    assert.equal(dirW.label, HIGH, 'Volume W MUST NOT be touched when V directory was deleted')
    assert.equal(sim.states.size, 0, 'Stale recovery state safely deleted on ConfirmedDeletedOnMatchingVolume')
  }
})

// ---------------------------------------------------------------------------
// 3. [Pi R12 #3 (P2)] Same-volume workspace rename (OldName -> NewName) MUST
//    NOT leave temporary workspace Allow ACE (Modify or ReadAndExecute) behind
//    on Undo! Pass persisted expectedFileIdentity from .acl journal into
//    ChangeRule and fall back to OpenFileById (READ_CONTROL | WRITE_DAC |
//    FILE_READ_ATTRIBUTES) to revoke the ACE on the exact renamed directory.
// ---------------------------------------------------------------------------
test('[Pi R12 #3] ChangeRule accepts expectedFileIdentity from Undo and removes temporary workspace Allow ACE from renamed directory via OpenFileById', () => {
  const cs = csSource()

  const changeRuleBlock = cs.slice(
    cs.indexOf('static void ChangeRule('),
    cs.indexOf('static string GetMandatoryLabelSddl('),
  )
  assert.ok(changeRuleBlock.length > 0)
  assert.match(
    changeRuleBlock,
    /static void ChangeRule\(string path,\s*SecurityIdentifier sid,\s*FileSystemRights rights,\s*AccessControlType type,\s*bool add,\s*string expectedFileIdentity\)/,
  )
  assert.match(
    changeRuleBlock,
    /TryOpenPinnedDirectoryByFileIdentity\(path,\s*normalizedExpectedId,\s*READ_CONTROL \| WRITE_DAC \| FILE_READ_ATTRIBUTES,\s*out pinnedHandle,\s*out byIdStatus\)/,
  )
  assert.match(
    changeRuleBlock,
    /if \(byIdStatus == ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume\)\s*\{\s*return;\s*\}/s,
  )
  assert.match(
    changeRuleBlock,
    /if \(byIdStatus == ByIdOpenStatus\.UnexpectedTarget\)\s*\{\s*throw new IOException\("Target object for File-ID " \+ normalizedExpectedId \+ " returned unexpected attributes during DACL cleanup on " \+ path \+ FormatLastByIdOpenDetail\(\)\);\s*\}/s,
  )
  assert.match(
    changeRuleBlock,
    /throw new IOException\("Target NTFS volume for File-ID " \+ normalizedExpectedId \+ " is unavailable during DACL cleanup on " \+ path \+ FormatLastByIdOpenDetail\(\)\);/,
  )
  assert.match(
    changeRuleBlock,
    /ApplyDaclChangeToPinnedHandle\(rawById,\s*byIdInfo,\s*path,\s*sid,\s*rights,\s*type,\s*add\);/,
  )
  assert.match(
    changeRuleBlock,
    /throw new IOException\("Workspace NTFS File-ID mismatch before DACL update on " \+ path\);/,
    'Provision add=true with expectedFileIdentity MUST fail closed on directory swap',
  )

  const undoBody = cs.slice(
    cs.indexOf('static void Undo('),
    cs.indexOf('static void SweepStaleJournals('),
  )
  assert.match(
    undoBody,
    /ChangeRule\(workspace,\s*sid,\s*readOnly \? FileSystemRights\.ReadAndExecute : FileSystemRights\.Modify,\s*AccessControlType\.Allow,\s*false,\s*expectedFileIdentity\);/,
    'Undo MUST pass journaled expectedFileIdentity into workspace ChangeRule removal',
  )

  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.match(
    provisionBody,
    /ChangeRule\(workspace,\s*principal,\s*readOnly \? FileSystemRights\.ReadAndExecute : FileSystemRights\.Modify,\s*AccessControlType\.Allow,\s*true,\s*sharedState\.FileIdentity\);/,
    'Provision MUST pass verified sharedState.FileIdentity into workspace ChangeRule grant',
  )

  // Deterministic behavioral simulation of ChangeRule + Undo across rename, replacement, deletion, volume unavailable, and access denied.
  function createAclRenameSim() {
    const byPath = new Map()
    const byFid = new Map()
    const journals = new Map()
    let volumeMounted = true
    let openByIdError = 0 // 0, 5, 31

    function createDir(dirPath, fid, initialAces = ['ADMIN:FullControl']) {
      const obj = { path: dirPath, fid, isReparse: false, aces: new Set(initialAces) }
      byPath.set(dirPath, obj)
      byFid.set(fid, obj)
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
      byFid.delete(obj.fid)
    }

    function openById(expectedFid) {
      if (openByIdError === 5) throw Object.assign(new Error('ACCESS_DENIED'), { name: 'UnauthorizedAccessException', code: 5 })
      if (openByIdError !== 0) throw Object.assign(new Error('IO_' + openByIdError), { name: 'IOException', code: openByIdError })
      if (!volumeMounted) return { status: 'VolumeUnavailable', obj: null }
      const obj = byFid.get(expectedFid)
      if (!obj || obj.isReparse || obj.fid !== expectedFid) {
        return { status: 'ConfirmedDeletedOnMatchingVolume', obj: null }
      }
      return { status: 'Found', obj }
    }

    function changeRule(targetPath, aceTag, add, expectedFid) {
      const atPath = byPath.get(targetPath)
      let targetObj = null
      let needFallback = false
      if (!atPath) {
        if (!add && expectedFid) needFallback = true
        else if (add && expectedFid) throw new Error('WORKSPACE_MISSING_ON_ADD')
        else return
      } else if (atPath.isReparse) {
        if (!add && expectedFid) needFallback = true
        else throw new Error('Reparse point in sandbox grant')
      } else if (expectedFid && atPath.fid !== expectedFid) {
        if (!add) needFallback = true
        else throw new Error('FILE_ID_MISMATCH_ON_ADD')
      } else {
        targetObj = atPath
      }

      if (needFallback) {
        const res = openById(expectedFid)
        if (res.status === 'ConfirmedDeletedOnMatchingVolume') return
        if (res.status === 'VolumeUnavailable') {
          throw Object.assign(new Error('VOLUME_UNAVAILABLE'), { name: 'IOException' })
        }
        targetObj = res.obj
      }

      if (add) targetObj.aces.add(aceTag)
      else targetObj.aces.delete(aceTag)
    }

    function provisionAndJournal(journalId, workspacePath, fid, readOnly) {
      const aceTag = `SANDBOX:${journalId}:${readOnly ? 'ReadAndExecute' : 'Modify'}`
      journals.set(journalId, { workspacePath, fid, readOnly, aceTag })
      changeRule(workspacePath, aceTag, true, fid)
      return aceTag
    }

    function undoAndDeleteJournal(journalId) {
      const j = journals.get(journalId)
      assert.ok(j)
      changeRule(j.workspacePath, j.aceTag, false, j.fid)
      journals.delete(journalId)
    }

    return {
      byPath,
      byFid,
      journals,
      createDir,
      renameDir,
      deleteDir,
      setVolumeMounted(v) { volumeMounted = v },
      setOpenByIdError(e) { openByIdError = e },
      provisionAndJournal,
      undoAndDeleteJournal,
    }
  }

  // Case 3a (EXACT Pi R12 #3 counterexample): rename OldName -> NewName for BOTH Modify and ReadAndExecute!
  for (const readOnly of [false, true]) {
    const sim = createAclRenameSim()
    const dir = sim.createDir('C:\\Data\\OldName', '100:0:501')
    const aceTag = sim.provisionAndJournal('p1', 'C:\\Data\\OldName', '100:0:501', readOnly)
    assert.equal(dir.aces.has(aceTag), true)

    sim.renameDir('C:\\Data\\OldName', 'C:\\Data\\NewName')
    assert.equal(sim.byPath.has('C:\\Data\\OldName'), false)

    sim.undoAndDeleteJournal('p1')
    assert.equal(dir.aces.has(aceTag), false, `Temporary ${readOnly ? 'ReadAndExecute' : 'Modify'} ACE MUST be removed from NewName via OpenFileById`)
    assert.equal(dir.aces.has('ADMIN:FullControl'), true, 'Unrelated administrator ACE MUST be preserved')
    assert.equal(sim.journals.has('p1'), false, '.acl journal deleted cleanly AFTER ACE removal')
  }

  // Case 3b: Rename OldName -> NewName AND create replacement directory B (or junction) at OldName!
  for (const isReparse of [false, true]) {
    const sim = createAclRenameSim()
    const orig = sim.createDir('C:\\Data\\OldName', '100:0:501')
    const aceTag = sim.provisionAndJournal('p2', 'C:\\Data\\OldName', '100:0:501', false)
    sim.renameDir('C:\\Data\\OldName', 'C:\\Data\\NewName')
    const impostor = sim.createDir('C:\\Data\\OldName', '100:0:999', ['OTHER_ADMIN:FullControl', aceTag])
    impostor.isReparse = isReparse

    sim.undoAndDeleteJournal('p2')
    assert.equal(orig.aces.has(aceTag), false, 'Original renamed dir NewName MUST have temporary ACE removed')
    assert.equal(impostor.aces.has(aceTag), true, `Replacement ${isReparse ? 'junction' : 'directory'} at OldName MUST NOT be modified`)
    assert.equal(sim.journals.has('p2'), false)
  }

  // Case 3c: Directory genuinely deleted on matching volume -> ConfirmedDeletedOnMatchingVolume -> deletes journal cleanly!
  {
    const sim = createAclRenameSim()
    sim.createDir('C:\\Data\\OldName', '100:0:501')
    sim.provisionAndJournal('p3', 'C:\\Data\\OldName', '100:0:501', false)
    sim.deleteDir('C:\\Data\\OldName')

    sim.undoAndDeleteJournal('p3')
    assert.equal(sim.journals.has('p3'), false, '.acl journal cleanly deleted when original dir confirmed deleted')
  }

  // Case 3d: VolumeUnavailable / ERROR_ACCESS_DENIED (5) / transient IO (31) -> fails closed & PRESERVES .acl journal!
  for (const scenario of ['volumeUnavailable', 'err5', 'err31']) {
    const sim = createAclRenameSim()
    const orig = sim.createDir('D:\\Work', '200:0:601')
    const aceTag = sim.provisionAndJournal('p4', 'D:\\Work', '200:0:601', false)
    sim.renameDir('D:\\Work', 'D:\\WorkRenamed')
    if (scenario === 'volumeUnavailable') sim.setVolumeMounted(false)
    if (scenario === 'err5') sim.setOpenByIdError(5)
    if (scenario === 'err31') sim.setOpenByIdError(31)

    assert.throws(
      () => sim.undoAndDeleteJournal('p4'),
      `Undo MUST fail closed on ${scenario}`,
    )
    assert.equal(sim.journals.has('p4'), true, `.acl journal MUST be preserved on ${scenario}`)
    assert.equal(orig.aces.has(aceTag), true)

    // Once fault clears / volume remounts, retry removes ACE and cleans journal!
    sim.setVolumeMounted(true)
    sim.setOpenByIdError(0)
    sim.undoAndDeleteJournal('p4')
    assert.equal(orig.aces.has(aceTag), false)
    assert.equal(sim.journals.has('p4'), false)
  }

  // Case 3e: Provision add=true with swapped directory B at workspace path fails closed!
  {
    const sim = createAclRenameSim()
    const dirB = sim.createDir('C:\\Data\\Work', '100:0:999')
    assert.throws(
      () => sim.provisionAndJournal('p5', 'C:\\Data\\Work', '100:0:501', false),
      /FILE_ID_MISMATCH_ON_ADD/,
    )
    assert.equal(dirB.aces.size, 1, 'Swapped dir B MUST NOT receive temporary sandbox Allow ACE')
  }
})

// ---------------------------------------------------------------------------
// 4. [Pi R12 #4 (P2)] SweepOrphanSharedStates MUST NOT re-query state.CanonicalPath
//    via TryResolveWorkspaceIdentity after state.FileIdentity has ALREADY been
//    resolved to the live original directory via OpenFileById (preventing a
//    junction/reparse point at oldPath from stalling orphan recovery forever!).
// ---------------------------------------------------------------------------
test('[Pi R12 #4] SweepOrphanSharedStates restores renamed orphan workspace when junction occupies oldPath without hitting reparse IOException on second lookup', () => {
  const cs = csSource()

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.ok(sweepBody.length > 0)
  assert.match(sweepBody, /bool resolvedOriginalById = false;/)
  assert.match(sweepBody, /bool confirmedDeletedById = false;/)
  assert.match(
    sweepBody,
    /if \(TryOpenPinnedDirectoryByFileIdentity\(state\.CanonicalPath,\s*state\.FileIdentity,\s*READ_CONTROL \| FILE_READ_ATTRIBUTES,\s*out pinnedTrustHandle,\s*out byIdStatus\)\)\s*\{\s*resolvedOriginalById = true;/s,
  )
  assert.match(
    sweepBody,
    /if \(resolvedOriginalById\)\s*\{[\s\S]*?liveExact = trustTargetPath;\s*resolvedLive = true;\s*\} else if \(!confirmedDeletedById\)\s*\{\s*try \{\s*resolvedLive = TryResolveWorkspaceIdentity\(state\.CanonicalPath,\s*out liveFid,\s*out liveExact(?:,\s*out (?:liveLegacyFid64|liveTransitionalFid128))?\);/s,
    'SweepOrphanSharedStates MUST bypass TryResolveWorkspaceIdentity(state.CanonicalPath) once OpenFileById resolved the live original directory',
  )
  assert.match(
    sweepBody,
    /if \(resolvedOriginalById\)\s*\{\s*RestoreSharedPathOriginals\(trustTargetPath,\s*restoreState\);\s*\} else \{\s*RestoreSharedPathOriginals\(state\.CanonicalPath,\s*restoreState\);\s*\}/s,
    'SweepOrphanSharedStates MUST restore directly via resolved trustTargetPath when resolvedOriginalById is true',
  )
  // Dual-hash pass MUST also avoid re-querying old junction path once resolved via OpenFileById!
  assert.match(sweepBody, /bool dualResolvedById = false;/)
  assert.match(
    sweepBody,
    /if \(dualResolvedById\)\s*\{[\s\S]*?liveExact = dualTrustTarget;\s*resolvedLive = true;\s*\} else \{\s*try \{\s*resolvedLive = TryResolveWorkspaceIdentity\(seedState\.CanonicalPath,\s*out liveFid,\s*out liveExact(?:,\s*out (?:liveLegacyFid64|liveTransitionalFid128))?\);/s,
  )

  // Deterministic behavioral simulation reproducing the exact Pi R12 #4 counterexample.
  function createOrphanJunctionSweepSim() {
    const byPath = new Map()
    const byFid = new Map()
    const states = new Map()
    const livePids = new Set()
    let volumeMounted = true
    let resolveWorkspaceCallsOnJunction = 0

    function createDir(dirPath, fid, label, opts = {}) {
      const obj = {
        path: dirPath,
        fid,
        label,
        isReparse: !!opts.isReparse,
        accessDenied: !!opts.accessDenied,
      }
      byPath.set(dirPath, obj)
      if (fid && !opts.isReparse) byFid.set(fid, obj)
      return obj
    }

    function renameDir(oldPath, newPath) {
      const obj = byPath.get(oldPath)
      assert.ok(obj)
      byPath.delete(oldPath)
      obj.path = newPath
      byPath.set(newPath, obj)
    }

    function tryResolveWorkspaceIdentity(p) {
      const obj = byPath.get(p)
      if (!obj) return { resolved: false }
      if (obj.isReparse) {
        resolveWorkspaceCallsOnJunction++
        throw new Error('Reparse point in sandbox grant')
      }
      if (obj.accessDenied) throw new Error('ACCESS_DENIED')
      return { resolved: true, liveFid: obj.fid, liveExact: obj.path }
    }

    function checkLiveAtPathOnly(p, expectedFid) {
      const obj = byPath.get(p)
      if (!obj) return 'TargetMissing'
      if (obj.accessDenied) throw new Error('ACCESS_DENIED')
      if (obj.isReparse || obj.fid !== expectedFid) return 'Mismatch'
      return 'Match'
    }

    function tryResolveLivePathByFileIdentity(expectedFid) {
      if (!volumeMounted) return { ok: false, status: 'VolumeUnavailable', resolvedPath: null }
      const obj = byFid.get(expectedFid)
      if (!obj || obj.isReparse) return { ok: false, status: 'ConfirmedDeletedOnMatchingVolume', resolvedPath: null }
      return { ok: true, status: 'Found', resolvedPath: obj.path, obj }
    }

    function isTrustedStateFile(trustPath) {
      const obj = byPath.get(trustPath)
      // Must be a real non-reparse directory!
      return !!obj && !obj.isReparse && !obj.accessDenied
    }

    function sweepOrphans() {
      for (const [key, st] of Array.from(states.entries())) {
        let trustTargetPath = st.canonicalPath
        let resolvedOriginalById = false
        let confirmedDeletedById = false
        if (st.fileIdentity) {
          let atPathStatus
          let atPathFailed = false
          try {
            atPathStatus = checkLiveAtPathOnly(st.canonicalPath, st.fileIdentity)
          } catch {
            atPathStatus = 'Mismatch'
            atPathFailed = true
          }
          if (atPathStatus !== 'Match') {
            const byId = tryResolveLivePathByFileIdentity(st.fileIdentity)
            if (byId.ok && byId.resolvedPath) {
              trustTargetPath = byId.resolvedPath
              resolvedOriginalById = true
            } else if (byId.status === 'VolumeUnavailable') {
              continue
            } else if (byId.status === 'ConfirmedDeletedOnMatchingVolume') {
              if (atPathFailed) continue
              confirmedDeletedById = true
            } else if (atPathFailed) {
              continue
            }
          }
        }
        if (!isTrustedStateFile(trustTargetPath)) continue

        // Key Pi R12 #4 fix: skip TryResolveWorkspaceIdentity(st.canonicalPath)
        // when resolvedOriginalById is already true!
        if (resolvedOriginalById) {
          // liveFid = st.fileIdentity, liveExact = trustTargetPath
        } else if (!confirmedDeletedById) {
          try { tryResolveWorkspaceIdentity(st.canonicalPath) }
          catch { continue }
        }

        const before = st.holders.length
        st.holders = st.holders.filter(h => livePids.has(h.pid))
        if (st.holders.length === 0) {
          if (st.appliedLowLabel && st.fileIdentity) {
            const byId = tryResolveLivePathByFileIdentity(st.fileIdentity)
            if (byId.status === 'VolumeUnavailable') continue
            if (byId.status === 'Found') {
              byId.obj.label = st.originalLabelSddl
            }
          }
          states.delete(key)
        } else if (st.holders.length !== before) {
          if (resolvedOriginalById) st.canonicalPath = trustTargetPath
        }
      }
    }

    return {
      byPath,
      byFid,
      states,
      livePids,
      getResolveCallsOnJunction: () => resolveWorkspaceCallsOnJunction,
      setVolumeMounted(v) { volumeMounted = v },
      createDir,
      renameDir,
      sweepOrphans,
    }
  }

  // Case 4a (EXACT Pi R12 #4 counterexample): 0 live holders, OldName -> NewName, junction at OldName!
  {
    const sim = createOrphanJunctionSweepSim()
    const orig = sim.createDir('C:\\Data\\OldName', '100:0:830', LOW)
    const key = sha256Hex('FID:100:0:830')
    sim.states.set(key, {
      canonicalPath: 'C:\\Data\\OldName',
      fileIdentity: '100:0:830',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 99999, id: 'crashed-holder' }],
    })
    sim.renameDir('C:\\Data\\OldName', 'C:\\Data\\NewName')
    const junction = sim.createDir('C:\\Data\\OldName', '100:0:998', HIGH, { isReparse: true })

    sim.sweepOrphans()
    assert.equal(sim.getResolveCallsOnJunction(), 0, 'Sweep MUST NOT re-query junction at OldName via TryResolveWorkspaceIdentity')
    assert.equal(orig.label, MEDIUM, 'Orphan sweep MUST restore MEDIUM label onto renamed dir NewName despite junction at OldName')
    assert.equal(junction.label, HIGH, 'Junction at OldName MUST remain completely untouched')
    assert.equal(sim.states.size, 0, 'Orphan state record deleted cleanly AFTER label restoration')
  }

  // Case 4b: 1 dead holder + 1 live holder, OldName -> NewName + junction at OldName -> prunes dead, updates CanonicalPath!
  {
    const sim = createOrphanJunctionSweepSim()
    const orig = sim.createDir('C:\\Data\\OldName', '100:0:831', LOW)
    const key = sha256Hex('FID:100:0:831')
    sim.livePids.add(202)
    sim.states.set(key, {
      canonicalPath: 'C:\\Data\\OldName',
      fileIdentity: '100:0:831',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [{ pid: 101, id: 'dead' }, { pid: 202, id: 'alive' }],
    })
    sim.renameDir('C:\\Data\\OldName', 'C:\\Data\\NewName')
    sim.createDir('C:\\Data\\OldName', '100:0:997', HIGH, { isReparse: true })

    sim.sweepOrphans()
    assert.equal(sim.getResolveCallsOnJunction(), 0)
    assert.equal(orig.label, LOW, 'Workspace MUST remain LOW while live holder 202 is active')
    assert.equal(sim.states.get(key).holders.length, 1)
    assert.equal(sim.states.get(key).canonicalPath, 'C:\\Data\\NewName')
  }

  // Case 4c: Locked-down junction at OldName returning ERROR_ACCESS_DENIED (5) -> STILL resolves NewName via OpenFileById!
  {
    const sim = createOrphanJunctionSweepSim()
    const orig = sim.createDir('C:\\Data\\OldName', '100:0:832', LOW)
    const key = sha256Hex('FID:100:0:832')
    sim.states.set(key, {
      canonicalPath: 'C:\\Data\\OldName',
      fileIdentity: '100:0:832',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [],
    })
    sim.renameDir('C:\\Data\\OldName', 'C:\\Data\\NewName')
    sim.createDir('C:\\Data\\OldName', '100:0:996', HIGH, { isReparse: true, accessDenied: true })

    sim.sweepOrphans()
    assert.equal(orig.label, MEDIUM, 'Locked-down junction at OldName MUST NOT block OpenFileById orphan recovery on NewName')
    assert.equal(sim.states.size, 0)
  }

  // Case 4d: Volume unavailable + junction at OldName -> preserves orphan state file until remount!
  {
    const sim = createOrphanJunctionSweepSim()
    const orig = sim.createDir('D:\\OldName', '300:0:833', LOW)
    const key = sha256Hex('FID:300:0:833')
    sim.states.set(key, {
      canonicalPath: 'D:\\OldName',
      fileIdentity: '300:0:833',
      originalLabelSddl: MEDIUM,
      appliedLowLabel: true,
      holders: [],
    })
    sim.renameDir('D:\\OldName', 'D:\\NewName')
    sim.createDir('D:\\OldName', '300:0:995', HIGH, { isReparse: true })
    sim.setVolumeMounted(false)

    sim.sweepOrphans()
    assert.equal(sim.states.size, 1, 'Orphan state MUST be preserved when target volume is unavailable')
    assert.equal(orig.label, LOW)

    sim.setVolumeMounted(true)
    sim.sweepOrphans()
    assert.equal(orig.label, MEDIUM)
    assert.equal(sim.states.size, 0)
  }
})

// ---------------------------------------------------------------------------
// 5. [OC R11 #2 (P1)] Unreadable Windows peer directory MUST NOT be dropped by
//    Directory.Exists (which returns false on ERROR_ACCESS_DENIED in .NET 4.8).
//    Probe peer state files directly via pinned CreateFileW and fail closed on
//    ERROR_ACCESS_DENIED (5) / transient IOException across Acquire, Release,
//    and SweepOrphanSharedStates!
// ---------------------------------------------------------------------------
test('[OC R11 #2] Peer grant directory scanning removes Directory.Exists pre-filters and fails closed on unreadable peer directories', () => {
  const cs = csSource()

  const existsHelperBody = cs.slice(
    cs.indexOf('static bool StateFileExistsOrInaccessible('),
    cs.indexOf('static bool HasNonNullDacl('),
  )
  assert.match(existsHelperBody, /FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(existsHelperBody, /return err != 2 && err != 3;/)

  const collectSection = cs.slice(
    cs.indexOf('static string TryGetVerifiedAdminSharedGrantsDir()'),
    cs.indexOf('static bool IsLowIntegrityLabelSddl('),
  )
  assert.doesNotMatch(
    collectSection,
    /Directory\.Exists\(/,
    'Coordinated grants dir collection MUST NOT gate on Directory.Exists (returns false on ERROR_ACCESS_DENIED)',
  )
  assert.match(collectSection, /static string TryGetInaccessibleAdminSharedGrantsDir\(\)/)
  assert.match(collectSection, /static string GetUserGrantsCandidateDir\(\)/)
  assert.match(collectSection, /AddUniqueExistingDir\(dirs,\s*TryGetInaccessibleAdminSharedGrantsDir\(\)\);/)
  assert.match(collectSection, /AddUniqueExistingDir\(dirs,\s*GetUserGrantsCandidateDir\(\)\);/)

  const acquireBody = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState('),
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
  )
  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.doesNotMatch(acquireBody, /Directory\.Exists\(/, 'AcquirePathState MUST NOT filter peer dirs via Directory.Exists')
  assert.doesNotMatch(releaseBody, /Directory\.Exists\(/, 'ReleasePathStateCore MUST NOT filter peer dirs via Directory.Exists')
  assert.doesNotMatch(sweepBody, /Directory\.Exists\(/, 'SweepOrphanSharedStates MUST NOT filter dirs via Directory.Exists')
  assert.match(acquireBody, /IsTrustedStateFileCore\(peerFile,\s*workspace,\s*true\)/)
  assert.match(releaseBody, /IsTrustedStateFileCore\(stateFile,\s*trustWorkspace,\s*true\)/)

  // Deterministic behavioral simulation: peerDir returns ERROR_ACCESS_DENIED (5) while holding live peer holder B!
  function createPeerDirSim(peerMode) {
    // peerMode: 'accessDenied5' | 'ioError31' | 'missing3' | 'liveHolder'
    const dir = { label: LOW }
    const userState = { holders: [{ pid: 101, id: 'H1' }], appliedLowLabel: true, originalLabel: MEDIUM }
    const livePids = new Set([101, 202])
    let userStateDeleted = false

    function probePeerStateFile() {
      if (peerMode === 'missing3') return { exists: false, err: 3 }
      if (peerMode === 'accessDenied5') return { exists: true, err: 5 }
      if (peerMode === 'ioError31') return { exists: true, err: 31 }
      return { exists: true, err: 0, state: { holders: [{ pid: 202, id: 'H2' }] } }
    }

    function openPeerStateStrict() {
      const p = probePeerStateFile()
      if (!p.exists) return null
      if (p.err === 5) throw Object.assign(new Error('ACCESS_DENIED'), { name: 'UnauthorizedAccessException', code: 5 })
      if (p.err !== 0) throw Object.assign(new Error('IO_' + p.err), { name: 'IOException', code: p.err })
      return p.state
    }

    function releaseH1() {
      livePids.delete(101)
      const combined = userState.holders.filter(h => h.id !== 'H1' && livePids.has(h.pid))
      const peer = openPeerStateStrict()
      if (peer) combined.push(...peer.holders.filter(h => h.id !== 'H1' && livePids.has(h.pid)))
      if (combined.length === 0) {
        dir.label = MEDIUM
        userStateDeleted = true
      }
    }

    function sweepUserOrphan() {
      livePids.delete(101)
      let peer
      try { peer = openPeerStateStrict() }
      catch { return } // Fail closed: preserve state and do not restore!
      if (peer && peer.holders.some(h => livePids.has(h.pid))) return
      dir.label = MEDIUM
      userStateDeleted = true
    }

    return { dir, isDeleted: () => userStateDeleted, releaseH1, sweepUserOrphan }
  }

  for (const mode of ['accessDenied5', 'ioError31']) {
    const sim = createPeerDirSim(mode)
    assert.throws(() => sim.releaseH1(), `Release MUST fail closed when peer dir returns ${mode}`)
    assert.equal(sim.dir.label, LOW, `Workspace MUST stay LOW when peer dir returns ${mode}`)
    assert.equal(sim.isDeleted(), false, `Own state file MUST NOT be deleted when peer dir returns ${mode}`)

    sim.sweepUserOrphan()
    assert.equal(sim.dir.label, LOW, `Sweep MUST NOT restore label when peer dir returns ${mode}`)
    assert.equal(sim.isDeleted(), false, `Sweep MUST NOT delete state when peer dir returns ${mode}`)
  }

  // Positive control: genuinely absent peer dir (ERROR_PATH_NOT_FOUND = 3) releases cleanly.
  {
    const sim = createPeerDirSim('missing3')
    sim.releaseH1()
    assert.equal(sim.dir.label, MEDIUM)
    assert.equal(sim.isDeleted(), true)
  }
})

// ---------------------------------------------------------------------------
// 6. [OC R11 #3 (P1)] ReleasePathStateCore and AcquirePathState MUST compute
//    pathHash directly from verified File-ID via ComputeStateKeyFromIdentity
//    and never re-query the filesystem in a non-strict fallback helper.
// ---------------------------------------------------------------------------
test('[OC R11 #3] ReleasePathStateCore and AcquirePathState preserve verified File-ID hash without non-strict filesystem re-query', () => {
  const cs = csSource()

  const acquireBody = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState('),
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
  )
  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.doesNotMatch(acquireBody, /\bPathStateHash\(|TryGetNtfsFileId\(/)
  assert.doesNotMatch(releaseBody, /\bPathStateHash\(|TryGetNtfsFileId\(/)
  assert.match(acquireBody, /string legacyHash = LegacyPathStateHashFromExactPath\(canonical\);/)
  assert.match(releaseBody, /string legacyHash = LegacyPathStateHashFromExactPath\(canonical\);/)
  assert.match(
    releaseBody,
    /if \(!String\.IsNullOrEmpty\(expectedFileIdentity\)\)\s*\{[\s\S]*?pathHash = ComputeStateKeyFromIdentity\(expectedFileIdentity,\s*canonical\);/s,
    'ReleasePathStateCore MUST keep persisted expectedFileIdentity even when ComputeWorkspaceStateKey throws IOException',
  )
  assert.match(
    releaseBody,
    /if \(!String\.IsNullOrEmpty\(fileIdentity\)\)\s*\{[\s\S]*?pathHash = ComputeStateKeyFromIdentity\(fileIdentity,\s*canonical\);/s,
    'ReleasePathStateCore MUST compute pathHash directly from verified fileIdentity',
  )

  // Behavioral check: transient pathname lookup failure with persisted File-ID F keeps FID hash!
  function computeReleaseHash(workspace, expectedFid, strictProbe) {
    let liveFid = ''
    let canonical = workspace
    let pathHash = ''
    try {
      const r = strictProbe(workspace)
      liveFid = r.fid
      canonical = r.exact
      pathHash = liveFid ? sha256Hex('FID:' + liveFid) : sha256Hex('PATH:' + canonical)
    } catch {
      if (expectedFid) {
        pathHash = sha256Hex('FID:' + expectedFid)
      } else {
        throw new Error('NO_EXPECTED_FID')
      }
    }
    const effective = expectedFid || liveFid
    if (effective) pathHash = sha256Hex('FID:' + effective)
    return pathHash
  }

  const F = '100:0:888'
  const expectedHash = sha256Hex('FID:' + F)
  assert.equal(
    computeReleaseHash('C:\\Data\\Work', F, () => { throw new Error('TRANSIENT_EIO') }),
    expectedHash,
    'Transient pathname error MUST NOT discard persisted File-ID F in favor of PATH hash',
  )
  assert.equal(
    computeReleaseHash('C:\\Data\\Work', '', () => ({ fid: F, exact: 'C:\\Data\\Work' })),
    expectedHash,
    'Verified live File-ID F MUST directly produce FID hash',
  )
})

// ---------------------------------------------------------------------------
// 7. [OC R11 #4 (P1)] Multi-account workspace rename MUST validate User B's
//    ACE directly on the live OpenFileById SafeFileHandle via
//    WorkspaceAuthorizesUserSidOnHandle across LoadSharedState,
//    ReleasePathStateCore, and SweepOrphanSharedStates!
// ---------------------------------------------------------------------------
test('[OC R11 #4] WorkspaceAuthorizesUserSidOnHandle validates User B ACE on live OpenFileById handle across ReleasePathStateCore, SweepOrphanSharedStates, and LoadSharedState', () => {
  const cs = csSource()

  const authBlock = cs.slice(
    cs.indexOf('static bool WorkspaceAuthorizesUserSid('),
    cs.indexOf('static SecurityIdentifier CurrentUserSid('),
  )
  assert.match(authBlock, /static bool WorkspaceAuthorizesUserSidOnHandle\(SafeFileHandle workspaceHandle,\s*SecurityIdentifier candidateSid\)/)
  assert.match(authBlock, /static bool WorkspaceAuthorizesUserSidOnHandle\(SafeFileHandle workspaceHandle,\s*SecurityIdentifier candidateSid,\s*bool propagateIoErrors\)/)
  assert.match(authBlock, /workspaceHandle\.DangerousAddRef\(ref addedRef\);/)
  assert.match(authBlock, /WorkspaceAuthorizesUserSidOnRawHandle\(workspaceHandle\.DangerousGetHandle\(\)/)
  assert.match(authBlock, /GetSecurityInfo\(handle,\s*SE_FILE_OBJECT,\s*OWNER_SECURITY_INFORMATION \| DACL_SECURITY_INFORMATION/)

  const trustedOnHandleBlock = cs.slice(
    cs.indexOf('static bool IsTrustedStateFileOnHandle('),
    cs.indexOf('static string EnsureSharedGrantsDir('),
  )
  assert.ok(trustedOnHandleBlock.length > 0)
  assert.match(trustedOnHandleBlock, /TrustedStateSidsOnHandle\(workspaceHandle,\s*out workspaceOwnerUnavailable,\s*propagateIoErrors\)/)
  assert.match(trustedOnHandleBlock, /WorkspaceAuthorizesUserSidOnHandle\(workspaceHandle,\s*fileOwner,\s*propagateIoErrors\)/)
  assert.match(trustedOnHandleBlock, /WorkspaceAuthorizesUserSidOnHandle\(workspaceHandle,\s*sid,\s*propagateIoErrors\)/)
  assert.match(trustedOnHandleBlock, /IsPrivilegedOrWorkspaceOwnerOnHandle\(fileOwner,\s*workspaceHandle,\s*propagateIoErrors\)/)

  const loadBlock = cs.slice(
    cs.indexOf('static SharedPathState LoadSharedStateOnHandle('),
    cs.indexOf('static bool IsPathInsideUserGrantsDirectory('),
  )
  assert.match(loadBlock, /TryOpenPinnedDirectoryByFileIdentity\(state\.CanonicalPath,\s*state\.FileIdentity,\s*READ_CONTROL \| FILE_READ_ATTRIBUTES,\s*out pinnedWorkspaceHandle,\s*out byIdStatus\)/)
  assert.match(loadBlock, /IsTrustedStateFileOnHandle\(statePath,\s*pinnedWorkspaceHandle,\s*true\)/)
  assert.match(loadBlock, /ReadValidatedStateFileText\(statePath,\s*null,\s*pinnedWorkspaceHandle\)/)

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.match(releaseBody, /TryOpenPinnedDirectoryByFileIdentity\(workspace,\s*expectedFileIdentity,\s*READ_CONTROL \| FILE_READ_ATTRIBUTES,\s*out pinnedTrustHandle,\s*out trustByIdStatus\)/)
  assert.match(releaseBody, /IsTrustedStateFileOnHandle\(stateFile,\s*pinnedTrustHandle,\s*true\)/)
  assert.match(releaseBody, /LoadSharedStateOnHandle\(stateFile,\s*pinnedTrustHandle\)/)

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(sweepBody, /IsTrustedStateFileOnHandle\(statePath,\s*pinnedTrustHandle,\s*false\)/)
  assert.match(sweepBody, /IsTrustedStateFileOnHandle\(peerPath,\s*pinnedTrustHandle,\s*false\)/)
  assert.match(sweepBody, /LoadSharedStateOnHandle\(peerPath,\s*pinnedTrustHandle\)/)
  assert.match(sweepBody, /IsTrustedStateFileOnHandle\(statePath,\s*dualPinnedTrustHandle,\s*false\)/)

  // Deterministic multi-account rename simulation (oldPath missing & path-resolution unavailable).
  const USER_A = 'S-1-5-21-1-2-3-1001'
  const USER_B = 'S-1-5-21-1-2-3-1002'
  const USER_C = 'S-1-5-21-1-2-3-1003'
  const byPath = new Map()
  const byFid = new Map()
  const dir = { fid: '100:0:910', owner: USER_A, allowedUsers: new Set([USER_A, USER_B]), label: LOW, isReparse: false }
  byPath.set('C:\\Shared\\NewName', dir) // OldName is missing!
  byFid.set(dir.fid, dir)

  function workspaceAuthorizesUserSidOnHandle(wsHandle, candidateSid) {
    if (!wsHandle || wsHandle.isReparse) return false
    return wsHandle.owner === candidateSid || wsHandle.allowedUsers.has(candidateSid)
  }

  function validateRenamedStateFile(stateFile, oldPath) {
    // Path lookup on missing oldPath fails; OpenFileById pins live renamed handle!
    assert.equal(byPath.has(oldPath), false)
    const wsHandle = byFid.get(stateFile.fileIdentity)
    assert.ok(wsHandle)
    if (!workspaceAuthorizesUserSidOnHandle(wsHandle, stateFile.fileOwner)) return false
    for (const writer of stateFile.writers) {
      if (!workspaceAuthorizesUserSidOnHandle(wsHandle, writer)) return false
    }
    return true
  }

  // Authorized User B's state file validates cleanly on live renamed handle despite missing oldPath!
  assert.equal(
    validateRenamedStateFile({ fileIdentity: '100:0:910', fileOwner: USER_B, writers: [USER_A, USER_B] }, 'C:\\Shared\\OldName'),
    true,
    'User B ACE MUST validate directly on live OpenFileById workspace handle',
  )
  // Unauthorized User C's state file is STILL rejected on live renamed handle!
  assert.equal(
    validateRenamedStateFile({ fileIdentity: '100:0:910', fileOwner: USER_C, writers: [USER_A, USER_C] }, 'C:\\Shared\\OldName'),
    false,
    'Unauthorized User C MUST be rejected by WorkspaceAuthorizesUserSidOnHandle',
  )
})

// ---------------------------------------------------------------------------
// 8. [OC R11 #10 (P2)] Transient LookupAccountSidW failures MUST fail closed
//    during authorized-user enumeration for SaveSharedState instead of
//    silently omitting authorized User B from the newly published state-file
//    DACL; ONLY definitive ERROR_NONE_MAPPED (1332) returns false!
// ---------------------------------------------------------------------------
test('[OC R11 #10] TryLookupSidNameUse distinguishes ERROR_NONE_MAPPED (1332) from transient errors and EnumerateWorkspaceAuthorizedUserSids fails closed', () => {
  const cs = csSource()

  const sidBlock = cs.slice(
    cs.indexOf('const int ERROR_NONE_MAPPED = 1332;'),
    cs.indexOf('static bool WorkspaceAuthorizesUserSid('),
  )
  assert.ok(sidBlock.length > 0)
  assert.match(sidBlock, /static bool TryLookupSidNameUse\(IntPtr sidPtr,\s*bool propagateTransientErrors,\s*out int sidUse\)/)
  assert.match(sidBlock, /if \(err == ERROR_NONE_MAPPED\)\s*\{[\s\S]*?return false;\s*\}/s)
  assert.match(
    sidBlock,
    /if \(propagateTransientErrors\)\s*\{\s*throw new IOException\("Transient LookupAccountSidW error/s,
  )

  const enumBlock = cs.slice(
    cs.indexOf('static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSids('),
    cs.indexOf('static bool WorkspaceAuthorizesUserSid('),
  )
  assert.doesNotMatch(
    enumBlock,
    /catch \(Exception\)/,
    'EnumerateWorkspaceAuthorizedUserSids MUST NOT swallow transient LookupAccountSidW/Win32 exceptions',
  )
  assert.match(enumBlock, /if \(!IsIndividualUserSid\(aceSidPtr,\s*true\)\) continue;/)
  assert.match(enumBlock, /if \(WorkspaceAuthorizesUserSid\(workspacePath,\s*candidates\[i\],\s*true\)\)/)

  // Deterministic behavioral simulation: transient DC/RPC errors vs ERROR_NONE_MAPPED (1332).
  function createLookupSim(sidResults) {
    function tryLookupSidNameUse(sid, propagateTransientErrors) {
      const r = sidResults.get(sid)
      if (!r) return { ok: false }
      if (r.err === 0) return { ok: true, sidUse: r.sidUse }
      if (r.err === 1332) return { ok: false } // ERROR_NONE_MAPPED
      if (propagateTransientErrors) {
        throw Object.assign(new Error('TRANSIENT_LOOKUP_' + r.err), { name: 'IOException', code: r.err })
      }
      return { ok: false }
    }

    function enumerateAuthorizedUsers(aceSids) {
      const out = []
      for (const sid of aceSids) {
        const res = tryLookupSidNameUse(sid, true)
        if (res.ok && res.sidUse === 1) out.push(sid)
      }
      return out
    }

    return { enumerateAuthorizedUsers }
  }

  // Transient LookupAccountSidW errors (5=ACCESS_DENIED, 1722=RPC_S_SERVER_UNAVAILABLE, 1311=NO_LOGON_SERVERS) MUST throw!
  for (const transientErr of [5, 1311, 1722, 1789]) {
    const sim = createLookupSim(new Map([
      ['S-1-5-21-1-1002', { err: transientErr }],
    ]))
    assert.throws(
      () => sim.enumerateAuthorizedUsers(['S-1-5-21-1-1002']),
      err => err.code === transientErr,
      `Transient LookupAccountSidW error ${transientErr} MUST fail closed instead of silently dropping User B`,
    )
  }

  // Definitive ERROR_NONE_MAPPED (1332) skips unmapped/deleted SID cleanly while preserving mapped User B!
  {
    const sim = createLookupSim(new Map([
      ['S-1-5-21-1-9999', { err: 1332 }],
      ['S-1-5-21-1-1002', { err: 0, sidUse: 1 }],
      ['S-1-5-21-1-5000', { err: 0, sidUse: 2 }], // Group (not SidTypeUser)
    ]))
    assert.deepEqual(
      sim.enumerateAuthorizedUsers(['S-1-5-21-1-9999', 'S-1-5-21-1-1002', 'S-1-5-21-1-5000']),
      ['S-1-5-21-1-1002'],
    )
  }
})

// ---------------------------------------------------------------------------
// 9. [OC R11 #11 (P2)] State-file deletion MUST NOT gate File.Delete on
//    File.Exists (which returns false on ERROR_ACCESS_DENIED in .NET 4.8 and
//    leaves completed state files intact for replay!). Call File.Delete
//    directly catching ONLY FileNotFoundException / DirectoryNotFoundException!
// ---------------------------------------------------------------------------
test('[OC R11 #11] AcquirePathState, ReleasePathStateCore, and SweepOrphanSharedStates delete state files directly without File.Exists gates and propagate delete failures', () => {
  const cs = csSource()

  const deleteHelperBody = cs.slice(
    cs.indexOf('static void DeleteStateFileStrict('),
    cs.indexOf('static string TryGetVerifiedAdminSharedGrantsDir()'),
  )
  assert.ok(deleteHelperBody.length > 0, 'DeleteStateFileStrict helper must exist')
  assert.doesNotMatch(deleteHelperBody, /File\.Exists\(/)
  assert.match(deleteHelperBody, /File\.Delete\(path\);/)
  assert.match(deleteHelperBody, /catch \(FileNotFoundException\)/)
  assert.match(deleteHelperBody, /catch \(DirectoryNotFoundException\)/)
  assert.doesNotMatch(deleteHelperBody, /catch \(UnauthorizedAccessException\)/)
  assert.doesNotMatch(deleteHelperBody, /catch \(IOException\)/)

  const acquireBody = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState('),
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
  )
  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.doesNotMatch(acquireBody, /File\.Exists\(/, 'AcquirePathState MUST NOT gate state-file delete on File.Exists')
  assert.doesNotMatch(releaseBody, /File\.Exists\(/, 'ReleasePathStateCore MUST NOT gate state-file delete on File.Exists')
  assert.doesNotMatch(sweepBody, /File\.Exists\(/, 'SweepOrphanSharedStates MUST NOT gate state-file checks or deletes on File.Exists')
  assert.match(acquireBody, /DeleteStateFileStrict\(consolidatedSecondaryFiles\[i\]\);/)
  assert.match(
    releaseBody,
    /try \{ File\.Delete\(loadedFiles\[i\]\); \}\s*catch \(FileNotFoundException\) \{\}\s*catch \(DirectoryNotFoundException\) \{\}/s,
  )
  assert.match(releaseBody, /DeleteStateFileStrict\(loadedFiles\[i\]\);/)
  assert.match(sweepBody, /DeleteStateFileStrict\(statePath\);/)
  assert.match(sweepBody, /DeleteStateFileStrict\(emptyPeerPaths\[i\]\);/)
  assert.match(sweepBody, /DeleteStateFileStrict\(matchedFiles\[i\]\);/)

  // Deterministic behavioral simulation: delete failing with ACCESS_DENIED / SHARING_VIOLATION vs missing file!
  function deleteStateFileStrict(deleteFn) {
    try {
      deleteFn()
    } catch (err) {
      if (err.name === 'FileNotFoundException' || err.name === 'DirectoryNotFoundException') return
      throw err
    }
  }

  // Genuine absence (FileNotFoundException / DirectoryNotFoundException) succeeds cleanly.
  deleteStateFileStrict(() => { throw Object.assign(new Error('gone'), { name: 'FileNotFoundException' }) })
  deleteStateFileStrict(() => { throw Object.assign(new Error('dir gone'), { name: 'DirectoryNotFoundException' }) })

  // Access denied / sharing violation propagates fail-closed so completed state is never silently left for replay!
  assert.throws(
    () => deleteStateFileStrict(() => { throw Object.assign(new Error('denied'), { name: 'UnauthorizedAccessException' }) }),
    err => err.name === 'UnauthorizedAccessException',
  )
  assert.throws(
    () => deleteStateFileStrict(() => { throw Object.assign(new Error('locked'), { name: 'IOException' }) }),
    err => err.name === 'IOException',
  )
})

// ---------------------------------------------------------------------------
// 10. Strict C# 5.0 syntax compliance, zero forbidden APIs, and balanced
//     lexical + raw delimiters.
// ---------------------------------------------------------------------------
test('[Pi R12] WindowsLauncher.cs strictly obeys C# 5.0 syntax, zero forbidden APIs, and balanced lexical + raw delimiters', () => {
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

  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length, 'Raw braces must balance')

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
  assert.equal(count('{'), count('}'), 'Lexical braces must balance in C# code')
  assert.equal(count('('), count(')'), 'Lexical parentheses must balance in C# code')
  assert.equal(count('['), count(']'), 'Lexical brackets must balance in C# code')
})
