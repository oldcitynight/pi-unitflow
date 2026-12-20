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
// 1. [Pi R13 #1 (P1)] Never classify a reparse handle returned by OpenFileById
//    as ConfirmedDeletedOnMatchingVolume! An existing NTFS/ReFS directory can
//    acquire reparse metadata (cloud placeholder / dedup / filter tag) while
//    retaining its exact File-ID — it is NOT deleted. Add BlockedReparse and
//    fail closed across ChangeRule/Undo, ReleasePathStateCore,
//    SweepOrphanSharedStates, RestoreMandatoryLabel, CheckLiveFileIdentity,
//    ResolveLiveTargetPathForIdentity, and LoadSharedState!
// ---------------------------------------------------------------------------
test('[Pi R13 #1] OpenFileById never classifies a reparse handle as ConfirmedDeletedOnMatchingVolume and all recovery callers fail closed preserving state and .acl journal', () => {
  const cs = csSource()

  const openByIdBlock = cs.slice(
    cs.indexOf('enum ByIdOpenStatus'),
    cs.indexOf('static LiveIdentityStatus CheckLiveFileIdentity('),
  )
  assert.ok(openByIdBlock.length > 0)
  assert.match(
    openByIdBlock,
    /enum ByIdOpenStatus\s*\{\s*Found,\s*ConfirmedDeletedOnMatchingVolume,\s*VolumeUnavailable,\s*BlockedReparse,\s*UnexpectedTarget,\s*\}/s,
  )

  const onVolBody = cs.slice(
    cs.indexOf('static bool TryOpenObjectOnVolumeHandle('),
    cs.indexOf('static bool TryOpenPinnedDirectoryByFileIdentity('),
  )
  assert.ok(onVolBody.length > 0)
  // ConfirmedDeletedOnMatchingVolume inside TryOpenObjectOnVolumeHandle MUST appear
  // ONLY inside the rawHandle == INVALID_HANDLE_VALUE branch (Win32 2/3), NEVER after
  // OpenFileById succeeded on a live handle!
  const invalidHandleIdx = onVolBody.indexOf('if (rawHandle == INVALID_HANDLE_VALUE)')
  const keepOpenIdx = onVolBody.indexOf('bool keepOpen = false;')
  assert.ok(invalidHandleIdx > 0 && keepOpenIdx > invalidHandleIdx)
  const postOpenBody = onVolBody.slice(keepOpenIdx)
  assert.doesNotMatch(
    postOpenBody,
    /(?:status = ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume|outcome = VolumeByIdProbeOutcome\.(?:ConfirmedDeletedOnMatchingVolume|GuardedNtfsDeletedCandidate))/,
    'TryOpenObjectOnVolumeHandle MUST NEVER assign ConfirmedDeletedOnMatchingVolume or GuardedNtfsDeletedCandidate after OpenFileById succeeded',
  )
  const preOpenDeleteMatches = onVolBody.slice(invalidHandleIdx, keepOpenIdx).match(/status = ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume;/g) || []
  assert.ok(
    preOpenDeleteMatches.length >= 1,
    'TryOpenObjectOnVolumeHandle MUST set ConfirmedDeletedOnMatchingVolume ONLY inside the rawHandle == INVALID_HANDLE_VALUE error branch',
  )
  assert.match(
    onVolBody,
    /if \(\(info\.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT\) != 0\)\s*\{\s*status = ByIdOpenStatus\.BlockedReparse;\s*outcome = VolumeByIdProbeOutcome\.BlockedReparse;\s*return false;\s*\}/s,
    'Live reparse handle from OpenFileById MUST return ByIdOpenStatus.BlockedReparse',
  )
  assert.match(
    onVolBody,
    /if \(requireDirectory && \(info\.FileAttributes & FILE_ATTRIBUTE_DIRECTORY\) == 0\)\s*\{\s*status = ByIdOpenStatus\.UnexpectedTarget;\s*outcome = VolumeByIdProbeOutcome\.UnexpectedTarget;\s*return false;\s*\}/s,
  )
  assert.match(
    onVolBody,
    /if \(!HandleMatchesExpectedFileIdentity\(rawHandle,\s*info,\s*normalizedExpected\)\)\s*\{\s*status = ByIdOpenStatus\.UnexpectedTarget;\s*outcome = VolumeByIdProbeOutcome\.UnexpectedTarget;\s*return false;\s*\}/s,
  )

  // Verify TryOpenPinnedObjectByFileIdentity propagates BlockedReparse with precedence over UnexpectedTarget, access denial, Found, and ConfirmedDeletedOnMatchingVolume.
  assert.match(openByIdBlock, /bool blockedReparseOnMatchingVolume = false;/)
  assert.match(openByIdBlock, /else if \(fastOutcome == VolumeByIdProbeOutcome\.BlockedReparse\)\s*\{\s*blockedReparseOnMatchingVolume = true;/s)
  assert.match(openByIdBlock, /if \(enumOutcome == VolumeByIdProbeOutcome\.BlockedReparse\)\s*\{\s*blockedReparseOnMatchingVolume = true;/s)
  const blockedRetIdx = openByIdBlock.lastIndexOf('if (blockedReparseOnMatchingVolume)')
  const accessDeniedRetIdx = openByIdBlock.lastIndexOf('if (matchingAccessDenied != null || fastPathAccessDenied || enumAccessDenied)')
  const foundRetIdx = openByIdBlock.lastIndexOf('if (foundHandle != null && matchingMountedVolumeCount == 1)')
  const deletedRetIdx = openByIdBlock.lastIndexOf('if (!sawFastFound && (sawConfirmedDeleted || sawGuardedNtfsDeleted) && matchingMountedVolumeCount == 1)')
  assert.ok(blockedRetIdx > 0 && accessDeniedRetIdx > blockedRetIdx && foundRetIdx > accessDeniedRetIdx && deletedRetIdx > foundRetIdx)

  // Verify ALL callers fail closed on BlockedReparse!
  const changeRuleBody = cs.slice(
    cs.indexOf('static void ChangeRule('),
    cs.indexOf('static void ApplyDaclChangeToPinnedHandle('),
  )
  assert.match(changeRuleBody, /if \(byIdStatus == ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume\)\s*\{\s*return;\s*\}/s)
  assert.match(changeRuleBody, /if \(byIdStatus == ByIdOpenStatus\.BlockedReparse\)\s*\{\s*throw new IOException\(/s)

  const restoreByIdBody = cs.slice(
    cs.indexOf('static void RestoreMandatoryLabelByFileIdentity('),
    cs.indexOf('static void RestoreMandatoryLabel(string path, string originalSddl)'),
  )
  assert.match(restoreByIdBody, /if \(byIdStatus == ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume\)\s*\{\s*return;\s*\}/s)
  assert.match(restoreByIdBody, /if \(byIdStatus == ByIdOpenStatus\.BlockedReparse\)\s*\{\s*throw new IOException\(/s)

  const checkLiveBody = cs.slice(
    cs.indexOf('static LiveIdentityStatus CheckLiveFileIdentity('),
    cs.indexOf('static bool MatchesLiveFileIdentity('),
  )
  assert.match(checkLiveBody, /if \(byIdStatus == ByIdOpenStatus\.BlockedReparse\)\s*\{\s*throw new IOException\(/s)
  assert.match(checkLiveBody, /if \(byIdStatus != ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume\)\s*\{\s*throw new IOException\(/s)

  const resolveBody = cs.slice(
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
    cs.indexOf('static string ResolveLiveCanonicalPathForSave('),
  )
  assert.match(resolveBody, /if \(byIdStatus == ByIdOpenStatus\.BlockedReparse\)\s*\{\s*throw new IOException\(/s)
  assert.match(resolveBody, /if \(byIdStatus != ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume\)\s*\{\s*throw new IOException\(/s)

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.match(releaseBody, /else if \(trustByIdStatus == ByIdOpenStatus\.BlockedReparse\)\s*\{\s*throw new IOException\(/s)

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(sweepBody, /else if \(byIdStatus == ByIdOpenStatus\.BlockedReparse \|\| byIdStatus == ByIdOpenStatus\.UnexpectedTarget\)\s*\{\s*return;\s*\}/s)
  assert.match(sweepBody, /else if \(seedByIdStatus != ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume \|\| seedAtPathFailed\)\s*\{\s*return;\s*\}/s)

  const loadBody = cs.slice(
    cs.indexOf('static SharedPathState LoadSharedState('),
    cs.indexOf('static bool IsPathInsideUserGrantsDirectory('),
  )
  assert.match(loadBody, /else if \(byIdStatus == ByIdOpenStatus\.BlockedReparse\)\s*\{\s*throw new IOException\(/s)

  // Deterministic behavioral simulation: live directory acquires cloud/dedup reparse metadata while keeping its exact File-ID!
  function createReparseRecoverySim() {
    const byPath = new Map()
    const byFid = new Map()
    const states = new Map()
    const journals = new Map()

    function createDir(p, fid, label) {
      const obj = { path: p, fid, label, isDir: true, isReparse: false, aces: new Set(['ADMIN:FullControl']) }
      byPath.set(p, obj)
      byFid.set(fid, obj)
      return obj
    }

    function openById(fid) {
      const obj = byFid.get(fid)
      if (!obj) return { ok: false, status: 'ConfirmedDeletedOnMatchingVolume' }
      if (obj.isReparse) return { ok: false, status: 'BlockedReparse' }
      if (!obj.isDir || obj.fid !== fid) return { ok: false, status: 'UnexpectedTarget' }
      return { ok: true, status: 'Found', obj }
    }

    function provision(profile, dir) {
      const aceTag = `SANDBOX:${profile}`
      const key = sha256Hex(dir.fid)
      states.set(key, {
        canonicalPath: dir.path,
        fileIdentity: dir.fid,
        originalLabel: dir.label,
        appliedLowLabel: true,
        holders: [profile],
      })
      journals.set(profile, { profile, workspace: dir.path, fid: dir.fid, aceTag })
      dir.aces.add(aceTag)
      dir.label = LOW
      return { key, aceTag }
    }

    function undoAndDeleteJournal(profile) {
      const j = journals.get(profile)
      assert.ok(j)
      let failure = null
      // 1) ChangeRule removal
      try {
        const atPath = byPath.get(j.workspace)
        if (atPath && !atPath.isReparse && atPath.fid === j.fid) {
          atPath.aces.delete(j.aceTag)
        } else {
          const res = openById(j.fid)
          if (res.ok) res.obj.aces.delete(j.aceTag)
          else if (res.status !== 'ConfirmedDeletedOnMatchingVolume') {
            throw Object.assign(new Error('BY_ID_' + res.status), { status: res.status })
          }
        }
      } catch (e) { failure = e }
      // 2) ReleasePathStateCore
      try {
        const key = sha256Hex(j.fid)
        const st = states.get(key)
        if (st) {
          st.holders = st.holders.filter(h => h !== profile)
          if (st.holders.length === 0) {
            if (st.appliedLowLabel) {
              const res = openById(st.fileIdentity)
              if (res.ok) res.obj.label = st.originalLabel
              else if (res.status !== 'ConfirmedDeletedOnMatchingVolume') {
                throw Object.assign(new Error('RELEASE_' + res.status), { status: res.status })
              }
            }
            states.delete(key)
          }
        }
      } catch (e) { if (!failure) failure = e }
      if (failure) throw failure
      journals.delete(profile)
    }

    function sweepOrphans() {
      for (const [key, st] of Array.from(states.entries())) {
        const res = openById(st.fileIdentity)
        if (!res.ok && res.status !== 'ConfirmedDeletedOnMatchingVolume') {
          continue // Fail closed: preserve state!
        }
        if (res.ok && st.appliedLowLabel) res.obj.label = st.originalLabel
        states.delete(key)
      }
    }

    return { byPath, byFid, states, journals, createDir, provision, undoAndDeleteJournal, sweepOrphans }
  }

  // Case 1a: Directory stays in place and acquires cloud/dedup reparse metadata!
  {
    const sim = createReparseRecoverySim()
    const fid = 'FID128:0123456789abcdef:0102030405060708090a0b0c0d0e0f10'
    const dir = sim.createDir('C:\\Cloud\\Work', fid, MEDIUM)
    const { key, aceTag } = sim.provision('p1', dir)
    assert.equal(dir.label, LOW)
    assert.equal(dir.aces.has(aceTag), true)

    // Filter driver adds FILE_ATTRIBUTE_REPARSE_POINT while keeping exact File-ID!
    dir.isReparse = true

    assert.throws(() => sim.undoAndDeleteJournal('p1'), /BlockedReparse/)
    assert.equal(sim.journals.has('p1'), true, '.acl journal MUST be preserved when live directory bears reparse metadata')
    assert.equal(sim.states.has(key), true, 'Final recovery state record MUST NOT be deleted on BlockedReparse')
    assert.equal(dir.label, LOW)
    assert.equal(dir.aces.has(aceTag), true)

    // SweepOrphanSharedStates MUST also preserve recovery state on BlockedReparse!
    sim.sweepOrphans()
    assert.equal(sim.states.has(key), true, 'SweepOrphanSharedStates MUST preserve recovery state on BlockedReparse')

    // Once reparse metadata clears, retry removes ACE, restores MEDIUM, and deletes state + journal!
    dir.isReparse = false
    sim.undoAndDeleteJournal('p1')
    assert.equal(dir.aces.has(aceTag), false)
    assert.equal(dir.label, MEDIUM)
    assert.equal(sim.states.has(key), false)
    assert.equal(sim.journals.has('p1'), false)
  }

  // Case 1b: Renamed directory acquires reparse metadata at NewName while OldName is missing!
  {
    const sim = createReparseRecoverySim()
    const fid = 'FID128:0123456789abcdef:1112131415161718191a1b1c1d1e1f20'
    const dir = sim.createDir('C:\\Cloud\\Old', fid, MEDIUM)
    const { key, aceTag } = sim.provision('p2', dir)
    sim.byPath.delete('C:\\Cloud\\Old')
    dir.path = 'C:\\Cloud\\New'
    sim.byPath.set('C:\\Cloud\\New', dir)
    dir.isReparse = true

    assert.throws(() => sim.undoAndDeleteJournal('p2'), /BlockedReparse/)
    assert.equal(sim.journals.has('p2'), true)
    assert.equal(sim.states.has(key), true)

    dir.isReparse = false
    sim.undoAndDeleteJournal('p2')
    assert.equal(dir.aces.has(aceTag), false)
    assert.equal(dir.label, MEDIUM)
    assert.equal(sim.states.has(key), false)
    assert.equal(sim.journals.has('p2'), false)
  }

  // Case 1c: Genuine deletion on matching volume -> ConfirmedDeletedOnMatchingVolume cleans up cleanly!
  {
    const sim = createReparseRecoverySim()
    const fid = 'FID128:0123456789abcdef:2122232425262728292a2b2c2d2e2f30'
    const dir = sim.createDir('C:\\Cloud\\Gone', fid, MEDIUM)
    const { key } = sim.provision('p3', dir)
    sim.byPath.delete('C:\\Cloud\\Gone')
    sim.byFid.delete(fid)

    sim.undoAndDeleteJournal('p3')
    assert.equal(sim.states.has(key), false)
    assert.equal(sim.journals.has('p3'), false)
  }
})

// ---------------------------------------------------------------------------
// 2. [Pi R13 #2 (P1)] ReFS 128-bit File-ID identity (GetFileInformationByHandleEx
//    FileIdInfo = 18) & OpenFileById ExtendedFileIdType = 2 (24-byte
//    FILE_ID_DESCRIPTOR union). Require 128-bit on ReFS (NEVER fall back to or
//    accept 64-bit on ReFS!), prefer 128-bit on NTFS with read-only 64-bit
//    backward compatibility ONLY on confirmed "NTFS" via
//    GetVolumeInformationByHandleW, and match full 64-bit VolumeSerialNumber
//    during cross-volume enumeration!
// ---------------------------------------------------------------------------
test('[Pi R13 #2] 128-bit FILE_ID_INFO + ExtendedFileIdType supports ReFS/NTFS uniquely, forbids 64-bit on ReFS, and matches full 64-bit volume serial across mounts', () => {
  const cs = csSource()

  // 1) Verify exact Win32 constants, 24-byte structs, and P/Invokes.
  assert.match(cs, /const int FileIdInfo = 18;/)
  assert.match(cs, /const int FileIdType = 0;/)
  assert.match(cs, /const int ExtendedFileIdType = 2;/)
  assert.match(
    cs,
    /\[StructLayout\(LayoutKind\.Explicit,\s*Size = 24\)\]\s*struct FILE_ID_DESCRIPTOR \{\s*\[FieldOffset\(0\)\] public uint dwSize;\s*\[FieldOffset\(4\)\] public int Type;\s*\[FieldOffset\(8\)\] public long FileId;\s*\[FieldOffset\(8\)\] public ulong ExtendedFileIdLow;\s*\[FieldOffset\(16\)\] public ulong ExtendedFileIdHigh;\s*\}/s,
  )
  assert.match(
    cs,
    /\[StructLayout\(LayoutKind\.Sequential\)\]\s*struct FileIdInfoStruct \{\s*public ulong VolumeSerialNumber;\s*public ulong FileIdLow;\s*public ulong FileIdHigh;\s*\}/s,
  )
  assert.match(
    cs,
    /\[DllImport\("kernel32", SetLastError=true\)\]\s*static extern bool GetFileInformationByHandleEx\(IntPtr fileHandle, int fileInformationClass,\s*out FileIdInfoStruct fileInformation, uint bufferSize\);/s,
  )
  assert.match(
    cs,
    /\[DllImport\("kernel32", CharSet=CharSet\.Unicode, SetLastError=true\)\]\s*static extern bool GetVolumeInformationByHandleW\(IntPtr hFile, StringBuilder lpVolumeNameBuffer,\s*uint nVolumeNameSize, out uint lpVolumeSerialNumber, out uint lpMaximumComponentLength,\s*out uint lpFileSystemFlags, StringBuilder lpFileSystemNameBuffer, uint nFileSystemNameSize\);/s,
  )

  // 2) Verify CaptureHandleFileIdentity, HandleMatchesExpectedFileIdentity, FormatFileIdentity128, TryParseFileIdentity128.
  const identityBlock = cs.slice(
    cs.indexOf('static string NormalizeFileIdentity('),
    cs.indexOf('static void ResolveWorkspaceIdentity('),
  )
  assert.ok(identityBlock.length > 0)
  assert.match(identityBlock, /sb\.Append\("FID128:"\);/)
  assert.match(identityBlock, /info\.VolumeSerialNumber\.ToString\("x16",\s*CultureInfo\.InvariantCulture\)/)
  assert.match(identityBlock, /GetVolumeInformationByHandleW\(handle,\s*null,\s*0,/)
  assert.match(identityBlock, /GetFileInformationByHandleEx\(handle,\s*FileIdInfo,\s*out fid128,\s*\(uint\)Marshal\.SizeOf\(typeof\(FileIdInfoStruct\)\)\)/)
  assert.match(
    identityBlock,
    /if \(isReFS\)\s*\{[\s\S]*?ReFS volume requires 128-bit FILE_ID_INFO/s,
    'CaptureHandleFileIdentity MUST fail closed on ReFS instead of falling back to 64-bit BY_HANDLE_FILE_INFORMATION',
  )
  assert.match(
    identityBlock,
    /if \(!TryGetVolumeFileSystemName\(handle,\s*out fsName\) \|\|\s*!String\.Equals\(fsName,\s*"NTFS",\s*StringComparison\.OrdinalIgnoreCase\)\)\s*\{\s*return false;\s*\}/s,
    'HandleMatchesExpectedFileIdentity MUST reject legacy 64-bit identities on non-NTFS / ReFS volumes',
  )

  // 3) Verify TryOpenObjectOnVolumeHandle and TryOpenPinnedObjectByFileIdentity use ExtendedFileIdType = 2 and full 64-bit VolumeSerialNumber.
  const openByIdBlock = cs.slice(
    cs.indexOf('static bool TryParseFileIdentity128('),
    cs.indexOf('static LiveIdentityStatus CheckLiveFileIdentity('),
  )
  assert.match(openByIdBlock, /volFid128\.VolumeSerialNumber != parsed\.VolumeSerial64/)
  assert.match(openByIdBlock, /descriptor\.Type = ExtendedFileIdType;/)
  assert.match(openByIdBlock, /descriptor\.ExtendedFileIdLow = parsed\.FileIdLow;/)
  assert.match(openByIdBlock, /descriptor\.ExtendedFileIdHigh = parsed\.FileIdHigh;/)
  assert.match(
    openByIdBlock,
    /if \(!isNtfs\)\s*\{\s*status = ByIdOpenStatus\.VolumeUnavailable;\s*outcome = VolumeByIdProbeOutcome\.NotMatchingVolume;\s*return false;\s*\}/s,
    'Legacy 64-bit File-ID lookup MUST be rejected on ReFS',
  )
  assert.match(
    openByIdBlock,
    /bool candidateVolume = parsed\.Is128Bit\s*\?\s*\(isNtfs \|\| isReFS\)\s*:\s*\(isNtfs && volSerial == parsed\.VolumeSerial32\);/s,
    'Volume enumeration MUST check full 64-bit FILE_ID_INFO.VolumeSerialNumber for 128-bit IDs and restrict legacy 64-bit IDs to confirmed NTFS',
  )

  // 4) Verify StateMatchesPathHash and SweepOrphanSharedStates hash FID128 via ComputeFileIdentityStateHash (not hardcoded "FID:" + id).
  const stateMatchBody = cs.slice(
    cs.indexOf('static bool StateMatchesPathHash('),
    cs.indexOf('static void VerifyPreReadStateFile('),
  )
  assert.doesNotMatch(stateMatchBody, /Sha256Hex\("FID:" \+/)
  assert.match(stateMatchBody, /ComputeFileIdentityStateHash\(state\.FileIdentity\)/)
  assert.match(stateMatchBody, /ComputeFileIdentityStateHash\(liveFileIdentity\)/)

  // 5) Deterministic 128-bit round-trip & ReFS vs NTFS behavioral simulation.
  function formatFid128(volSerial64BigInt, idBytes16) {
    assert.equal(idBytes16.length, 16)
    const volHex = volSerial64BigInt.toString(16).padStart(16, '0')
    const idHex = Buffer.from(idBytes16).toString('hex')
    return `FID128:${volHex}:${idHex}`
  }

  function parseFid128(str) {
    const m = /^FID128:([0-9a-fA-F]{16}):([0-9a-fA-F]{32})$/.exec(str)
    if (!m) return null
    const vol64 = BigInt('0x' + m[1])
    const buf = Buffer.from(m[2], 'hex')
    const lo = buf.readBigUInt64LE(0)
    const hi = buf.readBigUInt64LE(8)
    if (lo === 0n && hi === 0n) return null
    return { vol64, lo, hi, bytes: buf }
  }

  // Case 2f: Exact bit-for-bit 128-bit formatting + parsing round-trip (including high bit 63!).
  {
    const vol64 = 0xfedcba9876543210n
    const rawId = Buffer.from('00112233445566778899aabbccddeeff', 'hex')
    const formatted = formatFid128(vol64, rawId)
    assert.equal(formatted, 'FID128:fedcba9876543210:00112233445566778899aabbccddeeff')
    const parsed = parseFid128(formatted)
    assert.ok(parsed)
    assert.equal(parsed.vol64, vol64)
    const rebuilt = Buffer.alloc(16)
    rebuilt.writeBigUInt64LE(parsed.lo, 0)
    rebuilt.writeBigUInt64LE(parsed.hi, 8)
    assert.deepEqual(rebuilt, rawId, '128-bit FILE_ID_128 bytes MUST round-trip bit-for-bit')
    assert.equal(parseFid128('FID128:fedcba9876543210:00000000000000000000000000000000'), null, 'All-zero 128-bit File-ID MUST be rejected')
  }

  // Case 2a-2e: Multi-volume ReFS/NTFS simulation!
  function createReFsNtfsSim() {
    const volumes = []
    function addVolume({ guid, driveLetter, fsName, volSerial64, fileIdInfoSupported = true }) {
      const vol = {
        guid,
        driveLetter,
        fsName,
        volSerial64,
        volSerial32: Number(volSerial64 & 0xffffffffn),
        fileIdInfoSupported,
        objects: [],
      }
      volumes.push(vol)
      return vol
    }
    function addDir(vol, relPath, id128Hex, label) {
      const idBytes = Buffer.from(id128Hex, 'hex')
      const idx64 = idBytes.readBigUInt64LE(0)
      const obj = {
        vol,
        relPath,
        idBytes,
        fid128: formatFid128(vol.volSerial64, idBytes),
        fid64: `${vol.volSerial32}:${Number((idx64 >> 32n) & 0xffffffffn)}:${Number(idx64 & 0xffffffffn)}`,
        label,
      }
      vol.objects.push(obj)
      return obj
    }
    function captureId(obj) {
      const v = obj.vol
      if (v.fileIdInfoSupported) return obj.fid128
      if (v.fsName === 'ReFS') throw new Error('REFS_REQUIRES_128BIT_FILE_ID_INFO')
      if (v.fsName === 'NTFS') return obj.fid64
      return ''
    }
    function openById(expectedFid) {
      const is128 = expectedFid.startsWith('FID128:')
      const parsed128 = is128 ? parseFid128(expectedFid) : null
      const expected32 = !is128 ? Number(expectedFid.split(':')[0]) : 0
      for (const vol of volumes) {
        if (is128) {
          if (vol.fsName !== 'NTFS' && vol.fsName !== 'ReFS') continue
          if (!vol.fileIdInfoSupported) continue
          if (vol.volSerial64 !== parsed128.vol64) continue
          const found = vol.objects.find(o => o.fid128 === expectedFid)
          if (found) return { status: 'Found', obj: found, descriptorType: 2 }
          return { status: 'ConfirmedDeletedOnMatchingVolume' }
        } else {
          // Legacy 64-bit strictly rejected on ReFS!
          if (vol.fsName !== 'NTFS') continue
          if (vol.volSerial32 !== expected32) continue
          const found = vol.objects.find(o => o.fid64 === expectedFid)
          if (found) return { status: 'Found', obj: found, descriptorType: 0 }
          return { status: 'ConfirmedDeletedOnMatchingVolume' }
        }
      }
      return { status: 'VolumeUnavailable' }
    }
    return { addVolume, addDir, captureId, openById }
  }

  // Case 2a: Two ReFS dirs sharing identical low 64-bit index but distinct upper 64 bits!
  {
    const sim = createReFsNtfsSim()
    const refsVol = sim.addVolume({ guid: '\\\\?\\Volume{REFS1}', driveLetter: 'R:', fsName: 'ReFS', volSerial64: 0x1111222233334444n })
    const dirA = sim.addDir(refsVol, 'ProjectA', '01020304050607080000000000000001', MEDIUM)
    const dirB = sim.addDir(refsVol, 'ProjectB', '01020304050607080000000000000002', HIGH)
    assert.equal(dirA.fid64, dirB.fid64, '64-bit index collides on ReFS')
    const idA = sim.captureId(dirA)
    const idB = sim.captureId(dirB)
    assert.notEqual(idA, idB, '128-bit ReFS File-IDs MUST distinguish objects with identical 64-bit low index')
    assert.notEqual(sha256Hex(idA), sha256Hex(idB))
    const openA = sim.openById(idA)
    const openB = sim.openById(idB)
    assert.equal(openA.status, 'Found')
    assert.equal(openA.descriptorType, 2, 'ReFS MUST open with ExtendedFileIdType = 2')
    assert.equal(openA.obj, dirA)
    assert.equal(openB.obj, dirB)
  }

  // Case 2b: Two ReFS volumes sharing identical low 32-bit serial (0x11223344) but distinct upper 32 bits!
  {
    const sim = createReFsNtfsSim()
    const v1 = sim.addVolume({ guid: '\\\\?\\Volume{R1}', driveLetter: 'D:', fsName: 'ReFS', volSerial64: 0xaaaa000011223344n })
    const v2 = sim.addVolume({ guid: '\\\\?\\Volume{R2}', driveLetter: 'E:', fsName: 'ReFS', volSerial64: 0xbbbb000011223344n })
    const d1 = sim.addDir(v1, 'Work', 'aabbccddeeff00112233445566778899', HIGH)
    const d2 = sim.addDir(v2, 'Work', 'aabbccddeeff00112233445566778899', LOW)
    assert.equal(v1.volSerial32, v2.volSerial32, 'Low 32-bit volume serials collide')
    const res = sim.openById(sim.captureId(d2))
    assert.equal(res.status, 'Found')
    assert.equal(res.obj, d2, 'Full 64-bit VolumeSerialNumber MUST locate v2 rather than colliding v1')
    assert.notEqual(res.obj, d1)
  }

  // Case 2c & 2d: ReFS MUST refuse 64-bit fallback on capture AND reject legacy 64-bit lookup!
  {
    const sim = createReFsNtfsSim()
    const brokenRefs = sim.addVolume({ guid: '\\\\?\\Volume{R3}', driveLetter: 'R:', fsName: 'ReFS', volSerial64: 0x5555666677778888n, fileIdInfoSupported: false })
    const d = sim.addDir(brokenRefs, 'Work', '11223344556677889900aabbccddeeff', MEDIUM)
    assert.throws(() => sim.captureId(d), /REFS_REQUIRES_128BIT_FILE_ID_INFO/)
    assert.equal(sim.openById(d.fid64).status, 'VolumeUnavailable', 'Legacy 64-bit ID MUST NEVER open on a ReFS volume')
  }

  // Case 2e: Confirmed NTFS still allows read-only backward compatibility for legacy 64-bit File-IDs!
  {
    const sim = createReFsNtfsSim()
    const ntfsVol = sim.addVolume({ guid: '\\\\?\\Volume{N1}', driveLetter: 'C:', fsName: 'NTFS', volSerial64: 0x0000000012345678n })
    const d = sim.addDir(ntfsVol, 'LegacyWork', '01000000000000000000000000000000', MEDIUM)
    const res = sim.openById(d.fid64)
    assert.equal(res.status, 'Found')
    assert.equal(res.descriptorType, 0)
    assert.equal(res.obj, d)
  }
})

// ---------------------------------------------------------------------------
// 3. [Pi R13 #3 (P2)] Domain lookup timeout returning ERROR_NONE_MAPPED (1332)
//    on LookupAccountSidW MUST fail closed (throw IOException) during strict
//    state-file DACL publication for S-1-5-21-* (and S-1-12-1-*) domain/account
//    SIDs while allowing well-known/logon/service/AppContainer SIDs and keeping
//    conservative false when propagateTransientErrors == false!
// ---------------------------------------------------------------------------
test('[Pi R13 #3] ERROR_NONE_MAPPED (1332) on domain/account SIDs fails closed during strict state-file DACL publication without omitting authorized domain users', () => {
  const cs = csSource()

  const sidBlock = cs.slice(
    cs.indexOf('const int ERROR_NONE_MAPPED = 1332;'),
    cs.indexOf('static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSids('),
  )
  assert.ok(sidBlock.length > 0)
  assert.match(sidBlock, /static bool IsDomainOrAccountSid\(SecurityIdentifier sid\)/)
  for (const excluded of ['S-1-1-', 'S-1-2-', 'S-1-3-', 'S-1-5-5-', 'S-1-5-80-', 'S-1-15-']) {
    assert.ok(sidBlock.includes(`"${excluded}"`), `IsDomainOrAccountSid must exclude ${excluded}`)
  }
  assert.ok(sidBlock.includes('"S-1-5-21-"'), 'IsDomainOrAccountSid must match S-1-5-21-* domain/account SIDs')
  assert.match(
    sidBlock,
    /if \(err == ERROR_NONE_MAPPED\)\s*\{\s*if \(propagateTransientErrors\)\s*\{\s*var sid = new SecurityIdentifier\(sidPtr\);\s*if \(IsDomainOrAccountSid\(sid\)\)\s*\{\s*throw new IOException\(/s,
    'TryLookupSidNameUse MUST fail closed on ERROR_NONE_MAPPED (1332) for domain/account SIDs when propagateTransientErrors == true',
  )

  // TrustedStateSids must also forward propagateIoErrors to IsTrustedWorkspaceOwnerSid!
  const trustedBlock = cs.slice(
    cs.indexOf('static List<SecurityIdentifier> TrustedStateSids('),
    cs.indexOf('static List<SecurityIdentifier> TrustedStateSidsOnHandle('),
  )
  assert.match(trustedBlock, /IsTrustedWorkspaceOwnerSid\(workspaceOwner,\s*propagateIoErrors\)/)

  // Deterministic behavioral simulation.
  function isDomainOrAccountSid(sid) {
    if (!sid) return false
    for (const p of ['S-1-1-', 'S-1-2-', 'S-1-3-', 'S-1-5-5-', 'S-1-5-80-', 'S-1-15-']) {
      if (sid.startsWith(p)) return false
    }
    return sid.startsWith('S-1-5-21-') || sid.startsWith('S-1-12-1-')
  }

  function tryLookupSidNameUse(sid, lookupResult, propagateTransientErrors) {
    if (lookupResult.err === 0) return { ok: true, sidUse: lookupResult.sidUse }
    if (lookupResult.err === 1332) {
      if (propagateTransientErrors && isDomainOrAccountSid(sid)) {
        throw Object.assign(new Error('DOMAIN_TIMEOUT_1332:' + sid), { name: 'IOException', code: 1332 })
      }
      return { ok: false }
    }
    if (propagateTransientErrors) {
      throw Object.assign(new Error('TRANSIENT_' + lookupResult.err), { name: 'IOException', code: lookupResult.err })
    }
    return { ok: false }
  }

  // Case 3a: Strict publication + domain/Entra user returning 1332 -> MUST throw IOException!
  for (const domainSid of ['S-1-5-21-100-200-300-1002', 'S-1-12-1-111-222-333-444']) {
    assert.throws(
      () => tryLookupSidNameUse(domainSid, { err: 1332 }, true),
      err => err.name === 'IOException' && err.code === 1332,
      `Strict publication MUST throw IOException on ERROR_NONE_MAPPED (1332) for ${domainSid}`,
    )
  }

  // Case 3b: Strict publication + well-known/logon/service/AppContainer SIDs returning 1332 -> returns false cleanly!
  for (const nonDomainSid of [
    'S-1-1-0',
    'S-1-2-0',
    'S-1-3-4',
    'S-1-5-5-0-98765',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
    'S-1-15-2-1234-5678',
    'S-1-5-32-544',
  ]) {
    assert.deepEqual(
      tryLookupSidNameUse(nonDomainSid, { err: 1332 }, true),
      { ok: false },
      `Non-domain SID ${nonDomainSid} returning 1332 MUST NOT abort publication`,
    )
  }

  // Case 3c: Conservative validation (propagateTransientErrors == false) returns false without throwing!
  assert.deepEqual(
    tryLookupSidNameUse('S-1-5-21-100-200-300-1002', { err: 1332 }, false),
    { ok: false },
  )
})

// ---------------------------------------------------------------------------
// 4. [DSH R14 #8 (P2)] Earlier read-DENY ACE for User C before User B's Allow
//    ACE: transient Win32/RPC failure (e.g. RPC 1722) or ERROR_NONE_MAPPED
//    (1332) on S-1-5-21-* MUST propagate IOException fail-closed on BOTH
//    path-based WorkspaceAuthorizesUserSid AND pinned-handle
//    WorkspaceAuthorizesUserSidOnHandle when propagateIoErrors == true, while
//    returning false conservatively when propagateIoErrors == false!
// ---------------------------------------------------------------------------
test('[DSH R14 #8] Earlier DENY ACE transient LookupAccountSidW / 1332 failure propagates IOException fail-closed on BOTH WorkspaceAuthorizesUserSid and WorkspaceAuthorizesUserSidOnHandle when propagateIoErrors is true', () => {
  const cs = csSource()

  const authBlock = cs.slice(
    cs.indexOf('static bool WorkspaceAuthorizesUserSid('),
    cs.indexOf('static SecurityIdentifier CurrentUserSid('),
  )
  assert.ok(authBlock.length > 0)
  // Both path-based and pinned-handle wrappers delegate to WorkspaceAuthorizesUserSidOnRawHandle with propagateIoErrors!
  assert.match(authBlock, /return WorkspaceAuthorizesUserSidOnRawHandle\(handle,\s*workspacePath,\s*candidateSid,\s*propagateIoErrors\);/)
  assert.match(authBlock, /return WorkspaceAuthorizesUserSidOnRawHandle\(workspaceHandle\.DangerousGetHandle\(\),\s*"<pinned-workspace-handle>",\s*candidateSid,\s*propagateIoErrors\);/)
  // DENY ACE check forwards propagateIoErrors into IsDifferentIndividualUserSid!
  assert.match(
    authBlock,
    /if \(header\.AceType == ACCESS_DENIED_ACE_TYPE\)\s*\{\s*if \(\(aceMask & \(requiredMask & ~granted\)\) != 0\)\s*\{\s*if \(SidMatchesAny\(aceSid,\s*denyTargets\) \|\| !IsDifferentIndividualUserSid\(aceSid,\s*candidatePtr,\s*propagateIoErrors\)\)\s*\{\s*return false;\s*\}\s*\}\s*\}/s,
  )
  // Catch block rethrows IOException & UnauthorizedAccessException when propagateIoErrors == true!
  assert.match(authBlock, /catch \(UnauthorizedAccessException\)\s*\{\s*if \(propagateIoErrors\) throw;\s*return false;\s*\}/s)
  assert.match(authBlock, /catch \(IOException\)\s*\{\s*if \(propagateIoErrors\) throw;\s*return false;\s*\}/s)

  const diffHelper = cs.slice(
    cs.indexOf('static bool IsDifferentIndividualUserSid(IntPtr aceSidPtr, IntPtr candidateSidPtr, bool propagateTransientErrors)'),
    cs.indexOf('static bool IsIndividualUserSid(SecurityIdentifier sid)'),
  )
  assert.match(diffHelper, /return TryLookupSidNameUse\(aceSidPtr,\s*true,\s*out sidUse\) && sidUse == SidTypeUser;/)

  // Deterministic behavioral simulation for BOTH path-based and pinned-handle paths!
  const USER_A = 'S-1-5-21-1-2-3-1001'
  const USER_B = 'S-1-5-21-1-2-3-1002'
  const USER_C = 'S-1-5-21-1-2-3-1003'
  const GROUP_G = 'S-1-5-21-1-2-3-5000'
  const READ_EXEC = 0x001200a9

  function createDenyAclLookupSim(lookupTable) {
    function tryLookup(sid, propagate) {
      const r = lookupTable.get(sid) || { err: 1332 }
      if (r.err === 0) return { ok: true, sidUse: r.sidUse }
      if (r.err === 1332) {
        if (propagate && sid.startsWith('S-1-5-21-')) {
          throw Object.assign(new Error('ERR_1332:' + sid), { name: 'IOException', code: 1332 })
        }
        return { ok: false }
      }
      if (propagate) {
        throw Object.assign(new Error('ERR_' + r.err + ':' + sid), { name: 'IOException', code: r.err })
      }
      return { ok: false }
    }

    function isDiffUser(aceSid, candidateSid, propagate) {
      if (aceSid === candidateSid) return false
      const res = tryLookup(aceSid, propagate)
      return res.ok && res.sidUse === 1
    }

    function authorizes(dacl, candidateSid, propagateIoErrors) {
      try {
        const candRes = tryLookup(candidateSid, propagateIoErrors)
        if (!candRes.ok || candRes.sidUse !== 1) return false
        let granted = 0
        for (const ace of dacl) {
          if (ace.type === 'deny') {
            if ((ace.mask & (READ_EXEC & ~granted)) !== 0) {
              if (ace.sid === candidateSid || !isDiffUser(ace.sid, candidateSid, propagateIoErrors)) {
                return false
              }
            }
          } else if (ace.type === 'allow' && ace.sid === candidateSid) {
            granted |= ace.mask
            if ((granted & READ_EXEC) === READ_EXEC) return true
          }
        }
        return (granted & READ_EXEC) === READ_EXEC
      } catch (e) {
        if (propagateIoErrors && e.name === 'IOException') throw e
        return false
      }
    }

    return {
      byPath: (dacl, cand, prop) => authorizes(dacl, cand, prop),
      byHandle: (dacl, cand, prop) => authorizes(dacl, cand, prop),
    }
  }

  const workspaceDacl = [
    { type: 'deny', sid: USER_C, mask: READ_EXEC },
    { type: 'allow', sid: USER_A, mask: READ_EXEC },
    { type: 'allow', sid: USER_B, mask: READ_EXEC },
  ]

  // Transient RPC 1722, 1311, 5, AND domain timeout 1332 on earlier DENY ACE User C:
  for (const errCode of [1722, 1311, 5, 1332]) {
    const sim = createDenyAclLookupSim(new Map([
      [USER_A, { err: 0, sidUse: 1 }],
      [USER_B, { err: 0, sidUse: 1 }],
      [USER_C, { err: errCode }],
    ]))
    // Strict publication (propagateIoErrors = true): BOTH path and handle MUST throw IOException (never silently omit User B)!
    assert.throws(() => sim.byPath(workspaceDacl, USER_B, true), err => err.name === 'IOException' && err.code === errCode)
    assert.throws(() => sim.byHandle(workspaceDacl, USER_B, true), err => err.name === 'IOException' && err.code === errCode)
    // Conservative untrusted state-file check (propagateIoErrors = false): BOTH return false without throwing!
    assert.equal(sim.byPath(workspaceDacl, USER_B, false), false)
    assert.equal(sim.byHandle(workspaceDacl, USER_B, false), false)
  }

  // Positive control: User C resolves as SidTypeUser (1) -> User B IS authorized cleanly!
  {
    const sim = createDenyAclLookupSim(new Map([
      [USER_B, { err: 0, sidUse: 1 }],
      [USER_C, { err: 0, sidUse: 1 }],
    ]))
    assert.equal(sim.byPath(workspaceDacl, USER_B, true), true)
    assert.equal(sim.byHandle(workspaceDacl, USER_B, true), true)
  }

  // Negative control: Earlier DENY ACE is a group (SidTypeGroup = 2) -> returns false (does not throw)!
  {
    const groupDenyDacl = [
      { type: 'deny', sid: GROUP_G, mask: READ_EXEC },
      { type: 'allow', sid: USER_B, mask: READ_EXEC },
    ]
    const sim = createDenyAclLookupSim(new Map([
      [USER_B, { err: 0, sidUse: 1 }],
      [GROUP_G, { err: 0, sidUse: 2 }],
    ]))
    assert.equal(sim.byPath(groupDenyDacl, USER_B, true), false)
    assert.equal(sim.byHandle(groupDenyDacl, USER_B, true), false)
  }
})

// ---------------------------------------------------------------------------
// 5. [Pi R13 #4 (P2)] Unreadable replacement (ERROR_ACCESS_DENIED = 5) at old
//    workspace path MUST NOT block last-holder label restoration across
//    ReleasePathStateCore, ResolveLiveTargetPathForIdentity,
//    SweepOrphanSharedStates, and Undo journal replay!
// ---------------------------------------------------------------------------
test('[Pi R13 #4] Unreadable replacement at oldPath never blocks label restoration via RestoreMandatoryLabelOnHandle / RestoreMandatoryLabelByFileIdentity', () => {
  const cs = csSource()

  const restoreBlock = cs.slice(
    cs.indexOf('static void RestoreMandatoryLabelOnHandle('),
    cs.indexOf('static void ApplyMandatoryLabelToPinnedHandle('),
  )
  assert.ok(restoreBlock.length > 0)
  assert.match(restoreBlock, /static void RestoreMandatoryLabelOnHandle\(SafeFileHandle handle,\s*string originalSddl,\s*string expectedFileIdentity\)/)
  assert.match(restoreBlock, /static void RestoreMandatoryLabelByFileIdentity\(string referencePath,\s*string originalSddl,\s*string expectedFileIdentity\)/)
  assert.match(restoreBlock, /RestoreMandatoryLabelOnHandle\(byIdHandle,\s*originalSddl,\s*normalizedExpected\);/)
  // RestoreMandatoryLabel must fall back to RestoreMandatoryLabelByFileIdentity on ANY CreateFileW open error when normalizedExpected is present!
  const restorePathBody = cs.slice(
    cs.indexOf('static void RestoreMandatoryLabel(string path, string originalSddl, string expectedFileIdentity)'),
    cs.indexOf('static void ApplyMandatoryLabelToPinnedHandle('),
  )
  assert.match(restorePathBody, /if \(!String\.IsNullOrEmpty\(normalizedExpected\)\)\s*\{\s*fallbackById = true;/s)
  assert.match(restorePathBody, /RestoreMandatoryLabelByFileIdentity\(path,\s*originalSddl,\s*normalizedExpected\);/)

  // ResolveLiveTargetPathForIdentity must catch UnauthorizedAccessException / IOException on oldPath and fall through to OpenFileById!
  const resolveBody = cs.slice(
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
    cs.indexOf('static string ResolveLiveCanonicalPathForSave('),
  )
  assert.match(
    resolveBody,
    /try\s*\{\s*liveStatus = CheckLiveFileIdentity\(primaryPath,\s*expectedFileIdentity,\s*false\);[\s\S]*?catch \(UnauthorizedAccessException\)\s*\{\s*liveStatus = LiveIdentityStatus\.Mismatch;\s*\}\s*catch \(IOException\)\s*\{\s*liveStatus = LiveIdentityStatus\.Mismatch;\s*\}/s,
  )

  // ReleasePathStateCore and SweepOrphanSharedStates must use RestoreMandatoryLabelByFileIdentity directly once pinnedTrustHandle is open!
  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.match(releaseBody, /if \(pinnedTrustHandle != null && !String\.IsNullOrEmpty\(expectedFileIdentity\)\)\s*\{\s*RestoreMandatoryLabelByFileIdentity\(workspace,\s*legacyOriginalLabel,\s*expectedFileIdentity\);/s)
  assert.match(releaseBody, /if \(pinnedTrustHandle != null &&\s*!String\.IsNullOrEmpty\(expectedFileIdentity\) &&\s*String\.Equals\(restoreTargetIdentity,\s*expectedFileIdentity,\s*StringComparison\.Ordinal\)\)\s*\{\s*RestoreMandatoryLabelByFileIdentity\(workspace,\s*effectiveOriginalLabel,\s*restoreTargetIdentity\);/s)

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(sweepBody, /if \(resolvedOriginalById && pinnedTrustHandle != null &&\s*String\.Equals\(labelRestoreFileIdentity,\s*state\.FileIdentity,\s*StringComparison\.Ordinal\)\)\s*\{\s*try\s*\{\s*RestoreMandatoryLabelByFileIdentity\(state\.CanonicalPath,\s*effectiveOriginalLabel,\s*labelRestoreFileIdentity\);/s)
  assert.match(sweepBody, /if \(dualResolvedById && dualPinnedTrustHandle != null &&\s*String\.Equals\(labelRestoreFileIdentity,\s*seedState\.FileIdentity,\s*StringComparison\.Ordinal\)\)\s*\{\s*try\s*\{\s*RestoreMandatoryLabelByFileIdentity\(seedState\.CanonicalPath,\s*effectiveOriginalLabel,\s*labelRestoreFileIdentity\);/s)

  // Deterministic simulation reproducing the exact Pi R13 #4 counterexample across ALL 4 recovery flows!
  function createUnreadableReplacementSim() {
    const byPath = new Map()
    const byFid = new Map()
    const states = new Map()

    function addDir(p, fid, label, opts = {}) {
      const obj = { path: p, fid, label, accessDeniedOnPath: !!opts.accessDeniedOnPath, accessDeniedOnById: !!opts.accessDeniedOnById }
      byPath.set(p, obj)
      byFid.set(fid, obj)
      return obj
    }

    function openAtPath(p) {
      const obj = byPath.get(p)
      if (!obj) return { status: 'missing' }
      if (obj.accessDeniedOnPath) throw Object.assign(new Error('ACCESS_DENIED_5:' + p), { name: 'UnauthorizedAccessException', code: 5 })
      return { status: 'ok', obj }
    }

    function openById(fid) {
      const obj = byFid.get(fid)
      if (!obj) return { status: 'ConfirmedDeletedOnMatchingVolume' }
      if (obj.accessDeniedOnById) throw Object.assign(new Error('BY_ID_ACCESS_DENIED_5:' + fid), { name: 'UnauthorizedAccessException', code: 5 })
      return { status: 'Found', obj }
    }

    function restoreById(fid, originalSddl) {
      const res = openById(fid)
      if (res.status === 'Found') res.obj.label = originalSddl
      else if (res.status !== 'ConfirmedDeletedOnMatchingVolume') throw new Error(res.status)
    }

    function resolveLiveTargetPath(primaryPath, expectedFid) {
      try {
        const at = openAtPath(primaryPath)
        if (at.status === 'ok' && at.obj.fid === expectedFid) return { status: 'Match', target: primaryPath }
      } catch {
        // Catch ERROR_ACCESS_DENIED(5) / IOException on replacement at oldPath and fall through to OpenFileById!
      }
      const res = openById(expectedFid)
      if (res.status === 'Found') return { status: 'Match', target: res.obj.path }
      return { status: 'Mismatch', target: primaryPath }
    }

    function releaseLastHolder(oldPath, journalFid, stateFid, legacyOriginal) {
      let pinned = null
      if (journalFid) {
        const r = openById(journalFid)
        if (r.status === 'Found') pinned = r.obj
      }
      const key = sha256Hex(journalFid || stateFid)
      const st = states.get(key)
      if (!st) {
        if (pinned && journalFid) restoreById(journalFid, legacyOriginal)
        return
      }
      if (pinned && journalFid && st.fileIdentity === journalFid) {
        restoreById(st.fileIdentity, st.originalLabel)
      } else {
        const resolved = resolveLiveTargetPath(oldPath, st.fileIdentity)
        if (resolved.status === 'Match') {
          restoreById(st.fileIdentity, st.originalLabel)
        }
      }
      states.delete(key)
    }

    function sweepOrphans() {
      for (const [key, st] of Array.from(states.entries())) {
        let pinned = null
        try { openAtPath(st.canonicalPath) } catch {}
        try {
          const r = openById(st.fileIdentity)
          if (r.status === 'Found') pinned = r.obj
          else if (r.status !== 'ConfirmedDeletedOnMatchingVolume') continue
        } catch { continue }
        if (pinned) {
          try { restoreById(st.fileIdentity, st.originalLabel) }
          catch { continue }
        }
        states.delete(key)
      }
    }

    return { byPath, byFid, states, addDir, releaseLastHolder, sweepOrphans }
  }

  const origFid = 'FID128:0123456789abcdef:aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb'
  const impostorFid = 'FID128:0123456789abcdef:ccccccccccccccccdddddddddddddddd'

  // Flow 1: ReleasePathStateCore with journal File-ID + unreadable replacement at OldName!
  {
    const sim = createUnreadableReplacementSim()
    const orig = sim.addDir('C:\\Data\\NewName', origFid, LOW)
    const impostor = sim.addDir('C:\\Data\\OldName', impostorFid, HIGH, { accessDeniedOnPath: true })
    sim.states.set(sha256Hex(origFid), { canonicalPath: 'C:\\Data\\OldName', fileIdentity: origFid, originalLabel: MEDIUM })

    sim.releaseLastHolder('C:\\Data\\OldName', origFid, origFid, MEDIUM)
    assert.equal(orig.label, MEDIUM, 'Renamed original MUST be restored to MEDIUM despite ERROR_ACCESS_DENIED on replacement at OldName')
    assert.equal(impostor.label, HIGH, 'Unreadable replacement at OldName MUST remain untouched')
    assert.equal(sim.states.size, 0)
  }

  // Flow 2: ReleasePathStateCore without journal File-ID (resolved via ResolveLiveTargetPathForIdentity)!
  {
    const sim = createUnreadableReplacementSim()
    const orig = sim.addDir('C:\\Data\\NewName', origFid, LOW)
    const impostor = sim.addDir('C:\\Data\\OldName', impostorFid, HIGH, { accessDeniedOnPath: true })
    sim.states.set(sha256Hex(origFid), { canonicalPath: 'C:\\Data\\OldName', fileIdentity: origFid, originalLabel: MEDIUM })

    sim.releaseLastHolder('C:\\Data\\OldName', '', origFid, MEDIUM)
    assert.equal(orig.label, MEDIUM)
    assert.equal(impostor.label, HIGH)
    assert.equal(sim.states.size, 0)
  }

  // Flow 3: Undo journal replay when state file is already gone (loadedFiles.Count == 0)!
  {
    const sim = createUnreadableReplacementSim()
    const orig = sim.addDir('C:\\Data\\NewName', origFid, LOW)
    const impostor = sim.addDir('C:\\Data\\OldName', impostorFid, HIGH, { accessDeniedOnPath: true })

    sim.releaseLastHolder('C:\\Data\\OldName', origFid, '', MEDIUM)
    assert.equal(orig.label, MEDIUM)
    assert.equal(impostor.label, HIGH)
  }

  // Flow 4: SweepOrphanSharedStates with unreadable replacement at OldName!
  {
    const sim = createUnreadableReplacementSim()
    const orig = sim.addDir('C:\\Data\\NewName', origFid, LOW)
    const impostor = sim.addDir('C:\\Data\\OldName', impostorFid, HIGH, { accessDeniedOnPath: true })
    sim.states.set(sha256Hex(origFid), { canonicalPath: 'C:\\Data\\OldName', fileIdentity: origFid, originalLabel: MEDIUM })

    sim.sweepOrphans()
    assert.equal(orig.label, MEDIUM)
    assert.equal(impostor.label, HIGH)
    assert.equal(sim.states.size, 0)
  }

  // Negative control: Original directory ITSELF returns ERROR_ACCESS_DENIED (5) on OpenFileById -> fails closed & preserves state!
  {
    const sim = createUnreadableReplacementSim()
    const orig = sim.addDir('C:\\Data\\NewName', origFid, LOW, { accessDeniedOnById: true })
    sim.addDir('C:\\Data\\OldName', impostorFid, HIGH, { accessDeniedOnPath: true })
    sim.states.set(sha256Hex(origFid), { canonicalPath: 'C:\\Data\\OldName', fileIdentity: origFid, originalLabel: MEDIUM })

    assert.throws(() => sim.releaseLastHolder('C:\\Data\\OldName', origFid, origFid, MEDIUM), /BY_ID_ACCESS_DENIED_5/)
    assert.equal(orig.label, LOW)
    assert.equal(sim.states.size, 1, 'State MUST be preserved when original directory itself denies access')

    sim.sweepOrphans()
    assert.equal(orig.label, LOW)
    assert.equal(sim.states.size, 1)
  }
})

// ---------------------------------------------------------------------------
// 6. [Pi R13 #5 (P2)] Persist & use File-IDs for EVERY extra-read and denied
//    directory (and file) in .acl journal! Pass expectedFileId to ChangeRule
//    during BOTH Provision and Undo, locate moved extra-read and denied
//    targets via OpenFileById, stay backward-compatible with older journals,
//    and fail closed preserving the .acl journal on VolumeUnavailable /
//    BlockedReparse / access-denied!
// ---------------------------------------------------------------------------
test('[Pi R13 #5] .acl journal persists File-IDs for extra-read and denied directories, cleans moved targets via OpenFileById in Undo, and preserves journal on failure', () => {
  const cs = csSource()

  // 1) Verify TryCaptureAclTargetFileIdentity helper exists and fails closed on reparse/5/ReFS errors.
  const captureBody = cs.slice(
    cs.indexOf('static string TryCaptureAclTargetFileIdentity('),
    cs.indexOf('static void ResolveWorkspaceIdentity('),
  )
  assert.ok(captureBody.length > 0)
  assert.match(captureBody, /if \(openErr == 2 \|\| openErr == 3\) return "";/)
  assert.match(captureBody, /if \(openErr == 5\)\s*\{\s*throw new UnauthorizedAccessException\(/s)
  assert.match(captureBody, /if \(\(info\.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT\) != 0\)\s*\{\s*throw new IOException\("Reparse point in sandbox grant"\);/s)
  assert.match(captureBody, /string capturedId = CaptureHandleFileIdentity\(handle,\s*info,\s*path\);\s*if \(String\.IsNullOrEmpty\(capturedId\)\)\s*\{\s*throw new IOException\(/s)

  // 2) Verify Provision captures deniedFileIds & extraReadFileIds, writes them to .acl journal, and passes them to ChangeRule.
  const journalWriterBody = cs.slice(
    cs.indexOf('static string WriteAclJournalPendingFile('),
    cs.indexOf('static void Undo('),
  )
  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.match(provisionBody, /string\[\] deniedFileIds = new string\[effectiveDenied\.Length\];/)
  assert.match(provisionBody, /string\[\] extraReadFileIds = new string\[readPaths\.Length\];/)
  assert.match(provisionBody, /deniedFileIds\[i\] = TryCaptureAclTargetFileIdentity\(effectiveDenied\[i\]\);/)
  assert.match(provisionBody, /extraReadFileIds\[i\] = TryCaptureAclTargetFileIdentity\(readPaths\[i\]\);/)
  assert.match(journalWriterBody, /writer\.Write\(data\.DeniedFileIds\.Length\);/)
  assert.match(journalWriterBody, /writer\.Write\(data\.ExtraReadFileIds\.Length\);/)
  assert.match(provisionBody, /ChangeRule\(effectiveDenied\[i\],\s*principal,\s*FileSystemRights\.FullControl,\s*AccessControlType\.Deny,\s*true,\s*(?:deniedFileIds\[i\]|EnsurePersistedAclTargetFileId\(effectiveDenied\[i\],\s*deniedFileIds,\s*i,\s*record,\s*journalLease,\s*journalData\)),\s*true\);/)
  assert.match(provisionBody, /foreach \(var path in readPaths\) ChangeRule\(path,\s*principal,\s*FileSystemRights\.ReadAndExecute,\s*AccessControlType\.Allow,\s*true,\s*(?:extraReadFileIds\[extraReadIdx\+\+\]|EnsurePersistedAclTargetFileId\(path,\s*extraReadFileIds,\s*extraReadIdx\+\+,\s*record,\s*journalLease,\s*journalData\)),\s*true\);/)

  // 3) Verify Undo reads deniedFileIds & extraReadFileIds (backward-compatible) and passes them to ChangeRule!
  const undoBody = cs.slice(
    cs.indexOf('static AclJournalData ReadAclJournal('),
    cs.indexOf('static void SweepStaleJournals('),
  )
  assert.match(undoBody, /int deniedIdCount = reader\.ReadInt32\(\);/)
  assert.match(undoBody, /if \(deniedIdCount < 0 \|\| deniedIdCount > MaxJournalPathListCount \|\| deniedIdCount != deniedPaths\.Length\)/)
  assert.match(undoBody, /int extraReadIdCount = reader\.ReadInt32\(\);/)
  assert.match(undoBody, /if \(extraReadIdCount < 0 \|\| extraReadIdCount > MaxJournalPathListCount \|\| extraReadIdCount != extraReadPaths\.Count\)/)
  assert.match(undoBody, /ChangeRule\(deniedPaths\[i\],\s*sid,\s*FileSystemRights\.FullControl,\s*AccessControlType\.Deny,\s*false,\s*deniedFileIds\[i\],\s*true\);/)
  assert.match(undoBody, /ChangeRule\(extraReadPaths\[i\],\s*sid,\s*FileSystemRights\.ReadAndExecute,\s*AccessControlType\.Allow,\s*false,\s*extraReadFileIds\[i\],\s*true\);/)

  // 4) Verify ChangeRule locates moved extra-read / denied targets via OpenFileById and fails closed on non-deleted statuses.
  const changeRuleBody = cs.slice(
    cs.indexOf('static void ChangeRule('),
    cs.indexOf('static void ApplyDaclChangeToPinnedHandle('),
  )
  assert.match(changeRuleBody, /TryOpenPinnedDirectoryByFileIdentity\(path,\s*normalizedExpectedId,\s*READ_CONTROL \| WRITE_DAC \| FILE_READ_ATTRIBUTES,\s*out pinnedHandle,\s*out byIdStatus\)/)
  assert.match(changeRuleBody, /if \(!openedById && allowFileTarget && byIdStatus == ByIdOpenStatus\.UnexpectedTarget\)\s*\{\s*openedById = TryOpenPinnedObjectByFileIdentity\(path,\s*normalizedExpectedId,\s*READ_CONTROL \| WRITE_DAC \| FILE_READ_ATTRIBUTES,\s*false,\s*out pinnedHandle,\s*out byIdStatus\);/s)

  // 5) Deterministic end-to-end simulation of .acl binary journal (v1..v5 compatibility) + renamed extra-read & denied dirs/files!
  function writeBinaryString(chunks, str) {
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

  function writeInt32LE(chunks, n) {
    const b = Buffer.alloc(4)
    b.writeInt32LE(n, 0)
    chunks.push(b)
  }

  function readJournal(buf) {
    let pos = 0
    const readStr = () => {
      let len = 0
      let shift = 0
      while (true) {
        const b = buf[pos++]
        len |= (b & 0x7f) << shift
        if ((b & 0x80) === 0) break
        shift += 7
      }
      const s = buf.toString('utf8', pos, pos + len)
      pos += len
      return s
    }
    const readBool = () => buf[pos++] !== 0
    const readInt32 = () => { const v = buf.readInt32LE(pos); pos += 4; return v }

    const id = readStr()
    const sid = readStr()
    const app = readBool()
    const workspace = readStr()
    const readOnly = readBool()
    const count = readInt32()
    if (count < 0 || count > 4096) throw new Error('Invalid sandbox recovery journal')
    const deniedPaths = []
    const deniedFileIds = []
    for (let i = 0; i < count; ++i) {
      deniedPaths.push(readStr())
      deniedFileIds.push('')
    }
    const extraReadPaths = []
    const extraReadFileIds = []
    let restoreLabel = false
    let originalLabel = ''
    let expectedFileIdentity = ''
    while (pos < buf.length) {
      const entry = readStr()
      if (entry.length === 0) {
        restoreLabel = readBool()
        originalLabel = readStr()
        if (pos < buf.length) expectedFileIdentity = readStr()
        if (pos < buf.length) {
          const deniedIdCount = readInt32()
          if (deniedIdCount < 0 || deniedIdCount > 4096 || deniedIdCount !== deniedPaths.length) {
            throw new Error('Invalid sandbox recovery journal denied File-ID count')
          }
          for (let i = 0; i < deniedIdCount; ++i) deniedFileIds[i] = readStr()
        }
        if (pos < buf.length) {
          const extraReadIdCount = readInt32()
          if (extraReadIdCount < 0 || extraReadIdCount > 4096 || extraReadIdCount !== extraReadPaths.length) {
            throw new Error('Invalid sandbox recovery journal extra-read File-ID count')
          }
          for (let i = 0; i < extraReadIdCount; ++i) extraReadFileIds.push(readStr())
        }
        break
      }
      extraReadPaths.push(entry)
    }
    while (extraReadFileIds.length < extraReadPaths.length) extraReadFileIds.push('')
    return { id, sid, app, workspace, readOnly, deniedPaths, deniedFileIds, extraReadPaths, extraReadFileIds, restoreLabel, originalLabel, expectedFileIdentity }
  }

  // Verify backward compatibility across v1, v4, and new v5 journal encodings!
  {
    const v4 = []
    writeBinaryString(v4, 'UnitFlow.v4')
    writeBinaryString(v4, 'S-1-5-21-1-2-3-9')
    v4.push(Buffer.from([0]))
    writeBinaryString(v4, 'C:\\Work')
    v4.push(Buffer.from([0]))
    writeInt32LE(v4, 1)
    writeBinaryString(v4, 'C:\\Work\\.secret')
    writeBinaryString(v4, 'C:\\ExtraRead')
    writeBinaryString(v4, '')
    v4.push(Buffer.from([1]))
    writeBinaryString(v4, MEDIUM)
    writeBinaryString(v4, '100:0:501')
    const parsedV4 = readJournal(Buffer.concat(v4))
    assert.equal(parsedV4.expectedFileIdentity, '100:0:501')
    assert.deepEqual(parsedV4.deniedPaths, ['C:\\Work\\.secret'])
    assert.deepEqual(parsedV4.deniedFileIds, [''])
    assert.deepEqual(parsedV4.extraReadPaths, ['C:\\ExtraRead'])
    assert.deepEqual(parsedV4.extraReadFileIds, [''])

    const v5 = [...v4]
    writeInt32LE(v5, 1)
    writeBinaryString(v5, 'FID128:0123456789abcdef:aaaaaaaaaaaaaaaa1111111111111111')
    writeInt32LE(v5, 1)
    writeBinaryString(v5, 'FID128:0123456789abcdef:bbbbbbbbbbbbbbbb2222222222222222')
    const parsedV5 = readJournal(Buffer.concat(v5))
    assert.deepEqual(parsedV5.deniedFileIds, ['FID128:0123456789abcdef:aaaaaaaaaaaaaaaa1111111111111111'])
    assert.deepEqual(parsedV5.extraReadFileIds, ['FID128:0123456789abcdef:bbbbbbbbbbbbbbbb2222222222222222'])
  }

  // Full behavioral ACL rename simulation for extra-read dirs, denied dirs, and denied files!
  function createMultiTargetAclSim() {
    const byPath = new Map()
    const byFid = new Map()
    const journals = new Map()
    let volumeMounted = true

    function addObj(p, fid, isDir = true) {
      const obj = { path: p, fid, isDir, isReparse: false, accessDenied: false, aces: new Set(['ADMIN:FullControl']) }
      byPath.set(p, obj)
      byFid.set(fid, obj)
      return obj
    }

    function renameObj(oldPath, newPath) {
      const obj = byPath.get(oldPath)
      assert.ok(obj)
      byPath.delete(oldPath)
      obj.path = newPath
      byPath.set(newPath, obj)
    }

    function changeRule(targetPath, aceTag, add, expectedFid, allowFileTarget) {
      const at = byPath.get(targetPath)
      let target = null
      let needFallback = false
      if (!at) {
        if (!add && expectedFid) needFallback = true
        else if (add && expectedFid) throw new Error('TARGET_MISSING_ON_ADD')
        else return
      } else if (at.accessDenied) {
        if (!add && expectedFid) needFallback = true
        else throw new Error('ACCESS_DENIED_5')
      } else if (at.isReparse) {
        if (!add && expectedFid) needFallback = true
        else throw new Error('Reparse point in sandbox grant')
      } else if (expectedFid && at.fid !== expectedFid) {
        if (!add) needFallback = true
        else throw new Error('FILE_ID_MISMATCH_ON_ADD')
      } else {
        target = at
      }

      if (needFallback) {
        if (!volumeMounted) throw new Error('VolumeUnavailable')
        const obj = byFid.get(expectedFid)
        if (!obj) return // ConfirmedDeletedOnMatchingVolume
        if (obj.accessDenied) throw new Error('ACCESS_DENIED_5')
        if (obj.isReparse) throw new Error('BlockedReparse')
        if (!obj.isDir && !allowFileTarget) throw new Error('UnexpectedTarget')
        target = obj
      }

      if (add) target.aces.add(aceTag)
      else target.aces.delete(aceTag)
    }

    function provision(id, wsPath, deniedPaths, extraReadPaths) {
      const wsFid = byPath.get(wsPath).fid
      const deniedFileIds = deniedPaths.map(p => (byPath.get(p) ? byPath.get(p).fid : ''))
      const extraReadFileIds = extraReadPaths.map(p => (byPath.get(p) ? byPath.get(p).fid : ''))
      journals.set(id, { id, wsPath, wsFid, deniedPaths, deniedFileIds, extraReadPaths, extraReadFileIds })
      for (let i = 0; i < deniedPaths.length; ++i) {
        changeRule(deniedPaths[i], `DENY:${id}`, true, deniedFileIds[i], true)
      }
      for (let i = 0; i < extraReadPaths.length; ++i) {
        changeRule(extraReadPaths[i], `READ:${id}`, true, extraReadFileIds[i], true)
      }
      changeRule(wsPath, `ALLOW:${id}`, true, wsFid, false)
    }

    function undo(id) {
      const j = journals.get(id)
      assert.ok(j)
      let failure = null
      try { changeRule(j.wsPath, `ALLOW:${id}`, false, j.wsFid, false) } catch (e) { failure = e }
      for (let i = 0; i < j.deniedPaths.length; ++i) {
        try { changeRule(j.deniedPaths[i], `DENY:${id}`, false, j.deniedFileIds[i], true) }
        catch (e) { if (!failure) failure = e }
      }
      for (let i = 0; i < j.extraReadPaths.length; ++i) {
        try { changeRule(j.extraReadPaths[i], `READ:${id}`, false, j.extraReadFileIds[i], true) }
        catch (e) { if (!failure) failure = e }
      }
      if (failure) throw failure
      journals.delete(id)
    }

    return { byPath, byFid, journals, addObj, renameObj, setVolumeMounted(v) { volumeMounted = v }, provision, undo }
  }

  // Case 6a: Rename extra-read dir, denied dir, AND denied regular file + place unreadable/reparse impostors at old paths!
  {
    const sim = createMultiTargetAclSim()
    const ws = sim.addObj('C:\\Work', 'FID128:0123456789abcdef:00000000000000010000000000000001', true)
    const extraDir = sim.addObj('C:\\Docs\\OldExtra', 'FID128:0123456789abcdef:00000000000000020000000000000002', true)
    const denyDir = sim.addObj('C:\\Work\\OldSecretDir', 'FID128:0123456789abcdef:00000000000000030000000000000003', true)
    const denyFile = sim.addObj('C:\\Work\\secret.key', 'FID128:0123456789abcdef:00000000000000040000000000000004', false)

    sim.provision('run1', 'C:\\Work', ['C:\\Work\\OldSecretDir', 'C:\\Work\\secret.key', 'C:\\Work\\AbsentSecret'], ['C:\\Docs\\OldExtra'])
    assert.equal(ws.aces.has('ALLOW:run1'), true)
    assert.equal(extraDir.aces.has('READ:run1'), true)
    assert.equal(denyDir.aces.has('DENY:run1'), true)
    assert.equal(denyFile.aces.has('DENY:run1'), true)

    sim.renameObj('C:\\Docs\\OldExtra', 'C:\\Docs\\NewExtra')
    sim.renameObj('C:\\Work\\OldSecretDir', 'C:\\Work\\NewSecretDir')
    sim.renameObj('C:\\Work\\secret.key', 'C:\\Work\\secret.key.bak')

    // Put an unreadable impostor at OldExtra and a junction at OldSecretDir!
    const badExtra = sim.addObj('C:\\Docs\\OldExtra', 'FID128:0123456789abcdef:99999999999999999999999999999991', true)
    badExtra.accessDenied = true
    badExtra.aces.add('READ:run1')
    const badDeny = sim.addObj('C:\\Work\\OldSecretDir', 'FID128:0123456789abcdef:99999999999999999999999999999992', true)
    badDeny.isReparse = true
    badDeny.aces.add('DENY:run1')

    sim.undo('run1')
    assert.equal(extraDir.aces.has('READ:run1'), false, 'Renamed extra-read dir MUST have temporary Allow ACE removed via OpenFileById')
    assert.equal(denyDir.aces.has('DENY:run1'), false, 'Renamed denied dir MUST have temporary Deny ACE removed via OpenFileById')
    assert.equal(denyFile.aces.has('DENY:run1'), false, 'Renamed denied file MUST have temporary Deny ACE removed via OpenFileById')
    assert.equal(extraDir.aces.has('ADMIN:FullControl'), true)
    assert.equal(denyDir.aces.has('ADMIN:FullControl'), true)
    assert.equal(badExtra.aces.has('READ:run1'), true, 'Unreadable replacement at OldExtra MUST NOT be touched')
    assert.equal(badDeny.aces.has('DENY:run1'), true, 'Reparse impostor at OldSecretDir MUST NOT be touched')
    assert.equal(sim.journals.has('run1'), false, '.acl journal deleted cleanly AFTER all ACEs removed')
  }

  // Case 6b: VolumeUnavailable, BlockedReparse, and ACCESS_DENIED on moved extra-read/denied dirs MUST preserve .acl journal!
  for (const fault of ['volumeUnavailable', 'reparse', 'accessDenied']) {
    const sim = createMultiTargetAclSim()
    sim.addObj('D:\\Work', 'FID128:0123456789abcdef:00000000000000100000000000000010', true)
    const extraDir = sim.addObj('D:\\OldExtra', 'FID128:0123456789abcdef:00000000000000110000000000000011', true)
    const denyDir = sim.addObj('D:\\Work\\OldDeny', 'FID128:0123456789abcdef:00000000000000120000000000000012', true)
    sim.provision('run2', 'D:\\Work', ['D:\\Work\\OldDeny'], ['D:\\OldExtra'])
    sim.renameObj('D:\\OldExtra', 'D:\\NewExtra')
    sim.renameObj('D:\\Work\\OldDeny', 'D:\\Work\\NewDeny')

    if (fault === 'volumeUnavailable') sim.setVolumeMounted(false)
    if (fault === 'reparse') extraDir.isReparse = true
    if (fault === 'accessDenied') denyDir.accessDenied = true

    assert.throws(() => sim.undo('run2'), `Undo MUST fail closed on ${fault}`)
    assert.equal(sim.journals.has('run2'), true, `.acl journal MUST be preserved on ${fault}`)

    sim.setVolumeMounted(true)
    extraDir.isReparse = false
    denyDir.accessDenied = false
    sim.undo('run2')
    assert.equal(extraDir.aces.has('READ:run2'), false)
    assert.equal(denyDir.aces.has('DENY:run2'), false)
    assert.equal(sim.journals.has('run2'), false)
  }
})

// ---------------------------------------------------------------------------
// 7. Strict C# 5.0 syntax compliance, zero forbidden APIs, and balanced
//    lexical + raw delimiters.
// ---------------------------------------------------------------------------
test('[Pi R13] WindowsLauncher.cs strictly obeys C# 5.0 syntax, zero forbidden APIs, and balanced lexical + raw delimiters', () => {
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
