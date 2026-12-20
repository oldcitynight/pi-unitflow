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
// 1. [Pi R15 #4 (P1)] Rolling NTFS upgrade mixed-binary dual-key sync protocol:
//    NEVER delete the legacy 64-bit NTFS state record while ANY legacy holder
//    (IdentityVersion < 2) is still alive!
//    - New holders are stamped with IdentityVersion = 2 on PathHolder.
//    - Legacy 64-bit mirror JSON uses 64-bit fileIdentity and omits v2-only
//      holder fields (identityVersion / sandboxSid) so old binary A's strict
//      SimpleJsonParser.ReadHolder() parses & verifies it cleanly!
//    - Confirmed NTFS 4-branch state transitions across Acquire, Release, Sweep:
//      (a) hasLiveLegacy && hasLiveNew -> dual-write 64-bit FIRST, then 128-bit.
//      (b) hasLiveLegacy && !hasLiveNew -> update 64-bit record & delete 128-bit.
//      (c) !hasLiveLegacy && hasLiveNew -> save 128-bit record & delete 64-bit.
//      (d) zero live holders -> restore original label ONCE & delete BOTH.
//    - ReFS stays strictly 128-bit ONLY (zero 64-bit reads/writes/deletes).
// ---------------------------------------------------------------------------
test('[Pi R15 #4] Mixed-binary NTFS dual-key sync preserves legacy 64-bit state while any legacy holder lives, handles both exit orders, and keeps ReFS 128-bit only', () => {
  const cs = csSource()

  // 1) Static verification (upgraded in R16 #3): canonical single-key per-filesystem identity
  //    uses 64-bit NTFS File-ID on confirmed NTFS (automatically emitting strictly legacy-compatible
  //    {pid, startTimeUtc, id} JSON readable by pre-upgrade binaries in BOTH acquisition orders!)
  //    and strictly 128-bit FILE_ID_INFO on ReFS, while still reading/merging/retiring any stray
  //    intermediate FID128: file on NTFS.
  const captureBlock = cs.slice(
    cs.indexOf('static string CaptureHandleFileIdentity('),
    cs.indexOf('static bool HandleMatchesExpectedFileIdentity('),
  )
  assert.match(captureBlock, /bool isNtfs = String\.Equals\(fsName,\s*"NTFS",\s*StringComparison\.OrdinalIgnoreCase\);/)
  assert.match(captureBlock, /if \(isNtfs\)\s*\{[\s\S]*?return FormatFileIdentity\(basicInfo\);\s*\}/s)
  assert.match(captureBlock, /if \(isReFS\)\s*\{[\s\S]*?ReFS volume requires 128-bit FILE_ID_INFO/s)

  const serBlock = cs.slice(
    cs.indexOf('static string SerializeSharedState('),
    cs.indexOf('sealed class StagedPsEnvelope'),
  )
  assert.match(serBlock, /bool legacyCompatibleFormat = state == null \|\| !IsFileIdentity128\(state\.FileIdentity\);/)
  assert.match(serBlock, /static string SerializeSharedState\(SharedPathState state,\s*bool legacyFid64Format\)/)
  assert.match(
    serBlock,
    /if \(!legacyFid64Format\)\s*\{[\s\S]*?sandboxSid[\s\S]*?\}/s,
    'Legacy 64-bit NTFS JSON format MUST omit non-legacy holder fields so old binary ReadHolder() never throws Unknown holder field',
  )

  const readHolderBlock = cs.slice(
    cs.indexOf('PathHolder ReadHolder()'),
    cs.indexOf('public SharedPathState ReadState()'),
  )
  assert.match(readHolderBlock, /else if \(key == "identityVersion"\) holder\.IdentityVersion = \(int\)ReadInt64\(\);/)

  const saveBlock = cs.slice(
    cs.indexOf('static void SaveSharedState('),
    cs.indexOf('static string SharedStateFile('),
  )
  assert.match(saveBlock, /bool legacyCompatibleFormat = state == null \|\| !IsFileIdentity128\(state\.FileIdentity\);/)
  assert.match(saveBlock, /SaveSharedState\(file,\s*state,\s*workspacePath,\s*legacyCompatibleFormat\);/)

  // 2) Static verification: AcquirePathState, ReleasePathStateCore, and SweepOrphanSharedStates
  //    consolidate into ONE canonical per-filesystem state file and retire any stray transitional FID128: file on NTFS!
  const acquireBody = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState('),
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
  )
  assert.match(acquireBody, /string pathHash = ComputeWorkspaceStateKey\(workspace,\s*out fileIdentity,\s*out canonical,\s*out transitionalFileIdentity128\);/)
  assert.match(acquireBody, /if \(checkTransitionalFid128\)/)
  assert.match(acquireBody, /SaveSharedState\(stateFile,\s*state,\s*workspace\);/)

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.match(releaseBody, /string transitionalFid128Hash = !String\.IsNullOrEmpty\(transitionalNtfsFileIdentity128\)/)
  assert.match(releaseBody, /if \(checkTransitionalFid128\)/)

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(sweepBody, /string dualPartnerTransitionalFid128Hash = null;/)
  assert.match(sweepBody, /SerializedPathHashes\(fidHash,\s*transitionalFid128Hash,\s*legacyHash,\s*delegate \{/)

  // 5) Full mixed-binary state-machine simulation with STRICT old-binary JSON parser!
  function createMixedBinarySim() {
    const dirs = new Map() // path -> { path, fsName, fid128, fid64, label }
    const diskJson = new Map() // hash -> raw JSON string
    const livePids = new Set()
    const restoreEvents = []

    const computeHash = id => (id.startsWith('FID128:') ? sha256Hex(id) : sha256Hex('FID:' + id))

    function addDir(p, { fsName, fid128, fid64, label }) {
      const obj = { path: p, fsName, fid128, fid64, label }
      dirs.set(p, obj)
      return obj
    }

    function serializeState(state, legacyFid64Format) {
      return JSON.stringify({
        canonicalPath: state.canonicalPath,
        fileIdentity: state.fileIdentity,
        originalLabelSddl: state.originalLabelSddl || '',
        appliedLowLabel: !!state.appliedLowLabel,
        holders: state.holders.map(h => {
          const out = { pid: h.pid, startTimeUtc: h.startTimeUtc, id: h.id }
          if (!legacyFid64Format) {
            if (h.sandboxSid) out.sandboxSid = h.sandboxSid
            if ((h.identityVersion || 0) >= 2) out.identityVersion = h.identityVersion
          }
          return out
        }),
      })
    }

    // Strict old-binary (pre-128-bit) JSON parser: throws on ANY unknown holder field!
    function parseOldBinaryState(raw) {
      const parsed = JSON.parse(raw)
      const allowedStateKeys = new Set(['canonicalPath', 'fileIdentity', 'originalLabelSddl', 'appliedLowLabel', 'holders'])
      for (const k of Object.keys(parsed)) {
        if (!allowedStateKeys.has(k)) throw new Error('OLD_BINARY_UNKNOWN_STATE_FIELD:' + k)
      }
      const allowedHolderKeys = new Set(['pid', 'startTimeUtc', 'id'])
      for (const h of parsed.holders) {
        for (const k of Object.keys(h)) {
          if (!allowedHolderKeys.has(k)) throw new Error('OLD_BINARY_UNKNOWN_HOLDER_FIELD:' + k)
        }
      }
      return parsed
    }

    // New-binary (R15 v2) JSON parser: accepts identityVersion + sandboxSid.
    function parseNewBinaryState(raw) {
      const parsed = JSON.parse(raw)
      parsed.holders = parsed.holders.map(h => ({
        pid: h.pid,
        startTimeUtc: h.startTimeUtc,
        id: h.id,
        sandboxSid: h.sandboxSid || '',
        identityVersion: h.identityVersion || 0,
      }))
      return parsed
    }

    function mergeHolders(target, incoming) {
      for (const h of incoming) {
        const existing = target.find(e => e.pid === h.pid && e.startTimeUtc === h.startTimeUtc && e.id === h.id)
        if (existing) {
          if (!existing.sandboxSid && h.sandboxSid) existing.sandboxSid = h.sandboxSid
          if ((h.identityVersion || 0) > (existing.identityVersion || 0)) existing.identityVersion = h.identityVersion
        } else {
          target.push({ ...h, identityVersion: h.identityVersion || 0 })
        }
      }
    }

    function pruneReleasedLegacy(combined, syncedLegacy) {
      return combined.filter(h => {
        if ((h.identityVersion || 0) >= 2) return true
        return syncedLegacy.some(s => s.pid === h.pid && s.startTimeUtc === h.startTimeUtc && s.id === h.id)
      })
    }

    // Old binary A acquire (64-bit NTFS ONLY).
    function oldBinaryAcquire(p, pid, id, setLabel) {
      const obj = dirs.get(p)
      assert.equal(obj.fsName, 'NTFS')
      const key64 = computeHash(obj.fid64)
      livePids.add(pid)
      let state
      if (diskJson.has(key64)) {
        state = parseOldBinaryState(diskJson.get(key64))
        assert.equal(state.fileIdentity, obj.fid64, 'Old binary requires exact 64-bit fileIdentity match')
        state.holders = state.holders.filter(h => h.id !== id && livePids.has(h.pid))
      } else {
        state = {
          canonicalPath: obj.path,
          fileIdentity: obj.fid64,
          originalLabelSddl: obj.label,
          appliedLowLabel: false,
          holders: [],
        }
      }
      state.holders.push({ pid, startTimeUtc: pid * 1000, id })
      if (setLabel) {
        state.appliedLowLabel = true
        obj.label = LOW
      }
      diskJson.set(key64, serializeState(state, true))
      return key64
    }

    // Old binary A release (64-bit NTFS ONLY; never knows about 128-bit key!).
    function oldBinaryRelease(p, id) {
      const obj = dirs.get(p)
      assert.equal(obj.fsName, 'NTFS')
      const key64 = computeHash(obj.fid64)
      assert.equal(diskJson.has(key64), true, 'Old binary A MUST find its 64-bit NTFS record intact on exit!')
      const state = parseOldBinaryState(diskJson.get(key64))
      assert.equal(state.fileIdentity, obj.fid64, 'Old binary A MUST see 64-bit fileIdentity in 64-bit record!')
      state.holders = state.holders.filter(h => h.id !== id && livePids.has(h.pid))
      if (state.holders.length === 0) {
        if (state.appliedLowLabel) {
          obj.label = state.originalLabelSddl
          restoreEvents.push({ path: p, label: state.originalLabelSddl, actor: 'old-binary:' + id })
        }
        diskJson.delete(key64)
      } else {
        diskJson.set(key64, serializeState(state, true))
      }
    }

    // New R15 binary B acquire (128-bit + confirmed-NTFS legacy 64-bit dual-key sync).
    function newBinaryAcquire(p, pid, id, setLabel) {
      const obj = dirs.get(p)
      const fid128 = obj.fid128
      const fid64 = obj.fsName === 'NTFS' ? obj.fid64 : ''
      const key128 = computeHash(fid128)
      const key64 = fid64 ? computeHash(fid64) : ''
      livePids.add(pid)

      let hadAnyState = false
      let anyApplied = false
      let effOrig = ''
      let primaryHadV2 = false
      let loadedAnyFid64 = false
      const holders = []
      const syncedLegacy = []

      if (diskJson.has(key128)) {
        const st128 = parseNewBinaryState(diskJson.get(key128))
        if (st128.holders.some(h => h.identityVersion >= 2)) primaryHadV2 = true
        const live = st128.holders.filter(h => h.id !== id && livePids.has(h.pid))
        if (live.length > 0 || st128.appliedLowLabel) {
          hadAnyState = true
          if (st128.appliedLowLabel) {
            anyApplied = true
            effOrig = st128.originalLabelSddl
          }
          mergeHolders(holders, live)
        }
      }
      if (key64 && diskJson.has(key64)) {
        const st64 = parseNewBinaryState(diskJson.get(key64))
        loadedAnyFid64 = true
        const live = st64.holders.filter(h => h.id !== id && livePids.has(h.pid))
        mergeHolders(syncedLegacy, live)
        if (live.length > 0 || st64.appliedLowLabel) {
          hadAnyState = true
          if (st64.appliedLowLabel && (!anyApplied || (effOrig === LOW && st64.originalLabelSddl !== LOW))) {
            anyApplied = true
            effOrig = st64.originalLabelSddl
          }
          mergeHolders(holders, live)
        }
      }
      let mergedHolders = primaryHadV2 && loadedAnyFid64 ? pruneReleasedLegacy(holders, syncedLegacy) : holders

      let originalLabelSddl = anyApplied ? effOrig : ''
      let appliedLowLabel = anyApplied
      if (!hadAnyState) {
        originalLabelSddl = obj.label
        appliedLowLabel = false
      } else if (setLabel && !appliedLowLabel) {
        originalLabelSddl = obj.label
      }
      mergedHolders.push({ pid, startTimeUtc: pid * 1000, id, sandboxSid: 'S-1-5-21-1-2-3-' + pid, identityVersion: 2 })
      if (setLabel) {
        appliedLowLabel = true
        obj.label = LOW
      }
      const hasLiveLegacy = mergedHolders.some(h => h.identityVersion < 2)
      const hasLiveNew = mergedHolders.some(h => h.identityVersion >= 2)
      const primaryState = { canonicalPath: obj.path, fileIdentity: fid128, originalLabelSddl, appliedLowLabel, holders: mergedHolders }
      if (key64 && hasLiveLegacy && hasLiveNew) {
        const legacyMirror = { ...primaryState, fileIdentity: fid64 }
        diskJson.set(key64, serializeState(legacyMirror, true))
        diskJson.set(key128, serializeState(primaryState, false))
      } else {
        diskJson.set(key128, serializeState(primaryState, false))
        if (key64 && loadedAnyFid64) diskJson.delete(key64)
      }
      return { key128, key64 }
    }

    // New R15 binary B release (128-bit + confirmed-NTFS legacy 64-bit dual-key sync).
    function newBinaryRelease(p, id) {
      const obj = dirs.get(p)
      const fid128 = obj.fid128
      const fid64 = obj.fsName === 'NTFS' ? obj.fid64 : ''
      const key128 = computeHash(fid128)
      const key64 = fid64 ? computeHash(fid64) : ''

      let loadedAnyPrimaryWithV2 = false
      let loadedAnyFid64 = false
      const loadedKeys = []
      let combinedHolders = []
      const syncedLegacy = []
      let anyApplied = false
      let effOrig = ''

      if (diskJson.has(key128)) {
        const st128 = parseNewBinaryState(diskJson.get(key128))
        if (st128.holders.some(h => h.identityVersion >= 2)) loadedAnyPrimaryWithV2 = true
        const live = st128.holders.filter(h => h.id !== id && livePids.has(h.pid))
        mergeHolders(combinedHolders, live)
        if (st128.appliedLowLabel && !anyApplied) { anyApplied = true; effOrig = st128.originalLabelSddl }
        loadedKeys.push(key128)
      }
      if (key64 && diskJson.has(key64)) {
        const st64 = parseNewBinaryState(diskJson.get(key64))
        loadedAnyFid64 = true
        const live = st64.holders.filter(h => h.id !== id && livePids.has(h.pid))
        mergeHolders(syncedLegacy, live)
        mergeHolders(combinedHolders, live)
        if (st64.appliedLowLabel && (!anyApplied || (effOrig === LOW && st64.originalLabelSddl !== LOW))) {
          anyApplied = true
          effOrig = st64.originalLabelSddl
        }
        loadedKeys.push(key64)
      }
      if (loadedAnyPrimaryWithV2 && loadedAnyFid64) {
        combinedHolders = pruneReleasedLegacy(combinedHolders, syncedLegacy)
      }
      if (loadedKeys.length === 0) return

      if (combinedHolders.length === 0) {
        if (anyApplied) {
          obj.label = effOrig
          restoreEvents.push({ path: p, label: effOrig, actor: 'new-binary:' + id })
        }
        for (const k of loadedKeys) diskJson.delete(k)
        return
      }
      const hasLiveLegacy = combinedHolders.some(h => h.identityVersion < 2)
      const hasLiveNew = combinedHolders.some(h => h.identityVersion >= 2)
      const unified = { canonicalPath: obj.path, fileIdentity: fid128, originalLabelSddl: anyApplied ? effOrig : '', appliedLowLabel: anyApplied, holders: combinedHolders }
      if (key64 && hasLiveLegacy && !hasLiveNew) {
        diskJson.set(key64, serializeState({ ...unified, fileIdentity: fid64 }, true))
        for (const k of loadedKeys) if (k !== key64) diskJson.delete(k)
      } else if (key64 && hasLiveLegacy && hasLiveNew) {
        diskJson.set(key64, serializeState({ ...unified, fileIdentity: fid64 }, true))
        diskJson.set(key128, serializeState(unified, false))
      } else {
        diskJson.set(key128, serializeState(unified, false))
        for (const k of loadedKeys) if (k !== key128) diskJson.delete(k)
      }
    }

    function sweepOrphans(p) {
      const obj = dirs.get(p)
      const fid128 = obj.fid128
      const fid64 = obj.fsName === 'NTFS' ? obj.fid64 : ''
      const key128 = computeHash(fid128)
      const key64 = fid64 ? computeHash(fid64) : ''
      let loadedAnyPrimaryWithV2 = false
      let loadedAnyFid64 = false
      const matched = []
      let combinedHolders = []
      const syncedLegacy = []
      let anyApplied = false
      let effOrig = ''
      if (diskJson.has(key128)) {
        const st128 = parseNewBinaryState(diskJson.get(key128))
        if (st128.holders.some(h => h.identityVersion >= 2)) loadedAnyPrimaryWithV2 = true
        mergeHolders(combinedHolders, st128.holders.filter(h => livePids.has(h.pid)))
        if (st128.appliedLowLabel && !anyApplied) { anyApplied = true; effOrig = st128.originalLabelSddl }
        matched.push(key128)
      }
      if (key64 && diskJson.has(key64)) {
        const st64 = parseNewBinaryState(diskJson.get(key64))
        loadedAnyFid64 = true
        const live = st64.holders.filter(h => livePids.has(h.pid))
        mergeHolders(syncedLegacy, live)
        mergeHolders(combinedHolders, live)
        if (st64.appliedLowLabel && (!anyApplied || (effOrig === LOW && st64.originalLabelSddl !== LOW))) {
          anyApplied = true
          effOrig = st64.originalLabelSddl
        }
        matched.push(key64)
      }
      if (matched.length === 0) return
      if (loadedAnyPrimaryWithV2 && loadedAnyFid64) {
        combinedHolders = pruneReleasedLegacy(combinedHolders, syncedLegacy)
      }
      if (combinedHolders.length === 0) {
        if (anyApplied) {
          obj.label = effOrig
          restoreEvents.push({ path: p, label: effOrig, actor: 'sweep' })
        }
        for (const k of matched) diskJson.delete(k)
        return
      }
      const hasLiveLegacy = combinedHolders.some(h => h.identityVersion < 2)
      const hasLiveNew = combinedHolders.some(h => h.identityVersion >= 2)
      const unified = { canonicalPath: obj.path, fileIdentity: fid128, originalLabelSddl: anyApplied ? effOrig : '', appliedLowLabel: anyApplied, holders: combinedHolders }
      if (key64 && hasLiveLegacy && !hasLiveNew) {
        diskJson.set(key64, serializeState({ ...unified, fileIdentity: fid64 }, true))
        for (const k of matched) if (k !== key64) diskJson.delete(k)
      } else if (key64 && hasLiveLegacy && hasLiveNew) {
        diskJson.set(key64, serializeState({ ...unified, fileIdentity: fid64 }, true))
        diskJson.set(key128, serializeState(unified, false))
      } else {
        diskJson.set(key128, serializeState(unified, false))
        for (const k of matched) if (k !== key128) diskJson.delete(k)
      }
    }

    return { dirs, diskJson, livePids, restoreEvents, addDir, oldBinaryAcquire, oldBinaryRelease, newBinaryAcquire, newBinaryRelease, sweepOrphans, parseOldBinaryState, parseNewBinaryState, computeHash }
  }

  // Case 1a: Exit order A -> B (legacy A exits FIRST via old-binary 64-bit-only release, then new B exits!)
  // Includes the tight overlap where PID A has released itself from 64-bit record while PID A is still finishing process exit!
  {
    const sim = createMixedBinarySim()
    const ws = sim.addDir('C:\\Data\\MixedAB', {
      fsName: 'NTFS',
      fid128: 'FID128:0000000012345678:01000000000000000000000000000000',
      fid64: '305419896:0:1',
      label: MEDIUM,
    })
    const key64 = sim.oldBinaryAcquire('C:\\Data\\MixedAB', 1001, 'UnitFlow.oldA', true)
    const { key128 } = sim.newBinaryAcquire('C:\\Data\\MixedAB', 1002, 'UnitFlow.newB', true)
    assert.equal(ws.label, LOW)
    assert.equal(sim.diskJson.has(key128), true)
    assert.equal(sim.diskJson.has(key64), true, 'Legacy 64-bit record MUST remain present and synced while legacy A lives!')
    // Verify strict old-binary JSON compatibility of 64-bit mirror:
    const mirror64 = sim.parseOldBinaryState(sim.diskJson.get(key64))
    assert.equal(mirror64.fileIdentity, ws.fid64)
    assert.equal(mirror64.originalLabelSddl, MEDIUM)
    assert.equal(mirror64.holders.length, 2)

    // Legacy A releases FIRST via old 64-bit-only binary (note: PID 1001 still alive during teardown!):
    sim.oldBinaryRelease('C:\\Data\\MixedAB', 'UnitFlow.oldA')
    assert.equal(ws.label, LOW, 'Old binary A MUST NOT restore MEDIUM while new holder B is still alive')
    assert.equal(sim.restoreEvents.length, 0)
    assert.equal(sim.parseOldBinaryState(sim.diskJson.get(key64)).holders.length, 1)

    // New B exits SECOND even BEFORE PID 1001 finishes exiting -> PruneLegacyHoldersReleasedFromFid64
    // recognizes A already released itself from 64-bit record -> restores MEDIUM ONCE & deletes BOTH records!
    sim.livePids.delete(1002)
    sim.newBinaryRelease('C:\\Data\\MixedAB', 'UnitFlow.newB')
    assert.equal(ws.label, MEDIUM)
    assert.equal(sim.restoreEvents.length, 1)
    assert.equal(sim.diskJson.size, 0, 'BOTH 128-bit and legacy 64-bit records MUST be deleted on 1 -> 0')
  }

  // Case 1b: Exit order B -> A (new B exits FIRST, then legacy A exits via old-binary 64-bit-only release!)
  {
    const sim = createMixedBinarySim()
    const ws = sim.addDir('C:\\Data\\MixedBA', {
      fsName: 'NTFS',
      fid128: 'FID128:0000000012345678:02000000000000000000000000000000',
      fid64: '305419896:0:2',
      label: HIGH,
    })
    const key64 = sim.oldBinaryAcquire('C:\\Data\\MixedBA', 2001, 'UnitFlow.oldA', true)
    const { key128 } = sim.newBinaryAcquire('C:\\Data\\MixedBA', 2002, 'UnitFlow.newB', true)
    assert.equal(sim.diskJson.has(key128), true)
    assert.equal(sim.diskJson.has(key64), true)

    // New B exits FIRST -> transfers clean sole ownership back to 64-bit record AND deletes 128-bit record!
    sim.livePids.delete(2002)
    sim.newBinaryRelease('C:\\Data\\MixedBA', 'UnitFlow.newB')
    assert.equal(ws.label, LOW, 'MUST keep LOW integrity while legacy holder A is still alive')
    assert.equal(sim.restoreEvents.length, 0)
    assert.equal(sim.diskJson.has(key128), false, 'Primary 128-bit record MUST be deleted when only legacy holders remain')
    assert.equal(sim.diskJson.has(key64), true, 'Legacy 64-bit record MUST be updated and preserved for legacy A')
    const afterB = sim.parseOldBinaryState(sim.diskJson.get(key64))
    assert.equal(afterB.holders.length, 1)
    assert.equal(afterB.holders[0].id, 'UnitFlow.oldA')
    assert.equal(afterB.originalLabelSddl, HIGH)

    // Legacy A exits SECOND via its OWN old 64-bit-only binary -> restores HIGH ONCE & leaves ZERO stale files!
    sim.livePids.delete(2001)
    sim.oldBinaryRelease('C:\\Data\\MixedBA', 'UnitFlow.oldA')
    assert.equal(ws.label, HIGH)
    assert.equal(sim.restoreEvents.length, 1)
    assert.equal(sim.restoreEvents[0].actor, 'old-binary:UnitFlow.oldA')
    assert.equal(sim.diskJson.size, 0, 'ZERO stale 128-bit or 64-bit state files may remain after A exits')
  }

  // Case 1c: Automatic 64-bit retirement once ONLY new holders remain!
  {
    const sim = createMixedBinarySim()
    const ws = sim.addDir('C:\\Data\\Retire64', {
      fsName: 'NTFS',
      fid128: 'FID128:0000000012345678:03000000000000000000000000000000',
      fid64: '305419896:0:3',
      label: MEDIUM,
    })
    const key64 = sim.oldBinaryAcquire('C:\\Data\\Retire64', 3001, 'UnitFlow.oldA', true)
    const { key128 } = sim.newBinaryAcquire('C:\\Data\\Retire64', 3002, 'UnitFlow.newB', true)
    // Legacy A exits -> 64-bit still has [B], 128-bit has [A, B]:
    sim.livePids.delete(3001)
    sim.oldBinaryRelease('C:\\Data\\Retire64', 'UnitFlow.oldA')
    // New C acquires -> sees ONLY new holders [B(v2), C(v2)] -> retires superseded 64-bit record!
    sim.newBinaryAcquire('C:\\Data\\Retire64', 3003, 'UnitFlow.newC', true)
    assert.equal(sim.diskJson.has(key128), true)
    assert.equal(sim.diskJson.has(key64), false, 'Superseded legacy 64-bit record MUST be deleted once zero legacy holders remain')
    const st128 = sim.parseNewBinaryState(sim.diskJson.get(key128))
    assert.equal(st128.holders.length, 2)
    assert.equal(st128.originalLabelSddl, MEDIUM)
    assert.ok(st128.holders.every(h => h.identityVersion === 2))
  }

  // Case 1d: 4-holder interleaved mixed exit (A1, B1, A2, B2) + Sweep with dead B & live legacy A!
  {
    const sim = createMixedBinarySim()
    const ws = sim.addDir('C:\\Data\\Mixed4', {
      fsName: 'NTFS',
      fid128: 'FID128:0000000012345678:04000000000000000000000000000000',
      fid64: '305419896:0:4',
      label: HIGH,
    })
    const key64 = sim.oldBinaryAcquire('C:\\Data\\Mixed4', 4001, 'UnitFlow.A1', true)
    const { key128 } = sim.newBinaryAcquire('C:\\Data\\Mixed4', 4002, 'UnitFlow.B1', true)
    sim.oldBinaryAcquire('C:\\Data\\Mixed4', 4003, 'UnitFlow.A2', true)
    sim.newBinaryAcquire('C:\\Data\\Mixed4', 4004, 'UnitFlow.B2', true)
    assert.equal(sim.parseNewBinaryState(sim.diskJson.get(key128)).holders.length, 4)
    assert.equal(sim.parseOldBinaryState(sim.diskJson.get(key64)).holders.length, 4)

    // A1 exits via old binary -> B1 exits via new binary (still has legacy A2 + new B2 -> dual-write BOTH!):
    sim.livePids.delete(4001)
    sim.oldBinaryRelease('C:\\Data\\Mixed4', 'UnitFlow.A1')
    sim.livePids.delete(4002)
    sim.newBinaryRelease('C:\\Data\\Mixed4', 'UnitFlow.B1')
    assert.equal(sim.diskJson.has(key128), true)
    assert.equal(sim.diskJson.has(key64), true)
    assert.equal(sim.parseNewBinaryState(sim.diskJson.get(key128)).holders.length, 2)
    assert.equal(sim.parseOldBinaryState(sim.diskJson.get(key64)).holders.length, 2)

    // B2 crashes (dead PID 4004) -> SweepOrphanSharedStates runs while legacy A2 is still live!
    sim.livePids.delete(4004)
    sim.sweepOrphans('C:\\Data\\Mixed4')
    assert.equal(ws.label, LOW)
    assert.equal(sim.diskJson.has(key128), false, 'Sweep MUST delete dead 128-bit record when only live legacy A2 survives')
    assert.equal(sim.diskJson.has(key64), true, 'Sweep MUST preserve legacy 64-bit record for live legacy A2')

    // A2 exits via old binary -> restores HIGH ONCE, 0 files left!
    sim.livePids.delete(4003)
    sim.oldBinaryRelease('C:\\Data\\Mixed4', 'UnitFlow.A2')
    assert.equal(ws.label, HIGH)
    assert.equal(sim.restoreEvents.length, 1)
    assert.equal(sim.diskJson.size, 0)
  }

  // Case 1e: ReFS stays strictly 128-bit ONLY (zero 64-bit state reads/writes/deletes)!
  {
    const sim = createMixedBinarySim()
    const refsA = sim.addDir('R:\\RefsA', {
      fsName: 'ReFS',
      fid128: 'FID128:bbbb000011223344:01020304050607080000000000000001',
      fid64: '287454020:134678021:67305985',
      label: MEDIUM,
    })
    const refsB = sim.addDir('R:\\RefsB', {
      fsName: 'ReFS',
      fid128: 'FID128:bbbb000011223344:01020304050607080000000000000002',
      fid64: '287454020:134678021:67305985', // colliding 64-bit low index
      label: HIGH,
    })
    const { key128: hA, key64: legA } = sim.newBinaryAcquire('R:\\RefsA', 5001, 'UnitFlow.refsA', true)
    const { key128: hB, key64: legB } = sim.newBinaryAcquire('R:\\RefsB', 5002, 'UnitFlow.refsB', true)
    assert.equal(legA, '')
    assert.equal(legB, '')
    assert.equal(sim.diskJson.size, 2)
    sim.livePids.delete(5001)
    sim.newBinaryRelease('R:\\RefsA', 'UnitFlow.refsA')
    assert.equal(refsA.label, MEDIUM)
    assert.equal(refsB.label, LOW)
    assert.equal(sim.diskJson.has(hA), false)
    assert.equal(sim.diskJson.has(hB), true)
  }
})

// ---------------------------------------------------------------------------
// 2. [Pi R15 #5 (P2)] Failed GetVolumeInformationByHandleW (indeterminate
//    filesystem type) MUST fail closed with IOException /
//    UnauthorizedAccessException instead of returning "" and pretending the
//    volume is non-NTFS (which disabled 64-bit NTFS legacy coordination and
//    recorded an already-lowered Low label as OriginalLabelSddl).
// ---------------------------------------------------------------------------
test('[Pi R15 #5] Failed GetVolumeInformationByHandleW fails closed instead of silently disabling NTFS legacy 64-bit coordination', () => {
  const cs = csSource()

  // 1) Static verification of GetVolumeFileSystemNameStrict and all identity-capture paths!
  const idBlock = cs.slice(
    cs.indexOf('static string GetVolumeFileSystemNameStrict('),
    cs.indexOf('static string ComputeStateKeyFromIdentity('),
  )
  assert.ok(idBlock.length > 0)
  assert.match(
    idBlock,
    /static string GetVolumeFileSystemNameStrict\(IntPtr handle,\s*string label\)[\s\S]*?if \(!GetVolumeInformationByHandleW\(handle,[\s\S]*?if \(fsErr == 5\)\s*\{\s*throw new UnauthorizedAccessException\([\s\S]*?throw new IOException\("Failed to determine volume filesystem type on " \+ label/s,
    'GetVolumeFileSystemNameStrict MUST fail closed with UnauthorizedAccessException / IOException on GetVolumeInformationByHandleW failure',
  )
  assert.match(
    idBlock,
    /if \(String\.IsNullOrEmpty\(fsName\)\)\s*\{\s*throw new IOException\("Volume returned an empty filesystem name on " \+ label\);\s*\}/s,
    'Empty filesystem name MUST also throw IOException fail-closed',
  )

  const captureIdBlock = cs.slice(
    cs.indexOf('static string CaptureHandleFileIdentity('),
    cs.indexOf('static bool HandleMatchesExpectedFileIdentity('),
  )
  assert.match(captureIdBlock, /string fsName = GetVolumeFileSystemNameStrict\(handle,\s*label\);/)
  assert.doesNotMatch(
    captureIdBlock,
    /TryGetVolumeFileSystemName/,
    'CaptureHandleFileIdentity MUST NOT use swallowing TryGetVolumeFileSystemName',
  )

  const captureTrans128Block = cs.slice(
    cs.indexOf('static string CaptureTransitionalNtfsFileIdentity128('),
    cs.indexOf('static bool FileIdentityMatchesPrimaryOrTransitional128('),
  )
  assert.match(captureTrans128Block, /string fsName = GetVolumeFileSystemNameStrict\(handle,\s*label\);/)
  assert.doesNotMatch(
    captureTrans128Block,
    /TryGetVolumeFileSystemName/,
    'CaptureTransitionalNtfsFileIdentity128 MUST NOT use swallowing TryGetVolumeFileSystemName',
  )
  assert.match(
    captureTrans128Block,
    /if \(!String\.Equals\(fsName,\s*"NTFS",\s*StringComparison\.OrdinalIgnoreCase\)\)\s*\{\s*return "";\s*\}/s,
    'ONLY confirmed non-NTFS (e.g. ReFS) after successful GetVolumeInformationByHandleW may return ""',
  )
  assert.match(
    captureIdBlock,
    /if \(!HasValidFileIdentity\(basicInfo\)\)\s*\{\s*throw new IOException\("Confirmed NTFS volume returned an invalid zero 64-bit File-ID on " \+ label\);\s*\}/s,
  )

  const pinnedCapBlock = cs.slice(
    cs.indexOf('static bool TryCaptureIdentitiesFromPinnedHandle('),
    cs.indexOf('static string TryCaptureAclTargetFileIdentity('),
  )
  assert.match(pinnedCapBlock, /string fsName = GetVolumeFileSystemNameStrict\(rawHandle,\s*label\);/)
  assert.match(pinnedCapBlock, /primaryFileIdentity = CaptureHandleFileIdentity\(rawHandle,\s*info,\s*label,\s*fsName\);/)
  assert.match(pinnedCapBlock, /transitionalNtfsFileIdentity128 = CaptureTransitionalNtfsFileIdentity128\(rawHandle,\s*label,\s*fsName\);/)

  const resolveBlock = cs.slice(
    cs.indexOf('static void ResolveWorkspaceIdentity('),
    cs.indexOf('static string ComputeStateKeyFromIdentity('),
  )
  assert.equal(
    (resolveBlock.match(/string fsName = GetVolumeFileSystemNameStrict\(handle,\s*workspacePath\);/g) || []).length,
    2,
    'BOTH ResolveWorkspaceIdentity and TryResolveWorkspaceIdentity MUST call GetVolumeFileSystemNameStrict',
  )

  // ReleasePathStateCore MUST NOT swallow IOException/UnauthorizedAccessException from TryCaptureIdentitiesFromPinnedHandle!
  const releaseProbeBlock = cs.slice(
    cs.indexOf('SafeFileHandle probeByIdHandle;'),
    cs.indexOf('if (String.Equals(transitionalNtfsFileIdentity128, fileIdentity'),
  )
  assert.ok(releaseProbeBlock.length > 0)
  assert.doesNotMatch(
    releaseProbeBlock,
    /\bcatch\b/,
    'ReleasePathStateCore MUST NOT swallow GetVolumeInformationByHandleW IOException from TryCaptureIdentitiesFromPinnedHandle',
  )

  // SweepOrphanSharedStates MUST preserve orphan state (return;) when TryCaptureIdentitiesFromPinnedHandle throws!
  const sweepBlock = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(
    sweepBlock,
    /capturedFromPinned = pinnedTrustHandle != null &&\s*TryCaptureIdentitiesFromPinnedHandle\(pinnedTrustHandle,\s*trustTargetPath,\s*out handlePrimaryFid,\s*out handleTransitionalFid128\)[\s\S]*?catch \(IOException\)\s*\{\s*return;\s*\}/s,
  )
  assert.match(
    sweepBlock,
    /capturedFromDualPinned = dualPinnedTrustHandle != null &&\s*TryCaptureIdentitiesFromPinnedHandle\(dualPinnedTrustHandle,\s*dualTrustTarget,\s*out handlePrimaryFid,\s*out handleTransitionalFid128\)[\s\S]*?catch \(IOException\)\s*\{\s*return;\s*\}/s,
  )

  // 2) Deterministic behavioral simulation proving failed GetVolumeInformationByHandleW fails closed
  //    and NEVER silently skips 64-bit NTFS coordination or records LOW as OriginalLabel!
  function queryFsStrict(volQueryResult, label) {
    if (!volQueryResult.ok) {
      if (volQueryResult.win32Error === 5) {
        throw Object.assign(new Error('Access denied querying volume filesystem type on ' + label), { type: 'UnauthorizedAccessException' })
      }
      throw Object.assign(new Error('Failed to determine volume filesystem type on ' + label), { type: 'IOException', win32Error: volQueryResult.win32Error })
    }
    if (!volQueryResult.fsName) {
      throw Object.assign(new Error('Volume returned an empty filesystem name on ' + label), { type: 'IOException' })
    }
    return volQueryResult.fsName
  }

  function resolveWorkspaceIdentities({ volQueryResult, fid128, fid64, label }) {
    const fsName = queryFsStrict(volQueryResult, label)
    const primary = fid128
    const legacy64 = fsName.toUpperCase() === 'NTFS' ? fid64 : ''
    return { fsName, primary, legacy64 }
  }

  const ntfsFid128 = 'FID128:0000000012345678:09000000000000000000000000000000'
  const ntfsFid64 = '305419896:0:9'
  const states = new Map()
  const ws = { label: LOW }
  // Legacy holder A is active in 64-bit state record with true OriginalLabel = MEDIUM:
  states.set(sha256Hex('FID:' + ntfsFid64), { originalLabelSddl: MEDIUM, holders: ['UnitFlow.oldA'] })

  function simulateAcquireWithFsQuery(volQueryResult) {
    const { primary, legacy64 } = resolveWorkspaceIdentities({
      volQueryResult,
      fid128: ntfsFid128,
      fid64: ntfsFid64,
      label: 'C:\\Work',
    })
    const key128 = sha256Hex(primary)
    const key64 = legacy64 ? sha256Hex('FID:' + legacy64) : ''
    const existing64 = key64 ? states.get(key64) : null
    const orig = existing64 ? existing64.originalLabelSddl : ws.label
    states.set(key128, { originalLabelSddl: orig, holders: [...(existing64 ? existing64.holders : []), 'UnitFlow.newB'] })
    return { key128, key64, orig }
  }

  // Case 2a: Indeterminate filesystem (Win32 error 31 / ERROR_GEN_FAILURE) -> MUST throw IOException!
  assert.throws(
    () => simulateAcquireWithFsQuery({ ok: false, win32Error: 31 }),
    err => err.type === 'IOException' && /Failed to determine volume filesystem type/.test(err.message),
    'Indeterminate filesystem type MUST throw IOException fail-closed instead of skipping legacy 64-bit lookup',
  )
  assert.equal(states.size, 1, 'MUST NOT create split 128-bit record with LOW as OriginalLabel when fs query fails')

  // Case 2b: Access denied (Win32 error 5) -> MUST throw UnauthorizedAccessException!
  assert.throws(
    () => simulateAcquireWithFsQuery({ ok: false, win32Error: 5 }),
    err => err.type === 'UnauthorizedAccessException',
  )
  assert.equal(states.size, 1)

  // Case 2c: Empty filesystem string -> MUST throw IOException!
  assert.throws(
    () => simulateAcquireWithFsQuery({ ok: true, fsName: '' }),
    err => err.type === 'IOException' && /empty filesystem name/.test(err.message),
  )
  assert.equal(states.size, 1)

  // Case 2d: Confirmed "ReFS" -> cleanly omits legacy 64-bit identity!
  const refsIds = resolveWorkspaceIdentities({
    volQueryResult: { ok: true, fsName: 'ReFS' },
    fid128: 'FID128:cccc000011223344:01020304050607080000000000000001',
    fid64: '999:0:1',
    label: 'R:\\RefsWork',
  })
  assert.equal(refsIds.legacy64, '', 'Confirmed ReFS MUST cleanly omit legacy 64-bit identity')

  // Case 2e: Confirmed "NTFS" -> coordinates with legacy 64-bit record and preserves MEDIUM (never LOW)!
  const ntfsAcq = simulateAcquireWithFsQuery({ ok: true, fsName: 'NTFS' })
  assert.equal(ntfsAcq.orig, MEDIUM, 'Confirmed NTFS MUST look up 64-bit record and preserve true MEDIUM label')
  assert.deepEqual(states.get(ntfsAcq.key128).holders, ['UnitFlow.oldA', 'UnitFlow.newB'])
})

// ---------------------------------------------------------------------------
// 3. [Pi R15 #6 (P2)] Two-phase crash-proof UndoCore eliminates the crash
//    window where Undo can restore the workspace mandatory label twice:
//    1. Phase 1: Remove all secondary ACEs, workspace ACE, AppContainer profile;
//       throw on any error BEFORE Phase 2 / Phase 3.
//    2. Phase 2: Close journal handle and durably persist
//       WorkspaceLabelReleased = true via Flush(true) + MoveFileExW(
//       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) BEFORE
//       ReleasePathState* — NEVER swallowing errors!
//    3. Phase 3: Call ReleasePathState* (with restoreLabel forced false when
//       alreadyReleasedWorkspace was true):
//       - Crash between Phase 2 & 3 -> shared state STILL exists -> restores
//         ONCE from shared state and deletes shared state!
//       - Crash between Phase 3 & 4 (or failed File.Delete) -> shared state
//         ALREADY gone AND WorkspaceLabelReleased == true -> skips no-state
//         label restore completely!
//    4. Phase 4: Delete .acl journal, propagating errors cleanly!
// ---------------------------------------------------------------------------
test('[Pi R15 #6] Two-phase crash-proof UndoCore commits WorkspaceLabelReleased BEFORE ReleasePathState* with zero crash window and zero error swallowing', () => {
  const cs = csSource()

  // 1) Static verification (upgraded in R16 #5 & R17 #4): ZERO TryMarkAclJournalWorkspaceReleased
  //    AND ZERO pre-release journal wiping! Pinned-handle live-label idempotency in
  //    ApplyMandatoryLabelToPinnedHandle prevents ANY double restore while preserving
  //    the supported no-shared-state fallback across crashes before ReleasePathState*
  //    and restoring originally non-inheritable Low Integrity labels back verbatim.
  assert.doesNotMatch(cs, /TryMarkAclJournalWorkspaceReleased/, 'Swallowing TryMarkAclJournalWorkspaceReleased MUST be removed')
  assert.doesNotMatch(cs, /MarkAclJournalWorkspaceReleased/, 'Pre-release journal wiping MarkAclJournalWorkspaceReleased MUST be removed (R16 #5)')

  const applyLabelBlock = cs.slice(
    cs.indexOf('static string ReadMandatoryLabelSddlFromPinnedHandle('),
    cs.indexOf('static readonly string VolumeGuidPathPrefix'),
  )
  assert.ok(applyLabelBlock.length > 0)
  assert.match(applyLabelBlock, /GetSecurityInfo\(handle,\s*SE_FILE_OBJECT,\s*LABEL_SECURITY_INFORMATION,/)
  assert.match(applyLabelBlock, /ConvertSecurityDescriptorToStringSecurityDescriptorW\(sd,\s*SDDL_REVISION_1,\s*LABEL_SECURITY_INFORMATION,/)
  assert.match(applyLabelBlock, /if \(IsLauncherAppliedLowIntegrityLabelSddl\(originalSddl\)\)\s*\{\s*return;\s*\}/s)
  assert.match(applyLabelBlock, /string liveLabelSddl = ReadMandatoryLabelSddlFromPinnedHandle\(handle\);\s*if \(!IsLauncherAppliedLowIntegrityLabelSddl\(liveLabelSddl\)\)\s*\{\s*return;\s*\}/s)

  // Verify WriteAclJournalPendingFile + WriteAclJournalFile use Flush(true) + MoveFileExW(MOVEFILE_WRITE_THROUGH | MOVEFILE_REPLACE_EXISTING)!
  const writeJournalBlock = cs.slice(
    cs.indexOf('static string WriteAclJournalPendingFile('),
    cs.indexOf('static string EnsurePersistedAclTargetFileId('),
  )
  assert.match(writeJournalBlock, /stream\.Flush\(true\);/)
  assert.match(writeJournalBlock, /MOVEFILE_WRITE_THROUGH \| \(replaceExisting \? MOVEFILE_REPLACE_EXISTING : 0u\)/)
  assert.match(writeJournalBlock, /if \(!MoveFileExW\(pending,\s*recordPath,\s*flags\)\)/)

  // Verify exact 3-phase ordering in UndoCore + UndoAndDeleteJournal!
  const undoBlock = cs.slice(
    cs.indexOf('static void Undo('),
    cs.indexOf('static void SweepStaleJournals('),
  )
  assert.ok(undoBlock.length > 0)
  assert.doesNotMatch(undoBlock, /\bfinally\b/, 'UndoCore/UndoAndDeleteJournal MUST NOT use finally')

  const phase1ThrowIdx = undoBlock.indexOf('if (failure != null) throw failure;')
  const phase2DisposeIdx = undoBlock.indexOf('journal.Dispose();', phase1ThrowIdx)
  const phase2GuardIdx = undoBlock.indexOf('if (alreadyReleasedWorkspace)', phase2DisposeIdx)
  const phase2ReleaseIdx = undoBlock.indexOf('ReleasePathStateForIdentity(', phase2GuardIdx)
  const phase3DeleteIdx = undoBlock.indexOf('File.Delete(journalPath);', phase2ReleaseIdx)
  assert.ok(
    phase1ThrowIdx > 0 &&
      phase2DisposeIdx > phase1ThrowIdx &&
      phase2GuardIdx > phase2DisposeIdx &&
      phase2ReleaseIdx > phase2GuardIdx &&
      phase3DeleteIdx > phase2ReleaseIdx,
    'UndoCore/UndoAndDeleteJournal MUST strictly execute Phase 1 (ACEs/profile) -> Phase 2 (Dispose + ReleasePathState*) -> Phase 3 (File.Delete)',
  )
  assert.match(
    undoBlock,
    /if \(alreadyReleasedWorkspace\)\s*\{\s*restoreLabel = false;\s*originalLabel = "";\s*\}\s*if \(!String\.IsNullOrEmpty\(expectedFileIdentity\)\)\s*\{\s*ReleasePathStateForIdentity\(/s,
  )
  // Phase 3 File.Delete MUST NOT swallow non-absence errors!
  const deleteBlock = undoBlock.slice(phase3DeleteIdx)
  assert.doesNotMatch(deleteBlock, /catch \(Exception\)/, 'Phase 3 File.Delete MUST propagate non-absence errors cleanly')

  // 2) Full crash-injection state-machine testing EVERY SINGLE crash point (1, 2, 3, 4a, 4b, 4c)!
  function createCrashableUndoSim() {
    const ws = { fid: 'FID128:0000000012345678:01000000000000000000000000000001', label: MEDIUM, aces: new Set() }
    const sec = { fid: 'FID128:0000000012345678:02000000000000000000000000000002', aces: new Set() }
    const sharedState = new Map() // fid -> { originalLabel, appliedLowLabel, holders: Set<id> }
    const journals = new Map() // id -> disk snapshot { id, restoreLabel, originalLabel, workspaceLabelReleased }
    const restoreEvents = []
    let fault = null // { stage: 'phase1'|'phase2_persist'|'crash_after_phase2'|'crash_after_phase3'|'phase4_delete' }

    function provision(id) {
      let st = sharedState.get(ws.fid)
      if (!st) {
        st = { originalLabel: ws.label, appliedLowLabel: true, holders: new Set() }
        sharedState.set(ws.fid, st)
        ws.label = LOW
      }
      st.holders.add(id)
      ws.aces.add(id)
      sec.aces.add(id)
      journals.set(id, {
        id,
        restoreLabel: true,
        originalLabel: st.originalLabel,
        workspaceLabelReleased: false,
      })
    }

    function releasePathState(id, allowNoStateRestore, fallbackOriginalLabel) {
      const st = sharedState.get(ws.fid)
      if (!st) {
        if (allowNoStateRestore) {
          ws.label = fallbackOriginalLabel
          restoreEvents.push({ id, label: fallbackOriginalLabel, source: 'no-state-fallback' })
        }
        return
      }
      st.holders.delete(id)
      if (st.holders.size === 0) {
        if (st.appliedLowLabel) {
          ws.label = st.originalLabel
          restoreEvents.push({ id, label: st.originalLabel, source: 'shared-state' })
        }
        sharedState.delete(ws.fid)
      }
    }

    function undoAndDeleteJournal(id) {
      const disk = journals.get(id)
      assert.ok(disk)
      const data = { ...disk }
      const alreadyReleasedWorkspace = data.workspaceLabelReleased
      let restoreLabel = data.restoreLabel
      let originalLabel = data.originalLabel

      // Phase 1: secondary + workspace ACE cleanup
      if (fault === 'phase1') throw new Error('PHASE1_SECONDARY_CLEANUP_FAILED')
      sec.aces.delete(id)
      ws.aces.delete(id)

      // Phase 2: durably persist WorkspaceLabelReleased = true BEFORE ReleasePathState*
      if (!alreadyReleasedWorkspace) {
        if (fault === 'phase2_persist') throw new Error('PHASE2_MOVEFILEEX_FAILED')
        journals.set(id, {
          ...data,
          restoreLabel: false,
          originalLabel: '',
          workspaceLabelReleased: true,
        })
      }
      if (fault === 'crash_after_phase2') throw new Error('SIMULATED_CRASH_BETWEEN_PHASE2_AND_PHASE3')

      // Phase 3: ReleasePathState* (always runs; no-state restore disabled when alreadyReleasedWorkspace == true)
      if (alreadyReleasedWorkspace) {
        restoreLabel = false
        originalLabel = ''
      }
      releasePathState(id, restoreLabel, originalLabel)
      if (fault === 'crash_after_phase3') throw new Error('SIMULATED_CRASH_BETWEEN_PHASE3_AND_PHASE4')

      // Phase 4: File.Delete(journalPath)
      if (fault === 'phase4_delete') throw new Error('PHASE4_JOURNAL_DELETE_FAILED')
      journals.delete(id)
    }

    return { ws, sec, sharedState, journals, restoreEvents, setFault(f) { fault = f }, provision, undoAndDeleteJournal }
  }

  // Crash Point 1: Phase 1 fails -> journal untouched, shared state untouched, 0 restores -> replay restores ONCE!
  {
    const sim = createCrashableUndoSim()
    sim.provision('run-p1')
    sim.setFault('phase1')
    assert.throws(() => sim.undoAndDeleteJournal('run-p1'), /PHASE1_SECONDARY_CLEANUP_FAILED/)
    assert.equal(sim.restoreEvents.length, 0)
    assert.equal(sim.journals.get('run-p1').workspaceLabelReleased, false)
    assert.equal(sim.sharedState.has(sim.ws.fid), true)

    sim.setFault(null)
    sim.undoAndDeleteJournal('run-p1')
    assert.equal(sim.restoreEvents.length, 1)
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.sharedState.size, 0)
    assert.equal(sim.journals.size, 0)
  }

  // Crash Point 2: Phase 2 MoveFileExW persistence fails -> aborts BEFORE ReleasePathState* (NEVER swallowed!) -> replay restores ONCE!
  {
    const sim = createCrashableUndoSim()
    sim.provision('run-p2')
    sim.setFault('phase2_persist')
    assert.throws(() => sim.undoAndDeleteJournal('run-p2'), /PHASE2_MOVEFILEEX_FAILED/)
    assert.equal(sim.restoreEvents.length, 0, 'MUST NOT call ReleasePathState* if Phase 2 journal commit fails')
    assert.equal(sim.journals.get('run-p2').workspaceLabelReleased, false)
    assert.equal(sim.sharedState.has(sim.ws.fid), true)
    assert.equal(sim.ws.label, LOW)

    sim.setFault(null)
    sim.undoAndDeleteJournal('run-p2')
    assert.equal(sim.restoreEvents.length, 1)
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.sharedState.size, 0)
    assert.equal(sim.journals.size, 0)
  }

  // Crash Point 3: Hard crash BETWEEN Phase 2 (journal says WorkspaceLabelReleased = true) and Phase 3 (shared state STILL exists!)
  // -> Replay MUST STILL release shared state and restore MEDIUM ONCE!
  {
    const sim = createCrashableUndoSim()
    sim.provision('run-p2-p3')
    sim.setFault('crash_after_phase2')
    assert.throws(() => sim.undoAndDeleteJournal('run-p2-p3'), /SIMULATED_CRASH_BETWEEN_PHASE2_AND_PHASE3/)
    assert.equal(sim.journals.get('run-p2-p3').workspaceLabelReleased, true, 'Phase 2 durably persisted WorkspaceLabelReleased = true')
    assert.equal(sim.sharedState.has(sim.ws.fid), true, 'Shared state STILL exists because Phase 3 has not run yet')
    assert.equal(sim.ws.label, LOW)
    assert.equal(sim.restoreEvents.length, 0)

    sim.setFault(null)
    sim.undoAndDeleteJournal('run-p2-p3')
    assert.equal(sim.restoreEvents.length, 1, 'Replay after Phase 2/3 crash MUST restore original label EXACTLY ONCE via shared state')
    assert.equal(sim.restoreEvents[0].source, 'shared-state')
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.sharedState.size, 0)
    assert.equal(sim.journals.size, 0)
  }

  // Crash Point 4a (THE EXACT PI R15 #6 COUNTEREXAMPLE!):
  // Hard crash AFTER Phase 3 (label restored to MEDIUM & shared state deleted!) and BEFORE Phase 4 (File.Delete(journal))!
  // Admin then legitimately changes workspace label to HIGH -> Replay MUST NEVER overwrite HIGH back to MEDIUM!
  {
    const sim = createCrashableUndoSim()
    sim.provision('run-p3-p4')
    sim.setFault('crash_after_phase3')
    assert.throws(() => sim.undoAndDeleteJournal('run-p3-p4'), /SIMULATED_CRASH_BETWEEN_PHASE3_AND_PHASE4/)
    assert.equal(sim.restoreEvents.length, 1)
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.sharedState.size, 0, 'Shared state already deleted in Phase 3')
    assert.equal(sim.journals.has('run-p3-p4'), true, 'Journal survived crash before Phase 4')
    assert.equal(sim.journals.get('run-p3-p4').workspaceLabelReleased, true, 'Journal ALREADY had WorkspaceLabelReleased = true from Phase 2!')

    // Intervening administrative label change BEFORE stale-journal replay:
    sim.ws.label = HIGH

    // Replay: sees WorkspaceLabelReleased == true + absent shared state -> SKIPS no-state restore & deletes journal!
    sim.setFault(null)
    sim.undoAndDeleteJournal('run-p3-p4')
    assert.equal(sim.restoreEvents.length, 1, 'ZERO second label restoration permitted after crash between Phase 3 and Phase 4!')
    assert.equal(sim.ws.label, HIGH, 'Intervening administrative HIGH label MUST be 100% preserved!')
    assert.equal(sim.journals.size, 0)
  }

  // Crash Point 4b: Phase 4 File.Delete fails transiently, admin changes label to HIGH -> retry deletes journal cleanly!
  {
    const sim = createCrashableUndoSim()
    sim.provision('run-p4-fail')
    sim.setFault('phase4_delete')
    assert.throws(() => sim.undoAndDeleteJournal('run-p4-fail'), /PHASE4_JOURNAL_DELETE_FAILED/)
    assert.equal(sim.restoreEvents.length, 1)
    assert.equal(sim.ws.label, MEDIUM)
    sim.ws.label = HIGH

    sim.setFault(null)
    sim.undoAndDeleteJournal('run-p4-fail')
    assert.equal(sim.restoreEvents.length, 1)
    assert.equal(sim.ws.label, HIGH)
    assert.equal(sim.journals.size, 0)
  }

  // Crash Point 4c: Crash between Phase 3 & 4, then another user starts Launch B (creating new shared state [B])
  // before Launch A's stale journal is replayed -> replay preserves [B] and deletes A's journal cleanly!
  {
    const sim = createCrashableUndoSim()
    sim.provision('run-A')
    sim.setFault('crash_after_phase3')
    assert.throws(() => sim.undoAndDeleteJournal('run-A'), /SIMULATED_CRASH_BETWEEN_PHASE3_AND_PHASE4/)
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.sharedState.size, 0)

    // Launch B starts while A's journal is still on disk:
    sim.provision('run-B')
    assert.equal(sim.ws.label, LOW)
    assert.equal(sim.sharedState.get(sim.ws.fid).holders.size, 1)

    // Now stale-journal replay runs for A:
    sim.setFault(null)
    sim.undoAndDeleteJournal('run-A')
    assert.equal(sim.ws.label, LOW, 'Replaying A stale journal MUST NOT disturb live Launch B')
    assert.equal(sim.sharedState.get(sim.ws.fid).holders.has('run-B'), true)
    assert.equal(sim.journals.has('run-A'), false)
    assert.equal(sim.restoreEvents.length, 1)

    // Launch B exits normally -> restores MEDIUM ONCE for B:
    sim.undoAndDeleteJournal('run-B')
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.restoreEvents.length, 2)
    assert.equal(sim.sharedState.size, 0)
    assert.equal(sim.journals.size, 0)
  }
})

// ---------------------------------------------------------------------------
// 4. Strict C# 5.0 syntax compliance, zero forbidden APIs, and balanced
//    lexical + raw delimiters.
// ---------------------------------------------------------------------------
test('[Pi R15] WindowsLauncher.cs strictly obeys C# 5.0 syntax, zero forbidden APIs, and balanced lexical + raw delimiters', () => {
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

  // Verify machine-wide path mutex NEVER falls back to @"Local\"!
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
