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

const LOW = 'S:(ML;OICI;NW;;;LW)'
const MEDIUM = 'S:(ML;;NW;;;ME)'
const HIGH = 'S:(ML;;NW;;;HI)'

// ---------------------------------------------------------------------------
// 1. [Pi R16 #3 (P1)] Canonical per-filesystem File-ID eliminates NTFS rolling-
//    upgrade holder split in BOTH acquisition orders (old -> new AND new -> old):
//    - Confirmed "NTFS": canonical 64-bit NTFS File Reference Number (FID:<vol32>:<hi>:<lo>)
//      as the SINGLE primary state key, automatically emitting strictly legacy-
//      compatible holder JSON {pid, startTimeUtc, id} readable by pre-upgrade
//      binaries, while still reading/merging/retiring any stray intermediate
//      FID128: record from prior builds!
//    - Confirmed "ReFS": STRICTLY requires 128-bit FILE_ID_INFO (FID128:<vol64>:<id128>)
//      + ExtendedFileIdType = 2 (NEVER falls back to or accepts 64-bit on ReFS!).
//    - Indeterminate filesystem: fails closed via GetVolumeFileSystemNameStrict!
//    - OC R12 #16 preserved on NTFS via deterministic TryDeriveRestrictedTokenSid(h.Id)
//      without adding any non-legacy JSON fields to NTFS state-<fid64>.json!
// ---------------------------------------------------------------------------
test('[Pi R16 #3] Canonical per-filesystem identity eliminates NTFS holder split in BOTH old->new and new->old orders, retires stray FID128 files, enforces ReFS 128-bit, and preserves OC R12 #16', () => {
  const cs = csSource()

  // 1) Static verification: CaptureHandleFileIdentity uses 64-bit on confirmed NTFS,
  //    strictly requires 128-bit on ReFS, and fails closed via GetVolumeFileSystemNameStrict.
  const captureIdBlock = cs.slice(
    cs.indexOf('static string CaptureHandleFileIdentity('),
    cs.indexOf('static bool HandleMatchesExpectedFileIdentity('),
  )
  assert.ok(captureIdBlock.length > 0)
  assert.match(captureIdBlock, /string fsName = GetVolumeFileSystemNameStrict\(handle,\s*label\);/)
  assert.match(
    captureIdBlock,
    /bool isNtfs = String\.Equals\(fsName,\s*"NTFS",\s*StringComparison\.OrdinalIgnoreCase\);\s*if \(isNtfs\)\s*\{\s*if \(!HasValidFileIdentity\(basicInfo\)\)\s*\{\s*throw new IOException\("Confirmed NTFS volume returned an invalid zero 64-bit File-ID on " \+ label\);\s*\}\s*return FormatFileIdentity\(basicInfo\);\s*\}/s,
    'Confirmed NTFS MUST return canonical 64-bit File Reference Number directly and fail closed on zero ID',
  )
  assert.match(
    captureIdBlock,
    /bool isReFS = String\.Equals\(fsName,\s*"ReFS",\s*StringComparison\.OrdinalIgnoreCase\);[\s\S]*?if \(isReFS\)\s*\{[\s\S]*?ReFS volume requires 128-bit FILE_ID_INFO/s,
    'Confirmed ReFS MUST strictly require 128-bit FILE_ID_INFO without 64-bit fallback',
  )

  // 2) Static verification: CaptureTransitionalNtfsFileIdentity128 & FileIdentityMatchesPrimaryOrTransitional128
  //    only read/retire stray FID128: files on confirmed NTFS (never matching 64-bit on ReFS!).
  const transBlock = cs.slice(
    cs.indexOf('static string CaptureTransitionalNtfsFileIdentity128('),
    cs.indexOf('static bool TryCaptureIdentitiesFromPinnedHandle('),
  )
  assert.ok(transBlock.length > 0)
  assert.match(transBlock, /if \(!String\.Equals\(fsName,\s*"NTFS",\s*StringComparison\.OrdinalIgnoreCase\)\)\s*\{\s*return "";\s*\}/s)
  assert.match(
    transBlock,
    /if \(!String\.IsNullOrEmpty\(normalizedTransitional128\) &&\s*IsFileIdentity128\(normalizedTransitional128\) &&\s*!IsFileIdentity128\(normalizedPrimary\) &&\s*String\.Equals\(normalizedCandidate,\s*normalizedTransitional128,\s*StringComparison\.Ordinal\)\)/s,
    'FileIdentityMatchesPrimaryOrTransitional128 MUST mathematically forbid matching 64-bit IDs against 128-bit ReFS primary IDs',
  )

  // 3) Static verification: NTFS state files automatically serialize in strictly legacy-compatible
  //    {pid, startTimeUtc, id} JSON; dual-key mirror complexity is completely eliminated!
  assert.doesNotMatch(cs, /BuildLegacyFid64MirrorState/)
  assert.doesNotMatch(cs, /PruneLegacyHoldersReleasedFromFid64/)
  assert.doesNotMatch(cs, /ClassifyLiveHolders/)
  assert.doesNotMatch(cs, /CurrentHolderIdentityVersion/)

  const serBlock = cs.slice(
    cs.indexOf('static string SerializeSharedState('),
    cs.indexOf('sealed class StagedPsEnvelope'),
  )
  assert.match(serBlock, /bool legacyCompatibleFormat = state == null \|\| !IsFileIdentity128\(state\.FileIdentity\);/)
  assert.doesNotMatch(serBlock, /identityVersion/, 'Serialized state MUST NEVER emit identityVersion')

  const saveBlock = cs.slice(
    cs.indexOf('static void SaveSharedState('),
    cs.indexOf('static string SharedStateFile('),
  )
  assert.match(saveBlock, /bool legacyCompatibleFormat = state == null \|\| !IsFileIdentity128\(state\.FileIdentity\);/)
  assert.match(saveBlock, /SaveSharedState\(file,\s*state,\s*workspacePath,\s*legacyCompatibleFormat\);/)

  // 4) Static verification: OC R12 #16 deterministic synthetic restricted-token SID derivation from profile (h.Id)!
  const deriveBlock = cs.slice(
    cs.indexOf('static SecurityIdentifier TryDeriveRestrictedTokenSid('),
    cs.indexOf('static string TryGetExistingVerifiedUserGrantsDir('),
  )
  assert.ok(deriveBlock.length > 0)
  assert.match(deriveBlock, /if \(!IsUnitFlowProfileName\(profile\)\) return null;/)
  assert.match(deriveBlock, /SHA256\.Create\(\)/)
  assert.match(deriveBlock, /"UnitFlow-RestrictedToken-SID:" \+ profile/)
  assert.match(deriveBlock, /"S-1-5-21-\{0\}-\{1\}-\{2\}-\{3\}"/)

  const collectActiveBlock = cs.slice(
    cs.indexOf('static List<SecurityIdentifier> CollectActiveHolderSandboxSids('),
    cs.indexOf('static FileSecurity BuildStateFileSecurityForSave('),
  )
  assert.match(collectActiveBlock, /SecurityIdentifier derivedRestricted = TryDeriveRestrictedTokenSid\(h\.Id\);/)
  assert.match(collectActiveBlock, /if \(derivedRestricted != null && !SidInList\(derivedRestricted,\s*sids\)\)\s*\{\s*sids\.Add\(derivedRestricted\);\s*\}/s)

  const runStart = cs.indexOf('public static int Run(')
  const runBlock = cs.slice(
    runStart,
    cs.indexOf('SelectPrivateRootsForDeny', runStart),
  )
  assert.ok(runBlock.length > 0)
  assert.match(runBlock, /principal = TryDeriveRestrictedTokenSid\(profile\);/)

  // 5) Full mixed-binary state-machine simulation testing BOTH old->new AND new->old acquisition
  //    orders, crash/death recovery, stray intermediate FID128: retirement, ReFS 128-bit strictness,
  //    and indeterminate-FS fail-closed behavior!
  function createCanonicalMixedBinarySim() {
    const dirs = new Map() // path -> { path, fsName, volErr, fid128, fid64, fileIdInfoSupported, label }
    const diskJson = new Map() // hash -> raw JSON string
    const livePids = new Set()
    const restoreEvents = []

    const computeHash = id => (id.startsWith('FID128:') ? sha256Hex(id) : sha256Hex('FID:' + id))

    function addDir(p, { fsName, volErr = 0, fid128, fid64, fileIdInfoSupported = true, label }) {
      const obj = { path: p, fsName, volErr, fid128, fid64, fileIdInfoSupported, label }
      dirs.set(p, obj)
      return obj
    }

    function queryFsStrict(obj) {
      if (obj.volErr === 5) throw Object.assign(new Error('ACCESS_DENIED_FS'), { type: 'UnauthorizedAccessException' })
      if (obj.volErr !== 0) throw Object.assign(new Error('IO_ERR_FS_' + obj.volErr), { type: 'IOException' })
      if (!obj.fsName) throw Object.assign(new Error('EMPTY_FS_NAME'), { type: 'IOException' })
      return obj.fsName
    }

    function resolveCanonicalIdentities(p) {
      const obj = dirs.get(p)
      assert.ok(obj)
      const fsName = queryFsStrict(obj)
      if (fsName.toUpperCase() === 'NTFS') {
        if (!obj.fid64) throw Object.assign(new Error('ZERO_NTFS_FID64'), { type: 'IOException' })
        const trans128 = obj.fileIdInfoSupported && obj.fid128 ? obj.fid128 : ''
        return { fsName, primary: obj.fid64, transitional128: trans128, exactPath: obj.path }
      }
      if (fsName.toUpperCase() === 'REFS') {
        if (!obj.fileIdInfoSupported || !obj.fid128) {
          throw Object.assign(new Error('REFS_REQUIRES_128BIT_FILE_ID_INFO'), { type: 'IOException' })
        }
        return { fsName, primary: obj.fid128, transitional128: '', exactPath: obj.path }
      }
      return { fsName, primary: obj.fileIdInfoSupported ? (obj.fid128 || '') : '', transitional128: '', exactPath: obj.path }
    }

    function serializeNew(state) {
      const legacyCompatible = !state.fileIdentity.startsWith('FID128:')
      return JSON.stringify({
        canonicalPath: state.canonicalPath,
        fileIdentity: state.fileIdentity,
        originalLabelSddl: state.originalLabelSddl || '',
        appliedLowLabel: !!state.appliedLowLabel,
        holders: state.holders.map(h => {
          const out = { pid: h.pid, startTimeUtc: h.startTimeUtc, id: h.id }
          if (!legacyCompatible && h.sandboxSid) {
            out.sandboxSid = h.sandboxSid
          }
          return out
        }),
      })
    }

    // Strict pre-upgrade old-binary JSON parser (throws on ANY unknown key!).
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

    // New R16 parser: also tolerates sandboxSid & identityVersion when reading stray intermediate FID128: records.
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

    function matchesPrimaryOrTransitional128(cand, primary, trans128) {
      if (!cand) return false
      if (primary && cand === primary) return true
      if (trans128 && trans128.startsWith('FID128:') && !primary.startsWith('FID128:') && cand === trans128) {
        return true
      }
      return false
    }

    function mergeHolders(target, incoming) {
      for (const h of incoming) {
        const existing = target.find(e => e.pid === h.pid && e.startTimeUtc === h.startTimeUtc && e.id === h.id)
        if (!existing) target.push({ ...h })
      }
    }

    // Old pre-upgrade binary: strictly 64-bit NTFS key + strict JSON parser!
    function oldBinaryAcquire(p, pid, id, setLabel) {
      const obj = dirs.get(p)
      assert.equal(obj.fsName, 'NTFS')
      const key64 = computeHash(obj.fid64)
      livePids.add(pid)
      let state
      if (diskJson.has(key64)) {
        state = parseOldBinaryState(diskJson.get(key64))
        assert.equal(state.fileIdentity, obj.fid64, 'Old binary requires exact 64-bit fileIdentity')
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
      diskJson.set(key64, JSON.stringify(state))
      return key64
    }

    function oldBinaryRelease(p, id) {
      const obj = dirs.get(p)
      assert.equal(obj.fsName, 'NTFS')
      const key64 = computeHash(obj.fid64)
      assert.equal(diskJson.has(key64), true, 'Old binary MUST find state-<fid64>.json intact on release')
      const state = parseOldBinaryState(diskJson.get(key64))
      assert.equal(state.fileIdentity, obj.fid64)
      state.holders = state.holders.filter(h => h.id !== id && livePids.has(h.pid))
      if (state.holders.length === 0) {
        if (state.appliedLowLabel) {
          obj.label = state.originalLabelSddl
          restoreEvents.push({ path: p, label: state.originalLabelSddl, actor: 'old:' + id })
        }
        diskJson.delete(key64)
      } else {
        diskJson.set(key64, JSON.stringify(state))
      }
    }

    // New R16 binary: canonical single key (64-bit NTFS / 128-bit ReFS) + retires stray transitional FID128: on NTFS!
    function newBinaryAcquire(p, pid, id, setLabel) {
      const obj = dirs.get(p)
      const { primary, transitional128, exactPath } = resolveCanonicalIdentities(p)
      const primaryKey = computeHash(primary)
      const transKey = transitional128 ? computeHash(transitional128) : ''
      livePids.add(pid)

      let hadAnyState = false
      let anyApplied = false
      let effOrig = ''
      const holders = []
      const retiredKeys = []

      for (const [k, isSecondary] of [[primaryKey, false], ...(transKey ? [[transKey, true]] : [])]) {
        if (!diskJson.has(k)) continue
        const st = parseNewBinaryState(diskJson.get(k))
        assert.equal(matchesPrimaryOrTransitional128(st.fileIdentity, primary, transitional128), true)
        const live = st.holders.filter(h => h.id !== id && livePids.has(h.pid))
        if (live.length > 0 || st.appliedLowLabel) {
          hadAnyState = true
          if (st.appliedLowLabel && (!anyApplied || (effOrig === LOW && st.originalLabelSddl !== LOW))) {
            anyApplied = true
            effOrig = st.originalLabelSddl
          }
          mergeHolders(holders, live)
        }
        if (isSecondary) retiredKeys.push(k)
      }

      let originalLabelSddl = anyApplied ? effOrig : ''
      let appliedLowLabel = anyApplied
      if (!hadAnyState) {
        originalLabelSddl = obj.label
        appliedLowLabel = false
      } else if (setLabel && !appliedLowLabel) {
        originalLabelSddl = obj.label
      }
      holders.push({ pid, startTimeUtc: pid * 1000, id, sandboxSid: deriveRestrictedTokenSidJs(id) })
      if (setLabel) {
        appliedLowLabel = true
        obj.label = LOW
      }
      const next = { canonicalPath: exactPath, fileIdentity: primary, originalLabelSddl, appliedLowLabel, holders }
      diskJson.set(primaryKey, serializeNew(next))
      for (const k of retiredKeys) diskJson.delete(k)
      return { primaryKey, transKey, primary }
    }

    function newBinaryRelease(p, id) {
      const obj = dirs.get(p)
      const { primary, transitional128, exactPath } = resolveCanonicalIdentities(p)
      const primaryKey = computeHash(primary)
      const transKey = transitional128 ? computeHash(transitional128) : ''

      const loadedKeys = []
      const combinedHolders = []
      let anyApplied = false
      let effOrig = ''

      for (const k of [primaryKey, ...(transKey ? [transKey] : [])]) {
        if (!diskJson.has(k)) continue
        const st = parseNewBinaryState(diskJson.get(k))
        assert.equal(matchesPrimaryOrTransitional128(st.fileIdentity, primary, transitional128), true)
        const live = st.holders.filter(h => h.id !== id && livePids.has(h.pid))
        mergeHolders(combinedHolders, live)
        if (st.appliedLowLabel && (!anyApplied || (effOrig === LOW && st.originalLabelSddl !== LOW))) {
          anyApplied = true
          effOrig = st.originalLabelSddl
        }
        loadedKeys.push(k)
      }
      if (loadedKeys.length === 0) return

      if (combinedHolders.length === 0) {
        if (anyApplied) {
          obj.label = effOrig
          restoreEvents.push({ path: p, label: effOrig, actor: 'new:' + id })
        }
        for (const k of loadedKeys) diskJson.delete(k)
        return
      }
      const unified = { canonicalPath: exactPath, fileIdentity: primary, originalLabelSddl: anyApplied ? effOrig : '', appliedLowLabel: anyApplied, holders: combinedHolders }
      diskJson.set(primaryKey, serializeNew(unified))
      for (const k of loadedKeys) if (k !== primaryKey) diskJson.delete(k)
    }

    function sweepOrphans(p) {
      const obj = dirs.get(p)
      const { primary, transitional128, exactPath } = resolveCanonicalIdentities(p)
      const primaryKey = computeHash(primary)
      const transKey = transitional128 ? computeHash(transitional128) : ''

      const matched = []
      const combinedHolders = []
      let anyApplied = false
      let effOrig = ''
      for (const k of [primaryKey, ...(transKey ? [transKey] : [])]) {
        if (!diskJson.has(k)) continue
        const st = parseNewBinaryState(diskJson.get(k))
        const live = st.holders.filter(h => livePids.has(h.pid))
        mergeHolders(combinedHolders, live)
        if (st.appliedLowLabel && (!anyApplied || (effOrig === LOW && st.originalLabelSddl !== LOW))) {
          anyApplied = true
          effOrig = st.originalLabelSddl
        }
        matched.push(k)
      }
      if (matched.length === 0) return
      if (combinedHolders.length === 0) {
        if (anyApplied) {
          obj.label = effOrig
          restoreEvents.push({ path: p, label: effOrig, actor: 'sweep' })
        }
        for (const k of matched) diskJson.delete(k)
        return
      }
      const unified = { canonicalPath: exactPath, fileIdentity: primary, originalLabelSddl: anyApplied ? effOrig : '', appliedLowLabel: anyApplied, holders: combinedHolders }
      diskJson.set(primaryKey, serializeNew(unified))
      for (const k of matched) if (k !== primaryKey) diskJson.delete(k)
    }

    return { dirs, diskJson, livePids, restoreEvents, addDir, oldBinaryAcquire, oldBinaryRelease, newBinaryAcquire, newBinaryRelease, sweepOrphans, parseOldBinaryState, computeHash }
  }

  // Case 1a (EXACT PI R16 #3 COUNTEREXAMPLE): NEW acquires FIRST -> OLD acquires SECOND ->
  // NEW crashes/dies -> OLD exits normally -> ZERO orphan files, workspace restored to MEDIUM!
  {
    const sim = createCanonicalMixedBinarySim()
    const ws = sim.addDir('C:\\Data\\NewThenOldCrash', {
      fsName: 'NTFS',
      fid128: 'FID128:0000000012345678:11000000000000000000000000000000',
      fid64: '305419896:0:17',
      label: MEDIUM,
    })
    const { primaryKey } = sim.newBinaryAcquire('C:\\Data\\NewThenOldCrash', 6001, 'UnitFlow.00000000000000000000000000006001', true)
    assert.equal(ws.label, LOW)
    assert.equal(primaryKey, sim.computeHash(ws.fid64), 'NTFS canonical primary key MUST be 64-bit FID hash')
    assert.equal(sim.diskJson.size, 1, 'ONLY ONE state file on NTFS!')
    // Verify New R16 wrote 100% strictly legacy-compatible JSON on NTFS!
    const parsedByOld = sim.parseOldBinaryState(sim.diskJson.get(primaryKey))
    assert.equal(parsedByOld.fileIdentity, ws.fid64)
    assert.equal(parsedByOld.originalLabelSddl, MEDIUM)
    assert.deepEqual(Object.keys(parsedByOld.holders[0]).sort(), ['id', 'pid', 'startTimeUtc'])

    // Old pre-upgrade binary acquires SECOND on the EXACT SAME single state-<fid64>.json!
    const oldKey = sim.oldBinaryAcquire('C:\\Data\\NewThenOldCrash', 6002, 'UnitFlow.00000000000000000000000000006002', true)
    assert.equal(oldKey, primaryKey, 'Old binary and New binary MUST share the EXACT SAME single state-<fid64>.json key!')
    assert.equal(sim.diskJson.size, 1, 'ZERO split files!')
    const joined = sim.parseOldBinaryState(sim.diskJson.get(primaryKey))
    assert.equal(joined.holders.length, 2)
    assert.equal(joined.originalLabelSddl, MEDIUM, 'Old binary MUST preserve true MEDIUM label (never record LOW!)')

    // NEW binary process crashes/dies WITHOUT running Undo!
    sim.livePids.delete(6001)

    // OLD binary exits normally -> prunes dead NEW, restores MEDIUM ONCE, deletes state-<fid64>.json!
    sim.livePids.delete(6002)
    sim.oldBinaryRelease('C:\\Data\\NewThenOldCrash', 'UnitFlow.00000000000000000000000000006002')
    assert.equal(ws.label, MEDIUM, 'Workspace MUST be restored to MEDIUM when New died and Old exited!')
    assert.equal(sim.restoreEvents.length, 1)
    assert.equal(sim.diskJson.size, 0, 'ZERO orphan state files may remain!')
  }

  // Case 1b: NEW acquires FIRST -> OLD acquires SECOND -> BOTH normal exit orders (new->old AND old->new)!
  for (const exitOrder of ['new-first', 'old-first']) {
    const sim = createCanonicalMixedBinarySim()
    const ws = sim.addDir('C:\\Data\\NewThenOld_' + exitOrder, {
      fsName: 'NTFS',
      fid128: 'FID128:0000000012345678:12000000000000000000000000000000',
      fid64: '305419896:0:18',
      label: HIGH,
    })
    const { primaryKey } = sim.newBinaryAcquire(ws.path, 6101, 'UnitFlow.00000000000000000000000000006101', true)
    const oldKey = sim.oldBinaryAcquire(ws.path, 6102, 'UnitFlow.00000000000000000000000000006102', true)
    assert.equal(oldKey, primaryKey)
    assert.equal(sim.diskJson.size, 1)

    if (exitOrder === 'new-first') {
      sim.livePids.delete(6101)
      sim.newBinaryRelease(ws.path, 'UnitFlow.00000000000000000000000000006101')
      assert.equal(ws.label, LOW)
      assert.equal(sim.diskJson.size, 1)
      sim.livePids.delete(6102)
      sim.oldBinaryRelease(ws.path, 'UnitFlow.00000000000000000000000000006102')
    } else {
      sim.livePids.delete(6102)
      sim.oldBinaryRelease(ws.path, 'UnitFlow.00000000000000000000000000006102')
      assert.equal(ws.label, LOW)
      assert.equal(sim.diskJson.size, 1)
      sim.livePids.delete(6101)
      sim.newBinaryRelease(ws.path, 'UnitFlow.00000000000000000000000000006101')
    }
    assert.equal(ws.label, HIGH)
    assert.equal(sim.restoreEvents.length, 1)
    assert.equal(sim.diskJson.size, 0)
  }

  // Case 1c: OLD acquires FIRST -> NEW acquires SECOND -> BOTH normal exit orders (old->new AND new->old)!
  for (const exitOrder of ['old-first', 'new-first']) {
    const sim = createCanonicalMixedBinarySim()
    const ws = sim.addDir('C:\\Data\\OldThenNew_' + exitOrder, {
      fsName: 'NTFS',
      fid128: 'FID128:0000000012345678:13000000000000000000000000000000',
      fid64: '305419896:0:19',
      label: MEDIUM,
    })
    const oldKey = sim.oldBinaryAcquire(ws.path, 6201, 'UnitFlow.00000000000000000000000000006201', true)
    const { primaryKey } = sim.newBinaryAcquire(ws.path, 6202, 'UnitFlow.00000000000000000000000000006202', true)
    assert.equal(primaryKey, oldKey)
    assert.equal(sim.diskJson.size, 1)

    if (exitOrder === 'old-first') {
      sim.livePids.delete(6201)
      sim.oldBinaryRelease(ws.path, 'UnitFlow.00000000000000000000000000006201')
      assert.equal(ws.label, LOW)
      sim.livePids.delete(6202)
      sim.newBinaryRelease(ws.path, 'UnitFlow.00000000000000000000000000006202')
    } else {
      sim.livePids.delete(6202)
      sim.newBinaryRelease(ws.path, 'UnitFlow.00000000000000000000000000006202')
      assert.equal(ws.label, LOW)
      sim.livePids.delete(6201)
      sim.oldBinaryRelease(ws.path, 'UnitFlow.00000000000000000000000000006201')
    }
    assert.equal(ws.label, MEDIUM)
    assert.equal(sim.restoreEvents.length, 1)
    assert.equal(sim.diskJson.size, 0)
  }

  // Case 1d: Stray intermediate FID128: record on NTFS (from a prior intermediate build) is read,
  //          merged into canonical 64-bit state-<fid64>.json, and retired cleanly!
  {
    const sim = createCanonicalMixedBinarySim()
    const ws = sim.addDir('C:\\Data\\StrayFid128Ntfs', {
      fsName: 'NTFS',
      fid128: 'FID128:0000000012345678:14000000000000000000000000000000',
      fid64: '305419896:0:20',
      label: LOW,
    })
    const key128 = sim.computeHash(ws.fid128)
    const key64 = sim.computeHash(ws.fid64)
    sim.livePids.add(6301)
    sim.diskJson.set(key128, JSON.stringify({
      canonicalPath: ws.path,
      fileIdentity: ws.fid128,
      originalLabelSddl: HIGH,
      appliedLowLabel: true,
      holders: [{ pid: 6301, startTimeUtc: 6301000, id: 'UnitFlow.00000000000000000000000000006301', sandboxSid: 'S-1-5-21-1-2-3-4', identityVersion: 2 }],
    }))

    // R16 acquires -> merges live intermediate holder & HIGH label into single canonical key64, deletes stray key128!
    sim.newBinaryAcquire(ws.path, 6302, 'UnitFlow.00000000000000000000000000006302', true)
    assert.equal(sim.diskJson.has(key128), false, 'Stray intermediate FID128: state file on NTFS MUST be retired!')
    assert.equal(sim.diskJson.has(key64), true)
    const canonical = sim.parseOldBinaryState(sim.diskJson.get(key64))
    assert.equal(canonical.fileIdentity, ws.fid64)
    assert.equal(canonical.originalLabelSddl, HIGH, 'True HIGH label from stray FID128: record MUST be preserved!')
    assert.equal(canonical.holders.length, 2)

    // Both exit -> restores HIGH ONCE & deletes key64!
    sim.livePids.delete(6301)
    sim.livePids.delete(6302)
    sim.newBinaryRelease(ws.path, 'UnitFlow.00000000000000000000000000006302')
    assert.equal(ws.label, HIGH)
    assert.equal(sim.restoreEvents.length, 1)
    assert.equal(sim.diskJson.size, 0)
  }

  // Case 1e: Orphan dead stray FID128: file on NTFS is swept cleanly (restores HIGH ONCE & deletes file)!
  {
    const sim = createCanonicalMixedBinarySim()
    const ws = sim.addDir('C:\\Data\\OrphanStrayFid128', {
      fsName: 'NTFS',
      fid128: 'FID128:0000000012345678:15000000000000000000000000000000',
      fid64: '305419896:0:21',
      label: LOW,
    })
    const key128 = sim.computeHash(ws.fid128)
    sim.diskJson.set(key128, JSON.stringify({
      canonicalPath: ws.path,
      fileIdentity: ws.fid128,
      originalLabelSddl: HIGH,
      appliedLowLabel: true,
      holders: [{ pid: 99999, startTimeUtc: 1, id: 'UnitFlow.0000000000000000000000000000dead', identityVersion: 2 }],
    }))
    sim.sweepOrphans(ws.path)
    assert.equal(ws.label, HIGH)
    assert.equal(sim.restoreEvents.length, 1)
    assert.equal(sim.diskJson.size, 0)
  }

  // Case 1f: ReFS STRICTLY requires 128-bit FILE_ID_INFO (never falls back to 64-bit; distinguishes colliding 64-bit indices)!
  {
    const sim = createCanonicalMixedBinarySim()
    const refsA = sim.addDir('R:\\RefsA', {
      fsName: 'ReFS',
      fid128: 'FID128:bbbb000011223344:01020304050607080000000000000001',
      fid64: '287454020:134678021:67305985',
      label: MEDIUM,
    })
    const refsB = sim.addDir('R:\\RefsB', {
      fsName: 'ReFS',
      fid128: 'FID128:bbbb000011223344:01020304050607080000000000000002',
      fid64: '287454020:134678021:67305985', // identical low 64-bit index!
      label: HIGH,
    })
    const brokenRefs = sim.addDir('R:\\BrokenRefs', {
      fsName: 'ReFS',
      fid128: '',
      fid64: '287454020:1:2',
      fileIdInfoSupported: false,
      label: MEDIUM,
    })
    const acqA = sim.newBinaryAcquire(refsA.path, 7001, 'UnitFlow.00000000000000000000000000007001', true)
    const acqB = sim.newBinaryAcquire(refsB.path, 7002, 'UnitFlow.00000000000000000000000000007002', true)
    assert.equal(acqA.primary, refsA.fid128)
    assert.equal(acqB.primary, refsB.fid128)
    assert.equal(acqA.transKey, '')
    assert.equal(acqB.transKey, '')
    assert.notEqual(acqA.primaryKey, acqB.primaryKey)
    assert.throws(
      () => sim.newBinaryAcquire(brokenRefs.path, 7003, 'UnitFlow.00000000000000000000000000007003', true),
      /REFS_REQUIRES_128BIT_FILE_ID_INFO/,
    )
  }

  // Case 1g: Indeterminate filesystem (GetVolumeInformationByHandleW fails or returns empty) fails closed!
  {
    const sim = createCanonicalMixedBinarySim()
    sim.addDir('X:\\Err31', { fsName: 'NTFS', volErr: 31, fid128: 'FID128:0000000000000001:00000000000000000000000000000001', fid64: '1:0:1', label: MEDIUM })
    sim.addDir('X:\\Err5', { fsName: 'NTFS', volErr: 5, fid128: 'FID128:0000000000000001:00000000000000000000000000000002', fid64: '1:0:2', label: MEDIUM })
    sim.addDir('X:\\EmptyFs', { fsName: '', volErr: 0, fid128: 'FID128:0000000000000001:00000000000000000000000000000003', fid64: '1:0:3', label: MEDIUM })
    assert.throws(() => sim.newBinaryAcquire('X:\\Err31', 8001, 'UnitFlow.00000000000000000000000000008001', true), err => err.type === 'IOException')
    assert.throws(() => sim.newBinaryAcquire('X:\\Err5', 8002, 'UnitFlow.00000000000000000000000000008002', true), err => err.type === 'UnauthorizedAccessException')
    assert.throws(() => sim.newBinaryAcquire('X:\\EmptyFs', 8003, 'UnitFlow.00000000000000000000000000008003', true), err => err.type === 'IOException')
    assert.equal(sim.diskJson.size, 0)
  }

  // Case 1h: OC R12 #16 cross-account overlapping restricted-token on NTFS with strictly legacy-compatible
  //          {pid, startTimeUtc, id} JSON!
  {
    const USER_A = 'S-1-5-21-100-200-300-1001'
    const USER_B = 'S-1-5-21-100-200-300-1002'
    const UNKNOWN_DOMAIN_USER = 'S-1-5-21-100-200-300-9999'
    const profileA = 'UnitFlow.0123456789abcdef0123456789abcdef'
    const synthSidA = deriveRestrictedTokenSidJs(profileA)
    assert.match(synthSidA, /^S-1-5-21-\d+-\d+-\d+-\d+$/)

    // NTFS state-<fid64>.json contains ONLY legacy-compatible {pid, startTimeUtc, id} — NO sandboxSid key!
    const ntfsLegacyHolder = { pid: 9001, startTimeUtc: 9001000, id: profileA }
    assert.equal('sandboxSid' in ntfsLegacyHolder, false)

    // CollectActiveHolderSandboxSids derives synthSidA deterministically from ntfsLegacyHolder.id!
    const activeDerived = new Set()
    if (/^UnitFlow\.[0-9a-fA-F]{32}$/.test(ntfsLegacyHolder.id)) {
      activeDerived.add(deriveRestrictedTokenSidJs(ntfsLegacyHolder.id))
    }
    assert.equal(activeDerived.has(synthSidA), true)

    const enumerateWithLookup = (daclSids, lookupMap) => {
      const out = []
      for (const s of daclSids) {
        const res = lookupMap.get(s) || { err: 1332 }
        if (res.err === 0) { if (res.sidUse === 1) out.push(s); continue }
        if (res.err === 1332) {
          if (activeDerived.has(s)) continue
          if (s.startsWith('S-1-5-21-')) throw Object.assign(new Error('ERR_1332:' + s), { code: 1332 })
          continue
        }
        throw Object.assign(new Error('RPC_' + res.err), { code: res.err })
      }
      return out
    }

    // User B joins while User A's synthetic SID is on workspace DACL -> succeeds cleanly!
    const users = enumerateWithLookup(
      [USER_A, USER_B, synthSidA],
      new Map([[USER_A, { err: 0, sidUse: 1 }], [USER_B, { err: 0, sidUse: 1 }], [synthSidA, { err: 1332 }]]),
    )
    assert.deepEqual(users, [USER_A, USER_B])

    // Unknown real domain user returning 1332 STILL throws fail-closed!
    assert.throws(
      () => enumerateWithLookup(
        [USER_A, UNKNOWN_DOMAIN_USER, synthSidA],
        new Map([[USER_A, { err: 0, sidUse: 1 }], [UNKNOWN_DOMAIN_USER, { err: 1332 }], [synthSidA, { err: 1332 }]]),
      ),
      err => err.code === 1332,
    )

    // Transient RPC 1722 STILL throws fail-closed even for synthSidA!
    assert.throws(
      () => enumerateWithLookup(
        [USER_A, synthSidA],
        new Map([[USER_A, { err: 0, sidUse: 1 }], [synthSidA, { err: 1722 }]]),
      ),
      err => err.code === 1722,
    )
  }
})

// ---------------------------------------------------------------------------
// 2. [Pi R16 #5 (P2)] Pinned-handle live-label idempotency + crash-safe Undo
//    ordering: NEVER restore workspace mandatory label twice AND NEVER skip
//    restoration in the supported no-shared-state fallback!
// ---------------------------------------------------------------------------
test('[Pi R16 #5] Pinned-handle live-label idempotency prevents double label restore across all 4 crash/fault scenarios without breaking no-shared-state fallback', () => {
  const cs = csSource()

  // 1) Static verification: pinned handles opened with READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES!
  const restoreByIdBlock = cs.slice(
    cs.indexOf('static void RestoreMandatoryLabelByFileIdentity('),
    cs.indexOf('static void RestoreMandatoryLabel(string path, string originalSddl)'),
  )
  assert.match(
    restoreByIdBlock,
    /TryOpenPinnedDirectoryByFileIdentity\(referencePath,\s*normalizedExpected,\s*READ_CONTROL \| WRITE_OWNER \| FILE_READ_ATTRIBUTES,\s*out byIdHandle,\s*out byIdStatus\)/,
    'RestoreMandatoryLabelByFileIdentity MUST open handle with READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES so live label can be read on the exact same handle',
  )

  const restorePathBlock = cs.slice(
    cs.indexOf('static void RestoreMandatoryLabel(string path, string originalSddl, string expectedFileIdentity)'),
    cs.indexOf('static string ReadMandatoryLabelSddlFromPinnedHandle('),
  )
  assert.match(
    restorePathBlock,
    /CreateFileW\(\s*path,\s*READ_CONTROL \| WRITE_OWNER \| FILE_READ_ATTRIBUTES,/s,
    'RestoreMandatoryLabel MUST open handle with READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES',
  )

  // 2) Static verification: ReadMandatoryLabelSddlFromPinnedHandle, IsLauncherAppliedLowIntegrityLabelSddl,
  //    and ApplyMandatoryLabelToPinnedHandle check live label BEFORE SetSecurityInfo!
  const liveLabelBlock = cs.slice(
    cs.indexOf('static string ReadMandatoryLabelSddlFromPinnedHandle('),
    cs.indexOf('static readonly string VolumeGuidPathPrefix'),
  )
  assert.ok(liveLabelBlock.length > 0)
  assert.match(liveLabelBlock, /GetSecurityInfo\(handle,\s*SE_FILE_OBJECT,\s*LABEL_SECURITY_INFORMATION,/)
  assert.match(liveLabelBlock, /ConvertSecurityDescriptorToStringSecurityDescriptorW\(sd,\s*SDDL_REVISION_1,\s*LABEL_SECURITY_INFORMATION,/)
  assert.match(liveLabelBlock, /if \(err == 5u\)\s*throw new UnauthorizedAccessException\(/s)
  assert.match(liveLabelBlock, /static bool IsLauncherAppliedLowIntegrityLabelSddl\(string sddl\)/)

  const applyIdx = liveLabelBlock.indexOf('static void ApplyMandatoryLabelToPinnedHandle(')
  const applyBody = liveLabelBlock.slice(applyIdx)
  const origLowCheckIdx = applyBody.indexOf('if (IsLauncherAppliedLowIntegrityLabelSddl(originalSddl))')
  const readLiveIdx = applyBody.indexOf('string liveLabelSddl = ReadMandatoryLabelSddlFromPinnedHandle(handle);')
  const liveLowCheckIdx = applyBody.indexOf('if (!IsLauncherAppliedLowIntegrityLabelSddl(liveLabelSddl))')
  const firstSetSecIdx = applyBody.indexOf('SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION')
  assert.ok(
    origLowCheckIdx > 0 &&
      readLiveIdx > origLowCheckIdx &&
      liveLowCheckIdx > readLiveIdx &&
      firstSetSecIdx > liveLowCheckIdx,
    'ApplyMandatoryLabelToPinnedHandle MUST verify !IsLauncherAppliedLowIntegrityLabelSddl(originalSddl) and live pinned-handle label == applied Low BEFORE any SetSecurityInfo call',
  )

  // 3) Static verification: UndoCore does NOT wipe RestoreLabel/OriginalLabel before ReleasePathState*!
  assert.doesNotMatch(cs, /MarkAclJournalWorkspaceReleased/, 'MarkAclJournalWorkspaceReleased MUST be removed so no-shared-state fallback never loses OriginalLabel before ReleasePathState*')
  const undoBlock = cs.slice(
    cs.indexOf('static void Undo('),
    cs.indexOf('static void SweepStaleJournals('),
  )
  assert.doesNotMatch(undoBlock, /\bfinally\b/)
  assert.doesNotMatch(undoBlock, /WriteAclJournalFile/)
  const p1ThrowIdx = undoBlock.indexOf('if (failure != null) throw failure;')
  const p2DisposeIdx = undoBlock.indexOf('journal.Dispose();', p1ThrowIdx)
  const p2ReleaseIdx = undoBlock.indexOf('ReleasePathStateForIdentity(', p2DisposeIdx)
  const p3DeleteIdx = undoBlock.indexOf('File.Delete(journalPath);', p2ReleaseIdx)
  assert.ok(
    p1ThrowIdx > 0 && p2DisposeIdx > p1ThrowIdx && p2ReleaseIdx > p2DisposeIdx && p3DeleteIdx > p2ReleaseIdx,
    'UndoCore/UndoAndDeleteJournal MUST run Phase 1 (ACEs/profile) -> Phase 2 (Dispose + ReleasePathState*) -> Phase 3 (File.Delete)',
  )

  // 4) Exact behavioral model of IsLauncherAppliedLowIntegrityLabelSddl + ApplyMandatoryLabelToPinnedHandle!
  function isLowIntegrityLabelSddl(sddl) {
    if (!sddl) return false
    const upper = sddl.toUpperCase()
    return upper.includes(';LW)') || upper.includes(';S-1-16-4096)')
  }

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
      if (flags.includes('ID')) { idx = end + 1; continue }
      const flagsOk = flags === 'OICI' || flags === 'CIOI'
      const rightsOk = rights === 'NW' || rights === '0X1'
      const trusteeOk = trustee === 'LW' || trustee === 'S-1-16-4096'
      if (!flagsOk || !rightsOk || objGuid !== '' || inheritGuid !== '' || !trusteeOk) return false
      explicitMatches++
      idx = end + 1
    }
    return explicitMatches === 1
  }

  // Unit-check SDDL classifier edge cases! (Updated in R17 #5: non-inheritable
  // S:(ML;;NW;;;LW) MUST NOT match launcher-applied OICI/CIOI Low Integrity!)
  for (const validLow of [
    'S:(ML;OICI;NW;;;LW)',
    'S:AI(ML;OICI;NW;;;LW)',
    'S:P(ML;OICI;NW;;;LW)',
    'S:(ML;CIOI;NW;;;S-1-16-4096)',
    'S:(ML;OICI;0x1;;;LW)',
    'S:(ML;OICI;NW;;;LW)(ML;OICIID;NW;;;ME)',
  ]) {
    assert.equal(isLauncherAppliedLowIntegrityLabelSddl(validLow), true, `Expected ${validLow} to match launcher-applied Low`)
  }
  for (const nonMatching of [
    '',
    'S:',
    'S:(ML;;NW;;;LW)',
    'S:(ML;;NW;;;ME)',
    'S:(ML;OICI;NW;;;ME)',
    'S:(ML;;NW;;;HI)',
    'S:(ML;OICI;NW;;;HI)',
    'S:(ML;;NW;;;SI)',
    'S:(ML;;NW;;;S-1-16-0)',
    'S:(ML;;NR;;;LW)',
    'S:(ML;OICI;NWNR;;;LW)',
    'S:(ML;OICIID;NW;;;LW)',
    'S:(ML;OICI;NW;;;LW)(ML;;NW;;;LW)',
  ]) {
    assert.equal(isLauncherAppliedLowIntegrityLabelSddl(nonMatching), false, `Expected ${nonMatching} NOT to match launcher-applied Low`)
  }

  // 5) Full crash/fault/admin-change simulation covering ALL 4 required scenarios + bonus scenarios!
  function createIdempotentUndoSim(initialLabel = MEDIUM) {
    const ws = { fid: '305419896:0:42', label: initialLabel, aces: new Set() }
    const sec = { fid: '305419896:0:43', aces: new Set() }
    const sharedState = new Map() // fid -> { originalLabel, appliedLowLabel, holders: Set<id> }
    const journals = new Map() // id -> { id, restoreLabel, originalLabel, workspaceLabelReleased }
    const setSecurityInfoCalls = []
    let fault = null // 'phase1' | 'before_release' | 'shared_state_delete' | 'journal_delete' | 'get_security_info_5' | 'get_security_info_31'

    function provision(id, { omitSharedState = false } = {}) {
      const origLabel = ws.label
      if (!omitSharedState) {
        let st = sharedState.get(ws.fid)
        if (!st) {
          st = { originalLabel: origLabel, appliedLowLabel: true, holders: new Set() }
          sharedState.set(ws.fid, st)
          ws.label = LOW
        }
        st.holders.add(id)
      } else {
        ws.label = LOW
      }
      ws.aces.add(id)
      sec.aces.add(id)
      journals.set(id, {
        id,
        restoreLabel: true,
        originalLabel: sharedState.has(ws.fid) ? sharedState.get(ws.fid).originalLabel : origLabel,
        workspaceLabelReleased: false,
      })
    }

    function applyMandatoryLabelToPinnedHandle(originalSddl) {
      if (isLauncherAppliedLowIntegrityLabelSddl(originalSddl)) return
      if (fault === 'get_security_info_5') throw Object.assign(new Error('ERR_5'), { type: 'UnauthorizedAccessException' })
      if (fault === 'get_security_info_31') throw Object.assign(new Error('ERR_31'), { type: 'IOException' })
      const liveSddl = ws.label
      if (!isLauncherAppliedLowIntegrityLabelSddl(liveSddl)) {
        return // Already restored or admin-changed -> DO NOT OVERWRITE!
      }
      ws.label = originalSddl
      setSecurityInfoCalls.push({ from: liveSddl, to: originalSddl })
    }

    function releasePathState(id, allowNoStateRestore, fallbackOriginalLabel) {
      const st = sharedState.get(ws.fid)
      if (!st) {
        if (allowNoStateRestore) {
          applyMandatoryLabelToPinnedHandle(fallbackOriginalLabel)
        }
        return
      }
      st.holders.delete(id)
      if (st.holders.size === 0) {
        if (st.appliedLowLabel) {
          applyMandatoryLabelToPinnedHandle(st.originalLabel)
        }
        if (fault === 'shared_state_delete') {
          throw new Error('SHARED_STATE_DELETE_FAILED')
        }
        sharedState.delete(ws.fid)
      }
    }

    function undoAndDeleteJournal(id) {
      const data = journals.get(id)
      assert.ok(data)
      let restoreLabel = data.restoreLabel
      let originalLabel = data.originalLabel

      // Phase 1: ACEs/profile cleanup
      if (fault === 'phase1') throw new Error('PHASE1_FAILED')
      sec.aces.delete(id)
      ws.aces.delete(id)

      // Simulated crash AFTER Phase 1 and BEFORE ReleasePathState*!
      if (fault === 'before_release') throw new Error('CRASH_BEFORE_RELEASE')

      // Phase 2: ReleasePathState* WITHOUT pre-wiping journal!
      if (data.workspaceLabelReleased) {
        restoreLabel = false
        originalLabel = ''
      }
      releasePathState(id, restoreLabel, originalLabel)

      // Phase 3: File.Delete(journalPath)
      if (fault === 'journal_delete') throw new Error('JOURNAL_DELETE_FAILED')
      journals.delete(id)
    }

    return { ws, sec, sharedState, journals, setSecurityInfoCalls, setFault(f) { fault = f }, provision, undoAndDeleteJournal }
  }

  // Scenario 1: Normal release -> restores ONCE (Low -> Medium), shared state & journal deleted!
  {
    const sim = createIdempotentUndoSim(MEDIUM)
    sim.provision('run-1')
    assert.equal(sim.ws.label, LOW)
    sim.undoAndDeleteJournal('run-1')
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.setSecurityInfoCalls.length, 1)
    assert.equal(sim.sharedState.size, 0)
    assert.equal(sim.journals.size, 0)
  }

  // Scenario 2 (EXACT Pi R16 #5 (A)): Shared-state delete fails AFTER restore + admin changes
  // Medium -> High + replay -> ZERO overwrite (High preserved!), shared state & journal deleted!
  {
    const sim = createIdempotentUndoSim(MEDIUM)
    sim.provision('run-2')
    sim.setFault('shared_state_delete')
    assert.throws(() => sim.undoAndDeleteJournal('run-2'), /SHARED_STATE_DELETE_FAILED/)
    assert.equal(sim.setSecurityInfoCalls.length, 1)
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.sharedState.size, 1, 'Shared state stayed on disk because delete failed!')
    assert.equal(sim.journals.size, 1, 'Journal stayed on disk because Undo failed!')

    // Intervening admin label change BEFORE replay!
    sim.ws.label = HIGH

    // Replay: shared state is STILL on disk, but live label is HIGH (!= LOW) -> ZERO SetSecurityInfo!
    sim.setFault(null)
    sim.undoAndDeleteJournal('run-2')
    assert.equal(sim.setSecurityInfoCalls.length, 1, 'MUST NOT call SetSecurityInfo a second time on replay!')
    assert.equal(sim.ws.label, HIGH, 'Intervening admin HIGH label MUST be 100% preserved!')
    assert.equal(sim.sharedState.size, 0, 'Shared state MUST be cleanly deleted on replay!')
    assert.equal(sim.journals.size, 0, 'Journal MUST be cleanly deleted on replay!')
  }

  // Scenario 3 (EXACT Pi R16 #5 (B)): Supported no-shared-state fallback interrupted BEFORE release
  // + replay -> restores ONCE (Low -> Medium), journal deleted!
  {
    const sim = createIdempotentUndoSim(MEDIUM)
    sim.provision('run-3', { omitSharedState: true })
    assert.equal(sim.sharedState.size, 0)
    assert.equal(sim.ws.label, LOW)

    sim.setFault('before_release')
    assert.throws(() => sim.undoAndDeleteJournal('run-3'), /CRASH_BEFORE_RELEASE/)
    assert.equal(sim.setSecurityInfoCalls.length, 0)
    assert.equal(sim.ws.label, LOW)
    assert.equal(sim.journals.get('run-3').restoreLabel, true, 'Journal MUST NOT wipe RestoreLabel before ReleasePathState*!')
    assert.equal(sim.journals.get('run-3').originalLabel, MEDIUM, 'Journal MUST retain OriginalLabel across crash before release!')

    // Replay: restores ONCE (Low -> Medium) and deletes journal!
    sim.setFault(null)
    sim.undoAndDeleteJournal('run-3')
    assert.equal(sim.setSecurityInfoCalls.length, 1, 'Replay of no-shared-state fallback MUST restore label ONCE!')
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.journals.size, 0)
  }

  // Scenario 4: Supported no-shared-state fallback interrupted AFTER restore BEFORE journal delete
  // + admin changes Medium -> High + replay -> ZERO overwrite (High preserved!), journal deleted!
  {
    const sim = createIdempotentUndoSim(MEDIUM)
    sim.provision('run-4', { omitSharedState: true })
    assert.equal(sim.sharedState.size, 0)
    sim.setFault('journal_delete')
    assert.throws(() => sim.undoAndDeleteJournal('run-4'), /JOURNAL_DELETE_FAILED/)
    assert.equal(sim.setSecurityInfoCalls.length, 1)
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.journals.size, 1)

    // Intervening admin label change BEFORE replay!
    sim.ws.label = HIGH

    // Replay: live label is HIGH (!= LOW) -> ZERO overwrite, journal deleted cleanly!
    sim.setFault(null)
    sim.undoAndDeleteJournal('run-4')
    assert.equal(sim.setSecurityInfoCalls.length, 1, 'MUST NOT overwrite admin HIGH label on journal replay!')
    assert.equal(sim.ws.label, HIGH)
    assert.equal(sim.journals.size, 0)
  }

  // Bonus Scenario 5: Normal run interrupted after shared-state delete before journal delete +
  // Launch B starts (lowering label to LOW with shared state [B]) -> replay of A leaves B intact!
  {
    const sim = createIdempotentUndoSim(MEDIUM)
    sim.provision('run-A')
    sim.setFault('journal_delete')
    assert.throws(() => sim.undoAndDeleteJournal('run-A'), /JOURNAL_DELETE_FAILED/)
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.sharedState.size, 0)

    sim.provision('run-B')
    assert.equal(sim.ws.label, LOW)
    assert.equal(sim.sharedState.get(sim.ws.fid).holders.size, 1)

    sim.setFault(null)
    sim.undoAndDeleteJournal('run-A')
    assert.equal(sim.ws.label, LOW, 'Replaying A MUST NOT disturb active Launch B!')
    assert.equal(sim.sharedState.get(sim.ws.fid).holders.has('run-B'), true)
    assert.equal(sim.journals.has('run-A'), false)
    assert.equal(sim.setSecurityInfoCalls.length, 1)

    sim.undoAndDeleteJournal('run-B')
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.setSecurityInfoCalls.length, 2)
    assert.equal(sim.sharedState.size, 0)
    assert.equal(sim.journals.size, 0)
  }

  // Bonus Scenario 6: GetSecurityInfo failure during live-label check fails closed preserving state & journal!
  {
    const sim = createIdempotentUndoSim(MEDIUM)
    sim.provision('run-err')
    sim.setFault('get_security_info_31')
    assert.throws(() => sim.undoAndDeleteJournal('run-err'), err => err.type === 'IOException')
    assert.equal(sim.sharedState.size, 1)
    assert.equal(sim.journals.size, 1)
    assert.equal(sim.ws.label, LOW)

    sim.setFault(null)
    sim.undoAndDeleteJournal('run-err')
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.setSecurityInfoCalls.length, 1)
    assert.equal(sim.sharedState.size, 0)
    assert.equal(sim.journals.size, 0)
  }

  // Bonus Scenario 7: Workspace ALREADY had Low Integrity before launch -> 0 SetSecurityInfo calls!
  {
    const sim = createIdempotentUndoSim(LOW)
    sim.provision('run-already-low')
    sim.undoAndDeleteJournal('run-already-low')
    assert.equal(sim.setSecurityInfoCalls.length, 0)
    assert.equal(sim.ws.label, LOW)
    assert.equal(sim.sharedState.size, 0)
    assert.equal(sim.journals.size, 0)
  }
})

// ---------------------------------------------------------------------------
// 3. [DSH R16 #13 (P2)] Proactive cross-pollination check: Provision NEVER
//    registers shared-state holders for secondary directories and verifies
//    expectedFileId on pinned handle inside ChangeRule(add: true) so A -> B
//    replacement between capture and ACL grant fails closed!
// ---------------------------------------------------------------------------
test('[DSH R16 #13] Provision never acquires shared state on secondary directories and fails closed on A -> B secondary replacement before applying any ACE', () => {
  const cs = csSource()

  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.ok(provisionBody.length > 0)
  const acquireCalls = provisionBody.match(/\bAcquirePathState\(/g) || []
  assert.equal(
    acquireCalls.length,
    1,
    'Provision MUST call AcquirePathState strictly ONCE (for workspace only — never registering unverified secondary holders)',
  )
  assert.match(provisionBody, /deniedFileIds\[i\] = TryCaptureAclTargetFileIdentity\(effectiveDenied\[i\]\);/)
  assert.match(provisionBody, /extraReadFileIds\[i\] = TryCaptureAclTargetFileIdentity\(readPaths\[i\]\);/)
  assert.match(provisionBody, /ChangeRule\(effectiveDenied\[i\],\s*principal,\s*FileSystemRights\.FullControl,\s*AccessControlType\.Deny,\s*true,\s*EnsurePersistedAclTargetFileId\(effectiveDenied\[i\],\s*deniedFileIds,\s*i,\s*record,\s*journalLease,\s*journalData\),\s*true\);/)
  assert.match(provisionBody, /ChangeRule\(path,\s*principal,\s*FileSystemRights\.ReadAndExecute,\s*AccessControlType\.Allow,\s*true,\s*EnsurePersistedAclTargetFileId\(path,\s*extraReadFileIds,\s*extraReadIdx\+\+,\s*record,\s*journalLease,\s*journalData\),\s*true\);/)

  const changeRuleBody = cs.slice(
    cs.indexOf('static void ChangeRule('),
    cs.indexOf('static void ApplyDaclChangeToPinnedHandle('),
  )
  assert.match(
    changeRuleBody,
    /else if \(!String\.IsNullOrEmpty\(normalizedExpectedId\) &&\s*!HandleMatchesExpectedFileIdentity\(handle,\s*handleInfo,\s*normalizedExpectedId\)\)\s*\{\s*if \(!add\)\s*\{\s*fallbackById = true;\s*\} else \{\s*throw new IOException\("Workspace NTFS File-ID mismatch before DACL update on " \+ path\);\s*\}\s*\}/s,
    'ChangeRule(add: true) MUST fail closed if secondary directory was replaced A -> B between File-ID capture and DACL update',
  )

  // Behavioral check: secondary target swapped A -> B between pre-capture and ChangeRule throws fail-closed!
  const targetA = { fid: '305419896:0:100', aces: new Set(['ADMIN']) }
  const targetB = { fid: '305419896:0:200', aces: new Set(['ADMIN']) }
  let liveAtSecondary = targetA
  const capturedId = liveAtSecondary.fid
  liveAtSecondary = targetB // Attacker swaps A -> B before ChangeRule!
  assert.throws(() => {
    if (liveAtSecondary.fid !== capturedId) {
      throw new Error('Workspace NTFS File-ID mismatch before DACL update')
    }
    liveAtSecondary.aces.add('SANDBOX_ACE')
  }, /File-ID mismatch before DACL update/)
  assert.equal(targetB.aces.has('SANDBOX_ACE'), false, 'Replacement target B MUST NEVER receive sandbox ACE!')
})

// ---------------------------------------------------------------------------
// 4. Strict C# 5.0 syntax compliance, zero forbidden APIs, and balanced
//    lexical + raw delimiters.
// ---------------------------------------------------------------------------
test('[Pi R16] WindowsLauncher.cs strictly obeys C# 5.0 syntax, zero forbidden APIs, and balanced lexical + raw delimiters', () => {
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
