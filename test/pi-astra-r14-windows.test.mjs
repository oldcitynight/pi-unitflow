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
// 1. [Pi R14 #1 (P1)] Rolling NTFS upgrade must NOT split holder counts across
//    128-bit File-ID hash (FID128:...) vs preceding release's 64-bit NTFS
//    File-ID hash (FID:<vol32>:<hi>:<lo>). On confirmed "NTFS" volumes ONLY,
//    compute the legacy 64-bit NTFS File-ID hash from the SAME pinned handle
//    and coordinate/merge/retire it across AcquirePathState,
//    ReleasePathStateCore, SweepOrphanSharedStates, LoadSharedState, and
//    StateMatchesPathHash, while keeping ReFS strictly 128-bit ONLY!
// ---------------------------------------------------------------------------
test('[Pi R14 #1] Rolling NTFS upgrade coordinates 128-bit and legacy 64-bit NTFS File-ID hashes without splitting holders or recording Low as OriginalLabel, while keeping ReFS strictly 128-bit only', () => {
  const cs = csSource()

  // 1) Static verification of canonical NTFS 64-bit / ReFS 128-bit identity helpers,
  //    CaptureTransitionalNtfsFileIdentity128, FileIdentityMatchesPrimaryOrTransitional128,
  //    TryCaptureIdentitiesFromPinnedHandle, and 4-arg ResolveWorkspaceIdentity / TryResolveWorkspaceIdentity.
  const idHelperBlock = cs.slice(
    cs.indexOf('static string CaptureTransitionalNtfsFileIdentity128('),
    cs.indexOf('static string ComputeStateKeyFromIdentity('),
  )
  assert.ok(idHelperBlock.length > 0)
  assert.match(
    idHelperBlock,
    /static string CaptureTransitionalNtfsFileIdentity128\(IntPtr handle,\s*string label,\s*string fsName\)\s*\{[\s\S]*?if \(!String\.Equals\(fsName,\s*"NTFS",\s*StringComparison\.OrdinalIgnoreCase\)\)\s*\{\s*return "";\s*\}/s,
    'CaptureTransitionalNtfsFileIdentity128 MUST fail closed via GetVolumeFileSystemNameStrict and return "" ONLY when confirmed ReFS/non-NTFS',
  )
  assert.match(idHelperBlock, /static bool FileIdentityMatchesPrimaryOrTransitional128\(/)
  assert.match(idHelperBlock, /IsFileIdentity128\(normalizedTransitional128\)/)
  assert.match(idHelperBlock, /!IsFileIdentity128\(normalizedPrimary\)/)
  assert.match(idHelperBlock, /static bool TryCaptureIdentitiesFromPinnedHandle\(/)
  assert.match(idHelperBlock, /transitionalFileIdentity128 = CaptureTransitionalNtfsFileIdentity128\(handle,\s*workspacePath,\s*fsName\);/)

  // 2) StateMatchesPathHash recognizes canonical and transitional NTFS hashes on confirmed NTFS.
  const stateHashBody = cs.slice(
    cs.indexOf('static bool StateMatchesPathHash('),
    cs.indexOf('static void VerifyPreReadStateFile('),
  )
  assert.match(
    stateHashBody,
    /TryResolveWorkspaceIdentity\(state\.CanonicalPath,\s*out liveFileIdentity,\s*out liveExactPath,\s*out liveTransitionalFileIdentity128\)/,
  )
  assert.match(
    stateHashBody,
    /if \(!String\.IsNullOrEmpty\(liveTransitionalFileIdentity128\) &&\s*String\.Equals\(ComputeFileIdentityStateHash\(liveTransitionalFileIdentity128\),\s*pathHash,\s*StringComparison\.OrdinalIgnoreCase\)\)/s,
  )

  // 3) SerializedPathHashes generalizes canonical sorted multi-hash locking across canonical + transitional + legacy pathname hashes.
  const mutexBlock = cs.slice(
    cs.indexOf('static void SerializedPathHashes('),
    cs.indexOf('static SharedPathState AcquirePathState('),
  )
  assert.match(mutexBlock, /static void SerializedPathHashes\(string primaryHash,\s*string secondaryHash,\s*string tertiaryHash,\s*Action operation\)/)
  assert.match(mutexBlock, /unique\.Sort\(StringComparer\.Ordinal\);/)

  // 4) AcquirePathState, ReleasePathStateCore, and SweepOrphanSharedStates ALL include transitionalFid128Hash on NTFS!
  const acquireBody = cs.slice(
    cs.indexOf('static SharedPathState AcquirePathState('),
    cs.indexOf('static string ResolveLiveTargetPathForIdentity('),
  )
  assert.match(acquireBody, /string transitionalFid128Hash = \(!String\.IsNullOrEmpty\(transitionalFileIdentity128\)/)
  assert.match(acquireBody, /SerializedPathHashes\(pathHash,\s*checkTransitionalFid128 \? transitionalFid128Hash : null,\s*checkLegacy \? legacyHash : null,\s*delegate \{/)
  assert.match(acquireBody, /string transitionalFid128File = SharedStateFile\(peerDir,\s*transitionalFid128Hash\);/)
  assert.match(acquireBody, /consolidatedSecondaryFiles\.Add\(transitionalFid128File\);/)

  const releaseBody = cs.slice(
    cs.indexOf('static void ReleasePathStateCore('),
    cs.indexOf('static void SweepOrphanSharedStates('),
  )
  assert.match(releaseBody, /string transitionalFid128Hash = !String\.IsNullOrEmpty\(transitionalNtfsFileIdentity128\)/)
  assert.match(releaseBody, /SerializedPathHashes\(pathHash,\s*checkTransitionalFid128 \? transitionalFid128Hash : null,\s*checkLegacy \? legacyHash : null,\s*delegate \{/)
  assert.match(releaseBody, /string transitionalFid128File = SharedStateFile\(dirs\[i\],\s*transitionalFid128Hash\);/)

  const sweepBody = cs.slice(
    cs.indexOf('static void SweepOrphanSharedStates('),
    cs.indexOf('static Mutex OpenOrCreateMutex('),
  )
  assert.match(sweepBody, /string dualPartnerTransitionalFid128Hash = null;/)
  assert.match(sweepBody, /SerializedPathHashes\(fidHash,\s*transitionalFid128Hash,\s*legacyHash,\s*delegate \{/)
  assert.match(sweepBody, /string fid128File = SharedStateFile\(allDirs\[i\],\s*transitionalFid128Hash\);/)

  // 5) Deterministic rolling-upgrade behavioral simulator matching C# NTFS vs ReFS semantics.
  function createRollingUpgradeSim() {
    const dirs = new Map() // path -> { path, fsName, fid128, fid64, label }
    const states = new Map() // hash -> state
    const livePids = new Set()
    const restoreEvents = []
    const lockedOrders = []

    const computeHash = id => (id.startsWith('FID128:') ? sha256Hex(id) : sha256Hex('FID:' + id))

    function addDir(p, { fsName, fid128, fid64, label }) {
      const obj = { path: p, fsName, fid128, fid64, label }
      dirs.set(p, obj)
      return obj
    }

    function resolveIdentities(p) {
      const obj = dirs.get(p)
      assert.ok(obj)
      return {
        primary: obj.fid128,
        // Strictly confirmed "NTFS" ONLY; ALWAYS "" on ReFS!
        legacy64: obj.fsName === 'NTFS' ? obj.fid64 : '',
        exactPath: obj.path,
      }
    }

    function matchesPrimaryOrLegacy64(cand, primary, legacy64) {
      if (!cand) return false
      if (primary && cand === primary) return true
      if (legacy64 && !legacy64.startsWith('FID128:') && cand === legacy64) return true
      return false
    }

    function recordLockOrder(hashes) {
      const uniq = Array.from(new Set(hashes.filter(Boolean))).sort()
      lockedOrders.push(uniq)
      return uniq
    }

    // Preceding release writes/releases state strictly under 64-bit NTFS hash FID:<vol32>:<hi>:<lo>.
    function legacyReleaseAcquire(p, pid, id, setLabel) {
      const obj = dirs.get(p)
      assert.equal(obj.fsName, 'NTFS')
      const key = computeHash(obj.fid64)
      livePids.add(pid)
      const origLabel = obj.label
      states.set(key, {
        canonicalPath: obj.path,
        fileIdentity: obj.fid64,
        originalLabelSddl: origLabel,
        appliedLowLabel: setLabel,
        holders: [{ pid, id, identityVersion: 0 }],
      })
      if (setLabel) obj.label = LOW
      return key
    }

    function legacyReleaseOldBinary(p, id) {
      const obj = dirs.get(p)
      assert.equal(obj.fsName, 'NTFS')
      const key = computeHash(obj.fid64)
      const rec = states.get(key)
      assert.ok(rec, 'Old 64-bit-only binary MUST find its 64-bit NTFS state record intact on exit!')
      assert.equal(rec.fileIdentity, obj.fid64)
      const kept = rec.holders.filter(h => h.id !== id && livePids.has(h.pid))
      if (kept.length === 0) {
        if (rec.appliedLowLabel) {
          obj.label = rec.originalLabelSddl
          restoreEvents.push({ path: p, label: rec.originalLabelSddl })
        }
        states.delete(key)
      } else {
        states.set(key, { ...rec, holders: kept })
      }
    }

    function mergeHolders(target, incoming) {
      for (const h of incoming) {
        const existing = target.find(e => e.pid === h.pid && e.id === h.id)
        if (existing) {
          if ((h.identityVersion || 0) > (existing.identityVersion || 0)) {
            existing.identityVersion = h.identityVersion
          }
        } else {
          target.push({ pid: h.pid, id: h.id, identityVersion: h.identityVersion || 0 })
        }
      }
    }

    function acquireNew(p, pid, id, setLabel) {
      const { primary, legacy64, exactPath } = resolveIdentities(p)
      const pathHash = computeHash(primary)
      const legacyFid64Hash = legacy64 ? computeHash(legacy64) : ''
      const legacyPathHash = sha256Hex(exactPath.toUpperCase())
      recordLockOrder([pathHash, legacyFid64Hash, legacyPathHash])

      livePids.add(pid)
      let hadAnyState = false
      let anyAppliedLowLabel = false
      let effectiveOriginalLabel = ''
      let persistedLabelFid = ''
      const holders = []
      const retired = []

      const mergeRecord = (rec, key, isSecondary) => {
        if (!rec) return
        const kept = rec.holders.filter(h => h.id !== id && livePids.has(h.pid))
        const verified = matchesPrimaryOrLegacy64(rec.fileIdentity, primary, legacy64)
        if (verified && (kept.length > 0 || rec.appliedLowLabel)) {
          hadAnyState = true
          if (rec.appliedLowLabel) {
            if (!anyAppliedLowLabel) {
              anyAppliedLowLabel = true
              effectiveOriginalLabel = rec.originalLabelSddl
              persistedLabelFid = primary
            } else if (persistedLabelFid === primary && effectiveOriginalLabel === LOW && rec.originalLabelSddl !== LOW) {
              effectiveOriginalLabel = rec.originalLabelSddl
            }
          }
          mergeHolders(holders, kept)
        } else if (kept.length > 0) {
          mergeHolders(holders, kept)
        }
        if (isSecondary) retired.push(key)
      }

      mergeRecord(states.get(pathHash), pathHash, false)
      if (legacyFid64Hash) mergeRecord(states.get(legacyFid64Hash), legacyFid64Hash, true)
      if (legacyPathHash && states.has(legacyPathHash)) mergeRecord(states.get(legacyPathHash), legacyPathHash, true)

      const obj = dirs.get(p)
      let originalLabelSddl = anyAppliedLowLabel ? effectiveOriginalLabel : ''
      let appliedLowLabel = anyAppliedLowLabel
      if (!hadAnyState) {
        originalLabelSddl = obj.label
        appliedLowLabel = false
      } else if (setLabel && !appliedLowLabel) {
        originalLabelSddl = obj.label
      }
      holders.push({ pid, id, identityVersion: 2 })
      if (setLabel) {
        appliedLowLabel = true
        obj.label = LOW
      }
      const hasLiveLegacy = holders.some(h => (h.identityVersion || 0) < 2)
      const hasLiveNew = holders.some(h => (h.identityVersion || 0) >= 2)
      let keepLegacy64 = false
      if (legacyFid64Hash && hasLiveLegacy && hasLiveNew) {
        states.set(legacyFid64Hash, {
          canonicalPath: exactPath,
          fileIdentity: legacy64,
          originalLabelSddl,
          appliedLowLabel,
          holders: holders.map(h => ({ pid: h.pid, id: h.id })),
        })
        keepLegacy64 = true
      }
      states.set(pathHash, {
        canonicalPath: exactPath,
        fileIdentity: primary,
        originalLabelSddl,
        appliedLowLabel,
        holders,
      })
      for (const k of retired) {
        if (keepLegacy64 && k === legacyFid64Hash) continue
        states.delete(k)
      }
      return { pathHash, legacyFid64Hash }
    }

    function releaseNew(p, id, expectedFid) {
      const { primary, legacy64, exactPath } = resolveIdentities(p)
      const pathHash = computeHash(primary)
      const legacyFid64Hash = legacy64 ? computeHash(legacy64) : ''
      const legacyPathHash = sha256Hex(exactPath.toUpperCase())
      recordLockOrder([pathHash, legacyFid64Hash, legacyPathHash])

      const loaded = []
      const combinedHolders = []
      let anyAppliedLowLabel = false
      let effectiveOriginalLabel = ''
      let labelRestoreFid = ''

      for (const key of [pathHash, legacyFid64Hash, legacyPathHash].filter(Boolean)) {
        const rec = states.get(key)
        if (!rec) continue
        if (!matchesPrimaryOrLegacy64(rec.fileIdentity, primary, legacy64)) continue
        const kept = rec.holders.filter(h => h.id !== id && livePids.has(h.pid))
        mergeHolders(combinedHolders, kept)
        if (rec.appliedLowLabel && matchesPrimaryOrLegacy64(rec.fileIdentity, primary, legacy64)) {
          if (!anyAppliedLowLabel) {
            anyAppliedLowLabel = true
            effectiveOriginalLabel = rec.originalLabelSddl
            labelRestoreFid = primary
          }
        }
        loaded.push(key)
      }

      if (combinedHolders.length === 0) {
        if (anyAppliedLowLabel && labelRestoreFid === primary) {
          const obj = dirs.get(p)
          obj.label = effectiveOriginalLabel
          restoreEvents.push({ path: p, label: effectiveOriginalLabel })
        }
        for (const k of loaded) states.delete(k)
        return
      }
      const hasLiveLegacy = combinedHolders.some(h => (h.identityVersion || 0) < 2)
      const hasLiveNew = combinedHolders.some(h => (h.identityVersion || 0) >= 2)
      if (legacyFid64Hash && hasLiveLegacy && !hasLiveNew) {
        states.set(legacyFid64Hash, {
          canonicalPath: exactPath,
          fileIdentity: legacy64,
          originalLabelSddl: anyAppliedLowLabel ? effectiveOriginalLabel : null,
          appliedLowLabel: anyAppliedLowLabel,
          holders: combinedHolders.map(h => ({ pid: h.pid, id: h.id })),
        })
        for (const k of loaded) if (k !== legacyFid64Hash) states.delete(k)
        return
      }
      const keepKeys = new Set([pathHash])
      if (legacyFid64Hash && hasLiveLegacy && hasLiveNew) {
        states.set(legacyFid64Hash, {
          canonicalPath: exactPath,
          fileIdentity: legacy64,
          originalLabelSddl: anyAppliedLowLabel ? effectiveOriginalLabel : null,
          appliedLowLabel: anyAppliedLowLabel,
          holders: combinedHolders.map(h => ({ pid: h.pid, id: h.id })),
        })
        keepKeys.add(legacyFid64Hash)
      }
      states.set(pathHash, {
        canonicalPath: exactPath,
        fileIdentity: primary,
        originalLabelSddl: anyAppliedLowLabel ? effectiveOriginalLabel : null,
        appliedLowLabel: anyAppliedLowLabel,
        holders: combinedHolders,
      })
      for (const k of loaded) {
        if (!keepKeys.has(k)) states.delete(k)
      }
    }

    function sweepOrphans() {
      for (const [key, rec] of Array.from(states.entries())) {
        if (!states.has(key)) continue
        const { primary, legacy64, exactPath } = resolveIdentities(rec.canonicalPath)
        const fidHash = computeHash(primary)
        const legacyFid64Hash = legacy64 ? computeHash(legacy64) : ''
        const legacyPathHash = sha256Hex(exactPath.toUpperCase())
        const keys = [fidHash, legacyFid64Hash, legacyPathHash].filter(Boolean)
        recordLockOrder(keys)

        const matched = []
        const combinedHolders = []
        let anyApplied = false
        let effOrig = ''
        for (const k of keys) {
          const r = states.get(k)
          if (!r || !matchesPrimaryOrLegacy64(r.fileIdentity, primary, legacy64)) continue
          mergeHolders(combinedHolders, r.holders.filter(h => livePids.has(h.pid)))
          if (r.appliedLowLabel && !anyApplied) {
            anyApplied = true
            effOrig = r.originalLabelSddl
          }
          matched.push(k)
        }
        if (matched.length === 0) continue
        if (combinedHolders.length === 0) {
          if (anyApplied) {
            dirs.get(exactPath).label = effOrig
            restoreEvents.push({ path: exactPath, label: effOrig })
          }
          for (const k of matched) states.delete(k)
        } else {
          const hasLiveLegacy = combinedHolders.some(h => (h.identityVersion || 0) < 2)
          const hasLiveNew = combinedHolders.some(h => (h.identityVersion || 0) >= 2)
          if (legacyFid64Hash && hasLiveLegacy && !hasLiveNew) {
            states.set(legacyFid64Hash, {
              canonicalPath: exactPath,
              fileIdentity: legacy64,
              originalLabelSddl: anyApplied ? effOrig : null,
              appliedLowLabel: anyApplied,
              holders: combinedHolders.map(h => ({ pid: h.pid, id: h.id })),
            })
            for (const k of matched) if (k !== legacyFid64Hash) states.delete(k)
          } else {
            const keepKeys = new Set([fidHash])
            if (legacyFid64Hash && hasLiveLegacy && hasLiveNew) {
              states.set(legacyFid64Hash, {
                canonicalPath: exactPath,
                fileIdentity: legacy64,
                originalLabelSddl: anyApplied ? effOrig : null,
                appliedLowLabel: anyApplied,
                holders: combinedHolders.map(h => ({ pid: h.pid, id: h.id })),
              })
              keepKeys.add(legacyFid64Hash)
            }
            states.set(fidHash, {
              canonicalPath: exactPath,
              fileIdentity: primary,
              originalLabelSddl: anyApplied ? effOrig : null,
              appliedLowLabel: anyApplied,
              holders: combinedHolders,
            })
            for (const k of matched) if (!keepKeys.has(k)) states.delete(k)
          }
        }
      }
    }

    return { dirs, states, livePids, restoreEvents, lockedOrders, addDir, legacyReleaseAcquire, legacyReleaseOldBinary, acquireNew, releaseNew, sweepOrphans, computeHash }
  }

  // Case 1a (updated for R15 #4 mixed-binary dual-key sync): Pre-upgrade 64-bit NTFS holder A is active
  // (label lowered to LOW); upgraded 128-bit B acquires -> dual-writes BOTH 128-bit and 64-bit records;
  // when B exits first, sole ownership returns cleanly to A's 64-bit record and 128-bit is deleted;
  // when A exits via its own old 64-bit-only binary, MEDIUM is restored ONCE with ZERO stale records!
  {
    const sim = createRollingUpgradeSim()
    const ws = sim.addDir('C:\\Data\\Work', {
      fsName: 'NTFS',
      fid128: 'FID128:0000000012345678:01000000000000000000000000000000',
      fid64: '305419896:0:1',
      label: MEDIUM,
    })
    const key64 = sim.legacyReleaseAcquire('C:\\Data\\Work', 1001, 'UnitFlow.oldA', true)
    assert.equal(ws.label, LOW)
    assert.equal(sim.states.has(key64), true)

    const { pathHash: key128 } = sim.acquireNew('C:\\Data\\Work', 1002, 'UnitFlow.newB', true)
    assert.equal(sim.states.has(key128), true, 'Unified state MUST be written under 128-bit FID128 hash')
    assert.equal(sim.states.has(key64), true, 'Legacy 64-bit NTFS state file MUST remain synced while legacy holder A is alive')
    const merged = sim.states.get(key128)
    assert.equal(merged.originalLabelSddl, MEDIUM, 'MUST preserve true pre-mutation MEDIUM label rather than already-lowered LOW!')
    assert.equal(merged.holders.length, 2, 'Both pre-upgrade holder A and upgraded holder B MUST be tracked together')

    // Holder B exits while pre-upgrade holder A is STILL alive -> hand clean sole ownership back to 64-bit record!
    sim.livePids.delete(1002)
    sim.releaseNew('C:\\Data\\Work', 'UnitFlow.newB', ws.fid128)
    assert.equal(ws.label, LOW, 'MUST keep LOW integrity while pre-upgrade holder A is still active')
    assert.equal(sim.restoreEvents.length, 0)
    assert.equal(sim.states.has(key128), false, 'Primary 128-bit record MUST be deleted when only legacy holders remain')
    assert.equal(sim.states.has(key64), true, 'Legacy 64-bit record MUST remain with surviving legacy holder A')
    assert.equal(sim.states.get(key64).holders.length, 1)

    // Pre-upgrade holder A exits via its OWN old 64-bit-only binary -> restores MEDIUM ONCE and removes state!
    sim.livePids.delete(1001)
    sim.legacyReleaseOldBinary('C:\\Data\\Work', 'UnitFlow.oldA')
    assert.equal(ws.label, MEDIUM)
    assert.equal(sim.restoreEvents.length, 1)
    assert.equal(sim.states.size, 0)
  }

  // Case 1b: Dead 128-bit state swept while live 64-bit NTFS holder A is still active -> preserves A's 64-bit record and deletes dead 128-bit record without early restore!
  {
    const sim = createRollingUpgradeSim()
    const ws = sim.addDir('C:\\Data\\SweepNtfs', {
      fsName: 'NTFS',
      fid128: 'FID128:0000000012345678:02000000000000000000000000000000',
      fid64: '305419896:0:2',
      label: HIGH,
    })
    const key64 = sim.legacyReleaseAcquire('C:\\Data\\SweepNtfs', 2001, 'UnitFlow.oldA', true)
    const key128 = sim.computeHash(ws.fid128)
    // Simulate a dead 128-bit record alongside the live 64-bit record:
    sim.states.set(key128, {
      canonicalPath: ws.path,
      fileIdentity: ws.fid128,
      originalLabelSddl: LOW,
      appliedLowLabel: true,
      holders: [{ pid: 9999, id: 'UnitFlow.deadB', identityVersion: 2 }],
    })
    sim.sweepOrphans()
    assert.equal(ws.label, LOW, 'SweepOrphanSharedStates MUST NOT restore label while live 64-bit NTFS holder exists')
    assert.equal(sim.states.has(key128), false, 'Dead 128-bit record MUST be deleted when only legacy 64-bit holder A survives')
    assert.equal(sim.states.has(key64), true, 'Legacy 64-bit file MUST be preserved for live legacy holder A')
    assert.equal(sim.states.get(key64).holders.length, 1)
    assert.equal(sim.states.get(key64).holders[0].pid, 2001)
  }

  // Case 1c: ReFS volume strictly NEVER derives or looks up a 64-bit hash!
  {
    const sim = createRollingUpgradeSim()
    const refsA = sim.addDir('R:\\RefsA', {
      fsName: 'ReFS',
      fid128: 'FID128:aaaa000011223344:01020304050607080000000000000001',
      fid64: '287454020:134678021:67305985', // colliding 64-bit low index!
      label: MEDIUM,
    })
    const refsB = sim.addDir('R:\\RefsB', {
      fsName: 'ReFS',
      fid128: 'FID128:aaaa000011223344:01020304050607080000000000000002',
      fid64: '287454020:134678021:67305985', // identical 64-bit low index!
      label: HIGH,
    })
    const { pathHash: hashA, legacyFid64Hash: leg64A } = sim.acquireNew('R:\\RefsA', 3001, 'UnitFlow.refsA', true)
    const { pathHash: hashB, legacyFid64Hash: leg64B } = sim.acquireNew('R:\\RefsB', 3002, 'UnitFlow.refsB', true)
    assert.equal(leg64A, '', 'ReFS MUST NEVER derive a 64-bit File-ID hash')
    assert.equal(leg64B, '', 'ReFS MUST NEVER derive a 64-bit File-ID hash')
    assert.notEqual(hashA, hashB)
    assert.equal(sim.states.get(hashA).holders.length, 1)
    assert.equal(sim.states.get(hashB).holders.length, 1)
    assert.equal(sim.states.get(hashA).originalLabelSddl, MEDIUM)
    assert.equal(sim.states.get(hashB).originalLabelSddl, HIGH)
    assert.equal(refsA.label, LOW)
    assert.equal(refsB.label, LOW)
  }
})

// ---------------------------------------------------------------------------
// 2. [Pi R14 #3 (P2)] Secondary target absent at pre-capture must NEVER
//    receive an ACE without a verified File-ID already durably persisted in
//    the .acl journal!
// ---------------------------------------------------------------------------
test('[Pi R14 #3] Secondary targets absent at pre-capture never receive an ACE without durably persisting their verified File-ID in the .acl journal first', () => {
  const cs = csSource()

  // 1) ChangeRule hard invariant: add == true with empty expectedFileIdentity NEVER calls ApplyDaclChangeToPinnedHandle!
  const changeRuleBody = cs.slice(
    cs.indexOf('static void ChangeRule('),
    cs.indexOf('static void ApplyDaclChangeToPinnedHandle('),
  )
  assert.ok(changeRuleBody.length > 0)
  assert.match(
    changeRuleBody,
    /if \(add && String\.IsNullOrEmpty\(normalizedExpectedId\)\)\s*\{[\s\S]*?if \(probeErr == 2 \|\| probeErr == 3\) return;[\s\S]*?CloseHandle\(probeHandle\);\s*throw new IOException\("Refusing to apply sandbox ACE without a persisted File-ID on " \+ path\);\s*\}/s,
    'ChangeRule(add: true) MUST refuse to apply an ACE whenever expectedFileIdentity is empty unless Win32 2/3 confirms absence',
  )

  // 2) Provision uses EnsurePersistedAclTargetFileId + PersistAclJournalWithLease (Flush(true) + MoveFileExW) BEFORE ChangeRule!
  const journalHelperBlock = cs.slice(
    cs.indexOf('static string EnsurePersistedAclTargetFileId('),
    cs.indexOf('static AclJournalData ReadAclJournal('),
  )
  assert.match(journalHelperBlock, /string lateId = TryCaptureAclTargetFileIdentity\(targetPath\);/)
  assert.match(journalHelperBlock, /fileIds\[index\] = lateId;\s*PersistAclJournalWithLease\(recordPath,\s*journalLease,\s*journalData\);/s)
  assert.match(journalHelperBlock, /MoveFileExW\(pending,\s*recordPath,\s*MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH\)/)

  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.match(provisionBody, /EnsurePersistedAclTargetFileId\(effectiveDenied\[i\],\s*deniedFileIds,\s*i,\s*record,\s*journalLease,\s*journalData\)/)
  assert.match(provisionBody, /EnsurePersistedAclTargetFileId\(path,\s*extraReadFileIds,\s*extraReadIdx\+\+,\s*record,\s*journalLease,\s*journalData\)/)

  // 3) Deterministic behavioral simulation reproducing late-appearing denied & extra-read targets!
  function createLateTargetSim() {
    const byPath = new Map()
    const byFid = new Map()
    let persistedJournal = null
    let persistFail = false
    const events = []

    function createTarget(p, fid) {
      const obj = { path: p, fid, aces: new Set(['ADMIN:FullControl']) }
      byPath.set(p, obj)
      byFid.set(fid, obj)
      return obj
    }

    function renameTarget(oldPath, newPath) {
      const obj = byPath.get(oldPath)
      byPath.delete(oldPath)
      obj.path = newPath
      byPath.set(newPath, obj)
    }

    function persistJournal(snapshot) {
      if (persistFail) throw new Error('JOURNAL_PERSIST_IO_ERROR')
      persistedJournal = JSON.parse(JSON.stringify(snapshot))
      events.push({ op: 'persistJournal', deniedFileIds: [...snapshot.deniedFileIds], extraReadFileIds: [...snapshot.extraReadFileIds] })
    }

    function changeRule(targetPath, aceTag, add, expectedFid) {
      if (add && !expectedFid) {
        if (!byPath.has(targetPath)) return // Confirmed absent (Win32 2/3)
        throw new Error('Refusing to apply sandbox ACE without a persisted File-ID on ' + targetPath)
      }
      if (add) {
        const obj = byPath.get(targetPath)
        if (!obj) throw new Error('TARGET_MISSING_ON_ADD')
        if (obj.fid !== expectedFid) throw new Error('FILE_ID_MISMATCH_ON_ADD')
        // Verify invariant: persistedJournal ALREADY contains expectedFid!
        assert.ok(
          persistedJournal.workspaceFileId === expectedFid ||
            persistedJournal.deniedFileIds.includes(expectedFid) ||
            persistedJournal.extraReadFileIds.includes(expectedFid),
          'INVARIANT VIOLATED: ACE applied before File-ID was durably persisted in .acl journal!',
        )
        obj.aces.add(aceTag)
        events.push({ op: 'applyAce', targetPath, expectedFid })
      } else {
        let obj = byPath.get(targetPath)
        if (!obj || (expectedFid && obj.fid !== expectedFid)) {
          obj = expectedFid ? byFid.get(expectedFid) : null
        }
        if (obj) obj.aces.delete(aceTag)
      }
    }

    function ensurePersisted(targetPath, ids, idx, draft) {
      if (!ids[idx]) {
        const obj = byPath.get(targetPath)
        if (obj) {
          ids[idx] = obj.fid
          persistJournal(draft)
        }
      }
      return ids[idx]
    }

    function provision({ wsPath, deniedPaths, extraReadPaths, beforeChangeRuleHook }) {
      const wsFid = byPath.get(wsPath).fid
      const deniedFileIds = deniedPaths.map(p => (byPath.has(p) ? byPath.get(p).fid : ''))
      const extraReadFileIds = extraReadPaths.map(p => (byPath.has(p) ? byPath.get(p).fid : ''))
      const draft = { wsPath, workspaceFileId: wsFid, deniedPaths, deniedFileIds, extraReadPaths, extraReadFileIds }
      persistJournal(draft)

      if (beforeChangeRuleHook) beforeChangeRuleHook()

      for (let i = 0; i < deniedPaths.length; ++i) {
        const fid = ensurePersisted(deniedPaths[i], deniedFileIds, i, draft)
        changeRule(deniedPaths[i], 'DENY:run1', true, fid)
      }
      for (let i = 0; i < extraReadPaths.length; ++i) {
        const fid = ensurePersisted(extraReadPaths[i], extraReadFileIds, i, draft)
        changeRule(extraReadPaths[i], 'READ:run1', true, fid)
      }
      changeRule(wsPath, 'ALLOW:run1', true, wsFid)
    }

    function undo() {
      for (let i = 0; i < persistedJournal.deniedPaths.length; ++i) {
        changeRule(persistedJournal.deniedPaths[i], 'DENY:run1', false, persistedJournal.deniedFileIds[i])
      }
      for (let i = 0; i < persistedJournal.extraReadPaths.length; ++i) {
        changeRule(persistedJournal.extraReadPaths[i], 'READ:run1', false, persistedJournal.extraReadFileIds[i])
      }
      changeRule(persistedJournal.wsPath, 'ALLOW:run1', false, persistedJournal.workspaceFileId)
    }

    return { byPath, byFid, events, createTarget, renameTarget, setPersistFail(v) { persistFail = v }, provision, undo, changeRule, getJournal: () => persistedJournal }
  }

  // Case 2a: Target absent at pre-capture AND still absent at ChangeRule -> skipped cleanly.
  {
    const sim = createLateTargetSim()
    const ws = sim.createTarget('C:\\Work', 'FID128:0000000011112222:00000000000000010000000000000001')
    sim.provision({ wsPath: 'C:\\Work', deniedPaths: ['C:\\Work\\AbsentSecret'], extraReadPaths: ['C:\\AbsentExtra'] })
    assert.equal(ws.aces.has('ALLOW:run1'), true)
    assert.deepEqual(sim.getJournal().deniedFileIds, [''])
    assert.deepEqual(sim.getJournal().extraReadFileIds, [''])
  }

  // Case 2b: Denied & extra-read targets absent at pre-capture APPEAR before ChangeRule -> persisted FIRST, then ACE applied, then rename cleans up with ZERO stranded ACEs!
  {
    const sim = createLateTargetSim()
    sim.createTarget('C:\\Work', 'FID128:0000000011112222:00000000000000010000000000000001')
    let lateDenied = null
    let lateExtra = null
    sim.provision({
      wsPath: 'C:\\Work',
      deniedPaths: ['C:\\Work\\LateSecret'],
      extraReadPaths: ['C:\\LateExtra'],
      beforeChangeRuleHook: () => {
        lateDenied = sim.createTarget('C:\\Work\\LateSecret', 'FID128:0000000011112222:00000000000000020000000000000002')
        lateExtra = sim.createTarget('C:\\LateExtra', 'FID128:0000000011112222:00000000000000030000000000000003')
      },
    })
    assert.equal(lateDenied.aces.has('DENY:run1'), true)
    assert.equal(lateExtra.aces.has('READ:run1'), true)
    assert.deepEqual(sim.getJournal().deniedFileIds, [lateDenied.fid])
    assert.deepEqual(sim.getJournal().extraReadFileIds, [lateExtra.fid])

    // Rename both late-appearing targets before Undo!
    sim.renameTarget('C:\\Work\\LateSecret', 'C:\\Work\\MovedSecret')
    sim.renameTarget('C:\\LateExtra', 'C:\\MovedExtra')
    sim.undo()
    assert.equal(lateDenied.aces.has('DENY:run1'), false, 'Moved late-appearing denied target MUST have DENY ACE removed via persisted File-ID')
    assert.equal(lateExtra.aces.has('READ:run1'), false, 'Moved late-appearing extra-read target MUST have READ ACE removed via persisted File-ID')
  }

  // Case 2c: Journal persist fails when late target appears -> MUST fail closed BEFORE applying ACE!
  {
    const sim = createLateTargetSim()
    sim.createTarget('C:\\Work', 'FID128:0000000011112222:00000000000000010000000000000001')
    let lateDenied = null
    assert.throws(() => {
      sim.provision({
        wsPath: 'C:\\Work',
        deniedPaths: ['C:\\Work\\LateSecret'],
        extraReadPaths: [],
        beforeChangeRuleHook: () => {
          lateDenied = sim.createTarget('C:\\Work\\LateSecret', 'FID128:0000000011112222:00000000000000090000000000000009')
          sim.setPersistFail(true)
        },
      })
    }, /JOURNAL_PERSIST_IO_ERROR/)
    assert.equal(lateDenied.aces.has('DENY:run1'), false, 'NO ACE may be applied if persisting the late File-ID to .acl failed')
  }

  // Case 2d: Direct ChangeRule(add: true, "") when target exists -> MUST fail closed!
  {
    const sim = createLateTargetSim()
    const sneaky = sim.createTarget('C:\\Work\\RacedSecret', 'FID128:0000000011112222:000000000000000a000000000000000a')
    assert.throws(
      () => sim.changeRule('C:\\Work\\RacedSecret', 'DENY:run1', true, ''),
      /Refusing to apply sandbox ACE without a persisted File-ID/,
    )
    assert.equal(sneaky.aces.has('DENY:run1'), false)
  }
})

// ---------------------------------------------------------------------------
// 3. [Pi R14 #4 (P2)] Retrying secondary cleanup must NEVER restore a
//    workspace mandatory label twice!
//    - UndoCore removes secondary ACEs + workspace ACE + AppContainer profile
//      FIRST and throws BEFORE ReleasePathState* on ANY failure (no finally
//      unconditionally releasing workspace state!).
//    - ReleasePathState* runs LAST, immediately before File.Delete(journal).
//    - Defense-in-depth: if File.Delete(journal) fails AFTER ReleasePathState*
//      succeeded, TryMarkAclJournalWorkspaceReleased persists
//      WorkspaceLabelReleased = true atomically so retry skips ReleasePathState!
// ---------------------------------------------------------------------------
test('[Pi R14 #4] Retrying failed secondary cleanup or failed journal deletion never restores a workspace mandatory label twice', () => {
  const cs = csSource()

  const undoBlock = cs.slice(
    cs.indexOf('static void Undo('),
    cs.indexOf('static void SweepStaleJournals('),
  )
  assert.ok(undoBlock.length > 0)
  // No unconditional finally block calling ReleasePathState!
  assert.doesNotMatch(undoBlock, /\bfinally\b/, 'UndoCore MUST NOT release workspace state unconditionally inside a finally block')

  const deniedCleanupIdx = undoBlock.indexOf('ChangeRule(deniedPaths[i]')
  const extraCleanupIdx = undoBlock.indexOf('ChangeRule(extraReadPaths[i]')
  const wsCleanupIdx = undoBlock.indexOf('ChangeRule(workspace, sid')
  const failThrowIdx = undoBlock.indexOf('if (failure != null) throw failure;')
  const releaseCallIdx = undoBlock.indexOf('ReleasePathStateForIdentity(')
  assert.ok(
    deniedCleanupIdx > 0 &&
      extraCleanupIdx > deniedCleanupIdx &&
      wsCleanupIdx > extraCleanupIdx &&
      failThrowIdx > wsCleanupIdx &&
      releaseCallIdx > failThrowIdx,
    'UndoCore MUST complete denied/extraRead/workspace cleanup and throw on failure BEFORE calling ReleasePathStateForIdentity',
  )
  const applyLabelBlock = cs.slice(
    cs.indexOf('static void ApplyMandatoryLabelToPinnedHandle('),
    cs.indexOf('static readonly string VolumeGuidPathPrefix'),
  )
  assert.match(
    applyLabelBlock,
    /string liveLabelSddl = ReadMandatoryLabelSddlFromPinnedHandle\(handle\);\s*if \(!IsLauncherAppliedLowIntegrityLabelSddl\(liveLabelSddl\)\)\s*\{\s*return;\s*\}/s,
    'ApplyMandatoryLabelToPinnedHandle MUST verify live pinned-handle label is still Low Integrity before restoring',
  )
  assert.match(undoBlock, /if \(alreadyReleasedWorkspace\)\s*\{\s*restoreLabel = false;\s*originalLabel = "";\s*\}/s)

  // Behavioral simulation covering ALL double-restore hazards!
  function createUndoRetrySim() {
    const ws = { path: 'C:\\Work', fid: 'FID128:0000000012345678:01000000000000000000000000000001', label: MEDIUM, aces: new Set() }
    const sec = { path: 'C:\\Extra', fid: 'FID128:0000000012345678:02000000000000000000000000000002', aces: new Set(), failCleanup: false }
    const sharedState = new Map() // fid -> { originalLabel, appliedLowLabel, holders: Set<id> }
    const journals = new Map() // id -> { id, wsFid, secFid, restoreLabel, originalLabel, workspaceLabelReleased }
    let failJournalDelete = false
    const restoreCalls = []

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
        wsFid: ws.fid,
        secFid: sec.fid,
        restoreLabel: true,
        originalLabel: st.originalLabel,
        workspaceLabelReleased: false,
      })
    }

    function releaseState(id, restoreLabel, originalLabel) {
      const st = sharedState.get(ws.fid)
      if (!st) {
        if (restoreLabel) {
          ws.label = originalLabel
          restoreCalls.push({ id, label: originalLabel, via: 'journal-fallback' })
        }
        return
      }
      st.holders.delete(id)
      if (st.holders.size === 0) {
        if (st.appliedLowLabel) {
          ws.label = st.originalLabel
          restoreCalls.push({ id, label: st.originalLabel, via: 'shared-state' })
        }
        sharedState.delete(ws.fid)
      }
    }

    function undoAndDelete(id) {
      const j = journals.get(id)
      assert.ok(j)
      let failure = null
      try {
        if (sec.failCleanup) throw new Error('SECONDARY_CLEANUP_FAILED')
        sec.aces.delete(id)
      } catch (e) { failure = e }
      try { ws.aces.delete(id) } catch (e) { if (!failure) failure = e }
      if (failure) throw failure // NEVER release workspace state when secondary cleanup failed!

      if (!j.workspaceLabelReleased) {
        releaseState(id, j.restoreLabel, j.originalLabel)
      }
      if (failJournalDelete) {
        // Defense-in-depth: persist workspaceLabelReleased = true before rethrowing!
        j.workspaceLabelReleased = true
        j.restoreLabel = false
        j.originalLabel = ''
        throw new Error('JOURNAL_DELETE_FAILED')
      }
      journals.delete(id)
    }

    return { ws, sec, sharedState, journals, restoreCalls, setFailJournalDelete(v) { failJournalDelete = v }, provision, undoAndDelete }
  }

  // Case 3a: Secondary cleanup fails on attempt #1 -> holder stays registered, NO restore yet; retry succeeds -> restores EXACTLY ONCE!
  {
    const sim = createUndoRetrySim()
    sim.provision('run1')
    assert.equal(sim.ws.label, LOW)
    sim.sec.failCleanup = true

    assert.throws(() => sim.undoAndDelete('run1'), /SECONDARY_CLEANUP_FAILED/)
    assert.equal(sim.restoreCalls.length, 0, 'MUST NOT restore workspace label when secondary cleanup fails')
    assert.equal(sim.sharedState.has(sim.ws.fid), true, 'Workspace holder MUST stay registered in shared state until retry succeeds')
    assert.equal(sim.journals.has('run1'), true)

    // Retry succeeds:
    sim.sec.failCleanup = false
    sim.undoAndDelete('run1')
    assert.equal(sim.restoreCalls.length, 1, 'Workspace label MUST be restored EXACTLY ONCE')
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.sharedState.has(sim.ws.fid), false)
    assert.equal(sim.journals.has('run1'), false)
  }

  // Case 3b: ReleasePathState succeeds (restores MEDIUM), then journal delete fails, admin changes label to HIGH -> retry MUST NOT overwrite HIGH back to MEDIUM!
  {
    const sim = createUndoRetrySim()
    sim.provision('run2')
    sim.setFailJournalDelete(true)

    assert.throws(() => sim.undoAndDelete('run2'), /JOURNAL_DELETE_FAILED/)
    assert.equal(sim.restoreCalls.length, 1)
    assert.equal(sim.ws.label, MEDIUM)
    assert.equal(sim.journals.has('run2'), true)
    assert.equal(sim.journals.get('run2').workspaceLabelReleased, true)

    // Admin legitimately upgrades workspace label to HIGH before stale-journal retry!
    sim.ws.label = HIGH

    // Retry deletes surviving journal WITHOUT touching workspace label!
    sim.setFailJournalDelete(false)
    sim.undoAndDelete('run2')
    assert.equal(sim.restoreCalls.length, 1, 'Retry MUST NEVER restore workspace mandatory label a second time!')
    assert.equal(sim.ws.label, HIGH, 'Legitimate admin label change (HIGH) MUST be preserved!')
    assert.equal(sim.journals.has('run2'), false)
  }

  // Case 3c: Two concurrent holders; Holder 1 fails secondary cleanup -> Holder 2 exits -> Holder 1 retries -> restores ONCE!
  {
    const sim = createUndoRetrySim()
    sim.provision('runA')
    sim.provision('runB')
    sim.sec.failCleanup = true
    assert.throws(() => sim.undoAndDelete('runA'), /SECONDARY_CLEANUP_FAILED/)
    assert.equal(sim.sharedState.get(sim.ws.fid).holders.size, 2)

    sim.sec.failCleanup = false
    sim.undoAndDelete('runB')
    assert.equal(sim.restoreCalls.length, 0, 'Holder A is still registered so Holder B exit MUST keep LOW')
    assert.equal(sim.ws.label, LOW)

    sim.undoAndDelete('runA')
    assert.equal(sim.restoreCalls.length, 1)
    assert.equal(sim.ws.label, MEDIUM)
  }
})

// ---------------------------------------------------------------------------
// 4. [Pi R14 #5 (P2)] .acl journal writer must NEVER emit a count its own
//    reader rejects (4,096 input + appended grants dirs = 4,097/4,098 vs
//    MaxJournalPathListCount = 4,112 used identically in BOTH writer & reader).
// ---------------------------------------------------------------------------
test('[Pi R14 #5] Shared MaxInputPathListCount (4096) and MaxJournalPathListCount (4112) prevent writer from ever emitting a count Undo rejects', () => {
  const cs = csSource()

  assert.match(cs, /const int MaxInputPathListCount = 4096;/)
  assert.match(cs, /const int MaxJournalPathListCount = 4112;/)

  const readArrayBody = cs.slice(
    cs.indexOf('static string[] ReadUtf8Array('),
    cs.indexOf('static BinaryPayload ParseBinaryPayload('),
  )
  assert.match(readArrayBody, /if \(count < 0 \|\| count > MaxInputPathListCount\) throw new IOException\("Invalid launcher payload array"\);/)

  const writerBody = cs.slice(
    cs.indexOf('static string WriteAclJournalPendingFile('),
    cs.indexOf('static void WriteAclJournalFile('),
  )
  assert.match(writerBody, /if \(data\.DeniedPaths\.Length > MaxJournalPathListCount\)/)
  assert.match(writerBody, /if \(data\.ExtraReadPaths\.Length > MaxJournalPathListCount\)/)

  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.match(provisionBody, /if \(effectiveDenied\.Length > MaxJournalPathListCount\)/)
  assert.match(provisionBody, /if \(readPaths\.Length > MaxJournalPathListCount\)/)

  const readerBody = cs.slice(
    cs.indexOf('static AclJournalData ReadAclJournal('),
    cs.indexOf('static void Undo('),
  )
  assert.match(readerBody, /if \(count < 0 \|\| count > MaxJournalPathListCount\)\s*throw new ForeignJournalFormatException\("Invalid sandbox recovery journal"\);/s)
  assert.match(readerBody, /if \(deniedIdCount < 0 \|\| deniedIdCount > MaxJournalPathListCount \|\| deniedIdCount != deniedPaths\.Length\)/)
  assert.match(readerBody, /if \(extraReadIdCount < 0 \|\| extraReadIdCount > MaxJournalPathListCount \|\| extraReadIdCount != extraReadPaths\.Count\)/)
  assert.match(readerBody, /if \(extraReadPaths\.Count >= MaxJournalPathListCount\)/)

  // Deterministic binary round-trip test for 4,096 input + 2 appended grants dirs = 4,098 entries (and boundary 4,112 vs 4,113)!
  const MAX_INPUT = 4096
  const MAX_JOURNAL = 4112
  assert.ok(MAX_JOURNAL >= MAX_INPUT + 2)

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

  function encodeJournal(data) {
    if (data.deniedPaths.length > MAX_JOURNAL) throw new Error('WRITER_DENIED_CAP_EXCEEDED')
    if (data.extraReadPaths.length > MAX_JOURNAL) throw new Error('WRITER_EXTRA_CAP_EXCEEDED')
    const chunks = []
    writeBinaryString(chunks, data.id)
    writeBinaryString(chunks, data.sid)
    chunks.push(Buffer.from([data.app ? 1 : 0]))
    writeBinaryString(chunks, data.workspace)
    chunks.push(Buffer.from([data.readOnly ? 1 : 0]))
    writeInt32LE(chunks, data.deniedPaths.length)
    for (const p of data.deniedPaths) writeBinaryString(chunks, p)
    for (const p of data.extraReadPaths) writeBinaryString(chunks, p)
    writeBinaryString(chunks, '')
    chunks.push(Buffer.from([data.restoreLabel ? 1 : 0]))
    writeBinaryString(chunks, data.originalLabel)
    writeBinaryString(chunks, data.workspaceFileId)
    writeInt32LE(chunks, data.deniedFileIds.length)
    for (const id of data.deniedFileIds) writeBinaryString(chunks, id)
    writeInt32LE(chunks, data.extraReadFileIds.length)
    for (const id of data.extraReadFileIds) writeBinaryString(chunks, id)
    chunks.push(Buffer.from([data.workspaceLabelReleased ? 1 : 0]))
    return Buffer.concat(chunks)
  }

  function decodeJournal(buf) {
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
    if (count < 0 || count > MAX_JOURNAL) throw new Error('Invalid sandbox recovery journal')
    const deniedPaths = []
    const deniedFileIds = []
    for (let i = 0; i < count; ++i) { deniedPaths.push(readStr()); deniedFileIds.push('') }
    const extraReadPaths = []
    const extraReadFileIds = []
    let restoreLabel = false
    let originalLabel = ''
    let workspaceFileId = ''
    let workspaceLabelReleased = false
    while (pos < buf.length) {
      const entry = readStr()
      if (entry.length === 0) {
        restoreLabel = readBool()
        originalLabel = readStr()
        if (pos < buf.length) workspaceFileId = readStr()
        if (pos < buf.length) {
          const dCount = readInt32()
          if (dCount < 0 || dCount > MAX_JOURNAL || dCount !== deniedPaths.length) throw new Error('Invalid denied File-ID count')
          for (let i = 0; i < dCount; ++i) deniedFileIds[i] = readStr()
        }
        if (pos < buf.length) {
          const eCount = readInt32()
          if (eCount < 0 || eCount > MAX_JOURNAL || eCount !== extraReadPaths.length) throw new Error('Invalid extraRead File-ID count')
          for (let i = 0; i < eCount; ++i) extraReadFileIds.push(readStr())
        }
        if (pos < buf.length) workspaceLabelReleased = readBool()
        break
      }
      if (extraReadPaths.length >= MAX_JOURNAL) throw new Error('Invalid extraRead path count')
      extraReadPaths.push(entry)
    }
    return { id, sid, app, workspace, readOnly, deniedPaths, deniedFileIds, extraReadPaths, extraReadFileIds, restoreLabel, originalLabel, workspaceFileId, workspaceLabelReleased }
  }

  // Exact Pi R14 #5 repro: 4,096 input denied paths + sharedDirectory (4,097) + userDirectory (4,098)!
  const denied4098 = Array.from({ length: 4098 }, (_, i) => `C:\\Work\\d${i}`)
  const deniedIds4098 = denied4098.map((_, i) => `FID128:0000000011223344:${i.toString(16).padStart(32, '0')}`)
  const buf4098 = encodeJournal({
    id: 'UnitFlow.0123456789abcdef0123456789abcdef',
    sid: 'S-1-5-21-1-2-3-99',
    app: false,
    workspace: 'C:\\Work',
    readOnly: false,
    deniedPaths: denied4098,
    deniedFileIds: deniedIds4098,
    extraReadPaths: ['C:\\Extra'],
    extraReadFileIds: ['FID128:0000000011223344:ffffffffffffffffffffffffffffffff'],
    restoreLabel: true,
    originalLabel: MEDIUM,
    workspaceFileId: 'FID128:0000000011223344:00000000000000010000000000000001',
    workspaceLabelReleased: false,
  })
  const decoded4098 = decodeJournal(buf4098)
  assert.equal(decoded4098.deniedPaths.length, 4098)
  assert.equal(decoded4098.deniedFileIds.length, 4098)
  assert.equal(decoded4098.workspaceLabelReleased, false)

  // Over-limit count (4,113) rejected BEFORE writing!
  const denied4113 = Array.from({ length: MAX_JOURNAL + 1 }, (_, i) => `C:\\Work\\x${i}`)
  assert.throws(
    () => encodeJournal({
      id: 'UnitFlow.over',
      sid: 'S-1-5-21-1-2-3-99',
      app: false,
      workspace: 'C:\\Work',
      readOnly: false,
      deniedPaths: denied4113,
      deniedFileIds: denied4113.map(() => ''),
      extraReadPaths: [],
      extraReadFileIds: [],
      restoreLabel: false,
      originalLabel: '',
      workspaceFileId: '',
      workspaceLabelReleased: false,
    }),
    /WRITER_DENIED_CAP_EXCEEDED/,
  )
})

// ---------------------------------------------------------------------------
// 5. [DSH R15 #5 (P1)] OpenFileById ERROR_INVALID_PARAMETER (87) and failed
//    post-open identity verification must NEVER map to
//    ConfirmedDeletedOnMatchingVolume!
// ---------------------------------------------------------------------------
test('[DSH R15 #5] OpenFileById error 87 maps to VolumeUnavailable (fail-closed) and only Win32 2/3 maps to ConfirmedDeletedOnMatchingVolume', () => {
  const cs = csSource()

  const onVolBody = cs.slice(
    cs.indexOf('static bool TryOpenObjectOnVolumeHandle('),
    cs.indexOf('static bool TryOpenPinnedDirectoryByFileIdentity('),
  )
  assert.ok(onVolBody.length > 0)
  assert.match(
    onVolBody,
    /if \(openErr == 2 \|\| openErr == 3\)\s*\{\s*status = ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume;\s*outcome = VolumeByIdProbeOutcome\.ConfirmedDeletedOnMatchingVolume;\s*return false;\s*\}/s,
    'Win32 2/3 maps to ConfirmedDeletedOnMatchingVolume',
  )
  assert.match(
    onVolBody,
    /if \(openErr == 87\)[\s\S]*?if \(!isNtfs\)[\s\S]*?outcome = VolumeByIdProbeOutcome\.InconclusiveOnMatchingVolume;[\s\S]*?if \(!TryVerifyNtfsVolumeSelfProbe\(volumeHandle,\s*volumeLabel,\s*parsed,\s*volInfo,\s*volFid128\)\)[\s\S]*?outcome = VolumeByIdProbeOutcome\.InconclusiveOnMatchingVolume;[\s\S]*?if \(desiredAccess != FILE_READ_ATTRIBUTES\)[\s\S]*?if \(attrHandle != INVALID_HANDLE_VALUE\)[\s\S]*?outcome = VolumeByIdProbeOutcome\.InconclusiveOnMatchingVolume;[\s\S]*?if \(attrErr == 5\)\s*\{\s*throw new UnauthorizedAccessException\([\s\S]*?if \(attrErr == 87\)\s*\{\s*status = ByIdOpenStatus\.VolumeUnavailable;\s*outcome = VolumeByIdProbeOutcome\.GuardedNtfsDeletedCandidate;/s,
    'ERROR_INVALID_PARAMETER (87) MUST fail closed on non-NTFS / failed self-probe / live attr-only retry and emit ONLY GuardedNtfsDeletedCandidate at the per-volume layer',
  )
  const pinnedBody = cs.slice(
    cs.indexOf('static bool TryOpenPinnedObjectByFileIdentity('),
    cs.indexOf('static bool TryResolveLivePathByFileIdentity('),
  )
  assert.match(
    pinnedBody,
    /if \(!sawFastFound && \(sawConfirmedDeleted \|\| sawGuardedNtfsDeleted\) && matchingMountedVolumeCount == 1\)\s*\{\s*status = ByIdOpenStatus\.ConfirmedDeletedOnMatchingVolume;\s*return false;\s*\}/s,
    'Promotion to ConfirmedDeletedOnMatchingVolume MUST occur ONLY when !sawFastFound and full mounted-volume uniqueness enumeration proves matchingMountedVolumeCount == 1',
  )
  assert.match(
    onVolBody,
    /if \(!HandleMatchesExpectedFileIdentity\(rawHandle,\s*info,\s*normalizedExpected\)\)\s*\{\s*status = ByIdOpenStatus\.UnexpectedTarget;\s*outcome = VolumeByIdProbeOutcome\.UnexpectedTarget;\s*return false;\s*\}/s,
    'Failed post-open identity verification MUST map to UnexpectedTarget, never ConfirmedDeletedOnMatchingVolume',
  )

  // Deterministic behavioral simulation: unguarded / ReFS / failed-self-probe / duplicate-volume 87 preserves state & journal; unique guarded NTFS 87 and 2/3 clean up!
  function classifyOpenByIdErr(err, { isNtfs = true, selfProbeOk = true, attrRetry = 87, matchingVolumes = 1 } = {}) {
    if (err === 2 || err === 3) return matchingVolumes === 1 ? 'ConfirmedDeletedOnMatchingVolume' : 'VolumeUnavailable'
    if (err === 87) {
      if (!isNtfs || !selfProbeOk || attrRetry === 'live') return 'VolumeUnavailable'
      if (attrRetry === 5) throw new Error('ACCESS_DENIED_5')
      if (attrRetry === 2 || attrRetry === 3 || attrRetry === 87) {
        return matchingVolumes === 1 ? 'ConfirmedDeletedOnMatchingVolume' : 'VolumeUnavailable'
      }
      throw new Error('WIN32_IO_' + attrRetry)
    }
    if (err === 5) throw new Error('ACCESS_DENIED_5')
    throw new Error('WIN32_IO_' + err)
  }
  assert.equal(classifyOpenByIdErr(87, { isNtfs: false }), 'VolumeUnavailable')
  assert.equal(classifyOpenByIdErr(87, { selfProbeOk: false }), 'VolumeUnavailable')
  assert.equal(classifyOpenByIdErr(87, { attrRetry: 'live' }), 'VolumeUnavailable')
  assert.equal(classifyOpenByIdErr(87, { matchingVolumes: 2 }), 'VolumeUnavailable')
  assert.equal(classifyOpenByIdErr(87, { isNtfs: true, selfProbeOk: true, attrRetry: 87, matchingVolumes: 1 }), 'ConfirmedDeletedOnMatchingVolume')
  assert.equal(classifyOpenByIdErr(2), 'ConfirmedDeletedOnMatchingVolume')
  assert.equal(classifyOpenByIdErr(3), 'ConfirmedDeletedOnMatchingVolume')
  assert.throws(() => classifyOpenByIdErr(5), /ACCESS_DENIED_5/)
  assert.throws(() => classifyOpenByIdErr(87, { attrRetry: 5 }), /ACCESS_DENIED_5/)
})

// ---------------------------------------------------------------------------
// 6. [DSH R15 #11 & #12 (P2)] Never leak an acquired workspace holder if
//    secondary File-ID capture throws, and NEVER serialize empty/null File-ID
//    for an existing secondary target!
// ---------------------------------------------------------------------------
test('[DSH R15 #11 & #12] Existing secondary target with empty/null File-ID capture throws fail-closed and Provision releases acquired workspace holder immediately', () => {
  const cs = csSource()

  // DSH R15 #12: TryCaptureAclTargetFileIdentity throws IOException when CaptureHandleFileIdentity returns null/empty on an existing target!
  const captureBody = cs.slice(
    cs.indexOf('static string TryCaptureAclTargetFileIdentity('),
    cs.indexOf('static void ResolveWorkspaceIdentity('),
  )
  assert.match(captureBody, /if \(openErr == 2 \|\| openErr == 3\) return "";/)
  assert.match(
    captureBody,
    /string capturedId = CaptureHandleFileIdentity\(handle,\s*info,\s*path\);\s*if \(String\.IsNullOrEmpty\(capturedId\)\)\s*\{\s*throw new IOException\("Refusing to proceed without a verified File-ID for existing ACL target " \+ path\);\s*\}\s*return capturedId;/s,
  )

  // DSH R15 #11: Provision wraps secondary File-ID capture inside try { ... } catch { if (!owned) ReleasePathStateForIdentity(...); throw; }!
  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  const acquireIdx = provisionBody.indexOf('AcquirePathState(')
  const tryIdx = provisionBody.indexOf('try {', acquireIdx)
  const captureDeniedIdx = provisionBody.indexOf('deniedFileIds[i] = TryCaptureAclTargetFileIdentity(', tryIdx)
  const captureExtraIdx = provisionBody.indexOf('extraReadFileIds[i] = TryCaptureAclTargetFileIdentity(', captureDeniedIdx)
  const catchIdx = provisionBody.indexOf('} catch {', captureExtraIdx)
  const releaseOnCatchIdx = provisionBody.indexOf('ReleasePathStateForIdentity(', catchIdx)
  assert.ok(
    acquireIdx > 0 &&
      tryIdx > acquireIdx &&
      captureDeniedIdx > tryIdx &&
      captureExtraIdx > captureDeniedIdx &&
      catchIdx > captureExtraIdx &&
      releaseOnCatchIdx > catchIdx,
    'Secondary File-ID capture MUST execute inside Provision try/catch that immediately releases the acquired workspace holder on failure',
  )

  // Behavioral simulation: existing secondary target with null/empty File-ID capture fails closed AND releases workspace holder!
  let holderCount = 0
  let journalWritten = false
  let aceApplied = false
  function simulateProvisionWithExistingUnidentifiedTarget(targetExists, capturedId) {
    holderCount++ // AcquirePathState
    let owned = false
    try {
      let id = ''
      if (targetExists) {
        if (!capturedId) throw new Error('Refusing to proceed without a verified File-ID for existing ACL target')
        id = capturedId
      }
      journalWritten = true
      owned = true
      if (id) aceApplied = true
    } catch (e) {
      if (!owned) holderCount-- // ReleasePathStateForIdentity
      throw e
    }
  }
  assert.throws(
    () => simulateProvisionWithExistingUnidentifiedTarget(true, ''),
    /Refusing to proceed without a verified File-ID for existing ACL target/,
  )
  assert.equal(holderCount, 0, 'Acquired workspace holder MUST be released immediately when secondary File-ID capture throws')
  assert.equal(journalWritten, false)
  assert.equal(aceApplied, false)
})

// ---------------------------------------------------------------------------
// 7. [OC R12 #12, #13, #16 (P1/P2)]
//    - OC R12 #12 & #13: Pi's WindowsLauncher.cs NEVER mutates NULL DACLs
//      (returns no-op on Allow/remove, throws fail-closed on Deny) and has
//      ZERO pathname-keyed NULL-DACL state flags — structurally immune to
//      Jobs vs jobs sibling corruption and overlapping NULL-DACL races!
//    - OC R12 #16: Restricted-token synthetic S-1-5-21-* SIDs persisted in
//      trusted live shared-state PathHolder.SandboxSid are passed into
//      EnumerateWorkspaceAuthorizedUserSids so Launch 2 skips Launch 1's
//      active synthetic SID on ERROR_NONE_MAPPED (1332) while STILL failing
//      closed on any unknown domain/account S-1-5-21-* SID!
// ---------------------------------------------------------------------------
test('[OC R12 #12, #13, #16] NULL DACLs are never clobbered or pathname-keyed, and active trusted holder synthetic S-1-5-21-* SIDs never block overlapping state-file DACL publication', () => {
  const cs = csSource()

  // OC R12 #12 & #13: Verify ApplyDaclChangeToPinnedHandle preserves NULL DACLs without mutation or pathname-hash tracking!
  const applyDaclBody = cs.slice(
    cs.indexOf('static void ApplyDaclChangeToPinnedHandle('),
    cs.indexOf('static string GetMandatoryLabelSddl('),
  )
  assert.match(
    applyDaclBody,
    /if \(wasNullDacl\)\s*\{\s*if \(!add\) return;\s*if \(type == AccessControlType\.Allow\) return;\s*throw new IOException\("Cannot apply sandbox deny ACE without clobbering NULL DACL on " \+ path\);\s*\}/s,
    'ApplyDaclChangeToPinnedHandle MUST never clobber a NULL DACL (immune to OC R12 #12 and #13)',
  )
  assert.doesNotMatch(applyDaclBody, /ToUpperInvariant/)
  assert.equal(
    (cs.match(/\bwasNullDacl\b/g) || []).length,
    2,
    'wasNullDacl must appear strictly inside ApplyDaclChangeToPinnedHandle (declaration + guard), never serialized under pathname keys',
  )

  // OC R12 #16: Verify PathHolder.SandboxSid, JSON serialization/parsing, CollectActiveHolderSandboxSids,
  // SaveSharedState -> BuildStateFileSecurityForSave -> BuildStateFileSecurity -> EnumerateWorkspaceAuthorizedUserSids!
  const holderBlock = cs.slice(
    cs.indexOf('sealed class PathHolder'),
    cs.indexOf('sealed class SharedPathState'),
  )
  assert.match(holderBlock, /public string SandboxSid;/)

  const serBlock = cs.slice(
    cs.indexOf('static string SerializeSharedState('),
    cs.indexOf('sealed class StagedPsEnvelope'),
  )
  assert.match(serBlock, /if \(!String\.IsNullOrEmpty\(h\.SandboxSid\)\)\s*\{\s*sb\.Append\(",\\"sandboxSid\\":"\)\.Append\(JsonEscape\(h\.SandboxSid\)\);\s*\}/s)

  const readHolderBlock = cs.slice(
    cs.indexOf('PathHolder ReadHolder()'),
    cs.indexOf('public SharedPathState ReadState()'),
  )
  assert.match(readHolderBlock, /else if \(key == "sandboxSid"\) holder\.SandboxSid = ReadString\(\);/)

  const collectBlock = cs.slice(
    cs.indexOf('static List<SecurityIdentifier> CollectActiveHolderSandboxSids('),
    cs.indexOf('static FileSecurity BuildStateFileSecurityForSave('),
  )
  assert.ok(collectBlock.length > 0)
  assert.match(collectBlock, /if \(!IsUnitFlowProfileName\(h\.Id\)\) continue;/)
  assert.match(collectBlock, /if \(IsBroadAppContainerOrWellKnownSid\(sid\)\) continue;/)

  const enumBlock = cs.slice(
    cs.indexOf('static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSids('),
    cs.indexOf('static bool WorkspaceAuthorizesUserSid('),
  )
  assert.match(enumBlock, /static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSids\(string workspacePath,\s*List<SecurityIdentifier> activeTrustedSandboxSids\)/)
  assert.match(
    enumBlock,
    /if \(activeTrustedSandboxSids != null && SidInList\(candidateSid,\s*activeTrustedSandboxSids\)\)\s*\{\s*int knownSidUse;\s*if \(!TryLookupSidNameUse\(aceSidPtr,\s*true,\s*true,\s*out knownSidUse\)\) continue;/s,
  )

  const saveBlock = cs.slice(
    cs.indexOf('static void SaveSharedState('),
    cs.indexOf('static string SharedStateFile('),
  )
  assert.match(saveBlock, /List<SecurityIdentifier> activeTrustedSandboxSids = CollectActiveHolderSandboxSids\(state != null \? state\.Holders : null\);/)
  assert.match(saveBlock, /BuildStateFileSecurityForSave\(file,\s*workspacePath,\s*activeTrustedSandboxSids\)/)

  // Deterministic behavioral simulation of OC R12 #16 overlapping restricted-token cross-account launch!
  const USER_A = 'S-1-5-21-100-200-300-1001'
  const USER_B = 'S-1-5-21-100-200-300-1002'
  const DOMAIN_USER_C = 'S-1-5-21-100-200-300-1003'
  const LAUNCH1_SYNTH_SID = 'S-1-5-21-987654-321098-765432-111111'

  function collectActiveHolderSandboxSids(holders) {
    const out = new Set()
    for (const h of holders) {
      if (!h || !h.sandboxSid || !/^UnitFlow\.[0-9a-fA-F]{32}$/.test(h.id)) continue
      if (['S-1-1-0', 'S-1-15-2-1', 'S-1-15-2-2', 'S-1-5-18', 'S-1-5-32-544'].includes(h.sandboxSid)) continue
      if (!h.sandboxSid.startsWith('S-1-5-21-') && !h.sandboxSid.startsWith('S-1-15-')) continue
      out.add(h.sandboxSid)
    }
    return out
  }

  function enumerateAuthorizedUsers({ daclSids, lookupTable, ownSandboxSids, activeTrustedSandboxSids }) {
    const authorized = []
    for (const sid of daclSids) {
      if (ownSandboxSids.has(sid)) continue
      const isTrustedActiveSandbox = activeTrustedSandboxSids.has(sid)
      const res = lookupTable.get(sid) || { err: 1332 }
      if (res.err === 0) {
        if (res.sidUse === 1) authorized.push(sid)
        continue
      }
      if (res.err === 1332) {
        if (isTrustedActiveSandbox) continue // Verified active synthetic sandbox SID skipped cleanly!
        if (sid.startsWith('S-1-5-21-') || sid.startsWith('S-1-12-1-')) {
          throw Object.assign(new Error('DOMAIN_TIMEOUT_1332:' + sid), { code: 1332 })
        }
        continue
      }
      // Transient RPC error (e.g. 1722) ALWAYS fails closed even for sandbox SID!
      throw Object.assign(new Error('TRANSIENT_RPC_' + res.err), { code: res.err })
    }
    return authorized
  }

  const activeFromState = collectActiveHolderSandboxSids([
    { pid: 4001, id: 'UnitFlow.0123456789abcdef0123456789abcdef', sandboxSid: LAUNCH1_SYNTH_SID },
    { pid: 4002, id: 'BadProfile', sandboxSid: DOMAIN_USER_C }, // MUST be rejected (invalid profile name!)
    { pid: 4003, id: 'UnitFlow.fedcba9876543210fedcba9876543210', sandboxSid: 'S-1-1-0' }, // MUST be rejected (broad SID!)
  ])
  assert.equal(activeFromState.has(LAUNCH1_SYNTH_SID), true)
  assert.equal(activeFromState.has(DOMAIN_USER_C), false)
  assert.equal(activeFromState.has('S-1-1-0'), false)

  // Case 7a: User B launches overlapping Launch 2 while User A's Launch 1 synthetic S-1-5-21-* ACE is on workspace DACL!
  {
    const users = enumerateAuthorizedUsers({
      daclSids: [USER_A, USER_B, LAUNCH1_SYNTH_SID],
      lookupTable: new Map([
        [USER_A, { err: 0, sidUse: 1 }],
        [USER_B, { err: 0, sidUse: 1 }],
        [LAUNCH1_SYNTH_SID, { err: 1332 }],
      ]),
      ownSandboxSids: new Set(), // User B cannot read User A's private %LOCALAPPDATA% .acl!
      activeTrustedSandboxSids: activeFromState,
    })
    assert.deepEqual(users, [USER_A, USER_B], 'Launch 2 MUST skip Launch 1 active synthetic SID cleanly and include both authorized users')
  }

  // Case 7b: Unknown domain user SID returning 1332 (DC timeout) MUST STILL fail closed!
  {
    assert.throws(
      () => enumerateAuthorizedUsers({
        daclSids: [USER_A, DOMAIN_USER_C, LAUNCH1_SYNTH_SID],
        lookupTable: new Map([
          [USER_A, { err: 0, sidUse: 1 }],
          [DOMAIN_USER_C, { err: 1332 }],
          [LAUNCH1_SYNTH_SID, { err: 1332 }],
        ]),
        ownSandboxSids: new Set(),
        activeTrustedSandboxSids: activeFromState,
      }),
      err => err.code === 1332,
      'Unknown S-1-5-21-* domain user returning 1332 MUST still throw IOException fail-closed',
    )
  }

  // Case 7c: Transient RPC error (1722) STILL throws even for active sandbox SID!
  {
    assert.throws(
      () => enumerateAuthorizedUsers({
        daclSids: [USER_A, LAUNCH1_SYNTH_SID],
        lookupTable: new Map([
          [USER_A, { err: 0, sidUse: 1 }],
          [LAUNCH1_SYNTH_SID, { err: 1722 }],
        ]),
        ownSandboxSids: new Set(),
        activeTrustedSandboxSids: activeFromState,
      }),
      err => err.code === 1722,
    )
  }
})

// ---------------------------------------------------------------------------
// 8. Strict C# 5.0 syntax compliance, zero forbidden APIs, and balanced
//    lexical + raw delimiters.
// ---------------------------------------------------------------------------
test('[Pi R14] WindowsLauncher.cs strictly obeys C# 5.0 syntax, zero forbidden APIs, and balanced lexical + raw delimiters', () => {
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
