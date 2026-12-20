// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import manifest from '../package.json' with { type: 'json' }
import lines from '../compat/lines.json' with { type: 'json' }
import {
  packLines,
  publishPackArtifacts,
  recoverPackPublication,
  readPublishedPack,
} from '../scripts/pack-line.mjs'

function __ufWinSafeRm(target) {
  if (process.platform !== 'win32') {
    fs.rmSync(target, { recursive: true, force: true })
    return
  }
  const removeNow = () => {
    const walk = dir => {
      try { fs.chmodSync(dir, 0o700) } catch {}
      let entries = []
      try { entries = fs.readdirSync(dir, { withFileTypes: true }) } catch { return }
      for (const e of entries) {
        if (e.isSymbolicLink()) continue
        const p = path.join(dir, e.name)
        if (e.isDirectory()) walk(p)
        else { try { fs.chmodSync(p, 0o600) } catch {} }
      }
    }
    const st = fs.lstatSync(target, { throwIfNoEntry: false })
    if (st && !st.isSymbolicLink()) {
      if (st.isDirectory()) walk(target)
      else { try { fs.chmodSync(target, 0o600) } catch {} }
    }
    fs.rmSync(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })
  }
  try {
    removeNow()
  } catch (err) {
    if (err && (err.code === 'EPERM' || err.code === 'EBUSY')) {
      setTimeout(() => { try { removeNow() } catch {} }, 25).unref()
      process.once('exit', () => { try { removeNow() } catch {} })
      return
    }
    throw err
  }
}


const root = fileURLToPath(new URL('../', import.meta.url))
const packCli = path.join(root, 'scripts', 'pack-line.mjs')
const packUrl = pathToFileURL(packCli).href

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
const sha512 = bytes => createHash('sha512').update(bytes).digest('hex')

function tarHeader(name, size) {
  const hdr = Buffer.alloc(512, 0)
  hdr.write(name, 0, 100, 'utf8')
  hdr.write('0000644\0', 100, 8, 'ascii')
  hdr.write('0000000\0', 108, 8, 'ascii')
  hdr.write('0000000\0', 116, 8, 'ascii')
  hdr.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
  hdr.write('00000000000\0', 136, 12, 'ascii')
  hdr.fill(0x20, 148, 156)
  hdr[156] = 0x30
  hdr.write('ustar\0', 257, 6, 'ascii')
  hdr.write('00', 263, 2, 'ascii')
  let sum = 0
  for (let i = 0; i < 512; i++) sum += hdr[i]
  hdr.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  return hdr
}

function expectedPeerRange(line) {
  const ranges = []
  for (const patch of line.patches) {
    if (ranges.at(-1)?.end === patch - 1) ranges.at(-1).end = patch
    else ranges.push({ start: patch, end: patch })
  }
  return ranges.map(({ start, end }) =>
    start === end ? line.minor + '.' + start : '>=' + line.minor + '.' + start + ' <=' + line.minor + '.' + end).join(' || ')
}

function fullReceiptForSlot(slot, packageVersion = '1.0.0.line.' + slot, extra = {}) {
  const line = lines[slot]
  return {
    ...structuredClone(line),
    packageVersion,
    peer: expectedPeerRange(line),
    protocol: { major: 1, minor: 0 },
    platforms: [...manifest.os],
    ...extra,
  }
}

function makeSyntheticTgz({ slot, packageVersion, marker = 'v1' }) {
  const files = {
    'package/package.json': JSON.stringify({
      name: manifest.name,
      version: packageVersion,
      type: manifest.type,
      os: [...manifest.os],
      engines: structuredClone(manifest.engines),
      peerDependencies: { '@earendil-works/pi-coding-agent': expectedPeerRange(lines[slot]) },
      main: './index.mjs',
      exports: { '.': './index.mjs' },
      pi: { extensions: ['./index.mjs'] },
      piSlot: slot,
    }, null, 2) + '\n',
    'package/PI-COMPATIBILITY.json': JSON.stringify(fullReceiptForSlot(slot, packageVersion), null, 2) + '\n',
    'package/index.mjs': 'export default function ext() {}\n',
    'package/marker.txt': String(marker) + '\n',
  }
  const chunks = []
  for (const [name, content] of Object.entries(files)) {
    const body = Buffer.from(content, 'utf8')
    chunks.push(tarHeader(name, body.length))
    chunks.push(body)
    const pad = (512 - (body.length % 512)) % 512
    if (pad > 0) chunks.push(Buffer.alloc(pad, 0))
  }
  chunks.push(Buffer.alloc(1024, 0))
  return gzipSync(Buffer.concat(chunks))
}

function makeTempDir(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
  t.after(() => __ufWinSafeRm(dir))
  return dir
}

function listWalEntries(dir) {
  return fs.readdirSync(dir).filter(name =>
    name === '.pack-tx.json' ||
    name.startsWith('.pack-stage-') ||
    name.startsWith('.pack-backup-') ||
    /\.tmp$/i.test(name),
  )
}

// ---------------------------------------------------------------------------
// [Pi R4 #20] Partial pack MUST fail closed on EIO / EACCES / ELOOP when
// stat'ing an untouched archive rather than silently dropping slot 0 from
// PI-COMPATIBILITY.json and SHA256SUMS.json.
// ---------------------------------------------------------------------------
test('Pi R4 #20: partial pack fails closed on EIO/EACCES/ELOOP stat of untouched archive instead of dropping slot 0', t => {
  const out = makeTempDir(t, 'pi-r4-20-out-')
  const temp0 = makeTempDir(t, 'pi-r4-20-t0-')
  const temp1 = makeTempDir(t, 'pi-r4-20-t1-')

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const bytes0 = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'healthy-slot-0-archive-bytes' })
  const bytes1 = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'incoming-slot-1-archive-bytes' })
  const sum0 = sha256(bytes0)
  const sum1 = sha256(bytes1)
  const receipt0 = fullReceiptForSlot(0, '1.0.0.line.0', { marker: 'slot0' })
  const receipt1 = fullReceiptForSlot(1, '1.0.0.line.1', { marker: 'slot1' })

  fs.writeFileSync(path.join(temp0, tar0), bytes0)
  fs.writeFileSync(path.join(temp1, tar1), bytes1)
  publishPackArtifacts(out, temp0, { [tar0]: sum0 }, [receipt0])

  const probe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { publishPackArtifacts, readPublishedPack } from ${JSON.stringify(packUrl)}

    const out = ${JSON.stringify(out)}
    const temp1 = ${JSON.stringify(temp1)}
    const tar0 = ${JSON.stringify(tar0)}
    const tar1 = ${JSON.stringify(tar1)}
    const sum0 = ${JSON.stringify(sum0)}
    const sum1 = ${JSON.stringify(sum1)}
    const receipt0 = ${JSON.stringify(receipt0)}
    const receipt1 = ${JSON.stringify(receipt1)}

    const origStat = fs.statSync
    let injectedCode = null
    fs.statSync = (filePath, options) => {
      if (injectedCode && path.basename(String(filePath)) === tar0) {
        throw Object.assign(new Error('INJECTED_STAT_' + injectedCode), { code: injectedCode })
      }
      return origStat(filePath, options)
    }

    for (const code of ['EIO', 'EACCES', 'ELOOP']) {
      injectedCode = code
      assert.throws(
        () => publishPackArtifacts(out, temp1, { [tar1]: sum1 }, [receipt1]),
        { code },
        'partial pack must rethrow ' + code + ' instead of dropping slot 0',
      )
      injectedCode = null
      const snap = readPublishedPack(out)
      assert.deepEqual(snap.compatibility, [receipt0], 'PI-COMPATIBILITY.json must retain slot 0 after ' + code)
      assert.deepEqual(snap.sums, { [tar0]: sum0 }, 'SHA256SUMS.json must retain slot 0 after ' + code)
      assert.equal(fs.existsSync(path.join(out, tar1)), false, 'incoming slot 1 must not be published on ' + code)
      assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), false)
      assert.equal(fs.existsSync(path.join(out, '.pack-manifest.lock.owner')), false)
    }

    // Also test SHA256SUMS-only path (PI-COMPATIBILITY.json absent) with EIO on untouched tar0.
    fs.unlinkSync(path.join(out, 'PI-COMPATIBILITY.json'))
    injectedCode = 'EIO'
    assert.throws(
      () => publishPackArtifacts(out, temp1, { [tar1]: sum1 }, [receipt1]),
      { code: 'EIO' },
    )
    injectedCode = null
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8')), { [tar0]: sum0 })

    // OC R7 P2 #18: genuine ENOENT on admitted unselected slot 0 MUST fail closed with PACK_ARCHIVE_MISSING
    // rather than silently dropping slot 0; a healthy slot 0 merges cleanly with incoming slot 1.
    fs.writeFileSync(path.join(out, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0], null, 2) + '\\n')
    const savedTar0 = fs.readFileSync(path.join(out, tar0))
    fs.unlinkSync(path.join(out, tar0))
    assert.throws(
      () => publishPackArtifacts(out, temp1, { [tar1]: sum1 }, [receipt1]),
      { code: 'PACK_ARCHIVE_MISSING' },
    )
    assert.equal(fs.existsSync(path.join(out, tar1)), false, 'incoming slot 1 must not be published when retained slot 0 is missing')

    // Positive control: restore healthy slot 0 -> partial pack merges slot 0 + slot 1 cleanly.
    fs.writeFileSync(path.join(out, tar0), savedTar0)
    const merged = publishPackArtifacts(out, temp1, { [tar1]: sum1 }, [receipt1])
    assert.deepEqual(merged.admitted, [receipt0, receipt1])
    assert.deepEqual(merged.sums, { [tar0]: sum0, [tar1]: sum1 })
    const finalSnap = readPublishedPack(out)
    assert.deepEqual(finalSnap.compatibility, [receipt0, receipt1])
    assert.deepEqual(finalSnap.sums, { [tar0]: sum0, [tar1]: sum1 })
  `
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', probe], { encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr || res.stdout)
  assert.deepEqual(listWalEntries(out), [])
})

// ---------------------------------------------------------------------------
// [OpenCode R5 #23] Pack rollback preserves pre-existing symlink target
// entries (valid symlinks, dangling symlinks, and symlink manifests) AND
// preserves file modes under restrictive umask.
// ---------------------------------------------------------------------------
test('OpenCode R5 #23: pack rollback preserves pre-existing symlink archives, dangling symlinks, and original file modes', t => {
  if (process.platform === 'win32') return

  const out = makeTempDir(t, 'pi-r5-23-out-')
  const external = makeTempDir(t, 'pi-r5-23-ext-')
  const tempV2 = makeTempDir(t, 'pi-r5-23-v2-')
  const tempSlot1 = makeTempDir(t, 'pi-r5-23-s1-')

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const v1Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'external-symlink-slot-0-v1' })
  const v2Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'replacement-regular-slot-0-v2' })
  const s1Bytes = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'incoming-slot-1-over-dangling-symlink' })
  const v1Sum = sha256(v1Bytes)
  const v2Sum = sha256(v2Bytes)
  const s1Sum = sha256(s1Bytes)
  const receipt0v1 = fullReceiptForSlot(0, '1.0.0.line.0', { marker: 'sym-v1' })
  const receipt0v2 = fullReceiptForSlot(0, '1.0.0.line.0', { marker: 'reg-v2' })
  const receipt1 = fullReceiptForSlot(1, '1.0.0.line.1', { marker: 'slot1' })

  const externalArchive = path.join(external, 'real-slot-0-v1.tgz')
  const danglingTarget = path.join(external, 'does-not-exist-yet.tgz')
  fs.writeFileSync(externalArchive, v1Bytes)
  fs.symlinkSync(externalArchive, path.join(out, tar0))
  fs.symlinkSync(danglingTarget, path.join(out, tar1))
  fs.writeFileSync(path.join(out, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0v1], null, 2) + '\n', { mode: 0o644 })
  fs.chmodSync(path.join(out, 'PI-COMPATIBILITY.json'), 0o644)
  fs.writeFileSync(path.join(out, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: v1Sum }, null, 2) + '\n', { mode: 0o644 })
  fs.chmodSync(path.join(out, 'SHA256SUMS.json'), 0o644)

  fs.writeFileSync(path.join(tempV2, tar0), v2Bytes)
  fs.writeFileSync(path.join(tempSlot1, tar1), s1Bytes)

  const probe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { publishPackArtifacts, readPublishedPack } from ${JSON.stringify(packUrl)}

    const out = ${JSON.stringify(out)}
    const tempV2 = ${JSON.stringify(tempV2)}
    const tempSlot1 = ${JSON.stringify(tempSlot1)}
    const tar0 = ${JSON.stringify(tar0)}
    const tar1 = ${JSON.stringify(tar1)}
    const externalArchive = ${JSON.stringify(externalArchive)}
    const danglingTarget = ${JSON.stringify(danglingTarget)}
    const v1Bytes = Buffer.from(${JSON.stringify(v1Bytes.toString('base64'))}, 'base64')
    const v1Sum = ${JSON.stringify(v1Sum)}
    const v2Sum = ${JSON.stringify(v2Sum)}
    const s1Sum = ${JSON.stringify(s1Sum)}
    const receipt0v1 = ${JSON.stringify(receipt0v1)}
    const receipt0v2 = ${JSON.stringify(receipt0v2)}
    const receipt1 = ${JSON.stringify(receipt1)}

    // Restrictive umask verifies mode preservation on regular-file rollback too.
    process.umask(0o077)

    const origRename = fs.renameSync
    let failOnSums = true
    let sawTar0Replaced = false
    fs.renameSync = (from, to) => {
      if (failOnSums && path.basename(to) === 'SHA256SUMS.json') {
        // Confirm tar0 really was overwritten with regular v2 file before EIO triggers rollback!
        const midStat = fs.lstatSync(path.join(out, tar0))
        if (midStat.isFile()) sawTar0Replaced = true
        throw Object.assign(new Error('INJECTED_RENAME_EIO:SHA256SUMS.json'), { code: 'EIO' })
      }
      return origRename(from, to)
    }

    // 1) Overwriting pre-existing valid symlink tar0 fails on SHA256SUMS.json -> rollback restores symlink!
    assert.throws(
      () => publishPackArtifacts(out, tempV2, { [tar0]: v2Sum }, [receipt0v2]),
      { code: 'EIO' },
    )
    assert.equal(sawTar0Replaced, true, 'tar0 must have been replaced before SHA256SUMS.json failed')
    const restored0 = fs.lstatSync(path.join(out, tar0))
    assert.equal(restored0.isSymbolicLink(), true, 'pre-existing symlink tar0 must remain a symlink after rollback')
    assert.equal(fs.readlinkSync(path.join(out, tar0)), externalArchive)
    assert.deepEqual(fs.readFileSync(path.join(out, tar0)), v1Bytes)
    assert.deepEqual(fs.readFileSync(externalArchive), v1Bytes, 'external symlink target must remain untouched')
    assert.equal(fs.lstatSync(path.join(out, 'PI-COMPATIBILITY.json')).mode & 0o777, 0o644, 'original file mode preserved under umask 0077')

    // 2) Overwriting pre-existing dangling symlink tar1 fails on SHA256SUMS.json -> dangling symlink restored!
    assert.throws(
      () => publishPackArtifacts(out, tempSlot1, { [tar1]: s1Sum }, [receipt1]),
      { code: 'EIO' },
    )
    const restored1 = fs.lstatSync(path.join(out, tar1))
    assert.equal(restored1.isSymbolicLink(), true, 'pre-existing dangling symlink tar1 must be restored on rollback')
    assert.equal(fs.readlinkSync(path.join(out, tar1)), danglingTarget)

    // 3) Succeeding partial pack for slot 1 preserves unselected symlink slot 0 intact!
    failOnSums = false
    const merged = publishPackArtifacts(out, tempSlot1, { [tar1]: s1Sum }, [receipt1])
    assert.deepEqual(merged.admitted.map(r => r.slot), [0, 1])
    assert.equal(fs.lstatSync(path.join(out, tar0)).isSymbolicLink(), true, 'unselected symlink slot 0 stays a symlink')
    assert.equal(fs.readlinkSync(path.join(out, tar0)), externalArchive)
    assert.equal(fs.lstatSync(path.join(out, tar1)).isFile(), true)

    const snap = readPublishedPack(out)
    assert.deepEqual(snap.sums, { [tar0]: v1Sum, [tar1]: s1Sum })
    assert.deepEqual(snap.archives[tar0].bytes, v1Bytes)
  `
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', probe], { encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr || res.stdout)
  assert.deepEqual(listWalEntries(out), [])
})

// ---------------------------------------------------------------------------
// [Pi R4 #21 Part A] Real SIGKILL mid-publication recovers deterministically
// via durable on-disk .pack-tx.json WAL (roll-forward in COMMITTING,
// roll-back in PREPARING or incomplete stage, next publish, and --check).
// ---------------------------------------------------------------------------
test('Pi R4 #21 (WAL crash recovery): real SIGKILL mid-publication recovers via readPublishedPack, recoverPackPublication, next pack, and --check', t => {
  if (process.platform === 'win32') return

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const v1Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'gen-1-slot-0-archive' })
  const v2Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'gen-2-slot-0-archive-after-crash' })
  const s1Bytes = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'gen-2-slot-1-archive' })
  const v1Sum = sha256(v1Bytes)
  const v2Sum = sha256(v2Bytes)
  const s1Sum = sha256(s1Bytes)
  const receipt0v1 = fullReceiptForSlot(0, '1.0.0.line.0', { generation: 1 })
  const receipt0v2 = fullReceiptForSlot(0, '1.0.0.line.0', { generation: 2 })
  const receipt1 = fullReceiptForSlot(1, '1.0.0.line.1', { generation: 2 })

  const tempV1 = makeTempDir(t, 'pi-r4-21-v1-')
  const tempV2 = makeTempDir(t, 'pi-r4-21-v2-')
  const tempS1 = makeTempDir(t, 'pi-r4-21-s1-')
  fs.writeFileSync(path.join(tempV1, tar0), v1Bytes)
  fs.writeFileSync(path.join(tempV2, tar0), v2Bytes)
  fs.writeFileSync(path.join(tempS1, tar1), s1Bytes)

  const spawnMidCommitKill = (outDir, tempDir, sumsObj, admittedArr, killAfterTarget) => {
    const killerScript = `
      import fs from 'node:fs'
      import path from 'node:path'
      import { publishPackArtifacts } from ${JSON.stringify(packUrl)}
      const origRename = fs.renameSync
      fs.renameSync = (from, to) => {
        const res = origRename(from, to)
        if (path.basename(to) === ${JSON.stringify(killAfterTarget)}) {
          // Real untrappable kernel SIGKILL right after renaming tar0 while manifests are still v1!
          process.kill(process.pid, 'SIGKILL')
        }
        return res
      }
      publishPackArtifacts(${JSON.stringify(outDir)}, ${JSON.stringify(tempDir)}, ${JSON.stringify(sumsObj)}, ${JSON.stringify(admittedArr)})
    `
    return spawnSync(process.execPath, ['--input-type=module', '-e', killerScript], { encoding: 'utf8' })
  }

  // --- Scenario A: Real SIGKILL in COMMITTING after tar0 rename -> readPublishedPack rolls forward to 100% consistent v2 ---
  const outRollForward = makeTempDir(t, 'pi-r4-21-rf-')
  publishPackArtifacts(outRollForward, tempV1, { [tar0]: v1Sum }, [receipt0v1])

  const killA = spawnMidCommitKill(outRollForward, tempV2, { [tar0]: v2Sum }, [receipt0v2], tar0)
  assert.equal(killA.signal, 'SIGKILL', 'child publisher must terminate via real SIGKILL')

  // Verify torn on-disk state right after SIGKILL: tar0 is v2, SHA256SUMS.json is still v1, .pack-tx.json is COMMITTING!
  assert.deepEqual(fs.readFileSync(path.join(outRollForward, tar0)), v2Bytes)
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(outRollForward, 'SHA256SUMS.json'), 'utf8')), { [tar0]: v1Sum })
  const txA = JSON.parse(fs.readFileSync(path.join(outRollForward, '.pack-tx.json'), 'utf8'))
  assert.equal(txA.phase, 'COMMITTING')
  assert.equal(fs.existsSync(path.join(outRollForward, '.pack-manifest.lock.owner')), true, 'dead owner sentinel left by SIGKILL')

  // readPublishedPack must reap stale lock, roll forward cleanly to v2, clean WAL, and return verified v2 snapshot!
  const snapA = readPublishedPack(outRollForward)
  assert.deepEqual(snapA.compatibility, [receipt0v2])
  assert.deepEqual(snapA.sums, { [tar0]: v2Sum })
  assert.deepEqual(snapA.archives[tar0].bytes, v2Bytes)
  assert.equal(snapA.archives[tar0].sha256, v2Sum)
  assert.equal(snapA.archives[tar0].sha512, sha512(v2Bytes))
  assert.equal(snapA.archives[tar0].size, v2Bytes.length)
  assert.deepEqual(listWalEntries(outRollForward), [], 'WAL files and dirs must be completely cleaned after recovery')

  // --- Scenario B: Incomplete COMMITTING stage + pre-existing symlink + newly added slot -> recoverPackPublication rolls back cleanly ---
  const outRollBack = makeTempDir(t, 'pi-r4-21-rb-')
  const extDir = makeTempDir(t, 'pi-r4-21-ext-')
  const extV1 = path.join(extDir, 'ext-v1.tgz')
  fs.writeFileSync(extV1, v1Bytes)
  fs.symlinkSync(extV1, path.join(outRollBack, tar0))
  fs.writeFileSync(path.join(outRollBack, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0v1], null, 2) + '\n')
  fs.writeFileSync(path.join(outRollBack, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: v1Sum }, null, 2) + '\n')

  const tempBoth = makeTempDir(t, 'pi-r4-21-both-')
  fs.writeFileSync(path.join(tempBoth, tar0), v2Bytes)
  fs.writeFileSync(path.join(tempBoth, tar1), s1Bytes)

  const killB = spawnMidCommitKill(outRollBack, tempBoth, { [tar0]: v2Sum, [tar1]: s1Sum }, [receipt0v2, receipt1], tar1)
  assert.equal(killB.signal, 'SIGKILL')

  // Simulate incomplete/missing staged SHA256SUMS.json -> cannot roll forward -> must deterministically roll back!
  const txB = JSON.parse(fs.readFileSync(path.join(outRollBack, '.pack-tx.json'), 'utf8'))
  fs.unlinkSync(path.join(outRollBack, txB.stageDir, 'SHA256SUMS.json'))
  assert.equal(fs.lstatSync(path.join(outRollBack, tar0)).isFile(), true, 'tar0 was overwritten with regular file before crash')
  assert.equal(fs.lstatSync(path.join(outRollBack, tar1)).isFile(), true, 'brand-new tar1 existed before crash')

  const recB = recoverPackPublication(outRollBack)
  assert.equal(recB.recovered, true)
  assert.equal(recB.action, 'roll-back')
  assert.equal(fs.lstatSync(path.join(outRollBack, tar0)).isSymbolicLink(), true, 'symlink tar0 must be restored from durable WAL')
  assert.equal(fs.readlinkSync(path.join(outRollBack, tar0)), extV1)
  assert.equal(fs.existsSync(path.join(outRollBack, tar1)), false, 'newly added tar1 must be removed on WAL rollback')
  assert.deepEqual(listWalEntries(outRollBack), [])
  const snapB = readPublishedPack(outRollBack)
  assert.deepEqual(snapB.compatibility, [receipt0v1])
  assert.deepEqual(snapB.sums, { [tar0]: v1Sum })

  // --- Scenario C: SIGKILL during PREPARING phase -> rolls back cleanly ---
  const outPrep = makeTempDir(t, 'pi-r4-21-prep-')
  publishPackArtifacts(outPrep, tempV1, { [tar0]: v1Sum }, [receipt0v1])
  const killPrep = spawnMidCommitKill(outPrep, tempV2, { [tar0]: v2Sum }, [receipt0v2], '.pack-tx.json')
  assert.equal(killPrep.signal, 'SIGKILL')
  const txPrep = JSON.parse(fs.readFileSync(path.join(outPrep, '.pack-tx.json'), 'utf8'))
  assert.equal(txPrep.phase, 'PREPARING')
  const recPrep = recoverPackPublication(outPrep)
  assert.equal(recPrep.recovered, true)
  assert.equal(recPrep.action, 'roll-back')
  assert.deepEqual(listWalEntries(outPrep), [])
  const snapPrep = readPublishedPack(outPrep)
  assert.deepEqual(snapPrep.compatibility, [receipt0v1])
  assert.deepEqual(snapPrep.sums, { [tar0]: v1Sum })

  // --- Scenario D: Next partial publishPackArtifacts recovers interrupted WAL before merging ---
  const outNext = makeTempDir(t, 'pi-r4-21-next-')
  publishPackArtifacts(outNext, tempV1, { [tar0]: v1Sum }, [receipt0v1])
  const killD = spawnMidCommitKill(outNext, tempV2, { [tar0]: v2Sum }, [receipt0v2], tar0)
  assert.equal(killD.signal, 'SIGKILL')

  const mergedD = publishPackArtifacts(outNext, tempS1, { [tar1]: s1Sum }, [receipt1])
  assert.deepEqual(mergedD.admitted, [receipt0v2, receipt1])
  assert.deepEqual(mergedD.sums, { [tar0]: v2Sum, [tar1]: s1Sum })
  assert.deepEqual(listWalEntries(outNext), [])
  const snapD = readPublishedPack(outNext)
  assert.deepEqual(snapD.compatibility, [receipt0v2, receipt1])
  assert.deepEqual(snapD.sums, { [tar0]: v2Sum, [tar1]: s1Sum })

  // --- Scenario E: CLI `--check --out <dir>` automatically runs recoverPackPublication(out) ---
  const freshSlot0 = makeTempDir(t, 'pi-r4-21-fresh0-')
  const freshPub = packLines([0], { out: freshSlot0 })
  const realReceipt0 = freshPub.admitted[0]
  const realTar0 = 'pi-unitflow-' + realReceipt0.packageVersion + '.tgz'
  const realSum0 = freshPub.sums[realTar0]
  const tempCheckV1 = makeTempDir(t, 'pi-r4-21-chk-v1-')
  const tempCheckV2 = makeTempDir(t, 'pi-r4-21-chk-v2-')
  const chkV1Bytes = makeSyntheticTgz({ slot: 0, packageVersion: realReceipt0.packageVersion, marker: 'pre-crash-check-v1' })
  const chkV1Sum = sha256(chkV1Bytes)
  const chkV1Receipt = fullReceiptForSlot(0, realReceipt0.packageVersion, { generation: 1 })
  fs.writeFileSync(path.join(tempCheckV1, realTar0), chkV1Bytes)
  fs.copyFileSync(path.join(freshSlot0, realTar0), path.join(tempCheckV2, realTar0))

  const outCheck = makeTempDir(t, 'pi-r4-21-check-')
  publishPackArtifacts(outCheck, tempCheckV1, { [realTar0]: chkV1Sum }, [chkV1Receipt])
  const killE = spawnMidCommitKill(outCheck, tempCheckV2, { [realTar0]: realSum0 }, [realReceipt0], realTar0)
  assert.equal(killE.signal, 'SIGKILL')
  assert.equal(fs.existsSync(path.join(outCheck, '.pack-tx.json')), true)

  execFileSync(process.execPath, [packCli, '--slots', '0', '--out', outCheck, '--check'], { encoding: 'utf8' })
  assert.deepEqual(listWalEntries(outCheck), [], '--check must recover and clean pending WAL in outDir')
  const snapE = readPublishedPack(outCheck)
  assert.deepEqual(snapE.compatibility, [realReceipt0])
  assert.deepEqual(snapE.sums, { [realTar0]: realSum0 })

  // --- Scenario F: Corrupted .pack-tx.json fails closed with PACK_WAL_CORRUPT ---
  const outCorrupt = makeTempDir(t, 'pi-r4-21-corrupt-')
  publishPackArtifacts(outCorrupt, tempV1, { [tar0]: v1Sum }, [receipt0v1])
  fs.writeFileSync(path.join(outCorrupt, '.pack-tx.json'), '{truncated-wal')
  assert.throws(() => recoverPackPublication(outCorrupt), { code: 'PACK_WAL_CORRUPT' })
  assert.throws(() => readPublishedPack(outCorrupt), { code: 'PACK_WAL_CORRUPT' })
  assert.equal(fs.existsSync(path.join(outCorrupt, '.pack-tx.json')), true, 'corrupt WAL must not be silently deleted')
})

// ---------------------------------------------------------------------------
// [Pi R4 #21 Part B] Cooperating readers using readPublishedPack(outDir)
// coordinate on .pack-manifest.lock and NEVER observe a mixed generation even
// while a writer is paused mid-rename between tar0 and SHA256SUMS.json.
// ---------------------------------------------------------------------------
test('Pi R4 #21 (lock-coordinated reader): readPublishedPack never observes a mixed generation during live publication', async t => {
  const out = makeTempDir(t, 'pi-r4-21-reader-out-')
  const tempV1 = makeTempDir(t, 'pi-r4-21-reader-v1-')
  const tempV2 = makeTempDir(t, 'pi-r4-21-reader-v2-')
  const signalDir = makeTempDir(t, 'pi-r4-21-reader-sig-')

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const v1Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'reader-gen-1-payload' })
  const v2Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'reader-gen-2-payload-updated' })
  const v1Sum = sha256(v1Bytes)
  const v2Sum = sha256(v2Bytes)
  const receipt0v1 = fullReceiptForSlot(0, '1.0.0.line.0', { gen: 1 })
  const receipt0v2 = fullReceiptForSlot(0, '1.0.0.line.0', { gen: 2 })

  fs.writeFileSync(path.join(tempV1, tar0), v1Bytes)
  fs.writeFileSync(path.join(tempV2, tar0), v2Bytes)
  publishPackArtifacts(out, tempV1, { [tar0]: v1Sum }, [receipt0v1])

  const pausedFlag = path.join(signalDir, 'paused')
  const resumeFlag = path.join(signalDir, 'resume')

  const writerScript = `
    import fs from 'node:fs'
    import path from 'node:path'
    import { publishPackArtifacts } from ${JSON.stringify(packUrl)}
    const buf = new Int32Array(new SharedArrayBuffer(4))
    const origRename = fs.renameSync
    fs.renameSync = (from, to) => {
      const res = origRename(from, to)
      if (path.basename(to) === ${JSON.stringify(tar0)}) {
        fs.writeFileSync(${JSON.stringify(pausedFlag)}, '1')
        while (!fs.existsSync(${JSON.stringify(resumeFlag)})) {
          Atomics.wait(buf, 0, 0, 10)
        }
      }
      return res
    }
    publishPackArtifacts(${JSON.stringify(out)}, ${JSON.stringify(tempV2)}, ${JSON.stringify({ [tar0]: v2Sum })}, ${JSON.stringify([receipt0v2])})
  `

  const writer = spawn(process.execPath, ['--input-type=module', '-e', writerScript], {
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let writerStderr = ''
  writer.stderr.on('data', d => { writerStderr += d })

  // Wait until writer has renamed tar0 (v2) into out/ and is paused before renaming manifests!
  const deadline = Date.now() + 10000
  while (!fs.existsSync(pausedFlag)) {
    assert.ok(Date.now() < deadline, 'writer did not reach mid-publish pause: ' + writerStderr)
    await new Promise(resolve => setTimeout(resolve, 10))
  }

  // Confirm we genuinely caught the mid-publish window where uncoordinated raw reads see mixed v2/v1!
  assert.deepEqual(fs.readFileSync(path.join(out, tar0)), v2Bytes)
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8')), { [tar0]: v1Sum })

  // Short-timeout readPublishedPack fails with PACK_MANIFEST_BUSY instead of leaking mixed state.
  assert.throws(
    () => readPublishedPack(out, { lockTimeoutMs: 40 }),
    { code: 'PACK_MANIFEST_BUSY' },
  )

  // Spawn cooperating reader waiting for lock while writer is still paused mid-publish.
  const readerScript = `
    import assert from 'node:assert/strict'
    import { readPublishedPack } from ${JSON.stringify(packUrl)}
    const snap = readPublishedPack(${JSON.stringify(out)}, { lockTimeoutMs: 10000 })
    assert.equal(snap.sums[${JSON.stringify(tar0)}], snap.archives[${JSON.stringify(tar0)}].sha256)
    process.stdout.write(JSON.stringify({
      gen: snap.compatibility[0].gen,
      sum: snap.sums[${JSON.stringify(tar0)}],
      archiveSha256: snap.archives[${JSON.stringify(tar0)}].sha256,
    }))
  `
  const readerPromise = new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', readerScript], {
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = '', stderr = ''
    child.stdout.on('data', d => { stdout += d })
    child.stderr.on('data', d => { stderr += d })
    child.once('error', reject)
    child.once('close', code => resolve({ code, stdout, stderr }))
  })

  await new Promise(resolve => setTimeout(resolve, 100))
  fs.writeFileSync(resumeFlag, '1')

  const [writerCode, readerRes] = await Promise.all([
    new Promise((resolve, reject) => {
      writer.once('error', reject)
      writer.once('close', resolve)
    }),
    readerPromise,
  ])
  assert.equal(writerCode, 0, writerStderr)
  assert.equal(readerRes.code, 0, readerRes.stderr || readerRes.stdout)
  const observed = JSON.parse(readerRes.stdout)
  assert.deepEqual(observed, { gen: 2, sum: v2Sum, archiveSha256: v2Sum })
  assert.deepEqual(listWalEntries(out), [])
})

// ---------------------------------------------------------------------------
// [DSH R7 #7] Rollback under persistent ENOSPC NEVER opens/truncates an
// existing published archive with 'w'; it preserves the durable .pack-tx.json
// WAL intact and recovers deterministically once disk space is restored.
// ---------------------------------------------------------------------------
test('DSH R7 #7: rollback under persistent ENOSPC never truncates published tarballs and recovers cleanly once ENOSPC clears', t => {
  const out = makeTempDir(t, 'pi-r7-7-out-')
  const tempV1 = makeTempDir(t, 'pi-r7-7-v1-')
  const tempV2 = makeTempDir(t, 'pi-r7-7-v2-')

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const v1Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'original-published-tarball-v1-never-truncate' })
  const v2Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'new-published-tarball-v2-during-enospc' })
  const v1Sum = sha256(v1Bytes)
  const v2Sum = sha256(v2Bytes)
  const receipt0v1 = fullReceiptForSlot(0, '1.0.0.line.0', { v: 1 })
  const receipt0v2 = fullReceiptForSlot(0, '1.0.0.line.0', { v: 2 })

  fs.writeFileSync(path.join(tempV1, tar0), v1Bytes)
  fs.writeFileSync(path.join(tempV2, tar0), v2Bytes)
  publishPackArtifacts(out, tempV1, { [tar0]: v1Sum }, [receipt0v1])

  const probe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { publishPackArtifacts, recoverPackPublication, readPublishedPack } from ${JSON.stringify(packUrl)}

    const out = ${JSON.stringify(out)}
    const tempV2 = ${JSON.stringify(tempV2)}
    const tar0 = ${JSON.stringify(tar0)}
    const v1Bytes = Buffer.from(${JSON.stringify(v1Bytes.toString('base64'))}, 'base64')
    const v2Bytes = Buffer.from(${JSON.stringify(v2Bytes.toString('base64'))}, 'base64')
    const v1Sum = ${JSON.stringify(v1Sum)}
    const v2Sum = ${JSON.stringify(v2Sum)}
    const receipt0v1 = ${JSON.stringify(receipt0v1)}
    const receipt0v2 = ${JSON.stringify(receipt0v2)}

    const origOpen = fs.openSync
    const origWrite = fs.writeFileSync
    const origRename = fs.renameSync

    let enospcActive = false
    let truncatingOpenOfPublishedTarget = false
    const fdPaths = new Map()

    fs.openSync = (filePath, flags, mode) => {
      const p = String(filePath)
      const isTruncatingWrite =
        flags === 'w' ||
        flags === 'w+' ||
        (typeof flags === 'number' && Boolean(flags & fs.constants.O_TRUNC))
      if (isTruncatingWrite && path.dirname(p) === out && path.basename(p) === tar0) {
        truncatingOpenOfPublishedTarget = true
      }
      const fd = origOpen(filePath, flags, mode)
      fdPaths.set(fd, p)
      return fd
    }

    fs.writeFileSync = (target, data, options) => {
      const p = typeof target === 'number' ? (fdPaths.get(target) ?? '') : String(target)
      // Fail temp-file restoration of tar0 with persistent ENOSPC (after ABORTING WAL is written).
      if (enospcActive && path.basename(p).startsWith('.' + tar0 + '.')) {
        throw Object.assign(new Error('INJECTED_ENOSPC_ROLLBACK'), { code: 'ENOSPC' })
      }
      return origWrite(target, data, options)
    }

    fs.renameSync = (from, to) => {
      if (path.basename(to) === 'SHA256SUMS.json') {
        enospcActive = true
        throw Object.assign(new Error('INJECTED_EIO_SUMS'), { code: 'EIO' })
      }
      return origRename(from, to)
    }

    let caught
    try {
      publishPackArtifacts(out, tempV2, { [tar0]: v2Sum }, [receipt0v2])
    } catch (err) {
      caught = err
    }
    assert.equal(caught?.code, 'EIO')
    assert.ok(Array.isArray(caught.rollbackErrors) && caught.rollbackErrors.some(e => e?.code === 'ENOSPC'))
    assert.equal(truncatingOpenOfPublishedTarget, false, 'published tarball must NEVER be opened with truncating "w"')

    // Existing published tarball must NOT be truncated to 0 bytes; full v2 bytes stay intact while WAL remains durable!
    assert.deepEqual(fs.readFileSync(path.join(out, tar0)), v2Bytes)
    assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), true, 'durable WAL must stay intact when rollback hits ENOSPC')
    const tx = JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.json'), 'utf8'))
    assert.equal(tx.phase, 'ABORTING')
    assert.equal(fs.existsSync(path.join(out, tx.backupDir, tar0)), true)

    // Clear ENOSPC -> recoverPackPublication deterministically restores tar0 to v1 and cleans WAL!
    enospcActive = false
    const rec = recoverPackPublication(out)
    assert.equal(rec.recovered, true)
    assert.equal(rec.action, 'roll-back')

    const snap = readPublishedPack(out)
    assert.deepEqual(snap.compatibility, [receipt0v1])
    assert.deepEqual(snap.sums, { [tar0]: v1Sum })
    assert.deepEqual(snap.archives[tar0].bytes, v1Bytes)
    assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), false)
  `
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', probe], { encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr || res.stdout)
  assert.deepEqual(listWalEntries(out), [])
})

// ---------------------------------------------------------------------------
// [DSH R7 #17] Never trust caller-supplied staging digests or forged receipt
// digests for incoming OR preserved slots: always compute fresh size, sha256,
// and sha512 directly from the actual archive bytes being published.
// ---------------------------------------------------------------------------
test('DSH R7 #17: rejects forged incoming sums and recomputes fresh size, sha256, and sha512 for both incoming and preserved slots', t => {
  const out = makeTempDir(t, 'pi-r7-17-out-')
  const temp0 = makeTempDir(t, 'pi-r7-17-t0-')
  const temp1 = makeTempDir(t, 'pi-r7-17-t1-')

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const bytes0 = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'actual-staged-bytes-for-slot-0' })
  const bytes1 = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'actual-staged-bytes-for-slot-1-longer' })
  const real0 = { size: bytes0.length, sha256: sha256(bytes0), sha512: sha512(bytes0) }
  const real1 = { size: bytes1.length, sha256: sha256(bytes1), sha512: sha512(bytes1) }

  fs.writeFileSync(path.join(temp0, tar0), bytes0)
  fs.writeFileSync(path.join(temp1, tar1), bytes1)

  // 1) Forged caller-supplied sums[tar0] must be rejected BEFORE touching out/!
  assert.throws(
    () => publishPackArtifacts(
      out,
      temp0,
      { [tar0]: '0'.repeat(64) },
      [fullReceiptForSlot(0, '1.0.0.line.0')],
    ),
    /Staged archive checksum mismatch/,
  )
  assert.equal(fs.existsSync(path.join(out, tar0)), false)
  assert.equal(fs.existsSync(path.join(out, 'SHA256SUMS.json')), false)
  assert.deepEqual(listWalEntries(out), [])

  // 2) Forged size/sha256/sha512 on an incoming receipt must be replaced with freshly computed values from staged bytes!
  const pub0 = publishPackArtifacts(
    out,
    temp0,
    { [tar0]: real0.sha256 },
    [fullReceiptForSlot(0, '1.0.0.line.0', {
      size: 1,
      sha256: 'a'.repeat(64),
      sha512: 'b'.repeat(128),
    })],
  )
  assert.deepEqual(pub0.archives[tar0], real0)
  assert.equal(pub0.admitted[0].size, real0.size)
  assert.equal(pub0.admitted[0].sha256, real0.sha256)
  assert.equal(pub0.admitted[0].sha512, real0.sha512)
  assert.equal(pub0.sums[tar0], real0.sha256)

  // 3) OC R7 P1 #5: Tampering stored digests in PI-COMPATIBILITY.json or SHA256SUMS.json for
  //    preserved slot 0 MUST fail closed with PACK_INTEGRITY_MISMATCH during partial repack of slot 1
  //    rather than silently re-hashing mismatched/damaged retained archives. Once slot 0 manifests are
  //    intact, incoming slot 1's forged receipt digests are replaced with freshly computed values!
  fs.writeFileSync(
    path.join(out, 'PI-COMPATIBILITY.json'),
    JSON.stringify([fullReceiptForSlot(0, '1.0.0.line.0', {
      size: 999999,
      sha256: 'c'.repeat(64),
      sha512: 'd'.repeat(128),
    })], null, 2) + '\n',
  )
  fs.writeFileSync(
    path.join(out, 'SHA256SUMS.json'),
    JSON.stringify({ [tar0]: 'e'.repeat(64) }, null, 2) + '\n',
  )
  assert.throws(
    () => publishPackArtifacts(
      out,
      temp1,
      { [tar1]: real1.sha256 },
      [fullReceiptForSlot(1, '1.0.0.line.1', {
        size: 2,
        sha256: 'f'.repeat(64),
        sha512: '0'.repeat(128),
      })],
    ),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )
  assert.equal(fs.existsSync(path.join(out, tar1)), false)

  // Restore verified slot 0 manifests -> partial pack for slot 1 succeeds and stamps fresh slot 1 digests.
  fs.writeFileSync(
    path.join(out, 'PI-COMPATIBILITY.json'),
    JSON.stringify([fullReceiptForSlot(0, '1.0.0.line.0', {
      size: real0.size,
      sha256: real0.sha256,
      sha512: real0.sha512,
    })], null, 2) + '\n',
  )
  fs.writeFileSync(
    path.join(out, 'SHA256SUMS.json'),
    JSON.stringify({ [tar0]: real0.sha256 }, null, 2) + '\n',
  )

  const pub1 = publishPackArtifacts(
    out,
    temp1,
    { [tar1]: real1.sha256 },
    [fullReceiptForSlot(1, '1.0.0.line.1', {
      size: 2,
      sha256: 'f'.repeat(64),
      sha512: '0'.repeat(128),
    })],
  )
  assert.deepEqual(pub1.archives, { [tar0]: real0, [tar1]: real1 })
  assert.deepEqual(pub1.sums, { [tar0]: real0.sha256, [tar1]: real1.sha256 })
  assert.equal(pub1.admitted[0].size, real0.size)
  assert.equal(pub1.admitted[0].sha256, real0.sha256)
  assert.equal(pub1.admitted[0].sha512, real0.sha512)
  assert.equal(pub1.admitted[1].size, real1.size)
  assert.equal(pub1.admitted[1].sha256, real1.sha256)
  assert.equal(pub1.admitted[1].sha512, real1.sha512)

  const snap = readPublishedPack(out)
  assert.deepEqual(snap.sums, { [tar0]: real0.sha256, [tar1]: real1.sha256 })
  assert.equal(snap.archives[tar0].size, real0.size)
  assert.equal(snap.archives[tar0].sha256, real0.sha256)
  assert.equal(snap.archives[tar0].sha512, real0.sha512)
  assert.equal(snap.archives[tar1].size, real1.size)
  assert.equal(snap.archives[tar1].sha256, real1.sha256)
  assert.equal(snap.archives[tar1].sha512, real1.sha512)
  assert.deepEqual(listWalEntries(out), [])
})

// ---------------------------------------------------------------------------
// End-to-end CLI verification: `pack-line.mjs --all --check` validates all 10
// slots and runs WAL recovery cleanly.
// ---------------------------------------------------------------------------
test('pack-line.mjs --all --check validates all ten slots and leaves dist WAL-clean', () => {
  const stdout = execFileSync(process.execPath, [packCli, '--all', '--check'], { encoding: 'utf8' })
  assert.deepEqual(
    [...stdout.matchAll(/Validated slot (\d)/g)].map(match => Number(match[1])),
    lines.map(row => row.slot),
  )
  assert.deepEqual(listWalEntries(path.join(root, 'dist')), [])
})
