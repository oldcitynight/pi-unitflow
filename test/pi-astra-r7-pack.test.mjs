// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { execFileSync, spawnSync } from 'node:child_process'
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

function expectedPeerRange(line) {
  const ranges = []
  for (const patch of line.patches) {
    if (ranges.at(-1)?.end === patch - 1) ranges.at(-1).end = patch
    else ranges.push({ start: patch, end: patch })
  }
  return ranges.map(({ start, end }) =>
    start === end ? line.minor + '.' + start : '>=' + line.minor + '.' + start + ' <=' + line.minor + '.' + end).join(' || ')
}

function fullReceiptForSlot(slot, packageVersion = '1.0.0.line.' + slot) {
  const line = lines[slot]
  return {
    ...structuredClone(line),
    packageVersion,
    peer: expectedPeerRange(line),
    protocol: { major: 1, minor: 0 },
    platforms: [...manifest.os],
  }
}

function tarHeader(name, size, { typeflag = '0', linkname = '', badChecksum = false } = {}) {
  const hdr = Buffer.alloc(512, 0)
  hdr.write(name, 0, 100, 'utf8')
  hdr.write('0000644\0', 100, 8, 'ascii')
  hdr.write('0000000\0', 108, 8, 'ascii')
  hdr.write('0000000\0', 116, 8, 'ascii')
  hdr.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
  hdr.write('00000000000\0', 136, 12, 'ascii')
  hdr.fill(0x20, 148, 156)
  hdr[156] = typeflag.charCodeAt(0)
  if (linkname) hdr.write(linkname, 157, 100, 'utf8')
  hdr.write('ustar\0', 257, 6, 'ascii')
  hdr.write('00', 263, 2, 'ascii')
  let sum = 0
  for (let i = 0; i < 512; i++) sum += hdr[i]
  if (badChecksum) sum = (sum + 17) & 0o777777
  hdr.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  return hdr
}

function makeTarFromEntries(entries) {
  const chunks = []
  for (const entry of entries) {
    const body = Buffer.isBuffer(entry.content) ? entry.content : Buffer.from(entry.content ?? '', 'utf8')
    chunks.push(tarHeader(entry.name, body.length, entry))
    if (body.length > 0) {
      chunks.push(body)
      const pad = (512 - (body.length % 512)) % 512
      if (pad > 0) chunks.push(Buffer.alloc(pad, 0))
    }
  }
  chunks.push(Buffer.alloc(1024, 0))
  return Buffer.concat(chunks)
}

function makeSyntheticTgz({
  slot,
  packageVersion = '1.0.0.line.' + slot,
  marker = 'v1',
  name = manifest.name,
  pkgOverrides = {},
  compatOverrides = {},
  fullCompat = false,
}) {
  const pkg = {
    name,
    version: packageVersion,
    type: manifest.type,
    os: [...manifest.os],
    engines: structuredClone(manifest.engines),
    peerDependencies: { '@earendil-works/pi-coding-agent': expectedPeerRange(lines[slot]) },
    main: './index.mjs',
    exports: { '.': './index.mjs' },
    pi: { extensions: ['./index.mjs'] },
    piSlot: slot,
    ...pkgOverrides,
  }
  const compat = fullCompat
    ? { ...fullReceiptForSlot(slot, packageVersion), ...compatOverrides }
    : { slot, packageVersion, ...compatOverrides }
  return gzipSync(makeTarFromEntries([
    { name: 'package/package.json', content: JSON.stringify(pkg, null, 2) + '\n' },
    { name: 'package/PI-COMPATIBILITY.json', content: JSON.stringify(compat, null, 2) + '\n' },
    { name: 'package/index.mjs', content: 'export default function ext() {}\n' },
    { name: 'package/marker.txt', content: String(marker) + '\n' },
  ]))
}

// ---------------------------------------------------------------------------
// [Pi R7 P2 #13] `--all --check` and `packLines({ check: true, out })` MUST
// fail closed on nonexistent `--out`, partial distributions (e.g. 1-slot dir
// under 10-slot `--all --check`), swapped archive bodies with updated
// SHA256SUMS.json, and tampered archive payloads that diverge from fresh builds.
// ---------------------------------------------------------------------------
test('Pi R7 #13: --all --check and packLines({ check: true, out }) reject nonexistent out, partial distributions, swapped slot bodies, and drifted archives', t => {
  // (a) Nonexistent explicitly supplied --out directory MUST fail closed!
  const missingParent = makeTempDir(t, 'pi-r7-13-missing-')
  const nonexistentOut = path.join(missingParent, 'does-not-exist-dist')
  assert.throws(
    () => packLines([0], { out: nonexistentOut, check: true }),
    err => err?.code === 'PACK_MANIFEST_MISSING' || err?.code === 'ENOENT',
  )
  const cliMissing = spawnSync(process.execPath, [packCli, '--all', '--check', '--out', nonexistentOut], { encoding: 'utf8' })
  assert.notEqual(cliMissing.status, 0, '--all --check must fail when explicit --out does not exist')
  assert.match(cliMissing.stderr, /PACK_MANIFEST_MISSING|ENOENT/)

  // (b) 1-slot published dir MUST fail 10-slot `--all --check` and 2-slot `--slots 0,1 --check`!
  const outOneSlot = makeTempDir(t, 'pi-r7-13-oneslot-')
  packLines([0], { out: outOneSlot })
  assert.throws(
    () => packLines([0, 1], { out: outOneSlot, check: true }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.slot === 1,
  )
  const cliPartial = spawnSync(process.execPath, [packCli, '--all', '--check', '--out', outOneSlot], { encoding: 'utf8' })
  assert.notEqual(cliPartial.status, 0, '1-slot published dir must fail 10-slot --all --check')
  assert.match(cliPartial.stderr, /PACK_INTEGRITY_MISMATCH/)

  // Positive control: 1-slot published dir passes `--slots 0 --check`!
  const okOne = execFileSync(process.execPath, [packCli, '--slots', '0', '--check', '--out', outOneSlot], { encoding: 'utf8' })
  assert.match(okOne, /Validated slot 0/)

  // (c) Swapping slot 0 and slot 1 archive bodies AND updating SHA256SUMS.json MUST fail closed!
  const outSwapped = makeTempDir(t, 'pi-r7-13-swapped-')
  const pub01 = packLines([0, 1], { out: outSwapped })
  const tar0 = 'pi-unitflow-' + pub01.admitted[0].packageVersion + '.tgz'
  const tar1 = 'pi-unitflow-' + pub01.admitted[1].packageVersion + '.tgz'
  const bytes0 = fs.readFileSync(path.join(outSwapped, tar0))
  const bytes1 = fs.readFileSync(path.join(outSwapped, tar1))
  fs.writeFileSync(path.join(outSwapped, tar0), bytes1)
  fs.writeFileSync(path.join(outSwapped, tar1), bytes0)
  fs.writeFileSync(
    path.join(outSwapped, 'SHA256SUMS.json'),
    JSON.stringify({ [tar0]: sha256(bytes1), [tar1]: sha256(bytes0) }, null, 2) + '\n',
  )

  assert.throws(
    () => readPublishedPack(outSwapped, { verify: true }),
    { code: 'PACK_INTEGRITY_MISMATCH' },
    'readPublishedPack must reject swapped slot 0 / slot 1 bodies even when SHA256SUMS.json matches',
  )
  assert.throws(
    () => packLines([0, 1], { out: outSwapped, check: true }),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )
  const cliSwapped = spawnSync(process.execPath, [packCli, '--slots', '0,1', '--check', '--out', outSwapped], { encoding: 'utf8' })
  assert.notEqual(cliSwapped.status, 0, '--check must reject swapped slot 0 and slot 1 bodies')
  assert.match(cliSwapped.stderr, /PACK_INTEGRITY_MISMATCH/)

  // (d) Valid gzip+tar with matching embedded package.json & PI-COMPATIBILITY.json and matching SHA256SUMS.json,
  //     but differing archive payload from freshly validated slot 0 build -> MUST fail --check with PACK_INTEGRITY_MISMATCH!
  const outDrifted = makeTempDir(t, 'pi-r7-13-drifted-')
  const driftedPkgVersion = pub01.admitted[0].packageVersion
  const driftedBytes = makeSyntheticTgz({
    slot: 0,
    packageVersion: driftedPkgVersion,
    marker: 'tampered-payload-not-matching-fresh-build',
    fullCompat: true,
    pkgOverrides: { peerDependencies: { '@earendil-works/pi-coding-agent': expectedPeerRange(lines[0]) } },
  })
  const tempDrifted = makeTempDir(t, 'pi-r7-13-drift-stage-')
  fs.writeFileSync(path.join(tempDrifted, tar0), driftedBytes)
  publishPackArtifacts(outDrifted, tempDrifted, { [tar0]: sha256(driftedBytes) }, [pub01.admitted[0]])
  // Passes self-consistency readPublishedPack...
  assert.equal(readPublishedPack(outDrifted, { verify: true }).verified, true)
  // ...but MUST fail packLines({ check: true }) because archive SHA-256 diverges from fresh slot 0 build!
  assert.throws(
    () => packLines([0], { out: outDrifted, check: true }),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.slot === 0 && err?.field === 'sha256',
  )
  const cliDrifted = spawnSync(process.execPath, [packCli, '--slots', '0', '--check', '--out', outDrifted], { encoding: 'utf8' })
  assert.notEqual(cliDrifted.status, 0)
  assert.match(cliDrifted.stderr, /PACK_INTEGRITY_MISMATCH/)

  // (e) Positive control: fresh complete 10-slot distribution passes `--all --check --out`!
  const outFull = makeTempDir(t, 'pi-r7-13-full-')
  packLines(lines.map(r => r.slot), { out: outFull })
  const okAll = execFileSync(process.execPath, [packCli, '--all', '--check', '--out', outFull], { encoding: 'utf8' })
  assert.deepEqual(
    [...okAll.matchAll(/Validated slot (\d)/g)].map(m => Number(m[1])),
    lines.map(r => r.slot),
  )
})

// ---------------------------------------------------------------------------
// [Pi R7 P2 #14] `publishPackArtifacts()` MUST validate every incoming AND
// retained compatibility row through `validateCompatibilityRowMetadata()`
// (plus unique slots/archives, slot-bound naming, and bijection with sums)
// BEFORE writing WAL or mutating `out/`, so it NEVER commits a generation
// that `readPublishedPack()` immediately rejects.
// ---------------------------------------------------------------------------
test('Pi R7 #14: publishPackArtifacts rejects invalid incoming peer and invalid retained minor before writing WAL or mutating out', t => {
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const bytes0 = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'r7-14-slot0', fullCompat: true })
  const bytes1 = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'r7-14-slot1', fullCompat: true })
  const sum0 = sha256(bytes0)
  const sum1 = sha256(bytes1)
  const validReceipt0 = fullReceiptForSlot(0)
  const validReceipt1 = fullReceiptForSlot(1)

  const temp0 = makeTempDir(t, 'pi-r7-14-t0-')
  const temp1 = makeTempDir(t, 'pi-r7-14-t1-')
  fs.writeFileSync(path.join(temp0, tar0), bytes0)
  fs.writeFileSync(path.join(temp1, tar1), bytes1)

  // (a) Exact repro 1: incoming slot 0 receipt with invalid `peer: '0.0.0'` (minimal AND full forms)
  const outBadIncoming = makeTempDir(t, 'pi-r7-14-badin-')
  const badIncomingCases = [
    { label: 'minimal receipt with peer 0.0.0', field: 'peer', receipt: { slot: 0, packageVersion: '1.0.0.line.0', peer: '0.0.0' } },
    { label: 'full receipt with peer 0.0.0', field: 'peer', receipt: { ...validReceipt0, peer: '0.0.0' } },
    { label: 'tampered minor', field: 'minor', receipt: { ...validReceipt0, minor: '0.99' } },
    { label: 'tampered minimum', field: 'minimum', receipt: { ...validReceipt0, minimum: '0.73.9' } },
    { label: 'tampered verified', field: 'verified', receipt: { ...validReceipt0, verified: '0.73.99' } },
    { label: 'tampered era', field: 'era', receipt: { ...validReceipt0, era: 'legacy' } },
    { label: 'tampered patches', field: 'patches', receipt: { ...validReceipt0, patches: [0, 1, 2] } },
    { label: 'tampered piAi', field: 'piAi', receipt: { ...validReceipt0, piAi: '^9.9.9' } },
    { label: 'tampered integrity', field: 'integrity', receipt: { ...validReceipt0, integrity: {} } },
    { label: 'tampered protocol', field: 'protocol', receipt: { ...validReceipt0, protocol: { major: 2, minor: 0 } } },
    { label: 'tampered platforms', field: 'platforms', receipt: { ...validReceipt0, platforms: ['linux'] } },
    { label: 'missing core field peer', field: 'peer', receipt: (() => { const r = { ...validReceipt0 }; delete r.peer; return r })() },
    { label: 'mismatched archive field', field: 'archive', receipt: { ...validReceipt0, archive: tar1 } },
    { label: 'non-slot-bound packageVersion', field: 'archive', receipt: { slot: 0, packageVersion: '1.0.0' } },
  ]

  for (const tc of badIncomingCases) {
    assert.throws(
      () => publishPackArtifacts(outBadIncoming, temp0, { [tar0]: sum0 }, [tc.receipt]),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === tc.field,
      'publishPackArtifacts must reject ' + tc.label + ' before committing',
    )
    assert.equal(fs.existsSync(path.join(outBadIncoming, tar0)), false, 'tar0 must not be written on ' + tc.label)
    assert.equal(fs.existsSync(path.join(outBadIncoming, 'PI-COMPATIBILITY.json')), false)
    assert.equal(fs.existsSync(path.join(outBadIncoming, 'SHA256SUMS.json')), false)
    assert.deepEqual(listWalEntries(outBadIncoming), [])
  }

  // Duplicate incoming slots & extra staged file missing from admitted MUST fail closed!
  const tempBoth = makeTempDir(t, 'pi-r7-14-both-')
  fs.writeFileSync(path.join(tempBoth, tar0), bytes0)
  fs.writeFileSync(path.join(tempBoth, tar1), bytes1)
  assert.throws(
    () => publishPackArtifacts(outBadIncoming, temp0, { [tar0]: sum0 }, [validReceipt0, validReceipt0]),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === 'slot',
  )
  assert.throws(
    () => publishPackArtifacts(outBadIncoming, tempBoth, { [tar0]: sum0, [tar1]: sum1 }, [validReceipt0]),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === 'archive',
  )

  // (b) Exact repro 2: partial repack for slot 1 when unselected retained slot 0 has invalid `minor`!
  const outBadRetained = makeTempDir(t, 'pi-r7-14-badret-')
  publishPackArtifacts(outBadRetained, temp0, { [tar0]: sum0 }, [validReceipt0])
  assert.equal(readPublishedPack(outBadRetained).verified, true)

  const corruptedCompat = [{ ...validReceipt0, minor: '0.99' }]
  fs.writeFileSync(path.join(outBadRetained, 'PI-COMPATIBILITY.json'), JSON.stringify(corruptedCompat, null, 2) + '\n')

  assert.throws(
    () => publishPackArtifacts(outBadRetained, temp1, { [tar1]: sum1 }, [validReceipt1]),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === 'minor',
    'partial repack must reject invalid minor on retained unselected row before committing',
  )
  assert.equal(fs.existsSync(path.join(outBadRetained, tar1)), false, 'slot 1 must not be published when retained slot 0 has invalid minor')
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(outBadRetained, 'PI-COMPATIBILITY.json'), 'utf8')), corruptedCompat)
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(outBadRetained, 'SHA256SUMS.json'), 'utf8')), { [tar0]: sum0 })
  assert.deepEqual(listWalEntries(outBadRetained), [])

  // Retained row with invalid `peer` also fails closed!
  const badPeerRetained = [{ ...validReceipt0, peer: '0.0.0' }]
  fs.writeFileSync(path.join(outBadRetained, 'PI-COMPATIBILITY.json'), JSON.stringify(badPeerRetained, null, 2) + '\n')
  assert.throws(
    () => publishPackArtifacts(outBadRetained, temp1, { [tar1]: sum1 }, [validReceipt1]),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === 'peer',
  )
  assert.equal(fs.existsSync(path.join(outBadRetained, tar1)), false)

  // (c) Positive control: restore valid slot 0 metadata -> partial repack merges slot 0 + slot 1 and readPublishedPack succeeds!
  fs.writeFileSync(path.join(outBadRetained, 'PI-COMPATIBILITY.json'), JSON.stringify([validReceipt0], null, 2) + '\n')
  publishPackArtifacts(outBadRetained, temp1, { [tar1]: sum1 }, [validReceipt1])
  const snap = readPublishedPack(outBadRetained, { verify: true })
  assert.equal(snap.verified, true)
  assert.deepEqual(snap.compatibility.map(r => r.slot), [0, 1])
  assert.deepEqual(snap.sums, { [tar0]: sum0, [tar1]: sum1 })
})

// ---------------------------------------------------------------------------
// [DSH R10 P1 #6] `COMMITTED` WAL recovery MUST invoke `syncDirectory(outDir)`
// BEFORE deleting `backupDir` / `stageDir`, guaranteeing the `COMMITTED` WAL
// is durable on disk before removing backups.
// ---------------------------------------------------------------------------
test('DSH R10 #6: COMMITTED WAL recovery syncs outDir BEFORE removing backupDir/stageDir and preserves backups on syncDirectory EIO', t => {
  if (process.platform === 'win32') return

  const out = makeTempDir(t, 'dsh-r10-6-out-')
  const temp0 = makeTempDir(t, 'dsh-r10-6-t0-')
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const bytes0 = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'dsh-r10-6-v1', fullCompat: true })
  const sum0 = sha256(bytes0)
  const receipt0 = fullReceiptForSlot(0)

  fs.writeFileSync(path.join(temp0, tar0), bytes0)
  publishPackArtifacts(out, temp0, { [tar0]: sum0 }, [receipt0])

  // Simulate crash right after renaming COMMITTED .pack-tx.json BEFORE syncDirectory(out) completed:
  const txId = 'committed-durability-tx'
  const stageDirName = '.pack-stage-' + txId
  const backupDirName = '.pack-backup-' + txId
  fs.mkdirSync(path.join(out, stageDirName), { mode: 0o700 })
  fs.mkdirSync(path.join(out, backupDirName), { mode: 0o700 })
  fs.writeFileSync(path.join(out, backupDirName, tar0), bytes0)
  fs.writeFileSync(path.join(out, '.pack-tx.epoch'), JSON.stringify({ seq: 3, txId }) + '\n')
  fs.writeFileSync(path.join(out, '.pack-tx.json'), JSON.stringify({
    version: 1,
    txId,
    phase: 'COMMITTED',
    stageDir: stageDirName,
    backupDir: backupDirName,
    targets: [{
      name: tar0,
      expectedSize: bytes0.length,
      expectedSha256: sum0,
      expectedSha512: sha512(bytes0),
      preImage: { kind: 'absent' },
    }],
  }, null, 2) + '\n')

  const probe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { recoverPackPublication, readPublishedPack } from ${JSON.stringify(packUrl)}

    const out = ${JSON.stringify(out)}
    const stageDirName = ${JSON.stringify(stageDirName)}
    const backupDirName = ${JSON.stringify(backupDirName)}
    const txId = ${JSON.stringify(txId)}

    const origOpen = fs.openSync
    const origClose = fs.closeSync
    const origFsync = fs.fsyncSync
    const origRm = fs.rmSync
    const origUnlink = fs.unlinkSync
    const origRename = fs.renameSync
    const fdPaths = new Map()

    let injectFirstSyncEio = true
    const events = []

    fs.openSync = (p, flags, mode) => {
      const fd = origOpen(p, flags, mode)
      fdPaths.set(fd, String(p))
      return fd
    }
    fs.closeSync = fd => {
      fdPaths.delete(fd)
      return origClose(fd)
    }
    fs.fsyncSync = fd => {
      if (fdPaths.get(fd) === out) {
        if (injectFirstSyncEio) {
          injectFirstSyncEio = false
          events.push('syncDir-EIO')
          throw Object.assign(new Error('INJECTED_COMMITTED_SYNC_EIO'), { code: 'EIO' })
        }
        events.push('syncDir')
      }
      return origFsync(fd)
    }
    fs.rmSync = (targetPath, opts) => {
      const p = String(targetPath)
      if (path.dirname(p) === out) {
        if (path.basename(p) === backupDirName) events.push('rm-backupDir')
        if (path.basename(p) === stageDirName) events.push('rm-stageDir')
      }
      return origRm(targetPath, opts)
    }
    fs.renameSync = (from, to) => {
      const res = origRename(from, to)
      if (path.dirname(String(to)) === out && path.basename(String(to)) === '.pack-tx.epoch') {
        const ep = JSON.parse(fs.readFileSync(to, 'utf8'))
        events.push('epoch-' + ep.seq)
      }
      return res
    }
    fs.unlinkSync = p => {
      if (path.dirname(String(p)) === out && path.basename(String(p)) === '.pack-tx.json') {
        events.push('unlink-wal')
      }
      return origUnlink(p)
    }

    // 1) Pre-cleanup syncDirectory(out) EIO MUST fail BEFORE deleting backupDir or stageDir!
    assert.throws(() => recoverPackPublication(out), { code: 'EIO' })
    assert.deepEqual(events, ['syncDir-EIO'])
    assert.equal(fs.existsSync(path.join(out, backupDirName)), true, 'backupDir must stay intact when COMMITTED pre-cleanup syncDir fails')
    assert.equal(fs.existsSync(path.join(out, stageDirName)), true, 'stageDir must stay intact when COMMITTED pre-cleanup syncDir fails')
    assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), true, 'COMMITTED WAL must stay intact on syncDir failure')
    assert.equal(JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.epoch'), 'utf8')).seq, 3)

    // 2) Once syncDirectory(out) succeeds, exact order MUST be:
    //    syncDir (COMMITTED durable) -> rm-backupDir -> epoch-4 (EVEN) -> rm-stageDir -> syncDir -> unlink-wal -> syncDir!
    events.length = 0
    const rec = recoverPackPublication(out)
    assert.equal(rec.recovered, true)
    assert.equal(rec.action, 'finalize-commit')
    assert.equal(rec.txId, txId)
    assert.deepEqual(events, [
      'syncDir',
      'rm-backupDir',
      'epoch-4',
      'rm-stageDir',
      'syncDir',
      'unlink-wal',
      'syncDir',
    ])
    assert.equal(fs.existsSync(path.join(out, backupDirName)), false)
    assert.equal(fs.existsSync(path.join(out, stageDirName)), false)
    assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), false)
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.epoch'), 'utf8')), { seq: 4, txId })
    assert.equal(readPublishedPack(out, { verify: true }).verified, true)
  `
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', probe], { encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr || res.stdout)
  assert.deepEqual(listWalEntries(out), [])
})

// ---------------------------------------------------------------------------
// [DSH R10 P2 #12] Verified reads (`readPublishedPack({ verify: true })`) AND
// publication (`publishPackArtifacts()`, staged & retained) MUST reject
// plain-text, invalid gzip, corrupt tar, missing/duplicate/symlink embedded
// manifests, and mismatched embedded `name` / `version` / `slot` with
// `PACK_INTEGRITY_MISMATCH`.
// ---------------------------------------------------------------------------
test('DSH R10 #12: readPublishedPack and publishPackArtifacts reject plain-text, non-gzip, corrupt tar, and mismatched embedded manifests with PACK_INTEGRITY_MISMATCH', t => {
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const receipt0 = fullReceiptForSlot(0)
  const receipt1 = fullReceiptForSlot(1)
  const validPkg0 = JSON.stringify({ name: manifest.name, version: '1.0.0.line.0', piSlot: 0 }, null, 2) + '\n'
  const validCompat0 = JSON.stringify(receipt0, null, 2) + '\n'

  const invalidArchives = [
    {
      label: 'plain-text non-gzip .tgz',
      bytes: Buffer.from('not-a-gzip-archive-at-all'),
    },
    {
      label: 'corrupt gzip stream',
      bytes: Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef]),
    },
    {
      label: 'valid gzip wrapping plain text (not tar)',
      bytes: gzipSync(Buffer.from('plain text inside gzip')),
    },
    {
      label: 'valid gzip wrapping empty zero-block tar',
      bytes: gzipSync(Buffer.alloc(1024, 0)),
    },
    {
      label: 'corrupt tar header checksum',
      bytes: gzipSync(makeTarFromEntries([
        { name: 'package/package.json', content: validPkg0, badChecksum: true },
        { name: 'package/PI-COMPATIBILITY.json', content: validCompat0 },
      ])),
    },
    {
      label: 'missing package/package.json',
      bytes: gzipSync(makeTarFromEntries([
        { name: 'package/PI-COMPATIBILITY.json', content: validCompat0 },
      ])),
    },
    {
      label: 'missing package/PI-COMPATIBILITY.json',
      bytes: gzipSync(makeTarFromEntries([
        { name: 'package/package.json', content: validPkg0 },
      ])),
    },
    {
      label: 'symlink package/package.json (non-regular)',
      bytes: gzipSync(makeTarFromEntries([
        { name: 'package/package.json', typeflag: '2', linkname: '/etc/passwd', content: '' },
        { name: 'package/PI-COMPATIBILITY.json', content: validCompat0 },
      ])),
    },
    {
      label: 'duplicate package/package.json shadowing attack',
      bytes: gzipSync(makeTarFromEntries([
        { name: 'package/package.json', content: validPkg0 },
        { name: 'package/package.json', content: JSON.stringify({ name: 'evil', version: '9.9.9' }) },
        { name: 'package/PI-COMPATIBILITY.json', content: validCompat0 },
      ])),
    },
    {
      label: 'mismatched embedded package.json name',
      bytes: makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', name: 'evil-pkg', fullCompat: true }),
    },
    {
      label: 'mismatched embedded package.json version',
      bytes: makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', pkgOverrides: { version: '1.0.0.line.1' }, fullCompat: true }),
    },
    {
      label: 'mismatched embedded package.json piSlot',
      bytes: makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', pkgOverrides: { piSlot: 1 }, fullCompat: true }),
    },
    {
      label: 'mismatched embedded PI-COMPATIBILITY.json slot',
      bytes: makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', compatOverrides: { slot: 1 }, fullCompat: true }),
    },
    {
      label: 'mismatched embedded PI-COMPATIBILITY.json peer',
      bytes: makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', compatOverrides: { peer: '0.0.0' }, fullCompat: true }),
    },
  ]

  // 1) Reject ALL invalid archives in BOTH readPublishedPack({ verify: true }) AND publishPackArtifacts() (staged)!
  for (const tc of invalidArchives) {
    const digest = sha256(tc.bytes)

    // Verified read on hand-written pack directory
    const outRead = makeTempDir(t, 'dsh-r10-12-read-')
    fs.writeFileSync(path.join(outRead, tar0), tc.bytes)
    fs.writeFileSync(path.join(outRead, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0], null, 2) + '\n')
    fs.writeFileSync(path.join(outRead, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: digest }, null, 2) + '\n')
    assert.throws(
      () => readPublishedPack(outRead, { verify: true }),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'readPublishedPack must reject ' + tc.label,
    )

    // Staged archive publication
    const outPub = makeTempDir(t, 'dsh-r10-12-pub-')
    const stagePub = makeTempDir(t, 'dsh-r10-12-stage-')
    fs.writeFileSync(path.join(stagePub, tar0), tc.bytes)
    assert.throws(
      () => publishPackArtifacts(outPub, stagePub, { [tar0]: digest }, [receipt0]),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'publishPackArtifacts must reject staged ' + tc.label,
    )
    assert.equal(fs.existsSync(path.join(outPub, tar0)), false)
    assert.deepEqual(listWalEntries(outPub), [])
  }

  // 2) Retained plain-text archive on disk (even with matching SHA256SUMS.json) MUST fail partial repack!
  const outRetained = makeTempDir(t, 'dsh-r10-12-retained-')
  const plainBytes = Buffer.from('retained-plain-text-not-a-tgz')
  const plainSum = sha256(plainBytes)
  fs.writeFileSync(path.join(outRetained, tar0), plainBytes)
  fs.writeFileSync(path.join(outRetained, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0], null, 2) + '\n')
  fs.writeFileSync(path.join(outRetained, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: plainSum }, null, 2) + '\n')

  const stage1 = makeTempDir(t, 'dsh-r10-12-s1-')
  const validBytes1 = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'valid-s1', fullCompat: true })
  const validSum1 = sha256(validBytes1)
  fs.writeFileSync(path.join(stage1, tar1), validBytes1)

  assert.throws(
    () => publishPackArtifacts(outRetained, stage1, { [tar1]: validSum1 }, [receipt1]),
    { code: 'PACK_INTEGRITY_MISMATCH' },
    'partial repack must reject plain-text retained slot 0 archive',
  )
  assert.equal(fs.existsSync(path.join(outRetained, tar1)), false)
  assert.deepEqual(listWalEntries(outRetained), [])
})

// ---------------------------------------------------------------------------
// [DSH R10 P2 #13] Publisher `.pack-tx.epoch` seqlock (ODD before any target
// rename -> EVEN after commit/rollback before releasing `.pack-manifest.lock`)
// and read-only `readPublishedPack()` 5-attempt seqlock defeating ABA under
// BOTH `verify: true` AND `verify: false`.
// ---------------------------------------------------------------------------
test('DSH R10 #13: publisher .pack-tx.epoch seqlock transitions ODD->EVEN and read-only reader defeats ABA under both verify: true and verify: false', t => {
  if (process.platform === 'win32') return

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const v1Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'seqlock-gen-1', fullCompat: true })
  const v2Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'seqlock-gen-2', fullCompat: true })
  const v1Sum = sha256(v1Bytes)
  const v2Sum = sha256(v2Bytes)
  const receiptV1 = { ...fullReceiptForSlot(0), gen: 1 }
  const receiptV2 = { ...fullReceiptForSlot(0), gen: 2 }

  const tempV1 = makeTempDir(t, 'dsh-r10-13-v1-')
  const tempV2 = makeTempDir(t, 'dsh-r10-13-v2-')
  fs.writeFileSync(path.join(tempV1, tar0), v1Bytes)
  fs.writeFileSync(path.join(tempV2, tar0), v2Bytes)

  // Part A: Verify publisher .pack-tx.epoch ODD->EVEN ordering across commit 1, commit 2, and rollback 3!
  const outPub = makeTempDir(t, 'dsh-r10-13-pub-')
  const pubProbe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { publishPackArtifacts } from ${JSON.stringify(packUrl)}

    const out = ${JSON.stringify(outPub)}
    const tempV1 = ${JSON.stringify(tempV1)}
    const tempV2 = ${JSON.stringify(tempV2)}
    const tar0 = ${JSON.stringify(tar0)}
    const v1Sum = ${JSON.stringify(v1Sum)}
    const v2Sum = ${JSON.stringify(v2Sum)}
    const receiptV1 = ${JSON.stringify(receiptV1)}
    const receiptV2 = ${JSON.stringify(receiptV2)}

    const origRename = fs.renameSync
    const origUnlink = fs.unlinkSync
    const trace = []
    let failOnSums = false

    fs.renameSync = (from, to) => {
      const toStr = String(to)
      const base = path.basename(toStr)
      if (path.dirname(toStr) === out) {
        if (failOnSums && base === 'SHA256SUMS.json') {
          trace.push('fail-sums')
          throw Object.assign(new Error('INJECTED_SUMS_EIO'), { code: 'EIO' })
        }
        if (base === '.pack-tx.epoch') {
          const ep = JSON.parse(fs.readFileSync(from, 'utf8'))
          const lockHeld = fs.existsSync(path.join(out, '.pack-manifest.lock.owner'))
          trace.push('epoch:' + ep.seq + ':lock=' + lockHeld)
        } else if (base === tar0 || base === 'PI-COMPATIBILITY.json' || base === 'SHA256SUMS.json') {
          const ep = JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.epoch'), 'utf8'))
          assert.equal(ep.seq % 2, 1, 'epoch MUST already be ODD before renaming target ' + base)
          trace.push('target:' + base + ':seq=' + ep.seq)
        }
      }
      return origRename(from, to)
    }
    fs.unlinkSync = p => {
      if (path.dirname(String(p)) === out && path.basename(String(p)) === '.pack-manifest.lock.owner') {
        const ep = JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.epoch'), 'utf8'))
        trace.push('unlock:seq=' + ep.seq)
      }
      return origUnlink(p)
    }

    // 1) First publish: absent -> odd 1 (before target renames) -> even 2 (before unlock)
    publishPackArtifacts(out, tempV1, { [tar0]: v1Sum }, [receiptV1])
    assert.equal(trace[0], 'epoch:1:lock=true')
    assert.ok(trace.includes('target:' + tar0 + ':seq=1'))
    assert.ok(trace.indexOf('epoch:2:lock=true') < trace.indexOf('unlock:seq=2'))
    assert.equal(JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.epoch'), 'utf8')).seq, 2)

    // 2) Second publish: 2 -> odd 3 -> even 4
    trace.length = 0
    publishPackArtifacts(out, tempV2, { [tar0]: v2Sum }, [receiptV2])
    assert.equal(trace[0], 'epoch:3:lock=true')
    assert.ok(trace.includes('target:' + tar0 + ':seq=3'))
    assert.ok(trace.indexOf('epoch:4:lock=true') < trace.indexOf('unlock:seq=4'))
    assert.equal(JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.epoch'), 'utf8')).seq, 4)

    // 3) Third publish fails on SHA256SUMS.json and rolls back: 4 -> odd 5 -> even 6 (before unlock)
    trace.length = 0
    failOnSums = true
    assert.throws(() => publishPackArtifacts(out, tempV1, { [tar0]: v1Sum }, [receiptV1]), { code: 'EIO' })
    failOnSums = false
    assert.equal(trace[0], 'epoch:5:lock=true')
    assert.ok(trace.includes('fail-sums'))
    assert.ok(trace.indexOf('epoch:6:lock=true') < trace.indexOf('unlock:seq=6'))
    assert.equal(JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.epoch'), 'utf8')).seq, 6)
  `
  const pubRes = spawnSync(process.execPath, ['--input-type=module', '-e', pubProbe], { encoding: 'utf8' })
  assert.equal(pubRes.status, 0, pubRes.stderr || pubRes.stdout)
  assert.deepEqual(listWalEntries(outPub), [])

  // Part B: Read-only readPublishedPack() seqlock ABA defense under BOTH verify: false AND verify: true!
  const outRo = makeTempDir(t, 'dsh-r10-13-ro-')
  publishPackArtifacts(outRo, tempV1, { [tar0]: v1Sum }, [receiptV1])

  const roProbe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { publishPackArtifacts, readPublishedPack, recoverPackPublication } from ${JSON.stringify(packUrl)}

    const outRo = ${JSON.stringify(outRo)}
    const tempV1 = ${JSON.stringify(tempV1)}
    const tempV2 = ${JSON.stringify(tempV2)}
    const tar0 = ${JSON.stringify(tar0)}
    const v1Sum = ${JSON.stringify(v1Sum)}
    const v2Sum = ${JSON.stringify(v2Sum)}
    const receiptV1 = ${JSON.stringify(receiptV1)}
    const receiptV2 = ${JSON.stringify(receiptV2)}

    const origOpen = fs.openSync
    const origReadFile = fs.readFileSync
    const origWriteFile = fs.writeFileSync
    const origRename = fs.renameSync
    const origStat = fs.statSync

    let roActive = true
    let mode = null
    let triggerCount = 0
    let maxTriggers = 0

    // Intercept write opens on outRo when roActive is true (simulating EROFS read-only reader).
    fs.openSync = (filePath, flags, modeArg) => {
      const p = String(filePath)
      const isWrite = typeof flags === 'string'
        ? /[wa+]/.test(flags)
        : Boolean(flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_TRUNC))
      if (roActive && isWrite && (p === outRo || p.startsWith(outRo + path.sep))) {
        throw Object.assign(new Error('EROFS: read-only file system, open ' + p), { code: 'EROFS' })
      }
      return origOpen(filePath, flags, modeArg)
    }

    // Intercept PI-COMPATIBILITY.json reads to inject concurrent publication / ABA between
    // PI-COMPATIBILITY.json and SHA256SUMS.json!
    fs.readFileSync = (filePath, opts) => {
      const result = origReadFile(filePath, opts)
      if (
        roActive &&
        mode &&
        triggerCount < maxTriggers &&
        typeof filePath === 'string' &&
        filePath === path.join(outRo, 'PI-COMPATIBILITY.json')
      ) {
        triggerCount++
        roActive = false
        try {
          if (mode === 'publish-gen2-once') {
            // Live writer commits Gen 2 mid-read (between reading compat and sums)!
            publishPackArtifacts(outRo, tempV2, { [tar0]: v2Sum }, [receiptV2])
          } else if (mode === 'aba-same-manifest-identity') {
            // Extreme ABA: Gen 1 -> Gen 2 -> Gen 1, then spoof stat identity on compat/sums
            // while .pack-tx.epoch advances! Only the seqlock defeats this!
            publishPackArtifacts(outRo, tempV2, { [tar0]: v2Sum }, [receiptV2])
            publishPackArtifacts(outRo, tempV1, { [tar0]: v1Sum }, [receiptV1])
          } else if (mode === 'always-publish-flip') {
            const toV2 = (triggerCount % 2) === 1
            publishPackArtifacts(
              outRo,
              toV2 ? tempV2 : tempV1,
              { [tar0]: toV2 ? v2Sum : v1Sum },
              [toV2 ? receiptV2 : receiptV1],
            )
          } else if (mode === 'same-payload-epoch-rename') {
            // Re-rename identical .pack-tx.epoch payload to a brand-new inode (dev, ino changes!)
            const epPath = path.join(outRo, '.pack-tx.epoch')
            const raw = origReadFile(epPath)
            const tmp = epPath + '.aba'
            origWriteFile(tmp, raw)
            origRename(tmp, epPath)
          }
        } finally {
          roActive = true
        }
      }
      return result
    }

    // 1) Concurrent Gen1 -> Gen2 publication mid-read under verify: false:
    //    Reader MUST detect epoch change, retry, and return pure Gen 2 (NEVER Gen 1 compat + Gen 2 sums)!
    mode = 'publish-gen2-once'
    triggerCount = 0
    maxTriggers = 1
    const snapUnverified = readPublishedPack(outRo, { verify: false })
    assert.equal(triggerCount, 1)
    assert.equal(snapUnverified.verified, false)
    assert.equal(snapUnverified.compatibility[0].gen, 2, 'must retry and return consistent Gen 2 compat')
    assert.equal(snapUnverified.sums[tar0], v2Sum, 'must match Gen 2 sums (never mixed with Gen 1)')

    // Reset back to Gen 1 for next check
    roActive = false
    publishPackArtifacts(outRo, tempV1, { [tar0]: v1Sum }, [receiptV1])
    roActive = true

    // 2) Concurrent Gen1 -> Gen2 publication mid-read under verify: true:
    //    Even though Attempt 1 sees mismatched compat/sums, seqlock retries and returns verified Gen 2!
    mode = 'publish-gen2-once'
    triggerCount = 0
    maxTriggers = 1
    const snapVerified = readPublishedPack(outRo, { verify: true })
    assert.equal(triggerCount, 1)
    assert.equal(snapVerified.verified, true)
    assert.equal(snapVerified.compatibility[0].gen, 2)
    assert.equal(snapVerified.sums[tar0], v2Sum)
    assert.equal(snapVerified.archives[tar0].sha256, v2Sum)

    // 3) Extreme ABA with forged identical manifest stat (dev, ino, mtimeNs, ctimeNs, size) under verify: false:
    //    Even if manifest stats appear identical before and after, .pack-tx.epoch change defeats ABA!
    const frozenCompatStat = origStat(path.join(outRo, 'PI-COMPATIBILITY.json'), { bigint: true })
    const frozenSumsStat = origStat(path.join(outRo, 'SHA256SUMS.json'), { bigint: true })
    const origStatFn = fs.statSync
    let freezeManifestStats = true
    fs.statSync = (p, opts) => {
      if (freezeManifestStats && opts?.bigint) {
        if (String(p) === path.join(outRo, 'PI-COMPATIBILITY.json')) return frozenCompatStat
        if (String(p) === path.join(outRo, 'SHA256SUMS.json')) return frozenSumsStat
      }
      return origStatFn(p, opts)
    }

    // Persistent ABA across all 5 attempts under verify: false -> MUST throw PACK_LOCK_BUSY!
    mode = 'aba-same-manifest-identity'
    triggerCount = 0
    maxTriggers = 10
    assert.throws(
      () => readPublishedPack(outRo, { verify: false }),
      { code: 'PACK_LOCK_BUSY' },
      'seqlock must defeat ABA across all 5 attempts even with verify: false and frozen manifest stats',
    )
    assert.equal(triggerCount, 5, 'must attempt exactly 5 seqlock retries before throwing PACK_LOCK_BUSY')

    // Persistent ABA across all 5 attempts under verify: true -> MUST throw PACK_LOCK_BUSY!
    triggerCount = 0
    maxTriggers = 10
    assert.throws(
      () => readPublishedPack(outRo, { verify: true }),
      { code: 'PACK_LOCK_BUSY' },
      'seqlock must defeat ABA across all 5 attempts with verify: true',
    )
    assert.equal(triggerCount, 5)

    // Same-payload epoch rename (only inode changes) across 5 attempts -> MUST throw PACK_LOCK_BUSY!
    mode = 'same-payload-epoch-rename'
    triggerCount = 0
    maxTriggers = 10
    assert.throws(
      () => readPublishedPack(outRo, { verify: false }),
      { code: 'PACK_LOCK_BUSY' },
      'same-payload epoch rename changing (dev, ino) must be rejected by seqlock',
    )
    assert.equal(triggerCount, 5)

    freezeManifestStats = false
    fs.statSync = origStatFn

    // 4) Persistent concurrent flip across all 5 attempts -> throws PACK_LOCK_BUSY under verify: false & verify: true!
    mode = 'always-publish-flip'
    for (const verify of [false, true]) {
      triggerCount = 0
      maxTriggers = 10
      assert.throws(
        () => readPublishedPack(outRo, { verify }),
        { code: 'PACK_LOCK_BUSY' },
      )
      assert.equal(triggerCount, 5)
    }

    // 5) Static ODD .pack-tx.epoch on read-only mount -> BOTH verify: true, verify: false, and recoverPackPublication throw PACK_LOCK_BUSY!
    mode = null
    roActive = false
    const epPath = path.join(outRo, '.pack-tx.epoch')
    const savedEpoch = origReadFile(epPath)
    origWriteFile(epPath, JSON.stringify({ seq: 99, txId: 'active-odd-tx' }) + '\\n')
    roActive = true

    assert.throws(() => readPublishedPack(outRo, { verify: true }), { code: 'PACK_LOCK_BUSY' })
    assert.throws(() => readPublishedPack(outRo, { verify: false }), { code: 'PACK_LOCK_BUSY' })
    assert.throws(() => recoverPackPublication(outRo), { code: 'PACK_LOCK_BUSY' })

    // 6) Malformed .pack-tx.epoch fails closed with PACK_WAL_CORRUPT!
    roActive = false
    origWriteFile(epPath, '{corrupt-epoch')
    roActive = true
    assert.throws(() => readPublishedPack(outRo, { verify: true }), { code: 'PACK_WAL_CORRUPT' })
    assert.throws(() => readPublishedPack(outRo, { verify: false }), { code: 'PACK_WAL_CORRUPT' })

    // 7) Restore EVEN .pack-tx.epoch -> quiescent read-only reads succeed cleanly under both verify: true and verify: false!
    roActive = false
    origWriteFile(epPath, savedEpoch)
    roActive = true
    const cleanV = readPublishedPack(outRo, { verify: true })
    assert.equal(cleanV.verified, true)
    const cleanU = readPublishedPack(outRo, { verify: false })
    assert.equal(cleanU.verified, false)
  `
  const roRes = spawnSync(process.execPath, ['--input-type=module', '-e', roProbe], { encoding: 'utf8' })
  assert.equal(roRes.status, 0, roRes.stderr || roRes.stdout)
  assert.deepEqual(listWalEntries(outRo), [])
})
