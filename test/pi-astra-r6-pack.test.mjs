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
const distDir = path.join(root, 'dist')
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

function copyValidDist(t, prefix) {
  const dir = makeTempDir(t, prefix)
  for (const name of fs.readdirSync(distDir)) {
    if (name.startsWith('.pack-')) continue
    fs.copyFileSync(path.join(distDir, name), path.join(dir, name))
  }
  return dir
}

// ---------------------------------------------------------------------------
// [Pi R6 P1 #6] Partial publication MUST fail closed with
// PACK_SYMLINK_ALIAS_CONFLICT when a retained symlink aliases an incoming
// archive/manifest with different capitalization on a case-insensitive volume
// (detected per-directory via readdirSync + lstatSync, folded path, AND
// physical (dev, ino)), without breaking case-sensitive distinct files or
// non-aliasing external symlinks.
// ---------------------------------------------------------------------------
test('Pi R6 #6: retained symlink aliasing incoming target with different case on a case-insensitive volume fails closed with PACK_SYMLINK_ALIAS_CONFLICT', t => {
  if (process.platform === 'win32') return

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const tar1Upper = tar1.toUpperCase()
  const oldBytes = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'old-slot-1-payload-before-partial-repack' })
  const newBytes = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'new-slot-1-payload-would-corrupt-aliased-slot-0' })
  const ext0Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'genuinely-separate-external-slot-0-archive' })
  const oldSum = sha256(oldBytes)
  const newSum = sha256(newBytes)
  const ext0Sum = sha256(ext0Bytes)
  const receipt0 = fullReceiptForSlot(0, '1.0.0.line.0')
  const receipt1v1 = fullReceiptForSlot(1, '1.0.0.line.1', { v: 1 })
  const receipt1v2 = fullReceiptForSlot(1, '1.0.0.line.1', { v: 2 })

  const tempNew1 = makeTempDir(t, 'pi-r6-6-new1-')
  fs.writeFileSync(path.join(tempNew1, tar1), newBytes)

  // Fixture dirs for the isolated case-insensitive FS probe
  const outDirectCi = makeTempDir(t, 'pi-r6-6-ci-direct-')
  const outDanglingCi = makeTempDir(t, 'pi-r6-6-ci-dangling-')
  const outMultiHopCi = makeTempDir(t, 'pi-r6-6-ci-hop-')
  const outManifestCi = makeTempDir(t, 'pi-r6-6-ci-manifest-')
  const outNonAliasCi = makeTempDir(t, 'pi-r6-6-ci-ok-')
  const extDir = makeTempDir(t, 'pi-r6-6-ext-')

  // 1) Exact repro: retained slot0 -> SLOT1.TGZ (uppercase) while slot1.tgz exists on disk
  fs.writeFileSync(path.join(outDirectCi, tar1), oldBytes)
  fs.symlinkSync(tar1Upper, path.join(outDirectCi, tar0))
  fs.writeFileSync(path.join(outDirectCi, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0, receipt1v1], null, 2) + '\n')
  fs.writeFileSync(path.join(outDirectCi, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: oldSum, [tar1]: oldSum }, null, 2) + '\n')

  // 2) Dangling pre-commit alias on CI volume: retained slot0 -> SLOT1.TGZ (slot1.tgz absent pre-commit, incoming now!)
  fs.symlinkSync(tar1Upper, path.join(outDanglingCi, tar0))
  fs.writeFileSync(path.join(outDanglingCi, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0], null, 2) + '\n')
  fs.writeFileSync(path.join(outDanglingCi, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: oldSum }, null, 2) + '\n')

  // 3) Multi-hop case-insensitive alias via external symlink: slot0 -> extHop -> SLOT1.TGZ
  fs.writeFileSync(path.join(outMultiHopCi, tar1), oldBytes)
  const extHop = path.join(extDir, 'hop-to-upper-tar1')
  fs.symlinkSync(path.join(outMultiHopCi, tar1Upper), extHop)
  fs.symlinkSync(extHop, path.join(outMultiHopCi, tar0))
  fs.writeFileSync(path.join(outMultiHopCi, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0, receipt1v1], null, 2) + '\n')
  fs.writeFileSync(path.join(outMultiHopCi, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: oldSum, [tar1]: oldSum }, null, 2) + '\n')

  // 4) Case-insensitive manifest alias: retained slot0 -> sha256sums.json (lowercase)
  fs.writeFileSync(path.join(outManifestCi, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: oldSum }, null, 2) + '\n')
  fs.symlinkSync('sha256sums.json', path.join(outManifestCi, tar0))
  fs.writeFileSync(path.join(outManifestCi, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0], null, 2) + '\n')

  // 5) Positive control on CI volume: genuinely non-aliasing external retained symlink slot0 -> ext/separate.tgz
  const extSeparate = path.join(extDir, 'separate-slot-0.tgz')
  fs.writeFileSync(extSeparate, ext0Bytes)
  fs.symlinkSync(extSeparate, path.join(outNonAliasCi, tar0))
  fs.writeFileSync(path.join(outNonAliasCi, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0], null, 2) + '\n')
  fs.writeFileSync(path.join(outNonAliasCi, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: ext0Sum }, null, 2) + '\n')

  const ciDirs = [outDirectCi, outDanglingCi, outMultiHopCi, outManifestCi, outNonAliasCi].map(d => fs.realpathSync(d))

  const probe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { publishPackArtifacts, readPublishedPack } from ${JSON.stringify(packUrl)}

    const ciDirs = new Set(${JSON.stringify(ciDirs)})
    const outDirectCi = ${JSON.stringify(outDirectCi)}
    const outDanglingCi = ${JSON.stringify(outDanglingCi)}
    const outMultiHopCi = ${JSON.stringify(outMultiHopCi)}
    const outManifestCi = ${JSON.stringify(outManifestCi)}
    const outNonAliasCi = ${JSON.stringify(outNonAliasCi)}
    const tempNew1 = ${JSON.stringify(tempNew1)}
    const tar0 = ${JSON.stringify(tar0)}
    const tar1 = ${JSON.stringify(tar1)}
    const oldBytes = Buffer.from(${JSON.stringify(oldBytes.toString('base64'))}, 'base64')
    const newBytes = Buffer.from(${JSON.stringify(newBytes.toString('base64'))}, 'base64')
    const ext0Bytes = Buffer.from(${JSON.stringify(ext0Bytes.toString('base64'))}, 'base64')
    const oldSum = ${JSON.stringify(oldSum)}
    const newSum = ${JSON.stringify(newSum)}
    const ext0Sum = ${JSON.stringify(ext0Sum)}
    const receipt1v2 = ${JSON.stringify(receipt1v2)}

    const origReaddir = fs.readdirSync
    const origLstat = fs.lstatSync
    const origStat = fs.statSync
    const origReadFile = fs.readFileSync
    const origReadlink = fs.readlinkSync
    const origRealpath = fs.realpathSync
    const origRename = fs.renameSync

    // Case-insensitive directory shim for ciDirs (simulates APFS-CI / NTFS / ext4 casefold).
    function resolveCiPath(p) {
      if (typeof p !== 'string') return p
      const abs = path.resolve(p)
      const dir = path.dirname(abs)
      let realDir = dir
      try { realDir = origRealpath(dir) } catch {}
      if (!ciDirs.has(realDir)) return p
      const base = path.basename(abs)
      const exact = path.join(realDir, base)
      try {
        origLstat(exact)
        return p
      } catch (e) {
        if (e?.code !== 'ENOENT') return p
      }
      const lower = base.toLowerCase()
      for (const entry of origReaddir(realDir)) {
        if (entry.toLowerCase() === lower) {
          return path.join(realDir, entry)
        }
      }
      return p
    }

    fs.lstatSync = (p, opts) => origLstat(resolveCiPath(p), opts)
    fs.statSync = (p, opts) => origStat(resolveCiPath(p), opts)
    fs.readFileSync = (p, opts) => typeof p === 'string' ? origReadFile(resolveCiPath(p), opts) : origReadFile(p, opts)
    fs.readlinkSync = (p, opts) => origReadlink(resolveCiPath(p), opts)
    fs.realpathSync = (p, opts) => origRealpath(resolveCiPath(p), opts)
    fs.renameSync = (from, to) => origRename(resolveCiPath(from), resolveCiPath(to))

    // 1) Direct case-insensitive alias slot0 -> SLOT1.TGZ MUST fail closed BEFORE mutating slot1!
    assert.throws(
      () => publishPackArtifacts(outDirectCi, tempNew1, { [tar1]: newSum }, [receipt1v2]),
      { code: 'PACK_SYMLINK_ALIAS_CONFLICT' },
    )
    assert.deepEqual(origReadFile(path.join(outDirectCi, tar1)), oldBytes, 'slot1 must stay untouched on CI alias conflict')
    assert.deepEqual(JSON.parse(origReadFile(path.join(outDirectCi, 'SHA256SUMS.json'), 'utf8')), { [tar0]: oldSum, [tar1]: oldSum })

    // 2) Dangling pre-commit case-insensitive alias slot0 -> SLOT1.TGZ (slot1 absent on disk) MUST fail closed!
    assert.throws(
      () => publishPackArtifacts(outDanglingCi, tempNew1, { [tar1]: newSum }, [receipt1v2]),
      { code: 'PACK_SYMLINK_ALIAS_CONFLICT' },
    )
    assert.equal(fs.existsSync(path.join(outDanglingCi, tar1)), false)

    // 3) Multi-hop case-insensitive alias slot0 -> extHop -> SLOT1.TGZ MUST fail closed!
    assert.throws(
      () => publishPackArtifacts(outMultiHopCi, tempNew1, { [tar1]: newSum }, [receipt1v2]),
      { code: 'PACK_SYMLINK_ALIAS_CONFLICT' },
    )
    assert.deepEqual(origReadFile(path.join(outMultiHopCi, tar1)), oldBytes)

    // 4) Case-insensitive manifest alias slot0 -> sha256sums.json MUST fail closed!
    assert.throws(
      () => publishPackArtifacts(outManifestCi, tempNew1, { [tar1]: newSum }, [receipt1v2]),
      { code: 'PACK_SYMLINK_ALIAS_CONFLICT' },
    )
    assert.equal(fs.existsSync(path.join(outManifestCi, tar1)), false)

    // 5) Positive control: genuinely non-aliasing external retained symlink succeeds on CI volume!
    const ok = publishPackArtifacts(outNonAliasCi, tempNew1, { [tar1]: newSum }, [receipt1v2])
    assert.deepEqual(ok.sums, { [tar0]: ext0Sum, [tar1]: newSum })
    const snap = readPublishedPack(outNonAliasCi)
    assert.equal(snap.verified, true)
    assert.deepEqual(snap.archives[tar0].bytes, ext0Bytes)
    assert.deepEqual(snap.archives[tar1].bytes, newBytes)
  `
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', probe], { encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr || res.stdout)
  for (const dir of [outDirectCi, outDanglingCi, outMultiHopCi, outManifestCi, outNonAliasCi]) {
    assert.deepEqual(listWalEntries(dir), [])
  }

  // 6) Physical (dev, ino) match on a case-SENSITIVE volume via external hard link to incoming slot1.tgz!
  const outInodeAlias = makeTempDir(t, 'pi-r6-6-inode-')
  const extHardlink = path.join(extDir, 'hardlink-to-slot1.tgz')
  fs.writeFileSync(path.join(outInodeAlias, tar1), oldBytes)
  fs.linkSync(path.join(outInodeAlias, tar1), extHardlink)
  fs.symlinkSync(extHardlink, path.join(outInodeAlias, tar0))
  fs.writeFileSync(path.join(outInodeAlias, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0, receipt1v1], null, 2) + '\n')
  fs.writeFileSync(path.join(outInodeAlias, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: oldSum, [tar1]: oldSum }, null, 2) + '\n')
  assert.throws(
    () => publishPackArtifacts(outInodeAlias, tempNew1, { [tar1]: newSum }, [receipt1v2]),
    { code: 'PACK_SYMLINK_ALIAS_CONFLICT' },
  )
  assert.deepEqual(fs.readFileSync(path.join(outInodeAlias, tar1)), oldBytes)

  // 7) Positive control on real case-SENSITIVE volume: separate SLOT1.TGZ file (distinct inode) does NOT false-positive!
  const outCaseSens = makeTempDir(t, 'pi-r6-6-cs-')
  fs.writeFileSync(path.join(outCaseSens, tar1), oldBytes)
  fs.writeFileSync(path.join(outCaseSens, tar1Upper), ext0Bytes)
  const csLower = fs.lstatSync(path.join(outCaseSens, tar1), { bigint: true })
  const csUpper = fs.lstatSync(path.join(outCaseSens, tar1Upper), { bigint: true })
  if (csLower.ino !== csUpper.ino) {
    fs.symlinkSync(tar1Upper, path.join(outCaseSens, tar0))
    fs.writeFileSync(path.join(outCaseSens, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0, receipt1v1], null, 2) + '\n')
    fs.writeFileSync(path.join(outCaseSens, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: ext0Sum, [tar1]: oldSum }, null, 2) + '\n')
    const merged = publishPackArtifacts(outCaseSens, tempNew1, { [tar1]: newSum }, [receipt1v2])
    assert.deepEqual(merged.sums, { [tar0]: ext0Sum, [tar1]: newSum })
    const snapCs = readPublishedPack(outCaseSens)
    assert.equal(snapCs.verified, true)
    assert.deepEqual(snapCs.archives[tar0].bytes, ext0Bytes)
    assert.deepEqual(snapCs.archives[tar1].bytes, newBytes)
  }
})

// ---------------------------------------------------------------------------
// [Pi R6 P2 #9] On read-only distributions (EROFS / EACCES / EPERM), no-WAL
// recoverPackPublication() and readPublishedPack() MUST succeed with zero
// write calls, while rejecting pending .pack-tx.json WALs, active lock owners
// (PACK_LOCK_BUSY), non-ENOENT lstat errors, and mid-read writer races.
// ---------------------------------------------------------------------------
test('Pi R6 #9: recoverPackPublication and readPublishedPack work cleanly on EROFS/EACCES/EPERM read-only packs and fail closed on WAL or active writer', t => {
  const outClean = copyValidDist(t, 'pi-r6-9-clean-')
  const outWithWal = copyValidDist(t, 'pi-r6-9-wal-')
  const outWithOwner = copyValidDist(t, 'pi-r6-9-owner-')
  const outRace = copyValidDist(t, 'pi-r6-9-race-')

  fs.writeFileSync(path.join(outWithWal, '.pack-tx.json'), JSON.stringify({
    version: 1,
    txId: 'ro-wal-tx',
    phase: 'COMMITTING',
    stageDir: '.pack-stage-ro-wal-tx',
    backupDir: '.pack-backup-ro-wal-tx',
    targets: [{ name: 'SHA256SUMS.json', expectedSha256: '0'.repeat(64), preImage: { kind: 'absent' } }],
  }))
  fs.writeFileSync(path.join(outWithOwner, '.pack-manifest.lock.owner'), JSON.stringify({
    host: 'writer-host',
    pid: process.pid,
    token: '11111111-1111-4111-8111-111111111111',
  }))

  const probe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { recoverPackPublication, readPublishedPack } from ${JSON.stringify(packUrl)}

    const outClean = ${JSON.stringify(outClean)}
    const outWithWal = ${JSON.stringify(outWithWal)}
    const outWithOwner = ${JSON.stringify(outWithOwner)}
    const outRace = ${JSON.stringify(outRace)}

    const origOpen = fs.openSync
    const origLstat = fs.lstatSync
    const origReadFile = fs.readFileSync
    const origWriteFile = fs.writeFileSync
    const origMkdir = fs.mkdirSync
    const origUnlink = fs.unlinkSync
    const origRm = fs.rmSync
    const origRename = fs.renameSync
    const origLink = fs.linkSync
    const origSymlink = fs.symlinkSync
    const origChmod = fs.chmodSync

    let roErrorCode = 'EROFS'
    let injectTxLstatEio = false
    let raceMode = null
    let raceTriggered = false
    let bypassRoForWriter = false
    const writeCalls = []

    const recordWrite = (op, target) => {
      writeCalls.push(op + ':' + String(target))
    }

    fs.openSync = (filePath, flags, mode) => {
      const p = String(filePath)
      const isWrite = typeof flags === 'string'
        ? /[wa+]/.test(flags)
        : Boolean(flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_TRUNC))
      if (!bypassRoForWriter && isWrite && [outClean, outWithWal, outWithOwner, outRace].some(d => p.startsWith(d + path.sep) || p === d)) {
        throw Object.assign(new Error(roErrorCode + ': read-only file system, open ' + p), { code: roErrorCode })
      }
      return origOpen(filePath, flags, mode)
    }
    fs.lstatSync = (filePath, opts) => {
      if (injectTxLstatEio && path.basename(String(filePath)) === '.pack-tx.json') {
        throw Object.assign(new Error('INJECTED_TX_LSTAT_EIO'), { code: 'EIO' })
      }
      return origLstat(filePath, opts)
    }
    fs.readFileSync = (filePath, opts) => {
      const res = origReadFile(filePath, opts)
      if (!raceTriggered && raceMode && typeof filePath === 'string' && filePath.startsWith(outRace + path.sep) && filePath.endsWith('.tgz')) {
        raceTriggered = true
        bypassRoForWriter = true
        try {
          if (raceMode === 'owner') {
            origWriteFile(path.join(outRace, '.pack-manifest.lock.owner'), '{"token":"live"}')
          } else if (raceMode === 'wal') {
            origWriteFile(path.join(outRace, '.pack-tx.json'), '{}')
          } else if (raceMode === 'manifest-swap') {
            const compatPath = path.join(outRace, 'PI-COMPATIBILITY.json')
            const raw = origReadFile(compatPath)
            const tmp = compatPath + '.swap'
            origWriteFile(tmp, raw)
            origRename(tmp, compatPath)
          }
        } finally {
          bypassRoForWriter = false
        }
      }
      return res
    }
    fs.writeFileSync = (p, ...rest) => { recordWrite('writeFileSync', p); return origWriteFile(p, ...rest) }
    fs.mkdirSync = (p, ...rest) => { recordWrite('mkdirSync', p); return origMkdir(p, ...rest) }
    fs.unlinkSync = (p, ...rest) => { recordWrite('unlinkSync', p); return origUnlink(p, ...rest) }
    fs.rmSync = (p, ...rest) => { recordWrite('rmSync', p); return origRm(p, ...rest) }
    fs.renameSync = (a, b) => { recordWrite('renameSync', b); return origRename(a, b) }
    fs.linkSync = (a, b) => { recordWrite('linkSync', b); return origLink(a, b) }
    fs.symlinkSync = (a, b, ...rest) => { recordWrite('symlinkSync', b); return origSymlink(a, b, ...rest) }
    fs.chmodSync = (p, ...rest) => { recordWrite('chmodSync', p); return origChmod(p, ...rest) }

    // 1) Clean read-only packs succeed under EROFS, EACCES, and EPERM with ZERO write calls!
    for (const code of ['EROFS', 'EACCES', 'EPERM']) {
      roErrorCode = code
      writeCalls.length = 0
      const rec = recoverPackPublication(outClean)
      assert.deepEqual(rec, { recovered: false, action: 'none', cleanedOrphans: 0 })
      assert.deepEqual(writeCalls, [], 'recoverPackPublication must make zero write calls under ' + code)

      const snap = readPublishedPack(outClean)
      assert.equal(snap.verified, true)
      assert.equal(snap.compatibility.length, 10)
      assert.equal(Object.keys(snap.sums).length, 10)
      assert.equal(Object.keys(snap.archives).length, 10)
      assert.deepEqual(writeCalls, [], 'readPublishedPack must make zero write calls under ' + code)
    }

    // 2) Pending .pack-tx.json WAL on read-only mount MUST fail closed with EROFS!
    roErrorCode = 'EROFS'
    assert.throws(() => recoverPackPublication(outWithWal), err => err?.code === 'EROFS' && err?.walPresent === true)
    assert.throws(() => readPublishedPack(outWithWal), err => err?.code === 'EROFS' && err?.walPresent === true)

    // 3) Non-ENOENT lstat error on .pack-tx.json MUST fail closed with EIO!
    injectTxLstatEio = true
    assert.throws(() => recoverPackPublication(outClean), { code: 'EIO' })
    assert.throws(() => readPublishedPack(outClean), { code: 'EIO' })
    injectTxLstatEio = false

    // 4) Active .pack-manifest.lock.owner on read-only mount MUST fail closed with PACK_LOCK_BUSY!
    assert.throws(() => recoverPackPublication(outWithOwner), { code: 'PACK_LOCK_BUSY' })
    assert.throws(() => readPublishedPack(outWithOwner), { code: 'PACK_LOCK_BUSY' })

    // 5) Mid-read writer appearing during read-only readPublishedPack MUST fail closed on post-read re-check!
    raceMode = 'owner'
    raceTriggered = false
    assert.throws(() => readPublishedPack(outRace), { code: 'PACK_LOCK_BUSY' })
    assert.equal(raceTriggered, true)
    origUnlink(path.join(outRace, '.pack-manifest.lock.owner'))

    raceMode = 'wal'
    raceTriggered = false
    assert.throws(() => readPublishedPack(outRace), err => err?.code === 'EROFS' && err?.walPresent === true)
    assert.equal(raceTriggered, true)
    origUnlink(path.join(outRace, '.pack-tx.json'))

    raceMode = 'manifest-swap'
    raceTriggered = false
    assert.throws(() => readPublishedPack(outRace), { code: 'PACK_LOCK_BUSY' })
    assert.equal(raceTriggered, true)
  `
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', probe], { encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr || res.stdout)

  // Real OS permission test on POSIX (non-root): chmod 0o555 dir + 0o444 files -> EACCES lock fallback works cleanly!
  if (process.platform !== 'win32' && typeof process.getuid === 'function' && process.getuid() !== 0) {
    const osRoDir = copyValidDist(t, 'pi-r6-9-osro-')
    for (const name of fs.readdirSync(osRoDir)) {
      fs.chmodSync(path.join(osRoDir, name), 0o444)
    }
    fs.chmodSync(osRoDir, 0o555)
    try {
      assert.deepEqual(recoverPackPublication(osRoDir), { recovered: false, action: 'none', cleanedOrphans: 0 })
      const snapOsRo = readPublishedPack(osRoDir)
      assert.equal(snapOsRo.verified, true)
      assert.equal(snapOsRo.compatibility.length, 10)
    } finally {
      try { fs.chmodSync(osRoDir, 0o700) } catch {}
      try {
        for (const name of fs.readdirSync(osRoDir)) {
          try { fs.chmodSync(path.join(osRoDir, name), 0o600) } catch {}
        }
      } catch {}
    }
  }
})

// ---------------------------------------------------------------------------
// [Pi R6 P2 #10] `--all --check` and `packLines(..., { check: true, out })`
// MUST fail closed with PACK_MANIFEST_MISSING when an existing distribution
// is missing BOTH PI-COMPATIBILITY.json and SHA256SUMS.json (or either one).
// ---------------------------------------------------------------------------
test('Pi R6 #10: --all --check and packLines({ check: true, out }) fail closed with PACK_MANIFEST_MISSING when both manifests are absent', t => {
  // Exact repro: all 10 tarballs present in out, BOTH PI-COMPATIBILITY.json and SHA256SUMS.json absent!
  const outNoBoth = copyValidDist(t, 'pi-r6-10-noboth-')
  fs.unlinkSync(path.join(outNoBoth, 'PI-COMPATIBILITY.json'))
  fs.unlinkSync(path.join(outNoBoth, 'SHA256SUMS.json'))
  assert.equal(fs.readdirSync(outNoBoth).filter(n => n.endsWith('.tgz')).length, 10)

  assert.throws(
    () => packLines([0], { out: outNoBoth, check: true }),
    { code: 'PACK_MANIFEST_MISSING' },
  )
  const cliNoBoth = spawnSync(process.execPath, [packCli, '--all', '--check', '--out', outNoBoth], { encoding: 'utf8' })
  assert.notEqual(cliNoBoth.status, 0, '--all --check must fail when both manifests are missing')
  assert.match(cliNoBoth.stderr, /PACK_MANIFEST_MISSING/)

  // Missing ONLY PI-COMPATIBILITY.json -> PACK_MANIFEST_MISSING
  const outNoCompat = copyValidDist(t, 'pi-r6-10-nocompat-')
  fs.unlinkSync(path.join(outNoCompat, 'PI-COMPATIBILITY.json'))
  assert.throws(
    () => packLines([0], { out: outNoCompat, check: true }),
    { code: 'PACK_MANIFEST_MISSING' },
  )

  // Missing ONLY SHA256SUMS.json -> PACK_MANIFEST_MISSING
  const outNoSums = copyValidDist(t, 'pi-r6-10-nosums-')
  fs.unlinkSync(path.join(outNoSums, 'SHA256SUMS.json'))
  assert.throws(
    () => packLines([0], { out: outNoSums, check: true }),
    { code: 'PACK_MANIFEST_MISSING' },
  )

  // Empty existing directory -> PACK_MANIFEST_MISSING
  const outEmpty = makeTempDir(t, 'pi-r6-10-empty-')
  assert.throws(
    () => packLines([0], { out: outEmpty, check: true }),
    { code: 'PACK_MANIFEST_MISSING' },
  )

  // Positive control: complete valid 10-slot distribution passes --all --check!
  const outValid = copyValidDist(t, 'pi-r6-10-valid-')
  const okOut = execFileSync(process.execPath, [packCli, '--all', '--check', '--out', outValid], { encoding: 'utf8' })
  assert.deepEqual(
    [...okOut.matchAll(/Validated slot (\d)/g)].map(m => Number(m[1])),
    lines.map(r => r.slot),
  )
})

// ---------------------------------------------------------------------------
// [Pi R6 P2 #11] readPublishedPack() MUST reject duplicate/contradictory slot
// assignments (e.g. slots 0,1,2,3,4,5,6,0,8,9), non-integer/negative slots,
// duplicate archive names, and manifest archive bijection mismatches with
// PACK_INTEGRITY_MISMATCH.
// ---------------------------------------------------------------------------
test('Pi R6 #11: readPublishedPack rejects duplicate slots, duplicate archives, invalid slots, and bijection mismatches with PACK_INTEGRITY_MISMATCH', t => {
  // 1) Exact repro: change row 7's slot from 7 to 0 while keeping all 10 archive hashes valid!
  const outDupSlot = copyValidDist(t, 'pi-r6-11-dupslot-')
  const compatDupSlot = JSON.parse(fs.readFileSync(path.join(outDupSlot, 'PI-COMPATIBILITY.json'), 'utf8'))
  compatDupSlot[7].slot = 0
  fs.writeFileSync(path.join(outDupSlot, 'PI-COMPATIBILITY.json'), JSON.stringify(compatDupSlot, null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outDupSlot),
    { code: 'PACK_INTEGRITY_MISMATCH' },
    'slots 0,1,2,3,4,5,6,0,8,9 must fail closed with PACK_INTEGRITY_MISMATCH',
  )

  // 2) Duplicate archive across distinct slots (slot 0 and slot 1 pointing to same archive)
  const outDupArchive = makeTempDir(t, 'pi-r6-11-duparch-')
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const bytes0 = Buffer.from('dup-archive-payload')
  const sum0 = sha256(bytes0)
  fs.writeFileSync(path.join(outDupArchive, tar0), bytes0)
  fs.writeFileSync(path.join(outDupArchive, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: sum0 }, null, 2) + '\n')
  fs.writeFileSync(path.join(outDupArchive, 'PI-COMPATIBILITY.json'), JSON.stringify([
    { slot: 0, packageVersion: '1.0.0.line.0' },
    { slot: 1, packageVersion: '1.0.0.line.0' },
  ], null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outDupArchive),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )

  // Also test duplicate archive with non-.line. packageVersion so seenArchives check is exercised directly!
  const tarGeneric = 'pi-unitflow-1.0.0.tgz'
  fs.writeFileSync(path.join(outDupArchive, tarGeneric), bytes0)
  fs.writeFileSync(path.join(outDupArchive, 'SHA256SUMS.json'), JSON.stringify({ [tarGeneric]: sum0 }, null, 2) + '\n')
  fs.writeFileSync(path.join(outDupArchive, 'PI-COMPATIBILITY.json'), JSON.stringify([
    { slot: 0, packageVersion: '1.0.0' },
    { slot: 1, packageVersion: '1.0.0' },
  ], null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outDupArchive),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === 'archive',
  )

  // 3) Negative, non-integer, string, and out-of-range slots -> PACK_INTEGRITY_MISMATCH
  const outBadSlot = makeTempDir(t, 'pi-r6-11-badslot-')
  fs.writeFileSync(path.join(outBadSlot, tarGeneric), bytes0)
  fs.writeFileSync(path.join(outBadSlot, 'SHA256SUMS.json'), JSON.stringify({ [tarGeneric]: sum0 }, null, 2) + '\n')
  for (const badSlot of [-1, 0.5, '0', null, 10, 99]) {
    fs.writeFileSync(path.join(outBadSlot, 'PI-COMPATIBILITY.json'), JSON.stringify([
      { slot: badSlot, packageVersion: '1.0.0' },
    ], null, 2) + '\n')
    assert.throws(
      () => readPublishedPack(outBadSlot),
      { code: 'PACK_INTEGRITY_MISMATCH' },
      'invalid slot ' + JSON.stringify(badSlot) + ' must fail closed',
    )
  }

  // 4) Bijection mismatch: extra valid archive in SHA256SUMS.json missing from PI-COMPATIBILITY.json
  const outExtraSum = copyValidDist(t, 'pi-r6-11-extrasum-')
  const compatMinus1 = JSON.parse(fs.readFileSync(path.join(outExtraSum, 'PI-COMPATIBILITY.json'), 'utf8')).slice(0, 9)
  fs.writeFileSync(path.join(outExtraSum, 'PI-COMPATIBILITY.json'), JSON.stringify(compatMinus1, null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outExtraSum),
    { code: 'PACK_INTEGRITY_MISMATCH' },
    'extra SHA256SUMS.json entry missing from PI-COMPATIBILITY.json must fail closed',
  )

  // 5) Bijection mismatch: entry in PI-COMPATIBILITY.json missing from SHA256SUMS.json
  const outMissingSum = copyValidDist(t, 'pi-r6-11-misssum-')
  const sumsMinus1 = JSON.parse(fs.readFileSync(path.join(outMissingSum, 'SHA256SUMS.json'), 'utf8'))
  delete sumsMinus1[Object.keys(sumsMinus1)[0]]
  fs.writeFileSync(path.join(outMissingSum, 'SHA256SUMS.json'), JSON.stringify(sumsMinus1, null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outMissingSum),
    { code: 'PACK_INTEGRITY_MISMATCH' },
    'PI-COMPATIBILITY.json entry missing from SHA256SUMS.json must fail closed',
  )
})

// ---------------------------------------------------------------------------
// [DSH R9 P1 #5] WAL target entries missing explicit preImage MUST throw
// PACK_WAL_CORRUPT and never unlink or mutate existing targets.
// ---------------------------------------------------------------------------
test('DSH R9 P1 #5: WAL target missing explicit preImage throws PACK_WAL_CORRUPT without unlinking existing targets', t => {
  const out = makeTempDir(t, 'dsh-r9-5-out-')
  const temp0 = makeTempDir(t, 'dsh-r9-5-t0-')
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const bytes0 = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'protected-existing-target-must-not-be-unlinked' })
  const sum0 = sha256(bytes0)
  const receipt0 = fullReceiptForSlot(0, '1.0.0.line.0')
  fs.writeFileSync(path.join(temp0, tar0), bytes0)
  publishPackArtifacts(out, temp0, { [tar0]: sum0 }, [receipt0])

  const badTargetEntries = [
    { name: tar0, expectedSha256: sum0 },
    { name: tar0, expectedSha256: sum0, preImage: null },
    { name: tar0, expectedSha256: sum0, preImage: {} },
    { name: tar0, expectedSha256: sum0, preImage: { kind: 'unknown' } },
    { name: tar0, expectedSha256: sum0, prior: { kind: 'absent' } },
  ]

  for (const target of badTargetEntries) {
    for (const phase of ['ABORTING', 'COMMITTING']) {
      fs.writeFileSync(path.join(out, '.pack-tx.json'), JSON.stringify({
        version: 1,
        txId: 'missing-preimage-tx',
        phase,
        stageDir: '.pack-stage-missing-preimage-tx',
        backupDir: '.pack-backup-missing-preimage-tx',
        targets: [target],
      }))
      assert.throws(() => recoverPackPublication(out), { code: 'PACK_WAL_CORRUPT' })
      assert.throws(() => readPublishedPack(out), { code: 'PACK_WAL_CORRUPT' })
      assert.deepEqual(fs.readFileSync(path.join(out, tar0)), bytes0, 'existing target must never be unlinked')
    }
  }
})

// ---------------------------------------------------------------------------
// [DSH R9 P1 #6 & P2 #12] Strict commit-cleanup ordering:
//   (a) COMMITTED WAL + syncDir FIRST (EIO does NOT delete backupDir or return success);
//   (b) Remove backupDir & stageDir + syncDir (EBUSY does NOT unlink .pack-tx.json);
//   (c) ONLY AFTER both dirs are gone, unlink .pack-tx.json + syncDir.
// ---------------------------------------------------------------------------
test('DSH R9 P1 #6 & P2 #12: strict commit-cleanup ordering handles COMMITTED WAL EIO and backupDir EBUSY safely', t => {
  if (process.platform === 'win32') return

  const outCommitEio = makeTempDir(t, 'dsh-r9-6-commiteio-')
  const outBackupEbusy = makeTempDir(t, 'dsh-r9-12-ebusy-')
  const outOrder = makeTempDir(t, 'dsh-r9-order-')
  const tempV1 = makeTempDir(t, 'dsh-r9-v1-')
  const tempV2 = makeTempDir(t, 'dsh-r9-v2-')

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const v1Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'commit-order-v1' })
  const v2Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'commit-order-v2-updated' })
  const v1Sum = sha256(v1Bytes)
  const v2Sum = sha256(v2Bytes)
  const receipt0v1 = fullReceiptForSlot(0, '1.0.0.line.0', { gen: 1 })
  const receipt0v2 = fullReceiptForSlot(0, '1.0.0.line.0', { gen: 2 })

  fs.writeFileSync(path.join(tempV1, tar0), v1Bytes)
  fs.writeFileSync(path.join(tempV2, tar0), v2Bytes)
  for (const d of [outCommitEio, outBackupEbusy, outOrder]) {
    publishPackArtifacts(d, tempV1, { [tar0]: v1Sum }, [receipt0v1])
  }

  const probe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { publishPackArtifacts, recoverPackPublication, readPublishedPack } from ${JSON.stringify(packUrl)}

    const outCommitEio = ${JSON.stringify(outCommitEio)}
    const outBackupEbusy = ${JSON.stringify(outBackupEbusy)}
    const outOrder = ${JSON.stringify(outOrder)}
    const tempV2 = ${JSON.stringify(tempV2)}
    const tar0 = ${JSON.stringify(tar0)}
    const v2Bytes = Buffer.from(${JSON.stringify(v2Bytes.toString('base64'))}, 'base64')
    const v2Sum = ${JSON.stringify(v2Sum)}
    const receipt0v2 = ${JSON.stringify(receipt0v2)}

    const origOpen = fs.openSync
    const origClose = fs.closeSync
    const origFsync = fs.fsyncSync
    const origRename = fs.renameSync
    const origRm = fs.rmSync
    const origUnlink = fs.unlinkSync
    const fdPaths = new Map()

    let mode = null
    let injected = false
    const events = []

    fs.openSync = (p, flags, m) => {
      const fd = origOpen(p, flags, m)
      fdPaths.set(fd, String(p))
      return fd
    }
    fs.closeSync = fd => {
      fdPaths.delete(fd)
      return origClose(fd)
    }
    fs.renameSync = (from, to) => {
      const toStr = String(to)
      if (mode === 'commit-wal-eio' && !injected && path.dirname(toStr) === outCommitEio && path.basename(toStr) === '.pack-tx.json') {
        const payload = JSON.parse(fs.readFileSync(from, 'utf8'))
        if (payload.phase === 'COMMITTED') {
          injected = true
          throw Object.assign(new Error('INJECTED_COMMITTED_WAL_EIO'), { code: 'EIO' })
        }
      }
      const res = origRename(from, to)
      if (mode === 'order' && path.dirname(toStr) === outOrder && path.basename(toStr) === '.pack-tx.json') {
        const tx = JSON.parse(fs.readFileSync(toStr, 'utf8'))
        if (tx.phase === 'COMMITTED') events.push('write-COMMITTED')
      }
      return res
    }
    fs.fsyncSync = fd => {
      const res = origFsync(fd)
      if (mode === 'order' && fdPaths.get(fd) === outOrder && events.length > 0) {
        events.push('syncDir')
      }
      return res
    }
    fs.rmSync = (targetPath, opts) => {
      const p = String(targetPath)
      if (mode === 'backup-ebusy' && !injected && path.dirname(p) === outBackupEbusy && path.basename(p).startsWith('.pack-backup-')) {
        injected = true
        throw Object.assign(new Error('INJECTED_BACKUP_EBUSY'), { code: 'EBUSY' })
      }
      if (mode === 'order' && path.dirname(p) === outOrder) {
        if (path.basename(p).startsWith('.pack-backup-')) events.push('rm-backupDir')
        if (path.basename(p).startsWith('.pack-stage-')) events.push('rm-stageDir')
      }
      return origRm(targetPath, opts)
    }
    fs.unlinkSync = p => {
      const pStr = String(p)
      if (mode === 'order' && path.dirname(pStr) === outOrder && path.basename(pStr) === '.pack-tx.json') {
        events.push('unlink-wal')
      }
      return origUnlink(p)
    }

    // (a) EIO writing COMMITTED WAL: must throw EIO, NOT delete backupDir, and recover cleanly!
    mode = 'commit-wal-eio'
    injected = false
    assert.throws(
      () => publishPackArtifacts(outCommitEio, tempV2, { [tar0]: v2Sum }, [receipt0v2]),
      { code: 'EIO' },
    )
    assert.equal(injected, true)
    mode = null
    const txA = JSON.parse(fs.readFileSync(path.join(outCommitEio, '.pack-tx.json'), 'utf8'))
    assert.equal(txA.phase, 'COMMITTING')
    assert.equal(fs.existsSync(path.join(outCommitEio, txA.backupDir)), true, 'backupDir must NOT be deleted when COMMITTED WAL write fails')
    const recA = recoverPackPublication(outCommitEio)
    assert.equal(recA.recovered, true)
    assert.equal(recA.action, 'roll-forward')
    assert.equal(readPublishedPack(outCommitEio).verified, true)
    assert.deepEqual(fs.readFileSync(path.join(outCommitEio, tar0)), v2Bytes)

    // (b) EBUSY removing backupDir: must throw EBUSY, leave COMMITTED .pack-tx.json intact, and retry cleanly!
    mode = 'backup-ebusy'
    injected = false
    assert.throws(
      () => publishPackArtifacts(outBackupEbusy, tempV2, { [tar0]: v2Sum }, [receipt0v2]),
      { code: 'EBUSY' },
    )
    assert.equal(injected, true)
    mode = null
    const txB = JSON.parse(fs.readFileSync(path.join(outBackupEbusy, '.pack-tx.json'), 'utf8'))
    assert.equal(txB.phase, 'COMMITTED', '.pack-tx.json must remain COMMITTED when backupDir removal fails with EBUSY')
    assert.equal(fs.existsSync(path.join(outBackupEbusy, txB.backupDir)), true)
    const recB = recoverPackPublication(outBackupEbusy)
    assert.equal(recB.recovered, true)
    assert.equal(recB.action, 'finalize-commit')
    assert.equal(fs.existsSync(path.join(outBackupEbusy, '.pack-tx.json')), false)
    assert.equal(fs.existsSync(path.join(outBackupEbusy, txB.backupDir)), false)
    assert.equal(readPublishedPack(outBackupEbusy).verified, true)

    // (c) Verify exact post-commit ordering: write-COMMITTED -> syncDir -> rm-backupDir -> rm-stageDir -> syncDir -> unlink-wal -> syncDir!
    mode = 'order'
    publishPackArtifacts(outOrder, tempV2, { [tar0]: v2Sum }, [receipt0v2])
    mode = null
    assert.deepEqual(events, [
      'write-COMMITTED',
      'syncDir',
      'rm-backupDir',
      'rm-stageDir',
      'syncDir',
      'unlink-wal',
      'syncDir',
    ])
  `
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', probe], { encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr || res.stdout)
  for (const d of [outCommitEio, outBackupEbusy, outOrder]) {
    assert.deepEqual(listWalEntries(d), [])
  }
})

// ---------------------------------------------------------------------------
// [DSH R9 P2 #13] Partial repack when unselected preserved slots exist in
// outDir and PI-COMPATIBILITY.json is missing MUST fail closed with
// PACK_MANIFEST_MISSING instead of emitting mismatched manifests.
// ---------------------------------------------------------------------------
test('DSH R9 P2 #13: partial repack with missing PI-COMPATIBILITY.json and unselected preserved slots fails closed with PACK_MANIFEST_MISSING', t => {
  const out = makeTempDir(t, 'dsh-r9-13-out-')
  const temp0 = makeTempDir(t, 'dsh-r9-13-t0-')
  const temp1 = makeTempDir(t, 'dsh-r9-13-t1-')
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const bytes0 = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'slot-0-existing-archive' })
  const bytes1 = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'slot-1-partial-repack-archive' })
  const sum0 = sha256(bytes0)
  const sum1 = sha256(bytes1)
  const receipt0 = fullReceiptForSlot(0, '1.0.0.line.0')
  const receipt1 = fullReceiptForSlot(1, '1.0.0.line.1')

  fs.writeFileSync(path.join(temp0, tar0), bytes0)
  fs.writeFileSync(path.join(temp1, tar1), bytes1)
  publishPackArtifacts(out, temp0, { [tar0]: sum0 }, [receipt0])

  // Delete PI-COMPATIBILITY.json while slot 0 remains in SHA256SUMS.json and on disk.
  fs.unlinkSync(path.join(out, 'PI-COMPATIBILITY.json'))
  assert.throws(
    () => publishPackArtifacts(out, temp1, { [tar1]: sum1 }, [receipt1]),
    { code: 'PACK_MANIFEST_MISSING' },
  )
  assert.equal(fs.existsSync(path.join(out, tar1)), false, 'tar1 must not be published when PI-COMPATIBILITY.json is missing')
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8')), { [tar0]: sum0 })

  // Delete SHA256SUMS.json too (leaving ONLY unselected tar0 on disk) -> partial repack for slot 1 STILL fails closed!
  fs.unlinkSync(path.join(out, 'SHA256SUMS.json'))
  assert.throws(
    () => publishPackArtifacts(out, temp1, { [tar1]: sum1 }, [receipt1]),
    { code: 'PACK_MANIFEST_MISSING' },
  )
  assert.equal(fs.existsSync(path.join(out, tar1)), false)

  // Positive control: full repack including all existing tarballs (slot 0 + slot 1) succeeds and restores both manifests!
  const tempBoth = makeTempDir(t, 'dsh-r9-13-both-')
  fs.writeFileSync(path.join(tempBoth, tar0), bytes0)
  fs.writeFileSync(path.join(tempBoth, tar1), bytes1)
  publishPackArtifacts(out, tempBoth, { [tar0]: sum0, [tar1]: sum1 }, [receipt0, receipt1])
  const snap = readPublishedPack(out)
  assert.equal(snap.verified, true)
  assert.deepEqual(snap.compatibility.map(r => r.slot), [0, 1])
  assert.deepEqual(snap.sums, { [tar0]: sum0, [tar1]: sum1 })
})

// ---------------------------------------------------------------------------
// [DSH R9 P2 #14] readPublishedPack() validates compatibility host/range
// metadata against compat/lines.json so tampering peer/minor/minimum/verified/
// patches/era/piRange/range/versions/platforms fails closed with
// PACK_INTEGRITY_MISMATCH.
// ---------------------------------------------------------------------------
test('DSH R9 P2 #14: readPublishedPack validates compatibility host/range metadata against compat/lines.json', t => {
  const out = copyValidDist(t, 'dsh-r9-14-out-')
  const compatPath = path.join(out, 'PI-COMPATIBILITY.json')
  const validCompat = JSON.parse(fs.readFileSync(compatPath, 'utf8'))

  // Positive control
  assert.equal(readPublishedPack(out).verified, true)

  const tampers = [
    { label: 'tampered peer range', field: 'peer', mutate: r => { r.peer = '>=0.73.0 <=0.99.99' } },
    { label: 'deleted peer range', field: 'peer', mutate: r => { delete r.peer } },
    { label: 'tampered minor', field: 'minor', mutate: r => { r.minor = '0.99' } },
    { label: 'tampered minimum', field: 'minimum', mutate: r => { r.minimum = '0.73.9' } },
    { label: 'tampered verified', field: 'verified', mutate: r => { r.verified = '0.73.99' } },
    { label: 'tampered era', field: 'era', mutate: r => { r.era = 'legacy' } },
    { label: 'tampered patches', field: 'patches', mutate: r => { r.patches = [0, 1, 2] } },
    { label: 'tampered piAi', field: 'piAi', mutate: r => { r.piAi = '^9.9.9' } },
    { label: 'tampered platforms', field: 'platforms', mutate: r => { r.platforms = ['linux'] } },
    { label: 'tampered protocol', field: 'protocol', mutate: r => { r.protocol = { major: 2, minor: 0 } } },
    { label: 'tampered piRange', field: 'piRange', mutate: r => { r.piRange = '>=0.0.0' } },
    { label: 'tampered range', field: 'range', mutate: r => { r.range = '*' } },
    { label: 'tampered versions', field: 'versions', mutate: r => { r.versions = ['0.73.0', '0.73.99'] } },
  ]

  for (const tc of tampers) {
    const mutated = structuredClone(validCompat)
    tc.mutate(mutated[0])
    fs.writeFileSync(compatPath, JSON.stringify(mutated, null, 2) + '\n')
    assert.throws(
      () => readPublishedPack(out),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === tc.field,
      'must fail closed with PACK_INTEGRITY_MISMATCH for ' + tc.label,
    )
  }

  // Positive control with matching optional piRange / range / versions fields
  const augmented = structuredClone(validCompat)
  augmented[0].piRange = validCompat[0].peer
  augmented[0].range = validCompat[0].peer
  augmented[0].versions = validCompat[0].patches.map(p => validCompat[0].minor + '.' + p)
  fs.writeFileSync(compatPath, JSON.stringify(augmented, null, 2) + '\n')
  assert.equal(readPublishedPack(out).verified, true)
})

// ---------------------------------------------------------------------------
// [DSH R9 P2 #16] WAL backupDir and stageDir MUST strictly match tx.txId so a
// WAL for tx A can NEVER delete tx B's backup/stage directory.
// ---------------------------------------------------------------------------
test('DSH R9 P2 #16: WAL backupDir and stageDir are strictly bound to tx.txId so tx A cannot delete tx B directories', t => {
  const out = makeTempDir(t, 'dsh-r9-16-out-')
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const txBBackup = path.join(out, '.pack-backup-tx-B')
  const txBStage = path.join(out, '.pack-stage-tx-B')
  fs.mkdirSync(txBBackup)
  fs.mkdirSync(txBStage)
  fs.writeFileSync(path.join(txBBackup, 'precious-b-backup'), 'keep-tx-B-backup')
  fs.writeFileSync(path.join(txBStage, 'precious-b-stage'), 'keep-tx-B-stage')

  const badWals = [
    {
      version: 1,
      txId: 'tx-A',
      phase: 'COMMITTED',
      stageDir: '.pack-stage-tx-A',
      backupDir: '.pack-backup-tx-B',
      targets: [{ name: tar0, expectedSha256: '0'.repeat(64), preImage: { kind: 'absent' } }],
    },
    {
      version: 1,
      txId: 'tx-A',
      phase: 'COMMITTED',
      stageDir: '.pack-stage-tx-B',
      backupDir: '.pack-backup-tx-A',
      targets: [{ name: tar0, expectedSha256: '0'.repeat(64), preImage: { kind: 'absent' } }],
    },
  ]

  for (const wal of badWals) {
    fs.writeFileSync(path.join(out, '.pack-tx.json'), JSON.stringify(wal))
    assert.throws(() => recoverPackPublication(out), { code: 'PACK_WAL_CORRUPT' })
    assert.throws(() => readPublishedPack(out), { code: 'PACK_WAL_CORRUPT' })
    assert.equal(fs.readFileSync(path.join(txBBackup, 'precious-b-backup'), 'utf8'), 'keep-tx-B-backup')
    assert.equal(fs.readFileSync(path.join(txBStage, 'precious-b-stage'), 'utf8'), 'keep-tx-B-stage')
  }
})

// ---------------------------------------------------------------------------
// [OC R7 P1 #5] During partial repack, EVERY retained unselected archive's
// measured size + SHA-256 (and SHA-512 if recorded) MUST be verified against
// pre-existing SHA256SUMS.json and PI-COMPATIBILITY.json — failing closed with
// PACK_INTEGRITY_MISMATCH if a retained archive on disk was damaged instead of
// silently re-hashing damaged bytes.
// ---------------------------------------------------------------------------
test('OC R7 P1 #5: partial repack fails closed with PACK_INTEGRITY_MISMATCH if a retained archive on disk is damaged or mismatches recorded size/sha256/sha512', t => {
  const out = makeTempDir(t, 'oc-r7-5-out-')
  const temp0 = makeTempDir(t, 'oc-r7-5-t0-')
  const temp1 = makeTempDir(t, 'oc-r7-5-t1-')
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const bytes0 = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'healthy-retained-slot-0-bytes' })
  const bytes1 = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'incoming-slot-1-bytes' })
  const sum0 = sha256(bytes0)
  const sum1 = sha256(bytes1)
  const receipt0 = fullReceiptForSlot(0, '1.0.0.line.0', {
    size: bytes0.length,
    sha256: sum0,
    sha512: sha512(bytes0),
  })
  const receipt1 = fullReceiptForSlot(1, '1.0.0.line.1')

  fs.writeFileSync(path.join(temp0, tar0), bytes0)
  fs.writeFileSync(path.join(temp1, tar1), bytes1)
  publishPackArtifacts(out, temp0, { [tar0]: sum0 }, [receipt0])

  // 1) Corrupt retained tar0 on disk (bit flip / truncation) while manifests still record original healthy hash.
  const damaged = Buffer.from(bytes0)
  damaged[0] ^= 0xff
  fs.writeFileSync(path.join(out, tar0), damaged)
  assert.throws(
    () => publishPackArtifacts(out, temp1, { [tar1]: sum1 }, [receipt1]),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )
  assert.equal(fs.existsSync(path.join(out, tar1)), false, 'damaged retained archive must abort partial repack before publishing slot 1')
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8')), { [tar0]: sum0 })

  // 2) Restore bytes0 on disk, but corrupt recorded sha512 in PI-COMPATIBILITY.json -> PACK_INTEGRITY_MISMATCH!
  fs.writeFileSync(path.join(out, tar0), bytes0)
  fs.writeFileSync(
    path.join(out, 'PI-COMPATIBILITY.json'),
    JSON.stringify([{ ...receipt0, sha512: '0'.repeat(128) }], null, 2) + '\n',
  )
  assert.throws(
    () => publishPackArtifacts(out, temp1, { [tar1]: sum1 }, [receipt1]),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === 'sha512',
  )
  assert.equal(fs.existsSync(path.join(out, tar1)), false)

  // 3) Corrupt recorded size in PI-COMPATIBILITY.json -> PACK_INTEGRITY_MISMATCH!
  fs.writeFileSync(
    path.join(out, 'PI-COMPATIBILITY.json'),
    JSON.stringify([{ ...receipt0, size: bytes0.length + 1 }], null, 2) + '\n',
  )
  assert.throws(
    () => publishPackArtifacts(out, temp1, { [tar1]: sum1 }, [receipt1]),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === 'size',
  )
  assert.equal(fs.existsSync(path.join(out, tar1)), false)

  // 4) Delete SHA256SUMS.json so retained archive cannot be verified -> PACK_MANIFEST_MISSING!
  fs.writeFileSync(path.join(out, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0], null, 2) + '\n')
  fs.unlinkSync(path.join(out, 'SHA256SUMS.json'))
  assert.throws(
    () => publishPackArtifacts(out, temp1, { [tar1]: sum1 }, [receipt1]),
    { code: 'PACK_MANIFEST_MISSING' },
  )

  // 5) Positive control: restore valid SHA256SUMS.json -> partial repack merges slot 0 + slot 1 cleanly!
  fs.writeFileSync(path.join(out, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: sum0 }, null, 2) + '\n')
  publishPackArtifacts(out, temp1, { [tar1]: sum1 }, [receipt1])
  const snap = readPublishedPack(out)
  assert.equal(snap.verified, true)
  assert.deepEqual(snap.sums, { [tar0]: sum0, [tar1]: sum1 })
})

// ---------------------------------------------------------------------------
// [OC R7 P2 #18] During partial repack, if ANY previously published unselected
// slot in PI-COMPATIBILITY.json or SHA256SUMS.json has a missing archive file
// (ENOENT), FAIL CLOSED with PACK_ARCHIVE_MISSING instead of dropping that slot.
// ---------------------------------------------------------------------------
test('OC R7 P2 #18: partial repack fails closed with PACK_ARCHIVE_MISSING when an unselected retained archive is missing on disk', t => {
  const out = makeTempDir(t, 'oc-r7-18-out-')
  const temp0 = makeTempDir(t, 'oc-r7-18-t0-')
  const temp1 = makeTempDir(t, 'oc-r7-18-t1-')
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const bytes0 = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'slot-0-archive-that-goes-missing' })
  const bytes1 = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'slot-1-incoming-archive' })
  const sum0 = sha256(bytes0)
  const sum1 = sha256(bytes1)
  const receipt0 = fullReceiptForSlot(0, '1.0.0.line.0')
  const receipt1 = fullReceiptForSlot(1, '1.0.0.line.1')

  fs.writeFileSync(path.join(temp0, tar0), bytes0)
  fs.writeFileSync(path.join(temp1, tar1), bytes1)
  publishPackArtifacts(out, temp0, { [tar0]: sum0 }, [receipt0])

  // Delete unselected slot 0 tarball from out/ -> partial repack for slot 1 MUST fail closed with PACK_ARCHIVE_MISSING!
  fs.unlinkSync(path.join(out, tar0))
  assert.throws(
    () => publishPackArtifacts(out, temp1, { [tar1]: sum1 }, [receipt1]),
    { code: 'PACK_ARCHIVE_MISSING', file: tar0 },
  )
  assert.equal(fs.existsSync(path.join(out, tar1)), false, 'slot 1 must not publish when retained slot 0 archive is missing')
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(out, 'PI-COMPATIBILITY.json'), 'utf8')), [receipt0])
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8')), { [tar0]: sum0 })
})

// ---------------------------------------------------------------------------
// [OC R7 P2 #17] readPublishedPack() binds every slot strictly to its expected
// slot-specific archive name so two slots can never share or swap archives.
// ---------------------------------------------------------------------------
test('OC R7 P2 #17: readPublishedPack rejects swapped or non-slot-bound archive filenames with PACK_INTEGRITY_MISMATCH', t => {
  // 1) Swap slot 0 and slot 1 archive packageVersions in a full 10-slot distribution (all hashes & slots unique, but archives swapped!)
  const outSwapped = copyValidDist(t, 'oc-r7-17-swap-')
  const compatSwap = JSON.parse(fs.readFileSync(path.join(outSwapped, 'PI-COMPATIBILITY.json'), 'utf8'))
  const pv0 = compatSwap[0].packageVersion
  compatSwap[0].packageVersion = compatSwap[1].packageVersion
  compatSwap[1].packageVersion = pv0
  fs.writeFileSync(path.join(outSwapped, 'PI-COMPATIBILITY.json'), JSON.stringify(compatSwap, null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outSwapped),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === 'archive',
    'swapped slot 0 / slot 1 archive bindings must fail closed',
  )

  // 2) Arbitrary non-slot-bound packageVersion (missing .line.<slot>) -> PACK_INTEGRITY_MISMATCH!
  const outUnbound = makeTempDir(t, 'oc-r7-17-unbound-')
  const tarGeneric = 'pi-unitflow-1.0.0.tgz'
  const bytes = Buffer.from('unbound-archive-bytes')
  fs.writeFileSync(path.join(outUnbound, tarGeneric), bytes)
  fs.writeFileSync(path.join(outUnbound, 'SHA256SUMS.json'), JSON.stringify({ [tarGeneric]: sha256(bytes) }, null, 2) + '\n')
  fs.writeFileSync(path.join(outUnbound, 'PI-COMPATIBILITY.json'), JSON.stringify([
    { slot: 0, packageVersion: '1.0.0' },
  ], null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outUnbound),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === 'archive',
  )
})

// ---------------------------------------------------------------------------
// [OC R7 P2 #19] WAL validation rejects duplicate or case-colliding target
// entries with PACK_WAL_CORRUPT without mutating targets.
// ---------------------------------------------------------------------------
test('OC R7 P2 #19: WAL validation rejects duplicate and case-colliding target entries with PACK_WAL_CORRUPT', t => {
  const out = makeTempDir(t, 'oc-r7-19-out-')
  const temp0 = makeTempDir(t, 'oc-r7-19-t0-')
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const bytes0 = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'existing-slot-0-protected-from-dup-wal' })
  const sum0 = sha256(bytes0)
  fs.writeFileSync(path.join(temp0, tar0), bytes0)
  publishPackArtifacts(out, temp0, { [tar0]: sum0 }, [fullReceiptForSlot(0, '1.0.0.line.0')])

  const dupCases = [
    // Exact duplicate target name with contradictory preImages
    [
      { name: tar0, expectedSha256: sum0, preImage: { kind: 'absent' } },
      { name: tar0, expectedSha256: '1'.repeat(64), preImage: { kind: 'absent' } },
    ],
    // Case-colliding duplicate target names (tar0 vs TAR0)
    [
      { name: tar0, expectedSha256: sum0, preImage: { kind: 'absent' } },
      { name: tar0.toUpperCase(), expectedSha256: sum0, preImage: { kind: 'absent' } },
    ],
  ]

  for (const targets of dupCases) {
    fs.writeFileSync(path.join(out, '.pack-tx.json'), JSON.stringify({
      version: 1,
      txId: 'dup-wal-targets',
      phase: 'ABORTING',
      stageDir: '.pack-stage-dup-wal-targets',
      backupDir: '.pack-backup-dup-wal-targets',
      targets,
    }))
    assert.throws(() => recoverPackPublication(out), { code: 'PACK_WAL_CORRUPT' })
    assert.throws(() => readPublishedPack(out), { code: 'PACK_WAL_CORRUPT' })
    assert.deepEqual(fs.readFileSync(path.join(out, tar0)), bytes0)
  }
})
