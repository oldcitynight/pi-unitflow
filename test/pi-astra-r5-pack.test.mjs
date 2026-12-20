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
// [Pi R5 #1] Post-commit cleanup errors (including final syncDir EIO after
// WAL + backup removal, backup-dir rmSync EIO, and pre-unlink syncDir EIO)
// MUST NEVER enter rollback, delete committed targets, or write ABORTING WAL.
// ---------------------------------------------------------------------------
test('Pi R5 #1: post-commit final syncDir EIO after WAL+backup removal never rolls back committed targets or writes ABORTING WAL', t => {
  if (process.platform === 'win32') return

  const outFinalSync = makeTempDir(t, 'pi-r5-1-finalsync-')
  const outBackupRm = makeTempDir(t, 'pi-r5-1-backuprm-')
  const outPreUnlinkSync = makeTempDir(t, 'pi-r5-1-preunlink-')
  const outPreCommitSync = makeTempDir(t, 'pi-r5-1-precommit-')
  const tempV1 = makeTempDir(t, 'pi-r5-1-v1-')
  const tempV2 = makeTempDir(t, 'pi-r5-1-v2-')

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const v1Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'slot-0-generation-1-archive' })
  const v2Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'slot-0-generation-2-replacement-archive' })
  const s1Bytes = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'slot-1-brand-new-archive-bytes' })
  const v1Sum = sha256(v1Bytes)
  const v2Sum = sha256(v2Bytes)
  const s1Sum = sha256(s1Bytes)
  const receipt0v1 = fullReceiptForSlot(0, '1.0.0.line.0', { gen: 1 })
  const receipt0v2 = fullReceiptForSlot(0, '1.0.0.line.0', { gen: 2 })
  const receipt1 = fullReceiptForSlot(1, '1.0.0.line.1', { gen: 2 })

  fs.writeFileSync(path.join(tempV1, tar0), v1Bytes)
  fs.writeFileSync(path.join(tempV2, tar0), v2Bytes)
  fs.writeFileSync(path.join(tempV2, tar1), s1Bytes)

  for (const dir of [outFinalSync, outBackupRm, outPreUnlinkSync, outPreCommitSync]) {
    publishPackArtifacts(dir, tempV1, { [tar0]: v1Sum }, [receipt0v1])
  }

  const probe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { publishPackArtifacts, recoverPackPublication, readPublishedPack } from ${JSON.stringify(packUrl)}

    const outFinalSync = ${JSON.stringify(outFinalSync)}
    const outBackupRm = ${JSON.stringify(outBackupRm)}
    const outPreUnlinkSync = ${JSON.stringify(outPreUnlinkSync)}
    const outPreCommitSync = ${JSON.stringify(outPreCommitSync)}
    const tempV2 = ${JSON.stringify(tempV2)}
    const tar0 = ${JSON.stringify(tar0)}
    const tar1 = ${JSON.stringify(tar1)}
    const v1Bytes = Buffer.from(${JSON.stringify(v1Bytes.toString('base64'))}, 'base64')
    const v2Bytes = Buffer.from(${JSON.stringify(v2Bytes.toString('base64'))}, 'base64')
    const s1Bytes = Buffer.from(${JSON.stringify(s1Bytes.toString('base64'))}, 'base64')
    const v1Sum = ${JSON.stringify(v1Sum)}
    const v2Sum = ${JSON.stringify(v2Sum)}
    const s1Sum = ${JSON.stringify(s1Sum)}
    const receipt0v1 = ${JSON.stringify(receipt0v1)}
    const receipt0v2 = ${JSON.stringify(receipt0v2)}
    const receipt1 = ${JSON.stringify(receipt1)}

    const origOpen = fs.openSync
    const origFsync = fs.fsyncSync
    const origClose = fs.closeSync
    const origRm = fs.rmSync
    const fdPaths = new Map()

    let mode = null
    let injected = false

    fs.openSync = (filePath, flags, fileMode) => {
      const fd = origOpen(filePath, flags, fileMode)
      fdPaths.set(fd, String(filePath))
      return fd
    }
    fs.closeSync = fd => {
      fdPaths.delete(fd)
      return origClose(fd)
    }
    fs.fsyncSync = fd => {
      const p = fdPaths.get(fd) ?? ''
      if (!injected && mode === 'final-sync-after-wal-removal' && p === outFinalSync) {
        const walGone = !fs.existsSync(path.join(outFinalSync, '.pack-tx.json'))
        const backupsGone = fs.readdirSync(outFinalSync).every(n => !n.startsWith('.pack-backup-') && !n.startsWith('.pack-stage-'))
        const targetsPublished = fs.existsSync(path.join(outFinalSync, tar1))
        if (walGone && backupsGone && targetsPublished) {
          injected = true
          throw Object.assign(new Error('INJECTED_FINAL_SYNCDIR_EIO'), { code: 'EIO' })
        }
      }
      if (!injected && mode === 'pre-unlink-sync-after-dirs-removed' && p === outPreUnlinkSync) {
        const walPath = path.join(outPreUnlinkSync, '.pack-tx.json')
        const dirsGone = fs.readdirSync(outPreUnlinkSync).every(n => !n.startsWith('.pack-backup-') && !n.startsWith('.pack-stage-'))
        if (dirsGone && fs.existsSync(walPath)) {
          const tx = JSON.parse(fs.readFileSync(walPath, 'utf8'))
          if (tx.phase === 'COMMITTED') {
            injected = true
            throw Object.assign(new Error('INJECTED_PRE_UNLINK_SYNC_EIO'), { code: 'EIO' })
          }
        }
      }
      if (!injected && mode === 'pre-commit-sync-before-committed' && p === outPreCommitSync) {
        const walPath = path.join(outPreCommitSync, '.pack-tx.json')
        if (fs.existsSync(walPath) && fs.existsSync(path.join(outPreCommitSync, tar1))) {
          const tx = JSON.parse(fs.readFileSync(walPath, 'utf8'))
          if (tx.phase === 'COMMITTING') {
            injected = true
            throw Object.assign(new Error('INJECTED_PRE_COMMIT_SYNC_EIO'), { code: 'EIO' })
          }
        }
      }
      return origFsync(fd)
    }
    fs.rmSync = (targetPath, options) => {
      if (!injected && mode === 'backup-rm-after-committed' && path.dirname(String(targetPath)) === outBackupRm && path.basename(String(targetPath)).startsWith('.pack-backup-')) {
        const tx = JSON.parse(fs.readFileSync(path.join(outBackupRm, '.pack-tx.json'), 'utf8'))
        assert.equal(tx.phase, 'COMMITTED', 'WAL must already be COMMITTED before backup removal')
        injected = true
        throw Object.assign(new Error('INJECTED_BACKUP_RM_EIO'), { code: 'EIO' })
      }
      return origRm(targetPath, options)
    }

    // Scenario A (exact repro): EIO at final syncDir(outDir) AFTER targets published and WAL + backup dir removed.
    mode = 'final-sync-after-wal-removal'
    injected = false
    assert.throws(
      () => publishPackArtifacts(outFinalSync, tempV2, { [tar0]: v2Sum, [tar1]: s1Sum }, [receipt0v2, receipt1]),
      { code: 'EIO' },
    )
    assert.equal(injected, true, 'must have injected EIO at final syncDir(outDir)')
    mode = null

    assert.equal(fs.existsSync(path.join(outFinalSync, '.pack-tx.json')), false, 'must NOT write ABORTING WAL after commit')
    assert.deepEqual(fs.readFileSync(path.join(outFinalSync, tar0)), v2Bytes, 'slot 0 v2 must remain intact')
    assert.deepEqual(fs.readFileSync(path.join(outFinalSync, tar1)), s1Bytes, 'slot 1 must NOT be deleted')
    const recA = recoverPackPublication(outFinalSync)
    assert.deepEqual(recA, { recovered: false, action: 'none', cleanedOrphans: 0 })
    const snapA = readPublishedPack(outFinalSync)
    assert.equal(snapA.verified, true)
    assert.deepEqual(snapA.compatibility, [receipt0v2, receipt1])
    assert.deepEqual(snapA.sums, { [tar0]: v2Sum, [tar1]: s1Sum })

    // Scenario B: EIO during backup-dir rmSync AFTER WAL enters COMMITTED -> WAL stays COMMITTED, recovery finishes cleanup.
    mode = 'backup-rm-after-committed'
    injected = false
    assert.throws(
      () => publishPackArtifacts(outBackupRm, tempV2, { [tar0]: v2Sum, [tar1]: s1Sum }, [receipt0v2, receipt1]),
      { code: 'EIO' },
    )
    assert.equal(injected, true)
    mode = null

    const txB = JSON.parse(fs.readFileSync(path.join(outBackupRm, '.pack-tx.json'), 'utf8'))
    assert.equal(txB.phase, 'COMMITTED', 'WAL must remain COMMITTED (never ABORTING) after post-commit backup rm error')
    assert.equal(fs.existsSync(path.join(outBackupRm, txB.backupDir)), true)
    assert.deepEqual(fs.readFileSync(path.join(outBackupRm, tar0)), v2Bytes)
    assert.deepEqual(fs.readFileSync(path.join(outBackupRm, tar1)), s1Bytes)

    const recB = recoverPackPublication(outBackupRm)
    assert.equal(recB.recovered, true)
    assert.equal(recB.action, 'finalize-commit')
    assert.equal(fs.existsSync(path.join(outBackupRm, '.pack-tx.json')), false)
    assert.equal(fs.existsSync(path.join(outBackupRm, txB.backupDir)), false)
    const snapB = readPublishedPack(outBackupRm)
    assert.equal(snapB.verified, true)
    assert.deepEqual(snapB.compatibility, [receipt0v2, receipt1])
    assert.deepEqual(snapB.sums, { [tar0]: v2Sum, [tar1]: s1Sum })

    // Scenario C: EIO at syncDir(outDir) AFTER stage/backup dirs removed and BEFORE COMMITTED WAL unlinked.
    mode = 'pre-unlink-sync-after-dirs-removed'
    injected = false
    assert.throws(
      () => publishPackArtifacts(outPreUnlinkSync, tempV2, { [tar0]: v2Sum, [tar1]: s1Sum }, [receipt0v2, receipt1]),
      { code: 'EIO' },
    )
    assert.equal(injected, true)
    mode = null

    const txC = JSON.parse(fs.readFileSync(path.join(outPreUnlinkSync, '.pack-tx.json'), 'utf8'))
    assert.equal(txC.phase, 'COMMITTED')
    const recC = recoverPackPublication(outPreUnlinkSync)
    assert.equal(recC.recovered, true)
    assert.equal(recC.action, 'finalize-commit')
    assert.equal(fs.existsSync(path.join(outPreUnlinkSync, '.pack-tx.json')), false)
    const snapC = readPublishedPack(outPreUnlinkSync)
    assert.equal(snapC.verified, true)
    assert.deepEqual(snapC.compatibility, [receipt0v2, receipt1])
    assert.deepEqual(snapC.sums, { [tar0]: v2Sum, [tar1]: s1Sum })

    // Scenario D (positive control): EIO at syncDir(outDir) BEFORE COMMITTED while backups are still intact rolls back cleanly to v1.
    mode = 'pre-commit-sync-before-committed'
    injected = false
    assert.throws(
      () => publishPackArtifacts(outPreCommitSync, tempV2, { [tar0]: v2Sum, [tar1]: s1Sum }, [receipt0v2, receipt1]),
      { code: 'EIO' },
    )
    assert.equal(injected, true)
    mode = null

    assert.equal(fs.existsSync(path.join(outPreCommitSync, '.pack-tx.json')), false)
    assert.equal(fs.existsSync(path.join(outPreCommitSync, tar1)), false, 'pre-commit sync EIO cleanly rolls back newly added slot 1')
    assert.deepEqual(fs.readFileSync(path.join(outPreCommitSync, tar0)), v1Bytes)
    const snapD = readPublishedPack(outPreCommitSync)
    assert.equal(snapD.verified, true)
    assert.deepEqual(snapD.compatibility, [receipt0v1])
    assert.deepEqual(snapD.sums, { [tar0]: v1Sum })
  `

  const res = spawnSync(process.execPath, ['--input-type=module', '-e', probe], { encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr || res.stdout)
  for (const dir of [outFinalSync, outBackupRm, outPreUnlinkSync, outPreCommitSync]) {
    assert.deepEqual(listWalEntries(dir), [])
  }
})

// ---------------------------------------------------------------------------
// [Pi R5 #2] Coordinated pack read & WAL recovery MUST NOT delete unrelated
// user files/dirs by loose name pattern (.pack-backup-*, .pack-stage-*, .*.uuid.tmp),
// and MUST reject WAL path traversal / symlink escapes.
// ---------------------------------------------------------------------------
test('Pi R5 #2: readPublishedPack and recoverPackPublication preserve unrelated user files with and without WAL, and block WAL escapes', t => {
  const out = makeTempDir(t, 'pi-r5-2-out-')
  const tempV1 = makeTempDir(t, 'pi-r5-2-v1-')
  const tempV2 = makeTempDir(t, 'pi-r5-2-v2-')
  const outsideDir = makeTempDir(t, 'pi-r5-2-outside-')

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const v1Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'user-preserve-slot-0-v1' })
  const v2Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'user-preserve-slot-0-v2' })
  const v1Sum = sha256(v1Bytes)
  const v2Sum = sha256(v2Bytes)
  const receipt0v1 = fullReceiptForSlot(0, '1.0.0.line.0', { gen: 1 })
  const receipt0v2 = fullReceiptForSlot(0, '1.0.0.line.0', { gen: 2 })

  fs.writeFileSync(path.join(tempV1, tar0), v1Bytes)
  fs.writeFileSync(path.join(tempV2, tar0), v2Bytes)
  publishPackArtifacts(out, tempV1, { [tar0]: v1Sum }, [receipt0v1])

  // Seed exact audit repro unrelated user files/dirs in outDir (NO .pack-tx.json present).
  const userBackupDir = path.join(out, '.pack-backup-before-upgrade')
  const userNotes = path.join(userBackupDir, 'notes')
  const userStageDir = path.join(out, '.pack-stage-user-draft')
  const userStageFile = path.join(userStageDir, 'keep.txt')
  const otherToolTmp = path.join(out, '.other-tool.12345678-1234-4123-8123-123456789abc.tmp')
  const otherToolSymTmp = path.join(out, '.other-tool.12345678-1234-4123-8123-123456789abc.sym.tmp')

  fs.mkdirSync(userBackupDir)
  fs.writeFileSync(userNotes, 'important operator notes\n')
  fs.mkdirSync(userStageDir)
  fs.writeFileSync(userStageFile, 'keep me\n')
  fs.writeFileSync(otherToolTmp, 'other-tool-temp-data')
  fs.writeFileSync(otherToolSymTmp, 'other-tool-sym-temp-data')

  const assertUserFilesIntact = ctx => {
    assert.equal(fs.readFileSync(userNotes, 'utf8'), 'important operator notes\n', ctx + ': .pack-backup-before-upgrade/notes must survive')
    assert.equal(fs.readFileSync(userStageFile, 'utf8'), 'keep me\n', ctx + ': .pack-stage-user-draft/keep.txt must survive')
    assert.equal(fs.readFileSync(otherToolTmp, 'utf8'), 'other-tool-temp-data', ctx + ': .other-tool.<uuid>.tmp must survive')
    assert.equal(fs.readFileSync(otherToolSymTmp, 'utf8'), 'other-tool-sym-temp-data', ctx + ': .other-tool.<uuid>.sym.tmp must survive')
  }

  // 1) No WAL present: recoverPackPublication and readPublishedPack must be 100% read-only on non-WAL paths.
  const recNone = recoverPackPublication(out)
  assert.deepEqual(recNone, { recovered: false, action: 'none', cleanedOrphans: 0 })
  assertUserFilesIntact('recoverPackPublication without WAL')

  const snap1 = readPublishedPack(out)
  assert.equal(snap1.verified, true)
  assert.deepEqual(snap1.sums, { [tar0]: v1Sum })
  assertUserFilesIntact('readPublishedPack without WAL')

  // 2) Real SIGKILL mid-publication WITH WAL present: recovery must remove ONLY WAL-recorded
  //    stageDir/backupDir/.pack-tx.json and preserve ALL unrelated user files/dirs!
  if (process.platform !== 'win32') {
    const killerScript = `
      import fs from 'node:fs'
      import path from 'node:path'
      import { publishPackArtifacts } from ${JSON.stringify(packUrl)}
      const origRename = fs.renameSync
      fs.renameSync = (from, to) => {
        const res = origRename(from, to)
        if (path.basename(to) === ${JSON.stringify(tar0)}) {
          process.kill(process.pid, 'SIGKILL')
        }
        return res
      }
      publishPackArtifacts(${JSON.stringify(out)}, ${JSON.stringify(tempV2)}, ${JSON.stringify({ [tar0]: v2Sum })}, ${JSON.stringify([receipt0v2])})
    `
    const killRes = spawnSync(process.execPath, ['--input-type=module', '-e', killerScript], { encoding: 'utf8' })
    assert.equal(killRes.signal, 'SIGKILL')

    const tx = JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.json'), 'utf8'))
    assert.equal(fs.existsSync(path.join(out, tx.stageDir)), true)
    assert.equal(fs.existsSync(path.join(out, tx.backupDir)), true)

    const snap2 = readPublishedPack(out)
    assert.equal(snap2.verified, true)
    assert.deepEqual(snap2.compatibility, [receipt0v2])
    assert.deepEqual(snap2.sums, { [tar0]: v2Sum })
    assert.equal(fs.existsSync(path.join(out, '.pack-tx.json')), false)
    assert.equal(fs.existsSync(path.join(out, tx.stageDir)), false, 'WAL-listed stageDir must be cleaned')
    assert.equal(fs.existsSync(path.join(out, tx.backupDir)), false, 'WAL-listed backupDir must be cleaned')
    assertUserFilesIntact('readPublishedPack after real WAL roll-forward')
  }

  // 3) Verify publisher never creates loose .tmp files directly in outDir during publish or rollback.
  const outNoLooseTmp = makeTempDir(t, 'pi-r5-2-notmp-')
  publishPackArtifacts(outNoLooseTmp, tempV1, { [tar0]: v1Sum }, [receipt0v1])
  const tmpSpyScript = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { publishPackArtifacts } from ${JSON.stringify(packUrl)}

    const out = ${JSON.stringify(outNoLooseTmp)}
    const tempV2 = ${JSON.stringify(tempV2)}
    const tar0 = ${JSON.stringify(tar0)}
    const v2Sum = ${JSON.stringify(v2Sum)}
    const receipt0v2 = ${JSON.stringify(receipt0v2)}

    const looseTmps = []
    const origOpen = fs.openSync
    fs.openSync = (filePath, flags, mode) => {
      const p = String(filePath)
      if (path.dirname(p) === out && /\\.tmp$/i.test(path.basename(p))) {
        looseTmps.push(p)
      }
      return origOpen(filePath, flags, mode)
    }

    // Normal publish
    publishPackArtifacts(out, tempV2, { [tar0]: v2Sum }, [receipt0v2])
    assert.deepEqual(looseTmps, [], 'normal publish must not create loose .tmp files in outDir')

    // Rollback publish
    const origRename = fs.renameSync
    fs.renameSync = (from, to) => {
      if (path.basename(to) === 'SHA256SUMS.json') {
        throw Object.assign(new Error('INJECTED_EIO'), { code: 'EIO' })
      }
      return origRename(from, to)
    }
    assert.throws(() => publishPackArtifacts(out, tempV2, { [tar0]: v2Sum }, [receipt0v2]), { code: 'EIO' })
    assert.deepEqual(looseTmps, [], 'rollback must not create loose .tmp files in outDir')
  `
  const spyRes = spawnSync(process.execPath, ['--input-type=module', '-e', tmpSpyScript], { encoding: 'utf8' })
  assert.equal(spyRes.status, 0, spyRes.stderr || spyRes.stdout)

  // 4) Crafted WAL escaping via '..' or symlinked stageDir/backupDir MUST fail closed with PACK_WAL_CORRUPT
  //    without deleting anything outside outDir.
  const victimFile = path.join(outsideDir, 'precious.txt')
  fs.writeFileSync(victimFile, 'do-not-delete')

  const outEscape = makeTempDir(t, 'pi-r5-2-escape-')
  const baseWal = {
    version: 1,
    txId: 'escape-test-1',
    phase: 'COMMITTED',
    stageDir: '../' + path.basename(outsideDir),
    backupDir: '.pack-backup-escape-test-1',
    targets: [{
      name: tar0,
      expectedSize: v1Bytes.length,
      expectedSha256: v1Sum,
      preImage: { kind: 'absent' },
    }],
  }
  fs.writeFileSync(path.join(outEscape, '.pack-tx.json'), JSON.stringify(baseWal))
  assert.throws(() => recoverPackPublication(outEscape), { code: 'PACK_WAL_CORRUPT' })
  assert.equal(fs.readFileSync(victimFile, 'utf8'), 'do-not-delete')

  if (process.platform !== 'win32') {
    const symlinkBackup = path.join(outEscape, '.pack-backup-escape-test-1')
    fs.symlinkSync(outsideDir, symlinkBackup)
    const symWal = { ...baseWal, stageDir: '.pack-stage-escape-test-1' }
    fs.writeFileSync(path.join(outEscape, '.pack-tx.json'), JSON.stringify(symWal))
    assert.throws(() => recoverPackPublication(outEscape), { code: 'PACK_WAL_CORRUPT' })
    assert.equal(fs.readFileSync(victimFile, 'utf8'), 'do-not-delete', 'symlinked WAL backupDir target must never be deleted')
  }
})

// ---------------------------------------------------------------------------
// [Pi R5 #12-pack] Pack rollback preserves full POSIX special mode bits
// (0o2755 setgid, 0o1755 sticky) in snapshot, WAL validation, and restoration
// without mutating process.umask.
// ---------------------------------------------------------------------------
test('Pi R5 #12-pack: pack rollback and crash recovery preserve POSIX special mode bits (02755, 01755) without mutating process.umask', t => {
  if (process.platform === 'win32') return

  const out = makeTempDir(t, 'pi-r5-12-out-')
  const outCrash = makeTempDir(t, 'pi-r5-12-crash-')
  const tempV1 = makeTempDir(t, 'pi-r5-12-v1-')
  const tempV2 = makeTempDir(t, 'pi-r5-12-v2-')

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const v1Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'special-mode-slot-0-v1' })
  const v2Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'special-mode-slot-0-v2-replacement' })
  const v1Sum = sha256(v1Bytes)
  const v2Sum = sha256(v2Bytes)
  const receipt0v1 = fullReceiptForSlot(0, '1.0.0.line.0', { v: 1 })
  const receipt0v2 = fullReceiptForSlot(0, '1.0.0.line.0', { v: 2 })

  fs.writeFileSync(path.join(tempV1, tar0), v1Bytes)
  fs.writeFileSync(path.join(tempV2, tar0), v2Bytes)

  for (const dir of [out, outCrash]) {
    publishPackArtifacts(dir, tempV1, { [tar0]: v1Sum }, [receipt0v1])
    fs.chmodSync(path.join(dir, tar0), 0o2755)
    fs.chmodSync(path.join(dir, 'PI-COMPATIBILITY.json'), 0o1755)
    assert.equal(fs.lstatSync(path.join(dir, tar0)).mode & 0o7777, 0o2755)
    assert.equal(fs.lstatSync(path.join(dir, 'PI-COMPATIBILITY.json')).mode & 0o7777, 0o1755)
  }

  // Part A: In-process rollback under restrictive umask 0o077 preserves 0o2755 and 0o1755,
  // creates temp files with 0o600, applies fchmodSync before fsyncSync, and never mutates process.umask.
  const probe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { publishPackArtifacts } from ${JSON.stringify(packUrl)}

    const out = ${JSON.stringify(out)}
    const tempV1 = ${JSON.stringify(tempV1)}
    const tempV2 = ${JSON.stringify(tempV2)}
    const tar0 = ${JSON.stringify(tar0)}
    const v1Bytes = Buffer.from(${JSON.stringify(v1Bytes.toString('base64'))}, 'base64')
    const v1Sum = ${JSON.stringify(v1Sum)}
    const v2Sum = ${JSON.stringify(v2Sum)}
    const receipt0v1 = ${JSON.stringify(receipt0v1)}
    const receipt0v2 = ${JSON.stringify(receipt0v2)}

    process.umask(0o077)
    const origUmask = process.umask
    let umaskCalled = false
    process.umask = (...args) => {
      umaskCalled = true
      return origUmask.apply(process, args)
    }

    const origOpen = fs.openSync
    const origFchmod = fs.fchmodSync
    const origFsync = fs.fsyncSync
    const origRename = fs.renameSync
    const fdPaths = new Map()
    const restoreEvents = []

    fs.openSync = (filePath, flags, mode) => {
      const p = String(filePath)
      const fd = origOpen(filePath, flags, mode)
      fdPaths.set(fd, p)
      if (path.basename(p).startsWith('.' + tar0 + '.')) {
        restoreEvents.push(['open', mode])
      }
      return fd
    }
    fs.fchmodSync = (fd, mode) => {
      const p = fdPaths.get(fd) ?? ''
      if (path.basename(p).startsWith('.' + tar0 + '.')) {
        restoreEvents.push(['fchmod', mode])
      }
      return origFchmod(fd, mode)
    }
    fs.fsyncSync = fd => {
      const p = fdPaths.get(fd) ?? ''
      if (path.basename(p).startsWith('.' + tar0 + '.')) {
        restoreEvents.push(['fsync'])
      }
      return origFsync(fd)
    }
    fs.renameSync = (from, to) => {
      if (path.basename(to) === 'SHA256SUMS.json') {
        throw Object.assign(new Error('INJECTED_RENAME_EIO'), { code: 'EIO' })
      }
      return origRename(from, to)
    }

    // 1) Replace tar0 (02755) + PI-COMPATIBILITY.json (01755) with v2 and fail on SHA256SUMS.json -> rollback!
    assert.throws(
      () => publishPackArtifacts(out, tempV2, { [tar0]: v2Sum }, [receipt0v2]),
      { code: 'EIO' },
    )
    assert.equal(umaskCalled, false, 'rollback must NEVER mutate process.umask')
    assert.deepEqual(restoreEvents, [['open', 0o600], ['fchmod', 0o2755], ['fsync']])
    assert.deepEqual(fs.readFileSync(path.join(out, tar0)), v1Bytes)
    assert.equal(fs.lstatSync(path.join(out, tar0)).mode & 0o7777, 0o2755, '02755 setgid bit must survive rollback')
    assert.equal(fs.lstatSync(path.join(out, 'PI-COMPATIBILITY.json')).mode & 0o7777, 0o1755, '01755 sticky bit must survive rollback')

    // 2) Same-bytes replacement that strips 02755 -> rollback still detects mode drift and restores 02755!
    restoreEvents.length = 0
    assert.throws(
      () => publishPackArtifacts(out, tempV1, { [tar0]: v1Sum }, [receipt0v1]),
      { code: 'EIO' },
    )
    assert.equal(fs.lstatSync(path.join(out, tar0)).mode & 0o7777, 0o2755)
    assert.equal(fs.lstatSync(path.join(out, 'PI-COMPATIBILITY.json')).mode & 0o7777, 0o1755)
  `
  const probeRes = spawnSync(process.execPath, ['--input-type=module', '-e', probe], { encoding: 'utf8' })
  assert.equal(probeRes.status, 0, probeRes.stderr || probeRes.stdout)
  assert.deepEqual(listWalEntries(out), [])

  // Part B: Real SIGKILL crash recovery rollback from durable WAL with 0o2755 and 0o1755 modes.
  const killScript = `
    import fs from 'node:fs'
    import path from 'node:path'
    import { publishPackArtifacts } from ${JSON.stringify(packUrl)}
    const origRename = fs.renameSync
    fs.renameSync = (from, to) => {
      const res = origRename(from, to)
      if (path.basename(to) === 'PI-COMPATIBILITY.json') {
        process.kill(process.pid, 'SIGKILL')
      }
      return res
    }
    publishPackArtifacts(${JSON.stringify(outCrash)}, ${JSON.stringify(tempV2)}, ${JSON.stringify({ [tar0]: v2Sum })}, ${JSON.stringify([receipt0v2])})
  `
  const killRes = spawnSync(process.execPath, ['--input-type=module', '-e', killScript], { encoding: 'utf8' })
  assert.equal(killRes.signal, 'SIGKILL')

  const txCrash = JSON.parse(fs.readFileSync(path.join(outCrash, '.pack-tx.json'), 'utf8'))
  const tar0Entry = txCrash.targets.find(e => e.name === tar0)
  const compatEntry = txCrash.targets.find(e => e.name === 'PI-COMPATIBILITY.json')
  assert.equal(tar0Entry.preImage.mode, 0o2755, 'WAL must record full 02755 mode')
  assert.equal(compatEntry.preImage.mode, 0o1755, 'WAL must record full 01755 mode')

  // Force crash rollback by removing staged SHA256SUMS.json so WAL must validate mode > 0o777 and restore.
  fs.unlinkSync(path.join(outCrash, txCrash.stageDir, 'SHA256SUMS.json'))
  const recCrash = recoverPackPublication(outCrash)
  assert.equal(recCrash.recovered, true)
  assert.equal(recCrash.action, 'roll-back')
  assert.equal(fs.lstatSync(path.join(outCrash, tar0)).mode & 0o7777, 0o2755)
  assert.equal(fs.lstatSync(path.join(outCrash, 'PI-COMPATIBILITY.json')).mode & 0o7777, 0o1755)
  assert.deepEqual(listWalEntries(outCrash), [])

  // Part C: Out-of-range mode (> 0o7777 or < 0) in WAL is still rejected with PACK_WAL_CORRUPT.
  const outBadMode = makeTempDir(t, 'pi-r5-12-badmode-')
  for (const badMode of [0o10000, -1, 0o644 + 0.5]) {
    fs.writeFileSync(path.join(outBadMode, '.pack-tx.json'), JSON.stringify({
      version: 1,
      txId: 'bad-mode',
      phase: 'ABORTING',
      stageDir: '.pack-stage-bad-mode',
      backupDir: '.pack-backup-bad-mode',
      targets: [{
        name: tar0,
        expectedSize: v1Bytes.length,
        expectedSha256: v1Sum,
        preImage: {
          kind: 'file',
          size: v1Bytes.length,
          sha256: v1Sum,
          backupFile: tar0,
          mode: badMode,
        },
      }],
    }))
    assert.throws(() => recoverPackPublication(outBadMode), { code: 'PACK_WAL_CORRUPT' })
  }
})

// ---------------------------------------------------------------------------
// [Pi R5 #17] Coordinated pack reader (readPublishedPack) and --check MUST
// reject contradictory size/sha256/sha512 metadata in PI-COMPATIBILITY.json.
// ---------------------------------------------------------------------------
test('Pi R5 #17: readPublishedPack and --check fail closed with PACK_INTEGRITY_MISMATCH on contradictory compatibility integrity metadata', t => {
  const out = makeTempDir(t, 'pi-r5-17-out-')
  const temp0 = makeTempDir(t, 'pi-r5-17-t0-')
  const freshDir = makeTempDir(t, 'pi-r5-17-fresh-')

  const freshPub = packLines([0], { out: freshDir })
  const baseReceipt0 = freshPub.admitted[0]
  const tar0 = 'pi-unitflow-' + baseReceipt0.packageVersion + '.tgz'
  const bytes0 = fs.readFileSync(path.join(freshDir, tar0))
  const real0 = { size: bytes0.length, sha256: sha256(bytes0), sha512: sha512(bytes0) }

  fs.writeFileSync(path.join(temp0, tar0), bytes0)
  publishPackArtifacts(out, temp0, { [tar0]: real0.sha256 }, [{
    ...baseReceipt0,
    size: real0.size,
    sha256: real0.sha256,
    sha512: real0.sha512,
  }])

  // Positive control: matching metadata passes readPublishedPack.
  const okSnap = readPublishedPack(out)
  assert.equal(okSnap.verified, true)
  assert.equal(okSnap.compatibility[0].size, real0.size)
  assert.equal(okSnap.compatibility[0].sha256, real0.sha256)
  assert.equal(okSnap.compatibility[0].sha512, real0.sha512)

  const writeCompat = row => {
    fs.writeFileSync(path.join(out, 'PI-COMPATIBILITY.json'), JSON.stringify([row], null, 2) + '\n')
  }

  const contradictoryCases = [
    { label: 'all three contradictory (exact repro)', row: { ...baseReceipt0, size: 1, sha256: '0'.repeat(64), sha512: '0'.repeat(128) }, field: 'size' },
    { label: 'wrong size integer', row: { ...baseReceipt0, size: 1 }, field: 'size' },
    { label: 'negative size', row: { ...baseReceipt0, size: -1 }, field: 'size' },
    { label: 'non-integer size', row: { ...baseReceipt0, size: 1.5 }, field: 'size' },
    { label: 'string size', row: { ...baseReceipt0, size: String(real0.size) }, field: 'size' },
    { label: 'null size', row: { ...baseReceipt0, size: null }, field: 'size' },
    { label: 'wrong sha256', row: { ...baseReceipt0, size: real0.size, sha256: '0'.repeat(64) }, field: 'sha256' },
    { label: 'uppercase sha256', row: { ...baseReceipt0, sha256: real0.sha256.toUpperCase() }, field: 'sha256' },
    { label: 'null sha256', row: { ...baseReceipt0, sha256: null }, field: 'sha256' },
    { label: 'wrong sha512', row: { ...baseReceipt0, size: real0.size, sha256: real0.sha256, sha512: '0'.repeat(128) }, field: 'sha512' },
    { label: 'uppercase sha512', row: { ...baseReceipt0, sha512: real0.sha512.toUpperCase() }, field: 'sha512' },
    { label: 'null sha512', row: { ...baseReceipt0, sha512: null }, field: 'sha512' },
  ]

  for (const tc of contradictoryCases) {
    writeCompat(tc.row)
    assert.throws(
      () => readPublishedPack(out),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === tc.field,
      'must fail closed with PACK_INTEGRITY_MISMATCH for ' + tc.label,
    )
  }

  // CLI `--check --out <dir>` must ALSO fail closed with PACK_INTEGRITY_MISMATCH!
  writeCompat({
    ...baseReceipt0,
    size: 1,
    sha256: '0'.repeat(64),
    sha512: '0'.repeat(128),
  })
  const checkFail = spawnSync(process.execPath, [packCli, '--slots', '0', '--out', out, '--check'], { encoding: 'utf8' })
  assert.notEqual(checkFail.status, 0, '--check must exit non-zero on contradictory PI-COMPATIBILITY.json')
  assert.match(checkFail.stderr, /PACK_INTEGRITY_MISMATCH/)

  // Restore consistent receipt (omitting optional digest fields) -> both readPublishedPack and --check succeed.
  writeCompat(baseReceipt0)
  assert.equal(readPublishedPack(out).verified, true)
  execFileSync(process.execPath, [packCli, '--slots', '0', '--out', out, '--check'], { encoding: 'utf8' })
})

// ---------------------------------------------------------------------------
// [DSH R8 P1 #5] Verify EVERY backup file byte length AND SHA-256 against WAL
// BEFORE mutating any published target during rollback.
// ---------------------------------------------------------------------------
test('DSH R8 P1 #5: rollback verifies all backup sizes and SHA-256 digests before touching any published target', t => {
  if (process.platform === 'win32') return

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const v1Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'original-slot-0-archive-v1-bytes' })
  const v2Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'published-slot-0-archive-v2-bytes' })
  const s1Bytes = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'published-slot-1-archive-new-bytes' })
  const v1Sum = sha256(v1Bytes)
  const v2Sum = sha256(v2Bytes)
  const s1Sum = sha256(s1Bytes)
  const receipt0v1 = fullReceiptForSlot(0, '1.0.0.line.0', { gen: 1 })
  const receipt0v2 = fullReceiptForSlot(0, '1.0.0.line.0', { gen: 2 })
  const receipt1 = fullReceiptForSlot(1, '1.0.0.line.1', { gen: 2 })

  const tempV1 = makeTempDir(t, 'dsh-r8-5-v1-')
  const tempBoth = makeTempDir(t, 'dsh-r8-5-both-')
  fs.writeFileSync(path.join(tempV1, tar0), v1Bytes)
  fs.writeFileSync(path.join(tempBoth, tar0), v2Bytes)
  fs.writeFileSync(path.join(tempBoth, tar1), s1Bytes)

  const setupInterruptedCrash = label => {
    const out = makeTempDir(t, 'dsh-r8-5-' + label + '-')
    publishPackArtifacts(out, tempV1, { [tar0]: v1Sum }, [receipt0v1])
    const killer = `
      import fs from 'node:fs'
      import path from 'node:path'
      import { publishPackArtifacts } from ${JSON.stringify(packUrl)}
      const origRename = fs.renameSync
      fs.renameSync = (from, to) => {
        const res = origRename(from, to)
        if (path.basename(to) === ${JSON.stringify(tar1)}) {
          process.kill(process.pid, 'SIGKILL')
        }
        return res
      }
      publishPackArtifacts(${JSON.stringify(out)}, ${JSON.stringify(tempBoth)}, ${JSON.stringify({ [tar0]: v2Sum, [tar1]: s1Sum })}, ${JSON.stringify([receipt0v2, receipt1])})
    `
    const res = spawnSync(process.execPath, ['--input-type=module', '-e', killer], { encoding: 'utf8' })
    assert.equal(res.signal, 'SIGKILL')
    const tx = JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.json'), 'utf8'))
    // Remove staged SHA256SUMS.json so recovery MUST take the rollback branch.
    fs.unlinkSync(path.join(out, tx.stageDir, 'SHA256SUMS.json'))
    return { out, tx }
  }

  // Case A: Same-length 1-byte-flipped corruption in backupDir/tar0 -> must fail BEFORE touching tar1 or tar0 or WAL!
  const { out: outFlip, tx: txFlip } = setupInterruptedCrash('flip')
  const flippedBackup = Buffer.from(v1Bytes)
  flippedBackup[0] ^= 0xff
  assert.equal(flippedBackup.length, v1Bytes.length)
  fs.writeFileSync(path.join(outFlip, txFlip.backupDir, tar0), flippedBackup)

  assert.throws(() => recoverPackPublication(outFlip), { code: 'PACK_WAL_CORRUPT' })
  assert.deepEqual(fs.readFileSync(path.join(outFlip, tar0)), v2Bytes, 'tar0 must NOT be overwritten with corrupted backup')
  assert.deepEqual(fs.readFileSync(path.join(outFlip, tar1)), s1Bytes, 'tar1 must NOT be deleted before backup verification completes')
  assert.equal(fs.existsSync(path.join(outFlip, '.pack-tx.json')), true, 'WAL must NOT be removed on corrupt backup')

  // Case B: Size-mismatched (truncated) backup in backupDir/tar0 -> fail closed without touching targets or WAL!
  const { out: outTrunc, tx: txTrunc } = setupInterruptedCrash('trunc')
  fs.writeFileSync(path.join(outTrunc, txTrunc.backupDir, tar0), v1Bytes.subarray(0, 5))

  assert.throws(() => recoverPackPublication(outTrunc), { code: 'PACK_WAL_CORRUPT' })
  assert.deepEqual(fs.readFileSync(path.join(outTrunc, tar0)), v2Bytes)
  assert.deepEqual(fs.readFileSync(path.join(outTrunc, tar1)), s1Bytes)
  assert.equal(fs.existsSync(path.join(outTrunc, '.pack-tx.json')), true)

  // Case C: Backup replaced by symlink -> fail closed without touching targets or WAL!
  const { out: outSym, tx: txSym } = setupInterruptedCrash('sym')
  const externalFile = path.join(makeTempDir(t, 'dsh-r8-5-ext-'), 'fake-backup.tgz')
  fs.writeFileSync(externalFile, v1Bytes)
  fs.unlinkSync(path.join(outSym, txSym.backupDir, tar0))
  fs.symlinkSync(externalFile, path.join(outSym, txSym.backupDir, tar0))

  assert.throws(() => recoverPackPublication(outSym), { code: 'PACK_WAL_CORRUPT' })
  assert.deepEqual(fs.readFileSync(path.join(outSym, tar0)), v2Bytes)
  assert.deepEqual(fs.readFileSync(path.join(outSym, tar1)), s1Bytes)
  assert.equal(fs.existsSync(path.join(outSym, '.pack-tx.json')), true)

  // Case D: In-process rollback inside publishPackArtifacts when backupDir/tar0 was corrupted mid-commit.
  const outInProc = makeTempDir(t, 'dsh-r8-5-inproc-')
  publishPackArtifacts(outInProc, tempV1, { [tar0]: v1Sum }, [receipt0v1])
  const inProcProbe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { publishPackArtifacts } from ${JSON.stringify(packUrl)}

    const out = ${JSON.stringify(outInProc)}
    const tempBoth = ${JSON.stringify(tempBoth)}
    const tar0 = ${JSON.stringify(tar0)}
    const tar1 = ${JSON.stringify(tar1)}
    const v2Bytes = Buffer.from(${JSON.stringify(v2Bytes.toString('base64'))}, 'base64')
    const s1Bytes = Buffer.from(${JSON.stringify(s1Bytes.toString('base64'))}, 'base64')
    const v2Sum = ${JSON.stringify(v2Sum)}
    const s1Sum = ${JSON.stringify(s1Sum)}
    const receipt0v2 = ${JSON.stringify(receipt0v2)}
    const receipt1 = ${JSON.stringify(receipt1)}

    const origRename = fs.renameSync
    fs.renameSync = (from, to) => {
      if (path.basename(to) === 'SHA256SUMS.json') {
        const tx = JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.json'), 'utf8'))
        const bPath = path.join(out, tx.backupDir, tar0)
        const buf = fs.readFileSync(bPath)
        buf[0] ^= 0xff
        fs.writeFileSync(bPath, buf)
        throw Object.assign(new Error('INJECTED_RENAME_EIO'), { code: 'EIO' })
      }
      return origRename(from, to)
    }

    let caught
    try {
      publishPackArtifacts(out, tempBoth, { [tar0]: v2Sum, [tar1]: s1Sum }, [receipt0v2, receipt1])
    } catch (err) {
      caught = err
    }
    assert.equal(caught?.code, 'EIO')
    assert.ok(Array.isArray(caught?.rollbackErrors) && caught.rollbackErrors.some(e => e?.code === 'PACK_WAL_CORRUPT'))
    assert.deepEqual(fs.readFileSync(path.join(out, tar0)), v2Bytes, 'in-process rollback must NOT overwrite tar0 with corrupted backup')
    assert.deepEqual(fs.readFileSync(path.join(out, tar1)), s1Bytes, 'in-process rollback must NOT delete tar1 when backup verification fails')
    const txAfter = JSON.parse(fs.readFileSync(path.join(out, '.pack-tx.json'), 'utf8'))
    assert.equal(txAfter.phase, 'ABORTING', 'WAL must stay intact in ABORTING on corrupt backup')
  `
  const inProcRes = spawnSync(process.execPath, ['--input-type=module', '-e', inProcProbe], { encoding: 'utf8' })
  assert.equal(inProcRes.status, 0, inProcRes.stderr || inProcRes.stdout)
})

// ---------------------------------------------------------------------------
// [DSH R8 P2 #17] readPublishedPack() MUST NOT return verified: true when
// manifests are missing, invalid, or verify zero archives.
// ---------------------------------------------------------------------------
test('DSH R8 P2 #17: readPublishedPack fails closed on missing, invalid, or empty manifests and never returns verified: true without verified archives', t => {
  const emptyDir = makeTempDir(t, 'dsh-r8-17-empty-')
  const partialDir = makeTempDir(t, 'dsh-r8-17-partial-')
  const zeroDir = makeTempDir(t, 'dsh-r8-17-zero-')
  const malformedDir = makeTempDir(t, 'dsh-r8-17-malformed-')
  const validDir = makeTempDir(t, 'dsh-r8-17-valid-')
  const temp0 = makeTempDir(t, 'dsh-r8-17-t0-')

  // 1) Empty dir (both manifests missing): default verify=true throws PACK_MANIFEST_MISSING.
  assert.throws(() => readPublishedPack(emptyDir), { code: 'PACK_MANIFEST_MISSING' })

  // verify=false on empty dir must NEVER return verified: true.
  const unverified = readPublishedPack(emptyDir, { verify: false })
  assert.equal(unverified.verified, false)
  assert.deepEqual(unverified.compatibility, [])
  assert.deepEqual(unverified.sums, {})

  // 2) Only SHA256SUMS.json present (PI-COMPATIBILITY.json missing) -> PACK_MANIFEST_MISSING.
  fs.writeFileSync(path.join(partialDir, 'SHA256SUMS.json'), JSON.stringify({ 'pi-unitflow-1.0.0.line.0.tgz': '0'.repeat(64) }) + '\n')
  assert.throws(() => readPublishedPack(partialDir), { code: 'PACK_MANIFEST_MISSING' })

  // Only PI-COMPATIBILITY.json present (SHA256SUMS.json missing) -> PACK_MANIFEST_MISSING.
  fs.unlinkSync(path.join(partialDir, 'SHA256SUMS.json'))
  fs.writeFileSync(path.join(partialDir, 'PI-COMPATIBILITY.json'), JSON.stringify([fullReceiptForSlot(0, '1.0.0.line.0')]) + '\n')
  assert.throws(() => readPublishedPack(partialDir), { code: 'PACK_MANIFEST_MISSING' })

  // 3) Both manifests present but empty (0 verified archives) -> PACK_INTEGRITY_MISMATCH.
  fs.writeFileSync(path.join(zeroDir, 'PI-COMPATIBILITY.json'), '[]\n')
  fs.writeFileSync(path.join(zeroDir, 'SHA256SUMS.json'), '{}\n')
  assert.throws(() => readPublishedPack(zeroDir), { code: 'PACK_INTEGRITY_MISMATCH' })

  // 4) Invalid JSON in manifests -> PACK_INTEGRITY_MISMATCH.
  fs.writeFileSync(path.join(malformedDir, 'PI-COMPATIBILITY.json'), '{not-json')
  fs.writeFileSync(path.join(malformedDir, 'SHA256SUMS.json'), '{}\n')
  assert.throws(() => readPublishedPack(malformedDir), { code: 'PACK_INTEGRITY_MISMATCH' })

  // 5) Positive control: valid published pack returns verified: true.
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const bytes0 = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'valid-archive-bytes' })
  fs.writeFileSync(path.join(temp0, tar0), bytes0)
  publishPackArtifacts(validDir, temp0, { [tar0]: sha256(bytes0) }, [fullReceiptForSlot(0, '1.0.0.line.0')])
  const snap = readPublishedPack(validDir)
  assert.equal(snap.verified, true)
  assert.equal(Object.keys(snap.archives).length, 1)
})

// ---------------------------------------------------------------------------
// [OC R6 #19] Retained (unselected) symlink slot aliasing an incoming target
// MUST fail closed with PACK_SYMLINK_ALIAS_CONFLICT instead of hashing pre-commit
// bytes and leaving a stale checksum after the incoming slot overwrites it.
// ---------------------------------------------------------------------------
test('OC R6 #19: retained symlink slot aliasing incoming target fails closed with PACK_SYMLINK_ALIAS_CONFLICT (direct, multi-hop, dangling, manifest)', t => {
  if (process.platform === 'win32') return

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const old1Bytes = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'slot-1-old-bytes-aliased-by-slot-0' })
  const new1Bytes = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'slot-1-new-replacement-bytes-would-stale-slot-0' })
  const old1Sum = sha256(old1Bytes)
  const new1Sum = sha256(new1Bytes)
  const receipt0 = fullReceiptForSlot(0, '1.0.0.line.0')
  const receipt1v1 = fullReceiptForSlot(1, '1.0.0.line.1', { v: 1 })
  const receipt1v2 = fullReceiptForSlot(1, '1.0.0.line.1', { v: 2 })

  const tempNew1 = makeTempDir(t, 'oc-r6-19-new1-')
  fs.writeFileSync(path.join(tempNew1, tar1), new1Bytes)

  // 1) Direct symlink alias: retained tar0 -> tar1 (both exist pre-commit).
  const outDirect = makeTempDir(t, 'oc-r6-19-direct-')
  fs.writeFileSync(path.join(outDirect, tar1), old1Bytes)
  fs.symlinkSync(tar1, path.join(outDirect, tar0))
  fs.writeFileSync(path.join(outDirect, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0, receipt1v1], null, 2) + '\n')
  fs.writeFileSync(path.join(outDirect, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: old1Sum, [tar1]: old1Sum }, null, 2) + '\n')

  assert.throws(
    () => publishPackArtifacts(outDirect, tempNew1, { [tar1]: new1Sum }, [receipt1v2]),
    { code: 'PACK_SYMLINK_ALIAS_CONFLICT' },
  )
  // Must fail closed BEFORE mutating tar1 or manifests!
  assert.deepEqual(fs.readFileSync(path.join(outDirect, tar1)), old1Bytes)
  assert.deepEqual(readPublishedPack(outDirect, { verify: false }).sums, { [tar0]: old1Sum, [tar1]: old1Sum })

  // 2) Multi-hop symlink chain via external symlink + symlinked target: tar0 -> extLink -> tar1 -> extOld.
  const outChain = makeTempDir(t, 'oc-r6-19-chain-')
  const extDir = makeTempDir(t, 'oc-r6-19-ext-')
  const extOld = path.join(extDir, 'ext-old.tgz')
  const extLink = path.join(extDir, 'hop-to-tar1')
  fs.writeFileSync(extOld, old1Bytes)
  fs.symlinkSync(extOld, path.join(outChain, tar1))
  fs.symlinkSync(path.join(outChain, tar1), extLink)
  fs.symlinkSync(extLink, path.join(outChain, tar0))
  fs.writeFileSync(path.join(outChain, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0, receipt1v1], null, 2) + '\n')
  fs.writeFileSync(path.join(outChain, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: old1Sum, [tar1]: old1Sum }, null, 2) + '\n')

  assert.throws(
    () => publishPackArtifacts(outChain, tempNew1, { [tar1]: new1Sum }, [receipt1v2]),
    { code: 'PACK_SYMLINK_ALIAS_CONFLICT' },
  )
  assert.equal(fs.lstatSync(path.join(outChain, tar1)).isSymbolicLink(), true, 'tar1 must remain untouched on conflict')

  // 3) Dangling pre-commit alias: retained tar0 -> tar1 (tar1 absent pre-commit, incoming now!).
  const outDangling = makeTempDir(t, 'oc-r6-19-dangling-')
  fs.symlinkSync(tar1, path.join(outDangling, tar0))
  fs.writeFileSync(path.join(outDangling, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0], null, 2) + '\n')
  fs.writeFileSync(path.join(outDangling, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: old1Sum }, null, 2) + '\n')

  assert.throws(
    () => publishPackArtifacts(outDangling, tempNew1, { [tar1]: new1Sum }, [receipt1v2]),
    { code: 'PACK_SYMLINK_ALIAS_CONFLICT' },
  )
  assert.equal(fs.existsSync(path.join(outDangling, tar1)), false)

  // 4) Retained tar0 aliasing SHA256SUMS.json (manifest overwritten on every publish).
  const outManifestAlias = makeTempDir(t, 'oc-r6-19-manifest-')
  const dummySums = JSON.stringify({ [tar0]: old1Sum }, null, 2) + '\n'
  fs.writeFileSync(path.join(outManifestAlias, 'SHA256SUMS.json'), dummySums)
  fs.symlinkSync('SHA256SUMS.json', path.join(outManifestAlias, tar0))
  fs.writeFileSync(path.join(outManifestAlias, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0], null, 2) + '\n')

  assert.throws(
    () => publishPackArtifacts(outManifestAlias, tempNew1, { [tar1]: new1Sum }, [receipt1v2]),
    { code: 'PACK_SYMLINK_ALIAS_CONFLICT' },
  )
  assert.equal(fs.existsSync(path.join(outManifestAlias, tar1)), false)
})

// ---------------------------------------------------------------------------
// [OC R6 #20] Whenever .pack-tx.json exists on disk, ANY falsy, non-object,
// empty, or malformed JSON (null, false, 0, "", [], truncated) MUST throw
// PACK_WAL_CORRUPT immediately without deleting WAL or backup/staging dirs.
// ---------------------------------------------------------------------------
test('OC R6 #20: malformed or falsy .pack-tx.json (null, false, 0, "", [], empty) always throws PACK_WAL_CORRUPT without deleting WAL or dirs', t => {
  const out = makeTempDir(t, 'oc-r6-20-out-')
  const temp0 = makeTempDir(t, 'oc-r6-20-t0-')

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const bytes0 = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'slot-0-archive-protected-by-wal-failclosed' })
  const sum0 = sha256(bytes0)
  const receipt0 = fullReceiptForSlot(0, '1.0.0.line.0')
  fs.writeFileSync(path.join(temp0, tar0), bytes0)
  publishPackArtifacts(out, temp0, { [tar0]: sum0 }, [receipt0])

  const backupDir = path.join(out, '.pack-backup-keep-me')
  const stageDir = path.join(out, '.pack-stage-keep-me')
  const backupSentinel = path.join(backupDir, 'sentinel.txt')
  const stageSentinel = path.join(stageDir, 'sentinel.txt')
  fs.mkdirSync(backupDir)
  fs.mkdirSync(stageDir)
  fs.writeFileSync(backupSentinel, 'keep-backup')
  fs.writeFileSync(stageSentinel, 'keep-stage')

  const badPayloads = [
    'null',
    'false',
    'true',
    '0',
    '123',
    '""',
    '"string"',
    '[]',
    '',
    '   \n',
    '{truncated',
  ]

  for (const payload of badPayloads) {
    fs.writeFileSync(path.join(out, '.pack-tx.json'), payload)
    assert.throws(
      () => recoverPackPublication(out),
      { code: 'PACK_WAL_CORRUPT' },
      'recoverPackPublication must throw PACK_WAL_CORRUPT for WAL payload: ' + JSON.stringify(payload),
    )
    assert.throws(
      () => readPublishedPack(out),
      { code: 'PACK_WAL_CORRUPT' },
      'readPublishedPack must throw PACK_WAL_CORRUPT for WAL payload: ' + JSON.stringify(payload),
    )
    assert.throws(
      () => publishPackArtifacts(out, temp0, { [tar0]: sum0 }, [receipt0]),
      { code: 'PACK_WAL_CORRUPT' },
      'publishPackArtifacts must throw PACK_WAL_CORRUPT for WAL payload: ' + JSON.stringify(payload),
    )
    assert.equal(fs.readFileSync(path.join(out, '.pack-tx.json'), 'utf8'), payload, 'corrupt WAL must not be removed or altered')
    assert.equal(fs.readFileSync(backupSentinel, 'utf8'), 'keep-backup', 'backup dir must not be deleted on corrupt WAL')
    assert.equal(fs.readFileSync(stageSentinel, 'utf8'), 'keep-stage', 'stage dir must not be deleted on corrupt WAL')
  }
})
