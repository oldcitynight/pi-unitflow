// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createHash } from 'node:crypto'
import { execFileSync, spawnSync } from 'node:child_process'
import { gzipSync } from 'node:zlib'
import manifest from '../package.json' with { type: 'json' }
import lines from '../compat/lines.json' with { type: 'json' }
import {
  publishPackArtifacts,
  readPublishedPack,
  recoverPackPublication,
  verifyExtractedPackageEntries,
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
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')

function makeTempDir(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
  t.after(() => __ufWinSafeRm(dir))
  return dir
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

function copyDirTree(src, dst) {
  const st = fs.lstatSync(src)
  if (st.isDirectory()) {
    fs.mkdirSync(dst, { recursive: true })
    for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
      copyDirTree(path.join(src, entry.name), path.join(dst, entry.name))
    }
    return
  }
  fs.mkdirSync(path.dirname(dst), { recursive: true })
  fs.copyFileSync(src, dst)
}

function makeSandboxPackage(t, { pkgOverrides = {}, extraFiles = [], omitFiles = [] } = {}) {
  const pkgRoot = makeTempDir(t, 'pi-r16-pkg-')
  const copyItems = [
    'index.mjs',
    'adapter',
    'platform',
    'compat',
    'policies',
    'scripts',
    'README.md',
    'LICENSE',
  ]
  for (const item of copyItems) {
    if (omitFiles.includes(item)) continue
    copyDirTree(path.join(root, item), path.join(pkgRoot, item))
  }
  for (const extra of extraFiles) {
    const full = path.join(pkgRoot, ...extra.relPath.split('/'))
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, extra.content)
  }
  const pkg = structuredClone(manifest)
  Object.assign(pkg, pkgOverrides)
  fs.writeFileSync(path.join(pkgRoot, 'package.json'), JSON.stringify(pkg, null, 2) + '\n')
  const rootNodeModules = path.join(root, 'node_modules')
  if (fs.existsSync(rootNodeModules)) {
    fs.symlinkSync(rootNodeModules, path.join(pkgRoot, 'node_modules'), 'junction')
  }
  return { pkgRoot, pkg }
}

function runPackCli(pkgRoot, args) {
  const cliPath = path.join(pkgRoot, 'scripts', 'pack-line.mjs')
  return spawnSync(process.execPath, [cliPath, ...args], {
    cwd: pkgRoot,
    encoding: 'utf8',
    env: process.env,
  })
}

function tarHeader(name, size, { typeflag = '0', linkname = '', mode = 0o644 } = {}) {
  const hdr = Buffer.alloc(512, 0)
  hdr.write(name, 0, 100, 'utf8')
  hdr.write(mode.toString(8).padStart(7, '0') + '\0', 100, 8, 'ascii')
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
  hdr.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  return hdr
}

function makePaxRecord(key, value) {
  const body = ' ' + key + '=' + value + '\n'
  let len = Buffer.byteLength(body, 'utf8') + 1
  while (true) {
    const line = String(len) + body
    const actual = Buffer.byteLength(line, 'utf8')
    if (actual === len) return Buffer.from(line, 'utf8')
    len = actual
  }
}

function makeTarFromEntries(entries) {
  const chunks = []
  for (const entry of entries) {
    const body = Buffer.isBuffer(entry.content) ? entry.content : Buffer.from(entry.content ?? '', 'utf8')
    const nameBytes = Buffer.byteLength(entry.name, 'utf8')
    if (nameBytes > 100) {
      const paxPayload = makePaxRecord('path', entry.name)
      chunks.push(tarHeader('PaxHeader/longpath', paxPayload.length, { typeflag: 'x' }))
      chunks.push(paxPayload)
      const paxPad = (512 - (paxPayload.length % 512)) % 512
      if (paxPad > 0) chunks.push(Buffer.alloc(paxPad, 0))
    }
    const shortName = nameBytes > 100 ? 'package/pax-long-entry' : entry.name
    chunks.push(tarHeader(shortName, body.length, entry))
    if (body.length > 0) {
      chunks.push(body)
      const pad = (512 - (body.length % 512)) % 512
      if (pad > 0) chunks.push(Buffer.alloc(pad, 0))
    }
  }
  chunks.push(Buffer.alloc(1024, 0))
  return Buffer.concat(chunks)
}

function makeBasePkg(slot, packageVersion = '1.0.0.line.' + slot, overrides = {}) {
  return {
    name: manifest.name,
    version: packageVersion,
    type: manifest.type,
    piSlot: slot,
    os: [...manifest.os],
    engines: structuredClone(manifest.engines),
    peerDependencies: { '@earendil-works/pi-coding-agent': expectedPeerRange(lines[slot]) },
    main: './index.mjs',
    exports: {
      '.': './index.mjs',
      './host': './adapter/pi-host.mjs',
      './package.json': './package.json',
      './extension': './index.mjs',
    },
    pi: { extensions: ['./index.mjs'] },
    ...overrides,
  }
}

function buildPair(t, { slot = 0, pkgOverrides = {}, extraEntries = [], omitPaths = [] } = {}) {
  const packageVersion = '1.0.0.line.' + slot
  const pkg = makeBasePkg(slot, packageVersion, pkgOverrides)
  const compat = fullReceiptForSlot(slot, packageVersion)
  const entries = [
    { name: 'package/package.json', content: JSON.stringify(pkg, null, 2) + '\n' },
    { name: 'package/PI-COMPATIBILITY.json', content: JSON.stringify(compat, null, 2) + '\n' },
    { name: 'package/index.mjs', content: 'export const source = "index"\nexport default function ext() {}\n' },
    { name: 'package/adapter/pi-host.mjs', content: 'export const source = "host"\n' },
    { name: 'package/README.md', content: '# pi-unitflow\n' },
    { name: 'package/LICENSE', content: 'GPL-3.0-only\n' },
    ...extraEntries,
  ].filter(entry => !omitPaths.includes(entry.name))

  const unpackedDir = makeTempDir(t, 'pi-r16-unpacked-')
  for (const entry of entries) {
    const rel = entry.name.replace(/^package\//, '')
    const full = path.join(unpackedDir, ...rel.split('/'))
    fs.mkdirSync(path.dirname(full), { recursive: true })
    if (entry.typeflag === '2') {
      fs.symlinkSync(entry.linkname, full)
    } else if (entry.typeflag === '5') {
      fs.mkdirSync(full, { recursive: true })
    } else {
      fs.writeFileSync(full, entry.content)
    }
  }

  const archiveBytes = gzipSync(makeTarFromEntries(entries))
  return { pkg, compat, unpackedDir, archiveBytes }
}

function probeRealNode24(t, exportsField, specifiers, { extraEntries = [], withJson = false } = {}) {
  const probeRoot = makeTempDir(t, 'pi-r16-node24-')
  const pkgDir = path.join(probeRoot, 'node_modules', 'probe-pkg')
  fs.mkdirSync(pkgDir, { recursive: true })
  fs.writeFileSync(
    path.join(pkgDir, 'package.json'),
    JSON.stringify({ name: 'probe-pkg', version: '1.0.0', type: 'module', exports: exportsField }, null, 2) + '\n',
  )
  const defaultFiles = [
    { name: 'package/index.mjs', content: 'export const source = "index"\n' },
    { name: 'package/adapter/pi-host.mjs', content: 'export const source = "host"\n' },
    { name: 'package/README.md', content: '# readme\n' },
    { name: 'package/LICENSE', content: 'GPL-3.0-only\n' },
  ]
  for (const entry of [...defaultFiles, ...extraEntries]) {
    if (entry.typeflag === '2' || entry.typeflag === '5') continue
    const rel = entry.name.replace(/^package\//, '')
    const full = path.join(pkgDir, ...rel.split('/'))
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, entry.content)
  }
  const script =
    `const specs = ${JSON.stringify(specifiers)}\n` +
    `const withJson = ${JSON.stringify(Boolean(withJson))}\n` +
    `const results = {}\n` +
    `for (const spec of specs) {\n` +
    `  try {\n` +
    `    const opts = withJson || spec.endsWith('.json') ? { with: { type: 'json' } } : undefined\n` +
    `    const mod = await import(spec, opts)\n` +
    `    results[spec] = { ok: true, source: mod.source ?? mod.default?.source ?? null }\n` +
    `  } catch (err) {\n` +
    `    results[spec] = { ok: false, code: err?.code ?? null, name: err?.name ?? null, message: String(err?.message ?? err) }\n` +
    `  }\n` +
    `}\n` +
    `process.stdout.write(JSON.stringify(results))\n`
  const proc = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    cwd: probeRoot,
    encoding: 'utf8',
    env: process.env,
  })
  assert.equal(proc.status, 0, 'Node 24 probe failed:\n' + proc.stderr + '\n' + proc.stdout)
  return JSON.parse(proc.stdout)
}

function probeExtractedTarballWithNode24(t, tarballPath, specifiers) {
  const probeRoot = makeTempDir(t, 'pi-r16-tar-node-')
  const extractDir = path.join(probeRoot, 'extract')
  fs.mkdirSync(extractDir, { recursive: true })
  execFileSync('tar', ['-xzf', tarballPath, '-C', extractDir])
  const pkgDir = path.join(probeRoot, 'node_modules', 'probe-pkg')
  fs.mkdirSync(path.dirname(pkgDir), { recursive: true })
  fs.renameSync(path.join(extractDir, 'package'), pkgDir)
  const pkgPath = path.join(pkgDir, 'package.json')
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'))
  pkg.name = 'probe-pkg'
  fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n')

  const script =
    `const specs = ${JSON.stringify(specifiers)}\n` +
    `const results = {}\n` +
    `for (const spec of specs) {\n` +
    `  try {\n` +
    `    const mod = await import(spec)\n` +
    `    results[spec] = { ok: true, source: mod.source ?? mod.default?.source ?? null }\n` +
    `  } catch (err) {\n` +
    `    results[spec] = { ok: false, code: err?.code ?? null, name: err?.name ?? null, message: String(err?.message ?? err) }\n` +
    `  }\n` +
    `}\n` +
    `process.stdout.write(JSON.stringify(results))\n`
  const proc = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    cwd: probeRoot,
    encoding: 'utf8',
    env: process.env,
  })
  assert.equal(proc.status, 0, 'Tarball Node 24 probe failed:\n' + proc.stderr + '\n' + proc.stdout)
  return JSON.parse(proc.stdout)
}

function assertAcceptedByBothVerifiers(t, opts, label) {
  const { pkg, compat, unpackedDir, archiveBytes } = buildPair(t, opts)
  const tarName = 'pi-unitflow-' + compat.packageVersion + '.tgz'

  const extRes = verifyExtractedPackageEntries(unpackedDir, pkg, compat, tarName)
  const extFromDisk = verifyExtractedPackageEntries(unpackedDir, undefined, compat, tarName)
  assert.equal(extFromDisk.resolvedExports.get('.')?.target, extRes.resolvedExports.get('.')?.target, label)

  const outDir = makeTempDir(t, 'pi-r16-ok-out-')
  const stageDir = makeTempDir(t, 'pi-r16-ok-stage-')
  fs.writeFileSync(path.join(stageDir, tarName), archiveBytes)
  publishPackArtifacts(outDir, stageDir, { [tarName]: sha256(archiveBytes) }, [compat])
  const snap = readPublishedPack(outDir, { verify: true })
  assert.equal(snap.verified, true, 'readPublishedPack must accept ' + label)
  return { extRes, snap, unpackedDir, archiveBytes }
}

function assertRejectedByBothVerifiers(t, opts, label) {
  const { pkg, compat, unpackedDir, archiveBytes } = buildPair(t, opts)
  const tarName = 'pi-unitflow-' + compat.packageVersion + '.tgz'
  const expectedEntry = opts.expectedEntry
  const matchErr = err => {
    if (err?.code !== 'PACK_INTEGRITY_MISMATCH' || err?.field !== 'archive') return false
    if (expectedEntry !== undefined && err?.entry !== expectedEntry) return false
    return true
  }

  assert.throws(
    () => verifyExtractedPackageEntries(unpackedDir, pkg, compat, tarName),
    matchErr,
    'verifyExtractedPackageEntries(pkg) must reject ' + label,
  )
  assert.throws(
    () => verifyExtractedPackageEntries(unpackedDir, undefined, compat, tarName),
    matchErr,
    'verifyExtractedPackageEntries(disk) must reject ' + label,
  )

  const outPub = makeTempDir(t, 'pi-r16-rej-pub-')
  const stageDir = makeTempDir(t, 'pi-r16-rej-stage-')
  fs.writeFileSync(path.join(stageDir, tarName), archiveBytes)
  assert.throws(
    () => publishPackArtifacts(outPub, stageDir, { [tarName]: sha256(archiveBytes) }, [compat]),
    matchErr,
    'publishPackArtifacts must reject ' + label,
  )
  assert.equal(fs.existsSync(path.join(outPub, tarName)), false, 'rejected publish must not write tarball for ' + label)

  const outRead = makeTempDir(t, 'pi-r16-rej-read-')
  fs.writeFileSync(path.join(outRead, tarName), archiveBytes)
  const digest = sha256(archiveBytes)
  const outerReceipt = {
    ...compat,
    archive: tarName,
    size: archiveBytes.length,
    sha256: digest,
    sha512: createHash('sha512').update(archiveBytes).digest('hex'),
  }
  fs.writeFileSync(path.join(outRead, 'PI-COMPATIBILITY.json'), JSON.stringify([outerReceipt], null, 2) + '\n')
  fs.writeFileSync(path.join(outRead, 'SHA256SUMS.json'), JSON.stringify({ [tarName]: digest }, null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outRead, { verify: true }),
    matchErr,
    'readPublishedPack({ verify: true }) must reject ' + label,
  )
}

// ---------------------------------------------------------------------------
// [1] Pi R16 #9 (P2): Exact unbounded wildcard reachability
//     - Mixed-case UTF-8 byte percent encodings (%C3%a9, %c3%A9, %e4%B8%aD)
//     - Unbounded ?query / #fragment escapes (host.mjs?2, host.mjs?3, host.mjs#2)
//     - ZERO 256-visit BFS cap: 511/512 spellings blocked & 120-char ASCII + 400 blockers
//     - Truly all-blocked negative controls rejected matching Node 24.22.2
// ---------------------------------------------------------------------------
test('Pi R16 #9: exact unbounded wildcard reachability (mixed-case UTF-8, ?2/#2 escapes, >256 blockers) matches Node 24.22.2', t => {
  // Build 3-byte UTF-8 '中' (E4 B8 AD) with 16 of 17 valid spellings blocked, leaving ONLY %e4%B8%aD!
  const zhongBlockers = {
    '.': './index.mjs',
    './role/*': './mods/*.mjs',
    './role/中': null,
    // Also block query-truncated spellings so ONLY the remaining direct spelling %e4%B8%aD works
    './role/*?': null,
    './role/*#': null,
    './role/*1': null,
  }
  const b0s = ['%e4', '%E4']
  const b1s = ['%b8', '%B8']
  const b2s = ['%ad', '%aD', '%Ad', '%AD']
  for (const x0 of b0s) {
    for (const x1 of b1s) {
      for (const x2 of b2s) {
        const s = x0 + x1 + x2
        if (s === '%e4%B8%aD') continue
        zhongBlockers['./role/' + s] = null
      }
    }
  }

  // Build a 9-char ASCII string "abcdefghi" where every char has 2 spellings (a/%61 .. i/%69)
  // -> 2^9 = 512 total direct spellings. Block 511 of 512 exact spellings (far beyond the old
  // 256-visit cap!), leaving ONLY the 512th spelling "%61%62%63%64%65%66%67%68%69"!
  const nineChars = 'abcdefghi'
  const nineExports = {
    '.': './index.mjs',
    './role/*': './mods/*.mjs',
  }
  const nineOnlySurvivor = '%61%62%63%64%65%66%67%68%69'
  for (let mask = 0; mask < (1 << nineChars.length); mask++) {
    let spelling = ''
    for (let i = 0; i < nineChars.length; i++) {
      const ch = nineChars[i]
      spelling += (mask & (1 << i))
        ? '%' + ch.charCodeAt(0).toString(16).padStart(2, '0')
        : ch
    }
    if (spelling === nineOnlySurvivor) continue
    nineExports['./role/' + spelling] = null
  }

  // Build a 120-char ASCII filename with 400 exact blockers + prefix/suffix blockers.
  const longBase = 'abcdefghij0123456789'.repeat(6) // 120 chars
  const longExports = {
    '.': './index.mjs',
    './role/*': './mods/*.mjs',
    './role/ab*': null,
    './role/*89': null,
  }
  // Block 400 distinct encodings starting with %61 and ending with %39
  for (let k = 0; k < 400; k++) {
    let mid = ''
    for (let i = 1; i < longBase.length - 1; i++) {
      const ch = longBase[i]
      if (i <= 10 && ((k >> (i - 1)) & 1)) {
        mid += '%' + ch.charCodeAt(0).toString(16).padStart(2, '0')
      } else {
        mid += ch
      }
    }
    longExports['./role/%61' + mid + '%39'] = null
  }
  // 401st spelling (bit 9 flipped -> k = 512, outside 0..399)
  const longSurvivor = '%61' + longBase.slice(1, 10) + '%30' + longBase.slice(11, -1) + '%39'

  // Build ?1..?20 & #1..#20 blocked on bare trailing-* "./adapter/*" leaving host.mjs?21 / ?2
  const queryFloodExports = {
    '.': './index.mjs',
    './role/*': './adapter/*',
    './role/pi-host.mjs': null,
    './role/%*': null,
    './role/*s': null,
    './role/*3': null,
    './role/pi-host.mjs?1': null,
    './role/pi-host.mjs#1': null,
  }
  const manyQueryBlocked = {
    '.': './index.mjs',
    './role/*': './adapter/*',
    './role/pi-host.mjs': null,
    './role/%*': null,
    './role/*s': null,
    './role/*3': null,
    './role/pi-host.mjs?1*': null,
    './role/pi-host.mjs#1*': null,
  }
  for (let i = 1; i <= 25; i++) {
    manyQueryBlocked['./role/pi-host.mjs?' + i] = null
    manyQueryBlocked['./role/pi-host.mjs#' + i] = null
  }

  const acceptedCases = [
    {
      label: '(Pi R16 #9 exact repro 1) mixed-case UTF-8 "./role/%C3%a9" reaches mods/é.mjs when é, %c3%a9, %C3%A9 are blocked',
      exportsField: {
        '.': './index.mjs',
        './role/*': './mods/*.mjs',
        './role/é': null,
        './role/%c3%a9': null,
        './role/%C3%A9': null,
      },
      extraEntries: [{ name: 'package/mods/é.mjs', content: 'export const source = "e-acute-mixed"\n' }],
      blockedSpecs: ['probe-pkg/role/é', 'probe-pkg/role/%c3%a9', 'probe-pkg/role/%C3%A9'],
      reachableSpecs: ['probe-pkg/role/%C3%a9', 'probe-pkg/role/%c3%A9'],
      expectedSource: 'e-acute-mixed',
    },
    {
      label: '3-byte UTF-8 mixed-case "./role/%e4%B8%aD" reaches mods/中.mjs when all other 16 encodings are blocked',
      exportsField: zhongBlockers,
      extraEntries: [{ name: 'package/mods/中.mjs', content: 'export const source = "zhong-mixed"\n' }],
      blockedSpecs: ['probe-pkg/role/中', 'probe-pkg/role/%e4%b8%ad', 'probe-pkg/role/%E4%B8%AD', 'probe-pkg/role/%E4%b8%aD'],
      reachableSpecs: ['probe-pkg/role/%e4%B8%aD'],
      expectedSource: 'zhong-mixed',
    },
    {
      label: '(Pi R16 #9 exact repro 2) "./role/pi-host.mjs?2" & "#2" reach adapter/pi-host.mjs when ?1 and #1 are blocked',
      exportsField: queryFloodExports,
      blockedSpecs: [
        'probe-pkg/role/pi-host.mjs',
        'probe-pkg/role/%70i-host.mjs',
        'probe-pkg/role/pi-host.mjs?1',
        'probe-pkg/role/pi-host.mjs#1',
      ],
      reachableSpecs: ['probe-pkg/role/pi-host.mjs?2', 'probe-pkg/role/pi-host.mjs#2'],
      expectedSource: 'host',
    },
    {
      label: 'unbounded query avoidance escapes ?1..?25, #1..#25, ?1*, #1* via pi-host.mjs?26',
      exportsField: manyQueryBlocked,
      blockedSpecs: ['probe-pkg/role/pi-host.mjs?1', 'probe-pkg/role/pi-host.mjs?19', 'probe-pkg/role/pi-host.mjs?25'],
      reachableSpecs: ['probe-pkg/role/pi-host.mjs?26', 'probe-pkg/role/pi-host.mjs#26'],
      expectedSource: 'host',
    },
    {
      label: '(Pi R16 #9 exact repro 3) 511 of 512 spellings of "abcdefghi" blocked (well past old 256 cap) — 512th spelling accepted',
      exportsField: nineExports,
      extraEntries: [{ name: 'package/mods/abcdefghi.mjs', content: 'export const source = "512th-survivor"\n' }],
      blockedSpecs: ['probe-pkg/role/abcdefghi', 'probe-pkg/role/%61bcdefghi', 'probe-pkg/role/abcdefgh%69'],
      reachableSpecs: ['probe-pkg/role/' + nineOnlySurvivor],
      expectedSource: '512th-survivor',
    },
    {
      label: '120-char ASCII filename with 400 exact blockers + prefix/suffix blockers solved cleanly without cutoff',
      exportsField: longExports,
      extraEntries: [{ name: 'package/mods/' + longBase + '.mjs', content: 'export const source = "long-120"\n' }],
      blockedSpecs: ['probe-pkg/role/' + longBase],
      reachableSpecs: ['probe-pkg/role/' + longSurvivor],
      expectedSource: 'long-120',
    },
    {
      label: 'keySuffix spill blocker "./role/a.m*": null on "./role/*.mjs" bypassed via "./role/%61.mjs"',
      exportsField: {
        '.': './index.mjs',
        './role/*.mjs': './mods/*.mjs',
        './role/a.m*': null,
      },
      extraEntries: [{ name: 'package/mods/a.mjs', content: 'export const source = "spill-escape"\n' }],
      blockedSpecs: ['probe-pkg/role/a.mjs'],
      reachableSpecs: ['probe-pkg/role/%61.mjs'],
      expectedSource: 'spill-escape',
    },
    {
      label: 'bare "?" and "#" escape "./p/?*": null + "./p/#*": null on "./p/*": "./index.mjs*"',
      exportsField: {
        '.': './index.mjs',
        './p/*': './index.mjs*',
        './p/?*': null,
        './p/#*': null,
      },
      blockedSpecs: ['probe-pkg/p/?1', 'probe-pkg/p/#1'],
      reachableSpecs: ['probe-pkg/p/?', 'probe-pkg/p/#'],
      expectedSource: 'index',
    },
  ]

  for (const tc of acceptedCases) {
    const specs = [...(tc.blockedSpecs ?? []), ...tc.reachableSpecs]
    const nodeRes = probeRealNode24(t, tc.exportsField, specs, { extraEntries: tc.extraEntries ?? [] })
    for (const bs of tc.blockedSpecs ?? []) {
      assert.equal(nodeRes[bs].ok, false, 'Node 24 must block ' + bs + ' for ' + tc.label)
    }
    for (const rs of tc.reachableSpecs) {
      assert.equal(nodeRes[rs].ok, true, 'Node 24 MUST resolve ' + rs + ' for ' + tc.label + ': ' + JSON.stringify(nodeRes))
      assert.equal(nodeRes[rs].source, tc.expectedSource, tc.label)
    }
    assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
  }

  // Truly unreachable negative controls MUST stay rejected matching Node 24.22.2
  const allTrailingStripBlockers = Object.fromEntries(
    Array.from({ length: 0x21 }, (_, cp) => {
      const ch = String.fromCharCode(cp)
      return [
        ['./p/' + ch, null],
        ['./p/' + ch + '*', null],
      ]
    }).flat(),
  )
  const rejectedCases = [
    {
      label: 'UTF-8 é fully blocked by é, é*, %*, and tab/LF/CR',
      exportsField: {
        '.': './index.mjs',
        './role/*': './mods/*.mjs',
        './role/é': null,
        './role/é*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      extraEntries: [{ name: 'package/mods/é.mjs', content: 'export const source = "blocked"\n' }],
      blockedSpecs: ['probe-pkg/role/é', 'probe-pkg/role/%C3%a9', 'probe-pkg/role/é.mjs?1', 'probe-pkg/role/%c3%a9.mjs?1', 'probe-pkg/role/\té'],
    },
    {
      label: '"./p/*": "./index.mjs*" fully blocked by ?/?*/#/#* AND all 33 WHATWG trailing 0x00..0x20 chars',
      exportsField: {
        '.': './index.mjs',
        './p/*': './index.mjs*',
        './p/?': null,
        './p/?*': null,
        './p/#': null,
        './p/#*': null,
        ...allTrailingStripBlockers,
      },
      blockedSpecs: ['probe-pkg/p/?', 'probe-pkg/p/?1', 'probe-pkg/p/#', 'probe-pkg/p/#1', 'probe-pkg/p/ ', 'probe-pkg/p/\t', 'probe-pkg/p/\x00'],
    },
    {
      label: 'single-char ASCII mods/m.mjs fully blocked by m, m*, %*, and tab/LF/CR',
      exportsField: {
        '.': './index.mjs',
        './role/*': './mods/*.mjs',
        './role/m': null,
        './role/m*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      extraEntries: [{ name: 'package/mods/m.mjs', content: 'export const source = "blocked"\n' }],
      blockedSpecs: ['probe-pkg/role/m', 'probe-pkg/role/%6d', 'probe-pkg/role/%6D', 'probe-pkg/role/m.mjs?1', 'probe-pkg/role/\tm'],
    },
  ]

  for (const tc of rejectedCases) {
    const nodeRes = probeRealNode24(t, tc.exportsField, tc.blockedSpecs, { extraEntries: tc.extraEntries ?? [] })
    for (const bs of tc.blockedSpecs) {
      assert.equal(nodeRes[bs].ok, false, 'Node 24 MUST reject ' + bs + ' for ' + tc.label)
    }
    assertRejectedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
  }
})

// ---------------------------------------------------------------------------
// [2] Pi R16 #10 (P2) + DSH R16 #11 (P2):
//     - Case A: Post-substitution percent decoding ("./n/*": "./mods/item-%*.mjs" -> ./n/31)
//     - Case B: Query-truncated wildcard matches ("./n/*": "./mods/*.mjs" -> ./n/main.js?v=2,
//       "./mods/*.md" -> ./n/main.js?1, "./mods/item-%*.md" -> ./n/31.js?1,
//       and DSH R16 #11 zero-capture "./p/*": "./index.mjs*" -> ./p/?v=1)
//     - Case C: Non-pattern literal '*' ("./fixed": "./session*.mjs")
// ---------------------------------------------------------------------------
test('Pi R16 #10 & DSH R16 #11: post-substitution percent decoding, query-truncated wildcards, zero-capture ?v=1, and non-pattern literal * match Node 24.22.2', { skip: process.platform === 'win32' ? 'Live Node 24 disk probe creates filenames containing NTFS-illegal * or ? characters' : false }, t => {
  const acceptedCases = [
    // Case A: Post-substitution percent decoding
    {
      label: '(10A exact repro) "./n/*": "./mods/item-%*.mjs" resolves ./n/31 -> mods/item-1.mjs',
      exportsField: { '.': './index.mjs', './n/*': './mods/item-%*.mjs' },
      extraEntries: [{ name: 'package/mods/item-1.mjs', content: 'export const source = "item-1"\n' }],
      specifier: 'probe-pkg/n/31',
      expectedSource: 'item-1',
    },
    {
      label: '(10A) "./n/*": "./mods/item-%*.mjs" resolves ./n/2531 -> mods/item-%31.mjs',
      exportsField: { '.': './index.mjs', './n/*': './mods/item-%*.mjs' },
      extraEntries: [{ name: 'package/mods/item-%31.mjs', content: 'export const source = "item-pct31"\n' }],
      specifier: 'probe-pkg/n/2531',
      expectedSource: 'item-pct31',
    },
    {
      label: '(10A) "./n/*": "./mods/item-%3*.mjs" resolves ./n/1 -> mods/item-1.mjs',
      exportsField: { '.': './index.mjs', './n/*': './mods/item-%3*.mjs' },
      extraEntries: [{ name: 'package/mods/item-1.mjs', content: 'export const source = "item-3star"\n' }],
      specifier: 'probe-pkg/n/1',
      expectedSource: 'item-3star',
    },
    {
      label: '(10A) "./n/*": "./mods/%*1.mjs" resolves ./n/3 -> mods/1.mjs',
      exportsField: { '.': './index.mjs', './n/*': './mods/%*1.mjs' },
      extraEntries: [{ name: 'package/mods/1.mjs', content: 'export const source = "split-hex"\n' }],
      specifier: 'probe-pkg/n/3',
      expectedSource: 'split-hex',
    },
    {
      label: '(10A) "./n/*": "./mods/%c3%*.mjs" with "./n/a9": null resolves ./n/A9 -> mods/é.mjs',
      exportsField: {
        '.': './index.mjs',
        './n/*': './mods/%c3%*.mjs',
        './n/a9': null,
      },
      extraEntries: [{ name: 'package/mods/é.mjs', content: 'export const source = "utf8-pct-split"\n' }],
      blockedSpecs: ['probe-pkg/n/a9'],
      specifier: 'probe-pkg/n/A9',
      expectedSource: 'utf8-pct-split',
    },
    {
      label: '(10A) "./n/*": "./mods/%c3*.mjs" resolves ./n/%a9 -> mods/é.mjs',
      exportsField: { '.': './index.mjs', './n/*': './mods/%c3*.mjs' },
      extraEntries: [{ name: 'package/mods/é.mjs', content: 'export const source = "utf8-lead-split"\n' }],
      specifier: 'probe-pkg/n/%a9',
      expectedSource: 'utf8-lead-split',
    },
    {
      label: '(10A) "./n/*": "./mods/*%a9.mjs" resolves ./n/%c3 -> mods/é.mjs',
      exportsField: { '.': './index.mjs', './n/*': './mods/*%a9.mjs' },
      extraEntries: [{ name: 'package/mods/é.mjs', content: 'export const source = "utf8-cont-split"\n' }],
      specifier: 'probe-pkg/n/%c3',
      expectedSource: 'utf8-cont-split',
    },
    {
      label: '(10A) repeated * "./n/*": "./mods/%*%*.mjs" resolves ./n/31 -> mods/11.mjs',
      exportsField: { '.': './index.mjs', './n/*': './mods/%*%*.mjs' },
      extraEntries: [{ name: 'package/mods/11.mjs', content: 'export const source = "double-pct-star"\n' }],
      specifier: 'probe-pkg/n/31',
      expectedSource: 'double-pct-star',
    },

    // Case B: Query-truncated wildcard matches & DSH R16 #11 zero-capture
    {
      label: '(10B exact repro 1) "./n/*": "./mods/*.mjs" with only mods/main.js resolves ./n/main.js?v=2',
      exportsField: { '.': './index.mjs', './n/*': './mods/*.mjs' },
      extraEntries: [{ name: 'package/mods/main.js', content: 'export const source = "main-js-query"\n' }],
      specifier: 'probe-pkg/n/main.js?v=2',
      expectedSource: 'main-js-query',
    },
    {
      label: '(10B exact repro 2) "./n/*": "./mods/*.md" with mods/main.js resolves ./n/main.js?1',
      exportsField: { '.': './index.mjs', './n/*': './mods/*.md' },
      extraEntries: [{ name: 'package/mods/main.js', content: 'export const source = "md-query-js"\n' }],
      specifier: 'probe-pkg/n/main.js?1',
      expectedSource: 'md-query-js',
    },
    {
      label: '(10B + 10A combined) "./n/*": "./mods/item-%*.md" with mods/item-1.js resolves ./n/31.js?1',
      exportsField: { '.': './index.mjs', './n/*': './mods/item-%*.md' },
      extraEntries: [{ name: 'package/mods/item-1.js', content: 'export const source = "pct-md-query"\n' }],
      specifier: 'probe-pkg/n/31.js?1',
      expectedSource: 'pct-md-query',
    },
    {
      label: '(DSH R16 #11 exact repro) zero-capture "./p/*": "./index.mjs*" resolves ./p/?v=1 -> index.mjs',
      exportsField: { '.': './index.mjs', './p/*': './index.mjs*' },
      specifier: 'probe-pkg/p/?v=1',
      expectedSource: 'index',
    },
    {
      label: '(10B) nested dir target "./n/*": "./mods/sub/*/file.mjs" with mods/sub/a.js resolves ./n/a.js?1',
      exportsField: { '.': './index.mjs', './n/*': './mods/sub/*/file.mjs' },
      extraEntries: [{ name: 'package/mods/sub/a.js', content: 'export const source = "sub-a-query"\n' }],
      specifier: 'probe-pkg/n/a.js?1',
      expectedSource: 'sub-a-query',
    },
    {
      label: '(10B) JSON subpath "./data/*.json": "./mods/*.md" with mods/cfg.json resolves ./data/cfg.json?1.json',
      exportsField: { '.': './index.mjs', './data/*.json': './mods/*.md' },
      extraEntries: [{ name: 'package/mods/cfg.json', content: '{"source":"cfg-json-query"}\n' }],
      specifier: 'probe-pkg/data/cfg.json?1.json',
      withJson: true,
      expectedSource: 'cfg-json-query',
    },

    // Case C: Non-pattern literal '*' in exports targets
    {
      label: '(10C exact repro) non-pattern "./fixed": "./session*.mjs" resolves literal package/session*.mjs',
      exportsField: { '.': './index.mjs', './fixed': './session*.mjs' },
      extraEntries: [{ name: 'package/session*.mjs', content: 'export const source = "session-star"\n' }],
      specifier: 'probe-pkg/fixed',
      expectedSource: 'session-star',
    },
    {
      label: '(10C) non-pattern root ".": "./index*.mjs" resolves literal package/index*.mjs',
      exportsField: { '.': './index*.mjs' },
      extraEntries: [{ name: 'package/index*.mjs', content: 'export const source = "index-star"\n' }],
      specifier: 'probe-pkg',
      expectedSource: 'index-star',
    },
    {
      label: '(10C) shorthand root string exports: "./root*.mjs" resolves literal package/root*.mjs',
      exportsField: './root*.mjs',
      extraEntries: [{ name: 'package/root*.mjs', content: 'export const source = "root-star"\n' }],
      specifier: 'probe-pkg',
      expectedSource: 'root-star',
    },
    {
      label: '(10C) non-pattern literal * with ?query "./fixed": "./session*.mjs?v=1"',
      exportsField: { '.': './index.mjs', './fixed': './session*.mjs?v=1' },
      extraEntries: [{ name: 'package/session*.mjs', content: 'export const source = "session-star-q"\n' }],
      specifier: 'probe-pkg/fixed',
      expectedSource: 'session-star-q',
    },
  ]

  for (const tc of acceptedCases) {
    const specs = [...(tc.blockedSpecs ?? []), tc.specifier]
    const nodeRes = probeRealNode24(t, tc.exportsField, specs, {
      extraEntries: tc.extraEntries ?? [],
      withJson: Boolean(tc.withJson),
    })
    for (const bs of tc.blockedSpecs ?? []) {
      assert.equal(nodeRes[bs].ok, false, 'Node 24 must block ' + bs + ' for ' + tc.label)
    }
    assert.equal(
      nodeRes[tc.specifier].ok,
      true,
      'Node 24 MUST accept ' + tc.specifier + ' for ' + tc.label + ': ' + JSON.stringify(nodeRes),
    )
    assert.equal(nodeRes[tc.specifier].source, tc.expectedSource, tc.label)

    assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
  }

  // Negative controls for 10A, 10B, 10C
  const rejectedCases = [
    {
      label: '(10A negative) "./n/*": "./mods/item-%*.mjs" with zero files under mods/item-*',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './mods/item-%*.mjs' } },
      specifier: 'probe-pkg/n/31',
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: '(10A negative) malformed double-percent "./n/*": "./mods/item-%%*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './mods/item-%%*.mjs' } },
      extraEntries: [{ name: 'package/mods/item-%1.mjs', content: 'export const source = "no"\n' }],
      specifier: 'probe-pkg/n/31',
      expectedNodeName: 'URIError',
    },
    {
      label: '(10A negative) "%2*" cannot complete %2f slash separator in "./n/*": "./mods/sub%2*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './mods/sub%2*.mjs' } },
      extraEntries: [{ name: 'package/mods/sub/x.mjs', content: 'export const source = "slash"\n' }],
      specifier: 'probe-pkg/n/f/x',
      expectedNodeCode: 'ERR_INVALID_MODULE_SPECIFIER',
    },
    {
      label: '(10A negative) "./n/*": "./mods/item-%3*.mjs" with only mods/item-a.mjs (high nibble mismatch)',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './mods/item-%3*.mjs' } },
      extraEntries: [{ name: 'package/mods/item-a.mjs', content: 'export const source = "a"\n' }],
      specifier: 'probe-pkg/n/1',
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: '(10B negative) "./n/*": "./mods/*.md" with ONLY unloadable mods/readme.md',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './mods/*.md' } },
      extraEntries: [{ name: 'package/mods/readme.md', content: '# md\n' }],
      specifier: 'probe-pkg/n/readme.md?1',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: '(10B negative) "./n/*": "./mods/*.mjs" with ONLY unloadable mods/notes.txt',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './mods/*.mjs' } },
      extraEntries: [{ name: 'package/mods/notes.txt', content: 'txt\n' }],
      specifier: 'probe-pkg/n/notes.txt?1',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: '(10B negative) JSON subpath "./data/*.json": "./mods/*.md" with ONLY mods/main.js',
      pkgOverrides: { exports: { '.': './index.mjs', './data/*.json': './mods/*.md' } },
      extraEntries: [{ name: 'package/mods/main.js', content: 'export const source = "js"\n' }],
      specifier: 'probe-pkg/data/main.js?1.json',
      withJson: true,
      expectedNodeCode: 'ERR_IMPORT_ATTRIBUTE_TYPE_INCOMPATIBLE',
    },
    {
      label: '(10C negative) non-pattern "./fixed": "./session*.mjs" absent when only package/session1.mjs exists',
      pkgOverrides: { exports: { '.': './index.mjs', './fixed': './session*.mjs' } },
      extraEntries: [{ name: 'package/session1.mjs', content: 'export const source = "s1"\n' }],
      specifier: 'probe-pkg/fixed',
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
      expectedEntry: 'package/session*.mjs',
    },
    {
      label: '(10C negative) non-pattern "./fixed": "./session*.md" with literal unloadable package/session*.md',
      pkgOverrides: { exports: { '.': './index.mjs', './fixed': './session*.md' } },
      extraEntries: [{ name: 'package/session*.md', content: '# md\n' }],
      specifier: 'probe-pkg/fixed',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
      expectedEntry: 'package/session*.md',
    },
    {
      label: '(10C control) main: "./session*.mjs" STILL rejected even if literal package/session*.mjs exists',
      pkgOverrides: { main: './session*.mjs' },
      extraEntries: [{ name: 'package/session*.mjs', content: 'export const source = "s"\n' }],
    },
    {
      label: '(10C control) module: "./session*.mjs" STILL rejected even if literal package/session*.mjs exists',
      pkgOverrides: { module: './session*.mjs' },
      extraEntries: [{ name: 'package/session*.mjs', content: 'export const source = "s"\n' }],
    },
    {
      label: '(10C control) bin: { cli: "./session*.mjs" } STILL rejected even if literal package/session*.mjs exists',
      pkgOverrides: { bin: { cli: './session*.mjs' } },
      extraEntries: [{ name: 'package/session*.mjs', content: 'export const source = "s"\n' }],
    },
    {
      label: '(10C control) pi.extensions: ["./session*.mjs"] STILL rejected even if literal package/session*.mjs exists',
      pkgOverrides: { pi: { extensions: ['./session*.mjs'] } },
      extraEntries: [{ name: 'package/session*.mjs', content: 'export const source = "s"\n' }],
    },
  ]

  for (const tc of rejectedCases) {
    if (tc.specifier && tc.pkgOverrides.exports) {
      const nodeRes = probeRealNode24(t, tc.pkgOverrides.exports, [tc.specifier], {
        extraEntries: tc.extraEntries ?? [],
        withJson: Boolean(tc.withJson),
      })
      assert.equal(nodeRes[tc.specifier].ok, false, 'Node 24 MUST reject ' + tc.label)
      if (tc.expectedNodeCode) {
        assert.equal(nodeRes[tc.specifier].code, tc.expectedNodeCode, tc.label)
      }
      if (tc.expectedNodeName) {
        assert.equal(nodeRes[tc.specifier].name, tc.expectedNodeName, tc.label)
      }
    }
    assertRejectedByBothVerifiers(
      t,
      {
        pkgOverrides: tc.pkgOverrides,
        extraEntries: tc.extraEntries ?? [],
        expectedEntry: tc.expectedEntry,
      },
      tc.label,
    )
  }
})

// ---------------------------------------------------------------------------
// [3] Pi R16 #11 (P2): Retain & retry failed `.pack-manifest.lock.owner`
//     lease release on the `wx` backend in readPublishedPack(),
//     publishPackArtifacts(), and recoverPackPublication().
// ---------------------------------------------------------------------------
test('Pi R16 #11: retains and drains failed .pack-manifest.lock.owner release across readPublishedPack, publishPackArtifacts, recoverPackPublication, multi-shot EIO, and symlink aliases on wx backend', t => {
  const FLOCK_CANDIDATES = new Set(['/usr/bin/flock', '/opt/homebrew/bin/flock', '/usr/local/bin/flock'])

  function withWxBackendAndOwnerUnlinkFault(remainingFaultsBox, fn) {
    const origExistsSync = fs.existsSync
    const origUnlinkSync = fs.unlinkSync
    fs.existsSync = target => {
      if (typeof target === 'string' && FLOCK_CANDIDATES.has(target)) return false
      return origExistsSync.call(fs, target)
    }
    fs.unlinkSync = target => {
      if (
        remainingFaultsBox.count > 0 &&
        typeof target === 'string' &&
        target.endsWith('.pack-manifest.lock.owner')
      ) {
        remainingFaultsBox.count -= 1
        remainingFaultsBox.triggered += 1
        throw Object.assign(new Error('EIO: injected transient unlink fault on ' + target), { code: 'EIO' })
      }
      return origUnlinkSync.call(fs, target)
    }
    try {
      return fn()
    } finally {
      fs.existsSync = origExistsSync
      fs.unlinkSync = origUnlinkSync
    }
  }

  const { compat: compat0, archiveBytes: bytes0 } = buildPair(t, { slot: 0 })
  const tar0 = 'pi-unitflow-' + compat0.packageVersion + '.tgz'
  const { compat: compat1, archiveBytes: bytes1 } = buildPair(t, { slot: 1 })
  const tar1 = 'pi-unitflow-' + compat1.packageVersion + '.tgz'

  // Case 1 (exact repro): one-shot EIO releasing .pack-manifest.lock.owner in readPublishedPack()
  // -> next readPublishedPack() drains pending release and succeeds (zero PACK_MANIFEST_BUSY).
  {
    const outDir = makeTempDir(t, 'pi-r16-lease-read-')
    const stageDir = makeTempDir(t, 'pi-r16-lease-stage-')
    fs.writeFileSync(path.join(stageDir, tar0), bytes0)
    publishPackArtifacts(outDir, stageDir, { [tar0]: sha256(bytes0) }, [compat0])

    const ownerFile = path.join(outDir, '.pack-manifest.lock.owner')
    const faults = { count: 1, triggered: 0 }
    withWxBackendAndOwnerUnlinkFault(faults, () => {
      assert.throws(
        () => readPublishedPack(outDir, { verify: true, lockTimeoutMs: 150 }),
        err => err?.code === 'EIO',
        'first readPublishedPack must propagate the transient EIO',
      )
      assert.equal(faults.triggered, 1)
      assert.equal(fs.existsSync(ownerFile), true, '.pack-manifest.lock.owner must still exist after failed release')
      const strandedOwner = JSON.parse(fs.readFileSync(ownerFile, 'utf8'))
      assert.equal(strandedOwner.backend, process.platform === 'win32' ? 'LockFileEx' : 'wx', 'test must exercise the expected lock backend')
      assert.equal(strandedOwner.pid, process.pid)

      // Fault is now cleared (count === 0): very next readPublishedPack MUST drain & succeed!
      const snap = readPublishedPack(outDir, { verify: true, lockTimeoutMs: 150 })
      assert.equal(snap.verified, true)
      assert.equal(snap.compatibility.length, 1)
      assert.equal(snap.compatibility[0].slot, 0)
      assert.equal(fs.existsSync(ownerFile), false, '.pack-manifest.lock.owner must be cleanly removed after drain + release')
    })
  }

  // Case 2: multi-shot EIO (2 consecutive release faults) -> 2nd call propagates EIO without
  // dropping the lease or hanging on PACK_MANIFEST_BUSY, 3rd call drains and succeeds!
  {
    const outDir = makeTempDir(t, 'pi-r16-lease-multi-')
    const stageDir = makeTempDir(t, 'pi-r16-lease-multi-stage-')
    fs.writeFileSync(path.join(stageDir, tar0), bytes0)
    publishPackArtifacts(outDir, stageDir, { [tar0]: sha256(bytes0) }, [compat0])

    const ownerFile = path.join(outDir, '.pack-manifest.lock.owner')
    const faults = { count: 2, triggered: 0 }
    withWxBackendAndOwnerUnlinkFault(faults, () => {
      assert.throws(
        () => readPublishedPack(outDir, { verify: true, lockTimeoutMs: 150 }),
        err => err?.code === 'EIO',
      )
      assert.throws(
        () => readPublishedPack(outDir, { verify: true, lockTimeoutMs: 150 }),
        err => err?.code === 'EIO',
        'second call while EIO persists must propagate EIO (not PACK_MANIFEST_BUSY) and keep lease retained',
      )
      assert.equal(faults.triggered, 2)
      assert.equal(fs.existsSync(ownerFile), true)

      const snap = readPublishedPack(outDir, { verify: true, lockTimeoutMs: 150 })
      assert.equal(snap.verified, true)
      assert.equal(fs.existsSync(ownerFile), false)
    })
  }

  // Case 3: cross-function drain between publishPackArtifacts(), readPublishedPack(), and recoverPackPublication()
  {
    const outDir = makeTempDir(t, 'pi-r16-lease-cross-')
    const stageDir = makeTempDir(t, 'pi-r16-lease-cross-stage-')
    fs.writeFileSync(path.join(stageDir, tar0), bytes0)
    fs.writeFileSync(path.join(stageDir, tar1), bytes1)

    const ownerFile = path.join(outDir, '.pack-manifest.lock.owner')
    const faults = { count: 1, triggered: 0 }
    withWxBackendAndOwnerUnlinkFault(faults, () => {
      // EIO during publishPackArtifacts() release -> next readPublishedPack() drains it
      assert.throws(
        () => publishPackArtifacts(outDir, stageDir, { [tar0]: sha256(bytes0) }, [compat0], { lockTimeoutMs: 150 }),
        err => err?.code === 'EIO',
      )
      assert.equal(fs.existsSync(ownerFile), true)
      const snap0 = readPublishedPack(outDir, { verify: true, lockTimeoutMs: 150 })
      assert.equal(snap0.verified, true)
      assert.equal(snap0.compatibility.length, 1)
      assert.equal(fs.existsSync(ownerFile), false)

      // EIO during readPublishedPack() release -> next publishPackArtifacts() drains it & publishes slot 1
      faults.count = 1
      assert.throws(
        () => readPublishedPack(outDir, { verify: true, lockTimeoutMs: 150 }),
        err => err?.code === 'EIO',
      )
      assert.equal(fs.existsSync(ownerFile), true)
      publishPackArtifacts(outDir, stageDir, { [tar1]: sha256(bytes1) }, [compat1], { lockTimeoutMs: 150 })
      assert.equal(fs.existsSync(ownerFile), false)
      const snap01 = readPublishedPack(outDir, { verify: true, lockTimeoutMs: 150 })
      assert.deepEqual(snap01.compatibility.map(r => r.slot), [0, 1])

      // EIO during recoverPackPublication() release -> next readPublishedPack() drains it
      faults.count = 1
      assert.throws(
        () => recoverPackPublication(outDir, { lockTimeoutMs: 150 }),
        err => err?.code === 'EIO',
      )
      assert.equal(fs.existsSync(ownerFile), true)
      const snapAfterRec = readPublishedPack(outDir, { verify: true, lockTimeoutMs: 150 })
      assert.equal(snapAfterRec.verified, true)
      assert.equal(fs.existsSync(ownerFile), false)
    })
  }

  // Case 4: Symlink-aliased parent dir & non-canonical outDir path resolve to the same canonical lock key
  // (POSIX only: Windows openNoFollow intentionally rejects reparse-point ancestors via assertDirectoryChain).
  if (process.platform !== 'win32') {
    const baseDir = makeTempDir(t, 'pi-r16-lease-sym-')
    const realParent = path.join(baseDir, 'real-parent')
    const realOut = path.join(realParent, 'out')
    const aliasParent = path.join(baseDir, 'alias-parent')
    fs.mkdirSync(realOut, { recursive: true })
    fs.symlinkSync(realParent, aliasParent, 'dir')
    const aliasOut = path.join(aliasParent, 'out')

    const stageDir = makeTempDir(t, 'pi-r16-lease-sym-stage-')
    fs.writeFileSync(path.join(stageDir, tar0), bytes0)
    publishPackArtifacts(realOut, stageDir, { [tar0]: sha256(bytes0) }, [compat0])

    const ownerFile = path.join(realOut, '.pack-manifest.lock.owner')
    const faults = { count: 1, triggered: 0 }
    withWxBackendAndOwnerUnlinkFault(faults, () => {
      assert.throws(
        () => readPublishedPack(aliasOut, { verify: true, lockTimeoutMs: 150 }),
        err => err?.code === 'EIO',
      )
      assert.equal(fs.existsSync(ownerFile), true)
      const snap = readPublishedPack(path.join(realOut, '.', '..', 'out'), { verify: true, lockTimeoutMs: 150 })
      assert.equal(snap.verified, true)
      assert.equal(fs.existsSync(ownerFile), false)
    })
  }
})

// ---------------------------------------------------------------------------
// [4] End-to-end real `pack-line.mjs` CLI (`--slots 0` & `--check`) combining
//     Pi R16 #9, #10A, #10B, and DSH R16 #11, cross-checked against real
//     Node 24.22.2 import() on the extracted published tarball.
// ---------------------------------------------------------------------------
test('Pi R16 #9/#10 & DSH R16 #11: real pack-line.mjs CLI (--slots 0 & --check) accepts combined valid exports and probes cleanly on Node 24.22.2', t => {
  const { pkgRoot } = makeSandboxPackage(t, {
    pkgOverrides: {
      exports: {
        '.': './index.mjs',
        './role/*': './mods/*.mjs',
        './role/é': null,
        './role/%c3%a9': null,
        './role/%C3%A9': null,
        './bare/*': './adapter/*',
        './bare/pi-host.mjs': null,
        './bare/%*': null,
        './bare/*s': null,
        './bare/*3': null,
        './bare/pi-host.mjs?1': null,
        './bare/pi-host.mjs#1': null,
        './pct/*': './mods/item-%*.mjs',
        './q/*': './qmods/*.mjs',
        './md/*': './qmods/*.md',
        './z/*': './index.mjs*',
        './package.json': './package.json',
      },
      files: [...manifest.files, 'mods', 'qmods'],
    },
    extraFiles: [
      { relPath: 'mods/é.mjs', content: 'export const source = "cli-utf8-mixed"\n' },
      { relPath: 'mods/item-1.mjs', content: 'export const source = "cli-pct-1"\n' },
      { relPath: 'qmods/main.js', content: 'export const source = "cli-query-main"\n' },
    ],
  })
  fs.writeFileSync(
    path.join(pkgRoot, 'index.mjs'),
    'export const source = "cli-index"\nexport default function ext() {}\n',
  )
  fs.writeFileSync(
    path.join(pkgRoot, 'adapter', 'pi-host.mjs'),
    'export const source = "cli-host"\n',
  )

  const outDir = makeTempDir(t, 'pi-r16-cli-out-')
  const packProc = runPackCli(pkgRoot, ['--slots', '0', '--out', outDir])
  assert.equal(packProc.status, 0, 'pack CLI must succeed:\n' + packProc.stdout + '\n' + packProc.stderr)

  const checkProc = runPackCli(pkgRoot, ['--slots', '0', '--check', '--out', outDir])
  assert.equal(checkProc.status, 0, 'pack --check CLI must succeed:\n' + checkProc.stdout + '\n' + checkProc.stderr)

  const snap = readPublishedPack(outDir, { verify: true })
  assert.equal(snap.verified, true)
  const tarName = 'pi-unitflow-' + manifest.version + '0.tgz'
  const nodeResults = probeExtractedTarballWithNode24(t, snap.archives[tarName].path, [
    'probe-pkg',
    'probe-pkg/role/é',
    'probe-pkg/role/%c3%a9',
    'probe-pkg/role/%C3%A9',
    'probe-pkg/role/%C3%a9',
    'probe-pkg/bare/pi-host.mjs?1',
    'probe-pkg/bare/pi-host.mjs?2',
    'probe-pkg/pct/31',
    'probe-pkg/q/main.js?v=2',
    'probe-pkg/md/main.js?1',
    'probe-pkg/z/?v=1',
  ])
  assert.equal(nodeResults['probe-pkg'].ok, true)
  assert.equal(nodeResults['probe-pkg'].source, 'cli-index')
  assert.equal(nodeResults['probe-pkg/role/é'].ok, false)
  assert.equal(nodeResults['probe-pkg/role/%c3%a9'].ok, false)
  assert.equal(nodeResults['probe-pkg/role/%C3%A9'].ok, false)
  assert.equal(nodeResults['probe-pkg/role/%C3%a9'].ok, true)
  assert.equal(nodeResults['probe-pkg/role/%C3%a9'].source, 'cli-utf8-mixed')
  assert.equal(nodeResults['probe-pkg/bare/pi-host.mjs?1'].ok, false)
  assert.equal(nodeResults['probe-pkg/bare/pi-host.mjs?2'].ok, true)
  assert.equal(nodeResults['probe-pkg/bare/pi-host.mjs?2'].source, 'cli-host')
  assert.equal(nodeResults['probe-pkg/pct/31'].ok, true)
  assert.equal(nodeResults['probe-pkg/pct/31'].source, 'cli-pct-1')
  assert.equal(nodeResults['probe-pkg/q/main.js?v=2'].ok, true)
  assert.equal(nodeResults['probe-pkg/q/main.js?v=2'].source, 'cli-query-main')
  assert.equal(nodeResults['probe-pkg/md/main.js?1'].ok, true)
  assert.equal(nodeResults['probe-pkg/md/main.js?1'].source, 'cli-query-main')
  assert.equal(nodeResults['probe-pkg/z/?v=1'].ok, true)
  assert.equal(nodeResults['probe-pkg/z/?v=1'].source, 'cli-index')
})
