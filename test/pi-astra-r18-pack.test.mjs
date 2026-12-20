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
  return ranges
    .map(({ start, end }) =>
      start === end ? line.minor + '.' + start : '>=' + line.minor + '.' + start + ' <=' + line.minor + '.' + end,
    )
    .join(' || ')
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
  const pkgRoot = makeTempDir(t, 'pi-r18-pkg-')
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
    { name: 'package/compat/pi-shims.mjs', content: 'export const source = "shims"\n' },
    { name: 'package/README.md', content: '# pi-unitflow\n' },
    { name: 'package/LICENSE', content: 'GPL-3.0-only\n' },
    ...extraEntries,
  ].filter(entry => !omitPaths.includes(entry.name))

  const unpackedDir = makeTempDir(t, 'pi-r18-unpacked-')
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

function probeRealNode24(t, exportsField, specifiers, { extraEntries = [], omitPaths = [], withJson = false } = {}) {
  const probeRoot = makeTempDir(t, 'pi-r18-node24-')
  const pkgDir = path.join(probeRoot, 'node_modules', 'probe-pkg')
  fs.mkdirSync(pkgDir, { recursive: true })
  fs.writeFileSync(
    path.join(pkgDir, 'package.json'),
    JSON.stringify({ name: 'probe-pkg', version: '1.0.0', type: 'module', exports: exportsField }, null, 2) + '\n',
  )
  const defaultFiles = [
    { name: 'package/index.mjs', content: 'export const source = "index"\n' },
    { name: 'package/adapter/pi-host.mjs', content: 'export const source = "host"\n' },
    { name: 'package/compat/pi-shims.mjs', content: 'export const source = "shims"\n' },
    { name: 'package/README.md', content: '# readme\n' },
    { name: 'package/LICENSE', content: 'GPL-3.0-only\n' },
  ].filter(entry => !omitPaths.includes(entry.name))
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
  const probeRoot = makeTempDir(t, 'pi-r18-tar-node-')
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

  const outDir = makeTempDir(t, 'pi-r18-ok-out-')
  const stageDir = makeTempDir(t, 'pi-r18-ok-stage-')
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

  const outPub = makeTempDir(t, 'pi-r18-rej-pub-')
  const stageDir = makeTempDir(t, 'pi-r18-rej-stage-')
  fs.writeFileSync(path.join(stageDir, tarName), archiveBytes)
  assert.throws(
    () => publishPackArtifacts(outPub, stageDir, { [tarName]: sha256(archiveBytes) }, [compat]),
    matchErr,
    'publishPackArtifacts must reject ' + label,
  )
  assert.equal(fs.existsSync(path.join(outPub, tarName)), false, 'rejected publish must not write tarball for ' + label)

  const outRead = makeTempDir(t, 'pi-r18-rej-read-')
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

function makeAllControlAndSpaceBlockers(prefix) {
  const entries = []
  for (let cp = 0; cp <= 0x20; cp++) {
    const ch = String.fromCharCode(cp)
    entries.push([prefix + ch, null])
    entries.push([prefix + ch + '*', null])
  }
  return Object.fromEntries(entries)
}

// ---------------------------------------------------------------------------
// [1] Edge Case 1 + DSH R17 #7: Adjacent wildcards (%**, %***, %**66, **66,
//     **6, %**6), bare-% middle separators (*%*, *%**, *%6*, *%c3%*), and
//     empty-base "" matches realized via WHATWG URL ignorable chars.
// ---------------------------------------------------------------------------
test('Pi R18 #1 & DSH R17 #7: adjacent wildcards, split-hex seams, and bare-% middle separators match Node 24.22.2', t => {
  const acceptedCases = [
    {
      label: '(R18 #1 exact repro) "./adapter/arti%**acts.mjs" + ./n/66*: null resolves ./n/6',
      exportsField: {
        '.': './index.mjs',
        './n/*': './adapter/arti%**acts.mjs',
        './n/66*': null,
      },
      extraEntries: [{ name: 'package/adapter/artifacts.mjs', content: 'export const source = "r18-artifacts"\n' }],
      blockedSpecs: ['probe-pkg/n/66acts.mjs?1'],
      specifier: 'probe-pkg/n/6',
      expectedSource: 'r18-artifacts',
    },
    {
      label: '(R18 #1) "./adapter/%***6.mjs" + ./n/66*: null resolves ./n/6 -> f66.mjs',
      exportsField: {
        '.': './index.mjs',
        './n/*': './adapter/%***6.mjs',
        './n/66*': null,
      },
      extraEntries: [{ name: 'package/adapter/f66.mjs', content: 'export const source = "r18-f66-3star"\n' }],
      blockedSpecs: ['probe-pkg/n/666.mjs?1'],
      specifier: 'probe-pkg/n/6',
      expectedSource: 'r18-f66-3star',
    },
    {
      label: '(R18 #1) "./adapter/%**66.mjs" + ./n/66*: null resolves ./n/6 -> f66.mjs',
      exportsField: {
        '.': './index.mjs',
        './n/*': './adapter/%**66.mjs',
        './n/66*': null,
      },
      extraEntries: [{ name: 'package/adapter/f66.mjs', content: 'export const source = "r18-f66-2star"\n' }],
      blockedSpecs: ['probe-pkg/n/6666.mjs?1'],
      specifier: 'probe-pkg/n/6',
      expectedSource: 'r18-f66-2star',
    },
    {
      label: '(R18 #1 trailing % across **) "./api/%**66.mjs" resolves ./n/66% -> fff.mjs',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%**66.mjs',
        './n/66f*': null,
        './n/666*': null,
      },
      extraEntries: [{ name: 'package/api/fff.mjs', content: 'export const source = "r18-fff"\n' }],
      blockedSpecs: ['probe-pkg/n/66ff.mjs?1'],
      specifier: 'probe-pkg/n/66%',
      expectedSource: 'r18-fff',
    },
    {
      label: '(R18 #1 trailing % across non-% **) "./api/**66.mjs" resolves ./n/66% -> 66ff.mjs',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/**66.mjs',
        './n/66f*': null,
        './n/666*': null,
        './n/%*': null,
      },
      extraEntries: [{ name: 'package/api/66ff.mjs', content: 'export const source = "r18-66ff"\n' }],
      blockedSpecs: ['probe-pkg/n/66ff.mjs?1'],
      specifier: 'probe-pkg/n/66%',
      expectedSource: 'r18-66ff',
    },
    {
      label: '(R18 #1 trailing %H across **) "./api/**6.mjs" resolves ./n/6%6 -> 6ff.mjs',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/**6.mjs',
        './n/6f*': null,
        './n/66*': null,
        './n/%*': null,
      },
      extraEntries: [{ name: 'package/api/6ff.mjs', content: 'export const source = "r18-6ff"\n' }],
      blockedSpecs: ['probe-pkg/n/6ff.mjs?1'],
      specifier: 'probe-pkg/n/6%6',
      expectedSource: 'r18-6ff',
    },
    {
      label: '(R18 #1 trailing %H across %**) "./api/%**6.mjs" resolves ./n/66%6 -> ff6f.mjs',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%**6.mjs',
        './n/66f*': null,
        './n/666*': null,
      },
      extraEntries: [{ name: 'package/api/ff6f.mjs', content: 'export const source = "r18-ff6f"\n' }],
      blockedSpecs: ['probe-pkg/n/66f6f.mjs?1'],
      specifier: 'probe-pkg/n/66%6',
      expectedSource: 'r18-ff6f',
    },
    {
      label: '(DSH R17 #7 exact repro) bare % between stars "./mods/*%*.mjs" resolves ./n/41 -> 41A.mjs',
      exportsField: {
        '.': './index.mjs',
        './n/*': './mods/*%*.mjs',
        './n/%*': null,
        './n/4%*': null,
        './n/41A*': null,
        './n/41%*': null,
      },
      extraEntries: [{ name: 'package/mods/41A.mjs', content: 'export const source = "dsh-r17-7-41A"\n' }],
      blockedSpecs: ['probe-pkg/n/%341', 'probe-pkg/n/4%31', 'probe-pkg/n/41A.mjs?1', 'probe-pkg/n/41%41.mjs?1'],
      specifier: 'probe-pkg/n/41',
      expectedSource: 'dsh-r17-7-41A',
    },
    {
      label: '(DSH R17 #7 interior spelling) "./mods/*%*.mjs" with mods/41xyAxy.mjs resolves interior ./n/41%78y',
      exportsField: {
        '.': './index.mjs',
        './n/*': './mods/*%*.mjs',
        './n/%*': null,
        './n/4%*': null,
        './n/41x*': null,
        './n/41%58*': null,
        './n/41%78%79': null,
        './n/41%78%79*': null,
        './n/41%78yA*': null,
      },
      extraEntries: [{ name: 'package/mods/41xyAxy.mjs', content: 'export const source = "dsh-r17-7-interior"\n' }],
      blockedSpecs: ['probe-pkg/n/41xy', 'probe-pkg/n/41%78%79', 'probe-pkg/n/41%78yAxy.mjs?1'],
      specifier: 'probe-pkg/n/41%78y',
      expectedSource: 'dsh-r17-7-interior',
    },
    {
      label: '(DSH R17 #7 UTF-8 bare %) "./mods/*%c3%*.mjs" with mods/a9é.mjs resolves ./n/a9',
      exportsField: {
        '.': './index.mjs',
        './n/*': './mods/*%c3%*.mjs',
        './n/%*': null,
        './n/a9é*': null,
        './n/a9%*': null,
      },
      extraEntries: [{ name: 'package/mods/a9é.mjs', content: 'export const source = "dsh-r17-7-utf8"\n' }],
      blockedSpecs: ['probe-pkg/n/a9é.mjs?1'],
      specifier: 'probe-pkg/n/a9',
      expectedSource: 'dsh-r17-7-utf8',
    },
    {
      label: '(DSH R17 #7 bare % + **) "./mods/*%**.mjs" with mods/6f.mjs resolves ./n/6',
      exportsField: {
        '.': './index.mjs',
        './n/*': './mods/*%**.mjs',
        './n/%*': null,
        './n/6f*': null,
        './n/6%*': null,
      },
      extraEntries: [{ name: 'package/mods/6f.mjs', content: 'export const source = "dsh-r17-7-6f"\n' }],
      blockedSpecs: ['probe-pkg/n/6f.mjs?1'],
      specifier: 'probe-pkg/n/6',
      expectedSource: 'dsh-r17-7-6f',
    },
    {
      label: '(R18 #1 empty-base "" via tab) "./adapter/pi-h%6*fst.mjs" resolves ./n/\\t -> pi-host.mjs',
      exportsField: {
        '.': './index.mjs',
        './n/*': './adapter/pi-h%6*fst.mjs',
        './n/f*': null,
        './n/F*': null,
      },
      blockedSpecs: ['probe-pkg/n/fst.mjs?1'],
      specifier: 'probe-pkg/n/\t',
      expectedSource: 'host',
    },
    {
      label: '(R18 #1 empty-base "" across %**) "./adapter/pi-h%**6fst.mjs" resolves ./n/\\t -> pi-host.mjs',
      exportsField: {
        '.': './index.mjs',
        './n/*': './adapter/pi-h%**6fst.mjs',
        './n/6*': null,
      },
      blockedSpecs: ['probe-pkg/n/6fst.mjs?1'],
      specifier: 'probe-pkg/n/\t',
      expectedSource: 'host',
    },
  ]

  for (const tc of acceptedCases) {
    const specs = [...(tc.blockedSpecs ?? []), tc.specifier]
    const nodeRes = probeRealNode24(t, tc.exportsField, specs, { extraEntries: tc.extraEntries ?? [] })
    for (const bs of tc.blockedSpecs ?? []) {
      assert.equal(nodeRes[bs].ok, false, 'Node 24 must block ' + bs + ' for ' + tc.label)
    }
    assert.equal(
      nodeRes[tc.specifier].ok,
      true,
      'Node 24 MUST accept ' + JSON.stringify(tc.specifier) + ' for ' + tc.label + ': ' + JSON.stringify(nodeRes[tc.specifier]),
    )
    assert.equal(nodeRes[tc.specifier].source, tc.expectedSource, tc.label)

    assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
  }

  // Negative controls: genuinely unreachable in live Node 24.22.2
  const rejectedCases = [
    {
      label: '(R18 #1 negative) "./adapter/arti%**acts.mjs" with 6, 6*, tab/LF/CR all blocked',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './adapter/arti%**acts.mjs',
          './n/6': null,
          './n/6*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
        },
      },
      extraEntries: [{ name: 'package/adapter/artifacts.mjs', content: 'export const source = "blocked"\n' }],
      specifiers: ['probe-pkg/n/6', 'probe-pkg/n/\t6', 'probe-pkg/n/6\t', 'probe-pkg/n/66acts.mjs?1'],
    },
    {
      label: '(R18 #1 negative) "./adapter/pi-h%**st.mjs" cannot form %6f (0x6f has unequal nibbles) with Mode 2 blocked',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './adapter/pi-h%**st.mjs',
          './n/6*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
        },
      },
      specifiers: ['probe-pkg/n/6', 'probe-pkg/n/f', 'probe-pkg/n/6fst.mjs?1'],
    },
    {
      label: '(DSH R17 #7 negative) "./mods/*%*.mjs" with mods/41A.mjs and 4*/%*/tab/LF/CR all blocked',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './mods/*%*.mjs',
          './n/4*': null,
          './n/%*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
        },
      },
      extraEntries: [{ name: 'package/mods/41A.mjs', content: 'export const source = "blocked"\n' }],
      specifiers: ['probe-pkg/n/41', 'probe-pkg/n/\t41', 'probe-pkg/n/4\t1', 'probe-pkg/n/41A.mjs?1'],
    },
    {
      label: '(DSH R17 #7 negative) "./mods/*%*.mjs" cannot complete disallowed %2f separator',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './mods/*%*.mjs',
          './n/2*': null,
          './n/%*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
        },
      },
      extraEntries: [{ name: 'package/mods/2f/.mjs', content: 'export const source = "slash"\n' }],
      specifiers: ['probe-pkg/n/2f', 'probe-pkg/n/2f/.mjs?1'],
    },
  ]

  for (const tc of rejectedCases) {
    const nodeRes = probeRealNode24(t, tc.pkgOverrides.exports, tc.specifiers, { extraEntries: tc.extraEntries ?? [] })
    for (const s of tc.specifiers) {
      assert.equal(nodeRes[s].ok, false, 'Node 24 MUST reject ' + JSON.stringify(s) + ' for ' + tc.label)
    }
    assertRejectedByBothVerifiers(
      t,
      { pkgOverrides: tc.pkgOverrides, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
  }
})

// ---------------------------------------------------------------------------
// [2] Edge Case 2: Trailing U+0020 spaces (unbounded), all 33 WHATWG URL
//     trailing 0x00..0x20 chars, interior \t/\n/\r anywhere (including inside
//     %XX and breaking invalidSegmentRegEx like `..` and `node_modules`).
// ---------------------------------------------------------------------------
test('Pi R18 #2: WHATWG URL trailing 0x00..0x20 and interior tab/LF/CR automaton matches Node 24.22.2', t => {
  // 300 exact space blockers after 's' -> forces 301 trailing spaces!
  const space300Blockers = Object.fromEntries(
    Array.from({ length: 300 }, (_, i) => ['./n/s' + ' '.repeat(i + 1), null]),
  )
  const c0OnlyBlockersAfterS = Object.fromEntries(
    Array.from({ length: 0x20 }, (_, cp) => {
      const ch = String.fromCharCode(cp)
      return [
        ['./n/s' + ch, null],
        ['./n/s' + ch + '*', null],
      ]
    }).flat(),
  )
  // Block 32 of 33 chars in 0x00..0x20 after 's', leaving ONLY \x1f!
  const allExcept1fAfterS = Object.fromEntries(
    Array.from({ length: 0x21 }, (_, cp) => cp)
      .filter(cp => cp !== 0x1f)
      .flatMap(cp => {
        const ch = String.fromCharCode(cp)
        return [
          ['./n/s' + ch, null],
          ['./n/s' + ch + '*', null],
        ]
      }),
  )
  // Block 32 of 33 chars in 0x00..0x20 after 's', leaving ONLY \x00 (NUL)!
  const allExceptNulAfterS = Object.fromEntries(
    Array.from({ length: 0x21 }, (_, cp) => cp)
      .filter(cp => cp !== 0x00)
      .flatMap(cp => {
        const ch = String.fromCharCode(cp)
        return [
          ['./n/s' + ch, null],
          ['./n/s' + ch + '*', null],
        ]
      }),
  )
  // 20 exact tab blockers inside %61 -> forces 21 tabs between '%' and '61'!
  const tab20InsidePctBlockers = Object.fromEntries(
    Array.from({ length: 20 }, (_, i) => ['./n/%' + '\t'.repeat(i + 1) + '61', null]),
  )

  const acceptedCases = [
    {
      label: '(R18 #2 exact repro) "./index.mj*" with %*, s, s?, s?*, s#, s#* blocked resolves ./n/s<space>',
      exportsField: {
        '.': './index.mjs',
        './n/*': './index.mj*',
        './n/%*': null,
        './n/s': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        './n/s\t': null,
        './n/s\t*': null,
        './n/s\n': null,
        './n/s\n*': null,
        './n/s\r': null,
        './n/s\r*': null,
      },
      blockedSpecs: ['probe-pkg/n/s', 'probe-pkg/n/s?1', 'probe-pkg/n/s#1', 'probe-pkg/n/%73', 'probe-pkg/n/\ts', 'probe-pkg/n/s\t'],
      specifier: 'probe-pkg/n/s ',
      extraAcceptedSpecs: ['probe-pkg/n/s  ', 'probe-pkg/n/s\x01'],
      expectedSource: 'index',
    },
    {
      label: '(R18 #2 unbounded trailing spaces) 300 exact space blockers -> 301 spaces succeeds',
      exportsField: {
        '.': './index.mjs',
        './n/*': './index.mj*',
        './n/%*': null,
        './n/s': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        ...c0OnlyBlockersAfterS,
        ...space300Blockers,
      },
      blockedSpecs: ['probe-pkg/n/s ', 'probe-pkg/n/s' + ' '.repeat(300)],
      specifier: 'probe-pkg/n/s' + ' '.repeat(301),
      expectedSource: 'index',
    },
    {
      label: '(R18 #2 sole surviving C0 0x1f) 32/33 chars blocked after s -> ./n/s\\x1f succeeds',
      exportsField: {
        '.': './index.mjs',
        './n/*': './index.mj*',
        './n/%*': null,
        './n/s': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        ...allExcept1fAfterS,
      },
      blockedSpecs: ['probe-pkg/n/s ', 'probe-pkg/n/s\t', 'probe-pkg/n/s\x00'],
      specifier: 'probe-pkg/n/s\x1f',
      expectedSource: 'index',
    },
    {
      label: '(R18 #2 sole surviving C0 0x00 NUL) 32/33 chars blocked after s -> ./n/s\\x00 succeeds',
      exportsField: {
        '.': './index.mjs',
        './n/*': './index.mj*',
        './n/%*': null,
        './n/s': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        ...allExceptNulAfterS,
      },
      blockedSpecs: ['probe-pkg/n/s ', 'probe-pkg/n/s\t', 'probe-pkg/n/s\x1f'],
      specifier: 'probe-pkg/n/s\x00',
      expectedSource: 'index',
    },
    {
      label: '(R18 #2 target with trailing space after *) "./index.mj* " resolves ./n/s<space>',
      exportsField: {
        '.': './index.mjs',
        './n/*': './index.mj* ',
        './n/%*': null,
        './n/s': null,
        './n/s?': null,
        './n/s?*': null,
        './n/s#': null,
        './n/s#*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        './n/s\t': null,
        './n/s\t*': null,
        './n/s\n': null,
        './n/s\n*': null,
        './n/s\r': null,
        './n/s\r*': null,
      },
      blockedSpecs: ['probe-pkg/n/s', 'probe-pkg/n/s?1', 'probe-pkg/n/s\t'],
      specifier: 'probe-pkg/n/s ',
      expectedSource: 'index',
    },
    {
      label: '(R18 #2 empty-base trailing space) "./p/*": "./index.mjs*" with ?/?*/#/#*/tab/LF/CR blocked -> ./p/<space>',
      exportsField: {
        '.': './index.mjs',
        './p/*': './index.mjs*',
        './p/?': null,
        './p/?*': null,
        './p/#': null,
        './p/#*': null,
        './p/\t': null,
        './p/\t*': null,
        './p/\n': null,
        './p/\n*': null,
        './p/\r': null,
        './p/\r*': null,
      },
      blockedSpecs: ['probe-pkg/p/?1', 'probe-pkg/p/#1', 'probe-pkg/p/\t'],
      specifier: 'probe-pkg/p/ ',
      extraAcceptedSpecs: ['probe-pkg/p/  ', 'probe-pkg/p/\x01'],
      expectedSource: 'index',
    },
    {
      label: '(R18 #2 empty-base trailing space across **) "./p/*": "./index.mjs**" resolves ./p/<space>',
      exportsField: {
        '.': './index.mjs',
        './p/*': './index.mjs**',
        './p/?': null,
        './p/?*': null,
        './p/#': null,
        './p/#*': null,
        './p/\t': null,
        './p/\t*': null,
        './p/\n': null,
        './p/\n*': null,
        './p/\r': null,
        './p/\r*': null,
      },
      blockedSpecs: ['probe-pkg/p/?1', 'probe-pkg/p/\t'],
      specifier: 'probe-pkg/p/ ',
      expectedSource: 'index',
    },
    {
      label: '(R18 #2 interior \\r bypassing p*/%*/\\t*/\\n*) "./adapter/*.mjs" resolves ./n/\\rpi-host',
      exportsField: {
        '.': './index.mjs',
        './n/*': './adapter/*.mjs',
        './n/p*': null,
        './n/%*': null,
        './n/\t*': null,
        './n/\n*': null,
      },
      blockedSpecs: ['probe-pkg/n/pi-host', 'probe-pkg/n/%70i-host', 'probe-pkg/n/\tpi-host', 'probe-pkg/n/\npi-host'],
      specifier: 'probe-pkg/n/\rpi-host',
      expectedSource: 'host',
    },
    {
      label: '(R18 #2 unbounded \\t INSIDE %61 escape) 20 exact blockers -> %\\t{21}61 succeeds',
      exportsField: {
        '.': './index.mjs',
        './n/*': './mods/*.mjs',
        './n/a': null,
        './n/a*': null,
        './n/\t*': null,
        './n/\n*': null,
        './n/\r*': null,
        './n/%6*': null,
        './n/%\n*': null,
        './n/%\r*': null,
        './n/%\t*1\t': null,
        './n/%\t*1\n': null,
        './n/%\t*1\r': null,
        ...tab20InsidePctBlockers,
      },
      extraEntries: [{ name: 'package/mods/a.mjs', content: 'export const source = "r18-tab-in-pct"\n' }],
      blockedSpecs: ['probe-pkg/n/a', 'probe-pkg/n/%61', 'probe-pkg/n/%\t61', 'probe-pkg/n/%' + '\t'.repeat(20) + '61'],
      specifier: 'probe-pkg/n/%' + '\t'.repeat(21) + '61',
      expectedSource: 'r18-tab-in-pct',
    },
    {
      label: '(R18 #2 invalidSegmentRegEx vs new URL ordering) "./parts/*": "./.*/sub.mjs" with .../sub.mjs resolves ./parts/.\\t.',
      exportsField: {
        '.': './index.mjs',
        './parts/*': './.*/sub.mjs',
        './parts/\t*': null,
        './parts/\n*': null,
        './parts/\r*': null,
        './parts/..*': null,
        './parts/%*': null,
      },
      extraEntries: [{ name: 'package/.../sub.mjs', content: 'export const source = "r18-dots3-tab"\n' }],
      blockedSpecs: ['probe-pkg/parts/..', 'probe-pkg/parts/..\t', 'probe-pkg/parts/\t..'],
      specifier: 'probe-pkg/parts/.\t.',
      expectedSource: 'r18-dots3-tab',
    },
    {
      label: '(R18 #2 invalidSegmentRegEx vs new URL ordering) node_modules bypassed via n\\tode_modules',
      exportsField: {
        '.': './index.mjs',
        './role/*': './roles/*/session-*.mjs',
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
        './role/%*': null,
      },
      extraEntries: [
        { name: 'package/roles/node_modules/session-node_modules.mjs', content: 'export const source = "r18-nm-tab"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/node_modules', 'probe-pkg/role/\tnode_modules'],
      specifier: 'probe-pkg/role/n\tode_modules',
      expectedSource: 'r18-nm-tab',
    },
  ]

  for (const tc of acceptedCases) {
    const specs = [...(tc.blockedSpecs ?? []), tc.specifier, ...(tc.extraAcceptedSpecs ?? [])]
    const nodeRes = probeRealNode24(t, tc.exportsField, specs, { extraEntries: tc.extraEntries ?? [] })
    for (const bs of tc.blockedSpecs ?? []) {
      assert.equal(nodeRes[bs].ok, false, 'Node 24 must block ' + JSON.stringify(bs) + ' for ' + tc.label)
    }
    for (const okSpec of [tc.specifier, ...(tc.extraAcceptedSpecs ?? [])]) {
      assert.equal(
        nodeRes[okSpec].ok,
        true,
        'Node 24 MUST accept ' + JSON.stringify(okSpec) + ' for ' + tc.label + ': ' + JSON.stringify(nodeRes[okSpec]),
      )
      assert.equal(nodeRes[okSpec].source, tc.expectedSource, tc.label)
    }

    assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
  }

  // Negative controls: ZERO false positives!
  const rejectedCases = [
    {
      label: '(R18 #2 negative) "./index.mj*" with ALL 33 trailing 0x00..0x20 chars + ?/#/%/tab/LF/CR blocked',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './index.mj*',
          './n/%*': null,
          './n/s': null,
          './n/s?': null,
          './n/s?*': null,
          './n/s#': null,
          './n/s#*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
          ...makeAllControlAndSpaceBlockers('./n/s'),
        },
      },
      specifiers: ['probe-pkg/n/s', 'probe-pkg/n/s ', 'probe-pkg/n/s\t', 'probe-pkg/n/s\x00', 'probe-pkg/n/s\x1f', 'probe-pkg/n/s\x7f'],
    },
    {
      label: '(R18 #2 negative) "./index.mj*?1" (query after *) MUST NOT accept trailing space or non-tab C0',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './index.mj*?1',
          './n/%*': null,
          './n/s': null,
          './n/s?': null,
          './n/s?*': null,
          './n/s#': null,
          './n/s#*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
          './n/s\t': null,
          './n/s\t*': null,
          './n/s\n': null,
          './n/s\n*': null,
          './n/s\r': null,
          './n/s\r*': null,
        },
      },
      specifiers: ['probe-pkg/n/s', 'probe-pkg/n/s ', 'probe-pkg/n/s\x01', 'probe-pkg/n/s\x00', 'probe-pkg/n/s\t'],
    },
    {
      label: '(R18 #2 negative) "./index.mj*#1" (fragment after *) MUST NOT accept trailing space or non-tab C0',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './index.mj*#1',
          './n/%*': null,
          './n/s': null,
          './n/s?': null,
          './n/s?*': null,
          './n/s#': null,
          './n/s#*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
          './n/s\t': null,
          './n/s\t*': null,
          './n/s\n': null,
          './n/s\n*': null,
          './n/s\r': null,
          './n/s\r*': null,
        },
      },
      specifiers: ['probe-pkg/n/s', 'probe-pkg/n/s ', 'probe-pkg/n/s\x01'],
    },
    {
      label: '(R18 #2 negative) "./index.mj*s" (non-empty suffix after *) rejects space when tab/LF/CR and Mode 2 blocked',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './index.mj*s',
          './n/s*': null,
          './n/%*': null,
          './n/\t': null,
          './n/\t*': null,
          './n/\n': null,
          './n/\n*': null,
          './n/\r': null,
          './n/\r*': null,
        },
      },
      specifiers: ['probe-pkg/n/ ', 'probe-pkg/n/\x01', 'probe-pkg/n/\t', 'probe-pkg/n/\n', 'probe-pkg/n/\r', 'probe-pkg/n/s?1'],
    },
    {
      label: '(R18 #2 negative) multi-star "./mods/*/file-*" cannot use trailing space (1st * is non-trailing)',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './mods/*/file-*',
          './n/a': null,
          './n/a?': null,
          './n/a?*': null,
          './n/a#': null,
          './n/a#*': null,
          './n/a/*': null,
          './n/a\t*': null,
          './n/a\n*': null,
          './n/a\r*': null,
          './n/a.*': null,
          './n/a%*': null,
          './n/%*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
        },
      },
      extraEntries: [{ name: 'package/mods/a.mjs/file-a.mjs', content: 'export const source = "nope"\n' }],
      specifiers: ['probe-pkg/n/a.mjs', 'probe-pkg/n/a.mjs ', 'probe-pkg/n/a.mjs\x01'],
    },
  ]

  for (const tc of rejectedCases) {
    const nodeRes = probeRealNode24(t, tc.pkgOverrides.exports, tc.specifiers, { extraEntries: tc.extraEntries ?? [] })
    for (const s of tc.specifiers) {
      assert.equal(nodeRes[s].ok, false, 'Node 24 MUST reject ' + JSON.stringify(s) + ' for ' + tc.label)
    }
    assertRejectedByBothVerifiers(
      t,
      { pkgOverrides: tc.pkgOverrides, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
  }
})

// ---------------------------------------------------------------------------
// [3] Edge Case 3: Trailing `/` and empty `//` segments strictly after the
//     first `*` (Mode 2 query/fragment truncation), while keeping invalid
//     segments and pre-`*` / non-pattern trailing `/` & `//` strictly rejected.
// ---------------------------------------------------------------------------
test('Pi R18 #3: trailing / and // strictly after first * proceed to Mode 2 query truncation matching Node 24.22.2', t => {
  const acceptedCases = [
    {
      label: '(R18 #3 exact repro A) "./n/*": "./compat/*/" resolves ./n/pi-shims.mjs?1 and #1',
      exportsField: { '.': './index.mjs', './n/*': './compat/*/' },
      rejectedSpecs: process.platform === 'win32' ? [] : ['probe-pkg/n/pi-shims.mjs'],
      specifier: 'probe-pkg/n/pi-shims.mjs?1',
      extraAcceptedSpecs: ['probe-pkg/n/pi-shims.mjs#1'],
      expectedSource: 'shims',
    },
    {
      label: '(R18 #3 exact repro B) "./n/*": "./compat/*//unused.mjs" resolves ./n/pi-shims.mjs?1 and #1',
      exportsField: { '.': './index.mjs', './n/*': './compat/*//unused.mjs' },
      rejectedSpecs: ['probe-pkg/n/pi-shims.mjs'],
      specifier: 'probe-pkg/n/pi-shims.mjs?1',
      extraAcceptedSpecs: ['probe-pkg/n/pi-shims.mjs#1'],
      expectedSource: 'shims',
    },
    {
      label: '(R18 #3 combined // + trailing / + bad %) "./compat/*//%ZZ.mjs/" resolves ./n/pi-shims.mjs?1',
      exportsField: { '.': './index.mjs', './n/*': './compat/*//%ZZ.mjs/' },
      rejectedSpecs: ['probe-pkg/n/pi-shims.mjs'],
      specifier: 'probe-pkg/n/pi-shims.mjs?1',
      expectedSource: 'shims',
    },
    {
      label: '(R18 #3 trailing / + target ?query) "./compat/*/?v=1" resolves ./n/pi-shims.mjs?1',
      exportsField: { '.': './index.mjs', './n/*': './compat/*/?v=1' },
      rejectedSpecs: process.platform === 'win32' ? [] : ['probe-pkg/n/pi-shims.mjs'],
      specifier: 'probe-pkg/n/pi-shims.mjs?1',
      expectedSource: 'shims',
    },
    {
      label: '(R18 #3 zero-capture + trailing /) "./compat/pi-shims.mjs*/" resolves ./n/?1',
      exportsField: { '.': './index.mjs', './n/*': './compat/pi-shims.mjs*/' },
      specifier: 'probe-pkg/n/?1',
      expectedSource: 'shims',
    },
    {
      label: '(R18 #3 zero-capture + //) "./compat/pi-shims.mjs*//unused" resolves ./n/?1',
      exportsField: { '.': './index.mjs', './n/*': './compat/pi-shims.mjs*//unused' },
      specifier: 'probe-pkg/n/?1',
      expectedSource: 'shims',
    },
    {
      label: '(R18 #3 boundary-split % before * + // after *) "./compat/pi-%*//unused.mjs" resolves ./n/73hims.mjs?1',
      exportsField: { '.': './index.mjs', './n/*': './compat/pi-%*//unused.mjs' },
      specifier: 'probe-pkg/n/73hims.mjs?1',
      expectedSource: 'shims',
    },
    {
      label: '(R18 #3 root wildcard trailing / and //) "./*/", "./*/*/", "./*//*.mjs" resolve ./n/index.mjs?1',
      exportsField: {
        '.': './index.mjs',
        './a/*': './*/',
        './b/*': './*/*/',
        './c/*': './*//*.mjs',
      },
      specifier: 'probe-pkg/a/index.mjs?1',
      extraAcceptedSpecs: ['probe-pkg/b/index.mjs?1', 'probe-pkg/c/index.mjs?1'],
      expectedSource: 'index',
    },
    {
      label: '(R18 #3 + #2 combined) "./compat/*/" with p* and %* blocked still resolves via \\tpi-shims.mjs?1',
      exportsField: {
        '.': './index.mjs',
        './n/*': './compat/*/',
        './n/p*': null,
        './n/%*': null,
      },
      rejectedSpecs: ['probe-pkg/n/pi-shims.mjs?1', 'probe-pkg/n/%70i-shims.mjs?1'],
      specifier: 'probe-pkg/n/\tpi-shims.mjs?1',
      expectedSource: 'shims',
    },
    {
      label: '(R18 #3 JSON subpath) "./data/*.json": "./compat/*/" with compat/cfg.json resolves ./data/cfg.json?1.json',
      exportsField: { '.': './index.mjs', './data/*.json': './compat/*/' },
      extraEntries: [{ name: 'package/compat/cfg.json', content: '{"source":"r18-json-slash"}\n' }],
      specifier: 'probe-pkg/data/cfg.json?1.json',
      withJson: true,
      expectedSource: 'r18-json-slash',
    },
  ]

  for (const tc of acceptedCases) {
    const specs = [...(tc.rejectedSpecs ?? []), tc.specifier, ...(tc.extraAcceptedSpecs ?? [])]
    const nodeRes = probeRealNode24(t, tc.exportsField, specs, {
      extraEntries: tc.extraEntries ?? [],
      withJson: Boolean(tc.withJson),
    })
    for (const rs of tc.rejectedSpecs ?? []) {
      assert.equal(nodeRes[rs].ok, false, 'Node 24 must reject ' + JSON.stringify(rs) + ' for ' + tc.label)
    }
    for (const okSpec of [tc.specifier, ...(tc.extraAcceptedSpecs ?? [])]) {
      assert.equal(
        nodeRes[okSpec].ok,
        true,
        'Node 24 MUST accept ' + JSON.stringify(okSpec) + ' for ' + tc.label + ': ' + JSON.stringify(nodeRes[okSpec]),
      )
      assert.equal(nodeRes[okSpec].source, tc.expectedSource, tc.label)
    }

    assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
  }

  // Negative controls for #3
  const rejectedCases = [
    {
      label: '(R18 #3 negative) "./absent/*/" with ZERO files under absent/',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './absent/*/' } },
      specifiers: ['probe-pkg/n/a.mjs?1'],
    },
    {
      label: '(R18 #3 negative) "./absent/*//unused.mjs" with ZERO files under absent/',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './absent/*//unused.mjs' } },
      specifiers: ['probe-pkg/n/a.mjs?1'],
    },
    {
      label: '(R18 #3 negative) "./compat/*/" with ONLY unloadable compat/notes.md',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './compat/*/' } },
      omitPaths: ['package/compat/pi-shims.mjs'],
      extraEntries: [{ name: 'package/compat/notes.md', content: '# md\n' }],
      specifiers: ['probe-pkg/n/notes.md?1'],
    },
    {
      label: '(R18 #3 negative) "./compat/*/" with ALL witnesses blocked (p*/%*/tab/LF/CR)',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './compat/*/',
          './n/p*': null,
          './n/%*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
        },
      },
      specifiers: ['probe-pkg/n/pi-shims.mjs?1', 'probe-pkg/n/%70i-shims.mjs?1', 'probe-pkg/n/\tpi-shims.mjs?1'],
    },
    {
      label: '(R18 #3 negative) // BEFORE first * ("./compat//*") strictly rejected',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './compat//*' } },
      skipNodeProbe: true,
    },
    {
      label: '(R18 #3 negative) leading .// BEFORE first * (".//*") strictly rejected',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './/*' } },
      skipNodeProbe: true,
    },
    {
      label: '(R18 #3 negative) invalid .. segment after * ("./compat/*/../index.mjs")',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './compat/*/../index.mjs' } },
      specifiers: ['probe-pkg/n/pi-shims.mjs?1'],
    },
    {
      label: '(R18 #3 negative) invalid . segment after * ("./compat/*/./index.mjs")',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './compat/*/./index.mjs' } },
      specifiers: ['probe-pkg/n/pi-shims.mjs?1'],
    },
    {
      label: '(R18 #3 negative) invalid node_modules segment after * ("./compat/*/node_modules/a.mjs")',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './compat/*/node_modules/a.mjs' } },
      specifiers: ['probe-pkg/n/pi-shims.mjs?1'],
    },
    {
      label: '(R18 #3 negative) encoded %2e%2e segment after * ("./compat/*/%2e%2e/index.mjs")',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './compat/*/%2e%2e/index.mjs' } },
      specifiers: ['probe-pkg/n/pi-shims.mjs?1'],
    },
    {
      label: '(R18 #3 negative) exact non-pattern trailing / ("./compat/pi-shims.mjs/")',
      pkgOverrides: { exports: { '.': './index.mjs', './n': './compat/pi-shims.mjs/' } },
      specifiers: ['probe-pkg/n'],
      skipNodeProbe: process.platform === 'win32',
    },
    {
      label: '(R18 #3 negative) exact non-pattern double // ("./compat//pi-shims.mjs")',
      pkgOverrides: { exports: { '.': './index.mjs', './n': './compat//pi-shims.mjs' } },
      skipNodeProbe: true,
    },
    {
      label: '(R18 #3 negative) non-pattern key with literal * and trailing / ("./compat/*/")',
      pkgOverrides: { exports: { '.': './index.mjs', './n': './compat/*/' } },
      specifiers: ['probe-pkg/n'],
    },
    {
      label: '(R18 #3 negative) non-exports main "./compat/*/" strictly rejected',
      pkgOverrides: { main: './compat/*/' },
      skipNodeProbe: true,
    },
    {
      label: '(R18 #3 negative) non-exports pi.extensions ["./compat/*/"] strictly rejected',
      pkgOverrides: { pi: { extensions: ['./compat/*/'] } },
      skipNodeProbe: true,
    },
  ]

  for (const tc of rejectedCases) {
    if (!tc.skipNodeProbe && tc.specifiers) {
      const nodeRes = probeRealNode24(t, tc.pkgOverrides.exports, tc.specifiers, {
        extraEntries: tc.extraEntries ?? [],
        omitPaths: tc.omitPaths ?? [],
      })
      for (const s of tc.specifiers) {
        assert.equal(nodeRes[s].ok, false, 'Node 24 MUST reject ' + JSON.stringify(s) + ' for ' + tc.label)
      }
    }
    assertRejectedByBothVerifiers(
      t,
      {
        pkgOverrides: tc.pkgOverrides,
        extraEntries: tc.extraEntries ?? [],
        omitPaths: tc.omitPaths ?? [],
      },
      tc.label,
    )
  }
})

// ---------------------------------------------------------------------------
// [4] DSH R17 #8: Literal `$&`, `$$`, `$``, `$'`, `$1` in wildcard substitution
//     (never interpreted as JS String.prototype.replace/replaceAll syntax).
// ---------------------------------------------------------------------------
test('DSH R17 #8: literal $&, $$, $`, $\', $1 wildcard matches are substituted literally matching Node 24.22.2', t => {
  const acceptedCases = [
    {
      label: '(DSH R17 #8 exact repro) "./n/*": "./mods/*.mjs" with mods/$&.mjs resolves ./n/$&',
      exportsField: { '.': './index.mjs', './n/*': './mods/*.mjs' },
      extraEntries: [{ name: 'package/mods/$&.mjs', content: 'export const source = "dollar-amp"\n' }],
      specifier: 'probe-pkg/n/$&',
      expectedSource: 'dollar-amp',
    },
    {
      label: '(DSH R17 #8) "./n/*": "./mods/*.mjs" with mods/$$.mjs resolves ./n/$$',
      exportsField: { '.': './index.mjs', './n/*': './mods/*.mjs' },
      extraEntries: [{ name: 'package/mods/$$.mjs', content: 'export const source = "dollar-dollar"\n' }],
      specifier: 'probe-pkg/n/$$',
      expectedSource: 'dollar-dollar',
    },
    {
      label: '(DSH R17 #8) "./n/*": "./mods/*.mjs" with mods/$`.mjs resolves ./n/$`',
      exportsField: { '.': './index.mjs', './n/*': './mods/*.mjs' },
      extraEntries: [{ name: 'package/mods/$`.mjs', content: 'export const source = "dollar-backtick"\n' }],
      specifier: 'probe-pkg/n/$`',
      expectedSource: 'dollar-backtick',
    },
    {
      label: '(DSH R17 #8) "./n/*": "./mods/*.mjs" with mods/$\'.mjs resolves ./n/$\'',
      exportsField: { '.': './index.mjs', './n/*': './mods/*.mjs' },
      extraEntries: [{ name: "package/mods/$'.mjs", content: 'export const source = "dollar-quote"\n' }],
      specifier: "probe-pkg/n/$'",
      expectedSource: 'dollar-quote',
    },
    {
      label: '(DSH R17 #8 multi-*) "./n/*": "./mods/*-*.mjs" with mods/$&-$&.mjs resolves ./n/$&',
      exportsField: { '.': './index.mjs', './n/*': './mods/*-*.mjs' },
      extraEntries: [{ name: 'package/mods/$&-$&.mjs', content: 'export const source = "dollar-multi"\n' }],
      specifier: 'probe-pkg/n/$&',
      expectedSource: 'dollar-multi',
    },
    {
      label: '(DSH R17 #8 Mode 2) "./n/*": "./mods/*/" with mods/$&.mjs resolves ./n/$&.mjs?1',
      exportsField: { '.': './index.mjs', './n/*': './mods/*/' },
      extraEntries: [{ name: 'package/mods/$&.mjs', content: 'export const source = "dollar-mode2"\n' }],
      specifier: 'probe-pkg/n/$&.mjs?1',
      expectedSource: 'dollar-mode2',
    },
    {
      label: '(DSH R17 #8 exact blocked -> percent) "./n/$&": null still resolves ./n/%24&',
      exportsField: {
        '.': './index.mjs',
        './n/*': './mods/*.mjs',
        './n/$&': null,
        './n/$&*': null,
      },
      extraEntries: [{ name: 'package/mods/$&.mjs', content: 'export const source = "dollar-pct"\n' }],
      blockedSpecs: ['probe-pkg/n/$&'],
      specifier: 'probe-pkg/n/%24&',
      expectedSource: 'dollar-pct',
    },
  ]

  for (const tc of acceptedCases) {
    const specs = [...(tc.blockedSpecs ?? []), tc.specifier]
    const nodeRes = probeRealNode24(t, tc.exportsField, specs, { extraEntries: tc.extraEntries })
    for (const bs of tc.blockedSpecs ?? []) {
      assert.equal(nodeRes[bs].ok, false, 'Node 24 must block ' + bs + ' for ' + tc.label)
    }
    assert.equal(
      nodeRes[tc.specifier].ok,
      true,
      'Node 24 MUST accept ' + tc.specifier + ' for ' + tc.label + ': ' + JSON.stringify(nodeRes[tc.specifier]),
    )
    assert.equal(nodeRes[tc.specifier].source, tc.expectedSource, tc.label)

    assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries },
      tc.label,
    )
  }

  // Negative control: literal mods/$&.mjs with ALL spellings ($, %, tab/LF/CR) blocked is unreachable
  const blockedDollarExports = {
    '.': './index.mjs',
    './n/*': './mods/*.mjs',
    './n/$*': null,
    './n/%*': null,
    './n/\t*': null,
    './n/\n*': null,
    './n/\r*': null,
  }
  const dollarEntry = [{ name: 'package/mods/$&.mjs', content: 'export const source = "blocked"\n' }]
  const nodeRes = probeRealNode24(
    t,
    blockedDollarExports,
    ['probe-pkg/n/$&', 'probe-pkg/n/%24&', 'probe-pkg/n/\t$&', 'probe-pkg/n/$&.mjs?1'],
    { extraEntries: dollarEntry },
  )
  for (const res of Object.values(nodeRes)) {
    assert.equal(res.ok, false)
  }
  assertRejectedByBothVerifiers(
    t,
    { pkgOverrides: { exports: blockedDollarExports }, extraEntries: dollarEntry },
    '(DSH R17 #8 negative) mods/$&.mjs fully blocked',
  )
})

// ---------------------------------------------------------------------------
// [5] End-to-end real `pack-line.mjs` CLI (`--slots 0` & `--check`) combining
//     ALL Pi R18 #1/#2/#3 and DSH R17 #7/#8 patterns, cross-checked against
//     live Node 24.22.2 import() on the extracted published tarball.
// ---------------------------------------------------------------------------
test('Pi R18 #1/#2/#3 & DSH R17 #7/#8: real pack-line.mjs CLI (--slots 0 & --check) packs combined patterns and loads on Node 24.22.2', t => {
  const { pkgRoot } = makeSandboxPackage(t, {
    pkgOverrides: {
      exports: {
        '.': './index.mjs',
        './adj/*': './adapter/arti%**acts.mjs',
        './adj/66*': null,
        './sp/*': './index.mj*',
        './sp/%*': null,
        './sp/s': null,
        './sp/s?': null,
        './sp/s?*': null,
        './sp/s#': null,
        './sp/s#*': null,
        './sp/\t*': null,
        './sp/\n*': null,
        './sp/\r*': null,
        './sp/s\t': null,
        './sp/s\t*': null,
        './sp/s\n': null,
        './sp/s\n*': null,
        './sp/s\r': null,
        './sp/s\r*': null,
        './ts/*': './compat/*/',
        './ds/*': './compat/*//unused.mjs',
        './pct/*': './mods/*%*.mjs',
        './pct/%*': null,
        './pct/4%*': null,
        './pct/41A*': null,
        './pct/41%*': null,
        './dol/*': './mods/*.mjs',
        './package.json': './package.json',
      },
      files: [...manifest.files, 'mods'],
    },
    extraFiles: [
      { relPath: 'adapter/artifacts.mjs', content: 'export const source = "cli-r18-adj"\n' },
      { relPath: 'compat/probe-shim.mjs', content: 'export const source = "cli-shims"\n' },
      { relPath: 'mods/41A.mjs', content: 'export const source = "cli-dsh-r17-7"\n' },
      { relPath: 'mods/$&.mjs', content: 'export const source = "cli-dsh-r17-8"\n' },
    ],
  })
  fs.writeFileSync(
    path.join(pkgRoot, 'index.mjs'),
    'export const source = "cli-index"\nexport default function ext() {}\n',
  )

  const outDir = makeTempDir(t, 'pi-r18-cli-out-')
  const packProc = runPackCli(pkgRoot, ['--slots', '0', '--out', outDir])
  assert.equal(packProc.status, 0, 'pack CLI must succeed:\n' + packProc.stdout + '\n' + packProc.stderr)

  const checkProc = runPackCli(pkgRoot, ['--slots', '0', '--check', '--out', outDir])
  assert.equal(checkProc.status, 0, 'pack --check CLI must succeed:\n' + checkProc.stdout + '\n' + checkProc.stderr)

  const snap = readPublishedPack(outDir, { verify: true })
  assert.equal(snap.verified, true)
  const tarName = 'pi-unitflow-' + manifest.version + '0.tgz'
  const nodeResults = probeExtractedTarballWithNode24(t, snap.archives[tarName].path, [
    'probe-pkg',
    'probe-pkg/adj/6',
    'probe-pkg/sp/s',
    'probe-pkg/sp/s ',
    'probe-pkg/ts/probe-shim.mjs?1',
    'probe-pkg/ds/probe-shim.mjs?1',
    'probe-pkg/pct/41',
    'probe-pkg/dol/$&',
  ])
  assert.equal(nodeResults['probe-pkg'].ok, true)
  assert.equal(nodeResults['probe-pkg'].source, 'cli-index')
  assert.equal(nodeResults['probe-pkg/adj/6'].ok, true)
  assert.equal(nodeResults['probe-pkg/adj/6'].source, 'cli-r18-adj')
  assert.equal(nodeResults['probe-pkg/sp/s'].ok, false)
  assert.equal(nodeResults['probe-pkg/sp/s '].ok, true)
  assert.equal(nodeResults['probe-pkg/sp/s '].source, 'cli-index')
  assert.equal(nodeResults['probe-pkg/ts/probe-shim.mjs?1'].ok, true)
  assert.equal(nodeResults['probe-pkg/ts/probe-shim.mjs?1'].source, 'cli-shims')
  assert.equal(nodeResults['probe-pkg/ds/probe-shim.mjs?1'].ok, true)
  assert.equal(nodeResults['probe-pkg/ds/probe-shim.mjs?1'].source, 'cli-shims')
  assert.equal(nodeResults['probe-pkg/pct/41'].ok, true)
  assert.equal(nodeResults['probe-pkg/pct/41'].source, 'cli-dsh-r17-7')
  assert.equal(nodeResults['probe-pkg/dol/$&'].ok, true)
  assert.equal(nodeResults['probe-pkg/dol/$&'].source, 'cli-dsh-r17-8')
})
