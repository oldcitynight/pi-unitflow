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
  packLines,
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
  const pkgRoot = makeTempDir(t, 'pi-r15-pkg-')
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

  const unpackedDir = makeTempDir(t, 'pi-r15-unpacked-')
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

function probeRealNode24(t, exportsField, specifiers, { extraEntries = [] } = {}) {
  const probeRoot = makeTempDir(t, 'pi-r15-node24-')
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
  assert.equal(proc.status, 0, 'Node 24 probe failed:\n' + proc.stderr + '\n' + proc.stdout)
  return JSON.parse(proc.stdout)
}

function probeExtractedTarballWithNode24(t, tarballPath, specifiers) {
  const probeRoot = makeTempDir(t, 'pi-r15-tar-node-')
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

  const outDir = makeTempDir(t, 'pi-r15-ok-out-')
  const stageDir = makeTempDir(t, 'pi-r15-ok-stage-')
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

  const outPub = makeTempDir(t, 'pi-r15-rej-pub-')
  const stageDir = makeTempDir(t, 'pi-r15-rej-stage-')
  fs.writeFileSync(path.join(stageDir, tarName), archiveBytes)
  assert.throws(
    () => publishPackArtifacts(outPub, stageDir, { [tarName]: sha256(archiveBytes) }, [compat]),
    matchErr,
    'publishPackArtifacts must reject ' + label,
  )
  assert.equal(fs.existsSync(path.join(outPub, tarName)), false, 'rejected publish must not write tarball for ' + label)

  const outRead = makeTempDir(t, 'pi-r15-rej-read-')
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
// [1] Pi R15 #12 (P2): Wildcard reachability via percent-encoded spellings
//     (and bare trailing-* query/hash suffixes), matching Node 24.22.2.
// ---------------------------------------------------------------------------
test('Pi R15 #12: recognizes wildcard files reachable via percent-encoded spellings and rejects truly unreachable wildcards, matching Node 24.22.2', t => {
  const acceptedCases = [
    {
      label: '(12 exact repro) "./role/*": "./platfor*/evidence.*js" with "./role/m": null reachable via "./role/%6d"',
      exportsField: {
        '.': './index.mjs',
        './role/*': './platfor*/evidence.*js',
        './role/m': null,
      },
      extraEntries: [
        { name: 'package/platform/evidence.mjs', content: 'export const source = "evidence-mjs"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/m'],
      reachableSpec: 'probe-pkg/role/%6d',
      expectedSource: 'evidence-mjs',
    },
    {
      label: 'uppercase hex "%6D" reaches platform/evidence.mjs when both "m" and "%6d" are null',
      exportsField: {
        '.': './index.mjs',
        './role/*': './platfor*/evidence.*js',
        './role/m': null,
        './role/%6d': null,
      },
      extraEntries: [
        { name: 'package/platform/evidence.mjs', content: 'export const source = "evidence-upper"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/m', 'probe-pkg/role/%6d'],
      reachableSpec: 'probe-pkg/role/%6D',
      expectedSource: 'evidence-upper',
    },
    {
      label: 'multi-char exact null "./role/adapter": null bypassed via "./role/%61dapter"',
      exportsField: {
        '.': './index.mjs',
        './role/*': './*/session-*.mjs',
        './role/adapter': null,
      },
      extraEntries: [
        { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "session-adapter"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/adapter'],
      reachableSpec: 'probe-pkg/role/%61dapter',
      expectedSource: 'session-adapter',
    },
    {
      label: 'exact null + "./role/%*": null bypassed by percent-encoding second byte "./role/p%69-host"',
      exportsField: {
        '.': './index.mjs',
        './role/*': './adapter/*.mjs',
        './role/pi-host': null,
        './role/%*': null,
      },
      blockedSpecs: ['probe-pkg/role/pi-host', 'probe-pkg/role/%70i-host'],
      reachableSpec: 'probe-pkg/role/p%69-host',
      expectedSource: 'host',
    },
    {
      label: 'prefix wildcard null "./role/a*": null bypassed via "./role/%61dapter"',
      exportsField: {
        '.': './index.mjs',
        './role/*': './*/session-*.mjs',
        './role/a*': null,
      },
      extraEntries: [
        { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "session-adapter"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/adapter'],
      reachableSpec: 'probe-pkg/role/%61dapter',
      expectedSource: 'session-adapter',
    },
    {
      label: 'suffix wildcard null "./role/*er": null bypassed via "./role/adapte%72"',
      exportsField: {
        '.': './index.mjs',
        './role/*': './*/session-*.mjs',
        './role/*er': null,
      },
      extraEntries: [
        { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "session-adapter"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/adapter', 'probe-pkg/role/%61dapter'],
      reachableSpec: 'probe-pkg/role/adapte%72',
      expectedSource: 'session-adapter',
    },
    {
      label: 'simultaneous prefix "./role/a*": null and suffix "./role/*r": null bypassed via "./role/%61dapte%72"',
      exportsField: {
        '.': './index.mjs',
        './role/*': './*/session-*.mjs',
        './role/a*': null,
        './role/*r': null,
      },
      extraEntries: [
        { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "both-ends"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/adapter', 'probe-pkg/role/%61dapter', 'probe-pkg/role/adapte%72'],
      reachableSpec: 'probe-pkg/role/%61dapte%72',
      expectedSource: 'both-ends',
    },
    {
      label: 'multi-char prefix+suffix blockers with %* and *2 bypassed via "./role/a%64apt%65r"',
      exportsField: {
        '.': './index.mjs',
        './role/*': './*/session-*.mjs',
        './role/ad*': null,
        './role/%*': null,
        './role/*er': null,
        './role/*2': null,
      },
      extraEntries: [
        { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "mid-escape"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/adapter', 'probe-pkg/role/%61dapter', 'probe-pkg/role/a%64apter', 'probe-pkg/role/a%64apte%72'],
      reachableSpec: 'probe-pkg/role/a%64apt%65r',
      expectedSource: 'mid-escape',
    },
    {
      label: 'exact shadowing key "./role/adapter": "./index.mjs" leaves "./role/%61dapter" resolving through wildcard',
      exportsField: {
        '.': './index.mjs',
        './role/*': './*/session-*.mjs',
        './role/adapter': './index.mjs',
      },
      extraEntries: [
        { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "session-adapter"\n' },
      ],
      shadowedSpec: { spec: 'probe-pkg/role/adapter', source: 'index' },
      reachableSpec: 'probe-pkg/role/%61dapter',
      expectedSource: 'session-adapter',
    },
    {
      label: 'slash inside patternMatch "a/b" encodes non-slash byte "./role/%61/b" (never %2f)',
      exportsField: {
        '.': './index.mjs',
        './role/*': './mods/*.mjs',
        './role/a/b': null,
      },
      extraEntries: [
        { name: 'package/mods/a/b.mjs', content: 'export const source = "slash-ab"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/a/b', 'probe-pkg/role/a%2fb'],
      reachableSpec: 'probe-pkg/role/%61/b',
      expectedSource: 'slash-ab',
    },
    {
      label: 'trailing-slash wildcard "./role/*/": "./*/pi-host.mjs" with "./role/a*/": null reachable via "./role/%61dapter/"',
      exportsField: {
        '.': './index.mjs',
        './role/*/': './*/pi-host.mjs',
        './role/a*/': null,
      },
      blockedSpecs: ['probe-pkg/role/adapter/'],
      reachableSpec: 'probe-pkg/role/%61dapter/',
      expectedSource: 'host',
    },
    {
      label: 'UTF-8 non-ASCII patternMatch "é" with "./role/é": null reachable via "./role/%c3%a9"',
      exportsField: {
        '.': './index.mjs',
        './role/*': './mods/*.mjs',
        './role/é': null,
      },
      extraEntries: [
        { name: 'package/mods/é.mjs', content: 'export const source = "utf8-e"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/é'],
      reachableSpec: 'probe-pkg/role/%c3%a9',
      expectedSource: 'utf8-e',
    },
    {
      label: 'bare trailing-* "./role/*": "./adapter/*" escapes exact+%*+*s+*3 via query suffix "./role/pi-host.mjs?1"',
      exportsField: {
        '.': './index.mjs',
        './role/*': './adapter/*',
        './role/pi-host.mjs': null,
        './role/%*': null,
        './role/*s': null,
        './role/*3': null,
      },
      blockedSpecs: ['probe-pkg/role/pi-host.mjs', 'probe-pkg/role/%70i-host.mjs', 'probe-pkg/role/pi-host.mj%73'],
      reachableSpec: 'probe-pkg/role/pi-host.mjs?1',
      expectedSource: 'host',
    },
  ]

  for (const tc of acceptedCases) {
    const specs = [
      ...(tc.blockedSpecs ?? []),
      ...(tc.shadowedSpec ? [tc.shadowedSpec.spec] : []),
      tc.reachableSpec,
    ]
    const nodeRes = probeRealNode24(t, tc.exportsField, specs, {
      extraEntries: tc.extraEntries ?? [],
    })
    for (const bs of tc.blockedSpecs ?? []) {
      assert.equal(nodeRes[bs].ok, false, 'Node 24 must block ' + bs + ' for ' + tc.label)
    }
    if (tc.shadowedSpec) {
      assert.equal(nodeRes[tc.shadowedSpec.spec].ok, true, tc.label)
      assert.equal(nodeRes[tc.shadowedSpec.spec].source, tc.shadowedSpec.source, tc.label)
    }
    assert.equal(
      nodeRes[tc.reachableSpec].ok,
      true,
      'Node 24 MUST resolve ' + tc.reachableSpec + ' for ' + tc.label + ': ' + JSON.stringify(nodeRes),
    )
    assert.equal(nodeRes[tc.reachableSpec].source, tc.expectedSource, tc.label)

    assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
  }

  // Truly unreachable wildcard controls MUST remain rejected (matching Node 24.22.2).
  const rejectedCases = [
    {
      label: '"./role/*": "./platfor*/evidence.*js" blocked by m, m*, %*, and tab/LF/CR',
      exportsField: {
        '.': './index.mjs',
        './role/*': './platfor*/evidence.*js',
        './role/m': null,
        './role/m*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      extraEntries: [
        { name: 'package/platform/evidence.mjs', content: 'export const source = "ev"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/m', 'probe-pkg/role/%6d', 'probe-pkg/role/%6D', 'probe-pkg/role/m/evidence.mjs?1', 'probe-pkg/role/\tm'],
    },
    {
      label: '"./role/*": "./platfor*/evidence.*js" blocked by exact m/%6d/%6D + prefix m*/%*/tab/LF/CR (no direct or query escape)',
      exportsField: {
        '.': './index.mjs',
        './role/*': './platfor*/evidence.*js',
        './role/m': null,
        './role/%6d': null,
        './role/%6D': null,
        './role/m*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      extraEntries: [
        { name: 'package/platform/evidence.mjs', content: 'export const source = "ev"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/m', 'probe-pkg/role/%6d', 'probe-pkg/role/%6D', 'probe-pkg/role/m/evidence.mjs?1', 'probe-pkg/role/\tm'],
    },
    {
      label: '"./role/*": "./adapter/*.mjs" blocked by p*, %*, and tab/LF/CR',
      exportsField: {
        '.': './index.mjs',
        './role/*': './adapter/*.mjs',
        './role/p*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      blockedSpecs: ['probe-pkg/role/pi-host', 'probe-pkg/role/%70i-host', 'probe-pkg/role/p%69-host', 'probe-pkg/role/pi-hos%74', 'probe-pkg/role/pi-host.mjs?1', 'probe-pkg/role/\tpi-host'],
    },
    {
      label: '"./role/*": "./roles/*/session-*.mjs" blocked by a*, %*, and tab/LF/CR',
      exportsField: {
        '.': './index.mjs',
        './role/*': './roles/*/session-*.mjs',
        './role/a*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      extraEntries: [
        { name: 'package/roles/adapter/session-adapter.mjs', content: 'export const source = "ad"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/adapter', 'probe-pkg/role/%61dapter', 'probe-pkg/role/a%64apter', 'probe-pkg/role/adapter/session-adapter.mjs?1', 'probe-pkg/role/\tadapter'],
    },
    {
      label: '"./role/*": "./mods/*.mjs" blocked by a*, %*, and tab/LF/CR (blocking direct, query, and ignorable escapes)',
      exportsField: {
        '.': './index.mjs',
        './role/*': './mods/*.mjs',
        './role/a*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      extraEntries: [
        { name: 'package/mods/ab.mjs', content: 'export const source = "ab"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/ab', 'probe-pkg/role/a%62', 'probe-pkg/role/%61b', 'probe-pkg/role/%61%62', 'probe-pkg/role/ab.mjs?1', 'probe-pkg/role/\tab'],
    },
    {
      label: 'literal "%" filename with "./role/%*": null AND tab/LF/CR blockers has no valid encoding, query, or ignorable escape',
      exportsField: {
        '.': './index.mjs',
        './role/*': './mods/*.mjs',
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      extraEntries: [
        { name: 'package/mods/%.mjs', content: 'export const source = "pct"\n' },
      ],
      blockedSpecs: ['probe-pkg/role/%25', 'probe-pkg/role/%2525', 'probe-pkg/role/%25.mjs?1', 'probe-pkg/role/\t%25', 'probe-pkg/role/%\t25'],
    },
    {
      label: 'bare trailing-* "./role/*": "./adapter/*" still blocked by p*, %*, and tab/LF/CR',
      exportsField: {
        '.': './index.mjs',
        './role/*': './adapter/*',
        './role/p*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      blockedSpecs: ['probe-pkg/role/pi-host.mjs', 'probe-pkg/role/pi-host.mjs?1', 'probe-pkg/role/%70i-host.mjs', 'probe-pkg/role/\tpi-host.mjs'],
    },
  ]

  for (const tc of rejectedCases) {
    const nodeRes = probeRealNode24(t, tc.exportsField, tc.blockedSpecs, {
      extraEntries: tc.extraEntries ?? [],
    })
    for (const bs of tc.blockedSpecs) {
      assert.equal(nodeRes[bs].ok, false, 'Node 24 MUST reject ' + bs + ' for ' + tc.label)
    }
    assertRejectedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
  }

  // Positive control: explicit "./role/*": null non-root blocker alongside valid exports is allowed by Node 24.
  {
    const exportsField = {
      '.': './index.mjs',
      './role/*': null,
    }
    const nodeRes = probeRealNode24(t, exportsField, ['probe-pkg', 'probe-pkg/role/m', 'probe-pkg/role/%6d'])
    assert.equal(nodeRes['probe-pkg'].ok, true)
    assert.equal(nodeRes['probe-pkg/role/m'].ok, false)
    assert.equal(nodeRes['probe-pkg/role/%6d'].ok, false)
    assertAcceptedByBothVerifiers(t, { pkgOverrides: { exports: exportsField } }, '"./role/*": null explicit blocker')
  }
})

// ---------------------------------------------------------------------------
// [2] Pi R15 #13 (P2): Wildcard targets in hidden directories
//     ("./parts/*": "./.*/index.mjs" -> .generated/index.mjs), while still
//     rejecting fixed invalid segments (././*, ./../*, ./node_modules/*) and
//     invalid patternMatch values (., .., node_modules).
// ---------------------------------------------------------------------------
test('Pi R15 #13: accepts hidden-directory wildcard targets matching real files and rejects fixed invalid segments, matching Node 24.22.2', t => {
  const acceptedCases = [
    {
      label: '(13 exact repro) "./parts/*": "./.*/index.mjs" -> .generated/index.mjs',
      exportsField: {
        '.': './index.mjs',
        './parts/*': './.*/index.mjs',
      },
      extraEntries: [
        { name: 'package/.generated/index.mjs', content: 'export const source = "dot-generated"\n' },
      ],
      specifier: 'probe-pkg/parts/generated',
      expectedSource: 'dot-generated',
    },
    {
      label: 'combined #12+#13: "./parts/*": "./.*/index.mjs" with "./parts/generated": null reachable via "./parts/%67enerated"',
      exportsField: {
        '.': './index.mjs',
        './parts/*': './.*/index.mjs',
        './parts/generated': null,
      },
      extraEntries: [
        { name: 'package/.generated/index.mjs', content: 'export const source = "dot-generated-pct"\n' },
      ],
      specifier: 'probe-pkg/parts/%67enerated',
      expectedSource: 'dot-generated-pct',
    },
    {
      label: 'nested hidden directory "./parts/*": "./dir/.*/index.mjs" -> dir/.hidden/index.mjs',
      exportsField: {
        '.': './index.mjs',
        './parts/*': './dir/.*/index.mjs',
      },
      extraEntries: [
        { name: 'package/dir/.hidden/index.mjs', content: 'export const source = "dir-dot-hidden"\n' },
      ],
      specifier: 'probe-pkg/parts/hidden',
      expectedSource: 'dir-dot-hidden',
    },
    {
      label: 'repeated-* hidden directory "./parts/*": "./dir/.*/*.mjs" -> dir/.hidden/hidden.mjs',
      exportsField: {
        '.': './index.mjs',
        './parts/*': './dir/.*/*.mjs',
      },
      extraEntries: [
        { name: 'package/dir/.hidden/hidden.mjs', content: 'export const source = "dir-hidden-rep"\n' },
      ],
      specifier: 'probe-pkg/parts/hidden',
      expectedSource: 'dir-hidden-rep',
    },
    {
      label: 'double-dot prefix directory "./parts/*": "./..*/index.mjs" -> ..generated/index.mjs',
      exportsField: {
        '.': './index.mjs',
        './parts/*': './..*/index.mjs',
      },
      extraEntries: [
        { name: 'package/..generated/index.mjs', content: 'export const source = "dotdot-generated"\n' },
      ],
      specifier: 'probe-pkg/parts/generated',
      expectedSource: 'dotdot-generated',
    },
    {
      label: 'trailing-dot directory "./parts/*": "./*./index.mjs" -> foo./index.mjs',
      exportsField: {
        '.': './index.mjs',
        './parts/*': './*./index.mjs',
      },
      extraEntries: [
        { name: 'package/foo./index.mjs', content: 'export const source = "foo-dot"\n' },
      ],
      specifier: 'probe-pkg/parts/foo',
      expectedSource: 'foo-dot',
    },
    {
      label: 'percent-encoded leading dot "./parts/*": "./%2e*/index.mjs" -> .generated/index.mjs',
      exportsField: {
        '.': './index.mjs',
        './parts/*': './%2e*/index.mjs',
      },
      extraEntries: [
        { name: 'package/.generated/index.mjs', content: 'export const source = "enc-dot-gen"\n' },
      ],
      specifier: 'probe-pkg/parts/generated',
      expectedSource: 'enc-dot-gen',
    },
    {
      label: 'hidden filename wildcard "./parts/*": "./.*" -> .hidden.mjs',
      exportsField: {
        '.': './index.mjs',
        './parts/*': './.*',
      },
      extraEntries: [
        { name: 'package/.hidden.mjs', content: 'export const source = "dot-file"\n' },
      ],
      specifier: 'probe-pkg/parts/hidden.mjs',
      expectedSource: 'dot-file',
    },
    {
      label: 'node_modules-prefixed directory "./parts/*": "./node_modules*/index.mjs" -> node_modules2/index.mjs',
      exportsField: {
        '.': './index.mjs',
        './parts/*': './node_modules*/index.mjs',
      },
      extraEntries: [
        { name: 'package/node_modules2/index.mjs', content: 'export const source = "nm2"\n' },
      ],
      specifier: 'probe-pkg/parts/2',
      expectedSource: 'nm2',
    },
  ]

  for (const tc of acceptedCases) {
    const nodeRes = probeRealNode24(t, tc.exportsField, [tc.specifier], {
      extraEntries: tc.extraEntries,
    })
    assert.equal(nodeRes[tc.specifier].ok, true, 'Node 24 MUST accept ' + tc.label + ': ' + JSON.stringify(nodeRes))
    assert.equal(nodeRes[tc.specifier].source, tc.expectedSource, tc.label)

    assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries },
      tc.label,
    )
  }

  const rejectedCases = [
    {
      label: 'fixed "." segment "././*/index.mjs"',
      exportsField: { '.': './index.mjs', './parts/*': '././*/index.mjs' },
      extraEntries: [{ name: 'package/sub/index.mjs', content: 'export const source = "sub"\n' }],
      specifier: 'probe-pkg/parts/sub',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'fixed ".." segment "./../*/index.mjs"',
      exportsField: { '.': './index.mjs', './parts/*': './../*/index.mjs' },
      extraEntries: [{ name: 'package/sub/index.mjs', content: 'export const source = "sub"\n' }],
      specifier: 'probe-pkg/parts/sub',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'fixed "node_modules" segment "./node_modules/*/index.mjs"',
      exportsField: { '.': './index.mjs', './parts/*': './node_modules/*/index.mjs' },
      extraEntries: [{ name: 'package/node_modules/sub/index.mjs', content: 'export const source = "nm"\n' }],
      specifier: 'probe-pkg/parts/sub',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'fixed encoded "." segment "./a/*/%2e/index.mjs"',
      exportsField: { '.': './index.mjs', './parts/*': './a/*/%2e/index.mjs' },
      extraEntries: [{ name: 'package/a/sub/index.mjs', content: 'export const source = "a"\n' }],
      specifier: 'probe-pkg/parts/sub',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'fixed encoded ".." segment "./a/*/%2e%2e/index.mjs"',
      exportsField: { '.': './index.mjs', './parts/*': './a/*/%2e%2e/index.mjs' },
      extraEntries: [{ name: 'package/a/index.mjs', content: 'export const source = "a"\n' }],
      specifier: 'probe-pkg/parts/sub',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'fixed encoded "node_modules" segment "./a/*/%6eode_modules/index.mjs"',
      exportsField: { '.': './index.mjs', './parts/*': './a/*/%6eode_modules/index.mjs' },
      extraEntries: [{ name: 'package/a/sub/node_modules/index.mjs', content: 'export const source = "a"\n' }],
      specifier: 'probe-pkg/parts/sub',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: '"./parts/*": "./.*/sub.mjs" with no matching hidden directory file (or root sub.mjs)',
      exportsField: { '.': './index.mjs', './parts/*': './.*/sub.mjs' },
      specifier: 'probe-pkg/parts/generated',
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: '"./parts/*": "./.*/sub.mjs" when only ".../sub.mjs" exists and tab/LF/CR/percent bypasses are blocked',
      exportsField: {
        '.': './index.mjs',
        './parts/*': './.*/sub.mjs',
        './parts/..*': null,
        './parts/.\t*': null,
        './parts/.\n*': null,
        './parts/.\r*': null,
        './parts/.%*': null,
        './parts/%*': null,
        './parts/\t*': null,
        './parts/\n*': null,
        './parts/\r*': null,
      },
      extraEntries: [{ name: 'package/.../sub.mjs', content: 'export const source = "dots3"\n' }],
      specifier: 'probe-pkg/parts/..',
      expectedNodeCode: 'ERR_INVALID_MODULE_SPECIFIER',
    },
    {
      label: '"./parts/*": "./.*/sub.mjs" when sole match is a symlink',
      exportsField: { '.': './index.mjs', './parts/*': './.*/sub.mjs' },
      extraEntries: [{ name: 'package/.generated/sub.mjs', typeflag: '2', linkname: '../index.mjs' }],
      skipNodeProbe: true,
    },
  ]

  for (const tc of rejectedCases) {
    if (!tc.skipNodeProbe && tc.specifier) {
      const nodeRes = probeRealNode24(t, tc.exportsField, [tc.specifier], {
        extraEntries: tc.extraEntries ?? [],
      })
      assert.equal(nodeRes[tc.specifier].ok, false, 'Node 24 MUST reject ' + tc.label)
      if (tc.expectedNodeCode) {
        assert.equal(nodeRes[tc.specifier].code, tc.expectedNodeCode, tc.label)
      }
    }
    assertRejectedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
  }
})

// ---------------------------------------------------------------------------
// [3] Pi R15 #14 (P2): Condition-object numeric keys match Node 24.22.2
//     exact `isArrayIndex` semantics (canonical JS number in [0, 0xFFFFFFFF)).
// ---------------------------------------------------------------------------
test('Pi R15 #14: rejects all Node 24 numeric condition keys (decimals, canonical scientific notation, uint32 indices) and accepts non-matching keys, matching Node 24.22.2', t => {
  const rejectedNumericKeys = [
    '0',
    '1',
    '4294967294',
    '0.5',
    '1.5',
    '0.000001',
    '4294967294.5',
    '4294967294.999999',
    '1e-7',
    '1e-8',
    '2.5e-10',
    '5e-324',
  ]

  for (const key of rejectedNumericKeys) {
    const shapes = [
      {
        label: `root condition object { ${JSON.stringify(key)}, default }`,
        exportsField: { [key]: './index.mjs', default: './index.mjs' },
        specifier: 'probe-pkg',
      },
      {
        label: `root condition object after default { default, ${JSON.stringify(key)} }`,
        exportsField: { default: './index.mjs', [key]: './index.mjs' },
        specifier: 'probe-pkg',
      },
      {
        label: `nested "." condition object { ".": { ${JSON.stringify(key)}, default } }`,
        exportsField: { '.': { [key]: './index.mjs', default: './index.mjs' } },
        specifier: 'probe-pkg',
      },
      {
        label: `subpath "./host" condition object { "./host": { ${JSON.stringify(key)}, default } }`,
        exportsField: {
          '.': './index.mjs',
          './host': { [key]: './adapter/pi-host.mjs', default: './adapter/pi-host.mjs' },
        },
        specifier: 'probe-pkg/host',
      },
      {
        label: `fallback array containing condition object [{ ${JSON.stringify(key)} }, "./index.mjs"]`,
        exportsField: { '.': [{ [key]: './adapter/pi-host.mjs' }, './index.mjs'] },
        specifier: 'probe-pkg',
      },
    ]

    for (const shape of shapes) {
      const nodeRes = probeRealNode24(t, shape.exportsField, [shape.specifier])
      assert.equal(nodeRes[shape.specifier].ok, false, 'Node 24 MUST reject ' + shape.label)
      assert.equal(
        nodeRes[shape.specifier].code,
        'ERR_INVALID_PACKAGE_CONFIG',
        'Node 24 must report ERR_INVALID_PACKAGE_CONFIG for ' + shape.label,
      )
      assertRejectedByBothVerifiers(
        t,
        { pkgOverrides: { exports: shape.exportsField } },
        shape.label,
      )
    }
  }

  // Positive controls: keys that Node 24.22.2 accepts MUST be accepted by both verifiers.
  const acceptedKeys = [
    '-1',
    '-0',
    '+1',
    '+0',
    '01',
    '00',
    '1.',
    '0.0',
    '1.0',
    '1e5',
    '1E5',
    '1e-6',
    '1E-7',
    '1e+7',
    '1e21',
    '0.0000001',
    '0x1',
    '0b1',
    '0o1',
    '4294967295',
    '4294967296',
    '1e309',
    '-1e309',
    'Infinity',
    '-Infinity',
    '+Infinity',
    'NaN',
    ' 1',
    '1 ',
    ' 1 ',
    '1a',
    'v1',
    'node1',
  ]

  // Batch verify in both root condition object and nested "." condition object.
  for (const key of acceptedKeys) {
    const rootExports = { [key]: './adapter/pi-host.mjs', default: './index.mjs' }
    const nestedExports = { '.': { [key]: './adapter/pi-host.mjs', default: './index.mjs' } }

    const nodeRoot = probeRealNode24(t, rootExports, ['probe-pkg'])
    assert.equal(nodeRoot['probe-pkg'].ok, true, 'Node 24 MUST accept root key ' + JSON.stringify(key))
    assert.equal(nodeRoot['probe-pkg'].source, 'index', 'root key ' + JSON.stringify(key))

    const nodeNested = probeRealNode24(t, nestedExports, ['probe-pkg'])
    assert.equal(nodeNested['probe-pkg'].ok, true, 'Node 24 MUST accept nested key ' + JSON.stringify(key))
    assert.equal(nodeNested['probe-pkg'].source, 'index', 'nested key ' + JSON.stringify(key))

    assertAcceptedByBothVerifiers(t, { pkgOverrides: { exports: rootExports } }, 'root key ' + JSON.stringify(key))
    assertAcceptedByBothVerifiers(t, { pkgOverrides: { exports: nestedExports } }, 'nested key ' + JSON.stringify(key))
  }
})

// ---------------------------------------------------------------------------
// [4] End-to-end real `pack-line.mjs` CLI (`--slots 0` & `--check`) exercising
//     Pi R15 #12, #13, and #14 together, plus full 10-slot shipped Pi check.
// ---------------------------------------------------------------------------
test('Pi R15 #12/#13/#14: real pack-line.mjs CLI accepts valid combined exports, fails closed on invalid ones, and packs all 10 shipped Pi slots', t => {
  // 1) Valid combined package exercising #12, #13, and #14 positive control
  {
    const { pkgRoot } = makeSandboxPackage(t, {
      pkgOverrides: {
        files: [...manifest.files, '.generated'],
        exports: {
          '.': {
            '-1': './adapter/pi-host.mjs',
            '4294967295': './adapter/pi-host.mjs',
            default: './index.mjs',
          },
          './role/*': './platfor*/evidence.*js',
          './role/m': null,
          './parts/*': './.*/index.mjs',
          './package.json': './package.json',
        },
      },
      extraFiles: [
        { relPath: 'platform/evidence.mjs', content: 'export const source = "cli-evidence"\n' },
        { relPath: '.generated/index.mjs', content: 'export const source = "cli-dot-generated"\n' },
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
    const outDir = makeTempDir(t, 'pi-r15-cli-ok-')

    const packProc = runPackCli(pkgRoot, ['--slots', '0', '--out', outDir])
    assert.equal(packProc.status, 0, 'pack CLI must succeed:\n' + packProc.stdout + '\n' + packProc.stderr)

    const checkProc = runPackCli(pkgRoot, ['--slots', '0', '--check', '--out', outDir])
    assert.equal(checkProc.status, 0, 'pack --check CLI must succeed:\n' + checkProc.stdout + '\n' + checkProc.stderr)

    const snap = readPublishedPack(outDir, { verify: true })
    assert.equal(snap.verified, true)
    const tarName = 'pi-unitflow-' + manifest.version + '0.tgz'
    const nodeResults = probeExtractedTarballWithNode24(t, snap.archives[tarName].path, [
      'probe-pkg',
      'probe-pkg/role/m',
      'probe-pkg/role/%6d',
      'probe-pkg/parts/generated',
    ])
    assert.equal(nodeResults['probe-pkg'].ok, true)
    assert.equal(nodeResults['probe-pkg'].source, 'cli-index')
    assert.equal(nodeResults['probe-pkg/role/m'].ok, false)
    assert.equal(nodeResults['probe-pkg/role/m'].code, 'ERR_PACKAGE_PATH_NOT_EXPORTED')
    assert.equal(nodeResults['probe-pkg/role/%6d'].ok, true)
    assert.equal(nodeResults['probe-pkg/role/%6d'].source, 'cli-evidence')
    assert.equal(nodeResults['probe-pkg/parts/generated'].ok, true)
    assert.equal(nodeResults['probe-pkg/parts/generated'].source, 'cli-dot-generated')
  }

  // 2) Invalid packages MUST fail closed in both publish and --check modes with zero published artifacts
  const badCliCases = [
    {
      label: 'Pi R15 #12 negative: "./role/*": "./platfor*/evidence.*js" blocked by m, m*, %*, and tab/LF/CR',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './role/*': './platfor*/evidence.*js',
          './role/m': null,
          './role/m*': null,
          './role/%*': null,
          './role/\t*': null,
          './role/\n*': null,
          './role/\r*': null,
        },
      },
      extraFiles: [
        { relPath: 'platform/evidence.mjs', content: 'export const source = "blocked"\n' },
      ],
    },
    {
      label: 'Pi R15 #13 negative: fixed parent segment "./parts/*": "./../*/index.mjs"',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './parts/*': './../*/index.mjs',
        },
      },
    },
    {
      label: 'Pi R15 #14 negative: root condition object decimal key "1.5"',
      pkgOverrides: {
        exports: {
          '1.5': './index.mjs',
          default: './index.mjs',
        },
      },
    },
    {
      label: 'Pi R15 #14 negative: nested condition object decimal key "0.5" after default',
      pkgOverrides: {
        exports: {
          '.': {
            default: './index.mjs',
            '0.5': './index.mjs',
          },
        },
      },
    },
    {
      label: 'Pi R15 #14 negative: scientific numeric key "1e-7"',
      pkgOverrides: {
        exports: {
          '1e-7': './index.mjs',
          default: './index.mjs',
        },
      },
    },
  ]

  for (const tc of badCliCases) {
    const { pkgRoot } = makeSandboxPackage(t, {
      pkgOverrides: tc.pkgOverrides,
      extraFiles: tc.extraFiles ?? [],
    })
    const outDir = makeTempDir(t, 'pi-r15-cli-bad-')

    const packProc = runPackCli(pkgRoot, ['--slots', '0', '--out', outDir])
    assert.notEqual(packProc.status, 0, 'pack CLI must reject ' + tc.label)
    assert.match(packProc.stderr + packProc.stdout, /PACK_INTEGRITY_MISMATCH/)
    assert.deepEqual(fs.readdirSync(outDir), [], 'failed pack must not publish any artifacts for ' + tc.label)

    const checkProc = runPackCli(pkgRoot, ['--slots', '0', '--check', '--out', outDir])
    assert.notEqual(checkProc.status, 0, 'pack --check CLI must reject ' + tc.label)
    assert.match(checkProc.stderr + checkProc.stdout, /PACK_INTEGRITY_MISMATCH/)
  }

  // 3) All 10 shipped Pi slots pack + verify + check cleanly
  const allOut = makeTempDir(t, 'pi-r15-all-slots-')
  const allSlots = lines.map(row => row.slot)
  assert.deepEqual(allSlots, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
  const packed = packLines(allSlots, { out: allOut })
  assert.equal(packed.admitted.length, 10)
  const verified = readPublishedPack(allOut, { verify: true })
  assert.equal(verified.verified, true)
  assert.equal(verified.compatibility.length, 10)
  const checked = packLines(allSlots, { out: allOut, check: true })
  assert.equal(checked.admitted.length, 10)
})
