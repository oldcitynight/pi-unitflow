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
  const pkgRoot = makeTempDir(t, 'pi-r13-pkg-')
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

  const unpackedDir = makeTempDir(t, 'pi-r13-unpacked-')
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
  const probeRoot = makeTempDir(t, 'pi-r13-node24-')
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
    ...extraEntries,
  ]
  for (const entry of defaultFiles) {
    if (entry.typeflag === '2' || entry.typeflag === '5') continue
    const rel = entry.name.replace(/^package\//, '')
    const full = path.join(pkgDir, ...rel.split('/'))
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, entry.content)
  }

  const runner = path.join(probeRoot, 'probe.mjs')
  const importStmt = withJson
    ? `const mod = await import(spec, { with: { type: 'json' } })`
    : `const mod = await import(spec)`
  fs.writeFileSync(
    runner,
    `const out = {}\n` +
    `for (const spec of ${JSON.stringify(specifiers)}) {\n` +
    `  try {\n` +
    `    ${importStmt}\n` +
    `    out[spec] = { ok: true, source: mod.source ?? mod.default?.source ?? null }\n` +
    `  } catch (err) {\n` +
    `    out[spec] = { ok: false, code: err?.code ?? null, name: err?.name ?? null, message: String(err?.message ?? err) }\n` +
    `  }\n` +
    `}\n` +
    `process.stdout.write(JSON.stringify(out))\n`,
  )
  const proc = spawnSync(process.execPath, [runner], { encoding: 'utf8' })
  assert.equal(proc.status, 0, 'Node 24 probe script failed:\n' + (proc.stderr || proc.stdout))
  return JSON.parse(proc.stdout.trim())
}

function probeExtractedTarballWithNode24(t, tarballPath, specifiers) {
  const probeRoot = makeTempDir(t, 'pi-r13-tar-probe-')
  const extractDir = path.join(probeRoot, 'extract')
  fs.mkdirSync(extractDir, { recursive: true })
  execFileSync('tar', ['-xzf', tarballPath, '-C', extractDir])
  const pkgDir = path.join(probeRoot, 'node_modules', 'probe-pkg')
  fs.mkdirSync(path.dirname(pkgDir), { recursive: true })
  fs.renameSync(path.join(extractDir, 'package'), pkgDir)
  const extractedPkg = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'))
  extractedPkg.name = 'probe-pkg'
  fs.writeFileSync(path.join(pkgDir, 'package.json'), JSON.stringify(extractedPkg, null, 2) + '\n')

  const entryPath = path.join(probeRoot, 'probe.mjs')
  fs.writeFileSync(
    entryPath,
    `const results = {}\n` +
    `for (const spec of ${JSON.stringify(specifiers)}) {\n` +
    `  try {\n` +
    `    const mod = await import(spec)\n` +
    `    results[spec] = { ok: true, source: mod.source ?? null }\n` +
    `  } catch (err) {\n` +
    `    results[spec] = { ok: false, code: err?.code ?? null, message: String(err?.message ?? err) }\n` +
    `  }\n` +
    `}\n` +
    `process.stdout.write(JSON.stringify(results))\n`,
  )
  const proc = spawnSync(process.execPath, [entryPath], { encoding: 'utf8' })
  assert.equal(proc.status, 0, 'Node 24 tarball probe script failed:\n' + (proc.stderr || proc.stdout))
  return JSON.parse(proc.stdout.trim())
}

function assertAcceptedByBothVerifiers(t, { pkgOverrides = {}, extraEntries = [] }, label) {
  const { pkg, compat, unpackedDir, archiveBytes } = buildPair(t, { slot: 0, pkgOverrides, extraEntries })
  const tarName = 'pi-unitflow-' + compat.packageVersion + '.tgz'

  const extRes1 = verifyExtractedPackageEntries(unpackedDir, pkg, compat, tarName)
  const extRes2 = verifyExtractedPackageEntries(unpackedDir, undefined, compat, tarName)
  assert.ok(extRes1.resolvedExports.has('.'), 'verifyExtractedPackageEntries must resolve root for ' + label)
  assert.ok(extRes2.resolvedExports.has('.'), 'verifyExtractedPackageEntries (auto pkg) must resolve root for ' + label)

  const outDir = makeTempDir(t, 'pi-r13-ok-out-')
  const stageDir = makeTempDir(t, 'pi-r13-ok-stage-')
  fs.writeFileSync(path.join(stageDir, tarName), archiveBytes)
  publishPackArtifacts(outDir, stageDir, { [tarName]: sha256(archiveBytes) }, [compat])
  const snap = readPublishedPack(outDir, { verify: true })
  assert.equal(snap.verified, true, 'readPublishedPack({ verify: true }) must accept ' + label)
  return { extRes: extRes1, snap }
}

function assertRejectedByBothVerifiers(t, { pkgOverrides = {}, extraEntries = [], expectedEntry }, label) {
  const { pkg, compat, unpackedDir, archiveBytes } = buildPair(t, { slot: 0, pkgOverrides, extraEntries })
  const tarName = 'pi-unitflow-' + compat.packageVersion + '.tgz'
  const matches = err =>
    err?.code === 'PACK_INTEGRITY_MISMATCH' &&
    err?.field === 'archive' &&
    (!expectedEntry || err?.entry === expectedEntry)

  assert.throws(
    () => verifyExtractedPackageEntries(unpackedDir, pkg, compat, tarName),
    matches,
    'verifyExtractedPackageEntries must reject ' + label,
  )
  assert.throws(
    () => verifyExtractedPackageEntries(unpackedDir, undefined, compat, tarName),
    matches,
    'verifyExtractedPackageEntries (auto pkg) must reject ' + label,
  )

  const outDir = makeTempDir(t, 'pi-r13-bad-out-')
  const stageDir = makeTempDir(t, 'pi-r13-bad-stage-')
  fs.writeFileSync(path.join(stageDir, tarName), archiveBytes)
  assert.throws(
    () => publishPackArtifacts(outDir, stageDir, { [tarName]: sha256(archiveBytes) }, [compat]),
    matches,
    'publishPackArtifacts must reject ' + label,
  )
}

// ---------------------------------------------------------------------------
// [1] Pi R13 #12 (P2): Both pack verifiers MUST accept valid repeated wildcard
//     `*` pattern targets matching Node 24.22.2 `target.replaceAll('*', match)`.
// ---------------------------------------------------------------------------
test('Pi R13 #12: accepts valid repeated wildcard * pattern targets matching Node 24.22.2 import()', t => {
  const acceptedCases = [
    {
      label: '(12 exact repro) "./role/*": "./*/session-*.mjs" -> adapter/session-adapter.mjs',
      exportsField: {
        '.': './index.mjs',
        './role/*': './*/session-*.mjs',
      },
      extraEntries: [
        { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "adapter-session"\n' },
      ],
      specifier: 'probe-pkg/role/adapter',
      expectedSource: 'adapter-session',
      expectedMatchedFile: 'package/adapter/session-adapter.mjs',
    },
    {
      label: 'repeated * with nested slash in patternMatch ("a/b") -> a/b/session-a/b.mjs',
      exportsField: {
        '.': './index.mjs',
        './role/*': './*/session-*.mjs',
      },
      extraEntries: [
        { name: 'package/a/b/session-a/b.mjs', content: 'export const source = "nested-slash-match"\n' },
      ],
      specifier: 'probe-pkg/role/a/b',
      expectedSource: 'nested-slash-match',
      expectedMatchedFile: 'package/a/b/session-a/b.mjs',
    },
    {
      label: 'triple wildcard "./t/*": "./*/*/*.mjs" -> x/x/x.mjs',
      exportsField: {
        '.': './index.mjs',
        './t/*': './*/*/*.mjs',
      },
      extraEntries: [
        { name: 'package/x/x/x.mjs', content: 'export const source = "triple-star"\n' },
      ],
      specifier: 'probe-pkg/t/x',
      expectedSource: 'triple-star',
      expectedMatchedFile: 'package/x/x/x.mjs',
    },
    {
      label: 'adjacent double wildcard "./d/*": "./**.mjs" -> abab.mjs',
      exportsField: {
        '.': './index.mjs',
        './d/*': './**.mjs',
      },
      extraEntries: [
        { name: 'package/abab.mjs', content: 'export const source = "double-star"\n' },
      ],
      specifier: 'probe-pkg/d/ab',
      expectedSource: 'double-star',
      expectedMatchedFile: 'package/abab.mjs',
    },
    {
      label: 'repeated * target ending with * ("./role/*": "./*/session-*") -> foo.mjs/session-foo.mjs',
      exportsField: {
        '.': './index.mjs',
        './role/*': './*/session-*',
      },
      extraEntries: [
        { name: 'package/foo.mjs/session-foo.mjs', content: 'export const source = "trailing-star"\n' },
      ],
      specifier: 'probe-pkg/role/foo.mjs',
      expectedSource: 'trailing-star',
      expectedMatchedFile: 'package/foo.mjs/session-foo.mjs',
    },
    {
      label: 'repeated * with percent-encoded literal prefixes "./%61*/session-%61*.mjs" -> afoo/session-afoo.mjs',
      exportsField: {
        '.': './index.mjs',
        './role/*': './%61*/session-%61*.mjs',
      },
      extraEntries: [
        { name: 'package/afoo/session-afoo.mjs', content: 'export const source = "pct-repeated-star"\n' },
      ],
      specifier: 'probe-pkg/role/foo',
      expectedSource: 'pct-repeated-star',
      expectedMatchedFile: 'package/afoo/session-afoo.mjs',
    },
    {
      label: 'repeated * inside conditional exports { types: .d.ts, import: ./*/session-*.mjs }',
      exportsField: {
        '.': './index.mjs',
        './role/*': {
          types: './*/session-*.d.ts',
          import: './*/session-*.mjs',
        },
      },
      extraEntries: [
        { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "cond-repeated"\n' },
      ],
      specifier: 'probe-pkg/role/adapter',
      expectedSource: 'cond-repeated',
      expectedMatchedFile: 'package/adapter/session-adapter.mjs',
    },
    {
      label: 'repeated * JSON subpath "./role/*.json": "./*/data-*.json" -> cfg/data-cfg.json',
      exportsField: {
        '.': './index.mjs',
        './role/*.json': './*/data-*.json',
      },
      extraEntries: [
        { name: 'package/cfg/data-cfg.json', content: '{"source":"json-repeated"}\n' },
      ],
      specifier: 'probe-pkg/role/cfg.json',
      withJson: true,
      expectedSource: 'json-repeated',
      expectedMatchedFile: 'package/cfg/data-cfg.json',
    },
    {
      label: 'repeated * under pattern key with trailing slash "./role/*/": "./*/session-*.mjs"',
      exportsField: {
        '.': './index.mjs',
        './role/*/': './*/session-*.mjs',
      },
      extraEntries: [
        { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "slash-pat-repeated"\n' },
      ],
      specifier: 'probe-pkg/role/adapter/',
      expectedSource: 'slash-pat-repeated',
      expectedMatchedFile: 'package/adapter/session-adapter.mjs',
    },
    {
      label: 'pattern key with 0 * in target "./role/*": "./index.mjs" (concrete target)',
      exportsField: {
        '.': './index.mjs',
        './role/*': './index.mjs',
      },
      extraEntries: [],
      specifier: 'probe-pkg/role/anything',
      expectedSource: 'index',
    },
  ]

  if (process.platform !== 'win32') {
    acceptedCases.push({
      label: 'repeated * alongside percent-encoded literal asterisk "./%2a/*/session-*.mjs"',
      exportsField: {
        '.': './index.mjs',
        './role/*': './%2a/*/session-*.mjs',
      },
      extraEntries: [
        { name: 'package/*/adapter/session-adapter.mjs', content: 'export const source = "lit-star-dir"\n' },
      ],
      specifier: 'probe-pkg/role/adapter',
      expectedSource: 'lit-star-dir',
      expectedMatchedFile: 'package/*/adapter/session-adapter.mjs',
    })
  }

  for (const tc of acceptedCases) {
    const nodeRes = probeRealNode24(t, tc.exportsField, [tc.specifier], {
      extraEntries: tc.extraEntries,
      withJson: Boolean(tc.withJson),
    })
    assert.equal(
      nodeRes[tc.specifier]?.ok,
      true,
      'Node 24 MUST import ' + tc.specifier + ' for ' + tc.label + ': ' + JSON.stringify(nodeRes[tc.specifier]),
    )
    assert.equal(nodeRes[tc.specifier].source, tc.expectedSource, 'unexpected module loaded for ' + tc.label)

    const { extRes } = assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries },
      tc.label,
    )
    if (tc.expectedMatchedFile) {
      const patternKey = Object.keys(tc.exportsField).find(k => k.includes('*'))
      const matched = extRes.resolvedExports.get(patternKey)?.matchedFiles ?? []
      assert.ok(
        matched.includes(tc.expectedMatchedFile),
        'expected matchedFiles to include ' + tc.expectedMatchedFile + ' for ' + tc.label + ', got ' + JSON.stringify(matched),
      )
    }
  }
})

// ---------------------------------------------------------------------------
// [2] Pi R13 #12 (P2): Repeated wildcard `*` negative cases — segment mismatch,
//     symlinks, node_modules matches, unloadable extensions, multi-* traversal,
//     multi-* export key, and * in non-pattern exports / main / module / bin / pi.extensions.
// ---------------------------------------------------------------------------
test('Pi R13 #12: rejects repeated wildcard mismatch, symlinks, multi-* traversal, and non-pattern * targets', t => {
  // Verify with Node 24 that mismatched segments cannot load under either name
  // (using prefix ./roles/ and blocking literal/percent/tab-newline-CR prefixes so
  // neither direct match nor Mode 2 query truncation can escape).
  const mismatchExports = {
    '.': './index.mjs',
    './role/*': './roles/*/session-*.mjs',
    './role/a*': null,
    './role/%*': null,
    './role/\t*': null,
    './role/\n*': null,
    './role/\r*': null,
  }
  const mismatchEntries = [
    { name: 'package/roles/adapter/session-other.mjs', content: 'export const source = "wrong"\n' },
  ]
  const mismatchNode = probeRealNode24(
    t,
    mismatchExports,
    [
      'probe-pkg/role/adapter',
      'probe-pkg/role/other',
      'probe-pkg/role/adapter/session-other.mjs?1',
      'probe-pkg/role/\tadapter/session-other.mjs?1',
    ],
    { extraEntries: mismatchEntries },
  )
  assert.equal(mismatchNode['probe-pkg/role/adapter'].ok, false)
  assert.equal(mismatchNode['probe-pkg/role/adapter'].code, 'ERR_PACKAGE_PATH_NOT_EXPORTED')
  assert.equal(mismatchNode['probe-pkg/role/other'].ok, false)
  assert.equal(mismatchNode['probe-pkg/role/other'].code, 'ERR_MODULE_NOT_FOUND')
  assert.equal(mismatchNode['probe-pkg/role/adapter/session-other.mjs?1'].ok, false)
  assert.equal(mismatchNode['probe-pkg/role/adapter/session-other.mjs?1'].code, 'ERR_PACKAGE_PATH_NOT_EXPORTED')
  assert.equal(mismatchNode['probe-pkg/role/\tadapter/session-other.mjs?1'].ok, false)
  assert.equal(mismatchNode['probe-pkg/role/\tadapter/session-other.mjs?1'].code, 'ERR_PACKAGE_PATH_NOT_EXPORTED')

  const rejectedCases = [
    {
      label: 'repeated * mismatch where two segments differ and query truncation is blocked',
      pkgOverrides: { exports: mismatchExports },
      extraEntries: mismatchEntries,
    },
    {
      label: 'repeated * with zero matching files in archive',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './roles/*/session-*.mjs' } },
    },
    {
      label: 'repeated * matching only a symlink entry instead of regular file',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './roles/*/session-*.mjs' } },
      extraEntries: [
        { name: 'package/roles/adapter/session-adapter.mjs', typeflag: '2', linkname: '../../index.mjs', content: '' },
      ],
    },
    {
      label: 'repeated * matching only forbidden node_modules patternMatch (with tab/LF/CR/percent bypasses blocked)',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './role/*': './roles/*/session-*.mjs',
          './role/n*': null,
          './role/N*': null,
          './role/%*': null,
          './role/\t*': null,
          './role/\n*': null,
          './role/\r*': null,
        },
      },
      extraEntries: [
        { name: 'package/roles/node_modules/session-node_modules.mjs', content: 'export const source = "nm"\n' },
      ],
      nodeSpecifiers: [
        'probe-pkg/role/node_modules',
        'probe-pkg/role/n\tode_modules',
        'probe-pkg/role/node_modules/session-node_modules.mjs?1',
      ],
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'repeated * ending with * matching only unloadable .md file',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './roles/*/session-*' } },
      extraEntries: [
        { name: 'package/roles/notes.md/session-notes.md', content: '# not js\n' },
      ],
      nodeSpecifiers: ['probe-pkg/role/notes.md'],
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'repeated * with unloadable fixed .md extension even when file matches',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './roles/*/session-*.md' } },
      extraEntries: [
        { name: 'package/roles/adapter/session-adapter.md', content: '# not js\n' },
      ],
      nodeSpecifiers: ['probe-pkg/role/adapter'],
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'repeated * JSON subpath stripping .json ("./role/*.json": "./roles/*/data-*")',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*.json': './roles/*/data-*' } },
      extraEntries: [
        { name: 'package/roles/cfg/data-cfg', content: '{"ok":true}\n' },
      ],
    },
    {
      label: 'multi-* parent traversal "./*/../*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './*/../*.mjs' } },
      nodeSpecifiers: ['probe-pkg/role/adapter'],
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'multi-* dot segment "./*/./*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './*/./*.mjs' } },
      nodeSpecifiers: ['probe-pkg/role/adapter'],
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'multi-* node_modules segment "./*/node_modules/*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './*/node_modules/*.mjs' } },
      nodeSpecifiers: ['probe-pkg/role/adapter'],
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'multi-* percent-encoded parent traversal "./*/%2e%2e/*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './*/%2e%2e/*.mjs' } },
      nodeSpecifiers: ['probe-pkg/role/adapter'],
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'multi-* empty-match parent traversal "./roles/*/..*/session-*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './roles/*/..*/session-*.mjs' } },
    },
    {
      label: 'multi-* encoded empty-match parent traversal "./%2e%2e*/session-*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './%2e%2e*/session-*.mjs' } },
    },
    {
      label: 'multi-* encoded slash before first * "./%2f*/*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './%2f*/*.mjs' } },
      nodeSpecifiers: ['probe-pkg/role/adapter', 'probe-pkg/role/index.mjs?1'],
      expectedNodeCode: 'ERR_INVALID_MODULE_SPECIFIER',
    },
    {
      label: 'multi-* encoded backslash before first * "./%5c*/*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './%5c*/*.mjs' } },
      nodeSpecifiers: ['probe-pkg/role/adapter', 'probe-pkg/role/index.mjs?1'],
      expectedNodeCode: 'ERR_INVALID_MODULE_SPECIFIER',
    },
    {
      label: 'multi-* malformed percent escape before first * "./%ZZ*/*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './%ZZ*/*.mjs' } },
      nodeSpecifiers: ['probe-pkg/role/adapter', 'probe-pkg/role/index.mjs?1'],
    },
    {
      label: 'multi-* malformed percent escape after first * "./roles/*/%ZZ*.mjs" with no matching files under roles/',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './roles/*/%ZZ*.mjs' } },
      nodeSpecifiers: ['probe-pkg/role/adapter', 'probe-pkg/role/index.mjs?1'],
    },
    {
      label: 'multi-* wildcard splitting percent escape "./roles/*/%2*0.mjs" with no matching files',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './roles/*/%2*0.mjs' } },
    },
    {
      label: 'multi-* trailing slash after first * "./roles/*/*/" with zero matching files under roles/',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './roles/*/*/' } },
    },
    {
      label: 'multi-* double slash after first * "./roles/*//*.mjs" with zero matching files under roles/',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './roles/*//*.mjs' } },
    },
    {
      label: 'multi-* double slash before first * "./adapter//*/*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*': './adapter//*/*.mjs' } },
    },
    {
      label: 'multi-* export KEY "./role/*/*" (Node ESM allows at most one * in key)',
      pkgOverrides: { exports: { '.': './index.mjs', './role/*/*': './*/session-*.mjs' } },
      extraEntries: [
        { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "x"\n' },
      ],
    },
    {
      label: 'non-pattern export target containing literal * ("./star": "./a*b.mjs") when literal package/a*b.mjs is absent',
      pkgOverrides: { exports: { '.': './index.mjs', './star': './a*b.mjs' } },
      extraEntries: [{ name: 'package/axb.mjs', content: 'export const source = "not-star"\n' }],
      nodeSpecifiers: ['probe-pkg/star'],
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'main with repeated wildcard "./*/session-*.mjs"',
      pkgOverrides: { main: './*/session-*.mjs' },
      extraEntries: [
        { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "x"\n' },
      ],
    },
    {
      label: 'module with repeated wildcard "./*/session-*.mjs"',
      pkgOverrides: { module: './*/session-*.mjs' },
      extraEntries: [
        { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "x"\n' },
      ],
    },
    {
      label: 'bin with repeated wildcard "./*/session-*.mjs"',
      pkgOverrides: { bin: { cli: './*/session-*.mjs' } },
      extraEntries: [
        { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "x"\n' },
      ],
    },
    {
      label: 'pi.extensions with repeated wildcard "./*/session-*.mjs"',
      pkgOverrides: { pi: { extensions: ['./*/session-*.mjs'] } },
      extraEntries: [
        { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "x"\n' },
      ],
    },
  ]

  for (const tc of rejectedCases) {
    if (tc.nodeSpecifiers) {
      const nodeRes = probeRealNode24(t, tc.pkgOverrides.exports, tc.nodeSpecifiers, {
        extraEntries: tc.extraEntries ?? [],
      })
      for (const spec of tc.nodeSpecifiers) {
        assert.equal(nodeRes[spec].ok, false, 'Node 24 MUST reject ' + spec + ' for ' + tc.label)
        if (tc.expectedNodeCode) {
          assert.equal(nodeRes[spec].code, tc.expectedNodeCode, 'unexpected Node 24 code for ' + tc.label)
        }
      }
    }
    assertRejectedByBothVerifiers(
      t,
      { pkgOverrides: tc.pkgOverrides, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
  }
})

// ---------------------------------------------------------------------------
// [3] Pi R13 #13 (P2): Reject deprecated explicit trailing-slash export keys
//     (e.g. "./unused/": "./index.mjs", "./unused/": "./adapter/", "./unused/": null,
//     "./": "./index.mjs") that Node 24.22.2 cannot import or match, while STILL
//     allowing valid pattern keys with trailing slash ("./role/*/": "./*/pi-host.mjs").
// ---------------------------------------------------------------------------
test('Pi R13 #13: rejects deprecated trailing-slash export keys matching Node 24.22.2 and allows wildcard trailing-slash patterns', t => {
  const rejectedTrailingSlashCases = [
    {
      label: '(13 exact repro) "./unused/": "./index.mjs"',
      exportsField: { '.': './index.mjs', './unused/': './index.mjs' },
      probeSpecifiers: ['probe-pkg/unused/', 'probe-pkg/unused', 'probe-pkg/unused/foo', 'probe-pkg/unused/index.mjs'],
    },
    {
      label: 'deprecated folder mapping "./unused/": "./adapter/"',
      exportsField: { '.': './index.mjs', './unused/': './adapter/' },
      probeSpecifiers: ['probe-pkg/unused/', 'probe-pkg/unused/pi-host.mjs'],
    },
    {
      label: 'trailing-slash null mapping "./unused/": null (ignored/dead in Node 24)',
      exportsField: { '.': './index.mjs', './unused/': null },
      probeSpecifiers: ['probe-pkg/unused/', 'probe-pkg/unused/foo'],
    },
    {
      label: 'trailing-slash "./": "./index.mjs"',
      exportsField: { '.': './index.mjs', './': './index.mjs' },
      probeSpecifiers: ['probe-pkg/', 'probe-pkg/index.mjs'],
    },
    {
      label: 'trailing-slash "./": null',
      exportsField: { '.': './index.mjs', './': null },
      probeSpecifiers: ['probe-pkg/', 'probe-pkg/index.mjs'],
    },
    {
      label: 'nested trailing-slash "./a/b/": "./index.mjs"',
      exportsField: { '.': './index.mjs', './a/b/': './index.mjs' },
      probeSpecifiers: ['probe-pkg/a/b/', 'probe-pkg/a/b/index.mjs'],
    },
    {
      label: 'conditional trailing-slash "./unused/": { import: "./index.mjs", default: "./index.mjs" }',
      exportsField: { '.': './index.mjs', './unused/': { import: './index.mjs', default: './index.mjs' } },
      probeSpecifiers: ['probe-pkg/unused/', 'probe-pkg/unused/foo'],
    },
    {
      label: 'fallback array trailing-slash "./unused/": ["./index.mjs"]',
      exportsField: { '.': './index.mjs', './unused/': ['./index.mjs'] },
      probeSpecifiers: ['probe-pkg/unused/', 'probe-pkg/unused/foo'],
    },
  ]

  for (const tc of rejectedTrailingSlashCases) {
    const nodeRes = probeRealNode24(t, tc.exportsField, tc.probeSpecifiers)
    for (const spec of tc.probeSpecifiers) {
      assert.equal(nodeRes[spec].ok, false, 'Node 24 MUST reject ' + spec + ' for ' + tc.label)
      assert.equal(
        nodeRes[spec].code,
        'ERR_PACKAGE_PATH_NOT_EXPORTED',
        'Node 24 must throw ERR_PACKAGE_PATH_NOT_EXPORTED for ' + spec + ' in ' + tc.label,
      )
    }

    assertRejectedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField } },
      tc.label,
    )
  }

  // Also verify in Node 24 that "./unused/": null DOES NOT even block wildcard "./*" imports!
  const leakyNullExports = { '.': './index.mjs', './*': './*.mjs', './unused/': null }
  const leakyEntries = [{ name: 'package/unused/secret.mjs', content: 'export const source = "leaked"\n' }]
  const leakyNode = probeRealNode24(t, leakyNullExports, ['probe-pkg/unused/secret'], { extraEntries: leakyEntries })
  assert.equal(leakyNode['probe-pkg/unused/secret'].ok, true, 'Node 24 ignores "./unused/": null and leaks through "./*"')
  assertRejectedByBothVerifiers(
    t,
    { pkgOverrides: { exports: leakyNullExports }, extraEntries: leakyEntries },
    'dead "./unused/": null alongside "./*"',
  )

  // Positive control: wildcard trailing-slash pattern key "./role/*/" and "./blocked/*/" ARE supported by Node 24!
  const validTrailingPatternExports = {
    '.': './index.mjs',
    './*': './*.mjs',
    './role/*/': './*/pi-host.mjs',
    './blocked/*/': null,
  }
  const validNode = probeRealNode24(
    t,
    validTrailingPatternExports,
    ['probe-pkg/role/adapter/', 'probe-pkg/blocked/a/'],
  )
  assert.equal(validNode['probe-pkg/role/adapter/'].ok, true)
  assert.equal(validNode['probe-pkg/role/adapter/'].source, 'host')
  assert.equal(validNode['probe-pkg/blocked/a/'].ok, false)
  assert.equal(validNode['probe-pkg/blocked/a/'].code, 'ERR_PACKAGE_PATH_NOT_EXPORTED')

  assertAcceptedByBothVerifiers(
    t,
    { pkgOverrides: { exports: validTrailingPatternExports } },
    'valid trailing-slash wildcard pattern "./role/*/" and "./blocked/*/"',
  )
})

// ---------------------------------------------------------------------------
// [4] DSH R14 #5 (P2 cross-pollination): Match Node 24.22.2 URL resolution on
//     export targets containing ?query or #fragment (strip #fragment first,
//     then ?query, validate & decode only URL pathname, reject invalid segments).
// ---------------------------------------------------------------------------
test('DSH R14 #5: matches Node 24.22.2 URL ?query and #fragment resolution in export targets', { skip: process.platform === 'win32' ? 'Live Node 24 disk probe creates filenames containing NTFS-illegal * or ? characters' : false }, t => {
  const acceptedUrlCases = [
    {
      label: '(DSH R14 #5 repro) root export "./index.mjs?rev=1" resolves package/index.mjs',
      exportsField: { '.': './index.mjs?rev=1' },
      specifier: 'probe-pkg',
      expectedSource: 'index',
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'root export with #fragment "./index.mjs#v=1" resolves package/index.mjs',
      exportsField: { '.': './index.mjs#v=1' },
      specifier: 'probe-pkg',
      expectedSource: 'index',
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'root export with both ?query and #fragment "./index.mjs?rev=1#frag"',
      exportsField: { '.': './index.mjs?rev=1#frag' },
      specifier: 'probe-pkg',
      expectedSource: 'index',
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'root export with #fragment before ? ("./index.mjs#frag?notquery")',
      exportsField: { '.': './index.mjs#frag?notquery' },
      specifier: 'probe-pkg',
      expectedSource: 'index',
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'percent-encoded pathname + ?query + #fragment "./%69ndex.mjs?rev=1#frag"',
      exportsField: { '.': './%69ndex.mjs?rev=1#frag' },
      specifier: 'probe-pkg',
      expectedSource: 'index',
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'root export with non-js extension in fragment "./index.mjs#v.txt"',
      exportsField: { '.': './index.mjs#v.txt' },
      specifier: 'probe-pkg',
      expectedSource: 'index',
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'percent-encoded literal # filename "./entry%23v.mjs" loads package/entry#v.mjs',
      exportsField: { '.': './index.mjs', './lit-hash': './entry%23v.mjs' },
      extraEntries: [{ name: 'package/entry#v.mjs', content: 'export const source = "lit-hash"\n' }],
      specifier: 'probe-pkg/lit-hash',
      expectedSource: 'lit-hash',
    },
    {
      label: 'percent-encoded literal ? filename "./entry%3fv.mjs" loads package/entry?v.mjs',
      exportsField: { '.': './index.mjs', './lit-query': './entry%3fv.mjs' },
      extraEntries: [{ name: 'package/entry?v.mjs', content: 'export const source = "lit-query"\n' }],
      specifier: 'probe-pkg/lit-query',
      expectedSource: 'lit-query',
    },
    {
      label: 'repeated * pattern target with ?query and #fragment "./*/session-*.mjs?rev=1#frag"',
      exportsField: { '.': './index.mjs', './role/*': './*/session-*.mjs?rev=1#frag' },
      extraEntries: [{ name: 'package/adapter/session-adapter.mjs', content: 'export const source = "pat-qh"\n' }],
      specifier: 'probe-pkg/role/adapter',
      expectedSource: 'pat-qh',
    },
    {
      label: 'repeated * pattern target with extra * in query "./*/session-*.mjs?role=*"',
      exportsField: { '.': './index.mjs', './role/*': './*/session-*.mjs?role=*' },
      extraEntries: [{ name: 'package/adapter/session-adapter.mjs', content: 'export const source = "pat-qstar"\n' }],
      specifier: 'probe-pkg/role/adapter',
      expectedSource: 'pat-qstar',
    },
    {
      label: 'pattern key with * only in query "./index.mjs?role=*" resolves concrete package/index.mjs',
      exportsField: { '.': './index.mjs', './role/*': './index.mjs?role=*' },
      specifier: 'probe-pkg/role/adapter',
      expectedSource: 'index',
    },
    {
      label: 'non-pattern key with * only in query "./index.mjs?x=*" resolves concrete package/index.mjs',
      exportsField: { '.': './index.mjs', './qstar': './index.mjs?x=*' },
      specifier: 'probe-pkg/qstar',
      expectedSource: 'index',
    },
  ]

  for (const tc of acceptedUrlCases) {
    const nodeRes = probeRealNode24(t, tc.exportsField, [tc.specifier], {
      extraEntries: tc.extraEntries ?? [],
    })
    assert.equal(
      nodeRes[tc.specifier]?.ok,
      true,
      'Node 24 MUST accept ' + tc.label + ': ' + JSON.stringify(nodeRes[tc.specifier]),
    )
    assert.equal(nodeRes[tc.specifier].source, tc.expectedSource, 'unexpected source for ' + tc.label)

    const { extRes } = assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
    if (tc.expectedRoot) {
      assert.equal(extRes.resolvedExports.get('.')?.target, tc.expectedRoot, 'resolved root mismatch for ' + tc.label)
    }
  }

  const rejectedUrlCases = [
    {
      label: '(DSH R14 #5 repro) "./entry#v.mjs" when only literal package/entry#v.mjs exists',
      exportsField: { '.': './entry#v.mjs' },
      extraEntries: [{ name: 'package/entry#v.mjs', content: 'export const source = "lit"\n' }],
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
      expectedEntry: 'package/entry',
    },
    {
      label: '"./entry?v.mjs" when only literal package/entry?v.mjs exists',
      exportsField: { '.': './entry?v.mjs' },
      extraEntries: [{ name: 'package/entry?v.mjs', content: 'export const source = "lit"\n' }],
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
      expectedEntry: 'package/entry',
    },
    {
      label: '"./entry#v.mjs" even when extensionless package/entry exists (fails extension check)',
      exportsField: { '.': './entry#v.mjs' },
      extraEntries: [{ name: 'package/entry', content: 'not valid js extension\n' }],
      expectedEntry: 'package/entry',
    },
    {
      label: 'unloadable pathname with .mjs smuggled in query "./README.md?x=.mjs"',
      exportsField: { '.': './README.md?x=.mjs' },
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
      expectedEntry: 'package/README.md',
    },
    {
      label: 'unloadable pathname with .mjs smuggled in fragment "./README.md#x=.mjs"',
      exportsField: { '.': './README.md#x=.mjs' },
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
      expectedEntry: 'package/README.md',
    },
    {
      label: 'pattern key with * only in query pointing to missing concrete file "./missing.mjs?role=*"',
      exportsField: { '.': './index.mjs', './role/*': './missing.mjs?role=*' },
      specifier: 'probe-pkg/role/adapter',
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
      expectedEntry: 'package/missing.mjs',
    },
    {
      label: 'empty pathname before query "./?rev=1"',
      exportsField: { '.': './?rev=1' },
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_UNSUPPORTED_DIR_IMPORT',
    },
    {
      label: 'empty pathname before fragment "./#frag"',
      exportsField: { '.': './#frag' },
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_UNSUPPORTED_DIR_IMPORT',
    },
    {
      label: 'directory pathname before query "./adapter/?rev=1"',
      exportsField: { '.': './index.mjs', './dir': './adapter/?rev=1' },
      specifier: 'probe-pkg/dir',
      expectedNodeCode: 'ERR_UNSUPPORTED_DIR_IMPORT',
    },
    {
      label: 'query containing parent traversal segment "./index.mjs?a/../b"',
      exportsField: { '.': './index.mjs?a/../b' },
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'query containing dot segment "./index.mjs?a/./b"',
      exportsField: { '.': './index.mjs?a/./b' },
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'query containing node_modules segment "./index.mjs?a/node_modules/b"',
      exportsField: { '.': './index.mjs?a/node_modules/b' },
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'query containing encoded parent traversal "./index.mjs?a/%2e%2e/b"',
      exportsField: { '.': './index.mjs?a/%2e%2e/b' },
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'fragment containing parent traversal "./index.mjs#a/../b"',
      exportsField: { '.': './index.mjs#a/../b' },
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'pattern query containing parent traversal "./index.mjs?a/*/../b"',
      exportsField: { '.': './index.mjs', './role/*': './index.mjs?a/*/../b' },
      specifier: 'probe-pkg/role/x',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'trailing space in pathname before query "./index.mjs ?rev=1"',
      exportsField: { '.': './index.mjs ?rev=1' },
      extraEntries: [{ name: 'package/index.mjs ', content: 'export const source = "sp"\n' }],
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
  ]

  for (const tc of rejectedUrlCases) {
    if (tc.specifier) {
      const nodeRes = probeRealNode24(t, tc.exportsField, [tc.specifier], {
        extraEntries: tc.extraEntries ?? [],
      })
      assert.equal(nodeRes[tc.specifier].ok, false, 'Node 24 MUST reject ' + tc.label)
      if (tc.expectedNodeCode) {
        assert.equal(
          nodeRes[tc.specifier].code,
          tc.expectedNodeCode,
          'unexpected Node 24 code for ' + tc.label + ': ' + JSON.stringify(nodeRes[tc.specifier]),
        )
      }
    }

    assertRejectedByBothVerifiers(
      t,
      {
        pkgOverrides: { exports: tc.exportsField },
        extraEntries: tc.extraEntries ?? [],
        expectedEntry: tc.expectedEntry,
      },
      tc.label,
    )
  }
})

// ---------------------------------------------------------------------------
// [5] End-to-end real pack CLI (`pack-line.mjs --slots 0` & `--check`) verifying
//     Pi R13 #12, Pi R13 #13, and DSH R14 #5 against unpacked tarballs + Node 24.
// ---------------------------------------------------------------------------
test('Pi R13 #12/#13 & DSH R14 #5: real pack-line.mjs CLI (--slots 0 and --check) accepts valid combined exports and fails closed on invalid ones', t => {
  // 1) Valid combined package: root with ?query#fragment + repeated * pattern target
  {
    const { pkgRoot } = makeSandboxPackage(t, {
      pkgOverrides: {
        exports: {
          '.': './index.mjs?rev=1#boot',
          './role/*': './*/session-*.mjs?rev=2',
          './package.json': './package.json',
        },
      },
      extraFiles: [
        {
          relPath: 'adapter/session-adapter.mjs',
          content: 'export const source = "cli-adapter-session"\n',
        },
      ],
    })
    fs.writeFileSync(
      path.join(pkgRoot, 'index.mjs'),
      'export const source = "cli-index"\nexport default function ext() {}\n',
    )
    const outDir = makeTempDir(t, 'pi-r13-cli-ok-')

    const packProc = runPackCli(pkgRoot, ['--slots', '0', '--out', outDir])
    assert.equal(packProc.status, 0, 'pack CLI must succeed:\n' + packProc.stdout + '\n' + packProc.stderr)

    const checkProc = runPackCli(pkgRoot, ['--slots', '0', '--check', '--out', outDir])
    assert.equal(checkProc.status, 0, 'pack --check CLI must succeed:\n' + checkProc.stdout + '\n' + checkProc.stderr)

    const snap = readPublishedPack(outDir, { verify: true })
    assert.equal(snap.verified, true)
    const tarName = 'pi-unitflow-' + manifest.version + '0.tgz'
    const nodeResults = probeExtractedTarballWithNode24(t, snap.archives[tarName].path, [
      'probe-pkg',
      'probe-pkg/role/adapter',
    ])
    assert.equal(nodeResults['probe-pkg'].ok, true)
    assert.equal(nodeResults['probe-pkg'].source, 'cli-index')
    assert.equal(nodeResults['probe-pkg/role/adapter'].ok, true)
    assert.equal(nodeResults['probe-pkg/role/adapter'].source, 'cli-adapter-session')
  }

  // 2) Invalid packages MUST fail closed in both publish mode (writing nothing) and --check mode
  const badCliCases = [
    {
      label: 'trailing-slash export key "./unused/": "./index.mjs"',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './unused/': './index.mjs',
        },
      },
    },
    {
      label: 'repeated * with zero matching files under ./workers/*/worker-*.mjs',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './worker/*': './workers/*/worker-*.mjs',
        },
      },
      extraFiles: [
        { relPath: 'adapter/worker-other.mjs', content: 'export const source = "wrong"\n' },
      ],
    },
    {
      label: 'fragment pathname mismatch "./entry#v.mjs" with only literal entry#v.mjs',
      pkgOverrides: {
        exports: {
          '.': './entry#v.mjs',
        },
        files: [...manifest.files, 'entry#v.mjs'],
      },
      extraFiles: [
        { relPath: 'entry#v.mjs', content: 'export const source = "wrong"\n' },
      ],
    },
  ]

  for (const tc of badCliCases) {
    const { pkgRoot } = makeSandboxPackage(t, {
      pkgOverrides: tc.pkgOverrides,
      extraFiles: tc.extraFiles ?? [],
    })
    const outDir = makeTempDir(t, 'pi-r13-cli-bad-')

    const packProc = runPackCli(pkgRoot, ['--slots', '0', '--out', outDir])
    assert.notEqual(packProc.status, 0, 'pack CLI must reject ' + tc.label)
    assert.match(packProc.stderr + packProc.stdout, /PACK_INTEGRITY_MISMATCH/)
    assert.deepEqual(fs.readdirSync(outDir), [], 'failed pack must not publish any artifacts for ' + tc.label)

    const checkProc = runPackCli(pkgRoot, ['--slots', '0', '--check', '--out', outDir])
    assert.notEqual(checkProc.status, 0, 'pack --check CLI must reject ' + tc.label)
    assert.match(checkProc.stderr + checkProc.stdout, /PACK_INTEGRITY_MISMATCH/)
  }
})
