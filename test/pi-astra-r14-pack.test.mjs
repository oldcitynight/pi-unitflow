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
  const pkgRoot = makeTempDir(t, 'pi-r14-pkg-')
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

  const unpackedDir = makeTempDir(t, 'pi-r14-unpacked-')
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
  const probeRoot = makeTempDir(t, 'pi-r14-node24-')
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
  const importExpr = withJson
    ? 'await import(spec, { with: { type: "json" } })'
    : 'await import(spec)'
  const script =
    `const specs = ${JSON.stringify(specifiers)}\n` +
    `const results = {}\n` +
    `for (const spec of specs) {\n` +
    `  try {\n` +
    `    const mod = ${importExpr}\n` +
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
  const probeRoot = makeTempDir(t, 'pi-r14-tar-node-')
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

  const outDir = makeTempDir(t, 'pi-r14-ok-out-')
  const stageDir = makeTempDir(t, 'pi-r14-ok-stage-')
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

  const outPub = makeTempDir(t, 'pi-r14-rej-pub-')
  const stageDir = makeTempDir(t, 'pi-r14-rej-stage-')
  fs.writeFileSync(path.join(stageDir, tarName), archiveBytes)
  assert.throws(
    () => publishPackArtifacts(outPub, stageDir, { [tarName]: sha256(archiveBytes) }, [compat]),
    matchErr,
    'publishPackArtifacts must reject ' + label,
  )
  assert.equal(fs.existsSync(path.join(outPub, tarName)), false, 'rejected publish must not write tarball for ' + label)

  const outRead = makeTempDir(t, 'pi-r14-rej-read-')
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
// [1] Pi R14 #11 (P2): Never certify ANY wildcard export (single-* or
//     repeated-*) with ZERO actually-importable members under Node 24.22.2
//     PACKAGE_EXPORTS_RESOLVE (existence + exact/PATTERN_KEY_COMPARE + null).
// ---------------------------------------------------------------------------
test('Pi R14 #11: rejects single-* and repeated-* wildcard exports with zero importable or fully shadowed members, matching Node 24.22.2', t => {
  const rejectedCases = [
    {
      label: '(11 Case A exact repro) single-* "./role/*": "./absent-modules/*.mjs" with no matching files',
      exportsField: {
        '.': './index.mjs',
        './role/*': './absent-modules/*.mjs',
      },
      specifier: 'probe-pkg/role/adapter',
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'single-* "./raw/*": "./raw/*" where only unloadable package/raw/notes.txt exists',
      exportsField: {
        '.': './index.mjs',
        './raw/*': './raw/*',
      },
      extraEntries: [{ name: 'package/raw/notes.txt', content: 'plain text\n' }],
      specifier: 'probe-pkg/raw/notes.txt',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'single-* "./role/*": "./links/*.mjs" where sole match is a symlink',
      exportsField: {
        '.': './index.mjs',
        './role/*': './links/*.mjs',
      },
      extraEntries: [{ name: 'package/links/a.mjs', typeflag: '2', linkname: '../index.mjs' }],
      skipNodeProbe: true,
    },
    {
      label: 'single-* fallback array ["./absent/*.mjs", "./adapter/*.mjs"] (Node 24 does not fall back on ENOENT)',
      exportsField: {
        '.': './index.mjs',
        './role/*': ['./absent/*.mjs', './adapter/*.mjs'],
      },
      specifier: 'probe-pkg/role/pi-host',
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'single-* conditional { import: "./absent/*.mjs", default: "./adapter/*.mjs" }',
      exportsField: {
        '.': './index.mjs',
        './role/*': {
          import: './absent/*.mjs',
          default: './adapter/*.mjs',
        },
      },
      specifier: 'probe-pkg/role/pi-host',
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: '(11 Case B) repeated-* "./role/*": "./roles/*/session-*.mjs" with sole match fully blocked (including % and tab/LF/CR)',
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
        { name: 'package/roles/adapter/session-adapter.mjs', content: 'export const source = "session-adapter"\n' },
      ],
      specifier: 'probe-pkg/role/adapter',
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'single-* "./role/*": "./adapter/*.mjs" with sole match fully blocked (including % and tab/LF/CR)',
      exportsField: {
        '.': './index.mjs',
        './role/*': './adapter/*.mjs',
        './role/p*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      specifier: 'probe-pkg/role/pi-host',
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'repeated-* "./role/*": "./roles/*/session-*.mjs" shadowed by "./role/a*": "./index.mjs" + %/tab/LF/CR blockers',
      exportsField: {
        '.': './index.mjs',
        './role/*': './roles/*/session-*.mjs',
        './role/a*': './index.mjs',
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      extraEntries: [
        { name: 'package/roles/adapter/session-adapter.mjs', content: 'export const source = "session-adapter"\n' },
      ],
      specifier: 'probe-pkg/role/adapter',
      expectedShadowedSource: 'index',
    },
    {
      label: 'repeated-* "./role/*": "./roles/*/session-*.mjs" blocked by longer-prefix patterns + tab/LF/CR blockers',
      exportsField: {
        '.': './index.mjs',
        './role/*': './roles/*/session-*.mjs',
        './role/ad*': null,
        './role/a%*': null,
        './role/a\t*': null,
        './role/a\n*': null,
        './role/a\r*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      extraEntries: [
        { name: 'package/roles/adapter/session-adapter.mjs', content: 'export const source = "session-adapter"\n' },
      ],
      specifier: 'probe-pkg/role/adapter',
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'single-* "./role/*": "./mods/*.mjs" shadowed by higher-priority pattern "./role/a*": "./other/*.mjs" + %/tab/LF/CR blockers',
      exportsField: {
        '.': './index.mjs',
        './role/*': './mods/*.mjs',
        './role/a*': './other/*.mjs',
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      extraEntries: [
        { name: 'package/mods/alpha.mjs', content: 'export const source = "mods-alpha"\n' },
        { name: 'package/other/lpha.mjs', content: 'export const source = "other-lpha"\n' },
      ],
      specifier: 'probe-pkg/role/alpha',
      expectedShadowedSource: 'other-lpha',
    },
    {
      label: 'single-* "./role/*": "./mods/*.mjs" with two 1-char matches fully blocked (including % and tab/LF/CR)',
      exportsField: {
        '.': './index.mjs',
        './role/*': './mods/*.mjs',
        './role/a': null,
        './role/a*': null,
        './role/b': null,
        './role/b*': null,
        './role/%*': null,
        './role/\t*': null,
        './role/\n*': null,
        './role/\r*': null,
      },
      extraEntries: [
        { name: 'package/mods/a.mjs', content: 'export const source = "a"\n' },
        { name: 'package/mods/b.mjs', content: 'export const source = "b"\n' },
      ],
      specifier: 'probe-pkg/role/a',
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'trailing-slash wildcard "./role/*/": "./roles/*/pi-host.mjs" fully blocked (including % and tab/LF/CR)',
      exportsField: {
        '.': './index.mjs',
        './role/*/': './roles/*/pi-host.mjs',
        './role/a*/': null,
        './role/%*/': null,
        './role/\t*/': null,
        './role/\n*/': null,
        './role/\r*/': null,
      },
      extraEntries: [
        { name: 'package/roles/adapter/pi-host.mjs', content: 'export const source = "host"\n' },
      ],
      specifier: 'probe-pkg/role/adapter/',
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
  ]

  for (const tc of rejectedCases) {
    if (!tc.skipNodeProbe && tc.specifier) {
      const nodeRes = probeRealNode24(t, tc.exportsField, [tc.specifier], {
        extraEntries: tc.extraEntries ?? [],
      })
      if (tc.expectedShadowedSource !== undefined) {
        assert.equal(nodeRes[tc.specifier].ok, true, 'Node 24 resolves shadowed target for ' + tc.label)
        assert.equal(
          nodeRes[tc.specifier].source,
          tc.expectedShadowedSource,
          'Node 24 MUST resolve through shadowing key (not shadowed wildcard) for ' + tc.label,
        )
      } else {
        assert.equal(nodeRes[tc.specifier].ok, false, 'Node 24 MUST reject ' + tc.label)
        if (tc.expectedNodeCode) {
          assert.equal(nodeRes[tc.specifier].code, tc.expectedNodeCode, tc.label)
        }
      }
    }

    assertRejectedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
  }

  // Positive controls: partial shadowing & non-matching higher-priority pattern MUST be accepted!
  {
    const exportsField = {
      '.': './index.mjs',
      './role/*': './*/session-*.mjs',
      './role/a*': null,
      './role/%*': null,
    }
    const extraEntries = [
      { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "adapter"\n' },
      { name: 'package/worker/session-worker.mjs', content: 'export const source = "worker"\n' },
    ]
    const nodeRes = probeRealNode24(
      t,
      exportsField,
      ['probe-pkg/role/adapter', 'probe-pkg/role/%61dapter', 'probe-pkg/role/worker'],
      { extraEntries },
    )
    assert.equal(nodeRes['probe-pkg/role/adapter'].ok, false)
    assert.equal(nodeRes['probe-pkg/role/adapter'].code, 'ERR_PACKAGE_PATH_NOT_EXPORTED')
    assert.equal(nodeRes['probe-pkg/role/%61dapter'].ok, false)
    assert.equal(nodeRes['probe-pkg/role/%61dapter'].code, 'ERR_PACKAGE_PATH_NOT_EXPORTED')
    assert.equal(nodeRes['probe-pkg/role/worker'].ok, true)
    assert.equal(nodeRes['probe-pkg/role/worker'].source, 'worker')

    const { extRes } = assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: exportsField }, extraEntries },
      'partial shadowing leaves package/worker/session-worker.mjs importable',
    )
    assert.deepEqual(
      extRes.resolvedExports.get('./role/*')?.matchedFiles,
      ['package/worker/session-worker.mjs'],
      'matchedFiles must contain ONLY unshadowed reachable regular files',
    )
  }

  {
    // Node 24 requires non-empty patternMatch, so "./role/adapter*": null does NOT block "./role/adapter"!
    const exportsField = {
      '.': './index.mjs',
      './role/*': './*/session-*.mjs',
      './role/adapter*': null,
    }
    const extraEntries = [
      { name: 'package/adapter/session-adapter.mjs', content: 'export const source = "adapter"\n' },
    ]
    const nodeRes = probeRealNode24(t, exportsField, ['probe-pkg/role/adapter', 'probe-pkg/role/adapter-extra'], {
      extraEntries,
    })
    assert.equal(nodeRes['probe-pkg/role/adapter'].ok, true)
    assert.equal(nodeRes['probe-pkg/role/adapter'].source, 'adapter')
    assert.equal(nodeRes['probe-pkg/role/adapter-extra'].ok, false)
    assert.equal(nodeRes['probe-pkg/role/adapter-extra'].code, 'ERR_PACKAGE_PATH_NOT_EXPORTED')

    assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: exportsField }, extraEntries },
      'non-empty-match higher-priority "./role/adapter*": null does not shadow "./role/adapter"',
    )
  }

  {
    // Fallback array skipping non-runtime condition and null resolves to "./adapter/*.mjs"
    const exportsField = {
      '.': './index.mjs',
      './role/*': [{ browser: './absent/*.mjs' }, null, './adapter/*.mjs'],
    }
    const nodeRes = probeRealNode24(t, exportsField, ['probe-pkg/role/pi-host'])
    assert.equal(nodeRes['probe-pkg/role/pi-host'].ok, true)
    assert.equal(nodeRes['probe-pkg/role/pi-host'].source, 'host')
    assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: exportsField } },
      'fallback array skipping browser condition and null resolves single-* "./adapter/*.mjs"',
    )
  }
})

// ---------------------------------------------------------------------------
// [2] Pi R14 #12 (P2): Allow loadable wildcard exports when '*' completes the
//     file extension ("./entry/*": "./platfor*/evidence.*js"), while still
//     rejecting impossible static suffixes (.md, .txt, .MJS) & empty matches.
// ---------------------------------------------------------------------------
test('Pi R14 #12: accepts extension-completing wildcard exports matching real files and rejects impossible suffixes, matching Node 24.22.2', t => {
  const acceptedCases = [
    {
      label: '(12 exact repro) "./entry/*": "./platfor*/evidence.*js" -> platform/evidence.mjs',
      exportsField: {
        '.': './index.mjs',
        './entry/*': './platfor*/evidence.*js',
      },
      extraEntries: [
        { name: 'package/platform/evidence.mjs', content: 'export const source = "ev-mjs"\n' },
      ],
      specifier: 'probe-pkg/entry/m',
      expectedSource: 'ev-mjs',
    },
    {
      label: 'single-* completing .cjs extension "./ext/*": "./mods/evidence.*js" -> mods/evidence.cjs',
      exportsField: {
        '.': './index.mjs',
        './ext/*': './mods/evidence.*js',
      },
      extraEntries: [
        { name: 'package/mods/evidence.cjs', content: 'module.exports = { source: "ev-cjs" }\n' },
      ],
      specifier: 'probe-pkg/ext/c',
      expectedSource: 'ev-cjs',
    },
    {
      label: 'wildcard after dot "./ext/*": "./mods/file.*" -> mods/file.mjs',
      exportsField: {
        '.': './index.mjs',
        './ext/*': './mods/file.*',
      },
      extraEntries: [
        { name: 'package/mods/file.mjs', content: 'export const source = "file-mjs"\n' },
        { name: 'package/mods/file.txt', content: 'ignored unloadable\n' },
      ],
      specifier: 'probe-pkg/ext/mjs',
      expectedSource: 'file-mjs',
    },
    {
      label: 'wildcard completing partial extension "./ext/*": "./mods/index.m*" -> mods/index.mjs',
      exportsField: {
        '.': './index.mjs',
        './ext/*': './mods/index.m*',
      },
      extraEntries: [
        { name: 'package/mods/index.mjs', content: 'export const source = "idx-mjs"\n' },
      ],
      specifier: 'probe-pkg/ext/js',
      expectedSource: 'idx-mjs',
    },
    {
      label: 'wildcard with single-char extension suffix "./ext/*": "./mods/*s" -> mods/alpha.js',
      exportsField: {
        '.': './index.mjs',
        './ext/*': './mods/*s',
      },
      extraEntries: [
        { name: 'package/mods/alpha.js', content: 'export const source = "alpha-js"\n' },
      ],
      specifier: 'probe-pkg/ext/alpha.j',
      expectedSource: 'alpha-js',
    },
    {
      label: 'wildcard spanning dot+ext "./ext/*": "./mods/*js" -> mods/foo.mjs',
      exportsField: {
        '.': './index.mjs',
        './ext/*': './mods/*js',
      },
      extraEntries: [
        { name: 'package/mods/foo.mjs', content: 'export const source = "foo-mjs"\n' },
      ],
      specifier: 'probe-pkg/ext/foo.m',
      expectedSource: 'foo-mjs',
    },
    {
      label: 'JSON subpath completing .json "./data/*.json": "./mods/cfg.*on" -> mods/cfg.json',
      exportsField: {
        '.': './index.mjs',
        './data/*.json': './mods/cfg.*on',
      },
      extraEntries: [
        { name: 'package/mods/cfg.json', content: '{"source":"cfg-json"}\n' },
      ],
      specifier: 'probe-pkg/data/js.json',
      withJson: true,
      expectedSource: 'cfg-json',
    },
    {
      label: 'JSON subpath "./data/*.json": "./mods/cfg.*" -> mods/cfg.json',
      exportsField: {
        '.': './index.mjs',
        './data/*.json': './mods/cfg.*',
      },
      extraEntries: [
        { name: 'package/mods/cfg.json', content: '{"source":"cfg-json-star"}\n' },
      ],
      specifier: 'probe-pkg/data/json.json',
      withJson: true,
      expectedSource: 'cfg-json-star',
    },
  ]

  for (const tc of acceptedCases) {
    const nodeRes = probeRealNode24(t, tc.exportsField, [tc.specifier], {
      extraEntries: tc.extraEntries,
      withJson: Boolean(tc.withJson),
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
      label: 'static impossible suffix "./foo/*.md"',
      exportsField: { '.': './index.mjs', './foo/*': './foo/*.md' },
      extraEntries: [{ name: 'package/foo/a.md', content: '# md\n' }],
      specifier: 'probe-pkg/foo/a',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'static impossible suffix "./foo/*.txt"',
      exportsField: { '.': './index.mjs', './foo/*': './foo/*.txt' },
      extraEntries: [{ name: 'package/foo/a.txt', content: 'txt\n' }],
      specifier: 'probe-pkg/foo/a',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'static impossible uppercase suffix "./foo/*.MJS"',
      exportsField: { '.': './index.mjs', './foo/*': './foo/*.MJS' },
      extraEntries: [{ name: 'package/foo/a.MJS', content: 'export const source = "up"\n' }],
      specifier: 'probe-pkg/foo/a',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'extension-completing impossible uppercase suffix "./foo/file.*MJS"',
      exportsField: { '.': './index.mjs', './foo/*': './foo/file.*MJS' },
      extraEntries: [{ name: 'package/foo/file.xMJS', content: 'export const source = "up"\n' }],
      specifier: 'probe-pkg/foo/x',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'extension-completing impossible suffix "./foo/file.*txt"',
      exportsField: { '.': './index.mjs', './foo/*': './foo/file.*txt' },
      extraEntries: [{ name: 'package/foo/file.atxt', content: 'txt\n' }],
      specifier: 'probe-pkg/foo/a',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'extension-completing impossible suffix "./foo/file.*ajs"',
      exportsField: { '.': './index.mjs', './foo/*': './foo/file.*ajs' },
      extraEntries: [{ name: 'package/foo/file.bajs', content: 'export const source = "no"\n' }],
      specifier: 'probe-pkg/foo/b',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'static extensionless final segment "./foo/*/index" (verifier forbids extensionless exports)',
      exportsField: { '.': './index.mjs', './foo/*': './foo/*/index' },
      extraEntries: [{ name: 'package/foo/a/index', content: 'export const source = "no"\n' }],
      skipNodeProbe: true,
    },
    {
      label: 'static unloadable final segment after slash "./foo/*/guide.md"',
      exportsField: { '.': './index.mjs', './foo/*': './foo/*/guide.md' },
      extraEntries: [{ name: 'package/foo/a/guide.md', content: '# guide\n' }],
      specifier: 'probe-pkg/foo/a',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'JSON subpath with incompatible "*js" suffix "./data/*.json": "./mods/cfg.*js"',
      exportsField: { '.': './index.mjs', './data/*.json': './mods/cfg.*js' },
      extraEntries: [{ name: 'package/mods/cfg.mjs', content: 'export const source = "mjs"\n' }],
      specifier: 'probe-pkg/data/m.json',
      withJson: true,
      expectedNodeCode: 'ERR_IMPORT_ATTRIBUTE_TYPE_INCOMPATIBLE',
    },
    {
      label: '"./entry/*": "./platfor*/evidence.*js" when only package/platform/evidence.js exists and query/ignorable escapes are blocked',
      exportsField: {
        '.': './index.mjs',
        './entry/*': './platfor*/evidence.*js',
        './entry/m*': null,
        './entry/%*': null,
        './entry/\t*': null,
        './entry/\n*': null,
        './entry/\r*': null,
      },
      extraEntries: [{ name: 'package/platform/evidence.js', content: 'export const source = "js"\n' }],
      specifier: 'probe-pkg/entry/',
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: '"./ext/*": "./mods/file.*" when only unloadable package/mods/file.txt exists',
      exportsField: { '.': './index.mjs', './ext/*': './mods/file.*' },
      extraEntries: [{ name: 'package/mods/file.txt', content: 'txt\n' }],
      specifier: 'probe-pkg/ext/txt',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'combined #11+#12: "./entry/*": "./platfor*/evidence.*js" with sole match fully blocked (including % and tab/LF/CR)',
      exportsField: {
        '.': './index.mjs',
        './entry/*': './platfor*/evidence.*js',
        './entry/m': null,
        './entry/m*': null,
        './entry/%*': null,
        './entry/\t*': null,
        './entry/\n*': null,
        './entry/\r*': null,
      },
      extraEntries: [{ name: 'package/platform/evidence.mjs', content: 'export const source = "ev"\n' }],
      specifier: 'probe-pkg/entry/m',
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
  ]

  for (const tc of rejectedCases) {
    if (!tc.skipNodeProbe && tc.specifier) {
      const nodeRes = probeRealNode24(t, tc.exportsField, [tc.specifier], {
        extraEntries: tc.extraEntries ?? [],
        withJson: Boolean(tc.withJson),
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
// [3] Pi R14 #13 (P2): Backslash confined to export URL ?query or #fragment
//     matches Node 24.22.2, while pathname backslash and invalid \.. / \. /
//     \node_modules segments remain strictly rejected.
// ---------------------------------------------------------------------------
test('Pi R14 #13: accepts backslash confined to export ?query/#fragment and rejects pathname backslash & invalid traversal segments, matching Node 24.22.2', t => {
  const acceptedCases = [
    {
      label: '(13 exact repro) "./guide": "./index.mjs?source=docs\\guide"',
      exportsField: { '.': './index.mjs', './guide': './index.mjs?source=docs\\guide' },
      specifier: 'probe-pkg/guide',
      expectedSource: 'index',
    },
    {
      label: 'root export with backslash in ?query "./index.mjs?source=docs\\guide"',
      exportsField: { '.': './index.mjs?source=docs\\guide' },
      specifier: 'probe-pkg',
      expectedSource: 'index',
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'backslash in ?query after non-segment .. "./index.mjs?a=..\\b"',
      exportsField: { '.': './index.mjs', './q2': './index.mjs?a=..\\b' },
      specifier: 'probe-pkg/q2',
      expectedSource: 'index',
    },
    {
      label: 'backslash in #fragment "./index.mjs#docs\\guide"',
      exportsField: { '.': './index.mjs', './f1': './index.mjs#docs\\guide' },
      specifier: 'probe-pkg/f1',
      expectedSource: 'index',
    },
    {
      label: 'backslash in both ?query and #fragment "./index.mjs?docs\\a#sec\\b"',
      exportsField: { '.': './index.mjs', './both': './index.mjs?docs\\a#sec\\b' },
      specifier: 'probe-pkg/both',
      expectedSource: 'index',
    },
    {
      label: 'backslash after #fragment before ? "./index.mjs#sec\\b?docs\\a"',
      exportsField: { '.': './index.mjs', './hf': './index.mjs#sec\\b?docs\\a' },
      specifier: 'probe-pkg/hf',
      expectedSource: 'index',
    },
    {
      label: 'encoded %5c confined to ?query and #fragment',
      exportsField: { '.': './index.mjs', './qe': './index.mjs?a=%5c', './fe': './index.mjs#a=%5c' },
      specifier: 'probe-pkg/qe',
      expectedSource: 'index',
    },
    {
      label: 'wildcard target with backslash in ?query and #fragment',
      exportsField: {
        '.': './index.mjs',
        './pw/*': './adapter/*.mjs?source=docs\\*',
        './pf/*': './adapter/*.mjs#docs\\*',
      },
      specifier: 'probe-pkg/pw/pi-host',
      expectedSource: 'host',
    },
  ]

  for (const tc of acceptedCases) {
    const nodeRes = probeRealNode24(t, tc.exportsField, [tc.specifier])
    assert.equal(nodeRes[tc.specifier].ok, true, 'Node 24 MUST accept ' + tc.label + ': ' + JSON.stringify(nodeRes))
    assert.equal(nodeRes[tc.specifier].source, tc.expectedSource, tc.label)

    const { extRes } = assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField } },
      tc.label,
    )
    if (tc.expectedRoot) {
      assert.equal(extRes.resolvedExports.get('.')?.target, tc.expectedRoot, tc.label)
    }
  }

  const rejectedCases = [
    {
      label: 'backslash in export pathname "./adapter\\pi-host.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './bad': './adapter\\pi-host.mjs' } },
      skipNodeProbe: true,
    },
    {
      label: 'backslash in export pathname even with ?query "./adapter\\pi-host.mjs?source=docs\\guide"',
      pkgOverrides: { exports: { '.': './index.mjs', './bad': './adapter\\pi-host.mjs?source=docs\\guide' } },
      skipNodeProbe: true,
    },
    {
      label: 'backslash in export pathname even with #fragment "./adapter\\pi-host.mjs#docs\\guide"',
      pkgOverrides: { exports: { '.': './index.mjs', './bad': './adapter\\pi-host.mjs#docs\\guide' } },
      skipNodeProbe: true,
    },
    {
      label: 'backslash in wildcard export pathname "./adapter\\*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './bad/*': './adapter\\*.mjs' } },
      skipNodeProbe: true,
    },
    {
      label: 'encoded %5c in pathname "./%5cadapter/pi-host.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './bad': './%5cadapter/pi-host.mjs' } },
      specifier: 'probe-pkg/bad',
      expectedNodeCode: 'ERR_INVALID_MODULE_SPECIFIER',
    },
    {
      label: 'invalid \\..\\ segment in ?query "./index.mjs?a=\\..\\b"',
      pkgOverrides: { exports: { '.': './index.mjs', './q': './index.mjs?a=\\..\\b' } },
      specifier: 'probe-pkg/q',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'invalid \\.\\ segment in ?query "./index.mjs?a=\\.\\b"',
      pkgOverrides: { exports: { '.': './index.mjs', './q': './index.mjs?a=\\.\\b' } },
      specifier: 'probe-pkg/q',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'invalid \\node_modules\\ segment in ?query "./index.mjs?a=\\node_modules\\b"',
      pkgOverrides: { exports: { '.': './index.mjs', './q': './index.mjs?a=\\node_modules\\b' } },
      specifier: 'probe-pkg/q',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'trailing \\.. segment in ?query "./index.mjs?a=b\\.."',
      pkgOverrides: { exports: { '.': './index.mjs', './q': './index.mjs?a=b\\..' } },
      specifier: 'probe-pkg/q',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'encoded \\.%2e\\ segment in ?query "./index.mjs?a=\\.%2e\\b"',
      pkgOverrides: { exports: { '.': './index.mjs', './q': './index.mjs?a=\\.%2e\\b' } },
      specifier: 'probe-pkg/q',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'invalid \\..\\ segment in #fragment "./index.mjs#a=\\..\\b"',
      pkgOverrides: { exports: { '.': './index.mjs', './f': './index.mjs#a=\\..\\b' } },
      specifier: 'probe-pkg/f',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'invalid \\node_modules\\ segment in #fragment "./index.mjs#a=\\node_modules\\b"',
      pkgOverrides: { exports: { '.': './index.mjs', './f': './index.mjs#a=\\node_modules\\b' } },
      specifier: 'probe-pkg/f',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'trailing \\.. segment in #fragment "./index.mjs#\\.."',
      pkgOverrides: { exports: { '.': './index.mjs', './f': './index.mjs#\\..' } },
      specifier: 'probe-pkg/f',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'backslash in non-URL main field "./index.mjs?source=docs\\guide"',
      pkgOverrides: { main: './index.mjs?source=docs\\guide' },
      skipNodeProbe: true,
    },
  ]

  for (const tc of rejectedCases) {
    if (!tc.skipNodeProbe && tc.specifier) {
      const nodeRes = probeRealNode24(t, tc.pkgOverrides.exports, [tc.specifier])
      assert.equal(nodeRes[tc.specifier].ok, false, 'Node 24 MUST reject ' + tc.label)
      if (tc.expectedNodeCode) {
        assert.equal(nodeRes[tc.specifier].code, tc.expectedNodeCode, tc.label)
      }
    }
    assertRejectedByBothVerifiers(t, { pkgOverrides: tc.pkgOverrides }, tc.label)
  }
})

// ---------------------------------------------------------------------------
// [4] DSH R15 #9 & OC R12 #10 (P2 cross-pollinations): Percent-encoded %2A/%2a
//     is a LITERAL '*' filename character (NEVER a wildcard), both standalone
//     ("./role/*": "./session%2A.mjs") and mixed with literal '*'
//     ("./role/*": "./%2A/*-*.mjs").
// ---------------------------------------------------------------------------
test('DSH R15 #9 & OC R12 #10: counts raw literal * before percent-decoding %2A in concrete and mixed wildcard export targets, matching Node 24.22.2', { skip: process.platform === 'win32' ? 'Live Node 24 disk probe creates filenames containing NTFS-illegal * or ? characters' : false }, t => {
  const acceptedCases = [
    {
      label: '(DSH R15 #9 exact repro) "./role/*": "./session%2A.mjs" resolves concrete package/session*.mjs',
      exportsField: { '.': './index.mjs', './role/*': './session%2A.mjs' },
      extraEntries: [{ name: 'package/session*.mjs', content: 'export const source = "lit-star"\n' }],
      specifier: 'probe-pkg/role/foo',
      expectedSource: 'lit-star',
      expectedKind: 'concrete',
      expectedTarget: 'package/session*.mjs',
    },
    {
      label: 'lowercase "./role/*": "./session%2a.mjs" resolves concrete package/session*.mjs',
      exportsField: { '.': './index.mjs', './role/*': './session%2a.mjs' },
      extraEntries: [{ name: 'package/session*.mjs', content: 'export const source = "lit-star-lower"\n' }],
      specifier: 'probe-pkg/role/bar',
      expectedSource: 'lit-star-lower',
      expectedKind: 'concrete',
      expectedTarget: 'package/session*.mjs',
    },
    {
      label: '"./role/*": "./session%2A.mjs?q=*" resolves concrete package/session*.mjs',
      exportsField: { '.': './index.mjs', './role/*': './session%2A.mjs?q=*' },
      extraEntries: [{ name: 'package/session*.mjs', content: 'export const source = "lit-star-q"\n' }],
      specifier: 'probe-pkg/role/baz',
      expectedSource: 'lit-star-q',
      expectedKind: 'concrete',
      expectedTarget: 'package/session*.mjs',
    },
    {
      label: '(OC R12 #10 exact repro) mixed "./role/*": "./%2A/*-*.mjs" matches package/*/red-red.mjs',
      exportsField: { '.': './index.mjs', './role/*': './%2A/*-*.mjs' },
      extraEntries: [{ name: 'package/*/red-red.mjs', content: 'export const source = "mixed-star-dir"\n' }],
      specifier: 'probe-pkg/role/red',
      expectedSource: 'mixed-star-dir',
      expectedKind: 'pattern',
    },
    {
      label: 'mixed "./role/*": "./*/session%2A-*.mjs" matches package/adapter/session*-adapter.mjs',
      exportsField: { '.': './index.mjs', './role/*': './*/session%2A-*.mjs' },
      extraEntries: [{ name: 'package/adapter/session*-adapter.mjs', content: 'export const source = "mixed-lit-mid"\n' }],
      specifier: 'probe-pkg/role/adapter',
      expectedSource: 'mixed-lit-mid',
      expectedKind: 'pattern',
    },
  ]

  for (const tc of acceptedCases) {
    const nodeRes = probeRealNode24(t, tc.exportsField, [tc.specifier], {
      extraEntries: tc.extraEntries,
    })
    assert.equal(nodeRes[tc.specifier].ok, true, 'Node 24 MUST accept ' + tc.label + ': ' + JSON.stringify(nodeRes))
    assert.equal(nodeRes[tc.specifier].source, tc.expectedSource, tc.label)

    const { extRes } = assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries },
      tc.label,
    )
    const resolved = extRes.resolvedExports.get('./role/*')
    assert.equal(resolved?.kind, tc.expectedKind, tc.label)
    if (tc.expectedTarget) {
      assert.equal(resolved?.target, tc.expectedTarget, tc.label)
    }
  }

  const rejectedCases = [
    {
      label: '(DSH R15 #9 negative) "./role/*": "./session%2A.mjs" missing literal package/session*.mjs even when package/session-foo.mjs exists',
      exportsField: { '.': './index.mjs', './role/*': './session%2A.mjs' },
      extraEntries: [{ name: 'package/session-foo.mjs', content: 'export const source = "wrong"\n' }],
      specifier: 'probe-pkg/role/foo',
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
      expectedEntry: 'package/session*.mjs',
    },
    {
      label: '(OC R12 #10 negative) "./role/*": "./%2A/*-*.mjs" rejects when only package/red/red-red.mjs exists (no literal * dir)',
      exportsField: { '.': './index.mjs', './role/*': './%2A/*-*.mjs' },
      extraEntries: [{ name: 'package/red/red-red.mjs', content: 'export const source = "wrong"\n' }],
      specifier: 'probe-pkg/role/red',
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'mixed literal %2A in unloadable extension "./role/*": "./sub/*/file.%2Ajs"',
      exportsField: { '.': './index.mjs', './role/*': './sub/*/file.%2Ajs' },
      extraEntries: [{ name: 'package/sub/x/file.*js', content: 'export const source = "bad-ext"\n' }],
      specifier: 'probe-pkg/role/x',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
  ]

  for (const tc of rejectedCases) {
    const nodeRes = probeRealNode24(t, tc.exportsField, [tc.specifier], {
      extraEntries: tc.extraEntries ?? [],
    })
    assert.equal(nodeRes[tc.specifier].ok, false, 'Node 24 MUST reject ' + tc.label)
    assert.equal(nodeRes[tc.specifier].code, tc.expectedNodeCode, tc.label)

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
// [5] OC R12 #11 (P2 cross-pollination): Trailing ASCII C0/space whitespace
//     trimming on export targets matches Node 24.22.2 WHATWG URL parsing
//     (while still rejecting %20 unless literal space file exists, space before
//     ?/#, leading space, NBSP, and traversal/dir after trimming).
// ---------------------------------------------------------------------------
test('OC R12 #11: trims raw trailing ASCII whitespace/C0 on export targets matching Node 24.22.2 WHATWG URL parsing', t => {
  const acceptedCases = [
    {
      label: '(OC R12 #11 exact repro) root "./index.mjs " and subpath "./adapter/pi-host.mjs "',
      exportsField: {
        '.': './index.mjs ',
        './host': './adapter/pi-host.mjs ',
      },
      specifier: 'probe-pkg/host',
      expectedSource: 'host',
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'multiple trailing spaces "./index.mjs   "',
      exportsField: { '.': './index.mjs   ' },
      specifier: 'probe-pkg',
      expectedSource: 'index',
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'trailing ASCII C0 whitespace "./index.mjs\\r\\n" and "./adapter/pi-host.mjs \\t"',
      exportsField: {
        '.': './index.mjs\r\n',
        './host': './adapter/pi-host.mjs \t',
      },
      specifier: 'probe-pkg/host',
      expectedSource: 'host',
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'trailing space after ?query and #fragment',
      exportsField: {
        '.': './index.mjs?rev=1 ',
        './host': './adapter/pi-host.mjs#sec ',
      },
      specifier: 'probe-pkg/host',
      expectedSource: 'host',
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'wildcard pattern with trailing space "./adapter/*.mjs "',
      exportsField: {
        '.': './index.mjs',
        './role/*': './adapter/*.mjs ',
      },
      specifier: 'probe-pkg/role/pi-host',
      expectedSource: 'host',
    },
    {
      label: 'percent-encoded %20 file with trailing raw space "./some%20name.mjs " -> package/some name.mjs',
      exportsField: {
        '.': './index.mjs',
        './sp': './some%20name.mjs ',
      },
      extraEntries: [{ name: 'package/some name.mjs', content: 'export const source = "sp-file"\n' }],
      specifier: 'probe-pkg/sp',
      expectedSource: 'sp-file',
    },
  ]

  for (const tc of acceptedCases) {
    const nodeRes = probeRealNode24(t, tc.exportsField, [tc.specifier], {
      extraEntries: tc.extraEntries ?? [],
    })
    assert.equal(nodeRes[tc.specifier].ok, true, 'Node 24 MUST accept ' + tc.label + ': ' + JSON.stringify(nodeRes))
    assert.equal(nodeRes[tc.specifier].source, tc.expectedSource, tc.label)

    const { extRes } = assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries ?? [] },
      tc.label,
    )
    if (tc.expectedRoot) {
      assert.equal(extRes.resolvedExports.get('.')?.target, tc.expectedRoot, tc.label)
    }
  }

  const rejectedCases = [
    {
      label: 'encoded trailing %20 "./index.mjs%20" (NOT raw space)',
      pkgOverrides: { exports: { '.': './index.mjs%20' } },
      extraEntries: [{ name: 'package/index.mjs ', content: 'export const source = "sp"\n' }],
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'encoded %20 plus trailing raw space "./index.mjs%20 "',
      pkgOverrides: { exports: { '.': './index.mjs%20 ' } },
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'trailing raw space trimmed "./missing.mjs " when only literal package/missing.mjs  exists',
      pkgOverrides: { exports: { '.': './missing.mjs ' } },
      extraEntries: [{ name: 'package/missing.mjs ', content: 'export const source = "sp"\n' }],
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
      expectedEntry: 'package/missing.mjs',
    },
    {
      label: 'space before ?query "./index.mjs ?rev=1" (not trailing)',
      pkgOverrides: { exports: { '.': './index.mjs ?rev=1' } },
      extraEntries: [{ name: 'package/index.mjs ', content: 'export const source = "sp"\n' }],
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'space before #fragment "./index.mjs #frag" (not trailing)',
      pkgOverrides: { exports: { '.': './index.mjs #frag' } },
      extraEntries: [{ name: 'package/index.mjs ', content: 'export const source = "sp"\n' }],
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'leading space " ./index.mjs" fails ./ prefix check',
      pkgOverrides: { exports: { '.': ' ./index.mjs' } },
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'trailing non-ASCII NBSP "./index.mjs\\u00a0"',
      pkgOverrides: { exports: { '.': './index.mjs\u00a0' } },
      extraEntries: [{ name: 'package/index.mjs\u00a0', content: 'export const source = "nbsp"\n' }],
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'parent traversal with trailing space "./.. "',
      pkgOverrides: { exports: { '.': './.. ' } },
      specifier: 'probe-pkg',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'directory target with trailing space "./adapter/ "',
      pkgOverrides: { exports: { '.': './index.mjs', './dir': './adapter/ ' } },
      specifier: 'probe-pkg/dir',
      expectedNodeCode: 'ERR_UNSUPPORTED_DIR_IMPORT',
    },
    {
      label: 'non-export main with trailing space "./index.mjs "',
      pkgOverrides: { main: './index.mjs ' },
      skipNodeProbe: true,
    },
  ]

  for (const tc of rejectedCases) {
    if (!tc.skipNodeProbe && tc.specifier) {
      const nodeRes = probeRealNode24(t, tc.pkgOverrides.exports, [tc.specifier], {
        extraEntries: tc.extraEntries ?? [],
      })
      assert.equal(nodeRes[tc.specifier].ok, false, 'Node 24 MUST reject ' + tc.label)
      if (tc.expectedNodeCode) {
        assert.equal(nodeRes[tc.specifier].code, tc.expectedNodeCode, tc.label)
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
// [6] End-to-end real `pack-line.mjs` CLI (`--slots 0` & `--check`) plus full
//     10-slot shipped Pi package verification.
// ---------------------------------------------------------------------------
test('Pi R14 #11/#12/#13 + DSH R15 #9 + OC R12 #10/#11: real pack-line.mjs CLI and all 10 shipped Pi slots', t => {
  // 1) Valid combined package exercising all 6 fixed behaviors through real npm pack + tar + Node 24
  {
    const { pkgRoot } = makeSandboxPackage(t, {
      pkgOverrides: {
        exports: {
          '.': './index.mjs?source=docs\\guide',
          './host': './adapter/pi-host.mjs ',
          './entry/*': './platfor*/evidence.*js',
          './role/*': './*/session-*.mjs',
          './role/blocked': null,
          './package.json': './package.json',
        },
      },
      extraFiles: [
        { relPath: 'platform/evidence.mjs', content: 'export const source = "cli-evidence"\n' },
        { relPath: 'adapter/session-adapter.mjs', content: 'export const source = "cli-session-adapter"\n' },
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
    const outDir = makeTempDir(t, 'pi-r14-cli-ok-')

    const packProc = runPackCli(pkgRoot, ['--slots', '0', '--out', outDir])
    assert.equal(packProc.status, 0, 'pack CLI must succeed:\n' + packProc.stdout + '\n' + packProc.stderr)

    const checkProc = runPackCli(pkgRoot, ['--slots', '0', '--check', '--out', outDir])
    assert.equal(checkProc.status, 0, 'pack --check CLI must succeed:\n' + checkProc.stdout + '\n' + checkProc.stderr)

    const snap = readPublishedPack(outDir, { verify: true })
    assert.equal(snap.verified, true)
    const tarName = 'pi-unitflow-' + manifest.version + '0.tgz'
    const nodeResults = probeExtractedTarballWithNode24(t, snap.archives[tarName].path, [
      'probe-pkg',
      'probe-pkg/host',
      'probe-pkg/entry/m',
      'probe-pkg/role/adapter',
      'probe-pkg/role/blocked',
    ])
    assert.equal(nodeResults['probe-pkg'].ok, true)
    assert.equal(nodeResults['probe-pkg'].source, 'cli-index')
    assert.equal(nodeResults['probe-pkg/host'].ok, true)
    assert.equal(nodeResults['probe-pkg/host'].source, 'cli-host')
    assert.equal(nodeResults['probe-pkg/entry/m'].ok, true)
    assert.equal(nodeResults['probe-pkg/entry/m'].source, 'cli-evidence')
    assert.equal(nodeResults['probe-pkg/role/adapter'].ok, true)
    assert.equal(nodeResults['probe-pkg/role/adapter'].source, 'cli-session-adapter')
    assert.equal(nodeResults['probe-pkg/role/blocked'].ok, false)
    assert.equal(nodeResults['probe-pkg/role/blocked'].code, 'ERR_PACKAGE_PATH_NOT_EXPORTED')
  }

  // 2) Invalid packages MUST fail closed in both publish mode and --check mode with zero published artifacts
  const badCliCases = [
    {
      label: 'Pi R14 #11 Case A: single-* "./role/*": "./absent-modules/*.mjs"',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './role/*': './absent-modules/*.mjs',
        },
      },
    },
    {
      label: 'Pi R14 #11 Case B: repeated-* sole match fully blocked (including % and tab/LF/CR)',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './role/*': './roles/*/session-*.mjs',
          './role/a*': null,
          './role/%*': null,
          './role/\t*': null,
          './role/\n*': null,
          './role/\r*': null,
        },
        files: [...manifest.files, 'roles'],
      },
      extraFiles: [
        { relPath: 'roles/adapter/session-adapter.mjs', content: 'export const source = "blocked"\n' },
      ],
    },
    {
      label: 'Pi R14 #13 negative: pathname backslash "./adapter\\pi-host.mjs"',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './host': './adapter\\pi-host.mjs',
        },
      },
    },
    {
      label: 'DSH R15 #9 negative: "./role/*": "./session%2A.mjs" missing literal session*.mjs',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './role/*': './session%2A.mjs',
        },
        files: [...manifest.files, 'session-foo.mjs'],
      },
      extraFiles: [
        { relPath: 'session-foo.mjs', content: 'export const source = "wrong"\n' },
      ],
    },
    {
      label: 'OC R12 #10 negative: "./role/*": "./%2A/*-*.mjs" with only red/red-red.mjs',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './role/*': './%2A/*-*.mjs',
        },
        files: [...manifest.files, 'red'],
      },
      extraFiles: [
        { relPath: 'red/red-red.mjs', content: 'export const source = "wrong"\n' },
      ],
    },
  ]

  for (const tc of badCliCases) {
    const { pkgRoot } = makeSandboxPackage(t, {
      pkgOverrides: tc.pkgOverrides,
      extraFiles: tc.extraFiles ?? [],
    })
    const outDir = makeTempDir(t, 'pi-r14-cli-bad-')

    const packProc = runPackCli(pkgRoot, ['--slots', '0', '--out', outDir])
    assert.notEqual(packProc.status, 0, 'pack CLI must reject ' + tc.label)
    assert.match(packProc.stderr + packProc.stdout, /PACK_INTEGRITY_MISMATCH/)
    assert.deepEqual(fs.readdirSync(outDir), [], 'failed pack must not publish any artifacts for ' + tc.label)

    const checkProc = runPackCli(pkgRoot, ['--slots', '0', '--check', '--out', outDir])
    assert.notEqual(checkProc.status, 0, 'pack --check CLI must reject ' + tc.label)
    assert.match(checkProc.stderr + checkProc.stdout, /PACK_INTEGRITY_MISMATCH/)
  }

  // 3) All 10 shipped Pi slots pack + verify + check cleanly
  const allOut = makeTempDir(t, 'pi-r14-all-slots-')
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
