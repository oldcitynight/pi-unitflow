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
  const pkgRoot = makeTempDir(t, 'pi-r12-pkg-')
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
    const full = path.join(pkgRoot, extra.relPath)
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

  const unpackedDir = makeTempDir(t, 'pi-r12-unpacked-')
  for (const entry of entries) {
    const rel = entry.name.replace(/^package\//, '')
    const full = path.join(unpackedDir, ...rel.split('/'))
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, entry.content)
  }

  const archiveBytes = gzipSync(makeTarFromEntries(entries))
  return { pkg, compat, unpackedDir, archiveBytes }
}

function probeExtractedTarballWithNode24(t, tarballPath, specifiers) {
  const probeRoot = makeTempDir(t, 'pi-r12-node-probe-')
  const extractDir = path.join(probeRoot, 'extract')
  fs.mkdirSync(extractDir, { recursive: true })
  execFileSync('tar', ['-xzf', tarballPath, '-C', extractDir])
  const pkgDir = path.join(probeRoot, 'node_modules', 'probe-pkg')
  fs.mkdirSync(path.dirname(pkgDir), { recursive: true })
  fs.renameSync(path.join(extractDir, 'package'), pkgDir)
  // Rewrite package name to probe-pkg and swap index/extra imports cleanly via a tiny self-contained marker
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
    `    results[spec] = { ok: true, keys: Object.keys(mod).sort() }\n` +
    `  } catch (err) {\n` +
    `    results[spec] = { ok: false, code: err?.code ?? null, message: String(err?.message ?? err) }\n` +
    `  }\n` +
    `}\n` +
    `process.stdout.write(JSON.stringify(results))\n`,
  )
  const proc = spawnSync(process.execPath, [entryPath], { encoding: 'utf8' })
  assert.equal(proc.status, 0, 'Node 24 probe script failed:\n' + (proc.stderr || proc.stdout))
  return JSON.parse(proc.stdout.trim())
}

// ---------------------------------------------------------------------------
// [1] Pi R12 #9 (P2): End-to-end real pack command (pack + --check) AND
//     archive verifier (publishPackArtifacts + readPublishedPack({ verify: true }))
//     MUST accept percent-encoded exports (`./%69ndex.mjs`, `./some%20name.mjs`)
//     and conditional exports (`{ import: './index.mjs', default: './index.mjs' }`,
//     root condition objects, fallback arrays, null-blocked subpaths, wildcards,
//     and unprefixed main / string pi.extensions).
// ---------------------------------------------------------------------------
test('Pi R12 #9: real pack command (--slots 0 and --check) accepts ./%69ndex.mjs, conditional exports, ./some%20name.mjs, and matches archive verifier + Node 24', t => {
  const cases = [
    {
      label: '(9 exact repro) exports["."] = "./%69ndex.mjs" resolving to index.mjs',
      pkgOverrides: {
        exports: {
          '.': './%69ndex.mjs',
          './host': './adapter/pi-host.mjs',
          './package.json': './package.json',
          './extension': './index.mjs',
        },
      },
      probeSpecifiers: ['probe-pkg'],
      expectedResolvedRoot: 'package/index.mjs',
    },
    {
      label: '(9 exact repro) exports["."] = { import: "./index.mjs", default: "./index.mjs" } conditional export',
      pkgOverrides: {
        exports: {
          '.': { import: './index.mjs', default: './index.mjs' },
          './host': { node: { import: './adapter/pi-host.mjs' }, default: './adapter/pi-host.mjs' },
          './package.json': './package.json',
          './extension': './index.mjs',
        },
      },
      probeSpecifiers: ['probe-pkg'],
      expectedResolvedRoot: 'package/index.mjs',
    },
    {
      label: 'top-level conditional exports = { import: "./%69ndex.mjs", default: "./index.mjs" } (no "." key)',
      pkgOverrides: {
        exports: {
          import: './%69ndex.mjs',
          default: './index.mjs',
        },
      },
      probeSpecifiers: ['probe-pkg'],
      expectedResolvedRoot: 'package/index.mjs',
    },
    {
      label: 'percent-encoded space exports["."] = "./some%20name.mjs" with extracted "some name.mjs"',
      pkgOverrides: {
        exports: {
          '.': './some%20name.mjs',
          './host': './adapter/pi-host.mjs',
          './package.json': './package.json',
          './extension': './index.mjs',
        },
        files: [...manifest.files, 'some name.mjs'],
      },
      extraFiles: [
        { relPath: 'some name.mjs', content: 'export const source = "spaced"\nexport default function ext() {}\n' },
      ],
      probeSpecifiers: ['probe-pkg'],
      expectedResolvedRoot: 'package/some name.mjs',
    },
    {
      label: 'shorthand string exports = "./%69ndex.mjs" with unprefixed main and string pi.extensions',
      pkgOverrides: {
        main: 'index.mjs',
        exports: './%69ndex.mjs',
        pi: { extensions: 'index.mjs' },
      },
      probeSpecifiers: ['probe-pkg'],
      expectedResolvedRoot: 'package/index.mjs',
    },
    {
      label: 'fallback array + conditional + percent-encoded + null-blocked subpath + wildcard pattern',
      pkgOverrides: {
        main: 'index.mjs',
        exports: {
          '.': [{ browser: './index.mjs' }, { import: './%69ndex.mjs', default: './index.mjs' }],
          './internal': null,
          './policies/*': './policies/%61*.json',
          './package.json': './package.json',
        },
        pi: { extensions: ['./index.mjs', 'adapter/pi-host.mjs'] },
      },
      extraFiles: [
        { relPath: 'policies/alpha.json', content: '{"ok":true}\n' },
      ],
      probeSpecifiers: ['probe-pkg'],
      expectedResolvedRoot: 'package/index.mjs',
    },
  ]

  for (const tc of cases) {
    // Keep index.mjs self-contained in the probe tarball by using a tiny standalone file
    // only for extraFiles; for root index.mjs keep real files so packLines validates authentically,
    // and in Node probe test a lightweight module entry when needed.
    const { pkgRoot } = makeSandboxPackage(t, {
      pkgOverrides: tc.pkgOverrides,
      extraFiles: tc.extraFiles ?? [],
    })
    // Make index.mjs a lightweight valid ESM module in the sandbox copy so Node 24 can import it without unitflow-core installed
    fs.writeFileSync(
      path.join(pkgRoot, 'index.mjs'),
      'export const source = "sandbox-index"\nexport default function ext() {}\n',
    )

    const outDir = makeTempDir(t, 'pi-r12-out-')

    // 1) Real pack command publishing to outDir (runs npm pack, tar -xzf, post-extraction verification, verifyArchivePackage, publishPackArtifacts)
    const packProc = runPackCli(pkgRoot, ['--slots', '0', '--out', outDir])
    assert.equal(
      packProc.status,
      0,
      'pack command MUST succeed for ' + tc.label + '\nstdout:\n' + packProc.stdout + '\nstderr:\n' + packProc.stderr,
    )

    // 2) Real pack command in --check mode against published outDir
    const checkWithOutProc = runPackCli(pkgRoot, ['--slots', '0', '--check', '--out', outDir])
    assert.equal(
      checkWithOutProc.status,
      0,
      'pack --check --out MUST succeed for ' + tc.label + '\nstdout:\n' + checkWithOutProc.stdout + '\nstderr:\n' + checkWithOutProc.stderr,
    )

    // 3) Archive verifier via readPublishedPack({ verify: true })
    const snap = readPublishedPack(outDir, { verify: true })
    assert.equal(snap.verified, true, 'readPublishedPack({ verify: true }) must accept ' + tc.label)
    const tarName = 'pi-unitflow-' + manifest.version + '0.tgz'
    assert.ok(snap.archives[tarName], 'published archive missing for ' + tc.label)

    // 4) Direct verifyExtractedPackageEntries on freshly unpacked tarball agrees with archive verifier
    const extractDir = makeTempDir(t, 'pi-r12-reextract-')
    execFileSync('tar', ['-xzf', snap.archives[tarName].path, '-C', extractDir])
    const extracted = verifyExtractedPackageEntries(
      path.join(extractDir, 'package'),
      undefined,
      snap.compatibility[0],
      tarName,
    )
    assert.equal(
      extracted.resolvedExports.get('.')?.target,
      tc.expectedResolvedRoot,
      'resolved root export target mismatch for ' + tc.label,
    )

    // 5) Real Node 24 import() on the extracted tarball succeeds!
    const nodeResults = probeExtractedTarballWithNode24(t, snap.archives[tarName].path, tc.probeSpecifiers)
    for (const spec of tc.probeSpecifiers) {
      assert.equal(
        nodeResults[spec]?.ok,
        true,
        'real Node 24 MUST import ' + spec + ' from packed tarball for ' + tc.label + ': ' + JSON.stringify(nodeResults[spec]),
      )
    }
  }
})

// ---------------------------------------------------------------------------
// [2] Pi R12 #9 (P2): Real pack command MUST fail closed (PACK_INTEGRITY_MISMATCH)
//     on broken/unpacked exports, literal-%20 mismatch, unloadable main, or
//     missing/unloadable pi.extensions in BOTH publish mode AND --check mode.
// ---------------------------------------------------------------------------
test('Pi R12 #9: real pack command fails closed on literal-%20 mismatch, non-ESM-only exports, bad main, and bad pi.extensions', t => {
  const rejectedPackCases = [
    {
      label: 'exports["."] = "./some%20name.mjs" when only literal "some%20name.mjs" is packaged',
      pkgOverrides: {
        exports: {
          '.': './some%20name.mjs',
          './package.json': './package.json',
        },
        files: [...manifest.files, 'some%20name.mjs'],
      },
      extraFiles: [
        { relPath: 'some%20name.mjs', content: 'export const wrong = true\n' },
      ],
      expectedText: 'PACK_INTEGRITY_MISMATCH',
    },
    {
      label: 'exports["."] = { require: "./index.mjs" } (not resolvable under Node ESM runtime conditions)',
      pkgOverrides: {
        exports: {
          '.': { require: './index.mjs' },
        },
      },
      expectedText: 'PACK_INTEGRITY_MISMATCH',
    },
    {
      label: 'main points to missing file "./missing-main.mjs"',
      pkgOverrides: {
        main: './missing-main.mjs',
      },
      expectedText: 'PACK_INTEGRITY_MISMATCH',
    },
    {
      label: 'main points to unloadable "./README.md"',
      pkgOverrides: {
        main: './README.md',
      },
      expectedText: 'PACK_INTEGRITY_MISMATCH',
    },
    {
      label: 'pi.extensions points to missing file "./missing-ext.mjs"',
      pkgOverrides: {
        pi: { extensions: ['./missing-ext.mjs'] },
      },
      expectedText: 'PACK_INTEGRITY_MISMATCH',
    },
    {
      label: 'pi.extensions points to unloadable "./README.md"',
      pkgOverrides: {
        pi: { extensions: ['./README.md'] },
      },
      expectedText: 'PACK_INTEGRITY_MISMATCH',
    },
  ]

  for (const tc of rejectedPackCases) {
    const { pkgRoot } = makeSandboxPackage(t, {
      pkgOverrides: tc.pkgOverrides,
      extraFiles: tc.extraFiles ?? [],
    })
    const outDir = makeTempDir(t, 'pi-r12-bad-out-')

    // Both publish mode and --check mode must reject with PACK_INTEGRITY_MISMATCH
    const packProc = runPackCli(pkgRoot, ['--slots', '0', '--out', outDir])
    assert.notEqual(packProc.status, 0, 'pack command must reject: ' + tc.label)
    assert.match(
      packProc.stderr + packProc.stdout,
      new RegExp(tc.expectedText),
      'pack command must fail with ' + tc.expectedText + ' for ' + tc.label,
    )
    assert.deepEqual(fs.readdirSync(outDir), [], 'failed pack must not publish any artifacts for ' + tc.label)

    const checkProc = runPackCli(pkgRoot, ['--slots', '0', '--check', '--out', outDir])
    assert.notEqual(checkProc.status, 0, 'pack --check must reject: ' + tc.label)
    assert.match(
      checkProc.stderr + checkProc.stdout,
      new RegExp(tc.expectedText),
      'pack --check must fail with ' + tc.expectedText + ' for ' + tc.label,
    )
  }
})

// ---------------------------------------------------------------------------
// [3] Direct parity matrix between verifyExtractedPackageEntries() AND the
//     archive verifier (publishPackArtifacts + readPublishedPack({ verify: true }))
//     for exports, main, module, bin, pi.extensions, symlinks, and directories.
// ---------------------------------------------------------------------------
test('Pi R12 #9: verifyExtractedPackageEntries maintains 100% parity with archive verifier across exports, main, pi.extensions, and non-regular files', t => {
  const acceptedMatrix = [
    {
      label: 'percent-encoded root "./%69ndex.mjs"',
      pkgOverrides: { exports: { '.': './%69ndex.mjs' } },
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'conditional root { import: "./index.mjs", default: "./index.mjs" }',
      pkgOverrides: { exports: { '.': { import: './index.mjs', default: './index.mjs' } } },
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'top-level conditional exports { import: "./index.mjs", default: "./index.mjs" }',
      pkgOverrides: { exports: { import: './index.mjs', default: './index.mjs' } },
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'percent-encoded space root "./some%20name.mjs" with extracted "some name.mjs"',
      pkgOverrides: { exports: { '.': './some%20name.mjs' } },
      extraEntries: [{ name: 'package/some name.mjs', content: 'export const source = "spaced"\n' }],
      expectedRoot: 'package/some name.mjs',
    },
    {
      label: 'nested percent-encoded dir & file "./sub%20dir/some%20name.mjs"',
      pkgOverrides: { exports: { '.': './sub%20dir/some%20name.mjs' } },
      extraEntries: [{ name: 'package/sub dir/some name.mjs', content: 'export const source = "nested"\n' }],
      expectedRoot: 'package/sub dir/some name.mjs',
    },
    {
      label: 'UTF-8 percent-encoded filename "./caf%C3%A9.mjs"',
      pkgOverrides: { exports: { '.': './caf%C3%A9.mjs' } },
      extraEntries: [{ name: 'package/caf\u00e9.mjs', content: 'export const source = "cafe"\n' }],
      expectedRoot: 'package/caf\u00e9.mjs',
    },
    {
      label: 'string shorthand exports "./%69ndex.mjs"',
      pkgOverrides: { exports: './%69ndex.mjs' },
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'fallback array + conditional + null subpath + wildcard pattern',
      pkgOverrides: {
        exports: {
          '.': [{ browser: './index.mjs' }, { import: './%69ndex.mjs' }],
          './blocked': null,
          './dist/*': './dist/%61*.mjs',
        },
      },
      extraEntries: [{ name: 'package/dist/ab.mjs', content: 'export const source = "dist"\n' }],
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'unprefixed main ("index.mjs") and string pi.extensions ("index.mjs")',
      pkgOverrides: {
        main: 'index.mjs',
        pi: { extensions: 'index.mjs' },
      },
      expectedRoot: 'package/index.mjs',
    },
    {
      label: 'omitted main and multi-entry pi.extensions mixing prefixed and unprefixed paths',
      pkgOverrides: {
        main: undefined,
        pi: { extensions: ['./index.mjs', 'adapter/pi-host.mjs'] },
      },
      expectedRoot: 'package/index.mjs',
    },
  ]

  for (const tc of acceptedMatrix) {
    const { pkg, compat, unpackedDir, archiveBytes } = buildPair(t, {
      slot: 0,
      pkgOverrides: tc.pkgOverrides,
      extraEntries: tc.extraEntries ?? [],
    })
    const tarName = 'pi-unitflow-' + compat.packageVersion + '.tgz'

    // 1) Post-extraction verifier (both with explicit pkg and reading package.json from unpackedDir)
    const extRes1 = verifyExtractedPackageEntries(unpackedDir, pkg, compat, tarName)
    assert.equal(extRes1.resolvedExports.get('.')?.target, tc.expectedRoot, 'extracted verifier mismatch for ' + tc.label)
    const extRes2 = verifyExtractedPackageEntries(unpackedDir, undefined, compat, tarName)
    assert.equal(extRes2.resolvedExports.get('.')?.target, tc.expectedRoot, 'extracted verifier (auto package.json) mismatch for ' + tc.label)

    // 2) Archive verifier via publishPackArtifacts + readPublishedPack({ verify: true })
    const outDir = makeTempDir(t, 'pi-r12-parity-ok-out-')
    const stageDir = makeTempDir(t, 'pi-r12-parity-ok-stage-')
    fs.writeFileSync(path.join(stageDir, tarName), archiveBytes)
    publishPackArtifacts(outDir, stageDir, { [tarName]: sha256(archiveBytes) }, [compat])
    const snap = readPublishedPack(outDir, { verify: true })
    assert.equal(snap.verified, true, 'archive verifier must accept ' + tc.label)
  }

  const rejectedMatrix = [
    {
      label: 'literal %20 mismatch: exports["."] = "./some%20name.mjs" with only literal "some%20name.mjs"',
      pkgOverrides: { exports: { '.': './some%20name.mjs' } },
      extraEntries: [{ name: 'package/some%20name.mjs', content: 'export const wrong = true\n' }],
      expectedEntry: 'package/some name.mjs',
    },
    {
      label: 'encoded slash %2f in exports target',
      pkgOverrides: { exports: { '.': './a%2fb.mjs' } },
      extraEntries: [{ name: 'package/a/b.mjs', content: 'export const x = 1\n' }],
    },
    {
      label: 'encoded parent traversal ./%2e%2e/index.mjs',
      pkgOverrides: { exports: { '.': './%2e%2e/index.mjs' } },
    },
    {
      label: 'encoded node_modules segment ./%6eode_modules/x.mjs',
      pkgOverrides: { exports: { '.': './%6eode_modules/x.mjs' } },
      extraEntries: [{ name: 'package/node_modules/x.mjs', content: 'export const x = 1\n' }],
    },
    {
      label: 'unloadable root exports "./README.md"',
      pkgOverrides: { exports: { '.': './README.md' } },
      expectedEntry: 'package/README.md',
    },
    {
      label: 'exports with only CJS require condition',
      pkgOverrides: { exports: { '.': { require: './index.mjs' } } },
    },
    {
      label: 'main path escape "../index.mjs"',
      pkgOverrides: { main: '../index.mjs' },
    },
    {
      label: 'main non-string value (42)',
      pkgOverrides: { main: 42 },
    },
    {
      label: 'main unloadable extension "./README.md"',
      pkgOverrides: { main: './README.md' },
      expectedEntry: 'package/README.md',
    },
    {
      label: 'main missing file "./missing.mjs"',
      pkgOverrides: { main: './missing.mjs' },
      expectedEntry: 'package/missing.mjs',
    },
    {
      label: 'pi.extensions empty array',
      pkgOverrides: { pi: { extensions: [] } },
    },
    {
      label: 'pi.extensions path escape "../index.mjs"',
      pkgOverrides: { pi: { extensions: ['../index.mjs'] } },
    },
    {
      label: 'pi.extensions non-string element [null]',
      pkgOverrides: { pi: { extensions: [null] } },
    },
    {
      label: 'pi.extensions unloadable extension "./README.md"',
      pkgOverrides: { pi: { extensions: ['./README.md'] } },
      expectedEntry: 'package/README.md',
    },
    {
      label: 'pi.extensions missing file "./missing-ext.mjs"',
      pkgOverrides: { pi: { extensions: ['./missing-ext.mjs'] } },
      expectedEntry: 'package/missing-ext.mjs',
    },
  ]

  for (const tc of rejectedMatrix) {
    const { pkg, compat, unpackedDir, archiveBytes } = buildPair(t, {
      slot: 0,
      pkgOverrides: tc.pkgOverrides,
      extraEntries: tc.extraEntries ?? [],
    })
    const tarName = 'pi-unitflow-' + compat.packageVersion + '.tgz'
    const matches = err =>
      err?.code === 'PACK_INTEGRITY_MISMATCH' &&
      err?.field === 'archive' &&
      (!tc.expectedEntry || err?.entry === tc.expectedEntry)

    // 1) Post-extraction verifier must reject
    assert.throws(
      () => verifyExtractedPackageEntries(unpackedDir, pkg, compat, tarName),
      matches,
      'verifyExtractedPackageEntries must reject ' + tc.label,
    )

    // 2) Archive verifier must reject identically
    const outDir = makeTempDir(t, 'pi-r12-parity-bad-out-')
    const stageDir = makeTempDir(t, 'pi-r12-parity-bad-stage-')
    fs.writeFileSync(path.join(stageDir, tarName), archiveBytes)
    assert.throws(
      () => publishPackArtifacts(outDir, stageDir, { [tarName]: sha256(archiveBytes) }, [compat]),
      matches,
      'publishPackArtifacts must reject ' + tc.label,
    )
  }

  // Non-regular extracted entries (symlink file, symlink directory, directory masquerading as entry) must be rejected
  {
    const { pkg, compat, unpackedDir } = buildPair(t, {
      slot: 0,
      pkgOverrides: { exports: { '.': './%69ndex.mjs' } },
    })
    const outsideTarget = path.join(makeTempDir(t, 'pi-r12-outside-'), 'real.mjs')
    fs.writeFileSync(outsideTarget, 'export const escaped = true\n')
    fs.rmSync(path.join(unpackedDir, 'index.mjs'))
    fs.symlinkSync(outsideTarget, path.join(unpackedDir, 'index.mjs'))
    assert.throws(
      () => verifyExtractedPackageEntries(unpackedDir, pkg, compat, 'symlink-entry.tgz'),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.entry === 'package/index.mjs',
      'verifyExtractedPackageEntries must reject symlink masquerading as extracted entry file',
    )
  }

  {
    const { pkg, compat, unpackedDir } = buildPair(t, {
      slot: 0,
      pkgOverrides: { exports: { '.': './index.mjs', './host': './adapter/pi-host.mjs' } },
    })
    const outsideDir = makeTempDir(t, 'pi-r12-outside-dir-')
    fs.writeFileSync(path.join(outsideDir, 'pi-host.mjs'), 'export const escaped = true\n')
    fs.rmSync(path.join(unpackedDir, 'adapter'), { recursive: true, force: true })
    fs.symlinkSync(outsideDir, path.join(unpackedDir, 'adapter'))
    assert.throws(
      () => verifyExtractedPackageEntries(unpackedDir, pkg, compat, 'symlink-dir.tgz'),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.entry === 'package/adapter/pi-host.mjs',
      'verifyExtractedPackageEntries must reject symlink directory containing entry target',
    )
  }

  {
    const { pkg, compat, unpackedDir } = buildPair(t, {
      slot: 0,
      pkgOverrides: { exports: { '.': './index.mjs' } },
    })
    fs.rmSync(path.join(unpackedDir, 'index.mjs'))
    fs.mkdirSync(path.join(unpackedDir, 'index.mjs'))
    assert.throws(
      () => verifyExtractedPackageEntries(unpackedDir, pkg, compat, 'dir-entry.tgz'),
      err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.entry === 'package/index.mjs',
      'verifyExtractedPackageEntries must reject directory masquerading as entry file',
    )
  }
})
