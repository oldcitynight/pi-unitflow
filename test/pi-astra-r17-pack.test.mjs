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
  const pkgRoot = makeTempDir(t, 'pi-r17-pkg-')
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

  const unpackedDir = makeTempDir(t, 'pi-r17-unpacked-')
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
  const probeRoot = makeTempDir(t, 'pi-r17-node24-')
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
  const probeRoot = makeTempDir(t, 'pi-r17-tar-node-')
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

  const outDir = makeTempDir(t, 'pi-r17-ok-out-')
  const stageDir = makeTempDir(t, 'pi-r17-ok-stage-')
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

  const outPub = makeTempDir(t, 'pi-r17-rej-pub-')
  const stageDir = makeTempDir(t, 'pi-r17-rej-stage-')
  fs.writeFileSync(path.join(stageDir, tarName), archiveBytes)
  assert.throws(
    () => publishPackArtifacts(outPub, stageDir, { [tarName]: sha256(archiveBytes) }, [compat]),
    matchErr,
    'publishPackArtifacts must reject ' + label,
  )
  assert.equal(fs.existsSync(path.join(outPub, tarName)), false, 'rejected publish must not write tarball for ' + label)

  const outRead = makeTempDir(t, 'pi-r17-rej-read-')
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
// [1] Pi R17 #6 (P2): Remove hardcoded 256-byte cap in multi-star boundary-split
//     matching so arbitrary-length valid archive members match Node 24.22.2.
// ---------------------------------------------------------------------------
test('Pi R17 #6: unbounded multi-star matching beyond 256 bytes matches Node 24.22.2', t => {
  const d257 = '#'.repeat(128) + '/' + '#'.repeat(128) // 257 bytes (> old 256 cap)
  const c257 = d257.replaceAll('#', '%23').slice(1)
  const d255 = '#'.repeat(127) + '/' + '#'.repeat(127) // 255 bytes (below old cap)
  const c255 = d255.replaceAll('#', '%23').slice(1)

  // 321-byte multi-star ASCII path where both all-literal and all-encoded are blocked,
  // forcing an interior spelling past 256 bytes!
  const d321 = 'a'.repeat(160) + '/' + 'a'.repeat(160) // 321 bytes
  const lit321 = '61' + 'a'.repeat(159) + '/' + 'a'.repeat(160)
  const enc321 = '61' + '%61'.repeat(159) + '/' + '%61'.repeat(160)
  const interior321 = '61' + '%61' + 'a'.repeat(158) + '/' + 'a'.repeat(160)

  // Mixed-context multi-star > 256 bytes: "./api/%*/*.mjs"
  const tail260 = 'A'.repeat(130) + '/' + 'A'.repeat(129) // 260 bytes
  const mixed262First = 'j' + tail260
  const mixed262Second = '6A' + tail260

  const acceptedCases = [
    {
      label: '(R17 #6 exact repro) 257-byte "./api/%*/%*.mjs" resolves ./n/' + c257.slice(0, 12) + '...',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%*/%*.mjs',
        ['./n/' + c257 + '/*']: null,
      },
      extraEntries: [{ name: `package/api/${d257}/${d257}.mjs`, content: 'export const source = "r17-6-257"\n' }],
      blockedSpecs: [`probe-pkg/n/${c257}/x`],
      specifier: `probe-pkg/n/${c257}`,
      expectedSource: 'r17-6-257',
    },
    {
      label: '(R17 #6 control) 255-byte "./api/%*/%*.mjs" still resolves cleanly',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%*/%*.mjs',
        ['./n/' + c255 + '/*']: null,
      },
      extraEntries: [{ name: `package/api/${d255}/${d255}.mjs`, content: 'export const source = "r17-6-255"\n' }],
      specifier: `probe-pkg/n/${c255}`,
      expectedSource: 'r17-6-255',
    },
    {
      label: '(R17 #6 + #7) 321-byte "./api/%*/%*.mjs" finds interior spelling when first & last are blocked',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%*/%*.mjs',
        ['./n/' + lit321]: null,
        ['./n/' + enc321]: null,
        ['./n/' + lit321 + '/*']: null,
        ['./n/' + interior321 + '/*']: null,
      },
      extraEntries: [{ name: `package/api/${d321}/${d321}.mjs`, content: 'export const source = "r17-6-321"\n' }],
      blockedSpecs: [`probe-pkg/n/${lit321}`, `probe-pkg/n/${enc321}`],
      specifier: `probe-pkg/n/${interior321}`,
      expectedSource: 'r17-6-321',
    },
    {
      label: '(R17 #6 + #7) >256-byte mixed-context "./api/%*/*.mjs" resolves interior 6A... spelling',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%*/*.mjs',
        './n/6a*': null,
        './n/6A%*': null,
        ['./n/' + mixed262Second + '/*']: null,
      },
      extraEntries: [
        {
          name: `package/api/${mixed262First}/${mixed262Second}.mjs`,
          content: 'export const source = "r17-6-mixed262"\n',
        },
      ],
      blockedSpecs: [`probe-pkg/n/6a${tail260}`, `probe-pkg/n/6A%41${tail260.slice(1)}`],
      specifier: `probe-pkg/n/${mixed262Second}`,
      expectedSource: 'r17-6-mixed262',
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
      'Node 24 MUST accept ' + tc.label + ': ' + JSON.stringify(nodeRes[tc.specifier]),
    )
    assert.equal(nodeRes[tc.specifier].source, tc.expectedSource, tc.label)

    assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries },
      tc.label,
    )
  }

  // Negative controls for #6
  const rejectedCases = [
    {
      label: '(R17 #6 negative) 257-byte repro with exact c257 AND prefix/tab/LF/CR escapes blocked is unreachable',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './api/%*/%*.mjs',
          ['./n/' + c257]: null,
          ['./n/' + c257 + '/*']: null,
          './n/23*': null,
          './n/2\t*': null,
          './n/2\n*': null,
          './n/2\r*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
        },
      },
      extraEntries: [{ name: `package/api/${d257}/${d257}.mjs`, content: 'export const source = "blocked"\n' }],
      specifiers: [`probe-pkg/n/${c257}`, `probe-pkg/n/\t${c257}`, `probe-pkg/n/${c257}/${d257.replaceAll('#', '%23')}.mjs?1`],
    },
    {
      label: '(R17 #6 negative) 257-byte mismatched second segment with Mode 2 and tab/LF/CR blocked is unreachable',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './api/%*/%*.mjs',
          ['./n/' + c257 + '/*']: null,
          './n/23*': null,
          './n/2\t*': null,
          './n/2\n*': null,
          './n/2\r*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
        },
      },
      extraEntries: [{ name: `package/api/${d257}/other.mjs`, content: 'export const source = "mismatch"\n' }],
      specifiers: [`probe-pkg/n/${c257}`, `probe-pkg/n/${c257}/other.mjs?1`, `probe-pkg/n/\t${c257}/other.mjs?1`],
    },
  ]

  for (const tc of rejectedCases) {
    const nodeRes = probeRealNode24(t, tc.pkgOverrides.exports, tc.specifiers, { extraEntries: tc.extraEntries })
    for (const s of tc.specifiers) {
      assert.equal(nodeRes[s].ok, false, 'Node 24 MUST reject ' + s + ' for ' + tc.label)
    }
    assertRejectedByBothVerifiers(t, { pkgOverrides: tc.pkgOverrides, extraEntries: tc.extraEntries }, tc.label)
  }
})

// ---------------------------------------------------------------------------
// [2] Pi R17 #7 (P2): Search ALL interior spellings in multi-star DAGs via
//     exact intersection DAG + Prefix Trie / Aho-Corasick DP solver.
// ---------------------------------------------------------------------------
test('Pi R17 #7: searches all interior spellings in multi-star DAGs matching Node 24.22.2', t => {
  const acceptedCases = [
    {
      label: '(R17 #7 exact repro) "./api/%*/*.mjs" with api/jA/6AA.mjs resolves ./n/6AA',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%*/*.mjs',
        './n/6a*': null,
        './n/6A%*': null,
        './n/6AA/*': null,
      },
      extraEntries: [{ name: 'package/api/jA/6AA.mjs', content: 'export const source = "r17-7-repro"\n' }],
      blockedSpecs: ['probe-pkg/n/6aA', 'probe-pkg/n/6A%41', 'probe-pkg/n/6AA/x'],
      specifier: 'probe-pkg/n/6AA',
      expectedSource: 'r17-7-repro',
    },
    {
      label: '(R17 #7 deep interior) "./api/%*/*.mjs" with api/jAA/6AAA.mjs resolves interior ./n/6A%41A',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%*/*.mjs',
        './n/6a*': null,
        './n/6AAA': null,
        './n/6AA%*': null,
        './n/6A%41%41': null,
        './n/6AA/*': null,
        './n/6A%41/*': null,
        './n/6A%41A/*': null,
      },
      extraEntries: [{ name: 'package/api/jAA/6AAA.mjs', content: 'export const source = "r17-7-deep"\n' }],
      blockedSpecs: ['probe-pkg/n/6aAA', 'probe-pkg/n/6AAA', 'probe-pkg/n/6AA%41', 'probe-pkg/n/6A%41%41'],
      specifier: 'probe-pkg/n/6A%41A',
      expectedSource: 'r17-7-deep',
    },
    {
      label: '(R17 #7 3-star mixed) "./api/%*/%6*/*.mjs" with api/jA/faA/6aA.mjs resolves ./n/6aA',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%*/%6*/*.mjs',
        './n/6A*': null,
        './n/6a%*': null,
        './n/6aA/*': null,
      },
      extraEntries: [{ name: 'package/api/jA/faA/6aA.mjs', content: 'export const source = "r17-7-3star"\n' }],
      blockedSpecs: ['probe-pkg/n/6AA', 'probe-pkg/n/6a%41', 'probe-pkg/n/6aA/x'],
      specifier: 'probe-pkg/n/6aA',
      expectedSource: 'r17-7-3star',
    },
    {
      label: '(R17 #7 UTF-8 lead + interior) "./api/%c3%*/*.mjs" with api/éAA/A9AA.mjs resolves ./n/A9A%41',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%c3%*/*.mjs',
        './n/a9*': null,
        './n/A9AA': null,
        './n/A9%41*': null,
        './n/A9AA/*': null,
      },
      extraEntries: [{ name: 'package/api/éAA/A9AA.mjs', content: 'export const source = "r17-7-utf8-lead"\n' }],
      blockedSpecs: ['probe-pkg/n/a9AA', 'probe-pkg/n/A9AA', 'probe-pkg/n/A9%41A', 'probe-pkg/n/A9%41%41'],
      specifier: 'probe-pkg/n/A9A%41',
      expectedSource: 'r17-7-utf8-lead',
    },
    {
      label: '(R17 #7 UTF-8 mixed-case tail) "./api/%*/*.mjs" with api/jé/6Aé.mjs resolves ./n/6A%C3%a9',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%*/*.mjs',
        './n/6a*': null,
        './n/6Aé': null,
        './n/6Aé/*': null,
        './n/6A%c3*': null,
        './n/6A%C3%A9': null,
        './n/6A%C3%a9/*': null,
      },
      extraEntries: [{ name: 'package/api/jé/6Aé.mjs', content: 'export const source = "r17-7-utf8-tail"\n' }],
      blockedSpecs: ['probe-pkg/n/6Aé', 'probe-pkg/n/6A%c3%a9', 'probe-pkg/n/6A%c3%A9', 'probe-pkg/n/6A%C3%A9'],
      specifier: 'probe-pkg/n/6A%C3%a9',
      expectedSource: 'r17-7-utf8-tail',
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

  // Negative controls: ALL spellings (including interior, Mode 2, and tab/LF/CR) blocked
  const rejectedCases = [
    {
      label: '(R17 #7 negative) exact repro PLUS ./n/6AA + tab/LF/CR blockers leaves zero reachable spellings',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './api/%*/*.mjs',
          './n/6a*': null,
          './n/6A%*': null,
          './n/6A\t*': null,
          './n/6A\n*': null,
          './n/6A\r*': null,
          './n/6\t*': null,
          './n/6\n*': null,
          './n/6\r*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
          './n/6AA/*': null,
          './n/6AA*': null,
          './n/6AA': null,
        },
      },
      extraEntries: [{ name: 'package/api/jA/6AA.mjs', content: 'export const source = "blocked"\n' }],
      specifiers: ['probe-pkg/n/6AA', 'probe-pkg/n/\t6AA', 'probe-pkg/n/6aA', 'probe-pkg/n/6A%41', 'probe-pkg/n/6AA/6AA.mjs?1'],
    },
    {
      label: '(R17 #7 negative) case conflict between hex nibble and literal star (api/jA/6bA.mjs) with Mode 2/tab blocked',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './api/%*/*.mjs',
          './n/6a*': null,
          './n/6A*': null,
          './n/6\t*': null,
          './n/6\n*': null,
          './n/6\r*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
        },
      },
      extraEntries: [{ name: 'package/api/jA/6bA.mjs', content: 'export const source = "impossible"\n' }],
      specifiers: ['probe-pkg/n/6bA', 'probe-pkg/n/6AA', 'probe-pkg/n/\t6aA/6bA.mjs?1'],
    },
  ]

  for (const tc of rejectedCases) {
    const nodeRes = probeRealNode24(t, tc.pkgOverrides.exports, tc.specifiers, { extraEntries: tc.extraEntries })
    for (const s of tc.specifiers) {
      assert.equal(nodeRes[s].ok, false, 'Node 24 MUST reject ' + s + ' for ' + tc.label)
    }
    assertRejectedByBothVerifiers(t, { pkgOverrides: tc.pkgOverrides, extraEntries: tc.extraEntries }, tc.label)
  }
})

// ---------------------------------------------------------------------------
// [3] Pi R17 #8 (P2): Generalized split-hex / percent-boundary completion
//     across ALL starCount >= 1 targets (e.g. "./api/%*6*.mjs" -> "./n/7").
// ---------------------------------------------------------------------------
test('Pi R17 #8: generalized split-hex completion on multi-star targets matches Node 24.22.2', t => {
  const acceptedCases = [
    {
      label: '(R17 #8 exact repro) "./api/%*6*.mjs" with api/v7.mjs & ./n/76*: null resolves ./n/7',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%*6*.mjs',
        './n/76*': null,
      },
      extraEntries: [{ name: 'package/api/v7.mjs', content: 'export const source = "r17-8-repro"\n' }],
      blockedSpecs: ['probe-pkg/n/76', 'probe-pkg/n/767.mjs?1'],
      specifier: 'probe-pkg/n/7',
      expectedSource: 'r17-8-repro',
    },
    {
      label: '(R17 #8 adjacent stars) "./api/%**.mjs" with api/w.mjs & ./n/77*: null resolves ./n/7',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%**.mjs',
        './n/77*': null,
      },
      extraEntries: [{ name: 'package/api/w.mjs', content: 'export const source = "r17-8-adj"\n' }],
      blockedSpecs: ['probe-pkg/n/77.mjs?1'],
      specifier: 'probe-pkg/n/7',
      expectedSource: 'r17-8-adj',
    },
    {
      label: '(R17 #8 repeated split-hex) "./api/%*6/%*6.mjs" with api/v/v.mjs & ./n/76*: null resolves ./n/7',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%*6/%*6.mjs',
        './n/76*': null,
      },
      extraEntries: [{ name: 'package/api/v/v.mjs', content: 'export const source = "r17-8-rep"\n' }],
      blockedSpecs: ['probe-pkg/n/76/v.mjs?1'],
      specifier: 'probe-pkg/n/7',
      expectedSource: 'r17-8-rep',
    },
    {
      label: '(R17 #8 mixed-case hex) "./api/%c2%*1/%c2%*1.mjs" with api/¡/¡.mjs & ./n/a: null resolves ./n/A',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%c2%*1/%c2%*1.mjs',
        './n/a': null,
        './n/a1*': null,
        './n/A1*': null,
      },
      extraEntries: [{ name: 'package/api/¡/¡.mjs', content: 'export const source = "r17-8-case"\n' }],
      blockedSpecs: ['probe-pkg/n/a', 'probe-pkg/n/a1/¡.mjs?1', 'probe-pkg/n/A1/¡.mjs?1'],
      specifier: 'probe-pkg/n/A',
      expectedSource: 'r17-8-case',
    },
    {
      label: '(R17 #8 3-star split-hex) "./api/%*6*6*.mjs" with api/v767.mjs & ./n/76*: null resolves ./n/7',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%*6*6*.mjs',
        './n/76*': null,
      },
      extraEntries: [{ name: 'package/api/v767.mjs', content: 'export const source = "r17-8-3star"\n' }],
      blockedSpecs: ['probe-pkg/n/76767.mjs?1'],
      specifier: 'probe-pkg/n/7',
      expectedSource: 'r17-8-3star',
    },
    {
      label: '(R17 #8 2-char witness on same pattern) "./api/%*6*.mjs" with api/v676.mjs & ./n/7: null resolves ./n/76',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%*6*.mjs',
        './n/7': null,
        './n/766*': null,
      },
      extraEntries: [{ name: 'package/api/v676.mjs', content: 'export const source = "r17-8-2char"\n' }],
      blockedSpecs: ['probe-pkg/n/7', 'probe-pkg/n/76676.mjs?1'],
      specifier: 'probe-pkg/n/76',
      expectedSource: 'r17-8-2char',
    },
    {
      label: '(R17 #8 trailing % in match) "./api/%*61/*61.mjs" with api/za/7aa.mjs resolves ./n/7a%',
      exportsField: {
        '.': './index.mjs',
        './n/*': './api/%*61/*61.mjs',
        './n/7a/*': null,
        './n/7a6*': null,
        './n/7A*': null,
      },
      extraEntries: [{ name: 'package/api/za/7aa.mjs', content: 'export const source = "r17-8-trail-pct"\n' }],
      blockedSpecs: ['probe-pkg/n/7a/x', 'probe-pkg/n/7A%'],
      specifier: 'probe-pkg/n/7a%',
      expectedSource: 'r17-8-trail-pct',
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

  // Negative controls for #8
  const rejectedCases = [
    {
      label: '(R17 #8 negative) exact repro PLUS ./n/7 + ./n/7* + tab/LF/CR blocks 1-char direct, Mode 2, and ignorable escapes',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './api/%*6*.mjs',
          './n/7': null,
          './n/7*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
        },
      },
      extraEntries: [{ name: 'package/api/v7.mjs', content: 'export const source = "blocked"\n' }],
      specifiers: ['probe-pkg/n/7', 'probe-pkg/n/\t7', 'probe-pkg/n/7\t', 'probe-pkg/n/767.mjs?1'],
    },
    {
      label: '(R17 #8 negative) "./api/%*6*.mjs" with mismatched api/v8.mjs & Mode 2/tab blocked is unreachable',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './api/%*6*.mjs',
          './n/76*': null,
          './n/7\t*': null,
          './n/7\n*': null,
          './n/7\r*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
        },
      },
      extraEntries: [{ name: 'package/api/v8.mjs', content: 'export const source = "mismatch"\n' }],
      specifiers: ['probe-pkg/n/7', 'probe-pkg/n/8', 'probe-pkg/n/768.mjs?1', 'probe-pkg/n/\t768.mjs?1'],
    },
    {
      label: '(R17 #8 negative) "./api/sub%*f*.mjs" cannot complete disallowed %2f separator (Mode 1 or Mode 2)',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './api/sub%*f*.mjs',
        },
      },
      extraEntries: [{ name: 'package/api/sub/2.mjs', content: 'export const source = "slash"\n' }],
      specifiers: ['probe-pkg/n/2', 'probe-pkg/n/2f2.mjs?1'],
    },
  ]

  for (const tc of rejectedCases) {
    const nodeRes = probeRealNode24(t, tc.pkgOverrides.exports, tc.specifiers, { extraEntries: tc.extraEntries })
    for (const s of tc.specifiers) {
      assert.equal(nodeRes[s].ok, false, 'Node 24 MUST reject ' + s + ' for ' + tc.label)
    }
    assertRejectedByBothVerifiers(t, { pkgOverrides: tc.pkgOverrides, extraEntries: tc.extraEntries }, tc.label)
  }
})

// ---------------------------------------------------------------------------
// [4] Pi R17 #9 (P2): Do NOT reject malformed '%' in a static suffix strictly
//     AFTER the first '*' when Mode 2 query-truncation puts that suffix into
//     ?query/#fragment, while keeping strict validation BEFORE the first '*'
//     and failing closed when zero loadable files match.
// ---------------------------------------------------------------------------
test('Pi R17 #9: malformed percent strictly after first * allowed for Mode 2 query-truncation matching Node 24.22.2', { skip: process.platform === 'win32' ? 'Live Node 24 disk probe creates filenames containing NTFS-illegal * or ? characters' : false }, t => {
  const acceptedCases = [
    {
      label: '(R17 #9 exact repro) "./api/*-100%.mjs" loads ./n/report.mjs?1 -> api/report.mjs',
      exportsField: { '.': './index.mjs', './n/*': './api/*-100%.mjs' },
      extraEntries: [{ name: 'package/api/report.mjs', content: 'export const source = "r17-9-report"\n' }],
      rejectedSpecs: ['probe-pkg/n/report'],
      specifier: 'probe-pkg/n/report.mjs?1',
      extraAcceptedSpecs: ['probe-pkg/n/report.mjs#1'],
      expectedSource: 'r17-9-report',
    },
    {
      label: '(R17 #9 fixed segment %ZZ after *) "./api/*/%ZZ.mjs" loads ./n/report.mjs?1',
      exportsField: { '.': './index.mjs', './n/*': './api/*/%ZZ.mjs' },
      extraEntries: [{ name: 'package/api/report.mjs', content: 'export const source = "r17-9-zz-after"\n' }],
      rejectedSpecs: ['probe-pkg/n/report'],
      specifier: 'probe-pkg/n/report.mjs?1',
      expectedSource: 'r17-9-zz-after',
    },
    {
      label: '(R17 #9 multi-star bad mid) "./api/*-100%/*.mjs" loads ./n/report.mjs?1',
      exportsField: { '.': './index.mjs', './n/*': './api/*-100%/*.mjs' },
      extraEntries: [{ name: 'package/api/report.mjs', content: 'export const source = "r17-9-multistar"\n' }],
      rejectedSpecs: ['probe-pkg/n/report'],
      specifier: 'probe-pkg/n/report.mjs?1',
      expectedSource: 'r17-9-multistar',
    },
    {
      label: '(R17 #9 combined % before & after *) "./api/item-%*-100%.mjs" loads ./n/31.mjs?1',
      exportsField: { '.': './index.mjs', './n/*': './api/item-%*-100%.mjs' },
      extraEntries: [{ name: 'package/api/item-1.mjs', content: 'export const source = "r17-9-both"\n' }],
      rejectedSpecs: ['probe-pkg/n/31'],
      specifier: 'probe-pkg/n/31.mjs?1',
      expectedSource: 'r17-9-both',
    },
    {
      label: '(R17 #9 zero-capture + bad % suffix) "./api/report.mjs*-100%.txt" loads ./n/?1',
      exportsField: { '.': './index.mjs', './n/*': './api/report.mjs*-100%.txt' },
      extraEntries: [{ name: 'package/api/report.mjs', content: 'export const source = "r17-9-zero"\n' }],
      specifier: 'probe-pkg/n/?1',
      expectedSource: 'r17-9-zero',
    },
    {
      label: '(R17 #9 JSON subpath) "./data/*.json": "./api/*-100%.mjs" loads ./data/cfg.json?1.json',
      exportsField: { '.': './index.mjs', './data/*.json': './api/*-100%.mjs' },
      extraEntries: [{ name: 'package/api/cfg.json', content: '{"source":"r17-9-json"}\n' }],
      specifier: 'probe-pkg/data/cfg.json?1.json',
      withJson: true,
      expectedSource: 'r17-9-json',
    },
    {
      label: '(R17 #9 incomplete UTF-8 %c3 after *) "./api/*-%c3.mjs" loads ./n/report.mjs?1',
      exportsField: { '.': './index.mjs', './n/*': './api/*-%c3.mjs' },
      extraEntries: [{ name: 'package/api/report.mjs', content: 'export const source = "r17-9-utf8-after"\n' }],
      rejectedSpecs: ['probe-pkg/n/report'],
      specifier: 'probe-pkg/n/report.mjs?1',
      expectedSource: 'r17-9-utf8-after',
    },
  ]

  for (const tc of acceptedCases) {
    const specs = [...(tc.rejectedSpecs ?? []), tc.specifier, ...(tc.extraAcceptedSpecs ?? [])]
    const nodeRes = probeRealNode24(t, tc.exportsField, specs, {
      extraEntries: tc.extraEntries,
      withJson: Boolean(tc.withJson),
    })
    for (const rs of tc.rejectedSpecs ?? []) {
      assert.equal(nodeRes[rs].ok, false, 'Node 24 must reject direct ' + rs + ' for ' + tc.label)
    }
    for (const okSpec of [tc.specifier, ...(tc.extraAcceptedSpecs ?? [])]) {
      assert.equal(
        nodeRes[okSpec].ok,
        true,
        'Node 24 MUST accept ' + okSpec + ' for ' + tc.label + ': ' + JSON.stringify(nodeRes[okSpec]),
      )
      assert.equal(nodeRes[okSpec].source, tc.expectedSource, tc.label)
    }

    assertAcceptedByBothVerifiers(
      t,
      { pkgOverrides: { exports: tc.exportsField }, extraEntries: tc.extraEntries },
      tc.label,
    )
  }

  // Negative controls for #9
  const rejectedCases = [
    {
      label: '(R17 #9 negative) "./api/*-100%.mjs" with ZERO files under api/',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './api/*-100%.mjs' } },
      extraEntries: [],
      specifiers: ['probe-pkg/n/report.mjs?1'],
    },
    {
      label: '(R17 #9 negative) "./api/*-100%.mjs" with ONLY unloadable api/notes.md',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './api/*-100%.mjs' } },
      extraEntries: [{ name: 'package/api/notes.md', content: '# md\n' }],
      specifiers: ['probe-pkg/n/notes.md?1'],
    },
    {
      label: '(R17 #9 negative) malformed % BEFORE first * ("./api/%ZZ/*.mjs")',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './api/%ZZ/*.mjs' } },
      extraEntries: [{ name: 'package/api/report.mjs', content: 'export const source = "no"\n' }],
      specifiers: ['probe-pkg/n/report.mjs?1'],
    },
    {
      label: '(R17 #9 negative) incomplete UTF-8 %c3 BEFORE first * ("./api/%c3/*.mjs")',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './api/%c3/*.mjs' } },
      extraEntries: [{ name: 'package/api/report.mjs', content: 'export const source = "no"\n' }],
      specifiers: ['probe-pkg/n/report.mjs?1'],
    },
    {
      label: '(R17 #9 negative) %2f BEFORE first * ("./api/%2f/*.mjs")',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './api/%2f/*.mjs' } },
      extraEntries: [{ name: 'package/api/report.mjs', content: 'export const source = "no"\n' }],
      specifiers: ['probe-pkg/n/report.mjs?1'],
    },
    {
      label: '(R17 #9 negative) invalid %2e%2e segment after * ("./api/*/%2e%2e/x.mjs")',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './api/*/%2e%2e/x.mjs' } },
      extraEntries: [{ name: 'package/api/report.mjs', content: 'export const source = "no"\n' }],
      specifiers: ['probe-pkg/n/report.mjs?1'],
    },
    {
      label: '(R17 #9 negative) invalid %6eode_modules segment after * ("./api/*/%6eode_modules/x.mjs")',
      pkgOverrides: { exports: { '.': './index.mjs', './n/*': './api/*/%6eode_modules/x.mjs' } },
      extraEntries: [{ name: 'package/api/report.mjs', content: 'export const source = "no"\n' }],
      specifiers: ['probe-pkg/n/report.mjs?1'],
    },
    {
      label: '(R17 #9 negative) non-pattern literal target "./api/report-100%.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './n': './api/report-100%.mjs' } },
      extraEntries: [{ name: 'package/api/report-100%.mjs', content: 'export const source = "no"\n' }],
      specifiers: ['probe-pkg/n'],
    },
    {
      label: '(R17 #9 negative) non-pattern literal asterisk "./api/*-100%.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './n': './api/*-100%.mjs' } },
      extraEntries: [{ name: 'package/api/*-100%.mjs', content: 'export const source = "no"\n' }],
      specifiers: ['probe-pkg/n'],
    },
    {
      label: '(R17 #9 negative) "./api/*-100%.mjs" with ALL Mode 2 spellings (including tab/LF/CR) blocked',
      pkgOverrides: {
        exports: {
          '.': './index.mjs',
          './n/*': './api/*-100%.mjs',
          './n/r*': null,
          './n/%*': null,
          './n/\t*': null,
          './n/\n*': null,
          './n/\r*': null,
        },
      },
      extraEntries: [{ name: 'package/api/report.mjs', content: 'export const source = "blocked"\n' }],
      specifiers: ['probe-pkg/n/report', 'probe-pkg/n/report.mjs?1', 'probe-pkg/n/%72eport.mjs?1', 'probe-pkg/n/\treport.mjs?1'],
    },
    {
      label: '(R17 #9 negative) JSON subpath "./data/*.json": "./api/*-100%.mjs" with only .mjs file',
      pkgOverrides: { exports: { '.': './index.mjs', './data/*.json': './api/*-100%.mjs' } },
      extraEntries: [{ name: 'package/api/report.mjs', content: 'export const source = "not-json"\n' }],
      specifiers: ['probe-pkg/data/report.mjs?1.json'],
      withJson: true,
    },
  ]

  for (const tc of rejectedCases) {
    const nodeRes = probeRealNode24(t, tc.pkgOverrides.exports, tc.specifiers, {
      extraEntries: tc.extraEntries,
      withJson: Boolean(tc.withJson),
    })
    for (const s of tc.specifiers) {
      assert.equal(nodeRes[s].ok, false, 'Node 24 MUST reject ' + s + ' for ' + tc.label)
    }
    assertRejectedByBothVerifiers(t, { pkgOverrides: tc.pkgOverrides, extraEntries: tc.extraEntries }, tc.label)
  }
})

// ---------------------------------------------------------------------------
// [5] End-to-end real `pack-line.mjs` CLI (`--slots 0` & `--check`) combining
//     ALL FOUR Pi R17 #6, #7, #8, and #9 patterns, cross-checked against real
//     Node 24.22.2 import() on the extracted published tarball.
// ---------------------------------------------------------------------------
test('Pi R17 #6/#7/#8/#9: real pack-line.mjs CLI (--slots 0 & --check) packs combined patterns and loads on Node 24.22.2', t => {
  const d257 = '#'.repeat(128) + '/' + '#'.repeat(128)
  const c257 = d257.replaceAll('#', '%23').slice(1)

  const { pkgRoot } = makeSandboxPackage(t, {
    pkgOverrides: {
      exports: {
        '.': './index.mjs',
        './long/*': './api/%*/%*.mjs',
        ['./long/' + c257 + '/*']: null,
        './mid/*': './api/%*/*.mjs',
        './mid/6a*': null,
        './mid/6A%*': null,
        './mid/6AA/*': null,
        './split/*': './api/%*6*.mjs',
        './split/76*': null,
        './pctq/*': './api/*-100%.mjs',
        './package.json': './package.json',
      },
      files: [...manifest.files, 'api'],
    },
    extraFiles: [
      { relPath: `api/${d257}/${d257}.mjs`, content: 'export const source = "cli-r17-6"\n' },
      { relPath: 'api/jA/6AA.mjs', content: 'export const source = "cli-r17-7"\n' },
      { relPath: 'api/v7.mjs', content: 'export const source = "cli-r17-8"\n' },
      { relPath: 'api/report.mjs', content: 'export const source = "cli-r17-9"\n' },
    ],
  })
  fs.writeFileSync(
    path.join(pkgRoot, 'index.mjs'),
    'export const source = "cli-index"\nexport default function ext() {}\n',
  )

  const outDir = makeTempDir(t, 'pi-r17-cli-out-')
  const packProc = runPackCli(pkgRoot, ['--slots', '0', '--out', outDir])
  assert.equal(packProc.status, 0, 'pack CLI must succeed:\n' + packProc.stdout + '\n' + packProc.stderr)

  const checkProc = runPackCli(pkgRoot, ['--slots', '0', '--check', '--out', outDir])
  assert.equal(checkProc.status, 0, 'pack --check CLI must succeed:\n' + checkProc.stdout + '\n' + checkProc.stderr)

  const snap = readPublishedPack(outDir, { verify: true })
  assert.equal(snap.verified, true)
  const tarName = 'pi-unitflow-' + manifest.version + '0.tgz'
  const nodeResults = probeExtractedTarballWithNode24(t, snap.archives[tarName].path, [
    'probe-pkg',
    `probe-pkg/long/${c257}`,
    'probe-pkg/mid/6aA',
    'probe-pkg/mid/6A%41',
    'probe-pkg/mid/6AA',
    'probe-pkg/split/76',
    'probe-pkg/split/7',
    'probe-pkg/pctq/report',
    'probe-pkg/pctq/report.mjs?1',
  ])
  assert.equal(nodeResults['probe-pkg'].ok, true)
  assert.equal(nodeResults['probe-pkg'].source, 'cli-index')
  assert.equal(nodeResults[`probe-pkg/long/${c257}`].ok, true)
  assert.equal(nodeResults[`probe-pkg/long/${c257}`].source, 'cli-r17-6')
  assert.equal(nodeResults['probe-pkg/mid/6aA'].ok, false)
  assert.equal(nodeResults['probe-pkg/mid/6A%41'].ok, false)
  assert.equal(nodeResults['probe-pkg/mid/6AA'].ok, true)
  assert.equal(nodeResults['probe-pkg/mid/6AA'].source, 'cli-r17-7')
  assert.equal(nodeResults['probe-pkg/split/76'].ok, false)
  assert.equal(nodeResults['probe-pkg/split/7'].ok, true)
  assert.equal(nodeResults['probe-pkg/split/7'].source, 'cli-r17-8')
  assert.equal(nodeResults['probe-pkg/pctq/report'].ok, false)
  assert.equal(nodeResults['probe-pkg/pctq/report.mjs?1'].ok, true)
  assert.equal(nodeResults['probe-pkg/pctq/report.mjs?1'].source, 'cli-r17-9')
})
