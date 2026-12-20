// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { gzipSync } from 'node:zlib'
import manifest from '../package.json' with { type: 'json' }
import lines from '../compat/lines.json' with { type: 'json' }
import {
  publishPackArtifacts,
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


const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')

function makeTempDir(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
  t.after(() => __ufWinSafeRm(dir))
  return dir
}

function listWalEntries(dir) {
  return fs.readdirSync(dir).filter(name =>
    name === '.pack-tx.json' ||
    name.startsWith('.pack-tx.json.staging.') ||
    name.startsWith('.pack-tx.epoch.heal.') ||
    name.startsWith('.pack-stage-') ||
    name.startsWith('.pack-staging-') ||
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
  const tail = ' ' + key + '=' + value + '\n'
  const tailBytes = Buffer.byteLength(tail, 'utf8')
  let total = tailBytes + 1
  while (Buffer.byteLength(String(total), 'ascii') + tailBytes !== total) {
    total = Buffer.byteLength(String(total), 'ascii') + tailBytes
  }
  return Buffer.from(String(total) + tail, 'utf8')
}

function makeTarFromEntries(entries) {
  const chunks = []
  for (const entry of entries) {
    if (entry.paxPath) {
      const paxBody = makePaxRecord('path', entry.paxPath)
      chunks.push(tarHeader('PaxHeaders.0/entry', paxBody.length, { typeflag: 'x' }))
      chunks.push(paxBody)
      const paxPad = (512 - (paxBody.length % 512)) % 512
      if (paxPad > 0) chunks.push(Buffer.alloc(paxPad, 0))
    }
    if (entry.gnuLongName) {
      const longBody = Buffer.from(entry.gnuLongName + '\0', 'utf8')
      chunks.push(tarHeader('././@LongLink', longBody.length, { typeflag: 'L' }))
      chunks.push(longBody)
      const longPad = (512 - (longBody.length % 512)) % 512
      if (longPad > 0) chunks.push(Buffer.alloc(longPad, 0))
    }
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

function makeArchive({
  slot = 0,
  packageVersion = '1.0.0.line.' + slot,
  pkgOverrides = {},
  embeddedCompat = null,
  prependEntries = [],
  extraEntries = [],
  omitPaths = [],
} = {}) {
  const pkg = makeBasePkg(slot, packageVersion, pkgOverrides)
  const compat = embeddedCompat ?? fullReceiptForSlot(slot, packageVersion)
  const entries = [
    ...prependEntries,
    { name: 'package/package.json', content: JSON.stringify(pkg, null, 2) + '\n' },
    { name: 'package/PI-COMPATIBILITY.json', content: JSON.stringify(compat, null, 2) + '\n' },
    { name: 'package/index.mjs', content: 'export const source = "index"\nexport default function ext() {}\n' },
    { name: 'package/adapter/pi-host.mjs', content: 'export const source = "host"\nexport const host = true\n' },
    { name: 'package/README.md', content: '# pi-unitflow\n' },
    { name: 'package/LICENSE', content: 'GPL-3.0-only\n' },
    ...extraEntries,
  ].filter(entry => !omitPaths.includes(entry.name))
  return gzipSync(makeTarFromEntries(entries))
}

function assertRejectedEverywhere(t, archiveBytes, outerReceipt, label, { expectedField = 'archive', expectedEntry } = {}) {
  const tarName = 'pi-unitflow-' + (outerReceipt.packageVersion ?? '1.0.0.line.0') + '.tgz'
  const digest = sha256(archiveBytes)
  const matches = err =>
    err?.code === 'PACK_INTEGRITY_MISMATCH' &&
    (!expectedField || err?.field === expectedField) &&
    (!expectedEntry || err?.entry === expectedEntry)

  // 1) Verified read on published pack directory
  const outRead = makeTempDir(t, 'pi-r11-read-')
  fs.writeFileSync(path.join(outRead, tarName), archiveBytes)
  fs.writeFileSync(path.join(outRead, 'PI-COMPATIBILITY.json'), JSON.stringify([outerReceipt], null, 2) + '\n')
  fs.writeFileSync(path.join(outRead, 'SHA256SUMS.json'), JSON.stringify({ [tarName]: digest }, null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outRead, { verify: true }),
    matches,
    'readPublishedPack({ verify: true }) must reject ' + label,
  )

  // 2) Staged publication via publishPackArtifacts()
  const outPub = makeTempDir(t, 'pi-r11-pub-')
  const stagePub = makeTempDir(t, 'pi-r11-stage-')
  fs.writeFileSync(path.join(stagePub, tarName), archiveBytes)
  assert.throws(
    () => publishPackArtifacts(outPub, stagePub, { [tarName]: digest }, [outerReceipt]),
    matches,
    'publishPackArtifacts() must reject ' + label,
  )
  assert.equal(fs.existsSync(path.join(outPub, tarName)), false, 'rejected archive must not be published: ' + label)
  assert.deepEqual(listWalEntries(outPub), [], 'WAL must stay clean on rejected archive: ' + label)
}

function assertRejectedAsRetainedDuringPartialRepack(t, badSlot0Archive, label) {
  const full0 = fullReceiptForSlot(0)
  const full1 = fullReceiptForSlot(1)
  const validArchive1 = makeArchive({ slot: 1 })
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const outRetained = makeTempDir(t, 'pi-r11-retained-')
  const stage1 = makeTempDir(t, 'pi-r11-stage1-')
  fs.writeFileSync(path.join(outRetained, tar0), badSlot0Archive)
  fs.writeFileSync(path.join(outRetained, 'PI-COMPATIBILITY.json'), JSON.stringify([full0], null, 2) + '\n')
  fs.writeFileSync(path.join(outRetained, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: sha256(badSlot0Archive) }, null, 2) + '\n')
  fs.writeFileSync(path.join(stage1, tar1), validArchive1)
  assert.throws(
    () => publishPackArtifacts(outRetained, stage1, { [tar1]: sha256(validArchive1) }, [full1]),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === 'archive',
    'partial repack must reject retained slot 0 archive: ' + label,
  )
  assert.equal(fs.existsSync(path.join(outRetained, tar1)), false)
  assert.deepEqual(listWalEntries(outRetained), [])
}

function assertAcceptedEverywhere(t, archiveBytes, outerReceipt, label) {
  const tarName = 'pi-unitflow-' + outerReceipt.packageVersion + '.tgz'
  const digest = sha256(archiveBytes)
  const out = makeTempDir(t, 'pi-r11-ok-')
  const stage = makeTempDir(t, 'pi-r11-ok-stage-')
  fs.writeFileSync(path.join(stage, tarName), archiveBytes)
  publishPackArtifacts(out, stage, { [tarName]: digest }, [outerReceipt])
  const snap = readPublishedPack(out, { verify: true })
  assert.equal(snap.verified, true, 'readPublishedPack({ verify: true }) must accept ' + label)
  assert.equal(snap.sums[tarName], digest, 'verified digest mismatch for ' + label)
  return snap
}

function probeRealNodeExports(t, exportsField, { specifier = 'probe-pkg', extraFiles = [], withJson = false } = {}) {
  const dir = makeTempDir(t, 'pi-r11-node-probe-')
  const pkgDir = path.join(dir, 'node_modules', 'probe-pkg')
  fs.mkdirSync(path.join(pkgDir, 'adapter'), { recursive: true })
  fs.writeFileSync(
    path.join(pkgDir, 'package.json'),
    JSON.stringify({ name: 'probe-pkg', version: '1.0.0', type: 'module', exports: exportsField }, null, 2),
  )
  fs.writeFileSync(path.join(pkgDir, 'PI-COMPATIBILITY.json'), JSON.stringify({ source: 'compat' }, null, 2))
  fs.writeFileSync(path.join(pkgDir, 'index.mjs'), 'export const source = "index"\n')
  fs.writeFileSync(path.join(pkgDir, 'adapter', 'pi-host.mjs'), 'export const source = "host"\n')
  fs.writeFileSync(path.join(pkgDir, 'README.md'), '# pi-unitflow\n')
  fs.writeFileSync(path.join(pkgDir, 'LICENSE'), 'GPL-3.0-only\n')
  for (const extra of extraFiles) {
    const rel = extra.name.replace(/^package\//, '')
    const full = path.join(pkgDir, rel)
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, extra.content)
  }
  const importOpts = withJson ? ', { with: { type: "json" } }' : ''
  const entryPath = path.join(dir, 'entry.mjs')
  fs.writeFileSync(
    entryPath,
    `try {\n` +
    `  const mod = await import(${JSON.stringify(specifier)}${importOpts})\n` +
    `  const source = mod.source ?? mod.default?.source ?? mod.default?.name ?? null\n` +
    `  process.stdout.write(JSON.stringify({ ok: true, source }))\n` +
    `} catch (err) {\n` +
    `  process.stdout.write(JSON.stringify({ ok: false, name: err?.name ?? null, code: err?.code ?? null, message: String(err?.message ?? err) }))\n` +
    `}\n`,
  )
  const proc = spawnSync(process.execPath, [entryPath], { encoding: 'utf8' })
  assert.equal(proc.status, 0, 'real Node probe runner failed:\n' + (proc.stderr || proc.stdout))
  return JSON.parse(proc.stdout.trim())
}

// ---------------------------------------------------------------------------
// [1] Pi R11 #12 (P2): Pack verifier MUST URL-percent-decode `exports` string
// targets (matching Node 24 ESM PACKAGE_TARGET_RESOLVE) before validating
// decoded segments and matching against archive `regularFiles`:
//   - `./%69ndex.mjs` resolves to `package/index.mjs` (ACCEPTED)
//   - `./some%20name.mjs` resolves to `package/some name.mjs` (ACCEPTED when
//     `package/some name.mjs` exists; REJECTED when only literal
//     `package/some%20name.mjs` exists!)
//   - `%2f`/`%5c` rejected BEFORE decoding; invalid percent sequences,
//     encoded `.`/`..`/`node_modules`, control chars, `?`/`#`, trailing space
//     ALL rejected.
//   Cross-checked directly against real bundled Node 24 `import()`.
// ---------------------------------------------------------------------------
test('Pi R11 #12: percent-decodes exports targets to match real Node 24 ESM resolution and rejects literal-%20 mismatch or unsafe encodings', { skip: process.platform === 'win32' ? 'Live Node 24 disk probe creates filenames containing NTFS-illegal * or ? characters' : false }, t => {
  const full0 = fullReceiptForSlot(0)

  const acceptedCases = [
    {
      label: '(12 exact repro) exports["."] = "./%69ndex.mjs" resolving to package/index.mjs',
      exportsField: { '.': './%69ndex.mjs' },
      expectedSource: 'index',
    },
    {
      label: '(12 exact repro) exports["."] = "./some%20name.mjs" with package/some name.mjs',
      exportsField: { '.': './some%20name.mjs' },
      extraEntries: [{ name: 'package/some name.mjs', content: 'export const source = "spaced"\n' }],
      expectedSource: 'spaced',
    },
    {
      label: 'subpath exports["./spaced"] = "./some%20name.mjs" with package/some name.mjs',
      exportsField: { '.': './index.mjs', './spaced': './some%20name.mjs' },
      specifier: 'probe-pkg/spaced',
      extraEntries: [{ name: 'package/some name.mjs', content: 'export const source = "spaced-sub"\n' }],
      expectedSource: 'spaced-sub',
    },
    {
      label: 'double-encoded exports["."] = "./some%2520name.mjs" resolves to literal package/some%20name.mjs',
      exportsField: { '.': './some%2520name.mjs' },
      extraEntries: [{ name: 'package/some%20name.mjs', content: 'export const source = "literal-pct20"\n' }],
      expectedSource: 'literal-pct20',
    },
    {
      label: 'percent-encoded extension exports["."] = "./index.%6djs" resolves to package/index.mjs',
      exportsField: { '.': './index.%6djs' },
      expectedSource: 'index',
    },
    {
      label: 'percent-encoded UTF-8 filename exports["."] = "./caf%C3%A9.mjs" resolves to package/café.mjs',
      exportsField: { '.': './caf%C3%A9.mjs' },
      extraEntries: [{ name: 'package/caf\u00e9.mjs', content: 'export const source = "cafe"\n' }],
      expectedSource: 'cafe',
    },
    {
      label: 'percent-encoded literal asterisk exports["."] = "./%2a.mjs" resolves to package/*.mjs (not wildcard)',
      exportsField: { '.': './%2a.mjs' },
      extraEntries: [{ name: 'package/*.mjs', content: 'export const source = "star"\n' }],
      expectedSource: 'star',
    },
    {
      label: 'wildcard pattern with percent-encoded prefix "./dist/%61*.mjs" resolves package/dist/ab.mjs',
      exportsField: { '.': './index.mjs', './dist/*': './dist/%61*.mjs' },
      specifier: 'probe-pkg/dist/b',
      extraEntries: [{ name: 'package/dist/ab.mjs', content: 'export const source = "pat-a"\n' }],
      expectedSource: 'pat-a',
    },
  ]

  for (const tc of acceptedCases) {
    const nodeRes = probeRealNodeExports(t, tc.exportsField, {
      specifier: tc.specifier ?? 'probe-pkg',
      extraFiles: tc.extraEntries ?? [],
    })
    assert.equal(nodeRes.ok, true, 'real Node 24 MUST accept ' + tc.label + ': ' + JSON.stringify(nodeRes))
    assert.equal(nodeRes.source, tc.expectedSource, 'unexpected real Node 24 module for ' + tc.label)

    const archive = makeArchive({
      slot: 0,
      pkgOverrides: { exports: tc.exportsField },
      extraEntries: tc.extraEntries ?? [],
    })
    assertAcceptedEverywhere(t, archive, full0, tc.label)
  }

  const rejectedCases = [
    {
      label: '(12 exact repro) exports["."] = "./some%20name.mjs" with ONLY literal package/some%20name.mjs',
      exportsField: { '.': './some%20name.mjs' },
      extraEntries: [{ name: 'package/some%20name.mjs', content: 'export const source = "wrong-literal"\n' }],
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
      expectedEntry: 'package/some name.mjs',
    },
    {
      label: 'subpath exports["./spaced"] = "./some%20name.mjs" with ONLY literal package/some%20name.mjs',
      exportsField: { '.': './index.mjs', './spaced': './some%20name.mjs' },
      specifier: 'probe-pkg/spaced',
      extraEntries: [{ name: 'package/some%20name.mjs', content: 'export const source = "wrong-literal"\n' }],
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
      expectedEntry: 'package/some name.mjs',
    },
    {
      label: 'encoded lowercase slash %2f in exports target',
      exportsField: { '.': './a%2fb.mjs' },
      extraEntries: [{ name: 'package/a/b.mjs', content: 'export const source = "slash"\n' }],
      expectedNodeCode: 'ERR_INVALID_MODULE_SPECIFIER',
    },
    {
      label: 'encoded uppercase slash %2F in exports target',
      exportsField: { '.': './a%2Fb.mjs' },
      extraEntries: [{ name: 'package/a/b.mjs', content: 'export const source = "slash"\n' }],
      expectedNodeCode: 'ERR_INVALID_MODULE_SPECIFIER',
    },
    {
      label: 'encoded lowercase backslash %5c in exports target',
      exportsField: { '.': './a%5cb.mjs' },
      expectedNodeCode: 'ERR_INVALID_MODULE_SPECIFIER',
    },
    {
      label: 'encoded uppercase backslash %5C in exports target',
      exportsField: { '.': './a%5Cb.mjs' },
      expectedNodeCode: 'ERR_INVALID_MODULE_SPECIFIER',
    },
    {
      label: 'malformed percent sequence %ZZ',
      exportsField: { '.': './a%ZZb.mjs' },
      extraEntries: [{ name: 'package/a%ZZb.mjs', content: 'export const source = "bad"\n' }],
      expectedNodeName: 'URIError',
    },
    {
      label: 'truncated percent sequence %2',
      exportsField: { '.': './a%2' },
      extraEntries: [{ name: 'package/a%2', content: 'export const source = "bad"\n' }],
      expectedNodeName: 'URIError',
    },
    {
      label: 'raw unescaped % in target ./100%.mjs',
      exportsField: { '.': './100%.mjs' },
      extraEntries: [{ name: 'package/100%.mjs', content: 'export const source = "bad"\n' }],
      expectedNodeName: 'URIError',
    },
    {
      label: 'overlong UTF-8 percent sequence %c0%af',
      exportsField: { '.': './a%c0%afb.mjs' },
      expectedNodeName: 'URIError',
    },
    {
      label: 'malformed percent inside wildcard pattern ./dist/%ZZ*.mjs',
      exportsField: { '.': './index.mjs', './dist/*': './dist/%ZZ*.mjs' },
      specifier: 'probe-pkg/dist/a',
      expectedNodeName: 'URIError',
    },
    {
      label: 'wildcard splitting percent escape ./dist/%2*0.mjs',
      exportsField: { '.': './index.mjs', './dist/*': './dist/%2*0.mjs' },
      skipNodeProbe: true,
    },
    {
      label: 'encoded dot segment ./%2e/index.mjs',
      exportsField: { '.': './%2e/index.mjs' },
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'encoded parent traversal ./sub/%2E%2E/index.mjs',
      exportsField: { '.': './sub/%2E%2E/index.mjs' },
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'encoded lowercase node_modules segment ./%6eode_modules/x.mjs',
      exportsField: { '.': './%6eode_modules/x.mjs' },
      extraEntries: [{ name: 'package/node_modules/x.mjs', content: 'export const source = "nm"\n' }],
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'encoded uppercase NODE_MODULES segment ./%4eODE_MODULES/x.mjs',
      exportsField: { '.': './%4eODE_MODULES/x.mjs' },
      extraEntries: [{ name: 'package/NODE_MODULES/x.mjs', content: 'export const source = "nm"\n' }],
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'wildcard pattern with encoded parent traversal ./dist/%2e%2e*/x.mjs',
      exportsField: { '.': './index.mjs', './dist/*': './dist/%2e%2e*/x.mjs' },
      skipNodeProbe: true,
    },
    {
      label: 'percent-encoded NUL byte ./a%00b.mjs',
      exportsField: { '.': './a%00b.mjs' },
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
    },
    {
      label: 'percent-encoded control char LF ./a%0ab.mjs',
      exportsField: { '.': './a%0ab.mjs' },
      skipNodeProbe: true,
    },
    {
      label: 'percent-encoded control char DEL ./a%7fb.mjs',
      exportsField: { '.': './a%7fb.mjs' },
      skipNodeProbe: true,
    },
    {
      label: 'raw control char tab ./in\\tdex.mjs',
      exportsField: { '.': './in\tdex.mjs' },
      skipNodeProbe: true,
    },
    {
      label: 'raw query string smuggling ./README.md?x=.mjs',
      exportsField: { '.': './README.md?x=.mjs' },
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'raw hash fragment smuggling ./README.md#x=.mjs',
      exportsField: { '.': './README.md#x=.mjs' },
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'raw trailing space trimmed by WHATWG URL ./missing.mjs  when only literal package/missing.mjs  exists',
      exportsField: { '.': './missing.mjs ' },
      extraEntries: [{ name: 'package/missing.mjs ', content: 'export const source = "sp"\n' }],
      expectedNodeCode: 'ERR_MODULE_NOT_FOUND',
      expectedEntry: 'package/missing.mjs',
    },
  ]

  for (const tc of rejectedCases) {
    if (!tc.skipNodeProbe) {
      const nodeRes = probeRealNodeExports(t, tc.exportsField, {
        specifier: tc.specifier ?? 'probe-pkg',
        extraFiles: tc.extraEntries ?? [],
      })
      assert.equal(nodeRes.ok, false, 'real Node 24 MUST reject ' + tc.label)
      if (tc.expectedNodeCode) {
        assert.equal(nodeRes.code, tc.expectedNodeCode, 'unexpected Node 24 code for ' + tc.label + ': ' + JSON.stringify(nodeRes))
      }
      if (tc.expectedNodeName) {
        assert.equal(nodeRes.name, tc.expectedNodeName, 'unexpected Node 24 error name for ' + tc.label + ': ' + JSON.stringify(nodeRes))
      }
    }

    const archive = makeArchive({
      slot: 0,
      pkgOverrides: { exports: tc.exportsField },
      extraEntries: tc.extraEntries ?? [],
    })
    assertRejectedEverywhere(t, archive, full0, tc.label, {
      expectedField: 'archive',
      expectedEntry: tc.expectedEntry,
    })
  }

  // Retained slot 0 archive with literal-%20 mismatch must fail closed during partial repack of slot 1!
  const retainedBad12 = makeArchive({
    slot: 0,
    pkgOverrides: { exports: { '.': './some%20name.mjs' } },
    extraEntries: [{ name: 'package/some%20name.mjs', content: 'export const source = "wrong"\n' }],
  })
  assertRejectedAsRetainedDuringPartialRepack(t, retainedBad12, 'Pi R11 #12 literal %20 mismatch')
})

// ---------------------------------------------------------------------------
// [2] Pi R11 #13 (P2): Pack verifier MUST reject unloadable root exports
// (`./README.md`, `.txt`, `.json`, `.bpf`, `.cs`, `.py`, `.ts`, `.MJS`,
// extensionless `./LICENSE`, etc.), unloadable `main`/`module`/`pi.extensions`,
// AND unloadable subpath/pattern exports.
// Cross-checked directly against real bundled Node 24 `import()`.
// ---------------------------------------------------------------------------
test('Pi R11 #13: rejects unloadable root/subpath/pattern exports and unloadable main/module/pi.extensions, matching real Node 24 import()', t => {
  const full0 = fullReceiptForSlot(0)

  const rejectedExportCases = [
    {
      label: '(13 exact repro) exports["."] = "./README.md"',
      exportsField: { '.': './README.md' },
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
      expectedEntry: 'package/README.md',
    },
    {
      label: 'shorthand string exports = "./README.md"',
      exportsField: './README.md',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
      expectedEntry: 'package/README.md',
    },
    {
      label: 'conditional root exports["."] = { import: "./README.md", default: "./index.mjs" }',
      exportsField: { '.': { import: './README.md', default: './index.mjs' } },
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
      expectedEntry: 'package/README.md',
    },
    {
      label: 'active module-sync root condition resolving to "./README.md"',
      exportsField: { '.': { 'module-sync': './README.md', default: './index.mjs' } },
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
      expectedEntry: 'package/README.md',
    },
    {
      label: 'fallback array root exports["."] = ["./README.md", "./index.mjs"]',
      exportsField: { '.': ['./README.md', './index.mjs'] },
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
      expectedEntry: 'package/README.md',
    },
    {
      label: 'percent-encoded unloadable root exports["."] = "./README.%6dd"',
      exportsField: { '.': './README.%6dd' },
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
      expectedEntry: 'package/README.md',
    },
    {
      label: 'root JSON export exports["."] = "./package.json"',
      exportsField: { '.': './package.json' },
      expectedNodeCode: 'ERR_IMPORT_ATTRIBUTE_MISSING',
      expectedEntry: 'package/package.json',
    },
    {
      label: 'root uppercase .MJS export "./index.MJS"',
      exportsField: { '.': './index.MJS' },
      extraEntries: [{ name: 'package/index.MJS', content: 'export const source = "upper"\n' }],
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'root uppercase .JS export "./index.JS"',
      exportsField: { '.': './index.JS' },
      extraEntries: [{ name: 'package/index.JS', content: 'export const source = "upper"\n' }],
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'root uppercase .CJS export "./index.CJS"',
      exportsField: { '.': './index.CJS' },
      extraEntries: [{ name: 'package/index.CJS', content: 'module.exports = {}\n' }],
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'root .txt export "./notes.txt"',
      exportsField: { '.': './notes.txt' },
      extraEntries: [{ name: 'package/notes.txt', content: 'plain text\n' }],
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'root .bpf export "./probe.bpf"',
      exportsField: { '.': './probe.bpf' },
      extraEntries: [{ name: 'package/probe.bpf', content: 'bpf\n' }],
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'root .cs export "./WindowsLauncher.cs"',
      exportsField: { '.': './WindowsLauncher.cs' },
      extraEntries: [{ name: 'package/WindowsLauncher.cs', content: 'class X {}\n' }],
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'root .py export "./helper.py"',
      exportsField: { '.': './helper.py' },
      extraEntries: [{ name: 'package/helper.py', content: 'print(1)\n' }],
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'root .ts export "./index.ts" (unsupported inside node_modules in Node 24)',
      exportsField: { '.': './index.ts' },
      extraEntries: [{ name: 'package/index.ts', content: 'export const x: number = 1\n' }],
      expectedNodeCode: 'ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING',
    },
    {
      label: 'root extensionless file exports["."] = "./LICENSE"',
      exportsField: { '.': './LICENSE' },
      skipNodeProbe: true, // fails with SyntaxError (not JS) when loaded; verifier forbids extensionless root
    },
    {
      label: 'non-JSON subpath "./readme" -> "./README.md"',
      exportsField: { '.': './index.mjs', './readme': './README.md' },
      specifier: 'probe-pkg/readme',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'non-JSON subpath "./notes" -> "./notes.txt"',
      exportsField: { '.': './index.mjs', './notes': './notes.txt' },
      specifier: 'probe-pkg/notes',
      extraEntries: [{ name: 'package/notes.txt', content: 'notes\n' }],
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'non-JSON subpath "./license" -> extensionless "./LICENSE"',
      exportsField: { '.': './index.mjs', './license': './LICENSE' },
      skipNodeProbe: true,
    },
    {
      label: 'non-JSON subpath "./data" -> uppercase "./data.JSON"',
      exportsField: { '.': './index.mjs', './data': './data.JSON' },
      specifier: 'probe-pkg/data',
      withJson: true,
      extraEntries: [{ name: 'package/data.JSON', content: '{"a":1}\n' }],
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'JSON subpath "./package.json" -> "./README.md"',
      exportsField: { '.': './index.mjs', './package.json': './README.md' },
      specifier: 'probe-pkg/package.json',
      withJson: true,
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'JSON subpath "./package.json" -> "./index.mjs"',
      exportsField: { '.': './index.mjs', './package.json': './index.mjs' },
      specifier: 'probe-pkg/package.json',
      withJson: true,
      expectedNodeCode: 'ERR_IMPORT_ATTRIBUTE_TYPE_INCOMPATIBLE',
    },
    {
      label: 'wildcard pattern subpath "./docs/*" -> "./docs/*.md"',
      exportsField: { '.': './index.mjs', './docs/*': './docs/*.md' },
      specifier: 'probe-pkg/docs/guide',
      extraEntries: [{ name: 'package/docs/guide.md', content: '# guide\n' }],
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'wildcard pattern subpath with percent-encoded unloadable extension "./docs/*.%6dd"',
      exportsField: { '.': './index.mjs', './docs/*': './docs/*.%6dd' },
      specifier: 'probe-pkg/docs/guide',
      extraEntries: [{ name: 'package/docs/guide.md', content: '# guide\n' }],
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'wildcard subpath key with concrete unloadable target {"./aliases/*": "./README.md"}',
      exportsField: { '.': './index.mjs', './aliases/*': './README.md' },
      specifier: 'probe-pkg/aliases/any',
      expectedNodeCode: 'ERR_UNKNOWN_FILE_EXTENSION',
    },
    {
      label: 'JSON pattern subpath stripping .json {"./docs/*.json": "./docs/*"}',
      exportsField: { '.': './index.mjs', './docs/*.json': './docs/*' },
      skipNodeProbe: true,
    },
  ]

  for (const tc of rejectedExportCases) {
    if (!tc.skipNodeProbe) {
      const nodeRes = probeRealNodeExports(t, tc.exportsField, {
        specifier: tc.specifier ?? 'probe-pkg',
        extraFiles: tc.extraEntries ?? [],
        withJson: Boolean(tc.withJson),
      })
      assert.equal(nodeRes.ok, false, 'real Node 24 MUST reject ' + tc.label)
      if (tc.expectedNodeCode) {
        assert.equal(nodeRes.code, tc.expectedNodeCode, 'unexpected Node 24 code for ' + tc.label + ': ' + JSON.stringify(nodeRes))
      }
    }

    const archive = makeArchive({
      slot: 0,
      pkgOverrides: { exports: tc.exportsField },
      extraEntries: tc.extraEntries ?? [],
    })
    assertRejectedEverywhere(t, archive, full0, tc.label, {
      expectedField: 'archive',
      expectedEntry: tc.expectedEntry,
    })
  }

  // Unloadable extensions in main, module, and pi.extensions MUST also be rejected!
  const rejectedFieldCases = [
    { label: 'main: "./README.md"', pkgOverrides: { main: './README.md' } },
    { label: 'main: "./package.json"', pkgOverrides: { main: './package.json' } },
    { label: 'main: "./LICENSE" (extensionless)', pkgOverrides: { main: './LICENSE' } },
    {
      label: 'main: "./probe.bpf"',
      pkgOverrides: { main: './probe.bpf' },
      extraEntries: [{ name: 'package/probe.bpf', content: 'bpf\n' }],
    },
    {
      label: 'main: "./WindowsLauncher.cs"',
      pkgOverrides: { main: './WindowsLauncher.cs' },
      extraEntries: [{ name: 'package/WindowsLauncher.cs', content: 'class X {}\n' }],
    },
    {
      label: 'main: "./helper.py"',
      pkgOverrides: { main: './helper.py' },
      extraEntries: [{ name: 'package/helper.py', content: 'print(1)\n' }],
    },
    {
      label: 'main: "./index.MJS" (uppercase)',
      pkgOverrides: { main: './index.MJS' },
      extraEntries: [{ name: 'package/index.MJS', content: 'export default 1\n' }],
    },
    { label: 'module: "./README.md"', pkgOverrides: { module: './README.md' } },
    { label: 'module: "./package.json"', pkgOverrides: { module: './package.json' } },
    { label: 'module: "./LICENSE"', pkgOverrides: { module: './LICENSE' } },
    { label: 'pi.extensions string: "./README.md"', pkgOverrides: { pi: { extensions: './README.md' } } },
    { label: 'pi.extensions array with "./README.md"', pkgOverrides: { pi: { extensions: ['./index.mjs', './README.md'] } } },
    { label: 'pi.extensions array with "./package.json"', pkgOverrides: { pi: { extensions: ['./package.json'] } } },
    { label: 'pi.extensions array with "./LICENSE"', pkgOverrides: { pi: { extensions: ['./LICENSE'] } } },
  ]

  for (const tc of rejectedFieldCases) {
    const archive = makeArchive({
      slot: 0,
      pkgOverrides: tc.pkgOverrides,
      extraEntries: tc.extraEntries ?? [],
    })
    assertRejectedEverywhere(t, archive, full0, tc.label, { expectedField: 'archive' })
  }

  // Retained slot 0 archive with unloadable root "./README.md" fails closed during partial repack of slot 1!
  const retainedBad13 = makeArchive({ slot: 0, pkgOverrides: { exports: { '.': './README.md' } } })
  assertRejectedAsRetainedDuringPartialRepack(t, retainedBad13, 'Pi R11 #13 unloadable root ./README.md')

  // Positive controls: loadable JS extensions (.mjs, .js, .cjs), non-runtime `types` .d.ts branch,
  // explicit JSON subpaths, valid wildcard patterns, and extensionless `bin` CLI executable ALL pass!
  const acceptedExportCases = [
    {
      label: 'root .js export with type: module',
      exportsField: { '.': './index.js', './package.json': './package.json' },
      pkgOverrides: { main: './index.js', pi: { extensions: ['./index.js'] } },
      extraEntries: [{ name: 'package/index.js', content: 'export const source = "js-root"\n' }],
      expectedSource: 'js-root',
    },
    {
      label: 'root .cjs export',
      exportsField: { '.': './index.cjs', './package.json': './package.json' },
      pkgOverrides: { main: './index.cjs', pi: { extensions: ['./index.cjs'] } },
      extraEntries: [{ name: 'package/index.cjs', content: 'module.exports = { source: "cjs-root" }\n' }],
      expectedSource: 'cjs-root',
    },
    {
      label: 'conditional root with non-runtime types: ./index.d.ts and active import: ./index.mjs',
      exportsField: {
        '.': { types: './index.d.ts', import: './index.mjs', default: './index.mjs' },
        './package.json': './package.json',
        './compat': './PI-COMPATIBILITY.json',
        './dist/*': './dist/*.mjs',
        './raw/*': './raw/*',
      },
      pkgOverrides: { bin: { 'pi-uf': './bin/pi-uf' } },
      extraEntries: [
        { name: 'package/index.d.ts', content: 'export const source: string\n' },
        { name: 'package/bin/pi-uf', content: '#!/usr/bin/env node\n' },
        { name: 'package/dist/mod.mjs', content: 'export const source = "dist"\n' },
        { name: 'package/raw/item.mjs', content: 'export const source = "raw"\n' },
      ],
      expectedSource: 'index',
    },
    {
      label: 'non-JSON subpath "./compat" resolving to JSON "./PI-COMPATIBILITY.json"',
      exportsField: { '.': './index.mjs', './compat': './PI-COMPATIBILITY.json' },
      specifier: 'probe-pkg/compat',
      withJson: true,
      expectedSource: 'compat',
    },
    {
      label: 'explicit "./package.json" subpath resolving to "./package.json"',
      exportsField: { '.': './index.mjs', './package.json': './package.json' },
      specifier: 'probe-pkg/package.json',
      withJson: true,
      expectedSource: 'probe-pkg',
    },
  ]

  for (const tc of acceptedExportCases) {
    const nodeRes = probeRealNodeExports(t, tc.exportsField, {
      specifier: tc.specifier ?? 'probe-pkg',
      extraFiles: tc.extraEntries ?? [],
      withJson: Boolean(tc.withJson),
    })
    assert.equal(nodeRes.ok, true, 'real Node 24 MUST accept ' + tc.label + ': ' + JSON.stringify(nodeRes))
    assert.equal(nodeRes.source, tc.expectedSource, 'unexpected real Node 24 source for ' + tc.label)

    const archive = makeArchive({
      slot: 0,
      pkgOverrides: { ...(tc.pkgOverrides ?? {}), exports: tc.exportsField },
      extraEntries: tc.extraEntries ?? [],
    })
    assertAcceptedEverywhere(t, archive, full0, tc.label)
  }
})

// ---------------------------------------------------------------------------
// [3] Pi R11 #14 (P2): Pack verifier MUST detect npm/pacote `strip: 1` path
// collisions (exact, case/Unicode-folded, file-vs-ancestor-dir) across top-
// level roots AND reject any archive member outside `package/`!
// ---------------------------------------------------------------------------
test('Pi R11 #14: rejects strip:1 cross-root collisions and any tar archive member outside package/ root', t => {
  const full0 = fullReceiptForSlot(0)

  const rejectedTarCases = [
    {
      label: '(14 exact repro) package/docs/round11.txt BEFORE extras/docs/round11.txt',
      extraEntries: [
        { name: 'package/docs/round11.txt', content: 'legit\n' },
        { name: 'extras/docs/round11.txt', content: 'shadow overwrite under strip:1\n' },
      ],
    },
    {
      label: '(14 exact repro reverse order) extras/docs/round11.txt BEFORE package/docs/round11.txt',
      prependEntries: [
        { name: 'extras/docs/round11.txt', content: 'shadow before package/\n' },
      ],
      extraEntries: [
        { name: 'package/docs/round11.txt', content: 'legit\n' },
      ],
    },
    {
      label: 'strip:1 case-folded duplicate package/docs/round11.txt + extras/DOCS/ROUND11.TXT',
      extraEntries: [
        { name: 'package/docs/round11.txt', content: 'legit\n' },
        { name: 'extras/DOCS/ROUND11.TXT', content: 'case shadow under strip:1\n' },
      ],
    },
    {
      label: 'strip:1 Unicode NFC/NFD duplicate package/docs/Café.txt + extras/docs/Cafe\\u0301.txt',
      extraEntries: [
        { name: 'package/docs/Caf\u00e9.txt', content: 'nfc\n' },
        { name: 'extras/docs/Cafe\u0301.txt', content: 'nfd shadow under strip:1\n' },
      ],
    },
    {
      label: 'strip:1 file-vs-ancestor collision package/docs (file) + extras/docs/child.txt',
      extraEntries: [
        { name: 'package/docs', content: 'file at docs\n' },
        { name: 'extras/docs/child.txt', content: 'child under file after strip:1\n' },
      ],
    },
    {
      label: 'strip:1 ancestor-vs-file collision package/docs/child.txt + extras/docs (file)',
      extraEntries: [
        { name: 'package/docs/child.txt', content: 'child\n' },
        { name: 'extras/docs', content: 'file colliding with dir after strip:1\n' },
      ],
    },
    {
      label: 'strip:1 case-folded file-vs-ancestor collision package/docs (file) + extras/DOCS/child.txt',
      extraEntries: [
        { name: 'package/docs', content: 'file\n' },
        { name: 'extras/DOCS/child.txt', content: 'case-colliding child\n' },
      ],
    },
    {
      label: 'strip:1 directory-vs-file collision package/docs/ (dir) + extras/docs (file)',
      extraEntries: [
        { name: 'package/docs/', typeflag: '5', content: '' },
        { name: 'extras/docs', content: 'file colliding with dir\n' },
      ],
    },
    {
      label: 'non-colliding member outside package/ root: extras/unique.txt',
      extraEntries: [
        { name: 'extras/unique.txt', content: 'smuggled outside package/\n' },
      ],
    },
    {
      label: 'explicit directory outside package/ root: extras/',
      extraEntries: [
        { name: 'extras/', typeflag: '5', content: '' },
      ],
    },
    {
      label: 'prefix-spoofing sibling root package2/docs/round11.txt',
      extraEntries: [
        { name: 'package2/docs/round11.txt', content: 'prefix spoof\n' },
      ],
    },
    {
      label: 'single-component top-level file outside package/: stray.txt',
      extraEntries: [
        { name: 'stray.txt', content: 'top-level stray\n' },
      ],
    },
    {
      label: 'leading ./ path outside package/: ./extras/docs/round11.txt',
      extraEntries: [
        { name: 'package/docs/round11.txt', content: 'legit\n' },
        { name: './extras/docs/round11.txt', content: 'dot-slash shadow\n' },
      ],
    },
    {
      label: 'PAX extended header smuggling extras/docs/round11.txt colliding with package/docs/round11.txt',
      extraEntries: [
        { name: 'package/docs/round11.txt', content: 'legit\n' },
        { name: 'package/placeholder.txt', paxPath: 'extras/docs/round11.txt', content: 'pax shadow\n' },
      ],
    },
    {
      label: 'PAX extended header smuggling non-colliding extras/pax-only.txt outside package/',
      extraEntries: [
        { name: 'package/placeholder.txt', paxPath: 'extras/pax-only.txt', content: 'pax outside\n' },
      ],
    },
    {
      label: 'GNU LongName smuggling extras/docs/round11.txt colliding with package/docs/round11.txt',
      extraEntries: [
        { name: 'package/docs/round11.txt', content: 'legit\n' },
        { name: 'package/placeholder.txt', gnuLongName: 'extras/docs/round11.txt', content: 'gnu shadow\n' },
      ],
    },
    {
      label: 'regular file named package (not a directory)',
      prependEntries: [
        { name: 'package', typeflag: '0', content: 'not a dir\n' },
      ],
    },
    {
      label: 'symlink named package (not a directory)',
      prependEntries: [
        { name: 'package', typeflag: '2', linkname: '/tmp', content: '' },
      ],
    },
  ]

  for (const tc of rejectedTarCases) {
    const archive = makeArchive({
      slot: 0,
      prependEntries: tc.prependEntries ?? [],
      extraEntries: tc.extraEntries ?? [],
    })
    assertRejectedEverywhere(t, archive, full0, tc.label, { expectedField: 'archive' })
  }

  // Retained slot 0 archive with package/docs/round11.txt + extras/docs/round11.txt fails closed during partial repack of slot 1!
  const retainedBad14 = makeArchive({
    slot: 0,
    extraEntries: [
      { name: 'package/docs/round11.txt', content: 'legit\n' },
      { name: 'extras/docs/round11.txt', content: 'shadow\n' },
    ],
  })
  assertRejectedAsRetainedDuringPartialRepack(t, retainedBad14, 'Pi R11 #14 cross-root strip:1 collision')

  // Positive controls: canonical package/ tarballs (with explicit package/ and package/docs/ dirs in either order,
  // or single leading ./package/...) MUST continue to pass!
  const valid1 = makeArchive({
    slot: 0,
    prependEntries: [
      { name: 'package/', typeflag: '5', content: '' },
      { name: 'package/docs/', typeflag: '5', content: '' },
    ],
    extraEntries: [
      { name: 'package/docs/round11.txt', content: 'clean\n' },
    ],
  })
  assertAcceptedEverywhere(t, valid1, full0, 'explicit package/ and package/docs/ dirs before files')

  const valid2 = makeArchive({
    slot: 0,
    extraEntries: [
      { name: 'package/docs/round11.txt', content: 'clean\n' },
      { name: 'package/docs/', typeflag: '5', content: '' },
      { name: 'package/', typeflag: '5', content: '' },
    ],
  })
  assertAcceptedEverywhere(t, valid2, full0, 'explicit package/ and package/docs/ dirs after files')

  const valid3 = makeArchive({
    slot: 0,
    extraEntries: [
      { name: './package/docs/round11.txt', content: 'clean leading dot-slash\n' },
    ],
  })
  assertAcceptedEverywhere(t, valid3, full0, 'unique ./package/docs/round11.txt canonicalized under package/')
})
