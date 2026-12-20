// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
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


const root = fileURLToPath(new URL('../', import.meta.url))
const packUrl = pathToFileURL(path.join(root, 'scripts', 'pack-line.mjs')).href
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
  omitPkgFields = [],
  embeddedCompat = null,
  prependEntries = [],
  extraEntries = [],
  omitPaths = [],
} = {}) {
  const pkg = makeBasePkg(slot, packageVersion, pkgOverrides)
  for (const field of omitPkgFields) delete pkg[field]
  const compat = embeddedCompat ?? fullReceiptForSlot(slot, packageVersion)
  const entries = [
    ...prependEntries,
    { name: 'package/package.json', content: JSON.stringify(pkg, null, 2) + '\n' },
    { name: 'package/PI-COMPATIBILITY.json', content: JSON.stringify(compat, null, 2) + '\n' },
    { name: 'package/index.mjs', content: 'export const source = "index"\nexport default function ext() {}\n' },
    { name: 'package/adapter/pi-host.mjs', content: 'export const source = "host"\nexport const host = true\n' },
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
  const outRead = makeTempDir(t, 'pi-r10-read-')
  fs.writeFileSync(path.join(outRead, tarName), archiveBytes)
  fs.writeFileSync(path.join(outRead, 'PI-COMPATIBILITY.json'), JSON.stringify([outerReceipt], null, 2) + '\n')
  fs.writeFileSync(path.join(outRead, 'SHA256SUMS.json'), JSON.stringify({ [tarName]: digest }, null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outRead, { verify: true }),
    matches,
    'readPublishedPack({ verify: true }) must reject ' + label,
  )

  // 2) Staged publication via publishPackArtifacts()
  const outPub = makeTempDir(t, 'pi-r10-pub-')
  const stagePub = makeTempDir(t, 'pi-r10-stage-')
  fs.writeFileSync(path.join(stagePub, tarName), archiveBytes)
  assert.throws(
    () => publishPackArtifacts(outPub, stagePub, { [tarName]: digest }, [outerReceipt]),
    matches,
    'publishPackArtifacts() must reject ' + label,
  )
  assert.equal(fs.existsSync(path.join(outPub, tarName)), false, 'rejected archive must not be published: ' + label)
  assert.deepEqual(listWalEntries(outPub), [], 'WAL must stay clean on rejected archive: ' + label)
}

function assertAcceptedEverywhere(t, archiveBytes, outerReceipt, label) {
  const tarName = 'pi-unitflow-' + outerReceipt.packageVersion + '.tgz'
  const digest = sha256(archiveBytes)
  const out = makeTempDir(t, 'pi-r10-ok-')
  const stage = makeTempDir(t, 'pi-r10-ok-stage-')
  fs.writeFileSync(path.join(stage, tarName), archiveBytes)
  publishPackArtifacts(out, stage, { [tarName]: digest }, [outerReceipt])
  const snap = readPublishedPack(out, { verify: true })
  assert.equal(snap.verified, true, 'readPublishedPack({ verify: true }) must accept ' + label)
  assert.equal(snap.sums[tarName], digest, 'verified digest mismatch for ' + label)
  return snap
}

function probeRealNodeExports(t, exportsField, { specifier = 'probe-pkg', extraFiles = [] } = {}) {
  const dir = makeTempDir(t, 'pi-r10-node-probe-')
  const pkgDir = path.join(dir, 'node_modules', 'probe-pkg')
  fs.mkdirSync(path.join(pkgDir, 'adapter'), { recursive: true })
  fs.writeFileSync(
    path.join(pkgDir, 'package.json'),
    JSON.stringify({ name: 'probe-pkg', version: '1.0.0', type: 'module', exports: exportsField }, null, 2),
  )
  fs.writeFileSync(path.join(pkgDir, 'index.mjs'), 'export const source = "index"\n')
  fs.writeFileSync(path.join(pkgDir, 'adapter', 'pi-host.mjs'), 'export const source = "host"\n')
  for (const extra of extraFiles) {
    const rel = extra.name.replace(/^package\//, '')
    const full = path.join(pkgDir, rel)
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, extra.content)
  }
  const entryPath = path.join(dir, 'entry.mjs')
  fs.writeFileSync(
    entryPath,
    `try {\n` +
    `  const mod = await import(${JSON.stringify(specifier)})\n` +
    `  process.stdout.write(JSON.stringify({ ok: true, source: mod.source ?? null }))\n` +
    `} catch (err) {\n` +
    `  process.stdout.write(JSON.stringify({ ok: false, code: err?.code ?? null, message: String(err?.message ?? err) }))\n` +
    `}\n`,
  )
  const proc = spawnSync(process.execPath, [entryPath], { encoding: 'utf8' })
  assert.equal(proc.status, 0, 'real Node probe runner failed:\n' + (proc.stderr || proc.stdout))
  return JSON.parse(proc.stdout.trim())
}

// ---------------------------------------------------------------------------
// [1] Pi R10 #12 (P2): Pack APIs MUST match Node 24 ESM exports resolution:
//   (a) Matching an active condition whose value is an empty fallback array []
//       or a null-exhausted fallback array terminates with null (NO fallback
//       to later sibling keys like "default" in the same condition object).
//   (b) Canonical array-index integer condition keys ("0".."4294967294") MUST
//       be rejected (Node 24 rejects with ERR_INVALID_PACKAGE_CONFIG).
//   (c) Node 24 active ESM runtime conditions include BOTH "module-sync" AND
//       "node-addons" (in addition to "node", "import", "default").
//   Cross-checked directly against real bundled Node (process.execPath)!
// ---------------------------------------------------------------------------
test('Pi R10 #12: rejects exports that Node 24 rejects (empty/null fallback arrays, numeric array-index keys, active module-sync/node-addons blocks) and matches real Node 24 import()', t => {
  const full0 = fullReceiptForSlot(0)

  const rejectedCases = [
    // (a) Empty / null-exhausted fallback arrays under active conditions
    {
      label: '(12a exact repro) exports["."] = { node: [], default: "./index.mjs" }',
      exportsField: { '.': { node: [], default: './index.mjs' } },
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'exports["."] = { import: [], default: "./index.mjs" }',
      exportsField: { '.': { import: [], default: './index.mjs' } },
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'exports["."] = { "module-sync": [], default: "./index.mjs" }',
      exportsField: { '.': { 'module-sync': [], default: './index.mjs' } },
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'exports["."] = { "node-addons": [], default: "./index.mjs" }',
      exportsField: { '.': { 'node-addons': [], default: './index.mjs' } },
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'exports["."] = { node: [null], default: "./index.mjs" }',
      exportsField: { '.': { node: [null], default: './index.mjs' } },
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'exports["."] = { node: [{ import: null }], default: "./index.mjs" }',
      exportsField: { '.': { node: [{ import: null }], default: './index.mjs' } },
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'exports["."] = { node: [{ types: "./adapter/pi-host.mjs" }, null], default: "./index.mjs" }',
      exportsField: { '.': { node: [{ types: './adapter/pi-host.mjs' }, null], default: './index.mjs' } },
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'exports["."] = { node: [null, { types: "./adapter/pi-host.mjs" }], default: "./index.mjs" }',
      exportsField: { '.': { node: [null, { types: './adapter/pi-host.mjs' }], default: './index.mjs' } },
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'exports["."] = { node: [[]], default: "./index.mjs" }',
      exportsField: { '.': { node: [[]], default: './index.mjs' } },
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'exports["."] = { node: { import: [] }, default: "./index.mjs" }',
      exportsField: { '.': { node: { import: [] }, default: './index.mjs' } },
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'subpath "./host" = { node: [], default: "./adapter/pi-host.mjs" }',
      exportsField: { '.': './index.mjs', './host': { node: [], default: './adapter/pi-host.mjs' } },
      specifier: 'probe-pkg/host',
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },

    // (b) Canonical array-index integer condition keys ("0".."4294967294")
    {
      label: '(12b exact repro) exports["."] = { "0": "./index.mjs", default: "./index.mjs" }',
      exportsField: { '.': { '0': './index.mjs', default: './index.mjs' } },
      expectedNodeCode: 'ERR_INVALID_PACKAGE_CONFIG',
    },
    {
      label: 'exports["."] = { default: "./index.mjs", "0": "./index.mjs" } (array-index sorted first by JS)',
      exportsField: { '.': { default: './index.mjs', '0': './index.mjs' } },
      expectedNodeCode: 'ERR_INVALID_PACKAGE_CONFIG',
    },
    {
      label: 'exports["."] = { "4294967294": "./index.mjs", default: "./index.mjs" } (max uint32 array index)',
      exportsField: { '.': { '4294967294': './index.mjs', default: './index.mjs' } },
      expectedNodeCode: 'ERR_INVALID_PACKAGE_CONFIG',
    },
    {
      label: 'top-level condition map { "0": "./index.mjs", default: "./index.mjs" }',
      exportsField: { '0': './index.mjs', default: './index.mjs' },
      expectedNodeCode: 'ERR_INVALID_PACKAGE_CONFIG',
    },
    {
      label: 'nested condition map { node: { "1": "./adapter/pi-host.mjs", default: "./index.mjs" } }',
      exportsField: { '.': { node: { '1': './adapter/pi-host.mjs', default: './index.mjs' } } },
      expectedNodeCode: 'ERR_INVALID_PACKAGE_CONFIG',
    },
    {
      label: 'fallback array containing numeric condition key [{ "0": "./adapter/pi-host.mjs" }, "./index.mjs"]',
      exportsField: { '.': [{ '0': './adapter/pi-host.mjs' }, './index.mjs'] },
      expectedNodeCode: 'ERR_INVALID_PACKAGE_CONFIG',
    },
    {
      label: 'numeric condition key with null value { "0": null, default: "./index.mjs" }',
      exportsField: { '.': { '0': null, default: './index.mjs' } },
      expectedNodeCode: 'ERR_INVALID_PACKAGE_CONFIG',
    },
    {
      label: 'subpath "./host" with numeric condition key { "0": "./adapter/pi-host.mjs", default: "./adapter/pi-host.mjs" }',
      exportsField: { '.': './index.mjs', './host': { '0': './adapter/pi-host.mjs', default: './adapter/pi-host.mjs' } },
      specifier: 'probe-pkg/host',
      expectedNodeCode: 'ERR_INVALID_PACKAGE_CONFIG',
    },
    {
      label: 'unmatched CJS branch with numeric condition key { require: { "0": "./index.mjs" }, default: "./index.mjs" }',
      exportsField: { '.': { require: { '0': './index.mjs' }, default: './index.mjs' } },
      skipNodeEsmProbe: true, // invalid under CJS require() even though ESM skips require branch
    },

    // (c) Active Node 24 ESM conditions: "module-sync" and "node-addons"
    {
      label: '(12c exact repro) exports["."] = { "module-sync": null, default: "./index.mjs" }',
      exportsField: { '.': { 'module-sync': null, default: './index.mjs' } },
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'exports["."] = { "node-addons": null, default: "./index.mjs" }',
      exportsField: { '.': { 'node-addons': null, default: './index.mjs' } },
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'exports["."] = { node: { "module-sync": null }, default: "./index.mjs" }',
      exportsField: { '.': { node: { 'module-sync': null }, default: './index.mjs' } },
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'exports["."] = { node: { "node-addons": null }, default: "./index.mjs" }',
      exportsField: { '.': { node: { 'node-addons': null }, default: './index.mjs' } },
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },
    {
      label: 'subpath "./host" = { "module-sync": null, default: "./adapter/pi-host.mjs" }',
      exportsField: { '.': './index.mjs', './host': { 'module-sync': null, default: './adapter/pi-host.mjs' } },
      specifier: 'probe-pkg/host',
      expectedNodeCode: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    },

    // (d) Invalid Node 24 target segments in exports (node_modules, %2e, %2f)
    {
      label: 'exports["."] = "./node_modules/x.mjs" (disallowed node_modules segment)',
      exportsField: { '.': './node_modules/x.mjs' },
      extraEntries: [{ name: 'package/node_modules/x.mjs', content: 'export const source = "nm"\n' }],
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'exports["."] = "./%2e/index.mjs" (encoded dot segment)',
      exportsField: { '.': './%2e/index.mjs' },
      extraEntries: [{ name: 'package/%2e/index.mjs', content: 'export const source = "enc"\n' }],
      expectedNodeCode: 'ERR_INVALID_PACKAGE_TARGET',
    },
    {
      label: 'exports["."] = "./a%2fb.mjs" (encoded slash)',
      exportsField: { '.': './a%2fb.mjs' },
      extraEntries: [{ name: 'package/a%2fb.mjs', content: 'export const source = "slash"\n' }],
      expectedNodeCode: 'ERR_INVALID_MODULE_SPECIFIER',
    },
  ]

  for (const tc of rejectedCases) {
    if (!tc.skipNodeEsmProbe) {
      const nodeRes = probeRealNodeExports(t, tc.exportsField, {
        specifier: tc.specifier ?? 'probe-pkg',
        extraFiles: tc.extraEntries ?? [],
      })
      assert.equal(nodeRes.ok, false, 'real Node 24 MUST reject ' + tc.label)
      assert.equal(
        nodeRes.code,
        tc.expectedNodeCode,
        'unexpected real Node 24 error code for ' + tc.label + ': ' + JSON.stringify(nodeRes),
      )
    }

    const archive = makeArchive({
      slot: 0,
      pkgOverrides: { exports: tc.exportsField },
      extraEntries: tc.extraEntries ?? [],
    })
    assertRejectedEverywhere(t, archive, full0, tc.label, { expectedField: 'archive' })
  }

  // Positive controls: EVERY accepted case MUST succeed in BOTH real Node 24 import() AND both pack APIs!
  const acceptedCases = [
    {
      label: 'fallback array [{ node: [] }, "./index.mjs"] falls through to enclosing array item',
      exportsField: { '.': [{ node: [] }, './index.mjs'] },
      expectedSource: 'index',
    },
    {
      label: 'fallback array [{ "module-sync": null }, "./index.mjs"] falls through to enclosing array item',
      exportsField: { '.': [{ 'module-sync': null }, './index.mjs'] },
      expectedSource: 'index',
    },
    {
      label: 'unmatched-only array { node: [{ types: "./adapter/pi-host.mjs" }], default: "./index.mjs" } falls through to default',
      exportsField: { '.': { node: [{ types: './adapter/pi-host.mjs' }], default: './index.mjs' } },
      expectedSource: 'index',
    },
    {
      label: 'active "module-sync" condition resolves directly',
      exportsField: { '.': { 'module-sync': './index.mjs' } },
      expectedSource: 'index',
    },
    {
      label: 'active "node-addons" condition resolves directly',
      exportsField: { '.': { 'node-addons': './index.mjs' } },
      expectedSource: 'index',
    },
    {
      label: 'non-array-index numeric-looking keys ("4294967295", "00", "-1") are allowed by Node 24',
      exportsField: {
        '.': {
          '4294967295': './adapter/pi-host.mjs',
          '00': './adapter/pi-host.mjs',
          '-1': './adapter/pi-host.mjs',
          default: './index.mjs',
        },
      },
      expectedSource: 'index',
    },
  ]

  for (const tc of acceptedCases) {
    const nodeRes = probeRealNodeExports(t, tc.exportsField)
    assert.equal(nodeRes.ok, true, 'real Node 24 MUST accept ' + tc.label + ': ' + JSON.stringify(nodeRes))
    assert.equal(nodeRes.source, tc.expectedSource, 'unexpected real Node 24 resolved module for ' + tc.label)

    const archive = makeArchive({ slot: 0, pkgOverrides: { exports: tc.exportsField } })
    assertAcceptedEverywhere(t, archive, full0, tc.label)
  }
})

// ---------------------------------------------------------------------------
// [2] Pi R10 #13 (P2): Reject case-insensitive and Unicode NFC/NFD-colliding
// tar entries and file-vs-directory collisions in BOTH publishPackArtifacts()
// AND readPublishedPack({ verify: true }), regardless of member order or
// PAX header path encoding.
// ---------------------------------------------------------------------------
test('Pi R10 #13: rejects case-insensitive and Unicode NFC/NFD file-vs-directory and duplicate collisions in tar archives regardless of order', t => {
  const full0 = fullReceiptForSlot(0)

  const collisionCases = [
    {
      label: '(13 exact repro) package/index.mjs BEFORE package/INDEX.MJS/notes.txt',
      extraEntries: [
        { name: 'package/INDEX.MJS/notes.txt', content: 'case-colliding child under index.mjs\n' },
      ],
    },
    {
      label: '(13 exact repro reverse order) package/INDEX.MJS/notes.txt BEFORE package/index.mjs',
      prependEntries: [
        { name: 'package/INDEX.MJS/notes.txt', content: 'case-colliding child before index.mjs\n' },
      ],
    },
    {
      label: 'package/index.mjs BEFORE explicit dir package/INDEX.MJS/',
      extraEntries: [
        { name: 'package/INDEX.MJS/', typeflag: '5', content: '' },
      ],
    },
    {
      label: 'explicit dir package/INDEX.MJS/ BEFORE package/index.mjs (reverse order)',
      prependEntries: [
        { name: 'package/INDEX.MJS/', typeflag: '5', content: '' },
      ],
    },
    {
      label: 'case-colliding duplicate files package/README.md + package/readme.md',
      extraEntries: [
        { name: 'package/README.md', content: '# README\n' },
        { name: 'package/readme.md', content: '# duplicate lowercase\n' },
      ],
    },
    {
      label: 'Unicode NFC/NFD colliding duplicate files package/Café.txt + package/Cafe\\u0301.txt',
      extraEntries: [
        { name: 'package/Caf\u00e9.txt', content: 'nfc\n' },
        { name: 'package/Cafe\u0301.txt', content: 'nfd\n' },
      ],
    },
    {
      label: 'Unicode case + NFC/NFD colliding duplicate files package/CAFÉ.txt + package/cafe\\u0301.txt',
      extraEntries: [
        { name: 'package/CAF\u00c9.txt', content: 'upper nfc\n' },
        { name: 'package/cafe\u0301.txt', content: 'lower nfd\n' },
      ],
    },
    {
      label: 'Unicode NFC file package/Café BEFORE NFD uppercase ancestor package/CAFE\\u0301/notes.txt',
      extraEntries: [
        { name: 'package/Caf\u00e9', content: 'nfc file\n' },
        { name: 'package/CAFE\u0301/notes.txt', content: 'child under nfd upper\n' },
      ],
    },
    {
      label: 'Unicode NFD uppercase ancestor package/CAFE\\u0301/notes.txt BEFORE NFC file package/Café (reverse order)',
      extraEntries: [
        { name: 'package/CAFE\u0301/notes.txt', content: 'child under nfd upper\n' },
        { name: 'package/Caf\u00e9', content: 'nfc file\n' },
      ],
    },
    {
      label: 'case-colliding ancestor directories package/docs/a.txt + package/DOCS/b.txt',
      extraEntries: [
        { name: 'package/docs/a.txt', content: 'a\n' },
        { name: 'package/DOCS/b.txt', content: 'b\n' },
      ],
    },
    {
      label: 'explicit dir package/docs/ colliding case-insensitively with ancestor package/DOCS/a.txt',
      extraEntries: [
        { name: 'package/docs/', typeflag: '5', content: '' },
        { name: 'package/DOCS/a.txt', content: 'a\n' },
      ],
    },
    {
      label: 'ancestor package/DOCS/a.txt colliding case-insensitively with later explicit dir package/docs/',
      extraEntries: [
        { name: 'package/DOCS/a.txt', content: 'a\n' },
        { name: 'package/docs/', typeflag: '5', content: '' },
      ],
    },
    {
      label: 'root directory case collision PACKAGE/shadow.txt vs package/',
      extraEntries: [
        { name: 'PACKAGE/shadow.txt', content: 'shadowing package root on case-insensitive FS\n' },
      ],
    },
    {
      label: 'symlink package/LINK BEFORE case-colliding child package/link/child.txt',
      extraEntries: [
        { name: 'package/LINK', typeflag: '2', linkname: './index.mjs', content: '' },
        { name: 'package/link/child.txt', content: 'child under symlink\n' },
      ],
    },
    {
      label: 'child package/link/child.txt BEFORE case-colliding symlink package/LINK (reverse order)',
      extraEntries: [
        { name: 'package/link/child.txt', content: 'child under symlink\n' },
        { name: 'package/LINK', typeflag: '2', linkname: './index.mjs', content: '' },
      ],
    },
    {
      label: 'PAX extended header smuggling package/INDEX.MJS/notes.txt colliding with package/index.mjs',
      extraEntries: [
        { name: 'package/ignored-ustar-name.txt', paxPath: 'package/INDEX.MJS/notes.txt', content: 'pax collision\n' },
      ],
    },
    {
      label: 'PAX extended header smuggling NFD package/Cafe\\u0301.txt colliding with NFC package/Café.txt',
      extraEntries: [
        { name: 'package/Caf\u00e9.txt', content: 'nfc\n' },
        { name: 'package/ignored-ustar-nfd.txt', paxPath: 'package/Cafe\u0301.txt', content: 'pax nfd\n' },
      ],
    },
  ]

  for (const tc of collisionCases) {
    const archive = makeArchive({
      slot: 0,
      prependEntries: tc.prependEntries ?? [],
      extraEntries: tc.extraEntries ?? [],
    })
    assertRejectedEverywhere(t, archive, full0, tc.label, { expectedField: 'archive' })
  }

  // Positive control 1: consistent explicit dirs before child files + single non-ASCII file + distinct siblings
  const validArchive1 = makeArchive({
    slot: 0,
    extraEntries: [
      { name: 'package/', typeflag: '5', content: '' },
      { name: 'package/docs/', typeflag: '5', content: '' },
      { name: 'package/docs/guide.md', content: '# guide\n' },
      { name: 'package/Caf\u00e9.txt', content: 'single nfc file\n' },
      { name: 'package/README.md', content: '# readme\n' },
      { name: 'package/README-2.md', content: '# readme 2\n' },
    ],
  })
  assertAcceptedEverywhere(t, validArchive1, full0, 'consistent explicit dirs + unique non-ASCII + distinct files')

  // Positive control 2: child file BEFORE matching-case explicit dir entry
  const validArchive2 = makeArchive({
    slot: 0,
    extraEntries: [
      { name: 'package/docs/guide.md', content: '# guide\n' },
      { name: 'package/docs/', typeflag: '5', content: '' },
    ],
  })
  assertAcceptedEverywhere(t, validArchive2, full0, 'child file before identical-case explicit directory')
})

// ---------------------------------------------------------------------------
// [3] Cross-pollination OC R10 #16 (P2): Strict publication MUST reject
// archives omitting required runtime version constraints or slot/extension
// metadata from embedded package/package.json (peerDependencies, piSlot, os,
// engines.node, type, pi.extensions, exports) during BOTH
// publishPackArtifacts() AND readPublishedPack({ verify: true }), including
// retained on-disk archives during partial repacks!
// ---------------------------------------------------------------------------
test('OC R10 #16: unconditionally rejects archives missing peerDependencies, piSlot, os, engines, type, pi.extensions, or exports in package.json', t => {
  const full0 = fullReceiptForSlot(0)
  const full1 = fullReceiptForSlot(1)

  const rejectedCases = [
    {
      label: 'package.json omitting peerDependencies altogether',
      omitPkgFields: ['peerDependencies'],
      expectedField: 'peer',
    },
    {
      label: 'package.json with peerDependencies: null',
      pkgOverrides: { peerDependencies: null },
      expectedField: 'peer',
    },
    {
      label: 'package.json with peerDependencies: [] (array instead of object)',
      pkgOverrides: { peerDependencies: [] },
      expectedField: 'peer',
    },
    {
      label: 'package.json with empty peerDependencies: {} (missing @mariozechner/pi-coding-agent)',
      pkgOverrides: { peerDependencies: {} },
      expectedField: 'peer',
    },
    {
      label: 'package.json with mismatched peerDependencies range',
      pkgOverrides: { peerDependencies: { '@earendil-works/pi-coding-agent': expectedPeerRange(lines[1]) } },
      expectedField: 'peer',
    },
    {
      label: 'package.json omitting piSlot altogether',
      omitPkgFields: ['piSlot'],
      expectedField: 'slot',
    },
    {
      label: 'package.json with wrong piSlot',
      pkgOverrides: { piSlot: 1 },
      expectedField: 'slot',
    },
    {
      label: 'package.json omitting os altogether',
      omitPkgFields: ['os'],
      expectedField: 'platforms',
    },
    {
      label: 'package.json with mismatched os array',
      pkgOverrides: { os: ['linux'] },
      expectedField: 'platforms',
    },
    {
      label: 'package.json omitting engines altogether',
      omitPkgFields: ['engines'],
      expectedField: 'engines',
    },
    {
      label: 'package.json with empty engines: {}',
      pkgOverrides: { engines: {} },
      expectedField: 'engines',
    },
    {
      label: 'package.json with mismatched engines.node',
      pkgOverrides: { engines: { node: '>=18.0.0' } },
      expectedField: 'engines',
    },
    {
      label: 'package.json omitting type: "module"',
      omitPkgFields: ['type'],
      expectedField: 'archive',
    },
    {
      label: 'package.json with type: "commonjs"',
      pkgOverrides: { type: 'commonjs' },
      expectedField: 'archive',
    },
    {
      label: 'package.json omitting pi altogether',
      omitPkgFields: ['pi'],
      expectedField: 'archive',
    },
    {
      label: 'package.json with empty pi: {} (missing pi.extensions)',
      pkgOverrides: { pi: {} },
      expectedField: 'archive',
    },
    {
      label: 'package.json with empty pi.extensions: []',
      pkgOverrides: { pi: { extensions: [] } },
      expectedField: 'archive',
    },
    {
      label: 'package.json with empty string pi.extensions: ""',
      pkgOverrides: { pi: { extensions: '' } },
      expectedField: 'archive',
    },
    {
      label: 'package.json omitting exports altogether',
      omitPkgFields: ['exports'],
      expectedField: 'archive',
    },
  ]

  for (const tc of rejectedCases) {
    const archive = makeArchive({
      slot: 0,
      pkgOverrides: tc.pkgOverrides ?? {},
      omitPkgFields: tc.omitPkgFields ?? [],
    })
    assertRejectedEverywhere(t, archive, full0, tc.label, { expectedField: tc.expectedField })
  }

  // Retained on-disk slot 0 archive missing peerDependencies MUST fail closed during partial repack of slot 1!
  const strippedRetained0 = makeArchive({ slot: 0, omitPkgFields: ['peerDependencies'] })
  const validArchive1 = makeArchive({ slot: 1 })
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const outRetained = makeTempDir(t, 'pi-r10-16-retained-')
  const stage1 = makeTempDir(t, 'pi-r10-16-stage1-')
  fs.writeFileSync(path.join(outRetained, tar0), strippedRetained0)
  fs.writeFileSync(path.join(outRetained, 'PI-COMPATIBILITY.json'), JSON.stringify([full0], null, 2) + '\n')
  fs.writeFileSync(path.join(outRetained, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: sha256(strippedRetained0) }, null, 2) + '\n')
  fs.writeFileSync(path.join(stage1, tar1), validArchive1)
  assert.throws(
    () => publishPackArtifacts(outRetained, stage1, { [tar1]: sha256(validArchive1) }, [full1]),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === 'peer',
    'partial repack must reject retained slot 0 archive missing peerDependencies',
  )
  assert.equal(fs.existsSync(path.join(outRetained, tar1)), false)
  assert.deepEqual(listWalEntries(outRetained), [])

  // Positive control: full canonical package.json passes publish, partial repack, and verified read.
  const validArchive0 = makeArchive({ slot: 0 })
  const outOk = makeTempDir(t, 'pi-r10-16-ok-')
  const stageOk0 = makeTempDir(t, 'pi-r10-16-ok-s0-')
  const stageOk1 = makeTempDir(t, 'pi-r10-16-ok-s1-')
  fs.writeFileSync(path.join(stageOk0, tar0), validArchive0)
  fs.writeFileSync(path.join(stageOk1, tar1), validArchive1)
  publishPackArtifacts(outOk, stageOk0, { [tar0]: sha256(validArchive0) }, [full0])
  publishPackArtifacts(outOk, stageOk1, { [tar1]: sha256(validArchive1) }, [full1])
  const snap = readPublishedPack(outOk, { verify: true })
  assert.equal(snap.verified, true)
  assert.deepEqual(snap.compatibility.map(r => r.slot), [0, 1])
})

// ---------------------------------------------------------------------------
// [4] Cross-pollination OC R10 #17 (P2): Pack publication, partial repack,
// verification, and crash/epoch recovery MUST succeed cleanly under restrictive
// umask 0400 (strips owner-read on newly created files) AND umask 0577 (strips
// owner-read + owner-exec + group/other), never mutating process.umask(), and
// producing byte-identical .tgz SHA-256 digests with readable published modes.
// ---------------------------------------------------------------------------
test('OC R10 #17: packLines, publishPackArtifacts, readPublishedPack, and WAL/epoch recovery succeed under umask 0400 and 0577 without mutating process.umask()', t => {
  if (process.platform === 'win32') return

  const base022 = makeTempDir(t, 'pi-r10-17-022-')
  const base400 = makeTempDir(t, 'pi-r10-17-400-')
  const base577 = makeTempDir(t, 'pi-r10-17-577-')
  const out022 = path.join(base022, 'nested', 'dist')
  const out400 = path.join(base400, 'nested', 'dist')
  const out577 = path.join(base577, 'nested', 'dist')

  const runPackUnderUmask = (umaskVal, slots, outDir, check = false) => {
    const script = `
      import assert from 'node:assert/strict'
      import fs from 'node:fs'
      import path from 'node:path'
      import { packLines, readPublishedPack } from ${JSON.stringify(packUrl)}
      process.umask(${umaskVal})
      const res = packLines(${JSON.stringify(slots)}, { out: ${JSON.stringify(outDir)}, check: ${JSON.stringify(check)} })
      assert.equal(process.umask(), ${umaskVal}, 'packLines must never mutate caller process.umask()')
      const snap = readPublishedPack(${JSON.stringify(outDir)}, { verify: true })
      assert.equal(snap.verified, true)
      assert.equal(process.umask(), ${umaskVal}, 'readPublishedPack must never mutate caller process.umask()')
      const modes = {}
      for (const name of ['PI-COMPATIBILITY.json', 'SHA256SUMS.json', '.pack-tx.epoch', ...Object.keys(snap.sums)]) {
        const st = fs.lstatSync(path.join(${JSON.stringify(outDir)}, name))
        modes[name] = st.mode & 0o777
      }
      process.stdout.write(JSON.stringify({ sums: res.sums, slots: snap.compatibility.map(r => r.slot), modes }))
    `
    const proc = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8' })
    assert.equal(proc.status, 0, 'umask 0' + umaskVal.toString(8) + ' failed:\n' + (proc.stderr || proc.stdout))
    return JSON.parse(proc.stdout.trim().split('\n').at(-1))
  }

  const res022 = runPackUnderUmask(0o022, [0], out022)
  const res400 = runPackUnderUmask(0o400, [0], out400)
  const res577 = runPackUnderUmask(0o577, [0], out577)

  assert.deepEqual(res400.sums, res022.sums, 'umask 0400 must produce byte-identical .tgz SHA-256 to umask 0022')
  assert.deepEqual(res577.sums, res022.sums, 'umask 0577 must produce byte-identical .tgz SHA-256 to umask 0022')
  for (const [name, mode] of Object.entries(res400.modes)) {
    assert.equal(mode & 0o600, 0o600, 'umask 0400 published file ' + name + ' must preserve owner rw (got 0' + mode.toString(8) + ')')
  }
  for (const [name, mode] of Object.entries(res577.modes)) {
    assert.equal(mode & 0o600, 0o600, 'umask 0577 published file ' + name + ' must preserve owner rw (got 0' + mode.toString(8) + ')')
  }

  // Partial repack adding slot 1 + --check under umask 0400 and 0577 (exercises backups 0600,
  // WAL init/transition, epoch odd->even, lock/sentinel creation, and post-commit cleanup).
  const partial400 = runPackUnderUmask(0o400, [1], out400, false)
  assert.deepEqual(partial400.slots, [0, 1])
  assert.deepEqual(listWalEntries(out400), [])
  runPackUnderUmask(0o400, [0, 1], out400, true)

  const partial577 = runPackUnderUmask(0o577, [1], out577, false)
  assert.deepEqual(partial577.slots, [0, 1])
  assert.deepEqual(listWalEntries(out577), [])
  runPackUnderUmask(0o577, [0, 1], out577, true)

  // Crash recovery (stranded odd epoch heal + COMMITTING rollback + roll-forward) under umask 0400!
  const recoveryScript = `
    import assert from 'node:assert/strict'
    import fs from 'node:fs'
    import path from 'node:path'
    import { createHash } from 'node:crypto'
    import { recoverPackPublication, readPublishedPack } from ${JSON.stringify(packUrl)}
    const outDir = ${JSON.stringify(out400)}
    process.umask(0o400)

    // 1) Stranded odd epoch -> healOrphanOddEpochUnlocked must create readable even epoch under umask 0400
    const epochPath = path.join(outDir, '.pack-tx.epoch')
    const curEpoch = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
    fs.writeFileSync(epochPath, JSON.stringify({ seq: curEpoch.seq + 1, txId: 'stranded-odd-tx' }) + '\\n')
    const healRes = recoverPackPublication(outDir)
    assert.equal(healRes.recovered, true)
    assert.equal(healRes.action, 'heal-epoch')
    const healed = JSON.parse(fs.readFileSync(epochPath, 'utf8'))
    assert.equal(healed.seq % 2, 0)
    assert.equal(fs.lstatSync(epochPath).mode & 0o600, 0o600)

    // 2) Simulated interrupted COMMITTING WAL with valid backup (missing stage file -> forces rollback)
    //    under umask 0400 -> restorePreImage + writeTxJournal + epoch exit must all succeed with readable modes!
    const sumsPath = path.join(outDir, 'SHA256SUMS.json')
    const origSumsBytes = fs.readFileSync(sumsPath)
    const txId = 'rollback-400-tx'
    const stageDir = '.pack-stage-' + txId
    const backupDir = '.pack-backup-' + txId
    fs.mkdirSync(path.join(outDir, stageDir), { mode: 0o700 })
    fs.chmodSync(path.join(outDir, stageDir), 0o700)
    fs.mkdirSync(path.join(outDir, backupDir), { mode: 0o700 })
    fs.chmodSync(path.join(outDir, backupDir), 0o700)
    fs.writeFileSync(path.join(outDir, backupDir, 'SHA256SUMS.json'), origSumsBytes)
    fs.chmodSync(path.join(outDir, backupDir, 'SHA256SUMS.json'), 0o600)
    // Corrupt live SHA256SUMS.json to prove rollback restores pre-image with readable mode under umask 0400
    fs.writeFileSync(sumsPath, '{}\\n')
    fs.chmodSync(sumsPath, 0o644)
    const preSha256 = createHash('sha256').update(origSumsBytes).digest('hex')
    const preSha512 = createHash('sha512').update(origSumsBytes).digest('hex')
    const fakeExpected = createHash('sha256').update('never-staged').digest('hex')
    fs.writeFileSync(path.join(outDir, '.pack-tx.json'), JSON.stringify({
      version: 1,
      txId,
      phase: 'COMMITTING',
      stageDir,
      backupDir,
      targets: [{
        name: 'SHA256SUMS.json',
        expectedSize: 12,
        expectedSha256: fakeExpected,
        preImage: {
          kind: 'file',
          size: origSumsBytes.length,
          sha256: preSha256,
          sha512: preSha512,
          backupFile: 'SHA256SUMS.json',
          mode: 0o644,
        },
      }],
    }, null, 2) + '\\n')
    fs.chmodSync(path.join(outDir, '.pack-tx.json'), 0o600)

    const rbRes = recoverPackPublication(outDir)
    assert.equal(rbRes.recovered, true)
    assert.equal(rbRes.action, 'roll-back')
    assert.equal(fs.lstatSync(sumsPath).mode & 0o777, 0o644)
    const snapAfter = readPublishedPack(outDir, { verify: true })
    assert.equal(snapAfter.verified, true)
    assert.deepEqual(snapAfter.compatibility.map(r => r.slot), [0, 1])
    assert.equal(process.umask(), 0o400)
  `
  const recProc = spawnSync(process.execPath, ['--input-type=module', '-e', recoveryScript], { encoding: 'utf8' })
  assert.equal(recProc.status, 0, 'umask 0400 recovery failed:\n' + (recProc.stderr || recProc.stdout))
  assert.deepEqual(listWalEntries(out400), [])
})
