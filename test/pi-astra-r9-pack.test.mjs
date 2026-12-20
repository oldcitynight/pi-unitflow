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

const REQUIRED_LINE_FIELDS = [
  'minor',
  'minimum',
  'verified',
  'era',
  'patches',
  'peer',
  'piAi',
  'declarationChanges',
  'features',
  'integrity',
  'protocol',
  'platforms',
]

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

function makeArchive({
  slot = 0,
  packageVersion = '1.0.0.line.' + slot,
  pkgOverrides = {},
  embeddedCompat = null,
  extraEntries = [],
  omitPaths = [],
} = {}) {
  const pkg = makeBasePkg(slot, packageVersion, pkgOverrides)
  const compat = embeddedCompat ?? fullReceiptForSlot(slot, packageVersion)
  const entries = [
    { name: 'package/package.json', content: JSON.stringify(pkg, null, 2) + '\n' },
    { name: 'package/PI-COMPATIBILITY.json', content: JSON.stringify(compat, null, 2) + '\n' },
    { name: 'package/index.mjs', content: 'export default function ext() {}\n' },
    { name: 'package/adapter/pi-host.mjs', content: 'export const host = true\n' },
    ...extraEntries,
  ].filter(entry => !omitPaths.includes(entry.name))
  return gzipSync(makeTarFromEntries(entries))
}

function assertRejectedEverywhere(t, archiveBytes, outerReceipt, label, { expectedField, expectedEntry } = {}) {
  const tarName = 'pi-unitflow-' + (outerReceipt.packageVersion ?? '1.0.0.line.0') + '.tgz'
  const digest = sha256(archiveBytes)
  const matches = err =>
    err?.code === 'PACK_INTEGRITY_MISMATCH' &&
    (!expectedField || err?.field === expectedField) &&
    (!expectedEntry || err?.entry === expectedEntry)

  // 1) Verified read on published pack directory
  const outRead = makeTempDir(t, 'pi-r9-read-')
  fs.writeFileSync(path.join(outRead, tarName), archiveBytes)
  fs.writeFileSync(path.join(outRead, 'PI-COMPATIBILITY.json'), JSON.stringify([outerReceipt], null, 2) + '\n')
  fs.writeFileSync(path.join(outRead, 'SHA256SUMS.json'), JSON.stringify({ [tarName]: digest }, null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outRead, { verify: true }),
    matches,
    'readPublishedPack({ verify: true }) must reject ' + label,
  )

  // 2) Staged publication via publishPackArtifacts()
  const outPub = makeTempDir(t, 'pi-r9-pub-')
  const stagePub = makeTempDir(t, 'pi-r9-stage-')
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
  const out = makeTempDir(t, 'pi-r9-ok-')
  const stage = makeTempDir(t, 'pi-r9-ok-stage-')
  fs.writeFileSync(path.join(stage, tarName), archiveBytes)
  publishPackArtifacts(out, stage, { [tarName]: digest }, [outerReceipt])
  const snap = readPublishedPack(out, { verify: true })
  assert.equal(snap.verified, true, 'readPublishedPack({ verify: true }) must accept ' + label)
  assert.equal(snap.sums[tarName], digest, 'verified digest mismatch for ' + label)
  return snap
}

// ---------------------------------------------------------------------------
// [1] Pi R9 #16 (P2): Compatibility receipt full schema MUST be enforced
// unconditionally on BOTH embedded PI-COMPATIBILITY.json AND outer rows during
// BOTH publishPackArtifacts() AND readPublishedPack({ verify: true }).
// Stripping all 12 line fields on both sides MUST NEVER disable validation.
// ---------------------------------------------------------------------------
test('Pi R9 #16: rejects compatibility receipts stripped on both sides (all 12 line fields or any single required field) in publishPackArtifacts and readPublishedPack', t => {
  const full0 = fullReceiptForSlot(0)
  const full1 = fullReceiptForSlot(1)
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'

  // 1) Exact audit counterexample: both embedded AND outer stripped to { slot, packageVersion }.
  const stripped = { slot: 0, packageVersion: '1.0.0.line.0' }
  const strippedArchive = makeArchive({ slot: 0, embeddedCompat: stripped })
  assertRejectedEverywhere(
    t,
    strippedArchive,
    stripped,
    'both embedded and outer stripped to { slot, packageVersion }',
    { expectedField: 'minor' },
  )

  // 2) Stripped 2-field embedded + stripped outer with outer-only digest/marker fields.
  assertRejectedEverywhere(
    t,
    strippedArchive,
    { ...stripped, size: strippedArchive.length, sha256: sha256(strippedArchive), gen: 1 },
    'stripped 2-field receipt with outer-only digest/marker fields',
    { expectedField: 'minor' },
  )

  // 3) Retained on-disk stripped 2-field slot 0 MUST fail closed during partial repack of slot 1.
  const outRetained = makeTempDir(t, 'pi-r9-16-retained-')
  const stage1 = makeTempDir(t, 'pi-r9-16-stage1-')
  const validArchive1 = makeArchive({ slot: 1 })
  fs.writeFileSync(path.join(outRetained, tar0), strippedArchive)
  fs.writeFileSync(path.join(outRetained, 'PI-COMPATIBILITY.json'), JSON.stringify([stripped], null, 2) + '\n')
  fs.writeFileSync(path.join(outRetained, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: sha256(strippedArchive) }, null, 2) + '\n')
  fs.writeFileSync(path.join(stage1, tar1), validArchive1)
  assert.throws(
    () => publishPackArtifacts(outRetained, stage1, { [tar1]: sha256(validArchive1) }, [full1]),
    err => err?.code === 'PACK_INTEGRITY_MISMATCH' && err?.field === 'minor',
    'partial repack must reject stripped retained slot 0 compatibility row',
  )
  assert.equal(fs.existsSync(path.join(outRetained, tar1)), false)
  assert.deepEqual(listWalEntries(outRetained), [])

  // 4) Omitting ANY single required field from BOTH embedded AND outer rows MUST fail closed.
  for (const field of REQUIRED_LINE_FIELDS) {
    const partial = structuredClone(full0)
    delete partial[field]
    const partialArchive = makeArchive({ slot: 0, embeddedCompat: partial })
    assertRejectedEverywhere(
      t,
      partialArchive,
      partial,
      'both sides missing required field ' + field,
      { expectedField: field },
    )
  }

  // 5) Missing slot or packageVersion in embedded receipt (with full outer receipt) MUST fail closed.
  for (const baseField of ['slot', 'packageVersion']) {
    const partialEmbedded = structuredClone(full0)
    delete partialEmbedded[baseField]
    const archive = makeArchive({ slot: 0, embeddedCompat: partialEmbedded })
    assertRejectedEverywhere(
      t,
      archive,
      full0,
      'embedded receipt missing ' + baseField,
      { expectedField: baseField },
    )
  }

  // 6) Positive control: full canonical 14-field receipts pass fresh publish, partial repack, and verified read.
  const validArchive0 = makeArchive({ slot: 0 })
  const outOk = makeTempDir(t, 'pi-r9-16-ok-')
  const stageOk0 = makeTempDir(t, 'pi-r9-16-ok-s0-')
  const stageOk1 = makeTempDir(t, 'pi-r9-16-ok-s1-')
  fs.writeFileSync(path.join(stageOk0, tar0), validArchive0)
  fs.writeFileSync(path.join(stageOk1, tar1), validArchive1)
  publishPackArtifacts(outOk, stageOk0, { [tar0]: sha256(validArchive0) }, [full0])
  publishPackArtifacts(outOk, stageOk1, { [tar1]: sha256(validArchive1) }, [full1])
  const snap = readPublishedPack(outOk, { verify: true })
  assert.equal(snap.verified, true)
  assert.deepEqual(snap.compatibility.map(r => r.slot), [0, 1])
  assert.deepEqual(snap.archives[tar0].embedded.compatibility, full0)
  assert.deepEqual(snap.archives[tar1].embedded.compatibility, full1)
})

// ---------------------------------------------------------------------------
// [2] Pi R9 #17 (P2): Per-field Node.js & npm entry-point verification MUST
// reject wildcards in bin/main/module/pi.extensions, require './' prefix on
// EVERY exports string target, and reject unusable pattern/traversal targets.
// ---------------------------------------------------------------------------
test('Pi R9 #17: rejects bin/main/module/pi.extensions wildcards and exports targets lacking ./ prefix or using invalid patterns', t => {
  const full0 = fullReceiptForSlot(0)

  const rejectedCases = [
    // (a) Exact audit counterexample: bin wildcard string with no matching files
    {
      label: 'bin: "tools/*.mjs" with no tools/ files (exact audit repro)',
      pkgOverrides: { bin: 'tools/*.mjs' },
    },
    // bin wildcard MUST STILL be rejected even if a file exists under tools/
    {
      label: 'bin: "tools/*.mjs" even with package/tools/run.mjs present',
      pkgOverrides: { bin: 'tools/*.mjs' },
      extraEntries: [{ name: 'package/tools/run.mjs', content: '#!/usr/bin/env node\n' }],
    },
    {
      label: 'bin object with wildcard value { cli: "tools/*.mjs" }',
      pkgOverrides: { bin: { cli: 'tools/*.mjs' } },
    },
    {
      label: 'bin object with ./ wildcard value { cli: "./bin/*.mjs" }',
      pkgOverrides: { bin: { cli: './bin/*.mjs' } },
    },
    {
      label: 'bin with traversal ../outside.mjs',
      pkgOverrides: { bin: '../outside.mjs' },
    },
    {
      label: 'bin with absolute path /usr/bin/cli',
      pkgOverrides: { bin: '/usr/bin/cli' },
    },
    {
      label: 'bin with NUL byte',
      pkgOverrides: { bin: 'bin/cli.mjs\0' },
    },
    {
      label: 'bin empty string',
      pkgOverrides: { bin: '' },
    },
    {
      label: 'bin object with traversal command name',
      pkgOverrides: { bin: { '../evil': './bin/cli.mjs' } },
      extraEntries: [{ name: 'package/bin/cli.mjs', content: '#!/usr/bin/env node\n' }],
    },
    {
      label: 'bin pointing to symlink instead of regular file',
      pkgOverrides: { bin: 'bin/cli.mjs' },
      extraEntries: [{ name: 'package/bin/cli.mjs', typeflag: '2', linkname: '../index.mjs', content: '' }],
    },

    // (b) Exact audit counterexample: exports target missing required './' prefix
    {
      label: 'exports string "index.mjs" missing ./ prefix (exact audit repro)',
      pkgOverrides: { exports: 'index.mjs' },
    },
    {
      label: 'exports subpath map { ".": "index.mjs" } missing ./ prefix',
      pkgOverrides: { exports: { '.': 'index.mjs' } },
    },
    {
      label: 'exports subpath { "./host": "adapter/pi-host.mjs" } missing ./ prefix',
      pkgOverrides: { exports: { '.': './index.mjs', './host': 'adapter/pi-host.mjs' } },
    },
    {
      label: 'exports nested conditional target missing ./ prefix',
      pkgOverrides: { exports: { '.': { import: 'index.mjs', default: './index.mjs' } } },
    },
    {
      label: 'exports fallback array target missing ./ prefix',
      pkgOverrides: { exports: { '.': ['./index.mjs', 'adapter/pi-host.mjs'] } },
    },
    {
      label: 'exports pattern target "sub/*.mjs" missing ./ prefix',
      pkgOverrides: { exports: { '.': './index.mjs', './sub/*': 'sub/*.mjs' } },
    },
    {
      label: 'exports target "/index.mjs" absolute path',
      pkgOverrides: { exports: { '.': '/index.mjs' } },
    },
    {
      label: 'exports target "../index.mjs" parent traversal',
      pkgOverrides: { exports: { '.': '../index.mjs' } },
    },
    {
      label: 'exports empty string target ""',
      pkgOverrides: { exports: { '.': '' } },
    },
    {
      label: 'exports hash target "#internal" (invalid in exports; only valid in imports)',
      pkgOverrides: { exports: { '.': '#internal' } },
    },
    {
      label: 'exports pattern target with two * wildcards "./dist/*/*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './dist/*': './dist/*/*.mjs' } },
    },
    {
      label: 'exports pattern target with parent traversal "./dist/../*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './dist/*': './dist/../*.mjs' } },
    },
    {
      label: 'exports pattern target with empty-match .. traversal "./dist/..*/x.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './dist/*': './dist/..*/x.mjs' } },
    },
    {
      label: 'exports pattern target with dot segment "./dist/./*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './dist/*': './dist/./*.mjs' } },
    },
    {
      label: 'exports pattern target with double slash "./dist//*.mjs"',
      pkgOverrides: { exports: { '.': './index.mjs', './dist/*': './dist//*.mjs' } },
    },
    {
      label: 'exports pattern target with trailing slash "./dist/*.mjs/"',
      pkgOverrides: { exports: { '.': './index.mjs', './dist/*': './dist/*.mjs/' } },
    },
    {
      label: 'exports wildcard target under non-pattern root string "./tools/*.mjs"',
      pkgOverrides: { exports: './tools/*.mjs' },
    },
    {
      label: 'exports wildcard target under non-pattern subpath key { ".": "./tools/*.mjs" }',
      pkgOverrides: { exports: { '.': './tools/*.mjs' } },
    },
    {
      label: 'exports pattern key with two * wildcards "./a/*/*"',
      pkgOverrides: { exports: { '.': './index.mjs', './a/*/*': './a/*.mjs' } },
    },
    {
      label: 'exports mixing subpath and condition keys at same level',
      pkgOverrides: { exports: { '.': './index.mjs', import: './index.mjs' } },
    },

    // (c) Wildcards and invalid paths in main, module, pi.extensions
    {
      label: 'main with wildcard "./*.mjs"',
      pkgOverrides: { main: './*.mjs' },
    },
    {
      label: 'main with wildcard "tools/*.mjs"',
      pkgOverrides: { main: 'tools/*.mjs' },
    },
    {
      label: 'module with wildcard "./dist/*.mjs"',
      pkgOverrides: { module: './dist/*.mjs' },
    },
    {
      label: 'module missing concrete file "./missing-mod.mjs"',
      pkgOverrides: { module: './missing-mod.mjs' },
    },
    {
      label: 'pi.extensions string with wildcard "./ext/*.mjs"',
      pkgOverrides: { pi: { extensions: './ext/*.mjs' } },
    },
    {
      label: 'pi.extensions array with wildcard "./ext/*.mjs"',
      pkgOverrides: { pi: { extensions: ['./index.mjs', './ext/*.mjs'] } },
    },
  ]

  for (const tc of rejectedCases) {
    const archive = makeArchive({
      slot: 0,
      pkgOverrides: tc.pkgOverrides,
      extraEntries: tc.extraEntries ?? [],
    })
    assertRejectedEverywhere(t, archive, full0, tc.label, { expectedField: 'archive' })
  }

  // Positive control: optional ./ allowed on bin, main, module, pi.extensions when concrete
  // regular files exist, and valid ./ pattern targets under * export keys succeed!
  const validArchive = makeArchive({
    slot: 0,
    pkgOverrides: {
      main: 'index.mjs',
      module: 'adapter/pi-host.mjs',
      bin: { 'pi-uf': 'bin/cli.mjs', 'pi-uf-dot': './bin/cli2.mjs' },
      exports: {
        '.': { import: './index.mjs', default: './index.mjs' },
        './host': './adapter/pi-host.mjs',
        './dist/*': './dist/*.mjs',
        './private': null,
      },
      pi: { extensions: ['index.mjs', './adapter/pi-host.mjs'] },
    },
    extraEntries: [
      { name: 'package/bin/cli.mjs', content: '#!/usr/bin/env node\n' },
      { name: 'package/bin/cli2.mjs', content: '#!/usr/bin/env node\n' },
      { name: 'package/dist/entry.mjs', content: 'export const dist = true\n' },
    ],
  })
  assertAcceptedEverywhere(t, validArchive, full0, 'valid bin/main/module/pi.extensions + valid exports patterns')
})

// ---------------------------------------------------------------------------
// [3] Cross-pollination DSH R12 #10: Valid Node export with wildcard KEY and
// concrete VALUE ({"./aliases/*": "./shared.mjs"}) MUST NEVER be skipped —
// package/shared.mjs MUST exist as a regular file inside the archive!
// ---------------------------------------------------------------------------
test('DSH R12 #10: concrete target under wildcard export key ({"./aliases/*": "./shared.mjs"}) is enforced and never skipped', t => {
  const full0 = fullReceiptForSlot(0)

  // 1) Missing package/shared.mjs under {"./aliases/*": "./shared.mjs"} -> REJECTED!
  const missingShared = makeArchive({
    slot: 0,
    pkgOverrides: {
      exports: {
        '.': './index.mjs',
        './aliases/*': './shared.mjs',
      },
    },
  })
  assertRejectedEverywhere(
    t,
    missingShared,
    full0,
    'missing package/shared.mjs under wildcard export key "./aliases/*"',
    { expectedField: 'archive', expectedEntry: 'package/shared.mjs' },
  )

  // 2) Symlink package/shared.mjs under {"./aliases/*": "./shared.mjs"} -> REJECTED!
  const symlinkShared = makeArchive({
    slot: 0,
    pkgOverrides: {
      exports: {
        '.': './index.mjs',
        './aliases/*': './shared.mjs',
      },
    },
    extraEntries: [
      { name: 'package/shared.mjs', typeflag: '2', linkname: './index.mjs', content: '' },
    ],
  })
  assertRejectedEverywhere(
    t,
    symlinkShared,
    full0,
    'symlink package/shared.mjs under wildcard export key "./aliases/*"',
    { expectedField: 'archive', expectedEntry: 'package/shared.mjs' },
  )

  // 3) Nested conditional/array concrete target under wildcard export key missing on disk -> REJECTED!
  const missingNestedConcrete = makeArchive({
    slot: 0,
    pkgOverrides: {
      exports: {
        '.': './index.mjs',
        './aliases/*': {
          import: './dist/*.mjs',
          default: ['./index.mjs', './shared-fallback.mjs'],
        },
      },
    },
  })
  assertRejectedEverywhere(
    t,
    missingNestedConcrete,
    full0,
    'missing nested fallback concrete target under wildcard export key "./aliases/*"',
    { expectedField: 'archive', expectedEntry: 'package/shared-fallback.mjs' },
  )

  // 4) Concrete target under wildcard key missing required './' prefix -> REJECTED even if file exists!
  const bareConcreteUnderWildcard = makeArchive({
    slot: 0,
    pkgOverrides: {
      exports: {
        '.': './index.mjs',
        './aliases/*': 'shared.mjs',
      },
    },
    extraEntries: [
      { name: 'package/shared.mjs', content: 'export const shared = true\n' },
    ],
  })
  assertRejectedEverywhere(
    t,
    bareConcreteUnderWildcard,
    full0,
    'bare target "shared.mjs" without ./ under wildcard export key "./aliases/*"',
    { expectedField: 'archive' },
  )

  // 5) Positive control: {"./aliases/*": "./shared.mjs"} WITH regular package/shared.mjs -> ACCEPTED!
  const validWildcardConcrete = makeArchive({
    slot: 0,
    pkgOverrides: {
      exports: {
        '.': './index.mjs',
        './aliases/*': './shared.mjs',
        './mixed/*': {
          import: './dist/*.mjs',
          default: ['./shared.mjs'],
        },
        './blocked/*': null,
      },
    },
    extraEntries: [
      { name: 'package/shared.mjs', content: 'export const shared = true\n' },
      { name: 'package/dist/mixed.mjs', content: 'export const mixed = true\n' },
    ],
  })
  assertAcceptedEverywhere(
    t,
    validWildcardConcrete,
    full0,
    'valid {"./aliases/*": "./shared.mjs"} with package/shared.mjs present',
  )
})

// ---------------------------------------------------------------------------
// [4] Cross-pollination OC R9 #13 (P2): Reject file-as-ancestor and
// directory-vs-non-directory collisions in tar archives regardless of member
// order (e.g., package/README.md AND package/README.md/appendix.txt).
// ---------------------------------------------------------------------------
test('OC R9 #13: rejects file-as-ancestor and directory-vs-file collisions in tar archives regardless of member order', t => {
  const full0 = fullReceiptForSlot(0)

  const collisionCases = [
    {
      label: 'regular file package/README.md BEFORE child package/README.md/appendix.txt',
      extraEntries: [
        { name: 'package/README.md', content: '# readme\n' },
        { name: 'package/README.md/appendix.txt', content: 'child under file\n' },
      ],
    },
    {
      label: 'child package/README.md/appendix.txt BEFORE regular file package/README.md (reverse order)',
      extraEntries: [
        { name: 'package/README.md/appendix.txt', content: 'child under file\n' },
        { name: 'package/README.md', content: '# readme\n' },
      ],
    },
    {
      label: 'deeply nested file-as-ancestor package/a BEFORE package/a/b/c/d.txt',
      extraEntries: [
        { name: 'package/a', content: 'file at a\n' },
        { name: 'package/a/b/c/d.txt', content: 'deep child\n' },
      ],
    },
    {
      label: 'deeply nested child package/a/b/c/d.txt BEFORE file package/a (reverse order)',
      extraEntries: [
        { name: 'package/a/b/c/d.txt', content: 'deep child\n' },
        { name: 'package/a', content: 'file at a\n' },
      ],
    },
    {
      label: 'symlink package/sub BEFORE child package/sub/pwn.txt',
      extraEntries: [
        { name: 'package/sub', typeflag: '2', linkname: '../outside', content: '' },
        { name: 'package/sub/pwn.txt', content: 'escape via symlink ancestor\n' },
      ],
    },
    {
      label: 'explicit directory package/README.md/ colliding with regular file package/README.md',
      extraEntries: [
        { name: 'package/README.md/', typeflag: '5', content: '' },
        { name: 'package/README.md', content: '# readme\n' },
      ],
    },
    {
      label: 'regular file package/README.md colliding with explicit directory package/README.md/ (reverse order)',
      extraEntries: [
        { name: 'package/README.md', content: '# readme\n' },
        { name: 'package/README.md/', typeflag: '5', content: '' },
      ],
    },
    {
      label: 'explicit directory without trailing slash package/README.md colliding with regular file',
      extraEntries: [
        { name: 'package/README.md', content: '# readme\n' },
        { name: 'package/README.md', typeflag: '5', content: '' },
      ],
    },
    {
      label: 'non-canonical directory entry with double trailing slash package/docs//',
      extraEntries: [
        { name: 'package/docs//', typeflag: '5', content: '' },
      ],
    },
  ]

  for (const tc of collisionCases) {
    const archive = makeArchive({ slot: 0, extraEntries: tc.extraEntries })
    assertRejectedEverywhere(t, archive, full0, tc.label, { expectedField: 'archive' })
  }

  // Positive control: explicit directory entries (package/ and package/docs/) with regular child files succeed!
  const validWithExplicitDirs = makeArchive({
    slot: 0,
    extraEntries: [
      { name: 'package/', typeflag: '5', content: '' },
      { name: 'package/docs/', typeflag: '5', content: '' },
      { name: 'package/docs/guide.md', content: '# guide\n' },
    ],
  })
  assertAcceptedEverywhere(t, validWithExplicitDirs, full0, 'valid archive with explicit directory entries and child files')
})

// ---------------------------------------------------------------------------
// [5] Cross-pollination OC R9 #14 (P2): Root export "." and declared non-null
// subpaths MUST resolve under Node ESM runtime conditions { node, import, default }
// (ignoring non-runtime conditions such as "types", "require", "browser",
// honoring key order, nested conditions, explicit null blocks, and fallback arrays).
// ---------------------------------------------------------------------------
test('OC R9 #14: enforces loadable root "." and declared subpaths under Node ESM runtime conditions { node, import, default }', t => {
  const full0 = fullReceiptForSlot(0)

  const unloadableCases = [
    {
      label: 'exports["."] = { types: "./index.mjs" } (exact audit repro)',
      pkgOverrides: { exports: { '.': { types: './index.mjs' } } },
    },
    {
      label: 'top-level condition map { types: "./index.mjs" }',
      pkgOverrides: { exports: { types: './index.mjs' } },
    },
    {
      label: 'exports["."] = { require: "./index.mjs" } (CJS-only)',
      pkgOverrides: { exports: { '.': { require: './index.mjs' } } },
    },
    {
      label: 'exports["."] = { browser: "./index.mjs" } (non-Node condition)',
      pkgOverrides: { exports: { '.': { browser: './index.mjs' } } },
    },
    {
      label: 'exports["."] = { import: null, default: "./index.mjs" } (explicit null on matching condition blocks default)',
      pkgOverrides: { exports: { '.': { import: null, default: './index.mjs' } } },
    },
    {
      label: 'exports["."] = { node: { import: null }, default: "./index.mjs" } (nested null block)',
      pkgOverrides: { exports: { '.': { node: { import: null }, default: './index.mjs' } } },
    },
    {
      label: 'exports["."] = null (blocked root)',
      pkgOverrides: { exports: { '.': null } },
    },
    {
      label: 'exports = null (all exports blocked)',
      pkgOverrides: { exports: null },
    },
    {
      label: 'exports = {} (empty exports map without root ".")',
      pkgOverrides: { exports: {} },
    },
    {
      label: 'exports = [] (empty fallback array)',
      pkgOverrides: { exports: [] },
    },
    {
      label: 'exports["."] = [{ types: "./index.mjs" }] (fallback array with no runtime match)',
      pkgOverrides: { exports: { '.': [{ types: './index.mjs' }] } },
    },
    {
      label: 'subpath map omitting root "." altogether',
      pkgOverrides: { exports: { './host': './adapter/pi-host.mjs' } },
    },
    {
      label: 'non-null subpath "./host" with only non-runtime condition { types: ... }',
      pkgOverrides: { exports: { '.': './index.mjs', './host': { types: './adapter/pi-host.mjs' } } },
    },
    {
      label: 'pattern subpath "./dist/*" with only non-runtime condition { types: "./dist/*.d.ts" }',
      pkgOverrides: { exports: { '.': './index.mjs', './dist/*': { types: './dist/*.d.ts' } } },
    },
  ]

  for (const tc of unloadableCases) {
    const archive = makeArchive({ slot: 0, pkgOverrides: tc.pkgOverrides })
    assertRejectedEverywhere(t, archive, full0, tc.label, { expectedField: 'archive' })
  }

  // Positive control 1: nested conditions (node->require unmatched falls through to default; node->types ignored -> import matched),
  // plus intentional null subpath exclusion ("./private": null).
  const validNested = makeArchive({
    slot: 0,
    pkgOverrides: {
      exports: {
        '.': {
          types: './adapter/pi-host.mjs',
          node: { require: './adapter/pi-host.mjs' },
          default: './index.mjs',
        },
        './host': {
          node: { types: './index.mjs', import: './adapter/pi-host.mjs' },
        },
        './private': null,
      },
    },
  })
  assertAcceptedEverywhere(t, validNested, full0, 'nested Node ESM runtime conditions + null subpath exclusion')

  // Positive control 2: fallback array skips unmatched { types } and blocked { import: null } items to load "./index.mjs".
  const validFallbackArray = makeArchive({
    slot: 0,
    pkgOverrides: {
      exports: {
        '.': [{ types: './adapter/pi-host.mjs' }, { import: null }, './index.mjs'],
      },
    },
  })
  assertAcceptedEverywhere(t, validFallbackArray, full0, 'fallback array resolving to loadable "./index.mjs"')
})

// ---------------------------------------------------------------------------
// [6] Cross-pollination OC R9 #15 (P2): packLines() and publishPackArtifacts()
// MUST succeed cleanly under umask 0111 and 0177 (which strip execute/search
// bits from mkdtempSync/mkdirSync), never mutate caller process.umask(), and
// produce byte-identical .tgz SHA-256 digests matching umask 0022.
// ---------------------------------------------------------------------------
test('OC R9 #15: packLines succeeds under umask 0111 and 0177 with nested non-existent out dir and produces byte-identical digests to umask 0022', t => {
  if (process.platform === 'win32') return

  const base022 = makeTempDir(t, 'pi-r9-15-022-')
  const base111 = makeTempDir(t, 'pi-r9-15-111-')
  const base177 = makeTempDir(t, 'pi-r9-15-177-')
  const out022 = path.join(base022, 'nested', 'dist')
  const out111 = path.join(base111, 'nested', 'dist')
  const out177 = path.join(base177, 'nested', 'dist')

  const runPackUnderUmask = (umaskVal, slots, outDir, check = false) => {
    const script = `
      import assert from 'node:assert/strict'
      import { packLines, readPublishedPack } from ${JSON.stringify(packUrl)}
      process.umask(${umaskVal})
      const res = packLines(${JSON.stringify(slots)}, { out: ${JSON.stringify(outDir)}, check: ${JSON.stringify(check)} })
      const currentMask = process.umask()
      assert.equal(currentMask, ${umaskVal}, 'packLines must never mutate caller process.umask()')
      const snap = readPublishedPack(${JSON.stringify(outDir)}, { verify: true })
      assert.equal(snap.verified, true)
      process.stdout.write(JSON.stringify({ sums: res.sums, slots: snap.compatibility.map(r => r.slot) }))
    `
    const proc = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8' })
    assert.equal(proc.status, 0, 'umask ' + umaskVal.toString(8) + ' failed:\n' + (proc.stderr || proc.stdout))
    return JSON.parse(proc.stdout.trim().split('\n').at(-1))
  }

  const res022 = runPackUnderUmask(0o022, [0], out022)
  const res111 = runPackUnderUmask(0o111, [0], out111)
  const res177 = runPackUnderUmask(0o177, [0], out177)

  assert.deepEqual(res111.sums, res022.sums, 'umask 0111 must produce byte-identical .tgz SHA-256 to umask 0022')
  assert.deepEqual(res177.sums, res022.sums, 'umask 0177 must produce byte-identical .tgz SHA-256 to umask 0022')

  // Cross-umask --check verification under umask 0111 and 0022 must both succeed!
  runPackUnderUmask(0o111, [0], out111, true)
  runPackUnderUmask(0o022, [0], out111, true)
  runPackUnderUmask(0o111, [0], out022, true)

  // Partial repack adding slot 1 under umask 0111 must also succeed cleanly and leave WAL empty!
  const partial111 = runPackUnderUmask(0o111, [1], out111, false)
  assert.deepEqual(partial111.slots, [0, 1])
  assert.deepEqual(listWalEntries(out111), [])
})
