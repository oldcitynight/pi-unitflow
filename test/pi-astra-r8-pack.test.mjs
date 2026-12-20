// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { gunzipSync, gzipSync } from 'node:zlib'
import { spawnSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import manifest from '../package.json' with { type: 'json' }
import lines from '../compat/lines.json' with { type: 'json' }
import {
  packLines,
  publishPackArtifacts,
  recoverPackPublication,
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
const packCli = path.join(root, 'scripts', 'pack-line.mjs')
const packUrl = pathToFileURL(packCli).href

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

function fullReceiptForSlot(slot, packageVersion = '1.0.0.line.' + slot) {
  const line = lines[slot]
  return {
    ...structuredClone(line),
    packageVersion,
    peer: expectedPeerRange(line),
    protocol: { major: 1, minor: 0 },
    platforms: [...manifest.os],
  }
}

function tarHeader(name, size, { typeflag = '0', linkname = '', prefix = '', mode = 0o644, badChecksum = false } = {}) {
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
  if (prefix) hdr.write(prefix, 345, 155, 'utf8')
  let sum = 0
  for (let i = 0; i < 512; i++) sum += hdr[i]
  if (badChecksum) sum = (sum + 17) & 0o777777
  hdr.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  return hdr
}

function paxRecord(key, value) {
  const body = `${key}=${value}\n`
  const bodyBytes = Buffer.byteLength(body, 'utf8')
  let len = bodyBytes + 2
  while (true) {
    const line = `${len} ${body}`
    const total = Buffer.byteLength(line, 'utf8')
    if (total === len) return Buffer.from(line, 'utf8')
    len = total
  }
}

function makeTarFromEntries(entries, { eofZeroBlocks = 2, trailingBytes = null } = {}) {
  const chunks = []
  for (const entry of entries) {
    const body = Buffer.isBuffer(entry.content) ? entry.content : Buffer.from(entry.content ?? '', 'utf8')
    chunks.push(tarHeader(entry.name, body.length, entry))
    if (body.length > 0) {
      chunks.push(body)
      const pad = (512 - (body.length % 512)) % 512
      if (pad > 0) {
        const padBuf = Buffer.alloc(pad, 0)
        if (entry.corruptPadding) padBuf[pad - 1] = 0x5a
        chunks.push(padBuf)
      }
    }
  }
  if (eofZeroBlocks > 0) {
    chunks.push(Buffer.alloc(eofZeroBlocks * 512, 0))
  }
  if (trailingBytes) {
    chunks.push(Buffer.isBuffer(trailingBytes) ? trailingBytes : Buffer.from(trailingBytes))
  }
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

function makeValidEntries(slot, packageVersion = '1.0.0.line.' + slot, { pkgOverrides = {}, compatOverrides = {}, extraEntries = [] } = {}) {
  const pkg = makeBasePkg(slot, packageVersion, pkgOverrides)
  const compat = { ...fullReceiptForSlot(slot, packageVersion), ...compatOverrides }
  return [
    { name: 'package/package.json', content: JSON.stringify(pkg, null, 2) + '\n' },
    { name: 'package/PI-COMPATIBILITY.json', content: JSON.stringify(compat, null, 2) + '\n' },
    { name: 'package/index.mjs', content: 'export default function ext() {}\n' },
    { name: 'package/adapter/pi-host.mjs', content: 'export const host = true\n' },
    { name: 'package/README.md', content: '# pi-unitflow\n' },
    ...extraEntries,
  ]
}

function assertRejectedEverywhere(t, archiveBytes, receipt, label, { expectedField } = {}) {
  const tar0 = 'pi-unitflow-' + receipt.packageVersion + '.tgz'
  const digest = sha256(archiveBytes)
  const matches = err => err?.code === 'PACK_INTEGRITY_MISMATCH' && (!expectedField || err?.field === expectedField)

  // 1) Verified read on published pack directory
  const outRead = makeTempDir(t, 'pi-r8-read-')
  fs.writeFileSync(path.join(outRead, tar0), archiveBytes)
  fs.writeFileSync(path.join(outRead, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt], null, 2) + '\n')
  fs.writeFileSync(path.join(outRead, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: digest }, null, 2) + '\n')
  assert.throws(
    () => readPublishedPack(outRead, { verify: true }),
    matches,
    'readPublishedPack({ verify: true }) must reject ' + label,
  )

  // 2) Staged publication via publishPackArtifacts()
  const outPub = makeTempDir(t, 'pi-r8-pub-')
  const stagePub = makeTempDir(t, 'pi-r8-stage-')
  fs.writeFileSync(path.join(stagePub, tar0), archiveBytes)
  assert.throws(
    () => publishPackArtifacts(outPub, stagePub, { [tar0]: digest }, [receipt]),
    matches,
    'publishPackArtifacts() must reject staged ' + label,
  )
  assert.equal(fs.existsSync(path.join(outPub, tar0)), false, 'rejected archive must not be published: ' + label)
  assert.deepEqual(listWalEntries(outPub), [], 'WAL must stay clean on rejected staged archive: ' + label)
}

// ---------------------------------------------------------------------------
// [1] Pi R8 #15 (P2): Pack verifier MUST reject duplicate tar members AND
// equivalent / non-canonical pathnames (package/./package.json, ./package/...,
// duplicate package/README.md, //, trailing /, .., absolute, \, NUL).
// ---------------------------------------------------------------------------
test('Pi R8 #15: rejects duplicate tar members and non-canonical or equivalent pathnames in both publishPackArtifacts and readPublishedPack', t => {
  const receipt0 = fullReceiptForSlot(0)
  const receipt1 = fullReceiptForSlot(1)
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const valid0 = gzipSync(makeTarFromEntries(makeValidEntries(0)))
  const valid1 = gzipSync(makeTarFromEntries(makeValidEntries(1)))

  const baseEntries = makeValidEntries(0)
  const badArchives = [
    {
      label: 'package/package.json + package/./package.json (exact audit repro)',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: 'package/./package.json', content: JSON.stringify({ name: 'evil', version: '9.9.9' }) },
      ])),
    },
    {
      label: 'package/package.json + ./package/package.json (leading ./ equivalent)',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: './package/package.json', content: JSON.stringify({ name: 'evil', version: '9.9.9' }) },
      ])),
    },
    {
      label: 'duplicate non-manifest package/README.md (exact audit repro)',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: 'package/README.md', content: '# shadowed readme\n' },
      ])),
    },
    {
      label: 'equivalent non-manifest ./package/README.md + package/README.md',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: './package/README.md', content: '# shadowed readme\n' },
      ])),
    },
    {
      label: 'non-manifest package/./README.md',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: 'package/./README.md', content: '# dot-segment readme\n' },
      ])),
    },
    {
      label: 'single non-canonical member containing /./',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: 'package/./notes.txt', content: 'dot-segment\n' },
      ])),
    },
    {
      label: 'double leading ././',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: '././package/notes.txt', content: 'double-dot\n' },
      ])),
    },
    {
      label: 'double slash package//notes.txt',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: 'package//notes.txt', content: 'double-slash\n' },
      ])),
    },
    {
      label: 'trailing slash package/notes.txt/',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: 'package/notes.txt/', content: 'trailing-slash\n' },
      ])),
    },
    {
      label: 'parent traversal package/sub/../notes.txt',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: 'package/sub/../notes.txt', content: 'traversal\n' },
      ])),
    },
    {
      label: 'absolute path /package/notes.txt',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: '/package/notes.txt', content: 'abs\n' },
      ])),
    },
    {
      label: 'backslash path package\\notes.txt',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: 'package\\notes.txt', content: 'backslash\n' },
      ])),
    },
    {
      label: 'PAX non-canonical path=package/./package.json',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: 'PaxHeader/shadow', typeflag: 'x', content: paxRecord('path', 'package/./package.json') },
        { name: 'package/placeholder', content: '{"evil":true}\n' },
      ])),
    },
    {
      label: 'PAX path with embedded NUL byte',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: 'PaxHeader/nul', typeflag: 'x', content: paxRecord('path', 'package/ok.txt\0evil') },
        { name: 'package/placeholder', content: 'nul\n' },
      ])),
    },
    {
      label: 'GNU LongName duplicate package/README.md',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: '././@LongLink', typeflag: 'L', content: Buffer.from('package/README.md\0', 'utf8') },
        { name: 'package/ignored', content: 'gnu dup\n' },
      ])),
    },
    {
      label: 'USTAR prefix with trailing slash creating package//notes.txt',
      bytes: gzipSync(makeTarFromEntries([
        ...baseEntries,
        { name: 'notes.txt', prefix: 'package/', content: 'prefix-slash\n' },
      ])),
    },
  ]

  for (const tc of badArchives) {
    assertRejectedEverywhere(t, tc.bytes, receipt0, tc.label)
  }

  // Also reject duplicate-member retained archive during partial repack of slot 1!
  const outRetained = makeTempDir(t, 'pi-r8-15-ret-')
  const dupArchive = badArchives[0].bytes
  fs.writeFileSync(path.join(outRetained, tar0), dupArchive)
  fs.writeFileSync(path.join(outRetained, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0], null, 2) + '\n')
  fs.writeFileSync(path.join(outRetained, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: sha256(dupArchive) }, null, 2) + '\n')
  const stage1 = makeTempDir(t, 'pi-r8-15-s1-')
  fs.writeFileSync(path.join(stage1, tar1), valid1)
  assert.throws(
    () => publishPackArtifacts(outRetained, stage1, { [tar1]: sha256(valid1) }, [receipt1]),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )
  assert.equal(fs.existsSync(path.join(outRetained, tar1)), false)

  // Positive control: clean canonical archive succeeds in both publishPackArtifacts and readPublishedPack!
  const outOk = makeTempDir(t, 'pi-r8-15-ok-')
  const stageOk = makeTempDir(t, 'pi-r8-15-ok-stage-')
  fs.writeFileSync(path.join(stageOk, tar0), valid0)
  publishPackArtifacts(outOk, stageOk, { [tar0]: sha256(valid0) }, [receipt0])
  assert.equal(readPublishedPack(outOk, { verify: true }).verified, true)
})

// ---------------------------------------------------------------------------
// [2] Cross-pollination OC R8 #10 (P2): Strict pack verification checks that
// EVERY declared concrete entry point in package.json (main, exports walking
// strings/objects/arrays skipping * wildcards, bin, pi.extensions) exists as
// a regular file member in the archive.
// ---------------------------------------------------------------------------
test('OC R8 #10: rejects archives missing declared main, exports, bin, or pi.extensions entry points (or non-regular entry points)', t => {
  const receipt0 = fullReceiptForSlot(0)
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'

  const makeEntryArchive = ({ pkgOverrides = {}, omitPaths = [], replaceWithSymlink = null, extraEntries = [] }) => {
    const entries = makeValidEntries(0, '1.0.0.line.0', { pkgOverrides, extraEntries })
      .filter(e => !omitPaths.includes(e.name))
    if (replaceWithSymlink) {
      entries.push({ name: replaceWithSymlink, typeflag: '2', linkname: './README.md', content: '' })
    }
    return gzipSync(makeTarFromEntries(entries))
  }

  const missingEntryCases = [
    {
      label: 'missing main ./index.mjs',
      bytes: makeEntryArchive({ omitPaths: ['package/index.mjs'] }),
    },
    {
      label: 'main ./index.mjs replaced by symlink',
      bytes: makeEntryArchive({ omitPaths: ['package/index.mjs'], replaceWithSymlink: 'package/index.mjs' }),
    },
    {
      label: 'missing exports subpath ./adapter/pi-host.mjs',
      bytes: makeEntryArchive({ omitPaths: ['package/adapter/pi-host.mjs'] }),
    },
    {
      label: 'missing string exports target',
      bytes: makeEntryArchive({ pkgOverrides: { exports: './missing-root.mjs' } }),
    },
    {
      label: 'missing nested conditional object exports target',
      bytes: makeEntryArchive({
        pkgOverrides: {
          exports: {
            '.': {
              import: { default: './index.mjs' },
              node: './missing-node-entry.mjs',
            },
          },
        },
      }),
    },
    {
      label: 'missing fallback array exports target',
      bytes: makeEntryArchive({
        pkgOverrides: {
          exports: {
            '.': ['./index.mjs', './missing-fallback.mjs'],
          },
        },
      }),
    },
    {
      label: 'missing bin string target',
      bytes: makeEntryArchive({ pkgOverrides: { bin: './bin/cli.mjs' } }),
    },
    {
      label: 'missing bin object target',
      bytes: makeEntryArchive({ pkgOverrides: { bin: { 'pi-uf': './bin/cli.mjs' } } }),
    },
    {
      label: 'missing pi.extensions entry target',
      bytes: makeEntryArchive({ pkgOverrides: { pi: { extensions: ['./index.mjs', './ext-missing.mjs'] } } }),
    },
    {
      label: 'unsafe traversal target in exports',
      bytes: makeEntryArchive({ pkgOverrides: { exports: { '.': '../escape.mjs' } } }),
    },
    {
      label: 'unsafe absolute target in main',
      bytes: makeEntryArchive({ pkgOverrides: { main: '/etc/passwd' } }),
    },
  ]

  for (const tc of missingEntryCases) {
    assertRejectedEverywhere(t, tc.bytes, receipt0, tc.label, { expectedField: 'archive' })
  }

  // Positive control: all declared main, nested/array exports (with * wildcard and null), bin object,
  // and pi.extensions present as regular files MUST pass both publishPackArtifacts and readPublishedPack!
  const okArchive = makeEntryArchive({
    pkgOverrides: {
      main: './index.mjs',
      exports: {
        '.': { import: ['./index.mjs', './adapter/pi-host.mjs'], default: './index.mjs' },
        './sub/*': './sub/*.mjs',
        './private': null,
      },
      bin: { 'pi-uf': './bin/cli.mjs' },
      pi: { extensions: ['./index.mjs'] },
    },
    extraEntries: [
      { name: 'package/bin/cli.mjs', content: '#!/usr/bin/env node\n' },
      { name: 'package/sub/helper.mjs', content: 'export const sub = true\n' },
    ],
  })
  const outOk = makeTempDir(t, 'pi-r8-10-ok-')
  const stageOk = makeTempDir(t, 'pi-r8-10-stage-')
  fs.writeFileSync(path.join(stageOk, tar0), okArchive)
  publishPackArtifacts(outOk, stageOk, { [tar0]: sha256(okArchive) }, [receipt0])
  assert.equal(readPublishedPack(outOk, { verify: true }).verified, true)
})

// ---------------------------------------------------------------------------
// [3] Cross-pollination OC R8 #11 & DSH R11 #11 (P2): Full canonical deep
// comparison between embedded compatibility receipt, outer catalog row, and
// source compat/lines.json spec (no mismatched, omitted, or extra keys).
// ---------------------------------------------------------------------------
test('OC R8 #11 & DSH R11 #11: enforces full canonical recursive deep equality between embedded compatibility receipt, outer catalog row, and source line spec', t => {
  const full0 = fullReceiptForSlot(0)
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'

  const makeArchiveWithCompat = (embeddedCompatObj, pkgOverrides = {}) => {
    const pkg = makeBasePkg(0, '1.0.0.line.0', pkgOverrides)
    return gzipSync(makeTarFromEntries([
      { name: 'package/package.json', content: JSON.stringify(pkg, null, 2) + '\n' },
      { name: 'package/PI-COMPATIBILITY.json', content: JSON.stringify(embeddedCompatObj, null, 2) + '\n' },
      { name: 'package/index.mjs', content: 'export default function ext() {}\n' },
      { name: 'package/adapter/pi-host.mjs', content: 'export const host = true\n' },
    ]))
  }

  const mismatchCases = [
    {
      label: 'embedded protocol.major 2 vs outer 1 (exact repro)',
      embedded: { ...structuredClone(full0), protocol: { major: 2, minor: 0 } },
      outer: structuredClone(full0),
      field: 'protocol',
    },
    {
      label: 'embedded protocol extra nested key',
      embedded: { ...structuredClone(full0), protocol: { major: 1, minor: 0, extra: true } },
      outer: structuredClone(full0),
      field: 'protocol',
    },
    {
      label: 'embedded omits protocol while outer includes protocol',
      embedded: (() => { const c = structuredClone(full0); delete c.protocol; return c })(),
      outer: structuredClone(full0),
      field: 'protocol',
    },
    {
      label: 'outer omits protocol while embedded includes protocol',
      embedded: structuredClone(full0),
      outer: (() => { const c = structuredClone(full0); delete c.protocol; return c })(),
      field: 'protocol',
    },
    {
      label: 'embedded stripped to slot+packageVersion while outer is full receipt',
      embedded: { slot: 0, packageVersion: '1.0.0.line.0' },
      outer: structuredClone(full0),
    },
    {
      label: 'embedded tampered nested features flag',
      embedded: (() => { const c = structuredClone(full0); c.features['1.10.0'].executionMode = false; return c })(),
      outer: structuredClone(full0),
      field: 'features',
    },
    {
      label: 'embedded unexpected extra key hostPatches',
      embedded: { ...structuredClone(full0), hostPatches: { '1.10.0': ['fake'] } },
      outer: structuredClone(full0),
      field: 'hostPatches',
    },
    {
      label: 'outer unexpected extra key hostPatches',
      embedded: structuredClone(full0),
      outer: { ...structuredClone(full0), hostPatches: { '1.10.0': ['fake'] } },
      field: 'hostPatches',
    },
    {
      label: 'both outer and embedded share bogus extra key hostPatches',
      embedded: { ...structuredClone(full0), hostPatches: { '1.10.0': ['fake'] } },
      outer: { ...structuredClone(full0), hostPatches: { '1.10.0': ['fake'] } },
      field: 'hostPatches',
    },
    {
      label: 'embedded tampered line identifier (wrong slot)',
      embedded: { ...structuredClone(full0), line: 9 },
      outer: { ...structuredClone(full0), line: 9 },
      field: 'line',
    },
    {
      label: 'embedded tampered hostRange',
      embedded: { ...structuredClone(full0), hostRange: '>=0.0.0' },
      outer: { ...structuredClone(full0), hostRange: '>=0.0.0' },
      field: 'hostRange',
    },
    {
      label: 'outer has line: 0 absent from embedded',
      embedded: structuredClone(full0),
      outer: { ...structuredClone(full0), line: 0 },
      field: 'line',
    },
    {
      label: 'embedded package.json os contradicts manifest.os',
      embedded: structuredClone(full0),
      outer: structuredClone(full0),
      pkgOverrides: { os: ['linux'] },
      field: 'platforms',
    },
  ]

  for (const tc of mismatchCases) {
    const bytes = makeArchiveWithCompat(tc.embedded, tc.pkgOverrides)
    assertRejectedEverywhere(t, bytes, tc.outer, tc.label, { expectedField: tc.field })
  }

  // Positive control: full deep-equal embedded + outer (with outer-only digest fields) passes!
  const goodBytes = makeArchiveWithCompat(structuredClone(full0))
  const goodDigest = sha256(goodBytes)
  const outOk = makeTempDir(t, 'pi-r8-11-ok-')
  const stageOk = makeTempDir(t, 'pi-r8-11-stage-')
  fs.writeFileSync(path.join(stageOk, tar0), goodBytes)
  publishPackArtifacts(outOk, stageOk, { [tar0]: goodDigest }, [{
    ...structuredClone(full0),
    size: goodBytes.length,
    sha256: goodDigest,
  }])
  const snap = readPublishedPack(outOk, { verify: true })
  assert.equal(snap.verified, true)
  assert.deepEqual(snap.archives[tar0].embedded.compatibility, full0)
})

// ---------------------------------------------------------------------------
// [4] Cross-pollination OC R8 #12 & DSH R11 #10 (P2): Full tar member checksum
// scan through EOF (never breaking early once manifests are read) & mandatory
// >= 2 consecutive 512-byte zero EOF blocks with strictly zero trailing bytes.
// ---------------------------------------------------------------------------
test('OC R8 #12 & DSH R11 #10: validates EVERY tar member checksum through EOF and requires >= 2 consecutive 512-byte zero EOF blocks', t => {
  const receipt0 = fullReceiptForSlot(0)
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const validEntries = makeValidEntries(0)

  const corruptTarCases = [
    {
      label: 'corrupt header checksum on trailing member AFTER package.json and PI-COMPATIBILITY.json',
      bytes: gzipSync(makeTarFromEntries([
        ...validEntries,
        { name: 'package/trailing-corrupt.txt', content: 'corrupt tail\n', badChecksum: true },
      ])),
    },
    {
      label: '0 zero EOF blocks (tar ends immediately after last member)',
      bytes: gzipSync(makeTarFromEntries(validEntries, { eofZeroBlocks: 0 })),
    },
    {
      label: 'only 1 zero 512-byte EOF block (strictly requires >= 2)',
      bytes: gzipSync(makeTarFromEntries(validEntries, { eofZeroBlocks: 1 })),
    },
    {
      label: '1 zero block followed by non-zero trailing block',
      bytes: gzipSync(makeTarFromEntries(validEntries, {
        eofZeroBlocks: 1,
        trailingBytes: Buffer.alloc(512, 0x41),
      })),
    },
    {
      label: '2 zero blocks followed by non-zero trailing 512-byte block',
      bytes: gzipSync(makeTarFromEntries(validEntries, {
        eofZeroBlocks: 2,
        trailingBytes: Buffer.alloc(512, 0x42),
      })),
    },
    {
      label: 'misaligned tar stream (+1 trailing zero byte after 2 zero blocks)',
      bytes: gzipSync(makeTarFromEntries(validEntries, {
        eofZeroBlocks: 2,
        trailingBytes: Buffer.alloc(1, 0),
      })),
    },
    {
      label: 'non-zero byte inside member 512-byte data padding',
      bytes: gzipSync(makeTarFromEntries([
        ...validEntries,
        { name: 'package/padded.txt', content: 'hi', corruptPadding: true },
      ])),
    },
  ]

  for (const tc of corruptTarCases) {
    assertRejectedEverywhere(t, tc.bytes, receipt0, tc.label, { expectedField: 'archive' })
  }

  // Positive control: 2 zero blocks AND 4 zero blocks (extra strictly-zero EOF padding) both pass!
  for (const eofZeroBlocks of [2, 4]) {
    const okBytes = gzipSync(makeTarFromEntries(validEntries, { eofZeroBlocks }))
    const outOk = makeTempDir(t, 'pi-r8-12-ok-')
    const stageOk = makeTempDir(t, 'pi-r8-12-stage-')
    fs.writeFileSync(path.join(stageOk, tar0), okBytes)
    publishPackArtifacts(outOk, stageOk, { [tar0]: sha256(okBytes) }, [receipt0])
    assert.equal(readPublishedPack(outOk, { verify: true }).verified, true)
  }
})

// ---------------------------------------------------------------------------
// [5] Cross-pollination OC R8 #13 (P2): Fresh-build .tgz digest MUST be
// independent of caller umask (0o077 vs 0o022 vs 0o002), normalizing all staged
// directory/file permissions before running npm pack.
// ---------------------------------------------------------------------------
test('OC R8 #13: packLines produces byte-identical .tgz SHA-256 digests under umask 0077, 0022, and 0002 with 0644 manifest modes', t => {
  if (process.platform === 'win32') return

  const out077 = makeTempDir(t, 'pi-r8-13-077-')
  const out022 = makeTempDir(t, 'pi-r8-13-022-')
  const out002 = makeTempDir(t, 'pi-r8-13-002-')

  const runUnderUmask = (umaskVal, outDir, check = false) => {
    const script = `
      import { packLines } from ${JSON.stringify(packUrl)}
      process.umask(${umaskVal})
      const res = packLines([0], { out: ${JSON.stringify(outDir)}, check: ${JSON.stringify(check)} })
      process.stdout.write(JSON.stringify(res.sums))
    `
    const res = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8' })
    assert.equal(res.status, 0, res.stderr || res.stdout)
    const linesOut = res.stdout.trim().split('\n')
    return JSON.parse(linesOut.at(-1))
  }

  const sums077 = runUnderUmask(0o077, out077)
  const sums022 = runUnderUmask(0o022, out022)
  const sums002 = runUnderUmask(0o002, out002)

  assert.deepEqual(sums077, sums022, 'umask 0077 and 0022 must produce identical .tgz SHA-256 digests')
  assert.deepEqual(sums077, sums002, 'umask 0077 and 0002 must produce identical .tgz SHA-256 digests')

  // Cross-umask --check verification must also succeed in both directions!
  runUnderUmask(0o022, out077, true)
  runUnderUmask(0o077, out022, true)

  // Verify raw tar header modes inside the 0077 tarball: package.json and PI-COMPATIBILITY.json must be 0644 (not 0600)!
  const tarName = Object.keys(sums077)[0]
  const tarBytes = gunzipSync(fs.readFileSync(path.join(out077, tarName)))
  const seenModes = new Map()
  let offset = 0
  while (offset + 512 <= tarBytes.length) {
    const hdr = tarBytes.subarray(offset, offset + 512)
    if (hdr.every(b => b === 0)) break
    const name = hdr.subarray(0, 100).toString('utf8').replace(/\0.*$/, '')
    const mode = Number.parseInt(hdr.subarray(100, 108).toString('ascii').replace(/\0.*$/, '').trim(), 8)
    const size = Number.parseInt(hdr.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim() || '0', 8)
    seenModes.set(name, mode)
    offset += 512 + Math.ceil(size / 512) * 512
  }
  assert.equal(seenModes.get('package/package.json'), 0o644, 'generated package.json mode must be normalized to 0644 even under umask 0077')
  assert.equal(seenModes.get('package/PI-COMPATIBILITY.json'), 0o644, 'generated PI-COMPATIBILITY.json mode must be normalized to 0644 even under umask 0077')
})

// ---------------------------------------------------------------------------
// [6] Cross-pollination OC R8 #14 (P2): Initial WAL naming stageDir & backupDir
// is published BEFORE creating/populating either dir, AND recovery sweeps any
// untracked UUID-scoped orphan .pack-stage-*/.pack-staging-*/.pack-backup-*
// dirs cleanly and syncs outDir (while preserving unrelated user dirs & symlinks).
// ---------------------------------------------------------------------------
test('OC R8 #14: publishes initial WAL before mkdirSync(stageDir/backupDir), handles pre-WAL crash cleanly, and sweeps untracked orphan publisher dirs', t => {
  if (process.platform === 'win32') return

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const receipt0 = fullReceiptForSlot(0)
  const v1Bytes = gzipSync(makeTarFromEntries(makeValidEntries(0)))
  const v2Bytes = gzipSync(makeTarFromEntries(makeValidEntries(0, '1.0.0.line.0', {
    extraEntries: [{ name: 'package/v2.txt', content: 'gen2\n' }],
  })))
  const v1Sum = sha256(v1Bytes)
  const v2Sum = sha256(v2Bytes)

  const tempV1 = makeTempDir(t, 'pi-r8-14-v1-')
  const tempV2 = makeTempDir(t, 'pi-r8-14-v2-')
  fs.writeFileSync(path.join(tempV1, tar0), v1Bytes)
  fs.writeFileSync(path.join(tempV2, tar0), v2Bytes)

  // Part A: Verify initial .pack-tx.json rename & sync happen BEFORE mkdirSync(stageDir) and mkdirSync(backupDir),
  //         AND SIGKILL right after mkdirSync(stageDir) leaves an explicit WAL that recovers cleanly!
  const outOrder = makeTempDir(t, 'pi-r8-14-order-')
  publishPackArtifacts(outOrder, tempV1, { [tar0]: v1Sum }, [receipt0])

  const orderProbe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { publishPackArtifacts } from ${JSON.stringify(packUrl)}

    const out = ${JSON.stringify(outOrder)}
    const tempV2 = ${JSON.stringify(tempV2)}
    const tar0 = ${JSON.stringify(tar0)}
    const v2Sum = ${JSON.stringify(v2Sum)}
    const receipt0 = ${JSON.stringify(receipt0)}

    const origRename = fs.renameSync
    const origMkdir = fs.mkdirSync
    const trace = []

    fs.renameSync = (from, to) => {
      const res = origRename(from, to)
      if (path.dirname(String(to)) === out && path.basename(String(to)) === '.pack-tx.json') {
        const tx = JSON.parse(fs.readFileSync(to, 'utf8'))
        trace.push('wal:' + tx.phase)
      }
      return res
    }
    fs.mkdirSync = (p, opts) => {
      const s = String(p)
      if (path.dirname(s) === out) {
        const base = path.basename(s)
        if (base.startsWith('.pack-stage-')) trace.push('mkdir:stage')
        if (base.startsWith('.pack-backup-')) trace.push('mkdir:backup')
      }
      return origMkdir(p, opts)
    }

    publishPackArtifacts(out, tempV2, { [tar0]: v2Sum }, [receipt0])
    const firstWalIdx = trace.indexOf('wal:PREPARING')
    const stageIdx = trace.indexOf('mkdir:stage')
    const backupIdx = trace.indexOf('mkdir:backup')
    assert.ok(firstWalIdx !== -1 && stageIdx !== -1 && backupIdx !== -1, 'expected WAL, stage, backup events: ' + JSON.stringify(trace))
    assert.ok(firstWalIdx < stageIdx, 'initial WAL MUST be published BEFORE mkdirSync(stageDir): ' + JSON.stringify(trace))
    assert.ok(firstWalIdx < backupIdx, 'initial WAL MUST be published BEFORE mkdirSync(backupDir): ' + JSON.stringify(trace))
  `
  const orderRes = spawnSync(process.execPath, ['--input-type=module', '-e', orderProbe], { encoding: 'utf8' })
  assert.equal(orderRes.status, 0, orderRes.stderr || orderRes.stdout)

  // Part B: Real SIGKILL right after mkdirSync(stageDir) (before backupDir created) -> WAL is already present & recovers cleanly!
  const outKillStage = makeTempDir(t, 'pi-r8-14-killstage-')
  publishPackArtifacts(outKillStage, tempV1, { [tar0]: v1Sum }, [receipt0])
  const killStageScript = `
    import fs from 'node:fs'
    import path from 'node:path'
    import { publishPackArtifacts } from ${JSON.stringify(packUrl)}
    const out = ${JSON.stringify(outKillStage)}
    const origMkdir = fs.mkdirSync
    fs.mkdirSync = (p, opts) => {
      const res = origMkdir(p, opts)
      if (path.dirname(String(p)) === out && path.basename(String(p)).startsWith('.pack-stage-')) {
        process.kill(process.pid, 'SIGKILL')
      }
      return res
    }
    publishPackArtifacts(out, ${JSON.stringify(tempV2)}, ${JSON.stringify({ [tar0]: v2Sum })}, ${JSON.stringify([receipt0])})
  `
  const killStageRes = spawnSync(process.execPath, ['--input-type=module', '-e', killStageScript], { encoding: 'utf8' })
  assert.equal(killStageRes.signal, 'SIGKILL')
  assert.equal(fs.existsSync(path.join(outKillStage, '.pack-tx.json')), true, 'WAL must already exist when crash hits during mkdirSync(stageDir)')
  const recKillStage = recoverPackPublication(outKillStage)
  assert.equal(recKillStage.recovered, true)
  assert.deepEqual(listWalEntries(outKillStage), [])
  assert.deepEqual(fs.readFileSync(path.join(outKillStage, tar0)), v1Bytes)

  // Part C: Real SIGKILL BEFORE initial WAL rename (leaving .pack-tx.json.staging.<uuid>):
  //         Zero stageDir/backupDir created, and recovery sweeps the staging file and syncs outDir!
  const outPreWal = makeTempDir(t, 'pi-r8-14-prewal-')
  publishPackArtifacts(outPreWal, tempV1, { [tar0]: v1Sum }, [receipt0])
  const killPreWalScript = `
    import fs from 'node:fs'
    import path from 'node:path'
    import { publishPackArtifacts } from ${JSON.stringify(packUrl)}
    const out = ${JSON.stringify(outPreWal)}
    const origRename = fs.renameSync
    fs.renameSync = (from, to) => {
      if (path.dirname(String(to)) === out && path.basename(String(to)) === '.pack-tx.json') {
        process.kill(process.pid, 'SIGKILL')
      }
      return origRename(from, to)
    }
    publishPackArtifacts(out, ${JSON.stringify(tempV2)}, ${JSON.stringify({ [tar0]: v2Sum })}, ${JSON.stringify([receipt0])})
  `
  const killPreWalRes = spawnSync(process.execPath, ['--input-type=module', '-e', killPreWalScript], { encoding: 'utf8' })
  assert.equal(killPreWalRes.signal, 'SIGKILL')
  const entriesBefore = fs.readdirSync(outPreWal)
  assert.equal(entriesBefore.some(n => n.startsWith('.pack-stage-') || n.startsWith('.pack-backup-')), false, 'no stage/backup dirs may exist before first WAL rename')
  assert.equal(entriesBefore.some(n => n.startsWith('.pack-tx.json.staging.')), true)
  const recPreWal = recoverPackPublication(outPreWal)
  assert.equal(recPreWal.recovered, true)
  assert.equal(recPreWal.cleanedOrphans, 1)
  assert.deepEqual(listWalEntries(outPreWal), [])
  assert.equal(readPublishedPack(outPreWal, { verify: true }).verified, true)

  // Part D: Untracked orphan UUID-scoped .pack-stage-*/.pack-staging-*/.pack-backup-* dirs with NO active WAL
  //         are swept cleanly + outDir synced, while unrelated user dirs AND external symlink targets stay untouched!
  const outOrphans = makeTempDir(t, 'pi-r8-14-orphans-')
  const outsideDir = makeTempDir(t, 'pi-r8-14-outside-')
  const outsideKeep = path.join(outsideDir, 'precious.txt')
  fs.writeFileSync(outsideKeep, 'must-survive')
  publishPackArtifacts(outOrphans, tempV1, { [tar0]: v1Sum }, [receipt0])

  const orphanStageUuid = '.pack-stage-' + randomUUID()
  const orphanStagingUuid = '.pack-staging-' + randomUUID()
  const orphanBackupUuid = '.pack-backup-' + randomUUID()
  const orphanHexStage = '.pack-stage-' + randomUUID().replaceAll('-', '')
  const symlinkOrphan = '.pack-stage-' + randomUUID()
  const userBackup = '.pack-backup-before-upgrade'
  const userStage = '.pack-stage-user-draft'

  for (const name of [orphanStageUuid, orphanStagingUuid, orphanBackupUuid, orphanHexStage, userBackup, userStage]) {
    fs.mkdirSync(path.join(outOrphans, name))
    fs.writeFileSync(path.join(outOrphans, name, 'data.txt'), name)
  }
  fs.symlinkSync(outsideDir, path.join(outOrphans, symlinkOrphan))

  const recOrphans = recoverPackPublication(outOrphans)
  assert.equal(recOrphans.recovered, true)
  assert.equal(recOrphans.cleanedOrphans, 4)
  for (const name of [orphanStageUuid, orphanStagingUuid, orphanBackupUuid, orphanHexStage]) {
    assert.equal(fs.existsSync(path.join(outOrphans, name)), false, 'orphan publisher dir must be swept: ' + name)
  }
  assert.equal(fs.readFileSync(path.join(outOrphans, userBackup, 'data.txt'), 'utf8'), userBackup)
  assert.equal(fs.readFileSync(path.join(outOrphans, userStage, 'data.txt'), 'utf8'), userStage)
  assert.equal(fs.readFileSync(outsideKeep, 'utf8'), 'must-survive', 'symlink target outside outDir must never be deleted')
  fs.unlinkSync(path.join(outOrphans, symlinkOrphan))

  // Part E: Explicit STAGING WAL record naming stagingDir + backupDir recovers cleanly without mutating targets!
  const outStagingWal = makeTempDir(t, 'pi-r8-14-stagingwal-')
  publishPackArtifacts(outStagingWal, tempV1, { [tar0]: v1Sum }, [receipt0])
  const stgId = randomUUID()
  const stgDir = '.pack-staging-' + stgId
  const bkpDir = '.pack-backup-' + stgId
  fs.mkdirSync(path.join(outStagingWal, stgDir))
  fs.mkdirSync(path.join(outStagingWal, bkpDir))
  fs.writeFileSync(path.join(outStagingWal, '.pack-tx.json'), JSON.stringify({
    version: 1,
    txId: stgId,
    phase: 'STAGING',
    stagingDir: stgDir,
    backupDir: bkpDir,
    targets: [],
  }, null, 2) + '\n')
  const recStg = recoverPackPublication(outStagingWal)
  assert.equal(recStg.recovered, true)
  assert.equal(recStg.action, 'roll-back')
  assert.deepEqual(listWalEntries(outStagingWal), [])
  assert.deepEqual(fs.readFileSync(path.join(outStagingWal, tar0)), v1Bytes)
})

// ---------------------------------------------------------------------------
// [7] Cross-pollination DSH R11 #12 (P2): Set epochOpened = true via onRenamed
// IMMEDIATELY after renaming .pack-tx.epoch to odd and BEFORE syncDirectory(out),
// so post-rename syncDirectory EIO rolls back .pack-tx.epoch to even instead
// of stranding it odd (even under a secondary backupDir cleanup EBUSY).
// ---------------------------------------------------------------------------
test('DSH R11 #12: post-rename syncDirectory EIO after opening odd .pack-tx.epoch rolls epoch back to even instead of stranding it odd', t => {
  if (process.platform === 'win32') return

  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const receipt0 = fullReceiptForSlot(0)
  const v1Bytes = gzipSync(makeTarFromEntries(makeValidEntries(0)))
  const v2Bytes = gzipSync(makeTarFromEntries(makeValidEntries(0, '1.0.0.line.0', {
    extraEntries: [{ name: 'package/v2.txt', content: 'gen2\n' }],
  })))
  const v1Sum = sha256(v1Bytes)
  const v2Sum = sha256(v2Bytes)

  const tempV1 = makeTempDir(t, 'pi-r8-dsh12-v1-')
  const tempV2 = makeTempDir(t, 'pi-r8-dsh12-v2-')
  fs.writeFileSync(path.join(tempV1, tar0), v1Bytes)
  fs.writeFileSync(path.join(tempV2, tar0), v2Bytes)

  const outOneShot = makeTempDir(t, 'pi-r8-dsh12-oneshot-')
  const outDoubleFault = makeTempDir(t, 'pi-r8-dsh12-double-')
  publishPackArtifacts(outOneShot, tempV1, { [tar0]: v1Sum }, [receipt0])
  publishPackArtifacts(outDoubleFault, tempV1, { [tar0]: v1Sum }, [receipt0])

  const probe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { publishPackArtifacts, recoverPackPublication, readPublishedPack } from ${JSON.stringify(packUrl)}

    const outOneShot = ${JSON.stringify(outOneShot)}
    const outDoubleFault = ${JSON.stringify(outDoubleFault)}
    const tempV2 = ${JSON.stringify(tempV2)}
    const tar0 = ${JSON.stringify(tar0)}
    const v1Bytes = Buffer.from(${JSON.stringify(v1Bytes.toString('base64'))}, 'base64')
    const v2Sum = ${JSON.stringify(v2Sum)}
    const receipt0 = ${JSON.stringify(receipt0)}

    const origOpen = fs.openSync
    const origClose = fs.closeSync
    const origFsync = fs.fsyncSync
    const origRename = fs.renameSync
    const origRm = fs.rmSync
    const fdPaths = new Map()

    let targetOut = null
    let armNextSyncEio = false
    let injectedSyncEio = false
    let injectBackupEbusy = false
    let injectedBackupEbusy = false
    let roActive = false

    fs.openSync = (p, flags, mode) => {
      const s = String(p)
      const isWrite = typeof flags === 'string'
        ? /[wa+]/.test(flags)
        : Boolean(flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_TRUNC))
      if (roActive && isWrite && (s === outOneShot || s.startsWith(outOneShot + path.sep))) {
        throw Object.assign(new Error('EROFS: read-only, open ' + s), { code: 'EROFS' })
      }
      const fd = origOpen(p, flags, mode)
      fdPaths.set(fd, s)
      return fd
    }
    fs.closeSync = fd => {
      fdPaths.delete(fd)
      return origClose(fd)
    }
    fs.renameSync = (from, to) => {
      const res = origRename(from, to)
      const toStr = String(to)
      if (targetOut && path.dirname(toStr) === targetOut && path.basename(toStr) === '.pack-tx.epoch') {
        const ep = JSON.parse(fs.readFileSync(toStr, 'utf8'))
        if (ep.seq % 2 === 1 && !injectedSyncEio) {
          armNextSyncEio = true
        }
      }
      return res
    }
    fs.fsyncSync = fd => {
      if (armNextSyncEio && fdPaths.get(fd) === targetOut) {
        armNextSyncEio = false
        injectedSyncEio = true
        throw Object.assign(new Error('INJECTED_POST_ODD_EPOCH_SYNC_EIO'), { code: 'EIO' })
      }
      return origFsync(fd)
    }
    fs.rmSync = (p, opts) => {
      const s = String(p)
      if (injectBackupEbusy && !injectedBackupEbusy && targetOut && path.dirname(s) === targetOut && path.basename(s).startsWith('.pack-backup-')) {
        injectedBackupEbusy = true
        throw Object.assign(new Error('INJECTED_BACKUP_EBUSY'), { code: 'EBUSY' })
      }
      return origRm(p, opts)
    }

    // Scenario A: One-shot EIO on syncDirectory(out) immediately after .pack-tx.epoch becomes ODD (seq 2 -> 3).
    // Must roll epoch back to EVEN (seq 4), clean WAL, preserve Gen 1, and allow immediate read-only reads!
    assert.equal(JSON.parse(fs.readFileSync(path.join(outOneShot, '.pack-tx.epoch'), 'utf8')).seq, 2)
    targetOut = outOneShot
    injectedSyncEio = false
    injectBackupEbusy = false
    assert.throws(
      () => publishPackArtifacts(outOneShot, tempV2, { [tar0]: v2Sum }, [receipt0]),
      { code: 'EIO' },
    )
    assert.equal(injectedSyncEio, true)
    targetOut = null

    const epA = JSON.parse(fs.readFileSync(path.join(outOneShot, '.pack-tx.epoch'), 'utf8'))
    assert.equal(epA.seq % 2, 0, '.pack-tx.epoch MUST be rolled back to EVEN after post-rename syncDirectory EIO, got ' + epA.seq)
    assert.equal(epA.seq, 4)
    assert.equal(fs.existsSync(path.join(outOneShot, '.pack-tx.json')), false)
    assert.deepEqual(fs.readFileSync(path.join(outOneShot, tar0)), v1Bytes)

    // Read-only readPublishedPack must immediately succeed without PACK_LOCK_BUSY!
    roActive = true
    const roSnap = readPublishedPack(outOneShot, { verify: true })
    roActive = false
    assert.equal(roSnap.verified, true)

    // Scenario B: Double fault — post-odd-epoch syncDirectory EIO PLUS backupDir EBUSY during cleanup.
    // Because epochOpened was set via onRenamed BEFORE syncDirectory, the fallback MUST STILL close epoch to EVEN!
    assert.equal(JSON.parse(fs.readFileSync(path.join(outDoubleFault, '.pack-tx.epoch'), 'utf8')).seq, 2)
    targetOut = outDoubleFault
    injectedSyncEio = false
    injectBackupEbusy = true
    injectedBackupEbusy = false
    assert.throws(
      () => publishPackArtifacts(outDoubleFault, tempV2, { [tar0]: v2Sum }, [receipt0]),
      { code: 'EIO' },
    )
    assert.equal(injectedSyncEio, true)
    assert.equal(injectedBackupEbusy, true)
    targetOut = null
    injectBackupEbusy = false

    const epB = JSON.parse(fs.readFileSync(path.join(outDoubleFault, '.pack-tx.epoch'), 'utf8'))
    assert.equal(epB.seq % 2, 0, 'fallback using epochOpened (from onRenamed) MUST close .pack-tx.epoch to EVEN even when backupDir cleanup throws EBUSY, got ' + epB.seq)
    assert.equal(epB.seq, 4)
    assert.deepEqual(fs.readFileSync(path.join(outDoubleFault, tar0)), v1Bytes)

    // Follow-up recoverPackPublication cleans up the remaining pending WAL cleanly!
    const recB = recoverPackPublication(outDoubleFault)
    assert.equal(recB.recovered, true)
    assert.equal(fs.existsSync(path.join(outDoubleFault, '.pack-tx.json')), false)
    assert.equal(readPublishedPack(outDoubleFault, { verify: true }).verified, true)

    // Scenario C: Stranded odd .pack-tx.epoch with no WAL on a writable dir is healed to even on recovery.
    const epPath = path.join(outDoubleFault, '.pack-tx.epoch')
    fs.writeFileSync(epPath, JSON.stringify({ seq: 7, txId: 'stranded-odd-tx' }) + '\\n')
    const recHeal = recoverPackPublication(outDoubleFault)
    assert.equal(recHeal.recovered, true)
    assert.equal(recHeal.action, 'heal-epoch')
    assert.deepEqual(JSON.parse(fs.readFileSync(epPath, 'utf8')), { seq: 8, txId: 'stranded-odd-tx' })
  `
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', probe], { encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr || res.stdout)
  assert.deepEqual(listWalEntries(outOneShot), [])
  assert.deepEqual(listWalEntries(outDoubleFault), [])
})
