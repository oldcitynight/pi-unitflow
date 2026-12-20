// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import https from 'node:https'
import os from 'node:os'
import path from 'node:path'
import { once } from 'node:events'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { acquireFileLease } from '../platform/lease.mjs'
import { platformFetch } from '../platform/network.mjs'
import { probeConfinement } from '../platform/probe.mjs'
import {
  buildBwrapArgs,
  detectLandlockAbi,
  landlockBypassesConfinement,
  resolveSandbox,
  sandboxLaunch,
  seatbeltProfile,
  uncoveredAbsentDirectories,
  windowsLaunchSpec,
} from '../platform/sandbox.mjs'
import { windowsCommandLine } from '../platform/terminal.mjs'
import {
  buildPowerShellFallbackCommand,
  encodeLauncherPayload,
  findDotNetCompiler,
  isStagedOuterPayloadPath,
  readWindowsOuterPayload,
  resolveWindowsLauncherCommand,
  stageWindowsOuterPayload,
} from '../platform/native/windows.mjs'
import {
  bookmarkFilename,
  resolveBookmarkPath,
  validateAppSandboxPolicy,
} from '../platform/native/app-sandbox.mjs'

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


const linux = { skip: process.platform !== 'linux' }
const pkgRoot = fileURLToPath(new URL('../', import.meta.url))
const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))

function tempFixture(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pi-unitflow-astra-r1-')))
  const restoreModes = []
  t.after(() => {
    for (const entry of restoreModes.reverse()) {
      try { fs.chmodSync(entry.target, entry.mode) } catch {}
    }
    fs.rmSync(base, { recursive: true, force: true })
  })
  const workspace = path.join(base, 'work')
  const state = path.join(base, 'state')
  fs.mkdirSync(workspace)
  fs.mkdirSync(state)
  return {
    base,
    workspace,
    state,
    chmod(target, mode, restore = 0o755) {
      fs.chmodSync(target, mode)
      restoreModes.push({ target, mode: restore })
    },
    policy: {
      platform: process.platform,
      mode: 'workspace-write',
      protect: true,
      workspace,
      probeRoot: state,
      directories: [state],
      credentialParents: [],
      locations: [],
      privateFiles: [],
      excluded: [],
    },
  }
}

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
}

function runLivePostLaunchChild(vector, { cwd, readyMarker = 'READY', onReady }) {
  return new Promise((resolve, reject) => {
    const child = spawn(vector[0], vector.slice(1), { cwd, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    let triggered = false
    child.stdout.on('data', chunk => {
      stdout += chunk.toString('utf8')
      if (!triggered && stdout.includes(readyMarker)) {
        triggered = true
        try { onReady() } catch (err) { child.kill('SIGKILL'); reject(err) }
      }
    })
    child.stderr.on('data', chunk => { stderr += chunk.toString('utf8') })
    child.once('error', reject)
    child.once('close', status => resolve({ status, stdout, stderr, triggered }))
  })
}

// ---------------------------------------------------------------------------
// [P1 #8 & P2 #22] Lease hardening: fsync before linkSync, EXDEV & ENOTSUP
// wx fallback, incomplete-sentinel recovery, < grace/2 bound, Dekker reaper
// barrier + aborted zero-orphan self-cleanup, full-stat reaper check, and
// pinned JSON token verification on check()/release().
// ---------------------------------------------------------------------------
test('[P1 #8 & P2 #22] Lease fsyncs before linkSync, handles EXDEV/ENOTSUP fallback, and recovers incomplete sentinels safely', t => {
  const fx = tempFixture(t)

  // 1) fsyncSync runs before linkSync on hard-link volumes.
  {
    const events = []
    const origFsync = fs.fsyncSync
    const origLink = fs.linkSync
    const fsyncSpy = t.mock.method(fs, 'fsyncSync', fd => { events.push('fsync'); return origFsync(fd) })
    const linkSpy = t.mock.method(fs, 'linkSync', (src, dst) => { events.push('link'); return origLink(src, dst) })
    const lease = acquireFileLease(path.join(fx.state, 'hardlink.lock'), { nativeLock: false })
    try {
      assert.ok(events.indexOf('fsync') >= 0 && events.indexOf('link') > events.indexOf('fsync'))
    } finally {
      lease.release()
      fsyncSpy.mock.restore()
      linkSpy.mock.restore()
    }
  }

  // 2) Both EXDEV and ENOTSUP from linkSync cleanly fall back to wx publish & recover incomplete sentinels.
  for (const fallbackCode of ['EXDEV', 'ENOTSUP']) {
    const linkMock = t.mock.method(fs, 'linkSync', () => {
      throw Object.assign(Error('hard link fallback ' + fallbackCode), { code: fallbackCode })
    })
    try {
      const leaseFile = path.join(fx.state, `fallback-${fallbackCode}.lock`)
      const sentinel = leaseFile + '.owner'

      // Clean acquire -> check -> release under EXDEV / ENOTSUP fallback.
      const clean = acquireFileLease(leaseFile, { nativeLock: false })
      try {
        assert.equal(clean.backend, 'wx')
        clean.check()
        assert.equal(JSON.parse(fs.readFileSync(sentinel, 'utf8')).pid, process.pid)
      } finally { clean.release() }
      assert.equal(fs.existsSync(sentinel), false)

      for (const payload of ['', '{"host":"crashed","pid":123']) {
        fs.writeFileSync(sentinel, payload, { mode: 0o600 })
        // Fresh mtime under wx-only refuses during incompleteGraceMs.
        assert.throws(
          () => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 60000 }),
          { code: 'DIRECT_EXECUTION_LEASE_HELD' },
        )
        // Exclusive kernel gate (flock on Linux) recovers immediately even with fresh mtime.
        if (process.platform === 'linux') {
          const kernelLease = acquireFileLease(leaseFile, { nativeLock: true, incompleteGraceMs: 60000 })
          try {
            assert.equal(kernelLease.backend, 'flock')
            assert.equal(JSON.parse(fs.readFileSync(sentinel, 'utf8')).pid, process.pid)
          } finally { kernelLease.release() }
        }
        // Aged incomplete sentinel recovers cleanly under wx-only.
        fs.writeFileSync(sentinel, payload, { mode: 0o600 })
        fs.utimesSync(sentinel, 1, 1)
        const wxLease = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 5000 })
        try {
          assert.equal(wxLease.backend, 'wx')
          assert.equal(JSON.parse(fs.readFileSync(sentinel, 'utf8')).pid, process.pid)
        } finally { wxLease.release() }
      }

      // Schema-invalid valid JSON sentinel fails closed with LOCK_OWNERSHIP_CHANGED.
      for (const bad of ['{}', 'null', '{"token":"not-a-uuid","pid":1,"host":"x"}']) {
        fs.writeFileSync(sentinel, bad, { mode: 0o600 })
        assert.throws(() => acquireFileLease(leaseFile, { nativeLock: false }), { code: 'LOCK_OWNERSHIP_CHANGED' })
      }
      fs.rmSync(sentinel, { force: true })
    } finally {
      linkMock.mock.restore()
    }
  }
})

test('[P1 #8 & P2 #22] Lease prevents wx race corruption, enforces < grace/2 + Dekker barrier + zero-orphan retract, and checks pinned JSON token', t => {
  const fx = tempFixture(t)
  const noHardLink = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(Error('hard links unsupported'), { code: 'EXDEV' })
  })
  t.after(() => noHardLink.mock.restore())

  // 1) Interleaved wx writers cannot both hold lease; in-place token hijack fails check() and release().
  {
    const leaseFile = path.join(fx.state, 'race-interleave.lock')
    const sentinel = leaseFile + '.owner'
    const origWriteFileSync = fs.writeFileSync
    let intercepted = false
    let leaseB = null
    let tokenB = null
    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
      if (!intercepted && typeof target === 'number') {
        const fdStat = fs.fstatSync(target, { bigint: true })
        const liveStat = fs.lstatSync(sentinel, { throwIfNoEntry: false, bigint: true })
        if (liveStat && fdStat.dev === liveStat.dev && fdStat.ino === liveStat.ino) {
          intercepted = true
          fs.utimesSync(sentinel, 1, 1)
          leaseB = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 1000 })
          tokenB = JSON.parse(fs.readFileSync(sentinel, 'utf8')).token
        }
      }
      return origWriteFileSync(target, data, ...rest)
    })
    try {
      assert.throws(
        () => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 1000 }),
        { code: 'DIRECT_EXECUTION_LEASE_HELD' },
      )
      assert.equal(intercepted, true)
      assert.ok(leaseB && tokenB)
      assert.equal(JSON.parse(fs.readFileSync(sentinel, 'utf8')).token, tokenB)
      leaseB.check()
    } finally {
      writeSpy.mock.restore()
      leaseB?.release()
    }

    // In-place token overwrite on identical dev/ino must fail check() & release() without deleting hijacked sentinel.
    const leaseC = acquireFileLease(leaseFile, { nativeLock: false })
    const origStat = fs.lstatSync(sentinel, { bigint: true })
    const origOwner = JSON.parse(fs.readFileSync(sentinel, 'utf8'))
    const hijackedToken = '00000000-0000-4000-8000-000000000099'
    const fd = fs.openSync(sentinel, 'r+'); fs.ftruncateSync(fd, 0)
    try { fs.writeFileSync(fd, JSON.stringify({ ...origOwner, token: hijackedToken })) }
    finally { fs.closeSync(fd) }
    const afterStat = fs.lstatSync(sentinel, { bigint: true })
    assert.equal(afterStat.dev, origStat.dev)
    assert.equal(afterStat.ino, origStat.ino)
    assert.throws(() => leaseC.check(), { code: 'LOCK_OWNERSHIP_CHANGED' })
    assert.throws(() => leaseC.release(), { code: 'LOCK_OWNERSHIP_CHANGED' })
    assert.equal(JSON.parse(fs.readFileSync(sentinel, 'utf8')).token, hijackedToken)
    fs.rmSync(sentinel, { force: true })
  }

  // 2) Slow publisher exceeding incompleteGraceMs / 2 aborts, retracts, and succeeds on fast retry.
  {
    const leaseFile = path.join(fx.state, 'slow-publish.lock')
    const sentinel = leaseFile + '.owner'
    const origWriteFileSync = fs.writeFileSync
    let writes = 0
    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
      if (typeof target === 'number') {
        const fdStat = fs.fstatSync(target, { bigint: true })
        const liveStat = fs.lstatSync(sentinel, { throwIfNoEntry: false, bigint: true })
        if (liveStat && fdStat.dev === liveStat.dev && fdStat.ino === liveStat.ino && ++writes === 1) {
          sleepSync(80)
        }
      }
      return origWriteFileSync(target, data, ...rest)
    })
    let lease = null
    try {
      lease = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 120 })
      lease.check()
      assert.equal(writes, 2)
      assert.deepEqual(fs.readdirSync(fx.state).filter(n => n.includes('.reap-incomplete-')), [])
    } finally {
      writeSpy.mock.restore()
      lease?.release()
    }
  }

  // 3) Full-stat reaper check refuses to unlink when aged empty sentinel mutates to partial write in-place.
  {
    const leaseFile = path.join(fx.state, 'reaper-partial-mutate.lock')
    const sentinel = leaseFile + '.owner'
    fs.writeFileSync(sentinel, '', { mode: 0o600 })
    fs.utimesSync(sentinel, 1, 1)
    const initialStat = fs.lstatSync(sentinel, { bigint: true })
    const origOpenSync = fs.openSync
    let mutated = false
    const openSpy = t.mock.method(fs, 'openSync', (target, ...rest) => {
      const fd = origOpenSync(target, ...rest)
      if (!mutated && typeof target === 'string' && target.includes('.reap-incomplete-')) {
        mutated = true
        const sfd = origOpenSync(sentinel, fs.constants.O_RDWR)
        try { fs.writeFileSync(sfd, '{"host":"still-writing"') } finally { fs.closeSync(sfd) }
      }
      return fd
    })
    try {
      assert.throws(() => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 5000 }),
        { code: 'DIRECT_EXECUTION_LEASE_HELD' })
      assert.equal(mutated, true)
      const after = fs.lstatSync(sentinel, { bigint: true })
      assert.equal(after.dev, initialStat.dev)
      assert.equal(after.ino, initialStat.ino)
      assert.equal(fs.readFileSync(sentinel, 'utf8'), '{"host":"still-writing"')
    } finally {
      openSpy.mock.restore()
      fs.rmSync(sentinel, { force: true })
    }
  }

  // 4) Dekker barrier + retractAborted() zero-orphan self-cleanup when reaper backs off without unlinking,
  // AND preserves Owner C replacement if reaper unlinked & Owner C replaced inode before releasing reaper lock.
  {
    const leaseFile = path.join(fx.state, 'dekker-backoff.lock')
    const sentinel = leaseFile + '.owner'
    const origWriteFileSync = fs.writeFileSync
    const origOpenSync = fs.openSync
    let reaperPath = null
    let intercepted = false
    let reaperReleased = false
    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
      if (!intercepted && typeof target === 'number') {
        const fdStat = fs.fstatSync(target, { bigint: true })
        const liveStat = fs.lstatSync(sentinel, { throwIfNoEntry: false, bigint: true })
        if (liveStat && fdStat.dev === liveStat.dev && fdStat.ino === liveStat.ino) {
          intercepted = true
          fs.utimesSync(sentinel, 1, 1)
          reaperPath = sentinel + '.reap-incomplete-' + liveStat.dev + '-' + liveStat.ino
          origWriteFileSync(reaperPath, JSON.stringify({
            host: os.hostname(), pid: process.pid, token: '00000000-0000-4000-8000-0000000004a1',
            acquiredAt: Date.now(), backend: 'wx',
          }), { mode: 0o600, flag: 'wx' })
        }
      }
      return origWriteFileSync(target, data, ...rest)
    })
    const openSpy = t.mock.method(fs, 'openSync', (target, flags, mode) => {
      try {
        return origOpenSync(target, flags, mode)
      } catch (err) {
        if (!reaperReleased && reaperPath && target === reaperPath && flags === 'wx' && err?.code === 'EEXIST') {
          reaperReleased = true
          try { JSON.parse(fs.readFileSync(sentinel, 'utf8')) } catch {}
          fs.rmSync(reaperPath, { force: true })
        }
        throw err
      }
    })
    try {
      assert.throws(() => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 250 }),
        { code: 'DIRECT_EXECUTION_LEASE_HELD' })
      assert.equal(intercepted, true)
      assert.equal(reaperReleased, true)
      assert.equal(fs.existsSync(sentinel), false, 'Publisher must self-clean abandoned live-PID sentinel')
      assert.equal(fs.existsSync(reaperPath), false, 'Per-inode reaper lock must be cleaned up')
    } finally {
      openSpy.mock.restore()
      writeSpy.mock.restore()
    }
    const next = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 250 })
    try { next.check() } finally { next.release() }
  }

  {
    const leaseFile = path.join(fx.state, 'dekker-replaced.lock')
    const sentinel = leaseFile + '.owner'
    const origWriteFileSync = fs.writeFileSync
    const origOpenSync = fs.openSync
    let reaperPath = null
    let intercepted = false
    let replaced = false
    const ownerCToken = '00000000-0000-4000-8000-0000000004c1'
    const markerFile = path.join(fx.state, 'owner-c-inode.json')
    const writeSpy = t.mock.method(fs, 'writeFileSync', (target, data, ...rest) => {
      if (!intercepted && typeof target === 'number') {
        const fdStat = fs.fstatSync(target, { bigint: true })
        const liveStat = fs.lstatSync(sentinel, { throwIfNoEntry: false, bigint: true })
        if (liveStat && fdStat.dev === liveStat.dev && fdStat.ino === liveStat.ino) {
          intercepted = true
          fs.utimesSync(sentinel, 1, 1)
          reaperPath = sentinel + '.reap-incomplete-' + liveStat.dev + '-' + liveStat.ino
          origWriteFileSync(reaperPath, JSON.stringify({
            host: os.hostname(), pid: process.pid, token: '00000000-0000-4000-8000-0000000004b2',
            acquiredAt: Date.now(), backend: 'wx',
          }), { mode: 0o600, flag: 'wx' })
        }
      }
      return origWriteFileSync(target, data, ...rest)
    })
    const openSpy = t.mock.method(fs, 'openSync', (target, flags, mode) => {
      try {
        return origOpenSync(target, flags, mode)
      } catch (err) {
        if (!replaced && reaperPath && target === reaperPath && flags === 'wx' && err?.code === 'EEXIST') {
          replaced = true
          // Stage Owner C on a distinct inode while old sentinel still exists, then replace atomically.
          const tmpC = sentinel + '.owner-c'
          origWriteFileSync(tmpC, JSON.stringify({
            host: os.hostname(), pid: process.pid, token: ownerCToken, acquiredAt: Date.now(), backend: 'wx',
          }), { mode: 0o600, flag: 'wx' })
          fs.rmSync(sentinel, { force: true })
          fs.renameSync(tmpC, sentinel)
          const st = fs.lstatSync(sentinel, { bigint: true })
          origWriteFileSync(markerFile, JSON.stringify({ dev: String(st.dev), ino: String(st.ino) }))
          fs.rmSync(reaperPath, { force: true })
        }
        throw err
      }
    })
    try {
      assert.throws(() => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 250 }),
        { code: 'DIRECT_EXECUTION_LEASE_HELD' })
      assert.equal(intercepted, true)
      assert.equal(replaced, true)
      assert.ok(fs.existsSync(markerFile))
      const expected = JSON.parse(fs.readFileSync(markerFile, 'utf8'))
      const live = fs.lstatSync(sentinel, { bigint: true })
      assert.equal(String(live.dev), expected.dev)
      assert.equal(String(live.ino), expected.ino)
      assert.equal(JSON.parse(fs.readFileSync(sentinel, 'utf8')).token, ownerCToken)
    } finally {
      openSpy.mock.restore()
      writeSpy.mock.restore()
      fs.rmSync(sentinel, { force: true })
      fs.rmSync(markerFile, { force: true })
    }
  }
})

// ---------------------------------------------------------------------------
// [P1 #9 & P2 #37] Linux Landlock metadata denies (chmod/fchmod/fchmodat/
// fchmodat2/utimensat) + preserved Pi setsid/setpgid denies, ABI-aware
// enforcementFor(), README alignment, absentDirectories across tiers, and
// recursive Bubblewrap emitSnapshot() preserving public siblings.
// ---------------------------------------------------------------------------
test('[P1 #9 & P2 #37] Landlock blocks chmod/utimensat AND preserves Pi setsid/setpgid denies while bwrap BPFs match exporter', linux, t => {
  const fx = tempFixture(t)
  const outsideFile = path.join(fx.base, 'outside-target')
  const insideFile = path.join(fx.workspace, 'inside-target')
  fs.writeFileSync(outsideFile, 'outside', { mode: 0o600 })
  fs.writeFileSync(insideFile, 'inside', { mode: 0o600 })
  const initialOutside = fs.statSync(outsideFile)

  for (const mode of ['read-only', 'workspace-write']) {
    const vector = sandboxLaunch('landlock-seccomp', { ...fx.policy, mode }, [
      process.execPath,
      '-e',
      [
        "const fs = require('node:fs')",
        'const [outside, inside] = process.argv.slice(1)',
        'function expectEperm(label, fn) {',
        '  let err',
        '  try { fn() } catch (e) { err = e }',
        "  if (!err || err.code !== 'EPERM') { console.error(label, err); process.exit(2) }",
        '}',
        "expectEperm('chmod outside', () => fs.chmodSync(outside, 0o644))",
        "expectEperm('utimes outside', () => fs.utimesSync(outside, 1, 1))",
        "expectEperm('chmod inside', () => fs.chmodSync(inside, 0o644))",
        "expectEperm('utimes inside', () => fs.utimesSync(inside, 1, 1))",
        'const fd = fs.openSync(inside, fs.constants.O_RDONLY)',
        'try {',
        "  expectEperm('fchmod inside', () => fs.fchmodSync(fd, 0o644))",
        "  expectEperm('futimes inside', () => fs.futimesSync(fd, 1, 1))",
        '} finally { fs.closeSync(fd) }',
      ].join('\n'),
      outsideFile,
      insideFile,
    ])
    const res = spawnSync(vector[0], vector.slice(1), { cwd: fx.workspace, encoding: 'utf8' })
    assert.equal(res.status, 0, `mode=${mode} stderr=${res.stderr}`)

    // Direct fchmodat2, setsid, and setpgid syscall denials under Landlock.
    const pyVector = sandboxLaunch('landlock-seccomp', { ...fx.policy, mode }, [
      '/usr/bin/python3', '-IS', '-c',
      [
        'import ctypes as C, errno, os, sys',
        'libc = C.CDLL(None, use_errno=True)',
        'sec = C.CDLL("libseccomp.so.2", use_errno=True)',
        'nr = sec.seccomp_syscall_resolve_name(b"fchmodat2")',
        'if nr >= 0:',
        '  r = libc.syscall(nr, -100, sys.argv[1].encode(), 0o644, 0)',
        '  assert r < 0 and C.get_errno() == errno.EPERM, (r, C.get_errno())',
        'for fn in (os.setsid, lambda: os.setpgid(0, 0)):',
        '  try:',
        '    fn()',
        '    raise AssertionError("expected EPERM")',
        '  except OSError as exc:',
        '    assert exc.errno == errno.EPERM, exc',
      ].join('\n'),
      outsideFile,
    ])
    const pyRes = spawnSync(pyVector[0], pyVector.slice(1), { cwd: fx.workspace, encoding: 'utf8' })
    assert.equal(pyRes.status, 0, `fchmodat2/setsid/setpgid mode=${mode} stderr=${pyRes.stderr}`)
  }

  const afterOutside = fs.statSync(outsideFile)
  assert.equal(afterOutside.mode & 0o777, 0o600)
  assert.equal(afterOutside.mtimeMs, initialOutside.mtimeMs)

  for (const [arch, file] of [['x86_64', 'bwrap-x64.bpf'], ['aarch64', 'bwrap-arm64.bpf']]) {
    const exported = spawnSync('/usr/bin/python3', ['-IS', native('linux.py'), '--export-bwrap-bpf', arch])
    assert.equal(exported.status, 0, exported.stderr.toString())
    assert.deepEqual(exported.stdout, fs.readFileSync(native(file)), file + ' must match exporter byte-for-byte')
  }
})

test('[P1 #9 & P2 #37] Landlock ABI-aware enforcementFor reports none/partial/full accurately and README matches', linux, async t => {
  const fx = tempFixture(t)
  const kernelAbi = detectLandlockAbi()
  assert.ok(Number.isSafeInteger(kernelAbi) && kernelAbi >= 1)

  const onlyLandlock = tier => { if (tier !== 'landlock-seccomp') throw Error('no bwrap') }
  for (const abi of [1, 2, 3, 4, 5, null]) {
    const resolved = await resolveSandbox(fx.policy, { probe: onlyLandlock, landlockAbi: abi })
    assert.equal(resolved.tier, 'landlock-seccomp')
    assert.equal(resolved.enforcement, 'partial')
    assert.equal(resolved.enforcementFor(fx.policy), 'partial')
    assert.equal(resolved.landlockAbi, abi)
  }
  for (const abi of [6, 8]) {
    const resolved = await resolveSandbox(fx.policy, { probe: onlyLandlock, landlockAbi: abi })
    assert.equal(resolved.tier, 'landlock-seccomp')
    assert.equal(resolved.enforcement, 'full')
    assert.equal(resolved.enforcementFor(fx.policy), 'full')
  }

  const unconfinedPolicy = {
    ...fx.policy,
    mode: 'danger-full-access',
    protect: false,
    directories: [],
    declaredDirectories: [],
    absentDirectories: [],
    locations: [],
    privateFiles: [],
  }
  assert.equal(landlockBypassesConfinement(unconfinedPolicy), true)
  assert.equal(landlockBypassesConfinement({ ...unconfinedPolicy, protect: true }), false)
  assert.equal(landlockBypassesConfinement({ ...unconfinedPolicy, directories: [fx.state] }), false)
  for (const abi of [5, 6]) {
    const resolved = await resolveSandbox(unconfinedPolicy, { probe: onlyLandlock, landlockAbi: abi })
    assert.equal(resolved.enforcement, 'none')
    assert.equal(resolved.enforcementFor({ ...unconfinedPolicy, mode: 'workspace-write' }), abi >= 6 ? 'full' : 'partial')
  }

  const floorRes = spawnSync('/usr/bin/python3', [
    '-IS', native('linux.py'), 'landlock',
    JSON.stringify({ workspace: fx.workspace, denied: [], storage: [], mode: 'read-only', minAbi: 999 }),
    '/bin/true',
  ], { encoding: 'utf8' })
  assert.equal(floorRes.status, 125)
  assert.match(floorRes.stderr, /Landlock ABI 999 or later required/)

  const readme = fs.readFileSync(path.join(pkgRoot, 'README.md'), 'utf8')
  assert.match(readme, /Landlock \+ seccomp \(`full` on kernel ABI 6 or later[\s\S]*`partial` on ABI 1[–-]5/)
  assert.match(readme, /S-1-16-4096/)
  assert.match(readme, /-ExecutionPolicy Bypass -EncodedCommand/)
  assert.match(readme, /\.unitflow-bookmarks\/read-only\.bookmark[\s\S]*\.securityScopeAllowOnlyReadAccess/)
  assert.match(readme, /\.unitflow-bookmarks\/workspace-write\.bookmark/)
  assert.match(readme, /danger-full-access.*rejected/)
})

test('[P1 #9 & P2 #37] absentDirectories enforced across all tiers and recursive bwrap emitSnapshot preserves public siblings', linux, async t => {
  const fx = tempFixture(t)
  const absentNested = path.join(fx.workspace, 'later-nested')
  const absentOutside = path.join(fx.base, 'later-outside')
  const coveredAbsent = path.join(fx.state, 'future-child')

  // 1) uncoveredAbsentDirectories & cross-tier checks.
  assert.deepEqual(
    uncoveredAbsentDirectories({
      platform: 'linux', protect: true, workspace: fx.workspace,
      directories: [fx.state], declaredDirectories: [fx.state, coveredAbsent, absentNested],
      absentDirectories: [coveredAbsent, absentNested],
    }),
    [absentNested],
  )
  assert.throws(
    () => buildBwrapArgs({ ...fx.policy, declaredDirectories: [fx.state, absentNested], absentDirectories: [absentNested] }, ['/bin/true']),
    { code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE' },
  )
  assert.throws(
    () => sandboxLaunch('landlock-seccomp', { ...fx.policy, declaredDirectories: [fx.state, absentNested], absentDirectories: [absentNested] }, ['/bin/true']),
    { code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE' },
  )
  const winAbsentPolicy = {
    platform: 'win32', mode: 'workspace-write', protect: true, workspace: 'C:\\work', probeRoot: 'C:\\state',
    directories: ['C:\\state'], declaredDirectories: ['C:\\state', 'C:\\work\\later'],
    absentDirectories: ['C:\\work\\later'], locations: [], excluded: [],
  }
  assert.ok(windowsLaunchSpec('mxc-processcontainer', winAbsentPolicy).privateRoots.includes('C:\\work\\later'))
  for (const aclTier of ['appcontainer-lpac-job', 'restricted-token-acl-job']) {
    assert.throws(() => windowsLaunchSpec(aclTier, winAbsentPolicy), { code: 'DIRECT_PRIVATE_PATH_ABSENT_ROOT_UNPROTECTABLE' })
  }

  // 2) Live post-launch creation in Landlock (workspace-write & danger-full-access) is denied to already-running child.
  for (const mode of ['workspace-write', 'danger-full-access']) {
    const liveAbsent = path.join(fx.base, 'live-landlock-' + mode)
    const liveSecret = path.join(liveAbsent, 'secret.txt')
    const vec = sandboxLaunch('landlock-seccomp', {
      ...fx.policy, mode, declaredDirectories: [fx.state, liveAbsent], absentDirectories: [liveAbsent],
    }, ['/bin/sh', '-c', 'echo READY; sleep 0.15; cat -- "$1" 2>&1; echo RC:$?', '_', liveSecret])
    const res = await runLivePostLaunchChild(vec, {
      cwd: fx.workspace,
      onReady() {
        fs.mkdirSync(liveAbsent)
        fs.writeFileSync(liveSecret, 'POST_LAUNCH_SECRET_' + mode)
      },
    })
    assert.equal(res.triggered, true)
    assert.ok(!res.stdout.includes('POST_LAUNCH_SECRET_' + mode))
    assert.match(res.stdout, /RC:[1-9]/)
  }

  // 3) Recursive emitSnapshot() preserves project/pkg/guide.txt & project/pkg/deep/notes.txt alongside nested vaults!
  const maskFile = path.join(fx.state, '.private-empty')
  fs.writeFileSync(maskFile, '', { mode: 0o400 })
  const project = path.join(fx.workspace, 'project')
  const pkg = path.join(project, 'pkg')
  const vault = path.join(pkg, 'vault')
  const deep = path.join(pkg, 'deep')
  const deepSecret = path.join(deep, 'secret')
  const publicSub = path.join(pkg, 'public-sub')
  for (const d of [vault, deepSecret, publicSub]) fs.mkdirSync(d, { recursive: true })
  const dotEnv = path.join(project, '.env')
  const dotEnvBak = path.join(project, '.env.bak')
  const guide = path.join(pkg, 'guide.txt')
  const deepNotes = path.join(deep, 'notes.txt')
  const subDoc = path.join(publicSub, 'doc.txt')
  const vaultKey = path.join(vault, 'key.txt')
  const escapeLink = path.join(pkg, 'escape-link')
  fs.writeFileSync(dotEnv, 'ENV_SECRET=topsecret')
  fs.writeFileSync(dotEnvBak, 'ENV_BAK_SECRET=backup')
  fs.writeFileSync(guide, 'PUBLIC_GUIDE')
  fs.writeFileSync(deepNotes, 'PUBLIC_DEEP_NOTES')
  fs.writeFileSync(subDoc, 'PUBLIC_SUB_DOC')
  fs.writeFileSync(vaultKey, 'VAULT_SECRET')
  fs.symlinkSync(vault, escapeLink)

  const basePolicy = {
    ...fx.policy,
    directories: [fx.state, vault, deepSecret],
    declaredDirectories: [fx.state, vault, deepSecret],
    credentialParents: [project],
    locations: [dotEnv],
    privateFiles: [dotEnv],
    maskFile,
  }
  const collectFlags = (args, flag) => {
    const out = []
    for (let i = 0; i < args.length; i++) if (args[i] === flag) out.push([args[i + 1], args[i + 2]])
    return out
  }
  for (const mode of ['workspace-write', 'read-only']) {
    const args = buildBwrapArgs({ ...basePolicy, mode }, ['/bin/true'])
    const expectedFlag = mode === 'workspace-write' ? '--bind' : '--ro-bind'
    const binds = collectFlags(args, expectedFlag).map(([src]) => src)
    const roBinds = collectFlags(args, '--ro-bind')
    const dirs = args.flatMap((a, i) => a === '--dir' ? [args[i + 1]] : [])
    const allBound = [...collectFlags(args, '--bind'), ...roBinds].map(([src]) => src)
    assert.ok(dirs.includes(pkg))
    assert.ok(dirs.includes(deep))
    assert.ok(binds.includes(guide))
    assert.ok(binds.includes(deepNotes))
    assert.ok(binds.includes(publicSub))
    assert.ok(roBinds.some(([src, dst]) => src === maskFile && dst === dotEnv))
    assert.ok(!allBound.includes(vault))
    assert.ok(!allBound.includes(deepSecret))
    assert.ok(!allBound.includes(dotEnvBak))
    assert.ok(!allBound.includes(escapeLink))
  }

  // Outside credentialParent with nested private dir: public sibling must be --ro-bind (NOT --bind) in workspace-write!
  const extProj = path.join(fx.base, 'ext-project')
  const extPkg = path.join(extProj, 'pkg')
  const extVault = path.join(extPkg, 'vault')
  fs.mkdirSync(extVault, { recursive: true })
  const extEnv = path.join(extProj, '.env')
  const extGuide = path.join(extPkg, 'guide.txt')
  fs.writeFileSync(extEnv, 'EXT_ENV_SECRET')
  fs.writeFileSync(extGuide, 'EXT_PUBLIC_GUIDE')
  fs.writeFileSync(path.join(extVault, 'secret.txt'), 'EXT_VAULT_SECRET')
  const extArgs = buildBwrapArgs({
    ...fx.policy, mode: 'workspace-write',
    directories: [fx.state, extVault], declaredDirectories: [fx.state, extVault],
    credentialParents: [extProj], locations: [extEnv], privateFiles: [extEnv], maskFile,
  }, ['/bin/true'])
  assert.ok(collectFlags(extArgs, '--ro-bind').map(([s]) => s).includes(extGuide))
  assert.ok(!collectFlags(extArgs, '--bind').map(([s]) => s).includes(extGuide))
  assert.ok(!collectFlags(extArgs, '--ro-bind').map(([s]) => s).includes(extVault))

  // Live bwrap check if userns bwrap is available.
  const bwrapCheck = spawnSync('/usr/bin/bwrap', ['--ro-bind', '/', '/', '--', '/bin/true'], { encoding: 'utf8' })
  if (bwrapCheck.status === 0) {
    const wwArgs = buildBwrapArgs({ ...basePolicy, mode: 'workspace-write' }, [
      '/bin/sh', '-c',
      [
        'echo "GUIDE:$(cat "$1")"',
        'echo "NOTES:$(cat "$2")"',
        'echo "SUB:$(cat "$3")"',
        'echo "ENV:$(cat "$4")"',
        'cat "$5" 2>/dev/null && echo "BAK:LEAK" || echo "BAK:HIDDEN"',
        'cat "$6" 2>/dev/null && echo "VAULT:LEAK" || echo "VAULT:HIDDEN"',
      ].join('; '),
      '_', guide, deepNotes, subDoc, dotEnv, dotEnvBak, vaultKey,
    ])
    const res = spawnSync('/usr/bin/bwrap', wwArgs, { cwd: fx.workspace, encoding: 'utf8' })
    assert.equal(res.status, 0, res.stderr)
    assert.ok(res.stdout.includes('GUIDE:PUBLIC_GUIDE'))
    assert.ok(res.stdout.includes('NOTES:PUBLIC_DEEP_NOTES'))
    assert.ok(res.stdout.includes('SUB:PUBLIC_SUB_DOC'))
    assert.ok(res.stdout.includes('ENV:\n') && !res.stdout.includes('ENV_SECRET'))
    assert.ok(res.stdout.includes('BAK:HIDDEN'))
    assert.ok(res.stdout.includes('VAULT:HIDDEN'))

    // Late-appearing declared private dir before readdirSync must never be bound.
    // Place outside /tmp (e.g. /var/tmp) so workspace-write --tmpfs /tmp does not skip snapshotting.
    const snapBase = fs.realpathSync(fs.mkdtempSync(path.join(fs.existsSync('/var/tmp') ? '/var/tmp' : os.tmpdir(), 'pi-r1-snap-')))
    t.after(() => __ufWinSafeRm(snapBase))
    const lateOutside = path.join(snapBase, 'late-outside')
    const origReaddir = fs.readdirSync
    let created = false
    const spy = t.mock.method(fs, 'readdirSync', (dir, ...rest) => {
      if (!created && dir === snapBase) {
        created = true
        fs.mkdirSync(lateOutside, { recursive: true })
        fs.writeFileSync(path.join(lateOutside, 'secret.txt'), 'LATE_SECRET')
      }
      return origReaddir(dir, ...rest)
    })
    let lateArgs
    try {
      lateArgs = buildBwrapArgs({
        ...fx.policy, mode: 'workspace-write',
        directories: [fx.state], declaredDirectories: [fx.state, lateOutside], absentDirectories: [lateOutside],
      }, ['/bin/true'])
    } finally { spy.mock.restore() }
    assert.equal(created, true)
    assert.ok(!collectFlags(lateArgs, '--ro-bind').map(([s]) => s).includes(lateOutside))
  }
})

// ---------------------------------------------------------------------------
// [P2 #35] HTTPS proxy retains explicit SSL_CERT_FILE CA for plain http://
// origins while loopback / no_proxy-bypassed HTTP ignores absent SSL_CERT_FILE.
// ---------------------------------------------------------------------------
test('[P2 #35] HTTPS proxy uses explicit SSL_CERT_FILE CA for plain http:// origins while loopback/no_proxy ignore absent CA', async t => {
  const fx = tempFixture(t)
  const keyPath = path.join(fx.base, 'proxy-key.pem')
  const certPath = path.join(fx.base, 'proxy-cert.pem')
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', certPath,
    '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1',
  ], { stdio: 'ignore' })

  let hits = 0
  const httpsProxy = https.createServer({ key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) }, (req, res) => {
    assert.match(req.url, /^http:\/\/unitflow\.invalid\/hello/)
    hits++
    res.end('via-https-proxy')
  })
  httpsProxy.listen(0, '127.0.0.1')
  await once(httpsProxy, 'listening')
  t.after(() => { httpsProxy.closeAllConnections(); httpsProxy.close() })

  const localHttp = http.createServer((_req, res) => res.end('local-direct'))
  localHttp.listen(0, '127.0.0.1')
  await once(localHttp, 'listening')
  t.after(() => { localHttp.closeAllConnections(); localHttp.close() })

  const keys = ['http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'no_proxy', 'NO_PROXY', 'SSL_CERT_FILE']
  const saved = Object.fromEntries(keys.map(k => [k, process.env[k]]))
  t.after(() => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
  for (const k of keys) delete process.env[k]

  process.env.http_proxy = 'https://127.0.0.1:' + httpsProxy.address().port
  process.env.SSL_CERT_FILE = certPath

  const res = await platformFetch('http://unitflow.invalid/hello', { signal: AbortSignal.timeout(5000) })
  assert.equal(await res.text(), 'via-https-proxy')
  assert.equal(hits, 1)

  delete process.env.SSL_CERT_FILE
  await assert.rejects(platformFetch('http://unitflow.invalid/hello', { signal: AbortSignal.timeout(5000) }))
  assert.equal(hits, 1)

  process.env.SSL_CERT_FILE = path.join(fx.base, 'does-not-exist.pem')
  const direct = await platformFetch('http://127.0.0.1:' + localHttp.address().port, { signal: AbortSignal.timeout(5000) })
  assert.equal(await direct.text(), 'local-direct')

  process.env.no_proxy = '*'
  await assert.rejects(
    platformFetch('http://unitflow.invalid/hello', { signal: AbortSignal.timeout(5000) }),
    error => error?.code !== 'ENOENT',
  )
})

// ---------------------------------------------------------------------------
// [P2 #36] Seatbelt emits (allow file-write*) for danger-full-access while
// preserving denies, and probeConfinement positively checks outside writes.
// ---------------------------------------------------------------------------
test('[P2 #36] Seatbelt emits full write access for danger-full-access and probe rejects workspace-write disguised as danger-full-access', linux, async t => {
  const fx = tempFixture(t)
  const macBase = {
    platform: 'darwin',
    workspace: '/vault/work',
    directories: ['/vault', '/vault/work/nested-secret'],
    declaredDirectories: ['/vault', '/vault/work/nested-secret', '/outside/sub/absent'],
    privateFiles: ['/keys/token'],
    locations: [],
    protect: true,
  }
  const ww = seatbeltProfile({ ...macBase, mode: 'workspace-write' })
  const dfa = seatbeltProfile({ ...macBase, mode: 'danger-full-access' })
  const ro = seatbeltProfile({ ...macBase, mode: 'read-only' })

  assert.ok(!ww.split('\n').includes('(allow file-write*)'))
  assert.ok(!ro.split('\n').includes('(allow file-write*)'))
  const dfaLines = dfa.split('\n')
  const allowIdx = dfaLines.indexOf('(allow file-write*)')
  assert.ok(allowIdx >= 0)
  assert.ok(dfaLines.indexOf('(deny file-read* file-write* (subpath "/vault"))') > allowIdx)
  assert.ok(dfaLines.indexOf('(deny file-read* file-write* (subpath "/vault/work/nested-secret"))') > allowIdx)
  assert.ok(dfaLines.indexOf('(deny file-read* file-write* (subpath "/outside/sub/absent"))') > allowIdx)
  assert.ok(dfaLines.indexOf('(deny file-read* file-write* (subpath "/keys/token"))') > allowIdx)
  assert.ok(dfaLines.includes('(deny file-write-unlink (literal "/outside/sub"))'))

  const dfaPolicy = { ...fx.policy, mode: 'danger-full-access' }
  await assert.rejects(
    probeConfinement(dfaPolicy, (challenge, argv) =>
      sandboxLaunch('landlock-seccomp', { ...challenge, mode: 'workspace-write' }, argv)),
    /canary exit 10 \(outside write denied in danger-full-access\)/,
  )
  await probeConfinement(dfaPolicy, (challenge, argv) => sandboxLaunch('landlock-seccomp', challenge, argv))
})

// ---------------------------------------------------------------------------
// [P2 #38, #39, #40 + OpenCode #17] Windows stack: Low Integrity MIC label,
// machine-wide SharedGrantsDirectory & Global\UnitFlow-Grants-Path mutex,
// native Win32 SetEntriesInAclW + DeleteAce (zero SetAccessControl), cached
// .exe / < 2048-char Bypass -EncodedCommand fallback, and outer --payload-file
// framing with strict ownership checks across BOTH windows.mjs AND mxc.mjs!
// ---------------------------------------------------------------------------
test('[P2 #38, #39, #40] WindowsLauncher.cs & windows.mjs harden MIC label, machine-wide path mutex, native ACL cleanup, and <2048-char launcher transport', t => {
  const fx = tempFixture(t)
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // Low Integrity MIC label + machine-wide SharedGrantsDirectory + Global\UnitFlow-Grants-Path mutex.
  assert.match(cs, /const uint LABEL_SECURITY_INFORMATION = 0x10;/)
  assert.match(cs, /new SecurityIdentifier\("S-1-16-4096"\)/)
  assert.match(cs, /AddMandatoryAce/)
  assert.match(cs, /bool setLabel = !app && !readOnly;/)
  assert.match(cs, /if \(setLabel\) SetLowIntegrityLabel\(workspace(?:, sharedState\.FileIdentity)?\);/)
  assert.match(cs, /RestoreMandatoryLabel\(targetPath, state\.OriginalLabelSddl(?:, state\.FileIdentity)?\);/)
  assert.match(cs, /\? @"Global\\UnitFlow-Grants-" \+ mutexSuffix/)
  assert.match(cs, /WellKnownSidType\.AuthenticatedUserSid/)
  assert.match(cs, /@"Local\\" \+ name\.Substring\(@"Global\\"\.Length\)/)
  assert.match(cs, /Environment\.GetFolderPath\(Environment\.SpecialFolder\.CommonApplicationData\)/)
  assert.match(cs, /if \(e\.NativeErrorCode == 5\) return true;/)
  assert.match(cs, /string journalDirectory = UserJournalDirectory\(userDirectory\);/)
  assert.match(cs, /string record = Path\.Combine\(journalDirectory, profile \+ "\.acl"\);/)

  // Native Win32 SetEntriesInAclW + DeleteAce (zero SetAccessControl / RestoreDacl / SDDL overwrite).
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /RestoreDacl/)
  assert.doesNotMatch(cs, /SetSecurityDescriptorSddlForm/)
  assert.match(cs, /SetEntriesInAclW\(1, ref ea, oldDacl, out localFreeAcl\)/)
  assert.match(cs, /DeleteExplicitSidAces\(/)
  assert.match(cs, /SetSecurityInfo\(handle, SE_FILE_OBJECT, secInfo/)
  assert.match(cs, /public static int Run\(string base64Payload\)/)
  assert.match(cs, /public static int Main\(string\[\] args\)/)

  // Strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)

  // windows.mjs never executes -File windows.ps1.
  const winCode = fs.readFileSync(native('windows.mjs'), 'utf8').replace(/^\s*\/\/.*$/gm, '')
  assert.doesNotMatch(winCode, /['"]-File['"]/)
  assert.doesNotMatch(winCode, /windows\.ps1/)

  // Compiler discovery + cached .exe + < 2048-char PowerShell fallback for 32KB+ workloads and long paths.
  assert.equal(findDotNetCompiler('C:\\Windows', p => p.includes('Framework64')), 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe')
  assert.equal(findDotNetCompiler('C:\\Windows', p => p.includes('\\Framework\\')), 'C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\csc.exe')

  const hugeCmd = `"C:\\Windows\\System32\\cmd.exe" /d /c echo ${'X'.repeat(32433)}`
  const spec = {
    policy: {
      tier: 'restricted-token-acl-job', workspace: 'C:\\work', readOnly: false,
      privateRoots: ['C:\\state', 'C:\\keys'], stateDirectory: fx.state, readPaths: ['C:\\runtime'],
    },
    program: 'C:\\Windows\\System32\\cmd.exe', commandLine: hugeCmd, cwd: 'C:\\work', systemRoot: 'C:\\Windows',
  }
  let compiles = 0
  let innerBin = null
  const compileStub = (_c, _s, out) => { compiles++; fs.writeFileSync(out, 'MZ-stub') }
  const exeVec1 = resolveWindowsLauncherCommand({ ...spec, findCompiler: () => 'C:\\csc.exe', compile: compileStub, onPayloadFile: f => { innerBin = f } })
  const exeVec2 = resolveWindowsLauncherCommand({ ...spec, findCompiler: () => 'C:\\csc.exe', compile: compileStub })
  assert.equal(compiles, 1)
  assert.equal(exeVec1[0], exeVec2[0])
  assert.equal(exeVec1[1], '--payload-file')
  assert.ok(windowsCommandLine(exeVec1).length < 2048)
  assert.equal(fs.readFileSync(innerBin).toString('base64'), encodeLauncherPayload(spec))

  let stagedPsJson = null
  const psVec = resolveWindowsLauncherCommand({ ...spec, findCompiler: () => null, onPayloadFile: f => { stagedPsJson = f } })
  assert.ok(windowsCommandLine(psVec).length < 2048)
  assert.deepEqual(psVec.slice(1, 7), ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand'])
  assert.ok(!psVec.includes('-File'))
  assert.equal(JSON.parse(fs.readFileSync(stagedPsJson, 'utf8')).b, encodeLauncherPayload(spec))
  const psExe = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
  for (const samplePath of [
    'C:\\Users\\Administrator\\' + 'nested\\'.repeat(16) + '.unitflow-launcher-cache\\p-123456789abc.json',
    "C:\\Users\\O'Brien\\AppData\\Local\\Temp\\state\\.unitflow-launcher-cache\\p-123456789abc.json",
    'C:\\Users\\测试用户\\AppData\\Local\\Temp\\state\\.unitflow-launcher-cache\\p-123456789abc.json',
  ]) {
    const vec = buildPowerShellFallbackCommand(psExe, Buffer.from(samplePath, 'utf8').toString('base64'))
    assert.ok(windowsCommandLine(vec).length < 2048, `Exceeded 2048 chars for ${samplePath}`)
  }
  assert.throws(() => buildPowerShellFallbackCommand(psExe, "'; whoami #"), /Invalid base64/)
})

test('[P2 #40 & OpenCode #17] Outer --payload-file keeps 32KB+ workloads < 2048 chars on BOTH windows.mjs and mxc.mjs and never deletes non-staged files', t => {
  const fx = tempFixture(t)
  const hugeArg = 'M'.repeat(32433)
  const argv = ['cmd.exe', '/d', '/c', 'echo', hugeArg]
  const winPolicyBase = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace: fx.workspace,
    probeRoot: fx.state,
    directories: [fx.state],
    declaredDirectories: [fx.state],
    absentDirectories: [],
    locations: [],
    privateFiles: [],
    readPaths: [process.execPath],
    excluded: ['SECRET_TOKEN'],
  }

  // 1) All three Windows tiers stage outer --payload-file and stay strictly < 2048 chars for 32,433-char workloads!
  for (const tier of ['mxc-processcontainer', 'appcontainer-lpac-job', 'restricted-token-acl-job']) {
    const expectedScript = native(tier === 'mxc-processcontainer' ? 'mxc.mjs' : 'windows.mjs')
    const outerVec = sandboxLaunch(tier, winPolicyBase, argv)
    assert.equal(outerVec.length, 4)
    assert.equal(outerVec[0], process.execPath)
    assert.equal(outerVec[1], expectedScript)
    assert.equal(outerVec[2], '--payload-file')
    const payloadFile = outerVec[3]
    assert.ok(isStagedOuterPayloadPath(payloadFile))
    if (process.platform !== 'win32') assert.equal(fs.statSync(payloadFile).mode & 0o777, 0o600)
    assert.ok(windowsCommandLine(outerVec).length < 2048, `${tier} outer cmd must stay < 2048 chars`)

    const loaded = readWindowsOuterPayload(payloadFile)
    assert.deepEqual(loaded.policy, windowsLaunchSpec(tier, winPolicyBase))
    assert.deepEqual(loaded.argv, argv)
    fs.rmSync(payloadFile, { force: true })

    // Missing probeRoot with huge workload MUST fail closed instead of overflowing Windows command line.
    assert.throws(
      () => sandboxLaunch(tier, { ...winPolicyBase, probeRoot: undefined }, argv),
      /requires private storage outside the workspace/,
    )
  }

  // 2) Live MXC CLI execution with mocked SDK via staged --payload-file forwards full 32,433-char workload,
  // deletes staged payload cleanly, and denies stateDirectory in ProcessContainer!
  {
    const sdk = `export const getPlatformSupport = () => ({ isSupported: true, availableMethods: ['processcontainer'] })
      export const run = async request => ({ stdout: JSON.stringify(request), stderr: '', exitCode: 0 })`
    const url = 'data:text/javascript,' + encodeURIComponent(sdk)
    const hook = "import {registerHooks} from 'node:module'; registerHooks({resolve(s,c,next){return s==='@microsoft/mxc-sdk/v1'?{url:" +
      JSON.stringify(url) + ',shortCircuit:true}:next(s,c)}})'
    const [node, ...args] = sandboxLaunch('mxc-processcontainer', winPolicyBase, argv)
    const stagedFile = args[2]
    assert.ok(fs.existsSync(stagedFile))
    const res = spawnSync(node, ['--import', 'data:text/javascript,' + encodeURIComponent(hook), ...args], { input: '', encoding: 'utf8' })
    assert.equal(res.status, 0, res.stderr)
    assert.equal(fs.existsSync(stagedFile), false, 'mxc.mjs must clean up legitimately staged outer payload')
    const req = JSON.parse(res.stdout)
    assert.ok(req.command.includes(hugeArg), 'MXC received full 32,433-char argument via --payload-file')
    assert.ok(req.filesystem.deniedPaths.includes(fx.state))
  }

  // 3) Live MXC CLI WITHOUT mocked SDK still cleans up legitimately staged outer payload before exit 125.
  {
    const [node, ...args] = sandboxLaunch('mxc-processcontainer', winPolicyBase, argv)
    const stagedFile = args[2]
    assert.ok(fs.existsSync(stagedFile))
    const res = spawnSync(node, args, { encoding: 'utf8' })
    assert.equal(res.status, 125)
    assert.equal(fs.existsSync(stagedFile), false, 'mxc.mjs must clean up staged payload even when MXC SDK is absent')
  }

  // 4) Strict ownership checks on BOTH windows.mjs AND mxc.mjs: NEVER delete arbitrary/unverified files, symlinks, or hardlinks!
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  fs.mkdirSync(cacheDir, { recursive: true })
  const dummySpec = windowsLaunchSpec('mxc-processcontainer', winPolicyBase)
  const preserveCases = [
    { name: 'user text file outside cache', file: path.join(fx.base, 'user-notes.txt'), content: 'KEEP_ME\n' },
    { name: 'valid JSON with marker outside cache', file: path.join(fx.base, 'outer-payload-11111111-2222-4333-8444-555555555555.json'), content: JSON.stringify({ __unitflowStagedPayload: 'v1', version: 1, spec: dummySpec, argv }) },
    { name: 'valid JSON with marker inside cache wrong basename', file: path.join(cacheDir, 'unrelated.json'), content: JSON.stringify({ __unitflowStagedPayload: 'v1', version: 1, spec: dummySpec, argv }) },
    { name: 'matching cache basename invalid JSON', file: path.join(cacheDir, 'outer-payload-22222222-2222-4333-8444-555555555555.json'), content: '{broken' },
    { name: 'matching cache basename missing staging marker', file: path.join(cacheDir, 'outer-payload-33333333-2222-4333-8444-555555555555.json'), content: JSON.stringify({ version: 1, spec: dummySpec, argv }) },
  ]
  for (const scriptName of ['windows.mjs', 'mxc.mjs']) {
    for (const tc of preserveCases) {
      fs.writeFileSync(tc.file, tc.content, { mode: 0o600 })
      const res = spawnSync(process.execPath, [native(scriptName), '--payload-file', tc.file], { encoding: 'utf8' })
      assert.equal(res.status, 125, `${scriptName} must reject ${tc.name}`)
      assert.equal(fs.existsSync(tc.file), true, `${scriptName} MUST NOT delete ${tc.name}`)
      assert.equal(fs.readFileSync(tc.file, 'utf8'), tc.content)
    }
    if (process.platform !== 'win32') {
      const target = path.join(fx.base, `precious-${scriptName}.json`)
      fs.writeFileSync(target, JSON.stringify({ __unitflowStagedPayload: 'v1', version: 1, spec: dummySpec, argv }), { mode: 0o600 })
      const sym = path.join(cacheDir, `outer-payload-55555555-2222-4333-8444-55555555555${scriptName === 'mxc.mjs' ? '1' : '0'}.json`)
      const hard = path.join(cacheDir, `outer-payload-66666666-2222-4333-8444-55555555555${scriptName === 'mxc.mjs' ? '1' : '0'}.json`)
      fs.symlinkSync(target, sym)
      fs.linkSync(target, hard)
      for (const linkPath of [sym, hard]) {
        const res = spawnSync(process.execPath, [native(scriptName), '--payload-file', linkPath], { encoding: 'utf8' })
        assert.equal(res.status, 125)
        assert.equal(fs.existsSync(target), true, `${scriptName} must not delete link target`)
        assert.ok(fs.lstatSync(linkPath, { throwIfNoEntry: false }), `${scriptName} must not delete rejected link`)
      }
      fs.rmSync(sym, { force: true })
      fs.rmSync(hard, { force: true })
    }
  }
})

// ---------------------------------------------------------------------------
// [P2 #41] macOS App Sandbox: read-only.bookmark with kernel W_OK/R_OK check,
// controlInWorkspace on genuinely read-only (0o555) workspaces, and
// case-sensitive APFS readPath / privateRoots dev/ino alias verification.
// ---------------------------------------------------------------------------
test('[P2 #41] macOS App Sandbox supports read-only.bookmark, controlInWorkspace on 0o555 workspaces, and case-sensitive APFS containment', linux, async t => {
  const fx = tempFixture(t)

  // 1) Bookmark filenames & mode validation.
  assert.equal(bookmarkFilename('read-only'), 'read-only.bookmark')
  assert.equal(bookmarkFilename('workspace-write'), 'workspace-write.bookmark')
  assert.throws(() => bookmarkFilename('danger-full-access'), /read-only and workspace-write only/)
  assert.equal(
    resolveBookmarkPath({ workspace: fx.workspace, stateDirectory: fx.state, mode: 'read-only' }),
    path.join(fx.state, '.unitflow-bookmarks', 'read-only.bookmark'),
  )
  assert.equal(
    resolveBookmarkPath({ workspace: fx.workspace, stateDirectory: fx.state, mode: 'workspace-write' }),
    path.join(fx.state, '.unitflow-bookmarks', 'workspace-write.bookmark'),
  )

  // 2) Case-sensitive sibling containment in JS & Swift.
  const capDir = path.join(fx.base, 'CaseWork')
  const lowDir = path.join(fx.base, 'casework')
  fs.mkdirSync(capDir)
  fs.mkdirSync(lowDir)
  const insideSrc = path.join(capDir, 'src')
  fs.mkdirSync(insideSrc)
  const siblingSecret = path.join(lowDir, 'secret.txt')
  fs.writeFileSync(siblingSecret, 'EXTERNAL_SIBLING_SECRET')
  const escapeLink = path.join(capDir, 'escape')
  fs.symlinkSync(lowDir, escapeLink)

  for (const badReadPath of [lowDir, siblingSecret, path.join(lowDir, 'missing'), escapeLink, path.join(escapeLink, 'secret.txt')]) {
    assert.throws(
      () => validateAppSandboxPolicy({ workspace: capDir, mode: 'read-only', privateRoots: [fx.state], readPaths: [badReadPath] }),
      /cannot grant external readPath outside workspace/,
    )
  }
  assert.throws(
    () => validateAppSandboxPolicy({ workspace: capDir, mode: 'workspace-write', privateFiles: [path.join(capDir, '.env')] }),
    /cannot exclude private file inside workspace/,
  )
  assert.doesNotThrow(() => validateAppSandboxPolicy({
    workspace: capDir, mode: 'read-only', privateRoots: [fx.state, lowDir], readPaths: [insideSrc],
  }))

  const swift = fs.readFileSync(native('AppSandboxHelper.swift'), 'utf8')
  assert.doesNotMatch(swift, /let workspacePath = workspace\.path\.lowercased\(\)/)
  assert.match(swift, /guard policy\.mode == "read-only" \|\| policy\.mode == "workspace-write"/)
  assert.match(swift, /access\(granted\.path, W_OK\) == 0/)
  assert.match(swift, /access\(canonicalGrant\.path, R_OK\) != 0/)
  assert.match(swift, /func compareInode\(_ lhs: String, _ rhs: String\)/)
  assert.match(swift, /a\.st_dev == b\.st_dev && a\.st_ino == b\.st_ino/)

  // 3) controlInWorkspace succeeds on genuinely read-only (0o555) workspaces (empty & populated),
  // skipping declared private files, while failing closed on unreadable workspace or unexpected writes.
  const emptyRoWs = path.join(fx.base, 'ro-empty')
  fs.mkdirSync(emptyRoWs)
  fx.chmod(emptyRoWs, 0o555, 0o755)
  await probeConfinement(
    { ...fx.policy, workspace: emptyRoWs, mode: 'read-only' },
    (challenge, argv) => {
      assert.deepEqual(challenge.readPaths, [])
      return sandboxLaunch('landlock-seccomp', challenge, argv)
    },
    { controlInWorkspace: true },
  )
  assert.deepEqual(fs.readdirSync(emptyRoWs), [])

  const popRoWs = path.join(fx.base, 'ro-populated')
  fs.mkdirSync(popRoWs)
  const dotEnv = path.join(popRoWs, '.env')
  const zPublic = path.join(popRoWs, 'z-public.txt')
  fs.writeFileSync(dotEnv, 'SECRET=1', { mode: 0o444 })
  fs.writeFileSync(zPublic, 'PUBLIC', { mode: 0o444 })
  fx.chmod(dotEnv, 0o444, 0o644)
  fx.chmod(zPublic, 0o444, 0o644)
  fx.chmod(popRoWs, 0o555, 0o755)
  let chosenControl = null
  await probeConfinement(
    { ...fx.policy, workspace: popRoWs, mode: 'read-only', locations: [dotEnv], privateFiles: [dotEnv] },
    (challenge, argv) => {
      chosenControl = argv[argv.length - 3]
      return sandboxLaunch('landlock-seccomp', {
        ...challenge,
        locations: challenge.locations.filter(p => p !== dotEnv),
        privateFiles: challenge.privateFiles.filter(p => p !== dotEnv),
      }, argv)
    },
    { controlInWorkspace: true },
  )
  assert.equal(chosenControl, zPublic)

  const otherDir = path.join(fx.base, 'other-dir')
  fs.mkdirSync(otherDir)
  await assert.rejects(
    probeConfinement(
      { ...fx.policy, workspace: emptyRoWs, mode: 'read-only' },
      (challenge, argv) => sandboxLaunch('landlock-seccomp', { ...challenge, workspace: otherDir }, argv),
      { controlInWorkspace: true },
    ),
    /canary exit 9 \(workspace control file unreadable\)/,
  )
  await assert.rejects(
    probeConfinement(
      { ...fx.policy, workspace: fx.workspace, mode: 'read-only' },
      (challenge, argv) => sandboxLaunch('landlock-seccomp', { ...challenge, mode: 'workspace-write' }, argv),
      { controlInWorkspace: true },
    ),
    /canary exit 5 \(unexpected workspace write access\)/,
  )
})
