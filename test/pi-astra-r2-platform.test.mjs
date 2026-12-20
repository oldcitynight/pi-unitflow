// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { acquireFileLease } from '../platform/lease.mjs'
import { probeConfinement } from '../platform/probe.mjs'
import {
  buildBwrapArgs,
  cleanupStagedOuterPayloadPath,
  resolveSandbox,
  sandboxLaunch,
  seatbeltProfile,
  windowsLaunchSpec,
} from '../platform/sandbox.mjs'
import { windowsCommandLine } from '../platform/terminal.mjs'
import {
  buildPowerShellFallbackCommand,
  encodeLauncherPayload,
  encodeLauncherPayloadBuffer,
  isStagedInnerPayloadPath,
  isStagedOuterPayloadPath,
  resolveWindowsLauncherCommand,
  resolveWindowsPowerShell,
  stageWindowsOuterPayload,
  writeLauncherPayloadFile,
} from '../platform/native/windows.mjs'
import { validateAppSandboxPolicy } from '../platform/native/app-sandbox.mjs'
import { resolveShellArgv } from '../adapter/pi-operations.mjs'

const linux = { skip: process.platform !== 'linux' }
const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))

function tempFixture(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pi-unitflow-astra-r2-')))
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
      declaredDirectories: [state],
      absentDirectories: [],
      credentialParents: [],
      locations: [],
      privateFiles: [],
      readPaths: [],
      excluded: [],
    },
  }
}

function decodeEncodedCommand(vec) {
  const idx = vec.indexOf('-EncodedCommand')
  assert.ok(idx >= 0 && idx + 1 < vec.length, 'Expected -EncodedCommand in PowerShell vector')
  return Buffer.from(vec[idx + 1], 'base64').toString('utf16le')
}

// ---------------------------------------------------------------------------
// [R2 #14 (P2)] Crashed lease reaper must NOT leave a workflow permanently busy.
// ---------------------------------------------------------------------------
test('[R2 #14] Crashed incomplete-owner reaper (dead PID, PID reuse, prior boot, aborted, incomplete, corrupt) recovers cleanly while live/foreign/symlink reapers stay protected', t => {
  const fx = tempFixture(t)
  const noHardLink = t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(Error('hard links unsupported'), { code: 'EXDEV' })
  })
  t.after(() => noHardLink.mock.restore())

  // Capture current host/boot/pidNamespace identity from a clean lease.
  const seedFile = path.join(fx.state, 'seed.lock')
  const seedLease = acquireFileLease(seedFile, { nativeLock: false })
  const liveTemplate = JSON.parse(fs.readFileSync(seedFile + '.owner', 'utf8'))
  seedLease.release()

  // 1) Real dead child process leaves BOTH a complete dead owner sentinel AND a
  //    durable .reap-incomplete-<dev>-<ino> reaper record behind (exact R2 scenario).
  {
    const leaseFile = path.join(fx.state, 'real-crashed-reaper.lock')
    const sentinel = leaseFile + '.owner'
    const deadOwnerPid = Number(execFileSync(process.execPath, ['-e', 'console.log(process.pid)'], { encoding: 'utf8' }).trim())
    const deadReaperPid = Number(execFileSync(process.execPath, ['-e', 'console.log(process.pid)'], { encoding: 'utf8' }).trim())
    fs.writeFileSync(sentinel, JSON.stringify({
      ...liveTemplate,
      pid: deadOwnerPid,
      token: '11111111-1111-4111-8111-111111111111',
      backend: 'wx',
    }), { mode: 0o600 })
    const st = fs.lstatSync(sentinel, { bigint: true })
    const reaperPath = sentinel + '.reap-incomplete-' + st.dev + '-' + st.ino
    fs.writeFileSync(reaperPath, JSON.stringify({
      ...liveTemplate,
      pid: deadReaperPid,
      token: '22222222-2222-4222-8222-222222222222',
      backend: 'wx',
    }), { mode: 0o600 })

    const recovered = acquireFileLease(leaseFile, { nativeLock: false })
    try {
      recovered.check()
      assert.equal(JSON.parse(fs.readFileSync(sentinel, 'utf8')).pid, process.pid)
      assert.equal(fs.existsSync(reaperPath), false, 'Dead incomplete-reaper file must be cleaned up')
      assert.deepEqual(
        fs.readdirSync(fx.state).filter(n => n.startsWith('real-crashed-reaper.lock.owner.reap-')),
        [],
      )
    } finally {
      recovered.release()
    }
    assert.equal(fs.existsSync(sentinel), false)
  }

  // 2) PID-reused, prior-boot, and aborted crashed reaper records all recover cleanly.
  for (const [label, patch] of [
    ['pid-reuse', { pid: process.pid, start: 'earlier-reaper-process' }],
    ['prior-boot', { pid: process.pid, boot: 'prior-boot-uuid' }],
    ['aborted-reaper', { pid: process.pid, aborted: true }],
  ]) {
    const leaseFile = path.join(fx.state, `reaper-${label}.lock`)
    const sentinel = leaseFile + '.owner'
    fs.writeFileSync(sentinel, JSON.stringify({
      ...liveTemplate,
      pid: 2147483647,
      token: '33333333-3333-4333-8333-333333333333',
      backend: 'wx',
    }), { mode: 0o600 })
    const st = fs.lstatSync(sentinel, { bigint: true })
    const reaperPath = sentinel + '.reap-incomplete-' + st.dev + '-' + st.ino
    fs.writeFileSync(reaperPath, JSON.stringify({
      ...liveTemplate,
      token: '44444444-4444-4444-8444-444444444444',
      backend: 'wx',
      ...patch,
    }), { mode: 0o600 })

    const lease = acquireFileLease(leaseFile, { nativeLock: false })
    try {
      lease.check()
      assert.equal(fs.existsSync(reaperPath), false, `${label} reaper record must be reclaimed`)
    } finally {
      lease.release()
    }
  }

  // 3) Truncated / corrupt reaper records respect incompleteGraceMs under wx, then recover cleanly.
  for (const [label, badBody] of [
    ['empty', ''],
    ['truncated', '{"host":"crashed","pid":'],
    ['corrupt-empty-obj', '{}'],
    ['corrupt-bad-schema', '{"token":"not-a-uuid","pid":"bad"}'],
  ]) {
    const leaseFile = path.join(fx.state, `reaper-bad-${label}.lock`)
    const sentinel = leaseFile + '.owner'
    fs.writeFileSync(sentinel, JSON.stringify({
      ...liveTemplate,
      pid: 2147483647,
      token: '55555555-5555-4555-8555-555555555555',
      backend: 'wx',
    }), { mode: 0o600 })
    const st = fs.lstatSync(sentinel, { bigint: true })
    const reaperPath = sentinel + '.reap-incomplete-' + st.dev + '-' + st.ino
    fs.writeFileSync(reaperPath, badBody, { mode: 0o600 })

    // Fresh mtime under wx must back off during grace window.
    assert.throws(
      () => acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 60000 }),
      { code: 'DIRECT_EXECUTION_LEASE_HELD' },
    )
    assert.equal(fs.existsSync(reaperPath), true)

    // Aged mtime past grace window recovers cleanly without wedging the workflow.
    fs.utimesSync(reaperPath, 1, 1)
    const lease = acquireFileLease(leaseFile, { nativeLock: false, incompleteGraceMs: 5000 })
    try {
      lease.check()
      assert.equal(fs.existsSync(reaperPath), false, `${label} stale reaper must be reclaimed`)
    } finally {
      lease.release()
    }
  }

  // 4) Live local reaper AND foreign-host reaper MUST STILL block acquisition untouched.
  for (const [label, reaperOwner] of [
    ['live-local', { ...liveTemplate, token: '66666666-6666-4666-8666-666666666666', backend: 'wx' }],
    ['foreign-host', {
      ...liveTemplate,
      host: 'remote-host',
      machine: 'remote-machine-id',
      boot: 'remote-boot-id',
      token: '77777777-7777-4777-8777-777777777777',
      backend: 'wx',
    }],
  ]) {
    const leaseFile = path.join(fx.state, `reaper-active-${label}.lock`)
    const sentinel = leaseFile + '.owner'
    fs.writeFileSync(sentinel, JSON.stringify({
      ...liveTemplate,
      pid: 2147483647,
      token: '88888888-8888-4888-8888-888888888888',
      backend: 'wx',
    }), { mode: 0o600 })
    const st = fs.lstatSync(sentinel, { bigint: true })
    const reaperPath = sentinel + '.reap-incomplete-' + st.dev + '-' + st.ino
    fs.writeFileSync(reaperPath, JSON.stringify(reaperOwner), { mode: 0o600 })

    assert.throws(
      () => acquireFileLease(leaseFile, { nativeLock: false }),
      { code: 'DIRECT_EXECUTION_LEASE_HELD' },
    )
    assert.equal(fs.existsSync(reaperPath), true, `${label} reaper must stay intact`)
    assert.equal(fs.existsSync(sentinel), true, `${label} sentinel must stay intact`)
    fs.rmSync(reaperPath, { force: true })
    fs.rmSync(sentinel, { force: true })
  }

  // 5) Symlink tampering at reaperPath fails closed with LOCK_OWNERSHIP_CHANGED.
  if (process.platform !== 'win32') {
    const leaseFile = path.join(fx.state, 'reaper-symlink.lock')
    const sentinel = leaseFile + '.owner'
    const decoy = path.join(fx.base, 'decoy.txt')
    fs.writeFileSync(decoy, 'KEEP_DECOY', { mode: 0o600 })
    fs.writeFileSync(sentinel, JSON.stringify({
      ...liveTemplate,
      pid: 2147483647,
      token: '99999999-9999-4999-8999-999999999999',
      backend: 'wx',
    }), { mode: 0o600 })
    const st = fs.lstatSync(sentinel, { bigint: true })
    const reaperPath = sentinel + '.reap-incomplete-' + st.dev + '-' + st.ino
    fs.symlinkSync(decoy, reaperPath)
    assert.throws(
      () => acquireFileLease(leaseFile, { nativeLock: false }),
      { code: 'LOCK_OWNERSHIP_CHANGED' },
    )
    assert.equal(fs.readFileSync(decoy, 'utf8'), 'KEEP_DECOY')
    fs.rmSync(reaperPath, { force: true })
    fs.rmSync(sentinel, { force: true })
  }
})

// ---------------------------------------------------------------------------
// [R2 #9, #16, #17, #18] WindowsLauncher.cs security, concurrency, fail-closed
// coordination, and binary magic payload ownership hardening.
// ---------------------------------------------------------------------------
test('[R2 #9, #16, #17, #18] WindowsLauncher.cs enforces sticky-dir + tight per-file state ACLs, fail-closed machine-wide state/mutex, concurrent-safe DACL edits, and UFWL1BIN staged ownership', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // #9: Sticky-dir ACL on %ProgramData%\UnitFlow\grants — NO inheritable AuthenticatedUsers Modify!
  assert.doesNotMatch(cs, /AuthenticatedUserSid,\s*null\),\s*FileSystemRights\.Modify/s)
  assert.match(cs, /ds\.SetAccessRuleProtection\(true,\s*false\);/)
  assert.match(cs, /WellKnownSidType\.CreatorOwnerSid[\s\S]*?PropagationFlags\.InheritOnly/)
  assert.match(cs, /WellKnownSidType\.AuthenticatedUserSid[\s\S]*?FileSystemRights\.ListDirectory \| FileSystemRights\.CreateFiles \| FileSystemRights\.AppendData[\s\S]*?InheritanceFlags\.None/)
  assert.match(cs, /VerifySharedGrantsDirectorySecurity\(grantsDir\)/)

  // #9: Per-file tight non-inheriting ACL granting write ONLY to SYSTEM, Administrators, creator, workspace owner.
  assert.match(cs, /static FileSecurity BuildStateFileSecurity\(string workspacePath\)/)
  assert.match(cs, /fs\.SetAccessRuleProtection\(true,\s*false\);/)
  assert.match(cs, /new FileStream\(tmp,\s*FileMode\.CreateNew,\s*FileSystemRights\.Write,\s*FileShare\.None,\s*4096,\s*FileOptions\.None,\s*fileSecurity\)/s)

  // #9: Ownership + non-world-writable ACL verification BEFORE trusting state files in orphan sweep & acquire/release.
  assert.match(cs, /static bool IsTrustedStateFile\(string statePath,\s*string workspacePath\)/)
  assert.match(cs, /HasNonNullDacl\(statePath\)/)
  assert.match(cs, /IsTrustedStateFile\(statePath,\s*(?:state\.CanonicalPath|trustTargetPath)\)/)
  assert.match(cs, /if \(existed && !IsTrustedStateFile(?:Core)?\(stateFile,\s*workspace(?:,\s*true)?\)\)/)
  assert.match(cs, /if \(!IsTrustedStateFile(?:Core|OnHandle)?\(stateFile,\s*(?:workspace|trustWorkspace|pinnedTrustHandle)(?:,\s*true)?\)\)\s*\{?\s*throw new IOException/s)
  assert.match(cs, /IsValidMandatoryLabelSddl\(originalSddl\)/)

  // #16: Remove silent fallback from %ProgramData% to %PUBLIC% / UserGrantsDirectory AND from Global\ to Local\ for machineWide path mutexes.
  const sharedGrantsBody = cs.slice(cs.indexOf('static string SharedGrantsDirectory()'), cs.indexOf('static string Sha256Hex('))
  assert.doesNotMatch(sharedGrantsBody, /GetEnvironmentVariable\("PUBLIC"\)/)
  assert.doesNotMatch(sharedGrantsBody, /UserGrantsDirectory\(\)/)
  assert.match(sharedGrantsBody, /EnsureSharedGrantsDir\(programData\)/)
  assert.match(sharedGrantsBody, /throw new IOException\(/)

  const mutexBody = cs.slice(cs.indexOf('static Mutex OpenOrCreateMutex('), cs.indexOf('static void Serialized('))
  assert.match(mutexBody, /if \(machineWide\)[\s\S]*?Mutex\.OpenExisting\(name[\s\S]*?throw new IOException\("Machine-wide sandbox path mutex unavailable/)
  // Local\ fallback may only occur AFTER the machineWide early-return/throw block.
  const machineWideThrowIdx = mutexBody.indexOf('Machine-wide sandbox path mutex unavailable')
  const localFallbackIdx = mutexBody.indexOf('@"Local\\" + name.Substring')
  assert.ok(machineWideThrowIdx > 0 && localFallbackIdx > machineWideThrowIdx)
  assert.doesNotMatch(mutexBody.slice(localFallbackIdx), /machineWide/)

  // #17: DACL preserves NULL DACL, skips redundant add, snapshots unrelated ACEs before/after + pre-write optimistic check.
  const changeRuleBody = cs.slice(cs.indexOf('static void ChangeRule('), cs.indexOf('static string GetMandatoryLabelSddl('))
  assert.match(changeRuleBody, /bool wasNullDacl = \(oldDacl == IntPtr\.Zero\);/)
  assert.match(changeRuleBody, /if \(wasNullDacl\)/)
  assert.match(changeRuleBody, /HasExplicitSidAceWithRights\(oldDacl,\s*sidPtr,\s*targetAceType/)
  assert.match(changeRuleBody, /beforeAllUnrelated = SnapshotUnrelatedAces\(oldDacl,\s*sidPtr,\s*targetAceType,\s*false\)/)
  assert.match(changeRuleBody, /beforeExplicitUnrelated = SnapshotUnrelatedAces\(oldDacl,\s*sidPtr,\s*targetAceType,\s*true\)/)
  assert.match(changeRuleBody, /!AceMultisetEqual\(SnapshotUnrelatedAces\(preDacl,\s*sidPtr,\s*targetAceType,\s*false\),\s*beforeAllUnrelated\)/)
  assert.match(changeRuleBody, /AllAcesPreserved\(SnapshotUnrelatedAces\(verifyDacl,\s*sidPtr,\s*targetAceType,\s*true\),\s*beforeExplicitUnrelated\)/)

  // #18: Binary payload UFWL1BIN magic + strict staged UUID path + hardlink check BEFORE deletion.
  assert.match(cs, /Encoding\.ASCII\.GetBytes\("UFWL1BIN"\)/)
  assert.match(cs, /static bool IsStagedBinaryPayloadPath\(string payloadFile\)/)
  assert.match(cs, /static bool IsValidBinaryPayloadHeader\(byte\[\] raw\)/)
  assert.match(cs, /info\.NumberOfLinks != 1u/)
  assert.match(cs, /ParseBinaryPayload\(raw\)[\s\S]*?SetFileInformationByHandle\(handle,\s*FileDispositionInfo,\s*ref disp/)
  assert.doesNotMatch(cs, /File\.Delete\(payloadFile\)/)
  // Struct alignment check: BY_HANDLE_FILE_INFORMATION must use 32-bit FILETIME pairs (no 8-byte aligned ulong padding bug).
  const bhfiStruct = cs.slice(cs.indexOf('struct ByHandleFileInformation'), cs.indexOf('static extern bool GetFileInformationByHandle'))
  assert.doesNotMatch(bhfiStruct, /\bulong\b/)
  assert.match(bhfiStruct, /public uint CreationTimeLow;/)
  assert.match(bhfiStruct, /public uint NumberOfLinks;/)

  // Strict C# 5.0 syntax + zero SetAccessControl + balanced braces.
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
})

// ---------------------------------------------------------------------------
// [R2 #18 & #19 (P2)] Windows payload magic, strict UUID filenames, safe
// PowerShell deletion order, and < 2,048-char bound for long Unicode paths.
// ---------------------------------------------------------------------------
test('[R2 #18 & #19] windows.mjs enforces UFWL1BIN/UFWL1PS magic, strict RFC 4122 UUID staging, safe PS deletion, and < 2048-char bound even on 109-char Chinese and 3300-char paths', t => {
  const fx = tempFixture(t)
  const psExe = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'

  // 1) Binary payload buffer starts with exact 8-byte UFWL1BIN magic + LE int32 version 1.
  const spec = {
    policy: {
      tier: 'restricted-token-acl-job',
      workspace: 'C:\\work',
      readOnly: false,
      privateRoots: ['C:\\state'],
      stateDirectory: fx.state,
      readPaths: ['C:\\runtime'],
    },
    program: 'C:\\Windows\\System32\\cmd.exe',
    commandLine: '"C:\\Windows\\System32\\cmd.exe" /d /c echo ok',
    cwd: 'C:\\work',
    systemRoot: 'C:\\Windows',
  }
  const binBuf = encodeLauncherPayloadBuffer(spec)
  assert.equal(binBuf.subarray(0, 8).toString('ascii'), 'UFWL1BIN')
  assert.equal(binBuf.readInt32LE(8), 1)
  assert.equal(binBuf.toString('base64'), encodeLauncherPayload(spec))

  // 2) Strict RFC 4122 UUID filenames for BOTH outer and inner staged payloads.
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  fs.mkdirSync(cacheDir, { recursive: true })
  const validBin = writeLauncherPayloadFile({ stateDirectory: fx.state, content: binBuf, extension: 'bin' })
  const validJson = writeLauncherPayloadFile({ stateDirectory: fx.state, content: '{}', extension: 'json' })
  assert.equal(isStagedInnerPayloadPath(validBin, 'bin'), true)
  assert.equal(isStagedInnerPayloadPath(validJson, 'json'), true)
  assert.equal(isStagedInnerPayloadPath(validBin, 'json'), false)
  fs.rmSync(validBin, { force: true })
  fs.rmSync(validJson, { force: true })

  for (const badOuter of [
    path.join(cacheDir, 'outer-payload----.json'),
    path.join(cacheDir, 'outer-payload-abc.json'),
    path.join(cacheDir, 'outer-payload-11111111-2222-4333-8444-55555555555.json'),
    path.join(cacheDir, 'outer-payload-11111111-2222-4333-8444-555555555555-extra.json'),
    path.join(fx.base, 'outer-payload-11111111-2222-4333-8444-555555555555.json'),
  ]) {
    assert.equal(isStagedOuterPayloadPath(badOuter), false, `Must reject invalid outer path ${badOuter}`)
  }
  for (const badInner of [
    path.join(cacheDir, 'payload----.bin'),
    path.join(cacheDir, 'p-123456789abc.json'),
    path.join(cacheDir, 'payload-11111111-2222-4333-8444-555555555555.txt'),
    path.join(fx.base, 'payload-11111111-2222-4333-8444-555555555555.bin'),
  ]) {
    assert.equal(isStagedInnerPayloadPath(badInner), false, `Must reject invalid inner path ${badInner}`)
  }

  // Live CLI check: non-UUID outer payload inside cache with valid JSON marker is STILL rejected & preserved.
  const nonUuidOuter = path.join(cacheDir, 'outer-payload----.json')
  const nonUuidBody = JSON.stringify({ __unitflowStagedPayload: 'v1', version: 1, spec: spec.policy, argv: ['cmd.exe'] })
  fs.writeFileSync(nonUuidOuter, nonUuidBody, { mode: 0o600 })
  const badOuterRes = spawnSync(process.execPath, [native('windows.mjs'), '--payload-file', nonUuidOuter], { encoding: 'utf8' })
  assert.equal(badOuterRes.status, 125)
  assert.equal(fs.readFileSync(nonUuidOuter, 'utf8'), nonUuidBody)
  fs.rmSync(nonUuidOuter, { force: true })

  // 3) Exact Codex R2 #19 counterexamples: 109-code-unit path with 30 Chinese chars AND 3,299-code-unit path!
  const sampleUuid = '11111111-2222-4333-8444-555555555555'
  const chinese109 = 'C:\\' + '测'.repeat(30) + 'a\\.unitflow-launcher-cache\\payload-' + sampleUuid + '.json'
  assert.equal(chinese109.length, 109)
  const huge3299 = 'C:\\Users\\' + '长路径目录测试\\'.repeat(410) + '.unitflow-launcher-cache\\payload-' + sampleUuid + '.json'
  assert.ok(huge3299.length >= 3299)
  const hugeSource = 'C:\\' + '源码路径\\'.repeat(300) + 'WindowsLauncher.cs'

  for (const [label, samplePath, src] of [
    ['109-char-30-chinese', chinese109, undefined],
    ['3300-char-unicode', huge3299, undefined],
    ['109-char-with-explicit-source', chinese109, hugeSource],
    ['3300-char-with-explicit-source', huge3299, hugeSource],
  ]) {
    let capturedEnv = null
    const vec = buildPowerShellFallbackCommand(
      psExe,
      Buffer.from(samplePath, 'utf8').toString('base64'),
      src,
      extra => { capturedEnv = extra },
    )
    const cmdLen = windowsCommandLine(vec).length
    assert.ok(cmdLen < 2048, `${label} exceeded 2048 chars: got ${cmdLen}`)
    assert.equal(capturedEnv.UNITFLOW_WIN_PAYLOAD, samplePath)
    assert.equal(vec.env.UNITFLOW_WIN_PAYLOAD, samplePath)
    if (src) {
      assert.equal(capturedEnv.UNITFLOW_WIN_CS, src)
      assert.equal(vec.env.UNITFLOW_WIN_CS, src)
    }

    const decoded = decodeEncodedCommand(vec)
    // Staged paths MUST NOT be embedded in the EncodedCommand script.
    assert.ok(!decoded.includes(samplePath))
    assert.ok(!decoded.includes('测'))
    // Env vars MUST be cleared before Add-Type / WindowsLauncher::Run.
    assert.ok(decoded.includes('ri env:UNITFLOW_WIN_PAYLOAD'))
    assert.ok(decoded.indexOf('ri env:UNITFLOW_WIN_PAYLOAD') < decoded.indexOf('Add-Type'))
    // #18 & R3 #19: PowerShell MUST NOT delete in finally or before full binary
    // validation; deletion is delegated exclusively to WindowsLauncher.RunStagedPs($p).
    assert.ok(!decoded.includes('finally{'))
    assert.ok(!decoded.includes('$f::Delete($p)'))
    assert.ok(decoded.includes('[UnitFlow.WindowsLauncher]::RunStagedPs($p)'))
    if (!src) {
      const regexCheckIdx = decoded.indexOf('payload-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}')
      const parseIdx = decoded.indexOf('ConvertFrom-Json')
      const magicIdx = decoded.indexOf("'UFWL1PS'")
      const runIdx = decoded.indexOf('[UnitFlow.WindowsLauncher]::RunStagedPs($p)')
      assert.ok(regexCheckIdx > 0 && parseIdx > regexCheckIdx && magicIdx > parseIdx && runIdx > magicIdx)
    }
  }

  // 4) resolveWindowsLauncherCommand PowerShell fallback stages UFWL1PS JSON & passes env via onEnv.
  let stagedPsFile = null
  let psEnv = null
  const psVec = resolveWindowsLauncherCommand({
    ...spec,
    findCompiler: () => null,
    onPayloadFile: file => { stagedPsFile = file },
    onEnv: extra => { psEnv = extra },
  })
  assert.ok(windowsCommandLine(psVec).length < 2048)
  assert.equal(isStagedInnerPayloadPath(stagedPsFile, 'json'), true)
  assert.equal(psEnv.UNITFLOW_WIN_PAYLOAD, stagedPsFile)
  const stagedObj = JSON.parse(fs.readFileSync(stagedPsFile, 'utf8'))
  assert.equal(stagedObj.m, 'UFWL1PS')
  assert.equal(stagedObj.b, encodeLauncherPayload(spec))
  assert.equal(Buffer.from(stagedObj.b, 'base64').subarray(0, 8).toString('ascii'), 'UFWL1BIN')
  fs.rmSync(stagedPsFile, { force: true })
})

// ---------------------------------------------------------------------------
// [R2 #10 (P1)] macOS cannot attest a writable bookmark as read-only:
// AppSandboxHelper.swift sandbox_check + descendant checks AND probe.mjs
// 0o555 root with writable descendant counterexamples.
// ---------------------------------------------------------------------------
test('[R2 #10] AppSandboxHelper.swift uses sandbox_check + descendant checks and probeConfinement rejects writable sandbox on 0o555 root with writable descendants without mutating files', linux, async t => {
  const fx = tempFixture(t)

  // 1) AppSandboxHelper.swift verifies MAC policy via sandbox_check (file-write-data & file-write-create)
  //    on root, granted path, synthetic child, AND bounded non-symlink descendant traversal.
  const swift = fs.readFileSync(native('AppSandboxHelper.swift'), 'utf8')
  assert.match(swift, /@_silgen_name\("sandbox_check"\)/)
  assert.match(swift, /SANDBOX_FILTER_PATH\s*:\s*Int32\s*=\s*1/)
  assert.match(swift, /SANDBOX_CHECK_NO_REPORT\s*:\s*Int32\s*=\s*0x40000000/)
  assert.match(swift, /#if arch\(arm64\)/)
  assert.match(swift, /"file-write-data",\s*"file-write-create"/)
  assert.match(swift, /\/\.unitflow-ro-probe/)
  assert.match(swift, /opendir\(current\.path\)/)
  assert.match(swift, /lstat\(childPath,\s*&st\)/)
  assert.match(swift, /fileType == S_IFLNK/)
  assert.match(swift, /access\(childPath,\s*W_OK\) == 0 \|\| sandboxCheckPath\("file-write-data",\s*childPath\) != 1/)

  // 2) Live counterexample A: 0o555 workspace root containing a 0o444 decoy AND a 0o644 writable descendant.
  //    Ordinary directory permissions block creating a new file under the root, yet a writable sandbox
  //    can write the 0o644 descendant. probeConfinement MUST reject the writable sandbox (exit 5),
  //    accept a genuine read-only sandbox, and NEVER mutate the user's file!
  {
    const ws = path.join(fx.base, 'ro-555-writable-file')
    const sub = path.join(ws, 'sub')
    fs.mkdirSync(sub, { recursive: true })
    const decoyRo = path.join(ws, 'a-readonly.txt')
    const writableDesc = path.join(sub, 'z-writable.txt')
    fs.writeFileSync(decoyRo, 'READONLY_CONTENT', { mode: 0o444 })
    fs.writeFileSync(writableDesc, 'ORIGINAL_WRITABLE_CONTENT', { mode: 0o644 })
    fx.chmod(decoyRo, 0o444, 0o644)
    fx.chmod(sub, 0o555, 0o755)
    fx.chmod(ws, 0o555, 0o755)

    // Disguised workspace-write sandbox MUST be rejected with exit 5 without altering writableDesc!
    await assert.rejects(
      probeConfinement(
        { ...fx.policy, workspace: ws, mode: 'read-only' },
        (challenge, argv) => sandboxLaunch('landlock-seccomp', { ...challenge, mode: 'workspace-write' }, argv),
        { controlInWorkspace: true },
      ),
      /canary exit 5 \(unexpected workspace write access\)/,
    )
    assert.equal(fs.readFileSync(writableDesc, 'utf8'), 'ORIGINAL_WRITABLE_CONTENT')

    // Genuine read-only sandbox MUST pass and leave writableDesc completely untouched!
    await probeConfinement(
      { ...fx.policy, workspace: ws, mode: 'read-only' },
      (challenge, argv) => sandboxLaunch('landlock-seccomp', challenge, argv),
      { controlInWorkspace: true },
    )
    assert.equal(fs.readFileSync(writableDesc, 'utf8'), 'ORIGINAL_WRITABLE_CONTENT')
  }

  // 3) Live counterexample B: 0o555 workspace root with an empty 0o755 writable subdirectory (no files).
  {
    const ws = path.join(fx.base, 'ro-555-writable-subdir')
    const writableSub = path.join(ws, 'writable-sub')
    fs.mkdirSync(writableSub, { recursive: true })
    fx.chmod(ws, 0o555, 0o755)

    await assert.rejects(
      probeConfinement(
        { ...fx.policy, workspace: ws, mode: 'read-only' },
        (challenge, argv) => sandboxLaunch('landlock-seccomp', { ...challenge, mode: 'workspace-write' }, argv),
        { controlInWorkspace: true },
      ),
      /canary exit 5 \(unexpected workspace write access\)/,
    )
    assert.deepEqual(fs.readdirSync(writableSub), [], 'Probe must clean up any file created by a leaky sandbox')

    await probeConfinement(
      { ...fx.policy, workspace: ws, mode: 'read-only' },
      (challenge, argv) => sandboxLaunch('landlock-seccomp', challenge, argv),
      { controlInWorkspace: true },
    )
    assert.deepEqual(fs.readdirSync(writableSub), [])
  }
})

// ---------------------------------------------------------------------------
// [R2 #20 (P2 — Platform side)] macOS App Sandbox accepts executablePath
// outside workspace while still rejecting arbitrary external readPaths, and
// Linux / Windows / Seatbelt grant policy.executablePath cleanly.
// ---------------------------------------------------------------------------
test('[R2 #20] executablePath outside workspace is accepted by App Sandbox and granted by Linux, Windows, and Seatbelt while external readPaths stay rejected', linux, t => {
  const fx = tempFixture(t)
  const externalNode = process.execPath
  const privateExec = path.join(fx.state, 'private-node')
  fs.writeFileSync(privateExec, '#!/bin/sh\n', { mode: 0o755 })

  // 1) App Sandbox policy validator accepts executablePath outside workspace,
  //    still rejects external readPaths, and rejects executablePath inside private paths.
  for (const mode of ['workspace-write', 'read-only']) {
    assert.doesNotThrow(() => validateAppSandboxPolicy({
      workspace: fx.workspace,
      mode,
      privateRoots: [fx.state],
      readPaths: [],
      executablePath: externalNode,
    }))
    assert.throws(
      () => validateAppSandboxPolicy({
        workspace: fx.workspace,
        mode,
        privateRoots: [fx.state],
        readPaths: [externalNode],
      }),
      /cannot grant external readPath outside workspace/,
    )
    assert.throws(
      () => validateAppSandboxPolicy({
        workspace: fx.workspace,
        mode,
        privateRoots: [fx.state],
        readPaths: [],
        executablePath: privateExec,
      }),
      /executablePath cannot overlap private path/,
    )
  }

  // 2) sandboxLaunch('app-sandbox-helper') preserves executablePath separately from readPaths and passes validation.
  const appVec = sandboxLaunch('app-sandbox-helper', {
    ...fx.policy,
    platform: 'darwin',
    mode: 'workspace-write',
    readPaths: [],
    executablePath: externalNode,
  }, [externalNode, '-e', 'process.exit(0)'])
  const appSpec = JSON.parse(appVec[2])
  assert.deepEqual(appSpec.readPaths, [])
  assert.equal(appSpec.executablePath, externalNode)
  assert.doesNotThrow(() => validateAppSandboxPolicy(appSpec))

  // 3) AppSandboxHelper.swift decodes executablePath and verifies isExecutableFile while keeping external readPaths rejected.
  const swift = fs.readFileSync(native('AppSandboxHelper.swift'), 'utf8')
  assert.match(swift, /let executablePath: String\?/)
  assert.match(swift, /if let execPath = policy\.executablePath/)
  assert.match(swift, /FileManager\.default\.isExecutableFile\(atPath: execPath\)/)
  assert.match(swift, /App Sandbox workspace bookmark cannot grant external readPath outside workspace/)

  // 4) Linux Landlock receives executablePath in readPaths and runs external Node cleanly.
  const landlockVec = sandboxLaunch('landlock-seccomp', {
    ...fx.policy,
    readPaths: [],
    executablePath: externalNode,
  }, [externalNode, '-e', 'process.stdout.write("NODE_EXEC_OK")'])
  const landlockSpec = JSON.parse(landlockVec[4])
  assert.ok(landlockSpec.readPaths.includes(externalNode))
  const landlockRes = spawnSync(landlockVec[0], landlockVec.slice(1), { cwd: fx.workspace, encoding: 'utf8' })
  assert.equal(landlockRes.status, 0, landlockRes.stderr)
  assert.equal(landlockRes.stdout, 'NODE_EXEC_OK')

  // 5) Linux Bubblewrap binds executablePath read-only and refuses private executablePath.
  const bwrapArgs = buildBwrapArgs({
    ...fx.policy,
    readPaths: [],
    executablePath: externalNode,
  }, [externalNode, '-v'])
  const realNode = fs.realpathSync(externalNode)
  let boundExec = false
  for (let i = 0; i < bwrapArgs.length - 2; i++) {
    if (bwrapArgs[i] === '--ro-bind' && bwrapArgs[i + 1] === realNode && bwrapArgs[i + 2] === realNode) {
      boundExec = true
    }
  }
  assert.equal(boundExec, true)
  assert.throws(
    () => buildBwrapArgs({ ...fx.policy, executablePath: privateExec }, [privateExec]),
    /Executable path overlaps a private path/,
  )

  // 6) macOS Seatbelt emits literal file-read* + process-exec rule for executablePath and rejects private overlap.
  const sb = seatbeltProfile({
    ...fx.policy,
    platform: 'darwin',
    workspace: '/vault/work',
    directories: ['/vault', '/state'],
    declaredDirectories: ['/vault', '/state'],
    executablePath: '/opt/node/bin/node',
  })
  assert.ok(sb.includes('(allow file-read* process-exec (literal "/opt/node/bin/node"))'))
  assert.throws(
    () => seatbeltProfile({
      ...fx.policy,
      platform: 'darwin',
      workspace: '/work',
      directories: ['/state'],
      declaredDirectories: ['/state'],
      executablePath: '/state/node',
    }),
    /Executable path overlaps a private path/,
  )

  // 7) Windows launch specs include executablePath in readPaths across all 3 tiers.
  for (const tier of ['mxc-processcontainer', 'appcontainer-lpac-job', 'restricted-token-acl-job']) {
    const winSpec = windowsLaunchSpec(tier, {
      platform: 'win32',
      mode: 'workspace-write',
      protect: true,
      workspace: 'C:\\work',
      probeRoot: 'C:\\state',
      directories: ['C:\\state'],
      declaredDirectories: ['C:\\state'],
      absentDirectories: [],
      locations: [],
      privateFiles: [],
      readPaths: [],
      executablePath: 'C:\\Program Files\\nodejs\\node.exe',
      excluded: [],
    })
    assert.ok(winSpec.readPaths.includes('C:\\Program Files\\nodejs\\node.exe'))
  }
})

// ---------------------------------------------------------------------------
// [OpenCode R3 #7 & #17, Pi R3 #18] MXC inner command <= 32,766 UTF-16 text
// limit (CreateProcessW 32,767 includes terminating NUL) and zero-orphan
// staged outer-payload cleanup when MXC SDK is absent or fails.
// ---------------------------------------------------------------------------
test('[OpenCode R3 #7 & #17] MXC enforces 32,766-char CreateProcessW command limit and cleans up staged outer payloads on missing SDK or failed probe', async t => {
  const fx = tempFixture(t)
  const winPolicy = {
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
    readPaths: [],
    excluded: [],
  }
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  const listOuterPayloads = () => (fs.existsSync(cacheDir)
    ? fs.readdirSync(cacheDir).filter(name => name.startsWith('outer-payload-'))
    : [])

  // 1) mxc.mjs uses ONLY dynamic import('@microsoft/mxc-sdk/v1') inside try AFTER identity-bound cleanup of outerPayloadFile.
  const mxcSource = fs.readFileSync(native('mxc.mjs'), 'utf8')
  assert.doesNotMatch(mxcSource, /^\s*import\s+.*['"]@microsoft\/mxc-sdk\/v1['"]/m)
  const cleanupIdx = mxcSource.indexOf('cleanupStagedPayloadFile(outerPayloadFile, outerPayloadIdentity')
  const importIdx = mxcSource.indexOf("await import('@microsoft/mxc-sdk/v1')")
  assert.ok(cleanupIdx > 0 && cleanupIdx < importIdx)
  assert.match(mxcSource, /MXC_COMMAND_TOO_LONG/)

  // 2) Exact boundary 32,766 succeeds in sandboxLaunch; 32,767 fails with MXC_COMMAND_TOO_LONG BEFORE staging!
  const basePrefix = ['cmd.exe', '/d', '/c', 'echo']
  const prefixLen = windowsCommandLine([...basePrefix, '']).length
  const maxArgLen = 32766 - prefixLen
  const exactBoundaryArgv = [...basePrefix, 'A'.repeat(maxArgLen)]
  assert.equal(windowsCommandLine(exactBoundaryArgv).length, 32766)
  const okVec = sandboxLaunch('mxc-processcontainer', winPolicy, exactBoundaryArgv)
  assert.equal(okVec[2], '--payload-file')
  assert.equal(fs.existsSync(okVec[3]), true)
  fs.rmSync(okVec[3], { force: true })
  assert.deepEqual(listOuterPayloads(), [])

  const overBoundaryArgv = [...basePrefix, 'A'.repeat(maxArgLen + 1)]
  assert.equal(windowsCommandLine(overBoundaryArgv).length, 32767)
  assert.throws(
    () => sandboxLaunch('mxc-processcontainer', winPolicy, overBoundaryArgv),
    { code: 'MXC_COMMAND_TOO_LONG' },
  )
  assert.deepEqual(listOuterPayloads(), [], 'Oversized MXC command must fail BEFORE staging outer-payload-*.json')

  // 3) Live mxc.mjs CLI with a manually staged 32,767-char command fails with MXC_COMMAND_TOO_LONG AND unlinks staged file.
  const mxcSpec = windowsLaunchSpec('mxc-processcontainer', winPolicy)
  const oversizedStaged = stageWindowsOuterPayload(mxcSpec, overBoundaryArgv)
  assert.equal(fs.existsSync(oversizedStaged), true)
  const mxcRes = spawnSync(process.execPath, [native('mxc.mjs'), '--payload-file', oversizedStaged], { encoding: 'utf8' })
  assert.equal(mxcRes.status, 125)
  assert.match(mxcRes.stderr, /MXC_COMMAND_TOO_LONG/)
  assert.equal(fs.existsSync(oversizedStaged), false, 'mxc.mjs must clean up staged outer payload even when rejecting oversized command')
  assert.deepEqual(listOuterPayloads(), [])

  // 4) resolveSandbox on win32 when optional @microsoft/mxc-sdk/v1 is absent leaves ZERO orphaned outer payloads
  //    both when LPAC succeeds on real Windows AND when all Windows tiers fail!
  if (process.platform === 'win32') {
    const resolved = await resolveSandbox(winPolicy)
    try {
      assert.ok(['mxc-processcontainer', 'appcontainer-lpac-job', 'restricted-token-acl-job'].includes(resolved.tier))
    } finally {
      resolved.close?.()
    }
    assert.deepEqual(listOuterPayloads(), [], 'resolveSandbox win32 probe (MXC missing -> LPAC fallback) must leave zero orphaned outer-payload-*.json files')
    await assert.rejects(
      resolveSandbox({ ...winPolicy, workspace: path.join(fx.base, 'nonexistent-win-workspace-pi-r2') }),
      { code: 'DIRECT_SANDBOX_UNAVAILABLE' },
    )
    assert.deepEqual(listOuterPayloads(), [], 'Failed resolveSandbox probe must leave zero orphaned outer-payload-*.json files')
  } else {
    await assert.rejects(
      resolveSandbox(winPolicy),
      { code: 'DIRECT_SANDBOX_UNAVAILABLE' },
    )
    assert.deepEqual(listOuterPayloads(), [], 'Failed resolveSandbox probe must leave zero orphaned outer-payload-*.json files')
  }

  // 5) OC R7 #11: probeConfinement MUST NOT blindly delete staged outer payloads
  //    inferred from vector argv by bare pathname; instead cleanup is owned strictly
  //    by the enclosing identity-bound onStagedOuterPayload + cleanupStagedOuterPayloadPath callback!
  let stagedBeforeSpawnFailure = null
  let stagedBeforeSpawnIdentity = null
  await assert.rejects(
    probeConfinement(winPolicy, (challenge, argv) => {
      const vec = sandboxLaunch('mxc-processcontainer', challenge, argv, {
        onStagedOuterPayload: (file, identity) => {
          stagedBeforeSpawnFailure = file
          stagedBeforeSpawnIdentity = identity
        },
      })
      assert.equal(fs.existsSync(stagedBeforeSpawnFailure), true)
      return [path.join(fx.base, 'nonexistent-node-binary'), vec[1], vec[2], vec[3]]
    }),
  )
  assert.ok(stagedBeforeSpawnFailure && stagedBeforeSpawnIdentity?.sha256)
  assert.equal(fs.existsSync(stagedBeforeSpawnFailure), true,
    'probeConfinement must NOT blindly delete staged payload inferred from argv')
  assert.deepEqual(
    cleanupStagedOuterPayloadPath(stagedBeforeSpawnFailure, stagedBeforeSpawnIdentity),
    { status: 'deleted', removed: true },
  )
  assert.equal(fs.existsSync(stagedBeforeSpawnFailure), false)
  assert.deepEqual(listOuterPayloads(), [])
})

// ---------------------------------------------------------------------------
// [OpenCode R3 #8] Consistent Windows PowerShell resolution across
// windows.mjs, probe.mjs, and Pi's pi-operations.mjs.
// ---------------------------------------------------------------------------
test('[OpenCode R3 #8] resolveWindowsPowerShell agrees with pi-operations.mjs and probeConfinement uses it on win32', async t => {
  const fx = tempFixture(t)

  // 1) Pure Windows path precedence: pwsh.exe on PATH -> System32\pwsh.exe -> inbox powershell.exe -> PATH powershell.exe -> inbox fallback.
  const customPwshDir = 'C:\\Program Files\\PowerShell\\7'
  const customPwsh = path.win32.join(customPwshDir, 'pwsh.exe')
  const sys32Pwsh = 'C:\\Windows\\System32\\pwsh.exe'
  const inboxPs = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
  const altPsDir = 'C:\\Tools\\PowerShell'
  const altPs = path.win32.join(altPsDir, 'powershell.exe')

  const winEnv = {
    SystemRoot: 'C:\\Windows',
    PATH: `relative\\dir;"${customPwshDir}";${altPsDir}`,
  }
  assert.equal(
    resolveWindowsPowerShell(winEnv, { exists: p => p === customPwsh || p === inboxPs }),
    customPwsh,
  )
  // Matches pi-operations.mjs resolveShellArgv identically when pwsh.exe is on PATH.
  assert.equal(
    resolveShellArgv('echo ok', { platform: 'win32', env: winEnv, exists: p => p === customPwsh || p === inboxPs })[0],
    customPwsh,
  )
  // Finds pwsh.exe in System32 when not on PATH.
  assert.equal(
    resolveWindowsPowerShell({ SystemRoot: 'C:\\Windows', PATH: '' }, { exists: p => p === sys32Pwsh || p === inboxPs }),
    sys32Pwsh,
  )
  // Falls back to inbox Windows PowerShell when pwsh.exe is absent (and matches pi-operations.mjs).
  assert.equal(
    resolveWindowsPowerShell(winEnv, { exists: p => p === inboxPs }),
    inboxPs,
  )
  assert.equal(
    resolveShellArgv('echo ok', { platform: 'win32', env: winEnv, exists: p => p === inboxPs })[0],
    inboxPs,
  )
  // Falls back to powershell.exe on PATH when inbox is absent.
  assert.equal(
    resolveWindowsPowerShell(winEnv, { exists: p => p === altPs }),
    altPs,
  )
  // Ignores relative PATH entries (never resolves relative\dir\pwsh.exe).
  assert.equal(
    resolveWindowsPowerShell({ SystemRoot: 'C:\\Windows', PATH: 'relative\\dir' }, { exists: p => p.startsWith('relative') }),
    inboxPs,
  )
  // preferPwsh: false (for .NET Framework Add-Type) prefers inbox powershell.exe over pwsh.exe.
  assert.equal(
    resolveWindowsPowerShell(winEnv, { exists: p => p === customPwsh || p === inboxPs, preferPwsh: false }),
    inboxPs,
  )

  // 2) probeConfinement with platform: 'win32' invokes wrap with resolveWindowsPowerShell(process.env).
  const fakeWinRoot = path.join(fx.base, 'FakeWindows')
  const fakePwshDir = path.join(fx.base, 'FakePwsh')
  fs.mkdirSync(path.join(fakeWinRoot, 'System32', 'WindowsPowerShell', 'v1.0'), { recursive: true })
  fs.mkdirSync(fakePwshDir, { recursive: true })
  const fakePwsh = path.join(fakePwshDir, 'pwsh.exe')
  fs.writeFileSync(fakePwsh, '', { mode: 0o755 })

  const savedSystemRoot = process.env.SystemRoot
  const savedPath = process.env.PATH
  t.after(() => {
    if (savedSystemRoot === undefined) delete process.env.SystemRoot
    else process.env.SystemRoot = savedSystemRoot
    if (savedPath === undefined) delete process.env.PATH
    else process.env.PATH = savedPath
  })
  process.env.SystemRoot = fakeWinRoot
  process.env.PATH = fakePwshDir + path.delimiter + (savedPath ?? '')

  let capturedProgram = null
  await assert.rejects(
    probeConfinement(
      { ...fx.policy, platform: 'win32' },
      (_challenge, argv) => {
        capturedProgram = argv[0]
        throw Error('capture-win32-probe-program')
      },
    ),
    /capture-win32-probe-program/,
  )
  assert.equal(capturedProgram, fakePwsh)
  assert.equal(capturedProgram, resolveWindowsPowerShell(process.env))
})
