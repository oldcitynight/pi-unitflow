// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { windowsLaunchSpec } from '../platform/sandbox.mjs'
import {
  cleanupStagedPayloadFile,
  encodeLauncherPayloadBuffer,
  forgetStagedPayloadIdentity,
  getStagedPayloadIdentity,
  isStagedInnerPayloadPath,
  isStagedOuterPayloadPath,
  resolveWindowsLauncherCommand,
  retryPendingStagedPayloadCleanups,
  runStagedWindowsLauncher,
  stageWindowsOuterPayload,
  writeLauncherPayloadFile,
} from '../platform/native/windows.mjs'

const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const windowsSource = () => fs.readFileSync(native('windows.mjs'), 'utf8')
const sha256Hex = data => createHash('sha256').update(data).digest('hex')

function tempFixture(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pi-unitflow-astra-r5-')))
  t.after(() => {
    retryPendingStagedPayloadCleanups()
    fs.rmSync(base, { recursive: true, force: true })
  })
  const workspace = path.join(base, 'work')
  const state = path.join(base, 'state')
  fs.mkdirSync(workspace)
  fs.mkdirSync(state)
  const winPolicy = {
    platform: 'win32',
    mode: 'workspace-write',
    protect: true,
    workspace,
    probeRoot: state,
    directories: [state],
    declaredDirectories: [state],
    absentDirectories: [],
    locations: [],
    privateFiles: [],
    readPaths: [],
    excluded: [],
  }
  const launcherSpec = {
    policy: {
      tier: 'restricted-token-acl-job',
      workspace: 'C:\\work',
      readOnly: false,
      privateRoots: ['C:\\state'],
      stateDirectory: state,
      readPaths: [],
    },
    program: 'C:\\Windows\\System32\\cmd.exe',
    commandLine: '"C:\\Windows\\System32\\cmd.exe" /d /c echo ok',
    cwd: 'C:\\work',
    systemRoot: 'C:\\Windows',
  }
  return {
    base,
    workspace,
    state,
    cacheDir: path.join(state, '.unitflow-launcher-cache'),
    winPolicy,
    launcherSpec,
  }
}

function fakeChildExit(code) {
  return () => {
    const child = new EventEmitter()
    queueMicrotask(() => {
      child.emit('spawn')
      child.emit('close', code)
    })
    return child
  }
}

// ---------------------------------------------------------------------------
// [Pi R5 #14 (P2)] Inner Windows staged payload MUST retry cleanup on transient
// EBUSY/EPERM/EACCES, retain its verified identity in pendingCleanupPayloads if
// retries are exhausted (NEVER forgetting it prematurely), clean up on
// retryPendingStagedPayloadCleanups() / subsequent calls / process exit, and
// STILL refuse to delete SHA-256-mismatched replacements (even under inode reuse).
// ---------------------------------------------------------------------------
test('[Pi R5 #14] runStagedWindowsLauncher retries inner staged payload cleanup on EBUSY/EPERM/EACCES and retains pending identity across persistent EBUSY', async t => {
  const fx = tempFixture(t)

  // 1) Exact R5 #14 repro: child exits 125 + single transient EBUSY/EPERM/EACCES on unlink.
  for (const code of ['EBUSY', 'EPERM', 'EACCES']) {
    let payloadFile = null
    let payloadIdentity = null
    const launchVector = resolveWindowsLauncherCommand({
      ...fx.launcherSpec,
      findCompiler: () => null,
      onPayloadFile: (file, id) => { payloadFile = file; payloadIdentity = id },
    })
    assert.equal(isStagedInnerPayloadPath(payloadFile, 'json'), true)
    assert.ok(payloadIdentity?.sha256)

    const origUnlink = fs.unlinkSync
    let unlinkAttempts = 0
    const transientMock = t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(payloadFile)) {
        unlinkAttempts++
        if (unlinkAttempts === 1) {
          throw Object.assign(Error(`${code}: transient lock`), { code })
        }
      }
      return origUnlink(target)
    })
    try {
      const exitCode = await runStagedWindowsLauncher({
        launchVector,
        env: {},
        payloadFile,
        payloadIdentity,
        spawn: fakeChildExit(125),
        retryAttempts: 4,
        retryDelayMs: 0,
      })
      assert.equal(exitCode, 125)
    } finally {
      transientMock.mock.restore()
    }

    assert.equal(unlinkAttempts, 2, `Single ${code} must be retried inside runStagedWindowsLauncher`)
    assert.equal(fs.existsSync(payloadFile), false, `Payload must be removed after transient ${code}`)
    assert.equal(getStagedPayloadIdentity(payloadFile), null, 'Identity must be forgotten once deleted')
  }

  // 2) Persistent EBUSY exhausts immediate bounded retries -> identity MUST NOT be
  //    forgotten; entry stays pending until EBUSY clears, then retryPendingStagedPayloadCleanups()
  //    deletes it and forgets the identity!
  {
    let payloadFile = null
    let payloadIdentity = null
    const launchVector = resolveWindowsLauncherCommand({
      ...fx.launcherSpec,
      findCompiler: () => null,
      onPayloadFile: (file, id) => { payloadFile = file; payloadIdentity = id },
    })

    const origUnlink = fs.unlinkSync
    let ebusyActive = true
    let unlinkAttempts = 0
    const ebusyMock = t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(payloadFile)) {
        unlinkAttempts++
        if (ebusyActive) {
          throw Object.assign(Error('EBUSY: resource busy or locked'), { code: 'EBUSY' })
        }
      }
      return origUnlink(target)
    })
    try {
      const exitCode = await runStagedWindowsLauncher({
        launchVector,
        env: {},
        payloadFile,
        payloadIdentity,
        spawn: fakeChildExit(125),
        retryAttempts: 2,
        retryDelayMs: 0,
      })
      assert.equal(exitCode, 125)
      // 1 initial attempt + 2 retries = 3 attempts.
      assert.equal(unlinkAttempts, 3)
      assert.equal(fs.existsSync(payloadFile), true, 'Locked file remains on disk while EBUSY persists')
      assert.deepEqual(
        getStagedPayloadIdentity(payloadFile),
        payloadIdentity,
        'Verified identity MUST be retained while cleanup status is retry',
      )

      // Retry while EBUSY is still active -> remains tracked and identity still preserved.
      const stillBusy = retryPendingStagedPayloadCleanups()
      assert.deepEqual(stillBusy, { deleted: 0, missing: 0, mismatch: 0, remaining: 1 })
      assert.equal(unlinkAttempts, 4)
      assert.equal(fs.existsSync(payloadFile), true)
      assert.deepEqual(getStagedPayloadIdentity(payloadFile), payloadIdentity)

      // Once EBUSY clears, retryPendingStagedPayloadCleanups() deletes it and forgets identity.
      ebusyActive = false
      const recovered = retryPendingStagedPayloadCleanups()
      assert.deepEqual(recovered, { deleted: 1, missing: 0, mismatch: 0, remaining: 0 })
      assert.equal(unlinkAttempts, 5)
      assert.equal(fs.existsSync(payloadFile), false)
      assert.equal(getStagedPayloadIdentity(payloadFile), null)

      // Subsequent retry is a clean no-op.
      assert.deepEqual(retryPendingStagedPayloadCleanups(), { deleted: 0, missing: 0, mismatch: 0, remaining: 0 })
      assert.equal(unlinkAttempts, 5)
    } finally {
      ebusyMock.mock.restore()
    }
  }

  // 3) Pending retry MUST STILL refuse to delete a SHA-256-mismatched replacement file
  //    EVEN IF the replacement has the exact same size and reuses the exact same (dev, ino)!
  {
    let payloadFile = null
    let payloadIdentity = null
    const launchVector = resolveWindowsLauncherCommand({
      ...fx.launcherSpec,
      findCompiler: () => null,
      onPayloadFile: (file, id) => { payloadFile = file; payloadIdentity = id },
    })
    const origStat = fs.lstatSync(payloadFile, { bigint: true })
    const replacementText = 'Z'.repeat(Number(origStat.size))

    const origUnlink = fs.unlinkSync
    const origLstat = fs.lstatSync
    const origFstat = fs.fstatSync
    let ebusyActive = true
    const ebusyMock = t.mock.method(fs, 'unlinkSync', target => {
      if (ebusyActive && path.resolve(String(target)) === path.resolve(payloadFile)) {
        throw Object.assign(Error('EBUSY: busy'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      const code = await runStagedWindowsLauncher({
        launchVector,
        env: {},
        payloadFile,
        payloadIdentity,
        spawn: fakeChildExit(125),
        retryAttempts: 1,
        retryDelayMs: 0,
      })
      assert.equal(code, 125)
      assert.deepEqual(getStagedPayloadIdentity(payloadFile), payloadIdentity)
    } finally {
      ebusyMock.mock.restore()
    }

    // Replace with same-size different-content file and mock inode recycling.
    fs.rmSync(payloadFile, { force: true })
    fs.writeFileSync(payloadFile, replacementText, { mode: 0o600 })
    const realNewIno = origLstat(payloadFile, { bigint: true }).ino
    const patchStat = st => new Proxy(st, {
      get(target, prop, receiver) {
        if (prop === 'dev') return typeof target.dev === 'bigint' ? origStat.dev : Number(origStat.dev)
        if (prop === 'ino') return typeof target.ino === 'bigint' ? origStat.ino : Number(origStat.ino)
        const val = Reflect.get(target, prop, receiver)
        return typeof val === 'function' ? val.bind(target) : val
      },
    })
    const lstatMock = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const st = origLstat(p, opts)
      if (st && path.resolve(String(p)) === path.resolve(payloadFile)) return patchStat(st)
      return st
    })
    const fstatMock = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      const st = origFstat(fd, opts)
      const ino = typeof st.ino === 'bigint' ? st.ino : BigInt(st.ino)
      if (ino === realNewIno) return patchStat(st)
      return st
    })
    try {
      const res = retryPendingStagedPayloadCleanups()
      assert.deepEqual(res, { deleted: 0, missing: 0, mismatch: 1, remaining: 0 })
    } finally {
      lstatMock.mock.restore()
      fstatMock.mock.restore()
    }
    assert.equal(fs.readFileSync(payloadFile, 'utf8'), replacementText,
      'Pending cleanup retry MUST preserve SHA-256-mismatched replacement even under inode reuse')
    assert.equal(getStagedPayloadIdentity(payloadFile), null, 'Stale pending identity forgotten after mismatch')
    fs.rmSync(payloadFile, { force: true })
  }

  // 4) Subsequent runStagedWindowsLauncher(), writeLauncherPayloadFile(), and
  //    stageWindowsOuterPayload() automatically flush previously pending cleanups!
  for (const trigger of ['runStagedWindowsLauncher', 'writeLauncherPayloadFile', 'stageWindowsOuterPayload']) {
    let strandedFile = null
    let strandedIdentity = null
    const launchVector = resolveWindowsLauncherCommand({
      ...fx.launcherSpec,
      findCompiler: () => null,
      onPayloadFile: (file, id) => { strandedFile = file; strandedIdentity = id },
    })
    const origUnlink = fs.unlinkSync
    const blockUnlink = t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(strandedFile)) {
        throw Object.assign(Error('EBUSY: busy'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      await runStagedWindowsLauncher({
        launchVector,
        env: {},
        payloadFile: strandedFile,
        payloadIdentity: strandedIdentity,
        spawn: fakeChildExit(125),
        retryAttempts: 0,
        retryDelayMs: 0,
      })
      assert.equal(fs.existsSync(strandedFile), true)
    } finally {
      blockUnlink.mock.restore()
    }

    if (trigger === 'runStagedWindowsLauncher') {
      const code = await runStagedWindowsLauncher({
        launchVector: ['powershell.exe'],
        env: {},
        payloadFile: null,
        spawn: fakeChildExit(0),
      })
      assert.equal(code, 0)
    } else if (trigger === 'writeLauncherPayloadFile') {
      const fresh = writeLauncherPayloadFile({
        stateDirectory: fx.state,
        content: Buffer.from('UFWL1BINfresh'),
        extension: 'bin',
      })
      assert.equal(fs.existsSync(fresh), true)
      fs.rmSync(fresh, { force: true })
      forgetStagedPayloadIdentity(fresh)
    } else {
      const outerSpec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
      const freshOuter = stageWindowsOuterPayload(outerSpec, ['cmd.exe', '/c', 'echo', 'ok'])
      assert.equal(fs.existsSync(freshOuter), true)
      fs.rmSync(freshOuter, { force: true })
      forgetStagedPayloadIdentity(freshOuter)
    }

    assert.equal(fs.existsSync(strandedFile), false,
      `Subsequent ${trigger}() must automatically flush previously pending EBUSY cleanup`)
    assert.equal(getStagedPayloadIdentity(strandedFile), null)
  }

  // 5) Spawn failure before launch with transient EBUSY also cleans up via bounded retry.
  {
    let payloadFile = null
    let payloadIdentity = null
    const launchVector = resolveWindowsLauncherCommand({
      ...fx.launcherSpec,
      findCompiler: () => null,
      onPayloadFile: (file, id) => { payloadFile = file; payloadIdentity = id },
    })
    const origUnlink = fs.unlinkSync
    let attempts = 0
    const oneEbusy = t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(payloadFile) && ++attempts === 1) {
        throw Object.assign(Error('EBUSY: busy on spawn error'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      await assert.rejects(
        runStagedWindowsLauncher({
          launchVector,
          env: {},
          payloadFile,
          payloadIdentity,
          spawn: () => { throw Object.assign(Error('spawn ENOENT'), { code: 'ENOENT' }) },
          retryAttempts: 2,
          retryDelayMs: 0,
        }),
        { code: 'ENOENT' },
      )
    } finally {
      oneEbusy.mock.restore()
    }
    assert.equal(attempts, 2)
    assert.equal(fs.existsSync(payloadFile), false)
    assert.equal(getStagedPayloadIdentity(payloadFile), null)
  }

  // 6) Structural checks on windows.mjs: pendingCleanupPayloads Map, process.once('exit'),
  //    and retry-aware cleanup in main()'s outer & !handedOff finally blocks.
  const src = windowsSource()
  assert.match(src, /const pendingCleanupPayloads = new Map\(\)/)
  assert.match(src, /process\.once\('exit',\s*onProcessExitCleanup\)/)
  assert.match(src, /if \(!handedOff && payloadFile\)\s*\{\s*await cleanupStagedPayloadWithRetry\(payloadFile,\s*payloadIdentity,\s*\{ kind: 'inner' \}\)/s)
  assert.match(src, /if \(outerPayloadOwned && outerPayloadFile\)\s*\{\s*await cleanupStagedPayloadWithRetry\(outerPayloadFile,\s*outerPayloadIdentity,\s*\{ kind: 'outer' \}\)/s)
})

// ---------------------------------------------------------------------------
// [Pi R5 #15 (P2)] Second standard Windows user MUST NOT lose both ACL fallback
// tiers when user A bootstraps or squats %ProgramData%\UnitFlow\grants.
// ---------------------------------------------------------------------------
test('[Pi R5 #15] WindowsLauncher.cs enforces admin-only machine-wide grants dir, prevents standard-user %ProgramData% squatting, verifies per-user grants dirs, and fails closed only on cross-account writable Tier 3', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) IsCurrentProcessAdminOrSystem() checks LocalSystemSid OR WindowsBuiltInRole.Administrator.
  const isAdminBody = cs.slice(
    cs.indexOf('static bool IsCurrentProcessAdminOrSystem()'),
    cs.indexOf('static SecurityIdentifier TargetAdminOwnerSid()'),
  )
  assert.ok(isAdminBody.length > 0)
  assert.match(isAdminBody, /WellKnownSidType\.LocalSystemSid/)
  assert.match(isAdminBody, /identity\.User != null && identity\.User\.Equals\(systemSid\)/)
  assert.match(isAdminBody, /new WindowsPrincipal\(identity\)/)
  assert.match(isAdminBody, /principal\.IsInRole\(WindowsBuiltInRole\.Administrator\)/)

  // 2) Machine-wide VerifySharedGrantsDirectorySecurity STRICTLY requires SYSTEM or
  //    Administrators owner (NEVER trusts a standard user owner, even currentUserSid!).
  const verifySharedBody = cs.slice(
    cs.indexOf('static void VerifySharedGrantsDirectorySecurity('),
    cs.indexOf('static bool IsTrustedStateFile('),
  )
  assert.ok(verifySharedBody.length > 0)
  assert.match(verifySharedBody, /bool trustedOwner = ownerSid\.Equals\(systemSid\) \|\|\s*ownerSid\.Equals\(adminsSid\);/)
  assert.doesNotMatch(verifySharedBody, /currentUserSid/,
    'Machine-wide %ProgramData% verifier must NEVER admit currentUserSid as owner or write trustee')
  assert.match(verifySharedBody, /if \(daclPtr == IntPtr\.Zero\)/)
  assert.match(verifySharedBody, /if \(\(mask & SHARED_DIR_ANY_WRITE_MASK\) != 0\)/)

  // 3) Per-user BuildUserGrantsDirSecurity + VerifyUserGrantsDirectorySecurity protect
  //    %LOCALAPPDATA%\UnitFlow\grants\<SID> strictly to {SYSTEM, Administrators, currentUserSid}.
  const buildUserBody = cs.slice(
    cs.indexOf('static DirectorySecurity BuildUserGrantsDirSecurity('),
    cs.indexOf('static void VerifyUserGrantsDirectorySecurity('),
  )
  assert.ok(buildUserBody.length > 0)
  assert.match(buildUserBody, /ds\.SetAccessRuleProtection\(true,\s*false\);/)
  assert.match(buildUserBody, /WellKnownSidType\.LocalSystemSid/)
  assert.match(buildUserBody, /WellKnownSidType\.BuiltinAdministratorsSid/)
  assert.match(buildUserBody, /currentUserSid,\s*FileSystemRights\.FullControl/s)
  assert.doesNotMatch(buildUserBody, /AuthenticatedUserSid|WorldSid|BuiltinUsersSid/)

  const verifyUserBody = cs.slice(
    cs.indexOf('static void VerifyUserGrantsDirectorySecurity('),
    cs.indexOf('static bool SidInList('),
  )
  assert.ok(verifyUserBody.length > 0)
  assert.match(verifyUserBody, /CreateFileW\([\s\S]*?READ_CONTROL \| FILE_READ_ATTRIBUTES[\s\S]*?FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(verifyUserBody, /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(verifyUserBody, /FILE_ATTRIBUTE_DIRECTORY/)
  assert.match(verifyUserBody, /if \(daclPtr == IntPtr\.Zero\)/)
  assert.match(verifyUserBody, /bool trustedOwner = ownerSid\.Equals\(systemSid\) \|\|\s*ownerSid\.Equals\(adminsSid\) \|\|\s*ownerSid\.Equals\(currentUserSid\);/)
  assert.match(verifyUserBody, /if \(sid\.Equals\(systemSid\) \|\| sid\.Equals\(adminsSid\) \|\| sid\.Equals\(currentUserSid\)\) continue;/)
  assert.match(verifyUserBody, /if \(\(mask & SHARED_DIR_ANY_WRITE_MASK\) != 0\)/)

  // 4) EnsureSharedGrantsDir NEVER lets a standard user create %ProgramData%\UnitFlow\grants!
  const ensureBody = cs.slice(
    cs.indexOf('static string EnsureSharedGrantsDir('),
    cs.indexOf('static string UserGrantsDirectory('),
  )
  assert.ok(ensureBody.length > 0)
  const adminCheckIdx = ensureBody.indexOf('if (!IsCurrentProcessAdminOrSystem())')
  const createUnitFlowIdx = ensureBody.indexOf('Directory.CreateDirectory(unitFlowDir)')
  const createGrantsIdx = ensureBody.indexOf('Directory.CreateDirectory(grantsDir, ds)')
  assert.ok(
    adminCheckIdx > 0 && createUnitFlowIdx > adminCheckIdx && createGrantsIdx > createUnitFlowIdx,
    'Non-admin check MUST precede creating %ProgramData%\\UnitFlow and %ProgramData%\\UnitFlow\\grants',
  )
  assert.match(ensureBody, /TargetAdminOwnerSid\(\)/)
  assert.match(ensureBody, /ds\.SetOwner\(adminOwner\)/)
  assert.match(ensureBody, /SetDirectoryOwnerPinned\(grantsDir,\s*adminOwner\)/)
  assert.match(ensureBody, /VerifySharedGrantsDirectorySecurity\(grantsDir\)/)

  // SetDirectoryOwnerPinned uses handle-pinned SetSecurityInfo(OWNER_SECURITY_INFORMATION), zero SetAccessControl.
  const setOwnerBody = cs.slice(
    cs.indexOf('static void SetDirectoryOwnerPinned('),
    cs.indexOf('static DirectorySecurity BuildUserGrantsDirSecurity('),
  )
  assert.match(setOwnerBody, /READ_CONTROL \| WRITE_OWNER \| FILE_READ_ATTRIBUTES/)
  assert.match(setOwnerBody, /FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(setOwnerBody, /SetSecurityInfo\(handle,\s*SE_FILE_OBJECT,\s*OWNER_SECURITY_INFORMATION,\s*sidPtr/)

  // 5) UserGrantsDirectory creates with BuildUserGrantsDirSecurity and ALWAYS verifies with VerifyUserGrantsDirectorySecurity.
  const userDirBody = cs.slice(
    cs.indexOf('static string UserGrantsDirectory()'),
    cs.indexOf('static string SharedGrantsDirectory()'),
  )
  assert.ok(userDirBody.length > 0)
  assert.match(userDirBody, /Directory\.CreateDirectory\(dir,\s*BuildUserGrantsDirSecurity\(currentUserSid\)\)/)
  assert.match(userDirBody, /VerifyUserGrantsDirectorySecurity\(dir\)/)

  // 6) SharedGrantsDirectory(string workspacePath, bool needsIntegrityLabelLock) implements exact multi-user policy.
  const sharedPolicyBody = cs.slice(
    cs.indexOf('static string TryEnsureAdminSharedGrantsDir()'),
    cs.indexOf('sealed class PathHolder'),
  )
  assert.ok(sharedPolicyBody.length > 0)
  assert.match(sharedPolicyBody, /static string SharedGrantsDirectory\(string workspacePath,\s*bool needsIntegrityLabelLock\)/)
  assert.match(sharedPolicyBody, /string adminSharedDir = TryEnsureAdminSharedGrantsDir\(\);/)
  assert.match(sharedPolicyBody, /if \(adminSharedDir != null\) return adminSharedDir;/)
  assert.doesNotMatch(sharedPolicyBody, /if \(!needsIntegrityLabelLock\)\s*\{\s*return UserGrantsDirectory\(\);\s*\}/s,
    'DSH R10 #16: cross-account Tier 2 / read-only Tier 3 must NEVER silently record hidden holders in private per-user storage')
  assert.match(sharedPolicyBody, /SecurityIdentifier workspaceOwner = GetOwnerSid\(workspacePath\);/)
  assert.match(sharedPolicyBody, /if \(currentUserSid != null && workspaceOwner != null && workspaceOwner\.Equals\(currentUserSid\) &&\s*IsStrictlySingleUserWorkspace\(workspacePath,\s*currentUserSid\)\)\s*\{\s*return UserGrantsDirectory\(\);\s*\}/s)
  assert.match(sharedPolicyBody, /throw new IOException\([\s\S]*?an Administrator must provision %ProgramData%\\\\UnitFlow\\\\grants/)

  // 7) Provision calls SharedGrantsDirectory(workspace, !app && !readOnly), isolates journals in UserJournalDirectory(userDirectory) (\pi), and migrates legacy root journals cleanly.
  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.match(provisionBody, /string sharedDirectory = SharedGrantsDirectory\(workspace,\s*!app && !readOnly\);/)
  assert.match(provisionBody, /string userDirectory = UserGrantsDirectory\(\);/)
  assert.match(provisionBody, /string journalDirectory = UserJournalDirectory\(userDirectory\);/)
  assert.match(provisionBody, /SweepStaleJournals\(journalDirectory,\s*sharedDirectory,\s*false\);/)
  assert.match(provisionBody, /SweepStaleJournals\(userDirectory,\s*sharedDirectory,\s*true\);/)
  assert.match(provisionBody, /SweepOrphanSharedStates\(userDirectory\);/)
  assert.match(provisionBody, /SweepOrphanSharedStates\(sharedDirectory\);/)

  // 8) Strict C# 5.0 syntax, zero SetAccessControl, balanced braces.
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)

  // 9) Exhaustive multi-user behavioral decision table matching the exact C# implementation.
  const SYSTEM = 'S-1-5-18'
  const ADMINS = 'S-1-5-32-544'
  const USER_A = 'S-1-5-21-100-200-300-1001'
  const USER_B = 'S-1-5-21-100-200-300-1002'

  const verifyMachineWide = dir =>
    dir.exists && !dir.reparse && dir.daclValid && (dir.owner === SYSTEM || dir.owner === ADMINS)

  function resolveGrantsDir({ programDataDir, currentUser, isAdmin, workspaceOwner }) {
    // TryEnsureAdminSharedGrantsDir -> EnsureSharedGrantsDir
    let adminDir = null
    if (programDataDir.exists) {
      if (verifyMachineWide(programDataDir)) adminDir = 'ProgramData'
    } else if (isAdmin) {
      programDataDir.exists = true
      programDataDir.owner = currentUser === SYSTEM ? SYSTEM : ADMINS
      programDataDir.daclValid = true
      programDataDir.reparse = false
      if (verifyMachineWide(programDataDir)) adminDir = 'ProgramData'
    }
    if (adminDir) return { ok: true, dir: adminDir }
    if (currentUser && workspaceOwner && workspaceOwner === currentUser) {
      return { ok: true, dir: `LocalAppData:${currentUser}` }
    }
    return { ok: false, error: 'ADMIN_PROVISION_REQUIRED' }
  }

  // Case A: Fresh non-admin machine — User A runs FIRST, then User B runs ALL single-user tiers!
  const freshProgramData = { exists: false, owner: null, daclValid: false, reparse: false }
  for (const [app, readOnly] of [[true, false], [true, true], [false, true], [false, false]]) {
    assert.deepEqual(
      resolveGrantsDir({ programDataDir: freshProgramData, currentUser: USER_A, isAdmin: false, workspaceOwner: USER_A, app, readOnly }),
      { ok: true, dir: `LocalAppData:${USER_A}` },
    )
    assert.equal(freshProgramData.exists, false, 'Standard user A MUST NEVER create %ProgramData%\\UnitFlow\\grants')
    assert.deepEqual(
      resolveGrantsDir({ programDataDir: freshProgramData, currentUser: USER_B, isAdmin: false, workspaceOwner: USER_B, app, readOnly }),
      { ok: true, dir: `LocalAppData:${USER_B}` },
    )
    assert.equal(freshProgramData.exists, false, 'Standard user B MUST NEVER create %ProgramData%\\UnitFlow\\grants')
  }

  // Case B: Malicious/legacy standard User A already squatted %ProgramData%\UnitFlow\grants!
  // User B STILL succeeds on Tier 2, read-only Tier 3, AND B's own-workspace writable Tier 3!
  const squattedProgramData = { exists: true, owner: USER_A, daclValid: true, reparse: false }
  for (const [app, readOnly] of [[true, false], [true, true], [false, true], [false, false]]) {
    assert.deepEqual(
      resolveGrantsDir({ programDataDir: squattedProgramData, currentUser: USER_B, isAdmin: false, workspaceOwner: USER_B, app, readOnly }),
      { ok: true, dir: `LocalAppData:${USER_B}` },
      `Squatted %ProgramData% owned by User A must NEVER block User B (app=${app}, readOnly=${readOnly})`,
    )
  }

  // Case C: Cross-account writable Tier 3 WITHOUT admin-provisioned %ProgramData% MUST fail closed!
  assert.deepEqual(
    resolveGrantsDir({ programDataDir: freshProgramData, currentUser: USER_B, isAdmin: false, workspaceOwner: USER_A, app: false, readOnly: false }),
    { ok: false, error: 'ADMIN_PROVISION_REQUIRED' },
  )
  assert.deepEqual(
    resolveGrantsDir({ programDataDir: squattedProgramData, currentUser: USER_B, isAdmin: false, workspaceOwner: USER_A, app: false, readOnly: false }),
    { ok: false, error: 'ADMIN_PROVISION_REQUIRED' },
  )
  assert.deepEqual(
    resolveGrantsDir({ programDataDir: freshProgramData, currentUser: USER_B, isAdmin: false, workspaceOwner: null, app: false, readOnly: false }),
    { ok: false, error: 'ADMIN_PROVISION_REQUIRED' },
  )

  // Case D (hardened in DSH R10 #16): Cross-account Tier 2 / read-only Tier 3 WITHOUT admin %ProgramData%
  // MUST ALSO fail closed so User B never records hidden holders for User A's workspace in B's private %LOCALAPPDATA%!
  assert.deepEqual(
    resolveGrantsDir({ programDataDir: freshProgramData, currentUser: USER_B, isAdmin: false, workspaceOwner: USER_A, app: true, readOnly: false }),
    { ok: false, error: 'ADMIN_PROVISION_REQUIRED' },
  )
  assert.deepEqual(
    resolveGrantsDir({ programDataDir: freshProgramData, currentUser: USER_B, isAdmin: false, workspaceOwner: USER_A, app: false, readOnly: true }),
    { ok: false, error: 'ADMIN_PROVISION_REQUIRED' },
  )

  // Case E: Admin provisions %ProgramData%\UnitFlow\grants -> Admin, User A, and User B ALL share it, including cross-account writable Tier 3!
  const adminProgramData = { exists: false, owner: null, daclValid: false, reparse: false }
  assert.deepEqual(
    resolveGrantsDir({ programDataDir: adminProgramData, currentUser: USER_A, isAdmin: true, workspaceOwner: USER_A, app: false, readOnly: false }),
    { ok: true, dir: 'ProgramData' },
  )
  assert.equal(adminProgramData.owner, ADMINS)
  assert.deepEqual(
    resolveGrantsDir({ programDataDir: adminProgramData, currentUser: USER_B, isAdmin: false, workspaceOwner: USER_A, app: false, readOnly: false }),
    { ok: true, dir: 'ProgramData' },
  )
})

// ---------------------------------------------------------------------------
// [DSH R8 P2 #18] Staging-error catch blocks MUST capture (dev, ino, size) via
// fstatSync(fd) while holding the open O_CREAT|O_EXCL fd and ONLY call strict
// identity+size+SHA-256 cleanupStagedPayloadFile — NEVER unchecked pathname unlink!
// ---------------------------------------------------------------------------
test('[DSH R8 P2 #18] Staging-error catch blocks preserve replacement files (including same-size same-inode) and never perform unchecked pathname unlinks', t => {
  const fx = tempFixture(t)
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)

  // 1) Static guard: writeLauncherPayloadFile / stageWindowsOuterPayload use
  //    O_CREAT|O_EXCL openSync + fstatSync(fd) + strict cleanupStagedPayloadFile,
  //    with ZERO unchecked fs.rmSync(file) in staging catch blocks!
  const src = windowsSource()
  const stagingBlock = src.slice(
    src.indexOf('function writeExclusiveStagedPayloadFile('),
    src.indexOf('export function cleanupStagedPayloadFile('),
  )
  assert.ok(stagingBlock.length > 0)
  assert.match(stagingBlock, /fs\.constants\.O_CREAT \| fs\.constants\.O_EXCL \| fs\.constants\.O_WRONLY/)
  assert.match(stagingBlock, /const expectedSha256 = createHash\('sha256'\)\.update\(bytes\)\.digest\('hex'\)/)
  assert.match(stagingBlock, /fs\.fstatSync\(fd,\s*\{ bigint: true \}\)/)
  assert.match(stagingBlock, /cleanupStagedPayloadFile\(file,\s*cleanupIdentity,\s*\{ kind \}\)/)
  assert.doesNotMatch(stagingBlock, /fs\.rmSync\(/)
  assert.doesNotMatch(stagingBlock, /fs\.unlinkSync\(/)

  // 2) Mid-write ENOSPC where an independent replacement file is swapped into the
  //    staged path BEFORE catch runs (including same-size same-inode reuse!) ->
  //    catch MUST preserve the replacement file for BOTH inner (.bin/.json) & outer!
  for (const kind of ['outer', 'inner-bin', 'inner-json']) {
    const origOpen = fs.openSync
    const origWrite = fs.writeSync
    const origLstat = fs.lstatSync
    const origFstat = fs.fstatSync
    let createdPath = null
    let origInoStat = null
    let replacementIno = null
    const replacementBytes = Buffer.from('REPL') // exact 4 bytes matching partial write length!

    const patchStat = st => new Proxy(st, {
      get(target, prop, receiver) {
        if (prop === 'dev') return typeof target.dev === 'bigint' ? origInoStat.dev : Number(origInoStat.dev)
        if (prop === 'ino') return typeof target.ino === 'bigint' ? origInoStat.ino : Number(origInoStat.ino)
        const val = Reflect.get(target, prop, receiver)
        return typeof val === 'function' ? val.bind(target) : val
      },
    })

    const openMock = t.mock.method(fs, 'openSync', (file, flags, mode) => {
      const fd = origOpen(file, flags, mode)
      if (!createdPath && typeof file === 'string' && (isStagedOuterPayloadPath(file) || isStagedInnerPayloadPath(file))) {
        createdPath = file
      }
      return fd
    })
    let injected = false
    const writeMock = t.mock.method(fs, 'writeSync', (fd, buf, offset, length, position) => {
      if (injected) return origWrite(fd, buf, offset, length, position)
      injected = true
      origWrite(fd, buf, offset, Math.min(length, 4), position)
      origInoStat = origFstat(fd, { bigint: true })
      // Concurrently unlink our partial file and place an independent SAME-SIZE
      // replacement file at the exact same pathname!
      fs.unlinkSync(createdPath)
      const repFd = origOpen(createdPath, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600)
      try {
        origWrite(repFd, replacementBytes, 0, replacementBytes.length)
      } finally {
        fs.closeSync(repFd)
      }
      replacementIno = origLstat(createdPath, { bigint: true }).ino
      throw Object.assign(Error('ENOSPC: no space left on device'), { code: 'ENOSPC' })
    })
    const lstatMock = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const st = origLstat(p, opts)
      if (st && replacementIno !== null && createdPath && path.resolve(String(p)) === path.resolve(createdPath)) {
        return patchStat(st)
      }
      return st
    })
    const fstatMock = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      const st = origFstat(fd, opts)
      const ino = typeof st.ino === 'bigint' ? st.ino : BigInt(st.ino)
      if (replacementIno !== null && ino === replacementIno) return patchStat(st)
      return st
    })
    try {
      assert.throws(() => {
        if (kind === 'outer') {
          stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'swap'])
        } else if (kind === 'inner-bin') {
          writeLauncherPayloadFile({ stateDirectory: fx.state, content: Buffer.from('UFWL1BIN_ORIG'), extension: 'bin' })
        } else {
          writeLauncherPayloadFile({ stateDirectory: fx.state, content: '{"m":"UFWL1PS","orig":true}', extension: 'json' })
        }
      }, { code: 'ENOSPC' })
    } finally {
      fstatMock.mock.restore()
      lstatMock.mock.restore()
      writeMock.mock.restore()
      openMock.mock.restore()
    }

    assert.ok(createdPath)
    assert.deepEqual(
      fs.readFileSync(createdPath),
      replacementBytes,
      `Staging error catch for ${kind} MUST preserve same-size same-inode replacement file via SHA-256 mismatch`,
    )
    fs.rmSync(createdPath, { force: true })
  }

  // 3) Post-write closeSync failure after fstatSync captured full identity:
  //    unmodified original IS cleaned up, whereas a same-size replacement IS preserved!
  for (const swapReplacement of [false, true]) {
    const origOpen = fs.openSync
    const origClose = fs.closeSync
    let createdPath = null
    let targetFd = null
    let replacementContent = null

    const openMock = t.mock.method(fs, 'openSync', (file, flags, mode) => {
      const fd = origOpen(file, flags, mode)
      if (!createdPath && typeof file === 'string' && isStagedInnerPayloadPath(file, 'bin')) {
        createdPath = file
        targetFd = fd
      }
      return fd
    })
    const closeMock = t.mock.method(fs, 'closeSync', fd => {
      const result = origClose(fd)
      if (fd === targetFd) {
        targetFd = null
        if (swapReplacement) {
          const sz = fs.lstatSync(createdPath).size
          replacementContent = Buffer.alloc(sz, 0x52)
          fs.unlinkSync(createdPath)
          fs.writeFileSync(createdPath, replacementContent, { mode: 0o600 })
        }
        throw Object.assign(Error('EIO: delayed close flush failure'), { code: 'EIO' })
      }
      return result
    })
    try {
      assert.throws(
        () => writeLauncherPayloadFile({
          stateDirectory: fx.state,
          content: encodeLauncherPayloadBuffer({
            policy: fx.launcherSpec.policy,
            program: fx.launcherSpec.program,
            commandLine: fx.launcherSpec.commandLine,
            cwd: fx.launcherSpec.cwd,
          }),
          extension: 'bin',
        }),
        { code: 'EIO' },
      )
    } finally {
      closeMock.mock.restore()
      openMock.mock.restore()
    }
    if (swapReplacement) {
      assert.deepEqual(fs.readFileSync(createdPath), replacementContent,
        'Post-close staging error catch MUST preserve replacement file')
      fs.rmSync(createdPath, { force: true })
    } else {
      assert.equal(fs.existsSync(createdPath), false,
        'Post-close staging error catch MUST clean up unmodified original file')
    }
  }

  // 4) Staging error catch + transient EBUSY retains entry for retryPendingStagedPayloadCleanups().
  {
    const origOpen = fs.openSync
    const origWrite = fs.writeSync
    const origUnlink = fs.unlinkSync
    let createdPath = null
    let blockUnlink = true

    const openMock = t.mock.method(fs, 'openSync', (file, flags, mode) => {
      const fd = origOpen(file, flags, mode)
      if (!createdPath && typeof file === 'string' && isStagedInnerPayloadPath(file, 'json')) {
        createdPath = file
      }
      return fd
    })
    const writeMock = t.mock.method(fs, 'writeSync', (fd, buf, offset, length, position) => {
      origWrite(fd, buf, offset, Math.min(length, 4), position)
      throw Object.assign(Error('ENOSPC: partial'), { code: 'ENOSPC' })
    })
    const unlinkMock = t.mock.method(fs, 'unlinkSync', target => {
      if (blockUnlink && createdPath && path.resolve(String(target)) === path.resolve(createdPath)) {
        throw Object.assign(Error('EBUSY: busy during staging catch'), { code: 'EBUSY' })
      }
      return origUnlink(target)
    })
    try {
      assert.throws(
        () => writeLauncherPayloadFile({ stateDirectory: fx.state, content: '{"m":"UFWL1PS"}', extension: 'json' }),
        { code: 'ENOSPC' },
      )
      assert.equal(fs.existsSync(createdPath), true)
      assert.ok(getStagedPayloadIdentity(createdPath)?.sha256)
      blockUnlink = false
      assert.deepEqual(retryPendingStagedPayloadCleanups(), { deleted: 1, missing: 0, mismatch: 0, remaining: 0 })
      assert.equal(fs.existsSync(createdPath), false)
      assert.equal(getStagedPayloadIdentity(createdPath), null)
    } finally {
      unlinkMock.mock.restore()
      writeMock.mock.restore()
      openMock.mock.restore()
    }
  }
})

// ---------------------------------------------------------------------------
// [DSH R8 P2 #19] cleanupStagedPayloadFile MUST check st.size !== expectedIdentity.size
// on fstatSync BEFORE reading ANY bytes (zero bytes read), AND read strictly
// bounded to Number(expectedIdentity.size) + 1 bytes via fs.readSync loop
// (returning 'mismatch', NEVER 'retry', if the file grows during read).
// ---------------------------------------------------------------------------
test('[DSH R8 P2 #19] cleanupStagedPayloadFile reads zero bytes on fstatSync size mismatch and bounds fs.readSync strictly to expectedSize + 1 on concurrent growth', t => {
  const fx = tempFixture(t)

  // 1) Static guard: cleanupStagedPayloadFile must NEVER call unbounded fs.readFileSync(fd).
  const cleanupBody = windowsSource().slice(
    windowsSource().indexOf('export function cleanupStagedPayloadFile('),
    windowsSource().indexOf('export function writeLauncherPayloadFile('),
  )
  assert.ok(cleanupBody.length > 0)
  assert.doesNotMatch(cleanupBody, /fs\.readFileSync\(fd\)/)
  assert.match(cleanupBody, /st\.size !== expectedIdentity\.size/)
  assert.match(cleanupBody, /hashExactBoundedFd\(fd,\s*expectedIdentity\.size\)/)

  // 2) Size mismatch discovered at fstatSync(fd) (after lstatSync matched!) MUST
  //    return { status: 'mismatch', removed: false } IMMEDIATELY with ZERO bytes read!
  {
    const file = writeLauncherPayloadFile({
      stateDirectory: fx.state,
      content: Buffer.alloc(64, 0x41),
      extension: 'bin',
    })
    const expectedId = getStagedPayloadIdentity(file)
    // Grow the real file to 128 KiB on disk while mocking lstatSync to still report 64n
    // so execution reaches openNoFollow -> fstatSync(fd)!
    fs.appendFileSync(file, Buffer.alloc(128 * 1024, 0x42))
    const origLstat = fs.lstatSync
    const origReadSync = fs.readSync
    const origReadFileSync = fs.readFileSync
    let readSyncCalls = 0
    let readFileSyncCalls = 0

    const lstatMock = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const st = origLstat(p, opts)
      if (st && path.resolve(String(p)) === path.resolve(file)) {
        return new Proxy(st, {
          get(target, prop, receiver) {
            if (prop === 'size') return typeof target.size === 'bigint' ? expectedId.size : Number(expectedId.size)
            const val = Reflect.get(target, prop, receiver)
            return typeof val === 'function' ? val.bind(target) : val
          },
        })
      }
      return st
    })
    const readSyncMock = t.mock.method(fs, 'readSync', (...args) => {
      readSyncCalls++
      return origReadSync(...args)
    })
    const readFileMock = t.mock.method(fs, 'readFileSync', (...args) => {
      readFileSyncCalls++
      return origReadFileSync(...args)
    })
    let outcome
    try {
      outcome = cleanupStagedPayloadFile(file, expectedId, { kind: 'inner' })
    } finally {
      readFileMock.mock.restore()
      readSyncMock.mock.restore()
      lstatMock.mock.restore()
    }

    assert.deepEqual(outcome, { status: 'mismatch', removed: false })
    assert.equal(readSyncCalls, 0, 'fstatSync size mismatch MUST read ZERO bytes via fs.readSync')
    assert.equal(readFileSyncCalls, 0, 'fstatSync size mismatch MUST NOT call fs.readFileSync')
    assert.equal(fs.existsSync(file), true, 'Grown file must be preserved on size mismatch')
    assert.equal(getStagedPayloadIdentity(file), null)
    fs.rmSync(file, { force: true })
  }

  // 3) Concurrent growth AFTER fstatSync(fd): fs.readSync loop MUST read AT MOST
  //    Number(expectedIdentity.size) + 1 bytes and return 'mismatch' (NEVER 'retry')!
  {
    const file = writeLauncherPayloadFile({
      stateDirectory: fx.state,
      content: Buffer.alloc(64, 0x43),
      extension: 'bin',
    })
    const expectedId = getStagedPayloadIdentity(file)
    // Grow file on disk to 256 KiB while mocking BOTH lstatSync AND fstatSync to report 64n.
    fs.appendFileSync(file, Buffer.alloc(256 * 1024, 0x44))
    const realIno = fs.lstatSync(file, { bigint: true }).ino
    const origLstat = fs.lstatSync
    const origFstat = fs.fstatSync
    const origReadSync = fs.readSync
    let totalBytesRequested = 0
    let totalBytesRead = 0

    const fakeSize = st => new Proxy(st, {
      get(target, prop, receiver) {
        if (prop === 'size') return typeof target.size === 'bigint' ? expectedId.size : Number(expectedId.size)
        const val = Reflect.get(target, prop, receiver)
        return typeof val === 'function' ? val.bind(target) : val
      },
    })
    const lstatMock = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const st = origLstat(p, opts)
      if (st && path.resolve(String(p)) === path.resolve(file)) return fakeSize(st)
      return st
    })
    const fstatMock = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      const st = origFstat(fd, opts)
      const ino = typeof st.ino === 'bigint' ? st.ino : BigInt(st.ino)
      if (ino === realIno) return fakeSize(st)
      return st
    })
    const readSyncMock = t.mock.method(fs, 'readSync', (fd, buf, offset, length, position) => {
      totalBytesRequested += length
      const n = origReadSync(fd, buf, offset, length, position)
      totalBytesRead += n
      return n
    })
    let outcome
    try {
      outcome = cleanupStagedPayloadFile(file, expectedId, { kind: 'inner' })
    } finally {
      readSyncMock.mock.restore()
      fstatMock.mock.restore()
      lstatMock.mock.restore()
    }

    assert.deepEqual(outcome, { status: 'mismatch', removed: false },
      'File growing during bounded read MUST return mismatch (NEVER retry)')
    assert.equal(totalBytesRequested, 65, 'Read request must be strictly bounded to expectedSize + 1 (65 bytes)')
    assert.equal(totalBytesRead, 65, 'Total bytes read must be strictly bounded to expectedSize + 1 (65 bytes)')
    assert.equal(fs.existsSync(file), true, 'Grown file must NOT be deleted')
    assert.equal(getStagedPayloadIdentity(file), null)
    fs.rmSync(file, { force: true })
  }

  // 4) Concurrent truncation after fstatSync -> returns 'mismatch' (preserves file);
  //    exact 0-byte file boundary verifies SHA-256 of empty buffer and deletes cleanly,
  //    and 0-byte file growing to 1+ bytes stops after 1 byte with 'mismatch'!
  {
    const truncFile = writeLauncherPayloadFile({
      stateDirectory: fx.state,
      content: Buffer.alloc(64, 0x45),
      extension: 'bin',
    })
    const expectedId = getStagedPayloadIdentity(truncFile)
    fs.truncateSync(truncFile, 16)
    const realIno = fs.lstatSync(truncFile, { bigint: true }).ino
    const origLstat = fs.lstatSync
    const origFstat = fs.fstatSync
    const fakeSize = st => new Proxy(st, {
      get(target, prop, receiver) {
        if (prop === 'size') return typeof target.size === 'bigint' ? expectedId.size : Number(expectedId.size)
        const val = Reflect.get(target, prop, receiver)
        return typeof val === 'function' ? val.bind(target) : val
      },
    })
    const lstatMock = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const st = origLstat(p, opts)
      if (st && path.resolve(String(p)) === path.resolve(truncFile)) return fakeSize(st)
      return st
    })
    const fstatMock = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      const st = origFstat(fd, opts)
      const ino = typeof st.ino === 'bigint' ? st.ino : BigInt(st.ino)
      if (ino === realIno) return fakeSize(st)
      return st
    })
    let outcome
    try {
      outcome = cleanupStagedPayloadFile(truncFile, expectedId, { kind: 'inner' })
    } finally {
      fstatMock.mock.restore()
      lstatMock.mock.restore()
    }
    assert.deepEqual(outcome, { status: 'mismatch', removed: false })
    assert.equal(fs.existsSync(truncFile), true)
    fs.rmSync(truncFile, { force: true })

    // 0-byte empty file exact match -> deletes cleanly.
    const emptyFile = writeLauncherPayloadFile({
      stateDirectory: fx.state,
      content: Buffer.alloc(0),
      extension: 'bin',
    })
    const emptyId = getStagedPayloadIdentity(emptyFile)
    assert.equal(emptyId.size, 0n)
    assert.equal(emptyId.sha256, sha256Hex(Buffer.alloc(0)))
    assert.deepEqual(cleanupStagedPayloadFile(emptyFile, emptyId, { kind: 'inner' }), { status: 'deleted', removed: true })
    assert.equal(fs.existsSync(emptyFile), false)
  }
})

// ---------------------------------------------------------------------------
// [OC R6 #16] mxc.mjs MUST preserve full { dev, ino, size, sha256 } identity
// from readWindowsOuterPayload and call strict cleanupStagedPayloadFile in BOTH
// initial removal and finally — NEVER boolean ownership or bare fs.rmSync!
// ---------------------------------------------------------------------------
test('[OC R6 #16] mxc.mjs preserves full outer payload identity and performs strict identity-bound cleanup in both initial removal and finally', t => {
  const fx = tempFixture(t)
  const mxcSrc = fs.readFileSync(native('mxc.mjs'), 'utf8')

  // 1) Structural guards on mxc.mjs.
  assert.match(mxcSrc, /import \{[^}]*cleanupStagedPayloadFile[^}]*\} from '\.\/windows\.mjs'/)
  assert.match(mxcSrc, /let outerPayloadIdentity = null/)
  assert.match(mxcSrc, /readWindowsOuterPayload\(outerPayloadFile,\s*identity => \{\s*outerPayloadIdentity = identity \?\? null\s*\}\)/s)
  const cleanupMatches = mxcSrc.match(/cleanupStagedPayloadFile\(outerPayloadFile,\s*outerPayloadIdentity,\s*\{ kind: 'outer' \}\)/g) || []
  assert.equal(cleanupMatches.length, 2, 'mxc.mjs must call strict cleanupStagedPayloadFile in BOTH initial removal and finally')
  assert.match(mxcSrc, /if \(outcome\.status !== 'retry'\) outerPayloadIdentity = null/)
  assert.doesNotMatch(mxcSrc, /outerPayloadOwned/)
  assert.doesNotMatch(mxcSrc, /fs\.rmSync\(outerPayloadFile/)
  assert.doesNotMatch(mxcSrc, /fs\.unlinkSync\(outerPayloadFile/)

  // 2) Live CLI verification: mxc.mjs preserves an independently swapped replacement
  //    file placed at outerPayloadFile between readWindowsOuterPayload and cleanup!
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  const staged = stageWindowsOuterPayload(spec, ['cmd.exe', '/d', '/c', 'echo', 'ok'])
  const origSize = fs.lstatSync(staged).size
  const replacementBody = 'M'.repeat(origSize)
  const sdk = `export const getPlatformSupport = () => ({ isSupported: true, availableMethods: ['processcontainer'] })
    export const run = async () => ({ stdout: 'OK', stderr: '', exitCode: 0 })`
  // Hook replaces the file with a same-size different-content replacement right
  // after readWindowsOuterPayload finishes its post-read lstatSync (on the 3rd
  // lstatSync of outerPayloadFile, which is cleanupStagedPayloadFile's pre-check).
  const hook = `
    import fs from 'node:fs'
    import path from 'node:path'
    import { registerHooks } from 'node:module'
    registerHooks({
      resolve(s, c, next) {
        return s === '@microsoft/mxc-sdk/v1'
          ? { url: ${JSON.stringify('data:text/javascript,' + encodeURIComponent(sdk))}, shortCircuit: true }
          : next(s, c)
      },
    })
    const target = ${JSON.stringify(path.resolve(staged))}
    const replacement = ${JSON.stringify(replacementBody)}
    const origLstat = fs.lstatSync
    let swapped = false
    fs.lstatSync = function patchedLstat(p, opts) {
      const inCleanup = (new Error().stack ?? '').split('\\n').some(line => /^\\s*at cleanupStagedPayloadFile\\b/.test(line))
      if (!swapped && opts?.bigint && typeof p === 'string' && path.resolve(p) === target && inCleanup) {
        swapped = true
        fs.unlinkSync(target)
        fs.writeFileSync(target, replacement, { mode: 0o600 })
      }
      return origLstat.call(fs, p, opts)
    }
  `
  const res = spawnSync(
    process.execPath,
    ['--import', 'data:text/javascript,' + encodeURIComponent(hook), native('mxc.mjs'), '--payload-file', staged],
    { input: '', encoding: 'utf8' },
  )
  assert.equal(res.status, 0, res.stderr)
  assert.equal(res.stdout, 'OK')
  assert.equal(
    fs.readFileSync(staged, 'utf8'),
    replacementBody,
    'mxc.mjs MUST preserve replacement file swapped after readWindowsOuterPayload via strict identity-bound cleanup',
  )
  fs.rmSync(staged, { force: true })
})

// ---------------------------------------------------------------------------
// [OC R6 #17] If openSync(O_CREAT | O_EXCL) fails before creating a file
// (EACCES / EEXIST / ELOOP / ENOENT), staging MUST execute ZERO rmSync/unlinkSync!
// ---------------------------------------------------------------------------
test('[OC R6 #17] writeLauncherPayloadFile and stageWindowsOuterPayload perform ZERO rmSync/unlinkSync calls when openSync(O_CREAT|O_EXCL) fails before creation', t => {
  const fx = tempFixture(t)
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  fs.mkdirSync(fx.cacheDir, { recursive: true })
  const sentinel = path.join(fx.cacheDir, 'outer-payload-11111111-2222-4333-8444-555555555555.json')
  fs.writeFileSync(sentinel, 'DO_NOT_TOUCH', { mode: 0o600 })

  for (const code of ['EACCES', 'EEXIST', 'ELOOP', 'ENOENT']) {
    let rmCalls = 0
    let unlinkCalls = 0
    const openMock = t.mock.method(fs, 'openSync', () => {
      throw Object.assign(Error(`${code}: openSync failed before creation`), { code })
    })
    const rmMock = t.mock.method(fs, 'rmSync', () => { rmCalls++ })
    const unlinkMock = t.mock.method(fs, 'unlinkSync', () => { unlinkCalls++ })
    try {
      assert.throws(() => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'no-create']), { code })
      assert.throws(() => writeLauncherPayloadFile({ stateDirectory: fx.state, content: Buffer.from('UFWL1BIN'), extension: 'bin' }), { code })
      assert.throws(() => writeLauncherPayloadFile({ stateDirectory: fx.state, content: '{"m":"UFWL1PS"}', extension: 'json' }), { code })
    } finally {
      unlinkMock.mock.restore()
      rmMock.mock.restore()
      openMock.mock.restore()
    }
    assert.equal(rmCalls, 0, `openSync ${code} failure before creation must invoke ZERO fs.rmSync calls`)
    assert.equal(unlinkCalls, 0, `openSync ${code} failure before creation must invoke ZERO fs.unlinkSync calls`)
    assert.equal(fs.readFileSync(sentinel, 'utf8'), 'DO_NOT_TOUCH')
  }
  fs.rmSync(sentinel, { force: true })
})

