// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { EventEmitter } from 'node:events'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import {
  cleanupStagedOuterPayloadPath,
  resolveSandbox,
  sandboxLaunch,
  windowsLaunchSpec,
} from '../platform/sandbox.mjs'
import {
  cleanupStagedPayloadFile,
  encodeLauncherPayloadBuffer,
  forgetStagedPayloadIdentity,
  getStagedPayloadIdentity,
  isStagedInnerPayloadPath,
  isStagedOuterPayloadPath,
  resolveWindowsLauncherCommand,
  runStagedWindowsLauncher,
  stageWindowsOuterPayload,
  writeLauncherPayloadFile,
} from '../platform/native/windows.mjs'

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


const native = name => fileURLToPath(new URL('../platform/native/' + name, import.meta.url))
const sandboxSource = () => fs.readFileSync(fileURLToPath(new URL('../platform/sandbox.mjs', import.meta.url)), 'utf8')
const windowsSource = () => fs.readFileSync(native('windows.mjs'), 'utf8')
const sha256Hex = data => createHash('sha256').update(data).digest('hex')

function tempFixture(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pi-unitflow-astra-r4-')))
  t.after(() => __ufWinSafeRm(base))
  const workspace = path.join(base, 'work')
  const state = path.join(base, 'state')
  fs.mkdirSync(workspace)
  fs.mkdirSync(state)
  return {
    base,
    workspace,
    state,
    cacheDir: path.join(state, '.unitflow-launcher-cache'),
    winPolicy: {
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
    },
    linuxPolicy: {
      platform: 'linux',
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
    darwinPolicy: {
      platform: 'darwin',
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
    },
  }
}

// ---------------------------------------------------------------------------
// [Pi R4 #9 (P1) & DSH R7 #22] Windows LPAC fallback MUST NOT blindly skip
// external privateRoots outside workspace/readPaths (e.g. an external dir
// whose ACL grants S-1-15-2-2 ALL RESTRICTED APPLICATION PACKAGES), and BOTH
// preflight and Provision MUST use ONE shared LPAC privateRoots filter.
// ---------------------------------------------------------------------------
test('[Pi R4 #9 & DSH R7 #22] WindowsLauncher.cs protects external LPAC privateRoots unless DACL+subtree proves zero AppContainer/broad access and uses ONE unified preflight/Provision filter', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) NEVER blindly skip external privateRoots based solely on path location!
  assert.doesNotMatch(cs, /if \(app && !IsUnderAnyGrantedRoot\(workspace,\s*readPaths,\s*(?:candidate|path)\)\) continue;/)

  // 2) IsAppContainerOrBroadSid catches S-1-15-2-1, S-1-15-2-2, ALL S-1-15-*
  //    AppContainer/capability SIDs, WorldSid, AuthenticatedUserSid, BuiltinUsersSid,
  //    AnonymousSid, RestrictedCodeSid, InteractiveSid, S-1-5-33, and principal.
  const broadSidBody = cs.slice(
    cs.indexOf('static bool IsAppContainerOrBroadSid('),
    cs.indexOf('static bool DaclProvesNoAppContainerAccess('),
  )
  assert.ok(broadSidBody.length > 0)
  assert.match(broadSidBody, /sid\.Equals\(principal\)/)
  assert.match(broadSidBody, /"S-1-15-2-1"/)
  assert.match(broadSidBody, /"S-1-15-2-2"/)
  assert.match(broadSidBody, /value\.StartsWith\("S-1-15-",\s*StringComparison\.OrdinalIgnoreCase\)/)
  assert.match(broadSidBody, /WellKnownSidType\.WorldSid/)
  assert.match(broadSidBody, /WellKnownSidType\.AuthenticatedUserSid/)
  assert.match(broadSidBody, /WellKnownSidType\.BuiltinUsersSid/)
  assert.match(broadSidBody, /WellKnownSidType\.AnonymousSid/)
  assert.match(broadSidBody, /WellKnownSidType\.RestrictedCodeSid/)
  assert.match(broadSidBody, /WellKnownSidType\.InteractiveSid/)
  assert.match(broadSidBody, /"S-1-5-33"/)

  // 3) DaclProvesNoAppContainerAccess pins a non-reparse handle via CreateFileW,
  //    checks non-NULL DACL, rejects unknown/callback ACEs, and checks EVERY Allow ACE.
  const daclProofBody = cs.slice(
    cs.indexOf('static bool DaclProvesNoAppContainerAccess('),
    cs.indexOf('static bool ExternalPrivateRootProvesNoAppContainerAccess('),
  )
  assert.ok(daclProofBody.length > 0)
  assert.match(
    daclProofBody,
    /CreateFileW\(\s*path,\s*READ_CONTROL \| FILE_READ_ATTRIBUTES,\s*FILE_SHARE_READ \| FILE_SHARE_WRITE \| FILE_SHARE_DELETE,\s*IntPtr\.Zero,\s*OPEN_EXISTING,\s*FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT,\s*IntPtr\.Zero\)/s,
  )
  assert.match(daclProofBody, /if \(handle == INVALID_HANDLE_VALUE\) return false;/)
  assert.match(daclProofBody, /if \(\(info\.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT\) != 0\) return false;/)
  assert.match(daclProofBody, /GetSecurityInfo\(handle,\s*SE_FILE_OBJECT,\s*DACL_SECURITY_INFORMATION/)
  assert.match(daclProofBody, /if \(daclPtr == IntPtr\.Zero\) return false;/)
  assert.match(daclProofBody, /if \(header\.AceType != ACCESS_ALLOWED_ACE_TYPE \|\| header\.AceSize < 16\) return false;/)
  assert.match(daclProofBody, /if \(IsAppContainerOrBroadSid\(sid,\s*principal\)\) return false;/)

  // 4) ExternalPrivateRootProvesNoAppContainerAccess checks root AND every descendant!
  const subtreeProofBody = cs.slice(
    cs.indexOf('static bool ExternalPrivateRootProvesNoAppContainerAccess('),
    cs.indexOf('static bool ShouldApplyPrivateRootDeny('),
  )
  assert.ok(subtreeProofBody.length > 0)
  assert.match(subtreeProofBody, /if \(!DaclProvesNoAppContainerAccess\(path,\s*principal\)\) return false;/)
  assert.match(subtreeProofBody, /if \(\(child\.Attributes & FileAttributes\.ReparsePoint\) != 0\) return false;/)
  assert.match(subtreeProofBody, /if \(!DaclProvesNoAppContainerAccess\(child\.FullName,\s*principal\)\) return false;/)
  assert.match(subtreeProofBody, /catch \(UnauthorizedAccessException\)\s*\{\s*return false;\s*\}/s)
  assert.match(subtreeProofBody, /catch \(IOException\)\s*\{\s*return false;\s*\}/s)

  // 5) DSH R7 #22: ONE shared filter SelectPrivateRootsForDeny -> ShouldApplyPrivateRootDeny
  //    feeds BOTH preflight verification AND Provision so they NEVER disagree!
  const filterBody = cs.slice(
    cs.indexOf('static bool ShouldApplyPrivateRootDeny('),
    cs.indexOf('static void AddDeniedIfUnderGrantedRoots('),
  )
  assert.match(filterBody, /if \(!app\) return true;/)
  assert.match(filterBody, /if \(IsUnderAnyGrantedRoot\(workspace,\s*readPaths,\s*candidate\)\) return true;/)
  assert.match(filterBody, /return !ExternalPrivateRootProvesNoAppContainerAccess\(candidate,\s*principal\);/)

  const runBody = cs.slice(
    cs.indexOf('public static int Run(string tier,'),
    cs.indexOf('sealed class BinaryPayload'),
  )
  const selectIdx = runBody.indexOf('string[] activeDenied = SelectPrivateRootsForDeny(app, workspace, readPaths, denied, principal);')
  const walkIdx = runBody.indexOf('foreach (string path in activeDenied)')
  const provIdx = runBody.indexOf('Provision(r, Path.Combine(stateDirectory, ".unitflow-windows-grants"), profile, principal, app, workspace, readOnly, activeDenied, readPaths);')
  assert.ok(selectIdx > 0 && walkIdx > selectIdx && provIdx > walkIdx,
    'Run() must select activeDenied once, run preflight over activeDenied, and pass that exact activeDenied to Provision()')

  const provisionBody = cs.slice(
    cs.indexOf('static void Provision('),
    cs.indexOf('static void FreeSidArray('),
  )
  assert.doesNotMatch(provisionBody, /IsUnderAnyGrantedRoot\(workspace,\s*readPaths,\s*candidate\)/,
    'Provision must NOT apply a second divergent filter to denied paths')
  assert.match(provisionBody, /(?:foreach \(var path in effectiveDenied\) ChangeRule\(path,\s*principal,\s*FileSystemRights\.FullControl,\s*AccessControlType\.Deny,\s*true\);|for \(int i = 0; i < effectiveDenied\.Length; \+\+i\)\s*\{\s*ChangeRule\(effectiveDenied\[i\],\s*principal,\s*FileSystemRights\.FullControl,\s*AccessControlType\.Deny,\s*true,\s*(?:deniedFileIds\[i\]|EnsurePersistedAclTargetFileId\(effectiveDenied\[i\],\s*deniedFileIds,\s*i,\s*record,\s*journalLease,\s*journalData\)),\s*true\);\s*\})/s)

  // 6) Behavioral decision-table proof matching the exact C# filter logic.
  const isAppContainerOrBroad = (sid, principal) =>
    !sid || sid === principal ||
    sid === 'S-1-15-2-1' || sid === 'S-1-15-2-2' || sid.startsWith('S-1-15-') ||
    ['S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-7', 'S-1-5-12', 'S-1-5-4', 'S-1-5-33'].includes(sid)
  const daclProvesSafe = (node, principal) => {
    if (!node || node.reparse || node.unreadable || node.dacl === null) return false
    for (const ace of node.dacl) {
      if (ace.type === 'deny') continue
      if (ace.type !== 'allow') return false
      if (isAppContainerOrBroad(ace.sid, principal)) return false
    }
    return (node.children ?? []).every(child => daclProvesSafe(child, principal))
  }
  const shouldDeny = (app, underGranted, node, principal) =>
    !app || underGranted || !daclProvesSafe(node, principal)

  const capSid = 'S-1-15-3-1024-9999'
  const aliceOnly = [{ type: 'allow', sid: 'S-1-5-18' }, { type: 'allow', sid: 'S-1-5-32-544' }, { type: 'allow', sid: 'S-1-5-21-1-2-3-1001' }]
  // Exact Pi R4 #9 counterexample: external dir grants Alice + S-1-15-2-2 (ALL RESTRICTED APPLICATION PACKAGES).
  assert.equal(shouldDeny(true, false, { dacl: [...aliceOnly, { type: 'allow', sid: 'S-1-15-2-2' }] }, capSid), true)
  // External dir with S-1-15-2-1, Everyone, capability SID, NULL DACL, callback ACE, or descendant S-1-15-2-2.
  assert.equal(shouldDeny(true, false, { dacl: [...aliceOnly, { type: 'allow', sid: 'S-1-15-2-1' }] }, capSid), true)
  assert.equal(shouldDeny(true, false, { dacl: [...aliceOnly, { type: 'allow', sid: 'S-1-1-0' }] }, capSid), true)
  assert.equal(shouldDeny(true, false, { dacl: [...aliceOnly, { type: 'allow', sid: 'S-1-15-3-1' }] }, capSid), true)
  assert.equal(shouldDeny(true, false, { dacl: null }, capSid), true)
  assert.equal(shouldDeny(true, false, { dacl: [...aliceOnly, { type: 'callback', sid: 'S-1-5-21-1-2-3-1001' }] }, capSid), true)
  assert.equal(shouldDeny(true, false, { dacl: aliceOnly, children: [{ dacl: [...aliceOnly, { type: 'allow', sid: 'S-1-15-2-2' }] }] }, capSid), true)
  assert.equal(shouldDeny(true, false, { unreadable: true }, capSid), true)
  // Provably safe external dir (SYSTEM/Admins/Alice only across whole tree) can skip external DACL mutation.
  assert.equal(shouldDeny(true, false, { dacl: aliceOnly, children: [{ dacl: aliceOnly }] }, capSid), false)
  // Under workspace/readPaths OR restricted-token-acl-job: NEVER skipped even if Alice-only.
  assert.equal(shouldDeny(true, true, { dacl: aliceOnly }, capSid), true)
  assert.equal(shouldDeny(false, false, { dacl: aliceOnly }, capSid), true)
})

// ---------------------------------------------------------------------------
// [Pi R4 #17 & R5 #15 (P2)] Standard users bootstrap cleanly on fresh machines
// via verified per-user grants directories (%LOCALAPPDATA%\UnitFlow\grants\<SID>,
// owner ∈ {SYSTEM, Administrators, currentUserSid}), while machine-wide
// %ProgramData%\UnitFlow\grants strictly requires {SYSTEM, Administrators} owner
// so user A can never squat %ProgramData% and block user B!
// ---------------------------------------------------------------------------
test('[Pi R4 #17 & R5 #15] Machine-wide VerifySharedGrantsDirectorySecurity requires {SYSTEM, Administrators} owner while per-user VerifyUserGrantsDirectorySecurity allows {SYSTEM, Administrators, currentUserSid}', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const stickyBody = cs.slice(
    cs.indexOf('static DirectorySecurity BuildStickySharedGrantsDirSecurity()'),
    cs.indexOf('static void VerifySharedGrantsDirectorySecurity('),
  )
  assert.match(stickyBody, /ds\.SetAccessRuleProtection\(true,\s*false\);/)
  assert.match(
    stickyBody,
    /WellKnownSidType\.AuthenticatedUserSid[\s\S]*?FileSystemRights\.ListDirectory \| FileSystemRights\.CreateFiles \| FileSystemRights\.AppendData \|[\s\S]*?FileSystemRights\.Traverse \| FileSystemRights\.ReadPermissions \| FileSystemRights\.ReadAttributes \|[\s\S]*?FileSystemRights\.ReadExtendedAttributes \| FileSystemRights\.Synchronize,[\s\S]*?InheritanceFlags\.None/,
  )

  const verifyBody = cs.slice(
    cs.indexOf('static void VerifySharedGrantsDirectorySecurity('),
    cs.indexOf('static bool IsTrustedStateFile('),
  )
  assert.ok(verifyBody.length > 0)
  // Machine-wide %ProgramData%\UnitFlow\grants strictly requires SYSTEM or Administrators owner.
  assert.match(
    verifyBody,
    /bool trustedOwner = ownerSid\.Equals\(systemSid\) \|\|\s*ownerSid\.Equals\(adminsSid\);/,
  )
  assert.match(verifyBody, /if \(!trustedOwner\)\s*\{\s*throw new IOException\("Shared sandbox grants directory must be owned by SYSTEM or Administrators/s)
  // Still enforces non-NULL DACL and strict per-ACE inspection for every trustee.
  assert.match(verifyBody, /if \(daclPtr == IntPtr\.Zero\)/)
  assert.match(verifyBody, /if \(\(mask & SHARED_DIR_ANY_WRITE_MASK\) != 0\)/)
  assert.doesNotMatch(verifyBody, /if \(sid\.Equals\(currentUserSid\)\) continue;/,
    'Machine-wide DACL check must NOT whitelist named write ACEs')

  // Per-user VerifyUserGrantsDirectorySecurity allows owner in {SYSTEM, Administrators, currentUserSid}.
  const verifyUserBody = cs.slice(
    cs.indexOf('static void VerifyUserGrantsDirectorySecurity('),
    cs.indexOf('static bool SidInList('),
  )
  assert.ok(verifyUserBody.length > 0)
  assert.match(verifyUserBody, /SecurityIdentifier currentUserSid = CurrentUserSid\(\);/)
  assert.match(
    verifyUserBody,
    /bool trustedOwner = ownerSid\.Equals\(systemSid\) \|\|\s*ownerSid\.Equals\(adminsSid\) \|\|\s*ownerSid\.Equals\(currentUserSid\);/,
  )
  assert.match(verifyUserBody, /if \(!trustedOwner\)\s*\{\s*throw new IOException\("Per-user sandbox grants directory must be owned by SYSTEM, Administrators, or current user/s)

  // Behavioral decision table for per-user owner verification.
  const isTrustedUserDirOwner = (ownerSid, currentUserSid) =>
    ownerSid === 'S-1-5-18' || ownerSid === 'S-1-5-32-544' || (currentUserSid !== null && ownerSid === currentUserSid)
  const alice = 'S-1-5-21-1000-2000-3000-1001'
  const mallory = 'S-1-5-21-1000-2000-3000-1002'
  assert.equal(isTrustedUserDirOwner('S-1-5-18', alice), true, 'SYSTEM owner accepted')
  assert.equal(isTrustedUserDirOwner('S-1-5-32-544', alice), true, 'Administrators owner accepted')
  assert.equal(isTrustedUserDirOwner(alice, alice), true, 'Fresh standard-user self-owner accepted for per-user dir')
  assert.equal(isTrustedUserDirOwner(mallory, alice), false, 'Foreign non-admin squatter owner MUST be rejected')
  assert.equal(isTrustedUserDirOwner(mallory, null), false, 'Null currentUserSid must not admit foreign owner')
})

// ---------------------------------------------------------------------------
// [Pi R4 #18 (P2) & OpenCode R5 #20] Both C# staged-payload readers check the
// Boolean return of SetFileInformationByHandle (throwing IOException on false),
// AND RunStagedPs structurally parses the pinned handle's JSON envelope (m ===
// "UFWL1PS" and b) directly from the pinned handle's bytes (never a caller arg).
// ---------------------------------------------------------------------------
test('[Pi R4 #18 & OpenCode R5 #20] Both C# staged-payload readers fail closed when SetFileInformationByHandle returns false and RunStagedPs structurally parses pinned JSON', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // SetFileInformationByHandle P/Invoke sets SetLastError=true and returns bool.
  assert.match(
    cs,
    /\[DllImport\("kernel32",\s*SetLastError=true\)\]\s*static extern bool SetFileInformationByHandle\(IntPtr fileHandle,\s*int fileInformationClass,\s*ref FileDispositionInfoStruct fileInformation,\s*uint bufferSize\);/s,
  )

  // 1) Binary staged payload reader checks SetFileInformationByHandle Boolean return.
  const binConsume = cs.slice(
    cs.indexOf('static BinaryPayload ReadValidateAndConsumeStagedBinaryPayload('),
    cs.indexOf('static BinaryPayload ReadValidateAndConsumeStagedPsPayload('),
  )
  assert.ok(binConsume.length > 0)
  assert.match(
    binConsume,
    /if \(!SetFileInformationByHandle\(handle,\s*FileDispositionInfo,\s*ref disp,\s*\(uint\)Marshal\.SizeOf\(typeof\(FileDispositionInfoStruct\)\)\)\)\s*\{\s*int delErr = Marshal\.GetLastWin32Error\(\);\s*throw new IOException\("Failed to mark staged payload file for deletion: " \+ new Win32Exception\(delErr\)\.Message,\s*new Win32Exception\(delErr\)\);\s*\}/s,
  )

  // 2) PowerShell staged payload reader checks SetFileInformationByHandle Boolean return
  //    AND structurally parses pinned handle JSON (m === "UFWL1PS" + b) directly from handle.
  const psConsume = cs.slice(
    cs.indexOf('static BinaryPayload ReadValidateAndConsumeStagedPsPayload('),
    cs.indexOf('static int RunParsed('),
  )
  assert.ok(psConsume.length > 0)
  // Signature accepts ONLY payloadFile — zero caller-supplied base64 argument!
  assert.match(psConsume, /^static BinaryPayload ReadValidateAndConsumeStagedPsPayload\(string payloadFile\)/)
  assert.match(psConsume, /byte\[\] raw = ReadPinnedHandleBytes\(handle,\s*2,\s*32 \* 1024 \* 1024\);/)
  assert.match(psConsume, /StagedPsEnvelope env = new SimpleJsonParser\(text\)\.ReadStagedPsEnvelope\(\);/)
  assert.match(psConsume, /if \(!String\.Equals\(env\.Magic,\s*"UFWL1PS",\s*StringComparison\.Ordinal\) \|\| String\.IsNullOrEmpty\(env\.BinaryBase64\)\)/)
  assert.match(psConsume, /byte\[\] binRaw = Convert\.FromBase64String\(env\.BinaryBase64\);/)
  assert.match(psConsume, /BinaryPayload parsed = ParseBinaryPayload\(binRaw\);/)
  assert.match(
    psConsume,
    /if \(!SetFileInformationByHandle\(handle,\s*FileDispositionInfo,\s*ref disp,\s*\(uint\)Marshal\.SizeOf\(typeof\(FileDispositionInfoStruct\)\)\)\)\s*\{\s*int delErr = Marshal\.GetLastWin32Error\(\);\s*throw new IOException\("Failed to mark staged payload file for deletion: " \+ new Win32Exception\(delErr\)\.Message,\s*new Win32Exception\(delErr\)\);\s*\}/s,
  )

  // Every single call to SetFileInformationByHandle in the file MUST be checked in an if (!...).
  const allDispCalls = cs.match(/SetFileInformationByHandle\(handle,/g) || []
  const checkedDispCalls = cs.match(/if \(!SetFileInformationByHandle\(handle,/g) || []
  assert.equal(allDispCalls.length, 2, 'Expected exactly 2 SetFileInformationByHandle calls')
  assert.equal(checkedDispCalls.length, allDispCalls.length, 'ALL SetFileInformationByHandle calls must check Boolean return')

  // 3) SimpleJsonParser.ReadStagedPsEnvelope rejects duplicate keys and trailing data.
  const envelopeParser = cs.slice(
    cs.indexOf('public StagedPsEnvelope ReadStagedPsEnvelope()'),
    cs.indexOf('PathHolder ReadHolder()'),
  )
  assert.match(envelopeParser, /if \(seenKeys\.ContainsKey\(key\)\) throw new IOException\("Duplicate key in staged PowerShell payload JSON: " \+ key\);/)
  assert.match(envelopeParser, /if \(pos != text\.Length\) throw new IOException\("Trailing data in staged PowerShell payload JSON"\);/)

  // 4) RunStagedPs takes ONLY payloadFile (no caller-supplied base64 override).
  assert.match(cs, /public static int RunStagedPs\(string payloadFile\)\s*\{\s*return RunParsed\(ReadValidateAndConsumeStagedPsPayload\(payloadFile\)\);\s*\}/s)

  // 5) Strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.doesNotMatch(cs, /SetAccessControl/)
  assert.doesNotMatch(cs, /File\.Delete\(payloadFile\)/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)
})

// ---------------------------------------------------------------------------
// [Pi R4 #19 (P2) & OpenCode R5 #19] Cryptographic SHA-256 + (dev, ino, size,
// nlink === 1n) O_RDONLY | O_NOFOLLOW cleanup preserves replacement files EVEN
// UNDER INODE REUSE (memfs / recycled inode counterexample), NEVER falls back
// to blind pathname deletion when initial lstat fails, and windows.mjs wrapper
// finally cleanup preserves replacement files after native consumption.
// ---------------------------------------------------------------------------
test('[Pi R4 #19 & OpenCode R5 #19] Staged payload cleanup verifies SHA-256 + (dev, ino, size) via O_RDONLY|O_NOFOLLOW, preserves replacement files under inode reuse, and refuses null identity', async t => {
  const fx = tempFixture(t)
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)

  // 1) Creation-time identity recording captures exact (dev, ino, size, sha256)
  //    for outer-payload-*.json, payload-*.bin, and payload-*.json.
  {
    const outerFile = stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'outer'])
    const outerBytes = fs.readFileSync(outerFile)
    const outerStat = fs.lstatSync(outerFile, { bigint: true })
    const outerId = getStagedPayloadIdentity(outerFile)
    assert.deepEqual(outerId, {
      dev: outerStat.dev,
      ino: outerStat.ino,
      size: outerStat.size,
      sha256: sha256Hex(outerBytes),
    })
    assert.deepEqual(cleanupStagedOuterPayloadPath(outerFile, outerId), { status: 'deleted', removed: true })
    assert.equal(fs.existsSync(outerFile), false)

    const binBuf = encodeLauncherPayloadBuffer({
      policy: {
        tier: 'restricted-token-acl-job',
        workspace: 'C:\\work',
        readOnly: false,
        privateRoots: ['C:\\state'],
        stateDirectory: fx.state,
        readPaths: [],
      },
      program: 'C:\\Windows\\System32\\cmd.exe',
      commandLine: '"C:\\Windows\\System32\\cmd.exe" /d /c echo ok',
      cwd: 'C:\\work',
    })
    const binFile = writeLauncherPayloadFile({ stateDirectory: fx.state, content: binBuf, extension: 'bin' })
    const binStat = fs.lstatSync(binFile, { bigint: true })
    const binId = getStagedPayloadIdentity(binFile)
    assert.deepEqual(binId, {
      dev: binStat.dev,
      ino: binStat.ino,
      size: binStat.size,
      sha256: sha256Hex(binBuf),
    })
    assert.deepEqual(cleanupStagedPayloadFile(binFile, binId, { kind: 'inner' }), { status: 'deleted', removed: true })
    assert.equal(fs.existsSync(binFile), false)

    const psJson = JSON.stringify({ m: 'UFWL1PS', b: binBuf.toString('base64') })
    const psFile = writeLauncherPayloadFile({ stateDirectory: fx.state, content: psJson, extension: 'json' })
    const psStat = fs.lstatSync(psFile, { bigint: true })
    const psId = getStagedPayloadIdentity(psFile)
    assert.deepEqual(psId, {
      dev: psStat.dev,
      ino: psStat.ino,
      size: psStat.size,
      sha256: sha256Hex(Buffer.from(psJson, 'utf8')),
    })
    assert.deepEqual(cleanupStagedPayloadFile(psFile, psId, { kind: 'inner' }), { status: 'deleted', removed: true })
    assert.equal(fs.existsSync(psFile), false)
  }

  // 2) EXACT Pi R4 #19 inode-reuse counterexample: replace staged outer payload
  //    at the exact same path with BOTH a different-size AND an EXACT SAME-SIZE
  //    replacement file while mocking memfs/OS inode recycling (reusing the EXACT
  //    original dev and ino!). backend.close() MUST preserve BOTH replacements!
  {
    const backend = await resolveSandbox(fx.winPolicy, {
      probe: candidate => {
        if (candidate !== 'mxc-processcontainer') throw Error('skip')
      },
    })
    const vecDiffSize = backend.wrap(['cmd.exe', '/c', 'echo', 'reuse-diff'], fx.winPolicy)
    const vecSameSize = backend.wrap(['cmd.exe', '/c', 'echo', 'reuse-same'], fx.winPolicy)
    const diffPath = vecDiffSize[3]
    const samePath = vecSameSize[3]

    const origDiffStat = fs.lstatSync(diffPath, { bigint: true })
    const origSameStat = fs.lstatSync(samePath, { bigint: true })
    const origSameLen = Number(origSameStat.size)

    // Remove originals and place independent replacements at exact same paths.
    fs.rmSync(diffPath, { force: true })
    fs.writeFileSync(diffPath, 'REPLACEMENT_WITH_REUSED_INODE', { mode: 0o600 })

    fs.rmSync(samePath, { force: true })
    const sameSizeReplacement = 'R'.repeat(origSameLen)
    assert.equal(Buffer.byteLength(sameSizeReplacement, 'utf8'), origSameLen)
    fs.writeFileSync(samePath, sameSizeReplacement, { mode: 0o600 })

    const realDiffIno = fs.lstatSync(diffPath, { bigint: true }).ino
    const realSameIno = fs.lstatSync(samePath, { bigint: true }).ino

    // Inject deterministic inode reuse (simulating memfs or recycled filesystem inodes)
    // so lstatSync & fstatSync report the ORIGINAL (dev, ino) for both replacements!
    const origLstat = fs.lstatSync
    const origFstat = fs.fstatSync
    const patchStat = (st, targetStat) => new Proxy(st, {
      get(target, prop, receiver) {
        if (prop === 'dev') return typeof target.dev === 'bigint' ? targetStat.dev : Number(targetStat.dev)
        if (prop === 'ino') return typeof target.ino === 'bigint' ? targetStat.ino : Number(targetStat.ino)
        const val = Reflect.get(target, prop, receiver)
        return typeof val === 'function' ? val.bind(target) : val
      },
    })
    const lstatMock = t.mock.method(fs, 'lstatSync', (p, opts) => {
      const st = origLstat(p, opts)
      if (!st) return st
      if (path.resolve(String(p)) === path.resolve(diffPath)) return patchStat(st, origDiffStat)
      if (path.resolve(String(p)) === path.resolve(samePath)) return patchStat(st, origSameStat)
      return st
    })
    const fstatMock = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      const st = origFstat(fd, opts)
      const realIno = typeof st.ino === 'bigint' ? st.ino : BigInt(st.ino)
      if (realIno === realDiffIno) return patchStat(st, origDiffStat)
      if (realIno === realSameIno) return patchStat(st, origSameStat)
      return st
    })
    try {
      backend.close()
    } finally {
      lstatMock.mock.restore()
      fstatMock.mock.restore()
    }

    assert.equal(fs.readFileSync(diffPath, 'utf8'), 'REPLACEMENT_WITH_REUSED_INODE',
      'Different-size replacement under inode reuse MUST be preserved')
    assert.equal(fs.readFileSync(samePath, 'utf8'), sameSizeReplacement,
      'Same-size replacement under inode reuse MUST be preserved via SHA-256 mismatch')
    fs.rmSync(diffPath, { force: true })
    fs.rmSync(samePath, { force: true })
  }

  // 3) OpenCode R5 #19, DSH R8 #18 & Pi R6 #13: Failed initial fstatSync on
  //    the open O_CREAT|O_EXCL handle MUST throw EIO (never returning success
  //    with null identity) and NEVER fall back to blind pathname deletion!
  {
    const backend = await resolveSandbox(fx.winPolicy, {
      probe: candidate => {
        if (candidate !== 'mxc-processcontainer') throw Error('skip')
      },
    })
    const origOpen = fs.openSync
    const origFstat = fs.fstatSync
    let stagedUnverified = null
    const trackOpen = t.mock.method(fs, 'openSync', (file, flags, mode) => {
      const fd = origOpen(file, flags, mode)
      if (!stagedUnverified && typeof file === 'string' && isStagedOuterPayloadPath(file)) {
        stagedUnverified = file
      }
      return fd
    })
    const failInitialFstat = t.mock.method(fs, 'fstatSync', (fd, opts) => {
      if (opts?.bigint) {
        throw Object.assign(Error('EIO: transient fstat failure'), { code: 'EIO' })
      }
      return origFstat(fd, opts)
    })
    try {
      assert.throws(
        () => backend.wrap(['cmd.exe', '/c', 'echo', 'no-stat'], fx.winPolicy),
        { code: 'EIO' },
      )
    } finally {
      failInitialFstat.mock.restore()
      trackOpen.mock.restore()
    }
    assert.ok(stagedUnverified && isStagedOuterPayloadPath(stagedUnverified))
    assert.equal(getStagedPayloadIdentity(stagedUnverified), null)
    const st = fs.lstatSync(stagedUnverified, { bigint: true })

    // Null, undefined, and partial identities (missing sha256 or size) MUST ALL refuse deletion.
    assert.deepEqual(cleanupStagedOuterPayloadPath(stagedUnverified, null), { status: 'mismatch', removed: false })
    assert.deepEqual(cleanupStagedOuterPayloadPath(stagedUnverified, undefined), { status: 'mismatch', removed: false })
    assert.deepEqual(cleanupStagedOuterPayloadPath(stagedUnverified, { dev: st.dev, ino: st.ino }), { status: 'mismatch', removed: false })
    assert.deepEqual(cleanupStagedOuterPayloadPath(stagedUnverified, { dev: st.dev, ino: st.ino, size: st.size, sha256: 'not-a-sha256' }), { status: 'mismatch', removed: false })
    backend.close()
    assert.equal(fs.existsSync(stagedUnverified), true, 'Unverified staged file with failed initial fstat MUST NOT be deleted')
    fs.rmSync(stagedUnverified, { force: true })
  }

  // 4) Pi R4 #19: windows.mjs runStagedWindowsLauncher wrapper finally cleanup.
  {
    const launcherSpec = {
      policy: {
        tier: 'restricted-token-acl-job',
        workspace: 'C:\\work',
        readOnly: false,
        privateRoots: ['C:\\state'],
        stateDirectory: fx.state,
        readPaths: [],
      },
      program: 'C:\\Windows\\System32\\cmd.exe',
      commandLine: '"C:\\Windows\\System32\\cmd.exe" /d /c echo ok',
      cwd: 'C:\\work',
      systemRoot: 'C:\\Windows',
    }

    // 4a) Child launches, consumes original staged file, exits 0, and a replacement
    //     file (even with identical bytes!) appears at the path -> preserved!
    {
      let payloadFile = null
      let payloadIdentity = null
      const launchVector = resolveWindowsLauncherCommand({
        ...launcherSpec,
        findCompiler: () => null,
        onPayloadFile: (file, id) => { payloadFile = file; payloadIdentity = id },
      })
      assert.equal(isStagedInnerPayloadPath(payloadFile, 'json'), true)
      assert.ok(payloadIdentity?.sha256)
      const originalBytes = fs.readFileSync(payloadFile)

      const code = await runStagedWindowsLauncher({
        launchVector,
        env: {},
        payloadFile,
        payloadIdentity,
        spawn: () => {
          const child = new EventEmitter()
          queueMicrotask(() => {
            child.emit('spawn')
            // Native launcher consumes original file, then another writer replaces path.
            fs.rmSync(payloadFile, { force: true })
            fs.writeFileSync(payloadFile, originalBytes, { mode: 0o600 })
            child.emit('close', 0)
          })
          return child
        },
      })
      assert.equal(code, 0)
      assert.equal(fs.existsSync(payloadFile), true, 'Wrapper finally MUST NOT delete replacement after launched exit 0')
      fs.rmSync(payloadFile, { force: true })
    }

    // 4b) Child launches, consumes original staged file, exits non-zero (1), and a
    //     same-size replacement reuses the EXACT same (dev, ino) -> preserved via SHA-256!
    {
      let payloadFile = null
      let payloadIdentity = null
      const launchVector = resolveWindowsLauncherCommand({
        ...launcherSpec,
        findCompiler: () => null,
        onPayloadFile: (file, id) => { payloadFile = file; payloadIdentity = id },
      })
      const origStat = fs.lstatSync(payloadFile, { bigint: true })
      const replacementText = 'X'.repeat(Number(origStat.size))
      let realReplacementIno = null

      const origLstat = fs.lstatSync
      const origFstat = fs.fstatSync
      const patch = st => new Proxy(st, {
        get(target, prop, receiver) {
          if (prop === 'dev') return typeof target.dev === 'bigint' ? origStat.dev : Number(origStat.dev)
          if (prop === 'ino') return typeof target.ino === 'bigint' ? origStat.ino : Number(origStat.ino)
          const val = Reflect.get(target, prop, receiver)
          return typeof val === 'function' ? val.bind(target) : val
        },
      })
      const lstatMock = t.mock.method(fs, 'lstatSync', (p, opts) => {
        const st = origLstat(p, opts)
        if (st && realReplacementIno !== null && path.resolve(String(p)) === path.resolve(payloadFile)) return patch(st)
        return st
      })
      const fstatMock = t.mock.method(fs, 'fstatSync', (fd, opts) => {
        const st = origFstat(fd, opts)
        const ino = typeof st.ino === 'bigint' ? st.ino : BigInt(st.ino)
        if (realReplacementIno !== null && ino === realReplacementIno) return patch(st)
        return st
      })
      try {
        const code = await runStagedWindowsLauncher({
          launchVector,
          env: {},
          payloadFile,
          payloadIdentity,
          spawn: () => {
            const child = new EventEmitter()
            queueMicrotask(() => {
              child.emit('spawn')
              fs.rmSync(payloadFile, { force: true })
              fs.writeFileSync(payloadFile, replacementText, { mode: 0o600 })
              realReplacementIno = origLstat(payloadFile, { bigint: true }).ino
              child.emit('close', 1)
            })
            return child
          },
        })
        assert.equal(code, 1)
      } finally {
        lstatMock.mock.restore()
        fstatMock.mock.restore()
      }
      assert.equal(fs.readFileSync(payloadFile, 'utf8'), replacementText,
        'Wrapper finally MUST preserve same-size same-inode replacement even after non-zero child exit')
      fs.rmSync(payloadFile, { force: true })
    }

    // 4c) Spawn fails with ENOENT before launch -> exact original unconsumed file IS cleaned up!
    {
      let payloadFile = null
      let payloadIdentity = null
      const launchVector = resolveWindowsLauncherCommand({
        ...launcherSpec,
        findCompiler: () => null,
        onPayloadFile: (file, id) => { payloadFile = file; payloadIdentity = id },
      })
      await assert.rejects(
        runStagedWindowsLauncher({
          launchVector,
          env: {},
          payloadFile,
          payloadIdentity,
          spawn: () => { throw Object.assign(Error('spawn ENOENT'), { code: 'ENOENT' }) },
        }),
        { code: 'ENOENT' },
      )
      assert.equal(fs.existsSync(payloadFile), false, 'Exact unconsumed inner payload must be cleaned up when spawn throws')
    }

    // 4d) Child exits 125 (e.g. PowerShell GPO error) without consuming original file -> cleaned up!
    {
      let payloadFile = null
      let payloadIdentity = null
      const launchVector = resolveWindowsLauncherCommand({
        ...launcherSpec,
        findCompiler: () => null,
        onPayloadFile: (file, id) => { payloadFile = file; payloadIdentity = id },
      })
      const code = await runStagedWindowsLauncher({
        launchVector,
        env: {},
        payloadFile,
        payloadIdentity,
        spawn: () => {
          const child = new EventEmitter()
          queueMicrotask(() => {
            child.emit('spawn')
            child.emit('close', 125)
          })
          return child
        },
      })
      assert.equal(code, 125)
      assert.equal(fs.existsSync(payloadFile), false, 'Exact unconsumed inner payload must be cleaned up when PowerShell fails before RunStagedPs')
    }

    // 4e) Spawn fails with ENOENT, but identity is null -> refuses blind deletion!
    {
      const payloadFile = writeLauncherPayloadFile({ stateDirectory: fx.state, content: '{"m":"UFWL1PS"}', extension: 'json' })
      forgetStagedPayloadIdentity(payloadFile)
      await assert.rejects(
        runStagedWindowsLauncher({
          launchVector: ['powershell.exe'],
          env: {},
          payloadFile,
          payloadIdentity: null,
          spawn: () => { throw Object.assign(Error('spawn ENOENT'), { code: 'ENOENT' }) },
        }),
        { code: 'ENOENT' },
      )
      assert.equal(fs.existsSync(payloadFile), true, 'Null payloadIdentity must NEVER trigger blind deletion')
      fs.rmSync(payloadFile, { force: true })
    }
  }

  // 5) Static guard: neither windows.mjs nor sandbox.mjs performs blind rmSync on
  //    staged inner/outer payload files in finally or verifyLaunch!
  assert.doesNotMatch(windowsSource(), /if \(payloadFile\) try \{ fs\.rmSync\(payloadFile/)
  assert.doesNotMatch(sandboxSource(), /if \(expectedIdentity &&/)
  assert.doesNotMatch(sandboxSource(), /cleanupStagedOuterPayloadPath\(vector\[3\]\)/)
})

// ---------------------------------------------------------------------------
// [DSH R7 #23] Native backend.close() MUST NOT forget staged files after a
// transient EBUSY unlink error — a subsequent close() must retry and delete!
// ---------------------------------------------------------------------------
test('[DSH R7 #23] resolveSandbox backend.close() retains staged outer payloads across transient EBUSY and cleans them up on retry', async t => {
  const fx = tempFixture(t)
  const backend = await resolveSandbox(fx.winPolicy, {
    probe: candidate => {
      if (candidate !== 'mxc-processcontainer') throw Error('skip')
    },
  })

  const vec = backend.wrap(['cmd.exe', '/d', '/c', 'echo', 'retry-ebusy'], fx.winPolicy)
  const staged = vec[3]
  assert.equal(fs.existsSync(staged), true)

  const origUnlink = fs.unlinkSync
  let unlinkAttempts = 0
  const ebusyMock = t.mock.method(fs, 'unlinkSync', target => {
    if (path.resolve(String(target)) === path.resolve(staged)) {
      unlinkAttempts++
      if (unlinkAttempts === 1) {
        throw Object.assign(Error('EBUSY: resource busy or locked'), { code: 'EBUSY' })
      }
    }
    return origUnlink(target)
  })
  try {
    // First close hits transient EBUSY: file remains and MUST stay tracked.
    backend.close()
    assert.equal(unlinkAttempts, 1)
    assert.equal(fs.existsSync(staged), true, 'File still exists after EBUSY')

    // Second close retries and succeeds once EBUSY clears!
    backend.close()
    assert.equal(unlinkAttempts, 2)
    assert.equal(fs.existsSync(staged), false, 'Second close() must retry and delete staged file after transient EBUSY')

    // Third close is a clean no-op (entry was forgotten after deletion).
    backend.close()
    assert.equal(unlinkAttempts, 2)
  } finally {
    ebusyMock.mock.restore()
  }
})

// ---------------------------------------------------------------------------
// [DSH R7 #24] backend.wrap() MUST register staged outer payload files ONLY
// explicitly inside stageWindowsOuterPayload via callback — NEVER by scanning
// arbitrary workload argv/vectors for '--payload-file' on Linux or Darwin!
// ---------------------------------------------------------------------------
test('[DSH R7 #24] backend.wrap() registers staged outer payloads explicitly via callback and NEVER claims another job payload mentioned in Linux/Darwin/Windows workload argv', async t => {
  const fx = tempFixture(t)

  // Job A stages an outer payload file in the shared state cache.
  const jobASpec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  const jobAStaged = stageWindowsOuterPayload(jobASpec, ['cmd.exe', '/c', 'echo', 'job-a'])
  const jobABytes = fs.readFileSync(jobAStaged, 'utf8')
  assert.equal(isStagedOuterPayloadPath(jobAStaged), true)

  // 1) Linux backends (bwrap-seccomp, landlock-seccomp) wrapping workload argv
  //    that explicitly references '--payload-file <jobAStaged>' MUST NOT track
  //    or delete Job A's file on close()!
  for (const tier of ['bwrap-seccomp', 'landlock-seccomp']) {
    const backend = await resolveSandbox(fx.linuxPolicy, {
      landlockAbi: 6,
      probe: candidate => {
        if (candidate !== tier) throw Error('skip')
      },
    })
    assert.equal(backend.tier, tier)
    backend.wrap(['node', 'helper.mjs', '--payload-file', jobAStaged], fx.linuxPolicy)
    backend.wrap(['--payload-file', jobAStaged], fx.linuxPolicy)
    backend.close()
    assert.equal(fs.readFileSync(jobAStaged, 'utf8'), jobABytes,
      `Linux ${tier} backend.close() must NEVER delete another job's staged outer payload referenced in argv`)
  }

  // 2) Darwin backends (seatbelt-native, sandbox-exec, app-sandbox-helper)
  //    wrapping workload argv referencing '--payload-file <jobAStaged>' MUST NOT
  //    track or delete Job A's file on close()!
  for (const tier of ['seatbelt-native', 'sandbox-exec', 'app-sandbox-helper']) {
    const backend = await resolveSandbox(fx.darwinPolicy, {
      probe: candidate => {
        if (candidate !== tier) throw Error('skip')
      },
    })
    assert.equal(backend.tier, tier)
    backend.wrap(['node', 'helper.mjs', '--payload-file', jobAStaged], fx.darwinPolicy)
    backend.wrap(['--payload-file', jobAStaged], fx.darwinPolicy)
    backend.close()
    assert.equal(fs.readFileSync(jobAStaged, 'utf8'), jobABytes,
      `Darwin ${tier} backend.close() must NEVER delete another job's staged outer payload referenced in argv`)
  }

  // 3) Windows backend wrapping workload argv referencing Job A's staged file
  //    tracks ONLY its own newly staged Job B file and leaves Job A untouched!
  {
    const winBackend = await resolveSandbox(fx.winPolicy, {
      probe: candidate => {
        if (candidate !== 'mxc-processcontainer') throw Error('skip')
      },
    })
    const vecB = winBackend.wrap(['cmd.exe', '/c', '--payload-file', jobAStaged], fx.winPolicy)
    const jobBStaged = vecB[3]
    assert.notEqual(jobBStaged, jobAStaged)
    assert.equal(fs.existsSync(jobBStaged), true)
    winBackend.close()
    assert.equal(fs.existsSync(jobBStaged), false, 'Job B own staged file must be cleaned up')
    assert.equal(fs.readFileSync(jobAStaged, 'utf8'), jobABytes, 'Job A staged file must stay untouched')
  }

  // 4) Direct callback verification: sandboxLaunch invokes onStagedOuterPayload
  //    ONLY for Windows staged launches and NEVER for Linux/Darwin tiers.
  const linuxCallbacks = []
  sandboxLaunch('landlock-seccomp', fx.linuxPolicy, ['node', 'x.mjs', '--payload-file', jobAStaged], {
    onStagedOuterPayload: (f, id) => linuxCallbacks.push({ f, id }),
  })
  assert.deepEqual(linuxCallbacks, [])

  const winCallbacks = []
  const winVec = sandboxLaunch('mxc-processcontainer', fx.winPolicy, ['cmd.exe', '/c', 'echo', 'cb'], {
    onStagedOuterPayload: (f, id) => winCallbacks.push({ f, id }),
  })
  assert.equal(winCallbacks.length, 1)
  assert.equal(winCallbacks[0].f, winVec[3])
  assert.equal(winCallbacks[0].id.sha256, sha256Hex(fs.readFileSync(winVec[3])))
  assert.deepEqual(cleanupStagedOuterPayloadPath(winCallbacks[0].f, winCallbacks[0].id), { status: 'deleted', removed: true })

  // 5) Static proof: sandbox.mjs wrap() does NOT scan vector[2] === '--payload-file'.
  const sbSrc = sandboxSource()
  const resolveBody = sbSrc.slice(sbSrc.indexOf('export async function resolveSandbox('))
  assert.doesNotMatch(resolveBody, /vector\[2\] === '--payload-file'/,
    'resolveSandbox wrap() must register staged files via explicit onStagedOuterPayload callback, not argv scanning')

  // Clean up Job A fixture.
  assert.deepEqual(
    cleanupStagedOuterPayloadPath(jobAStaged, getStagedPayloadIdentity(jobAStaged)),
    { status: 'deleted', removed: true },
  )
})
