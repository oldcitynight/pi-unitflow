// SPDX-License-Identifier: GPL-3.0-only
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import {
  MXC_MAX_COMMAND_LINE as SANDBOX_MXC_MAX_COMMAND_LINE,
  resolveSandbox,
  sandboxLaunch,
  windowsLaunchSpec,
} from '../platform/sandbox.mjs'
import { MXC_MAX_COMMAND_LINE } from '../platform/native/mxc.mjs'
import {
  WINDOWS_MAX_COMMAND_LINE,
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
import { windowsCommandLine } from '../platform/terminal.mjs'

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

function tempFixture(t) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pi-unitflow-astra-r3-')))
  t.after(() => __ufWinSafeRm(base))
  const workspace = path.join(base, 'work')
  const state = path.join(base, 'state')
  fs.mkdirSync(workspace)
  fs.mkdirSync(state)
  return {
    base,
    workspace,
    state,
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
  }
}

function decodeEncodedCommand(vec) {
  const idx = vec.indexOf('-EncodedCommand')
  assert.ok(idx >= 0 && idx + 1 < vec.length, 'Expected -EncodedCommand in PowerShell vector')
  return Buffer.from(vec[idx + 1], 'base64').toString('utf16le')
}

// ---------------------------------------------------------------------------
// [DSH R6 #8 & #20] Sticky-dir grants READ_CONTROL (ReadPermissions) to
// Authenticated Users and VerifySharedGrantsDirectorySecurity strictly
// validates SYSTEM/Administrators owner AND EVERY Allow ACE trustee.
// ---------------------------------------------------------------------------
test('[DSH R6 #8 & #20] WindowsLauncher.cs grants directory-only READ_CONTROL on sticky grants dir and strictly validates owner and EVERY Allow ACE trustee', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) BuildStickySharedGrantsDirSecurity grants Authenticated Users directory-only
  //    (InheritanceFlags.None) sticky rights including ReadPermissions (READ_CONTROL)
  //    and ReadAttributes so a second standard user can inspect owner & DACL.
  const stickyBody = cs.slice(
    cs.indexOf('static DirectorySecurity BuildStickySharedGrantsDirSecurity()'),
    cs.indexOf('static void VerifySharedGrantsDirectorySecurity('),
  )
  assert.ok(stickyBody.length > 0)
  assert.match(stickyBody, /ds\.SetAccessRuleProtection\(true,\s*false\);/)
  assert.match(stickyBody, /WellKnownSidType\.LocalSystemSid[\s\S]*?FileSystemRights\.FullControl/)
  assert.match(stickyBody, /WellKnownSidType\.BuiltinAdministratorsSid[\s\S]*?FileSystemRights\.FullControl/)
  assert.match(stickyBody, /WellKnownSidType\.CreatorOwnerSid[\s\S]*?PropagationFlags\.InheritOnly/)
  assert.match(
    stickyBody,
    /WellKnownSidType\.AuthenticatedUserSid[\s\S]*?FileSystemRights\.ListDirectory[\s\S]*?FileSystemRights\.CreateFiles[\s\S]*?FileSystemRights\.AppendData[\s\S]*?FileSystemRights\.Traverse[\s\S]*?FileSystemRights\.ReadPermissions[\s\S]*?FileSystemRights\.ReadAttributes[\s\S]*?FileSystemRights\.Synchronize[\s\S]*?InheritanceFlags\.None/,
  )
  assert.doesNotMatch(stickyBody, /AuthenticatedUserSid[\s\S]*?FileSystemRights\.(Modify|Delete|FullControl|ChangePermissions|TakeOwnership)/)

  // EnsureSharedGrantsDir uses BuildStickySharedGrantsDirSecurity() and verifies security.
  const ensureBody = cs.slice(
    cs.indexOf('static string EnsureSharedGrantsDir('),
    cs.indexOf('static string UserGrantsDirectory('),
  )
  assert.match(ensureBody, /BuildStickySharedGrantsDirSecurity\(\)/)
  assert.match(ensureBody, /VerifySharedGrantsDirectorySecurity\(grantsDir\)/)

  // 2) VerifySharedGrantsDirectorySecurity pins a non-reparse directory handle,
  //    validates owner is strictly in {LocalSystemSid, BuiltinAdministratorsSid}
  //    (tightened back in Pi R5 #15 so standard users never squat %ProgramData%\UnitFlow\grants
  //    and instead use verified per-user grants directories), and inspects EVERY Allow ACE trustee!
  const verifyBody = cs.slice(
    cs.indexOf('static void VerifySharedGrantsDirectorySecurity('),
    cs.indexOf('static bool IsTrustedStateFile('),
  )
  assert.ok(verifyBody.length > 0)
  assert.match(verifyBody, /CreateFileW\([\s\S]*?READ_CONTROL \| FILE_READ_ATTRIBUTES[\s\S]*?FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT/)
  assert.match(verifyBody, /GetFileInformationByHandle\(handle,\s*out fileInfo\)/)
  assert.match(verifyBody, /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(verifyBody, /FILE_ATTRIBUTE_DIRECTORY/)
  assert.match(verifyBody, /GetSecurityInfo\(handle,\s*SE_FILE_OBJECT,\s*OWNER_SECURITY_INFORMATION \| DACL_SECURITY_INFORMATION/)
  assert.match(verifyBody, /if \(daclPtr == IntPtr\.Zero\)/)
  assert.match(verifyBody, /ownerSid\.Equals\(systemSid\) \|\|\s*ownerSid\.Equals\(adminsSid\)/)
  // Must NOT skip arbitrary named SIDs via a 4-SID broad filter!
  assert.doesNotMatch(verifyBody, /if \(!isBroadSid\) continue;/)
  assert.match(verifyBody, /if \(header\.AceType != ACCESS_ALLOWED_ACE_TYPE \|\| header\.AceSize < 16\)/)
  assert.match(verifyBody, /if \(!isInheritOnly && \(mask & SHARED_DIR_ANY_WRITE_MASK\) != 0\)/)
  assert.match(verifyBody, /if \(isInheritable && \(mask & SHARED_DIR_ANY_WRITE_MASK\) != 0\)/)
  assert.match(verifyBody, /if \(!isInheritOnly && \(mask & SHARED_DIR_FORBIDDEN_STICKY_MASK\) != 0\)/)
  assert.match(verifyBody, /if \(\(mask & SHARED_DIR_ANY_WRITE_MASK\) != 0\)/)

  // 3) Bitmask arithmetic proof: verify exact mask constants match Win32 access rights.
  const stickyMaskMatch = cs.match(/const uint SHARED_DIR_FORBIDDEN_STICKY_MASK = (0x[0-9A-Fa-f]+)u;/)
  const anyWriteMaskMatch = cs.match(/const uint SHARED_DIR_ANY_WRITE_MASK = (0x[0-9A-Fa-f]+)u;/)
  assert.ok(stickyMaskMatch && anyWriteMaskMatch)
  const forbiddenSticky = Number.parseInt(stickyMaskMatch[1], 16) >>> 0
  const anyWrite = Number.parseInt(anyWriteMaskMatch[1], 16) >>> 0

  // Authenticated Users sticky mask: ListDirectory(0x1)|CreateFiles(0x2)|AppendData(0x4)|
  // ReadEA(0x8)|Traverse(0x20)|ReadAttrs(0x80)|ReadPermissions(0x20000)|Synchronize(0x100000)
  const authSticky = (0x1 | 0x2 | 0x4 | 0x8 | 0x20 | 0x80 | 0x20000 | 0x100000) >>> 0
  assert.equal((authSticky & forbiddenSticky) >>> 0, 0, 'Authenticated Users sticky rights must pass non-inheritable check')
  assert.notEqual((authSticky & anyWrite) >>> 0, 0, 'Authenticated Users create/append must fail if inheritable or granted to named account')

  // Pure read-only (ReadAndExecute = 0x1200A9, GENERIC_READ = 0x80000000, GENERIC_EXECUTE = 0x20000000) passes.
  assert.equal(((0x1200A9 | 0x80000000 | 0x20000000) & anyWrite) >>> 0, 0)

  // Every dangerous right for named accounts MUST be caught by SHARED_DIR_ANY_WRITE_MASK.
  for (const [label, bits] of [
    ['CreateFiles/WriteData', 0x00000002],
    ['AppendData/CreateDirectories', 0x00000004],
    ['WriteExtendedAttributes', 0x00000010],
    ['DeleteSubdirectoriesAndFiles', 0x00000040],
    ['WriteAttributes', 0x00000100],
    ['Delete', 0x00010000],
    ['ChangePermissions (WRITE_DAC)', 0x00040000],
    ['TakeOwnership (WRITE_OWNER)', 0x00080000],
    ['ACCESS_SYSTEM_SECURITY', 0x01000000],
    ['GENERIC_ALL', 0x10000000],
    ['GENERIC_WRITE', 0x40000000],
    ['FileSystemRights.Write', 0x00000116],
    ['FileSystemRights.Modify', 0x001301BF],
    ['FileSystemRights.FullControl', 0x001F01FF],
  ]) {
    assert.notEqual((bits & anyWrite) >>> 0, 0, `${label} must be rejected by SHARED_DIR_ANY_WRITE_MASK`)
  }
  // Destructive/modify/admin rights for Authenticated Users MUST be caught by SHARED_DIR_FORBIDDEN_STICKY_MASK.
  for (const [label, bits] of [
    ['Delete', 0x00010000],
    ['DeleteSubdirectoriesAndFiles', 0x00000040],
    ['WriteAttributes', 0x00000100],
    ['WriteExtendedAttributes', 0x00000010],
    ['ChangePermissions', 0x00040000],
    ['TakeOwnership', 0x00080000],
    ['Modify', 0x001301BF],
    ['GENERIC_WRITE', 0x40000000],
    ['GENERIC_ALL', 0x10000000],
  ]) {
    assert.notEqual((bits & forbiddenSticky) >>> 0, 0, `${label} must be rejected by SHARED_DIR_FORBIDDEN_STICKY_MASK`)
  }
})

// ---------------------------------------------------------------------------
// [Pi R3 #9] Handle-pinned OCC DACL mutation (CreateFileW -> ChangeTime +
// GetSecurityInfo -> pre-write re-verify -> SetSecurityInfo -> post-write
// verify) and eliminating unnecessary external-privateRoots Deny DACLs on
// appcontainer-lpac-job.
// ---------------------------------------------------------------------------
test('[Pi R3 #9] WindowsLauncher.cs uses single handle-pinned OCC DACL mutation and skips external privateRoots Deny DACLs for appcontainer-lpac-job', () => {
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  const changeRuleStart = cs.indexOf('// Tier 1 (mxc-processcontainer)')
  const changeRuleEnd = cs.indexOf('static string GetMandatoryLabelSddl(')
  assert.ok(changeRuleStart > 0 && changeRuleEnd > changeRuleStart)
  const changeRuleBlock = cs.slice(changeRuleStart, changeRuleEnd)

  // Honest architectural documentation: Tier 1 kernel filter driver vs fallback Tiers 2/3 Win32 SetSecurityInfo.
  assert.match(changeRuleBlock, /mxc-processcontainer[\s\S]*ZERO workspace DACL mutations[\s\S]*kernel filter driver/)
  assert.match(changeRuleBlock, /SetSecurityInfo[\s\S]*no kernel compare-and-swap single-ACE syscall/)
  assert.match(changeRuleBlock, /Global\\/)

  // Single pinned handle opened with CreateFileW + FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT.
  assert.match(
    changeRuleBlock,
    /CreateFileW\(\s*path,\s*READ_CONTROL \| WRITE_DAC \| FILE_READ_ATTRIBUTES,\s*FILE_SHARE_READ \| FILE_SHARE_WRITE \| FILE_SHARE_DELETE,\s*IntPtr\.Zero,\s*OPEN_EXISTING,\s*FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT,\s*IntPtr\.Zero\)/s,
  )
  assert.match(changeRuleBlock, /GetFileInformationByHandle\(handle,\s*out handleInfo\)/)
  assert.match(changeRuleBlock, /FILE_ATTRIBUTE_REPARSE_POINT/)
  assert.match(changeRuleBlock, /finally\s*\{\s*CloseHandle\(handle\);\s*\}/s)

  // Zero path-based GetNamedSecurityInfoW / SetNamedSecurityInfoW inside ChangeRule!
  assert.doesNotMatch(changeRuleBlock, /GetNamedSecurityInfoW/)
  assert.doesNotMatch(changeRuleBlock, /SetNamedSecurityInfoW/)

  // OCC reads FILE_BASIC_INFO.ChangeTime + GetSecurityInfo(handle), re-verifies BOTH right before SetSecurityInfo(handle), then post-write verifies on handle!
  const beforeBasicIdx = changeRuleBlock.indexOf('GetFileInformationByHandleEx(handle, FileBasicInfo, out beforeBasic')
  const firstReadIdx = changeRuleBlock.indexOf('GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION')
  const preBasicIdx = changeRuleBlock.indexOf('GetFileInformationByHandleEx(handle, FileBasicInfo, out preBasic')
  const preReadIdx = changeRuleBlock.indexOf('GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION', preBasicIdx)
  const changeTimeCheckIdx = changeRuleBlock.indexOf('preBasic.ChangeTime != beforeBasic.ChangeTime')
  const setIdx = changeRuleBlock.indexOf('SetSecurityInfo(handle, SE_FILE_OBJECT, secInfo')
  const verifyIdx = changeRuleBlock.indexOf('GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION', setIdx)
  assert.ok(
    beforeBasicIdx > 0 &&
    firstReadIdx > beforeBasicIdx &&
    preBasicIdx > firstReadIdx &&
    preReadIdx > preBasicIdx &&
    changeTimeCheckIdx > preReadIdx &&
    setIdx > changeTimeCheckIdx &&
    verifyIdx > setIdx,
    'ChangeRule must execute pinned-handle beforeBasic -> GetSecurityInfo -> preBasic + GetSecurityInfo OCC check -> SetSecurityInfo -> post-write GetSecurityInfo in order',
  )

  // Struct layout check for FILE_BASIC_INFO.
  const basicStruct = cs.slice(cs.indexOf('struct FileBasicInfoStruct'), cs.indexOf('struct FileDispositionInfoStruct'))
  assert.match(basicStruct, /public long CreationTime;/)
  assert.match(basicStruct, /public long LastAccessTime;/)
  assert.match(basicStruct, /public long LastWriteTime;/)
  assert.match(basicStruct, /public long ChangeTime;/)
  assert.match(basicStruct, /public uint FileAttributes;/)
  assert.match(cs, /const int FileBasicInfo = 0;/)

  // appcontainer-lpac-job skips external privateRoots ONLY when ExternalPrivateRootProvesNoAppContainerAccess
  // proves zero AppContainer/capability/broad Allow ACEs (updated in Pi R4 #9 & DSH R7 #22),
  // using ONE shared SelectPrivateRootsForDeny filter across BOTH preflight and Provision.
  const filterBody = cs.slice(cs.indexOf('static bool ShouldApplyPrivateRootDeny('), cs.indexOf('static void AddDeniedIfUnderGrantedRoots('))
  assert.match(filterBody, /if \(IsUnderAnyGrantedRoot\(workspace,\s*readPaths,\s*candidate\)\) return true;/)
  assert.match(filterBody, /return !ExternalPrivateRootProvesNoAppContainerAccess\(candidate,\s*principal\);/)
  const runBody = cs.slice(cs.indexOf('public static int Run(string tier,'), cs.indexOf('sealed class BinaryPayload'))
  assert.match(runBody, /string\[\] activeDenied = SelectPrivateRootsForDeny\(app,\s*workspace,\s*readPaths,\s*denied,\s*principal\);/)
  assert.match(runBody, /Provision\([^\n]*activeDenied,\s*readPaths\);/)
  const grantedHelper = cs.slice(cs.indexOf('static bool IsUnderAnyGrantedRoot('), cs.indexOf('static void AddUniquePath('))
  assert.match(grantedHelper, /IsSameOrDescendant\(workspace,\s*candidate\)/)
  assert.match(grantedHelper, /IsSameOrDescendant\(readPaths\[i\],\s*candidate\)/)
})

// ---------------------------------------------------------------------------
// [Pi R3 #19] Validate FULL staged binary/PowerShell payload BEFORE
// identity-bound SetFileInformationByHandle(FileDispositionInfo) deletion.
// ---------------------------------------------------------------------------
test('[Pi R3 #19] WindowsLauncher.cs and windows.mjs validate FULL staged payload BEFORE pinned-handle FileDispositionInfo deletion', t => {
  const fx = tempFixture(t)
  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')

  // 1) Win32 FILE_DISPOSITION_INFO uses 1-byte BOOLEAN (UnmanagedType.U1) and FileDispositionInfo = 4.
  assert.match(cs, /const int FileDispositionInfo = 4;/)
  const dispStruct = cs.slice(cs.indexOf('struct FileDispositionInfoStruct'), cs.indexOf('static extern IntPtr CreateFileW'))
  assert.match(dispStruct, /\[MarshalAs\(UnmanagedType\.U1\)\]\s*public bool DeleteFile;/s)
  assert.match(cs, /static extern bool SetFileInformationByHandle\(IntPtr fileHandle,\s*int fileInformationClass,\s*ref FileDispositionInfoStruct fileInformation,\s*uint bufferSize\);/)

  // 2) ParseBinaryPayload validates EVERY structural field + exact EOF (ms.Position != ms.Length) + strict UTF-8.
  const parseBody = cs.slice(cs.indexOf('static BinaryPayload ParseBinaryPayload('), cs.indexOf('static byte[] ReadPinnedHandleBytes('))
  assert.match(parseBody, /IsValidBinaryPayloadHeader\(raw\)/)
  assert.match(parseBody, /new UTF8Encoding\(false,\s*true\)/)
  assert.match(parseBody, /if \(version != 1\)/)
  assert.match(parseBody, /if \(tier != "appcontainer-lpac-job" && tier != "restricted-token-acl-job"\)/)
  assert.match(parseBody, /if \(readOnlyByte != 0 && readOnlyByte != 1\)/)
  assert.match(parseBody, /if \(ms\.Position != ms\.Length\)/)

  // 3) ReadValidateAndConsumeStagedBinaryPayload opens with GENERIC_READ | DELETE,
  //    FILE_SHARE_READ | FILE_SHARE_DELETE (ZERO FILE_SHARE_WRITE!), FILE_FLAG_OPEN_REPARSE_POINT,
  //    verifies regular non-reparse file with NumberOfLinks == 1 + ancestor chain,
  //    runs FULL ParseBinaryPayload(raw), and ONLY THEN deletes via SetFileInformationByHandle(FileDispositionInfo)
  //    while STILL holding handle!
  const binConsume = cs.slice(
    cs.indexOf('static BinaryPayload ReadValidateAndConsumeStagedBinaryPayload('),
    cs.indexOf('static BinaryPayload ReadValidateAndConsumeStagedPsPayload('),
  )
  assert.match(
    binConsume,
    /CreateFileW\(\s*full,\s*GENERIC_READ \| DELETE,\s*FILE_SHARE_READ \| FILE_SHARE_DELETE,\s*IntPtr\.Zero,\s*OPEN_EXISTING,\s*FILE_FLAG_OPEN_REPARSE_POINT,\s*IntPtr\.Zero\)/s,
  )
  assert.doesNotMatch(binConsume, /FILE_SHARE_WRITE/)
  assert.doesNotMatch(binConsume, /File\.Delete/)
  const binParseIdx = binConsume.indexOf('ParseBinaryPayload(raw)')
  const binDeleteIdx = binConsume.indexOf('SetFileInformationByHandle(handle, FileDispositionInfo, ref disp')
  const binCloseIdx = binConsume.indexOf('CloseHandle(handle)')
  assert.ok(binParseIdx > 0 && binDeleteIdx > binParseIdx && binCloseIdx > binDeleteIdx)

  // 4) ReadValidateAndConsumeStagedPsPayload applies the EXACT same pinned-handle +
  //    full JSON + full ParseBinaryPayload + FileDispositionInfo deletion!
  const psConsume = cs.slice(
    cs.indexOf('static BinaryPayload ReadValidateAndConsumeStagedPsPayload('),
    cs.indexOf('static int RunParsed('),
  )
  assert.match(
    psConsume,
    /CreateFileW\(\s*full,\s*GENERIC_READ \| DELETE,\s*FILE_SHARE_READ \| FILE_SHARE_DELETE,\s*IntPtr\.Zero,\s*OPEN_EXISTING,\s*FILE_FLAG_OPEN_REPARSE_POINT,\s*IntPtr\.Zero\)/s,
  )
  assert.doesNotMatch(psConsume, /FILE_SHARE_WRITE/)
  assert.doesNotMatch(psConsume, /File\.Delete/)
  const psJsonIdx = psConsume.indexOf('ReadStagedPsEnvelope()')
  const psBinIdx = psConsume.indexOf('ParseBinaryPayload(binRaw)')
  const psDeleteIdx = psConsume.indexOf('SetFileInformationByHandle(handle, FileDispositionInfo, ref disp')
  const psCloseIdx = psConsume.indexOf('CloseHandle(handle)')
  assert.ok(psJsonIdx > 0 && psBinIdx > psJsonIdx && psDeleteIdx > psBinIdx && psCloseIdx > psDeleteIdx)

  // No path-based File.Delete(payloadFile) anywhere in WindowsLauncher.cs.
  assert.doesNotMatch(cs, /File\.Delete\(payloadFile\)/)

  // Strict C# 5.0 syntax & balanced braces.
  assert.doesNotMatch(cs, /\$"/)
  assert.doesNotMatch(cs, /\?\./)
  assert.doesNotMatch(cs, /\bout var\b/)
  assert.equal((cs.match(/\{/g) || []).length, (cs.match(/\}/g) || []).length)

  // 5) PowerShell fallback in windows.mjs NEVER deletes $p directly in PowerShell;
  //    resolveWindowsLauncherCommand passes trusted sourcePath via UNITFLOW_WIN_CS,
  //    and both branches delegate full validation + pinned-handle deletion to RunStagedPs($p).
  const psExe = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
  const sampleUuid = '11111111-2222-4333-8444-555555555555'
  const longPath = 'C:\\Users\\' + '测试目录\\'.repeat(400) + '.unitflow-launcher-cache\\payload-' + sampleUuid + '.json'
  const longSrc = 'C:\\' + '源码\\'.repeat(200) + 'WindowsLauncher.cs'

  for (const src of [longSrc, undefined]) {
    const vec = buildPowerShellFallbackCommand(psExe, Buffer.from(longPath, 'utf8').toString('base64'), src)
    assert.ok(windowsCommandLine(vec).length < 2048, `PS command exceeded 2048 for src=${Boolean(src)}`)
    const decoded = decodeEncodedCommand(vec)
    assert.ok(!decoded.includes('$f::Delete($p)'), 'PowerShell must NEVER delete payload before full binary validation')
    assert.ok(!decoded.includes('finally{'))
    assert.ok(decoded.includes('[UnitFlow.WindowsLauncher]::RunStagedPs($p)'))
    assert.ok(decoded.includes('WindowsLauncher\\.cs\\z'))
  }

  // resolveWindowsLauncherCommand PowerShell fallback passes UNITFLOW_WIN_CS explicitly.
  let stagedFile = null
  let launchEnv = null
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
  const psVec = resolveWindowsLauncherCommand({
    ...spec,
    findCompiler: () => null,
    onPayloadFile: file => { stagedFile = file },
    onEnv: extra => { launchEnv = extra },
  })
  assert.ok(windowsCommandLine(psVec).length < 2048)
  assert.equal(isStagedInnerPayloadPath(stagedFile, 'json'), true)
  assert.equal(launchEnv.UNITFLOW_WIN_PAYLOAD, stagedFile)
  assert.ok(launchEnv.UNITFLOW_WIN_CS?.endsWith('WindowsLauncher.cs'))
  assert.ok(!decodeEncodedCommand(psVec).includes('$f::Delete($p)'))
  assert.ok(decodeEncodedCommand(psVec).includes('[UnitFlow.WindowsLauncher]::RunStagedPs($p)'))

  // Binary buffer exact framing check matching C# ParseBinaryPayload byte-for-byte.
  const buf = encodeLauncherPayloadBuffer(spec)
  assert.equal(buf.subarray(0, 8).toString('ascii'), 'UFWL1BIN')
  assert.equal(buf.readInt32LE(8), 1)
  assert.equal(buf.toString('base64'), encodeLauncherPayload(spec))
  let off = 12
  const readStr = () => {
    const len = buf.readInt32LE(off); off += 4
    const val = buf.subarray(off, off + len).toString('utf8'); off += len
    return val
  }
  const readArr = () => {
    const count = buf.readInt32LE(off); off += 4
    const out = []
    for (let i = 0; i < count; i++) out.push(readStr())
    return out
  }
  assert.equal(readStr(), 'restricted-token-acl-job')
  assert.equal(readStr(), 'C:\\work')
  const roByte = buf[off++]
  assert.equal(roByte, 0)
  assert.deepEqual(readArr(), ['C:\\state'])
  assert.equal(readStr(), 'C:\\Windows\\System32\\cmd.exe')
  assert.equal(readStr(), '"C:\\Windows\\System32\\cmd.exe" /d /c echo ok')
  assert.equal(readStr(), 'C:\\work')
  assert.equal(readStr(), fx.state)
  assert.deepEqual(readArr(), ['C:\\runtime'])
  assert.equal(off, buf.length, 'Encoded binary payload must terminate at exact EOF')

  fs.rmSync(stagedFile, { force: true })
})

// ---------------------------------------------------------------------------
// [Pi R3 #18] CreateProcessW 32,766-unit text limit (32,767 including NUL)
// enforced consistently across sandbox.mjs, mxc.mjs, windows.mjs, and C#.
// ---------------------------------------------------------------------------
test('[Pi R3 #18] CreateProcessW 32,766-char text limit (32,767 incl. NUL) is enforced across sandbox.mjs, mxc.mjs, windows.mjs, and WindowsLauncher.cs', t => {
  const fx = tempFixture(t)
  assert.equal(WINDOWS_MAX_COMMAND_LINE, 32766)
  assert.equal(MXC_MAX_COMMAND_LINE, 32766)
  assert.equal(SANDBOX_MXC_MAX_COMMAND_LINE, 32766)

  const cs = fs.readFileSync(native('WindowsLauncher.cs'), 'utf8')
  assert.match(cs, /const int WINDOWS_MAX_COMMAND_LINE = 32766;/)
  assert.match(cs, /command\.Length > WINDOWS_MAX_COMMAND_LINE/)

  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  const listOuter = () => (fs.existsSync(cacheDir)
    ? fs.readdirSync(cacheDir).filter(n => n.startsWith('outer-payload-'))
    : [])

  const basePrefix = ['cmd.exe', '/d', '/c', 'echo']
  const prefixLen = windowsCommandLine([...basePrefix, '']).length
  const argv32766 = [...basePrefix, 'B'.repeat(32766 - prefixLen)]
  const argv32767 = [...basePrefix, 'B'.repeat(32767 - prefixLen)]
  assert.equal(windowsCommandLine(argv32766).length, 32766)
  assert.equal(windowsCommandLine(argv32767).length, 32767)

  // 1) sandboxLaunch('mxc-processcontainer'): 32,766 succeeds; 32,767 fails with MXC_COMMAND_TOO_LONG before staging.
  const okVec = sandboxLaunch('mxc-processcontainer', fx.winPolicy, argv32766)
  assert.equal(fs.existsSync(okVec[3]), true)
  fs.rmSync(okVec[3], { force: true })
  assert.deepEqual(listOuter(), [])

  assert.throws(
    () => sandboxLaunch('mxc-processcontainer', fx.winPolicy, argv32767),
    { code: 'MXC_COMMAND_TOO_LONG' },
  )
  assert.deepEqual(listOuter(), [])

  // 2) Live mxc.mjs with mocked SDK: 32,766 succeeds end-to-end; 32,767 fails with MXC_COMMAND_TOO_LONG and cleans up staged file.
  const sdk = `export const getPlatformSupport = () => ({ isSupported: true, availableMethods: ['processcontainer'] })
    export const run = async request => ({ stdout: String(request.command.length), stderr: '', exitCode: 0 })`
  const hook = "import {registerHooks} from 'node:module'; registerHooks({resolve(s,c,next){return s==='@microsoft/mxc-sdk/v1'?{url:" +
    JSON.stringify('data:text/javascript,' + encodeURIComponent(sdk)) + ',shortCircuit:true}:next(s,c)}})'

  const [node, ...okArgs] = sandboxLaunch('mxc-processcontainer', fx.winPolicy, argv32766)
  const okRes = spawnSync(node, ['--import', 'data:text/javascript,' + encodeURIComponent(hook), ...okArgs], {
    input: '', encoding: 'utf8',
  })
  assert.equal(okRes.status, 0, okRes.stderr)
  assert.equal(okRes.stdout.trim(), '32766')
  assert.deepEqual(listOuter(), [])

  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)
  const staged32767 = stageWindowsOuterPayload(spec, argv32767)
  const failRes = spawnSync(process.execPath, [
    '--import', 'data:text/javascript,' + encodeURIComponent(hook),
    native('mxc.mjs'), '--payload-file', staged32767,
  ], { input: '', encoding: 'utf8' })
  assert.equal(failRes.status, 125)
  assert.match(failRes.stderr, /MXC_COMMAND_TOO_LONG/)
  assert.equal(fs.existsSync(staged32767), false, 'mxc.mjs must clean up rejected 32,767-char staged payload')
  assert.deepEqual(listOuter(), [])

  // 3) windows.mjs enforces WINDOWS_MAX_COMMAND_LINE (32,766) before invoking WindowsLauncher.
  const winSrc = fs.readFileSync(native('windows.mjs'), 'utf8')
  assert.match(winSrc, /export const WINDOWS_MAX_COMMAND_LINE = 32766/)
  assert.match(winSrc, /commandLine\.length > WINDOWS_MAX_COMMAND_LINE/)
})

// ---------------------------------------------------------------------------
// [Pi R3 #17] Canonical resolveWindowsPowerShell export in windows.mjs handles
// PATH-only powershell.exe (exact R3 #17 counterexample) and case-insensitive
// Windows environment variable lookup cleanly.
// ---------------------------------------------------------------------------
test('[Pi R3 #17] resolveWindowsPowerShell resolves PATH-only powershell.exe, case-insensitive env vars, and preferPwsh options consistently', () => {
  const toolsPs = 'C:\\Tools\\powershell.exe'
  const inboxPs = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
  const customPwsh = 'C:\\Program Files\\PowerShell\\7\\pwsh.exe'

  // Exact Codex Pi R3 #17 counterexample: ONLY C:\Tools\powershell.exe exists on PATH.
  const toolsEnv = { SystemRoot: 'C:\\Windows', PATH: 'C:\\Tools' }
  assert.equal(resolveWindowsPowerShell(toolsEnv, { exists: p => p === toolsPs }), toolsPs)
  assert.equal(resolveWindowsPowerShell(toolsEnv, { exists: p => p === toolsPs, preferPwsh: false }), toolsPs)

  // Case-insensitive env lookup (systemroot / PaTh / Windir).
  assert.equal(
    resolveWindowsPowerShell({ systemroot: 'D:\\Win', PaTh: '"C:\\Tools"' }, { exists: p => p === toolsPs }),
    toolsPs,
  )
  assert.equal(
    resolveWindowsPowerShell({ Windir: 'D:\\Win', PaTh: '' }, { exists: () => false }),
    'D:\\Win\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
  )

  // Precedence: pwsh.exe on PATH > inbox powershell.exe > PATH powershell.exe when preferPwsh: true.
  assert.equal(
    resolveWindowsPowerShell(
      { SystemRoot: 'C:\\Windows', PATH: '"C:\\Program Files\\PowerShell\\7";C:\\Tools' },
      { exists: p => p === customPwsh || p === inboxPs || p === toolsPs },
    ),
    customPwsh,
  )
  // preferPwsh: false prefers inbox powershell.exe over pwsh.exe (required for .NET Framework Add-Type).
  assert.equal(
    resolveWindowsPowerShell(
      { SystemRoot: 'C:\\Windows', PATH: '"C:\\Program Files\\PowerShell\\7";C:\\Tools' },
      { exists: p => p === customPwsh || p === inboxPs || p === toolsPs, preferPwsh: false },
    ),
    inboxPs,
  )
  // Relative PATH entries are ignored to prevent CWD binary hijacking.
  assert.equal(
    resolveWindowsPowerShell(
      { SystemRoot: 'C:\\Windows', PATH: 'relative\\bin;.' },
      { exists: p => p.includes('relative') || p.startsWith('.') },
    ),
    inboxPs,
  )
})

// ---------------------------------------------------------------------------
// [OpenCode R4 #17] Failed staged payload writes (ENOSPC / EIO mid-write) in
// BOTH stageWindowsOuterPayload and writeLauncherPayloadFile leave ZERO
// partial files behind, while EEXIST preserves preexisting files.
// ---------------------------------------------------------------------------
test('[OpenCode R4 #17] ENOSPC mid-write in stageWindowsOuterPayload and writeLauncherPayloadFile cleans up partial files while EEXIST preserves existing files', t => {
  const fx = tempFixture(t)
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  const spec = windowsLaunchSpec('mxc-processcontainer', fx.winPolicy)

  // 1) Inject partial write + ENOSPC on O_CREAT|O_EXCL fs.writeSync for stageWindowsOuterPayload and writeLauncherPayloadFile.
  const origOpenSync = fs.openSync
  const origWriteSync = fs.writeSync
  let createdPath = null
  const openTrack = t.mock.method(fs, 'openSync', (file, flags, mode) => {
    const fd = origOpenSync(file, flags, mode)
    if (typeof file === 'string' && (isStagedOuterPayloadPath(file) || isStagedInnerPayloadPath(file))) {
      createdPath = file
    }
    return fd
  })
  const enospcMock = t.mock.method(fs, 'writeSync', (fd, buf, offset, length, position) => {
    const partialLen = Math.min(length, 4)
    if (partialLen > 0) origWriteSync(fd, buf, offset, partialLen, position)
    throw Object.assign(Error('ENOSPC: no space left on device'), { code: 'ENOSPC' })
  })
  try {
    assert.throws(
      () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'hi']),
      { code: 'ENOSPC' },
    )
    assert.ok(createdPath && isStagedOuterPayloadPath(createdPath))
    assert.equal(fs.existsSync(createdPath), false, 'Partial outer payload must be removed on ENOSPC')
    assert.deepEqual(fs.readdirSync(cacheDir), [])

    createdPath = null
    assert.throws(
      () => writeLauncherPayloadFile({ stateDirectory: fx.state, content: Buffer.from('UFWL1BINpartial'), extension: 'bin' }),
      { code: 'ENOSPC' },
    )
    assert.ok(createdPath && isStagedInnerPayloadPath(createdPath, 'bin'))
    assert.equal(fs.existsSync(createdPath), false, 'Partial inner .bin payload must be removed on ENOSPC')
    assert.deepEqual(fs.readdirSync(cacheDir), [])

    createdPath = null
    assert.throws(
      () => writeLauncherPayloadFile({ stateDirectory: fx.state, content: '{"m":"UFWL1PS"', extension: 'json' }),
      { code: 'ENOSPC' },
    )
    assert.ok(createdPath && isStagedInnerPayloadPath(createdPath, 'json'))
    assert.equal(fs.existsSync(createdPath), false, 'Partial inner .json payload must be removed on ENOSPC')
    assert.deepEqual(fs.readdirSync(cacheDir), [])
  } finally {
    enospcMock.mock.restore()
    openTrack.mock.restore()
  }

  // 2) EEXIST must NEVER delete a preexisting file at the target path.
  const preexisting = path.join(cacheDir, 'outer-payload-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.json')
  fs.writeFileSync(preexisting, 'KEEP_EXISTING', { mode: 0o600 })
  const eexistMock = t.mock.method(fs, 'openSync', () => {
    throw Object.assign(Error('EEXIST: file already exists'), { code: 'EEXIST' })
  })
  try {
    assert.throws(
      () => stageWindowsOuterPayload(spec, ['cmd.exe', '/c', 'echo', 'hi']),
      { code: 'EEXIST' },
    )
    assert.equal(fs.readFileSync(preexisting, 'utf8'), 'KEEP_EXISTING')
  } finally {
    eexistMock.mock.restore()
    fs.rmSync(preexisting, { force: true })
  }
})

// ---------------------------------------------------------------------------
// [OpenCode R4 #18] resolveSandbox backend.close() removes unconsumed staged
// outer-payload-*.json files (e.g. spawn ENOENT) while refusing symlinks,
// hardlinks, and swapped inodes.
// ---------------------------------------------------------------------------
test('[OpenCode R4 #18] resolveSandbox backend.close() cleans up unconsumed staged outer payloads while refusing symlinks, hardlinks, and swapped inodes', async t => {
  const fx = tempFixture(t)
  const cacheDir = path.join(fx.state, '.unitflow-launcher-cache')
  const listOuter = () => (fs.existsSync(cacheDir)
    ? fs.readdirSync(cacheDir).filter(n => n.startsWith('outer-payload-'))
    : [])

  // 1) Normal failed-spawn scenario: backend.wrap() stages outer-payload-*.json,
  //    spawn fails with ENOENT before mxc.mjs runs, backend.close() cleans it up!
  for (const tier of ['mxc-processcontainer', 'appcontainer-lpac-job']) {
    const backend = await resolveSandbox(fx.winPolicy, {
      probe: candidate => {
        if (candidate !== tier) throw Error('skip tier')
      },
    })
    assert.equal(backend.tier, tier)
    const vec1 = backend.wrap(['cmd.exe', '/d', '/c', 'echo', 'one'], fx.winPolicy)
    const vec2 = backend.wrap(['cmd.exe', '/d', '/c', 'echo', 'two'], fx.winPolicy)
    assert.equal(vec1[2], '--payload-file')
    assert.equal(vec2[2], '--payload-file')
    assert.equal(fs.existsSync(vec1[3]), true)
    assert.equal(fs.existsSync(vec2[3]), true)
    // Simulate vec1 consumed normally and vec2 leaked due to spawn ENOENT.
    fs.rmSync(vec1[3], { force: true })
    assert.equal(fs.existsSync(vec2[3]), true)

    backend.close()
    assert.equal(fs.existsSync(vec2[3]), false, `${tier} backend.close() must delete unconsumed staged outer payload`)
    assert.deepEqual(listOuter(), [])
  }

  // 2) Safety guards: backend.close() MUST NOT delete a symlink, hardlink, or
  //    independently replaced inode at the staged path!
  if (process.platform !== 'win32') {
    const backend = await resolveSandbox(fx.winPolicy, {
      probe: candidate => {
        if (candidate !== 'mxc-processcontainer') throw Error('skip tier')
      },
    })
    const victim = path.join(fx.base, 'precious-victim.txt')
    fs.writeFileSync(victim, 'DO_NOT_DELETE', { mode: 0o600 })

    const vecSym = backend.wrap(['cmd.exe', '/c', 'echo', 'sym'], fx.winPolicy)
    const vecHard = backend.wrap(['cmd.exe', '/c', 'echo', 'hard'], fx.winPolicy)
    const vecSwap = backend.wrap(['cmd.exe', '/c', 'echo', 'swap'], fx.winPolicy)

    // Replace each staged path with symlink, hardlink, and brand-new independent file.
    fs.rmSync(vecSym[3], { force: true })
    fs.symlinkSync(victim, vecSym[3])

    fs.rmSync(vecHard[3], { force: true })
    fs.linkSync(victim, vecHard[3])

    fs.rmSync(vecSwap[3], { force: true })
    fs.writeFileSync(vecSwap[3], 'INDEPENDENT_NEW_INODE', { mode: 0o600 })

    backend.close()

    assert.equal(fs.readFileSync(victim, 'utf8'), 'DO_NOT_DELETE')
    assert.equal(fs.lstatSync(vecSym[3]).isSymbolicLink(), true, 'Must not delete symlink at staged path')
    assert.equal(fs.lstatSync(vecHard[3]).nlink, 2, 'Must not delete hardlink at staged path')
    assert.equal(fs.readFileSync(vecSwap[3], 'utf8'), 'INDEPENDENT_NEW_INODE', 'Must not delete replaced inode at staged path')

    fs.rmSync(vecSym[3], { force: true })
    fs.rmSync(vecHard[3], { force: true })
    fs.rmSync(vecSwap[3], { force: true })
  }
})
