// SPDX-License-Identifier: GPL-3.0-only
using Microsoft.Win32.SafeHandles;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace UnitFlow {
  public static class WindowsLauncher {
    [StructLayout(LayoutKind.Sequential)]
    struct SidAttributes { public IntPtr sid; public uint attributes; }
    [StructLayout(LayoutKind.Sequential)]
    struct TokenMandatoryLabel { public SidAttributes label; }
    [StructLayout(LayoutKind.Sequential)]
    struct Capabilities { public IntPtr sid, capabilities; public uint count, reserved; }
    [StructLayout(LayoutKind.Sequential)]
    struct Startup {
      public int size;
      public IntPtr reserved, desktop, title;
      public int x, y, width, height, cols, rows, fill, flags;
      public short show, reservedSize;
      public IntPtr reservedData, stdin, stdout, stderr;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ExtendedStartup { public Startup startup; public IntPtr attributes; }
    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInfo { public IntPtr process, thread; public int pid, tid; }
    [StructLayout(LayoutKind.Sequential)]
    struct BasicLimits {
      public long processTime, jobTime; public uint flags;
      public UIntPtr minWorkingSet, maxWorkingSet; public uint active;
      public UIntPtr affinity; public uint priority, scheduling;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Limits {
      public BasicLimits basic;
      public ulong readOps, writeOps, otherOps, readBytes, writeBytes, otherBytes;
      public UIntPtr processMemory, jobMemory, peakProcessMemory, peakJobMemory;
    }
    [DllImport("kernel32", SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr security, string name);
    [DllImport("kernel32", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job, int type, ref Limits limits, int size);
    [DllImport("kernel32", SetLastError=true)] static extern bool TerminateJobObject(IntPtr job, uint exitCode);
    [DllImport("kernel32", SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, uint flags, ref IntPtr bytes);
    [DllImport("kernel32", SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr key, IntPtr value, IntPtr size, IntPtr previous, IntPtr returned);
    [DllImport("kernel32")] static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32")] static extern IntPtr GetStdHandle(int index);
    [DllImport("kernel32")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32", SetLastError=true)] static extern bool DuplicateHandle(IntPtr src, IntPtr h, IntPtr dst, out IntPtr dup, uint access, bool inherit, uint options);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcessW(string app, StringBuilder args, IntPtr ps, IntPtr ts, bool inherit, uint flags, IntPtr env, string cwd, ref ExtendedStartup info, out ProcessInfo pi);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcessAsUserW(IntPtr token, string app, StringBuilder args, IntPtr ps, IntPtr ts, bool inherit, uint flags, IntPtr env, string cwd, ref ExtendedStartup info, out ProcessInfo pi);
    [DllImport("advapi32", SetLastError=true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32", SetLastError=true)] static extern bool CreateRestrictedToken(IntPtr input, uint flags, int disableCount, IntPtr disable, int deleteCount, IntPtr delete, int restrictCount, [In] SidAttributes[] restrict, out IntPtr token);
    [DllImport("advapi32", SetLastError=true)] static extern bool SetTokenInformation(IntPtr token, int kind, ref TokenMandatoryLabel label, int bytes);
    [DllImport("userenv", CharSet=CharSet.Unicode)] static extern int CreateAppContainerProfile(string name, string display, string description, IntPtr caps, uint count, out IntPtr sid);
    [DllImport("userenv", CharSet=CharSet.Unicode)] static extern int DeleteAppContainerProfile(string name);
    [DllImport("userenv", CharSet=CharSet.Unicode)] static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
    [DllImport("kernelbase", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool DeriveCapabilitySidsFromName(string name, out IntPtr groups, out uint groupCount,
                                                    out IntPtr caps, out uint capCount);
    [DllImport("kernel32")] static extern IntPtr LocalFree(IntPtr ptr);
    [DllImport("advapi32")] static extern IntPtr FreeSid(IntPtr sid);
    [DllImport("kernel32", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr h, uint timeout);
    [DllImport("kernel32", SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    const int SE_FILE_OBJECT = 1;
    const uint OWNER_SECURITY_INFORMATION = 0x00000001;
    const uint DACL_SECURITY_INFORMATION = 0x00000004;
    const uint LABEL_SECURITY_INFORMATION = 0x10;
    const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;
    const uint UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000;
    const ushort SE_DACL_PROTECTED = 0x1000;
    const uint SDDL_REVISION_1 = 1;
    const uint ACL_REVISION = 2;
    const uint NO_INHERITANCE = 0x0;
    const uint OBJECT_INHERIT_ACE = 0x1;
    const uint CONTAINER_INHERIT_ACE = 0x2;
    const uint SYSTEM_MANDATORY_LABEL_NO_WRITE_UP = 0x1;
    const int GRANT_ACCESS = 1;
    const int DENY_ACCESS = 3;
    const int REVOKE_ACCESS = 4;
    const int TRUSTEE_IS_SID = 0;
    const int TRUSTEE_IS_UNKNOWN = 0;
    const int AclSizeInformation = 2;
    const byte ACCESS_ALLOWED_ACE_TYPE = 0;
    const byte ACCESS_DENIED_ACE_TYPE = 1;
    const byte INHERIT_ONLY_ACE = 0x08;
    const byte INHERITED_ACE = 0x10;
    const uint STATE_WRITE_ACCESS_MASK = 0x530D0116u;
    const uint SHARED_DIR_FORBIDDEN_STICKY_MASK = 0x510D0150u;
    const uint SHARED_DIR_ANY_WRITE_MASK = 0x510D0156u;
    const uint GENERIC_READ = 0x80000000u;
    const uint GENERIC_WRITE = 0x40000000u;
    const uint GENERIC_EXECUTE = 0x20000000u;
    const uint GENERIC_ALL = 0x10000000u;
    const uint FILE_GENERIC_READ = 0x00120089u;
    const uint FILE_GENERIC_WRITE = 0x00120116u;
    const uint FILE_GENERIC_EXECUTE = 0x001200A0u;
    const uint FILE_ALL_ACCESS = 0x001F01FFu;
    const uint DELETE = 0x00010000u;
    const uint READ_CONTROL = 0x00020000u;
    const uint WRITE_DAC = 0x00040000u;
    const uint WRITE_OWNER = 0x00080000u;
    const uint FILE_READ_ATTRIBUTES = 0x00000080u;
    const uint FILE_SHARE_READ = 0x00000001u;
    const uint FILE_SHARE_WRITE = 0x00000002u;
    const uint FILE_SHARE_DELETE = 0x00000004u;
    const uint OPEN_EXISTING = 3u;
    const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010u;
    const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400u;
    const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000u;
    const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000u;
    const uint FILE_NAME_NORMALIZED = 0x0u;
    const uint VOLUME_NAME_GUID = 0x1u;
    const uint MOVEFILE_REPLACE_EXISTING = 0x00000001u;
    const uint MOVEFILE_WRITE_THROUGH = 0x00000008u;
    const int SidTypeUser = 1;
    const FileSystemRights AuthorizedUserStateFileRights =
      FileSystemRights.Read | FileSystemRights.Write | FileSystemRights.Delete |
      FileSystemRights.ReadPermissions | FileSystemRights.Synchronize;
    const int FileBasicInfo = 0;
    const int FileDispositionInfo = 4;
    const int FileIdInfo = 18;
    const int FileIdType = 0;
    const int ExtendedFileIdType = 2;
    const int MAX_SHARED_STATE_BYTES = 1024 * 1024;
    const int WINDOWS_MAX_COMMAND_LINE = 32766;
    const int MaxInputPathListCount = 4096;
    const int MaxJournalPathListCount = 4112;
    static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);
    const uint OWNER_RIGHTS_FORBIDDEN_MASK = WRITE_DAC | WRITE_OWNER | 0x01000000u | 0x02000000u | GENERIC_ALL;
    static readonly SecurityIdentifier OwnerRightsSid = new SecurityIdentifier("S-1-3-4");

    [StructLayout(LayoutKind.Explicit, Size = 24)]
    struct FILE_ID_DESCRIPTOR {
      [FieldOffset(0)] public uint dwSize;
      [FieldOffset(4)] public int Type;
      [FieldOffset(8)] public long FileId;
      [FieldOffset(8)] public ulong ExtendedFileIdLow;
      [FieldOffset(16)] public ulong ExtendedFileIdHigh;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FileIdInfoStruct {
      public ulong VolumeSerialNumber;
      public ulong FileIdLow;
      public ulong FileIdHigh;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ByHandleFileInformation {
      public uint FileAttributes;
      public uint CreationTimeLow;
      public uint CreationTimeHigh;
      public uint LastAccessTimeLow;
      public uint LastAccessTimeHigh;
      public uint LastWriteTimeLow;
      public uint LastWriteTimeHigh;
      public uint VolumeSerialNumber;
      public uint FileSizeHigh;
      public uint FileSizeLow;
      public uint NumberOfLinks;
      public uint FileIndexHigh;
      public uint FileIndexLow;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FileBasicInfoStruct {
      public long CreationTime;
      public long LastAccessTime;
      public long LastWriteTime;
      public long ChangeTime;
      public uint FileAttributes;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FileDispositionInfoStruct {
      [MarshalAs(UnmanagedType.U1)]
      public bool DeleteFile;
    }
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr CreateFileW(string fileName, uint desiredAccess, uint shareMode,
      IntPtr securityAttributes, uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool ReadFile(IntPtr fileHandle, byte[] buffer, uint numberOfBytesToRead,
      out uint numberOfBytesRead, IntPtr overlapped);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool GetFileInformationByHandle(IntPtr fileHandle, out ByHandleFileInformation fileInformation);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool GetFileInformationByHandleEx(IntPtr fileHandle, int fileInformationClass,
      out FileBasicInfoStruct fileInformation, uint bufferSize);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool GetFileInformationByHandleEx(IntPtr fileHandle, int fileInformationClass,
      out FileIdInfoStruct fileInformation, uint bufferSize);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool SetFileInformationByHandle(IntPtr fileHandle, int fileInformationClass,
      ref FileDispositionInfoStruct fileInformation, uint bufferSize);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern uint GetFinalPathNameByHandleW(IntPtr fileHandle, StringBuilder lpszFilePath,
      uint cchFilePath, uint dwFlags);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool GetVolumePathNameW(string lpszFileName, StringBuilder lpszVolumePathName, uint cchBufferLength);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr FindFirstVolumeW(StringBuilder lpszVolumeName, uint cchBufferLength);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool FindNextVolumeW(IntPtr hFindVolume, StringBuilder lpszVolumeName, uint cchBufferLength);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool FindVolumeClose(IntPtr hFindVolume);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool GetVolumeInformationW(string lpRootPathName, StringBuilder lpVolumeNameBuffer,
      uint nVolumeNameSize, out uint lpVolumeSerialNumber, out uint lpMaximumComponentLength,
      out uint lpFileSystemFlags, StringBuilder lpFileSystemNameBuffer, uint nFileSystemNameSize);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool GetVolumeInformationByHandleW(IntPtr hFile, StringBuilder lpVolumeNameBuffer,
      uint nVolumeNameSize, out uint lpVolumeSerialNumber, out uint lpMaximumComponentLength,
      out uint lpFileSystemFlags, StringBuilder lpFileSystemNameBuffer, uint nFileSystemNameSize);
    [DllImport("kernel32", SetLastError=true)]
    static extern IntPtr OpenFileById(IntPtr hVolumeHint, ref FILE_ID_DESCRIPTOR lpFileId, uint dwDesiredAccess,
      uint dwShareMode, IntPtr lpSecurityAttributes, uint dwFlagsAndAttributes);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool MoveFileExW(string existingFileName, string newFileName, uint flags);

    [StructLayout(LayoutKind.Sequential)]
    struct TrusteeW {
      public IntPtr pMultipleTrustee;
      public int MultipleTrusteeOperation;
      public int TrusteeForm;
      public int TrusteeType;
      public IntPtr ptstrName;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ExplicitAccessW {
      public uint grfAccessPermissions;
      public int grfAccessMode;
      public uint grfInheritance;
      public TrusteeW Trustee;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct AclSizeInfo {
      public uint AceCount;
      public uint AclBytesInUse;
      public uint AclBytesFree;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct AceHeader {
      public byte AceType;
      public byte AceFlags;
      public ushort AceSize;
    }

    [DllImport("advapi32")]
    static extern uint GetSecurityInfo(IntPtr handle, int objectType, uint securityInfo,
      out IntPtr sidOwner, out IntPtr sidGroup, out IntPtr dacl, out IntPtr sacl, out IntPtr securityDescriptor);
    [DllImport("advapi32")]
    static extern uint SetSecurityInfo(IntPtr handle, int objectType, uint securityInfo,
      IntPtr sidOwner, IntPtr sidGroup, IntPtr dacl, IntPtr sacl);
    [DllImport("advapi32", CharSet=CharSet.Unicode)]
    static extern uint GetNamedSecurityInfoW(string objectName, int objectType, uint securityInfo,
      out IntPtr sidOwner, out IntPtr sidGroup, out IntPtr dacl, out IntPtr sacl, out IntPtr securityDescriptor);
    [DllImport("advapi32", CharSet=CharSet.Unicode)]
    static extern uint SetNamedSecurityInfoW(string objectName, int objectType, uint securityInfo,
      IntPtr sidOwner, IntPtr sidGroup, IntPtr dacl, IntPtr sacl);
    [DllImport("advapi32", CharSet=CharSet.Unicode)]
    static extern uint SetEntriesInAclW(uint countOfExplicitEntries, ref ExplicitAccessW listOfExplicitEntries,
      IntPtr oldAcl, out IntPtr newAcl);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetAclInformation(IntPtr acl, out AclSizeInfo aclInformation, uint aclInformationLength, int aclInformationClass);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetAce(IntPtr acl, uint aceIndex, out IntPtr ace);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool DeleteAce(IntPtr acl, uint aceIndex);
    [DllImport("advapi32")]
    static extern bool EqualSid(IntPtr sid1, IntPtr sid2);
    [DllImport("advapi32")]
    static extern bool IsValidSid(IntPtr sid);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetSecurityDescriptorControl(IntPtr securityDescriptor, out ushort control, out uint revision);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool InitializeAcl(IntPtr acl, uint aclLength, uint aclRevision);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool AddAce(IntPtr acl, uint aceRevision, uint startingAceIndex, IntPtr aceList, uint aceListLength);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool AddMandatoryAce(IntPtr acl, uint aceRevision, uint aceFlags, uint mandatoryPolicy, IntPtr labelSid);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr securityDescriptor, uint stringSDRevision,
      uint securityInformation, out IntPtr stringSecurityDescriptor, out uint stringSecurityDescriptorLen);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string stringSecurityDescriptor, uint stringSDRevision,
      out IntPtr securityDescriptor, out uint securityDescriptorSize);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetSecurityDescriptorDacl(IntPtr securityDescriptor, out bool daclPresent, out IntPtr dacl, out bool daclDefaulted);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetSecurityDescriptorSacl(IntPtr securityDescriptor, out bool saclPresent, out IntPtr sacl, out bool saclDefaulted);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool LookupAccountSidW(string systemName, IntPtr sid, StringBuilder name, ref uint cchName,
      StringBuilder referencedDomainName, ref uint cchReferencedDomainName, out int peUse);

    static void Check(bool ok) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    sealed class Resources : IDisposable {
      readonly Stack<Action> cleanup = new Stack<Action>();
      public void Own(Action action) { cleanup.Push(action); }
      public IntPtr Buffer(int n) { IntPtr p = Marshal.AllocHGlobal(n); Own(delegate { Marshal.FreeHGlobal(p); }); return p; }
      public IntPtr Sid(SecurityIdentifier s) {
        byte[] raw = new byte[s.BinaryLength]; s.GetBinaryForm(raw, 0);
        IntPtr p = Buffer(raw.Length); Marshal.Copy(raw, 0, p, raw.Length); return p;
      }
      public void Dispose() {
        Exception failure = null;
        while (cleanup.Count > 0) try { cleanup.Pop()(); } catch (Exception e) { failure = e; }
        if (failure != null) throw failure;
      }
    }

    static bool HasExplicitSidAce(IntPtr acl, IntPtr targetSid, byte targetAceType) {
      if (acl == IntPtr.Zero) return false;
      AclSizeInfo info;
      if (!GetAclInformation(acl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to inspect ACL size information: " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      for (uint i = 0; i < info.AceCount; ++i) {
        IntPtr acePtr;
        if (!GetAce(acl, i, out acePtr)) continue;
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if ((header.AceFlags & INHERITED_ACE) != 0) continue;
        if (header.AceType != targetAceType || header.AceSize < 16) continue;
        IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
        if (IsValidSid(aceSid) && EqualSid(aceSid, targetSid)) return true;
      }
      return false;
    }

    static bool HasExplicitSidAceWithRights(IntPtr acl, IntPtr targetSid, byte targetAceType, uint requiredMask, uint requiredInheritance) {
      if (acl == IntPtr.Zero) return false;
      AclSizeInfo info;
      if (!GetAclInformation(acl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to inspect ACL size information: " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      for (uint i = 0; i < info.AceCount; ++i) {
        IntPtr acePtr;
        if (!GetAce(acl, i, out acePtr)) continue;
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if ((header.AceFlags & INHERITED_ACE) != 0) continue;
        if (header.AceType != targetAceType || header.AceSize < 16) continue;
        IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
        if (!IsValidSid(aceSid) || !EqualSid(aceSid, targetSid)) continue;
        uint mask = unchecked((uint)Marshal.ReadInt32(acePtr, 4));
        if ((mask & requiredMask) == requiredMask && (header.AceFlags & requiredInheritance) == requiredInheritance) {
          return true;
        }
      }
      return false;
    }

    static bool HasLeadingFullDeny(IntPtr acl, IntPtr sid, bool dir) {
      if (acl == IntPtr.Zero) return false;
      AclSizeInfo info;
      Check(GetAclInformation(acl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation));
      uint full = (uint)FileSystemRights.FullControl;
      for (uint i = 0; i < info.AceCount; ++i) {
        IntPtr p;
        Check(GetAce(acl, i, out p));
        AceHeader h = (AceHeader)Marshal.PtrToStructure(p, typeof(AceHeader));
        if (h.AceType != ACCESS_DENIED_ACE_TYPE || (h.AceFlags & INHERITED_ACE) != 0 || h.AceSize < 16) {
          return false;
        }
        if (h.AceFlags != (dir ? 3 : 0)) continue;
        uint mask = unchecked((uint)Marshal.ReadInt32(p, 4));
        if ((mask & full) != full) continue;
        IntPtr s = IntPtr.Add(p, 8);
        if (16 + 4 * Marshal.ReadByte(s, 1) == h.AceSize && IsValidSid(s) && EqualSid(s, sid)) {
          return true;
        }
      }
      return false;
    }

    static List<byte[]> SnapshotUnrelatedAces(IntPtr acl, IntPtr targetSid, byte targetAceType, bool explicitOnly) {
      var list = new List<byte[]>();
      if (acl == IntPtr.Zero) return list;
      AclSizeInfo info;
      if (!GetAclInformation(acl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to snapshot ACL entries: " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      for (uint i = 0; i < info.AceCount; ++i) {
        IntPtr acePtr;
        if (!GetAce(acl, i, out acePtr)) continue;
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        bool inherited = (header.AceFlags & INHERITED_ACE) != 0;
        if (explicitOnly && inherited) continue;
        if (!inherited && header.AceType == targetAceType && header.AceSize >= 16) {
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (IsValidSid(aceSid) && EqualSid(aceSid, targetSid)) continue;
        }
        byte[] raw = new byte[header.AceSize];
        Marshal.Copy(acePtr, raw, 0, header.AceSize);
        list.Add(raw);
      }
      return list;
    }

    static bool AceBytesEqual(byte[] a, byte[] b) {
      if (a == null || b == null || a.Length != b.Length) return false;
      for (int i = 0; i < a.Length; ++i) {
        if (a[i] != b[i]) return false;
      }
      return true;
    }

    static bool AllAcesPreserved(List<byte[]> actual, List<byte[]> required) {
      bool[] used = new bool[actual.Count];
      for (int i = 0; i < required.Count; ++i) {
        bool matched = false;
        for (int j = 0; j < actual.Count; ++j) {
          if (!used[j] && AceBytesEqual(actual[j], required[i])) {
            used[j] = true;
            matched = true;
            break;
          }
        }
        if (!matched) return false;
      }
      return true;
    }

    static bool AceMultisetEqual(List<byte[]> a, List<byte[]> b) {
      return a.Count == b.Count && AllAcesPreserved(a, b);
    }

    static void DeleteExplicitSidAces(IntPtr acl, IntPtr targetSid, byte targetAceType) {
      if (acl == IntPtr.Zero) return;
      AclSizeInfo info;
      if (!GetAclInformation(acl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to inspect ACL for removal: " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      for (int i = (int)info.AceCount - 1; i >= 0; --i) {
        IntPtr acePtr;
        if (!GetAce(acl, (uint)i, out acePtr)) continue;
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if ((header.AceFlags & INHERITED_ACE) != 0) continue;
        if (header.AceType != targetAceType || header.AceSize < 16) continue;
        IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
        if (IsValidSid(aceSid) && EqualSid(aceSid, targetSid)) {
          if (!DeleteAce(acl, (uint)i)) {
            int e = Marshal.GetLastWin32Error();
            throw new IOException("Failed to delete invocation-specific sandbox ACE: " + new Win32Exception(e).Message, new Win32Exception(e));
          }
        }
      }
    }

    // Tier 1 (mxc-processcontainer) performs ZERO workspace DACL mutations via
    // Windows's kernel filter driver. Fallback Tiers 2/3 (appcontainer-lpac-job
    // and restricted-token-acl-job) must update NTFS DACLs via Win32
    // SetSecurityInfo, which has no kernel compare-and-swap single-ACE syscall.
    // All UnitFlow launchers serialize per canonical path under a machine-wide
    // Global\ mutex, and ChangeRule pins a single non-reparse kernel handle
    // (CreateFileW with FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
    // and performs optimistic concurrency control (FILE_BASIC_INFO.ChangeTime +
    // live GetSecurityInfo DACL comparison) immediately before SetSecurityInfo
    // plus post-write handle verification. Never cache DirectorySecurity or
    // FileSecurity across operations, and preserve NULL DACLs without creating
    // deny-all ACLs.
    static void ChangeRule(string path, SecurityIdentifier sid, FileSystemRights rights, AccessControlType type, bool add) {
      ChangeRule(path, sid, rights, type, add, null, false);
    }

    static void ChangeRule(string path, SecurityIdentifier sid, FileSystemRights rights, AccessControlType type, bool add, string expectedFileIdentity) {
      ChangeRule(path, sid, rights, type, add, expectedFileIdentity, false);
    }

    static void ChangeRule(string path, SecurityIdentifier sid, FileSystemRights rights, AccessControlType type, bool add, string expectedFileIdentity, bool allowFileTarget) {
      if (String.IsNullOrEmpty(path)) return;
      string normalizedExpectedId = NormalizeFileIdentity(expectedFileIdentity);
      if (add && String.IsNullOrEmpty(normalizedExpectedId)) {
        IntPtr probeHandle = CreateFileW(
          path,
          FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
          IntPtr.Zero);
        if (probeHandle == INVALID_HANDLE_VALUE) {
          int probeErr = Marshal.GetLastWin32Error();
          if (probeErr == 2 || probeErr == 3) return;
          if (probeErr == 5)
            throw new UnauthorizedAccessException("Access denied verifying absent ACL target " + path);
          throw new IOException("Failed to verify absent ACL target " + path + ": " + new Win32Exception(probeErr).Message, new Win32Exception(probeErr));
        }
        CloseHandle(probeHandle);
        throw new IOException("Refusing to apply sandbox ACE without a persisted File-ID on " + path);
      }
      string pathHash;
      if (!String.IsNullOrEmpty(normalizedExpectedId)) {
        pathHash = ComputeStateKeyFromIdentity(normalizedExpectedId, NormalizedExactPath(path));
      } else {
        try {
          pathHash = ComputeWorkspaceStateKey(path);
        } catch (IOException ex) {
          var w32 = ex.InnerException as Win32Exception;
          if (w32 != null && (w32.NativeErrorCode == 2 || w32.NativeErrorCode == 3)) return;
          if (w32 != null && w32.NativeErrorCode == 5)
            throw new UnauthorizedAccessException("Access denied opening pinned handle for DACL update on " + path, ex);
          throw;
        }
      }
      Serialized("Path-" + pathHash, delegate {
        bool fallbackById = false;
        IntPtr handle = CreateFileW(
          path,
          READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
          IntPtr.Zero);
        if (handle == INVALID_HANDLE_VALUE) {
          int openErr = Marshal.GetLastWin32Error();
          if (!add && !String.IsNullOrEmpty(normalizedExpectedId) &&
              (openErr == 2 || openErr == 3 || openErr == 5 || openErr == 15 || openErr == 21 || openErr == 32 || openErr == 123 || openErr == 1920 || openErr == 1921)) {
            fallbackById = true;
          } else {
            if (add && !String.IsNullOrEmpty(normalizedExpectedId) && (openErr == 2 || openErr == 3))
              throw new IOException("Workspace directory missing before DACL update on " + path);
            if (openErr == 2 || openErr == 3) return;
            if (openErr == 5)
              throw new UnauthorizedAccessException("Access denied opening pinned handle for DACL update on " + path);
            throw new IOException("Failed to open pinned handle for DACL update on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          }
        }
        if (!fallbackById) {
          try {
            ByHandleFileInformation handleInfo;
            if (!GetFileInformationByHandle(handle, out handleInfo)) {
              int infoErr = Marshal.GetLastWin32Error();
              throw new IOException("Failed to inspect pinned handle on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
            }
            if ((handleInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
              if (!add && !String.IsNullOrEmpty(normalizedExpectedId)) {
                fallbackById = true;
              } else {
                throw new IOException("Reparse point in sandbox grant");
              }
            } else if (!String.IsNullOrEmpty(normalizedExpectedId) &&
                       !HandleMatchesExpectedFileIdentity(handle, handleInfo, normalizedExpectedId)) {
              if (!add) {
                fallbackById = true;
              } else {
                throw new IOException("Workspace NTFS File-ID mismatch before DACL update on " + path);
              }
            } else {
              ApplyDaclChangeToPinnedHandle(handle, handleInfo, path, sid, rights, type, add);
              return;
            }
          } finally {
            CloseHandle(handle);
          }
        }
        if (fallbackById && !add && !String.IsNullOrEmpty(normalizedExpectedId)) {
          SafeFileHandle pinnedHandle;
          ByIdOpenStatus byIdStatus;
          bool openedById = TryOpenPinnedDirectoryByFileIdentity(path, normalizedExpectedId, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, out pinnedHandle, out byIdStatus);
          if (!openedById && allowFileTarget && byIdStatus == ByIdOpenStatus.UnexpectedTarget) {
            openedById = TryOpenPinnedObjectByFileIdentity(path, normalizedExpectedId, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, false, out pinnedHandle, out byIdStatus);
          }
          if (!openedById) {
            if (byIdStatus == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
              return;
            }
            if (byIdStatus == ByIdOpenStatus.BlockedReparse) {
              throw new IOException("Target directory for File-ID " + normalizedExpectedId + " bears reparse metadata during DACL cleanup on " + path + "; preserving recovery journal");
            }
            if (byIdStatus == ByIdOpenStatus.UnexpectedTarget) {
              throw new IOException("Target object for File-ID " + normalizedExpectedId + " returned unexpected attributes during DACL cleanup on " + path + FormatLastByIdOpenDetail());
            }
            throw new IOException("Target NTFS volume for File-ID " + normalizedExpectedId + " is unavailable during DACL cleanup on " + path + FormatLastByIdOpenDetail());
          }
          using (pinnedHandle) {
            bool addedRef = false;
            try {
              pinnedHandle.DangerousAddRef(ref addedRef);
              IntPtr rawById = pinnedHandle.DangerousGetHandle();
              ByHandleFileInformation byIdInfo;
              if (!GetFileInformationByHandle(rawById, out byIdInfo)) {
                int infoErr = Marshal.GetLastWin32Error();
                throw new IOException("Failed to inspect pinned File-ID handle on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
              }
              ApplyDaclChangeToPinnedHandle(rawById, byIdInfo, path, sid, rights, type, add);
            } finally {
              if (addedRef) pinnedHandle.DangerousRelease();
            }
          }
        }
      });
    }

    static void ApplyDaclChangeToPinnedHandle(IntPtr handle, ByHandleFileInformation handleInfo, string path, SecurityIdentifier sid, FileSystemRights rights, AccessControlType type, bool add) {
      if (add && type == AccessControlType.Allow) {
        rights |= FileSystemRights.Synchronize;
      }
      bool dir = (handleInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
      byte targetAceType = type == AccessControlType.Allow ? ACCESS_ALLOWED_ACE_TYPE : ACCESS_DENIED_ACE_TYPE;
      uint expectedInheritance = dir ? (CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE) : NO_INHERITANCE;
      uint expectedRightsMask = unchecked((uint)rights);
      byte[] sidBytes = new byte[sid.BinaryLength];
      sid.GetBinaryForm(sidBytes, 0);
      IntPtr sidPtr = Marshal.AllocHGlobal(sidBytes.Length);
      try {
        Marshal.Copy(sidBytes, 0, sidPtr, sidBytes.Length);
        uint basicSize = (uint)Marshal.SizeOf(typeof(FileBasicInfoStruct));
        for (int attempt = 0; attempt < 5; ++attempt) {
          FileBasicInfoStruct beforeBasic;
          if (!GetFileInformationByHandleEx(handle, FileBasicInfo, out beforeBasic, basicSize)) {
            int bErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to read FILE_BASIC_INFO on " + path + ": " + new Win32Exception(bErr).Message, new Win32Exception(bErr));
          }
          IntPtr owner, group, oldDacl, sacl, sd;
          uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            out owner, out group, out oldDacl, out sacl, out sd);
          if (err != 0)
            throw new IOException("Failed to read DACL on " + path + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
          bool wasNullDacl = (oldDacl == IntPtr.Zero);
          bool wasProtected = false;
          List<byte[]> beforeAllUnrelated = null;
          List<byte[]> beforeExplicitUnrelated = null;
          bool concurrentConflict = false;
          try {
            if (wasNullDacl) {
              if (!add) return;
              if (type == AccessControlType.Allow) return;
              throw new IOException("Cannot apply sandbox deny ACE without clobbering NULL DACL on " + path);
            }
            ushort control; uint revision;
            uint secInfo = DACL_SECURITY_INFORMATION;
            if (GetSecurityDescriptorControl(sd, out control, out revision) && (control & SE_DACL_PROTECTED) != 0) {
              wasProtected = true;
              secInfo |= PROTECTED_DACL_SECURITY_INFORMATION;
            }
            bool currentlyPresent = HasExplicitSidAce(oldDacl, sidPtr, targetAceType);
            if (!add && !currentlyPresent) return;
            if (add && HasExplicitSidAceWithRights(oldDacl, sidPtr, targetAceType, expectedRightsMask, expectedInheritance) &&
                (type != AccessControlType.Deny || HasLeadingFullDeny(oldDacl, sidPtr, dir))) return;
            beforeAllUnrelated = SnapshotUnrelatedAces(oldDacl, sidPtr, targetAceType, false);
            beforeExplicitUnrelated = SnapshotUnrelatedAces(oldDacl, sidPtr, targetAceType, true);
            IntPtr localFreeAcl = IntPtr.Zero;
            IntPtr hGlobalAcl = IntPtr.Zero;
            try {
              IntPtr writeAcl;
              if (add) {
                var ea = new ExplicitAccessW {
                  grfAccessPermissions = expectedRightsMask,
                  grfAccessMode = type == AccessControlType.Allow ? GRANT_ACCESS : DENY_ACCESS,
                  grfInheritance = expectedInheritance,
                  Trustee = new TrusteeW {
                    pMultipleTrustee = IntPtr.Zero,
                    MultipleTrusteeOperation = 0,
                    TrusteeForm = TRUSTEE_IS_SID,
                    TrusteeType = TRUSTEE_IS_UNKNOWN,
                    ptstrName = sidPtr,
                  },
                };
                uint aclErr = SetEntriesInAclW(1, ref ea, oldDacl, out localFreeAcl);
                if (aclErr != 0)
                  throw new IOException("Failed to update DACL via SetEntriesInAclW on " + path + ": " + new Win32Exception((int)aclErr).Message, new Win32Exception((int)aclErr));
                writeAcl = localFreeAcl;
              } else if (type == AccessControlType.Allow) {
                var ea = new ExplicitAccessW {
                  grfAccessPermissions = 0,
                  grfAccessMode = REVOKE_ACCESS,
                  grfInheritance = NO_INHERITANCE,
                  Trustee = new TrusteeW {
                    pMultipleTrustee = IntPtr.Zero,
                    MultipleTrusteeOperation = 0,
                    TrusteeForm = TRUSTEE_IS_SID,
                    TrusteeType = TRUSTEE_IS_UNKNOWN,
                    ptstrName = sidPtr,
                  },
                };
                uint aclErr = SetEntriesInAclW(1, ref ea, oldDacl, out localFreeAcl);
                if (aclErr != 0)
                  throw new IOException("Failed to revoke sandbox ACE via SetEntriesInAclW on " + path + ": " + new Win32Exception((int)aclErr).Message, new Win32Exception((int)aclErr));
                DeleteExplicitSidAces(localFreeAcl, sidPtr, targetAceType);
                writeAcl = localFreeAcl;
              } else {
                AclSizeInfo info;
                if (!GetAclInformation(oldDacl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
                  int e = Marshal.GetLastWin32Error();
                  throw new IOException("Failed to inspect DACL on " + path + ": " + new Win32Exception(e).Message, new Win32Exception(e));
                }
                int aclBytes = checked((int)(info.AclBytesInUse + info.AclBytesFree));
                hGlobalAcl = Marshal.AllocHGlobal(aclBytes);
                byte[] rawAcl = new byte[aclBytes];
                Marshal.Copy(oldDacl, rawAcl, 0, aclBytes);
                Marshal.Copy(rawAcl, 0, hGlobalAcl, aclBytes);
                DeleteExplicitSidAces(hGlobalAcl, sidPtr, targetAceType);
                writeAcl = hGlobalAcl;
              }
              if (!add && HasExplicitSidAce(writeAcl, sidPtr, targetAceType)) {
                throw new IOException("Failed to remove invocation-specific sandbox ACE on " + path);
              }
              if (!AllAcesPreserved(SnapshotUnrelatedAces(writeAcl, sidPtr, targetAceType, true), beforeExplicitUnrelated)) {
                throw new IOException("DACL transformation dropped unrelated ACE on " + path);
              }
              // Handle-pinned OCC check: re-verify BOTH FILE_BASIC_INFO.ChangeTime
              // AND live GetSecurityInfo(handle) immediately before SetSecurityInfo
              // so any concurrent external administrator ACL change retries cleanly.
              FileBasicInfoStruct preBasic;
              if (!GetFileInformationByHandleEx(handle, FileBasicInfo, out preBasic, basicSize)) {
                int pbErr = Marshal.GetLastWin32Error();
                throw new IOException("Failed to re-read FILE_BASIC_INFO before write on " + path + ": " + new Win32Exception(pbErr).Message, new Win32Exception(pbErr));
              }
              IntPtr preOwner, preGroup, preDacl, preSacl, preSd;
              uint preErr = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                out preOwner, out preGroup, out preDacl, out preSacl, out preSd);
              if (preErr != 0)
                throw new IOException("Failed to re-read DACL before write on " + path + ": " + new Win32Exception((int)preErr).Message, new Win32Exception((int)preErr));
              try {
                ushort preControl; uint preRevision;
                bool preProtected = GetSecurityDescriptorControl(preSd, out preControl, out preRevision) && (preControl & SE_DACL_PROTECTED) != 0;
                if (preBasic.ChangeTime != beforeBasic.ChangeTime ||
                    preDacl == IntPtr.Zero || preProtected != wasProtected ||
                    !AceMultisetEqual(SnapshotUnrelatedAces(preDacl, sidPtr, targetAceType, false), beforeAllUnrelated)) {
                  concurrentConflict = true;
                }
              } finally {
                if (preSd != IntPtr.Zero) LocalFree(preSd);
              }
              if (!concurrentConflict) {
                uint setErr = SetSecurityInfo(handle, SE_FILE_OBJECT, secInfo,
                  IntPtr.Zero, IntPtr.Zero, writeAcl, IntPtr.Zero);
                if (setErr != 0)
                  throw new IOException("Failed to write DACL on " + path + ": " + new Win32Exception((int)setErr).Message, new Win32Exception((int)setErr));
              }
            } finally {
              if (localFreeAcl != IntPtr.Zero) LocalFree(localFreeAcl);
              if (hGlobalAcl != IntPtr.Zero) Marshal.FreeHGlobal(hGlobalAcl);
            }
          } finally {
            if (sd != IntPtr.Zero) LocalFree(sd);
          }
          if (concurrentConflict) continue;
          IntPtr vOwner, vGroup, verifyDacl, vSacl, verifySd;
          uint vErr = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            out vOwner, out vGroup, out verifyDacl, out vSacl, out verifySd);
          if (vErr != 0)
            throw new IOException("Failed to verify DACL on " + path + ": " + new Win32Exception((int)vErr).Message, new Win32Exception((int)vErr));
          try {
            ushort vControl; uint vRevision;
            bool verifyProtected = GetSecurityDescriptorControl(verifySd, out vControl, out vRevision) && (vControl & SE_DACL_PROTECTED) != 0;
            bool nowPresent = HasExplicitSidAce(verifyDacl, sidPtr, targetAceType);
            if (add && type == AccessControlType.Deny && nowPresent) {
              nowPresent = HasLeadingFullDeny(verifyDacl, sidPtr, dir);
            }
            bool unrelatedPreserved = verifyDacl != IntPtr.Zero &&
              verifyProtected == wasProtected &&
              AllAcesPreserved(SnapshotUnrelatedAces(verifyDacl, sidPtr, targetAceType, true), beforeExplicitUnrelated);
            if ((add ? nowPresent : !nowPresent) && unrelatedPreserved) return;
          } finally {
            if (verifySd != IntPtr.Zero) LocalFree(verifySd);
          }
        }
        if (!add) throw new IOException("Failed to remove invocation-specific sandbox ACE while preserving unrelated ACEs on " + path);
        throw new IOException("Failed to apply invocation-specific sandbox ACE while preserving unrelated ACEs on " + path);
      } finally {
        Marshal.FreeHGlobal(sidPtr);
      }
    }

    static string GetMandatoryLabelSddl(string path) {
      return GetMandatoryLabelSddlPinned(path, null);
    }

    // Read BOTH the NTFS File-ID and the Mandatory Integrity Label from the
    // EXACT SAME pinned non-reparse kernel handle (CreateFileW with
    // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT ->
    // GetFileInformationByHandle -> verify non-reparse directory &
    // FormatFileIdentity(info) == expectedFileIdentity -> GetSecurityInfo) so
    // a directory swap between File-ID lookup and label capture can NEVER pair
    // File-ID A with directory B's Mandatory Integrity Label.
    static string GetMandatoryLabelSddlPinned(string path, string expectedFileIdentity) {
      if (String.IsNullOrEmpty(path))
        throw new IOException("Workspace path missing for mandatory label inspection");
      string normalizedExpected = NormalizeFileIdentity(expectedFileIdentity);
      IntPtr handle = CreateFileW(
        path,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        if (openErr == 5)
          throw new UnauthorizedAccessException("Access denied opening pinned workspace handle for mandatory label inspection: " + path);
        throw new IOException("Failed to open pinned workspace handle for mandatory label inspection: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
      }
      try {
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (infoErr == 5)
            throw new UnauthorizedAccessException("Access denied inspecting pinned workspace handle for mandatory label: " + path);
          throw new IOException("Failed to inspect pinned workspace handle for mandatory label: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in sandbox grant");
        if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
          throw new IOException("Workspace directory missing for mandatory label inspection");
        if (!String.IsNullOrEmpty(normalizedExpected)) {
          if (!HandleMatchesExpectedFileIdentity(handle, info, normalizedExpected))
            throw new IOException("Workspace NTFS File-ID mismatch during mandatory label inspection on " + path);
        }
        IntPtr owner, group, dacl, sacl, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
          out owner, out group, out dacl, out sacl, out sd);
        if (err != 0)
          throw new IOException("Failed to read workspace mandatory label: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        try {
          if (sacl == IntPtr.Zero) return "";
          IntPtr strPtr; uint strLen;
          Check(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, LABEL_SECURITY_INFORMATION, out strPtr, out strLen));
          try {
            if (strPtr == IntPtr.Zero) return "";
            string sddl = Marshal.PtrToStringUni(strPtr);
            return sddl != null ? sddl : "";
          } finally {
            if (strPtr != IntPtr.Zero) LocalFree(strPtr);
          }
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      } finally {
        CloseHandle(handle);
      }
    }

    // A Low Integrity (S-1-16-4096) restricted token cannot write to a Medium
    // integrity NTFS workspace under Windows MIC even when the DACL grants
    // Modify. Apply a Low Integrity SYSTEM_MANDATORY_LABEL_ACE only to the
    // writable workspace (leaving outside/denied paths at Medium integrity) and
    // restore the original label on release or crash recovery. Require a
    // verified non-empty expectedFileIdentity matching the exact pinned
    // non-reparse handle BEFORE lowering integrity so directory swaps can NEVER
    // lower integrity on a different directory than the journaled File-ID.
    static void SetLowIntegrityLabel(string path, string expectedFileIdentity) {
      if (String.IsNullOrEmpty(expectedFileIdentity))
        throw new IOException("Refusing to apply Low Integrity mandatory label without a verified NTFS File-ID on " + path);
      string pathHash = ComputeStateKeyFromIdentity(expectedFileIdentity, NormalizedExactPath(path));
      Serialized("Path-" + pathHash, delegate {
        IntPtr handle = CreateFileW(
          path,
          READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
          IntPtr.Zero);
        if (handle == INVALID_HANDLE_VALUE) {
          int openErr = Marshal.GetLastWin32Error();
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied opening pinned workspace handle for Low Integrity mandatory label: " + path);
          throw new IOException("Failed to open pinned workspace handle for Low Integrity mandatory label: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        try {
          ByHandleFileInformation info;
          if (!GetFileInformationByHandle(handle, out info)) {
            int infoErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to inspect pinned workspace handle for Low Integrity mandatory label: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
          }
          if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            throw new IOException("Reparse point in sandbox grant");
          if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
            throw new IOException("Workspace directory missing for Low Integrity mandatory label");
          if (!HandleMatchesExpectedFileIdentity(handle, info, expectedFileIdentity))
            throw new IOException("Workspace NTFS File-ID mismatch before applying Low Integrity mandatory label on " + path);
          var low = new SecurityIdentifier("S-1-16-4096");
          byte[] sidBytes = new byte[low.BinaryLength];
          low.GetBinaryForm(sidBytes, 0);
          int aclSize = ((16 + sidBytes.Length + 3) & ~3);
          IntPtr sidPtr = Marshal.AllocHGlobal(sidBytes.Length);
          IntPtr aclPtr = Marshal.AllocHGlobal(aclSize);
          try {
            Marshal.Copy(sidBytes, 0, sidPtr, sidBytes.Length);
            if (!InitializeAcl(aclPtr, (uint)aclSize, ACL_REVISION)) {
              int e = Marshal.GetLastWin32Error();
              throw new IOException("Failed to initialize Low Integrity mandatory label ACL: " + new Win32Exception(e).Message, new Win32Exception(e));
            }
            if (!AddMandatoryAce(aclPtr, ACL_REVISION, CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, sidPtr)) {
              int e = Marshal.GetLastWin32Error();
              throw new IOException("Failed to build Low Integrity SYSTEM_MANDATORY_LABEL_ACE: " + new Win32Exception(e).Message, new Win32Exception(e));
            }
            uint err = SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
              IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, aclPtr);
            if (err != 0)
              throw new IOException("Failed to apply Low Integrity mandatory label (S-1-16-4096) to workspace: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
          } finally {
            Marshal.FreeHGlobal(aclPtr);
            Marshal.FreeHGlobal(sidPtr);
          }
        } finally {
          CloseHandle(handle);
        }
      });
    }

    static bool IsValidMandatoryLabelSddl(string sddl) {
      if (String.IsNullOrEmpty(sddl) || sddl == "S:") return true;
      if (!sddl.StartsWith("S:", StringComparison.Ordinal)) return false;
      int idx = 2;
      while (idx < sddl.Length && sddl[idx] != '(') {
        char c = sddl[idx];
        if (c != 'P' && c != 'A' && c != 'I' && c != 'R') return false;
        idx++;
      }
      if (idx >= sddl.Length) return true;
      while (idx < sddl.Length) {
        if (sddl[idx] != '(') return false;
        int end = sddl.IndexOf(')', idx + 1);
        if (end < 0) return false;
        string ace = sddl.Substring(idx + 1, end - idx - 1);
        if (!ace.StartsWith("ML;", StringComparison.Ordinal)) return false;
        idx = end + 1;
      }
      return true;
    }

    static void RestoreMandatoryLabelOnHandle(SafeFileHandle handle, string originalSddl, string expectedFileIdentity) {
      if (handle == null || handle.IsInvalid)
        throw new IOException("Pinned workspace handle is unavailable for mandatory label restoration");
      if (!IsValidMandatoryLabelSddl(originalSddl))
        throw new IOException("Refusing to apply non-mandatory-label SDDL during workspace label restoration");
      string normalizedExpected = NormalizeFileIdentity(expectedFileIdentity);
      bool addedRef = false;
      try {
        handle.DangerousAddRef(ref addedRef);
        IntPtr rawHandle = handle.DangerousGetHandle();
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(rawHandle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (infoErr == 5)
            throw new UnauthorizedAccessException("Access denied inspecting pinned workspace handle for mandatory label restoration");
          throw new IOException("Failed to inspect pinned workspace handle for mandatory label restoration: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Target directory bears reparse metadata during mandatory label restoration; preserving recovery state");
        if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
          throw new IOException("Target handle is not a directory during mandatory label restoration");
        if (!String.IsNullOrEmpty(normalizedExpected) &&
            !HandleMatchesExpectedFileIdentity(rawHandle, info, normalizedExpected)) {
          throw new IOException("Workspace File-ID mismatch on pinned handle during mandatory label restoration");
        }
        ApplyMandatoryLabelToPinnedHandle(rawHandle, originalSddl);
      } finally {
        if (addedRef) handle.DangerousRelease();
      }
    }

    static void RestoreMandatoryLabelByFileIdentity(string referencePath, string originalSddl, string expectedFileIdentity) {
      if (!IsValidMandatoryLabelSddl(originalSddl))
        throw new IOException("Refusing to apply non-mandatory-label SDDL during workspace label restoration");
      string normalizedExpected = NormalizeFileIdentity(expectedFileIdentity);
      if (String.IsNullOrEmpty(normalizedExpected)) return;
      SafeFileHandle byIdHandle;
      ByIdOpenStatus byIdStatus;
      if (!TryOpenPinnedDirectoryByFileIdentity(referencePath, normalizedExpected, READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES, out byIdHandle, out byIdStatus)) {
        if (byIdStatus == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
          return;
        }
        if (byIdStatus == ByIdOpenStatus.BlockedReparse) {
          throw new IOException("Target directory for File-ID " + normalizedExpected + " bears reparse metadata during mandatory label restoration; preserving recovery state");
        }
        if (byIdStatus == ByIdOpenStatus.VolumeUnavailable) {
          throw new IOException("Target NTFS volume for File-ID " + normalizedExpected + " is unavailable during mandatory label restoration" + FormatLastByIdOpenDetail());
        }
        throw new IOException("Target directory for File-ID " + normalizedExpected + " returned unexpected attributes during mandatory label restoration");
      }
      using (byIdHandle) {
        RestoreMandatoryLabelOnHandle(byIdHandle, originalSddl, normalizedExpected);
      }
    }

    static void RestoreMandatoryLabel(string path, string originalSddl) {
      RestoreMandatoryLabel(path, originalSddl, null);
    }

    static void RestoreMandatoryLabel(string path, string originalSddl, string expectedFileIdentity) {
      string normalizedExpected = NormalizeFileIdentity(expectedFileIdentity);
      if (String.IsNullOrEmpty(path) && String.IsNullOrEmpty(normalizedExpected)) return;
      if (!IsValidMandatoryLabelSddl(originalSddl))
        throw new IOException("Refusing to apply non-mandatory-label SDDL during workspace label restoration");
      bool fallbackById = String.IsNullOrEmpty(path);
      if (!fallbackById) {
        IntPtr handle = CreateFileW(
          path,
          READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
          IntPtr.Zero);
        if (handle == INVALID_HANDLE_VALUE) {
          int openErr = Marshal.GetLastWin32Error();
          if (!String.IsNullOrEmpty(normalizedExpected)) {
            fallbackById = true;
          } else if (openErr == 2 || openErr == 3 || openErr == 123) {
            return;
          } else if (openErr == 5) {
            throw new UnauthorizedAccessException("Access denied opening workspace handle for mandatory label restoration: " + path);
          } else {
            throw new IOException("Failed to open pinned workspace handle for mandatory label restoration: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          }
        } else {
          try {
            ByHandleFileInformation info;
            if (!GetFileInformationByHandle(handle, out info)) {
              int infoErr = Marshal.GetLastWin32Error();
              if (!String.IsNullOrEmpty(normalizedExpected)) {
                fallbackById = true;
              } else {
                if (infoErr == 5)
                  throw new UnauthorizedAccessException("Access denied inspecting workspace handle for mandatory label restoration: " + path);
                throw new IOException("Failed to inspect pinned workspace handle for mandatory label restoration: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
              }
            } else if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
              if (String.IsNullOrEmpty(normalizedExpected))
                throw new IOException("Reparse point in sandbox grant");
              fallbackById = true;
            } else if (!String.IsNullOrEmpty(normalizedExpected)) {
              if (!HandleMatchesExpectedFileIdentity(handle, info, normalizedExpected)) {
                fallbackById = true;
              } else {
                ApplyMandatoryLabelToPinnedHandle(handle, originalSddl);
                return;
              }
            } else {
              ApplyMandatoryLabelToPinnedHandle(handle, originalSddl);
              return;
            }
          } finally {
            CloseHandle(handle);
          }
        }
      }
      if (fallbackById && !String.IsNullOrEmpty(normalizedExpected)) {
        RestoreMandatoryLabelByFileIdentity(path, originalSddl, normalizedExpected);
      }
    }

    static string ReadMandatoryLabelSddlFromPinnedHandle(IntPtr handle) {
      IntPtr owner, group, dacl, sacl, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
        out owner, out group, out dacl, out sacl, out sd);
      if (err != 0) {
        if (err == 5u)
          throw new UnauthorizedAccessException("Access denied reading workspace mandatory label");
        throw new IOException("Failed to read workspace mandatory label: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        if (sacl == IntPtr.Zero) return "";
        IntPtr strPtr; uint strLen;
        Check(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, LABEL_SECURITY_INFORMATION, out strPtr, out strLen));
        try {
          if (strPtr == IntPtr.Zero) return "";
          string sddl = Marshal.PtrToStringUni(strPtr);
          return sddl != null ? sddl : "";
        } finally {
          if (strPtr != IntPtr.Zero) LocalFree(strPtr);
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    // Return true ONLY when sddl represents the exact Low Integrity mandatory
    // label applied by SetLowIntegrityLabel (S:[flags](ML;OICI;NW;;;LW),
    // strictly requiring BOTH OI and CI flags — OICI or CIOI ONLY, rejecting
    // empty flags, OI-only, CI-only, NP, IO, and ID-only ACEs — along with
    // NW/0x1 rights and LW/S-1-16-4096 trustee, while skipping inherited ID
    // ACEs). Returns false for empty/Medium/High/System/Untrusted labels,
    // non-inheritable Low (e.g. S:(ML;;NW;;;LW)), modified rights (e.g. NR/NX),
    // or unexpected ACEs so restoration preserves original Low inheritance flags
    // and NEVER overwrites an intervening administrator label change.
    static bool IsLauncherAppliedLowIntegrityLabelSddl(string sddl) {
      if (String.IsNullOrEmpty(sddl) || !sddl.StartsWith("S:", StringComparison.OrdinalIgnoreCase)) {
        return false;
      }
      int idx = 2;
      while (idx < sddl.Length && sddl[idx] != '(') {
        char c = Char.ToUpperInvariant(sddl[idx]);
        if (c != 'P' && c != 'A' && c != 'I' && c != 'R') return false;
        idx++;
      }
      if (idx >= sddl.Length) return false;
      int explicitMatches = 0;
      while (idx < sddl.Length) {
        if (sddl[idx] != '(') return false;
        int end = sddl.IndexOf(')', idx + 1);
        if (end < 0) return false;
        string ace = sddl.Substring(idx + 1, end - idx - 1);
        string[] parts = ace.Split(';');
        if (parts.Length != 6) return false;
        if (!String.Equals(parts[0], "ML", StringComparison.OrdinalIgnoreCase)) return false;
        string flags = parts[1] != null ? parts[1].ToUpperInvariant() : "";
        string rights = parts[2] != null ? parts[2].ToUpperInvariant() : "";
        string objGuid = parts[3] != null ? parts[3] : "";
        string inheritGuid = parts[4] != null ? parts[4] : "";
        string trustee = parts[5] != null ? parts[5].ToUpperInvariant() : "";
        if (flags.IndexOf("ID", StringComparison.Ordinal) >= 0) {
          idx = end + 1;
          continue;
        }
        bool flagsOk = flags == "OICI" || flags == "CIOI";
        bool rightsOk = rights == "NW" || rights == "0X1";
        bool trusteeOk = trustee == "LW" || trustee == "S-1-16-4096";
        if (!flagsOk || !rightsOk || objGuid.Length != 0 || inheritGuid.Length != 0 || !trusteeOk) {
          return false;
        }
        explicitMatches++;
        idx = end + 1;
      }
      return explicitMatches == 1;
    }

    static void ApplyMandatoryLabelToPinnedHandle(IntPtr handle, string originalSddl) {
      // Pinned-handle live-label idempotency check:
      // Read the workspace directory's CURRENT live Mandatory Integrity Label
      // directly from the EXACT SAME pinned handle BEFORE calling SetSecurityInfo.
      // Only restore originalSddl when:
      //   1. originalSddl itself is NOT already the exact launcher-applied Low
      //      Integrity label (explicit OICI/CIOI NW LW), AND
      //   2. the directory's current live label IS STILL the exact Low Integrity
      //      label (explicit OICI/CIOI NW LW) applied by SetLowIntegrityLabel.
      // Thus an originally non-inheritable S:(ML;;NW;;;LW) workspace IS restored
      // back to S:(ML;;NW;;;LW) after provisioning applied S:(ML;OICI;NW;;;LW),
      // while if the live label was already restored before a crash / failed
      // delete or changed by an administrator (e.g. Medium -> High, or OICI Low
      // -> non-inheritable S:(ML;;NW;;;LW)), DO NOT OVERWRITE IT — return
      // cleanly so shared state and the .acl journal can be deleted!
      if (IsLauncherAppliedLowIntegrityLabelSddl(originalSddl)) {
        return;
      }
      string liveLabelSddl = ReadMandatoryLabelSddlFromPinnedHandle(handle);
      if (!IsLauncherAppliedLowIntegrityLabelSddl(liveLabelSddl)) {
        return;
      }
      if (String.IsNullOrEmpty(originalSddl) || originalSddl == "S:") {
        uint err = SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
          IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (err != 0)
          throw new IOException("Failed to clear temporary Low Integrity mandatory label on workspace: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        return;
      }
      IntPtr sd; uint sdSize;
      Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(originalSddl, SDDL_REVISION_1, out sd, out sdSize));
      try {
        bool present, defaulted; IntPtr sacl;
        Check(GetSecurityDescriptorSacl(sd, out present, out sacl, out defaulted));
        uint err = SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
          IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, present ? sacl : IntPtr.Zero);
        if (err != 0)
          throw new IOException("Failed to restore workspace mandatory label: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static readonly string VolumeGuidPathPrefix = @"\\?\Volume" + (char)0x7b;

    static string NormalizedExactPath(string path) {
      if (String.IsNullOrEmpty(path)) return "";
      if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) {
        int minLen;
        if (path.StartsWith(VolumeGuidPathPrefix, StringComparison.OrdinalIgnoreCase)) {
          int braceEnd = path.IndexOf((char)0x7d);
          minLen = braceEnd >= 0 ? braceEnd + 2 : path.Length;
        } else {
          minLen = path.Length >= 7 && path[5] == ':' ? 7 : path.Length;
        }
        return path.Length > minLen ? path.TrimEnd('\\', '/') : path;
      }
      string full = Path.GetFullPath(path);
      string root = Path.GetPathRoot(full);
      if (!String.IsNullOrEmpty(root) && full.Length > root.Length) {
        full = full.TrimEnd('\\', '/');
      }
      return full;
    }

    static string StripWin32DevicePrefix(string finalPath) {
      if (String.IsNullOrEmpty(finalPath)) return finalPath;
      if (finalPath.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) {
        return @"\\" + finalPath.Substring(8);
      }
      if (finalPath.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase) &&
          finalPath.Length >= 6 && finalPath[5] == ':') {
        return finalPath.Substring(4);
      }
      return finalPath;
    }

    static string GetExactPathFromHandle(IntPtr handle, string fallbackPath) {
      var sb = new StringBuilder(512);
      uint len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, FILE_NAME_NORMALIZED);
      if (len >= (uint)sb.Capacity) {
        sb = new StringBuilder((int)len + 1);
        len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, FILE_NAME_NORMALIZED);
      }
      if (len == 0) {
        sb = new StringBuilder(512);
        len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, FILE_NAME_NORMALIZED | VOLUME_NAME_GUID);
        if (len >= (uint)sb.Capacity) {
          sb = new StringBuilder((int)len + 1);
          len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, FILE_NAME_NORMALIZED | VOLUME_NAME_GUID);
        }
      }
      if (len > 0 && len < (uint)sb.Capacity) {
        string stripped = StripWin32DevicePrefix(sb.ToString());
        if (!String.IsNullOrEmpty(stripped)) {
          return NormalizedExactPath(stripped);
        }
      }
      return !String.IsNullOrEmpty(fallbackPath) ? NormalizedExactPath(fallbackPath) : "";
    }

    static string NormalizeFileIdentity(string fileIdentity) {
      if (String.IsNullOrEmpty(fileIdentity)) return "";
      if (fileIdentity.StartsWith("FID128:", StringComparison.Ordinal)) {
        return "FID128:" + fileIdentity.Substring(7).ToLowerInvariant();
      }
      if (fileIdentity.StartsWith("FID:", StringComparison.Ordinal)) {
        return fileIdentity.Substring(4);
      }
      return fileIdentity;
    }

    static bool IsFileIdentity128(string fileIdentity) {
      return !String.IsNullOrEmpty(fileIdentity) && fileIdentity.StartsWith("FID128:", StringComparison.Ordinal);
    }

    static string ComputeFileIdentityStateHash(string fileIdentity) {
      string normalized = NormalizeFileIdentity(fileIdentity);
      if (String.IsNullOrEmpty(normalized)) return "";
      if (normalized.StartsWith("FID128:", StringComparison.Ordinal)) {
        return Sha256Hex(normalized);
      }
      return Sha256Hex("FID:" + normalized);
    }

    static string FormatFileIdentity(ByHandleFileInformation info) {
      return info.VolumeSerialNumber.ToString(CultureInfo.InvariantCulture) + ":" +
        info.FileIndexHigh.ToString(CultureInfo.InvariantCulture) + ":" +
        info.FileIndexLow.ToString(CultureInfo.InvariantCulture);
    }

    static bool HasValidFileIdentity(ByHandleFileInformation info) {
      return info.FileIndexHigh != 0u || info.FileIndexLow != 0u;
    }

    static bool HasValidFileId128(FileIdInfoStruct info) {
      return info.FileIdLow != 0UL || info.FileIdHigh != 0UL;
    }

    static string FormatFileIdentity128(FileIdInfoStruct info) {
      byte[] loBytes = BitConverter.GetBytes(info.FileIdLow);
      byte[] hiBytes = BitConverter.GetBytes(info.FileIdHigh);
      var sb = new StringBuilder(7 + 16 + 1 + 32);
      sb.Append("FID128:");
      sb.Append(info.VolumeSerialNumber.ToString("x16", CultureInfo.InvariantCulture));
      sb.Append(':');
      for (int i = 0; i < loBytes.Length; ++i) sb.Append(loBytes[i].ToString("x2", CultureInfo.InvariantCulture));
      for (int i = 0; i < hiBytes.Length; ++i) sb.Append(hiBytes[i].ToString("x2", CultureInfo.InvariantCulture));
      return sb.ToString();
    }

    static bool TryGetVolumeFileSystemName(IntPtr handle, out string fsName) {
      fsName = "";
      if (handle == IntPtr.Zero || handle == INVALID_HANDLE_VALUE) return false;
      uint serial, maxCompLen, fsFlags;
      var fsNameBuf = new StringBuilder(64);
      if (!GetVolumeInformationByHandleW(handle, null, 0, out serial, out maxCompLen, out fsFlags, fsNameBuf, (uint)fsNameBuf.Capacity)) {
        return false;
      }
      fsName = fsNameBuf.ToString();
      return !String.IsNullOrEmpty(fsName);
    }

    // Query the volume filesystem type strictly fail-closed on a pinned handle.
    // NEVER treat a failed GetVolumeInformationByHandleW call as non-NTFS (which
    // would silently disable NTFS legacy 64-bit File-ID coordination and risk
    // recording an already-lowered Low integrity label as OriginalLabelSddl).
    static string GetVolumeFileSystemNameStrict(IntPtr handle, string label) {
      if (handle == IntPtr.Zero || handle == INVALID_HANDLE_VALUE) {
        throw new IOException("Invalid handle while querying volume filesystem type on " + label);
      }
      uint serial, maxCompLen, fsFlags;
      var fsNameBuf = new StringBuilder(64);
      if (!GetVolumeInformationByHandleW(handle, null, 0, out serial, out maxCompLen, out fsFlags, fsNameBuf, (uint)fsNameBuf.Capacity)) {
        int fsErr = Marshal.GetLastWin32Error();
        if (fsErr == 5) {
          throw new UnauthorizedAccessException("Access denied querying volume filesystem type on " + label);
        }
        throw new IOException("Failed to determine volume filesystem type on " + label + ": " + new Win32Exception(fsErr).Message, new Win32Exception(fsErr));
      }
      string fsName = fsNameBuf.ToString();
      if (String.IsNullOrEmpty(fsName)) {
        throw new IOException("Volume returned an empty filesystem name on " + label);
      }
      return fsName;
    }

    // Capture the canonical per-filesystem verified handle File-ID:
    //   - Confirmed "NTFS": canonical 64-bit NTFS File Reference Number
    //     (VolumeSerial32:High:Low from BY_HANDLE_FILE_INFORMATION), matching
    //     pre-upgrade binaries on ONE single shared state key (zero rolling-
    //     upgrade split in BOTH old->new and new->old acquisition orders!).
    //     Fails closed on an invalid zero File-ID.
    //   - Confirmed "ReFS": STRICTLY requires 128-bit FILE_ID_INFO
    //     (FID128:<vol64>:<id128>) via GetFileInformationByHandleEx(FileIdInfo = 18);
    //     NEVER falls back to 64-bit BY_HANDLE_FILE_INFORMATION on ReFS!
    //   - Indeterminate filesystem: fails closed via GetVolumeFileSystemNameStrict
    //     whenever GetVolumeInformationByHandleW fails or returns empty.
    static string CaptureHandleFileIdentity(IntPtr handle, ByHandleFileInformation basicInfo, string label) {
      string fsName = GetVolumeFileSystemNameStrict(handle, label);
      return CaptureHandleFileIdentity(handle, basicInfo, label, fsName);
    }

    static string CaptureHandleFileIdentity(IntPtr handle, ByHandleFileInformation basicInfo, string label, string fsName) {
      if (String.IsNullOrEmpty(fsName)) {
        fsName = GetVolumeFileSystemNameStrict(handle, label);
      }
      bool isNtfs = String.Equals(fsName, "NTFS", StringComparison.OrdinalIgnoreCase);
      if (isNtfs) {
        if (!HasValidFileIdentity(basicInfo)) {
          throw new IOException("Confirmed NTFS volume returned an invalid zero 64-bit File-ID on " + label);
        }
        return FormatFileIdentity(basicInfo);
      }
      bool isReFS = String.Equals(fsName, "ReFS", StringComparison.OrdinalIgnoreCase);
      FileIdInfoStruct fid128;
      if (GetFileInformationByHandleEx(handle, FileIdInfo, out fid128, (uint)Marshal.SizeOf(typeof(FileIdInfoStruct)))) {
        if (HasValidFileId128(fid128)) {
          return FormatFileIdentity128(fid128);
        }
        if (isReFS) {
          throw new IOException("ReFS volume returned an invalid zero 128-bit FILE_ID_INFO on " + label + "; refusing 64-bit fallback");
        }
        return "";
      }
      int fidErr = Marshal.GetLastWin32Error();
      if (isReFS) {
        if (fidErr == 5) {
          throw new UnauthorizedAccessException("Access denied reading 128-bit FILE_ID_INFO on ReFS path " + label);
        }
        throw new IOException("ReFS volume requires 128-bit FILE_ID_INFO on " + label + " (refusing 64-bit fallback): " + new Win32Exception(fidErr).Message, new Win32Exception(fidErr));
      }
      if (fidErr == 5) {
        throw new UnauthorizedAccessException("Access denied reading 128-bit FILE_ID_INFO on " + label);
      }
      return "";
    }

    // Verify a pinned handle against expectedFileIdentity:
    //   - 128-bit FID128:<16hex>:<32hex> is verified via GetFileInformationByHandleEx(FileIdInfo = 18)
    //     on ReFS (canonical primary) and on NTFS (transitional intermediate builds).
    //   - 64-bit NTFS identities are accepted ONLY on volumes confirmed as "NTFS" via
    //     GetVolumeInformationByHandleW (strictly rejected on ReFS!).
    static bool HandleMatchesExpectedFileIdentity(IntPtr handle, ByHandleFileInformation basicInfo, string expectedFileIdentity) {
      string normalizedExpected = NormalizeFileIdentity(expectedFileIdentity);
      if (String.IsNullOrEmpty(normalizedExpected)) return false;
      if (IsFileIdentity128(normalizedExpected)) {
        FileIdInfoStruct fid128;
        if (!GetFileInformationByHandleEx(handle, FileIdInfo, out fid128, (uint)Marshal.SizeOf(typeof(FileIdInfoStruct)))) {
          return false;
        }
        return HasValidFileId128(fid128) &&
          String.Equals(FormatFileIdentity128(fid128), normalizedExpected, StringComparison.Ordinal);
      }
      string fsName;
      if (!TryGetVolumeFileSystemName(handle, out fsName) ||
          !String.Equals(fsName, "NTFS", StringComparison.OrdinalIgnoreCase)) {
        return false;
      }
      return HasValidFileIdentity(basicInfo) &&
        String.Equals(FormatFileIdentity(basicInfo), normalizedExpected, StringComparison.Ordinal);
    }

    // Capture the optional 128-bit FILE_ID_INFO STRICTLY on volumes confirmed
    // as "NTFS" via GetVolumeInformationByHandleW so rolling upgrades can read,
    // merge, and retire any stray intermediate FID128: state file left over from
    // prior builds into the single canonical 64-bit NTFS state record. Fails
    // closed with IOException/UnauthorizedAccessException if
    // GetVolumeInformationByHandleW fails (indeterminate filesystem type).
    // Returns "" on confirmed ReFS/non-NTFS (ReFS ALREADY uses 128-bit
    // FILE_ID_INFO as its sole primary identity and NEVER derives a 64-bit ID!)
    // or when an older NTFS host does not support FileIdInfo (Win32 1/50/87).
    static string CaptureTransitionalNtfsFileIdentity128(IntPtr handle, string label) {
      string fsName = GetVolumeFileSystemNameStrict(handle, label);
      return CaptureTransitionalNtfsFileIdentity128(handle, label, fsName);
    }

    static string CaptureTransitionalNtfsFileIdentity128(IntPtr handle, string label, string fsName) {
      if (String.IsNullOrEmpty(fsName)) {
        fsName = GetVolumeFileSystemNameStrict(handle, label);
      }
      if (!String.Equals(fsName, "NTFS", StringComparison.OrdinalIgnoreCase)) {
        return "";
      }
      FileIdInfoStruct fid128;
      if (GetFileInformationByHandleEx(handle, FileIdInfo, out fid128, (uint)Marshal.SizeOf(typeof(FileIdInfoStruct)))) {
        return HasValidFileId128(fid128) ? FormatFileIdentity128(fid128) : "";
      }
      int fidErr = Marshal.GetLastWin32Error();
      if (fidErr == 5) {
        throw new UnauthorizedAccessException("Access denied reading transitional 128-bit FILE_ID_INFO on NTFS path " + label);
      }
      if (fidErr == 1 || fidErr == 50 || fidErr == 87) {
        return "";
      }
      throw new IOException("Failed to read transitional 128-bit FILE_ID_INFO on NTFS path " + label + ": " + new Win32Exception(fidErr).Message, new Win32Exception(fidErr));
    }

    // Match a persisted File-ID against either the canonical primary verified
    // File-ID (64-bit on confirmed NTFS, 128-bit on confirmed ReFS) OR the
    // transitional 128-bit NTFS File-ID captured from the EXACT SAME pinned
    // confirmed-NTFS handle (always empty on ReFS — NEVER matches 64-bit on ReFS!).
    static bool FileIdentityMatchesPrimaryOrTransitional128(string candidateFileIdentity, string primaryFileIdentity, string transitionalNtfsFileIdentity128) {
      string normalizedCandidate = NormalizeFileIdentity(candidateFileIdentity);
      if (String.IsNullOrEmpty(normalizedCandidate)) return false;
      string normalizedPrimary = NormalizeFileIdentity(primaryFileIdentity);
      if (!String.IsNullOrEmpty(normalizedPrimary) &&
          String.Equals(normalizedCandidate, normalizedPrimary, StringComparison.Ordinal)) {
        return true;
      }
      string normalizedTransitional128 = NormalizeFileIdentity(transitionalNtfsFileIdentity128);
      if (!String.IsNullOrEmpty(normalizedTransitional128) &&
          IsFileIdentity128(normalizedTransitional128) &&
          !IsFileIdentity128(normalizedPrimary) &&
          String.Equals(normalizedCandidate, normalizedTransitional128, StringComparison.Ordinal)) {
        return true;
      }
      return false;
    }

    static bool TryCaptureIdentitiesFromPinnedHandle(SafeFileHandle safeHandle, string label, out string primaryFileIdentity, out string transitionalNtfsFileIdentity128) {
      primaryFileIdentity = "";
      transitionalNtfsFileIdentity128 = "";
      if (safeHandle == null || safeHandle.IsInvalid) return false;
      bool addedRef = false;
      try {
        safeHandle.DangerousAddRef(ref addedRef);
        IntPtr rawHandle = safeHandle.DangerousGetHandle();
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(rawHandle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (infoErr == 5) {
            throw new UnauthorizedAccessException("Access denied inspecting pinned handle file identity on " + label);
          }
          throw new IOException("Failed to inspect pinned handle file identity on " + label + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
        string fsName = GetVolumeFileSystemNameStrict(rawHandle, label);
        primaryFileIdentity = CaptureHandleFileIdentity(rawHandle, info, label, fsName);
        transitionalNtfsFileIdentity128 = CaptureTransitionalNtfsFileIdentity128(rawHandle, label, fsName);
        if (String.Equals(transitionalNtfsFileIdentity128, primaryFileIdentity, StringComparison.Ordinal)) {
          transitionalNtfsFileIdentity128 = "";
        }
        return !String.IsNullOrEmpty(primaryFileIdentity);
      } finally {
        if (addedRef) safeHandle.DangerousRelease();
      }
    }

    // Capture a verified File-ID for an extra-read or denied ACL target (directory
    // or regular file). Returns "" ONLY when Win32 reports genuine absence (2/3);
    // fails closed on reparse points, access denial (5), ReFS 128-bit errors, or
    // any existing target whose verified File-ID capture returns null/empty.
    static string TryCaptureAclTargetFileIdentity(string path) {
      if (String.IsNullOrEmpty(path)) return "";
      IntPtr handle = CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        if (openErr == 2 || openErr == 3) return "";
        if (openErr == 5) {
          throw new UnauthorizedAccessException("Access denied capturing File-ID for ACL target " + path);
        }
        throw new IOException("Failed to open ACL target for File-ID capture on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
      }
      try {
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (infoErr == 5) {
            throw new UnauthorizedAccessException("Access denied inspecting ACL target attributes on " + path);
          }
          throw new IOException("Failed to inspect ACL target attributes on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
          throw new IOException("Reparse point in sandbox grant");
        }
        string capturedId = CaptureHandleFileIdentity(handle, info, path);
        if (String.IsNullOrEmpty(capturedId)) {
          throw new IOException("Refusing to proceed without a verified File-ID for existing ACL target " + path);
        }
        return capturedId;
      } finally {
        CloseHandle(handle);
      }
    }

    // Derive the canonical per-filesystem NTFS/ReFS File Identity via a pinned
    // non-reparse handle (64-bit NTFS File Reference Number on confirmed "NTFS"
    // so pre-upgrade and upgraded binaries ALWAYS share ONE single state key in
    // BOTH acquisition orders; 128-bit FILE_ID_INFO strictly required on
    // confirmed "ReFS") so distinct case-sensitive directories ("Jobs" vs "jobs")
    // receive independent state files and mutexes while case-insensitive spellings
    // of the same directory ("C:\Data\Work" vs "c:\data\work") share ONE holder
    // record. On confirmed NTFS volumes ONLY, also captures any optional 128-bit
    // FILE_ID_INFO from the EXACT SAME pinned handle solely to read, merge, and
    // retire stray intermediate FID128: state files (always "" on ReFS!).
    static void ResolveWorkspaceIdentity(string workspacePath, out string fileIdentity, out string exactPath) {
      string unusedTransitional128;
      ResolveWorkspaceIdentity(workspacePath, out fileIdentity, out exactPath, out unusedTransitional128);
    }

    static void ResolveWorkspaceIdentity(string workspacePath, out string fileIdentity, out string exactPath, out string transitionalFileIdentity128) {
      transitionalFileIdentity128 = "";
      if (String.IsNullOrEmpty(workspacePath))
        throw new IOException("Workspace path is empty");
      IntPtr handle = CreateFileW(
        workspacePath,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        throw new IOException("Failed to open workspace handle for file identity inspection on " + workspacePath + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
      }
      try {
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to inspect workspace file identity on " + workspacePath + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in sandbox grant");
        exactPath = GetExactPathFromHandle(handle, workspacePath);
        string fsName = GetVolumeFileSystemNameStrict(handle, workspacePath);
        fileIdentity = CaptureHandleFileIdentity(handle, info, workspacePath, fsName);
        transitionalFileIdentity128 = CaptureTransitionalNtfsFileIdentity128(handle, workspacePath, fsName);
        if (String.Equals(transitionalFileIdentity128, fileIdentity, StringComparison.Ordinal)) {
          transitionalFileIdentity128 = "";
        }
      } finally {
        CloseHandle(handle);
      }
    }

    static bool TryResolveWorkspaceIdentity(string workspacePath, out string fileIdentity, out string exactPath) {
      string unusedTransitional128;
      return TryResolveWorkspaceIdentity(workspacePath, out fileIdentity, out exactPath, out unusedTransitional128);
    }

    static bool TryResolveWorkspaceIdentity(string workspacePath, out string fileIdentity, out string exactPath, out string transitionalFileIdentity128) {
      fileIdentity = "";
      transitionalFileIdentity128 = "";
      exactPath = !String.IsNullOrEmpty(workspacePath) ? NormalizedExactPath(workspacePath) : "";
      if (String.IsNullOrEmpty(workspacePath)) return false;
      IntPtr handle = CreateFileW(
        workspacePath,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        if (openErr == 2 || openErr == 3) return false;
        if (openErr == 5) {
          throw new UnauthorizedAccessException("Access denied opening workspace handle for identity lookup on " + workspacePath);
        }
        throw new IOException("Failed to open workspace handle for identity lookup on " + workspacePath + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
      }
      try {
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (infoErr == 2 || infoErr == 3) return false;
          if (infoErr == 5) {
            throw new UnauthorizedAccessException("Access denied inspecting workspace file identity on " + workspacePath);
          }
          throw new IOException("Failed to inspect workspace file identity on " + workspacePath + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in sandbox grant");
        exactPath = GetExactPathFromHandle(handle, workspacePath);
        string fsName = GetVolumeFileSystemNameStrict(handle, workspacePath);
        fileIdentity = CaptureHandleFileIdentity(handle, info, workspacePath, fsName);
        transitionalFileIdentity128 = CaptureTransitionalNtfsFileIdentity128(handle, workspacePath, fsName);
        if (String.Equals(transitionalFileIdentity128, fileIdentity, StringComparison.Ordinal)) {
          transitionalFileIdentity128 = "";
        }
        return true;
      } finally {
        CloseHandle(handle);
      }
    }

    static string ComputeStateKeyFromIdentity(string fileIdentity, string exactPath) {
      if (!String.IsNullOrEmpty(fileIdentity)) {
        return ComputeFileIdentityStateHash(fileIdentity);
      }
      return Sha256Hex("PATH:" + exactPath);
    }

    static string ComputeWorkspaceStateKey(string workspacePath, out string fileIdentity, out string exactPath) {
      string unusedTransitional128;
      return ComputeWorkspaceStateKey(workspacePath, out fileIdentity, out exactPath, out unusedTransitional128);
    }

    static string ComputeWorkspaceStateKey(string workspacePath, out string fileIdentity, out string exactPath, out string transitionalFileIdentity128) {
      ResolveWorkspaceIdentity(workspacePath, out fileIdentity, out exactPath, out transitionalFileIdentity128);
      return ComputeStateKeyFromIdentity(fileIdentity, exactPath);
    }

    static string ComputeWorkspaceStateKey(string workspacePath) {
      string fileIdentity, exactPath;
      return ComputeWorkspaceStateKey(workspacePath, out fileIdentity, out exactPath);
    }

    static string CanonicalTargetPath(string path) {
      if (String.IsNullOrEmpty(path)) return "";
      string exact = NormalizedExactPath(path);
      IntPtr handle = CreateFileW(
        exact,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        var suffix = new Stack<string>();
        string probe = exact;
        while (!String.IsNullOrEmpty(probe)) {
          string parent = Path.GetDirectoryName(probe);
          if (String.IsNullOrEmpty(parent) || String.Equals(parent, probe, StringComparison.Ordinal)) break;
          string leaf = Path.GetFileName(probe);
          if (!String.IsNullOrEmpty(leaf)) suffix.Push(leaf);
          IntPtr parentHandle = CreateFileW(
            parent,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            IntPtr.Zero);
          if (parentHandle != INVALID_HANDLE_VALUE) {
            try {
              ByHandleFileInformation parentInfo;
              if (GetFileInformationByHandle(parentHandle, out parentInfo) &&
                  (parentInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                string resolvedParent = GetExactPathFromHandle(parentHandle, parent);
                while (suffix.Count > 0) resolvedParent = Path.Combine(resolvedParent, suffix.Pop());
                return resolvedParent;
              }
            } finally {
              CloseHandle(parentHandle);
            }
            break;
          }
          probe = parent;
        }
        return exact;
      }
      try {
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) return exact;
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return exact;
        return GetExactPathFromHandle(handle, exact);
      } finally {
        CloseHandle(handle);
      }
    }

    static string TryGetNtfsFileId(string path) {
      string fileIdentity, exactPath;
      if (!TryResolveWorkspaceIdentity(path, out fileIdentity, out exactPath)) return null;
      return !String.IsNullOrEmpty(fileIdentity) ? fileIdentity : null;
    }

    static string LegacyCanonicalPath(string path) {
      if (String.IsNullOrEmpty(path)) return "";
      return CanonicalTargetPath(path).ToUpperInvariant();
    }

    static string LegacyPathStateHash(string path) {
      string legacy = LegacyCanonicalPath(path);
      return !String.IsNullOrEmpty(legacy) ? Sha256Hex(legacy) : "";
    }

    static string LegacyPathStateHashFromExactPath(string exactPath) {
      if (String.IsNullOrEmpty(exactPath)) return "";
      return Sha256Hex(exactPath.ToUpperInvariant());
    }

    static string PathStateHash(string workspacePath) {
      return ComputeWorkspaceStateKey(workspacePath);
    }

    enum LiveIdentityStatus {
      Match,
      Mismatch,
      TargetMissing,
      MissingExpectedId,
    }

    static bool TryGetLiveNtfsFileIdStrict(string path, out string liveFileId, out bool targetMissing, out bool isReparse) {
      return TryGetLiveNtfsFileIdStrict(path, null, out liveFileId, out targetMissing, out isReparse);
    }

    static bool TryGetLiveNtfsFileIdStrict(string path, string expectedFileIdentity, out string liveFileId, out bool targetMissing, out bool isReparse) {
      liveFileId = null;
      targetMissing = false;
      isReparse = false;
      if (String.IsNullOrEmpty(path)) {
        targetMissing = true;
        return false;
      }
      IntPtr handle = CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        if (openErr == 2 || openErr == 3 || openErr == 123) {
          targetMissing = true;
          return false;
        }
        if (openErr == 5) {
          throw new UnauthorizedAccessException("Access denied inspecting live NTFS File-ID on " + path);
        }
        throw new IOException("Failed to open handle for live NTFS File-ID inspection on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
      }
      try {
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (infoErr == 5) {
            throw new UnauthorizedAccessException("Access denied reading live NTFS File-ID on " + path);
          }
          throw new IOException("Failed to inspect live NTFS File-ID on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
          isReparse = true;
          return false;
        }
        string normalizedExpected = NormalizeFileIdentity(expectedFileIdentity);
        if (!String.IsNullOrEmpty(normalizedExpected)) {
          string fsName = GetVolumeFileSystemNameStrict(handle, path);
          if (IsFileIdentity128(normalizedExpected)) {
            FileIdInfoStruct fid128;
            if (GetFileInformationByHandleEx(handle, FileIdInfo, out fid128, (uint)Marshal.SizeOf(typeof(FileIdInfoStruct)))) {
              if (!HasValidFileId128(fid128)) return false;
              liveFileId = FormatFileIdentity128(fid128);
              return true;
            }
            int fidErr = Marshal.GetLastWin32Error();
            if (fidErr == 5) {
              throw new UnauthorizedAccessException("Access denied reading live 128-bit FILE_ID_INFO on " + path);
            }
            if (String.Equals(fsName, "ReFS", StringComparison.OrdinalIgnoreCase)) {
              throw new IOException("ReFS volume requires 128-bit FILE_ID_INFO on " + path + ": " + new Win32Exception(fidErr).Message, new Win32Exception(fidErr));
            }
            if (String.Equals(fsName, "NTFS", StringComparison.OrdinalIgnoreCase) &&
                (fidErr == 1 || fidErr == 50 || fidErr == 87)) {
              return false;
            }
            throw new IOException("Failed to read live 128-bit FILE_ID_INFO on " + path + ": " + new Win32Exception(fidErr).Message, new Win32Exception(fidErr));
          }
          // 64-bit File-IDs are accepted ONLY on confirmed NTFS volumes
          // (strictly rejected on ReFS; fails closed if
          // GetVolumeInformationByHandleW fails).
          if (!String.Equals(fsName, "NTFS", StringComparison.OrdinalIgnoreCase)) {
            return false;
          }
          if (!HasValidFileIdentity(info)) {
            return false;
          }
          liveFileId = FormatFileIdentity(info);
          return true;
        }
        string captured = CaptureHandleFileIdentity(handle, info, path);
        if (String.IsNullOrEmpty(captured)) {
          return false;
        }
        liveFileId = captured;
        return true;
      } finally {
        CloseHandle(handle);
      }
    }

    static bool TryParseFileIdentity(string expectedFileIdentity, out uint volumeSerial, out uint fileIndexHigh, out uint fileIndexLow) {
      volumeSerial = 0u;
      fileIndexHigh = 0u;
      fileIndexLow = 0u;
      if (String.IsNullOrEmpty(expectedFileIdentity)) return false;
      if (IsFileIdentity128(expectedFileIdentity)) return false;
      string raw = expectedFileIdentity.StartsWith("FID:", StringComparison.Ordinal)
        ? expectedFileIdentity.Substring(4)
        : expectedFileIdentity;
      string[] parts = raw.Split(':');
      if (parts.Length != 3) return false;
      if (!UInt32.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out volumeSerial)) return false;
      if (!UInt32.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out fileIndexHigh)) return false;
      if (!UInt32.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out fileIndexLow)) return false;
      return fileIndexHigh != 0u || fileIndexLow != 0u;
    }

    static bool TryParseFileIdentity128(string expectedFileIdentity, out ulong volumeSerial64, out ulong fileIdLow, out ulong fileIdHigh) {
      volumeSerial64 = 0UL;
      fileIdLow = 0UL;
      fileIdHigh = 0UL;
      if (String.IsNullOrEmpty(expectedFileIdentity) || !expectedFileIdentity.StartsWith("FID128:", StringComparison.Ordinal)) {
        return false;
      }
      string[] parts = expectedFileIdentity.Split(':');
      if (parts.Length != 3 || !String.Equals(parts[0], "FID128", StringComparison.Ordinal)) return false;
      if (parts[1].Length != 16 || parts[2].Length != 32) return false;
      for (int i = 0; i < 16; ++i) {
        if (!IsHexChar(parts[1][i])) return false;
      }
      for (int i = 0; i < 32; ++i) {
        if (!IsHexChar(parts[2][i])) return false;
      }
      if (!UInt64.TryParse(parts[1], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out volumeSerial64)) {
        return false;
      }
      byte[] idBytes = new byte[16];
      for (int i = 0; i < 16; ++i) {
        byte b;
        if (!Byte.TryParse(parts[2].Substring(i * 2, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out b)) {
          return false;
        }
        idBytes[i] = b;
      }
      fileIdLow = BitConverter.ToUInt64(idBytes, 0);
      fileIdHigh = BitConverter.ToUInt64(idBytes, 8);
      return fileIdLow != 0UL || fileIdHigh != 0UL;
    }

    struct ParsedFileIdentity {
      public bool Is128Bit;
      public ulong VolumeSerial64;
      public ulong FileIdLow;
      public ulong FileIdHigh;
      public uint VolumeSerial32;
      public uint FileIndexHigh;
      public uint FileIndexLow;
    }

    static bool TryParseAnyFileIdentity(string expectedFileIdentity, out ParsedFileIdentity parsed) {
      parsed = new ParsedFileIdentity();
      if (String.IsNullOrEmpty(expectedFileIdentity)) return false;
      if (IsFileIdentity128(expectedFileIdentity)) {
        ulong vol64, lo, hi;
        if (!TryParseFileIdentity128(expectedFileIdentity, out vol64, out lo, out hi)) return false;
        parsed.Is128Bit = true;
        parsed.VolumeSerial64 = vol64;
        parsed.FileIdLow = lo;
        parsed.FileIdHigh = hi;
        return true;
      }
      uint vol32, idxHi, idxLo;
      if (!TryParseFileIdentity(expectedFileIdentity, out vol32, out idxHi, out idxLo)) return false;
      parsed.Is128Bit = false;
      parsed.VolumeSerial32 = vol32;
      parsed.FileIndexHigh = idxHi;
      parsed.FileIndexLow = idxLo;
      return true;
    }

    static string ResolveVolumeRootForPath(string referencePath) {
      if (String.IsNullOrEmpty(referencePath)) return null;
      string fullPath = NormalizedExactPath(referencePath);
      var volumeBuf = new StringBuilder(512);
      if (GetVolumePathNameW(fullPath, volumeBuf, (uint)volumeBuf.Capacity)) {
        string vol = volumeBuf.ToString();
        if (!String.IsNullOrEmpty(vol)) return vol;
      } else {
        int err = Marshal.GetLastWin32Error();
        if (err == 122 || err == 206 || err == 234) {
          volumeBuf = new StringBuilder(4096);
          if (GetVolumePathNameW(fullPath, volumeBuf, (uint)volumeBuf.Capacity)) {
            string vol = volumeBuf.ToString();
            if (!String.IsNullOrEmpty(vol)) return vol;
          }
        }
      }
      if (fullPath.StartsWith(VolumeGuidPathPrefix, StringComparison.OrdinalIgnoreCase)) {
        int braceEnd = fullPath.IndexOf((char)0x7d);
        if (braceEnd > 0) return fullPath.Substring(0, braceEnd + 1) + "\\";
      }
      if (fullPath.StartsWith(@"\\?\", StringComparison.Ordinal)) {
        return null;
      }
      string root = Path.GetPathRoot(fullPath);
      return !String.IsNullOrEmpty(root) ? root : null;
    }

    enum ByIdOpenStatus {
      Found,
      ConfirmedDeletedOnMatchingVolume,
      VolumeUnavailable,
      BlockedReparse,
      UnexpectedTarget,
    }

    enum VolumeByIdProbeOutcome {
      NotMatchingVolume,
      Found,
      ConfirmedDeletedOnMatchingVolume,
      GuardedNtfsDeletedCandidate,
      InconclusiveOnMatchingVolume,
      BlockedReparse,
      UnexpectedTarget,
    }

    static bool VolumeHandleMatchesExpectedSerial(IntPtr volumeHandle, ParsedFileIdentity parsed) {
      string fsName;
      if (!TryGetVolumeFileSystemName(volumeHandle, out fsName)) return false;
      bool isNtfs = String.Equals(fsName, "NTFS", StringComparison.OrdinalIgnoreCase);
      bool isReFS = String.Equals(fsName, "ReFS", StringComparison.OrdinalIgnoreCase);
      if (!isNtfs && !isReFS) return false;
      if (parsed.Is128Bit) {
        FileIdInfoStruct volFid128;
        if (!GetFileInformationByHandleEx(volumeHandle, FileIdInfo, out volFid128, (uint)Marshal.SizeOf(typeof(FileIdInfoStruct)))) {
          return false;
        }
        return volFid128.VolumeSerialNumber == parsed.VolumeSerial64;
      }
      if (!isNtfs) return false;
      ByHandleFileInformation volInfo;
      return GetFileInformationByHandle(volumeHandle, out volInfo) &&
        volInfo.VolumeSerialNumber == parsed.VolumeSerial32;
    }

    [ThreadStatic]
    static string lastByIdOpenDetail;

    [ThreadStatic]
    static bool lastByIdOpenDetailFromMatchingVolume;

    static string FormatLastByIdOpenDetail() {
      return String.IsNullOrEmpty(lastByIdOpenDetail) ? "" : " [" + lastByIdOpenDetail + "]";
    }

    static void RecordByIdOpenDetail(string detail, bool fromMatchingVolume) {
      if (fromMatchingVolume) {
        lastByIdOpenDetailFromMatchingVolume = true;
        lastByIdOpenDetail = detail;
      } else if (!lastByIdOpenDetailFromMatchingVolume) {
        lastByIdOpenDetail = detail;
      }
    }

    // Positive NTFS-only self-probe proving that OpenFileById on this exact
    // volumeHandle is functional for the EXACT same FILE_ID_DESCRIPTOR Type
    // (FileIdType = 0 for 64-bit, ExtendedFileIdType = 2 for 128-bit) using
    // the volume root's own live identity (never a hardcoded FRN such as 0x5).
    static bool TryVerifyNtfsVolumeSelfProbe(
      IntPtr volumeHandle,
      string volumeLabel,
      ParsedFileIdentity parsed,
      ByHandleFileInformation volInfo,
      FileIdInfoStruct volFid128) {
      if (volumeHandle == IntPtr.Zero || volumeHandle == INVALID_HANDLE_VALUE) return false;
      var selfDesc = new FILE_ID_DESCRIPTOR();
      selfDesc.dwSize = (uint)Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR)); // 24 bytes
      if (parsed.Is128Bit) {
        if (!HasValidFileId128(volFid128)) return false;
        selfDesc.Type = ExtendedFileIdType;
        selfDesc.ExtendedFileIdLow = volFid128.FileIdLow;
        selfDesc.ExtendedFileIdHigh = volFid128.FileIdHigh;
      } else {
        if (!HasValidFileIdentity(volInfo)) return false;
        selfDesc.Type = FileIdType;
        selfDesc.FileId = unchecked(((long)volInfo.FileIndexHigh << 32) | (long)volInfo.FileIndexLow);
        selfDesc.ExtendedFileIdHigh = 0UL;
      }
      IntPtr selfHandle = OpenFileById(
        volumeHandle,
        ref selfDesc,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
      if (selfHandle == INVALID_HANDLE_VALUE) {
        return false;
      }
      try {
        if (parsed.Is128Bit) {
          FileIdInfoStruct selfFid128;
          if (!GetFileInformationByHandleEx(selfHandle, FileIdInfo, out selfFid128, (uint)Marshal.SizeOf(typeof(FileIdInfoStruct)))) {
            return false;
          }
          return selfFid128.VolumeSerialNumber == volFid128.VolumeSerialNumber &&
            selfFid128.FileIdLow == volFid128.FileIdLow &&
            selfFid128.FileIdHigh == volFid128.FileIdHigh;
        }
        ByHandleFileInformation selfInfo;
        if (!GetFileInformationByHandle(selfHandle, out selfInfo)) {
          return false;
        }
        return selfInfo.VolumeSerialNumber == volInfo.VolumeSerialNumber &&
          selfInfo.FileIndexHigh == volInfo.FileIndexHigh &&
          selfInfo.FileIndexLow == volInfo.FileIndexLow;
      } finally {
        CloseHandle(selfHandle);
      }
    }

    static bool TryOpenObjectOnVolumeHandle(
      IntPtr volumeHandle,
      string volumeLabel,
      string normalizedExpected,
      ParsedFileIdentity parsed,
      uint desiredAccess,
      bool requireDirectory,
      out SafeFileHandle handle,
      out ByIdOpenStatus status,
      out VolumeByIdProbeOutcome outcome) {
      handle = null;
      status = ByIdOpenStatus.VolumeUnavailable;
      outcome = VolumeByIdProbeOutcome.NotMatchingVolume;
      string fsName;
      if (!TryGetVolumeFileSystemName(volumeHandle, out fsName)) {
        int fsErr = Marshal.GetLastWin32Error();
        if (fsErr == 5) {
          throw new UnauthorizedAccessException("Access denied inspecting volume filesystem for File-ID lookup on " + volumeLabel);
        }
        // Could not prove this volume is non-matching (FS/serial unknown): fail closed!
        RecordByIdOpenDetail("fsNameErr=" + fsErr.ToString(CultureInfo.InvariantCulture) + ",vol=" + volumeLabel, false);
        status = ByIdOpenStatus.VolumeUnavailable;
        outcome = VolumeByIdProbeOutcome.InconclusiveOnMatchingVolume;
        return false;
      }
      bool isNtfs = String.Equals(fsName, "NTFS", StringComparison.OrdinalIgnoreCase);
      bool isReFS = String.Equals(fsName, "ReFS", StringComparison.OrdinalIgnoreCase);
      if (!isNtfs && !isReFS) {
        RecordByIdOpenDetail("unsupportedFs=" + fsName + ",vol=" + volumeLabel, false);
        status = ByIdOpenStatus.VolumeUnavailable;
        outcome = VolumeByIdProbeOutcome.NotMatchingVolume;
        return false;
      }
      var descriptor = new FILE_ID_DESCRIPTOR();
      descriptor.dwSize = (uint)Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR));
      ByHandleFileInformation volInfo = new ByHandleFileInformation();
      FileIdInfoStruct volFid128 = new FileIdInfoStruct();
      if (parsed.Is128Bit) {
        if (!GetFileInformationByHandleEx(volumeHandle, FileIdInfo, out volFid128, (uint)Marshal.SizeOf(typeof(FileIdInfoStruct)))) {
          int vInfoErr = Marshal.GetLastWin32Error();
          if (vInfoErr == 5) {
            throw new UnauthorizedAccessException("Access denied inspecting 128-bit volume serial for File-ID lookup on " + volumeLabel);
          }
          if (isReFS) {
            throw new IOException("Failed to inspect 128-bit FILE_ID_INFO on ReFS volume root " + volumeLabel + ": " + new Win32Exception(vInfoErr).Message, new Win32Exception(vInfoErr));
          }
          // Could not read 64-bit volume serial on NTFS volume: cannot prove non-match!
          RecordByIdOpenDetail("fs=" + fsName + ",volFid128Err=" + vInfoErr.ToString(CultureInfo.InvariantCulture) + ",vol=" + volumeLabel, false);
          status = ByIdOpenStatus.VolumeUnavailable;
          outcome = VolumeByIdProbeOutcome.InconclusiveOnMatchingVolume;
          return false;
        }
        if (volFid128.VolumeSerialNumber != parsed.VolumeSerial64) {
          status = ByIdOpenStatus.VolumeUnavailable;
          outcome = VolumeByIdProbeOutcome.NotMatchingVolume;
          return false;
        }
        descriptor.Type = ExtendedFileIdType;
        descriptor.ExtendedFileIdLow = parsed.FileIdLow;
        descriptor.ExtendedFileIdHigh = parsed.FileIdHigh;
      } else {
        // Legacy 64-bit File-IDs are strictly forbidden on ReFS (and non-NTFS).
        if (!isNtfs) RecordByIdOpenDetail("legacy64OnFs=" + fsName + ",vol=" + volumeLabel, false);
        if (!isNtfs) {
          status = ByIdOpenStatus.VolumeUnavailable;
          outcome = VolumeByIdProbeOutcome.NotMatchingVolume;
          return false;
        }
        if (!GetFileInformationByHandle(volumeHandle, out volInfo)) {
          int vInfoErr = Marshal.GetLastWin32Error();
          if (vInfoErr == 5) {
            throw new UnauthorizedAccessException("Access denied inspecting NTFS volume root for File-ID lookup on " + volumeLabel);
          }
          throw new IOException("Failed to inspect NTFS volume root for File-ID lookup on " + volumeLabel + ": " + new Win32Exception(vInfoErr).Message, new Win32Exception(vInfoErr));
        }
        if (volInfo.VolumeSerialNumber != parsed.VolumeSerial32) {
          status = ByIdOpenStatus.VolumeUnavailable;
          outcome = VolumeByIdProbeOutcome.NotMatchingVolume;
          return false;
        }
        descriptor.Type = FileIdType;
        descriptor.FileId = unchecked(((long)parsed.FileIndexHigh << 32) | (long)parsed.FileIndexLow);
        descriptor.ExtendedFileIdHigh = 0UL;
      }
      IntPtr rawHandle = OpenFileById(
        volumeHandle,
        ref descriptor,
        desiredAccess,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
      if (rawHandle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        string baseDetail = "fs=" + fsName + ",type=" + descriptor.Type.ToString(CultureInfo.InvariantCulture) +
          ",access=0x" + desiredAccess.ToString("X", CultureInfo.InvariantCulture) +
          ",openErr=" + openErr.ToString(CultureInfo.InvariantCulture) + ",vol=" + volumeLabel;
        RecordByIdOpenDetail(baseDetail, true);
        if (openErr == 2 || openErr == 3) {
          status = ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume;
          outcome = VolumeByIdProbeOutcome.ConfirmedDeletedOnMatchingVolume;
          return false;
        }
        if (openErr == 87) {
          // Empirically validated NTFS-only compatibility policy based on
          // Windows Server 2025 NTFS OpenFileById behavior: delete-pending
          // objects return ERROR_ACCESS_DENIED (5), while permanently deleted
          // objects return ERROR_INVALID_PARAMETER (87) rather than 2/3.
          // Never classify 87 as deleted on ReFS/non-NTFS, without a passing
          // same-type volume-root self-probe, when an attribute-only retry
          // opens a live handle, or without full mounted-volume uniqueness
          // verification in TryOpenPinnedObjectByFileIdentity.
          if (!isNtfs) {
            RecordByIdOpenDetail(baseDetail + ",nonNtfs=inconclusive", true);
            status = ByIdOpenStatus.VolumeUnavailable;
            outcome = VolumeByIdProbeOutcome.InconclusiveOnMatchingVolume;
            return false;
          }
          if (!TryVerifyNtfsVolumeSelfProbe(volumeHandle, volumeLabel, parsed, volInfo, volFid128)) {
            RecordByIdOpenDetail(baseDetail + ",selfProbe=fail", true);
            status = ByIdOpenStatus.VolumeUnavailable;
            outcome = VolumeByIdProbeOutcome.InconclusiveOnMatchingVolume;
            return false;
          }
          if (desiredAccess != FILE_READ_ATTRIBUTES) {
            IntPtr attrHandle = OpenFileById(
              volumeHandle,
              ref descriptor,
              FILE_READ_ATTRIBUTES,
              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
              IntPtr.Zero,
              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
            if (attrHandle != INVALID_HANDLE_VALUE) {
              CloseHandle(attrHandle);
              RecordByIdOpenDetail(baseDetail + ",selfProbe=ok,attrRetry=live", true);
              status = ByIdOpenStatus.VolumeUnavailable;
              outcome = VolumeByIdProbeOutcome.InconclusiveOnMatchingVolume;
              return false;
            }
            int attrErr = Marshal.GetLastWin32Error();
            RecordByIdOpenDetail(baseDetail + ",selfProbe=ok,attrRetry=" + attrErr.ToString(CultureInfo.InvariantCulture), true);
            if (attrErr == 5) {
              throw new UnauthorizedAccessException("Access denied opening directory by File-ID " + normalizedExpected + " on " + volumeLabel + FormatLastByIdOpenDetail());
            }
            if (attrErr == 2 || attrErr == 3) {
              status = ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume;
              outcome = VolumeByIdProbeOutcome.ConfirmedDeletedOnMatchingVolume;
              return false;
            }
            if (attrErr == 87) {
              status = ByIdOpenStatus.VolumeUnavailable;
              outcome = VolumeByIdProbeOutcome.GuardedNtfsDeletedCandidate;
              return false;
            }
            throw new IOException("Failed to verify directory by File-ID " + normalizedExpected + " on " + volumeLabel + FormatLastByIdOpenDetail() + ": " + new Win32Exception(attrErr).Message, new Win32Exception(attrErr));
          }
          RecordByIdOpenDetail(baseDetail + ",selfProbe=ok,attrRetry=initial", true);
          status = ByIdOpenStatus.VolumeUnavailable;
          outcome = VolumeByIdProbeOutcome.GuardedNtfsDeletedCandidate;
          return false;
        }
        if (openErr == 5) {
          throw new UnauthorizedAccessException("Access denied opening directory by File-ID " + normalizedExpected + " on " + volumeLabel);
        }
        throw new IOException("Failed to open directory by File-ID " + normalizedExpected + " on " + volumeLabel + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
      }
      bool keepOpen = false;
      try {
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(rawHandle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (infoErr == 5) {
            throw new UnauthorizedAccessException("Access denied inspecting pinned File-ID handle for " + normalizedExpected);
          }
          throw new IOException("Failed to inspect pinned File-ID handle for " + normalizedExpected + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        // NEVER classify a live handle bearing FILE_ATTRIBUTE_REPARSE_POINT or
        // an unexpected type or a failed post-open identity check as
        // ConfirmedDeletedOnMatchingVolume: ONLY verified deletion on a unique
        // mounted matching volume may return ConfirmedDeletedOnMatchingVolume!
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
          status = ByIdOpenStatus.BlockedReparse;
          outcome = VolumeByIdProbeOutcome.BlockedReparse;
          return false;
        }
        if (requireDirectory && (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
          status = ByIdOpenStatus.UnexpectedTarget;
          outcome = VolumeByIdProbeOutcome.UnexpectedTarget;
          return false;
        }
        if (!HandleMatchesExpectedFileIdentity(rawHandle, info, normalizedExpected)) {
          status = ByIdOpenStatus.UnexpectedTarget;
          outcome = VolumeByIdProbeOutcome.UnexpectedTarget;
          return false;
        }
        handle = new SafeFileHandle(rawHandle, true);
        keepOpen = true;
        status = ByIdOpenStatus.Found;
        outcome = VolumeByIdProbeOutcome.Found;
        return true;
      } finally {
        if (!keepOpen) CloseHandle(rawHandle);
      }
    }

    // Kernel-level Win32 OpenFileById fallback: locate and pin the EXACT original
    // non-reparse NTFS/ReFS directory (or file when requireDirectory is false) by
    // its persisted 128-bit FILE_ID_INFO (ExtendedFileIdType = 2) or confirmed-NTFS
    // legacy 64-bit File-ID across same-volume renames (OldName -> NewName) AND
    // drive-letter reassignments/unmapping (V -> W) by enumerating mounted volumes
    // via FindFirstVolumeW / FindNextVolumeW / GetVolumeInformationW and verifying
    // full 64-bit FILE_ID_INFO.VolumeSerialNumber (or 32-bit serial on confirmed
    // NTFS for legacy 64-bit IDs).
    // Strictly distinguishes outcomes via ByIdOpenStatus:
    //   1. Found: matching volume V mounted AND exact non-reparse object pinned.
    //   2. ConfirmedDeletedOnMatchingVolume: ONLY after full FindFirstVolumeW /
    //      FindNextVolumeW enumeration proves matchingMountedVolumeCount == 1,
    //      zero access denials, zero inconclusive matching volumes, and either
    //      exact Win32 2/3 OR guarded NTFS-only 87 (self-probe + attr-only retry
    //      verified) on that unique mounted matching volume -> safe to retire stale
    //      state / .acl journal.
    //   3. BlockedReparse: OpenFileById succeeded on a live object bearing
    //      FILE_ATTRIBUTE_REPARSE_POINT -> callers MUST fail closed and preserve state!
    //   4. UnexpectedTarget: OpenFileById returned unexpected type/ID -> fail closed!
    //   5. VolumeUnavailable: volume V is not currently mounted, duplicate matching
    //      serials exist across >1 mounted volumes, ReFS returned 87, self-probe
    //      failed, or attr-only retry found a live handle -> callers MUST preserve
    //      recovery state / .acl journal and fail closed!
    static bool TryOpenPinnedDirectoryByFileIdentity(string referencePath, string expectedFileIdentity, uint desiredAccess, out SafeFileHandle handle) {
      ByIdOpenStatus status;
      return TryOpenPinnedDirectoryByFileIdentity(referencePath, expectedFileIdentity, desiredAccess, out handle, out status);
    }

    static bool TryOpenPinnedDirectoryByFileIdentity(string referencePath, string expectedFileIdentity, uint desiredAccess, out SafeFileHandle handle, out ByIdOpenStatus status) {
      return TryOpenPinnedObjectByFileIdentity(referencePath, expectedFileIdentity, desiredAccess, true, out handle, out status);
    }

    static bool TryOpenPinnedObjectByFileIdentity(string referencePath, string expectedFileIdentity, uint desiredAccess, bool requireDirectory, out SafeFileHandle handle, out ByIdOpenStatus status) {
      handle = null;
      status = ByIdOpenStatus.VolumeUnavailable;
      lastByIdOpenDetail = null;
      lastByIdOpenDetailFromMatchingVolume = false;
      if (String.IsNullOrEmpty(expectedFileIdentity)) {
        return false;
      }
      string normalizedExpected = NormalizeFileIdentity(expectedFileIdentity);
      ParsedFileIdentity parsed;
      if (!TryParseAnyFileIdentity(normalizedExpected, out parsed)) {
        return false;
      }

      // Fast path: inspect referencePath's current volume root first to gather
      // diagnostic/inconclusive/reparse/unexpected/access-denied signals, while
      // NEVER returning Found, throwing mid-flight on matching-volume error 5,
      // or adjudicating deletion before full mounted-volume enumeration verifies
      // unique matching-volume serial ownership and strict final precedence!
      string volumeRoot = !String.IsNullOrEmpty(referencePath) ? ResolveVolumeRootForPath(referencePath) : null;
      bool fastPathAccessDenied = false;
      bool sawFastFound = false;
      bool sawInconclusiveOnMatchingVolume = false;
      bool blockedReparseOnMatchingVolume = false;
      bool unexpectedTargetOnMatchingVolume = false;
      UnauthorizedAccessException matchingAccessDenied = null;
      if (!String.IsNullOrEmpty(volumeRoot)) {
        IntPtr volumeHandle = CreateFileW(
          volumeRoot,
          FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS,
          IntPtr.Zero);
        if (volumeHandle == INVALID_HANDLE_VALUE) {
          int volErr = Marshal.GetLastWin32Error();
          if (volErr == 5) {
            fastPathAccessDenied = true;
          } else if (volErr != 2 && volErr != 3 && volErr != 15 && volErr != 21 && volErr != 123) {
            throw new IOException("Failed to open volume root for File-ID lookup on " + volumeRoot + ": " + new Win32Exception(volErr).Message, new Win32Exception(volErr));
          }
        } else {
          try {
            SafeFileHandle fastHandle;
            ByIdOpenStatus fastStatus;
            VolumeByIdProbeOutcome fastOutcome;
            try {
              if (TryOpenObjectOnVolumeHandle(volumeHandle, volumeRoot, normalizedExpected, parsed, desiredAccess, requireDirectory, out fastHandle, out fastStatus, out fastOutcome)) {
                // Record verified fast-path live Found so a subsequent race or
                // anomaly during full enumeration can NEVER promote to
                // ConfirmedDeletedOnMatchingVolume, then dispose fastHandle and
                // defer Found adjudication until full mounted-volume enumeration
                // proves unique matching volume ownership!
                sawFastFound = true;
                fastHandle.Dispose();
              } else if (fastOutcome == VolumeByIdProbeOutcome.BlockedReparse) {
                blockedReparseOnMatchingVolume = true;
              } else if (fastOutcome == VolumeByIdProbeOutcome.UnexpectedTarget) {
                unexpectedTargetOnMatchingVolume = true;
              } else if (fastOutcome == VolumeByIdProbeOutcome.InconclusiveOnMatchingVolume) {
                // Propagate fast-path inconclusive evidence (e.g. live attribute-
                // only retry, failed self-probe, ReFS 87, or unknown volume FS/ID)
                // WITHOUT incrementing matchingMountedVolumeCount (the GUID loop
                // counts distinct mounted volumes).
                sawInconclusiveOnMatchingVolume = true;
              }
            } catch (UnauthorizedAccessException ex) {
              // Capture access denial instead of throwing immediately so higher-
              // precedence BlockedReparse / UnexpectedTarget outcomes across
              // mounted volumes still win cleanly.
              if (VolumeHandleMatchesExpectedSerial(volumeHandle, parsed)) {
                if (matchingAccessDenied == null) matchingAccessDenied = ex;
              } else {
                fastPathAccessDenied = true;
              }
            }
          } finally {
            CloseHandle(volumeHandle);
          }
        }
      }

      // Full mounted-volume enumeration: drive letter may have been reassigned
      // (V -> W) or unmapped, OR duplicate volumes may share the same serial
      // (cloned VHD/snapshot). Enumerate ALL mounted volumes via FindFirstVolumeW /
      // FindNextVolumeW, never ignoring failed volume metadata queries, and
      // adjudicate Found or ConfirmedDeletedOnMatchingVolume ONLY when
      // matchingMountedVolumeCount == 1 under strict final precedence!
      var volNameBuf = new StringBuilder(512);
      IntPtr findHandle = FindFirstVolumeW(volNameBuf, (uint)volNameBuf.Capacity);
      if (findHandle == INVALID_HANDLE_VALUE) {
        int firstErr = Marshal.GetLastWin32Error();
        if (blockedReparseOnMatchingVolume) {
          status = ByIdOpenStatus.BlockedReparse;
          return false;
        }
        if (unexpectedTargetOnMatchingVolume) {
          status = ByIdOpenStatus.UnexpectedTarget;
          return false;
        }
        if (matchingAccessDenied != null) {
          throw matchingAccessDenied;
        }
        if (firstErr == 5 || fastPathAccessDenied) {
          throw new UnauthorizedAccessException("Access denied enumerating mounted volumes for File-ID " + normalizedExpected);
        }
        if (firstErr != 18) {
          throw new IOException("Failed to enumerate mounted volumes for File-ID " + normalizedExpected + ": " + new Win32Exception(firstErr).Message, new Win32Exception(firstErr));
        }
        status = ByIdOpenStatus.VolumeUnavailable;
        return false;
      }
      var seenMatchingVolumes = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
      int matchingMountedVolumeCount = 0;
      bool sawConfirmedDeleted = false;
      bool sawGuardedNtfsDeleted = false;
      bool enumAccessDenied = false;
      SafeFileHandle foundHandle = null;
      try {
        var fsNameBuf = new StringBuilder(64);
        while (true) {
          string volGuidRoot = volNameBuf.ToString();
          if (!String.IsNullOrEmpty(volGuidRoot)) {
            volGuidRoot = volGuidRoot.Trim();
            if (!volGuidRoot.EndsWith("\\", StringComparison.Ordinal)) {
              volGuidRoot = volGuidRoot + "\\";
            }
            uint volSerial, maxCompLen, fsFlags;
            fsNameBuf.Length = 0;
            if (GetVolumeInformationW(volGuidRoot, null, 0, out volSerial, out maxCompLen, out fsFlags, fsNameBuf, (uint)fsNameBuf.Capacity)) {
              string fsName = fsNameBuf.ToString();
              bool isNtfs = String.Equals(fsName, "NTFS", StringComparison.OrdinalIgnoreCase);
              bool isReFS = String.Equals(fsName, "ReFS", StringComparison.OrdinalIgnoreCase);
              // For 128-bit IDs, open each mounted NTFS/ReFS volume root so we
              // verify the full 64-bit FILE_ID_INFO.VolumeSerialNumber (rather
              // than relying on 32-bit GetVolumeInformationW serial). For legacy
              // 64-bit IDs, strictly require confirmed NTFS + matching 32-bit serial.
              bool candidateVolume = parsed.Is128Bit
                ? (isNtfs || isReFS)
                : (isNtfs && volSerial == parsed.VolumeSerial32);
              if (candidateVolume) {
                IntPtr enumVolHandle = CreateFileW(
                  volGuidRoot,
                  FILE_READ_ATTRIBUTES,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  IntPtr.Zero,
                  OPEN_EXISTING,
                  FILE_FLAG_BACKUP_SEMANTICS,
                  IntPtr.Zero);
                if (enumVolHandle == INVALID_HANDLE_VALUE) {
                  int enumVolErr = Marshal.GetLastWin32Error();
                  if (enumVolErr == 5) {
                    enumAccessDenied = true;
                  } else if (enumVolErr != 2 && enumVolErr != 3 && enumVolErr != 15 && enumVolErr != 21 && enumVolErr != 123) {
                    throw new IOException("Failed to open candidate volume " + volGuidRoot + " for File-ID lookup: " + new Win32Exception(enumVolErr).Message, new Win32Exception(enumVolErr));
                  } else {
                    RecordByIdOpenDetail("enumVolOpenErr=" + enumVolErr.ToString(CultureInfo.InvariantCulture) + ",vol=" + volGuidRoot, false);
                    sawInconclusiveOnMatchingVolume = true;
                  }
                } else {
                  try {
                    SafeFileHandle candidateHandle;
                    ByIdOpenStatus enumStatus;
                    VolumeByIdProbeOutcome enumOutcome;
                    try {
                      if (TryOpenObjectOnVolumeHandle(enumVolHandle, volGuidRoot, normalizedExpected, parsed, desiredAccess, requireDirectory, out candidateHandle, out enumStatus, out enumOutcome)) {
                        if (!seenMatchingVolumes.ContainsKey(volGuidRoot)) {
                          seenMatchingVolumes[volGuidRoot] = true;
                          matchingMountedVolumeCount++;
                        }
                        if (foundHandle == null) {
                          foundHandle = candidateHandle;
                        } else {
                          candidateHandle.Dispose();
                        }
                      } else if (enumOutcome != VolumeByIdProbeOutcome.NotMatchingVolume) {
                        if (enumOutcome == VolumeByIdProbeOutcome.InconclusiveOnMatchingVolume) {
                          sawInconclusiveOnMatchingVolume = true;
                        } else {
                          if (!seenMatchingVolumes.ContainsKey(volGuidRoot)) {
                            seenMatchingVolumes[volGuidRoot] = true;
                            matchingMountedVolumeCount++;
                          }
                          if (enumOutcome == VolumeByIdProbeOutcome.BlockedReparse) {
                            blockedReparseOnMatchingVolume = true;
                          } else if (enumOutcome == VolumeByIdProbeOutcome.UnexpectedTarget) {
                            unexpectedTargetOnMatchingVolume = true;
                          } else if (enumOutcome == VolumeByIdProbeOutcome.ConfirmedDeletedOnMatchingVolume) {
                            sawConfirmedDeleted = true;
                          } else if (enumOutcome == VolumeByIdProbeOutcome.GuardedNtfsDeletedCandidate) {
                            sawGuardedNtfsDeleted = true;
                          }
                        }
                      }
                    } catch (UnauthorizedAccessException ex) {
                      if (VolumeHandleMatchesExpectedSerial(enumVolHandle, parsed)) {
                        if (!seenMatchingVolumes.ContainsKey(volGuidRoot)) {
                          seenMatchingVolumes[volGuidRoot] = true;
                          matchingMountedVolumeCount++;
                        }
                        if (matchingAccessDenied == null) matchingAccessDenied = ex;
                      } else {
                        enumAccessDenied = true;
                      }
                    }
                  } finally {
                    CloseHandle(enumVolHandle);
                  }
                }
              }
            } else {
              // NEVER silently ignore GetVolumeInformationW failures: when we
              // cannot prove a mounted volume has a different filesystem/serial,
              // uniqueness cannot be confirmed (fail closed!).
              int vErr = Marshal.GetLastWin32Error();
              if (vErr == 5) {
                enumAccessDenied = true;
              } else {
                RecordByIdOpenDetail("enumVolInfoErr=" + vErr.ToString(CultureInfo.InvariantCulture) + ",vol=" + volGuidRoot, false);
                sawInconclusiveOnMatchingVolume = true;
              }
            }
          }
          volNameBuf.Length = 0;
          if (!FindNextVolumeW(findHandle, volNameBuf, (uint)volNameBuf.Capacity)) {
            int nextErr = Marshal.GetLastWin32Error();
            if (nextErr != 18) {
              throw new IOException("Failed to enumerate mounted volumes for File-ID " + normalizedExpected + ": " + new Win32Exception(nextErr).Message, new Win32Exception(nextErr));
            }
            break;
          }
        }
      } catch {
        if (foundHandle != null) {
          foundHandle.Dispose();
          foundHandle = null;
        }
        throw;
      } finally {
        FindVolumeClose(findHandle);
      }
      // Strict final precedence across ALL mounted volumes:
      //   1. BlockedReparse
      //   2. UnexpectedTarget
      //   3. AccessDenied (matchingAccessDenied || fastPathAccessDenied || enumAccessDenied)
      //   4. Inconclusive (sawInconclusiveOnMatchingVolume)
      //   5. Found (strictly when foundHandle != null && matchingMountedVolumeCount == 1)
      //   6. ConfirmedDeletedOnMatchingVolume (strictly when matchingMountedVolumeCount == 1)
      //   7. VolumeUnavailable (fallback / duplicate matching volumes > 1)
      if (blockedReparseOnMatchingVolume) {
        if (foundHandle != null) foundHandle.Dispose();
        status = ByIdOpenStatus.BlockedReparse;
        return false;
      }
      if (unexpectedTargetOnMatchingVolume) {
        if (foundHandle != null) foundHandle.Dispose();
        status = ByIdOpenStatus.UnexpectedTarget;
        return false;
      }
      if (matchingAccessDenied != null || fastPathAccessDenied || enumAccessDenied) {
        if (foundHandle != null) foundHandle.Dispose();
        if (matchingAccessDenied != null) throw matchingAccessDenied;
        throw new UnauthorizedAccessException("Access denied opening volume root for File-ID lookup on " + (!String.IsNullOrEmpty(volumeRoot) ? volumeRoot : normalizedExpected));
      }
      if (sawInconclusiveOnMatchingVolume) {
        if (foundHandle != null) foundHandle.Dispose();
        status = ByIdOpenStatus.VolumeUnavailable;
        return false;
      }
      if (foundHandle != null && matchingMountedVolumeCount == 1) {
        handle = foundHandle;
        status = ByIdOpenStatus.Found;
        return true;
      }
      if (foundHandle != null) {
        foundHandle.Dispose();
        foundHandle = null;
      }
      if (!sawFastFound && (sawConfirmedDeleted || sawGuardedNtfsDeleted) && matchingMountedVolumeCount == 1) {
        status = ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume;
        return false;
      }
      if (matchingMountedVolumeCount > 1) {
        RecordByIdOpenDetail("duplicateMatchingVolumes=" + matchingMountedVolumeCount.ToString(CultureInfo.InvariantCulture), true);
      }
      status = ByIdOpenStatus.VolumeUnavailable;
      return false;
    }

    static bool TryResolveLivePathByFileIdentity(string referencePath, string expectedFileIdentity, out string resolvedPath) {
      ByIdOpenStatus status;
      return TryResolveLivePathByFileIdentity(referencePath, expectedFileIdentity, out resolvedPath, out status);
    }

    static bool TryResolveLivePathByFileIdentity(string referencePath, string expectedFileIdentity, out string resolvedPath, out ByIdOpenStatus status) {
      resolvedPath = null;
      SafeFileHandle byIdHandle;
      if (!TryOpenPinnedDirectoryByFileIdentity(referencePath, expectedFileIdentity, FILE_READ_ATTRIBUTES, out byIdHandle, out status)) {
        return false;
      }
      using (byIdHandle) {
        bool addedRef = false;
        try {
          byIdHandle.DangerousAddRef(ref addedRef);
          string exact = GetExactPathFromHandle(byIdHandle.DangerousGetHandle(), "");
          resolvedPath = !String.IsNullOrEmpty(exact) ? exact : referencePath;
          return true;
        } finally {
          if (addedRef) byIdHandle.DangerousRelease();
        }
      }
    }

    // Strictly distinguish a confirmed live NTFS/ReFS File-ID match, definitive
    // mismatch or reparse replacement, definitively absent target (Win32 error
    // 2/3/123), or missing persisted expectedFileIdentity from transient I/O
    // or access errors. When allowFileIdLookup is true and targetPath is
    // TargetMissing or Mismatch, fall back to OpenFileById to detect the exact
    // original directory even after a single-holder same-volume rename or drive
    // reassignment. VolumeUnavailable, BlockedReparse, UnexpectedTarget, and
    // transient IOException / UnauthorizedAccessException propagate fail-closed
    // so ReleasePathStateCore and SweepOrphanSharedStates never delete the last
    // label-recovery state record when the target volume is unmounted, a live
    // directory acquired reparse metadata, or live lookup transiently fails.
    static LiveIdentityStatus CheckLiveFileIdentity(string targetPath, string expectedFileIdentity) {
      return CheckLiveFileIdentity(targetPath, expectedFileIdentity, true);
    }

    static LiveIdentityStatus CheckLiveFileIdentity(string targetPath, string expectedFileIdentity, bool allowFileIdLookup) {
      if (String.IsNullOrEmpty(targetPath) || String.IsNullOrEmpty(expectedFileIdentity)) {
        return LiveIdentityStatus.MissingExpectedId;
      }
      string normalizedExpected = NormalizeFileIdentity(expectedFileIdentity);
      string liveFileId;
      bool targetMissing;
      bool isReparse;
      LiveIdentityStatus pathStatus;
      Exception pathError = null;
      bool gotPathId = false;
      try {
        gotPathId = TryGetLiveNtfsFileIdStrict(targetPath, normalizedExpected, out liveFileId, out targetMissing, out isReparse);
      } catch (UnauthorizedAccessException ex) {
        if (!allowFileIdLookup) throw;
        pathError = ex;
        liveFileId = null;
        targetMissing = false;
        isReparse = false;
      } catch (IOException ex) {
        if (!allowFileIdLookup) throw;
        pathError = ex;
        liveFileId = null;
        targetMissing = false;
        isReparse = false;
      }
      if (pathError == null) {
        if (!gotPathId) {
          pathStatus = targetMissing ? LiveIdentityStatus.TargetMissing : LiveIdentityStatus.Mismatch;
        } else if (String.IsNullOrEmpty(liveFileId)) {
          pathStatus = LiveIdentityStatus.Mismatch;
        } else if (String.Equals(liveFileId, normalizedExpected, StringComparison.Ordinal)) {
          return LiveIdentityStatus.Match;
        } else {
          pathStatus = LiveIdentityStatus.Mismatch;
        }
      } else {
        pathStatus = LiveIdentityStatus.Mismatch;
      }
      if (allowFileIdLookup) {
        SafeFileHandle byIdHandle;
        ByIdOpenStatus byIdStatus;
        if (TryOpenPinnedDirectoryByFileIdentity(targetPath, normalizedExpected, FILE_READ_ATTRIBUTES, out byIdHandle, out byIdStatus)) {
          using (byIdHandle) {
            return LiveIdentityStatus.Match;
          }
        }
        if (byIdStatus == ByIdOpenStatus.VolumeUnavailable) {
          throw new IOException("Target NTFS volume for File-ID " + normalizedExpected + " is currently unavailable" + FormatLastByIdOpenDetail());
        }
        if (byIdStatus == ByIdOpenStatus.BlockedReparse) {
          throw new IOException("Target directory for File-ID " + normalizedExpected + " bears reparse metadata; preserving recovery state");
        }
        if (byIdStatus != ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
          throw new IOException("Target directory for File-ID " + normalizedExpected + " returned unexpected attributes; preserving recovery state");
        }
        if (pathError != null) {
          throw pathError;
        }
      }
      return pathStatus;
    }

    // Strictly verify that the live object currently at targetPath still has
    // the exact recorded NTFS File-ID before restoring any Mandatory Integrity
    // Label. Fail closed (return false) whenever expectedFileIdentity is missing
    // or empty (e.g. legacy path-only records or .acl journals lacking File-ID),
    // when targetPath is absent (Win32 2/3/123), or when a replacement directory
    // or reparse point sits at the path; propagate transient IOException /
    // UnauthorizedAccessException from CheckLiveFileIdentity.
    static bool MatchesLiveFileIdentity(string targetPath, string expectedFileIdentity) {
      if (String.IsNullOrEmpty(targetPath) || String.IsNullOrEmpty(expectedFileIdentity)) return false;
      return CheckLiveFileIdentity(targetPath, expectedFileIdentity) == LiveIdentityStatus.Match;
    }

    static bool IsSameOrDescendant(string parent, string child) {
      string p = CanonicalTargetPath(parent);
      string c = CanonicalTargetPath(child);
      if (c == p) return true;
      string prefix = p.EndsWith("\\", StringComparison.Ordinal) ? p : p + "\\";
      return c.StartsWith(prefix, StringComparison.Ordinal);
    }

    static void EnsureDirNotReparse(string path) {
      if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        throw new IOException("Reparse point in shared sandbox state directory: " + path);
    }

    // Probe whether path exists without swallowing ERROR_ACCESS_DENIED (5) or
    // other Win32 I/O errors into "absent" (unlike .NET File.Exists/Directory.Exists).
    // Returns false ONLY when Win32 reports ERROR_FILE_NOT_FOUND (2) or
    // ERROR_PATH_NOT_FOUND (3). Uses FILE_FLAG_BACKUP_SEMANTICS so it probes
    // BOTH files and directories accurately without false ERROR_ACCESS_DENIED on dirs.
    static bool StateFileExistsOrInaccessible(string path) {
      if (String.IsNullOrEmpty(path)) return false;
      IntPtr handle = CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle != INVALID_HANDLE_VALUE) {
        CloseHandle(handle);
        return true;
      }
      int err = Marshal.GetLastWin32Error();
      return err != 2 && err != 3;
    }

    static bool HasNonNullDacl(string path) {
      return HasNonNullDacl(path, false);
    }

    static bool HasNonNullDacl(string path, bool propagateIoErrors) {
      IntPtr owner, group, dacl, sacl, sd;
      uint err = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        out owner, out group, out dacl, out sacl, out sd);
      if (err != 0) {
        if (propagateIoErrors && err != 2u && err != 3u) {
          if (err == 5u) {
            throw new UnauthorizedAccessException("Access denied inspecting shared sandbox state DACL on " + path);
          }
          throw new IOException("Failed to inspect shared sandbox state DACL on " + path + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        }
        return false;
      }
      try {
        return dacl != IntPtr.Zero;
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static bool TryGetOwnerSidPinned(string path, bool propagateIoErrors, out SecurityIdentifier ownerSid, out bool targetMissing) {
      ownerSid = null;
      targetMissing = false;
      if (String.IsNullOrEmpty(path)) {
        targetMissing = true;
        return false;
      }
      IntPtr handle = CreateFileW(
        path,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        if (openErr == 2 || openErr == 3) {
          targetMissing = true;
          return false;
        }
        if (propagateIoErrors) {
          if (openErr == 5) {
            throw new UnauthorizedAccessException("Access denied inspecting owner SID on " + path);
          }
          throw new IOException("Failed to open handle to inspect owner SID on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        return false;
      }
      try {
        return TryGetOwnerSidOnRawHandle(handle, path, propagateIoErrors, out ownerSid, out targetMissing);
      } finally {
        CloseHandle(handle);
      }
    }

    static bool TryGetOwnerSidOnHandle(SafeFileHandle workspaceHandle, bool propagateIoErrors, out SecurityIdentifier ownerSid) {
      ownerSid = null;
      if (workspaceHandle == null || workspaceHandle.IsInvalid) return false;
      bool addedRef = false;
      try {
        workspaceHandle.DangerousAddRef(ref addedRef);
        bool unusedMissing;
        return TryGetOwnerSidOnRawHandle(workspaceHandle.DangerousGetHandle(), "<pinned-workspace-handle>", propagateIoErrors, out ownerSid, out unusedMissing);
      } finally {
        if (addedRef) workspaceHandle.DangerousRelease();
      }
    }

    static bool TryGetOwnerSidOnRawHandle(IntPtr handle, string label, bool propagateIoErrors, out SecurityIdentifier ownerSid, out bool targetMissing) {
      ownerSid = null;
      targetMissing = false;
      ByHandleFileInformation info;
      if (!GetFileInformationByHandle(handle, out info)) {
        int infoErr = Marshal.GetLastWin32Error();
        if (propagateIoErrors) {
          if (infoErr == 5) {
            throw new UnauthorizedAccessException("Access denied inspecting file attributes for owner SID on " + label);
          }
          throw new IOException("Failed to inspect file attributes for owner SID on " + label + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        return false;
      }
      if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
      IntPtr ownerPtr, groupPtr, daclPtr, saclPtr, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
        out ownerPtr, out groupPtr, out daclPtr, out saclPtr, out sd);
      if (err != 0) {
        if (err == 2u || err == 3u) {
          targetMissing = true;
          return false;
        }
        if (propagateIoErrors) {
          if (err == 5u) {
            throw new UnauthorizedAccessException("Access denied reading owner SID on " + label);
          }
          throw new IOException("Failed to read owner SID on " + label + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        }
        return false;
      }
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr)) return false;
        ownerSid = new SecurityIdentifier(ownerPtr);
        return true;
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static SecurityIdentifier GetOwnerSid(string path) {
      SecurityIdentifier owner;
      bool targetMissing;
      return TryGetOwnerSidPinned(path, false, out owner, out targetMissing) ? owner : null;
    }

    static uint ExpandGenericFileRights(uint mask) {
      uint expanded = mask;
      if ((mask & GENERIC_ALL) != 0) expanded |= FILE_ALL_ACCESS;
      if ((mask & GENERIC_READ) != 0) expanded |= FILE_GENERIC_READ;
      if ((mask & GENERIC_WRITE) != 0) expanded |= FILE_GENERIC_WRITE;
      if ((mask & GENERIC_EXECUTE) != 0) expanded |= FILE_GENERIC_EXECUTE;
      return expanded;
    }

    static bool IsBroadUntrustedSid(SecurityIdentifier sid) {
      if (sid == null) return true;
      string value = sid.Value;
      if (String.IsNullOrEmpty(value)) return true;
      if (String.Equals(value, "S-1-15-2-1", StringComparison.OrdinalIgnoreCase) ||
          String.Equals(value, "S-1-15-2-2", StringComparison.OrdinalIgnoreCase) ||
          value.StartsWith("S-1-15-", StringComparison.OrdinalIgnoreCase)) {
        return true;
      }
      return sid.IsWellKnown(WellKnownSidType.WorldSid) ||
        sid.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) ||
        sid.IsWellKnown(WellKnownSidType.BuiltinUsersSid) ||
        sid.IsWellKnown(WellKnownSidType.AnonymousSid) ||
        sid.IsWellKnown(WellKnownSidType.RestrictedCodeSid) ||
        sid.IsWellKnown(WellKnownSidType.InteractiveSid) ||
        sid.IsWellKnown(WellKnownSidType.NetworkSid) ||
        sid.IsWellKnown(WellKnownSidType.BatchSid) ||
        sid.IsWellKnown(WellKnownSidType.CreatorOwnerSid) ||
        sid.IsWellKnown(WellKnownSidType.CreatorGroupSid) ||
        String.Equals(value, "S-1-3-4", StringComparison.OrdinalIgnoreCase) ||
        String.Equals(value, "S-1-5-33", StringComparison.OrdinalIgnoreCase);
    }

    static bool IsRestrictiveOwnerRightsMask(uint rawMask) {
      uint expanded = ExpandGenericFileRights(rawMask);
      if ((expanded & OWNER_RIGHTS_FORBIDDEN_MASK) != 0) return false;
      uint specificAndStandard = expanded & 0x0FFFFFFFu;
      uint allowedMask = unchecked((uint)AuthorizedUserStateFileRights);
      return (specificAndStandard & ~allowedMask) == 0;
    }

    static bool IsPrivilegedOrWorkspaceOwner(SecurityIdentifier candidateSid, string workspacePath) {
      return IsPrivilegedOrWorkspaceOwner(candidateSid, workspacePath, false);
    }

    static bool IsPrivilegedOrWorkspaceOwner(SecurityIdentifier candidateSid, string workspacePath, bool propagateIoErrors) {
      if (candidateSid == null) return false;
      if (candidateSid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
          candidateSid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) {
        return true;
      }
      if (!String.IsNullOrEmpty(workspacePath)) {
        SecurityIdentifier workspaceOwner;
        bool targetMissing;
        if (TryGetOwnerSidPinned(workspacePath, propagateIoErrors, out workspaceOwner, out targetMissing) &&
            workspaceOwner != null && IsTrustedWorkspaceOwnerSid(workspaceOwner, propagateIoErrors) && candidateSid.Equals(workspaceOwner)) {
          return true;
        }
      }
      return false;
    }

    static bool IsPrivilegedOrWorkspaceOwnerOnHandle(SecurityIdentifier candidateSid, SafeFileHandle workspaceHandle, bool propagateIoErrors) {
      if (candidateSid == null) return false;
      if (candidateSid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
          candidateSid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) {
        return true;
      }
      if (workspaceHandle != null && !workspaceHandle.IsInvalid) {
        SecurityIdentifier workspaceOwner;
        if (TryGetOwnerSidOnHandle(workspaceHandle, propagateIoErrors, out workspaceOwner) &&
            workspaceOwner != null && IsTrustedWorkspaceOwnerSid(workspaceOwner, propagateIoErrors) && candidateSid.Equals(workspaceOwner)) {
          return true;
        }
      }
      return false;
    }

    static bool SidMatchesAny(IntPtr sid, List<IntPtr> targets) {
      for (int i = 0; i < targets.Count; ++i) {
        if (EqualSid(sid, targets[i])) return true;
      }
      return false;
    }

    const int ERROR_NONE_MAPPED = 1332;

    // Identify non-well-known account/domain SIDs (S-1-5-21-*) while explicitly
    // excluding well-known, local, creator, logon (S-1-5-5-*), NT Service
    // (S-1-5-80-*), and AppContainer/capability (S-1-15-*) SIDs.
    static bool IsDomainOrAccountSid(SecurityIdentifier sid) {
      if (sid == null) return false;
      string value = sid.Value;
      if (String.IsNullOrEmpty(value)) return false;
      if (value.StartsWith("S-1-1-", StringComparison.OrdinalIgnoreCase) ||
          value.StartsWith("S-1-2-", StringComparison.OrdinalIgnoreCase) ||
          value.StartsWith("S-1-3-", StringComparison.OrdinalIgnoreCase) ||
          value.StartsWith("S-1-5-5-", StringComparison.OrdinalIgnoreCase) ||
          value.StartsWith("S-1-5-80-", StringComparison.OrdinalIgnoreCase) ||
          value.StartsWith("S-1-15-", StringComparison.OrdinalIgnoreCase)) {
        return false;
      }
      return value.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) ||
        value.StartsWith("S-1-12-1-", StringComparison.OrdinalIgnoreCase);
    }

    static bool TryLookupSidNameUse(IntPtr sidPtr, out int sidUse) {
      return TryLookupSidNameUse(sidPtr, false, out sidUse);
    }

    // Microsoft documents that LookupAccountSidW returns ERROR_NONE_MAPPED (1332)
    // on a domain/network timeout as well as for unmapped SIDs. When
    // propagateTransientErrors is true (strict state-file DACL publication in
    // EnumerateWorkspaceAuthorizedUserSids / BuildStateFileSecurity* /
    // SaveSharedState):
    //   - ANY transient Win32/RPC failure (e.g. 5, 1311, 1722) throws IOException.
    //   - ERROR_NONE_MAPPED (1332) on a non-well-known account/domain SID
    //     (S-1-5-21-*) ALSO throws IOException fail-closed so an authorized domain
    //     user is NEVER silently omitted from a newly published state-file DACL!
    //   - ERROR_NONE_MAPPED (1332) on non-domain/well-known/logon/service/
    //     AppContainer SIDs returns false cleanly.
    // When propagateTransientErrors is false (conservative DENY-ACE checks /
    // incoming untrusted state-file validation), returns false fail-closed.
    static bool TryLookupSidNameUse(IntPtr sidPtr, bool propagateTransientErrors, out int sidUse) {
      sidUse = 0;
      if (sidPtr == IntPtr.Zero || !IsValidSid(sidPtr)) return false;
      uint nameLen = 256;
      uint domainLen = 256;
      var name = new StringBuilder((int)nameLen);
      var domain = new StringBuilder((int)domainLen);
      if (LookupAccountSidW(null, sidPtr, name, ref nameLen, domain, ref domainLen, out sidUse)) {
        return true;
      }
      int err = Marshal.GetLastWin32Error();
      if (err == 122 && nameLen > 0 && nameLen <= 4096 && domainLen > 0 && domainLen <= 4096) {
        name = new StringBuilder((int)nameLen);
        domain = new StringBuilder((int)domainLen);
        if (LookupAccountSidW(null, sidPtr, name, ref nameLen, domain, ref domainLen, out sidUse)) {
          return true;
        }
        err = Marshal.GetLastWin32Error();
      }
      if (err == ERROR_NONE_MAPPED) {
        if (propagateTransientErrors) {
          var sid = new SecurityIdentifier(sidPtr);
          if (IsDomainOrAccountSid(sid)) {
            throw new IOException("LookupAccountSidW returned ERROR_NONE_MAPPED (1332) for domain/account SID " + sid.Value + " (possible domain lookup timeout); failing closed to preserve authorized state-file DACL grants", new Win32Exception(err));
          }
        }
        return false;
      }
      if (propagateTransientErrors) {
        throw new IOException("Transient LookupAccountSidW error (" + err + ") resolving SID: " + new Win32Exception(err).Message, new Win32Exception(err));
      }
      return false;
    }

    static bool TryLookupSidNameUse(IntPtr sidPtr, bool propagateTransientErrors, bool allowNoneMappedForVerifiedSandboxSid, out int sidUse) {
      if (!allowNoneMappedForVerifiedSandboxSid) {
        return TryLookupSidNameUse(sidPtr, propagateTransientErrors, out sidUse);
      }
      sidUse = 0;
      if (sidPtr == IntPtr.Zero || !IsValidSid(sidPtr)) return false;
      uint nameLen = 256;
      uint domainLen = 256;
      var name = new StringBuilder((int)nameLen);
      var domain = new StringBuilder((int)domainLen);
      if (LookupAccountSidW(null, sidPtr, name, ref nameLen, domain, ref domainLen, out sidUse)) {
        return true;
      }
      int err = Marshal.GetLastWin32Error();
      if (err == 122 && nameLen > 0 && nameLen <= 4096 && domainLen > 0 && domainLen <= 4096) {
        name = new StringBuilder((int)nameLen);
        domain = new StringBuilder((int)domainLen);
        if (LookupAccountSidW(null, sidPtr, name, ref nameLen, domain, ref domainLen, out sidUse)) {
          return true;
        }
        err = Marshal.GetLastWin32Error();
      }
      if (err == ERROR_NONE_MAPPED) {
        return false;
      }
      if (propagateTransientErrors) {
        throw new IOException("Transient LookupAccountSidW error (" + err + ") resolving SID: " + new Win32Exception(err).Message, new Win32Exception(err));
      }
      return false;
    }

    static bool IsIndividualUserSid(IntPtr sidPtr) {
      if (sidPtr == IntPtr.Zero || !IsValidSid(sidPtr)) return false;
      var sid = new SecurityIdentifier(sidPtr);
      if (IsBroadUntrustedSid(sid)) return false;
      int sidUse;
      return TryLookupSidNameUse(sidPtr, out sidUse) && sidUse == SidTypeUser;
    }

    static bool IsIndividualUserSid(IntPtr sidPtr, bool propagateTransientErrors) {
      if (!propagateTransientErrors) return IsIndividualUserSid(sidPtr);
      if (sidPtr == IntPtr.Zero || !IsValidSid(sidPtr)) return false;
      var sid = new SecurityIdentifier(sidPtr);
      if (IsBroadUntrustedSid(sid)) return false;
      int sidUse;
      return TryLookupSidNameUse(sidPtr, true, out sidUse) && sidUse == SidTypeUser;
    }

    static bool IsDifferentIndividualUserSid(IntPtr aceSidPtr, IntPtr candidateSidPtr) {
      if (aceSidPtr == IntPtr.Zero || candidateSidPtr == IntPtr.Zero) return false;
      if (!IsValidSid(aceSidPtr) || !IsValidSid(candidateSidPtr)) return false;
      if (EqualSid(aceSidPtr, candidateSidPtr)) return false;
      var aceSid = new SecurityIdentifier(aceSidPtr);
      if (IsBroadUntrustedSid(aceSid)) return false;
      int sidUse;
      return TryLookupSidNameUse(aceSidPtr, out sidUse) && sidUse == SidTypeUser;
    }

    static bool IsDifferentIndividualUserSid(IntPtr aceSidPtr, IntPtr candidateSidPtr, bool propagateTransientErrors) {
      if (!propagateTransientErrors) return IsDifferentIndividualUserSid(aceSidPtr, candidateSidPtr);
      if (aceSidPtr == IntPtr.Zero || candidateSidPtr == IntPtr.Zero) return false;
      if (!IsValidSid(aceSidPtr) || !IsValidSid(candidateSidPtr)) return false;
      if (EqualSid(aceSidPtr, candidateSidPtr)) return false;
      var aceSid = new SecurityIdentifier(aceSidPtr);
      if (IsBroadUntrustedSid(aceSid)) return false;
      int sidUse;
      return TryLookupSidNameUse(aceSidPtr, true, out sidUse) && sidUse == SidTypeUser;
    }

    static bool IsIndividualUserSid(SecurityIdentifier sid) {
      if (sid == null || IsBroadUntrustedSid(sid)) return false;
      using (var r = new Resources()) {
        return IsIndividualUserSid(r.Sid(sid));
      }
    }

    static bool IsIndividualUserSid(SecurityIdentifier sid, bool propagateTransientErrors) {
      if (!propagateTransientErrors) return IsIndividualUserSid(sid);
      if (sid == null || IsBroadUntrustedSid(sid)) return false;
      using (var r = new Resources()) {
        return IsIndividualUserSid(r.Sid(sid), true);
      }
    }

    static bool IsTrustedWorkspaceOwnerSid(SecurityIdentifier ownerSid) {
      if (ownerSid == null) return false;
      if (ownerSid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
          ownerSid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) {
        return true;
      }
      return IsIndividualUserSid(ownerSid);
    }

    static bool IsTrustedWorkspaceOwnerSid(SecurityIdentifier ownerSid, bool propagateTransientErrors) {
      if (!propagateTransientErrors) return IsTrustedWorkspaceOwnerSid(ownerSid);
      if (ownerSid == null) return false;
      if (ownerSid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
          ownerSid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) {
        return true;
      }
      return IsIndividualUserSid(ownerSid, true);
    }

    // Enumerate all non-broad individual user SIDs (SidTypeUser) explicitly
    // authorized by workspacePath's DACL (each verified through
    // WorkspaceAuthorizesUserSid so group DENY fail-closed, non-NULL DACL,
    // non-reparse, and >= ReadAndExecute guarantees hold). Propagates transient
    // LookupAccountSidW, ERROR_NONE_MAPPED (1332) on domain/account SIDs
    // (S-1-5-21-*), and Win32 ACL I/O failures fail-closed (IOException /
    // UnauthorizedAccessException) so an authorized user is NEVER silently
    // omitted from a newly published state-file DACL; skips verified own active
    // synthetic sandbox SIDs, non-domain well-known SIDs, or genuinely absent
    // workspace (2/3).
    static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSids(string workspacePath) {
      return EnumerateWorkspaceAuthorizedUserSids(workspacePath, null);
    }

    static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSids(string workspacePath, List<SecurityIdentifier> activeTrustedSandboxSids) {
      var authorized = new List<SecurityIdentifier>();
      if (String.IsNullOrEmpty(workspacePath)) return authorized;
      List<SecurityIdentifier> ownSandboxSids = CollectOwnActiveSandboxSids(workspacePath, CurrentUserSid());
      var candidates = new List<SecurityIdentifier>();
      IntPtr handle = CreateFileW(
        workspacePath,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        if (openErr == 2 || openErr == 3) return authorized;
        if (openErr == 5) {
          throw new UnauthorizedAccessException("Access denied enumerating authorized workspace users on " + workspacePath);
        }
        throw new IOException("Failed to open workspace handle to enumerate authorized users on " + workspacePath + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
      }
      try {
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (infoErr == 5) {
            throw new UnauthorizedAccessException("Access denied reading workspace attributes while enumerating authorized users on " + workspacePath);
          }
          throw new IOException("Failed to read workspace attributes while enumerating authorized users on " + workspacePath + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return authorized;
        IntPtr ownerPtr, groupPtr, daclPtr, saclPtr, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          out ownerPtr, out groupPtr, out daclPtr, out saclPtr, out sd);
        if (err != 0) {
          if (err == 5u) {
            throw new UnauthorizedAccessException("Access denied reading workspace security descriptor while enumerating authorized users on " + workspacePath);
          }
          throw new IOException("Failed to read workspace security descriptor while enumerating authorized users on " + workspacePath + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        }
        try {
          if (daclPtr == IntPtr.Zero) return authorized;
          AclSizeInfo aclInfo;
          if (!GetAclInformation(daclPtr, out aclInfo, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
            int aclErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to inspect workspace DACL while enumerating authorized users on " + workspacePath + ": " + new Win32Exception(aclErr).Message, new Win32Exception(aclErr));
          }
          for (uint i = 0; i < aclInfo.AceCount; ++i) {
            IntPtr acePtr;
            if (!GetAce(daclPtr, i, out acePtr)) {
              int aceErr = Marshal.GetLastWin32Error();
              throw new IOException("Failed to read workspace DACL ACE while enumerating authorized users on " + workspacePath + ": " + new Win32Exception(aceErr).Message, new Win32Exception(aceErr));
            }
            AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
            if ((header.AceFlags & INHERIT_ONLY_ACE) != 0) continue;
            if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16) continue;
            IntPtr aceSidPtr = new IntPtr(acePtr.ToInt64() + 8);
            if (!IsValidSid(aceSidPtr)) continue;
            var candidateSid = new SecurityIdentifier(aceSidPtr);
            if (IsBroadUntrustedSid(candidateSid)) continue;
            if (candidateSid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                candidateSid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) continue;
            if (ownSandboxSids != null && SidInList(candidateSid, ownSandboxSids)) continue;
            if (SidInList(candidateSid, candidates)) continue;
            if (activeTrustedSandboxSids != null && SidInList(candidateSid, activeTrustedSandboxSids)) {
              int knownSidUse;
              if (!TryLookupSidNameUse(aceSidPtr, true, true, out knownSidUse)) continue;
              if (knownSidUse != SidTypeUser) continue;
              candidates.Add(candidateSid);
              continue;
            }
            if (!IsIndividualUserSid(aceSidPtr, true)) continue;
            candidates.Add(candidateSid);
          }
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      } finally {
        CloseHandle(handle);
      }
      for (int i = 0; i < candidates.Count; ++i) {
        if (WorkspaceAuthorizesUserSid(workspacePath, candidates[i], true)) {
          authorized.Add(candidates[i]);
        }
      }
      return authorized;
    }

    // Verify via a pinned non-reparse handle to workspacePath that candidateSid
    // is a non-broad principal explicitly authorized on workspacePath (either
    // SYSTEM, Administrators, workspaceOwner, or an individual SidTypeUser
    // account granted ReadAndExecute via an explicit non-inherit-only Allow ACE
    // with no overriding Deny ACE). Fails closed on ANY AccessDenied ACE whose
    // trustee is NOT provably a strictly different individual user account
    // (SidTypeUser), as well as reparse points, NULL DACLs, unknown/callback
    // ACEs, and broad groups.
    static bool WorkspaceAuthorizesUserSid(string workspacePath, SecurityIdentifier candidateSid) {
      return WorkspaceAuthorizesUserSid(workspacePath, candidateSid, false);
    }

    static bool WorkspaceAuthorizesUserSid(string workspacePath, SecurityIdentifier candidateSid, bool propagateIoErrors) {
      if (String.IsNullOrEmpty(workspacePath) || candidateSid == null) return false;
      if (IsBroadUntrustedSid(candidateSid)) return false;
      IntPtr handle = CreateFileW(
        workspacePath,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        if (propagateIoErrors) {
          int openErr = Marshal.GetLastWin32Error();
          if (openErr != 2 && openErr != 3) {
            if (openErr == 5) {
              throw new UnauthorizedAccessException("Access denied inspecting workspace ACL on " + workspacePath);
            }
            throw new IOException("Failed to open workspace handle for ACL inspection on " + workspacePath + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          }
        }
        return false;
      }
      try {
        return WorkspaceAuthorizesUserSidOnRawHandle(handle, workspacePath, candidateSid, propagateIoErrors);
      } finally {
        CloseHandle(handle);
      }
    }

    // Validate candidateSid authorization directly on an ALREADY-PINNED
    // workspace SafeFileHandle (e.g. returned by OpenFileById after a same-volume
    // rename or drive reassignment) via GetSecurityInfo so multi-account state
    // files never fail ACE validation against a missing oldPath or null!
    static bool WorkspaceAuthorizesUserSidOnHandle(SafeFileHandle workspaceHandle, SecurityIdentifier candidateSid) {
      return WorkspaceAuthorizesUserSidOnHandle(workspaceHandle, candidateSid, false);
    }

    static bool WorkspaceAuthorizesUserSidOnHandle(SafeFileHandle workspaceHandle, SecurityIdentifier candidateSid, bool propagateIoErrors) {
      if (workspaceHandle == null || workspaceHandle.IsInvalid || candidateSid == null) return false;
      if (IsBroadUntrustedSid(candidateSid)) return false;
      bool addedRef = false;
      try {
        workspaceHandle.DangerousAddRef(ref addedRef);
        return WorkspaceAuthorizesUserSidOnRawHandle(workspaceHandle.DangerousGetHandle(), "<pinned-workspace-handle>", candidateSid, propagateIoErrors);
      } finally {
        if (addedRef) workspaceHandle.DangerousRelease();
      }
    }

    static bool WorkspaceAuthorizesUserSidOnRawHandle(IntPtr handle, string workspaceLabel, SecurityIdentifier candidateSid, bool propagateIoErrors) {
      if (handle == IntPtr.Zero || handle == INVALID_HANDLE_VALUE || candidateSid == null) return false;
      if (IsBroadUntrustedSid(candidateSid)) return false;
      try {
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) {
          if (propagateIoErrors) {
            int infoErr = Marshal.GetLastWin32Error();
            if (infoErr == 5) {
              throw new UnauthorizedAccessException("Access denied reading workspace attributes on " + workspaceLabel);
            }
            throw new IOException("Failed to inspect workspace attributes on " + workspaceLabel + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
          }
          return false;
        }
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
        IntPtr ownerPtr, groupPtr, daclPtr, saclPtr, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          out ownerPtr, out groupPtr, out daclPtr, out saclPtr, out sd);
        if (err != 0) {
          if (propagateIoErrors && err != 2u && err != 3u) {
            if (err == 5u) {
              throw new UnauthorizedAccessException("Access denied reading workspace security descriptor on " + workspaceLabel);
            }
            throw new IOException("Failed to read workspace security descriptor on " + workspaceLabel + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
          }
          return false;
        }
        try {
          if (candidateSid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
              candidateSid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) {
            return true;
          }
          if (ownerPtr != IntPtr.Zero && IsValidSid(ownerPtr)) {
            var ownerSid = new SecurityIdentifier(ownerPtr);
            if (candidateSid.Equals(ownerSid)) {
              bool ownerIsUser = propagateIoErrors ? IsIndividualUserSid(ownerPtr, true) : IsIndividualUserSid(ownerPtr);
              if (ownerIsUser) return true;
            }
          }
          if (daclPtr == IntPtr.Zero) return false;
          AclSizeInfo aclInfo;
          if (!GetAclInformation(daclPtr, out aclInfo, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
            if (propagateIoErrors) {
              int aclErr = Marshal.GetLastWin32Error();
              throw new IOException("Failed to inspect workspace DACL entries on " + workspaceLabel + ": " + new Win32Exception(aclErr).Message, new Win32Exception(aclErr));
            }
            return false;
          }
          uint requiredMask = ExpandGenericFileRights(unchecked((uint)FileSystemRights.ReadAndExecute));
          uint granted = 0u;
          using (var r = new Resources()) {
            IntPtr candidatePtr = r.Sid(candidateSid);
            if (propagateIoErrors) {
              if (!IsIndividualUserSid(candidatePtr, true)) return false;
            } else {
              if (!IsIndividualUserSid(candidatePtr)) return false;
            }
            var denyTargets = new List<IntPtr>(4);
            denyTargets.Add(candidatePtr);
            denyTargets.Add(r.Sid(new SecurityIdentifier(WellKnownSidType.WorldSid, null)));
            denyTargets.Add(r.Sid(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null)));
            denyTargets.Add(r.Sid(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null)));
            for (uint i = 0; i < aclInfo.AceCount; ++i) {
              IntPtr acePtr;
              if (!GetAce(daclPtr, i, out acePtr)) {
                if (propagateIoErrors) {
                  int aceErr = Marshal.GetLastWin32Error();
                  throw new IOException("Failed to read workspace DACL ACE on " + workspaceLabel + ": " + new Win32Exception(aceErr).Message, new Win32Exception(aceErr));
                }
                return false;
              }
              AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
              if ((header.AceFlags & INHERIT_ONLY_ACE) != 0) continue;
              if (header.AceSize < 16) return false;
              if (header.AceType != ACCESS_ALLOWED_ACE_TYPE && header.AceType != ACCESS_DENIED_ACE_TYPE) return false;
              IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
              if (!IsValidSid(aceSid)) return false;
              uint aceMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
              if (header.AceType == ACCESS_DENIED_ACE_TYPE) {
                if ((aceMask & (requiredMask & ~granted)) != 0) {
                  if (SidMatchesAny(aceSid, denyTargets) || !IsDifferentIndividualUserSid(aceSid, candidatePtr, propagateIoErrors)) {
                    return false;
                  }
                }
              } else if (EqualSid(aceSid, candidatePtr)) {
                granted |= aceMask;
                if ((granted & requiredMask) == requiredMask) return true;
              }
            }
          }
          return (granted & requiredMask) == requiredMask;
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      } catch (UnauthorizedAccessException) {
        if (propagateIoErrors) throw;
        return false;
      } catch (IOException) {
        if (propagateIoErrors) throw;
        return false;
      } catch (Exception) {
        return false;
      }
    }

    static SecurityIdentifier CurrentUserSid() {
      try {
        using (var identity = WindowsIdentity.GetCurrent()) {
          return identity != null ? identity.User : null;
        }
      } catch (Exception) {
        return null;
      }
    }

    static bool IsCurrentProcessAdminOrSystem() {
      try {
        using (var identity = WindowsIdentity.GetCurrent()) {
          if (identity == null) return false;
          var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
          if (identity.User != null && identity.User.Equals(systemSid)) return true;
          var principal = new WindowsPrincipal(identity);
          return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
      } catch (Exception) {
        return false;
      }
    }

    static SecurityIdentifier TargetAdminOwnerSid() {
      var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
      SecurityIdentifier current = CurrentUserSid();
      if (current != null && current.Equals(systemSid)) return systemSid;
      return new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
    }

    static void SetDirectoryOwnerPinned(string dirPath, SecurityIdentifier ownerSid) {
      IntPtr handle = CreateFileW(
        dirPath,
        READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        throw new IOException("Failed to open shared sandbox grants directory for owner assignment: " + dirPath + " (" + new Win32Exception(openErr).Message + ")", new Win32Exception(openErr));
      }
      try {
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to inspect shared sandbox grants directory attributes for owner assignment: " + dirPath + " (" + new Win32Exception(infoErr).Message + ")", new Win32Exception(infoErr));
        }
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in shared sandbox state directory: " + dirPath);
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
          throw new IOException("Shared sandbox grants path is not a directory: " + dirPath);
        byte[] sidBytes = new byte[ownerSid.BinaryLength];
        ownerSid.GetBinaryForm(sidBytes, 0);
        IntPtr sidPtr = Marshal.AllocHGlobal(sidBytes.Length);
        try {
          Marshal.Copy(sidBytes, 0, sidPtr, sidBytes.Length);
          uint err = SetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
            sidPtr, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
          if (err != 0)
            throw new IOException("Failed to assign admin owner on shared sandbox grants directory: " + dirPath + " (" + new Win32Exception((int)err).Message + ")", new Win32Exception((int)err));
        } finally {
          Marshal.FreeHGlobal(sidPtr);
        }
      } finally {
        CloseHandle(handle);
      }
    }

    static DirectorySecurity BuildUserGrantsDirSecurity(SecurityIdentifier currentUserSid) {
      if (currentUserSid == null)
        throw new IOException("Current user SID is unavailable for per-user sandbox grants directory");
      var ds = new DirectorySecurity();
      ds.SetAccessRuleProtection(true, false);
      var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
      var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
      ds.AddAccessRule(new FileSystemAccessRule(
        systemSid,
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None,
        AccessControlType.Allow));
      ds.AddAccessRule(new FileSystemAccessRule(
        adminsSid,
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None,
        AccessControlType.Allow));
      if (!currentUserSid.Equals(systemSid) && !currentUserSid.Equals(adminsSid)) {
        ds.AddAccessRule(new FileSystemAccessRule(
          currentUserSid,
          FileSystemRights.FullControl,
          InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
          PropagationFlags.None,
          AccessControlType.Allow));
      }
      return ds;
    }

    static void VerifyUserGrantsDirectorySecurity(string dir) {
      SecurityIdentifier currentUserSid = CurrentUserSid();
      if (currentUserSid == null)
        throw new IOException("Current user SID is unavailable for per-user sandbox grants directory verification: " + dir);
      IntPtr handle = CreateFileW(
        dir,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        throw new IOException("Failed to open per-user sandbox grants directory for security verification: " + dir + " (" + new Win32Exception(openErr).Message + ")", new Win32Exception(openErr));
      }
      try {
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to inspect per-user sandbox grants directory attributes: " + dir + " (" + new Win32Exception(infoErr).Message + ")", new Win32Exception(infoErr));
        }
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in per-user sandbox grants directory: " + dir);
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
          throw new IOException("Per-user sandbox grants path is not a directory: " + dir);
        IntPtr ownerPtr, groupPtr, daclPtr, saclPtr, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          out ownerPtr, out groupPtr, out daclPtr, out saclPtr, out sd);
        if (err != 0)
          throw new IOException("Failed to inspect per-user sandbox grants directory owner/DACL: " + dir + " (" + new Win32Exception((int)err).Message + ")", new Win32Exception((int)err));
        try {
          if (daclPtr == IntPtr.Zero)
            throw new IOException("Per-user sandbox grants directory has a NULL DACL: " + dir);
          if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
            throw new IOException("Per-user sandbox grants directory has an invalid owner SID: " + dir);
          var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
          var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
          var ownerSid = new SecurityIdentifier(ownerPtr);
          bool trustedOwner = ownerSid.Equals(systemSid) ||
            ownerSid.Equals(adminsSid) ||
            ownerSid.Equals(currentUserSid);
          if (!trustedOwner) {
            throw new IOException("Per-user sandbox grants directory must be owned by SYSTEM, Administrators, or current user (got " + ownerSid.Value + "): " + dir);
          }
          AclSizeInfo aclInfo;
          if (!GetAclInformation(daclPtr, out aclInfo, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
            int e = Marshal.GetLastWin32Error();
            throw new IOException("Failed to inspect per-user sandbox grants directory DACL entries: " + new Win32Exception(e).Message, new Win32Exception(e));
          }
          for (uint i = 0; i < aclInfo.AceCount; ++i) {
            IntPtr acePtr;
            if (!GetAce(daclPtr, i, out acePtr)) {
              int e = Marshal.GetLastWin32Error();
              throw new IOException("Failed to read per-user sandbox grants directory ACE: " + new Win32Exception(e).Message, new Win32Exception(e));
            }
            AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
            if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
            if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
              throw new IOException("Per-user sandbox grants directory contains unsupported ACE type (" + header.AceType.ToString(CultureInfo.InvariantCulture) + "): " + dir);
            IntPtr aceSidPtr = new IntPtr(acePtr.ToInt64() + 8);
            if (!IsValidSid(aceSidPtr))
              throw new IOException("Per-user sandbox grants directory contains an invalid trustee SID: " + dir);
            var sid = new SecurityIdentifier(aceSidPtr);
            uint mask = unchecked((uint)Marshal.ReadInt32(acePtr, 4));
            if (sid.Equals(systemSid) || sid.Equals(adminsSid) || sid.Equals(currentUserSid)) continue;
            if ((mask & SHARED_DIR_ANY_WRITE_MASK) != 0) {
              throw new IOException("Per-user sandbox grants directory permits write/modify/admin/delete rights to untrusted trustee " + sid.Value + ": " + dir);
            }
          }
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      } finally {
        CloseHandle(handle);
      }
    }

    static bool SidInList(SecurityIdentifier candidate, List<SecurityIdentifier> allowed) {
      if (candidate == null) return false;
      for (int i = 0; i < allowed.Count; ++i) {
        if (candidate.Equals(allowed[i])) return true;
      }
      return false;
    }

    static List<SecurityIdentifier> TrustedStateSids(string workspacePath, out bool workspaceOwnerUnavailable) {
      return TrustedStateSids(workspacePath, out workspaceOwnerUnavailable, false);
    }

    static List<SecurityIdentifier> TrustedStateSids(string workspacePath, out bool workspaceOwnerUnavailable, bool propagateIoErrors) {
      workspaceOwnerUnavailable = false;
      var sids = new List<SecurityIdentifier>();
      sids.Add(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
      sids.Add(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
      SecurityIdentifier currentUser = CurrentUserSid();
      if (currentUser != null && !SidInList(currentUser, sids)) sids.Add(currentUser);
      if (!String.IsNullOrEmpty(workspacePath)) {
        SecurityIdentifier workspaceOwner;
        bool targetMissing;
        bool gotOwner = TryGetOwnerSidPinned(workspacePath, propagateIoErrors, out workspaceOwner, out targetMissing);
        if (!targetMissing) {
          if (!gotOwner || workspaceOwner == null) {
            workspaceOwnerUnavailable = true;
          } else if (IsTrustedWorkspaceOwnerSid(workspaceOwner, propagateIoErrors)) {
            if (!SidInList(workspaceOwner, sids)) {
              sids.Add(workspaceOwner);
            }
          }
        }
      }
      return sids;
    }

    static List<SecurityIdentifier> TrustedStateSidsOnHandle(SafeFileHandle workspaceHandle, out bool workspaceOwnerUnavailable, bool propagateIoErrors) {
      workspaceOwnerUnavailable = false;
      var sids = new List<SecurityIdentifier>();
      sids.Add(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
      sids.Add(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
      SecurityIdentifier currentUser = CurrentUserSid();
      if (currentUser != null && !SidInList(currentUser, sids)) sids.Add(currentUser);
      if (workspaceHandle != null && !workspaceHandle.IsInvalid) {
        SecurityIdentifier workspaceOwner;
        bool gotOwner = TryGetOwnerSidOnHandle(workspaceHandle, propagateIoErrors, out workspaceOwner);
        if (!gotOwner || workspaceOwner == null) {
          workspaceOwnerUnavailable = true;
        } else if (IsTrustedWorkspaceOwnerSid(workspaceOwner, propagateIoErrors)) {
          if (!SidInList(workspaceOwner, sids)) {
            sids.Add(workspaceOwner);
          }
        }
      }
      return sids;
    }

    static FileSecurity BuildStateFileSecurity(string workspacePath) {
      return BuildStateFileSecurity(workspacePath, true, null);
    }

    static FileSecurity BuildStateFileSecurity(string workspacePath, bool includeWorkspaceAuthorizedUsers) {
      return BuildStateFileSecurity(workspacePath, includeWorkspaceAuthorizedUsers, null);
    }

    static FileSecurity BuildStateFileSecurity(string workspacePath, bool includeWorkspaceAuthorizedUsers, List<SecurityIdentifier> activeTrustedSandboxSids) {
      var fs = new FileSecurity();
      fs.SetAccessRuleProtection(true, false);
      bool unused;
      List<SecurityIdentifier> trusted = TrustedStateSids(workspacePath, out unused, includeWorkspaceAuthorizedUsers);
      var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
      var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
      SecurityIdentifier currentUser = CurrentUserSid();
      SecurityIdentifier trustedWorkspaceOwner = null;
      if (!String.IsNullOrEmpty(workspacePath)) {
        SecurityIdentifier ownerCandidate;
        bool ownerMissing;
        if (TryGetOwnerSidPinned(workspacePath, includeWorkspaceAuthorizedUsers, out ownerCandidate, out ownerMissing) &&
            IsTrustedWorkspaceOwnerSid(ownerCandidate, includeWorkspaceAuthorizedUsers)) {
          trustedWorkspaceOwner = ownerCandidate;
        }
      }
      // On machine-wide %ProgramData% state files (includeWorkspaceAuthorizedUsers == true),
      // grant FullControl ONLY to SYSTEM, Administrators, and a verified trusted
      // workspaceOwner (SYSTEM, Administrators, or SidTypeUser). A joining non-owner
      // standard user (currentUser != trustedWorkspaceOwner) receives strictly
      // AuthorizedUserStateFileRights (NO ChangePermissions/WRITE_DAC, NO
      // TakeOwnership/WRITE_OWNER, NO FullControl) — AND an explicit OWNER RIGHTS
      // (S-1-3-4) Allow ACE with strictly AuthorizedUserStateFileRights replaces
      // Windows's implicit object-owner READ_CONTROL | WRITE_DAC privilege so a
      // joining non-owner creator cannot rewrite the replacement file's DACL while
      // explicit FullControl ACEs for SYSTEM, Administrators, and trustedWorkspaceOwner
      // remain completely intact.
      if (includeWorkspaceAuthorizedUsers) {
        fs.AddAccessRule(new FileSystemAccessRule(
          OwnerRightsSid,
          AuthorizedUserStateFileRights,
          AccessControlType.Allow));
      }
      var granted = new List<SecurityIdentifier>();
      for (int i = 0; i < trusted.Count; ++i) {
        SecurityIdentifier sid = trusted[i];
        bool isAdminOrSystem = sid.Equals(systemSid) || sid.Equals(adminsSid);
        bool isTrustedOwner = trustedWorkspaceOwner != null && sid.Equals(trustedWorkspaceOwner);
        bool isCurrentUser = currentUser != null && sid.Equals(currentUser);
        if (!isAdminOrSystem && !isTrustedOwner && !isCurrentUser) continue;
        if (!includeWorkspaceAuthorizedUsers && !isAdminOrSystem && !isCurrentUser) continue;
        if (SidInList(sid, granted)) continue;
        bool grantFullControl =
          !includeWorkspaceAuthorizedUsers ||
          isAdminOrSystem ||
          isTrustedOwner;
        fs.AddAccessRule(new FileSystemAccessRule(
          sid,
          grantFullControl ? FileSystemRights.FullControl : AuthorizedUserStateFileRights,
          AccessControlType.Allow));
        granted.Add(sid);
      }
      if (includeWorkspaceAuthorizedUsers && trustedWorkspaceOwner != null && !SidInList(trustedWorkspaceOwner, granted)) {
        fs.AddAccessRule(new FileSystemAccessRule(
          trustedWorkspaceOwner,
          FileSystemRights.FullControl,
          AccessControlType.Allow));
        granted.Add(trustedWorkspaceOwner);
      }
      if (includeWorkspaceAuthorizedUsers && !String.IsNullOrEmpty(workspacePath)) {
        List<SecurityIdentifier> authorizedUsers = EnumerateWorkspaceAuthorizedUserSids(workspacePath, activeTrustedSandboxSids);
        for (int i = 0; i < authorizedUsers.Count; ++i) {
          SecurityIdentifier userSid = authorizedUsers[i];
          if (SidInList(userSid, granted)) continue;
          fs.AddAccessRule(new FileSystemAccessRule(
            userSid,
            AuthorizedUserStateFileRights,
            AccessControlType.Allow));
          granted.Add(userSid);
        }
      }
      return fs;
    }

    static DirectorySecurity BuildStickySharedGrantsDirSecurity() {
      // Sticky-directory style ACL: SYSTEM and Administrators get FullControl;
      // CREATOR OWNER gets InheritOnly FullControl on created files/subfolders;
      // AuthenticatedUsers get ONLY non-inheritable directory-level list/create/
      // append/traverse/read-permissions/read-attributes/synchronize rights so
      // any second standard user has READ_CONTROL to inspect owner & DACL while
      // unrelated accounts cannot modify or delete sibling accounts' state files.
      var ds = new DirectorySecurity();
      ds.SetAccessRuleProtection(true, false);
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None,
        AccessControlType.Allow));
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None,
        AccessControlType.Allow));
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null),
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.InheritOnly,
        AccessControlType.Allow));
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
        FileSystemRights.ListDirectory | FileSystemRights.CreateFiles | FileSystemRights.AppendData |
        FileSystemRights.Traverse | FileSystemRights.ReadPermissions | FileSystemRights.ReadAttributes |
        FileSystemRights.ReadExtendedAttributes | FileSystemRights.Synchronize,
        InheritanceFlags.None,
        PropagationFlags.None,
        AccessControlType.Allow));
      return ds;
    }

    static void VerifySharedGrantsDirectorySecurity(string grantsDir) {
      VerifySharedGrantsDirectorySecurity(grantsDir, true);
    }

    static bool VerifySharedGrantsDirectorySecurity(string grantsDir, bool requireStickyAuthRights) {
      IntPtr handle = CreateFileW(
        grantsDir,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        throw new IOException("Failed to open shared sandbox grants directory for security verification: " + grantsDir + " (" + new Win32Exception(openErr).Message + ")", new Win32Exception(openErr));
      }
      try {
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to inspect shared sandbox grants directory attributes: " + grantsDir + " (" + new Win32Exception(infoErr).Message + ")", new Win32Exception(infoErr));
        }
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in shared sandbox state directory: " + grantsDir);
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
          throw new IOException("Shared sandbox grants path is not a directory: " + grantsDir);
        IntPtr ownerPtr, groupPtr, daclPtr, saclPtr, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          out ownerPtr, out groupPtr, out daclPtr, out saclPtr, out sd);
        if (err != 0)
          throw new IOException("Failed to inspect shared sandbox grants directory owner/DACL: " + grantsDir + " (" + new Win32Exception((int)err).Message + ")", new Win32Exception((int)err));
        try {
          if (daclPtr == IntPtr.Zero)
            throw new IOException("Shared sandbox grants directory has a NULL DACL: " + grantsDir);
          if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
            throw new IOException("Shared sandbox grants directory has an invalid owner SID: " + grantsDir);
          var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
          var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
          var creatorOwnerSid = new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null);
          var authSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
          var ownerSid = new SecurityIdentifier(ownerPtr);
          bool trustedOwner = ownerSid.Equals(systemSid) || ownerSid.Equals(adminsSid);
          if (!trustedOwner) {
            throw new IOException("Shared sandbox grants directory must be owned by SYSTEM or Administrators (got " + ownerSid.Value + "): " + grantsDir);
          }
          AclSizeInfo aclInfo;
          if (!GetAclInformation(daclPtr, out aclInfo, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
            int e = Marshal.GetLastWin32Error();
            throw new IOException("Failed to inspect shared sandbox grants directory DACL entries: " + new Win32Exception(e).Message, new Win32Exception(e));
          }
          uint authRequiredStickyMask = unchecked((uint)(
            FileSystemRights.ListDirectory | FileSystemRights.CreateFiles | FileSystemRights.Traverse));
          uint authGrantedStickyMask = 0u;
          uint authDeniedMask = 0u;
          for (uint i = 0; i < aclInfo.AceCount; ++i) {
            IntPtr acePtr;
            if (!GetAce(daclPtr, i, out acePtr)) {
              int e = Marshal.GetLastWin32Error();
              throw new IOException("Failed to read shared sandbox grants directory ACE: " + new Win32Exception(e).Message, new Win32Exception(e));
            }
            AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
            bool isInherited = (header.AceFlags & INHERITED_ACE) != 0;
            bool isInheritable = (header.AceFlags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)) != 0;
            bool isInheritOnly = (header.AceFlags & INHERIT_ONLY_ACE) != 0;
            if (header.AceType == ACCESS_DENIED_ACE_TYPE) {
              if (header.AceSize >= 16 && !isInheritOnly) {
                IntPtr denySidPtr = new IntPtr(acePtr.ToInt64() + 8);
                if (IsValidSid(denySidPtr)) {
                  var denySid = new SecurityIdentifier(denySidPtr);
                  if (denySid.Equals(authSid) || denySid.IsWellKnown(WellKnownSidType.WorldSid)) {
                    uint denyMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
                    authDeniedMask |= (denyMask & ~authGrantedStickyMask);
                  }
                }
              }
              continue;
            }
            if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
              throw new IOException("Shared sandbox grants directory contains unsupported ACE type (" + header.AceType.ToString(CultureInfo.InvariantCulture) + "): " + grantsDir);
            IntPtr aceSidPtr = new IntPtr(acePtr.ToInt64() + 8);
            if (!IsValidSid(aceSidPtr))
              throw new IOException("Shared sandbox grants directory contains an invalid trustee SID: " + grantsDir);
            var sid = new SecurityIdentifier(aceSidPtr);
            uint mask = unchecked((uint)Marshal.ReadInt32(acePtr, 4));
            if (sid.Equals(systemSid) || sid.Equals(adminsSid)) continue;
            if (sid.Equals(creatorOwnerSid)) {
              if (!isInheritOnly && (mask & SHARED_DIR_ANY_WRITE_MASK) != 0)
                throw new IOException("Shared sandbox grants directory grants non-inherit-only write rights to CREATOR OWNER: " + grantsDir);
              continue;
            }
            if (sid.Equals(authSid)) {
              if (isInheritable && (mask & SHARED_DIR_ANY_WRITE_MASK) != 0)
                throw new IOException("Shared sandbox grants directory permits inheritable write/modify rights to Authenticated Users: " + grantsDir);
              if (!isInheritOnly && (mask & SHARED_DIR_FORBIDDEN_STICKY_MASK) != 0)
                throw new IOException("Shared sandbox grants directory permits destructive/modify/admin rights to Authenticated Users: " + grantsDir);
              if (!isInherited && !isInheritOnly && !isInheritable) {
                uint expandedAuthMask = ExpandGenericFileRights(mask);
                authGrantedStickyMask |= (expandedAuthMask & ~authDeniedMask);
              }
              continue;
            }
            // Inspect EVERY other Allow ACE trustee (including World, Anonymous,
            // BuiltinUsers, and ANY named user/group account): reject any write,
            // create, append, delete, modify, change-permissions, take-ownership,
            // or inheritable write bits!
            if ((mask & SHARED_DIR_ANY_WRITE_MASK) != 0) {
              throw new IOException("Shared sandbox grants directory permits write/create/append/delete/modify/admin rights to untrusted trustee " + sid.Value + ": " + grantsDir);
            }
          }
          bool hasRequiredStickyRights = (authGrantedStickyMask & authRequiredStickyMask) == authRequiredStickyMask;
          if (requireStickyAuthRights && !hasRequiredStickyRights) {
            throw new IOException("Shared sandbox grants directory is missing required non-inherited Authenticated Users sticky rights (ListDirectory | CreateFiles | Traverse): " + grantsDir);
          }
          return hasRequiredStickyRights;
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      } finally {
        CloseHandle(handle);
      }
    }

    static bool IsTrustedStateFile(string statePath, string workspacePath) {
      return IsTrustedStateFileCore(statePath, workspacePath, false);
    }

    static bool IsTrustedStateFileCore(string statePath, string workspacePath, bool propagateIoErrors) {
      if (String.IsNullOrEmpty(statePath)) return false;
      try {
        IntPtr probeHandle = CreateFileW(
          statePath,
          READ_CONTROL | FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          OPEN_EXISTING,
          FILE_FLAG_OPEN_REPARSE_POINT,
          IntPtr.Zero);
        if (probeHandle == INVALID_HANDLE_VALUE) {
          int openErr = Marshal.GetLastWin32Error();
          if (openErr == 2 || openErr == 3) return false;
          if (openErr == 5) {
            if (propagateIoErrors) {
              throw new UnauthorizedAccessException("Access denied inspecting shared sandbox state file: " + statePath);
            }
            return false;
          }
          if (propagateIoErrors) {
            throw new IOException("Failed to open shared sandbox state file for security verification: " + statePath + " (" + new Win32Exception(openErr).Message + ")", new Win32Exception(openErr));
          }
          return false;
        }
        try {
          ByHandleFileInformation info;
          if (!GetFileInformationByHandle(probeHandle, out info)) {
            int infoErr = Marshal.GetLastWin32Error();
            if (propagateIoErrors) {
              if (infoErr == 5) {
                throw new UnauthorizedAccessException("Access denied inspecting shared sandbox state file attributes: " + statePath);
              }
              throw new IOException("Failed to inspect shared sandbox state file attributes: " + statePath + " (" + new Win32Exception(infoErr).Message + ")", new Win32Exception(infoErr));
            }
            return false;
          }
          if ((info.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) return false;
        } finally {
          CloseHandle(probeHandle);
        }
        if (!(propagateIoErrors ? HasNonNullDacl(statePath, true) : HasNonNullDacl(statePath))) return false;
        bool workspaceOwnerUnavailable;
        List<SecurityIdentifier> trusted = TrustedStateSids(workspacePath, out workspaceOwnerUnavailable, propagateIoErrors);
        if (workspaceOwnerUnavailable) return false;
        bool inUserDir = IsPathInsideUserGrantsDirectory(statePath);
        List<SecurityIdentifier> userDirAllowed = null;
        if (inUserDir) {
          userDirAllowed = new List<SecurityIdentifier>();
          userDirAllowed.Add(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
          userDirAllowed.Add(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
          SecurityIdentifier cur = CurrentUserSid();
          if (cur == null) return false;
          if (!SidInList(cur, userDirAllowed)) userDirAllowed.Add(cur);
        }
        FileSecurity sec = File.GetAccessControl(statePath, AccessControlSections.Owner | AccessControlSections.Access);
        SecurityIdentifier fileOwner = sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (fileOwner == null || IsBroadUntrustedSid(fileOwner)) return false;
        if (inUserDir && !SidInList(fileOwner, userDirAllowed)) return false;
        if (!SidInList(fileOwner, trusted)) {
          if (String.IsNullOrEmpty(workspacePath) || !WorkspaceAuthorizesUserSid(workspacePath, fileOwner, propagateIoErrors)) {
            return false;
          }
          trusted.Add(fileOwner);
        }
        bool hasRestrictiveOwnerRights = false;
        bool workspaceExists = !String.IsNullOrEmpty(workspacePath) &&
          StateFileExistsOrInaccessible(workspacePath);
        AuthorizationRuleCollection rules = sec.GetAccessRules(true, true, typeof(SecurityIdentifier));
        foreach (AuthorizationRule rawRule in rules) {
          var rule = rawRule as FileSystemAccessRule;
          if (rule == null) return false;
          if (rule.AccessControlType != AccessControlType.Allow) continue;
          var sid = rule.IdentityReference as SecurityIdentifier;
          uint rawMask = unchecked((uint)rule.FileSystemRights);
          if (!inUserDir && sid != null && sid.Equals(OwnerRightsSid)) {
            if (!IsRestrictiveOwnerRightsMask(rawMask)) return false;
            if ((rule.PropagationFlags & PropagationFlags.InheritOnly) == 0) {
              hasRestrictiveOwnerRights = true;
            }
            continue;
          }
          uint mask = ExpandGenericFileRights(rawMask);
          if ((mask & STATE_WRITE_ACCESS_MASK) == 0) continue;
          if (sid == null || IsBroadUntrustedSid(sid)) return false;
          if (inUserDir && !SidInList(sid, userDirAllowed)) return false;
          if (!SidInList(sid, trusted)) {
            if (String.IsNullOrEmpty(workspacePath) || !WorkspaceAuthorizesUserSid(workspacePath, sid, propagateIoErrors)) {
              return false;
            }
            trusted.Add(sid);
          }
          if (!inUserDir && workspaceExists &&
              (mask & OWNER_RIGHTS_FORBIDDEN_MASK) != 0 &&
              !IsPrivilegedOrWorkspaceOwner(sid, workspacePath, propagateIoErrors)) {
            return false;
          }
        }
        if (!inUserDir && !IsPrivilegedOrWorkspaceOwner(fileOwner, workspacePath, propagateIoErrors) && !hasRestrictiveOwnerRights) {
          return false;
        }
        return true;
      } catch (FileNotFoundException) {
        return false;
      } catch (DirectoryNotFoundException) {
        return false;
      } catch (UnauthorizedAccessException) {
        if (propagateIoErrors) throw;
        return false;
      } catch (IOException) {
        if (propagateIoErrors) throw;
        return false;
      }
    }

    static bool IsTrustedStateFileOnHandle(string statePath, SafeFileHandle workspaceHandle) {
      return IsTrustedStateFileOnHandle(statePath, workspaceHandle, false);
    }

    // Validate shared state file ownership, write ACEs, and OWNER RIGHTS
    // (S-1-3-4) directly against an ALREADY-PINNED workspace SafeFileHandle
    // (e.g. returned by OpenFileById after a multi-account workspace rename)
    // via WorkspaceAuthorizesUserSidOnHandle so User B's ACE is validated on
    // the live renamed workspace handle rather than a missing oldPath or null!
    static bool IsTrustedStateFileOnHandle(string statePath, SafeFileHandle workspaceHandle, bool propagateIoErrors) {
      if (String.IsNullOrEmpty(statePath)) return false;
      if (workspaceHandle == null || workspaceHandle.IsInvalid) return false;
      try {
        IntPtr probeHandle = CreateFileW(
          statePath,
          READ_CONTROL | FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          OPEN_EXISTING,
          FILE_FLAG_OPEN_REPARSE_POINT,
          IntPtr.Zero);
        if (probeHandle == INVALID_HANDLE_VALUE) {
          int openErr = Marshal.GetLastWin32Error();
          if (openErr == 2 || openErr == 3) return false;
          if (openErr == 5) {
            if (propagateIoErrors) {
              throw new UnauthorizedAccessException("Access denied inspecting shared sandbox state file: " + statePath);
            }
            return false;
          }
          if (propagateIoErrors) {
            throw new IOException("Failed to open shared sandbox state file for security verification: " + statePath + " (" + new Win32Exception(openErr).Message + ")", new Win32Exception(openErr));
          }
          return false;
        }
        try {
          ByHandleFileInformation info;
          if (!GetFileInformationByHandle(probeHandle, out info)) {
            int infoErr = Marshal.GetLastWin32Error();
            if (propagateIoErrors) {
              if (infoErr == 5) {
                throw new UnauthorizedAccessException("Access denied inspecting shared sandbox state file attributes: " + statePath);
              }
              throw new IOException("Failed to inspect shared sandbox state file attributes: " + statePath + " (" + new Win32Exception(infoErr).Message + ")", new Win32Exception(infoErr));
            }
            return false;
          }
          if ((info.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) return false;
        } finally {
          CloseHandle(probeHandle);
        }
        if (!(propagateIoErrors ? HasNonNullDacl(statePath, true) : HasNonNullDacl(statePath))) return false;
        bool workspaceOwnerUnavailable;
        List<SecurityIdentifier> trusted = TrustedStateSidsOnHandle(workspaceHandle, out workspaceOwnerUnavailable, propagateIoErrors);
        if (workspaceOwnerUnavailable) return false;
        bool inUserDir = IsPathInsideUserGrantsDirectory(statePath);
        List<SecurityIdentifier> userDirAllowed = null;
        if (inUserDir) {
          userDirAllowed = new List<SecurityIdentifier>();
          userDirAllowed.Add(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
          userDirAllowed.Add(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
          SecurityIdentifier cur = CurrentUserSid();
          if (cur == null) return false;
          if (!SidInList(cur, userDirAllowed)) userDirAllowed.Add(cur);
        }
        FileSecurity sec = File.GetAccessControl(statePath, AccessControlSections.Owner | AccessControlSections.Access);
        SecurityIdentifier fileOwner = sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (fileOwner == null || IsBroadUntrustedSid(fileOwner)) return false;
        if (inUserDir && !SidInList(fileOwner, userDirAllowed)) return false;
        if (!SidInList(fileOwner, trusted)) {
          if (!WorkspaceAuthorizesUserSidOnHandle(workspaceHandle, fileOwner, propagateIoErrors)) {
            return false;
          }
          trusted.Add(fileOwner);
        }
        bool hasRestrictiveOwnerRights = false;
        AuthorizationRuleCollection rules = sec.GetAccessRules(true, true, typeof(SecurityIdentifier));
        foreach (AuthorizationRule rawRule in rules) {
          var rule = rawRule as FileSystemAccessRule;
          if (rule == null) return false;
          if (rule.AccessControlType != AccessControlType.Allow) continue;
          var sid = rule.IdentityReference as SecurityIdentifier;
          uint rawMask = unchecked((uint)rule.FileSystemRights);
          if (!inUserDir && sid != null && sid.Equals(OwnerRightsSid)) {
            if (!IsRestrictiveOwnerRightsMask(rawMask)) return false;
            if ((rule.PropagationFlags & PropagationFlags.InheritOnly) == 0) {
              hasRestrictiveOwnerRights = true;
            }
            continue;
          }
          uint mask = ExpandGenericFileRights(rawMask);
          if ((mask & STATE_WRITE_ACCESS_MASK) == 0) continue;
          if (sid == null || IsBroadUntrustedSid(sid)) return false;
          if (inUserDir && !SidInList(sid, userDirAllowed)) return false;
          if (!SidInList(sid, trusted)) {
            if (!WorkspaceAuthorizesUserSidOnHandle(workspaceHandle, sid, propagateIoErrors)) {
              return false;
            }
            trusted.Add(sid);
          }
          if (!inUserDir &&
              (mask & OWNER_RIGHTS_FORBIDDEN_MASK) != 0 &&
              !IsPrivilegedOrWorkspaceOwnerOnHandle(sid, workspaceHandle, propagateIoErrors)) {
            return false;
          }
        }
        if (!inUserDir && !IsPrivilegedOrWorkspaceOwnerOnHandle(fileOwner, workspaceHandle, propagateIoErrors) && !hasRestrictiveOwnerRights) {
          return false;
        }
        return true;
      } catch (FileNotFoundException) {
        return false;
      } catch (DirectoryNotFoundException) {
        return false;
      } catch (UnauthorizedAccessException) {
        if (propagateIoErrors) throw;
        return false;
      } catch (IOException) {
        if (propagateIoErrors) throw;
        return false;
      }
    }

    static string EnsureSharedGrantsDir(string baseDir) {
      if (String.IsNullOrEmpty(baseDir))
        throw new IOException("Machine-wide %ProgramData% directory is unavailable for shared sandbox grants");
      string unitFlowDir = Path.Combine(baseDir, "UnitFlow");
      string grantsDir = Path.Combine(unitFlowDir, "grants");
      if (Directory.Exists(grantsDir)) {
        EnsureDirNotReparse(unitFlowDir);
        bool hasRequiredAuthRights = VerifySharedGrantsDirectorySecurity(grantsDir, false);
        if (!hasRequiredAuthRights) {
          if (!IsCurrentProcessAdminOrSystem()) {
            throw new IOException("Machine-wide shared sandbox grants directory (%ProgramData%\\UnitFlow\\grants) is missing required Authenticated Users ListDirectory sticky rights; an Administrator must re-provision or upgrade it");
          }
          UpgradeSharedGrantsDirectoryDaclPinned(grantsDir);
        }
        VerifySharedGrantsDirectorySecurity(grantsDir);
      } else {
        if (!IsCurrentProcessAdminOrSystem()) {
          throw new IOException("Machine-wide shared sandbox grants directory (%ProgramData%\\UnitFlow\\grants) requires Administrator or SYSTEM privileges to create");
        }
        Directory.CreateDirectory(unitFlowDir);
        EnsureDirNotReparse(unitFlowDir);
        SecurityIdentifier adminOwner = TargetAdminOwnerSid();
        DirectorySecurity ds = BuildStickySharedGrantsDirSecurity();
        ds.SetOwner(adminOwner);
        Directory.CreateDirectory(grantsDir, ds);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        SecurityIdentifier existingOwner = GetOwnerSid(grantsDir);
        SecurityIdentifier currentUserSid = CurrentUserSid();
        if (existingOwner != null && !existingOwner.Equals(systemSid) && !existingOwner.Equals(adminsSid) &&
            currentUserSid != null && existingOwner.Equals(currentUserSid)) {
          SetDirectoryOwnerPinned(grantsDir, adminOwner);
        }
        VerifySharedGrantsDirectorySecurity(grantsDir);
      }
      string probe = Path.Combine(grantsDir, ".probe-" + Guid.NewGuid().ToString("N"));
      using (var s = new FileStream(probe, FileMode.CreateNew,
        FileSystemRights.Write,
        FileShare.None, 4096, FileOptions.None, BuildStateFileSecurity(null))) {}
      File.Delete(probe);
      return grantsDir;
    }

    static void UpgradeSharedGrantsDirectoryDaclPinned(string grantsDir) {
      IntPtr handle = CreateFileW(
        grantsDir,
        READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        throw new IOException("Failed to open shared sandbox grants directory for sticky DACL upgrade: " + grantsDir + " (" + new Win32Exception(openErr).Message + ")", new Win32Exception(openErr));
      }
      try {
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to inspect shared sandbox grants directory attributes for sticky DACL upgrade: " + grantsDir + " (" + new Win32Exception(infoErr).Message + ")", new Win32Exception(infoErr));
        }
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in shared sandbox state directory: " + grantsDir);
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
          throw new IOException("Shared sandbox grants path is not a directory: " + grantsDir);
        IntPtr ownerPtr, groupPtr, existingDaclPtr, saclPtr, existingSd;
        uint inspectErr = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          out ownerPtr, out groupPtr, out existingDaclPtr, out saclPtr, out existingSd);
        if (inspectErr != 0)
          throw new IOException("Failed to inspect shared sandbox grants directory security before sticky DACL upgrade: " + grantsDir + " (" + new Win32Exception((int)inspectErr).Message + ")", new Win32Exception((int)inspectErr));
        try {
          if (existingDaclPtr == IntPtr.Zero)
            throw new IOException("Shared sandbox grants directory has a NULL DACL: " + grantsDir);
          if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
            throw new IOException("Shared sandbox grants directory has an invalid owner SID: " + grantsDir);
          var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
          var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
          var ownerSid = new SecurityIdentifier(ownerPtr);
          if (!ownerSid.Equals(systemSid) && !ownerSid.Equals(adminsSid)) {
            throw new IOException("Shared sandbox grants directory must be owned by SYSTEM or Administrators before sticky DACL upgrade (got " + ownerSid.Value + "): " + grantsDir);
          }
        } finally {
          if (existingSd != IntPtr.Zero) LocalFree(existingSd);
        }
        DirectorySecurity ds = BuildStickySharedGrantsDirSecurity();
        byte[] sdBytes = ds.GetSecurityDescriptorBinaryForm();
        IntPtr sdPtr = Marshal.AllocHGlobal(sdBytes.Length);
        try {
          Marshal.Copy(sdBytes, 0, sdPtr, sdBytes.Length);
          bool daclPresent, daclDefaulted;
          IntPtr newDaclPtr;
          Check(GetSecurityDescriptorDacl(sdPtr, out daclPresent, out newDaclPtr, out daclDefaulted));
          if (!daclPresent || newDaclPtr == IntPtr.Zero)
            throw new IOException("Sticky shared sandbox grants security descriptor has a NULL DACL");
          uint setErr = SetSecurityInfo(handle, SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            IntPtr.Zero, IntPtr.Zero, newDaclPtr, IntPtr.Zero);
          if (setErr != 0)
            throw new IOException("Failed to upgrade shared sandbox grants directory DACL: " + grantsDir + " (" + new Win32Exception((int)setErr).Message + ")", new Win32Exception((int)setErr));
        } finally {
          Marshal.FreeHGlobal(sdPtr);
        }
      } finally {
        CloseHandle(handle);
      }
    }

    // Store per-invocation .acl recovery journals (and verified single-user
    // state files when %ProgramData%\UnitFlow\grants is not admin-provisioned)
    // in ONE canonical per-user directory restricted to {SYSTEM, Administrators,
    // currentUserSid} so accounts cannot forge each other's state or journals.
    static string UserGrantsDirectory() {
      SecurityIdentifier currentUserSid = CurrentUserSid();
      if (currentUserSid == null)
        throw new IOException("Current user SID is unavailable for per-user sandbox grants directory");
      string userSid = currentUserSid.Value;
      string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
      string dir;
      if (!String.IsNullOrEmpty(localAppData)) {
        string unitFlowDir = Path.Combine(localAppData, "UnitFlow");
        Directory.CreateDirectory(unitFlowDir);
        EnsureDirNotReparse(unitFlowDir);
        string grantsDir = Path.Combine(unitFlowDir, "grants");
        Directory.CreateDirectory(grantsDir);
        EnsureDirNotReparse(grantsDir);
        dir = Path.Combine(grantsDir, userSid);
      } else {
        dir = Path.Combine(Path.GetTempPath(), "UnitFlow-grants-" + userSid);
      }
      if (!Directory.Exists(dir)) {
        Directory.CreateDirectory(dir, BuildUserGrantsDirSecurity(currentUserSid));
      }
      EnsureDirNotReparse(dir);
      VerifyUserGrantsDirectorySecurity(dir);
      return dir;
    }

    // Store Pi-owned .acl / .acl.pending / .protect recovery journals in a
    // producer-isolated subdirectory (%LOCALAPPDATA%\UnitFlow\grants\<SID>\pi)
    // protected with the exact same {SYSTEM, Administrators, currentUserSid}
    // security descriptor while keeping shared state-*.json and protection
    // state files in UserGrantsDirectory() (<SID> root).
    static string UserJournalDirectory(string userDirectory) {
      if (String.IsNullOrEmpty(userDirectory))
        throw new IOException("Per-user sandbox grants directory is unavailable for journal subdirectory");
      SecurityIdentifier currentUserSid = CurrentUserSid();
      if (currentUserSid == null)
        throw new IOException("Current user SID is unavailable for per-user sandbox journal directory");
      EnsureDirNotReparse(userDirectory);
      VerifyUserGrantsDirectorySecurity(userDirectory);
      string dir = Path.Combine(userDirectory, "pi");
      if (!Directory.Exists(dir)) {
        Directory.CreateDirectory(dir, BuildUserGrantsDirSecurity(currentUserSid));
      }
      EnsureDirNotReparse(dir);
      VerifyUserGrantsDirectorySecurity(dir);
      return dir;
    }

    // Store per-path Mandatory Integrity Label ref-count state files strictly
    // in ONE canonical machine-wide directory (%ProgramData%\UnitFlow\grants).
    // Never silently fall back to world-writable public folders or per-user
    // %LOCALAPPDATA%, which would split the holder count for a shared workspace
    // across accounts.
    static string SharedGrantsDirectory() {
      string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
      try {
        return EnsureSharedGrantsDir(programData);
      } catch (Exception ex) {
        throw new IOException("Machine-wide shared sandbox grants directory (%ProgramData%\\UnitFlow\\grants) is unavailable or unsafe; refusing fallback that could split workspace holder counts: " + ex.Message, ex);
      }
    }

    static string Sha256Hex(string value) {
      using (var sha = SHA256.Create()) {
        byte[] bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(value));
        var sb = new StringBuilder(bytes.Length * 2);
        for (int i = 0; i < bytes.Length; ++i) sb.Append(bytes[i].ToString("x2"));
        return sb.ToString();
      }
    }

    static string TryEnsureAdminSharedGrantsDir() {
      try {
        return SharedGrantsDirectory();
      } catch (IOException) {
        return null;
      } catch (UnauthorizedAccessException) {
        return null;
      }
    }

    static bool IsHexChar(char c) {
      return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    static bool IsUnitFlowProfileName(string name) {
      if (String.IsNullOrEmpty(name)) return false;
      const string prefix = "UnitFlow.";
      if (!name.StartsWith(prefix, StringComparison.Ordinal)) return false;
      if (name.Length != prefix.Length + 32) return false;
      for (int i = prefix.Length; i < name.Length; ++i) {
        if (!IsHexChar(name[i])) return false;
      }
      return true;
    }

    // Reject broad AppContainer SIDs (ALL APPLICATION PACKAGES S-1-15-2-1,
    // ALL RESTRICTED APPLICATION PACKAGES S-1-15-2-2) and all broad well-known
    // principals while permitting specific non-broad UnitFlow AppContainer /
    // capability SIDs ONLY when cryptographically matched against currentUserSid's
    // own active per-user .acl recovery journals.
    static bool IsBroadAppContainerOrWellKnownSid(SecurityIdentifier sid) {
      if (sid == null) return true;
      string value = sid.Value;
      if (String.IsNullOrEmpty(value)) return true;
      if (String.Equals(value, "S-1-15-2-1", StringComparison.OrdinalIgnoreCase) ||
          String.Equals(value, "S-1-15-2-2", StringComparison.OrdinalIgnoreCase)) {
        return true;
      }
      return sid.IsWellKnown(WellKnownSidType.WorldSid) ||
        sid.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) ||
        sid.IsWellKnown(WellKnownSidType.BuiltinUsersSid) ||
        sid.IsWellKnown(WellKnownSidType.AnonymousSid) ||
        sid.IsWellKnown(WellKnownSidType.RestrictedCodeSid) ||
        sid.IsWellKnown(WellKnownSidType.InteractiveSid) ||
        sid.IsWellKnown(WellKnownSidType.NetworkSid) ||
        sid.IsWellKnown(WellKnownSidType.BatchSid) ||
        sid.IsWellKnown(WellKnownSidType.CreatorOwnerSid) ||
        sid.IsWellKnown(WellKnownSidType.CreatorGroupSid) ||
        String.Equals(value, "S-1-3-4", StringComparison.OrdinalIgnoreCase) ||
        String.Equals(value, "S-1-5-33", StringComparison.OrdinalIgnoreCase);
    }

    static bool IsKnownAccountOrGroupSid(SecurityIdentifier sid) {
      if (sid == null) return true;
      using (var r = new Resources()) {
        int sidUse;
        return TryLookupSidNameUse(r.Sid(sid), out sidUse);
      }
    }

    static SecurityIdentifier TryDeriveAppContainerSid(string profile) {
      if (!IsUnitFlowProfileName(profile)) return null;
      IntPtr sidPtr = IntPtr.Zero;
      try {
        int hr = DeriveAppContainerSidFromAppContainerName(profile, out sidPtr);
        if (hr != 0 || sidPtr == IntPtr.Zero || !IsValidSid(sidPtr)) return null;
        var sid = new SecurityIdentifier(sidPtr);
        return IsBroadAppContainerOrWellKnownSid(sid) ? null : sid;
      } catch (Exception) {
        return null;
      } finally {
        if (sidPtr != IntPtr.Zero) FreeSid(sidPtr);
      }
    }

    static SecurityIdentifier TryDeriveWorkspaceCapabilitySid(string profile) {
      if (!IsUnitFlowProfileName(profile)) return null;
      try {
        SecurityIdentifier sid = WorkspaceCapability(profile + ".workspace");
        return (sid == null || IsBroadAppContainerOrWellKnownSid(sid)) ? null : sid;
      } catch (Exception) {
        return null;
      }
    }

    // Deterministically derive a unique 128-bit synthetic restricted-token SID
    // (S-1-5-21-<u0>-<u1>-<u2>-<u3>) from the random per-invocation UnitFlow
    // profile ID via SHA-256 so cross-account launches on NTFS can recognize
    // active synthetic restricted-token ACEs directly from legacy-compatible
    // {pid, startTimeUtc, id} holder JSON without adding non-legacy JSON fields!
    static SecurityIdentifier TryDeriveRestrictedTokenSid(string profile) {
      if (!IsUnitFlowProfileName(profile)) return null;
      try {
        byte[] hash;
        using (var sha = SHA256.Create()) {
          hash = sha.ComputeHash(Encoding.UTF8.GetBytes("UnitFlow-RestrictedToken-SID:" + profile));
        }
        if (hash == null || hash.Length < 16) return null;
        string sidText = String.Format(
          CultureInfo.InvariantCulture,
          "S-1-5-21-{0}-{1}-{2}-{3}",
          BitConverter.ToUInt32(hash, 0),
          BitConverter.ToUInt32(hash, 4),
          BitConverter.ToUInt32(hash, 8),
          BitConverter.ToUInt32(hash, 12));
        var sid = new SecurityIdentifier(sidText);
        if (IsBroadAppContainerOrWellKnownSid(sid) ||
            sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
            sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) {
          return null;
        }
        return sid;
      } catch (Exception) {
        return null;
      }
    }

    static string TryGetExistingVerifiedUserGrantsDir(SecurityIdentifier currentUserSid) {
      if (currentUserSid == null) return null;
      try {
        string userSid = currentUserSid.Value;
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string dir;
        if (!String.IsNullOrEmpty(localAppData)) {
          string unitFlowDir = Path.Combine(localAppData, "UnitFlow");
          string grantsDir = Path.Combine(unitFlowDir, "grants");
          dir = Path.Combine(grantsDir, userSid);
          if (!Directory.Exists(dir)) return null;
          EnsureDirNotReparse(unitFlowDir);
          EnsureDirNotReparse(grantsDir);
        } else {
          dir = Path.Combine(Path.GetTempPath(), "UnitFlow-grants-" + userSid);
          if (!Directory.Exists(dir)) return null;
        }
        EnsureDirNotReparse(dir);
        VerifyUserGrantsDirectorySecurity(dir);
        return dir;
      } catch (IOException) {
        return null;
      } catch (UnauthorizedAccessException) {
        return null;
      }
    }

    static string TryGetExistingVerifiedUserJournalDir(string userDir) {
      if (String.IsNullOrEmpty(userDir)) return null;
      try {
        string dir = Path.Combine(userDir, "pi");
        if (!Directory.Exists(dir)) return null;
        EnsureDirNotReparse(dir);
        VerifyUserGrantsDirectorySecurity(dir);
        return dir;
      } catch (IOException) {
        return null;
      } catch (UnauthorizedAccessException) {
        return null;
      }
    }

    static void TrySweepOwnStaleUserJournals(SecurityIdentifier currentUserSid) {
      string userDir = TryGetExistingVerifiedUserGrantsDir(currentUserSid);
      if (String.IsNullOrEmpty(userDir)) return;
      string journalDir = TryGetExistingVerifiedUserJournalDir(userDir);
      try {
        Serialized("", delegate {
          if (!String.IsNullOrEmpty(journalDir)) {
            SweepStaleJournals(journalDir, userDir, false);
          }
          SweepStaleJournals(userDir, userDir, true);
        });
      } catch (IOException) {
      } catch (UnauthorizedAccessException) {
      }
    }

    static bool JournalTargetsWorkspace(string journalWorkspace, string targetCanonical, string targetFileId) {
      if (String.IsNullOrEmpty(journalWorkspace)) return false;
      if (!String.IsNullOrEmpty(targetCanonical) &&
          String.Equals(CanonicalTargetPath(journalWorkspace), targetCanonical, StringComparison.Ordinal)) {
        return true;
      }
      if (!String.IsNullOrEmpty(targetFileId)) {
        try {
          string jFid = TryGetNtfsFileId(journalWorkspace);
          if (!String.IsNullOrEmpty(jFid) && String.Equals(jFid, targetFileId, StringComparison.Ordinal)) {
            return true;
          }
        } catch (UnauthorizedAccessException) {
          return false;
        } catch (IOException) {
          return false;
        }
      }
      return false;
    }

    static bool IsJournalActivelyLeased(string journalFile) {
      try {
        using (var probe = new FileStream(journalFile, FileMode.Open, FileAccess.Read, FileShare.None)) {
          return false;
        }
      } catch (IOException ex) {
        return (ex.HResult & 65535) == 32;
      } catch (UnauthorizedAccessException) {
        return false;
      }
    }

    // Collect verified active UnitFlow sandbox SIDs (specific non-broad
    // AppContainer profile/capability SIDs or non-account synthetic restricted
    // token SIDs) strictly from currentUserSid's own actively leased per-user
    // .acl journals targeting workspacePath (scanning BOTH producer-isolated
    // <SID>\pi and legacy root <SID>, tolerating foreign-schema root journals
    // cleanly). Broad S-1-15-2-1 / S-1-15-2-2, arbitrary foreign AppContainer
    // SIDs, other users, and all groups are NEVER included.
    static List<SecurityIdentifier> CollectOwnActiveSandboxSids(string workspacePath, SecurityIdentifier currentUserSid) {
      var allowed = new List<SecurityIdentifier>();
      if (String.IsNullOrEmpty(workspacePath) || currentUserSid == null) return allowed;
      string userDir = TryGetExistingVerifiedUserGrantsDir(currentUserSid);
      if (String.IsNullOrEmpty(userDir)) return allowed;
      string journalDir = TryGetExistingVerifiedUserJournalDir(userDir);
      string targetCanonical = CanonicalTargetPath(workspacePath);
      string targetFileId = null;
      try { targetFileId = TryGetNtfsFileId(workspacePath); }
      catch (UnauthorizedAccessException) { targetFileId = null; }
      catch (IOException) { targetFileId = null; }
      var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
      var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
      var scanDirs = new List<string>();
      if (!String.IsNullOrEmpty(journalDir)) scanDirs.Add(journalDir);
      scanDirs.Add(userDir);
      for (int d = 0; d < scanDirs.Count; ++d) {
        string scanDir = scanDirs[d];
        string[] files;
        try { files = Directory.GetFiles(scanDir, "UnitFlow.*.acl"); }
        catch (IOException) { continue; }
        catch (UnauthorizedAccessException) { continue; }
        for (int i = 0; i < files.Length; ++i) {
          string file = files[i];
          string profile = Path.GetFileNameWithoutExtension(file);
          if (!IsUnitFlowProfileName(profile)) continue;
          try {
            FileAttributes attrs = File.GetAttributes(file);
            if ((attrs & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0) continue;
            SecurityIdentifier owner = GetOwnerSid(file);
            if (owner == null || (!owner.Equals(systemSid) && !owner.Equals(adminsSid) && !owner.Equals(currentUserSid))) {
              continue;
            }
            if (!IsJournalActivelyLeased(file)) continue;
            try {
              using (var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
              using (var reader = new BinaryReader(stream, Encoding.UTF8, true)) {
                string id = ReadJournalStringStrict(reader, stream);
                string sidText = ReadJournalStringStrict(reader, stream);
                bool app = ReadJournalBoolStrict(reader, stream);
                string journalWorkspace = ReadJournalStringStrict(reader, stream);
                if (!String.Equals(id, profile, StringComparison.Ordinal)) continue;
                if (!JournalTargetsWorkspace(journalWorkspace, targetCanonical, targetFileId)) continue;
                var journalSid = new SecurityIdentifier(sidText);
                if (IsBroadAppContainerOrWellKnownSid(journalSid)) continue;
                if (app) {
                  SecurityIdentifier derivedAppSid = TryDeriveAppContainerSid(profile);
                  SecurityIdentifier derivedCapSid = TryDeriveWorkspaceCapabilitySid(profile);
                  bool matchesDerived =
                    (derivedAppSid != null && journalSid.Equals(derivedAppSid)) ||
                    (derivedCapSid != null && journalSid.Equals(derivedCapSid));
                  if (!matchesDerived) continue;
                  if (derivedAppSid != null && !SidInList(derivedAppSid, allowed)) allowed.Add(derivedAppSid);
                  if (derivedCapSid != null && !SidInList(derivedCapSid, allowed)) allowed.Add(derivedCapSid);
                } else {
                  if (!journalSid.Value.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase)) continue;
                  if (journalSid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                      journalSid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) continue;
                  if (IsKnownAccountOrGroupSid(journalSid)) continue;
                  if (!SidInList(journalSid, allowed)) allowed.Add(journalSid);
                }
              }
            } catch (ForeignJournalFormatException) {
              continue;
            } catch (IOException ex) {
              if ((ex.HResult & 65535) == 32) {
                SecurityIdentifier derivedAppSid = TryDeriveAppContainerSid(profile);
                SecurityIdentifier derivedCapSid = TryDeriveWorkspaceCapabilitySid(profile);
                SecurityIdentifier derivedRestrictedSid = TryDeriveRestrictedTokenSid(profile);
                if (derivedAppSid != null && !SidInList(derivedAppSid, allowed)) allowed.Add(derivedAppSid);
                if (derivedCapSid != null && !SidInList(derivedCapSid, allowed)) allowed.Add(derivedCapSid);
                if (derivedRestrictedSid != null && !IsKnownAccountOrGroupSid(derivedRestrictedSid) && !SidInList(derivedRestrictedSid, allowed)) {
                  allowed.Add(derivedRestrictedSid);
                }
              }
            }
          } catch (Exception) {
            continue;
          }
        }
      }
      return allowed;
    }

    // Inspect workspacePath's pinned non-reparse handle owner and DACL atomically:
    // return true ONLY when workspacePath is owned by currentUserSid with a
    // non-NULL DACL whose EVERY Allow ACE trustee (ignoring inherit-only
    // CREATOR OWNER) is strictly in { LocalSystemSid, BuiltinAdministratorsSid,
    // currentUserSid } or a verified active own non-broad UnitFlow sandbox SID
    // from currentUserSid's own leased per-user .acl journal. Broad S-1-15-2-1,
    // S-1-15-2-2, foreign AppContainer SIDs, other users, groups, NULL DACLs,
    // reparse points, and unknown/callback ACEs all fail closed (return false).
    static bool IsStrictlySingleUserWorkspace(string workspacePath, SecurityIdentifier currentUserSid) {
      if (String.IsNullOrEmpty(workspacePath) || currentUserSid == null) return false;
      List<SecurityIdentifier> ownSandboxSids = CollectOwnActiveSandboxSids(workspacePath, currentUserSid);
      IntPtr handle = CreateFileW(
        workspacePath,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) return false;
      try {
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) return false;
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
        IntPtr ownerPtr, groupPtr, daclPtr, saclPtr, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          out ownerPtr, out groupPtr, out daclPtr, out saclPtr, out sd);
        if (err != 0) return false;
        try {
          if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr)) return false;
          var workspaceOwner = new SecurityIdentifier(ownerPtr);
          if (!workspaceOwner.Equals(currentUserSid)) return false;
          if (daclPtr == IntPtr.Zero) return false;
          AclSizeInfo aclInfo;
          if (!GetAclInformation(daclPtr, out aclInfo, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
            return false;
          }
          for (uint i = 0; i < aclInfo.AceCount; ++i) {
            IntPtr acePtr;
            if (!GetAce(daclPtr, i, out acePtr)) return false;
            AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
            if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
            if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16) return false;
            IntPtr aceSidPtr = new IntPtr(acePtr.ToInt64() + 8);
            if (!IsValidSid(aceSidPtr)) return false;
            var acePrincipal = new SecurityIdentifier(aceSidPtr);
            if (acePrincipal.IsWellKnown(WellKnownSidType.CreatorOwnerSid) &&
                (header.AceFlags & INHERIT_ONLY_ACE) != 0) {
              continue;
            }
            bool allowedTrustee =
              acePrincipal.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
              acePrincipal.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
              acePrincipal.Equals(currentUserSid);
            if (!allowedTrustee && ownSandboxSids != null && !IsBroadAppContainerOrWellKnownSid(acePrincipal)) {
              allowedTrustee = SidInList(acePrincipal, ownSandboxSids);
            }
            if (!allowedTrustee) return false;
          }
          return true;
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      } catch (Exception) {
        return false;
      } finally {
        CloseHandle(handle);
      }
    }

    static string SharedGrantsDirectory(string workspacePath, bool needsIntegrityLabelLock) {
      // 1. Prefer admin-provisioned machine-wide %ProgramData%\UnitFlow\grants
      //    (verified SYSTEM/Administrators owner + sticky DACL) whenever present
      //    or creatable by the current Admin/SYSTEM process.
      string adminSharedDir = TryEnsureAdminSharedGrantsDir();
      if (adminSharedDir != null) return adminSharedDir;

      // 2. When %ProgramData%\UnitFlow\grants is not admin-provisioned (fresh
      //    standard-user machine, or squatted by an unrelated standard user):
      //    - First sweep any stale per-user .acl recovery journals owned by
      //      currentUserSid so stranded ACEs from an interrupted prior run on
      //      this user's private workspace are cleaned up BEFORE inspecting
      //      IsStrictlySingleUserWorkspace.
      //    - Allow per-user UserGrantsDirectory() ONLY when
      //      IsStrictlySingleUserWorkspace(workspacePath, currentUserSid) proves
      //      the workspace is owned by currentUserSid AND its non-NULL DACL
      //      grants Allow ACEs strictly to {SYSTEM, Administrators, currentUserSid,
      //      or verified active own UnitFlow sandbox SIDs}.
      SecurityIdentifier currentUserSid = CurrentUserSid();
      SecurityIdentifier workspaceOwner = GetOwnerSid(workspacePath);
      if (currentUserSid != null && workspaceOwner != null && workspaceOwner.Equals(currentUserSid)) {
        TrySweepOwnStaleUserJournals(currentUserSid);
      }
      if (currentUserSid != null && workspaceOwner != null && workspaceOwner.Equals(currentUserSid) &&
          IsStrictlySingleUserWorkspace(workspacePath, currentUserSid)) {
        return UserGrantsDirectory();
      }

      //    - For ANY shared/multi-user workspace (even when launched by Owner A!)
      //      or cross-account launch or unknown workspace owner without an
      //      admin-provisioned %ProgramData%\UnitFlow\grants: fail closed so
      //      live holders can NEVER split across private %LOCALAPPDATA% dirs.
      bool isSelfOwnedShared = currentUserSid != null && workspaceOwner != null && workspaceOwner.Equals(currentUserSid);
      throw new IOException(
        "Machine-wide shared sandbox grants directory (%ProgramData%\\UnitFlow\\grants) is not provisioned by an Administrator; " +
        "an Administrator must provision %ProgramData%\\UnitFlow\\grants for " +
        (isSelfOwnedShared ? "shared multi-user " : "cross-account ") +
        (needsIntegrityLabelLock ? "writable restricted-token-acl-job" : "sandbox") +
        " workspaces");
    }

    sealed class PathHolder {
      public int Pid;
      public long StartTimeUtc;
      public string Id;
      public string SandboxSid;
      public int IdentityVersion;
    }

    sealed class SharedPathState {
      public string CanonicalPath;
      public string FileIdentity;
      public string OriginalLabelSddl;
      public bool AppliedLowLabel;
      public List<PathHolder> Holders = new List<PathHolder>();
    }

    static bool IsHolderAlive(PathHolder holder) {
      if (holder == null || holder.Pid <= 0) return false;
      using (var self = Process.GetCurrentProcess()) {
        if (holder.Pid == self.Id) return holder.StartTimeUtc == self.StartTime.ToUniversalTime().Ticks;
      }
      try {
        using (var proc = Process.GetProcessById(holder.Pid)) {
          if (proc.HasExited) return false;
          return proc.StartTime.ToUniversalTime().Ticks == holder.StartTimeUtc;
        }
      } catch (ArgumentException) {
        return false;
      } catch (InvalidOperationException) {
        return false;
      } catch (Win32Exception e) {
        // Process.GetProcessById found the PID in the active process table,
        // and ERROR_ACCESS_DENIED (5) indicates a live process owned by another
        // Windows account. Preserve its holder entry instead of prematurely
        // restoring Medium integrity while that account is still running.
        if (e.NativeErrorCode == 5) return true;
        return false;
      }
    }

    static string JsonEscape(string value) {
      if (value == null) return "null";
      var sb = new StringBuilder(value.Length + 2);
      sb.Append('"');
      for (int i = 0; i < value.Length; ++i) {
        char c = value[i];
        if (c == '"') sb.Append("\\\"");
        else if (c == '\\') sb.Append("\\\\");
        else if (c == '\b') sb.Append("\\b");
        else if (c == '\f') sb.Append("\\f");
        else if (c == '\n') sb.Append("\\n");
        else if (c == '\r') sb.Append("\\r");
        else if (c == '\t') sb.Append("\\t");
        else if (c < 0x20) sb.Append("\\u" + ((int)c).ToString("x4"));
        else sb.Append(c);
      }
      sb.Append('"');
      return sb.ToString();
    }

    static string SerializeSharedState(SharedPathState state) {
      bool legacyCompatibleFormat = state == null || !IsFileIdentity128(state.FileIdentity);
      return SerializeSharedState(state, legacyCompatibleFormat);
    }

    static string SerializeSharedState(SharedPathState state, bool legacyFid64Format) {
      var sb = new StringBuilder();
      sb.Append("{");
      sb.Append("\"canonicalPath\":").Append(JsonEscape(state.CanonicalPath != null ? state.CanonicalPath : "")).Append(",");
      if (!String.IsNullOrEmpty(state.FileIdentity)) {
        sb.Append("\"fileIdentity\":").Append(JsonEscape(state.FileIdentity)).Append(",");
      }
      sb.Append("\"originalLabelSddl\":").Append(JsonEscape(state.OriginalLabelSddl != null ? state.OriginalLabelSddl : "")).Append(",");
      sb.Append("\"appliedLowLabel\":").Append(state.AppliedLowLabel ? "true" : "false").Append(",");
      sb.Append("\"holders\":[");
      for (int i = 0; i < state.Holders.Count; ++i) {
        if (i > 0) sb.Append(",");
        var h = state.Holders[i];
        sb.Append("{\"pid\":").Append(h.Pid.ToString(CultureInfo.InvariantCulture));
        sb.Append(",\"startTimeUtc\":").Append(h.StartTimeUtc.ToString(CultureInfo.InvariantCulture));
        sb.Append(",\"id\":").Append(JsonEscape(h.Id != null ? h.Id : ""));
        if (!legacyFid64Format) {
          if (!String.IsNullOrEmpty(h.SandboxSid)) {
            sb.Append(",\"sandboxSid\":").Append(JsonEscape(h.SandboxSid));
          }
        }
        sb.Append("}");
      }
      sb.Append("]}");
      return sb.ToString();
    }

    sealed class StagedPsEnvelope {
      public string Magic;
      public string BinaryBase64;
      public string Program;
      public string CommandLine;
      public string Cwd;
    }

    sealed class SimpleJsonParser {
      const char OpenBrace = (char)0x7b;
      const char CloseBrace = (char)0x7d;
      readonly string text;
      int pos;
      public SimpleJsonParser(string text) { this.text = text; this.pos = 0; }
      static bool IsHexDigit(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
      }
      void SkipWs() {
        while (pos < text.Length && (text[pos] == ' ' || text[pos] == '\t' || text[pos] == '\r' || text[pos] == '\n')) pos++;
      }
      void Expect(char expected) {
        SkipWs();
        if (pos >= text.Length || text[pos] != expected) throw new IOException("Invalid JSON syntax");
        pos++;
      }
      public string ReadString() {
        SkipWs();
        if (pos >= text.Length || text[pos] != '"') throw new IOException("Expected JSON string");
        pos++;
        var sb = new StringBuilder();
        while (pos < text.Length) {
          char c = text[pos++];
          if (c == '"') return sb.ToString();
          if (c < 0x20) throw new IOException("Unescaped control character in JSON string");
          if (c == '\\') {
            if (pos >= text.Length) throw new IOException("Truncated JSON escape");
            char esc = text[pos++];
            if (esc == '"' || esc == '\\' || esc == '/') sb.Append(esc);
            else if (esc == 'b') sb.Append('\b');
            else if (esc == 'f') sb.Append('\f');
            else if (esc == 'n') sb.Append('\n');
            else if (esc == 'r') sb.Append('\r');
            else if (esc == 't') sb.Append('\t');
            else if (esc == 'u') {
              if (pos + 4 > text.Length) throw new IOException("Truncated unicode escape");
              for (int k = 0; k < 4; ++k) {
                if (!IsHexDigit(text[pos + k])) throw new IOException("Invalid unicode escape");
              }
              sb.Append((char)Convert.ToInt32(text.Substring(pos, 4), 16));
              pos += 4;
            } else throw new IOException("Unsupported JSON escape");
          } else sb.Append(c);
        }
        throw new IOException("Unterminated JSON string");
      }
      public bool ReadBool() {
        SkipWs();
        if (pos + 4 <= text.Length && text.Substring(pos, 4) == "true") { pos += 4; return true; }
        if (pos + 5 <= text.Length && text.Substring(pos, 5) == "false") { pos += 5; return false; }
        throw new IOException("Expected JSON boolean");
      }
      public long ReadInt64() {
        SkipWs();
        int start = pos;
        if (pos < text.Length && text[pos] == '-') pos++;
        int digitsStart = pos;
        while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9') pos++;
        if (pos == digitsStart) throw new IOException("Expected JSON integer");
        return Int64.Parse(text.Substring(start, pos - start), CultureInfo.InvariantCulture);
      }
      void SkipNumber() {
        SkipWs();
        if (pos < text.Length && text[pos] == '-') pos++;
        if (pos >= text.Length) throw new IOException("Expected JSON number");
        if (text[pos] == '0') {
          pos++;
        } else if (text[pos] >= '1' && text[pos] <= '9') {
          while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9') pos++;
        } else {
          throw new IOException("Invalid JSON number");
        }
        if (pos < text.Length && text[pos] == '.') {
          pos++;
          int fracStart = pos;
          while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9') pos++;
          if (pos == fracStart) throw new IOException("Invalid JSON fraction");
        }
        if (pos < text.Length && (text[pos] == 'e' || text[pos] == 'E')) {
          pos++;
          if (pos < text.Length && (text[pos] == '+' || text[pos] == '-')) pos++;
          int expStart = pos;
          while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9') pos++;
          if (pos == expStart) throw new IOException("Invalid JSON exponent");
        }
      }
      void SkipValue(int depth) {
        if (depth > 32) throw new IOException("JSON nesting depth exceeded");
        SkipWs();
        if (pos >= text.Length) throw new IOException("Unexpected end of JSON");
        char c = text[pos];
        if (c == '"') { ReadString(); return; }
        if (c == OpenBrace) {
          pos++;
          SkipWs();
          if (pos < text.Length && text[pos] == CloseBrace) { pos++; return; }
          while (true) {
            ReadString();
            Expect(':');
            SkipValue(depth + 1);
            SkipWs();
            if (pos < text.Length && text[pos] == ',') { pos++; continue; }
            Expect(CloseBrace);
            return;
          }
        }
        if (c == '[') {
          pos++;
          SkipWs();
          if (pos < text.Length && text[pos] == ']') { pos++; return; }
          while (true) {
            SkipValue(depth + 1);
            SkipWs();
            if (pos < text.Length && text[pos] == ',') { pos++; continue; }
            Expect(']');
            return;
          }
        }
        if (c == 't' && pos + 4 <= text.Length && text.Substring(pos, 4) == "true") { pos += 4; return; }
        if (c == 'f' && pos + 5 <= text.Length && text.Substring(pos, 5) == "false") { pos += 5; return; }
        if (c == 'n' && pos + 4 <= text.Length && text.Substring(pos, 4) == "null") { pos += 4; return; }
        if (c == '-' || (c >= '0' && c <= '9')) { SkipNumber(); return; }
        throw new IOException("Unexpected JSON token");
      }
      public StagedPsEnvelope ReadStagedPsEnvelope() {
        var env = new StagedPsEnvelope();
        var seenKeys = new Dictionary<string, bool>(StringComparer.Ordinal);
        Expect(OpenBrace);
        SkipWs();
        if (pos < text.Length && text[pos] == CloseBrace) { pos++; }
        else {
          while (true) {
            string key = ReadString();
            if (seenKeys.ContainsKey(key)) throw new IOException("Duplicate key in staged PowerShell payload JSON: " + key);
            seenKeys[key] = true;
            Expect(':');
            if (key == "m") env.Magic = ReadString();
            else if (key == "b") env.BinaryBase64 = ReadString();
            else if (key == "program") env.Program = ReadString();
            else if (key == "commandLine") env.CommandLine = ReadString();
            else if (key == "cwd") env.Cwd = ReadString();
            else SkipValue(1);
            SkipWs();
            if (pos < text.Length && text[pos] == ',') { pos++; continue; }
            Expect(CloseBrace);
            break;
          }
        }
        SkipWs();
        if (pos != text.Length) throw new IOException("Trailing data in staged PowerShell payload JSON");
        return env;
      }
      PathHolder ReadHolder() {
        var holder = new PathHolder();
        Expect(OpenBrace);
        SkipWs();
        if (pos < text.Length && text[pos] == CloseBrace) { pos++; return holder; }
        while (true) {
          string key = ReadString();
          Expect(':');
          if (key == "pid") holder.Pid = (int)ReadInt64();
          else if (key == "startTimeUtc") holder.StartTimeUtc = ReadInt64();
          else if (key == "id") holder.Id = ReadString();
          else if (key == "sandboxSid") holder.SandboxSid = ReadString();
          else if (key == "sid") holder.SandboxSid = ReadString();
          else if (key == "identityVersion") holder.IdentityVersion = (int)ReadInt64();
          else throw new IOException("Unknown holder field: " + key);
          SkipWs();
          if (pos < text.Length && text[pos] == ',') { pos++; continue; }
          Expect(CloseBrace);
          return holder;
        }
      }
      public SharedPathState ReadState() {
        var state = new SharedPathState();
        Expect(OpenBrace);
        SkipWs();
        if (pos < text.Length && text[pos] == CloseBrace) { pos++; return state; }
        while (true) {
          string key = ReadString();
          Expect(':');
          if (key == "canonicalPath") state.CanonicalPath = ReadString();
          else if (key == "fileIdentity") state.FileIdentity = ReadString();
          else if (key == "originalDaclSddl") ReadString(); // Ignore legacy field; DACL is never overwritten on release.
          else if (key == "originalLabelSddl") state.OriginalLabelSddl = ReadString();
          else if (key == "appliedLowLabel") state.AppliedLowLabel = ReadBool();
          else if (key == "holders") {
            Expect('[');
            SkipWs();
            if (pos < text.Length && text[pos] == ']') { pos++; }
            else {
              while (true) {
                state.Holders.Add(ReadHolder());
                SkipWs();
                if (pos < text.Length && text[pos] == ',') { pos++; continue; }
                Expect(']');
                break;
              }
            }
          } else throw new IOException("Unknown shared state field: " + key);
          SkipWs();
          if (pos < text.Length && text[pos] == ',') { pos++; continue; }
          Expect(CloseBrace);
          return state;
        }
      }
      public SharedStateSidHints ReadSidHints() {
        var hints = new SharedStateSidHints();
        var seenKeys = new Dictionary<string, bool>(StringComparer.Ordinal);
        Expect(OpenBrace);
        SkipWs();
        if (pos < text.Length && text[pos] == CloseBrace) { pos++; }
        else {
          while (true) {
            string key = ReadString();
            if (seenKeys.ContainsKey(key)) throw new IOException("Duplicate key in shared state SID hints JSON: " + key);
            seenKeys[key] = true;
            Expect(':');
            if (key == "pathHash") hints.PathHash = ReadString();
            else if (key == "fileIdentity") hints.FileIdentity = ReadString();
            else if (key == "holders") {
              Expect('[');
              SkipWs();
              if (pos < text.Length && text[pos] == ']') { pos++; }
              else {
                while (true) {
                  hints.Holders.Add(ReadHolder());
                  SkipWs();
                  if (pos < text.Length && text[pos] == ',') { pos++; continue; }
                  Expect(']');
                  break;
                }
              }
            } else throw new IOException("Unknown shared state SID hints field: " + key);
            SkipWs();
            if (pos < text.Length && text[pos] == ',') { pos++; continue; }
            Expect(CloseBrace);
            break;
          }
        }
        SkipWs();
        if (pos != text.Length) throw new IOException("Trailing data in shared state SID hints JSON");
        return hints;
      }
    }

    static bool StateMatchesWorkspaceIdentity(SharedPathState state, string expectedFileIdentity, string expectedExactPath) {
      return StateMatchesWorkspaceIdentity(state, expectedFileIdentity, expectedExactPath, null);
    }

    static bool StateMatchesWorkspaceIdentity(SharedPathState state, string expectedFileIdentity, string expectedExactPath, string transitionalNtfsFileIdentity128) {
      if (state == null || String.IsNullOrEmpty(state.CanonicalPath)) return false;
      if (!String.IsNullOrEmpty(expectedFileIdentity)) {
        if (!String.IsNullOrEmpty(state.FileIdentity)) {
          // Persisted NTFS/ReFS File-ID matches expectedFileIdentity directly (or
          // the confirmed-NTFS transitional 128-bit File-ID from the same pinned handle) —
          // accept even when the workspace directory was renamed (state.CanonicalPath
          // != expectedExactPath) or another object was created at the old path!
          return FileIdentityMatchesPrimaryOrTransitional128(state.FileIdentity, expectedFileIdentity, transitionalNtfsFileIdentity128);
        }
        string stateFileIdentity = "";
        string stateExactPath = "";
        string stateTransitional128 = "";
        bool resolved = TryResolveWorkspaceIdentity(state.CanonicalPath, out stateFileIdentity, out stateExactPath, out stateTransitional128);
        if (resolved) {
          if (!String.IsNullOrEmpty(stateFileIdentity)) {
            return FileIdentityMatchesPrimaryOrTransitional128(stateFileIdentity, expectedFileIdentity, transitionalNtfsFileIdentity128) ||
              (!String.IsNullOrEmpty(stateTransitional128) && FileIdentityMatchesPrimaryOrTransitional128(stateTransitional128, expectedFileIdentity, transitionalNtfsFileIdentity128));
          }
          return String.Equals(stateExactPath, expectedExactPath, StringComparison.Ordinal);
        }
        return false;
      }
      return String.Equals(CanonicalTargetPath(state.CanonicalPath), expectedExactPath, StringComparison.Ordinal);
    }

    // Validate a pre-File-ID legacy uppercased path-hash state record during
    // rolling upgrade so active holders can be adopted into the canonical File-ID
    // state record without ever adopting a mismatched File-ID or a distinct
    // case-sensitive NTFS sibling ("Jobs" vs "jobs"). NEVER swallow transient
    // IOException / UnauthorizedAccessException from TryResolveWorkspaceIdentity
    // into false: propagate fail-closed so ReleasePathStateCore and
    // AcquirePathState never drop live legacy holders on transient errors.
    static bool MatchesLegacyPathState(SharedPathState state, string expectedFileIdentity, string expectedExactPath) {
      return MatchesLegacyPathState(state, expectedFileIdentity, expectedExactPath, null);
    }

    static bool MatchesLegacyPathState(SharedPathState state, string expectedFileIdentity, string expectedExactPath, string transitionalNtfsFileIdentity128) {
      if (state == null || String.IsNullOrEmpty(state.CanonicalPath) || String.IsNullOrEmpty(expectedExactPath)) {
        return false;
      }
      if (!String.IsNullOrEmpty(expectedFileIdentity)) {
        if (!String.IsNullOrEmpty(state.FileIdentity)) {
          if (!String.Equals(LegacyCanonicalPath(state.CanonicalPath), LegacyCanonicalPath(expectedExactPath), StringComparison.Ordinal)) {
            return false;
          }
          return FileIdentityMatchesPrimaryOrTransitional128(state.FileIdentity, expectedFileIdentity, transitionalNtfsFileIdentity128);
        }
        string stateFileIdentity = "";
        string stateExactPath = "";
        string stateTransitional128 = "";
        bool resolved = TryResolveWorkspaceIdentity(state.CanonicalPath, out stateFileIdentity, out stateExactPath, out stateTransitional128);
        if (!resolved) return false;
        if (!String.Equals(stateExactPath.ToUpperInvariant(), expectedExactPath.ToUpperInvariant(), StringComparison.Ordinal)) {
          return false;
        }
        if (!String.IsNullOrEmpty(stateFileIdentity)) {
          return FileIdentityMatchesPrimaryOrTransitional128(stateFileIdentity, expectedFileIdentity, transitionalNtfsFileIdentity128) ||
            (!String.IsNullOrEmpty(stateTransitional128) && FileIdentityMatchesPrimaryOrTransitional128(stateTransitional128, expectedFileIdentity, transitionalNtfsFileIdentity128));
        }
        return String.Equals(stateExactPath, expectedExactPath, StringComparison.Ordinal);
      }
      if (!String.Equals(LegacyCanonicalPath(state.CanonicalPath), LegacyCanonicalPath(expectedExactPath), StringComparison.Ordinal)) {
        return false;
      }
      return String.IsNullOrEmpty(state.FileIdentity);
    }

    static bool StateMatchesPathHash(SharedPathState state, string pathHash) {
      if (state == null || String.IsNullOrEmpty(state.CanonicalPath) || String.IsNullOrEmpty(pathHash)) {
        return false;
      }
      string liveFileIdentity = "";
      string liveExactPath = "";
      string liveTransitionalFileIdentity128 = "";
      bool resolved = false;
      try {
        resolved = TryResolveWorkspaceIdentity(state.CanonicalPath, out liveFileIdentity, out liveExactPath, out liveTransitionalFileIdentity128);
      } catch (UnauthorizedAccessException) {
        if (!String.IsNullOrEmpty(state.FileIdentity)) {
          return String.Equals(ComputeFileIdentityStateHash(state.FileIdentity), pathHash, StringComparison.OrdinalIgnoreCase);
        }
        return false;
      } catch (IOException) {
        if (!String.IsNullOrEmpty(state.FileIdentity)) {
          return String.Equals(ComputeFileIdentityStateHash(state.FileIdentity), pathHash, StringComparison.OrdinalIgnoreCase);
        }
        return false;
      }
      if (resolved) {
        if (!String.IsNullOrEmpty(liveFileIdentity)) {
          if (String.Equals(ComputeFileIdentityStateHash(liveFileIdentity), pathHash, StringComparison.OrdinalIgnoreCase)) {
            return String.IsNullOrEmpty(state.FileIdentity) ||
              FileIdentityMatchesPrimaryOrTransitional128(state.FileIdentity, liveFileIdentity, liveTransitionalFileIdentity128);
          }
          if (!String.IsNullOrEmpty(liveTransitionalFileIdentity128) &&
              String.Equals(ComputeFileIdentityStateHash(liveTransitionalFileIdentity128), pathHash, StringComparison.OrdinalIgnoreCase)) {
            return String.IsNullOrEmpty(state.FileIdentity) ||
              FileIdentityMatchesPrimaryOrTransitional128(state.FileIdentity, liveFileIdentity, liveTransitionalFileIdentity128);
          }
          if (!String.IsNullOrEmpty(state.FileIdentity)) {
            // Replacement directory at the same path has a different live File-ID:
            // allow orphan sweep to load and delete the stale record while
            // MatchesLiveFileIdentity prevents restoring the old label onto it.
            return String.Equals(ComputeFileIdentityStateHash(state.FileIdentity), pathHash, StringComparison.OrdinalIgnoreCase);
          }
          return String.Equals(LegacyPathStateHash(liveExactPath), pathHash, StringComparison.OrdinalIgnoreCase) ||
            String.Equals(Sha256Hex(liveExactPath), pathHash, StringComparison.OrdinalIgnoreCase);
        }
        if (String.Equals(Sha256Hex("PATH:" + liveExactPath), pathHash, StringComparison.OrdinalIgnoreCase)) {
          return true;
        }
        return String.IsNullOrEmpty(state.FileIdentity) &&
          String.Equals(LegacyPathStateHash(liveExactPath), pathHash, StringComparison.OrdinalIgnoreCase);
      }
      if (!String.IsNullOrEmpty(state.FileIdentity)) {
        return String.Equals(ComputeFileIdentityStateHash(state.FileIdentity), pathHash, StringComparison.OrdinalIgnoreCase);
      }
      string norm = NormalizedExactPath(state.CanonicalPath);
      return String.Equals(Sha256Hex("PATH:" + norm), pathHash, StringComparison.OrdinalIgnoreCase) ||
        String.Equals(Sha256Hex(norm.ToUpperInvariant()), pathHash, StringComparison.OrdinalIgnoreCase);
    }

    // Phase-1 (and optional Phase-2) pinned-handle gate: validate non-reparse
    // regular file, bounded size (<= MAX_SHARED_STATE_BYTES = 1 MiB), non-NULL
    // DACL, non-broad owner (strictly restricting %LOCALAPPDATA% to {SYSTEM,
    // Administrators, currentUserSid} while allowing non-broad user owners in
    // %ProgramData% to proceed to Phase-2 WorkspaceAuthorizesUserSid), and zero
    // broad write ACEs directly on the SAME SafeFileHandle used for reading.
    static void VerifyPreReadStateFile(SafeFileHandle safeHandle, string statePath, string workspacePath) {
      VerifyPreReadStateFile(safeHandle, statePath, workspacePath, null);
    }

    static void VerifyPreReadStateFile(SafeFileHandle safeHandle, string statePath, string workspacePath, SafeFileHandle workspaceHandle) {
      if (safeHandle == null || safeHandle.IsInvalid)
        throw new FileNotFoundException("Shared sandbox state file is missing: " + statePath, statePath);
      bool addedRef = false;
      try {
        safeHandle.DangerousAddRef(ref addedRef);
        IntPtr handle = safeHandle.DangerousGetHandle();
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to inspect shared sandbox state file attributes: " + statePath + " (" + new Win32Exception(infoErr).Message + ")", new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in shared sandbox state");
        if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
          throw new IOException("Shared sandbox state path is a directory: " + statePath);
        long fileSize = (((long)info.FileSizeHigh) << 32) | (long)info.FileSizeLow;
        if (fileSize < 0 || fileSize > MAX_SHARED_STATE_BYTES)
          throw new IOException("Shared sandbox state file exceeds maximum size: " + statePath);
        IntPtr ownerPtr, groupPtr, daclPtr, saclPtr, sd;
        uint secErr = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          out ownerPtr, out groupPtr, out daclPtr, out saclPtr, out sd);
        if (secErr != 0)
          throw new IOException("Failed to inspect shared sandbox state file security: " + statePath + " (" + new Win32Exception((int)secErr).Message + ")", new Win32Exception((int)secErr));
        try {
          if (daclPtr == IntPtr.Zero)
            throw new IOException("Shared sandbox state file has untrusted NULL DACL: " + statePath);
          if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
            throw new IOException("Untrusted shared sandbox state file owner: " + statePath);
          bool inUserDir = IsPathInsideUserGrantsDirectory(statePath);
          SecurityIdentifier currentUserSid = inUserDir ? CurrentUserSid() : null;
          var systemSid = inUserDir ? new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null) : null;
          var adminsSid = inUserDir ? new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) : null;
          var fileOwner = new SecurityIdentifier(ownerPtr);
          if (IsBroadUntrustedSid(fileOwner))
            throw new IOException("Untrusted shared sandbox state file owner: " + statePath);
          if (inUserDir) {
            if (currentUserSid == null ||
                (!fileOwner.Equals(systemSid) && !fileOwner.Equals(adminsSid) && !fileOwner.Equals(currentUserSid))) {
              throw new IOException("Untrusted per-user sandbox state file owner: " + statePath);
            }
          }
          bool hasWorkspaceHandle = workspaceHandle != null && !workspaceHandle.IsInvalid;
          List<SecurityIdentifier> trusted = null;
          if (hasWorkspaceHandle) {
            bool workspaceOwnerUnavailable;
            trusted = TrustedStateSidsOnHandle(workspaceHandle, out workspaceOwnerUnavailable, true);
            if (workspaceOwnerUnavailable)
              throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + statePath);
            if (!SidInList(fileOwner, trusted)) {
              if (!WorkspaceAuthorizesUserSidOnHandle(workspaceHandle, fileOwner, true))
                throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + statePath);
              trusted.Add(fileOwner);
            }
          } else if (!String.IsNullOrEmpty(workspacePath)) {
            bool workspaceOwnerUnavailable;
            trusted = TrustedStateSids(workspacePath, out workspaceOwnerUnavailable, true);
            if (workspaceOwnerUnavailable)
              throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + statePath);
            if (!SidInList(fileOwner, trusted)) {
              if (!WorkspaceAuthorizesUserSid(workspacePath, fileOwner, true))
                throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + statePath);
              trusted.Add(fileOwner);
            }
          }
          AclSizeInfo aclInfo;
          if (!GetAclInformation(daclPtr, out aclInfo, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
            int e = Marshal.GetLastWin32Error();
            throw new IOException("Failed to inspect shared sandbox state file DACL entries: " + new Win32Exception(e).Message, new Win32Exception(e));
          }
          bool hasRestrictiveOwnerRights = false;
          bool workspaceExists = hasWorkspaceHandle ||
            (!String.IsNullOrEmpty(workspacePath) && StateFileExistsOrInaccessible(workspacePath));
          for (uint i = 0; i < aclInfo.AceCount; ++i) {
            IntPtr acePtr;
            if (!GetAce(daclPtr, i, out acePtr)) {
              int e = Marshal.GetLastWin32Error();
              throw new IOException("Failed to read shared sandbox state file ACE: " + new Win32Exception(e).Message, new Win32Exception(e));
            }
            AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
            if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
            if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
              throw new IOException("Unsupported ACL rule on shared sandbox state file: " + statePath);
            IntPtr aceSidPtr = new IntPtr(acePtr.ToInt64() + 8);
            if (!IsValidSid(aceSidPtr))
              throw new IOException("Shared sandbox state file contains an invalid trustee SID: " + statePath);
            var sid = new SecurityIdentifier(aceSidPtr);
            uint rawMask = unchecked((uint)Marshal.ReadInt32(acePtr, 4));
            if (!inUserDir && sid.Equals(OwnerRightsSid)) {
              if (!IsRestrictiveOwnerRightsMask(rawMask))
                throw new IOException("Shared sandbox state file OWNER RIGHTS ACE grants excessive permissions: " + statePath);
              if ((header.AceFlags & INHERIT_ONLY_ACE) == 0) {
                hasRestrictiveOwnerRights = true;
              }
              continue;
            }
            uint mask = ExpandGenericFileRights(rawMask);
            if ((mask & STATE_WRITE_ACCESS_MASK) == 0) continue;
            if (IsBroadUntrustedSid(sid))
              throw new IOException("Shared sandbox state file grants write access to broad untrusted principal: " + statePath);
            if (inUserDir) {
              if (currentUserSid == null ||
                  (!sid.Equals(systemSid) && !sid.Equals(adminsSid) && !sid.Equals(currentUserSid))) {
                throw new IOException("Per-user sandbox state file grants write access to untrusted principal: " + statePath);
              }
            }
            if (trusted != null && !SidInList(sid, trusted)) {
              bool authorized = hasWorkspaceHandle
                ? WorkspaceAuthorizesUserSidOnHandle(workspaceHandle, sid, true)
                : WorkspaceAuthorizesUserSid(workspacePath, sid, true);
              if (!authorized)
                throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + statePath);
              trusted.Add(sid);
            }
            if (!inUserDir && workspaceExists &&
                (mask & OWNER_RIGHTS_FORBIDDEN_MASK) != 0) {
              bool privileged = hasWorkspaceHandle
                ? IsPrivilegedOrWorkspaceOwnerOnHandle(sid, workspaceHandle, true)
                : IsPrivilegedOrWorkspaceOwner(sid, workspacePath, true);
              if (!privileged)
                throw new IOException("Shared sandbox state file grants administrative DACL/owner rights to non-owner principal: " + statePath);
            }
          }
          if (!inUserDir && hasWorkspaceHandle &&
              !IsPrivilegedOrWorkspaceOwnerOnHandle(fileOwner, workspaceHandle, true) && !hasRestrictiveOwnerRights) {
            throw new IOException("Shared sandbox state file owned by non-owner user is missing restrictive OWNER RIGHTS (S-1-3-4) ACE: " + statePath);
          }
          if (!inUserDir && !hasWorkspaceHandle && !String.IsNullOrEmpty(workspacePath) &&
              !IsPrivilegedOrWorkspaceOwner(fileOwner, workspacePath, true) && !hasRestrictiveOwnerRights) {
            throw new IOException("Shared sandbox state file owned by non-owner user is missing restrictive OWNER RIGHTS (S-1-3-4) ACE: " + statePath);
          }
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      } finally {
        if (addedRef) safeHandle.DangerousRelease();
      }
    }

    // Open statePath with pinned CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT),
    // validate attributes/size/owner/DACL directly on that SAME SafeFileHandle,
    // and read at most MAX_SHARED_STATE_BYTES + 1 bytes via FileStream so any
    // concurrent growth past 1 MiB fails closed BEFORE decoding any string.
    static string ReadValidatedStateFileText(string statePath, string workspacePath) {
      return ReadValidatedStateFileText(statePath, workspacePath, null);
    }

    static string ReadValidatedStateFileText(string statePath, string workspacePath, SafeFileHandle workspaceHandle) {
      if (String.IsNullOrEmpty(statePath))
        throw new FileNotFoundException("Shared sandbox state file is missing: " + statePath, statePath);
      IntPtr rawHandle = CreateFileW(
        statePath,
        GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (rawHandle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        if (openErr == 2 || openErr == 3) {
          throw new FileNotFoundException("Shared sandbox state file is missing: " + statePath, statePath);
        }
        if (openErr == 5) {
          throw new UnauthorizedAccessException("Access denied opening shared sandbox state file: " + statePath);
        }
        throw new IOException("Failed to open shared sandbox state file: " + statePath + " (" + new Win32Exception(openErr).Message + ")", new Win32Exception(openErr));
      }
      using (var safeHandle = new SafeFileHandle(rawHandle, true)) {
        if (workspaceHandle != null) {
          VerifyPreReadStateFile(safeHandle, statePath, workspacePath, workspaceHandle);
        } else {
          VerifyPreReadStateFile(safeHandle, statePath, workspacePath);
        }
        byte[] chunk = new byte[4096];
        int totalRead = 0;
        using (var stream = new FileStream(safeHandle, FileAccess.Read, 4096, false))
        using (var ms = new MemoryStream()) {
          while (true) {
            int want = Math.Min(chunk.Length, (MAX_SHARED_STATE_BYTES + 1) - totalRead);
            if (want <= 0) {
              throw new IOException("Shared sandbox state file exceeds maximum size: " + statePath);
            }
            int read = stream.Read(chunk, 0, want);
            if (read <= 0) break;
            totalRead += read;
            if (totalRead > MAX_SHARED_STATE_BYTES) {
              throw new IOException("Shared sandbox state file exceeds maximum size: " + statePath);
            }
            ms.Write(chunk, 0, read);
          }
          byte[] data = ms.ToArray();
          int offset = 0;
          if (data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) {
            offset = 3;
          }
          var strictUtf8 = new UTF8Encoding(false, true);
          return strictUtf8.GetString(data, offset, data.Length - offset);
        }
      }
    }

    static SharedPathState LoadSharedStateOnHandle(string statePath, SafeFileHandle workspaceHandle) {
      if (workspaceHandle == null || workspaceHandle.IsInvalid) {
        throw new IOException("Pinned workspace handle unavailable for shared sandbox state validation: " + statePath);
      }
      string raw = ReadValidatedStateFileText(statePath, null, workspaceHandle);
      SharedPathState state = new SimpleJsonParser(raw).ReadState();
      HydrateHolderSidHintsFromSidecar(statePath, state, null, workspaceHandle);
      return state;
    }

    static SharedPathState LoadSharedState(string statePath, string workspacePath) {
      if (!String.IsNullOrEmpty(workspacePath)) {
        string raw = ReadValidatedStateFileText(statePath, workspacePath);
        SharedPathState stateWithWorkspace = new SimpleJsonParser(raw).ReadState();
        HydrateHolderSidHintsFromSidecar(statePath, stateWithWorkspace, workspacePath, null);
        return stateWithWorkspace;
      }
      // Orphan sweep / unknown-workspace path (workspacePath == null):
      // 1. Pre-read gate + bounded pinned-handle read: verify non-reparse
      //    regular file, bounded size (<= 1 MiB), non-NULL DACL, non-broad
      //    owner, and zero broad write ACEs on the SAME SafeFileHandle before
      //    parsing JSON.
      string preRaw = ReadValidatedStateFileText(statePath, null);
      SharedPathState state = new SimpleJsonParser(preRaw).ReadState();
      if (String.IsNullOrEmpty(state.CanonicalPath))
        throw new IOException("Shared sandbox state file is missing canonicalPath: " + statePath);
      string baseName = Path.GetFileNameWithoutExtension(statePath);
      if (!String.IsNullOrEmpty(baseName) && baseName.StartsWith("state-", StringComparison.OrdinalIgnoreCase)) {
        string expectedHash = baseName.Substring("state-".Length);
        if (expectedHash.Length == 64 && !StateMatchesPathHash(state, expectedHash)) {
          throw new IOException("Shared sandbox state identity hash mismatch: " + statePath);
        }
      }
      // 2. Resolve workspacePath = state.CanonicalPath (falling back to a pinned
      //    OpenFileById workspace SafeFileHandle when state.FileIdentity is
      //    present and state.CanonicalPath no longer matches) and validate full
      //    trust directly on the live renamed workspace handle (recognizing BOTH
      //    workspaceOwner A and workspace-authorized fileOwner B, while rejecting
      //    unauthorized third parties and broad principals).
      string resolvedWorkspacePath = state.CanonicalPath;
      SafeFileHandle pinnedWorkspaceHandle = null;
      try {
        if (!String.IsNullOrEmpty(state.FileIdentity)) {
          LiveIdentityStatus atPathStatus;
          bool checkAtPathFailed = false;
          try {
            atPathStatus = CheckLiveFileIdentity(state.CanonicalPath, state.FileIdentity, false);
          } catch (UnauthorizedAccessException) {
            atPathStatus = LiveIdentityStatus.Mismatch;
            checkAtPathFailed = true;
          } catch (IOException) {
            atPathStatus = LiveIdentityStatus.Mismatch;
            checkAtPathFailed = true;
          }
          if (atPathStatus != LiveIdentityStatus.Match) {
            ByIdOpenStatus byIdStatus;
            if (TryOpenPinnedDirectoryByFileIdentity(state.CanonicalPath, state.FileIdentity, READ_CONTROL | FILE_READ_ATTRIBUTES, out pinnedWorkspaceHandle, out byIdStatus)) {
              // Validate User B's ACE directly against pinnedWorkspaceHandle!
            } else if (byIdStatus == ByIdOpenStatus.VolumeUnavailable) {
              throw new IOException("Target NTFS volume for File-ID " + state.FileIdentity + " is unavailable while validating shared state: " + statePath + FormatLastByIdOpenDetail());
            } else if (byIdStatus == ByIdOpenStatus.BlockedReparse) {
              throw new IOException("Target directory for File-ID " + state.FileIdentity + " bears reparse metadata while validating shared state: " + statePath);
            } else if (byIdStatus != ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
              throw new IOException("Target directory for File-ID " + state.FileIdentity + " returned unexpected attributes while validating shared state: " + statePath);
            } else if (checkAtPathFailed) {
              throw new IOException("Failed to verify workspace identity at " + state.CanonicalPath + " while validating shared state: " + statePath);
            }
          }
        }
        if (pinnedWorkspaceHandle != null) {
          if (!IsTrustedStateFileOnHandle(statePath, pinnedWorkspaceHandle, true))
            throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + statePath);
          string postRawHandle = ReadValidatedStateFileText(statePath, null, pinnedWorkspaceHandle);
          if (!String.Equals(postRawHandle, preRaw, StringComparison.Ordinal))
            throw new IOException("Shared sandbox state file changed concurrently during verification: " + statePath);
          HydrateHolderSidHintsFromSidecar(statePath, state, null, pinnedWorkspaceHandle);
          return state;
        }
        if (!IsTrustedStateFile(statePath, resolvedWorkspacePath))
          throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + statePath);
        // 3. Re-read via pinned-handle bounded reader with full workspace trust
        //    to confirm the state file did not change between pre-read parse and
        //    post-parse trust verification.
        string postRaw = ReadValidatedStateFileText(statePath, resolvedWorkspacePath);
        if (!String.Equals(postRaw, preRaw, StringComparison.Ordinal))
          throw new IOException("Shared sandbox state file changed concurrently during verification: " + statePath);
        HydrateHolderSidHintsFromSidecar(statePath, state, resolvedWorkspacePath, null);
        return state;
      } finally {
        if (pinnedWorkspaceHandle != null) pinnedWorkspaceHandle.Dispose();
      }
    }

    static bool IsPathInsideUserGrantsDirectory(string filePath) {
      if (String.IsNullOrEmpty(filePath)) return false;
      string userDir = TryGetUserGrantsDir();
      if (String.IsNullOrEmpty(userDir)) return false;
      return IsSameOrDescendant(userDir, filePath);
    }

    // Collect verified active non-broad UnitFlow synthetic/AppContainer sandbox
    // SIDs strictly from already-validated live holders in trusted shared state
    // records (every holder already verified via IsHolderAlive and loaded from
    // an owner/ACL-trusted state file). Derives each live holder's deterministic
    // synthetic restricted-token SID directly from h.Id (so strictly legacy-
    // compatible NTFS {pid, startTimeUtc, id} JSON STILL supports cross-account
    // overlapping restricted-token launches!) and also accepts explicit verified
    // h.SandboxSid values (e.g. on ReFS or in-memory during acquisition).
    static List<SecurityIdentifier> CollectActiveHolderSandboxSids(List<PathHolder> holders) {
      var sids = new List<SecurityIdentifier>();
      if (holders == null) return sids;
      for (int i = 0; i < holders.Count; ++i) {
        PathHolder h = holders[i];
        if (h == null) continue;
        if (!IsUnitFlowProfileName(h.Id)) continue;
        SecurityIdentifier derivedRestricted = TryDeriveRestrictedTokenSid(h.Id);
        if (derivedRestricted != null && !SidInList(derivedRestricted, sids)) {
          sids.Add(derivedRestricted);
        }
        if (String.IsNullOrEmpty(h.SandboxSid)) continue;
        try {
          var sid = new SecurityIdentifier(h.SandboxSid);
          if (IsBroadAppContainerOrWellKnownSid(sid)) continue;
          if (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
              sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) continue;
          string val = sid.Value;
          if (val.StartsWith("S-1-15-", StringComparison.OrdinalIgnoreCase)) {
            SecurityIdentifier derivedApp = TryDeriveAppContainerSid(h.Id);
            SecurityIdentifier derivedCap = TryDeriveWorkspaceCapabilitySid(h.Id);
            bool matchesDerived =
              (derivedApp != null && sid.Equals(derivedApp)) ||
              (derivedCap != null && sid.Equals(derivedCap));
            if (!matchesDerived) continue;
          } else if (!val.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase)) {
            continue;
          }
          if (!SidInList(sid, sids)) sids.Add(sid);
        } catch (ArgumentException) {
        }
      }
      return sids;
    }

    static FileSecurity BuildStateFileSecurityForSave(string targetFile, string workspacePath) {
      return BuildStateFileSecurityForSave(targetFile, workspacePath, null);
    }

    static FileSecurity BuildStateFileSecurityForSave(string targetFile, string workspacePath, List<SecurityIdentifier> activeTrustedSandboxSids) {
      bool inUserDir = !String.IsNullOrEmpty(targetFile) && IsPathInsideUserGrantsDirectory(targetFile);
      FileSecurity fileSecurity = BuildStateFileSecurity(workspacePath, !inUserDir, activeTrustedSandboxSids);
      if (String.IsNullOrEmpty(targetFile) || !StateFileExistsOrInaccessible(targetFile) || inUserDir) {
        return fileSecurity;
      }
      if (!IsTrustedStateFile(targetFile, workspacePath)) {
        throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + targetFile);
      }
      bool unused;
      List<SecurityIdentifier> granted = TrustedStateSids(workspacePath, out unused, true);
      if (!String.IsNullOrEmpty(workspacePath)) {
        List<SecurityIdentifier> authorizedUsers = EnumerateWorkspaceAuthorizedUserSids(workspacePath, activeTrustedSandboxSids);
        for (int i = 0; i < authorizedUsers.Count; ++i) {
          if (!SidInList(authorizedUsers[i], granted)) granted.Add(authorizedUsers[i]);
        }
      }
      FileSecurity existingSec = File.GetAccessControl(targetFile, AccessControlSections.Owner | AccessControlSections.Access);
      SecurityIdentifier existingOwner = existingSec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
      if (existingOwner != null && !IsBroadUntrustedSid(existingOwner) && !SidInList(existingOwner, granted) &&
          !String.IsNullOrEmpty(workspacePath) && WorkspaceAuthorizesUserSid(workspacePath, existingOwner, true)) {
        fileSecurity.AddAccessRule(new FileSystemAccessRule(existingOwner, AuthorizedUserStateFileRights, AccessControlType.Allow));
        granted.Add(existingOwner);
      }
      AuthorizationRuleCollection rules = existingSec.GetAccessRules(true, true, typeof(SecurityIdentifier));
      foreach (AuthorizationRule rawRule in rules) {
        var rule = rawRule as FileSystemAccessRule;
        if (rule == null || rule.AccessControlType != AccessControlType.Allow) continue;
        uint mask = ExpandGenericFileRights(unchecked((uint)rule.FileSystemRights));
        if ((mask & STATE_WRITE_ACCESS_MASK) == 0) continue;
        var sid = rule.IdentityReference as SecurityIdentifier;
        if (sid == null || IsBroadUntrustedSid(sid) || SidInList(sid, granted)) continue;
        if (!String.IsNullOrEmpty(workspacePath) && WorkspaceAuthorizesUserSid(workspacePath, sid, true)) {
          fileSecurity.AddAccessRule(new FileSystemAccessRule(sid, AuthorizedUserStateFileRights, AccessControlType.Allow));
          granted.Add(sid);
        }
      }
      return fileSecurity;
    }

    static void SaveSharedState(string file, SharedPathState state, string workspacePath) {
      bool legacyCompatibleFormat = state == null || !IsFileIdentity128(state.FileIdentity);
      SaveSharedState(file, state, workspacePath, legacyCompatibleFormat);
    }

    static void SaveSharedState(string file, SharedPathState state, string workspacePath, bool legacyFid64Format) {
      if (state != null && !String.IsNullOrEmpty(file) && !String.IsNullOrEmpty(workspacePath)) {
        HydrateHolderSidHintsFromSidecar(file, state, workspacePath, null);
      }
      string tmp = file + "." + Guid.NewGuid().ToString("N") + ".tmp";
      byte[] data = Encoding.UTF8.GetBytes(SerializeSharedState(state, legacyFid64Format));
      List<SecurityIdentifier> activeTrustedSandboxSids = CollectActiveHolderSandboxSids(state != null ? state.Holders : null);
      FileSecurity fileSecurity = BuildStateFileSecurityForSave(file, workspacePath, activeTrustedSandboxSids);
      List<PathHolder> nonDerivedSidHints = legacyFid64Format
        ? CollectLiveNonDerivedSidHintHolders(state != null ? state.Holders : null)
        : new List<PathHolder>();
      // When persisting strictly legacy 3-field NTFS state-<fid64>.json while
      // any live holder carries an explicit non-derived restricted-token SID
      // (e.g. consolidated from a legacy state-<fid128>.json), atomically write
      // the companion state-<fid64>.sids.json sidecar BEFORE publishing
      // state-<fid64>.json and strictly BEFORE any caller retires
      // state-<fid128>.json under the same path mutex!
      if (nonDerivedSidHints.Count > 0) {
        SaveSharedStateSidHints(file, state, nonDerivedSidHints, workspacePath, activeTrustedSandboxSids);
      }
      try {
        using (var stream = new FileStream(tmp, FileMode.CreateNew,
          FileSystemRights.Write,
          FileShare.None, 4096, FileOptions.None, fileSecurity)) {
          stream.Write(data, 0, data.Length);
          stream.Flush(true);
        }
        // Publish strictly via MoveFileExW (preserving tmp's freshly constructed
        // DACL including newly authorized user B and OWNER RIGHTS S-1-3-4 rather
        // than retaining the destination's stale DACL).
        if (StateFileExistsOrInaccessible(file)) {
          if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Reparse point in shared sandbox state");
          if (!IsTrustedStateFile(file, workspacePath))
            throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + file);
          if (!MoveFileExW(tmp, file, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            int moveErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to atomically replace shared sandbox state file " + file + ": " + new Win32Exception(moveErr).Message, new Win32Exception(moveErr));
          }
        } else {
          if (!MoveFileExW(tmp, file, MOVEFILE_WRITE_THROUGH)) {
            int moveErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to publish shared sandbox state file " + file + ": " + new Win32Exception(moveErr).Message, new Win32Exception(moveErr));
          }
        }
      } finally {
        try { if (File.Exists(tmp)) File.Delete(tmp); } catch {}
      }
      // Whenever zero live non-derived explicit SIDs remain, delete any stale
      // companion state-<fid64>.sids.json sidecar cleanly!
      if (nonDerivedSidHints.Count == 0) {
        DeleteSharedStateSidHints(file, workspacePath, null);
      }
    }

    static string SharedStateFile(string sharedDirectory, string pathHash) {
      return Path.Combine(sharedDirectory, "state-" + pathHash + ".json");
    }

    sealed class SharedStateSidHints {
      public string PathHash;
      public string FileIdentity;
      public List<PathHolder> Holders = new List<PathHolder>();
    }

    static string GetSharedStateSidHintsPath(string statePath) {
      if (String.IsNullOrEmpty(statePath)) return null;
      if (statePath.EndsWith(".sids.json", StringComparison.OrdinalIgnoreCase)) return statePath;
      if (statePath.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) {
        return statePath.Substring(0, statePath.Length - ".json".Length) + ".sids.json";
      }
      return statePath + ".sids.json";
    }

    static string ExtractSharedStatePathHash(string statePath) {
      if (String.IsNullOrEmpty(statePath)) return "";
      string name = Path.GetFileNameWithoutExtension(statePath);
      if (String.IsNullOrEmpty(name) || !name.StartsWith("state-", StringComparison.OrdinalIgnoreCase)) return "";
      string remainder = name.Substring("state-".Length);
      if (remainder.EndsWith(".sids", StringComparison.OrdinalIgnoreCase)) {
        remainder = remainder.Substring(0, remainder.Length - ".sids".Length);
      }
      if (remainder.Length != 64) return "";
      for (int i = 0; i < remainder.Length; ++i) {
        if (!IsHexChar(remainder[i])) return "";
      }
      return remainder.ToLowerInvariant();
    }

    // Validate an explicit restricted-token SID (S-1-5-21-*) that differs from
    // deterministic TryDeriveRestrictedTokenSid(profile) — e.g. from a live
    // legacy FID128 holder consolidated onto NTFS state-<fid64>.json. Rejects
    // broad/well-known/SYSTEM/Administrators SIDs, real local/domain accounts
    // or groups, non-S-1-5-21 SIDs, and already-derived deterministic SIDs.
    static SecurityIdentifier TryValidateNonDerivedRestrictedSid(string profile, string sidText) {
      if (!IsUnitFlowProfileName(profile) || String.IsNullOrEmpty(sidText)) return null;
      try {
        var sid = new SecurityIdentifier(sidText);
        if (IsBroadAppContainerOrWellKnownSid(sid) || IsBroadUntrustedSid(sid)) return null;
        if (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
            sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) return null;
        if (!sid.Value.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase)) return null;
        SecurityIdentifier derived = TryDeriveRestrictedTokenSid(profile);
        if (derived != null && sid.Equals(derived)) return null;
        if (IsKnownAccountOrGroupSid(sid)) return null;
        return sid;
      } catch (ArgumentException) {
        return null;
      }
    }

    static List<PathHolder> CollectLiveNonDerivedSidHintHolders(List<PathHolder> holders) {
      var hints = new List<PathHolder>();
      if (holders == null) return hints;
      for (int i = 0; i < holders.Count; ++i) {
        PathHolder h = holders[i];
        if (h == null || h.Pid <= 0 || !IsUnitFlowProfileName(h.Id)) continue;
        if (!IsHolderAlive(h)) continue;
        SecurityIdentifier validated = TryValidateNonDerivedRestrictedSid(h.Id, h.SandboxSid);
        if (validated == null) continue;
        bool dup = false;
        for (int j = 0; j < hints.Count; ++j) {
          PathHolder existing = hints[j];
          if (existing.Pid == h.Pid &&
              existing.StartTimeUtc == h.StartTimeUtc &&
              String.Equals(existing.Id, h.Id, StringComparison.Ordinal)) {
            dup = true;
            break;
          }
        }
        if (!dup) {
          hints.Add(new PathHolder {
            Pid = h.Pid,
            StartTimeUtc = h.StartTimeUtc,
            Id = h.Id,
            SandboxSid = validated.Value,
          });
        }
      }
      return hints;
    }

    static string SerializeSharedStateSidHints(string pathHash, string fileIdentity, List<PathHolder> holders) {
      var sb = new StringBuilder();
      sb.Append("{");
      sb.Append("\"pathHash\":").Append(JsonEscape(pathHash != null ? pathHash : "")).Append(",");
      sb.Append("\"fileIdentity\":").Append(JsonEscape(fileIdentity != null ? fileIdentity : "")).Append(",");
      sb.Append("\"holders\":[");
      if (holders != null) {
        for (int i = 0; i < holders.Count; ++i) {
          if (i > 0) sb.Append(",");
          var h = holders[i];
          sb.Append("{\"pid\":").Append(h.Pid.ToString(CultureInfo.InvariantCulture));
          sb.Append(",\"startTimeUtc\":").Append(h.StartTimeUtc.ToString(CultureInfo.InvariantCulture));
          sb.Append(",\"id\":").Append(JsonEscape(h.Id != null ? h.Id : ""));
          sb.Append(",\"sid\":").Append(JsonEscape(h.SandboxSid != null ? h.SandboxSid : ""));
          sb.Append("}");
        }
      }
      sb.Append("]}");
      return sb.ToString();
    }

    static void SaveSharedStateSidHints(
      string statePath,
      SharedPathState state,
      List<PathHolder> nonDerivedHints,
      string workspacePath,
      List<SecurityIdentifier> activeTrustedSandboxSids) {
      if (nonDerivedHints == null || nonDerivedHints.Count == 0) return;
      string sidHintsPath = GetSharedStateSidHintsPath(statePath);
      string pathHash = ExtractSharedStatePathHash(statePath);
      if (String.IsNullOrEmpty(sidHintsPath) || String.IsNullOrEmpty(pathHash)) {
        throw new IOException("Cannot derive companion SID hints sidecar path for shared state: " + statePath);
      }
      string fileIdentity = state != null && state.FileIdentity != null ? state.FileIdentity : "";
      byte[] data = Encoding.UTF8.GetBytes(SerializeSharedStateSidHints(pathHash, fileIdentity, nonDerivedHints));
      FileSecurity sidSecurity = BuildStateFileSecurityForSave(sidHintsPath, workspacePath, activeTrustedSandboxSids);
      string sidTmp = sidHintsPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
      try {
        using (var stream = new FileStream(sidTmp, FileMode.CreateNew,
          FileSystemRights.Write,
          FileShare.None, 4096, FileOptions.None, sidSecurity)) {
          stream.Write(data, 0, data.Length);
          stream.Flush(true);
        }
        if (StateFileExistsOrInaccessible(sidHintsPath)) {
          if ((File.GetAttributes(sidHintsPath) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Reparse point in shared sandbox state SID hints sidecar");
          if (!IsTrustedStateFile(sidHintsPath, workspacePath))
            throw new IOException("Untrusted shared sandbox state SID hints sidecar ownership or ACL: " + sidHintsPath);
          if (!MoveFileExW(sidTmp, sidHintsPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            int moveErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to atomically replace shared sandbox state SID hints sidecar " + sidHintsPath + ": " + new Win32Exception(moveErr).Message, new Win32Exception(moveErr));
          }
        } else {
          if (!MoveFileExW(sidTmp, sidHintsPath, MOVEFILE_WRITE_THROUGH)) {
            int moveErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to publish shared sandbox state SID hints sidecar " + sidHintsPath + ": " + new Win32Exception(moveErr).Message, new Win32Exception(moveErr));
          }
        }
      } finally {
        try { DeleteStateFileStrict(sidTmp); } catch {}
      }
    }

    static void HydrateHolderSidHintsFromSidecar(
      string statePath,
      SharedPathState state,
      string workspacePath,
      SafeFileHandle workspaceHandle) {
      if (String.IsNullOrEmpty(statePath) || state == null || state.Holders == null || state.Holders.Count == 0) {
        return;
      }
      string expectedPathHash = ExtractSharedStatePathHash(statePath);
      if (String.IsNullOrEmpty(expectedPathHash)) return;
      string sidHintsPath = GetSharedStateSidHintsPath(statePath);
      if (String.IsNullOrEmpty(sidHintsPath) ||
          String.Equals(sidHintsPath, statePath, StringComparison.OrdinalIgnoreCase)) {
        return;
      }
      if (!StateFileExistsOrInaccessible(sidHintsPath)) return;
      bool hasWorkspaceHandle = workspaceHandle != null && !workspaceHandle.IsInvalid;
      if (!hasWorkspaceHandle && String.IsNullOrEmpty(workspacePath)) return;
      string raw;
      try {
        raw = hasWorkspaceHandle
          ? ReadValidatedStateFileText(sidHintsPath, null, workspaceHandle)
          : ReadValidatedStateFileText(sidHintsPath, workspacePath);
      } catch (FileNotFoundException) {
        return;
      } catch (DirectoryNotFoundException) {
        return;
      } catch (UnauthorizedAccessException) {
        return;
      } catch (IOException) {
        return;
      }
      SharedStateSidHints hints;
      try {
        hints = new SimpleJsonParser(raw).ReadSidHints();
      } catch (IOException) {
        return;
      }
      if (hints == null || hints.Holders == null || hints.Holders.Count == 0) return;
      if (String.IsNullOrEmpty(hints.PathHash) ||
          !String.Equals(hints.PathHash, expectedPathHash, StringComparison.OrdinalIgnoreCase)) {
        return;
      }
      if (!String.IsNullOrEmpty(state.FileIdentity)) {
        if (String.IsNullOrEmpty(hints.FileIdentity) ||
            !String.Equals(hints.FileIdentity, state.FileIdentity, StringComparison.Ordinal)) {
          return;
        }
      } else if (!String.IsNullOrEmpty(hints.FileIdentity)) {
        return;
      }
      for (int i = 0; i < hints.Holders.Count; ++i) {
        PathHolder hint = hints.Holders[i];
        if (hint == null || hint.Pid <= 0 || !IsUnitFlowProfileName(hint.Id)) continue;
        SecurityIdentifier validatedSid = TryValidateNonDerivedRestrictedSid(hint.Id, hint.SandboxSid);
        if (validatedSid == null) continue;
        for (int j = 0; j < state.Holders.Count; ++j) {
          PathHolder holder = state.Holders[j];
          if (holder == null) continue;
          if (holder.Pid == hint.Pid &&
              holder.StartTimeUtc == hint.StartTimeUtc &&
              String.Equals(holder.Id, hint.Id, StringComparison.Ordinal)) {
            if (IsHolderAlive(holder) && String.IsNullOrEmpty(holder.SandboxSid)) {
              holder.SandboxSid = validatedSid.Value;
            }
            break;
          }
        }
      }
    }

    static SharedStateSidHints TryLoadSidHintsPreReadOnly(string sidHintsPath) {
      if (String.IsNullOrEmpty(sidHintsPath)) return null;
      string expectedPathHash = ExtractSharedStatePathHash(sidHintsPath);
      if (String.IsNullOrEmpty(expectedPathHash)) return null;
      string raw;
      try {
        raw = ReadValidatedStateFileText(sidHintsPath, null);
      } catch (FileNotFoundException) {
        return null;
      } catch (DirectoryNotFoundException) {
        return null;
      } catch (UnauthorizedAccessException) {
        return null;
      } catch (IOException) {
        return null;
      }
      try {
        SharedStateSidHints hints = new SimpleJsonParser(raw).ReadSidHints();
        if (hints == null || String.IsNullOrEmpty(hints.PathHash) ||
            !String.Equals(hints.PathHash, expectedPathHash, StringComparison.OrdinalIgnoreCase)) {
          return null;
        }
        return hints;
      } catch (IOException) {
        return null;
      }
    }

    static void DeleteSharedStateSidHints(string statePath, string workspacePath, SafeFileHandle workspaceHandle) {
      string sidHintsPath = GetSharedStateSidHintsPath(statePath);
      if (String.IsNullOrEmpty(sidHintsPath) ||
          String.Equals(sidHintsPath, statePath, StringComparison.OrdinalIgnoreCase)) {
        return;
      }
      if (!StateFileExistsOrInaccessible(sidHintsPath)) return;
      try {
        DeleteStateFileStrict(sidHintsPath);
      } catch (UnauthorizedAccessException) {
        bool trusted = (workspaceHandle != null && !workspaceHandle.IsInvalid)
          ? IsTrustedStateFileOnHandle(sidHintsPath, workspaceHandle, false)
          : (!String.IsNullOrEmpty(workspacePath) && IsTrustedStateFileCore(sidHintsPath, workspacePath, false));
        if (trusted) throw;
      }
    }

    // Restore ONLY the Mandatory Integrity Label (LABEL_SECURITY_INFORMATION)
    // on the 1 -> 0 transition, and ONLY when the live NTFS File-ID still
    // matches state.FileIdentity on the pinned kernel handle (never restoring
    // an old label onto a replacement directory recreated at the same path).
    // NEVER overwrite the workspace DACL so unrelated administrator ACL changes
    // remain intact.
    static void RestoreSharedPathOriginals(string targetPath, SharedPathState state) {
      if (state == null) return;
      if (state.AppliedLowLabel) {
        if (!MatchesLiveFileIdentity(targetPath, state.FileIdentity)) return;
        RestoreMandatoryLabel(targetPath, state.OriginalLabelSddl, state.FileIdentity);
      }
    }

    static List<PathHolder> PruneLiveHolders(List<PathHolder> holders, string excludeId) {
      var live = new List<PathHolder>();
      for (int i = 0; i < holders.Count; ++i) {
        PathHolder h = holders[i];
        if (!String.IsNullOrEmpty(excludeId) && h.Id == excludeId) continue;
        if (IsHolderAlive(h)) live.Add(h);
      }
      return live;
    }

    // Delete a shared state file directly without gating on File.Exists (which
    // maps ERROR_ACCESS_DENIED and other Win32 errors to false in .NET 4.8,
    // leaving completed or superseded state files intact and eligible for
    // replay). Ignore ONLY genuine absence (FileNotFoundException /
    // DirectoryNotFoundException); propagate UnauthorizedAccessException and
    // IOException fail-closed.
    static void DeleteStateFileStrict(string path) {
      if (String.IsNullOrEmpty(path)) return;
      try {
        File.Delete(path);
      } catch (FileNotFoundException) {
      } catch (DirectoryNotFoundException) {
      }
    }

    static string TryGetVerifiedAdminSharedGrantsDir() {
      try {
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (String.IsNullOrEmpty(programData)) return null;
        string unitFlowDir = Path.Combine(programData, "UnitFlow");
        string grantsDir = Path.Combine(unitFlowDir, "grants");
        if (!StateFileExistsOrInaccessible(grantsDir)) return null;
        EnsureDirNotReparse(unitFlowDir);
        VerifySharedGrantsDirectorySecurity(grantsDir);
        return grantsDir;
      } catch (IOException) {
        return null;
      } catch (UnauthorizedAccessException) {
        return null;
      }
    }

    // Detect when %ProgramData%\UnitFlow\grants exists (or cannot be probed
    // due to ERROR_ACCESS_DENIED / transient Win32 I/O error rather than
    // Win32 2/3) so CollectCoordinatedGrantsDirs NEVER drops an unreadable
    // machine-wide peer grants directory! Untrusted squatted directories
    // rejected by VerifySharedGrantsDirectorySecurity policy still return null.
    static string TryGetInaccessibleAdminSharedGrantsDir() {
      string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
      if (String.IsNullOrEmpty(programData)) return null;
      string unitFlowDir = Path.Combine(programData, "UnitFlow");
      string grantsDir = Path.Combine(unitFlowDir, "grants");
      IntPtr handle = CreateFileW(
        grantsDir,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        int err = Marshal.GetLastWin32Error();
        return (err != 2 && err != 3) ? grantsDir : null;
      }
      CloseHandle(handle);
      try {
        EnsureDirNotReparse(unitFlowDir);
        VerifySharedGrantsDirectorySecurity(grantsDir);
        return grantsDir;
      } catch (UnauthorizedAccessException) {
        return grantsDir;
      } catch (IOException ex) {
        var w32 = ex.InnerException as Win32Exception;
        if (w32 != null && w32.NativeErrorCode != 2 && w32.NativeErrorCode != 3) {
          return grantsDir;
        }
        return null;
      }
    }

    static string TryGetUserGrantsDir() {
      try {
        return UserGrantsDirectory();
      } catch (IOException) {
        return null;
      } catch (UnauthorizedAccessException) {
        return null;
      }
    }

    static string GetUserGrantsCandidateDir() {
      SecurityIdentifier currentUser = CurrentUserSid();
      if (currentUser == null) return null;
      string userSid = currentUser.Value;
      string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
      if (!String.IsNullOrEmpty(localAppData)) {
        return Path.Combine(Path.Combine(Path.Combine(localAppData, "UnitFlow"), "grants"), userSid);
      }
      return Path.Combine(Path.GetTempPath(), "UnitFlow-grants-" + userSid);
    }

    // Never pre-filter peer grant directories with Directory.Exists (which
    // returns false on ERROR_ACCESS_DENIED in .NET 4.8 and would silently drop
    // unreadable peer directories). Always include non-empty unique candidate
    // dirs and let callers probe candidate state files directly via CreateFileW!
    static void AddUniqueExistingDir(List<string> dirs, string candidate) {
      if (String.IsNullOrEmpty(candidate)) return;
      string canonical = CanonicalTargetPath(candidate);
      for (int i = 0; i < dirs.Count; ++i) {
        if (String.Equals(CanonicalTargetPath(dirs[i]), canonical, StringComparison.Ordinal)) return;
      }
      dirs.Add(candidate);
    }

    static List<string> CollectCoordinatedGrantsDirs(string primaryDir, string fallbackUserDir, string extraDir) {
      var dirs = new List<string>();
      AddUniqueExistingDir(dirs, primaryDir);
      AddUniqueExistingDir(dirs, fallbackUserDir);
      AddUniqueExistingDir(dirs, extraDir);
      AddUniqueExistingDir(dirs, TryGetVerifiedAdminSharedGrantsDir());
      AddUniqueExistingDir(dirs, TryGetInaccessibleAdminSharedGrantsDir());
      AddUniqueExistingDir(dirs, TryGetUserGrantsDir());
      AddUniqueExistingDir(dirs, GetUserGrantsCandidateDir());
      return dirs;
    }

    static bool IsLowIntegrityLabelSddl(string sddl) {
      if (String.IsNullOrEmpty(sddl)) return false;
      return sddl.IndexOf(";LW)", StringComparison.OrdinalIgnoreCase) >= 0 ||
             sddl.IndexOf(";S-1-16-4096)", StringComparison.OrdinalIgnoreCase) >= 0;
    }

    static void MergeLiveHolders(List<PathHolder> target, List<PathHolder> incoming) {
      for (int i = 0; i < incoming.Count; ++i) {
        PathHolder h = incoming[i];
        bool dup = false;
        for (int j = 0; j < target.Count; ++j) {
          PathHolder existing = target[j];
          if (existing.Pid == h.Pid && existing.StartTimeUtc == h.StartTimeUtc &&
              String.Equals(existing.Id, h.Id, StringComparison.Ordinal)) {
            if (String.IsNullOrEmpty(existing.SandboxSid) && !String.IsNullOrEmpty(h.SandboxSid)) {
              existing.SandboxSid = h.SandboxSid;
            }
            if (h.IdentityVersion > existing.IdentityVersion) {
              existing.IdentityVersion = h.IdentityVersion;
            }
            dup = true;
            break;
          }
        }
        if (!dup) target.Add(h);
      }
    }

    // Adopt OriginalLabelSddl and AppliedLowLabel strictly from a state record
    // carrying its OWN verified non-empty persisted FileIdentity matching
    // requiredFileIdentity (or, on confirmed NTFS only, transitionalNtfsFileIdentity128
    // captured from the EXACT SAME pinned NTFS handle). Never adopt or upgrade
    // OriginalLabelSddl or AppliedLowLabel from a File-ID-less legacy record
    // (empty FileIdentity) and never pair one record's File-ID with another
    // record's unverified label.
    static void MergeVerifiedLabelMetadata(
      SharedPathState candidate,
      string requiredFileIdentity,
      ref bool anyAppliedLowLabel,
      ref string effectiveOriginalLabel,
      ref string labelRestoreFileIdentity) {
      MergeVerifiedLabelMetadata(candidate, requiredFileIdentity, null, ref anyAppliedLowLabel, ref effectiveOriginalLabel, ref labelRestoreFileIdentity);
    }

    static void MergeVerifiedLabelMetadata(
      SharedPathState candidate,
      string requiredFileIdentity,
      string transitionalNtfsFileIdentity128,
      ref bool anyAppliedLowLabel,
      ref string effectiveOriginalLabel,
      ref string labelRestoreFileIdentity) {
      if (candidate == null || !candidate.AppliedLowLabel) return;
      if (String.IsNullOrEmpty(candidate.FileIdentity)) return;
      string promotedId = candidate.FileIdentity;
      if (!String.IsNullOrEmpty(requiredFileIdentity)) {
        if (!FileIdentityMatchesPrimaryOrTransitional128(candidate.FileIdentity, requiredFileIdentity, transitionalNtfsFileIdentity128)) {
          return;
        }
        promotedId = requiredFileIdentity;
      }
      if (!anyAppliedLowLabel) {
        anyAppliedLowLabel = true;
        effectiveOriginalLabel = candidate.OriginalLabelSddl;
        labelRestoreFileIdentity = promotedId;
      } else if (String.Equals(labelRestoreFileIdentity, promotedId, StringComparison.Ordinal) &&
                 IsLauncherAppliedLowIntegrityLabelSddl(effectiveOriginalLabel) &&
                 !IsLauncherAppliedLowIntegrityLabelSddl(candidate.OriginalLabelSddl)) {
        effectiveOriginalLabel = candidate.OriginalLabelSddl;
      }
    }

    // Load an existing legacy uppercased pathname-hash state record when it is
    // security-trusted for workspace. Attempt CreateFileW directly (NEVER gate
    // on File.Exists, which maps ERROR_ACCESS_DENIED and other Win32 errors to
    // false in .NET Framework 4.8). Treat ONLY genuinely missing files
    // (Win32 error 2/3 -> FileNotFoundException / DirectoryNotFoundException)
    // as absent (null) and readable security-untrusted/foreign records as
    // ignored (null). NEVER swallow transient IOException or
    // UnauthorizedAccessException (Win32 error 5): propagate fail-closed so
    // ReleasePathStateCore NEVER assumes zero legacy holders, NEVER restores
    // the original label prematurely, and NEVER deletes the File-ID record
    // while a legacy holder may still be active, and AcquirePathState NEVER
    // silently omits active legacy holders.
    static SharedPathState TryLoadMatchingLegacyState(string legacyFile, string workspace) {
      if (String.IsNullOrEmpty(legacyFile)) return null;
      if (!IsTrustedStateFileCore(legacyFile, workspace, true)) return null;
      try {
        return LoadSharedState(legacyFile, workspace);
      } catch (FileNotFoundException) {
        return null;
      } catch (DirectoryNotFoundException) {
        return null;
      }
    }

    static SharedPathState TryLoadMatchingLegacyStateOnHandle(string legacyFile, SafeFileHandle workspaceHandle) {
      if (String.IsNullOrEmpty(legacyFile) || workspaceHandle == null || workspaceHandle.IsInvalid) return null;
      if (!IsTrustedStateFileOnHandle(legacyFile, workspaceHandle, true)) return null;
      try {
        return LoadSharedStateOnHandle(legacyFile, workspaceHandle);
      } catch (FileNotFoundException) {
        return null;
      } catch (DirectoryNotFoundException) {
        return null;
      }
    }

    static void SerializedPathHashes(string primaryHash, string secondaryHash, Action operation) {
      SerializedPathHashes(new string[] { primaryHash, secondaryHash }, operation);
    }

    static void SerializedPathHashes(string primaryHash, string secondaryHash, string tertiaryHash, Action operation) {
      SerializedPathHashes(new string[] { primaryHash, secondaryHash, tertiaryHash }, operation);
    }

    static void SerializedPathHashes(string[] hashes, Action operation) {
      var unique = new List<string>();
      if (hashes != null) {
        for (int i = 0; i < hashes.Length; ++i) {
          string h = hashes[i];
          if (String.IsNullOrEmpty(h)) continue;
          bool dup = false;
          for (int j = 0; j < unique.Count; ++j) {
            if (String.Equals(unique[j], h, StringComparison.OrdinalIgnoreCase)) {
              dup = true;
              break;
            }
          }
          if (!dup) unique.Add(h);
        }
      }
      if (unique.Count == 0) {
        operation();
        return;
      }
      unique.Sort(StringComparer.Ordinal);
      SerializedPathHashListAt(unique, 0, operation);
    }

    static void SerializedPathHashListAt(List<string> sortedHashes, int index, Action operation) {
      if (index >= sortedHashes.Count - 1) {
        Serialized("Path-" + sortedHashes[index], operation);
        return;
      }
      Serialized("Path-" + sortedHashes[index], delegate {
        SerializedPathHashListAt(sortedHashes, index + 1, operation);
      });
    }

    // Maintain a single canonical reference-counted shared state record per
    // per-filesystem File-ID target identity (canonical 64-bit NTFS File
    // Reference Number on confirmed "NTFS" — matching pre-upgrade binaries in
    // BOTH old->new and new->old acquisition orders with strictly legacy-
    // compatible holder JSON — and strictly 128-bit FILE_ID_INFO on confirmed
    // "ReFS") across BOTH primaryDir (e.g. %ProgramData%\UnitFlow\grants when
    // admin-provisioned) and fallbackUserDir (%LOCALAPPDATA%\UnitFlow\grants\<SID>),
    // while reading, merging, and retiring any stray intermediate FID128: record
    // on NTFS and any legacy uppercased path-hash record under canonical sorted
    // Global\ per-path mutex ordering.
    static SharedPathState AcquirePathState(string primaryDir, string fallbackUserDir, string workspace, string profile, bool setLabel) {
      return AcquirePathState(primaryDir, fallbackUserDir, workspace, profile, setLabel, null);
    }

    static SharedPathState AcquirePathState(string primaryDir, string fallbackUserDir, string workspace, string profile, bool setLabel, string sandboxSid) {
      string fileIdentity, canonical, transitionalFileIdentity128;
      string pathHash = ComputeWorkspaceStateKey(workspace, out fileIdentity, out canonical, out transitionalFileIdentity128);
      if (setLabel && String.IsNullOrEmpty(fileIdentity)) {
        throw new IOException("Refusing to lower workspace integrity label without a verified NTFS File-ID on " + workspace);
      }
      string transitionalFid128Hash = (!String.IsNullOrEmpty(transitionalFileIdentity128) &&
        !String.Equals(transitionalFileIdentity128, fileIdentity, StringComparison.Ordinal))
        ? ComputeFileIdentityStateHash(transitionalFileIdentity128)
        : "";
      bool checkTransitionalFid128 = !String.IsNullOrEmpty(transitionalFid128Hash) &&
        !String.Equals(transitionalFid128Hash, pathHash, StringComparison.OrdinalIgnoreCase);
      string legacyHash = LegacyPathStateHashFromExactPath(canonical);
      bool checkLegacy = !String.IsNullOrEmpty(legacyHash) &&
        !String.Equals(legacyHash, pathHash, StringComparison.OrdinalIgnoreCase) &&
        !String.Equals(legacyHash, transitionalFid128Hash, StringComparison.OrdinalIgnoreCase);
      SharedPathState result = null;
      SerializedPathHashes(pathHash, checkTransitionalFid128 ? transitionalFid128Hash : null, checkLegacy ? legacyHash : null, delegate {
        string activeDir = primaryDir;
        string writableAdminDir = TryEnsureAdminSharedGrantsDir();
        if (!String.IsNullOrEmpty(writableAdminDir) &&
            !String.Equals(CanonicalTargetPath(writableAdminDir), CanonicalTargetPath(activeDir), StringComparison.Ordinal)) {
          // If %ProgramData%\UnitFlow\grants became available after SharedGrantsDirectory()
          // selected userDir, promote immediately to the verified admin shared dir under
          // the Global\ path mutex and adopt any existing per-user state.
          activeDir = writableAdminDir;
        }
        string stateFile = SharedStateFile(activeDir, pathHash);
        bool existed = StateFileExistsOrInaccessible(stateFile);
        if (existed && !IsTrustedStateFileCore(stateFile, workspace, true))
          throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + stateFile);
        SharedPathState state = existed ? LoadSharedState(stateFile, workspace) : new SharedPathState { CanonicalPath = canonical, FileIdentity = "" };
        if (existed && !StateMatchesWorkspaceIdentity(state, fileIdentity, canonical, transitionalFileIdentity128))
          throw new IOException("Shared sandbox state identity mismatch: " + stateFile);
        state.CanonicalPath = canonical;
        state.Holders = PruneLiveHolders(state.Holders, profile);

        bool stateHasVerifiedFileId = FileIdentityMatchesPrimaryOrTransitional128(state.FileIdentity, fileIdentity, transitionalFileIdentity128);
        bool adoptedUnverifiedLegacyHolders = false;
        if (!stateHasVerifiedFileId) {
          if (state.Holders.Count > 0) adoptedUnverifiedLegacyHolders = true;
          state.OriginalLabelSddl = null;
          state.AppliedLowLabel = false;
        }
        bool hadAnyState = existed && stateHasVerifiedFileId && (state.Holders.Count > 0 || state.AppliedLowLabel);
        bool anyAppliedLowLabel = false;
        string effectiveOriginalLabel = "";
        string persistedLabelFileIdentity = "";
        MergeVerifiedLabelMetadata(state, fileIdentity, transitionalFileIdentity128, ref anyAppliedLowLabel, ref effectiveOriginalLabel, ref persistedLabelFileIdentity);
        var consolidatedSecondaryFiles = new List<string>();
        List<string> peerDirs = CollectCoordinatedGrantsDirs(activeDir, fallbackUserDir, primaryDir);
        string activeDirCanonical = CanonicalTargetPath(activeDir);
        for (int i = 0; i < peerDirs.Count; ++i) {
          string peerDir = peerDirs[i];
          if (!String.Equals(CanonicalTargetPath(peerDir), activeDirCanonical, StringComparison.Ordinal)) {
            string peerFile = SharedStateFile(peerDir, pathHash);
            if (StateFileExistsOrInaccessible(peerFile)) {
              if (!IsTrustedStateFileCore(peerFile, workspace, true))
                throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + peerFile);
              SharedPathState peerState = LoadSharedState(peerFile, workspace);
              if (!StateMatchesWorkspaceIdentity(peerState, fileIdentity, canonical, transitionalFileIdentity128))
                throw new IOException("Shared sandbox state identity mismatch: " + peerFile);
              peerState.Holders = PruneLiveHolders(peerState.Holders, profile);
              bool peerHasVerifiedFileId = FileIdentityMatchesPrimaryOrTransitional128(peerState.FileIdentity, fileIdentity, transitionalFileIdentity128);
              if (peerHasVerifiedFileId && (peerState.Holders.Count > 0 || peerState.AppliedLowLabel)) {
                if (!hadAnyState) {
                  state.OriginalLabelSddl = peerState.OriginalLabelSddl;
                  state.AppliedLowLabel = peerState.AppliedLowLabel;
                  hadAnyState = true;
                }
                MergeVerifiedLabelMetadata(peerState, fileIdentity, transitionalFileIdentity128, ref anyAppliedLowLabel, ref effectiveOriginalLabel, ref persistedLabelFileIdentity);
                MergeLiveHolders(state.Holders, peerState.Holders);
              } else if (peerState.Holders.Count > 0) {
                MergeLiveHolders(state.Holders, peerState.Holders);
                adoptedUnverifiedLegacyHolders = true;
              }
              consolidatedSecondaryFiles.Add(peerFile);
            }
          }
          if (checkTransitionalFid128) {
            string transitionalFid128File = SharedStateFile(peerDir, transitionalFid128Hash);
            if (StateFileExistsOrInaccessible(transitionalFid128File)) {
              if (!IsTrustedStateFileCore(transitionalFid128File, workspace, true))
                throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + transitionalFid128File);
              SharedPathState transitionalFid128State = LoadSharedState(transitionalFid128File, workspace);
              if (!StateMatchesWorkspaceIdentity(transitionalFid128State, fileIdentity, canonical, transitionalFileIdentity128))
                throw new IOException("Shared sandbox state identity mismatch: " + transitionalFid128File);
              transitionalFid128State.Holders = PruneLiveHolders(transitionalFid128State.Holders, profile);
              bool transitionalHasVerifiedFileId = FileIdentityMatchesPrimaryOrTransitional128(transitionalFid128State.FileIdentity, fileIdentity, transitionalFileIdentity128);
              if (transitionalHasVerifiedFileId && (transitionalFid128State.Holders.Count > 0 || transitionalFid128State.AppliedLowLabel)) {
                if (!hadAnyState) {
                  state.OriginalLabelSddl = transitionalFid128State.OriginalLabelSddl;
                  state.AppliedLowLabel = transitionalFid128State.AppliedLowLabel;
                  hadAnyState = true;
                }
                MergeVerifiedLabelMetadata(transitionalFid128State, fileIdentity, transitionalFileIdentity128, ref anyAppliedLowLabel, ref effectiveOriginalLabel, ref persistedLabelFileIdentity);
                MergeLiveHolders(state.Holders, transitionalFid128State.Holders);
              } else if (transitionalFid128State.Holders.Count > 0) {
                MergeLiveHolders(state.Holders, transitionalFid128State.Holders);
                adoptedUnverifiedLegacyHolders = true;
              }
              consolidatedSecondaryFiles.Add(transitionalFid128File);
            }
          }
          if (checkLegacy) {
            string legacyFile = SharedStateFile(peerDir, legacyHash);
            SharedPathState legacyState = TryLoadMatchingLegacyState(legacyFile, workspace);
            if (legacyState != null && MatchesLegacyPathState(legacyState, fileIdentity, canonical, transitionalFileIdentity128)) {
              legacyState.Holders = PruneLiveHolders(legacyState.Holders, profile);
              // Adopt a legacy record's OriginalLabelSddl / AppliedLowLabel ONLY
              // when the legacy record itself carried a persisted File-ID matching
              // fileIdentity (or confirmed-NTFS transitionalFileIdentity128). When
              // migrating a File-ID-less legacy record with surviving live holders
              // > 0 onto live fileIdentity, merge its live holders safely while
              // NEVER promoting its unverified label onto fileIdentity.
              bool legacyHasVerifiedFileId = !String.IsNullOrEmpty(legacyState.FileIdentity) &&
                !String.IsNullOrEmpty(fileIdentity) &&
                String.Equals(legacyState.FileIdentity, fileIdentity, StringComparison.Ordinal);
              if (!legacyHasVerifiedFileId && !String.IsNullOrEmpty(transitionalFileIdentity128)) {
                legacyHasVerifiedFileId = FileIdentityMatchesPrimaryOrTransitional128(legacyState.FileIdentity, fileIdentity, transitionalFileIdentity128);
              }
              if (legacyHasVerifiedFileId && (legacyState.Holders.Count > 0 || legacyState.AppliedLowLabel)) {
                if (!hadAnyState) {
                  state.OriginalLabelSddl = legacyState.OriginalLabelSddl;
                  state.AppliedLowLabel = legacyState.AppliedLowLabel;
                  hadAnyState = true;
                }
                MergeVerifiedLabelMetadata(legacyState, fileIdentity, transitionalFileIdentity128, ref anyAppliedLowLabel, ref effectiveOriginalLabel, ref persistedLabelFileIdentity);
                MergeLiveHolders(state.Holders, legacyState.Holders);
              } else if (legacyState.Holders.Count > 0) {
                MergeLiveHolders(state.Holders, legacyState.Holders);
                adoptedUnverifiedLegacyHolders = true;
              }
              consolidatedSecondaryFiles.Add(legacyFile);
            }
          }
        }
        if (anyAppliedLowLabel) {
          state.OriginalLabelSddl = effectiveOriginalLabel;
          state.AppliedLowLabel = true;
        }

        // Never carry an unverified File-ID-less label onto a newly bound
        // live fileIdentity.
        bool hasVerifiedPersistedLabel = !String.IsNullOrEmpty(persistedLabelFileIdentity) &&
          !String.IsNullOrEmpty(fileIdentity) &&
          String.Equals(persistedLabelFileIdentity, fileIdentity, StringComparison.Ordinal);
        if (!String.IsNullOrEmpty(fileIdentity) && !hasVerifiedPersistedLabel) {
          state.OriginalLabelSddl = null;
          state.AppliedLowLabel = false;
        }

        // Capture the original Mandatory Integrity Label before mutating it to
        // Low Integrity on 0 -> 1 (or when transitioning AppliedLowLabel false -> true).
        // Always read BOTH File-ID verification and Mandatory Integrity Label
        // from the EXACT SAME pinned non-reparse handle via GetMandatoryLabelSddlPinned
        // so a concurrent directory swap A -> B can never pair File-ID A with B's label.
        if (!hadAnyState) {
          if (setLabel) {
            state.OriginalLabelSddl = GetMandatoryLabelSddlPinned(workspace, fileIdentity);
          } else {
            state.OriginalLabelSddl = adoptedUnverifiedLegacyHolders ? null : GetMandatoryLabelSddlPinned(workspace, fileIdentity);
          }
          state.AppliedLowLabel = false;
        } else if (state.Holders.Count == 0 && state.AppliedLowLabel && !setLabel) {
          if (CheckLiveFileIdentity(workspace, persistedLabelFileIdentity) == LiveIdentityStatus.Match) {
            var restoreState = new SharedPathState {
              CanonicalPath = canonical,
              FileIdentity = persistedLabelFileIdentity,
              OriginalLabelSddl = state.OriginalLabelSddl,
              AppliedLowLabel = true,
            };
            RestoreSharedPathOriginals(workspace, restoreState);
          }
          state.AppliedLowLabel = false;
        } else if (setLabel && !state.AppliedLowLabel) {
          state.OriginalLabelSddl = GetMandatoryLabelSddlPinned(workspace, fileIdentity);
        }
        state.FileIdentity = fileIdentity;
        int selfPid;
        long selfStartTicks;
        using (var self = Process.GetCurrentProcess()) {
          selfPid = self.Id;
          selfStartTicks = self.StartTime.ToUniversalTime().Ticks;
        }
        state.Holders.Add(new PathHolder {
          Pid = selfPid,
          StartTimeUtc = selfStartTicks,
          Id = profile,
          SandboxSid = sandboxSid,
        });
        if (setLabel && !IsLauncherAppliedLowIntegrityLabelSddl(state.OriginalLabelSddl)) {
          state.AppliedLowLabel = true;
        }
        // Write the SINGLE canonical state file (strictly legacy-compatible JSON
        // on confirmed NTFS 64-bit File-ID; full JSON on confirmed ReFS 128-bit
        // File-ID) and retire any peer/stray transitional FID128:/legacy files.
        SaveSharedState(stateFile, state, workspace);
        for (int i = 0; i < consolidatedSecondaryFiles.Count; ++i) {
          DeleteStateFileStrict(consolidatedSecondaryFiles[i]);
          DeleteSharedStateSidHints(consolidatedSecondaryFiles[i], workspace, null);
        }
        result = state;
      });
      return result;
    }

    static string ResolveLiveTargetPathForIdentity(string primaryPath, List<SharedPathState> loadedStates, string expectedFileIdentity, out LiveIdentityStatus liveStatus) {
      if (String.IsNullOrEmpty(expectedFileIdentity)) {
        liveStatus = LiveIdentityStatus.MissingExpectedId;
        return primaryPath;
      }
      try {
        liveStatus = CheckLiveFileIdentity(primaryPath, expectedFileIdentity, false);
        if (liveStatus == LiveIdentityStatus.Match) {
          return primaryPath;
        }
      } catch (UnauthorizedAccessException) {
        liveStatus = LiveIdentityStatus.Mismatch;
      } catch (IOException) {
        liveStatus = LiveIdentityStatus.Mismatch;
      }
      if (loadedStates != null) {
        for (int i = 0; i < loadedStates.Count; ++i) {
          string candidate = loadedStates[i] != null ? loadedStates[i].CanonicalPath : null;
          if (String.IsNullOrEmpty(candidate) ||
              String.Equals(candidate, primaryPath, StringComparison.Ordinal)) {
            continue;
          }
          try {
            LiveIdentityStatus candidateStatus = CheckLiveFileIdentity(candidate, expectedFileIdentity, false);
            if (candidateStatus == LiveIdentityStatus.Match) {
              liveStatus = LiveIdentityStatus.Match;
              return candidate;
            }
          } catch (UnauthorizedAccessException) {
          } catch (IOException) {
          }
        }
      }
      string byIdPath;
      ByIdOpenStatus byIdStatus;
      if (TryResolveLivePathByFileIdentity(primaryPath, expectedFileIdentity, out byIdPath, out byIdStatus)) {
        liveStatus = LiveIdentityStatus.Match;
        return !String.IsNullOrEmpty(byIdPath) ? byIdPath : primaryPath;
      }
      if (byIdStatus == ByIdOpenStatus.VolumeUnavailable) {
        throw new IOException("Target NTFS volume for File-ID " + expectedFileIdentity + " is currently unavailable; preserving sandbox recovery state");
      }
      if (byIdStatus == ByIdOpenStatus.BlockedReparse) {
        throw new IOException("Target directory for File-ID " + expectedFileIdentity + " bears reparse metadata; preserving sandbox recovery state");
      }
      if (byIdStatus != ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
        throw new IOException("Target directory for File-ID " + expectedFileIdentity + " returned unexpected attributes; preserving sandbox recovery state");
      }
      return primaryPath;
    }

    static string ResolveLiveCanonicalPathForSave(string primaryCanonical, List<SharedPathState> loadedStates, string targetFileIdentity) {
      if (String.IsNullOrEmpty(targetFileIdentity)) return primaryCanonical;
      try {
        if (CheckLiveFileIdentity(primaryCanonical, targetFileIdentity, false) == LiveIdentityStatus.Match) {
          return primaryCanonical;
        }
      } catch (IOException) {
        return primaryCanonical;
      } catch (UnauthorizedAccessException) {
        return primaryCanonical;
      }
      if (loadedStates != null) {
        for (int i = 0; i < loadedStates.Count; ++i) {
          string candidate = loadedStates[i] != null ? loadedStates[i].CanonicalPath : null;
          if (String.IsNullOrEmpty(candidate) ||
              String.Equals(candidate, primaryCanonical, StringComparison.Ordinal)) {
            continue;
          }
          try {
            if (CheckLiveFileIdentity(candidate, targetFileIdentity, false) == LiveIdentityStatus.Match) {
              return CanonicalTargetPath(candidate);
            }
          } catch (IOException) {
          } catch (UnauthorizedAccessException) {
          }
        }
      }
      try {
        string byIdPath;
        if (TryResolveLivePathByFileIdentity(primaryCanonical, targetFileIdentity, out byIdPath) &&
            !String.IsNullOrEmpty(byIdPath)) {
          return byIdPath;
        }
      } catch (IOException) {
      } catch (UnauthorizedAccessException) {
      }
      return primaryCanonical;
    }

    static void ReleasePathState(string primaryDir, string fallbackUserDir, string workspace, string profile, bool legacyRestoreLabel, string legacyOriginalLabel) {
      ReleasePathStateCore(primaryDir, fallbackUserDir, workspace, profile, legacyRestoreLabel, legacyOriginalLabel, null);
    }

    static void ReleasePathStateForIdentity(string primaryDir, string fallbackUserDir, string workspace, string profile, bool legacyRestoreLabel, string legacyOriginalLabel, string expectedFileIdentity) {
      ReleasePathStateCore(primaryDir, fallbackUserDir, workspace, profile, legacyRestoreLabel, legacyOriginalLabel, expectedFileIdentity);
    }

    static void ReleasePathStateCore(string primaryDir, string fallbackUserDir, string workspace, string profile, bool legacyRestoreLabel, string legacyOriginalLabel, string expectedFileIdentity) {
      string liveFileIdentity = "";
      string liveTransitionalFileIdentity128 = "";
      string canonical = "";
      string pathHash;
      try {
        pathHash = ComputeWorkspaceStateKey(workspace, out liveFileIdentity, out canonical, out liveTransitionalFileIdentity128);
      } catch (IOException ex) {
        var w32 = ex.InnerException as Win32Exception;
        if (!String.IsNullOrEmpty(expectedFileIdentity)) {
          // We already have a verified persisted NTFS/ReFS File-ID from the .acl
          // journal; never discard it or fall back to a non-strict pathname
          // lookup when oldPath is missing, renamed, replaced by a reparse
          // point, or on a reassigned/transiently failing volume!
          canonical = NormalizedExactPath(workspace);
          liveFileIdentity = "";
          liveTransitionalFileIdentity128 = "";
          pathHash = ComputeStateKeyFromIdentity(expectedFileIdentity, canonical);
        } else if (w32 != null && (w32.NativeErrorCode == 2 || w32.NativeErrorCode == 3)) {
          canonical = NormalizedExactPath(workspace);
          liveFileIdentity = "";
          liveTransitionalFileIdentity128 = "";
          pathHash = ComputeStateKeyFromIdentity("", canonical);
        } else {
          throw;
        }
      }
      string fileIdentity = !String.IsNullOrEmpty(expectedFileIdentity) ? expectedFileIdentity : liveFileIdentity;
      string transitionalNtfsFileIdentity128 = "";
      if (!String.IsNullOrEmpty(expectedFileIdentity)) {
        if (FileIdentityMatchesPrimaryOrTransitional128(expectedFileIdentity, liveFileIdentity, liveTransitionalFileIdentity128)) {
          if (!String.IsNullOrEmpty(liveFileIdentity)) fileIdentity = liveFileIdentity;
          transitionalNtfsFileIdentity128 = liveTransitionalFileIdentity128;
        } else {
          SafeFileHandle probeByIdHandle;
          ByIdOpenStatus probeByIdStatus;
          if (TryOpenPinnedDirectoryByFileIdentity(workspace, expectedFileIdentity, FILE_READ_ATTRIBUTES, out probeByIdHandle, out probeByIdStatus)) {
            using (probeByIdHandle) {
              string probePrimary, probeTransitional128;
              if (TryCaptureIdentitiesFromPinnedHandle(probeByIdHandle, workspace, out probePrimary, out probeTransitional128) &&
                  FileIdentityMatchesPrimaryOrTransitional128(expectedFileIdentity, probePrimary, probeTransitional128)) {
                if (!String.IsNullOrEmpty(probePrimary)) fileIdentity = probePrimary;
                transitionalNtfsFileIdentity128 = probeTransitional128;
              }
            }
          }
        }
      } else {
        transitionalNtfsFileIdentity128 = liveTransitionalFileIdentity128;
      }
      if (String.Equals(transitionalNtfsFileIdentity128, fileIdentity, StringComparison.Ordinal)) {
        transitionalNtfsFileIdentity128 = "";
      }
      if (!String.IsNullOrEmpty(fileIdentity)) {
        // Compute pathHash strictly from the verified NTFS/ReFS File-ID without ever
        // re-querying the filesystem in a non-strict fallback helper.
        pathHash = ComputeStateKeyFromIdentity(fileIdentity, canonical);
      }
      string transitionalFid128Hash = !String.IsNullOrEmpty(transitionalNtfsFileIdentity128)
        ? ComputeFileIdentityStateHash(transitionalNtfsFileIdentity128)
        : "";
      bool checkTransitionalFid128 = !String.IsNullOrEmpty(transitionalFid128Hash) &&
        !String.Equals(transitionalFid128Hash, pathHash, StringComparison.OrdinalIgnoreCase);
      string legacyHash = LegacyPathStateHashFromExactPath(canonical);
      bool checkLegacy = !String.IsNullOrEmpty(legacyHash) &&
        !String.Equals(legacyHash, pathHash, StringComparison.OrdinalIgnoreCase) &&
        !String.Equals(legacyHash, transitionalFid128Hash, StringComparison.OrdinalIgnoreCase);
      SerializedPathHashes(pathHash, checkTransitionalFid128 ? transitionalFid128Hash : null, checkLegacy ? legacyHash : null, delegate {
        List<string> dirs = CollectCoordinatedGrantsDirs(primaryDir, fallbackUserDir, null);
        var loadedFiles = new List<string>();
        var loadedStates = new List<SharedPathState>();
        var loadedIsLegacy = new List<bool>();
        var combinedHolders = new List<PathHolder>();
        bool anyAppliedLowLabel = false;
        string effectiveOriginalLabel = "";
        // Persisted File-ID strictly from the caller's .acl journal
        // (expectedFileIdentity) or loaded state records' state.FileIdentity —
        // NEVER synthesized from liveFileIdentity before deciding whether to
        // restore a Mandatory Integrity Label!
        string effectiveFileIdentity = !String.IsNullOrEmpty(expectedFileIdentity) ? expectedFileIdentity : "";
        string labelRestoreFileIdentity = "";
        string verifiedAdminDir = TryGetVerifiedAdminSharedGrantsDir();
        string adminCanonical = !String.IsNullOrEmpty(verifiedAdminDir) ? CanonicalTargetPath(verifiedAdminDir) : null;
        int preferredKeepIdx = -1;
        string trustWorkspace = workspace;
        SafeFileHandle pinnedTrustHandle = null;
        try {
          if (!String.IsNullOrEmpty(expectedFileIdentity) &&
              !FileIdentityMatchesPrimaryOrTransitional128(expectedFileIdentity, liveFileIdentity, liveTransitionalFileIdentity128)) {
            ByIdOpenStatus trustByIdStatus;
            if (TryOpenPinnedDirectoryByFileIdentity(workspace, expectedFileIdentity, READ_CONTROL | FILE_READ_ATTRIBUTES, out pinnedTrustHandle, out trustByIdStatus)) {
              bool addedRef = false;
              try {
                pinnedTrustHandle.DangerousAddRef(ref addedRef);
                string resolvedByIdPath = GetExactPathFromHandle(pinnedTrustHandle.DangerousGetHandle(), "");
                if (!String.IsNullOrEmpty(resolvedByIdPath)) {
                  trustWorkspace = resolvedByIdPath;
                }
              } finally {
                if (addedRef) pinnedTrustHandle.DangerousRelease();
              }
            } else if (trustByIdStatus == ByIdOpenStatus.BlockedReparse) {
              throw new IOException("Target directory for File-ID " + expectedFileIdentity + " bears reparse metadata; preserving sandbox recovery state");
            }
          }

          for (int i = 0; i < dirs.Count; ++i) {
            string stateFile = SharedStateFile(dirs[i], pathHash);
            if (StateFileExistsOrInaccessible(stateFile)) {
              SharedPathState state;
              if (pinnedTrustHandle != null) {
                if (!IsTrustedStateFileOnHandle(stateFile, pinnedTrustHandle, true)) {
                  throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + stateFile);
                }
                state = LoadSharedStateOnHandle(stateFile, pinnedTrustHandle);
              } else if (IsTrustedStateFileCore(stateFile, trustWorkspace, true)) {
                state = LoadSharedState(stateFile, trustWorkspace);
              } else if (!String.IsNullOrEmpty(expectedFileIdentity) &&
                         !FileIdentityMatchesPrimaryOrTransitional128(expectedFileIdentity, liveFileIdentity, liveTransitionalFileIdentity128)) {
                // Workspace may have been renamed while preserving the exact NTFS/ReFS
                // File-ID (and updated by another authorized holder at the renamed
                // path). Validate via pinned Phase-1 + Phase-2 against the live
                // renamed state.CanonicalPath ONLY when its FileIdentity matches
                // expectedFileIdentity and the live path still has that File-ID!
                SharedPathState renamedState = LoadSharedState(stateFile, null);
                if (String.IsNullOrEmpty(renamedState.FileIdentity) ||
                    !FileIdentityMatchesPrimaryOrTransitional128(renamedState.FileIdentity, fileIdentity, transitionalNtfsFileIdentity128) ||
                    CheckLiveFileIdentity(renamedState.CanonicalPath, expectedFileIdentity, false) != LiveIdentityStatus.Match) {
                  throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + stateFile);
                }
                state = renamedState;
              } else {
                throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + stateFile);
              }
              bool identityMatched = StateMatchesWorkspaceIdentity(state, fileIdentity, canonical, transitionalNtfsFileIdentity128);
              if (!identityMatched && !String.IsNullOrEmpty(expectedFileIdentity) &&
                  !String.IsNullOrEmpty(state.FileIdentity) &&
                  FileIdentityMatchesPrimaryOrTransitional128(state.FileIdentity, expectedFileIdentity, transitionalNtfsFileIdentity128)) {
                identityMatched = true;
              }
              if (!identityMatched)
                throw new IOException("Shared sandbox state identity mismatch: " + stateFile);
              state.Holders = PruneLiveHolders(state.Holders, profile);
              MergeLiveHolders(combinedHolders, state.Holders);
              if (String.IsNullOrEmpty(effectiveFileIdentity) && !String.IsNullOrEmpty(state.FileIdentity)) {
                effectiveFileIdentity = state.FileIdentity;
              }
              string requiredLabelId = !String.IsNullOrEmpty(fileIdentity) ? fileIdentity : effectiveFileIdentity;
              MergeVerifiedLabelMetadata(state, requiredLabelId, transitionalNtfsFileIdentity128, ref anyAppliedLowLabel, ref effectiveOriginalLabel, ref labelRestoreFileIdentity);
              int idx = loadedFiles.Count;
              loadedFiles.Add(stateFile);
              loadedStates.Add(state);
              loadedIsLegacy.Add(false);
              if (adminCanonical != null && String.Equals(CanonicalTargetPath(dirs[i]), adminCanonical, StringComparison.Ordinal)) {
                preferredKeepIdx = idx;
              } else if (preferredKeepIdx < 0 && state.Holders.Count > 0) {
                preferredKeepIdx = idx;
              }
            }
            if (checkTransitionalFid128) {
              string transitionalFid128File = SharedStateFile(dirs[i], transitionalFid128Hash);
              if (StateFileExistsOrInaccessible(transitionalFid128File)) {
                SharedPathState transitionalFid128State;
                if (pinnedTrustHandle != null) {
                  if (!IsTrustedStateFileOnHandle(transitionalFid128File, pinnedTrustHandle, true)) {
                    throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + transitionalFid128File);
                  }
                  transitionalFid128State = LoadSharedStateOnHandle(transitionalFid128File, pinnedTrustHandle);
                } else if (IsTrustedStateFileCore(transitionalFid128File, trustWorkspace, true)) {
                  transitionalFid128State = LoadSharedState(transitionalFid128File, trustWorkspace);
                } else if (!String.IsNullOrEmpty(expectedFileIdentity) &&
                           !FileIdentityMatchesPrimaryOrTransitional128(expectedFileIdentity, liveFileIdentity, liveTransitionalFileIdentity128)) {
                  SharedPathState renamedFid128 = LoadSharedState(transitionalFid128File, null);
                  if (String.IsNullOrEmpty(renamedFid128.FileIdentity) ||
                      !FileIdentityMatchesPrimaryOrTransitional128(renamedFid128.FileIdentity, fileIdentity, transitionalNtfsFileIdentity128) ||
                      CheckLiveFileIdentity(renamedFid128.CanonicalPath, renamedFid128.FileIdentity, false) != LiveIdentityStatus.Match) {
                    throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + transitionalFid128File);
                  }
                  transitionalFid128State = renamedFid128;
                } else {
                  throw new IOException("Untrusted shared sandbox state file ownership or ACL: " + transitionalFid128File);
                }
                bool fid128Matched = StateMatchesWorkspaceIdentity(transitionalFid128State, fileIdentity, canonical, transitionalNtfsFileIdentity128);
                if (!fid128Matched)
                  throw new IOException("Shared sandbox state identity mismatch: " + transitionalFid128File);
                transitionalFid128State.Holders = PruneLiveHolders(transitionalFid128State.Holders, profile);
                MergeLiveHolders(combinedHolders, transitionalFid128State.Holders);
                if (String.IsNullOrEmpty(effectiveFileIdentity) && !String.IsNullOrEmpty(transitionalFid128State.FileIdentity)) {
                  effectiveFileIdentity = !String.IsNullOrEmpty(fileIdentity) ? fileIdentity : transitionalFid128State.FileIdentity;
                }
                string requiredFid128LabelId = !String.IsNullOrEmpty(fileIdentity) ? fileIdentity : effectiveFileIdentity;
                MergeVerifiedLabelMetadata(transitionalFid128State, requiredFid128LabelId, transitionalNtfsFileIdentity128, ref anyAppliedLowLabel, ref effectiveOriginalLabel, ref labelRestoreFileIdentity);
                loadedFiles.Add(transitionalFid128File);
                loadedStates.Add(transitionalFid128State);
                loadedIsLegacy.Add(true);
              }
            }
            if (checkLegacy) {
              string legacyFile = SharedStateFile(dirs[i], legacyHash);
              SharedPathState legacyState = pinnedTrustHandle != null
                ? TryLoadMatchingLegacyStateOnHandle(legacyFile, pinnedTrustHandle)
                : TryLoadMatchingLegacyState(legacyFile, trustWorkspace);
              if (legacyState != null && MatchesLegacyPathState(legacyState, fileIdentity, canonical, transitionalNtfsFileIdentity128)) {
                legacyState.Holders = PruneLiveHolders(legacyState.Holders, profile);
                MergeLiveHolders(combinedHolders, legacyState.Holders);
                if (String.IsNullOrEmpty(effectiveFileIdentity) && !String.IsNullOrEmpty(legacyState.FileIdentity)) {
                  effectiveFileIdentity = legacyState.FileIdentity;
                }
                string requiredLegacyLabelId = !String.IsNullOrEmpty(fileIdentity) ? fileIdentity : effectiveFileIdentity;
                MergeVerifiedLabelMetadata(legacyState, requiredLegacyLabelId, transitionalNtfsFileIdentity128, ref anyAppliedLowLabel, ref effectiveOriginalLabel, ref labelRestoreFileIdentity);
                loadedFiles.Add(legacyFile);
                loadedStates.Add(legacyState);
                loadedIsLegacy.Add(true);
              }
            }
          }

          if (loadedFiles.Count == 0) {
            if (legacyRestoreLabel) {
              if (pinnedTrustHandle != null && !String.IsNullOrEmpty(expectedFileIdentity)) {
                RestoreMandatoryLabelByFileIdentity(workspace, legacyOriginalLabel, expectedFileIdentity);
              } else if (CheckLiveFileIdentity(workspace, expectedFileIdentity) == LiveIdentityStatus.Match) {
                RestoreMandatoryLabel(workspace, legacyOriginalLabel, expectedFileIdentity);
              }
            }
            return;
          }

          if (combinedHolders.Count == 0) {
            if (anyAppliedLowLabel && !String.IsNullOrEmpty(labelRestoreFileIdentity)) {
              string restoreTargetIdentity = labelRestoreFileIdentity;
              if (pinnedTrustHandle != null &&
                  !String.IsNullOrEmpty(expectedFileIdentity) &&
                  String.Equals(restoreTargetIdentity, expectedFileIdentity, StringComparison.Ordinal)) {
                RestoreMandatoryLabelByFileIdentity(workspace, effectiveOriginalLabel, restoreTargetIdentity);
              } else if (pinnedTrustHandle != null &&
                  !String.IsNullOrEmpty(expectedFileIdentity) &&
                  FileIdentityMatchesPrimaryOrTransitional128(restoreTargetIdentity, fileIdentity, transitionalNtfsFileIdentity128)) {
                RestoreMandatoryLabelByFileIdentity(workspace, effectiveOriginalLabel, restoreTargetIdentity);
              } else {
                LiveIdentityStatus liveStatus;
                string restoreTargetPath = ResolveLiveTargetPathForIdentity(workspace, loadedStates, restoreTargetIdentity, out liveStatus);
                if (liveStatus == LiveIdentityStatus.Match) {
                  var restoredState = new SharedPathState {
                    CanonicalPath = restoreTargetPath,
                    FileIdentity = restoreTargetIdentity,
                    OriginalLabelSddl = effectiveOriginalLabel,
                    AppliedLowLabel = true,
                  };
                  if (String.Equals(restoreTargetPath, workspace, StringComparison.Ordinal)) {
                    RestoreSharedPathOriginals(workspace, restoredState);
                  } else {
                    RestoreSharedPathOriginals(restoreTargetPath, restoredState);
                  }
                }
              }
            }
            for (int i = 0; i < loadedFiles.Count; ++i) {
              try { File.Delete(loadedFiles[i]); }
              catch (FileNotFoundException) {}
              catch (DirectoryNotFoundException) {}
              DeleteSharedStateSidHints(loadedFiles[i], trustWorkspace, pinnedTrustHandle);
            }
            return;
          }

          // Combined live holder count across ALL coordinated directories & legacy
          // records is > 0: NEVER restore OriginalLabelSddl yet. Persist the unified
          // live state into ONE canonical per-filesystem File-ID state file (64-bit
          // NTFS in legacy-compatible JSON on confirmed NTFS; 128-bit FILE_ID_INFO
          // on confirmed ReFS) and delete any superseded stray FID128:, legacy
          // pathname-hash, or duplicate peer files.
          int keepIdx = preferredKeepIdx >= 0 ? preferredKeepIdx : 0;
          if (!String.IsNullOrEmpty(effectiveFileIdentity) &&
              !String.IsNullOrEmpty(fileIdentity) &&
              FileIdentityMatchesPrimaryOrTransitional128(effectiveFileIdentity, fileIdentity, transitionalNtfsFileIdentity128)) {
            effectiveFileIdentity = fileIdentity;
          }
          string targetFileIdentity = !String.IsNullOrEmpty(effectiveFileIdentity)
            ? effectiveFileIdentity
            : (!String.IsNullOrEmpty(liveFileIdentity) ? liveFileIdentity : loadedStates[keepIdx].FileIdentity);
          string primarySaveHash = !String.IsNullOrEmpty(targetFileIdentity)
            ? ComputeStateKeyFromIdentity(targetFileIdentity, canonical)
            : pathHash;
          string effectiveCanonicalPath = ResolveLiveCanonicalPathForSave(canonical, loadedStates, targetFileIdentity);
          bool hasVerifiedLabelIdentity = anyAppliedLowLabel &&
            !String.IsNullOrEmpty(targetFileIdentity) &&
            !String.IsNullOrEmpty(labelRestoreFileIdentity) &&
            String.Equals(labelRestoreFileIdentity, targetFileIdentity, StringComparison.Ordinal);
          bool clearUnverifiedLegacyLabel = !String.IsNullOrEmpty(targetFileIdentity) && !hasVerifiedLabelIdentity;
          var unified = new SharedPathState {
            CanonicalPath = effectiveCanonicalPath,
            FileIdentity = targetFileIdentity,
            OriginalLabelSddl = clearUnverifiedLegacyLabel
              ? null
              : (anyAppliedLowLabel ? effectiveOriginalLabel : null),
            AppliedLowLabel = clearUnverifiedLegacyLabel ? false : anyAppliedLowLabel,
            Holders = combinedHolders,
          };
          string expectedPrimaryName = "state-" + primarySaveHash + ".json";
          bool migrateToPrimaryFileId = loadedIsLegacy[keepIdx] ||
            !String.Equals(Path.GetFileName(loadedFiles[keepIdx]), expectedPrimaryName, StringComparison.OrdinalIgnoreCase);
          string primarySaveDir = !String.IsNullOrEmpty(verifiedAdminDir)
            ? verifiedAdminDir
            : (!String.IsNullOrEmpty(primaryDir) && StateFileExistsOrInaccessible(primaryDir)
              ? primaryDir
              : Path.GetDirectoryName(loadedFiles[keepIdx]));
          string targetSaveFile = migrateToPrimaryFileId
            ? SharedStateFile(primarySaveDir, primarySaveHash)
            : loadedFiles[keepIdx];
          string savedPath = targetSaveFile;
          try {
            SaveSharedState(targetSaveFile, unified, effectiveCanonicalPath);
          } catch (UnauthorizedAccessException) {
            string fallbackDir = Path.GetDirectoryName(loadedFiles[0]);
            if (String.IsNullOrEmpty(fallbackDir)) throw;
            savedPath = SharedStateFile(fallbackDir, primarySaveHash);
            SaveSharedState(savedPath, unified, effectiveCanonicalPath);
          }
          string canonicalSaved = CanonicalTargetPath(savedPath);
          for (int i = 0; i < loadedFiles.Count; ++i) {
            string loadedCanonical = CanonicalTargetPath(loadedFiles[i]);
            if (String.Equals(loadedCanonical, canonicalSaved, StringComparison.Ordinal)) continue;
            DeleteStateFileStrict(loadedFiles[i]);
            DeleteSharedStateSidHints(loadedFiles[i], effectiveCanonicalPath, pinnedTrustHandle);
          }
        } finally {
          if (pinnedTrustHandle != null) pinnedTrustHandle.Dispose();
        }
      });
    }

    static void SweepOrphanSharedStates(string directory) {
      if (String.IsNullOrEmpty(directory) || !StateFileExistsOrInaccessible(directory)) return;
      string dirCanonical = CanonicalTargetPath(directory);
      string[] files;
      try { files = Directory.GetFiles(directory, "state-*.json"); }
      catch (DirectoryNotFoundException) { return; }
      catch (UnauthorizedAccessException) { return; }
      foreach (var file in files) {
        string statePath = file;
        string name = Path.GetFileNameWithoutExtension(statePath);
        if (!name.StartsWith("state-")) continue;
        string pathHash = name.Substring("state-".Length);
        if (pathHash.Length != 64) continue;
        string dualPartnerFidHash = null;
        string dualPartnerTransitionalFid128Hash = null;
        string dualPartnerLegacyHash = null;
        Serialized("Path-" + pathHash, delegate {
          if (!StateFileExistsOrInaccessible(statePath)) return;
          SharedPathState state;
          try { state = LoadSharedState(statePath, null); }
          catch (UnauthorizedAccessException) { return; }
          catch (IOException) { return; }
          if (String.IsNullOrEmpty(state.CanonicalPath) ||
              !StateMatchesPathHash(state, pathHash)) {
            return;
          }
          // Verify state file ownership and non-world-writable ACL BEFORE
          // trusting its recorded original integrity label or mutating it.
          // When state.FileIdentity resolves via OpenFileById (e.g. after a
          // multi-account rename where oldPath is missing or replaced by a
          // junction), pin the live workspace handle and validate User B's ACE
          // directly via IsTrustedStateFileOnHandle / WorkspaceAuthorizesUserSidOnHandle.
          string trustTargetPath = state.CanonicalPath;
          bool resolvedOriginalById = false;
          bool confirmedDeletedById = false;
          SafeFileHandle pinnedTrustHandle = null;
          try {
            if (!String.IsNullOrEmpty(state.FileIdentity)) {
              LiveIdentityStatus atPathStatus;
              bool atPathFailed = false;
              try {
                atPathStatus = CheckLiveFileIdentity(state.CanonicalPath, state.FileIdentity, false);
              } catch (UnauthorizedAccessException) {
                atPathStatus = LiveIdentityStatus.Mismatch;
                atPathFailed = true;
              } catch (IOException) {
                atPathStatus = LiveIdentityStatus.Mismatch;
                atPathFailed = true;
              }
              if (atPathStatus != LiveIdentityStatus.Match) {
                try {
                  ByIdOpenStatus byIdStatus;
                  if (TryOpenPinnedDirectoryByFileIdentity(state.CanonicalPath, state.FileIdentity, READ_CONTROL | FILE_READ_ATTRIBUTES, out pinnedTrustHandle, out byIdStatus)) {
                    resolvedOriginalById = true;
                    bool addedRef = false;
                    try {
                      pinnedTrustHandle.DangerousAddRef(ref addedRef);
                      string resolvedById = GetExactPathFromHandle(pinnedTrustHandle.DangerousGetHandle(), "");
                      if (!String.IsNullOrEmpty(resolvedById)) {
                        trustTargetPath = resolvedById;
                      }
                    } finally {
                      if (addedRef) pinnedTrustHandle.DangerousRelease();
                    }
                  } else if (byIdStatus == ByIdOpenStatus.VolumeUnavailable) {
                    return;
                  } else if (byIdStatus == ByIdOpenStatus.BlockedReparse || byIdStatus == ByIdOpenStatus.UnexpectedTarget) {
                    return;
                  } else if (byIdStatus == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
                    if (atPathFailed) return;
                    confirmedDeletedById = true;
                  } else {
                    return;
                  }
                } catch (UnauthorizedAccessException) {
                  return;
                } catch (IOException) {
                  return;
                }
              }
            }
            bool stateTrusted = pinnedTrustHandle != null
              ? IsTrustedStateFileOnHandle(statePath, pinnedTrustHandle, false)
              : IsTrustedStateFile(statePath, trustTargetPath);
            if (!stateTrusted) {
              return;
            }

            // Check whether this record requires canonical multi-mutex coordination
            // across the canonical primary File-ID hash (64-bit on confirmed NTFS;
            // 128-bit on confirmed ReFS), any transitional 128-bit NTFS File-ID
            // hash from an intermediate build (confirmed NTFS only; NEVER on ReFS!),
            // and the legacy uppercased pathname hash.
            // When state.FileIdentity has ALREADY been resolved to the live
            // original directory via OpenFileById (e.g. OldName was renamed to
            // NewName and a junction/reparse point now occupies OldName), do NOT
            // re-query state.CanonicalPath via TryResolveWorkspaceIdentity (which
            // would deterministically throw a junction reparse IOException and
            // stall holder pruning and label restoration forever).
            string liveFid = "";
            string liveExact = "";
            string liveTransitionalFid128 = "";
            bool resolvedLive = false;
            if (resolvedOriginalById) {
              string handlePrimaryFid = "";
              string handleTransitionalFid128 = "";
              bool capturedFromPinned;
              try {
                capturedFromPinned = pinnedTrustHandle != null &&
                  TryCaptureIdentitiesFromPinnedHandle(pinnedTrustHandle, trustTargetPath, out handlePrimaryFid, out handleTransitionalFid128) &&
                  !String.IsNullOrEmpty(handlePrimaryFid);
              } catch (UnauthorizedAccessException) {
                return;
              } catch (IOException) {
                return;
              }
              if (!capturedFromPinned) {
                return;
              }
              liveFid = handlePrimaryFid;
              liveTransitionalFid128 = handleTransitionalFid128;
              liveExact = trustTargetPath;
              resolvedLive = true;
            } else if (!confirmedDeletedById) {
              try {
                resolvedLive = TryResolveWorkspaceIdentity(state.CanonicalPath, out liveFid, out liveExact, out liveTransitionalFid128);
              } catch (UnauthorizedAccessException) {
                return;
              } catch (IOException) {
                return;
              }
            }
            if (resolvedLive && !String.IsNullOrEmpty(liveFid)) {
              string fidHash = ComputeFileIdentityStateHash(liveFid);
              string transitionalFid128Hash = (!String.IsNullOrEmpty(liveTransitionalFid128) &&
                !String.Equals(liveTransitionalFid128, liveFid, StringComparison.Ordinal))
                ? ComputeFileIdentityStateHash(liveTransitionalFid128)
                : "";
              bool hasDistinctTransitionalFid128 = !String.IsNullOrEmpty(transitionalFid128Hash) &&
                !String.Equals(fidHash, transitionalFid128Hash, StringComparison.OrdinalIgnoreCase);
              string legacyHash = LegacyPathStateHashFromExactPath(liveExact);
              bool hasDistinctLegacyPath = !String.IsNullOrEmpty(legacyHash) &&
                !String.Equals(fidHash, legacyHash, StringComparison.OrdinalIgnoreCase) &&
                !String.Equals(transitionalFid128Hash, legacyHash, StringComparison.OrdinalIgnoreCase);
              if (hasDistinctTransitionalFid128 || hasDistinctLegacyPath) {
                bool isTransitionalFid128Record = hasDistinctTransitionalFid128 &&
                  !String.Equals(fidHash, pathHash, StringComparison.OrdinalIgnoreCase) &&
                  String.Equals(transitionalFid128Hash, pathHash, StringComparison.OrdinalIgnoreCase) &&
                  (String.IsNullOrEmpty(state.FileIdentity) || FileIdentityMatchesPrimaryOrTransitional128(state.FileIdentity, liveFid, liveTransitionalFid128));
                if (isTransitionalFid128Record) {
                  dualPartnerFidHash = fidHash;
                  dualPartnerTransitionalFid128Hash = transitionalFid128Hash;
                  dualPartnerLegacyHash = hasDistinctLegacyPath ? legacyHash : null;
                  return;
                }
                bool isLegacyRecord = hasDistinctLegacyPath &&
                  !String.Equals(fidHash, pathHash, StringComparison.OrdinalIgnoreCase) &&
                  (String.Equals(legacyHash, pathHash, StringComparison.OrdinalIgnoreCase) ||
                   String.Equals(Sha256Hex(liveExact), pathHash, StringComparison.OrdinalIgnoreCase)) &&
                  (String.IsNullOrEmpty(state.FileIdentity) || FileIdentityMatchesPrimaryOrTransitional128(state.FileIdentity, liveFid, liveTransitionalFid128));
                if (isLegacyRecord) {
                  dualPartnerFidHash = fidHash;
                  dualPartnerTransitionalFid128Hash = hasDistinctTransitionalFid128 ? transitionalFid128Hash : null;
                  dualPartnerLegacyHash = pathHash;
                  return;
                }
                if (String.Equals(fidHash, pathHash, StringComparison.OrdinalIgnoreCase)) {
                  List<string> checkDirs = CollectCoordinatedGrantsDirs(directory, null, null);
                  bool foundTransitionalFid128 = false;
                  bool foundLegacyPath = false;
                  for (int d = 0; d < checkDirs.Count; ++d) {
                    if (hasDistinctTransitionalFid128 && StateFileExistsOrInaccessible(SharedStateFile(checkDirs[d], transitionalFid128Hash))) {
                      foundTransitionalFid128 = true;
                    }
                    if (hasDistinctLegacyPath && StateFileExistsOrInaccessible(SharedStateFile(checkDirs[d], legacyHash))) {
                      foundLegacyPath = true;
                    }
                  }
                  if (foundTransitionalFid128 || foundLegacyPath) {
                    dualPartnerFidHash = fidHash;
                    dualPartnerTransitionalFid128Hash = hasDistinctTransitionalFid128 ? transitionalFid128Hash : null;
                    dualPartnerLegacyHash = hasDistinctLegacyPath ? legacyHash : null;
                    return;
                  }
                }
              }
            }

            int before = state.Holders.Count;
            state.Holders = PruneLiveHolders(state.Holders, null);

            // Check ALL peer coordinated grants directories (e.g. %ProgramData%\UnitFlow\grants
            // and %LOCALAPPDATA%\UnitFlow\grants\<SID>) under this Global\ path mutex so
            // sweeping one directory NEVER restores the label while a live holder exists
            // in the other directory.
            List<string> peerDirs = CollectCoordinatedGrantsDirs(directory, null, null);
            bool peerHasLiveHolders = false;
            string livePeerPath = null;
            SharedPathState livePeerState = null;
            var emptyPeerPaths = new List<string>();
            bool anyAppliedLowLabel = false;
            string effectiveOriginalLabel = "";
            string labelRestoreFileIdentity = "";
            MergeVerifiedLabelMetadata(state, state.FileIdentity, ref anyAppliedLowLabel, ref effectiveOriginalLabel, ref labelRestoreFileIdentity);

            for (int i = 0; i < peerDirs.Count; ++i) {
              if (String.Equals(CanonicalTargetPath(peerDirs[i]), dirCanonical, StringComparison.Ordinal)) continue;
              string peerPath = SharedStateFile(peerDirs[i], pathHash);
              if (!StateFileExistsOrInaccessible(peerPath)) continue;
              bool peerTrusted = pinnedTrustHandle != null
                ? IsTrustedStateFileOnHandle(peerPath, pinnedTrustHandle, false)
                : IsTrustedStateFile(peerPath, trustTargetPath);
              if (!peerTrusted) {
                // Do not restore while an unreadable/foreign peer state exists.
                return;
              }
              SharedPathState peerState;
              try {
                peerState = pinnedTrustHandle != null
                  ? LoadSharedStateOnHandle(peerPath, pinnedTrustHandle)
                  : LoadSharedState(peerPath, trustTargetPath);
              }
              catch (UnauthorizedAccessException) { return; }
              catch (IOException) { return; }
              if (!StateMatchesPathHash(peerState, pathHash)) {
                return;
              }
              if (!String.IsNullOrEmpty(state.FileIdentity) && !String.IsNullOrEmpty(peerState.FileIdentity) &&
                  !String.Equals(state.FileIdentity, peerState.FileIdentity, StringComparison.Ordinal)) {
                return;
              }
              peerState.Holders = PruneLiveHolders(peerState.Holders, null);
              string requiredPeerFileId = !String.IsNullOrEmpty(state.FileIdentity) ? state.FileIdentity : labelRestoreFileIdentity;
              MergeVerifiedLabelMetadata(peerState, requiredPeerFileId, ref anyAppliedLowLabel, ref effectiveOriginalLabel, ref labelRestoreFileIdentity);
              if (peerState.Holders.Count > 0) {
                peerHasLiveHolders = true;
                if (livePeerPath == null) {
                  livePeerPath = peerPath;
                  livePeerState = peerState;
                }
              } else {
                emptyPeerPaths.Add(peerPath);
              }
            }

            if (state.Holders.Count == 0) {
              if (peerHasLiveHolders) {
                bool verifiedForLivePeer = livePeerState != null &&
                  !String.IsNullOrEmpty(labelRestoreFileIdentity) &&
                  !String.IsNullOrEmpty(livePeerState.FileIdentity) &&
                  String.Equals(labelRestoreFileIdentity, livePeerState.FileIdentity, StringComparison.Ordinal);
                if (anyAppliedLowLabel && verifiedForLivePeer) {
                  bool needsLabelSync = !livePeerState.AppliedLowLabel ||
                    (IsLauncherAppliedLowIntegrityLabelSddl(livePeerState.OriginalLabelSddl) && !IsLauncherAppliedLowIntegrityLabelSddl(effectiveOriginalLabel));
                  if (needsLabelSync) {
                    livePeerState.OriginalLabelSddl = effectiveOriginalLabel;
                    livePeerState.AppliedLowLabel = true;
                    try { SaveSharedState(livePeerPath, livePeerState, trustTargetPath); }
                    catch (UnauthorizedAccessException) { return; }
                    catch (IOException) { return; }
                  }
                }
                DeleteStateFileStrict(statePath);
                DeleteSharedStateSidHints(statePath, trustTargetPath, pinnedTrustHandle);
                return;
              }
              if (anyAppliedLowLabel && !String.IsNullOrEmpty(labelRestoreFileIdentity)) {
                if (resolvedOriginalById && pinnedTrustHandle != null &&
                    String.Equals(labelRestoreFileIdentity, state.FileIdentity, StringComparison.Ordinal)) {
                  try {
                    RestoreMandatoryLabelByFileIdentity(state.CanonicalPath, effectiveOriginalLabel, labelRestoreFileIdentity);
                  } catch (UnauthorizedAccessException) {
                    return;
                  } catch (IOException) {
                    return;
                  }
                } else {
                  LiveIdentityStatus liveStatus;
                  try {
                    liveStatus = CheckLiveFileIdentity(state.CanonicalPath, labelRestoreFileIdentity);
                  } catch (UnauthorizedAccessException) {
                    return;
                  } catch (IOException) {
                    return;
                  }
                  if (liveStatus == LiveIdentityStatus.Match) {
                    var restoreState = new SharedPathState {
                      CanonicalPath = resolvedOriginalById ? trustTargetPath : state.CanonicalPath,
                      FileIdentity = labelRestoreFileIdentity,
                      OriginalLabelSddl = effectiveOriginalLabel,
                      AppliedLowLabel = true,
                    };
                    try {
                      if (resolvedOriginalById) {
                        RestoreSharedPathOriginals(trustTargetPath, restoreState);
                      } else {
                        RestoreSharedPathOriginals(state.CanonicalPath, restoreState);
                      }
                    } catch (UnauthorizedAccessException) {
                      // Another account's private workspace cannot be restored by this account;
                      // leave the state file intact for an authorized account to recover.
                      return;
                    } catch (IOException) {
                      return;
                    }
                  }
                }
              }
              DeleteStateFileStrict(statePath);
              DeleteSharedStateSidHints(statePath, trustTargetPath, pinnedTrustHandle);
              for (int i = 0; i < emptyPeerPaths.Count; ++i) {
                DeleteStateFileStrict(emptyPeerPaths[i]);
                DeleteSharedStateSidHints(emptyPeerPaths[i], trustTargetPath, pinnedTrustHandle);
              }
            } else if (state.Holders.Count != before) {
              if (resolvedOriginalById && !String.IsNullOrEmpty(trustTargetPath)) {
                state.CanonicalPath = trustTargetPath;
              }
              try { SaveSharedState(statePath, state, trustTargetPath); } catch (UnauthorizedAccessException) {} catch (IOException) {}
            }
          } finally {
            if (pinnedTrustHandle != null) pinnedTrustHandle.Dispose();
          }
        });

        if (!String.IsNullOrEmpty(dualPartnerFidHash) &&
            (!String.IsNullOrEmpty(dualPartnerLegacyHash) || !String.IsNullOrEmpty(dualPartnerTransitionalFid128Hash))) {
          string fidHash = dualPartnerFidHash;
          string transitionalFid128Hash = dualPartnerTransitionalFid128Hash;
          string legacyHash = dualPartnerLegacyHash;
          SerializedPathHashes(fidHash, transitionalFid128Hash, legacyHash, delegate {
            if (!StateFileExistsOrInaccessible(statePath)) return;
            SharedPathState seedState;
            try { seedState = LoadSharedState(statePath, null); }
            catch (UnauthorizedAccessException) { return; }
            catch (IOException) { return; }
            if (String.IsNullOrEmpty(seedState.CanonicalPath) || !StateMatchesPathHash(seedState, pathHash)) {
              return;
            }
            string dualTrustTarget = seedState.CanonicalPath;
            bool dualResolvedById = false;
            SafeFileHandle dualPinnedTrustHandle = null;
            try {
              if (!String.IsNullOrEmpty(seedState.FileIdentity)) {
                LiveIdentityStatus seedAtPath;
                bool seedAtPathFailed = false;
                try {
                  seedAtPath = CheckLiveFileIdentity(seedState.CanonicalPath, seedState.FileIdentity, false);
                } catch (UnauthorizedAccessException) {
                  seedAtPath = LiveIdentityStatus.Mismatch;
                  seedAtPathFailed = true;
                } catch (IOException) {
                  seedAtPath = LiveIdentityStatus.Mismatch;
                  seedAtPathFailed = true;
                }
                if (seedAtPath != LiveIdentityStatus.Match) {
                  try {
                    ByIdOpenStatus seedByIdStatus;
                    if (TryOpenPinnedDirectoryByFileIdentity(seedState.CanonicalPath, seedState.FileIdentity, READ_CONTROL | FILE_READ_ATTRIBUTES, out dualPinnedTrustHandle, out seedByIdStatus)) {
                      dualResolvedById = true;
                      bool addedRef = false;
                      try {
                        dualPinnedTrustHandle.DangerousAddRef(ref addedRef);
                        string seedByIdPath = GetExactPathFromHandle(dualPinnedTrustHandle.DangerousGetHandle(), "");
                        if (!String.IsNullOrEmpty(seedByIdPath)) {
                          dualTrustTarget = seedByIdPath;
                        }
                      } finally {
                        if (addedRef) dualPinnedTrustHandle.DangerousRelease();
                      }
                    } else if (seedByIdStatus != ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume || seedAtPathFailed) {
                      return;
                    }
                  } catch (UnauthorizedAccessException) {
                    return;
                  } catch (IOException) {
                    return;
                  }
                }
              }
              bool dualSeedTrusted = dualPinnedTrustHandle != null
                ? IsTrustedStateFileOnHandle(statePath, dualPinnedTrustHandle, false)
                : IsTrustedStateFile(statePath, dualTrustTarget);
              if (!dualSeedTrusted) {
                return;
              }
              string liveFid = "";
              string liveExact = "";
              string liveTransitionalFid128 = "";
              bool resolvedLive = false;
              if (dualResolvedById) {
                string handlePrimaryFid = "";
                string handleTransitionalFid128 = "";
                bool capturedFromDualPinned;
                try {
                  capturedFromDualPinned = dualPinnedTrustHandle != null &&
                    TryCaptureIdentitiesFromPinnedHandle(dualPinnedTrustHandle, dualTrustTarget, out handlePrimaryFid, out handleTransitionalFid128) &&
                    !String.IsNullOrEmpty(handlePrimaryFid);
                } catch (UnauthorizedAccessException) {
                  return;
                } catch (IOException) {
                  return;
                }
                if (!capturedFromDualPinned) {
                  return;
                }
                liveFid = handlePrimaryFid;
                liveTransitionalFid128 = handleTransitionalFid128;
                liveExact = dualTrustTarget;
                resolvedLive = true;
              } else {
                try {
                  resolvedLive = TryResolveWorkspaceIdentity(seedState.CanonicalPath, out liveFid, out liveExact, out liveTransitionalFid128);
                } catch (UnauthorizedAccessException) {
                  return;
                } catch (IOException) {
                  return;
                }
              }
              if (!resolvedLive || String.IsNullOrEmpty(liveFid) ||
                  !String.Equals(ComputeFileIdentityStateHash(liveFid), fidHash, StringComparison.OrdinalIgnoreCase)) {
                return;
              }
              if (!String.IsNullOrEmpty(transitionalFid128Hash) &&
                  (String.IsNullOrEmpty(liveTransitionalFid128) ||
                   !String.Equals(ComputeFileIdentityStateHash(liveTransitionalFid128), transitionalFid128Hash, StringComparison.OrdinalIgnoreCase))) {
                return;
              }

              List<string> allDirs = CollectCoordinatedGrantsDirs(directory, null, null);
              var matchedFiles = new List<string>();
              var combinedHolders = new List<PathHolder>();
              bool anyAppliedLowLabel = false;
              string effectiveOriginalLabel = "";
              string labelRestoreFileIdentity = "";
              bool hasUnreadableLegacySibling = false;

              for (int i = 0; i < allDirs.Count; ++i) {
                string fidFile = SharedStateFile(allDirs[i], fidHash);
                if (StateFileExistsOrInaccessible(fidFile)) {
                  bool fidTrusted = dualPinnedTrustHandle != null
                    ? IsTrustedStateFileOnHandle(fidFile, dualPinnedTrustHandle, false)
                    : IsTrustedStateFile(fidFile, liveExact);
                  if (!fidTrusted) return;
                  SharedPathState fidState;
                  try {
                    fidState = dualPinnedTrustHandle != null
                      ? LoadSharedStateOnHandle(fidFile, dualPinnedTrustHandle)
                      : LoadSharedState(fidFile, liveExact);
                  }
                  catch (UnauthorizedAccessException) { return; }
                  catch (IOException) { return; }
                  bool fidMatched;
                  try { fidMatched = StateMatchesWorkspaceIdentity(fidState, liveFid, liveExact, liveTransitionalFid128); }
                  catch (UnauthorizedAccessException) { return; }
                  catch (IOException) { return; }
                  if (!fidMatched) return;
                  fidState.Holders = PruneLiveHolders(fidState.Holders, null);
                  MergeLiveHolders(combinedHolders, fidState.Holders);
                  MergeVerifiedLabelMetadata(fidState, liveFid, liveTransitionalFid128, ref anyAppliedLowLabel, ref effectiveOriginalLabel, ref labelRestoreFileIdentity);
                  matchedFiles.Add(fidFile);
                }
                if (!String.IsNullOrEmpty(transitionalFid128Hash) &&
                    !String.Equals(transitionalFid128Hash, fidHash, StringComparison.OrdinalIgnoreCase)) {
                  string fid128File = SharedStateFile(allDirs[i], transitionalFid128Hash);
                  if (StateFileExistsOrInaccessible(fid128File)) {
                    bool fid128Trusted = dualPinnedTrustHandle != null
                      ? IsTrustedStateFileOnHandle(fid128File, dualPinnedTrustHandle, false)
                      : IsTrustedStateFile(fid128File, liveExact);
                    if (!fid128Trusted) return;
                    SharedPathState fid128State;
                    try {
                      fid128State = dualPinnedTrustHandle != null
                        ? LoadSharedStateOnHandle(fid128File, dualPinnedTrustHandle)
                        : LoadSharedState(fid128File, liveExact);
                    }
                    catch (UnauthorizedAccessException) { return; }
                    catch (IOException) { return; }
                    bool fid128Matched;
                    try { fid128Matched = StateMatchesWorkspaceIdentity(fid128State, liveFid, liveExact, liveTransitionalFid128); }
                    catch (UnauthorizedAccessException) { return; }
                    catch (IOException) { return; }
                    if (!fid128Matched) return;
                    fid128State.Holders = PruneLiveHolders(fid128State.Holders, null);
                    MergeLiveHolders(combinedHolders, fid128State.Holders);
                    MergeVerifiedLabelMetadata(fid128State, liveFid, liveTransitionalFid128, ref anyAppliedLowLabel, ref effectiveOriginalLabel, ref labelRestoreFileIdentity);
                    matchedFiles.Add(fid128File);
                  }
                }
                if (!String.IsNullOrEmpty(legacyHash) &&
                    !String.Equals(legacyHash, fidHash, StringComparison.OrdinalIgnoreCase) &&
                    !String.Equals(legacyHash, transitionalFid128Hash, StringComparison.OrdinalIgnoreCase)) {
                  string legacyFile = SharedStateFile(allDirs[i], legacyHash);
                  if (StateFileExistsOrInaccessible(legacyFile)) {
                    bool legTrusted = dualPinnedTrustHandle != null
                      ? IsTrustedStateFileOnHandle(legacyFile, dualPinnedTrustHandle, false)
                      : IsTrustedStateFile(legacyFile, liveExact);
                    if (legTrusted) {
                      SharedPathState legState;
                      try {
                        legState = dualPinnedTrustHandle != null
                          ? LoadSharedStateOnHandle(legacyFile, dualPinnedTrustHandle)
                          : LoadSharedState(legacyFile, liveExact);
                      }
                      catch (UnauthorizedAccessException) { hasUnreadableLegacySibling = true; continue; }
                      catch (IOException) { hasUnreadableLegacySibling = true; continue; }
                      bool legMatched;
                      try { legMatched = MatchesLegacyPathState(legState, liveFid, liveExact, liveTransitionalFid128); }
                      catch (UnauthorizedAccessException) { hasUnreadableLegacySibling = true; continue; }
                      catch (IOException) { hasUnreadableLegacySibling = true; continue; }
                      if (!legMatched) continue;
                      legState.Holders = PruneLiveHolders(legState.Holders, null);
                      MergeLiveHolders(combinedHolders, legState.Holders);
                      MergeVerifiedLabelMetadata(legState, liveFid, liveTransitionalFid128, ref anyAppliedLowLabel, ref effectiveOriginalLabel, ref labelRestoreFileIdentity);
                      matchedFiles.Add(legacyFile);
                    } else {
                      // Distinguish a readable case-sensitive sibling belonging to another
                      // workspace from an unreadable/foreign pre-upgrade legacy file.
                      SharedPathState foreignLeg = null;
                      try { foreignLeg = LoadSharedState(legacyFile, null); }
                      catch (UnauthorizedAccessException) { foreignLeg = null; }
                      catch (IOException) { foreignLeg = null; }
                      bool foreignMatches = false;
                      if (foreignLeg != null) {
                        try { foreignMatches = MatchesLegacyPathState(foreignLeg, liveFid, liveExact, liveTransitionalFid128); }
                        catch (UnauthorizedAccessException) { foreignMatches = true; }
                        catch (IOException) { foreignMatches = true; }
                      }
                      if (foreignLeg == null || foreignMatches) {
                        hasUnreadableLegacySibling = true;
                      }
                    }
                  }
                }
              }

              if (matchedFiles.Count == 0) return;

              if (combinedHolders.Count == 0) {
                if (hasUnreadableLegacySibling) return;
                if (anyAppliedLowLabel && !String.IsNullOrEmpty(labelRestoreFileIdentity)) {
                  if (dualResolvedById && dualPinnedTrustHandle != null &&
                      String.Equals(labelRestoreFileIdentity, seedState.FileIdentity, StringComparison.Ordinal)) {
                    try {
                      RestoreMandatoryLabelByFileIdentity(seedState.CanonicalPath, effectiveOriginalLabel, labelRestoreFileIdentity);
                    } catch (UnauthorizedAccessException) {
                      return;
                    } catch (IOException) {
                      return;
                    }
                  } else if (dualResolvedById && dualPinnedTrustHandle != null &&
                      FileIdentityMatchesPrimaryOrTransitional128(labelRestoreFileIdentity, liveFid, liveTransitionalFid128)) {
                    try {
                      RestoreMandatoryLabelByFileIdentity(seedState.CanonicalPath, effectiveOriginalLabel, labelRestoreFileIdentity);
                    } catch (UnauthorizedAccessException) {
                      return;
                    } catch (IOException) {
                      return;
                    }
                  } else {
                    LiveIdentityStatus liveStatus;
                    try {
                      liveStatus = CheckLiveFileIdentity(liveExact, labelRestoreFileIdentity);
                    } catch (UnauthorizedAccessException) {
                      return;
                    } catch (IOException) {
                      return;
                    }
                    if (liveStatus == LiveIdentityStatus.Match) {
                      var restoreState = new SharedPathState {
                        CanonicalPath = liveExact,
                        FileIdentity = labelRestoreFileIdentity,
                        OriginalLabelSddl = effectiveOriginalLabel,
                        AppliedLowLabel = true,
                      };
                      try {
                        RestoreSharedPathOriginals(liveExact, restoreState);
                      } catch (UnauthorizedAccessException) {
                        return;
                      } catch (IOException) {
                        return;
                      }
                    }
                  }
                }
                for (int i = 0; i < matchedFiles.Count; ++i) {
                  DeleteStateFileStrict(matchedFiles[i]);
                  DeleteSharedStateSidHints(matchedFiles[i], liveExact, dualPinnedTrustHandle);
                }
              } else {
                string adminSharedDir = TryGetVerifiedAdminSharedGrantsDir();
                string destDir = !String.IsNullOrEmpty(adminSharedDir) ? adminSharedDir : directory;
                string destFile = SharedStateFile(destDir, fidHash);
                // Never promote an unverified File-ID-less legacy record's
                // OriginalLabelSddl / AppliedLowLabel onto liveFid during
                // consolidation when no loaded record with persisted FileIdentity
                // matching liveFid proved the label.
                bool hasVerifiedLabelIdentity = anyAppliedLowLabel &&
                  !String.IsNullOrEmpty(labelRestoreFileIdentity) &&
                  String.Equals(labelRestoreFileIdentity, liveFid, StringComparison.Ordinal);
                var consolidated = new SharedPathState {
                  CanonicalPath = liveExact,
                  FileIdentity = liveFid,
                  OriginalLabelSddl = hasVerifiedLabelIdentity ? effectiveOriginalLabel : null,
                  AppliedLowLabel = hasVerifiedLabelIdentity ? anyAppliedLowLabel : false,
                  Holders = combinedHolders,
                };
                string savedPath = destFile;
                try {
                  SaveSharedState(destFile, consolidated, liveExact);
                } catch (UnauthorizedAccessException) {
                  if (String.Equals(CanonicalTargetPath(destDir), CanonicalTargetPath(directory), StringComparison.Ordinal)) return;
                  savedPath = SharedStateFile(directory, fidHash);
                  try { SaveSharedState(savedPath, consolidated, liveExact); }
                  catch (UnauthorizedAccessException) { return; }
                  catch (IOException) { return; }
                } catch (IOException) {
                  return;
                }
                string canonicalDest = CanonicalTargetPath(savedPath);
                for (int i = 0; i < matchedFiles.Count; ++i) {
                  string matchedCanonical = CanonicalTargetPath(matchedFiles[i]);
                  if (String.Equals(matchedCanonical, canonicalDest, StringComparison.Ordinal)) continue;
                  DeleteStateFileStrict(matchedFiles[i]);
                  DeleteSharedStateSidHints(matchedFiles[i], liveExact, dualPinnedTrustHandle);
                }
              }
            } finally {
              if (dualPinnedTrustHandle != null) dualPinnedTrustHandle.Dispose();
            }
          });
        }
      }
      // Second pass: clean up any stale or orphaned state-<hash>.sids.json
      // sidecars (e.g. left behind after an old FID64 binary released/deleted
      // state-<fid64>.json or pruned a dead legacy FID128 holder).
      foreach (var file in files) {
        string sidHintsPath = file;
        string name = Path.GetFileNameWithoutExtension(sidHintsPath);
        if (String.IsNullOrEmpty(name) ||
            !name.StartsWith("state-", StringComparison.OrdinalIgnoreCase) ||
            !name.EndsWith(".sids", StringComparison.OrdinalIgnoreCase)) {
          continue;
        }
        string sidPathHash = ExtractSharedStatePathHash(sidHintsPath);
        if (String.IsNullOrEmpty(sidPathHash)) continue;
        Serialized("Path-" + sidPathHash, delegate {
          if (!StateFileExistsOrInaccessible(sidHintsPath)) return;
          string companionStatePath = SharedStateFile(directory, sidPathHash);
          if (StateFileExistsOrInaccessible(companionStatePath)) {
            SharedPathState liveState;
            try { liveState = LoadSharedState(companionStatePath, null); }
            catch (UnauthorizedAccessException) { return; }
            catch (IOException) { return; }
            if (liveState == null) return;
            List<PathHolder> liveHolders = PruneLiveHolders(liveState.Holders, null);
            List<PathHolder> liveNonDerived = CollectLiveNonDerivedSidHintHolders(liveHolders);
            if (liveNonDerived.Count == 0) {
              try { DeleteSharedStateSidHints(companionStatePath, liveState.CanonicalPath, null); }
              catch (UnauthorizedAccessException) {}
              catch (IOException) {}
            }
            return;
          }
          SharedStateSidHints orphanHints = TryLoadSidHintsPreReadOnly(sidHintsPath);
          if (orphanHints == null) return;
          if (orphanHints.Holders != null) {
            for (int i = 0; i < orphanHints.Holders.Count; ++i) {
              if (IsHolderAlive(orphanHints.Holders[i])) return;
            }
          }
          try { DeleteStateFileStrict(sidHintsPath); }
          catch (UnauthorizedAccessException) {}
          catch (IOException) {}
        });
      }
    }

    static Mutex OpenOrCreateMutex(string name, bool machineWide) {
      MutexSecurity security = null;
      if (machineWide) {
        security = new MutexSecurity();
        security.AddAccessRule(new MutexAccessRule(
          new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
          MutexRights.Synchronize | MutexRights.Modify,
          AccessControlType.Allow));
        security.AddAccessRule(new MutexAccessRule(
          new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
          MutexRights.FullControl,
          AccessControlType.Allow));
        security.AddAccessRule(new MutexAccessRule(
          new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
          MutexRights.FullControl,
          AccessControlType.Allow));
      }
      bool createdNew;
      try {
        return machineWide ? new Mutex(false, name, out createdNew, security) : new Mutex(false, name);
      } catch (UnauthorizedAccessException) {
        if (machineWide) {
          try {
            return Mutex.OpenExisting(name, MutexRights.Synchronize | MutexRights.Modify);
          } catch (Exception ex) {
            // Never fall back to Local\ for machine-wide path synchronization:
            // splitting sessions onto distinct mutexes can split workspace holder counts.
            throw new IOException("Machine-wide sandbox path mutex unavailable (" + name + "); refusing session-local fallback that could split workspace holder counts", ex);
          }
        }
        string localName = name.StartsWith(@"Global\", StringComparison.Ordinal)
          ? @"Local\" + name.Substring(@"Global\".Length)
          : name;
        return new Mutex(false, localName);
      }
    }

    // Serialize read/modify/write of DACLs and shared state, releasing the
    // mutex during the workload. Lock order is always user mutex -> path mutex.
    // Path mutexes ("Path-<sha256>") are strictly machine-wide Global\ mutexes
    // (NO UserSid, NO silent Local\ fallback) with a shared security descriptor
    // so overlapping Windows accounts/sessions sharing a workspace synchronize
    // on ONE holder-count record or fail closed.
    static void Serialized(string mutexSuffix, Action operation) {
      bool isPathMutex = !String.IsNullOrEmpty(mutexSuffix) && mutexSuffix.StartsWith("Path-", StringComparison.Ordinal);
      string name = isPathMutex
        ? @"Global\UnitFlow-Grants-" + mutexSuffix
        : @"Global\UnitFlow-Grants-" + WindowsIdentity.GetCurrent().User.Value +
          (String.IsNullOrEmpty(mutexSuffix) ? "" : "-" + mutexSuffix);
      using (var mutex = OpenOrCreateMutex(name, isPathMutex)) {
        try { if (!mutex.WaitOne(15000)) throw new IOException("Sandbox grant mutex busy"); }
        catch (AbandonedMutexException) {}
        try { operation(); } finally { mutex.ReleaseMutex(); }
      }
    }
    sealed class AclJournalData {
      public string Id;
      public string SidValue;
      public bool App;
      public string Workspace;
      public bool ReadOnly;
      public string[] DeniedPaths;
      public string[] DeniedFileIds;
      public string[] ExtraReadPaths;
      public string[] ExtraReadFileIds;
      public bool RestoreLabel;
      public string OriginalLabel;
      public string WorkspaceFileIdentity;
      public bool WorkspaceLabelReleased;
      public bool HasAffirmativePiSchema;
    }

    sealed class AclJournalLease {
      public FileStream Stream;
    }

    sealed class ForeignJournalFormatException : IOException {
      public ForeignJournalFormatException(string message) : base(message) {}
      public ForeignJournalFormatException(string message, Exception inner) : base(message, inner) {}
    }

    static bool ReadJournalBoolStrict(BinaryReader reader, FileStream stream) {
      if (stream.Length - stream.Position < 1) {
        throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: truncated boolean");
      }
      byte b = reader.ReadByte();
      if (b != 0 && b != 1) {
        throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: non-boolean byte");
      }
      return b == 1;
    }

    static string ReadJournalStringStrict(BinaryReader reader, FileStream stream) {
      int length = 0;
      int shift = 0;
      while (true) {
        if (shift >= 35) {
          throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: invalid 7-bit string length");
        }
        int b = stream.ReadByte();
        if (b < 0) {
          throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: truncated string length");
        }
        length |= (b & 0x7F) << shift;
        if ((b & 0x80) == 0) break;
        shift += 7;
      }
      long remaining = stream.Length - stream.Position;
      if (length < 0 || length > remaining || length > 65536) {
        throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: out-of-bounds string length");
      }
      if (length == 0) return "";
      byte[] bytes = reader.ReadBytes(length);
      if (bytes.Length != length) {
        throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: truncated string payload");
      }
      return Encoding.UTF8.GetString(bytes);
    }

    static bool IsValidJournalFileIdentityOrEmpty(string value) {
      if (String.IsNullOrEmpty(value)) return true;
      ParsedFileIdentity parsed;
      return TryParseAnyFileIdentity(NormalizeFileIdentity(value), out parsed);
    }

    static bool IsStrictPiJournalFileIdentity(string value) {
      if (String.IsNullOrEmpty(value)) return false;
      if (IsFileIdentity128(value)) {
        ulong vol64, lo, hi;
        return TryParseFileIdentity128(value, out vol64, out lo, out hi);
      }
      if (value.StartsWith("FID:", StringComparison.Ordinal)) return false;
      uint vol32, idxHi, idxLo;
      return TryParseFileIdentity(value, out vol32, out idxHi, out idxLo);
    }

    static string WriteAclJournalPendingFile(string recordPath, AclJournalData data) {
      if (String.IsNullOrEmpty(recordPath) || data == null)
        throw new IOException("Invalid sandbox recovery journal metadata");
      if (data.DeniedPaths == null || data.DeniedFileIds == null || data.DeniedPaths.Length != data.DeniedFileIds.Length)
        throw new IOException("Invalid sandbox recovery journal denied path metadata");
      if (data.ExtraReadPaths == null || data.ExtraReadFileIds == null || data.ExtraReadPaths.Length != data.ExtraReadFileIds.Length)
        throw new IOException("Invalid sandbox recovery journal extra-read path metadata");
      if (data.DeniedPaths.Length > MaxJournalPathListCount)
        throw new IOException("Sandbox denied path list exceeds maximum recovery journal capacity (" + MaxJournalPathListCount.ToString(CultureInfo.InvariantCulture) + ")");
      if (data.ExtraReadPaths.Length > MaxJournalPathListCount)
        throw new IOException("Sandbox extra-read path list exceeds maximum recovery journal capacity (" + MaxJournalPathListCount.ToString(CultureInfo.InvariantCulture) + ")");
      string pending = recordPath + "." + Guid.NewGuid().ToString("N") + ".pending";
      bool published = false;
      try {
        using (var stream = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        using (var writer = new BinaryWriter(stream, Encoding.UTF8)) {
          writer.Write(data.Id != null ? data.Id : "");
          writer.Write(data.SidValue != null ? data.SidValue : "");
          writer.Write(data.App);
          writer.Write(data.Workspace != null ? data.Workspace : "");
          writer.Write(data.ReadOnly);
          writer.Write(data.DeniedPaths.Length);
          foreach (var path in data.DeniedPaths) writer.Write(path != null ? path : "");
          foreach (var path in data.ExtraReadPaths) writer.Write(path != null ? path : "");
          writer.Write("");
          writer.Write(data.RestoreLabel);
          writer.Write(data.OriginalLabel != null ? data.OriginalLabel : "");
          writer.Write(data.WorkspaceFileIdentity != null ? data.WorkspaceFileIdentity : "");
          writer.Write(data.DeniedFileIds.Length);
          for (int i = 0; i < data.DeniedFileIds.Length; ++i) writer.Write(data.DeniedFileIds[i] != null ? data.DeniedFileIds[i] : "");
          writer.Write(data.ExtraReadFileIds.Length);
          for (int i = 0; i < data.ExtraReadFileIds.Length; ++i) writer.Write(data.ExtraReadFileIds[i] != null ? data.ExtraReadFileIds[i] : "");
          writer.Write(data.WorkspaceLabelReleased);
          writer.Flush();
          stream.Flush(true);
        }
        published = true;
        return pending;
      } finally {
        if (!published) {
          try { if (File.Exists(pending)) File.Delete(pending); } catch {}
        }
      }
    }

    static void WriteAclJournalFile(string recordPath, AclJournalData data, bool replaceExisting) {
      string pending = WriteAclJournalPendingFile(recordPath, data);
      try {
        uint flags = MOVEFILE_WRITE_THROUGH | (replaceExisting ? MOVEFILE_REPLACE_EXISTING : 0u);
        if (!MoveFileExW(pending, recordPath, flags)) {
          int moveErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to publish sandbox recovery journal " + recordPath + ": " + new Win32Exception(moveErr).Message, new Win32Exception(moveErr));
        }
      } finally {
        try { if (File.Exists(pending)) File.Delete(pending); } catch {}
      }
    }

    static string EnsurePersistedAclTargetFileId(string targetPath, string[] fileIds, int index, string recordPath, AclJournalLease journalLease, AclJournalData journalData) {
      if (String.IsNullOrEmpty(fileIds[index])) {
        string lateId = TryCaptureAclTargetFileIdentity(targetPath);
        if (!String.IsNullOrEmpty(lateId)) {
          fileIds[index] = lateId;
          PersistAclJournalWithLease(recordPath, journalLease, journalData);
        }
      }
      return fileIds[index];
    }

    static void PersistAclJournalWithLease(string recordPath, AclJournalLease journalLease, AclJournalData data) {
      if (String.IsNullOrEmpty(recordPath) || journalLease == null || data == null)
        throw new IOException("Invalid sandbox recovery journal update state");
      string pending = WriteAclJournalPendingFile(recordPath, data);
      try {
        if (journalLease.Stream != null) {
          journalLease.Stream.Dispose();
          journalLease.Stream = null;
        }
        try {
          if (!MoveFileExW(pending, recordPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            int moveErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to atomically update sandbox recovery journal " + recordPath + ": " + new Win32Exception(moveErr).Message, new Win32Exception(moveErr));
          }
        } finally {
          journalLease.Stream = new FileStream(recordPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        }
      } finally {
        try { if (File.Exists(pending)) File.Delete(pending); } catch {}
      }
    }

    static AclJournalData ReadAclJournal(FileStream journal) {
      journal.Position = 0;
      string id, sidValue, workspace, originalLabel = "", expectedFileIdentity = "";
      bool app, readOnly, restoreLabel = false, workspaceLabelReleased = false;
      bool sawSentinel = false, hasPerEntryFileIds = false;
      string[] deniedPaths;
      string[] deniedFileIds;
      var extraReadPaths = new List<string>();
      var extraReadFileIds = new List<string>();
      try {
        using (var reader = new BinaryReader(journal, Encoding.UTF8, true)) {
          id = ReadJournalStringStrict(reader, journal);
          sidValue = ReadJournalStringStrict(reader, journal);
          if (String.IsNullOrEmpty(id) || String.IsNullOrEmpty(sidValue))
            throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: missing journal id or SID");
          try {
            new SecurityIdentifier(sidValue);
          } catch (ArgumentException ex) {
            throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: invalid journal SID", ex);
          }
          app = ReadJournalBoolStrict(reader, journal);
          workspace = ReadJournalStringStrict(reader, journal);
          if (String.IsNullOrEmpty(workspace))
            throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: missing journal workspace");
          readOnly = ReadJournalBoolStrict(reader, journal);
          if (journal.Length - journal.Position < 4)
            throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: truncated denied path count");
          int count = reader.ReadInt32();
          if (count < 0 || count > MaxJournalPathListCount)
            throw new ForeignJournalFormatException("Invalid sandbox recovery journal");
          deniedPaths = new string[count];
          deniedFileIds = new string[count];
          for (int i = 0; i < count; ++i) {
            deniedPaths[i] = ReadJournalStringStrict(reader, journal);
            deniedFileIds[i] = "";
          }
          // Older journals end immediately after the denied paths, readPaths,
          // label recovery data, workspace File-ID, or per-entry File-IDs.
          // Newer journals append verified per-entry File-IDs for deniedPaths and
          // extraReadPaths plus a workspaceLabelReleased defense-in-depth flag.
          while (journal.Position < journal.Length) {
            string entry = ReadJournalStringStrict(reader, journal);
            if (entry.Length == 0) {
              sawSentinel = true;
              restoreLabel = ReadJournalBoolStrict(reader, journal);
              originalLabel = ReadJournalStringStrict(reader, journal);
              if (!IsValidMandatoryLabelSddl(originalLabel))
                throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: invalid mandatory label SDDL");
              if (journal.Position < journal.Length) {
                expectedFileIdentity = ReadJournalStringStrict(reader, journal);
                if (!IsValidJournalFileIdentityOrEmpty(expectedFileIdentity))
                  throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: invalid workspace File-ID");
              }
              if (journal.Position < journal.Length) {
                if (journal.Length - journal.Position < 4)
                  throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: truncated denied File-ID count");
                int deniedIdCount = reader.ReadInt32();
                if (deniedIdCount < 0 || deniedIdCount > MaxJournalPathListCount || deniedIdCount != deniedPaths.Length)
                  throw new ForeignJournalFormatException("Invalid sandbox recovery journal denied File-ID count");
                for (int i = 0; i < deniedIdCount; ++i) {
                  deniedFileIds[i] = ReadJournalStringStrict(reader, journal);
                  if (!IsValidJournalFileIdentityOrEmpty(deniedFileIds[i]))
                    throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: invalid denied File-ID");
                }
                // Pi v5/v6 always serialize extraReadFileIds right after deniedFileIds;
                // ending immediately after deniedFileIds matches foreign legacy schemas
                // (e.g. skipWorkspaceAcl=0 + nullCount=0) rather than any Pi journal.
                if (journal.Length - journal.Position < 4)
                  throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: missing extra-read File-ID count");
                int extraReadIdCount = reader.ReadInt32();
                if (extraReadIdCount < 0 || extraReadIdCount > MaxJournalPathListCount || extraReadIdCount != extraReadPaths.Count)
                  throw new ForeignJournalFormatException("Invalid sandbox recovery journal extra-read File-ID count");
                for (int i = 0; i < extraReadIdCount; ++i) {
                  string extraFid = ReadJournalStringStrict(reader, journal);
                  if (!IsValidJournalFileIdentityOrEmpty(extraFid))
                    throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: invalid extra-read File-ID");
                  extraReadFileIds.Add(extraFid);
                }
                hasPerEntryFileIds = true;
              }
              if (journal.Position < journal.Length) {
                workspaceLabelReleased = ReadJournalBoolStrict(reader, journal);
              }
              break;
            }
            if (extraReadPaths.Count >= MaxJournalPathListCount)
              throw new ForeignJournalFormatException("Invalid sandbox recovery journal extra-read path count");
            extraReadPaths.Add(entry);
          }
          if (journal.Position != journal.Length) {
            throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: unconsumed trailing bytes in sandbox recovery journal");
          }
        }
      } catch (EndOfStreamException ex) {
        throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: unexpected end of journal", ex);
      } catch (FormatException ex) {
        throw new ForeignJournalFormatException("InvalidSandboxJournalFormat: malformed journal encoding", ex);
      }
      while (extraReadFileIds.Count < extraReadPaths.Count) extraReadFileIds.Add("");
      // Affirmative Pi ownership proof for shared legacy root <SID>\ migration:
      // requires the post-OriginalLabel non-empty Pi decimal vol:hi:lo or FID128:
      // WorkspaceFileIdentity followed by Pi's deniedIdCount + extraReadIdCount
      // (+ optional workspaceLabelReleased) at exact EOF. OpenCode and DSH write
      // bool skipWorkspaceAcl (0x00 or 0x01) right after OriginalLabel, so a
      // non-empty valid Pi File-ID + per-entry counts can NEVER match OpenCode/DSH,
      // and ambiguous ancient shared-prefix journals (v1-v3 or empty WorkspaceFileIdentity)
      // remain untouched!
      bool hasAffirmativePiSchema =
        sawSentinel &&
        IsStrictPiJournalFileIdentity(expectedFileIdentity) &&
        hasPerEntryFileIds;
      return new AclJournalData {
        Id = id,
        SidValue = sidValue,
        App = app,
        Workspace = workspace,
        ReadOnly = readOnly,
        DeniedPaths = deniedPaths,
        DeniedFileIds = deniedFileIds,
        ExtraReadPaths = extraReadPaths.ToArray(),
        ExtraReadFileIds = extraReadFileIds.ToArray(),
        RestoreLabel = restoreLabel,
        OriginalLabel = originalLabel,
        WorkspaceFileIdentity = expectedFileIdentity,
        WorkspaceLabelReleased = workspaceLabelReleased,
        HasAffirmativePiSchema = hasAffirmativePiSchema,
      };
    }

    static void Undo(string primaryDir, string fallbackUserDir, FileStream journal) {
      AclJournalData unusedData;
      bool unusedReleased;
      string journalPath = journal != null ? journal.Name : null;
      UndoCore(primaryDir, fallbackUserDir, journalPath, ref journal, null, out unusedData, out unusedReleased);
    }

    static void UndoCore(string primaryDir, string fallbackUserDir, string journalPath, ref FileStream journal, AclJournalData preParsed, out AclJournalData data, out bool workspaceStateReleased) {
      workspaceStateReleased = false;
      data = preParsed != null ? preParsed : ReadAclJournal(journal);
      string id = data.Id;
      var sid = new SecurityIdentifier(data.SidValue);
      bool app = data.App;
      string workspace = data.Workspace;
      bool readOnly = data.ReadOnly;
      string[] deniedPaths = data.DeniedPaths;
      string[] deniedFileIds = data.DeniedFileIds;
      string[] extraReadPaths = data.ExtraReadPaths;
      string[] extraReadFileIds = data.ExtraReadFileIds;
      bool restoreLabel = data.RestoreLabel;
      string originalLabel = data.OriginalLabel;
      string expectedFileIdentity = data.WorkspaceFileIdentity;
      bool alreadyReleasedWorkspace = data.WorkspaceLabelReleased;

      // Phase 1: Remove ALL secondary ACEs (denied + extra-read), the workspace
      // ACE, and any AppContainer profile BEFORE calling ReleasePathState*. If
      // ANY cleanup step fails, throw fail-closed WITHOUT touching the journal
      // or shared state so retry finishes cleanly and restores the workspace
      // label at most once.
      Exception failure = null;
      for (int i = 0; i < deniedPaths.Length; ++i) {
        try { ChangeRule(deniedPaths[i], sid, FileSystemRights.FullControl, AccessControlType.Deny, false, deniedFileIds[i], true); }
        catch (Exception e) { if (failure == null) failure = e; }
      }
      for (int i = 0; i < extraReadPaths.Length; ++i) {
        try { ChangeRule(extraReadPaths[i], sid, FileSystemRights.ReadAndExecute, AccessControlType.Allow, false, extraReadFileIds[i], true); }
        catch (Exception e) { if (failure == null) failure = e; }
      }
      try {
        ChangeRule(workspace, sid, readOnly ? FileSystemRights.ReadAndExecute : FileSystemRights.Modify, AccessControlType.Allow, false, expectedFileIdentity);
      } catch (Exception e) { if (failure == null) failure = e; }
      if (app) {
        try {
          int hr = DeleteAppContainerProfile(id);
          if (hr != unchecked((int)0x80070002) && hr != unchecked((int)0x80070490)) Marshal.ThrowExceptionForHR(hr);
        } catch (Exception e) { if (failure == null) failure = e; }
      }
      if (failure != null) throw failure;
      if (app) {
        string protectJournalDir = !String.IsNullOrEmpty(journalPath) ? Path.GetDirectoryName(journalPath) : fallbackUserDir;
        if (String.IsNullOrEmpty(journalPath)) {
          string piDir = TryGetExistingVerifiedUserJournalDir(fallbackUserDir);
          if (!String.IsNullOrEmpty(piDir)) protectJournalDir = piDir;
        }
        ReleasePrivateRootProtections(primaryDir, protectJournalDir, id);
      }

      // Phase 2: Close the open handle on the .acl journal WITHOUT wiping
      // RestoreLabel / OriginalLabel BEFORE ReleasePathState* runs (so a crash
      // before ReleasePathState* in the supported no-shared-state fallback still
      // retains OriginalLabel and restores ONCE on replay), then call
      // ReleasePathState*. Pinned-handle live-label idempotency inside
      // ApplyMandatoryLabelToPinnedHandle guarantees SetSecurityInfo is called
      // ONLY when the directory's current live label is STILL our applied Low
      // Integrity label and originalSddl is NOT Low Integrity — preventing ANY
      // double restore even if shared-state deletion or journal deletion fails
      // or an administrator changes the label between restore and replay!
      if (journal != null) {
        journal.Dispose();
        journal = null;
      }
      if (alreadyReleasedWorkspace) {
        restoreLabel = false;
        originalLabel = "";
      }
      if (!String.IsNullOrEmpty(expectedFileIdentity)) {
        ReleasePathStateForIdentity(primaryDir, fallbackUserDir, workspace, id, restoreLabel, originalLabel, expectedFileIdentity);
      } else {
        ReleasePathState(primaryDir, fallbackUserDir, workspace, id, restoreLabel, originalLabel);
      }
      workspaceStateReleased = true;
    }

    static void UndoAndDeleteJournal(string sharedDirectory, string fallbackUserDir, string journalPath, FileStream stream) {
      UndoAndDeleteJournal(sharedDirectory, fallbackUserDir, journalPath, stream, null);
    }

    static void UndoAndDeleteJournal(string sharedDirectory, string fallbackUserDir, string journalPath, FileStream stream, AclJournalData preParsed) {
      AclJournalData data = null;
      bool workspaceStateReleased = false;
      FileStream activeStream = stream != null
        ? stream
        : new FileStream(journalPath, FileMode.Open, FileAccess.Read, FileShare.None);
      try {
        UndoCore(sharedDirectory, fallbackUserDir, journalPath, ref activeStream, preParsed, out data, out workspaceStateReleased);
      } catch {
        if (activeStream != null) {
          try { activeStream.Dispose(); } catch {}
          activeStream = null;
        }
        throw;
      }
      if (activeStream != null) {
        activeStream.Dispose();
        activeStream = null;
      }
      // Phase 3: Delete the .acl journal, propagating any non-absence error
      // cleanly. If a crash or failed delete happens here after ReleasePathState*
      // restored the label, the directory's live label is no longer Low Integrity
      // (or another live holder owns shared state), so replay skips
      // SetSecurityInfo cleanly and deletes the journal without overwriting any
      // restored or administrator-modified label!
      try {
        File.Delete(journalPath);
      } catch (FileNotFoundException) {
      } catch (DirectoryNotFoundException) {
      }
    }

    static void SweepStaleJournals(string journalDir, string sharedDirectory) {
      SweepStaleJournals(journalDir, sharedDirectory, false);
    }

    static void SweepStaleJournals(string journalDir, string sharedDirectory, bool skipForeignFormats) {
      if (String.IsNullOrEmpty(journalDir) || !Directory.Exists(journalDir)) return;
      string fallbackUserDir = TryGetUserGrantsDir();
      foreach (var file in Directory.GetFiles(journalDir, "*.acl")) {
        FileStream stale;
        try { stale = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.None); }
        catch (IOException e) { if ((e.HResult & 65535) == 32) continue; throw; }
        if (skipForeignFormats) {
          // Strictly separate read-only schema classification from UndoCore execution:
          // NEVER wrap ACL/state cleanup inside catch (ForeignJournalFormatException)!
          // Migrate legacy root journals ONLY upon affirmative Pi v5/v6 ownership.
          AclJournalData preParsed;
          bool isOwnedPi = false;
          try {
            isOwnedPi = TryClassifyLegacyRootPiJournal(stale, out preParsed);
          } catch {
            try { stale.Dispose(); } catch {}
            throw;
          }
          if (!isOwnedPi) {
            stale.Dispose();
            continue;
          }
          UndoAndDeleteJournal(sharedDirectory, fallbackUserDir, file, stale, preParsed);
        } else {
          UndoAndDeleteJournal(sharedDirectory, fallbackUserDir, file, stale);
        }
      }
      // Never sweep orphan *.protect files on shared legacy root <SID>\ where
      // Pi, OpenCode, and DSH share the identical UFPL2 ledger format! Run
      // orphan .protect sweep strictly inside Pi-owned directories (<SID>\pi
      // and .unitflow-windows-grants). Migrated legacy root Pi journals still
      // release their own paired <SID>\<profile>.protect via UndoCore.
      if (!skipForeignFormats) {
        SweepOrphanPrivateProtections(journalDir, sharedDirectory);
      }
    }

    static bool TryClassifyLegacyRootPiJournal(FileStream journal, out AclJournalData parsed) {
      parsed = null;
      try {
        AclJournalData candidate = ReadAclJournal(journal);
        if (!candidate.HasAffirmativePiSchema) return false;
        parsed = candidate;
        return true;
      } catch (ForeignJournalFormatException) {
        return false;
      }
    }

    sealed class PrivateProtectionState {
      public string FileId;
      public string CanonicalPath;
      public bool OriginallyProtected;
      public bool AppliedByLauncher;
      public List<byte[]> CopiedAces = new List<byte[]>();
      public List<string> Holders = new List<string>();
    }

    sealed class PrivateProtectionEntry {
      public string Path;
      public string FileId;
    }

    static uint ProtectGetAclAceCount(IntPtr acl) {
      if (acl == IntPtr.Zero) return 0;
      AclSizeInfo info;
      if (!GetAclInformation(acl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to inspect ACL size information: " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      return info.AceCount;
    }

    static string CanonicalProtectFileId(string fileId) {
      if (String.IsNullOrEmpty(fileId)) return "";
      string trimmed = fileId.Trim();
      if (trimmed.StartsWith("FID128:", StringComparison.OrdinalIgnoreCase)) {
        string[] parts = trimmed.Substring(7).Split(':');
        if (parts.Length == 2) {
          return "FID128:" + parts[0].ToLowerInvariant() + ":" + parts[1].ToLowerInvariant();
        }
        if (parts.Length == 3) {
          ulong hi, lo;
          if (UInt64.TryParse(parts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out hi) &&
              UInt64.TryParse(parts[2], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out lo)) {
            byte[] loBytes = BitConverter.GetBytes(lo);
            byte[] hiBytes = BitConverter.GetBytes(hi);
            var sb = new StringBuilder(7 + parts[0].Length + 1 + 32);
            sb.Append("FID128:").Append(parts[0].ToLowerInvariant()).Append(':');
            for (int i = 0; i < loBytes.Length; ++i) sb.Append(loBytes[i].ToString("x2", CultureInfo.InvariantCulture));
            for (int i = 0; i < hiBytes.Length; ++i) sb.Append(hiBytes[i].ToString("x2", CultureInfo.InvariantCulture));
            return sb.ToString();
          }
          return "FID128:" + parts[0].ToLowerInvariant() + ":" + (parts[1] + parts[2]).ToLowerInvariant();
        }
        return "FID128:" + trimmed.Substring(7).ToLowerInvariant();
      }
      if (trimmed.StartsWith("FID:", StringComparison.OrdinalIgnoreCase)) {
        return "FID:" + trimmed.Substring(4).ToLowerInvariant();
      }
      string[] decParts = trimmed.Split(':');
      if (decParts.Length == 3) {
        uint vol, hi, lo;
        if (UInt32.TryParse(decParts[0], NumberStyles.None, CultureInfo.InvariantCulture, out vol) &&
            UInt32.TryParse(decParts[1], NumberStyles.None, CultureInfo.InvariantCulture, out hi) &&
            UInt32.TryParse(decParts[2], NumberStyles.None, CultureInfo.InvariantCulture, out lo)) {
          return String.Format(CultureInfo.InvariantCulture, "FID:{0:x8}:{1:x8}:{2:x8}", vol, hi, lo);
        }
      }
      return trimmed.ToLowerInvariant();
    }

    static string CanonicalProtectStateHash(string fileId) {
      return Sha256Hex("UFPR1:" + CanonicalProtectFileId(fileId));
    }

    static bool ReadDescriptorProtectedFailClosed(IntPtr sd, string targetPath) {
      ushort ctrl;
      uint rev;
      if (!GetSecurityDescriptorControl(sd, out ctrl, out rev)) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to inspect security descriptor control on " + targetPath + ": " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      return (ctrl & SE_DACL_PROTECTED) != 0;
    }

    static List<byte[]> SnapshotAllRawAcesFailClosed(IntPtr acl, string targetPath) {
      var list = new List<byte[]>();
      if (acl == IntPtr.Zero) return list;
      uint count = ProtectGetAclAceCount(acl);
      for (uint i = 0; i < count; ++i) {
        IntPtr acePtr;
        if (!GetAce(acl, i, out acePtr)) {
          int e = Marshal.GetLastWin32Error();
          throw new IOException("Failed to read ACE during private protection on " + targetPath + ": " + new Win32Exception(e).Message, new Win32Exception(e));
        }
        AceHeader hdr = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if (hdr.AceSize < 4) throw new IOException("Malformed ACE header during private protection on " + targetPath);
        byte[] raw = new byte[hdr.AceSize];
        Marshal.Copy(acePtr, raw, 0, hdr.AceSize);
        list.Add(raw);
      }
      return list;
    }

    static bool RawAceListsEqualExact(List<byte[]> a, List<byte[]> b) {
      if (a.Count != b.Count) return false;
      for (int i = 0; i < a.Count; ++i) {
        if (!AceBytesEqual(a[i], b[i])) return false;
      }
      return true;
    }

    static bool IsStrictlyUnderRoot(string root, string candidate) {
      if (String.IsNullOrEmpty(root) || String.IsNullOrEmpty(candidate)) return false;
      if (!IsSameOrDescendant(root, candidate)) return false;
      return !String.Equals(CanonicalTargetPath(root), CanonicalTargetPath(candidate), StringComparison.Ordinal);
    }

    static bool IsBeneathAnyGrantedRoot(string candidate, string workspace, string[] readPaths) {
      if (IsStrictlyUnderRoot(workspace, candidate)) return true;
      if (readPaths != null) {
        for (int i = 0; i < readPaths.Length; ++i) {
          if (IsStrictlyUnderRoot(readPaths[i], candidate)) return true;
        }
      }
      return false;
    }

    static bool IsTopLevelPrivateBeneathGrantedRoot(string candidate, string[] effectiveDenied, string workspace, string[] readPaths) {
      if (!IsBeneathAnyGrantedRoot(candidate, workspace, readPaths)) return false;
      if (effectiveDenied != null) {
        for (int i = 0; i < effectiveDenied.Length; ++i) {
          string other = effectiveDenied[i];
          if (String.IsNullOrEmpty(other)) continue;
          if (IsStrictlyUnderRoot(other, candidate) && Directory.Exists(other)) {
            return false;
          }
        }
      }
      return true;
    }

    static IntPtr BuildAclFromRawAces(List<byte[]> aces) {
      uint total = 8u;
      if (aces != null) {
        for (int i = 0; i < aces.Count; ++i) {
          total = checked(total + (uint)aces[i].Length);
        }
      }
      total = (total + 3u) & ~3u;
      IntPtr acl = Marshal.AllocHGlobal(checked((int)total));
      if (!InitializeAcl(acl, total, ACL_REVISION)) {
        int e = Marshal.GetLastWin32Error();
        Marshal.FreeHGlobal(acl);
        throw new IOException("InitializeAcl failed: " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      if (aces != null) {
        for (int i = 0; i < aces.Count; ++i) {
          byte[] raw = aces[i];
          GCHandle pin = GCHandle.Alloc(raw, GCHandleType.Pinned);
          try {
            if (!AddAce(acl, ACL_REVISION, 0xFFFFFFFFu, pin.AddrOfPinnedObject(), (uint)raw.Length)) {
              int e = Marshal.GetLastWin32Error();
              Marshal.FreeHGlobal(acl);
              throw new IOException("AddAce failed: " + new Win32Exception(e).Message, new Win32Exception(e));
            }
          } finally {
            pin.Free();
          }
        }
      }
      return acl;
    }

    static List<SecurityIdentifier> BuildForbiddenAppContainerSids(SecurityIdentifier principal) {
      var list = new List<SecurityIdentifier>();
      if (principal != null) list.Add(principal);
      list.Add(new SecurityIdentifier("S-1-15-2-1"));
      list.Add(new SecurityIdentifier("S-1-15-2-2"));
      list.Add(WorkspaceCapability("registryRead"));
      list.Add(WorkspaceCapability("lpacInstrumentation"));
      return list;
    }

    static bool RawAceMatchesAnySid(byte[] raw, List<SecurityIdentifier> sids) {
      if (raw == null || raw.Length < 16 || sids == null || sids.Count == 0) return false;
      GCHandle pin = GCHandle.Alloc(raw, GCHandleType.Pinned);
      try {
        IntPtr aceSid = IntPtr.Add(pin.AddrOfPinnedObject(), 8);
        if (!IsValidSid(aceSid)) return false;
        SecurityIdentifier found = new SecurityIdentifier(aceSid);
        for (int i = 0; i < sids.Count; ++i) {
          if (sids[i] != null && sids[i].Equals(found)) return true;
        }
        return false;
      } finally {
        pin.Free();
      }
    }

    static bool DaclAllowsAnyAppContainerSid(IntPtr dacl, List<SecurityIdentifier> forbidden, string targetPath) {
      if (dacl == IntPtr.Zero) return true;
      List<byte[]> aces = SnapshotAllRawAcesFailClosed(dacl, targetPath);
      for (int i = 0; i < aces.Count; ++i) {
        byte[] raw = aces[i];
        if ((raw[1] & INHERIT_ONLY_ACE) != 0) continue;
        if (raw[0] != ACCESS_ALLOWED_ACE_TYPE) continue;
        if (RawAceMatchesAnySid(raw, forbidden)) return true;
      }
      return false;
    }

    static void AssertNotReparseIfPresent(string targetPath, string label) {
      try {
        FileAttributes attrs = File.GetAttributes(targetPath);
        if ((attrs & FileAttributes.ReparsePoint) != 0) {
          throw new IOException("Reparse point in " + label + ": " + targetPath);
        }
      } catch (FileNotFoundException) {
      } catch (DirectoryNotFoundException) {
      }
    }

    static void DeleteProtectFileStrict(string path) {
      try {
        File.Delete(path);
      } catch (FileNotFoundException) {
      } catch (DirectoryNotFoundException) {
      }
    }

    static void WriteAtomicProtectBinary(string targetPath, Action<BinaryWriter> writeBody) {
      AssertNotReparseIfPresent(targetPath, "private protection state file");
      string dir = Path.GetDirectoryName(targetPath);
      if (!String.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
      string pending = targetPath + ".pending." + Guid.NewGuid().ToString("N");
      bool moved = false;
      try {
        using (var stream = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        using (var writer = new BinaryWriter(stream, Encoding.UTF8)) {
          writeBody(writer);
          writer.Flush();
          stream.Flush(true);
        }
        if (!MoveFileExW(pending, targetPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
          int e = Marshal.GetLastWin32Error();
          throw new IOException("Failed to publish private protection state file: " + new Win32Exception(e).Message, new Win32Exception(e));
        }
        moved = true;
      } finally {
        if (!moved) {
          try { DeleteProtectFileStrict(pending); } catch {}
        }
      }
    }

    static string ProtectStatePath(string sharedDirectory, string fileId) {
      return Path.Combine(sharedDirectory, "lpac-protect-" + CanonicalProtectStateHash(fileId) + ".bin");
    }

    static string ProtectLedgerPath(string userDirectory, string profile) {
      return Path.Combine(userDirectory, profile + ".protect");
    }

    static void SavePrivateProtectionState(string statePath, PrivateProtectionState state) {
      WriteAtomicProtectBinary(statePath, delegate(BinaryWriter w) {
        w.Write("UFPR2");
        w.Write(2);
        w.Write(CanonicalProtectFileId(state.FileId));
        w.Write(state.CanonicalPath != null ? state.CanonicalPath : "");
        w.Write(state.OriginallyProtected);
        w.Write(state.AppliedByLauncher);
        w.Write(state.CopiedAces.Count);
        for (int i = 0; i < state.CopiedAces.Count; ++i) {
          w.Write(state.CopiedAces[i].Length);
          w.Write(state.CopiedAces[i]);
        }
        w.Write(state.Holders.Count);
        for (int i = 0; i < state.Holders.Count; ++i) {
          w.Write(state.Holders[i]);
        }
      });
    }

    static PrivateProtectionState LoadPrivateProtectionState(string statePath, string expectedFileId) {
      // Never gate behind File.Exists (which silently swallows EACCES/I/O failures as false).
      // Open directly via FileStream so ONLY confirmed FileNotFoundException returns null!
      FileStream stream;
      try {
        FileAttributes attrs = File.GetAttributes(statePath);
        if ((attrs & FileAttributes.ReparsePoint) != 0) {
          throw new IOException("Reparse point in private protection state file: " + statePath);
        }
        stream = new FileStream(statePath, FileMode.Open, FileAccess.Read, FileShare.Read);
      } catch (FileNotFoundException) {
        return null;
      }
      using (stream)
      using (var r = new BinaryReader(stream, Encoding.UTF8)) {
        string magic = r.ReadString();
        int ver = r.ReadInt32();
        if (!((magic == "UFPR2" && ver == 2) || (magic == "UFPR1" && ver == 1))) {
          throw new IOException("Corrupt private protection state file");
        }
        var state = new PrivateProtectionState();
        state.FileId = CanonicalProtectFileId(r.ReadString());
        if (!String.IsNullOrEmpty(expectedFileId) &&
            !String.Equals(state.FileId, CanonicalProtectFileId(expectedFileId), StringComparison.Ordinal)) {
          throw new IOException("File-ID mismatch in private protection state file");
        }
        state.CanonicalPath = r.ReadString();
        state.OriginallyProtected = r.ReadBoolean();
        state.AppliedByLauncher = ver >= 2 ? r.ReadBoolean() : !state.OriginallyProtected;
        int aceCount = r.ReadInt32();
        if (aceCount < 0 || aceCount > 4096) throw new IOException("Invalid ACE count in private protection state");
        for (int i = 0; i < aceCount; ++i) {
          int len = r.ReadInt32();
          if (len < 4 || len > 65536) throw new IOException("Invalid ACE length in private protection state");
          byte[] raw = r.ReadBytes(len);
          if (raw.Length != len) throw new EndOfStreamException("Truncated ACE in private protection state");
          state.CopiedAces.Add(raw);
        }
        int holderCount = r.ReadInt32();
        if (holderCount < 0 || holderCount > 4096) throw new IOException("Invalid holder count in private protection state");
        for (int i = 0; i < holderCount; ++i) {
          state.Holders.Add(r.ReadString());
        }
        return state;
      }
    }

    static void SavePrivateProtectionLedger(string ledgerPath, string profile, string stateDirectory, List<PrivateProtectionEntry> entries) {
      if (String.IsNullOrEmpty(stateDirectory)) {
        throw new IOException("Cannot persist private protection ledger without a state directory");
      }
      WriteAtomicProtectBinary(ledgerPath, delegate(BinaryWriter w) {
        w.Write("UFPL2");
        w.Write(2);
        w.Write(profile);
        w.Write(stateDirectory);
        w.Write(entries.Count);
        for (int i = 0; i < entries.Count; ++i) {
          w.Write(entries[i].Path);
          w.Write(entries[i].FileId);
        }
      });
    }

    static List<PrivateProtectionEntry> LoadPrivateProtectionLedger(string ledgerPath, out string ledgerProfile, out string ledgerStateDir) {
      ledgerProfile = null;
      ledgerStateDir = "";
      FileStream stream;
      try {
        FileAttributes attrs = File.GetAttributes(ledgerPath);
        if ((attrs & FileAttributes.ReparsePoint) != 0) {
          throw new IOException("Reparse point in private protection ledger: " + ledgerPath);
        }
        stream = new FileStream(ledgerPath, FileMode.Open, FileAccess.Read, FileShare.Read);
      } catch (FileNotFoundException) {
        return null;
      } catch (DirectoryNotFoundException) {
        return null;
      }
      using (stream)
      using (var r = new BinaryReader(stream, Encoding.UTF8)) {
        string magic = r.ReadString();
        int ver = r.ReadInt32();
        if (magic == "UFPL2" && ver == 2) {
          ledgerProfile = r.ReadString();
          ledgerStateDir = r.ReadString();
          if (String.IsNullOrEmpty(ledgerStateDir)) {
            throw new IOException("Private protection ledger missing state directory");
          }
        } else {
          throw new IOException("Unsupported or legacy private protection ledger without state directory: " + ledgerPath);
        }
        int count = r.ReadInt32();
        if (count < 0 || count > MaxJournalPathListCount) throw new IOException("Invalid entry count in private protection ledger");
        var list = new List<PrivateProtectionEntry>(count);
        for (int i = 0; i < count; ++i) {
          list.Add(new PrivateProtectionEntry { Path = r.ReadString(), FileId = r.ReadString() });
        }
        return list;
      }
    }

    static SafeFileHandle OpenProtectPinnedHandle(string targetPath, uint access, out int openErr) {
      openErr = 0;
      IntPtr raw = CreateFileW(
        targetPath,
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (raw == INVALID_HANDLE_VALUE || raw == IntPtr.Zero) {
        openErr = Marshal.GetLastWin32Error();
        return null;
      }
      return new SafeFileHandle(raw, true);
    }

    static bool VerifyPinnedHandleFileIdentityForProtect(SafeFileHandle handle, string expectedFileId, out bool isReparse, out bool isDir) {
      isReparse = false;
      isDir = false;
      IntPtr raw = handle.DangerousGetHandle();
      ByHandleFileInformation fi;
      if (!GetFileInformationByHandle(raw, out fi)) return false;
      isReparse = (fi.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
      isDir = (fi.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
      if (isReparse) return false;
      if (String.IsNullOrEmpty(expectedFileId)) return true;
      return HandleMatchesExpectedFileIdentity(raw, fi, expectedFileId);
    }

    static long ReadPinnedHandleChangeTimeForProtect(SafeFileHandle handle, string path) {
      FileBasicInfoStruct bi;
      if (!GetFileInformationByHandleEx(handle.DangerousGetHandle(), FileBasicInfo, out bi, (uint)Marshal.SizeOf(typeof(FileBasicInfoStruct)))) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to read ChangeTime on " + path + ": " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      if ((bi.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        throw new IOException("Reparse point in private protection target: " + path);
      }
      return bi.ChangeTime;
    }

    static bool TryOpenProtectById(string targetPath, string targetFid, out SafeFileHandle pinned, out ByIdOpenStatus status) {
      return TryOpenPinnedObjectByFileIdentity(targetPath, targetFid, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, false, out pinned, out status);
    }

    static void AcquirePrivateRootProtections(string sharedDirectory, string userDirectory, string profile,
        SecurityIdentifier principal, string workspace, string[] effectiveDenied, string[] deniedFileIds, string[] readPaths) {
      if (effectiveDenied == null || deniedFileIds == null) return;
      var targets = new List<PrivateProtectionEntry>();
      var seenFids = new Dictionary<string, bool>(StringComparer.Ordinal);
      for (int i = 0; i < effectiveDenied.Length && i < deniedFileIds.Length; ++i) {
        string target = effectiveDenied[i];
        string fid = deniedFileIds[i];
        if (String.IsNullOrEmpty(target) || String.IsNullOrEmpty(fid)) continue;
        if (!IsTopLevelPrivateBeneathGrantedRoot(target, effectiveDenied, workspace, readPaths)) continue;
        string canonicalFid = CanonicalProtectFileId(fid);
        if (!seenFids.ContainsKey(canonicalFid)) {
          seenFids[canonicalFid] = true;
          targets.Add(new PrivateProtectionEntry { Path = target, FileId = fid });
        }
      }
      if (targets.Count == 0) return;
      var forbidden = BuildForbiddenAppContainerSids(principal);
      var principalOnly = new List<SecurityIdentifier>();
      if (principal != null) principalOnly.Add(principal);
      SavePrivateProtectionLedger(ProtectLedgerPath(userDirectory, profile), profile, sharedDirectory, targets);
      for (int i = 0; i < targets.Count; ++i) {
        string targetPath = targets[i].Path;
        string targetFid = targets[i].FileId;
        string fidHash = CanonicalProtectStateHash(targetFid);
        string statePath = ProtectStatePath(sharedDirectory, targetFid);
        Serialized("Path-Protect-" + fidHash, delegate {
          int openErr;
          using (SafeFileHandle handle = OpenProtectPinnedHandle(targetPath, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, out openErr)) {
            if (handle == null) {
              throw new IOException("Failed to open pinned handle for private protection on " + targetPath + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
            }
            bool isRep, isDir;
            bool okFid = VerifyPinnedHandleFileIdentityForProtect(handle, targetFid, out isRep, out isDir);
            if (isRep) throw new IOException("Reparse point in private protection target: " + targetPath);
            if (!okFid) throw new IOException("File-ID mismatch protecting private target: " + targetPath);
            bool completed = false;
            for (int attempt = 0; attempt < 5; ++attempt) {
              long preChangeTime = ReadPinnedHandleChangeTimeForProtect(handle, targetPath);
              PrivateProtectionState state = LoadPrivateProtectionState(statePath, targetFid);
              bool hadCommittedState = state != null && (state.OriginallyProtected || state.AppliedByLauncher);
              IntPtr owner, group, oldDacl, sacl, sd;
              uint err = GetSecurityInfo(handle.DangerousGetHandle(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                out owner, out group, out oldDacl, out sacl, out sd);
              if (err != 0) {
                throw new IOException("Failed to inspect DACL before private protection on " + targetPath + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
              }
              bool currentlyProtected;
              List<byte[]> beforeAllAces;
              var explicitAces = new List<byte[]>();
              var copiedAces = new List<byte[]>();
              try {
                if (oldDacl == IntPtr.Zero) {
                  throw new IOException("Cannot protect private target with NULL DACL: " + targetPath);
                }
                currentlyProtected = ReadDescriptorProtectedFailClosed(sd, targetPath);
                beforeAllAces = SnapshotAllRawAcesFailClosed(oldDacl, targetPath);
                if (!currentlyProtected) {
                  for (int a = 0; a < beforeAllAces.Count; ++a) {
                    byte[] orig = beforeAllAces[a];
                    bool isInherited = (orig[1] & INHERITED_ACE) != 0;
                    bool isOwnAllow = orig[0] == ACCESS_ALLOWED_ACE_TYPE && RawAceMatchesAnySid(orig, principalOnly);
                    if (isOwnAllow) continue;
                    byte[] copy = new byte[orig.Length];
                    Buffer.BlockCopy(orig, 0, copy, 0, orig.Length);
                    if (!isInherited) {
                      explicitAces.Add(copy);
                    } else {
                      copy[1] = (byte)(copy[1] & unchecked((byte)~INHERITED_ACE));
                      copiedAces.Add(copy);
                    }
                  }
                }
              } finally {
                if (sd != IntPtr.Zero) LocalFree(sd);
              }
              if (currentlyProtected) {
                if (state == null) {
                  state = new PrivateProtectionState {
                    FileId = CanonicalProtectFileId(targetFid),
                    CanonicalPath = CanonicalTargetPath(targetPath),
                    OriginallyProtected = true,
                    AppliedByLauncher = false,
                    CopiedAces = new List<byte[]>(),
                  };
                  state.Holders.Add(profile);
                } else if (!hadCommittedState && state.Holders.Count == 1 && state.Holders[0] == profile) {
                  // Previous attempt wrote only a provisional state before OCC detected an external writer protecting the DACL.
                  state.OriginallyProtected = true;
                  state.AppliedByLauncher = false;
                  state.CopiedAces = new List<byte[]>();
                } else {
                  if (!state.Holders.Contains(profile)) state.Holders.Add(profile);
                }
                SavePrivateProtectionState(statePath, state);
                completed = true;
                break;
              }
              bool createdProvisionalOnly = state == null;
              if (state == null) {
                state = new PrivateProtectionState {
                  FileId = CanonicalProtectFileId(targetFid),
                  CanonicalPath = CanonicalTargetPath(targetPath),
                  OriginallyProtected = false,
                  AppliedByLauncher = false,
                  CopiedAces = copiedAces,
                };
                state.Holders.Add(profile);
              } else {
                if (!state.Holders.Contains(profile)) state.Holders.Add(profile);
                if (!state.OriginallyProtected) {
                  state.CopiedAces = copiedAces;
                }
              }
              // Single-snapshot OCC: persist provisional exact copiedAces before SetSecurityInfo,
              // then verify ChangeTime + live DACL match our single snapshot before writing.
              SavePrivateProtectionState(statePath, state);
              var newAces = new List<byte[]>(explicitAces.Count + copiedAces.Count);
              newAces.AddRange(explicitAces);
              newAces.AddRange(copiedAces);
              IntPtr newAcl = BuildAclFromRawAces(newAces);
              bool occConflict = false;
              try {
                long checkChangeTime = ReadPinnedHandleChangeTimeForProtect(handle, targetPath);
                IntPtr cOwner, cGroup, cDacl, cSacl, cSd;
                uint cErr = GetSecurityInfo(handle.DangerousGetHandle(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                  out cOwner, out cGroup, out cDacl, out cSacl, out cSd);
                if (cErr != 0) {
                  throw new IOException("Failed to re-verify DACL before protecting " + targetPath + ": " + new Win32Exception((int)cErr).Message, new Win32Exception((int)cErr));
                }
                try {
                  bool cProtected = ReadDescriptorProtectedFailClosed(cSd, targetPath);
                  if (checkChangeTime != preChangeTime || cProtected != currentlyProtected ||
                      cDacl == IntPtr.Zero || !RawAceListsEqualExact(beforeAllAces, SnapshotAllRawAcesFailClosed(cDacl, targetPath))) {
                    occConflict = true;
                  }
                } finally {
                  if (cSd != IntPtr.Zero) LocalFree(cSd);
                }
                if (!occConflict) {
                  uint setErr = SetSecurityInfo(handle.DangerousGetHandle(), SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    IntPtr.Zero, IntPtr.Zero, newAcl, IntPtr.Zero);
                  if (setErr != 0) {
                    throw new IOException("Failed to protect DACL on " + targetPath + ": " + new Win32Exception((int)setErr).Message, new Win32Exception((int)setErr));
                  }
                  state.AppliedByLauncher = true;
                  SavePrivateProtectionState(statePath, state);
                }
              } finally {
                Marshal.FreeHGlobal(newAcl);
              }
              if (occConflict) {
                if (createdProvisionalOnly && !state.AppliedByLauncher && state.Holders.Count == 1 && state.Holders[0] == profile) {
                  DeleteProtectFileStrict(statePath);
                }
                continue;
              }
              IntPtr vOwner, vGroup, vDacl, vSacl, vSd;
              uint vErr = GetSecurityInfo(handle.DangerousGetHandle(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                out vOwner, out vGroup, out vDacl, out vSacl, out vSd);
              if (vErr != 0) {
                throw new IOException("Failed to verify protected DACL on " + targetPath + ": " + new Win32Exception((int)vErr).Message, new Win32Exception((int)vErr));
              }
              try {
                if (!ReadDescriptorProtectedFailClosed(vSd, targetPath)) {
                  throw new IOException("Protected DACL flag did not persist on " + targetPath);
                }
                if (DaclAllowsAnyAppContainerSid(vDacl, forbidden, targetPath)) {
                  throw new IOException("Private target retains AppContainer ALLOW ACE after protection on " + targetPath);
                }
              } finally {
                if (vSd != IntPtr.Zero) LocalFree(vSd);
              }
              completed = true;
              break;
            }
            if (!completed) {
              throw new IOException("Concurrent ACL updates prevented protecting private target: " + targetPath);
            }
          }
        });
      }
    }

    static void VerifySingleHandleNoAppContainerAllow(SafeFileHandle handle, string path, string expectedFid, List<SecurityIdentifier> forbidden, out bool isDir) {
      bool isRep;
      bool okFid = VerifyPinnedHandleFileIdentityForProtect(handle, expectedFid, out isRep, out isDir);
      if (isRep) throw new IOException("Reparse point in private target verification: " + path);
      if (!okFid) throw new IOException("File-ID mismatch in private target verification: " + path);
      IntPtr owner, group, dacl, sacl, sd;
      uint err = GetSecurityInfo(handle.DangerousGetHandle(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        out owner, out group, out dacl, out sacl, out sd);
      if (err != 0) {
        throw new IOException("Failed to verify private DACL on " + path + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        if (DaclAllowsAnyAppContainerSid(dacl, forbidden, path)) {
          throw new IOException("Private target retains effective AppContainer ALLOW ACE before launch: " + path);
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static void VerifyPrivateRootsNoAppContainerAllow(SecurityIdentifier principal, string workspace,
        string[] effectiveDenied, string[] deniedFileIds, string[] readPaths) {
      if (effectiveDenied == null) return;
      var forbidden = BuildForbiddenAppContainerSids(principal);
      for (int i = 0; i < effectiveDenied.Length; ++i) {
        string root = effectiveDenied[i];
        string fid = (deniedFileIds != null && i < deniedFileIds.Length && !String.IsNullOrEmpty(deniedFileIds[i])) ? deniedFileIds[i] : null;
        if (String.IsNullOrEmpty(root)) continue;
        bool isDir = false;
        int openErr;
        using (SafeFileHandle handle = OpenProtectPinnedHandle(root, READ_CONTROL | FILE_READ_ATTRIBUTES, out openErr)) {
          if (handle == null) {
            if ((openErr == 2 || openErr == 3) && String.IsNullOrEmpty(fid)) continue;
            throw new IOException("Failed to verify private root DACL on " + root + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          }
          VerifySingleHandleNoAppContainerAllow(handle, root, fid, forbidden, out isDir);
        }
        if (isDir && IsBeneathAnyGrantedRoot(root, workspace, readPaths)) {
          var pending = new Stack<string>();
          pending.Push(root);
          while (pending.Count > 0) {
            foreach (var child in new DirectoryInfo(pending.Pop()).EnumerateFileSystemInfos()) {
              if ((child.Attributes & FileAttributes.ReparsePoint) != 0) {
                throw new IOException("Private reparse point");
              }
              int chErr;
              using (SafeFileHandle ch = OpenProtectPinnedHandle(child.FullName, READ_CONTROL | FILE_READ_ATTRIBUTES, out chErr)) {
                if (ch == null) {
                  throw new IOException("Failed to verify private descendant DACL on " + child.FullName + ": " + new Win32Exception(chErr).Message, new Win32Exception(chErr));
                }
                bool childIsDir;
                VerifySingleHandleNoAppContainerAllow(ch, child.FullName, null, forbidden, out childIsDir);
              }
              if (child is DirectoryInfo) pending.Push(child.FullName);
            }
          }
        }
      }
    }

    static void ReleasePrivateRootProtections(string sharedDirectory, string userDirectory, string profile) {
      if (String.IsNullOrEmpty(userDirectory) || String.IsNullOrEmpty(profile)) return;
      string ledgerPath = ProtectLedgerPath(userDirectory, profile);
      string ledgerProfile;
      string ledgerStateDir;
      List<PrivateProtectionEntry> entries = LoadPrivateProtectionLedger(ledgerPath, out ledgerProfile, out ledgerStateDir);
      if (entries == null) return;
      if (String.IsNullOrEmpty(ledgerStateDir)) {
        throw new IOException("Private protection ledger missing state directory: " + ledgerPath);
      }
      Exception failure = null;
      for (int i = entries.Count - 1; i >= 0; --i) {
        string targetPath = entries[i].Path;
        string targetFid = entries[i].FileId;
        if (String.IsNullOrEmpty(targetFid)) continue;
        string fidHash = CanonicalProtectStateHash(targetFid);
        try {
          Serialized("Path-Protect-" + fidHash, delegate {
            // Inspect and resolve state strictly INSIDE the per-target mutex, opening
            // directly without File.Exists so access/I/O failures NEVER discard the ledger!
            FileAttributes dirAttrs = File.GetAttributes(ledgerStateDir);
            if ((dirAttrs & FileAttributes.Directory) == 0 || (dirAttrs & FileAttributes.ReparsePoint) != 0) {
              throw new IOException("Private protection state directory invalid or reparse: " + ledgerStateDir);
            }
            string statePath = ProtectStatePath(ledgerStateDir, targetFid);
            PrivateProtectionState state = LoadPrivateProtectionState(statePath, targetFid);
            if (state == null) return;
            if (!state.Holders.Remove(profile)) return;
            if (state.Holders.Count > 0) {
              SavePrivateProtectionState(statePath, state);
              return;
            }
            if (!state.OriginallyProtected) {
              int openErr;
              SafeFileHandle handle = OpenProtectPinnedHandle(targetPath, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, out openErr);
              bool needById = false;
              Exception directErr = null;
              if (handle == null) {
                needById = true;
                if (openErr == 5) directErr = new UnauthorizedAccessException("Access denied restoring DACL inheritance on " + targetPath);
                else if (openErr != 2 && openErr != 3) directErr = new IOException("Failed to open handle restoring DACL inheritance on " + targetPath + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
              } else {
                bool isRep, isDir;
                bool okFid = VerifyPinnedHandleFileIdentityForProtect(handle, targetFid, out isRep, out isDir);
                if (isRep || !okFid) {
                  handle.Dispose();
                  handle = null;
                  needById = true;
                }
              }
              if (needById) {
                SafeFileHandle pinned;
                ByIdOpenStatus status;
                if (TryOpenProtectById(targetPath, targetFid, out pinned, out status)) {
                  handle = pinned;
                } else if (status == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
                  DeleteProtectFileStrict(statePath);
                  return;
                } else {
                  if (directErr != null) throw directErr;
                  throw new IOException("Failed to locate private target by File-ID while restoring DACL inheritance on " + targetPath + " (" + status + ")");
                }
              }
              using (handle) {
                IntPtr owner, group, curDacl, sacl, sd;
                uint err = GetSecurityInfo(handle.DangerousGetHandle(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                  out owner, out group, out curDacl, out sacl, out sd);
                if (err != 0) {
                  throw new IOException("Failed to read DACL while restoring inheritance on " + targetPath + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
                }
                bool isProtected;
                var remainingExplicit = new List<byte[]>();
                try {
                  isProtected = ReadDescriptorProtectedFailClosed(sd, targetPath);
                  if (isProtected) {
                    if (curDacl == IntPtr.Zero) {
                      throw new IOException("Protected private target unexpectedly has NULL DACL during restoration on " + targetPath);
                    }
                    bool[] matchedCopied = new bool[state.CopiedAces.Count];
                    List<byte[]> curAces = SnapshotAllRawAcesFailClosed(curDacl, targetPath);
                    for (int a = 0; a < curAces.Count; ++a) {
                      byte[] raw = curAces[a];
                      if ((raw[1] & INHERITED_ACE) != 0) continue;
                      bool wasCopied = false;
                      for (int j = 0; j < state.CopiedAces.Count; ++j) {
                        if (!matchedCopied[j] && AceBytesEqual(raw, state.CopiedAces[j])) {
                          matchedCopied[j] = true;
                          wasCopied = true;
                          break;
                        }
                      }
                      if (!wasCopied) remainingExplicit.Add(raw);
                    }
                  }
                } finally {
                  if (sd != IntPtr.Zero) LocalFree(sd);
                }
                if (isProtected) {
                  IntPtr restoredAcl = BuildAclFromRawAces(remainingExplicit);
                  try {
                    uint setErr = SetSecurityInfo(handle.DangerousGetHandle(), SE_FILE_OBJECT,
                      DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                      IntPtr.Zero, IntPtr.Zero, restoredAcl, IntPtr.Zero);
                    if (setErr != 0) {
                      throw new IOException("Failed to restore unprotected DACL inheritance on " + targetPath + ": " + new Win32Exception((int)setErr).Message, new Win32Exception((int)setErr));
                    }
                  } finally {
                    Marshal.FreeHGlobal(restoredAcl);
                  }
                  IntPtr vOwner, vGroup, vDacl, vSacl, vSd;
                  uint vErr = GetSecurityInfo(handle.DangerousGetHandle(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                    out vOwner, out vGroup, out vDacl, out vSacl, out vSd);
                  if (vErr != 0) {
                    throw new IOException("Failed to verify restored DACL inheritance on " + targetPath + ": " + new Win32Exception((int)vErr).Message, new Win32Exception((int)vErr));
                  }
                  try {
                    if (ReadDescriptorProtectedFailClosed(vSd, targetPath)) {
                      throw new IOException("DACL remained protected after restoration on " + targetPath);
                    }
                  } finally {
                    if (vSd != IntPtr.Zero) LocalFree(vSd);
                  }
                }
              }
            }
            DeleteProtectFileStrict(statePath);
          });
        } catch (Exception e) {
          if (failure == null) failure = e;
        }
      }
      if (failure != null) throw failure;
      DeleteProtectFileStrict(ledgerPath);
    }

    static void SweepOrphanPrivateProtections(string journalDir, string sharedDirectory) {
      if (String.IsNullOrEmpty(journalDir)) return;
      string[] protectFiles;
      try { protectFiles = Directory.GetFiles(journalDir, "*.protect"); }
      catch (DirectoryNotFoundException) { return; }
      for (int i = 0; i < protectFiles.Length; ++i) {
        string file = protectFiles[i];
        string profile = Path.GetFileNameWithoutExtension(file);
        if (String.IsNullOrEmpty(profile)) continue;
        string aclPath = Path.Combine(journalDir, profile + ".acl");
        if (File.Exists(aclPath)) continue;
        ReleasePrivateRootProtections(sharedDirectory, journalDir, profile);
      }
    }

    static bool IsUnderAnyGrantedRoot(string workspace, string[] readPaths, string candidate) {
      if (String.IsNullOrEmpty(candidate)) return false;
      if (IsSameOrDescendant(workspace, candidate)) return true;
      if (readPaths != null) {
        for (int i = 0; i < readPaths.Length; ++i) {
          if (!String.IsNullOrEmpty(readPaths[i]) && IsSameOrDescendant(readPaths[i], candidate)) return true;
        }
      }
      return false;
    }

    static void AddUniquePath(List<string> list, string candidate) {
      if (String.IsNullOrEmpty(candidate)) return;
      string canonicalCandidate = CanonicalTargetPath(candidate);
      for (int i = 0; i < list.Count; ++i) {
        if (String.Equals(CanonicalTargetPath(list[i]), canonicalCandidate, StringComparison.Ordinal)) return;
      }
      list.Add(candidate);
    }

    static void AddDeniedIfUnderWorkspace(List<string> list, string workspace, string candidate) {
      if (String.IsNullOrEmpty(candidate) || !IsSameOrDescendant(workspace, candidate)) return;
      AddUniquePath(list, candidate);
    }

    static bool IsAppContainerOrBroadSid(SecurityIdentifier sid, SecurityIdentifier principal) {
      if (sid == null) return true;
      if (principal != null && sid.Equals(principal)) return true;
      // SECURITY_APP_PACKAGE_AUTHORITY (S-1-15-*) covers ALL APPLICATION PACKAGES
      // (S-1-15-2-1), ALL RESTRICTED APPLICATION PACKAGES (S-1-15-2-2), every
      // AppContainer package SID (S-1-15-2-*), and every capability SID (S-1-15-3-*).
      string value = sid.Value;
      if (String.IsNullOrEmpty(value)) return true;
      if (String.Equals(value, "S-1-15-2-1", StringComparison.OrdinalIgnoreCase) ||
          String.Equals(value, "S-1-15-2-2", StringComparison.OrdinalIgnoreCase) ||
          value.StartsWith("S-1-15-", StringComparison.OrdinalIgnoreCase)) {
        return true;
      }
      if (sid.IsWellKnown(WellKnownSidType.WorldSid) ||
          sid.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) ||
          sid.IsWellKnown(WellKnownSidType.BuiltinUsersSid) ||
          sid.IsWellKnown(WellKnownSidType.AnonymousSid) ||
          sid.IsWellKnown(WellKnownSidType.RestrictedCodeSid) ||
          sid.IsWellKnown(WellKnownSidType.InteractiveSid) ||
          String.Equals(value, "S-1-5-33", StringComparison.OrdinalIgnoreCase)) {
        return true;
      }
      return false;
    }

    // Fail-closed proof that a single filesystem object (pinned via a non-reparse
    // handle) has a non-NULL DACL with ZERO Allow ACEs granting any access to
    // S-1-15-2-1, S-1-15-2-2, any S-1-15-* AppContainer/capability SID, WorldSid,
    // AuthenticatedUserSid, BuiltinUsersSid, AnonymousSid, RestrictedCodeSid,
    // InteractiveSid, WriteRestrictedCodeSid, or principal. Any error, NULL DACL,
    // reparse point, or unsupported/callback ACE returns false (fail closed).
    static bool DaclProvesNoAppContainerAccess(string path, SecurityIdentifier principal) {
      if (String.IsNullOrEmpty(path)) return false;
      IntPtr handle = CreateFileW(
        path,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) return false;
      try {
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) return false;
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
        IntPtr ownerPtr, groupPtr, daclPtr, saclPtr, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
          out ownerPtr, out groupPtr, out daclPtr, out saclPtr, out sd);
        if (err != 0) return false;
        try {
          if (daclPtr == IntPtr.Zero) return false;
          AclSizeInfo aclInfo;
          if (!GetAclInformation(daclPtr, out aclInfo, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
            return false;
          }
          for (uint i = 0; i < aclInfo.AceCount; ++i) {
            IntPtr acePtr;
            if (!GetAce(daclPtr, i, out acePtr)) return false;
            AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
            if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
            if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16) return false;
            IntPtr aceSidPtr = new IntPtr(acePtr.ToInt64() + 8);
            if (!IsValidSid(aceSidPtr)) return false;
            var sid = new SecurityIdentifier(aceSidPtr);
            if (IsAppContainerOrBroadSid(sid, principal)) return false;
          }
          return true;
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      } finally {
        CloseHandle(handle);
      }
    }

    // Prove that an external privateRoot (outside workspace and readPaths) AND
    // every descendant object in its subtree are non-reparse and satisfy
    // DaclProvesNoAppContainerAccess. Fails closed (returns false -> forces DENY
    // ACE + descendant verification) on any error, reparse point, descendant
    // AppContainer/broad Allow ACE, NULL DACL, or oversized tree.
    static bool ExternalPrivateRootProvesNoAppContainerAccess(string path, SecurityIdentifier principal) {
      if (String.IsNullOrEmpty(path)) return false;
      if (!DaclProvesNoAppContainerAccess(path, principal)) return false;
      if (!Directory.Exists(path)) return true;
      try {
        var pending = new Stack<string>();
        pending.Push(path);
        int visited = 0;
        while (pending.Count > 0) {
          foreach (var child in new DirectoryInfo(pending.Pop()).EnumerateFileSystemInfos()) {
            if (++visited > 16384) return false;
            if ((child.Attributes & FileAttributes.ReparsePoint) != 0) return false;
            if (!DaclProvesNoAppContainerAccess(child.FullName, principal)) return false;
            var dir = child as DirectoryInfo;
            if (dir != null) pending.Push(child.FullName);
          }
        }
        return true;
      } catch (UnauthorizedAccessException) {
        return false;
      } catch (IOException) {
        return false;
      }
    }

    // Shared LPAC/restricted private-root filter used identically for BOTH
    // preflight verification and Provision so preflight and provisioning NEVER
    // disagree. For appcontainer-lpac-job, external privateRoots are skipped
    // ONLY when ExternalPrivateRootProvesNoAppContainerAccess proves non-NULL
    // DACLs with zero AppContainer/capability/broad Allow ACEs across the
    // entire subtree; otherwise DENY + descendant verification apply fail-closed.
    static bool ShouldApplyPrivateRootDeny(bool app, string workspace, string[] readPaths, string candidate, SecurityIdentifier principal) {
      if (!app) return true;
      if (IsUnderAnyGrantedRoot(workspace, readPaths, candidate)) return true;
      return !ExternalPrivateRootProvesNoAppContainerAccess(candidate, principal);
    }

    static string[] SelectPrivateRootsForDeny(bool app, string workspace, string[] readPaths, string[] denied, SecurityIdentifier principal) {
      var active = new List<string>();
      for (int i = 0; i < denied.Length; ++i) {
        string candidate = denied[i];
        if (!ShouldApplyPrivateRootDeny(app, workspace, readPaths, candidate, principal)) continue;
        AddUniquePath(active, candidate);
      }
      return active.ToArray();
    }

    static void AddDeniedIfUnderGrantedRoots(List<string> list, string workspace, string[] readPaths, string candidate) {
      if (!IsUnderAnyGrantedRoot(workspace, readPaths, candidate)) return;
      AddUniquePath(list, candidate);
    }

    static void Provision(Resources resources, string legacyDirectory, string profile, SecurityIdentifier principal,
                          bool app, string workspace, bool readOnly, string[] denied, string[] readPaths) {
      string sharedDirectory = SharedGrantsDirectory(workspace, !app && !readOnly);
      string userDirectory = UserGrantsDirectory();
      string journalDirectory = UserJournalDirectory(userDirectory);
      var deniedList = new List<string>();
      for (int i = 0; i < denied.Length; ++i) {
        AddUniquePath(deniedList, denied[i]);
      }
      AddDeniedIfUnderGrantedRoots(deniedList, workspace, readPaths, sharedDirectory);
      AddDeniedIfUnderGrantedRoots(deniedList, workspace, readPaths, userDirectory);
      AddDeniedIfUnderGrantedRoots(deniedList, workspace, readPaths, journalDirectory);
      string[] effectiveDenied = deniedList.ToArray();
      var readList = new List<string>();
      if (readPaths != null) {
        for (int i = 0; i < readPaths.Length; ++i) {
          AddUniquePath(readList, readPaths[i]);
        }
      }
      readPaths = readList.ToArray();
      Serialized("", delegate {
        SweepStaleJournals(journalDirectory, sharedDirectory, false);
        SweepStaleJournals(userDirectory, sharedDirectory, true);
        if (!String.Equals(CanonicalTargetPath(userDirectory), CanonicalTargetPath(sharedDirectory), StringComparison.Ordinal)) {
          SweepOrphanSharedStates(userDirectory);
        }
        if (!String.IsNullOrEmpty(legacyDirectory) &&
            !String.Equals(CanonicalTargetPath(legacyDirectory), CanonicalTargetPath(sharedDirectory), StringComparison.Ordinal) &&
            !String.Equals(CanonicalTargetPath(legacyDirectory), CanonicalTargetPath(userDirectory), StringComparison.Ordinal) &&
            !String.Equals(CanonicalTargetPath(legacyDirectory), CanonicalTargetPath(journalDirectory), StringComparison.Ordinal) &&
            Directory.Exists(legacyDirectory)) {
          SweepStaleJournals(legacyDirectory, sharedDirectory, false);
          SweepOrphanSharedStates(legacyDirectory);
        }
        SweepOrphanSharedStates(sharedDirectory);
        bool setLabel = !app && !readOnly;
        if (effectiveDenied.Length > MaxJournalPathListCount)
          throw new IOException("Sandbox denied path list exceeds maximum recovery journal capacity (" + MaxJournalPathListCount.ToString(CultureInfo.InvariantCulture) + ")");
        if (readPaths.Length > MaxJournalPathListCount)
          throw new IOException("Sandbox extra-read path list exceeds maximum recovery journal capacity (" + MaxJournalPathListCount.ToString(CultureInfo.InvariantCulture) + ")");
        SharedPathState sharedState = AcquirePathState(sharedDirectory, userDirectory, workspace, profile, setLabel, principal != null ? principal.Value : null);
        if (setLabel && String.IsNullOrEmpty(sharedState.FileIdentity)) {
          try { ReleasePathState(sharedDirectory, userDirectory, workspace, profile, false, ""); } catch {}
          throw new IOException("Refusing to lower workspace integrity label without a verified NTFS File-ID on " + workspace);
        }
        if (String.IsNullOrEmpty(sharedState.FileIdentity)) {
          try { ReleasePathState(sharedDirectory, userDirectory, workspace, profile, false, ""); } catch {}
          throw new IOException("Refusing to grant sandbox ACL without a verified File-ID on " + workspace);
        }
        bool owned = false;
        string[] deniedFileIds = new string[effectiveDenied.Length];
        string[] extraReadFileIds = new string[readPaths.Length];
        string record = Path.Combine(journalDirectory, profile + ".acl");
        AclJournalData journalData = null;
        var journalLease = new AclJournalLease();
        try {
          for (int i = 0; i < effectiveDenied.Length; ++i) {
            deniedFileIds[i] = TryCaptureAclTargetFileIdentity(effectiveDenied[i]);
          }
          for (int i = 0; i < readPaths.Length; ++i) {
            extraReadFileIds[i] = TryCaptureAclTargetFileIdentity(readPaths[i]);
          }
          bool restoreLabel = setLabel && sharedState.AppliedLowLabel;
          string originalLabel = restoreLabel ? sharedState.OriginalLabelSddl : "";
          journalData = new AclJournalData {
            Id = profile,
            SidValue = principal.Value,
            App = app,
            Workspace = workspace,
            ReadOnly = readOnly,
            DeniedPaths = effectiveDenied,
            DeniedFileIds = deniedFileIds,
            ExtraReadPaths = readPaths,
            ExtraReadFileIds = extraReadFileIds,
            RestoreLabel = restoreLabel,
            OriginalLabel = originalLabel,
            WorkspaceFileIdentity = sharedState.FileIdentity != null ? sharedState.FileIdentity : "",
            WorkspaceLabelReleased = false,
          };
          WriteAclJournalFile(record, journalData, false);
          var lease = new FileStream(record, FileMode.Open, FileAccess.Read, FileShare.Read);
          journalLease.Stream = lease;
          resources.Own(delegate { Serialized("", delegate {
            UndoAndDeleteJournal(sharedDirectory, userDirectory, record, journalLease.Stream);
            journalLease.Stream = null;
          }); });
          owned = true;
        } catch {
          if (!owned) {
            if (journalLease.Stream != null) {
              try { journalLease.Stream.Dispose(); } catch {}
              journalLease.Stream = null;
            }
            try { if (File.Exists(record)) File.Delete(record); } catch {}
            try {
              if (!String.IsNullOrEmpty(sharedState.FileIdentity)) {
                ReleasePathStateForIdentity(sharedDirectory, userDirectory, workspace, profile, false, "", sharedState.FileIdentity);
              } else {
                ReleasePathState(sharedDirectory, userDirectory, workspace, profile, false, "");
              }
            } catch {}
          }
          throw;
        }
        if (app) {
          IntPtr createdSid;
          Marshal.ThrowExceptionForHR(CreateAppContainerProfile(profile, profile, profile, IntPtr.Zero, 0, out createdSid));
          FreeSid(createdSid);
          AcquirePrivateRootProtections(sharedDirectory, journalDirectory, profile, principal, workspace, effectiveDenied, deniedFileIds, readPaths);
        }
        int extraReadIdx = 0;
        foreach (var path in readPaths) ChangeRule(path, principal, FileSystemRights.ReadAndExecute, AccessControlType.Allow, true, EnsurePersistedAclTargetFileId(path, extraReadFileIds, extraReadIdx++, record, journalLease, journalData), true);
        ChangeRule(workspace, principal, readOnly ? FileSystemRights.ReadAndExecute : FileSystemRights.Modify, AccessControlType.Allow, true, sharedState.FileIdentity);
        for (int i = 0; i < effectiveDenied.Length; ++i) {
          ChangeRule(effectiveDenied[i], principal, FileSystemRights.FullControl, AccessControlType.Deny, true, EnsurePersistedAclTargetFileId(effectiveDenied[i], deniedFileIds, i, record, journalLease, journalData), true);
        }
        if (app) VerifyPrivateRootsNoAppContainerAllow(principal, workspace, effectiveDenied, deniedFileIds, readPaths);
        if (setLabel) SetLowIntegrityLabel(workspace, sharedState.FileIdentity);
      });
    }

    static void FreeSidArray(IntPtr array, uint count) {
      for (int i=0; i<count; ++i) LocalFree(Marshal.ReadIntPtr(array, i * IntPtr.Size));
      LocalFree(array);
    }
    static SecurityIdentifier WorkspaceCapability(string name) {
      IntPtr groups, caps; uint groupCount, capCount;
      Check(DeriveCapabilitySidsFromName(name, out groups, out groupCount, out caps, out capCount));
      try {
        if (capCount != 1) throw new IOException("Expected one workspace capability SID");
        return new SecurityIdentifier(Marshal.ReadIntPtr(caps));
      } finally { FreeSidArray(groups, groupCount); FreeSidArray(caps, capCount); }
    }
    static void Attribute(IntPtr list, int key, IntPtr data, int size) {
      Check(UpdateProcThreadAttribute(list, 0, (IntPtr)key, data, (IntPtr)size, IntPtr.Zero, IntPtr.Zero));
    }
    static bool IsStrictCancelNonce(string value) {
      if (value == null || value.Length != 64) return false;
      for (int i = 0; i < 64; ++i) {
        if (!IsLowerHex(value[i])) return false;
      }
      return true;
    }

    static bool IsStagedCancelSignalPath(string cancelFile, string stateDirectory) {
      if (String.IsNullOrEmpty(cancelFile) || String.IsNullOrEmpty(stateDirectory)) return false;
      string full = Path.GetFullPath(cancelFile);
      string parent = Path.GetDirectoryName(full);
      if (String.IsNullOrEmpty(parent)) return false;
      string expectedCache = Path.GetFullPath(Path.Combine(stateDirectory, ".unitflow-launcher-cache"));
      if (!String.Equals(parent.TrimEnd('\\', '/'), expectedCache.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase)) {
        return false;
      }
      string name = Path.GetFileName(full);
      if (String.IsNullOrEmpty(name) || !name.StartsWith("cancel-", StringComparison.Ordinal) ||
          !name.EndsWith(".sig", StringComparison.Ordinal)) {
        return false;
      }
      string uuidPart = name.Substring("cancel-".Length, name.Length - "cancel-".Length - ".sig".Length);
      return IsStrictUuid(uuidPart);
    }

    static bool ConstantTimeEquals(byte[] a, byte[] b) {
      if (a == null || b == null || a.Length != b.Length) return false;
      int diff = 0;
      for (int i = 0; i < a.Length; ++i) {
        diff |= a[i] ^ b[i];
      }
      return diff == 0;
    }

    static bool IsVerifiedCancelSignalPresent(string cancelFile, string expectedNonce, string stateDirectory) {
      if (!IsStrictCancelNonce(expectedNonce) || !IsStagedCancelSignalPath(cancelFile, stateDirectory)) {
        return false;
      }
      string full = Path.GetFullPath(cancelFile);
      IntPtr handle = CreateFileW(
        full,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        return false;
      }
      try {
        VerifyNoReparseAncestors(full);
        byte[] raw = ReadPinnedHandleBytes(handle, 64, 64);
        byte[] expectedBytes = Encoding.ASCII.GetBytes(expectedNonce);
        return ConstantTimeEquals(raw, expectedBytes);
      } catch (IOException) {
        return false;
      } catch (UnauthorizedAccessException) {
        return false;
      } finally {
        CloseHandle(handle);
      }
    }

    public static int Run(string tier, string workspace, bool readOnly, string[] denied, string program, string command, string cwd, string stateDirectory, string[] readPaths) {
      // Read and immediately strip any host graceful-cancel environment variables
      // so the sandboxed child process never observes the cancel file or nonce.
      string rawCancelFile = Environment.GetEnvironmentVariable("UNITFLOW_WIN_CANCEL_FILE");
      string rawCancelNonce = Environment.GetEnvironmentVariable("UNITFLOW_WIN_CANCEL_NONCE");
      if (rawCancelFile != null) Environment.SetEnvironmentVariable("UNITFLOW_WIN_CANCEL_FILE", null);
      if (rawCancelNonce != null) Environment.SetEnvironmentVariable("UNITFLOW_WIN_CANCEL_NONCE", null);
      string cancelFile = null;
      string cancelNonce = null;
      if (!String.IsNullOrEmpty(rawCancelFile) && !String.IsNullOrEmpty(rawCancelNonce) &&
          IsStrictCancelNonce(rawCancelNonce) && IsStagedCancelSignalPath(rawCancelFile, stateDirectory)) {
        cancelFile = Path.GetFullPath(rawCancelFile);
        cancelNonce = rawCancelNonce;
      }
      bool app = tier == "appcontainer-lpac-job";
      if (!app && tier != "restricted-token-acl-job") throw new ArgumentException("Unknown Windows tier");
      if (command == null || command.Length > WINDOWS_MAX_COMMAND_LINE)
        throw new IOException("Windows command exceeds 32,766-character CreateProcessW limit (32,767 including terminating NUL)");
      if (cancelFile != null && IsVerifiedCancelSignalPresent(cancelFile, cancelNonce, stateDirectory)) {
        return 0;
      }
      using (var r = new Resources()) {
        string profile = "UnitFlow." + Guid.NewGuid().ToString("N");
        IntPtr sid, token = IntPtr.Zero;
        SecurityIdentifier principal;
        if (app) {
          Marshal.ThrowExceptionForHR(DeriveAppContainerSidFromAppContainerName(profile, out sid));

          r.Own(delegate { FreeSid(sid); });
          principal = new SecurityIdentifier(sid);
        } else {
          principal = TryDeriveRestrictedTokenSid(profile);
          if (principal == null) throw new IOException("Failed to derive restricted-token sandbox SID");
          sid = r.Sid(principal);
          IntPtr original;
          Check(OpenProcessToken(GetCurrentProcess(), 0x008b, out original)); r.Own(delegate { CloseHandle(original); });
          // Restrict every access check, including reads. RESTRICTED_CODE lets
          // system DLLs with the OS restricted-code read ACE load normally.
          var restricted = new [] { new SidAttributes { sid = sid }, new SidAttributes {
            sid = r.Sid(new SecurityIdentifier(WellKnownSidType.RestrictedCodeSid, null)) } };
          Check(CreateRestrictedToken(original, 1, 0, IntPtr.Zero, 0, IntPtr.Zero, restricted.Length, restricted, out token));
          r.Own(delegate { CloseHandle(token); });
          var integrity = new SecurityIdentifier("S-1-16-4096");
          var label = new TokenMandatoryLabel { label = new SidAttributes { sid = r.Sid(integrity), attributes = 0x20 } };
          Check(SetTokenInformation(token, 25, ref label, Marshal.SizeOf(typeof(TokenMandatoryLabel))));
        }
        // Select the EXACT privateRoots set once via ShouldApplyPrivateRootDeny
        // and use that identical set for BOTH preflight descendant verification
        // and Provision so preflight and provisioning never disagree.
        // Refuse private trees with protected descendant DACLs or reparse
        // points: they cannot inherit the private-root deny reliably.
        string[] activeDenied = SelectPrivateRootsForDeny(app, workspace, readPaths, denied, principal);
        foreach (string path in activeDenied) {
          if ((Directory.Exists(path) || File.Exists(path)) &&
              (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) {
            throw new IOException("Private reparse point");
          }
          if (!Directory.Exists(path)) continue;
          var pending = new Stack<string>(); pending.Push(path);
          while (pending.Count > 0) {
            foreach (var child in new DirectoryInfo(pending.Pop()).EnumerateFileSystemInfos()) {
              if ((child.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException("Private reparse point");
              var dir = child as DirectoryInfo;
              if ((dir != null ? (FileSystemSecurity)dir.GetAccessControl() : ((FileInfo)child).GetAccessControl()).AreAccessRulesProtected)
                throw new IOException("Private object has protected DACL");
              if (dir != null) pending.Push(child.FullName);
            }
          }
        }
        Provision(r, Path.Combine(stateDirectory, ".unitflow-windows-grants"), profile, principal, app, workspace, readOnly, activeDenied, readPaths);

        var start = new ExtendedStartup(); start.startup.size = Marshal.SizeOf(typeof(ExtendedStartup));
        start.startup.flags = 0x100;
        IntPtr listBytes = IntPtr.Zero;
        int count = app ? 4 : 2;
        InitializeProcThreadAttributeList(IntPtr.Zero, count, 0, ref listBytes);
        start.attributes = r.Buffer(listBytes.ToInt32());
        Check(InitializeProcThreadAttributeList(start.attributes, count, 0, ref listBytes));
        r.Own(delegate { DeleteProcThreadAttributeList(start.attributes); });
        if (app) {
          var capEntries = new List<SecurityIdentifier>();
          // Allow read-only OS registry lookups (e.g. PowerShell/CLR runtime config) and
          // ETW provider registration (e.g. pwsh PSEtwLogProvider) inside LPAC while
          // keeping ALL_APPLICATION_PACKAGES opt-out (LPAC) and per-invocation workspace
          // ACL ownership strictly bound to the unique Package SID `principal` (in Capabilities.sid).
          capEntries.Add(WorkspaceCapability("registryRead"));
          capEntries.Add(WorkspaceCapability("lpacInstrumentation"));
          int stride = Marshal.SizeOf(typeof(SidAttributes));
          IntPtr cap = r.Buffer(checked(stride * capEntries.Count));
          for (int k = 0; k < capEntries.Count; ++k) {
            var entry = new SidAttributes { sid = r.Sid(capEntries[k]), attributes = 4u }; // SE_GROUP_ENABLED
            Marshal.StructureToPtr(entry, IntPtr.Add(cap, checked(k * stride)), false);
          }
          var caps = new Capabilities { sid = sid, capabilities = cap, count = (uint)capEntries.Count };
          int size = Marshal.SizeOf(typeof(Capabilities));
          IntPtr p = r.Buffer(size); Marshal.StructureToPtr(caps, p, false);
          Attribute(start.attributes, 0x20009, p, size);
          IntPtr lpac = r.Buffer(4); Marshal.WriteInt32(lpac, 1);
          Attribute(start.attributes, 0x2000f, lpac, 4);
        }
        IntPtr stdio = r.Buffer(3 * IntPtr.Size);
        for (int i = 0; i < 3; i++) {
          IntPtr duplicate;
          Check(DuplicateHandle(GetCurrentProcess(), GetStdHandle(-10-i), GetCurrentProcess(), out duplicate, 0, true, 2));
          r.Own(delegate { CloseHandle(duplicate); });
          Marshal.WriteIntPtr(stdio, i * IntPtr.Size, duplicate);
        }
        start.startup.stdin = Marshal.ReadIntPtr(stdio);
        start.startup.stdout = Marshal.ReadIntPtr(stdio, IntPtr.Size);
        start.startup.stderr = Marshal.ReadIntPtr(stdio, 2 * IntPtr.Size);
        Attribute(start.attributes, 0x20002, stdio, 3 * IntPtr.Size);
        IntPtr job = CreateJobObject(IntPtr.Zero, null); Check(job != IntPtr.Zero);
        r.Own(delegate { CloseHandle(job); });
        var limits = new Limits(); limits.basic.flags = 0x2000;
        Check(SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(Limits))));
        IntPtr jobs = r.Buffer(IntPtr.Size); Marshal.WriteIntPtr(jobs, job);
        // Atomic job membership at CreateProcess, with no unassigned child window.
        Attribute(start.attributes, 0x2000d, jobs, IntPtr.Size);
        if (cancelFile != null && IsVerifiedCancelSignalPresent(cancelFile, cancelNonce, stateDirectory)) {
          return 0;
        }
        ProcessInfo pi;
        var cmd = new StringBuilder(command);
        const uint flags = 0x08080000; // CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT
        Check(app ? CreateProcessW(program, cmd, IntPtr.Zero, IntPtr.Zero, true, flags, IntPtr.Zero, cwd, ref start, out pi) :
          CreateProcessAsUserW(token, program, cmd, IntPtr.Zero, IntPtr.Zero, true, flags, IntPtr.Zero, cwd, ref start, out pi));
        r.Own(delegate { CloseHandle(pi.process); }); CloseHandle(pi.thread);
        bool cancelled = false;
        if (cancelFile != null) {
          while (true) {
            uint waitStatus = WaitForSingleObject(pi.process, 50u);
            if (waitStatus == 0u) break;
            if (waitStatus != 258u) Check(false);
            if (IsVerifiedCancelSignalPresent(cancelFile, cancelNonce, stateDirectory)) {
              cancelled = true;
              if (!TerminateJobObject(job, 0u)) {
                int termErr = Marshal.GetLastWin32Error();
                uint checkStatus = WaitForSingleObject(pi.process, 0u);
                if (checkStatus != 0u) {
                  throw new IOException("Failed to terminate sandboxed job on cancel: " + new Win32Exception(termErr).Message, new Win32Exception(termErr));
                }
              }
              uint cancelWait = WaitForSingleObject(pi.process, 5000u);
              if (cancelWait == 258u) {
                throw new IOException("Timed out waiting for sandboxed process termination after cancel");
              }
              if (cancelWait != 0u) {
                Check(false);
              }
              break;
            }
          }
        } else {
          Check(WaitForSingleObject(pi.process, UInt32.MaxValue) == 0u);
        }
        if (cancelled) return 0;
        uint result; Check(GetExitCodeProcess(pi.process, out result)); return unchecked((int)result);
      }
    }

    sealed class BinaryPayload {
      public string Tier;
      public string Workspace;
      public bool ReadOnly;
      public string[] Denied;
      public string Program;
      public string Command;
      public string Cwd;
      public string StateDirectory;
      public string[] ReadPaths;
    }

    static readonly byte[] BinaryPayloadMagic = Encoding.ASCII.GetBytes("UFWL1BIN");
    static bool IsLowerHex(char c) {
      return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    }
    static bool IsStrictUuid(string value) {
      if (value == null || value.Length != 36) return false;
      for (int i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
          if (value[i] != '-') return false;
        } else if (!IsLowerHex(value[i])) {
          return false;
        }
      }
      return true;
    }
    static bool IsStagedPayloadPath(string payloadFile, string extension) {
      if (String.IsNullOrEmpty(payloadFile)) return false;
      string full = Path.GetFullPath(payloadFile);
      string parent = Path.GetDirectoryName(full);
      if (String.IsNullOrEmpty(parent)) return false;
      string parentName = Path.GetFileName(parent);
      if (!String.Equals(parentName, ".unitflow-launcher-cache", StringComparison.OrdinalIgnoreCase)) return false;
      string name = Path.GetFileName(full);
      if (String.IsNullOrEmpty(name) || !name.StartsWith("payload-", StringComparison.Ordinal) ||
          !name.EndsWith(extension, StringComparison.Ordinal)) return false;
      string uuidPart = name.Substring("payload-".Length, name.Length - "payload-".Length - extension.Length);
      return IsStrictUuid(uuidPart);
    }
    static bool IsStagedBinaryPayloadPath(string payloadFile) {
      return IsStagedPayloadPath(payloadFile, ".bin");
    }
    static bool IsStagedPowerShellPayloadPath(string payloadFile) {
      return IsStagedPayloadPath(payloadFile, ".json");
    }
    static void VerifyNoReparseAncestors(string fullPath) {
      string current = Path.GetDirectoryName(fullPath);
      while (!String.IsNullOrEmpty(current)) {
        FileAttributes attrs = File.GetAttributes(current);
        if ((attrs & FileAttributes.ReparsePoint) != 0)
          throw new IOException("Reparse point in launcher payload ancestor directory: " + current);
        string next = Path.GetDirectoryName(current);
        if (String.IsNullOrEmpty(next) || String.Equals(next, current, StringComparison.OrdinalIgnoreCase)) break;
        current = next;
      }
    }
    static bool IsValidBinaryPayloadHeader(byte[] raw) {
      if (raw == null || raw.Length < BinaryPayloadMagic.Length + 4) return false;
      for (int i = 0; i < BinaryPayloadMagic.Length; ++i) {
        if (raw[i] != BinaryPayloadMagic[i]) return false;
      }
      int version = BitConverter.ToInt32(raw, BinaryPayloadMagic.Length);
      return version == 1;
    }
    static string ReadUtf8(BinaryReader r, Encoding encoding) {
      int len = r.ReadInt32();
      if (len < 0 || len > 1048576) throw new IOException("Invalid launcher payload length");
      byte[] bytes = r.ReadBytes(len);
      if (bytes.Length != len) throw new EndOfStreamException("Truncated launcher payload");
      return encoding.GetString(bytes);
    }
    static string[] ReadUtf8Array(BinaryReader r, Encoding encoding) {
      int count = r.ReadInt32();
      if (count < 0 || count > MaxInputPathListCount) throw new IOException("Invalid launcher payload array");
      string[] items = new string[count];
      for (int i = 0; i < count; ++i) items[i] = ReadUtf8(r, encoding);
      return items;
    }
    static BinaryPayload ParseBinaryPayload(byte[] raw) {
      if (!IsValidBinaryPayloadHeader(raw)) throw new IOException("Invalid launcher binary payload magic");
      var strictUtf8 = new UTF8Encoding(false, true);
      using (var ms = new MemoryStream(raw, BinaryPayloadMagic.Length, raw.Length - BinaryPayloadMagic.Length, false))
      using (var reader = new BinaryReader(ms, strictUtf8)) {
        int version = reader.ReadInt32();
        if (version != 1) throw new IOException("Unsupported launcher payload version");
        string tier = ReadUtf8(reader, strictUtf8);
        if (tier != "appcontainer-lpac-job" && tier != "restricted-token-acl-job")
          throw new IOException("Invalid launcher payload tier");
        string workspace = ReadUtf8(reader, strictUtf8);
        if (String.IsNullOrEmpty(workspace)) throw new IOException("Invalid launcher payload workspace");
        byte readOnlyByte = reader.ReadByte();
        if (readOnlyByte != 0 && readOnlyByte != 1)
          throw new IOException("Invalid launcher payload readOnly flag");
        bool readOnly = readOnlyByte != 0;
        string[] denied = ReadUtf8Array(reader, strictUtf8);
        string program = ReadUtf8(reader, strictUtf8);
        if (String.IsNullOrEmpty(program)) throw new IOException("Invalid launcher payload program");
        string command = ReadUtf8(reader, strictUtf8);
        if (String.IsNullOrEmpty(command)) throw new IOException("Invalid launcher payload command");
        string cwd = ReadUtf8(reader, strictUtf8);
        if (String.IsNullOrEmpty(cwd)) throw new IOException("Invalid launcher payload cwd");
        string stateDirectory = ReadUtf8(reader, strictUtf8);
        if (String.IsNullOrEmpty(stateDirectory)) throw new IOException("Invalid launcher payload stateDirectory");
        string[] readPaths = ReadUtf8Array(reader, strictUtf8);
        if (ms.Position != ms.Length)
          throw new IOException("Trailing bytes in launcher binary payload");
        return new BinaryPayload {
          Tier = tier,
          Workspace = workspace,
          ReadOnly = readOnly,
          Denied = denied,
          Program = program,
          Command = command,
          Cwd = cwd,
          StateDirectory = stateDirectory,
          ReadPaths = readPaths,
        };
      }
    }
    static byte[] ReadPinnedHandleBytes(IntPtr handle, long minSize, long maxSize) {
      ByHandleFileInformation info;
      if (!GetFileInformationByHandle(handle, out info)) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to inspect launcher payload file: " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      if ((info.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 || info.NumberOfLinks != 1u)
        throw new IOException("Invalid staged launcher payload file link or attributes");
      long fileSize = (((long)info.FileSizeHigh) << 32) | (long)info.FileSizeLow;
      if (fileSize < minSize || fileSize > maxSize)
        throw new IOException("Invalid launcher payload file size");
      byte[] raw = new byte[(int)fileSize];
      byte[] chunk = new byte[Math.Min(65536, raw.Length)];
      int offset = 0;
      while (offset < raw.Length) {
        uint want = (uint)Math.Min(chunk.Length, raw.Length - offset);
        uint got;
        if (!ReadFile(handle, chunk, want, out got, IntPtr.Zero)) {
          int e = Marshal.GetLastWin32Error();
          throw new IOException("Failed to read staged launcher payload file: " + new Win32Exception(e).Message, new Win32Exception(e));
        }
        if (got == 0) break;
        Buffer.BlockCopy(chunk, 0, raw, offset, (int)got);
        offset += (int)got;
      }
      if (offset != raw.Length) throw new EndOfStreamException("Truncated launcher payload file");
      return raw;
    }
    static BinaryPayload ReadValidateAndConsumeStagedBinaryPayload(string payloadFile) {
      if (!IsStagedBinaryPayloadPath(payloadFile))
        throw new IOException("Launcher payload file is not a valid staged payload path");
      string full = Path.GetFullPath(payloadFile);
      VerifyNoReparseAncestors(full);
      IntPtr handle = CreateFileW(
        full,
        GENERIC_READ | DELETE,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        throw new IOException("Failed to open staged launcher payload file: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
      }
      try {
        byte[] raw = ReadPinnedHandleBytes(handle, BinaryPayloadMagic.Length + 4, 16 * 1024 * 1024);
        // Run FULL structural binary validation BEFORE marking the pinned
        // handle for deletion; a truncated/header-only file is NEVER deleted.
        BinaryPayload parsed = ParseBinaryPayload(raw);
        VerifyNoReparseAncestors(full);
        var disp = new FileDispositionInfoStruct { DeleteFile = true };
        if (!SetFileInformationByHandle(handle, FileDispositionInfo, ref disp, (uint)Marshal.SizeOf(typeof(FileDispositionInfoStruct)))) {
          int delErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to mark staged payload file for deletion: " + new Win32Exception(delErr).Message, new Win32Exception(delErr));
        }
        return parsed;
      } finally {
        CloseHandle(handle);
      }
    }
    static BinaryPayload ReadValidateAndConsumeStagedPsPayload(string payloadFile) {
      if (!IsStagedPowerShellPayloadPath(payloadFile))
        throw new IOException("PowerShell launcher payload file is not a valid staged payload path");
      string full = Path.GetFullPath(payloadFile);
      VerifyNoReparseAncestors(full);
      IntPtr handle = CreateFileW(
        full,
        GENERIC_READ | DELETE,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle == INVALID_HANDLE_VALUE) {
        int openErr = Marshal.GetLastWin32Error();
        throw new IOException("Failed to open staged PowerShell launcher payload file: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
      }
      try {
        byte[] raw = ReadPinnedHandleBytes(handle, 2, 32 * 1024 * 1024);
        var strictUtf8 = new UTF8Encoding(false, true);
        string text = strictUtf8.GetString(raw);
        StagedPsEnvelope env = new SimpleJsonParser(text).ReadStagedPsEnvelope();
        if (!String.Equals(env.Magic, "UFWL1PS", StringComparison.Ordinal) || String.IsNullOrEmpty(env.BinaryBase64))
          throw new IOException("Invalid staged PowerShell payload envelope");
        byte[] binRaw = Convert.FromBase64String(env.BinaryBase64);
        // Validate FULL decoded binary payload BEFORE marking the pinned
        // handle for deletion!
        BinaryPayload parsed = ParseBinaryPayload(binRaw);
        if (env.Program != null && !String.Equals(env.Program, parsed.Program, StringComparison.Ordinal))
          throw new IOException("Staged PowerShell payload program mismatch");
        if (env.CommandLine != null && !String.Equals(env.CommandLine, parsed.Command, StringComparison.Ordinal))
          throw new IOException("Staged PowerShell payload command mismatch");
        if (env.Cwd != null && !String.Equals(env.Cwd, parsed.Cwd, StringComparison.Ordinal))
          throw new IOException("Staged PowerShell payload cwd mismatch");
        VerifyNoReparseAncestors(full);
        var disp = new FileDispositionInfoStruct { DeleteFile = true };
        if (!SetFileInformationByHandle(handle, FileDispositionInfo, ref disp, (uint)Marshal.SizeOf(typeof(FileDispositionInfoStruct)))) {
          int delErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to mark staged payload file for deletion: " + new Win32Exception(delErr).Message, new Win32Exception(delErr));
        }
        return parsed;
      } finally {
        CloseHandle(handle);
      }
    }
    static int RunParsed(BinaryPayload payload) {
      return Run(payload.Tier, payload.Workspace, payload.ReadOnly, payload.Denied,
        payload.Program, payload.Command, payload.Cwd, payload.StateDirectory, payload.ReadPaths);
    }
    static int RunBinary(byte[] raw) {
      return RunParsed(ParseBinaryPayload(raw));
    }
    public static int Run(string base64Payload) {
      return RunBinary(Convert.FromBase64String(base64Payload));
    }
    public static int RunStagedPs(string payloadFile) {
      return RunParsed(ReadValidateAndConsumeStagedPsPayload(payloadFile));
    }
    public static int Main(string[] args) {
      try {
        BinaryPayload payload;
        if (args.Length == 2 && args[0] == "--payload-file") {
          payload = ReadValidateAndConsumeStagedBinaryPayload(args[1]);
        } else if (args.Length == 1) {
          payload = ParseBinaryPayload(Convert.FromBase64String(args[0]));
        } else {
          throw new ArgumentException("Expected --payload-file <path> or single base64 launcher payload");
        }
        return RunParsed(payload);
      } catch (Exception e) {
        Console.Error.WriteLine("unitflow sandbox: " + e.Message);
        return 125;
      }
    }
  }
}
