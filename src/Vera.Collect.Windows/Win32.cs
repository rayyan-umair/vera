using System.Runtime.InteropServices;

namespace Vera.Collect.Windows;

internal static class Win32
{
    public const int SE_FILE_OBJECT = 1;
    public const uint OWNER_SECURITY_INFORMATION = 1, GROUP_SECURITY_INFORMATION = 2, DACL_SECURITY_INFORMATION = 4, SACL_SECURITY_INFORMATION = 8;
    public const int ERROR_SUCCESS = 0, ERROR_ACCESS_DENIED = 5, ERROR_PRIVILEGE_NOT_HELD = 1314, ERROR_NO_MORE_FILES = 18, ERROR_HANDLE_EOF = 38;
    public const uint FILE_ATTRIBUTE_READONLY = 0x1, FILE_ATTRIBUTE_HIDDEN = 0x2, FILE_ATTRIBUTE_SYSTEM = 0x4, FILE_ATTRIBUTE_DIRECTORY = 0x10,
        FILE_ATTRIBUTE_REPARSE_POINT = 0x400, FILE_ATTRIBUTE_ENCRYPTED = 0x4000;

    // FILETIME and LUID are pairs of DWORDs (4-byte aligned). Declared as long they would get 8-byte alignment and
    // padding Windows does not have, shifting every later field: Pack = 4 keeps the native layout (tests check the offsets).
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 4)]
    public struct WIN32_FIND_DATA
    {
        public uint dwFileAttributes;
        public long ftCreationTime, ftLastAccessTime, ftLastWriteTime;
        public uint nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string cFileName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string cAlternateFileName;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WIN32_FIND_STREAM_DATA
    {
        public long StreamSize;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)] public string cStreamName;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern nint FindFirstFileExW(string name, int infoLevel, out WIN32_FIND_DATA data, int searchOp, nint filter, int flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool FindNextFileW(nint h, out WIN32_FIND_DATA data);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool FindClose(nint h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern nint FindFirstStreamW(string name, int level, out WIN32_FIND_STREAM_DATA data, int flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool FindNextStreamW(nint h, out WIN32_FIND_STREAM_DATA data);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetFileAttributesW(string name);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern int GetNamedSecurityInfoW(string name, int objectType, uint info, out nint owner, out nint group, out nint dacl, out nint sacl, out nint sd);
    [DllImport("advapi32.dll", SetLastError = true)] public static extern int GetSecurityDescriptorLength(nint sd);

    // backup semantics: with SeBackupPrivilege enabled, CreateFile grants READ_CONTROL and FILE_LIST_DIRECTORY whatever the DACL says
    public const uint READ_CONTROL = 0x20000, ACCESS_SYSTEM_SECURITY = 0x01000000, FILE_LIST_DIRECTORY = 0x1, FILE_READ_ATTRIBUTES = 0x80;
    public const uint FILE_SHARE_ALL = 0x7, OPEN_EXISTING = 3, FILE_FLAG_BACKUP_SEMANTICS = 0x02000000, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
    public const int FileFullDirectoryInfo = 14, FileFullDirectoryRestartInfo = 15;
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string name, uint access, uint share, nint security, uint disposition, uint flags, nint template);
    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern int GetSecurityInfo(Microsoft.Win32.SafeHandles.SafeFileHandle handle, int objectType, uint info, out nint owner, out nint group, out nint dacl, out nint sacl, out nint sd);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetFileInformationByHandleEx(Microsoft.Win32.SafeHandles.SafeFileHandle handle, int infoClass, byte[] buffer, int size);

    /// <summary>
    /// FILE_FULL_DIR_INFO records, read at their documented offsets (no struct layout to get wrong):
    /// NextEntryOffset 0, CreationTime 8, LastWriteTime 24, EndOfFile 40, FileAttributes 56, FileNameLength 60 (bytes), FileName 68.
    /// </summary>
    public static IEnumerable<(string Name, uint Attrs, long Size, long FtWrite, long FtCreate)> ParseFullDirInfo(byte[] buf, int length)
    {
        var at = 0;
        while (at + 68 <= length)
        {
            var next = BitConverter.ToInt32(buf, at);
            var nameLen = BitConverter.ToInt32(buf, at + 60);
            if (nameLen < 0 || at + 68 + nameLen > length) yield break;
            yield return (System.Text.Encoding.Unicode.GetString(buf, at + 68, nameLen), BitConverter.ToUInt32(buf, at + 56), BitConverter.ToInt64(buf, at + 40),
                          BitConverter.ToInt64(buf, at + 24), BitConverter.ToInt64(buf, at + 8));
            if (next <= 0) yield break;
            at += next;
        }
    }
    [DllImport("kernel32.dll")] public static extern nint LocalFree(nint p);

    [DllImport("advapi32.dll", SetLastError = true)] public static extern bool OpenProcessToken(nint process, uint access, out nint token);
    [DllImport("kernel32.dll")] public static extern nint GetCurrentProcess();
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern bool LookupPrivilegeValueW(string? system, string name, out long luid);
    [StructLayout(LayoutKind.Sequential, Pack = 4)] public struct TOKEN_PRIVILEGES { public uint Count; public long Luid; public uint Attributes; }
    [DllImport("advapi32.dll", SetLastError = true)] public static extern bool AdjustTokenPrivileges(nint token, bool disableAll, ref TOKEN_PRIVILEGES newState, int len, nint prev, nint retLen);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(nint h);

    // shares
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetShareEnum(string? server, int level, out nint buf, int prefMax, out int read, out int total, ref int resume);
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SHARE_INFO_502
    {
        public string netname; public uint type; public string remark; public uint permissions, max_uses, current_uses;
        public string path; public string passwd; public uint reserved; public nint security_descriptor;
    }
    [DllImport("netapi32.dll")] public static extern int NetApiBufferFree(nint buf);

    // users and groups
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetUserEnum(string? server, int level, int filter, out nint buf, int prefMax, out int read, out int total, ref int resume);
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct USER_INFO_3
    {
        public string name, password; public uint password_age, priv; public string home_dir, comment; public uint flags; public string script_path;
        public uint auth_flags; public string full_name, usr_comment, parms, workstations; public uint last_logon, last_logoff, acct_expires, max_storage,
        units_per_week; public nint logon_hours; public uint bad_pw_count, num_logons; public string logon_server; public uint country_code, code_page,
        user_id, primary_group_id; public string profile, home_dir_drive; public uint password_expired;
    }
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetLocalGroupEnum(string? server, int level, out nint buf, int prefMax, out int read, out int total, ref nint resume);
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] public struct LOCALGROUP_INFO_0 { public string name; }
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetLocalGroupGetMembers(string? server, string group, int level, out nint buf, int prefMax, out int read, out int total, ref nint resume);
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] public struct LOCALGROUP_MEMBERS_INFO_2 { public nint sid; public int sidusage; public string domainandname; }
    public const uint UF_ACCOUNTDISABLE = 0x2, UF_LOCKOUT = 0x10;

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool LookupAccountSidW(string? system, byte[] sid, [Out] char[] name, ref int cchName, [Out] char[] domain, ref int cchDomain, out int use);
    public const int ERROR_NONE_MAPPED = 1332, ERROR_FILE_NOT_FOUND = 2;
    /// <summary>Content is not on this disk (OneDrive, archive tiers): reading it would download it.</summary>
    public const uint FILE_ATTRIBUTE_OFFLINE = 0x1000, FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x40000, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x400000;

    // audit policy
    [StructLayout(LayoutKind.Sequential)] public struct AUDIT_POLICY_INFORMATION { public Guid SubCategory; public uint AuditingInformation; public Guid Category; }
    // AuditQuerySystemPolicy returns BOOLEAN (one byte), not BOOL
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    public static extern bool AuditQuerySystemPolicy([In] Guid[] subCategories, uint count, out nint policy);
    [DllImport("advapi32.dll")] public static extern void AuditFree(nint p);
    public static readonly Guid FileSystemSubcategory = new("0CCE921D-69AE-11D9-BED3-505054503030");
}
