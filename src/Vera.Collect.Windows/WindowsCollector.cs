using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;
using Vera.Core;

namespace Vera.Collect.Windows;

/// <summary>Turns a Windows security descriptor into VERA's platform-neutral permission set. Pure; tested on any OS from SDDL.</summary>
public static class Descriptor
{
    public static PermissionSet FromSddl(string sddl, bool saclRead = true)
    {
        var p = From(Sddl.Parse(sddl), saclRead);
        return p;
    }

    public static PermissionSet FromBinary(ReadOnlySpan<byte> sd, bool saclRead = true) => From(Sddl.FromBinary(sd), saclRead);

    public static PermissionSet From(Sddl.SecurityDescriptor sd, bool saclRead)
    {
        var s = new PermissionSet
        {
            Platform = Platform.Windows, OwnerId = sd.Owner, GroupId = sd.Group, Protected = sd.Protected,
            NullDacl = sd.Dacl is null, SaclRead = saclRead
        };
        var ord = 0;
        var phase = 0;
        foreach (var a in sd.Dacl ?? new())
        {
            if (a.Type is not (0 or 1)) continue;
            var kind = a.Type == 1 ? EntryKind.Deny : EntryKind.Allow;
            var inherited = (a.Flags & AceFlags.Inherited) != 0;
            var p = inherited ? 2 : kind == EntryKind.Deny ? 0 : 1;
            if (p < phase) s.Canonical = false;
            phase = Math.Max(phase, p);
            s.Entries.Add(new PermissionEntry { Ordinal = ord++, PrincipalId = a.Sid, Kind = kind, Bits = a.Mask, Flags = (uint)(a.Flags & 0x1F), IsInherited = inherited });
        }
        foreach (var a in sd.Sacl ?? new())
        {
            if (a.Type != 2) continue;
            if ((a.Flags & 0x40) != 0) s.AuditEntries.Add(new PermissionEntry { Ordinal = ord++, PrincipalId = a.Sid, Kind = EntryKind.AuditSuccess, Bits = a.Mask, Flags = (uint)(a.Flags & 0x1F), IsInherited = (a.Flags & AceFlags.Inherited) != 0 });
            if ((a.Flags & 0x80) != 0) s.AuditEntries.Add(new PermissionEntry { Ordinal = ord++, PrincipalId = a.Sid, Kind = EntryKind.AuditFailure, Bits = a.Mask, Flags = (uint)(a.Flags & 0x1F) });
        }
        s.HasSacl = s.AuditEntries.Count > 0;
        s.Raw = Sddl.ToSddl(sd);
        s.Hash = s.ComputeHash();
        return s;
    }
}

public sealed class WindowsCollectOptions
{
    public List<string> Roots { get; set; } = new();
    public List<string> Exclude { get; set; } = new();
    public int? Depth { get; set; }
    public bool BackupMode { get; set; } = true;
    public bool CollectTimeline { get; set; } = true;
    public int TimelineDays { get; set; } = 30;
    public string? Label { get; set; }
    public Action<string>? Progress { get; set; }
}

/// <summary>
/// Read-only Windows collector. Opens nothing for write; uses GetNamedSecurityInfo for descriptors, FindFirstStreamW for
/// alternate data streams, NetShareEnum (level 502) for share ACLs, NetUserEnum / NetLocalGroupGetMembers for principals.
/// In backup mode it enables SeBackupPrivilege and SeSecurityPrivilege so locked folders and SACLs can be read.
/// </summary>
public sealed class WindowsCollector
{
    public const string Version = "0.4.1";
    private readonly WindowsCollectOptions _o;
    private readonly ScanData _d = new();
    private readonly Dictionary<string, PermissionSet> _sets = new();
    private readonly HashSet<string> _sids = new();
    private readonly HashSet<string> _seen = new(StringComparer.OrdinalIgnoreCase);
    private Func<string, bool> _excluded = _ => false;
    private bool _sacl;
    private bool _backup;
    private bool _elevated;

    public WindowsCollector(WindowsCollectOptions o) => _o = o;

    public ScanData Collect()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("The Windows collector runs on Windows.");
        var started = DateTimeOffset.UtcNow;
        _elevated = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        if (_o.BackupMode && _elevated) { _backup = EnablePrivilege("SeBackupPrivilege"); _sacl = EnablePrivilege("SeSecurityPrivilege"); }
        CollectHost();
        CollectPrincipals();
        CollectShares();
        var roots = PathUtil.NormaliseRoots(_o.Roots, Platform.Windows);
        _excluded = PathUtil.Excluder(_o.Exclude, Platform.Windows);
        foreach (var root in roots) { AddAncestors(root); Walk(root); }
        ResolveSids();
        _d.Sets = _sets;
        _d.Scan = new ScanInfo
        {
            Id = $"win-{_d.Host.Name}-{started:yyyyMMddHHmmss}", HostId = _d.Host.Id, Roots = roots, Started = started, Finished = DateTimeOffset.UtcNow,
            CollectorVersion = Version, RanAs = WindowsIdentity.GetCurrent().Name, Elevated = _elevated, DepthLimit = _o.Depth, Exclusions = _o.Exclude, Label = _o.Label
        };
        if (_o.CollectTimeline)
            try { _d.Events.AddRange(Timeline.WindowsEventReader.Read(_d.Host.Id, TimeSpan.FromDays(_o.TimelineDays))); }
            catch (Exception ex) { _d.Errors.Add(new ScanError { Path = "(Security log)", Operation = "read events", Message = ex.Message }); }
        _d.Scan.Hash = Canonical.SnapshotHash(_d);
        _d.Reindex();
        return _d;
    }

    private void CollectHost()
    {
        var guid = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography", "MachineGuid", null) as string ?? Environment.MachineName;
        var a = new AuditState { Installed = true, ConfigReadable = true };
        try
        {
            if (Win32.AuditQuerySystemPolicy(new[] { Win32.FileSystemSubcategory }, 1, out var p))
            {
                var info = Marshal.PtrToStructure<Win32.AUDIT_POLICY_INFORMATION>(p);
                a.Enabled = (info.AuditingInformation & 1) != 0;
                Win32.AuditFree(p);
            }
            else _d.Errors.Add(new ScanError { Path = "(audit policy)", Operation = "AuditQuerySystemPolicy", Code = Marshal.GetLastWin32Error(), Message = "Needs Administrators" });
        }
        catch (Exception ex) { _d.Errors.Add(new ScanError { Path = "(audit policy)", Operation = "query", Message = ex.Message }); }
        // unreadable is not "off": rule R14 then says it cannot evaluate instead of raising or verifying a finding
        a.ConfigReadable = !_d.Errors.Any(e => e.Path == "(audit policy)");
        var max = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\EventLog\Security", "MaxSize", null);
        a.LogCapacityBytes = max is int i ? (uint)i : 20 * 1024 * 1024;
        _d.Host = new HostInfo
        {
            Id = "win-" + Hashing.Sha256Hex(guid)[..12], Name = Environment.MachineName, Platform = Platform.Windows,
            OsVersion = RuntimeInformation.OSDescription, Domain = Environment.UserDomainName, Audit = a,
            RootPath = (Environment.GetEnvironmentVariable("Path", EnvironmentVariableTarget.Machine) ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries).Select(x => Environment.ExpandEnvironmentVariables(x).TrimEnd('\\')).ToList()
        };
    }

    private void CollectPrincipals()
    {
        int resume = 0;
        // a list that could not be read is recorded: accounts and groups missing from it must not look removed
        void ListError(string what, string op, int code) => _d.Errors.Add(new ScanError { Path = what, Operation = op, Code = code, Message = code == 5 ? "Access denied" : $"error {code}" });
        var urc = Win32.NetUserEnum(null, 3, 2, out var buf, -1, out var read, out _, ref resume);
        if (urc != 0) ListError("(accounts)", "NetUserEnum", urc);
        else
        {
            var size = Marshal.SizeOf<Win32.USER_INFO_3>();
            for (var i = 0; i < read; i++)
            {
                var u = Marshal.PtrToStructure<Win32.USER_INFO_3>(buf + i * size);
                string sid;
                if (SidOf(Environment.MachineName, u.name) is not { } usid) { ListError("(accounts)", $"look up {u.name}", Win32.ERROR_NONE_MAPPED); continue; }
                sid = usid;
                _d.Principals.Add(new Principal
                {
                    Id = sid, Name = $"{Environment.MachineName}\\{u.name}", Kind = PrincipalKind.User,
                    Enabled = (u.flags & Win32.UF_ACCOUNTDISABLE) == 0, Locked = (u.flags & Win32.UF_LOCKOUT) != 0,
                    LastLogon = u.last_logon == 0 ? null : u.last_logon
                });
            }
            Win32.NetApiBufferFree(buf);
        }
        nint gres = 0;
        var grc = Win32.NetLocalGroupEnum(null, 0, out var gbuf, -1, out var gread, out _, ref gres);
        if (grc != 0) ListError("(groups)", "NetLocalGroupEnum", grc);
        else
        {
            var gsize = Marshal.SizeOf<Win32.LOCALGROUP_INFO_0>();
            for (var i = 0; i < gread; i++)
            {
                var g = Marshal.PtrToStructure<Win32.LOCALGROUP_INFO_0>(gbuf + i * gsize);
                string gsid;
                if ((SidOf(null, g.name) ?? SidOf(Environment.MachineName, g.name)) is not { } gs) { ListError("(groups)", $"look up {g.name}", Win32.ERROR_NONE_MAPPED); continue; }
                gsid = gs;
                _d.Principals.Add(new Principal { Id = gsid, Name = WellKnown.Name(gsid) ?? $"{Environment.MachineName}\\{g.name}", Kind = PrincipalKind.Group });
                nint mres = 0;
                var mrc = Win32.NetLocalGroupGetMembers(null, g.name, 2, out var mbuf, -1, out var mread, out _, ref mres);
                if (mrc != 0) ListError("(groups)", $"members of {g.name}", mrc);
                else
                {
                    var msize = Marshal.SizeOf<Win32.LOCALGROUP_MEMBERS_INFO_2>();
                    for (var j = 0; j < mread; j++)
                    {
                        var m = Marshal.PtrToStructure<Win32.LOCALGROUP_MEMBERS_INFO_2>(mbuf + j * msize);
                        var msid = new SecurityIdentifier(m.sid).Value;
                        _d.Memberships.Add(new Membership { GroupId = gsid, MemberId = msid });
                        _sids.Add(msid);
                    }
                    Win32.NetApiBufferFree(mbuf);
                }
            }
            Win32.NetApiBufferFree(gbuf);
        }
        // well-known nesting that Windows applies to every interactive or network logon
        _d.Memberships.Add(new Membership { GroupId = WellKnown.Users, MemberId = WellKnown.AuthenticatedUsers });
        _d.Memberships.Add(new Membership { GroupId = WellKnown.Users, MemberId = WellKnown.Interactive });
    }

    /// <summary>The SID of a local name; on a domain controller accounts belong to the domain, not to the machine name.</summary>
    private static string? SidOf(string? domain, string name)
    {
        foreach (var a in domain is null ? new[] { new NTAccount(name) } : new[] { new NTAccount(domain, name), new NTAccount(name) })
            try { return ((SecurityIdentifier)a.Translate(typeof(SecurityIdentifier))).Value; }
            catch (Exception ex) when (ex is IdentityNotMappedException or SystemException) { }
        return null;
    }

    private void CollectShares()
    {
        int resume = 0;
        var rc = Win32.NetShareEnum(null, 502, out var buf, -1, out var read, out _, ref resume);
        if (rc != 0) { _d.Errors.Add(new ScanError { Path = "(shares)", Operation = "NetShareEnum 502", Code = rc, Message = rc == 5 ? "Needs Administrators" : $"error {rc}" }); return; }
        var size = Marshal.SizeOf<Win32.SHARE_INFO_502>();
        for (var i = 0; i < read; i++)
        {
            var s = Marshal.PtrToStructure<Win32.SHARE_INFO_502>(buf + i * size);
            if ((s.type & 0xFF) != 0) continue;   // disk shares only
            string? hash = null;
            if (s.security_descriptor != 0)
            {
                var len = Win32.GetSecurityDescriptorLength(s.security_descriptor);
                var bytes = new byte[len];
                Marshal.Copy(s.security_descriptor, bytes, 0, len);
                var set = Descriptor.FromBinary(bytes, true);
                _sets.TryAdd(set.Hash, set);
                foreach (var e in set.Entries) _sids.Add(e.PrincipalId);
                hash = set.Hash;
            }
            else
            {
                // A share without a descriptor grants Everyone Full Control.
                var set = Descriptor.FromSddl("D:(A;;FA;;;WD)");
                _sets.TryAdd(set.Hash, set);
                hash = set.Hash;
            }
            _d.Shares.Add(new ShareInfo { Protocol = ShareProtocol.Smb, Name = s.netname, LocalPath = s.path.TrimEnd('\\'), SetHash = hash });
        }
        Win32.NetApiBufferFree(buf);
    }

    private static string Long(string p) => p.StartsWith(@"\\?\") ? p : p.StartsWith(@"\\") ? @"\\?\UNC\" + p[2..] : @"\\?\" + p;

    private void AddAncestors(string root)
    {
        var chain = new List<string>();
        var p = PathUtil.Parent(root);
        while (p is not null) { chain.Add(p); p = PathUtil.Parent(p); }
        chain.Reverse();
        foreach (var a in chain) AddObject(a, Win32.GetFileAttributesW(Long(a)), 0, 0, -1, ancestor: true);
    }

    private void Walk(string root)
    {
        var r = root;
        var rootAttrs = Win32.GetFileAttributesW(Long(r));
        if (rootAttrs == uint.MaxValue && Marshal.GetLastWin32Error() is var re and (2 or 3 or 53 or 67)) { Error(r, "scan root", re); return; }
        AddObject(r, rootAttrs, 0, 0, 0, false);
        var stack = new Stack<(string, int)>();
        stack.Push((r, 0));
        long count = 0;
        while (stack.Count > 0)
        {
            var (dir, depth) = stack.Pop();
            if (_o.Depth is { } lim && depth >= lim) continue;
            void Visit(string name, uint attrs, long size, long ftWrite, long ftCreate)
            {
                if (name is "." or ".." or null or "") return;
                var path = PathUtil.Combine(dir, name);
                if (string.Equals(path, dir, StringComparison.OrdinalIgnoreCase)) return;   // never walk a folder into itself
                if (_excluded(path) || _seen.Contains(path)) return;
                AddObject(path, attrs, size, ftWrite, depth + 1, false, ftCreate);
                if (++count % 20000 == 0) _o.Progress?.Invoke($"{count:N0} objects… {path}");
                var isDir = (attrs & Win32.FILE_ATTRIBUTE_DIRECTORY) != 0;
                var isReparse = (attrs & Win32.FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                if (isDir && !isReparse) stack.Push((path, depth + 1));
            }
            var h = Win32.FindFirstFileExW(Long(PathUtil.Combine(dir, "*")), 1, out var fd, 0, 0, 2);
            if (h == -1)
            {
                var err = Marshal.GetLastWin32Error();
                if (err == Win32.ERROR_FILE_NOT_FOUND) continue;   // an empty drive root has not even "." and ".."
                // a folder that shuts Administrators out: list it with backup semantics, as backup software does
                if (err == Win32.ERROR_ACCESS_DENIED && _backup && ListWithBackup(dir, Visit)) continue;
                Error(dir, "FindFirstFileEx", err);
                continue;
            }
            try
            {
                do Visit(fd.cFileName, fd.dwFileAttributes, ((long)fd.nFileSizeHigh << 32) | fd.nFileSizeLow, fd.ftLastWriteTime, fd.ftCreationTime);
                while (Win32.FindNextFileW(h, out fd));
                // anything but "no more files" means the listing stopped early: what is missing from it was not seen, not removed
                var end = Marshal.GetLastWin32Error();
                if (end != Win32.ERROR_NO_MORE_FILES) Error(dir, "FindNextFile (listing incomplete)", end);
            }
            finally { Win32.FindClose(h); }
        }
    }

    /// <summary>Lists a folder through a handle opened with FILE_FLAG_BACKUP_SEMANTICS (needs SeBackupPrivilege). False if that fails too.</summary>
    private bool ListWithBackup(string dir, Action<string, uint, long, long, long> visit)
    {
        using var h = Win32.CreateFileW(Long(dir), Win32.FILE_LIST_DIRECTORY | Win32.FILE_READ_ATTRIBUTES, Win32.FILE_SHARE_ALL, 0, Win32.OPEN_EXISTING,
                                        Win32.FILE_FLAG_BACKUP_SEMANTICS | Win32.FILE_FLAG_OPEN_REPARSE_POINT, 0);
        if (h.IsInvalid) return false;
        var buf = new byte[64 * 1024];
        var cls = Win32.FileFullDirectoryRestartInfo;
        var entries = new List<(string, uint, long, long, long)>();
        while (Win32.GetFileInformationByHandleEx(h, cls, buf, buf.Length))
        {
            entries.AddRange(Win32.ParseFullDirInfo(buf, buf.Length));
            cls = Win32.FileFullDirectoryInfo;
        }
        var err = Marshal.GetLastWin32Error();
        if (err != Win32.ERROR_NO_MORE_FILES && entries.Count == 0) return false;
        foreach (var (n, a, size, w, c) in entries) visit(n, a, size, w, c);
        if (err != Win32.ERROR_NO_MORE_FILES) Error(dir, "backup listing incomplete", err);
        return true;
    }

    private void AddObject(string path, uint attrs, long size, long ftWrite, int depth, bool ancestor, long ftCreate = 0)
    {
        if (!_seen.Add(path)) return;   // overlapping roots and shared parent folders are recorded once
        var info = Win32.OWNER_SECURITY_INFORMATION | Win32.GROUP_SECURITY_INFORMATION | Win32.DACL_SECURITY_INFORMATION | (_sacl ? Win32.SACL_SECURITY_INFORMATION : 0);
        var rc = Win32.GetNamedSecurityInfoW(Long(path), Win32.SE_FILE_OBJECT, info, out _, out _, out _, out _, out var psd);
        var saclRead = _sacl;
        if (rc == Win32.ERROR_PRIVILEGE_NOT_HELD && _sacl)
        {
            saclRead = false;
            rc = Win32.GetNamedSecurityInfoW(Long(path), Win32.SE_FILE_OBJECT, info & ~Win32.SACL_SECURITY_INFORMATION, out _, out _, out _, out _, out psd);
        }
        if (rc == Win32.ERROR_ACCESS_DENIED && _backup)
        {
            // the DACL shuts Administrators out: read the descriptor through a backup-semantics handle instead
            using var h = Win32.CreateFileW(Long(path), Win32.READ_CONTROL | (saclRead ? Win32.ACCESS_SYSTEM_SECURITY : 0), Win32.FILE_SHARE_ALL, 0,
                                            Win32.OPEN_EXISTING, Win32.FILE_FLAG_BACKUP_SEMANTICS | Win32.FILE_FLAG_OPEN_REPARSE_POINT, 0);
            rc = h.IsInvalid ? Marshal.GetLastWin32Error() : Win32.GetSecurityInfo(h, Win32.SE_FILE_OBJECT, saclRead ? info : info & ~Win32.SACL_SECURITY_INFORMATION, out _, out _, out _, out _, out psd);
        }
        if (rc != 0) { Error(path, "GetNamedSecurityInfo", rc); return; }
        PermissionSet set;
        try
        {
            var len = Win32.GetSecurityDescriptorLength(psd);
            var bytes = new byte[len];
            Marshal.Copy(psd, bytes, 0, len);
            set = Descriptor.FromBinary(bytes, saclRead);
        }
        finally { Win32.LocalFree(psd); }
        if (_sets.TryAdd(set.Hash, set))
        {
            if (set.OwnerId is not null) _sids.Add(set.OwnerId);
            foreach (var e in set.Entries) _sids.Add(e.PrincipalId);
        }
        var isDir = attrs != uint.MaxValue && (attrs & Win32.FILE_ATTRIBUTE_DIRECTORY) != 0;
        var a = ObjAttr.None;
        if (attrs != uint.MaxValue)
        {
            if ((attrs & Win32.FILE_ATTRIBUTE_HIDDEN) != 0) a |= ObjAttr.Hidden;
            if ((attrs & Win32.FILE_ATTRIBUTE_SYSTEM) != 0) a |= ObjAttr.System;
            if ((attrs & Win32.FILE_ATTRIBUTE_REPARSE_POINT) != 0) a |= ObjAttr.ReparsePoint;
            if ((attrs & Win32.FILE_ATTRIBUTE_ENCRYPTED) != 0) a |= ObjAttr.Encrypted;
        }
        if (ancestor) a |= ObjAttr.Ancestor;
        var exec = ExecFormat.None;
        var remote = attrs != uint.MaxValue && (attrs & (Win32.FILE_ATTRIBUTE_OFFLINE | Win32.FILE_ATTRIBUTE_RECALL_ON_OPEN | Win32.FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)) != 0;
        if (!isDir && !ancestor && !remote && (path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) || (a & ObjAttr.Hidden) != 0))
            exec = Magic(path);
        _d.Objects.Add(new FsObject
        {
            Path = path, ParentPath = PathUtil.Parent(path), Type = isDir ? ObjectType.Directory : (a & ObjAttr.ReparsePoint) != 0 ? ObjectType.Symlink : ObjectType.File,
            Size = size, Mtime = ftWrite == 0 ? 0 : DateTimeOffset.FromFileTime(ftWrite).ToUnixTimeSeconds(),
            Ctime = ftWrite == 0 ? 0 : DateTimeOffset.FromFileTime(ftWrite).ToUnixTimeSeconds(),
            Btime = ftCreate == 0 ? null : DateTimeOffset.FromFileTime(ftCreate).ToUnixTimeSeconds(),
            Attributes = a, Exec = exec, SetHash = set.Hash, Depth = depth
        });
        if (!ancestor && !remote) Streams(path);   // folders can carry hidden streams too
    }

    private void Streams(string path)
    {
        var h = Win32.FindFirstStreamW(Long(path), 0, out var sd, 0);
        if (h == -1) return;
        try
        {
            do
            {
                var name = sd.cStreamName;        // ":name:$DATA"
                if (name == "::$DATA") continue;
                var n = name.Trim(':').Replace(":$DATA", "");
                _d.Streams.Add(new StreamInfo { Path = path, Name = n, Size = sd.StreamSize, Exec = Magic(path + ":" + n) });
            } while (Win32.FindNextStreamW(h, out sd));
        }
        finally { Win32.FindClose(h); }
    }

    private static ExecFormat Magic(string path)
    {
        try
        {
            using var fs = new FileStream(Long(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.None);
            var b = new byte[2];
            return fs.Read(b, 0, 2) == 2 && b[0] == 'M' && b[1] == 'Z' ? ExecFormat.Pe : ExecFormat.None;
        }
        catch { return ExecFormat.None; }
    }

    private void ResolveSids()
    {
        var known = _d.Principals.Select(p => p.Id).ToHashSet();
        foreach (var sid in _sids.Where(s => !known.Contains(s)))
        {
            var (name, use, err) = LookupSid(sid);
            _d.Principals.Add(Resolve(sid, name, use, err));
            if (err is not (0 or Win32.ERROR_NONE_MAPPED)) Error("(names)", $"LookupAccountSid {sid}", err);
        }
    }

    /// <summary>
    /// What a SID found in an ACL is. Windows says whether it is a person or a group; a domain group must not be reported as
    /// an individual. Only "none mapped" means the account was deleted: a domain controller that does not answer is not that.
    /// </summary>
    public static Principal Resolve(string sid, string? name, int use, int err)
    {
        var known = WellKnown.Name(sid);
        if (err == Win32.ERROR_NONE_MAPPED && known is null) return new Principal { Id = sid, Name = sid, Kind = PrincipalKind.User, Resolved = false };
        if (err != 0) return new Principal { Id = sid, Name = known ?? sid, Kind = PrincipalKind.WellKnown };
        var kind = use switch
        {
            1 when WellKnown.IsAccountDomainSid(sid) => PrincipalKind.User,
            2 or 4 when WellKnown.IsAccountDomainSid(sid) => PrincipalKind.Group,   // global/universal group, alias
            _ => PrincipalKind.WellKnown
        };
        return new Principal { Id = sid, Name = known ?? name ?? sid, Kind = kind, Resolved = use != 6 };   // 6 = deleted account
    }

    private static (string? name, int use, int err) LookupSid(string sid)
    {
        byte[] bytes;
        try { bytes = Sddl.WriteSid(sid); } catch (Exception) { return (null, 0, 1337 /* invalid SID */); }
        var n = new char[260]; var dom = new char[260];
        int cn = n.Length, cd = dom.Length;
        if (!Win32.LookupAccountSidW(null, bytes, n, ref cn, dom, ref cd, out var use)) return (null, 0, Marshal.GetLastWin32Error());
        var name = new string(n, 0, cn);
        return (cd > 0 ? new string(dom, 0, cd) + "\\" + name : name, use, 0);
    }

    private void Error(string path, string op, int code) =>
        _d.Errors.Add(new ScanError { Path = path, Operation = op, Code = code, Message = code switch { 5 => "Access denied", 2 => "Not found", 3 => "Path not found", 1314 => "Privilege not held", _ => $"Win32 error {code}" } });

    private static bool EnablePrivilege(string name)
    {
        if (!Win32.OpenProcessToken(Win32.GetCurrentProcess(), 0x20 | 0x8, out var tok)) return false;
        try
        {
            if (!Win32.LookupPrivilegeValueW(null, name, out var luid)) return false;
            var tp = new Win32.TOKEN_PRIVILEGES { Count = 1, Luid = luid, Attributes = 2 };
            return Win32.AdjustTokenPrivileges(tok, false, ref tp, 0, 0, 0) && Marshal.GetLastWin32Error() == 0;
        }
        finally { Win32.CloseHandle(tok); }
    }
}

/// <summary>Windows Authz oracle for tests on a Windows machine: what does Windows itself say this SID can do?</summary>
public static class AuthzOracle
{
    [DllImport("authz.dll", SetLastError = true)] private static extern bool AuthzInitializeResourceManager(int flags, nint a, nint b, nint c, string? name, out nint rm);
    [DllImport("authz.dll", SetLastError = true)] private static extern bool AuthzInitializeContextFromSid(int flags, byte[] sid, nint rm, nint expiration, long id, nint dynamicGroups, out nint ctx);
    [StructLayout(LayoutKind.Sequential)] private struct AUTHZ_ACCESS_REQUEST { public uint DesiredAccess; public nint PrincipalSelfSid; public nint ObjectTypeList; public int ObjectTypeListLength; public nint OptionalArguments; }
    [StructLayout(LayoutKind.Sequential)] private struct AUTHZ_ACCESS_REPLY { public int ResultListLength; public nint GrantedAccessMask; public nint SaclEvaluationResults; public nint Error; }
    [DllImport("authz.dll", SetLastError = true)] private static extern bool AuthzAccessCheck(int flags, nint ctx, ref AUTHZ_ACCESS_REQUEST req, nint auditEvent, byte[] sd, nint[]? extra, int extraCount, ref AUTHZ_ACCESS_REPLY reply, nint result);
    [DllImport("authz.dll")] private static extern bool AuthzFreeContext(nint ctx);
    [DllImport("authz.dll")] private static extern bool AuthzFreeResourceManager(nint rm);

    /// <summary>The access mask Windows grants <paramref name="sid"/> under <paramref name="sddl"/> (MAXIMUM_ALLOWED).</summary>
    /// <remarks>skipGroups = AUTHZ_SKIP_TOKEN_GROUPS: the context holds only <paramref name="sid"/>, no Everyone or group SIDs.</remarks>
    public static uint MaximumAllowed(string sddl, string sid, bool skipGroups = true)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var sdBytes = Sddl.ToBinary(Sddl.Parse(sddl));
        var sidBytes = Sddl.WriteSid(sid);
        if (!AuthzInitializeResourceManager(1, 0, 0, 0, null, out var rm)) throw new InvalidOperationException("AuthzInitializeResourceManager");
        try
        {
            if (!AuthzInitializeContextFromSid(skipGroups ? 2 : 0, sidBytes, rm, 0, 0, 0, out var ctx)) throw new InvalidOperationException("AuthzInitializeContextFromSid");
            try
            {
                var req = new AUTHZ_ACCESS_REQUEST { DesiredAccess = 0x02000000 };
                var mask = Marshal.AllocHGlobal(4); var err = Marshal.AllocHGlobal(4);
                try
                {
                    var reply = new AUTHZ_ACCESS_REPLY { ResultListLength = 1, GrantedAccessMask = mask, Error = err };
                    if (!AuthzAccessCheck(0, ctx, ref req, 0, sdBytes, null, 0, ref reply, 0)) throw new InvalidOperationException("AuthzAccessCheck");
                    return unchecked((uint)Marshal.ReadInt32(mask));
                }
                finally { Marshal.FreeHGlobal(mask); Marshal.FreeHGlobal(err); }
            }
            finally { AuthzFreeContext(ctx); }
        }
        finally { AuthzFreeResourceManager(rm); }
    }
}
