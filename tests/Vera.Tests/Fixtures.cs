using Vera.Core;

namespace Vera.Tests;

/// <summary>Builds small synthetic Linux scans. ACLs are written the way getfacl prints them.</summary>
public sealed class LinuxScan
{
    public readonly ScanData D = new();

    public LinuxScan()
    {
        D.Host = new HostInfo { Id = "lx-test", Name = "test", Platform = Platform.Linux };
        D.Scan = new ScanInfo { Id = "s1", HostId = "lx-test", Roots = new() { "/" }, Elevated = true, Finished = DateTimeOffset.UtcNow };
        User("root", 0, 0); Group("root", 0);
        Dir("/", "0755", 0, 0);
    }

    public LinuxScan User(string name, int uid, int gid, params int[] groups)
    {
        D.Principals.Add(new Principal { Id = $"uid:{uid}", Name = name, Kind = PrincipalKind.User, Uid = uid, Gid = gid, Home = $"/home/{name}", Shell = "/bin/bash" });
        foreach (var g in groups) D.Memberships.Add(new Membership { GroupId = $"gid:{g}", MemberId = $"uid:{uid}" });
        D.Reindex();
        return this;
    }

    public LinuxScan Group(string name, int gid)
    {
        D.Principals.Add(new Principal { Id = $"gid:{gid}", Name = name, Kind = PrincipalKind.Group, Gid = gid });
        D.Reindex();
        return this;
    }

    public LinuxScan Dir(string path, string mode, int uid, int gid, string? acl = null, string? defaults = null, ObjAttr attrs = ObjAttr.None) =>
        Add(path, ObjectType.Directory, mode, uid, gid, acl, defaults, attrs);

    public LinuxScan File(string path, string mode, int uid, int gid, string? acl = null, ObjAttr attrs = ObjAttr.None, ExecFormat exec = ExecFormat.None, string? caps = null, string? pkg = null) =>
        Add(path, ObjectType.File, mode, uid, gid, acl, null, attrs, exec, caps, pkg);

    private LinuxScan Add(string path, ObjectType type, string mode, int uid, int gid, string? acl, string? defaults, ObjAttr attrs, ExecFormat exec = ExecFormat.None, string? caps = null, string? pkg = null)
    {
        var m = Convert.ToInt32(mode, 8);
        var set = new PermissionSet { Platform = Platform.Linux, OwnerId = $"uid:{uid}", GroupId = $"gid:{gid}", Mode = m };
        set.Entries = acl is null ? Vera.Collect.Linux.Parsers.FromMode(m, set.OwnerId, set.GroupId) : Parse(acl, false, set.OwnerId, set.GroupId);
        if (defaults is not null) set.DefaultEntries = Parse(defaults, true, set.OwnerId, set.GroupId);
        set.Hash = set.ComputeHash();
        D.Sets.TryAdd(set.Hash, set);
        var name = PathUtil.Name(path);
        if (name.StartsWith('.') && path != "/") attrs |= ObjAttr.Hidden;
        D.Objects.Add(new FsObject { Path = path, ParentPath = PathUtil.Parent(path), Type = type, SetHash = set.Hash, Attributes = attrs, Exec = exec, Capabilities = caps, Package = pkg, Size = 1000, Mtime = 1_700_000_000, Ctime = 1_700_000_000 });
        D.Reindex();
        return this;
    }

    public static List<PermissionEntry> Parse(string acl, bool isDefault, string owner, string group)
    {
        var list = new List<PermissionEntry>();
        var i = 0;
        foreach (var part in acl.Split(',', StringSplitOptions.TrimEntries))
        {
            var f = part.Split(':');
            var bits = (uint)((f[2][0] == 'r' ? 4 : 0) | (f[2][1] == 'w' ? 2 : 0) | (f[2][2] == 'x' ? 1 : 0));
            var (kind, pid) = (f[0], f[1]) switch
            {
                ("user", "") => (EntryKind.UserObj, owner),
                ("user", var u) => (EntryKind.User, $"uid:{u}"),
                ("group", "") => (EntryKind.GroupObj, group),
                ("group", var g) => (EntryKind.Group, $"gid:{g}"),
                ("mask", _) => (EntryKind.Mask, "mask"),
                _ => (EntryKind.Other, "linux:other")
            };
            list.Add(new PermissionEntry { Ordinal = i++, Kind = kind, PrincipalId = pid, Bits = bits, IsDefault = isDefault });
        }
        return list;
    }
}
