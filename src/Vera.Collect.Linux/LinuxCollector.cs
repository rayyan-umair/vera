using System.Diagnostics;
using System.Text;
using Vera.Core;

namespace Vera.Collect.Linux;

public sealed class LinuxCollectOptions
{
    public List<string> Roots { get; set; } = new() { "/" };
    /// <summary>Extra roots that live on other file systems but matter (default /dev/shm).</summary>
    public List<string> Include { get; set; } = new() { "/dev/shm" };
    public List<string> Exclude { get; set; } = new();
    public int? Depth { get; set; }
    /// <summary>
    /// Stay on local disks: a mount point is entered when it holds a local disk file system (a separate /home or /srv,
    /// btrfs subvolumes, /boot/efi) or a temp folder on tmpfs; network shares, snaps, container overlays and pseudo
    /// file systems are recorded but not entered. False enters every mount.
    /// </summary>
    public bool OneFileSystem { get; set; } = true;
    public bool CollectTimeline { get; set; } = true;
    public int TimelineDays { get; set; } = 30;
    public string? Label { get; set; }
    /// <summary>For tests: read account and config files from another root (e.g. a fixture tree). Null = the live system.</summary>
    public string EtcRoot { get; set; } = "";
    public Action<string>? Progress { get; set; }
}

/// <summary>
/// Read-only Linux collector. Metadata comes from statx and lgetxattr on paths; a file is opened only to read its first
/// 4 bytes (to recognise executables), with O_NOATIME when root. The collector writes nothing but its own output.
/// </summary>
public sealed class LinuxCollector
{
    public const string Version = "0.4.1";
    private static readonly HashSet<string> SkipTop = new() { "/proc", "/sys", "/dev" };
    private static readonly HashSet<string> PseudoFs = new() { "proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "debugfs", "tracefs", "securityfs", "pstore", "bpf", "configfs", "fusectl", "binfmt_misc", "autofs", "hugetlbfs", "efivarfs", "rpc_pipefs", "nsfs" };

    private readonly LinuxCollectOptions _o;
    private readonly ScanData _d = new();
    private readonly Dictionary<string, PermissionSet> _sets = new();
    private Dictionary<string, string> _pkg = new();
    private readonly HashSet<string> _seen = new(StringComparer.Ordinal);
    private bool _root;
    private Func<string, bool> _excluded = _ => false;
    private List<string> _temps = new() { "/tmp", "/var/tmp", "/dev/shm" };
    private readonly Dictionary<string, string> _mountType = new(StringComparer.Ordinal);
    private static readonly HashSet<string> LocalDiskFs = new() { "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "bcachefs", "vfat", "exfat", "ntfs", "ntfs3", "fuseblk" };

    /// <summary>Whether the walk goes into a directory that is on another device than its parent.</summary>
    private bool EnterMount(string path) =>
        _o.Include.Contains(path) || !_o.OneFileSystem || ShouldEnter(path, _mountType.GetValueOrDefault(path), _temps);

    /// <summary>
    /// The rule for a directory on another device: no mount entry means the same file system (a nested btrfs subvolume);
    /// local disk file systems are entered; tmpfs only for the temp folders; anything else is recorded, not entered.
    /// </summary>
    public static bool ShouldEnter(string path, string? fsType, IReadOnlyCollection<string> temps) =>
        fsType is null || LocalDiskFs.Contains(fsType) || (fsType == "tmpfs" && temps.Contains(path));

    public LinuxCollector(LinuxCollectOptions o) => _o = o;

    public ScanData Collect()
    {
        var started = DateTimeOffset.UtcNow;
        _root = Native.geteuid() == 0;
        _excluded = PathUtil.Excluder(_o.Exclude, Platform.Linux);
        using (Perf.Stage("collect: host config"))
        {
            CollectHost();
            CollectPrincipals();
            // PID 1's view first: inside the sandboxed scheduled service this process sees /usr and /etc mounted read-only,
            // which is true for the service and wrong for everyone else on the machine
            var allMounts = ((_root ? SafeRead("/proc/1/mountinfo") : null) is { Length: > 0 } init ? init : SafeRead("/proc/self/mountinfo")) is { } mi ? Parsers.ParseMountInfo(mi) : new();
            foreach (var m in allMounts) _mountType[m.Mountpoint] = m.FsType;   // the last mount on a path is the one in effect
            _d.Mounts = allMounts.Where(m => !PseudoFs.Contains(m.FsType)).ToList();
            CollectSudoers();
            CollectRootPath();
            CollectAudit();
            CollectShares();
        }
        using (Perf.Stage("collect: package map")) _pkg = LoadPackages();

        var roots = PathUtil.NormaliseRoots(_o.Roots.Concat(_o.Include.Where(Directory.Exists)), Platform.Linux);
        using (Perf.Stage("collect: walk"))
            foreach (var r in roots)
            {
                AddAncestors(r);
                Walk(r);
            }
        CollectSshKeys();
        _d.Sets = _sets;
        _d.Scan = new ScanInfo
        {
            Id = $"lx-{_d.Host.Name}-{started:yyyyMMddHHmmss}", HostId = _d.Host.Id, Roots = roots, Started = started, Finished = DateTimeOffset.UtcNow,
            CollectorVersion = Version, RanAs = _root ? "root" : Environment.UserName, Elevated = _root, DepthLimit = _o.Depth, Exclusions = _o.Exclude, Label = _o.Label
        };
        if (_o.CollectTimeline)
            using (Perf.Stage("collect: timeline"))
            {
                try { _d.Events.AddRange(Timeline.LinuxEventReader.Read(_d.Host.Id, _d.Principals, TimeSpan.FromDays(_o.TimelineDays), _o.EtcRoot)); }
                catch (Exception ex) { _d.Errors.Add(new ScanError { Path = "(timeline)", Operation = "read logs", Message = ex.Message }); }
            }
        using (Perf.Stage("collect: snapshot hash")) _d.Scan.Hash = Canonical.SnapshotHash(_d);
        using (Perf.Stage("collect: reindex")) _d.Reindex();
        return _d;
    }

    // ───────────── host ─────────────
    private void CollectHost()
    {
        var name = (SafeRead("/proc/sys/kernel/hostname") ?? Environment.MachineName).Trim();
        var os = SafeRead(E("/etc/os-release")) ?? "";
        string Field(string k) => os.Split('\n').FirstOrDefault(l => l.StartsWith(k + "="))?[(k.Length + 1)..].Trim('"') ?? "";
        var mid = (SafeRead(E("/etc/machine-id")) ?? name).Trim();
        _d.Host = new HostInfo
        {
            Id = "lx-" + Hashing.Sha256Hex(mid)[..12], Name = name, Platform = Platform.Linux,
            OsVersion = Field("PRETTY_NAME"), Distro = Field("ID") + " " + Field("VERSION_ID"),
            Kernel = (SafeRead("/proc/sys/kernel/osrelease") ?? "").Trim(),
            SelinuxMode = SafeRead("/sys/fs/selinux/enforce")?.Trim() switch { "1" => "enforcing", "0" => "permissive", _ => null },
            AppArmor = SafeRead("/sys/module/apparmor/parameters/enabled")?.Trim() == "Y"
        };
    }

    private string E(string p) => _o.EtcRoot.Length == 0 ? p : Path.Combine(_o.EtcRoot, p.TrimStart('/'));

    // ───────────── accounts and groups ─────────────
    private void CollectPrincipals()
    {
        var today = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 86400;
        var shadowText = SafeRead(E("/etc/shadow"));
        if (shadowText is null && !_root) _d.Errors.Add(new ScanError { Path = "/etc/shadow", Operation = "read", Code = Native.EACCES, Message = "Password and lock state need root" });
        var shadow = shadowText is null ? new() : Parsers.ParseShadow(shadowText, today);
        var accounts = _o.EtcRoot.Length == 0 ? Native.Accounts() : ParsePasswdFile(SafeRead(E("/etc/passwd")) ?? "");
        var lastlog = ReadLastlog(accounts.Select(a => a.Uid));
        foreach (var a in accounts.GroupBy(a => a.Name).Select(g => g.First()))
        {
            shadow.TryGetValue(a.Name, out var sh);
            _d.Principals.Add(new Principal
            {
                Id = $"uid:{a.Uid}", Name = a.Name, Kind = PrincipalKind.User, Uid = (int)a.Uid, Gid = (int)a.Gid, Home = a.Home, Shell = a.Shell,
                Locked = sh?.Locked ?? false, Expired = sh?.Expired ?? false, LastLogon = lastlog.TryGetValue(a.Uid, out var ll) && ll > 0 ? ll : null
            });
        }
        var groups = _o.EtcRoot.Length == 0 ? Native.Groups() : ParseGroupFile(SafeRead(E("/etc/group")) ?? "");
        foreach (var g in groups.GroupBy(g => g.Gid).Select(x => x.First()))
        {
            _d.Principals.Add(new Principal { Id = $"gid:{g.Gid}", Name = g.Name, Kind = PrincipalKind.Group, Gid = (int)g.Gid });
            foreach (var m in g.Members.Distinct())
                if (_d.Principals.FirstOrDefault(p => p.Kind == PrincipalKind.User && p.Name == m) is { } u)
                    _d.Memberships.Add(new Membership { GroupId = $"gid:{g.Gid}", MemberId = u.Id });
        }
        _d.Reindex();
    }

    private static List<Native.Passwd> ParsePasswdFile(string text) =>
        text.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.Split(':')).Where(f => f.Length >= 7)
            .Select(f => new Native.Passwd(f[0], uint.Parse(f[2]), uint.Parse(f[3]), f[5], f[6])).ToList();

    private static List<Native.Group> ParseGroupFile(string text) =>
        text.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.Split(':')).Where(f => f.Length >= 4)
            .Select(f => new Native.Group(f[0], uint.Parse(f[2]), f[3].Split(',', StringSplitOptions.RemoveEmptyEntries).ToList())).ToList();

    /// <summary>
    /// /var/log/lastlog: one 292-byte record per UID (int32 time, char line[32], char host[256]). The file is sparse and,
    /// with directory UIDs in the hundreds of millions, enormous, so only the records of known accounts are read.
    /// </summary>
    private Dictionary<uint, long> ReadLastlog(IEnumerable<uint> uids)
    {
        var d = new Dictionary<uint, long>();
        try
        {
            var path = E("/var/log/lastlog");
            if (!File.Exists(path)) return d;
            using var fs = File.OpenRead(path);
            var buf = new byte[4];
            foreach (var uid in uids.Distinct())
            {
                var at = (long)uid * 292;
                if (at + 4 > fs.Length) continue;
                fs.Position = at;
                if (fs.Read(buf, 0, 4) == 4 && BitConverter.ToInt32(buf, 0) is var t and > 0) d[uid] = t;
            }
        }
        catch (Exception ex) { _d.Errors.Add(new ScanError { Path = "/var/log/lastlog", Operation = "read", Message = ex.Message }); }
        return d;
    }

    // ───────────── sudo, PATH, audit, shares ─────────────
    private void CollectSudoers()
    {
        var parse = new Parsers.SudoParse();
        List<string> Resolve(string who)
        {
            if (who == "ALL") return _d.Principals.Where(p => p.Kind == PrincipalKind.User).Select(p => p.Id).ToList();
            if (who.StartsWith("%:")) who = "%" + who[2..];
            if (who.StartsWith('%'))
            {
                var g = _d.Principals.FirstOrDefault(p => p.Kind == PrincipalKind.Group && (p.Name == who[1..] || (who[1] == '#' && p.Id == "gid:" + who[2..])));
                return g is null ? new() : new() { g.Id };
            }
            if (who.StartsWith('#')) return new() { "uid:" + who[1..] };
            var u = _d.Principals.FirstOrDefault(p => p.Kind == PrincipalKind.User && p.Name == who);
            return u is null ? new() : new() { u.Id };
        }
        var queue = new Queue<string>(); queue.Enqueue(E("/etc/sudoers"));
        var done = new HashSet<string>();
        while (queue.Count > 0)
        {
            var f = queue.Dequeue();
            if (!done.Add(f)) continue;
            var text = SafeRead(f);
            if (text is null)
            {
                if (File.Exists(f)) _d.Errors.Add(new ScanError { Path = Display(f), Operation = "read sudoers", Code = Native.EACCES, Message = "Needs root" });
                continue;
            }
            Parsers.ParseSudoers(Display(f), text, parse, Resolve);
            // a relative include is relative to the file that names it
            string At(string inc) => inc.StartsWith('/') ? E(inc) : Path.Combine(Path.GetDirectoryName(f)!, inc);
            foreach (var inc in parse.Includes.ToList()) queue.Enqueue(At(inc));
            foreach (var dir in parse.IncludeDirs.ToList())
            {
                var real = At(dir);
                string[] files;
                try { files = Directory.Exists(real) ? Directory.GetFiles(real) : Array.Empty<string>(); }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                { _d.Errors.Add(new ScanError { Path = Display(real), Operation = "list sudoers folder", Code = Native.EACCES, Message = "Needs root" }); continue; }
                foreach (var x in files.Order(StringComparer.Ordinal))
                    if (!Path.GetFileName(x).Contains('.') && !Path.GetFileName(x).EndsWith('~')) queue.Enqueue(x);
            }
            parse.Includes.Clear(); parse.IncludeDirs.Clear();
        }
        _d.SudoRules = parse.Rules;
        _d.Host.SecurePath = parse.SecurePath.Select(p => p.TrimEnd('/')).ToList();
    }

    private string Display(string realPath) => _o.EtcRoot.Length == 0 ? realPath : "/" + Path.GetRelativePath(_o.EtcRoot, realPath).Replace('\\', '/');

    private void CollectRootPath()
    {
        var dirs = new List<string> { "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin" };
        foreach (var f in new[] { "/etc/environment", "/root/.profile", "/root/.bashrc", "/root/.bash_profile" })
            if (SafeRead(E(f)) is { } t) dirs.AddRange(Parsers.PathAssignments(t));
        _d.Host.RootPath = dirs.Distinct().ToList();
    }

    private void CollectAudit()
    {
        var a = new AuditState
        {
            Installed = File.Exists(E("/sbin/auditd")) || File.Exists(E("/usr/sbin/auditd")),
            Enabled = ProcessRunning("auditd")
        };
        var conf = SafeRead(E("/etc/audit/auditd.conf"));
        if (Directory.Exists(E("/etc/audit")) && conf is null && !_root && File.Exists(E("/etc/audit/auditd.conf"))) a.ConfigReadable = false;
        a.LogCapacityBytes = conf is null ? (a.Installed ? Parsers.AuditCapacity("") : 0) : Parsers.AuditCapacity(conf);
        var rules = new StringBuilder();
        string? live = null;
        if (SafeRead(E("/etc/audit/audit.rules")) is { } ar) rules.AppendLine(ar);
        var rd = E("/etc/audit/rules.d");
        if (Directory.Exists(rd)) foreach (var f in Directory.GetFiles(rd, "*.rules")) if (SafeRead(f) is { } t) rules.AppendLine(t);
        if (a.Enabled && _root && _o.EtcRoot.Length == 0 && Run("auditctl", "-l") is { } l) live = l;
        a.Watches = Parsers.ParseAuditRules(Parsers.AuditRulesInForce(live, rules.ToString())).GroupBy(w => w.Path + w.Perms).Select(g => g.First()).ToList();
        var storage = Parsers.JournalStorage((SafeRead(E("/etc/systemd/journald.conf")) ?? "") + "\n" +
            string.Join("\n", Directory.Exists(E("/etc/systemd/journald.conf.d")) ? Directory.GetFiles(E("/etc/systemd/journald.conf.d"), "*.conf").Select(f => SafeRead(f) ?? "") : Array.Empty<string>()));
        a.JournalPersistent = storage switch { "persistent" => true, "volatile" or "none" => false, _ => Directory.Exists(E("/var/log/journal")) };
        var log = E("/var/log/audit/audit.log");
        if (File.Exists(log))
            try { using var r = new StreamReader(log); var first = r.ReadLine(); if (first is not null && Timeline.AuditLogParser.TimeOf(first) is { } t) a.OldestEvent = Time.Unix(t); } catch { }
        _d.Host.Audit = a;
    }

    private void CollectShares()
    {
        if (SafeRead(E("/etc/samba/smb.conf")) is { } smb) _d.Shares.AddRange(Parsers.ParseSmbConf(smb));
        var ex = new StringBuilder(SafeRead(E("/etc/exports")) ?? "");
        if (Directory.Exists(E("/etc/exports.d"))) foreach (var f in Directory.GetFiles(E("/etc/exports.d"), "*.exports")) ex.AppendLine(SafeRead(f));
        _d.Shares.AddRange(Parsers.ParseExports(ex.ToString()));
    }

    private Dictionary<string, string> LoadPackages()
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        var info = E("/var/lib/dpkg/info");
        if (Directory.Exists(info))
        {
            foreach (var f in Directory.EnumerateFiles(info, "*.list"))
            {
                var pkg = Path.GetFileNameWithoutExtension(f).Split(':')[0];
                foreach (var line in File.ReadLines(f))
                {
                    if (line.Length == 0) continue;
                    map.TryAdd(line, pkg);
                    if (line.StartsWith("/bin/") || line.StartsWith("/sbin/") || line.StartsWith("/lib")) map.TryAdd("/usr" + line, pkg);
                }
            }
            return map;
        }
        if (_o.EtcRoot.Length == 0 && Run("rpm", "-qa --qf " + Parsers.RpmQuery) is { } rpm)
            foreach (var l in rpm.Split('\n'))
            {
                var t = l.Split('\t');
                if (t.Length == 2) map.TryAdd(t[0], t[1]);
            }
        return map;
    }

    // ───────────── file system walk ─────────────
    private void AddAncestors(string root)
    {
        var chain = new List<string>();
        var p = PathUtil.Parent(root);
        while (p is not null) { chain.Add(p); p = PathUtil.Parent(p); }
        chain.Reverse();
        foreach (var a in chain)
        {
            if (_seen.Contains(a)) continue;
            var bytes = Encoding.UTF8.GetBytes(a);
            if (Native.Statx(bytes, out var st) != 0) continue;
            Add(a, bytes, st, depth: -1, ancestor: true, nameValid: true);
        }
    }

    private void Walk(string rootPath)
    {
        var rootBytes = Encoding.UTF8.GetBytes(rootPath);
        var err = Native.Statx(rootBytes, out var rootSt);
        if (err != 0) { Error(rootPath, "statx", err); return; }
        if (!_seen.Contains(rootPath)) Add(rootPath, rootBytes, rootSt, 0, false, true);
        if (!rootSt.IsDir) return;
        var stack = new Stack<(string path, byte[] bytes, int depth, ulong dev)>();
        stack.Push((rootPath, rootBytes, 0, rootSt.Dev));
        var names = new List<byte[]>();
        long count = 0;
        while (stack.Count > 0)
        {
            var (dir, dirBytes, depth, dev) = stack.Pop();
            if (_o.Depth is { } lim && depth >= lim) continue;
            names.Clear();
            var e = Native.ReadDir(dirBytes, names);
            if (e != 0) Error(dir, names.Count == 0 ? "opendir" : "readdir (listing incomplete)", e);   // names read before the error are still recorded
            foreach (var nb in names)
            {
                var name = Parsers.DecodeName(nb, out var valid);
                var path = dir == "/" ? "/" + name : dir + "/" + name;
                var bytes = new byte[dirBytes.Length + 1 + nb.Length - (dir == "/" ? 1 : 0)];
                if (dir == "/") { bytes[0] = (byte)'/'; nb.CopyTo(bytes, 1); }
                else { dirBytes.CopyTo(bytes, 0); bytes[dirBytes.Length] = (byte)'/'; nb.CopyTo(bytes, dirBytes.Length + 1); }

                if (depth == 0 && rootPath == "/" && SkipTop.Contains(path)) { if (Native.Statx(bytes, out var sst) == 0) Add(path, bytes, sst, depth + 1, false, valid); continue; }
                if (_excluded(path)) continue;
                if (_seen.Contains(path)) continue;
                var se = Native.Statx(bytes, out var st);
                if (se != 0) { Error(path, "statx", se); continue; }
                Add(path, bytes, st, depth + 1, false, valid);
                if (++count % 50000 == 0) _o.Progress?.Invoke($"{count:N0} objects… {path}");
                if (!st.IsDir) continue;
                if (st.Dev != dev && !EnterMount(path)) continue;   // network, snap, container or pseudo mount: recorded, not entered
                stack.Push((path, bytes, depth + 1, st.Dev));
            }
        }
    }

    // Permission sets keyed by what the kernel returned. 320k objects share ~80 sets, so building and hashing a set
    // (canonical JSON + SHA-256) happens once per distinct key instead of once per object.
    private readonly record struct SetKey(uint Uid, uint Gid, int Perm, string? Acl, string? Default);
    private readonly Dictionary<SetKey, string> _setByKey = new();
    private static readonly byte[] XAcl = Native.XName("system.posix_acl_access"), XDef = Native.XName("system.posix_acl_default"),
                                   XCap = Native.XName("security.capability"), XSel = Native.XName("security.selinux");
    private string[] _tempPrefixes = Array.Empty<string>();

    private void Add(string path, byte[] bytes, Native.Stat st, int depth, bool ancestor, bool nameValid)
    {
        _seen.Add(path);
        var type = st.IsDir ? ObjectType.Directory : st.IsReg ? ObjectType.File : st.IsLnk ? ObjectType.Symlink : ObjectType.Other;
        var attrs = ObjAttr.None;
        string? caps = null, label = null;
        byte[]? acl = null, dacl = null;
        if (type != ObjectType.Symlink)
        {
            var have = Native.ListXattrs(bytes);
            var unknown = have.HasFlag(Native.XattrSet.Unknown);
            if (unknown || have.HasFlag(Native.XattrSet.Acl))
            {
                acl = Native.GetXattr(bytes, XAcl, out var ae);
                if (acl is null && ae is not (Native.ENODATA or Native.ENOTSUP or 0)) Error(path, "getxattr acl", ae);
            }
            if (type == ObjectType.Directory && (unknown || have.HasFlag(Native.XattrSet.DefaultAcl))) dacl = Native.GetXattr(bytes, XDef, out _);
            if (type == ObjectType.File && (unknown || have.HasFlag(Native.XattrSet.Caps)) && Native.GetXattr(bytes, XCap, out _) is { } cx) caps = Parsers.ParseCaps(cx);
            if ((unknown || have.HasFlag(Native.XattrSet.Selinux)) && Native.GetXattr(bytes, XSel, out _) is { } sx) label = Encoding.UTF8.GetString(sx).TrimEnd('\0');
            if ((st.Attributes & Native.STATX_ATTR_IMMUTABLE) != 0) attrs |= ObjAttr.Immutable;
            if ((st.Attributes & Native.STATX_ATTR_APPEND) != 0) attrs |= ObjAttr.AppendOnly;
        }
        var key = new SetKey(st.Uid, st.Gid, st.Perm, acl is null ? null : Convert.ToBase64String(acl), dacl is null ? null : Convert.ToBase64String(dacl));
        if (!_setByKey.TryGetValue(key, out var setHash))
        {
            var ownerId = $"uid:{st.Uid}"; var groupId = $"gid:{st.Gid}";
            var set = new PermissionSet { Platform = Platform.Linux, OwnerId = ownerId, GroupId = groupId, Mode = st.Perm };
            set.Entries = acl is null ? Parsers.FromMode(st.Perm, ownerId, groupId) : Parsers.ParseAcl(acl, false);
            if (acl is not null)
                foreach (var en in set.Entries)
                    en.PrincipalId = en.Kind switch { EntryKind.UserObj => ownerId, EntryKind.GroupObj => groupId, EntryKind.Other => "linux:other", EntryKind.Mask => "mask", _ => en.PrincipalId };
            if (dacl is not null) set.DefaultEntries = Parsers.ParseAcl(dacl, true);
            set.Raw = Parsers.AclText(set.Entries.Concat(set.DefaultEntries), id => id);
            set.Hash = set.ComputeHash();
            _sets.TryAdd(set.Hash, set);
            _setByKey[key] = setHash = set.Hash;
        }
        var name = PathUtil.Name(path);
        if (name.StartsWith('.') && path != "/") attrs |= ObjAttr.Hidden;
        if (ancestor) attrs |= ObjAttr.Ancestor;

        var exec = ExecFormat.None;
        if (type == ObjectType.File && !ancestor && st.Size >= 2 && ((st.Perm & 0x49) != 0 || (attrs & ObjAttr.Hidden) != 0 || InTemp(path)))
        {
            var head = Native.Head(bytes, 4, out var he);
            if (head is not null) exec = Parsers.Magic(head);
            else if (he != 0 && he != Native.ELOOP) Error(path, "read header", he);
        }
        string? link = null;
        if (type == ObjectType.Symlink && Native.ReadLink(bytes) is { } lb) link = Parsers.DecodeName(lb, out _);
        _d.Objects.Add(new FsObject
        {
            Path = path, PathBytes = nameValid ? null : Convert.ToBase64String(bytes), ParentPath = PathUtil.Parent(path), Type = type, Size = st.Size,
            Mtime = st.Mtime, Ctime = st.Ctime, Btime = st.Btime, Attributes = attrs, Capabilities = caps, SelinuxLabel = label, LinkTarget = link,
            Exec = exec, Package = _pkg.TryGetValue(path, out var pk) ? pk : null, SetHash = setHash, Device = st.Dev, Depth = depth
        });
    }

    private bool InTemp(string path)
    {
        if (_tempPrefixes.Length == 0) _tempPrefixes = _temps.Select(t => t + "/").ToArray();
        foreach (var t in _tempPrefixes) if (path.StartsWith(t, StringComparison.Ordinal)) return true;
        return false;
    }

    private void Error(string path, string op, int errno) =>
        _d.Errors.Add(new ScanError { Path = path, Operation = op, Code = errno, Message = errno switch { 13 => "Permission denied", 1 => "Operation not permitted", 2 => "No such file", 40 => "Symlink loop", _ => $"errno {errno}" } });

    // ───────────── SSH keys ─────────────
    private void CollectSshKeys()
    {
        foreach (var u in _d.Principals.Where(p => p.Kind == PrincipalKind.User && p.Home is { Length: > 1 }))
            foreach (var fname in new[] { "authorized_keys", "authorized_keys2" })
            {
                var dir = u.Home!.TrimEnd('/') + "/.ssh";
                var file = dir + "/" + fname;
                var real = E(file);
                var realBytes = Encoding.UTF8.GetBytes(real);
                if (Native.Statx(realBytes, out var fst) is var se and not 0)
                {
                    // absent is an answer; "could not look" is not
                    if (se is not (Native.ENOENT or 20 /* ENOTDIR */)) _d.Errors.Add(new ScanError { Path = file, Operation = "read authorized_keys", Code = se, Message = se == 13 ? "Permission denied" : $"errno {se}" });
                    continue;
                }
                // the file is in a user's home: never follow a link out of it, never block on a pipe, never read a huge file
                if (!fst.IsReg)
                {
                    _d.Errors.Add(new ScanError { Path = file, Operation = "read authorized_keys", Message = fst.IsLnk ? "Is a symbolic link: not followed" : "Not a regular file: not read" });
                    continue;
                }
                var raw = Native.Head(realBytes, 1 << 20, out var rerr);
                if (raw is null) { _d.Errors.Add(new ScanError { Path = file, Operation = "read authorized_keys", Code = rerr, Message = rerr == 13 ? "Permission denied" : $"errno {rerr}" }); continue; }
                var text = Encoding.UTF8.GetString(raw);
                Native.Statx(Encoding.UTF8.GetBytes(E(dir)), out var dst);
                foreach (var k in Parsers.ParseAuthorizedKeys(text))
                    _d.SshKeys.Add(new SshKey
                    {
                        AccountId = u.Id, File = file, KeyType = k.Type, Fingerprint = k.Fingerprint, Options = k.Options, Comment = k.Comment,
                        FileMode = fst.Perm, DirMode = dst.Perm, FileOwnerId = $"uid:{fst.Uid}", DirOwnerId = $"uid:{dst.Uid}"
                    });
            }
    }

    // ───────────── helpers ─────────────
    private static string? SafeRead(string path)
    {
        try { return File.Exists(path) ? File.ReadAllText(path) : null; }
        catch { return null; }
    }

    private static bool ProcessRunning(string comm)
    {
        try
        {
            foreach (var d in Directory.EnumerateDirectories("/proc"))
            {
                var n = Path.GetFileName(d);
                if (n.Length == 0 || !char.IsDigit(n[0])) continue;
                var c = SafeRead(d + "/comm");
                if (c?.Trim() == comm) return true;
            }
        }
        catch { }
        return false;
    }

    private static string? Run(string file, string args)
    {
        try
        {
            var psi = new ProcessStartInfo(file, args) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            using var p = Process.Start(psi);
            if (p is null) return null;
            var o = p.StandardOutput.ReadToEndAsync();
            _ = p.StandardError.ReadToEndAsync();   // drained, so a chatty command cannot block on a full pipe
            if (!p.WaitForExit(60_000)) { try { p.Kill(true); } catch { } return null; }
            return p.ExitCode == 0 ? o.GetAwaiter().GetResult() : null;
        }
        catch { return null; }
    }
}
