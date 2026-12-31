using System.Text.Json.Serialization;

namespace Vera.Core;

/// <summary>Everything one collector run produced for one host. The unit of import, analysis and hashing.</summary>
public sealed class ScanData
{
    public ScanInfo Scan { get; set; } = new();
    public HostInfo Host { get; set; } = new();
    public List<FsObject> Objects { get; set; } = new();
    public Dictionary<string, PermissionSet> Sets { get; set; } = new();
    public List<StreamInfo> Streams { get; set; } = new();
    public List<ShareInfo> Shares { get; set; } = new();
    public List<MountInfo> Mounts { get; set; } = new();
    public List<Principal> Principals { get; set; } = new();
    public List<Membership> Memberships { get; set; } = new();
    public List<SudoRule> SudoRules { get; set; } = new();
    public List<SshKey> SshKeys { get; set; } = new();
    public List<ScanError> Errors { get; set; } = new();
    public List<TimelineEvent> Events { get; set; } = new();

    [JsonIgnore] public Platform Platform => Host.Platform;

    // ── lazily built indexes ──
    private Dictionary<string, FsObject>? _byPath;
    private Dictionary<string, List<FsObject>>? _children;
    private Dictionary<string, Principal>? _principals;
    private Dictionary<string, List<string>>? _groupsOf;
    private Dictionary<string, List<string>>? _membersOf;

    public void Reindex() { _byPath = null; _children = null; _principals = null; _groupsOf = null; _membersOf = null; }

    private StringComparer Cmp => Platform == Platform.Windows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    public FsObject? Get(string path)
    {
        if (_byPath is null)
        {
            var m = new Dictionary<string, FsObject>(Objects.Count, Cmp);
            foreach (var x in Objects) m.TryAdd(x.Path, x);
            _byPath = m;
        }
        return _byPath.TryGetValue(path, out var o) ? o : null;
    }

    public IReadOnlyList<FsObject> Children(string path)
    {
        if (_children is null)
        {
            _children = new Dictionary<string, List<FsObject>>(Cmp);
            foreach (var o in Objects)
                if (o.ParentPath is { } p)
                {
                    if (!_children.TryGetValue(p, out var l)) _children[p] = l = new();
                    l.Add(o);
                }
        }
        return _children.TryGetValue(path, out var list) ? list : Array.Empty<FsObject>();
    }

    public IEnumerable<FsObject> Descendants(string path)
    {
        var stack = new Stack<FsObject>(Children(path));
        while (stack.Count > 0)
        {
            var o = stack.Pop();
            yield return o;
            if (o.IsDir) foreach (var c in Children(o.Path)) stack.Push(c);
        }
    }

    public IEnumerable<FsObject> Ancestors(FsObject o)
    {
        var p = o.ParentPath;
        while (p is not null)
        {
            var a = Get(p);
            if (a is null) yield break;
            yield return a;
            p = a.ParentPath;
        }
    }

    public PermissionSet SetOf(FsObject o) => Sets[o.SetHash];

    public Principal? Principal(string id)
    {
        _principals ??= Principals.GroupBy(p => p.Id).ToDictionary(g => g.Key, g => g.First());
        return _principals.TryGetValue(id, out var p) ? p : null;
    }

    /// <summary>Finds an account by name, preferring users over groups of the same name (Linux user private groups).</summary>
    public Principal? PrincipalByName(string name) =>
        Principals.OrderBy(p => p.Kind == PrincipalKind.User ? 0 : 1).FirstOrDefault(p => string.Equals(p.Name, name, Platform == Platform.Windows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)
                                    || (Platform == Platform.Windows && p.Name.EndsWith("\\" + name, StringComparison.OrdinalIgnoreCase)));

    public string NameOf(string? id)
    {
        if (id is null) return "(none)";
        var p = Principal(id);
        if (p is not null && p.Resolved) return p.Name;
        return WellKnown.Name(id) ?? id;
    }

    /// <summary>Direct groups of a member.</summary>
    public IReadOnlyList<string> GroupsOf(string memberId)
    {
        _groupsOf ??= Memberships.GroupBy(m => m.MemberId).ToDictionary(g => g.Key, g => g.Select(m => m.GroupId).Distinct().ToList());
        return _groupsOf.TryGetValue(memberId, out var l) ? l : Array.Empty<string>();
    }

    /// <summary>Direct members of a group.</summary>
    public IReadOnlyList<string> MembersOf(string groupId)
    {
        _membersOf ??= Memberships.GroupBy(m => m.GroupId).ToDictionary(g => g.Key, g => g.Select(m => m.MemberId).Distinct().ToList());
        return _membersOf.TryGetValue(groupId, out var l) ? l : Array.Empty<string>();
    }

    /// <summary>All user principals reachable through nested membership (Windows groups nest, Linux groups do not).</summary>
    public HashSet<string> EffectiveUsers(string groupId)
    {
        var users = new HashSet<string>();
        var seen = new HashSet<string>();
        var q = new Queue<string>();
        q.Enqueue(groupId);
        while (q.Count > 0)
        {
            var g = q.Dequeue();
            if (!seen.Add(g)) continue;
            foreach (var m in MembersOf(g))
            {
                var p = Principal(m);
                if (p?.Kind == PrincipalKind.Group || (p is null && MembersOf(m).Count > 0)) q.Enqueue(m);
                else users.Add(m);
            }
        }
        if (Platform == Platform.Linux && groupId.StartsWith("gid:"))
        {
            var gid = int.Parse(groupId[4..]);
            foreach (var p in Principals.Where(p => p.Kind == PrincipalKind.User && p.Gid == gid)) users.Add(p.Id);
        }
        return users;
    }

    /// <summary>
    /// A domain group whose members the scan could not see: Windows lists local groups only, so a domain group appears as a
    /// name in ACLs and local groups while the people inside it live in Active Directory.
    /// </summary>
    public bool IsUnexpandedGroup(string id) =>
        Platform == Platform.Windows && WellKnown.IsAccountDomainSid(id) && MembersOf(id).Count == 0 &&
        Principal(id) is { Kind: PrincipalKind.Group } g && !g.Name.StartsWith(Host.Name + "\\", StringComparison.OrdinalIgnoreCase);

    /// <summary>Domain groups reached through nesting whose members are not in the scan.</summary>
    public HashSet<string> UnexpandedGroupsIn(string groupId)
    {
        var found = new HashSet<string>(); var seen = new HashSet<string>(); var q = new Queue<string>();
        q.Enqueue(groupId);
        while (q.Count > 0)
        {
            var g = q.Dequeue();
            if (!seen.Add(g)) continue;
            if (IsUnexpandedGroup(g)) found.Add(g);
            foreach (var m in MembersOf(g)) q.Enqueue(m);
        }
        return found;
    }

    public bool IsErrorAt(string path) =>
        Errors.Any(e => PathUtil.IsUnderOrEqual(path, e.Path, Platform));

    public MountInfo? MountFor(string path) =>
        Mounts.Where(m => PathUtil.IsUnderOrEqual(path, m.Mountpoint, Platform))
              .OrderByDescending(m => m.Mountpoint.Length).FirstOrDefault();

    public bool IsWithinRoots(string path) =>
        Scan.Roots.Count == 0 || Scan.Roots.Any(r => PathUtil.IsUnderOrEqual(path, r, Platform));
}
