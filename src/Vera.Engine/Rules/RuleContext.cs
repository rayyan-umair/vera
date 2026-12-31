using Vera.Core;
using Vera.Engine.Access;

namespace Vera.Engine.Rules;

public sealed class Unevaluated
{
    public string RuleId { get; set; } = "";
    public TargetType TargetType { get; set; }
    public string TargetKey { get; set; } = "";
    public string Reason { get; set; } = "";
}

public sealed class RuleContext
{
    public required ScanData D { get; init; }
    public RulesConfig Cfg { get; init; } = new();
    public Baseline Baseline { get; init; } = new();
    public required ClassificationResolver Cls { get; init; }
    public IReadOnlyList<ReviewDecision> Reviews { get; init; } = Array.Empty<ReviewDecision>();
    public DateTimeOffset Now { get; init; } = DateTimeOffset.UtcNow;

    private AccessService? _access;
    public AccessService Access => _access ??= new AccessService(D);
    public Platform P => D.Platform;
    public List<Unevaluated> CannotEvaluate { get; } = new();

    public IEnumerable<FsObject> Targets => D.Objects.Where(o => !o.IsAncestor && o.Type is ObjectType.File or ObjectType.Directory);

    /// <summary>
    /// Whether an entry is set at this object as far as the scan can tell: explicit, or inherited into a scan root from a
    /// parent outside the scan. The second case has no other object to be reported on (a new folder on C:\ inherits
    /// "Users: create files", for example).
    /// </summary>
    public bool Introduced(FsObject o, PermissionEntry e) => !e.IsInherited || IsTopRoot(o);

    private HashSet<string>? _topRoots;
    private bool IsTopRoot(FsObject o) => (_topRoots ??= D.Scan.Roots
        .Where(r => !D.Scan.Roots.Any(q => PathUtil.IsStrictlyUnder(r, q, P))).ToHashSet(P == Platform.Windows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal)).Contains(o.Path);

    /// <summary>The icacls command that removes one entry; an inherited one has to be turned into an explicit copy first.</summary>
    public static string DropEntry(FsObject o, PermissionEntry e, string kind, string who) =>
        (e.IsInherited ? $"icacls {Shell.Pwsh(o.Path)} /inheritance:d; " : "") + $"icacls {Shell.Pwsh(o.Path)} /remove:{kind} {who}";

    // ── broad principals ──
    private HashSet<int>? _broadGids;
    public HashSet<int> BroadGids => _broadGids ??= Cfg.BroadGroups.Linux
        .Select(n => D.Principals.FirstOrDefault(p => p.Kind == PrincipalKind.Group && p.Name == n)?.Gid)
        .Where(g => g is not null).Select(g => g!.Value).ToHashSet();

    public bool IsBroadSid(string sid) =>
        Cfg.BroadGroups.Windows.Any(b => b == sid || (b.StartsWith("*") && sid.EndsWith(b[1..]) && sid.StartsWith("S-1-5-21-")));

    public bool IsBroadGid(int gid) => BroadGids.Contains(gid);

    public WinIdentity BroadWin => _broadWin ??= WinIdentity.Only(D, "Everyone / Authenticated Users / Users",
        D.Principals.Select(p => p.Id).Concat(new[] { WellKnown.Everyone, WellKnown.AuthenticatedUsers, WellKnown.Users, WellKnown.Guests })
                    .Where(IsBroadSid).Distinct().ToArray());
    private WinIdentity? _broadWin;

    public PosixIdentity BroadPosix => _broadPosix ??= PosixIdentity.Anyone(BroadGids, BroadGids.Count == 0 ? "anyone (other)" : "anyone (other, " + string.Join(", ", BroadGids.Select(g => D.NameOf("gid:" + g))) + ")");
    private PosixIdentity? _broadPosix;

    public bool InBaseline(string rule, string path, string? principal = null) => Baseline.Covers(rule, P, path, principal);

    /// <summary>The path is reachable over a share or export that is itself open to broad principals.</summary>
    public bool NetworkExposed(string? path)
    {
        if (path is null) return false;
        foreach (var s in D.Shares)
        {
            if (!PathUtil.IsUnderOrEqual(path, s.LocalPath, P)) continue;
            if (s.Protocol == ShareProtocol.Samba && s.GuestOk) return true;
            if (s.Protocol == ShareProtocol.Nfs && (s.ReadWriteToAny || s.Clients.Any(c => c is "*" or "0.0.0.0/0"))) return true;
            if (s.Protocol == ShareProtocol.Smb && s.SetHash is not null &&
                D.Sets[s.SetHash].Entries.Any(e => e.Kind == EntryKind.Allow && IsBroadSid(e.PrincipalId))) return true;
        }
        return false;
    }

    /// <summary>Principal IDs that appear anywhere in a permission set, owner, or group.</summary>
    public HashSet<string> ReferencedPrincipals => _refs ??= D.Sets.Values
        .SelectMany(s => s.Entries.Select(e => e.PrincipalId).Append(s.OwnerId ?? "").Append(s.GroupId ?? ""))
        .Where(x => x.Length > 0).ToHashSet();
    private HashSet<string>? _refs;

    /// <summary>Highest classification of any object where one of these principals is named (owner, group or entry).</summary>
    public Classification HighestFor(IEnumerable<string> principalIds)
    {
        var ids = principalIds.ToHashSet();
        var best = Classification.Unclassified;
        foreach (var t in Cls.Tags)
        {
            var o = D.Get(t.Key);
            if (o is null) continue;
            var s = D.SetOf(o);
            if ((s.OwnerId is not null && ids.Contains(s.OwnerId)) || (s.GroupId is not null && ids.Contains(s.GroupId)) || s.Entries.Any(e => ids.Contains(e.PrincipalId)))
                if (t.Value > best) best = t.Value;
        }
        return best == Classification.Unclassified ? Classification.Internal : best;
    }

    public string LinuxWriters(FsObject o)
    {
        var s = D.SetOf(o);
        var who = new List<string>();
        var want = o.IsDir ? 3u : 2u;
        var mask = s.Entries.FirstOrDefault(e => e.Kind == EntryKind.Mask)?.Bits ?? 7;
        foreach (var e in s.Entries.Where(e => !e.IsDefault))
        {
            var eff = e.Kind is EntryKind.User or EntryKind.Group or EntryKind.GroupObj && s.HasExtendedAcl ? e.Bits & mask : e.Bits;
            if ((eff & want) != want) continue;
            switch (e.Kind)
            {
                case EntryKind.UserObj when PosixAccess.IdOf(s.OwnerId) != 0: who.Add($"owner {D.NameOf(s.OwnerId)}"); break;
                case EntryKind.GroupObj when PosixAccess.IdOf(s.GroupId) != 0 || D.EffectiveUsers(s.GroupId!).Any(u => u != "uid:0"): who.Add($"group {D.NameOf(s.GroupId)}"); break;
                case EntryKind.User when PosixAccess.IdOf(e.PrincipalId) != 0: who.Add($"user {D.NameOf(e.PrincipalId)}"); break;
                case EntryKind.Group: who.Add($"group {D.NameOf(e.PrincipalId)}"); break;
                case EntryKind.Other when !(o.IsDir && Modes.IsSticky(s.Mode)) || !o.IsDir: who.Add("other (anyone)"); break;
            }
        }
        return string.Join(", ", who);
    }

    /// <summary>
    /// Raise each problem once, at the topmost object where it occurs; objects below with the same key are affected scope.
    /// </summary>
    public IEnumerable<(FsObject top, List<FsObject> affected, TKey key)> Topmost<TKey>(IEnumerable<(FsObject o, TKey key)> hits) where TKey : notnull
    {
        var byKey = hits.GroupBy(h => h.key);
        foreach (var g in byKey)
        {
            var paths = g.Select(h => h.o).OrderBy(o => o.Path.Length).ToList();
            var tops = new List<(FsObject top, List<FsObject> aff)>();
            var topSet = new Dictionary<string, List<FsObject>>(P == Platform.Windows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
            foreach (var o in paths)
            {
                string? anc = o.ParentPath; List<FsObject>? owner = null;
                while (anc is not null && !topSet.TryGetValue(anc, out owner)) anc = PathUtil.Parent(anc);
                if (owner is not null) { owner.Add(o); continue; }
                if (topSet.ContainsKey(o.Path)) continue;
                var aff = topSet[o.Path] = new List<FsObject>();
                tops.Add((o, aff));
            }
            foreach (var t in tops) yield return (t.top, t.aff, g.Key);
        }
    }

    public int DescendantCount(FsObject o) => o.IsDir ? D.Descendants(o.Path).Count() : 0;
}
