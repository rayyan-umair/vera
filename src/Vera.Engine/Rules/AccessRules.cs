using Vera.Core;
using Vera.Engine.Access;

namespace Vera.Engine.Rules;

// R01–R10: who can reach what.

public sealed class R01BroadWrite : Rule
{
    public override string Id => "R01";
    public override string Name => "Broad principal can write";
    public override Platform[] Platforms => Both;
    public override int BaseLikelihood => 5;
    public override string Controls => "ISO 5.15, 8.3 · CIS 3.3";
    public override string Rationale => "When anyone can change, replace or delete content, integrity depends on nobody choosing to.";

    public override IEnumerable<Observation> Evaluate(RuleContext c) => c.P == Platform.Linux ? Linux(c) : Windows(c);

    private IEnumerable<Observation> Linux(RuleContext c)
    {
        var hits = new List<(FsObject, string)>();
        var why = new Dictionary<string, string>();
        // The verdict depends only on the permission set and whether the object is a folder: work it out once per pair.
        var memo = new Dictionary<(string, bool), string?>();
        foreach (var o in c.Targets)
        {
            if (!memo.TryGetValue((o.SetHash, o.IsDir), out var reason)) memo[(o.SetHash, o.IsDir)] = reason = Reasons(c, c.D.SetOf(o), o.IsDir);
            if (reason is null || c.InBaseline(Id, o.Path)) continue;
            hits.Add((o, "w"));
            why[o.Path] = reason;
        }
        foreach (var (top, aff, _) in c.Topmost(hits))
        {
            var s = c.D.SetOf(top);
            var ob = New(c, TargetType.Object, top.Path,
                $"Anyone can {(top.IsDir ? "add, replace or delete files in" : "modify")} {top.Path}",
                top.IsDir ? "Remove write for other (and for broad groups). If the folder must be shared for writing, set the sticky bit so people can only delete their own files, and grant write to a named group instead."
                          : "Remove write for other and for broad groups; grant write to the specific group that needs it.",
                why[top.Path].Contains("other") ? $"chmod o-w {Shell.Posix(top.Path)}" : $"chmod g-w {Shell.Posix(top.Path)}   # or: setfacl -x g:users {Shell.Posix(top.Path)}");
            ob.Evidence["mode"] = Modes.ToString(s.Mode, top.Type, s.HasExtendedAcl);
            ob.Evidence["owner"] = $"{c.D.NameOf(s.OwnerId)}:{c.D.NameOf(s.GroupId)}";
            ob.Evidence["why"] = why[top.Path];
            if (s.Raw is not null) ob.Evidence["acl"] = s.Raw;
            ob.AffectedCount = Math.Max(1, c.DescendantCount(top));
            ob.AffectedSample = c.D.Descendants(top.Path).Take(5).Select(x => x.Path).ToList();
            yield return ob;
        }
    }

    private static string? Reasons(RuleContext c, PermissionSet s, bool isDir)
    {
        var want = isDir ? 3u : 2u;
        var reasons = new List<string>();
        var other = s.Entries.FirstOrDefault(e => e.Kind == EntryKind.Other && !e.IsDefault)?.Bits ?? 0;
        if ((other & want) == want && !(isDir && Modes.IsSticky(s.Mode))) reasons.Add($"other has {Modes.Rwx(other)}");
        var mask = s.Entries.FirstOrDefault(e => e.Kind == EntryKind.Mask)?.Bits ?? 7;
        foreach (var e in s.Entries.Where(e => !e.IsDefault && (e.Kind == EntryKind.Group || (e.Kind == EntryKind.GroupObj))))
        {
            var gid = e.Kind == EntryKind.GroupObj ? PosixAccess.IdOf(s.GroupId) : PosixAccess.IdOf(e.PrincipalId);
            var eff = s.HasExtendedAcl ? e.Bits & mask : e.Bits;
            if (c.IsBroadGid(gid) && (eff & want) == want && !(isDir && Modes.IsSticky(s.Mode)))
                reasons.Add($"broad group {c.D.NameOf("gid:" + gid)} has {Modes.Rwx(eff)}");
        }
        return reasons.Count == 0 ? null : string.Join("; ", reasons);
    }

    private IEnumerable<Observation> Windows(RuleContext c)
    {
        foreach (var o in c.Targets)
        {
            var s = c.D.SetOf(o);
            if (s.NullDacl && !c.InBaseline(Id, o.Path))
            {
                var nd = New(c, TargetType.Object, o.Path, $"{o.Path} has no DACL: everyone has full control",
                    "Apply an explicit DACL; a missing DACL grants every principal every right.", $"icacls {Shell.Pwsh(o.Path)} /reset");
                nd.Evidence["dacl"] = "NULL";
                yield return nd;
                continue;
            }
            foreach (var e in s.Entries.Where(e => e.Kind == EntryKind.Allow && c.Introduced(o, e) && c.IsBroadSid(e.PrincipalId)))
            {
                var bits = FileRights.MapGeneric(e.Bits);
                if ((bits & FileRights.WriteClass) == 0 || c.InBaseline(Id, o.Path, e.PrincipalId)) continue;
                var name = c.D.NameOf(e.PrincipalId);
                var ob = New(c, TargetType.Object, o.Path, $"{name} has {FileRights.Describe(e.Bits)} on {o.Path}",
                    $"Remove the {name} entry and grant the access to the group that needs it.",
                    RuleContext.DropEntry(o, e, "g", Shell.Pwsh(name)), e.PrincipalId);
                ob.Evidence["ace"] = $"Allow {name} {FileRights.Describe(e.Bits)} ({(e.IsInherited ? "inherited from above the scanned folder" : "explicit")})";
                ob.Evidence["flags"] = Flags(e.Flags);
                if (s.Raw is not null) ob.Evidence["sddl"] = s.Raw;
                var aff = c.D.Descendants(o.Path).Where(x => c.D.SetOf(x).Entries.Any(y => y.IsInherited && y.PrincipalId == e.PrincipalId && (FileRights.MapGeneric(y.Bits) & FileRights.WriteClass) != 0)).ToList();
                ob.AffectedCount = Math.Max(1, aff.Count);
                ob.AffectedSample = aff.Take(5).Select(x => x.Path).ToList();
                yield return ob;
            }
        }
    }

    public static string Flags(uint f)
    {
        var p = new List<string>();
        if ((f & AceFlags.ObjectInherit) != 0) p.Add("OI");
        if ((f & AceFlags.ContainerInherit) != 0) p.Add("CI");
        if ((f & AceFlags.NoPropagate) != 0) p.Add("NP");
        if ((f & AceFlags.InheritOnly) != 0) p.Add("IO");
        if ((f & AceFlags.Inherited) != 0) p.Add("I");
        return p.Count == 0 ? "(this object only)" : string.Join(",", p);
    }
}

public sealed class R02BroadReadSensitive : Rule
{
    public override string Id => "R02";
    public override string Name => "Broad principal can read sensitive data";
    public override Platform[] Platforms => Both;
    public override int BaseLikelihood => 4;
    public override string Controls => "ISO 5.15, 8.3 · CIS 3.3";
    public override string Rationale => "Confidential and Restricted data must only be readable by the people who need it.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        var hits = new List<(FsObject, string)>();
        var how = new Dictionary<string, AccessDecision>();
        var reaches = new Dictionary<string, List<string>>();   // anchor|principal → the sensitive objects it opens
        foreach (var o in c.Targets.Where(o => c.Cls.IsSensitive(o.Path)))
        {
            var r = c.P == Platform.Linux ? PosixAccess.Evaluate(c.D, c.BroadPosix, o.Path) : WindowsAccess.Evaluate(c.D, c.BroadWin, o.Path);
            if (!r.Allowed(Right.Read)) continue;
            var d = r.Rights[Right.Read];
            var anchor = c.P == Platform.Windows ? d.DecidingPath ?? o.Path : o.Path;
            var anchorObj = c.D.Get(anchor) ?? o;
            if (c.InBaseline(Id, anchor)) continue;
            hits.Add((anchorObj, d.Decider?.PrincipalId ?? "other"));
            how.TryAdd(anchorObj.Path + "|" + (d.Decider?.PrincipalId ?? "other"), d);
            var rk = anchorObj.Path + "|" + (d.Decider?.PrincipalId ?? "other");
            if (!reaches.TryGetValue(rk, out var list)) reaches[rk] = list = new();
            list.Add(o.Path);
        }
        // Windows: dedupe by anchor+principal; Linux: topmost
        foreach (var (top, aff, key) in c.Topmost(hits.Distinct()))
        {
            var d = how[top.Path + "|" + key];
            // The permission may be set on an untagged parent; what matters is the most sensitive data it opens.
            var opened = reaches.Where(r => r.Key.EndsWith("|" + key) && PathUtil.IsUnderOrEqual(r.Key[..r.Key.LastIndexOf('|')], top.Path, c.P))
                .SelectMany(r => r.Value).Distinct().ToList();
            var cls = opened.Select(p => c.Cls.Of(p)).Append(c.Cls.Of(top.Path)).Max();
            var who = c.P == Platform.Linux ? "Anyone" : c.D.NameOf(key);
            var tops = opened.Where(p => c.Cls.Of(p) == cls && !opened.Any(q => q != p && c.Cls.Of(q) == cls && PathUtil.IsUnderOrEqual(p, q, c.P))).ToList();
            var where = c.Cls.Of(top.Path) == cls || tops.Count == 0 ? $"in {top.Path}"
                : $"through {top.Path} ({string.Join(", ", tops.Take(3))}{(tops.Count > 3 ? $" and {tops.Count - 3} more" : "")})";
            var ob = New(c, TargetType.Object, top.Path, $"{who} can read {cls} data {where}",
                "Remove read access for broad principals; grant it to the group that owns the data.",
                c.P == Platform.Linux ? $"chmod -R o-rwx {Shell.Posix(top.Path)}" : $"icacls {Shell.Pwsh(top.Path)} /remove:g {Shell.Pwsh(c.D.NameOf(key))}",
                c.P == Platform.Windows ? key : null, impact: cls);
            ob.Evidence["opens"] = string.Join("; ", opened.Take(20));
            ob.Evidence["classification"] = cls.ToString();
            ob.Evidence["why"] = d.Reason;
            ob.Evidence["chain"] = string.Join(" → ", d.Chain);
            var count = hits.Count(h => h.Item2 == key && PathUtil.IsUnderOrEqual(h.Item1.Path, top.Path, c.P));
            ob.AffectedCount = Math.Max(1, c.P == Platform.Linux ? 1 + aff.Count : Math.Max(count, c.DescendantCount(top)));
            ob.AffectedSample = aff.Take(5).Select(x => x.Path).ToList();
            yield return ob;
        }
    }
}

public sealed class R03WritableSystemPath : Rule
{
    public override string Id => "R03";
    public override string Name => "Writable system or PATH folder";
    public override Platform[] Platforms => Both;
    public override int BaseLikelihood => 4;
    public override string Controls => "ISO 8.2, 8.3 · CIS 3.3";
    public override string Rationale => "A folder on a privileged search path that ordinary users can write lets them plant programs that run as root or SYSTEM.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        var dirs = c.Cfg.SystemPaths.For(c.P).Concat(c.D.Host.RootPath).Concat(c.D.Host.SecurePath)
                    .Distinct(c.P == Platform.Windows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal).ToList();
        foreach (var p in dirs)
        {
            var o = c.D.Get(p);
            if (o is null || !o.IsDir || c.InBaseline(Id, p)) continue;
            string writers;
            if (c.P == Platform.Linux) writers = c.LinuxWriters(o);
            else
            {
                var ev = WindowsAccess.EvaluateSet(c.D.SetOf(o), c.BroadWin);
                writers = (ev.Granted & (FileRights.WriteData | FileRights.AppendData)) != 0 ? $"{c.BroadWin.Name} ({FileRights.Describe(ev.Granted)})" : "";
            }
            if (writers.Length == 0) continue;
            var onPath = c.D.Host.RootPath.Contains(p) ? (c.P == Platform.Linux ? "root's PATH" : "the machine PATH") : c.D.Host.SecurePath.Contains(p) ? "sudo secure_path" : "a system location";
            var ob = New(c, TargetType.Object, p, $"Non-administrators can write {p}, which is on {onPath}",
                "Make the folder writable by root/Administrators only, or remove it from the privileged search path.",
                c.P == Platform.Linux ? $"chown root:root {Shell.Posix(p)} && chmod 755 {Shell.Posix(p)}" : $"icacls {Shell.Pwsh(p)} /remove:g 'Users' 'Authenticated Users' 'Everyone'");
            ob.Evidence["writers"] = writers;
            ob.Evidence["location"] = onPath;
            if (c.P == Platform.Linux) ob.Evidence["mode"] = Modes.ToString(c.D.SetOf(o).Mode, o.Type, c.D.SetOf(o).HasExtendedAcl);
            yield return ob;
        }
    }
}

public sealed class R04OpenShare : Rule
{
    public override string Id => "R04";
    public override string Name => "Share or export open to everyone";
    public override Platform[] Platforms => Both;
    public override int BaseLikelihood => 5;
    public override string Controls => "ISO 5.15, 8.3 · CIS 3.3";
    public override string Rationale => "A share that lets anyone on the network write is the widest door there is.";

    private static readonly HashSet<string> AdminShares = new(StringComparer.OrdinalIgnoreCase) { "ADMIN$", "IPC$", "PRINT$" };

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        foreach (var s in c.D.Shares)
        {
            var reasons = new List<string>();
            string? fix = null;
            if (s.Protocol == ShareProtocol.Smb)
            {
                if (AdminShares.Contains(s.Name) || (s.Name.Length == 2 && s.Name[1] == '$')) continue;
                if (s.SetHash is null) { c.CannotEvaluate.Add(new() { RuleId = Id, TargetType = TargetType.Share, TargetKey = s.Key, Reason = "Share ACL not readable" }); continue; }
                foreach (var e in c.D.Sets[s.SetHash].Entries.Where(e => e.Kind == EntryKind.Allow && (e.PrincipalId == WellKnown.Everyone || e.PrincipalId == WellKnown.AuthenticatedUsers)))
                    if ((e.Bits & FileRights.ShareChange) == FileRights.ShareChange)
                    {
                        reasons.Add($"{c.D.NameOf(e.PrincipalId)}: {FileRights.DescribeShare(e.Bits)}");
                        fix = $"Revoke-SmbShareAccess -Name {Shell.Pwsh(s.Name)} -AccountName {Shell.Pwsh(c.D.NameOf(e.PrincipalId))} -Force";
                    }
            }
            else if (s.Protocol == ShareProtocol.Samba)
            {
                if (s.GuestOk && s.Writable) { reasons.Add("guest access with write"); fix = $"# in smb.conf [{s.Name}]: guest ok = no; valid users = @<group>"; }
            }
            else
            {
                if (s.ReadWriteToAny) reasons.Add($"exported read-write to any host ({string.Join(" ", s.Clients)})");
                if (s.NoRootSquash) reasons.Add("no_root_squash: client root is root on this server");
                if (reasons.Count > 0) fix = $"# in /etc/exports: restrict {s.LocalPath} to named hosts, use ro or root_squash, then: exportfs -ra";
            }
            if (reasons.Count == 0) continue;
            var ob = New(c, TargetType.Share, s.Key, $"{s.Protocol} {(s.Protocol == ShareProtocol.Nfs ? "export" : "share")} {s.Name} is open: {reasons[0]}",
                "Restrict the share to named groups or hosts, and remove guest or anonymous write.", fix, impactPath: s.LocalPath);
            ob.NetworkExposed = false; // already the network finding; do not count twice
            ob.Evidence["path"] = s.LocalPath;
            ob.Evidence["reasons"] = string.Join("; ", reasons);
            foreach (var kv in s.Options.Take(8)) ob.Evidence["opt:" + kv.Key] = kv.Value;
            ob.AffectedCount = Math.Max(1, c.D.Get(s.LocalPath) is { } root ? c.DescendantCount(root) : 1);
            yield return ob;
        }
    }
}

public sealed class R05NoReview : Rule
{
    public override string Id => "R05";
    public override string Name => "Restricted folder without a current review";
    public override Platform[] Platforms => Both;
    public override int BaseLikelihood => 3;
    public override string Controls => "ISO 5.18 · CIS 6.8";
    public override string Rationale => "Access to Restricted data must be re-confirmed by its owner at least every 180 days.";

    /// <summary>UID 0 accounts (Linux) and effective Administrators (Windows): reviewed through R11, not per folder.</summary>
    public static HashSet<string> Administrators(RuleContext c) => c.P == Platform.Linux
        ? c.D.Principals.Where(p => p.Kind == PrincipalKind.User && p.Uid == 0).Select(p => p.Id).ToHashSet()
        : c.D.EffectiveUsers(WellKnown.Administrators);

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        var tops = c.Targets.Where(o => o.IsDir && c.Cls.Of(o.Path) == Classification.Restricted &&
                                        (o.ParentPath is null || c.Cls.Of(o.ParentPath) != Classification.Restricted));
        foreach (var o in tops)
        {
            var revs = c.Reviews.Where(r => r.HostId == c.D.Host.Id && string.Equals(r.Path, o.Path, c.P == Platform.Windows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)).ToList();
            string? reason = null;
            if (revs.Count == 0) reason = "never reviewed";
            else
            {
                var last = revs.Max(r => r.DecidedOn);
                var age = (int)(c.Now - last).TotalDays;
                if (age > c.Cfg.ReviewMaxAgeDays) reason = $"last reviewed {age} days ago";
                else
                {
                    var reviewed = revs.Select(r => r.PrincipalId).ToHashSet();
                    // administrators always have access; a review asks the data owner about everyone else
                    var admins = Administrators(c);
                    var keysOfAdmins = c.D.SshKeys.Where(k => admins.Contains(k.AccountId)).Select(k => "sshkey:" + k.Fingerprint).ToHashSet();
                    var now = c.Access.ObjectView(o.Path).Select(p => p.PrincipalId).Where(p => !admins.Contains(p) && !keysOfAdmins.Contains(p)).ToHashSet();
                    var fresh = now.Where(p => !reviewed.Contains(p)).ToList();
                    if (fresh.Count > 0) reason = "review is stale: not covered " + string.Join(", ", fresh.Select(p => p.StartsWith("sshkey:") ? "an SSH key" : c.D.NameOf(p)).Distinct().Take(5));
                }
            }
            if (reason is null) continue;
            var ob = New(c, TargetType.Object, o.Path, $"Restricted folder {o.Path}: {reason}",
                "Run an access review: the data owner confirms Keep or Remove for every principal with access.", null);
            ob.Evidence["reason"] = reason;
            ob.Evidence["principals with access"] = c.Access.ObjectView(o.Path).Count.ToString();
            yield return ob;
        }
    }
}

public sealed class R06IndividualGrant : Rule
{
    public override string Id => "R06";
    public override string Name => "Access granted to individuals";
    public override Platform[] Platforms => Both;
    public override int BaseLikelihood => 2;
    public override string Controls => "ISO 5.15, 5.18 · CIS 6.8";
    public override string Rationale => "Grants to people instead of roles are invisible to joiner-mover-leaver processes and outlive job changes.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        var hits = new List<(FsObject, string)>();
        foreach (var o in c.Targets)
        {
            var s = c.D.SetOf(o);
            IEnumerable<PermissionEntry> named = c.P == Platform.Linux
                ? s.Entries.Where(e => e.Kind == EntryKind.User && !e.IsDefault)
                : s.Entries.Where(e => e.Kind == EntryKind.Allow && c.Introduced(o, e) && c.D.Principal(e.PrincipalId) is { Kind: PrincipalKind.User, Resolved: true });
            foreach (var e in named)
                if (!c.InBaseline(Id, o.Path, c.D.NameOf(e.PrincipalId)) && c.D.Principal(e.PrincipalId) is not null) hits.Add((o, e.PrincipalId));
        }
        foreach (var (top, aff, pid) in c.Topmost(hits))
        {
            var s = c.D.SetOf(top);
            var e = c.P == Platform.Linux ? s.Entries.First(x => x.Kind == EntryKind.User && !x.IsDefault && x.PrincipalId == pid) : s.Entries.First(x => x.Kind == EntryKind.Allow && x.PrincipalId == pid && c.Introduced(top, x));
            var name = c.D.NameOf(pid);
            var ob = New(c, TargetType.Object, top.Path, $"{name} is granted access to {top.Path} as an individual",
                "Put the person in a group that represents their role and grant the group instead.",
                c.P == Platform.Linux ? $"setfacl -x {Shell.Posix("u:" + name)} {Shell.Posix(top.Path)}" : RuleContext.DropEntry(top, e, "g", Shell.Pwsh(name)), pid);
            ob.Evidence["entry"] = c.P == Platform.Linux ? PosixAccess.Describe(c.D, e) : $"Allow {name} {FileRights.Describe(e.Bits)}";
            ob.AffectedCount = 1 + aff.Count;
            yield return ob;
        }
    }
}

public sealed partial class R07OrphanedPrincipal : Rule
{
    public override string Id => "R07";
    public override string Name => "Orphaned principal";
    public override Platform[] Platforms => Both;
    public override int BaseLikelihood => 2;
    public override string Controls => "ISO 5.18 · CIS 5.3";
    public override string Rationale => "Entries for deleted accounts cannot be reviewed, and on Linux a new account that reuses the ID silently inherits the access.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        var hits = new List<(FsObject, string)>();
        // missing IDs depend only on the permission set
        var memo = new Dictionary<string, string[]>();
        foreach (var o in c.Targets)
        {
            var mk = o.Depth == 0 ? o.SetHash + "|root" : o.SetHash;   // a root also answers for what it inherits
            if (!memo.TryGetValue(mk, out var missing)) memo[mk] = missing = Missing(c, o);
            if (missing.Length == 0 || c.InBaseline(Id, o.Path)) continue;
            foreach (var id in missing) hits.Add((o, id));
        }
        foreach (var (top, aff, id) in c.Topmost(hits))
        {
            var ob = New(c, TargetType.Object, top.Path, $"{top.Path} grants or belongs to a deleted account ({id})",
                c.P == Platform.Linux ? "Reassign ownership to a current account or group and remove entries for the missing ID before the ID is reused." : "Remove the entry for the unresolvable SID.",
                c.P == Platform.Linux
                    ? (id.StartsWith("uid:") ? $"setfacl -x u:{id[4..]} {Shell.Posix(top.Path)}   # or: chown <owner> {Shell.Posix(top.Path)}" : $"setfacl -x g:{id[4..]} {Shell.Posix(top.Path)}")
                    : $"icacls {Shell.Pwsh(top.Path)} /remove:g *{id}", id);
            ob.Evidence["missing id"] = id;
            ob.AffectedCount = 1 + aff.Count;
            ob.AffectedSample = aff.Take(5).Select(a => a.Path).ToList();
            yield return ob;
        }
    }
}

public sealed partial class R07OrphanedPrincipal
{
    private static string[] Missing(RuleContext c, FsObject o)
    {
        var s = c.D.SetOf(o);
        if (c.P == Platform.Linux)
            return new[] { s.OwnerId, s.GroupId }.Concat(s.Entries.Where(e => e.Kind is EntryKind.User or EntryKind.Group).Select(e => e.PrincipalId))
                   .Where(i => i is not null && c.D.Principal(i) is null).Distinct().ToArray()!;
        return s.Entries.Where(e => c.Introduced(o, e) && WellKnown.IsAccountDomainSid(e.PrincipalId) && (c.D.Principal(e.PrincipalId) is null || c.D.Principal(e.PrincipalId)!.Resolved == false))
                .Select(e => e.PrincipalId).Distinct().ToArray();
    }
}

public sealed class R08ExplicitDeny : Rule
{
    public override string Id => "R08";
    public override string Name => "Explicit deny entry";
    public override Platform[] Platforms => WindowsOnly;
    public override int BaseLikelihood => 2;
    public override string Controls => "ISO 5.15";
    public override string Rationale => "Deny entries make access hard to reason about and to review; prefer removing the grant.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        foreach (var o in c.Targets.Where(o => !o.IsCompatJunction))
            foreach (var e in c.D.SetOf(o).Entries.Where(e => e.Kind == EntryKind.Deny && c.Introduced(o, e)))
            {
                if (c.InBaseline(Id, o.Path)) continue;
                var name = c.D.NameOf(e.PrincipalId);
                var ob = New(c, TargetType.Object, o.Path, $"Explicit deny for {name} on {o.Path}",
                    "Replace the deny with a narrower allow: remove the group from the grant instead.", RuleContext.DropEntry(o, e, "d", Shell.Pwsh(name)), e.PrincipalId);
                ob.Evidence["ace"] = $"Deny {name} {FileRights.Describe(e.Bits)}";
                yield return ob;
            }
    }
}

public sealed class R09UnexpectedOwner : Rule
{
    public override string Id => "R09";
    public override string Name => "Unexpected owner";
    public override Platform[] Platforms => Both;
    public override int BaseLikelihood => 2;
    public override string Controls => "ISO 5.18 · CIS 3.3";
    public override string Rationale => "The owner can always change permissions, so ownership of sensitive data must sit with an administrative principal.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        var allowed = c.Cfg.AllowedOwners.For(c.P)
            .Select(n => c.P == Platform.Windows ? n : c.D.Principals.FirstOrDefault(p => p.Name == n && p.Kind == PrincipalKind.User)?.Id ?? n).ToHashSet();
        var hits = new List<(FsObject, string)>();
        foreach (var o in c.Targets.Where(o => c.Cls.IsSensitive(o.Path)))
        {
            var owner = c.D.SetOf(o).OwnerId;
            if (owner is null || allowed.Contains(owner) || c.InBaseline(Id, o.Path)) continue;
            hits.Add((o, owner));
        }
        foreach (var (top, aff, owner) in c.Topmost(hits))
        {
            var name = c.D.NameOf(owner);
            var ob = New(c, TargetType.Object, top.Path, $"{c.Cls.Of(top.Path)} {(top.IsDir ? "folder" : "file")} {top.Path} is owned by {name}",
                "Transfer ownership to an administrative principal; owners can change permissions regardless of the ACL.",
                c.P == Platform.Linux ? $"chown -R root {Shell.Posix(top.Path)}" : $"icacls {Shell.Pwsh(top.Path)} /setowner 'Administrators' /T", owner);
            ob.Evidence["owner"] = name;
            ob.AffectedCount = 1 + aff.Count;
            yield return ob;
        }
    }
}

public sealed class R10InheritanceBreak : Rule
{
    public override string Id => "R10";
    public override string Name => "Unplanned inheritance break";
    public override Platform[] Platforms => Both;
    public override int BaseLikelihood => 2;
    public override string Controls => "ISO 5.15";
    public override string Rationale => "A folder that stops inheriting drifts away from its parent's access model without anyone deciding it should.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        foreach (var o in c.Targets.Where(o => o.IsDir && o.ParentPath is not null && !o.IsCompatJunction))
        {
            if (c.D.Scan.Roots.Any(r => string.Equals(r, o.Path, StringComparison.OrdinalIgnoreCase))) continue;
            var parent = c.D.Get(o.ParentPath!);
            if (parent is null) continue;
            if (c.Cls.Of(o.Path) != c.Cls.Of(parent.Path)) continue;   // a classification change is an intended boundary
            if (c.Cfg.Boundaries.Any(b => string.Equals(b, o.Path, StringComparison.OrdinalIgnoreCase)) || c.InBaseline(Id, o.Path)) continue;
            var s = c.D.SetOf(o);
            var ps = c.D.SetOf(parent);
            if (c.P == Platform.Windows && s.Protected)
                yield return Make(c, o, "inheritance is disabled", $"icacls {Shell.Pwsh(o.Path)} /inheritance:e");
            else if (c.P == Platform.Linux && ps.HasDefaultAcl && !s.HasDefaultAcl && !parent.IsAncestor)
                yield return Make(c, o, "has no default ACL although its parent has one", $"getfacl --default {Shell.Posix(parent.Path)} | setfacl -d -M - {Shell.Posix(o.Path)}");
        }
    }

    private Observation Make(RuleContext c, FsObject o, string what, string fix)
    {
        var ob = New(c, TargetType.Object, o.Path, $"{o.Path} {what}",
            "Restore inheritance, or record the folder as an intended boundary in config/rules.json.", fix);
        ob.Evidence["parent"] = o.ParentPath!;
        ob.Evidence["classification"] = c.Cls.Of(o.Path).ToString();
        return ob;
    }
}
