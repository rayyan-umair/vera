using Vera.Core;

namespace Vera.Engine.Access;

public static class FileRights
{
    public const uint ReadData = 0x1, WriteData = 0x2, AppendData = 0x4, ReadEa = 0x8, WriteEa = 0x10, Execute = 0x20,
        DeleteChild = 0x40, ReadAttributes = 0x80, WriteAttributes = 0x100, Delete = 0x10000, ReadControl = 0x20000,
        WriteDac = 0x40000, WriteOwner = 0x80000, Synchronize = 0x100000, AccessSystemSecurity = 0x1000000,
        GenericAll = 0x10000000, GenericExecute = 0x20000000, GenericWrite = 0x40000000, GenericRead = 0x80000000;

    public const uint FileGenericRead = 0x120089, FileGenericWrite = 0x120116, FileGenericExecute = 0x1200A0, FileAllAccess = 0x1F01FF;

    public const uint ReadRight = ReadData | ReadEa | ReadAttributes | ReadControl;
    public const uint WriteRight = WriteData | AppendData | WriteEa | WriteAttributes;
    public const uint ModifyRight = ReadRight | WriteRight | Execute | Delete;

    /// <summary>Write-class: anything that lets a principal change content, delete, or change who has access.</summary>
    public const uint WriteClass = WriteData | AppendData | WriteAttributes | Delete | DeleteChild | WriteDac | WriteOwner | GenericWrite | GenericAll;

    public const uint ShareRead = 0x1200A9, ShareChange = 0x1301BF, ShareFull = 0x1F01FF;

    public const uint GenericBits = GenericRead | GenericWrite | GenericExecute | GenericAll;

    /// <summary>What a generic right becomes when Windows maps it (inheritance, or the request side). An ACE that applies keeps its bits unmapped.</summary>
    public static uint MapGeneric(uint m)
    {
        if ((m & GenericRead) != 0) m |= FileGenericRead;
        if ((m & GenericWrite) != 0) m |= FileGenericWrite;
        if ((m & GenericExecute) != 0) m |= FileGenericExecute;
        if ((m & GenericAll) != 0) m |= FileAllAccess;
        return m & ~(GenericRead | GenericWrite | GenericExecute | GenericAll);
    }

    public static string Describe(uint m)
    {
        m = MapGeneric(m);
        if ((m & FileAllAccess) == FileAllAccess) return "Full Control";
        if ((m & (ModifyRight | Synchronize)) == (ModifyRight | Synchronize) || (m & ModifyRight) == ModifyRight) return "Modify";
        var parts = new List<string>();
        if ((m & (ReadRight | Execute)) == (ReadRight | Execute)) parts.Add("Read & Execute");
        else if ((m & ReadRight) == ReadRight) parts.Add("Read");
        if ((m & WriteRight) == WriteRight) parts.Add("Write");
        else if ((m & (WriteData | AppendData)) != 0) parts.Add("Create files/folders");
        if ((m & Delete) != 0) parts.Add("Delete");
        if ((m & DeleteChild) != 0) parts.Add("Delete subfolders and files");
        if ((m & WriteDac) != 0) parts.Add("Change permissions");
        if ((m & WriteOwner) != 0) parts.Add("Take ownership");
        return parts.Count == 0 ? $"0x{m:X}" : string.Join(", ", parts);
    }

    public static string DescribeShare(uint m) =>
        (m & ShareFull) == ShareFull ? "Full Control" : (m & ShareChange) == ShareChange ? "Change" : (m & ShareRead) == ShareRead ? "Read" : $"0x{m:X}";
}

/// <summary>A Windows access token approximation: the user's SID, every group reached through nesting, and well-known SIDs.</summary>
public sealed class WinIdentity
{
    public string UserSid { get; init; } = "";
    public string Name { get; init; } = "";
    public HashSet<string> Sids { get; init; } = new();
    /// <summary>For the why-chain: each SID → the SID it was reached from.</summary>
    public Dictionary<string, string?> Via { get; init; } = new();
    public bool Network { get; init; }
    public Principal? Account { get; init; }

    public static WinIdentity For(ScanData d, string userSid, bool network)
    {
        var via = new Dictionary<string, string?>();
        var q = new Queue<string>();
        void Seed(string s, string? from) { if (!via.ContainsKey(s)) { via[s] = from; q.Enqueue(s); } }
        Seed(userSid, null);
        Seed(WellKnown.Everyone, null);
        Seed(WellKnown.AuthenticatedUsers, null);
        Seed(network ? WellKnown.Network : WellKnown.Interactive, null);
        while (q.Count > 0)
        {
            var s = q.Dequeue();
            foreach (var g in d.GroupsOf(s)) Seed(g, s);
        }
        return new WinIdentity { UserSid = userSid, Name = d.NameOf(userSid), Sids = via.Keys.ToHashSet(), Via = via, Network = network, Account = d.Principal(userSid) };
    }

    /// <summary>A synthetic identity holding only the given SIDs (used for "what can Everyone do").</summary>
    public static WinIdentity Only(ScanData d, string name, params string[] sids)
    {
        var via = new Dictionary<string, string?>();
        var q = new Queue<string>();
        foreach (var s in sids) { via[s] = null; q.Enqueue(s); }
        while (q.Count > 0) { var s = q.Dequeue(); foreach (var g in d.GroupsOf(s)) if (!via.ContainsKey(g)) { via[g] = s; q.Enqueue(g); } }
        return new WinIdentity { UserSid = sids[0], Name = name, Sids = via.Keys.ToHashSet(), Via = via };
    }

    public List<string> PathTo(ScanData d, string sid)
    {
        var chain = new List<string>();
        string? cur = sid;
        var guard = 0;
        while (cur is not null && guard++ < 64) { chain.Add(d.NameOf(cur)); cur = Via.TryGetValue(cur, out var v) ? v : null; }
        chain.Reverse();
        if (chain.Count == 0 || chain[0] != Name) chain.Insert(0, Name);
        return chain.Distinct().ToList();
    }
}

public sealed class WinEval
{
    public uint Granted;
    public uint Denied;
    public readonly PermissionEntry?[] Decider = new PermissionEntry?[32];
    public bool OwnerImplicit;
    public bool NullDacl;
    public bool Has(uint bits) => (Granted & bits) == bits;
}

/// <summary>
/// Windows AccessCheck as specified in section 7.1: owner rights, then the DACL in stored order,
/// skipping inherit-only ACEs; deny settles bits not yet granted, allow grants bits not yet denied;
/// undecided bits are denied. Shares are intersected in Network mode.
/// </summary>
public static class WindowsAccess
{
    public static WinEval EvaluateSet(PermissionSet s, WinIdentity id, uint want = 0xFFFFFFFF, bool share = false)
    {
        var ev = new WinEval();
        if (s.NullDacl) { ev.Granted = want; ev.NullDacl = true; return ev; }

        var ownerMatch = s.OwnerId is not null && id.Sids.Contains(s.OwnerId);
        if (!share && ownerMatch && !s.Entries.Any(e => e.PrincipalId == WellKnown.OwnerRights && (e.Flags & AceFlags.InheritOnly) == 0))
        {
            ev.Granted |= (FileRights.ReadControl | FileRights.WriteDac) & want;
            ev.OwnerImplicit = true;
        }
        foreach (var e in s.Entries)
        {
            if (e.Kind is not (EntryKind.Allow or EntryKind.Deny)) continue;
            if ((e.Flags & AceFlags.InheritOnly) != 0) continue;
            var applies = id.Sids.Contains(e.PrincipalId) || (e.PrincipalId == WellKnown.OwnerRights && ownerMatch);
            if (!applies) continue;
            // Windows' access check does not map GENERIC_* bits in an ACE (MS-DTYP 2.4.3): they only mean something
            // when the ACE is inherited, and inheritance maps them. On an ACE that applies here they grant nothing.
            var mask = e.Bits & ~FileRights.GenericBits & want;
            if (e.Kind == EntryKind.Deny)
            {
                var d = mask & ~ev.Granted & ~ev.Denied;
                ev.Denied |= d;
                Mark(ev, d, e);
            }
            else
            {
                var g = mask & ~ev.Denied & ~ev.Granted;
                ev.Granted |= g;
                Mark(ev, g, e);
            }
        }
        return ev;
    }

    private static void Mark(WinEval ev, uint bits, PermissionEntry e)
    {
        for (var i = 0; i < 32; i++) if ((bits & (1u << i)) != 0) ev.Decider[i] ??= e;
    }

    public static readonly (Right right, uint bits)[] RightBits =
    {
        (Right.Read, FileRights.ReadRight), (Right.Write, FileRights.WriteRight), (Right.Modify, FileRights.ModifyRight),
        (Right.Delete, FileRights.Delete), (Right.ChangePermissions, FileRights.WriteDac), (Right.TakeOwnership, FileRights.WriteOwner)
    };

    public static AccessResult Evaluate(ScanData d, string userSid, string path, bool network) =>
        Evaluate(d, WinIdentity.For(d, userSid, network), path);

    public static AccessResult Evaluate(ScanData d, WinIdentity id, string path)
    {
        var res = new AccessResult { AccountId = id.UserSid, AccountName = id.Name, Path = path, Platform = Platform.Windows, Mode = id.Network ? "Network" : "Local" };
        var obj = d.Get(path);
        if (obj is null) { res.Notes.Add("Object not found in this scan."); return res; }
        if (id.Account is { Enabled: false } || id.Account?.Locked == true)
        {
            foreach (var (r, _) in RightBits) res.Rights[r] = new AccessDecision { Right = r, Allowed = false, Reason = "Account is disabled or locked" };
            res.Notes.Add("Disabled or locked accounts get no access.");
            return res;
        }
        // a domain account can hold access through domain groups, and those memberships are not in a local scan
        if (id.Account is { Kind: PrincipalKind.User } acct && WellKnown.IsAccountDomainSid(acct.Id) && !acct.Name.StartsWith(d.Host.Name + "\\", StringComparison.OrdinalIgnoreCase)
            && d.Principals.Any(p => d.IsUnexpandedGroup(p.Id)))
            res.Notes.Add("This is a domain account, and domain group membership was not read: it may also get access through a domain group named in the permissions.");
        var set = d.SetOf(obj);
        if (!set.Canonical) res.Notes.Add("The DACL is not in canonical order; evaluated in stored order, as Windows does.");
        if (set.NullDacl) res.Notes.Add("No DACL: everyone has full access.");

        var ev = EvaluateSet(set, id);
        WinEval? shareEv = null;
        ShareInfo? viaShare = null;
        if (id.Network)
        {
            viaShare = d.Shares.Where(s => s.Protocol == ShareProtocol.Smb && s.SetHash is not null && PathUtil.IsUnderOrEqual(path, s.LocalPath, Platform.Windows))
                               .OrderByDescending(s => s.LocalPath.Length).FirstOrDefault();
            if (viaShare is null) res.Notes.Add("Network mode: no share exposes this path, so it is not reachable over the network.");
            else
            {
                shareEv = EvaluateSet(d.Sets[viaShare.SetHash!], id, share: true);
                res.Notes.Add($"Network access through share {viaShare.Name}: share and NTFS permissions are intersected.");
            }
        }
        else res.Notes.Add("Local mode: share permissions do not apply to local logons.");

        foreach (var (right, bits) in RightBits)
        {
            var dec = Decide(d, id, obj, set, ev, bits, right);
            if (right == Right.Delete && !dec.Allowed && obj.ParentPath is { } pp && d.Get(pp) is { } parent)
            {
                var pev = EvaluateSet(d.SetOf(parent), id);
                if (pev.Has(FileRights.DeleteChild))
                {
                    var e = pev.Decider[6];
                    dec = new AccessDecision
                    {
                        Right = Right.Delete, Allowed = true, Reason = "Delete subfolders and files on the parent folder",
                        Decider = e, DecidingPath = parent.Path, Chain = ChainFor(d, id, e, parent)
                    };
                }
            }
            if (id.Network)
            {
                if (viaShare is null) { dec.Allowed = false; dec.Reason = "Not shared"; }
                else if (shareEv is not null && dec.Allowed && !shareEv.Has(bits & FileRights.FileAllAccess))
                {
                    dec.Allowed = false;
                    dec.Reason = $"Allowed by NTFS but not by share {viaShare.Name} permissions";
                }
            }
            res.Rights[right] = dec;
        }

        if (id.Sids.Contains(WellKnown.Administrators) || id.Sids.Contains(WellKnown.BackupOperators))
            res.Notes.Add("Member of Administrators or Backup Operators: privileges such as take-ownership and backup can bypass the DACL (reported, not computed).");
        return res;
    }

    private static AccessDecision Decide(ScanData d, WinIdentity id, FsObject obj, PermissionSet set, WinEval ev, uint bits, Right right)
    {
        if (ev.NullDacl) return new AccessDecision { Right = right, Allowed = true, Reason = "No DACL", Chain = new() { id.Name, "no DACL" } };
        if (ev.Has(bits))
        {
            // the ACE that granted most of this right's bits
            var dec = Enumerable.Range(0, 32).Where(i => (bits & (1u << i)) != 0).Select(i => ev.Decider[i])
                                .Where(e => e is not null).GroupBy(e => e!).OrderByDescending(g => g.Count()).FirstOrDefault()?.Key;
            if (dec is null && ev.OwnerImplicit)
                return new AccessDecision { Right = right, Allowed = true, Reason = "Implicit owner rights", Chain = new() { id.Name, $"owner of {obj.Path}" } };
            var from = InheritedFrom(d, obj, dec);
            return new AccessDecision
            {
                Right = right, Allowed = true, Decider = dec, DecidingPath = from ?? obj.Path,
                Reason = dec is null ? "Granted" : $"Allow {FileRights.Describe(dec.Bits)} for {d.NameOf(dec.PrincipalId)}" + (dec.IsInherited ? $", inherited from {from ?? "a parent"}" : ", explicit"),
                Chain = ChainFor(d, id, dec, d.Get(from ?? obj.Path) ?? obj)
            };
        }
        var missing = bits & ~ev.Granted;
        for (var i = 0; i < 32; i++)
            if ((missing & (1u << i)) != 0 && (ev.Denied & (1u << i)) != 0)
            {
                var e = ev.Decider[i]!;
                var from = InheritedFrom(d, obj, e);
                return new AccessDecision
                {
                    Right = right, Allowed = false, Decider = e, DecidingPath = from ?? obj.Path,
                    Reason = $"Denied by deny ACE for {d.NameOf(e.PrincipalId)}" + (e.IsInherited ? $", inherited from {from ?? "a parent"}" : ""),
                    Chain = ChainFor(d, id, e, d.Get(from ?? obj.Path) ?? obj)
                };
            }
        // Nothing grants it and nothing denies it. Say what the account does have here, and why that falls short.
        var what = right switch
        {
            Right.ChangePermissions => "changing permissions",
            Right.TakeOwnership => "taking ownership",
            Right.Delete => "deleting",
            Right.Write => "writing",
            Right.Execute => "running or traversing",
            Right.Modify => "modifying",
            _ => "reading"
        };
        var best = Enumerable.Range(0, 32).Where(i => (ev.Granted & (1u << i)) != 0).Select(i => ev.Decider[i])
                             .Where(e => e is not null && e.Kind != EntryKind.Deny).GroupBy(e => e!).OrderByDescending(g => g.Count()).FirstOrDefault()?.Key;
        if (best is null)
            return new AccessDecision
            {
                Right = right, Allowed = false, DecidingPath = obj.Path, Chain = new() { id.Name, "no permission entry on this object applies" },
                Reason = $"No permission entry on {obj.Path} applies to {id.Name} or any group it belongs to, and Windows denies whatever no entry grants."
            };
        var bestFrom = InheritedFrom(d, obj, best);
        var chain = ChainFor(d, id, best, d.Get(bestFrom ?? obj.Path) ?? obj);
        chain.Add($"{FileRights.Describe(best.Bits)} does not include {what}");
        return new AccessDecision
        {
            Right = right, Allowed = false, Decider = best, DecidingPath = bestFrom ?? obj.Path, Chain = chain,
            Reason = $"The most {id.Name} gets here is {FileRights.Describe(best.Bits)}, through {d.NameOf(best.PrincipalId)}" +
                     (best.IsInherited ? $" (inherited from {bestFrom ?? "a parent"})" : " (explicit)") +
                     $". That does not include {what}, no other entry grants it, and Windows denies whatever no entry grants."
        };
    }

    private static List<string> ChainFor(ScanData d, WinIdentity id, PermissionEntry? e, FsObject at)
    {
        if (e is null) return new() { id.Name };
        var c = id.PathTo(d, e.PrincipalId == WellKnown.OwnerRights ? id.UserSid : e.PrincipalId);
        c.Add($"{(e.Kind == EntryKind.Deny ? "Deny" : "Allow")} {FileRights.Describe(e.Bits)}" + (e.IsInherited ? $" (inherited from {at.Path})" : $" (explicit on {at.Path})"));
        return c;
    }

    /// <summary>
    /// The nearest ancestor holding an explicit, inheritable ACE for the same principal and kind with the same rights.
    /// Mirrors GetInheritanceSource without calling the OS.
    /// </summary>
    public static string? InheritedFrom(ScanData d, FsObject obj, PermissionEntry? e)
    {
        if (e is null || !e.IsInherited) return null;
        foreach (var a in d.Ancestors(obj))
        {
            var s = d.SetOf(a);
            var match = s.Entries.FirstOrDefault(x => !x.IsInherited && x.PrincipalId == e.PrincipalId && x.Kind == e.Kind &&
                                                     (x.Flags & (AceFlags.ContainerInherit | AceFlags.ObjectInherit)) != 0 &&
                                                     FileRights.MapGeneric(x.Bits) == FileRights.MapGeneric(e.Bits));
            if (match is not null) return a.Path;
            if (s.Protected) return null;
        }
        return null;
    }
}
