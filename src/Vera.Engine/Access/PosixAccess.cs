using Vera.Core;

namespace Vera.Engine.Access;

/// <summary>Who the kernel sees: a user ID and every group ID the process would carry.</summary>
public sealed class PosixIdentity
{
    public string AccountId { get; init; } = "";
    public string Name { get; init; } = "";
    /// <summary>-1 for a synthetic "anyone" identity (matches only the other class or listed groups).</summary>
    public int Uid { get; init; } = -1;
    public HashSet<int> Gids { get; init; } = new();
    /// <summary>gid → "primary group" | "supplementary group", for the why-chain.</summary>
    public Dictionary<int, string> How { get; init; } = new();
    public Principal? Account { get; init; }

    public static PosixIdentity For(ScanData d, string accountId)
    {
        var p = d.Principal(accountId) ?? throw new ArgumentException($"Unknown account {accountId}");
        var uid = p.Uid ?? int.Parse(accountId.Split(':')[1]);
        var gids = new HashSet<int>();
        var how = new Dictionary<int, string>();
        if (p.Gid is { } pg) { gids.Add(pg); how[pg] = "primary group"; }
        foreach (var g in d.GroupsOf(accountId))
            if (g.StartsWith("gid:") && int.TryParse(g[4..], out var gid) && gids.Add(gid)) how[gid] = "supplementary group";
        return new PosixIdentity { AccountId = accountId, Name = p.Name, Uid = uid, Gids = gids, How = how, Account = p };
    }

    /// <summary>Anyone at all: no owner match, no named entries, optionally a set of broad groups.</summary>
    public static PosixIdentity Anyone(IEnumerable<int>? broadGids = null, string name = "anyone")
    {
        var gids = new HashSet<int>(broadGids ?? Array.Empty<int>());
        return new PosixIdentity { AccountId = "linux:other", Name = name, Uid = -1, Gids = gids, How = gids.ToDictionary(g => g, _ => "broad group") };
    }
}

public enum PosixClass { Owner, NamedUser, Group, Other, Root }

public sealed class ClassMatch
{
    public PosixClass Class { get; init; }
    public List<PermissionEntry> Entries { get; init; } = new();
    public uint Mask { get; init; } = 7;
    public bool MaskApplies { get; init; }
    public PermissionEntry? MaskEntry { get; init; }
    /// <summary>The ACL exists but its mask is empty: Linux ignores the ACL and checks the mode bits (fs/namei.c, acl_permission_check).</summary>
    public bool AclSkipped { get; init; }
}

/// <summary>
/// POSIX.1e access check as the Linux kernel performs it (acl(5), "ACCESS CHECK ALGORITHM"):
/// owner → named user (masked) → group class (masked, any matching entry; never falls through to other) → other.
/// Plus traversal of every ancestor, the sticky bit for deletes, root's DAC override,
/// read-only and noexec mounts, and the immutable / append-only attributes.
/// </summary>
public static class PosixAccess
{
    public const uint R = 4, W = 2, X = 1;

    public static int IdOf(string? id) => id is not null && id.Length > 4 && int.TryParse(id.AsSpan(4), out var n) ? n : int.MinValue;

    public static ClassMatch Match(PermissionSet s, PosixIdentity id)
    {
        var access = s.Entries.Where(e => !e.IsDefault).ToList();
        var maskE = access.FirstOrDefault(e => e.Kind == EntryKind.Mask);
        uint mask = maskE?.Bits ?? 7;
        var owner = IdOf(s.OwnerId);

        // Linux only consults the ACL when the mode's group bits (which hold the mask) are non-zero.
        // With an empty mask the kernel falls back to plain mode bits: owner, owning group (group bits = 0), other.
        // Named entries are then ignored entirely, so a named member who is not in the owning group gets other's bits.
        if (maskE is not null && maskE.Bits == 0)
        {
            if (id.Uid >= 0 && id.Uid == owner)
                return new ClassMatch { Class = PosixClass.Owner, Entries = access.Where(e => e.Kind == EntryKind.UserObj).ToList(), AclSkipped = true };
            if (id.Gids.Contains(IdOf(s.GroupId)))
                return new ClassMatch { Class = PosixClass.Group, Entries = { new PermissionEntry { Kind = EntryKind.GroupObj, PrincipalId = s.GroupId ?? "", Bits = 0 } }, AclSkipped = true };
            return new ClassMatch { Class = PosixClass.Other, Entries = access.Where(e => e.Kind == EntryKind.Other).ToList(), AclSkipped = true };
        }

        if (id.Uid >= 0 && id.Uid == owner)
            return new ClassMatch { Class = PosixClass.Owner, Entries = access.Where(e => e.Kind == EntryKind.UserObj).ToList() };

        if (id.Uid >= 0)
        {
            var named = access.FirstOrDefault(e => e.Kind == EntryKind.User && IdOf(e.PrincipalId) == id.Uid);
            if (named is not null)
                return new ClassMatch { Class = PosixClass.NamedUser, Entries = { named }, Mask = mask, MaskApplies = maskE is not null, MaskEntry = maskE };
        }

        var groupGid = IdOf(s.GroupId);
        var cands = new List<PermissionEntry>();
        if (id.Gids.Contains(groupGid)) cands.AddRange(access.Where(e => e.Kind == EntryKind.GroupObj));
        cands.AddRange(access.Where(e => e.Kind == EntryKind.Group && id.Gids.Contains(IdOf(e.PrincipalId))));
        if (cands.Count > 0)
            return new ClassMatch { Class = PosixClass.Group, Entries = cands, Mask = mask, MaskApplies = maskE is not null, MaskEntry = maskE };

        return new ClassMatch { Class = PosixClass.Other, Entries = access.Where(e => e.Kind == EntryKind.Other).ToList() };
    }

    /// <summary>True when one entry of the matched class grants every bit in <paramref name="want"/>.</summary>
    public static bool Grants(ClassMatch m, uint want, out PermissionEntry? decider)
    {
        decider = null;
        foreach (var e in m.Entries)
        {
            var eff = m.Class is PosixClass.NamedUser or PosixClass.Group ? e.Bits & m.Mask : e.Bits;
            if ((eff & want) == want) { decider = e; return true; }
        }
        decider = m.Entries.FirstOrDefault();
        return false;
    }

    public static uint Effective(ClassMatch m, PermissionEntry e) =>
        m.Class is PosixClass.NamedUser or PosixClass.Group ? e.Bits & m.Mask : e.Bits;

    public static AccessResult Evaluate(ScanData d, string accountId, string path) =>
        Evaluate(d, PosixIdentity.For(d, accountId), path);

    public static AccessResult Evaluate(ScanData d, PosixIdentity id, string path)
    {
        var res = new AccessResult { AccountId = id.AccountId, AccountName = id.Name, Path = path, Platform = Platform.Linux };
        var obj = d.Get(path);
        var rights = new[] { Right.Read, Right.Write, Right.Execute, Right.Delete, Right.ChangePermissions, Right.TakeOwnership };
        void All(bool allowed, string reason, List<string> chain, string? where = null)
        {
            foreach (var r in rights) res.Rights[r] = new AccessDecision { Right = r, Allowed = allowed, Reason = reason, Chain = new(chain), DecidingPath = where };
        }
        if (obj is null) { All(false, "Object not in scan", new()); res.Notes.Add("Object not found in this scan."); return res; }

        if (id.Account is { } acct)
        {
            if (acct.Locked) res.Notes.Add("Password is locked, but SSH keys, su from root and running processes still use this account's access.");
            if (acct.Expired) res.Notes.Add("Account is expired.");
            if (!acct.HasLoginShell) res.Notes.Add($"No login shell ({acct.Shell ?? "none"}); processes running as this account still have this access.");
        }
        if (d.Host.SelinuxMode is "enforcing") res.Notes.Add("SELinux is enforcing: results are DAC only.");

        var set = d.SetOf(obj);
        var mount = d.MountFor(path);
        bool ro = mount?.Has("ro") == true, noexec = mount?.Has("noexec") == true;
        bool immutable = (obj.Attributes & ObjAttr.Immutable) != 0, appendOnly = (obj.Attributes & ObjAttr.AppendOnly) != 0;
        var parent = obj.ParentPath is null ? null : d.Get(obj.ParentPath);

        // ── root ──
        if (id.Uid == 0)
        {
            var anyX = obj.IsDir || (set.Mode & 0b001_001_001) != 0;
            var chain = new List<string> { id.Name, "UID 0 bypasses permission checks (CAP_DAC_OVERRIDE)" };
            res.Rights[Right.Read] = new() { Right = Right.Read, Allowed = true, Reason = "root", Chain = chain };
            res.Rights[Right.Write] = new() { Right = Right.Write, Allowed = !ro && !immutable && !appendOnly, Reason = ro ? "read-only mount" : immutable ? "immutable attribute" : appendOnly ? "append-only attribute" : "root", Chain = chain };
            res.Rights[Right.Execute] = new() { Right = Right.Execute, Allowed = anyX && !(noexec && !obj.IsDir), Reason = anyX ? (noexec && !obj.IsDir ? "noexec mount" : "root, an execute bit is set") : "root still needs one execute bit on a file", Chain = chain };
            var pImm = parent is not null && (parent.Attributes & (ObjAttr.Immutable | ObjAttr.AppendOnly)) != 0;
            res.Rights[Right.Delete] = new() { Right = Right.Delete, Allowed = !ro && !immutable && !appendOnly && !pImm, Reason = pImm ? "parent folder is immutable or append-only" : "root", Chain = chain };
            res.Rights[Right.ChangePermissions] = new() { Right = Right.ChangePermissions, Allowed = !immutable && !ro, Reason = "root (CAP_FOWNER)", Chain = chain };
            res.Rights[Right.TakeOwnership] = new() { Right = Right.TakeOwnership, Allowed = !immutable && !ro, Reason = "root (CAP_CHOWN)", Chain = chain };
            res.Notes.Add("root bypasses permissions.");
            return res;
        }

        // ── traversal: every ancestor directory must grant search (x) ──
        foreach (var anc in d.Ancestors(obj).Reverse())
        {
            if (!anc.IsDir) continue;
            var am = Match(d.SetOf(anc), id);
            if (!Grants(am, X, out var dec))
            {
                var chain = Chain(d, id, am, dec, anc.Path, "search (x)");
                All(false, $"Cannot pass through {anc.Path}: no search (x) permission", chain, anc.Path);
                return res;
            }
        }
        if (obj.ParentPath is not null && d.Get(obj.ParentPath) is null)
            res.Notes.Add("Some parent folders were not recorded; traversal assumed.");

        var m = Match(set, id);

        // Read
        {
            var ok = Grants(m, R, out var dec);
            res.Rights[Right.Read] = Decide(d, id, m, dec, path, Right.Read, ok, "read (r)");
        }
        // Write: w on a file; w+x together on a folder
        {
            var want = obj.IsDir ? W | X : W;
            var ok = Grants(m, want, out var dec);
            var dcs = Decide(d, id, m, dec, path, Right.Write, ok, obj.IsDir ? "write and search (wx)" : "write (w)");
            if (ok && ro) { dcs.Allowed = false; dcs.Reason = $"Read-only mount at {mount!.Mountpoint}"; }
            else if (ok && immutable) { dcs.Allowed = false; dcs.Reason = "Immutable attribute blocks all writes, even root's"; }
            else if (ok && appendOnly) { dcs.Allowed = false; dcs.Reason = "Append-only attribute: appending allowed, overwriting not"; }
            res.Rights[Right.Write] = dcs;
        }
        // Execute (search on folders)
        {
            var ok = Grants(m, X, out var dec);
            var dcs = Decide(d, id, m, dec, path, Right.Execute, ok, obj.IsDir ? "search (x)" : "execute (x)");
            if (ok && noexec && !obj.IsDir) { dcs.Allowed = false; dcs.Reason = $"noexec mount at {mount!.Mountpoint}"; }
            res.Rights[Right.Execute] = dcs;
        }
        // Delete: w+x on the parent; sticky parent also needs ownership of the file or the parent
        if (parent is null)
            res.Rights[Right.Delete] = new() { Right = Right.Delete, Allowed = false, Reason = "Parent folder not in scan" };
        else
        {
            var ps = d.SetOf(parent);
            var pm = Match(ps, id);
            var ok = Grants(pm, W | X, out var dec);
            var dcs = Decide(d, id, pm, dec, parent.Path, Right.Delete, ok, "write and search (wx) on the parent folder");
            dcs.DecidingPath = parent.Path;
            if (ok && Modes.IsSticky(ps.Mode) && id.Uid != IdOf(set.OwnerId) && id.Uid != IdOf(ps.OwnerId))
            { dcs.Allowed = false; dcs.Reason = $"Sticky bit on {parent.Path}: only the file's owner or the folder's owner may delete"; }
            if (dcs.Allowed && (immutable || appendOnly || (parent.Attributes & (ObjAttr.Immutable | ObjAttr.AppendOnly)) != 0))
            { dcs.Allowed = false; dcs.Reason = "Immutable or append-only attribute blocks deletion"; }
            if (dcs.Allowed && ro) { dcs.Allowed = false; dcs.Reason = "Read-only mount"; }
            res.Rights[Right.Delete] = dcs;
        }
        // Change permissions: owner only. Take ownership: root only.
        var isOwner = id.Uid >= 0 && id.Uid == IdOf(set.OwnerId);
        res.Rights[Right.ChangePermissions] = new()
        {
            Right = Right.ChangePermissions, Allowed = isOwner && !immutable && !ro,
            Reason = isOwner ? (immutable ? "Immutable attribute" : "Owner may change permissions") : $"Only the owner ({d.NameOf(set.OwnerId)}) or root may change permissions",
            Chain = isOwner ? new() { id.Name, "owner of the object" } : new()
        };
        res.Rights[Right.TakeOwnership] = new() { Right = Right.TakeOwnership, Allowed = false, Reason = "Only root may change ownership (CAP_CHOWN)" };

        var sudoAll = d.SudoRules.Where(r => r.AllCommands && r.PrincipalIds.Contains(id.AccountId)).ToList();
        if (sudoAll.Count > 0) res.Notes.Add($"Can act as root through sudo ({sudoAll[0].Key}).");
        return res;
    }

    private static AccessDecision Decide(ScanData d, PosixIdentity id, ClassMatch m, PermissionEntry? dec, string path, Right right, bool ok, string what)
    {
        var chain = Chain(d, id, m, dec, path, what);
        string reason;
        if (ok) reason = m.Class switch
        {
            PosixClass.Owner => $"Owner entry grants {what}",
            PosixClass.NamedUser => $"Named user entry grants {what}",
            PosixClass.Group => $"Group entry {Describe(d, dec!)} grants {what}",
            _ => $"Other entry grants {what}"
        };
        else
        {
            var masked = dec is not null && m.MaskApplies && (dec.Bits & ~m.Mask & 7) != 0 && (Wanted(what) & dec.Bits) == Wanted(what);
            reason = m.Class switch
            {
                PosixClass.Owner => $"Owner entry does not grant {what}",
                PosixClass.NamedUser when masked => $"Named user entry would grant {what}, but the mask {Modes.Rwx(m.Mask)} removes it",
                PosixClass.NamedUser => $"Named user entry does not grant {what}",
                PosixClass.Group when masked => $"Group entry {Describe(d, dec!)} would grant {what}, but the mask {Modes.Rwx(m.Mask)} removes it; other is not consulted",
                PosixClass.Group => $"No matching group entry grants {what}; other is not consulted",
                _ => $"Other entry does not grant {what}"
            };
        }
        return new AccessDecision { Right = right, Allowed = ok, Reason = reason, Chain = chain, Decider = dec, DecidingPath = path };
    }

    private static uint Wanted(string what) => what.StartsWith("read") ? R : what.StartsWith("write and") ? W | X : what.StartsWith("write") ? W : X;

    private static string N(ScanData d, string id)
    {
        var n = d.NameOf(id);
        return n == id && (id.StartsWith("uid:") || id.StartsWith("gid:")) ? id[4..] : n;   // unknown IDs print numerically, as getfacl does
    }

    public static string Describe(ScanData d, PermissionEntry e) => e.Kind switch
    {
        EntryKind.UserObj => $"user::{Modes.Rwx(e.Bits)}",
        EntryKind.User => $"user:{N(d, e.PrincipalId)}:{Modes.Rwx(e.Bits)}",
        EntryKind.GroupObj => $"group::{Modes.Rwx(e.Bits)}",
        EntryKind.Group => $"group:{N(d, e.PrincipalId)}:{Modes.Rwx(e.Bits)}",
        EntryKind.Mask => $"mask::{Modes.Rwx(e.Bits)}",
        EntryKind.Other => $"other::{Modes.Rwx(e.Bits)}",
        _ => e.Kind.ToString()
    };

    private static List<string> Chain(ScanData d, PosixIdentity id, ClassMatch m, PermissionEntry? dec, string path, string what)
    {
        var c = new List<string> { id.Name };
        switch (m.Class)
        {
            case PosixClass.Owner: c.Add($"owner of {path}"); break;
            case PosixClass.NamedUser: break;
            case PosixClass.Group:
                if (dec is not null)
                {
                    var gid = dec.Kind == EntryKind.GroupObj ? IdOf(d.SetOf(d.Get(path)!).GroupId) : IdOf(dec.PrincipalId);
                    var how = id.How.TryGetValue(gid, out var h) ? h : "group";
                    c.Add($"{how} {d.NameOf("gid:" + gid)}" + (dec.Kind == EntryKind.GroupObj ? " (owning group)" : ""));
                }
                break;
            case PosixClass.Other: c.Add("not the owner, no named entry, no matching group"); break;
        }
        if (m.AclSkipped) c.Add("mask is empty, so Linux ignores the ACL and uses the mode bits");
        if (dec is not null) c.Add($"entry {Describe(d, dec)}");
        if (m.MaskApplies && m.MaskEntry is not null) c.Add($"masked to {Modes.Rwx(dec is null ? m.Mask : dec.Bits & m.Mask)}");
        return c;
    }
}
