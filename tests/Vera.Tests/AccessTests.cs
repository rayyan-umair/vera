using Vera.Collect.Windows;
using Vera.Core;
using Vera.Engine.Access;

namespace Vera.Tests;

public static class PosixAccessTests
{
    private static LinuxScan Base() => new LinuxScan()
        .User("john", 1001, 1001, 2000).User("sarah", 1002, 1002, 2001).User("eve", 1003, 1003)
        .Group("john", 1001).Group("sarah", 1002).Group("eve", 1003).Group("finance", 2000).Group("hr", 2001)
        .Dir("/srv", "0755", 0, 0);

    [Test]
    public static void Owner_class_stops_even_when_other_would_allow_more()
    {
        var s = Base().File("/srv/f", "0047", 1001, 1001);   // owner ---, group r--, other rwx
        var r = PosixAccess.Evaluate(s.D, "uid:1001", "/srv/f");
        Assert.False(r.Allowed(Right.Read), "owner with --- must not read although other has rwx");
        Assert.Contains("Owner entry", r.Rights[Right.Read].Reason);
    }

    [Test]
    public static void Group_class_never_falls_through_to_other()
    {
        var s = Base().File("/srv/f", "0604", 0, 2000);      // group --- , other r--
        var r = PosixAccess.Evaluate(s.D, "uid:1001", "/srv/f");
        Assert.False(r.Allowed(Right.Read), "member of the owning group must not get other's read");
        Assert.Contains("other is not consulted", r.Rights[Right.Read].Reason);
        Assert.True(PosixAccess.Evaluate(s.D, "uid:1003", "/srv/f").Allowed(Right.Read), "non-member gets other");
    }

    [Test]
    public static void Mask_limits_named_group_and_why_chain_names_it()
    {
        var s = Base().Dir("/srv/payroll", "0750", 0, 0, "user::rwx,group::r-x,group:2000:rwx,mask::r-x,other::---");
        var r = PosixAccess.Evaluate(s.D, "uid:1001", "/srv/payroll");
        Assert.True(r.Allowed(Right.Read));
        Assert.False(r.Allowed(Right.Write));
        Assert.Contains("mask r-x removes it", r.Rights[Right.Write].Reason);
        Assert.Contains("supplementary group finance", string.Join(" → ", r.Rights[Right.Read].Chain));
    }

    [Test]
    public static void Named_user_beats_group_and_is_masked()
    {
        var s = Base().File("/srv/f", "0660", 0, 2000, "user::rw-,user:1001:r--,group::rw-,mask::rw-,other::---");
        var r = PosixAccess.Evaluate(s.D, "uid:1001", "/srv/f");
        Assert.True(r.Allowed(Right.Read));
        Assert.False(r.Allowed(Right.Write), "named user entry (r--) decides; group rw- is not consulted");
    }

    [Test]
    public static void Any_matching_group_entry_grants()
    {
        var s = Base().User("both", 1004, 1004, 2000, 2001).Group("both", 1004)
            .File("/srv/f", "0640", 0, 2000, "user::rw-,group::---,group:2001:rw-,mask::rw-,other::---");
        Assert.True(PosixAccess.Evaluate(s.D, "uid:1004", "/srv/f").Allowed(Right.Write), "second matching group grants");
    }

    [Test]
    public static void Traversal_blocked_by_parent_without_search()
    {
        var s = Base().Dir("/srv/locked", "0700", 0, 0).File("/srv/locked/open.txt", "0666", 0, 0);
        var r = PosixAccess.Evaluate(s.D, "uid:1001", "/srv/locked/open.txt");
        Assert.False(r.Allowed(Right.Read));
        Assert.Equal("/srv/locked", r.Rights[Right.Read].DecidingPath);
    }

    [Test]
    public static void Sticky_folder_only_owner_may_delete()
    {
        var s = Base().Dir("/srv/tmp", "1777", 0, 0).File("/srv/tmp/a", "0666", 1002, 1002);
        Assert.False(PosixAccess.Evaluate(s.D, "uid:1001", "/srv/tmp/a").Allowed(Right.Delete), "sticky bit blocks john");
        Assert.True(PosixAccess.Evaluate(s.D, "uid:1002", "/srv/tmp/a").Allowed(Right.Delete), "owner may delete");
    }

    [Test]
    public static void Folder_write_needs_write_and_search_together()
    {
        var s = Base().Dir("/srv/d", "0752", 0, 0);   // other -w-
        Assert.False(PosixAccess.Evaluate(s.D, "uid:1003", "/srv/d").Allowed(Right.Write), "w without x cannot create entries");
    }

    [Test]
    public static void Root_bypasses_but_not_immutable_or_readonly_mount()
    {
        var s = Base().File("/srv/f", "0000", 1001, 1001).File("/srv/i", "0644", 0, 0, attrs: ObjAttr.Immutable);
        s.D.Mounts.Add(new MountInfo { Mountpoint = "/srv/ro", FsType = "ext4", Options = new() { "ro" } });
        s.Dir("/srv/ro", "0777", 0, 0).File("/srv/ro/x", "0666", 0, 0);
        Assert.True(PosixAccess.Evaluate(s.D, "uid:0", "/srv/f").Allowed(Right.Read));
        Assert.False(PosixAccess.Evaluate(s.D, "uid:0", "/srv/f").Allowed(Right.Execute), "root needs one x bit to execute a file");
        Assert.False(PosixAccess.Evaluate(s.D, "uid:0", "/srv/i").Allowed(Right.Write), "immutable blocks root");
        Assert.False(PosixAccess.Evaluate(s.D, "uid:1001", "/srv/ro/x").Allowed(Right.Write), "read-only mount");
    }

    [Test]
    public static void Only_owner_changes_permissions()
    {
        var s = Base().File("/srv/f", "0777", 1001, 1001);
        Assert.True(PosixAccess.Evaluate(s.D, "uid:1001", "/srv/f").Allowed(Right.ChangePermissions));
        Assert.False(PosixAccess.Evaluate(s.D, "uid:1002", "/srv/f").Allowed(Right.ChangePermissions));
        Assert.False(PosixAccess.Evaluate(s.D, "uid:1001", "/srv/f").Allowed(Right.TakeOwnership));
    }

    [Test]
    public static void Object_view_lists_ssh_key_holders()
    {
        var s = Base().File("/srv/f", "0640", 1001, 2000);
        s.D.SshKeys.Add(new SshKey { AccountId = "uid:1001", File = "/home/john/.ssh/authorized_keys", KeyType = "ssh-ed25519", Fingerprint = "SHA256:abcdefghijklmnopqrstuvwxyz0123456789", Comment = "john@laptop" });
        var v = new AccessService(s.D).ObjectView("/srv/f");
        Assert.True(v.Any(p => p.Kind == "ssh-key" && p.How.Contains("act as john")), "key holder listed");
    }
}

public static class WindowsAccessTests
{
    private const string D = "S-1-5-21-1-2-3";
    private static ScanData Scan(params (string path, string sddl)[] objs)
    {
        var d = new ScanData
        {
            Host = new HostInfo { Id = "w", Name = "w", Platform = Platform.Windows },
            Scan = new ScanInfo { Id = "s", Roots = new() { @"C:\" }, Elevated = true },
            Principals = new()
            {
                new() { Id = $"{D}-1001", Name = "W\\John", Kind = PrincipalKind.User }, new() { Id = $"{D}-1100", Name = "W\\Finance", Kind = PrincipalKind.Group },
                new() { Id = $"{D}-1101", Name = "W\\Payroll", Kind = PrincipalKind.Group }, new() { Id = $"{D}-1002", Name = "W\\Off", Kind = PrincipalKind.User, Enabled = false }
            },
            Memberships = new() { new() { GroupId = $"{D}-1100", MemberId = $"{D}-1001" }, new() { GroupId = $"{D}-1101", MemberId = $"{D}-1100" } }
        };
        foreach (var (p, sddl) in objs)
        {
            var s = Descriptor.FromSddl(sddl);
            d.Sets.TryAdd(s.Hash, s);
            d.Objects.Add(new FsObject { Path = p, ParentPath = PathUtil.Parent(p), Type = p.EndsWith(".txt") ? ObjectType.File : ObjectType.Directory, SetHash = s.Hash });
        }
        d.Reindex();
        return d;
    }

    private static readonly string John = $"{D}-1001";

    [Test]
    public static void Deny_before_allow_and_nested_why_chain()
    {
        var d = Scan((@"C:\", "O:BAD:(A;;FA;;;BA)"), (@"C:\P", $"O:BAD:(D;;0x2;;;{D}-1100)(A;;0x1301bf;;;{D}-1101)"));
        var r = WindowsAccess.Evaluate(d, John, @"C:\P", false);
        Assert.True(r.Allowed(Right.Read));
        Assert.False(r.Allowed(Right.Write), "deny on WriteData via Finance");
        Assert.Equal("W\\John → W\\Finance → W\\Payroll → Allow Modify (explicit on C:\\P)", string.Join(" → ", r.Rights[Right.Read].Chain));
    }

    [Test]
    public static void Stored_order_is_honoured_when_not_canonical()
    {
        var d = Scan((@"C:\", "O:BAD:(A;;FA;;;BA)"), (@"C:\P", $"O:BAD:(A;;0x1301bf;;;{D}-1100)(D;;0x1301bf;;;{John})"));
        Assert.False(d.SetOf(d.Get(@"C:\P")!).Canonical, "allow before deny is non-canonical");
        Assert.True(WindowsAccess.Evaluate(d, John, @"C:\P", false).Allowed(Right.Write), "the earlier allow settles the bits");
    }

    [Test]
    public static void Inherit_only_aces_do_not_apply()
    {
        var d = Scan((@"C:\", "O:BAD:(A;;FA;;;BA)"), (@"C:\P", $"O:BAD:(A;OICIIO;FA;;;{John})"));
        Assert.False(WindowsAccess.Evaluate(d, John, @"C:\P", false).Allowed(Right.Read));
    }

    [Test]
    public static void Owner_gets_read_control_and_write_dac_unless_owner_rights_ace()
    {
        var d = Scan((@"C:\", "O:BAD:(A;;FA;;;BA)"), (@"C:\P", $"O:{John}D:"), (@"C:\Q", $"O:{John}D:(A;;0x1200a9;;;OW)"));
        Assert.True(WindowsAccess.Evaluate(d, John, @"C:\P", false).Allowed(Right.ChangePermissions), "implicit owner rights");
        Assert.False(WindowsAccess.Evaluate(d, John, @"C:\Q", false).Allowed(Right.ChangePermissions), "OWNER RIGHTS replaces the implicit grant");
        Assert.True(WindowsAccess.Evaluate(d, John, @"C:\Q", false).Allowed(Right.Read));
    }

    [Test]
    public static void Null_dacl_grants_everything_and_empty_dacl_nothing()
    {
        var d = Scan((@"C:\", "O:BAD:(A;;FA;;;BA)"), (@"C:\N", "O:BAD:NO_ACCESS_CONTROL"), (@"C:\E", "O:BAD:"));
        Assert.True(WindowsAccess.Evaluate(d, John, @"C:\N", false).Allowed(Right.Modify));
        Assert.False(WindowsAccess.Evaluate(d, John, @"C:\E", false).Allowed(Right.Read));
    }

    [Test]
    public static void Delete_through_parent_delete_child()
    {
        var d = Scan((@"C:\", "O:BAD:(A;;FA;;;BA)"), (@"C:\P", $"O:BAD:(A;;0x40;;;{John})"), (@"C:\P\a.txt", "O:BAD:(A;;FA;;;BA)"));
        var r = WindowsAccess.Evaluate(d, John, @"C:\P\a.txt", false);
        Assert.True(r.Allowed(Right.Delete));
        Assert.Equal(@"C:\P", r.Rights[Right.Delete].DecidingPath);
    }

    [Test]
    public static void Generic_rights_on_an_applying_ace_grant_nothing()
    {
        // Windows maps GENERIC_ALL only when an ACE is inherited; on the object itself the bit is ignored (MS-DTYP 2.4.3).
        // Found by the Authz oracle on Windows CI.
        var d = Scan((@"C:\", "O:BAD:(A;;FA;;;BA)"), (@"C:\P", $"O:BAD:(A;;GA;;;{John})"), (@"C:\Q", $"O:BAD:(A;;GA;;;{John})(A;;FA;;;{John})"));
        Assert.False(WindowsAccess.Evaluate(d, John, @"C:\P", false).Allowed(Right.Read), "GA alone grants nothing");
        Assert.True(WindowsAccess.Evaluate(d, John, @"C:\Q", false).Allowed(Right.TakeOwnership), "specific rights still apply");
    }

    [Test]
    public static void Network_mode_intersects_share_and_ntfs()
    {
        var d = Scan((@"C:\", "O:BAD:(A;;FA;;;BA)"), (@"C:\S", $"O:BAD:(A;OICI;FA;;;{John})"));
        var share = Descriptor.FromSddl("D:(A;;0x1200a9;;;WD)");
        d.Sets[share.Hash] = share;
        d.Shares.Add(new ShareInfo { Protocol = ShareProtocol.Smb, Name = "S", LocalPath = @"C:\S", SetHash = share.Hash });
        Assert.True(WindowsAccess.Evaluate(d, John, @"C:\S", false).Allowed(Right.Write), "local: NTFS only");
        var net = WindowsAccess.Evaluate(d, John, @"C:\S", true);
        Assert.True(net.Allowed(Right.Read));
        Assert.False(net.Allowed(Right.Write), "share Read limits network access");
    }

    [Test]
    public static void Disabled_account_gets_nothing()
    {
        var d = Scan((@"C:\", "O:BAD:(A;;FA;;;WD)"));
        Assert.False(WindowsAccess.Evaluate(d, $"{D}-1002", @"C:\", false).Allowed(Right.Read));
    }

    [Test]
    public static void Descriptor_parses_sacl_and_protection()
    {
        var s = Descriptor.FromSddl("O:BAG:SYD:PAI(A;OICI;FA;;;SY)S:AI(AU;OICISAFA;0x50116;;;WD)");
        Assert.True(s.Protected);
        Assert.Equal(2, s.AuditEntries.Count);
        Assert.True(s.HasSacl);
        Assert.Equal(WellKnown.Administrators, s.OwnerId);
    }

    [Test]
    public static void Inherited_from_finds_the_explicit_ancestor()
    {
        var d = Scan((@"C:\", "O:BAD:(A;;FA;;;BA)"), (@"C:\A", $"O:BAD:(A;OICI;0x1301bf;;;{John})"), (@"C:\A\B", $"O:BAD:(A;OICIID;0x1301bf;;;{John})"));
        var r = WindowsAccess.Evaluate(d, John, @"C:\A\B", false);
        Assert.Equal(@"C:\A", r.Rights[Right.Write].DecidingPath);
    }
}

/// <summary>Windows' own Authz API as the oracle, on random descriptors (runs on Windows CI).</summary>
public static class AuthzOracleTests
{
    [Test("windows")]
    public static void Engine_agrees_with_authz_on_random_descriptors()
    {
        const string me = "S-1-5-21-111-222-333-1001", other = "S-1-5-21-111-222-333-1002";
        var rnd = new Random(7);
        var masks = new uint[] { 0x1F01FF, 0x1301BF, 0x1200A9, 0x120089, 0x120116, 0x2, 0x4, 0x40, 0x10000, 0x40000, 0x80000, 0x10000000 };
        var checks = 0;
        for (var i = 0; i < 2500; i++)
        {
            var aces = string.Concat(Enumerable.Range(0, rnd.Next(1, 6)).Select(_ =>
                $"({(rnd.Next(4) == 0 ? "D" : "A")};{(rnd.Next(5) == 0 ? "IO" : "")}{(rnd.Next(3) == 0 ? "ID" : "")};0x{masks[rnd.Next(masks.Length)]:x};;;{(rnd.Next(3) == 0 ? other : rnd.Next(6) == 0 ? "OW" : me)})"));
            var owner = rnd.Next(4) == 0 ? me : "BA";
            var sddl = $"O:{owner}G:SYD:{aces}";
            var set = Vera.Collect.Windows.Descriptor.FromSddl(sddl);
            var d = new ScanData { Host = new HostInfo { Platform = Platform.Windows } };
            var mine = WindowsAccess.EvaluateSet(set, WinIdentity.Only(d, "me", me), 0x1F01FF).Granted;
            var theirs = Vera.Collect.Windows.AuthzOracle.MaximumAllowed(sddl, me) & 0x1F01FF;
            Assert.Equal(theirs, mine, sddl);
            checks++;
        }
        Console.WriteLine($"      {checks:N0} descriptors agree with AuthzAccessCheck");
    }
}
