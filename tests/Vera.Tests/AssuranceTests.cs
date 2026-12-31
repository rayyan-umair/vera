using System.IO.Compression;
using Vera.Bundle;
using Vera.Cli;
using Vera.Collect.Linux;
using Vera.Collect.Windows;
using Vera.Core;
using Vera.Data;
using Vera.Engine;
using Vera.Engine.Access;
using Vera.Lab;
using Vera.Reports;
using Vera.Timeline;

namespace Vera.Tests;

/// <summary>"Verified" is VERA's promise: each test is a way it could have been given, or withheld, wrongly.</summary>
public static class VerificationHonestyTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 9, 0, 0, TimeSpan.Zero);

    private static ScanData Scan(string id, int hours, Action<LinuxScan> build)
    {
        var s = new LinuxScan();
        s.D.Scan.Id = id; s.D.Scan.Finished = T0.AddHours(hours);
        build(s);
        s.D.Reindex();
        return s.D;
    }

    private static FindingRegister.ApplyResult Run(ScanData d, FindingRegister reg, params ClassificationTag[] tags) =>
        Analyzer.Analyze(d, reg, tags, new RulesConfig(), new Baseline(), now: d.Scan.Finished).Applied;

    private static ScanData Open(string id, int hours) => Scan(id, hours, s => s.Dir("/srv", "0755", 0, 0).Dir("/srv/open", "0777", 0, 0));
    private static ScanData Fixed(string id, int hours) => Scan(id, hours, s => s.Dir("/srv", "0755", 0, 0).Dir("/srv/open", "0755", 0, 0));
    private static Finding R01(FindingRegister r) => r.Findings.Single(f => f.RuleId == "R01" && f.TargetKey == "/srv/open");

    [Test]
    public static void Analysing_the_scan_from_before_the_fix_neither_fails_nor_verifies_it()
    {
        var reg = new FindingRegister();
        var one = Open("s1", 0);
        Run(one, reg);
        var f = R01(reg);
        reg.Plan(f.Id, "Ops", new DateOnly(2027, 1, 1), "me", T0);
        reg.MarkRemediated(f.Id, "me", T0.AddHours(1));
        var again = Run(one, reg);
        Assert.Equal(FindingStatus.Remediated, f.Status, "the old scan is no evidence against a later fix");
        Assert.True(again.AwaitingRescan.Contains(f), "and the person is told a new scan is needed");
        Run(Open("s2", 2), reg);
        Assert.Equal(FindingStatus.VerificationFailed, f.Status, "a new scan that still sees it is");
    }

    [Test]
    public static void Analysing_twice_keeps_one_verdict_per_scan()
    {
        var reg = new FindingRegister();
        var one = Open("s1", 0);
        Run(one, reg); Run(one, reg); Run(one, reg);
        Assert.Equal(1, reg.Instances.Count(i => i.FindingId == R01(reg).Id));
        Run(Open("s2", 2), reg);
        Assert.Equal(2, reg.Instances.Count(i => i.FindingId == R01(reg).Id));
        Assert.Equal("s2", reg.Latest(R01(reg).Id)!.ScanId);
    }

    [Test]
    public static void An_older_scan_is_kept_but_never_judges_findings()
    {
        var db = Path.Combine(Path.GetTempPath(), $"vera-tests-{Guid.NewGuid():N}.db");
        try
        {
            using var s = new VeraStore(db);
            var (old, now) = (Fixed("s0", -48), Open("s1", 0));
            s.SaveScan(now);
            var reg = s.LoadRegister();
            Run(now, reg);
            s.SaveRegister(reg);
            Assert.Equal("s1", s.NewerAnalysed(old.Scan), "a database from before 0.4.1 has no marker: its instances say it");
            s.MarkAnalysed(now.Scan);
            s.SaveScan(old);
            Assert.Equal("s1", s.NewerAnalysed(old.Scan));
            Assert.Equal<string?>(null, s.NewerAnalysed(now.Scan), "the same scan may be analysed again");
            Assert.Equal<string?>(null, s.NewerAnalysed(Fixed("s2", 5).Scan), "a newer one of course");
            Assert.Equal("s1", s.LatestScan("lx-test"));
            Assert.Equal("s0", s.PreviousScan("s1"));
        }
        finally { foreach (var x in Directory.GetFiles(Path.GetTempPath(), Path.GetFileName(db) + "*")) File.Delete(x); }
    }

    [Test]
    public static void A_baseline_a_policy_or_a_lower_tag_closes_a_finding_but_never_verifies_it()
    {
        FindingStatus After(Action<FindingRegister, ScanData> second, ClassificationTag[] tags, string rule)
        {
            var reg = new FindingRegister();
            Run(Open("s1", 0), reg, tags);
            second(reg, Open("s2", 1));
            var f = reg.Findings.Single(x => x.RuleId == rule && x.TargetKey == "/srv/open");
            Assert.False(reg.WasVerified(f), $"{rule} was not fixed");
            return f.Status;
        }
        ClassificationTag Tag(Classification c) => new() { HostId = "lx-test", Path = "/srv/open", Level = c, SetOn = T0 };
        var restricted = new[] { Tag(Classification.Restricted) };
        var baseline = new Baseline { Entries = { new BaselineEntry { Rule = "R01", Path = "/srv/open", Reason = "known" } } };
        Assert.Equal(FindingStatus.Closed, After((r, d) => Analyzer.Analyze(d, r, restricted, new RulesConfig(), baseline, now: d.Scan.Finished), restricted, "R01"));
        Assert.Equal(FindingStatus.Closed, After((r, d) => Run(d, r, Tag(Classification.Internal)), restricted, "R02"));
        Assert.Equal(FindingStatus.Closed, After((r, d) => Run(d, r, Tag(Classification.Public)), restricted, "R05"));
    }

    [Test]
    public static void Each_scan_keeps_its_own_view_of_the_host()
    {
        var db = Path.Combine(Path.GetTempPath(), $"vera-tests-{Guid.NewGuid():N}.db");
        using var s = new VeraStore(db);
        var (old, now) = (Fixed("s0", -48), Open("s1", 0));
        now.Host.Audit.Watches.Add(new AuditWatch { Path = "/srv/pay", Perms = "wa" });
        s.SaveScan(now);
        s.SaveScan(old);
        Assert.Equal(1, s.LoadScan("s1").Host.Audit.Watches.Count, "importing an old bundle must not rewrite what the newer scan saw");
        Assert.Equal(0, s.LoadScan("s0").Host.Audit.Watches.Count);
        Assert.Equal(1, s.Hosts().Single().Audit.Watches.Count, "the host list shows the newest");
    }

    private static ScanData Sudo(string id, int hours, string text) => Scan(id, hours, s =>
    {
        s.User("bob", 1000, 1000).Group("bob", 1000);
        var p = new Parsers.SudoParse();
        Parsers.ParseSudoers("/etc/sudoers.d/bob", text, p, w => w == "bob" ? new() { "uid:1000" } : new());
        s.D.SudoRules = p.Rules;
    });

    [Test]
    public static void Moving_a_sudo_line_is_not_a_fix_and_removing_it_is()
    {
        var reg = new FindingRegister();
        const string rule = "bob ALL=(ALL) NOPASSWD: ALL";
        Run(Sudo("s1", 0, rule), reg);
        var f = reg.Findings.Single(x => x.RuleId == "R17");
        Assert.Equal("/etc/sudoers.d/bob:1", f.TargetKey);
        var moved = Run(Sudo("s2", 1, "# a comment\n\n" + rule), reg);
        Assert.Equal(1, reg.Findings.Count(x => x.RuleId == "R17"), "no second finding for the same rule");
        Assert.Equal("/etc/sudoers.d/bob:3", f.TargetKey, "the finding follows the line");
        Assert.Equal(FindingStatus.Open, f.Status);
        Assert.Equal(0, moved.Verified.Count(x => x.RuleId == "R17"));
        Run(Sudo("s3", 2, "# gone"), reg);
        Assert.Equal(FindingStatus.Verified, f.Status);
    }

    [Test]
    public static void Unreadable_accounts_keys_and_shares_never_look_fixed()
    {
        var reg = new FindingRegister();
        ScanData Keys(string id, int h, bool readable) => Scan(id, h, s =>
        {
            s.User("eve", 1001, 1001).Group("eve", 1001);
            if (readable) s.D.SshKeys.Add(new SshKey { AccountId = "uid:1001", File = "/home/eve/.ssh/authorized_keys", KeyType = "ssh-ed25519", Fingerprint = "SHA256:x", FileMode = 0x1B6, DirMode = 0x1C0, FileOwnerId = "uid:1001" });
            else s.D.Errors.Add(new ScanError { Path = "/home/eve/.ssh/authorized_keys", Operation = "read authorized_keys", Message = "Is a symbolic link: not followed" });
        });
        Run(Keys("s1", 0, true), reg);
        var f = reg.Findings.Single(x => x.RuleId == "R18");
        var r = Run(Keys("s2", 1, false), reg);
        Assert.Equal(FindingStatus.Open, f.Status, "a link swapped in for the key file proves nothing");
        Assert.True(r.NotVerifiable.Any(x => x.finding == f), "and it is reported as not verifiable");

        var win = new FindingRegister();
        Analyzer.Analyze(WindowsLab.Build(1), win, WindowsLab.Tags(T0), new RulesConfig(), new Baseline());
        var two = WindowsLab.Build(2);
        two.Shares.Clear();
        foreach (var m in new[] { "(shares)", "(accounts)", "(groups)" }) two.Errors.Add(new ScanError { Path = m, Operation = "list", Code = 5, Message = "Access denied" });
        two.Host.Audit.ConfigReadable = false;
        two.Reindex();
        Analyzer.Analyze(two, win, WindowsLab.Tags(T0), new RulesConfig(), new Baseline());
        foreach (var id in new[] { "R04", "R14" })
            Assert.Equal(FindingStatus.Open, win.Findings.Single(x => x.RuleId == id).Status, $"{id} with its data unread");
    }

    [Test]
    public static void Removing_access_again_reopens_the_review_finding_and_needs_a_later_scan()
    {
        var reg = new FindingRegister();
        ScanData Acl(string id, int h, bool has) => Scan(id, h, s => s.User("ann", 1002, 1002).Group("ann", 1002).Dir("/srv", "0755", 0, 0)
            .Dir("/srv/x", has ? "0770" : "0700", 0, 0, has ? "user::rwx,user:1002:rwx,group::---,mask::rwx,other::---" : null));
        var one = Acl("s1", 0, true);
        ReviewDecision D(string scan, int h) => new() { Id = "d" + h, HostId = "lx-test", ScanId = scan, Path = "/srv/x", PrincipalId = "uid:1002", Decision = ReviewChoice.Remove, Reviewer = "Owner", DecidedOn = T0.AddHours(h) };
        var f = reg.RaiseFromReview(one, D("s1", 0), "ann", T0);
        reg.Plan(f.Id, "Ops", new DateOnly(2027, 1, 1), "me", T0); reg.MarkRemediated(f.Id, "me", T0);
        Run(one, reg);
        Assert.Equal(FindingStatus.Remediated, f.Status, "the reviewed scan itself cannot disprove the removal");
        Run(Acl("s2", 1, false), reg);
        Assert.Equal(FindingStatus.Verified, f.Status);
        var three = Acl("s3", 2, true);
        Assert.Equal(f.Id, reg.RaiseFromReview(three, D("s3", 2), "ann", T0.AddHours(2)).Id);
        Assert.Equal(FindingStatus.Open, f.Status, "decided again: back to work");
    }
}

public static class RegisterStorageTests
{
    private static void WithDb(Action<string> act)
    {
        var db = Path.Combine(Path.GetTempPath(), $"vera-tests-{Guid.NewGuid():N}.db");
        try { act(db); } finally { foreach (var x in Directory.GetFiles(Path.GetTempPath(), Path.GetFileName(db) + "*")) File.Delete(x); }
    }

    [Test]
    public static void Two_programs_cannot_overwrite_each_others_findings() => WithDb(db =>
    {
        using var app = new VeraStore(db); using var task = new VeraStore(db);
        var a = app.LoadRegister(); var b = task.LoadRegister();
        a.Findings.Add(new Finding { Id = "F-0001", Fingerprint = "x", HostId = "h" });
        app.SaveRegister(a);
        b.Findings.Add(new Finding { Id = "F-0001", Fingerprint = "y", HostId = "h" });
        Assert.Throws<LifecycleException>(() => task.SaveRegister(b));
        Assert.Equal("x", task.LoadRegister().Findings.Single().Fingerprint, "the first save is intact");
        a.Findings[0].Title = "again"; app.SaveRegister(a);   // the same register keeps saving
        Assert.Equal("again", task.LoadRegister().Findings.Single().Title);
    });

    [Test]
    public static void Findings_sort_by_number_and_a_database_missing_columns_still_opens() => WithDb(db =>
    {
        using (var old = new SqliteDb(db)) old.Exec("CREATE TABLE findings (\"id\" TEXT, \"fingerprint\" TEXT, \"host_id\" TEXT, \"rule_id\" TEXT, \"status\" TEXT, PRIMARY KEY (id)); INSERT INTO findings VALUES ('F-10000','b','h','R01','Open'),('F-9999','a','h','R01','Verified')");
        using var s = new VeraStore(db);
        var r = s.LoadRegister();
        Assert.Equal("F-9999,F-10000", string.Join(",", r.Findings.Select(f => f.Id)));
        Assert.Equal(FindingStatus.Verified, r.Findings[0].Status);
        s.SaveRegister(r);
    });
}

public static class EvidenceTrustTests
{
    [Test]
    public static void A_stripped_signature_and_an_added_file_fail_verification()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"vera-tests-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(dir);
            using var key = ScanBundle.NewKey();
            var pub = key.ExportSubjectPublicKeyInfoPem();
            var d = WindowsLab.Build();
            var bundle = Path.Combine(dir, "a.vbundle");
            ScanBundle.Write(d, bundle, key);
            Assert.True(ScanBundle.Verify(bundle, pub).Ok, "signed bundle");
            using (var zip = ZipFile.Open(bundle, ZipArchiveMode.Update)) { zip.GetEntry("SHA256SUMS.sig")!.Delete(); zip.GetEntry("signer.pub.pem")!.Delete(); }
            Assert.False(ScanBundle.Verify(bundle, pub).Ok, "with a key given, a missing signature is a failure");
            Assert.True(ScanBundle.Verify(bundle).Ok, "without one the bundle is simply unsigned");

            var pack = Path.Combine(dir, "pack");
            var input = new ReportInput { Register = new FindingRegister(), Scans = new[] { d } };
            ReportBuilder.EvidencePack(input, pack, Array.Empty<string>(), key);
            Assert.True(ReportBuilder.VerifyPack(pack, pub).ok, "signed pack");
            File.WriteAllText(Path.Combine(pack, "reports", "extra.html"), "slipped in");
            Assert.False(ReportBuilder.VerifyPack(pack, pub).ok, "a file nobody sealed");
            File.Delete(Path.Combine(pack, "reports", "extra.html"));
            File.Delete(Path.Combine(pack, "SHA256SUMS.sig"));
            Assert.False(ReportBuilder.VerifyPack(pack, pub).ok, "stripped signature");
            ReportBuilder.EvidencePack(input, pack, Array.Empty<string>(), key);
            ReportBuilder.EvidencePack(input, pack, Array.Empty<string>());
            Assert.True(ReportBuilder.VerifyPack(pack).ok, "an unsigned pack over a signed one leaves no stale signature");
        }
        finally { Directory.Delete(dir, true); }
    }

    [Test]
    public static void Names_from_the_scanned_system_cannot_act_on_the_reader()
    {
        var reg = new FindingRegister();
        reg.Findings.Add(new Finding { Id = "F-0001", Fingerprint = "x", HostId = "h", RuleId = "R01", Title = "=HYPERLINK(\"http://x\")", TargetKey = "-1+1" });
        var csv = ReportBuilder.FindingsCsv(new ReportInput { Register = reg, Scans = Array.Empty<ScanData>() });
        Assert.Contains("\"'=HYPERLINK", csv);
        Assert.Contains("'-1+1", csv);
        Assert.Equal("a\\x1b[2Jb", SafeWriter.Clean("a\u001b[2Jb"), "screen control is spelled out");
        Assert.Equal("\u001b[1mok\u001b[0m", SafeWriter.Clean("\u001b[1mok\u001b[0m"), "VERA's own colours stay");
        Assert.Equal("$'/tmp/a\\nb'", Shell.Posix("/tmp/a\nb"), "a pasted command never carries a raw line break");
        Assert.Equal("'/tmp/it'\\''s'", Shell.Posix("/tmp/it's"));
    }
}

public static class CommandLineTests
{
    [Test]
    public static void Flags_do_not_swallow_what_follows_and_mistakes_are_named()
    {
        var a = new Args(new[] { "ask", "--json", "who", "can", "read", "payroll", "--host", "srv" });
        Assert.Equal("who", a.Positional(0)); Assert.Equal("payroll", a.Positional(3)); Assert.Equal("srv", a.Get("host"));
        Assert.Equal("f.vbundle", new Args(new[] { "import", "--no-analyze", "f.vbundle" }).Positional(0));
        Assert.Contains("--exclude", Assert.Throws<ArgumentException>(() => new Args(new[] { "scan", "--exlude", "/secret" })).Message);
        Assert.Contains("needs a value", Assert.Throws<ArgumentException>(() => new Args(new[] { "scan", "--root", "--sudo" })).Message);
        Assert.Contains("2027-01-31", Assert.Throws<ArgumentException>(() => new Args(new[] { "plan", "--due", "31/01/2027" }).Day("due")).Message);
        Assert.Throws<ArgumentException>(() => Args.OneOf<Classification>("level", "3"));
        Assert.Equal(Classification.Restricted, Args.OneOf<Classification>("level", " restricted "));
    }

    [Test]
    public static void Csv_rows_keep_commas_inside_quotes()
    {
        Assert.Equal("srv|/srv/a, b|Restricted", string.Join("|", Csv.Row("srv,\"/srv/a, b\",Restricted")));
        Assert.Equal("|say \"hi\"|", string.Join("|", Csv.Row(",\"say \"\"hi\"\"\",")));
    }
}

public static class CollectorEdgeTests
{
    [Test]
    public static void Roots_are_ordered_trimmed_and_unique_and_exclusions_stop_at_the_folder()
    {
        Assert.Equal("/srv|/srv/hr|/dev/shm", string.Join("|", PathUtil.NormaliseRoots(new[] { "/srv/hr/", "/srv", "/srv/", "/dev/shm" }, Platform.Linux).OrderBy(x => x == "/dev/shm")));
        Assert.Equal(@"C:\|C:\Lab", string.Join("|", PathUtil.NormaliseRoots(new[] { @"C:\Lab\", "C:", @"c:\lab" }, Platform.Windows)));
        Assert.Equal("/", PathUtil.NormaliseRoots(new[] { "/" }, Platform.Linux).Single());
        var w = PathUtil.Excluder(new[] { @"C:\Lab", @"D:\*\cache", @"E:\logs\**" }, Platform.Windows);
        Assert.True(w(@"c:\lab\x") && w(@"C:\Lab") && w(@"D:\a\cache") && w(@"E:\logs\2026\a.log"), "covered");
        Assert.False(w(@"C:\Lab2") || w(@"D:\a\b\cache"), "a neighbour with a longer name is not");
        var l = PathUtil.Excluder(new[] { "/srv/data?", "/home/bob/" }, Platform.Linux);
        Assert.True(l("/srv/data1") && l("/home/bob/x"), "covered"); Assert.False(l("/srv/data") || l("/srv/data12") || l("/home/bobby"), "not covered");
    }

    [Test]
    public static void Sudo_tags_aliases_and_spaces_read_as_sudo_reads_them()
    {
        var p = new Parsers.SudoParse();
        List<string> Who(string w) => new() { "id:" + w };
        Parsers.ParseSudoers("/etc/sudoers", "OPS ALL=(root) /bin/ls, NOPASSWD: /usr/bin/vim, PASSWD: SHELLS\n%domain\\ admins ALL=(ALL) ALL\n@include /etc/sudoers.d/x\n", p, Who);
        Parsers.ParseSudoers("/etc/sudoers.d/x", "User_Alias OPS = amir, NIGHT\nUser_Alias NIGHT = beth\nCmnd_Alias SHELLS = /bin/bash, /bin/zsh", p, Who);
        var amir = p.Rules.Where(r => r.Who == "amir").ToList();
        Assert.Equal(2, amir.Count, "one rule with a password, one without");
        Assert.Equal("/usr/bin/vim", string.Join(",", amir.Single(r => r.NoPasswd).Commands));
        Assert.Equal("/bin/ls,/bin/bash,/bin/zsh", string.Join(",", amir.Single(r => !r.NoPasswd).Commands));
        Assert.True(p.Rules.Any(r => r.Who == "beth"), "an alias inside an alias, defined later in another file");
        Assert.True(p.Rules.Any(r => r.Who == "%domain admins"), "escaped space");
        Parsers.ParseSudoers("/etc/sudoers.d/y", "Defaults !authenticate", p, Who);
        Assert.True(p.Rules.All(r => r.NoPasswd), "authentication switched off for everyone");
    }

    [Test]
    public static void Never_rules_are_not_watches_and_a_read_only_file_system_is_seen()
    {
        Assert.Equal(1, Parsers.ParseAuditRules("-a never,exit -F dir=/srv/hr -F perm=wa\n-a always,exit -F dir=/srv/pay -F perm=wa -k p").Count);
        var m = Parsers.ParseMountInfo("36 35 98:0 / /mnt/ro rw,noatime shared:1 - ext4 /dev/sda1 ro,errors=continue\n");
        Assert.True(m.Single().Options.Contains("ro"), "read-only as a whole");
    }

    [Test]
    public static void An_audit_rule_that_is_not_loaded_does_not_count()
    {
        const string files = "-w /srv/pay -p wa -k pay\n-w /srv/hr -p wa -k hr";
        string Watched(string? live) => string.Join(",", Parsers.ParseAuditRules(Parsers.AuditRulesInForce(live, files)).Select(w => w.Path));
        Assert.Equal("/srv/hr", Watched("-w /srv/hr -p wa -k hr\n"), "the kernel's list decides");
        Assert.Equal("", Watched("No rules\n"), "nothing loaded, nothing audited");
        Assert.Equal("/srv/pay,/srv/hr", Watched(null), "the files are the best answer when the kernel cannot be asked");
    }

    [Test]
    public static void A_huge_acl_is_read_whole()
    {
        if (!OperatingSystem.IsLinux()) throw new SkipException("Linux only");
        var f = Path.Combine(Directory.Exists("/dev/shm") ? "/dev/shm" : Path.GetTempPath(), $"vera-tests-{Guid.NewGuid():N}");   // tmpfs takes ACLs larger than a disk block
        File.WriteAllText(f, "x");
        try
        {
            var spec = string.Join(",", Enumerable.Range(20000, 600).Select(i => $"u:{i}:r"));
            try { Sh.Run($"setfacl -m {spec} '{f}'"); } catch (Exception) { throw new SkipException("this file system does not take 600 ACL entries"); }
            var raw = Native.GetXattr(System.Text.Encoding.UTF8.GetBytes(f), "system.posix_acl_access", out var err);
            if (raw is null && err == Native.ENODATA) throw new SkipException("this file system does not take 600 ACL entries");
            Assert.True(raw is not null && Parsers.ParseAcl(raw, false).Count >= 600, $"all entries (errno {err})");
        }
        finally { File.Delete(f); }
    }

    [Test]
    public static void Log_times_without_a_year_are_local_and_never_in_the_future()
    {
        var zone = TimeZoneInfo.CreateCustomTimeZone("t", TimeSpan.FromHours(-5), "t", "t");
        var jan = new DateTimeOffset(2027, 1, 3, 12, 0, 0, TimeSpan.Zero);
        var e = AuthLogParser.Parse("h", new[]
        {
            "Dec 30 23:00:00 srv sshd-session[9]: Accepted password for ann from 10.0.0.1 port 5 ssh2",
            "Jan  2 08:00:00 srv sshd[9]: Accepted password for ann from 10.0.0.1 port 5 ssh2",
        }, jan, zone);
        Assert.Equal(new DateTimeOffset(2026, 12, 31, 4, 0, 0, TimeSpan.Zero), e[0].Time);
        Assert.Equal(new DateTimeOffset(2027, 1, 2, 13, 0, 0, TimeSpan.Zero), e[1].Time);
    }

    [Test]
    public static void Windows_logons_name_the_account_and_odd_records_do_not_stop_the_log()
    {
        const string xml = """
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4624</EventID><TimeCreated SystemTime="2026-12-11T10:00:00Z"/></System>
            <EventData><Data Name="SubjectUserName">SRV$</Data><Data Name="SubjectDomainName">WORKGROUP</Data><Data Name="TargetUserSid">S-1-5-21-1-2-3-1001</Data><Data Name="TargetUserName">John</Data>
            <Data Name="TargetDomainName">SRV</Data><Data>a</Data><Data>b</Data></EventData></Event>
            """;
        var e = WindowsEventXml.Parse("h", xml)!;
        Assert.Equal(@"SRV\John", e.Account); Assert.Equal("S-1-5-21-1-2-3-1001", e.AccountId);
    }
}

public static class DomainAndInheritanceTests
{
    private const string Dom = "S-1-5-21-9-9-9-";

    private static ScanData Server(string sddl, bool root = true, params Principal[] extra)
    {
        var d = new ScanData { Host = new HostInfo { Id = "w", Name = "SRV", Platform = Platform.Windows, Audit = new AuditState { ConfigReadable = true } } };
        d.Scan = new ScanInfo { Id = "s", HostId = "w", Roots = new() { root ? @"D:\Data" : @"D:\" }, Elevated = true, Finished = DateTimeOffset.UtcNow };
        void O(string p, string s, int depth) { var set = Descriptor.FromSddl(s); d.Sets.TryAdd(set.Hash, set); d.Objects.Add(new FsObject { Path = p, ParentPath = PathUtil.Parent(p), Type = ObjectType.Directory, SetHash = set.Hash, Depth = depth }); }
        if (!root) O(@"D:\", "O:BAG:SYD:PAI(A;OICI;FA;;;BA)", 0);
        O(@"D:\Data", sddl, root ? 0 : 1);
        d.Principals.AddRange(new[] { new Principal { Id = WellKnown.Users, Name = @"BUILTIN\Users", Kind = PrincipalKind.Group }, new Principal { Id = WellKnown.Administrators, Name = @"BUILTIN\Administrators", Kind = PrincipalKind.Group } });
        d.Principals.AddRange(extra);
        d.Reindex();
        return d;
    }

    private static List<Finding> Find(ScanData d) { var r = new FindingRegister(); Analyzer.Analyze(d, r, Array.Empty<ClassificationTag>(), new RulesConfig(), new Baseline()); return r.Findings; }

    [Test]
    public static void Broad_access_inherited_from_above_the_scanned_folder_is_reported_on_that_folder()
    {
        const string sddl = "O:BAG:SYD:AI(A;OICIID;FA;;;BA)(A;OICIID;0x1301bf;;;BU)";
        var r = new FindingRegister();
        Analyzer.Analyze(Server(sddl), r, Array.Empty<ClassificationTag>(), new RulesConfig(), new Baseline());
        var f = r.Findings.Single(x => x.RuleId == "R01");
        Assert.Contains("/inheritance:d", r.Latest(f.Id)!.Remediation!);
        Assert.Equal(0, Find(Server(sddl, root: false)).Count(x => x.RuleId == "R01"), "below a scanned parent the parent answers for it");
    }

    [Test]
    public static void Domain_groups_are_groups_in_rules_reviews_and_admin_counts()
    {
        var group = WindowsCollector.Resolve(Dom + "1200", @"CORP\Payroll Team", 2, 0);
        Assert.Equal(PrincipalKind.Group, group.Kind);
        var person = WindowsCollector.Resolve(Dom + "1201", @"CORP\ann", 1, 0);
        var d = Server($"O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{Dom}1200)(A;OICI;0x1301bf;;;{Dom}1201)", extra: new[] { group, person });
        var individual = Find(d).Where(f => f.RuleId == "R06").ToList();
        Assert.Equal(1, individual.Count, "only the person is an individual"); Assert.Equal(person.Id, individual[0].PrincipalId);
        var view = new AccessService(d).ObjectView(@"D:\Data");
        Assert.True(view.Any(v => v.PrincipalId == group.Id && v.Kind == "group"), "a review shows the group although its members are unknown");
        Assert.True(new AccessService(d).Evaluate(person.Id, @"D:\Data").Notes.Any(n => n.Contains("domain group membership was not read")), "and the answer about a domain person says so");
        d.Memberships.Add(new Membership { GroupId = WellKnown.Administrators, MemberId = group.Id });
        d.Reindex();
        Assert.True(d.UnexpandedGroupsIn(WellKnown.Administrators).Contains(group.Id), "administrators through a domain group are not forgotten");
    }

    [Test]
    public static void Only_a_name_windows_says_is_gone_is_an_orphan()
    {
        Assert.False(WindowsCollector.Resolve(Dom + "7", null, 0, 1332).Resolved, "none mapped: deleted");
        Assert.False(WindowsCollector.Resolve(Dom + "7", "x", 6, 0).Resolved, "SidTypeDeletedAccount");
        var d = Server($"O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{Dom}7)", extra: WindowsCollector.Resolve(Dom + "7", null, 0, 1355));
        Assert.Equal(0, Find(d).Count(f => f.RuleId is "R06" or "R07"), "the domain controller did not answer: neither deleted nor an individual");
    }
}
