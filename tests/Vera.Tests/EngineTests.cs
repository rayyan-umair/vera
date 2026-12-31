using Vera.Core;
using Vera.Engine;
using Vera.Engine.Rules;
using Vera.Lab;

namespace Vera.Tests;

public static class ScoringTests
{
    [Test]
    public static void Plan_examples_hold()
    {
        Assert.Equal((5, 5, 25, Rating.Critical), Scoring.Score(Classification.Restricted, 5, false));
        Assert.Equal((2, 5, 10, Rating.High), Scoring.Score(Classification.Internal, 5, false));
        Assert.Equal((1, 5, 5, Rating.Medium), Scoring.Score(Classification.Public, 5, false));
        Assert.Equal((4, 5, 20, Rating.Critical), Scoring.Score(Classification.Confidential, 4, true));
        Assert.Equal((4, 4, 16, Rating.High), Scoring.Score(Classification.Confidential, 4, false));
        Assert.Equal(2, Scoring.Impact(Classification.Unclassified));
    }

    [Test]
    public static void Fingerprint_is_stable_and_case_insensitive_on_windows()
    {
        var a = Fingerprint.Of("h", "R01", TargetType.Object, @"C:\Lab\Shared", null, Platform.Windows);
        var b = Fingerprint.Of("h", "R01", TargetType.Object, @"c:\lab\shared\", null, Platform.Windows);
        Assert.Equal(a, b);
        Assert.True(Fingerprint.Of("h", "R01", TargetType.Object, "/srv/A", null, Platform.Linux) != Fingerprint.Of("h", "R01", TargetType.Object, "/srv/a", null, Platform.Linux), "Linux paths are case-sensitive");
    }
}

public static class WindowsLabRuleTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 11, 16, 0, 0, TimeSpan.Zero);

    private static (RuleEngine.Result r, ScanData d) Run(int pass = 1, IReadOnlyList<ReviewDecision>? reviews = null)
    {
        var d = WindowsLab.Build(pass);
        var ctx = new RuleContext
        {
            D = d, Cls = new ClassificationResolver(WindowsLab.Tags(Now), d.Host.Id, d.Platform), Now = Now, Reviews = reviews ?? Array.Empty<ReviewDecision>(),
            Baseline = Baseline.Load(Root("config/baseline.windows.json")), Cfg = RulesConfig.Load(Root("config/rules.json"))
        };
        return (RuleEngine.Run(ctx), d);
    }

    public static string Root(string rel)
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "VERA.sln")) && !Directory.Exists(Path.Combine(dir, "config"))) dir = Path.GetDirectoryName(dir);
        return Path.Combine(dir ?? ".", rel);
    }

    [Test]
    public static void Every_seeded_problem_yields_exactly_its_finding()
    {
        var (r, _) = Run();
        Assert.Equal(0, r.Failures.Count, "rule failures: " + string.Join("; ", r.Failures.Select(f => f.Key + " " + f.Value)));
        var got = r.Observations.Select(o => $"{o.RuleId} {o.TargetKey}" + (o.RuleId is "R06" or "R07" ? $" {o.PrincipalId![^4..]}" : "")).ToList();
        Assert.SetEqual(new[]
        {
            @"R01 C:\Lab\Shared", @"R01 C:\Tools\bin", @"R02 C:\Lab\Board", @"R03 C:\Tools\bin", "R04 smb:Shared$",
            @"R05 C:\Lab\Finance\Payroll", @"R05 C:\Lab\Finance\Audit", @"R05 C:\Lab\Board", @"R06 C:\Lab\HR 1002", @"R07 C:\Lab\HR 1003", @"R08 C:\Lab\Legal",
            @"R09 C:\Lab\Finance\Budget", @"R10 C:\Lab\Finance\Reports", "R11 WIN-LAB-01", $"R12 {WindowsLab.OldTemp}", @"R13 C:\Lab\Finance\Payroll",
            "R14 WIN-LAB-01", @"R19 C:\Users\Public\Libraries\updater.exe", @"R19 C:\Lab\HR\grievances.docx:payload.exe", @"R22 C:\Lab\HR\grievances.docx:payload.exe"
        }, got, "Windows lab findings");
        Assert.Equal(got.Count, got.Distinct().Count(), "no duplicates");
    }

    [Test]
    public static void Shared_is_one_finding_with_200_affected()
    {
        var (r, _) = Run();
        var o = r.Observations.Single(x => x.RuleId == "R01" && x.TargetKey == @"C:\Lab\Shared");
        Assert.Equal(200, o.AffectedCount);
        Assert.True(o.NetworkExposed, "Shared$ grants Everyone, so +1 likelihood");
    }

    [Test]
    public static void Negative_controls_stay_quiet()
    {
        var (r, _) = Run();
        foreach (var p in new[] { @"C:\Lab\Clean", @"C:\Lab\Projects", @"C:\Lab\Finance\Audit", @"C:\Lab\Locked" })
            Assert.False(r.Observations.Any(o => o.TargetKey.StartsWith(p, StringComparison.OrdinalIgnoreCase) && o.RuleId != "R05"), $"{p} must produce no finding (other than the review it is waiting for)");
    }

    [Test]
    public static void Why_chain_john_to_payroll_matches_the_plan()
    {
        var d = WindowsLab.Build();
        var r = Vera.Engine.Access.WindowsAccess.Evaluate(d, WindowsLab.John, @"C:\Lab\Finance\Payroll", false);
        Assert.True(r.Allowed(Right.Modify));
        Assert.Equal(@"WIN-LAB-01\John → WIN-LAB-01\Payroll-Access → Allow Modify (explicit on C:\Lab\Finance\Payroll)", string.Join(" → ", r.Rights[Right.Modify].Chain));
    }

    [Test]
    public static void Same_rule_rates_differently_by_classification()
    {
        var (r, d) = Run();
        var reg = new FindingRegister();
        var cls = new ClassificationResolver(WindowsLab.Tags(Now).Select(t => t.Path == @"C:\Lab\Shared" ? new ClassificationTag { HostId = t.HostId, Path = t.Path, Level = Classification.Restricted, SetOn = t.SetOn } : t), d.Host.Id, d.Platform);
        reg.Apply(d, r, cls, Now);
        var shared = reg.Findings.Single(f => f.RuleId == "R01" && f.TargetKey == @"C:\Lab\Shared");
        Assert.Equal(Rating.Critical, reg.Latest(shared.Id)!.Rating);
        Assert.Equal(25, reg.Latest(shared.Id)!.Score);
    }
}

public static class LifecycleTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 11, 15, 0, 0, TimeSpan.Zero);

    private static (FindingRegister reg, ScanData d1) Pass1()
    {
        var d = WindowsLab.Build(1);
        var reg = new FindingRegister();
        Analyzer.Analyze(d, reg, WindowsLab.Tags(T0), new RulesConfig(), Baseline.Load(WindowsLabRuleTests.Root("config/baseline.windows.json")), null, T0);
        return (reg, d);
    }

    private static Finding F(FindingRegister r, string rule, string target) => r.Findings.Single(f => f.RuleId == rule && f.TargetKey.Equals(target, StringComparison.OrdinalIgnoreCase));

    [Test]
    public static void Full_status_path_to_closed()
    {
        var (reg, _) = Pass1();
        var f = F(reg, "R01", @"C:\Lab\Shared");
        Assert.Equal(FindingStatus.Open, f.Status);
        reg.Plan(f.Id, "Finance IT", new DateOnly(2027, 1, 15), "auditor", T0.AddHours(1));
        reg.MarkRemediated(f.Id, "it-amir", T0.AddHours(2));
        var d2 = WindowsLab.Build(2);
        var o = Analyzer.Analyze(d2, reg, WindowsLab.Tags(T0), new RulesConfig(), new Baseline(), null, T0.AddHours(3));
        Assert.Equal(FindingStatus.Verified, f.Status);
        Assert.True(o.Applied.Verified.Contains(f));
        reg.Close(f.Id, "auditor", T0.AddHours(4));
        Assert.Equal(FindingStatus.Closed, f.Status);
        Assert.Equal(5, reg.Events.Count(e => e.FindingId == f.Id));
    }

    [Test]
    public static void Remediated_but_still_present_fails_verification()
    {
        var (reg, _) = Pass1();
        var f = F(reg, "R08", @"C:\Lab\Legal");
        reg.Plan(f.Id, "Legal IT", new DateOnly(2027, 1, 15), "auditor", T0);
        reg.MarkRemediated(f.Id, "it-amir", T0.AddHours(1), "said it was fixed");
        Analyzer.Analyze(WindowsLab.Build(2), reg, WindowsLab.Tags(T0), new RulesConfig(), new Baseline(), null, T0.AddHours(2));
        Assert.Equal(FindingStatus.VerificationFailed, f.Status);
    }

    [Test]
    public static void People_cannot_set_verified()
    {
        var (reg, _) = Pass1();
        var f = reg.Findings[0];
        Assert.Throws<LifecycleException>(() => reg.PersonMove(f, FindingStatus.Verified, "someone", T0, null));
        Assert.Throws<LifecycleException>(() => reg.Close(f.Id, "someone", T0));
    }

    [Test]
    public static void Unreadable_target_is_never_verified()
    {
        var (reg, d1) = Pass1();
        var f = F(reg, "R10", @"C:\Lab\Finance\Reports");
        reg.Plan(f.Id, "Finance IT", new DateOnly(2027, 1, 15), "auditor", T0);
        reg.MarkRemediated(f.Id, "x", T0.AddHours(1));
        var d2 = WindowsLab.Build(1);
        d2.Objects.RemoveAll(o => o.Path.StartsWith(@"C:\Lab\Finance\Reports", StringComparison.OrdinalIgnoreCase));
        d2.Errors.Add(new ScanError { Path = @"C:\Lab\Finance", Operation = "FindFirstFileEx", Code = 5, Message = "Access denied" });
        d2.Reindex();
        var o = Analyzer.Analyze(d2, reg, WindowsLab.Tags(T0), new RulesConfig(), new Baseline(), null, T0.AddHours(2));
        Assert.Equal(FindingStatus.Remediated, f.Status);
        Assert.True(o.Applied.NotVerifiable.Any(x => x.finding == f), "reported as not verifiable");
    }

    [Test]
    public static void Reopened_after_regression()
    {
        var (reg, _) = Pass1();
        var f = F(reg, "R01", @"C:\Lab\Shared");
        reg.Plan(f.Id, "IT", new DateOnly(2027, 1, 1), "a", T0.AddHours(1));
        reg.MarkRemediated(f.Id, "a", T0.AddHours(2));
        Analyzer.Analyze(WindowsLab.Build(2), reg, WindowsLab.Tags(T0), new RulesConfig(), new Baseline(), null, T0.AddHours(3));
        reg.Close(f.Id, "a", T0.AddHours(4));
        var later = WindowsLab.Build(1);
        later.Scan.Id += "-again";   // a new scan of a machine where the problem came back, not the first scan analysed twice
        Analyzer.Analyze(later, reg, WindowsLab.Tags(T0), new RulesConfig(), new Baseline(), null, T0.AddHours(5));
        Assert.Equal(FindingStatus.Reopened, f.Status);
    }

    [Test]
    public static void Risk_acceptance_expires_back_to_open()
    {
        var (reg, d) = Pass1();
        var f = F(reg, "R14", "WIN-LAB-01");
        Assert.Throws<LifecycleException>(() => reg.Accept(f.Id, "budget", "CISO", new DateOnly(2026, 1, 1), "a", T0));
        reg.Accept(f.Id, "Log server arrives in Q1", "CISO", new DateOnly(2026, 12, 31), "a", T0);
        Assert.Equal(FindingStatus.RiskAccepted, f.Status);
        Analyzer.Analyze(d, reg, WindowsLab.Tags(T0), new RulesConfig(), new Baseline(), null, new DateTimeOffset(2027, 1, 2, 0, 0, 0, TimeSpan.Zero));
        Assert.Equal(FindingStatus.Open, f.Status);
    }

    [Test]
    public static void Open_to_remediated_needs_a_plan_first()
    {
        var (reg, _) = Pass1();
        var f = F(reg, "R01", @"C:\Lab\Shared");
        Assert.Throws<LifecycleException>(() => reg.MarkRemediated(f.Id, "x", T0));
    }
}

public static class DiffTests
{
    [Test]
    public static void Windows_pass_two_changes_are_seen()
    {
        var items = SnapshotDiff.Compare(WindowsLab.Build(1), WindowsLab.Build(2));
        Assert.True(items.Any(i => i.Path == @"C:\Lab\Shared" && i.Kind == DiffKind.PermissionsChanged), "Shared ACL changed");
        Assert.True(items.Any(i => i.Path == @"C:\Users\Public\Libraries\updater.exe" && i.Kind == DiffKind.Removed), "updater.exe removed");
    }

    [Test]
    public static void Linux_mode_change_and_hidden_appearance()
    {
        var a = new LinuxScan().Dir("/srv", "0755", 0, 0).Dir("/srv/s", "0777", 0, 0);
        var b = new LinuxScan().Dir("/srv", "0755", 0, 0).Dir("/srv/s", "0775", 0, 0).File("/srv/s/.x", "0755", 0, 0);
        var items = SnapshotDiff.Compare(a.D, b.D);
        Assert.True(items.Any(i => i.Kind == DiffKind.ModeChanged && i.Before == "drwxrwxrwx" && i.After == "drwxrwxr-x"));
        Assert.True(items.Any(i => i.Kind == DiffKind.HiddenAppeared && i.Path == "/srv/s/.x"));
    }
}

public static class DiscoveryTests
{
    [Test]
    public static void Queries_find_exactly_the_seeded_items()
    {
        var s = new LinuxScan().Group("users", 100).User("john", 1001, 1001)
            .Dir("/tmp", "1777", 0, 0).Dir("/tmp/.c", "0755", 0, 0).File("/tmp/.c/...", "0755", 0, 0, exec: ExecFormat.Elf)
            .Dir("/usr", "0755", 0, 0).Dir("/usr/bin", "0755", 0, 0).File("/usr/bin/passwd", "4755", 0, 0, pkg: "passwd").File("/usr/bin/x", "0755", 0, 0)
            .File("/usr/bin/py3", "0755", 0, 0, caps: "cap_setuid=ep").Dir("/srv", "0755", 0, 0).Dir("/srv/w", "0777", 0, 0).File("/srv/o", "0644", 4242, 4242);
        var lib = DiscoveryEngine.LoadLibrary(WindowsLabRuleTests.Root("config/discovery-queries.json"));
        var eng = new DiscoveryEngine(s.D, new ClassificationResolver(Array.Empty<ClassificationTag>(), "lx-test", Platform.Linux), new RulesConfig());
        string[] Run(string id) => eng.Run(lib.Single(q => q.Id == id)).Rows.Select(r => r.Path).ToArray();
        Assert.SetEqual(new[] { "/tmp/.c", "/tmp/.c/..." }, Run("hidden-in-temp"), "hidden-in-temp");
        Assert.SetEqual(new[] { "/tmp/.c/..." }, Run("odd-names"), "odd-names");
        Assert.SetEqual(new[] { "/tmp/.c/..." }, Run("exec-in-writable"), "exec-in-writable");
        Assert.SetEqual(new[] { "/usr/bin/passwd" }, Run("setuid"), "setuid");
        Assert.SetEqual(new[] { "/usr/bin/py3" }, Run("capabilities"), "capabilities");
        Assert.SetEqual(new[] { "/srv/w" }, Run("world-writable"), "world-writable");
        Assert.SetEqual(new[] { "/srv/o" }, Run("unowned"), "unowned");
        Assert.SetEqual(new[] { "/usr/bin/x", "/usr/bin/py3" }, Run("unpackaged-system"), "unpackaged");
    }

    [Test]
    public static void New_since_limits_to_changes()
    {
        var a = new LinuxScan().Dir("/tmp", "1777", 0, 0).File("/tmp/.old", "0644", 0, 0);
        var b = new LinuxScan().Dir("/tmp", "1777", 0, 0).File("/tmp/.old", "0644", 0, 0).File("/tmp/.new", "0644", 0, 0);
        var q = DiscoveryEngine.LoadLibrary(WindowsLabRuleTests.Root("config/discovery-queries.json")).Single(x => x.Id == "hidden-in-temp");
        var rows = new DiscoveryEngine(b.D, new ClassificationResolver(Array.Empty<ClassificationTag>(), "lx-test", Platform.Linux), new RulesConfig(), a.D).Run(q).Rows;
        Assert.SetEqual(new[] { "/tmp/.new" }, rows.Select(r => r.Path), "new since");
    }
}
