using Vera.Collect.Windows;
using Vera.Core;
using Vera.Engine;
using Vera.Engine.Rules;
using Vera.Lab;

namespace Vera.Tests;

/// <summary>Behaviour learnt from the first full lab run on a real Windows Server VM.</summary>
public static class WindowsRealityTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 11, 15, 0, 0, TimeSpan.Zero);
    private static Baseline Bl() => Baseline.Load(WindowsLabRuleTests.Root("config/baseline.windows.json"));

    private static RuleEngine.Result Rules(ScanData d) => RuleEngine.Run(new RuleContext
    {
        D = d, Cls = new ClassificationResolver(WindowsLab.Tags(T0), d.Host.Id, d.Platform), Now = T0, Reviews = Array.Empty<ReviewDecision>(),
        Baseline = Bl(), Cfg = RulesConfig.Load(WindowsLabRuleTests.Root("config/rules.json"))
    });

    private static void Sd(ScanData d, string path, string sddl)
    {
        var set = Descriptor.FromSddl(sddl);
        d.Sets.TryAdd(set.Hash, set);
        d.Get(path)!.SetHash = set.Hash;
    }

    [Test]
    public static void Analysing_the_same_scan_again_after_classifying_closes_but_never_verifies()
    {
        // The lab's own order: scan (analysed at once, nothing tagged yet), then classify, then analyse that scan again.
        var d = WindowsLab.Build(1);
        var reg = new FindingRegister();
        Analyzer.Analyze(d, reg, Array.Empty<ClassificationTag>(), new RulesConfig(), Bl(), null, T0);
        var payroll = reg.Findings.Single(f => f.RuleId == "R10" && f.TargetKey == @"C:\Lab\Finance\Payroll");   // untagged: looks like an unplanned break

        var o = Analyzer.Analyze(d, reg, WindowsLab.Tags(T0), new RulesConfig(), Bl(), null, T0.AddMinutes(5));
        Assert.Equal(FindingStatus.Closed, payroll.Status, "a tagged boundary no longer raises R10");
        Assert.True(o.Applied.NoLongerApplies.Contains(payroll), "reported as no longer applying");
        Assert.Equal(0, o.Applied.Verified.Count, "nothing on disk changed, so nothing is Verified");
        Assert.Contains("not a fix", payroll.LastNote ?? "");
        Assert.False(reg.WasVerified(payroll), "closed as no longer applying is not a verified fix");
        Assert.Equal(0, reg.Findings.Count(reg.WasVerified), "nothing counts as verified");

        // a real fix proven by a later scan, then signed off by a person, still counts as verified
        var d2 = WindowsLab.Build(2);
        Analyzer.Analyze(d2, reg, WindowsLab.Tags(T0), new RulesConfig(), Bl(), null, T0.AddHours(1));
        var shared = reg.Findings.Single(f => f.RuleId == "R01" && f.TargetKey == @"C:\Lab\Shared");
        Assert.Equal(FindingStatus.Verified, shared.Status);
        reg.Close(shared.Id, "auditor", T0.AddHours(2));
        Assert.True(reg.WasVerified(shared), "closed after verification still counts");
        Assert.False(FindingRegister.IsOpen(shared), "and is not open");
    }

    [Test]
    public static void Broad_read_set_on_an_untagged_parent_is_rated_by_the_data_it_opens()
    {
        // C:\Lab lets Users read everything below it; HR (Confidential) only inherits that.
        var d = WindowsLab.Build(1);
        Sd(d, @"C:\Lab", "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)");
        Sd(d, @"C:\Lab\HR", "O:BAG:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)");
        var r = Rules(d);
        var ob = r.Observations.Single(o => o.RuleId == "R02" && o.TargetKey == @"C:\Lab");
        Assert.Equal(Classification.Confidential, ob.ImpactOverride, "rated by HR, not by the untagged C:\\Lab");
        Assert.Contains("Confidential", ob.Title);
        Assert.Contains(@"C:\Lab\HR", ob.Title);
    }

    [Test]
    public static void Windows_compatibility_junctions_are_not_reported_but_ordinary_folders_are()
    {
        static ScanData With(ObjAttr attrs)
        {
            var d = WindowsLab.Build(1);
            var set = Descriptor.FromSddl("O:SYG:SYD:PAI(D;;CC;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)");   // as Windows makes "My Music"
            d.Sets.TryAdd(set.Hash, set);
            d.Objects.Add(new FsObject { Path = @"C:\Lab\My Music", ParentPath = @"C:\Lab", Type = ObjectType.Directory, Attributes = attrs, SetHash = set.Hash, Depth = 1 });
            d.Reindex();
            return d;
        }
        bool Raised(ScanData d, string rule) => Rules(d).Observations.Any(o => o.RuleId == rule && o.TargetKey == @"C:\Lab\My Music");

        var junction = With(ObjAttr.ReparsePoint | ObjAttr.Hidden | ObjAttr.System);
        Assert.False(Raised(junction, "R08"), "Windows' own deny on a compatibility junction");
        Assert.False(Raised(junction, "R10"), "Windows' own inheritance break on a compatibility junction");

        var folder = With(ObjAttr.None);
        Assert.True(Raised(folder, "R08"), "the same deny on an ordinary folder is still reported");
        Assert.True(Raised(folder, "R10"), "the same break on an ordinary folder is still reported");
    }
}

public static class PackagingTests
{
    // Windows file names ignore case: vera.exe copied beside VERA.exe replaces the desktop app with the CLI.
    [Test]
    public static void The_cli_never_lands_beside_the_desktop_app()
    {
        foreach (var rel in new[] { "build/build.ps1", ".github/workflows/release.yml" })
        {
            var lines = File.ReadAllLines(WindowsLabRuleTests.Root(rel)).Where(l => l.Contains("Copy-Item") && l.Contains("vera.exe") && l.Contains("vera-app"));
            Assert.True(lines.Any(), $"{rel} copies the CLI into the app folder");
            foreach (var l in lines) Assert.Contains("/cli/", l.Replace('\\', '/'));
        }
        // Linux: file names are case-sensitive there, but the app looks in cli/ on every platform
        var sh = File.ReadAllLines(WindowsLabRuleTests.Root("build/build.sh")).Where(l => l.TrimStart().StartsWith("cp ") || l.Contains("&& cp ")).Where(l => l.Contains("vera-app")).ToList();
        Assert.True(sh.Any(l => l.Contains("/cli/")), "build.sh puts the CLI in the app's cli/ folder");
    }
}

public static class DeniedRightExplanationTests
{
    [Test]
    public static void A_right_nothing_grants_is_explained_by_what_the_account_does_have()
    {
        var d = WindowsLab.Build(1);
        var r = Vera.Engine.Access.WindowsAccess.Evaluate(d, WindowsLab.John, @"C:\Lab\Finance\Payroll", false);
        var cp = r.Rights[Right.ChangePermissions];
        Assert.False(cp.Allowed);
        Assert.Contains("Modify", cp.Reason);
        Assert.Contains("Payroll-Access", cp.Reason);
        Assert.Contains("does not include changing permissions", cp.Chain.Last());
        Assert.False(cp.Reason.Contains("ACE"), "no jargon");
    }
}
