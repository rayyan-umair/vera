using Vera.Core;
using Vera.Engine;
using Vera.Lab;

namespace Vera.Tests;

/// <summary>Plain-language questions: different wordings land on the same intent, and answers agree with the access engine.</summary>
public static class AskTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 11, 16, 0, 0, TimeSpan.Zero);

    private static AskContext Ctx(int pass = 2)
    {
        var d = WindowsLab.Build(pass);
        return new AskContext
        {
            D = d, Previous = pass == 2 ? WindowsLab.Build(1) : null,
            Cls = new ClassificationResolver(WindowsLab.Tags(Now), d.Host.Id, d.Platform),
            Cfg = RulesConfig.Load(WindowsLabRuleTests.Root("config/rules.json")),
            Queries = DiscoveryEngine.LoadLibrary(WindowsLabRuleTests.Root("config/discovery-queries.json"))
        };
    }

    [Test]
    public static void Wordings_of_one_question_share_a_key()
    {
        var c = Ctx();
        var keys = new[]
        {
            "can john read payroll", "Can John read the Payroll folder?", "is john able to open payroll", "does john have read access to payroll",
            @"can WIN-LAB-01\John view C:\Lab\Finance\Payroll", "could jonh read payroll"
        }.Select(q => Ask.Parse(c, q).Key).Distinct().ToList();
        Assert.Equal(1, keys.Count, "keys: " + string.Join(" | ", keys));
        Assert.True(keys[0].StartsWith("can|" + WindowsLab.John + "|"), keys[0]);
    }

    [Test]
    public static void Intents_are_recognised()
    {
        var c = Ctx();
        (string q, AskKind k)[] cases =
        {
            ("who can write the board", AskKind.WhoCan), ("who has access to payroll", AskKind.WhoCan),
            ("what can sarah access", AskKind.WhatCan), ("who are the admins", AskKind.Root),
            ("critical findings", AskKind.Findings), ("what was verified", AskKind.Findings),
            ("what changed in C:\\Lab\\HR", AskKind.Changes), ("hidden files", AskKind.Discover),
            ("tell me about sarah", AskKind.Account), ("board", AskKind.Path), ("qwzx plorb", AskKind.Help),
        };
        foreach (var (q, k) in cases) Assert.Equal(k, Ask.Parse(c, q).Kind, q);
    }

    [Test]
    public static void Answers_agree_with_the_access_engine()
    {
        var c = Ctx();
        foreach (var (acct, path) in new[] { (WindowsLab.John, @"C:\Lab\Finance\Payroll"), (WindowsLab.Sarah, @"C:\Lab\HR"), (WindowsLab.Contractor1, @"C:\Lab\Board") })
            foreach (var net in new[] { false, true })
            {
                var it = new AskIntent { Kind = AskKind.Can, AccountId = acct, Path = path, Network = net };
                var a = Ask.Answer(c, it);
                var r = new Vera.Engine.Access.AccessService(c.D).Evaluate(acct, path, net);
                foreach (var v in a.Rights) Assert.Equal(r.Allowed(v.Right), v.Allowed, $"{acct} {path} {v.Right} net={net}");
            }
    }

    [Test]
    public static void Unknown_and_removed_names_are_said_plainly()
    {
        var c = Ctx();
        var a = Ask.Run(c, "what can zebedee access");
        Assert.Equal(AskKind.Help, a.Intent.Kind);
        Assert.True(a.Headline.Contains("no account called “zebedee”"), a.Headline);
        // an account present in the earlier scan and gone from this one
        c.Previous!.Principals.Add(new Principal { Id = WindowsLab.Sid(1099), Name = @"WIN-LAB-01\Ghost", Kind = PrincipalKind.User });
        var b = Ask.Run(c, "can ghost read hr");
        Assert.True(b.Intent.Kind == AskKind.Help && b.Headline.Contains("since been removed"), b.Headline);
    }

    [Test]
    public static void Finding_explanations_show_the_score_arithmetic()
    {
        var c = Ctx(1);
        var reg = new FindingRegister();
        var rc = new Vera.Engine.Rules.RuleContext { D = c.D, Cls = c.Cls, Cfg = c.Cfg, Now = Now, Baseline = Baseline.Load(WindowsLabRuleTests.Root("config/baseline.windows.json")) };
        reg.Apply(c.D, Vera.Engine.Rules.RuleEngine.Run(rc), c.Cls, Now);
        var c2 = new AskContext { D = c.D, Cls = c.Cls, Cfg = c.Cfg, Register = reg, Queries = c.Queries };
        var crit = reg.Findings.First(f => reg.Latest(f.Id)!.Rating == Rating.Critical);
        var a = Ask.Run(c2, $"why is {crit.Id.ToLowerInvariant()} critical?");
        Assert.Equal(AskKind.Finding, a.Intent.Kind);
        Assert.True(a.Blocks.Any(b => b.Rows.Any(r => r[0] == "Score" && r[1].Contains("→ Critical"))), "score row");
    }
}
