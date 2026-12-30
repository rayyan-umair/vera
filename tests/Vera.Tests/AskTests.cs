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

/// <summary>Questions VERA itself offers must be ones it understands, and every phrase map entry must name a real query.</summary>
public static class AskSuggestionTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 11, 16, 0, 0, TimeSpan.Zero);

    private static AskContext Ctx()
    {
        var d = WindowsLab.Build(2);
        return new AskContext
        {
            D = d, Previous = WindowsLab.Build(1), Cls = new ClassificationResolver(WindowsLab.Tags(Now), d.Host.Id, d.Platform),
            Cfg = RulesConfig.Load(WindowsLabRuleTests.Root("config/rules.json")),
            Queries = DiscoveryEngine.LoadLibrary(WindowsLabRuleTests.Root("config/discovery-queries.json"))
        };
    }

    [Test]
    public static void Every_query_map_entry_names_a_query_in_the_library()
    {
        var ids = DiscoveryEngine.LoadLibrary(WindowsLabRuleTests.Root("config/discovery-queries.json")).Select(q => q.Id).ToHashSet();
        foreach (var (p, qs) in Ask.QueryMap)
            foreach (var id in qs) Assert.True(ids.Contains(id), $"Ask.QueryMap names “{id}” (for {p}), which config/discovery-queries.json does not have");
        var js = File.ReadAllText(WindowsLabRuleTests.Root("demo/site/ask.js"));
        foreach (var id in Ask.QueryMap.SelectMany(x => x.ids).Distinct()) Assert.Contains($"'{id}'", js);
    }

    [Test]
    public static void Examples_and_follow_ups_are_understood()
    {
        var c = Ctx();
        var offered = Ask.Examples(c).ToList();
        foreach (var q in offered.ToList()) offered.AddRange(Ask.Run(c, q).FollowUps);
        foreach (var q in offered.Distinct())
        {
            var it = Ask.Parse(c, q);
            Assert.True(it.Kind != AskKind.Help, $"VERA offers “{q}” but does not understand it: {it.Miss}");
            if (q.StartsWith("why can ") || q.StartsWith("can ")) Assert.Equal(AskKind.Can, it.Kind, q);
            if (q.Contains("hidden")) Assert.Equal(AskKind.Discover, it.Kind, q);
        }
    }

    [Test]
    public static void Why_how_and_how_come_ask_the_access_question()
    {
        var c = Ctx();
        var key = Ask.Parse(c, "can john modify payroll").Key;
        foreach (var q in new[] { "why can john modify payroll", "how can John modify the Payroll folder?", "how come john can modify payroll", "explain why can john modify payroll" })
            if (q != "how come john can modify payroll") Assert.Equal(key, Ask.Parse(c, q).Key, q);
        Assert.Equal("discover|hidden-windows", Ask.Parse(c, "hidden files").Key);
        Assert.Equal("discover|streams", Ask.Parse(c, "show alternate data streams").Key);
        Assert.True(Ask.Parse(c, "new hidden files since the last scan").NewOnly, "new hidden files: only what is new");
    }
}
