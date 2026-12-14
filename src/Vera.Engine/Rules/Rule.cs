using Vera.Core;

namespace Vera.Engine.Rules;

public abstract class Rule
{
    public abstract string Id { get; }
    public abstract string Name { get; }
    public abstract Platform[] Platforms { get; }
    public abstract int BaseLikelihood { get; }
    public abstract string Controls { get; }
    public abstract string Rationale { get; }

    public bool RunsOn(Platform p) => Platforms.Contains(p);

    public abstract IEnumerable<Observation> Evaluate(RuleContext c);

    protected Observation New(RuleContext c, TargetType type, string key, string title, string recommendation,
                              string? remediation = null, string? principal = null, string? impactPath = null, Classification? impact = null)
    {
        var ip = impactPath ?? (type == TargetType.Object ? key : null);
        return new Observation
        {
            RuleId = Id, TargetType = type, TargetKey = key, Title = title, Recommendation = recommendation,
            Remediation = remediation, PrincipalId = principal, ImpactPath = ip, ImpactOverride = impact,
            NetworkExposed = c.NetworkExposed(ip)
        };
    }

    protected static readonly Platform[] Both = { Platform.Windows, Platform.Linux };
    protected static readonly Platform[] WindowsOnly = { Platform.Windows };
    protected static readonly Platform[] LinuxOnly = { Platform.Linux };
}

public sealed class RuleEngine
{
    public static IReadOnlyList<Rule> All { get; } = new Rule[]
    {
        new R01BroadWrite(), new R02BroadReadSensitive(), new R03WritableSystemPath(), new R04OpenShare(), new R05NoReview(),
        new R06IndividualGrant(), new R07OrphanedPrincipal(), new R08ExplicitDeny(), new R09UnexpectedOwner(), new R10InheritanceBreak(),
        new R11PrivilegedCount(), new R12DormantAccount(), new R13NotAudited(), new R14HostAuditing(), new R15Setuid(),
        new R16Capability(), new R17Sudo(), new R18SshKeys(), new R19HiddenExecutable(), new R20TempMounts(),
        new R21ImmutableFile(), new R22AlternateStream(), new R23OpenHome()
    };

    public static Rule? Get(string id) => All.FirstOrDefault(r => r.Id == id);

    public sealed class Result
    {
        public List<Observation> Observations { get; } = new();
        public List<Unevaluated> CannotEvaluate { get; } = new();
        public List<string> RulesRun { get; } = new();
        public Dictionary<string, string> Failures { get; } = new();
    }

    public static Result Run(RuleContext c, IEnumerable<string>? only = null)
    {
        var r = new Result();
        foreach (var rule in All.Where(x => x.RunsOn(c.P) && (only is null || only.Contains(x.Id))))
        {
            r.RulesRun.Add(rule.Id);
            try { using (Perf.Stage($"rule {rule.Id}")) r.Observations.AddRange(rule.Evaluate(c)); }
            catch (Exception ex) { r.Failures[rule.Id] = ex.Message; }
        }
        r.CannotEvaluate.AddRange(c.CannotEvaluate);
        return r;
    }
}
