using Vera.Core;
using Vera.Engine.Rules;

namespace Vera.Engine;

/// <summary>One call from a stored scan to an updated register: rules → scores → lifecycle.</summary>
public static class Analyzer
{
    public sealed class Outcome
    {
        public RuleEngine.Result Rules { get; init; } = new();
        public FindingRegister.ApplyResult Applied { get; init; } = new();
    }

    public static Outcome Analyze(ScanData scan, FindingRegister register, IEnumerable<ClassificationTag> tags, RulesConfig cfg, Baseline baseline,
                                  IReadOnlyList<ReviewDecision>? reviews = null, DateTimeOffset? now = null)
    {
        var t = now ?? DateTimeOffset.UtcNow;
        var cls = new ClassificationResolver(tags, scan.Host.Id, scan.Platform);
        var ctx = new RuleContext { D = scan, Cfg = cfg, Baseline = baseline, Cls = cls, Reviews = reviews ?? Array.Empty<ReviewDecision>(), Now = t };
        var rules = RuleEngine.Run(ctx);
        var applied = register.Apply(scan, rules, cls, t, Excused(scan, register, rules, ctx));
        return new Outcome { Rules = rules, Applied = applied };
    }

    /// <summary>
    /// Findings this analysis did not raise although the condition is still there: a baseline entry, an intended boundary, a
    /// service account or a looser threshold now excuses them. Found by running the same rules without those exceptions.
    /// They are closed as no longer applicable; calling them Verified would present a policy change as a fix.
    /// </summary>
    private static HashSet<string> Excused(ScanData scan, FindingRegister register, RuleEngine.Result rules, RuleContext ctx)
    {
        static string Fp(ScanData d, Observation o) => Fingerprint.Of(d.Host.Id, o.RuleId, o.TargetType, o.TargetKey, o.PrincipalId, d.Platform);
        var seen = rules.Observations.Select(o => Fp(scan, o)).ToHashSet();
        var gone = register.Findings.Where(f => f.HostId == scan.Host.Id && f.Source == "rule" && f.Status is not (FindingStatus.Verified or FindingStatus.Closed) && !seen.Contains(f.Fingerprint))
                                    .Select(f => f.RuleId).ToHashSet();
        if (gone.Count == 0) return new();
        var plain = new RulesConfig();
        var strict = Json.Read<RulesConfig>(Json.Write(ctx.Cfg, false));
        strict.Boundaries = new(); strict.ServiceAccounts = new();
        strict.DormantDays = Math.Min(plain.DormantDays, strict.DormantDays);
        strict.ReviewMaxAgeDays = Math.Min(plain.ReviewMaxAgeDays, strict.ReviewMaxAgeDays);
        strict.PrivilegedThreshold = Math.Min(plain.PrivilegedThreshold, strict.PrivilegedThreshold);
        return RuleEngine.Run(new RuleContext { D = scan, Cfg = strict, Baseline = new Baseline(), Cls = ctx.Cls, Reviews = ctx.Reviews, Now = ctx.Now }, gone)
            .Observations.Select(o => Fp(scan, o)).Where(fp => !seen.Contains(fp)).ToHashSet();
    }
}
