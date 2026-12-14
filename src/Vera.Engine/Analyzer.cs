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
        var applied = register.Apply(scan, rules, cls, t);
        return new Outcome { Rules = rules, Applied = applied };
    }
}
