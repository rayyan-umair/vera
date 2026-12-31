using Vera.Core;
using Vera.Engine.Rules;

namespace Vera.Engine;

public sealed class LifecycleException(string message) : Exception(message);

/// <summary>
/// The findings register and its state machine (section 2).
/// People set Remediation planned, Remediated, Risk accepted and Closed. Only VERA sets Verified, Verification failed and Reopened,
/// and only from a scan that re-read the target.
/// </summary>
public sealed class FindingRegister
{
    public List<Finding> Findings { get; } = new();
    public List<FindingInstance> Instances { get; } = new();
    public List<FindingEvent> Events { get; } = new();
    public List<RiskAcceptance> Acceptances { get; } = new();

    public const string Vera = "VERA";

    /// <summary>The database revision this register was loaded from; saving over a newer one is refused (see VeraStore.SaveRegister).</summary>
    public long Revision { get; set; }

    public Finding? Get(string id) => Findings.FirstOrDefault(f => f.Id == id);

    // finding id → its newest instance; rebuilt when instances were added or replaced since
    private readonly Dictionary<string, FindingInstance> _latest = new();
    private int _latestCount = -1;

    public FindingInstance? Latest(string findingId)
    {
        if (_latestCount != Instances.Count)
        {
            _latest.Clear();
            foreach (var i in Instances) _latest[i.FindingId] = i;
            _latestCount = Instances.Count;
        }
        return _latest.GetValueOrDefault(findingId);
    }

    /// <summary>Still to deal with: not verified, closed or accepted. The one definition every count and list uses.</summary>
    public static bool IsOpen(Finding f) => f.Status is not (FindingStatus.Verified or FindingStatus.Closed or FindingStatus.RiskAccepted);

    /// <summary>
    /// A re-scan proved the fix: Verified now, or Closed by a person after VERA verified it. A finding VERA closed because it
    /// no longer applies (same scan, new classification) was never verified and does not count.
    /// </summary>
    public bool WasVerified(Finding f) =>
        f.Status == FindingStatus.Verified || (f.Status == FindingStatus.Closed && Events.Any(e => e.FindingId == f.Id && e.To == FindingStatus.Verified));

    private string NextId() => $"F-{Findings.Count + 1:0000}";

    /// <summary>F-9999 before F-10000: by number, not by text.</summary>
    public static int IdNumber(string id) => int.TryParse(id.AsSpan(id.IndexOf('-') + 1), out var n) ? n : int.MaxValue;

    public sealed class ApplyResult
    {
        public List<Finding> New { get; } = new();
        public List<Finding> Verified { get; } = new();
        public List<Finding> VerificationFailed { get; } = new();
        public List<Finding> Reopened { get; } = new();
        public List<(Finding finding, string reason)> NotVerifiable { get; } = new();
        public List<Finding> AcceptanceExpired { get; } = new();
        /// <summary>Not raised any more because a classification, baseline or policy changed, not the system: closed, never Verified.</summary>
        public List<Finding> NoLongerApplies { get; } = new();
        /// <summary>Marked remediated, but this analysis used the scan from before the fix: only a new scan can judge it.</summary>
        public List<Finding> AwaitingRescan { get; } = new();
        public int StillOpen { get; set; }
    }

    /// <summary>Apply one analysed scan to the register.</summary>
    public ApplyResult Apply(ScanData scan, RuleEngine.Result analysis, ClassificationResolver cls, DateTimeOffset now, IReadOnlySet<string>? excused = null)
    {
        var res = new ApplyResult();
        var hostId = scan.Host.Id;
        ExpireAcceptances(now, res);

        FollowMovedSudoRules(scan, analysis);

        var seen = new HashSet<string>();
        var byFingerprint = new Dictionary<string, Finding>();
        foreach (var f in Findings) byFingerprint.TryAdd(f.Fingerprint, f);
        foreach (var ob in analysis.Observations)
        {
            var rule = RuleEngine.Get(ob.RuleId)!;
            var fp = Fingerprint.Of(hostId, ob.RuleId, ob.TargetType, ob.TargetKey, ob.PrincipalId, scan.Platform);
            if (!seen.Add(fp)) continue;
            var c = ob.ImpactOverride ?? (ob.ImpactPath is null ? Classification.Internal : cls.Of(ob.ImpactPath));
            var (impact, likelihood, score, rating) = Scoring.Score(c, rule.BaseLikelihood, ob.NetworkExposed);

            var f = byFingerprint.GetValueOrDefault(fp);
            // The scan this finding was last seen in. Analysing that same scan again cannot judge anything that happened
            // after it: a fix marked done since then is neither proved nor refuted, and nothing can have "returned".
            var sameScan = f is not null && Latest(f.Id)?.ScanId == scan.Scan.Id;
            if (f is null)
            {
                f = new Finding
                {
                    Id = NextId(), Fingerprint = fp, HostId = hostId, RuleId = ob.RuleId, TargetType = ob.TargetType, TargetKey = ob.TargetKey,
                    PrincipalId = ob.PrincipalId, Title = ob.Title, Status = FindingStatus.Open, Created = now
                };
                Findings.Add(f);
                byFingerprint[fp] = f;
                Log(f, null, FindingStatus.Open, Vera, now, $"Raised by {ob.RuleId} in scan {scan.Scan.Id}");
                res.New.Add(f);
            }
            else
            {
                f.Title = ob.Title;
                switch (f.Status)
                {
                    case FindingStatus.Remediated when sameScan:
                        res.AwaitingRescan.Add(f);
                        break;
                    // closed earlier because this scan's tags or baseline said it did not apply; they changed back
                    case FindingStatus.Closed when sameScan && !WasVerified(f):
                        Move(f, FindingStatus.Open, Vera, now, $"Applies again when scan {scan.Scan.Id} is analysed with the current classifications and baselines");
                        f.ClosedOn = null;
                        res.StillOpen++;
                        break;
                    case FindingStatus.Verified or FindingStatus.Closed when sameScan:
                        break;
                    case FindingStatus.Remediated:
                        Move(f, FindingStatus.VerificationFailed, Vera, now, $"Re-scan {scan.Scan.Id} still sees the condition");
                        res.VerificationFailed.Add(f);
                        break;
                    case FindingStatus.Verified:
                    case FindingStatus.Closed:
                        Move(f, FindingStatus.Reopened, Vera, now, $"Condition returned in scan {scan.Scan.Id}");
                        f.ClosedOn = null;
                        res.Reopened.Add(f);
                        break;
                    default:
                        res.StillOpen++;
                        break;
                }
            }
            if (sameScan) Instances.RemoveAll(i => i.FindingId == f.Id && i.ScanId == scan.Scan.Id);   // one verdict per scan: the current one
            _latestCount = -1;
            Instances.Add(new FindingInstance
            {
                FindingId = f.Id, ScanId = scan.Scan.Id, Impact = impact, Likelihood = likelihood, Score = score, Rating = rating,
                Classification = c, EvidenceJson = Json.Write(ob.Evidence, false), AffectedCount = ob.AffectedCount,
                Recommendation = ob.Recommendation, Remediation = ob.Remediation
            });
        }

        // findings for this host that were not observed: verify only what this scan could actually re-read
        var ranRules = analysis.RulesRun.ToHashSet();
        foreach (var f in Findings.Where(f => f.HostId == hostId && !seen.Contains(f.Fingerprint) && f.Source == "rule"))
        {
            if (f.Status is FindingStatus.Verified or FindingStatus.Closed) continue;
            if (!ranRules.Contains(f.RuleId)) continue;
            var why = WhyNotVerifiable(scan, f, analysis);
            if (why is not null)
            {
                res.NotVerifiable.Add((f, why));
                f.LastNote = $"Not verified by scan {scan.Scan.Id}: {why}";
                continue;
            }
            // Verified means a later scan re-read the target and the condition is gone. Analysing the same scan again
            // (after tagging folders or adding a baseline) changes the verdict, not the system, so it proves no fix.
            if (Latest(f.Id)?.ScanId == scan.Scan.Id)
            {
                Move(f, FindingStatus.Closed, Vera, now, $"No longer raised when scan {scan.Scan.Id} was analysed again with the current classifications and baselines. Nothing on disk changed, so this is not a fix.");
                f.ClosedOn = now;
                res.NoLongerApplies.Add(f);
                continue;
            }
            var excuse = excused?.Contains(f.Fingerprint) == true ? "The condition is still there, but a baseline entry or policy setting now accepts it" : Reclassified(f, cls);
            if (excuse is not null)
            {
                Move(f, FindingStatus.Closed, Vera, now, $"{excuse} (scan {scan.Scan.Id}). This is not a fix.");
                f.ClosedOn = now;
                res.NoLongerApplies.Add(f);
                continue;
            }
            var note = f.Status == FindingStatus.Remediated ? $"Re-scan {scan.Scan.Id} re-read the target; the condition is gone"
                                                           : $"Re-scan {scan.Scan.Id} re-read the target; the condition is gone (fixed without a remediation record)";
            if (f.TargetType == TargetType.Object && scan.Get(Strip(f.TargetKey)) is null) note += "; the object was removed";
            Move(f, FindingStatus.Verified, Vera, now, note);
            res.Verified.Add(f);
        }
        // access-review removals: verified when the principal no longer has access
        var access = new Lazy<Access.AccessService>(() => new Access.AccessService(scan));
        foreach (var f in Findings.Where(f => f.HostId == hostId && f.Source == "review" && f.Status is not (FindingStatus.Verified or FindingStatus.Closed or FindingStatus.RiskAccepted)))
        {
            // a decision made on this very scan: the fix can only show up in a later one
            if (f.RaisedInScan == scan.Scan.Id) { if (f.Status == FindingStatus.Remediated) res.AwaitingRescan.Add(f); continue; }
            if (scan.IsErrorAt(f.TargetKey) || scan.Get(f.TargetKey) is null) { res.NotVerifiable.Add((f, "the reviewed folder could not be read")); continue; }
            var still = access.Value.ObjectView(f.TargetKey).Any(p => p.PrincipalId == f.PrincipalId);
            if (!still) { Move(f, FindingStatus.Verified, Vera, now, $"Re-scan {scan.Scan.Id}: the principal no longer has access"); res.Verified.Add(f); }
            else if (f.Status == FindingStatus.Remediated) { Move(f, FindingStatus.VerificationFailed, Vera, now, $"Re-scan {scan.Scan.Id}: the principal still has access"); res.VerificationFailed.Add(f); }
        }
        return res;
    }

    /// <summary>"C:\\x\\f.docx:stream" → "C:\\x\\f.docx". Linux paths may contain ':' and are never stripped.</summary>
    private static string Strip(string key) => PathUtil.IsWindowsPath(key) && key.Count(ch => ch == ':') >= 2 ? key[..key.LastIndexOf(':')] : key;

    /// <summary>Unreadable never means fixed.</summary>
    public static string? WhyNotVerifiable(ScanData scan, Finding f, RuleEngine.Result analysis)
    {
        if (analysis.CannotEvaluate.Any(u => u.RuleId == f.RuleId && u.TargetKey == f.TargetKey)) return "the rule could not be evaluated for this target";
        if (analysis.Failures.ContainsKey(f.RuleId)) return "the rule failed to run";
        // the entry may still be there while its name could not be looked up (domain controller unreachable)
        if (f.PrincipalId is { } fpid && f.RuleId is "R06" or "R07" && scan.Errors.Any(e => e.Path == "(names)" && e.Operation.EndsWith(f.PrincipalId!, StringComparison.Ordinal)))
            return "the account name could not be looked up in this scan";
        switch (f.TargetType)
        {
            case TargetType.Object:
                var path = f.TargetKey;
                var obj = scan.Get(path);
                if (obj is null && Strip(path) != path) { path = Strip(path); obj = scan.Get(path); }
                if (!scan.IsWithinRoots(path)) return "the target is outside this scan's roots";
                if (scan.IsErrorAt(path)) return "the target or a parent folder could not be read";
                if (obj is null)
                {
                    var parent = PathUtil.Parent(path);
                    if (parent is null || scan.Get(parent) is null || scan.IsErrorAt(parent)) return "the target was not found and its parent folder was not read";
                    if (scan.Scan.DepthLimit is { } dl && (scan.Get(parent)!.Depth >= dl)) return "the target is beyond the scan's depth limit";
                }
                return null;
            case TargetType.Share:
            case TargetType.Host:
            case TargetType.SudoRule:
            case TargetType.Account:
            case TargetType.Group:
                if (!scan.Scan.Elevated && scan.Platform != Platform.Windows) return "host-level data needs an elevated (root) scan";
                // account, group and share lists that failed to read leave a marker such as "(accounts)": a missing entry then proves nothing
                foreach (var (marker, types) in HostData)
                    if (types.Contains(f.TargetType) && f.RuleId != "R14" && scan.Errors.Any(e => e.Path == marker)) return $"the list of {marker.Trim('(', ')')} could not be read completely";
                if (f.RuleId == "R18" && KeyFilesUnread(scan, f)) return "the account's authorized_keys could not be read";
                if (f.TargetType == TargetType.SudoRule && scan.Errors.FirstOrDefault(e => e.Path.StartsWith("/etc/sudoers", StringComparison.Ordinal)) is { } se) return $"{se.Path} could not be read";
                return null;
        }
        return null;
    }

    /// <summary>Rules that only look at classified data: when the tag changed since the finding was seen, silence is the tag's doing.</summary>
    private string? Reclassified(Finding f, ClassificationResolver cls)
    {
        if (f.TargetType != TargetType.Object || Latest(f.Id) is not { } last) return null;
        var now = cls.Of(f.TargetKey);
        return f.RuleId switch
        {
            "R02" or "R05" or "R09" or "R13" when now < last.Classification => $"The data is now classified {now} instead of {last.Classification}, so the rule no longer looks at it",
            "R10" when now != last.Classification => $"The folder is now classified {now} instead of {last.Classification}, which makes the break an intended boundary",
            _ => null
        };
    }

    /// <summary>Error markers for data that is not a file, and the targets they put in doubt.</summary>
    private static readonly (string marker, TargetType[] types)[] HostData =
    {
        ("(accounts)", new[] { TargetType.Account, TargetType.Group }),
        ("(groups)", new[] { TargetType.Group, TargetType.Host, TargetType.Account }),
        ("(shares)", new[] { TargetType.Share }),
    };

    private static bool KeyFilesUnread(ScanData scan, Finding f)
    {
        var home = scan.Principal(f.PrincipalId ?? f.TargetKey)?.Home;
        return home is { Length: > 1 } && scan.Errors.Any(e => e.Path.StartsWith(home.TrimEnd('/') + "/.ssh", StringComparison.Ordinal));
    }

    /// <summary>
    /// A sudo finding is keyed by file and line. Adding a comment above the rule moves the line without fixing anything, so a
    /// finding whose line is no longer reported follows the same rule text for the same principal to its new line in that file.
    /// </summary>
    private void FollowMovedSudoRules(ScanData scan, RuleEngine.Result analysis)
    {
        static string FileOf(string key) => key.LastIndexOf(':') is > 0 and var c ? key[..c] : key;
        var seen = analysis.Observations.Where(o => o.TargetType == TargetType.SudoRule).ToList();
        if (seen.Count == 0) return;
        string Fp(Observation o, string key) => Fingerprint.Of(scan.Host.Id, o.RuleId, o.TargetType, key, o.PrincipalId, scan.Platform);
        var current = seen.Select(o => Fp(o, o.TargetKey)).ToHashSet();
        var known = Findings.Select(f => f.Fingerprint).ToHashSet();
        foreach (var o in seen.Where(o => !known.Contains(Fp(o, o.TargetKey))))
        {
            var text = o.Evidence.GetValueOrDefault("rule");
            if (text is null) continue;
            var f = Findings.FirstOrDefault(x => x.HostId == scan.Host.Id && x.RuleId == o.RuleId && x.TargetType == TargetType.SudoRule && x.PrincipalId == o.PrincipalId
                && !current.Contains(x.Fingerprint) && x.Status is not (FindingStatus.Verified or FindingStatus.Closed) && FileOf(x.TargetKey) == FileOf(o.TargetKey)
                && Latest(x.Id) is { } i && Json.Read<Dictionary<string, string>>(i.EvidenceJson).GetValueOrDefault("rule") == text);
            if (f is null) continue;
            f.TargetKey = o.TargetKey;
            f.Fingerprint = Fp(o, o.TargetKey);
            current.Add(f.Fingerprint);
        }
    }

    private void ExpireAcceptances(DateTimeOffset now, ApplyResult res)
    {
        foreach (var a in Acceptances.ToList())
        {
            var f = Get(a.FindingId);
            if (f is null || f.Status != FindingStatus.RiskAccepted) continue;
            if (DateOnly.FromDateTime(now.UtcDateTime) > a.Expires)
            {
                Move(f, FindingStatus.Open, Vera, now, $"Risk acceptance expired on {a.Expires:yyyy-MM-dd}");
                res.AcceptanceExpired.Add(f);
            }
        }
    }

    // ── people's transitions ──

    private static readonly Dictionary<FindingStatus, FindingStatus[]> PersonMoves = new()
    {
        [FindingStatus.Open] = new[] { FindingStatus.RemediationPlanned, FindingStatus.RiskAccepted },
        [FindingStatus.Reopened] = new[] { FindingStatus.RemediationPlanned, FindingStatus.RiskAccepted },
        [FindingStatus.VerificationFailed] = new[] { FindingStatus.RemediationPlanned, FindingStatus.Remediated, FindingStatus.RiskAccepted },
        [FindingStatus.RemediationPlanned] = new[] { FindingStatus.Remediated, FindingStatus.RiskAccepted },
        [FindingStatus.Verified] = new[] { FindingStatus.Closed },
        [FindingStatus.RiskAccepted] = new[] { FindingStatus.RemediationPlanned },
    };

    public static IReadOnlyList<FindingStatus> AllowedFor(FindingStatus s) => PersonMoves.TryGetValue(s, out var a) ? a : Array.Empty<FindingStatus>();

    public void Plan(string id, string owner, DateOnly due, string actor, DateTimeOffset now, string? note = null)
    {
        var f = Get(id) ?? throw new LifecycleException($"No finding {id}");
        if (string.IsNullOrWhiteSpace(owner)) throw new LifecycleException("Remediation planned needs an owner");
        f.Owner = owner; f.DueDate = due;
        PersonMove(f, FindingStatus.RemediationPlanned, actor, now, note ?? $"Owner {owner}, due {due:yyyy-MM-dd}");
    }

    public void MarkRemediated(string id, string actor, DateTimeOffset now, string? note = null) =>
        PersonMove(Get(id) ?? throw new LifecycleException($"No finding {id}"), FindingStatus.Remediated, actor, now, note ?? "Fix applied; awaiting re-scan");

    public void Close(string id, string actor, DateTimeOffset now, string? note = null)
    {
        var f = Get(id) ?? throw new LifecycleException($"No finding {id}");
        PersonMove(f, FindingStatus.Closed, actor, now, note ?? "Signed off");
        f.ClosedOn = now;
    }

    public void Accept(string id, string justification, string approver, DateOnly expires, string actor, DateTimeOffset now)
    {
        var f = Get(id) ?? throw new LifecycleException($"No finding {id}");
        if (string.IsNullOrWhiteSpace(justification) || string.IsNullOrWhiteSpace(approver)) throw new LifecycleException("Risk acceptance needs a justification and an approver");
        if (expires <= DateOnly.FromDateTime(now.UtcDateTime)) throw new LifecycleException("Risk acceptance needs an expiry date in the future");
        PersonMove(f, FindingStatus.RiskAccepted, actor, now, $"Accepted by {approver} until {expires:yyyy-MM-dd}: {justification}");
        Acceptances.RemoveAll(a => a.FindingId == id);
        Acceptances.Add(new RiskAcceptance { FindingId = id, Justification = justification, Approver = approver, AcceptedOn = now, Expires = expires });
    }

    /// <summary>People may never set Verified, Verification failed or Reopened.</summary>
    public void PersonMove(Finding f, FindingStatus to, string actor, DateTimeOffset now, string? note)
    {
        if (to is FindingStatus.Verified or FindingStatus.VerificationFailed or FindingStatus.Reopened)
            throw new LifecycleException($"Only VERA can set {to}, and only from a re-scan");
        if (!AllowedFor(f.Status).Contains(to))
            throw new LifecycleException($"Cannot move {f.Id} from {f.Status} to {to}");
        Move(f, to, actor, now, note);
    }

    private void Move(Finding f, FindingStatus to, string actor, DateTimeOffset now, string? note)
    {
        var from = f.Status;
        f.Status = to;
        f.LastNote = note;
        Log(f, from, to, actor, now, note);
    }

    private void Log(Finding f, FindingStatus? from, FindingStatus to, string actor, DateTimeOffset now, string? note) =>
        Events.Add(new FindingEvent { FindingId = f.Id, Time = now, Actor = actor, From = from, To = to, Note = note });

    /// <summary>A finding raised by an access review decision of Remove.</summary>
    public Finding RaiseFromReview(ScanData scan, ReviewDecision d, string principalName, DateTimeOffset now)
    {
        var fp = Fingerprint.Of(scan.Host.Id, "REVIEW", TargetType.Object, d.Path, d.PrincipalId, scan.Platform);
        var f = Findings.FirstOrDefault(x => x.Fingerprint == fp);
        if (f is not null)
        {
            // access that was removed once and is being removed again: back to work, with the earlier history kept
            if (f.Status is FindingStatus.Verified or FindingStatus.Closed)
            {
                f.ClosedOn = null;
                Move(f, FindingStatus.Open, d.Reviewer, now, $"Reviewer {d.Reviewer} decided Remove again{(d.Comment is null ? "" : ": " + d.Comment)}");
            }
            f.RaisedInScan = scan.Scan.Id;
            return f;
        }
        f = new Finding
        {
            Id = NextId(), Fingerprint = fp, HostId = scan.Host.Id, RuleId = "REVIEW", Source = "review", TargetType = TargetType.Object,
            TargetKey = d.Path, PrincipalId = d.PrincipalId, Title = $"Access review: remove {principalName} from {d.Path}", Status = FindingStatus.Open, Created = now,
            RaisedInScan = scan.Scan.Id
        };
        Findings.Add(f);
        Log(f, null, FindingStatus.Open, d.Reviewer, now, $"Reviewer {d.Reviewer} decided Remove{(d.Comment is null ? "" : ": " + d.Comment)}");
        return f;
    }
}
