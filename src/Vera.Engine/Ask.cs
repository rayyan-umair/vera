using System.Text.RegularExpressions;
using Vera.Core;
using Vera.Engine.Access;
using Vera.Engine.Rules;

namespace Vera.Engine;

/// <summary>
/// Plain-language questions over a scan, answered by the same engines as everything else. No model, no network:
/// a small grammar picks the intent, a resolver maps words to accounts and paths (with typo tolerance), and the answer
/// says how the question was understood so a wrong guess is visible at once.
/// </summary>
public enum AskKind { Can, WhoCan, WhatCan, Changes, Findings, Finding, Discover, Root, Account, Path, Help }

public sealed class AskIntent
{
    public AskKind Kind { get; set; }
    public string? AccountId { get; set; }
    /// <summary>The name as resolved (two accounts can share a UID: toor and root).</summary>
    public string? AccountName { get; set; }
    /// <summary>"anyone" for the broad identity (other / Everyone / Users).</summary>
    public bool Anyone { get; set; }
    public string? Path { get; set; }
    public Right? Right { get; set; }
    public bool Network { get; set; }
    public string? FindingId { get; set; }
    public string? QueryId { get; set; }
    /// <summary>Only what is new since the previous scan ("new hidden files").</summary>
    public bool NewOnly { get; set; }
    public string? Rating { get; set; }
    public string? Status { get; set; }
    /// <summary>When nothing matched: what was not found, said plainly.</summary>
    public string? Miss { get; set; }
    /// <summary>Words that were corrected or guessed, shown to the user ("jhon" → john).</summary>
    public List<string> Corrections { get; set; } = new();

    /// <summary>Stable key: the same question in other words gives the same key (used to look up exported answers).</summary>
    public string Key => Kind switch
    {
        AskKind.Can => $"can|{(Anyone ? "anyone" : AccountId)}|{Path}|{(Network ? "net" : "local")}",
        AskKind.WhoCan => $"who|{Path}|{(Network ? "net" : "local")}",
        AskKind.WhatCan => $"what|{(Anyone ? "anyone" : AccountId)}",
        AskKind.Changes => $"changes|{Path}",
        AskKind.Findings => $"findings|{Rating}|{Status}",
        AskKind.Finding => $"finding|{FindingId}",
        AskKind.Discover => $"discover|{QueryId}",
        AskKind.Root => "root",
        AskKind.Account => $"account|{AccountId}",
        AskKind.Path => $"path|{Path}",
        _ => "help"
    };
}

public sealed class AskVerdict
{
    public Right Right { get; set; }
    public bool Allowed { get; set; }
    public string Reason { get; set; } = "";
    public List<string> Chain { get; set; } = new();
    public string? DecidingPath { get; set; }
}

public sealed class AskBlock
{
    public string Title { get; set; } = "";
    public List<string> Columns { get; set; } = new();
    public List<List<string>> Rows { get; set; } = new();
    /// <summary>Optional: a command to copy (fix or shell equivalent).</summary>
    public string? Command { get; set; }
    public string? Note { get; set; }
}

public sealed class AskAnswer
{
    public string Question { get; set; } = "";
    public AskIntent Intent { get; set; } = new();
    public string Key => Intent.Key;
    /// <summary>The question as VERA understood it, with every name resolved.</summary>
    public string Understood { get; set; } = "";
    /// <summary>yes, no, partly, or null when the question is not yes/no.</summary>
    public string? Verdict { get; set; }
    public string Headline { get; set; } = "";
    public List<AskVerdict> Rights { get; set; } = new();
    public List<AskBlock> Blocks { get; set; } = new();
    public List<string> FindingIds { get; set; } = new();
    public List<string> FollowUps { get; set; } = new();
    public double Milliseconds { get; set; }
}

public sealed class AskContext
{
    public required ScanData D { get; init; }
    public ScanData? Previous { get; init; }
    public FindingRegister Register { get; init; } = new();
    public required ClassificationResolver Cls { get; init; }
    public RulesConfig Cfg { get; init; } = new();
    public List<QueryDef> Queries { get; init; } = new();

    private RuleContext? _rc;
    internal RuleContext Rc => _rc ??= new RuleContext { D = D, Cfg = Cfg, Cls = Cls };
    private AccessService? _access;
    internal AccessService Access => _access ??= new AccessService(D);

    // name → objects, built once; folders and tagged objects are the usual targets of a question
    private Dictionary<string, List<FsObject>>? _byName;
    internal Dictionary<string, List<FsObject>> ByName
    {
        get
        {
            if (_byName is not null) return _byName;
            var m = new Dictionary<string, List<FsObject>>(StringComparer.OrdinalIgnoreCase);
            foreach (var o in D.Objects)
            {
                if (o.IsAncestor) continue;
                var n = o.Name;
                if (n.Length == 0) continue;
                if (!m.TryGetValue(n, out var l)) m[n] = l = new List<FsObject>(1);
                l.Add(o);
            }
            return _byName = m;
        }
    }
}

public static class Ask
{
    private static readonly string[] Stop = { "the", "a", "an", "folder", "directory", "dir", "file", "files", "data", "share", "in", "on", "at", "of", "to", "into", "my", "our", "this", "that", "please", "for", "path", "under", "inside", "contents", "content", "drive" };

    private static readonly (Regex rx, Right? right)[] Verbs =
    {
        (new(@"^(read|see|open|view|look at|list|browse|get into|reach)$"), Right.Read),
        (new(@"^(write|modify|edit|change|add to|put files in|upload to|create files in|save to|overwrite)$"), Right.Write),
        (new(@"^(delete|remove|erase|wipe)$"), Right.Delete),
        (new(@"^(execute|run|launch)$"), Right.Execute),
        (new(@"^(change permissions on|chmod|change the permissions of)$"), Right.ChangePermissions),
        (new(@"^(take ownership of|take over|own)$"), Right.TakeOwnership),
        (new(@"^(access|get at|use|touch)$"), null),
    };
    private const string VerbAlt = @"read|see|open|view|look at|list|browse|get into|reach|write|modify|edit|change permissions on|change the permissions of|change|add to|put files in|upload to|create files in|save to|overwrite|delete|remove|erase|wipe|execute|run|launch|chmod|take ownership of|take over|own|access|get at|use|touch";

    private static readonly Regex RxFinding = new(@"\bf-?(\d{1,5})\b", RegexOptions.IgnoreCase);
    private static readonly Regex RxCan = new($@"^(?:can|could|is|are|does|do|will)\s+(?<who>.+?)\s+(?:be\s+)?(?:able\s+to\s+|allowed\s+to\s+)?(?<verb>{VerbAlt})\s+(?<what>.+)$");
    private static readonly Regex RxHave = new(@"^(?:does|do|has|have|did)\s+(?<who>.+?)\s+(?:still\s+)?(?:have|has|got|get)\s+(?:any\s+)?(?:(?<kind>read|write|delete|full|modify)\s+)?(?:access|rights|permission|permissions)\s+(?:to|on|for|in)\s+(?<what>.+)$");
    private static readonly Regex RxWhoCan = new($@"^(?:who|which\s+(?:accounts?|users?|people|groups?))\s+(?:else\s+)?(?:can|could|is\s+able\s+to|are\s+able\s+to|may)\s+(?<verb>{VerbAlt})\s+(?<what>.+)$");
    private static readonly Regex RxWhoHas = new(@"^(?:who|which\s+(?:accounts?|users?|people|groups?))\s+(?:else\s+)?(?:has|have|got)\s+(?:(?<kind>read|write|delete|full|modify)\s+)?(?:access|rights|permissions?)\s+(?:to|on|for|in|over)\s+(?<what>.+)$");
    private static readonly Regex RxWhatCan = new($@"^(?:what|which\s+(?:folders?|files?|paths?|data))\s+(?:can|could|does|do)\s+(?<who>.+?)\s+(?:(?<verb>{VerbAlt})|have\s+access\s+to|reach)\s*$");
    private static readonly Regex RxChanges = new(@"\b(what|anything|which|show|list)\b.*\b(changed?|changes|happened|modified|different|new|added|removed|appeared)\b|\bdiff\b|\bsince (the )?last scan\b");
    private static readonly Regex RxRoot = new(@"\b(become|get|be|act as|run as|escalate to)\s+(root|admin|administrator|system|superuser)\b|\b(who|which accounts)\s+(is|are)\s+(root|admins?|administrators?|superusers?)\b|\bprivileged (accounts|users)\b|\bsudo(ers)?\b|\buid 0\b|\badmin(istrator)?s\b");
    private static readonly Regex RxAbout = new(@"^(?:who|what)\s+is\s+(?<x>.+)$|^(?:tell me about|show me|show|about|info on|details for|explain|look up|lookup)\s+(?<x>.+)$");

    public static AskAnswer Run(AskContext c, string question)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var intent = Parse(c, question);
        var a = Answer(c, intent);
        a.Question = question;
        a.Milliseconds = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
        return a;
    }

    // ───────────────────────────── parsing ─────────────────────────────
    public static string Normalise(string q)
    {
        var s = q.Trim();
        // keep paths intact; lower-case everything else
        var parts = Regex.Split(s, @"(\s+)").Select(t => LooksLikePath(t) ? t : t.ToLowerInvariant());
        s = string.Concat(parts);
        s = Regex.Replace(s, @"[?!,;]+(\s|$)", " ").Trim();
        s = Regex.Replace(s, @"\b(can't|cannot|can not|couldn't)\b", "can");
        s = Regex.Replace(s, @"\b(doesn't|does not|don't|do not)\b", "does");
        s = Regex.Replace(s, @"\b(isn't|is not)\b", "is");
        s = Regex.Replace(s, @"\s+", " ");
        s = Regex.Replace(s, @"^(hey|hi|ok|okay|so|vera|please)[, ]+", "");
        s = Regex.Replace(s, @"^(tell me|show me|i want to know|i'd like to know|find out|check)\s+(if|whether)\s+", "can ");
        // "why can john write payroll": the access answer carries the reasoning, so ask it as "can john write payroll"
        s = Regex.Replace(s, @"^(explain\s+)?(why|how come|how)\s+(?=(can|could|does|do|is|are|has|have)\s)", "");
        return s.Trim();
    }

    private static bool LooksLikePath(string t) => t.StartsWith('/') || Regex.IsMatch(t, @"^[A-Za-z]:\\") || t.StartsWith(@"\\");

    public static AskIntent Parse(AskContext c, string question)
    {
        var q = Normalise(question);
        var it = new AskIntent { Network = c.D.Platform == Platform.Windows && Regex.IsMatch(q, @"\b(over the network|from the network|remotely|via (the )?share|through (the )?share|over smb|over nfs)\b") };
        q = Regex.Replace(q, @"\s*\b(over the network|from the network|remotely|via (the )?share|through (the )?share|over smb|over nfs|locally|right now|now|currently|today)\b\s*", " ").Trim();

        if (RxFinding.Match(q) is { Success: true } fm)
        {
            var id = $"F-{int.Parse(fm.Groups[1].Value):0000}";
            if (c.Register.Get(id) is not null) { it.Kind = AskKind.Finding; it.FindingId = id; return it; }
        }

        Match m;
        string? miss = null;
        if ((m = RxCan.Match(q)).Success || (m = RxHave.Match(q)).Success)
        {
            var whoOk = ResolveWho(c, m.Groups["who"].Value, it);
            var path = ResolvePath(c, m.Groups["what"].Value, it);
            if (!whoOk) miss = NoAccount(c, m.Groups["who"].Value);
            else if (path is null) miss = NoPath(c, m.Groups["what"].Value);
            if (whoOk && path is not null)
            {
                it.Kind = AskKind.Can; it.Path = path;
                it.Right = m.Groups["verb"].Success ? VerbRight(m.Groups["verb"].Value) : KindRight(m.Groups["kind"].Value);
                return it;
            }
        }
        if ((m = RxWhoCan.Match(q)).Success || (m = RxWhoHas.Match(q)).Success)
        {
            var path = ResolvePath(c, m.Groups["what"].Value, it);
            if (path is null && !RxRoot.IsMatch(q)) miss = NoPath(c, m.Groups["what"].Value);
            if (path is not null)
            {
                it.Kind = AskKind.WhoCan; it.Path = path;
                it.Right = m.Groups["verb"].Success ? VerbRight(m.Groups["verb"].Value) : KindRight(m.Groups["kind"].Value);
                return it;
            }
            if (RxRoot.IsMatch(q)) { it.Kind = AskKind.Root; return it; }
        }
        if ((m = RxWhatCan.Match(q)).Success && !ResolveWho(c, m.Groups["who"].Value, it)) miss = NoAccount(c, m.Groups["who"].Value);
        else if (m.Success)
        {
            it.Kind = AskKind.WhatCan;
            it.Right = m.Groups["verb"].Success ? VerbRight(m.Groups["verb"].Value) : null;
            return it;
        }
        if (miss is not null) { it.Kind = AskKind.Help; it.Miss = miss; return it; }
        if (RxRoot.IsMatch(q)) { it.Kind = AskKind.Root; return it; }
        if (RxChanges.IsMatch(q) && !Regex.IsMatch(q, @"\b(hidden|setuid|suid|writable|capabilit|executable|odd)\b") && !Regex.IsMatch(q, @"\bfindings?\b"))
        {
            it.Kind = AskKind.Changes;
            var tail = Regex.Match(q, @"\b(?:in|to|under|inside|on|at|with)\s+(?<p>.+)$");
            if (tail.Success) it.Path = ResolvePath(c, Regex.Replace(tail.Groups["p"].Value, @"\bsince.*$", ""), it);
            return it;
        }
        if (Regex.IsMatch(q, @"\b(findings?|risks?|issues?|problems?|critical|high|medium|low|verified|fixed|open|overdue|accepted|failed|worst|top|riskiest)\b") && !Regex.IsMatch(q, @"\b(hidden|setuid|suid|writable|capabilit|executable|odd names?)\b"))
        {
            it.Kind = AskKind.Findings;
            it.Rating = Regex.Match(q, @"\b(critical|high|medium|low)\b") is { Success: true } r ? Cap(r.Value) : null;
            it.Status = Regex.IsMatch(q, @"\b(verified|fixed|closed|resolved|proven)\b") ? "verified"
                      : Regex.IsMatch(q, @"\b(failed|refused|rejected)\b") ? "failed"
                      : Regex.IsMatch(q, @"\b(accepted|exceptions?)\b") ? "accepted"
                      : Regex.IsMatch(q, @"\b(planned|in progress)\b") ? "planned" : "open";
            return it;
        }
        if (BestQuery(c, q, it) is { } qd) { it.Kind = AskKind.Discover; it.QueryId = qd; return it; }

        // a bare name: an account or a path
        var about = RxAbout.Match(q) is { Success: true } am ? am.Groups["x"].Value : q;
        var wantGroup = Regex.IsMatch(about, @"\b(group|account|user)\b");
        about = Regex.Replace(about, @"\b(group|account|user)\b", "").Trim();
        var probe = new AskIntent();
        var pathProbe = new AskIntent();
        var acct = ResolveWho(c, about, probe, strict: true) && !probe.Anyone;
        var found = ResolvePath(c, about, pathProbe, loose: true);
        var pathTagged = found is not null && c.Cls.IsExplicit(found);
        if (acct && (wantGroup || !pathTagged || probe.Corrections.Count == 0 && pathProbe.Corrections.Count > 0))
        {
            it.Kind = AskKind.Account; it.AccountId = probe.AccountId; it.Corrections = probe.Corrections;
            if (found is not null) it.Corrections.Add($"{PathUtil.Name(found)} is also a folder: ask “tell me about {found}”");
            return it;
        }
        if (found is not null)
        {
            it.Kind = AskKind.Path; it.Path = found; it.Corrections = pathProbe.Corrections;
            if (acct) it.Corrections.Add($"{c.D.NameOf(probe.AccountId)} is also an account: ask “tell me about the {c.D.NameOf(probe.AccountId)} account”");
            return it;
        }
        it.Kind = AskKind.Help;
        it.Miss = Miss(c, q);
        return it;
    }

    private static string NoAccount(AskContext c, string who)
    {
        var w = Words(who).FirstOrDefault() ?? who;
        if (c.Previous?.Principals.FirstOrDefault(p => string.Equals(ShortName(p.Name), w, StringComparison.OrdinalIgnoreCase)) is { } gone)
            return $"{gone.Name} existed in the previous scan of {c.D.Host.Name} ({c.Previous.Scan.Finished:MMM d HH:mm} UTC) and has since been removed, so it has no access now.";
        var near = c.D.Principals.Where(p => p.Kind is PrincipalKind.User or PrincipalKind.Group && p.Resolved)
                     .Select(p => (n: ShortName(p.Name), dist: Distance(w, ShortName(p.Name)), user: p.Kind == PrincipalKind.User && (p.Uid is null or >= 1000)))
                     .Where(x => x.dist <= 2).OrderBy(x => x.dist).ThenByDescending(x => x.user).Select(x => x.n).Distinct().Take(3).ToList();
        return $"There is no account called “{w}” on {c.D.Host.Name}{(near.Count > 0 ? $". Did you mean {string.Join(" or ", near)}?" : ".")}";
    }

    private static string NoPath(AskContext c, string what)
    {
        var w = Words(what).LastOrDefault() ?? what;
        return $"Nothing called “{w}” was found in the scan of {c.D.Host.Name} (outside operating-system folders). Give the full path, for example {(c.D.Platform == Platform.Linux ? "/srv/" + w : @"C:\Data" + w)}.";
    }

    private static string Miss(AskContext c, string q) => $"I couldn't match “{q}” to an account, a path or a kind of question.";

    private static string Cap(string s) => char.ToUpperInvariant(s[0]) + s[1..];

    private static Right? VerbRight(string verb)
    {
        foreach (var (rx, r) in Verbs) if (rx.IsMatch(verb)) return r;
        return null;
    }

    private static Right? KindRight(string kind) => kind switch { "read" => Right.Read, "write" or "modify" => Right.Write, "delete" => Right.Delete, _ => null };

    private static string[] Words(string s) =>
        Regex.Split(s.Trim(), @"\s+").Where(w => w.Length > 0 && !Stop.Contains(w.TrimEnd('\'', 's'))).Select(w => w.Trim('\'', '"', '.', '`')).Where(w => w.Length > 0).ToArray();

    internal static bool ResolveWho(AskContext c, string text, AskIntent it, bool strict = false)
    {
        var t = Regex.Replace(text.Trim(), @"^(the\s+)?(user|account|group|member|members of|people in|anyone in)\s+", "");
        t = Regex.Replace(t, @"'s$", "");
        if (Regex.IsMatch(t, @"^(anyone|anybody|everyone|everybody|other|others|the world|world|the public|public|any user|all users|someone|somebody|guests?)$")) { it.Anyone = true; return true; }
        var words = Words(t);
        if (words.Length == 0) return false;
        var joined = string.Join(" ", words);
        foreach (var cand in new[] { joined }.Concat(words))
        {
            if (FindAccount(c, cand, out var id, out var corrected))
            {
                it.AccountId = id;
                it.AccountName = corrected ?? c.D.Principals.FirstOrDefault(p => p.Id == id && (string.Equals(p.Name, cand, StringComparison.OrdinalIgnoreCase) || ShortName(p.Name).Equals(cand, StringComparison.OrdinalIgnoreCase)))?.Name ?? c.D.NameOf(id);
                if (corrected is not null) it.Corrections.Add($"“{cand}” → {corrected}");
                return true;
            }
            if (strict) break;
        }
        return false;
    }

    private static bool FindAccount(AskContext c, string name, out string? id, out string? corrected)
    {
        id = null; corrected = null;
        var d = c.D;
        var p = d.PrincipalByName(name) ?? d.Principals.Where(x => x.Kind is PrincipalKind.User or PrincipalKind.Group)
                                                     .FirstOrDefault(x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase) || x.Name.EndsWith("\\" + name, StringComparison.OrdinalIgnoreCase));
        if (p is not null) { id = p.Id; return true; }
        if (name.Length < 4) return false;
        // one typo allowed: jhon → john, sarha → sarah
        var near = d.Principals.Where(x => x.Kind is PrincipalKind.User or PrincipalKind.Group && x.Resolved)
                               .Select(x => (x, dist: Distance(name, ShortName(x.Name))))
                               .Where(x => x.dist <= (name.Length >= 7 ? 2 : 1))
                               .OrderBy(x => x.dist).ThenBy(x => x.x.Kind == PrincipalKind.User ? 0 : 1).FirstOrDefault();
        if (near.x is null) return false;
        id = near.x.Id; corrected = near.x.Name;
        return true;
    }

    private static string ShortName(string n) => n.Contains('\\') ? n[(n.LastIndexOf('\\') + 1)..] : n;

    internal static string? ResolvePath(AskContext c, string text, AskIntent it, bool loose = false)
    {
        var raw = text.Trim().TrimEnd('?', '.', '!');
        var d = c.D;
        // explicit path
        var tokens = Regex.Split(raw, @"\s+");
        var explicitPath = tokens.FirstOrDefault(LooksLikePath);
        if (explicitPath is not null)
        {
            var p = explicitPath.TrimEnd('/', '\\');
            if (p.Length == 0) p = "/";
            if (Regex.IsMatch(p, @"^[A-Za-z]:$")) p += "\\";
            if (d.Get(p) is { } o) return o.Path;
            // a path not in the scan: closest scanned ancestor, said out loud
            // the nearest scanned folder above it, but never the root: "/" or "C:\" is not what anyone meant
            for (var anc = PathUtil.Parent(p); anc is not null && PathUtil.Parent(anc) is not null; anc = PathUtil.Parent(anc))
                if (d.Get(anc) is { } ao) { it.Corrections.Add($"{p} is not in the scan; using {ao.Path}"); return ao.Path; }
            return null;
        }
        var words = Words(raw);
        if (words.Length == 0) return null;
        // "finance payroll" → …/finance/payroll ; "payroll" → best folder named payroll
        var sep = d.Platform == Platform.Windows ? '\\' : '/';
        var name = words[^1];
        var cands = c.ByName.TryGetValue(name, out var l) ? l : null;
        if (cands is null)
        {
            // spaces in names: "q3 report" → "q3-report" / "q3_report" / "Q3 Report"
            foreach (var j in new[] { string.Join(" ", words), string.Join("-", words), string.Join("_", words), string.Join("", words) })
                if (c.ByName.TryGetValue(j, out l)) { cands = l; name = j; words = new[] { j }; break; }
        }
        if (cands is null && name.Length >= 4)
        {
            var best = c.Cls.Tags.Keys.Select(k => d.Get(k)).Where(o => o is not null)
                       .Concat(d.Objects.Where(o => o.IsDir && !o.IsAncestor && o.Depth <= 4 && !IsSystemPath(o.Path)))
                       .Select(o => (o: o!, dist: Distance(name, o!.Name.ToLowerInvariant())))
                       .Where(x => x.dist <= (name.Length >= 7 ? 2 : 1)).OrderBy(x => x.dist).ThenBy(x => Score(c, x.o, words) * -1).FirstOrDefault();
            if (best.o is not null) { it.Corrections.Add($"“{name}” → {best.o.Name}"); cands = new List<FsObject> { best.o }; }
        }
        if (cands is null) return null;
        if (loose)
        {
            // a bare word: only data locations, not one of the thousand folders the OS ships
            cands = cands.Where(o => !IsSystemPath(o.Path)).ToList();
            if (cands.Count == 0) return null;
        }
        var pick = cands.OrderByDescending(o => Score(c, o, words)).ThenBy(o => o.Path.Length).ThenBy(o => o.Path, StringComparer.Ordinal).First();
        var others = cands.Count(o => o != pick && Score(c, o, words) == Score(c, pick, words));
        if (others > 0) it.Corrections.Add($"{others + 1} objects are named {name}; using {pick.Path}");
        return pick.Path;
    }

    /// <summary>Operating-system trees: matched when named exactly, never guessed from a loose word.</summary>
    public static bool IsSystemPath(string p) =>
        p.StartsWith("/usr/") || p.StartsWith("/lib") || p.StartsWith("/proc/") || p.StartsWith("/sys/") || p.StartsWith("/snap/") || p.StartsWith("/var/lib/") ||
        p.StartsWith("/var/cache/") || p.StartsWith("/boot/") || p.StartsWith("/run/") || p.StartsWith("/etc/ssl/") || p.StartsWith("/etc/alternatives") ||
        p.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase) || p.StartsWith(@"C:\Program Files", StringComparison.OrdinalIgnoreCase) || p.StartsWith(@"C:\ProgramData", StringComparison.OrdinalIgnoreCase);

    private static int Score(AskContext c, FsObject o, string[] words)
    {
        var s = 0;
        if (c.Cls.IsExplicit(o.Path)) s += 40;
        if (c.Cls.IsSensitive(o.Path)) s += 10;
        if (o.IsDir) s += 8;
        if (c.Register.Findings.Any(f => f.HostId == c.D.Host.Id && f.TargetKey == o.Path)) s += 6;
        var sep = c.D.Platform == Platform.Windows ? '\\' : '/';
        if (words.Length > 1)
        {
            var suffix = sep + string.Join(sep, words);
            if (o.Path.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) s += 60;
            else s += words.Count(w => o.Path.Contains(sep + w + sep, StringComparison.OrdinalIgnoreCase)) * 10;
        }
        if (o.Path.StartsWith("/srv/") || o.Path.StartsWith("/home/") || o.Path.StartsWith(@"C:\Lab", StringComparison.OrdinalIgnoreCase) || o.Path.StartsWith(@"D:\", StringComparison.OrdinalIgnoreCase)) s += 4;
        if (o.Path.Contains("/usr/share/") || o.Path.Contains("/usr/lib/") || o.Path.Contains("/proc/") || o.Path.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase)) s -= 6;
        s -= o.Depth;
        return s;
    }

    /// <summary>Phrases → discovery queries, by the ids in config/discovery-queries.json; the first id that runs on this platform wins.</summary>
    public static readonly (string pattern, string[] ids)[] QueryMap =
    {
        (@"\bhidden\b.*\b(tmp|temp|shm|shared|temporary)\b|\b(tmp|temp)\b.*\bhidden\b", new[] { "hidden-in-temp", "hidden-windows" }),
        (@"\b(large|big|huge)\b", new[] { "large-hidden" }),
        (@"\bhidden\b", new[] { "hidden-windows", "hidden-in-temp" }),
        (@"\b(odd|weird|strange|suspicious|unusual) (file ?)?names?\b|\bdots?\b|\.\.\.", new[] { "odd-names" }),
        (@"\bsetuid\b|\bsuid\b|\bsetgid\b|\bsgid\b", new[] { "setuid" }),
        (@"\bcapabilit", new[] { "capabilities" }),
        (@"\b(executables?|binaries|programs?|elf|exe)\b.*\b(writable|tmp|temp|dropped)\b|\bdropped\b", new[] { "exec-in-writable" }),
        (@"\bworld[- ]?writable\b|\bwritable by (anyone|everyone)\b|\banyone can write\b|\bwritable\b", new[] { "world-writable", "exec-in-writable" }),
        (@"\b(no|without|unknown|missing|orphan(ed)?) owners?\b|\borphan|\bunowned\b", new[] { "unowned" }),
        (@"\bimmutable\b|\bappend[- ]only\b", new[] { "immutable" }),
        (@"\bstreams?\b|\bads\b|alternate data", new[] { "streams" }),
        (@"\bunpackaged\b|\bnot (from|in) (a )?package", new[] { "unpackaged-system" }),
        (@"\b(recent(ly)?|latest)\b.*\bsystem\b|\bsystem (files? )?changes?\b", new[] { "recent-system-changes" }),
        (@"\bkeys?\b.*\b(ssh|authorized)\b|\bauthorized[_ ]keys\b|\bssh keys?\b", new[] { "ssh-keys" }),
    };

    private static string? BestQuery(AskContext c, string q, AskIntent? it = null)
    {
        var available = c.Queries.Where(x => x.RunsOn(c.D.Platform)).ToDictionary(x => x.Id);
        foreach (var (p, ids) in QueryMap)
            if (Regex.IsMatch(q, p) && ids.FirstOrDefault(available.ContainsKey) is { } id)
            {
                if (it is not null) it.NewOnly = Regex.IsMatch(q, @"\bnew\b|\bsince\b|\bappeared\b");
                return id;
            }
        // word overlap with the query library as a last resort
        var words = Words(q).Where(w => w.Length > 3).ToArray();
        if (words.Length == 0) return null;
        var best = available.Values.Select(x => (x.Id, n: words.Count(w => (x.Name + " " + x.Finds + " " + x.Id).Contains(w, StringComparison.OrdinalIgnoreCase))))
                            .OrderByDescending(x => x.n).FirstOrDefault();
        return best.n >= Math.Max(1, words.Length - 1) ? best.Id : null;
    }

    public static int Distance(string a, string b)
    {
        if (Math.Abs(a.Length - b.Length) > 2) return 99;
        var prev = new int[b.Length + 1]; var cur = new int[b.Length + 1];
        for (var j = 0; j <= b.Length; j++) prev[j] = j;
        for (var i = 1; i <= a.Length; i++)
        {
            cur[0] = i;
            for (var j = 1; j <= b.Length; j++)
            {
                var cost = char.ToLowerInvariant(a[i - 1]) == char.ToLowerInvariant(b[j - 1]) ? 0 : 1;
                cur[j] = Math.Min(Math.Min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
                if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) cur[j] = Math.Min(cur[j], prev[j - 1]);   // swapped letters
            }
            (prev, cur) = (cur, prev);
        }
        return prev[b.Length];
    }

    // ───────────────────────────── answering ─────────────────────────────
    public static AskAnswer Answer(AskContext c, AskIntent it)
    {
        var a = it.Kind switch
        {
            AskKind.Can => Can(c, it),
            AskKind.WhoCan => WhoCan(c, it),
            AskKind.WhatCan => WhatCan(c, it),
            AskKind.Changes => Changes(c, it),
            AskKind.Findings => Findings(c, it),
            AskKind.Finding => Finding(c, it),
            AskKind.Discover => Discover(c, it),
            AskKind.Root => Root(c, it),
            AskKind.Account => Account(c, it),
            AskKind.Path => PathInfo(c, it),
            _ => Help(c, it)
        };
        a.Intent = it;
        return a;
    }

    private static string Who(AskContext c, AskIntent it) => it.Anyone ? "anyone" : it.AccountName ?? c.D.NameOf(it.AccountId);
    private static readonly Right[] Core = { Right.Read, Right.Write, Right.Execute, Right.Delete, Right.ChangePermissions, Right.TakeOwnership };

    private static string Verb(Right r, bool dir) => r switch
    {
        Right.Read => dir ? "list and read" : "read",
        Right.Write => dir ? "create files in" : "modify",
        Right.Execute => dir ? "enter" : "run",
        Right.Delete => "delete",
        Right.Modify => "modify",
        Right.ChangePermissions => "change permissions on",
        Right.TakeOwnership => "take ownership of",
        _ => r.ToString().ToLowerInvariant()
    };

    private static AccessResult Evaluate(AskContext c, AskIntent it, string path)
    {
        if (!it.Anyone) return c.Access.Evaluate(it.AccountId!, path, it.Network);
        return c.D.Platform == Platform.Linux ? PosixAccess.Evaluate(c.D, c.Rc.BroadPosix, path) : WindowsAccess.Evaluate(c.D, c.Rc.BroadWin, path);
    }

    /// <summary>Same wording everywhere (CLI, app, demo): the verdict for one right.</summary>
    public static string Sentence(string who, AskVerdict v, string path, bool dir) =>
        v.Allowed ? $"Yes. {Subj(who)} can {Verb(v.Right, dir)} {path}." : $"No. {Subj(who)} cannot {Verb(v.Right, dir)} {path}.";

    private static string Subj(string who) => who == "anyone" ? "Anyone" : who;

    private static string Short(Right r, bool dir) => r switch
    {
        Right.Read => "read",
        Right.Write => "write",
        Right.Execute => dir ? "enter" : "run",
        Right.Delete => "delete",
        Right.ChangePermissions => "change permissions",
        Right.TakeOwnership => "take ownership",
        _ => r.ToString().ToLowerInvariant()
    };

    private static AskAnswer Can(AskContext c, AskIntent it)
    {
        var o = c.D.Get(it.Path!)!;
        var r = Evaluate(c, it, it.Path!);
        var a = new AskAnswer();
        foreach (var right in Core)
            if (r.Rights.TryGetValue(right, out var d))
                a.Rights.Add(new AskVerdict { Right = right, Allowed = d.Allowed, Reason = d.Reason, Chain = d.Chain, DecidingPath = d.DecidingPath });
        var who = Who(c, it);
        var asked = it.Right ?? Right.Read;
        var v = a.Rights.FirstOrDefault(x => x.Right == asked) ?? a.Rights.FirstOrDefault();
        a.Understood = $"Can {who} {(it.Right is null ? "access" : Verb(asked, o.IsDir))} {it.Path}{(it.Network ? " over the network" : "")}?";
        if (v is not null)
        {
            if (it.Right is null)
            {
                var main = a.Rights.Where(x => x.Right is Right.Read or Right.Write or Right.Execute or Right.Delete).ToList();
                var yes = main.Where(x => x.Allowed).Select(x => Short(x.Right, o.IsDir)).ToList();
                var no = main.Where(x => !x.Allowed).Select(x => Short(x.Right, o.IsDir)).ToList();
                a.Verdict = yes.Count == 0 ? "no" : no.Count == 0 ? "yes" : "partly";
                a.Headline = yes.Count == 0 ? $"No. {Subj(who)} has no access to {it.Path}."
                           : no.Count == 0 ? $"Yes. {Subj(who)} can {Join(yes)} {it.Path}."
                           : $"Partly. {Subj(who)} can {Join(yes)} {it.Path}, but not {JoinOr(no)} it.";
            }
            else { a.Verdict = v.Allowed ? "yes" : "no"; a.Headline = Sentence(who, v, it.Path!, o.IsDir); }
            a.Blocks.Add(new AskBlock { Title = "Why", Columns = new() { "Step" }, Rows = v.Chain.Select(x => new List<string> { x }).ToList(), Note = v.Reason });
        }
        foreach (var n in r.Notes) a.Blocks.Add(new AskBlock { Title = "Note", Note = n });
        Related(c, a, it.Path!);
        a.FollowUps.Add($"who can {(asked == Right.Read ? "read" : asked == Right.Write ? "write" : "access")} {it.Path}");
        if (!it.Anyone) a.FollowUps.Add($"what can {c.D.NameOf(it.AccountId)} access");
        a.FollowUps.Add($"what changed in {it.Path}");
        return a;
    }

    private static string JoinOr(List<string> xs) => xs.Count <= 1 ? string.Concat(xs) : string.Join(", ", xs.Take(xs.Count - 1)) + " or " + xs[^1];
    private static string Join(List<string> xs) => xs.Count <= 1 ? string.Concat(xs) : string.Join(", ", xs.Take(xs.Count - 1)) + " and " + xs[^1];

    private static AskAnswer WhoCan(AskContext c, AskIntent it)
    {
        var view = c.Access.ObjectView(it.Path!, it.Network);
        var o = c.D.Get(it.Path!)!;
        var want = it.Right;
        var rows = view.Where(p => want is null || p.Rights.Contains(want.Value) || (want == Right.Write && p.Rights.Contains(Right.Modify))).ToList();
        // Accounts that get in the same way (other::r-x, Everyone, Users) collapse into one line: the list is about routes in.
        var groups = rows.GroupBy(p => string.Join(" → ", p.Chain.Skip(1)) + "|" + string.Join(",", p.Rights)).ToList();
        var lines = new List<(string who, List<Right> rights, string how, int n)>();
        foreach (var g in groups)
        {
            var all = g.ToList();
            var list = all.Where(p => p.Kind == "account").ToList();
            if (list.Count < 4) lines.AddRange(all.Where(p => p.Kind != "account").Select(p => (p.Name, p.Rights, string.Join(" → ", p.Chain), 1)));
            if (list.Count >= 4)
            {
                var via = list[0].Chain.Count > 1 ? string.Join(" → ", list[0].Chain.Skip(1)) : list[0].How;
                lines.Add(($"{(via.Contains("no matching group") || via.Contains("Everyone") || via.Contains("Authenticated Users") || via.Contains(@"BUILTIN\Users") ? "everyone else" : "accounts")}: {list.Count} accounts ({string.Join(", ", list.Take(3).Select(p => p.Name))}, …)", list[0].Rights, "each account → " + via, list.Count));
            }
            else lines.AddRange(list.Select(p => (p.Name, p.Rights, string.Join(" → ", p.Chain), 1)));
        }
        var verb = want is null ? "get into" : Verb(want.Value, o.IsDir);
        var named = lines.Where(l => l.n == 1).Select(l => l.who).ToList();
        var crowd = lines.Where(l => l.n > 1).Sum(l => l.n);
        var a = new AskAnswer
        {
            Understood = $"Who can {(want is null ? "access" : Verb(want.Value, o.IsDir))} {it.Path}{(it.Network ? " over the network" : "")}?",
            Headline = rows.Count == 0 ? $"Nobody but the system itself can {verb} {it.Path}."
                     : crowd > 0 ? $"{rows.Count} principals can {verb} {it.Path}: {Join(named.Take(4).Append($"everyone else ({crowd} accounts)").ToList())}."
                     : $"{rows.Count} {(rows.Count == 1 ? "principal" : "principals")} can {verb} {it.Path}: {Join(named.Take(5).ToList())}{(named.Count > 5 ? $" and {named.Count - 5} more" : "")}."
        };
        var cls = c.Cls.Of(it.Path!);
        a.Blocks.Add(new AskBlock
        {
            Title = $"Access to {it.Path} ({cls})",
            Columns = new() { "Who", "Rights", "How" },
            Rows = lines.Select(l => new List<string> { l.who, string.Join(", ", l.rights.Where(x => x is Right.Read or Right.Write or Right.Delete or Right.Execute or Right.ChangePermissions)), l.how }).ToList(),
            Note = c.D.Platform == Platform.Linux ? "Includes SSH key holders: a key lets its holder act as the account." : null
        });
        Related(c, a, it.Path!);
        if (rows.FirstOrDefault(p => p.Kind == "account" && !p.Name.StartsWith("root")) is { } first) a.FollowUps.Add($"why can {first.Name} {(want == Right.Write ? "write" : "read")} {it.Path}");
        a.FollowUps.Add($"can anyone read {it.Path}");
        a.FollowUps.Add($"what changed in {it.Path}");
        return a;
    }

    private static AskAnswer WhatCan(AskContext c, AskIntent it)
    {
        var who = Who(c, it);
        var targets = c.Cls.Tags.Keys.Where(k => c.D.Get(k) is not null)
            .Concat(c.D.Shares.Select(s => s.LocalPath).Where(p => c.D.Get(p) is not null))
            .Distinct().OrderByDescending(p => c.Cls.Of(p)).ThenBy(p => p, StringComparer.Ordinal).ToList();
        var rows = new List<List<string>>();
        int readable = 0, writable = 0;
        foreach (var p in targets)
        {
            var r = Evaluate(c, it, p);
            var dir = c.D.Get(p)!.IsDir;
            var can = Core.Where(x => r.Allowed(x)).ToList();
            if (can.Contains(Right.Read)) readable++;
            if (can.Contains(Right.Write)) writable++;
            if (it.Right is { } w && !can.Contains(w)) continue;
            rows.Add(new() { p, c.Cls.Of(p).ToString(), can.Count == 0 ? "none" : string.Join(", ", can.Select(x => x.ToString())), r.Rights.TryGetValue(Right.Read, out var rd) ? string.Join(" → ", rd.Chain) : "" });
        }
        var a = new AskAnswer
        {
            Understood = $"What can {who} {(it.Right is null ? "access" : Verb(it.Right.Value, true))}? (classified folders and shares)",
            Headline = $"{Subj(who)} can read {readable} and write {writable} of the {targets.Count} classified folders and shares on {c.D.Host.Name}."
        };
        a.Blocks.Add(new AskBlock { Title = "Classified folders and shares", Columns = new() { "Path", "Classification", "Rights", "Read: how" }, Rows = rows });
        if (!it.Anyone)
        {
            var root = RootPathsNamed(c).Where(x => x.who == it.AccountId && x.name == c.D.NameOf(it.AccountId)).Select(x => x.how).ToList();
            if (root.Count > 0) a.Blocks.Add(new AskBlock { Title = $"{who} can act as {(c.D.Platform == Platform.Linux ? "root" : "an administrator")}", Columns = new() { "How" }, Rows = root.Select(h => new List<string> { h }).ToList() });
            a.FindingIds.AddRange(c.Register.Findings.Where(f => f.HostId == c.D.Host.Id && f.PrincipalId == it.AccountId).Select(f => f.Id));
            a.FollowUps.Add($"tell me about {who}");
        }
        if (rows.FirstOrDefault(r => r[2] != "none") is { } first) a.FollowUps.Add($"why can {who} read {first[0]}");
        a.FollowUps.Add("who can become root");
        return a;
    }

    private static IEnumerable<(string who, string how)> RootPaths(AskContext c) => RootPathsNamed(c).Select(x => (x.who, x.how));

    private static IEnumerable<(string who, string name, string how)> RootPathsNamed(AskContext c)
    {
        var d = c.D;
        if (d.Platform == Platform.Linux)
        {
            foreach (var p in d.Principals.Where(p => p.Kind == PrincipalKind.User && p.Uid == 0))
                yield return (p.Id, p.Name, p.Name == "root" ? "is root" : "has UID 0: a second root account");
            foreach (var r in d.SudoRules.Where(r => r.AllCommands && (r.RunAs is "" or "ALL" or "root" || r.RunAs.Contains("ALL") || r.RunAs.Contains("root"))))
                foreach (var pid in r.PrincipalIds)
                {
                    var users = d.Principal(pid)?.Kind == PrincipalKind.Group ? d.EffectiveUsers(pid).ToList() : new List<string> { pid };
                    foreach (var u in users) yield return (u, d.NameOf(u), $"sudo ALL{(r.NoPasswd ? " without a password" : "")} ({r.SourceFile}:{r.Line}{(d.Principal(pid)?.Kind == PrincipalKind.Group ? $", via group {d.NameOf(pid)}" : "")})");
                }
            foreach (var r in d.SudoRules.Where(r => !r.AllCommands && r.Commands.Any(x => R17Sudo.ShellCapable(c.Rc, x))))
                foreach (var pid in r.PrincipalIds)
                    foreach (var u in d.Principal(pid)?.Kind == PrincipalKind.Group ? d.EffectiveUsers(pid).ToList() : new List<string> { pid })
                        yield return (u, d.NameOf(u), $"sudo {string.Join(", ", r.Commands.Where(x => R17Sudo.ShellCapable(c.Rc, x)))}: can start a shell ({r.SourceFile}:{r.Line})");
            foreach (var k in d.SshKeys.Where(k => d.Principal(k.AccountId)?.Uid == 0))
                yield return ($"key:{k.Fingerprint}", "SSH key " + AccessService.Short(k.Fingerprint), $"SSH key {AccessService.Short(k.Fingerprint)} {(string.IsNullOrEmpty(k.Comment) ? "" : $"({k.Comment}) ")}logs in as {d.NameOf(k.AccountId)}");
        }
        else
        {
            foreach (var u in d.EffectiveUsers(WellKnown.Administrators)) yield return (u, d.NameOf(u), "member of Administrators" + (d.GroupsOf(u).Contains(WellKnown.Administrators) ? "" : " (through a nested group)"));
        }
    }

    private static AskAnswer Root(AskContext c, AskIntent it)
    {
        var rows = RootPathsNamed(c).GroupBy(x => x.name).Select(g => new List<string> { g.Key, string.Join("; ", g.Select(x => x.how).Distinct()) }).ToList();
        var accounts = rows.Count(r => !r[0].StartsWith("SSH key"));
        var a = new AskAnswer
        {
            Understood = c.D.Platform == Platform.Linux ? "Who can act as root on this host?" : "Who is an administrator on this host?",
            Headline = $"{accounts} {(accounts == 1 ? "account" : "accounts")}{(rows.Count > accounts ? $" and {rows.Count - accounts} SSH {(rows.Count - accounts == 1 ? "key" : "keys")}" : "")} can act as {(c.D.Platform == Platform.Linux ? "root" : "an administrator")} on {c.D.Host.Name}.",
            Blocks = { new AskBlock { Title = "Privileged access", Columns = new() { "Who", "How" }, Rows = rows } }
        };
        a.FindingIds.AddRange(c.Register.Findings.Where(f => f.HostId == c.D.Host.Id && f.RuleId is "R11" or "R12" or "R17" or "R18" && FindingRegister.IsOpen(f)).Select(f => f.Id));
        var pickRow = rows.FirstOrDefault(r => r[0] != "root" && !r[0].StartsWith("SSH key") && r[1].Contains("UID 0")) ?? rows.FirstOrDefault(r => r[0] != "root" && !r[0].StartsWith("SSH key"));
        if (pickRow is { } x) a.FollowUps.Add($"tell me about {x[0]}");
        a.FollowUps.Add("critical findings");
        return a;
    }

    private static AskAnswer Changes(AskContext c, AskIntent it)
    {
        var a = new AskAnswer { Understood = $"What changed{(it.Path is null ? "" : $" in {it.Path}")} since the previous scan of {c.D.Host.Name}?" };
        var under = (string? p) => it.Path is null || (p is not null && PathUtil.IsUnderOrEqual(p, it.Path, c.D.Platform));
        var diff = c.Previous is null ? new List<DiffItem>() : SnapshotDiff.Compare(c.Previous, c.D).Where(x => under(x.Path)).ToList();
        var events = c.D.Events.Where(e => under(e.Path) && (c.Previous is null || e.Time >= c.Previous.Scan.Started)).OrderByDescending(e => e.Time).ToList();
        if (c.Previous is null) a.Headline = $"Only one scan of {c.D.Host.Name} exists, so there is nothing to compare yet. {events.Count} recorded events are shown.";
        else a.Headline = diff.Count == 0 && events.Count == 0 ? $"Nothing changed{(it.Path is null ? "" : $" in {it.Path}")} between the scans of {c.Previous.Scan.Finished:MMM d HH:mm} and {c.D.Scan.Finished:MMM d HH:mm} UTC."
                        : $"{diff.Count} {(diff.Count == 1 ? "change" : "changes")} between scans and {events.Count} recorded {(events.Count == 1 ? "event" : "events")}{(it.Path is null ? "" : $" in {it.Path}")}.";
        if (diff.Count > 0)
            a.Blocks.Add(new AskBlock { Title = "Scan comparison", Columns = new() { "Change", "Path", "Before", "After" }, Rows = diff.Take(40).Select(x => new List<string> { x.Kind.ToString(), x.Path, x.Before ?? "", x.After ?? "" }).ToList(), Note = diff.Count > 40 ? $"Showing 40 of {diff.Count}." : null });
        if (events.Count > 0)
            a.Blocks.Add(new AskBlock { Title = "Recorded activity", Columns = new() { "Time (UTC)", "Source", "Who", "What" }, Rows = events.Take(30).Select(e => new List<string> { e.Time.ToString("MMM d HH:mm:ss"), e.Source.ToString(), e.Account ?? "", $"{e.EventType}{(e.Path is null ? "" : " " + e.Path)}: {e.Detail}" }).ToList(), Note = "Who did it comes only from audit logs; the scan comparison shows what changed, not who changed it." });
        if (it.Path is not null) { a.FollowUps.Add($"who can write {it.Path}"); Related(c, a, it.Path); }
        a.FollowUps.Add("what was verified");
        return a;
    }

    private static AskAnswer Findings(AskContext c, AskIntent it)
    {
        var reg = c.Register;
        bool StatusOk(Finding f) => it.Status switch
        {
            "verified" => reg.WasVerified(f),
            "failed" => f.Status == FindingStatus.VerificationFailed,
            "accepted" => f.Status == FindingStatus.RiskAccepted,
            "planned" => f.Status == FindingStatus.RemediationPlanned,
            _ => FindingRegister.IsOpen(f)
        };
        var list = reg.Findings.Where(f => f.HostId == c.D.Host.Id && StatusOk(f))
            .Select(f => (f, i: reg.Latest(f.Id)))
            .Where(x => it.Rating is null || x.i?.Rating.ToString() == it.Rating)
            .OrderByDescending(x => x.i?.Score ?? 0).ThenBy(x => x.f.Id).ToList();
        var label = $"{(it.Rating is null ? "" : it.Rating.ToLowerInvariant() + " ")}{it.Status switch { "verified" => "verified", "failed" => "verification-failed", "accepted" => "risk-accepted", "planned" => "planned", _ => "open" }}";
        var a = new AskAnswer
        {
            Understood = $"Which {label} findings are there on {c.D.Host.Name}?",
            Headline = list.Count == 0 ? $"No {label} findings on {c.D.Host.Name}." : $"{list.Count} {label} {(list.Count == 1 ? "finding" : "findings")} on {c.D.Host.Name}. {(it.Status == "open" ? $"The worst: {list[0].f.Title}." : "")}".Trim()
        };
        a.Blocks.Add(new AskBlock { Title = "Findings", Columns = new() { "ID", "Rating", "Status", "Finding" }, Rows = list.Select(x => new List<string> { x.f.Id, x.i is null ? "" : $"{x.i.Rating} {x.i.Score}", x.f.Status.ToString(), x.f.Title }).ToList() });
        a.FindingIds.AddRange(list.Select(x => x.f.Id));
        if (list.Count > 0) a.FollowUps.Add($"why is {list[0].f.Id} {list[0].i?.Rating.ToString().ToLowerInvariant() ?? "open"}");
        a.FollowUps.Add(it.Status == "verified" ? "what is still open" : "what was verified");
        return a;
    }

    private static AskAnswer Finding(AskContext c, AskIntent it)
    {
        var f = c.Register.Get(it.FindingId!)!;
        var i = c.Register.Latest(f.Id);
        var rule = RuleEngine.All.FirstOrDefault(r => r.Id == f.RuleId);
        var a = new AskAnswer
        {
            Understood = $"Explain {f.Id}.",
            Headline = $"{f.Id} is {(i is null ? "" : $"{i.Rating} ({i.Score}) and ")}{Status(f.Status)}: {f.Title}.",
            FindingIds = { f.Id }
        };
        if (i is not null)
        {
            a.Blocks.Add(new AskBlock
            {
                Title = "Why it is rated this way",
                Columns = new() { "Factor", "Value" },
                Rows = new()
                {
                    new() { "Impact", $"{i.Impact}: data classified {i.Classification}" },
                    new() { "Likelihood", $"{i.Likelihood}: {rule?.Name ?? f.RuleId} starts at {rule?.BaseLikelihood}{(i.Likelihood > (rule?.BaseLikelihood ?? 0) ? ", +1 reachable over the network" : "")}" },
                    new() { "Score", $"{i.Impact} × {i.Likelihood} = {i.Score} → {i.Rating}" },
                    new() { "Affected", $"{i.AffectedCount:N0} object(s)" },
                }
            });
            var ev = Json.Read<Dictionary<string, string>>(i.EvidenceJson) ?? new();
            if (ev.Count > 0) a.Blocks.Add(new AskBlock { Title = "Evidence", Columns = new() { "", "" }, Rows = ev.Select(kv => new List<string> { kv.Key, kv.Value }).ToList() });
            a.Blocks.Add(new AskBlock { Title = "Fix", Note = i.Recommendation, Command = i.Remediation });
        }
        if (rule is not null) a.Blocks.Add(new AskBlock { Title = $"{rule.Id} {rule.Name}", Note = rule.Rationale + $" ({rule.Controls})" });
        var hist = c.Register.Events.Where(e => e.FindingId == f.Id).OrderBy(e => e.Time).ToList();
        if (hist.Count > 0) a.Blocks.Add(new AskBlock { Title = "History", Columns = new() { "When (UTC)", "Who", "Status", "Note" }, Rows = hist.Select(e => new List<string> { e.Time.ToString("MMM d HH:mm"), e.Actor, e.To.ToString(), e.Note ?? "" }).ToList() });
        if (f.TargetType == TargetType.Object) { a.FollowUps.Add($"who can access {f.TargetKey}"); a.FollowUps.Add($"what changed in {f.TargetKey}"); }
        return a;
    }

    private static string Status(FindingStatus s) => s switch
    {
        FindingStatus.RemediationPlanned => "planned for fixing",
        FindingStatus.Remediated => "marked fixed and waiting for a re-scan",
        FindingStatus.Verified => "verified fixed by a re-scan",
        FindingStatus.VerificationFailed => "claimed fixed but the re-scan disagreed",
        FindingStatus.RiskAccepted => "risk accepted",
        FindingStatus.Reopened => "reopened",
        _ => s.ToString().ToLowerInvariant()
    };

    private static AskAnswer Discover(AskContext c, AskIntent it)
    {
        var q = c.Queries.First(x => x.Id == it.QueryId);
        var res = new DiscoveryEngine(c.D, c.Cls, c.Cfg, it.NewOnly ? c.Previous : null).Run(q, 200);
        var a = new AskAnswer
        {
            Understood = $"Run the “{q.Name}” query on {c.D.Host.Name}.",
            Headline = res.Rows.Count == 0 ? $"None found. {q.Finds}." : $"{res.Rows.Count} found: {q.Finds.TrimEnd('.').ToLowerInvariant()}.",
        };
        a.Blocks.Add(new AskBlock
        {
            Title = q.Name, Columns = new() { "Path", "Owner", "Permissions", "Note" },
            Rows = res.Rows.Take(50).Select(r => new List<string> { r.Path, r.Owner, r.Permissions, r.Note }).ToList(),
            Command = q.Command.Length > 0 ? q.Command : null,
            Note = $"{q.Why} Searched {res.Scanned:N0} stored objects in {res.Milliseconds:N0} ms; the shell command returns the same set."
        });
        if (res.Rows.FirstOrDefault() is { } first) a.FollowUps.Add($"tell me about {first.Path}");
        a.FollowUps.Add("what changed since the last scan");
        return a;
    }

    private static AskAnswer Account(AskContext c, AskIntent it)
    {
        var d = c.D;
        var p = d.Principal(it.AccountId!)!;
        var rows = new List<List<string>> { new() { "Kind", p.Kind.ToString() } };
        if (p.Uid is { } uid) rows.Add(new() { "UID", uid.ToString() });
        if (p.Kind == PrincipalKind.User)
        {
            rows.Add(new() { "State", !p.Enabled ? "disabled" : p.Locked ? "locked" : p.Expired ? "expired" : "active" });
            if (p.Shell is not null) rows.Add(new() { "Shell", p.Shell });
            rows.Add(new() { "Last logon", p.LastLogon is { } ll ? DateTimeOffset.FromUnixTimeSeconds(ll).ToString("yyyy-MM-dd HH:mm") + " UTC" : "never recorded" });
            var groups = d.GroupsOf(p.Id).Select(g => d.NameOf(g)).ToList();
            rows.Add(new() { "Groups", groups.Count == 0 ? "none" : string.Join(", ", groups) });
            var keys = d.SshKeys.Where(k => k.AccountId == p.Id).ToList();
            if (keys.Count > 0) rows.Add(new() { "SSH keys", string.Join("; ", keys.Select(k => $"{AccessService.Short(k.Fingerprint)} {k.Comment}".Trim())) });
        }
        else
        {
            var members = d.EffectiveUsers(p.Id).Select(u => d.NameOf(u)).ToList();
            rows.Add(new() { "Members", members.Count == 0 ? "none" : string.Join(", ", members) });
        }
        var root = RootPathsNamed(c).Where(x => x.who == p.Id && x.name == p.Name).Select(x => x.how).ToList();
        if (root.Count > 0) rows.Add(new() { "Privilege", string.Join("; ", root) });
        var findings = c.Register.Findings.Where(f => f.HostId == d.Host.Id && (f.PrincipalId == p.Id || f.Title.Contains($" {p.Name} ") || f.Title.Contains($"({p.Name})") || f.TargetKey == p.Id)).ToList();
        var a = new AskAnswer
        {
            Understood = $"Tell me about {p.Name}.",
            Headline = p.Kind == PrincipalKind.User
                ? $"{p.Name} is {(p.Locked ? "a locked" : !p.Enabled ? "a disabled" : "an active")} account{(root.Count > 0 ? $" that can act as {(d.Platform == Platform.Linux ? "root" : "an administrator")}" : "")}{(findings.Count > 0 ? $", named in {findings.Count} {(findings.Count == 1 ? "finding" : "findings")}" : "")}."
                : $"{p.Name} is a group with {d.EffectiveUsers(p.Id).Count} effective members.",
            Blocks = { new AskBlock { Title = p.Name, Columns = new() { "", "" }, Rows = rows } }
        };
        a.FindingIds.AddRange(findings.Select(f => f.Id));
        a.FollowUps.Add($"what can {p.Name} access");
        if (findings.FirstOrDefault() is { } f0) a.FollowUps.Add($"explain {f0.Id}");
        return a;
    }

    private static AskAnswer PathInfo(AskContext c, AskIntent it)
    {
        var d = c.D;
        var o = d.Get(it.Path!)!;
        var s = d.SetOf(o);
        var rows = new List<List<string>>
        {
            new() { "Type", o.Type.ToString().ToLowerInvariant() },
            new() { "Owner", $"{d.NameOf(s.OwnerId)}{(s.GroupId is null ? "" : " : " + d.NameOf(s.GroupId))}" },
            new() { "Classification", $"{c.Cls.Of(o.Path)}{(c.Cls.IsExplicit(o.Path) ? " (tagged here)" : "")}" },
        };
        if (d.Platform == Platform.Linux) rows.Add(new() { "Mode", Modes.ToString(s.Mode, o.Type, s.HasExtendedAcl) });
        if (d.Platform == Platform.Linux)
            rows.Add(new() { "ACL", string.Join("\n", s.Entries.Concat(s.DefaultEntries).Select(e => (e.IsDefault ? "default:" : "") + PosixAccess.Describe(d, e))) });
        else if (s.Raw is not null) rows.Add(new() { "SDDL", s.Raw.Length > 300 ? s.Raw[..300] + "…" : s.Raw });
        if (o.Exec != ExecFormat.None) rows.Add(new() { "Executable", o.Exec.ToString() });
        if (o.Capabilities is not null) rows.Add(new() { "Capabilities", o.Capabilities });
        if (o.IsHidden) rows.Add(new() { "Hidden", "yes" });
        rows.Add(new() { "Modified", DateTimeOffset.FromUnixTimeSeconds(o.Mtime).ToString("yyyy-MM-dd HH:mm") + " UTC" });
        var view = c.Access.ObjectView(o.Path);
        var a = new AskAnswer
        {
            Understood = $"Tell me about {o.Path}.",
            Headline = $"{o.Path} is {Article(c.Cls.Of(o.Path).ToString())} {c.Cls.Of(o.Path)} {(o.IsDir ? "folder" : "file")} owned by {d.NameOf(s.OwnerId)}; {view.Count} {(view.Count == 1 ? "principal" : "principals")} can get into it.",
            Blocks =
            {
                new AskBlock { Title = o.Path, Columns = new() { "", "" }, Rows = rows },
                new AskBlock { Title = "Who can get in", Columns = new() { "Who", "Rights", "How" }, Rows = view.Select(p => new List<string> { p.Name, string.Join(", ", p.Rights.Where(x => x is Right.Read or Right.Write or Right.Delete)), string.Join(" → ", p.Chain) }).ToList() }
            }
        };
        Related(c, a, o.Path);
        a.FollowUps.Add($"can anyone read {o.Path}");
        a.FollowUps.Add($"what changed in {o.Path}");
        return a;
    }

    private static string Article(string w) => "AEIOUaeiou".Contains(w[0]) ? "an" : "a";

    private static void Related(AskContext c, AskAnswer a, string path)
    {
        var ids = c.Register.Findings.Where(f => f.HostId == c.D.Host.Id && f.TargetType == TargetType.Object &&
                                                 (PathUtil.IsUnderOrEqual(path, f.TargetKey, c.D.Platform) || PathUtil.IsUnderOrEqual(f.TargetKey, path, c.D.Platform)))
                                     .Select(f => f.Id);
        foreach (var id in ids) if (!a.FindingIds.Contains(id)) a.FindingIds.Add(id);
    }

    private static AskAnswer Help(AskContext c, AskIntent it) => new()
    {
        Understood = it.Miss ?? "I couldn't match that to an account, a path or a kind of question.",
        Headline = it.Miss is null ? "Try one of these." : it.Miss,
        FollowUps = Examples(c).Take(6).ToList()
    };

    /// <summary>Example questions that work on this scan, built from what is actually in it.</summary>
    public static List<string> Examples(AskContext c)
    {
        var d = c.D;
        var tagged = c.Cls.Tags.OrderByDescending(t => t.Value).Select(t => t.Key).Where(k => d.Get(k) is not null).ToList();
        // an ordinary account that is actually named in, or a member of a group named in, a tagged folder's permissions
        var named = tagged.Select(k => d.SetOf(d.Get(k)!)).SelectMany(st => st.Entries.Select(e => e.PrincipalId).Append(st.GroupId ?? "")).ToHashSet();
        bool Ordinary(Principal p) => p.Kind == PrincipalKind.User && p.Resolved && (d.Platform == Platform.Windows
            ? !p.Name.EndsWith("Administrator") && !p.Name.EndsWith("Guest") && !p.Name.Contains("$")
            : p.Uid is >= 1000 and not 65534 && p.HasLoginShell);
        var user = d.Principals.Where(Ordinary).OrderByDescending(p => named.Contains(p.Id) || d.GroupsOf(p.Id).Any(named.Contains)).ThenBy(p => p.Name)
                        .Select(p => ShortName(p.Name)).FirstOrDefault();
        var list = new List<string>();
        if (user is not null && tagged.Count > 0) list.Add($"can {user} write {PathUtil.Name(tagged.FirstOrDefault(t => t.Contains("payroll", StringComparison.OrdinalIgnoreCase)) ?? tagged[0])}");
        if (tagged.Count > 0) list.Add($"who can read {PathUtil.Name(tagged[0])}");
        list.Add("who can become root".Replace("root", d.Platform == Platform.Linux ? "root" : "admin"));
        list.Add("critical findings");
        if (user is not null) list.Add($"what can {user} access");
        list.Add(d.Platform == Platform.Linux ? "hidden files in /tmp" : "hidden files");
        list.Add("what changed since the last scan");
        list.Add("what was verified");
        if (tagged.Count > 1) list.Add($"tell me about {PathUtil.Name(tagged[1])}");
        return list;
    }
}
